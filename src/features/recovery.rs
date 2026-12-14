//! Connection recovery policy.
//!
//! Classifies permanent failures and controls retries, backoff and health transitions.

//! Connection recovery policy shared by SSH and external-core sessions.
use std::{fmt, time::Duration};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PermanentFailure {
    Authentication,
    Identity,
    Configuration,
}
impl fmt::Display for PermanentFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?} failure requires user action", self)
    }
}
impl std::error::Error for PermanentFailure {}
pub fn permanent(error: &anyhow::Error) -> bool {
    error.is::<PermanentFailure>()
        || error.chain().any(|e| {
            e.is::<PermanentFailure>()
                || e.downcast_ref::<std::io::Error>().is_some_and(|e| {
                    matches!(
                        e.kind(),
                        std::io::ErrorKind::PermissionDenied
                            | std::io::ErrorKind::AddrInUse
                            | std::io::ErrorKind::InvalidInput
                            | std::io::ErrorKind::NotFound
                    )
                })
        })
}

/// Fast-retry budget: failures 1..=5 back off 2/4/8/16/30s (jittered). After
/// that the policy never gives up on its own: it drops to a slow retry of
/// about 60s so flaky mobile/hotel networks recover without user action.
/// Permanent failures (trust, auth, configuration) are classified by
/// [`permanent`] and stopped by the orchestrator before consulting this
/// policy, and the orchestrator waits offline instead of spending attempts
/// while no physical network is present.
pub const FAST_RETRY_BUDGET: u32 = 5;
pub const SLOW_RETRY_BASE: Duration = Duration::from_secs(60);

#[derive(Default)]
pub struct RetryPolicy {
    failures: u32,
}
impl RetryPolicy {
    /// A minute of connected service restores the fast budget.
    /// Jitter is supplied by the caller to make policy tests deterministic.
    /// Always returns a delay; only permanent errors or user disconnect stop
    /// reconnecting.
    pub fn failed(&mut self, connected: Duration, jitter: f64) -> Option<Duration> {
        if connected >= Duration::from_secs(60) {
            self.failures = 0;
        }
        self.failures += 1;
        let jitter_factor = 0.8 + jitter.clamp(0.0, 1.0) * 0.4;
        if self.is_slow() {
            return Some(Duration::from_secs_f64(
                SLOW_RETRY_BASE.as_secs_f64() * jitter_factor,
            ));
        }
        let base = (2u64 << (self.failures - 1)).min(30) as f64;
        Some(Duration::from_secs_f64((base * jitter_factor).min(30.0)))
    }
    pub fn failures(&self) -> u32 {
        self.failures
    }
    /// True once the fast budget is exhausted and slow (~60s) retries apply.
    pub fn is_slow(&self) -> bool {
        self.failures > FAST_RETRY_BUDGET
    }
}

/// Routine probe cadence while healthy.
pub const HEALTHY_PROBE_INTERVAL: Duration = Duration::from_secs(30);
/// Cadence after the first failed probe ("suspect" mode): a black-holed
/// tunnel is confirmed in roughly 3 x 4s instead of 3 x 30s, while a single
/// transient failure still does not restart the connection.
pub const SUSPECT_PROBE_INTERVAL: Duration = Duration::from_secs(4);
/// Consecutive failed probe cycles that restart the connection.
pub const HEALTH_FAILURE_LIMIT: u32 = 3;

#[derive(Default)]
pub struct HealthGate {
    failures: u32,
}
impl HealthGate {
    pub fn failed(&mut self) -> bool {
        self.failures += 1;
        self.failures >= HEALTH_FAILURE_LIMIT
    }
    pub fn recovered(&mut self) {
        self.failures = 0;
    }
    pub fn failures(&self) -> u32 {
        self.failures
    }
    /// True after at least one failed probe and before recovery.
    pub fn suspect(&self) -> bool {
        self.failures > 0
    }
    /// Delay before the next probe cycle given the current gate state.
    pub fn next_interval(&self) -> Duration {
        if self.suspect() {
            SUSPECT_PROBE_INTERVAL
        } else {
            HEALTHY_PROBE_INTERVAL
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn retry_budget_backoff_and_cap() {
        let mut p = RetryPolicy::default();
        let delays: Vec<_> = (0..5)
            .map(|_| p.failed(Duration::ZERO, 0.5).map(|d| d.as_secs()))
            .collect();
        assert_eq!(delays, vec![Some(2), Some(4), Some(8), Some(16), Some(30)]);
        assert!(!p.is_slow());
    }
    #[test]
    fn after_fast_budget_slow_retry_never_gives_up() {
        let mut p = RetryPolicy::default();
        for _ in 0..5 {
            p.failed(Duration::ZERO, 0.5);
        }
        // Sixth and later failures: ~60s slow retry, indefinitely.
        for _ in 0..20 {
            assert_eq!(p.failed(Duration::ZERO, 0.5), Some(Duration::from_secs(60)));
            assert!(p.is_slow());
        }
        // Jitter stays within +/-20% of 60s.
        assert_eq!(p.failed(Duration::ZERO, 0.0), Some(Duration::from_secs(48)));
        assert_eq!(p.failed(Duration::ZERO, 1.0), Some(Duration::from_secs(72)));
        // A minute of service restores the fast budget even from slow mode.
        assert_eq!(
            p.failed(Duration::from_secs(60), 0.5),
            Some(Duration::from_secs(2))
        );
        assert!(!p.is_slow());
    }
    #[test]
    fn suspect_mode_probes_fast_until_recovery() {
        let mut h = HealthGate::default();
        assert_eq!(h.next_interval(), HEALTHY_PROBE_INTERVAL);
        assert!(!h.failed());
        assert!(h.suspect());
        assert_eq!(h.next_interval(), SUSPECT_PROBE_INTERVAL);
        assert!(!h.failed());
        assert_eq!(h.next_interval(), SUSPECT_PROBE_INTERVAL);
        h.recovered();
        assert!(!h.suspect());
        assert_eq!(h.next_interval(), HEALTHY_PROBE_INTERVAL);
    }
    #[test]
    fn stable_service_restores_budget() {
        let mut p = RetryPolicy::default();
        for _ in 0..5 {
            assert!(p.failed(Duration::ZERO, 0.5).is_some());
        }
        assert_eq!(
            p.failed(Duration::from_secs(60), 0.5),
            Some(Duration::from_secs(2))
        );
        assert_eq!(p.failures(), 1);
    }
    #[test]
    fn short_connection_does_not_reset_budget_and_jitter_is_bounded() {
        let mut p = RetryPolicy::default();
        assert_eq!(
            p.failed(Duration::from_secs(59), 0.0),
            Some(Duration::from_millis(1600))
        );
        assert_eq!(
            p.failed(Duration::from_secs(59), 1.0),
            Some(Duration::from_millis(4800))
        );
        assert_eq!(p.failures(), 2);
    }
    #[test]
    fn health_requires_three_consecutive_failures() {
        let mut h = HealthGate::default();
        assert!(!h.failed());
        assert!(!h.failed());
        h.recovered();
        assert!(!h.failed());
        assert!(!h.failed());
        assert!(h.failed());
    }
    #[test]
    fn permanent_markers_survive_context() {
        let e = anyhow::anyhow!("credentials rejected")
            .context(PermanentFailure::Authentication)
            .context("SSH startup");
        assert!(permanent(&e));
        assert!(!permanent(&anyhow::anyhow!("temporary network loss")));
        assert!(permanent(
            &std::io::Error::from(std::io::ErrorKind::AddrInUse).into()
        ));
    }
}

/// Structured failure origin, independent of human-readable error messages.
#[derive(Debug, Clone, Copy, serde::Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FailureCategory {
    Configuration,
    Dns,
    Tls,
    Ssh,
    Authentication,
    Identity,
    Routing,
    Core,
    Connectivity,
    Cleanup,
}
impl fmt::Display for FailureCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?} stage failed", self)
    }
}
impl std::error::Error for FailureCategory {}
pub fn category(error: &anyhow::Error) -> FailureCategory {
    let stage = error.downcast_ref::<FailureCategory>().copied();
    if stage == Some(FailureCategory::Cleanup) {
        return FailureCategory::Cleanup;
    }
    if let Some(kind) = error.downcast_ref::<PermanentFailure>() {
        return match kind {
            PermanentFailure::Authentication => FailureCategory::Authentication,
            PermanentFailure::Identity => FailureCategory::Identity,
            PermanentFailure::Configuration => FailureCategory::Configuration,
        };
    }
    stage.unwrap_or(FailureCategory::Connectivity)
}
pub fn stage_category(name: &str) -> FailureCategory {
    if name.starts_with("DNS") {
        FailureCategory::Dns
    } else if name.starts_with("TLS") {
        FailureCategory::Tls
    } else if name.starts_with("SSH") {
        FailureCategory::Ssh
    } else if name.starts_with("TUN") {
        FailureCategory::Routing
    } else if name.starts_with("Core") {
        FailureCategory::Core
    } else {
        FailureCategory::Connectivity
    }
}

#[cfg(test)]
mod category_tests {
    use super::*;
    #[test]
    fn identity_and_cleanup_are_not_lost_behind_stage_context() {
        let identity = anyhow::anyhow!("bad certificate")
            .context(PermanentFailure::Identity)
            .context(FailureCategory::Tls);
        assert_eq!(category(&identity), FailureCategory::Identity);
        assert!(permanent(&identity));
        let cleanup = anyhow::anyhow!("routes remain")
            .context(PermanentFailure::Configuration)
            .context(FailureCategory::Cleanup);
        assert_eq!(category(&cleanup), FailureCategory::Cleanup);
        assert!(permanent(&cleanup));
        let dns = anyhow::anyhow!("resolution timed out").context(FailureCategory::Dns);
        assert_eq!(category(&dns), FailureCategory::Dns);
        assert!(!permanent(&dns));
    }
}
