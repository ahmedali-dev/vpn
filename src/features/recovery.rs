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

/// Minimum bytes that must move in the probe window for traffic alone to
/// prove the tunnel is alive. Well above the health probe's own traffic
/// (a few KiB through the same SOCKS counters) so a probe can never
/// "prove" its own liveness, and far below any real download.
pub const LOAD_PROOF_MIN_BYTES: u64 = 64 * 1024;
/// Minimum average rate over the probe window for the same proof. The
/// window stretches back to the previous probe, so a download that
/// finished long before the tunnel died dilutes below this rate and
/// stops suppressing restart after at most one extra cycle.
pub const LOAD_PROOF_MIN_BYTES_PER_SEC: u64 = 8 * 1024;

/// True when `bytes_moved` over `window` is real user traffic flowing
/// through the tunnel, not probe chatter or retransmit dribble.
pub fn traffic_proves_liveness(bytes_moved: u64, window: Duration) -> bool {
    if bytes_moved < LOAD_PROOF_MIN_BYTES {
        return false;
    }
    let secs = window.as_secs_f64();
    secs <= 0.0 || bytes_moved as f64 / secs >= LOAD_PROOF_MIN_BYTES_PER_SEC as f64
}

/// What one failed probe cycle means for the connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeFailureDecision {
    /// Counted toward the restart limit; tunnel not restarted yet.
    Counted,
    /// Restart limit reached with traffic stalled: reconnect.
    Restart,
    /// Probe failed but real traffic is flowing (bulk download
    /// saturating the pipe queues the probe behind user data). The
    /// tunnel is provably alive; the failure does not count.
    SuppressedUnderLoad,
}

#[derive(Default)]
pub struct HealthGate {
    failures: u32,
}
impl HealthGate {
    pub fn failed(&mut self) -> bool {
        self.failures += 1;
        self.failures >= HEALTH_FAILURE_LIMIT
    }
    /// Load-aware failure handling (large-download reconnect fix).
    ///
    /// A probe that times out while a large download saturates the SSH
    /// pipe is measuring queueing delay, not tunnel death: restarting
    /// kills a healthy transfer. When byte counters show real traffic
    /// moved during the probe window, the failure is suppressed and
    /// the consecutive-failure count resets (flowing data is stronger
    /// proof of life than a probe). Restart requires failed probes
    /// *and* stalled traffic, so blackhole detection when idle or
    /// stalled is unchanged. `traffic` is `None` when byte counters
    /// are unavailable (Xray mode), which keeps the old behaviour.
    pub fn failed_with_traffic(
        &mut self,
        traffic: Option<(u64, Duration)>,
    ) -> ProbeFailureDecision {
        if let Some((bytes_moved, window)) = traffic
            && traffic_proves_liveness(bytes_moved, window)
        {
            self.failures = 0;
            return ProbeFailureDecision::SuppressedUnderLoad;
        }
        if self.failed() {
            ProbeFailureDecision::Restart
        } else {
            ProbeFailureDecision::Counted
        }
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
    fn probe_failure_under_load_never_restarts_but_stalled_traffic_does() {
        // Large download flowing: probe failures are suppressed forever,
        // however many in a row, and the count resets each time.
        let mut h = HealthGate::default();
        for _ in 0..10 {
            assert_eq!(
                h.failed_with_traffic(Some((8 * 1024 * 1024, Duration::from_secs(9)))),
                ProbeFailureDecision::SuppressedUnderLoad
            );
            assert_eq!(h.failures(), 0);
            assert!(!h.suspect());
        }
        // Download then stalls and probes keep failing: restart after
        // the usual three consecutive failures (blackhole detection).
        assert_eq!(
            h.failed_with_traffic(Some((0, Duration::from_secs(9)))),
            ProbeFailureDecision::Counted
        );
        assert_eq!(
            h.failed_with_traffic(Some((120, Duration::from_secs(9)))),
            ProbeFailureDecision::Counted
        );
        assert_eq!(
            h.failed_with_traffic(Some((0, Duration::from_secs(9)))),
            ProbeFailureDecision::Restart
        );
        // No byte counters (Xray mode): unchanged three-failure gate.
        let mut x = HealthGate::default();
        assert_eq!(x.failed_with_traffic(None), ProbeFailureDecision::Counted);
        assert_eq!(x.failed_with_traffic(None), ProbeFailureDecision::Counted);
        assert_eq!(x.failed_with_traffic(None), ProbeFailureDecision::Restart);
    }
    #[test]
    fn traffic_proof_thresholds_ignore_probe_chatter_and_old_downloads() {
        // Probe's own few KiB through the counters: not proof.
        assert!(!traffic_proves_liveness(4 * 1024, Duration::from_secs(5)));
        // 64 KiB dribbled over a 30s healthy interval: below rate floor.
        assert!(!traffic_proves_liveness(
            LOAD_PROOF_MIN_BYTES,
            Duration::from_secs(30)
        ));
        // Slow but real download, 100 KiB/s over the suspect window.
        assert!(traffic_proves_liveness(900 * 1024, Duration::from_secs(9)));
        // Fast probe failure during a download: window reaches back to
        // the previous probe, so the bytes are still counted.
        assert!(traffic_proves_liveness(
            2 * 1024 * 1024,
            Duration::from_secs(4)
        ));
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
    // anyhow's downcast_ref searches the whole context chain, so a DNS
    // failure wrapped in string context still classifies as DNS. Cleanup
    // and permanent kinds outrank the stage category that wraps them.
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

/// Whether a failure may use the bounded core-restart budget that does
/// not consume the reconnect retry budget. Only an actual core process
/// failure qualifies. A routing/readiness failure (e.g. system exit IP
/// not yet matching the proxy exit) is not a core death: classifying it
/// as one burned the budget and logged a misleading "Core process
/// failure" while looping identical full reconnects (live macOS log,
/// 2026-12-15). Routing failures use the normal retry policy instead;
/// the TUN stays installed fail-closed either way.
pub fn core_restart_eligible(category: FailureCategory) -> bool {
    category == FailureCategory::Core
}

/// Actionable next step for a failure category, surfaced in status so the
/// user is told what to do, not only what failed.
pub fn troubleshooting(category: FailureCategory) -> &'static str {
    match category {
        FailureCategory::Configuration => {
            "Check the profile settings named in the error (ports, TUN addresses, core paths); reconnecting without a change will fail the same way."
        }
        FailureCategory::Dns => {
            "Name resolution failed while the tunnel itself may be healthy. Check the tunnel DNS server setting, or set a secondary DNS server; do not switch to the local resolver in TUN mode."
        }
        FailureCategory::Tls => {
            "TLS verification failed. Confirm the server name/SNI and certificate pin match the server; never accept an unverified certificate to make it connect."
        }
        FailureCategory::Ssh => {
            "The SSH transport failed. Check the server is reachable on the configured port and that no captive portal is intercepting the connection."
        }
        FailureCategory::Authentication => {
            "The server rejected the credentials. Re-check the username/password or UUID in the profile; retrying will not fix rejected credentials."
        }
        FailureCategory::Identity => {
            "The server identity changed or could not be verified (host key or certificate). Verify the new identity out of band before trusting it."
        }
        FailureCategory::Routing => {
            "Full-device routing failed. Disconnect to remove TUN routes, check for another VPN owning the default route, and confirm administrator approval was granted."
        }
        FailureCategory::Core => {
            "The networking core exited or failed validation. Check the core log lines above and that the bundled core matches this TunnelNest build."
        }
        FailureCategory::Connectivity => {
            "Connectivity checks failed. Check the physical network, try another network, and confirm the server is online; TunnelNest keeps retrying automatically."
        }
        FailureCategory::Cleanup => {
            "TUN cleanup could not be verified. Inspect remaining adapters/routes and restart TunnelNest before reconnecting; do not install new routes over stale ones."
        }
    }
}

/// Pure failover decision logic (roadmap Phase 6, opt-in ordered failover).
///
/// This is deliberately only the state machine: choosing the next profile
/// needs the profile schema (favorite/group fields) owned elsewhere, so the
/// orchestrator does not drive multi-profile failover yet. The policy is
/// ready to wire once an ordered candidate list exists:
/// - advance after `threshold` consecutive retryable failures,
/// - never advance on authentication/identity/configuration (permanent)
///   failures — hopping would mask a credential or trust problem,
/// - enforce a cooldown between switches so a flapping network cannot cycle
///   through every profile rapidly,
/// - a successful connection resets the failure count (but not the index;
///   the caller decides whether to return to the first candidate).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FailoverDecision {
    Stay,
    Advance { from: usize, to: usize },
    Stop,
}
#[derive(Debug, Clone)]
pub struct FailoverPolicy {
    candidates: usize,
    threshold: u32,
    cooldown: Duration,
    index: usize,
    consecutive_failures: u32,
    last_switch: Option<std::time::Instant>,
}
impl FailoverPolicy {
    pub fn new(candidates: usize, threshold: u32, cooldown: Duration) -> Self {
        Self {
            candidates: candidates.max(1),
            threshold: threshold.max(1),
            cooldown,
            index: 0,
            consecutive_failures: 0,
            last_switch: None,
        }
    }
    pub fn index(&self) -> usize {
        self.index
    }
    pub fn connected(&mut self) {
        self.consecutive_failures = 0;
    }
    pub fn failed(&mut self, error: &anyhow::Error, now: std::time::Instant) -> FailoverDecision {
        if permanent(error) {
            return FailoverDecision::Stop;
        }
        self.consecutive_failures += 1;
        if self.candidates < 2 || self.consecutive_failures < self.threshold {
            return FailoverDecision::Stay;
        }
        if self
            .last_switch
            .is_some_and(|at| now.saturating_duration_since(at) < self.cooldown)
        {
            return FailoverDecision::Stay;
        }
        let from = self.index;
        self.index = (self.index + 1) % self.candidates;
        self.consecutive_failures = 0;
        self.last_switch = Some(now);
        FailoverDecision::Advance {
            from,
            to: self.index,
        }
    }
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
    fn routing_readiness_failure_does_not_use_core_restart_budget() {
        // Live macOS 2026-12-15: a TUN readiness exit-IP mismatch was
        // logged as "Core process failure" and burned the core-restart
        // budget. Only actual core deaths qualify.
        assert!(core_restart_eligible(FailureCategory::Core));
        for category in [
            FailureCategory::Routing,
            FailureCategory::Dns,
            FailureCategory::Connectivity,
            FailureCategory::Tls,
            FailureCategory::Ssh,
        ] {
            assert!(!core_restart_eligible(category), "{category:?}");
        }
        // The TUN readiness stage still classifies as Routing.
        assert_eq!(
            stage_category("TUN interface and route readiness"),
            FailureCategory::Routing
        );
    }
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

#[cfg(test)]
mod failover_tests {
    use super::*;
    #[test]
    fn failover_advances_after_threshold_and_respects_cooldown() {
        let now = std::time::Instant::now();
        let mut policy = FailoverPolicy::new(3, 2, Duration::from_secs(60));
        let retryable = anyhow::anyhow!("connection timed out");
        assert_eq!(policy.failed(&retryable, now), FailoverDecision::Stay);
        assert_eq!(
            policy.failed(&retryable, now),
            FailoverDecision::Advance { from: 0, to: 1 }
        );
        // Cooldown blocks an immediate second hop even after more failures.
        assert_eq!(policy.failed(&retryable, now), FailoverDecision::Stay);
        assert_eq!(policy.failed(&retryable, now), FailoverDecision::Stay);
        let later = now + Duration::from_secs(61);
        assert_eq!(
            policy.failed(&retryable, later),
            FailoverDecision::Advance { from: 1, to: 2 }
        );
        policy.connected();
        assert_eq!(policy.failed(&retryable, later), FailoverDecision::Stay);
    }
    #[test]
    fn failover_never_hops_on_permanent_failures() {
        let now = std::time::Instant::now();
        for kind in [
            PermanentFailure::Authentication,
            PermanentFailure::Identity,
            PermanentFailure::Configuration,
        ] {
            let mut policy = FailoverPolicy::new(3, 1, Duration::ZERO);
            let error = anyhow::anyhow!("nope").context(kind);
            assert_eq!(policy.failed(&error, now), FailoverDecision::Stop);
            assert_eq!(policy.index(), 0);
        }
        // Single candidate: never advances.
        let mut policy = FailoverPolicy::new(1, 1, Duration::ZERO);
        assert_eq!(
            policy.failed(&anyhow::anyhow!("timeout"), now),
            FailoverDecision::Stay
        );
    }
    #[test]
    fn dns_category_survives_wrapping_context() {
        let error = anyhow::anyhow!("resolution timed out")
            .context(FailureCategory::Dns)
            .context("proxy health check failed");
        assert_eq!(category(&error), FailureCategory::Dns);
        assert!(troubleshooting(FailureCategory::Dns).contains("secondary DNS"));
    }
}
