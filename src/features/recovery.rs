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
/// Permanent = retrying without a user/config change cannot succeed:
/// authentication, identity (host key / certificate) and configuration
/// failures, plus a local port already in use or an invalid argument.
/// `PermissionDenied` and `NotFound` I/O errors are deliberately
/// *retryable*: a transient firewall/AV block or a briefly-missing
/// helper/socket must not stop reconnection forever. Callers that know
/// the cause is really configuration (missing key file, unbindable
/// privileged port, missing core binary) wrap it in
/// [`PermanentFailure::Configuration`] explicitly.
pub fn permanent(error: &anyhow::Error) -> bool {
    error.is::<PermanentFailure>()
        || error.chain().any(|e| {
            e.is::<PermanentFailure>()
                || e.downcast_ref::<std::io::Error>().is_some_and(|e| {
                    matches!(
                        e.kind(),
                        std::io::ErrorKind::AddrInUse | std::io::ErrorKind::InvalidInput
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
/// Marker: the server closed the connection during SSH key
/// exchange, before the host key was presented/verified (TLS had
/// already verified). Live log 2026-12-18: after a reconnect loop,
/// every attempt died this way in 113-145ms — the signature of a
/// server-side rate limit / max-sessions / fail2ban triggered by
/// rapid redials, not a trust failure. Classified transport
/// (retryable, never permanent, never endpoint-failover-worthy
/// beyond normal rules) but with a longer minimum backoff so the
/// client stops feeding the limiter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerClosedDuringKex;
impl fmt::Display for ServerClosedDuringKex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("server closed during key exchange; backing off (possible rate limit)")
    }
}
impl std::error::Error for ServerClosedDuringKex {}
/// Marker: connection restarted after a long DNS/HTTPS-degraded
/// window while SSH liveness kept passing (degraded escalation).
/// Endpoint failover may rotate on this even after a >=60s
/// session, because the current endpoint is demonstrably not
/// forwarding usefully; a fresh endpoint is the recovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DegradedEscalation;
impl fmt::Display for DegradedEscalation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("degraded escalation: DNS/HTTPS failing while SSH liveness passes")
    }
}
impl std::error::Error for DegradedEscalation {}
pub fn degraded_escalation(error: &anyhow::Error) -> bool {
    error.is::<DegradedEscalation>() || error.chain().any(|e| e.is::<DegradedEscalation>())
}
pub fn server_closed_during_kex(error: &anyhow::Error) -> bool {
    error.is::<ServerClosedDuringKex>() || error.chain().any(|e| e.is::<ServerClosedDuringKex>())
}
/// Minimum first retry after a kex disconnect; doubles per
/// consecutive kex disconnect to the cap.
pub const KEX_DISCONNECT_MIN_BACKOFF: Duration = Duration::from_secs(5);
pub const KEX_DISCONNECT_MAX_BACKOFF: Duration = Duration::from_secs(60);

pub const FAST_RETRY_BUDGET: u32 = 5;
/// First retry delay after a session that stayed healthy >=60s.
pub const NEAR_IMMEDIATE_RETRY: Duration = Duration::from_millis(200);
pub const SLOW_RETRY_BASE: Duration = Duration::from_secs(60);

/// The user's reconnect settings. None = unlimited attempts / automatic
/// delays / the automatic longest delay.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RetrySettings {
    pub max_attempts: Option<u32>,
    /// The same wait before every attempt.
    pub interval: Option<Duration>,
    /// Longest wait when the delays grow; unused with `interval`.
    pub max_delay: Option<Duration>,
}
impl RetrySettings {
    /// From stored numbers, where 0 means automatic.
    pub fn from_numbers(
        attempts: u32,
        interval_ms: u32,
        max_delay_ms: u32,
    ) -> anyhow::Result<Self> {
        anyhow::ensure!(
            attempts <= 1000,
            "invalid reconnect-max-attempts: expected 0 (unlimited) to 1000"
        );
        anyhow::ensure!(
            interval_ms == 0 || (500..=600_000).contains(&interval_ms),
            "invalid reconnect-interval-ms: expected 0 (automatic) or 500..=600000"
        );
        anyhow::ensure!(
            max_delay_ms == 0 || (2000..=600_000).contains(&max_delay_ms),
            "invalid reconnect-max-delay-ms: expected 0 (automatic) or 2000..=600000"
        );
        let duration = |ms: u32| (ms > 0).then(|| Duration::from_millis(ms.into()));
        Ok(Self {
            max_attempts: (attempts > 0).then_some(attempts),
            interval: duration(interval_ms),
            max_delay: duration(max_delay_ms),
        })
    }
}

#[derive(Default)]
pub struct RetryPolicy {
    failures: u32,
    kex_disconnects: u32,
    /// Attempts since the last healthy minute, whatever ended them. Only the
    /// user's limit uses this; the delays follow `failures`.
    used: u32,
    settings: RetrySettings,
}
impl RetryPolicy {
    pub fn configured(settings: RetrySettings) -> Self {
        Self {
            settings,
            ..Self::default()
        }
    }
    /// Settings changed while running. The attempts already used still count.
    pub fn apply(&mut self, settings: RetrySettings) {
        self.settings = settings;
    }
    pub fn settings(&self) -> RetrySettings {
        self.settings
    }
    /// Counts an ended attempt toward the user's limit. Core restarts and
    /// interruptions by a network change count too, so neither can keep a
    /// limited session retrying forever. Losing a connection that was healthy
    /// for a minute to a network change is not a failed attempt.
    pub fn count_attempt(&mut self, connected: Duration, network_changed: bool) {
        if connected >= Duration::from_secs(60) {
            self.used = u32::from(!network_changed);
        } else {
            self.used = self.used.saturating_add(1);
        }
    }
    pub fn used(&self) -> u32 {
        self.used
    }
    /// The first failure starts the count, so `max_attempts` reconnects may
    /// follow it before this is true.
    pub fn exhausted(&self) -> bool {
        self.settings
            .max_attempts
            .is_some_and(|max| self.used > max)
    }
    /// A minute of connected service restores the fast budget.
    /// Jitter is supplied by the caller to make policy tests deterministic.
    /// Always returns a delay; only permanent errors or user disconnect stop
    /// reconnecting.
    pub fn failed(&mut self, connected: Duration, jitter: f64) -> Option<Duration> {
        if connected >= Duration::from_secs(60) {
            // A long healthy session that just lost transport (network
            // switch, NAT expiry, server restart) usually recovers on
            // an immediate redial; waiting the full 2s first backoff
            // only extends the outage. First retry is near-immediate
            // (<300ms); if it also fails, `connected` is ~0 next time
            // and the normal exponential backoff applies from there.
            self.failures = 1;
            return Some(self.settings.interval.unwrap_or(NEAR_IMMEDIATE_RETRY));
        }
        self.failures += 1;
        Some(self.scheduled(jitter))
    }
    /// The wait that follows the failures so far.
    fn scheduled(&self, jitter: f64) -> Duration {
        if let Some(interval) = self.settings.interval {
            return interval;
        }
        let jitter_factor = 0.8 + jitter.clamp(0.0, 1.0) * 0.4;
        let doubled = (2u64 << self.failures.saturating_sub(1).min(20)) as f64;
        if let Some(longest) = self.settings.max_delay {
            let longest = longest.as_secs_f64();
            return Duration::from_secs_f64((doubled.min(longest) * jitter_factor).min(longest));
        }
        if self.is_slow() {
            return Duration::from_secs_f64(SLOW_RETRY_BASE.as_secs_f64() * jitter_factor);
        }
        Duration::from_secs_f64((doubled.min(30.0) * jitter_factor).min(30.0))
    }
    /// The wait recomputed after a settings change, without counting another
    /// failure.
    pub fn rescheduled(&self, jitter: f64) -> Duration {
        let normal = self.scheduled(jitter);
        if self.kex_disconnects > 0 {
            normal.max(self.kex_floor(jitter))
        } else {
            normal
        }
    }
    pub fn failures(&self) -> u32 {
        self.failures
    }
    /// Failure was a server close during SSH key exchange (before
    /// host-key verification): count it in the normal budget AND
    /// apply the kex floor — first retry >=5s, doubling to 60s
    /// with jitter while it repeats — instead of the normal
    /// 2/4/8s cadence that keeps a rate limiter tripped. A long
    /// healthy session still resets the normal budget, but the
    /// kex floor applies regardless: the server just refused us.
    pub fn failed_kex_disconnect(&mut self, connected: Duration, jitter: f64) -> Duration {
        self.kex_disconnects += 1;
        let normal = self
            .failed(connected, jitter)
            .unwrap_or(KEX_DISCONNECT_MIN_BACKOFF);
        normal.max(self.kex_floor(jitter))
    }
    fn kex_floor(&self, jitter: f64) -> Duration {
        let shift = self.kex_disconnects.saturating_sub(1).min(4);
        let floor_base = (KEX_DISCONNECT_MIN_BACKOFF.as_secs() << shift)
            .min(KEX_DISCONNECT_MAX_BACKOFF.as_secs());
        let factor = 0.8 + jitter.clamp(0.0, 1.0) * 0.4;
        // Jitter may only lengthen the floor, never shorten it
        // below the minimum for this streak.
        let floor = Duration::from_secs_f64(
            (floor_base as f64 * factor.max(1.0)).min(KEX_DISCONNECT_MAX_BACKOFF.as_secs_f64()),
        );
        // A wait the user chose keeps the minimum pause but does not grow
        // past their setting.
        match self.settings.interval.or(self.settings.max_delay) {
            Some(chosen) => floor.min(chosen.max(KEX_DISCONNECT_MIN_BACKOFF)),
            None => floor,
        }
    }
    /// Any non-kex outcome breaks the kex streak (the server let
    /// us through key exchange again, or failed differently).
    pub fn note_non_kex_outcome(&mut self) {
        self.kex_disconnects = 0;
    }
    pub fn kex_disconnects(&self) -> u32 {
        self.kex_disconnects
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
    /// Probe failed while upload saturates the pipe, but an
    /// independent SSH-layer liveness reply (keepalive global
    /// request) confirmed the server is answering. Upload bytes
    /// alone never suppress (they are counted on local socket read
    /// and flow into a black hole); upload + SSH reply does. The
    /// failure does not count, health stays degraded.
    SuppressedUploadLiveness,
    /// Probe (HTTPS/DNS leg) failed but SSH liveness confirmed the
    /// server is answering: DNS/forwarding degraded, transport
    /// alive. Suppressed only inside the monitor's bounded
    /// degraded window; after it expires failures count again.
    SuppressedLiveness,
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
    /// are unavailable (Xray mode without a working stats poller),
    /// which keeps the old behaviour.
    ///
    /// Callers must pass **download** bytes only. Upload is counted
    /// when the local socket is read, so an application uploading into
    /// a dead tunnel keeps "moving" bytes that never arrive; only
    /// bytes received from the tunnel prove the path is alive.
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
    /// Upload-load failure handling (speed-test upload fix).
    ///
    /// Symmetric to the download gate: during a saturating upload
    /// (speed-test upload phase) download is ~0 and the HTTPS probe
    /// queues behind bulk data, so download-only proof counted
    /// three failures and restarted a healthy tunnel. Upload bytes
    /// alone must NOT suppress — they are counted when the local
    /// socket is read and keep flowing into a black-holed tunnel
    /// until the SSH window fills. Suppression therefore requires
    /// BOTH saturating upload throughput AND an independent
    /// SSH-layer proof (`liveness_confirmed`: a keepalive
    /// global-request reply received from the server after the
    /// probe failed). Upload + no SSH reply counts toward restart
    /// exactly like stalled traffic, preserving black-hole
    /// detection during uploads.
    pub fn failed_with_upload_liveness(
        &mut self,
        upload: Option<(u64, Duration)>,
        liveness_confirmed: bool,
    ) -> ProbeFailureDecision {
        if liveness_confirmed
            && let Some((bytes_moved, window)) = upload
            && traffic_proves_liveness(bytes_moved, window)
        {
            self.failures = 0;
            return ProbeFailureDecision::SuppressedUploadLiveness;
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
    /// Liveness-confirmed degraded failure: reset the count (the
    /// monitor bounds how long this suppression may continue).
    pub fn failed_with_liveness(&mut self) -> ProbeFailureDecision {
        self.failures = 0;
        ProbeFailureDecision::SuppressedLiveness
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
    fn user_limits_replace_the_automatic_schedule() {
        let every = Duration::from_millis(1500);
        let settings = RetrySettings::from_numbers(3, 1500, 0).unwrap();
        let mut p = RetryPolicy::configured(settings);
        let fail = |p: &mut RetryPolicy, connected| {
            p.count_attempt(connected, false);
            p.failed(connected, 0.9)
        };
        for _ in 0..3 {
            assert_eq!(fail(&mut p, Duration::ZERO), Some(every));
            assert!(!p.exhausted());
        }
        fail(&mut p, Duration::ZERO);
        assert!(p.exhausted(), "three reconnects were allowed");
        // A healthy minute restores the full number of attempts.
        assert_eq!(fail(&mut p, Duration::from_secs(60)), Some(every));
        assert!(!p.exhausted());
        // A server that is refusing us still gets its minimum pause, but the
        // chosen wait no longer grows behind the user's back.
        for _ in 0..6 {
            assert_eq!(
                p.failed_kex_disconnect(Duration::ZERO, 0.9),
                KEX_DISCONNECT_MIN_BACKOFF
            );
        }
        let mut unlimited = RetryPolicy::default();
        for _ in 0..500 {
            fail(&mut unlimited, Duration::ZERO);
        }
        assert!(!unlimited.exhausted());
    }
    #[test]
    fn growing_delays_stop_at_the_longest_wait() {
        let delays = |max_delay_ms| {
            let settings = RetrySettings::from_numbers(0, 0, max_delay_ms).unwrap();
            let mut p = RetryPolicy::configured(settings);
            (0..9)
                .map(|_| p.failed(Duration::ZERO, 0.5).unwrap().as_secs())
                .collect::<Vec<_>>()
        };
        assert_eq!(delays(10_000), [2, 4, 8, 10, 10, 10, 10, 10, 10]);
        assert_eq!(delays(300_000), [2, 4, 8, 16, 32, 64, 128, 256, 300]);
        let mut p = RetryPolicy::configured(RetrySettings::from_numbers(0, 0, 10_000).unwrap());
        for _ in 0..100 {
            assert!(p.failed(Duration::ZERO, 1.0).unwrap() <= Duration::from_secs(10));
        }
    }
    #[test]
    fn network_changes_and_core_restarts_cannot_bypass_the_limit() {
        let mut p = RetryPolicy::configured(RetrySettings::from_numbers(2, 0, 0).unwrap());
        // Moving a healthy connection to another network costs nothing.
        p.count_attempt(Duration::from_secs(600), true);
        assert_eq!(p.used(), 0);
        for _ in 0..2 {
            p.count_attempt(Duration::ZERO, true);
            assert!(!p.exhausted());
        }
        // A core restart does not call `failed`, and still counts.
        p.count_attempt(Duration::from_secs(5), false);
        assert!(p.exhausted());
        assert_eq!(p.failures(), 0, "the delays are not affected");
    }
    #[test]
    fn settings_changed_during_a_wait_apply_at_once() {
        let mut p = RetryPolicy::default();
        for _ in 0..8 {
            p.count_attempt(Duration::ZERO, false);
            p.failed(Duration::ZERO, 0.5);
        }
        assert_eq!(p.rescheduled(0.5), Duration::from_secs(60));
        p.apply(RetrySettings::from_numbers(20, 3000, 0).unwrap());
        assert_eq!(p.rescheduled(0.5), Duration::from_secs(3));
        assert_eq!(p.failures(), 8, "looking at the wait is not a failure");
        assert!(!p.exhausted());
        p.apply(RetrySettings::from_numbers(5, 3000, 0).unwrap());
        assert!(p.exhausted(), "attempts already used count");
        for bad in [(1001, 0, 0), (0, 499, 0), (0, 600_001, 0), (0, 0, 1999)] {
            assert!(RetrySettings::from_numbers(bad.0, bad.1, bad.2).is_err());
        }
    }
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
        // A minute of service restores the fast budget even from slow
        // mode, and the first retry is near-immediate.
        assert_eq!(
            p.failed(Duration::from_secs(60), 0.5),
            Some(NEAR_IMMEDIATE_RETRY)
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
            Some(NEAR_IMMEDIATE_RETRY)
        );
        assert_eq!(p.failures(), 1);
        // If the near-immediate retry also fails (no healthy session
        // since), exponential backoff resumes instead of hammering.
        assert_eq!(p.failed(Duration::ZERO, 0.5), Some(Duration::from_secs(4)));
        assert_eq!(p.failed(Duration::ZERO, 0.5), Some(Duration::from_secs(8)));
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
    fn kex_disconnect_backoff_has_floor_and_grows() {
        let mut p = RetryPolicy::default();
        // First kex close: >=5s even with minimum jitter, not 2s.
        assert_eq!(
            p.failed_kex_disconnect(Duration::ZERO, 0.0),
            Duration::from_secs(5)
        );
        assert_eq!(
            p.failed_kex_disconnect(Duration::ZERO, 0.5),
            Duration::from_secs(10)
        );
        assert_eq!(
            p.failed_kex_disconnect(Duration::ZERO, 0.5),
            Duration::from_secs(20)
        );
        assert_eq!(
            p.failed_kex_disconnect(Duration::ZERO, 0.5),
            Duration::from_secs(40)
        );
        // Cap 60s, jitter never exceeds it.
        assert_eq!(
            p.failed_kex_disconnect(Duration::ZERO, 1.0),
            Duration::from_secs(60)
        );
        assert_eq!(p.kex_disconnects(), 5);
        // Marker detection survives context; not permanent.
        let error = anyhow::Error::new(ServerClosedDuringKex)
            .context("SSH key exchange or host-key verification failed");
        assert!(server_closed_during_kex(&error));
        assert!(!permanent(&error));
        // A non-kex outcome breaks the kex streak; the floor
        // restarts at 5s, though the normal slow-retry budget
        // (already exhausted here) still dominates the delay.
        p.note_non_kex_outcome();
        assert_eq!(p.kex_disconnects(), 0);
        assert_eq!(
            p.failed_kex_disconnect(Duration::ZERO, 0.0),
            Duration::from_secs(48)
        );
        // Fresh policy: floor is exactly the 5s minimum.
        let mut fresh = RetryPolicy::default();
        assert_eq!(
            fresh.failed_kex_disconnect(Duration::ZERO, 0.0),
            Duration::from_secs(5)
        );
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
    fn upload_suppresses_only_with_ssh_liveness_proof() {
        let upload = Some((8 * 1024 * 1024, Duration::from_secs(9)));
        // Saturating upload + SSH reply: suppressed, count resets,
        // however many probe failures in a row (speed-test upload).
        let mut h = HealthGate::default();
        for _ in 0..10 {
            assert_eq!(
                h.failed_with_upload_liveness(upload, true),
                ProbeFailureDecision::SuppressedUploadLiveness
            );
            assert_eq!(h.failures(), 0);
        }
        // Same upload, no SSH reply (black hole: local reads keep
        // counting, server never answers): counts and restarts.
        let mut h = HealthGate::default();
        assert_eq!(
            h.failed_with_upload_liveness(upload, false),
            ProbeFailureDecision::Counted
        );
        assert_eq!(
            h.failed_with_upload_liveness(upload, false),
            ProbeFailureDecision::Counted
        );
        assert_eq!(
            h.failed_with_upload_liveness(upload, false),
            ProbeFailureDecision::Restart
        );
        // SSH reply but no saturating upload: not suppression
        // evidence for a failed probe (idle failure still counts).
        let mut h = HealthGate::default();
        assert_eq!(
            h.failed_with_upload_liveness(Some((120, Duration::from_secs(9))), true),
            ProbeFailureDecision::Counted
        );
        assert_eq!(
            h.failed_with_upload_liveness(None, true),
            ProbeFailureDecision::Counted
        );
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
        assert!(permanent(
            &std::io::Error::from(std::io::ErrorKind::InvalidInput).into()
        ));
        // Transient firewall/AV denial or a briefly missing file/helper
        // is retryable, not a reason to stop reconnecting forever.
        for kind in [
            std::io::ErrorKind::PermissionDenied,
            std::io::ErrorKind::NotFound,
        ] {
            assert!(!permanent(&std::io::Error::from(kind).into()), "{kind:?}");
            // ...unless the caller knows it is configuration.
            let config = anyhow::Error::new(std::io::Error::from(kind))
                .context(PermanentFailure::Configuration);
            assert!(permanent(&config), "{kind:?}");
        }
        // Auth/trust stay permanent.
        for kind in [PermanentFailure::Authentication, PermanentFailure::Identity] {
            assert!(permanent(&anyhow::anyhow!("nope").context(kind)));
        }
    }
}

/// Exponential backoff for SSH pool replenishment: 5s doubling to a
/// 120s cap, jittered +/-20% by a caller-supplied factor (deterministic
/// in tests, like [`RetryPolicy`]). A server that is refusing extra
/// sessions (session limit, rate limit) must not be hammered every 5s
/// for the whole connection, and the log must not WARN on every retry:
/// [`ReplenishBackoff::log_due`] allows the first failure, then a
/// periodic summary. Success resets everything.
#[derive(Default)]
pub struct ReplenishBackoff {
    failures: u32,
}
pub const REPLENISH_BACKOFF_BASE: Duration = Duration::from_secs(5);
pub const REPLENISH_BACKOFF_CAP: Duration = Duration::from_secs(120);
impl ReplenishBackoff {
    /// Records one failed replenishment attempt and returns the delay
    /// before the next attempt: 5, 10, 20, 40, 80, 120, 120... seconds
    /// (before jitter).
    pub fn failed(&mut self, jitter: f64) -> Duration {
        self.failures += 1;
        let shift = (self.failures - 1).min(5);
        let base = (REPLENISH_BACKOFF_BASE.as_secs() << shift).min(REPLENISH_BACKOFF_CAP.as_secs());
        let factor = 0.8 + jitter.clamp(0.0, 1.0) * 0.4;
        Duration::from_secs_f64((base as f64 * factor).min(REPLENISH_BACKOFF_CAP.as_secs_f64()))
    }
    pub fn failures(&self) -> u32 {
        self.failures
    }
    /// Whether this failure should be logged: the first one, then a
    /// summary every 10 failures or once 120s passed since the last
    /// log line, whichever the caller observes first.
    pub fn log_due(&self, since_last_log: Duration) -> bool {
        self.failures <= 1
            || self.failures.is_multiple_of(10)
            || since_last_log >= REPLENISH_BACKOFF_CAP
    }
    pub fn reset(&mut self) {
        self.failures = 0;
    }
}

#[cfg(test)]
mod replenish_tests {
    use super::*;
    #[test]
    fn replenish_backoff_doubles_to_cap_and_resets() {
        let mut b = ReplenishBackoff::default();
        let delays: Vec<u64> = (0..8).map(|_| b.failed(0.5).as_secs()).collect();
        assert_eq!(delays, vec![5, 10, 20, 40, 80, 120, 120, 120]);
        assert_eq!(b.failures(), 8);
        // Jitter is bounded and never exceeds the cap.
        let mut b = ReplenishBackoff::default();
        for _ in 0..20 {
            assert!(b.failed(1.0) <= REPLENISH_BACKOFF_CAP);
        }
        assert_eq!(
            ReplenishBackoff::default().failed(0.0),
            Duration::from_secs(4)
        );
        b.reset();
        assert_eq!(b.failures(), 0);
        assert_eq!(b.failed(0.5), Duration::from_secs(5));
    }
    #[test]
    fn replenish_log_is_first_then_periodic_summary() {
        let mut b = ReplenishBackoff::default();
        b.failed(0.5);
        assert!(b.log_due(Duration::ZERO), "first failure logs");
        for _ in 0..8 {
            b.failed(0.5);
            assert!(
                !b.log_due(Duration::from_secs(30)),
                "failures 2..=9 stay quiet"
            );
        }
        b.failed(0.5);
        assert_eq!(b.failures(), 10);
        assert!(b.log_due(Duration::ZERO), "10th failure summarises");
        b.failed(0.5);
        assert!(
            b.log_due(Duration::from_secs(121)),
            "stale summary logs again"
        );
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
impl FailureCategory {
    /// Stable, greppable error code for logs and support reports.
    /// Codes are part of the log format: never rename one, only add.
    /// `Identity` covers both SSH host-key and TLS certificate
    /// identity failures; the log line's component/message says
    /// which. Authentication covers SSH password/key and core
    /// credential rejection.
    pub fn code(self) -> &'static str {
        match self {
            FailureCategory::Configuration => "E-CONFIG",
            FailureCategory::Dns => "E-DNS",
            FailureCategory::Tls => "E-TLS-TRUST",
            FailureCategory::Ssh => "E-TRANSPORT",
            FailureCategory::Authentication => "E-SSH-AUTH",
            FailureCategory::Identity => "E-HOSTKEY",
            FailureCategory::Routing => "E-TUN",
            FailureCategory::Core => "E-CORE",
            FailureCategory::Connectivity => "E-TRANSPORT",
            FailureCategory::Cleanup => "E-TUN",
        }
    }
    /// Short remediation paired with [`Self::code`] in failure log
    /// lines. The longer user-facing text is [`troubleshooting`].
    pub fn remediation(self) -> &'static str {
        match self {
            FailureCategory::Configuration => {
                "fix the named profile setting; retrying unchanged will fail the same way"
            }
            FailureCategory::Dns => {
                "check the tunnel DNS server or set a secondary; never fall back to the local resolver in TUN mode"
            }
            FailureCategory::Tls => {
                "confirm SNI/certificate pin match the server; never accept an unverified certificate"
            }
            FailureCategory::Ssh => {
                "check the server is reachable on the configured port and no captive portal intercepts it"
            }
            FailureCategory::Authentication => {
                "re-check the username/password, key or UUID; retrying will not fix rejected credentials"
            }
            FailureCategory::Identity => {
                "verify the new host key/certificate out of band before trusting it"
            }
            FailureCategory::Routing => {
                "disconnect to remove TUN routes, check for another VPN owning the default route, confirm admin approval"
            }
            FailureCategory::Core => {
                "check the core log lines above and that the bundled core matches this build"
            }
            FailureCategory::Connectivity => "check the physical network or try another",
            FailureCategory::Cleanup => {
                "inspect remaining adapters/routes and restart TunnelNest before reconnecting"
            }
        }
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
            "Connectivity checks failed. Check the physical network, try another network, and confirm the server is online."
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
/// Stall-based TUN MTU suggestion (Phase 3, item 4.4).
///
/// Active path-MTU probing (DF ping / MSS observation) is not
/// portable or safe to run against arbitrary paths from inside a
/// fail-closed TUN, so TunnelNest infers a possible MTU black hole
/// from behaviour instead: repeated large transfers that move a
/// substantial amount of data and then stall (half-close/idle
/// timeout after >= 1 MiB downloaded on one connection) are the
/// classic symptom. After [`MtuSuggester::STALLS_TO_SUGGEST`] such
/// stalls in one session it suggests stepping `tun-mtu` down
/// 1500 -> 1400 -> 1280. It never changes the MTU by itself: the
/// caller logs/UI-suggests, and only applies automatically when
/// the user enabled `-mtu-auto-apply` (next reconnect).
#[derive(Debug, Clone)]
pub struct MtuSuggester {
    current_mtu: u32,
    stalls: u32,
    suggested: Option<u32>,
}
impl MtuSuggester {
    pub const STALLS_TO_SUGGEST: u32 = 3;
    /// A stalled connection only counts when it had already moved
    /// at least this many downloaded bytes (a large transfer, not
    /// a small request that timed out for other reasons).
    pub const MIN_STALL_BYTES: u64 = 1024 * 1024;
    pub fn new(current_mtu: u32) -> Self {
        Self {
            current_mtu,
            stalls: 0,
            suggested: None,
        }
    }
    pub fn stalls(&self) -> u32 {
        self.stalls
    }
    pub fn suggested(&self) -> Option<u32> {
        self.suggested
    }
    /// Next lower MTU step, or `None` at/below the 1280 floor.
    pub fn next_mtu(current: u32) -> Option<u32> {
        if current > 1400 {
            Some(1400)
        } else if current > 1280 {
            Some(1280)
        } else {
            None
        }
    }
    /// Records one forwarded connection ending. `stalled` is true
    /// for half-close/idle timeouts. Returns the suggested MTU
    /// exactly once, when the stall threshold is reached.
    /// Marks a suggestion applied (auto-apply on reconnect): the
    /// stall counter resets so further stalls can suggest the
    /// next step down (1400 -> 1280).
    pub fn applied(&mut self, mtu: u32) {
        self.current_mtu = mtu;
        self.stalls = 0;
        self.suggested = None;
    }
    pub fn record(&mut self, downloaded: u64, stalled: bool) -> Option<u32> {
        if !stalled || downloaded < Self::MIN_STALL_BYTES || self.suggested.is_some() {
            return None;
        }
        self.stalls += 1;
        if self.stalls < Self::STALLS_TO_SUGGEST {
            return None;
        }
        self.suggested = Self::next_mtu(self.current_mtu);
        self.suggested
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

/// Order backup endpoints by their last successful
/// transport-setup time (milliseconds), fastest first. Backups
/// with no recorded latency keep their configured relative order
/// after every measured backup (stable sort), and equal
/// latencies keep configured order too. The primary is not part
/// of `backups` and always stays first: this only decides which
/// backup failover tries first, never whether failover happens
/// (see [`EndpointFailover`] for the rotation rules).
pub fn order_backups_by_latency(
    backups: &[(String, u16)],
    latency_ms: &std::collections::HashMap<(String, u16), u64>,
) -> Vec<(String, u16)> {
    let mut ordered = backups.to_vec();
    // Stable sort: unknown (1, MAX) after known (0, ms); ties and
    // unknowns retain configured order.
    ordered.sort_by_key(|endpoint| match latency_ms.get(endpoint) {
        Some(&ms) => (0u8, ms),
        None => (1u8, u64::MAX),
    });
    ordered
}

/// How long a backup endpoint must serve before a later transport
/// failure prefers returning to the primary over advancing further.
pub const PRIMARY_RETURN_COOLDOWN: Duration = Duration::from_secs(600);

/// Ordered endpoint failover for one profile (`-backup-endpoints`).
///
/// Rotation rules (security-critical):
/// - Rotate ONLY on transport/connect failure: categories
///   Connectivity, Dns, Ssh and non-permanent Tls (handshake timeout /
///   reset). Authentication, Identity (host-key / TLS-trust),
///   Configuration, Routing, Core and Cleanup never rotate: hopping
///   endpoints must not mask a credential or trust problem, and a
///   backup presenting a different identity is refused by the normal
///   verification on that endpoint, not skipped past.
/// - A session that stayed connected >=60s and then dropped does not
///   rotate immediately: the near-immediate retry goes to the same
///   endpoint first (it just worked); rotation happens if that retry
///   then fails before connecting.
/// - After a backup serves successfully, it keeps serving (a healthy
///   connection is never dropped just to probe the primary). Once
///   [`PRIMARY_RETURN_COOLDOWN`] has passed since the backup success,
///   the next transport failure returns to the primary instead of
///   advancing to the next backup.
#[derive(Debug, Clone)]
pub struct EndpointFailover {
    endpoints: usize,
    current: usize,
    backup_success_at: Option<std::time::Instant>,
}
impl EndpointFailover {
    pub fn new(endpoints: usize) -> Self {
        Self {
            endpoints: endpoints.max(1),
            current: 0,
            backup_success_at: None,
        }
    }
    pub fn current(&self) -> usize {
        self.current
    }
    pub fn has_backups(&self) -> bool {
        self.endpoints > 1
    }
    /// Record a verified connection on the current endpoint.
    pub fn connected(&mut self, now: std::time::Instant) {
        if self.current > 0 {
            self.backup_success_at = Some(now);
        } else {
            self.backup_success_at = None;
        }
    }
    /// Decide rotation after a failed attempt. Returns the new
    /// endpoint index when rotating.
    pub fn failed(
        &mut self,
        category: FailureCategory,
        is_permanent: bool,
        connected_for: Duration,
        now: std::time::Instant,
    ) -> Option<usize> {
        if !self.has_backups() || is_permanent {
            return None;
        }
        if !matches!(
            category,
            FailureCategory::Connectivity
                | FailureCategory::Dns
                | FailureCategory::Ssh
                | FailureCategory::Tls
        ) {
            return None;
        }
        if connected_for >= Duration::from_secs(60) {
            return None;
        }
        let return_to_primary = self.current > 0
            && self
                .backup_success_at
                .is_some_and(|at| now.saturating_duration_since(at) >= PRIMARY_RETURN_COOLDOWN);
        self.current = if return_to_primary {
            0
        } else {
            (self.current + 1) % self.endpoints
        };
        if self.current == 0 {
            self.backup_success_at = None;
        }
        Some(self.current)
    }
}

#[cfg(test)]
mod endpoint_failover_tests {
    use super::*;
    #[test]
    fn rotates_only_on_transport_failures() {
        let now = std::time::Instant::now();
        for category in [
            FailureCategory::Connectivity,
            FailureCategory::Dns,
            FailureCategory::Ssh,
            FailureCategory::Tls,
        ] {
            let mut f = EndpointFailover::new(3);
            assert_eq!(
                f.failed(category, false, Duration::ZERO, now),
                Some(1),
                "{category:?}"
            );
        }
        for category in [
            FailureCategory::Authentication,
            FailureCategory::Identity,
            FailureCategory::Configuration,
            FailureCategory::Routing,
            FailureCategory::Core,
            FailureCategory::Cleanup,
        ] {
            let mut f = EndpointFailover::new(3);
            assert_eq!(
                f.failed(category, false, Duration::ZERO, now),
                None,
                "{category:?}"
            );
            assert_eq!(f.current(), 0);
        }
        // Permanent always blocks, even in a transport category.
        let mut f = EndpointFailover::new(3);
        assert_eq!(
            f.failed(FailureCategory::Tls, true, Duration::ZERO, now),
            None
        );
        // No backups: never rotates.
        let mut f = EndpointFailover::new(1);
        assert_eq!(
            f.failed(FailureCategory::Connectivity, false, Duration::ZERO, now),
            None
        );
    }
    #[test]
    fn long_healthy_session_retries_same_endpoint_first() {
        let now = std::time::Instant::now();
        let mut f = EndpointFailover::new(2);
        assert_eq!(
            f.failed(
                FailureCategory::Connectivity,
                false,
                Duration::from_secs(3600),
                now
            ),
            None
        );
        // The retry then fails before connecting: now rotate.
        assert_eq!(
            f.failed(FailureCategory::Connectivity, false, Duration::ZERO, now),
            Some(1)
        );
    }
    #[test]
    fn backup_success_then_cooldown_returns_to_primary() {
        let now = std::time::Instant::now();
        let mut f = EndpointFailover::new(3);
        assert_eq!(
            f.failed(FailureCategory::Connectivity, false, Duration::ZERO, now),
            Some(1)
        );
        f.connected(now);
        // Failure soon after backup success: advance to next backup.
        assert_eq!(
            f.failed(
                FailureCategory::Connectivity,
                false,
                Duration::ZERO,
                now + Duration::from_secs(60)
            ),
            Some(2)
        );
        f.connected(now + Duration::from_secs(60));
        // Failure after the cooldown: return to primary.
        assert_eq!(
            f.failed(
                FailureCategory::Connectivity,
                false,
                Duration::ZERO,
                now + Duration::from_secs(60) + PRIMARY_RETURN_COOLDOWN
            ),
            Some(0)
        );
        // Wrap-around without success: 0 -> 1 -> 2 -> 0.
        let mut f = EndpointFailover::new(3);
        for expected in [1, 2, 0] {
            assert_eq!(
                f.failed(FailureCategory::Connectivity, false, Duration::ZERO, now),
                Some(expected)
            );
        }
    }
}

#[cfg(test)]
mod backup_latency_order_tests {
    use super::*;
    fn ep(host: &str) -> (String, u16) {
        (host.to_string(), 443)
    }
    #[test]
    fn measured_backups_sort_fastest_first_unknown_last_stably() {
        let backups = vec![ep("a"), ep("b"), ep("c"), ep("d"), ep("e")];
        let latency = std::collections::HashMap::from([
            (ep("c"), 300u64),
            (ep("a"), 900u64),
            (ep("e"), 300u64),
        ]);
        // c/e tie at 300ms: configured order kept (c before e).
        // b/d unknown: after measured, configured order kept.
        assert_eq!(
            order_backups_by_latency(&backups, &latency),
            vec![ep("c"), ep("e"), ep("a"), ep("b"), ep("d")]
        );
    }
    #[test]
    fn no_measurements_preserves_configured_order() {
        let backups = vec![ep("a"), ep("b")];
        assert_eq!(
            order_backups_by_latency(&backups, &std::collections::HashMap::new()),
            backups
        );
        assert!(order_backups_by_latency(&[], &std::collections::HashMap::new()).is_empty());
        // Latency for a different port does not count as measured.
        let latency = std::collections::HashMap::from([(("a".to_string(), 8443u16), 10u64)]);
        assert_eq!(order_backups_by_latency(&backups, &latency), backups);
    }
}

#[cfg(test)]
mod phase3_code_and_mtu_tests {
    use super::*;
    #[test]
    fn error_codes_are_stable_and_cover_every_category() {
        let expected = [
            (FailureCategory::Configuration, "E-CONFIG"),
            (FailureCategory::Dns, "E-DNS"),
            (FailureCategory::Tls, "E-TLS-TRUST"),
            (FailureCategory::Ssh, "E-TRANSPORT"),
            (FailureCategory::Authentication, "E-SSH-AUTH"),
            (FailureCategory::Identity, "E-HOSTKEY"),
            (FailureCategory::Routing, "E-TUN"),
            (FailureCategory::Core, "E-CORE"),
            (FailureCategory::Connectivity, "E-TRANSPORT"),
            (FailureCategory::Cleanup, "E-TUN"),
        ];
        for (category, code) in expected {
            assert_eq!(category.code(), code);
            assert!(!category.remediation().is_empty());
            assert!(!troubleshooting(category).is_empty());
        }
    }
    #[test]
    fn mtu_suggestion_needs_repeated_large_stalls_and_steps_down() {
        let mut s = MtuSuggester::new(1500);
        // Small or clean connections never count.
        assert_eq!(s.record(10 * 1024 * 1024, false), None);
        assert_eq!(s.record(1024, true), None);
        assert_eq!(s.stalls(), 0);
        assert_eq!(s.record(2 * 1024 * 1024, true), None);
        assert_eq!(s.record(2 * 1024 * 1024, true), None);
        assert_eq!(s.record(2 * 1024 * 1024, true), Some(1400));
        // Suggested exactly once.
        assert_eq!(s.record(2 * 1024 * 1024, true), None);
        assert_eq!(s.suggested(), Some(1400));
        // Steps: 1400 -> 1280 -> floor.
        assert_eq!(MtuSuggester::next_mtu(1500), Some(1400));
        assert_eq!(MtuSuggester::next_mtu(1400), Some(1280));
        assert_eq!(MtuSuggester::next_mtu(1280), None);
        let mut floor = MtuSuggester::new(1280);
        for _ in 0..3 {
            assert_eq!(floor.record(2 * 1024 * 1024, true), None);
        }
        assert_eq!(floor.suggested(), None);
    }
}
