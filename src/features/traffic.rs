//! Traffic failure tracking feature.
//!
//! Counts independent upstream failures and schedules bounded recovery probes.

//! Bounded per-stream error diagnostics; errors trigger verification, not a blind restart.
use serde_json::{Value, json};
use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Failure {
    WebSocket,
    Reset,
    Timeout,
    UdpClosed,
    ClientClosed,
    /// The core could not open a connection to the server at all.
    Unreachable,
}
impl Failure {
    pub fn classify(line: &str) -> Option<Self> {
        let lower = line.to_ascii_lowercase();
        if lower.contains("failed to find an available destination")
            || (lower.contains("open connection to") && lower.contains("using outbound/"))
        {
            // Checked first: these lines also quote the reason, for example
            // "connection reset by peer" or "timed out".
            Some(Self::Unreachable)
        } else if lower.contains("connection reset by peer") {
            Some(Self::Reset)
        } else if lower.contains("websocket: close 1006") {
            Some(Self::WebSocket)
        } else if lower.contains("operation timed out") {
            Some(Self::Timeout)
        } else if lower.contains("read/write on closed pipe") {
            Some(Self::UdpClosed)
        } else if lower.contains("broken pipe") {
            Some(Self::ClientClosed)
        } else {
            None
        }
    }
    /// Heuristic: does this core log line indicate the server rejected the
    /// credentials (wrong UUID/password)? Xray has no explicit client-side
    /// auth error — a wrong UUID surfaces as repeated outbound failures —
    /// so only specific rejection phrases count, and the caller requires
    /// several signals before treating it as permanent. Generic EOF/reset
    /// lines deliberately do not match: they also occur on network loss.
    pub fn auth_rejection(line: &str) -> bool {
        let lower = line.to_ascii_lowercase();
        [
            "invalid user",
            "user id not found",
            "invalid uuid",
            "authentication failed",
            "failed to authenticate",
            "invalid password",
            "password authentication failed",
            "unknown user",
        ]
        .iter()
        .any(|phrase| lower.contains(phrase))
    }
    pub fn upstream(self) -> bool {
        matches!(
            self,
            Self::WebSocket | Self::Reset | Self::Timeout | Self::Unreachable
        )
    }
}
#[derive(Default)]
pub struct TrafficErrors {
    counts: [u64; 6],
    recent: VecDeque<Instant>,
    last_probe: Option<Instant>,
    last_reason: String,
}
impl TrafficErrors {
    pub fn record(&mut self, kind: Failure, now: Instant, reason: String) -> bool {
        let i = match kind {
            Failure::WebSocket => 0,
            Failure::Reset => 1,
            Failure::Timeout => 2,
            Failure::UdpClosed => 3,
            Failure::ClientClosed => 4,
            Failure::Unreachable => 5,
        };
        self.counts[i] = self.counts[i].saturating_add(1);
        self.last_reason = reason.chars().take(512).collect();
        while self
            .recent
            .front()
            .is_some_and(|at| now.saturating_duration_since(*at) > Duration::from_secs(15))
        {
            self.recent.pop_front();
        }
        if kind.upstream() {
            if self.recent.len() == 32 {
                self.recent.pop_front();
            }
            self.recent.push_back(now);
        }
        let due = kind.upstream()
            && self.recent.len() >= 3
            && self
                .last_probe
                .is_none_or(|at| now.saturating_duration_since(at) >= Duration::from_secs(30));
        if due {
            self.last_probe = Some(now);
        }
        due
    }
    pub fn snapshot(&self, now: Instant) -> Value {
        json!({"websocketClosures":self.counts[0],"connectionResets":self.counts[1],"timeouts":self.counts[2],"udpClosedPipes":self.counts[3],"clientClosedPipes":self.counts[4],"serverUnreachable":self.counts[5],"recentUpstreamFailures":self.recent.iter().filter(|at|now.saturating_duration_since(**at)<=Duration::from_secs(15)).count(),"lastReason":self.last_reason})
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn burst_requests_a_probe_with_a_cooldown_and_bounded_history() {
        let mut s = TrafficErrors::default();
        let now = Instant::now();
        assert!(!s.record(Failure::Reset, now, "test".into()));
        assert!(!s.record(Failure::WebSocket, now, "test".into()));
        assert!(s.record(Failure::Timeout, now, "test".into()));
        for _ in 0..100 {
            assert!(!s.record(Failure::Reset, now, "x".repeat(1000)));
        }
        assert_eq!(s.recent.len(), 32);
        assert_eq!(s.snapshot(now)["lastReason"].as_str().unwrap().len(), 512);
        assert_eq!(
            s.snapshot(now + Duration::from_secs(16))["recentUpstreamFailures"],
            0
        );
        for _ in 0..2 {
            assert!(!s.record(Failure::Reset, now + Duration::from_secs(31), "test".into()));
        }
        assert!(s.record(Failure::Reset, now + Duration::from_secs(31), "test".into()));
    }
    #[test]
    fn core_dial_failures_are_upstream_failures() {
        for line in [
            "app/proxyman/outbound: failed to process outbound traffic > proxy/vless/outbound: failed to find an available destination > common/retry: [dial tcp 192.0.2.1:443: connect: connection refused]",
            "ERROR connection: open connection to example.com:443 using outbound/hysteria2[proxy]: sendmsg: connection refused",
        ] {
            assert_eq!(Failure::classify(line), Some(Failure::Unreachable));
        }
        assert!(Failure::Unreachable.upstream());
    }
    #[test]
    fn secondary_errors_are_not_counted_as_new_upstream_failures() {
        let mut s = TrafficErrors::default();
        let now = Instant::now();
        for _ in 0..20 {
            assert!(!s.record(Failure::UdpClosed, now, "test".into()));
            assert!(!s.record(Failure::ClientClosed, now, "test".into()));
        }
        assert_eq!(s.snapshot(now)["recentUpstreamFailures"], 0);
        assert_eq!(
            Failure::classify(
                "connection ends > websocket: close 1006 (abnormal closure): unexpected EOF"
            ),
            Some(Failure::WebSocket)
        );
        assert_eq!(Failure::classify("websocket: creating connection"), None);
    }
}

#[cfg(test)]
mod auth_heuristic_tests {
    use super::Failure;
    #[test]
    fn auth_rejection_matches_only_specific_phrases() {
        assert!(Failure::auth_rejection(
            "proxy/vless/inbound: invalid request user id: invalid user"
        ));
        assert!(Failure::auth_rejection("Authentication failed for user"));
        assert!(!Failure::auth_rejection(
            "connection ends > proxy/vless/outbound: failed to process outbound traffic > EOF"
        ));
        assert!(!Failure::auth_rejection("connection reset by peer"));
        assert!(!Failure::auth_rejection("websocket: close 1006"));
    }
}
