//! When to test a connection, and what a result means. No network here.

/// What an exit-IP lookup outcome means for the connection.
///
/// The lookup endpoints (ipify / Cloudflare trace) being unreachable
/// is not proof the tunnel leaks: when HTTPS through the tunnel,
/// owned-route and DNS checks pass, the connection proceeds in a
/// clearly-logged "exit IP unverified" state (unless the strict
/// `require-exit-ip` setting is on). A lookup that *succeeds* with a
/// mismatched address is a different signal entirely and always
/// fails via [`matching_exit`]; this decision only covers lookup
/// failure. It never claims verification that did not happen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitIpDecision {
    /// Lookup succeeded; caller still compares addresses.
    Verified,
    /// Lookup failed but the other checks pass and strict mode is
    /// off: proceed, logged and reported as unverified.
    UnverifiedProceed,
    /// Lookup failed and either strict mode is on or a prerequisite
    /// check failed: do not connect on this evidence.
    Fail,
}
pub fn exit_ip_decision(
    lookup_ok: bool,
    require_exit_ip: bool,
    https_ok: bool,
    routes_ok: bool,
    dns_ok: bool,
) -> ExitIpDecision {
    if lookup_ok {
        return ExitIpDecision::Verified;
    }
    if require_exit_ip || !https_ok || !routes_ok || !dns_ok {
        return ExitIpDecision::Fail;
    }
    ExitIpDecision::UnverifiedProceed
}

/// Routine health probe planning (Phase 2 item 2.4).
///
/// In SSH mode the routine cycle is an SSH-level liveness ping
/// (keepalive global request, no channel, no third party) plus the
/// download-bytes gate in the monitor. Third-party HTTPS through
/// the tunnel still runs at startup/reconnect (attempt verification)
/// and every [`HTTPS_PROBE_EVERY_N_CYCLES`] routine cycles, and on
/// the cycle after any failure (suspect mode), so forwarding/DNS
/// breakage that SSH ping cannot see is still caught — at most
/// N healthy cycles later, immediately once anything looks wrong.
///
/// Capability learning: the first cycle runs HTTPS + ping together.
/// If ping fails while HTTPS passes, the server evidently does not
/// answer keepalive global requests; ping mode is disabled for the
/// session and HTTPS runs every cycle as before. A blackholed
/// tunnel fails both, so detection timing is unchanged (see
/// PHASE2-NOTES for the timing table).
pub const HTTPS_PROBE_EVERY_N_CYCLES: u64 = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbePlan {
    pub https: bool,
    pub ssh_ping: bool,
}

#[derive(Debug, Clone)]
pub struct ProbePlanner {
    ssh_mode: bool,
    cycle: u64,
    ping_supported: Option<bool>,
    last_failed: bool,
}
impl ProbePlanner {
    pub fn new(ssh_mode: bool) -> Self {
        Self {
            ssh_mode,
            cycle: 0,
            ping_supported: None,
            last_failed: false,
        }
    }
    pub fn plan(&self) -> ProbePlan {
        if !self.ssh_mode || self.ping_supported == Some(false) {
            return ProbePlan {
                https: true,
                ssh_ping: false,
            };
        }
        ProbePlan {
            https: self.ping_supported.is_none()
                || self.last_failed
                || self.cycle.is_multiple_of(HTTPS_PROBE_EVERY_N_CYCLES),
            ssh_ping: true,
        }
    }
    /// Record a finished cycle. `ping_ok` is None when no ping ran.
    pub fn record(&mut self, ping_ok: Option<bool>, https_ok: Option<bool>, overall_ok: bool) {
        match (ping_ok, https_ok) {
            // HTTPS passing while ping fails proves the tunnel is
            // alive but keepalive replies are not coming (server
            // ignores them, or stopped answering): fall back to
            // HTTPS every cycle rather than counting false failures.
            (Some(false), Some(true)) => self.ping_supported = Some(false),
            (Some(true), _) if self.ping_supported.is_none() => self.ping_supported = Some(true),
            _ => {}
        }
        self.last_failed = !overall_ok;
        self.cycle += 1;
    }
    #[cfg(test)]
    pub fn ping_supported(&self) -> Option<bool> {
        self.ping_supported
    }
}

/// Decides when a networking core needs an active check. An external core
/// keeps running, and answers its local port, whether or not the server is
/// reachable, so its health needs evidence. Received data is the best
/// evidence and costs nothing; a request is only sent without it.
#[derive(Debug, Default)]
pub struct CoreEvidence {
    last: Option<(u64, u64)>,
    verified: bool,
    quiet_cycles: u32,
}
#[derive(Debug, PartialEq, Eq)]
pub enum CoreCheck {
    /// Data arrived since the last cycle: the tunnel works.
    Proven,
    /// Idle and verified before: leave it alone.
    Quiet,
    /// No proof: send one small request through the tunnel.
    Test,
}
/// An idle, verified tunnel is tested again after this many 30s cycles.
pub const QUIET_CYCLES: u32 = 4;
impl CoreEvidence {
    /// `traffic` is the cumulative (upload, download) byte count, or None
    /// when the core provides no counters. `suspect`: the core reported
    /// failures to reach the server.
    pub fn next(&mut self, traffic: Option<(u64, u64)>, suspect: bool) -> CoreCheck {
        let previous = std::mem::replace(&mut self.last, traffic);
        if let (Some((_, before)), Some((_, now))) = (previous, traffic)
            && now > before
        {
            self.quiet_cycles = 0;
            self.verified = true;
            return CoreCheck::Proven;
        }
        // Data went out and nothing came back: suspicious, test now.
        let unanswered = suspect
            || match (previous, traffic) {
                (Some((before, _)), Some((now, _))) => now > before,
                _ => false,
            };
        self.quiet_cycles += 1;
        if self.verified && !unanswered && self.quiet_cycles < QUIET_CYCLES {
            return CoreCheck::Quiet;
        }
        self.quiet_cycles = 0;
        CoreCheck::Test
    }
    pub fn tested(&mut self, passed: bool) {
        self.verified = passed;
    }
}
