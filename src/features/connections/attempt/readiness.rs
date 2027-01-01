//! Full-device mode: is the TUN really carrying this computer's traffic?

use super::backend::Driver;
use super::tun_start::{discard_dead_hold, start_tun_core};
use super::verification::{BackgroundExit, ExpectedExit};
use super::{Attempt, Request, Rules, cancelled, set_check};
use crate::features::connections::health::{
    ExitIpDecision, exit_ip, exit_ip_decision, exit_ip_family, matching_exit, verify_policy_routes,
    verify_system_dns, wait_ready,
};
use crate::features::connections::tun_hold::TunHold;
use anyhow::{Result, ensure};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Routes need a moment to settle. A failed lookup counts only after this
/// time, and a mismatch is logged at most this often.
const SETTLE: Duration = Duration::from_secs(5);

impl Attempt<'_> {
    /// Starts the TUN if none runs yet, then waits until it carries traffic.
    pub(super) async fn route_device(
        &mut self,
        hold: &mut Option<TunHold>,
        expected: ExpectedExit,
    ) -> Result<()> {
        let request = self.request;
        let (c, r) = (request.config, &request.report);
        // The held TUN may have died while the server was being tested.
        discard_dead_hold(hold, r).await?;
        if hold.is_none() && self.tun.is_none() {
            self.start_tun(false).await?;
        } else {
            r.event("INFO", "TUN", if hold.is_some() {
                "Reusing held TUN from the previous attempt (routes stayed installed fail-closed during reconnect); re-verifying system routing"
            } else if c.boolean("pre-tun-kill-switch") {
                "Pre-TUN kill switch TUN already installed; verifying system routing now that the backend is verified"
            } else {
                "TUN started in parallel with verification; verifying system routing now that the backend is verified"
            });
        }
        let readiness = Readiness {
            request,
            rules: &self.rules,
            expected,
            exit_from_cache: self.exit_from_cache,
            background_exit: &self.background_exit,
            observed_interface: &self.observed_interface,
            checks: AtomicU32::new(0),
            last_mismatch: Mutex::new(None),
            first_lookup_failure: Mutex::new(None),
        };
        let (tun, backend) = (&mut self.tun, &mut self.backend);
        let ready = r
            .stage(
                "TUN interface and route readiness",
                wait_ready(
                    request.cancel.clone(),
                    Duration::from_secs(c.number("startup-timeout", 30)? as u64),
                    || {
                        if let Some(process) = tun.as_mut() {
                            process.check_running("TUN during startup")?;
                        }
                        if let Some(hold) = hold.as_mut() {
                            hold.check_running()?;
                        }
                        backend.check("TUN startup")
                    },
                    || readiness.check(),
                ),
            )
            .await?;
        if !ready {
            return cancelled();
        }
        r.log("[+] Full-device routing ready");
        Ok(())
    }

    /// Starts a new TUN for this attempt.
    pub(super) async fn start_tun(&mut self, kill_switch: bool) -> Result<()> {
        let request = self.request;
        self.tun = Some(tokio::select! {
            _ = request.cancel.cancelled() => cancelled(),
            started = start_tun_core(
                request.config,
                request.excluded,
                &self.rules.device,
                &request.report,
                &mut self.tun_log_jobs,
                kill_switch,
            ) => started,
        }?);
        Ok(())
    }
}

/// One readiness loop. `check` runs again until it passes or time is up.
struct Readiness<'a> {
    request: &'a Request<'a>,
    rules: &'a Rules,
    expected: ExpectedExit,
    exit_from_cache: bool,
    background_exit: &'a BackgroundExit,
    observed_interface: &'a Arc<Mutex<Option<String>>>,
    checks: AtomicU32,
    last_mismatch: Mutex<Option<Instant>>,
    first_lookup_failure: Mutex<Option<Instant>>,
}

impl Readiness<'_> {
    async fn check(&self) -> Result<bool> {
        let r = &self.request.report;
        let check = self.checks.fetch_add(1, Ordering::SeqCst) + 1;
        let Some(name) = crate::network::tun_interface_for(&self.rules.device_ips).await? else {
            return Ok(false);
        };
        *crate::runtime::lock_poison_tolerant(self.observed_interface) = Some(name);
        if self.rules.require_exit_ip {
            verify_system_dns(self.rules.health_timeout).await?;
            set_check(r, "systemDns", "passed");
        }
        verify_policy_routes(&self.rules.device_ips, self.request.excluded).await?;
        if self.rules.compare_exit {
            return self.compare_exits(check).await;
        }
        if self.rules.require_exit_ip {
            set_check(r, "systemIpv4", "policy_not_compared");
            r.event("INFO", "TUN", "Split routing policy verified: proxy HTTPS, system DNS and owned TUN routes checked; system exit may intentionally differ");
        } else {
            r.event("INFO", "TUN", "TUN interface and routes are installed");
        }
        Ok(true)
    }

    /// A failed lookup may be accepted as "not verified"; a different
    /// address never is.
    async fn compare_exits(&self, check: u32) -> Result<bool> {
        let r = &self.request.report;
        let Some(expected) = self.expected.v4 else {
            set_check(r, "systemIpv4", "unverified_exit_ip");
            r.event("WARN", "TUN", "System DNS and owned TUN routes verified; exit IP unverified (proxy exit lookup failed earlier) — full-device routing is NOT exit-verified");
            return Ok(true);
        };
        let actual = match exit_ip(None, self.rules.health_timeout).await {
            Ok(actual) => actual,
            Err(error) => return self.accept_failed_lookup(error),
        };
        if actual != expected {
            self.log_mismatch(check, actual, expected);
        }
        matching_exit(expected, actual)?;
        let confirmed =
            || *crate::runtime::lock_poison_tolerant(self.background_exit) == Some(true);
        if !self.exit_from_cache || confirmed() {
            set_check(r, "systemIpv4", "passed");
        }
        match self.expected.v6 {
            Some(expected) => self.compare_ipv6(check, actual, expected).await?,
            None => {
                r.record_exit_ips(Some(actual), None);
                r.event(
                    "INFO",
                    "TUN",
                    format!("System DNS works and IPv4 exit {actual} matches verified proxy exit"),
                );
            }
        }
        Ok(true)
    }

    fn may_proceed_unverified(&self) -> bool {
        exit_ip_decision(false, self.rules.require_exit_ip, true, true, true)
            == ExitIpDecision::UnverifiedProceed
    }

    fn accept_failed_lookup(&self, error: anyhow::Error) -> Result<bool> {
        if !self.may_proceed_unverified() {
            return Err(error);
        }
        let first = *crate::runtime::lock_poison_tolerant(&self.first_lookup_failure)
            .get_or_insert_with(Instant::now);
        if first.elapsed() < SETTLE {
            return Err(error.context("system exit lookup failing; retrying while routes settle"));
        }
        let r = &self.request.report;
        r.record_exit_unverified();
        set_check(r, "systemIpv4", "unverified_exit_ip");
        r.event("WARN", "TUN", format!("Exit IP unverified: system exit lookup failed on both providers for over 5s ({error:#}) while proxy HTTPS, system DNS and owned TUN routes pass. Proceeding WITHOUT exit verification; set -require-exit-ip to make this fatal."));
        Ok(true)
    }

    fn log_mismatch(&self, check: u32, actual: IpAddr, expected: IpAddr) {
        let mut last = crate::runtime::lock_poison_tolerant(&self.last_mismatch);
        if last.is_some_and(|at| at.elapsed() < SETTLE) {
            return;
        }
        *last = Some(Instant::now());
        self.request.report.event(
            "WARN",
            "TUN",
            format!(
                "TUN readiness check {check}: system IPv4 exit {actual} != proxy exit {expected}; routes may still be settling, retrying with a fresh connection"
            ),
        );
    }

    async fn compare_ipv6(&self, check: u32, ipv4: IpAddr, expected: IpAddr) -> Result<()> {
        let r = &self.request.report;
        match exit_ip_family(None, self.rules.health_timeout, true).await {
            Ok(actual) => {
                if actual != expected {
                    r.event(
                        "WARN",
                        "TUN",
                        format!(
                            "TUN readiness check {check}: system IPv6 exit {actual} != proxy exit {expected}; retrying with a fresh connection"
                        ),
                    );
                }
                ensure!(
                    actual == expected,
                    "system IPv6 exit {actual} differs from proxy exit {expected}; IPv6 routing is not verified"
                );
                set_check(r, "ipv6", "passed");
                r.record_exit_ips(Some(ipv4), Some(actual));
                r.event("INFO", "TUN", format!("System DNS works; IPv4 exit {ipv4} and IPv6 exit {actual} match the verified proxy exits"));
                Ok(())
            }
            Err(error) if self.may_proceed_unverified() => {
                r.record_exit_ips(Some(ipv4), None);
                r.record_exit_unverified();
                set_check(r, "ipv6", "unverified_exit_ip");
                r.event("WARN", "TUN", format!("IPv6 exit unverified: system IPv6 exit lookup failed ({error:#}) while IPv4 exit {ipv4} matches the verified proxy exit. Proceeding WITHOUT IPv6 exit verification; set -require-exit-ip to make this fatal."));
                Ok(())
            }
            Err(error) => Err(error.context("proxy has an IPv6 exit but the system IPv6 exit could not be determined; IPv6 capture is not verified")),
        }
    }
}
