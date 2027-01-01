//! Strict startup tests (`-require-exit-ip`): HTTPS through the proxy, and
//! the exit addresses that the whole device must show later.

use super::backend::Driver;
use super::{Attempt, cancelled, set_check};
use crate::features::connections::health::{
    CachedExit, ExitIpDecision, exit_ip, exit_ip_decision, exit_ip_family, startup_work,
    verify_with_timeout,
};
use crate::features::connections::status::Reporter;
use anyhow::Result;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Result of the background test of a cached exit: Some(true) confirmed,
/// Some(false) changed or failed.
pub(super) type BackgroundExit = Arc<Mutex<Option<bool>>>;

/// The addresses a website should see. None: not known, so not compared.
#[derive(Clone, Copy, Default)]
pub(super) struct ExpectedExit {
    pub v4: Option<IpAddr>,
    pub v6: Option<IpAddr>,
}

impl Attempt<'_> {
    /// Tests HTTPS through the proxy, then finds the expected exit.
    pub(super) async fn verify_proxy(
        &mut self,
        cached_exit: &mut Option<CachedExit>,
    ) -> Result<ExpectedExit> {
        if !self.rules.require_exit_ip {
            return Ok(ExpectedExit::default());
        }
        let (c, r) = (self.request.config, &self.request.report);
        let endpoints = c.probe_endpoints().unwrap_or_default();
        let backend = &mut self.backend;
        let passed = startup_work(
            self.request.cancel.clone(),
            || backend.check("verification"),
            r.stage(
                "Proxy verification",
                verify_with_timeout(
                    Some(c.socks_port()),
                    Some(r),
                    self.rules.health_timeout,
                    &endpoints,
                ),
            ),
        )
        .await?;
        if passed.is_none() {
            return cancelled();
        }
        self.verified = true;
        set_check(r, "proxyHttps", "passed");
        r.log("[+] HTTPS traffic verified through SOCKS");
        if !c.tun() || !self.rules.compare_exit {
            return Ok(ExpectedExit::default());
        }
        let fresh = cached_exit
            .as_ref()
            .filter(|cached| cached.usable_for(self.request.endpoint_key, Instant::now()));
        if let Some(cached) = fresh {
            return Ok(self.reuse_exit(cached));
        }
        let exit = self.look_up_exit().await?;
        if exit.v4.is_some() {
            *cached_exit = Some(CachedExit {
                endpoint: self.request.endpoint_key.to_string(),
                ipv4: exit.v4,
                ipv6: exit.v6,
                verified_at: Instant::now(),
            });
        }
        Ok(exit)
    }

    fn wants_ipv6_exit(&self) -> bool {
        !self.request.config.ipv4_only()
    }

    /// Reconnects to the same endpoint skip the slow proxy lookup. The system
    /// comparison still runs against the cached value, and the exit is not
    /// reported as verified until a background lookup confirms it.
    fn reuse_exit(&mut self, cached: &CachedExit) -> ExpectedExit {
        let r = &self.request.report;
        let expected = ExpectedExit {
            v4: cached.ipv4,
            v6: cached.ipv6.filter(|_| self.wants_ipv6_exit()),
        };
        self.exit_from_cache = true;
        r.event(
            "INFO",
            "TUN",
            "Reusing cached verified exit IP for this endpoint; system exit comparison still runs and a background proxy re-check will confirm it",
        );
        set_check(r, "systemIpv4", "cached_exit_verifying");
        self.jobs.spawn(confirm_cached_exit(
            r.clone(),
            self.background_exit.clone(),
            expected.v4,
            self.request.config.socks_port(),
            self.rules.health_timeout,
        ));
        expected
    }

    /// Looks up the IPv4 and IPv6 exits through the proxy at the same time.
    async fn look_up_exit(&mut self) -> Result<ExpectedExit> {
        let (c, r) = (self.request.config, &self.request.report);
        let (want_v6, timeout) = (self.wants_ipv6_exit(), self.rules.health_timeout);
        let port = Some(c.socks_port());
        let lookups = async {
            let v6 = async {
                if !want_v6 {
                    return None;
                }
                let limit = timeout.min(Duration::from_secs(10));
                Some(exit_ip_family(port, limit, true).await)
            };
            Ok::<_, anyhow::Error>(tokio::join!(exit_ip(port, timeout), v6))
        };
        let backend = &mut self.backend;
        let alive = || backend.check("exit verification");
        let (v4, v6) = match startup_work(self.request.cancel.clone(), alive, lookups).await {
            Ok(Some(pair)) => pair,
            Ok(None) => return cancelled(),
            Err(error) => (Err(error), None),
        };
        let v4 = match v4 {
            Ok(ip) => Some(ip),
            Err(error) => {
                let decision =
                    exit_ip_decision(false, self.rules.require_exit_ip, true, true, true);
                if decision != ExitIpDecision::UnverifiedProceed {
                    return Err(error
                        .context("could not determine proxy IPv4 exit (require-exit-ip is on)"));
                }
                r.event("WARN", "TUN", format!("Exit IP unverified: proxy exit lookup failed on both providers ({error:#}); HTTPS through the tunnel passed, and system DNS + owned-route checks must still pass in TUN readiness. The exit IP is NOT verified. Set -require-exit-ip to make this fatal."));
                r.record_exit_unverified();
                set_check(r, "systemIpv4", "unverified_exit_ip");
                None
            }
        };
        let v6 = match v6 {
            None => None,
            Some(Ok(ip)) => Some(ip),
            Some(Err(error)) => {
                r.event(
                    "WARN",
                    "TUN",
                    format!(
                        "Proxy IPv6 exit unavailable; IPv6 exit will not be verified: {error:#}"
                    ),
                );
                set_check(r, "ipv6", "proxy_unavailable");
                None
            }
        };
        Ok(ExpectedExit { v4, v6 })
    }
}

async fn confirm_cached_exit(
    report: Reporter,
    verdict: BackgroundExit,
    expected: Option<IpAddr>,
    port: u16,
    timeout: Duration,
) {
    let problem = match exit_ip(Some(port), timeout).await {
        Ok(actual) if Some(actual) == expected => {
            *crate::runtime::lock_poison_tolerant(&verdict) = Some(true);
            set_check(&report, "systemIpv4", "passed");
            report.event(
                "INFO",
                "TUN",
                format!("Background exit re-check confirmed cached exit {actual}"),
            );
            return;
        }
        Ok(actual) => {
            report.health(
                "degraded",
                "Connected; exit IP changed since verification and is unverified",
            );
            format!(
                "Background exit re-check mismatch: proxy exit {actual} differs from cached verified exit {}; exit IP is NOT verified and the cache is invalidated for the next attempt",
                expected.map(|ip| ip.to_string()).unwrap_or_default()
            )
        }
        Err(error) => format!(
            "Background exit re-check failed ({error:#}); exit IP is NOT verified (require-exit-ip is on: the next reconnect will verify in the foreground)"
        ),
    };
    *crate::runtime::lock_poison_tolerant(&verdict) = Some(false);
    report.record_exit_unverified();
    set_check(&report, "systemIpv4", "unverified_exit_ip");
    report.event("WARN", "TUN", problem);
}
