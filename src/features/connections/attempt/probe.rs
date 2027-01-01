//! The routine check of a running connection.
//!
//! By default it asks no website: an SSH server answers a ping, and a proxy
//! core is tested only when its own traffic does not already prove it works.

use super::{Request, Rules};
use crate::features::connections::health::{
    CoreCheck, CoreEvidence, LivenessConfirmedDegraded, ProbeOutcome, ProbePlan, ProbePlanner,
    light_check, routine_probe_cycle, verify_policy_routes, verify_system_dns, verify_with_timeout,
};
use crate::features::connections::status::Reporter;
use crate::transport::SshPool;
use anyhow::{Context, Result};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const NO_PING_REPLY: &str = "SSH liveness probe failed (no keepalive reply)";

pub(super) struct Probe {
    pool: Option<Arc<SshPool>>,
    report: Reporter,
    port: u16,
    full_device: bool,
    split_policy: bool,
    require_exit_ip: bool,
    idle_check: bool,
    budget: Duration,
    endpoints: Vec<String>,
    /// False for a WireGuard server that carries only some addresses, which
    /// cannot be tested with a website.
    carries_internet: bool,
    device_ips: Vec<IpAddr>,
    excluded: Vec<String>,
    /// The server answered a ping before, so silence now means something.
    ping_seen: AtomicBool,
    planner: Mutex<ProbePlanner>,
    evidence: Mutex<CoreEvidence>,
}

impl Probe {
    pub fn new(request: &Request<'_>, rules: &Rules, pool: Option<Arc<SshPool>>) -> Self {
        let c = request.config;
        Self {
            report: request.report.clone(),
            port: c.socks_port(),
            full_device: c.tun(),
            split_policy: rules.split_policy,
            require_exit_ip: rules.require_exit_ip,
            idle_check: c.idle_check(),
            budget: c.health_probe_budget(),
            endpoints: c.probe_endpoints().unwrap_or_default(),
            carries_internet: c.mode() != "wireguard"
                || c.wireguard().is_ok_and(|config| config.carries_internet()),
            device_ips: rules.device_ips.clone(),
            excluded: request.excluded.to_vec(),
            ping_seen: AtomicBool::new(false),
            planner: Mutex::new(ProbePlanner::new(pool.is_some())),
            evidence: Mutex::default(),
            pool,
        }
    }

    pub async fn run(self: Arc<Self>) -> Result<ProbeOutcome> {
        if self.require_exit_ip {
            return self.strict().await;
        }
        if self.full_device {
            let routes = verify_policy_routes(&self.device_ips, &self.excluded);
            tokio::time::timeout(self.budget, routes)
                .await
                .context("route check timed out")??;
        }
        match &self.pool {
            Some(pool) => self.ping(pool).await,
            None if self.idle_check && self.carries_internet => self.test_core().await,
            None => Ok(ProbeOutcome::Unchanged),
        }
    }

    async fn ping(&self, pool: &SshPool) -> Result<ProbeOutcome> {
        let started = Instant::now();
        match pool.ping_live(self.budget).await {
            Ok(_) => {
                self.ping_seen.store(true, Ordering::Relaxed);
                Ok(ProbeOutcome::Healthy(Some(started.elapsed())))
            }
            Err(error) if self.ping_seen.load(Ordering::Relaxed) => {
                Err(error.context(NO_PING_REPLY))
            }
            Err(_) => Ok(ProbeOutcome::Healthy(None)),
        }
    }

    async fn test_core(&self) -> Result<ProbeOutcome> {
        let traffic = self.report.upload_bytes().zip(self.report.download_bytes());
        let suspect = self.report.take_upstream_suspect();
        let check = crate::runtime::lock_poison_tolerant(&self.evidence).next(traffic, suspect);
        match check {
            CoreCheck::Proven => return Ok(ProbeOutcome::Healthy(None)),
            CoreCheck::Quiet => return Ok(ProbeOutcome::Unchanged),
            CoreCheck::Test => {}
        }
        let started = Instant::now();
        let limit = self.budget.max(Duration::from_secs(8));
        let result = light_check(self.port, limit, &self.endpoints).await;
        crate::runtime::lock_poison_tolerant(&self.evidence).tested(result.is_ok());
        // A fresh handshake proves the server alive, so the fault is behind it.
        if let Err(error) = &result
            && self.report.handshake_after(started)
        {
            return Ok(ProbeOutcome::Degraded(
                format!("the WireGuard server answers, but websites do not: {error:#}"),
                None,
            ));
        }
        let exit = result.context(
            "no reply through the tunnel; the server may be down or blocking this connection",
        )?;
        self.report
            .record_exit_ips(exit.filter(IpAddr::is_ipv4), exit.filter(IpAddr::is_ipv6));
        Ok(ProbeOutcome::Healthy(Some(started.elapsed())))
    }

    /// With `-require-exit-ip`: HTTPS, system DNS and routes as well.
    async fn strict(self: Arc<Self>) -> Result<ProbeOutcome> {
        let plan = crate::runtime::lock_poison_tolerant(&self.planner).plan();
        let https = plan.https;
        let dns = self.full_device.then(|| verify_system_dns(self.budget));
        let routes = self.full_device.then(|| {
            let (ips, excluded) = (self.device_ips.clone(), self.excluded.clone());
            async move { verify_policy_routes(&ips, &excluded).await }
        });
        let leg = self.clone();
        let tunnel = async move { leg.tunnel_leg(plan).await };
        let outcome = routine_probe_cycle(self.budget, dns, tunnel, routes).await?;
        if matches!(outcome, ProbeOutcome::Healthy(_)) {
            self.report.event("INFO", "HEALTH", self.passed(https));
        }
        Ok(outcome)
    }

    fn passed(&self, https: bool) -> &'static str {
        match (self.split_policy, self.full_device, https) {
            (true, ..) => "Split-policy health passed: profile HTTPS, DNS and owned TUN routes",
            (_, true, true) => {
                "Health passed: HTTPS through tunnel, system DNS and owned TUN routes"
            }
            (_, true, false) => "Health passed: SSH liveness, system DNS and owned TUN routes",
            (_, false, true) => "Health passed: HTTPS through proxy",
            (_, false, false) => "Health passed: SSH liveness",
        }
    }

    /// SSH ping and HTTPS together. HTTPS passing while the ping fails
    /// teaches the planner that this server ignores pings. A ping that passes
    /// while HTTPS fails means the connection works but forwards badly; the
    /// monitor then waits a limited time before it restarts.
    async fn tunnel_leg(&self, plan: ProbePlan) -> Result<()> {
        let ping = async {
            match &self.pool {
                Some(pool) if plan.ssh_ping => Some(pool.ping_live(self.budget).await),
                _ => None,
            }
        };
        let https = async {
            if !plan.https {
                return None;
            }
            let report = Some(&self.report);
            let check = verify_with_timeout(Some(self.port), report, self.budget, &self.endpoints);
            Some(check.await.context("proxy health check failed"))
        };
        let (ping, https) = tokio::join!(ping, https);
        let ping_ok = ping.as_ref().map(Result::is_ok);
        let https_ok = https.as_ref().map(Result::is_ok);
        let passed = https_ok.or(ping_ok).unwrap_or(false);
        crate::runtime::lock_poison_tolerant(&self.planner).record(ping_ok, https_ok, passed);
        if passed {
            return Ok(());
        }
        match (ping, https) {
            (Some(Ok(_)), Some(Err(error))) => Err(anyhow::Error::new(LivenessConfirmedDegraded(
                format!("https leg failed while SSH liveness passed: {error:#}"),
            ))),
            (_, Some(Err(error))) => Err(error),
            (Some(Err(error)), _) => Err(error.context(NO_PING_REPLY)),
            _ => Err(anyhow::anyhow!("health probe failed")),
        }
    }
}
