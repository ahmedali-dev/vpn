//! The part of a connection that differs between protocols.
//!
//! A [`Driver`] opens the local SOCKS port and carries its traffic to the
//! server. Everything else in an attempt (TUN, checks, cleanup) is the same
//! for every protocol and only talks to this interface.

use super::silence::end_silence;
use super::stats::run_stats_poller;
use super::{CORE_STARTUP_RESTARTS, Request, cancelled};
use crate::core::{CoreProcess, find_core, xray_config_with_stats};
use crate::features::connections::core_logs::capture;
use crate::features::connections::forwarding::{ForwardTimeouts, Ipv6Access, socks_server};
use crate::features::connections::health::{
    core_socks_open, core_socks_ready, finish_core_logs, wait_ready, wake_tunnel,
};
use crate::features::connections::status::Reporter;
use crate::features::connections::upkeep::{Restore, Upkeep};
use crate::recovery::FailureCategory;
use crate::transport::{self, SshPool};
use anyhow::{Context, Result, ensure};
use serde_json::Value;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::task::JoinSet;

/// Set when a local listener dies; the monitor then ends the attempt.
pub(super) type ListenerError = Arc<Mutex<Option<String>>>;

/// What an attempt needs from a protocol.
pub(super) trait Driver {
    /// Connects and serves SOCKS on the port held by `listener`.
    /// Background work goes into `jobs`, which the attempt ends.
    async fn start(
        &mut self,
        request: &Request<'_>,
        listener: TcpListener,
        jobs: &mut JoinSet<()>,
        listener_error: &ListenerError,
    ) -> Result<()>;
    /// Fails when the connection is gone. `during` names the startup step.
    fn check(&mut self, during: &str) -> Result<()>;
    /// Like `check`, for a running connection that may repair itself.
    fn check_connected(&mut self) -> Result<()>;
    /// Ends the connection. Safe to call again.
    async fn stop(&mut self);
    /// Reads the last output of a stopped process.
    async fn finish_logs(&mut self, report: &Reporter);
}

/// The driver for the configured protocol.
pub(super) enum Backend {
    Ssh(SshDriver),
    Core(Box<CoreDriver>),
}

impl Backend {
    pub fn new(mode: &str) -> Self {
        if mode == "ssh" {
            Self::Ssh(SshDriver::default())
        } else {
            Self::Core(Box::default())
        }
    }

    /// SSH sessions, which can be pinged and replaced one by one.
    pub fn pool(&self) -> Option<&Arc<SshPool>> {
        match self {
            Self::Ssh(driver) => driver.pool.as_ref(),
            Self::Core(_) => None,
        }
    }
}

impl Driver for Backend {
    async fn start(
        &mut self,
        request: &Request<'_>,
        listener: TcpListener,
        jobs: &mut JoinSet<()>,
        listener_error: &ListenerError,
    ) -> Result<()> {
        match self {
            Self::Ssh(driver) => driver.start(request, listener, jobs, listener_error).await,
            Self::Core(driver) => driver.start(request, listener, jobs, listener_error).await,
        }
    }
    fn check(&mut self, during: &str) -> Result<()> {
        match self {
            Self::Ssh(driver) => driver.check(during),
            Self::Core(driver) => driver.check(during),
        }
    }
    fn check_connected(&mut self) -> Result<()> {
        match self {
            Self::Ssh(driver) => driver.check_connected(),
            Self::Core(driver) => driver.check_connected(),
        }
    }
    async fn stop(&mut self) {
        match self {
            Self::Ssh(driver) => driver.stop().await,
            Self::Core(driver) => driver.stop().await,
        }
    }
    async fn finish_logs(&mut self, report: &Reporter) {
        match self {
            Self::Ssh(driver) => driver.finish_logs(report).await,
            Self::Core(driver) => driver.finish_logs(report).await,
        }
    }
}

/// SSH over TLS: a pool of sessions served by our own SOCKS listener.
#[derive(Default)]
pub(super) struct SshDriver {
    pool: Option<Arc<SshPool>>,
    restore: Arc<Restore>,
}

impl Driver for SshDriver {
    async fn start(
        &mut self,
        request: &Request<'_>,
        listener: TcpListener,
        jobs: &mut JoinSet<()>,
        listener_error: &ListenerError,
    ) -> Result<()> {
        let (c, r, cancel) = (request.config, &request.report, &request.cancel);
        let first_key = &request.first_key;
        let pool = Arc::new(tokio::select! {
            _ = cancel.cancelled() => cancelled(),
            pool = r.stage(
                "SSH transport and authentication",
                transport::connect_ssh_pool_logged(c, request.pin, first_key.clone(), r.clone()),
            ) => pool,
        }?);
        self.pool = Some(pool.clone());
        r.login_pacer(|pacer| pacer.record(std::time::Instant::now()));
        let upkeep = Upkeep {
            pool: pool.clone(),
            config: c.clone(),
            pin: request.pin.map(str::to_owned),
            first_key: first_key.clone(),
            report: r.clone(),
            restore: self.restore.clone(),
            cancel: cancel.clone(),
        };
        jobs.spawn(upkeep.run());
        jobs.spawn(socks_server(
            listener,
            pool,
            c.number("max-conns", 2000)? as usize,
            Ipv6Access::new(
                c.boolean("ssh-ipv4-only"),
                transport::authority(c.get("H", ""), c.number("P", 0)? as u16),
            ),
            cancel.clone(),
            r.clone(),
            Duration::from_secs(c.number("ssh-channel-timeout", 30)? as u64),
            ForwardTimeouts {
                idle: c.conn_idle_timeout(),
                half_close: c.conn_half_close_timeout(),
            },
            listener_error.clone(),
            c.socks_early_reply(),
        ));
        Ok(())
    }

    fn check(&mut self, during: &str) -> Result<()> {
        if let Some(pool) = &self.pool {
            ensure!(!pool.is_closed(), "SSH session pool closed during {during}");
        }
        Ok(())
    }

    fn check_connected(&mut self) -> Result<()> {
        if let Some(pool) = &self.pool {
            ensure!(
                self.restore.allows(pool.is_closed()),
                "SSH session pool closed"
            );
        }
        Ok(())
    }

    async fn stop(&mut self) {
        if let Some(pool) = &self.pool {
            pool.disconnect_all().await;
        }
    }

    async fn finish_logs(&mut self, _: &Reporter) {}
}

/// Xray, V2Ray or sing-box as a separate process that serves SOCKS itself.
#[derive(Default)]
pub(super) struct CoreDriver {
    process: Option<CoreProcess>,
    log_jobs: JoinSet<()>,
}

/// Which program runs this profile, and where its counters are read.
struct CorePlan {
    binary: PathBuf,
    /// The user's own core config file; it keeps its own counters.
    custom: bool,
    sing_box: bool,
    stats_secret: String,
    /// Local relays for the WireGuard servers, when an SNI host is set.
    relays: Vec<String>,
}

impl CorePlan {
    fn new(request: &Request<'_>) -> Result<Self> {
        let c = request.config;
        let custom = !c.get("v2ray-config", "").is_empty();
        let sing_box = !custom && c.protocol()?.uses_sing_box();
        let binary = if sing_box {
            find_core(c.get("tun-binary", ""), &["sing-box"])?
        } else if c.mode() == "v2ray" {
            find_core(c.get("v2ray-binary", ""), &["v2ray", "xray"])?
        } else {
            find_core(c.get("v2ray-binary", ""), &["xray"])?
        };
        Ok(Self {
            binary,
            custom,
            sing_box,
            stats_secret: hex::encode(rand::random::<[u8; 16]>()),
            relays: vec![],
        })
    }

    /// A free loopback port for the counters of a generated config.
    fn stats_port(&self, r: &Reporter) -> Option<u16> {
        if self.custom {
            return None;
        }
        match std::net::TcpListener::bind(("127.0.0.1", 0)) {
            Ok(listener) => listener.local_addr().ok().map(|addr| addr.port()),
            Err(error) => {
                r.event("WARN", "CORE", format!("Could not allocate a loopback port for Xray stats ({error}); byte counters unavailable, health gate keeps previous behaviour"));
                None
            }
        }
    }

    fn config(&self, request: &Request<'_>, stats_port: Option<u16>) -> Result<Option<Value>> {
        if self.custom {
            return Ok(None);
        }
        let mut with_relays = request.config.clone();
        if !self.relays.is_empty() {
            let relays = self.relays.join(",");
            with_relays.flags.insert("peer-relays".into(), relays);
        }
        let c = &with_relays;
        let protocol = c.protocol()?;
        Ok(Some(if self.sing_box {
            let controller = stats_port.map(|port| crate::core::Controller {
                port,
                secret: self.stats_secret.clone(),
            });
            crate::core::sing_box_config(c, &protocol, controller.as_ref())
        } else {
            xray_config_with_stats(c, &protocol, request.pin, stats_port)
        }))
    }

    /// Puts a relay in front of every WireGuard server, which sends the SNI
    /// host before each handshake.
    async fn greet(&mut self, request: &Request<'_>, jobs: &mut JoinSet<()>) -> Result<()> {
        let c = request.config;
        let host = c.get("wg-sni", "");
        if c.mode() != "wireguard" || host.is_empty() {
            return Ok(());
        }
        let known: Vec<&str> = c.get("peer-addresses", "").split(',').collect();
        for (index, peer) in c.wireguard()?.peers.iter().enumerate() {
            let known = known.get(index).filter(|address| !address.is_empty());
            let name = known.copied().unwrap_or(&peer.host);
            let server = tokio::net::lookup_host((name, peer.port))
                .await?
                .next()
                .context("The WireGuard server has no address")?;
            let relay = transport::greet_before_handshakes(server, host.into(), jobs).await?;
            self.relays.push(relay.to_string());
        }
        let text = format!("Sending the SNI host {host} before each WireGuard handshake");
        request.report.event("INFO", "CORE", text);
        Ok(())
    }

    /// Feeds the real counters to the health rules and the speed display.
    fn poll_stats(
        self,
        port: Option<u16>,
        request: &Request<'_>,
        jobs: &mut JoinSet<()>,
    ) -> Result<()> {
        let (r, cancel) = (request.report.clone(), request.cancel.clone());
        let every = Duration::from_secs(1);
        if request.config.mode() == "wireguard"
            && let Some(target) = request.config.wireguard()?.example_target()
        {
            let socks = request.config.socks_port();
            jobs.spawn(end_silence(r.clone(), cancel.clone(), socks, target));
        }
        match port {
            Some(port) if self.sing_box => {
                let source = crate::core::SingBoxStatsSource::new(port, self.stats_secret)?;
                jobs.spawn(run_stats_poller(source, r, cancel, port, every));
            }
            Some(port) => {
                let source = crate::core::XrayStatsSource::new(port);
                jobs.spawn(run_stats_poller(source, r, cancel, port, every));
            }
            None if !self.custom => r.event("WARN", "CORE", "Xray stats not enabled (no API port); byte counters unavailable, load-aware health gate inactive in Xray mode"),
            None => {}
        }
        Ok(())
    }
}

fn log_core_options(request: &Request<'_>) {
    let o = request.config.xray_options();
    if !o.any() {
        return;
    }
    request.report.event(
        "INFO",
        "CORE",
        format!(
            "Xray options enabled: mux={} (concurrency {}), tcpFastOpen={}, tcpKeepAliveInterval={:?}, tcpMptcp={} (Linux only), tcpCongestion={} (Linux only), fragment={}, noise={}",
            o.mux,
            o.mux_concurrency,
            o.tcp_fast_open,
            o.tcp_keep_alive_interval,
            o.tcp_mptcp,
            if o.tcp_congestion.is_empty() { "default" } else { &o.tcp_congestion },
            o.fragment(),
            !o.noise.is_empty()
        ),
    );
}

impl CoreDriver {
    /// Starts the process once and waits until its SOCKS port answers.
    async fn launch(
        &mut self,
        request: &Request<'_>,
        plan: &CorePlan,
        stats_port: Option<u16>,
    ) -> Result<()> {
        let (c, r, cancel) = (request.config, &request.report, &request.cancel);
        let config = plan.config(request, stats_port)?;
        let mut process = tokio::select! {
            _ = cancel.cancelled() => cancelled(),
            process = r.stage(
                "Core startup",
                CoreProcess::start(
                    plan.binary.clone(),
                    config,
                    c.get("v2ray-config", ""),
                    plan.sing_box,
                ),
            ) => process,
        }?;
        r.event(
            "INFO",
            "CORE",
            format!("Started core; PID={:?}", process.pid()),
        );
        r.core_version("proxy", &process);
        capture(&mut process, r, &mut self.log_jobs, "CORE");
        self.process = Some(process);
        let port = c.socks_port();
        let limit = Duration::from_secs(c.number("startup-timeout", 30)? as u64);
        if c.mode() == "wireguard" {
            return self.await_handshake(request, limit).await;
        }
        let ready = wait_ready(
            cancel.clone(),
            limit,
            || self.check("startup"),
            || async move { Ok(core_socks_ready(port).await) },
        )
        .await?;
        if ready { Ok(()) } else { cancelled() }
    }

    /// A WireGuard server stays silent until something is sent, and a wrong
    /// key gets no answer at all. So "connected" waits for the handshake.
    async fn await_handshake(&mut self, request: &Request<'_>, limit: Duration) -> Result<()> {
        let (r, port) = (&request.report, request.config.socks_port());
        let target = request.config.wireguard()?.example_target();
        let target = target.context("This WireGuard profile has no AllowedIPs")?;
        let started = Instant::now();
        r.clear_handshake();
        let answered = || async {
            if r.handshake_after(started) {
                return Ok(true);
            }
            if core_socks_open(port).await {
                tokio::spawn(wake_tunnel(port, target));
            }
            tokio::time::sleep(Duration::from_millis(400)).await;
            Ok(r.handshake_after(started))
        };
        let ready = wait_ready(
            request.cancel.clone(),
            limit,
            || self.check("startup"),
            answered,
        )
        .await
        .map_err(|error| {
            if r.handshake_after(started) {
                return error;
            }
            error
                .context("The WireGuard server did not answer. Check the keys, the address and the port; some networks block WireGuard")
                .context(FailureCategory::Connectivity)
        })?;
        if ready { Ok(()) } else { cancelled() }
    }
}

impl Driver for CoreDriver {
    async fn start(
        &mut self,
        request: &Request<'_>,
        listener: TcpListener,
        jobs: &mut JoinSet<()>,
        _: &ListenerError,
    ) -> Result<()> {
        let r = &request.report;
        drop(listener);
        // Counters of an earlier core must not be shown as live.
        r.set_bytes_available(false);
        let mut plan = CorePlan::new(request)?;
        plan.greet(request, jobs).await?;
        log_core_options(request);
        // A core that dies during startup is restarted here a few times. A
        // rejected config is permanent and is not retried.
        let mut restarts = 0;
        loop {
            let stats_port = plan.stats_port(r);
            let Err(error) = self.launch(request, &plan, stats_port).await else {
                return plan.poll_stats(stats_port, request, jobs);
            };
            let died = self.process.is_some() && self.check("startup").is_err();
            if !died || restarts >= CORE_STARTUP_RESTARTS {
                return Err(error);
            }
            restarts += 1;
            r.event(
                "WARN",
                "CORE",
                format!(
                    "Core exited during startup; restarting in place ({restarts}/{CORE_STARTUP_RESTARTS}) without consuming the reconnect budget"
                ),
            );
            self.stop().await;
        }
    }

    fn check(&mut self, during: &str) -> Result<()> {
        match &mut self.process {
            Some(process) => process.check_running(&format!("core during {during}")),
            None => Ok(()),
        }
    }

    fn check_connected(&mut self) -> Result<()> {
        match &mut self.process {
            Some(process) => process.check_running("core"),
            None => Ok(()),
        }
    }

    async fn stop(&mut self) {
        if let Some(mut process) = self.process.take() {
            process.stop().await;
        }
    }

    async fn finish_logs(&mut self, report: &Reporter) {
        finish_core_logs(&mut self.log_jobs, report).await;
    }
}
