//! One connection session: attempt, recover, attempt again.
//!
//! Owns what must survive a failed attempt: the held TUN, the resolved server
//! addresses, the certificate pin, the retry budget and the backup servers.

use super::attempt::{AttemptCancelled, Carried, Request, run_once};
use super::endpoint_latency::{order_backups, record_endpoint_latency};
use super::handover::{HandoverSlot, respond};
use super::preparation::{EndpointCache, prepare, refresh_held};
use super::server::Server;
use super::status::Reporter;
use super::target::ServerTarget;
use super::tun_hold::{StaleEndpoint, stale_endpoint};
use crate::config::Config;
use crate::domain::history::Happened;
use crate::domain::server_switch::{Ended, Next, ServerSwitch};
use crate::infrastructure::privileges::is_admin;
use crate::network::NetworkState;
use crate::recovery::{
    EndpointFailover, FailureCategory, NEAR_IMMEDIATE_RETRY, RetryPolicy, RetrySettings, permanent,
};
use crate::transport;
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{Notify, watch};
use tokio_util::sync::CancellationToken;

/// Bounded core-process restarts that do not consume the reconnect budget.
const CORE_RESTART_BUDGET: u32 = 2;
/// A connection that lasted this long was a good one.
const STABLE: Duration = Duration::from_secs(60);
const LIMIT_REACHED: &str = "Stopped: the reconnect attempt limit from Settings was reached";

/// Backups are looked up before the first attempt, but must not delay it much.
const BACKUP_LOOKUP: Duration = Duration::from_secs(3);

pub(super) async fn run(
    mut servers: Vec<Server>,
    cancel: CancellationToken,
    r: Reporter,
) -> Result<()> {
    let mut c = servers
        .first()
        .context("no server was given")?
        .config
        .clone();
    ensure!(
        !c.tun() || is_admin(),
        "full-device TUN requires the administrator helper"
    );
    // Before the first attempt: a sing-box left behind by a crash.
    if let Some(warning) = super::tun_ownership::sweep_orphan_tun(&r).await {
        r.update_recovery(|recovery| recovery["orphanTunWarning"] = json!(warning));
    }
    if c.tun() {
        start_dns_forwarder(&mut c, &cancel, &r).await;
    }
    servers[0].config = c.clone();
    let target = ServerTarget::from_config(&c)?;
    r.event(
        "INFO",
        "ROUTING",
        format!(
            "Device routing policy: {} rule(s), LAN bypass={}; {}",
            c.routing_rules()?.len(),
            c.boolean("bypass-lan"),
            if c.tun() {
                "active in full-device mode"
            } else {
                "inactive in proxy mode"
            }
        ),
    );
    let (_network_task, network) = crate::network::watch_network(&c, cancel.clone(), r.clone())?;
    let mut session = Orchestrator::new(servers, target, cancel, r, network)?;
    session.show_server();
    session.report.happened(Happened::Connecting);
    let result = session.run().await;
    session.report.failure_summary();
    session.report.flush_logs(Duration::from_secs(2));
    // No way out may leave a held TUN installed.
    if let Some(hold) = session.carried.tun_hold.take() {
        hold.teardown(&session.report).await?;
    }
    result
}

/// Asks two resolvers through the tunnel, because sing-box has no second one.
/// It lives as long as the session, so lookups fail fast during a reconnect.
async fn start_dns_forwarder(c: &mut Config, cancel: &CancellationToken, r: &Reporter) {
    let resolvers: Vec<IpAddr> = c
        .tun_dns_servers()
        .iter()
        .filter_map(|server| server.parse().ok())
        .collect();
    let started = super::dns_forwarder::start_dns_forwarder(
        c.socks_port(),
        resolvers,
        cancel.clone(),
        r.clone(),
    );
    match started.await {
        Ok(port) => {
            c.flags
                .insert("dns-forwarder-port".into(), port.to_string());
        }
        Err(error) => r.event(
            "WARN",
            "DNS",
            format!(
                "DNS forwarder unavailable ({error:#}); sing-box will use the primary resolver only"
            ),
        ),
    }
}

/// A finished attempt that must be followed by something.
struct Failure {
    error: anyhow::Error,
    category: FailureCategory,
    /// How long the connection had been up; zero when it never was.
    connected: Duration,
}

/// How to go on after a failure.
struct Retry {
    /// None: stop.
    delay: Option<Duration>,
    /// Waits set by the user follow a changed setting; special ones do not.
    adjustable: bool,
    gave_up: bool,
}

enum Wait {
    Retry,
    Stop,
    GaveUp,
}

struct Orchestrator {
    /// The device settings of the first server with the login of the current.
    config: Config,
    servers: Vec<Server>,
    switch: ServerSwitch,
    /// The server of `endpoint_cache`.
    serving: usize,
    /// Addresses of the servers that are not in use, looked up beforehand:
    /// a held TUN would catch the lookup.
    other_caches: Vec<Option<EndpointCache>>,
    target: ServerTarget,
    cancel: CancellationToken,
    report: Reporter,
    network: watch::Receiver<NetworkState>,
    /// The first address and its backups; empty when there is no choice.
    endpoints: Vec<(String, u16)>,
    failover: EndpointFailover,
    endpoint_cache: Option<EndpointCache>,
    /// Servers given as IP addresses never need a lookup.
    ip_endpoints: bool,
    /// The network for which the cached address was already tried.
    escape_tried_generation: Option<u64>,
    /// Certificate found by discovery, kept so reconnects skip it.
    cached_pin: Option<Option<String>>,
    /// The same for an unverified certificate, for this session only.
    compatibility_pin: Option<String>,
    pin_from_cache: bool,
    first_key: Arc<Mutex<Option<String>>>,
    carried: Carried,
    retries: RetryPolicy,
    core_restarts_left: u32,
    attempt: u64,
    retry_now: Arc<Notify>,
    retry_settings: watch::Receiver<Option<RetrySettings>>,
}

impl Orchestrator {
    fn new(
        servers: Vec<Server>,
        target: ServerTarget,
        cancel: CancellationToken,
        report: Reporter,
        network: watch::Receiver<NetworkState>,
    ) -> Result<Self> {
        let config = servers[0].config.clone();
        let mut endpoints = config.endpoints().unwrap_or_default();
        order_backups(&mut endpoints, &report);
        let (retry_now, retry_settings) = {
            let status = report.lock();
            (
                status.retry_requested.clone(),
                status.retry_settings.subscribe(),
            )
        };
        let mut retries = RetryPolicy::configured(config.retry_settings()?);
        if let Some(settings) = *retry_settings.borrow() {
            retries.apply(settings);
        }
        Ok(Self {
            failover: EndpointFailover::new(endpoints.len()),
            endpoints,
            endpoint_cache: None,
            ip_endpoints: only_addresses(&config)?,
            escape_tried_generation: None,
            cached_pin: None,
            compatibility_pin: None,
            pin_from_cache: false,
            first_key: remembered_key(&config),
            carried: Carried::default(),
            retries,
            core_restarts_left: CORE_RESTART_BUDGET,
            attempt: 0,
            retry_now,
            retry_settings,
            switch: ServerSwitch::new(servers.len()),
            serving: 0,
            other_caches: vec![None; servers.len()],
            servers,
            config,
            target,
            cancel,
            report,
            network,
        })
    }

    /// Returns Ok when the user disconnects, or the failure that ended it.
    async fn run(&mut self) -> Result<()> {
        loop {
            if !self.wait_for_network().await? || !self.refresh_addresses().await? {
                return Ok(());
            }
            let attempt_cancel = self.cancel.child_token();
            let started = Instant::now();
            let result = self.connect(&attempt_cancel).await;
            self.remember_setup_time();
            if self.cancel.is_cancelled() {
                return match result {
                    Err(e) if crate::recovery::category(&e) == FailureCategory::Cleanup => Err(e),
                    _ => Ok(()),
                };
            }
            let interrupted = attempt_cancel.is_cancelled();
            let error = match result {
                Err(error) if !interrupted || permanent(&error) => error,
                _ if interrupted => anyhow::Error::new(crate::network::NetworkChanged),
                _ => return Ok(()),
            };
            let failure = self.record_failure(error, started);
            let network_changed = failure.error.is::<crate::network::NetworkChanged>();
            if network_changed && !self.retries.exhausted() {
                // The streak of failures goes on: a network change is not a
                // successful connection, and starting again from the shortest
                // wait would flood the server on an unstable network.
                self.report.event("INFO", "RECONNECT", if self.carried.tun_hold.is_some() {
                    "Network recovery: TUN remains installed fail-closed; reconnecting with the cached endpoint"
                } else {
                    "Network recovery: previous attempt cleaned up; refreshing DNS and route exclusions"
                });
                continue;
            }
            self.judge_outage(&failure);
            let next = self.next_server(&failure);
            let retry = if let Some(next) = next {
                self.change_server(next).await?;
                Retry {
                    delay: Some(Duration::from_secs(1)),
                    adjustable: false,
                    gave_up: false,
                }
            } else {
                self.fail_over(&failure);
                self.plan_retry(&failure, network_changed)
            };
            let since = chrono::Utc::now();
            self.show_retry(&failure, &retry, since);
            let mut wait = match retry.delay {
                Some(delay) => {
                    self.wait_to_retry(delay, retry.adjustable, since, &attempt_cancel)
                        .await
                }
                None if retry.gave_up => Wait::GaveUp,
                None => return Err(failure.error),
            };
            if matches!(wait, Wait::GaveUp) && self.blocks_after_limit() {
                wait = self.stay_blocked().await;
            }
            match wait {
                Wait::Retry => {}
                Wait::Stop => return Ok(()),
                Wait::GaveUp => return Err(failure.error),
            }
        }
    }

    /// False when the user disconnected meanwhile.
    async fn wait_for_network(&mut self) -> Result<bool> {
        while !self.cancel.is_cancelled() && self.network.borrow().online == Some(false) {
            self.report.health(
                "offline",
                "Waiting for a physical network before reconnecting",
            );
            tokio::select! {
                _ = self.cancel.cancelled() => {}
                changed = self.network.changed() => {
                    changed.map_err(|_| anyhow::anyhow!("network monitor stopped"))?;
                }
            }
        }
        Ok(!self.cancel.is_cancelled())
    }

    /// After a network change the known server addresses may be wrong, but a
    /// held TUN catches the system's DNS. Linux looks names up past the TUN.
    /// Elsewhere the known address is tried first; only if that fails is the
    /// TUN removed for a new lookup, which is logged. False when cancelled.
    async fn refresh_addresses(&mut self) -> Result<bool> {
        let generation = self.network.borrow().generation;
        let r = &self.report;
        let Some(cache) = &mut self.endpoint_cache else {
            return Ok(true);
        };
        if cache.generation == generation {
            return Ok(true);
        }
        let action = stale_endpoint(
            self.carried.tun_hold.is_some(),
            self.ip_endpoints,
            super::held_lookup::SUPPORTED,
            self.escape_tried_generation == Some(generation),
        );
        match (action, &mut self.carried.tun_hold) {
            (StaleEndpoint::StillValid, _) => cache.generation = generation,
            (StaleEndpoint::LookUp, Some(hold)) => {
                let refreshed = tokio::select! {
                    _ = self.cancel.cancelled() => return Ok(false),
                    refreshed = refresh_held(cache, hold, &self.config, r) => refreshed,
                };
                match refreshed {
                    Ok(true) => cache.generation = generation,
                    Ok(false) => {}
                    Err(error) => r.event(
                        "WARN",
                        "RECONNECT",
                        format!("Could not refresh the server address: {error:#}; using the cached one, traffic stays blocked"),
                    ),
                }
            }
            (StaleEndpoint::LookUp, None) => {}
            (StaleEndpoint::TryCached, _) => {
                self.escape_tried_generation = Some(generation);
                r.event(
                    "WARN",
                    "RECONNECT",
                    "Network changed while TUN is held fail-closed; trying the cached upstream endpoint before re-resolving",
                );
            }
            (_, hold) => {
                self.endpoint_cache = None;
                if let Some(hold) = hold.take() {
                    r.event(
                        "WARN",
                        "RECONNECT",
                        "Cached upstream endpoint did not recover after the network change; removing TUN routes to re-resolve DNS (traffic is not tunnelled during this brief window)",
                    );
                    hold.teardown(r).await?;
                } else {
                    r.event(
                        "INFO",
                        "RECONNECT",
                        "Network changed; refreshing DNS and route exclusions",
                    );
                }
            }
        }
        Ok(true)
    }

    /// One whole attempt. Ok means it ended without a fault.
    async fn connect(&mut self, cancel: &CancellationToken) -> Result<()> {
        let handover = HandoverSlot::default();
        let (slot, token, report) = (handover.clone(), cancel.clone(), self.report.clone());
        let _network_guard = crate::network::interrupt_on_change(
            self.network.clone(),
            cancel.clone(),
            move |event| {
                let (slot, token, report) = (slot.clone(), token.clone(), report.clone());
                async move { respond(event, &slot, &token, &report).await }
            },
        );
        self.announce_attempt();
        self.carried.connected_for = Duration::ZERO;
        match self.try_connect(cancel, &handover).await {
            Err(error) if error.is::<AttemptCancelled>() => Ok(()),
            other => other,
        }
    }

    fn announce_attempt(&mut self) {
        self.attempt += 1;
        self.apply_mtu_suggestion();
        let (r, attempt, tun) = (&self.report, self.attempt, self.config.tun());
        r.set_attempt(attempt);
        r.state(if attempt == 1 {
            "connecting"
        } else {
            "reconnecting"
        });
        r.health("connecting", "");
        r.clear_exit_unverified();
        let device = if tun { "pending" } else { "not_applicable" };
        {
            let mut status = r.lock();
            if self.config.mode() == "ssh" {
                status.connection["sshAuthenticated"] = json!(false);
                status.connection["sshTrust"] = json!("pending");
            }
            status.checks = json!({
                "proxyHttps": "pending",
                "systemDns": device,
                "systemIpv4": device,
                "ipv6": "not_verified",
            });
        }
        r.update_recovery(|recovery| {
            recovery["attempt"] = json!(attempt);
            recovery["attemptStartedAt"] = json!(chrono::Utc::now().to_rfc3339());
            recovery["gaveUp"] = json!(false);
            recovery["nextRetryAt"] = Value::Null;
            show_budget(recovery, &self.retries);
        });
        let ServerTarget {
            host,
            port,
            sni,
            trust,
            ..
        } = &self.target;
        r.event(
            "INFO",
            "CONNECT",
            format!("Attempt {attempt}; server={host}:{port}; SNI={sni}; certificate mode={trust}"),
        );
        // Without addresses yet, only the internet can be tested.
        r.outage_target(super::outage::Target::new(&self.config, *port));
    }

    /// Optional: after repeated stalls of large transfers, use a smaller
    /// packet size from the next attempt. Never during a connection.
    fn apply_mtu_suggestion(&mut self) {
        let Some((mtu, true)) = self.report.mtu_suggestion() else {
            return;
        };
        if self.config.number("tun-mtu", 1500).unwrap_or(1500) <= mtu {
            return;
        }
        self.config.flags.insert("tun-mtu".into(), mtu.to_string());
        self.report.mtu_applied(mtu);
        self.report.event(
            "WARN",
            "TUN",
            format!("mtu-auto-apply: using tun-mtu {mtu} from this reconnect after repeated large-transfer stalls"),
        );
    }

    async fn try_connect(
        &mut self,
        cancel: &CancellationToken,
        handover: &HandoverSlot,
    ) -> Result<()> {
        let excluded = self.resolve_addresses(cancel).await?;
        let target = super::outage::Target::new(&self.config, self.target.port);
        self.report.outage_target(target);
        let pin = self.certificate_pin(cancel).await?;
        let request = Request {
            config: &self.config,
            excluded: &excluded,
            pin: pin.as_deref(),
            endpoint_key: &self.target.key(),
            cancel: cancel.clone(),
            user_cancel: self.cancel.clone(),
            report: self.report.clone(),
            first_key: self.first_key.clone(),
            handover,
            refusal_is_final: self.switch.refusal_is_final(),
        };
        run_once(&request, &mut self.carried).await
    }

    /// Sets the address to dial and returns what must not enter the TUN.
    async fn resolve_addresses(&mut self, cancel: &CancellationToken) -> Result<Vec<String>> {
        let current = self.failover.current();
        if let Some(cache) = &self.endpoint_cache {
            // Another address each time, so a dead one cannot trap every
            // attempt. All of them are already excluded from the TUN.
            cache.apply_for_endpoint(&mut self.config, current, self.attempt - 1);
            self.report.event(
                "INFO",
                "DNS",
                "Using cached upstream endpoint and route exclusions from the previous attempt",
            );
            return Ok(cache.excluded.clone());
        }
        let generation = self.network.borrow().generation;
        let device = self.config.clone();
        let backups = prepare_backups(
            &self.servers,
            self.switch.current(),
            &device,
            &self.report,
            generation,
        );
        let chosen = prepare(
            &mut self.config,
            &self.report,
            generation,
            &self.endpoints,
            current,
        );
        let lookup = async {
            let (chosen, backups) = tokio::join!(chosen, backups);
            chosen.map(|cache| (cache, backups))
        };
        let cache = tokio::select! {
            _ = cancel.cancelled() => Err(anyhow::Error::new(AttemptCancelled)),
            cache = self.report.stage("DNS preparation", lookup) => {
                cache.context("upstream DNS preparation failed")
            }
        }?;
        let (mut cache, mut others) = cache;
        // One list for all servers, so the TUN need not change with them.
        for other in others.iter().flatten() {
            cache.excluded.extend(other.excluded.iter().cloned());
        }
        cache.excluded.sort();
        cache.excluded.dedup();
        for other in others.iter_mut().flatten() {
            other.excluded = cache.excluded.clone();
        }
        let excluded = cache.excluded.clone();
        self.endpoint_cache = Some(cache);
        self.other_caches = others;
        Ok(excluded)
    }

    async fn certificate_pin(&mut self, cancel: &CancellationToken) -> Result<Option<String>> {
        let unverified = self.target.trust == "insecure";
        self.pin_from_cache = false;
        if unverified && self.compatibility_pin.is_some() {
            return Ok(self.compatibility_pin.clone());
        }
        if !unverified && let Some(pin) = &self.cached_pin {
            self.pin_from_cache = true;
            return Ok(pin.clone());
        }
        let discovery = async {
            let search = transport::resolve_pin_candidates(
                &self.target.host,
                self.target.port,
                self.config.get("dial-addresses", ""),
                &self.target.sni,
                &self.target.trust,
                &self.target.ca,
                self.config.get("tls-version", "auto"),
            );
            tokio::time::timeout(Duration::from_secs(45), search)
                .await
                .map_err(|_| {
                    anyhow::anyhow!("TLS discovery timed out after 45s")
                        .context(FailureCategory::Connectivity)
                })?
        };
        let pin = tokio::select! {
            _ = cancel.cancelled() => Err(anyhow::Error::new(AttemptCancelled)),
            pin = self.report.stage("TLS discovery", discovery) => {
                pin.context("TLS certificate discovery/verification failed")
            }
        }?;
        if unverified {
            self.compatibility_pin = pin.clone();
        } else {
            self.cached_pin = Some(pin.clone());
        }
        Ok(pin)
    }

    /// Notes how fast this address connected, to order backups next time.
    fn remember_setup_time(&self) {
        if self.carried.connected_for.is_zero() || self.endpoints.len() < 2 {
            return;
        }
        let ms = self.report.lock().recovery["startupMs"]
            .as_u64()
            .unwrap_or_default();
        let (host, port) = (&self.target.host, self.target.port);
        if ms == 0 || !self.endpoints.contains(&(host.clone(), port)) {
            return;
        }
        record_endpoint_latency(host, port, ms);
        self.report.event(
            "INFO",
            "CONNECT",
            format!("Recorded endpoint setup time for {host}:{port}: {ms}ms (orders backup endpoints next session)"),
        );
    }

    fn record_failure(&mut self, error: anyhow::Error, started: Instant) -> Failure {
        let connected = self.carried.connected_for;
        let category = crate::recovery::category(&error);
        if connected >= STABLE {
            self.core_restarts_left = CORE_RESTART_BUDGET;
            self.switch.connected();
        }
        self.report.health("degraded", &error.to_string());
        self.report.happened(if connected.is_zero() {
            Happened::AttemptFailed(category)
        } else {
            Happened::Lost(category)
        });
        self.report.event_failure(
            "CONNECT",
            category,
            format!(
                "Attempt {} failed after {}ms; connected={}ms: {error:#}",
                self.attempt,
                started.elapsed().as_millis(),
                connected.as_millis()
            ),
        );
        // Settings saved while this attempt was running.
        if self.retry_settings.has_changed().unwrap_or(false)
            && let Some(settings) = *self.retry_settings.borrow_and_update()
        {
            self.retries.apply(settings);
        }
        self.retries
            .count_attempt(connected, error.is::<crate::network::NetworkChanged>());
        Failure {
            error,
            category,
            connected,
        }
    }

    fn judge_outage(&self, failure: &Failure) {
        if matches!(
            failure.category,
            FailureCategory::Connectivity | FailureCategory::Dns
        ) {
            self.report.check_outage();
        } else {
            self.report.clear_outage();
        }
    }

    fn next_server(&mut self, failure: &Failure) -> Option<Next> {
        let ended = Ended {
            category: failure.category,
            permanent: permanent(&failure.error),
            internet_down: self.report.internet_down(),
            exhausted: self.retries.exhausted(),
        };
        self.switch.failed(&ended, Instant::now())
    }

    /// Goes on with another saved server. A held TUN stays, so nothing leaves
    /// the device unprotected in between.
    async fn change_server(&mut self, next: Next) -> Result<()> {
        let old = self.target.key();
        let config = self
            .config
            .with_server_of(&self.servers[next.server].config);
        self.target = ServerTarget::from_config(&config)?;
        self.report.event(
            "WARN",
            "SERVER",
            format!(
                "{old} stayed down; changing to server {} of {}: {}",
                next.server + 1,
                self.servers.len(),
                self.target.key()
            ),
        );
        self.endpoints = config.endpoints().unwrap_or_default();
        self.failover = EndpointFailover::new(self.endpoints.len());
        self.ip_endpoints = only_addresses(&config)?;
        self.first_key = remembered_key(&config);
        self.cached_pin = None;
        self.compatibility_pin = None;
        self.carried.cached_exit = None;
        if next.fresh {
            self.retries.new_server();
        }
        let os = std::env::consts::OS;
        let same_tun = crate::core::tun_config(&self.config, &[], os)?
            == crate::core::tun_config(&config, &[], os)?;
        self.config = config;
        self.change_addresses(next.server).await?;
        if !same_tun && let Some(hold) = self.carried.tun_hold.take() {
            // The new one starts before the server is contacted.
            self.report.event(
                "WARN",
                "SERVER",
                "This server needs other full-device settings; the virtual network card is replaced (traffic is not tunnelled for a moment)",
            );
            self.config
                .flags
                .insert("pre-tun-kill-switch".into(), "true".into());
            hold.teardown(&self.report).await?;
        }
        self.show_server();
        self.report.happened(Happened::ServerChanged);
        Ok(())
    }

    async fn change_addresses(&mut self, server: usize) -> Result<()> {
        let old = self.endpoint_cache.take();
        let mut new = self.other_caches[server].take();
        if let (Some(old), Some(new)) = (&old, &mut new) {
            new.excluded.extend(old.excluded.iter().cloned());
            new.excluded.sort();
            new.excluded.dedup();
            if let Some(hold) = &mut self.carried.tun_hold {
                hold.allow_upstreams(new.excluded.clone()).await?;
            }
        }
        self.other_caches[self.serving] = old;
        self.serving = server;
        self.endpoint_cache = new;
        Ok(())
    }

    /// Tells the window which saved server is in use.
    fn show_server(&self) {
        self.target.show(&self.config, &self.report);
        let current = self.switch.current();
        let server = &self.servers[current];
        let mut status = self.report.lock();
        status.connection["chosenId"] = json!(self.servers[0].id);
        status.connection["profileId"] = json!(server.id);
        status.connection["profileName"] = json!(server.name);
        status.connection["backup"] = json!(current > 0);
        status.connection["backups"] = json!(self.servers.len() - 1);
    }

    fn blocks_after_limit(&self) -> bool {
        self.config.get("after-retry-limit", "release") == "block"
            && self.carried.tun_hold.is_some()
    }

    /// The attempts are used up and the user wants no unprotected traffic:
    /// keep the TUN until they try again or disconnect.
    async fn stay_blocked(&mut self) -> Wait {
        let r = self.report.clone();
        r.health("blocked", "Internet traffic stays blocked");
        r.happened(Happened::Blocked);
        r.update_recovery(|recovery| recovery["trafficBlocked"] = json!(true));
        r.event(
            "WARN",
            "RECONNECT",
            "Traffic stays blocked as chosen in Settings; try again or disconnect",
        );
        let wait = loop {
            tokio::select! {
                _ = self.cancel.cancelled() => break Wait::Stop,
                _ = self.retry_now.notified() => break Wait::Retry,
                _ = tokio::time::sleep(Duration::from_secs(5)) => {}
            }
            let died = self
                .carried
                .tun_hold
                .as_mut()
                .and_then(|hold| hold.dead_reason());
            if let Some(reason) = died {
                r.event(
                    "ERROR",
                    "RECONNECT",
                    format!("Traffic is no longer blocked: {reason}"),
                );
                break Wait::GaveUp;
            }
        };
        r.update_recovery(|recovery| recovery["trafficBlocked"] = json!(false));
        self.retries.new_server();
        wait
    }

    /// Changes to the next address after a connection fault. Rejected logins,
    /// keys, certificates and wrong settings never do.
    fn fail_over(&mut self, failure: &Failure) {
        let now = Instant::now();
        if !failure.connected.is_zero() {
            self.failover.connected(now);
        }
        // A server that answers but does not forward usefully counts as
        // failed even after a long connection.
        let connected = if crate::recovery::degraded_escalation(&failure.error) {
            Duration::ZERO
        } else {
            failure.connected
        };
        let next =
            self.failover
                .failed(failure.category, permanent(&failure.error), connected, now);
        let Some((index, (host, port))) =
            next.and_then(|index| Some((index, self.endpoints.get(index)?.clone())))
        else {
            return;
        };
        self.report.event(
            "WARN",
            "CONNECT",
            format!(
                "Endpoint failover: rotating from {} to {host}:{port} after transport failure (endpoint {}/{})",
                self.target.key(),
                index + 1,
                self.endpoints.len()
            ),
        );
        self.target
            .rotate(&mut self.config, host, port, &self.report);
        // Certificate and exit belong to one address. The SSH key does not:
        // a backup that shows another key is refused.
        self.cached_pin = None;
        self.compatibility_pin = None;
        self.carried.cached_exit = None;
    }

    fn plan_retry(&mut self, failure: &Failure, network_changed: bool) -> Retry {
        let Failure {
            error,
            category,
            connected,
        } = failure;
        let soon = if *connected >= STABLE {
            NEAR_IMMEDIATE_RETRY
        } else {
            Duration::from_secs(2)
        };
        let fatal = permanent(error);
        // The server may have a new certificate. Look once more, with full
        // verification; a mismatch on the newly found one still stops.
        let rediscover = fatal
            && *category == FailureCategory::Identity
            && self.pin_from_cache
            && self.target.trust == "auto";
        let restart_core = !network_changed
            && !fatal
            && crate::recovery::core_restart_eligible(*category)
            && self.core_restarts_left > 0;
        let delay = if rediscover {
            self.cached_pin = None;
            self.report.event(
                "WARN",
                "TLS",
                "Cached certificate pin no longer matches; discarding it and rediscovering with verification against the real hostname",
            );
            Some(soon)
        } else if fatal {
            None
        } else if restart_core {
            self.core_restarts_left -= 1;
            self.report.event(
                "WARN",
                "RECONNECT",
                format!(
                    "Core process failure; restarting without consuming the retry budget ({} core restart(s) left)",
                    self.core_restarts_left
                ),
            );
            Some(soon)
        } else if crate::recovery::server_closed_during_kex(error) {
            // Probably a login limit: wait longer instead of hammering.
            Some(
                self.retries
                    .failed_kex_disconnect(*connected, rand::random::<f64>()),
            )
        } else {
            self.retries.note_non_kex_outcome();
            self.retries.failed(*connected, rand::random::<f64>())
        };
        // The user's attempt limit. Stopping removes a held TUN, so the
        // device returns to its normal connection.
        let gave_up = delay.is_some() && self.retries.exhausted();
        self.forget_addresses_when_slow();
        Retry {
            delay: delay.filter(|_| !gave_up),
            adjustable: !restart_core && !rediscover,
            gave_up,
        }
    }

    /// After many failures the server may have moved, so look it up again.
    /// Not with a held TUN, which would catch the lookup.
    fn forget_addresses_when_slow(&mut self) {
        if self.retries.is_slow()
            && self.carried.tun_hold.is_none()
            && self.endpoint_cache.take().is_some()
        {
            self.report.event(
                "INFO",
                "RECONNECT",
                "Slow-retry mode: endpoint cache cleared so the next attempt re-resolves DNS",
            );
        }
    }

    fn show_retry(&self, failure: &Failure, retry: &Retry, since: chrono::DateTime<chrono::Utc>) {
        let (r, error, category) = (&self.report, &failure.error, failure.category);
        let reason: String = r.clean(&format!("{error:#}")).chars().take(4000).collect();
        r.update_recovery(|recovery| {
            recovery["lastFailure"] = json!({
                "reason": reason,
                "terminal": retry.delay.is_none(),
                "category": category,
                "errorCode": category.code(),
                "troubleshooting": crate::recovery::troubleshooting(category),
                "at": since.to_rfc3339(),
            });
            recovery["gaveUp"] = json!(retry.gave_up);
            show_budget(recovery, &self.retries);
            if recovery["recoveryStartedAt"].is_null() {
                recovery["recoveryStartedAt"] = json!(since.to_rfc3339());
            }
            recovery["waitStartedAt"] = json!(since.to_rfc3339());
            recovery["nextRetryAt"] = json!(retry.delay.map(|delay| retry_time(since, delay)));
        });
        let Some(delay) = retry.delay else {
            r.event(
                "ERROR",
                "RECONNECT",
                if retry.gave_up {
                    LIMIT_REACHED
                } else {
                    "Stopped: credentials, trust, permissions or configuration require attention"
                },
            );
            return;
        };
        r.event(
            "WARN",
            "RECONNECT",
            format!(
                "Retrying in {}ms; consecutive failures={}{}{}",
                delay.as_millis(),
                self.retries.failures(),
                if crate::recovery::server_closed_during_kex(error) {
                    " (the server refused during key exchange, possibly a login limit)"
                } else {
                    ""
                },
                if self.retries.is_slow() {
                    " (still trying until the server answers; disconnect to stop)"
                } else {
                    ""
                }
            ),
        );
    }

    /// Waits for the next attempt. "Retry now" and a network change end it
    /// early, and changed settings apply at once.
    async fn wait_to_retry(
        &mut self,
        delay: Duration,
        adjustable: bool,
        since: chrono::DateTime<chrono::Utc>,
        network_changed: &CancellationToken,
    ) -> Wait {
        let waiting = tokio::time::Instant::now();
        let mut due = waiting + delay;
        loop {
            tokio::select! {
                _ = self.cancel.cancelled() => return Wait::Stop,
                _ = network_changed.cancelled() => return Wait::Retry,
                _ = self.retry_now.notified() => {
                    self.report.event("INFO", "RECONNECT", "Retrying now as requested");
                    return Wait::Retry;
                }
                _ = tokio::time::sleep_until(due) => return Wait::Retry,
                changed = self.retry_settings.changed() => {
                    let settings = *self.retry_settings.borrow_and_update();
                    let (Ok(()), Some(settings)) = (changed, settings) else {
                        continue;
                    };
                    self.retries.apply(settings);
                    let gave_up = self.retries.exhausted();
                    if adjustable {
                        due = waiting + self.retries.rescheduled(rand::random::<f64>());
                    }
                    self.report.update_recovery(|recovery| {
                        recovery["maxAttempts"] = json!(settings.max_attempts);
                        recovery["gaveUp"] = json!(gave_up);
                        recovery["nextRetryAt"] =
                            json!((!gave_up).then(|| retry_time(since, due - waiting)));
                    });
                    self.report.event(
                        "INFO",
                        "RECONNECT",
                        "Reconnect settings changed; applied to this connection",
                    );
                    if gave_up {
                        self.report.event("ERROR", "RECONNECT", LIMIT_REACHED);
                        return Wait::GaveUp;
                    }
                }
            }
        }
    }
}

fn only_addresses(config: &Config) -> Result<bool> {
    let servers = crate::network::targets(config)?;
    Ok(!servers.is_empty()
        && servers
            .iter()
            .all(|(host, _)| host.parse::<IpAddr>().is_ok()))
}

fn remembered_key(config: &Config) -> Arc<Mutex<Option<String>>> {
    let key = config.flags.get("ssh-remembered-key");
    Arc::new(Mutex::new(key.filter(|key| !key.is_empty()).cloned()))
}

/// Looks up the servers that are not in use. One that is not found in time
/// keeps an empty place.
async fn prepare_backups(
    servers: &[Server],
    current: usize,
    device: &Config,
    r: &Reporter,
    generation: u64,
) -> Vec<Option<EndpointCache>> {
    let mut lookups = tokio::task::JoinSet::new();
    for (index, server) in servers.iter().enumerate().filter(|(i, _)| *i != current) {
        let mut config = device.with_server_of(&server.config);
        let r = r.clone();
        lookups.spawn(async move {
            let endpoints = config.endpoints().unwrap_or_default();
            let lookup = prepare(&mut config, &r, generation, &endpoints, 0);
            let found = tokio::time::timeout(BACKUP_LOOKUP, lookup).await;
            (index, found.ok().and_then(Result::ok))
        });
    }
    let mut caches = vec![None; servers.len()];
    while let Some(Ok((index, cache))) = lookups.join_next().await {
        caches[index] = cache;
    }
    caches
}

fn show_budget(recovery: &mut Value, retries: &RetryPolicy) {
    recovery["consecutiveFailures"] = json!(retries.failures());
    recovery["slowRetry"] = json!(retries.is_slow());
    recovery["attemptsUsed"] = json!(retries.used());
    recovery["maxAttempts"] = json!(retries.settings().max_attempts);
}

fn retry_time(since: chrono::DateTime<chrono::Utc>, delay: Duration) -> String {
    (since + chrono::Duration::milliseconds(delay.as_millis() as i64)).to_rfc3339()
}
