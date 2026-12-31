//! Connection retry orchestrator
//!
//! Coordinates attempts, recovery policy, network-change cancellation and transport/core selection.
//! Owns the fail-closed TUN hold, the resolved-endpoint cache and the TLS pin
//! cache across reconnects.

use super::attempt::AttemptCancelled;
use super::attempt::run_once;
use super::handover::{HandoverSlot, respond};
use super::health::CachedExit;
use super::preparation::EndpointCache;
use super::preparation::prepare;
use super::preparation::refresh_held;
use super::status::Reporter;
use super::tun_hold::{StaleEndpoint, TunHold, stale_endpoint};
use crate::config::Config;
use crate::infrastructure::privileges::is_admin;
use crate::recovery::FailureCategory;
use crate::recovery::RetryPolicy;
use crate::recovery::permanent;
use crate::transport;
use anyhow::Context;
use anyhow::Result;
use anyhow::ensure;
use serde_json::Value;
use serde_json::json;
use std::sync::Arc;
use std::sync::Mutex;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

/// Bounded core-process restarts that do not consume the reconnect budget.
const CORE_RESTART_BUDGET: u32 = 2;

/// Last successful transport-setup time per endpoint, kept in
/// process across connection sessions so backup ordering works
/// even when the profile database is unavailable (CLI runs,
/// locked DB). Seeded from, and written back to, `app_settings`
/// when the existing profile DB is present (see below).
static ENDPOINT_LATENCY_MS: std::sync::OnceLock<
    Mutex<std::collections::HashMap<(String, u16), u64>>,
> = std::sync::OnceLock::new();

fn endpoint_latency_memory() -> &'static Mutex<std::collections::HashMap<(String, u16), u64>> {
    ENDPOINT_LATENCY_MS.get_or_init(|| Mutex::new(std::collections::HashMap::new()))
}

/// `app_settings` key for one endpoint's setup latency. The
/// endpoint itself is hashed: profile args may be encrypted at
/// rest, and a plaintext server hostname in app_settings would
/// leak it outside that encryption. Only the latency (ms) is
/// stored as the value.
fn endpoint_latency_key(host: &str, port: u16) -> String {
    use sha2::Digest;
    format!(
        "endpoint_latency_ms.{}",
        hex::encode(sha2::Sha256::digest(format!("{host}:{port}").as_bytes()))
    )
}

/// Load persisted setup latencies for `endpoints` from the
/// profile DB at `path`. Best effort and read-only in effect:
/// a missing DB file is never created from the connection path
/// (the control service owns creating it, with its keyring and
/// permissions), and any error yields whatever was read so far.
fn load_endpoint_latencies(
    path: &std::path::Path,
    endpoints: &[(String, u16)],
) -> std::collections::HashMap<(String, u16), u64> {
    let mut out = std::collections::HashMap::new();
    if !path.exists() {
        return out;
    }
    let Ok(db) = rusqlite::Connection::open(path) else {
        return out;
    };
    let _ = db.busy_timeout(Duration::from_millis(500));
    for endpoint in endpoints {
        let value: Result<String, _> = db.query_row(
            "SELECT value FROM app_settings WHERE key=?",
            [endpoint_latency_key(&endpoint.0, endpoint.1)],
            |row| row.get(0),
        );
        if let Ok(raw) = value
            && let Ok(ms) = raw.parse::<u64>()
            && ms > 0
        {
            out.insert(endpoint.clone(), ms);
        }
    }
    out
}

/// Persist one endpoint's setup latency in `app_settings`.
/// Returns false (never errors) when the DB does not exist yet
/// or the write fails: ordering then relies on the in-process
/// memory above, and connecting must never fail over bookkeeping.
fn persist_endpoint_latency(path: &std::path::Path, host: &str, port: u16, ms: u64) -> bool {
    if ms == 0 || !path.exists() {
        return false;
    }
    let Ok(db) = rusqlite::Connection::open(path) else {
        return false;
    };
    let _ = db.busy_timeout(Duration::from_millis(500));
    db.execute(
        "INSERT INTO app_settings(key,value) VALUES(?,?) \
         ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        rusqlite::params![endpoint_latency_key(host, port), ms.to_string()],
    )
    .is_ok()
}

/// Known setup latencies for `endpoints`: persisted values from
/// previous app runs, overlaid with this process's fresher
/// in-memory records.
fn known_endpoint_latencies(
    endpoints: &[(String, u16)],
) -> std::collections::HashMap<(String, u16), u64> {
    let mut known = crate::store::Store::default_path()
        .map(|path| load_endpoint_latencies(&path, endpoints))
        .unwrap_or_default();
    if let Ok(memory) = endpoint_latency_memory().lock() {
        for endpoint in endpoints {
            if let Some(&ms) = memory.get(endpoint) {
                known.insert(endpoint.clone(), ms);
            }
        }
    }
    known
}

/// Record a successful attempt's transport-setup time for the
/// endpoint that served it, in memory and (best effort) in
/// `app_settings`, so the next session orders backups by it.
fn record_endpoint_latency(host: &str, port: u16, ms: u64) {
    if ms == 0 {
        return;
    }
    if let Ok(mut memory) = endpoint_latency_memory().lock() {
        memory.insert((host.to_string(), port), ms);
    }
    if let Ok(path) = crate::store::Store::default_path() {
        persist_endpoint_latency(&path, host, port, ms);
    }
}

pub(super) async fn run(mut c: Config, cancel: CancellationToken, r: Reporter) -> Result<()> {
    ensure!(
        !c.tun() || is_admin(),
        "full-device TUN requires the administrator helper"
    );
    // Orphan TUN recovery (L-2): before the first attempt, reclaim or warn
    // about a sing-box left behind by a crashed previous process. Earliest
    // safe point in the session; never kills on uncertain identity.
    if let Some(warning) = super::tun_ownership::sweep_orphan_tun(&r).await {
        let mut status = r.lock();
        if !status.recovery.is_object() {
            status.recovery = json!({});
        }
        status.recovery["orphanTunWarning"] = json!(warning);
    }
    // Session DNS forwarder (TUN only): races primary+secondary
    // resolvers through the tunnel; sing-box has no DNS failover.
    // Owned here so it survives reconnects and the fail-closed TUN
    // hold (queries then SERVFAIL fast instead of hanging 10s).
    if c.tun() {
        let resolvers: Vec<std::net::IpAddr> = c
            .tun_dns_servers()
            .iter()
            .filter_map(|s| s.parse().ok())
            .collect();
        match super::dns_forwarder::start_dns_forwarder(
            c.socks_port(),
            resolvers,
            cancel.clone(),
            r.clone(),
        )
        .await
        {
            Ok(port) => {
                c.flags
                    .insert("dns-forwarder-port".into(), port.to_string());
            }
            Err(error) => {
                r.event(
                    "WARN",
                    "DNS",
                    format!(
                        "DNS forwarder unavailable ({error:#}); sing-box will use the primary resolver only"
                    ),
                );
            }
        }
    }
    let (mut host, mut port, mut sni, setting, ca) = if c.mode() == "ssh" {
        (
            c.get("H", "").to_string(),
            c.number("P", 0)? as u16,
            if c.get("S", "").is_empty() {
                c.get("H", "")
            } else {
                c.get("S", "")
            }
            .to_string(),
            c.get("ssh-cert-sha256", "auto").to_string(),
            c.get("tls-ca", "").to_string(),
        )
    } else if c.get("v2ray-config", "").is_empty() {
        let p = c.protocol()?;
        let quic = p.is_quic();
        (
            p.address,
            p.port as u16,
            p.effective_sni,
            // QUIC servers have no TCP port to discover a certificate from;
            // sing-box verifies the certificate itself.
            if p.security == "tls" && !quic {
                c.get("v2ray-cert-sha256", "auto")
            } else {
                "none"
            }
            .into(),
            String::new(),
        )
    } else {
        (
            String::new(),
            0,
            String::new(),
            "none".into(),
            String::new(),
        )
    };
    r.lock().connection =
        json!({"server":transport::authority(&host,port),"sni":sni,"mode":c.mode()});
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
    {
        let mut status = r.lock();
        status.connection["sshHost"] = json!(if c.mode() == "ssh" { host.as_str() } else { "" });
        status.connection["sshPort"] = json!(port);
        status.connection["tlsTrust"] = json!(if !c.get("v2ray-config", "").is_empty() {
            "custom_config"
        } else if c.mode() != "ssh" && c.protocol().is_ok_and(|p| p.security == "none") {
            "not_enabled"
        } else if c.mode() != "ssh" && c.protocol().is_ok_and(|p| p.security == "reality") {
            "reality_key"
        } else if setting == "insecure" {
            "session_unverified"
        } else if setting == "auto" || setting == "none" {
            "certificate_verified"
        } else {
            "configured_pin"
        });
    }
    // Explicit compatibility pins survive restarts for this connection session only.
    let mut compatibility_pin = None;
    // Verified auto-discovery pin cache: reconnects skip TLS discovery.
    // The pin stays valid across network changes; if a cached pin ever
    // mismatches in auto mode it is discarded and rediscovered with full
    // verification against the real hostname (certificate rotation), while
    // configured/insecure pins keep their existing strict behaviour.
    let mut cached_pin: Option<Option<String>> = None;
    let mut endpoint_cache: Option<EndpointCache> = None;
    // Ordered endpoints (primary + backups) from the original
    // config; rotation mutates -H/-P (or v2ray-addr/port) per
    // attempt. Empty for share-link/custom profiles (no rotation).
    let mut endpoints: Vec<(String, u16)> = c.endpoints().unwrap_or_default();
    // Order backups by last successful transport-setup time
    // (previous sessions / app runs); the primary always stays
    // first and failover rotation rules are unchanged. Done
    // once, before the first attempt: endpoint indices are then
    // fixed for the session, which the endpoint cache and
    // failover state rely on.
    if endpoints.len() > 2 {
        let latencies = known_endpoint_latencies(&endpoints);
        let ordered_backups =
            crate::recovery::order_backups_by_latency(&endpoints[1..], &latencies);
        if ordered_backups != endpoints[1..] {
            r.event(
                "INFO",
                "CONNECT",
                format!(
                    "Backup endpoints ordered by last successful setup time: {}; primary {}:{} stays first",
                    ordered_backups
                        .iter()
                        .map(|(host, port)| match latencies.get(&(host.clone(), *port)) {
                            Some(ms) => format!("{host}:{port} ({ms}ms)"),
                            None => format!("{host}:{port} (unknown)"),
                        })
                        .collect::<Vec<_>>()
                        .join(", "),
                    endpoints[0].0,
                    endpoints[0].1
                ),
            );
            endpoints[1..].clone_from_slice(&ordered_backups);
        }
    }
    let mut failover = crate::recovery::EndpointFailover::new(endpoints.len());
    let mut cached_exit: Option<CachedExit> = None;
    let mut tun_hold: Option<TunHold> = None;
    // Network generation for which a fail-closed cached-endpoint attempt
    // has already been made after a network change (escape hatch below).
    let mut escape_tried_generation: Option<u64> = None;
    let ip_endpoints = {
        let targets = crate::network::targets(&c)?;
        !targets.is_empty()
            && targets
                .iter()
                .all(|(host, _)| host.parse::<std::net::IpAddr>().is_ok())
    };
    let mut core_restarts_left = CORE_RESTART_BUDGET;
    // Seeded with the key remembered from an earlier session, if any.
    let tofu_key = Arc::new(Mutex::new(
        c.flags
            .get("ssh-remembered-key")
            .filter(|key| !key.is_empty())
            .cloned(),
    ));
    let (_network_task, mut network) =
        crate::network::watch_network(&c, cancel.clone(), r.clone())?;
    let mut retries = RetryPolicy::configured(c.retry_settings()?);
    let mut attempt = 0u64;
    let (retry_now, mut retry_settings) = {
        let status = r.lock();
        (
            status.retry_requested.clone(),
            status.retry_settings.subscribe(),
        )
    };
    if let Some(settings) = *retry_settings.borrow() {
        retries.apply(settings);
    }

    let result: Result<()> = 'session: loop {
        if cancel.is_cancelled() {
            break 'session Ok(());
        }
        while network.borrow().online == Some(false) {
            r.health(
                "offline",
                "Waiting for a physical network before reconnecting",
            );
            tokio::select! {
                _ = cancel.cancelled() => break 'session Ok(()),
                value = network.changed() => if value.is_err() {
                    break 'session Err(anyhow::anyhow!("network monitor stopped"));
                }
            }
        }
        // Endpoint cache invalidation. While the TUN is held fail-closed the
        // system resolver is hijacked into the down tunnel. On Linux server
        // names are therefore looked up past the TUN, which stays installed.
        // Elsewhere the first attempt after a network change dials the cached
        // endpoint; only if that fails is the TUN removed to re-resolve: that
        // brief window is logged. Servers given as IP addresses need no
        // resolution and never open it.
        let generation = network.borrow().generation;
        if let Some(cache) = &mut endpoint_cache
            && cache.generation != generation
        {
            let action = stale_endpoint(
                tun_hold.is_some(),
                ip_endpoints,
                super::held_lookup::SUPPORTED,
                escape_tried_generation == Some(generation),
            );
            if action == StaleEndpoint::StillValid {
                cache.generation = generation;
            } else if action == StaleEndpoint::LookUp {
                if let Some(hold) = tun_hold.as_mut() {
                    let refreshed = tokio::select! {
                        _ = cancel.cancelled() => break 'session Ok(()),
                        refreshed = refresh_held(cache, hold, &c, &r) => refreshed,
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
            } else if action == StaleEndpoint::TryCached {
                escape_tried_generation = Some(generation);
                r.event(
                    "WARN",
                    "RECONNECT",
                    "Network changed while TUN is held fail-closed; trying the cached upstream endpoint before re-resolving",
                );
            } else {
                if let Some(hold) = tun_hold.take() {
                    r.event(
                        "WARN",
                        "RECONNECT",
                        "Cached upstream endpoint did not recover after the network change; removing TUN routes to re-resolve DNS (traffic is not tunnelled during this brief window)",
                    );
                    if let Err(error) = hold.teardown(&r).await {
                        break 'session Err(error);
                    }
                } else {
                    r.event(
                        "INFO",
                        "RECONNECT",
                        "Network changed; refreshing DNS and route exclusions",
                    );
                }
                endpoint_cache = None;
            }
        }
        let attempt_cancel = cancel.child_token();
        let handover = HandoverSlot::default();
        let _network_guard = {
            let (slot, token, report) = (handover.clone(), attempt_cancel.clone(), r.clone());
            crate::network::interrupt_on_change(
                network.clone(),
                attempt_cancel.clone(),
                move |event| {
                    let (slot, token, report) = (slot.clone(), token.clone(), report.clone());
                    async move { respond(event, &slot, &token, &report).await }
                },
            )
        };
        attempt += 1;
        r.set_attempt(attempt);
        // MTU auto-apply (opt-in): a stall-based suggestion is
        // applied only here, on reconnect, and logged — never
        // silently and never mid-session.
        if let Some((mtu, true)) = r.mtu_suggestion()
            && c.number("tun-mtu", 1500).unwrap_or(1500) > mtu
        {
            c.flags.insert("tun-mtu".into(), mtu.to_string());
            r.mtu_applied(mtu);
            r.event(
                "WARN",
                "TUN",
                format!("mtu-auto-apply: using tun-mtu {mtu} from this reconnect after repeated large-transfer stalls"),
            );
        }
        let started = std::time::Instant::now();
        let mut connected_for = Duration::ZERO;
        let mut pin_from_cache = false;
        r.state(if attempt == 1 {
            "connecting"
        } else {
            "reconnecting"
        });
        r.health("connecting", "");
        if c.mode() == "ssh" {
            let mut status = r.lock();
            status.connection["sshAuthenticated"] = json!(false);
            status.connection["sshTrust"] = json!("pending");
        }
        r.clear_exit_unverified();
        r.lock().checks = json!({"proxyHttps":"pending","systemDns":if c.tun(){"pending"}else{"not_applicable"},"systemIpv4":if c.tun(){"pending"}else{"not_applicable"},"ipv6":"not_verified"});
        {
            let mut status = r.lock();
            if !status.recovery.is_object() {
                status.recovery = json!({});
            }
            status.recovery["attempt"] = json!(attempt);
            status.recovery["attemptStartedAt"] = json!(chrono::Utc::now().to_rfc3339());
            status.recovery["consecutiveFailures"] = json!(retries.failures());
            status.recovery["slowRetry"] = json!(retries.is_slow());
            status.recovery["attemptsUsed"] = json!(retries.used());
            status.recovery["maxAttempts"] = json!(retries.settings().max_attempts);
            status.recovery["gaveUp"] = json!(false);
            status.recovery["nextRetryAt"] = Value::Null;
        }
        r.event(
            "INFO",
            "CONNECT",
            format!(
                "Attempt {attempt}; server={host}:{port}; SNI={sni}; certificate mode={setting}"
            ),
        );
        let result: Result<()> = async {
            let excluded = if let Some(cache) = &endpoint_cache {
                // Rotate the dial address per attempt so a blackholed first
                // address does not trap every retry (R-2). All candidates
                // are already route-excluded, so this is TUN-hold safe.
                cache.apply_for_endpoint(&mut c, failover.current(), attempt - 1);
                r.event(
                    "INFO",
                    "DNS",
                    "Using cached upstream endpoint and route exclusions from the previous attempt",
                );
                cache.excluded.clone()
            } else {
                let cache = tokio::select! {
                    _ = attempt_cancel.cancelled() => Err(anyhow::Error::new(AttemptCancelled)),
                    value = r.stage("DNS preparation", prepare(&mut c, &r, generation, &endpoints, failover.current())) => value.context("upstream DNS preparation failed"),
                }?;
                let excluded = cache.excluded.clone();
                endpoint_cache = Some(cache);
                excluded
            };
            let pin = if setting == "insecure" && compatibility_pin.is_some() {
                compatibility_pin.clone()
            } else if setting != "insecure" && cached_pin.is_some() {
                pin_from_cache = true;
                cached_pin.clone().unwrap_or_default()
            } else {
                let pin = tokio::select! {
                    _ = attempt_cancel.cancelled() => Err(anyhow::Error::new(AttemptCancelled)),
                    value = r.stage("TLS discovery", async { tokio::time::timeout(Duration::from_secs(45), transport::resolve_pin_candidates(&host,port,c.get("dial-addresses",""),&sni,&setting,&ca,c.get("tls-version","auto"))).await.map_err(|_| anyhow::anyhow!("TLS discovery timed out after 45s").context(crate::recovery::FailureCategory::Connectivity))? }) => value.context("TLS certificate discovery/verification failed"),
                }?;
                if setting == "insecure" {
                    compatibility_pin = pin.clone();
                } else {
                    cached_pin = Some(pin.clone());
                }
                pin
            };
            run_once(
                &c,
                &excluded,
                pin.as_deref(),
                attempt_cancel.clone(),
                cancel.clone(),
                r.clone(),
                tofu_key.clone(),
                &mut connected_for,
                &mut tun_hold,
                &format!("{host}:{port}"),
                &mut cached_exit,
                &handover,
            )
            .await
        }
        .await;
        let result = match result {
            Err(error) if error.is::<AttemptCancelled>() => Ok(()),
            other => other,
        };
        // Record this endpoint's successful setup time (attempt
        // start to verified connection, as measured by the
        // reporter) for backup ordering next session. Only when
        // this attempt actually connected, and only when backups
        // exist to order. Bookkeeping only: never affects the
        // connection or failover decisions in this session.
        // Read startupMs in its own statement so the reporter
        // lock is released before logging below.
        let startup_ms = if connected_for > Duration::ZERO && endpoints.len() > 1 {
            r.lock().recovery["startupMs"].as_u64().filter(|ms| *ms > 0)
        } else {
            None
        };
        if let Some(ms) = startup_ms
            && endpoints.contains(&(host.clone(), port))
        {
            record_endpoint_latency(&host, port, ms);
            r.event(
                "INFO",
                "CONNECT",
                format!(
                    "Recorded endpoint setup time for {host}:{port}: {ms}ms (orders backup endpoints next session)"
                ),
            );
        }
        if cancel.is_cancelled() {
            break 'session match result {
                Err(e) if crate::recovery::category(&e) == FailureCategory::Cleanup => Err(e),
                _ => Ok(()),
            };
        }
        let result =
            if attempt_cancel.is_cancelled() && !result.as_ref().err().is_some_and(permanent) {
                Err(anyhow::Error::new(crate::network::NetworkChanged))
            } else {
                result
            };
        let error = match result {
            Ok(()) => break 'session Ok(()),
            Err(error) => error,
        };
        let connected = connected_for;
        if connected >= Duration::from_secs(60) {
            core_restarts_left = CORE_RESTART_BUDGET;
        }
        r.health("degraded", &error.to_string());
        r.event_failure(
            "CONNECT",
            crate::recovery::category(&error),
            format!(
                "Attempt {attempt} failed after {}ms; connected={}ms: {error:#}",
                started.elapsed().as_millis(),
                connected.as_millis()
            ),
        );
        // Settings saved while this attempt was running.
        if retry_settings.has_changed().unwrap_or(false)
            && let Some(settings) = *retry_settings.borrow_and_update()
        {
            retries.apply(settings);
        }
        let network_changed = error.is::<crate::network::NetworkChanged>();
        retries.count_attempt(connected, network_changed);
        if network_changed && !retries.exhausted() {
            // Do NOT reset the retry policy here: a network-change
            // recovery is not a successful connection. Resetting
            // let a flapping/self-triggered watcher restart the
            // backoff at 2s forever and reset the consecutive
            // failure count in the log (2 -> 1, live log
            // 2026-12-18), feeding server rate limits. Only a
            // >=60s healthy session restores the fast budget
            // (RetryPolicy::failed), and the next failure counts
            // from where the streak left off.
            r.event(
                "INFO",
                "RECONNECT",
                if tun_hold.is_some() {
                    "Network recovery: TUN remains installed fail-closed; reconnecting with the cached endpoint"
                } else {
                    "Network recovery: previous attempt cleaned up; refreshing DNS and route exclusions"
                },
            );
            continue;
        }
        let category = crate::recovery::category(&error);
        if connected > Duration::ZERO {
            failover.connected(std::time::Instant::now());
        }
        // Endpoint failover: rotate ONLY on transport/connect
        // failure (see EndpointFailover rules). Auth, host-key,
        // TLS-trust and configuration failures never rotate. The
        // endpoint cache already holds every endpoint's candidates
        // and exclusions, so rotation needs no re-resolution and
        // does not restart a held TUN. Log carries host:port only.
        // Degraded escalation rotates even after a long session:
        // the endpoint answers SSH but does not forward usefully.
        let failover_connected = if crate::recovery::degraded_escalation(&error) {
            Duration::ZERO
        } else {
            connected
        };
        if let Some(next) = failover.failed(
            category,
            permanent(&error),
            failover_connected,
            std::time::Instant::now(),
        ) && let Some((next_host, next_port)) = endpoints.get(next).cloned()
        {
            r.event(
                "WARN",
                "CONNECT",
                format!(
                    "Endpoint failover: rotating from {host}:{port} to {next_host}:{next_port} after transport failure (endpoint {}/{})",
                    next + 1,
                    endpoints.len()
                ),
            );
            if c.mode() == "ssh" {
                c.flags.insert("H".into(), next_host.clone());
                c.flags.insert("P".into(), next_port.to_string());
                if c.get("S", "").is_empty() {
                    sni = next_host.clone();
                }
            } else {
                c.flags.insert("v2ray-addr".into(), next_host.clone());
                c.flags.insert("v2ray-port".into(), next_port.to_string());
            }
            host = next_host;
            port = next_port;
            // Certificate/host identity is per-endpoint: rediscover
            // the pin and re-verify exit for the new endpoint. The
            // TOFU session key is deliberately NOT reset: a backup
            // presenting a different host key is refused, not
            // silently trusted.
            cached_pin = None;
            compatibility_pin = None;
            cached_exit = None;
            {
                let mut status = r.lock();
                status.connection["server"] = json!(transport::authority(&host, port));
                status.connection["sni"] = json!(sni);
                if c.mode() == "ssh" {
                    status.connection["sshHost"] = json!(host);
                    status.connection["sshPort"] = json!(port);
                }
            }
        }
        // A cached auto pin that no longer matches means the certificate
        // rotated (or worse). Rediscover once with full verification against
        // the real hostname instead of stopping permanently; a mismatch on
        // the freshly discovered pin still stops.
        let rediscover_pin = permanent(&error)
            && category == FailureCategory::Identity
            && pin_from_cache
            && setting == "auto";
        if rediscover_pin {
            cached_pin = None;
            r.event(
                "WARN",
                "TLS",
                "Cached certificate pin no longer matches; discarding it and rediscovering with verification against the real hostname",
            );
        }
        // Core-process deaths get a bounded restart budget that does not
        // consume the reconnect retry budget.
        let core_restart = !network_changed
            && !permanent(&error)
            && crate::recovery::core_restart_eligible(category)
            && core_restarts_left > 0;
        let terminal = permanent(&error) && !rediscover_pin;
        let delay = if terminal {
            None
        } else if rediscover_pin {
            Some(if connected >= Duration::from_secs(60) {
                crate::recovery::NEAR_IMMEDIATE_RETRY
            } else {
                Duration::from_secs(2)
            })
        } else if core_restart {
            core_restarts_left -= 1;
            r.event(
                "WARN",
                "RECONNECT",
                format!(
                    "Core process failure; restarting without consuming the retry budget ({core_restarts_left} core restart(s) left)"
                ),
            );
            Some(if connected >= Duration::from_secs(60) {
                crate::recovery::NEAR_IMMEDIATE_RETRY
            } else {
                Duration::from_secs(2)
            })
        } else if crate::recovery::server_closed_during_kex(&error) {
            // Server closed during key exchange before presenting
            // a host key: possible rate limit / max-sessions.
            // Longer minimum backoff (5s doubling to 60s) instead
            // of hammering at 2/4/8s.
            Some(retries.failed_kex_disconnect(connected, rand::random::<f64>()))
        } else {
            retries.note_non_kex_outcome();
            retries.failed(connected, rand::random::<f64>())
        };
        // The user's attempt limit. Stopping removes a held TUN below, so the
        // device returns to its normal connection.
        let gave_up = delay.is_some() && retries.exhausted();
        let (delay, terminal) = if gave_up {
            (None, true)
        } else {
            (delay, terminal)
        };
        // In slow-retry mode without a held TUN, drop the endpoint cache so
        // each slow attempt re-resolves (upstream IP rotation recovery).
        // With a held TUN the cache must stay: DNS is hijacked fail-closed.
        if retries.is_slow() && tun_hold.is_none() && endpoint_cache.is_some() {
            endpoint_cache = None;
            r.event(
                "INFO",
                "RECONNECT",
                "Slow-retry mode: endpoint cache cleared so the next attempt re-resolves DNS",
            );
        }
        let waited_since = chrono::Utc::now();
        {
            let mut status = r.lock();
            let reason: String = status
                .redactor
                .clean(&format!("{error:#}"))
                .chars()
                .take(4000)
                .collect();
            status.recovery["lastFailure"] = json!({"reason":reason,"terminal":terminal,"category":category,"errorCode":category.code(),"troubleshooting":crate::recovery::troubleshooting(category),"at":chrono::Utc::now().to_rfc3339()});
            status.recovery["gaveUp"] = json!(gave_up);
            status.recovery["consecutiveFailures"] = json!(retries.failures());
            status.recovery["attemptsUsed"] = json!(retries.used());
            status.recovery["maxAttempts"] = json!(retries.settings().max_attempts);
            status.recovery["slowRetry"] = json!(retries.is_slow());
            if status.recovery["recoveryStartedAt"].is_null() {
                status.recovery["recoveryStartedAt"] = json!(chrono::Utc::now().to_rfc3339());
            }
            status.recovery["waitStartedAt"] = json!(waited_since.to_rfc3339());
            status.recovery["nextRetryAt"] = json!(delay.map(|d| retry_time(waited_since, d)));
        }
        let Some(delay) = delay else {
            r.event(
                "ERROR",
                "RECONNECT",
                if gave_up {
                    LIMIT_REACHED
                } else {
                    "Stopped: credentials, trust, permissions or configuration require attention"
                },
            );
            break 'session Err(error);
        };
        r.event(
            "WARN",
            "RECONNECT",
            format!(
                "Retrying in {}ms; consecutive failures={}{}{}",
                delay.as_millis(),
                retries.failures(),
                if crate::recovery::server_closed_during_kex(&error) {
                    " (server closed during key exchange; backing off, possible rate limit)"
                } else {
                    ""
                },
                if retries.is_slow() {
                    " (still trying until the server answers; disconnect to stop)"
                } else {
                    ""
                }
            ),
        );
        let waiting = tokio::time::Instant::now();
        let mut due = waiting + delay;
        // Only the delays the user can set follow a changed setting.
        let adjustable = !core_restart && !rediscover_pin;
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break 'session Ok(()),
                // A network change during backoff wakes the retry
                // immediately (the new network may work), but must not
                // reset the failure streak/backoff state.
                _ = attempt_cancel.cancelled() => break,
                _ = retry_now.notified() => {
                    r.event("INFO", "RECONNECT", "Retrying now as requested");
                    break;
                }
                _ = tokio::time::sleep_until(due) => break,
                changed = retry_settings.changed() => {
                    let settings = *retry_settings.borrow_and_update();
                    let (Ok(()), Some(settings)) = (changed, settings) else {
                        continue;
                    };
                    retries.apply(settings);
                    let gave_up = retries.exhausted();
                    if adjustable {
                        due = waiting + retries.rescheduled(rand::random::<f64>());
                    }
                    {
                        let mut status = r.lock();
                        status.recovery["maxAttempts"] = json!(settings.max_attempts);
                        status.recovery["gaveUp"] = json!(gave_up);
                        status.recovery["nextRetryAt"] =
                            json!((!gave_up).then(|| retry_time(waited_since, due - waiting)));
                    }
                    r.event("INFO", "RECONNECT", "Reconnect settings changed; applied to this connection");
                    if gave_up {
                        r.event("ERROR", "RECONNECT", LIMIT_REACHED);
                        break 'session Err(error);
                    }
                }
            }
        }
    };

    r.failure_summary();
    r.flush_logs(Duration::from_secs(2));
    // Belt and braces: no exit path may leave a held TUN installed.
    if let Some(hold) = tun_hold.take()
        && let Err(error) = hold.teardown(&r).await
    {
        return Err(error);
    }
    result
}

const LIMIT_REACHED: &str = "Stopped: the reconnect attempt limit from Settings was reached";

fn retry_time(since: chrono::DateTime<chrono::Utc>, delay: Duration) -> String {
    (since + chrono::Duration::milliseconds(delay.as_millis() as i64)).to_rfc3339()
}

#[cfg(test)]
mod endpoint_latency_tests {
    use super::*;
    #[test]
    fn latency_persists_in_app_settings_under_hashed_key() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("profiles.sqlite3");
        // Missing DB: load is empty, persist is a no-op and must
        // not create the file from the connection path.
        assert!(load_endpoint_latencies(&path, &[("a.example".into(), 443)]).is_empty());
        assert!(!persist_endpoint_latency(&path, "a.example", 443, 120));
        assert!(!path.exists());
        // Existing DB with the store's app_settings table.
        let db = rusqlite::Connection::open(&path).expect("create db");
        db.execute_batch("CREATE TABLE app_settings(key TEXT PRIMARY KEY,value TEXT NOT NULL);")
            .expect("schema");
        drop(db);
        assert!(persist_endpoint_latency(&path, "a.example", 443, 120));
        assert!(persist_endpoint_latency(&path, "b.example", 8443, 45));
        // Overwrite keeps the last successful value.
        assert!(persist_endpoint_latency(&path, "a.example", 443, 99));
        let loaded = load_endpoint_latencies(
            &path,
            &[
                ("a.example".into(), 443),
                ("b.example".into(), 8443),
                ("c.example".into(), 443),
            ],
        );
        assert_eq!(loaded.get(&("a.example".to_string(), 443)), Some(&99));
        assert_eq!(loaded.get(&("b.example".to_string(), 8443)), Some(&45));
        assert!(!loaded.contains_key(&("c.example".to_string(), 443)));
        // The hostname itself is never stored (profile args may
        // be encrypted at rest; app_settings must not leak it).
        let db = rusqlite::Connection::open(&path).expect("reopen db");
        let keys: Vec<String> = db
            .prepare("SELECT key FROM app_settings")
            .expect("prepare")
            .query_map([], |row| row.get(0))
            .expect("query")
            .collect::<Result<_, _>>()
            .expect("keys");
        assert_eq!(keys.len(), 2);
        assert!(keys.iter().all(|key| !key.contains("example")));
        assert!(
            keys.iter()
                .all(|key| key.starts_with("endpoint_latency_ms."))
        );
    }
}
