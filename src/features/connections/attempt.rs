//! Single connection attempt service
//!
//! Owns ordered startup, verified readiness, monitoring and cleanup for SSH or Xray plus optional TUN.
//! In full-device mode the TUN itself is owned by the orchestrator through
//! [`TunHold`]: a retryable failure keeps it alive fail-closed across
//! reconnects instead of removing routes during backoff.

use super::core_logs::capture;
use super::forwarding::ForwardTimeouts;
use super::forwarding::socks_server;
use super::handover::{Handover, HandoverSlot};
use super::health::CachedExit;
use super::health::ExitCheckPolicy;
use super::health::ExitIpDecision;
use super::health::LivenessConfirmedDegraded;
use super::health::ProbeOutcome;
use super::health::ProbePlanner;
use super::health::core_socks_ready;
use super::health::exit_check_policy;
use super::health::exit_ip;
use super::health::exit_ip_decision;
use super::health::exit_ip_family;
use super::health::finish_core_logs;
use super::health::has_split_policy;
use super::health::matching_exit;
use super::health::monitor_connection_with_liveness;
use super::health::routine_probe_cycle;
use super::health::startup_work;
use super::health::verify_policy_routes;
use super::health::verify_system_dns;
use super::health::verify_with_timeout;
use super::health::wait_ready;
use super::health::{CoreCheck, CoreEvidence, light_check};
use super::pac::pac_server;
use super::status::Reporter;
use super::tun_hold::HoldAction;
use super::tun_hold::TunHold;
use super::tun_hold::hold_action;
use super::tun_hold::keep_tun_fail_closed;
use crate::config::Config;
use crate::core::CoreProcess;
use crate::core::find_core;
use crate::core::tun_config;
use crate::core::xray_config_with_stats;
use crate::transport;
use anyhow::Context;
use anyhow::Result;
use anyhow::ensure;
use serde_json::json;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::Mutex;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

/// Sentinel: the attempt was cancelled (user disconnect or network change)
/// before completing. Used instead of `return` inside the outcome block so
/// cleanup and the fail-closed TUN decision always run.
#[derive(Debug)]
pub(super) struct AttemptCancelled;
impl std::fmt::Display for AttemptCancelled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "attempt cancelled")
    }
}
impl std::error::Error for AttemptCancelled {}

/// Ending an attempt is a clean stop only when the user asked for it. When the
/// network watcher ended it, the session goes on: that must count as a
/// retryable failure, or the TUN is removed and traffic leaves the tunnel
/// until the reconnect succeeds (live log 2026-12-31).
fn settle_outcome(outcome: Result<()>, ended: bool, by_user: bool) -> Result<()> {
    let stopped = match &outcome {
        Ok(()) => true,
        Err(error) => error.is::<AttemptCancelled>(),
    };
    match (stopped, ended && !by_user) {
        (true, true) => Err(anyhow::Error::new(crate::network::NetworkChanged)),
        (true, false) => Ok(()),
        (false, _) => outcome,
    }
}

/// Extra in-attempt restarts when the Xray/V2Ray core process itself dies
/// during startup. Bounded so a crashing core still surfaces as a failure;
/// the orchestrator additionally grants a small core-restart budget that
/// does not consume the reconnect retry budget.
const CORE_STARTUP_RESTARTS: u32 = 2;

/// Diagnosis for a local listener bind failure. Port-in-use is permanent
/// (retrying cannot free another process's port), so the message must say
/// what to do instead of only naming the symptom.
pub(super) fn bind_failure_message(kind: &str, port: u16, error: &std::io::Error) -> String {
    if error.kind() == std::io::ErrorKind::AddrInUse {
        format!(
            "{kind} port is already occupied (port {port}) by another process (possibly another TunnelNest instance, a VPN client, or a local proxy). Close that process or change the {kind} port in the profile, then reconnect."
        )
    } else {
        format!("could not bind {kind} port {port}: {error}")
    }
}

/// Starts the sing-box TUN core after conflict checks and records ownership
/// state for orphan recovery. Used both by the normal ordering (after
/// backend verification) and by the opt-in pre-TUN kill switch (before it):
/// in kill-switch mode the generated config is identical — its proxy
/// outbound points at the SOCKS port where nothing listens yet, so captured
/// traffic is refused (fail-closed) until the backend comes up, with no
/// config flip or TUN restart (and therefore no route-removal window) when
/// verification succeeds. Upstream addresses are route-excluded, so the
/// backend can still dial out; hijacked DNS detours through the not-yet-up
/// proxy and fails closed. Escape is always user disconnect, which tears
/// the TUN down through the normal verified path; backend startup itself is
/// bounded by the SSH/core timeouts and the health-timeout verification.
#[allow(clippy::too_many_arguments)]
async fn start_tun_core(
    c: &Config,
    excluded: &[String],
    device_settings: &crate::tun::Settings,
    r: &Reporter,
    tun_log_jobs: &mut JoinSet<()>,
    kill_switch: bool,
) -> Result<CoreProcess> {
    if let Some(name) = crate::network::tun_conflict(
        device_settings,
        &crate::network::interface_addresses().await?,
    ) {
        return Err(anyhow::anyhow!(
            "Configured TUN subnet overlaps interface {name}; choose unused private TUN addresses"
        )
        .context(crate::recovery::PermanentFailure::Configuration));
    }
    for route in excluded {
        if let Some(ip) = route
            .split('/')
            .next()
            .and_then(|v| v.parse::<IpAddr>().ok())
            && device_settings
                .addresses
                .iter()
                .any(|a| a.overlaps(ip, if ip.is_ipv4() { 32 } else { 128 }))
        {
            return Err(anyhow::anyhow!("Configured TUN subnet overlaps an upstream server; choose unused private TUN addresses").context(crate::recovery::PermanentFailure::Configuration));
        }
    }
    r.event(
        "INFO",
        "TUN",
        format!(
            "Virtual addresses: {}; stack={}",
            device_settings
                .addresses
                .iter()
                .map(|a| a.cidr())
                .collect::<Vec<_>>()
                .join(", "),
            device_settings.stack
        ),
    );
    if c.mode() == "ssh" && c.boolean("ssh-ipv4-only") {
        r.event("INFO", "TUN", "IPv4 compatibility: filtering AAAA/HTTPS/SVCB DNS responses; cached IPv6 TLS/HTTP destinations use hostname recovery; other IPv6 traffic stays blocked. SSH carries TCP; UDP applications are unsupported and rejected, QUIC falls back to TCP where supported.");
    }
    if c.boolean("tun-mss-clamp") {
        // sing-box exposes no MSS-clamp field in the generated schema;
        // emitting an unknown field would fail core validation. Surface it
        // honestly instead of pretending the clamp is active. Lowering
        // tun-mtu remains the available PMTU mitigation.
        r.event("WARN", "TUN", "tun-mss-clamp is set but sing-box has no MSS clamp option in the generated config schema; no clamp was applied. Lower tun-mtu (e.g. 1400) if large transfers stall on this network.");
        r.lock().checks["mssClamp"] = json!("unsupported_by_core");
    }
    if kill_switch {
        r.event("INFO", "TUN", "Pre-TUN kill switch: installing TUN routes before backend verification; captured traffic fails closed until the tunnel is verified. Disconnect at any time to remove the routes.");
    }
    let tun_cfg = tun_config(c, excluded, std::env::consts::OS)?;
    {
        // Prove in the log exactly which generated config sing-box
        // received (5.4.1 Mac FATAL could not be reproduced from
        // the config the sandbox generated). Hash + DNS shape only;
        // the config contains no credentials.
        use sha2::Digest;
        let bytes = serde_json::to_vec(&tun_cfg).unwrap_or_default();
        let hash = hex::encode(sha2::Sha256::digest(&bytes));
        r.event(
            "INFO",
            "TUN",
            format!(
                "sing-box config sha256={} dns={} outbounds={}",
                &hash[..12],
                tun_cfg["dns"]["servers"],
                tun_cfg["outbounds"]
                    .as_array()
                    .map(|o| o
                        .iter()
                        .map(|o| format!(
                            "{}:{}",
                            o["tag"].as_str().unwrap_or("?"),
                            o["type"].as_str().unwrap_or("?")
                        ))
                        .collect::<Vec<_>>()
                        .join(","))
                    .unwrap_or_default()
            ),
        );
    }
    let mut tun_cfg = tun_cfg;
    let upstreams = if cfg!(target_os = "linux") && !excluded.is_empty() {
        Some(crate::core::tun::attach_upstreams_file(
            &mut tun_cfg,
            excluded,
        )?)
    } else {
        None
    };
    let mut process = r
        .stage(
            "TUN startup",
            CoreProcess::start(
                find_core(c.get("tun-binary", ""), &["sing-box"])?,
                Some(tun_cfg),
                "",
                true,
            ),
        )
        .await?;
    if let Some(file) = upstreams {
        process.set_upstreams_file(file);
    }
    r.event(
        "INFO",
        "TUN",
        format!(
            "Starting sing-box; PID={:?}; excluded upstream routes={}",
            process.pid(),
            excluded.len()
        ),
    );
    r.core_version("tun", &process);
    super::tun_ownership::record_tun_started(r, process.pid(), &device_settings.ips(), c.mode());
    capture(&mut process, r, tun_log_jobs, "TUN");
    Ok(process)
}

/// If the held TUN process has exited, discard the hold (verified
/// teardown) so the attempt starts a fresh TUN instead of reusing a
/// corpse. Returns true when a dead hold was discarded. Live log
/// 2026-12-15: sing-box exited status 0 after 445s connected; attempts
/// 2-9 reused the dead hold and failed readiness in 1-4ms forever,
/// while the log falsely claimed routes were held fail-closed.
async fn discard_dead_hold(tun_hold: &mut Option<TunHold>, r: &Reporter) -> Result<bool> {
    let dead = match tun_hold.as_mut() {
        Some(hold) => {
            let reason = hold.dead_reason();
            // Decision table (unit-tested): dead => discard, never reuse.
            debug_assert_eq!(
                hold_action(reason.is_none(), true, true),
                if reason.is_some() {
                    HoldAction::DiscardDead
                } else {
                    HoldAction::Reuse
                }
            );
            reason
        }
        None => None,
    };
    let Some(reason) = dead else {
        return Ok(false);
    };
    r.event(
        "WARN",
        "TUN",
        format!(
            "Held TUN process exited ({reason}); discarding hold and restarting TUN. Routes from the dead process are not held fail-closed."
        ),
    );
    for line in r.core_log_tail("TUN") {
        r.event("WARN", "TUN", format!("last TUN core output: {line}"));
    }
    if let Some(hold) = tun_hold.take() {
        hold.teardown(r).await?;
    }
    Ok(true)
}

/// Polls the counters of a core this attempt started into the Reporter.
/// The first successful poll marks counters available, so the
/// health gate's download proof works in Xray mode exactly as in SSH
/// mode. Any poll error logs once and stops the poller: counters
/// stay/become unavailable rather than stale or fabricated. (If a
/// poll succeeded before and a later one fails, already-recorded
/// bytes remain but stop growing, so the gate simply stops being
/// suppressed — the safe direction.)
pub(super) async fn run_stats_poller<S: crate::core::CoreStatsSource>(
    mut source: S,
    report: Reporter,
    cancel: CancellationToken,
    port: u16,
    interval: Duration,
) {
    let mut tracker = crate::core::StatsDeltaTracker::fresh();
    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = tokio::time::sleep(interval) => {}
        }
        match source.poll().await {
            Ok(totals) => {
                let (up, down) = tracker.delta(totals);
                report.record_core_traffic_delta(up, down);
            }
            Err(error) => {
                report.event(
                    "WARN",
                    "CORE",
                    format!(
                        "Xray stats polling unavailable on 127.0.0.1:{port} ({error:#}); byte counters unavailable, load-aware health gate inactive in Xray mode"
                    ),
                );
                break;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_once(
    c: &Config,
    excluded: &[String],
    pin: Option<&str>,
    cancel: CancellationToken,
    user_cancel: CancellationToken,
    r: Reporter,
    tofu_key: Arc<Mutex<Option<String>>>,
    connected_for: &mut Duration,
    tun_hold: &mut Option<TunHold>,
    endpoint_key: &str,
    cached_exit: &mut Option<CachedExit>,
    handover: &HandoverSlot,
) -> Result<()> {
    let health_timeout = c.health_timeout();
    let device_settings = crate::tun::Settings::from_config(c)?;
    let device_ips = device_settings.ips();
    let split_policy = has_split_policy(c)?;
    let require_exit_ip = c.require_exit_ip();
    // Network connection tests (HTTPS through the tunnel, exit-IP and DNS
    // lookups) run only when the user opts into `-require-exit-ip`.
    // TLS, certificate-pin and SSH host-key checks are unaffected.
    let compare_exit = require_exit_ip && exit_check_policy(c)? == ExitCheckPolicy::Compare;
    // A dead held TUN is discarded first, whatever the exclusions: this
    // attempt then installs a fresh TUN (fresh helper authorization may
    // be requested by the OS; a failure there surfaces as its own error
    // instead of an identical retry loop).
    discard_dead_hold(tun_hold, &r).await?;
    // A held TUN may only be reused with the identical exclusion set baked
    // into its sing-box config. Anything else tears it down first (this is
    // also the path taken when TUN was switched off, which cannot happen
    // within one session but must never leak a stale hold).
    if let Some(hold) = tun_hold.as_ref()
        && (!c.tun() || hold.excluded != excluded)
    {
        r.event(
            "WARN",
            "TUN",
            "Upstream route exclusions changed; restarting the held TUN with the new set",
        );
        if let Some(hold) = tun_hold.take() {
            hold.teardown(&r).await?;
        }
    }
    let listener = TcpListener::bind(("127.0.0.1", c.socks_port()))
        .await
        .map_err(|error| {
            let message = bind_failure_message("SOCKS", c.socks_port(), &error);
            let error = anyhow::Error::new(error).context(message);
            // Binding a privileged/denied local port is configuration,
            // unlike a bare PermissionDenied from the network path.
            if error.chain().any(|cause| {
                cause
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied)
            }) {
                error.context(crate::recovery::PermanentFailure::Configuration)
            } else {
                error
            }
        })?;
    // SOCKS/PAC listener death surfaces here; the monitor liveness check
    // turns it into a connection failure instead of a silent zombie.
    let listener_error: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    r.event(
        "INFO",
        "SOCKS",
        format!(
            "Reserved SOCKS listener 127.0.0.1:{}; connection limit={}",
            c.socks_port(),
            c.number("max-conns", 2000)?
        ),
    );
    let mut jobs = JoinSet::new();
    let pac_port = c.number("pac-port", 0)? as u16;
    if pac_port > 0 {
        let pac = TcpListener::bind(("127.0.0.1", pac_port))
            .await
            .map_err(|error| {
                let message = bind_failure_message("PAC", pac_port, &error);
                anyhow::Error::new(error).context(message)
            })?;
        r.event(
            "INFO",
            "PAC",
            format!("Serving PAC on 127.0.0.1:{pac_port}/proxy.pac"),
        );
        jobs.spawn(pac_server(pac, c.socks_port(), listener_error.clone()));
    }
    let mut log_jobs = JoinSet::new();
    let mut tun_log_jobs = JoinSet::new();
    let mut core = None;
    let mut ssh = None;
    let mut tun = None;
    let observed_interface: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(
        tun_hold
            .as_ref()
            .and_then(|hold| hold.observed_interface.clone()),
    ));
    let mut connected_at = None;
    // Set once proxy HTTPS verification passes. A TUN started in
    // parallel with verification (below) is only held fail-closed
    // across reconnects if verification was reached; otherwise the
    // attempt keeps its previous failure semantics (TUN removed).
    let mut verification_passed = false;
    let mut exit_from_cache = false;
    // Background cached-exit re-verification result:
    // Some(true) confirmed, Some(false) mismatch/failed.
    let background_exit: Arc<Mutex<Option<bool>>> = Arc::new(Mutex::new(None));
    let outcome = async {
        if c.tun() && c.boolean("pre-tun-kill-switch") && tun_hold.is_none() {
            tun = Some(
                tokio::select! {
                    _ = cancel.cancelled() => Err(anyhow::Error::new(AttemptCancelled)),
                    started = start_tun_core(c, excluded, &device_settings, &r, &mut tun_log_jobs, true) => started,
                }?,
            );
        }
        if c.mode() == "ssh" {
            let pool = Arc::new(tokio::select! {
                _ = cancel.cancelled() => Err(anyhow::Error::new(AttemptCancelled)),
                s = r.stage("SSH transport and authentication", transport::connect_ssh_pool_logged(c, pin, tofu_key.clone(), r.clone())) => s,
            }?);
            ssh = Some(pool.clone());
            // Pool replenishment: replace dead sessions in the background
            // so the pool does not degrade 2->1 for the whole session, and
            // proactively replace a live-but-suspect session (channel-open
            // timeout) once the pool is otherwise full, instead of only
            // deprioritising it for the suspect cooldown. The replacement
            // is opened first and swapped in, so new channels never wait
            // (pool size 1 included) and channels already open on the
            // suspect session keep working until they finish. A host-key
            // identity failure during replenishment/replacement is fatal:
            // disconnect everything rather than trust a changed server.
            {
                let pool = pool.clone();
                let config = c.clone();
                let pin = pin.map(str::to_owned);
                let tofu = tofu_key.clone();
                let report = r.clone();
                let cancel = cancel.clone();
                jobs.spawn(async move {
                    let mut degraded_announced = false;
                    // Exponential backoff (5s -> 120s cap, jittered)
                    // between failed replenishment attempts, with
                    // summarised logging: a server refusing extra
                    // sessions must not be hammered or WARN-spammed
                    // every 5s for the whole connection.
                    let mut backoff = crate::recovery::ReplenishBackoff::default();
                    // Lazy pool: fill remaining sessions immediately,
                    // not after a 5s poll. Later degradation keeps
                    // the 5s cadence + backoff.
                    let mut wait = if pool.needs_replenishment() {
                        Duration::ZERO
                    } else {
                        Duration::from_secs(5)
                    };
                    let mut reached_target = !pool.needs_replenishment();
                    let mut last_failure_log: Option<std::time::Instant> = None;
                    loop {
                        tokio::select! {
                            _ = cancel.cancelled() => break,
                            _ = tokio::time::sleep(wait) => {}
                        }
                        if pool.is_closed() {
                            break;
                        }
                        // Suspect replacement only when the pool is
                        // otherwise full: filling a dead slot comes
                        // first, then the suspect slot is replaced.
                        let suspect_slot = if pool.needs_replenishment() {
                            None
                        } else {
                            pool.suspect_slots().into_iter().next()
                        };
                        if !pool.needs_replenishment() && suspect_slot.is_none() {
                            if !reached_target {
                                reached_target = true;
                                report.event(
                                    "INFO",
                                    "SSH",
                                    format!(
                                        "SSH pool full: {}/{} session(s) live",
                                        pool.live_count(),
                                        pool.target()
                                    ),
                                );
                            }
                            degraded_announced = false;
                            backoff.reset();
                            wait = Duration::from_secs(5);
                            continue;
                        }
                        if let Some(index) = suspect_slot {
                            if backoff.failures() == 0 {
                                report.event(
                                    "INFO",
                                    "SSH",
                                    format!(
                                        "SSH session slot {index} is suspect (slow channel open); opening a replacement session in the background — existing channels keep using it until they finish"
                                    ),
                                );
                            }
                        } else if !degraded_announced {
                            degraded_announced = true;
                            if reached_target {
                                report.event(
                                    "WARN",
                                    "SSH",
                                    format!(
                                        "SSH pool degraded: {}/{} session(s) live (active channels per session {:?}); surviving session(s) keep carrying traffic while a replacement is opened in the background — no reconnect needed",
                                        pool.live_count(),
                                        pool.target(),
                                        pool.load_snapshot()
                                    ),
                                );
                            } else {
                                report.event(
                                    "INFO",
                                    "SSH",
                                    format!(
                                        "SSH pool filling in background: {}/{} session(s) live",
                                        pool.live_count(),
                                        pool.target()
                                    ),
                                );
                            }
                        }
                        // First replenishment attempt logs in full;
                        // retries use a silent reporter so stage lines
                        // do not spam the log — the summarised WARN
                        // below carries the error.
                        let attempt_report = if backoff.failures() == 0 {
                            report.clone()
                        } else {
                            Reporter::default()
                        };
                        match transport::connect_ssh_logged(
                            &config,
                            pin.as_deref(),
                            tofu.clone(),
                            attempt_report,
                        )
                        .await
                        {
                            Ok(session) => {
                                if cancel.is_cancelled() {
                                    // Attempt is ending: do not install
                                    // a fresh session into a pool that
                                    // is being torn down (it would
                                    // linger server-side across the
                                    // reconnect and feed session limits).
                                    let _ = session
                                        .disconnect(
                                            russh::Disconnect::ByApplication,
                                            "disconnect",
                                            "",
                                        )
                                        .await;
                                    break;
                                }
                                let recovered_after = backoff.failures();
                                backoff.reset();
                                // Keep filling/replacing immediately
                                // until the target is reached and no
                                // suspect slot remains (sequential
                                // auth, no parallel burst); then poll
                                // at 5s.
                                wait = if pool.needs_replenishment()
                                    || pool.suspect_slots().len() > 1
                                {
                                    Duration::ZERO
                                } else {
                                    Duration::from_secs(5)
                                };
                                if let Some(index) = suspect_slot {
                                    match pool.replace_slot(
                                        index,
                                        std::sync::Arc::new(session),
                                    ) {
                                        Some(old) => {
                                            report.event(
                                                "INFO",
                                                "SSH",
                                                format!(
                                                    "proactively replaced suspect SSH session in slot {index}: {}/{} session(s) live; {} existing channel(s) finish on the old session before it disconnects",
                                                    pool.live_count(),
                                                    pool.target(),
                                                    old.active_channels()
                                                ),
                                            );
                                            // Graceful: disconnect the
                                            // old session only once its
                                            // channels drain (bounded
                                            // grace), or immediately if
                                            // the attempt is ending so it
                                            // cannot linger server-side
                                            // across a reconnect.
                                            let cancel = cancel.clone();
                                            tokio::spawn(async move {
                                                tokio::select! {
                                                    _ = cancel.cancelled() => {
                                                        let _ = old.session.disconnect(
                                                            russh::Disconnect::ByApplication,
                                                            "disconnect",
                                                            "",
                                                        ).await;
                                                    }
                                                    _ = old.disconnect_after_grace() => {}
                                                }
                                            });
                                        }
                                        None => {
                                            report.event(
                                                "WARN",
                                                "SSH",
                                                format!(
                                                    "suspect SSH session slot {index} no longer exists; replacement session dropped"
                                                ),
                                            );
                                            wait = Duration::from_secs(5);
                                        }
                                    }
                                } else if pool.replace_closed(std::sync::Arc::new(session)) {
                                    if recovered_after > 0 {
                                        report.event(
                                            "INFO",
                                            "SSH",
                                            format!(
                                                "SSH pool replenishment recovered after {recovered_after} failed attempt(s)"
                                            ),
                                        );
                                    }
                                    report.event(
                                        "INFO",
                                        "SSH",
                                        format!(
                                            "SSH pool replenished: {}/{} session(s) live",
                                            pool.live_count(),
                                            pool.target()
                                        ),
                                    );
                                }
                            }
                            Err(error) => {
                                let identity = error.chain().any(|cause| {
                                    cause
                                        .downcast_ref::<crate::recovery::PermanentFailure>()
                                        .is_some_and(|kind| {
                                            *kind == crate::recovery::PermanentFailure::Identity
                                        })
                                });
                                wait = backoff.failed(rand::random::<f64>());
                                let since_log = last_failure_log
                                    .map(|at| at.elapsed())
                                    .unwrap_or(Duration::MAX);
                                if identity || backoff.log_due(since_log) {
                                    last_failure_log = Some(std::time::Instant::now());
                                    report.event(
                                        "WARN",
                                        "SSH",
                                        format!(
                                            "SSH pool {} failed ({} consecutive failure(s); next attempt in {}s): {error:#}",
                                            if suspect_slot.is_some() {
                                                "suspect-session replacement"
                                            } else {
                                                "replenishment"
                                            },
                                            backoff.failures(),
                                            wait.as_secs()
                                        ),
                                    );
                                }
                                if identity {
                                    pool.disconnect_all().await;
                                    break;
                                }
                            }
                        }
                    }
                });
            }
            jobs.spawn(socks_server(
                listener,
                pool,
                c.number("max-conns", 2000)? as usize,
                c.boolean("ssh-ipv4-only"),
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
        } else {
            drop(listener);
            // Counters from a previous core/attempt must not be
            // presented as live: unavailable until this attempt's
            // stats poller succeeds.
            r.set_bytes_available(false);
            let names = if c.mode() == "v2ray" {
                vec!["v2ray", "xray"]
            } else {
                vec!["xray"]
            };
            let quic = c.get("v2ray-config", "").is_empty() && c.protocol()?.is_quic();
            let binary = if quic {
                find_core(c.get("tun-binary", ""), &["sing-box"])?
            } else {
                find_core(c.get("v2ray-binary", ""), &names)?
            };
            if c.xray_options().any() {
                let o = c.xray_options();
                r.event(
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
            // Bounded in-attempt restart if the core process dies during
            // startup; a config-validation failure is permanent and is not
            // retried here. Readiness is probed through the core's SOCKS
            // interface, not just by an open port.
            let mut restarts = 0u32;
            let mut stats_port: Option<u16>;
            let stats_secret = hex::encode(rand::random::<[u8; 16]>());
            let ready = loop {
                // Allocate a fresh loopback port for the StatsService
                // API on each (re)start. Generated configs only: a
                // custom core config keeps its own stats surface and
                // byte counters stay unavailable.
                stats_port = if c.get("v2ray-config", "").is_empty() {
                    match std::net::TcpListener::bind(("127.0.0.1", 0)) {
                        Ok(listener) => listener.local_addr().ok().map(|addr| addr.port()),
                        Err(error) => {
                            r.event("WARN", "CORE", format!("Could not allocate a loopback port for Xray stats ({error}); byte counters unavailable, health gate keeps previous behaviour"));
                            None
                        }
                    }
                } else {
                    None
                };
                let generated = if c.get("v2ray-config", "").is_empty() {
                    let protocol = c.protocol()?;
                    Some(if quic {
                        let controller = stats_port.map(|port| crate::core::Controller {
                            port,
                            secret: stats_secret.clone(),
                        });
                        crate::core::quic_config(c, &protocol, controller.as_ref())
                    } else {
                        xray_config_with_stats(c, &protocol, pin, stats_port)
                    })
                } else {
                    None
                };
                let mut p = tokio::select! {
                    _ = cancel.cancelled() => Err(anyhow::Error::new(AttemptCancelled)),
                    p = r.stage("Core startup", CoreProcess::start(binary.clone(), generated, c.get("v2ray-config", ""), quic)) => p,
                }?;
                r.event(
                    "INFO",
                    "CORE",
                    format!("Started core; PID={:?}", p.pid()),
                );
                r.core_version("proxy", &p);
                capture(&mut p, &r, &mut log_jobs, "CORE");
                core = Some(p);
                let port = c.socks_port();
                match wait_ready(
                    cancel.clone(),
                    Duration::from_secs(c.number("startup-timeout", 30)? as u64),
                    || match core.as_mut() {
                        Some(p) => p.check_running("core during startup"),
                        None => Err(anyhow::anyhow!("core missing during startup")),
                    },
                    || async move { Ok(core_socks_ready(port).await) },
                )
                .await
                {
                    Ok(ready) => break ready,
                    Err(error) => {
                        let core_dead = core
                            .as_mut()
                            .is_some_and(|p| p.check_running("core during startup").is_err());
                        if !core_dead || restarts >= CORE_STARTUP_RESTARTS {
                            Err::<(), _>(error)?;
                        }
                        restarts += 1;
                        r.event(
                            "WARN",
                            "CORE",
                            format!(
                                "Core exited during startup; restarting in place ({restarts}/{CORE_STARTUP_RESTARTS}) without consuming the reconnect budget"
                            ),
                        );
                        if let Some(p) = core.as_mut() {
                            p.stop().await;
                        }
                        core = None;
                    }
                }
            };
            if !ready {
                Err::<(), _>(anyhow::Error::new(AttemptCancelled))?;
            }
            // Real core counters feed the load-aware health gate, the
            // proof-of-life check and the speed display.
            if let Some(port) = stats_port {
                let (report, cancel, every) =
                    (r.clone(), cancel.clone(), Duration::from_secs(1));
                if quic {
                    let source = crate::core::SingBoxStatsSource::new(port, stats_secret)?;
                    jobs.spawn(run_stats_poller(source, report, cancel, port, every));
                } else {
                    let source = crate::core::XrayStatsSource::new(port);
                    jobs.spawn(run_stats_poller(source, report, cancel, port, every));
                }
            } else if c.get("v2ray-config", "").is_empty() {
                r.event("WARN", "CORE", "Xray stats not enabled (no API port); byte counters unavailable, load-aware health gate inactive in Xray mode");
            }
        }
        if require_exit_ip {
            r.state("verifying");
        }
        // Parallel startup (outside pre-connect kill-switch mode,
        // which keeps its serial TUN-first safety ordering): start
        // sing-box concurrently with proxy verification and exit
        // lookups instead of after them. Captured traffic goes to
        // the local SOCKS endpoint, which is already listening, so
        // it enters the tunnel or is refused — never sent direct
        // (only the upstream endpoints are route-excluded). If
        // verification then fails, the TUN is removed again unless
        // verification had passed (see verification_passed), keeping
        // previous failure semantics.
        let parallel_tun = if c.tun()
            && !c.boolean("pre-tun-kill-switch")
            && tun_hold.is_none()
            && tun.is_none()
        {
            let config = c.clone();
            let excluded_owned = excluded.to_vec();
            let settings = device_settings.clone();
            let report = r.clone();
            Some(tokio::spawn(async move {
                let mut log_jobs = JoinSet::new();
                let process = start_tun_core(
                    &config,
                    &excluded_owned,
                    &settings,
                    &report,
                    &mut log_jobs,
                    false,
                )
                .await?;
                Ok::<_, anyhow::Error>((process, log_jobs))
            }))
        } else {
            None
        };
        let probe_endpoints = c.probe_endpoints().unwrap_or_default();
        let verify_result: Result<(Option<IpAddr>, Option<IpAddr>)> = async {
            if !require_exit_ip {
                return Ok((None, None));
            }
            let verified = startup_work(
                cancel.clone(),
                || {
                    if let Some(p) = core.as_mut() {
                        p.check_running("core during verification")?;
                    }
                    if let Some(s) = &ssh {
                        ensure!(!s.is_closed(), "SSH session pool closed during verification");
                    }
                    Ok(())
                },
                r.stage(
                    "Proxy verification",
                    verify_with_timeout(
                        Some(c.socks_port()),
                        Some(&r),
                        health_timeout,
                        &probe_endpoints,
                    ),
                ),
            )
            .await?;
            if verified.is_none() {
                Err::<(), _>(anyhow::Error::new(AttemptCancelled))?;
            }
            verification_passed = true;
            r.lock().checks["proxyHttps"] = json!("passed");
            r.log("[+] HTTPS traffic verified through SOCKS");
            // Exit-IP comparison runs after connect and after every
            // reconnect (here), not on every routine health probe.
            // On a reconnect to the same endpoint with a fresh cached
            // verified exit, the blocking proxy-side lookup is
            // skipped: the system-side comparison in TUN readiness
            // still runs against the cached value, and a background
            // proxy re-check must confirm it before the exit is
            // reported verified (checks show
            // "cached_exit_verifying" until then). A background
            // mismatch marks the exit unverified/degraded and
            // invalidates the cache for the next attempt; it never
            // claims verification that did not happen.
            let require_exit_ip = c.require_exit_ip();
            let want_v6 = c.tun()
                && compare_exit
                && !(c.mode() == "ssh" && c.boolean("ssh-ipv4-only"));
            if c.tun()
                && compare_exit
                && let Some(cached) = cached_exit
                    .as_ref()
                    .filter(|cached| cached.usable_for(endpoint_key, std::time::Instant::now()))
            {
                exit_from_cache = true;
                let expected_exit = cached.ipv4;
                let expected_exit6 = if want_v6 { cached.ipv6 } else { None };
                r.event(
                    "INFO",
                    "TUN",
                    "Reusing cached verified exit IP for this endpoint; system exit comparison still runs and a background proxy re-check will confirm it",
                );
                r.lock().checks["systemIpv4"] = json!("cached_exit_verifying");
                let report = r.clone();
                let background = background_exit.clone();
                let port = c.socks_port();
                jobs.spawn(async move {
                    let outcome = exit_ip(Some(port), health_timeout).await;
                    match outcome {
                        Ok(actual) if Some(actual) == expected_exit => {
                            *crate::runtime::lock_poison_tolerant(&background) = Some(true);
                            report.lock().checks["systemIpv4"] = json!("passed");
                            report.event(
                                "INFO",
                                "TUN",
                                format!("Background exit re-check confirmed cached exit {actual}"),
                            );
                        }
                        Ok(actual) => {
                            *crate::runtime::lock_poison_tolerant(&background) = Some(false);
                            report.record_exit_unverified();
                            report.lock().checks["systemIpv4"] = json!("unverified_exit_ip");
                            report.health(
                                "degraded",
                                "Connected; exit IP changed since verification and is unverified",
                            );
                            report.event(
                                "WARN",
                                "TUN",
                                format!(
                                    "Background exit re-check mismatch: proxy exit {actual} differs from cached verified exit {}; exit IP is NOT verified and the cache is invalidated for the next attempt",
                                    expected_exit
                                        .map(|ip| ip.to_string())
                                        .unwrap_or_default()
                                ),
                            );
                        }
                        Err(error) => {
                            *crate::runtime::lock_poison_tolerant(&background) = Some(false);
                            report.record_exit_unverified();
                            report.lock().checks["systemIpv4"] = json!("unverified_exit_ip");
                            report.event(
                                "WARN",
                                "TUN",
                                format!(
                                    "Background exit re-check failed ({error:#}); exit IP is NOT verified{}",
                                    if require_exit_ip {
                                        " (require-exit-ip is on: the next reconnect will verify in the foreground)"
                                    } else {
                                        ""
                                    }
                                ),
                            );
                        }
                    }
                });
                return Ok((expected_exit, expected_exit6));
            }
            // IPv4 and IPv6 exit lookups run concurrently.
            let (v4_result, v6_result) = if c.tun() && compare_exit {
                let alive = || {
                    if let Some(p) = core.as_mut() {
                        p.check_running("core during exit verification")?;
                    }
                    if let Some(s) = &ssh {
                        ensure!(
                            !s.is_closed(),
                            "SSH session pool closed during exit verification"
                        );
                    }
                    Ok(())
                };
                let lookups = async {
                    let v4 = exit_ip(Some(c.socks_port()), health_timeout);
                    let v6 = async {
                        if want_v6 {
                            Some(
                                exit_ip_family(
                                    Some(c.socks_port()),
                                    health_timeout.min(Duration::from_secs(10)),
                                    true,
                                )
                                .await,
                            )
                        } else {
                            None
                        }
                    };
                    Ok::<_, anyhow::Error>(tokio::join!(v4, v6))
                };
                match startup_work(cancel.clone(), alive, lookups).await {
                    Ok(Some(pair)) => (Some(pair.0), pair.1),
                    Ok(None) => {
                        Err::<(), _>(anyhow::Error::new(AttemptCancelled))?;
                        (None, None)
                    }
                    Err(error) => (Some(Err(error)), None),
                }
            } else {
                (None, None)
            };
            let expected_exit = match v4_result {
                None => None,
                Some(Ok(ip)) => Some(ip),
                Some(Err(error)) => {
                    match exit_ip_decision(false, require_exit_ip, true, true, true) {
                        ExitIpDecision::UnverifiedProceed => {
                            r.event("WARN", "TUN", format!("Exit IP unverified: proxy exit lookup failed on both providers ({error:#}); HTTPS through the tunnel passed, and system DNS + owned-route checks must still pass in TUN readiness. The exit IP is NOT verified. Set -require-exit-ip to make this fatal."));
                            r.record_exit_unverified();
                            r.lock().checks["systemIpv4"] = json!("unverified_exit_ip");
                            None
                        }
                        _ => {
                            Err::<(), _>(error.context(
                                "could not determine proxy IPv4 exit (require-exit-ip is on)",
                            ))?;
                            None
                        }
                    }
                }
            };
            let expected_exit6 = match v6_result {
                None => None,
                Some(Ok(ip)) => Some(ip),
                Some(Err(error)) => {
                    r.event("WARN", "TUN", format!("Proxy IPv6 exit unavailable; IPv6 exit will not be verified: {error:#}"));
                    r.lock().checks["ipv6"] = json!("proxy_unavailable");
                    None
                }
            };
            if let Some(ipv4) = expected_exit {
                *cached_exit = Some(CachedExit {
                    endpoint: endpoint_key.to_string(),
                    ipv4: Some(ipv4),
                    ipv6: expected_exit6,
                    verified_at: std::time::Instant::now(),
                });
            }
            Ok((expected_exit, expected_exit6))
        }
        .await;
        // Join the parallel TUN start whatever verification did, so
        // no sing-box process is ever orphaned by an early error.
        let mut parallel_tun_error: Option<anyhow::Error> = None;
        if let Some(task) = parallel_tun {
            match tokio::select! {
                _ = cancel.cancelled() => None,
                joined = task => Some(joined),
            } {
                Some(Ok(Ok((process, log_jobs)))) => {
                    tun = Some(process);
                    tun_log_jobs = log_jobs;
                }
                Some(Ok(Err(error))) => parallel_tun_error = Some(error),
                Some(Err(error)) => {
                    parallel_tun_error =
                        Some(anyhow::anyhow!("parallel TUN startup task failed: {error}"))
                }
                None => {
                    // Cancelled while TUN was starting: the outcome
                    // error below drives teardown; a TUN process
                    // that did start is owned by the aborted task's
                    // CoreProcess drop, which stops it.
                    parallel_tun_error = Some(anyhow::Error::new(AttemptCancelled));
                }
            }
        }
        let (expected_exit, expected_exit6) = match (verify_result, parallel_tun_error) {
            (Ok(pair), None) => pair,
            (Ok(_), Some(error)) => Err::<_, _>(error)?,
            (Err(error), _) => Err::<_, _>(error)?,
        };
        r.record_exit_ips(expected_exit, expected_exit6);
        if c.tun() {
            // The hold may have died while the backend was verifying.
            discard_dead_hold(tun_hold, &r).await?;
            let reusing_hold = tun_hold.is_some();
            if !reusing_hold && tun.is_none() {
                tun = Some(
                    tokio::select! {
                        _ = cancel.cancelled() => Err(anyhow::Error::new(AttemptCancelled)),
                        started = start_tun_core(c, excluded, &device_settings, &r, &mut tun_log_jobs, false) => started,
                    }?,
                );
            } else if reusing_hold {
                r.event(
                    "INFO",
                    "TUN",
                    "Reusing held TUN from the previous attempt (routes stayed installed fail-closed during reconnect); re-verifying system routing",
                );
            } else if c.boolean("pre-tun-kill-switch") {
                r.event(
                    "INFO",
                    "TUN",
                    "Pre-TUN kill switch TUN already installed; verifying system routing now that the backend is verified",
                );
            } else {
                r.event(
                    "INFO",
                    "TUN",
                    "TUN started in parallel with verification; verifying system routing now that the backend is verified",
                );
            }
            // Throttled progress logging for the readiness loop: without
            // it, a 30s mismatch is invisible until the final error and
            // the live log cannot show whether the exit is converging.
            let readiness_checks = Arc::new(std::sync::atomic::AtomicU32::new(0));
            let last_mismatch_log: Arc<Mutex<Option<std::time::Instant>>> =
                Arc::new(Mutex::new(None));
            // First system exit-lookup failure in this readiness loop:
            // the downgrade to "exit IP unverified" only applies after
            // lookup failures persist >=5s, so transient route settling
            // still gets its retries first.
            let first_exit_lookup_failure: Arc<Mutex<Option<std::time::Instant>>> =
                Arc::new(Mutex::new(None));
            let ready = r
                .stage(
                    "TUN interface and route readiness",
                    wait_ready(
                        cancel.clone(),
                        Duration::from_secs(c.number("startup-timeout", 30)? as u64),
                        || {
                            if let Some(p) = tun.as_mut() {
                                p.check_running("TUN during startup")?;
                            }
                            if let Some(hold) = tun_hold.as_mut() {
                                hold.check_running()?;
                            }
                            if let Some(p) = core.as_mut() {
                                p.check_running("core during TUN startup")?;
                            }
                            if let Some(s) = &ssh {
                                ensure!(
                                    !s.is_closed(),
                                    "SSH session pool closed during TUN startup"
                                );
                            }
                            Ok(())
                        },
                        || async {
                            let check = readiness_checks
                                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                                + 1;
                            match crate::network::tun_interface_for(&device_ips).await? {
                                Some(name) => {
                                    *crate::runtime::lock_poison_tolerant(&observed_interface) = Some(name)
                                }
                                None => return Ok(false),
                            }
                            if require_exit_ip {
                                verify_system_dns(health_timeout).await?;
                                r.lock().checks["systemDns"] = json!("passed");
                            }
                            verify_policy_routes(&device_ips, excluded).await?;
                            if compare_exit {
                                // System DNS and owned routes have just
                                // passed above; HTTPS through the proxy
                                // passed earlier. Only the exit lookup
                                // itself may downgrade, never a mismatch.
                                let Some(expected) = expected_exit else {
                                    r.lock().checks["systemIpv4"] =
                                        json!("unverified_exit_ip");
                                    r.event("WARN", "TUN", "System DNS and owned TUN routes verified; exit IP unverified (proxy exit lookup failed earlier) — full-device routing is NOT exit-verified");
                                    return Ok(true);
                                };
                                let actual = match exit_ip(None, health_timeout).await {
                                    Ok(actual) => actual,
                                    Err(error) => {
                                        match exit_ip_decision(
                                            false,
                                            require_exit_ip,
                                            true,
                                            true,
                                            true,
                                        ) {
                                            ExitIpDecision::UnverifiedProceed => {
                                                let first = {
                                                    let mut slot = crate::runtime::lock_poison_tolerant(&first_exit_lookup_failure);
                                                    *slot.get_or_insert_with(std::time::Instant::now)
                                                };
                                                if first.elapsed() < Duration::from_secs(5) {
                                                    return Err(error.context(
                                                        "system exit lookup failing; retrying while routes settle",
                                                    ));
                                                }
                                                r.record_exit_unverified();
                                                r.lock().checks["systemIpv4"] =
                                                    json!("unverified_exit_ip");
                                                r.event("WARN", "TUN", format!("Exit IP unverified: system exit lookup failed on both providers for over 5s ({error:#}) while proxy HTTPS, system DNS and owned TUN routes pass. Proceeding WITHOUT exit verification; set -require-exit-ip to make this fatal."));
                                                return Ok(true);
                                            }
                                            _ => return Err(error),
                                        }
                                    }
                                };
                                if actual != expected {
                                    let mut last = crate::runtime::lock_poison_tolerant(&last_mismatch_log);
                                    if last.is_none_or(|at| {
                                        at.elapsed() >= Duration::from_secs(5)
                                    }) {
                                        *last = Some(std::time::Instant::now());
                                        r.event(
                                            "WARN",
                                            "TUN",
                                            format!(
                                                "TUN readiness check {check}: system IPv4 exit {actual} != proxy exit {expected}; routes may still be settling, retrying with a fresh connection"
                                            ),
                                        );
                                    }
                                }
                                matching_exit(expected, actual)?;
                                // With a cached exit, "passed" waits
                                // for the background proxy re-check;
                                // until then the check honestly reads
                                // cached_exit_verifying.
                                if !exit_from_cache
                                    || *crate::runtime::lock_poison_tolerant(&background_exit)
                                        == Some(true)
                                {
                                    r.lock().checks["systemIpv4"] = json!("passed");
                                }
                                if let Some(expected6) = expected_exit6 {
                                    match exit_ip_family(None, health_timeout, true).await {
                                        Ok(actual6) => {
                                            if actual6 != expected6 {
                                                r.event(
                                                    "WARN",
                                                    "TUN",
                                                    format!(
                                                        "TUN readiness check {check}: system IPv6 exit {actual6} != proxy exit {expected6}; retrying with a fresh connection"
                                                    ),
                                                );
                                            }
                                            ensure!(
                                                actual6 == expected6,
                                                "system IPv6 exit {actual6} differs from proxy exit {expected6}; IPv6 routing is not verified"
                                            );
                                            r.lock().checks["ipv6"] = json!("passed");
                                            r.record_exit_ips(Some(actual), Some(actual6));
                                            r.event("INFO", "TUN", format!("System DNS works; IPv4 exit {actual} and IPv6 exit {actual6} match the verified proxy exits"));
                                        }
                                        Err(error)
                                            if exit_ip_decision(
                                                false,
                                                require_exit_ip,
                                                true,
                                                true,
                                                true,
                                            ) == ExitIpDecision::UnverifiedProceed =>
                                        {
                                            r.record_exit_ips(Some(actual), None);
                                            r.record_exit_unverified();
                                            r.lock().checks["ipv6"] =
                                                json!("unverified_exit_ip");
                                            r.event("WARN", "TUN", format!("IPv6 exit unverified: system IPv6 exit lookup failed ({error:#}) while IPv4 exit {actual} matches the verified proxy exit. Proceeding WITHOUT IPv6 exit verification; set -require-exit-ip to make this fatal."));
                                        }
                                        Err(error) => {
                                            return Err(error.context("proxy has an IPv6 exit but the system IPv6 exit could not be determined; IPv6 capture is not verified"));
                                        }
                                    }
                                } else {
                                    r.record_exit_ips(Some(actual), None);
                                    r.event("INFO", "TUN", format!("System DNS works and IPv4 exit {actual} matches verified proxy exit"));
                                }
                            } else if !require_exit_ip {
                                r.event("INFO", "TUN", "TUN interface and routes are installed");
                            } else {
                                r.lock().checks["systemIpv4"] =
                                    json!("policy_not_compared");
                                r.event("INFO", "TUN", "Split routing policy verified: proxy HTTPS, system DNS and owned TUN routes checked; system exit may intentionally differ");
                            }
                            Ok(true)
                        },
                    ),
                )
                .await?;
            if !ready {
                Err::<(), _>(anyhow::Error::new(AttemptCancelled))?;
            }
            r.log("[+] Full-device routing ready");
        }
        // Only a session that reached "connected" holds its TUN across
        // reconnects.
        verification_passed = true;
        connected_at = Some(std::time::Instant::now());
        // An SSH server just answered and signed us in; a core has only
        // started. The strict tests ran before this point.
        r.connected(ssh.is_some() || require_exit_ip);
        if let Some(pool) = &ssh {
            // From here on a network change moves this pool to the new
            // network instead of ending the attempt.
            *crate::runtime::lock_poison_tolerant(handover) = Some(Handover {
                pool: pool.clone(),
                config: c.clone(),
                pin: pin.map(str::to_owned),
                first_key: tofu_key.clone(),
            });
        }
        if !require_exit_ip {
            // Test the tunnel now, in the background: proof for a core, the
            // first delay figure for SSH.
            r.lock().probe_requested.notify_one();
        }
        // 60s heartbeat while connected (item 3.5): measured
        // probe RTT percentiles, pool channels, real throughput
        // rates, refused count, pool health, log drops. Aborted
        // with the other attempt jobs on teardown.
        {
            let heartbeat_report = r.clone();
            let heartbeat_pool = ssh.clone();
            let heartbeat_cancel = cancel.clone();
            jobs.spawn(async move {
                loop {
                    tokio::select! {
                        _ = heartbeat_cancel.cancelled() => break,
                        _ = tokio::time::sleep(Duration::from_secs(60)) => {
                            let pool = heartbeat_pool.as_ref().map(|pool| {
                                (pool.live_count(), pool.target(), pool.load_snapshot())
                            });
                            heartbeat_report.heartbeat(pool);
                        }
                    }
                }
            });
        }
        let port = c.socks_port();
        let full_device = c.tun();
        monitor_connection_with_liveness(
            cancel.clone(),
            r.clone(),
            || {
                if let Some(message) = crate::runtime::lock_poison_tolerant(&listener_error).clone() {
                    return Err(anyhow::anyhow!(message)
                        .context(crate::recovery::FailureCategory::Core));
                }
                if r.core_auth_signals() >= 8 {
                    return Err(anyhow::anyhow!(
                        "the core logs repeatedly indicate the server is rejecting the credentials; check the UUID/password in the profile instead of retrying"
                    )
                    .context(crate::recovery::PermanentFailure::Authentication));
                }
                if let Some(p) = core.as_mut() {
                    p.check_running("core")?;
                }
                if let Some(p) = tun.as_mut() {
                    p.check_running("TUN")?;
                }
                if let Some(hold) = tun_hold.as_mut() {
                    hold.check_running()?;
                }
                if let Some(s) = &ssh
                    && s.is_closed()
                {
                    return Err(anyhow::anyhow!("SSH session pool closed"));
                }
                Ok(())
            },
            {
                // Set once the server has answered a keepalive ping, so a
                // server that never answers them cannot cause restarts.
                let ping_seen = Arc::new(std::sync::atomic::AtomicBool::new(false));
                // Routine probe planning: SSH mode pings at the SSH
                // layer most cycles and runs third-party HTTPS every
                // Nth cycle / after failures (see ProbePlanner);
                // Xray mode keeps HTTPS every cycle.
                let planner = Arc::new(Mutex::new(ProbePlanner::new(c.mode() == "ssh")));
                let pool_for_probe = ssh.clone();
                let endpoints_for_probe = c.probe_endpoints().unwrap_or_default();
                let report_for_probe = r.clone();
                let ips_for_probe = device_ips.clone();
                let excluded_for_probe = excluded.to_vec();
                let budget_for_probe = c.health_probe_budget();
                let idle_check = c.idle_check();
                let evidence = Arc::new(Mutex::new(CoreEvidence::default()));
                move || {
                    let report = report_for_probe.clone();
                    let probe_ips = ips_for_probe.clone();
                    let probe_excluded = excluded_for_probe.clone();
                    let budget = budget_for_probe;
                    let planner = planner.clone();
                    let pool = pool_for_probe.clone();
                    let endpoints = endpoints_for_probe.clone();
                    let ping_seen = ping_seen.clone();
                    let evidence = evidence.clone();
                    async move {
                        // Default: no third-party requests. Local routes,
                        // plus a keepalive ping to the user's own SSH
                        // server so a silently dead link is noticed early.
                        if !require_exit_ip {
                            if full_device {
                                tokio::time::timeout(
                                    budget,
                                    verify_policy_routes(&probe_ips, &probe_excluded),
                                )
                                .await
                                .context("route check timed out")??;
                            }
                            let Some(pool) = &pool else {
                                if !idle_check {
                                    return Ok(ProbeOutcome::Unchanged);
                                }
                                let check = crate::runtime::lock_poison_tolerant(&evidence)
                                    .next(
                                        report.upload_bytes().zip(report.download_bytes()),
                                        report.take_upstream_suspect(),
                                    );
                                return match check {
                                    CoreCheck::Proven => Ok(ProbeOutcome::Healthy(None)),
                                    CoreCheck::Quiet => Ok(ProbeOutcome::Unchanged),
                                    CoreCheck::Test => {
                                        let started = std::time::Instant::now();
                                        let result =
                                            light_check(port, budget.max(Duration::from_secs(8)), &endpoints).await;
                                        crate::runtime::lock_poison_tolerant(&evidence)
                                            .tested(result.is_ok());
                                        let exit = result.context(
                                            "no reply through the tunnel; the server may be down or blocking this connection",
                                        )?;
                                        report.record_exit_ips(
                                            exit.filter(IpAddr::is_ipv4),
                                            exit.filter(IpAddr::is_ipv6),
                                        );
                                        Ok(ProbeOutcome::Healthy(Some(started.elapsed())))
                                    }
                                };
                            };
                            let mut rtt = None;
                            {
                                use std::sync::atomic::Ordering;
                                let started = std::time::Instant::now();
                                match pool.ping_live(budget).await {
                                    Ok(_) => {
                                        ping_seen.store(true, Ordering::Relaxed);
                                        rtt = Some(started.elapsed());
                                    }
                                    Err(error) if ping_seen.load(Ordering::Relaxed) => {
                                        return Err(error.context(
                                            "SSH liveness probe failed (no keepalive reply)",
                                        ));
                                    }
                                    Err(_) => {}
                                }
                            }
                            return Ok(ProbeOutcome::Healthy(rtt));
                        }
                        let plan = crate::runtime::lock_poison_tolerant(&planner).plan();
                        let https_report = report.clone();
                        let planner_for_leg = planner.clone();
                        // Combined tunnel leg: SSH ping and/or HTTPS
                        // concurrently. HTTPS passing while ping
                        // fails teaches the planner the server
                        // ignores keepalives (fall back to HTTPS);
                        // ping failing alone is a tunnel failure
                        // judged by the download-bytes gate.
                        let tunnel_leg = async move {
                            let ping = async {
                                if plan.ssh_ping {
                                    match &pool {
                                        Some(pool) => Some(pool.ping_live(budget).await),
                                        None => None,
                                    }
                                } else {
                                    None
                                }
                            };
                            let https = async {
                                if plan.https {
                                    Some(
                                        verify_with_timeout(
                                            Some(port),
                                            Some(&https_report),
                                            budget,
                                            &endpoints,
                                        )
                                        .await
                                        .context("proxy health check failed"),
                                    )
                                } else {
                                    None
                                }
                            };
                            let (ping_result, https_result) = tokio::join!(ping, https);
                            let ping_ok = ping_result.as_ref().map(|r| r.is_ok());
                            let https_ok = https_result.as_ref().map(|r| r.is_ok());
                            let overall_ok = matches!(
                                (&ping_result, &https_result),
                                (_, Some(Ok(()))) | (Some(Ok(_)), None)
                            );
                            crate::runtime::lock_poison_tolerant(&planner_for_leg)
                                .record(ping_ok, https_ok, overall_ok);
                            if overall_ok {
                                return Ok(());
                            }
                            // HTTPS leg failed but SSH liveness
                            // passed: transport alive, forwarding/
                            // DNS degraded. The monitor suppresses
                            // restart inside a bounded window
                            // instead of counting this toward the
                            // 3-failure restart (degraded-server
                            // live log 2026-12-18).
                            if ping_ok == Some(true)
                                && let Some(Err(error)) = https_result
                            {
                                return Err(anyhow::Error::new(
                                    LivenessConfirmedDegraded(format!(
                                        "https leg failed while SSH liveness passed: {error:#}"
                                    )),
                                ));
                            }
                            if let Some(Err(error)) = https_result {
                                return Err(error);
                            }
                            match ping_result {
                                Some(Err(error)) => Err(error.context(
                                    "SSH liveness probe failed (no keepalive reply)",
                                )),
                                _ => Err(anyhow::anyhow!("health probe failed")),
                            }
                        };
                        let outcome = if full_device {
                            routine_probe_cycle(
                                budget,
                                Some(verify_system_dns(budget)),
                                tunnel_leg,
                                Some(async move {
                                    verify_policy_routes(&probe_ips, &probe_excluded).await
                                }),
                            )
                            .await?
                        } else {
                            routine_probe_cycle(
                                budget,
                                None::<std::future::Ready<Result<()>>>,
                                tunnel_leg,
                                None::<std::future::Ready<Result<()>>>,
                            )
                            .await?
                        };
                        if matches!(outcome, ProbeOutcome::Healthy(_)) {
                            report.event(
                                "INFO",
                                "HEALTH",
                                if split_policy {
                                    "Split-policy health passed: profile HTTPS, DNS and owned TUN routes"
                                } else if full_device && plan.https {
                                    "Health passed: HTTPS through tunnel, system DNS and owned TUN routes"
                                } else if full_device {
                                    "Health passed: SSH liveness, system DNS and owned TUN routes"
                                } else if plan.https {
                                    "Health passed: HTTPS through proxy"
                                } else {
                                    "Health passed: SSH liveness"
                                },
                            );
                        }
                        Ok(outcome)
                    }
                }
            },
            Duration::from_secs(1),
            crate::recovery::HEALTHY_PROBE_INTERVAL,
            // Upload-load liveness confirmation (speed-test upload
            // fix): SSH mode only. When a probe fails while upload
            // saturates the pipe, a keepalive reply from the
            // least-loaded session proves the tunnel alive; upload
            // bytes alone never suppress. 3s deadline: the ping
            // queues in russh's FIFO sender queue behind bulk
            // channel data on a saturated session, so it needs
            // more than one RTT, but must stay well inside the
            // suspect cadence. Xray mode passes None (unchanged).
            ssh.clone().map(|pool| {
                move || {
                    let pool = pool.clone();
                    async move { pool.ping_first_reply(Duration::from_secs(3)).await }
                }
            }),
        )
        .await
    }
    .await;
    let outcome = settle_outcome(outcome, cancel.is_cancelled(), user_cancel.is_cancelled());
    *crate::runtime::lock_poison_tolerant(handover) = None;
    *connected_for = connected_at
        .map(|at: std::time::Instant| at.elapsed())
        .unwrap_or_default();
    // Cached-exit background re-check verdict for the next attempt.
    match *crate::runtime::lock_poison_tolerant(&background_exit) {
        Some(true) => {
            if let Some(cached) = cached_exit.as_mut() {
                cached.verified_at = std::time::Instant::now();
            }
        }
        Some(false) => *cached_exit = None,
        None => {}
    }

    let tun_present = tun.is_some() || tun_hold.is_some();
    // Never install/keep a dead TUN in the hold: it owns no routes.
    // Discarding it here lets the next attempt start a fresh TUN (and
    // the core-restart budget apply) instead of looping on the corpse.
    let tun_alive = match (tun.as_mut(), tun_hold.as_mut()) {
        (Some(process), _) => process.is_alive(),
        (None, Some(hold)) => hold.dead_reason().is_none(),
        (None, None) => false,
    };
    if tun_present && !tun_alive && outcome.is_err() && !user_cancel.is_cancelled() {
        r.event(
            "WARN",
            "TUN",
            "TUN process exited; it will not be held fail-closed (its routes are gone). The next attempt starts a fresh TUN.",
        );
        for line in r.core_log_tail("TUN") {
            r.event("WARN", "TUN", format!("last TUN core output: {line}"));
        }
    }
    let keep_tun =
        keep_tun_fail_closed(
            outcome.is_err(),
            outcome
                .as_ref()
                .err()
                .is_some_and(crate::recovery::permanent),
            user_cancel.is_cancelled(),
            tun_present,
            tun_alive,
        ) && (verification_passed || tun_hold.is_some() || c.boolean("pre-tun-kill-switch"));
    // A TUN started in parallel whose verification never passed is
    // removed (teardown path), preserving pre-parallel failure
    // semantics instead of trapping traffic fail-closed on a
    // backend that never verified.
    if keep_tun {
        // Fail closed: stop the backend so the SOCKS port refuses and
        // hijacked DNS fails, but keep sing-box and its routes installed
        // across the backoff/reconnect. The orchestrator owns the hold.
        let pool = ssh.take();
        if let Some(pool) = &pool {
            pool.disconnect_all().await;
        }
        if let Some(p) = core.as_mut() {
            p.stop().await;
        }
        jobs.abort_all();
        while jobs.join_next().await.is_some() {}
        // Second pass after background jobs are dead: a
        // replenishment session installed after the first
        // disconnect snapshot must not survive into the next
        // attempt (server session limits / rate limiting).
        if let Some(pool) = &pool {
            pool.disconnect_all().await;
        }
        finish_core_logs(&mut log_jobs, &r).await;
        if tun_hold.is_none()
            && let Some(process) = tun.take()
        {
            *tun_hold = Some(TunHold {
                process,
                device_ips: device_ips.clone(),
                observed_interface: crate::runtime::lock_poison_tolerant(&observed_interface)
                    .clone(),
                excluded: excluded.to_vec(),
                log_jobs: std::mem::take(&mut tun_log_jobs),
            });
        } else if let Some(hold) = tun_hold.as_mut() {
            // Refresh the observed interface name for later teardown checks.
            if let Some(name) = crate::runtime::lock_poison_tolerant(&observed_interface).clone() {
                hold.observed_interface = Some(name);
            }
        }
        {
            let mut status = r.lock();
            if !status.recovery.is_object() {
                status.recovery = json!({});
            }
            status.recovery["tunHeldFailClosed"] = json!(true);
        }
        r.event(
            "WARN",
            "TUN",
            "Attempt failed; TUN and routes kept installed fail-closed during reconnect (tunnel traffic is blocked, not sent directly). Disconnect to remove them.",
        );
        return outcome;
    }

    // Teardown path: user disconnect, permanent error, or clean outcome.
    let mut cleanup_error = None;
    if let Some(hold) = tun_hold.take() {
        if let Err(error) = hold.teardown(&r).await {
            cleanup_error = Some(error);
        }
    } else if let Some(process) = tun.take() {
        let hold = TunHold {
            process,
            device_ips: device_ips.clone(),
            observed_interface: crate::runtime::lock_poison_tolerant(&observed_interface).clone(),
            excluded: excluded.to_vec(),
            log_jobs: std::mem::take(&mut tun_log_jobs),
        };
        if let Err(error) = hold.teardown(&r).await {
            cleanup_error = Some(error);
        }
    }
    let pool = ssh.take();
    if let Some(pool) = &pool {
        pool.disconnect_all().await;
    }
    if let Some(p) = core.as_mut() {
        p.stop().await;
    }
    jobs.abort_all();
    while jobs.join_next().await.is_some() {}
    if let Some(pool) = &pool {
        pool.disconnect_all().await;
    }
    finish_core_logs(&mut log_jobs, &r).await;
    r.event(
        "INFO",
        "CLEANUP",
        "Stopped networking processes and forwarding tasks; temporary configs released",
    );
    if let Some(error) = cleanup_error {
        return Err(error);
    }
    outcome
}

#[cfg(test)]
mod outcome_tests {
    use super::{AttemptCancelled, keep_tun_fail_closed, settle_outcome};
    use anyhow::{Error, Result};

    fn held(outcome: Result<()>, ended: bool, by_user: bool) -> bool {
        let outcome = settle_outcome(outcome, ended, by_user);
        let permanent = outcome
            .as_ref()
            .err()
            .is_some_and(crate::recovery::permanent);
        keep_tun_fail_closed(outcome.is_err(), permanent, by_user, true, true)
    }

    #[test]
    fn a_network_change_keeps_traffic_blocked_until_the_reconnect() {
        let cancelled = || Err(Error::new(AttemptCancelled));
        assert!(held(cancelled(), true, false));
        assert!(held(Ok(()), true, false));
        // Disconnecting still removes the TUN.
        assert!(!held(cancelled(), true, true));
        assert!(!held(Ok(()), true, true));
        assert!(!held(Ok(()), false, false));
        // Real failures keep their own meaning.
        assert!(held(Err(anyhow::anyhow!("lost")), true, false));
        let fatal = Error::new(crate::recovery::PermanentFailure::Identity);
        assert!(!held(Err(fatal), true, false));
    }
}

#[cfg(test)]
mod bind_message_tests {
    use super::bind_failure_message;
    use std::time::Duration;
    #[test]
    fn port_in_use_message_is_actionable() {
        let error = std::io::Error::from(std::io::ErrorKind::AddrInUse);
        let message = bind_failure_message("SOCKS", 1080, &error);
        assert!(message.contains("1080"), "{message}");
        assert!(message.contains("another process"), "{message}");
        assert!(message.contains("change the SOCKS port"), "{message}");
        let other = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        assert!(bind_failure_message("PAC", 1081, &other).contains("could not bind"));
    }

    struct FakeStatsSource {
        totals: std::collections::VecDeque<anyhow::Result<(u64, u64)>>,
    }
    impl crate::core::CoreStatsSource for FakeStatsSource {
        fn poll(
            &mut self,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = anyhow::Result<(u64, u64)>> + Send + '_>,
        > {
            let next = self
                .totals
                .pop_front()
                .unwrap_or_else(|| Err(anyhow::anyhow!("no more samples")));
            Box::pin(async move { next })
        }
    }

    #[tokio::test]
    async fn stats_poller_feeds_download_counter_from_fake_source() {
        use super::super::status::Reporter;
        let report = Reporter::default();
        assert_eq!(report.download_bytes(), None, "unavailable before any poll");
        let source = FakeStatsSource {
            totals: [
                Ok((1000, 5000)),
                Ok((1500, 9000)),
                Err(anyhow::anyhow!("core gone")),
            ]
            .into(),
        };
        // Short poll interval for the test; the error sample stops
        // the poller.
        super::run_stats_poller(
            source,
            report.clone(),
            tokio_util::sync::CancellationToken::new(),
            10085,
            Duration::from_millis(10),
        )
        .await;
        // The core is ours, so its first second of traffic counts too.
        assert_eq!(report.download_bytes(), Some(9000));
        assert_eq!(report.traffic_bytes(), Some(10500));
        assert!(
            report.snapshot()["quality"]["bytesAvailable"]
                .as_bool()
                .unwrap()
        );
    }
}
