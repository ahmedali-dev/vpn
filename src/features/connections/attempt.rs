//! Single connection attempt service
//!
//! Owns ordered startup, verified readiness, monitoring and cleanup for SSH or Xray plus optional TUN.
//! In full-device mode the TUN itself is owned by the orchestrator through
//! [`TunHold`]: a retryable failure keeps it alive fail-closed across
//! reconnects instead of removing routes during backoff.

use super::core_logs::capture;
use super::forwarding::socks_server;
use super::health::ExitCheckPolicy;
use super::health::ProbeOutcome;
use super::health::core_socks_ready;
use super::health::exit_check_policy;
use super::health::exit_ip;
use super::health::exit_ip_family;
use super::health::finish_core_logs;
use super::health::has_split_policy;
use super::health::matching_exit;
use super::health::monitor_connection;
use super::health::routine_probe_cycle;
use super::health::startup_work;
use super::health::verify_policy_routes;
use super::health::verify_system_dns;
use super::health::verify_with_timeout;
use super::health::wait_ready;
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
use crate::core::xray_config;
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
        r.0.lock().unwrap().checks["mssClamp"] = json!("unsupported_by_core");
    }
    if kill_switch {
        r.event("INFO", "TUN", "Pre-TUN kill switch: installing TUN routes before backend verification; captured traffic fails closed until the tunnel is verified. Disconnect at any time to remove the routes.");
    }
    let mut process = r
        .stage(
            "TUN startup",
            CoreProcess::start(
                find_core(c.get("tun-binary", ""), &["sing-box"])?,
                Some(tun_config(c, excluded, std::env::consts::OS)),
                "",
                true,
            ),
        )
        .await?;
    r.event(
        "INFO",
        "TUN",
        format!(
            "Starting sing-box; PID={:?}; excluded upstream routes={}",
            process.child().id(),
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
    let hold = tun_hold.take().expect("dead hold checked above");
    hold.teardown(r).await?;
    Ok(true)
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
) -> Result<()> {
    let health_timeout = c.health_timeout();
    let device_settings = crate::tun::Settings::from_config(c)?;
    let device_ips = device_settings.ips();
    let split_policy = has_split_policy(c)?;
    let compare_exit = exit_check_policy(c)? == ExitCheckPolicy::Compare;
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
        let hold = tun_hold.take().expect("hold checked above");
        hold.teardown(&r).await?;
    }
    let listener = TcpListener::bind(("127.0.0.1", c.socks_port()))
        .await
        .map_err(|error| {
            let message = bind_failure_message("SOCKS", c.socks_port(), &error);
            anyhow::Error::new(error).context(message)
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
            // so the pool does not degrade 2->1 for the whole session. A
            // host-key identity failure during replenishment is fatal:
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
                    loop {
                        tokio::select! {
                            _ = cancel.cancelled() => break,
                            _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                        }
                        if pool.is_closed() {
                            break;
                        }
                        if !pool.needs_replenishment() {
                            degraded_announced = false;
                            continue;
                        }
                        if !degraded_announced {
                            degraded_announced = true;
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
                        }
                        match transport::connect_ssh_logged(
                            &config,
                            pin.as_deref(),
                            tofu.clone(),
                            report.clone(),
                        )
                        .await
                        {
                            Ok(session) => {
                                if pool.replace_closed(std::sync::Arc::new(session)) {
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
                                report.event(
                                    "WARN",
                                    "SSH",
                                    format!("SSH pool replenishment failed: {error:#}"),
                                );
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
                listener_error.clone(),
            ));
        } else {
            drop(listener);
            let names = if c.mode() == "v2ray" {
                vec!["v2ray", "xray"]
            } else {
                vec!["xray"]
            };
            let binary = find_core(c.get("v2ray-binary", ""), &names)?;
            // Bounded in-attempt restart if the core process dies during
            // startup; a config-validation failure is permanent and is not
            // retried here. Readiness is probed through the core's SOCKS
            // interface, not just by an open port.
            let mut restarts = 0u32;
            let ready = loop {
                let generated = if c.get("v2ray-config", "").is_empty() {
                    Some(xray_config(c, &c.protocol()?, pin))
                } else {
                    None
                };
                let mut p = tokio::select! {
                    _ = cancel.cancelled() => Err(anyhow::Error::new(AttemptCancelled)),
                    p = r.stage("Core startup", CoreProcess::start(binary.clone(), generated, c.get("v2ray-config", ""), false)) => p,
                }?;
                r.event(
                    "INFO",
                    "CORE",
                    format!("Started core; PID={:?}", p.child().id()),
                );
                r.core_version("proxy", &p);
                capture(&mut p, &r, &mut log_jobs, "CORE");
                core = Some(p);
                let port = c.socks_port();
                match wait_ready(
                    cancel.clone(),
                    Duration::from_secs(c.number("startup-timeout", 30)? as u64),
                    || core.as_mut().unwrap().check_running("core during startup"),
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
        }
        r.state("verifying");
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
                verify_with_timeout(Some(c.socks_port()), Some(&r), health_timeout),
            ),
        )
        .await?;
        if verified.is_none() {
            Err::<(), _>(anyhow::Error::new(AttemptCancelled))?;
        }
        r.0.lock().unwrap().checks["proxyHttps"] = json!("passed");
        r.log("[+] HTTPS traffic verified through SOCKS");
        // Exit-IP comparison runs after connect and after every reconnect
        // (here), not on every routine health probe.
        let expected_exit = if c.tun() && compare_exit {
            let value = startup_work(
                cancel.clone(),
                || {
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
                },
                exit_ip(Some(c.socks_port()), health_timeout),
            )
            .await
            .context("could not determine proxy IPv4 exit")?;
            if value.is_none() {
                Err::<(), _>(anyhow::Error::new(AttemptCancelled))?;
            }
            value
        } else {
            None
        };
        // IPv6 exit verification when v6 capture is present (always, unless
        // SSH IPv4-compatibility filters it): if the proxy has a v6 exit,
        // the system must match it after TUN startup. A proxy without v6 is
        // reported, not fatal — many servers are v4-only.
        let expected_exit6 = if c.tun()
            && compare_exit
            && !(c.mode() == "ssh" && c.boolean("ssh-ipv4-only"))
        {
            match exit_ip_family(Some(c.socks_port()), health_timeout.min(Duration::from_secs(10)), true).await {
                Ok(ip) => Some(ip),
                Err(error) => {
                    r.event("WARN", "TUN", format!("Proxy IPv6 exit unavailable; IPv6 exit will not be verified: {error:#}"));
                    r.0.lock().unwrap().checks["ipv6"] = json!("proxy_unavailable");
                    None
                }
            }
        } else {
            None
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
            } else {
                r.event(
                    "INFO",
                    "TUN",
                    "Pre-TUN kill switch TUN already installed; verifying system routing now that the backend is verified",
                );
            }
            // Throttled progress logging for the readiness loop: without
            // it, a 30s mismatch is invisible until the final error and
            // the live log cannot show whether the exit is converging.
            let readiness_checks = Arc::new(std::sync::atomic::AtomicU32::new(0));
            let last_mismatch_log: Arc<Mutex<Option<std::time::Instant>>> =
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
                                    *observed_interface.lock().unwrap() = Some(name)
                                }
                                None => return Ok(false),
                            }
                            verify_system_dns(health_timeout).await?;
                            r.0.lock().unwrap().checks["systemDns"] = json!("passed");
                            verify_policy_routes(&device_ips, excluded).await?;
                            if compare_exit {
                                let actual = exit_ip(None, health_timeout).await?;
                                let expected = expected_exit.unwrap();
                                if actual != expected {
                                    let mut last = last_mismatch_log.lock().unwrap();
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
                                r.0.lock().unwrap().checks["systemIpv4"] = json!("passed");
                                if let Some(expected6) = expected_exit6 {
                                    let actual6 = exit_ip_family(None, health_timeout, true)
                                        .await
                                        .context("proxy has an IPv6 exit but the system IPv6 exit could not be determined; IPv6 capture is not verified")?;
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
                                    r.0.lock().unwrap().checks["ipv6"] = json!("passed");
                                    r.record_exit_ips(Some(actual), Some(actual6));
                                    r.event("INFO", "TUN", format!("System DNS works; IPv4 exit {actual} and IPv6 exit {actual6} match the verified proxy exits"));
                                } else {
                                    r.record_exit_ips(Some(actual), None);
                                    r.event("INFO", "TUN", format!("System DNS works and IPv4 exit {actual} matches verified proxy exit"));
                                }
                            } else {
                                r.0.lock().unwrap().checks["systemIpv4"] =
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
            r.log("[+] Full-device routing verified");
        }
        connected_at = Some(std::time::Instant::now());
        r.connected();
        let port = c.socks_port();
        let full_device = c.tun();
        monitor_connection(
            cancel.clone(),
            r.clone(),
            || {
                if let Some(message) = listener_error.lock().unwrap().clone() {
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
            || {
                let report = r.clone();
                let probe_ips = device_ips.clone();
                let probe_excluded = excluded.to_vec();
                let budget = c.health_probe_budget();
                async move {
                    // Routine probe: parallel legs under one hard budget
                    // (health-probe-budget, default 5s), separate from the
                    // connect-time health-timeout. No exit-IP lookups here;
                    // those run after connect/reconnect only.
                    let https_report = report.clone();
                    let outcome = if full_device {
                        routine_probe_cycle(
                            budget,
                            Some(verify_system_dns(budget)),
                            async move {
                                verify_with_timeout(Some(port), Some(&https_report), budget)
                                    .await
                                    .context("proxy health check failed")
                            },
                            Some(async move {
                                verify_policy_routes(&probe_ips, &probe_excluded).await
                            }),
                        )
                        .await?
                    } else {
                        routine_probe_cycle(
                            budget,
                            None::<std::future::Ready<Result<()>>>,
                            async move {
                                verify_with_timeout(Some(port), Some(&https_report), budget)
                                    .await
                                    .context("proxy health check failed")
                            },
                            None::<std::future::Ready<Result<()>>>,
                        )
                        .await?
                    };
                    if outcome == ProbeOutcome::Healthy {
                        report.event(
                            "INFO",
                            "HEALTH",
                            if split_policy {
                                "Split-policy health passed: profile HTTPS, DNS and owned TUN routes"
                            } else if full_device {
                                "Health passed: HTTPS through tunnel, system DNS and owned TUN routes"
                            } else {
                                "Health passed: HTTPS through proxy"
                            },
                        );
                    }
                    Ok(outcome)
                }
            },
            Duration::from_secs(1),
            crate::recovery::HEALTHY_PROBE_INTERVAL,
        )
        .await
    }
    .await;
    let outcome = match outcome {
        Err(error) if error.is::<AttemptCancelled>() => Ok(()),
        other => other,
    };
    *connected_for = connected_at
        .map(|at: std::time::Instant| at.elapsed())
        .unwrap_or_default();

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
    let keep_tun = keep_tun_fail_closed(
        outcome.is_err(),
        outcome
            .as_ref()
            .err()
            .is_some_and(crate::recovery::permanent),
        user_cancel.is_cancelled(),
        tun_present,
        tun_alive,
    );
    if keep_tun {
        // Fail closed: stop the backend so the SOCKS port refuses and
        // hijacked DNS fails, but keep sing-box and its routes installed
        // across the backoff/reconnect. The orchestrator owns the hold.
        if let Some(pool) = ssh.take() {
            pool.disconnect_all().await;
        }
        if let Some(p) = core.as_mut() {
            p.stop().await;
        }
        jobs.abort_all();
        while jobs.join_next().await.is_some() {}
        finish_core_logs(&mut log_jobs, &r).await;
        if tun_hold.is_none() {
            *tun_hold = Some(TunHold {
                process: tun.take().expect("tun present when keeping"),
                device_ips: device_ips.clone(),
                observed_interface: observed_interface.lock().unwrap().clone(),
                excluded: excluded.to_vec(),
                log_jobs: std::mem::take(&mut tun_log_jobs),
            });
        } else if let Some(hold) = tun_hold.as_mut() {
            // Refresh the observed interface name for later teardown checks.
            if let Some(name) = observed_interface.lock().unwrap().clone() {
                hold.observed_interface = Some(name);
            }
        }
        {
            let mut status = r.0.lock().unwrap();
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
            observed_interface: observed_interface.lock().unwrap().clone(),
            excluded: excluded.to_vec(),
            log_jobs: std::mem::take(&mut tun_log_jobs),
        };
        if let Err(error) = hold.teardown(&r).await {
            cleanup_error = Some(error);
        }
    }
    if let Some(pool) = ssh.take() {
        pool.disconnect_all().await;
    }
    if let Some(p) = core.as_mut() {
        p.stop().await;
    }
    jobs.abort_all();
    while jobs.join_next().await.is_some() {}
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
mod bind_message_tests {
    use super::bind_failure_message;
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
}
