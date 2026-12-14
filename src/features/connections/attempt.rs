//! Single connection attempt service
//!
//! Owns ordered startup, verified readiness, monitoring and cleanup for SSH or Xray plus optional TUN.
//! In full-device mode the TUN itself is owned by the orchestrator through
//! [`TunHold`]: a retryable failure keeps it alive fail-closed across
//! reconnects instead of removing routes during backoff.

use super::core_logs::capture;
use super::forwarding::socks_server;
use super::health::core_socks_ready;
use super::health::exit_ip;
use super::health::finish_core_logs;
use super::health::has_split_policy;
use super::health::matching_exit;
use super::health::monitor_connection;
use super::health::startup_work;
use super::health::verify_policy_routes;
use super::health::verify_system_dns;
use super::health::verify_with_timeout;
use super::health::wait_ready;
use super::pac::pac_server;
use super::status::Reporter;
use super::tun_hold::TunHold;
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
        .context("SOCKS port is already occupied")?;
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
            .context("PAC port is already occupied")?;
        r.event(
            "INFO",
            "PAC",
            format!("Serving PAC on 127.0.0.1:{pac_port}/proxy.pac"),
        );
        jobs.spawn(pac_server(pac, c.socks_port()));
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
        if c.mode() == "ssh" {
            let pool = Arc::new(tokio::select! {
                _ = cancel.cancelled() => Err(anyhow::Error::new(AttemptCancelled)),
                s = r.stage("SSH transport and authentication", transport::connect_ssh_pool_logged(c, pin, tofu_key, r.clone())) => s,
            }?);
            ssh = Some(pool.clone());
            jobs.spawn(socks_server(
                listener,
                pool,
                c.number("max-conns", 2000)? as usize,
                c.boolean("ssh-ipv4-only"),
                cancel.clone(),
                r.clone(),
                Duration::from_secs(c.number("ssh-channel-timeout", 30)? as u64),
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
        let expected_exit = if c.tun() && !split_policy {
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
        if c.tun() {
            let reusing_hold = tun_hold.is_some();
            if !reusing_hold {
                if let Some(name) = crate::network::tun_conflict(
                    &device_settings,
                    &crate::network::interface_addresses().await?,
                ) {
                    Err::<(), _>(anyhow::anyhow!("Configured TUN subnet overlaps interface {name}; choose unused private TUN addresses").context(crate::recovery::PermanentFailure::Configuration))?;
                }
                for route in excluded {
                    if let Some(ip) = route.split('/').next().and_then(|v| v.parse::<IpAddr>().ok())
                        && device_settings
                            .addresses
                            .iter()
                            .any(|a| a.overlaps(ip, if ip.is_ipv4() { 32 } else { 128 }))
                    {
                        Err::<(), _>(anyhow::anyhow!("Configured TUN subnet overlaps an upstream server; choose unused private TUN addresses").context(crate::recovery::PermanentFailure::Configuration))?;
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
                let mut p = tokio::select! {
                    _ = cancel.cancelled() => Err(anyhow::Error::new(AttemptCancelled)),
                    p = r.stage("TUN startup", CoreProcess::start(find_core(c.get("tun-binary", ""), &["sing-box"])?, Some(tun_config(c, excluded, std::env::consts::OS)), "", true)) => p,
                }?;
                r.event(
                    "INFO",
                    "TUN",
                    format!(
                        "Starting sing-box; PID={:?}; excluded upstream routes={}",
                        p.child().id(),
                        excluded.len()
                    ),
                );
                r.core_version("tun", &p);
                capture(&mut p, &r, &mut tun_log_jobs, "TUN");
                tun = Some(p);
            } else {
                r.event(
                    "INFO",
                    "TUN",
                    "Reusing held TUN from the previous attempt (routes stayed installed fail-closed during reconnect); re-verifying system routing",
                );
            }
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
                            match crate::network::tun_interface_for(&device_ips).await? {
                                Some(name) => {
                                    *observed_interface.lock().unwrap() = Some(name)
                                }
                                None => return Ok(false),
                            }
                            verify_system_dns(health_timeout).await?;
                            r.0.lock().unwrap().checks["systemDns"] = json!("passed");
                            if split_policy {
                                verify_policy_routes(&device_ips, excluded).await?;
                                r.0.lock().unwrap().checks["systemIpv4"] =
                                    json!("policy_not_compared");
                                r.event("INFO", "TUN", "Split routing policy verified: proxy HTTPS, system DNS and owned TUN routes checked; system exit may intentionally differ");
                            } else {
                                let actual = exit_ip(None, health_timeout).await?;
                                matching_exit(expected_exit.unwrap(), actual)?;
                                r.0.lock().unwrap().checks["systemIpv4"] = json!("passed");
                                r.event("INFO", "TUN", format!("System DNS works and IPv4 exit {actual} matches verified proxy exit; IPv6 is not independently verified"));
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
                async move {
                    if full_device {
                        // Cheap routine probe: system DNS (hijacked into the
                        // tunnel), one HTTPS check through the SOCKS tunnel,
                        // and owned-route presence. No exit-IP lookups here;
                        // those run after connect/reconnect only, so an
                        // external IP-echo outage cannot mark a healthy
                        // tunnel degraded.
                        verify_system_dns(health_timeout).await?;
                        verify_with_timeout(Some(port), Some(&report), health_timeout)
                            .await
                            .context("proxy health check failed")?;
                        verify_policy_routes(&probe_ips, &probe_excluded).await?;
                        report.event(
                            "INFO",
                            "HEALTH",
                            if split_policy {
                                "Split-policy health passed: profile HTTPS, DNS and owned TUN routes"
                            } else {
                                "Health passed: HTTPS through tunnel, system DNS and owned TUN routes"
                            },
                        );
                        Ok(())
                    } else {
                        verify_with_timeout(Some(port), Some(&report), health_timeout)
                            .await
                            .context("proxy health check failed")
                    }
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
    let keep_tun = keep_tun_fail_closed(
        outcome.is_err(),
        outcome
            .as_ref()
            .err()
            .is_some_and(crate::recovery::permanent),
        user_cancel.is_cancelled(),
        tun_present,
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
