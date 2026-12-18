//! Connection retry orchestrator
//!
//! Coordinates attempts, recovery policy, network-change cancellation and transport/core selection.
//! Owns the fail-closed TUN hold, the resolved-endpoint cache and the TLS pin
//! cache across reconnects.

use super::attempt::AttemptCancelled;
use super::attempt::run_once;
use super::preparation::EndpointCache;
use super::preparation::prepare;
use super::status::Reporter;
use super::tun_hold::TunHold;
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

pub(super) async fn run(mut c: Config, cancel: CancellationToken, r: Reporter) -> Result<()> {
    ensure!(
        !c.tun() || is_admin(),
        "full-device TUN requires the administrator helper"
    );
    // Orphan TUN recovery (L-2): before the first attempt, reclaim or warn
    // about a sing-box left behind by a crashed previous process. Earliest
    // safe point in the session; never kills on uncertain identity.
    if let Some(warning) = super::tun_ownership::sweep_orphan_tun(&r).await {
        let mut status = r.0.lock().unwrap();
        if !status.recovery.is_object() {
            status.recovery = json!({});
        }
        status.recovery["orphanTunWarning"] = json!(warning);
    }
    let (host, port, sni, setting, ca) = if c.mode() == "ssh" {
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
        (
            p.address,
            p.port as u16,
            p.effective_sni,
            if p.security == "tls" {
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
    r.0.lock().unwrap().connection =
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
        let mut status = r.0.lock().unwrap();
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
    let mut tun_hold: Option<TunHold> = None;
    // Network generation for which a fail-closed cached-endpoint attempt
    // has already been made after a network change (escape hatch below).
    let mut escape_tried_generation: Option<u64> = None;
    let mut core_restarts_left = CORE_RESTART_BUDGET;
    let tofu_key = Arc::new(Mutex::new(None));
    let (_network_task, mut network) =
        crate::network::watch_network(&c, cancel.clone(), r.clone())?;
    let mut retries = RetryPolicy::default();
    let mut attempt = 0u64;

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
        // system resolver is hijacked into the down tunnel, so the first
        // attempt after a network change dials the cached endpoint with the
        // TUN (and its exclusions) untouched. Only if that also fails do we
        // tear the TUN down to re-resolve: that brief window is logged, and
        // it is the only non-permanent, non-user TUN teardown.
        let generation = network.borrow().generation;
        if let Some(cache) = &endpoint_cache
            && cache.generation != generation
        {
            if tun_hold.is_some() && escape_tried_generation != Some(generation) {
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
        let _network_guard =
            crate::network::interrupt_on_change(network.clone(), attempt_cancel.clone());
        attempt += 1;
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
            let mut status = r.0.lock().unwrap();
            status.connection["sshAuthenticated"] = json!(false);
            status.connection["sshTrust"] = json!("pending");
        }
        r.0.lock().unwrap().checks = json!({"proxyHttps":"pending","systemDns":if c.tun(){"pending"}else{"not_applicable"},"systemIpv4":if c.tun(){"pending"}else{"not_applicable"},"ipv6":"not_verified"});
        {
            let mut status = r.0.lock().unwrap();
            if !status.recovery.is_object() {
                status.recovery = json!({});
            }
            status.recovery["attempt"] = json!(attempt);
            status.recovery["attemptStartedAt"] = json!(chrono::Utc::now().to_rfc3339());
            status.recovery["consecutiveFailures"] = json!(retries.failures());
            status.recovery["slowRetry"] = json!(retries.is_slow());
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
                cache.apply_rotated(&mut c, attempt - 1);
                r.event(
                    "INFO",
                    "DNS",
                    "Using cached upstream endpoint and route exclusions from the previous attempt",
                );
                cache.excluded.clone()
            } else {
                let cache = tokio::select! {
                    _ = attempt_cancel.cancelled() => Err(anyhow::Error::new(AttemptCancelled)),
                    value = r.stage("DNS preparation", prepare(&mut c, &r, generation)) => value.context("upstream DNS preparation failed"),
                }?;
                let excluded = cache.excluded.clone();
                endpoint_cache = Some(cache);
                excluded
            };
            let pin = if setting == "insecure" && compatibility_pin.is_some() {
                compatibility_pin.clone()
            } else if setting != "insecure" && cached_pin.is_some() {
                pin_from_cache = true;
                cached_pin.clone().expect("checked above")
            } else {
                let pin = tokio::select! {
                    _ = attempt_cancel.cancelled() => Err(anyhow::Error::new(AttemptCancelled)),
                    value = r.stage("TLS discovery", async { tokio::time::timeout(Duration::from_secs(45), transport::resolve_pin(&host,port,&sni,&setting,&ca,c.get("tls-version","auto"))).await.context("TLS discovery timed out after 45s")? }) => value.context("TLS certificate discovery/verification failed"),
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
            )
            .await
        }
        .await;
        let result = match result {
            Err(error) if error.is::<AttemptCancelled>() => Ok(()),
            other => other,
        };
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
        r.event(
            "ERROR",
            "CONNECT",
            format!(
                "Attempt {attempt} failed after {}ms; connected={}ms: {error:#}",
                started.elapsed().as_millis(),
                connected.as_millis()
            ),
        );
        if error.is::<crate::network::NetworkChanged>() {
            retries = RetryPolicy::default();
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
        let core_restart = !permanent(&error)
            && crate::recovery::core_restart_eligible(category)
            && core_restarts_left > 0;
        let terminal = permanent(&error) && !rediscover_pin;
        let delay = if terminal {
            None
        } else if rediscover_pin {
            Some(Duration::from_secs(2))
        } else if core_restart {
            core_restarts_left -= 1;
            r.event(
                "WARN",
                "RECONNECT",
                format!(
                    "Core process failure; restarting without consuming the retry budget ({core_restarts_left} core restart(s) left)"
                ),
            );
            Some(Duration::from_secs(2))
        } else {
            retries.failed(connected, rand::random::<f64>())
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
        {
            let mut status = r.0.lock().unwrap();
            let reason: String = status
                .redactor
                .clean(&format!("{error:#}"))
                .chars()
                .take(4000)
                .collect();
            status.recovery["lastFailure"] = json!({"reason":reason,"terminal":terminal,"category":category,"troubleshooting":crate::recovery::troubleshooting(category),"at":chrono::Utc::now().to_rfc3339()});
            status.recovery["consecutiveFailures"] = json!(retries.failures());
            status.recovery["slowRetry"] = json!(retries.is_slow());
            if status.recovery["recoveryStartedAt"].is_null() {
                status.recovery["recoveryStartedAt"] = json!(chrono::Utc::now().to_rfc3339());
            }
            status.recovery["nextRetryAt"] = json!(delay.map(|d| {
                (chrono::Utc::now() + chrono::Duration::milliseconds(d.as_millis() as i64))
                    .to_rfc3339()
            }));
        }
        let Some(delay) = delay else {
            r.event(
                "ERROR",
                "RECONNECT",
                "Stopped: credentials, trust, permissions or configuration require attention",
            );
            break 'session Err(error);
        };
        r.event(
            "WARN",
            "RECONNECT",
            format!(
                "Retrying in {}ms; consecutive failures={}{}",
                delay.as_millis(),
                retries.failures(),
                if retries.is_slow() {
                    " (slow-retry mode, about every 60s until the network recovers; disconnect to stop)"
                } else {
                    ""
                }
            ),
        );
        tokio::select! {
            _ = cancel.cancelled() => break 'session Ok(()),
            _ = attempt_cancel.cancelled() => { retries = RetryPolicy::default(); },
            _ = tokio::time::sleep(delay) => ()
        }
    };

    // Belt and braces: no exit path may leave a held TUN installed.
    if let Some(hold) = tun_hold.take()
        && let Err(error) = hold.teardown(&r).await
    {
        return Err(error);
    }
    result
}
