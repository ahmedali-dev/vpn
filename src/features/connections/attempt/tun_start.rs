//! Starting the sing-box TUN, and discarding a held one that has died.

use crate::config::Config;
use crate::core::{CoreProcess, find_core, tun_config};
use crate::features::connections::core_logs::capture;
use crate::features::connections::status::Reporter;
use crate::features::connections::tun_hold::{HoldAction, TunHold, hold_action};
use anyhow::Result;
use serde_json::json;
use std::net::IpAddr;
use tokio::task::JoinSet;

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
pub(super) async fn start_tun_core(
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
    if c.mode() == "wireguard" && c.ipv4_only() {
        r.event("INFO", "TUN", "This WireGuard server has no IPv6: apps are given IPv4 addresses only and IPv6 connections are refused.");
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
    crate::features::connections::tun_ownership::record_tun_started(
        r,
        process.pid(),
        &device_settings.ips(),
        c.mode(),
    );
    capture(&mut process, r, tun_log_jobs, "TUN");
    Ok(process)
}

/// If the held TUN process has exited, discard the hold (verified
/// teardown) so the attempt starts a fresh TUN instead of reusing a
/// corpse. Returns true when a dead hold was discarded. Live log
/// 2026-12-15: sing-box exited status 0 after 445s connected; attempts
/// 2-9 reused the dead hold and failed readiness in 1-4ms forever,
/// while the log falsely claimed routes were held fail-closed.
pub(super) async fn discard_dead_hold(
    tun_hold: &mut Option<TunHold>,
    r: &Reporter,
) -> Result<bool> {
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
