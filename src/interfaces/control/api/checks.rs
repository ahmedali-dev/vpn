//! Tests of saved servers. They never touch the running connection.

use super::super::Control;
use super::super::http::Id;
use super::super::http::read;
use super::{load_profile, profile_config, store, tunnel_socks};
use crate::config::Config;
use crate::store::Profile;
use anyhow::{Context, Result, ensure};
use axum::extract::Request;
use serde_json::{Value, json};
use std::sync::Arc;

pub(super) async fn diagnose(c: &Arc<Control>, req: Request) -> Result<Value> {
    let request = read::<Id>(req).await?;
    let _guard = super::one_check(c)?;
    let profile = store(c, |store| store.list())?
        .into_iter()
        .find(|p| p.id == request.id)
        .context("profile not found")?;
    ensure!(
        !profile.locked,
        "Remove the old encrypted profiles before running diagnostics"
    );
    let config = Config::parse(&profile.args).map_err(|_| {
        anyhow::anyhow!("Invalid profile options; edit and save the profile before diagnosing")
    })?;
    let session = c.status().await?;
    let mut report = crate::diagnostics::run(&config).await;
    report["currentSession"] = json!({
        "scope":"Existing connection snapshot taken before preflight; may belong to a different profile. No new authentication or routing test was performed.",
        "state":session["state"],"checks":session["checks"],
        "sshAuthenticated":session["connection"]["sshAuthenticated"],
        "tlsTrust":session["connection"]["tlsTrust"],
        "sshTrust":session["connection"]["sshTrust"]
    });
    Ok(report)
}

pub(super) async fn latency(c: &Arc<Control>, req: Request) -> Result<Value> {
    // Credential-free TCP (+verified TLS where applicable) probe.
    // Returns {id, latencyMs, method, checkedAt, note?}; on probe
    // failure latencyMs/method are null and `error` explains why.
    let request = read::<Id>(req).await?;
    let _guard = super::one_check(c)?;
    let config = profile_config(&load_profile(c, request.id)?)?;
    let checked_at = now();
    let probe = crate::diagnostics::latency(&config).await;
    let ms = probe.as_ref().ok().map(|probe| probe.latency_ms);
    save_latency(c, request.id, ms, &checked_at);
    let mut out = json!({
        "id": request.id,
        "latencyMs": ms,
        "method": null,
        "checkedAt": checked_at,
    });
    match probe {
        Ok(probe) => {
            out["method"] = json!(probe.method);
            if let Some(note) = probe.note {
                out["note"] = json!(note);
            }
        }
        Err(error) => out["error"] = json!(error.to_string()),
    }
    Ok(out)
}

/// Login, delay and, if wanted, speed of one server, tested for real.
pub(super) async fn check(c: &Arc<Control>, req: Request) -> Result<Value> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct CheckRequest {
        id: i64,
        #[serde(default)]
        speed: bool,
    }
    let request = read::<CheckRequest>(req).await?;
    let _guard = super::one_check(c)?;
    let status = c.status().await?;
    let active = !["disconnected", "error"].contains(&status["state"].as_str().unwrap_or_default());
    ensure!(
        !active || status["tunActive"] != true,
        "Disconnect first. In full-device mode the test would go through the connected server"
    );
    let mut profile = load_profile(c, request.id)?;
    c.add_known_key(&mut profile.args)?;
    let config = profile_config(&profile)?;
    let checked_at = now();
    let result = crate::runtime::server_check::check_server(&config, request.speed).await?;
    let delay = result.delay_ms.map(|ms| ms as i64);
    save_latency(c, request.id, delay, &checked_at);
    let mut out = serde_json::to_value(result)?;
    out["checkedAt"] = json!(checked_at);
    // The reason may name the server; the saved result must not.
    let mut saved = out.clone();
    saved["error"] = Value::Null;
    let _ = store(c, |store| store.save_check(request.id, &saved));
    out["id"] = json!(request.id);
    Ok(out)
}

/// Keeps the last delay of a server. A failure to save is not a test failure.
fn save_latency(c: &Control, id: i64, ms: Option<i64>, checked_at: &str) {
    let _ = store(c, |store| store.record_latency(id, ms, checked_at));
}

fn now() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

pub(super) async fn benchmark(c: &Arc<Control>, req: Request) -> Result<Value> {
    // POST {id, url?}: 10 credential-free TCP probes to the
    // profile endpoint -> {id,name,checkedAt,attempts,
    // successes,samplesMs,p50Ms,p95Ms,jitterMs,lossPercent,
    // method:"tcp",throughput,throughputError?}. p50 is saved
    // via record_latency. `url` (user-supplied, no default)
    // adds download/upload throughput through the running
    // tunnel's SOCKS proxy; without a connected tunnel the
    // throughput fields are null and throughputError says so.
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct BenchmarkRequest {
        id: i64,
        #[serde(default)]
        url: Option<String>,
    }
    let request = read::<BenchmarkRequest>(req).await?;
    let _guard = super::one_check(c)?;
    let profile = load_profile(c, request.id)?;
    let config = profile_config(&profile)?;
    let status = c.status().await?;
    let socks = tunnel_socks(&status);
    let checked_at = now();
    let result = crate::diagnostics::benchmark(
        &config,
        socks,
        request.url.as_deref().filter(|u| !u.is_empty()),
    )
    .await?;
    let p50 = result.stats.p50_ms.map(|ms| ms.round() as i64);
    save_latency(c, request.id, p50, &checked_at);
    let mut out = serde_json::to_value(&result)?;
    add_benchmark_aliases(&mut out);
    out["id"] = json!(request.id);
    out["name"] = json!(profile.name);
    out["checkedAt"] = json!(checked_at);
    if result.stats.successes == 0 {
        out["error"] = json!("all benchmark probes failed to connect");
    }
    Ok(out)
}

pub(super) async fn benchmark_group(c: &Arc<Control>, req: Request) -> Result<Value> {
    // POST {group}: benchmark every profile in the group
    // sequentially (bounded), ranked best-first. Never
    // switches the live session. Returns {group,checkedAt,
    // bestProfileId,results:[{rank,id,name,...stats,error?}]}.
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct GroupRequest {
        group: String,
    }
    let request = read::<GroupRequest>(req).await?;
    let _guard = super::one_check(c)?;
    let mut profiles: Vec<Profile> = store(c, |store| store.list())?
        .into_iter()
        .filter(|p| p.group_name == request.group)
        .collect();
    let truncated = profiles.len() > 20;
    profiles.truncate(20);
    ensure!(!profiles.is_empty(), "no profiles in this group");
    let checked_at = now();
    let mut results: Vec<Value> = Vec::new();
    for profile in &profiles {
        let mut entry = match profile_config(profile) {
            Ok(config) => benchmark_one(c, profile.id, &config, &checked_at).await,
            Err(error) => json!({"error": error.to_string()}),
        };
        entry["id"] = json!(profile.id);
        entry["name"] = json!(profile.name);
        entry["checkedAt"] = json!(checked_at);
        results.push(entry);
    }
    // Rank: reachable first by p50, then loss; unreachable last.
    results.sort_by(|a, b| {
        rank(a)
            .partial_cmp(&rank(b))
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    let best = results
        .first()
        .filter(|r| !r["p50Ms"].is_null())
        .map(|r| r["id"].clone());
    for (index, entry) in results.iter_mut().enumerate() {
        entry["rank"] = json!(index + 1);
    }
    let ranked_ids: Vec<Value> = results.iter().map(|r| r["id"].clone()).collect();
    Ok(json!({
        "group": request.group,
        "checkedAt": checked_at,
        "bestProfileId": best,
        "rankedIds": ranked_ids,
        "truncated": truncated,
        "results": results,
    }))
}

async fn benchmark_one(c: &Control, id: i64, config: &Config, checked_at: &str) -> Value {
    let result = match crate::diagnostics::benchmark(config, None, None).await {
        Ok(result) => result,
        Err(error) => return json!({"error": error.to_string()}),
    };
    let p50 = result.stats.p50_ms.map(|ms| ms.round() as i64);
    save_latency(c, id, p50, checked_at);
    let mut out = serde_json::to_value(&result).unwrap_or_else(|_| json!({}));
    if result.stats.successes == 0 {
        out["error"] = json!("all benchmark probes failed to connect");
    }
    out
}

fn rank(result: &Value) -> (bool, f64, f64) {
    (
        result["p50Ms"].is_null(),
        result["p50Ms"].as_f64().unwrap_or(f64::MAX),
        result["lossPercent"].as_f64().unwrap_or(100.0),
    )
}

/// Alias fields the dashboard UI reads (`rttP50Ms`, top-level
/// throughput), alongside the canonical `p50Ms` / `throughput`.
fn add_benchmark_aliases(out: &mut Value) {
    out["rttP50Ms"] = out["p50Ms"].clone();
    out["rttP95Ms"] = out["p95Ms"].clone();
    out["downloadMbps"] = out["throughput"]["downloadMbps"].clone();
    out["uploadMbps"] = out["throughput"]["uploadMbps"].clone();
}
