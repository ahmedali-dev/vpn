//! Application API use cases
//!
//! Handles local profiles, sharing, diagnostics, logs and connection commands.

use super::Control;
use super::diagnostics::bundle;
use super::helper::helper_request;
use super::http::Args;
use super::http::Attach;
use super::http::BulkImport;
use super::http::Favorite;
use super::http::Id;
use super::http::Import;
use super::http::Link;
use super::http::LogFile;
use super::http::Pref;
use super::http::Reconnect;
use super::http::RecordResult;
use super::http::Server;
use super::http::Share;
use super::http::read;
use crate::config::Config;
use crate::config::Protocol;
use crate::logging;
use crate::sharing;
use crate::store::Profile;
use anyhow::Context;
use anyhow::Result;
use anyhow::ensure;
use axum::extract::Request;
use serde_json::Value;
use serde_json::json;
use std::sync::Arc;
use std::sync::atomic::Ordering;

pub(super) async fn api(c: Arc<Control>, path: &str, req: Request) -> Result<Value> {
    match path {
        "/api/updates/check" => {
            return Ok(serde_json::to_value(
                crate::features::updates::check().await?,
            )?);
        }
        "/api/updates/open" => {
            #[derive(serde::Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Tag {
                tag: String,
            }
            let url = crate::features::updates::release_url(&read::<Tag>(req).await?.tag)?;
            tokio::task::spawn_blocking(move || webbrowser::open(&url)).await??;
        }
        "/api/status" => return c.status().await,
        "/api/logs" => {
            let retention = logging::LogRetention::for_log_dir(&c.log_dir()?);
            return Ok(
                json!({"directory":c.log_dir()?.to_string_lossy(),"files":logging::list(&c.log_dir()?)?,"maxFiles":retention.max_files,"maxFileBytes":retention.max_file_bytes()}),
            );
        }
        "/api/settings/log-retention" => {
            // GET -> current retention; POST {maxFileMib?, maxFiles?}
            // validates and stores app_settings log-max-file-mib /
            // log-max-files. Applies from the next session/app start
            // (read at logger init); a live session keeps its limits.
            let log_dir = c.log_dir()?;
            if req.method() == axum::http::Method::GET {
                return Ok(log_retention_json(logging::LogRetention::for_log_dir(
                    &log_dir,
                )));
            }
            #[derive(serde::Deserialize)]
            #[serde(deny_unknown_fields, rename_all = "camelCase")]
            struct Retention {
                max_file_mib: Option<u64>,
                max_files: Option<usize>,
            }
            let request = read::<Retention>(req).await?;
            ensure!(
                request.max_file_mib.is_some() || request.max_files.is_some(),
                "provide maxFileMib and/or maxFiles"
            );
            let current = logging::LogRetention::for_log_dir(&log_dir);
            let updated = logging::LogRetention::validate(
                request.max_file_mib.unwrap_or(current.max_file_mib),
                request.max_files.unwrap_or(current.max_files),
            )?;
            updated.save_for_log_dir(&log_dir)?;
            return Ok(log_retention_json(updated));
        }
        "/api/logs/read" => {
            let p = read::<LogFile>(req).await?;
            return Ok(json!({"name":p.name,"text":logging::read(&c.log_dir()?,&p.name)?}));
        }
        "/api/start" => c.start(read::<Args>(req).await?.args).await?,
        "/api/stop" => c.stop().await?,
        "/api/nudge" => {
            if let Some(url) = c.helper_url().await {
                return helper_request(&url, "nudge", Some(json!({}))).await;
            }
            if let Some(session) = c.session.lock().await.as_ref() {
                session.report.nudge();
            }
        }
        // Saves the reconnect settings and applies them to a running session.
        "/api/settings/reconnect" => return c.save_reconnect(read::<Reconnect>(req).await?).await,
        // Helper side of the same change; nothing is stored there.
        "/api/reconnect" => c.apply_reconnect(read::<Reconnect>(req).await?).await?,
        "/api/profiles/test" => {
            let args = read::<Args>(req).await?.args;
            let _guard = c
                .diagnosing
                .try_lock()
                .context("Another check is already running")?;
            return Ok(crate::diagnostics::test_profile(&Config::parse(&args)?).await);
        }
        "/api/quit" => {
            c.stop().await?;
            c.cancel.cancel();
        }
        "/api/lease" => {
            ensure!(c.helper_only, "lease only applies to helper");
            c.last_lease
                .store(c.epoch.elapsed().as_secs(), Ordering::Relaxed);
        }
        "/api/helper/attach" => c.attach(&read::<Attach>(req).await?.url).await?,
        "/api/import" => {
            return Ok(serde_json::to_value(Protocol::parse_import(
                &read::<Link>(req).await?.link,
            )?)?);
        }
        "/api/profiles/diagnose" => {
            let request = read::<Id>(req).await?;
            let _guard = c
                .diagnosing
                .try_lock()
                .context("A profile diagnostic is already running")?;
            let profile = crate::runtime::lock_poison_tolerant(&c.store)
                .as_ref()
                .context("profiles unavailable")?
                .list()?
                .into_iter()
                .find(|p| p.id == request.id)
                .context("profile not found")?;
            ensure!(
                !profile.locked,
                "Remove the old encrypted profiles before running diagnostics"
            );
            let config = Config::parse(&profile.args).map_err(|_| {
                anyhow::anyhow!(
                    "Invalid profile options; edit and save the profile before diagnosing"
                )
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
            return Ok(report);
        }
        "/api/diagnostics" => {
            let s = c.status().await?;
            let profiles = crate::runtime::lock_poison_tolerant(&c.store)
                .as_ref()
                .and_then(|store| store.list().ok())
                .unwrap_or_default();
            return Ok(bundle(&s, &profiles));
        }
        "/api/prefs" => {
            // GET returns the full preferences object; POST {key,value}
            // sets one allowlisted key and returns the full object.
            if req.method() == axum::http::Method::GET {
                return crate::runtime::lock_poison_tolerant(&c.store)
                    .as_ref()
                    .context("profiles unavailable")?
                    .prefs();
            }
            let pref = read::<Pref>(req).await?;
            return crate::runtime::lock_poison_tolerant(&c.store)
                .as_mut()
                .context("profiles unavailable")?
                .set_pref(&pref.key, &pref.value);
        }
        "/api/profiles/latency" => {
            // Credential-free TCP (+verified TLS where applicable) probe.
            // Returns {id, latencyMs, method, checkedAt, note?}; on probe
            // failure latencyMs/method are null and `error` explains why.
            let request = read::<Id>(req).await?;
            let _guard = c
                .diagnosing
                .try_lock()
                .context("A profile diagnostic is already running")?;
            let profile = crate::runtime::lock_poison_tolerant(&c.store)
                .as_ref()
                .context("profiles unavailable")?
                .list()?
                .into_iter()
                .find(|p| p.id == request.id)
                .context("profile not found")?;
            ensure!(
                !profile.locked && !profile.needs_credentials,
                "profile credentials unavailable"
            );
            let config = Config::parse(&profile.args).map_err(|_| {
                anyhow::anyhow!(
                    "Invalid profile options; edit and save the profile before measuring latency"
                )
            })?;
            let checked_at = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
            match crate::diagnostics::latency(&config).await {
                Ok(probe) => {
                    if let Some(store) = crate::runtime::lock_poison_tolerant(&c.store).as_mut() {
                        let _ =
                            store.record_latency(request.id, Some(probe.latency_ms), &checked_at);
                    }
                    let mut out = json!({
                        "id": request.id,
                        "latencyMs": probe.latency_ms,
                        "method": probe.method,
                        "checkedAt": checked_at,
                    });
                    if let Some(note) = probe.note {
                        out["note"] = json!(note);
                    }
                    return Ok(out);
                }
                Err(error) => {
                    if let Some(store) = crate::runtime::lock_poison_tolerant(&c.store).as_mut() {
                        let _ = store.record_latency(request.id, None, &checked_at);
                    }
                    return Ok(json!({
                        "id": request.id,
                        "latencyMs": null,
                        "method": null,
                        "checkedAt": checked_at,
                        "error": error.to_string(),
                    }));
                }
            }
        }

        "/api/profiles/benchmark" => {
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
            let _guard = c
                .diagnosing
                .try_lock()
                .context("A profile diagnostic is already running")?;
            let profile = load_profile(&c, request.id)?;
            let config = profile_config(&profile)?;
            let status = c.status().await?;
            let socks = tunnel_socks(&status);
            let checked_at = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
            let result = crate::diagnostics::benchmark(
                &config,
                socks,
                request.url.as_deref().filter(|u| !u.is_empty()),
            )
            .await?;
            if let Some(store) = crate::runtime::lock_poison_tolerant(&c.store).as_mut() {
                let _ = store.record_latency(
                    request.id,
                    result.stats.p50_ms.map(|ms| ms.round() as i64),
                    &checked_at,
                );
            }
            let mut out = serde_json::to_value(&result)?;
            add_benchmark_aliases(&mut out);
            out["id"] = json!(request.id);
            out["name"] = json!(profile.name);
            out["checkedAt"] = json!(checked_at);
            if result.stats.successes == 0 {
                out["error"] = json!("all benchmark probes failed to connect");
            }
            return Ok(out);
        }
        "/api/profiles/benchmark-group" => {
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
            let _guard = c
                .diagnosing
                .try_lock()
                .context("A profile diagnostic is already running")?;
            let mut profiles: Vec<Profile> = crate::runtime::lock_poison_tolerant(&c.store)
                .as_ref()
                .context("profiles unavailable")?
                .list()?
                .into_iter()
                .filter(|p| p.group_name == request.group)
                .collect();
            let truncated = profiles.len() > 20;
            profiles.truncate(20);
            ensure!(!profiles.is_empty(), "no profiles in this group");
            let checked_at = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
            let mut results: Vec<Value> = Vec::new();
            for profile in &profiles {
                let mut entry =
                    json!({"id": profile.id, "name": profile.name, "checkedAt": checked_at});
                match profile_config(profile) {
                    Ok(config) => match crate::diagnostics::benchmark(&config, None, None).await {
                        Ok(result) => {
                            if let Some(store) =
                                crate::runtime::lock_poison_tolerant(&c.store).as_mut()
                            {
                                let _ = store.record_latency(
                                    profile.id,
                                    result.stats.p50_ms.map(|ms| ms.round() as i64),
                                    &checked_at,
                                );
                            }
                            if let Value::Object(fields) =
                                serde_json::to_value(&result).unwrap_or_default()
                            {
                                for (key, value) in fields {
                                    entry[key] = value;
                                }
                            }
                            if result.stats.successes == 0 {
                                entry["error"] = json!("all benchmark probes failed to connect");
                            }
                        }
                        Err(error) => {
                            entry["error"] = json!(error.to_string());
                        }
                    },
                    Err(error) => {
                        entry["error"] = json!(error.to_string());
                    }
                }
                results.push(entry);
            }
            // Rank: reachable first by p50, then loss; unreachable last.
            results.sort_by(|a, b| {
                let key = |v: &Value| {
                    (
                        v["p50Ms"].is_null(),
                        v["p50Ms"].as_f64().unwrap_or(f64::MAX),
                        v["lossPercent"].as_f64().unwrap_or(100.0),
                    )
                };
                let (a_null, a_p50, a_loss) = key(a);
                let (b_null, b_p50, b_loss) = key(b);
                a_null
                    .cmp(&b_null)
                    .then_with(|| {
                        a_p50
                            .partial_cmp(&b_p50)
                            .unwrap_or(std::cmp::Ordering::Equal)
                    })
                    .then_with(|| {
                        a_loss
                            .partial_cmp(&b_loss)
                            .unwrap_or(std::cmp::Ordering::Equal)
                    })
            });
            let best = results
                .first()
                .filter(|r| !r["p50Ms"].is_null())
                .map(|r| r["id"].clone());
            for (index, entry) in results.iter_mut().enumerate() {
                entry["rank"] = json!(index + 1);
            }
            let ranked_ids: Vec<Value> = results.iter().map(|r| r["id"].clone()).collect();
            return Ok(json!({
                "group": request.group,
                "checkedAt": checked_at,
                "bestProfileId": best,
                "rankedIds": ranked_ids,
                "truncated": truncated,
                "results": results,
            }));
        }
        "/api/support-bundle/preview" => {
            // POST {} -> {bundleId,createdAt,files:[{name,size}],
            // totalSize}. Builds and stores the redacted zip
            // server-side (bounded registry); nothing is uploaded.
            let status = c.status().await?;
            let profiles = crate::runtime::lock_poison_tolerant(&c.store)
                .as_ref()
                .and_then(|store| store.list().ok())
                .unwrap_or_default();
            let diagnostics = bundle(&status, &profiles);
            let recovery = json!({
                "state": status["state"],
                "logSession": status["logSession"],
                "health": status["health"],
                "recovery": status["recovery"],
                "dnsCache": status["dnsCache"],
            });
            let built =
                crate::features::support_bundle::build(&c.log_dir()?, &diagnostics, &recovery)?;
            let preview = built.preview();
            crate::features::support_bundle::store(built);
            return Ok(preview);
        }
        "/api/support-bundle/file" => {
            // GET ?bundleId=..&name=.. -> {bundleId,name,size,text}
            // with the exact redacted entry text that would upload.
            let query = req.uri().query().unwrap_or_default().to_string();
            let params: std::collections::HashMap<String, String> =
                url::form_urlencoded::parse(query.as_bytes())
                    .into_owned()
                    .collect();
            let bundle_id = params
                .get("bundleId")
                .context("bundleId query parameter is required")?;
            let name = params
                .get("name")
                .context("name query parameter is required")?;
            let built = crate::features::support_bundle::get(bundle_id)
                .context("support bundle not found; create a preview first")?;
            let text = built
                .entry_text(name)
                .context("support bundle entry not found")?;
            return Ok(json!({
                "bundleId": bundle_id,
                "name": name,
                "size": text.len(),
                "text": text,
            }));
        }
        "/api/support-bundle/upload" => {
            // POST {bundleId,endpoint,token?,viaTunnel} — explicit
            // upload only. HTTPS only (http = localhost test only).
            // A supplied token is stored in the OS keyring and never
            // returned/logged. Returns {state,bundleId,sizeBytes,
            // viaTunnel,attempts,lastError,updatedAt,nextRetryAt,
            // tokenStored?}; state may be "queued" (direct upload
            // blocked by TUN fail-closed or endpoint unreachable),
            // retrying with backoff in the background.
            #[derive(serde::Deserialize)]
            #[serde(deny_unknown_fields, rename_all = "camelCase")]
            struct UploadRequest {
                bundle_id: String,
                endpoint: String,
                #[serde(default)]
                token: Option<String>,
                #[serde(default)]
                via_tunnel: bool,
            }
            let request = read::<UploadRequest>(req).await?;
            let status = c.status().await?;
            let socks = tunnel_socks(&status);
            let queue_if_blocked = !request.via_tunnel && tun_fail_closed_active(&status);
            let outcome = crate::features::support_bundle::upload(
                &request.bundle_id,
                &request.endpoint,
                request.token.as_deref(),
                request.via_tunnel,
                socks,
                queue_if_blocked,
                support_log_callback(&c),
            )
            .await?;
            let mut out = outcome.status;
            if let Some(stored) = outcome.token_stored {
                out["tokenStored"] = json!(stored);
            }
            return Ok(out);
        }
        "/api/support-bundle/upload-status" => {
            // GET -> same status shape as the upload response.
            return Ok(crate::features::support_bundle::upload_status());
        }
        "/api/profiles/bulk-import" => {
            // Paste-only bulk import (subscription URLs are never fetched;
            // see profiles::service). Returns the per-link report
            // {imported:[names], invalid:[{line,error}], duplicates:n}.
            let request = read::<BulkImport>(req).await?;
            let lines = crate::features::profiles::service::parse_bulk_import(&request.text)?;
            let mut store_guard = crate::runtime::lock_poison_tolerant(&c.store);
            let store = store_guard.as_mut().context("profiles unavailable")?;
            let mut seen: std::collections::HashSet<_> = store
                .list()?
                .iter()
                .map(crate::features::profiles::service::dedupe_key)
                .collect();
            let mut imported = Vec::new();
            let mut invalid = Vec::new();
            let mut duplicates = 0usize;
            for line in lines {
                match line.result {
                    Err(error) => invalid.push(json!({
                        "line": line.line,
                        "error": error.to_string(),
                    })),
                    Ok(mut draft) => {
                        draft.session_only = request.session_only;
                        let key = crate::features::profiles::service::dedupe_key(&draft);
                        if !seen.insert(key) {
                            duplicates += 1;
                            continue;
                        }
                        match store.import(draft) {
                            Ok(saved) => imported.push(saved.name),
                            Err(error) => invalid.push(json!({
                                "line": line.line,
                                "error": error.to_string(),
                            })),
                        }
                    }
                }
            }
            return Ok(json!({
                "imported": imported,
                "invalid": invalid,
                "duplicates": duplicates,
            }));
        }
        "/api/profiles/record-result" => {
            // UI reports connect outcomes for the active profile so the
            // quality score's reliability penalty uses real history.
            let request = read::<RecordResult>(req).await?;
            let mut store_guard = crate::runtime::lock_poison_tolerant(&c.store);
            let store = store_guard.as_mut().context("profiles unavailable")?;
            if request.success {
                store.record_connection_success(request.id)?;
            } else {
                store.record_connection_failure(request.id)?;
            }
        }
        "/api/trust/forget" => {
            let server = read::<Server>(req).await?;
            let forgotten = crate::runtime::lock_poison_tolerant(&c.store)
                .as_ref()
                .context("profiles unavailable")?
                .forget_host_key(&server.host, server.port)?;
            return Ok(json!({"forgotten": forgotten}));
        }
        "/api/profiles/legacy" => {
            let store_guard = crate::runtime::lock_poison_tolerant(&c.store);
            let store = store_guard.as_ref().context("profiles unavailable")?;
            return Ok(
                json!({"count":store.legacy_count()? , "pending":store.has_legacy_store()?}),
            );
        }
        "/api/profiles/clear-legacy" => {
            let removed = crate::runtime::lock_poison_tolerant(&c.store)
                .as_mut()
                .context("profiles unavailable")?
                .clear_legacy()?;
            return Ok(json!({"removed":removed}));
        }
        "/api/profiles" => {
            return Ok(serde_json::to_value(
                crate::runtime::lock_poison_tolerant(&c.store)
                    .as_ref()
                    .context("profiles unavailable")?
                    .list()?,
            )?);
        }
        "/api/profiles/save" => {
            let p = read::<Profile>(req).await?;
            return Ok(serde_json::to_value(
                crate::runtime::lock_poison_tolerant(&c.store)
                    .as_mut()
                    .context("profiles unavailable")?
                    .save(p)?,
            )?);
        }
        "/api/profiles/last" => {
            return Ok(json!({"id": crate::runtime::lock_poison_tolerant(&c.store)
                .as_ref()
                .context("profiles unavailable")?
                .last_profile_id()?}));
        }
        "/api/profiles/remember" => {
            let p = read::<Id>(req).await?;
            crate::runtime::lock_poison_tolerant(&c.store)
                .as_mut()
                .context("profiles unavailable")?
                .set_last_profile_id(p.id)?;
        }
        "/api/profiles/favorite" => {
            let p = read::<Favorite>(req).await?;
            return Ok(serde_json::to_value(
                crate::runtime::lock_poison_tolerant(&c.store)
                    .as_mut()
                    .context("profiles unavailable")?
                    .set_favorite(p.id, p.favorite)?,
            )?);
        }
        "/api/profiles/delete" => {
            let p = read::<Id>(req).await?;
            crate::runtime::lock_poison_tolerant(&c.store)
                .as_mut()
                .context("profiles unavailable")?
                .delete(p.id)?;
        }
        "/api/profiles/share" => {
            let p = read::<Share>(req).await?;
            let profile = crate::runtime::lock_poison_tolerant(&c.store)
                .as_ref()
                .context("profiles unavailable")?
                .get(p.id)?;
            return Ok(json!({"code":sharing::encode(profile,&p.password)?}));
        }
        "/api/profiles/import-shared" => {
            let p = read::<Import>(req).await?;
            let mut profile = sharing::decode(&p.code, &p.password)?;
            profile.session_only = p.session_only;
            return Ok(serde_json::to_value(
                crate::runtime::lock_poison_tolerant(&c.store)
                    .as_mut()
                    .context("profiles unavailable")?
                    .import(profile)?,
            )?);
        }
        _ => anyhow::bail!("unknown control endpoint"),
    }
    Ok(json!({"ok":true}))
}

/// Alias fields the dashboard UI reads (`rttP50Ms`, top-level
/// throughput), alongside the canonical `p50Ms` / `throughput`.
fn add_benchmark_aliases(out: &mut Value) {
    out["rttP50Ms"] = out["p50Ms"].clone();
    out["rttP95Ms"] = out["p95Ms"].clone();
    out["downloadMbps"] = out["throughput"]["downloadMbps"].clone();
    out["uploadMbps"] = out["throughput"]["uploadMbps"].clone();
}

fn log_retention_json(retention: logging::LogRetention) -> Value {
    json!({
        "maxFileMib": retention.max_file_mib,
        "maxFiles": retention.max_files,
        "maxFileBytes": retention.max_file_bytes(),
        "defaults": {"maxFileMib": 2, "maxFiles": logging::MAX_FILES},
        "ranges": {
            "maxFileMib": [logging::LogRetention::MIN_FILE_MIB, logging::LogRetention::MAX_FILE_MIB],
            "maxFiles": [logging::LogRetention::MIN_FILES, logging::LogRetention::MAX_FILES_LIMIT],
        },
        "appliesOnNextStart": true,
        "note": "Read at logger init; a live session keeps the limits it started with.",
    })
}

fn load_profile(c: &Arc<Control>, id: i64) -> Result<Profile> {
    let profile = crate::runtime::lock_poison_tolerant(&c.store)
        .as_ref()
        .context("profiles unavailable")?
        .list()?
        .into_iter()
        .find(|p| p.id == id)
        .context("profile not found")?;
    ensure!(
        !profile.locked && !profile.needs_credentials,
        "profile credentials unavailable"
    );
    Ok(profile)
}

fn profile_config(profile: &Profile) -> Result<Config> {
    ensure!(
        !profile.locked && !profile.needs_credentials,
        "profile credentials unavailable"
    );
    Config::parse(&profile.args)
        .map_err(|_| anyhow::anyhow!("Invalid profile options; edit and save the profile first"))
}

/// Running tunnel's local SOCKS address from a status snapshot, or
/// `None` when not connected / no session reported a port.
fn tunnel_socks(status: &Value) -> Option<std::net::SocketAddr> {
    if status["state"].as_str() != Some("connected") {
        return None;
    }
    let port = status["socksPort"].as_u64()? as u16;
    if port == 0 {
        return None;
    }
    Some(std::net::SocketAddr::from(([127, 0, 0, 1], port)))
}

/// TUN session up (or coming up / held fail-closed): a direct socket
/// would be dropped or must not be attempted outside the tunnel.
fn tun_fail_closed_active(status: &Value) -> bool {
    status["tunActive"].as_bool() == Some(true)
        && matches!(
            status["state"].as_str(),
            Some("connecting" | "verifying" | "connected" | "stopping" | "error")
        )
}

/// Best-effort session-log sink for support-upload lines (already
/// redacted at the source; the writer redacts again).
fn support_log_callback(c: &Arc<Control>) -> Arc<dyn Fn(String) + Send + Sync> {
    let reporter = c
        .session
        .try_lock()
        .ok()
        .and_then(|session| session.as_ref().map(|s| s.report.clone()))
        .or_else(|| {
            c.helper
                .try_lock()
                .ok()
                .and_then(|helper| helper.as_ref().map(|h| h.mirror.clone()))
        });
    Arc::new(move |message: String| match &reporter {
        Some(reporter) => reporter.event("INFO", "SUPPORT", message),
        None => eprintln!("[SUPPORT] {message}"),
    })
}

#[cfg(test)]
mod phase2_api_tests {
    use super::*;
    #[test]
    fn tunnel_socks_and_tun_blocked_detection() {
        let connected = json!({"state":"connected","socksPort":1082,"tunActive":true});
        assert_eq!(tunnel_socks(&connected).map(|a| a.port()), Some(1082));
        assert!(tun_fail_closed_active(&connected));
        let disconnected = json!({"state":"disconnected","socksPort":1082,"tunActive":true});
        assert!(tunnel_socks(&disconnected).is_none());
        assert!(!tun_fail_closed_active(&disconnected));
        let proxy = json!({"state":"connected","socksPort":1082,"tunActive":false});
        assert!(!tun_fail_closed_active(&proxy));
        assert!(tunnel_socks(&json!({"state":"connected"})).is_none());
    }
    #[test]
    fn log_retention_shape_states_next_start() {
        let value = log_retention_json(logging::LogRetention::validate(5, 7).unwrap());
        assert_eq!(value["maxFileMib"], 5);
        assert_eq!(value["maxFiles"], 7);
        assert_eq!(value["appliesOnNextStart"], true);
    }
}
