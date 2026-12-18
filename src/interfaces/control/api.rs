//! Application API use cases
//!
//! Handles local profiles, sharing, diagnostics, logs and connection commands.

use super::Control;
use super::diagnostics::bundle;
use super::http::Args;
use super::http::Attach;
use super::http::BulkImport;
use super::http::Favorite;
use super::http::Id;
use super::http::Import;
use super::http::Link;
use super::http::LogFile;
use super::http::Pref;
use super::http::RecordResult;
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
            return Ok(
                json!({"directory":c.log_dir()?.to_string_lossy(),"files":logging::list(&c.log_dir()?)?,"maxFiles":logging::MAX_FILES,"maxFileBytes":logging::MAX_FILE_BYTES}),
            );
        }
        "/api/logs/read" => {
            let p = read::<LogFile>(req).await?;
            return Ok(json!({"name":p.name,"text":logging::read(&c.log_dir()?,&p.name)?}));
        }
        "/api/start" => c.start(read::<Args>(req).await?.args).await?,
        "/api/stop" => c.stop().await?,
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
            let profile = c
                .store
                .lock()
                .unwrap()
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
            let profiles = c
                .store
                .lock()
                .unwrap()
                .as_ref()
                .and_then(|store| store.list().ok())
                .unwrap_or_default();
            return Ok(bundle(&s, &profiles));
        }
        "/api/prefs" => {
            // GET returns the full preferences object; POST {key,value}
            // sets one allowlisted key and returns the full object.
            if req.method() == axum::http::Method::GET {
                return c
                    .store
                    .lock()
                    .unwrap()
                    .as_ref()
                    .context("profiles unavailable")?
                    .prefs();
            }
            let pref = read::<Pref>(req).await?;
            return c
                .store
                .lock()
                .unwrap()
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
            let profile = c
                .store
                .lock()
                .unwrap()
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
                    if let Some(store) = c.store.lock().unwrap().as_mut() {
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
                    if let Some(store) = c.store.lock().unwrap().as_mut() {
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
        "/api/profiles/bulk-import" => {
            // Paste-only bulk import (subscription URLs are never fetched;
            // see profiles::service). Returns the per-link report
            // {imported:[names], invalid:[{line,error}], duplicates:n}.
            let request = read::<BulkImport>(req).await?;
            let lines = crate::features::profiles::service::parse_bulk_import(&request.text)?;
            let mut store_guard = c.store.lock().unwrap();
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
            let mut store_guard = c.store.lock().unwrap();
            let store = store_guard.as_mut().context("profiles unavailable")?;
            if request.success {
                store.record_connection_success(request.id)?;
            } else {
                store.record_connection_failure(request.id)?;
            }
        }
        "/api/profiles/legacy" => {
            let store_guard = c.store.lock().unwrap();
            let store = store_guard.as_ref().context("profiles unavailable")?;
            return Ok(
                json!({"count":store.legacy_count()? , "pending":store.has_legacy_store()?}),
            );
        }
        "/api/profiles/clear-legacy" => {
            let removed = c
                .store
                .lock()
                .unwrap()
                .as_mut()
                .context("profiles unavailable")?
                .clear_legacy()?;
            return Ok(json!({"removed":removed}));
        }
        "/api/profiles" => {
            return Ok(serde_json::to_value(
                c.store
                    .lock()
                    .unwrap()
                    .as_ref()
                    .context("profiles unavailable")?
                    .list()?,
            )?);
        }
        "/api/profiles/save" => {
            let p = read::<Profile>(req).await?;
            return Ok(serde_json::to_value(
                c.store
                    .lock()
                    .unwrap()
                    .as_mut()
                    .context("profiles unavailable")?
                    .save(p)?,
            )?);
        }
        "/api/profiles/last" => {
            return Ok(json!({"id": c
                .store
                .lock()
                .unwrap()
                .as_ref()
                .context("profiles unavailable")?
                .last_profile_id()?}));
        }
        "/api/profiles/remember" => {
            let p = read::<Id>(req).await?;
            c.store
                .lock()
                .unwrap()
                .as_mut()
                .context("profiles unavailable")?
                .set_last_profile_id(p.id)?;
        }
        "/api/profiles/favorite" => {
            let p = read::<Favorite>(req).await?;
            return Ok(serde_json::to_value(
                c.store
                    .lock()
                    .unwrap()
                    .as_mut()
                    .context("profiles unavailable")?
                    .set_favorite(p.id, p.favorite)?,
            )?);
        }
        "/api/profiles/delete" => {
            let p = read::<Id>(req).await?;
            c.store
                .lock()
                .unwrap()
                .as_mut()
                .context("profiles unavailable")?
                .delete(p.id)?;
        }
        "/api/profiles/share" => {
            let p = read::<Share>(req).await?;
            let profile = c
                .store
                .lock()
                .unwrap()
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
                c.store
                    .lock()
                    .unwrap()
                    .as_mut()
                    .context("profiles unavailable")?
                    .import(profile)?,
            )?);
        }
        _ => anyhow::bail!("unknown control endpoint"),
    }
    Ok(json!({"ok":true}))
}
