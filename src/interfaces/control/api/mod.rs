//! What the window and the command line can ask for.
//!
//! `api` only finds the handler; each group of requests has its own file.

mod checks;
mod profiles;
mod settings;
mod support;

use super::Control;
use super::diagnostics::bundle;
use super::helper::helper_request;
use super::http::{Args, Attach, Link, LogFile, Reconnect, Start, read};
use crate::config::{Config, Protocol, WireGuard};
use crate::logging;
use crate::store::{Profile, Store};
use anyhow::{Context, Result, ensure};
use axum::extract::Request;
use serde_json::{Value, json};
use std::sync::Arc;
use std::sync::atomic::Ordering;

pub(super) async fn api(c: Arc<Control>, path: &str, req: Request) -> Result<Value> {
    match path {
        "/api/status" => return c.status().await,
        "/api/start" => c.start(read::<Start>(req).await?).await?,
        "/api/stop" => c.stop().await?,
        "/api/nudge" => return nudge(&c).await,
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
        // Saves the reconnect settings and applies them to a running session.
        "/api/settings/reconnect" => {
            return c.save_reconnect(read::<Reconnect>(req).await?).await;
        }
        // Helper side of the same change; nothing is stored there.
        "/api/reconnect" => c.apply_reconnect(read::<Reconnect>(req).await?).await?,
        "/api/settings/log-retention" => return settings::log_retention(&c, req).await,
        "/api/prefs" => return settings::prefs(&c, req).await,
        "/api/updates/check" => {
            return Ok(serde_json::to_value(
                crate::features::updates::check().await?,
            )?);
        }
        "/api/updates/open" => return open_release(req).await,
        "/api/logs" => return list_logs(&c),
        "/api/logs/read" => {
            let name = read::<LogFile>(req).await?.name;
            let text = logging::read(&c.log_dir()?, &name)?;
            return Ok(json!({"name": name, "text": text}));
        }
        "/api/import" => {
            let link = read::<Link>(req).await?.link;
            return import(&link);
        }
        "/api/diagnostics" => return diagnostics(&c).await,
        "/api/support-bundle/preview" => return support::preview(&c).await,
        "/api/support-bundle/file" => return support::file(req).await,
        "/api/support-bundle/upload" => return support::upload(&c, req).await,
        "/api/support-bundle/upload-status" => {
            return Ok(crate::features::support_bundle::upload_status());
        }
        "/api/profiles/test" => {
            let args = read::<Args>(req).await?.args;
            let _guard = one_check(&c)?;
            return Ok(crate::diagnostics::test_profile(&Config::parse(&args)?).await);
        }
        "/api/profiles/diagnose" => return checks::diagnose(&c, req).await,
        "/api/profiles/check" => return checks::check(&c, req).await,
        "/api/profiles/checks" => return Ok(json!(store(&c, |store| store.checks())?)),
        "/api/profiles/latency" => return checks::latency(&c, req).await,
        "/api/profiles/benchmark" => return checks::benchmark(&c, req).await,
        "/api/profiles/benchmark-group" => return checks::benchmark_group(&c, req).await,
        _ => return profiles::api(&c, path, req).await,
    }
    ok()
}

fn ok() -> Result<Value> {
    Ok(json!({"ok": true}))
}

/// Runs `work` on the saved servers and settings.
fn store<T>(c: &Control, work: impl FnOnce(&mut Store) -> Result<T>) -> Result<T> {
    let mut guard = crate::runtime::lock_poison_tolerant(&c.store);
    work(guard.as_mut().context("profiles unavailable")?)
}

/// Checks of servers run one at a time.
fn one_check(c: &Control) -> Result<tokio::sync::MutexGuard<'_, ()>> {
    c.diagnosing
        .try_lock()
        .context("Another check is already running")
}

/// Reads a link or the text of a WireGuard file.
fn import(link: &str) -> Result<Value> {
    let text = link.trim();
    let (config, name) = if text.starts_with("wireguard://") || text.starts_with("wg://") {
        WireGuard::parse_link(text)?
    } else if text.to_ascii_lowercase().contains("[interface]") {
        (WireGuard::parse(text)?, String::new())
    } else {
        return Ok(serde_json::to_value(Protocol::parse_import(text)?)?);
    };
    let mut protocol = Protocol::for_wireguard(&config);
    protocol.name = name;
    let mut out = serde_json::to_value(protocol)?;
    out["WireGuardConfig"] = json!(config.to_conf());
    Ok(out)
}

async fn nudge(c: &Arc<Control>) -> Result<Value> {
    if let Some(url) = c.helper_url().await {
        return helper_request(&url, "nudge", Some(json!({}))).await;
    }
    if let Some(session) = c.session.lock().await.as_ref() {
        session.report.nudge();
    }
    ok()
}

async fn open_release(req: Request) -> Result<Value> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Tag {
        tag: String,
    }
    let url = crate::features::updates::release_url(&read::<Tag>(req).await?.tag)?;
    tokio::task::spawn_blocking(move || webbrowser::open(&url)).await??;
    ok()
}

fn list_logs(c: &Arc<Control>) -> Result<Value> {
    let dir = c.log_dir()?;
    let retention = logging::LogRetention::for_log_dir(&dir);
    Ok(json!({
        "directory": dir.to_string_lossy(),
        "files": logging::list(&dir)?,
        "maxFiles": retention.max_files,
        "maxFileBytes": retention.max_file_bytes(),
    }))
}

async fn diagnostics(c: &Arc<Control>) -> Result<Value> {
    let status = c.status().await?;
    let profiles = store(c, |store| store.list()).unwrap_or_default();
    Ok(bundle(&status, &profiles))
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
