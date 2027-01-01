//! Local control service
//!
//! Coordinates local sessions and elevated helpers; keeps helper failure recovery available to the UI.

use super::Control;
use super::Helper;
use super::LogCursor;
use super::helper::close_helper;
use super::helper::helper_request;
use super::helper::mirror_logs;
use super::helper::valid_helper;
use super::http::{Reconnect, Start};
use crate::config::Config;
use crate::features::profiles::service;
use crate::logging;
use crate::runtime::Reporter;
use crate::runtime::Session;
use crate::runtime::is_admin;
use crate::runtime::server::{MAX_BACKUPS, Server, ServerArgs};
use crate::store::Store;
use anyhow::Context;
use anyhow::Result;
use anyhow::ensure;
use serde_json::Value;
use serde_json::json;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::AtomicU64;
use std::time::Duration;
use std::time::Instant;
use tokio::sync::Mutex as AsyncMutex;
use tokio_util::sync::CancellationToken;

/// Command-line option and app-wide setting for each reconnect value.
const RECONNECT_OPTIONS: [(&str, &str); 3] = [
    ("reconnect-max-attempts", "reconnectMaxAttempts"),
    ("reconnect-interval-ms", "reconnectIntervalMs"),
    ("reconnect-max-delay-ms", "reconnectMaxDelayMs"),
];

/// F-2 fail-fast: in the elevated helper, profile-supplied core paths must
/// resolve inside the bundled core locations. `find_core` enforces this again
/// when it starts one; here the user gets the refusal before a session starts.
fn check_cores(c: &Config) -> Result<()> {
    let sing_box =
        c.mode() != "ssh" && c.get("v2ray-config", "").is_empty() && c.protocol()?.uses_sing_box();
    if c.tun() || sing_box {
        crate::core::find_core(c.get("tun-binary", ""), &["sing-box"])?;
    }
    if c.mode() != "ssh" && !sing_box {
        let names: &[&str] = if c.mode() == "v2ray" {
            &["v2ray", "xray"]
        } else {
            &["xray"]
        };
        crate::core::find_core(c.get("v2ray-binary", ""), names)?;
    }
    Ok(())
}

impl Control {
    pub fn new(
        host: String,
        token: String,
        helper_only: bool,
        store: Option<Store>,
        cancel: CancellationToken,
    ) -> Arc<Self> {
        Arc::new(Self {
            host,
            token,
            helper_only,
            cancel,
            session: AsyncMutex::new(None),
            diagnosing: AsyncMutex::new(()),
            store: Mutex::new(store),
            helper: AsyncMutex::new(None),
            helper_failure: Mutex::new(None),
            profile_reconnect: Mutex::new([None; 3]),
            last_lease: AtomicU64::new(0),
            epoch: Instant::now(),
            log_dir: Mutex::new(logging::default_dir().ok()),
        })
    }
    pub fn set_log_dir(&self, dir: PathBuf) {
        *crate::runtime::lock_poison_tolerant(&self.log_dir) = Some(dir);
    }
    pub(super) fn log_dir(&self) -> Result<PathBuf> {
        crate::runtime::lock_poison_tolerant(&self.log_dir)
            .clone()
            .context("log directory unavailable")
    }
    pub(super) async fn helper_url(&self) -> Option<url::Url> {
        self.helper.lock().await.as_ref().map(|h| h.url.clone())
    }
    pub(super) async fn stop(&self) -> Result<()> {
        if let Some(url) = self.helper_url().await {
            if helper_request(&url, "stop", Some(json!({}))).await.is_err() {
                self.detach_failed_helper(&url).await;
            } else {
                let _ = self.status().await;
            }
        }
        let mut session = self.session.lock().await;
        if let Some(s) = session.as_mut() {
            s.stop().await;
        }
        Ok(())
    }
    pub(super) async fn status(&self) -> Result<Value> {
        // A replaced helper must never inherit an old helper's status or logs.
        for _ in 0..2 {
            let Some(url) = self.helper_url().await else {
                break;
            };
            let response = helper_request(&url, "status", None).await;
            if self.helper_url().await.as_ref() != Some(&url) {
                continue;
            }
            let mut v = match response {
                Ok(v) => v,
                Err(_) => {
                    self.detach_failed_helper(&url).await;
                    continue;
                }
            };
            let attached = self.helper.lock().await;
            let Some(h) = attached.as_ref().filter(|h| h.url == url) else {
                continue;
            };
            mirror_logs(&h.mirror, &h.last, &v);
            let local = h.mirror.snapshot();
            v["logFile"] = local["logFile"].clone();
            v["logError"] = local["logError"].clone();
            v["administrator"] = json!(is_admin());
            v["helperAvailable"] = json!(true);
            v["version"] = json!(env!("CARGO_PKG_VERSION"));
            self.remember_first_key(&v);
            return Ok(v);
        }
        let status = self.local_status().await;
        self.remember_first_key(&status);
        Ok(status)
    }
    pub(super) async fn local_status(&self) -> Value {
        if let Some(value) = crate::runtime::lock_poison_tolerant(&self.helper_failure).clone() {
            return value;
        }
        let session = self.session.lock().await;
        let mut status = session
            .as_ref()
            .map(|s| s.report.snapshot())
            .unwrap_or_else(|| Reporter::default().snapshot());
        status["version"] = json!(env!("CARGO_PKG_VERSION"));
        status["helperAvailable"] = json!(false);
        status
    }
    pub(super) async fn detach_failed_helper(&self, url: &url::Url) {
        let mut attached = self.helper.lock().await;
        if attached.as_ref().is_none_or(|h| h.url != *url) {
            return;
        }
        let Some(helper) = attached.take() else {
            return;
        };
        let reason = "Administrator helper disconnected. Previous VPN cleanup is unverified; reconnect to authorize a fresh helper.";
        helper.mirror.event("ERROR", "HELPER", reason);
        let mut snapshot = helper.mirror.snapshot();
        snapshot["state"] = json!("error");
        snapshot["error"] = json!(reason);
        snapshot["health"] = json!({"state":"failed","error":reason});
        snapshot["recovery"] = json!({"tunCleanupVerified":false,"lastFailure":{"category":"helper","reason":reason,"terminal":true}});
        snapshot["helperAvailable"] = json!(false);
        snapshot["version"] = json!(env!("CARGO_PKG_VERSION"));
        *crate::runtime::lock_poison_tolerant(&self.helper_failure) = Some(snapshot);
        // Revoke renewal. The helper's bounded lease remains the cleanup backstop.
        helper.cancel.cancel();
    }
    /// Saves the server key a first-use profile just accepted, so the next
    /// connection refuses a different one. Best effort: a failure only means
    /// the key is asked for again.
    fn remember_first_key(&self, status: &Value) {
        let connection = &status["connection"];
        if connection["sshTrust"] != "session_only" || connection["sshAuthenticated"] != true {
            return;
        }
        if let (Some(host), Some(port), Some(key)) = (
            connection["sshHost"].as_str(),
            connection["sshPort"].as_u64(),
            connection["sshFingerprint"].as_str(),
        ) && let Some(store) = crate::runtime::lock_poison_tolerant(&self.store).as_ref()
        {
            let _ = store.remember_host_key(host, port as u16, key);
        }
    }
    pub(super) async fn save_reconnect(&self, wanted: Reconnect) -> Result<Value> {
        let Reconnect {
            max_attempts,
            interval_ms,
            max_delay_ms,
        } = wanted;
        crate::recovery::RetrySettings::from_numbers(max_attempts, interval_ms, max_delay_ms)?;
        let values = [max_attempts, interval_ms, max_delay_ms];
        let mut index = 0;
        let prefs = crate::runtime::lock_poison_tolerant(&self.store)
            .as_mut()
            .context("settings storage unavailable")?
            .set_reconnect_prefs(RECONNECT_OPTIONS.map(|(_, key)| {
                index += 1;
                (key, values[index - 1])
            }))?;
        let own = *crate::runtime::lock_poison_tolerant(&self.profile_reconnect);
        let effective = Reconnect {
            max_attempts: own[0].unwrap_or(max_attempts),
            interval_ms: own[1].unwrap_or(interval_ms),
            max_delay_ms: own[2].unwrap_or(max_delay_ms),
        };
        // Saving succeeded either way; say whether the running connection
        // took the change too.
        let applied = match self.helper_url().await {
            Some(url) => helper_request(&url, "reconnect", Some(json!(effective)))
                .await
                .is_ok(),
            None => self.apply_reconnect(effective).await.is_ok(),
        };
        Ok(json!({
            "prefs": prefs,
            "applied": applied,
            "profileOverrides": own.iter().any(Option::is_some),
        }))
    }
    /// Hands the settings to the session running in this process, if any.
    pub(super) async fn apply_reconnect(&self, wanted: Reconnect) -> Result<()> {
        let settings = crate::recovery::RetrySettings::from_numbers(
            wanted.max_attempts,
            wanted.interval_ms,
            wanted.max_delay_ms,
        )?;
        if let Some(session) = self.session.lock().await.as_ref() {
            session.report.set_retry_settings(settings);
        }
        Ok(())
    }
    pub(super) async fn start(&self, request: Start) -> Result<()> {
        let mut first = ServerArgs {
            id: request.id,
            name: request.name,
            args: request.args,
        };
        let mut backups = request.backups;
        if self.helper_only {
            ensure!(backups.len() <= MAX_BACKUPS, "too many backup servers");
        } else {
            ensure!(
                backups.is_empty(),
                "backups are chosen from the saved servers"
            );
            self.add_app_settings(&mut first.args)?;
            self.add_known_key(&mut first.args)?;
            backups = self.backup_servers(&mut first)?;
        }
        let servers = std::iter::once(&first)
            .chain(&backups)
            .map(Server::parse)
            .collect::<Result<Vec<_>>>()?;
        let chosen = &servers[0].config;
        ensure!(
            !self.helper_only || chosen.tun(),
            "privileged helper only accepts full-device connections"
        );
        if self.helper_only || is_admin() {
            for server in &servers {
                check_cores(&chosen.with_server_of(&server.config))?;
            }
        }
        if chosen.tun() && !is_admin() {
            let url = self
                .helper_url()
                .await
                .context("authorize the administrator helper for full-device routing")?;
            let request = json!({
                "args": first.args, "id": first.id, "name": first.name, "backups": backups,
            });
            helper_request(&url, "start", Some(request)).await?;
            return Ok(());
        }
        let mut session = self.session.lock().await;
        ensure!(
            !session.as_ref().is_some_and(Session::active),
            "disconnect the active connection first"
        );
        if let Some(helper) = self.helper.lock().await.take() {
            close_helper(helper).await;
        }
        let report = Reporter::persistent_in(&self.log_dir()?, chosen);
        *crate::runtime::lock_poison_tolerant(&self.helper_failure) = None;
        *session = Some(Session::start_with_backups(servers, report));
        Ok(())
    }
    /// App-wide connection settings; a value set on the profile wins.
    fn add_app_settings(&self, args: &mut Vec<String>) -> Result<()> {
        let c = Config::parse(args)?;
        let prefs = crate::runtime::lock_poison_tolerant(&self.store)
            .as_ref()
            .and_then(|store| store.prefs().ok())
            .unwrap_or_default();
        let own = RECONNECT_OPTIONS.map(|(flag, _)| {
            c.flags
                .contains_key(flag)
                .then(|| c.number(flag, 0).unwrap_or(0))
        });
        *crate::runtime::lock_poison_tolerant(&self.profile_reconnect) = own;
        for (flag, key) in RECONNECT_OPTIONS {
            if let Some(value) = prefs[key].as_u64().filter(|n| *n > 0)
                && !c.flags.contains_key(flag)
            {
                args.extend([format!("-{flag}"), value.to_string()]);
            }
        }
        if prefs["afterRetryLimit"] == "block" && !c.flags.contains_key("after-retry-limit") {
            args.extend(["-after-retry-limit".into(), "block".into()]);
        }
        Ok(())
    }
    /// First-use trust is only as good as its memory: enforce the key accepted
    /// by an earlier session.
    pub(super) fn add_known_key(&self, args: &mut Vec<String>) -> Result<()> {
        let c = Config::parse(args)?;
        if c.mode() != "ssh"
            || !c.boolean("ssh-trust-on-first-use")
            || !c.get("ssh-host-key", "").is_empty()
            || !c.get("ssh-remembered-key", "").is_empty()
        {
            return Ok(());
        }
        let port = c.number("P", 0)? as u16;
        let known = crate::runtime::lock_poison_tolerant(&self.store)
            .as_ref()
            .and_then(|store| store.remembered_host_key(c.get("H", ""), port).ok()?);
        if let Some(key) = known {
            args.extend(["-ssh-remembered-key".into(), key]);
        }
        Ok(())
    }
    /// The servers that take over when `first` stays down, if the user wants
    /// that. Also fills in the name of `first`.
    fn backup_servers(&self, first: &mut ServerArgs) -> Result<Vec<ServerArgs>> {
        let (profiles, checks, wanted) = {
            let guard = crate::runtime::lock_poison_tolerant(&self.store);
            let Some(store) = guard.as_ref() else {
                return Ok(Vec::new());
            };
            (
                store.list()?,
                store.checks()?,
                store.prefs()?["failoverEnabled"] == true,
            )
        };
        let Some(chosen) = profiles.iter().find(|p| p.id == first.id) else {
            return Ok(Vec::new());
        };
        first.name = chosen.name.clone();
        if !wanted {
            return Ok(Vec::new());
        }
        let refused = |id: i64| {
            checks
                .get(&id.to_string())
                .is_some_and(|check| check["login"] == "rejected")
        };
        let mut backups = Vec::new();
        for profile in service::backups(chosen, &profiles, refused) {
            let mut args = profile.args.clone();
            self.add_known_key(&mut args)?;
            // The helper runs as another user and would look in its own home.
            if profile.mode == "ssh"
                && !args.iter().any(|arg| arg == "-ssh-known-hosts")
                && let Some(home) = dirs::home_dir()
            {
                let known_hosts = home.join(".ssh/known_hosts");
                args.extend([
                    "-ssh-known-hosts".into(),
                    known_hosts.to_string_lossy().into(),
                ]);
            }
            backups.push(ServerArgs {
                id: profile.id,
                name: profile.name.clone(),
                args,
            });
        }
        Ok(backups)
    }
    pub(super) async fn attach(&self, raw: &str) -> Result<()> {
        ensure!(!self.helper_only, "helpers cannot attach another helper");
        let url = valid_helper(raw)?;
        ensure!(
            url.authority() != self.host,
            "cannot attach the control server to itself"
        );
        let status = helper_request(&url, "status", None).await?;
        ensure!(status["administrator"] == true, "helper is not elevated");
        let cancel = CancellationToken::new();
        let c = cancel.clone();
        let u = url.clone();
        helper_request(&url, "lease", Some(json!({}))).await?;
        let mirror = Reporter::persistent_in(&self.log_dir()?, &Config::default());
        mirror.event(
            "INFO",
            "HELPER",
            "Administrator helper attached; mirroring connection logs to this user's log directory",
        );
        let last = Arc::new(Mutex::new(LogCursor::default()));
        let report = mirror.clone();
        let previous_logs = last.clone();
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {_=c.cancelled()=>break,_=tokio::time::sleep(Duration::from_secs(3))=>{
                    if helper_request(&u,"lease",Some(json!({}))).await.is_err(){report.event("ERROR","HELPER","Helper lease renewal failed");break;}
                    match helper_request(&u,"status",None).await{Ok(status)=>mirror_logs(&report,&previous_logs,&status),Err(_)=>report.event("WARN","HELPER","Could not retrieve helper status")}
                }}
            }
        });
        *crate::runtime::lock_poison_tolerant(&self.helper_failure) = None;
        let previous = self.helper.lock().await.replace(Helper {
            url,
            cancel,
            task,
            mirror,
            last,
        });
        if let Some(old) = previous {
            close_helper(old).await;
        }
        Ok(())
    }
}
