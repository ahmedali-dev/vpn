//! The support file: preview, read and explicit upload.

use super::super::Control;
use super::super::diagnostics::bundle;
use super::super::http::read;
use super::tunnel_socks;
use anyhow::{Context, Result};
use axum::extract::Request;
use serde_json::{Value, json};
use std::sync::Arc;

pub(super) async fn preview(c: &Arc<Control>) -> Result<Value> {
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
    let built = crate::features::support_bundle::build(&c.log_dir()?, &diagnostics, &recovery)?;
    let preview = built.preview();
    crate::features::support_bundle::store(built);
    Ok(preview)
}

pub(super) async fn file(req: Request) -> Result<Value> {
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
    Ok(json!({
        "bundleId": bundle_id,
        "name": name,
        "size": text.len(),
        "text": text,
    }))
}

pub(super) async fn upload(c: &Arc<Control>, req: Request) -> Result<Value> {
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
        support_log_callback(c),
    )
    .await?;
    let mut out = outcome.status;
    if let Some(stored) = outcome.token_stored {
        out["tokenStored"] = json!(stored);
    }
    Ok(out)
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
mod tests {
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
}
