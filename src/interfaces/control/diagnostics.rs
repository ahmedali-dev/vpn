//! Control diagnostics projection: one unified, schema-versioned bundle.
//!
//! Builds a safe diagnostic view of the current session without exporting
//! raw credentials. Bundle shape (`schemaVersion: 1`):
//!
//! ```json
//! {
//!   "schemaVersion": 1,
//!   "engine": "rust", "version": "...", "platform": "...", "arch": "...",
//!   "administrator": false,
//!   "session": { "state": ..., "error": ..., "health": ..., "checks": ...,
//!                "cores": ..., "recovery": ..., "transportErrors": ... },
//!   "quality": <status quality object, or null when not reported>,
//!   "coreManifest": <parsed core-manifest.json when readable, else null>,
//!   "profiles": [ { "name": ..., "mode": ..., "server": ... } ],
//!   "logTail": "<redacted tail>", "recentLogs": "<same, legacy field>",
//!   "troubleshooting": { "category": "...", "guidance": ["...", ...] }
//! }
//! ```
//!
//! The legacy top-level `state`/`error`/`health`/`checks`/`cores`/
//! `recovery`/`transportErrors`/`recentLogs` fields are kept so existing
//! exports and consumers keep working. Profile summaries carry name, mode
//! and server only — never arguments or credentials — and every string in
//! the bundle passes through the log redactor.

use crate::features::profiles::service::server_of;
use crate::logging;
use crate::runtime::is_admin;
use crate::store::Profile;
use serde_json::Value;
use serde_json::json;
use std::path::PathBuf;

/// Backwards-compatible entry point: bundle without a profile summary.
pub fn diagnostics(status: &Value) -> Value {
    bundle(status, &[])
}

/// Unified diagnostic bundle for `status` plus a redacted profile summary.
pub fn bundle(status: &Value, profiles: &[Profile]) -> Value {
    fn clean(value: Value) -> Value {
        match value {
            Value::String(s) => Value::String(logging::Redactor::default().clean(&s)),
            Value::Array(a) => Value::Array(a.into_iter().map(clean).collect()),
            Value::Object(m) => Value::Object(m.into_iter().map(|(k, v)| (k, clean(v))).collect()),
            v => v,
        }
    }
    let logs = status["logs"].as_str().unwrap_or("");
    let tail = logs
        .char_indices()
        .rev()
        .nth(16000)
        .map(|(i, _)| &logs[i..])
        .unwrap_or(logs);
    let session = json!({
        "state": status["state"],
        "error": status["error"],
        "health": status["health"],
        "checks": status["checks"],
        "cores": status["cores"],
        "recovery": status["recovery"],
        "transportErrors": status["transportErrors"],
    });
    let dns_cache = if status["dnsCache"].is_null() {
        Value::Null
    } else {
        status["dnsCache"].clone()
    };
    let quality = if status["quality"].is_null() {
        Value::Null
    } else {
        status["quality"].clone()
    };
    let profile_summary: Vec<Value> = profiles
        .iter()
        .map(|profile| {
            json!({
                "name": profile.name,
                "mode": profile.mode,
                "server": server_of(profile).unwrap_or_default(),
            })
        })
        .collect();
    clean(json!({
        "schemaVersion": 1,
        "engine": "rust",
        "version": env!("CARGO_PKG_VERSION"),
        "platform": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "administrator": is_admin(),
        "session": session,
        "quality": quality,
        "dnsCache": dns_cache,
        "coreManifest": core_manifest(),
        "profiles": profile_summary,
        "logTail": tail,
        "troubleshooting": troubleshooting(status),
        // Legacy top-level fields, kept for existing consumers.
        "state": status["state"],
        "error": status["error"],
        "health": status["health"],
        "checks": status["checks"],
        "cores": status["cores"],
        "recovery": status["recovery"],
        "transportErrors": status["transportErrors"],
        "recentLogs": tail,
    }))
}

/// Parsed `core-manifest.json` when a readable copy sits beside the
/// executable (or in the working/dist directory during development).
/// Bounded and best-effort: any failure yields `null`, never an error.
fn core_manifest() -> Value {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        candidates.push(dir.join("core-manifest.json"));
        if let Some(parent) = dir.parent() {
            candidates.push(parent.join("core-manifest.json"));
        }
    }
    candidates.push(PathBuf::from("core-manifest.json"));
    candidates.push(PathBuf::from("dist/core-manifest.json"));
    for path in candidates {
        if let Ok(raw) = std::fs::read(&path)
            && raw.len() <= 64 * 1024
            && let Ok(value) = serde_json::from_slice::<Value>(&raw)
        {
            return value;
        }
    }
    Value::Null
}

/// Actionable guidance keyed by the structured failure category recorded in
/// recovery telemetry (`recovery.lastFailure.category`, falling back to
/// `recovery.lastStage.category`). Unknown/absent categories get generic
/// guidance; the category string itself is allowlist-matched, never echoed
/// raw from status.
fn troubleshooting(status: &Value) -> Value {
    let raw = status["recovery"]["lastFailure"]["category"]
        .as_str()
        .or_else(|| status["recovery"]["lastStage"]["category"].as_str())
        .unwrap_or("");
    let (category, guidance): (&str, &[&str]) = match raw {
        "dns" => (
            "dns",
            &[
                "Check the server address spelling and the system DNS resolver.",
                "Try another network to rule out captive-portal or filtered DNS.",
            ],
        ),
        "tls" => (
            "tls",
            &[
                "Check the TLS SNI/server name and the device clock.",
                "If the certificate changed, verify the new pin with the server operator before trusting it; never disable verification to make it connect.",
            ],
        ),
        "ssh" => (
            "ssh",
            &[
                "Check the SSH host, port and server availability.",
                "If the host key changed, verify the new fingerprint with the server operator before accepting it.",
            ],
        ),
        "authentication" => (
            "authentication",
            &[
                "Re-check the username/password or UUID in the profile; the server rejected the credentials.",
                "Confirm the account is still active with the provider.",
            ],
        ),
        "identity" => (
            "identity",
            &[
                "The server identity did not match the trusted key/pin. Verify the change with the server operator before updating trust.",
            ],
        ),
        "configuration" => (
            "configuration",
            &[
                "Edit and re-save the profile; an option value is invalid or unsupported.",
                "Re-import the share link if the profile was created by an older version.",
            ],
        ),
        "routing" => (
            "routing",
            &[
                "Disconnect fully and confirm routes were removed before reconnecting.",
                "Check for another VPN or a stale TUN interface holding the same subnet.",
            ],
        ),
        "core" => (
            "core",
            &[
                "The bundled core failed to start or validate its config; check the core version in this bundle.",
                "Reinstall TunnelNest if core files may have been replaced or corrupted.",
            ],
        ),
        "cleanup" => (
            "cleanup",
            &[
                "Tunnel cleanup could not be verified. Disconnect, check for leftover TUN interfaces/routes, and restart the app before reconnecting.",
            ],
        ),
        "connectivity" => (
            "connectivity",
            &[
                "Check network access, firewall and whether the server port is reachable.",
                "Run the profile preflight diagnostic for DNS/TCP stage results.",
            ],
        ),
        _ => (
            "unknown",
            &["Run the profile preflight diagnostic and review the log tail in this bundle."],
        ),
    };
    json!({ "category": category, "guidance": guidance })
}
