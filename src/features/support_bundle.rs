//! Support bundle (Phase 3): a redacted, size-capped zip the user
//! can preview entry-by-entry before explicitly uploading it.
//!
//! Contents: `manifest.json` (version/OS/entry list/truncation
//! notes), `diagnostics.json` (the existing diagnostics export),
//! `recovery.json` (session/recovery metadata when available) and
//! the latest session log files under `logs/`. The profile database
//! is NEVER included. Every text entry passes through the log
//! redactor twice before zipping.
//!
//! No `zip` crate is available offline, so the archive is written
//! manually: local headers + central directory + EOCD, deflate via
//! `flate2`, CRC-32 via `crc32fast` (both already dependencies).
//!
//! Upload is explicit-only (the control API route is the only
//! caller): HTTPS only (plain HTTP allowed solely for localhost
//! test endpoints), optional bearer token kept in the OS keyring
//! (service `TunnelNestRust`, account `support-upload-token`, never
//! logged or returned), optionally through the running tunnel's
//! SOCKS proxy. A direct upload that cannot go out (TUN fail-closed
//! active, or the endpoint unreachable) is queued with retry
//! backoff in a background task; status is queryable.

use crate::logging::{self, Redactor};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::io::Write;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

/// Hard cap on the finished zip.
pub const MAX_BUNDLE_BYTES: usize = 10 * 1024 * 1024;
/// Uncompressed entry budget, kept below the zip cap so deflate
/// overhead can never push the archive over it. Oldest logs are
/// dropped/truncated first to fit.
const MAX_ENTRY_BYTES: usize = 9 * 1024 * 1024;
/// Bundles kept server-side for preview/upload; oldest evicted.
const MAX_STORED_BUNDLES: usize = 4;
const KEYRING_SERVICE: &str = "TunnelNestRust";
const KEYRING_ACCOUNT: &str = "support-upload-token";
/// Retry delays for a queued upload (attempt 1 is immediate or
/// queued; these are the waits before retries 2..=6).
const RETRY_BACKOFF_SECS: [u64; 5] = [5, 15, 45, 120, 300];

#[derive(Debug, Clone)]
pub struct BundleEntry {
    pub name: String,
    /// Redacted (twice) entry text.
    pub text: String,
}

#[derive(Debug, Clone)]
pub struct Bundle {
    pub id: String,
    pub created_at: String,
    pub entries: Vec<BundleEntry>,
    pub zip: Vec<u8>,
}

impl Bundle {
    pub fn preview(&self) -> Value {
        json!({
            "bundleId": self.id,
            "createdAt": self.created_at,
            "files": self.entries.iter().map(|e| json!({
                "name": e.name,
                "size": e.text.len(),
            })).collect::<Vec<_>>(),
            // Size of the zip that would be uploaded.
            "totalSize": self.zip.len(),
        })
    }
    pub fn entry_text(&self, name: &str) -> Option<&str> {
        self.entries
            .iter()
            .find(|e| e.name == name)
            .map(|e| e.text.as_str())
    }
}

fn redact_twice(text: &str) -> String {
    let redactor = Redactor::default();
    redactor.clean(&redactor.clean(text))
}

/// Build a bundle from already-collected diagnostics/recovery JSON
/// plus the latest logs in `log_dir` (newest first). Pure apart from
/// reading log files; the caller stores it via [`store`].
pub fn build(log_dir: &Path, diagnostics: &Value, recovery: &Value) -> Result<Bundle> {
    let created_at = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let mut entries: Vec<BundleEntry> = vec![
        BundleEntry {
            name: "diagnostics.json".into(),
            text: redact_twice(&serde_json::to_string_pretty(diagnostics)?),
        },
        BundleEntry {
            name: "recovery.json".into(),
            text: redact_twice(&serde_json::to_string_pretty(recovery)?),
        },
    ];
    let mut used: usize = entries.iter().map(|e| e.text.len()).sum();
    let mut notes: Vec<String> = Vec::new();
    // Reserve room for the manifest itself.
    let budget = MAX_ENTRY_BYTES.saturating_sub(16 * 1024);
    let mut log_entries: Vec<BundleEntry> = Vec::new();
    // logging::list is newest-first; keep newest, drop oldest.
    let files = logging::list(log_dir).unwrap_or_default();
    for file in &files {
        if used >= budget {
            notes.push(format!(
                "log {} omitted: bundle size cap reached (oldest logs dropped first)",
                file.name
            ));
            continue;
        }
        let text = match logging::read(log_dir, &file.name) {
            Ok(text) => redact_twice(&text),
            Err(_) => {
                notes.push(format!(
                    "log {} could not be read and was omitted",
                    file.name
                ));
                continue;
            }
        };
        let remaining = budget - used;
        if text.len() > remaining {
            // Keep the tail (most recent lines) of this log.
            let mut start = text.len() - remaining;
            while start < text.len() && !text.is_char_boundary(start) {
                start += 1;
            }
            let truncated = format!(
                "[truncated: first {start} bytes omitted to fit the bundle size cap]\n{}",
                &text[start..]
            );
            notes.push(format!(
                "log {} truncated to its last {} bytes to fit the bundle size cap",
                file.name, remaining
            ));
            used += truncated.len();
            log_entries.push(BundleEntry {
                name: format!("logs/{}", file.name),
                text: truncated,
            });
        } else {
            used += text.len();
            log_entries.push(BundleEntry {
                name: format!("logs/{}", file.name),
                text,
            });
        }
    }
    entries.extend(log_entries);
    let manifest = json!({
        "schemaVersion": 1,
        "kind": "tunnelnest-support-bundle",
        "version": env!("CARGO_PKG_VERSION"),
        "platform": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "createdAt": created_at,
        "redaction": "every text entry passed through the log redactor twice; profile database is never included",
        "sizeCapBytes": MAX_BUNDLE_BYTES,
        "entries": entries.iter().map(|e| json!({"name": e.name, "size": e.text.len()})).collect::<Vec<_>>(),
        "notes": notes,
    });
    entries.insert(
        0,
        BundleEntry {
            name: "manifest.json".into(),
            text: redact_twice(&serde_json::to_string_pretty(&manifest)?),
        },
    );
    let zip = write_zip(&entries)?;
    ensure!(
        zip.len() <= MAX_BUNDLE_BYTES,
        "support bundle exceeds the 10 MiB cap"
    );
    Ok(Bundle {
        id: hex::encode(crate::store::random::<16>()),
        created_at,
        entries,
        zip,
    })
}

/// Manual zip writer: deflate (stored when compression does not
/// help), UTF-8 names, fixed DOS timestamp derived from now.
pub fn write_zip(entries: &[BundleEntry]) -> Result<Vec<u8>> {
    let (dos_time, dos_date) = dos_datetime();
    let mut out: Vec<u8> = Vec::new();
    let mut central: Vec<u8> = Vec::new();
    for entry in entries {
        let name = entry.name.as_bytes();
        let data = entry.text.as_bytes();
        let mut hasher = crc32fast::Hasher::new();
        hasher.update(data);
        let crc = hasher.finalize();
        let compressed = deflate(data)?;
        let (method, payload): (u16, &[u8]) = if compressed.len() < data.len() {
            (8, &compressed)
        } else {
            (0, data)
        };
        let local_offset = out.len() as u32;
        // Local file header.
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8 names
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&dos_time.to_le_bytes());
        out.extend_from_slice(&dos_date.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra length
        out.extend_from_slice(name);
        out.extend_from_slice(payload);
        // Central directory header.
        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes()); // version made by
        central.extend_from_slice(&20u16.to_le_bytes()); // version needed
        central.extend_from_slice(&0x0800u16.to_le_bytes());
        central.extend_from_slice(&method.to_le_bytes());
        central.extend_from_slice(&dos_time.to_le_bytes());
        central.extend_from_slice(&dos_date.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(name.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes()); // extra
        central.extend_from_slice(&0u16.to_le_bytes()); // comment
        central.extend_from_slice(&0u16.to_le_bytes()); // disk number
        central.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        central.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        central.extend_from_slice(&local_offset.to_le_bytes());
        central.extend_from_slice(name);
    }
    let central_offset = out.len() as u32;
    out.extend_from_slice(&central);
    // End of central directory.
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // disk
    out.extend_from_slice(&0u16.to_le_bytes()); // central disk
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(central.len() as u32).to_le_bytes());
    out.extend_from_slice(&central_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment length
    Ok(out)
}

fn deflate(data: &[u8]) -> Result<Vec<u8>> {
    let mut encoder =
        flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(data)?;
    Ok(encoder.finish()?)
}

fn dos_datetime() -> (u16, u16) {
    use chrono::{Datelike, Timelike};
    let now = chrono::Utc::now();
    let time =
        ((now.hour() as u16) << 11) | ((now.minute() as u16) << 5) | (now.second() as u16 / 2);
    let year = now.year().clamp(1980, 2107) as u16;
    let date = ((year - 1980) << 9) | ((now.month() as u16) << 5) | now.day() as u16;
    (time, date)
}

// --- server-side bundle registry (preview -> upload) ---

fn bundles() -> &'static Mutex<Vec<Bundle>> {
    static BUNDLES: OnceLock<Mutex<Vec<Bundle>>> = OnceLock::new();
    BUNDLES.get_or_init(|| Mutex::new(Vec::new()))
}

pub fn store(bundle: Bundle) {
    let mut guard = crate::runtime::lock_poison_tolerant(bundles());
    guard.retain(|b| b.id != bundle.id);
    guard.push(bundle);
    while guard.len() > MAX_STORED_BUNDLES {
        guard.remove(0);
    }
}

pub fn get(bundle_id: &str) -> Option<Bundle> {
    crate::runtime::lock_poison_tolerant(bundles())
        .iter()
        .find(|b| b.id == bundle_id)
        .cloned()
}

// --- upload ---

#[derive(Debug, Clone)]
pub struct UploadStatus {
    pub state: &'static str, // idle|uploading|queued|succeeded|failed
    pub bundle_id: Option<String>,
    pub size_bytes: usize,
    pub via_tunnel: bool,
    pub attempts: u32,
    pub last_error: Option<String>,
    pub updated_at: String,
    pub next_retry_at: Option<String>,
}
impl Default for UploadStatus {
    fn default() -> Self {
        Self {
            state: "idle",
            bundle_id: None,
            size_bytes: 0,
            via_tunnel: false,
            attempts: 0,
            last_error: None,
            updated_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            next_retry_at: None,
        }
    }
}
impl UploadStatus {
    pub fn to_json(&self) -> Value {
        json!({
            "state": self.state,
            "bundleId": self.bundle_id,
            "sizeBytes": self.size_bytes,
            "size": self.size_bytes,
            "message": self.last_error,
            "viaTunnel": self.via_tunnel,
            "attempts": self.attempts,
            "lastError": self.last_error,
            "updatedAt": self.updated_at,
            "nextRetryAt": self.next_retry_at,
        })
    }
    fn touch(&mut self) {
        self.updated_at = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    }
}

fn upload_status_cell() -> &'static Mutex<UploadStatus> {
    static STATUS: OnceLock<Mutex<UploadStatus>> = OnceLock::new();
    STATUS.get_or_init(|| Mutex::new(UploadStatus::default()))
}
pub fn upload_status() -> Value {
    crate::runtime::lock_poison_tolerant(upload_status_cell()).to_json()
}
fn set_status(update: impl FnOnce(&mut UploadStatus)) {
    let mut guard = crate::runtime::lock_poison_tolerant(upload_status_cell());
    update(&mut guard);
    guard.touch();
}

/// Validate an upload endpoint: HTTPS only, except plain HTTP to a
/// localhost test endpoint. Credentials in the URL are rejected so
/// they can never end up in a log line.
pub fn validate_endpoint(raw: &str) -> Result<url::Url> {
    let url = url::Url::parse(raw).context("upload endpoint is not a valid URL")?;
    ensure!(
        url.username().is_empty() && url.password().is_none(),
        "upload endpoint must not contain credentials"
    );
    let host = url.host_str().context("upload endpoint has no host")?;
    let localhost = matches!(host, "localhost" | "127.0.0.1" | "::1" | "[::1]");
    ensure!(
        url.scheme() == "https" || (url.scheme() == "http" && localhost),
        "upload endpoint must use HTTPS (plain HTTP is only allowed for localhost)"
    );
    Ok(url)
}

/// Scheme + host only, safe to log (no path/query secrets).
fn endpoint_label(url: &url::Url) -> String {
    match url.port() {
        Some(port) => format!(
            "{}://{}:{}",
            url.scheme(),
            url.host_str().unwrap_or(""),
            port
        ),
        None => format!("{}://{}", url.scheme(), url.host_str().unwrap_or("")),
    }
}

fn keyring_store_token(token: &str) -> Result<()> {
    keyring::Entry::new(KEYRING_SERVICE, KEYRING_ACCOUNT)
        .context("OS keyring unavailable")?
        .set_password(token)
        .context("could not store support-upload token in OS keyring")
}
fn keyring_token() -> Option<String> {
    keyring::Entry::new(KEYRING_SERVICE, KEYRING_ACCOUNT)
        .ok()?
        .get_password()
        .ok()
        .filter(|t| !t.is_empty())
}

pub struct UploadOutcome {
    pub status: Value,
    pub token_stored: Option<bool>,
}

/// Explicit upload of a stored bundle. `log` receives redacted
/// success/failure lines (size + endpoint host only, never the
/// token or query string). When `queue_if_blocked` is true (direct
/// upload while TUN fail-closed is active) or the first direct
/// attempt is unreachable, the upload is queued with backoff in a
/// background task instead of failing outright.
#[allow(clippy::too_many_arguments)]
pub async fn upload(
    bundle_id: &str,
    endpoint_raw: &str,
    token: Option<&str>,
    via_tunnel: bool,
    socks_addr: Option<std::net::SocketAddr>,
    queue_if_blocked: bool,
    log: Arc<dyn Fn(String) + Send + Sync>,
) -> Result<UploadOutcome> {
    let bundle = get(bundle_id).context("support bundle not found; create a preview first")?;
    let endpoint = validate_endpoint(endpoint_raw)?;
    if via_tunnel {
        ensure!(
            socks_addr.is_some(),
            "viaTunnel upload requested but the tunnel is not connected"
        );
    }
    // Token: store a supplied one in the keyring; otherwise reuse
    // the stored one. Never logged, never returned.
    let mut token_stored = None;
    let effective_token: Option<String> = match token.filter(|t| !t.is_empty()) {
        Some(supplied) => {
            token_stored = Some(keyring_store_token(supplied).is_ok());
            Some(supplied.to_string())
        }
        None => keyring_token(),
    };
    let size = bundle.zip.len();
    set_status(|s| {
        s.state = if queue_if_blocked {
            "queued"
        } else {
            "uploading"
        };
        s.bundle_id = Some(bundle.id.clone());
        s.size_bytes = size;
        s.via_tunnel = via_tunnel;
        s.attempts = 0;
        s.last_error = None;
        s.next_retry_at = None;
    });
    if queue_if_blocked {
        // Direct socket while TUN fail-closed holds would be dropped
        // (or worse, leak if routes are mid-teardown): do not even
        // attempt it. Queue and retry with backoff; a later attempt
        // succeeds once the tunnel is down or routing recovers.
        log(format!(
            "support bundle upload queued ({} bytes to {}): direct upload blocked while TUN fail-closed is active; will retry with backoff",
            size,
            endpoint_label(&endpoint)
        ));
        spawn_retry(
            bundle,
            endpoint,
            effective_token,
            via_tunnel,
            socks_addr,
            "direct upload blocked while TUN fail-closed is active".into(),
            log,
        );
        return Ok(UploadOutcome {
            status: upload_status(),
            token_stored,
        });
    }
    match attempt_once(
        &bundle,
        &endpoint,
        effective_token.as_deref(),
        via_tunnel,
        socks_addr,
    )
    .await
    {
        Ok(()) => {
            set_status(|s| {
                s.state = "succeeded";
                s.attempts = 1;
                s.last_error = None;
                s.next_retry_at = None;
            });
            log(format!(
                "support bundle uploaded ({} bytes to {}, via {})",
                size,
                endpoint_label(&endpoint),
                if via_tunnel { "tunnel" } else { "direct" }
            ));
        }
        Err(error) if error.unreachable && !via_tunnel => {
            log(format!(
                "support bundle upload queued ({} bytes to {}): endpoint unreachable directly ({}); will retry with backoff",
                size,
                endpoint_label(&endpoint),
                error.message
            ));
            set_status(|s| {
                s.state = "queued";
                s.attempts = 1;
                s.last_error = Some(error.message.clone());
            });
            spawn_retry(
                bundle,
                endpoint,
                effective_token,
                via_tunnel,
                socks_addr,
                error.message,
                log,
            );
        }
        Err(error) => {
            set_status(|s| {
                s.state = "failed";
                s.attempts = 1;
                s.last_error = Some(error.message.clone());
                s.next_retry_at = None;
            });
            log(format!(
                "support bundle upload failed ({} bytes to {}): {}",
                size,
                endpoint_label(&endpoint),
                error.message
            ));
        }
    }
    Ok(UploadOutcome {
        status: upload_status(),
        token_stored,
    })
}

struct AttemptError {
    message: String,
    unreachable: bool,
}

async fn attempt_once(
    bundle: &Bundle,
    endpoint: &url::Url,
    token: Option<&str>,
    via_tunnel: bool,
    socks_addr: Option<std::net::SocketAddr>,
) -> std::result::Result<(), AttemptError> {
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(60))
        .pool_max_idle_per_host(0)
        .redirect(reqwest::redirect::Policy::none());
    if via_tunnel {
        let addr = socks_addr.ok_or_else(|| AttemptError {
            message: "tunnel is not connected".into(),
            unreachable: true,
        })?;
        builder = builder.proxy(reqwest::Proxy::all(format!("socks5h://{addr}")).map_err(
            |_| AttemptError {
                message: "could not configure tunnel SOCKS proxy".into(),
                unreachable: false,
            },
        )?);
    }
    let client = builder.build().map_err(|_| AttemptError {
        message: "could not build upload client".into(),
        unreachable: false,
    })?;
    let mut request = client
        .post(endpoint.clone())
        .header(reqwest::header::CONTENT_TYPE, "application/zip")
        .header("x-tunnelnest-bundle-id", &bundle.id)
        .body(bundle.zip.clone());
    if let Some(token) = token {
        request = request.bearer_auth(token);
    }
    // Raw reqwest errors embed the full URL (query may carry
    // secrets), so only generic messages leave this function.
    let response = request.send().await.map_err(|error| AttemptError {
        message: if error.is_timeout() {
            "upload timed out".into()
        } else if error.is_connect() {
            "could not connect to upload endpoint".into()
        } else {
            "upload request failed".into()
        },
        unreachable: error.is_connect() || error.is_timeout(),
    })?;
    if response.status().is_success() {
        Ok(())
    } else {
        Err(AttemptError {
            message: format!(
                "upload endpoint returned HTTP {}",
                response.status().as_u16()
            ),
            unreachable: false,
        })
    }
}

fn spawn_retry(
    bundle: Bundle,
    endpoint: url::Url,
    token: Option<String>,
    via_tunnel: bool,
    socks_addr: Option<std::net::SocketAddr>,
    first_error: String,
    log: Arc<dyn Fn(String) + Send + Sync>,
) {
    tokio::spawn(async move {
        let size = bundle.zip.len();
        let mut last_error = first_error;
        for (index, delay) in RETRY_BACKOFF_SECS.iter().enumerate() {
            let next = chrono::Utc::now() + chrono::Duration::seconds(*delay as i64);
            set_status(|s| {
                s.state = "queued";
                s.last_error = Some(last_error.clone());
                s.next_retry_at = Some(next.to_rfc3339_opts(chrono::SecondsFormat::Secs, true));
            });
            tokio::time::sleep(Duration::from_secs(*delay)).await;
            set_status(|s| {
                s.state = "uploading";
                s.attempts = index as u32 + 2;
                s.next_retry_at = None;
            });
            match attempt_once(&bundle, &endpoint, token.as_deref(), via_tunnel, socks_addr).await {
                Ok(()) => {
                    set_status(|s| {
                        s.state = "succeeded";
                        s.last_error = None;
                    });
                    log(format!(
                        "support bundle uploaded after retry ({} bytes to {}, attempt {})",
                        size,
                        endpoint_label(&endpoint),
                        index + 2
                    ));
                    return;
                }
                Err(error) => {
                    last_error = error.message;
                }
            }
        }
        set_status(|s| {
            s.state = "failed";
            s.last_error = Some(last_error.clone());
            s.next_retry_at = None;
        });
        log(format!(
            "support bundle upload failed after retries ({} bytes to {}): {}",
            size,
            endpoint_label(&endpoint),
            last_error
        ));
    });
}

/// Entry names a bundle may contain; used by tests to prove the
/// profile DB can never be an entry.
pub fn entry_name_allowed(name: &str) -> bool {
    matches!(name, "manifest.json" | "diagnostics.json" | "recovery.json")
        || (name.starts_with("logs/tunnelnest-") && name.ends_with(".log"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn planted_bundle() -> Bundle {
        let dir = tempfile::tempdir().unwrap();
        let log_dir = dir.path().join("logs");
        std::fs::create_dir_all(&log_dir).unwrap();
        std::fs::write(
            log_dir.join("tunnelnest-20261220T000000000Z-abcd-000.log"),
            "connecting password=hunter2secret\n\
             link vless://11111111-2222-3333-4444-555555555555@example.com:443?security=tls\n\
             token=supersecrettokenvalue\n\
             share tn1.abcdefgsecretsharecode\n\
             Authorization: Bearer bearersecretvalue\n",
        )
        .unwrap();
        // A profile DB sitting beside the logs must never be included.
        std::fs::write(dir.path().join("profiles.sqlite3"), b"dbsecretbytes").unwrap();
        let bundle = build(
            &log_dir,
            &json!({"note": "password=hunter2secret", "uuid": "11111111-2222-3333-4444-555555555555"}),
            &json!({"state": "error", "token": "supersecrettokenvalue"}),
        )
        .unwrap();
        std::mem::forget(dir);
        bundle
    }

    #[test]
    fn bundle_redacts_planted_secrets_and_never_includes_db() {
        let bundle = planted_bundle();
        for secret in [
            "hunter2secret",
            "supersecrettokenvalue",
            "bearersecretvalue",
            "abcdefgsecretsharecode",
            "11111111-2222-3333-4444-555555555555",
            "vless://",
            "dbsecretbytes",
            "profiles.sqlite3",
        ] {
            assert!(
                !bundle
                    .zip
                    .windows(secret.len())
                    .any(|w| w == secret.as_bytes()),
                "zip leaked {secret}"
            );
            for entry in &bundle.entries {
                assert!(
                    !entry.text.contains(secret),
                    "{} leaked {secret}",
                    entry.name
                );
                assert!(entry_name_allowed(&entry.name), "{}", entry.name);
            }
        }
        assert!(bundle.entry_text("manifest.json").is_some());
        assert!(bundle.entry_text("diagnostics.json").is_some());
        assert!(bundle.entry_text("recovery.json").is_some());
        assert!(bundle.zip.len() <= MAX_BUNDLE_BYTES);
        let preview = bundle.preview();
        assert_eq!(preview["bundleId"], bundle.id);
        assert_eq!(preview["totalSize"], bundle.zip.len());
        assert_eq!(
            preview["files"].as_array().unwrap().len(),
            bundle.entries.len()
        );
    }

    #[test]
    fn zip_structure_is_parseable() {
        let bundle = planted_bundle();
        let zip = &bundle.zip;
        // Walk local headers.
        let mut offset = 0usize;
        let mut names = Vec::new();
        while offset + 30 <= zip.len()
            && u32::from_le_bytes(zip[offset..offset + 4].try_into().unwrap()) == 0x0403_4b50
        {
            let method = u16::from_le_bytes(zip[offset + 8..offset + 10].try_into().unwrap());
            let crc = u32::from_le_bytes(zip[offset + 14..offset + 18].try_into().unwrap());
            let compressed =
                u32::from_le_bytes(zip[offset + 18..offset + 22].try_into().unwrap()) as usize;
            let plain =
                u32::from_le_bytes(zip[offset + 22..offset + 26].try_into().unwrap()) as usize;
            let name_len =
                u16::from_le_bytes(zip[offset + 26..offset + 28].try_into().unwrap()) as usize;
            let extra_len =
                u16::from_le_bytes(zip[offset + 28..offset + 30].try_into().unwrap()) as usize;
            let name =
                String::from_utf8(zip[offset + 30..offset + 30 + name_len].to_vec()).unwrap();
            let payload_start = offset + 30 + name_len + extra_len;
            let payload = &zip[payload_start..payload_start + compressed];
            let data = if method == 8 {
                use std::io::Read;
                let mut out = Vec::new();
                flate2::read::DeflateDecoder::new(payload)
                    .read_to_end(&mut out)
                    .unwrap();
                out
            } else {
                assert_eq!(method, 0);
                payload.to_vec()
            };
            assert_eq!(data.len(), plain, "{name}");
            let mut hasher = crc32fast::Hasher::new();
            hasher.update(&data);
            assert_eq!(hasher.finalize(), crc, "{name}");
            assert_eq!(
                String::from_utf8(data).unwrap(),
                bundle.entry_text(&name).unwrap()
            );
            names.push(name);
            offset = payload_start + compressed;
        }
        assert_eq!(names.len(), bundle.entries.len());
        // Central directory + EOCD follow.
        assert_eq!(
            u32::from_le_bytes(zip[offset..offset + 4].try_into().unwrap()),
            0x0201_4b50
        );
        let eocd = &zip[zip.len() - 22..];
        assert_eq!(
            u32::from_le_bytes(eocd[0..4].try_into().unwrap()),
            0x0605_4b50
        );
        assert_eq!(
            u16::from_le_bytes(eocd[10..12].try_into().unwrap()) as usize,
            bundle.entries.len()
        );
    }

    #[test]
    fn endpoint_validation_https_only_except_localhost() {
        assert!(validate_endpoint("https://support.example.com/upload?x=1").is_ok());
        assert!(validate_endpoint("http://support.example.com/upload").is_err());
        assert!(validate_endpoint("http://127.0.0.1:9999/upload").is_ok());
        assert!(validate_endpoint("http://localhost:9999/upload").is_ok());
        assert!(validate_endpoint("https://user:pass@support.example.com/").is_err());
        assert!(validate_endpoint("ftp://support.example.com/").is_err());
        assert_eq!(
            endpoint_label(
                &validate_endpoint("https://support.example.com/up?token=secret").unwrap()
            ),
            "https://support.example.com"
        );
    }

    #[tokio::test]
    async fn upload_to_localhost_posts_zip_and_logs_no_secrets() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut received = Vec::new();
            let mut buf = [0u8; 8192];
            // Read headers, then exactly Content-Length body bytes.
            let mut header_end = None;
            while header_end.is_none() {
                let n = stream.read(&mut buf).await.unwrap();
                assert!(n > 0);
                received.extend_from_slice(&buf[..n]);
                header_end = received
                    .windows(4)
                    .position(|w| w == b"\r\n\r\n")
                    .map(|i| i + 4);
            }
            let header_end = header_end.unwrap();
            let headers = String::from_utf8_lossy(&received[..header_end]).into_owned();
            let length: usize = headers
                .lines()
                .find_map(|line| {
                    line.to_ascii_lowercase()
                        .strip_prefix("content-length:")
                        .map(|v| v.trim().parse().unwrap())
                })
                .unwrap();
            while received.len() < header_end + length {
                let n = stream.read(&mut buf).await.unwrap();
                assert!(n > 0);
                received.extend_from_slice(&buf[..n]);
            }
            stream
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok")
                .await
                .unwrap();
            (headers, received[header_end..header_end + length].to_vec())
        });
        let bundle = planted_bundle();
        let bundle_id = bundle.id.clone();
        let zip_len = bundle.zip.len();
        store(bundle);
        let logs = Arc::new(Mutex::new(Vec::new()));
        let sink = logs.clone();
        let outcome = upload(
            &bundle_id,
            &format!("http://127.0.0.1:{port}/upload?token=querysecret"),
            None,
            false,
            None,
            false,
            Arc::new(move |line| sink.lock().unwrap().push(line)),
        )
        .await
        .unwrap();
        assert_eq!(outcome.status["state"], "succeeded", "{}", outcome.status);
        assert_eq!(outcome.status["sizeBytes"], zip_len);
        let (headers, body) = server.await.unwrap();
        assert!(
            headers
                .to_ascii_lowercase()
                .contains("content-type: application/zip")
        );
        assert_eq!(&body[0..4], &0x0403_4b50u32.to_le_bytes());
        assert_eq!(body.len(), zip_len);
        let logs = logs.lock().unwrap().join("\n");
        assert!(logs.contains("support bundle uploaded"), "{logs}");
        assert!(!logs.contains("querysecret"), "{logs}");
        // Plain HTTP to a non-localhost endpoint is refused outright.
        assert!(
            upload(
                &bundle_id,
                "http://support.example.com/upload",
                None,
                false,
                None,
                false,
                Arc::new(|_| {}),
            )
            .await
            .is_err()
        );
    }

    #[test]
    fn registry_keeps_latest_bundles_bounded() {
        // Unique ids; other tests may also store, so only assert our
        // newest bundle is retrievable and the cap holds.
        let mut last_id = String::new();
        for _ in 0..(MAX_STORED_BUNDLES + 2) {
            let bundle = planted_bundle();
            last_id = bundle.id.clone();
            store(bundle);
        }
        assert!(get(&last_id).is_some());
        assert!(crate::runtime::lock_poison_tolerant(bundles()).len() <= MAX_STORED_BUNDLES);
    }
}
