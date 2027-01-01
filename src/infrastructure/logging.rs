//! Private log storage service.
//!
//! Redacts credentials, bounds session files and reads logs only from the configured directory.

//! Bounded, private connection logs shared by the CLI and local control interface.
use crate::config::{Config, unescape};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Serialize;
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};

pub const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;
pub const MAX_FILES: usize = 20;

/// User-configurable log retention (Phase 3), stored in the profile
/// database `app_settings` table under `log-max-file-mib` /
/// `log-max-files` (plain keys, not `pref.*`). Read when a session
/// log file is created, so a change applies from the next session /
/// app start; a live session keeps the limits it started with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogRetention {
    pub max_file_mib: u64,
    pub max_files: usize,
}
impl Default for LogRetention {
    fn default() -> Self {
        Self {
            max_file_mib: 2,
            max_files: MAX_FILES,
        }
    }
}
impl LogRetention {
    pub const MIN_FILE_MIB: u64 = 1;
    pub const MAX_FILE_MIB: u64 = 50;
    pub const MIN_FILES: usize = 1;
    pub const MAX_FILES_LIMIT: usize = 100;
    pub fn validate(max_file_mib: u64, max_files: usize) -> Result<Self> {
        ensure!(
            (Self::MIN_FILE_MIB..=Self::MAX_FILE_MIB).contains(&max_file_mib),
            "log-max-file-mib must be between {} and {}",
            Self::MIN_FILE_MIB,
            Self::MAX_FILE_MIB
        );
        ensure!(
            (Self::MIN_FILES..=Self::MAX_FILES_LIMIT).contains(&max_files),
            "log-max-files must be between {} and {}",
            Self::MIN_FILES,
            Self::MAX_FILES_LIMIT
        );
        Ok(Self {
            max_file_mib,
            max_files,
        })
    }
    pub fn max_file_bytes(&self) -> u64 {
        self.max_file_mib * 1024 * 1024
    }
    /// Retention stored beside `log_dir` (the profile DB lives in the
    /// parent config directory). Any failure — no DB yet (elevated
    /// helper), unreadable or out-of-range values — yields defaults;
    /// logging must never fail because of a settings read.
    pub fn for_log_dir(log_dir: &Path) -> Self {
        let Some(db) = log_dir.parent().map(|d| d.join("profiles.sqlite3")) else {
            return Self::default();
        };
        Self::load(&db).unwrap_or_default()
    }
    pub fn load(db_path: &Path) -> Result<Self> {
        if !db_path.exists() {
            return Ok(Self::default());
        }
        let db = rusqlite::Connection::open_with_flags(
            db_path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?;
        let _ = db.busy_timeout(std::time::Duration::from_secs(5));
        let get = |key: &str| -> Option<String> {
            db.query_row("SELECT value FROM app_settings WHERE key=?", [key], |r| {
                r.get::<_, String>(0)
            })
            .ok()
        };
        let mib = get("log-max-file-mib")
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(2);
        let files = get("log-max-files")
            .and_then(|v| v.trim().parse::<usize>().ok())
            .unwrap_or(MAX_FILES);
        // Out-of-range stored values fall back per-field, never widen.
        Ok(Self {
            max_file_mib: if (Self::MIN_FILE_MIB..=Self::MAX_FILE_MIB).contains(&mib) {
                mib
            } else {
                2
            },
            max_files: if (Self::MIN_FILES..=Self::MAX_FILES_LIMIT).contains(&files) {
                files
            } else {
                MAX_FILES
            },
        })
    }
    /// Persist both keys in `app_settings` in the DB beside `log_dir`.
    pub fn save_for_log_dir(&self, log_dir: &Path) -> Result<()> {
        let parent = log_dir.parent().context("log directory has no parent")?;
        fs::create_dir_all(parent)?;
        let db_path = parent.join("profiles.sqlite3");
        let existed = db_path.exists();
        let db = rusqlite::Connection::open(&db_path)?;
        let _ = db.busy_timeout(std::time::Duration::from_secs(5));
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS app_settings(key TEXT PRIMARY KEY,value TEXT NOT NULL);",
        )?;
        for (key, value) in [
            ("log-max-file-mib", self.max_file_mib.to_string()),
            ("log-max-files", self.max_files.to_string()),
        ] {
            db.execute(
                "INSERT INTO app_settings(key,value) VALUES(?,?) \
                 ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                rusqlite::params![key, value],
            )?;
        }
        drop(db);
        #[cfg(unix)]
        if !existed {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&db_path, fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }
}
/// Cloneable so callers can snapshot it under a lock and redact
/// after releasing the lock (redaction must not serialise on Status).
#[derive(Default, Clone)]
pub struct Redactor {
    secrets: Vec<String>,
}
impl Redactor {
    /// Also hides the logins of another server.
    pub fn add(&mut self, c: &Config) {
        self.secrets.extend(Self::for_config(c).secrets);
        self.secrets.sort_by_key(|s| std::cmp::Reverse(s.len()));
        self.secrets.dedup();
    }
    pub fn for_config(c: &Config) -> Self {
        let mut secrets = vec![];
        for key in ["u", "p", "v2ray-uuid", "v2ray-link", "ssh-key-passphrase"] {
            if let Some(v) = c.flags.get(key) {
                secrets.push(v.clone());
            }
        }
        if c.mode() == "wireguard"
            && let Ok(config) = c.wireguard()
        {
            secrets.extend(config.secrets());
        }
        if let Ok(p) = c.protocol() {
            secrets.push(p.uuid);
            secrets.push(p.password);
            secrets.push(p.obfs_password);
        }
        if let Ok(proxy) = url::Url::parse(c.get("proxy", "")) {
            let user = unescape(proxy.username()).unwrap_or_default();
            let pass = unescape(proxy.password().unwrap_or("")).unwrap_or_default();
            secrets.extend([
                proxy.username().to_owned(),
                proxy.password().unwrap_or("").to_owned(),
                pass.clone(),
            ]);
            if !user.is_empty() {
                secrets.push(STANDARD.encode(format!("{user}:{pass}")));
            }
        }
        secrets.retain(|s| !s.is_empty());
        secrets.sort_by_key(|s| std::cmp::Reverse(s.len()));
        secrets.dedup();
        Self { secrets }
    }
    pub fn clean(&self, text: &str) -> String {
        // Private-key material is multi-line: redact the whole block,
        // not just the header line. This also protects diagnostics,
        // which re-redacts with an empty (pattern-only) redactor.
        let mut in_key_block = false;
        let text = text
            .lines()
            .map(|line| {
                let upper = line.to_ascii_uppercase();
                if upper.contains("PRIVATE KEY-----") && upper.contains("BEGIN") {
                    in_key_block = true;
                    return "[private key redacted]";
                }
                if in_key_block {
                    if upper.contains("PRIVATE KEY-----") && upper.contains("END") {
                        in_key_block = false;
                    }
                    return "[private key redacted]";
                }
                let lower = line.to_ascii_lowercase();
                if [
                    "authorization:",
                    "bearer ",
                    "api_key",
                    "apikey",
                    "x-api-key",
                    "\"password\"",
                    "password=",
                    "password:",
                    "passphrase",
                    "private key",
                    "privatekey",
                    "\"uuid\"",
                    "token=",
                    "token:",
                    "\"token\"",
                    "\"secret\"",
                    "\"private_key\"",
                    "control_url",
                    "sharepassword",
                ]
                .iter()
                .any(|key| lower.contains(key))
                {
                    "[credential field redacted]"
                } else {
                    line
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        let mut text = text;
        for secret in &self.secrets {
            if secret.len() >= 4 {
                text = text.replace(secret, "[redacted]");
            }
        }
        let mut result = String::new();
        for token in text.split_inclusive(char::is_whitespace) {
            let word = token.trim_end_matches(char::is_whitespace);
            let spacing = &token[word.len()..];
            let lower = word.to_ascii_lowercase();
            let unquoted = word.trim_matches(|c: char| !c.is_ascii_alphanumeric());
            if self
                .secrets
                .iter()
                .any(|s| s == word.trim_matches(|c: char| !c.is_alphanumeric()))
                || [
                    "vmess://",
                    "vless://",
                    "trojan://",
                    "hysteria2://",
                    "hy2://",
                    "tuic://",
                    "ss://",
                    "tn1.",
                    "tn2.",
                    "tn2p.",
                ]
                .iter()
                .any(|p| lower.contains(p))
                || unquoted.len() == 64 && unquoted.bytes().all(|b| b.is_ascii_hexdigit())
                // UUID-shaped tokens (protocol credentials) are
                // redacted by shape, even when the UUID is not the
                // configured one (e.g. quoted back by a core log).
                || is_uuid_shape(unquoted)
            {
                result.push_str("[redacted]");
            } else if let Ok(mut url) = url::Url::parse(word) {
                if !url.username().is_empty() || url.password().is_some() {
                    let _ = url.set_username("");
                    let _ = url.set_password(None);
                }
                if matches!(
                    url.host_str(),
                    Some("127.0.0.1" | "localhost" | "[::1]" | "::1")
                ) {
                    url.set_fragment(None);
                }
                url.set_query(None);
                result.push_str(url.as_str());
            } else {
                result.push_str(word);
            }
            result.push_str(spacing);
        }
        // Strip terminal escapes/control characters so core output cannot forge a timestamp.
        result
            .chars()
            .filter(|c| !c.is_control() || *c == '\n' || *c == '\t')
            .collect()
    }
}

fn is_uuid_shape(token: &str) -> bool {
    let parts: Vec<&str> = token.split('-').collect();
    parts.len() == 5
        && [8, 4, 4, 4, 12]
            .iter()
            .zip(&parts)
            .all(|(len, part)| part.len() == *len && part.bytes().all(|b| b.is_ascii_hexdigit()))
}

pub fn default_dir() -> Result<PathBuf> {
    Ok(dirs::config_dir()
        .context("no user configuration directory")?
        .join("TunnelNestRust/logs"))
}
fn valid_name(name: &str) -> bool {
    name.starts_with("tunnelnest-")
        && name.ends_with(".log")
        && name.len() < 120
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LogEntry {
    pub name: String,
    pub size: u64,
    pub modified_at: String,
}
pub fn list(dir: &Path) -> Result<Vec<LogEntry>> {
    if !dir.exists() {
        return Ok(vec![]);
    }
    ensure!(
        !fs::symlink_metadata(dir)?.file_type().is_symlink(),
        "log directory must not be a symlink"
    );
    let mut files = vec![];
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let metadata = fs::symlink_metadata(entry.path())?;
        if valid_name(&name) && metadata.is_file() && !metadata.file_type().is_symlink() {
            let modified: chrono::DateTime<chrono::Utc> = metadata.modified()?.into();
            files.push(LogEntry {
                name,
                size: metadata.len(),
                modified_at: modified.to_rfc3339(),
            });
        }
    }
    files.sort_by(|a, b| {
        b.modified_at
            .cmp(&a.modified_at)
            .then_with(|| b.name.cmp(&a.name))
    });
    Ok(files)
}
pub fn read(dir: &Path, name: &str) -> Result<String> {
    ensure!(valid_name(name), "invalid log filename");
    ensure!(
        !fs::symlink_metadata(dir)?.file_type().is_symlink(),
        "log directory must not be a symlink"
    );
    let path = dir.join(name);
    ensure!(
        fs::symlink_metadata(&path)?.is_file(),
        "log file is unavailable"
    );
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    ensure!(
        !fs::symlink_metadata(&path)?.file_type().is_symlink(),
        "log file must not be a symlink"
    );
    let file = options.open(path)?;
    let cap = LogRetention::for_log_dir(dir).max_file_bytes();
    let mut data = vec![];
    file.take(cap + 1).read_to_end(&mut data)?;
    ensure!(data.len() as u64 <= cap, "log file is too large");
    Ok(String::from_utf8_lossy(&data).into_owned())
}
pub struct SessionFile {
    dir: PathBuf,
    stem: String,
    part: u32,
    pub path: PathBuf,
    file: File,
    bytes: u64,
    retention: LogRetention,
}
impl SessionFile {
    pub fn create(dir: &Path) -> Result<Self> {
        fs::create_dir_all(dir)?;
        ensure!(
            !fs::symlink_metadata(dir)?.file_type().is_symlink(),
            "log directory must not be a symlink"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }
        let stem = format!(
            "tunnelnest-{}-{}",
            chrono::Utc::now().format("%Y%m%dT%H%M%S%3fZ"),
            hex::encode(crate::store::random::<4>())
        );
        let path = dir.join(format!("{stem}-000.log"));
        let file = Self::open(&path)?;
        let s = Self {
            dir: dir.into(),
            stem,
            part: 0,
            path,
            file,
            bytes: 0,
            // Read at logger/session init; changes apply next start.
            retention: LogRetention::for_log_dir(dir),
        };
        s.prune()?;
        Ok(s)
    }
    fn open(path: &Path) -> Result<File> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        Ok(options.open(path)?)
    }
    fn prune(&self) -> Result<()> {
        for entry in list(&self.dir)?.into_iter().skip(self.retention.max_files) {
            let path = self.dir.join(entry.name);
            if path != self.path {
                fs::remove_file(path)?;
            }
        }
        Ok(())
    }
    pub fn append(&mut self, record: &str) -> Result<()> {
        ensure!(record.len() <= 32768, "log record too large");
        if self.bytes + record.len() as u64 > self.retention.max_file_bytes() {
            self.file.flush()?;
            self.part += 1;
            self.path = self.dir.join(format!("{}-{:03}.log", self.stem, self.part));
            self.file = Self::open(&self.path)?;
            self.bytes = 0;
            self.prune()?;
        }
        self.file.write_all(record.as_bytes())?;
        self.file.flush()?;
        self.bytes += record.len() as u64;
        Ok(())
    }
}

/// Per-channel success-log gate (roadmap P-1). Browser connection churn can
/// open/close hundreds of SSH channels a minute; logging every success
/// serialises forwarding tasks on the status lock + redactor + file append.
/// Modes (setting `log-channel-events`):
/// - `sampled` (default): log the first event, then one summary per
///   [`ChannelLogGate::SAMPLE_EVERY`] events with the suppressed count.
/// - `all`: previous behaviour, every event.
/// - `off`: no success events.
///
/// Failures never pass through this gate; they are always logged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelLogMode {
    Sampled,
    All,
    Off,
}
impl ChannelLogMode {
    pub fn from_setting(value: &str) -> Self {
        match value {
            "all" => Self::All,
            "off" => Self::Off,
            _ => Self::Sampled,
        }
    }
}
#[derive(Debug)]
pub struct ChannelLogGate {
    mode: ChannelLogMode,
    seen: u64,
    suppressed: u64,
}
impl Default for ChannelLogGate {
    fn default() -> Self {
        Self::new(ChannelLogMode::Sampled)
    }
}
impl ChannelLogGate {
    pub const SAMPLE_EVERY: u64 = 100;
    pub fn new(mode: ChannelLogMode) -> Self {
        Self {
            mode,
            seen: 0,
            suppressed: 0,
        }
    }
    pub fn set_mode(&mut self, mode: ChannelLogMode) {
        self.mode = mode;
    }
    pub fn seen(&self) -> u64 {
        self.seen
    }
    /// Records one successful channel event. Returns `Some(summary)` when a
    /// log line should be emitted: either the event itself (`all`, or the
    /// first sampled event) or a periodic summary naming how many events
    /// were suppressed since the previous line.
    pub fn record(&mut self) -> Option<String> {
        self.seen += 1;
        match self.mode {
            ChannelLogMode::All => Some(String::new()),
            ChannelLogMode::Off => None,
            ChannelLogMode::Sampled => {
                if self.seen == 1 {
                    Some(String::new())
                } else if self.seen.is_multiple_of(Self::SAMPLE_EVERY) {
                    let suppressed = self.suppressed;
                    self.suppressed = 0;
                    Some(format!(
                        "channel success events sampled: {} total, {} suppressed since last summary",
                        self.seen, suppressed
                    ))
                } else {
                    self.suppressed += 1;
                    None
                }
            }
        }
    }
}

#[cfg(test)]
mod channel_log_gate_tests {
    use super::*;
    #[test]
    fn sampled_gate_bounds_log_volume_and_summarises() {
        let mut gate = ChannelLogGate::default();
        let mut lines = 0;
        let mut summary = String::new();
        for _ in 0..1000 {
            if let Some(line) = gate.record() {
                lines += 1;
                if !line.is_empty() {
                    summary = line;
                }
            }
        }
        // First event + one summary per 100: 11 lines for 1000 events.
        assert_eq!(lines, 11);
        assert!(summary.contains("1000 total"), "{summary}");
        assert_eq!(gate.seen(), 1000);
    }
    #[test]
    fn all_and_off_modes() {
        let mut gate = ChannelLogGate::new(ChannelLogMode::All);
        assert!((0..5).all(|_| gate.record().is_some()));
        let mut gate = ChannelLogGate::new(ChannelLogMode::Off);
        assert!((0..5).all(|_| gate.record().is_none()));
        assert_eq!(ChannelLogMode::from_setting("all"), ChannelLogMode::All);
        assert_eq!(ChannelLogMode::from_setting("off"), ChannelLogMode::Off);
        assert_eq!(
            ChannelLogMode::from_setting("sampled"),
            ChannelLogMode::Sampled
        );
        assert_eq!(
            ChannelLogMode::from_setting("bogus"),
            ChannelLogMode::Sampled
        );
    }
}

/// Session-log severity. Ordered: Error < Warn < Info < Debug, so a
/// configured minimum level admits itself and everything more
/// severe. The string form is the existing log tag (`[INFO]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LogLevel {
    Error,
    Warn,
    Info,
    Debug,
}
impl LogLevel {
    pub fn parse(value: &str) -> Self {
        match value.to_ascii_lowercase().as_str() {
            "error" => Self::Error,
            "warn" | "warning" => Self::Warn,
            "debug" => Self::Debug,
            _ => Self::Info,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Error => "ERROR",
            Self::Warn => "WARN",
            Self::Info => "INFO",
            Self::Debug => "DEBUG",
        }
    }
    /// True when a record at `self` passes a `minimum` filter.
    pub fn passes(self, minimum: LogLevel) -> bool {
        self <= minimum
    }
}

/// Session log *file* format. The in-memory/UI log is always
/// [`LogFormat::Text`] so the activity panel and helper mirroring
/// keep one human-readable format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LogFormat {
    #[default]
    Text,
    Ndjson,
}
impl LogFormat {
    pub fn parse(value: &str) -> Self {
        match value {
            "ndjson" => Self::Ndjson,
            _ => Self::Text,
        }
    }
}

/// One structured log record. `message` must already be redacted by
/// the caller (the writer thread) before formatting: formatting
/// never sees a secret, in either format.
#[derive(Debug, Clone)]
pub struct LogRecord {
    pub timestamp: String,
    pub level: LogLevel,
    pub component: String,
    /// Short session correlation id (first 8 hex of the session id).
    pub session: String,
    pub attempt: Option<u64>,
    pub conn_id: Option<u64>,
    /// Stable failure code (E-...) for failure lines.
    pub code: Option<String>,
    pub message: String,
}
impl LogRecord {
    /// Human-readable line, backward compatible with the previous
    /// `timestamp [LEVEL] [COMPONENT] message` shape: correlation
    /// ids ride in one extra bracket after the component, so
    /// existing level/component parsing keeps working.
    pub fn to_text(&self) -> String {
        let mut correlation = format!("session={}", self.session);
        if let Some(attempt) = self.attempt {
            correlation.push_str(&format!(" attempt={attempt}"));
        }
        if let Some(conn_id) = self.conn_id {
            correlation.push_str(&format!(" conn={conn_id}"));
        }
        if let Some(code) = &self.code {
            correlation.push_str(&format!(" code={code}"));
        }
        format!(
            "{} [{}] [{}] [{}] {}\n",
            self.timestamp,
            self.level.as_str(),
            self.component,
            correlation,
            self.message
        )
    }
    /// Reads a line written by `to_text`. Anything else is kept whole as the
    /// message.
    pub fn from_text(line: &str, level: LogLevel) -> Self {
        let parts = || {
            let (timestamp, rest) = line.split_once(" [")?;
            let (_, rest) = rest.split_once("] [")?;
            let (component, rest) = rest.split_once("] [session=")?;
            let (ids, message) = rest.split_once("] ")?;
            Some((timestamp, component, ids, message))
        };
        let Some((timestamp, component, ids, message)) = parts() else {
            return Self {
                timestamp: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                level,
                component: "HELPER".into(),
                session: String::new(),
                attempt: None,
                conn_id: None,
                code: None,
                message: line.into(),
            };
        };
        let id = |name: &str| {
            ids.split(' ')
                .find_map(|part| part.strip_prefix(name)?.strip_prefix('='))
        };
        Self {
            timestamp: timestamp.into(),
            level,
            component: component.into(),
            session: ids.split(' ').next().unwrap_or_default().into(),
            attempt: id("attempt").and_then(|n| n.parse().ok()),
            conn_id: id("conn").and_then(|n| n.parse().ok()),
            code: id("code").map(Into::into),
            message: message.into(),
        }
    }
    /// One JSON object per line for log tooling. Field names are
    /// stable; absent correlation fields are omitted, not null.
    pub fn to_ndjson(&self) -> String {
        let mut value = serde_json::json!({
            "ts": self.timestamp,
            "level": self.level.as_str(),
            "component": self.component,
            "session": self.session,
            "message": self.message,
        });
        if let Some(attempt) = self.attempt {
            value["attempt"] = serde_json::json!(attempt);
        }
        if let Some(conn_id) = self.conn_id {
            value["connId"] = serde_json::json!(conn_id);
        }
        if let Some(code) = &self.code {
            value["code"] = serde_json::json!(code);
        }
        format!("{value}\n")
    }
    pub fn format(&self, format: LogFormat) -> String {
        match format {
            LogFormat::Text => self.to_text(),
            LogFormat::Ndjson => self.to_ndjson(),
        }
    }
}

/// Sampled failure logging for per-target SOCKS failures (Phase 3,
/// item 3.3): a refused/unreachable destination is a target
/// problem, not a tunnel fault, so it is logged at WARN/INFO,
/// sampled per destination (first failure, then every
/// [`FailureSampler::SAMPLE_EVERY`]th), and summarised periodically
/// with the top failing destinations. Destinations are host:port
/// only — never credentials or full URLs. ERROR stays reserved for
/// tunnel faults (attempt/session/core failures).
#[derive(Debug, Default)]
pub struct FailureSampler {
    counts: std::collections::HashMap<String, u64>,
    total: u64,
    suppressed: u64,
}
impl FailureSampler {
    pub const SAMPLE_EVERY: u64 = 20;
    /// Bound distinct destinations tracked; beyond this, new
    /// destinations count toward the total but are not itemised
    /// (a scan of thousands of targets must not grow memory).
    pub const MAX_DESTINATIONS: usize = 256;
    /// Records one failure to `destination` (host:port). Returns
    /// true when this failure should be logged (first for the
    /// destination, or every SAMPLE_EVERYth for it).
    pub fn record(&mut self, destination: &str) -> bool {
        self.total += 1;
        if !self.counts.contains_key(destination) && self.counts.len() >= Self::MAX_DESTINATIONS {
            self.suppressed += 1;
            return false;
        }
        let count = self.counts.entry(destination.to_string()).or_insert(0);
        *count += 1;
        let log = *count == 1 || count.is_multiple_of(Self::SAMPLE_EVERY);
        if !log {
            self.suppressed += 1;
        }
        log
    }
    pub fn total(&self) -> u64 {
        self.total
    }
    pub fn suppressed(&self) -> u64 {
        self.suppressed
    }
    /// Top `limit` failing destinations, count-descending, ties
    /// broken by name for deterministic output.
    pub fn top(&self, limit: usize) -> Vec<(String, u64)> {
        let mut entries: Vec<(String, u64)> =
            self.counts.iter().map(|(k, v)| (k.clone(), *v)).collect();
        entries.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        entries.truncate(limit);
        entries
    }
    /// Periodic summary line, or `None` when nothing failed since
    /// the last summary. Resets the window counters.
    pub fn summary(&mut self) -> Option<String> {
        if self.total == 0 {
            return None;
        }
        let top = self
            .top(5)
            .iter()
            .map(|(destination, count)| format!("{destination} x{count}"))
            .collect::<Vec<_>>()
            .join(", ");
        let line = format!(
            "forwarding failures summary: {} total ({} sampled out); top failing destinations: {}",
            self.total, self.suppressed, top
        );
        self.counts.clear();
        self.total = 0;
        self.suppressed = 0;
        Some(line)
    }
}

/// Nearest-rank percentile of real samples; `None` when empty.
/// Used for heartbeat probe RTT p50/p95 — never synthesised.
pub fn percentile(samples: &[u64], percent: u32) -> Option<u64> {
    if samples.is_empty() {
        return None;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let rank = ((percent as usize * sorted.len()).div_ceil(100)).clamp(1, sorted.len());
    Some(sorted[rank - 1])
}

#[cfg(test)]
mod phase3_logging_tests {
    use super::*;
    fn record(message: &str) -> LogRecord {
        LogRecord {
            timestamp: "2026-12-18T10:00:00.000Z".into(),
            level: LogLevel::Warn,
            component: "SSH-FORWARD".into(),
            session: "abcd1234".into(),
            attempt: Some(3),
            conn_id: Some(42),
            code: Some("E-TRANSPORT".into()),
            message: message.into(),
        }
    }
    #[test]
    fn level_filter_admits_minimum_and_more_severe() {
        assert!(LogLevel::Error.passes(LogLevel::Warn));
        assert!(LogLevel::Warn.passes(LogLevel::Warn));
        assert!(!LogLevel::Info.passes(LogLevel::Warn));
        assert!(!LogLevel::Debug.passes(LogLevel::Info));
        assert!(LogLevel::Debug.passes(LogLevel::Debug));
        assert_eq!(LogLevel::parse("debug"), LogLevel::Debug);
        assert_eq!(LogLevel::parse("bogus"), LogLevel::Info);
        assert_eq!(LogFormat::parse("ndjson"), LogFormat::Ndjson);
        assert_eq!(LogFormat::parse("bogus"), LogFormat::Text);
    }
    #[test]
    fn a_text_line_reads_back_as_the_same_record() {
        let mut original = record("Attempt 2 failed: [odd] text");
        original.attempt = Some(2);
        original.code = Some("E-DNS".into());
        let text = original.to_text();
        let back = LogRecord::from_text(text.trim_end(), original.level);
        assert_eq!(back.to_text(), text);
        assert_eq!(back.to_ndjson(), original.to_ndjson());
        let odd = LogRecord::from_text("no structure", LogLevel::Warn);
        assert_eq!(
            (odd.component.as_str(), odd.message.as_str()),
            ("HELPER", "no structure")
        );
    }
    #[test]
    fn text_and_ndjson_records_carry_correlation_ids() {
        let text = record("channel failed").to_text();
        assert_eq!(
            text,
            "2026-12-18T10:00:00.000Z [WARN] [SSH-FORWARD] [session=abcd1234 attempt=3 conn=42 code=E-TRANSPORT] channel failed\n"
        );
        let ndjson = record("channel failed").to_ndjson();
        let value: serde_json::Value = serde_json::from_str(ndjson.trim()).unwrap();
        assert_eq!(value["level"], "WARN");
        assert_eq!(value["component"], "SSH-FORWARD");
        assert_eq!(value["session"], "abcd1234");
        assert_eq!(value["attempt"], 3);
        assert_eq!(value["connId"], 42);
        assert_eq!(value["code"], "E-TRANSPORT");
        assert_eq!(value["message"], "channel failed");
        // Absent fields are omitted.
        let mut bare = record("x");
        bare.attempt = None;
        bare.conn_id = None;
        bare.code = None;
        let value: serde_json::Value = serde_json::from_str(bare.to_ndjson().trim()).unwrap();
        assert!(value.get("attempt").is_none());
        assert!(value.get("connId").is_none());
        assert!(value.get("code").is_none());
    }
    #[test]
    fn failure_sampler_samples_per_destination_and_summarises_top() {
        let mut sampler = FailureSampler::default();
        assert_eq!(sampler.summary(), None);
        // First failure per destination logs; repeats are sampled.
        assert!(sampler.record("a.example:443"));
        for _ in 0..18 {
            assert!(!sampler.record("a.example:443"));
        }
        assert!(sampler.record("a.example:443"), "20th logs again");
        assert!(sampler.record("b.example:80"));
        for _ in 0..4 {
            sampler.record("b.example:80");
        }
        assert_eq!(sampler.total(), 25);
        assert_eq!(
            sampler.top(2),
            vec![
                ("a.example:443".to_string(), 20),
                ("b.example:80".to_string(), 5)
            ]
        );
        let summary = sampler.summary().unwrap();
        assert!(summary.contains("25 total"), "{summary}");
        assert!(summary.contains("a.example:443 x20"), "{summary}");
        // Window resets after a summary.
        assert_eq!(sampler.summary(), None);
        assert_eq!(sampler.total(), 0);
    }
    #[test]
    fn percentile_uses_real_samples_only() {
        assert_eq!(percentile(&[], 50), None);
        assert_eq!(percentile(&[10], 95), Some(10));
        let samples: Vec<u64> = (1..=100).collect();
        assert_eq!(percentile(&samples, 50), Some(50));
        assert_eq!(percentile(&samples, 95), Some(95));
        assert_eq!(percentile(&[300, 100, 200], 50), Some(200));
    }
    #[test]
    fn redaction_golden_new_fields_never_carry_secrets() {
        // Golden: every secret class must be gone from text and
        // NDJSON records after redaction, including in messages
        // that embed correlation-style fields.
        let config = crate::config::Config::parse(
            &[
                "-H",
                "example.com",
                "-P",
                "443",
                "-u",
                "alice",
                "-p",
                "synthetic-password",
                "-ssh-key-passphrase",
                "key-passphrase-value",
            ]
            .map(str::to_owned),
        )
        .unwrap();
        let redactor = Redactor::for_config(&config);
        let secrets = [
            "synthetic-password",
            "key-passphrase-value",
            "11111111-2222-3333-4444-555555555555",
            "vmess://secret-share-link",
            "-----BEGIN OPENSSH PRIVATE KEY-----",
            "b3BlbnNzaC1rZXktdjEAAAAA",
        ];
        let message = "conn=7 failed password=synthetic-password passphrase key-passphrase-value \
             uuid 11111111-2222-3333-4444-555555555555 link vmess://secret-share-link\n\
             -----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n\
             -----END OPENSSH PRIVATE KEY-----"
            .to_string();
        let clean = redactor.clean(&message);
        for line in clean.lines() {
            let text = record(line).to_text();
            let ndjson = record(line).to_ndjson();
            for secret in secrets {
                assert!(!text.contains(secret), "text leaked {secret}: {text}");
                assert!(!ndjson.contains(secret), "ndjson leaked {secret}: {ndjson}");
            }
        }
    }
}

#[cfg(test)]
mod log_retention_tests {
    use super::*;
    #[test]
    fn retention_defaults_validation_and_app_settings_roundtrip() {
        assert_eq!(LogRetention::default().max_file_bytes(), MAX_FILE_BYTES);
        assert!(LogRetention::validate(0, 20).is_err());
        assert!(LogRetention::validate(51, 20).is_err());
        assert!(LogRetention::validate(2, 0).is_err());
        assert!(LogRetention::validate(2, 101).is_err());
        assert!(LogRetention::validate(1, 1).is_ok());
        assert!(LogRetention::validate(50, 100).is_ok());
        let dir = tempfile::tempdir().unwrap();
        let log_dir = dir.path().join("logs");
        std::fs::create_dir_all(&log_dir).unwrap();
        // No DB yet: defaults, never an error.
        assert_eq!(LogRetention::for_log_dir(&log_dir), LogRetention::default());
        let wanted = LogRetention::validate(5, 7).unwrap();
        wanted.save_for_log_dir(&log_dir).unwrap();
        assert_eq!(LogRetention::for_log_dir(&log_dir), wanted);
        // Keys are exactly the app_settings keys from the spec.
        let db = rusqlite::Connection::open(dir.path().join("profiles.sqlite3")).unwrap();
        let mib: String = db
            .query_row(
                "SELECT value FROM app_settings WHERE key='log-max-file-mib'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(mib, "5");
    }
}
