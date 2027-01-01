//! Session state and reporting
//!
//! Keeps the connection snapshot, health, recovery data and redacted activity log in sync.
//!
//! Phase 3 logging: `Reporter::event` only enqueues onto a bounded
//! channel; a dedicated writer thread redacts, formats (text for
//! the in-memory/UI log, text or NDJSON for the file), appends to
//! the session file and the in-memory log, in enqueue order. A
//! full queue drops the record and counts the drop (surfaced in
//! status quality and the heartbeat) instead of blocking
//! forwarding/health tasks on disk I/O. `snapshot()` flushes the
//! queue (bounded wait) so the UI never lags the writer.

use crate::config::Config;
use crate::core::CoreProcess;
use crate::domain::history::{Happened, History};
use crate::domain::state::ConnectionState;
use crate::infrastructure::privileges::is_admin;
use crate::logging;
use crate::logging::LogFormat;
use crate::logging::LogLevel;
use crate::logging::LogRecord;
use crate::logging::Redactor;
use crate::logging::SessionFile;
use anyhow::Result;
use serde_json::Value;
use serde_json::json;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::Weak;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;

/// Live connection-quality counters (roadmap Phase 9). Byte counters are
/// shared atomics so forwarding tasks update them without taking the status
/// lock per chunk; the rest is mutated under the status lock at probe /
/// connect cadence only.
#[derive(Default)]
pub struct Quality {
    pub last_probe_ms: Option<u64>,
    pub probes_total: u64,
    pub probes_ok: u64,
    pub connected_at: Option<chrono::DateTime<chrono::Utc>>,
    pub connected_instant: Option<std::time::Instant>,
    pub exit_ipv4: Option<IpAddr>,
    pub exit_ipv6: Option<IpAddr>,
    pub bytes_up: Arc<AtomicU64>,
    pub bytes_down: Arc<AtomicU64>,
    /// True only when byte counters are real: always in SSH mode; in
    /// Xray mode only after the stats poller has successfully read the
    /// core's counters at least once. While false the counters stay 0
    /// and must not be presented as real usage or read as "stalled".
    pub bytes_available: bool,
    /// Exit-IP lookup failed on both providers and the connection
    /// proceeded unverified (require-exit-ip off). Never claim the
    /// exit was verified while this is set.
    pub exit_ip_unverified: bool,
    pub refused_connections: u64,
    /// When a WireGuard server last proved that it knows our key.
    pub handshake: Option<std::time::Instant>,
    /// The core reported a burst of upstream failures since the last check.
    pub upstream_suspect: bool,
    /// Reported worst-case copy-buffer memory: max_conns x 2 x 64 KiB.
    pub copy_buffer_ceiling_bytes: Option<u64>,
    pub channel_log_gate: logging::ChannelLogGate,
    /// Core-log credential-rejection signals (Xray auth heuristic).
    pub core_auth_signals: u64,
    /// Recent successful probe RTTs (ms), bounded; heartbeat
    /// p50/p95 are computed from these real samples only.
    pub probe_rtt_samples: std::collections::VecDeque<u64>,
    /// Sampled per-destination forwarding failures (item 3.3).
    pub failure_sampler: logging::FailureSampler,
    /// Stall-based MTU suggestion state (item 4.4); created when
    /// the TUN MTU is known at session start.
    pub mtu_suggester: Option<crate::recovery::MtuSuggester>,
    /// Slow-server suggestion logged once per session.
    pub slow_server_warned: bool,
    pub mtu_auto_apply: bool,
    /// Previous heartbeat byte counters + instant, for real
    /// throughput rates between heartbeats.
    pub last_heartbeat: Option<(std::time::Instant, u64, u64)>,
    /// Local SOCKS port + TUN mode of this session (set at
    /// `persistent_in`), so control-API features (benchmark
    /// throughput, support-bundle upload via tunnel) can find the
    /// running tunnel without guessing from a profile. `None`/false
    /// for a reporter with no session.
    pub socks_port: Option<u16>,
    pub tun: bool,
}

#[derive(Default)]
pub struct Status {
    pub state: String,
    pub error: String,
    pub logs: String,
    pub log_end: u64,
    pub log_session: String,
    pub connection: Value,
    pub health: Value,
    pub cores: Value,
    pub checks: Value,
    pub recovery: Value,
    pub traffic: crate::traffic::TrafficErrors,
    /// What the user is told about this session.
    pub history: History,
    pub probe_requested: Arc<tokio::sync::Notify>,
    /// Where the current problem is: null or {cause, at}. See `outage`.
    pub outage: Value,
    pub outage_target: Option<super::outage::Target>,
    pub outage_check: Option<tokio::task::AbortHandle>,
    /// Shared by all attempts of this session.
    pub login_pacer: crate::recovery::LoginPacer,
    /// Ends a reconnect wait early ("Retry now").
    pub retry_requested: Arc<tokio::sync::Notify>,
    /// Reconnect settings changed while the session runs; None until then.
    pub retry_settings: tokio::sync::watch::Sender<Option<crate::recovery::RetrySettings>>,
    pub log_error: String,
    /// Session log file name (the writer thread owns the file).
    pub log_file_name: Option<String>,
    pub redactor: Redactor,
    pub quality: Quality,
    /// Last few external-core log lines (source, line), bounded. When a
    /// core dies (e.g. sing-box exits status 0 mid-session) the tail is
    /// logged with the death so the next live log explains why.
    pub core_log_tail: std::collections::VecDeque<(String, String)>,
}
/// Poison-tolerant locking: if a thread panicked while holding the
/// lock, the guarded state is still the best available truth.
/// Cascading the panic into every later `lock().unwrap()` would take
/// down health monitoring, forwarding and the control API together;
/// recovering the guard keeps the session diagnosable instead.
pub fn lock_poison_tolerant<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}
pub fn read_poison_tolerant<T>(lock: &std::sync::RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(|poisoned| poisoned.into_inner())
}
pub fn write_poison_tolerant<T>(lock: &std::sync::RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    lock.write()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Bounded log queue depth. At ~200 bytes/record this bounds
/// queued memory near 200 KiB; overflow drops + counts instead of
/// blocking producers (forwarding, health, core-log readers).
pub const LOG_QUEUE_CAPACITY: usize = 1024;

enum LogMsg {
    Record {
        level: LogLevel,
        component: String,
        attempt: Option<u64>,
        conn_id: Option<u64>,
        code: Option<String>,
        message: String,
    },
    /// A line another process already formatted (the administrator helper).
    Copied { level: LogLevel, line: String },
    /// Barrier: writer replies after every prior record is in the
    /// file and the in-memory log.
    Flush(std::sync::mpsc::Sender<()>),
    /// Attach the session file + redactor + format (persistent_in
    /// runs after Reporter::default created the writer).
    Configure {
        file: Option<SessionFile>,
        redactor: Redactor,
        format: LogFormat,
    },
    /// More logins to keep out of the log.
    Hide(Redactor),
}

/// Shared log pipeline state (one per Reporter, cloned with it).
struct LogPipeline {
    sender: std::sync::mpsc::SyncSender<LogMsg>,
    drops: Arc<AtomicU64>,
    filtered: AtomicU64,
    min_level: AtomicUsize,
    attempt: AtomicU64,
    conn_counter: AtomicU64,
}
impl LogPipeline {
    fn min_level(&self) -> LogLevel {
        match self.min_level.load(Ordering::Relaxed) {
            0 => LogLevel::Error,
            1 => LogLevel::Warn,
            3 => LogLevel::Debug,
            _ => LogLevel::Info,
        }
    }
    fn set_min_level(&self, level: LogLevel) {
        self.min_level.store(level as usize, Ordering::Relaxed);
    }
}

fn append_to_status(status: &Weak<Mutex<Status>>, text_records: &str, file_error: Option<String>) {
    if let Some(status) = status.upgrade() {
        let mut state = lock_poison_tolerant(&status);
        if let Some(error) = file_error {
            state.log_error = error;
            state.log_file_name = None;
        }
        state.log_end = state.log_end.saturating_add(text_records.len() as u64);
        state.logs.push_str(text_records);
        while state.logs.len() > 65536 {
            let n = state
                .logs
                .char_indices()
                .nth(1024)
                .map(|x| x.0)
                .unwrap_or(state.logs.len());
            state.logs.drain(..n);
        }
    }
}

fn spawn_log_writer(
    status: Weak<Mutex<Status>>,
    session_short: String,
    drops: Arc<AtomicU64>,
    alive: Arc<AtomicBool>,
) -> std::sync::mpsc::SyncSender<LogMsg> {
    let (sender, receiver) = std::sync::mpsc::sync_channel::<LogMsg>(LOG_QUEUE_CAPACITY);
    let writer_alive = alive.clone();
    let spawned = std::thread::Builder::new()
        .name("tunnelnest-log-writer".into())
        .spawn(move || {
            writer_alive.store(true, Ordering::Relaxed);
            let mut file: Option<SessionFile> = None;
            let mut redactor = Redactor::default();
            let mut format = LogFormat::Text;
            let mut reported_drops = 0u64;
            // Overflow notes are emitted when the queue drains
            // (flush or idle), not attached to the first flooded
            // record where the 64 KiB memory trim would erase them.
            let emit_drop_note = |file: &mut Option<SessionFile>,
                                      format: LogFormat,
                                      reported: &mut u64| {
                let current_drops = drops.load(Ordering::Relaxed);
                if current_drops > *reported {
                    let note = LogRecord {
                        timestamp: chrono::Utc::now()
                            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                        level: LogLevel::Warn,
                        component: "LOG".into(),
                        session: session_short.clone(),
                        attempt: None,
                        conn_id: None,
                        code: None,
                        message: format!(
                            "log queue overflow: {} record(s) dropped so far (producers never block on logging)",
                            current_drops
                        ),
                    };
                    if let Some(session_file) = file.as_mut() {
                        let _ = session_file.append(&note.format(format));
                    }
                    append_to_status(&status, &note.to_text(), None);
                    *reported = current_drops;
                }
            };
            loop {
                let msg = match receiver.recv_timeout(std::time::Duration::from_millis(50)) {
                    Ok(msg) => msg,
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                        emit_drop_note(&mut file, format, &mut reported_drops);
                        continue;
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                };
                match msg {
                    LogMsg::Configure {
                        file: new_file,
                        redactor: new_redactor,
                        format: new_format,
                    } => {
                        file = new_file;
                        redactor = new_redactor;
                        format = new_format;
                    }
                    LogMsg::Hide(more) => redactor = more,
                    LogMsg::Flush(reply) => {
                        emit_drop_note(&mut file, format, &mut reported_drops);
                        let _ = reply.send(());
                    }
                    LogMsg::Copied { level, line } => {
                        let line = redactor.clean(&line);
                        let text = format!("{}\n", line.trim_end());
                        let file_record = match format {
                            LogFormat::Text => text.clone(),
                            LogFormat::Ndjson => LogRecord::from_text(&line, level).to_ndjson(),
                        };
                        let mut file_error = None;
                        if let Some(session_file) = file.as_mut()
                            && let Err(e) = session_file.append(&file_record)
                        {
                            file_error = Some(format!("Could not save logs: {e}"));
                            file = None;
                        }
                        append_to_status(&status, &text, file_error);
                    }
                    LogMsg::Record {
                        level,
                        component,
                        attempt,
                        conn_id,
                        code,
                        message,
                    } => {
                        // Redaction happens here, on the writer
                        // thread, before either format is produced.
                        let clean = redactor.clean(&message);
                        let mut text_records = String::new();
                        let mut file_records = String::new();
                        for line in clean.lines() {
                            let line = if line.len() > 16000 {
                                "[oversized log line omitted]"
                            } else {
                                line
                            };
                            let record = LogRecord {
                                timestamp: chrono::Utc::now()
                                    .to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
                                level,
                                component: component.clone(),
                                session: session_short.clone(),
                                attempt,
                                conn_id,
                                code: code.clone(),
                                message: line.to_string(),
                            };
                            text_records.push_str(&record.to_text());
                            file_records.push_str(&record.format(format));
                        }
                        if clean.is_empty() {
                            continue;
                        }
                        let mut file_error = None;
                        if let Some(session_file) = file.as_mut()
                            && let Err(e) = session_file.append(&file_records)
                        {
                            file_error = Some(format!("Could not save logs: {e}"));
                            file = None;
                        }
                        append_to_status(&status, &text_records, file_error);
                    }
                }
            }
            writer_alive.store(false, Ordering::Relaxed);
        });
    if spawned.is_err() {
        // No writer thread: sender drops, event() counts drops and
        // the in-memory log stays empty rather than panicking.
        alive.store(false, Ordering::Relaxed);
    }
    sender
}

#[derive(Clone)]
pub struct Reporter {
    status: Arc<Mutex<Status>>,
    pipeline: Arc<LogPipeline>,
}
impl Default for Reporter {
    fn default() -> Self {
        let log_session = hex::encode(rand::random::<[u8; 16]>());
        let session_short = log_session[..8].to_string();
        let status = Arc::new(Mutex::new(Status {
            state: "disconnected".into(),
            log_session,
            ..Default::default()
        }));
        let drops = Arc::new(AtomicU64::new(0));
        let alive = Arc::new(AtomicBool::new(false));
        let sender = spawn_log_writer(
            Arc::downgrade(&status),
            session_short.clone(),
            drops.clone(),
            alive,
        );
        Self {
            status,
            pipeline: Arc::new(LogPipeline {
                sender,
                drops,
                filtered: AtomicU64::new(0),
                min_level: AtomicUsize::new(LogLevel::Info as usize),
                attempt: AtomicU64::new(0),
                conn_counter: AtomicU64::new(0),
            }),
        }
    }
}
impl Reporter {
    /// Poison-tolerant access to the shared status. Prefer this over
    /// `reporter.lock()` everywhere.
    pub fn lock(&self) -> std::sync::MutexGuard<'_, Status> {
        lock_poison_tolerant(&self.status)
    }
    pub fn persistent(config: &Config) -> Self {
        match logging::default_dir() {
            Ok(dir) => Self::persistent_in(&dir, config),
            Err(e) => {
                let r = Self::default();
                r.lock().log_error = e.to_string();
                r
            }
        }
    }
    pub fn persistent_in(dir: &std::path::Path, config: &Config) -> Self {
        let r = Self::default();
        let result = SessionFile::create(dir);
        let redactor = Redactor::for_config(config);
        r.pipeline
            .set_min_level(LogLevel::parse(config.log_level()));
        let (file, file_name, file_error) = match result {
            Ok(file) => {
                let name = file
                    .path
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .into_owned();
                (Some(file), Some(name), None)
            }
            Err(e) => (None, None, Some(format!("Could not save logs: {e}"))),
        };
        {
            let mut s = r.lock();
            s.redactor = redactor.clone();
            s.quality
                .channel_log_gate
                .set_mode(logging::ChannelLogMode::from_setting(
                    config.log_channel_events(),
                ));
            s.quality.bytes_available = config.mode() == "ssh";
            s.quality.socks_port = Some(config.socks_port());
            s.quality.tun = config.tun();
            s.quality.copy_buffer_ceiling_bytes = Some(
                config.number("max-conns", 2000).unwrap_or(2000) as u64
                    * 2
                    * super::forwarding::COPY_BUFFER_SIZE as u64,
            );
            s.quality.mtu_suggester = Some(crate::recovery::MtuSuggester::new(
                config.number("tun-mtu", 1500).unwrap_or(1500),
            ));
            s.quality.mtu_auto_apply = config.mtu_auto_apply();
            s.log_file_name = file_name;
            if let Some(error) = file_error {
                s.log_error = error;
            }
        }
        // Configure must reach the writer before the SESSION line.
        let _ = r.pipeline.sender.send(LogMsg::Configure {
            file,
            redactor,
            format: LogFormat::parse(config.log_format()),
        });
        r.event(
            "INFO",
            "SESSION",
            format!(
                "TunnelNest {} on {}/{}; mode={}; routing={}; log-level={}; log-format={}",
                env!("CARGO_PKG_VERSION"),
                std::env::consts::OS,
                std::env::consts::ARCH,
                config.mode(),
                if config.tun() { "TUN" } else { "proxy" },
                config.log_level(),
                config.log_format()
            ),
        );
        install_panic_hook(&r);
        r
    }
    pub fn clean(&self, text: &str) -> String {
        // Snapshot the redactor, then redact without holding the lock.
        let redactor = self.lock().redactor.clone();
        redactor.clean(text)
    }
    pub fn log(&self, s: impl AsRef<str>) {
        self.event("INFO", "ENGINE", s);
    }
    /// Changes the recovery details shown in the window.
    pub(super) fn update_recovery(&self, change: impl FnOnce(&mut Value)) {
        let mut status = self.lock();
        if !status.recovery.is_object() {
            status.recovery = json!({});
        }
        change(&mut status.recovery);
    }
    /// Sets the current connection attempt number stamped on
    /// subsequent log lines (correlation id, item 3.2).
    pub fn set_attempt(&self, attempt: u64) {
        self.pipeline.attempt.store(attempt, Ordering::Relaxed);
    }
    /// Allocates the next forwarding connection id.
    pub fn next_conn_id(&self) -> u64 {
        self.pipeline.conn_counter.fetch_add(1, Ordering::Relaxed) + 1
    }
    /// Records dropped/filtered log counts for status/heartbeat.
    pub fn log_drops(&self) -> u64 {
        self.pipeline.drops.load(Ordering::Relaxed)
    }
    pub fn event(&self, level: &str, component: &str, message: impl AsRef<str>) {
        self.event_inner(
            LogLevel::parse(level),
            component,
            None,
            None,
            message.as_ref(),
        );
    }
    /// Adds a line the administrator helper already formatted, keeping its own
    /// time, severity and component.
    pub fn copy_line(&self, level: &str, line: &str) {
        let level = LogLevel::parse(level);
        if line.trim().is_empty() || !level.passes(self.pipeline.min_level()) {
            return;
        }
        let msg = LogMsg::Copied {
            level,
            line: line.to_string(),
        };
        if self.pipeline.sender.try_send(msg).is_err() {
            self.pipeline.drops.fetch_add(1, Ordering::Relaxed);
        }
    }
    /// Event with a forwarding connection id.
    pub fn event_conn(&self, level: &str, component: &str, conn_id: u64, message: impl AsRef<str>) {
        self.event_inner(
            LogLevel::parse(level),
            component,
            Some(conn_id),
            None,
            message.as_ref(),
        );
    }
    /// Failure event carrying a stable error code + remediation.
    pub fn event_failure(
        &self,
        component: &str,
        category: crate::recovery::FailureCategory,
        message: impl AsRef<str>,
    ) {
        self.event_inner(
            LogLevel::Error,
            component,
            None,
            Some(category.code().to_string()),
            &format!(
                "{} [{}: {}]",
                message.as_ref(),
                category.code(),
                category.remediation()
            ),
        );
    }
    fn event_inner(
        &self,
        level: LogLevel,
        component: &str,
        conn_id: Option<u64>,
        code: Option<String>,
        message: &str,
    ) {
        if !level.passes(self.pipeline.min_level()) {
            self.pipeline.filtered.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let attempt = self.pipeline.attempt.load(Ordering::Relaxed);
        let msg = LogMsg::Record {
            level,
            component: component.to_string(),
            attempt: (attempt > 0).then_some(attempt),
            conn_id,
            code,
            message: message.to_string(),
        };
        // Never block a producer on logging: a full queue drops
        // and counts. Ordering of accepted records is enqueue
        // order (single writer).
        if self.pipeline.sender.try_send(msg).is_err() {
            self.pipeline.drops.fetch_add(1, Ordering::Relaxed);
        }
    }
    /// Waits (bounded) until every record enqueued so far is in
    /// the file and the in-memory log. Used by snapshot() and on
    /// disconnect/shutdown paths.
    pub fn flush_logs(&self, timeout: std::time::Duration) -> bool {
        let (reply, wait) = std::sync::mpsc::channel();
        // Flush must not be dropped by a full queue: it is rare
        // (snapshot/disconnect), so a bounded blocking send is
        // correct here. If the writer is gone, report false.
        let deadline = std::time::Instant::now() + timeout;
        let mut msg = LogMsg::Flush(reply);
        loop {
            match self.pipeline.sender.try_send(msg) {
                Ok(()) => break,
                Err(std::sync::mpsc::TrySendError::Full(returned)) => {
                    if std::time::Instant::now() >= deadline {
                        return false;
                    }
                    msg = returned;
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
                Err(std::sync::mpsc::TrySendError::Disconnected(_)) => return false,
            }
        }
        wait.recv_timeout(timeout).is_ok()
    }
    /// Adds to the short list of events in the window.
    pub(super) fn happened(&self, what: Happened) {
        let mut status = self.lock();
        let server = status.connection["profileName"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let at = chrono::Utc::now().to_rfc3339();
        status.history.add(what, &server, at);
    }
    pub fn state(&self, state: &str) {
        self.event("INFO", "STATE", format!("Connection state: {state}"));
        let before = std::mem::replace(&mut self.lock().state, state.into());
        let (from, to) = (
            ConnectionState::from_name(&before),
            ConnectionState::from_name(state),
        );
        let told = match (from, to) {
            (_, Some(ConnectionState::Connected)) => Some(Happened::Connected),
            (from, Some(ConnectionState::Disconnected))
                if from != Some(ConnectionState::Disconnected) =>
            {
                Some(Happened::Disconnected)
            }
            _ => None,
        };
        if let Some(what) = told {
            self.happened(what);
        }
        // Shown, not refused: a wrong move must never stop a connection.
        if !from.zip(to).is_some_and(|(from, to)| from.may_become(to)) {
            self.event(
                "WARN",
                "STATE",
                format!("Unexpected change of state from {before} to {state}"),
            );
        }
    }
    pub fn health(&self, state: &str, error: &str) {
        let error = self.clean(error);
        let now = chrono::Utc::now().to_rfc3339();
        let mut status = self.lock();
        // Time of the last proof that the tunnel works, kept while the same
        // connection has trouble.
        let verified = match state {
            "healthy" => json!(now),
            "connecting" | "disconnected" => Value::Null,
            _ => status.health["verifiedAt"].clone(),
        };
        status.health = json!({"state":state,"error":error,"lastCheck":now,"verifiedAt":verified});
    }
    pub(crate) async fn stage<T>(
        &self,
        name: &str,
        work: impl std::future::Future<Output = Result<T>>,
    ) -> Result<T> {
        let start = std::time::Instant::now();
        self.event("INFO", "STAGE", format!("{name} started"));
        let result = work.await.map_err(|e| {
            if e.downcast_ref::<crate::recovery::FailureCategory>()
                .is_some()
            {
                e
            } else {
                e.context(crate::recovery::stage_category(name))
            }
        });
        let elapsed = start.elapsed().as_millis() as u64;
        self.event(
            if result.is_ok() { "INFO" } else { "WARN" },
            "STAGE",
            format!(
                "{name} {} after {elapsed}ms",
                if result.is_ok() {
                    "completed"
                } else {
                    "failed"
                }
            ),
        );
        // Slow-server diagnosis: a stage far beyond its healthy
        // range means the server/link is severely degraded (live
        // log: TLS 13.4s, kex 8.1s, auth 11s). Name it plainly and
        // suggest a backup/other profile once per session instead
        // of silently burning attempt budgets.
        if let Some(threshold_ms) = slow_stage_threshold_ms(name)
            && elapsed >= threshold_ms
        {
            self.event(
                "WARN",
                "CONNECT",
                format!(
                    "server very slow: stage {name} took {:.1}s (healthy is under {:.0}s); the server or link is severely degraded",
                    elapsed as f64 / 1000.0,
                    threshold_ms as f64 / 1000.0
                ),
            );
            let mut status = self.lock();
            if !status.quality.slow_server_warned {
                status.quality.slow_server_warned = true;
                drop(status);
                self.event(
                    "WARN",
                    "CONNECT",
                    "Suggestion: configure backup endpoints for this profile or switch to another server/profile; TunnelNest will keep retrying this endpoint meanwhile",
                );
            }
        }
        let mut status = self.lock();
        if !status.recovery.is_object() {
            status.recovery = json!({});
        }
        status.recovery["lastStage"] = json!({"name":name,"durationMs":elapsed,"success":result.is_ok(),"category":result.as_ref().err().map(crate::recovery::category)});
        result
    }
    /// The session is up. `proven` is false when nothing has crossed the
    /// tunnel yet, which is then reported as "unverified", never "healthy".
    pub(super) fn connected(&self, proven: bool) {
        let now = chrono::Utc::now();
        let (startup_ms, recovery_ms) = {
            let mut status = self.lock();
            let elapsed = |key: &str| {
                status.recovery[key]
                    .as_str()
                    .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                    .map(|at| {
                        (now - at.with_timezone(&chrono::Utc))
                            .num_milliseconds()
                            .max(0)
                    })
            };
            let startup = elapsed("attemptStartedAt");
            let recovery = elapsed("recoveryStartedAt");
            status.recovery["startupMs"] = json!(startup);
            status.recovery["recoveryMs"] = json!(recovery);
            status.recovery["recoveryStartedAt"] = Value::Null;
            status.recovery["nextRetryAt"] = Value::Null;
            if status.recovery["lastFailure"].is_object() {
                status.recovery["lastFailure"]["recoveredAt"] = json!(now.to_rfc3339());
            }
            status.error.clear();
            status.quality.connected_at = Some(now);
            status.quality.connected_instant = Some(std::time::Instant::now());
            (startup, recovery)
        };
        self.event(
            "INFO",
            "CONNECT",
            format!(
                "Connected in {:.1}s{}",
                startup_ms.unwrap_or(0) as f64 / 1000.0,
                recovery_ms
                    .map(|ms| format!("; recovered after {:.1}s", ms as f64 / 1000.0))
                    .unwrap_or_default()
            ),
        );
        self.clear_outage();
        self.state("connected");
        if self.exit_ip_unverified() {
            self.health(
                "degraded",
                "Connected; exit IP unverified (lookup failed on both providers; HTTPS, DNS and route checks passed)",
            );
        } else if proven {
            self.health("healthy", "");
        } else {
            self.health("unverified", "");
        }
    }
    pub(super) fn traffic_failure(&self, kind: crate::traffic::Failure, message: &str) {
        let reason = self.clean(message);
        let (due, notify) = {
            let mut s = self.lock();
            let due = s.traffic.record(kind, std::time::Instant::now(), reason);
            s.quality.upstream_suspect |= due;
            (due, s.probe_requested.clone())
        };
        if due {
            self.health(
                "degraded",
                "Multiple upstream streams failed; checking tunnel connectivity",
            );
            self.event("WARN","TRANSPORT","Upstream error burst: requesting an early connectivity check; keeping the tunnel alive until checks confirm a failure");
            notify.notify_one();
        }
    }
    pub(super) fn core_version(&self, role: &str, core: &CoreProcess) {
        let version = self.clean(&core.version);
        let mut s = self.lock();
        if !s.cores.is_object() {
            s.cores = json!({});
        }
        s.cores[role] = json!({"version":version});
    }
    /// Records one routine probe cycle outcome for quality metrics.
    /// `duration` is the whole probe cycle (for lastProbeMs);
    /// `rtt` is the tunnel leg's own duration and is the only
    /// value sampled for heartbeat p50/p95. Failed or budget-capped
    /// cycles pass `None` and never pollute the percentiles
    /// (live log 2026-12-18: p50=p95=5000ms from capped cycles).
    pub(super) fn record_probe(
        &self,
        duration: std::time::Duration,
        ok: bool,
        rtt: Option<std::time::Duration>,
    ) {
        let mut s = self.lock();
        s.quality.last_probe_ms = Some(duration.as_millis() as u64);
        s.quality.probes_total += 1;
        if ok {
            s.quality.probes_ok += 1;
        }
        if let Some(rtt) = rtt.filter(|_| ok) {
            s.quality
                .probe_rtt_samples
                .push_back(rtt.as_millis() as u64);
            while s.quality.probe_rtt_samples.len() > 120 {
                s.quality.probe_rtt_samples.pop_front();
            }
        }
    }
    pub(super) fn record_exit_ips(&self, ipv4: Option<IpAddr>, ipv6: Option<IpAddr>) {
        let mut s = self.lock();
        if ipv4.is_some() {
            s.quality.exit_ipv4 = ipv4;
            s.quality.exit_ip_unverified = false;
        }
        if ipv6.is_some() {
            s.quality.exit_ipv6 = ipv6;
        }
    }
    /// Exit-IP lookup failed and the connection proceeded unverified.
    pub(super) fn record_exit_unverified(&self) {
        self.lock().quality.exit_ip_unverified = true;
    }
    pub(super) fn clear_exit_unverified(&self) {
        self.lock().quality.exit_ip_unverified = false;
    }
    pub(super) fn exit_ip_unverified(&self) -> bool {
        self.lock().quality.exit_ip_unverified
    }
    /// Total bytes transferred (up + down) for display, when counters
    /// are real. `None` while counters are unavailable (Xray mode
    /// without a working stats poller), where 0 must never be read as
    /// "traffic stalled". NOT proof of life: see [`Self::download_bytes`].
    /// Kept as the display-total API for Phase 2; snapshot currently
    /// reports up/down separately.
    #[allow(dead_code)]
    pub(super) fn traffic_bytes(&self) -> Option<u64> {
        let s = self.lock();
        if !s.quality.bytes_available {
            return None;
        }
        Some(
            s.quality
                .bytes_up
                .load(Ordering::Relaxed)
                .saturating_add(s.quality.bytes_down.load(Ordering::Relaxed)),
        )
    }
    /// Download bytes only — the health gate's proof-of-life counter.
    /// Upload is counted on local socket read, so uploading into a
    /// dead tunnel keeps incrementing it; only bytes received from
    /// the tunnel prove the path works. `None` when counters are
    /// unavailable, which keeps the gate's old behaviour.
    pub(super) fn download_bytes(&self) -> Option<u64> {
        let s = self.lock();
        if !s.quality.bytes_available {
            return None;
        }
        Some(s.quality.bytes_down.load(Ordering::Relaxed))
    }
    /// Upload bytes only. NOT proof of life by itself: counted on
    /// local socket read, so it flows into a dead tunnel. The
    /// health gate uses it only to decide whether a failed probe
    /// is worth an independent SSH-liveness confirmation during a
    /// saturating upload (speed-test upload phase). `None` when
    /// counters are unavailable.
    /// The user asked to act now: test a connected tunnel, or end the wait
    /// before the next reconnect attempt.
    pub fn nudge(&self) {
        let mut status = self.lock();
        if status.state == "connected" {
            status.quality.upstream_suspect = true;
            status.probe_requested.notify_one();
        } else {
            // No stored permit: outside a wait the request means nothing.
            status.retry_requested.notify_waiters();
        }
    }
    /// Applies changed reconnect settings to the running session, also in the
    /// middle of a wait.
    pub fn set_retry_settings(&self, settings: crate::recovery::RetrySettings) {
        self.lock().retry_settings.send_replace(Some(settings));
    }
    /// Keeps the logins of these settings out of everything this report says.
    pub fn hide_secrets(&self, config: &Config) {
        let redactor = {
            let mut status = self.lock();
            status.redactor.add(config);
            status.redactor.clone()
        };
        let _ = self.pipeline.sender.send(LogMsg::Hide(redactor));
    }
    /// The WireGuard server answered with the right keys.
    pub(super) fn record_handshake(&self) {
        let mut status = self.lock();
        status.quality.handshake = Some(std::time::Instant::now());
        status.connection["lastHandshake"] = json!(chrono::Utc::now().to_rfc3339());
    }
    pub(super) fn clear_handshake(&self) {
        self.lock().quality.handshake = None;
    }
    pub(super) fn handshake_after(&self, since: std::time::Instant) -> bool {
        self.lock().quality.handshake.is_some_and(|at| at >= since)
    }
    /// A handshake stayed without an answer; the next check looks closer.
    pub(super) fn suspect_upstream(&self) {
        let mut status = self.lock();
        status.quality.upstream_suspect = true;
        if status.state == "connected" {
            status.probe_requested.notify_one();
        }
    }
    /// True once after a burst of upstream failures.
    pub(super) fn take_upstream_suspect(&self) -> bool {
        std::mem::take(&mut self.lock().quality.upstream_suspect)
    }
    pub(super) fn upload_bytes(&self) -> Option<u64> {
        let s = self.lock();
        if !s.quality.bytes_available {
            return None;
        }
        Some(s.quality.bytes_up.load(Ordering::Relaxed))
    }
    pub(super) fn set_bytes_available(&self, available: bool) {
        self.lock().quality.bytes_available = available;
    }
    /// Adds Xray stats deltas (uplink, downlink) polled from the core
    /// and marks counters available. Only called with real polled
    /// values; never called with fabricated zeros to "enable" the gate.
    pub(super) fn record_core_traffic_delta(&self, up_delta: u64, down_delta: u64) {
        let s = self.lock();
        s.quality.bytes_up.fetch_add(up_delta, Ordering::Relaxed);
        s.quality
            .bytes_down
            .fetch_add(down_delta, Ordering::Relaxed);
        drop(s);
        self.lock().quality.bytes_available = true;
    }
    /// Shared byte-counter handles for forwarding tasks (SSH mode).
    pub(super) fn byte_counters(&self) -> (Arc<AtomicU64>, Arc<AtomicU64>) {
        let s = self.lock();
        (s.quality.bytes_up.clone(), s.quality.bytes_down.clone())
    }
    pub(super) fn record_refused_connection(&self) -> u64 {
        let mut s = self.lock();
        s.quality.refused_connections += 1;
        s.quality.refused_connections
    }
    /// Channel event with its forwarding connection id.
    pub(super) fn channel_event_conn(&self, conn_id: u64, message: impl AsRef<str>) {
        let summary = {
            let mut s = self.lock();
            s.quality.channel_log_gate.record()
        };
        if let Some(summary) = summary {
            if summary.is_empty() {
                self.event_conn("INFO", "SSH-FORWARD", conn_id, message);
            } else {
                self.event("INFO", "SSH-FORWARD", summary);
            }
        }
    }
    /// Per-target forwarding failure (item 3.3): sampled WARN, not
    /// ERROR — a refused destination is not a tunnel fault.
    /// `destination` is host:port only.
    pub(super) fn login_pacer<T>(
        &self,
        act: impl FnOnce(&mut crate::recovery::LoginPacer) -> T,
    ) -> T {
        act(&mut self.lock().login_pacer)
    }
    pub(super) fn forwarding_failure(&self, conn_id: u64, destination: &str, reason: &str) {
        let log = {
            let mut s = self.lock();
            s.quality.failure_sampler.record(destination)
        };
        if log {
            self.event_conn(
                "WARN",
                "SSH-FORWARD",
                conn_id,
                format!("forwarding to {destination} failed: {reason}"),
            );
        }
    }
    /// Periodic top-failing-destinations summary (heartbeat calls
    /// this; also safe to call on disconnect).
    pub(super) fn failure_summary(&self) {
        let summary = {
            let mut s = self.lock();
            s.quality.failure_sampler.summary()
        };
        if let Some(summary) = summary {
            self.event("INFO", "SSH-FORWARD", summary);
        }
    }
    /// Records a forwarded connection ending for MTU suggestion
    /// (item 4.4). On suggestion: log + status; auto-apply only
    /// when the user enabled it (applied by the orchestrator on
    /// the next reconnect — never mid-session, never silently).
    pub(super) fn record_forward_end(&self, downloaded: u64, stalled: bool) {
        let (suggestion, auto_apply) = {
            let mut s = self.lock();
            let suggestion = s
                .quality
                .mtu_suggester
                .as_mut()
                .and_then(|suggester| suggester.record(downloaded, stalled));
            (suggestion, s.quality.mtu_auto_apply)
        };
        if let Some(mtu) = suggestion {
            {
                let mut s = self.lock();
                if !s.recovery.is_object() {
                    s.recovery = json!({});
                }
                s.recovery["mtuSuggestion"] = json!({
                    "suggestedMtu": mtu,
                    "autoApply": auto_apply,
                    "reason": "repeated large-transfer stalls (possible path-MTU black hole)",
                });
            }
            self.event(
                "WARN",
                "TUN",
                format!(
                    "Repeated large-transfer stalls suggest a path-MTU problem; consider tun-mtu {mtu} (currently higher). {}",
                    if auto_apply {
                        "mtu-auto-apply is on: the lower MTU will be used from the next reconnect."
                    } else {
                        "MTU was NOT changed; set tun-mtu in the profile or enable mtu-auto-apply."
                    }
                ),
            );
        }
    }
    /// Suggested MTU awaiting application, if any.
    pub(super) fn mtu_suggestion(&self) -> Option<(u32, bool)> {
        let s = self.lock();
        s.quality
            .mtu_suggester
            .as_ref()
            .and_then(|suggester| suggester.suggested())
            .map(|mtu| (mtu, s.quality.mtu_auto_apply))
    }
    pub(super) fn mtu_applied(&self, mtu: u32) {
        let mut s = self.lock();
        if let Some(suggester) = s.quality.mtu_suggester.as_mut() {
            suggester.applied(mtu);
        }
    }
    /// 60s heartbeat (item 3.5), only while connected. Every
    /// value is measured: probe RTT percentiles from real probe
    /// samples, throughput from real byte counters between
    /// heartbeats, pool channels from the live pool. When byte
    /// counters are unavailable (Xray without stats) the line
    /// says so instead of printing zeros as if they were real.
    pub(super) fn heartbeat(&self, pool: Option<(usize, usize, Vec<usize>)>) {
        let line = {
            let mut s = self.lock();
            if s.state != "connected" {
                return;
            }
            let samples: Vec<u64> = s.quality.probe_rtt_samples.iter().copied().collect();
            let rtt = match (
                logging::percentile(&samples, 50),
                logging::percentile(&samples, 95),
            ) {
                (Some(p50), Some(p95)) => format!(
                    "probeRtt p50={p50}ms p95={p95}ms ({} samples)",
                    samples.len()
                ),
                _ => format!(
                    "probeRtt n/a (no successful probe yet; {} failed)",
                    s.quality.probes_total.saturating_sub(s.quality.probes_ok)
                ),
            };
            let pool_text = match &pool {
                Some((live, target, channels)) => {
                    format!("pool {live}/{target} session(s), channels per session {channels:?}")
                }
                None => "pool n/a (core mode)".to_string(),
            };
            let now = std::time::Instant::now();
            let up = s.quality.bytes_up.load(Ordering::Relaxed);
            let down = s.quality.bytes_down.load(Ordering::Relaxed);
            let traffic = if !s.quality.bytes_available {
                s.quality.last_heartbeat = None;
                "throughput unavailable (byte counters unavailable in this mode)".to_string()
            } else {
                let text = match s.quality.last_heartbeat {
                    Some((at, prev_up, prev_down)) => {
                        let secs = now.saturating_duration_since(at).as_secs_f64().max(0.001);
                        format!(
                            "throughput down={:.1}KiB/s up={:.1}KiB/s (total down={}KiB up={}KiB)",
                            down.saturating_sub(prev_down) as f64 / secs / 1024.0,
                            up.saturating_sub(prev_up) as f64 / secs / 1024.0,
                            down / 1024,
                            up / 1024
                        )
                    }
                    None => format!(
                        "throughput baseline down={}KiB up={}KiB (rates from next heartbeat)",
                        down / 1024,
                        up / 1024
                    ),
                };
                s.quality.last_heartbeat = Some((now, up, down));
                text
            };
            format!(
                "heartbeat: {}; {}; {}; refused={}; health={}; logDrops={}",
                rtt,
                pool_text,
                traffic,
                s.quality.refused_connections,
                s.health["state"].as_str().unwrap_or("unknown"),
                self.log_drops()
            )
        };
        self.event("INFO", "HEARTBEAT", line);
        self.failure_summary();
    }
    /// Counts a core-log credential-rejection signal; returns the total.
    pub(super) fn record_core_auth_signal(&self) -> u64 {
        let mut s = self.lock();
        s.quality.core_auth_signals += 1;
        s.quality.core_auth_signals
    }
    pub(super) fn record_core_line(&self, source: &str, line: &str) {
        let clean = self.clean(line);
        let entry = (
            source.to_string(),
            clean.chars().take(500).collect::<String>(),
        );
        let mut s = self.lock();
        // Dedupe: a core FATAL repeated across attempts must not fill
        // the tail with copies of the same line.
        if s.core_log_tail.contains(&entry) {
            return;
        }
        s.core_log_tail.push_back(entry);
        while s.core_log_tail.len() > 8 {
            s.core_log_tail.pop_front();
        }
    }
    /// Drains the tail for `source_prefix`: each line is reported
    /// once, so a dead TUN's last output is not reprinted on every
    /// following attempt.
    pub(super) fn core_log_tail(&self, source_prefix: &str) -> Vec<String> {
        let mut s = self.lock();
        let mut lines = Vec::new();
        s.core_log_tail.retain(|(source, line)| {
            if source.starts_with(source_prefix) {
                lines.push(format!("[{source}] {line}"));
                false
            } else {
                true
            }
        });
        lines
    }
    pub(super) fn core_auth_signals(&self) -> u64 {
        self.lock().quality.core_auth_signals
    }
    pub fn snapshot(&self) -> Value {
        // Bounded flush so the UI/log cursors never lag the writer
        // thread; a stuck disk delays a snapshot by at most this.
        self.flush_logs(std::time::Duration::from_millis(250));
        let administrator = is_admin();
        let s = self.lock();
        // Real DNS-forwarder counters, or null when no forwarder is
        // running (proxy mode / disconnected) — never estimated.
        let dns_cache = super::dns_forwarder::current_stats().unwrap_or(Value::Null);
        let quality = json!({
            "lastProbeMs": s.quality.last_probe_ms,
            "probeSuccessRate": if s.quality.probes_total > 0 {
                json!(s.quality.probes_ok as f64 / s.quality.probes_total as f64)
            } else { Value::Null },
            "probesTotal": s.quality.probes_total,
            "probesOk": s.quality.probes_ok,
            "connectedAt": s.quality.connected_at.map(|at| at.to_rfc3339()),
            "uptimeSec": s.quality.connected_instant.map(|at| at.elapsed().as_secs()),
            "exitIpv4": s.quality.exit_ipv4.map(|ip| ip.to_string()),
            "exitIpv6": s.quality.exit_ipv6.map(|ip| ip.to_string()),
            "exitIpVerified": !s.quality.exit_ip_unverified,
            "bytesUp": s.quality.bytes_up.load(Ordering::Relaxed),
            "bytesDown": s.quality.bytes_down.load(Ordering::Relaxed),
            "bytesAvailable": s.quality.bytes_available,
            "refusedConnections": s.quality.refused_connections,
            "copyBufferCeilingBytes": s.quality.copy_buffer_ceiling_bytes,
            "channelEvents": s.quality.channel_log_gate.seen(),
            "logDrops": self.log_drops(),
            "logFiltered": self.pipeline.filtered.load(Ordering::Relaxed),
            "probeRttP50Ms": logging::percentile(&s.quality.probe_rtt_samples.iter().copied().collect::<Vec<_>>(), 50),
            "probeRttP95Ms": logging::percentile(&s.quality.probe_rtt_samples.iter().copied().collect::<Vec<_>>(), 95),
            "mtuSuggestion": s.quality.mtu_suggester.as_ref().and_then(|suggester| suggester.suggested()),
            "dnsCache": dns_cache.clone(),
        });
        let troubleshooting = s.recovery["lastFailure"]["category"]
            .as_str()
            .map(|category| {
                use crate::recovery::FailureCategory as C;
                let parsed = match category {
                    "configuration" => C::Configuration,
                    "dns" => C::Dns,
                    "tls" => C::Tls,
                    "ssh" => C::Ssh,
                    "authentication" => C::Authentication,
                    "identity" => C::Identity,
                    "routing" => C::Routing,
                    "core" => C::Core,
                    "cleanup" => C::Cleanup,
                    _ => C::Connectivity,
                };
                crate::recovery::troubleshooting(parsed)
            });
        let events: Vec<Value> = s
            .history
            .entries()
            .map(|entry| {
                json!({
                    "at": entry.at,
                    "kind": entry.what.kind(),
                    "detail": entry.what.detail(),
                    "server": entry.server,
                    "times": entry.times,
                })
            })
            .collect();
        json!({"events":events,"interruptions":s.history.interruptions(),"state":s.state,"error":s.error,"logs":s.logs,"logSession":s.log_session,"logStart":s.log_end.saturating_sub(s.logs.len() as u64),"logEnd":s.log_end,"connection":s.connection,"health":s.health,"cores":s.cores,"checks":s.checks,"recovery":s.recovery,"outage":s.outage,"quality":quality,"troubleshooting":troubleshooting,"errorCode":s.recovery["lastFailure"]["errorCode"],"transportErrors":s.traffic.snapshot(std::time::Instant::now()),"administrator":administrator,"logFile":s.log_file_name,"logError":s.log_error,"dnsCache":dns_cache,"socksPort":s.quality.socks_port,"tunActive":s.quality.tun})
    }
}

/// Panic hook (item 3.8): a panic anywhere in the process is
/// written to the session log (redacted by the writer, like every
/// record) before the previous hook runs. Installed once, for the
/// first persistent reporter; later reporters do not stack hooks.
/// The payload is included because it is usually our own message;
/// redaction still applies, so a payload quoting a credential or
/// share link cannot leak it into the file.
fn install_panic_hook(reporter: &Reporter) {
    static INSTALLED: AtomicBool = AtomicBool::new(false);
    if INSTALLED.swap(true, Ordering::Relaxed) {
        return;
    }
    let previous = std::panic::take_hook();
    let reporter = reporter.clone();
    std::panic::set_hook(Box::new(move |info| {
        let payload = if let Some(text) = info.payload().downcast_ref::<&str>() {
            (*text).to_string()
        } else if let Some(text) = info.payload().downcast_ref::<String>() {
            text.clone()
        } else {
            "non-string panic payload".to_string()
        };
        let location = info
            .location()
            .map(|at| format!("{}:{}:{}", at.file(), at.line(), at.column()))
            .unwrap_or_else(|| "unknown location".to_string());
        reporter.event("ERROR", "PANIC", format!("panic at {location}: {payload}"));
        // Best-effort: the process may be unwinding to exit.
        reporter.flush_logs(std::time::Duration::from_millis(500));
        previous(info);
    }));
}

#[cfg(test)]
mod quality_tests {
    use super::*;
    #[test]
    fn quality_snapshot_reports_probe_rate_uptime_and_bytes() {
        let r = Reporter::default();
        let snap = r.snapshot();
        assert_eq!(snap["quality"]["probeSuccessRate"], Value::Null);
        assert_eq!(snap["quality"]["bytesAvailable"], false);
        r.record_probe(
            std::time::Duration::from_millis(120),
            true,
            Some(std::time::Duration::from_millis(120)),
        );
        r.record_probe(std::time::Duration::from_millis(5000), false, None);
        r.record_exit_ips("203.0.113.7".parse().ok(), "2001:db8::7".parse().ok());
        r.connected(true);
        let (up, down) = r.byte_counters();
        up.store(1000, Ordering::Relaxed);
        down.store(2000, Ordering::Relaxed);
        let snap = r.snapshot();
        assert_eq!(snap["quality"]["lastProbeMs"], 5000);
        assert_eq!(snap["quality"]["probeSuccessRate"], 0.5);
        assert_eq!(snap["quality"]["exitIpv4"], "203.0.113.7");
        assert_eq!(snap["quality"]["exitIpv6"], "2001:db8::7");
        assert_eq!(snap["quality"]["bytesUp"], 1000);
        assert_eq!(snap["quality"]["bytesDown"], 2000);
        assert!(snap["quality"]["connectedAt"].is_string());
        assert_eq!(snap["quality"]["uptimeSec"], 0);
        // No session: honest nulls, not invented counters. (dnsCache
        // is a process-wide forwarder registry, so only its presence
        // is asserted here; null-when-stopped is covered by the
        // forwarder's own deregistration.)
        assert!(snap.get("dnsCache").is_some());
        assert_eq!(snap["dnsCache"], snap["quality"]["dnsCache"]);
        assert_eq!(snap["socksPort"], Value::Null);
        assert_eq!(snap["tunActive"], false);
    }
    #[test]
    fn upload_only_flow_does_not_suppress_probe_failures_but_download_does() {
        use crate::recovery::{HealthGate, ProbeFailureDecision};
        let r = Reporter::default();
        r.lock().quality.bytes_available = true;
        let (up, down) = r.byte_counters();
        // Application uploads 8 MiB into a dead tunnel: the local
        // socket reads succeed, nothing comes back. Download counter
        // does not move, so probe failures count and restart fires.
        let before = r.download_bytes().unwrap();
        up.fetch_add(8 * 1024 * 1024, Ordering::Relaxed);
        let moved = r.download_bytes().unwrap() - before;
        assert_eq!(moved, 0);
        assert_eq!(
            r.traffic_bytes().unwrap(),
            8 * 1024 * 1024,
            "total is display-only"
        );
        let mut gate = HealthGate::default();
        let window = std::time::Duration::from_secs(9);
        assert_eq!(
            gate.failed_with_traffic(Some((moved, window))),
            ProbeFailureDecision::Counted
        );
        assert_eq!(
            gate.failed_with_traffic(Some((moved, window))),
            ProbeFailureDecision::Counted
        );
        assert_eq!(
            gate.failed_with_traffic(Some((moved, window))),
            ProbeFailureDecision::Restart
        );
        // Real download flowing suppresses the same failures.
        let before = r.download_bytes().unwrap();
        down.fetch_add(8 * 1024 * 1024, Ordering::Relaxed);
        let moved = r.download_bytes().unwrap() - before;
        let mut gate = HealthGate::default();
        for _ in 0..5 {
            assert_eq!(
                gate.failed_with_traffic(Some((moved, window))),
                ProbeFailureDecision::SuppressedUnderLoad
            );
        }
        // Counters unavailable: no proof either way.
        r.lock().quality.bytes_available = false;
        assert_eq!(r.download_bytes(), None);
    }
    #[test]
    fn poisoned_status_lock_does_not_cascade() {
        let r = Reporter::default();
        let poisoner = r.clone();
        let _ = std::thread::spawn(move || {
            let _guard = poisoner.lock();
            panic!("simulated panic while holding Status");
        })
        .join();
        // Every later access still works instead of panicking.
        r.event("INFO", "TEST", "after poison");
        r.state("connected");
        assert_eq!(r.snapshot()["state"], "connected");
        assert!(
            r.snapshot()["logs"]
                .as_str()
                .unwrap()
                .contains("after poison")
        );
    }
    #[test]
    fn log_queue_overflow_drops_and_counts_instead_of_blocking() {
        let r = Reporter::default();
        // Hold Status so the writer blocks appending to memory;
        // the bounded queue then fills and producers must drop.
        let guard = r.lock();
        for n in 0..(LOG_QUEUE_CAPACITY + 200) {
            r.event("INFO", "TEST", format!("flood {n}"));
        }
        assert!(r.log_drops() > 0, "overflow must be counted");
        drop(guard);
        assert!(r.flush_logs(std::time::Duration::from_secs(5)));
        let snap = r.snapshot();
        assert!(snap["quality"]["logDrops"].as_u64().unwrap() > 0);
        let logs = snap["logs"].as_str().unwrap();
        assert!(logs.contains("log queue overflow"), "{logs}");
    }
    #[test]
    fn log_level_filter_and_ordering_and_flush() {
        let r = Reporter::default();
        r.pipeline.set_min_level(LogLevel::Warn);
        r.event("INFO", "TEST", "filtered info");
        r.event("WARN", "TEST", "kept warn");
        r.event("ERROR", "TEST", "kept error");
        r.pipeline.set_min_level(LogLevel::Info);
        for n in 0..50 {
            r.event("INFO", "TEST", format!("ordered {n}"));
        }
        assert!(r.flush_logs(std::time::Duration::from_secs(5)));
        let logs = r.snapshot()["logs"].as_str().unwrap().to_string();
        assert!(!logs.contains("filtered info"), "{logs}");
        assert!(logs.contains("[WARN] [TEST]"), "{logs}");
        assert!(logs.contains("kept error"), "{logs}");
        let positions: Vec<usize> = (0..50)
            .map(|n| logs.find(&format!("ordered {n}\n")).unwrap())
            .collect();
        assert!(positions.windows(2).all(|pair| pair[0] < pair[1]));
        // Correlation ids ride on every line.
        assert!(logs.contains("[session="), "{logs}");
        r.set_attempt(7);
        r.event_conn("INFO", "SSH-FORWARD", 42, "with conn");
        let logs = r.snapshot()["logs"].as_str().unwrap().to_string();
        assert!(logs.contains("attempt=7 conn=42"), "{logs}");
    }
    #[test]
    fn ndjson_file_format_keeps_ui_text_and_redacts() {
        let dir = tempfile::tempdir().unwrap();
        let config = Config::parse(
            &[
                "-H",
                "example.com",
                "-P",
                "443",
                "-u",
                "alice",
                "-p",
                "synthetic-password",
                "-log-format",
                "ndjson",
            ]
            .map(str::to_owned),
        )
        .unwrap();
        let r = Reporter::persistent_in(dir.path(), &config);
        r.event_failure(
            "CONNECT",
            crate::recovery::FailureCategory::Authentication,
            "login failed for synthetic-password",
        );
        assert!(r.flush_logs(std::time::Duration::from_secs(5)));
        let snap = r.snapshot();
        let live = snap["logs"].as_str().unwrap();
        assert!(live.contains("[ERROR] [CONNECT]"), "{live}");
        assert!(live.contains("code=E-SSH-AUTH"), "{live}");
        assert!(!live.contains("synthetic-password"), "{live}");
        let name = snap["logFile"].as_str().unwrap().to_string();
        let saved = logging::read(dir.path(), &name).unwrap();
        assert!(!saved.contains("synthetic-password"), "{saved}");
        let mut saw_failure = false;
        for line in saved.lines() {
            let value: Value = serde_json::from_str(line).unwrap();
            assert!(value["ts"].is_string());
            assert!(value["session"].is_string());
            if value["code"] == "E-SSH-AUTH" {
                saw_failure = true;
                assert_eq!(value["level"], "ERROR");
            }
        }
        assert!(saw_failure, "{saved}");
    }
    #[test]
    fn heartbeat_reports_only_measured_values() {
        let r = Reporter::default();
        // Not connected: no heartbeat line.
        r.heartbeat(None);
        assert!(
            !r.snapshot()["logs"]
                .as_str()
                .unwrap()
                .contains("heartbeat:")
        );
        r.lock().quality.bytes_available = true;
        // Budget-capped failed cycle: no RTT sample, heartbeat n/a.
        r.record_probe(std::time::Duration::from_millis(5000), false, None);
        r.state("connected");
        r.heartbeat(None);
        let logs = r.snapshot()["logs"].as_str().unwrap().to_string();
        assert!(
            logs.contains("probeRtt n/a (no successful probe yet; 1 failed)"),
            "{logs}"
        );
        assert!(!logs.contains("p50=5000ms"), "{logs}");
        r.record_probe(
            std::time::Duration::from_millis(100),
            true,
            Some(std::time::Duration::from_millis(100)),
        );
        r.record_probe(
            std::time::Duration::from_millis(200),
            true,
            Some(std::time::Duration::from_millis(200)),
        );
        r.record_probe(
            std::time::Duration::from_millis(300),
            true,
            Some(std::time::Duration::from_millis(300)),
        );
        let (up, down) = r.byte_counters();
        up.store(2048, Ordering::Relaxed);
        down.store(10240, Ordering::Relaxed);
        r.state("connected");
        r.heartbeat(Some((2, 2, vec![3, 1])));
        down.store(20480, Ordering::Relaxed);
        r.heartbeat(Some((2, 2, vec![3, 1])));
        let logs = r.snapshot()["logs"].as_str().unwrap().to_string();
        assert!(logs.contains("probeRtt p50=200ms p95=300ms"), "{logs}");
        assert!(logs.contains("channels per session [3, 1]"), "{logs}");
        assert!(logs.contains("throughput down="), "{logs}");
        assert!(logs.contains("logDrops=0"), "{logs}");
        // Counters unavailable: say so, never print fake zeros.
        r.lock().quality.bytes_available = false;
        r.heartbeat(None);
        let logs = r.snapshot()["logs"].as_str().unwrap().to_string();
        assert!(logs.contains("throughput unavailable"), "{logs}");
        assert!(logs.contains("pool n/a (core mode)"), "{logs}");
    }
    #[test]
    fn forwarding_failures_are_sampled_warn_not_error() {
        let r = Reporter::default();
        for _ in 0..25 {
            r.forwarding_failure(1, "dead.example:443", "connection refused");
        }
        r.failure_summary();
        let logs = r.snapshot()["logs"].as_str().unwrap().to_string();
        assert_eq!(
            logs.matches("forwarding to dead.example:443 failed")
                .count(),
            2,
            "{logs}"
        );
        assert!(logs.contains("[WARN] [SSH-FORWARD]"), "{logs}");
        assert!(!logs.contains("[ERROR]"), "{logs}");
        assert!(
            logs.contains("top failing destinations: dead.example:443 x25"),
            "{logs}"
        );
    }
    #[test]
    fn troubleshooting_is_keyed_by_last_failure_category() {
        let r = Reporter::default();
        assert_eq!(r.snapshot()["troubleshooting"], Value::Null);
        r.lock().recovery =
            json!({"lastFailure":{"category":"authentication","reason":"rejected"}});
        let text = r.snapshot()["troubleshooting"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(text.contains("credentials"), "{text}");
    }
}

/// Healthy-range ceiling per connect stage; beyond it the stage
/// is logged as server-very-slow. Thresholds sit well above the
/// healthy live values (TCP ~150ms, TLS ~350ms, kex/auth ~300ms)
/// and below the degraded live values (TCP 4.2s, TLS 13.4s,
/// kex 8.1s, auth 11s) so normal jitter never warns.
pub fn slow_stage_threshold_ms(name: &str) -> Option<u64> {
    Some(match name {
        "TCP connection" | "Proxy TCP connection" => 2_000,
        "TLS handshake" | "TLS discovery" => 3_000,
        "SSH key exchange" | "SSH authentication" => 3_000,
        "SSH transport and authentication" => 6_000,
        "DNS preparation" => 3_000,
        "Proxy verification" => 5_000,
        "TUN interface and route readiness" => 5_000,
        _ => return None,
    })
}

#[cfg(test)]
mod slow_stage_tests {
    use super::slow_stage_threshold_ms;
    #[test]
    fn thresholds_cover_handshake_stages_only() {
        assert_eq!(slow_stage_threshold_ms("TLS handshake"), Some(3_000));
        assert_eq!(slow_stage_threshold_ms("SSH authentication"), Some(3_000));
        assert_eq!(slow_stage_threshold_ms("test stage"), None);
    }
}
