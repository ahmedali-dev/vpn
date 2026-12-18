//! Session state and reporting
//!
//! Keeps the connection snapshot, health, recovery data and redacted activity log in sync.

use crate::config::Config;
use crate::core::CoreProcess;
use crate::infrastructure::privileges::is_admin;
use crate::logging;
use crate::logging::Redactor;
use crate::logging::SessionFile;
use anyhow::Result;
use serde_json::Value;
use serde_json::json;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::AtomicU64;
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
    /// False in Xray mode: the generated config exposes no stats API, so
    /// byte counters stay 0 and must not be presented as real usage.
    pub bytes_available: bool,
    pub refused_connections: u64,
    /// Reported worst-case copy-buffer memory: max_conns x 2 x 64 KiB.
    pub copy_buffer_ceiling_bytes: Option<u64>,
    pub channel_log_gate: logging::ChannelLogGate,
    /// Core-log credential-rejection signals (Xray auth heuristic).
    pub core_auth_signals: u64,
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
    pub probe_requested: Arc<tokio::sync::Notify>,
    pub log_error: String,
    pub log_file: Option<SessionFile>,
    pub redactor: Redactor,
    pub quality: Quality,
    /// Last few external-core log lines (source, line), bounded. When a
    /// core dies (e.g. sing-box exits status 0 mid-session) the tail is
    /// logged with the death so the next live log explains why.
    pub core_log_tail: std::collections::VecDeque<(String, String)>,
}
#[derive(Clone)]
pub struct Reporter(pub Arc<Mutex<Status>>);
impl Default for Reporter {
    fn default() -> Self {
        Self(Arc::new(Mutex::new(Status {
            state: "disconnected".into(),
            log_session: hex::encode(rand::random::<[u8; 16]>()),
            ..Default::default()
        })))
    }
}
impl Reporter {
    pub fn persistent(config: &Config) -> Self {
        match logging::default_dir() {
            Ok(dir) => Self::persistent_in(&dir, config),
            Err(e) => {
                let r = Self::default();
                r.0.lock().unwrap().log_error = e.to_string();
                r
            }
        }
    }
    pub fn persistent_in(dir: &std::path::Path, config: &Config) -> Self {
        let r = Self::default();
        let result = SessionFile::create(dir);
        {
            let mut s = r.0.lock().unwrap();
            s.redactor = Redactor::for_config(config);
            s.quality
                .channel_log_gate
                .set_mode(logging::ChannelLogMode::from_setting(
                    config.log_channel_events(),
                ));
            s.quality.bytes_available = config.mode() == "ssh";
            s.quality.copy_buffer_ceiling_bytes = Some(
                config.number("max-conns", 2000).unwrap_or(2000) as u64
                    * 2
                    * super::forwarding::COPY_BUFFER_SIZE as u64,
            );
            match result {
                Ok(file) => s.log_file = Some(file),
                Err(e) => s.log_error = format!("Could not save logs: {e}"),
            }
        }
        r.event(
            "INFO",
            "SESSION",
            format!(
                "TunnelNest {} on {}/{}; mode={}; routing={}",
                env!("CARGO_PKG_VERSION"),
                std::env::consts::OS,
                std::env::consts::ARCH,
                config.mode(),
                if config.tun() { "TUN" } else { "proxy" }
            ),
        );
        r
    }
    pub fn clean(&self, text: &str) -> String {
        self.0.lock().unwrap().redactor.clean(text)
    }
    pub fn log(&self, s: impl AsRef<str>) {
        self.event("INFO", "ENGINE", s);
    }
    pub fn event(&self, level: &str, component: &str, message: impl AsRef<str>) {
        let mut state = self.0.lock().unwrap();
        let clean = state.redactor.clean(message.as_ref());
        for line in clean.lines() {
            let line = if line.len() > 16000 {
                "[oversized log line omitted]"
            } else {
                line
            };
            let record = format!(
                "{} [{level}] [{component}] {line}\n",
                chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
            );
            if let Some(file) = state.log_file.as_mut()
                && let Err(e) = file.append(&record)
            {
                state.log_error = format!("Could not save logs: {e}");
                state.log_file = None;
            }
            state.log_end = state.log_end.saturating_add(record.len() as u64);
            state.logs.push_str(&record);
        }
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
    pub fn state(&self, state: &str) {
        self.event("INFO", "STATE", format!("Connection state: {state}"));
        self.0.lock().unwrap().state = state.into();
    }
    pub fn health(&self, state: &str, error: &str) {
        let error = self.clean(error);
        self.0.lock().unwrap().health =
            json!({"state":state,"error":error,"lastCheck":chrono::Utc::now().to_rfc3339()});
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
        let mut status = self.0.lock().unwrap();
        if !status.recovery.is_object() {
            status.recovery = json!({});
        }
        status.recovery["lastStage"] = json!({"name":name,"durationMs":elapsed,"success":result.is_ok(),"category":result.as_ref().err().map(crate::recovery::category)});
        result
    }
    pub(super) fn connected(&self) {
        let now = chrono::Utc::now();
        let (startup_ms, recovery_ms) = {
            let mut status = self.0.lock().unwrap();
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
                "Connection verified; startup={}ms; recovery={}ms",
                startup_ms.unwrap_or(0),
                recovery_ms.unwrap_or(0)
            ),
        );
        self.state("connected");
        self.health("healthy", "");
    }
    pub(super) fn traffic_failure(&self, kind: crate::traffic::Failure, message: &str) {
        let (due, notify) = {
            let mut s = self.0.lock().unwrap();
            let reason = s.redactor.clean(message);
            let due = s.traffic.record(kind, std::time::Instant::now(), reason);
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
        let mut s = self.0.lock().unwrap();
        if !s.cores.is_object() {
            s.cores = json!({});
        }
        s.cores[role] = json!({"version":s.redactor.clean(&core.version)});
    }
    /// Records one routine probe cycle outcome for quality metrics.
    pub(super) fn record_probe(&self, duration: std::time::Duration, ok: bool) {
        let mut s = self.0.lock().unwrap();
        s.quality.last_probe_ms = Some(duration.as_millis() as u64);
        s.quality.probes_total += 1;
        if ok {
            s.quality.probes_ok += 1;
        }
    }
    pub(super) fn record_exit_ips(&self, ipv4: Option<IpAddr>, ipv6: Option<IpAddr>) {
        let mut s = self.0.lock().unwrap();
        if ipv4.is_some() {
            s.quality.exit_ipv4 = ipv4;
        }
        if ipv6.is_some() {
            s.quality.exit_ipv6 = ipv6;
        }
    }
    /// Total bytes transferred (up + down) when counters are real
    /// (SSH mode). `None` in Xray mode, where counters stay 0 and must
    /// never be read as "traffic stalled" by the health gate.
    pub(super) fn traffic_bytes(&self) -> Option<u64> {
        let s = self.0.lock().unwrap();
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
    /// Shared byte-counter handles for forwarding tasks (SSH mode).
    pub(super) fn byte_counters(&self) -> (Arc<AtomicU64>, Arc<AtomicU64>) {
        let s = self.0.lock().unwrap();
        (s.quality.bytes_up.clone(), s.quality.bytes_down.clone())
    }
    pub(super) fn record_refused_connection(&self) -> u64 {
        let mut s = self.0.lock().unwrap();
        s.quality.refused_connections += 1;
        s.quality.refused_connections
    }
    /// Successful-channel log line, gated/sampled per `log-channel-events`.
    /// Failures must use `event` directly so they are never sampled away.
    pub(super) fn channel_event(&self, message: impl AsRef<str>) {
        let summary = {
            let mut s = self.0.lock().unwrap();
            s.quality.channel_log_gate.record()
        };
        if let Some(summary) = summary {
            if summary.is_empty() {
                self.event("INFO", "SSH-FORWARD", message);
            } else {
                self.event("INFO", "SSH-FORWARD", summary);
            }
        }
    }
    /// Counts a core-log credential-rejection signal; returns the total.
    pub(super) fn record_core_auth_signal(&self) -> u64 {
        let mut s = self.0.lock().unwrap();
        s.quality.core_auth_signals += 1;
        s.quality.core_auth_signals
    }
    pub(super) fn record_core_line(&self, source: &str, line: &str) {
        let mut s = self.0.lock().unwrap();
        let clean = s.redactor.clean(line);
        s.core_log_tail
            .push_back((source.to_string(), clean.chars().take(500).collect()));
        while s.core_log_tail.len() > 8 {
            s.core_log_tail.pop_front();
        }
    }
    pub(super) fn core_log_tail(&self, source_prefix: &str) -> Vec<String> {
        self.0
            .lock()
            .unwrap()
            .core_log_tail
            .iter()
            .filter(|(source, _)| source.starts_with(source_prefix))
            .map(|(source, line)| format!("[{source}] {line}"))
            .collect()
    }
    pub(super) fn core_auth_signals(&self) -> u64 {
        self.0.lock().unwrap().quality.core_auth_signals
    }
    pub fn snapshot(&self) -> Value {
        let s = self.0.lock().unwrap();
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
            "bytesUp": s.quality.bytes_up.load(Ordering::Relaxed),
            "bytesDown": s.quality.bytes_down.load(Ordering::Relaxed),
            "bytesAvailable": s.quality.bytes_available,
            "refusedConnections": s.quality.refused_connections,
            "copyBufferCeilingBytes": s.quality.copy_buffer_ceiling_bytes,
            "channelEvents": s.quality.channel_log_gate.seen(),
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
        json!({"state":s.state,"error":s.error,"logs":s.logs,"logSession":s.log_session,"logStart":s.log_end.saturating_sub(s.logs.len() as u64),"logEnd":s.log_end,"connection":s.connection,"health":s.health,"cores":s.cores,"checks":s.checks,"recovery":s.recovery,"quality":quality,"troubleshooting":troubleshooting,"transportErrors":s.traffic.snapshot(std::time::Instant::now()),"administrator":is_admin(),"logFile":s.log_file.as_ref().map(|f|f.path.file_name().unwrap_or_default().to_string_lossy()),"logError":s.log_error})
    }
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
        r.record_probe(std::time::Duration::from_millis(120), true);
        r.record_probe(std::time::Duration::from_millis(5000), false);
        r.record_exit_ips("203.0.113.7".parse().ok(), "2001:db8::7".parse().ok());
        r.connected();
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
    }
    #[test]
    fn troubleshooting_is_keyed_by_last_failure_category() {
        let r = Reporter::default();
        assert_eq!(r.snapshot()["troubleshooting"], Value::Null);
        r.0.lock().unwrap().recovery =
            json!({"lastFailure":{"category":"authentication","reason":"rejected"}});
        let text = r.snapshot()["troubleshooting"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(text.contains("credentials"), "{text}");
    }
}
