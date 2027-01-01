//! External-core log adapter
//!
//! Drains bounded core output and translates failures into sanitized session events.

use super::status::Reporter;
use crate::core::CoreProcess;
use tokio::io::AsyncBufReadExt;
use tokio::io::AsyncRead;
use tokio::io::BufReader;
use tokio::task::JoinSet;

pub(super) async fn pipe_log<S: AsyncRead + Unpin + Send + 'static>(
    stream: S,
    r: Reporter,
    source: &'static str,
) {
    let mut reader = BufReader::new(stream);
    let mut pending = vec![];
    let mut oversized = false;
    // Per-connection INFO lines (sing-box inbound/outbound) are sampled:
    // they flooded the live log (hundreds of lines, raw ANSI) and hid
    // the lines that matter. Errors/warnings are never sampled.
    let mut suppressed: std::collections::HashMap<&'static str, u64> =
        std::collections::HashMap::new();
    loop {
        let chunk = match reader.fill_buf().await {
            Ok(chunk) => chunk,
            Err(e) => {
                r.event("WARN", source, format!("Cannot read core output: {e}"));
                break;
            }
        };
        if chunk.is_empty() {
            if !pending.is_empty() || oversized {
                core_line(&r, source, &pending, oversized);
            }
            break;
        }
        let consumed = chunk
            .iter()
            .position(|b| *b == b'\n')
            .map_or(chunk.len(), |i| i + 1);
        let complete = chunk[consumed - 1] == b'\n';
        if pending.len() + consumed <= 16000 && !oversized {
            pending.extend_from_slice(&chunk[..consumed]);
        } else {
            oversized = true;
            pending.clear();
        }
        reader.consume(consumed);
        if complete {
            if let Some(category) = core_line(&r, source, &pending, oversized) {
                let count = suppressed.entry(category).or_insert(0);
                *count += 1;
                if *count == 1 || count.is_multiple_of(100) {
                    r.event(
                        "INFO",
                        source,
                        format!("core {category} lines sampled: {count} suppressed so far"),
                    );
                }
            }
            pending.clear();
            oversized = false;
        }
    }
}
/// Strip ANSI CSI escape sequences (sing-box colourises stderr even
/// when piped: `[36mINFO[0m`, `[38;5;99m...`). Raw escapes in the
/// activity log are unreadable and break level detection.
pub(super) fn strip_ansi(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(ch) = chars.next() {
        if ch == '\u{1b}' {
            // CSI sequence: ESC [ params final-byte (0x40..=0x7e).
            let mut peek = chars.clone();
            if peek.next() == Some('[') {
                chars = peek;
                for c in chars.by_ref() {
                    if ('\u{40}'..='\u{7e}').contains(&c) {
                        break;
                    }
                }
                continue;
            }
        }
        out.push(ch);
    }
    out
}

fn is_connection_spam(lower: &str) -> bool {
    // Per-connection and per-DNS-query INFO lines. The DNS lines
    // flooded the 2026-12-18 live log (inbound DNS packet + every
    // exchanged/cached record) and buried the NETWORK/RECONNECT
    // lines that mattered. Errors/warnings are never sampled:
    // the level check in core_line already requires INFO, and the
    // explicit error/warn/fatal guard stays as belt-and-braces.
    (lower.contains("inbound connection from")
        || lower.contains("inbound connection to")
        || lower.contains("outbound connection to")
        || lower.contains("bound packet connection")
        || lower.contains("inbound dns packet")
        || lower.contains("dns: exchanged")
        || lower.contains("dns: cached")
        || lower.contains("inbound redirect connection"))
        && !lower.contains("error")
        && !lower.contains("warn")
        && !lower.contains("fatal")
}

/// Per-query/per-connection core ERROR lines that flood the log
/// on a degraded server (live log 2026-12-18: dozens of DNS
/// exchange failures + SOCKS-refused during the fail-closed
/// hold). Sampled with counts; the first occurrence is shown in
/// full by the caller summary cadence. Tunnel-level fatals
/// (panic/fatal/start failures) never match these patterns.
fn sampled_error_category(lower: &str) -> Option<&'static str> {
    if lower.contains("panic") || lower.contains("fatal") {
        return None;
    }
    if lower.contains("dns: exchange failed") || lower.contains("router: process dns packet") {
        Some("dns-error")
    } else if lower.contains("connection refused") && lower.contains("127.0.0.1:") {
        Some("proxy-refused")
    } else {
        None
    }
}

/// WireGuard reports its handshakes only in detailed lines. They are read
/// here and the rest of the details is dropped. True when the line is done.
fn wireguard_line(r: &Reporter, source: &str, lower: &str) -> bool {
    // sing-box writes "DEBUG[0001] …"; with a timestamp, "… DEBUG …".
    let detail = lower.contains("debug[") || lower.contains(" debug ");
    if !detail || !source.starts_with("CORE") {
        return false;
    }
    if lower.contains("received handshake response") {
        r.record_handshake();
        r.event("INFO", source, "WireGuard handshake completed");
    } else if lower.contains("handshake did not complete") {
        r.suspect_upstream();
        r.event(
            "WARN",
            source,
            "WireGuard handshake got no answer; trying again",
        );
    }
    true
}

/// Returns the sampling category when the line was suppressed.
pub(super) fn core_line(
    r: &Reporter,
    source: &str,
    data: &[u8],
    oversized: bool,
) -> Option<&'static str> {
    if oversized {
        r.event(
            "WARN",
            source,
            "Oversized core log line omitted (limit 16000 bytes)",
        );
        return None;
    }
    let line = strip_ansi(&String::from_utf8_lossy(data));
    let line = line.as_str();
    let lower = line.to_ascii_lowercase();
    if wireguard_line(r, source, &lower) {
        return None;
    }
    let failure = if source.starts_with("CORE") {
        crate::traffic::Failure::classify(line)
    } else {
        None
    };
    if let Some(kind) = failure {
        r.traffic_failure(kind, line);
    }
    if source.starts_with("CORE") && crate::traffic::Failure::auth_rejection(line) {
        let total = r.record_core_auth_signal();
        if total == 1 || total.is_multiple_of(8) {
            r.event(
                "WARN",
                source,
                format!(
                    "Core log suggests the server is rejecting the credentials ({total} signal(s));                      repeated signals stop retrying as an authentication failure"
                ),
            );
        }
    }
    let severity = if lower.contains("[error]") || lower.contains("[fatal]") {
        "ERROR"
    } else if lower.contains("[warning]") || lower.contains("[warn]") {
        "WARN"
    } else if lower.contains("[info]") || lower.contains("[debug]") {
        "INFO"
    } else if lower.contains("panic:") || lower.contains("fatal:") {
        "ERROR"
    } else {
        "INFO"
    };
    // Per-stream core failures (reset/timeout/websocket close to
    // one destination) are target problems, not tunnel faults:
    // WARN, never ERROR. ERROR stays for core/tunnel faults
    // (panic/fatal lines carry no traffic-failure classification).
    let level = if failure.is_some_and(|kind| kind != crate::traffic::Failure::ClientClosed) {
        "WARN"
    } else {
        severity
    };
    let trimmed = line.trim_end();
    if !trimmed.is_empty() {
        r.record_core_line(source, trimmed);
    }
    if level == "INFO" && is_connection_spam(&lower) {
        return Some("connection");
    }
    if let Some(category) = sampled_error_category(&lower) {
        // Tail already recorded above; count-only from here.
        return Some(category);
    }
    r.event(level, source, trimmed);
    None
}

pub(super) fn capture(
    core: &mut CoreProcess,
    r: &Reporter,
    jobs: &mut JoinSet<()>,
    source: &'static str,
) {
    if let Some(out) = core.child().and_then(|child| child.stdout.take()) {
        jobs.spawn(pipe_log(
            out,
            r.clone(),
            if source == "TUN" {
                "TUN/STDOUT"
            } else {
                "CORE/STDOUT"
            },
        ));
    }
    if let Some(err) = core.child().and_then(|child| child.stderr.take()) {
        jobs.spawn(pipe_log(
            err,
            r.clone(),
            if source == "TUN" {
                "TUN/STDERR"
            } else {
                "CORE/STDERR"
            },
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::is_connection_spam;
    use super::sampled_error_category;
    use super::strip_ansi;

    #[test]
    fn ansi_escapes_are_stripped_from_core_lines() {
        let raw = "\u{1b}[36mINFO\u{1b}[0m [\u{1b}[38;5;99m1041436243\u{1b}[0m 0ms] inbound/tun[device]: inbound connection from [fdfe:dcba:9876::1]:50138";
        let clean = strip_ansi(raw);
        assert_eq!(
            clean,
            "INFO [1041436243 0ms] inbound/tun[device]: inbound connection from [fdfe:dcba:9876::1]:50138"
        );
        assert!(!clean.contains('\u{1b}'));
        assert_eq!(strip_ansi("plain line"), "plain line");
    }

    #[test]
    fn connection_lines_are_sampled_but_errors_are_not() {
        assert!(is_connection_spam(
            "info inbound/tun[device]: inbound connection from 172.30.111.1:49461"
        ));
        assert!(is_connection_spam(
            "info outbound/socks[proxy]: outbound connection to 23.55.48.162:443"
        ));
        for line in ["inbound/socks[local]: in", "endpoint/wireguard[proxy]: out"] {
            let line = format!("info [7 0ms] {line}bound packet connection to 1.1.1.1:53");
            assert!(is_connection_spam(&line));
        }
        assert!(!is_connection_spam(
            "error outbound connection to 1.2.3.4:443 failed"
        ));
        assert!(!is_connection_spam("info sing-box started (0.04s)"));
        // DNS packet/record flood (live log 2026-12-18) is sampled.
        assert!(is_connection_spam(
            "info [123 0ms] inbound/tun[device]: inbound dns packet from 172.30.111.1:48141"
        ));
        assert!(is_connection_spam(
            "info [123 295ms] dns: exchanged a www.cloudflare.com. 141 in a 104.16.123.96"
        ));
        assert!(is_connection_spam(
            "info [123 0ms] dns: cached a api.ipify.org. 293 in a 104.26.12.205"
        ));
        assert!(is_connection_spam(
            "info [123 0ms] inbound/tun[device]: inbound redirect connection from 10.151.166.184:46314"
        ));
        // DNS INFO spam guard still excludes errors (they are
        // sampled by category instead, below).
        assert!(!is_connection_spam(
            "error dns: exchanged a example.org failed"
        ));
        assert_eq!(
            sampled_error_category(
                "error [123 10.0s] dns: exchange failed for example.org. in a: context deadline exceeded"
            ),
            Some("dns-error")
        );
        assert_eq!(
            sampled_error_category(
                "error connection: open connection to 1.2.3.4:443 using outbound/socks[proxy]: dial tcp 127.0.0.1:1082: connect: connection refused"
            ),
            Some("proxy-refused")
        );
        // Tunnel-level fatals are never sampled.
        assert_eq!(
            sampled_error_category("fatal: start inbound/tun[device]: operation not permitted"),
            None
        );
        assert_eq!(sampled_error_category("error sing-box exited"), None);
        assert!(!is_connection_spam("warn inbound dns packet dropped"));
    }
}
