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
    let mut suppressed_connections: u64 = 0;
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
            if core_line(&r, source, &pending, oversized) {
                suppressed_connections += 1;
                if suppressed_connections.is_multiple_of(100) {
                    r.event(
                        "INFO",
                        source,
                        format!(
                            "core connection lines sampled: {suppressed_connections} suppressed so far"
                        ),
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
    (lower.contains("inbound connection from")
        || lower.contains("inbound connection to")
        || lower.contains("outbound connection to"))
        && !lower.contains("error")
        && !lower.contains("warn")
        && !lower.contains("fatal")
}

/// Returns true when the line was sampled/suppressed.
pub(super) fn core_line(r: &Reporter, source: &str, data: &[u8], oversized: bool) -> bool {
    if oversized {
        r.event(
            "WARN",
            source,
            "Oversized core log line omitted (limit 16000 bytes)",
        );
        return false;
    }
    let line = strip_ansi(&String::from_utf8_lossy(data));
    let line = line.as_str();
    let lower = line.to_ascii_lowercase();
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
    let level = if severity == "INFO"
        && failure.is_some_and(|kind| kind != crate::traffic::Failure::ClientClosed)
    {
        "WARN"
    } else {
        severity
    };
    let trimmed = line.trim_end();
    if !trimmed.is_empty() {
        r.record_core_line(source, trimmed);
    }
    if level == "INFO" && is_connection_spam(&lower) {
        return true;
    }
    r.event(level, source, trimmed);
    false
}

#[cfg(test)]
mod tests {
    use super::is_connection_spam;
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
        assert!(!is_connection_spam(
            "error outbound connection to 1.2.3.4:443 failed"
        ));
        assert!(!is_connection_spam("info sing-box started (0.04s)"));
    }
}

pub(super) fn capture(
    core: &mut CoreProcess,
    r: &Reporter,
    jobs: &mut JoinSet<()>,
    source: &'static str,
) {
    if let Some(out) = core.child().stdout.take() {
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
    if let Some(err) = core.child().stderr.take() {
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
