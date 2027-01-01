//! Authentication, helper lifecycle and log cursor regression tests.
use super::Control;
use super::LogCursor;
use super::helper::log_overlap;
use super::helper::mirror_logs;
use crate::config::Config;
use crate::logging;
use crate::runtime::Reporter;
use axum::Json;
use axum::Router;
use serde_json::json;
use std::sync::Mutex;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

#[cfg(test)]
mod log_mirror_tests {
    use super::*;
    #[test]
    fn rolling_snapshots_and_stale_polls_do_not_duplicate_saved_logs() {
        let report = Reporter::default();
        let cursor = Mutex::new(LogCursor::default());
        let first = json!({"logs":"first\nsecond\n","logSession":"one","logStart":0,"logEnd":13});
        mirror_logs(&report, &cursor, &first);
        mirror_logs(
            &report,
            &cursor,
            &json!({"logs":"second\nthird\n","logSession":"one","logStart":6,"logEnd":19}),
        );
        mirror_logs(&report, &cursor, &first);
        let text = report.snapshot()["logs"].as_str().unwrap().to_owned();
        assert_eq!(text.matches("first").count(), 1);
        assert_eq!(text.matches("second").count(), 1);
        assert_eq!(text.matches("third").count(), 1);
        mirror_logs(
            &report,
            &cursor,
            &json!({"logs":"first\n","logSession":"two","logStart":0,"logEnd":6}),
        );
        assert_eq!(
            report.snapshot()["logs"]
                .as_str()
                .unwrap()
                .matches("first")
                .count(),
            2,
            "a new session is a new stream"
        );
        mirror_logs(&report, &cursor, &first);
        assert_eq!(
            report.snapshot()["logs"]
                .as_str()
                .unwrap()
                .matches("first")
                .count(),
            2,
            "a late response from a retired session must be ignored"
        );
    }
    #[test]
    fn legacy_rolling_overlap_handles_unicode_and_source_resets() {
        let report = Reporter::default();
        let cursor = Mutex::new(LogCursor::default());
        for text in [
            "first\nمرحبا\nsecond\n",
            "حبا\nsecond\nthird\n",
            "second\nthird\n",
        ] {
            mirror_logs(&report, &cursor, &json!({"logs":text}));
        }
        let text = report.snapshot()["logs"].as_str().unwrap().to_owned();
        assert_eq!(text.matches("second").count(), 1);
        assert_eq!(text.matches("third").count(), 1);
        assert_eq!(log_overlap(b"ababab", b"ababx"), 4);
    }
    #[test]
    fn cursor_gaps_are_reported_and_malformed_offsets_do_not_panic() {
        let report = Reporter::default();
        let cursor = Mutex::new(LogCursor::default());
        mirror_logs(
            &report,
            &cursor,
            &json!({"logs":"a\n","logSession":"s","logStart":0,"logEnd":2}),
        );
        mirror_logs(
            &report,
            &cursor,
            &json!({"logs":"b\n","logSession":"s","logStart":10,"logEnd":12}),
        );
        assert!(
            report.snapshot()["logs"]
                .as_str()
                .unwrap()
                .contains("8 bytes were missed")
        );
        mirror_logs(
            &report,
            &cursor,
            &json!({"logs":"é\n","logSession":"s","logStart":11,"logEnd":14}),
        );
    }
    #[test]
    fn helper_snapshots_append_only_new_events_to_user_files() {
        let dir = tempfile::tempdir().unwrap();
        let report = Reporter::persistent_in(dir.path(), &Config::default());
        let previous = Mutex::new(LogCursor::default());
        let first = json!({"logs":"[INFO] SSH established\n"});
        mirror_logs(&report, &previous, &first);
        let initial = report.snapshot()["logs"].as_str().unwrap().to_owned();
        mirror_logs(&report, &previous, &first);
        assert_eq!(report.snapshot()["logs"], initial);
        mirror_logs(
            &report,
            &previous,
            &json!({"logs":"[INFO] SSH established\n[ERROR] Remote closed\n"}),
        );
        let status = report.snapshot();
        let text = status["logs"].as_str().unwrap();
        assert_eq!(text.matches("SSH established").count(), 1);
        assert!(text.contains("Remote closed"));
        let saved = logging::read(dir.path(), status["logFile"].as_str().unwrap()).unwrap();
        assert!(saved.contains("Remote closed"));
        assert!(
            saved.ends_with("\n[ERROR] Remote closed\n"),
            "mirrored lines keep their own time and severity, unwrapped: {saved}"
        );
    }
}

#[cfg(test)]
mod helper_recovery_tests {
    use super::*;
    #[tokio::test]
    async fn unreachable_helper_detaches_without_breaking_local_status_or_losing_logs() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let app=Router::new().fallback(||async{Json(json!({"administrator":true,"state":"connected","logs":"previous helper message\n","logSession":"fixture","logStart":0,"logEnd":24}))});
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let dir = tempfile::tempdir().unwrap();
        let c = Control::new(
            "127.0.0.1:12345".into(),
            "a".repeat(64),
            false,
            None,
            CancellationToken::new(),
        );
        c.set_log_dir(dir.path().into());
        let url = format!("http://{address}/#{}", "b".repeat(64));
        c.attach(&url).await.unwrap();
        assert_eq!(c.status().await.unwrap()["helperAvailable"], true);
        c.detach_failed_helper(
            &format!("http://127.0.0.1:1/#{}", "c".repeat(64))
                .parse()
                .unwrap(),
        )
        .await;
        assert!(
            c.helper_url().await.is_some(),
            "a stale poll must not detach a replacement helper"
        );
        server.abort();
        let _ = server.await;
        let status = tokio::time::timeout(Duration::from_secs(3), c.status())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(status["state"], "error");
        assert_eq!(status["helperAvailable"], false);
        assert_eq!(status["recovery"]["tunCleanupVerified"], false);
        assert!(
            status["logs"]
                .as_str()
                .unwrap()
                .contains("previous helper message")
        );
        assert!(c.helper_url().await.is_none());
        assert!(!status.to_string().contains(&"b".repeat(64)));
        c.stop().await.unwrap();
        assert_eq!(c.status().await.unwrap()["state"], "error");
    }
}

#[cfg(test)]
mod reconnect_settings_tests {
    use super::super::http::{Reconnect, Start};
    use super::*;
    use crate::store::InMemoryKeyProvider;
    use crate::store::Store;
    use serde_json::Value;
    use std::sync::Arc;
    fn control(dir: &std::path::Path) -> Arc<Control> {
        let c = Control::new(
            "127.0.0.1:12345".into(),
            "a".repeat(64),
            false,
            Some(
                Store::open_with_key_provider(
                    &dir.join("profiles.db"),
                    Box::new(InMemoryKeyProvider::unavailable()),
                )
                .unwrap(),
            ),
            CancellationToken::new(),
        );
        c.set_log_dir(dir.into());
        c
    }
    fn settings(max_attempts: u32, interval_ms: u32) -> Reconnect {
        Reconnect {
            max_attempts,
            interval_ms,
            max_delay_ms: 0,
        }
    }
    /// Nothing listens on the port, so every attempt fails at once. Fixed local
    /// ports stay below 32768: the system gives the others to parallel tests.
    fn unreachable(port: u16, extra: &[&str]) -> Start {
        let port = port.to_string();
        let args = [
            "-mode",
            "ssh",
            "-H",
            "127.0.0.1",
            "-P",
            &port,
            "-u",
            "u",
            "-p",
            "p",
        ]
        .iter()
        .chain(extra)
        .map(|s| s.to_string())
        .collect();
        Start {
            args,
            ..Start::default()
        }
    }
    async fn until(c: &Control, what: &str, done: impl Fn(&Value) -> bool) -> Value {
        for _ in 0..200 {
            let status = c.status().await.unwrap();
            if done(&status) {
                return status;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!(
            "timed out waiting for {what}: {}",
            c.status().await.unwrap()
        );
    }
    #[tokio::test]
    async fn a_saved_limit_applies_to_the_connection_that_is_already_waiting() {
        let dir = tempfile::tempdir().unwrap();
        let c = control(dir.path());
        c.save_reconnect(settings(0, 600_000)).await.unwrap();
        c.start(unreachable(9, &["-socks-port", "21873"]))
            .await
            .unwrap();
        let waiting = until(&c, "the long wait", |s| {
            s["recovery"]["nextRetryAt"].is_string()
        })
        .await;
        assert_eq!(waiting["recovery"]["maxAttempts"], Value::Null);
        // Ten minutes would remain; the new settings take over now.
        let saved = c.save_reconnect(settings(2, 500)).await.unwrap();
        assert_eq!(saved["applied"], true);
        assert_eq!(saved["prefs"]["reconnectMaxAttempts"], 2);
        let stopped = until(&c, "the limit", |s| s["state"] == "error").await;
        assert_eq!(stopped["recovery"]["gaveUp"], true);
        assert_eq!(stopped["recovery"]["attempt"], 3, "first try and two more");
        assert_eq!(stopped["recovery"]["nextRetryAt"], Value::Null);
        c.stop().await.unwrap();
    }
    #[tokio::test]
    async fn a_value_the_profile_sets_itself_wins_also_when_changed_live() {
        let dir = tempfile::tempdir().unwrap();
        let c = control(dir.path());
        c.start(unreachable(
            9,
            &[
                "-socks-port",
                "21874",
                "-reconnect-max-attempts",
                "1",
                "-reconnect-interval-ms",
                "600000",
            ],
        ))
        .await
        .unwrap();
        until(&c, "the wait", |s| s["recovery"]["nextRetryAt"].is_string()).await;
        let saved = c.save_reconnect(settings(50, 500)).await.unwrap();
        assert_eq!(saved["profileOverrides"], true);
        tokio::time::sleep(Duration::from_millis(900)).await;
        let status = c.status().await.unwrap();
        assert_eq!(status["recovery"]["maxAttempts"], 1);
        assert_eq!(status["recovery"]["attempt"], 1, "the profile's wait stays");
        assert!(c.save_reconnect(settings(1, 5)).await.is_err());
        c.stop().await.unwrap();
    }
}
