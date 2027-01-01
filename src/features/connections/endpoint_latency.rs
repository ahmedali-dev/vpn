//! Remembered connection times of backup addresses, used to try fast ones first.

use super::status::Reporter;
use std::sync::Mutex;
use std::time::Duration;

/// Last successful transport-setup time per endpoint, kept in
/// process across connection sessions so backup ordering works
/// even when the profile database is unavailable (CLI runs,
/// locked DB). Seeded from, and written back to, `app_settings`
/// when the existing profile DB is present (see below).
static ENDPOINT_LATENCY_MS: std::sync::OnceLock<
    Mutex<std::collections::HashMap<(String, u16), u64>>,
> = std::sync::OnceLock::new();

fn endpoint_latency_memory() -> &'static Mutex<std::collections::HashMap<(String, u16), u64>> {
    ENDPOINT_LATENCY_MS.get_or_init(|| Mutex::new(std::collections::HashMap::new()))
}

/// `app_settings` key for one endpoint's setup latency. The
/// endpoint itself is hashed: profile args may be encrypted at
/// rest, and a plaintext server hostname in app_settings would
/// leak it outside that encryption. Only the latency (ms) is
/// stored as the value.
fn endpoint_latency_key(host: &str, port: u16) -> String {
    use sha2::Digest;
    format!(
        "endpoint_latency_ms.{}",
        hex::encode(sha2::Sha256::digest(format!("{host}:{port}").as_bytes()))
    )
}

/// Load persisted setup latencies for `endpoints` from the
/// profile DB at `path`. Best effort and read-only in effect:
/// a missing DB file is never created from the connection path
/// (the control service owns creating it, with its keyring and
/// permissions), and any error yields whatever was read so far.
fn load_endpoint_latencies(
    path: &std::path::Path,
    endpoints: &[(String, u16)],
) -> std::collections::HashMap<(String, u16), u64> {
    let mut out = std::collections::HashMap::new();
    if !path.exists() {
        return out;
    }
    let Ok(db) = rusqlite::Connection::open(path) else {
        return out;
    };
    let _ = db.busy_timeout(Duration::from_millis(500));
    for endpoint in endpoints {
        let value: Result<String, _> = db.query_row(
            "SELECT value FROM app_settings WHERE key=?",
            [endpoint_latency_key(&endpoint.0, endpoint.1)],
            |row| row.get(0),
        );
        if let Ok(raw) = value
            && let Ok(ms) = raw.parse::<u64>()
            && ms > 0
        {
            out.insert(endpoint.clone(), ms);
        }
    }
    out
}

/// Persist one endpoint's setup latency in `app_settings`.
/// Returns false (never errors) when the DB does not exist yet
/// or the write fails: ordering then relies on the in-process
/// memory above, and connecting must never fail over bookkeeping.
fn persist_endpoint_latency(path: &std::path::Path, host: &str, port: u16, ms: u64) -> bool {
    if ms == 0 || !path.exists() {
        return false;
    }
    let Ok(db) = rusqlite::Connection::open(path) else {
        return false;
    };
    let _ = db.busy_timeout(Duration::from_millis(500));
    db.execute(
        "INSERT INTO app_settings(key,value) VALUES(?,?) \
         ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        rusqlite::params![endpoint_latency_key(host, port), ms.to_string()],
    )
    .is_ok()
}

/// Known setup latencies for `endpoints`: persisted values from
/// previous app runs, overlaid with this process's fresher
/// in-memory records.
fn known_latencies(endpoints: &[(String, u16)]) -> std::collections::HashMap<(String, u16), u64> {
    let mut known = crate::store::Store::default_path()
        .map(|path| load_endpoint_latencies(&path, endpoints))
        .unwrap_or_default();
    if let Ok(memory) = endpoint_latency_memory().lock() {
        for endpoint in endpoints {
            if let Some(&ms) = memory.get(endpoint) {
                known.insert(endpoint.clone(), ms);
            }
        }
    }
    known
}

/// Record a successful attempt's transport-setup time for the
/// endpoint that served it, in memory and (best effort) in
/// `app_settings`, so the next session orders backups by it.
pub(super) fn record_endpoint_latency(host: &str, port: u16, ms: u64) {
    if ms == 0 {
        return;
    }
    if let Ok(mut memory) = endpoint_latency_memory().lock() {
        memory.insert((host.to_string(), port), ms);
    }
    if let Ok(path) = crate::store::Store::default_path() {
        persist_endpoint_latency(&path, host, port, ms);
    }
}

/// Puts backups that connected fastest before the others. The first address
/// stays first, and the order is then fixed for the session.
pub(super) fn order_backups(endpoints: &mut [(String, u16)], r: &Reporter) {
    if endpoints.len() <= 2 {
        return;
    }
    let latencies = known_latencies(endpoints);
    let ordered = crate::recovery::order_backups_by_latency(&endpoints[1..], &latencies);
    if ordered == endpoints[1..] {
        return;
    }
    let names = ordered
        .iter()
        .map(|(host, port)| match latencies.get(&(host.clone(), *port)) {
            Some(ms) => format!("{host}:{port} ({ms}ms)"),
            None => format!("{host}:{port} (unknown)"),
        })
        .collect::<Vec<_>>()
        .join(", ");
    r.event(
        "INFO",
        "CONNECT",
        format!(
            "Backup endpoints ordered by last successful setup time: {names}; primary {}:{} stays first",
            endpoints[0].0, endpoints[0].1
        ),
    );
    endpoints[1..].clone_from_slice(&ordered);
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn latency_persists_in_app_settings_under_hashed_key() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("profiles.sqlite3");
        // Missing DB: load is empty, persist is a no-op and must
        // not create the file from the connection path.
        assert!(load_endpoint_latencies(&path, &[("a.example".into(), 443)]).is_empty());
        assert!(!persist_endpoint_latency(&path, "a.example", 443, 120));
        assert!(!path.exists());
        // Existing DB with the store's app_settings table.
        let db = rusqlite::Connection::open(&path).expect("create db");
        db.execute_batch("CREATE TABLE app_settings(key TEXT PRIMARY KEY,value TEXT NOT NULL);")
            .expect("schema");
        drop(db);
        assert!(persist_endpoint_latency(&path, "a.example", 443, 120));
        assert!(persist_endpoint_latency(&path, "b.example", 8443, 45));
        // Overwrite keeps the last successful value.
        assert!(persist_endpoint_latency(&path, "a.example", 443, 99));
        let loaded = load_endpoint_latencies(
            &path,
            &[
                ("a.example".into(), 443),
                ("b.example".into(), 8443),
                ("c.example".into(), 443),
            ],
        );
        assert_eq!(loaded.get(&("a.example".to_string(), 443)), Some(&99));
        assert_eq!(loaded.get(&("b.example".to_string(), 8443)), Some(&45));
        assert!(!loaded.contains_key(&("c.example".to_string(), 443)));
        // The hostname itself is never stored (profile args may
        // be encrypted at rest; app_settings must not leak it).
        let db = rusqlite::Connection::open(&path).expect("reopen db");
        let keys: Vec<String> = db
            .prepare("SELECT key FROM app_settings")
            .expect("prepare")
            .query_map([], |row| row.get(0))
            .expect("query")
            .collect::<Result<_, _>>()
            .expect("keys");
        assert_eq!(keys.len(), 2);
        assert!(keys.iter().all(|key| !key.contains("example")));
        assert!(
            keys.iter()
                .all(|key| key.starts_with("endpoint_latency_ms."))
        );
    }
}
