//! Phase 1/5/6/9 slice tests: fail-loud link parsing, field validation,
//! profile selection metadata, encryption at rest, prefs, bulk import,
//! latency probe endpoint and the unified diagnostic bundle.

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::json;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use tunnelnest::{
    config::Protocol,
    control::{Control, router},
    sharing,
    store::{InMemoryKeyProvider, NoKeyProvider, Profile, Store},
};

const UUID: &str = "00000000-0000-0000-0000-000000000001";
const PBK: &str = "qR9bb5s1e4p7Afvz30C_BM1Ww6qg1EWhC2xLr6vj4Gs";

fn vless(query: &str) -> String {
    format!("vless://{UUID}@host.example:443?{query}")
}
fn ssh_profile(name: &str, host: &str) -> Profile {
    Profile {
        name: name.into(),
        mode: "ssh".into(),
        args: [
            "-mode",
            "ssh",
            "-H",
            host,
            "-P",
            "443",
            "-u",
            "alice",
            "-p",
            "fixture-password-123",
        ]
        .map(String::from)
        .to_vec(),
        ..Default::default()
    }
}

#[test]
fn fail_loud_parameter_matrix() {
    // Rejections name the parameter.
    for (link, named) in [
        (
            vless("security=tls&encryption=mlkem768x25519plus"),
            "encryption",
        ),
        (vless("security=tls&allowInsecure=1"), "allowInsecure"),
        (vless("security=tls&insecure=true"), "insecure"),
        (vless("security=tls&pcs=abc"), "pcs"),
        (
            vless("security=tls&type=grpc&serviceName=s&authority=cdn.example"),
            "authority",
        ),
        (
            vless("security=tls&type=grpc&serviceName=s&mode=multi"),
            "mode",
        ),
        (vless("security=tls&type=ws&path=%2Fws%3Fed%3D2048"), "ed"),
        (vless("security=tls&type=ws&ed=2048"), "ed"),
        (vless("security=tls&type=tcp&headerType=http"), "headerType"),
        (vless("security=none&type=kcp"), "kcp"),
        (vless("security=none&type=quic"), "quic"),
        (vless("security=tls&seed=abc"), "seed"),
        (vless("security=tls&packetEncoding=xudp"), "packetEncoding"),
        (
            "trojan://pw@host.example:443?allowInsecure=1".to_string(),
            "allowInsecure",
        ),
    ] {
        let error = Protocol::parse_import(&link).unwrap_err().to_string();
        assert!(error.contains(named), "{link} -> {error}");
    }
    // Falsy insecure flag: honoured securely, with a warning.
    let p = Protocol::parse(&vless("security=tls&allowInsecure=0")).unwrap();
    assert!(!p.insecure && !p.trust_on_first_use);
    assert!(p.warnings.iter().any(|w| w.contains("allowInsecure")));
    // encryption=none and gRPC gun are honoured.
    Protocol::parse(&vless("security=tls&encryption=none")).unwrap();
    Protocol::parse(&vless("security=tls&type=grpc&serviceName=s&mode=gun")).unwrap();
    // splithttp is an xhttp alias with a warning.
    let p = Protocol::parse(&vless("security=tls&type=splithttp&mode=packet-up")).unwrap();
    assert_eq!(p.network, "xhttp");
    assert!(p.warnings.iter().any(|w| w.contains("splithttp")));
    // Unknown parameters warn by name only, never echoing values.
    let p = Protocol::parse(&vless("security=tls&mystery=secret-value")).unwrap();
    assert!(p.warnings.iter().any(|w| w.contains("mystery")));
    assert!(!p.warnings.join(" ").contains("secret-value"));
    // VMess JSON matrix.
    let vmess = |extra: serde_json::Value| {
        let mut v = json!({"add":"example.com","port":"443","id":UUID,"net":"tcp","tls":"tls"});
        v.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        format!("vmess://{}", STANDARD.encode(v.to_string()))
    };
    for (extra, named) in [
        (json!({"allowInsecure": true}), "allowInsecure"),
        (json!({"type": "http"}), "type"),
        (json!({"net": "kcp"}), "kcp"),
        (json!({"net": "grpc", "mode": "multi"}), "mode"),
        (json!({"authority": "cdn.example"}), "authority"),
    ] {
        let error = Protocol::parse_import(&vmess(extra))
            .unwrap_err()
            .to_string();
        assert!(error.contains(named), "{error}");
    }
    let p = Protocol::parse(&vmess(json!({"net": "splithttp"}))).unwrap();
    assert_eq!(p.network, "xhttp");
}

#[test]
fn field_validation_names_the_field() {
    for (link, named) in [
        (
            "vless://not-a-uuid@host.example:443?security=tls".into(),
            "uuid",
        ),
        (
            vless("security=reality&sni=cdn.example&pbk=short&sid=ab"),
            "pbk",
        ),
        (
            vless(&format!(
                "security=reality&sni=cdn.example&pbk={PBK}&sid=abc"
            )),
            "sid",
        ),
        (
            vless(&format!(
                "security=reality&sni=cdn.example&pbk={PBK}&sid=zz"
            )),
            "sid",
        ),
        (vless("security=tls&fp=netscape"), "fp"),
        (vless("security=tls&alpn=h2,bad%20token"), "alpn"),
        (vless("security=tls&type=ws&flow=xtls-rprx-vision"), "flow"),
        (
            vless("security=none&type=tcp&flow=xtls-rprx-vision"),
            "flow",
        ),
        (vless("security=tls&flow=xtls-rprx-direct"), "flow"),
    ] {
        let error = Protocol::parse_import(&link).unwrap_err().to_string();
        assert!(error.contains(named), "{link} -> {error}");
    }
    // Vision over tcp+tls/reality is valid; VMess cipher allowlist applies.
    Protocol::parse(&vless("security=tls&type=tcp&flow=xtls-rprx-vision")).unwrap();
    let bad_cipher = format!(
        "vmess://{}",
        STANDARD.encode(
            json!({"add":"example.com","port":"443","id":UUID,"net":"tcp","tls":"tls","scy":"rc4"})
                .to_string()
        )
    );
    assert!(
        Protocol::parse_import(&bad_cipher)
            .unwrap_err()
            .to_string()
            .contains("scy")
    );
}

#[test]
fn fragment_and_ps_names_are_captured() {
    let p = Protocol::parse(&format!("{}#My%20Server", vless("security=tls"))).unwrap();
    assert_eq!(p.name, "My Server");
    let p = Protocol::parse(&format!(
        "ss://{}@example.com:443#SS%20One",
        STANDARD.encode("aes-256-gcm:password")
    ))
    .unwrap();
    assert_eq!(p.name, "SS One");
    let vmess = format!(
        "vmess://{}",
        STANDARD.encode(
            json!({"ps":"VMess One","add":"example.com","port":"443","id":UUID,"net":"tcp","tls":"tls"})
                .to_string()
        )
    );
    assert_eq!(Protocol::parse(&vmess).unwrap().name, "VMess One");
}

#[test]
fn old_profile_json_parses_and_share_excludes_local_metadata() {
    // JSON written by an older build: no Phase 6 fields at all.
    let old: Profile = serde_json::from_value(json!({
        "id": 3, "name": "Old", "mode": "ssh",
        "args": ["-mode","ssh","-H","h.example","-P","443","-u","a","-p","b"],
        "schemaVersion": 1, "updatedAt": "", "sessionOnly": false,
        "needsCredentials": false, "locked": false
    }))
    .unwrap();
    assert!(!old.favorite && old.group_name.is_empty() && old.quality_score.is_none());

    let mut profile = ssh_profile("Meta", "meta.example");
    profile.favorite = true;
    profile.group_name = "favourites-group".into();
    profile.last_latency_ms = Some(42);
    profile.refresh_derived();
    assert!(profile.quality_score.is_some());
    let decoded = sharing::decode(&sharing::encode(profile, "").unwrap(), "").unwrap();
    assert!(!decoded.favorite);
    assert!(decoded.group_name.is_empty());
    assert!(decoded.last_latency_ms.is_none() && decoded.quality_score.is_none());
    assert!(!decoded.insecure && !decoded.trust_on_first_use);

    // Trust flags surface on share decode for the UI warning.
    let mut risky = ssh_profile("Risky", "risky.example");
    risky
        .args
        .extend(["-ssh-cert-sha256", "insecure", "-ssh-trust-on-first-use"].map(String::from));
    let decoded = sharing::decode(&sharing::encode(risky, "").unwrap(), "").unwrap();
    assert!(decoded.insecure && decoded.trust_on_first_use);
}

#[test]
fn quality_score_is_coarse_and_absent_without_latency() {
    use tunnelnest::features::profiles::quality_score;
    assert_eq!(quality_score(None, 0), None);
    assert_eq!(quality_score(Some(50), 0), Some(86));
    assert_eq!(quality_score(Some(300), 0), Some(50));
    assert_eq!(quality_score(Some(300), 2), Some(20));
    assert_eq!(quality_score(Some(10_000), 99), Some(0));
}

#[test]
fn metadata_round_trip_and_preservation_on_edit() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("profiles.db");
    let mut store = Store::open_with_key_provider(&path, Box::new(NoKeyProvider)).unwrap();
    let mut draft = ssh_profile("Alpha", "alpha.example");
    draft.favorite = true;
    draft.group_name = "work".into();
    let saved = store.save(draft).unwrap();
    assert!(saved.favorite && saved.group_name == "work");
    store
        .record_latency(saved.id, Some(80), "2026-12-15T00:00:00Z")
        .unwrap();
    store.record_connection_failure(saved.id).unwrap();
    // Edit with a stale client copy: measurements must survive, favorite/group update.
    let mut edit = saved.clone();
    edit.name = "Alpha renamed".into();
    edit.favorite = false;
    edit.group_name = "home".into();
    edit.last_latency_ms = Some(9999);
    let edited = store.save(edit).unwrap();
    assert!(!edited.favorite && edited.group_name == "home");
    assert_eq!(edited.last_latency_ms, Some(80));
    assert_eq!(edited.consecutive_failures, 1);
    assert!(edited.quality_score.is_some());
    store.record_connection_success(saved.id).unwrap();
    let listed = store.list().unwrap();
    assert_eq!(listed[0].consecutive_failures, 0);
    assert!(listed[0].last_success_at.is_some());
}

#[test]
fn encryption_migration_round_trip_and_legacy_untouched() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("profiles.db");
    // Craft a pre-Phase-6 plaintext database with one legacy locked row.
    {
        let db = rusqlite::Connection::open(&path).unwrap();
        db.execute_batch(
            "CREATE TABLE profiles(id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT NOT NULL UNIQUE,mode TEXT NOT NULL,args TEXT NOT NULL,updated_at TEXT NOT NULL,session_only INTEGER NOT NULL DEFAULT 0,args_encrypted INTEGER NOT NULL DEFAULT 0);
             CREATE TABLE vault_metadata(id INTEGER PRIMARY KEY CHECK(id=1),mode TEXT NOT NULL,salt TEXT NOT NULL,check_value TEXT NOT NULL);
             CREATE TABLE app_settings(key TEXT PRIMARY KEY,value TEXT NOT NULL);",
        )
        .unwrap();
        let args = serde_json::to_string(&ssh_profile("Alpha", "alpha.example").args).unwrap();
        db.execute(
            "INSERT INTO profiles(name,mode,args,updated_at,session_only,args_encrypted) VALUES('Alpha','ssh',?,'',0,0)",
            [args],
        )
        .unwrap();
        db.execute(
            "INSERT INTO profiles(name,mode,args,updated_at,session_only,args_encrypted) VALUES('Legacy','ssh','legacy-ciphertext','',0,1)",
            [],
        )
        .unwrap();
    }
    let key = [7u8; 32];
    {
        let store =
            Store::open_with_key_provider(&path, Box::new(InMemoryKeyProvider::with_key(key)))
                .unwrap();
        assert!(store.encryption_at_rest());
        let profiles = store.list().unwrap();
        let alpha = profiles.iter().find(|p| p.name == "Alpha").unwrap();
        assert!(alpha.args.iter().any(|a| a == "fixture-password-123"));
        let legacy = profiles.iter().find(|p| p.name == "Legacy").unwrap();
        assert!(legacy.locked);
        assert_eq!(store.legacy_count().unwrap(), 1);
    }
    // Fixture password must not appear anywhere in the database file.
    let bytes = std::fs::read(&path).unwrap();
    assert!(
        !bytes
            .windows(b"fixture-password-123".len())
            .any(|w| w == b"fixture-password-123"),
        "plaintext password survived migration"
    );
    assert!(bytes.windows(17).any(|w| w == b"legacy-ciphertext"));
    // Reopen with the same key: still readable. Wrong key: locked, not lost.
    let store =
        Store::open_with_key_provider(&path, Box::new(InMemoryKeyProvider::with_key(key))).unwrap();
    assert_eq!(store.list().unwrap()[0].name, "Alpha");
    drop(store);
    let store =
        Store::open_with_key_provider(&path, Box::new(InMemoryKeyProvider::with_key([9u8; 32])))
            .unwrap();
    let profiles = store.list().unwrap();
    assert!(profiles.iter().all(|p| p.locked));
    drop(store);
    // Keyring unavailable: plaintext fallback preserves data, never fails open.
    let store =
        Store::open_with_key_provider(&path, Box::new(InMemoryKeyProvider::unavailable())).unwrap();
    assert!(!store.encryption_at_rest());
    assert_eq!(store.list().unwrap().len(), 2);
}

#[test]
fn keyring_unavailable_fallback_and_session_only() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("profiles.db");
    {
        let mut store =
            Store::open_with_key_provider(&path, Box::new(InMemoryKeyProvider::unavailable()))
                .unwrap();
        let saved = store.save(ssh_profile("Alpha", "alpha.example")).unwrap();
        assert!(saved.args.iter().any(|a| a == "fixture-password-123"));
        let mut session_only = ssh_profile("Session", "session.example");
        session_only.session_only = true;
        let saved = store.save(session_only).unwrap();
        assert!(saved.session_only);
        // In-session the full arguments are available.
        let listed = store.list().unwrap();
        let session = listed.iter().find(|p| p.name == "Session").unwrap();
        assert!(!session.needs_credentials);
        assert!(session.args.iter().any(|a| a == "fixture-password-123"));
    }
    // Session-only credentials never reached disk: a database holding only
    // a session-only profile contains no trace of the password.
    let temp2 = tempfile::tempdir().unwrap();
    let path2 = temp2.path().join("profiles.db");
    {
        let mut store = Store::open_with_key_provider(&path2, Box::new(NoKeyProvider)).unwrap();
        let mut session_only = ssh_profile("Session", "session.example");
        session_only.session_only = true;
        store.save(session_only).unwrap();
    }
    let bytes = std::fs::read(&path2).unwrap();
    assert!(
        !bytes
            .windows(b"fixture-password-123".len())
            .any(|w| w == b"fixture-password-123"),
        "session-only password reached disk"
    );
    // After reopen the session-only profile needs credentials again.
    let store = Store::open_with_key_provider(&path, Box::new(NoKeyProvider)).unwrap();
    let listed = store.list().unwrap();
    let session = listed.iter().find(|p| p.name == "Session").unwrap();
    assert!(session.needs_credentials);
    assert!(!session.args.iter().any(|a| a == "fixture-password-123"));
}

#[test]
fn prefs_allowlist_validation_and_persistence() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("profiles.db");
    {
        let mut store = Store::open_with_key_provider(&path, Box::new(NoKeyProvider)).unwrap();
        assert_eq!(
            store.prefs().unwrap(),
            json!({"theme":"system","sidebar":"expanded","connectionLog":"shown","closePolicy":"disconnect","shortcutsEnabled":true,"failoverEnabled":false,"autostartEnabled":false,"reconnectMaxAttempts":0,"reconnectIntervalMs":0,"reconnectMaxDelayMs":0,"afterRetryLimit":"release"})
        );
        let prefs = store.set_pref("theme", &json!("dark")).unwrap();
        assert_eq!(prefs["theme"], "dark");
        store.set_pref("shortcutsEnabled", &json!(false)).unwrap();
        assert!(store.set_pref("theme", &json!("blue")).is_err());
        assert!(store.set_pref("shortcutsEnabled", &json!("yes")).is_err());
        for (key, good, bad) in [
            ("reconnectMaxAttempts", 5, 1001),
            ("reconnectIntervalMs", 2000, 499),
            ("reconnectMaxDelayMs", 30_000, 1999),
        ] {
            store.set_pref(key, &json!(good)).unwrap();
            assert!(store.set_pref(key, &json!(bad)).is_err());
            assert!(store.set_pref(key, &json!(-1)).is_err());
            assert_eq!(store.prefs().unwrap()[key], good);
        }
        // Saved together: one bad value leaves the others as they were.
        let reconnect = |attempts, interval, longest| {
            [
                ("reconnectMaxAttempts", attempts),
                ("reconnectIntervalMs", interval),
                ("reconnectMaxDelayMs", longest),
            ]
        };
        assert!(store.set_reconnect_prefs(reconnect(9, 499, 0)).is_err());
        assert_eq!(store.prefs().unwrap()["reconnectMaxAttempts"], 5);
        let prefs = store.set_reconnect_prefs(reconnect(9, 3000, 0)).unwrap();
        assert_eq!(prefs["reconnectMaxAttempts"], 9);
        assert_eq!(prefs["reconnectIntervalMs"], 3000);
        assert!(store.set_pref("unknownKey", &json!("x")).is_err());
        assert!(store.set_pref("closePolicy", &json!("minimize")).is_ok());
    }
    let store = Store::open_with_key_provider(&path, Box::new(NoKeyProvider)).unwrap();
    let prefs = store.prefs().unwrap();
    assert_eq!(prefs["theme"], "dark");
    assert_eq!(prefs["shortcutsEnabled"], false);
    assert_eq!(prefs["closePolicy"], "minimize");
}

async fn call(
    app: axum::Router,
    method: &str,
    path: &str,
    token: &str,
    body: Option<serde_json::Value>,
) -> (StatusCode, serde_json::Value) {
    let response = app
        .oneshot(
            Request::builder()
                .method(method)
                .uri(path)
                .header("host", "127.0.0.1:12345")
                .header("x-tunnel-token", token)
                .body(body.map(|b| Body::from(b.to_string())).unwrap_or_default())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 262144)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
    )
}

#[tokio::test]
async fn api_prefs_bulk_import_latency_and_bundle() {
    let temp = tempfile::tempdir().unwrap();
    let store =
        Store::open_with_key_provider(&temp.path().join("profiles.db"), Box::new(NoKeyProvider))
            .unwrap();
    let token = "e".repeat(64);
    let control = Control::new(
        "127.0.0.1:12345".into(),
        token.clone(),
        false,
        Some(store),
        CancellationToken::new(),
    );
    let app = router(control);

    // Prefs GET/POST contract.
    let (status, prefs) = call(app.clone(), "GET", "/api/prefs", &token, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(prefs["theme"], "system");
    let (status, prefs) = call(
        app.clone(),
        "POST",
        "/api/prefs",
        &token,
        Some(json!({"key":"sidebar","value":"collapsed"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(prefs["sidebar"], "collapsed");
    let (status, _) = call(
        app.clone(),
        "POST",
        "/api/prefs",
        &token,
        Some(json!({"key":"theme","value":"neon"})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = call(app.clone(), "DELETE", "/api/prefs", &token, None).await;
    assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);

    // Bulk import: valid + duplicate + invalid, fragment auto-name.
    let link = format!("{}#Bulk%20One", vless("security=tls"));
    let text = format!("{link}\n\n{link}\nvless://bad@host:443?allowInsecure=1\nnot-a-link\n");
    let (status, report) = call(
        app.clone(),
        "POST",
        "/api/profiles/bulk-import",
        &token,
        Some(json!({"text": text})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(report["imported"], json!(["Bulk One"]));
    assert_eq!(report["duplicates"], 1);
    assert_eq!(report["invalid"].as_array().unwrap().len(), 2);
    assert_eq!(report["invalid"][0]["line"], 4);
    assert!(
        !report.to_string().contains(UUID),
        "bulk report must not echo credentials: {report}"
    );

    // Latency against a real loopback TCP listener (REALITY = tcp method).
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            drop(stream);
        }
    });
    let reality = format!(
        "vless://{UUID}@127.0.0.1:{port}?security=reality&type=tcp&sni=cdn.example&pbk={PBK}&sid=ab#Local"
    );
    let (_, report) = call(
        app.clone(),
        "POST",
        "/api/profiles/bulk-import",
        &token,
        Some(json!({"text": reality})),
    )
    .await;
    assert_eq!(report["imported"], json!(["Local"]));
    let (_, profiles) = call(app.clone(), "GET", "/api/profiles", &token, None).await;
    let local = profiles
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "Local")
        .unwrap()
        .clone();
    assert_eq!(local["favorite"], false);
    assert_eq!(local["group"], "");
    assert!(local["lastLatencyMs"].is_null() && local["qualityScore"].is_null());
    let (status, probe) = call(
        app.clone(),
        "POST",
        "/api/profiles/latency",
        &token,
        Some(json!({"id": local["id"]})),
    )
    .await;
    server.abort();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(probe["method"], "tcp");
    assert!(probe["latencyMs"].as_i64().unwrap() >= 0);
    assert!(probe["checkedAt"].is_string());
    assert!(!probe.to_string().contains(UUID));
    // Measurement persisted on the profile.
    let (_, profiles) = call(app.clone(), "GET", "/api/profiles", &token, None).await;
    let local = profiles
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "Local")
        .unwrap();
    assert!(local["lastLatencyMs"].is_number());
    assert!(local["lastCheckedAt"].is_string());
    assert!(local["qualityScore"].is_number());

    // Unified bundle: schema, profile summary without secrets, guidance.
    let (status, bundle) = call(app.clone(), "GET", "/api/diagnostics", &token, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bundle["schemaVersion"], 1);
    assert!(bundle["session"].is_object());
    assert!(bundle["logTail"].is_string() && bundle["recentLogs"].is_string());
    assert!(bundle["troubleshooting"]["category"].is_string());
    let summary = bundle["profiles"].as_array().unwrap();
    assert!(
        summary
            .iter()
            .any(|p| p["name"] == "Local" && p["mode"] == "xray")
    );
    assert!(
        !bundle.to_string().contains(UUID),
        "bundle must not contain credentials"
    );
}
