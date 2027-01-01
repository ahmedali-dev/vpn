//! 5.1.1 trust-release regression tests, named for the promises they guard:
//! verified TLS by default, share import end-to-end with the exact UI
//! payload, session-only credentials never reaching disk on any save path,
//! known_hosts precedence over TOFU, redactor coverage of the SSH key
//! passphrase / key material, and key-only SSH without a stored password.

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use serde_json::json;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use tunnelnest::{
    config::Config,
    control::{Control, router},
    logging::Redactor,
    sharing,
    store::{NoKeyProvider, Profile, Store},
};

const SECRET: &str = "trust-release-secret-42";
const PASSPHRASE: &str = "trust-release-passphrase-42";

fn ssh_args(extra: &[&str]) -> Vec<String> {
    let mut args: Vec<String> = [
        "-mode",
        "ssh",
        "-H",
        "host.example",
        "-P",
        "443",
        "-u",
        "alice",
        "-p",
        SECRET,
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    args.extend(extra.iter().map(|s| s.to_string()));
    args
}

fn ssh_profile(name: &str, session_only: bool) -> Profile {
    Profile {
        name: name.into(),
        mode: "ssh".into(),
        args: ssh_args(&[]),
        session_only,
        ..Default::default()
    }
}

fn db_contains(path: &std::path::Path, needle: &str) -> bool {
    let bytes = std::fs::read(path).unwrap();
    bytes.windows(needle.len()).any(|w| w == needle.as_bytes())
}

#[test]
fn compatibility_is_kept_only_where_a_certificate_is_read() {
    let trust = |link: &str| {
        let args = [
            "-mode",
            "xray",
            "-v2ray-link",
            link,
            "-v2ray-cert-sha256",
            "insecure",
        ];
        let config = Config::parse(&args.map(String::from)).unwrap();
        config.get("v2ray-cert-sha256", "").to_string()
    };
    const ID: &str = "00000000-0000-0000-0000-000000000001";
    assert_eq!(
        trust(&format!("vless://{ID}@a.example:443?security=tls")),
        "insecure"
    );
    // Every new server starts with Compatibility, so these must still save.
    assert_eq!(
        trust(&format!("vless://{ID}@a.example:80?security=none&type=ws")),
        "auto"
    );
    assert_eq!(trust("hysteria2://pw@a.example:443"), "auto");
}

#[test]
fn saved_profiles_without_a_choice_stay_verified() {
    // Backend default when the client sends no certificate mode at all.
    let cfg = Config::parse(&ssh_args(&[])).unwrap();
    assert_eq!(cfg.get("ssh-cert-sha256", "auto"), "auto");
    assert_eq!(cfg.get("v2ray-cert-sha256", "auto"), "auto");
    // An explicit saved `insecure` choice is preserved, never silently
    // rewritten, and is flagged for the UI trust badge.
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("profiles.db");
    let mut store = Store::open_with_key_provider(&path, Box::new(NoKeyProvider)).unwrap();
    let mut legacy = ssh_profile("Legacy", false);
    legacy.args = ssh_args(&["-ssh-cert-sha256", "insecure"]);
    let saved = store.save(legacy).unwrap();
    assert!(saved.insecure, "explicit insecure must stay visible");
    assert!(
        saved
            .args
            .windows(2)
            .any(|w| w == ["-ssh-cert-sha256", "insecure"]),
        "saved profile must not be silently changed"
    );
}

#[tokio::test]
async fn promise_share_import_accepts_exact_ui_payload_and_honours_session_only() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("profiles.db");
    let store = Store::open_with_key_provider(&path, Box::new(NoKeyProvider)).unwrap();
    let token = "a".repeat(64);
    let control = Control::new(
        "127.0.0.1:12345".into(),
        token.clone(),
        false,
        Some(store),
        CancellationToken::new(),
    );
    let app = router(control);
    let code = sharing::encode(ssh_profile("Shared", false), "").unwrap();
    // The exact payload sharing.js sends: { code, password, sessionOnly }.
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/profiles/import-shared")
                .header("host", "127.0.0.1:12345")
                .header("x-tunnel-token", &token)
                .body(Body::from(
                    json!({"code": code, "password": "", "sessionOnly": true}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let saved: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(saved["sessionOnly"], json!(true));
    assert!(
        !db_contains(&path, SECRET),
        "session-only imported secret reached disk"
    );
    // Unknown fields are still rejected (deny_unknown_fields kept).
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/profiles/import-shared")
                .header("host", "127.0.0.1:12345")
                .header("x-tunnel-token", &token)
                .body(Body::from(
                    json!({"code": "TN2.x", "password": "", "sessionOnly": true, "bogus": 1})
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[test]
fn promise_session_only_secret_absent_from_disk_on_every_save_path() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("profiles.db");
    let mut store = Store::open_with_key_provider(&path, Box::new(NoKeyProvider)).unwrap();

    // Create (session-only).
    let saved = store.save(ssh_profile("Session", true)).unwrap();
    assert!(!db_contains(&path, SECRET), "create persisted secret");

    // Edit round-trip: list substitutes in-memory args; saving them back
    // with session_only preserved (the fixed editor checkbox) stays clean.
    let listed = store.list().unwrap()[0].clone();
    assert!(listed.args.iter().any(|a| a == SECRET));
    let mut edit = listed.clone();
    edit.name = "Session renamed".into();
    store.save(edit).unwrap();
    assert!(!db_contains(&path, SECRET), "edit persisted secret");

    // Favorite toggle: column-only update.
    let fav = store.set_favorite(saved.id, true).unwrap();
    assert!(fav.favorite && fav.session_only);
    assert!(!db_contains(&path, SECRET), "favorite persisted secret");
    // In-session copy survives favouriting.
    let listed = store.list().unwrap()[0].clone();
    assert!(!listed.needs_credentials);
    assert!(listed.args.iter().any(|a| a == SECRET));

    // Group change via edit save.
    let mut grouped = listed.clone();
    grouped.group_name = "work".into();
    store.save(grouped).unwrap();
    assert!(!db_contains(&path, SECRET), "group edit persisted secret");

    // Latency measurement save: column-only.
    store
        .record_latency(saved.id, Some(50), "2026-12-15T00:00:00Z")
        .unwrap();
    assert!(!db_contains(&path, SECRET), "latency save persisted secret");

    // Share import + bulk-style import (store.import) session-only.
    let imported = store.import(ssh_profile("Imported", true)).unwrap();
    assert!(imported.session_only);
    assert!(!db_contains(&path, SECRET), "import persisted secret");

    // After reopen, both session-only profiles ask for credentials again.
    drop(store);
    let store = Store::open_with_key_provider(&path, Box::new(NoKeyProvider)).unwrap();
    for p in store.list().unwrap() {
        assert!(p.session_only && p.needs_credentials, "{}", p.name);
        assert!(!p.args.iter().any(|a| a == SECRET));
    }
}

#[test]
fn promise_favorite_on_credentialless_session_only_keeps_session_copy() {
    // H1: after restart a session-only profile has stripped args; the old
    // favorite round-trip saved those stripped args (destroying the
    // session copy / erroring). Column-only update must not touch args.
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("profiles.db");
    let id = {
        let mut store = Store::open_with_key_provider(&path, Box::new(NoKeyProvider)).unwrap();
        store.save(ssh_profile("Session", true)).unwrap().id
    };
    let mut store = Store::open_with_key_provider(&path, Box::new(NoKeyProvider)).unwrap();
    let fav = store.set_favorite(id, true).unwrap();
    assert!(fav.favorite);
    assert!(fav.needs_credentials, "still asks for credentials");
    assert!(!db_contains(&path, SECRET));
}

#[test]
fn promise_redactor_covers_ssh_key_passphrase_and_key_material() {
    let cfg = Config::parse(&ssh_args(&[
        "-ssh-key-file",
        "/tmp/id_test",
        "-ssh-key-passphrase",
        PASSPHRASE,
    ]))
    .unwrap();
    let redactor = Redactor::for_config(&cfg);
    let cleaned = redactor.clean(&format!(
        "decode failed with {PASSPHRASE}\npassphrase={PASSPHRASE}\n{{\"sshKeyPassphrase\":\"{PASSPHRASE}\"}}"
    ));
    assert!(
        !cleaned.contains(PASSPHRASE),
        "passphrase leaked: {cleaned}"
    );
    // Pattern-only redactor (diagnostics export) covers fields + key blocks.
    let exported = Redactor::default().clean(
        "ssh-key-passphrase: hunter2value\n-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----\nnormal line",
    );
    assert!(!exported.contains("hunter2value"));
    assert!(!exported.contains("b3BlbnNzaC1rZXktdjEAAAAA"));
    assert!(exported.contains("normal line"));
}

#[test]
fn promise_key_only_ssh_saves_without_stored_password() {
    // Backend validation: key file present, password empty -> valid.
    let mut args = ssh_args(&["-ssh-key-file", "/tmp/id_test"]);
    let pos = args.iter().position(|a| a == SECRET).unwrap();
    args[pos] = String::new();
    Config::parse(&args).expect("key-only SSH must validate");
    // Neither password nor key -> still refused.
    let mut no_auth = ssh_args(&[]);
    let pos = no_auth.iter().position(|a| a == SECRET).unwrap();
    no_auth[pos] = String::new();
    assert!(Config::parse(&no_auth).is_err());
    // And it saves as a profile.
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("profiles.db");
    let mut store = Store::open_with_key_provider(&path, Box::new(NoKeyProvider)).unwrap();
    let profile = Profile {
        name: "KeyOnly".into(),
        mode: "ssh".into(),
        args,
        ..Default::default()
    };
    let saved = store.save(profile).unwrap();
    assert!(saved.args.iter().any(|a| a == "/tmp/id_test"));
}

#[tokio::test]
async fn promise_known_hosts_checked_before_tofu() {
    use russh::{client::Handler, keys::PublicKeyOrCertificate};
    use std::sync::{Arc, Mutex};
    use tunnelnest::transport::HostVerifier;

    let presented =
        russh::keys::PrivateKey::random(&mut rand_10::rng(), russh::keys::Algorithm::Ed25519)
            .unwrap();
    let recorded =
        russh::keys::PrivateKey::random(&mut rand_10::rng(), russh::keys::Algorithm::Ed25519)
            .unwrap();
    let presented_key = PublicKeyOrCertificate::from(presented.public_key().clone());
    let temp = tempfile::tempdir().unwrap();
    let known_hosts = temp.path().join("known_hosts");
    let verifier = |tofu: bool| HostVerifier {
        host: "host.example".into(),
        port: 443,
        fingerprint: String::new(),
        known_hosts: known_hosts.to_string_lossy().into(),
        tofu,
        first: Arc::new(Mutex::new(None)),
        report: None,
        remembered: false,
        host_key_seen: Arc::new(std::sync::atomic::AtomicBool::new(false)),
    };

    // Changed key in known_hosts: refused even with TOFU on.
    std::fs::write(
        &known_hosts,
        format!(
            "[host.example]:443 {}\n",
            recorded.public_key().to_openssh().unwrap()
        ),
    )
    .unwrap();
    let mut h = verifier(true);
    assert!(
        h.check_server_key(&presented_key).await.is_err(),
        "TOFU must not bypass a changed known_hosts key"
    );

    // Matching known_hosts entry verifies without TOFU.
    std::fs::write(
        &known_hosts,
        format!(
            "[host.example]:443 {}\n",
            presented.public_key().to_openssh().unwrap()
        ),
    )
    .unwrap();
    let mut h = verifier(false);
    assert!(h.check_server_key(&presented_key).await.unwrap());

    // Unknown host: TOFU still applies; without TOFU it is refused.
    std::fs::write(&known_hosts, "").unwrap();
    let mut h = verifier(true);
    assert!(h.check_server_key(&presented_key).await.unwrap());
    let mut h = verifier(false);
    assert!(h.check_server_key(&presented_key).await.is_err());
}
