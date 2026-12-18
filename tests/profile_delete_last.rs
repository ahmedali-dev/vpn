//! Regression tests for two reported bugs:
//! 1. Confirming "Delete" in the dialog did not delete the profile
//!    (the UI threw before sending the request; the API side is covered
//!    here, the UI side in desktop/profile-delete-last.test.cjs).
//! 2. The app did not remember the last used server after closing
//!    (selection was only in webview localStorage and the launch
//!    fallback picked the alphabetically first profile).

use axum::{
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use tunnelnest::control::{Control, router};
use tunnelnest::store::{Profile, Store};

fn profile(name: &str, host: &str) -> Profile {
    Profile {
        name: name.into(),
        mode: "ssh".into(),
        args: [
            "-mode", "ssh", "-H", host, "-P", "443", "-u", "user", "-p", "pass",
        ]
        .map(String::from)
        .to_vec(),
        ..Default::default()
    }
}

#[test]
fn last_profile_survives_reopen_and_is_cleared_by_delete() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("profiles.db");
    let (first, second) = {
        let mut store = Store::open(&path).unwrap();
        let first = store.save(profile("Alpha", "alpha.example")).unwrap();
        let second = store.save(profile("Zulu", "zulu.example")).unwrap();
        assert_eq!(store.last_profile_id().unwrap(), None);
        store.set_last_profile_id(second.id).unwrap();
        // Remembering a profile that does not exist is rejected.
        assert!(store.set_last_profile_id(999_999).is_err());
        (first, second)
    };
    // Simulate closing and relaunching the app: a fresh Store on the
    // same database must still know the last used server, even though
    // it is not the alphabetically first profile.
    let mut store = Store::open(&path).unwrap();
    assert_eq!(store.last_profile_id().unwrap(), Some(second.id));
    // Deleting a different profile keeps the remembered one.
    store.delete(first.id).unwrap();
    assert_eq!(store.last_profile_id().unwrap(), Some(second.id));
    // Deleting the remembered profile clears it instead of leaving a
    // dangling id that would resurrect on the next launch.
    store.delete(second.id).unwrap();
    assert_eq!(store.last_profile_id().unwrap(), None);
    assert!(store.list().unwrap().is_empty());
}

#[tokio::test]
async fn delete_and_remember_endpoints_round_trip() {
    let temp = tempfile::tempdir().unwrap();
    let mut store = Store::open(&temp.path().join("profiles.db")).unwrap();
    let keep = store.save(profile("Keep", "keep.example")).unwrap();
    let drop = store.save(profile("Drop", "drop.example")).unwrap();
    let host = "127.0.0.1:12345";
    let token = "a".repeat(64);
    let control = Control::new(
        host.into(),
        token.clone(),
        false,
        Some(store),
        CancellationToken::new(),
    );
    let call = |method: &str, path: &str, body: String| {
        let control = control.clone();
        let token = token.clone();
        let path = path.to_owned();
        let method = method.to_owned();
        async move {
            let response = router(control)
                .oneshot(
                    Request::builder()
                        .method(method.as_str())
                        .uri(&path)
                        .header("Host", host)
                        .header("X-Tunnel-Token", token)
                        .header("Content-Type", "application/json")
                        .body(Body::from(body))
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = response.status();
            let bytes = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
            (
                status,
                serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
            )
        }
    };

    // Remember the second profile, read it back.
    let (status, _) = call(
        "POST",
        "/api/profiles/remember",
        format!(r#"{{"id":{}}}"#, drop.id),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = call("GET", "/api/profiles/last", String::new()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["id"], drop.id);

    // The delete endpoint actually removes the row (the reported bug
    // was that this request was never sent from the dialog).
    let (status, _) = call(
        "POST",
        "/api/profiles/delete",
        format!(r#"{{"id":{}}}"#, drop.id),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = call("GET", "/api/profiles", String::new()).await;
    assert_eq!(status, StatusCode::OK);
    let names: Vec<&str> = body
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["Keep"]);

    // And the remembered id was cleared with it.
    let (status, body) = call("GET", "/api/profiles/last", String::new()).await;
    assert_eq!(status, StatusCode::OK);
    assert!(body["id"].is_null());

    // Remembering the survivor works; deleting a missing id errors.
    let (status, _) = call(
        "POST",
        "/api/profiles/remember",
        format!(r#"{{"id":{}}}"#, keep.id),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = call(
        "POST",
        "/api/profiles/delete",
        format!(r#"{{"id":{}}}"#, drop.id),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}
