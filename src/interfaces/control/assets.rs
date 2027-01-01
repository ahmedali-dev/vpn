//! Embedded desktop assets
//!
//! Serves only explicitly registered bundled files; never reads arbitrary filesystem paths.

use axum::body::Body;
use axum::http::StatusCode;
use axum::http::header;
use axum::response::IntoResponse;
use axum::response::Response;

macro_rules! ui_files {
    ($($name:literal),* $(,)?) => {
        &[$(($name, include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/desktop/ui/", $name)))),*]
    };
}

/// Every file of the window. A file that is not listed here is not served.
const FILES: &[(&str, &[u8])] = ui_files![
    "index.html",
    "themes.js",
    "shared/state.js",
    "features/profile-editor.js",
    "features/profile-library.js",
    "features/profile-arguments.js",
    "features/connection.js",
    "features/notifications.js",
    "features/activity.js",
    "features/saved-logs.js",
    "features/sharing.js",
    "features/trust.js",
    "features/dashboard.js",
    "features/support-bundle.js",
    "features/navigation.js",
    "features/updates.js",
    "app.js",
    "dropdowns.js",
    "profile-input.js",
    "profile-options.js",
    "share-qr.js",
    "qr-reader.js",
    "qrcode.js",
    "features/server-check.js",
    "features/server-list.js",
    "features/server-popup.js",
    "features/sni-box.js",
    "features/events.js",
    "features/live-log.js",
    "shared/sni.js",
    "features/log-view.js",
    "features/reconnect-settings.js",
    "features/tunnel-panel.js",
    "features/editor-sections.js",
    "features/command-palette.js",
    "tokens.css",
    "base.css",
    "shell.css",
    "dashboard.css",
    "dialogs.css",
    "tunnelnest-mark.png",
];

fn content_type(name: &str) -> &'static str {
    match name.rsplit('.').next() {
        Some("js") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("png") => "image/png",
        _ => "text/html; charset=utf-8",
    }
}

pub(super) fn asset(path: &str) -> Response {
    let name = match path.trim_start_matches('/') {
        "" => "index.html",
        name => name,
    };
    let Some((_, bytes)) = FILES.iter().find(|(file, _)| *file == name) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    match Response::builder()
        .header(header::CONTENT_TYPE, content_type(name))
        .body(Body::from(*bytes))
    {
        Ok(response) => response,
        Err(_) => Response::new(Body::empty()),
    }
}

#[cfg(test)]
mod tests {
    use super::asset;
    use axum::http::StatusCode;

    /// Regression: orbit.css was referenced by index.html but never registered, so the
    /// shipped app answered 404 for its own stylesheet.
    #[test]
    fn every_asset_referenced_by_index_html_is_served() {
        let html = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/desktop/ui/index.html"
        ));
        let mut checked = 0;
        for attr in ["src=\"", "href=\""] {
            for part in html.split(attr).skip(1) {
                let reference = part.split('"').next().unwrap();
                if reference.is_empty()
                    || reference.starts_with(['#', 'h', 'd'])
                        && (reference.starts_with('#')
                            || reference.starts_with("http")
                            || reference.starts_with("data:"))
                {
                    continue;
                }
                let response = asset(&format!("/{reference}"));
                assert_eq!(
                    response.status(),
                    StatusCode::OK,
                    "{reference} is not served"
                );
                checked += 1;
            }
        }
        assert!(
            checked >= 20,
            "expected to check the page's assets, got {checked}"
        );
    }
}
