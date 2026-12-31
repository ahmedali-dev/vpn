//! Embedded desktop assets
//!
//! Serves only explicitly registered bundled files; never reads arbitrary filesystem paths.

use axum::body::Body;
use axum::http::StatusCode;
use axum::http::header;
use axum::response::IntoResponse;
use axum::response::Response;

pub(super) fn asset(path: &str) -> Response {
    let (bytes, mime): (&'static [u8], &str) = match path {
        "/" => (
            include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/desktop/ui/index.html"
            )),
            "text/html; charset=utf-8",
        ),
        "/themes.js" => (
            include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/desktop/ui/themes.js")),
            "text/javascript; charset=utf-8",
        ),
        "/shared/state.js" => (
            include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/desktop/ui/shared/state.js"
            )),
            "text/javascript; charset=utf-8",
        ),
        "/features/profile-editor.js" => (
            include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/desktop/ui/features/profile-editor.js"
            )),
            "text/javascript; charset=utf-8",
        ),
        "/features/profile-library.js" => (
            include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/desktop/ui/features/profile-library.js"
            )),
            "text/javascript; charset=utf-8",
        ),
        "/features/profile-arguments.js" => (
            include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/desktop/ui/features/profile-arguments.js"
            )),
            "text/javascript; charset=utf-8",
        ),
        "/features/connection.js" => (
            include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/desktop/ui/features/connection.js"
            )),
            "text/javascript; charset=utf-8",
        ),
        "/features/notifications.js" => (
            include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/desktop/ui/features/notifications.js"
            )),
            "text/javascript; charset=utf-8",
        ),
        "/features/activity.js" => (
            include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/desktop/ui/features/activity.js"
            )),
            "text/javascript; charset=utf-8",
        ),
        "/features/saved-logs.js" => (
            include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/desktop/ui/features/saved-logs.js"
            )),
            "text/javascript; charset=utf-8",
        ),
        "/features/sharing.js" => (
            include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/desktop/ui/features/sharing.js"
            )),
            "text/javascript; charset=utf-8",
        ),
        "/features/trust.js" => (
            include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/desktop/ui/features/trust.js"
            )),
            "text/javascript; charset=utf-8",
        ),
        "/features/dashboard.js" => (
            include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/desktop/ui/features/dashboard.js"
            )),
            "text/javascript; charset=utf-8",
        ),
        "/features/support-bundle.js" => (
            include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/desktop/ui/features/support-bundle.js"
            )),
            "text/javascript; charset=utf-8",
        ),
        "/features/navigation.js" => (
            include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/desktop/ui/features/navigation.js"
            )),
            "text/javascript; charset=utf-8",
        ),
        "/features/updates.js" => (
            include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/desktop/ui/features/updates.js"
            )),
            "text/javascript; charset=utf-8",
        ),
        "/app.js" => (
            include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/desktop/ui/app.js")),
            "text/javascript; charset=utf-8",
        ),
        "/dropdowns.js" => (
            include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/desktop/ui/dropdowns.js"
            )),
            "text/javascript; charset=utf-8",
        ),
        "/profile-input.js" => (
            include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/desktop/ui/profile-input.js"
            )),
            "text/javascript; charset=utf-8",
        ),
        "/profile-options.js" => (
            include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/desktop/ui/profile-options.js"
            )),
            "text/javascript; charset=utf-8",
        ),
        "/share-qr.js" => (
            include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/desktop/ui/share-qr.js"
            )),
            "text/javascript; charset=utf-8",
        ),
        "/qr-reader.js" => (
            include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/desktop/ui/qr-reader.js"
            )),
            "text/javascript; charset=utf-8",
        ),
        "/qrcode.js" => (
            include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/desktop/ui/qrcode.js")),
            "text/javascript; charset=utf-8",
        ),
        "/features/server-status.js" => (
            include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/desktop/ui/features/server-status.js"
            )),
            "text/javascript; charset=utf-8",
        ),
        "/features/log-view.js" => (
            include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/desktop/ui/features/log-view.js"
            )),
            "text/javascript; charset=utf-8",
        ),
        "/features/reconnect-settings.js" => (
            include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/desktop/ui/features/reconnect-settings.js"
            )),
            "text/javascript; charset=utf-8",
        ),
        "/features/tunnel-panel.js" => (
            include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/desktop/ui/features/tunnel-panel.js"
            )),
            "text/javascript; charset=utf-8",
        ),
        "/features/editor-sections.js" => (
            include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/desktop/ui/features/editor-sections.js"
            )),
            "text/javascript; charset=utf-8",
        ),
        "/features/command-palette.js" => (
            include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/desktop/ui/features/command-palette.js"
            )),
            "text/javascript; charset=utf-8",
        ),
        "/tokens.css" => (
            include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/desktop/ui/tokens.css"
            )),
            "text/css; charset=utf-8",
        ),
        "/base.css" => (
            include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/desktop/ui/base.css")),
            "text/css; charset=utf-8",
        ),
        "/shell.css" => (
            include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/desktop/ui/shell.css")),
            "text/css; charset=utf-8",
        ),
        "/dashboard.css" => (
            include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/desktop/ui/dashboard.css"
            )),
            "text/css; charset=utf-8",
        ),
        "/dialogs.css" => (
            include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/desktop/ui/dialogs.css"
            )),
            "text/css; charset=utf-8",
        ),
        "/tunnelnest-mark.png" => (
            include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/desktop/ui/tunnelnest-mark.png"
            )),
            "image/png",
        ),
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    match Response::builder()
        .header(header::CONTENT_TYPE, mime)
        .body(Body::from(bytes))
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
