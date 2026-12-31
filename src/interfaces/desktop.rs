//! Native desktop interface.
//!
//! Owns the Tauri window, validated IPC, OS authorization and export dialogs.

//! Tauri desktop shell around the Rust engine and embedded interface.
use crate::notifications::{Center, Preferences};
use crate::{
    config::Config,
    control::{self, helper_request, valid_helper},
};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use std::{
    io::Write,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tauri::{
    Manager, PhysicalPosition, PhysicalSize, RunEvent, WebviewUrl, WebviewWindow,
    WebviewWindowBuilder, WindowEvent,
};
#[cfg(not(target_os = "macos"))]
use tauri_plugin_notification::NotificationExt;
use tokio_util::sync::CancellationToken;

struct DesktopState {
    control: url::Url,
    busy: AtomicBool,
}

pub fn app_navigation_allowed(url: &url::Url) -> bool {
    url.username().is_empty()
        && url.password().is_none()
        && url.port().is_none()
        && match url.scheme() {
            "tauri" => url.host_str() == Some("localhost"),
            "http" | "https" => url.host_str() == Some("tauri.localhost"),
            _ => false,
        }
}

fn validate_window(window: &WebviewWindow) -> Result<()> {
    ensure!(
        window.label() == "main" && app_navigation_allowed(&window.url()?),
        "native commands require the bundled main window"
    );
    Ok(())
}

pub async fn request_control(control: &url::Url, path: &str, body: Option<Value>) -> Result<Value> {
    valid_helper(control.as_str())?;
    let get = [
        "status",
        "profiles",
        "profiles/legacy",
        "profiles/last",
        "diagnostics",
        "logs",
        "prefs",
        "settings/log-retention",
        "support-bundle/upload-status",
    ]
    .contains(&path)
        || path.starts_with("support-bundle/file?");
    let post = [
        "start",
        "stop",
        "import",
        "profiles/save",
        "profiles/favorite",
        "profiles/delete",
        "profiles/remember",
        "profiles/clear-legacy",
        "profiles/share",
        "profiles/diagnose",
        "profiles/import-shared",
        "profiles/latency",
        "profiles/benchmark",
        "profiles/benchmark-group",
        "settings/log-retention",
        "settings/reconnect",
        "support-bundle/preview",
        "support-bundle/upload",
        "profiles/bulk-import",
        "profiles/record-result",
        "prefs",
        "logs/read",
        "updates/check",
        "updates/open",
    ]
    .contains(&path);
    ensure!(
        (get && body.is_none()) || (post && body.is_some()),
        "unsupported desktop control request"
    );
    if let Some(body) = &body {
        // Bulk import pastes many links; everything else stays tight.
        let cap = if path == "profiles/bulk-import" {
            262_144
        } else {
            65_536
        };
        ensure!(
            serde_json::to_vec(body)?.len() <= cap,
            "desktop control request too large"
        );
    }
    helper_request(control, path, body).await
}

#[tauri::command]
async fn control_request(
    window: WebviewWindow,
    state: tauri::State<'_, DesktopState>,
    path: String,
    body: Option<Value>,
) -> std::result::Result<Value, String> {
    let result = async {
        validate_window(&window)?;
        let notifications = window.state::<Arc<Center>>();
        if path == "stop" && body.is_some() && notifications.stopping() {
            let app = window.app_handle().clone();
            let center = notifications.inner().clone();
            tauri::async_runtime::spawn(async move {
                crate::notifications::notify_event(
                    &app,
                    &center,
                    crate::notifications::Event::Disconnecting,
                )
                .await;
            });
        }
        if path == "start" {
            notifications
                .intentional_stop
                .store(false, Ordering::SeqCst);
        }
        let autostart_toggle = (path == "prefs")
            .then_some(body.as_ref())
            .flatten()
            .filter(|body| body["key"].as_str() == Some("autostartEnabled"))
            .and_then(|body| body["value"].as_bool());
        let result = request_control(&state.control, &path, body).await;
        if result.is_ok()
            && let Some(enabled) = autostart_toggle
            && let Err(error) = crate::interfaces::lifecycle::apply_autostart(enabled)
        {
            eprintln!("could not apply start-at-login preference: {error:#}");
        }
        if path == "stop" && result.is_err() {
            notifications
                .intentional_stop
                .store(false, Ordering::SeqCst);
        }
        result
    }
    .await;
    result.map_err(|e| e.to_string())
}

#[tauri::command]
async fn connect_full_device(
    window: WebviewWindow,
    state: tauri::State<'_, DesktopState>,
    args: Vec<String>,
) -> std::result::Result<Value, String> {
    let result = async {
        validate_window(&window)?;
        window
            .state::<Arc<Center>>()
            .intentional_stop
            .store(false, Ordering::SeqCst);
        ensure!(
            !state.busy.swap(true, Ordering::SeqCst),
            "Administrator authorization is already in progress"
        );
        let result = connect_privileged(state.control.clone(), json!(args)).await;
        state.busy.store(false, Ordering::SeqCst);
        result
    }
    .await;
    result.map_err(|e| e.to_string())
}

#[tauri::command]
async fn save_shared_profile(
    window: WebviewWindow,
    request: Value,
) -> std::result::Result<Value, String> {
    validate_window(&window).map_err(|e| e.to_string())?;
    // Native dialogs must run on the UI thread; never block Tauri's async worker.
    let (sender, receiver) = tokio::sync::oneshot::channel();
    window
        .run_on_main_thread(move || {
            let result = save_share_file(request).map_err(|e| e.to_string());
            let _ = sender.send(result);
        })
        .map_err(|e| e.to_string())?;
    receiver.await.map_err(|e| e.to_string())?
}

#[tauri::command]
async fn notification_preferences(
    window: WebviewWindow,
    center: tauri::State<'_, Arc<Center>>,
    settings: Option<Preferences>,
) -> std::result::Result<Value, String> {
    validate_window(&window).map_err(|e| e.to_string())?;
    if let Some(settings) = settings {
        if settings.enabled {
            prepare_notifications(window.app_handle()).map_err(|_| "Could not register desktop notifications. Check app configuration and user permissions.".to_string())?;
            #[cfg(target_os = "macos")]
            crate::macos_notifications::request_permission()
                .await
                .map_err(|e| e.to_string())?;
            #[cfg(not(target_os = "macos"))]
            window
                .app_handle()
                .notification()
                .request_permission()
                .map_err(|e| e.to_string())?;
        }
        let center = center.inner().clone();
        tauri::async_runtime::spawn_blocking(move || center.save(settings))
            .await
            .map_err(|e| e.to_string())?
            .map_err(|_| "Notification settings could not be saved.".to_string())?;
    }
    let report = center.snapshot();
    #[cfg(target_os = "macos")]
    let report = {
        let mut report = report;
        match crate::macos_notifications::authorization(false).await {
            Ok(state) => report["systemAuthorization"] = json!(state),
            Err(error) => {
                report["systemAuthorization"] = json!("unavailable");
                report["systemIssue"] = json!(error.to_string());
            }
        }
        report
    };
    Ok(report)
}

#[tauri::command]
async fn test_notification(
    window: WebviewWindow,
    center: tauri::State<'_, Arc<Center>>,
) -> std::result::Result<Value, String> {
    validate_window(&window).map_err(|e| e.to_string())?;
    if !center.preferences().enabled {
        return Err("Enable and save notifications first.".into());
    }
    prepare_notifications(window.app_handle())
        .map_err(|_| "Could not register desktop notifications.".to_string())?;
    #[cfg(target_os = "macos")]
    crate::macos_notifications::request_permission()
        .await
        .map_err(|e| e.to_string())?;
    if let Err(error) = crate::notifications::send(
        window.app_handle(),
        "TunnelNest notification test",
        "Native notifications are working if you can see this message.",
    )
    .await
    {
        center.delivery_failed();
        return Err(error.to_string());
    }
    Ok(json!({"submitted":true}))
}

fn prepare_notifications(app: &tauri::AppHandle) -> Result<()> {
    #[cfg(windows)]
    {
        use winreg::{RegKey, enums::HKEY_CURRENT_USER};
        let icon = crate::store::Store::default_path()?.with_file_name("notification-icon.png");
        std::fs::create_dir_all(
            icon.parent()
                .context("notification icon directory unavailable")?,
        )?;
        std::fs::write(
            &icon,
            include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/desktop/assets/tunnelnest.png"
            )),
        )?;
        let (key, _) = RegKey::predef(HKEY_CURRENT_USER).create_subkey(format!(
            r"Software\Classes\AppUserModelId\{}",
            app.config().identifier
        ))?;
        key.set_value("DisplayName", &"TunnelNest Rust")?;
        key.set_value("IconUri", &icon.to_string_lossy().as_ref())?;
        key.set_value("IconBackgroundColor", &"0")?;
    }
    #[cfg(not(windows))]
    let _ = app;
    Ok(())
}

/// Window geometry persisted next to the profile database so the
/// desktop window reopens where the user left it. Plain JSON numbers
/// only; anything out of range is ignored.
fn window_state_path() -> Option<std::path::PathBuf> {
    crate::store::Store::default_path()
        .ok()
        .map(|path| path.with_file_name("window-state.json"))
}
/// The smallest window the layout supports. Tiling window managers ignore a
/// larger minimum, and the page is then cut off instead of adapting.
const MIN_WINDOW: (u32, u32) = (360, 480);
fn load_window_state(path: &std::path::Path) -> Option<(i32, i32, u32, u32)> {
    let value: Value = serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()?;
    let x = value["x"].as_i64()?;
    let y = value["y"].as_i64()?;
    let width = value["width"].as_u64()?;
    let height = value["height"].as_u64()?;
    if !(-10_000..=10_000).contains(&x)
        || !(-10_000..=10_000).contains(&y)
        || !(u64::from(MIN_WINDOW.0)..=10_000).contains(&width)
        || !(u64::from(MIN_WINDOW.1)..=10_000).contains(&height)
    {
        return None;
    }
    Some((x as i32, y as i32, width as u32, height as u32))
}
fn save_window_state(window: &tauri::Window, path: &std::path::Path) {
    let (Ok(size), Ok(position)) = (window.inner_size(), window.outer_position()) else {
        return;
    };
    if size.width < MIN_WINDOW.0 || size.height < MIN_WINDOW.1 {
        return;
    }
    let text = json!({
        "x": position.x, "y": position.y,
        "width": size.width, "height": size.height,
    })
    .to_string();
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    if let Ok(mut file) = options.open(path) {
        let _ = file.write_all(text.as_bytes());
    }
}
fn show_main_window(app: &tauri::AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}
/// What the tray shows, derived from the control service's status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TrayState {
    Off,
    Working,
    On,
    Problem,
}
impl TrayState {
    fn from_status(status: &Value) -> Self {
        match (
            status["state"].as_str().unwrap_or(""),
            status["health"]["state"].as_str().unwrap_or(""),
        ) {
            ("connected", "healthy") => Self::On,
            ("connected", "unverified")
            | ("connecting" | "verifying" | "reconnecting" | "stopping", _) => Self::Working,
            ("connected" | "error", _) => Self::Problem,
            _ => Self::Off,
        }
    }
    fn text(self) -> &'static str {
        match self {
            Self::Off => "Disconnected",
            Self::Working => "Connecting…",
            Self::On => "Connected",
            Self::Problem => "Needs attention",
        }
    }
    fn dot(self) -> Option<[u8; 3]> {
        match self {
            Self::Off => None,
            Self::Working => Some([245, 158, 11]),
            Self::On => Some([34, 197, 94]),
            Self::Problem => Some([239, 68, 68]),
        }
    }
}
/// The app icon with a status dot in the lower right corner. The tooltip and
/// first menu line carry the same information as text.
fn status_icon(rgba: &[u8], width: u32, height: u32, state: TrayState) -> Vec<u8> {
    let mut pixels = rgba.to_vec();
    let Some(colour) = state.dot() else {
        return pixels;
    };
    let radius = width.min(height) as i64 * 23 / 100;
    let (cx, cy) = (
        i64::from(width) - radius - 1,
        i64::from(height) - radius - 1,
    );
    for y in 0..i64::from(height) {
        for x in 0..i64::from(width) {
            let distance = (x - cx).pow(2) + (y - cy).pow(2);
            if distance > radius.pow(2) {
                continue;
            }
            // A white ring keeps the dot visible on any panel colour.
            let ring = distance > (radius * 78 / 100).pow(2);
            let [r, g, b] = if ring { [255; 3] } else { colour };
            let at = ((y * i64::from(width) + x) * 4) as usize;
            if let Some(pixel) = pixels.get_mut(at..at + 4) {
                pixel.copy_from_slice(&[r, g, b, 255]);
            }
        }
    }
    pixels
}
/// The profiles offered in the tray: the most recently used ones.
fn tray_profiles(profiles: &Value) -> Vec<(i64, String)> {
    let mut usable: Vec<&Value> = profiles
        .as_array()
        .into_iter()
        .flatten()
        .filter(|p| p["locked"] != true && p["needsCredentials"] != true)
        .collect();
    usable.sort_by_key(|p| std::cmp::Reverse(p["lastSuccessAt"].as_str().unwrap_or("").to_owned()));
    usable
        .iter()
        .filter_map(|p| Some((p["id"].as_i64()?, p["name"].as_str()?.to_owned())))
        .take(5)
        .collect()
}
const TRAY_ID: &str = "tunnelnest";
/// Tray actions run in the window's own code, so they follow the same rules
/// (administrator prompt, trust checks, messages) as the buttons there.
fn tray_action(app: &tauri::AppHandle, script: &str) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.eval(script);
    }
}
fn tray_menu(
    app: &tauri::AppHandle,
    state: TrayState,
    profiles: &[(i64, String)],
) -> tauri::Result<tauri::menu::Menu<tauri::Wry>> {
    use tauri::menu::{MenuBuilder, MenuItemBuilder, SubmenuBuilder};
    let toggle = if state == TrayState::Off {
        "Connect"
    } else {
        "Disconnect"
    };
    let status = MenuItemBuilder::with_id("status", state.text())
        .enabled(false)
        .build(app)?;
    let mut menu = MenuBuilder::new(app)
        .item(&status)
        .separator()
        .text("toggle", toggle);
    if !profiles.is_empty() {
        let mut recent = SubmenuBuilder::new(app, "Connect to");
        for (id, name) in profiles {
            recent = recent.text(format!("profile:{id}"), name);
        }
        menu = menu.item(&recent.build()?);
    }
    menu.separator()
        .text("show", "Show TunnelNest")
        .text("quit", "Quit TunnelNest")
        .build()
}
/// The names libappindicator-sys tries, in its order.
#[cfg(target_os = "linux")]
const TRAY_LIBRARIES: [&std::ffi::CStr; 4] = [
    c"libayatana-appindicator3.so.1",
    c"libappindicator3.so.1",
    c"libayatana-appindicator3.so",
    c"libappindicator3.so",
];
/// libappindicator-sys panics, ending the whole app, when none of its
/// libraries can be loaded. Minimal systems do not have one, so look first.
#[cfg(target_os = "linux")]
fn any_library_loads(names: &[&std::ffi::CStr]) -> bool {
    names.iter().any(|name| {
        // SAFETY: `name` is a valid C string. A library that loads stays
        // loaded on purpose: the tray uses it for the life of the app.
        !unsafe { libc::dlopen(name.as_ptr(), libc::RTLD_LAZY) }.is_null()
    })
}
/// System tray. Failure is non-fatal: the window and the default close
/// behaviour keep working without a tray.
fn build_tray(
    app: &tauri::AppHandle,
    cancel: CancellationToken,
    quitting: Arc<AtomicBool>,
) -> bool {
    use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
    #[cfg(target_os = "linux")]
    if !any_library_loads(&TRAY_LIBRARIES) {
        eprintln!(
            "TunnelNest: no tray icon, because libayatana-appindicator3 is not installed; the window works as usual"
        );
        return false;
    }
    let Ok(menu) = tray_menu(app, TrayState::Off, &[]) else {
        return false;
    };
    let mut builder = TrayIconBuilder::with_id(TRAY_ID)
        .menu(&menu)
        .tooltip("TunnelNest")
        .show_menu_on_left_click(false)
        .on_menu_event(move |app, event| match event.id.0.as_str() {
            "show" => show_main_window(app),
            "quit" => {
                quitting.store(true, Ordering::SeqCst);
                cancel.cancel();
            }
            "toggle" => tray_action(app, "globalThis.TunnelTray?.toggle()"),
            other => {
                if let Some(id) = other
                    .strip_prefix("profile:")
                    .and_then(|id| id.parse::<i64>().ok())
                {
                    tray_action(app, &format!("globalThis.TunnelTray?.connect({id})"));
                }
            }
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main_window(tray.app_handle());
            }
        });
    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }
    builder.build(app).is_ok()
}
/// Keeps the tray icon, tooltip and menu in step with the connection.
async fn watch_tray(app: tauri::AppHandle, control: url::Url, cancel: CancellationToken) {
    let mut shown = None;
    loop {
        tokio::select! {
            _ = cancel.cancelled() => return,
            _ = tokio::time::sleep(Duration::from_secs(2)) => {}
        }
        let Ok(status) = request_control(&control, "status", None).await else {
            continue;
        };
        let profiles = request_control(&control, "profiles", None)
            .await
            .map(|p| tray_profiles(&p))
            .unwrap_or_default();
        let state = TrayState::from_status(&status);
        let current = Some((state, profiles.clone()));
        if shown == current {
            continue;
        }
        let Some(tray) = app.tray_by_id(TRAY_ID) else {
            return;
        };
        if let Ok(menu) = tray_menu(&app, state, &profiles) {
            let _ = tray.set_menu(Some(menu));
        }
        let _ = tray.set_tooltip(Some(format!("TunnelNest: {}", state.text())));
        if let Some(icon) = app.default_window_icon() {
            let (width, height) = (icon.width(), icon.height());
            let pixels = status_icon(icon.rgba(), width, height, state);
            let _ = tray.set_icon(Some(tauri::image::Image::new_owned(pixels, width, height)));
        }
        shown = current;
    }
}
/// Close policy from backend prefs. Anything unreadable (older backend
/// without /api/prefs included) keeps the historical default:
/// disconnect and quit.
async fn close_policy_is_minimize(control: &url::Url) -> bool {
    let Ok(prefs) = request_control(control, "prefs", None).await else {
        return false;
    };
    let value = prefs["closePolicy"]
        .as_str()
        .or_else(|| prefs["prefs"]["closePolicy"].as_str())
        .unwrap_or("disconnect");
    matches!(value, "minimize" | "hide" | "tray" | "background")
}

pub fn run() -> Result<()> {
    ensure!(
        !crate::runtime::is_admin(),
        "launch the desktop window as your normal user"
    );
    // Single instance: hold the loopback lock port for the whole process.
    // A second launch exits instead of opening a duplicate window/backend.
    let _single_instance = match crate::interfaces::lifecycle::acquire_single_instance() {
        Some(listener) => listener,
        None => {
            eprintln!("TunnelNest is already running; not opening a second window.");
            return Ok(());
        }
    };
    let runtime = tokio::runtime::Runtime::new()?;
    tauri::async_runtime::set(runtime.handle().clone());
    let cancel = CancellationToken::new();
    let finished = Arc::new(AtomicBool::new(false));
    let (sender, ready) = tokio::sync::oneshot::channel();
    let config = Config::parse(&["-ui".into(), "-ui-no-browser".into()])?;
    let server = runtime.spawn(control::serve_with_ready(
        config,
        cancel.clone(),
        Some(sender),
    ));
    let raw = match runtime
        .block_on(async { tokio::time::timeout(Duration::from_secs(30), ready).await })
    {
        Ok(Ok(raw)) => raw,
        other => {
            cancel.cancel();
            bail!("desktop control service did not start: {other:?}")
        }
    };
    let control_url = valid_helper(&raw)?;
    // Start-at-login sync from stored prefs (best-effort; a failure here
    // must not block the app from opening).
    {
        let control = control_url.clone();
        runtime.spawn(async move {
            if let Ok(prefs) = request_control(&control, "prefs", None).await {
                let enabled = prefs["autostartEnabled"].as_bool().unwrap_or(false);
                if let Err(error) = crate::interfaces::lifecycle::apply_autostart(enabled) {
                    eprintln!("could not sync start-at-login preference: {error:#}");
                }
            }
        });
    }
    let close_cancel = cancel.clone();
    let quitting = Arc::new(AtomicBool::new(false));
    let tray_available = Arc::new(AtomicBool::new(false));
    let close_deciding = Arc::new(AtomicBool::new(false));
    let state_path = window_state_path();
    let setup_state_path = state_path.clone();
    let setup_cancel = cancel.clone();
    let setup_quitting = quitting.clone();
    let setup_tray_available = tray_available.clone();
    let close_control = control_url.clone();
    let close_quitting = quitting.clone();
    let close_tray_available = tray_available.clone();
    let close_deciding_flag = close_deciding.clone();
    let notification_center = Arc::new(Center::open(
        crate::store::Store::default_path()?.with_file_name("notifications.json"),
    ));
    let notification_url = control_url.clone();
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_notification::init())
        .manage(notification_center.clone())
        .manage(DesktopState {
            control: control_url.clone(),
            busy: AtomicBool::new(false),
        })
        .invoke_handler(tauri::generate_handler![
            control_request,
            connect_full_device,
            save_shared_profile,
            notification_preferences,
            test_notification
        ])
        .setup(move |app| {
            let center = app.state::<Arc<Center>>();
            if center.preferences().enabled && prepare_notifications(app.handle()).is_err() {
                center.delivery_failed();
            }
            WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()))
                .title(concat!("TunnelNest · v", env!("CARGO_PKG_VERSION")))
                .inner_size(1320., 960.)
                .min_inner_size(MIN_WINDOW.0.into(), MIN_WINDOW.1.into())
                // Let HTML drop zones receive files rather than native path-only events.
                .disable_drag_drop_handler()
                .initialization_script(include_str!(concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/desktop/tauri-bridge.js"
                )))
                .on_navigation(app_navigation_allowed)
                .on_new_window(|_, _| tauri::webview::NewWindowResponse::Deny)
                .build()?;
            if let Some(path) = &setup_state_path
                && let Some((x, y, width, height)) = load_window_state(path)
                && let Some(window) = app.get_webview_window("main")
            {
                let _ = window.set_size(PhysicalSize::new(width, height));
                let _ = window.set_position(PhysicalPosition::new(x, y));
            }
            setup_tray_available.store(
                build_tray(app.handle(), setup_cancel.clone(), setup_quitting.clone()),
                Ordering::SeqCst,
            );
            Ok(())
        })
        .on_window_event(move |window, event| {
            match event {
                WindowEvent::Resized(_) | WindowEvent::Moved(_) | WindowEvent::Focused(false) => {
                    if let Some(path) = &state_path {
                        save_window_state(window, path);
                    }
                }
                WindowEvent::CloseRequested { api, .. } => {
                    api.prevent_close();
                    if let Some(path) = &state_path {
                        save_window_state(window, path);
                    }
                    if close_quitting.load(Ordering::SeqCst) {
                        close_cancel.cancel();
                        return;
                    }
                    if close_deciding_flag.swap(true, Ordering::SeqCst) {
                        return;
                    }
                    let window = window.clone();
                    let control = close_control.clone();
                    let cancel = close_cancel.clone();
                    let tray = close_tray_available.clone();
                    let deciding = close_deciding_flag.clone();
                    tauri::async_runtime::spawn(async move {
                        if close_policy_is_minimize(&control).await {
                            // Opt-in only: keep the connection running.
                            // Hide to tray when present, else minimize
                            // so the window stays reachable.
                            if tray.load(Ordering::SeqCst) {
                                let _ = window.hide();
                            } else {
                                let _ = window.minimize();
                            }
                        } else {
                            cancel.cancel();
                        }
                        deciding.store(false, Ordering::SeqCst);
                    });
                }
                _ => {}
            }
        })
        .build(tauri::generate_context!());
    let app = match app {
        Ok(app) => app,
        Err(error) => {
            cancel.cancel();
            runtime.block_on(async {
                let _ = server.await;
            });
            return Err(error.into());
        }
    };
    let notification_task = runtime.spawn(crate::notifications::watch(
        app.handle().clone(),
        notification_url,
        notification_center,
        cancel.clone(),
    ));
    runtime.spawn(watch_tray(
        app.handle().clone(),
        control_url.clone(),
        cancel.clone(),
    ));
    let handle = app.handle().clone();
    let exited = finished.clone();
    let watcher = runtime.spawn(async move {
        let code = match server.await {
            Ok(Ok(())) => 0,
            error => {
                eprintln!("Desktop control service stopped: {error:?}");
                1
            }
        };
        exited.store(true, Ordering::SeqCst);
        handle.exit(code);
    });
    let signal_cancel = cancel.clone();
    runtime.spawn(async move {
        #[cfg(unix)]
        if let Ok(mut term) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            tokio::select! {_=tokio::signal::ctrl_c()=>(),_=term.recv()=>()}
        }
        #[cfg(not(unix))]
        let _ = tokio::signal::ctrl_c().await;
        signal_cancel.cancel();
    });
    let exit_cancel = cancel.clone();
    app.run(move |_app_handle, event| {
        #[cfg(target_os = "macos")]
        if let RunEvent::Reopen { .. } = event {
            show_main_window(_app_handle);
        }
        if let RunEvent::ExitRequested { api, .. } = event
            && !finished.load(Ordering::SeqCst)
        {
            api.prevent_exit();
            exit_cancel.cancel();
        }
    });
    cancel.cancel();
    runtime.block_on(async {
        let _ = tokio::time::timeout(Duration::from_secs(15), watcher).await;
        let _ = notification_task.await;
    });
    Ok(())
}

pub fn share_file_bytes(request: &Value) -> Result<(String, String, Vec<u8>)> {
    let name = request["name"].as_str().unwrap_or("profile");
    let name: String = name
        .chars()
        .take(80)
        .map(|c| {
            if c.is_control() || "<>:\"/\\|?*".contains(c) {
                '-'
            } else {
                c
            }
        })
        .collect();
    let name = name.trim_end_matches(['.', ' ']);
    let name = if name.is_empty() { "profile" } else { name };
    match request["format"].as_str() {
        Some("profile") => {
            let code = request["code"]
                .as_str()
                .context("missing share code")?
                .trim();
            ensure!(code.len() <= 24576, "share code too large");
            let (prefix, data) = code.split_once('.').context("invalid share code")?;
            ensure!(
                ["TN1", "TN2", "TN2P"].contains(&prefix)
                    && !data.is_empty()
                    && data
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'),
                "invalid share code"
            );
            Ok((
                format!("TunnelNest-{name}.tnprofile"),
                "tnprofile".into(),
                format!("{code}\n").into_bytes(),
            ))
        }
        Some("qr") => {
            let image = request["image"].as_str().context("missing QR image")?;
            ensure!(image.len() <= 2 * 1024 * 1024, "QR image too large");
            let data = STANDARD.decode(
                image
                    .strip_prefix("data:image/png;base64,")
                    .context("invalid PNG data URL")?,
            )?;
            ensure!(
                data.len() <= 1024 * 1024 && data.starts_with(b"\x89PNG\r\n\x1a\n"),
                "invalid PNG image"
            );
            Ok((format!("TunnelNest-{name}-QR.png"), "png".into(), data))
        }
        _ => bail!("unsupported share format"),
    }
}
fn save_share_file(request: Value) -> Result<Value> {
    let (name, extension, data) = share_file_bytes(&request)?;
    let path = rfd::FileDialog::new()
        .set_title("Save shared profile")
        .set_file_name(name)
        .add_filter("TunnelNest share", &[&extension])
        .save_file();
    let Some(path) = path else {
        return Ok(json!({"cancelled":true}));
    };
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = options.open(&path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(&data)?;
    Ok(json!({"cancelled":false,"filename":path.file_name().unwrap_or_default().to_string_lossy()}))
}
#[cfg(target_os = "macos")]
fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\"'\"'"))
}
#[cfg(windows)]
fn ps_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}
async fn connect_privileged(control: url::Url, value: Value) -> Result<Value> {
    let mut args: Vec<String> = serde_json::from_value(value)?;
    let config = Config::parse(&args)?;
    ensure!(
        args.len() <= 128 && config.tun() && !config.boolean("ui"),
        "invalid full-device request"
    );
    for (flag, name) in [("tun-binary", "sing-box"), ("v2ray-binary", "xray")] {
        if !config.flags.contains_key(flag) && (flag == "tun-binary" || config.mode() != "ssh") {
            args.extend([
                format!("-{flag}"),
                crate::core::find_core("", &[name])?
                    .to_string_lossy()
                    .into(),
            ]);
        }
    }
    if config.mode() == "ssh" && !config.flags.contains_key("ssh-known-hosts") {
        args.extend([
            "-ssh-known-hosts".into(),
            dirs::home_dir()
                .context("no home directory")?
                .join(".ssh/known_hosts")
                .to_string_lossy()
                .into(),
        ]);
    }
    let temp = tempfile::tempdir()?;
    let ready = temp.path().join("ready");
    std::fs::File::create(&ready)?;
    let exe = std::env::current_exe()?;
    let exe = exe.to_str().context("invalid executable path")?;
    let path = ready.to_str().context("invalid readiness path")?;
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    let helper_args = [
        "-ui",
        "-ui-helper",
        "-ui-no-browser",
        "-ui-ready-file",
        path,
    ];
    #[cfg(target_os = "macos")]
    let mut launcher = {
        let command = std::iter::once(exe)
            .chain(helper_args)
            .map(shell_quote)
            .collect::<Vec<_>>()
            .join(" ")
            + " </dev/null >/dev/null 2>&1 &";
        tokio::process::Command::new("/usr/bin/osascript")
            .args([
                "-e",
                &format!(
                    "do shell script {} with administrator privileges",
                    serde_json::to_string(&command)?
                ),
            ])
            .spawn()?
    };
    #[cfg(target_os = "linux")]
    let mut launcher = tokio::process::Command::new("pkexec")
        .arg(exe)
        .args(helper_args)
        .spawn()?;
    #[cfg(windows)]
    let mut launcher = {
        let line = format!("-ui -ui-helper -ui-no-browser -ui-ready-file \"{path}\"");
        tokio::process::Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                &format!(
                    "Start-Process -FilePath {} -ArgumentList {} -Verb RunAs -WindowStyle Hidden",
                    ps_quote(exe),
                    ps_quote(&line)
                ),
            ])
            .spawn()?
    };
    let mut helper = None;
    for _ in 0..400 {
        let text = tokio::fs::read_to_string(&ready).await.unwrap_or_default();
        if !text.trim().is_empty() {
            helper = Some(valid_helper(&text)?);
            break;
        }
        if let Some(status) = launcher.try_wait()? {
            ensure!(
                status.success(),
                "administrator authorization was declined or the helper failed"
            );
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let helper = helper.context("timed out waiting for administrator helper")?;
    let result = async {
        helper_request(
            &control,
            "helper/attach",
            Some(json!({"url":helper.as_str()})),
        )
        .await?;
        helper_request(&control, "start", Some(json!({"args":args}))).await
    }
    .await;
    if result.is_err() {
        let _ = helper_request(&helper, "quit", Some(json!({}))).await;
    }
    result
}

#[cfg(test)]
mod tray_tests {
    use super::*;
    #[test]
    fn a_narrow_tiled_window_is_remembered() {
        let path = std::env::temp_dir().join(format!("tn-window-{}.json", std::process::id()));
        let load = |width: u32, height: u32| {
            let state = json!({"x": 0, "y": 0, "width": width, "height": height});
            std::fs::write(&path, state.to_string()).unwrap();
            load_window_state(&path)
        };
        assert_eq!(load(536, 1050), Some((0, 0, 536, 1050)));
        assert_eq!(load(200, 1050), None);
        std::fs::remove_file(&path).unwrap();
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn a_missing_tray_library_is_reported_instead_of_panicking() {
        assert!(!any_library_loads(&[c"libtunnelnest-does-not-exist.so.1"]));
        assert!(any_library_loads(&[
            c"libtunnelnest-does-not-exist.so.1",
            c"libc.so.6"
        ]));
    }
    #[test]
    fn green_requires_a_proven_connection() {
        let state = |state: &str, health: &str| {
            TrayState::from_status(&json!({"state":state,"health":{"state":health}}))
        };
        assert_eq!(state("connected", "healthy"), TrayState::On);
        assert_eq!(state("connected", "unverified"), TrayState::Working);
        assert_eq!(state("connected", "degraded"), TrayState::Problem);
        assert_eq!(state("reconnecting", "degraded"), TrayState::Working);
        assert_eq!(state("disconnected", "disconnected"), TrayState::Off);
    }
    #[test]
    fn status_dot_stays_inside_the_icon() {
        let blank = vec![0u8; 32 * 32 * 4];
        assert_eq!(status_icon(&blank, 32, 32, TrayState::Off), blank);
        let dotted = status_icon(&blank, 32, 32, TrayState::On);
        assert_eq!(dotted.len(), blank.len());
        let corner = (24 * 32 + 24) * 4;
        assert_eq!(dotted[corner..corner + 4], [34, 197, 94, 255]);
        assert_eq!(dotted[..4], [0; 4]);
    }
}
