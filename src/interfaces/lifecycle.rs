//! Desktop lifecycle helpers: start-at-login and single-instance.
//!
//! Implemented with std only (no extra Tauri plugins) so the pure parts are
//! unit-testable without the desktop feature. Autostart writes the
//! platform's standard per-user login entry pointing at the current
//! executable with `--desktop`; disabling removes exactly that entry.
//! Single-instance holds a loopback TCP listener for the process lifetime:
//! the OS releases it on crash, so there is no stale-lock bricking risk.

use anyhow::{Context, Result};
use std::net::TcpListener;
use std::path::PathBuf;

/// Port held to enforce a single desktop instance. Deliberately obscure;
/// `TUNNEL_SINGLE_INSTANCE_PORT=0` disables enforcement (development).
pub const SINGLE_INSTANCE_PORT: u16 = 47821;

/// Try to become the single desktop instance. Returns the held listener on
/// success, or `None` when another instance already holds it.
pub fn acquire_single_instance() -> Option<TcpListener> {
    let port = std::env::var("TUNNEL_SINGLE_INSTANCE_PORT")
        .ok()
        .and_then(|value| value.parse::<u16>().ok())
        .unwrap_or(SINGLE_INSTANCE_PORT);
    if port == 0 {
        // Enforcement disabled: bind an ephemeral port so callers can treat
        // the return value uniformly.
        return TcpListener::bind(("127.0.0.1", 0)).ok();
    }
    TcpListener::bind(("127.0.0.1", port)).ok()
}

/// Per-user autostart entry location for this platform, if supported.
pub fn autostart_path() -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        dirs::home_dir().map(|home| home.join("Library/LaunchAgents/com.tunnelnest.desktop.plist"))
    }
    #[cfg(target_os = "linux")]
    {
        dirs::config_dir().map(|config| config.join("autostart/tunnelnest.desktop"))
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        None
    }
}

fn xml_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// LaunchAgent plist content (macOS).
pub fn launch_agent_plist(exe: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n<dict>\n\
         \x20 <key>Label</key><string>com.tunnelnest.desktop</string>\n\
         \x20 <key>ProgramArguments</key>\n\
         \x20 <array><string>{}</string><string>--desktop</string></array>\n\
         \x20 <key>RunAtLoad</key><true/>\n\
         </dict>\n</plist>\n",
        xml_escape(exe)
    )
}

/// XDG autostart desktop-entry content (Linux).
pub fn xdg_autostart_entry(exe: &str) -> String {
    // Desktop-entry Exec quoting: wrap in double quotes, escape specials.
    let quoted = exe.replace('\\', "\\\\").replace('"', "\\\"");
    format!(
        "[Desktop Entry]\nType=Application\nName=TunnelNest\n\
         Comment=TunnelNest desktop VPN\nExec=\"{quoted}\" --desktop\n\
         Terminal=false\nX-GNOME-Autostart-enabled=true\n"
    )
}

/// Apply the start-at-login preference. Idempotent; disabling removes only
/// TunnelNest's own entry. Windows uses the HKCU Run key.
pub fn apply_autostart(enabled: bool) -> Result<()> {
    #[cfg(all(target_os = "windows", feature = "desktop"))]
    {
        use winreg::RegKey;
        use winreg::enums::HKEY_CURRENT_USER;
        let (key, _) = RegKey::predef(HKEY_CURRENT_USER)
            .create_subkey(r"Software\Microsoft\Windows\CurrentVersion\Run")
            .context("could not open Windows Run registry key")?;
        if enabled {
            let exe = std::env::current_exe().context("no executable path")?;
            key.set_value("TunnelNest", &format!("\"{}\" --desktop", exe.display()))
                .context("could not write autostart registry value")?;
        } else {
            match key.delete_value("TunnelNest") {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error).context("could not remove autostart value"),
            }
        }
        Ok(())
    }
    #[cfg(not(all(target_os = "windows", feature = "desktop")))]
    {
        let Some(path) = autostart_path() else {
            return Ok(());
        };
        if enabled {
            let exe = std::env::current_exe().context("no executable path")?;
            let exe = exe.to_string_lossy();
            let content = if cfg!(target_os = "macos") {
                launch_agent_plist(&exe)
            } else {
                xdg_autostart_entry(&exe)
            };
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).context("could not create autostart directory")?;
            }
            std::fs::write(&path, content).context("could not write autostart entry")?;
        } else {
            match std::fs::remove_file(&path) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error).context("could not remove autostart entry"),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn autostart_entries_point_at_desktop_mode_and_escape_paths() {
        let plist = launch_agent_plist("/Applications/Tunnel & Nest.app/tunnel");
        assert!(plist.contains("com.tunnelnest.desktop"));
        assert!(plist.contains("Tunnel &amp; Nest.app/tunnel"));
        assert!(plist.contains("<string>--desktop</string>"));
        let entry = xdg_autostart_entry("/home/user/My Apps/tunnel");
        assert!(entry.contains("Exec=\"/home/user/My Apps/tunnel\" --desktop"));
        assert!(entry.contains("Type=Application"));
    }

    #[test]
    fn single_instance_port_is_exclusive() {
        // Use an ephemeral-ish fixed test port via env override is racy in
        // parallel tests; instead bind the real mechanism twice on a
        // manually chosen free port through the same TcpListener approach.
        let first = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = first.local_addr().unwrap().port();
        assert!(TcpListener::bind(("127.0.0.1", port)).is_err());
        drop(first);
        assert!(TcpListener::bind(("127.0.0.1", port)).is_ok());
    }
}
