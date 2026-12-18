//! TUN ownership state and orphan recovery (roadmap L-2).
//!
//! Long-lived cores spawn with `kill_on_drop(false)`, so an app/helper crash
//! or `kill -9` can orphan sing-box with routes installed: fail-closed-ish
//! but unowned and undiagnosable, later surfacing as a permanent "subnet
//! overlaps interface" error. To make that recoverable, starting the TUN
//! core records an ownership file (interface addresses, core PID, parent
//! PID, profile label, timestamp) beside the profiles database, and clean
//! teardown removes it. At session start the file is inspected:
//!
//! - core dead -> stale state, clear it;
//! - parent (another TunnelNest instance) alive -> warn, never touch it;
//! - parent dead, core alive, executable is sing-box -> reclaim: terminate
//!   the orphan and clear the state;
//! - parent dead, core alive, identity uncertain -> warn and surface in
//!   status, never kill. Reclaim must never kill another VPN's process:
//!   PID reuse is exactly the uncertain case, so the executable name must
//!   match sing-box before any signal is sent.

use anyhow::Result;
use serde::Deserialize;
use serde::Serialize;
use std::path::Path;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TunOwnership {
    pub interface: Option<String>,
    pub addresses: Vec<String>,
    pub core_pid: u32,
    pub parent_pid: u32,
    /// Profile label available at TUN start (mode; the profile name is not
    /// threaded into the connection layer).
    pub profile: String,
    pub core_executable: String,
    pub started_at: String,
}

/// Ownership file beside the profiles DB (`TunnelNestRust/` config dir).
pub fn ownership_path() -> Option<PathBuf> {
    dirs::config_dir().map(|dir| dir.join("TunnelNestRust/tun-ownership.json"))
}

pub fn write_ownership(path: &Path, state: &TunOwnership) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let text = serde_json::to_string_pretty(state)?;
    // Write-then-rename so a crash mid-write cannot leave a torn file that
    // later parses as a different owner.
    let temporary = path.with_extension("json.tmp");
    std::fs::write(&temporary, text)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&temporary, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&temporary, path)?;
    Ok(())
}

pub fn read_ownership(path: &Path) -> Option<TunOwnership> {
    let text = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&text).ok()
}

pub fn clear_ownership(path: &Path) {
    let _ = std::fs::remove_file(path);
}

/// What to do with a recorded ownership state at startup. Pure decision
/// function; process inspection is injected so the matrix is unit-testable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrphanDecision {
    /// Core is gone; just delete the stale file.
    ClearStale,
    /// Orphaned sing-box confirmed; terminate it and clear the state.
    Reclaim,
    /// Something is alive but ownership/identity is uncertain; warn only.
    Warn,
}

pub fn decide(
    state: &TunOwnership,
    self_pid: u32,
    parent_alive: bool,
    core_alive: bool,
    core_executable_matches: bool,
) -> OrphanDecision {
    if !core_alive {
        return OrphanDecision::ClearStale;
    }
    // Parent is us: a previous session in this process left the core behind
    // (or state was not cleared). We own it; reclaim if identity matches.
    // Parent is another live process: that instance owns the TUN.
    if state.parent_pid != self_pid && parent_alive {
        return OrphanDecision::Warn;
    }
    if core_executable_matches {
        OrphanDecision::Reclaim
    } else {
        OrphanDecision::Warn
    }
}

pub fn process_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(unix)]
    {
        // Signal 0 probes existence; EPERM also means the process exists
        // (owned by another user — e.g. the elevated helper's core seen
        // from the unprivileged app).
        let result = unsafe { libc::kill(pid as i32, 0) };
        result == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }
    #[cfg(windows)]
    {
        executable_name(pid).is_some()
    }
    #[cfg(not(any(unix, windows)))]
    {
        false
    }
}

/// Best-effort executable file name for a PID, lowercased. `None` when it
/// cannot be determined — callers must treat that as uncertain identity.
pub fn executable_name(pid: u32) -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        let path = std::fs::read_link(format!("/proc/{pid}/exe")).ok()?;
        path.file_name()
            .map(|name| name.to_string_lossy().to_ascii_lowercase())
    }
    #[cfg(target_os = "macos")]
    {
        let output = std::process::Command::new("/bin/ps")
            .args(["-p", &pid.to_string(), "-o", "comm="])
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&output.stdout);
        let name = Path::new(text.trim()).file_name()?;
        return Some(name.to_string_lossy().to_ascii_lowercase());
    }
    #[cfg(windows)]
    {
        let output = std::process::Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/FO", "CSV", "/NH"])
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&output.stdout);
        let first = text.lines().next()?;
        let name = first.trim().trim_start_matches('"').split('"').next()?;
        if name.is_empty() || name.to_ascii_lowercase().contains("no tasks") {
            return None;
        }
        return Some(name.to_ascii_lowercase());
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = pid;
        None
    }
}

pub fn is_sing_box_executable(name: Option<&str>) -> bool {
    matches!(name, Some("sing-box") | Some("sing-box.exe"))
}

fn terminate(pid: u32) {
    #[cfg(unix)]
    unsafe {
        libc::kill(pid as i32, libc::SIGTERM);
    }
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/T"])
            .output();
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = pid;
    }
}

/// Startup sweep. Returns a human-readable warning to surface in status when
/// an orphan could not be safely reclaimed. Never kills a process whose
/// identity is uncertain.
pub async fn sweep_orphan_tun(report: &super::status::Reporter) -> Option<String> {
    let path = ownership_path()?;
    sweep_orphan_tun_at(&path, report).await
}

pub(super) async fn sweep_orphan_tun_at(
    path: &Path,
    report: &super::status::Reporter,
) -> Option<String> {
    let state = read_ownership(path)?;
    let self_pid = std::process::id();
    // Our own live session wrote this (same process, core running): the
    // orchestrator only sweeps before the first attempt, so this means a
    // previous session in this process; decide() handles it as reclaimable.
    let parent_alive = state.parent_pid != self_pid && process_alive(state.parent_pid);
    let core_alive = process_alive(state.core_pid);
    let matches = is_sing_box_executable(executable_name(state.core_pid).as_deref());
    match decide(&state, self_pid, parent_alive, core_alive, matches) {
        OrphanDecision::ClearStale => {
            clear_ownership(path);
            report.event(
                "INFO",
                "TUN",
                "Cleared stale TUN ownership state (recorded core is no longer running)",
            );
            None
        }
        OrphanDecision::Reclaim => {
            report.event(
                "WARN",
                "TUN",
                format!(
                    "Reclaiming orphaned sing-box TUN core (PID {}) left by a previous TunnelNest process; terminating it to remove stale routes",
                    state.core_pid
                ),
            );
            terminate(state.core_pid);
            // Bounded wait for exit + interface removal (tun_present wires
            // the previously dead network check into recovery).
            let mut gone = false;
            for _ in 0..30 {
                if !process_alive(state.core_pid) {
                    gone = true;
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            if gone {
                clear_ownership(path);
                match crate::network::tun_present().await {
                    Ok(false) => report.event(
                        "INFO",
                        "TUN",
                        "Orphaned TUN core terminated and its interface is gone",
                    ),
                    Ok(true) => report.event(
                        "WARN",
                        "TUN",
                        "Orphaned TUN core terminated but a TUN interface with TunnelNest addresses is still present; inspect adapters/routes before connecting",
                    ),
                    Err(_) => {}
                }
                None
            } else {
                let warning = format!(
                    "Orphaned sing-box TUN core (PID {}) did not exit after SIGTERM; disconnect/restart may be required to clear stale routes",
                    state.core_pid
                );
                report.event("WARN", "TUN", &warning);
                Some(warning)
            }
        }
        OrphanDecision::Warn => {
            let warning = if parent_alive {
                format!(
                    "Another TunnelNest process (PID {}) appears to own the TUN core (PID {}); not touching it. Disconnect there first if this is unexpected.",
                    state.parent_pid, state.core_pid
                )
            } else {
                format!(
                    "A process (PID {}) recorded as a previous TUN core is still running but its identity could not be confirmed as sing-box; not terminating it. If stale TunnelNest routes remain, inspect adapters/routes manually.",
                    state.core_pid
                )
            };
            report.event("WARN", "TUN", &warning);
            Some(warning)
        }
    }
}

/// Records ownership for a just-started TUN core. Best-effort: failure to
/// write must not break the connection, but is logged.
pub(super) fn record_tun_started(
    report: &super::status::Reporter,
    core_pid: Option<u32>,
    addresses: &[std::net::IpAddr],
    profile: &str,
) {
    let (Some(path), Some(core_pid)) = (ownership_path(), core_pid) else {
        return;
    };
    let state = TunOwnership {
        interface: None,
        addresses: addresses.iter().map(|ip| ip.to_string()).collect(),
        core_pid,
        parent_pid: std::process::id(),
        profile: profile.to_string(),
        core_executable: "sing-box".into(),
        started_at: chrono::Utc::now().to_rfc3339(),
    };
    if let Err(error) = write_ownership(&path, &state) {
        report.event(
            "WARN",
            "TUN",
            format!("Could not record TUN ownership state for orphan recovery: {error}"),
        );
    }
}

pub(super) fn record_tun_stopped() {
    if let Some(path) = ownership_path() {
        clear_ownership(&path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn state(parent_pid: u32, core_pid: u32) -> TunOwnership {
        TunOwnership {
            interface: Some("utun9".into()),
            addresses: vec!["172.30.111.1".into(), "fdfe:dcba:9876::1".into()],
            core_pid,
            parent_pid,
            profile: "ssh".into(),
            core_executable: "sing-box".into(),
            started_at: "2026-12-15T00:00:00Z".into(),
        }
    }
    #[test]
    fn ownership_state_round_trips() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tun-ownership.json");
        let original = state(111, 222);
        write_ownership(&path, &original).unwrap();
        assert_eq!(read_ownership(&path), Some(original));
        clear_ownership(&path);
        assert_eq!(read_ownership(&path), None);
        // Torn/corrupt state is ignored, never acted on.
        std::fs::write(&path, "{torn").unwrap();
        assert_eq!(read_ownership(&path), None);
    }
    #[test]
    fn decision_matrix_never_kills_on_uncertainty() {
        let s = state(111, 222);
        // Core dead: stale regardless of parent.
        assert_eq!(
            decide(&s, 999, true, false, true),
            OrphanDecision::ClearStale
        );
        assert_eq!(
            decide(&s, 999, false, false, false),
            OrphanDecision::ClearStale
        );
        // Parent alive (another instance): warn, never reclaim.
        assert_eq!(decide(&s, 999, true, true, true), OrphanDecision::Warn);
        // Parent dead + confirmed sing-box: reclaim.
        assert_eq!(decide(&s, 999, false, true, true), OrphanDecision::Reclaim);
        // Parent dead + identity uncertain (PID reuse): warn, never kill.
        assert_eq!(decide(&s, 999, false, true, false), OrphanDecision::Warn);
        // Previous session in this process: reclaim when confirmed.
        let own = state(999, 222);
        assert_eq!(
            decide(&own, 999, false, true, true),
            OrphanDecision::Reclaim
        );
        assert_eq!(decide(&own, 999, false, true, false), OrphanDecision::Warn);
    }
    #[test]
    fn sing_box_name_matching_is_exact() {
        assert!(is_sing_box_executable(Some("sing-box")));
        assert!(is_sing_box_executable(Some("sing-box.exe")));
        assert!(!is_sing_box_executable(Some("sing-box-helper")));
        assert!(!is_sing_box_executable(Some("openvpn")));
        assert!(!is_sing_box_executable(None));
    }
}
