//! Networking core process service.
//!
//! Validates, launches, monitors and stops owned networking-core processes.

use crate::recovery::PermanentFailure;
use anyhow::{Context, Result};
use serde_json::Value;
use std::io::Write;
use std::path::PathBuf;
use tempfile::NamedTempFile;
use tokio::process::Child;
use tokio::process::Command;

fn core_arguments(
    sing_box: bool,
    v2ray: bool,
    legacy: bool,
) -> (&'static [&'static str], &'static [&'static str]) {
    if sing_box {
        (&["check", "-c"], &["run", "-c"])
    } else if v2ray && legacy {
        (&["-test", "-config"], &["-config"])
    } else if v2ray {
        (&["test", "-c"], &["run", "-c"])
    } else {
        (&["run", "-test", "-config"], &["run", "-config"])
    }
}
pub struct CoreProcess {
    child: Option<Child>,
    _config: Option<NamedTempFile>,
    /// Rule-set file with upstream addresses sing-box lets pass, see `tun`.
    upstreams: Option<NamedTempFile>,
    started: std::time::Instant,
    pid: Option<u32>,
    pub version: String,
}
impl CoreProcess {
    pub async fn start(
        binary: PathBuf,
        config: Option<Value>,
        custom: &str,
        sing_box: bool,
    ) -> Result<Self> {
        // Runtime integrity (F-3): verify before any spawn, including the
        // config-validation probe. A tampered bundled core must never run,
        // elevated or not. Missing manifest/entry is allowed (dev builds /
        // archive-hash packaging manifest) but warned about.
        match super::verify_core_integrity(&binary)? {
            super::CoreIntegrity::Verified => {}
            super::CoreIntegrity::MissingManifest => eprintln!(
                "[WARN] [CORE] No core-manifest.json beside {}; starting without runtime integrity verification",
                binary.file_name().unwrap_or_default().to_string_lossy()
            ),
            super::CoreIntegrity::NoManifestEntry => eprintln!(
                "[WARN] [CORE] core-manifest.json has no SHA-256 entry for {}; starting without runtime integrity verification",
                binary.file_name().unwrap_or_default().to_string_lossy()
            ),
        }
        let file = if let Some(config) = config {
            let mut f = tempfile::Builder::new()
                .prefix("tunnelnest-")
                .suffix(".json")
                .tempfile()?;
            f.write_all(&serde_json::to_vec_pretty(&config)?)?;
            f.flush()?;
            Some(f)
        } else {
            None
        };
        let path = file
            .as_ref()
            .map(|f| f.path())
            .unwrap_or_else(|| std::path::Path::new(custom));
        // Validate configuration before starting a long-lived process. A failed
        // schema check is terminal; a validator timeout is still retryable.
        let is_v2ray = binary
            .file_stem()
            .is_some_and(|s| s.to_string_lossy().eq_ignore_ascii_case("v2ray"));
        let v2ray_legacy = if !sing_box && is_v2ray {
            // First launch can be slow (antivirus scan, cold disk). A failed or slow probe
            // must not abort the connection: assume the modern command set instead.
            match tokio::time::timeout(
                std::time::Duration::from_secs(10),
                Command::new(&binary)
                    .arg("-version")
                    .kill_on_drop(true)
                    .output(),
            )
            .await
            {
                Ok(Ok(version)) => {
                    version.status.success()
                        && String::from_utf8_lossy(&version.stdout).starts_with("V2Ray 4.")
                }
                _ => false,
            }
        } else {
            false
        };
        let (validation, run): (&[&str], &[&str]) =
            core_arguments(sing_box, is_v2ray, v2ray_legacy);
        let mut check = Command::new(&binary);
        check.args(validation);
        let out = tokio::time::timeout(
            std::time::Duration::from_secs(15),
            check.arg(path).kill_on_drop(true).output(),
        )
        .await??;
        if !out.status.success() {
            let details: String = format!(
                "{} {}",
                String::from_utf8_lossy(&out.stderr),
                String::from_utf8_lossy(&out.stdout)
            )
            .chars()
            .take(8192)
            .collect();
            return Err(anyhow::anyhow!(
                "{} config validation failed ({}): {}",
                if sing_box { "TUN" } else { "Core" },
                out.status,
                details
            )
            .context(PermanentFailure::Configuration));
        }
        // Version metadata never includes the executable path or generated config.
        let version = match tokio::time::timeout(
            std::time::Duration::from_secs(3),
            Command::new(&binary)
                .arg(if v2ray_legacy { "-version" } else { "version" })
                .kill_on_drop(true)
                .output(),
        )
        .await
        {
            Ok(Ok(out)) if out.status.success() => String::from_utf8_lossy(&out.stdout)
                .lines()
                .next()
                .unwrap_or("unknown")
                .chars()
                .take(200)
                .collect(),
            _ => "unavailable".into(),
        };
        let mut cmd = Command::new(binary);
        cmd.args(run)
            .arg(path)
            .kill_on_drop(false)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        let child = cmd.spawn()?;
        let pid = child.id();
        Ok(Self {
            child: Some(child),
            _config: file,
            upstreams: None,
            started: std::time::Instant::now(),
            pid,
            version,
        })
    }
    /// Keeps the rule-set file of the running TUN for [`Self::allow_upstreams`].
    pub fn set_upstreams_file(&mut self, file: NamedTempFile) {
        self.upstreams = Some(file);
    }
    /// Lets sing-box pass these upstream addresses from now on. It watches the
    /// file, so the TUN and all other routes stay as they are.
    pub async fn allow_upstreams(&mut self, addresses: &[String]) -> Result<()> {
        let current = self
            .upstreams
            .as_mut()
            .context("this TUN cannot take new upstream addresses")?;
        super::tun::replace_upstreams_file(current, addresses)?;
        // Measured with sing-box 1.14.11: in effect after about 0.1s.
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        Ok(())
    }
    pub fn check_running(&mut self, name: &str) -> Result<()> {
        if let Some(status) = self
            .child
            .as_mut()
            .map(|c| c.try_wait())
            .transpose()?
            .flatten()
        {
            return Err(anyhow::anyhow!(
                "{name} exited: {status}; PID={:?}; uptime={}ms",
                self.pid,
                self.started.elapsed().as_millis()
            )
            // A dead core process (proxy or TUN sing-box) is a Core
            // failure eligible for the bounded core-restart budget.
            // Routing is reserved for readiness/route verification
            // failures where the processes are alive.
            .context(crate::recovery::FailureCategory::Core));
        }
        Ok(())
    }
    /// Exit status string if the child has already exited, else None.
    /// Used to detect a dead held TUN before reusing it: a sing-box that
    /// exited (gracefully or not) owns no routes, so holding it
    /// "fail-closed" is false and reusing it loops forever (live macOS
    /// log 2026-12-15: TUN exited status 0 after 445s, attempts 2-9 all
    /// reused the corpse and failed readiness in 1-4ms).
    pub fn exit_status(&mut self) -> Option<String> {
        match self.child.as_mut()?.try_wait() {
            Ok(Some(status)) => Some(status.to_string()),
            _ => None,
        }
    }
    pub fn is_alive(&mut self) -> bool {
        self.exit_status().is_none()
    }
    pub fn pid(&self) -> Option<u32> {
        self.pid
    }
    pub fn child(&mut self) -> Option<&mut Child> {
        self.child.as_mut()
    }
    pub async fn stop(&mut self) {
        if let Some(child) = self.child.take() {
            stop_child(child).await;
        }
    }
}
/// Asks a core to end. Takes effect at once, without waiting for it.
fn ask_to_stop(child: &mut Child) {
    #[cfg(unix)]
    if let Some(id) = child.id() {
        unsafe {
            libc::kill(id as i32, libc::SIGTERM);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = child.start_kill();
    }
}
async fn stop_child(mut child: Child) {
    ask_to_stop(&mut child);
    wait_for_end(child).await;
}
async fn wait_for_end(mut child: Child) {
    if tokio::time::timeout(std::time::Duration::from_secs(5), child.wait())
        .await
        .is_err()
    {
        let _ = child.start_kill();
        let _ = child.wait().await;
    }
}
impl Drop for CoreProcess {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                // Not inside the task: a runtime that is shutting down never
                // runs it, and the core would stay behind.
                ask_to_stop(&mut child);
                let config = (self._config.take(), self.upstreams.take());
                runtime.spawn(async move {
                    wait_for_end(child).await;
                    drop(config);
                });
            } else {
                let _ = child.start_kill();
            }
        }
    }
}

#[cfg(test)]
mod arguments_tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn a_core_ends_although_the_runtime_is_shutting_down() {
        for _ in 0..20 {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let pid = runtime.block_on(async {
                let child = Command::new("sleep").arg("60").spawn().unwrap();
                let pid = child.id().unwrap() as i32;
                drop(CoreProcess {
                    pid: child.id(),
                    child: Some(child),
                    _config: None,
                    upstreams: None,
                    started: std::time::Instant::now(),
                    version: String::new(),
                });
                pid
            });
            drop(runtime);
            let ended = (0..100).any(|_| {
                std::thread::sleep(std::time::Duration::from_millis(20));
                let mut status = 0;
                let waited = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
                waited != 0
            });
            assert!(ended, "the core is still running");
        }
    }

    #[test]
    fn core_commands_match_xray_singbox_and_both_v2ray_generations() {
        assert_eq!(
            core_arguments(false, false, false).0,
            &["run", "-test", "-config"]
        );
        assert_eq!(core_arguments(true, false, false).0, &["check", "-c"]);
        assert_eq!(core_arguments(false, true, false).0, &["test", "-c"]);
        assert_eq!(core_arguments(false, true, true).1, &["-config"]);
    }
}
