//! Fail-closed TUN hold across reconnects.
//!
//! In full-device mode the sing-box TUN process and its routes are owned by
//! the orchestrator, not by a single attempt. When an attempt fails with a
//! retryable error, the TUN stays up while the backend (SSH pool or Xray
//! core) is stopped: the SOCKS port then refuses connections and hijacked
//! DNS fails, so applications fail closed instead of leaking onto the
//! physical network during backoff. The TUN is torn down, with the same
//! route-removal verification as before, only on user disconnect, on a
//! permanent error, or when the orchestrator must re-resolve the upstream
//! after a network change (see orchestrator escape hatch).
//!
//! Split-routing "direct" rules and LAN bypass intentionally keep working
//! during the hold; everything routed to the tunnel fails closed.

use super::health::finish_core_logs;
use super::status::Reporter;
use crate::core::CoreProcess;
use anyhow::Result;
use serde_json::json;
use std::net::IpAddr;
use std::time::Duration;
use tokio::task::JoinSet;

pub(super) struct TunHold {
    pub process: CoreProcess,
    pub device_ips: Vec<IpAddr>,
    pub observed_interface: Option<String>,
    /// Upstream route exclusions baked into the running sing-box config.
    /// A reconnect may only reuse the hold with the identical set; a
    /// different set requires teardown and a fresh TUN.
    pub excluded: Vec<String>,
    pub log_jobs: JoinSet<()>,
}

impl TunHold {
    pub fn check_running(&mut self) -> Result<()> {
        self.process.check_running("TUN")
    }

    /// Stops sing-box and verifies the owned interface/routes are removed.
    /// Never deletes another application's routes. Returns Err with the
    /// Cleanup category when removal cannot be verified.
    pub async fn teardown(mut self, r: &Reporter) -> Result<()> {
        let owned_interface = match crate::network::tun_interface_for(&self.device_ips).await {
            Ok(None) => Ok(self.observed_interface.clone()),
            other => other,
        };
        self.process.stop().await;
        finish_core_logs(&mut self.log_jobs, r).await;
        let device_ips = self.device_ips.clone();
        let check = async {
            for _ in 0..10 {
                if crate::network::tun_interface_for(&device_ips)
                    .await?
                    .is_none()
                {
                    if let Ok(Some(interface)) = &owned_interface {
                        if crate::network::tun_routes_present(interface).await? {
                            tokio::time::sleep(Duration::from_millis(100)).await;
                            continue;
                        }
                    } else if owned_interface.is_err() {
                        return Ok(false);
                    }
                    return Ok::<_, anyhow::Error>(true);
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Ok(false)
        };
        let removed = matches!(
            tokio::time::timeout(Duration::from_secs(4), check).await,
            Ok(Ok(true))
        );
        {
            let mut status = r.0.lock().unwrap();
            if !status.recovery.is_object() {
                status.recovery = json!({});
            }
            status.recovery["tunCleanupVerified"] = json!(removed);
            status.recovery["tunHeldFailClosed"] = json!(false);
        }
        r.event(
            if removed { "INFO" } else { "WARN" },
            "CLEANUP",
            if removed {
                "TUN interface and owned route removal verified"
            } else {
                "TUN cleanup could not be verified; inspect remaining adapter/routes before reconnecting"
            },
        );
        if !removed {
            return Err(anyhow::anyhow!(
                "TUN cleanup could not be verified; refusing to install a new set of routes"
            )
            .context(crate::recovery::PermanentFailure::Configuration)
            .context(crate::recovery::FailureCategory::Cleanup));
        }
        Ok(())
    }
}

/// Decision: keep the TUN alive fail-closed after an attempt?
/// Only for a retryable failure while the user has not disconnected.
/// Success (user cancel path), permanent errors and user disconnect all
/// tear the TUN down.
pub(super) fn keep_tun_fail_closed(
    outcome_is_error: bool,
    outcome_is_permanent: bool,
    user_cancelled: bool,
    tun_present: bool,
) -> bool {
    tun_present && outcome_is_error && !outcome_is_permanent && !user_cancelled
}

#[cfg(test)]
mod tests {
    use super::keep_tun_fail_closed;

    #[test]
    fn tun_is_held_only_for_retryable_failures_without_user_disconnect() {
        // Retryable failure, user still connected: hold (fail closed).
        assert!(keep_tun_fail_closed(true, false, false, true));
        // Permanent error: tear down so the user can fix and reconnect.
        assert!(!keep_tun_fail_closed(true, true, false, true));
        // User disconnect: tear down even if the attempt also errored.
        assert!(!keep_tun_fail_closed(true, false, true, true));
        // Clean outcome: tear down.
        assert!(!keep_tun_fail_closed(false, false, false, true));
        // No TUN (proxy mode or TUN never started): nothing to hold.
        assert!(!keep_tun_fail_closed(true, false, false, false));
    }
}
