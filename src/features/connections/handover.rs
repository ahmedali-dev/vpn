//! Make-before-break after a physical network change (SSH mode).
//!
//! When the device moves to another network the old TCP connections are
//! usually dead, but nothing else about the tunnel is: the local proxy port,
//! the TUN and its routes stay valid. So a new, fully verified SSH session is
//! opened first and swapped into the running pool. If that fails while the
//! current connection still answers, it is kept and the move is tried again.
//! The normal reconnect runs only when neither works.

use super::status::Reporter;
use crate::config::Config;
use crate::network::NetworkEvent;
use crate::transport::{self, SshPool};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio_util::sync::CancellationToken;

/// Time allowed for the replacement session before the normal reconnect.
const HANDOVER_TIMEOUT: Duration = Duration::from_secs(8);
/// An old session that does not answer within this time is on the dead path.
const OLD_SESSION_CHECK: Duration = Duration::from_secs(3);
/// Waits between moves that failed while the current connection still works.
const RETRY_DELAYS: [Duration; 3] = [
    Duration::from_secs(2),
    Duration::from_secs(4),
    Duration::from_secs(8),
];

/// Everything needed to add a session to the pool of the current attempt.
#[derive(Clone)]
pub(super) struct Handover {
    pub pool: Arc<SshPool>,
    pub config: Config,
    pub pin: Option<String>,
    pub first_key: Arc<Mutex<Option<String>>>,
}

/// Set by the attempt while its pool is connected, empty otherwise.
pub(super) type HandoverSlot = Arc<Mutex<Option<Handover>>>;

/// Reacts to a network event during an attempt. False means the caller must
/// fall back to a full reconnect.
pub(super) async fn respond(
    event: NetworkEvent,
    slot: &HandoverSlot,
    cancel: &CancellationToken,
    r: &Reporter,
) -> bool {
    if event == NetworkEvent::Ipv6Only {
        let state = crate::runtime::lock_poison_tolerant(slot).clone();
        // Still connecting, or not SSH: nothing here to test. The transport
        // uses IPv4, and startup deadlines or health checks judge it.
        let Some(state) = state else {
            return true;
        };
        if state.pool.check_sessions(OLD_SESSION_CHECK).await {
            r.event(
                "INFO",
                "NETWORK",
                "The current connection still answers after the IPv6 change; keeping it",
            );
            return true;
        }
        r.event(
            "WARN",
            "NETWORK",
            "The current connection stopped answering after the IPv6 change",
        );
    }
    hand_over(slot, cancel, r, &RETRY_DELAYS).await
}

/// Moves the running pool to the new network. True when it moved, or when the
/// current connection still works and was kept.
pub(super) async fn hand_over(
    slot: &HandoverSlot,
    cancel: &CancellationToken,
    r: &Reporter,
    retry_delays: &[Duration],
) -> bool {
    let Some(state) = crate::runtime::lock_poison_tolerant(slot).clone() else {
        return false;
    };
    r.event(
        "INFO",
        "RECONNECT",
        "Network changed; opening a new SSH session before giving up the current one",
    );
    let started = std::time::Instant::now();
    let mut delays = retry_delays.iter();
    let session = loop {
        let opened = tokio::select! {
            _ = cancel.cancelled() => return false,
            opened = tokio::time::timeout(
                HANDOVER_TIMEOUT,
                transport::connect_ssh_logged(
                    &state.config,
                    state.pin.as_deref(),
                    state.first_key.clone(),
                    r.clone(),
                ),
            ) => opened,
        };
        match opened {
            Ok(Ok(session)) => break Arc::new(session),
            Ok(Err(error)) => {
                r.event(
                    "WARN",
                    "RECONNECT",
                    format!("Seamless handover failed: {error:#}"),
                );
                // A changed server identity or rejected sign-in must stop
                // the session, not be retried behind a working one.
                if crate::recovery::permanent(&error) {
                    return false;
                }
            }
            Err(_) => r.event("WARN", "RECONNECT", "Seamless handover timed out"),
        }
        if !state.pool.check_sessions(OLD_SESSION_CHECK).await {
            return false;
        }
        let Some(delay) = delays.next() else {
            r.event(
                "WARN",
                "RECONNECT",
                "The current connection still works; keeping it under the normal health checks",
            );
            return true;
        };
        r.event(
            "INFO",
            "RECONNECT",
            format!(
                "The current connection still works; keeping it and trying the move again in {}ms",
                delay.as_millis()
            ),
        );
        tokio::select! {
            _ = cancel.cancelled() => return false,
            _ = tokio::time::sleep(*delay) => {}
        }
    };
    let Some(old) = state.pool.replace_slot(0, session) else {
        return false;
    };
    // The other sessions belong to the old network too: stop preferring them;
    // replenishment then replaces them one at a time.
    for index in 1..state.pool.len() {
        state.pool.mark_suspect(index);
    }
    r.event(
        "INFO",
        "RECONNECT",
        format!(
            "Moved to the new network in {}ms; the proxy port and routes stayed up",
            started.elapsed().as_millis()
        ),
    );
    let cancel = cancel.clone();
    tokio::spawn(async move {
        // Both networks can be up at once (docking a laptop): then existing
        // connections finish on the old session. On a dead path they are
        // closed at once so applications reconnect instead of hanging.
        let alive = tokio::time::timeout(OLD_SESSION_CHECK, old.session.send_ping()).await;
        let grace = if matches!(alive, Ok(Ok(()))) {
            transport::SUSPECT_REPLACEMENT_GRACE
        } else {
            Duration::ZERO
        };
        tokio::select! {
            _ = cancel.cancelled() => old.disconnect_when_idle(Duration::ZERO).await,
            _ = old.disconnect_when_idle(grace) => {}
        }
    });
    true
}
