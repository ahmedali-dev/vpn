//! One connection attempt: start, verify, watch, clean up.
//!
//! The steps are the same for every protocol; what differs is behind
//! [`backend::Driver`]. In full-device mode the TUN itself is owned by the
//! orchestrator through [`TunHold`]: a failure that will be retried keeps it
//! alive, so traffic stays blocked instead of leaving the tunnel.

mod backend;
mod probe;
mod readiness;
mod silence;
mod stats;
mod tun_start;
mod verification;

use self::backend::{Backend, Driver, ListenerError};
use self::probe::Probe;
use self::tun_start::{discard_dead_hold, start_tun_core};
use self::verification::BackgroundExit;
use super::handover::{Handover, HandoverSlot};
use super::health::{
    CachedExit, ExitCheckPolicy, exit_check_policy, has_split_policy,
    monitor_connection_with_liveness,
};
use super::pac::pac_server;
use super::status::Reporter;
use super::tun_hold::{TunHold, keep_tun_fail_closed};
use crate::config::Config;
use crate::core::CoreProcess;
use crate::recovery::{FailureCategory, PermanentFailure};
use anyhow::Result;
use serde_json::json;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::task::{JoinHandle, JoinSet};
use tokio_util::sync::CancellationToken;

/// Sentinel: the attempt was cancelled (user disconnect or network change)
/// before completing. Used instead of `return` inside the outcome block so
/// cleanup and the fail-closed TUN decision always run.
#[derive(Debug)]
pub(super) struct AttemptCancelled;
impl std::fmt::Display for AttemptCancelled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "attempt cancelled")
    }
}
impl std::error::Error for AttemptCancelled {}

/// Ending an attempt is a clean stop only when the user asked for it. When the
/// network watcher ended it, the session goes on: that must count as a
/// retryable failure, or the TUN is removed and traffic leaves the tunnel
/// until the reconnect succeeds (live log 2026-12-31).
fn settle_outcome(outcome: Result<()>, ended: bool, by_user: bool) -> Result<()> {
    let stopped = match &outcome {
        Ok(()) => true,
        Err(error) => error.is::<AttemptCancelled>(),
    };
    match (stopped, ended && !by_user) {
        (true, true) => Err(anyhow::Error::new(crate::network::NetworkChanged)),
        (true, false) => Ok(()),
        (false, _) => outcome,
    }
}

/// Extra in-attempt restarts when the Xray/V2Ray core process itself dies
/// during startup. Bounded so a crashing core still surfaces as a failure;
/// the orchestrator additionally grants a small core-restart budget that
/// does not consume the reconnect retry budget.
const CORE_STARTUP_RESTARTS: u32 = 2;

/// Diagnosis for a local listener bind failure. Port-in-use is permanent
/// (retrying cannot free another process's port), so the message must say
/// what to do instead of only naming the symptom.
pub(super) fn bind_failure_message(kind: &str, port: u16, error: &std::io::Error) -> String {
    if error.kind() == std::io::ErrorKind::AddrInUse {
        format!(
            "{kind} port is already occupied (port {port}) by another process (possibly another TunnelNest instance, a VPN client, or a local proxy). Close that process or change the {kind} port in the profile, then reconnect."
        )
    } else {
        format!("could not bind {kind} port {port}: {error}")
    }
}

/// Everything an attempt is given.
pub(super) struct Request<'a> {
    pub config: &'a Config,
    /// Server addresses that must not go through the TUN.
    pub excluded: &'a [String],
    pub pin: Option<&'a str>,
    pub endpoint_key: &'a str,
    /// Ends this attempt: a disconnect or a network change.
    pub cancel: CancellationToken,
    /// Ends the whole session: only the user does this.
    pub user_cancel: CancellationToken,
    pub report: Reporter,
    pub first_key: Arc<Mutex<Option<String>>>,
    pub handover: &'a HandoverSlot,
    /// False when another server takes over after a refused login; the TUN
    /// then stays in place.
    pub refusal_is_final: bool,
}

/// What survives from one attempt to the next.
#[derive(Default)]
pub(super) struct Carried {
    pub tun_hold: Option<TunHold>,
    pub cached_exit: Option<CachedExit>,
    /// How long the last attempt was connected.
    pub connected_for: Duration,
}

/// Settings that decide which tests run, read once.
struct Rules {
    health_timeout: Duration,
    device: crate::tun::Settings,
    device_ips: Vec<IpAddr>,
    split_policy: bool,
    /// Tests over the internet run only when the user asked for them. TLS,
    /// certificate pins and SSH host keys are always checked.
    require_exit_ip: bool,
    compare_exit: bool,
}

impl Rules {
    fn read(c: &Config) -> Result<Self> {
        let device = crate::tun::Settings::from_config(c)?;
        let require_exit_ip = c.require_exit_ip();
        Ok(Self {
            health_timeout: c.health_timeout(),
            device_ips: device.ips(),
            device,
            split_policy: has_split_policy(c)?,
            require_exit_ip,
            compare_exit: require_exit_ip && exit_check_policy(c)? == ExitCheckPolicy::Compare,
        })
    }
}

fn cancelled<T>() -> Result<T> {
    Err(anyhow::Error::new(AttemptCancelled))
}

fn set_check(r: &Reporter, name: &str, value: &str) {
    r.lock().checks[name] = json!(value);
}

type TunTask = JoinHandle<Result<(CoreProcess, JoinSet<()>)>>;

struct Attempt<'a> {
    request: &'a Request<'a>,
    rules: Rules,
    backend: Backend,
    /// Ended together with the attempt.
    jobs: JoinSet<()>,
    listener_error: ListenerError,
    /// A TUN started by this attempt; a held one stays in [`Carried`].
    tun: Option<CoreProcess>,
    tun_log_jobs: JoinSet<()>,
    observed_interface: Arc<Mutex<Option<String>>>,
    background_exit: BackgroundExit,
    exit_from_cache: bool,
    /// The server was proven to work, so the TUN may outlive a failure.
    verified: bool,
    connected_at: Option<Instant>,
}

pub(super) async fn run_once(request: &Request<'_>, carried: &mut Carried) -> Result<()> {
    let rules = Rules::read(request.config)?;
    release_unusable_hold(request, &mut carried.tun_hold).await?;
    let listener = bind_socks(request.config).await?;
    request.report.event(
        "INFO",
        "SOCKS",
        format!(
            "Reserved SOCKS listener 127.0.0.1:{}; connection limit={}",
            request.config.socks_port(),
            request.config.number("max-conns", 2000)?
        ),
    );
    let mut attempt = Attempt {
        request,
        rules,
        backend: Backend::new(request.config.mode()),
        jobs: JoinSet::new(),
        listener_error: ListenerError::default(),
        tun: None,
        tun_log_jobs: JoinSet::new(),
        observed_interface: Arc::new(Mutex::new(
            carried
                .tun_hold
                .as_ref()
                .and_then(|hold| hold.observed_interface.clone()),
        )),
        background_exit: BackgroundExit::default(),
        exit_from_cache: false,
        verified: false,
        connected_at: None,
    };
    attempt.serve_pac().await?;
    let outcome = attempt.run(listener, carried).await;
    let outcome = settle_outcome(
        outcome,
        request.cancel.is_cancelled(),
        request.user_cancel.is_cancelled(),
    );
    attempt.finish(outcome, carried).await
}

/// A held TUN is reused only while it runs and has the same server addresses
/// built into its config.
async fn release_unusable_hold(request: &Request<'_>, hold: &mut Option<TunHold>) -> Result<()> {
    let r = &request.report;
    discard_dead_hold(hold, r).await?;
    let changed = hold
        .as_ref()
        .is_some_and(|hold| !request.config.tun() || hold.excluded != request.excluded);
    if changed && let Some(hold) = hold.take() {
        r.event(
            "WARN",
            "TUN",
            "Upstream route exclusions changed; restarting the held TUN with the new set",
        );
        hold.teardown(r).await?;
    }
    Ok(())
}

async fn bind_socks(c: &Config) -> Result<TcpListener> {
    let port = c.socks_port();
    TcpListener::bind(("127.0.0.1", port))
        .await
        .map_err(|error| {
            let denied = error.kind() == std::io::ErrorKind::PermissionDenied;
            let message = bind_failure_message("SOCKS", port, &error);
            let error = anyhow::Error::new(error).context(message);
            // A port this user may not open is a wrong setting, unlike a
            // permission error on the way to the server.
            if denied {
                error.context(PermanentFailure::Configuration)
            } else {
                error
            }
        })
}

impl Attempt<'_> {
    async fn serve_pac(&mut self) -> Result<()> {
        let c = self.request.config;
        let port = c.number("pac-port", 0)? as u16;
        if port == 0 {
            return Ok(());
        }
        let listener = TcpListener::bind(("127.0.0.1", port))
            .await
            .map_err(|error| {
                let message = bind_failure_message("PAC", port, &error);
                anyhow::Error::new(error).context(message)
            })?;
        self.request.report.event(
            "INFO",
            "PAC",
            format!("Serving PAC on 127.0.0.1:{port}/proxy.pac"),
        );
        self.jobs.spawn(pac_server(
            listener,
            c.socks_port(),
            self.listener_error.clone(),
        ));
        Ok(())
    }

    /// Connects, verifies and watches. Returns when the connection ends.
    async fn run(&mut self, listener: TcpListener, carried: &mut Carried) -> Result<()> {
        let (c, r) = (self.request.config, &self.request.report);
        let kill_switch = c.boolean("pre-tun-kill-switch");
        if c.tun() && kill_switch && carried.tun_hold.is_none() {
            self.start_tun(true).await?;
        }
        self.backend
            .start(self.request, listener, &mut self.jobs, &self.listener_error)
            .await?;
        if self.rules.require_exit_ip {
            r.state("verifying");
        }
        let start_early = c.tun() && !kill_switch && carried.tun_hold.is_none();
        let tun = start_early.then(|| self.start_tun_in_parallel());
        let verified = self.verify_proxy(&mut carried.cached_exit).await;
        // Always joined, so an early error leaves no sing-box behind.
        let joined = match tun {
            Some(task) => self.join_tun(task).await,
            None => Ok(()),
        };
        let expected = verified?;
        joined?;
        r.record_exit_ips(expected.v4, expected.v6);
        if c.tun() {
            self.route_device(&mut carried.tun_hold, expected).await?;
        }
        self.connected();
        self.watch(&mut carried.tun_hold).await
    }

    /// Starts sing-box while the server is being tested. Captured traffic goes
    /// to the local SOCKS port, so it enters the tunnel or is refused.
    fn start_tun_in_parallel(&self) -> TunTask {
        let config = self.request.config.clone();
        let excluded = self.request.excluded.to_vec();
        let device = self.rules.device.clone();
        let report = self.request.report.clone();
        tokio::spawn(async move {
            let mut log_jobs = JoinSet::new();
            let process =
                start_tun_core(&config, &excluded, &device, &report, &mut log_jobs, false).await?;
            Ok((process, log_jobs))
        })
    }

    async fn join_tun(&mut self, task: TunTask) -> Result<()> {
        // When cancelled, the task's own CoreProcess stops a started TUN.
        let joined = tokio::select! {
            _ = self.request.cancel.cancelled() => return cancelled(),
            joined = task => joined,
        };
        let (process, log_jobs) = joined
            .map_err(|error| anyhow::anyhow!("parallel TUN startup task failed: {error}"))??;
        self.tun = Some(process);
        self.tun_log_jobs = log_jobs;
        Ok(())
    }

    fn connected(&mut self) {
        let request = self.request;
        let r = &request.report;
        self.verified = true;
        self.connected_at = Some(Instant::now());
        let pool = self.backend.pool().cloned();
        // An SSH or WireGuard server just answered and accepted our key; any
        // other core has only started. The strict tests ran before this point.
        let answered = pool.is_some() || request.config.mode() == "wireguard";
        r.connected(answered || self.rules.require_exit_ip);
        if let Some(pool) = &pool {
            // From here on a network change moves this pool to the new
            // network instead of ending the attempt.
            *crate::runtime::lock_poison_tolerant(request.handover) = Some(Handover {
                pool: pool.clone(),
                config: request.config.clone(),
                pin: request.pin.map(str::to_owned),
                first_key: request.first_key.clone(),
            });
        }
        if !self.rules.require_exit_ip {
            // Test the tunnel now, in the background: proof for a core, the
            // first delay figure for SSH.
            r.lock().probe_requested.notify_one();
        }
        let (report, cancel) = (r.clone(), request.cancel.clone());
        self.jobs.spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = tokio::time::sleep(Duration::from_secs(60)) => report.heartbeat(
                        pool.as_ref()
                            .map(|pool| (pool.live_count(), pool.target(), pool.load_snapshot())),
                    ),
                }
            }
        });
    }

    /// Watches the running connection until it fails or is ended.
    async fn watch(&mut self, hold: &mut Option<TunHold>) -> Result<()> {
        let r = &self.request.report;
        let pool = self.backend.pool().cloned();
        let probe = Arc::new(Probe::new(self.request, &self.rules, pool.clone()));
        let (backend, tun, listener_error) =
            (&mut self.backend, &mut self.tun, &self.listener_error);
        let alive = || {
            if let Some(message) = crate::runtime::lock_poison_tolerant(listener_error).clone() {
                return Err(anyhow::anyhow!(message).context(FailureCategory::Core));
            }
            if r.core_auth_signals() >= 8 {
                return Err(anyhow::anyhow!(
                    "the core logs repeatedly indicate the server is rejecting the credentials; check the UUID/password in the profile instead of retrying"
                )
                .context(PermanentFailure::Authentication));
            }
            if let Some(process) = tun.as_mut() {
                process.check_running("TUN")?;
            }
            if let Some(hold) = hold.as_mut() {
                hold.check_running()?;
            }
            backend.check_connected()
        };
        // When a check fails while an upload fills the connection, a ping to
        // the least busy session proves that the tunnel is alive. It waits
        // behind the upload, so it needs more than one round trip.
        let upload_liveness = pool.map(|pool| {
            move || {
                let pool = pool.clone();
                async move { pool.ping_first_reply(Duration::from_secs(3)).await }
            }
        });
        monitor_connection_with_liveness(
            self.request.cancel.clone(),
            r.clone(),
            alive,
            || probe.clone().run(),
            Duration::from_secs(1),
            crate::recovery::HEALTHY_PROBE_INTERVAL,
            upload_liveness,
        )
        .await
    }

    /// Cleans up and decides what happens to the TUN.
    async fn finish(mut self, outcome: Result<()>, carried: &mut Carried) -> Result<()> {
        *crate::runtime::lock_poison_tolerant(self.request.handover) = None;
        carried.connected_for = self.connected_at.map(|at| at.elapsed()).unwrap_or_default();
        match *crate::runtime::lock_poison_tolerant(&self.background_exit) {
            Some(true) => {
                if let Some(cached) = carried.cached_exit.as_mut() {
                    cached.verified_at = Instant::now();
                }
            }
            Some(false) => carried.cached_exit = None,
            None => {}
        }
        if self.keeps_tun(&outcome, &mut carried.tun_hold) {
            // The server connection stops first, so the SOCKS port refuses
            // and DNS fails while sing-box and its routes stay.
            self.stop_backend().await;
            self.hold_tun(&mut carried.tun_hold);
            return outcome;
        }
        let hold = carried.tun_hold.take().or_else(|| self.take_tun());
        let removed = match hold {
            Some(hold) => hold.teardown(&self.request.report).await,
            None => Ok(()),
        };
        self.stop_backend().await;
        self.request.report.event(
            "INFO",
            "CLEANUP",
            "Stopped networking processes and forwarding tasks; temporary configs released",
        );
        removed.and(outcome)
    }

    fn keeps_tun(&mut self, outcome: &Result<()>, hold: &mut Option<TunHold>) -> bool {
        let r = &self.request.report;
        let by_user = self.request.user_cancel.is_cancelled();
        let present = self.tun.is_some() || hold.is_some();
        let alive = match (self.tun.as_mut(), hold.as_mut()) {
            (Some(process), _) => process.is_alive(),
            (None, Some(hold)) => hold.dead_reason().is_none(),
            (None, None) => false,
        };
        if present && !alive && outcome.is_err() && !by_user {
            r.event(
                "WARN",
                "TUN",
                "TUN process exited; it will not be held fail-closed (its routes are gone). The next attempt starts a fresh TUN.",
            );
            for line in r.core_log_tail("TUN") {
                r.event("WARN", "TUN", format!("last TUN core output: {line}"));
            }
        }
        let permanent = outcome.as_ref().err().is_some_and(|error| {
            use crate::recovery::{FailureCategory, category, permanent};
            let device = matches!(
                category(error),
                FailureCategory::Cleanup | FailureCategory::Routing
            );
            permanent(error) && (self.request.refusal_is_final || device)
        });
        // A server that never worked must not block all traffic.
        let proven =
            self.verified || hold.is_some() || self.request.config.boolean("pre-tun-kill-switch");
        proven && keep_tun_fail_closed(outcome.is_err(), permanent, by_user, present, alive)
    }

    async fn stop_backend(&mut self) {
        self.backend.stop().await;
        self.jobs.abort_all();
        while self.jobs.join_next().await.is_some() {}
        // Again, now that nothing can open a session any more: one added
        // during the first stop must not survive into the next attempt.
        self.backend.stop().await;
        self.backend.finish_logs(&self.request.report).await;
    }

    fn take_tun(&mut self) -> Option<TunHold> {
        Some(TunHold {
            process: self.tun.take()?,
            device_ips: self.rules.device_ips.clone(),
            observed_interface: self.interface(),
            excluded: self.request.excluded.to_vec(),
            log_jobs: std::mem::take(&mut self.tun_log_jobs),
        })
    }

    fn interface(&self) -> Option<String> {
        crate::runtime::lock_poison_tolerant(&self.observed_interface).clone()
    }

    fn hold_tun(&mut self, hold: &mut Option<TunHold>) {
        let r = &self.request.report;
        if let Some(hold) = hold {
            if let Some(name) = self.interface() {
                hold.observed_interface = Some(name);
            }
        } else {
            *hold = self.take_tun();
        }
        r.update_recovery(|recovery| recovery["tunHeldFailClosed"] = json!(true));
        r.event(
            "WARN",
            "TUN",
            "Attempt failed; TUN and routes kept installed fail-closed during reconnect (tunnel traffic is blocked, not sent directly). Disconnect to remove them.",
        );
    }
}

#[cfg(test)]
mod outcome_tests {
    use super::{AttemptCancelled, keep_tun_fail_closed, settle_outcome};
    use anyhow::{Error, Result};

    fn held(outcome: Result<()>, ended: bool, by_user: bool) -> bool {
        let outcome = settle_outcome(outcome, ended, by_user);
        let permanent = outcome
            .as_ref()
            .err()
            .is_some_and(crate::recovery::permanent);
        keep_tun_fail_closed(outcome.is_err(), permanent, by_user, true, true)
    }

    #[test]
    fn a_network_change_keeps_traffic_blocked_until_the_reconnect() {
        let cancelled = || Err(Error::new(AttemptCancelled));
        assert!(held(cancelled(), true, false));
        assert!(held(Ok(()), true, false));
        // Disconnecting still removes the TUN.
        assert!(!held(cancelled(), true, true));
        assert!(!held(Ok(()), true, true));
        assert!(!held(Ok(()), false, false));
        // Real failures keep their own meaning.
        assert!(held(Err(anyhow::anyhow!("lost")), true, false));
        let fatal = Error::new(crate::recovery::PermanentFailure::Identity);
        assert!(!held(Err(fatal), true, false));
    }
}

#[cfg(test)]
mod bind_message_tests {
    use super::bind_failure_message;
    #[test]
    fn port_in_use_message_is_actionable() {
        let error = std::io::Error::from(std::io::ErrorKind::AddrInUse);
        let message = bind_failure_message("SOCKS", 1080, &error);
        assert!(message.contains("1080"), "{message}");
        assert!(message.contains("another process"), "{message}");
        assert!(message.contains("change the SOCKS port"), "{message}");
        let other = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        assert!(bind_failure_message("PAC", 1081, &other).contains("could not bind"));
    }
}
