//! SSH pool upkeep
//!
//! Runs beside a connected session and keeps its pool usable: fills empty
//! slots, replaces sessions that stopped answering, opens one more while every
//! session carries a large transfer, and restores a pool whose sessions have
//! all ended before the attempt gives up. Replacements are opened first and
//! swapped in, so new channels never wait for them.

use super::status::Reporter;
use crate::config::Config;
use crate::recovery::{LoginPacer, PermanentFailure, ReplenishBackoff};
use crate::transport::{self, SshPool, SshSession};
use anyhow::Result;
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;

const POLL: Duration = Duration::from_secs(5);
/// How long the proxy, TUN and routes wait for a new session after every SSH
/// session ended, before the whole connection starts again.
pub(super) const RESTORE_LIMIT: Duration = Duration::from_secs(12);
/// The first login may have begun on the connection that just died.
const RESTORE_ATTEMPTS: u32 = 2;
const RESTORE_PAUSE: Duration = Duration::from_secs(1);
/// A busy session answers a ping behind its own data.
const SUSPECT_PING: Duration = Duration::from_secs(3);
/// Polls in a row with every session busy before one more is opened.
const BUSY_POLLS: u32 = 2;

/// Logins that lost every session while an extra one was open. Some servers
/// allow two logins and end them all when there is a third. Kept until the
/// app closes, so that the next connection does not try again.
static NO_EXTRA: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());

/// Decides how long a pool without sessions may be restored in place.
#[derive(Default)]
pub(super) struct Restore {
    since: Mutex<Option<Instant>>,
    failed: AtomicU32,
}
impl Restore {
    /// Checked every second while connected. False: start a normal reconnect.
    pub fn allows(&self, closed: bool) -> bool {
        let mut since = crate::runtime::lock_poison_tolerant(&self.since);
        if !closed {
            *since = None;
            self.failed.store(0, Relaxed);
            return true;
        }
        since.get_or_insert_with(Instant::now).elapsed() < RESTORE_LIMIT
            && self.failed.load(Relaxed) < RESTORE_ATTEMPTS
    }
    fn failed(&self, error: &anyhow::Error) {
        // Rejected credentials will not be accepted a second later.
        let weight = if crate::recovery::permanent(error) {
            RESTORE_ATTEMPTS
        } else {
            1
        };
        self.failed.fetch_add(weight, Relaxed);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Task {
    Wait,
    /// No session is left: everything waits for this one.
    Restore,
    Fill,
    Replace(usize),
    Extra,
}

pub(super) struct Upkeep {
    pub pool: Arc<SshPool>,
    pub config: Config,
    pub pin: Option<String>,
    pub first_key: Arc<Mutex<Option<String>>>,
    pub report: Reporter,
    pub restore: Arc<Restore>,
    pub cancel: CancellationToken,
}
impl Upkeep {
    pub async fn run(self) {
        let mut backoff = ReplenishBackoff::default();
        let mut last_failure_log: Option<Instant> = None;
        let mut reached_target = !self.pool.needs_replenishment();
        let mut degraded_announced = false;
        let mut busy_polls = 0;
        // The first connection starts with one session: fill the rest at once.
        let mut wait = if reached_target { POLL } else { Duration::ZERO };
        while self.pause(wait, &mut busy_polls).await {
            if self.pool.is_closed() && !self.restore.allows(true) {
                return;
            }
            let task = self.next_task(&mut busy_polls).await;
            match task {
                Task::Wait => {
                    if !self.pool.needs_replenishment() {
                        if !reached_target {
                            reached_target = true;
                            self.info(format!("SSH pool full: {}", self.live()));
                        }
                        degraded_announced = false;
                        backoff.reset();
                    }
                    wait = POLL;
                    continue;
                }
                Task::Fill if !degraded_announced => {
                    degraded_announced = true;
                    self.announce_fill(reached_target);
                }
                Task::Replace(index) if backoff.failures() == 0 => self.info(format!(
                    "SSH session slot {index} is suspect (no answer); opening a replacement session in the background — existing channels keep using it until they finish"
                )),
                Task::Restore => {
                    self.report.event(
                        "WARN",
                        "SSH",
                        "Every SSH session ended; opening a new one while the proxy and routes stay up",
                    );
                    if self.pool.drop_extra() {
                        crate::runtime::lock_poison_tolerant(&NO_EXTRA).insert(self.account());
                        self.info(format!(
                            "This server probably limits logins: they all ended while an extra one was open. Staying at {} from now on",
                            self.pool.target()
                        ));
                    }
                }
                _ => {}
            }
            let started = Instant::now();
            // Retries stay silent; the summarised warning carries the error.
            let report = if backoff.failures() == 0 {
                self.report.clone()
            } else {
                Reporter::default()
            };
            match self.login(report).await {
                Ok(session) if self.cancel.is_cancelled() => {
                    // The attempt is ending: a session installed now would
                    // linger on the server and count against its limits.
                    disconnect(&session).await;
                    return;
                }
                Ok(session) => {
                    let failures = backoff.failures();
                    backoff.reset();
                    self.install(task, session, started.elapsed(), failures);
                    let more =
                        self.pool.needs_replenishment() || !self.pool.suspect_slots().is_empty();
                    wait = if more { Duration::ZERO } else { POLL };
                }
                Err(error) if is_identity(&error) => {
                    // Never trust a changed server: end every session.
                    self.failure(task, &error, 1, Duration::ZERO);
                    self.restore.failed(&error);
                    self.pool.disconnect_all().await;
                    return;
                }
                Err(error) if task == Task::Extra => {
                    self.report.login_pacer(LoginPacer::refuse_extra);
                    self.info(format!(
                        "The server did not accept another session; continuing with {}: {error:#}",
                        self.live()
                    ));
                    wait = POLL;
                }
                Err(error) => {
                    wait = backoff.failed(rand::random::<f64>());
                    if self.pool.is_closed() {
                        self.restore.failed(&error);
                        wait = RESTORE_PAUSE;
                    }
                    let since_log = last_failure_log.map_or(Duration::MAX, |at| at.elapsed());
                    if backoff.log_due(since_log) {
                        last_failure_log = Some(Instant::now());
                        self.failure(task, &error, backoff.failures(), wait);
                    }
                }
            }
        }
    }

    /// Waits for the next turn, but no longer than until the last session
    /// ends. False when the attempt is over.
    async fn pause(&self, wait: Duration, busy_polls: &mut u32) -> bool {
        let until = Instant::now() + wait;
        let was_closed = self.pool.is_closed();
        loop {
            if self.cancel.is_cancelled() {
                return false;
            }
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() || (!was_closed && self.pool.is_closed()) {
                break;
            }
            tokio::select! {
                _ = self.cancel.cancelled() => return false,
                _ = tokio::time::sleep(left.min(Duration::from_millis(250))) => {}
            }
        }
        *busy_polls = if self.pool.all_busy() {
            *busy_polls + 1
        } else {
            0
        };
        true
    }

    pub(super) async fn next_task(&self, busy_polls: &mut u32) -> Task {
        if self.pool.is_closed() {
            return Task::Restore;
        }
        // While the internet or the server is down a login can only fail, and
        // the open sessions may still survive the outage.
        if self.report.outage_blocks_logins() {
            return Task::Wait;
        }
        let task = if self.pool.needs_replenishment() {
            Task::Fill
        } else if let Some(index) = self.pool.slot_to_replace(SUSPECT_PING).await {
            Task::Replace(index)
        } else if *busy_polls >= BUSY_POLLS && self.extra_allowed() {
            *busy_polls = 0;
            Task::Extra
        } else {
            Task::Wait
        };
        if task != Task::Wait && !self.report.login_pacer(|pacer| pacer.ready(Instant::now())) {
            return Task::Wait;
        }
        task
    }

    fn account(&self) -> String {
        let of = |flag| self.config.get(flag, "");
        format!("{}@{}:{}", of("u"), of("H"), of("P"))
    }

    fn extra_allowed(&self) -> bool {
        self.report.login_pacer(|pacer| pacer.extra_allowed())
            && !crate::runtime::lock_poison_tolerant(&NO_EXTRA).contains(&self.account())
    }

    async fn login(&self, report: Reporter) -> Result<SshSession> {
        self.report
            .login_pacer(|pacer| pacer.record(Instant::now()));
        transport::connect_ssh_logged(
            &self.config,
            self.pin.as_deref(),
            self.first_key.clone(),
            report,
        )
        .await
        .map(Arc::new)
    }

    fn install(&self, task: Task, session: SshSession, took: Duration, failures: u32) {
        match task {
            Task::Replace(index) => {
                let Some(old) = self.pool.replace_slot(index, session) else {
                    return;
                };
                self.info(format!(
                    "proactively replaced suspect SSH session in slot {index}: {}; {} existing channel(s) finish on the old session before it disconnects",
                    self.live(),
                    old.active_channels()
                ));
                let cancel = self.cancel.clone();
                tokio::spawn(async move {
                    tokio::select! {
                        _ = cancel.cancelled() => disconnect(&old.session).await,
                        _ = old.disconnect_when_idle(transport::SUSPECT_REPLACEMENT_GRACE) => {}
                    }
                });
            }
            Task::Extra => {
                self.pool.add_extra(session);
                self.info(format!(
                    "Every session carries a large transfer; added one for other connections: {}",
                    self.live()
                ));
            }
            _ => {
                let restored = self.pool.is_closed();
                if !self.pool.replace_closed(session) {
                    return;
                }
                if restored {
                    self.info(format!(
                        "SSH connection restored in {}ms without a full reconnect",
                        took.as_millis()
                    ));
                } else if failures > 0 {
                    self.info(format!(
                        "SSH pool replenishment recovered after {failures} failed attempt(s)"
                    ));
                }
                self.info(format!("SSH pool replenished: {}", self.live()));
            }
        }
    }

    fn announce_fill(&self, reached_target: bool) {
        if reached_target {
            self.report.event(
                "WARN",
                "SSH",
                format!(
                    "SSH pool degraded: {} (active channels per session {:?}); surviving session(s) keep carrying traffic while a replacement is opened in the background — no reconnect needed",
                    self.live(),
                    self.pool.load_snapshot()
                ),
            );
        } else {
            self.info(format!("SSH pool filling in background: {}", self.live()));
        }
    }
    fn failure(&self, task: Task, error: &anyhow::Error, failures: u32, wait: Duration) {
        let what = match task {
            Task::Replace(_) => "suspect-session replacement",
            Task::Restore => "restore",
            _ => "replenishment",
        };
        self.report.event(
            "WARN",
            "SSH",
            format!(
                "SSH pool {what} failed ({failures} consecutive failure(s); next attempt in {}s): {error:#}",
                wait.as_secs()
            ),
        );
    }
    fn info(&self, message: String) {
        self.report.event("INFO", "SSH", message);
    }
    fn live(&self) -> String {
        format!(
            "{}/{} session(s) live",
            self.pool.live_count(),
            self.pool.target()
        )
    }
}

async fn disconnect(session: &SshSession) {
    let _ = session
        .disconnect(russh::Disconnect::ByApplication, "disconnect", "")
        .await;
}
fn is_identity(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<PermanentFailure>()
            .is_some_and(|kind| *kind == PermanentFailure::Identity)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restoring_is_bounded_by_failures_and_reset_by_success() {
        let restore = Restore::default();
        let lost = anyhow::anyhow!("connection reset");
        assert!(restore.allows(true));
        restore.failed(&lost);
        assert!(restore.allows(true), "the first login may be a stale one");
        restore.failed(&lost);
        assert!(!restore.allows(true));
        assert!(restore.allows(false));
        assert!(restore.allows(true), "a later loss starts afresh");
        restore.failed(&lost.context(PermanentFailure::Authentication));
        assert!(!restore.allows(true), "rejected credentials end it at once");
    }
}
