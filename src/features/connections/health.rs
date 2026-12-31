//! Connectivity and readiness service
//!
//! Performs bounded HTTPS/DNS checks, policy-aware route checks and core/SSH liveness monitoring.

use super::status::Reporter;
use crate::config::Config;
use crate::recovery::{HealthGate, ProbeFailureDecision, traffic_proves_liveness};
use anyhow::Context;
use anyhow::Result;
use anyhow::bail;
use anyhow::ensure;
use std::net::IpAddr;
use std::time::Duration;
use tokio::net::lookup_host;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

pub(super) async fn finish_core_logs(jobs: &mut JoinSet<()>, r: &Reporter) {
    if tokio::time::timeout(Duration::from_secs(1), async {
        while jobs.join_next().await.is_some() {}
    })
    .await
    .is_err()
    {
        r.event(
            "WARN",
            "CORE",
            "Core log drain deadline exceeded; remaining output readers cancelled",
        );
        jobs.abort_all();
        while jobs.join_next().await.is_some() {}
    }
}
pub(super) async fn startup_work<T, F, Fut>(
    cancel: CancellationToken,
    mut alive: F,
    work: Fut,
) -> Result<Option<T>>
where
    F: FnMut() -> Result<()>,
    Fut: std::future::Future<Output = Result<T>>,
{
    tokio::pin!(work);
    let mut tick = tokio::time::interval(Duration::from_millis(100));
    loop {
        tokio::select! { biased;
            _=cancel.cancelled()=>return Ok(None),
            _=tick.tick()=>alive()?,
            result=&mut work=>return result.map(Some),
        }
    }
}
pub(super) async fn verify_system_dns(timeout: Duration) -> Result<()> {
    let work = async {
        let mut jobs = JoinSet::new();
        for host in ["api.ipify.org", "www.cloudflare.com"] {
            jobs.spawn(async move {
                let mut values = lookup_host((host, 443)).await?;
                ensure!(
                    values.any(|a| !a.ip().is_unspecified() && !a.ip().is_loopback()),
                    "{host}: no usable DNS addresses"
                );
                Ok::<_, anyhow::Error>(())
            });
        }
        let mut errors = Vec::new();
        while let Some(result) = jobs.join_next().await {
            match result {
                Ok(Ok(())) => {
                    jobs.abort_all();
                    while jobs.join_next().await.is_some() {}
                    return Ok(());
                }
                Ok(Err(e)) => errors.push(e.to_string()),
                Err(e) => errors.push(e.to_string()),
            }
        }
        bail!("System DNS resolution failed: {}", errors.join("; "))
    };
    tokio::time::timeout(timeout, work)
        .await
        .context("System DNS verification timed out")
        .context(crate::recovery::FailureCategory::Dns)?
        .map_err(|e| e.context(crate::recovery::FailureCategory::Dns))
}
pub(super) async fn wait_ready<F, P, Fut>(
    cancel: CancellationToken,
    deadline: Duration,
    mut alive: F,
    mut probe: P,
) -> Result<bool>
where
    F: FnMut() -> Result<()>,
    P: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<bool>> + Send,
{
    async fn check<Fut: std::future::Future<Output = Result<bool>>>(
        pause: bool,
        future: Fut,
    ) -> Result<bool> {
        if pause {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        future.await
    }
    let mut work = Box::pin(check(false, probe()));
    let mut ticks = tokio::time::interval(Duration::from_millis(100));
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let timeout = tokio::time::sleep(deadline);
    tokio::pin!(timeout);
    let mut last_error = None;
    loop {
        tokio::select! {
            _=cancel.cancelled()=>return Ok(false),
            _=&mut timeout=>return Err(last_error.take().unwrap_or_else(||anyhow::anyhow!("service is not ready")).context(format!("readiness deadline exceeded after {}s",deadline.as_secs()))),
            _=ticks.tick()=>alive()?,
            result=&mut work=>{
                match result {Ok(true)=>return Ok(true),Ok(false)=>(),Err(error)=>last_error=Some(error)}
                work=Box::pin(check(true,probe()));
            }
        }
    }
}

/// Outcome of one routine probe cycle. `Degraded` means HTTPS through the
/// tunnel and owned routes are healthy but system DNS resolution failed:
/// a resolver outage must not restart a healthy tunnel (roadmap D-1), so it
/// is surfaced as degraded health without counting toward the restart gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeOutcome {
    /// Tunnel leg succeeded; carries that leg's real duration as
    /// the RTT sample. The whole cycle duration must NOT be used:
    /// a slow DNS/route leg can stretch a healthy cycle to the 5s
    /// budget (live log 2026-12-18: HTTPS passed in 648ms, cycle
    /// took 5000ms, heartbeat reported probeRtt p50=5000ms).
    Healthy(Option<Duration>),
    /// HTTPS/DNS leg failed but SSH liveness (keepalive reply)
    /// confirmed the server is answering: forwarding/DNS degraded,
    /// tunnel transport alive. Not counted toward restart until
    /// the bounded degraded window in the monitor expires.
    Degraded(String, Option<Duration>),
    /// Nothing happened since the last proof of life, so nothing was tested
    /// and the reported health must not change.
    Unchanged,
}

/// Marker error from the tunnel leg: HTTPS failed, SSH ping passed.
#[derive(Debug)]
pub struct LivenessConfirmedDegraded(pub String);
impl std::fmt::Display for LivenessConfirmedDegraded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl std::error::Error for LivenessConfirmedDegraded {}

// Probe work runs independently so child exits and cancellation stay responsive.
/// Test/default wrapper without upload-liveness confirmation.
#[cfg(test)]
pub(super) async fn monitor_connection<F, P, Fut>(
    cancel: CancellationToken,
    r: Reporter,
    alive: F,
    probe: P,
    liveness_period: Duration,
    health_period: Duration,
) -> Result<()>
where
    F: FnMut() -> Result<()>,
    P: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<ProbeOutcome>> + Send + 'static,
{
    monitor_connection_with_liveness(
        cancel,
        r,
        alive,
        probe,
        liveness_period,
        health_period,
        None::<fn() -> std::future::Ready<Result<()>>>,
    )
    .await
}

/// Monitor with an independent SSH-liveness confirmation callback.
///
/// Used only when a probe fails while upload throughput saturates
/// the pipe and download proof is absent (speed-test upload
/// phase): upload bytes alone prove nothing (counted on local
/// socket read, they flow into a black hole), so the callback
/// must obtain a real server reply (SSH keepalive global
/// request, least-loaded session first) within its own short
/// deadline. Reply received = tunnel alive, failure suppressed
/// as degraded; no reply = failure counts toward restart,
/// preserving black-hole detection during uploads. `None`
/// (Xray mode) keeps the previous behaviour exactly.
#[allow(clippy::too_many_arguments)]
pub(super) async fn monitor_connection_with_liveness<F, P, Fut, L, LFut>(
    cancel: CancellationToken,
    r: Reporter,
    mut alive: F,
    mut probe: P,
    liveness_period: Duration,
    health_period: Duration,
    mut upload_liveness: Option<L>,
) -> Result<()>
where
    F: FnMut() -> Result<()>,
    P: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<ProbeOutcome>> + Send + 'static,
    L: FnMut() -> LFut,
    LFut: std::future::Future<Output = Result<()>> + Send + 'static,
{
    let mut probes = JoinSet::new();
    let mut gate = HealthGate::default();
    let probe_requested = r.lock().probe_requested.clone();
    // Suspect mode: after the first failed probe the cadence drops from the
    // healthy period (30s) to SUSPECT_PROBE_INTERVAL (4s) until a probe
    // succeeds, so a black-holed tunnel is confirmed in ~12s, not ~90s.
    // Scale with the configured period so short test periods stay short;
    // with the production 30s period this is exactly 4s.
    let suspect_period = crate::recovery::SUSPECT_PROBE_INTERVAL.min(health_period / 4);
    // Download-byte snapshot at the previous probe completion (or
    // monitor start). A failed probe is judged against the download
    // bytes that moved since then: under a saturating download the
    // probe queues behind user data and times out on a healthy
    // tunnel, so flowing downloads suppress the restart instead of
    // counting toward it. Upload is deliberately excluded: it is
    // counted on local socket read and keeps flowing into a dead
    // tunnel, so it proves nothing.
    let mut last_traffic: Option<(u64, std::time::Instant)> = r
        .download_bytes()
        .map(|bytes| (bytes, std::time::Instant::now()));
    // Same snapshot for upload: never proof by itself, only the
    // trigger for an SSH-liveness confirmation (see above).
    let mut last_upload: Option<(u64, std::time::Instant)> = r
        .upload_bytes()
        .map(|bytes| (bytes, std::time::Instant::now()));
    // Bounded degraded window: DNS/HTTPS-leg failures while SSH
    // liveness passes are degraded, not restart reasons — but not
    // forever. After ~10 routine cycles (5 min at the production
    // 30s period) of continuous degradation, failures start
    // counting toward restart (and endpoint failover may rotate),
    // because a server that answers SSH but does not forward
    // usefully will not heal by waiting. Live log 2026-12-18:
    // attempt 15 restarted after 71s on 3 stalled probe cycles
    // while the server was merely severely degraded.
    let degraded_limit = (health_period * 10).max(Duration::from_secs(300));
    let mut degraded_since: Option<std::time::Instant> = None;
    let mut degraded_escalated = false;
    let health = tokio::time::sleep(health_period);
    tokio::pin!(health);
    let mut liveness = tokio::time::interval(liveness_period);
    liveness.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let result=async {
        loop {
            tokio::select! {
                _=cancel.cancelled()=>return Ok(()),
                _=liveness.tick()=>alive()?,
                _=&mut health, if probes.is_empty()=>{let fut=probe();probes.spawn(async move {let started=std::time::Instant::now();let result=fut.await;(started.elapsed(),result)});},
                _=probe_requested.notified(), if probes.is_empty()=>{let fut=probe();probes.spawn(async move {let started=std::time::Instant::now();let result=fut.await;(started.elapsed(),result)});},
                result=probes.join_next(), if !probes.is_empty()=>{
                    let (probe_duration, checked)=result.context("health task missing")?.context("health task failed")?;
                    let (probe_ok, probe_rtt) = match &checked {
                        Ok(ProbeOutcome::Healthy(rtt))
                        | Ok(ProbeOutcome::Degraded(_, rtt)) => (true, *rtt),
                        Ok(ProbeOutcome::Unchanged) => {
                            health.as_mut().reset(tokio::time::Instant::now()+health_period);
                            continue;
                        }
                        Err(_) => (false, None),
                    };
                    r.record_probe(probe_duration, probe_ok, probe_rtt);
                    // Bytes moved since the previous probe completed.
                    let traffic_window = match (last_traffic, r.download_bytes()) {
                        (Some((before, at)), Some(now_bytes)) => {
                            Some((now_bytes.saturating_sub(before), at.elapsed()))
                        }
                        _ => None,
                    };
                    last_traffic =
                        r.download_bytes().map(|bytes| (bytes, std::time::Instant::now()));
                    match checked {
                        Ok(ProbeOutcome::Unchanged)=>{},
                        Ok(ProbeOutcome::Healthy(_))=>{
                            if gate.suspect() {
                                r.event("INFO","HEALTH","Probe recovered; returning to the routine health interval");
                            }
                            gate.recovered();
                            degraded_since = None;
                            degraded_escalated = false;
                            if r.exit_ip_unverified() {
                                r.health("degraded", "Connected; exit IP unverified (lookup failed on both providers; HTTPS, DNS and route checks passed)");
                            } else {
                                r.health("healthy","");
                            }
                            health.as_mut().reset(tokio::time::Instant::now()+health_period);
                        },
                        Ok(ProbeOutcome::Degraded(reason, _))=>{
                            // Transport alive (HTTPS or SSH liveness
                            // passed); DNS/forwarding leg failing.
                            // Degraded, not counted — until the
                            // bounded window expires (see above).
                            let since = *degraded_since
                                .get_or_insert_with(std::time::Instant::now);
                            if since.elapsed() >= degraded_limit {
                                if !degraded_escalated {
                                    degraded_escalated = true;
                                    r.event("ERROR","HEALTH",format!("DNS/HTTPS degraded for over {}s while SSH liveness passes; escalating: failures now count toward restart and endpoint failover. Consider switching server/profile if this persists: {reason}", degraded_limit.as_secs()));
                                }
                                r.health("degraded", &format!("DNS/HTTPS degraded beyond {}s while SSH liveness passes: {reason}", degraded_limit.as_secs()));
                                if gate.failed() {
                                    return Err(anyhow::anyhow!(
                                        "DNS/HTTPS degraded beyond {}s while SSH liveness passes: {reason}",
                                        degraded_limit.as_secs()
                                    )
                                    .context(crate::recovery::DegradedEscalation)
                                    .context(crate::recovery::FailureCategory::Connectivity));
                                }
                                r.event("WARN","HEALTH",format!("Degraded probe failure {}/{} after escalation; next probe in {}s: {reason}",gate.failures(),crate::recovery::HEALTH_FAILURE_LIMIT,suspect_period.as_secs()));
                            } else {
                                gate.recovered();
                                r.health("degraded", &format!("DNS/HTTPS failing while tunnel transport is alive: {reason}"));
                                r.event("WARN","HEALTH",format!("Degraded probe failure (transport alive, not restarting; degraded for {}s of {}s window): {reason}",since.elapsed().as_secs(),degraded_limit.as_secs()));
                            }
                            health.as_mut().reset(tokio::time::Instant::now()+suspect_period);
                        },
                        Err(error)=>{
                            let upload_window = match (last_upload, r.upload_bytes()) {
                                (Some((before, at)), Some(now_bytes)) => {
                                    Some((now_bytes.saturating_sub(before), at.elapsed()))
                                }
                                _ => None,
                            };
                            last_upload =
                                r.upload_bytes().map(|bytes| (bytes, std::time::Instant::now()));
                            let note = |window: Option<(u64, Duration)>, verb: &str| match window {
                                Some((bytes, window)) => format!(
                                    "{} KiB {verb} in {:.1}s (~{} KiB/s)",
                                    bytes / 1024,
                                    window.as_secs_f64(),
                                    (bytes as f64 / window.as_secs_f64().max(0.001) / 1024.0) as u64
                                ),
                                None => "byte counters unavailable".to_string(),
                            };
                            let traffic_note = note(traffic_window, "downloaded");
                            let upload_note = note(upload_window, "uploaded");
                            let download_proves = traffic_window
                                .is_some_and(|(bytes, window)| traffic_proves_liveness(bytes, window));
                            // Independent SSH-liveness confirmation
                            // before counting any probe failure
                            // (except routing/core failures, where a
                            // live SSH session does not excuse
                            // missing routes or a dead core). This
                            // covers saturating upload (speed-test)
                            // and the degraded-server case: HTTPS/
                            // DNS legs time out on a severely slow
                            // link while the server still answers
                            // keepalives. Liveness confirmed =
                            // degraded suppression inside the
                            // bounded window; no reply = counts
                            // toward restart (black-hole detection
                            // preserved). The callback owns its
                            // short deadline; cancellation wins.
                            let mut liveness_error: Option<String> = None;
                            let mut degraded_window_expired = false;
                            let upload_saturating = upload_window.is_some_and(
                                |(bytes, window)| traffic_proves_liveness(bytes, window),
                            );
                            let decision = if download_proves {
                                gate.failed_with_traffic(traffic_window)
                            } else if let Some(confirm_fn) = upload_liveness.as_mut()
                                && !matches!(
                                    crate::recovery::category(&error),
                                    crate::recovery::FailureCategory::Routing
                                        | crate::recovery::FailureCategory::Core
                                )
                            {
                                let confirm = confirm_fn();
                                let confirmed = tokio::select! {
                                    _ = cancel.cancelled() => return Ok(()),
                                    result = confirm => result,
                                };
                                match confirmed {
                                    Ok(()) => {
                                        let since = *degraded_since
                                            .get_or_insert_with(std::time::Instant::now);
                                        if since.elapsed() >= degraded_limit {
                                            degraded_window_expired = true;
                                            if !degraded_escalated {
                                                degraded_escalated = true;
                                                r.event("ERROR","HEALTH",format!("DNS/HTTPS degraded for over {}s while SSH liveness passes; escalating: failures now count toward restart and endpoint failover. Consider switching server/profile if this persists.", degraded_limit.as_secs()));
                                            }
                                            gate.failed_with_traffic(traffic_window)
                                        } else if upload_saturating {
                                            gate.failed_with_upload_liveness(upload_window, true)
                                        } else {
                                            gate.failed_with_liveness()
                                        }
                                    }
                                    Err(ping_error) => {
                                        liveness_error = Some(format!("{ping_error:#}"));
                                        if upload_saturating {
                                            gate.failed_with_upload_liveness(upload_window, false)
                                        } else {
                                            gate.failed_with_traffic(traffic_window)
                                        }
                                    }
                                }
                            } else {
                                gate.failed_with_traffic(traffic_window)
                            };
                            match decision {
                                ProbeFailureDecision::SuppressedUnderLoad => {
                                    // Flowing data proves the tunnel alive;
                                    // the probe was queued behind bulk
                                    // traffic. Degraded, not restarting.
                                    r.health("degraded", &format!("probe failed under load while traffic is flowing: {error}"));
                                    r.event("WARN","HEALTH",format!("Probe cycle failed after {}ms under load ({traffic_note}); traffic is flowing so the tunnel is alive — not counting toward restart, next probe in {}s: {error:#}",probe_duration.as_millis(),suspect_period.as_secs()));
                                }
                                ProbeFailureDecision::SuppressedUploadLiveness => {
                                    // Upload saturates the pipe and the
                                    // probe queued behind it, but the
                                    // SSH server answered a keepalive:
                                    // alive, degraded, not restarting.
                                    r.health("degraded", &format!("probe failed under upload load; SSH liveness confirmed: {error}"));
                                    r.event("WARN","HEALTH",format!("Probe cycle failed after {}ms under upload load ({upload_note}); SSH liveness confirmed, not counting toward restart, next probe in {}s: {error:#}",probe_duration.as_millis(),suspect_period.as_secs()));
                                }
                                ProbeFailureDecision::SuppressedLiveness => {
                                    r.health("degraded", &format!("probe failed (DNS/HTTPS leg) but SSH liveness confirmed; degraded, not restarting: {error}"));
                                    r.event("WARN","HEALTH",format!("Probe cycle failed after {}ms (DNS/HTTPS leg; {traffic_note}); SSH liveness confirmed so transport is alive — degraded, not counting toward restart, next probe in {}s: {error:#}",probe_duration.as_millis(),suspect_period.as_secs()));
                                }
                                ProbeFailureDecision::Counted | ProbeFailureDecision::Restart => {
                                    r.health("degraded", &error.to_string());
                                    if let Some(ping_error) = &liveness_error {
                                        r.event("WARN","HEALTH",format!("Probe cycle failed {}/{} after {}ms; SSH liveness failed ({traffic_note}; upload flowing: {upload_note}); counting toward restart (possible black hole): {error:#}; liveness: {ping_error}; next probe in {}s (suspect mode)",gate.failures(),crate::recovery::HEALTH_FAILURE_LIMIT,probe_duration.as_millis(),suspect_period.as_secs()));
                                    } else {
                                        r.event("WARN","HEALTH",format!("Probe cycle failed {}/{} after {}ms with traffic stalled ({traffic_note}): {error:#}; next probe in {}s (suspect mode)",gate.failures(),crate::recovery::HEALTH_FAILURE_LIMIT,probe_duration.as_millis(),suspect_period.as_secs()));
                                    }
                                    if decision == ProbeFailureDecision::Restart {
                                        let error = if degraded_window_expired {
                                            error.context(crate::recovery::DegradedEscalation)
                                        } else {
                                            error
                                        };
                                        return Err(error.context(if liveness_error.is_some() {
                                            "three consecutive health probe cycles failed; SSH liveness unconfirmed (possible black hole)"
                                        } else {
                                            "three consecutive health probe cycles failed with traffic stalled"
                                        }));
                                    }
                                }
                            }
                            health.as_mut().reset(tokio::time::Instant::now()+suspect_period);
                        }
                    }
                }
            }
        }
    }.await;
    probes.abort_all();
    while probes.join_next().await.is_some() {}
    result
}

/// Readiness probe *through* a SOCKS core, not just an open port: completes
/// the SOCKS5 greeting and asks the core to CONNECT to a fixed anycast
/// address. Returns true only when the core answers the greeting; the
/// CONNECT result is reported separately by startup HTTPS verification, so
/// an upstream outage does not make a live core look dead (and restart
/// loops cannot mask a dead upstream).
pub async fn core_socks_ready(port: u16) -> bool {
    use tokio::io::AsyncReadExt;
    use tokio::io::AsyncWriteExt;
    let work = async {
        let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .ok()?;
        stream.write_all(&[5, 1, 0]).await.ok()?;
        let mut method = [0u8; 2];
        stream.read_exact(&mut method).await.ok()?;
        if method != [5, 0] {
            return None;
        }
        // CONNECT 1.1.1.1:443 through the core; any well-formed reply (even a
        // refusal from the upstream) proves the core is processing requests.
        stream
            .write_all(&[5, 1, 0, 1, 1, 1, 1, 1, 0x01, 0xbb])
            .await
            .ok()?;
        let mut reply = [0u8; 10];
        stream.read_exact(&mut reply).await.ok()?;
        (reply[0] == 5).then_some(())
    };
    tokio::time::timeout(Duration::from_secs(5), work)
        .await
        .ok()
        .flatten()
        .is_some()
}

pub fn has_split_policy(c: &Config) -> Result<bool> {
    Ok(c.boolean("bypass-lan") || !c.routing_rules()?.is_empty())
}

/// Whether the system-vs-proxy exit-IP comparison is meaningful.
/// Bypass-LAN only routes private addresses direct, so a public exit-IP
/// lookup still traverses the tunnel and the comparison is retained
/// (roadmap L-5). User routing rules could send the lookup itself direct,
/// so with any rule present the comparison is skipped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitCheckPolicy {
    Compare,
    SkipUserRules,
}
pub fn exit_check_policy(c: &Config) -> Result<ExitCheckPolicy> {
    Ok(if c.routing_rules()?.is_empty() {
        ExitCheckPolicy::Compare
    } else {
        ExitCheckPolicy::SkipUserRules
    })
}

/// One routine probe cycle with a hard total budget (roadmap R-1).
///
/// DNS, HTTPS and route checks run concurrently and the whole cycle is
/// capped at `budget` (default 5s), instead of sequential checks each
/// allowed the full connect-time `health-timeout` (default 20s), which made
/// suspect-mode confirmation take ~2 minutes. With the 4s suspect cadence
/// and 3-failure gate, a blackholed tunnel is now confirmed in roughly
/// 3 x (budget + 4s) worst case, typically ~15-20s at the default budget.
///
/// Classification: HTTPS/route failure is a tunnel failure; DNS failure
/// alone (HTTPS + routes healthy) is `Degraded`, never a restart reason.
pub(super) async fn routine_probe_cycle<D, H, R>(
    budget: Duration,
    dns: Option<D>,
    https: H,
    routes: Option<R>,
) -> Result<ProbeOutcome>
where
    D: std::future::Future<Output = Result<()>> + Send + 'static,
    H: std::future::Future<Output = Result<()>> + Send + 'static,
    R: std::future::Future<Output = Result<()>> + Send + 'static,
{
    let mut jobs = JoinSet::new();
    let mut pending: Vec<&'static str> = Vec::new();
    if let Some(dns) = dns {
        pending.push("dns");
        jobs.spawn(async move { ("dns", dns.await, None) });
    }
    pending.push("https");
    jobs.spawn(async move {
        let started = std::time::Instant::now();
        ("https", https.await, Some(started.elapsed()))
    });
    if let Some(routes) = routes {
        pending.push("routes");
        jobs.spawn(async move { ("routes", routes.await, None) });
    }
    // Collect leg results until all finish or the budget expires.
    // A slow DNS/routes leg must not discard a completed HTTPS
    // success (live log: HTTPS passed, cycle still reported as a
    // 5s-budget tunnel failure), and the failure line must name
    // which leg(s) failed/timed out.
    let deadline = tokio::time::Instant::now() + budget;
    let mut dns_error: Option<anyhow::Error> = None;
    let mut tunnel_error: Option<anyhow::Error> = None;
    let mut degraded_reason: Option<String> = None;
    let mut tunnel_rtt: Option<Duration> = None;
    let mut https_ok = false;
    while !pending.is_empty() {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, jobs.join_next()).await {
            Ok(Some(Ok((leg, result, rtt)))) => {
                pending.retain(|p| *p != leg);
                match (leg, result) {
                    ("dns", Err(error)) => dns_error = Some(error),
                    ("https", Ok(())) => {
                        https_ok = true;
                        tunnel_rtt = rtt;
                    }
                    ("https", Err(error)) => {
                        if let Some(degraded) = error.downcast_ref::<LivenessConfirmedDegraded>() {
                            degraded_reason = Some(degraded.0.clone());
                        } else if tunnel_error.is_none() {
                            tunnel_error = Some(error.context("https leg failed"));
                        }
                    }
                    ("routes", Err(error)) if tunnel_error.is_none() => {
                        tunnel_error = Some(
                            error
                                .context("routes leg failed")
                                .context(crate::recovery::FailureCategory::Routing),
                        );
                    }
                    _ => {}
                }
            }
            Ok(Some(Err(error))) => {
                if tunnel_error.is_none() {
                    tunnel_error = Some(anyhow::anyhow!("probe task failed: {error}"));
                }
                break;
            }
            Ok(None) => break,
            Err(_) => break, // budget expired; classify below
        }
    }
    jobs.abort_all();
    if let Some(error) = tunnel_error {
        let mut error = error;
        if let Some(dns) = dns_error {
            error = error.context(format!("dns leg also failed: {dns:#}"));
        }
        if !pending.is_empty() {
            error = error.context(format!(
                "probe legs timed out after {}s budget: {}",
                budget.as_secs(),
                pending.join(", ")
            ));
        }
        return Err(error);
    }
    if https_ok || degraded_reason.is_some() {
        // Transport proven. Unfinished/failed DNS or routes legs
        // are degraded, not a tunnel failure. (An explicit routes
        // *failure* above is still a tunnel failure; a routes leg
        // that merely did not finish in budget is not proof routes
        // are missing.)
        let mut reasons: Vec<String> = Vec::new();
        if let Some(reason) = degraded_reason {
            reasons.push(reason);
        }
        if let Some(dns) = dns_error {
            reasons.push(format!("dns leg failed: {dns:#}"));
        }
        for leg in &pending {
            reasons.push(format!(
                "{leg} leg timed out after {}s budget",
                budget.as_secs()
            ));
        }
        if reasons.is_empty() {
            return Ok(ProbeOutcome::Healthy(tunnel_rtt));
        }
        return Ok(ProbeOutcome::Degraded(reasons.join("; "), tunnel_rtt));
    }
    // HTTPS leg never completed inside the budget.
    Err(anyhow::anyhow!(
        "routine probe cycle exceeded its {}s budget; legs timed out: {}; treating the tunnel as unresponsive",
        budget.as_secs(),
        if pending.is_empty() {
            "https".to_string()
        } else {
            pending.join(", ")
        }
    )
    .context(crate::recovery::FailureCategory::Connectivity))
}
pub(super) async fn verify_policy_routes(ips: &[IpAddr], excluded: &[String]) -> Result<()> {
    let interface = crate::network::tun_interface_for(ips)
        .await?
        .context("Configured TUN interface is missing")?;
    ensure!(
        crate::network::tun_capture_routes_present(&interface, excluded).await?,
        "IPv4/IPv6 capture routes are missing from the owned TUN interface"
    );
    Ok(())
}
/// What an exit-IP lookup outcome means for the connection.
///
/// The lookup endpoints (ipify / Cloudflare trace) being unreachable
/// is not proof the tunnel leaks: when HTTPS through the tunnel,
/// owned-route and DNS checks pass, the connection proceeds in a
/// clearly-logged "exit IP unverified" state (unless the strict
/// `require-exit-ip` setting is on). A lookup that *succeeds* with a
/// mismatched address is a different signal entirely and always
/// fails via [`matching_exit`]; this decision only covers lookup
/// failure. It never claims verification that did not happen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitIpDecision {
    /// Lookup succeeded; caller still compares addresses.
    Verified,
    /// Lookup failed but the other checks pass and strict mode is
    /// off: proceed, logged and reported as unverified.
    UnverifiedProceed,
    /// Lookup failed and either strict mode is on or a prerequisite
    /// check failed: do not connect on this evidence.
    Fail,
}
pub fn exit_ip_decision(
    lookup_ok: bool,
    require_exit_ip: bool,
    https_ok: bool,
    routes_ok: bool,
    dns_ok: bool,
) -> ExitIpDecision {
    if lookup_ok {
        return ExitIpDecision::Verified;
    }
    if require_exit_ip || !https_ok || !routes_ok || !dns_ok {
        return ExitIpDecision::Fail;
    }
    ExitIpDecision::UnverifiedProceed
}

pub(super) fn matching_exit(proxy: IpAddr, system: IpAddr) -> Result<()> {
    ensure!(
        proxy == system,
        "system IPv4 exit {system} differs from proxy exit {proxy}; full-device routing is not verified"
    );
    Ok(())
}
pub(super) async fn exit_ip(port: Option<u16>, timeout: Duration) -> Result<IpAddr> {
    exit_ip_family(port, timeout, false).await
}

/// Exit IP for one address family. IPv4 uses api4/1.1.1.1 trace; IPv6 uses
/// api6 (AAAA-only) so a v4 answer can never masquerade as v6 verification.
pub(super) async fn exit_ip_family(
    port: Option<u16>,
    timeout: Duration,
    ipv6: bool,
) -> Result<IpAddr> {
    // Race the providers first-success-wins instead of trying them
    // sequentially: a blackholed first provider previously cost its
    // full timeout before the second was even asked. Each attempt
    // gets its own fresh probe client (never pooled; see
    // probe_client_policy), so racing cannot reuse a stale route.
    let endpoints: &[(&str, bool)] = if ipv6 {
        &[
            ("https://api6.ipify.org", false),
            ("https://[2606:4700:4700::1111]/cdn-cgi/trace", true),
        ]
    } else {
        &[
            ("https://api4.ipify.org", false),
            ("https://1.1.1.1/cdn-cgi/trace", true),
        ]
    };
    type ExitAttempt = std::pin::Pin<Box<dyn std::future::Future<Output = Result<IpAddr>> + Send>>;
    let attempts: Vec<(String, ExitAttempt)> = endpoints
        .iter()
        .map(|(url, trace)| {
            let (url, trace) = (url.to_string(), *trace);
            let name = url.clone();
            let attempt = Box::pin(async move {
                let client = probe_client(port, timeout)?;
                let mut response = client
                    .get(&url)
                    .header(reqwest::header::CONNECTION, "close")
                    .send()
                    .await?
                    .error_for_status()?;
                let mut body = Vec::new();
                while let Some(chunk) = response.chunk().await? {
                    ensure!(
                        body.len() + chunk.len() <= 8192,
                        "exit IP response too large"
                    );
                    body.extend_from_slice(&chunk);
                }
                parse_exit_family(&body, trace, ipv6)
            }) as ExitAttempt;
            (name, attempt)
        })
        .collect();
    race_first_success(attempts).await.map_err(|error| {
        error.context(format!(
            "{} exit lookup failed",
            if ipv6 { "IPv6" } else { "IPv4" }
        ))
    })
}

/// Race futures first-success-wins; all failures are reported
/// together. Used for probe endpoints so one blackholed provider
/// cannot serialise the check behind its timeout.
pub(super) async fn race_first_success<T, Fut>(attempts: Vec<(String, Fut)>) -> Result<T>
where
    T: Send + 'static,
    Fut: std::future::Future<Output = Result<T>> + Send + 'static,
{
    let mut jobs = JoinSet::new();
    for (name, attempt) in attempts {
        jobs.spawn(async move { (name, attempt.await) });
    }
    let mut failures = Vec::new();
    while let Some(joined) = jobs.join_next().await {
        match joined {
            Ok((_, Ok(value))) => {
                jobs.abort_all();
                return Ok(value);
            }
            Ok((name, Err(error))) => failures.push(format!("{name}: {error:#}")),
            Err(error) => failures.push(format!("probe task failed: {error}")),
        }
    }
    bail!("all probe endpoints failed: {}", failures.join("; "))
}

/// Routine health probe planning (Phase 2 item 2.4).
///
/// In SSH mode the routine cycle is an SSH-level liveness ping
/// (keepalive global request, no channel, no third party) plus the
/// download-bytes gate in the monitor. Third-party HTTPS through
/// the tunnel still runs at startup/reconnect (attempt verification)
/// and every [`HTTPS_PROBE_EVERY_N_CYCLES`] routine cycles, and on
/// the cycle after any failure (suspect mode), so forwarding/DNS
/// breakage that SSH ping cannot see is still caught — at most
/// N healthy cycles later, immediately once anything looks wrong.
///
/// Capability learning: the first cycle runs HTTPS + ping together.
/// If ping fails while HTTPS passes, the server evidently does not
/// answer keepalive global requests; ping mode is disabled for the
/// session and HTTPS runs every cycle as before. A blackholed
/// tunnel fails both, so detection timing is unchanged (see
/// PHASE2-NOTES for the timing table).
pub const HTTPS_PROBE_EVERY_N_CYCLES: u64 = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbePlan {
    pub https: bool,
    pub ssh_ping: bool,
}

#[derive(Debug, Clone)]
pub struct ProbePlanner {
    ssh_mode: bool,
    cycle: u64,
    ping_supported: Option<bool>,
    last_failed: bool,
}
impl ProbePlanner {
    pub fn new(ssh_mode: bool) -> Self {
        Self {
            ssh_mode,
            cycle: 0,
            ping_supported: None,
            last_failed: false,
        }
    }
    pub fn plan(&self) -> ProbePlan {
        if !self.ssh_mode || self.ping_supported == Some(false) {
            return ProbePlan {
                https: true,
                ssh_ping: false,
            };
        }
        ProbePlan {
            https: self.ping_supported.is_none()
                || self.last_failed
                || self.cycle.is_multiple_of(HTTPS_PROBE_EVERY_N_CYCLES),
            ssh_ping: true,
        }
    }
    /// Record a finished cycle. `ping_ok` is None when no ping ran.
    pub fn record(&mut self, ping_ok: Option<bool>, https_ok: Option<bool>, overall_ok: bool) {
        match (ping_ok, https_ok) {
            // HTTPS passing while ping fails proves the tunnel is
            // alive but keepalive replies are not coming (server
            // ignores them, or stopped answering): fall back to
            // HTTPS every cycle rather than counting false failures.
            (Some(false), Some(true)) => self.ping_supported = Some(false),
            (Some(true), _) if self.ping_supported.is_none() => self.ping_supported = Some(true),
            _ => {}
        }
        self.last_failed = !overall_ok;
        self.cycle += 1;
    }
    #[cfg(test)]
    pub fn ping_supported(&self) -> Option<bool> {
        self.ping_supported
    }
}

/// Decides when a networking core needs an active check. An external core
/// keeps running, and answers its local port, whether or not the server is
/// reachable, so its health needs evidence. Received data is the best
/// evidence and costs nothing; a request is only sent without it.
#[derive(Debug, Default)]
pub struct CoreEvidence {
    last: Option<(u64, u64)>,
    verified: bool,
    quiet_cycles: u32,
}
#[derive(Debug, PartialEq, Eq)]
pub enum CoreCheck {
    /// Data arrived since the last cycle: the tunnel works.
    Proven,
    /// Idle and verified before: leave it alone.
    Quiet,
    /// No proof: send one small request through the tunnel.
    Test,
}
/// An idle, verified tunnel is tested again after this many 30s cycles.
pub const QUIET_CYCLES: u32 = 4;
impl CoreEvidence {
    /// `traffic` is the cumulative (upload, download) byte count, or None
    /// when the core provides no counters. `suspect`: the core reported
    /// failures to reach the server.
    pub fn next(&mut self, traffic: Option<(u64, u64)>, suspect: bool) -> CoreCheck {
        let previous = std::mem::replace(&mut self.last, traffic);
        if let (Some((_, before)), Some((_, now))) = (previous, traffic)
            && now > before
        {
            self.quiet_cycles = 0;
            self.verified = true;
            return CoreCheck::Proven;
        }
        // Data went out and nothing came back: suspicious, test now.
        let unanswered = suspect
            || match (previous, traffic) {
                (Some((before, _)), Some((now, _))) => now > before,
                _ => false,
            };
        self.quiet_cycles += 1;
        if self.verified && !unanswered && self.quiet_cycles < QUIET_CYCLES {
            return CoreCheck::Quiet;
        }
        self.quiet_cycles = 0;
        CoreCheck::Test
    }
    pub fn tested(&mut self, passed: bool) {
        self.verified = passed;
    }
}

/// One small HTTPS request through the local proxy port. Returns the exit
/// address when the default endpoints answered.
pub(super) async fn light_check(
    port: u16,
    timeout: Duration,
    endpoints: &[String],
) -> Result<Option<IpAddr>> {
    if endpoints.is_empty()
        && let Ok(ip) = exit_ip(Some(port), timeout).await
    {
        return Ok(Some(ip));
    }
    verify_with_timeout(Some(port), None, timeout, endpoints).await?;
    Ok(None)
}

/// Verified exit IPs cached across reconnects to the same endpoint
/// (Phase 2 item 2.2). Reuse skips only the blocking proxy-side
/// lookup; the system-side comparison in TUN readiness still runs,
/// and a background proxy re-check must confirm the cached value
/// before the exit is reported verified again.
#[derive(Debug, Clone)]
pub struct CachedExit {
    /// Endpoint identity (host:port) the exit was verified for.
    pub endpoint: String,
    pub ipv4: Option<IpAddr>,
    pub ipv6: Option<IpAddr>,
    pub verified_at: std::time::Instant,
}
/// Cached exits older than this are not reused.
pub const CACHED_EXIT_TTL: Duration = Duration::from_secs(3600);
impl CachedExit {
    pub fn usable_for(&self, endpoint: &str, now: std::time::Instant) -> bool {
        self.endpoint == endpoint
            && self.ipv4.is_some()
            && now.saturating_duration_since(self.verified_at) <= CACHED_EXIT_TTL
    }
}

/// Connection policy for every probe client.
///
/// Probe clients are NEVER cached or pooled. A pooled keep-alive
/// connection pins the route it was opened on: the first system-exit
/// check can race TUN route installation and open a direct connection,
/// and every readiness retry would then reuse that direct connection
/// and keep reporting the real exit IP for the whole deadline even
/// after TUN routes work (live macOS log, 2026-12-15: app traffic was
/// forwarded through TUN while readiness reported the direct exit for
/// 30s, three attempts in a row). The same staleness applies through
/// SOCKS after a reconnect (the pooled connection belongs to the dead
/// backend session). Probes run at most every few seconds, so a fresh
/// client with pooling disabled and `Connection: close` per request
/// costs little and guarantees each check observes current routing
/// and re-resolves DNS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ProbeClientPolicy {
    pub cached: bool,
    pub pool_max_idle_per_host: usize,
    pub connection_close: bool,
}
pub(super) fn probe_client_policy(_port: Option<u16>) -> ProbeClientPolicy {
    // Identical for system (None) and SOCKS (Some) probes: neither may
    // carry a connection across a route or backend change.
    ProbeClientPolicy {
        cached: false,
        pool_max_idle_per_host: 0,
        connection_close: true,
    }
}
fn probe_client(port: Option<u16>, timeout: Duration) -> Result<reqwest::Client> {
    let policy = probe_client_policy(port);
    debug_assert!(!policy.cached && policy.connection_close);
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .timeout(timeout)
        .pool_max_idle_per_host(policy.pool_max_idle_per_host)
        .redirect(reqwest::redirect::Policy::limited(3));
    if let Some(port) = port {
        builder = builder.proxy(reqwest::Proxy::all(format!("socks5h://127.0.0.1:{port}"))?);
    }
    Ok(builder.build()?)
}
#[cfg(test)]
pub(super) fn parse_exit(body: &[u8], trace: bool) -> Result<IpAddr> {
    parse_exit_family(body, trace, false)
}
pub(super) fn parse_exit_family(body: &[u8], trace: bool, ipv6: bool) -> Result<IpAddr> {
    let text = std::str::from_utf8(body)?;
    let value = if trace {
        text.lines()
            .find_map(|s| s.strip_prefix("ip="))
            .context("trace response has no IP")?
    } else {
        text.trim()
    };
    let ip: IpAddr = value.parse()?;
    ensure!(
        ip.is_ipv6() == ipv6,
        "expected an {} exit address",
        if ipv6 { "IPv6" } else { "IPv4" }
    );
    Ok(ip)
}

pub async fn verify(port: Option<u16>) -> Result<()> {
    verify_logged(port, None).await
}
pub(super) async fn verify_logged(port: Option<u16>, report: Option<&Reporter>) -> Result<()> {
    verify_with_timeout(port, report, Duration::from_secs(20), &[]).await
}
/// HTTPS verification racing the configured probe endpoints
/// (empty = built-in defaults) first-success-wins. The client is
/// fresh per verification and pooling is disabled, so every
/// endpoint attempt opens a new connection on current routing.
pub(super) async fn verify_with_timeout(
    port: Option<u16>,
    report: Option<&Reporter>,
    timeout: Duration,
    endpoints: &[String],
) -> Result<()> {
    let defaults: Vec<String> = crate::config::DEFAULT_PROBE_ENDPOINTS
        .iter()
        .map(|s| s.to_string())
        .collect();
    let urls: Vec<&str> = if endpoints.is_empty() {
        defaults.iter().map(String::as_str).collect()
    } else {
        endpoints.iter().map(String::as_str).collect()
    };
    check_endpoints(
        probe_client(port, timeout)?,
        &urls,
        report,
        if port.is_some() {
            "SOCKS (remote DNS)"
        } else {
            "system routes"
        },
        timeout,
    )
    .await
}
pub(super) async fn check_endpoints(
    client: reqwest::Client,
    urls: &[&str],
    report: Option<&Reporter>,
    route: &str,
    timeout: Duration,
) -> Result<()> {
    let mut jobs = JoinSet::new();
    for url in urls {
        let url = url.to_string();
        let client = client.clone();
        let report = report.cloned();
        let route = route.to_string();
        jobs.spawn(async move {
            let started = std::time::Instant::now();
            if let Some(r) = &report {
                r.event(
                    "INFO",
                    "HEALTH",
                    format!(
                        "Checking {url} via {route}; deadline={}s",
                        timeout.as_secs()
                    ),
                );
            }
            let result = match client
                .get(&url)
                .header(reqwest::header::CONNECTION, "close")
                .send()
                .await
            {
                Ok(response) if response.status().is_success() => Ok(()),
                Ok(response) => Err(format!("HTTP {}", response.status())),
                Err(error) => Err(request_failure(&error)),
            };
            if let Some(r) = &report {
                r.event(
                    if result.is_ok() { "INFO" } else { "WARN" },
                    "HEALTH",
                    format!(
                        "{url}: {} after {}ms",
                        result
                            .as_ref()
                            .err()
                            .map(String::as_str)
                            .unwrap_or("HTTPS check passed"),
                        started.elapsed().as_millis()
                    ),
                );
            }
            (url, result)
        });
    }
    let mut failures = Vec::new();
    while let Some(result) = jobs.join_next().await {
        match result {
            Ok((_, Ok(()))) => {
                jobs.abort_all();
                while jobs.join_next().await.is_some() {}
                return Ok(());
            }
            Ok((url, Err(reason))) => failures.push(format!("{url}: {reason}")),
            Err(error) => failures.push(format!("probe task failed: {error}")),
        }
    }
    bail!(
        "all HTTPS connectivity checks failed via {route} (deadline {}s per endpoint): {}",
        timeout.as_secs(),
        failures.join("; ")
    )
}
pub(super) fn request_failure(error: &reqwest::Error) -> String {
    use std::error::Error;
    let category = if error.is_timeout() {
        "timeout"
    } else if error.is_connect() {
        "connect/SOCKS/TLS failure"
    } else {
        "request failure"
    };
    let mut details = vec![format!("{category}: {error}")];
    let mut source = error.source();
    while let Some(error) = source {
        details.push(error.to_string());
        source = error.source();
        if details.len() == 8 {
            break;
        }
    }
    details.join(": ")
}

#[cfg(test)]
mod probe_budget_tests {
    use super::*;
    #[tokio::test]
    async fn slow_endpoints_are_capped_by_the_probe_budget() {
        // Every leg blackholes for 30s; the cycle must still finish at the
        // budget, not after sequential 20s health-timeouts.
        let started = std::time::Instant::now();
        let result = routine_probe_cycle(
            Duration::from_millis(300),
            Some(async {
                tokio::time::sleep(Duration::from_secs(30)).await;
                Ok(())
            }),
            async {
                tokio::time::sleep(Duration::from_secs(30)).await;
                Ok(())
            },
            Some(async {
                tokio::time::sleep(Duration::from_secs(30)).await;
                Ok(())
            }),
        )
        .await;
        assert!(result.is_err());
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "{:?}",
            started.elapsed()
        );
    }
    #[tokio::test]
    async fn parallel_legs_do_not_add_up() {
        // Three 400ms legs in parallel finish well under their 1.2s sum.
        let leg = || async {
            tokio::time::sleep(Duration::from_millis(400)).await;
            Ok(())
        };
        let started = std::time::Instant::now();
        let outcome = routine_probe_cycle(Duration::from_secs(5), Some(leg()), leg(), Some(leg()))
            .await
            .unwrap();
        assert!(
            matches!(outcome, ProbeOutcome::Healthy(Some(rtt)) if rtt < Duration::from_millis(900))
        );
        assert!(
            started.elapsed() < Duration::from_millis(900),
            "{:?}",
            started.elapsed()
        );
    }
    #[tokio::test]
    async fn dns_only_failure_is_degraded_not_a_tunnel_failure() {
        let outcome = routine_probe_cycle(
            Duration::from_secs(5),
            Some(async { bail!("resolver timed out") }),
            async { Ok(()) },
            Some(async { Ok(()) }),
        )
        .await
        .unwrap();
        assert!(matches!(outcome, ProbeOutcome::Degraded(_, Some(_))));
        // HTTPS failure is a tunnel failure even when DNS also fails.
        let result = routine_probe_cycle(
            Duration::from_secs(5),
            Some(async { bail!("resolver timed out") }),
            async { bail!("https blackholed") },
            None::<std::future::Ready<Result<()>>>,
        )
        .await;
        assert!(result.is_err());
    }
    #[tokio::test]
    async fn slow_dns_leg_timeout_is_degraded_when_https_passes() {
        // DNS leg blackholes past the budget, HTTPS passes fast:
        // degraded outcome naming the dns leg, not a tunnel failure.
        let outcome = routine_probe_cycle(
            Duration::from_millis(300),
            Some(async {
                tokio::time::sleep(Duration::from_secs(30)).await;
                Ok(())
            }),
            async { Ok(()) },
            Some(async { Ok(()) }),
        )
        .await
        .unwrap();
        match outcome {
            ProbeOutcome::Degraded(reason, _) => {
                assert!(reason.contains("dns leg timed out"), "{reason}")
            }
            other => panic!("expected Degraded, got {other:?}"),
        }
        // HTTPS leg itself timing out is still a tunnel failure
        // naming the https leg.
        let result = routine_probe_cycle(
            Duration::from_millis(300),
            Some(async { Ok(()) }),
            async {
                tokio::time::sleep(Duration::from_secs(30)).await;
                Ok(())
            },
            None::<std::future::Ready<Result<()>>>,
        )
        .await;
        let error = format!("{:#}", result.unwrap_err());
        assert!(error.contains("https"), "{error}");
    }
    #[tokio::test]
    async fn slow_dns_leg_does_not_pollute_tunnel_rtt_sample() {
        // Live log 2026-12-18: HTTPS leg 648ms, another leg stretched
        // the healthy cycle to the 5s budget, heartbeat p50=5000ms.
        let outcome = routine_probe_cycle(
            Duration::from_secs(5),
            Some(async {
                tokio::time::sleep(Duration::from_millis(600)).await;
                Ok(())
            }),
            async {
                tokio::time::sleep(Duration::from_millis(50)).await;
                Ok(())
            },
            None::<std::future::Ready<Result<()>>>,
        )
        .await
        .unwrap();
        assert!(
            matches!(outcome, ProbeOutcome::Healthy(Some(rtt)) if rtt < Duration::from_millis(300)),
            "{outcome:?}"
        );
    }
    #[test]
    fn probe_clients_are_never_cached_or_pooled() {
        // Regression (live macOS 2026-12-15): a cached, pooled system
        // client reused a direct connection opened before TUN routes
        // were effective, so readiness reported the real exit IP for
        // the full 30s while TUN traffic already flowed. System and
        // SOCKS probes alike must start fresh every check.
        for port in [None, Some(1082)] {
            let policy = probe_client_policy(port);
            assert!(!policy.cached, "probe client must not be cached");
            assert_eq!(policy.pool_max_idle_per_host, 0);
            assert!(policy.connection_close);
            // Construction succeeds for both variants.
            probe_client(port, Duration::from_secs(5)).unwrap();
        }
    }
    #[tokio::test]
    async fn each_probe_check_opens_a_fresh_connection() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let connections = Arc::new(AtomicUsize::new(0));
        let close_headers = Arc::new(AtomicUsize::new(0));
        let server = {
            let connections = connections.clone();
            let close_headers = close_headers.clone();
            tokio::spawn(async move {
                loop {
                    let Ok((mut stream, _)) = listener.accept().await else {
                        break;
                    };
                    connections.fetch_add(1, Ordering::SeqCst);
                    let close_headers = close_headers.clone();
                    tokio::spawn(async move {
                        let mut buf = [0u8; 4096];
                        let mut read = Vec::new();
                        loop {
                            match stream.read(&mut buf).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    read.extend_from_slice(&buf[..n]);
                                    if read.windows(4).any(|w| w == b"\r\n\r\n") {
                                        break;
                                    }
                                }
                            }
                        }
                        if String::from_utf8_lossy(&read)
                            .to_ascii_lowercase()
                            .contains("connection: close")
                        {
                            close_headers.fetch_add(1, Ordering::SeqCst);
                        }
                        let _ = stream
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n",
                            )
                            .await;
                        // Keep the socket open: a pooled client would
                        // reuse it for the next check instead of
                        // reconnecting, which is exactly the bug.
                        tokio::time::sleep(Duration::from_secs(10)).await;
                    });
                }
            })
        };
        let url = format!("http://{addr}/");
        for _ in 0..2 {
            check_endpoints(
                probe_client(None, Duration::from_secs(5)).unwrap(),
                &[&url],
                None,
                "system routes",
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        }
        assert_eq!(
            connections.load(Ordering::SeqCst),
            2,
            "each readiness check must open a fresh connection"
        );
        assert_eq!(close_headers.load(Ordering::SeqCst), 2);
        server.abort();
    }
    #[test]
    fn exit_check_retained_for_bypass_lan_only() {
        let mut c = Config::default();
        assert_eq!(exit_check_policy(&c).unwrap(), ExitCheckPolicy::Compare);
        c.flags.insert("bypass-lan".into(), "true".into());
        assert_eq!(exit_check_policy(&c).unwrap(), ExitCheckPolicy::Compare);
        c.flags.insert(
            "routing-rules".into(),
            r#"[{"kind":"domain","value":"example.com","action":"direct"}]"#.into(),
        );
        assert_eq!(
            exit_check_policy(&c).unwrap(),
            ExitCheckPolicy::SkipUserRules
        );
    }
    #[test]
    fn exit_ip_lookup_failure_downgrades_only_when_other_checks_pass() {
        use ExitIpDecision::*;
        assert_eq!(exit_ip_decision(true, false, true, true, true), Verified);
        assert_eq!(exit_ip_decision(true, true, false, false, false), Verified);
        assert_eq!(
            exit_ip_decision(false, false, true, true, true),
            UnverifiedProceed
        );
        assert_eq!(exit_ip_decision(false, true, true, true, true), Fail);
        assert_eq!(exit_ip_decision(false, false, false, true, true), Fail);
        assert_eq!(exit_ip_decision(false, false, true, false, true), Fail);
        assert_eq!(exit_ip_decision(false, false, true, true, false), Fail);
    }
    #[test]
    fn ipv6_exit_parsing_requires_a_v6_address() {
        assert_eq!(
            parse_exit_family(b"2001:db8::1\n", false, true)
                .unwrap()
                .to_string(),
            "2001:db8::1"
        );
        assert!(parse_exit_family(b"203.0.113.1", false, true).is_err());
        assert!(parse_exit_family(b"2001:db8::1", false, false).is_err());
    }
}

#[cfg(test)]
mod probe_planner_tests {
    use super::*;
    #[test]
    fn core_checks_run_only_without_evidence() {
        let mut e = CoreEvidence::default();
        // Never verified: test at once, and again after a failure.
        assert_eq!(e.next(Some((0, 0)), false), CoreCheck::Test);
        e.tested(false);
        assert_eq!(e.next(Some((0, 0)), false), CoreCheck::Test);
        e.tested(true);
        assert_eq!(e.next(Some((0, 0)), false), CoreCheck::Quiet);
        assert_eq!(e.next(Some((10, 900)), false), CoreCheck::Proven);
        // Requests without replies: the server may be gone.
        assert_eq!(e.next(Some((500, 900)), false), CoreCheck::Test);
        e.tested(true);
        for _ in 1..QUIET_CYCLES {
            assert_eq!(e.next(Some((500, 900)), false), CoreCheck::Quiet);
        }
        assert_eq!(e.next(Some((500, 900)), false), CoreCheck::Test);
        // The core says it cannot reach the server: test although idle.
        e.tested(true);
        assert_eq!(e.next(Some((500, 900)), true), CoreCheck::Test);
        // No counters: still checked, at the idle pace.
        e.tested(true);
        assert_eq!(e.next(None, false), CoreCheck::Quiet);
    }
    #[test]
    fn ssh_routine_cycles_ping_and_https_every_nth() {
        let mut planner = ProbePlanner::new(true);
        // First cycle learns capability: HTTPS + ping.
        assert_eq!(
            planner.plan(),
            ProbePlan {
                https: true,
                ssh_ping: true
            }
        );
        planner.record(Some(true), Some(true), true);
        assert_eq!(planner.ping_supported(), Some(true));
        let mut https_cycles = Vec::new();
        for cycle in 1..=20u64 {
            let plan = planner.plan();
            assert!(plan.ssh_ping, "cycle {cycle} must ping");
            if plan.https {
                https_cycles.push(cycle);
            }
            planner.record(Some(true), plan.https.then_some(true), true);
        }
        assert_eq!(https_cycles, vec![10, 20]);
    }
    #[test]
    fn failure_forces_https_next_cycle_and_unsupported_ping_falls_back() {
        let mut planner = ProbePlanner::new(true);
        planner.record(Some(true), Some(true), true);
        // Ping-only cycle fails (blackhole suspect): next cycle HTTPS.
        assert!(!planner.plan().https);
        planner.record(Some(false), None, false);
        assert!(planner.plan().https, "suspect cycle must run HTTPS");
        // HTTPS passes while ping fails: server ignores keepalives.
        planner.record(Some(false), Some(true), true);
        assert_eq!(planner.ping_supported(), Some(false));
        assert_eq!(
            planner.plan(),
            ProbePlan {
                https: true,
                ssh_ping: false
            }
        );
        // Xray mode: HTTPS every cycle, never ping.
        let planner = ProbePlanner::new(false);
        assert_eq!(
            planner.plan(),
            ProbePlan {
                https: true,
                ssh_ping: false
            }
        );
    }
    #[test]
    fn cached_exit_reuse_requires_same_endpoint_and_freshness() {
        let now = std::time::Instant::now();
        let cached = CachedExit {
            endpoint: "primary.example.com:443".into(),
            ipv4: Some("192.0.2.1".parse().unwrap()),
            ipv6: None,
            verified_at: now,
        };
        assert!(cached.usable_for("primary.example.com:443", now));
        assert!(!cached.usable_for("backup.example.com:443", now));
        assert!(!cached.usable_for(
            "primary.example.com:443",
            now + CACHED_EXIT_TTL + Duration::from_secs(1)
        ));
    }
    #[tokio::test]
    async fn race_first_success_does_not_wait_for_blackholed_endpoint() {
        let started = std::time::Instant::now();
        let value = race_first_success(vec![
            (
                "slow".to_string(),
                Box::pin(async {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    Ok::<_, anyhow::Error>(1)
                })
                    as std::pin::Pin<Box<dyn std::future::Future<Output = Result<i32>> + Send>>,
            ),
            (
                "fast".to_string(),
                Box::pin(async { Ok::<_, anyhow::Error>(2) }),
            ),
        ])
        .await
        .unwrap();
        assert_eq!(value, 2);
        assert!(started.elapsed() < Duration::from_secs(2));
        let error = race_first_success(vec![
            (
                "a".to_string(),
                Box::pin(async { anyhow::bail!("refused") })
                    as std::pin::Pin<Box<dyn std::future::Future<Output = Result<i32>> + Send>>,
            ),
            (
                "b".to_string(),
                Box::pin(async { anyhow::bail!("timed out") }),
            ),
        ])
        .await
        .unwrap_err();
        let text = format!("{error:#}");
        assert!(
            text.contains("a: refused") && text.contains("b: timed out"),
            "{text}"
        );
    }
}
