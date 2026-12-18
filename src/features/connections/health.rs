//! Connectivity and readiness service
//!
//! Performs bounded HTTPS/DNS checks, policy-aware route checks and core/SSH liveness monitoring.

use super::status::Reporter;
use crate::config::Config;
use crate::recovery::{HealthGate, ProbeFailureDecision};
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
            tokio::time::sleep(Duration::from_millis(200)).await;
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

/// Outcome of one routine probe cycle. `DnsDegraded` means HTTPS through the
/// tunnel and owned routes are healthy but system DNS resolution failed:
/// a resolver outage must not restart a healthy tunnel (roadmap D-1), so it
/// is surfaced as degraded health without counting toward the restart gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeOutcome {
    Healthy,
    DnsDegraded(String),
}

// Probe work runs independently so child exits and cancellation stay responsive.
pub(super) async fn monitor_connection<F, P, Fut>(
    cancel: CancellationToken,
    r: Reporter,
    mut alive: F,
    mut probe: P,
    liveness_period: Duration,
    health_period: Duration,
) -> Result<()>
where
    F: FnMut() -> Result<()>,
    P: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<ProbeOutcome>> + Send + 'static,
{
    let mut probes = JoinSet::new();
    let mut gate = HealthGate::default();
    let probe_requested = r.0.lock().unwrap().probe_requested.clone();
    // Suspect mode: after the first failed probe the cadence drops from the
    // healthy period (30s) to SUSPECT_PROBE_INTERVAL (4s) until a probe
    // succeeds, so a black-holed tunnel is confirmed in ~12s, not ~90s.
    // Scale with the configured period so short test periods stay short;
    // with the production 30s period this is exactly 4s.
    let suspect_period = crate::recovery::SUSPECT_PROBE_INTERVAL.min(health_period / 4);
    // Traffic snapshot at the previous probe completion (or monitor
    // start). A failed probe is judged against the bytes that moved
    // since then: under a saturating download the probe queues behind
    // user data and times out on a healthy tunnel, so flowing traffic
    // suppresses the restart instead of counting toward it.
    let mut last_traffic: Option<(u64, std::time::Instant)> = r
        .traffic_bytes()
        .map(|bytes| (bytes, std::time::Instant::now()));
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
                    r.record_probe(probe_duration, checked.is_ok());
                    // Bytes moved since the previous probe completed.
                    let traffic_window = match (last_traffic, r.traffic_bytes()) {
                        (Some((before, at)), Some(now_bytes)) => {
                            Some((now_bytes.saturating_sub(before), at.elapsed()))
                        }
                        _ => None,
                    };
                    last_traffic =
                        r.traffic_bytes().map(|bytes| (bytes, std::time::Instant::now()));
                    match checked {
                        Ok(ProbeOutcome::Healthy)=>{
                            if gate.suspect() {
                                r.event("INFO","HEALTH","Probe recovered; returning to the routine health interval");
                            }
                            gate.recovered();r.health("healthy","");
                            health.as_mut().reset(tokio::time::Instant::now()+health_period);
                        },
                        Ok(ProbeOutcome::DnsDegraded(reason))=>{
                            // Tunnel verified healthy; only DNS is failing.
                            // Do not count toward restart, but stay on the
                            // suspect cadence so recovery is noticed quickly.
                            gate.recovered();
                            r.health("degraded", &format!("DNS resolution failing while tunnel HTTPS is healthy: {reason}"));
                            r.event("WARN","HEALTH",format!("DNS-only probe failure (tunnel healthy, not restarting): {reason}"));
                            health.as_mut().reset(tokio::time::Instant::now()+suspect_period);
                        },
                        Err(error)=>{
                            let decision = gate.failed_with_traffic(traffic_window);
                            let traffic_note = match traffic_window {
                                Some((bytes, window)) => format!(
                                    "{} KiB transferred in {:.1}s (~{} KiB/s)",
                                    bytes / 1024,
                                    window.as_secs_f64(),
                                    (bytes as f64 / window.as_secs_f64().max(0.001) / 1024.0) as u64
                                ),
                                None => "byte counters unavailable".to_string(),
                            };
                            match decision {
                                ProbeFailureDecision::SuppressedUnderLoad => {
                                    // Flowing data proves the tunnel alive;
                                    // the probe was queued behind bulk
                                    // traffic. Degraded, not restarting.
                                    r.health("degraded", &format!("probe failed under load while traffic is flowing: {error}"));
                                    r.event("WARN","HEALTH",format!("Probe cycle failed after {}ms under load ({traffic_note}); traffic is flowing so the tunnel is alive — not counting toward restart, next probe in {}s: {error:#}",probe_duration.as_millis(),suspect_period.as_secs()));
                                }
                                ProbeFailureDecision::Counted | ProbeFailureDecision::Restart => {
                                    r.health("degraded", &error.to_string());
                                    r.event("WARN","HEALTH",format!("Probe cycle failed {}/{} after {}ms with traffic stalled ({traffic_note}): {error:#}; next probe in {}s (suspect mode)",gate.failures(),crate::recovery::HEALTH_FAILURE_LIMIT,probe_duration.as_millis(),suspect_period.as_secs()));
                                    if decision == ProbeFailureDecision::Restart {
                                        return Err(error.context("three consecutive health probe cycles failed with traffic stalled"));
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
/// alone (HTTPS + routes healthy) is `DnsDegraded`, never a restart reason.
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
    if let Some(dns) = dns {
        jobs.spawn(async move { ("dns", dns.await) });
    }
    jobs.spawn(async move { ("https", https.await) });
    if let Some(routes) = routes {
        jobs.spawn(async move { ("routes", routes.await) });
    }
    let collect = async {
        let mut dns_error = None;
        let mut tunnel_error = None;
        while let Some(result) = jobs.join_next().await {
            match result {
                Ok(("dns", Err(error))) => dns_error = Some(error),
                Ok((_, Err(error))) => {
                    if tunnel_error.is_none() {
                        tunnel_error = Some(error);
                    }
                }
                Ok(_) => {}
                Err(error) => {
                    if tunnel_error.is_none() {
                        tunnel_error = Some(anyhow::anyhow!("probe task failed: {error}"));
                    }
                }
            }
        }
        (dns_error, tunnel_error)
    };
    let (dns_error, tunnel_error) = match tokio::time::timeout(budget, collect).await {
        Ok(pair) => pair,
        Err(_) => {
            return Err(anyhow::anyhow!(
                "routine probe cycle exceeded its {}s budget; treating the tunnel as unresponsive",
                budget.as_secs()
            )
            .context(crate::recovery::FailureCategory::Connectivity));
        }
    };
    if let Some(error) = tunnel_error {
        return Err(error);
    }
    if let Some(error) = dns_error {
        return Ok(ProbeOutcome::DnsDegraded(format!("{error:#}")));
    }
    Ok(ProbeOutcome::Healthy)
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
    let client = probe_client(port, timeout)?;
    let endpoints: &[(&str, bool)] = if ipv6 {
        &[("https://api6.ipify.org", false)]
    } else {
        &[
            ("https://api4.ipify.org", false),
            ("https://1.1.1.1/cdn-cgi/trace", true),
        ]
    };
    let mut failures = Vec::new();
    for (url, trace) in endpoints {
        let result: Result<IpAddr> = async {
            let mut response = client
                .get(*url)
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
            parse_exit_family(&body, *trace, ipv6)
        }
        .await;
        match result {
            Ok(ip) => return Ok(ip),
            Err(error) => failures.push(format!("{url}: {error:#}")),
        }
    }
    bail!(
        "{} exit lookup failed: {}",
        if ipv6 { "IPv6" } else { "IPv4" },
        failures.join("; ")
    )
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
    verify_with_timeout(port, report, Duration::from_secs(20)).await
}
pub(super) async fn verify_with_timeout(
    port: Option<u16>,
    report: Option<&Reporter>,
    timeout: Duration,
) -> Result<()> {
    check_endpoints(
        probe_client(port, timeout)?,
        &[
            "https://api.ipify.org",
            "https://www.cloudflare.com/cdn-cgi/trace",
        ],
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
        assert_eq!(outcome, ProbeOutcome::Healthy);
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
        assert!(matches!(outcome, ProbeOutcome::DnsDegraded(_)));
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
