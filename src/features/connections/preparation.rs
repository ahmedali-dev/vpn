//! Connection preparation service
//!
//! Resolves upstream endpoints and validates route exclusions before networking starts.
//! The result is cached by the orchestrator across reconnects: re-resolving
//! on every attempt is slow, and while the TUN is held fail-closed the
//! system resolver is hijacked into the (down) tunnel, so reconnects must
//! dial the cached address. After a network change server names are looked up
//! again: past the held TUN on Linux (`held_lookup`), elsewhere after one
//! fail-closed attempt with the cached endpoint. Slow retry without a held
//! TUN also starts with a fresh lookup.
//!
//! Phase 2: the primary endpoint, every backup endpoint and the
//! upstream proxy are resolved concurrently, and the exclusion set
//! covers all of them, so endpoint rotation while the TUN is held
//! needs no re-resolution (the resolver is hijacked then) and no TUN
//! restart. Last-known-good endpoint IPs are persisted next to the
//! profile database (endpoint IPs + timestamp only, no secrets) and
//! used as a fallback when fresh resolution fails, e.g. a captive
//! portal breaking DNS while the server itself is reachable.

use super::status::Reporter;
use crate::config::Config;
use crate::config::parse_proxy;
use crate::transport;
use anyhow::Context;
use anyhow::Result;
use anyhow::ensure;
use std::net::IpAddr;
use std::path::Path;
use std::path::PathBuf;
use std::time::Duration;
use tokio::net::lookup_host;
use tokio::task::JoinSet;

/// How long persisted last-known-good endpoint IPs may be used as a
/// resolution fallback. Endpoint IPs rotate; a week-old address is
/// still more useful than no address when DNS is broken, and TLS /
/// host-key verification still gates whatever answers there.
pub const PERSISTED_ENDPOINT_TTL: Duration = Duration::from_secs(7 * 24 * 3600);

/// One resolved endpoint (primary or backup) with its dial candidates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ResolvedEndpoint {
    pub host: String,
    pub port: u16,
    /// Dial candidates, IPv4-preferred first, deduplicated.
    pub dial_addresses: Vec<String>,
}

/// Resolved upstream endpoints plus the route exclusions derived from
/// them. Restoring it into a fresh attempt reproduces exactly the
/// dial addresses and TUN exclusions of the attempt that resolved it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct EndpointCache {
    pub excluded: Vec<String>,
    pub dial_address: Option<String>,
    pub proxy_dial_address: Option<String>,
    /// Primary endpoint dial candidates.
    pub dial_addresses: Vec<String>,
    pub proxy_dial_addresses: Vec<String>,
    /// Every endpoint in failover order with its candidates.
    pub endpoints: Vec<ResolvedEndpoint>,
    /// Network generation at resolution time; a different generation means
    /// the physical network changed since resolution.
    pub generation: u64,
}

impl EndpointCache {
    #[cfg(test)]
    pub fn apply(&self, c: &mut Config) {
        self.apply_rotated(c, 0);
    }
    /// Applies the cache with the dial address rotated by `attempt`
    /// (0 = preferred address, 1 = next, wrapping).
    #[cfg(test)]
    pub fn apply_rotated(&self, c: &mut Config, attempt: u64) {
        self.apply_for_endpoint(c, 0, attempt);
    }
    /// Applies the cache for failover endpoint `endpoint`, rotating
    /// its dial candidates by `attempt`. Also writes the full
    /// candidate list to the internal `dial-addresses` flag so the
    /// transport can race connects across them (Happy Eyeballs).
    pub fn apply_for_endpoint(&self, c: &mut Config, endpoint: usize, attempt: u64) {
        let candidates: &[String] = match self.endpoints.get(endpoint) {
            Some(resolved) => &resolved.dial_addresses,
            None => &self.dial_addresses,
        };
        let rotated = |list: &[String], fallback: &Option<String>| -> Option<String> {
            if list.is_empty() {
                fallback.clone()
            } else {
                Some(list[(attempt as usize) % list.len()].clone())
            }
        };
        let dial = rotated(candidates, &self.dial_address);
        let proxy = rotated(&self.proxy_dial_addresses, &self.proxy_dial_address);
        match &dial {
            Some(value) => {
                c.flags.insert("dial-address".into(), value.clone());
            }
            None => {
                c.flags.remove("dial-address");
            }
        }
        if candidates.is_empty() {
            c.flags.remove("dial-addresses");
        } else {
            let start = (attempt as usize) % candidates.len();
            let mut ordered: Vec<&String> = candidates[start..].iter().collect();
            ordered.extend(&candidates[..start]);
            c.flags.insert(
                "dial-addresses".into(),
                ordered
                    .iter()
                    .map(|s| s.as_str())
                    .collect::<Vec<_>>()
                    .join(","),
            );
        }
        if c.mode() == "wireguard" {
            // Every peer is used at the same time, so each needs an address.
            let peers: Vec<String> = self
                .endpoints
                .iter()
                .map(|peer| {
                    rotated(&peer.dial_addresses, &None).unwrap_or_else(|| peer.host.clone())
                })
                .collect();
            c.flags.insert("peer-addresses".into(), peers.join(","));
        }
        match &proxy {
            Some(value) => {
                c.flags.insert("proxy-dial-address".into(), value.clone());
            }
            None => {
                c.flags.remove("proxy-dial-address");
            }
        }
        if self.proxy_dial_addresses.is_empty() {
            c.flags.remove("proxy-dial-addresses");
        } else {
            c.flags.insert(
                "proxy-dial-addresses".into(),
                self.proxy_dial_addresses.join(","),
            );
        }
    }

    /// Host names among the endpoints; IP addresses need no lookup.
    pub fn host_names(&self, proxy_host: Option<&str>) -> Vec<String> {
        let mut names: Vec<String> = Vec::new();
        for host in self
            .endpoints
            .iter()
            .map(|e| e.host.as_str())
            .chain(proxy_host)
        {
            if host.parse::<IpAddr>().is_err() && !names.iter().any(|n| n == host) {
                names.push(host.into());
            }
        }
        names
    }
    /// Dials `host` at these addresses from now on. The exclusions only grow:
    /// they must match the held TUN, which cannot drop its initial ones.
    pub fn set_addresses(&mut self, host: &str, proxy_host: Option<&str>, ips: &[IpAddr]) {
        let candidates = ordered_candidates(ips);
        for endpoint in self.endpoints.iter_mut().filter(|e| e.host == host) {
            endpoint.dial_addresses = candidates.clone();
        }
        if let Some(first) = self.endpoints.first() {
            self.dial_addresses = first.dial_addresses.clone();
            self.dial_address = self.dial_addresses.first().cloned();
        }
        if proxy_host == Some(host) {
            self.proxy_dial_address = candidates.first().cloned();
            self.proxy_dial_addresses = candidates;
        }
        self.excluded.extend(ips.iter().map(route));
        self.excluded.sort();
        self.excluded.dedup();
    }

    fn capture(c: &Config, excluded: Vec<String>, generation: u64) -> Self {
        Self {
            excluded,
            dial_address: c.flags.get("dial-address").cloned(),
            proxy_dial_address: c.flags.get("proxy-dial-address").cloned(),
            dial_addresses: Vec::new(),
            proxy_dial_addresses: Vec::new(),
            endpoints: Vec::new(),
            generation,
        }
    }
}

/// Persisted last-known-good endpoint IPs. IPs and timestamps only:
/// no secrets, and only the endpoint hosts the user configured.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
pub(super) struct PersistedEndpoints {
    pub version: u32,
    pub entries: Vec<PersistedEntry>,
}
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
pub(super) struct PersistedEntry {
    pub host: String,
    pub port: u16,
    pub ips: Vec<String>,
    /// Unix seconds when these addresses were resolved successfully.
    pub resolved_at: u64,
}
impl PersistedEndpoints {
    pub fn lookup(&self, host: &str, port: u16, now_unix: u64) -> Option<Vec<String>> {
        let entry = self
            .entries
            .iter()
            .find(|e| e.host.eq_ignore_ascii_case(host) && e.port == port)?;
        if now_unix.saturating_sub(entry.resolved_at) > PERSISTED_ENDPOINT_TTL.as_secs() {
            return None;
        }
        let ips: Vec<String> = entry
            .ips
            .iter()
            .filter(|ip| ip.parse::<IpAddr>().is_ok())
            .cloned()
            .collect();
        (!ips.is_empty()).then_some(ips)
    }
    pub fn record(&mut self, host: &str, port: u16, ips: Vec<String>, now_unix: u64) {
        self.entries
            .retain(|e| !(e.host.eq_ignore_ascii_case(host) && e.port == port));
        self.entries.push(PersistedEntry {
            host: host.to_string(),
            port,
            ips,
            resolved_at: now_unix,
        });
        self.entries.sort_by_key(|e| e.resolved_at);
        let excess = self.entries.len().saturating_sub(32);
        self.entries.drain(..excess);
    }
}

/// Default persistence path: alongside the profile database in the
/// app config directory.
pub(super) fn persisted_path() -> Option<PathBuf> {
    dirs::config_dir().map(|dir| dir.join("TunnelNestRust/endpoint-cache.json"))
}

/// Load persisted endpoints; a missing or corrupt file is simply an
/// empty cache (never an error: this is an optimisation fallback).
pub(super) fn load_persisted(path: &Path) -> PersistedEndpoints {
    let empty = PersistedEndpoints {
        version: 1,
        entries: Vec::new(),
    };
    let Ok(data) = std::fs::read(path) else {
        return empty;
    };
    if data.len() > 262_144 {
        return empty;
    }
    match serde_json::from_slice::<PersistedEndpoints>(&data) {
        Ok(parsed) if parsed.version == 1 => parsed,
        _ => empty,
    }
}

/// Atomically persist (write temp + rename in the same directory).
pub(super) fn save_persisted(path: &Path, value: &PersistedEndpoints) -> Result<()> {
    let parent = path.parent().context("endpoint cache has no parent")?;
    std::fs::create_dir_all(parent)?;
    let tmp = parent.join(format!(".endpoint-cache.json.tmp-{}", std::process::id()));
    std::fs::write(&tmp, serde_json::to_vec(value)?)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Ordered candidate list: IPv4 first (preferred), then IPv6,
/// deduplicated, resolution order preserved within each family.
fn ordered_candidates(ips: &[IpAddr]) -> Vec<String> {
    let mut ordered: Vec<String> = Vec::new();
    for ip in ips
        .iter()
        .filter(|x| x.is_ipv4())
        .chain(ips.iter().filter(|x| x.is_ipv6()))
    {
        let text = ip.to_string();
        if !ordered.contains(&text) {
            ordered.push(text);
        }
    }
    ordered
}

/// Parses a DoH JSON response (application/dns-json): A/AAAA
/// answers only, bounded, unparseable entries skipped.
pub(super) fn parse_doh_response(body: &[u8]) -> Vec<IpAddr> {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(body) else {
        return Vec::new();
    };
    if value["Status"].as_u64() != Some(0) {
        return Vec::new();
    }
    let mut ips = Vec::new();
    if let Some(answers) = value["Answer"].as_array() {
        for answer in answers.iter().take(64) {
            if matches!(answer["type"].as_u64(), Some(1) | Some(28))
                && let Some(ip) = answer["data"]
                    .as_str()
                    .and_then(|d| d.parse::<IpAddr>().ok())
                && !ip.is_unspecified()
                && !ip.is_loopback()
                && !ip.is_multicast()
                && !ips.contains(&ip)
            {
                ips.push(ip);
            }
            if ips.len() >= 16 {
                break;
            }
        }
    }
    ips
}

/// One DoH JSON query for A and AAAA, raced concurrently.
/// Production callers pass the validated https endpoint; the
/// scheme check lives in config validation.
async fn doh_resolve(url: &str, host: &str) -> Result<Vec<IpAddr>> {
    ensure!(
        host.parse::<IpAddr>().is_err()
            && !host.is_empty()
            && host.len() <= 253
            && host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_')),
        "invalid hostname for DoH bootstrap"
    );
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .pool_max_idle_per_host(0)
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let mut jobs = JoinSet::new();
    for record_type in ["A", "AAAA"] {
        let client = client.clone();
        let query = format!("{url}?name={host}&type={record_type}");
        jobs.spawn(async move {
            let response = client
                .get(&query)
                .header("accept", "application/dns-json")
                .send()
                .await?;
            ensure!(response.status().is_success(), "DoH query failed");
            let body = response.bytes().await?;
            ensure!(body.len() <= 65536, "DoH response too large");
            Ok::<Vec<IpAddr>, anyhow::Error>(parse_doh_response(&body))
        });
    }
    let mut ips = Vec::new();
    while let Some(joined) = jobs.join_next().await {
        if let Ok(Ok(found)) = joined {
            for ip in found {
                if !ips.contains(&ip) {
                    ips.push(ip);
                }
            }
        }
    }
    ensure!(!ips.is_empty(), "DoH bootstrap returned no addresses");
    Ok(ips)
}

fn route(ip: &IpAddr) -> String {
    format!("{ip}/{}", if ip.is_ipv4() { 32 } else { 128 })
}

/// Host of the configured upstream proxy, if any.
pub(super) fn proxy_host(c: &Config) -> Option<String> {
    let proxy = c.get("proxy", "");
    if proxy.is_empty() {
        return None;
    }
    let parsed = parse_proxy(proxy).ok()?;
    Some(parsed.host_str()?.trim_matches(['[', ']']).into())
}

/// Looks the server names up past the held TUN and lets it pass addresses that
/// are new. True when every name was found; otherwise the caller goes on with
/// the cached addresses and tries again before the next attempt.
pub(super) async fn refresh_held(
    cache: &mut EndpointCache,
    hold: &mut super::tun_hold::TunHold,
    c: &Config,
    r: &Reporter,
) -> Result<bool> {
    use super::held_lookup;
    let device = crate::tun::Settings::from_config(c)?;
    let resolvers: Vec<std::net::SocketAddr> = held_lookup::physical_resolvers(|ip| {
        let bits = if ip.is_ipv4() { 32 } else { 128 };
        device.addresses.iter().any(|a| a.overlaps(ip, bits))
    })
    .into_iter()
    .map(|ip| (ip, 53).into())
    .collect();
    let proxy = proxy_host(c);
    let mut jobs = JoinSet::new();
    for host in cache.host_names(proxy.as_deref()) {
        let resolvers = resolvers.clone();
        jobs.spawn(async move {
            let found = held_lookup::lookup(&host, &resolvers).await;
            (host, found)
        });
    }
    let mut updated = cache.clone();
    let mut complete = true;
    while let Some(joined) = jobs.join_next().await {
        match joined? {
            (host, Ok(ips)) => {
                r.event(
                    "INFO",
                    "DNS",
                    format!(
                        "Resolved {host} outside the held TUN: {ips:?}; other traffic stays blocked"
                    ),
                );
                updated.set_addresses(&host, proxy.as_deref(), &ips);
            }
            (_, Err(error)) => {
                complete = false;
                r.event(
                    "WARN",
                    "DNS",
                    format!("{error:#}; using the cached address, traffic stays blocked"),
                );
            }
        }
    }
    // The cache may only name addresses the TUN really lets pass.
    hold.allow_upstreams(updated.excluded.clone()).await?;
    *cache = updated;
    Ok(complete)
}

async fn resolve_one(host: String, port: u16) -> Result<Vec<IpAddr>> {
    let ips: Vec<IpAddr> = tokio::time::timeout(
        Duration::from_secs(10),
        lookup_host(transport::authority(&host, port)),
    )
    .await
    .with_context(|| format!("resolving {host} timed out"))??
    .map(|x| x.ip())
    .collect();
    ensure!(
        !ips.is_empty(),
        "upstream DNS returned no addresses for {host}"
    );
    Ok(ips)
}

pub(super) async fn prepare(
    c: &mut Config,
    r: &Reporter,
    generation: u64,
    targets: &[(String, u16)],
    current_endpoint: usize,
) -> Result<EndpointCache> {
    prepare_with_persistence(
        c,
        r,
        generation,
        targets,
        current_endpoint,
        persisted_path().as_deref(),
    )
    .await
}

/// Other ways to find a server when the normal lookup fails.
async fn fallback_addresses(
    c: &Config,
    r: &Reporter,
    persisted: Option<&PersistedEndpoints>,
    host: &str,
    port: u16,
    error: &anyhow::Error,
) -> Option<Vec<String>> {
    // Fallback order: DoH bootstrap (fresh, only when
    // the user enabled it — the query goes direct
    // pre-tunnel and reveals the endpoint hostname to
    // the resolver), then persisted last-known-good.
    let mut fallback = None;
    if let Some(doh_url) = c.dns_bootstrap_url() {
        match doh_resolve(&doh_url, host).await {
            Ok(ips) => {
                r.event(
                                "WARN",
                                "DNS",
                                format!(
                                    "Resolving {host} failed ({error:#}); DNS-over-HTTPS bootstrap returned {} address(es) (query sent direct pre-tunnel, as enabled); TLS/host-key verification still applies",
                                    ips.len()
                                ),
                            );
                fallback = Some(ips.iter().map(|ip| ip.to_string()).collect::<Vec<_>>());
            }
            Err(doh_error) => {
                r.event(
                                "WARN",
                                "DNS",
                                format!(
                                    "DNS-over-HTTPS bootstrap for {host} failed ({doh_error:#}); falling back to last-known-good addresses if any"
                                ),
                            );
            }
        }
    }
    if fallback.is_none() {
        fallback = persisted.and_then(|p| p.lookup(host, port, now_unix()));
        if let Some(ips) = &fallback {
            r.event(
                            "WARN",
                            "DNS",
                            format!(
                                "Resolving {host} failed ({error:#}); using last-known-good endpoint addresses ({}); TLS/host-key verification still applies",
                                ips.join(", ")
                            ),
                        );
        }
    }
    fallback
}

/// The user's upstream proxy, which must be reachable past the tunnel.
fn proxy_target(c: &Config) -> Result<Option<(String, u16)>> {
    if c.get("proxy", "").is_empty() {
        return Ok(None);
    }
    let parsed = parse_proxy(c.get("proxy", ""))?;
    Ok(Some((
        parsed
            .host_str()
            .context("proxy host missing")?
            .trim_matches(['[', ']'])
            .into(),
        parsed
            .port_or_known_default()
            .context("proxy port missing")?,
    )))
}

pub(super) async fn prepare_with_persistence(
    c: &mut Config,
    r: &Reporter,
    generation: u64,
    targets: &[(String, u16)],
    current_endpoint: usize,
    persist_path: Option<&Path>,
) -> Result<EndpointCache> {
    for flag in [
        "dial-address",
        "dial-addresses",
        "proxy-dial-address",
        "proxy-dial-addresses",
    ] {
        c.flags.remove(flag);
    }
    // Targets come from the orchestrator's original endpoint list:
    // the config's -H/-P may already point at a backup after
    // rotation, and re-deriving would duplicate it.
    let mut endpoint_targets: Vec<(String, u16)> = targets.to_vec();
    if endpoint_targets.is_empty() {
        if c.mode() == "wireguard" {
            endpoint_targets = crate::network::targets(c)?;
        } else if c.mode() != "ssh" && c.get("v2ray-config", "").is_empty() {
            let p = c.protocol()?;
            endpoint_targets.push((p.address, p.port as u16));
        } else {
            return Ok(EndpointCache::capture(c, Vec::new(), generation));
        }
    }
    let proxy_target = proxy_target(c)?;

    let persisted = persist_path.map(load_persisted);
    // Resolve every target concurrently: primary, backups and proxy
    // in parallel instead of serially (each lookup may take seconds
    // on a slow resolver; serial backup resolution would tax every
    // connect for a fallback that may never be used).
    enum Job {
        Endpoint(usize),
        Proxy,
    }
    let mut jobs = JoinSet::new();
    for (index, (host, port)) in endpoint_targets.iter().enumerate() {
        r.event(
            "INFO",
            "DNS",
            format!(
                "Resolving {host} before tunnel activation{}",
                if index == 0 { "" } else { " (backup endpoint)" }
            ),
        );
        let (host, port) = (host.clone(), *port);
        jobs.spawn(async move { (Job::Endpoint(index), resolve_one(host, port).await) });
    }
    if let Some((host, port)) = &proxy_target {
        r.event(
            "INFO",
            "DNS",
            format!("Resolving {host} before tunnel activation (upstream proxy)"),
        );
        let (host, port) = (host.clone(), *port);
        jobs.spawn(async move { (Job::Proxy, resolve_one(host, port).await) });
    }
    let mut endpoint_ips: Vec<Option<Vec<IpAddr>>> = vec![None; endpoint_targets.len()];
    let mut proxy_ips: Option<Vec<IpAddr>> = None;
    let mut first_error: Option<anyhow::Error> = None;
    while let Some(joined) = jobs.join_next().await {
        match joined {
            Ok((Job::Endpoint(index), Ok(ips))) => endpoint_ips[index] = Some(ips),
            Ok((Job::Proxy, Ok(ips))) => proxy_ips = Some(ips),
            Ok((job, Err(error))) => {
                let (host, port) = match &job {
                    Job::Endpoint(index) => &endpoint_targets[*index],
                    Job::Proxy => match &proxy_target {
                        Some(target) => target,
                        None => &endpoint_targets[0],
                    },
                };
                let fallback =
                    fallback_addresses(c, r, persisted.as_ref(), host, *port, &error).await;
                match fallback {
                    Some(ips) => {
                        let parsed: Vec<IpAddr> =
                            ips.iter().filter_map(|ip| ip.parse().ok()).collect();
                        match job {
                            Job::Endpoint(index) => endpoint_ips[index] = Some(parsed),
                            Job::Proxy => proxy_ips = Some(parsed),
                        }
                    }
                    None => {
                        if first_error.is_none() {
                            first_error = Some(error);
                        }
                    }
                }
            }
            Err(error) => {
                if first_error.is_none() {
                    first_error = Some(anyhow::anyhow!("DNS preparation task failed: {error}"));
                }
            }
        }
    }
    // The primary endpoint and the proxy must resolve (or fall back);
    // a backup that cannot resolve now keeps its slot with an empty
    // candidate list (dial by hostname) instead of failing the
    // connection.
    if endpoint_ips[0].is_none() || (proxy_target.is_some() && proxy_ips.is_none()) {
        return Err(
            first_error.unwrap_or_else(|| anyhow::anyhow!("upstream DNS preparation failed"))
        );
    }
    let resolved = Resolved {
        targets: &endpoint_targets,
        ips: &endpoint_ips,
        proxy: proxy_target.zip(proxy_ips),
    };
    let known = persisted.map(|p| p.entries).unwrap_or_default();
    let cache = resolved.into_cache(r, known, persist_path, generation);
    cache.apply_for_endpoint(c, current_endpoint, 0);
    Ok(cache)
}

/// What the lookups found. None: this address could not be resolved.
struct Resolved<'a> {
    targets: &'a [(String, u16)],
    ips: &'a [Option<Vec<IpAddr>>],
    proxy: Option<((String, u16), Vec<IpAddr>)>,
}

fn whole_address(ip: &IpAddr) -> String {
    format!("{ip}/{}", if ip.is_ipv4() { 32 } else { 128 })
}

impl Resolved<'_> {
    /// Keeps the addresses for later attempts, and on disk for the next time
    /// that a lookup fails.
    fn into_cache(
        self,
        r: &Reporter,
        known: Vec<PersistedEntry>,
        persist_path: Option<&Path>,
        generation: u64,
    ) -> EndpointCache {
        let mut excluded: Vec<String> = Vec::new();
        let mut endpoints: Vec<ResolvedEndpoint> = Vec::new();
        let mut fresh = PersistedEndpoints {
            version: 1,
            entries: known,
        };
        for (index, (host, port)) in self.targets.iter().enumerate() {
            match &self.ips[index] {
                Some(ips) => {
                    let candidates = ordered_candidates(ips);
                    r.event(
                        "INFO",
                        "DNS",
                        format!(
                            "Resolved {host}: {} address(es); dial address {}",
                            ips.len(),
                            candidates.first().map(String::as_str).unwrap_or("")
                        ),
                    );
                    fresh.record(host, *port, candidates.clone(), now_unix());
                    excluded.extend(ips.iter().map(whole_address));
                    endpoints.push(ResolvedEndpoint {
                        host: host.clone(),
                        port: *port,
                        dial_addresses: candidates,
                    });
                }
                None => {
                    r.event(
                    "WARN",
                    "DNS",
                    format!(
                        "Backup endpoint {host}:{port} could not be resolved; dialling it by hostname if rotation reaches it"
                    ),
                );
                    endpoints.push(ResolvedEndpoint {
                        host: host.clone(),
                        port: *port,
                        dial_addresses: Vec::new(),
                    });
                }
            }
        }
        let proxy_dial_addresses = match &self.proxy {
            Some(((host, port), ips)) => {
                let candidates = ordered_candidates(ips);
                fresh.record(host, *port, candidates.clone(), now_unix());
                excluded.extend(ips.iter().map(whole_address));
                candidates
            }
            None => Vec::new(),
        };
        if let Some(path) = persist_path
            && let Err(error) = save_persisted(path, &fresh)
        {
            r.event(
                "WARN",
                "DNS",
                format!("Could not persist last-known-good endpoint addresses: {error:#}"),
            );
        }
        excluded.sort();
        excluded.dedup();
        let dial_addresses = endpoints
            .first()
            .map(|e| e.dial_addresses.clone())
            .unwrap_or_default();
        EndpointCache {
            excluded,
            dial_address: dial_addresses.first().cloned(),
            proxy_dial_address: proxy_dial_addresses.first().cloned(),
            dial_addresses,
            proxy_dial_addresses,
            endpoints,
            generation,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_moved_server_is_dialled_at_its_new_address() {
        let endpoint = |host: &str, ip: &str| ResolvedEndpoint {
            host: host.into(),
            port: 80,
            dial_addresses: vec![ip.into()],
        };
        let mut cache = EndpointCache {
            excluded: vec!["192.0.2.1/32".into(), "192.0.2.7/32".into()],
            dial_address: Some("192.0.2.1".into()),
            proxy_dial_address: None,
            dial_addresses: vec!["192.0.2.1".into()],
            proxy_dial_addresses: vec![],
            endpoints: vec![
                endpoint("vpn.example.com", "192.0.2.1"),
                endpoint("192.0.2.7", "192.0.2.7"),
            ],
            generation: 1,
        };
        assert_eq!(
            cache.host_names(Some("proxy.example.com")),
            ["vpn.example.com", "proxy.example.com"]
        );
        let before = cache.excluded.clone();
        cache.set_addresses("vpn.example.com", None, &["192.0.2.1".parse().unwrap()]);
        // Same address: the held TUN needs no change.
        assert_eq!(cache.excluded, before);
        cache.set_addresses("vpn.example.com", None, &["192.0.2.2".parse().unwrap()]);
        assert_eq!(cache.dial_address.as_deref(), Some("192.0.2.2"));
        assert_eq!(cache.endpoints[0].dial_addresses, ["192.0.2.2"]);
        assert_eq!(cache.endpoints[1].dial_addresses, ["192.0.2.7"]);
        assert_eq!(
            cache.excluded,
            ["192.0.2.1/32", "192.0.2.2/32", "192.0.2.7/32"]
        );
    }

    #[test]
    fn doh_response_parsing_is_bounded_and_typed() {
        let body = br#"{"Status":0,"Answer":[
            {"name":"example.com","type":1,"TTL":300,"data":"192.0.2.1"},
            {"name":"example.com","type":28,"TTL":300,"data":"2001:db8::1"},
            {"name":"example.com","type":5,"TTL":300,"data":"alias.example.com"},
            {"name":"example.com","type":1,"TTL":300,"data":"127.0.0.1"},
            {"name":"example.com","type":1,"TTL":300,"data":"not-an-ip"}
        ]}"#;
        assert_eq!(
            parse_doh_response(body),
            vec![
                "192.0.2.1".parse::<IpAddr>().unwrap(),
                "2001:db8::1".parse::<IpAddr>().unwrap()
            ]
        );
        assert!(parse_doh_response(br#"{"Status":3}"#).is_empty());
        assert!(parse_doh_response(b"not json").is_empty());
    }
    #[tokio::test]
    async fn doh_resolve_against_stub_server() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            // A and AAAA queries arrive as two connections.
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = vec![0u8; 4096];
                let read = stream.read(&mut request).await.unwrap();
                let request = String::from_utf8_lossy(&request[..read]).to_string();
                assert!(request.contains("name=example.com"), "{request}");
                let body = if request.contains("type=AAAA") {
                    r#"{"Status":0,"Answer":[{"type":28,"data":"2001:db8::2"}]}"#
                } else {
                    r#"{"Status":0,"Answer":[{"type":1,"data":"192.0.2.2"}]}"#
                };
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/dns-json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                stream.write_all(response.as_bytes()).await.unwrap();
            }
        });
        let ips = doh_resolve(&format!("http://127.0.0.1:{port}/dns-query"), "example.com")
            .await
            .unwrap();
        assert!(ips.contains(&"192.0.2.2".parse::<IpAddr>().unwrap()));
        assert!(ips.contains(&"2001:db8::2".parse::<IpAddr>().unwrap()));
        server.await.unwrap();
        // IP literals and bad hostnames never query.
        assert!(
            doh_resolve("http://127.0.0.1/dns-query", "192.0.2.1")
                .await
                .is_err()
        );
        assert!(
            doh_resolve("http://127.0.0.1/dns-query", "bad host")
                .await
                .is_err()
        );
    }
    fn cache_fixture() -> EndpointCache {
        EndpointCache {
            excluded: vec!["192.0.2.1/32".into()],
            dial_address: Some("192.0.2.1".into()),
            proxy_dial_address: None,
            dial_addresses: vec!["192.0.2.1".into()],
            proxy_dial_addresses: vec![],
            endpoints: vec![ResolvedEndpoint {
                host: "primary.example.com".into(),
                port: 443,
                dial_addresses: vec!["192.0.2.1".into()],
            }],
            generation: 7,
        }
    }

    #[test]
    fn endpoint_cache_restores_and_clears_dial_addresses() {
        let cache = cache_fixture();
        let mut c = Config::default();
        c.flags
            .insert("proxy-dial-address".into(), "198.51.100.9".into());
        cache.apply(&mut c);
        assert_eq!(c.get("dial-address", ""), "192.0.2.1");
        assert_eq!(c.get("proxy-dial-address", ""), "");
        assert_eq!(
            EndpointCache::capture(&c, cache.excluded.clone(), 7).dial_address,
            cache.dial_address
        );
    }

    #[test]
    fn dial_address_rotates_per_attempt_and_wraps() {
        let mut cache = cache_fixture();
        cache.dial_addresses = vec!["192.0.2.1".into(), "192.0.2.2".into(), "2001:db8::1".into()];
        cache.endpoints[0].dial_addresses = cache.dial_addresses.clone();
        let mut c = Config::default();
        for (attempt, expected) in [
            (0, "192.0.2.1"),
            (1, "192.0.2.2"),
            (2, "2001:db8::1"),
            (3, "192.0.2.1"),
        ] {
            cache.apply_rotated(&mut c, attempt);
            assert_eq!(c.get("dial-address", ""), expected, "attempt {attempt}");
            assert!(
                c.get("dial-addresses", "").starts_with(expected),
                "attempt {attempt}: {}",
                c.get("dial-addresses", "")
            );
        }
    }

    #[test]
    fn backup_endpoint_candidates_apply_by_index() {
        let mut cache = cache_fixture();
        cache.endpoints.push(ResolvedEndpoint {
            host: "backup.example.com".into(),
            port: 8443,
            dial_addresses: vec!["198.51.100.7".into(), "198.51.100.8".into()],
        });
        let mut c = Config::default();
        cache.apply_for_endpoint(&mut c, 1, 0);
        assert_eq!(c.get("dial-address", ""), "198.51.100.7");
        cache.apply_for_endpoint(&mut c, 1, 1);
        assert_eq!(c.get("dial-address", ""), "198.51.100.8");
        cache.apply_for_endpoint(&mut c, 9, 0);
        assert_eq!(c.get("dial-address", ""), "192.0.2.1");
    }

    #[test]
    fn persisted_endpoints_expire_and_tolerate_corruption() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("endpoint-cache.json");
        let mut value = PersistedEndpoints {
            version: 1,
            entries: Vec::new(),
        };
        value.record(
            "primary.example.com",
            443,
            vec!["192.0.2.1".into(), "not-an-ip".into()],
            1_000_000,
        );
        save_persisted(&path, &value).unwrap();
        let loaded = load_persisted(&path);
        assert_eq!(
            loaded.lookup("PRIMARY.example.com", 443, 1_000_100),
            Some(vec!["192.0.2.1".into()])
        );
        assert_eq!(
            loaded.lookup(
                "primary.example.com",
                443,
                1_000_000 + PERSISTED_ENDPOINT_TTL.as_secs() + 1
            ),
            None
        );
        assert_eq!(loaded.lookup("primary.example.com", 8443, 1_000_100), None);
        std::fs::write(&path, b"{torn").unwrap();
        assert!(load_persisted(&path).entries.is_empty());
        assert!(
            load_persisted(&dir.path().join("missing.json"))
                .entries
                .is_empty()
        );
        save_persisted(&path, &value).unwrap();
        let leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp-"))
            .collect();
        assert!(leftovers.is_empty());
    }

    #[tokio::test]
    async fn prepare_resolves_all_endpoints_and_persists() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("endpoint-cache.json");
        let mut c = Config::parse(
            &[
                "-H",
                "127.0.0.1",
                "-P",
                "443",
                "-u",
                "u",
                "-p",
                "p",
                "-backup-endpoints",
                "127.0.0.2:8443",
            ]
            .map(String::from),
        )
        .unwrap();
        let targets = c.endpoints().unwrap();
        let cache =
            prepare_with_persistence(&mut c, &Reporter::default(), 3, &targets, 0, Some(&path))
                .await
                .unwrap();
        assert_eq!(cache.endpoints.len(), 2);
        assert_eq!(cache.endpoints[1].dial_addresses, vec!["127.0.0.2"]);
        assert!(cache.excluded.contains(&"127.0.0.1/32".to_string()));
        assert!(cache.excluded.contains(&"127.0.0.2/32".to_string()));
        assert_eq!(load_persisted(&path).entries.len(), 2);
    }
}
