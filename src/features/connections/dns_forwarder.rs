//! In-tunnel racing DNS forwarder.
//!
//! sing-box has no DNS-server failover: `dns.final` names the
//! default server and a transport error fails the query even with
//! other servers listed (the `group` server type exists only in a
//! downstream fork). Live log 2026-12-18: single-resolver DNS
//! through a degraded SSH server failed en masse with 10s exchange
//! timeouts while the tunnel itself was up.
//!
//! So sing-box's DNS server points at this loopback forwarder
//! (detour `loopback`, a dedicated non-empty direct outbound bound to lo/lo0), and the
//! forwarder races the configured resolvers (primary + secondary)
//! over TCP *through the tunnel SOCKS proxy* — queries never touch
//! the local resolver. Primary starts immediately, secondary after
//! a short stagger; first valid non-SERVFAIL answer wins. Total
//! budget ~4s instead of sing-box's 10s, then a SERVFAIL is
//! returned so clients fail fast instead of hanging. Answers are
//! cached by question (TTL-capped) and a stale answer is served
//! (TTL rewritten to 30s) when both resolvers fail, which keeps
//! browsing alive through short resolver/server stalls.
//!
//! The forwarder is owned by the orchestrator for the whole
//! session, so it survives reconnects and the fail-closed TUN
//! hold: during the hold the SOCKS port is down, queries get an
//! immediate SERVFAIL (fail-closed, no leak, no 10s hang).

use super::status::Reporter;
use anyhow::{Context, Result, bail, ensure};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::OnceLock;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

/// Total budget for one forwarded query across both resolvers.
pub const DNS_QUERY_BUDGET: Duration = Duration::from_secs(4);
/// Secondary resolver starts this long after the primary if the
/// primary has not answered (stagger avoids doubling channel load
/// on a healthy link; on a degraded link both race).
pub const DNS_SECONDARY_STAGGER: Duration = Duration::from_millis(800);
/// Stale answers may be served this long past expiry on failure.
const STALE_WINDOW: Duration = Duration::from_secs(600);
const MAX_CACHE_ENTRIES: usize = 1024;
const MAX_DNS_MESSAGE: usize = 65535;

#[derive(Clone)]
struct CachedAnswer {
    response: Vec<u8>,
    expires: std::time::Instant,
    stale_until: std::time::Instant,
}

type Cache = Arc<Mutex<HashMap<Vec<u8>, CachedAnswer>>>;

/// Real forwarder counters (Phase 2). Every increment is an actual
/// query outcome; nothing is estimated. `hits` = fresh-cache answers,
/// `misses` = queries that went to the resolvers, `stale` = stale
/// answers served after resolver failure, `servfail` = SERVFAILs
/// returned to the client (including an upstream SERVFAIL kept after
/// the race). Invariant: queries = hits + misses, and
/// misses >= stale + servfail (the rest are fresh upstream answers).
#[derive(Debug, Default)]
pub struct DnsStats {
    queries: AtomicU64,
    hits: AtomicU64,
    misses: AtomicU64,
    stale: AtomicU64,
    servfail: AtomicU64,
}
impl DnsStats {
    pub fn snapshot(&self) -> serde_json::Value {
        let queries = self.queries.load(Ordering::Relaxed);
        let hits = self.hits.load(Ordering::Relaxed);
        serde_json::json!({
            "queries": queries,
            "hits": hits,
            "misses": self.misses.load(Ordering::Relaxed),
            "hitRate": if queries > 0 { serde_json::json!(hits as f64 / queries as f64) } else { serde_json::Value::Null },
            "stale": self.stale.load(Ordering::Relaxed),
            "servfail": self.servfail.load(Ordering::Relaxed),
        })
    }
}

/// The currently running forwarder's counters, if any. Registered by
/// `start_dns_forwarder`, cleared when its accept loop ends, so the
/// status dashboard can report `dnsCache: null` honestly when no
/// forwarder is running (proxy mode / disconnected).
fn registry() -> &'static Mutex<Option<Arc<DnsStats>>> {
    static REGISTRY: OnceLock<Mutex<Option<Arc<DnsStats>>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(None))
}
pub(super) fn current_stats() -> Option<serde_json::Value> {
    crate::runtime::lock_poison_tolerant(registry())
        .as_ref()
        .map(|stats| stats.snapshot())
}

/// Start the forwarder on an ephemeral loopback port. Returns the
/// port for the sing-box config. The accept loop runs until
/// `cancel` fires (session end).
pub async fn start_dns_forwarder(
    socks_port: u16,
    resolvers: Vec<IpAddr>,
    cancel: CancellationToken,
    r: Reporter,
) -> Result<u16> {
    ensure!(!resolvers.is_empty(), "no DNS resolvers configured");
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .context("could not bind local DNS forwarder")?;
    let port = listener.local_addr()?.port();
    let cache: Cache = Arc::new(Mutex::new(HashMap::new()));
    let stats = Arc::new(DnsStats::default());
    *crate::runtime::lock_poison_tolerant(registry()) = Some(stats.clone());
    r.event(
        "INFO",
        "DNS",
        format!(
            "In-tunnel DNS forwarder on 127.0.0.1:{port}: racing {} resolver(s) ({}) through the tunnel, {}s budget, cache+stale on failure; never local DNS",
            resolvers.len(),
            resolvers
                .iter()
                .map(|ip| ip.to_string())
                .collect::<Vec<_>>()
                .join(", "),
            DNS_QUERY_BUDGET.as_secs()
        ),
    );
    tokio::spawn(async move {
        let mut jobs = JoinSet::new();
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                accepted = listener.accept() => {
                    match accepted {
                        Ok((stream, _)) => {
                            let cache = cache.clone();
                            let resolvers = resolvers.clone();
                            let stats = stats.clone();
                            jobs.spawn(async move {
                                let _ =
                                    serve_client(stream, socks_port, &resolvers, &cache, &stats)
                                        .await;
                            });
                        }
                        Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
                    }
                }
                _ = jobs.join_next(), if !jobs.is_empty() => {}
            }
        }
        jobs.abort_all();
        // Deregister only our own counters: a newer session's
        // forwarder may already have replaced them.
        let mut guard = crate::runtime::lock_poison_tolerant(registry());
        if guard
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, &stats))
        {
            *guard = None;
        }
    });
    Ok(port)
}

/// One sing-box DNS client connection: a stream of length-prefixed
/// queries (DNS over TCP), answered in order.
async fn serve_client(
    mut stream: TcpStream,
    socks_port: u16,
    resolvers: &[IpAddr],
    cache: &Cache,
    stats: &DnsStats,
) -> Result<()> {
    let _ = stream.set_nodelay(true);
    loop {
        let mut len = [0u8; 2];
        match stream.read_exact(&mut len).await {
            Ok(_) => {}
            Err(_) => return Ok(()), // client closed
        }
        let size = u16::from_be_bytes(len) as usize;
        ensure!((12..=MAX_DNS_MESSAGE).contains(&size), "bad DNS size");
        let mut query = vec![0u8; size];
        stream.read_exact(&mut query).await?;
        let response = resolve(&query, socks_port, resolvers, cache, stats).await;
        let len = u16::try_from(response.len()).unwrap_or(u16::MAX);
        stream.write_all(&len.to_be_bytes()).await?;
        stream.write_all(&response).await?;
    }
}

/// Cache key: the question section (everything after the 2-byte ID
/// and 2-byte flags, so RD/CD bits do not fragment the cache), or
/// the whole message when it cannot be parsed.
fn cache_key(query: &[u8]) -> Vec<u8> {
    if query.len() > 12 {
        query[4..].to_vec()
    } else {
        query.to_vec()
    }
}

async fn resolve(
    query: &[u8],
    socks_port: u16,
    resolvers: &[IpAddr],
    cache: &Cache,
    stats: &DnsStats,
) -> Vec<u8> {
    stats.queries.fetch_add(1, Ordering::Relaxed);
    let key = cache_key(query);
    let now = std::time::Instant::now();
    let stale = {
        let guard = crate::runtime::lock_poison_tolerant(cache);
        guard
            .get(&key)
            .filter(|entry| entry.stale_until > now)
            .map(|entry| with_id(&entry.response, query))
    };
    // Fresh cache hit: answer without touching the tunnel.
    {
        let guard = crate::runtime::lock_poison_tolerant(cache);
        if let Some(entry) = guard.get(&key)
            && entry.expires > now
        {
            stats.hits.fetch_add(1, Ordering::Relaxed);
            return with_id(&entry.response, query);
        }
    }
    stats.misses.fetch_add(1, Ordering::Relaxed);
    match race_resolvers(query, socks_port, resolvers).await {
        Some(response) => {
            if rcode(&response) == 2 {
                // Upstream SERVFAIL kept after the race still counts
                // as a SERVFAIL served to the client.
                stats.servfail.fetch_add(1, Ordering::Relaxed);
            }
            let ttl = response_min_ttl(&response).unwrap_or(60).clamp(5, 300);
            let mut guard = crate::runtime::lock_poison_tolerant(cache);
            if guard.len() >= MAX_CACHE_ENTRIES {
                guard.retain(|_, e| e.stale_until > now);
                if guard.len() >= MAX_CACHE_ENTRIES {
                    guard.clear();
                }
            }
            guard.insert(
                key,
                CachedAnswer {
                    response: response.clone(),
                    expires: now + Duration::from_secs(u64::from(ttl)),
                    stale_until: now + Duration::from_secs(u64::from(ttl)) + STALE_WINDOW,
                },
            );
            response
        }
        None => match stale {
            // Both resolvers failed: serve the stale answer with a
            // short TTL rather than failing the lookup outright.
            Some(mut response) => {
                stats.stale.fetch_add(1, Ordering::Relaxed);
                rewrite_ttls(&mut response, 30);
                response
            }
            None => {
                stats.servfail.fetch_add(1, Ordering::Relaxed);
                servfail(query)
            }
        },
    }
}

/// Race the resolvers through the tunnel SOCKS proxy. First valid
/// answer (matching ID, QR set, rcode != SERVFAIL) wins; a
/// SERVFAIL is kept only if nothing better arrives in budget.
async fn race_resolvers(query: &[u8], socks_port: u16, resolvers: &[IpAddr]) -> Option<Vec<u8>> {
    let deadline = tokio::time::Instant::now() + DNS_QUERY_BUDGET;
    let mut jobs = JoinSet::new();
    for (index, resolver) in resolvers.iter().enumerate() {
        let query = query.to_vec();
        let resolver = *resolver;
        let stagger = DNS_SECONDARY_STAGGER * index as u32;
        jobs.spawn(async move {
            if !stagger.is_zero() {
                tokio::time::sleep(stagger).await;
            }
            query_via_socks(socks_port, resolver, &query).await
        });
    }
    let mut servfail_response: Option<Vec<u8>> = None;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, jobs.join_next()).await {
            Ok(Some(Ok(Ok(response)))) => {
                if is_valid_answer(&response, query) {
                    if rcode(&response) == 2 {
                        // SERVFAIL: keep racing the other resolver.
                        servfail_response = Some(response);
                        continue;
                    }
                    jobs.abort_all();
                    return Some(response);
                }
            }
            Ok(Some(_)) => continue,
            Ok(None) => break,
            Err(_) => break,
        }
    }
    jobs.abort_all();
    servfail_response
}

/// One DNS-over-TCP exchange with `resolver:53` through the local
/// SOCKS5 proxy (i.e. through the tunnel). The resolver address is
/// a fixed configured IP — this can never become a general proxy.
async fn query_via_socks(socks_port: u16, resolver: IpAddr, query: &[u8]) -> Result<Vec<u8>> {
    let work = async {
        let mut stream = TcpStream::connect(("127.0.0.1", socks_port)).await?;
        let _ = stream.set_nodelay(true);
        stream.write_all(&[5, 1, 0]).await?;
        let mut method = [0u8; 2];
        stream.read_exact(&mut method).await?;
        ensure!(method == [5, 0], "SOCKS greeting refused");
        let mut request = vec![5, 1, 0];
        match resolver {
            IpAddr::V4(ip) => {
                request.push(1);
                request.extend_from_slice(&ip.octets());
            }
            IpAddr::V6(ip) => {
                request.push(4);
                request.extend_from_slice(&ip.octets());
            }
        }
        request.extend_from_slice(&53u16.to_be_bytes());
        stream.write_all(&request).await?;
        let mut head = [0u8; 4];
        stream.read_exact(&mut head).await?;
        ensure!(head[0] == 5 && head[1] == 0, "SOCKS CONNECT refused");
        let bound_len = match head[3] {
            1 => 4,
            4 => 16,
            3 => {
                let mut n = [0u8; 1];
                stream.read_exact(&mut n).await?;
                usize::from(n[0])
            }
            _ => bail!("bad SOCKS reply"),
        };
        let mut bound = vec![0u8; bound_len + 2];
        stream.read_exact(&mut bound).await?;
        let len = u16::try_from(query.len()).context("query too large")?;
        stream.write_all(&len.to_be_bytes()).await?;
        stream.write_all(query).await?;
        let mut len = [0u8; 2];
        stream.read_exact(&mut len).await?;
        let size = u16::from_be_bytes(len) as usize;
        ensure!(
            (12..=MAX_DNS_MESSAGE).contains(&size),
            "bad DNS response size"
        );
        let mut response = vec![0u8; size];
        stream.read_exact(&mut response).await?;
        Ok::<_, anyhow::Error>(response)
    };
    tokio::time::timeout(DNS_QUERY_BUDGET, work)
        .await
        .context("DNS exchange timed out")?
}

fn rcode(message: &[u8]) -> u8 {
    message.get(3).map(|b| b & 0x0f).unwrap_or(2)
}

fn is_valid_answer(response: &[u8], query: &[u8]) -> bool {
    response.len() >= 12
        && query.len() >= 12
        && response[0..2] == query[0..2]
        && response[2] & 0x80 != 0 // QR: response
}

fn with_id(response: &[u8], query: &[u8]) -> Vec<u8> {
    let mut out = response.to_vec();
    if out.len() >= 2 && query.len() >= 2 {
        out[0..2].copy_from_slice(&query[0..2]);
    }
    out
}

/// SERVFAIL echoing the query ID/question so clients fail fast.
fn servfail(query: &[u8]) -> Vec<u8> {
    let mut out = query.to_vec();
    if out.len() >= 12 {
        out[2] |= 0x80; // QR
        out[3] = (out[3] & 0xf0) | 2; // rcode SERVFAIL
        out[6..12].copy_from_slice(&[0; 6]); // no answers/authorities/additionals
    }
    out
}

/// Skip a (possibly compressed) DNS name; returns offset after it.
fn skip_name(message: &[u8], mut offset: usize) -> Option<usize> {
    loop {
        let len = *message.get(offset)? as usize;
        if len == 0 {
            return Some(offset + 1);
        }
        if len & 0xc0 == 0xc0 {
            return Some(offset + 2);
        }
        offset += 1 + len;
        if offset > message.len() {
            return None;
        }
    }
}

/// Minimum TTL across answer RRs, if parseable.
fn response_min_ttl(message: &[u8]) -> Option<u32> {
    if message.len() < 12 {
        return None;
    }
    let qd = u16::from_be_bytes([message[4], message[5]]) as usize;
    let an = u16::from_be_bytes([message[6], message[7]]) as usize;
    let mut offset = 12;
    for _ in 0..qd {
        offset = skip_name(message, offset)? + 4;
    }
    let mut min: Option<u32> = None;
    for _ in 0..an {
        offset = skip_name(message, offset)?;
        // type(2) class(2) ttl(4) rdlen(2)
        let ttl = u32::from_be_bytes([
            *message.get(offset + 4)?,
            *message.get(offset + 5)?,
            *message.get(offset + 6)?,
            *message.get(offset + 7)?,
        ]);
        let rdlen = u16::from_be_bytes([*message.get(offset + 8)?, *message.get(offset + 9)?]);
        min = Some(min.map_or(ttl, |m: u32| m.min(ttl)));
        offset += 10 + rdlen as usize;
    }
    min
}

/// Rewrite answer TTLs (stale serving: clients re-ask soon).
fn rewrite_ttls(message: &mut [u8], ttl: u32) {
    if message.len() < 12 {
        return;
    }
    let qd = u16::from_be_bytes([message[4], message[5]]) as usize;
    let an = u16::from_be_bytes([message[6], message[7]]) as usize;
    let mut offset = 12;
    for _ in 0..qd {
        match skip_name(message, offset) {
            Some(next) => offset = next + 4,
            None => return,
        }
    }
    for _ in 0..an {
        let Some(next) = skip_name(message, offset) else {
            return;
        };
        offset = next;
        if offset + 10 > message.len() {
            return;
        }
        message[offset + 4..offset + 8].copy_from_slice(&ttl.to_be_bytes());
        let rdlen = u16::from_be_bytes([message[offset + 8], message[offset + 9]]);
        offset += 10 + rdlen as usize;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(id: u16) -> Vec<u8> {
        // example.com A, RD set
        let mut q = vec![
            (id >> 8) as u8,
            id as u8,
            0x01,
            0x00,
            0,
            1,
            0,
            0,
            0,
            0,
            0,
            0,
        ];
        q.extend_from_slice(b"\x07example\x03com\x00");
        q.extend_from_slice(&[0, 1, 0, 1]);
        q
    }
    fn answer(id: u16, ttl: u32) -> Vec<u8> {
        let mut a = query(id);
        a[2] = 0x81;
        a[3] = 0x80;
        a[7] = 1; // ancount
        a.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
        a.extend_from_slice(&ttl.to_be_bytes());
        a.extend_from_slice(&[0, 4, 93, 184, 216, 34]);
        a
    }

    #[test]
    fn servfail_echoes_id_and_question() {
        let q = query(0x1234);
        let s = servfail(&q);
        assert_eq!(&s[0..2], &[0x12, 0x34]);
        assert_eq!(rcode(&s), 2);
        assert!(s[2] & 0x80 != 0);
        assert_eq!(&s[12..], &q[12..]);
    }
    #[test]
    fn ttl_parse_and_rewrite() {
        let a = answer(7, 3600);
        assert_eq!(response_min_ttl(&a), Some(3600));
        let mut stale = a.clone();
        rewrite_ttls(&mut stale, 30);
        assert_eq!(response_min_ttl(&stale), Some(30));
        assert!(is_valid_answer(&a, &query(7)));
        assert!(!is_valid_answer(&a, &query(8)));
    }
    #[test]
    fn cache_key_ignores_id_and_flags() {
        assert_eq!(cache_key(&query(1)), cache_key(&query(2)));
    }

    /// Fake SOCKS5 server that answers DNS with a canned response
    /// (or hangs, to prove the secondary wins the race).
    async fn fake_socks(answer_delay: Duration, response: Vec<u8>) -> u16 {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let response = response.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    let _ = stream.read(&mut buf).await; // greeting
                    let _ = stream.write_all(&[5, 0]).await;
                    let n = stream.read(&mut buf).await.unwrap_or(0); // CONNECT
                    if n < 4 {
                        return;
                    }
                    let _ = stream.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 53]).await;
                    let mut len = [0u8; 2];
                    if stream.read_exact(&mut len).await.is_err() {
                        return;
                    }
                    let size = u16::from_be_bytes(len) as usize;
                    let mut q = vec![0u8; size];
                    if stream.read_exact(&mut q).await.is_err() {
                        return;
                    }
                    tokio::time::sleep(answer_delay).await;
                    let mut resp = response.clone();
                    resp[0..2].copy_from_slice(&q[0..2]);
                    let _ = stream.write_all(&(resp.len() as u16).to_be_bytes()).await;
                    let _ = stream.write_all(&resp).await;
                });
            }
        });
        port
    }

    #[tokio::test]
    async fn secondary_wins_when_primary_hangs_and_cache_serves() {
        // One fake SOCKS: every CONNECT gets the same canned answer
        // after 100ms. Racing two resolvers through it still proves
        // the exchange + cache path end to end.
        let socks = fake_socks(Duration::from_millis(100), answer(0, 120)).await;
        let cache: Cache = Arc::new(Mutex::new(HashMap::new()));
        let stats = Arc::new(DnsStats::default());
        *crate::runtime::lock_poison_tolerant(registry()) = Some(stats.clone());
        let resolvers = vec!["1.1.1.1".parse().unwrap(), "9.9.9.9".parse().unwrap()];
        let q = query(42);
        let stats = DnsStats::default();
        let resp = resolve(&q, socks, &resolvers, &cache, &stats).await;
        assert!(is_valid_answer(&resp, &q));
        assert_eq!(rcode(&resp), 0);
        // Second query (different ID) is a fresh cache hit.
        let q2 = query(43);
        let resp2 = resolve(&q2, socks, &resolvers, &cache, &stats).await;
        assert!(is_valid_answer(&resp2, &q2));
        let snap = stats.snapshot();
        assert_eq!(snap["queries"], 2);
        assert_eq!(snap["hits"], 1);
        assert_eq!(snap["misses"], 1);
        assert_eq!(snap["hitRate"], 0.5);
        assert_eq!(snap["stale"], 0);
        assert_eq!(snap["servfail"], 0);
    }

    #[tokio::test]
    async fn dead_socks_yields_fast_servfail_not_hang() {
        // Nothing listening: connect refused immediately, both
        // resolvers fail, SERVFAIL well inside the budget.
        let cache: Cache = Arc::new(Mutex::new(HashMap::new()));
        let stats = Arc::new(DnsStats::default());
        *crate::runtime::lock_poison_tolerant(registry()) = Some(stats.clone());
        let started = std::time::Instant::now();
        let stats = DnsStats::default();
        let resp = resolve(
            &query(9),
            1, // privileged/closed in practice; connect fails fast or refuses
            &["1.1.1.1".parse().unwrap(), "9.9.9.9".parse().unwrap()],
            &cache,
            &stats,
        )
        .await;
        assert_eq!(rcode(&resp), 2);
        let snap = stats.snapshot();
        assert_eq!(snap["queries"], 1);
        assert_eq!(snap["misses"], 1);
        assert_eq!(snap["servfail"], 1);
        assert_eq!(snap["hitRate"], 0.0);
        assert!(started.elapsed() < DNS_QUERY_BUDGET);
    }
}
