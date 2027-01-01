//! Profile diagnostics feature.
//!
//! Runs bounded read-only checks and builds sanitized troubleshooting reports.

//! Bounded profile preflight. Never authenticates, starts cores, or modifies routes.
use crate::{config::Config, transport};
use anyhow::{Context, Result, ensure};
use openssl::{
    asn1::Asn1Time,
    ssl::{SslConnector, SslMethod, SslVerifyMode},
    x509::X509,
};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    cmp::Ordering,
    pin::Pin,
    time::{Duration, Instant},
};
use tokio::net::{TcpStream, lookup_host};
use tokio_openssl::SslStream;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Check {
    stage: &'static str,
    state: &'static str,
    message: String,
    next_action: &'static str,
    duration_ms: u128,
}
fn check(
    stage: &'static str,
    state: &'static str,
    message: impl Into<String>,
    next_action: &'static str,
    start: Instant,
) -> Check {
    Check {
        stage,
        state,
        message: message.into(),
        next_action,
        duration_ms: start.elapsed().as_millis(),
    }
}
struct Target {
    host: String,
    port: u16,
    sni: String,
    tls: bool,
    /// REALITY target: DNS/TCP stages run, TLS/auth stages are honest skips
    /// (REALITY identity can only be proven by a live protocol connection).
    reality: bool,
    setting: String,
    ca: String,
}
fn target(c: &Config) -> Result<Target> {
    ensure!(
        c.get("v2ray-config", "").is_empty(),
        "Custom core configurations require a live connection to diagnose"
    );
    ensure!(
        c.get("proxy", "").is_empty() && c.get("payload-file", "").is_empty(),
        "Profiles using HTTP CONNECT or custom payloads require a live connection to diagnose"
    );
    let t = if c.mode() == "ssh" {
        let host = c.get("H", "").to_owned();
        Target {
            sni: if c.get("S", "").is_empty() {
                host.clone()
            } else {
                c.get("S", "").to_owned()
            },
            host,
            port: c.number("P", 0)? as u16,
            tls: true,
            reality: false,
            setting: c.get("ssh-cert-sha256", "auto").into(),
            ca: c.get("tls-ca", "").into(),
        }
    } else {
        let p = c.protocol()?;
        ensure!(
            !p.is_udp(),
            "WireGuard, Hysteria2 and TUIC use UDP; use Check servers, or connect to diagnose"
        );
        Target {
            host: p.address,
            port: p.port as u16,
            sni: p.effective_sni,
            tls: p.security == "tls",
            reality: p.security == "reality",
            setting: c.get("v2ray-cert-sha256", "auto").into(),
            ca: String::new(),
        }
    };
    ensure!(
        !t.host.is_empty() && t.port > 0,
        "Set a server address and port in this profile"
    );
    Ok(t)
}
fn certificate_check(cert: &X509) -> Result<(&'static str, String, &'static str)> {
    let now = Asn1Time::days_from_now(0)?;
    if cert.not_after().compare(&now)? == Ordering::Less {
        Ok((
            "failed",
            format!("Server certificate expired on {}.", cert.not_after()),
            "Ask the server operator to renew the certificate. Compatibility mode does not repair expiry.",
        ))
    } else if cert.not_before().compare(&now)? == Ordering::Greater {
        Ok((
            "failed",
            format!(
                "Server certificate is not valid until {}.",
                cert.not_before()
            ),
            "Check the device clock and the server certificate.",
        ))
    } else {
        Ok((
            "passed",
            format!(
                "Server certificate dates are valid; expires {}. This does not establish trust.",
                cert.not_after()
            ),
            "",
        ))
    }
}
async fn inspect_certificate(t: &Target, version: &str) -> Result<X509> {
    let stream = TcpStream::connect(transport::authority(&t.host, t.port)).await?;
    let mut builder = SslConnector::builder(SslMethod::tls_client())?;
    builder.set_min_proto_version(Some(openssl::ssl::SslVersion::TLS1_2))?;
    if version == "tls1.2" {
        builder.set_max_proto_version(Some(openssl::ssl::SslVersion::TLS1_2))?;
    }
    if version == "tls1.3" {
        builder.set_min_proto_version(Some(openssl::ssl::SslVersion::TLS1_3))?;
    }
    // Metadata inspection only. Profile policy is verified separately below.
    builder.set_verify(SslVerifyMode::NONE);
    let mut config = builder.build().configure()?;
    config.set_verify_hostname(false);
    let mut stream = SslStream::new(config.into_ssl(&t.sni)?, stream)?;
    Pin::new(&mut stream).connect().await?;
    stream
        .ssl()
        .peer_certificate()
        .context("server sent no certificate")
}
async fn preflight(c: &Config) -> Vec<Check> {
    let start = Instant::now();
    let t = match target(c) {
        Ok(t) => t,
        Err(error) => {
            return vec![check(
                "Profile preflight",
                "skipped",
                error.to_string(),
                "Connect this profile and inspect the session diagnostics below.",
                start,
            )];
        }
    };
    let mut checks = vec![];
    let addresses = match tokio::time::timeout(
        Duration::from_secs(3),
        lookup_host((t.host.as_str(), t.port)),
    )
    .await
    {
        Ok(Ok(addresses)) => addresses.collect::<Vec<_>>(),
        _ => {
            checks.push(check(
                "DNS",
                "failed",
                "Server name could not be resolved within 3 seconds.",
                "Check the server address and system DNS resolver.",
                start,
            ));
            return checks;
        }
    };
    if addresses.is_empty() {
        checks.push(check(
            "DNS",
            "failed",
            "Server name returned no addresses.",
            "Check the server address and system DNS resolver.",
            start,
        ));
        return checks;
    }
    checks.push(check(
        "DNS",
        "passed",
        format!(
            "Resolved {} address(es) using the current system resolver.",
            addresses.len()
        ),
        "",
        start,
    ));
    let start = Instant::now();
    match tokio::time::timeout(
        Duration::from_secs(5),
        TcpStream::connect(addresses.as_slice()),
    )
    .await
    {
        Ok(Ok(_)) => checks.push(check(
            "TCP",
            "passed",
            "Server port accepted a TCP connection.",
            "",
            start,
        )),
        _ => {
            checks.push(check(
                "TCP",
                "failed",
                "Server port refused the connection or did not respond within 5 seconds.",
                "Check server availability, port, firewall and network access.",
                start,
            ));
            return checks;
        }
    }
    if t.reality {
        checks.push(check(
            "TLS / REALITY identity",
            "skipped",
            "DNS and TCP reachability were tested. REALITY identity (public key, short ID and camouflage SNI) can only be proven by a live protocol connection, so no TLS or authentication test was performed.",
            "Connect this profile to verify REALITY identity and authentication.",
            Instant::now(),
        ));
        return checks;
    }
    if !t.tls {
        checks.push(check(
            "TLS",
            "skipped",
            "TLS is disabled for this profile.",
            "",
            Instant::now(),
        ));
        return checks;
    }
    let start = Instant::now();
    let version = c.get("tls-version", "auto");
    match tokio::time::timeout(Duration::from_secs(8), inspect_certificate(&t, version)).await {
        Ok(Ok(cert)) => match certificate_check(&cert) {
            Ok((state, message, action)) => {
                checks.push(check("Certificate dates", state, message, action, start))
            }
            Err(_) => checks.push(check(
                "Certificate dates",
                "failed",
                "Certificate dates could not be read.",
                "Check the server certificate.",
                start,
            )),
        },
        _ => {
            checks.push(check(
                "TLS",
                "failed",
                "TLS handshake or certificate inspection failed within the 8-second deadline.",
                "Check TLS SNI, server TLS configuration and network filtering.",
                start,
            ));
            return checks;
        }
    }
    let start = Instant::now();
    let verified = tokio::time::timeout(Duration::from_secs(8), async {
        let pin =
            transport::resolve_pin(&t.host, t.port, &t.sni, &t.setting, &t.ca, version).await?;
        let stream = TcpStream::connect(transport::authority(&t.host, t.port)).await?;
        transport::tls(Box::new(stream), &t.sni, pin.as_deref(), &t.ca, version).await?;
        anyhow::Ok(())
    })
    .await;
    match verified {
        Ok(Ok(())) if t.setting == "insecure" => checks.push(check("TLS policy", "warning", "Compatibility mode accepted an unverified certificate for this probe. Server identity is not established.", "Use standard certificate verification or a separately verified certificate pin.", start)),
        Ok(Ok(())) => checks.push(check("TLS policy", "passed", "TLS handshake passed the profile's configured certificate policy.", "", start)),
        _ => checks.push(check("TLS policy", "failed", "TLS did not pass the profile's certificate policy within 8 seconds.", "Check certificate trust, expiry, hostname/SNI, trusted pin and custom CA settings.", start)),
    }
    checks
}

/// Result of a credential-free latency probe.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Latency {
    pub latency_ms: i64,
    /// Honest method label: `"tcp"` or `"tcp+tls"`. REALITY profiles are
    /// always `"tcp"`; TLS timing is only added when a verified handshake
    /// (CA/hostname or explicit pin) actually completed.
    pub method: &'static str,
    /// Why TLS timing was not included, when applicable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Bounded, credential-free latency probe for one profile (Phase 6).
///
/// Measures TCP connect time, plus verified TLS handshake time when the
/// profile uses TLS with a known SNI and a verification policy that does
/// not require pin discovery (`none`, `auto` with SNI == host, or an
/// explicit pin). REALITY is TCP-only. No credentials are sent, no core is
/// started and no routes are touched. DNS resolution is excluded from the
/// reported latency but bounded by the same overall 5-second deadline.
pub async fn latency(c: &Config) -> Result<Latency> {
    tokio::time::timeout(Duration::from_secs(5), latency_inner(c))
        .await
        .map_err(|_| anyhow::anyhow!("latency probe timed out after 5 seconds"))?
}

/// A QUIC long-header packet with a reserved version. Every QUIC server must
/// answer it with a Version Negotiation packet (RFC 9000, section 6), which
/// proves the port is alive without sending credentials.
fn quic_probe_packet(connection_id: [u8; 8]) -> Vec<u8> {
    let mut packet = vec![0xc0, 0x1a, 0x2a, 0x3a, 0x4a, 8];
    packet.extend_from_slice(&connection_id);
    packet.push(0);
    // Servers ignore first packets smaller than 1200 bytes.
    packet.resize(1200, 0);
    packet
}
/// True for a Version Negotiation reply to our connection id.
fn is_quic_reply(reply: &[u8], connection_id: [u8; 8]) -> bool {
    reply.len() >= 15
        && reply[0] & 0x80 != 0
        && reply[1..5] == [0; 4]
        && reply[5] == 0
        && reply[6] == 8
        && reply[7..15] == connection_id
}
async fn quic_latency(address: std::net::SocketAddr) -> Result<i64> {
    let local = if address.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = tokio::net::UdpSocket::bind(local).await?;
    socket.connect(address).await?;
    let mut buffer = [0u8; 1500];
    // UDP may lose a packet, so ask up to three times.
    for _ in 0..3 {
        let id: [u8; 8] = rand::random();
        let start = Instant::now();
        socket.send(&quic_probe_packet(id)).await?;
        let reply = tokio::time::timeout(Duration::from_millis(1200), async {
            loop {
                let size = socket.recv(&mut buffer).await?;
                if is_quic_reply(&buffer[..size], id) {
                    return std::io::Result::Ok(());
                }
            }
        })
        .await;
        match reply {
            Ok(Ok(())) => return Ok(start.elapsed().as_millis() as i64),
            Ok(Err(error)) => return Err(error).context("server port refused the connection"),
            Err(_) => {}
        }
    }
    anyhow::bail!("server did not answer over UDP; it may be down, or this network blocks UDP")
}

async fn latency_inner(c: &Config) -> Result<Latency> {
    if c.mode() != "ssh" && c.get("v2ray-config", "").is_empty() {
        let p = c.protocol()?;
        ensure!(
            !p.is_wireguard(),
            "WireGuard servers answer only a real connection; use Test server instead"
        );
        if p.is_quic() {
            ensure!(
                p.obfs_password.is_empty(),
                "Obfuscated Hysteria2 servers do not answer checks; connect to test this one"
            );
            let address = lookup_host((p.address.as_str(), p.port as u16))
                .await
                .context("server name could not be resolved")?
                .next()
                .context("server name returned no addresses")?;
            return Ok(Latency {
                latency_ms: quic_latency(address).await?,
                method: "quic",
                note: None,
            });
        }
    }
    let t = target(c)?;
    let addresses: Vec<_> = lookup_host((t.host.as_str(), t.port))
        .await
        .context("server name could not be resolved")?
        .collect();
    ensure!(!addresses.is_empty(), "server name returned no addresses");
    let start = Instant::now();
    let stream = TcpStream::connect(addresses.as_slice())
        .await
        .context("server port refused the connection or did not respond")?;
    let tcp_ms = start.elapsed().as_millis() as i64;
    if t.reality {
        return Ok(Latency {
            latency_ms: tcp_ms,
            method: "tcp",
            note: Some(
                "REALITY profile: TCP connect time only; REALITY identity is not tested by this probe"
                    .into(),
            ),
        });
    }
    if !t.tls || t.sni.is_empty() {
        return Ok(Latency {
            latency_ms: tcp_ms,
            method: "tcp",
            note: None,
        });
    }
    // Decide the verification policy without any unverified handshake and
    // without pin-discovery connections distorting the measurement.
    let pin: Option<Option<String>> = match t.setting.as_str() {
        "none" => Some(None),
        "auto" if t.host.eq_ignore_ascii_case(&t.sni) => Some(None),
        "insecure" => None,
        pin if pin.len() == 64 && pin.bytes().all(|b| b.is_ascii_hexdigit()) => {
            Some(Some(pin.to_lowercase()))
        }
        _ => None,
    };
    let Some(pin) = pin else {
        return Ok(Latency {
            latency_ms: tcp_ms,
            method: "tcp",
            note: Some(
                "TLS handshake timing skipped: this profile's certificate policy requires pin discovery or disables verification"
                    .into(),
            ),
        });
    };
    let version = c.get("tls-version", "auto");
    let start = Instant::now();
    match transport::tls(Box::new(stream), &t.sni, pin.as_deref(), &t.ca, version).await {
        Ok(_) => Ok(Latency {
            latency_ms: tcp_ms + start.elapsed().as_millis() as i64,
            method: "tcp+tls",
            note: None,
        }),
        Err(_) => Ok(Latency {
            latency_ms: tcp_ms,
            method: "tcp",
            note: Some(
                "TLS handshake did not pass the profile's certificate policy; reporting TCP connect time only"
                    .into(),
            ),
        }),
    }
}

/// Tests profile options before they are saved. SSH profiles complete a real
/// sign-in with the profile's own trust rules and disconnect at once; other
/// protocols are checked for reachability only, and the message says so.
/// Nothing is routed and the local proxy port is not used.
pub async fn test_profile(c: &Config) -> Value {
    if c.mode() == "ssh" {
        let started = Instant::now();
        let report = crate::runtime::Reporter::default();
        let first = std::sync::Arc::new(std::sync::Mutex::new(None));
        let host = c.get("H", "").to_owned();
        let port = c.number("P", 0).unwrap_or(0) as u16;
        let sni = match c.get("S", "") {
            "" => host.clone(),
            sni => sni.to_owned(),
        };
        let signed_in = tokio::time::timeout(Duration::from_secs(30), async {
            let pin = transport::resolve_pin_candidates(
                &host,
                port,
                "",
                &sni,
                c.get("ssh-cert-sha256", "auto"),
                c.get("tls-ca", ""),
                c.get("tls-version", "auto"),
            )
            .await?;
            transport::connect_ssh_logged(c, pin.as_deref(), first, report.clone()).await
        })
        .await;
        let connection = report.snapshot()["connection"].clone();
        let failure = |error: String, code: &str| {
            json!({"ok": false, "error": report.clean(&error), "errorCode": code,
                   "untrustedFingerprint": connection["sshUntrustedFingerprint"]})
        };
        return match signed_in {
            Ok(Ok(session)) => {
                let _ = session
                    .disconnect(russh::Disconnect::ByApplication, "test finished", "")
                    .await;
                json!({"ok": true, "level": "signed_in", "ms": started.elapsed().as_millis() as u64,
                       "fingerprint": connection["sshFingerprint"], "trust": connection["sshTrust"]})
            }
            Ok(Err(error)) => failure(
                format!("{error:#}"),
                crate::recovery::category(&error).code(),
            ),
            Err(_) => failure(
                "The server did not finish signing in within 30 seconds".into(),
                "E-TRANSPORT",
            ),
        };
    }
    if c.mode() == "wireguard" {
        return match crate::runtime::server_check::check_server(c, false).await {
            Ok(check) if check.error.is_none() => {
                json!({"ok": true, "level": "signed_in", "ms": check.delay_ms})
            }
            Ok(check) => json!({"ok": false, "error": check.error, "errorCode": check.error_code}),
            Err(error) => {
                json!({"ok": false, "error": format!("{error:#}"), "errorCode": "E-TRANSPORT"})
            }
        };
    }
    match latency(c).await {
        Ok(probe) => {
            json!({"ok": true, "level": "reachable", "ms": probe.latency_ms, "note": probe.note})
        }
        Err(error) => {
            json!({"ok": false, "error": format!("{error:#}"), "errorCode": "E-TRANSPORT"})
        }
    }
}

/// Repeated-probe benchmark (Phase 2). There is no pre-existing
/// user-facing speed test in the tree (only health probes, heartbeat
/// throughput from byte counters, and an ignored loopback test), so
/// this is the one implementation: RTT from repeated credential-free
/// TCP connects to the profile endpoint, plus optional throughput
/// through the running tunnel's SOCKS proxy against a user-supplied
/// URL (no default endpoint is invented).
pub const BENCHMARK_PROBES: usize = 10;
const BENCHMARK_PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const THROUGHPUT_MAX_DOWNLOAD_BYTES: u64 = 8 * 1024 * 1024;
const THROUGHPUT_UPLOAD_BYTES: usize = 2 * 1024 * 1024;
const THROUGHPUT_TIME_CAP: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BenchmarkStats {
    pub attempts: usize,
    pub successes: usize,
    pub samples_ms: Vec<f64>,
    pub p50_ms: Option<f64>,
    pub p95_ms: Option<f64>,
    /// Mean absolute difference between consecutive successful
    /// samples, in probe order; null with fewer than 2 samples.
    pub jitter_ms: Option<f64>,
    pub loss_percent: f64,
}

/// Pure statistics over real samples. Percentiles are nearest-rank
/// on the sorted samples (same convention as `logging::percentile`).
pub fn benchmark_stats(samples_ms: &[f64], attempts: usize) -> BenchmarkStats {
    let successes = samples_ms.len();
    let percentile = |percent: usize| -> Option<f64> {
        if samples_ms.is_empty() {
            return None;
        }
        let mut sorted = samples_ms.to_vec();
        sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(Ordering::Equal));
        let rank = (percent * sorted.len())
            .div_ceil(100)
            .clamp(1, sorted.len());
        Some(sorted[rank - 1])
    };
    let jitter_ms = if successes >= 2 {
        let total: f64 = samples_ms
            .windows(2)
            .map(|pair| (pair[1] - pair[0]).abs())
            .sum();
        Some(total / (successes - 1) as f64)
    } else {
        None
    };
    BenchmarkStats {
        attempts,
        successes,
        samples_ms: samples_ms.to_vec(),
        p50_ms: percentile(50),
        p95_ms: percentile(95),
        jitter_ms,
        loss_percent: if attempts > 0 {
            (attempts - successes.min(attempts)) as f64 / attempts as f64 * 100.0
        } else {
            0.0
        },
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Throughput {
    pub download_mbps: Option<f64>,
    pub upload_mbps: Option<f64>,
    pub download_bytes: u64,
    pub upload_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub download_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upload_error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Benchmark {
    #[serde(flatten)]
    pub stats: BenchmarkStats,
    /// Always `"tcp"`: repeated TCP connect timing, no auth, no TLS.
    pub method: &'static str,
    pub throughput: Option<Throughput>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub throughput_error: Option<String>,
}

/// Benchmark one profile. `socks_addr` is the running tunnel's local
/// SOCKS address when connected; `throughput_url` is the
/// user-supplied endpoint for the optional download/upload phase.
/// Throughput problems never fail the RTT result: they are reported
/// in `throughput_error` / per-direction errors, honestly (including
/// "not connected" when a URL is given without a tunnel).
pub async fn benchmark(
    c: &Config,
    socks_addr: Option<std::net::SocketAddr>,
    throughput_url: Option<&str>,
) -> Result<Benchmark> {
    let t = target(c)?;
    let addresses: Vec<_> = tokio::time::timeout(
        Duration::from_secs(5),
        lookup_host((t.host.as_str(), t.port)),
    )
    .await
    .map_err(|_| anyhow::anyhow!("server name could not be resolved within 5 seconds"))?
    .context("server name could not be resolved")?
    .collect();
    ensure!(!addresses.is_empty(), "server name returned no addresses");
    let mut samples = Vec::with_capacity(BENCHMARK_PROBES);
    for _ in 0..BENCHMARK_PROBES {
        let start = Instant::now();
        if let Ok(Ok(_stream)) = tokio::time::timeout(
            BENCHMARK_PROBE_TIMEOUT,
            TcpStream::connect(addresses.as_slice()),
        )
        .await
        {
            samples.push(start.elapsed().as_secs_f64() * 1000.0);
        }
    }
    let stats = benchmark_stats(&samples, BENCHMARK_PROBES);
    let (throughput, throughput_error) = match throughput_url {
        None => (None, None),
        Some(url) => match socks_addr {
            None => (
                None,
                Some(
                    "throughput not measured: tunnel is not connected (no running SOCKS proxy)"
                        .to_string(),
                ),
            ),
            Some(addr) => match throughput(addr, url).await {
                Ok(result) => (Some(result), None),
                Err(error) => (None, Some(error.to_string())),
            },
        },
    };
    Ok(Benchmark {
        stats,
        method: "tcp",
        throughput,
        throughput_error,
    })
}

fn validate_throughput_url(raw: &str) -> Result<url::Url> {
    let url = url::Url::parse(raw).context("throughput URL is invalid")?;
    ensure!(
        matches!(url.scheme(), "http" | "https"),
        "throughput URL must be http or https"
    );
    ensure!(
        url.username().is_empty() && url.password().is_none(),
        "throughput URL must not contain credentials"
    );
    ensure!(url.host_str().is_some(), "throughput URL has no host");
    Ok(url)
}

async fn throughput(socks_addr: std::net::SocketAddr, raw_url: &str) -> Result<Throughput> {
    let url = validate_throughput_url(raw_url)?;
    let client = reqwest::Client::builder()
        .no_proxy()
        .proxy(reqwest::Proxy::all(format!("socks5h://{socks_addr}"))?)
        .timeout(THROUGHPUT_TIME_CAP)
        .pool_max_idle_per_host(0)
        .redirect(reqwest::redirect::Policy::limited(3))
        .build()?;
    // Download: GET, streamed, size- and time-capped.
    let (download_bytes, download_mbps, download_error) = {
        let started = Instant::now();
        let work = async {
            let mut response = client.get(url.clone()).send().await?;
            ensure!(
                response.status().is_success(),
                "download endpoint returned HTTP {}",
                response.status().as_u16()
            );
            let mut bytes: u64 = 0;
            while bytes < THROUGHPUT_MAX_DOWNLOAD_BYTES {
                match response.chunk().await? {
                    Some(chunk) => bytes += chunk.len() as u64,
                    None => break,
                }
            }
            anyhow::Ok(bytes)
        };
        match tokio::time::timeout(THROUGHPUT_TIME_CAP, work).await {
            Ok(Ok(bytes)) if bytes > 0 => (
                bytes,
                Some(bytes as f64 * 8.0 / started.elapsed().as_secs_f64().max(0.001) / 1e6),
                None,
            ),
            Ok(Ok(_)) => (0, None, Some("download endpoint returned no data".into())),
            Ok(Err(error)) => (0, None, Some(safe_throughput_error(&error))),
            Err(_) => (0, None, Some("download timed out".into())),
        }
    };
    // Upload: POST of a fixed zero payload to the same user URL.
    // Many endpoints reject POST; that is reported, not hidden.
    let (upload_bytes, upload_mbps, upload_error) = {
        let started = Instant::now();
        let work = async {
            let response = client
                .post(url)
                .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
                .body(vec![0u8; THROUGHPUT_UPLOAD_BYTES])
                .send()
                .await?;
            ensure!(
                response.status().is_success(),
                "upload endpoint returned HTTP {}",
                response.status().as_u16()
            );
            anyhow::Ok(())
        };
        match tokio::time::timeout(THROUGHPUT_TIME_CAP, work).await {
            Ok(Ok(())) => (
                THROUGHPUT_UPLOAD_BYTES as u64,
                Some(
                    THROUGHPUT_UPLOAD_BYTES as f64 * 8.0
                        / started.elapsed().as_secs_f64().max(0.001)
                        / 1e6,
                ),
                None,
            ),
            Ok(Err(error)) => (0, None, Some(safe_throughput_error(&error))),
            Err(_) => (0, None, Some("upload timed out".into())),
        }
    };
    Ok(Throughput {
        download_mbps,
        upload_mbps,
        download_bytes,
        upload_bytes,
        download_error,
        upload_error,
    })
}

/// Errors without the URL (query strings may carry secrets).
fn safe_throughput_error(error: &anyhow::Error) -> String {
    if let Some(reqwest_error) = error.downcast_ref::<reqwest::Error>() {
        if reqwest_error.is_timeout() {
            return "request timed out".into();
        }
        if reqwest_error.is_connect() {
            return "could not connect through the tunnel SOCKS proxy".into();
        }
        return "throughput request failed".into();
    }
    crate::logging::Redactor::default().clean(&error.to_string())
}

/// Only allowlisted results are exported; no arguments, paths, names or credentials.
pub async fn run(c: &Config) -> Value {
    let mut checks = preflight(c).await;
    checks.push(check(
        "Authentication / protocol",
        "skipped",
        "Preflight does not send login credentials or establish SSH/WebSocket protocol sessions.",
        "Connect this profile to test authentication and the full transport.",
        Instant::now(),
    ));
    checks.push(check("Proxy / VPN routing", "skipped", "Preflight does not start cores, change routes or test a local proxy listener.", "Connect this profile, then review current session checks below. IPv6 and DNS leak protection require separate testing.", Instant::now()));
    json!({"schemaVersion":1,"version":env!("CARGO_PKG_VERSION"),"createdAt":chrono::Utc::now().to_rfc3339(),
        "platform":std::env::consts::OS,"arch":std::env::consts::ARCH,"mode":c.mode(),"scope":"Selected saved profile preflight; uses the device's current network routes.",
        "result":if checks.iter().any(|c|c.state=="failed"){"failed"}else if checks.iter().any(|c|c.state=="warning"){"warning"}else{"partial"},"checks":checks})
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn special_transports_do_not_trigger_misleading_direct_probes() {
        for args in [
            vec!["-proxy", "http://127.0.0.1:8080"],
            vec!["-payload-file", "/private/payload"],
            vec!["-v2ray-config", "/private/config"],
        ] {
            let mut input = vec![
                "-H",
                "server.invalid",
                "-P",
                "443",
                "-u",
                "tester",
                "-p",
                "credential",
            ];
            input.extend(args);
            let c =
                Config::parse(&input.into_iter().map(String::from).collect::<Vec<_>>()).unwrap();
            assert!(target(&c).is_err());
        }
    }
    #[tokio::test]
    async fn skipped_reports_exclude_credentials_and_paths() {
        let c = Config::parse(
            &[
                "-H",
                "server.invalid",
                "-P",
                "443",
                "-proxy",
                "http://secret:password@127.0.0.1:8080",
                "-payload-file",
                "/private/secret-path",
                "-u",
                "private-user",
                "-p",
                "private-password",
            ]
            .map(String::from),
        )
        .unwrap();
        let report = run(&c).await.to_string();
        for secret in [
            "secret",
            "password",
            "private-user",
            "private-password",
            "/private",
            "127.0.0.1",
        ] {
            assert!(!report.contains(secret), "{report}");
        }
    }
    #[test]
    fn certificate_dates_detect_expired_and_not_yet_valid_certificates() {
        let now = chrono::Utc::now().timestamp();
        for (before, after, state) in [
            (now - 7200, now - 3600, "failed"),
            (now + 3600, now + 7200, "failed"),
            (now - 3600, now + 3600, "passed"),
        ] {
            let mut builder = X509::builder().unwrap();
            builder
                .set_not_before(&Asn1Time::from_unix(before).unwrap())
                .unwrap();
            builder
                .set_not_after(&Asn1Time::from_unix(after).unwrap())
                .unwrap();
            assert_eq!(certificate_check(&builder.build()).unwrap().0, state);
        }
    }
    #[tokio::test]
    async fn reachable_tcp_does_not_imply_working_tls_or_authentication() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port().to_string();
        let server = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                drop(stream);
            }
        });
        let c = Config::parse(
            &[
                "-H",
                "127.0.0.1",
                "-P",
                &port,
                "-u",
                "private-user",
                "-p",
                "private-password",
            ]
            .map(String::from),
        )
        .unwrap();
        let report = run(&c).await;
        server.abort();
        assert_eq!(report["checks"][0]["state"], "passed");
        assert_eq!(report["checks"][1]["state"], "passed");
        assert_eq!(report["checks"][2]["state"], "failed");
        assert_eq!(report["checks"][3]["state"], "skipped");
        assert_eq!(report["result"], "failed");
        assert!(!report.to_string().contains("private-password"));
    }

    #[test]
    fn quic_probe_recognises_only_its_own_reply() {
        let id = [7u8; 8];
        assert_eq!(quic_probe_packet(id).len(), 1200);
        let mut reply = vec![0x80, 0, 0, 0, 0, 0, 8];
        reply.extend_from_slice(&id);
        reply.extend_from_slice(&[0, 0, 0, 1]);
        assert!(is_quic_reply(&reply, id));
        assert!(!is_quic_reply(&reply, [8; 8]));
        assert!(!is_quic_reply(&reply[..10], id));
    }
    #[test]
    fn benchmark_stats_percentiles_jitter_and_loss() {
        let stats = benchmark_stats(&[10.0, 20.0, 30.0, 40.0], 10);
        assert_eq!(stats.attempts, 10);
        assert_eq!(stats.successes, 4);
        assert_eq!(stats.p50_ms, Some(20.0));
        assert_eq!(stats.p95_ms, Some(40.0));
        assert_eq!(stats.jitter_ms, Some(10.0));
        assert_eq!(stats.loss_percent, 60.0);
        // Jitter follows probe order, not sorted order.
        let stats = benchmark_stats(&[100.0, 0.0, 100.0], 3);
        assert_eq!(stats.jitter_ms, Some(100.0));
        assert_eq!(stats.p50_ms, Some(100.0));
        let empty = benchmark_stats(&[], 10);
        assert_eq!(empty.p50_ms, None);
        assert_eq!(empty.jitter_ms, None);
        assert_eq!(empty.loss_percent, 100.0);
        assert!(validate_throughput_url("https://example.com/file").is_ok());
        assert!(validate_throughput_url("ftp://example.com/file").is_err());
        assert!(validate_throughput_url("https://user:pass@example.com/").is_err());
    }
    #[tokio::test]
    async fn benchmark_loopback_rtt_and_honest_throughput_error() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port().to_string();
        let server = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                drop(stream);
            }
        });
        let c = Config::parse(
            &["-H", "127.0.0.1", "-P", &port, "-u", "u", "-p", "p"].map(String::from),
        )
        .unwrap();
        let result = benchmark(&c, None, Some("https://example.com/file"))
            .await
            .unwrap();
        server.abort();
        assert_eq!(result.stats.attempts, BENCHMARK_PROBES);
        assert_eq!(result.stats.successes, BENCHMARK_PROBES);
        assert_eq!(result.stats.loss_percent, 0.0);
        assert!(result.stats.p50_ms.is_some());
        assert!(result.throughput.is_none());
        assert!(result.throughput_error.unwrap().contains("not connected"));
    }
    #[tokio::test]
    async fn reality_preflight_runs_dns_tcp_and_honestly_skips_identity() {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                drop(stream);
            }
        });
        // pbk is base64url for 32 bytes.
        let link = format!(
            "vless://00000000-0000-0000-0000-000000000001@127.0.0.1:{port}?security=reality&type=tcp&sni=cdn.example&pbk=qR9bb5s1e4p7Afvz30C_BM1Ww6qg1EWhC2xLr6vj4Gs&sid=ab"
        );
        let c = Config::parse(&["-mode", "xray", "-v2ray-link", &link].map(String::from)).unwrap();
        let report = run(&c).await;
        server.abort();
        let checks = report["checks"].as_array().unwrap();
        assert_eq!(checks[0]["stage"], "DNS");
        assert_eq!(checks[0]["state"], "passed");
        assert_eq!(checks[1]["stage"], "TCP");
        assert_eq!(checks[1]["state"], "passed");
        assert_eq!(checks[2]["state"], "skipped");
        assert!(checks[2]["message"].as_str().unwrap().contains("REALITY"));
        assert_eq!(checks[3]["state"], "skipped");
        // Latency for REALITY is TCP-only and says so.
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                drop(stream);
            }
        });
        let link = format!(
            "vless://00000000-0000-0000-0000-000000000001@127.0.0.1:{port}?security=reality&type=tcp&sni=cdn.example&pbk=qR9bb5s1e4p7Afvz30C_BM1Ww6qg1EWhC2xLr6vj4Gs&sid=ab"
        );
        let c = Config::parse(&["-mode", "xray", "-v2ray-link", &link].map(String::from)).unwrap();
        let probe = latency(&c).await.unwrap();
        server.abort();
        assert_eq!(probe.method, "tcp");
        assert!(probe.latency_ms >= 0);
        assert!(probe.note.unwrap().contains("REALITY"));
    }
}
