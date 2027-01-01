//! SSH transport and identity service.
//!
//! Selects direct/proxied transport, verifies host identity and authenticates the SSH connection.

use super::BoxStream;
use super::authority;
use super::first_words::FirstWords;
use super::http_proxy::expand_payload;
use super::http_proxy::http_connect;
use super::tls::{TlsOptions, tls_logged, tls_logged_with_options};
use crate::config::Config;
use crate::config::parse_proxy;
use crate::config::unescape;
use crate::recovery::PermanentFailure;
use crate::runtime::Reporter;
use anyhow::Context;
use anyhow::Result;
use anyhow::ensure;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use russh::client;
use russh::keys::HashAlg;
use russh::keys::PublicKeyOrCertificate;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::time::Duration;
use tokio::net::TcpStream;

/// Enables TCP keepalive on the outer socket so a silently black-holed path
/// (NAT expiry, dead peer) is detected by the kernel in about
/// 15s idle + 3 x 5s probes, instead of waiting only for the SSH-level
/// keepalive. Best effort: failure to set an option never blocks connecting,
/// and TLS/SSH verification is unaffected.
pub fn enable_tcp_keepalive(stream: &TcpStream) {
    // One socket2 path for Unix and Windows: SIO_KEEPALIVE_VALS on
    // Windows, TCP_KEEPIDLE/TCP_KEEPALIVE + TCP_KEEPINTVL +
    // TCP_KEEPCNT on Unix (macOS included: socket2 maps the idle
    // time to TCP_KEEPALIVE there and supports interval/retries).
    // `set_tcp_keepalive` alone does not set SO_KEEPALIVE on Unix,
    // so enable it explicitly first. Best effort throughout.
    let socket = socket2::SockRef::from(stream);
    let _ = socket.set_keepalive(true);
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(15))
        .with_interval(Duration::from_secs(5))
        .with_retries(3);
    let _ = socket.set_tcp_keepalive(&keepalive);
}

/// Per-address TCP connect timeout for the racing connector. 6s is
/// long enough for a slow-but-alive path (mobile radio wake-up,
/// satellite) and short enough that a blackholed first address does
/// not stall startup; the stagger below usually finds a working
/// address far sooner. The overall ssh-connect-timeout still bounds
/// the whole transport stage.
pub const PER_ADDRESS_CONNECT_TIMEOUT: Duration = Duration::from_secs(6);
/// Delay between starting connect attempts to successive candidate
/// addresses (Happy Eyeballs style).
pub const CONNECT_STAGGER: Duration = Duration::from_millis(250);

/// Race TCP connects across candidate addresses: attempt i starts
/// after i * `stagger`, each bounded by `per_address_timeout`, first
/// success wins and the rest are aborted. A single blackholed
/// address therefore costs at most the stagger, not a full connect
/// timeout. Generic over the connector so the racing logic is
/// unit-testable with stub futures.
pub async fn race_connect<T, F, Fut>(
    addresses: Vec<std::net::SocketAddr>,
    stagger: Duration,
    per_address_timeout: Duration,
    connect: F,
) -> Result<T>
where
    T: Send + 'static,
    F: Fn(std::net::SocketAddr) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Result<T>> + Send + 'static,
{
    ensure!(
        !addresses.is_empty(),
        "no candidate addresses to connect to"
    );
    let connect = Arc::new(connect);
    let mut jobs = tokio::task::JoinSet::new();
    for (index, address) in addresses.iter().enumerate() {
        let connect = connect.clone();
        let address = *address;
        jobs.spawn(async move {
            if index > 0 {
                tokio::time::sleep(stagger * index as u32).await;
            }
            let result = tokio::time::timeout(per_address_timeout, connect(address)).await;
            (address, result)
        });
    }
    let mut failures: Vec<String> = Vec::new();
    while let Some(joined) = jobs.join_next().await {
        match joined {
            Ok((_, Ok(Ok(stream)))) => {
                jobs.abort_all();
                return Ok(stream);
            }
            Ok((address, Ok(Err(error)))) => {
                failures.push(format!("{address}: {error:#}"));
            }
            Ok((address, Err(_))) => {
                failures.push(format!(
                    "{address}: connect timed out after {}s",
                    per_address_timeout.as_secs()
                ));
            }
            Err(error) => failures.push(format!("connect task failed: {error}")),
        }
    }
    anyhow::bail!(
        "could not connect to any candidate address: {}",
        failures.join("; ")
    )
}

/// Connect to `host:port`, racing across the prepared candidate IPs
/// (`candidates_csv`, internal dial-addresses flag) when present, or
/// across fresh DNS results otherwise.
pub async fn connect_candidates(host: &str, port: u16, candidates_csv: &str) -> Result<TcpStream> {
    let addresses: Vec<std::net::SocketAddr> = if candidates_csv.is_empty() {
        tokio::net::lookup_host(authority(host, port))
            .await
            .with_context(|| format!("resolving {host}"))?
            .collect()
    } else {
        candidates_csv
            .split(',')
            .filter_map(|ip| ip.trim().parse::<std::net::IpAddr>().ok())
            .map(|ip| std::net::SocketAddr::new(ip, port))
            .collect()
    };
    // Deduplicate while preserving preference order.
    let mut unique: Vec<std::net::SocketAddr> = Vec::new();
    for address in addresses {
        if !unique.contains(&address) {
            unique.push(address);
        }
    }
    let stream = race_connect(
        unique,
        CONNECT_STAGGER,
        PER_ADDRESS_CONNECT_TIMEOUT,
        |address| async move {
            let stream = TcpStream::connect(address).await?;
            stream.set_nodelay(true)?;
            enable_tcp_keepalive(&stream);
            Ok::<_, anyhow::Error>(stream)
        },
    )
    .await?;
    Ok(stream)
}

pub async fn ssh_transport(c: &Config, pin: Option<&str>) -> Result<BoxStream> {
    ssh_transport_logged(c, pin, &Reporter::default(), &mut Duration::default()).await
}
/// Connects to the server through the user's HTTP or HTTPS proxy. `payload`
/// replaces the normal CONNECT request.
async fn open_through_proxy(c: &Config, r: &Reporter, payload: Option<&str>) -> Result<BoxStream> {
    let host = c.get("H", "");
    let port = c.number("P", 0)? as u16;
    let dial = c.get("dial-address", host);
    let u = parse_proxy(c.get("proxy", ""))?;
    let ph = u
        .host_str()
        .context("proxy host missing")?
        .trim_matches(['[', ']'])
        .to_string();
    let pp = u.port_or_known_default().context("proxy port missing")?;
    let proxy_candidates = c.get("proxy-dial-addresses", "").to_string();
    let proxy_dial = c.get("proxy-dial-address", &ph).to_string();
    let mut stream: BoxStream = Box::new(
        r.stage("Proxy TCP connection", async move {
            connect_candidates(&proxy_dial, pp, &proxy_candidates).await
        })
        .await?,
    );
    let ph = ph.as_str();
    if u.scheme() == "https" {
        stream = tls_logged(stream, ph, None, "", "auto", Some(r))
            .await
            .context("HTTPS upstream proxy TLS failed")?;
    }
    let auth = if !u.username().is_empty() {
        format!(
            "Proxy-Authorization: Basic {}\r\n",
            STANDARD.encode(format!(
                "{}:{}",
                unescape(u.username())?,
                unescape(u.password().unwrap_or(""))?
            ))
        )
    } else {
        String::new()
    };
    let request = if let Some(payload) = payload {
        expand_payload(payload, host, port, &auth)
    } else {
        format!(
            "CONNECT {} HTTP/1.1\r\nHost: {}\r\n{}\r\n",
            authority(dial, port),
            authority(host, port),
            auth
        )
    };
    r.event(
        "INFO",
        "PROXY",
        format!(
            "Sending CONNECT via {ph}:{pp}; custom payload={}; credentials configured={}",
            payload.is_some(),
            !u.username().is_empty()
        ),
    );
    http_connect(&mut stream, &request)
        .await
        .context("upstream proxy CONNECT failed")?;
    r.event("INFO", "PROXY", "CONNECT accepted (2xx)");
    Ok(stream)
}

pub(super) async fn ssh_transport_logged(
    c: &Config,
    pin: Option<&str>,
    r: &Reporter,
    path_rtt: &mut Duration,
) -> Result<BoxStream> {
    let host = c.get("H", "");
    let port = c.number("P", 0)? as u16;
    let dial = c.get("dial-address", host);
    let payload = if !c.get("payload-file", "").is_empty() {
        let data = tokio::fs::read(c.get("payload-file", ""))
            .await
            .context("could not read payload file")
            .map_err(|e| e.context(PermanentFailure::Configuration))?;
        ensure!(data.len() <= 65536, "payload too large");
        String::from_utf8(data)?
    } else {
        String::new()
    };
    let before = !payload.is_empty() && c.get("payload-stage", "before-tls") == "before-tls";
    let mut stream: BoxStream;
    r.event(
        "INFO",
        "TCP",
        format!(
            "Opening transport to {dial}:{port}; timeout={}s; upstream proxy={}",
            c.number("ssh-connect-timeout", 45)?,
            !c.get("proxy", "").is_empty()
        ),
    );
    let dial_started = std::time::Instant::now();
    let proxied = !c.get("proxy", "").is_empty();
    if proxied {
        stream = open_through_proxy(c, r, if before { Some(&payload) } else { None }).await?;
    } else {
        let candidates = c.get("dial-addresses", "").to_string();
        let dial_owned = dial.to_string();
        stream = Box::new(
            r.stage("TCP connection", async move {
                connect_candidates(&dial_owned, port, &candidates).await
            })
            .await?,
        );
    }
    *path_rtt = dial_started.elapsed();
    r.event("INFO", "TCP", "Transport socket established");
    if before && c.get("proxy", "").is_empty() {
        r.event(
            "INFO",
            "PAYLOAD",
            "Sending custom CONNECT before TLS (payload contents omitted)",
        );
        http_connect(&mut stream, &expand_payload(&payload, host, port, "")).await?;
    }
    // TLS handshake cap (default 15s): a server that accepts TCP
    // then stalls the handshake (live log: 13.4s) must fail the
    // attempt in bounded time so retry/failover can proceed,
    // instead of consuming the whole 45s transport budget.
    let tls_started = std::time::Instant::now();
    let tls_timeout = c.tls_handshake_timeout();
    stream = r
        .stage("TLS handshake", async move {
            tokio::time::timeout(
                tls_timeout,
                tls_logged_with_options(
                    stream,
                    if c.get("S", "").is_empty() {
                        host
                    } else {
                        c.get("S", "")
                    },
                    pin,
                    c.get("tls-ca", ""),
                    c.get("tls-version", "auto"),
                    Some(r),
                    &TlsOptions::from_config(c),
                ),
            )
            .await
            .map_err(|_| {
                // No answer in time says nothing about the certificate:
                // report a connection problem, not a trust failure.
                anyhow::anyhow!(
                    "TLS handshake exceeded {}s cap; server/link severely degraded",
                    tls_timeout.as_secs()
                )
                .context(crate::recovery::FailureCategory::Connectivity)
            })?
        })
        .await
        .context("SSH TLS handshake failed")?;
    if proxied {
        // The TCP handshake only reached the proxy; the TLS handshake
        // crossed the whole path.
        *path_rtt = tls_started.elapsed();
    }
    if !payload.is_empty() && c.get("payload-stage", "before-tls") == "after-tls" {
        r.event(
            "INFO",
            "PAYLOAD",
            "Sending custom CONNECT inside TLS (payload contents omitted)",
        );
        http_connect(&mut stream, &expand_payload(&payload, host, port, "")).await?;
    }
    Ok(stream)
}

/// Compares an observed `SHA256:<base64>` fingerprint with a configured one. The `SHA256:`
/// label is case-insensitive and optional, and base64 padding is ignored, so a value copied
/// from `ssh-keygen -lf` or from this app's own log matches. The base64 body is compared
/// exactly; a different hash label (for example SHA512) never matches.
pub fn fingerprints_match(observed: &str, configured: &str) -> bool {
    fn body(value: &str) -> &str {
        let value = value.trim();
        match value.split_once(':') {
            Some((label, rest)) if label.eq_ignore_ascii_case("sha256") => {
                rest.trim().trim_end_matches('=')
            }
            Some(_) => "",
            None => value.trim_end_matches('='),
        }
    }
    let (observed, configured) = (body(observed), body(configured));
    !observed.is_empty() && observed == configured
}

pub struct HostVerifier {
    pub host: String,
    pub port: u16,
    pub fingerprint: String,
    pub known_hosts: String,
    pub tofu: bool,
    pub first: Arc<Mutex<Option<String>>>,
    pub report: Option<Reporter>,
    /// `first` was seeded with a key remembered from an earlier session.
    pub remembered: bool,
    /// Set when the server actually presented a host key. A
    /// disconnect before this is a server close during key
    /// exchange (possible rate limit), not an identity failure.
    pub host_key_seen: Arc<std::sync::atomic::AtomicBool>,
}
impl HostVerifier {
    /// Remembers the key that was refused so the UI can show it for out-of-band verification.
    fn record_untrusted(&self, fingerprint: &str) {
        if let Some(r) = &self.report {
            let mut status = r.lock();
            if !status.connection.is_object() {
                status.connection = serde_json::json!({});
            }
            status.connection["sshUntrustedFingerprint"] = serde_json::json!(fingerprint);
        }
    }
    fn record_trust(&self, fingerprint: &str, method: &str) {
        if let Some(r) = &self.report {
            let mut status = r.lock();
            if !status.connection.is_object() {
                status.connection = serde_json::json!({});
            }
            status.connection["sshFingerprint"] = serde_json::json!(fingerprint);
            status.connection["sshTrust"] = serde_json::json!(method);
        }
    }
}
impl client::Handler for HostVerifier {
    type Error = anyhow::Error;
    async fn check_server_key(&mut self, key: &PublicKeyOrCertificate) -> Result<bool> {
        self.host_key_seen
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let public_key = key.public_key();
        let fingerprint = public_key.fingerprint(HashAlg::Sha256).to_string();
        if let Some(r) = &self.report {
            r.event(
                "INFO",
                "SSH",
                format!(
                    "Server host key: {fingerprint}; algorithm={}",
                    public_key.algorithm()
                ),
            );
        }
        if !self.fingerprint.is_empty() {
            let trusted = fingerprints_match(&fingerprint, &self.fingerprint);
            if let Some(r) = &self.report {
                r.event(
                    if trusted { "INFO" } else { "ERROR" },
                    "SSH",
                    if trusted {
                        "Trusted SSH fingerprint matched"
                    } else {
                        "SSH fingerprint mismatch; refusing connection"
                    },
                );
            }
            if !trusted {
                self.record_untrusted(&fingerprint);
                return Err(anyhow::anyhow!(
                    "SSH host key mismatch: the server presented {fingerprint}, which is not the fingerprint saved in this profile. If you did not change the server, do not connect"
                )
                .context(PermanentFailure::Identity));
            }
            self.record_trust(&fingerprint, "verified_fingerprint");
            return Ok(true);
        }
        // Precedence: trusted fingerprint (above) -> known_hosts -> TOFU.
        // A configured known_hosts entry must never be bypassed by
        // first-use trust: a changed key is refused even with TOFU on,
        // and a matching entry verifies without session trust.
        let path = std::path::Path::new(&self.known_hosts);
        match russh::keys::check_known_hosts_path(&self.host, self.port, &public_key, path) {
            Ok(true) => {
                if let Some(r) = &self.report {
                    r.event("INFO", "SSH", "SSH host key verified against known_hosts");
                }
                self.record_trust(&fingerprint, "verified_known_hosts");
                return Ok(true);
            }
            Ok(false) => {
                // No matching known_hosts entry: TOFU may still apply.
            }
            Err(error) => {
                if let Some(r) = &self.report {
                    r.event(
                        "ERROR",
                        "SSH",
                        "SSH host key does not match known_hosts; refusing connection",
                    );
                }
                self.record_untrusted(&fingerprint);
                return Err(anyhow::anyhow!(
                    "SSH host key mismatch: the server presented {fingerprint}, which does not match the key recorded in known_hosts ({error}). If you did not change the server, do not connect"
                )
                .context(PermanentFailure::Identity));
            }
        }
        if self.tofu {
            let mut first = crate::runtime::lock_poison_tolerant(&self.first);
            if let Some(first) = first.as_ref() {
                let trusted = first == &fingerprint;
                if let Some(r) = &self.report {
                    r.event(if trusted{"INFO"}else{"ERROR"},"SSH",if trusted{"First-use host key matched"}else{"SSH host key differs from the one trusted at first use; refusing connection"});
                }
                if !trusted {
                    self.record_untrusted(&fingerprint);
                    return Err(anyhow::anyhow!(if self.remembered {
                        "SSH host key mismatch: this server presented a different key than the one remembered from an earlier connection. If the server was not reinstalled, do not connect"
                    } else {
                        "SSH host key mismatch"
                    })
                    .context(PermanentFailure::Identity));
                }
                self.record_trust(
                    &fingerprint,
                    if self.remembered {
                        "remembered"
                    } else {
                        "session_only"
                    },
                );
                return Ok(true);
            }
            if let Some(r) = &self.report {
                r.event(
                    "WARN",
                    "SSH",
                    "Explicit first-use trust: retaining the host key for this connection session",
                );
            }
            self.record_trust(&fingerprint, "session_only");
            *first = Some(fingerprint);
            return Ok(true);
        }
        if let Some(r) = &self.report {
            r.event("ERROR", "SSH", "SSH host key not found in known_hosts; add a trusted fingerprint or known_hosts entry");
        }
        self.record_untrusted(&fingerprint);
        Err(anyhow::anyhow!(
            "SSH host key is not trusted: the server presented {fingerprint}. Verify it with the server operator, then save it as the profile's Trusted SSH fingerprint (or enable first-use session trust)"
        )
        .context(PermanentFailure::Identity))
    }
}
/// Algorithms offered during SSH negotiation. Modern AEAD choices stay first
/// (AES-GCM first with hardware AES, ChaCha20-Poly1305 first without); AES-CTR/CBC,
/// SHA-1 MACs and group14-sha1 are appended as fallbacks so older OpenSSH, Dropbear
/// and embedded servers can still connect.
pub fn ssh_preferred() -> russh::Preferred {
    ssh_preferred_with_legacy(true)
}

/// Algorithms offered during SSH negotiation. With `legacy` on (default),
/// AES-CBC, SHA-1 MACs and group14-sha1 are appended as fallbacks so older
/// OpenSSH, Dropbear and embedded servers can still connect. With legacy
/// off (`-ssh-legacy-algorithms off`) only modern AEAD/CTR ciphers,
/// SHA-2 MACs and the default (modern) key exchanges are offered.
pub fn ssh_preferred_with_legacy(legacy: bool) -> russh::Preferred {
    use russh::{compression, kex, mac};
    use std::borrow::Cow;
    let cipher: Cow<'static, [russh::cipher::Name]> =
        Cow::Owned(cipher_order(hardware_aes(), legacy));
    let mac: Cow<'static, [mac::Name]> = if legacy {
        Cow::Borrowed(&[
            mac::HMAC_SHA512_ETM,
            mac::HMAC_SHA256_ETM,
            mac::HMAC_SHA512,
            mac::HMAC_SHA256,
            mac::HMAC_SHA1_ETM,
            mac::HMAC_SHA1,
        ])
    } else {
        Cow::Borrowed(&[
            mac::HMAC_SHA512_ETM,
            mac::HMAC_SHA256_ETM,
            mac::HMAC_SHA512,
            mac::HMAC_SHA256,
        ])
    };
    let mut p = russh::Preferred {
        cipher,
        mac,
        // Compression stays off: russh's default also offers zlib
        // (after "none"), which costs CPU on already-compressed /
        // encrypted payloads and is a known SSH compression-oracle
        // surface. Offer "none" only.
        compression: Cow::Borrowed(&[compression::NONE]),
        ..Default::default()
    };
    if legacy {
        let mut k = p.kex.to_vec();
        if !k.contains(&kex::DH_G14_SHA1) {
            k.push(kex::DH_G14_SHA1);
        }
        p.kex = Cow::Owned(k);
    }
    p
}

/// True when the CPU has hardware AES instructions, making
/// AES-GCM cheaper than ChaCha20-Poly1305. Runtime detection only
/// (no new dependency); unknown architectures report false and
/// keep the ChaCha-first order, which is fast in software.
pub fn hardware_aes() -> bool {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        std::arch::is_x86_feature_detected!("aes")
    }
    #[cfg(target_arch = "aarch64")]
    {
        std::arch::is_aarch64_feature_detected!("aes")
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
    {
        false
    }
}

/// Cipher preference order (pure, unit-tested). With hardware AES,
/// AES-256-GCM then AES-128-GCM lead; without it ChaCha20-Poly1305
/// leads (fast in software) and the GCM ciphers follow. AES-CTR
/// fallbacks and, when `legacy` is on, the AES-CBC fallbacks are
/// appended unchanged in both cases: reordering the head of the
/// list must never drop a cipher an older server needs.
pub fn cipher_order(hardware_aes: bool, legacy: bool) -> Vec<russh::cipher::Name> {
    use russh::cipher;
    let mut order = if hardware_aes {
        vec![
            cipher::AES_256_GCM,
            cipher::AES_128_GCM,
            cipher::CHACHA20_POLY1305,
        ]
    } else {
        vec![
            cipher::CHACHA20_POLY1305,
            cipher::AES_256_GCM,
            cipher::AES_128_GCM,
        ]
    };
    order.extend([
        cipher::AES_256_CTR,
        cipher::AES_192_CTR,
        cipher::AES_128_CTR,
    ]);
    if legacy {
        order.extend([
            cipher::AES_256_CBC,
            cipher::AES_192_CBC,
            cipher::AES_128_CBC,
        ]);
    }
    order
}

/// Authenticates with the profile password. Servers that disable the plain `password`
/// method but offer PAM-style `keyboard-interactive` (common on hardened OpenSSH) are
/// handled by answering only password prompts with the same password; any other prompt
/// (OTP, verification codes) ends the attempt so the password is never sent to it.
pub async fn authenticate(
    session: &mut client::Handle<HostVerifier>,
    user: &str,
    password: &str,
    r: &Reporter,
) -> Result<bool> {
    let first = session.authenticate_password(user, password).await?;
    let russh::client::AuthResult::Failure {
        remaining_methods, ..
    } = first
    else {
        return Ok(true);
    };
    if !remaining_methods.contains(&russh::MethodKind::KeyboardInteractive) {
        return Ok(false);
    }
    r.event(
        "INFO",
        "SSH",
        "Password method refused; trying keyboard-interactive with the same password",
    );
    let mut reply = session
        .authenticate_keyboard_interactive_start(user, None::<String>)
        .await?;
    for _ in 0..4 {
        match reply {
            client::KeyboardInteractiveAuthResponse::Success => return Ok(true),
            client::KeyboardInteractiveAuthResponse::Failure { .. } => return Ok(false),
            client::KeyboardInteractiveAuthResponse::InfoRequest { prompts, .. } => {
                if prompts
                    .iter()
                    .any(|p| !p.prompt.to_ascii_lowercase().contains("password"))
                {
                    r.event(
                        "WARN",
                        "SSH",
                        "Server asked a keyboard-interactive question other than the password (for example a one-time code); it is not supported",
                    );
                    return Ok(false);
                }
                let answers = prompts.iter().map(|_| password.to_string()).collect();
                reply = session
                    .authenticate_keyboard_interactive_respond(answers)
                    .await?;
            }
        }
    }
    Ok(false)
}
/// Which credential(s) the server rejected, so the failure message
/// names the method actually tried. A key-only profile must never
/// report "SSH password authentication failed".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthFailure {
    Password,
    PublicKey,
    PublicKeyAndPassword,
}
pub fn auth_failure_message(failure: AuthFailure) -> &'static str {
    match failure {
        AuthFailure::Password => "SSH password authentication failed",
        AuthFailure::PublicKey => {
            "SSH public-key authentication failed (the server rejected the key)"
        }
        AuthFailure::PublicKeyAndPassword => {
            "SSH authentication failed (the server rejected both the public key and the password)"
        }
    }
}

/// Authenticates using the profile configuration: public-key auth when
/// `-ssh-key-file` is set (key material never logged; passphrase only used
/// to decrypt the key locally), falling back to password auth when a
/// password is also present and the key is rejected. Host-key verification
/// has already happened in the handshake and is unaffected.
pub async fn authenticate_config(
    session: &mut client::Handle<HostVerifier>,
    c: &Config,
    r: &Reporter,
) -> Result<Option<AuthFailure>> {
    let user = c.get("u", "");
    let key_file = c.get("ssh-key-file", "");
    if !key_file.is_empty() {
        let text = tokio::fs::read_to_string(key_file)
            .await
            .with_context(|| format!("could not read SSH key file {key_file}"))
            // A missing/unreadable configured key file is clearly
            // configuration, unlike a bare NotFound from the network.
            .map_err(|e| e.context(PermanentFailure::Configuration))?;
        let passphrase = c.get("ssh-key-passphrase", "");
        let key =
            russh::keys::decode_secret_key(&text, (!passphrase.is_empty()).then_some(passphrase))
                .context(
                    "could not decode SSH private key (wrong passphrase or unsupported format)",
                )
                .map_err(|e| e.context(PermanentFailure::Configuration))?;
        let hash_alg = session
            .best_supported_rsa_hash()
            .await
            .ok()
            .flatten()
            .flatten();
        let result = session
            .authenticate_publickey(
                user,
                russh::keys::PrivateKeyWithHashAlg::new(std::sync::Arc::new(key), hash_alg),
            )
            .await?;
        if matches!(result, russh::client::AuthResult::Success) {
            r.event("INFO", "SSH", "Public-key authentication succeeded");
            return Ok(None);
        }
        r.event(
            "WARN",
            "SSH",
            "Public-key authentication was rejected by the server",
        );
        if c.get("p", "").is_empty() {
            return Ok(Some(AuthFailure::PublicKey));
        }
        r.event("INFO", "SSH", "Falling back to password authentication");
        return Ok(
            match authenticate(session, user, c.get("p", ""), r).await? {
                true => None,
                false => Some(AuthFailure::PublicKeyAndPassword),
            },
        );
    }
    Ok(
        match authenticate(session, user, c.get("p", ""), r).await? {
            true => None,
            false => Some(AuthFailure::Password),
        },
    )
}

pub async fn connect_ssh(
    c: &Config,
    pin: Option<&str>,
    first: Arc<Mutex<Option<String>>>,
) -> Result<client::Handle<HostVerifier>> {
    connect_ssh_logged(c, pin, first, Reporter::default()).await
}
pub async fn connect_ssh_logged(
    c: &Config,
    pin: Option<&str>,
    first: Arc<Mutex<Option<String>>>,
    r: Reporter,
) -> Result<client::Handle<HostVerifier>> {
    let started = std::time::Instant::now();
    let mut path_rtt = Duration::ZERO;
    let stream = tokio::time::timeout(
        Duration::from_secs(c.number("ssh-connect-timeout", 45)? as u64),
        ssh_transport_logged(c, pin, &r, &mut path_rtt),
    )
    .await
    .context("SSH transport exceeded configured connection timeout")??;
    let known = c.flags.get("ssh-known-hosts").cloned().unwrap_or_else(|| {
        dirs::home_dir()
            .unwrap_or_default()
            .join(".ssh/known_hosts")
            .to_string_lossy()
            .into()
    });
    let (stream, first_words) = FirstWords::listen(stream);
    let host_key_seen = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let handler = HostVerifier {
        host: c.get("H", "").into(),
        port: c.number("P", 0)? as u16,
        fingerprint: c.get("ssh-host-key", "").into(),
        known_hosts: known,
        tofu: c.boolean("ssh-trust-on-first-use"),
        first,
        report: Some(r.clone()),
        remembered: !c.get("ssh-remembered-key", "").is_empty(),
        host_key_seen: host_key_seen.clone(),
    };
    let window = match c.number("ssh-window-kib", 0)? {
        0 => auto_window(path_rtt, best_channel_rate()),
        kib => kib * 1024,
    };
    let mut cfg = client::Config::default();
    cfg.inactivity_timeout = match c.number("ssh-inactivity-timeout", 90)? {
        0 => None,
        n => Some(Duration::from_secs(n as u64)),
    };
    // A missed keepalive is counted only when *no data at all* arrived during
    // the interval, so a flowing download is itself proof of life.
    cfg.keepalive_interval = match c.number("ssh-keepalive-interval", 15)? {
        0 => None,
        n => Some(Duration::from_secs(n as u64)),
    };
    cfg.keepalive_max = c.number("ssh-keepalive-max", 5)? as usize;
    // The window is credited back only when the application reads, so a paused
    // download stops its own channel and never the session (russh >= 0.67).
    cfg.window_size = window;
    cfg.channel_buffer_size = 200;
    cfg.preferred = ssh_preferred_with_legacy(c.ssh_legacy_algorithms());
    r.event(
        "INFO",
        "SSH",
        format!("Starting SSH key exchange; path round trip about {}ms; receive window={} KiB; handshake timeout={}s; keepalive={}s; missed keepalive limit={}",path_rtt.as_millis(),window/1024,c.ssh_handshake_timeout().as_secs(),c.number("ssh-keepalive-interval",15)?,c.number("ssh-keepalive-max",5)?),
    );
    let mut session = r
        .stage("SSH key exchange", async {
            let result = tokio::time::timeout(
                c.ssh_handshake_timeout(),
                client::connect_stream(Arc::new(cfg), stream, handler),
            )
            .await
            .context("SSH key exchange exceeded configured handshake timeout")?;
            match result {
                Ok(session) => Ok(session),
                Err(error) => {
                    // Server closed before presenting a host key
                    // (TLS already verified): transport failure
                    // with rate-limit backoff, never an identity
                    // failure. A close AFTER the key was presented
                    // keeps the normal classification, and identity
                    // refusals from check_server_key are permanent
                    // and untouched.
                    // Handler::Error is anyhow::Error, so the russh
                    // disconnect arrives wrapped in the chain.
                    let closed_early = !host_key_seen.load(std::sync::atomic::Ordering::Relaxed)
                        && error.chain().any(|cause| {
                            matches!(
                                cause.downcast_ref::<russh::Error>(),
                                Some(russh::Error::Disconnect)
                            ) || cause.to_string() == "Disconnected"
                        });
                    let error = error.context("SSH key exchange or host-key verification failed");
                    if closed_early && !crate::recovery::permanent(&error) {
                        r.event("WARN", "SSH", first_words.describe());
                        Err(error.context(crate::recovery::ServerClosedDuringKex))
                    } else {
                        Err(error)
                    }
                }
            }
        })
        .await?;
    r.event(
        "INFO",
        "SSH",
        "SSH handshake complete; authenticating (credentials omitted)",
    );
    let auth_failure = r
        .stage("SSH authentication", async {
            tokio::time::timeout(
                c.ssh_handshake_timeout(),
                authenticate_config(&mut session, c, &r),
            )
            .await
            .context("SSH authentication exceeded configured handshake timeout")?
            .context("SSH authentication exchange failed")
        })
        .await?;
    if let Some(failure) = auth_failure {
        r.event(
            "ERROR",
            "SSH",
            "Authentication rejected; check account credentials and server policy",
        );
        return Err(anyhow::anyhow!(auth_failure_message(failure))
            .context(PermanentFailure::Authentication));
    }
    r.lock().connection["sshAuthenticated"] = serde_json::json!(true);
    r.event(
        "INFO",
        "SSH",
        format!(
            "Authentication succeeded; SSH transport ready in {}ms",
            started.elapsed().as_millis()
        ),
    );
    Ok(session)
}

/// Smallest and largest automatic receive window.
const MIN_WINDOW: u32 = 1024 * 1024;
const MAX_WINDOW: u32 = 8 * 1024 * 1024;
/// Speed one stream is allowed to reach before any faster one was seen:
/// 100 Mbit/s.
const ASSUMED_RATE: u64 = 12_500_000;
/// Best download rate one channel has reached in this process, in bytes/s.
static BEST_CHANNEL_RATE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub fn best_channel_rate() -> u64 {
    BEST_CHANNEL_RATE.load(std::sync::atomic::Ordering::Relaxed)
}
pub fn record_channel_rate(bytes_per_second: u64) {
    BEST_CHANNEL_RATE.fetch_max(bytes_per_second, std::sync::atomic::Ordering::Relaxed);
}

/// Receive window for a new session: the data in flight at the expected speed
/// over one round trip. Too small caps the speed of one stream; too large lets
/// a download queue seconds of data in front of everything else on the
/// session. The expected speed is twice the best one seen, so a fast link
/// earns a larger window at the next session instead of being capped.
pub fn auto_window(rtt: Duration, best_rate: u64) -> u32 {
    const STEP: u64 = 256 * 1024;
    let rate = ASSUMED_RATE.max(best_rate.saturating_mul(2));
    let bytes = rate.saturating_mul(rtt.as_millis() as u64) / 1000;
    (bytes.div_ceil(STEP) * STEP).clamp(MIN_WINDOW.into(), MAX_WINDOW.into()) as u32
}

/// A small pool of authenticated SSH sessions carrying SOCKS channels
/// on the least-loaded live session (fewest active channels, ties
/// broken round-robin), so one large download cannot head-of-line
/// block every other stream — including the health probe, which
/// arrives through the same SOCKS path and therefore lands on the
/// emptier session — and a dead session fails over to a surviving
/// one. Pool size is the validated `ssh-pool-size` setting (1..=4,
/// default 2; raise it in the profile if the server allows more
/// concurrent sessions).
pub struct SshPool {
    slots: std::sync::RwLock<Vec<Slot>>,
    target: AtomicUsize,
    /// The size without extra sessions.
    configured: usize,
    next: AtomicUsize,
    /// Signalled when a session is installed.
    installed: tokio::sync::Notify,
}
pub type SshSession = Arc<client::Handle<HostVerifier>>;
struct Slot {
    session: SshSession,
    load: Arc<SessionLoad>,
    /// A session whose channel-open timed out is deprioritised (not removed)
    /// until this instant, so new channels prefer a healthy session while the
    /// slow one can still serve if it is the only one left.
    suspect_until: Option<std::time::Instant>,
    /// Belongs to a network the device left: replace it even if it answers.
    retire: bool,
}
impl Slot {
    fn new(session: SshSession) -> Self {
        Self {
            session,
            load: Arc::default(),
            suspect_until: None,
            retire: false,
        }
    }
}
/// What the channels of one session are doing. It stays with the session when
/// the session is swapped out of the pool.
#[derive(Default)]
pub struct SessionLoad {
    /// Channel count plus [`BULK_WEIGHT`] for each bulk channel.
    weight: AtomicUsize,
    /// Bytes moved by the channels in either direction.
    moved: AtomicU64,
}
/// How long a channel-open timeout marks its session suspect.
pub const SUSPECT_COOLDOWN: Duration = Duration::from_secs(60);
/// How long a replaced session may keep channels that move no data. A session
/// that still carries a transfer is kept for as long as the transfer runs.
pub const SUSPECT_REPLACEMENT_GRACE: Duration = Duration::from_secs(120);
/// A replaced session is in use when it moves this much per window; less is
/// only keep-alive chatter of idle connections.
const DRAIN_WINDOW: Duration = Duration::from_secs(30);
const DRAIN_MIN_BYTES: u64 = 64 * 1024;

/// A session swapped out of the pool by [`SshPool::replace_slot`]. New channels
/// never use it; the ones already open keep working until they finish.
pub struct ReplacedSshSession {
    pub session: SshSession,
    load: Arc<SessionLoad>,
}
impl ReplacedSshSession {
    /// Active channels still using the replaced session.
    pub fn active_channels(&self) -> usize {
        channels_in(self.load.weight.load(Relaxed))
    }
    /// Disconnects once no channel is left, or once `grace` has passed and the
    /// remaining channels move no data.
    pub async fn disconnect_when_idle(&self, grace: Duration) {
        self.drain(grace, DRAIN_WINDOW).await;
    }
    pub(crate) async fn drain(&self, grace: Duration, window: Duration) {
        let started = std::time::Instant::now();
        let moved = || self.load.moved.load(Relaxed);
        let mut checked = (started, moved());
        let mut in_use = !grace.is_zero();
        while self.active_channels() > 0 && !self.session.is_closed() {
            if checked.0.elapsed() >= window {
                in_use = moved() - checked.1 >= DRAIN_MIN_BYTES;
                checked = (std::time::Instant::now(), moved());
            }
            if !in_use && started.elapsed() >= grace {
                break;
            }
            tokio::time::sleep(Duration::from_millis(250).min(window)).await;
        }
        if !self.session.is_closed() {
            let _ = self
                .session
                .disconnect(russh::Disconnect::ByApplication, "disconnect", "")
                .await;
        }
    }
}
/// RAII active-channel count for one acquired session. Hold it for the
/// channel's lifetime; dropping it marks the session one channel
/// emptier for least-loaded assignment.
pub struct ChannelLoadGuard {
    load: Arc<SessionLoad>,
    bulk: bool,
}
/// Added to a session's load for each channel that is moving bulk data. It
/// outweighs any channel count, so new connections avoid a session with a
/// large download even when the other one has many quiet channels.
const BULK_WEIGHT: usize = 1 << 20;
/// Channels part of a load value (without the bulk weight).
fn channels_in(load: usize) -> usize {
    load % BULK_WEIGHT
}
impl ChannelLoadGuard {
    fn new(load: Arc<SessionLoad>) -> Self {
        load.weight.fetch_add(1, Relaxed);
        Self { load, bulk: false }
    }
    /// Records about one second of traffic on this channel.
    pub fn record(&mut self, bytes: u64, bulk: bool) {
        self.load.moved.fetch_add(bytes, Relaxed);
        self.set_bulk(bulk);
    }
    /// Mark or unmark this channel as moving bulk data.
    pub fn set_bulk(&mut self, bulk: bool) {
        if bulk != self.bulk {
            self.bulk = bulk;
            if bulk {
                self.load.weight.fetch_add(BULK_WEIGHT, Relaxed);
            } else {
                self.load.weight.fetch_sub(BULK_WEIGHT, Relaxed);
            }
        }
    }
}
impl Drop for ChannelLoadGuard {
    fn drop(&mut self) {
        self.set_bulk(false);
        self.load.weight.fetch_sub(1, Relaxed);
    }
}
/// How long ending the sessions of a pool may take.
const GOODBYE_LIMIT: Duration = Duration::from_millis(500);

impl SshPool {
    /// The most sessions one pool may hold.
    pub const MAX_SESSIONS: usize = 4;

    pub fn from_sessions(sessions: Vec<SshSession>) -> Self {
        let target = sessions.len();
        Self::with_target(sessions, target)
    }
    /// Pool that should maintain `target` sessions even if fewer could
    /// be opened at connect time (server session limit, transient
    /// failure): background replenishment then keeps trying to reach
    /// the configured size instead of silently accepting a degraded
    /// pool for the whole session.
    pub fn with_target(sessions: Vec<SshSession>, target: usize) -> Self {
        Self {
            slots: std::sync::RwLock::new(sessions.into_iter().map(Slot::new).collect()),
            target: AtomicUsize::new(target.max(1)),
            configured: target.max(1),
            next: AtomicUsize::new(0),
            installed: tokio::sync::Notify::new(),
        }
    }
    fn read(&self) -> std::sync::RwLockReadGuard<'_, Vec<Slot>> {
        crate::runtime::read_poison_tolerant(&self.slots)
    }
    fn write(&self) -> std::sync::RwLockWriteGuard<'_, Vec<Slot>> {
        crate::runtime::write_poison_tolerant(&self.slots)
    }
    /// Pool size this pool should maintain.
    pub fn target(&self) -> usize {
        self.target.load(Relaxed)
    }
    /// True when a session died and the pool is below its target size.
    pub fn needs_replenishment(&self) -> bool {
        self.live_count() < self.target()
    }
    /// Put a freshly authenticated session into a closed or missing slot.
    /// Returns false when the pool is full (the session is dropped).
    pub fn replace_closed(&self, session: SshSession) -> bool {
        {
            let mut slots = self.write();
            // A new slot has a new load record: channels of the dead session
            // still count against the old one.
            if let Some(slot) = slots.iter_mut().find(|slot| slot.session.is_closed()) {
                *slot = Slot::new(session);
            } else if slots.len() < self.target() {
                slots.push(Slot::new(session));
            } else {
                return false;
            }
        }
        self.installed.notify_waiters();
        true
    }
    /// Adds a session beyond the configured size.
    pub fn add_extra(&self, session: SshSession) {
        self.write().push(Slot::new(session));
        self.target.fetch_add(1, Relaxed);
        self.installed.notify_waiters();
    }
    /// Goes back to the configured size after all sessions ended.
    /// False when there was no extra session.
    pub fn drop_extra(&self) -> bool {
        let had_extra = self.target.swap(self.configured, Relaxed) > self.configured;
        self.write().truncate(self.configured);
        had_extra
    }
    /// True when every session carries a large transfer, so small requests
    /// have no free session. A pool configured with one session stays at one.
    pub fn all_busy(&self) -> bool {
        let slots = self.read();
        (2..Self::MAX_SESSIONS).contains(&slots.len())
            && slots.iter().all(|slot| {
                !slot.session.is_closed() && slot.load.weight.load(Relaxed) >= BULK_WEIGHT
            })
    }
    pub fn len(&self) -> usize {
        self.read().len()
    }
    pub fn is_empty(&self) -> bool {
        self.read().is_empty()
    }
    /// True only when every pooled session is closed. One dead session
    /// in a multi-session pool is degradation, not disconnection: new
    /// channels use the survivors and replenishment replaces the dead
    /// session in the background.
    pub fn is_closed(&self) -> bool {
        self.read().iter().all(|slot| slot.session.is_closed())
    }
    /// Waits until a session is usable. False when `limit` passes first.
    pub async fn wait_live(&self, limit: Duration) -> bool {
        tokio::time::timeout(limit, async {
            loop {
                let installed = self.installed.notified();
                tokio::pin!(installed);
                // Registered before the check, so no signal can be missed.
                installed.as_mut().enable();
                if !self.is_closed() {
                    return;
                }
                installed.await;
            }
        })
        .await
        .is_ok()
    }
    pub fn live_count(&self) -> usize {
        self.read()
            .iter()
            .filter(|slot| !slot.session.is_closed())
            .count()
    }
    /// Active channels per session slot, for diagnostics.
    pub fn load_snapshot(&self) -> Vec<usize> {
        self.read()
            .iter()
            .map(|slot| channels_in(slot.load.weight.load(Relaxed)))
            .collect()
    }
    /// Least-loaded live session (fewest active channels; ties broken
    /// round-robin), skipping closed and suspect sessions where a
    /// non-suspect alternative exists. The returned guard counts the
    /// channel until dropped; the index identifies the slot.
    pub fn acquire_session(&self) -> Option<(SshSession, ChannelLoadGuard, usize)> {
        self.acquire_session_excluding(&[])
    }
    /// As [`Self::acquire_session`], additionally skipping `excluded`
    /// slots (already tried for this channel-open), so a retry really
    /// lands on another session.
    pub fn acquire_session_excluding(
        &self,
        excluded: &[usize],
    ) -> Option<(SshSession, ChannelLoadGuard, usize)> {
        let slots = self.read();
        let now = std::time::Instant::now();
        let closed: Vec<bool> = slots.iter().map(|s| s.session.is_closed()).collect();
        let loads: Vec<usize> = slots.iter().map(|s| s.load.weight.load(Relaxed)).collect();
        let suspect: Vec<bool> = slots
            .iter()
            .map(|s| s.suspect_until.is_some_and(|at| at > now))
            .collect();
        let start = self.next.fetch_add(1, Relaxed);
        pick_least_loaded_suspect(start, &closed, &loads, &suspect, excluded).map(|index| {
            (
                slots[index].session.clone(),
                ChannelLoadGuard::new(slots[index].load.clone()),
                index,
            )
        })
    }
    /// The slot that holds exactly this session. A late result of a replaced
    /// session must never be held against the one that took its slot.
    fn with_slot(&self, session: &SshSession, change: impl FnOnce(&mut Slot)) {
        if let Some(slot) = self
            .write()
            .iter_mut()
            .find(|slot| Arc::ptr_eq(&slot.session, session))
        {
            change(slot);
        }
    }
    /// Marks a session suspect for [`SUSPECT_COOLDOWN`] after a slow
    /// (timed-out) channel open. Deprioritised, never removed: if it
    /// is the only live session it still serves new channels.
    pub fn mark_suspect(&self, session: &SshSession) {
        self.with_slot(session, |slot| {
            slot.suspect_until = Some(std::time::Instant::now() + SUSPECT_COOLDOWN);
        });
    }
    /// The session answered: it was the destination that was slow.
    pub fn clear_suspect(&self, session: &SshSession) {
        self.with_slot(session, |slot| {
            if !slot.retire {
                slot.suspect_until = None;
            }
        });
    }
    /// Queues every session except `keep` for replacement, because they belong
    /// to a network the device left.
    pub fn retire_others(&self, keep: usize) {
        let until = std::time::Instant::now() + SUSPECT_COOLDOWN;
        for (index, slot) in self.write().iter_mut().enumerate() {
            if index != keep {
                slot.suspect_until = Some(until);
                slot.retire = true;
            }
        }
    }
    /// Slots that are live but currently suspect. Closed slots are
    /// excluded: replenishment already replaces those.
    pub fn suspect_slots(&self) -> Vec<usize> {
        let slots = self.read();
        let closed: Vec<bool> = slots.iter().map(|s| s.session.is_closed()).collect();
        let suspect: Vec<_> = slots.iter().map(|s| s.suspect_until).collect();
        suspect_indices(&closed, &suspect, std::time::Instant::now())
    }
    /// The first suspect slot that really needs a new session. A suspect that
    /// answers a ping is trusted again, because a slow destination looks the
    /// same as a slow session.
    pub async fn slot_to_replace(&self, timeout: Duration) -> Option<usize> {
        for index in self.suspect_slots() {
            let (session, retire) = {
                let slots = self.read();
                let slot = slots.get(index)?;
                (slot.session.clone(), slot.retire)
            };
            if !retire
                && matches!(
                    tokio::time::timeout(timeout, session.send_ping()).await,
                    Ok(Ok(()))
                )
            {
                self.clear_suspect(&session);
            } else {
                return Some(index);
            }
        }
        None
    }
    /// Swap a freshly authenticated session into `index`. Returns the old
    /// session for graceful disconnect by the caller: channels already open on
    /// it keep working until they finish, and new channels use the fresh
    /// session immediately. None only when `index` is out of range (the fresh
    /// session is then dropped); slots are never removed, so this cannot race.
    pub fn replace_slot(&self, index: usize, session: SshSession) -> Option<ReplacedSshSession> {
        let old = {
            let mut slots = self.write();
            std::mem::replace(slots.get_mut(index)?, Slot::new(session))
        };
        self.installed.notify_waiters();
        Some(ReplacedSshSession {
            session: old.session,
            load: old.load,
        })
    }
    /// SSH-level liveness probe: send a keepalive global request
    /// (`keepalive@openssh.com`, want-reply) and wait for a reply,
    /// bounded by `timeout`. Any reply proves the server process
    /// is answering on that transport; no channel is opened and no
    /// third-party host is contacted. Sessions are pinged
    /// least-loaded first and the FIRST reply wins: waiting for
    /// every session meant one session saturated by a bulk upload
    /// (its ping queued behind channel data in russh's FIFO sender
    /// queue) delayed a healthy verdict to the full budget and
    /// could fail the whole probe cycle. A single dead session is
    /// degradation handled by failover/replenishment, not a tunnel
    /// restart. Err only when no live session answers in time.
    pub async fn ping_live(&self, timeout: Duration) -> Result<usize> {
        self.ping_first_reply(timeout).await.map(|_| 1)
    }
    /// As [`Self::ping_live`], returning as soon as one session
    /// answers. Used to confirm liveness after a probe failure
    /// under saturating upload: the reply is independent
    /// server->client proof that upload byte counters cannot give.
    pub async fn ping_first_reply(&self, timeout: Duration) -> Result<()> {
        let mut sessions: Vec<(usize, SshSession)> = self
            .read()
            .iter()
            .filter(|slot| !slot.session.is_closed())
            .map(|slot| (slot.load.weight.load(Relaxed), slot.session.clone()))
            .collect();
        // Least-loaded first: its ping queues behind the least bulk data.
        sessions.sort_by_key(|(load, _)| *load);
        ensure!(!sessions.is_empty(), "SSH pool has no live sessions");
        let mut jobs = tokio::task::JoinSet::new();
        for (_, session) in sessions {
            jobs.spawn(async move { tokio::time::timeout(timeout, session.send_ping()).await });
        }
        let mut failures: Vec<String> = Vec::new();
        while let Some(joined) = jobs.join_next().await {
            match joined {
                Ok(Ok(Ok(()))) => {
                    jobs.abort_all();
                    return Ok(());
                }
                Ok(Ok(Err(error))) => failures.push(error.to_string()),
                Ok(Err(_)) => failures.push(format!(
                    "no SSH keepalive reply within {}s",
                    timeout.as_secs()
                )),
                Err(error) => failures.push(error.to_string()),
            }
        }
        anyhow::bail!(
            "SSH liveness probe failed on every live session: {}",
            failures.join("; ")
        )
    }
    /// Pings every live session and marks those that stay silent as suspect,
    /// so new channels avoid them. True when at least one session answered.
    pub async fn check_sessions(&self, timeout: Duration) -> bool {
        let sessions: Vec<SshSession> = self
            .read()
            .iter()
            .filter(|slot| !slot.session.is_closed())
            .map(|slot| slot.session.clone())
            .collect();
        let mut jobs = tokio::task::JoinSet::new();
        for session in sessions {
            jobs.spawn(async move {
                let reply = tokio::time::timeout(timeout, session.send_ping()).await;
                (session, matches!(reply, Ok(Ok(()))))
            });
        }
        let mut alive = false;
        while let Some(joined) = jobs.join_next().await {
            match joined {
                Ok((_, true)) => alive = true,
                Ok((session, false)) => self.mark_suspect(&session),
                Err(_) => {}
            }
        }
        alive
    }
    /// Says goodbye to every session, but only for a moment: on a dead line
    /// full of unsent data the message cannot leave, and a reconnect waits.
    pub async fn disconnect_all(&self) {
        let sessions: Vec<SshSession> = self.read().iter().map(|s| s.session.clone()).collect();
        let mut goodbyes = tokio::task::JoinSet::new();
        for session in sessions {
            goodbyes.spawn(async move {
                let goodbye =
                    session.disconnect(russh::Disconnect::ByApplication, "disconnect", "");
                let _ = tokio::time::timeout(GOODBYE_LIMIT, goodbye).await;
            });
        }
        while goodbyes.join_next().await.is_some() {}
    }
}

/// Pure suspect-slot selection: live slots whose suspect
/// deadline is still in the future. Kept separate so the
/// replacement trigger is unit-testable without live sessions.
pub fn suspect_indices(
    closed: &[bool],
    suspect_until: &[Option<std::time::Instant>],
    now: std::time::Instant,
) -> Vec<usize> {
    if closed.len() != suspect_until.len() {
        return Vec::new();
    }
    (0..closed.len())
        .filter(|&index| !closed[index] && suspect_until[index].is_some_and(|until| until > now))
        .collect()
}

/// Pure least-loaded picker: the non-closed slot with the fewest
/// active channels; ties are broken by round-robin distance from
/// `start` so equal sessions still spread. None when every slot is
/// closed. Kept separate so assignment/failover logic is
/// unit-testable without live sessions.
pub fn pick_least_loaded(start: usize, closed: &[bool], loads: &[usize]) -> Option<usize> {
    let suspect = vec![false; closed.len()];
    pick_least_loaded_suspect(start, closed, loads, &suspect, &[])
}

/// Least-loaded picker with suspect deprioritisation and exclusions.
/// Non-suspect live slots always win over suspect ones (however
/// loaded); among suspect slots the least-loaded still serves, so a
/// single slow session never starves the pool. Excluded slots (tried
/// already for this channel) are skipped entirely.
pub fn pick_least_loaded_suspect(
    start: usize,
    closed: &[bool],
    loads: &[usize],
    suspect: &[bool],
    excluded: &[usize],
) -> Option<usize> {
    if closed.is_empty() || closed.len() != loads.len() || closed.len() != suspect.len() {
        return None;
    }
    (0..closed.len())
        .filter(|&index| !closed[index] && !excluded.contains(&index))
        .min_by_key(|&index| {
            (
                suspect[index],
                loads[index],
                (index + closed.len() - (start % closed.len())) % closed.len(),
            )
        })
}

/// Connects the first pool session only (lazy pool): readiness must
/// not wait for session 2..N to authenticate sequentially — on a
/// high-RTT path that doubled or quadrupled time-to-first-byte for
/// no benefit to the first connection. The attempt's replenisher
/// opens the remaining sessions in the background up to the
/// configured target, sequentially (parallel auth bursts can trip
/// server rate limits). Fail-closed/TUN/health semantics are
/// unchanged: the pool reports `needs_replenishment` until full,
/// `is_closed` only when every session is closed, and a host-key
/// identity failure while filling is fatal (replenisher disconnects
/// everything), exactly as a degraded pool behaved before.
pub async fn connect_ssh_pool_logged(
    c: &Config,
    pin: Option<&str>,
    first: Arc<Mutex<Option<String>>>,
    r: Reporter,
) -> Result<SshPool> {
    let size = c.ssh_pool_size();
    let session = connect_ssh_logged(c, pin, first, r.clone()).await?;
    if size > 1 {
        r.event(
            "INFO",
            "SSH",
            format!(
                "SSH session pool ready with 1 of {size} session(s); opening the remaining session(s) in the background — channels use the least-loaded live session meanwhile"
            ),
        );
    } else {
        r.event("INFO", "SSH", "SSH session pool ready: 1 session");
    }
    Ok(SshPool::with_target(vec![Arc::new(session)], size))
}

#[cfg(test)]
mod pool_tests {
    use super::{
        AuthFailure, SshPool, auth_failure_message, cipher_order, enable_tcp_keepalive,
        pick_least_loaded, pick_least_loaded_suspect, ssh_preferred_with_legacy, suspect_indices,
    };
    #[test]
    fn automatic_window_follows_the_path() {
        use super::{MAX_WINDOW, MIN_WINDOW, auto_window};
        use std::time::Duration;
        let ms = Duration::from_millis;
        assert_eq!(auto_window(ms(10), 0), MIN_WINDOW);
        assert_eq!(auto_window(ms(200), 0), 2560 * 1024);
        // A 200 Mbit/s stream was seen: allow twice that at the next session.
        assert!(auto_window(ms(100), 25_000_000) > auto_window(ms(100), 0));
        assert_eq!(auto_window(ms(5000), u64::MAX), MAX_WINDOW);
    }
    #[test]
    fn bulk_channels_outweigh_quiet_ones_and_never_leak_load() {
        use super::{ChannelLoadGuard, SessionLoad, channels_in};
        use std::sync::{Arc, atomic::Ordering::Relaxed};
        let (busy, quiet): (Arc<SessionLoad>, Arc<SessionLoad>) = Default::default();
        let mut download = ChannelLoadGuard::new(busy.clone());
        let idle: Vec<_> = (0..30)
            .map(|_| ChannelLoadGuard::new(quiet.clone()))
            .collect();
        let loads = || [busy.weight.load(Relaxed), quiet.weight.load(Relaxed)];
        assert_eq!(pick_least_loaded(0, &[false, false], &loads()), Some(0));
        download.set_bulk(true);
        download.set_bulk(true);
        assert_eq!(pick_least_loaded(0, &[false, false], &loads()), Some(1));
        assert_eq!(channels_in(busy.weight.load(Relaxed)), 1);
        drop((download, idle));
        assert_eq!(loads(), [0, 0]);
    }
    #[test]
    fn least_loaded_picks_emptier_session_and_spreads_ties() {
        let open = [false, false, false];
        // Equal loads: round-robin spread from the start offset.
        assert_eq!(pick_least_loaded(0, &open, &[0, 0, 0]), Some(0));
        assert_eq!(pick_least_loaded(1, &open, &[0, 0, 0]), Some(1));
        assert_eq!(pick_least_loaded(2, &open, &[0, 0, 0]), Some(2));
        assert_eq!(pick_least_loaded(3, &open, &[0, 0, 0]), Some(0));
        // A session carrying a large download (many channels, or the
        // one bulk channel) is avoided in favour of the emptier one,
        // wherever round-robin would have landed.
        assert_eq!(pick_least_loaded(0, &open, &[5, 0, 2]), Some(1));
        assert_eq!(pick_least_loaded(0, &open, &[1, 0, 0]), Some(1));
        assert_eq!(pick_least_loaded(2, &open, &[0, 3, 1]), Some(0));
    }
    #[test]
    fn single_session_death_fails_over_not_full_reconnect() {
        // One dead session: survivors keep being picked; only when
        // every session is closed is there nothing to pick (the
        // attempt-level is_closed check then reconnects).
        assert_eq!(pick_least_loaded(0, &[true, false], &[0, 9]), Some(1));
        assert_eq!(pick_least_loaded(1, &[false, true], &[9, 0]), Some(0));
        assert_eq!(pick_least_loaded(0, &[true, true], &[0, 0]), None);
        assert_eq!(pick_least_loaded(0, &[], &[]), None);
        assert_eq!(pick_least_loaded(0, &[false], &[0, 0]), None);
    }
    #[test]
    fn suspect_session_is_deprioritised_but_never_starved() {
        let open = [false, false];
        // Suspect slot 0 is emptier but still loses to healthy slot 1.
        assert_eq!(
            pick_least_loaded_suspect(0, &open, &[0, 9], &[true, false], &[]),
            Some(1)
        );
        // All suspect: least-loaded suspect still serves.
        assert_eq!(
            pick_least_loaded_suspect(0, &open, &[3, 1], &[true, true], &[]),
            Some(1)
        );
        // Single suspect session: still picked (no starvation).
        assert_eq!(
            pick_least_loaded_suspect(0, &[false], &[0], &[true], &[]),
            Some(0)
        );
        // Excluded slot (already tried) is skipped for the retry;
        // excluding everything yields nothing.
        assert_eq!(
            pick_least_loaded_suspect(0, &open, &[0, 9], &[false, false], &[0]),
            Some(1)
        );
        assert_eq!(
            pick_least_loaded_suspect(0, &open, &[0, 0], &[false, false], &[0, 1]),
            None
        );
        // Closed still wins over suspect/excluded logic.
        assert_eq!(
            pick_least_loaded_suspect(0, &[false, true], &[0, 0], &[true, false], &[]),
            Some(0)
        );
    }
    #[test]
    fn auth_failure_message_names_the_method_tried() {
        assert_eq!(
            auth_failure_message(AuthFailure::Password),
            "SSH password authentication failed"
        );
        let key = auth_failure_message(AuthFailure::PublicKey);
        assert!(key.contains("public-key"), "{key}");
        assert!(!key.contains("password"), "{key}");
        let both = auth_failure_message(AuthFailure::PublicKeyAndPassword);
        assert!(
            both.contains("public key") && both.contains("password"),
            "{both}"
        );
    }
    #[test]
    fn cipher_order_puts_aes_gcm_first_only_with_hardware_aes() {
        use russh::cipher;
        // Hardware AES: GCM pair leads, ChaCha third.
        assert_eq!(
            cipher_order(true, false),
            vec![
                cipher::AES_256_GCM,
                cipher::AES_128_GCM,
                cipher::CHACHA20_POLY1305,
                cipher::AES_256_CTR,
                cipher::AES_192_CTR,
                cipher::AES_128_CTR,
            ]
        );
        // No hardware AES: ChaCha (fast in software) leads.
        assert_eq!(
            cipher_order(false, false),
            vec![
                cipher::CHACHA20_POLY1305,
                cipher::AES_256_GCM,
                cipher::AES_128_GCM,
                cipher::AES_256_CTR,
                cipher::AES_192_CTR,
                cipher::AES_128_CTR,
            ]
        );
        // Legacy CBC fallbacks appended unchanged in both orders;
        // no cipher is dropped by reordering the head.
        for hw in [true, false] {
            let legacy = cipher_order(hw, true);
            assert_eq!(&legacy[..6], &cipher_order(hw, false)[..]);
            assert_eq!(
                &legacy[6..],
                &[
                    cipher::AES_256_CBC,
                    cipher::AES_192_CBC,
                    cipher::AES_128_CBC
                ]
            );
        }
        // Compression stays off regardless of legacy mode.
        for legacy in [true, false] {
            assert_eq!(
                ssh_preferred_with_legacy(legacy).compression.as_ref(),
                &[russh::compression::NONE]
            );
        }
    }
    #[test]
    fn suspect_indices_select_live_unexpired_slots_only() {
        let now = std::time::Instant::now();
        let future = Some(now + std::time::Duration::from_secs(60));
        let past = Some(now - std::time::Duration::from_secs(1));
        // Live+suspect selected; closed, expired and clean slots not.
        assert_eq!(
            suspect_indices(
                &[false, true, false, false],
                &[future, future, past, None],
                now
            ),
            vec![0]
        );
        // Pool size 1: the only session being suspect still
        // triggers proactive replacement (opened before the swap).
        assert_eq!(suspect_indices(&[false], &[future], now), vec![0]);
        assert_eq!(suspect_indices(&[false], &[None], now), Vec::<usize>::new());
        // Mismatched inputs never panic or invent a slot.
        assert_eq!(
            suspect_indices(&[false], &[future, future], now),
            Vec::<usize>::new()
        );
        let pool = SshPool::with_target(Vec::new(), 1);
        assert!(pool.suspect_slots().is_empty());
        assert!(pool.suspect_slots().is_empty());
    }
    #[cfg(unix)]
    #[tokio::test]
    async fn tcp_keepalive_is_enabled_with_tuned_values() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let address = listener.local_addr().expect("local addr");
        let client = tokio::net::TcpStream::connect(address)
            .await
            .expect("connect loopback");
        let (_server, _) = listener.accept().await.expect("accept loopback");
        enable_tcp_keepalive(&client);
        let socket = socket2::SockRef::from(&client);
        assert!(socket.keepalive().expect("SO_KEEPALIVE"));
        assert_eq!(
            socket.tcp_keepalive_time().expect("keepalive time"),
            std::time::Duration::from_secs(15)
        );
        assert_eq!(
            socket.tcp_keepalive_interval().expect("keepalive interval"),
            std::time::Duration::from_secs(5)
        );
        assert_eq!(
            socket.tcp_keepalive_retries().expect("keepalive retries"),
            3
        );
    }
    #[test]
    fn degraded_pool_keeps_configured_target_for_replenishment() {
        // Only 1 of 2 sessions opened at connect: target stays 2 so
        // background replenishment keeps trying, instead of accepting
        // a single-session pool for the whole connection.
        let pool = SshPool::with_target(Vec::new(), 2);
        assert_eq!(pool.target(), 2);
        assert!(pool.needs_replenishment());
        assert_eq!(pool.load_snapshot(), Vec::<usize>::new());
    }
}

#[cfg(test)]
mod fingerprint_tests {
    use super::fingerprints_match;
    const FP: &str = "SHA256:VXL8VwDpmccA6yOqIMPZO4E9EbEiWhna//je7YiAJeM";

    #[test]
    fn accepts_label_case_missing_label_padding_and_whitespace() {
        assert!(fingerprints_match(FP, FP));
        assert!(fingerprints_match(
            FP,
            "sha256:VXL8VwDpmccA6yOqIMPZO4E9EbEiWhna//je7YiAJeM"
        ));
        assert!(fingerprints_match(
            FP,
            "VXL8VwDpmccA6yOqIMPZO4E9EbEiWhna//je7YiAJeM"
        ));
        assert!(fingerprints_match(
            FP,
            "  SHA256:VXL8VwDpmccA6yOqIMPZO4E9EbEiWhna//je7YiAJeM=\n"
        ));
    }

    #[test]
    fn rejects_other_keys_and_other_hash_labels() {
        assert!(!fingerprints_match(
            FP,
            "SHA256:VXL8VwDpmccA6yOqIMPZO4E9EbEiWhna//je7YiAJeN"
        ));
        assert!(!fingerprints_match(
            FP,
            "vxl8vwdpmcca6yoqimpzo4e9ebeiwhna//je7yiajem"
        ));
        assert!(!fingerprints_match(
            FP,
            "SHA512:VXL8VwDpmccA6yOqIMPZO4E9EbEiWhna//je7YiAJeM"
        ));
        assert!(!fingerprints_match(FP, ""));
        assert!(!fingerprints_match("", ""));
    }
}

#[cfg(test)]
mod race_tests {
    use super::race_connect;
    use std::net::SocketAddr;
    use std::time::Duration;

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::from(([192, 0, 2, 1], port))
    }

    #[tokio::test]
    async fn blackholed_first_address_does_not_stall_the_race() {
        let started = std::time::Instant::now();
        let winner = race_connect(
            vec![addr(1), addr(2)],
            Duration::from_millis(50),
            Duration::from_secs(30),
            |address| async move {
                if address.port() == 1 {
                    // Blackhole: never answers within the test.
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    anyhow::bail!("unreachable")
                } else {
                    Ok(address.port())
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(winner, 2);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "stagger should bound the wait, took {:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn refused_first_address_falls_through_and_all_failures_report() {
        let winner = race_connect(
            vec![addr(1), addr(2)],
            Duration::from_millis(10),
            Duration::from_secs(5),
            |address| async move {
                if address.port() == 1 {
                    anyhow::bail!("connection refused")
                } else {
                    Ok(address.port())
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(winner, 2);
        let error = race_connect(
            vec![addr(1), addr(2)],
            Duration::from_millis(10),
            Duration::from_millis(100),
            |address| async move {
                if address.port() == 1 {
                    anyhow::bail!("connection refused")
                } else {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    Ok(address.port())
                }
            },
        )
        .await
        .unwrap_err();
        let text = format!("{error:#}");
        assert!(text.contains("connection refused"), "{text}");
        assert!(text.contains("timed out"), "{text}");
    }
}
