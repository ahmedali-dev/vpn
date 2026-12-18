//! SSH transport and identity service.
//!
//! Selects direct/proxied transport, verifies host identity and authenticates the SSH connection.

use super::BoxStream;
use super::authority;
use super::http_proxy::expand_payload;
use super::http_proxy::http_connect;
use super::tls::tls_logged;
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
use std::time::Duration;
use tokio::net::TcpStream;

/// Enables TCP keepalive on the outer socket so a silently black-holed path
/// (NAT expiry, dead peer) is detected by the kernel in about
/// 15s idle + 3 x 5s probes, instead of waiting only for the SSH-level
/// keepalive. Best effort: failure to set an option never blocks connecting,
/// and TLS/SSH verification is unaffected.
pub fn enable_tcp_keepalive(stream: &TcpStream) {
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let fd = stream.as_raw_fd();
        let set = |level: libc::c_int, name: libc::c_int, value: libc::c_int| unsafe {
            libc::setsockopt(
                fd,
                level,
                name,
                &value as *const libc::c_int as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        };
        set(libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1);
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            set(libc::IPPROTO_TCP, libc::TCP_KEEPIDLE, 15);
            set(libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, 5);
            set(libc::IPPROTO_TCP, libc::TCP_KEEPCNT, 3);
        }
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        {
            // On Apple platforms TCP_KEEPALIVE is the idle time in seconds.
            set(libc::IPPROTO_TCP, libc::TCP_KEEPALIVE, 15);
            set(libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, 5);
            set(libc::IPPROTO_TCP, libc::TCP_KEEPCNT, 3);
        }
    }
    #[cfg(not(unix))]
    {
        // Windows keepalive tuning needs WSAIoctl/SIO_KEEPALIVE_VALS; the
        // SSH-level keepalive still applies there.
        let _ = stream;
    }
}

pub async fn ssh_transport(c: &Config, pin: Option<&str>) -> Result<BoxStream> {
    ssh_transport_logged(c, pin, &Reporter::default()).await
}
pub(super) async fn ssh_transport_logged(
    c: &Config,
    pin: Option<&str>,
    r: &Reporter,
) -> Result<BoxStream> {
    let host = c.get("H", "");
    let port = c.number("P", 0)? as u16;
    let dial = c.get("dial-address", host);
    let payload = if !c.get("payload-file", "").is_empty() {
        let data = tokio::fs::read(c.get("payload-file", "")).await?;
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
    if !c.get("proxy", "").is_empty() {
        let u = parse_proxy(c.get("proxy", ""))?;
        let ph = u.host_str().unwrap().trim_matches(['[', ']']);
        let pp = u.port_or_known_default().unwrap();
        stream = Box::new(
            r.stage("Proxy TCP connection", async {
                let stream =
                    TcpStream::connect(authority(c.get("proxy-dial-address", ph), pp)).await?;
                stream.set_nodelay(true)?;
                enable_tcp_keepalive(&stream);
                Ok(stream)
            })
            .await?,
        );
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
        let request = if before {
            expand_payload(&payload, host, port, &auth)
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
                "Sending CONNECT via {ph}:{pp}; custom payload={before}; credentials configured={}",
                !u.username().is_empty()
            ),
        );
        http_connect(&mut stream, &request)
            .await
            .context("upstream proxy CONNECT failed")?;
        r.event("INFO", "PROXY", "CONNECT accepted (2xx)");
    } else {
        stream = Box::new(
            r.stage("TCP connection", async {
                let stream = TcpStream::connect(authority(dial, port)).await?;
                stream.set_nodelay(true)?;
                enable_tcp_keepalive(&stream);
                Ok(stream)
            })
            .await?,
        );
    }
    r.event("INFO", "TCP", "Transport socket established");
    if before && c.get("proxy", "").is_empty() {
        r.event(
            "INFO",
            "PAYLOAD",
            "Sending custom CONNECT before TLS (payload contents omitted)",
        );
        http_connect(&mut stream, &expand_payload(&payload, host, port, "")).await?;
    }
    stream = r
        .stage(
            "TLS handshake",
            tls_logged(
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
            ),
        )
        .await
        .context("SSH TLS handshake failed")?;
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
}
impl HostVerifier {
    /// Remembers the key that was refused so the UI can show it for out-of-band verification.
    fn record_untrusted(&self, fingerprint: &str) {
        if let Some(r) = &self.report {
            let mut status = r.0.lock().unwrap();
            if !status.connection.is_object() {
                status.connection = serde_json::json!({});
            }
            status.connection["sshUntrustedFingerprint"] = serde_json::json!(fingerprint);
        }
    }
    fn record_trust(&self, fingerprint: &str, method: &str) {
        if let Some(r) = &self.report {
            let mut status = r.0.lock().unwrap();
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
            let mut first = self.first.lock().unwrap();
            if let Some(first) = first.as_ref() {
                let trusted = first == &fingerprint;
                if let Some(r) = &self.report {
                    r.event(if trusted{"INFO"}else{"ERROR"},"SSH",if trusted{"Session-trusted host key matched"}else{"SSH host key changed during this connection session; refusing reconnect"});
                }
                if !trusted {
                    return Err(anyhow::anyhow!("SSH host key mismatch")
                        .context(PermanentFailure::Identity));
                }
                self.record_trust(&fingerprint, "session_only");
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
/// Algorithms offered during SSH negotiation. Modern choices stay first; AES-CTR/CBC,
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
    use russh::{cipher, kex, mac};
    use std::borrow::Cow;
    let mut p = russh::Preferred::default();
    p.cipher = if legacy {
        Cow::Borrowed(&[
            cipher::CHACHA20_POLY1305,
            cipher::AES_256_GCM,
            cipher::AES_128_GCM,
            cipher::AES_256_CTR,
            cipher::AES_192_CTR,
            cipher::AES_128_CTR,
            cipher::AES_256_CBC,
            cipher::AES_192_CBC,
            cipher::AES_128_CBC,
        ])
    } else {
        Cow::Borrowed(&[
            cipher::CHACHA20_POLY1305,
            cipher::AES_256_GCM,
            cipher::AES_128_GCM,
            cipher::AES_256_CTR,
            cipher::AES_192_CTR,
            cipher::AES_128_CTR,
        ])
    };
    p.mac = if legacy {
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
    if legacy {
        let mut k = p.kex.to_vec();
        if !k.contains(&kex::DH_G14_SHA1) {
            k.push(kex::DH_G14_SHA1);
        }
        p.kex = Cow::Owned(k);
    }
    p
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
/// Authenticates using the profile configuration: public-key auth when
/// `-ssh-key-file` is set (key material never logged; passphrase only used
/// to decrypt the key locally), falling back to password auth when a
/// password is also present and the key is rejected. Host-key verification
/// has already happened in the handshake and is unaffected.
pub async fn authenticate_config(
    session: &mut client::Handle<HostVerifier>,
    c: &Config,
    r: &Reporter,
) -> Result<bool> {
    let user = c.get("u", "");
    let key_file = c.get("ssh-key-file", "");
    if !key_file.is_empty() {
        let text = tokio::fs::read_to_string(key_file)
            .await
            .with_context(|| format!("could not read SSH key file {key_file}"))?;
        let passphrase = c.get("ssh-key-passphrase", "");
        let key = russh::keys::decode_secret_key(
            &text,
            (!passphrase.is_empty()).then_some(passphrase),
        )
        .context("could not decode SSH private key (wrong passphrase or unsupported format)")?;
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
            return Ok(true);
        }
        r.event(
            "WARN",
            "SSH",
            "Public-key authentication was rejected by the server",
        );
        if c.get("p", "").is_empty() {
            return Ok(false);
        }
        r.event("INFO", "SSH", "Falling back to password authentication");
    }
    authenticate(session, user, c.get("p", ""), r).await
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
    let stream = tokio::time::timeout(
        Duration::from_secs(c.number("ssh-connect-timeout", 45)? as u64),
        ssh_transport_logged(c, pin, &r),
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
    let handler = HostVerifier {
        host: c.get("H", "").into(),
        port: c.number("P", 0)? as u16,
        fingerprint: c.get("ssh-host-key", "").into(),
        known_hosts: known,
        tofu: c.boolean("ssh-trust-on-first-use"),
        first,
        report: Some(r.clone()),
    };
    let cfg = client::Config {
        inactivity_timeout: match c.number("ssh-inactivity-timeout", 90)? {
            0 => None,
            n => Some(Duration::from_secs(n as u64)),
        },
        keepalive_interval: match c.number("ssh-keepalive-interval", 15)? {
            0 => None,
            n => Some(Duration::from_secs(n as u64)),
        },
        // russh counts a missed keepalive only when *no data at all*
        // was received during the interval: any received bytes reset
        // the missed count, so a flowing download is itself proof of
        // life and cannot be killed by keepalive starvation. The
        // default tolerates 5 missed intervals (~75s of delayed
        // replies on a saturated/asymmetric link, e.g. bulk upload
        // queueing the small replies) before closing; a truly stalled
        // tunnel is caught sooner by the load-aware health gate and
        // the 90s inactivity timeout.
        keepalive_max: c.number("ssh-keepalive-max", 5)? as usize,
        // 8 MiB channel window (russh default 2 MiB) so a single stream is
        // not window-limited on high-latency TLS paths; channel buffer holds
        // more in-flight packets before backpressure reaches the socket.
        window_size: 8 * 1024 * 1024,
        channel_buffer_size: 200,
        preferred: ssh_preferred_with_legacy(c.ssh_legacy_algorithms()),
        ..Default::default()
    };
    r.event(
        "INFO",
        "SSH",
        format!("Starting SSH key exchange; handshake timeout={}s; keepalive={}s; missed keepalive limit={}",c.number("ssh-handshake-timeout",30)?,c.number("ssh-keepalive-interval",15)?,c.number("ssh-keepalive-max",3)?),
    );
    let mut session = r
        .stage("SSH key exchange", async {
            tokio::time::timeout(
                Duration::from_secs(c.number("ssh-handshake-timeout", 30)? as u64),
                client::connect_stream(Arc::new(cfg), stream, handler),
            )
            .await
            .context("SSH key exchange exceeded configured handshake timeout")?
            .context("SSH key exchange or host-key verification failed")
        })
        .await?;
    r.event(
        "INFO",
        "SSH",
        "SSH handshake complete; authenticating (credentials omitted)",
    );
    let authenticated = r
        .stage("SSH authentication", async {
            tokio::time::timeout(
                Duration::from_secs(c.number("ssh-handshake-timeout", 30)? as u64),
                authenticate_config(&mut session, c, &r),
            )
            .await
            .context("SSH authentication exceeded configured handshake timeout")?
            .context("SSH authentication exchange failed")
        })
        .await?;
    if !authenticated {
        r.event(
            "ERROR",
            "SSH",
            "Authentication rejected; check account credentials and server policy",
        );
        return Err(anyhow::anyhow!("SSH password authentication failed")
            .context(PermanentFailure::Authentication));
    }
    r.0.lock().unwrap().connection["sshAuthenticated"] = serde_json::json!(true);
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
    inner: std::sync::RwLock<PoolInner>,
    target: usize,
    next: std::sync::atomic::AtomicUsize,
}
struct PoolInner {
    sessions: Vec<Arc<client::Handle<HostVerifier>>>,
    /// Active channel count per session slot, parallel to `sessions`.
    loads: Vec<Arc<std::sync::atomic::AtomicUsize>>,
}
/// RAII active-channel count for one acquired session. Hold it for the
/// channel's lifetime; dropping it marks the session one channel
/// emptier for least-loaded assignment.
pub struct ChannelLoadGuard(Arc<std::sync::atomic::AtomicUsize>);
impl Drop for ChannelLoadGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}
impl SshPool {
    pub fn from_sessions(sessions: Vec<Arc<client::Handle<HostVerifier>>>) -> Self {
        let target = sessions.len();
        Self::with_target(sessions, target)
    }
    /// Pool that should maintain `target` sessions even if fewer could
    /// be opened at connect time (server session limit, transient
    /// failure): background replenishment then keeps trying to reach
    /// the configured size instead of silently accepting a degraded
    /// pool for the whole session.
    pub fn with_target(sessions: Vec<Arc<client::Handle<HostVerifier>>>, target: usize) -> Self {
        let loads = sessions
            .iter()
            .map(|_| Arc::new(std::sync::atomic::AtomicUsize::new(0)))
            .collect();
        Self {
            inner: std::sync::RwLock::new(PoolInner { sessions, loads }),
            target: target.max(1),
            next: std::sync::atomic::AtomicUsize::new(0),
        }
    }
    /// Configured pool size this pool should maintain.
    pub fn target(&self) -> usize {
        self.target
    }
    /// True when a session died and the pool is below its target size.
    pub fn needs_replenishment(&self) -> bool {
        self.live_count() < self.target
    }
    /// Replace one closed slot with a freshly authenticated session.
    /// Returns false when no closed slot exists (session is dropped).
    pub fn replace_closed(&self, session: Arc<client::Handle<HostVerifier>>) -> bool {
        let mut inner = self.inner.write().unwrap();
        match inner.sessions.iter().position(|s| s.is_closed()) {
            Some(index) => {
                inner.sessions[index] = session;
                // Fresh load counter: guards still held by channels of
                // the dead session decrement the old counter, not this.
                inner.loads[index] = Arc::new(std::sync::atomic::AtomicUsize::new(0));
                true
            }
            None if inner.sessions.len() < self.target => {
                inner.sessions.push(session);
                inner
                    .loads
                    .push(Arc::new(std::sync::atomic::AtomicUsize::new(0)));
                true
            }
            None => false,
        }
    }
    pub fn len(&self) -> usize {
        self.inner.read().unwrap().sessions.len()
    }
    pub fn is_empty(&self) -> bool {
        self.inner.read().unwrap().sessions.is_empty()
    }
    /// True only when every pooled session is closed. One dead session
    /// in a multi-session pool is degradation, not disconnection: new
    /// channels use the survivors and replenishment replaces the dead
    /// session in the background.
    pub fn is_closed(&self) -> bool {
        self.inner
            .read()
            .unwrap()
            .sessions
            .iter()
            .all(|s| s.is_closed())
    }
    pub fn live_count(&self) -> usize {
        self.inner
            .read()
            .unwrap()
            .sessions
            .iter()
            .filter(|s| !s.is_closed())
            .count()
    }
    /// Active channels per session slot, for diagnostics.
    pub fn load_snapshot(&self) -> Vec<usize> {
        self.inner
            .read()
            .unwrap()
            .loads
            .iter()
            .map(|load| load.load(std::sync::atomic::Ordering::Relaxed))
            .collect()
    }
    /// Least-loaded live session (fewest active channels; ties broken
    /// round-robin), skipping closed sessions. The returned guard
    /// counts the channel until dropped.
    pub fn acquire_session(&self) -> Option<(Arc<client::Handle<HostVerifier>>, ChannelLoadGuard)> {
        let inner = self.inner.read().unwrap();
        let closed: Vec<bool> = inner.sessions.iter().map(|s| s.is_closed()).collect();
        let loads: Vec<usize> = inner
            .loads
            .iter()
            .map(|load| load.load(std::sync::atomic::Ordering::Relaxed))
            .collect();
        let start = self.next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        pick_least_loaded(start, &closed, &loads).map(|index| {
            inner.loads[index].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            (
                inner.sessions[index].clone(),
                ChannelLoadGuard(inner.loads[index].clone()),
            )
        })
    }
    pub async fn disconnect_all(&self) {
        let sessions = self.inner.read().unwrap().sessions.clone();
        for session in &sessions {
            let _ = session
                .disconnect(russh::Disconnect::ByApplication, "disconnect", "")
                .await;
        }
    }
}

/// Pure least-loaded picker: the non-closed slot with the fewest
/// active channels; ties are broken by round-robin distance from
/// `start` so equal sessions still spread. None when every slot is
/// closed. Kept separate so assignment/failover logic is
/// unit-testable without live sessions.
pub fn pick_least_loaded(start: usize, closed: &[bool], loads: &[usize]) -> Option<usize> {
    if closed.is_empty() || closed.len() != loads.len() {
        return None;
    }
    (0..closed.len())
        .filter(|&index| !closed[index])
        .min_by_key(|&index| {
            (
                loads[index],
                (index + closed.len() - (start % closed.len())) % closed.len(),
            )
        })
}

/// Connects the pool sequentially (parallel auth bursts can trip server
/// rate limits). The first session must succeed. Extra sessions are
/// best-effort: a server that limits concurrent sessions degrades the pool
/// instead of failing the connection, but an identity (host-key) failure on
/// any session is fatal and disconnects the sessions already opened, since
/// it means the server identity changed mid-connect.
pub async fn connect_ssh_pool_logged(
    c: &Config,
    pin: Option<&str>,
    first: Arc<Mutex<Option<String>>>,
    r: Reporter,
) -> Result<SshPool> {
    let size = c.ssh_pool_size();
    let mut sessions = Vec::with_capacity(size);
    for index in 0..size {
        match connect_ssh_logged(c, pin, first.clone(), r.clone()).await {
            Ok(session) => sessions.push(Arc::new(session)),
            Err(error) => {
                let identity_failure = error.chain().any(|cause| {
                    cause
                        .downcast_ref::<PermanentFailure>()
                        .is_some_and(|kind| *kind == PermanentFailure::Identity)
                });
                if index == 0 || identity_failure {
                    for session in &sessions {
                        let _ = session
                            .disconnect(russh::Disconnect::ByApplication, "disconnect", "")
                            .await;
                    }
                    return Err(error);
                }
                r.event(
                    "WARN",
                    "SSH",
                    format!(
                        "SSH pool session {}/{} could not be opened ({error:#}); continuing with {} session(s)",
                        index + 1,
                        size,
                        sessions.len()
                    ),
                );
                break;
            }
        }
    }
    r.event(
        "INFO",
        "SSH",
        format!(
            "SSH session pool ready: {} of {} session(s); channels are assigned to the least-loaded session",
            sessions.len(),
            size
        ),
    );
    Ok(SshPool::with_target(sessions, size))
}

#[cfg(test)]
mod pool_tests {
    use super::{SshPool, pick_least_loaded};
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
