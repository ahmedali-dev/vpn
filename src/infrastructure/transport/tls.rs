//! TLS verification service.
//!
//! Performs TLS handshakes, certificate validation, temporary compatibility pins and explicit trusted-pin checks.
//!
//! Phase 2: the `SslConnector` (including the native certificate
//! store, whose load is the expensive part) is cached process-wide
//! per (verify mode, CA file, TLS version) and refreshed hourly, so
//! reconnects and pool sessions do not reload the OS trust store
//! every time.
//!
//! TLS session resumption was implemented and then removed: the
//! loopback benchmark stalled mid-transfer in several runs with
//! explicit `SSL_set_session` resumption enabled. The same stall
//! also reproduces with resumption (and the connector cache, and
//! the racing connector) bypassed, so it appears to be a benchmark
//! fixture flake rather than proof resumption is broken — but
//! resumption could not be proven clean either, and a stalled
//! tunnel is far worse than a full handshake, so it stays off
//! until it can be verified against a real server.
//! The certificate-pin check remains a standalone function applied
//! after every handshake, failing closed if no peer certificate is
//! available, so re-enabling resumption later cannot skip it.

use super::BoxStream;
use crate::recovery::PermanentFailure;
use crate::runtime::Reporter;
use anyhow::Context;
use anyhow::Result;
use openssl::ssl::SslConnector;
use openssl::ssl::SslMethod;
use openssl::ssl::SslVerifyMode;
use openssl::ssl::SslVersion;
use openssl::x509::X509;
use sha2::Digest;
use sha2::Sha256;
use std::collections::HashMap;
use std::pin::Pin;
use std::sync::Mutex;
use std::sync::OnceLock;
use std::time::Duration;
use tokio_openssl::SslStream;

/// Optional anti-DPI handshake shaping (Phase 3, item 4.2),
/// off by default and research-grade: no promise it evades any
/// particular filter, and certificate/hostname verification is
/// identical with or without it.
/// - `alpn`: protocols offered in the ClientHello. The server
///   must support one or the handshake fails, so this is only
///   for servers known to accept the offered ALPN.
/// - `fragment_first_write`: split the first flight
///   (ClientHello) into small TCP writes so a passive observer
///   reassembling only the first segment cannot read the SNI.
///   Write splitting only; the TLS record itself is unchanged.
#[derive(Debug, Clone, Default)]
pub struct TlsOptions {
    pub alpn: Vec<String>,
    pub fragment_first_write: bool,
}
impl TlsOptions {
    pub fn from_config(c: &crate::config::Config) -> Self {
        Self {
            alpn: c.ssh_alpn(),
            fragment_first_write: c.boolean("tls-record-fragment"),
        }
    }
    /// ALPN wire format: length-prefixed protocol names.
    pub fn alpn_wire(&self) -> Vec<u8> {
        let mut wire = Vec::new();
        for protocol in &self.alpn {
            wire.push(protocol.len() as u8);
            wire.extend_from_slice(protocol.as_bytes());
        }
        wire
    }
}

/// Splits the first `budget` written bytes into chunks of at most
/// `chunk` bytes (one TCP write each; the socket already has
/// TCP_NODELAY). Later writes pass through untouched, so bulk
/// throughput after the handshake is unaffected.
pub struct FragmentingStream<S> {
    inner: S,
    budget: usize,
    chunk: usize,
}
impl<S> FragmentingStream<S> {
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            budget: 8192,
            chunk: 64,
        }
    }
}
impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for FragmentingStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}
impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for FragmentingStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let limit = if self.budget > 0 {
            buf.len().min(self.chunk).min(self.budget)
        } else {
            buf.len()
        };
        match Pin::new(&mut self.inner).poll_write(cx, &buf[..limit]) {
            std::task::Poll::Ready(Ok(written)) => {
                self.budget = self.budget.saturating_sub(written);
                std::task::Poll::Ready(Ok(written))
            }
            other => other,
        }
    }
    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Cached connectors are rebuilt after this long so OS trust-store
/// changes (new/removed roots) are picked up without a restart.
pub const CONNECTOR_CACHE_TTL: Duration = Duration::from_secs(3600);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ConnectorKey {
    verify: bool,
    ca: String,
    ca_modified: Option<u64>,
    version: String,
}

fn connector_cache() -> &'static Mutex<HashMap<ConnectorKey, (std::time::Instant, SslConnector)>> {
    static CACHE: OnceLock<Mutex<HashMap<ConnectorKey, (std::time::Instant, SslConnector)>>> =
        OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(super) fn cache_fresh(stored_at: std::time::Instant, now: std::time::Instant) -> bool {
    now.saturating_duration_since(stored_at) < CONNECTOR_CACHE_TTL
}

fn build_connector(verify: bool, ca: &str, version: &str) -> Result<SslConnector> {
    let mut b = SslConnector::builder(SslMethod::tls_client())?;
    b.set_min_proto_version(Some(SslVersion::TLS1_2))?;
    match version {
        "tls1.2" => b.set_max_proto_version(Some(SslVersion::TLS1_2))?,
        "tls1.3" => b.set_min_proto_version(Some(SslVersion::TLS1_3))?,
        _ => (),
    }
    if verify {
        for cert in rustls_native_certs::load_native_certs().certs {
            if let Ok(x) = X509::from_der(cert.as_ref()) {
                let _ = b.cert_store_mut().add_cert(x);
            }
        }
        if !ca.is_empty() {
            b.set_ca_file(ca).context(PermanentFailure::Configuration)?;
        }
    } else {
        b.set_verify(SslVerifyMode::NONE);
    }
    Ok(b.build())
}

/// Cached connector for (verify, ca, version); rebuilt when the CA
/// file's mtime changes or the entry ages past the TTL.
fn connector(verify: bool, ca: &str, version: &str) -> Result<SslConnector> {
    let ca_modified = if ca.is_empty() {
        None
    } else {
        std::fs::metadata(ca)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
    };
    let key = ConnectorKey {
        verify,
        ca: ca.to_string(),
        ca_modified,
        version: version.to_string(),
    };
    let now = std::time::Instant::now();
    {
        let cache = crate::runtime::lock_poison_tolerant(connector_cache());
        if let Some((stored_at, cached)) = cache.get(&key)
            && cache_fresh(*stored_at, now)
        {
            return Ok(cached.clone());
        }
    }
    let built = build_connector(verify, ca, version)?;
    crate::runtime::lock_poison_tolerant(connector_cache()).insert(key, (now, built.clone()));
    Ok(built)
}

/// The certificate-pin check, applied after EVERY handshake —
/// including resumed sessions, where the peer certificate comes
/// from the stored session. A missing certificate fails closed:
/// resumption must never become a way to skip pin verification.
pub(super) fn verify_certificate_pin(peer_der: Option<&[u8]>, pin: &str) -> Result<()> {
    let der = peer_der.context("server sent no certificate")?;
    let actual = hex::encode(Sha256::digest(der));
    if !actual.eq_ignore_ascii_case(pin) {
        return Err(
            anyhow::anyhow!("TLS certificate pin mismatch").context(PermanentFailure::Identity)
        );
    }
    Ok(())
}

/// True when the peer or the path ended the handshake (EOF, reset) rather
/// than TLS rejecting it. That says nothing about the certificate, so it is
/// reported as a connection problem. Alerts and protocol errors stay TLS.
fn connection_lost(error: &openssl::ssl::Error) -> bool {
    use openssl::ssl::ErrorCode;
    // SSL_R_UNEXPECTED_EOF_WHILE_READING (OpenSSL 3).
    const UNEXPECTED_EOF: i32 = 294;
    matches!(error.code(), ErrorCode::SYSCALL | ErrorCode::ZERO_RETURN)
        || error.ssl_error().is_some_and(|stack| {
            stack
                .errors()
                .iter()
                .any(|e| e.reason_code() == UNEXPECTED_EOF)
        })
}

/// Sends the SNI host `name`. The certificate must be trusted and valid for
/// `identity`, which may be another name; `None` accepts any certificate.
async fn handshake(
    stream: BoxStream,
    name: &str,
    identity: Option<&str>,
    ca: &str,
    version: &str,
    options: &TlsOptions,
) -> Result<SslStream<BoxStream>> {
    let connector = connector(identity.is_some(), ca, version)?;
    let mut conf = connector.configure()?;
    // openssl would compare the certificate with `name`; see below.
    conf.set_verify_hostname(false);
    if !options.alpn.is_empty() {
        conf.set_alpn_protos(&options.alpn_wire())?;
    }
    let mut ssl = conf.into_ssl(name)?;
    if let Some(identity) = identity {
        let check = ssl.param_mut();
        check.set_hostflags(openssl::x509::verify::X509CheckFlags::NO_PARTIAL_WILDCARDS);
        match identity.parse() {
            Ok(ip) => check.set_ip(ip)?,
            Err(_) => check.set_host(identity)?,
        }
    }
    let stream: BoxStream = if options.fragment_first_write {
        Box::new(FragmentingStream::new(stream))
    } else {
        stream
    };
    let mut stream = SslStream::new(ssl, stream)?;
    if let Err(error) =
        tokio::time::timeout(Duration::from_secs(30), Pin::new(&mut stream).connect())
            .await
            .map_err(|_| {
                anyhow::anyhow!("TLS handshake timed out after 30s")
                    .context(crate::recovery::FailureCategory::Connectivity)
            })?
    {
        let invalid_certificate =
            stream.ssl().verify_result() != openssl::x509::X509VerifyResult::OK;
        let lost = connection_lost(&error);
        let error = anyhow::Error::new(error);
        return Err(if invalid_certificate {
            error.context(PermanentFailure::Identity)
        } else if lost {
            error.context(crate::recovery::FailureCategory::Connectivity)
        } else {
            error
        });
    }
    Ok(stream)
}

pub async fn tls(
    stream: BoxStream,
    name: &str,
    pin: Option<&str>,
    ca: &str,
    version: &str,
) -> Result<BoxStream> {
    tls_logged(stream, name, pin, ca, version, None).await
}
pub(super) async fn tls_logged(
    stream: BoxStream,
    name: &str,
    pin: Option<&str>,
    ca: &str,
    version: &str,
    report: Option<&Reporter>,
) -> Result<BoxStream> {
    tls_logged_with_options(
        stream,
        name,
        pin,
        ca,
        version,
        report,
        &TlsOptions::default(),
    )
    .await
}
#[allow(clippy::too_many_arguments)]
pub(super) async fn tls_logged_with_options(
    stream: BoxStream,
    name: &str,
    pin: Option<&str>,
    ca: &str,
    version: &str,
    report: Option<&Reporter>,
    options: &TlsOptions,
) -> Result<BoxStream> {
    if let Some(r) = report {
        r.event(
            "INFO",
            "TLS",
            format!(
                "Starting handshake; SNI={name}; verification={}",
                if pin.is_some() {
                    "certificate pin"
                } else {
                    "trusted CA and hostname"
                }
            ),
        );
    }
    if let Some(r) = report
        && (!options.alpn.is_empty() || options.fragment_first_write)
    {
        r.event(
            "INFO",
            "TLS",
            format!(
                "Anti-DPI shaping (research-grade, verification unchanged): ALPN={}; first-flight write splitting={}",
                if options.alpn.is_empty() {
                    "none".to_string()
                } else {
                    options.alpn.join(",")
                },
                options.fragment_first_write
            ),
        );
    }
    let identity = pin.is_none().then_some(name);
    let stream = handshake(stream, name, identity, ca, version, options).await?;
    if let Some(pin) = pin {
        let der = stream
            .ssl()
            .peer_certificate()
            .map(|cert| cert.to_der())
            .transpose()?;
        // Runs whether or not the session was resumed; a resumed
        // session without a peer certificate fails closed here.
        verify_certificate_pin(der.as_deref(), pin)?;
    }
    if let Some(r) = report {
        r.event(
            "INFO",
            "TLS",
            format!(
                "Handshake verified; protocol={}; cipher={}",
                stream.ssl().version_str(),
                stream
                    .ssl()
                    .current_cipher()
                    .map(|c| c.name())
                    .unwrap_or("unknown")
            ),
        );
    }
    Ok(Box::new(stream))
}

pub async fn certificate_pin(
    host: &str,
    port: u16,
    name: &str,
    verify: bool,
    ca: &str,
    version: &str,
) -> Result<String> {
    let identity = verify.then_some(name);
    certificate_pin_candidates(host, port, "", name, identity, ca, version).await
}

/// Pin discovery racing the prepared candidate addresses for `host`
/// when available (internal dial-addresses flag), so a blackholed
/// first address does not stall discovery.
pub async fn certificate_pin_candidates(
    host: &str,
    port: u16,
    candidates_csv: &str,
    name: &str,
    identity: Option<&str>,
    ca: &str,
    version: &str,
) -> Result<String> {
    // Not reaching the server is not a TLS failure, even in this stage.
    let socket = super::ssh::connect_candidates(host, port, candidates_csv)
        .await
        .context(crate::recovery::FailureCategory::Connectivity)?;
    let stream: BoxStream = Box::new(socket);
    let options = TlsOptions::default();
    let stream = handshake(stream, name, identity, ca, version, &options).await?;
    Ok(hex::encode(Sha256::digest(
        stream
            .ssl()
            .peer_certificate()
            .context("missing certificate")?
            .to_der()?,
    )))
}
pub async fn resolve_pin(
    host: &str,
    port: u16,
    sni: &str,
    setting: &str,
    ca: &str,
    version: &str,
) -> Result<Option<String>> {
    resolve_pin_candidates(host, port, "", sni, setting, ca, version).await
}
#[allow(clippy::too_many_arguments)]
pub async fn resolve_pin_candidates(
    host: &str,
    port: u16,
    candidates_csv: &str,
    sni: &str,
    setting: &str,
    ca: &str,
    version: &str,
) -> Result<Option<String>> {
    match setting {
        "none" => Ok(None),
        "auto" if host.eq_ignore_ascii_case(sni) => Ok(None),
        // Only the SNI host is sent: the network may block the real name.
        "auto" => Ok(Some(
            certificate_pin_candidates(host, port, candidates_csv, sni, Some(host), ca, version)
                .await
                .with_context(|| format!("Automatic could not check that this server is {host}"))?,
        )),
        "insecure" => Ok(Some(
            certificate_pin_candidates(host, port, candidates_csv, sni, None, ca, version).await?,
        )),
        pin => {
            let decoded = hex::decode(pin).context(PermanentFailure::Configuration)?;
            if decoded.len() != 32 {
                return Err(anyhow::anyhow!("invalid pin").context(PermanentFailure::Configuration));
            }
            Ok(Some(pin.to_lowercase()))
        }
    }
}

#[cfg(test)]
mod tls_cache_tests {
    use super::*;
    #[test]
    fn pin_check_applies_regardless_of_resumption_and_fails_closed() {
        // The verification function has no resumption input: the
        // same check runs on a fresh and a resumed handshake, and
        // a missing peer certificate (the only way resumption could
        // hide it) is an error, never a pass.
        let der = b"fake-der-certificate";
        let pin = hex::encode(Sha256::digest(der));
        assert!(verify_certificate_pin(Some(der), &pin).is_ok());
        assert!(verify_certificate_pin(Some(der), &pin.to_uppercase()).is_ok());
        assert!(verify_certificate_pin(Some(b"other"), &pin).is_err());
        assert!(verify_certificate_pin(None, &pin).is_err());
    }
    #[test]
    fn alpn_wire_format_is_length_prefixed() {
        let options = TlsOptions {
            alpn: vec!["h2".into(), "http/1.1".into()],
            fragment_first_write: false,
        };
        assert_eq!(options.alpn_wire(), b"\x02h2\x08http/1.1");
        assert!(TlsOptions::default().alpn_wire().is_empty());
    }
    #[tokio::test]
    async fn fragmenting_stream_splits_only_the_first_flight() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut client, mut server) = tokio::io::duplex(256 * 1024);
        let writer = tokio::spawn(async move {
            let mut fragmenting = FragmentingStream::new(&mut client);
            // write_all of 1000 bytes must arrive intact; the
            // splitting is observable only in write chunk sizes,
            // which the budget/chunk fields bound.
            fragmenting.write_all(&vec![7u8; 1000]).await.unwrap();
            assert_eq!(fragmenting.budget, 8192 - 1000);
            fragmenting.write_all(&vec![9u8; 9000]).await.unwrap();
            assert_eq!(fragmenting.budget, 0);
        });
        let mut received = vec![0u8; 10000];
        server.read_exact(&mut received).await.unwrap();
        assert!(received[..1000].iter().all(|b| *b == 7));
        assert!(received[1000..].iter().all(|b| *b == 9));
        writer.await.unwrap();
    }
    #[test]
    fn connector_cache_freshness_window() {
        let now = std::time::Instant::now();
        assert!(cache_fresh(now, now));
        assert!(cache_fresh(now, now + Duration::from_secs(3599)));
        assert!(!cache_fresh(now, now + Duration::from_secs(3600)));
        // Same key returns a connector without error (native store
        // load happens once; second call is the cached clone).
        assert!(connector(true, "", "auto").is_ok());
        assert!(connector(true, "", "auto").is_ok());
        assert!(connector(false, "", "tls1.3").is_ok());
    }
}
