use openssl::{
    asn1::Asn1Time,
    hash::MessageDigest,
    pkey::{PKey, Private},
    rsa::Rsa,
    ssl::{SslAcceptor, SslMethod},
    x509::{
        X509, X509NameBuilder,
        extension::{BasicConstraints, SubjectAlternativeName},
    },
};
use russh::{
    Channel,
    keys::{Algorithm, HashAlg, PrivateKey},
    server,
};
use sha2::{Digest, Sha256};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    task::{JoinHandle, JoinSet},
};
use tokio_openssl::SslStream;

pub struct TestServer {
    /// Says this after the TLS handshake and closes, instead of speaking SSH.
    #[allow(dead_code)] // not every test file uses it
    pub refuse_with: Arc<std::sync::Mutex<Option<&'static str>>>,
    pub port: u16,
    pub certificate_pin: String,
    pub ssh_fingerprint: String,
    pub ca: tempfile::NamedTempFile,
    task: JoinHandle<()>,
}
impl Drop for TestServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}
/// A private CA and a server certificate for `localhost` signed by it:
/// (server key, server certificate, CA certificate).
fn certificate() -> (PKey<Private>, X509, X509) {
    let ca_key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let ca = issue("TunnelNest test CA", 1, &ca_key, None);
    let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let cert = issue("localhost", 2, &key, Some((&ca, &ca_key)));
    (key, cert, ca)
}
fn issue(
    common_name: &str,
    serial: u32,
    key: &PKey<Private>,
    issuer: Option<(&X509, &PKey<Private>)>,
) -> X509 {
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", common_name).unwrap();
    let name = name.build();
    let mut cert = X509::builder().unwrap();
    cert.set_version(2).unwrap();
    cert.set_subject_name(&name).unwrap();
    cert.set_issuer_name(issuer.map_or(&*name, |(ca, _)| ca.subject_name()))
        .unwrap();
    cert.set_pubkey(key).unwrap();
    cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    cert.set_not_after(&Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    let serial = openssl::bn::BigNum::from_u32(serial)
        .unwrap()
        .to_asn1_integer()
        .unwrap();
    cert.set_serial_number(&serial).unwrap();
    if issuer.is_some() {
        let names = SubjectAlternativeName::new()
            .dns("localhost")
            .build(&cert.x509v3_context(None, None))
            .unwrap();
        cert.append_extension(names).unwrap();
    } else {
        cert.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
            .unwrap();
    }
    cert.sign(issuer.map_or(key, |(_, key)| key), MessageDigest::sha256())
        .unwrap();
    cert.build()
}
/// Channels to this host receive an endless stream; any other host echoes.
pub const DOWNLOAD_HOST: &str = "download.test";

/// A network path between client and server whose faults tests control.
#[allow(dead_code)]
pub struct FaultyLink {
    pub port: u16,
    state: Arc<LinkState>,
    task: JoinHandle<()>,
}
#[derive(Default)]
struct LinkState {
    delay_ms: std::sync::atomic::AtomicU64,
    /// Connections accepted before this generation are black holes.
    dead_below: std::sync::atomic::AtomicU64,
    accepted: std::sync::atomic::AtomicU64,
    refuse: std::sync::atomic::AtomicBool,
    /// Cancelled to end the connections that exist at that moment.
    open: std::sync::Mutex<tokio_util::sync::CancellationToken>,
}
impl Drop for FaultyLink {
    fn drop(&mut self) {
        self.task.abort();
    }
}
#[allow(dead_code)]
impl FaultyLink {
    pub async fn to(server: u16) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let state = Arc::new(LinkState::default());
        let shared = state.clone();
        let task = tokio::spawn(async move {
            let mut jobs = JoinSet::new();
            loop {
                let (client, _) = listener.accept().await.unwrap();
                if shared.refuse.load(Relaxed) {
                    continue;
                }
                let id = shared.accepted.fetch_add(1, Relaxed);
                let server = tokio::net::TcpStream::connect(("127.0.0.1", server))
                    .await
                    .unwrap();
                let (cr, cw) = client.into_split();
                let (sr, sw) = server.into_split();
                jobs.spawn(carry(cr, sw, id, shared.clone()));
                jobs.spawn(carry(sr, cw, id, shared.clone()));
            }
        });
        Self { port, state, task }
    }
    pub fn delay(&self, delay: Duration) {
        self.state.delay_ms.store(delay.as_millis() as u64, Relaxed);
    }
    /// Existing connections silently stop carrying data, as after switching
    /// networks: no reset, no error. New connections work.
    pub fn blackhole_existing(&self) {
        let accepted = self.state.accepted.load(Relaxed);
        self.state.dead_below.store(accepted, Relaxed);
    }
    /// The path works again: held data is delivered late, nothing is lost.
    pub fn end_outage(&self) {
        self.state.dead_below.store(0, Relaxed);
    }
    /// The server or a router ends every existing connection.
    pub fn close_existing(&self) {
        std::mem::take(&mut *self.state.open.lock().unwrap()).cancel();
    }
    pub fn refuse_new(&self) {
        self.state.refuse.store(true, Relaxed);
    }
    pub fn accept_new(&self) {
        self.state.refuse.store(false, Relaxed);
    }
}
use std::sync::atomic::Ordering::Relaxed;
async fn carry(
    mut from: tokio::net::tcp::OwnedReadHalf,
    mut to: tokio::net::tcp::OwnedWriteHalf,
    id: u64,
    state: Arc<LinkState>,
) {
    let open = state.open.lock().unwrap().clone();
    let mut buffer = vec![0u8; 32 * 1024];
    while let Some(Ok(size)) = open.run_until_cancelled(from.read(&mut buffer)).await {
        if size == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(state.delay_ms.load(Relaxed))).await;
        while id < state.dead_below.load(Relaxed) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        if to.write_all(&buffer[..size]).await.is_err() {
            break;
        }
    }
}

#[derive(Clone)]
struct Echo;
impl server::Handler for Echo {
    type Error = russh::Error;
    async fn auth_password(
        &mut self,
        user: &str,
        password: &str,
    ) -> Result<server::Auth, Self::Error> {
        Ok(if user == "alice" && password == "secret" {
            server::Auth::Accept
        } else {
            server::Auth::reject()
        })
    }
    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<server::Msg>,
        host: &str,
        _: u32,
        _: &str,
        _: u32,
        reply: server::ChannelOpenHandle,
        _: &mut server::Session,
    ) -> Result<(), Self::Error> {
        if host.contains(':') {
            // Like a server without IPv6.
            reply.reject(russh::ChannelOpenFailure::ConnectFailed).await;
            return Ok(());
        }
        reply.accept().await;
        if host == DOWNLOAD_HOST {
            // An endless download: the server writes as fast as it may.
            tokio::spawn(async move {
                let mut stream = channel.into_stream();
                let chunk = vec![9u8; 64 * 1024];
                while stream.write_all(&chunk).await.is_ok() {}
            });
            return Ok(());
        }
        tokio::spawn(async move {
            // Concurrent echo with a real buffer: the previous
            // alternating 4 KiB read/write loop could stall bulk
            // transfers (one direction waits on the other while SSH
            // channel windows fill), which made the loopback
            // benchmark flake at the forwarding half-close timeout.
            let stream = channel.into_stream();
            let (mut read_half, mut write_half) = tokio::io::split(stream);
            // Decouple read and write with a bounded queue so a slow
            // write side cannot stop the read side draining the SSH
            // channel (and vice versa).
            let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(64);
            let reader = tokio::spawn(async move {
                let mut b = vec![0u8; 64 * 1024];
                loop {
                    match read_half.read(&mut b).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if tx.send(b[..n].to_vec()).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
            while let Some(chunk) = rx.recv().await {
                if write_half.write_all(&chunk).await.is_err() {
                    break;
                }
            }
            reader.abort();
            let _ = write_half.shutdown().await;
        });
        Ok(())
    }
}
async fn serve(
    mut tls: SslStream<tokio::net::TcpStream>,
    config: Arc<server::Config>,
    refusal: Option<&'static str>,
) {
    if std::pin::Pin::new(&mut tls).accept().await.is_err() {
        return;
    }
    if let Some(words) = refusal {
        let _ = tls.write_all(words.as_bytes()).await;
        let _ = tls.shutdown().await;
    } else if let Ok(session) = server::run_stream(config, tls, Echo).await {
        let _ = session.await;
    }
}

pub async fn server() -> TestServer {
    use std::io::Write;
    let (key, cert, authority) = certificate();
    let mut ca = tempfile::NamedTempFile::new().unwrap();
    ca.write_all(&authority.to_pem().unwrap()).unwrap();
    ca.flush().unwrap();
    let pin = hex::encode(Sha256::digest(cert.to_der().unwrap()));
    let ssh = PrivateKey::random(&mut rand_10::rng(), Algorithm::Ed25519).unwrap();
    let fingerprint = ssh.public_key().fingerprint(HashAlg::Sha256).to_string();
    let mut config = server::Config::default();
    config.keys = vec![ssh];
    config.auth_rejection_time = Duration::ZERO;
    config.auth_rejection_time_initial = Some(Duration::ZERO);
    let config = Arc::new(config);
    let mut acceptor = SslAcceptor::mozilla_intermediate(SslMethod::tls()).unwrap();
    acceptor.set_private_key(&key).unwrap();
    acceptor.set_certificate(&cert).unwrap();
    let acceptor = acceptor.build();
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let refuse_with = Arc::default();
    let refusal: Arc<std::sync::Mutex<Option<&'static str>>> = Arc::clone(&refuse_with);
    let task = tokio::spawn(async move {
        let mut jobs = JoinSet::new();
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { continue };
                    let ssl = openssl::ssl::Ssl::new(acceptor.context()).unwrap();
                    let tls = SslStream::new(ssl, stream).unwrap();
                    jobs.spawn(serve(tls, config.clone(), *refusal.lock().unwrap()));
                }
                _ = jobs.join_next(), if !jobs.is_empty() => {}
            }
        }
    });
    TestServer {
        refuse_with,
        port,
        certificate_pin: pin,
        ssh_fingerprint: fingerprint,
        ca,
        task,
    }
}
