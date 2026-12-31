//! SSH SOCKS forwarding service
//!
//! Parses local SOCKS requests and forwards TCP over the verified SSH session pool.
//! SSH carries TCP only: SOCKS UDP ASSOCIATE is refused with reply code 7
//! (command not supported), so UDP applications fail visibly instead of
//! leaking outside the tunnel, and QUIC falls back to TCP where the
//! application supports it. Xray mode carries UDP.

use super::status::Reporter;
use crate::transport::SshPool;
use anyhow::Context;
use anyhow::Result;
use anyhow::bail;
use anyhow::ensure;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::task::Context as TaskContext;
use std::task::Poll;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

/// Copy buffer size in each direction. The tokio default (8 KiB) throttles
/// high-latency TLS paths; 64 KiB matches the raised SSH channel window.
pub const COPY_BUFFER_SIZE: usize = 64 * 1024;

/// Wraps the client side of a forwarded connection and counts bytes into
/// shared atomics as they move, so status quality reports live totals
/// instead of only per-connection close log lines. Reads from the client
/// are upload; writes to the client are download. Buffering is unchanged:
/// `copy_bidirectional_with_sizes` still owns the fixed 64 KiB buffers, so
/// the worst-case copy memory is max_conns x 2 x 64 KiB (reported in
/// status quality as copyBufferCeilingBytes, with semaphore refusals
/// counted rather than silently dropped).
pub struct CountingStream<S> {
    inner: S,
    up: Arc<AtomicU64>,
    down: Arc<AtomicU64>,
}
impl<S> CountingStream<S> {
    pub fn new(inner: S, up: Arc<AtomicU64>, down: Arc<AtomicU64>) -> Self {
        Self { inner, up, down }
    }
}
impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for CountingStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(result, Poll::Ready(Ok(()))) {
            let read = buf.filled().len() - before;
            self.up.fetch_add(read as u64, Ordering::Relaxed);
        }
        result
    }
}
impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for CountingStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(written)) = result {
            self.down.fetch_add(written as u64, Ordering::Relaxed);
        }
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        if let Poll::Ready(Ok(written)) = result {
            self.down.fetch_add(written as u64, Ordering::Relaxed);
        }
        result
    }
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

/// Idle / half-close bounds for one forwarded connection.
/// `idle: None` disables the idle timeout (setting 0).
#[derive(Debug, Clone, Copy)]
pub struct ForwardTimeouts {
    pub idle: Option<Duration>,
    pub half_close: Duration,
}
impl Default for ForwardTimeouts {
    fn default() -> Self {
        Self {
            idle: Some(Duration::from_secs(600)),
            half_close: Duration::from_secs(30),
        }
    }
}

/// How a forwarded connection ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyEnd {
    Completed,
    IdleTimeout,
    HalfCloseTimeout,
}

/// [`copy_bidirectional_metered`] without the rate callback.
#[cfg(test)]
pub async fn copy_bidirectional_timed<A, B>(
    a: A,
    b: B,
    timeouts: ForwardTimeouts,
) -> std::io::Result<(u64, u64, CopyEnd)>
where
    A: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    B: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    copy_bidirectional_metered(a, b, timeouts, |_, _| {}).await
}

/// Download rate from which a channel counts as bulk: 2 Mbit/s.
pub const BULK_RATE: u64 = 250_000;

/// Bidirectional copy with idle and half-close bounds, preserving the
/// (a->b, b->a) byte counts `copy_bidirectional_with_sizes` returned.
///
/// Two direction tasks (64 KiB buffers each, same memory ceiling as
/// before) share an activity clock. When one direction reaches EOF it
/// half-closes the peer and the surviving direction gets only
/// `half_close` to finish — a peer that never closes its side can no
/// longer pin the channel, buffers and semaphore permit forever.
/// When no bytes move in either direction for `idle`, the connection
/// is dropped as idle. Timeouts return the counts moved so far with
/// the reason, rather than an error: the application sees a closed
/// socket either way, and the log can say why.
///
/// `on_rate` receives the (upload, download) rates in bytes/s about once a
/// second.
pub async fn copy_bidirectional_metered<A, B>(
    a: A,
    b: B,
    timeouts: ForwardTimeouts,
    mut on_rate: impl FnMut(u64, u64),
) -> std::io::Result<(u64, u64, CopyEnd)>
where
    A: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    B: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    use std::sync::atomic::AtomicU64 as Counter;
    let started = std::time::Instant::now();
    let last_activity_ms = Arc::new(Counter::new(0));
    let half_closed_ms = Arc::new(Counter::new(u64::MAX));
    let counts = [Arc::new(Counter::new(0)), Arc::new(Counter::new(0))];
    let (a_read, a_write) = tokio::io::split(a);
    let (b_read, b_write) = tokio::io::split(b);

    async fn pump<R, W>(
        mut read: R,
        mut write: W,
        count: Arc<std::sync::atomic::AtomicU64>,
        last_activity_ms: Arc<std::sync::atomic::AtomicU64>,
        half_closed_ms: Arc<std::sync::atomic::AtomicU64>,
        started: std::time::Instant,
    ) -> std::io::Result<()>
    where
        R: tokio::io::AsyncRead + Unpin,
        W: tokio::io::AsyncWrite + Unpin,
    {
        let mut buf = vec![0u8; COPY_BUFFER_SIZE];
        loop {
            let read_bytes = read.read(&mut buf).await?;
            if read_bytes == 0 {
                // EOF: half-close the peer, start the grace clock.
                let _ = write.shutdown().await;
                let now = started.elapsed().as_millis() as u64;
                let _ = half_closed_ms.compare_exchange(
                    u64::MAX,
                    now,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                );
                return Ok(());
            }
            write.write_all(&buf[..read_bytes]).await?;
            count.fetch_add(read_bytes as u64, Ordering::Relaxed);
            last_activity_ms.store(started.elapsed().as_millis() as u64, Ordering::Relaxed);
        }
    }

    let mut up = tokio::spawn(pump(
        a_read,
        b_write,
        counts[0].clone(),
        last_activity_ms.clone(),
        half_closed_ms.clone(),
        started,
    ));
    let mut down = tokio::spawn(pump(
        b_read,
        a_write,
        counts[1].clone(),
        last_activity_ms.clone(),
        half_closed_ms.clone(),
        started,
    ));

    let mut up_done = false;
    let mut down_done = false;
    let mut metered = (0u64, 0u64, 0u64);
    let end = loop {
        if up_done && down_done {
            break CopyEnd::Completed;
        }
        // Wake at the nearest deadline, at most every 250ms.
        let now_ms = started.elapsed().as_millis() as u64;
        let window_ms = now_ms.saturating_sub(metered.0);
        if window_ms >= 1000 {
            let now = (
                now_ms,
                counts[0].load(Ordering::Relaxed),
                counts[1].load(Ordering::Relaxed),
            );
            on_rate(
                (now.1 - metered.1) * 1000 / window_ms,
                (now.2 - metered.2) * 1000 / window_ms,
            );
            metered = now;
        }
        let mut wake_ms = 250u64;
        if let Some(idle) = timeouts.idle {
            let deadline = last_activity_ms
                .load(Ordering::Relaxed)
                .saturating_add(idle.as_millis() as u64);
            if now_ms >= deadline {
                break CopyEnd::IdleTimeout;
            }
            wake_ms = wake_ms.min(deadline - now_ms);
        }
        let half = half_closed_ms.load(Ordering::Relaxed);
        if half != u64::MAX {
            let deadline = half.saturating_add(timeouts.half_close.as_millis() as u64);
            if now_ms >= deadline {
                break CopyEnd::HalfCloseTimeout;
            }
            wake_ms = wake_ms.min(deadline - now_ms);
        }
        tokio::select! {
            result = &mut up, if !up_done => {
                up_done = true;
                match result {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => { down.abort(); return Err(error); }
                    Err(error) => { down.abort(); return Err(std::io::Error::other(error)); }
                }
            }
            result = &mut down, if !down_done => {
                down_done = true;
                match result {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => { up.abort(); return Err(error); }
                    Err(error) => { up.abort(); return Err(std::io::Error::other(error)); }
                }
            }
            _ = tokio::time::sleep(Duration::from_millis(wake_ms.max(1))) => {}
        }
    };
    if end != CopyEnd::Completed {
        up.abort();
        down.abort();
    }
    Ok((
        counts[0].load(Ordering::Relaxed),
        counts[1].load(Ordering::Relaxed),
        end,
    ))
}

/// Result of parsing a (possibly partial) SOCKS5 greeting or request.
/// Parsing is pure and total over arbitrary bytes so it can be fuzzed:
/// it never panics and never allocates based on unvalidated lengths
/// (a hostname is at most 255 bytes by construction).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SocksParse<T> {
    /// More bytes are needed before a decision can be made.
    NeedMore,
    /// Malformed or unsupported input; value is the SOCKS reply code to
    /// send (0 when no reply is meaningful, e.g. a bad greeting version).
    Invalid(u8),
    /// Parsed value and the number of bytes consumed.
    Ok(T, usize),
}

/// Parses the greeting `VER NMETHODS METHODS...`. On success returns whether
/// the no-auth method (0) was offered.
pub fn parse_socks_greeting(data: &[u8]) -> SocksParse<bool> {
    if data.len() < 2 {
        return SocksParse::NeedMore;
    }
    if data[0] != 5 {
        return SocksParse::Invalid(0);
    }
    let count = data[1] as usize;
    if data.len() < 2 + count {
        return SocksParse::NeedMore;
    }
    SocksParse::Ok(data[2..2 + count].contains(&0), 2 + count)
}

/// Parses a CONNECT request `VER CMD RSV ATYP DST.ADDR DST.PORT`.
/// Returns (host, port). Reply codes: 7 command not supported (including
/// UDP ASSOCIATE and BIND), 8 address type not supported, 1 general failure
/// for malformed requests.
pub fn parse_socks_request(data: &[u8]) -> SocksParse<(String, u16)> {
    if data.len() < 4 {
        return SocksParse::NeedMore;
    }
    if data[0] != 5 || data[2] != 0 {
        return SocksParse::Invalid(1);
    }
    if data[1] != 1 {
        return SocksParse::Invalid(7);
    }
    let (host, address_len) = match data[3] {
        1 => {
            if data.len() < 4 + 4 + 2 {
                return SocksParse::NeedMore;
            }
            (
                std::net::Ipv4Addr::from([data[4], data[5], data[6], data[7]]).to_string(),
                4,
            )
        }
        4 => {
            if data.len() < 4 + 16 + 2 {
                return SocksParse::NeedMore;
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&data[4..20]);
            (std::net::Ipv6Addr::from(octets).to_string(), 16)
        }
        3 => {
            if data.len() < 5 {
                return SocksParse::NeedMore;
            }
            let len = data[4] as usize;
            if len == 0 {
                return SocksParse::Invalid(1);
            }
            if data.len() < 5 + len + 2 {
                return SocksParse::NeedMore;
            }
            match std::str::from_utf8(&data[5..5 + len]) {
                Ok(name) if !name.contains(['\0', '\r', '\n', ' ']) => (name.to_string(), 1 + len),
                _ => return SocksParse::Invalid(1),
            }
        }
        _ => return SocksParse::Invalid(8),
    };
    let port_at = 4 + address_len;
    let port = u16::from_be_bytes([data[port_at], data[port_at + 1]]);
    SocksParse::Ok((host, port), port_at + 2)
}

/// Maps an SSH channel-open failure to the SOCKS5 reply code that makes
/// applications fail fastest and clearest:
/// 2 not allowed, 3 network unreachable, 4 host unreachable,
/// 5 connection refused, 1 general failure.
pub fn socks_reply_code(error: &russh::Error) -> u8 {
    use russh::ChannelOpenFailure;
    match error {
        russh::Error::ChannelOpenFailure(failure) => match failure {
            ChannelOpenFailure::AdministrativelyProhibited => 2,
            ChannelOpenFailure::ConnectFailed => 4,
            ChannelOpenFailure::UnknownChannelType => 7,
            ChannelOpenFailure::ResourceShortage => 1,
            ChannelOpenFailure::Other { reason, .. } => socks_reply_code_for_reason(reason),
        },
        russh::Error::Disconnect => 3,
        _ => socks_reply_code_for_reason(&error.to_string()),
    }
}

/// Classifies a server-supplied channel failure reason. OpenSSH/Dropbear put
/// the target connect error in this string, which distinguishes refused from
/// unreachable even when the SSH failure code is generic.
pub fn socks_reply_code_for_reason(reason: &str) -> u8 {
    let reason = reason.to_ascii_lowercase();
    if reason.contains("refused") {
        5
    } else if reason.contains("network is unreachable") || reason.contains("no route") {
        3
    } else if reason.contains("unreachable")
        || reason.contains("timed out")
        || reason.contains("timeout")
        || reason.contains("could not resolve")
        || reason.contains("name or service not known")
        || reason.contains("unknown host")
        || reason.contains("nodename nor servname")
    {
        4
    } else if reason.contains("not allowed")
        || reason.contains("prohibited")
        || reason.contains("administratively")
    {
        2
    } else {
        1
    }
}

/// Reply code for a channel open that exceeded the configured timeout.
pub const SOCKS_REPLY_TIMEOUT: u8 = 4;

/// SOCKS5 reply bytes for a result code (bound address 0.0.0.0:0).
pub fn socks_reply(code: u8) -> [u8; 10] {
    [5, code, 0, 1, 0, 0, 0, 0, 0, 0]
}

/// Over-limit rejection: complete the greeting/request handshake
/// and answer reply code 1 (general failure) instead of silently
/// dropping the socket, so applications fail fast with a real SOCKS
/// error and can back off. Bounded and best-effort: a client that
/// does not speak SOCKS, or stalls, is dropped after the timeout.
pub(super) async fn reject_over_limit(mut stream: TcpStream) {
    let work = async {
        let mut buffer: Vec<u8> = Vec::new();
        match read_parsed(&mut stream, &mut buffer, parse_socks_greeting).await {
            Ok(SocksParse::Ok(true, _)) => {}
            Ok(SocksParse::Ok(false, _)) => {
                let _ = stream.write_all(&[5, 255]).await;
                return;
            }
            _ => return,
        }
        if stream.write_all(&[5, 0]).await.is_err() {
            return;
        }
        if let Ok(SocksParse::Ok(_, _)) =
            read_parsed(&mut stream, &mut buffer, parse_socks_request).await
        {
            let _ = stream.write_all(&socks_reply(1)).await;
        }
    };
    let _ = tokio::time::timeout(Duration::from_secs(5), work).await;
}

/// Why a channel open failed, for the retry decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelOpenFailureKind {
    /// Session itself is dead/closed: fail over across the pool.
    DeadSession,
    /// Open exceeded the channel timeout: the session is slow or
    /// wedged; mark it suspect and retry once elsewhere.
    Timeout,
    /// Other channel-open error from a live session.
    Error,
    /// Server policy refusal: retrying another session to the same
    /// server cannot change the answer.
    PolicyRefusal,
}

/// Whether to retry a failed channel open on another live session.
/// Dead sessions fail over across the whole pool (existing
/// behaviour). A timeout or other error gets exactly one retry on a
/// different session — one wedged/slow session must not refuse the
/// application while a healthy session sits idle — and no more, so a
/// genuinely unreachable target is not retried pool-wide. Policy
/// refusals are reported immediately.
pub fn channel_open_should_retry(
    kind: ChannelOpenFailureKind,
    attempts_made: usize,
    pool_len: usize,
) -> bool {
    match kind {
        ChannelOpenFailureKind::DeadSession => attempts_made < pool_len.max(1),
        ChannelOpenFailureKind::Timeout | ChannelOpenFailureKind::Error => {
            attempts_made < 2 && pool_len > 1
        }
        ChannelOpenFailureKind::PolicyRefusal => false,
    }
}

/// Browsers routinely close or reset tunnelled sockets; that is not a tunnel failure.
fn is_peer_reset(error: &anyhow::Error) -> bool {
    use std::io::ErrorKind::{BrokenPipe, ConnectionAborted, ConnectionReset, UnexpectedEof};
    error.chain().any(|cause| {
        cause.downcast_ref::<std::io::Error>().is_some_and(|e| {
            matches!(
                e.kind(),
                ConnectionReset | ConnectionAborted | BrokenPipe | UnexpectedEof
            )
        })
    })
}
#[allow(clippy::too_many_arguments)]
pub(super) async fn socks_server(
    listener: TcpListener,
    pool: Arc<SshPool>,
    max: usize,
    ipv4: bool,
    cancel: CancellationToken,
    r: Reporter,
    channel_timeout: Duration,
    forward_timeouts: ForwardTimeouts,
    listener_error: Arc<std::sync::Mutex<Option<String>>>,
    early_reply: bool,
) {
    let permits = Arc::new(Semaphore::new(max));
    // Peer-reset (Broken pipe/reset) lines are per-connection noise:
    // sample them like other per-connection lines (first, then every
    // 100th with a count). Non-peer-reset failures stay unsampled
    // WARN here; tunnel-level errors never pass through this path.
    let peer_resets = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let handshake_closed = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let mut jobs = JoinSet::new();
    let mut accept_failures = 0u32;
    loop {
        tokio::select! {
            _=cancel.cancelled()=>break,
            v=listener.accept()=>{match v{
                Ok((stream,_))=>{
                    accept_failures=0;
                    if let Ok(permit)=permits.clone().try_acquire_owned(){
                        let s=pool.clone();let r=r.clone();let peer_resets=peer_resets.clone();let handshake_closed=handshake_closed.clone();
                        jobs.spawn(async move{let _permit=permit;if let Err(e)=socks_connection_timed(stream,s,ipv4,&r,channel_timeout,forward_timeouts,early_reply).await{
                            // Per-connection failures are target/client
                            // problems, not tunnel faults: INFO for peer
                            // resets (sampled: first + every 100th),
                            // WARN otherwise (sampled detail is logged
                            // by forwarding_failure). ERROR is reserved
                            // for tunnel faults.
                            if is_peer_reset(&e) {
                                let count = peer_resets.fetch_add(1, Ordering::Relaxed) + 1;
                                if count == 1 || count.is_multiple_of(100) {
                                    r.event("INFO","SOCKS",format!("{e:#} (peer-reset connection closes sampled: {count} so far)"));
                                }
                            } else if format!("{e:#}").contains("SOCKS client closed during handshake") {
                                // sing-box probes/health checks
                                // closing mid-handshake during
                                // reconnect churn: sampled, not a
                                // WARN per socket (live log flood).
                                let count = handshake_closed.fetch_add(1, Ordering::Relaxed) + 1;
                                if count == 1 || count.is_multiple_of(100) {
                                    r.event("INFO","SOCKS",format!("SOCKS client closed during handshake (sampled: {count} so far)"));
                                }
                            } else {
                                r.event("WARN","SOCKS",format!("{e:#}"));
                            }
                        }});
                    }else{
                        // Refusals are counted in status quality; the log
                        // line is sampled so a connection flood cannot
                        // flood the log either.
                        let refused=r.record_refused_connection();
                        if refused == 1 || refused.is_multiple_of(100) {
                            r.event("WARN","SOCKS",format!("Connection limit reached; refusing sockets with SOCKS reply code 1 without restarting the SSH session ({refused} refused so far)"));
                        }
                        jobs.spawn(reject_over_limit(stream));
                    }
                },
                Err(error)=>{
                    // Listener death must surface as a connection failure,
                    // not a silent loop exit leaving a zombie tunnel.
                    // A few transient errors (e.g. EMFILE under churn) are
                    // retried with a pause; persistent failure is reported
                    // through listener_error, which the attempt monitor
                    // checks every second.
                    accept_failures+=1;
                    r.event("ERROR","SOCKS",format!("Accept failed ({accept_failures}/5): {error}"));
                    if accept_failures>=5 {
                        *crate::runtime::lock_poison_tolerant(&listener_error)=Some(format!("SOCKS listener accept failed repeatedly: {error}"));
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            }},
            _=jobs.join_next(),if !jobs.is_empty()=>(),
        }
    }
}
#[cfg(test)]
pub(super) async fn socks_connection(
    stream: TcpStream,
    pool: Arc<SshPool>,
    ipv4: bool,
    r: &Reporter,
) -> Result<()> {
    socks_connection_timed(
        stream,
        pool,
        ipv4,
        r,
        Duration::from_secs(30),
        ForwardTimeouts::default(),
        false,
    )
    .await
}

/// Reads until `parse` decides, keeping any pipelined bytes after the parsed
/// prefix in `buffer` (drained of the consumed prefix on success).
async fn read_parsed<T>(
    stream: &mut TcpStream,
    buffer: &mut Vec<u8>,
    parse: impl Fn(&[u8]) -> SocksParse<T>,
) -> Result<SocksParse<T>> {
    loop {
        match parse(buffer) {
            SocksParse::NeedMore => {
                ensure!(buffer.len() <= 1024, "oversized SOCKS handshake");
                let mut chunk = [0u8; 512];
                let read = stream.read(&mut chunk).await?;
                ensure!(read > 0, "SOCKS client closed during handshake");
                buffer.extend_from_slice(&chunk[..read]);
            }
            SocksParse::Ok(value, consumed) => {
                buffer.drain(..consumed);
                return Ok(SocksParse::Ok(value, consumed));
            }
            invalid => return Ok(invalid),
        }
    }
}

pub(super) async fn socks_connection_timed(
    mut stream: TcpStream,
    pool: Arc<SshPool>,
    ipv4: bool,
    r: &Reporter,
    channel_timeout: Duration,
    forward_timeouts: ForwardTimeouts,
    early_reply: bool,
) -> Result<()> {
    let _ = stream.set_nodelay(true);
    let mut buffer: Vec<u8> = Vec::new();
    let (mut host, port) = tokio::time::timeout(Duration::from_secs(15), async {
        match read_parsed(&mut stream, &mut buffer, parse_socks_greeting).await? {
            SocksParse::Ok(true, _) => {}
            SocksParse::Ok(false, _) => {
                stream.write_all(&[5, 255]).await?;
                bail!("SOCKS requires no-auth method")
            }
            _ => bail!("unsupported SOCKS version"),
        }
        stream.write_all(&[5, 0]).await?;
        match read_parsed(&mut stream, &mut buffer, parse_socks_request).await? {
            SocksParse::Ok(target, _) => Ok::<_, anyhow::Error>(target),
            SocksParse::Invalid(code) => {
                stream
                    .write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0])
                    .await?;
                bail!(
                    "unsupported SOCKS request (reply code {code}); SSH mode carries TCP CONNECT only, UDP is rejected"
                )
            }
            SocksParse::NeedMore => unreachable!("read_parsed never returns NeedMore"),
        }
    })
    .await??;
    // Bytes the client pipelined after the request belong to the tunnel.
    let mut initial = std::mem::take(&mut buffer);
    let conn_id = r.next_conn_id();
    let recover_hostname = ipv4 && host.parse::<IpAddr>().is_ok_and(|ip| ip.is_ipv6());
    if recover_hostname {
        // TUN clients may use IPv6 cached before activation, or DoH IPv6 hints.
        // Acknowledge the local connection so the client sends its initial
        // request, then use its hostname for remote SSH resolution (as Firefox
        // does with SOCKS remote DNS). Never send the TLS data to a local TLS
        // endpoint or retry the rejected literal IPv6 address directly.
        stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        let (name, bytes) = if initial.is_empty() {
            crate::hostname::recover(&mut stream).await
        } else {
            crate::hostname::recover_from(&initial, &mut stream).await
        }
        .with_context(|| format!("IPv4 compatibility could not recover a hostname for [{host}]:{port}; restart the app using this destination to clear cached IPv6 addresses, or disable IPv4 compatibility if the SSH server supports IPv6"))?;
        r.event_conn(
            "INFO",
            "SSH-FORWARD",
            conn_id,
            format!(
                "IPv4 compatibility: recovering [{host}]:{port} via hostname {name}; remote DNS"
            ),
        );
        host = name;
        initial = bytes;
    }
    let started = std::time::Instant::now();
    r.channel_event_conn(conn_id, format!("Opening TCP channel to {host}:{port}"));
    // Opt-in early reply (default off): acknowledge CONNECT before
    // the channel is open. Saves a round trip of perceived latency;
    // if the channel then fails the client sees a reset instead of
    // a SOCKS error code. The hostname-recovery path already
    // replied above and is unaffected.
    let replied_early = early_reply && !recover_hostname;
    if replied_early {
        stream.write_all(&socks_reply(0)).await?;
    }
    // Least-loaded session in the pool (fewest active channels), so a
    // large download on one session does not queue new connections —
    // or the health probe, which arrives through this same path —
    // behind bulk data. Dead sessions fail over across the pool; a
    // timeout or other error retries once on another session (the
    // slow session is marked suspect); a policy refusal is reported
    // immediately. See channel_open_should_retry.
    let mut last_error: Option<(u8, String)> = None;
    let mut channel = None;
    // Counts this channel against its session until forwarding ends.
    let mut load_guard = None;
    let mut tried: Vec<usize> = Vec::new();
    loop {
        let Some((session, guard, index)) = pool.acquire_session_excluding(&tried) else {
            if last_error.is_none() {
                last_error = Some((3, "all SSH pool sessions are closed".into()));
            }
            break;
        };
        tried.push(index);
        match tokio::time::timeout(
            channel_timeout,
            session.channel_open_direct_tcpip(host.clone(), port.into(), "127.0.0.1", 0),
        )
        .await
        {
            Ok(Ok(opened)) => {
                channel = Some(opened);
                load_guard = Some(guard);
                break;
            }
            Ok(Err(error)) => {
                let code = socks_reply_code(&error);
                let kind = if matches!(error, russh::Error::Disconnect) || session.is_closed() {
                    ChannelOpenFailureKind::DeadSession
                } else if code == 2 {
                    ChannelOpenFailureKind::PolicyRefusal
                } else {
                    ChannelOpenFailureKind::Error
                };
                last_error = Some((code, format!("{error}")));
                drop(guard);
                if !channel_open_should_retry(kind, tried.len(), pool.len()) {
                    break;
                }
                r.event_conn(
                    "WARN",
                    "SSH-FORWARD",
                    conn_id,
                    format!(
                        "SSH channel open to {host}:{port} failed on session {index} ({error}); retrying on another session ({} live, active channels per session {:?})",
                        pool.live_count(),
                        pool.load_snapshot()
                    ),
                );
            }
            Err(_) => {
                // Slow/wedged session: deprioritise it for a cooldown
                // and retry once on another live session instead of
                // refusing the application outright.
                pool.mark_suspect(index);
                last_error = Some((
                    SOCKS_REPLY_TIMEOUT,
                    format!("timed out after {}s", channel_timeout.as_secs()),
                ));
                drop(guard);
                if !channel_open_should_retry(
                    ChannelOpenFailureKind::Timeout,
                    tried.len(),
                    pool.len(),
                ) {
                    break;
                }
                r.event_conn(
                    "WARN",
                    "SSH-FORWARD",
                    conn_id,
                    format!(
                        "SSH channel open to {host}:{port} timed out on session {index}; marking it suspect and retrying on another session"
                    ),
                );
            }
        }
    }
    let Some(channel) = channel else {
        let (code, reason) = last_error.unwrap_or((1, "channel open failed".into()));
        r.forwarding_failure(conn_id, &format!("{host}:{port}"), &reason);
        if !recover_hostname && !replied_early {
            stream.write_all(&socks_reply(code)).await?;
        }
        bail!("SSH forwarding to {host}:{port} failed (SOCKS reply {code}): {reason}");
    };
    if !recover_hostname && !replied_early {
        stream.write_all(&socks_reply(0)).await?;
    }
    let mut channel = channel.into_stream();
    channel.write_all(&initial).await?;
    r.channel_event_conn(
        conn_id,
        format!("Channel established in {}ms", started.elapsed().as_millis()),
    );
    let (bytes_up, bytes_down) = r.byte_counters();
    bytes_up.fetch_add(initial.len() as u64, Ordering::Relaxed);
    let counting = CountingStream::new(stream, bytes_up, bytes_down);
    let (uploaded, downloaded, end) =
        copy_bidirectional_metered(counting, channel, forward_timeouts, |up, down| {
            if let Some(guard) = load_guard.as_mut() {
                guard.set_bulk(up.max(down) >= BULK_RATE);
            }
            crate::transport::record_channel_rate(down);
        })
        .await
        .context("SSH data forwarding interrupted")?;
    drop(load_guard);
    let uploaded = uploaded + initial.len() as u64;
    let end_note = match end {
        CopyEnd::Completed => "",
        CopyEnd::IdleTimeout => "; closed after idle timeout",
        CopyEnd::HalfCloseTimeout => "; closed after half-close timeout",
    };
    r.record_forward_end(downloaded, end != CopyEnd::Completed);
    r.channel_event_conn(conn_id, format!("Closed {host}:{port}; uploaded={uploaded} bytes; downloaded={downloaded} bytes; duration={}ms{end_note}",started.elapsed().as_millis()));
    Ok(())
}

#[cfg(test)]
mod parser_tests {
    use super::*;

    #[test]
    fn greeting_and_request_parse_all_address_types() {
        assert_eq!(parse_socks_greeting(&[5, 2, 0, 2]), SocksParse::Ok(true, 4));
        assert_eq!(parse_socks_greeting(&[5, 1, 2]), SocksParse::Ok(false, 3));
        assert_eq!(parse_socks_greeting(&[5]), SocksParse::NeedMore);
        assert_eq!(parse_socks_greeting(&[4, 1, 0]), SocksParse::Invalid(0));
        assert_eq!(
            parse_socks_request(&[5, 1, 0, 1, 192, 0, 2, 1, 0, 80]),
            SocksParse::Ok(("192.0.2.1".into(), 80), 10)
        );
        let mut v6 = vec![5, 1, 0, 4];
        v6.extend_from_slice(
            &"2001:db8::1"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
        );
        v6.extend_from_slice(&443u16.to_be_bytes());
        assert_eq!(
            parse_socks_request(&v6),
            SocksParse::Ok(("2001:db8::1".into(), 443), 22)
        );
        let mut name = vec![5, 1, 0, 3, 11];
        name.extend_from_slice(b"example.com");
        name.extend_from_slice(&443u16.to_be_bytes());
        assert_eq!(
            parse_socks_request(&name),
            SocksParse::Ok(("example.com".into(), 443), 18)
        );
        // Pipelined payload after the request is not consumed.
        name.extend_from_slice(b"GET / HTTP/1.1\r\n");
        assert_eq!(
            parse_socks_request(&name),
            SocksParse::Ok(("example.com".into(), 443), 18)
        );
    }

    #[test]
    fn unsupported_commands_and_addresses_get_reply_codes() {
        // UDP ASSOCIATE and BIND: command not supported (SSH is TCP-only).
        assert_eq!(
            parse_socks_request(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]),
            SocksParse::Invalid(7)
        );
        assert_eq!(
            parse_socks_request(&[5, 2, 0, 1, 0, 0, 0, 0, 0, 0]),
            SocksParse::Invalid(7)
        );
        assert_eq!(
            parse_socks_request(&[5, 1, 0, 9, 0, 0]),
            SocksParse::Invalid(8)
        );
        assert_eq!(
            parse_socks_request(&[5, 1, 0, 3, 0, 0, 80]),
            SocksParse::Invalid(1)
        );
        assert_eq!(parse_socks_request(&[5, 1, 0]), SocksParse::NeedMore);
        assert_eq!(
            parse_socks_request(&[5, 1, 0, 1, 192, 0]),
            SocksParse::NeedMore
        );
    }

    #[test]
    fn reply_code_mapping_covers_refused_unreachable_timeout_and_policy() {
        assert_eq!(socks_reply_code_for_reason("Connection refused"), 5);
        assert_eq!(
            socks_reply_code_for_reason("connect failed: Connection refused (os error 111)"),
            5
        );
        assert_eq!(socks_reply_code_for_reason("Network is unreachable"), 3);
        assert_eq!(socks_reply_code_for_reason("No route to host"), 3);
        assert_eq!(socks_reply_code_for_reason("Host unreachable"), 4);
        assert_eq!(socks_reply_code_for_reason("Connection timed out"), 4);
        assert_eq!(socks_reply_code_for_reason("Name or service not known"), 4);
        assert_eq!(
            socks_reply_code_for_reason("Administratively prohibited"),
            2
        );
        assert_eq!(socks_reply_code_for_reason("something else"), 1);
        assert_eq!(SOCKS_REPLY_TIMEOUT, 4);
        assert_eq!(
            socks_reply_code(&russh::Error::ChannelOpenFailure(
                russh::ChannelOpenFailure::AdministrativelyProhibited
            )),
            2
        );
        assert_eq!(
            socks_reply_code(&russh::Error::ChannelOpenFailure(
                russh::ChannelOpenFailure::ConnectFailed
            )),
            4
        );
        assert_eq!(socks_reply_code(&russh::Error::Disconnect), 3);
    }

    #[test]
    fn parser_is_total_over_arbitrary_bytes() {
        // Deterministic pseudo-random sweep: parser must never panic and any
        // Ok must consume within the input. The fuzz/ target runs the same
        // entry points under libFuzzer.
        let mut state = 0x1234_5678_9abc_def0u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..20_000 {
            let len = (next() % 600) as usize;
            let mut data = vec![0u8; len];
            for byte in &mut data {
                *byte = next() as u8;
            }
            // Bias towards plausible headers so deep paths are exercised.
            if len >= 4 && next() % 2 == 0 {
                data[0] = 5;
                data[1] = 1;
                data[2] = 0;
                data[3] = [1, 3, 4][(next() % 3) as usize];
            }
            if let SocksParse::Ok(_, consumed) = parse_socks_greeting(&data) {
                assert!(consumed <= data.len());
            }
            if let SocksParse::Ok((host, _), consumed) = parse_socks_request(&data) {
                assert!(consumed <= data.len());
                assert!(!host.is_empty() && host.len() <= 255);
            }
        }
    }
}

#[cfg(test)]
mod counting_tests {
    use super::*;
    #[tokio::test]
    async fn counting_stream_tracks_both_directions() {
        let up = Arc::new(AtomicU64::new(0));
        let down = Arc::new(AtomicU64::new(0));
        let (client, mut server) = tokio::io::duplex(1024);
        let mut counting = CountingStream::new(client, up.clone(), down.clone());
        server.write_all(b"hello").await.unwrap();
        let mut buf = [0u8; 5];
        counting.read_exact(&mut buf).await.unwrap();
        counting.write_all(b"world!").await.unwrap();
        let mut buf2 = [0u8; 6];
        server.read_exact(&mut buf2).await.unwrap();
        assert_eq!(up.load(Ordering::Relaxed), 5);
        assert_eq!(down.load(Ordering::Relaxed), 6);
    }
    #[test]
    fn channel_open_retry_decision() {
        use ChannelOpenFailureKind::*;
        // Timeout/error: exactly one retry, only with another session.
        assert!(channel_open_should_retry(Timeout, 1, 2));
        assert!(!channel_open_should_retry(Timeout, 2, 4));
        assert!(!channel_open_should_retry(Timeout, 1, 1));
        assert!(channel_open_should_retry(Error, 1, 2));
        assert!(!channel_open_should_retry(Error, 2, 2));
        // Dead sessions fail over across the pool.
        assert!(channel_open_should_retry(DeadSession, 1, 2));
        assert!(channel_open_should_retry(DeadSession, 2, 4));
        assert!(!channel_open_should_retry(DeadSession, 4, 4));
        assert!(!channel_open_should_retry(DeadSession, 1, 1));
        // Policy refusal: never retry.
        assert!(!channel_open_should_retry(PolicyRefusal, 1, 4));
    }
    #[tokio::test]
    async fn copy_idle_timeout_drops_silent_connection() {
        let (client, _peer) = tokio::io::duplex(1024);
        let (channel, _server) = tokio::io::duplex(1024);
        let started = std::time::Instant::now();
        let (up, down, end) = copy_bidirectional_timed(
            client,
            channel,
            ForwardTimeouts {
                idle: Some(Duration::from_millis(150)),
                half_close: Duration::from_secs(30),
            },
        )
        .await
        .unwrap();
        assert_eq!((up, down, end), (0, 0, CopyEnd::IdleTimeout));
        assert!(started.elapsed() < Duration::from_secs(2));
    }
    #[tokio::test]
    async fn copy_half_close_timeout_bounds_surviving_direction() {
        let (mut client, client_side) = tokio::io::duplex(1024);
        let (channel_side, mut server) = tokio::io::duplex(1024);
        // Client sends then half-closes; server receives but never
        // replies or closes. The surviving direction must be cut
        // after the half-close grace, with counts preserved.
        client.write_all(b"hello").await.unwrap();
        client.shutdown().await.unwrap();
        let server_task = tokio::spawn(async move {
            let mut buf = [0u8; 5];
            server.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"hello");
            tokio::time::sleep(Duration::from_secs(30)).await;
        });
        let started = std::time::Instant::now();
        let (up, down, end) = copy_bidirectional_timed(
            client_side,
            channel_side,
            ForwardTimeouts {
                idle: None,
                half_close: Duration::from_millis(200),
            },
        )
        .await
        .unwrap();
        assert_eq!((up, down, end), (5, 0, CopyEnd::HalfCloseTimeout));
        assert!(started.elapsed() < Duration::from_secs(2));
        server_task.abort();
    }
    #[tokio::test]
    async fn copy_completed_preserves_counts_both_directions() {
        let (mut client, client_side) = tokio::io::duplex(4096);
        let (channel_side, mut server) = tokio::io::duplex(4096);
        let server_task = tokio::spawn(async move {
            let mut buf = Vec::new();
            server.read_to_end(&mut buf).await.unwrap();
            server.write_all(b"pong-pong").await.unwrap();
            server.shutdown().await.unwrap();
            buf
        });
        client.write_all(b"ping").await.unwrap();
        client.shutdown().await.unwrap();
        let (up, down, end) = copy_bidirectional_timed(
            client_side,
            channel_side,
            ForwardTimeouts {
                idle: Some(Duration::from_secs(5)),
                half_close: Duration::from_secs(5),
            },
        )
        .await
        .unwrap();
        assert_eq!((up, down, end), (4, 9, CopyEnd::Completed));
        assert_eq!(server_task.await.unwrap(), b"ping");
    }
}

#[cfg(test)]
mod over_limit_tests {
    use super::*;
    #[test]
    fn socks_reply_bytes() {
        assert_eq!(socks_reply(1), [5, 1, 0, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(socks_reply(0)[1], 0);
    }
    #[tokio::test]
    async fn over_limit_client_gets_reply_code_1_not_silent_drop() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let cancel = CancellationToken::new();
        let report = Reporter::default();
        // max = 0: every connection is over the limit.
        let server = tokio::spawn(socks_server(
            listener,
            Arc::new(SshPool::with_target(Vec::new(), 1)),
            0,
            false,
            cancel.clone(),
            report.clone(),
            Duration::from_secs(5),
            ForwardTimeouts::default(),
            Arc::new(std::sync::Mutex::new(None)),
            false,
        ));
        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(&[5, 1, 0]).await.unwrap();
        let mut method = [0u8; 2];
        client.read_exact(&mut method).await.unwrap();
        assert_eq!(method, [5, 0]);
        // CONNECT example.com:443
        let mut request = vec![5, 1, 0, 3, 11];
        request.extend_from_slice(b"example.com");
        request.extend_from_slice(&443u16.to_be_bytes());
        client.write_all(&request).await.unwrap();
        let mut reply = [0u8; 10];
        tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply, socks_reply(1), "general failure, not a silent drop");
        assert_eq!(
            report.snapshot()["quality"]["refusedConnections"]
                .as_u64()
                .unwrap(),
            1
        );
        cancel.cancel();
        let _ = server.await;
    }
}
