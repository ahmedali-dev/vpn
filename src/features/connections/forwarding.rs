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
    listener_error: Arc<std::sync::Mutex<Option<String>>>,
) {
    let permits = Arc::new(Semaphore::new(max));
    let mut jobs = JoinSet::new();
    let mut accept_failures = 0u32;
    loop {
        tokio::select! {
            _=cancel.cancelled()=>break,
            v=listener.accept()=>{match v{
                Ok((stream,_))=>{
                    accept_failures=0;
                    if let Ok(permit)=permits.clone().try_acquire_owned(){
                        let s=pool.clone();let r=r.clone();
                        jobs.spawn(async move{let _permit=permit;if let Err(e)=socks_connection_timed(stream,s,ipv4,&r,channel_timeout).await{r.event(if is_peer_reset(&e){"INFO"}else{"ERROR"},"SOCKS",format!("{e:#}"));}});
                    }else{
                        // Refusals are counted in status quality; the log
                        // line is sampled so a connection flood cannot
                        // flood the log either.
                        let refused=r.record_refused_connection();
                        if refused == 1 || refused.is_multiple_of(100) {
                            r.event("WARN","SOCKS",format!("Connection limit reached; refusing sockets without restarting the SSH session ({refused} refused so far)"));
                        }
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
                        *listener_error.lock().unwrap()=Some(format!("SOCKS listener accept failed repeatedly: {error}"));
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
    socks_connection_timed(stream, pool, ipv4, r, Duration::from_secs(30)).await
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
        r.event(
            "INFO",
            "SSH-FORWARD",
            format!(
                "IPv4 compatibility: recovering [{host}]:{port} via hostname {name}; remote DNS"
            ),
        );
        host = name;
        initial = bytes;
    }
    let started = std::time::Instant::now();
    r.channel_event(format!("Opening TCP channel to {host}:{port}"));
    // Least-loaded session in the pool (fewest active channels), so a
    // large download on one session does not queue new connections —
    // or the health probe, which arrives through this same path —
    // behind bulk data. If the chosen session has died, fail over to
    // a surviving session instead of refusing the application. A
    // target refusal from a live session is reported, not retried on
    // every session.
    let mut last_error: Option<(u8, String)> = None;
    let mut channel = None;
    // Counts this channel against its session until forwarding ends.
    let mut load_guard = None;
    for _ in 0..pool.len().max(1) {
        let Some((session, guard)) = pool.acquire_session() else {
            last_error = Some((3, "all SSH pool sessions are closed".into()));
            break;
        };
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
                let dead_session = matches!(error, russh::Error::Disconnect) || session.is_closed();
                last_error = Some((code, format!("{error}")));
                if !dead_session {
                    break;
                }
                r.event(
                    "WARN",
                    "SSH-FORWARD",
                    format!(
                        "SSH pool session died opening {host}:{port}; failing over ({} live, active channels per session {:?})",
                        pool.live_count(),
                        pool.load_snapshot()
                    ),
                );
            }
            Err(_) => {
                last_error = Some((
                    SOCKS_REPLY_TIMEOUT,
                    format!("timed out after {}s", channel_timeout.as_secs()),
                ));
                break;
            }
        }
    }
    let Some(channel) = channel else {
        let (code, reason) = last_error.unwrap_or((1, "channel open failed".into()));
        if !recover_hostname {
            stream.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        }
        bail!("SSH forwarding to {host}:{port} failed (SOCKS reply {code}): {reason}");
    };
    if !recover_hostname {
        stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    }
    let mut channel = channel.into_stream();
    channel.write_all(&initial).await?;
    r.channel_event(format!(
        "Channel established in {}ms",
        started.elapsed().as_millis()
    ));
    let (bytes_up, bytes_down) = r.byte_counters();
    bytes_up.fetch_add(initial.len() as u64, Ordering::Relaxed);
    let mut counting = CountingStream::new(stream, bytes_up, bytes_down);
    let (uploaded, downloaded) = tokio::io::copy_bidirectional_with_sizes(
        &mut counting,
        &mut channel,
        COPY_BUFFER_SIZE,
        COPY_BUFFER_SIZE,
    )
    .await
    .context("SSH data forwarding interrupted")?;
    drop(load_guard);
    let uploaded = uploaded + initial.len() as u64;
    r.channel_event(format!("Closed {host}:{port}; uploaded={uploaded} bytes; downloaded={downloaded} bytes; duration={}ms",started.elapsed().as_millis()));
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
}
