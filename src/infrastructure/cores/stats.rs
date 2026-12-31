//! Live traffic counters from the networking cores.
//!
//! Xray exposes cumulative counters through its loopback gRPC
//! `StatsService`; sing-box exposes them through its loopback,
//! secret-protected controller. Both are read-only here. A failed poll is
//! reported as an error: counters are never estimated.

use super::xray::{CoreStatsSource, CoreTrafficTotals, XRAY_PROXY_TAG};
use anyhow::{Context, Result, bail, ensure};
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

const POLL_TIMEOUT: Duration = Duration::from_secs(3);
/// Stats replies are a few hundred bytes; anything larger is not ours.
const MAX_REPLY: usize = 256 * 1024;

/// `StatsService.QueryStats` over plaintext loopback HTTP/2. The messages
/// are two small protobuf types, so they are encoded by hand instead of
/// pulling in a gRPC framework and a code generator.
pub struct XrayStatsSource {
    port: u16,
    client: Option<h2::client::SendRequest<bytes::Bytes>>,
}
impl XrayStatsSource {
    pub fn new(port: u16) -> Self {
        Self { port, client: None }
    }
    async fn connect(&self) -> Result<h2::client::SendRequest<bytes::Bytes>> {
        let stream = tokio::net::TcpStream::connect(("127.0.0.1", self.port)).await?;
        let _ = stream.set_nodelay(true);
        let (client, connection) = h2::client::handshake(stream).await?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        Ok(client)
    }
    async fn query(&mut self) -> Result<CoreTrafficTotals> {
        let client = match self.client.take() {
            Some(client) => client,
            None => self.connect().await?,
        };
        let mut client = client.ready().await?;
        let request = http::Request::builder()
            .method("POST")
            .uri(format!(
                "http://127.0.0.1:{}/xray.app.stats.command.StatsService/QueryStats",
                self.port
            ))
            .header("content-type", "application/grpc")
            .header("te", "trailers")
            .body(())?;
        let (response, mut body) = client.send_request(request, false)?;
        body.send_data(
            encode_query(&format!("outbound>>>{XRAY_PROXY_TAG}>>>traffic")).into(),
            true,
        )?;
        let response = response.await?;
        ensure!(
            response.status().is_success(),
            "stats service returned HTTP {}",
            response.status()
        );
        let mut stream = response.into_body();
        let mut reply = Vec::new();
        while let Some(chunk) = stream.data().await {
            let chunk = chunk?;
            let _ = stream.flow_control().release_capacity(chunk.len());
            ensure!(reply.len() + chunk.len() <= MAX_REPLY, "oversized reply");
            reply.extend_from_slice(&chunk);
        }
        if let Some(trailers) = stream.trailers().await?
            && let Some(status) = trailers.get("grpc-status")
            && status != "0"
        {
            bail!("stats service returned gRPC status {status:?}");
        }
        self.client = Some(client);
        decode_totals(&reply)
    }
}
impl CoreStatsSource for XrayStatsSource {
    fn poll(&mut self) -> Pin<Box<dyn Future<Output = Result<CoreTrafficTotals>> + Send + '_>> {
        Box::pin(async {
            tokio::time::timeout(POLL_TIMEOUT, self.query())
                .await
                .context("Xray stats query timed out")?
        })
    }
}

/// gRPC frame holding `QueryStatsRequest { string pattern = 1; }`.
fn encode_query(pattern: &str) -> Vec<u8> {
    let mut message = vec![0x0a];
    put_varint(&mut message, pattern.len() as u64);
    message.extend_from_slice(pattern.as_bytes());
    let mut frame = vec![0u8];
    frame.extend_from_slice(&(message.len() as u32).to_be_bytes());
    frame.extend_from_slice(&message);
    frame
}
fn put_varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push(value as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}
fn take_varint(data: &mut &[u8]) -> Result<u64> {
    let mut value = 0u64;
    for shift in (0..64).step_by(7) {
        let (byte, rest) = data.split_first().context("truncated varint")?;
        *data = rest;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    bail!("invalid varint")
}
fn take_bytes<'a>(data: &mut &'a [u8]) -> Result<&'a [u8]> {
    let len = take_varint(data)? as usize;
    ensure!(len <= data.len(), "truncated field");
    let (value, rest) = data.split_at(len);
    *data = rest;
    Ok(value)
}
/// Walks one protobuf message: (field, varint value, bytes value).
fn fields<'a>(mut data: &'a [u8], mut visit: impl FnMut(u64, u64, &'a [u8])) -> Result<()> {
    while !data.is_empty() {
        let tag = take_varint(&mut data)?;
        match tag & 7 {
            0 => {
                let value = take_varint(&mut data)?;
                visit(tag >> 3, value, &[]);
            }
            2 => {
                let value = take_bytes(&mut data)?;
                visit(tag >> 3, 0, value);
            }
            other => bail!("unexpected protobuf wire type {other}"),
        }
    }
    Ok(())
}
/// Decodes `QueryStatsResponse { repeated Stat { name = 1; value = 2; } }`.
/// Xray omits a counter until it first moves, so a missing one is zero.
fn decode_totals(frame: &[u8]) -> Result<CoreTrafficTotals> {
    if frame.is_empty() {
        return Ok((0, 0));
    }
    ensure!(frame.len() >= 5 && frame[0] == 0, "unexpected gRPC frame");
    let len = u32::from_be_bytes([frame[1], frame[2], frame[3], frame[4]]) as usize;
    let message = frame.get(5..5 + len).context("truncated gRPC frame")?;
    let mut stats = Vec::new();
    fields(message, |field, _, bytes| {
        if field == 1 {
            stats.push(bytes);
        }
    })?;
    let (mut up, mut down) = (0u64, 0u64);
    for stat in stats {
        let (mut name, mut value) = (&b""[..], 0u64);
        fields(stat, |field, number, bytes| match field {
            1 => name = bytes,
            2 => value = number,
            _ => {}
        })?;
        if name.ends_with(b">>>uplink") {
            up = up.saturating_add(value);
        } else if name.ends_with(b">>>downlink") {
            down = down.saturating_add(value);
        }
    }
    Ok((up, down))
}

/// Totals from the loopback sing-box controller.
pub struct SingBoxStatsSource {
    url: String,
    secret: String,
    client: reqwest::Client,
}
impl SingBoxStatsSource {
    pub fn new(port: u16, secret: String) -> Result<Self> {
        Ok(Self {
            url: format!("http://127.0.0.1:{port}/connections"),
            secret,
            client: reqwest::Client::builder()
                .no_proxy()
                .timeout(POLL_TIMEOUT)
                .build()?,
        })
    }
}
impl CoreStatsSource for SingBoxStatsSource {
    fn poll(&mut self) -> Pin<Box<dyn Future<Output = Result<CoreTrafficTotals>> + Send + '_>> {
        Box::pin(async {
            let value: serde_json::Value = self
                .client
                .get(&self.url)
                .bearer_auth(&self.secret)
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            let total = |key: &str| value[key].as_u64().context("missing traffic total");
            Ok((total("uploadTotal")?, total("downloadTotal")?))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn stat(name: &str, value: u64) -> Vec<u8> {
        let mut inner = vec![0x0a];
        put_varint(&mut inner, name.len() as u64);
        inner.extend_from_slice(name.as_bytes());
        if value > 0 {
            inner.push(0x10);
            put_varint(&mut inner, value);
        }
        let mut out = vec![0x0a];
        put_varint(&mut out, inner.len() as u64);
        out.extend(inner);
        out
    }
    fn frame(message: &[u8]) -> Vec<u8> {
        let mut out = vec![0];
        out.extend_from_slice(&(message.len() as u32).to_be_bytes());
        out.extend_from_slice(message);
        out
    }
    #[test]
    fn decodes_counters_and_treats_absent_ones_as_zero() {
        let mut message = stat("outbound>>>proxy>>>traffic>>>uplink", 300);
        message.extend(stat("outbound>>>proxy>>>traffic>>>downlink", 5_000_000_000));
        assert_eq!(
            decode_totals(&frame(&message)).unwrap(),
            (300, 5_000_000_000)
        );
        assert_eq!(decode_totals(&frame(&[])).unwrap(), (0, 0));
        assert_eq!(
            decode_totals(&frame(&stat("outbound>>>proxy>>>traffic>>>uplink", 0))).unwrap(),
            (0, 0)
        );
    }
    #[test]
    fn malformed_replies_are_errors_not_panics() {
        let good = frame(&stat("outbound>>>proxy>>>traffic>>>uplink", 300));
        for end in 1..good.len() {
            assert!(decode_totals(&good[..end]).is_err(), "prefix {end}");
        }
        assert!(decode_totals(&[1, 0, 0, 0, 0]).is_err());
        assert!(decode_totals(&frame(&[0xff; 12])).is_err());
    }
}
