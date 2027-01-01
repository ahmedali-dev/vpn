//! Server name lookup while the TUN is held
//!
//! With the TUN held fail-closed, the system resolver leads into the closed
//! tunnel. Removing the TUN to look up a server name would let all traffic
//! out, so on Linux these few DNS queries are marked to pass sing-box and go
//! to the resolvers of the physical network. Everything else stays blocked.

use anyhow::{Context, Result, ensure};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::task::JoinSet;

/// Other platforms have no equivalent of the mark, see `stale_endpoint`.
pub(super) const SUPPORTED: bool = cfg!(target_os = "linux");
const QUERY_TIMEOUT: Duration = Duration::from_secs(3);
/// sing-box's default `auto_redirect_output_mark`: its firewall rules let
/// packets with this mark pass, as they do for sing-box's own connections.
#[cfg(target_os = "linux")]
const BYPASS_MARK: u32 = 0x2024;
const TYPE_A: u16 = 1;
const TYPE_AAAA: u16 = 28;

/// Resolvers of the physical network. `is_tunnel` recognises addresses inside
/// the TUN, which systemd-resolved lists next to the real ones.
pub(super) fn physical_resolvers(is_tunnel: impl Fn(IpAddr) -> bool) -> Vec<IpAddr> {
    // The second file holds the real servers when the first one only names the
    // local systemd-resolved stub.
    for path in ["/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"] {
        let servers: Vec<IpAddr> = std::fs::read_to_string(path)
            .map(|text| parse_resolvers(&text))
            .unwrap_or_default()
            .into_iter()
            .filter(|ip| !is_tunnel(*ip))
            .collect();
        if !servers.is_empty() {
            return servers;
        }
    }
    Vec::new()
}

fn parse_resolvers(text: &str) -> Vec<IpAddr> {
    text.lines()
        .filter_map(|line| line.trim().strip_prefix("nameserver"))
        .filter_map(|value| value.trim().parse::<IpAddr>().ok())
        .filter(|ip| !ip.is_loopback() && !ip.is_unspecified())
        .collect()
}

/// Asks every resolver at once; the first one with addresses wins. IPv6
/// addresses count only for a name without IPv4 ones.
pub(super) async fn lookup(host: &str, resolvers: &[SocketAddr]) -> Result<Vec<IpAddr>> {
    ensure!(
        !resolvers.is_empty(),
        "no DNS server of the physical network is known"
    );
    let mut jobs = JoinSet::new();
    for &resolver in resolvers {
        let host = host.to_owned();
        jobs.spawn(async move {
            let (v4, v6) = tokio::join!(
                query(resolver, &host, TYPE_A),
                query(resolver, &host, TYPE_AAAA)
            );
            match (v4, v6) {
                (Ok(ips), _) | (Err(_), Ok(ips)) if !ips.is_empty() => Ok(ips),
                (Ok(_), Ok(ips)) if !ips.is_empty() => Ok(ips),
                (Err(error), _) | (_, Err(error)) => Err(error),
                _ => Err(anyhow::anyhow!("{resolver} knows no address")),
            }
        });
    }
    let mut last = None;
    while let Some(joined) = jobs.join_next().await {
        match joined {
            Ok(Ok(ips)) => return Ok(ips),
            Ok(Err(error)) => last = Some(error),
            Err(error) => last = Some(error.into()),
        }
    }
    Err(last.unwrap_or_else(|| anyhow::anyhow!("no answer")))
        .with_context(|| format!("looking up {host} outside the tunnel"))
}

async fn query(resolver: SocketAddr, host: &str, kind: u16) -> Result<Vec<IpAddr>> {
    let local: IpAddr = if resolver.is_ipv4() {
        std::net::Ipv4Addr::UNSPECIFIED.into()
    } else {
        std::net::Ipv6Addr::UNSPECIFIED.into()
    };
    let socket = UdpSocket::bind((local, 0)).await?;
    // Marking needs privileges the networking helper has. A loopback resolver
    // (tests only, `parse_resolvers` drops them) needs no mark.
    if !resolver.ip().is_loopback() {
        bypass_tun(&socket)?;
    }
    // Connected: answers from any other address are dropped by the system.
    socket.connect(resolver).await?;
    let id = rand::random::<u16>();
    let message = encode(id, host, kind)?;
    let mut buffer = [0u8; 4096];
    let answer = async {
        loop {
            socket.send(&message).await?;
            // UDP may lose the packet: ask again once a second.
            let received =
                tokio::time::timeout(Duration::from_secs(1), socket.recv(&mut buffer)).await;
            if let Ok(size) = received
                && let Some(ips) = decode(&buffer[..size?], &message, kind)
            {
                return anyhow::Ok(ips);
            }
        }
    };
    tokio::time::timeout(QUERY_TIMEOUT, answer)
        .await
        .map_err(|_| anyhow::anyhow!("{resolver} did not answer"))?
}

#[cfg(target_os = "linux")]
pub(super) fn bypass_tun(socket: &impl std::os::fd::AsRawFd) -> Result<()> {
    let mark = BYPASS_MARK;
    let status = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_MARK,
            (&raw const mark).cast(),
            size_of::<u32>() as libc::socklen_t,
        )
    };
    ensure!(
        status == 0,
        "marking the connection failed: {}",
        std::io::Error::last_os_error()
    );
    Ok(())
}
#[cfg(not(target_os = "linux"))]
pub(super) fn bypass_tun<T>(_: &T) -> Result<()> {
    anyhow::bail!("connections outside the tunnel are not supported on this system")
}

fn encode(id: u16, host: &str, kind: u16) -> Result<Vec<u8>> {
    let mut message = id.to_be_bytes().to_vec();
    // Recursion desired, one question.
    message.extend([1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    let host = host.trim_end_matches('.');
    ensure!(host.is_ascii() && host.len() <= 253, "invalid host name");
    for label in host.split('.') {
        ensure!((1..=63).contains(&label.len()), "invalid host name");
        message.push(label.len() as u8);
        message.extend(label.as_bytes());
    }
    message.push(0);
    message.extend(kind.to_be_bytes());
    message.extend([0, 1]);
    Ok(message)
}

/// Addresses in the answer; None when it does not belong to `query` or
/// reports a failure.
fn decode(answer: &[u8], query: &[u8], kind: u16) -> Option<Vec<IpAddr>> {
    let word = |at: usize| Some(u16::from_be_bytes([*answer.get(at)?, *answer.get(at + 1)?]));
    let echoed = answer.get(12..query.len())?;
    if answer[..2] != query[..2]
        || answer[2] & 0x80 == 0
        || !echoed.eq_ignore_ascii_case(&query[12..])
        || answer[3] & 0x0f != 0
    {
        return None;
    }
    let mut ips = Vec::new();
    let mut at = query.len();
    for _ in 0..word(6)?.min(64) {
        // A truncated answer still counts for the records it has.
        let Some(start) = super::dns_forwarder::skip_name(answer, at) else {
            break;
        };
        let (Some(found), Some(size)) = (word(start), word(start + 8)) else {
            break;
        };
        let Some(data) = answer.get(start + 10..start + 10 + size as usize) else {
            break;
        };
        let ip = match (found, data.len()) {
            (TYPE_A, 4) => <[u8; 4]>::try_from(data).ok().map(IpAddr::from),
            (TYPE_AAAA, 16) => <[u8; 16]>::try_from(data).ok().map(IpAddr::from),
            _ => None,
        };
        if let Some(ip) = ip
            && found == kind
            && !ip.is_unspecified()
            && !ip.is_loopback()
            && !ip.is_multicast()
            && !ips.contains(&ip)
            && ips.len() < 16
        {
            ips.push(ip);
        }
        at = start + 10 + size as usize;
    }
    Some(ips)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(query: &[u8], records: &[(u16, &[u8])]) -> Vec<u8> {
        let mut out = query.to_vec();
        out[2] |= 0x80;
        out[7] = records.len() as u8;
        for (kind, data) in records {
            out.extend([0xc0, 12]);
            out.extend(kind.to_be_bytes());
            out.extend([0, 1, 0, 0, 0, 60, 0, data.len() as u8]);
            out.extend(*data);
        }
        out
    }

    /// Answers A queries with `v4` and AAAA queries with `v6`.
    async fn resolver(v4: Option<[u8; 4]>, v6: Option<[u8; 16]>) -> SocketAddr {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buffer = [0u8; 512];
            while let Ok((size, from)) = socket.recv_from(&mut buffer).await {
                let query = &buffer[..size];
                let reply = if query[size - 3] == TYPE_A as u8 {
                    v4.map_or_else(
                        || answer(query, &[]),
                        |ip| answer(query, &[(5, &[0]), (TYPE_A, &ip)]),
                    )
                } else {
                    v6.map_or_else(
                        || answer(query, &[]),
                        |ip| answer(query, &[(TYPE_AAAA, &ip)]),
                    )
                };
                socket.send_to(&reply, from).await.unwrap();
            }
        });
        address
    }

    #[test]
    fn the_local_stub_is_not_a_physical_resolver() {
        let text = "# comment\nnameserver 127.0.0.53\nnameserver 192.0.2.53\n\
                    nameserver 2001:db8::81\noptions edns0\n";
        assert_eq!(
            parse_resolvers(text),
            ["192.0.2.53", "2001:db8::81"].map(|ip| ip.parse::<IpAddr>().unwrap())
        );
    }

    #[test]
    fn answers_must_match_the_question() {
        let query = encode(7, "vpn.example.com", TYPE_A).unwrap();
        let good = answer(&query, &[(TYPE_A, &[192, 0, 2, 1])]);
        assert_eq!(
            decode(&good, &query, TYPE_A),
            Some(vec!["192.0.2.1".parse().unwrap()])
        );
        let other_id = encode(8, "vpn.example.com", TYPE_A).unwrap();
        assert_eq!(decode(&good, &other_id, TYPE_A), None);
        let other_name = encode(7, "vpn.example.org", TYPE_A).unwrap();
        assert_eq!(decode(&good, &other_name, TYPE_A), None);
        let mut refused = good.clone();
        refused[3] |= 5;
        assert_eq!(decode(&refused, &query, TYPE_A), None);
        // Any cut must be handled, and loopback is never a server.
        for end in 0..good.len() {
            let ips = decode(&good[..end], &query, TYPE_A);
            assert!(ips.is_none_or(|ips| ips.is_empty()));
        }
        let local = answer(&query, &[(TYPE_A, &[127, 0, 0, 1])]);
        assert_eq!(decode(&local, &query, TYPE_A), Some(vec![]));
        assert!(encode(1, "bad..name", TYPE_A).is_err());
    }

    #[tokio::test]
    async fn the_first_resolver_with_an_address_wins() {
        let v6 = "2001:db8::1".parse::<std::net::Ipv6Addr>().unwrap();
        let empty = resolver(None, None).await;
        let both = resolver(Some([192, 0, 2, 9]), Some(v6.octets())).await;
        let only_v6 = resolver(None, Some(v6.octets())).await;
        assert_eq!(
            lookup("vpn.example.com", &[empty, both]).await.unwrap(),
            ["192.0.2.9".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(
            lookup("vpn.example.com", &[only_v6]).await.unwrap(),
            [IpAddr::from(v6)]
        );
        assert!(lookup("vpn.example.com", &[empty]).await.is_err());
        assert!(lookup("vpn.example.com", &[]).await.is_err());
    }
}
