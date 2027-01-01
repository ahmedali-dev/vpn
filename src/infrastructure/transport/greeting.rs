//! An SNI host for WireGuard.
//!
//! WireGuard itself never sends a website name. A small relay on this computer
//! therefore sends one just before every handshake: the first packet of a QUIC
//! (HTTP/3) connection to that website. A WireGuard server drops it, because
//! it is not a WireGuard message, so the server needs no change.

use anyhow::{Context, Result};
use rustls::quic::{ClientConnection, Keys, Version};
use rustls::{ClientConfig, RootCertStore, Side, SupportedCipherSuite};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use tokio::net::UdpSocket;
use tokio::task::JoinSet;

/// QUIC clients fill their first packet up to this size (RFC 9000, 14.1).
const FIRST_PACKET: usize = 1200;
/// First byte and size of the WireGuard message that starts a handshake.
const HANDSHAKE: (u8, usize) = (1, 148);
/// Room for bursts of a fast download. The system may allow less.
const BUFFER: usize = 4 * 1024 * 1024;

/// The first packet a browser sends to open `host` with HTTP/3.
pub fn greeting(host: &str) -> Result<Vec<u8>> {
    const PACKET_NUMBER: [u8; 4] = [0; 4];
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let suite = provider.cipher_suites.iter().find_map(|suite| match suite {
        SupportedCipherSuite::Tls13(suite)
            if suite.common.suite == rustls::CipherSuite::TLS13_AES_128_GCM_SHA256 =>
        {
            Some(*suite)
        }
        _ => None,
    });
    let suite = suite.context("AES-128-GCM is not available")?;
    let quic = suite.quic.context("QUIC is not available")?;
    let mut tls = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        // No answer is ever read, so nothing has to be trusted.
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    // initial_source_connection_id: empty, as in the header below.
    let parameters = vec![0x0f, 0x00];
    let name = host.to_owned().try_into().context("invalid SNI host")?;
    let mut client = ClientConnection::new(Arc::new(tls), Version::V1, name, parameters)?;
    let mut hello = Vec::new();
    client.write_hs(&mut hello);

    let id: [u8; 8] = rand::random();
    let keys = Keys::initial(Version::V1, suite, quic, &id, Side::Client).local;
    let tag = keys.packet.tag_len();
    // Long header, type Initial, a packet number of four bytes.
    let mut packet = vec![0xc3, 0, 0, 0, 1, id.len() as u8];
    packet.extend(id);
    packet.extend([0, 0]); // no source id, no token
    let number_at = packet.len() + 2;
    let payload_at = number_at + PACKET_NUMBER.len();
    // CRYPTO frame at offset 0, then padding up to the full size.
    let mut payload = vec![0x06, 0x00];
    payload.extend(varint(hello.len()));
    payload.extend(hello);
    let size = payload.len().max(FIRST_PACKET - payload_at - tag);
    payload.resize(size, 0);
    packet.extend(varint(PACKET_NUMBER.len() + size + tag));
    packet.extend(PACKET_NUMBER);
    let seal = keys.packet.encrypt_in_place(0, &packet, &mut payload)?;
    packet.extend(payload);
    packet.extend(seal.as_ref());

    let sample_at = number_at + 4;
    let (head, body) = packet.split_at_mut(sample_at);
    let sample = &body[..keys.header.sample_len()];
    let (first, rest) = head.split_at_mut(1);
    let number = &mut rest[number_at - 1..];
    keys.header
        .encrypt_in_place(sample, &mut first[0], number)?;
    Ok(packet)
}

/// A QUIC number in two bytes; every length here is below 16384.
fn varint(value: usize) -> [u8; 2] {
    (0x4000 | value as u16).to_be_bytes()
}

fn is_handshake(packet: &[u8]) -> bool {
    packet.len() == HANDSHAKE.1 && packet[0] == HANDSHAKE.0
}

/// Carries packets to `server` and back, and greets before each handshake.
/// Returns the local address that stands for the server from now on.
pub async fn greet_before_handshakes(
    server: SocketAddr,
    host: String,
    jobs: &mut JoinSet<()>,
) -> Result<SocketAddr> {
    greeting(&host)?; // a wrong name must fail here, not silently later
    let inside = Arc::new(open(Ipv4Addr::LOCALHOST.into())?);
    let address = inside.local_addr()?;
    // Not tied to one network card, so it keeps working after a Wi-Fi change.
    let outside = Arc::new(open(match server {
        SocketAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        SocketAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    })?);
    let core: Arc<Mutex<Option<SocketAddr>>> = Arc::default();
    let (from, to, known) = (inside.clone(), outside.clone(), core.clone());
    jobs.spawn(async move {
        let mut buffer = vec![0; 65536];
        loop {
            let Some((size, sender)) = receive(&from, &mut buffer).await else {
                continue;
            };
            *known.lock().unwrap_or_else(PoisonError::into_inner) = Some(sender);
            if is_handshake(&buffer[..size])
                && let Ok(greeting) = greeting(&host)
            {
                let _ = to.send_to(&greeting, server).await;
            }
            // Like any network, this may lose packets; WireGuard repeats them.
            let _ = to.send_to(&buffer[..size], server).await;
        }
    });
    jobs.spawn(async move {
        let mut buffer = vec![0; 65536];
        loop {
            let Some((size, sender)) = receive(&outside, &mut buffer).await else {
                continue;
            };
            let core = *core.lock().unwrap_or_else(PoisonError::into_inner);
            if let (true, Some(core)) = (sender == server, core) {
                let _ = inside.send_to(&buffer[..size], core).await;
            }
        }
    });
    Ok(address)
}

fn open(ip: IpAddr) -> Result<UdpSocket> {
    let socket = std::net::UdpSocket::bind((ip, 0))?;
    socket.set_nonblocking(true)?;
    let options = socket2::SockRef::from(&socket);
    let _ = options.set_recv_buffer_size(BUFFER);
    let _ = options.set_send_buffer_size(BUFFER);
    Ok(UdpSocket::from_std(socket)?)
}

/// `None` after an error, such as a network that is away for a moment.
async fn receive(socket: &UdpSocket, buffer: &mut [u8]) -> Option<(usize, SocketAddr)> {
    match socket.recv_from(buffer).await {
        Ok(packet) => Some(packet),
        Err(_) => {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Opens the packet as a website would and returns the name inside.
    fn name_in(packet: &[u8]) -> String {
        let provider = rustls::crypto::ring::default_provider();
        let suite = provider
            .cipher_suites
            .iter()
            .find_map(|suite| {
                suite
                    .tls13()
                    .filter(|s| s.common.suite == rustls::CipherSuite::TLS13_AES_128_GCM_SHA256)
            })
            .unwrap();
        let id = &packet[6..14];
        let keys = Keys::initial(Version::V1, suite, suite.quic.unwrap(), id, Side::Server).remote;
        let mut packet = packet.to_vec();
        let length = u16::from_be_bytes([packet[16], packet[17]]) & 0x3fff;
        assert_eq!(18 + length as usize, packet.len());
        let (head, body) = packet.split_at_mut(22);
        let (first, rest) = head.split_at_mut(1);
        keys.header
            .decrypt_in_place(&body[..16], &mut first[0], &mut rest[17..])
            .unwrap();
        assert_eq!((first[0], &rest[17..]), (0xc3, &[0; 4][..]));
        let head = head.to_vec();
        let plain = keys.packet.decrypt_in_place(0, &head, body).unwrap();
        assert_eq!(plain[..2], [6, 0]);
        let size = (u16::from_be_bytes([plain[2], plain[3]]) & 0x3fff) as usize;
        let hello = &plain[4..4 + size];
        assert!(plain[4 + size..].iter().all(|byte| *byte == 0));
        // The same message in a TLS record, for the reader of normal TLS.
        let mut record = vec![0x16, 3, 1];
        record.extend((size as u16).to_be_bytes());
        record.extend(hello);
        let mut acceptor = rustls::server::Acceptor::default();
        acceptor.read_tls(&mut record.as_slice()).unwrap();
        let accepted = acceptor.accept().unwrap().unwrap();
        accepted.client_hello().server_name().unwrap().to_owned()
    }

    #[test]
    fn a_website_can_read_the_name_in_the_greeting() {
        let long = format!("{}.example.com", "a".repeat(60));
        for host in ["web.example.com", &long] {
            let packet = greeting(host).unwrap();
            assert_eq!(packet.len(), FIRST_PACKET);
            assert_eq!(name_in(&packet), host);
        }
        assert_ne!(
            greeting("a.example").unwrap(),
            greeting("a.example").unwrap()
        );
        assert!(greeting("not a name").is_err());
    }

    #[tokio::test]
    async fn only_handshakes_are_greeted_and_answers_come_back() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let core = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut jobs = JoinSet::new();
        let target = server.local_addr().unwrap();
        let relay = greet_before_handshakes(target, "web.example.com".into(), &mut jobs)
            .await
            .unwrap();
        let mut buffer = [0; 2000];
        let mut handshake = [0; 148];
        handshake[0] = 1;
        for _ in 0..2 {
            core.send_to(&handshake, relay).await.unwrap();
            let (size, _) = server.recv_from(&mut buffer).await.unwrap();
            assert_eq!(name_in(&buffer[..size]), "web.example.com");
            let (size, _) = server.recv_from(&mut buffer).await.unwrap();
            assert_eq!(buffer[..size], handshake);
        }
        core.send_to(&[4, 0, 0, 0, 9], relay).await.unwrap();
        let (size, client) = server.recv_from(&mut buffer).await.unwrap();
        assert_eq!(buffer[..size], [4, 0, 0, 0, 9]);
        // A stranger is not passed on.
        let stranger = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let outside = ("127.0.0.1", client.port());
        stranger.send_to(b"stranger", outside).await.unwrap();
        server.send_to(b"answer", outside).await.unwrap();
        let (size, _) = core.recv_from(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..size], b"answer");
    }
}
