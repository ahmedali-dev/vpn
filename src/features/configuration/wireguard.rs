//! WireGuard settings: reading `.conf` files and links.
//!
//! Files are data, never instructions. `PostUp` and similar commands are not
//! stored and not run. Problems are named by field; values are not repeated,
//! because they may be keys.

use super::protocols::{decode64, unescape};
use anyhow::{Context, Result, bail, ensure};
use std::fmt::Write;
use std::net::IpAddr;
use url::Url;

const MAX_FILE: usize = 65536;
const MAX_PEERS: usize = 32;
/// Used when the file gives no MTU; fits common networks, mobile included.
pub const DEFAULT_MTU: u32 = 1408;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WireGuard {
    pub private_key: String,
    /// This device's addresses inside the tunnel, with prefix length.
    pub addresses: Vec<String>,
    pub dns: Vec<IpAddr>,
    pub mtu: Option<u32>,
    pub peers: Vec<Peer>,
    /// Entries of the file that have no effect here.
    pub warnings: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Peer {
    pub public_key: String,
    pub preshared_key: String,
    pub host: String,
    pub port: u16,
    pub allowed_ips: Vec<String>,
    pub keepalive: u16,
    /// Three bytes that some providers require.
    pub reserved: Option<[u8; 3]>,
}

enum Section {
    None,
    Interface,
    Peer,
}

impl WireGuard {
    /// Reads the text of a `.conf` file.
    pub fn parse(text: &str) -> Result<Self> {
        ensure!(text.len() <= MAX_FILE, "WireGuard file is too large");
        let mut config = Self::default();
        let mut section = Section::None;
        let mut interfaces = 0;
        for raw in text.trim_start_matches('\u{feff}').lines() {
            let line = raw.split(['#', ';']).next().unwrap_or_default().trim();
            if line.is_empty() {
                continue;
            }
            if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
                section = match name.trim().to_ascii_lowercase().as_str() {
                    "interface" => {
                        interfaces += 1;
                        Section::Interface
                    }
                    "peer" => {
                        ensure!(config.peers.len() < MAX_PEERS, "Too many WireGuard peers");
                        config.peers.push(Peer::default());
                        Section::Peer
                    }
                    _ => bail!("Unknown section in the WireGuard file"),
                };
                continue;
            }
            let (key, value) = line
                .split_once('=')
                .context("A line in the WireGuard file has no value")?;
            let (key, value) = (key.trim().to_ascii_lowercase(), value.trim());
            match section {
                Section::Interface => config.interface_line(&key, value)?,
                Section::Peer => config.peer_line(&key, value)?,
                Section::None => bail!("The WireGuard file must start with [Interface]"),
            }
        }
        ensure!(interfaces == 1, "A WireGuard file needs one [Interface]");
        config.check()?;
        Ok(config)
    }

    fn warn(&mut self, warning: &str) {
        if !self.warnings.iter().any(|known| known == warning) {
            self.warnings.push(warning.into());
        }
    }

    fn interface_line(&mut self, key: &str, value: &str) -> Result<()> {
        match key {
            "privatekey" => self.private_key = wireguard_key(value, "PrivateKey")?,
            "address" => {
                for address in list(value) {
                    self.addresses.push(network(address, "Address")?);
                }
            }
            "dns" => {
                for server in list(value) {
                    match server.parse() {
                        Ok(ip) => self.dns.push(ip),
                        Err(_) => self.warn("DNS search names are not used; only DNS addresses"),
                    }
                }
            }
            "mtu" => {
                let mtu: u32 = value.parse().context("MTU must be a number")?;
                ensure!((576..=9000).contains(&mtu), "MTU must be 576 to 9000");
                self.mtu = Some(mtu);
            }
            "preup" | "postup" | "predown" | "postdown" => {
                self.warn("Commands in the file (PostUp, PreDown and similar) were removed; TunnelNest never runs them");
            }
            "table" | "fwmark" | "saveconfig" | "listenport" => {
                self.warn("Table, FwMark, SaveConfig and ListenPort have no effect here; TunnelNest manages routes itself");
            }
            "jc" | "jmin" | "jmax" | "s1" | "s2" | "s3" | "s4" | "h1" | "h2" | "h3" | "h4"
            | "i1" | "i2" | "i3" | "i4" | "i5" => bail!(
                "This is an AmneziaWG file. Its server does not answer standard WireGuard, which is what TunnelNest supports"
            ),
            _ => self.warn("The [Interface] section has an unknown entry, which has no effect"),
        }
        Ok(())
    }

    fn peer_line(&mut self, key: &str, value: &str) -> Result<()> {
        let peer = self.peers.last_mut().context("WireGuard peer is missing")?;
        match key {
            "publickey" => peer.public_key = wireguard_key(value, "PublicKey")?,
            "presharedkey" => peer.preshared_key = wireguard_key(value, "PresharedKey")?,
            "endpoint" => (peer.host, peer.port) = endpoint(value)?,
            "allowedips" => {
                for range in list(value) {
                    peer.allowed_ips.push(network(range, "AllowedIPs")?);
                }
            }
            "persistentkeepalive" => {
                peer.keepalive = if value.eq_ignore_ascii_case("off") {
                    0
                } else {
                    value
                        .parse()
                        .context("PersistentKeepalive must be 0 to 65535")?
                };
            }
            "reserved" => peer.reserved = Some(reserved(value)?),
            _ => self.warn("A [Peer] section has an unknown entry, which has no effect"),
        }
        Ok(())
    }

    fn check(&mut self) -> Result<()> {
        ensure!(!self.private_key.is_empty(), "PrivateKey is missing");
        ensure!(!self.addresses.is_empty(), "Address is missing");
        ensure!(!self.peers.is_empty(), "A WireGuard file needs a [Peer]");
        for peer in &self.peers {
            ensure!(!peer.public_key.is_empty(), "PublicKey is missing");
            ensure!(
                !peer.host.is_empty(),
                "Endpoint is missing; TunnelNest can only connect to a peer with an address"
            );
            ensure!(!peer.allowed_ips.is_empty(), "AllowedIPs is missing");
        }
        if !self.carries("0.0.0.0/0") {
            self.warn("This server carries only some addresses (AllowedIPs); everything else will not open while connected");
        }
        Ok(())
    }

    /// Does a peer accept this whole range?
    fn carries(&self, range: &str) -> bool {
        let halves = match range {
            "0.0.0.0/0" => ["0.0.0.0/1", "128.0.0.0/1"],
            _ => ["::/1", "8000::/1"],
        };
        let has = |range: &str| {
            self.peers
                .iter()
                .any(|peer| peer.allowed_ips.iter().any(|known| known == range))
        };
        has(range) || halves.iter().all(|half| has(half))
    }

    /// True when every website is reached through this server.
    pub fn carries_internet(&self) -> bool {
        self.carries("0.0.0.0/0")
    }

    /// An address that is sent through the tunnel, to wake it up.
    pub fn example_target(&self) -> Option<IpAddr> {
        if self.carries_internet() {
            return Some(IpAddr::from([1, 1, 1, 1]));
        }
        let range = self.peers.first()?.allowed_ips.first()?;
        range.split('/').next()?.parse().ok()
    }

    /// IPv6 works only with an IPv6 address and a peer that carries it.
    pub fn has_ipv6(&self) -> bool {
        self.addresses.iter().any(|address| address.contains(':')) && self.carries("::/0")
    }

    /// Accepts `wireguard://key@host:port?publickey=…&address=…#name`.
    /// Returns the settings and the name.
    pub fn parse_link(link: &str) -> Result<(Self, String)> {
        let url = Url::parse(link).context("Invalid WireGuard link")?;
        ensure!(
            ["wireguard", "wg"].contains(&url.scheme()),
            "Invalid WireGuard link"
        );
        let host = url.host_str().context("Endpoint is missing")?;
        let port = url.port().context("The server port is missing")?;
        let mut text = format!("[Interface]\nPrivateKey={}\n", unescape(url.username())?);
        let mut peer = format!("[Peer]\nEndpoint={host}:{port}\n");
        let mut allowed = false;
        let mut unknown = false;
        for (key, value) in url.query_pairs() {
            ensure!(!value.contains(['\r', '\n']), "Invalid WireGuard link");
            let (section, name) = match key.to_ascii_lowercase().as_str() {
                "address" | "ip" => (&mut text, "Address"),
                "dns" => (&mut text, "DNS"),
                "mtu" => (&mut text, "MTU"),
                "publickey" | "peer_public_key" => (&mut peer, "PublicKey"),
                "presharedkey" | "psk" | "pre_shared_key" => (&mut peer, "PresharedKey"),
                "reserved" => (&mut peer, "Reserved"),
                "keepalive" | "persistentkeepalive" => (&mut peer, "PersistentKeepalive"),
                "allowedips" | "allowed_ips" => {
                    allowed = true;
                    (&mut peer, "AllowedIPs")
                }
                _ => {
                    unknown = true;
                    continue;
                }
            };
            if !value.is_empty() {
                // '+' in a key arrives as a space.
                writeln!(section, "{name}={}", value.trim().replace(' ', "+"))?;
            }
        }
        if !allowed {
            peer.push_str("AllowedIPs=0.0.0.0/0,::/0\n");
        }
        let mut config = Self::parse(&(text + &peer))?;
        if unknown {
            config.warn("The link has an unknown entry, which has no effect");
        }
        let name = unescape(url.fragment().unwrap_or_default()).unwrap_or_default();
        Ok((config, name))
    }

    /// The settings as a standard file, without anything that has no effect.
    pub fn to_conf(&self) -> String {
        let mut out = format!("[Interface]\nPrivateKey = {}\n", self.private_key);
        let _ = writeln!(out, "Address = {}", self.addresses.join(", "));
        if !self.dns.is_empty() {
            let servers: Vec<_> = self.dns.iter().map(IpAddr::to_string).collect();
            let _ = writeln!(out, "DNS = {}", servers.join(", "));
        }
        if let Some(mtu) = self.mtu {
            let _ = writeln!(out, "MTU = {mtu}");
        }
        for peer in &self.peers {
            let _ = writeln!(out, "\n[Peer]\nPublicKey = {}", peer.public_key);
            if !peer.preshared_key.is_empty() {
                let _ = writeln!(out, "PresharedKey = {}", peer.preshared_key);
            }
            let _ = writeln!(out, "AllowedIPs = {}", peer.allowed_ips.join(", "));
            let _ = writeln!(
                out,
                "Endpoint = {}",
                crate::transport::authority(&peer.host, peer.port)
            );
            if peer.keepalive > 0 {
                let _ = writeln!(out, "PersistentKeepalive = {}", peer.keepalive);
            }
            if let Some([a, b, c]) = peer.reserved {
                let _ = writeln!(out, "Reserved = {a}, {b}, {c}");
            }
        }
        out
    }

    /// Everything that must never reach a log or a support file.
    pub fn secrets(&self) -> Vec<String> {
        let mut secrets = vec![self.private_key.clone()];
        secrets.extend(self.peers.iter().map(|peer| peer.preshared_key.clone()));
        secrets.retain(|secret| !secret.is_empty());
        secrets
    }
}

fn list(value: &str) -> impl Iterator<Item = &str> {
    value
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
}

fn wireguard_key(value: &str, field: &str) -> Result<String> {
    let bytes = decode64(value).ok().filter(|bytes| bytes.len() == 32);
    ensure!(
        bytes.is_some() && value.len() == 44,
        "{field} is not a WireGuard key (44 characters, ending in =)"
    );
    Ok(value.into())
}

/// An address with an optional prefix length.
fn network(value: &str, field: &str) -> Result<String> {
    let wrong = || format!("{field} has an invalid address");
    let (ip, bits) = match value.split_once('/') {
        Some((ip, bits)) => (ip, Some(bits.parse::<u8>().with_context(wrong)?)),
        None => (value, None),
    };
    let ip: IpAddr = ip.trim().parse().with_context(wrong)?;
    let most = if ip.is_ipv4() { 32 } else { 128 };
    let bits = bits.unwrap_or(most);
    ensure!(bits <= most, "{field} has an invalid address");
    Ok(format!("{ip}/{bits}"))
}

fn endpoint(value: &str) -> Result<(String, u16)> {
    let (host, port) = value
        .rsplit_once(':')
        .context("Endpoint needs a server and a port")?;
    let port: u16 = port.parse().context("Endpoint has an invalid port")?;
    let host = host.trim_matches(['[', ']']);
    ensure!(port > 0, "Endpoint has an invalid port");
    let valid = host.parse::<IpAddr>().is_ok()
        || (!host.is_empty()
            && host.len() <= 253
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b)));
    ensure!(valid, "Endpoint has an invalid server name");
    Ok((host.into(), port))
}

fn reserved(value: &str) -> Result<[u8; 3]> {
    let bytes: Vec<u8> = if value.contains(',') {
        list(value)
            .map(str::parse)
            .collect::<Result<_, _>>()
            .context("Reserved must be three numbers from 0 to 255")?
    } else {
        decode64(value).context("Reserved must be three numbers from 0 to 255")?
    };
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("Reserved must be three numbers from 0 to 255"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "YAnz5TF+lXXJte14tji3zlMNftft3oe+uO3v3qRkWkY=";
    const PEER: &str = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=";

    fn file(extra: &str, peer: &str) -> String {
        format!(
            "# My server\n[Interface]\nPrivateKey = {KEY}\nAddress = 10.0.0.2/32, fd00::2\n{extra}\n[Peer]\nPublicKey={PEER}\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = vpn.example.com:51820 ; home\n{peer}\n"
        )
    }

    #[test]
    fn a_normal_file_is_read_and_written_back() {
        let text = file(
            "DNS = 1.1.1.1, corp.example\nMTU = 1380",
            &format!("PresharedKey = {KEY}\nPersistentKeepalive = 25"),
        );
        let config = WireGuard::parse(&text).unwrap();
        assert_eq!(config.addresses, ["10.0.0.2/32", "fd00::2/128"]);
        assert_eq!(config.dns, ["1.1.1.1".parse::<IpAddr>().unwrap()]);
        assert_eq!(config.mtu, Some(1380));
        assert_eq!(config.peers[0].host, "vpn.example.com");
        assert_eq!(config.peers[0].keepalive, 25);
        assert!(config.has_ipv6());
        assert_eq!(config.warnings.len(), 1);
        let again = WireGuard::parse(&config.to_conf()).unwrap();
        assert_eq!(again.peers, config.peers);
        assert_eq!(again.addresses, config.addresses);
        assert!(again.warnings.is_empty());
        assert_eq!(config.secrets(), [KEY, KEY]);
    }

    #[test]
    fn commands_are_removed_and_reported() {
        let config = WireGuard::parse(&file("PostUp = rm -rf /\nPreDown = id", "")).unwrap();
        assert_eq!(config.warnings.len(), 1);
        assert!(config.warnings[0].contains("never runs them"));
        assert!(!config.to_conf().contains("rm -rf"));
    }

    #[test]
    fn problems_are_named_without_repeating_keys() {
        for (text, field) in [
            (file("", "").replace(KEY, "secretvalue"), "PrivateKey"),
            (file("", "").replace(PEER, "secretvalue"), "PublicKey"),
            (
                file("", "").replace("10.0.0.2/32", "10.0.0.2/40"),
                "Address",
            ),
            (file("", "").replace(":51820", ""), "Endpoint"),
            (file("", "").replace(":51820", ":0"), "Endpoint"),
            (file("MTU = 20", ""), "MTU"),
            (file("Jc = 4", ""), "AmneziaWG"),
            (file("", "Reserved = 1,2"), "Reserved"),
            ("[Interface]\nPrivateKey=x".into(), "PrivateKey"),
            (format!("PrivateKey={KEY}"), "[Interface]"),
        ] {
            let error = format!("{:#}", WireGuard::parse(&text).unwrap_err());
            assert!(error.contains(field), "{field}: {error}");
            assert!(!error.contains("secretvalue"), "{error}");
        }
    }

    #[test]
    fn partial_routes_and_halves_are_understood() {
        let part = file("", "").replace("0.0.0.0/0, ::/0", "10.0.0.0/8");
        let part = WireGuard::parse(&part).unwrap();
        assert!(part.warnings[0].contains("only some addresses"));
        assert!(!part.has_ipv6());
        let halves = file("", "").replace("0.0.0.0/0, ::/0", "0.0.0.0/1, 128.0.0.0/1");
        assert!(WireGuard::parse(&halves).unwrap().warnings.is_empty());
    }

    #[test]
    fn links_are_read() {
        let link = format!(
            "wireguard://{}@[2001:db8::1]:2408?publickey={}&address=172.16.0.2/32&reserved=1,2,3&mtu=1280#Home%20VPN",
            KEY.replace('+', "%2B").replace('=', "%3D"),
            PEER.replace('=', "%3D")
        );
        let (config, name) = WireGuard::parse_link(&link).unwrap();
        assert_eq!(name, "Home VPN");
        assert_eq!(config.private_key, KEY);
        assert_eq!(config.peers[0].host, "2001:db8::1");
        assert_eq!(config.peers[0].reserved, Some([1, 2, 3]));
        assert_eq!(config.peers[0].allowed_ips, ["0.0.0.0/0", "::/0"]);
    }
}
