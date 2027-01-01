//! Client configuration for WireGuard, Hysteria2 and TUIC.
//!
//! These run on the bundled sing-box, which exposes the same loopback SOCKS
//! port as Xray, so TUN mode, health checks and DNS work unchanged. They
//! carry UDP natively. Certificates are always verified. WireGuard has none;
//! both sides prove themselves with their keys.

use crate::config::wireguard::DEFAULT_MTU;
use crate::config::{Config, Protocol, WireGuard};
use serde_json::{Value, json};
use std::net::{IpAddr, SocketAddr};

/// Loopback controller used only to read traffic totals.
pub struct Controller {
    pub port: u16,
    pub secret: String,
}

pub fn sing_box_config(c: &Config, p: &Protocol, controller: Option<&Controller>) -> Value {
    let mut rules = vec![];
    if c.boolean("block-quic") {
        rules.push(json!({"network": "udp", "port": 443, "action": "reject"}));
    }
    if c.boolean("block-doh") {
        rules.push(json!({"ip_cidr": super::DOH_BLOCK_IPS, "port": 443, "action": "reject"}));
        rules.push(
            json!({"domain_suffix": super::DOH_BLOCK_DOMAINS, "port": 443, "action": "reject"}),
        );
        rules.push(json!({"port": 853, "action": "reject"}));
    }
    let level = match c.xray_log_level() {
        "none" => "panic",
        "warning" => "warn",
        other => other,
    };
    let mut config = json!({
        "log": {"level": level, "timestamp": true},
        "inbounds": [{
            "type": "socks",
            "tag": "local",
            "listen": "127.0.0.1",
            "listen_port": c.socks_port(),
        }],
        "route": {"auto_detect_interface": true, "rules": rules, "final": "proxy"},
    });
    match c.wireguard() {
        Ok(wireguard) if p.is_wireguard() => add_wireguard(&mut config, c, &wireguard),
        _ => config["outbounds"] = json!([quic_outbound(c, p)]),
    }
    if let Some(controller) = controller {
        config["experimental"] = json!({"clash_api": {
            "external_controller": format!("127.0.0.1:{}", controller.port),
            "secret": controller.secret,
        }});
    }
    config
}

/// WireGuard runs inside sing-box and needs no network card or administrator
/// rights of its own.
fn add_wireguard(config: &mut Value, c: &Config, wireguard: &WireGuard) {
    // Resolved before the tunnel starts, in the order of the peers.
    let resolved: Vec<&str> = c.get("peer-addresses", "").split(',').collect();
    // Local relays that stand for the servers when an SNI host is set.
    let relays: Vec<SocketAddr> = c
        .get("peer-relays", "")
        .split(',')
        .filter_map(|address| address.parse().ok())
        .collect();
    let peers: Vec<Value> = wireguard
        .peers
        .iter()
        .enumerate()
        .map(|(index, peer)| {
            let address = resolved.get(index).filter(|address| !address.is_empty());
            let (address, port) = match relays.get(index) {
                Some(relay) => (relay.ip().to_string(), relay.port()),
                None => (
                    address.unwrap_or(&peer.host.as_str()).to_string(),
                    peer.port,
                ),
            };
            let mut out = json!({
                "address": address,
                "port": port,
                "public_key": peer.public_key,
                "allowed_ips": peer.allowed_ips,
            });
            if !peer.preshared_key.is_empty() {
                out["pre_shared_key"] = json!(peer.preshared_key);
            }
            if peer.keepalive > 0 {
                out["persistent_keepalive_interval"] = json!(peer.keepalive);
            }
            if let Some(reserved) = peer.reserved {
                out["reserved"] = json!(reserved);
            }
            out
        })
        .collect();
    // Handshakes are only reported at this level; `core_logs` drops the rest.
    config["log"]["level"] = json!("debug");
    // A server on this computer is not reached through a network card.
    let local = |peer: &Value| {
        let address = peer["address"].as_str().unwrap_or_default();
        address.parse().is_ok_and(|ip: IpAddr| ip.is_loopback())
    };
    if peers.iter().all(local) {
        config["route"]["auto_detect_interface"] = json!(false);
    }
    config["endpoints"] = json!([{
        "type": "wireguard",
        "tag": "proxy",
        "mtu": wireguard.mtu.unwrap_or(DEFAULT_MTU),
        "address": wireguard.addresses,
        "private_key": wireguard.private_key,
        "peers": peers,
        // Only for a peer whose name could not be resolved beforehand.
        "domain_resolver": "system-dns",
    }]);
    // WireGuard carries addresses, not names, so names are looked up by a
    // server on the far side of the tunnel.
    let server = c.tun_dns_servers().into_iter().next().unwrap_or_default();
    config["dns"] = json!({
        "servers": [
            {"type": "tcp", "tag": "tunnel-dns", "server": server, "detour": "proxy"},
            {"type": "local", "tag": "system-dns"},
        ],
        "final": "tunnel-dns",
        "strategy": if wireguard.has_ipv6() { "prefer_ipv4" } else { "ipv4_only" },
    });
    config["route"]["default_domain_resolver"] = json!("tunnel-dns");
}

fn quic_outbound(c: &Config, p: &Protocol) -> Value {
    let mut tls = json!({"enabled": true, "server_name": p.effective_sni});
    if !p.alpn.is_empty() {
        tls["alpn"] = json!(p.alpn);
    } else {
        tls["alpn"] = json!(["h3"]);
    }
    let mut outbound = json!({
        "type": p.protocol,
        "tag": "proxy",
        "server": c.get("dial-address", &p.address),
        "server_port": p.port,
        "tls": tls,
    });
    if p.protocol == "hysteria2" {
        outbound["password"] = json!(p.uuid);
        if !p.obfs_password.is_empty() {
            outbound["obfs"] = json!({"type": "salamander", "password": p.obfs_password});
        }
        // Without both rates Hysteria2 uses its own congestion control,
        // which is the safe default on an unknown link.
        let (up, down) = (
            c.number("quic-up-mbps", 0).unwrap_or(0),
            c.number("quic-down-mbps", 0).unwrap_or(0),
        );
        if up > 0 && down > 0 {
            outbound["up_mbps"] = json!(up);
            outbound["down_mbps"] = json!(down);
        }
    } else {
        outbound["uuid"] = json!(p.uuid);
        outbound["password"] = json!(p.password);
        outbound["congestion_control"] = json!(p.congestion_control);
        outbound["udp_relay_mode"] = json!(p.udp_relay_mode);
        outbound["heartbeat"] = json!("10s");
    }
    outbound
}

#[cfg(test)]
mod tests {
    use super::*;
    fn build(link: &str, extra: &[&str]) -> Value {
        let mut args: Vec<String> = ["-mode", "xray", "-v2ray-link", link]
            .map(String::from)
            .to_vec();
        args.extend(extra.iter().map(|s| s.to_string()));
        let c = Config::parse(&args).unwrap();
        sing_box_config(&c, &c.protocol().unwrap(), None)
    }
    #[test]
    fn hysteria2_is_verified_and_loopback_only() {
        let v = build(
            "hysteria2://pass@example.com:8443?sni=cdn.example.com&obfs=salamander&obfs-password=mask#Home",
            &[],
        );
        let o = &v["outbounds"][0];
        assert_eq!(o["type"], "hysteria2");
        assert_eq!(o["password"], "pass");
        assert_eq!(o["obfs"]["password"], "mask");
        assert_eq!(o["tls"]["server_name"], "cdn.example.com");
        assert!(o["tls"].get("insecure").is_none());
        assert!(o.get("up_mbps").is_none());
        assert_eq!(v["inbounds"][0]["listen"], "127.0.0.1");
        assert!(v.get("experimental").is_none());
    }
    #[test]
    fn wireguard_uses_resolved_peers_and_dns_behind_the_tunnel() {
        let file = "[Interface]\nPrivateKey=YAnz5TF+lXXJte14tji3zlMNftft3oe+uO3v3qRkWkY=\nAddress=10.0.0.2/32\nDNS=10.0.0.1\n[Peer]\nPublicKey=xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\nAllowedIPs=0.0.0.0/0\nEndpoint=vpn.example.com:51820";
        let args = ["-mode", "wireguard", "-wg-config", file].map(String::from);
        let mut c = Config::parse(&args).unwrap();
        c.flags.insert("peer-addresses".into(), "192.0.2.7".into());
        let v = sing_box_config(&c, &c.protocol().unwrap(), None);
        assert!(v.get("outbounds").is_none());
        let endpoint = &v["endpoints"][0];
        assert_eq!(endpoint["peers"][0]["address"], "192.0.2.7");
        assert_eq!(endpoint["mtu"], 1408);
        assert_eq!(v["dns"]["servers"][0]["server"], "10.0.0.1");
        assert_eq!(v["dns"]["strategy"], "ipv4_only");
        assert_eq!(v["inbounds"][0]["listen"], "127.0.0.1");
    }
    #[test]
    fn tuic_carries_both_credentials_and_policy() {
        let v = build(
            "tuic://11111111-2222-3333-4444-555555555555:secret@example.com:443?congestion_control=bbr",
            &["-block-quic"],
        );
        let o = &v["outbounds"][0];
        assert_eq!(o["uuid"], "11111111-2222-3333-4444-555555555555");
        assert_eq!(o["password"], "secret");
        assert_eq!(o["congestion_control"], "bbr");
        assert_eq!(v["route"]["rules"][0]["action"], "reject");
    }
}
