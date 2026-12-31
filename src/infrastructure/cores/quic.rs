//! Client configuration for the QUIC protocols (Hysteria2 and TUIC).
//!
//! These run on the bundled sing-box, which exposes the same loopback SOCKS
//! port as Xray, so TUN mode, health checks and DNS work unchanged. They
//! carry UDP natively. Certificates are always verified.

use crate::config::{Config, Protocol};
use serde_json::{Value, json};

/// Loopback controller used only to read traffic totals.
pub struct Controller {
    pub port: u16,
    pub secret: String,
}

pub fn quic_config(c: &Config, p: &Protocol, controller: Option<&Controller>) -> Value {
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
        "outbounds": [outbound],
        "route": {"auto_detect_interface": true, "rules": rules, "final": "proxy"},
    });
    if let Some(controller) = controller {
        config["experimental"] = json!({"clash_api": {
            "external_controller": format!("127.0.0.1:{}", controller.port),
            "secret": controller.secret,
        }});
    }
    config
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
        quic_config(&c, &c.protocol().unwrap(), None)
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
