//! Networking core xray service.
//!
//! Generates Xray transport/TLS/protocol settings from validated connection data.

use crate::config::Config;
use crate::config::Protocol;
use serde_json::Value;
use serde_json::json;

pub fn xray_config(c: &Config, p: &Protocol, pin: Option<&str>) -> Value {
    let addr = c.get("dial-address", &p.address);
    let settings = match p.protocol.as_str() {
        "vmess" => {
            json!({"vnext":[{"address":addr,"port":p.port,"users":[{"id":p.uuid,"alterId":0,"security":p.cipher}]}]})
        }
        "vless" => {
            json!({"vnext":[{"address":addr,"port":p.port,"users":[{"id":p.uuid,"encryption":"none","flow":p.flow}]}]})
        }
        "trojan" => json!({"servers":[{"address":addr,"port":p.port,"password":p.uuid}]}),
        _ => {
            json!({"servers":[{"address":addr,"port":p.port,"password":p.uuid,"method":p.cipher}]})
        }
    };
    let mut stream = json!({"network":p.network,"security":p.security});
    match p.network.as_str() {
        "ws" => {
            stream["wsSettings"] = json!({"path":p.path});
            if !p.host.is_empty() {
                stream["wsSettings"]["headers"] = json!({"Host":p.host});
            }
        }
        "grpc" => stream["grpcSettings"] = json!({"serviceName":p.service_name,"multiMode":false}),
        "http" | "h2" => {
            stream["httpSettings"] = json!({"path":p.path});
            if !p.host.is_empty() {
                stream["httpSettings"]["host"] = json!([p.host]);
            }
        }
        "httpupgrade" => stream["httpupgradeSettings"] = json!({"host":p.host,"path":p.path}),
        "xhttp" => {
            stream["xhttpSettings"] = json!({"host":p.host,"path":p.path,"mode":p.xhttp_mode});
            if !p.xhttp_extra.is_null() {
                stream["xhttpSettings"]["extra"] = p.xhttp_extra.clone();
            }
        }
        _ => stream["tcpSettings"] = json!({"header":{"type":"none"}}),
    }
    if p.security == "tls" {
        let mut tls = json!({"serverName":p.effective_sni});
        if let Some(pin) = pin {
            tls["pinnedPeerCertSha256"] = json!(pin);
        }
        if !p.fingerprint.is_empty() && p.fingerprint != "none" {
            tls["fingerprint"] = json!(p.fingerprint);
        }
        if !p.alpn.is_empty() {
            tls["alpn"] = json!(p.alpn);
        }
        if let Some(v) = match c.get("tls-version", "auto") {
            "tls1.2" => Some("1.2"),
            "tls1.3" => Some("1.3"),
            _ => None,
        } {
            tls["minVersion"] = json!(v);
            tls["maxVersion"] = json!(v);
        }
        stream["tlsSettings"] = tls;
    } else if p.security == "reality" {
        stream["realitySettings"] = json!({"serverName":p.effective_sni,"fingerprint":if p.fingerprint.is_empty(){"chrome"}else{&p.fingerprint},"password":p.reality_public_key,"shortId":p.reality_short_id,"spiderX":p.reality_spider_x,"show":false});
    }
    // domainStrategy AsIs: the only domain rule is geosite:private, and there
    // are no IP rules, so IPIfNonMatch would only make Xray resolve unmatched
    // domains with the local resolver before routing (a DNS leak outside the
    // tunnel). With AsIs, domain destinations are passed to the outbound
    // server, which resolves them remotely; geosite:private names still match
    // by domain and go direct as intended. The explicit dns section pins
    // Xray's internal resolver (used for any name Xray itself must resolve)
    // to the configured server instead of the system resolver. In TUN mode
    // sing-box additionally hijacks port 53 into the tunnel, so application
    // DNS never reaches the physical interface either way. Packet-capture
    // confirmation on a real network remains a live check.
    // policy: handshake/idle limits raised for lossy links (Xray defaults are
    // handshake 60s, connIdle 300s, uplink/downlinkOnly 1s); bufferSize is
    // capped well below the 10240 KiB default to bound per-connection memory.
    let mut config = json!({"log":{"loglevel":c.xray_log_level()},"dns":{"servers":c.tun_dns_servers(),"disableCache":false},"policy":{"levels":{"0":{"handshake":90,"connIdle":600,"uplinkOnly":5,"downlinkOnly":5,"bufferSize":2048}}},"inbounds":[{"listen":"127.0.0.1","port":c.socks_port(),"protocol":"socks","settings":{"auth":"noauth","udp":true}}],"outbounds":[{"protocol":p.protocol,"settings":settings,"streamSettings":stream},{"protocol":"freedom","tag":"direct"}],"routing":{"domainStrategy":"AsIs","rules":[{"type":"field","outboundTag":"direct","domain":["geosite:private"]}]}});
    if c.boolean("block-doh") {
        // Opt-in best-effort DoH/DoT block (see cores::tun list rationale).
        // Xray rule precedence: these are inserted before the geosite:private
        // direct rule, after block-quic when both are on.
        if !config["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|o| o["tag"] == "block-doh")
        {
            config["outbounds"]
                .as_array_mut()
                .unwrap()
                .push(json!({"protocol":"blackhole","tag":"block-doh"}));
        }
        let rules = config["routing"]["rules"].as_array_mut().unwrap();
        rules.insert(
            0,
            json!({"type":"field","port":"853","outboundTag":"block-doh"}),
        );
        rules.insert(0, json!({"type":"field","domain":super::DOH_BLOCK_DOMAINS.iter().map(|d| format!("domain:{d}")).collect::<Vec<_>>(),"port":"443","outboundTag":"block-doh"}));
        rules.insert(0, json!({"type":"field","ip":super::DOH_BLOCK_IPS,"port":"443","outboundTag":"block-doh"}));
    }
    if c.boolean("block-quic") {
        config["outbounds"]
            .as_array_mut()
            .unwrap()
            .push(json!({"protocol":"blackhole","tag":"block-quic"}));
        config["routing"]["rules"].as_array_mut().unwrap().insert(
            0,
            json!({"type":"field","network":"udp","port":"443","outboundTag":"block-quic"}),
        );
    }
    config
}

#[cfg(test)]
mod tests {
    use super::*;
    fn config(extra: &[&str]) -> Config {
        let mut args: Vec<String> = ["-mode", "xray", "-v2ray-link",
            "vless://00000000-0000-0000-0000-000000000001@example.com:443?security=tls&sni=example.com"]
            .iter().map(|s| s.to_string()).collect();
        args.extend(extra.iter().map(|s| s.to_string()));
        Config::parse(&args).unwrap()
    }
    #[test]
    fn xray_dns_lists_primary_and_secondary() {
        let c = config(&["-tun-dns-server-2", "9.9.9.9"]);
        let v = xray_config(&c, &c.protocol().unwrap(), None);
        assert_eq!(v["dns"]["servers"], json!(["1.1.1.1", "9.9.9.9"]));
        let c = config(&[]);
        let v = xray_config(&c, &c.protocol().unwrap(), None);
        assert_eq!(v["dns"]["servers"], json!(["1.1.1.1"]));
    }
    #[test]
    fn xray_block_doh_is_opt_in_and_precedes_private_direct() {
        let c = config(&["-block-doh"]);
        let v = xray_config(&c, &c.protocol().unwrap(), None);
        let rules = v["routing"]["rules"].as_array().unwrap();
        assert_eq!(rules[0]["outboundTag"], "block-doh");
        assert!(rules.iter().any(|r| r["port"] == "853"));
        assert_eq!(rules.last().unwrap()["domain"], json!(["geosite:private"]));
        let c = config(&[]);
        let v = xray_config(&c, &c.protocol().unwrap(), None);
        assert!(
            !v["routing"]["rules"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["outboundTag"] == "block-doh")
        );
    }
}
