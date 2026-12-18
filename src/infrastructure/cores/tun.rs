//! Networking core tun service.
//!
//! Generates sing-box capture, DNS, routing and upstream-exclusion settings.

use crate::config::Config;
use serde_json::Value;
use serde_json::json;

/// Known public DoH resolver addresses blocked by the opt-in `block-doh`
/// setting (TCP/UDP 443 to these IPs, plus TCP/UDP 853 DoT to anywhere, plus
/// the hostnames below). Best-effort by construction: providers rotate
/// addresses and any HTTPS endpoint can serve DoH, so this list reduces
/// accidental policy bypass (e.g. browser-default DoH defeating
/// `ssh-ipv4-only` AAAA filtering), it does not guarantee containment.
/// The configured tunnel DNS servers themselves are exempted by port: the
/// hijacked resolver is reached on TCP 53 through the proxy, never 443/853.
pub const DOH_BLOCK_IPS: &[&str] = &[
    "1.1.1.1/32",
    "1.0.0.1/32",
    "2606:4700:4700::1111/128",
    "2606:4700:4700::1001/128",
    "8.8.8.8/32",
    "8.8.4.4/32",
    "2001:4860:4860::8888/128",
    "2001:4860:4860::8844/128",
    "9.9.9.9/32",
    "149.112.112.112/32",
    "2620:fe::fe/128",
    "94.140.14.14/32",
    "94.140.15.15/32",
    "208.67.222.222/32",
    "208.67.220.220/32",
];
pub const DOH_BLOCK_DOMAINS: &[&str] = &[
    "cloudflare-dns.com",
    "dns.google",
    "dns.quad9.net",
    "doh.opendns.com",
    "dns.adguard-dns.com",
    "dns.nextdns.io",
    "mozilla.cloudflare-dns.com",
    "chrome.cloudflare-dns.com",
    "dns10.quad9.net",
    "doh.cleanbrowsing.org",
];

pub fn tun_config(c: &Config, excluded: &[String], platform: &str) -> Value {
    let ssh = c.mode() == "ssh";
    let ipv4 = ssh && c.boolean("ssh-ipv4-only");
    let mut inbound = json!({"type":"tun","tag":"device","address":["172.30.111.1/30","fdfe:dcba:9876::1/126"],"mtu":c.number("tun-mtu",1500).unwrap_or(1500),"auto_route":true,"strict_route":true,"route_exclude_address":excluded});
    let settings = crate::tun::Settings::from_config(c).expect("validated TUN settings");
    inbound["address"] = json!(
        settings
            .addresses
            .iter()
            .map(|a| a.cidr())
            .collect::<Vec<_>>()
    );
    if settings.stack != "auto" {
        inbound["stack"] = json!(settings.stack);
    }
    if platform != "macos" {
        inbound["interface_name"] = json!("TunnelNest");
    }
    if platform == "linux" {
        inbound["auto_redirect"] = json!(true);
    }
    let mut outbound = json!({"type":"socks","tag":"proxy","server":"127.0.0.1","server_port":c.socks_port(),"version":"5"});
    // Route-rule precedence (first match wins in sing-box; pinned by tests):
    //   1. DNS hijack (port 53) — always first, nothing may bypass it.
    //   2. Sniff (only with domain rules; non-terminal, annotates the flow).
    //   3. block-quic (UDP/443 reject) — overrides user rules for QUIC.
    //   4. block-doh (opt-in DoH/DoT reject) — overrides user rules.
    //   5. User routing rules, in profile order (direct/proxy/block).
    //   6. bypass-lan (private IPs direct) — user rules override it.
    //   7. SSH-mode UDP reject — last, so an explicit user direct rule for
    //      UDP still works while proxied UDP (impossible over SSH) rejects.
    //   Final: proxy.
    let mut rules = vec![json!({"port":53,"action":"hijack-dns"})];
    if c.boolean("block-quic") {
        rules.push(json!({"network":"udp","port":443,"action":"reject"}));
    }
    if c.boolean("block-doh") {
        rules.push(json!({"ip_cidr":DOH_BLOCK_IPS,"port":443,"action":"reject"}));
        rules.push(json!({"domain_suffix":DOH_BLOCK_DOMAINS,"port":443,"action":"reject"}));
        rules.push(json!({"port":853,"action":"reject"}));
    }
    let policy = c.routing_rules().expect("validated routing rules");
    if policy
        .iter()
        .any(|r| r.kind == crate::routing::Match::Domain)
    {
        rules.insert(
            1,
            json!({"action":"sniff","sniffer":["http","tls","quic"],"timeout":"300ms"}),
        );
    }
    rules.extend(crate::routing::core_rules(&policy, ssh));
    if c.boolean("bypass-lan") {
        rules.push(json!({"ip_is_private":true,"action":"route","outbound":"direct"}));
    }
    if ssh {
        outbound["network"] = json!("tcp");
        rules.push(json!({"network":"udp","action":"reject"}));
    }
    // HTTPS/SVCB records can contain IPv6 hints even when AAAA is filtered.
    // Empty successful answers let clients fall back to ordinary IPv4 DNS.
    let dns_rules = if ipv4 {
        vec![json!({"query_type":["AAAA","HTTPS","SVCB"],"action":"predefined","rcode":"NOERROR"})]
    } else {
        vec![]
    };
    let mut outbounds = vec![outbound];
    if c.boolean("bypass-lan")
        || policy
            .iter()
            .any(|r| r.action == crate::routing::Action::Direct)
    {
        outbounds.push(json!({"type":"direct","tag":"direct"}));
    }
    // DNS servers are validated profile settings (primary default 1.1.1.1,
    // optional secondary), always reached over TCP through the proxy detour
    // so queries stay in the tunnel — fallback never touches the local
    // resolver. Upstream sing-box has no automatic DNS-server failover:
    // `final` names the default server and a transport error fails the
    // query even with other servers listed. The secondary is therefore
    // listed (and used for real failover by Xray's DNS), while the health
    // probe classification prevents a resolver outage from restarting a
    // healthy tunnel. No independent_cache: sing-box 1.14 deprecated the
    // field (removed in 1.16; fetch-cores pulls the latest stable core).
    let dns_servers: Vec<Value> = c
        .tun_dns_servers()
        .iter()
        .enumerate()
        .map(|(index, server)| {
            json!({"type":"tcp","tag":if index == 0 {"tunnel-dns"} else {"tunnel-dns-2"},"server":server,"detour":"proxy"})
        })
        .collect();
    let mut config = json!({"log":{"level":"info","timestamp":true},"inbounds":[inbound],"outbounds":outbounds,"dns":{"servers":dns_servers,"rules":dns_rules,"final":"tunnel-dns","strategy":if ipv4{"ipv4_only"}else{"prefer_ipv4"}},"route":{"auto_detect_interface":true,"rules":rules,"final":"proxy"}});
    if !policy.is_empty() {
        config["route"]["default_domain_resolver"] = json!("tunnel-dns");
    }
    if policy
        .iter()
        .any(|r| r.kind == crate::routing::Match::Domain)
    {
        config["dns"]["reverse_mapping"] = json!(true);
    }
    config
}

#[cfg(test)]
mod tests {
    use super::*;
    fn config(extra: &[&str]) -> Config {
        let mut args: Vec<String> = [
            "-H",
            "example.com",
            "-P",
            "22",
            "-u",
            "u",
            "-p",
            "p",
            "-tun",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        args.extend(extra.iter().map(|s| s.to_string()));
        Config::parse(&args).unwrap()
    }
    #[test]
    fn rule_precedence_is_pinned() {
        let c = config(&[
            "-block-quic",
            "-block-doh",
            "-bypass-lan",
            "-routing-rules",
            r#"[{"kind":"domain","value":"example.com","action":"direct"}]"#,
        ]);
        let v = tun_config(&c, &[], "linux");
        let rules = v["route"]["rules"].as_array().unwrap();
        let kinds: Vec<String> = rules
            .iter()
            .map(|r| {
                if r["action"] == "hijack-dns" {
                    "hijack".into()
                } else if r["action"] == "sniff" {
                    "sniff".into()
                } else if r["network"] == "udp" && r["port"] == 443 {
                    "block-quic".into()
                } else if r.get("ip_cidr").is_some() {
                    "block-doh-ip".into()
                } else if r
                    .get("domain_suffix")
                    .is_some_and(|d| d.as_array().is_some_and(|a| a.len() > 1))
                {
                    "block-doh-domain".into()
                } else if r["port"] == 853 {
                    "block-dot".into()
                } else if r.get("domain_suffix").is_some() {
                    "user".into()
                } else if r["ip_is_private"] == true {
                    "bypass-lan".into()
                } else if r["network"] == "udp" {
                    "ssh-udp-reject".into()
                } else {
                    format!("other:{r}")
                }
            })
            .collect();
        assert_eq!(
            kinds,
            vec![
                "hijack",
                "sniff",
                "block-quic",
                "block-doh-ip",
                "block-doh-domain",
                "block-dot",
                "user",
                "bypass-lan",
                "ssh-udp-reject"
            ]
        );
        assert_eq!(v["route"]["final"], "proxy");
    }
    #[test]
    fn secondary_dns_is_listed_in_tunnel_only() {
        let v = tun_config(&config(&["-tun-dns-server-2", "9.9.9.9"]), &[], "linux");
        let servers = v["dns"]["servers"].as_array().unwrap();
        assert_eq!(servers.len(), 2);
        assert_eq!(servers[0]["server"], "1.1.1.1");
        assert_eq!(servers[1]["server"], "9.9.9.9");
        assert!(
            servers
                .iter()
                .all(|s| s["detour"] == "proxy" && s["type"] == "tcp")
        );
        assert_eq!(v["dns"]["final"], "tunnel-dns");
        // Default: single server, unchanged from before.
        let v = tun_config(&config(&[]), &[], "linux");
        assert_eq!(v["dns"]["servers"].as_array().unwrap().len(), 1);
    }
    #[test]
    fn block_doh_is_opt_in() {
        let v = tun_config(&config(&[]), &[], "linux");
        assert!(
            !v["route"]["rules"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["port"] == 853)
        );
        let v = tun_config(&config(&["-block-doh"]), &[], "linux");
        let rules = v["route"]["rules"].as_array().unwrap();
        assert!(
            rules
                .iter()
                .any(|r| r["port"] == 853 && r["action"] == "reject")
        );
        // DNS hijack still precedes the DoH block.
        assert_eq!(rules[0]["action"], "hijack-dns");
    }
}
