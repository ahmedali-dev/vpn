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

/// Adds a rule-set file with the upstream addresses to a Linux TUN config.
/// `route_exclude_address` is fixed for the lifetime of the TUN; sing-box
/// reloads this file, so a server that moved can be reached without removing
/// the TUN. The process has to keep the returned file.
pub fn attach_upstreams_file(
    config: &mut Value,
    excluded: &[String],
) -> anyhow::Result<tempfile::NamedTempFile> {
    let file = upstreams_file(None, excluded)?;
    config["inbounds"][0]["route_exclude_address_set"] = json!(["upstreams"]);
    config["route"]["rule_set"] = json!([
        {"type":"local","tag":"upstreams","format":"source","path":file.path()}
    ]);
    Ok(file)
}

/// Replaces the content in one step: sing-box never reads half a file.
pub fn replace_upstreams_file(
    current: &mut tempfile::NamedTempFile,
    excluded: &[String],
) -> anyhow::Result<()> {
    let next = upstreams_file(current.path().parent(), excluded)?;
    std::fs::rename(next.path(), current.path())?;
    // The new content now lives at the old path, which `current` removes.
    let _ = next.into_temp_path().keep();
    Ok(())
}

fn upstreams_file(
    directory: Option<&std::path::Path>,
    excluded: &[String],
) -> anyhow::Result<tempfile::NamedTempFile> {
    use std::io::Write;
    let mut builder = tempfile::Builder::new();
    builder.prefix("tunnelnest-").suffix(".json");
    let mut file = match directory {
        Some(directory) => builder.tempfile_in(directory)?,
        None => builder.tempfile()?,
    };
    file.write_all(&serde_json::to_vec(
        &json!({"version":3,"rules":[{"ip_cidr":excluded}]}),
    )?)?;
    file.flush()?;
    Ok(file)
}

pub fn tun_config(c: &Config, excluded: &[String], platform: &str) -> anyhow::Result<Value> {
    let ssh = c.mode() == "ssh";
    let ipv4 = c.ipv4_only();
    let mut inbound = json!({"type":"tun","tag":"device","address":["172.30.111.1/30","fdfe:dcba:9876::1/126"],"mtu":c.number("tun-mtu",1500).unwrap_or(1500),"auto_route":true,"strict_route":true,"route_exclude_address":excluded});
    let settings = crate::tun::Settings::from_config(c)?;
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
    //      A WireGuard server without IPv6 rejects IPv6 at the same place.
    //   Final: proxy.
    let forwarder_port: u16 = c.get("dns-forwarder-port", "0").parse().unwrap_or(0);
    let mut rules = vec![json!({"port":53,"action":"hijack-dns"})];
    if forwarder_port > 0 {
        // The DNS forwarder is a loopback service: sing-box must dial
        // it directly, never capture it into the TUN/proxy. DNS hijack
        // (port 53) still wins first; the forwarder port is not 53.
        rules.push(json!({"ip_cidr":["127.0.0.1/32"],"action":"route","outbound":"loopback"}));
    }
    if c.boolean("block-quic") {
        rules.push(json!({"network":"udp","port":443,"action":"reject"}));
    }
    if c.boolean("block-doh") {
        rules.push(json!({"ip_cidr":DOH_BLOCK_IPS,"port":443,"action":"reject"}));
        rules.push(json!({"domain_suffix":DOH_BLOCK_DOMAINS,"port":443,"action":"reject"}));
        rules.push(json!({"port":853,"action":"reject"}));
    }
    let policy = c.routing_rules()?;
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
    } else if ipv4 {
        // Refused at once, so that apps with a remembered IPv6 address change
        // to IPv4. SSH finds the name of such a connection instead.
        rules.push(json!({"ip_version":6,"action":"reject"}));
    }
    // HTTPS/SVCB records can contain IPv6 hints even when AAAA is filtered.
    // Empty successful answers let clients fall back to ordinary IPv4 DNS.
    let dns_rules = if ipv4 {
        vec![json!({"query_type":["AAAA","HTTPS","SVCB"],"action":"predefined","rcode":"NOERROR"})]
    } else {
        vec![]
    };
    let mut outbounds = vec![outbound];
    if forwarder_port > 0 {
        // Dedicated NON-EMPTY direct outbound for the loopback DNS
        // forwarder only. sing-box FATALs at runtime on a DNS detour
        // to an empty direct outbound, and on the user's Mac (5.4.1)
        // it FATALed even with no detour field: the 127.0.0.1/32
        // route rule resolved the DNS dialer to the empty "direct"
        // outbound. bind_interface + connect_timeout make this
        // outbound non-empty and pin it to loopback; the generic
        // "direct" outbound below stays unbound for LAN/user rules.
        let mut loopback = json!({"type":"direct","tag":"loopback","connect_timeout":"5s"});
        match platform {
            "macos" => loopback["bind_interface"] = json!("lo0"),
            "linux" => loopback["bind_interface"] = json!("lo"),
            _ => {}
        }
        outbounds.push(loopback);
    }
    if c.boolean("bypass-lan")
        || policy
            .iter()
            .any(|r| r.action == crate::routing::Action::Direct)
    {
        outbounds.push(json!({"type":"direct","tag":"direct"}));
    }
    // DNS: sing-box has no DNS-server failover (`final` is a default,
    // not a fallback; a transport error fails the query even with
    // other servers listed). So when the session DNS forwarder is
    // running (dns-forwarder-port set by the orchestrator), sing-box
    // points at it over a direct loopback connection and the
    // forwarder races primary+secondary resolvers through the
    // tunnel SOCKS proxy with cache/stale/SERVFAIL-fast semantics —
    // queries never touch the local resolver. Without a forwarder
    // (config generation in tests/tools), fall back to listing the
    // resolvers with the proxy detour as before. No
    // independent_cache: sing-box 1.14 deprecated the field.
    let dns_servers: Vec<Value> = if forwarder_port > 0 {
        // Explicit detour to the dedicated non-empty "loopback"
        // outbound above. History: 5.4.0 detoured to the empty
        // "direct" outbound and sing-box FATALed; 5.4.1 omitted the
        // detour but kept a 127.0.0.1/32 -> direct route rule and
        // the Mac still FATALed identically, while the same config
        // started under Linux sing-box 1.14.9 in the sandbox. The
        // dialer must therefore be pinned explicitly to a non-empty
        // loopback outbound on every platform. The forwarder itself
        // races resolvers through the tunnel, so queries never
        // touch the local resolver.
        vec![
            json!({"type":"tcp","tag":"tunnel-dns","server":"127.0.0.1","server_port":forwarder_port,"detour":"loopback","connect_timeout":"5s"}),
        ]
    } else {
        c.tun_dns_servers()
            .iter()
            .enumerate()
            .map(|(index, server)| {
                json!({"type":"tcp","tag":if index == 0 {"tunnel-dns"} else {"tunnel-dns-2"},"server":server,"detour":"proxy","connect_timeout":"5s"})
            })
            .collect()
    };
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
    Ok(config)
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
    fn the_upstreams_file_is_replaced_in_place_and_removed() {
        let mut v = tun_config(&config(&[]), &["192.0.2.1/32".into()], "linux").unwrap();
        let mut file = attach_upstreams_file(&mut v, &["192.0.2.1/32".into()]).unwrap();
        let path = std::path::PathBuf::from(v["route"]["rule_set"][0]["path"].as_str().unwrap());
        assert_eq!(
            v["inbounds"][0]["route_exclude_address_set"][0],
            v["route"]["rule_set"][0]["tag"]
        );
        let read = || -> Value { serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap() };
        assert_eq!(read()["rules"][0]["ip_cidr"], json!(["192.0.2.1/32"]));
        let both = ["192.0.2.1/32".to_string(), "192.0.2.2/32".to_string()];
        replace_upstreams_file(&mut file, &both).unwrap();
        assert_eq!(read()["rules"][0]["ip_cidr"], json!(both));
        drop(file);
        assert!(!path.exists());
    }

    #[test]
    fn a_wireguard_server_without_ipv6_offers_ipv4_only() {
        let key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        let build = |address: &str| {
            let text = format!(
                "[Interface]\nAddress = {address}\nPrivateKey = {key}\n[Peer]\nPublicKey = {key}\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = 192.0.2.1:1024\n"
            );
            let args = ["-mode", "wireguard", "-wg-config", &text, "-tun"].map(String::from);
            tun_config(&Config::parse(&args).unwrap(), &[], "linux").unwrap()
        };
        let reject = json!({"ip_version":6,"action":"reject"});
        let only_v4 = build("192.168.6.134/32");
        assert_eq!(only_v4["dns"]["strategy"], "ipv4_only");
        assert_eq!(only_v4["dns"]["rules"][0]["query_type"][0], "AAAA");
        let rules = only_v4["route"]["rules"].as_array().unwrap();
        assert_eq!(rules[0]["action"], "hijack-dns");
        assert_eq!(rules.last(), Some(&reject));

        let both = build("192.168.6.134/32, fd00::2/128");
        assert_eq!(both["dns"]["strategy"], "prefer_ipv4");
        assert!(!both["route"]["rules"].as_array().unwrap().contains(&reject));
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
        let v = tun_config(&c, &[], "linux").unwrap();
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
        let v = tun_config(&config(&["-tun-dns-server-2", "9.9.9.9"]), &[], "linux").unwrap();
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
        // Default now includes the secondary resolver.
        let v = tun_config(&config(&[]), &[], "linux").unwrap();
        let servers = v["dns"]["servers"].as_array().unwrap();
        assert_eq!(servers.len(), 2);
        assert_eq!(servers[1]["server"], "9.9.9.9");
        // Explicit disable: single server.
        let v = tun_config(&config(&["-tun-dns-server-2", ""]), &[], "linux").unwrap();
        assert_eq!(v["dns"]["servers"].as_array().unwrap().len(), 1);
        // With the session forwarder, sing-box points at loopback
        // with an explicit detour to the dedicated non-empty
        // "loopback" outbound (5.4.0 empty-direct detour and 5.4.1
        // no-detour both FATALed on the user's Mac).
        let mut c = config(&[]);
        c.flags.insert("dns-forwarder-port".into(), "53535".into());
        let v = tun_config(&c, &[], "linux").unwrap();
        let servers = v["dns"]["servers"].as_array().unwrap();
        assert_eq!(servers.len(), 1);
        assert_eq!(servers[0]["server"], "127.0.0.1");
        assert_eq!(servers[0]["server_port"], 53535);
        assert_eq!(servers[0]["detour"], "loopback");
        assert!(
            v["route"]["rules"].as_array().unwrap().iter().any(|r| {
                r["ip_cidr"] == json!(["127.0.0.1/32"]) && r["outbound"] == "loopback"
            })
        );
        let loopback = v["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "loopback")
            .expect("loopback outbound");
        assert_eq!(loopback["type"], "direct");
        assert_eq!(loopback["bind_interface"], "lo");
        assert_eq!(loopback["connect_timeout"], "5s");
        // No empty direct outbound is referenced by DNS or loopback.
        assert!(
            !v["outbounds"]
                .as_array()
                .unwrap()
                .iter()
                .any(|o| o["tag"] == "direct")
        );
        // macOS binds lo0.
        let v = tun_config(&c, &[], "macos").unwrap();
        assert_eq!(v["dns"]["servers"][0]["detour"], "loopback");
        assert_eq!(
            v["outbounds"]
                .as_array()
                .unwrap()
                .iter()
                .find(|o| o["tag"] == "loopback")
                .unwrap()["bind_interface"],
            "lo0"
        );
    }
    /// Gate that was missing when the detour FATAL shipped twice:
    /// generated macOS/Linux configs (with DNS forwarder) must pass
    /// the real sing-box binary's check AND actually RUN without
    /// the runtime FATAL (`check` alone passes the broken config).
    /// Runs when SING_BOX_BIN is set; skips otherwise. The TUN
    /// inbound is replaced with a loopback SOCKS inbound for the
    /// run (sandbox has no TUN permission); dns/outbounds/route are
    /// byte-identical to the generated config, except the macOS
    /// bind_interface lo0 is mapped to lo so it can run on Linux.
    #[test]
    fn generated_configs_pass_sing_box_check_when_binary_available() {
        let Ok(bin) = std::env::var("SING_BOX_BIN") else {
            return;
        };
        for platform in ["macos", "linux"] {
            let mut c = config(&[]);
            c.flags.insert("dns-forwarder-port".into(), "53535".into());
            let v = tun_config(&c, &["203.0.113.10/32".into()], platform).unwrap();
            let path = std::env::temp_dir().join(format!(
                "tunnelnest-singbox-check-{platform}-{}.json",
                std::process::id()
            ));
            std::fs::write(&path, serde_json::to_string_pretty(&v).unwrap()).unwrap();
            let out = std::process::Command::new(&bin)
                .args(["check", "-c"])
                .arg(&path)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "sing-box check failed for {platform}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            // Runtime gate: same dns/outbounds/route, TUN inbound
            // swapped out. A detour FATAL exits within milliseconds.
            let mut run_cfg = v.clone();
            run_cfg["inbounds"] =
                json!([{"type":"socks","tag":"in","listen":"127.0.0.1","listen_port":0}]);
            if platform == "macos" {
                for outbound in run_cfg["outbounds"].as_array_mut().unwrap() {
                    if outbound["bind_interface"] == "lo0" {
                        outbound["bind_interface"] = json!("lo");
                    }
                }
            }
            std::fs::write(&path, serde_json::to_string_pretty(&run_cfg).unwrap()).unwrap();
            let mut child = std::process::Command::new(&bin)
                .args(["run", "-c"])
                .arg(&path)
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            std::thread::sleep(std::time::Duration::from_millis(1500));
            let exited = child.try_wait().unwrap();
            let _ = child.kill();
            let out = child.wait_with_output().unwrap();
            let _ = std::fs::remove_file(&path);
            assert!(
                exited.is_none(),
                "sing-box run exited early for {platform}: {}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
    #[test]
    fn block_doh_is_opt_in() {
        let v = tun_config(&config(&[]), &[], "linux").unwrap();
        assert!(
            !v["route"]["rules"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r["port"] == 853)
        );
        let v = tun_config(&config(&["-block-doh"]), &[], "linux").unwrap();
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
