//! Networking core xray service.
//!
//! Generates Xray transport/TLS/protocol settings from validated connection data.
//!
//! Phase 3 options (all off by default; an untouched profile
//! generates the previous config byte-for-byte in structure):
//! mux, sockopt (tcpFastOpen, tcpKeepAliveInterval, and on Linux
//! tcpMptcp/tcpCongestion), and TLS fragment/noise via a freedom
//! "fragment" outbound used as the proxy outbound's dialerProxy.
//! Fragment/noise are anti-DPI shaping, research-grade with no
//! evasion promise; they change how the outer connection is
//! dialled, never TLS verification inside it.

use crate::config::Config;
use crate::config::Protocol;
use crate::config::XrayOptions;
use serde_json::Value;
use serde_json::json;

/// Tag of the main proxy outbound; its stats counters are
/// `outbound>>>proxy>>>traffic>>>uplink|downlink`.
pub const XRAY_PROXY_TAG: &str = "proxy";
/// Seconds Xray may keep a connection after the server closed it.
const XRAY_UPLINK_ONLY: u64 = 1;
/// Tag of the local StatsService API inbound/outbound pair.
pub const XRAY_API_TAG: &str = "api";

pub fn xray_config(c: &Config, p: &Protocol, pin: Option<&str>) -> Value {
    xray_config_with_stats(c, p, pin, None)
}

/// Generated config, optionally with the Xray stats service enabled
/// on a caller-allocated loopback port.
///
/// With `stats_port`, the config gains: top-level `stats`, an `api`
/// section exposing only `StatsService` (no HandlerService — nothing
/// local can reconfigure the core), `policy.system` outbound/inbound
/// traffic stats, a loopback-only dokodemo-door inbound tagged `api`,
/// and a first routing rule sending that inbound to the `api`
/// outbound. The main outbound is tagged `proxy` so its downlink
/// counter can feed the load-aware health gate (download bytes only,
/// same proof-of-life rule as SSH mode). The API port is loopback
/// only; local processes could read traffic counters, nothing more.
///
/// Without a port (custom configs, allocation failure) the previous
/// config is generated unchanged and byte counters stay unavailable.
pub fn xray_config_with_stats(
    c: &Config,
    p: &Protocol,
    pin: Option<&str>,
    stats_port: Option<u16>,
) -> Value {
    let options = c.xray_options();
    let settings = server_settings(c, p);
    let mut stream = transport_settings(p);
    add_security(&mut stream, c, p, pin);
    add_socket_options(&mut stream, &options);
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
    // connIdle follows conn-idle-timeout (0/disabled maps to 24h, the
    // closest Xray equivalent). downlinkOnly (the client finished sending
    // and waits for the reply) follows the half-close grace. uplinkOnly must
    // stay short: Xray tells the client that the server has finished only
    // when it expires, so a download that ends by closing the connection
    // would appear stuck at 100% for that long.
    let conn_idle = c.conn_idle_timeout().map(|d| d.as_secs()).unwrap_or(86400);
    let half_close = c.conn_half_close_timeout().as_secs();
    // Explicit DNS servers with explicit timeoutMs: Xray v26.12.22
    // regression #7739 makes the *implicit* localhost DNS client
    // (dns block with no servers) fail immediately with timeoutMs==0.
    // Our config always listed explicit servers, so it never took
    // that path; pinning timeoutMs=4000 (the core's own NewClient
    // default) keeps that explicit and immune to default changes.
    let dns_servers: Vec<Value> = c
        .tun_dns_servers()
        .iter()
        .map(|server| json!({"address": server, "timeoutMs": 4000}))
        .collect();
    let mut config = json!({"log":{"loglevel":c.xray_log_level()},"dns":{"servers":dns_servers,"disableCache":false},"policy":{"levels":{"0":{"handshake":90,"connIdle":conn_idle,"uplinkOnly":half_close.min(XRAY_UPLINK_ONLY),"downlinkOnly":half_close,"bufferSize":2048}}},"inbounds":[{"listen":"127.0.0.1","port":c.socks_port(),"protocol":"socks","settings":{"auth":"noauth","udp":true}}],"outbounds":[{"protocol":p.protocol,"tag":XRAY_PROXY_TAG,"settings":settings,"streamSettings":stream},{"protocol":"freedom","tag":"direct"}],"routing":{"domainStrategy":"AsIs","rules":[{"type":"field","outboundTag":"direct","domain":["geosite:private"]}]}});
    add_dialer_options(&mut config, &options);
    if let Some(port) = stats_port {
        add_stats(&mut config, port);
    }
    add_blocks(&mut config, c);
    config
}

fn server_settings(c: &Config, p: &Protocol) -> Value {
    let addr = c.get("dial-address", &p.address);
    // Xray v26.12.22 removed nested outbound settings
    // (`settings.vnext[]` for VMess/VLESS, `settings.servers[]` for
    // Trojan/Shadowsocks); the flat form puts address/port and the
    // single user's fields directly in `settings`. Verified against
    // the pinned core: old nested config exits 23 with the removal
    // error, flat passes `xray run -test` for every protocol.
    match p.protocol.as_str() {
        "vmess" => {
            json!({"address":addr,"port":p.port,"id":p.uuid,"alterId":0,"security":p.cipher})
        }
        "vless" => {
            json!({"address":addr,"port":p.port,"id":p.uuid,"encryption":"none","flow":p.flow})
        }
        "trojan" => json!({"address":addr,"port":p.port,"password":p.uuid}),
        _ => {
            json!({"address":addr,"port":p.port,"password":p.uuid,"method":p.cipher})
        }
    }
}

fn transport_settings(p: &Protocol) -> Value {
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
    stream
}

fn add_security(stream: &mut Value, c: &Config, p: &Protocol, pin: Option<&str>) {
    if p.security == "tls" {
        let mut tls = json!({"serverName":p.effective_sni});
        if let Some(pin) = pin {
            tls["pinnedPeerCertSha256"] = json!(pin);
        }
        if !p.fingerprint.is_empty() && p.fingerprint != "none" {
            tls["fingerprint"] = json!(p.fingerprint);
        }
        if !p.alpn.is_empty() {
            // WebSocket and HTTP Upgrade exist only in HTTP/1.1. A server that
            // is offered h2 as well picks it, and the connection then fails.
            let upgrades = ["ws", "httpupgrade"].contains(&p.network.as_str());
            tls["alpn"] = if upgrades {
                json!(["http/1.1"])
            } else {
                json!(p.alpn)
            };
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
}

fn add_socket_options(stream: &mut Value, options: &XrayOptions) {
    if options.sockopt() {
        let mut sockopt = json!({});
        if options.tcp_fast_open {
            sockopt["tcpFastOpen"] = json!(true);
        }
        if let Some(interval) = options.tcp_keep_alive_interval {
            sockopt["tcpKeepAliveInterval"] = json!(interval);
        }
        // MPTCP and congestion-control selection are Linux socket
        // options in Xray; emitting them on other platforms can
        // make the core reject the config, so they are only
        // generated on Linux builds (the setting is still stored
        // and shared, and takes effect on Linux).
        #[cfg(target_os = "linux")]
        {
            if options.tcp_mptcp {
                sockopt["tcpMptcp"] = json!(true);
            }
            if !options.tcp_congestion.is_empty() {
                sockopt["tcpCongestion"] = json!(options.tcp_congestion);
            }
        }
        if options.fragment() || !options.noise.is_empty() {
            sockopt["dialerProxy"] = json!("fragment");
        }
        if !sockopt.as_object().is_some_and(|o| o.is_empty()) {
            stream["sockopt"] = sockopt;
        }
    } else if options.fragment() || !options.noise.is_empty() {
        stream["sockopt"] = json!({"dialerProxy": "fragment"});
    }
}

/// Connection sharing, and the extra dialer that splits the first packets.
fn add_dialer_options(config: &mut Value, options: &XrayOptions) {
    if options.mux {
        // Xray v26.12.22 ignores outbound-level `mux`; multiplexing
        // is read from `settings.multiplex` with maxInnerConns
        // (was mux.concurrency). xudpMaxInnerConns 0 preserves the
        // previous behaviour of not multiplexing UDP.
        config["outbounds"][0]["settings"]["multiplex"] = json!({
            "maxInnerConns": options.mux_concurrency,
            "xudpMaxInnerConns": 0
        });
    }
    if options.fragment() || !options.noise.is_empty() {
        // Freedom dialer that fragments the first TLS flight
        // and/or injects noise packets. Defaults match the
        // documented Xray examples; unset fields use them.
        let mut settings = json!({});
        if options.fragment() {
            settings["fragment"] = json!({
                "packets": if options.fragment_packets.is_empty() { "tlshello" } else { &options.fragment_packets },
                "length": if options.fragment_length.is_empty() { "50-100" } else { &options.fragment_length },
                "interval": if options.fragment_interval.is_empty() { "10-20" } else { &options.fragment_interval },
            });
        }
        if !options.noise.is_empty()
            && let Ok((kind, packet, delay)) = crate::config::parse_noise(&options.noise)
        {
            // v26.12.22 removed freedom `noise`; it is `noises` now.
            settings["noises"] = json!([{"type": kind, "packet": packet, "delay": delay}]);
        }
        if let Some(outbounds) = config["outbounds"].as_array_mut() {
            outbounds.push(json!({
                "protocol": "freedom",
                "tag": "fragment",
                "settings": settings,
            }));
        }
    }
}

/// Counters, readable only from this computer.
fn add_stats(config: &mut Value, port: u16) {
    config["stats"] = json!({});
    config["api"] = json!({"tag":XRAY_API_TAG,"services":["StatsService"]});
    config["policy"]["system"] = json!({
        "statsInboundUplink": true,
        "statsInboundDownlink": true,
        "statsOutboundUplink": true,
        "statsOutboundDownlink": true
    });
    if let Some(inbounds) = config["inbounds"].as_array_mut() {
        inbounds.push(json!({
            "listen": "127.0.0.1",
            "port": port,
            "protocol": "dokodemo-door",
            "settings": {"address": "127.0.0.1"},
            "tag": XRAY_API_TAG
        }));
    }
    // API rule first: stats queries must reach the api outbound,
    // never the proxy or the private-direct rule.
    if let Some(rules) = config["routing"]["rules"].as_array_mut() {
        rules.insert(
            0,
            json!({"type":"field","inboundTag":[XRAY_API_TAG],"outboundTag":XRAY_API_TAG}),
        );
    }
}

/// Optional blocks of encrypted DNS and QUIC.
fn add_blocks(config: &mut Value, c: &Config) {
    if c.boolean("block-doh") {
        // Opt-in best-effort DoH/DoT block (see cores::tun list rationale).
        // Xray rule precedence: these are inserted before the geosite:private
        // direct rule, after block-quic when both are on.
        let has_block_doh = config["outbounds"]
            .as_array()
            .is_some_and(|outbounds| outbounds.iter().any(|o| o["tag"] == "block-doh"));
        if !has_block_doh && let Some(outbounds) = config["outbounds"].as_array_mut() {
            outbounds.push(json!({"protocol":"blackhole","tag":"block-doh"}));
        }
        if let Some(rules) = config["routing"]["rules"].as_array_mut() {
            rules.insert(
                0,
                json!({"type":"field","port":"853","outboundTag":"block-doh"}),
            );
            rules.insert(0, json!({"type":"field","domain":super::DOH_BLOCK_DOMAINS.iter().map(|d| format!("domain:{d}")).collect::<Vec<_>>(),"port":"443","outboundTag":"block-doh"}));
            rules.insert(0, json!({"type":"field","ip":super::DOH_BLOCK_IPS,"port":"443","outboundTag":"block-doh"}));
        }
    }
    if c.boolean("block-quic") {
        if let Some(outbounds) = config["outbounds"].as_array_mut() {
            outbounds.push(json!({"protocol":"blackhole","tag":"block-quic"}));
        }
        if let Some(rules) = config["routing"]["rules"].as_array_mut() {
            rules.insert(
                0,
                json!({"type":"field","network":"udp","port":"443","outboundTag":"block-quic"}),
            );
        }
    }
}

/// Cumulative (uplink, downlink) bytes for the proxy outbound, as
/// reported by the core's StatsService. Counters reset when the core
/// restarts; [`StatsDeltaTracker`] turns them into monotonic deltas.
pub type CoreTrafficTotals = (u64, u64);

/// Source of cumulative core traffic totals (see `stats.rs`). Tests drive
/// the same poller logic with a fake source.
pub trait CoreStatsSource: Send {
    fn poll(
        &mut self,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = anyhow::Result<CoreTrafficTotals>> + Send + '_>,
    >;
}

/// Converts cumulative core counters into deltas, tolerating counter
/// resets on core restart (a smaller total counts from zero).
#[derive(Default)]
pub struct StatsDeltaTracker {
    last: Option<CoreTrafficTotals>,
}
impl StatsDeltaTracker {
    /// For a core this process just started: its counters begin at zero, so
    /// traffic before the first poll is counted too.
    pub fn fresh() -> Self {
        Self { last: Some((0, 0)) }
    }
    pub fn delta(&mut self, totals: CoreTrafficTotals) -> CoreTrafficTotals {
        let delta = match self.last {
            None => (0, 0),
            Some((up, down)) => (
                totals
                    .0
                    .saturating_sub(up)
                    .max(if totals.0 < up { totals.0 } else { 0 }),
                totals
                    .1
                    .saturating_sub(down)
                    .max(if totals.1 < down { totals.1 } else { 0 }),
            ),
        };
        self.last = Some(totals);
        delta
    }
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
    fn websocket_servers_are_never_offered_http2() {
        let alpn = |network: &str| {
            let link = format!(
                "vless://00000000-0000-0000-0000-000000000001@example.com:443?security=tls&type={network}&alpn=h2%2Chttp%2F1.1"
            );
            let args = ["-mode", "xray", "-v2ray-link", &link].map(String::from);
            let c = Config::parse(&args).unwrap();
            let v = xray_config(&c, &c.protocol().unwrap(), None);
            v["outbounds"][0]["streamSettings"]["tlsSettings"]["alpn"].clone()
        };
        assert_eq!(alpn("ws"), json!(["http/1.1"]));
        assert_eq!(alpn("httpupgrade"), json!(["http/1.1"]));
        assert_eq!(alpn("tcp"), json!(["h2", "http/1.1"]));
        assert_eq!(alpn("grpc"), json!(["h2", "http/1.1"]));
    }
    #[test]
    fn xray_dns_lists_primary_and_secondary() {
        let c = config(&["-tun-dns-server-2", "9.9.9.9"]);
        let v = xray_config(&c, &c.protocol().unwrap(), None);
        assert_eq!(
            v["dns"]["servers"],
            json!([{"address":"1.1.1.1","timeoutMs":4000},{"address":"9.9.9.9","timeoutMs":4000}])
        );
        // Default secondary now included; Xray DNS uses both.
        let c = config(&[]);
        let v = xray_config(&c, &c.protocol().unwrap(), None);
        assert_eq!(
            v["dns"]["servers"],
            json!([{"address":"1.1.1.1","timeoutMs":4000},{"address":"9.9.9.9","timeoutMs":4000}])
        );
        let c = config(&["-tun-dns-server-2", ""]);
        let v = xray_config(&c, &c.protocol().unwrap(), None);
        assert_eq!(
            v["dns"]["servers"],
            json!([{"address":"1.1.1.1","timeoutMs":4000}])
        );
    }
    #[test]
    fn xray_stats_service_structure_when_port_allocated() {
        let c = config(&[]);
        let v = xray_config_with_stats(&c, &c.protocol().unwrap(), None, Some(10085));
        assert_eq!(v["stats"], json!({}));
        assert_eq!(v["api"]["tag"], "api");
        assert_eq!(v["api"]["services"], json!(["StatsService"]));
        assert_eq!(v["policy"]["system"]["statsOutboundDownlink"], true);
        assert_eq!(v["policy"]["system"]["statsOutboundUplink"], true);
        let inbounds = v["inbounds"].as_array().unwrap();
        let api = inbounds.iter().find(|i| i["tag"] == "api").unwrap();
        assert_eq!(api["listen"], "127.0.0.1");
        assert_eq!(api["port"], 10085);
        assert_eq!(api["protocol"], "dokodemo-door");
        // API routing rule is first; private-direct still present.
        let rules = v["routing"]["rules"].as_array().unwrap();
        assert_eq!(rules[0]["inboundTag"], json!(["api"]));
        assert_eq!(rules[0]["outboundTag"], "api");
        assert_eq!(rules.last().unwrap()["domain"], json!(["geosite:private"]));
        // Main outbound tagged for counter lookup.
        assert_eq!(v["outbounds"][0]["tag"], "proxy");
        // Without a port: no stats surface at all.
        let v = xray_config(&c, &c.protocol().unwrap(), None);
        assert!(v.get("stats").is_none());
        assert!(v.get("api").is_none());
        assert!(v["policy"].get("system").is_none());
        assert_eq!(v["inbounds"].as_array().unwrap().len(), 1);
    }
    #[test]
    fn xray_conn_idle_and_half_close_follow_settings() {
        let c = config(&[
            "-conn-idle-timeout",
            "900",
            "-conn-half-close-timeout",
            "45",
        ]);
        let v = xray_config(&c, &c.protocol().unwrap(), None);
        assert_eq!(v["policy"]["levels"]["0"]["connIdle"], 900);
        assert_eq!(v["policy"]["levels"]["0"]["uplinkOnly"], 1);
        assert_eq!(v["policy"]["levels"]["0"]["downlinkOnly"], 45);
        let c = config(&["-conn-idle-timeout", "0"]);
        let v = xray_config(&c, &c.protocol().unwrap(), None);
        assert_eq!(v["policy"]["levels"]["0"]["connIdle"], 86400);
    }
    #[test]
    fn stats_delta_tracker_handles_first_poll_and_core_restart() {
        let mut tracker = StatsDeltaTracker::default();
        // First poll establishes the baseline; pre-existing traffic
        // is not credited as fresh download proof.
        assert_eq!(tracker.delta((1000, 5000)), (0, 0));
        assert_eq!(tracker.delta((1500, 9000)), (500, 4000));
        // Core restarted: counters reset, count from zero.
        assert_eq!(tracker.delta((10, 20)), (10, 20));
        assert_eq!(tracker.delta((10, 20)), (0, 0));
    }
    #[test]
    fn xray_options_are_off_by_default_and_generated_when_set() {
        // Default: no mux, no sockopt, no fragment outbound.
        let c = config(&[]);
        let v = xray_config(&c, &c.protocol().unwrap(), None);
        assert!(v["outbounds"][0].get("mux").is_none());
        assert!(v["outbounds"][0]["settings"].get("multiplex").is_none());
        assert!(v["outbounds"][0]["streamSettings"].get("sockopt").is_none());
        assert!(
            !v["outbounds"]
                .as_array()
                .unwrap()
                .iter()
                .any(|o| o["tag"] == "fragment")
        );
        // Everything on.
        let c = config(&[
            "-xray-mux",
            "-xray-mux-concurrency",
            "16",
            "-xray-tcp-fast-open",
            "-xray-tcp-keepalive-interval",
            "30",
            "-xray-tcp-mptcp",
            "-xray-tcp-congestion",
            "bbr",
            "-xray-fragment-packets",
            "1-3",
            "-xray-fragment-length",
            "50-100",
            "-xray-fragment-interval",
            "10-20",
            "-xray-noise",
            "rand:50-100:10-20",
        ]);
        let v = xray_config(&c, &c.protocol().unwrap(), None);
        assert!(v["outbounds"][0].get("mux").is_none());
        assert_eq!(
            v["outbounds"][0]["settings"]["multiplex"]["maxInnerConns"],
            16
        );
        assert_eq!(
            v["outbounds"][0]["settings"]["multiplex"]["xudpMaxInnerConns"],
            0
        );
        let sockopt = &v["outbounds"][0]["streamSettings"]["sockopt"];
        assert_eq!(sockopt["tcpFastOpen"], true);
        assert_eq!(sockopt["tcpKeepAliveInterval"], 30);
        assert_eq!(sockopt["dialerProxy"], "fragment");
        #[cfg(target_os = "linux")]
        {
            assert_eq!(sockopt["tcpMptcp"], true);
            assert_eq!(sockopt["tcpCongestion"], "bbr");
        }
        let fragment = v["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "fragment")
            .unwrap();
        assert_eq!(fragment["protocol"], "freedom");
        assert_eq!(fragment["settings"]["fragment"]["packets"], "1-3");
        assert_eq!(fragment["settings"]["fragment"]["length"], "50-100");
        assert_eq!(fragment["settings"]["fragment"]["interval"], "10-20");
        assert_eq!(fragment["settings"]["noises"][0]["type"], "rand");
        assert_eq!(fragment["settings"]["noises"][0]["packet"], "50-100");
        assert_eq!(fragment["settings"]["noises"][0]["delay"], "10-20");
        // Fragment with one field set takes documented defaults
        // for the rest, and dialerProxy is wired even without
        // other sockopt fields.
        let c = config(&["-xray-fragment-length", "10-20"]);
        let v = xray_config(&c, &c.protocol().unwrap(), None);
        assert_eq!(
            v["outbounds"][0]["streamSettings"]["sockopt"]["dialerProxy"],
            "fragment"
        );
        let fragment = v["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "fragment")
            .unwrap();
        assert_eq!(fragment["settings"]["fragment"]["packets"], "tlshello");
        assert_eq!(fragment["settings"]["fragment"]["interval"], "10-20");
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
