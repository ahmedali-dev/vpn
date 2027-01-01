//! Connection configuration feature.
//!
//! Validates CLI/profile options before any connection or route change. Protocol parsing lives in protocols.rs.

use anyhow::{Result, ensure};
use std::collections::HashMap;
use url::Url;

pub const BOOL_FLAGS: &[&str] = &[
    "tun",
    "auto-route",
    "ui",
    "ui-helper",
    "ui-no-browser",
    "ssh-trust-on-first-use",
    "ssh-ipv4-only",
    "block-quic",
    "bypass-lan",
    // Opt-in, default off: block known DoH/DoT endpoints in TUN/Xray routing
    // (best-effort list, see cores::tun). Never falls back to local DNS.
    "block-doh",
    // Opt-in, default off until live-proven: start the TUN (fail-closed,
    // proxy outbound pointing at the not-yet-listening SOCKS port) before
    // backend verification, closing the initial-connect leak window.
    "pre-tun-kill-switch",
    // Opt-in MSS clamp request. sing-box exposes no MSS-clamp field in the
    // schema TunnelNest generates against, so this currently only surfaces a
    // warning + status check instead of emitting an unknown field the core
    // would reject (see attempt TUN startup).
    "tun-mss-clamp",
    // Opt-in strictness: fail the connection when the exit-IP lookup
    // fails on both providers. Default off: when HTTPS-through-tunnel,
    // owned-route and DNS checks pass, the connection proceeds in a
    // clearly-logged "exit IP unverified" state instead of failing
    // (the lookup endpoints being unreachable is not proof the tunnel
    // leaks; a *mismatched* exit IP still always fails).
    "require-exit-ip",
    // Opt-in, default off: answer SOCKS CONNECT success before the SSH
    // channel is open, saving one round trip of perceived latency.
    // Tradeoff: if the channel then fails the application sees a reset
    // instead of a SOCKS error code, and may retry less intelligently.
    // The hostname-recovery path already replies early for its own
    // reasons and is unaffected. Shareable: plain boolean, no secret.
    "socks-early-reply",
    // Phase 3, all opt-in/default off:
    // Xray mux (multiplexing) for the generated outbound.
    "xray-mux",
    // Xray sockopt TCP Fast Open.
    "xray-tcp-fast-open",
    // Xray sockopt TCP MPTCP (emitted on Linux only; see xray.rs).
    "xray-tcp-mptcp",
    // Apply a suggested lower TUN MTU automatically after repeated
    // large-transfer stalls. Off: TunnelNest only logs/UI-suggests
    // the lower MTU and never changes it silently.
    "mtu-auto-apply",
    // Resolve the upstream endpoint via DNS-over-HTTPS before the
    // tunnel exists, only as a fallback when system resolution
    // fails. Privacy tradeoff: the query goes direct pre-tunnel and
    // reveals the endpoint hostname to the DoH resolver.
    "dns-bootstrap-doh",
    // Split the first TLS flight (ClientHello) into small TCP
    // writes. Research-grade anti-DPI measure, no promise it
    // evades any particular filter; verification is unchanged.
    "tls-record-fragment",
];
pub const VALUE_FLAGS: &[&str] = &[
    "routing-rules",
    "tun-address4",
    "tun-address6",
    "tun-stack",
    "mode",
    "H",
    "P",
    "u",
    "p",
    "S",
    "socks-port",
    "pac-port",
    "max-conns",
    "ssh-connect-timeout",
    "ssh-handshake-timeout",
    "ssh-channel-timeout",
    "ssh-keepalive-interval",
    "ssh-keepalive-max",
    "ssh-pool-size",
    // SSH receive window per channel in KiB. 0 (default) = automatic: sized
    // from the measured round trip and the best speed seen so far.
    "ssh-window-kib",
    // First-use host key remembered from an earlier session. Internal: added
    // by the control service at connect time, never saved or shared.
    "ssh-remembered-key",
    // Hysteria2 link rates in Mbit/s; both must be set to take effect.
    "quic-up-mbps",
    "quic-down-mbps",
    // Reconnect policy. Attempts: 0 (default) = keep trying. Interval in ms:
    // 0 (default) = automatic, growing delays.
    "reconnect-max-attempts",
    "after-retry-limit",
    "reconnect-interval-ms",
    "reconnect-max-delay-ms",
    // Light check through the tunnel for cores that give no other proof of
    // life: "on" (default) or "off".
    "idle-check",
    // Legacy SSH algorithms (AES-CBC, HMAC-SHA1, group14-sha1): "on"
    // (default, compatibility) or "off" (modern algorithms only).
    "ssh-legacy-algorithms",
    // Optional private-key file for public-key auth (local path; never
    // shared) and its passphrase (secret; stripped in session-only mode).
    "ssh-key-file",
    "ssh-key-passphrase",
    "tun-dns-server",
    // Secondary in-tunnel resolver. Absent = default 9.9.9.9 (or 1.1.1.1
    // when that is the primary); explicit empty = disabled. Always
    // reached through the tunnel; never a local-resolver fallback.
    "tun-dns-server-2",
    // TLS handshake cap for SSH-over-TLS (default 15s). Separate from
    // ssh-connect-timeout (whole transport) so a server that accepts
    // TCP then stalls the handshake fails over in bounded time.
    "tls-handshake-timeout",
    // Routine health-probe budget in seconds (parallel DNS+HTTPS+routes),
    // separate from the connect-time health-timeout verification deadline.
    "health-probe-budget",
    // Per-channel success-log policy: sampled (default) | all | off.
    // Channel failures are always logged regardless of this setting.
    "log-channel-events",
    "xray-log-level",
    "ssh-inactivity-timeout",
    "tun-mtu",
    "startup-timeout",
    "health-timeout",
    "tls-version",
    "ssh-host-key",
    "ssh-known-hosts",
    "ssh-cert-sha256",
    "tls-ca",
    "proxy",
    "payload-file",
    "payload-stage",
    "v2ray-link",
    // The text of a WireGuard file. Holds the private key, so it is treated
    // like a password everywhere.
    "wg-config",
    // A website name that is sent just before each WireGuard handshake.
    "wg-sni",
    "v2ray-sni",
    "v2ray-cert-sha256",
    "v2ray-protocol",
    "v2ray-uuid",
    "v2ray-addr",
    "v2ray-port",
    "v2ray-network",
    "v2ray-security",
    "v2ray-path",
    "v2ray-host",
    "v2ray-service",
    "v2ray-config",
    "v2ray-binary",
    "tun-binary",
    "ui-port",
    "ui-ready-file",
    "ui-helper-address-file",
    // Forwarded-connection idle timeout in seconds (default 600, 0
    // disables). Bounds how long a silent forwarded connection (and
    // its copy buffers / channel) can linger. Shareable: a plain
    // bounded number, no secret, no local path.
    "conn-idle-timeout",
    // After one direction of a forwarded connection reaches EOF, how
    // long the other direction may still deliver data (default 30s).
    // Shareable for the same reason.
    "conn-half-close-timeout",
    // Ordered backup endpoints, comma-separated host[:port] or
    // [ipv6]:port (port defaults to the primary port). Rotation happens
    // only on transport/connect failure, never on auth, host-key,
    // TLS-trust or configuration failure (see recovery::EndpointFailover).
    // Shareable: host/port pairs are the same class of data as -H/-P,
    // which are already shareable; no credentials may appear here
    // (validation rejects userinfo/scheme/whitespace).
    "backup-endpoints",
    // HTTPS probe endpoints for connectivity verification,
    // comma-separated, raced first-success-wins. Validation requires
    // https URLs with no userinfo, query or fragment, so no secret can
    // ride along; shareable for that reason. Empty = built-in defaults
    // (ipify + Cloudflare trace). Exit-IP lookups keep their own
    // family-specific endpoints because the response format must be
    // known to parse an address out of it.
    "probe-endpoints",
    // Phase 3 logging: minimum level written to the session log
    // (error|warn|info|debug, default info) and file format
    // (text|ndjson, default text; the in-memory/UI log stays text).
    // Both are plain enums with no secret content: shareable.
    "log-level",
    "log-format",
    // Phase 3 Xray options (generated configs only, off by
    // default; ignored in SSH mode, rejected with a custom core
    // config where they must be set inside that config). All are
    // bounded numbers/enums/ranges with no secret content:
    // shareable.
    "xray-mux-concurrency",
    "xray-tcp-keepalive-interval",
    "xray-tcp-congestion",
    "xray-fragment-packets",
    "xray-fragment-length",
    "xray-fragment-interval",
    "xray-noise",
    // Optional ALPN protocol list for SSH-over-TLS (comma
    // separated tokens, e.g. "h2,http/1.1"). Off by default: no
    // ALPN is offered unless set, and the server must support the
    // offered protocol or the handshake fails. Plain tokens, no
    // secret: shareable.
    "ssh-alpn",
    // DoH JSON endpoint for dns-bootstrap-doh (https, no userinfo/
    // query/fragment; empty = Cloudflare default). Shareable for
    // the same reason as probe-endpoints.
    "dns-bootstrap-url",
];

fn read_flags(args: &[String]) -> Result<HashMap<String, String>> {
    ensure!(args.len() <= 256, "too many arguments");
    let mut flags = HashMap::new();
    let mut i = 0;
    while i < args.len() {
        ensure!(args[i].starts_with('-'), "unexpected positional argument");
        let raw = args[i].trim_start_matches('-');
        let (key, inline) = raw
            .split_once('=')
            .map_or((raw, None), |(k, v)| (k, Some(v)));
        let value = if BOOL_FLAGS.contains(&key) {
            let v = inline.unwrap_or("true");
            ensure!(["true", "false"].contains(&v), "invalid boolean for {key}");
            v.to_owned()
        } else {
            ensure!(VALUE_FLAGS.contains(&key), "unknown option: -{key}");
            match inline {
                Some(v) => v.to_owned(),
                None => {
                    i += 1;
                    args.get(i)
                        .ok_or_else(|| anyhow::anyhow!("missing value for -{key}"))?
                        .clone()
                }
            }
        };
        ensure!(
            value.len() <= 65536 && !value.contains('\0'),
            "invalid option value"
        );
        flags.insert(key.to_owned(), value);
        i += 1;
    }
    Ok(flags)
}

#[derive(Clone, Default)]
pub struct Config {
    pub flags: HashMap<String, String>,
}
impl Config {
    pub fn parse(args: &[String]) -> Result<Self> {
        let mut c = Self {
            flags: read_flags(args)?,
        };
        c.drop_unused_compatibility();
        c.check_general()?;
        c.check_limits()?;
        c.check_dns()?;
        c.check_core_options()?;
        crate::tun::Settings::from_config(&c)?;
        if c.boolean("ui") {
            return Ok(c);
        }
        match c.mode() {
            "ssh" => c.check_ssh_login()?,
            "wireguard" => c.check_wireguard()?,
            _ => c.check_core_profile()?,
        }
        Ok(c)
    }
    /// Compatibility is the choice for new servers, whatever their protocol.
    /// Where no certificate is read first (no TLS, REALITY, Hysteria2, TUIC,
    /// custom core files) it means nothing, so the normal checks stay.
    fn drop_unused_compatibility(&mut self) {
        const KEY: &str = "v2ray-cert-sha256";
        if self.get(KEY, "auto") != "insecure" || !["xray", "v2ray"].contains(&self.mode()) {
            return;
        }
        let used = self.get("v2ray-config", "").is_empty()
            && self
                .protocol()
                .map_or(true, |p| p.security == "tls" && !p.uses_sing_box());
        if !used {
            self.flags.insert(KEY.into(), "auto".into());
        }
    }
    fn check_general(&self) -> Result<()> {
        let c = self;
        ensure!(
            ["ssh", "xray", "v2ray", "wireguard"].contains(&c.mode()),
            "mode must be ssh, xray, v2ray or wireguard"
        );
        for (key, default, zero) in [
            ("socks-port", 1080, false),
            ("pac-port", 0, true),
            ("ui-port", 0, true),
        ] {
            let n = c.number(key, default)?;
            ensure!(n <= 65535 && (zero || n > 0), "invalid {key}");
        }
        ensure!(
            c.number("max-conns", 2000)? > 0 && c.number("max-conns", 2000)? <= 65536,
            "invalid max-conns"
        );
        ensure!(
            c.number("pac-port", 0)? == 0
                || c.number("pac-port", 0)? != c.number("socks-port", 1080)?,
            "PAC and SOCKS ports must differ"
        );
        ensure!(
            ["auto", "tls1.2", "tls1.3"].contains(&c.get("tls-version", "auto")),
            "invalid TLS version"
        );
        ensure!(
            ["before-tls", "after-tls"].contains(&c.get("payload-stage", "before-tls")),
            "invalid payload stage"
        );
        for key in ["ssh-cert-sha256", "v2ray-cert-sha256"] {
            let v = c.get(key, "auto");
            ensure!(
                ["auto", "none", "insecure"].contains(&v)
                    || hex::decode(v).is_ok_and(|x| x.len() == 32),
                "invalid certificate SHA256 pin"
            );
        }
        Ok(())
    }

    fn check_limits(&self) -> Result<()> {
        let c = self;
        for (key, default, minimum, maximum) in [
            ("ssh-connect-timeout", 45, 5, 300),
            ("tls-handshake-timeout", 15, 5, 60),
            ("ssh-handshake-timeout", 20, 5, 300),
            ("ssh-channel-timeout", 30, 1, 300),
            ("ssh-keepalive-interval", 15, 0, 300),
            ("ssh-keepalive-max", 5, 1, 10),
            ("ssh-pool-size", 2, 1, 4),
            ("ssh-window-kib", 0, 0, 32768),
            ("quic-up-mbps", 0, 0, 10000),
            ("quic-down-mbps", 0, 0, 10000),
            ("ssh-inactivity-timeout", 90, 0, 3600),
            ("tun-mtu", 1500, 1280, 9000),
            ("startup-timeout", 30, 5, 180),
            ("health-timeout", 20, 5, 120),
            ("health-probe-budget", 5, 2, 30),
            ("conn-half-close-timeout", 30, 1, 300),
        ] {
            let value = c.number(key, default)?;
            ensure!(
                (minimum..=maximum).contains(&value),
                "invalid {key}: expected {minimum}..={maximum}"
            );
        }
        c.retry_settings()?;
        let window = c.number("ssh-window-kib", 0)?;
        ensure!(
            window == 0 || window >= 256,
            "invalid ssh-window-kib: expected 0 (automatic) or 256..=32768"
        );
        ensure!(
            ["release", "block"].contains(&c.get("after-retry-limit", "release")),
            "after-retry-limit must be release or block"
        );
        ensure!(
            ["on", "off"].contains(&c.get("idle-check", "on")),
            "invalid idle-check: expected on or off"
        );
        let idle = c.number("ssh-inactivity-timeout", 90)?;
        let keepalive = c.number("ssh-keepalive-interval", 15)?;
        ensure!(
            idle == 0 || keepalive == 0 || idle > keepalive * c.number("ssh-keepalive-max", 5)?,
            "SSH inactivity timeout must exceed the keepalive failure window (or use 0 to disable it)"
        );
        // Idle timeout: 0 disables, otherwise 30s..=24h. A tiny idle
        // timeout would kill legitimate long-poll/SSH-style streams;
        // the half-close timeout is the tighter bound after EOF.
        let conn_idle = c.number("conn-idle-timeout", 600)?;
        ensure!(
            conn_idle == 0 || (30..=86400).contains(&conn_idle),
            "invalid conn-idle-timeout: expected 0 (disabled) or 30..=86400"
        );
        ensure!(
            ["none", "error", "warning", "info", "debug"]
                .contains(&c.get("xray-log-level", "info")),
            "invalid xray-log-level: expected none, error, warning, info or debug"
        );
        Ok(())
    }

    fn check_dns(&self) -> Result<()> {
        let c = self;
        for (key, default) in [
            ("tun-dns-server", "1.1.1.1"),
            ("tun-dns-server-2", "9.9.9.9"),
        ] {
            let raw = c.get(key, default);
            if raw.is_empty() {
                ensure!(
                    key != "tun-dns-server",
                    "invalid tun-dns-server: expected an IP address"
                );
                continue;
            }
            let dns: std::net::IpAddr = raw
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid {key}: expected an IP address"))?;
            ensure!(
                !dns.is_unspecified() && !dns.is_loopback() && !dns.is_multicast(),
                "invalid {key}: expected a usable unicast IP address"
            );
            ensure!(
                !(c.boolean("ssh-ipv4-only") && dns.is_ipv6()),
                "{key} must be IPv4 while SSH IPv4 compatibility is on"
            );
        }
        ensure!(
            ["on", "off"].contains(&c.get("ssh-legacy-algorithms", "on")),
            "invalid ssh-legacy-algorithms: expected on or off"
        );
        ensure!(
            ["sampled", "all", "off"].contains(&c.get("log-channel-events", "sampled")),
            "invalid log-channel-events: expected sampled, all or off"
        );
        ensure!(
            ["error", "warn", "info", "debug"].contains(&c.get("log-level", "info")),
            "invalid log-level: expected error, warn, info or debug"
        );
        ensure!(
            ["text", "ndjson"].contains(&c.get("log-format", "text")),
            "invalid log-format: expected text or ndjson"
        );
        Ok(())
    }

    fn check_core_options(&self) -> Result<()> {
        let c = self;
        // Xray option ranges (generated config values; see xray.rs).
        let mux_concurrency = c.number("xray-mux-concurrency", 8)?;
        ensure!(
            (1..=128).contains(&mux_concurrency),
            "invalid xray-mux-concurrency: expected 1..=128"
        );
        let keepalive = c.number("xray-tcp-keepalive-interval", 0)?;
        ensure!(
            keepalive <= 3600,
            "invalid xray-tcp-keepalive-interval: expected 0..=3600"
        );
        ensure!(
            ["", "bbr", "cubic", "reno", "htcp", "vegas"]
                .contains(&c.get("xray-tcp-congestion", "")),
            "invalid xray-tcp-congestion: expected bbr, cubic, reno, htcp or vegas"
        );
        // Fragment ranges are Xray range strings ("1-3", "50-100",
        // "10-20") or a single number; validate bounds here so a
        // bad value fails at profile save, not at core start.
        for (key, default, minimum, maximum) in [
            ("xray-fragment-packets", "", 1, 100),
            ("xray-fragment-length", "", 1, 1500),
            ("xray-fragment-interval", "", 0, 1000),
        ] {
            let raw = c.get(key, default);
            if key == "xray-fragment-packets" && raw == "tlshello" {
                continue;
            }
            if !raw.is_empty() {
                parse_range(raw, minimum, maximum).map_err(|_| {
                    anyhow::anyhow!("invalid {key}: expected N or A-B within {minimum}..={maximum}")
                })?;
            }
        }
        let noise = c.get("xray-noise", "");
        if !noise.is_empty() {
            parse_noise(noise)?;
        }
        let alpn = c.get("ssh-alpn", "");
        if !alpn.is_empty() {
            parse_alpn(alpn)?;
        }
        let doh = c.get("dns-bootstrap-url", "");
        if !doh.is_empty() {
            let url = Url::parse(doh).map_err(|_| anyhow::anyhow!("invalid dns-bootstrap-url"))?;
            ensure!(
                url.scheme() == "https"
                    && url.host_str().is_some()
                    && url.username().is_empty()
                    && url.password().is_none()
                    && url.query().is_none()
                    && url.fragment().is_none(),
                "dns-bootstrap-url must be an https URL without userinfo, query or fragment"
            );
        }
        if !c.get("proxy", "").is_empty() {
            parse_proxy(c.get("proxy", ""))?;
        }
        c.routing_rules()?;
        c.backup_endpoints()?;
        c.probe_endpoints()?;
        Ok(())
    }

    fn check_ssh_login(&self) -> Result<()> {
        let c = self;
        ensure!(
            !c.get("H", "").is_empty()
                && !c.get("u", "").is_empty()
                && (!c.get("p", "").is_empty() || !c.get("ssh-key-file", "").is_empty()),
            "SSH requires -H, -P, -u and a password (-p) or key file (-ssh-key-file)"
        );
        let p = c.number("P", 0)?;
        ensure!(p > 0 && p <= 65535, "invalid SSH port");
        ensure!(
            !c.get("H", "").contains(['\r', '\n', ' ']),
            "invalid SSH host"
        );
        Ok(())
    }

    fn check_wireguard(&self) -> Result<()> {
        self.wireguard()?;
        let sni = self.get("wg-sni", "");
        ensure!(
            sni.is_empty() || valid_host_name(sni),
            "The SNI host must be a name such as web.example.com"
        );
        for flag in ["proxy", "payload-file", "backup-endpoints", "v2ray-config"] {
            ensure!(
                self.get(flag, "").is_empty(),
                "-{flag} does not apply to WireGuard"
            );
        }
        ensure!(
            !self.xray_options().any(),
            "Xray options do not apply to WireGuard"
        );
        Ok(())
    }

    fn check_core_profile(&self) -> Result<()> {
        let c = self;
        ensure!(
            c.get("proxy", "").is_empty() && c.get("payload-file", "").is_empty(),
            "proxy/payload options apply only to SSH"
        );
        ensure!(
            c.get("backup-endpoints", "").is_empty()
                || (c.get("v2ray-config", "").is_empty() && c.get("v2ray-link", "").is_empty()),
            "backup-endpoints require SSH or field-based Xray settings (the endpoint inside a share link or custom config cannot be rotated)"
        );
        if c.get("v2ray-config", "").is_empty() {
            let p = c.protocol()?;
            ensure!(
                !p.is_quic()
                    || (["auto", "none"].contains(&c.get("v2ray-cert-sha256", "auto"))
                        && !c.xray_options().any()
                        && c.mode() == "xray"),
                "Hysteria2 and TUIC always verify the certificate and do not support pins or Xray options"
            );
            ensure!(
                p.security == "tls"
                    || ["auto", "none"].contains(&c.get("v2ray-cert-sha256", "auto")),
                "certificate pins require TLS"
            );
        } else {
            ensure!(
                !c.boolean("block-quic"),
                "set UDP/QUIC policy inside a custom core configuration"
            );
            ensure!(
                !c.xray_options().any(),
                "set mux/sockopt/fragment/noise options inside a custom core configuration"
            );
            ensure!(
                !c.tun(),
                "TUN requires a generated config and server address"
            );
            ensure!(
                ["auto", "none"].contains(&c.get("v2ray-cert-sha256", "auto")),
                "custom configs retain their own TLS settings"
            );
            ensure!(
                !c.flags.contains_key("v2ray-sni"),
                "set SNI inside custom config"
            );
        }
        Ok(())
    }
    pub fn canonical_args(&self) -> Vec<String> {
        let mut keys: Vec<_> = self.flags.keys().collect();
        keys.sort();
        let mut args = vec![];
        for key in keys {
            if BOOL_FLAGS.contains(&key.as_str()) {
                args.push(if self.boolean(key) {
                    format!("-{key}")
                } else {
                    format!("-{key}=false")
                });
            } else {
                args.push(format!("-{key}"));
                args.push(self.flags[key].clone());
            }
        }
        args
    }
    pub fn get<'a>(&'a self, key: &str, default: &'a str) -> &'a str {
        self.flags.get(key).map(String::as_str).unwrap_or(default)
    }
    pub fn boolean(&self, key: &str) -> bool {
        self.get(key, "false") == "true"
    }
    pub fn number(&self, key: &str, default: u32) -> Result<u32> {
        Ok(match self.flags.get(key) {
            Some(v) => v.parse()?,
            None => default,
        })
    }
    pub fn mode(&self) -> &str {
        self.get("mode", "ssh")
    }
    pub fn tun(&self) -> bool {
        self.boolean("tun") || self.boolean("auto-route")
    }
    pub fn routing_rules(&self) -> Result<Vec<crate::routing::Rule>> {
        crate::routing::parse(self.get("routing-rules", "[]"))
    }
    pub fn health_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.number("health-timeout", 20).unwrap_or(20) as u64)
    }
    pub fn ssh_pool_size(&self) -> usize {
        self.number("ssh-pool-size", 2).unwrap_or(2).clamp(1, 4) as usize
    }
    pub fn ssh_legacy_algorithms(&self) -> bool {
        self.get("ssh-legacy-algorithms", "on") != "off"
    }
    pub fn tun_dns_server(&self) -> &str {
        self.get("tun-dns-server", "1.1.1.1")
    }
    /// Ordered in-tunnel resolvers: primary first, then the secondary.
    /// The secondary defaults to 9.9.9.9 when the setting is absent
    /// (1.1.1.1 when that is already the primary, so the pair is always
    /// two distinct resolvers); an explicit empty value disables it.
    /// Both are only ever reached through the tunnel — there is no
    /// local-resolver fallback. Live log 2026-12-18: single-resolver
    /// DNS failed en masse (10s exchange timeouts) on a degraded
    /// server while the tunnel itself was up.
    pub fn tun_dns_servers(&self) -> Vec<String> {
        // A WireGuard file names the servers that work inside its network.
        if self.mode() == "wireguard"
            && !self.flags.contains_key("tun-dns-server")
            && let Ok(config) = self.wireguard()
            && !config.dns.is_empty()
        {
            return config.dns.iter().map(ToString::to_string).collect();
        }
        let mut servers = vec![self.tun_dns_server().to_string()];
        let secondary = match self.flags.get("tun-dns-server-2") {
            None => {
                if servers[0] == "9.9.9.9" {
                    "1.1.1.1"
                } else {
                    "9.9.9.9"
                }
            }
            Some(value) => value.as_str(),
        };
        if !secondary.is_empty() && secondary != servers[0] {
            servers.push(secondary.to_string());
        }
        servers
    }
    /// TLS handshake cap (SSH-over-TLS), default 15s.
    pub fn tls_handshake_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(
            self.number("tls-handshake-timeout", 15)
                .unwrap_or(15)
                .clamp(5, 60) as u64,
        )
    }
    /// SSH key-exchange / authentication cap, default 20s each.
    pub fn ssh_handshake_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(
            self.number("ssh-handshake-timeout", 20)
                .unwrap_or(20)
                .clamp(5, 300) as u64,
        )
    }
    /// Total budget for one routine (post-connect) probe cycle. Connect-time
    /// verification keeps using the longer `health-timeout`.
    pub fn health_probe_budget(&self) -> std::time::Duration {
        std::time::Duration::from_secs(
            self.number("health-probe-budget", 5)
                .unwrap_or(5)
                .clamp(2, 30) as u64,
        )
    }
    /// Forwarded-connection idle timeout; `None` when disabled (0).
    pub fn conn_idle_timeout(&self) -> Option<std::time::Duration> {
        match self.number("conn-idle-timeout", 600).unwrap_or(600) {
            0 => None,
            n => Some(std::time::Duration::from_secs(n.clamp(30, 86400) as u64)),
        }
    }
    /// Grace period for the surviving direction after one direction
    /// of a forwarded connection reaches EOF.
    pub fn conn_half_close_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(
            self.number("conn-half-close-timeout", 30)
                .unwrap_or(30)
                .clamp(1, 300) as u64,
        )
    }
    /// Strict exit-IP verification (default off; see BOOL_FLAGS note).
    pub fn require_exit_ip(&self) -> bool {
        self.boolean("require-exit-ip")
    }
    /// Reconnect limit and delays (0 or absent = automatic).
    pub fn retry_settings(&self) -> Result<crate::recovery::RetrySettings> {
        crate::recovery::RetrySettings::from_numbers(
            self.number("reconnect-max-attempts", 0)?,
            self.number("reconnect-interval-ms", 0)?,
            self.number("reconnect-max-delay-ms", 0)?,
        )
    }
    /// Light post-connect check through the tunnel (default on).
    pub fn idle_check(&self) -> bool {
        self.get("idle-check", "on") != "off"
    }
    /// Early SOCKS success reply (default off; see BOOL_FLAGS note).
    pub fn socks_early_reply(&self) -> bool {
        self.boolean("socks-early-reply")
    }
    /// Primary endpoint (host, port) for SSH / field-based Xray.
    /// `None` for share-link/custom-config profiles, whose endpoint
    /// lives inside the link/config and cannot be rotated.
    pub fn primary_endpoint(&self) -> Option<(String, u16)> {
        if self.mode() == "ssh" {
            let host = self.get("H", "");
            let port = self.number("P", 0).unwrap_or(0);
            (!host.is_empty() && port > 0 && port <= 65535).then(|| (host.to_string(), port as u16))
        } else if self.get("v2ray-config", "").is_empty() && self.get("v2ray-link", "").is_empty() {
            let host = self.get("v2ray-addr", "");
            let port = self.number("v2ray-port", 0).unwrap_or(0);
            (!host.is_empty() && port > 0 && port <= 65535).then(|| (host.to_string(), port as u16))
        } else {
            None
        }
    }
    /// Ordered backup endpoints parsed from `-backup-endpoints`.
    /// Each entry is `host`, `host:port` or `[ipv6]:port`; a missing
    /// port defaults to the primary port (443 when unknown, e.g.
    /// during early validation of a UI config). At most 8 backups,
    /// no duplicates of each other or of the primary.
    pub fn backup_endpoints(&self) -> Result<Vec<(String, u16)>> {
        parse_backup_endpoints(
            self.get("backup-endpoints", ""),
            self.primary_endpoint().map(|(_, port)| port).unwrap_or(443),
            self.primary_endpoint().as_ref(),
        )
    }
    /// All endpoints in failover order: primary first, then backups.
    pub fn endpoints(&self) -> Result<Vec<(String, u16)>> {
        let mut all = Vec::new();
        if let Some(primary) = self.primary_endpoint() {
            all.push(primary);
        }
        all.extend(self.backup_endpoints()?);
        Ok(all)
    }
    /// HTTPS probe endpoints raced by connectivity verification.
    /// Empty setting = built-in defaults.
    pub fn probe_endpoints(&self) -> Result<Vec<String>> {
        parse_probe_endpoints(self.get("probe-endpoints", ""))
    }
    pub fn log_channel_events(&self) -> &str {
        self.get("log-channel-events", "sampled")
    }
    pub fn xray_log_level(&self) -> &str {
        self.get("xray-log-level", "info")
    }
    /// Minimum session-log level (default info).
    pub fn log_level(&self) -> &str {
        self.get("log-level", "info")
    }
    /// Session log *file* format: text (default) or ndjson. The
    /// in-memory/UI log is always the human-readable text format.
    pub fn log_format(&self) -> &str {
        self.get("log-format", "text")
    }
    /// Generated-Xray options; every field defaults to off/empty so
    /// an untouched profile generates the previous config exactly.
    pub fn xray_options(&self) -> XrayOptions {
        XrayOptions {
            mux: self.boolean("xray-mux"),
            mux_concurrency: self.number("xray-mux-concurrency", 8).unwrap_or(8),
            tcp_fast_open: self.boolean("xray-tcp-fast-open"),
            tcp_keep_alive_interval: self
                .flags
                .contains_key("xray-tcp-keepalive-interval")
                .then(|| self.number("xray-tcp-keepalive-interval", 0).unwrap_or(0)),
            tcp_mptcp: self.boolean("xray-tcp-mptcp"),
            tcp_congestion: self.get("xray-tcp-congestion", "").to_string(),
            fragment_packets: self.get("xray-fragment-packets", "").to_string(),
            fragment_length: self.get("xray-fragment-length", "").to_string(),
            fragment_interval: self.get("xray-fragment-interval", "").to_string(),
            noise: self.get("xray-noise", "").to_string(),
        }
    }
    /// ALPN tokens offered on the SSH-over-TLS handshake; empty =
    /// offer none (previous behaviour).
    pub fn ssh_alpn(&self) -> Vec<String> {
        parse_alpn(self.get("ssh-alpn", "")).unwrap_or_default()
    }
    /// DoH bootstrap endpoint when enabled; `None` = off (default).
    /// Only ever used pre-tunnel as a fallback when system
    /// resolution of the endpoint fails (see preparation.rs).
    pub fn dns_bootstrap_url(&self) -> Option<String> {
        if !self.boolean("dns-bootstrap-doh") {
            return None;
        }
        let url = self.get("dns-bootstrap-url", "");
        Some(if url.is_empty() {
            DEFAULT_DOH_URL.to_string()
        } else {
            url.to_string()
        })
    }
    /// Apply MTU suggestions automatically (default off: suggest
    /// only, never silently change the MTU).
    pub fn mtu_auto_apply(&self) -> bool {
        self.boolean("mtu-auto-apply")
    }
    pub fn socks_port(&self) -> u16 {
        self.number("socks-port", 1080).unwrap_or(1080) as u16
    }
    /// These device settings with the server, login and protocol of another
    /// profile. Used to change servers while the device setup stays in place.
    pub fn with_server_of(&self, other: &Self) -> Self {
        let server = |flag: &str| {
            const OWN: [&str; 12] = [
                "mode",
                "H",
                "P",
                "u",
                "p",
                "S",
                "proxy",
                "payload-file",
                "payload-stage",
                "backup-endpoints",
                "wg-config",
                "wg-sni",
            ];
            const GROUPS: [&str; 5] = ["ssh-", "tls-", "v2ray-", "xray-", "quic-"];
            OWN.contains(&flag) || GROUPS.iter().any(|group| flag.starts_with(group))
        };
        let mut flags = self.flags.clone();
        flags.retain(|flag, _| !server(flag));
        flags.extend(
            other
                .flags
                .iter()
                .filter(|(flag, _)| server(flag))
                .map(|(flag, value)| (flag.clone(), value.clone())),
        );
        Self { flags }
    }

    /// The WireGuard settings of a WireGuard profile.
    pub fn wireguard(&self) -> Result<WireGuard> {
        WireGuard::parse(self.get("wg-config", ""))
    }

    /// True when the server can reach IPv4 addresses only. Apps must then not
    /// be offered IPv6 addresses, because those connections would fail.
    pub fn ipv4_only(&self) -> bool {
        match self.mode() {
            "ssh" => self.boolean("ssh-ipv4-only"),
            "wireguard" => self.wireguard().is_ok_and(|server| !server.has_ipv6()),
            _ => false,
        }
    }

    pub fn protocol(&self) -> Result<Protocol> {
        if self.mode() == "wireguard" {
            return Ok(Protocol::for_wireguard(&self.wireguard()?));
        }
        let mut p = if !self.get("v2ray-link", "").is_empty() {
            Protocol::parse(self.get("v2ray-link", ""))?
        } else {
            Protocol {
                protocol: self.get("v2ray-protocol", "vmess").into(),
                uuid: self.get("v2ray-uuid", "").into(),
                address: self.get("v2ray-addr", "").into(),
                port: self.number("v2ray-port", 0)?,
                network: self.get("v2ray-network", "tcp").into(),
                security: self.get("v2ray-security", "none").into(),
                path: self.get("v2ray-path", "/").into(),
                host: self.get("v2ray-host", "").into(),
                service_name: self.get("v2ray-service", "").into(),
                ..Protocol::default()
            }
        };
        if let Some(sni) = self.flags.get("v2ray-sni") {
            p.sni = sni.clone();
            p.sni_source = "override".into();
        }
        p.finish()?;
        Ok(p)
    }
}
/// A website name, not an address: "web.example.com".
pub fn valid_host_name(name: &str) -> bool {
    let part = |part: &str| {
        (1..=63).contains(&part.len())
            && !part.starts_with('-')
            && !part.ends_with('-')
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    // An address is not a host name: servers ignore or refuse it here.
    let named = name.bytes().any(|b| b.is_ascii_alphabetic());
    name.len() <= 253 && named && name.contains('.') && name.split('.').all(part)
}

/// Default HTTPS probe endpoints (raced, first success wins).
pub const DEFAULT_PROBE_ENDPOINTS: &[&str] = &[
    "https://api.ipify.org",
    "https://www.cloudflare.com/cdn-cgi/trace",
];

/// Default DoH JSON endpoint for `-dns-bootstrap-doh`.
pub const DEFAULT_DOH_URL: &str = "https://cloudflare-dns.com/dns-query";

/// Validated generated-Xray options (Phase 3). All default off.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct XrayOptions {
    pub mux: bool,
    pub mux_concurrency: u32,
    pub tcp_fast_open: bool,
    /// `Some` only when the setting is present in the profile.
    pub tcp_keep_alive_interval: Option<u32>,
    pub tcp_mptcp: bool,
    pub tcp_congestion: String,
    pub fragment_packets: String,
    pub fragment_length: String,
    pub fragment_interval: String,
    /// `type:packet:delay`, e.g. `rand:50-100:10-20`.
    pub noise: String,
}
impl XrayOptions {
    pub fn any(&self) -> bool {
        self.mux
            || self.tcp_fast_open
            || self.tcp_keep_alive_interval.is_some()
            || self.tcp_mptcp
            || !self.tcp_congestion.is_empty()
            || self.fragment()
            || !self.noise.is_empty()
    }
    /// Fragmentation is on when any fragment field is set; unset
    /// fields take the documented defaults at generation time.
    pub fn fragment(&self) -> bool {
        !self.fragment_packets.is_empty()
            || !self.fragment_length.is_empty()
            || !self.fragment_interval.is_empty()
    }
    pub fn sockopt(&self) -> bool {
        self.tcp_fast_open
            || self.tcp_keep_alive_interval.is_some()
            || self.tcp_mptcp
            || !self.tcp_congestion.is_empty()
    }
}

/// Parses an Xray range string: `N` or `A-B` with A <= B, both
/// within `minimum..=maximum`. Returns the (low, high) pair.
pub fn parse_range(raw: &str, minimum: u32, maximum: u32) -> Result<(u32, u32)> {
    let (low, high) = match raw.split_once('-') {
        Some((a, b)) => (a.parse::<u32>()?, b.parse::<u32>()?),
        None => {
            let value = raw.parse::<u32>()?;
            (value, value)
        }
    };
    ensure!(
        low >= minimum && high <= maximum && low <= high,
        "range out of bounds"
    );
    Ok((low, high))
}

/// Parses `-xray-noise type:packet:delay` (Xray freedom noise):
/// type rand|str|base64|hex, packet a length range for rand or a
/// literal for the others, delay a millisecond range.
pub fn parse_noise(raw: &str) -> Result<(String, String, String)> {
    let mut parts = raw.splitn(3, ':');
    let (kind, packet, delay) = (
        parts.next().unwrap_or_default(),
        parts.next().unwrap_or_default(),
        parts.next().unwrap_or_default(),
    );
    ensure!(
        ["rand", "str", "base64", "hex"].contains(&kind)
            && !packet.is_empty()
            && packet.len() <= 128
            && !packet.contains([' ', '\t', '\r', '\n']),
        "invalid xray-noise: expected type:packet:delay with type rand, str, base64 or hex"
    );
    if kind == "rand" {
        parse_range(packet, 1, 1500)
            .map_err(|_| anyhow::anyhow!("invalid xray-noise packet range"))?;
    }
    parse_range(delay, 0, 1000).map_err(|_| anyhow::anyhow!("invalid xray-noise delay range"))?;
    Ok((kind.to_string(), packet.to_string(), delay.to_string()))
}

/// Parses `-ssh-alpn`: at most 4 comma-separated ALPN tokens.
pub fn parse_alpn(raw: &str) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for token in raw.split(',').map(str::trim).filter(|t| !t.is_empty()) {
        ensure!(out.len() < 4, "at most 4 ALPN protocols");
        ensure!(
            token.len() <= 32
                && token.chars().all(|c| c.is_ascii_alphanumeric()
                    || matches!(c, '!' | '#' | '$' | '&' | '^' | '_' | '.' | '+' | '-' | '/')),
            "invalid ALPN protocol {token:?}"
        );
        ensure!(!out.contains(&token.to_string()), "duplicate ALPN protocol");
        out.push(token.to_string());
    }
    Ok(out)
}

pub fn parse_backup_endpoints(
    raw: &str,
    default_port: u16,
    primary: Option<&(String, u16)>,
) -> Result<Vec<(String, u16)>> {
    let mut out: Vec<(String, u16)> = Vec::new();
    for entry in raw.split(',').map(str::trim).filter(|e| !e.is_empty()) {
        ensure!(out.len() < 8, "at most 8 backup endpoints");
        ensure!(
            !entry.contains([' ', '\t', '\r', '\n', '/', '@', '?', '#', '\\']),
            "invalid backup endpoint {entry:?}: expected host[:port]"
        );
        let (host, port) = if let Some(rest) = entry.strip_prefix('[') {
            let (host, tail) = rest
                .split_once(']')
                .ok_or_else(|| anyhow::anyhow!("invalid backup endpoint {entry:?}"))?;
            let port = match tail.strip_prefix(':') {
                Some(p) => p
                    .parse::<u16>()
                    .map_err(|_| anyhow::anyhow!("invalid backup endpoint port in {entry:?}"))?,
                None if tail.is_empty() => default_port,
                None => anyhow::bail!("invalid backup endpoint {entry:?}"),
            };
            (host.to_string(), port)
        } else if entry.matches(':').count() == 1 {
            let (host, p) = entry.split_once(':').unwrap_or((entry, ""));
            (
                host.to_string(),
                p.parse::<u16>()
                    .map_err(|_| anyhow::anyhow!("invalid backup endpoint port in {entry:?}"))?,
            )
        } else {
            // Bare hostname or bare IPv6 literal (no port).
            (entry.to_string(), default_port)
        };
        ensure!(
            !host.is_empty() && port > 0,
            "invalid backup endpoint {entry:?}"
        );
        ensure!(
            host.parse::<std::net::IpAddr>().is_ok()
                || host
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_')),
            "invalid backup endpoint host {host:?}"
        );
        let endpoint = (host, port);
        ensure!(
            primary != Some(&endpoint) && !out.contains(&endpoint),
            "duplicate backup endpoint {entry:?}"
        );
        out.push(endpoint);
    }
    Ok(out)
}

pub fn parse_probe_endpoints(raw: &str) -> Result<Vec<String>> {
    if raw.trim().is_empty() {
        return Ok(DEFAULT_PROBE_ENDPOINTS
            .iter()
            .map(|s| s.to_string())
            .collect());
    }
    let mut out: Vec<String> = Vec::new();
    for entry in raw.split(',').map(str::trim).filter(|e| !e.is_empty()) {
        ensure!(out.len() < 4, "at most 4 probe endpoints");
        ensure!(entry.len() <= 512, "probe endpoint too long");
        let url =
            Url::parse(entry).map_err(|_| anyhow::anyhow!("invalid probe endpoint {entry:?}"))?;
        ensure!(
            url.scheme() == "https"
                && url.host_str().is_some()
                && url.username().is_empty()
                && url.password().is_none()
                && url.query().is_none()
                && url.fragment().is_none(),
            "probe endpoints must be https URLs without userinfo, query or fragment"
        );
        ensure!(
            !out.contains(&entry.to_string()),
            "duplicate probe endpoint"
        );
        out.push(entry.to_string());
    }
    ensure!(!out.is_empty(), "probe-endpoints must not be empty");
    Ok(out)
}

pub fn parse_proxy(s: &str) -> Result<Url> {
    let u = Url::parse(s)?;
    ensure!(
        ["http", "https"].contains(&u.scheme())
            && u.host_str().is_some()
            && u.port_or_known_default().is_some()
            && u.path() == "/"
            && u.query().is_none()
            && u.fragment().is_none(),
        "proxy must be an HTTP(S) origin"
    );
    Ok(u)
}

mod protocols;
pub mod wireguard;
pub use protocols::{Protocol, decode64, unescape};
pub use wireguard::WireGuard;

#[cfg(test)]
mod settings_tests {
    use super::*;
    fn ssh(extra: &[&str]) -> Result<Config> {
        let mut args: Vec<String> = ["-H", "example.com", "-P", "22", "-u", "u", "-p", "p"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        args.extend(extra.iter().map(|s| s.to_string()));
        Config::parse(&args)
    }
    #[test]
    fn new_settings_default_to_current_behaviour() {
        let c = ssh(&[]).unwrap();
        assert!(!c.boolean("block-doh"));
        assert!(!c.boolean("pre-tun-kill-switch"));
        assert!(!c.boolean("tun-mss-clamp"));
        assert_eq!(c.health_probe_budget(), std::time::Duration::from_secs(5));
        assert_eq!(c.tun_dns_servers(), vec!["1.1.1.1", "9.9.9.9"]);
        assert_eq!(c.log_channel_events(), "sampled");
        assert_eq!(
            c.conn_idle_timeout(),
            Some(std::time::Duration::from_secs(600))
        );
        assert_eq!(
            c.conn_half_close_timeout(),
            std::time::Duration::from_secs(30)
        );
        assert!(!c.require_exit_ip());
    }
    #[test]
    fn conn_timeouts_and_require_exit_ip_are_validated() {
        assert_eq!(
            ssh(&["-conn-idle-timeout", "0"])
                .unwrap()
                .conn_idle_timeout(),
            None
        );
        assert!(ssh(&["-conn-idle-timeout", "29"]).is_err());
        assert!(ssh(&["-conn-idle-timeout", "86401"]).is_err());
        assert!(ssh(&["-conn-half-close-timeout", "0"]).is_err());
        assert!(ssh(&["-conn-half-close-timeout", "301"]).is_err());
        assert!(ssh(&["-require-exit-ip"]).unwrap().require_exit_ip());
    }
    #[test]
    fn secondary_dns_and_probe_budget_are_validated() {
        let c = ssh(&["-tun-dns-server-2", "9.9.9.9", "-health-probe-budget", "7"]).unwrap();
        assert_eq!(c.tun_dns_servers(), vec!["1.1.1.1", "9.9.9.9"]);
        // Duplicate secondary collapses to one resolver.
        let c = ssh(&["-tun-dns-server-2", "1.1.1.1"]).unwrap();
        assert_eq!(c.tun_dns_servers(), vec!["1.1.1.1"]);
        // Explicit empty disables the secondary; absent defaults it.
        let c = ssh(&["-tun-dns-server-2", ""]).unwrap();
        assert_eq!(c.tun_dns_servers(), vec!["1.1.1.1"]);
        // Primary 9.9.9.9 pairs with 1.1.1.1 by default.
        let c = ssh(&["-tun-dns-server", "9.9.9.9"]).unwrap();
        assert_eq!(c.tun_dns_servers(), vec!["9.9.9.9", "1.1.1.1"]);
        // Stage timeout defaults/validation.
        let c = ssh(&[]).unwrap();
        assert_eq!(
            c.tls_handshake_timeout(),
            std::time::Duration::from_secs(15)
        );
        assert_eq!(
            c.ssh_handshake_timeout(),
            std::time::Duration::from_secs(20)
        );
        assert!(ssh(&["-tls-handshake-timeout", "4"]).is_err());
        assert!(ssh(&["-tls-handshake-timeout", "61"]).is_err());
        assert!(ssh(&["-tun-dns-server-2", "not-an-ip"]).is_err());
        assert!(ssh(&["-tun-dns-server-2", "127.0.0.1"]).is_err());
        assert!(
            ssh(&[
                "-ssh-ipv4-only",
                "-tun-dns-server-2",
                "2606:4700:4700::1111"
            ])
            .is_err()
        );
        assert!(ssh(&["-health-probe-budget", "1"]).is_err());
        assert!(ssh(&["-health-probe-budget", "31"]).is_err());
        assert!(ssh(&["-log-channel-events", "verbose"]).is_err());
        assert!(ssh(&["-block-doh", "-pre-tun-kill-switch"]).is_ok());
    }
    #[test]
    fn backup_and_probe_endpoints_are_validated() {
        let c = ssh(&[
            "-backup-endpoints",
            "backup1.example.com, backup2.example.com:8443, [2001:db8::1]:443",
        ])
        .unwrap();
        assert_eq!(
            c.backup_endpoints().unwrap(),
            vec![
                ("backup1.example.com".into(), 22),
                ("backup2.example.com".into(), 8443),
                ("2001:db8::1".into(), 443),
            ]
        );
        assert_eq!(c.endpoints().unwrap().len(), 4);
        assert!(ssh(&["-backup-endpoints", "https://evil.example.com"]).is_err());
        assert!(ssh(&["-backup-endpoints", "user@evil.example.com"]).is_err());
        assert!(
            ssh(&["-backup-endpoints", "example.com:22"]).is_err(),
            "duplicate of primary"
        );
        assert!(ssh(&["-backup-endpoints", "a.example.com,a.example.com"]).is_err());
        assert!(ssh(&["-backup-endpoints", "a.example.com:0"]).is_err());
        assert!(ssh(&["-backup-endpoints", "a.example.com:notaport"]).is_err());
        assert_eq!(ssh(&[]).unwrap().probe_endpoints().unwrap().len(), 2);
        let c = ssh(&["-probe-endpoints", "https://probe.example.com/health"]).unwrap();
        assert_eq!(
            c.probe_endpoints().unwrap(),
            vec!["https://probe.example.com/health"]
        );
        assert!(ssh(&["-probe-endpoints", "http://probe.example.com"]).is_err());
        assert!(ssh(&["-probe-endpoints", "https://user:pass@probe.example.com"]).is_err());
        assert!(ssh(&["-probe-endpoints", "https://probe.example.com/?token=x"]).is_err());
        assert!(!ssh(&[]).unwrap().socks_early_reply());
        assert!(ssh(&["-socks-early-reply"]).unwrap().socks_early_reply());
    }
    #[test]
    fn phase3_settings_default_off_and_validate() {
        let c = ssh(&[]).unwrap();
        assert_eq!(c.log_level(), "info");
        assert_eq!(c.log_format(), "text");
        assert!(!c.xray_options().any());
        assert!(c.ssh_alpn().is_empty());
        assert_eq!(c.dns_bootstrap_url(), None);
        assert!(!c.mtu_auto_apply());
        assert!(!c.boolean("tls-record-fragment"));
        let c = ssh(&[
            "-log-level",
            "debug",
            "-log-format",
            "ndjson",
            "-xray-mux",
            "-xray-mux-concurrency",
            "16",
            "-xray-tcp-fast-open",
            "-xray-tcp-keepalive-interval",
            "30",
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
            "-ssh-alpn",
            "h2,http/1.1",
            "-dns-bootstrap-doh",
            "-mtu-auto-apply",
            "-tls-record-fragment",
        ])
        .unwrap();
        assert_eq!(c.log_level(), "debug");
        assert_eq!(c.log_format(), "ndjson");
        let options = c.xray_options();
        assert!(options.any() && options.mux && options.fragment() && options.sockopt());
        assert_eq!(options.mux_concurrency, 16);
        assert_eq!(options.tcp_keep_alive_interval, Some(30));
        assert_eq!(c.ssh_alpn(), vec!["h2", "http/1.1"]);
        assert_eq!(c.dns_bootstrap_url().as_deref(), Some(DEFAULT_DOH_URL));
        assert!(c.mtu_auto_apply());
        // Invalid values fail at parse time.
        for extra in [
            vec!["-log-level", "verbose"],
            vec!["-log-format", "json"],
            vec!["-xray-mux-concurrency", "0"],
            vec!["-xray-mux-concurrency", "129"],
            vec!["-xray-tcp-keepalive-interval", "3601"],
            vec!["-xray-tcp-congestion", "magic"],
            vec!["-xray-fragment-packets", "3-1"],
            vec!["-xray-fragment-length", "0-100"],
            vec!["-xray-fragment-interval", "10-2000"],
            vec!["-xray-noise", "bogus:10:10"],
            vec!["-xray-noise", "rand:0:10"],
            vec!["-ssh-alpn", "h2,h2"],
            vec!["-ssh-alpn", "bad token"],
            vec!["-dns-bootstrap-url", "http://dns.example/dns-query"],
            vec![
                "-dns-bootstrap-url",
                "https://user:pass@dns.example/dns-query",
            ],
            vec![
                "-dns-bootstrap-url",
                "https://dns.example/dns-query?token=x",
            ],
        ] {
            assert!(ssh(&extra).is_err(), "{extra:?} must be rejected");
        }
        // Custom core config + generated-config options: rejected.
        let custom = Config::parse(&[
            "-mode".into(),
            "xray".into(),
            "-v2ray-config".into(),
            "{}".into(),
            "-xray-mux".into(),
        ]);
        assert!(custom.is_err());
    }
}
