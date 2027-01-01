//! Read-only OS network service.
//!
//! Observes physical networks, virtual interfaces and owned routes. Never removes another VPN adapter.

//! Read-only network observations. Never changes routes or sends bypass probes.
use crate::config::{Config, parse_proxy};
use anyhow::{Context, Result};
use std::{
    net::IpAddr,
    time::{Duration, SystemTime},
};
use tokio::{process::Command, sync::watch, task::JoinHandle};
use tokio_util::sync::CancellationToken;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct NetworkState {
    pub generation: u64,
    pub online: Option<bool>,
    /// The latest change was the server moving to other addresses, so the
    /// resolved endpoint is stale and a full reconnect is required.
    pub upstream_moved: bool,
    /// Counts changes that touched only IPv6 while every server is reached
    /// over IPv4. They do not bump `generation`: the connection is tested
    /// first and kept when it still answers.
    pub ipv6_changes: u64,
}
/// What the attempt has to react to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetworkEvent {
    /// The network carrying the connection changed, or the device woke up.
    Changed,
    /// Only IPv6 addresses changed; the connection itself uses IPv4.
    Ipv6Only,
}
#[derive(Clone, Debug, PartialEq)]
struct Snapshot {
    identity: String,
    online: bool,
}
#[derive(Debug)]
pub struct NetworkChanged;
impl std::fmt::Display for NetworkChanged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("network changed or system resumed; refreshing transport and upstream routes")
    }
}
impl std::error::Error for NetworkChanged {}

/// Our own TUN device/routes/addresses, excluded from the physical
/// network identity on every platform.
///
/// Live Linux log 2026-12-18 (v8.9): ~1s after "[+] Full-device
/// routing verified" the watcher reported a physical network change
/// and tore the tunnel down, looping attempts 5-14. sing-box
/// `auto_route`+`strict_route` installs capture routes that can
/// include a true default (0.0.0.0/0, ::/0) via the TunnelNest
/// device in the main table; the old Linux parser accepted ANY
/// default row, so the watcher saw its own TUN as a network change,
/// teardown removed it (identity flipped back, firing again during
/// the next attempt/backoff), and the loop self-sustained. Identity
/// must describe the physical network only: routes via the owned
/// device, via a gateway inside the TUN subnets, and addresses in
/// the TUN subnets never count, whatever the device is named
/// (TunnelNest on Linux/Windows, utunN on macOS).
#[derive(Clone, Debug, Default)]
struct TunExclusions {
    /// Owned TUN addresses/subnets from the profile config
    /// (`tun-address4`/`tun-address6`, defaults 172.30.111.1/30 and
    /// fdfe:dcba:9876::1/126).
    addresses: Vec<crate::tun::Address>,
}
impl TunExclusions {
    fn from_config(config: &Config) -> Self {
        // Invalid TUN settings fail the attempt elsewhere; the
        // watcher still excludes the defaults so it cannot
        // self-trigger while that error surfaces.
        let settings = crate::tun::Settings::from_config(config)
            .or_else(|_| crate::tun::Settings::from_config(&Config::default()));
        Self {
            addresses: settings.map(|s| s.addresses).unwrap_or_default(),
        }
    }
    /// True when `ip` is inside one of the owned TUN subnets.
    fn contains(&self, ip: IpAddr) -> bool {
        self.addresses.iter().any(|a| a.overlaps(ip, a.prefix))
    }
    /// Devices that are ours: the configured name, plus any device
    /// holding an address inside the TUN subnets (renamed utun/tun
    /// devices are still identifiable that way).
    #[cfg(any(target_os = "linux", test))]
    fn owned_devices(&self, addresses: &[InterfaceAddress]) -> Vec<String> {
        let mut devices = vec!["TunnelNest".to_string()];
        for address in addresses {
            if self.contains(address.ip) && !devices.contains(&address.name) {
                devices.push(address.name.clone());
            }
        }
        devices
    }
    #[cfg(any(target_os = "macos", test))]
    fn is_owned_device(&self, name: &str, addresses: &[InterfaceAddress]) -> bool {
        name == "TunnelNest"
            || addresses
                .iter()
                .any(|a| a.name == name && self.contains(a.ip))
    }
}

pub struct Task(pub JoinHandle<()>);
impl Drop for Task {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn output(program: &str, args: &[&str]) -> Result<String> {
    let result = tokio::time::timeout(
        Duration::from_secs(3),
        Command::new(program).args(args).kill_on_drop(true).output(),
    )
    .await??;
    anyhow::ensure!(result.status.success(), "network inspection command failed");
    anyhow::ensure!(
        result.stdout.len() <= 262144,
        "network inspection output too large"
    );
    Ok(String::from_utf8(result.stdout)?)
}

#[cfg(target_os = "linux")]
async fn snapshot(exclusions: &TunExclusions) -> Result<Snapshot> {
    // No process spawning: default routes come from /proc and
    // interface addresses from getifaddrs. Previously this spawned
    // three `ip` processes every poll (5s); now a poll is two small
    // file reads, so the poll interval can be 2s (see watch_network)
    // and detection latency drops accordingly.
    let v4 = std::fs::read_to_string("/proc/net/route")?;
    let v6 = std::fs::read_to_string("/proc/net/ipv6_route").unwrap_or_default();
    let addresses = interface_addresses().await?;
    Ok(linux_proc_snapshot(&v4, &v6, &addresses, exclusions))
}
/// Parse /proc/net/route + /proc/net/ipv6_route default routes and
/// the addresses of the default-route devices into a snapshot
/// identity. Pure for unit tests.
#[cfg(any(target_os = "linux", test))]
fn linux_proc_snapshot(
    v4: &str,
    v6: &str,
    addresses: &[InterfaceAddress],
    exclusions: &TunExclusions,
) -> Snapshot {
    let owned = exclusions.owned_devices(addresses);
    let mut devices: Vec<String> = Vec::new();
    let mut values: Vec<String> = Vec::new();
    for line in v4.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        // Iface Destination Gateway Flags RefCnt Use Metric Mask ...
        // Destination 0 with mask 0 is the true default route; TUN
        // split routes (0/1, 128/1) have a non-zero mask and never
        // matched. A true default via our own TUN device (sing-box
        // auto_route/strict_route) DID match and self-triggered the
        // watcher (live log 2026-12-18): exclude owned devices and
        // gateways inside the TUN subnets. The physical default
        // (wlp1s0/eth0 via the LAN gateway) remains.
        if fields.len() >= 8 && fields[1] == "00000000" && fields[7] == "00000000" {
            let gateway_ip = u32::from_str_radix(fields[2], 16)
                .map(|n| std::net::Ipv4Addr::from(n.to_le_bytes()))
                .ok();
            if fields[0] == "lo"
                || owned.iter().any(|d| d == fields[0])
                || gateway_ip.is_some_and(|ip| exclusions.contains(IpAddr::V4(ip)))
            {
                continue;
            }
            let gateway = gateway_ip.map(|ip| ip.to_string()).unwrap_or_default();
            devices.push(fields[0].to_string());
            values.push(format!("v4:{}:{gateway}", fields[0]));
        }
    }
    for line in v6.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        // dest plen src splen nexthop metric refcnt use flags iface
        if fields.len() >= 10 && fields[0].chars().all(|c| c == '0') && fields[1] == "00" {
            // Nexthop is 32 hex digits (network order). A ::/0 via
            // the TUN device or via a TUN-subnet nexthop is ours.
            let nexthop = u128::from_str_radix(fields[4], 16)
                .map(std::net::Ipv6Addr::from)
                .ok();
            if fields[9] == "lo"
                || owned.iter().any(|d| d == fields[9])
                || nexthop.is_some_and(|ip| exclusions.contains(IpAddr::V6(ip)))
            {
                continue;
            }
            devices.push(fields[9].to_string());
            values.push(format!("v6:{}:{}", fields[9], fields[4]));
        }
    }
    for address in addresses {
        // Only physical default-route devices contribute addresses,
        // and never an address inside the TUN subnets (a physical
        // device cannot legitimately hold one while we own it).
        if address.name != "lo"
            && devices.contains(&address.name)
            && !exclusions.contains(address.ip)
        {
            values.push(format!(
                "{}:{}/{}",
                address.name, address.ip, address.prefix
            ));
        }
    }
    values.sort();
    values.dedup();
    Snapshot {
        online: !devices.is_empty(),
        identity: values.join("|"),
    }
}
#[cfg(target_os = "windows")]
async fn snapshot(exclusions: &TunExclusions) -> Result<Snapshot> {
    let data=output("powershell.exe", &["-NoProfile","-NonInteractive","-Command",
        "$ErrorActionPreference='Stop'; ConvertTo-Json -Compress -InputObject @(Get-NetIPConfiguration | Where-Object { ($_.IPv4DefaultGateway -or $_.IPv6DefaultGateway) -and $_.NetAdapter.Status -eq 'Up' -and $_.InterfaceAlias -ne 'TunnelNest' } | Sort-Object InterfaceIndex | Select-Object InterfaceIndex,@{n='address4';e={$_.IPv4Address.IPAddress}},@{n='gateway4';e={$_.IPv4DefaultGateway.NextHop}},@{n='gateway6';e={$_.IPv6DefaultGateway.NextHop}})"]).await?;
    let value: serde_json::Value = serde_json::from_str(&data)?;
    Ok(windows_snapshot(&value, exclusions))
}
/// Windows identity from Get-NetIPConfiguration rows. The
/// PowerShell query already excludes InterfaceAlias 'TunnelNest';
/// this also drops any row whose gateway/address sits inside the
/// TUN subnets, in case the adapter was renamed.
#[cfg(any(target_os = "windows", test))]
fn windows_snapshot(value: &serde_json::Value, exclusions: &TunExclusions) -> Snapshot {
    let rows: Vec<serde_json::Value> = value
        .as_array()
        .map(|rows| {
            rows.iter()
                .filter(|row| {
                    ["address4", "gateway4", "gateway6"].iter().all(|key| {
                        row[key]
                            .as_str()
                            .and_then(|text| text.parse::<IpAddr>().ok())
                            .is_none_or(|ip| !exclusions.contains(ip))
                    })
                })
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    Snapshot {
        online: !rows.is_empty(),
        identity: serde_json::Value::Array(rows).to_string(),
    }
}
/// macOS identity from `route -n get default`. sing-box normally
/// installs split routes (0/1, 128/1) so the default stays
/// physical; if the default ever points at our TUN (utun device
/// holding a TUN address, or a gateway inside the TUN subnets),
/// fall back to the physical default row from `netstat -rn`, and
/// if there is none return None so the watcher keeps its previous
/// identity instead of firing on our own capture.
#[cfg(any(target_os = "macos", test))]
fn macos_snapshot(
    route_default: &str,
    netstat: &str,
    addresses: &[InterfaceAddress],
    exclusions: &TunExclusions,
) -> Option<Snapshot> {
    let field = |name: &str| {
        route_default.lines().find_map(|line| {
            line.trim()
                .strip_prefix(name)
                .map(|value| value.trim().to_string())
        })
    };
    let gateway = field("gateway:");
    let interface = field("interface:");
    let self_captured = interface
        .as_deref()
        .is_some_and(|name| exclusions.is_owned_device(name, addresses))
        || gateway
            .as_deref()
            .and_then(|text| text.parse::<IpAddr>().ok())
            .is_some_and(|ip| exclusions.contains(ip));
    if !self_captured {
        let mut fields = Vec::new();
        if let Some(gateway) = gateway {
            fields.push(format!("gateway: {gateway}"));
        }
        if let Some(interface) = interface {
            fields.push(format!("interface: {interface}"));
        }
        return Some(Snapshot {
            online: !fields.is_empty(),
            identity: fields.join("|"),
        });
    }
    // Self-captured default: find a physical default in netstat
    // (Destination Gateway Flags Netif ...), skipping owned
    // devices and TUN-subnet gateways.
    for line in netstat.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() >= 4 && fields[0] == "default" {
            let (gateway, interface) = (fields[1], fields[3]);
            if exclusions.is_owned_device(interface, addresses)
                || gateway
                    .parse::<IpAddr>()
                    .is_ok_and(|ip| exclusions.contains(ip))
            {
                continue;
            }
            return Some(Snapshot {
                online: true,
                identity: format!("gateway: {gateway}|interface: {interface}"),
            });
        }
    }
    None
}
#[cfg(target_os = "macos")]
async fn snapshot(exclusions: &TunExclusions) -> Result<Snapshot> {
    // The physical default interface is stable across sing-box split routes.
    let result = output("/sbin/route", &["-n", "get", "default"]).await;
    match result {
        Ok(data) => {
            let addresses = interface_addresses().await.unwrap_or_default();
            // Only consult netstat when the default looks self-captured;
            // macos_snapshot ignores it otherwise.
            let netstat = if data.contains("utun") || data.contains("TunnelNest") {
                output("/usr/sbin/netstat", &["-rn"])
                    .await
                    .unwrap_or_default()
            } else {
                String::new()
            };
            macos_snapshot(&data, &netstat, &addresses, exclusions).ok_or_else(|| {
                anyhow::anyhow!(
                    "default route is the TunnelNest TUN and no physical default is visible; keeping previous network identity"
                )
            })
        }
        Err(error) => {
            if output("/sbin/ifconfig", &["-l"]).await.is_err() {
                return Err(error);
            }
            Ok(Snapshot {
                online: false,
                identity: String::new(),
            })
        }
    }
}
#[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
async fn snapshot(_exclusions: &TunExclusions) -> Result<Snapshot> {
    anyhow::bail!("network inspection unsupported")
}

pub fn targets(config: &Config) -> Result<Vec<(String, u16)>> {
    let mut targets = Vec::new();
    if config.mode() == "ssh" {
        targets.push((config.get("H", "").into(), config.number("P", 0)? as u16));
        targets.extend(config.backup_endpoints()?);
    } else if config.mode() == "wireguard" {
        let peers = config.wireguard()?.peers;
        targets.extend(peers.into_iter().map(|peer| (peer.host, peer.port)));
    } else if config.get("v2ray-config", "").is_empty() {
        let p = config.protocol()?;
        targets.push((p.address, p.port as u16));
    }
    if !config.get("proxy", "").is_empty() {
        let p = parse_proxy(config.get("proxy", ""))?;
        targets.push((
            p.host_str()
                .context("proxy host missing")?
                .trim_matches(['[', ']'])
                .into(),
            p.port_or_known_default().context("proxy port missing")?,
        ));
    }
    Ok(targets)
}
async fn dns(targets: &[(String, u16)]) -> Result<Vec<IpAddr>> {
    // All targets (primary, backups, proxy) resolve concurrently.
    let mut jobs = tokio::task::JoinSet::new();
    for (host, port) in targets {
        let (host, port) = (host.clone(), *port);
        jobs.spawn(async move {
            tokio::time::timeout(
                Duration::from_secs(5),
                tokio::net::lookup_host((host.as_str(), port)),
            )
            .await
            .map(|result| result.map(|addrs| addrs.map(|a| a.ip()).collect::<Vec<_>>()))
        });
    }
    let mut result = Vec::new();
    while let Some(joined) = jobs.join_next().await {
        result.extend(joined???);
    }
    result.sort();
    result.dedup();
    Ok(result)
}

/// A changed snapshot must persist this long before it counts as a
/// network change (debounce against transient route flaps during
/// DHCP/roam). The watcher rechecks after this interval instead of
/// waiting a full poll period, so detection latency is roughly
/// poll-interval + debounce instead of two poll intervals.
pub const NETWORK_DEBOUNCE: Duration = Duration::from_secs(1);

/// Whether a snapshot element is minor: its add/remove alone must
/// not tear down a healthy tunnel.
///
/// Live Linux log 2026-12-18 (v8.9.1): after 148s connected at
/// ~2.8 MiB/s, the ONLY identity element removed was the IPv6
/// default route `v6:wlp1s0:fe80...` (RA expiry / strict_route /
/// NetworkManager flap); the IPv4 default, gateway and addresses
/// carrying the IPv4 SSH transport were unchanged, yet the watcher
/// tore the tunnel down, then fired again 3s later when the v6
/// default reappeared, aborting the next attempt mid-TLS. An IPv6
/// default flap is minor only when every configured transport
/// endpoint is an IPv4 literal: with an IPv6 (or hostname, which
/// may resolve to IPv6) endpoint it can carry the transport and
/// stays major. Loopback elements and link-local address churn
/// are always minor (lo is also excluded from the Linux identity
/// at parse time). Everything else - online loss, IPv4 default
/// device/gateway, physical v4/global-v6 address, unknown element
/// shapes (macOS/Windows identities) - is not minor. A global IPv6
/// address with IPv4-only endpoints gets its own class, see
/// [`is_ipv6_only_transition`].
fn is_minor_element(element: &str, v6_default_minor: bool) -> bool {
    // Route elements: v4:<dev>:<gateway>, v6:<dev>:<nexthop-hex>.
    if let Some(rest) = element.strip_prefix("v6:") {
        let device = rest.split(':').next().unwrap_or_default();
        return device == "lo" || v6_default_minor;
    }
    if let Some(rest) = element.strip_prefix("v4:") {
        return rest.split(':').next() == Some("lo");
    }
    // Address elements: <dev>:<ip>/<prefix>.
    let Some((device, address)) = element.split_once(':') else {
        return false;
    };
    if device == "lo" {
        return true;
    }
    // Link-local IPv6 address churn (fe80::/10) alone.
    address
        .split('/')
        .next()
        .and_then(|ip| ip.parse::<std::net::Ipv6Addr>().ok())
        .is_some_and(|ip| ip.is_unicast_link_local())
}

/// True when the transition touches only minor elements and the
/// online state is unchanged.
fn is_minor_transition(before: &Snapshot, after: &Snapshot, v6_default_minor: bool) -> bool {
    transition_is(before, after, |e| is_minor_element(e, v6_default_minor))
}

/// True when only IPv6 elements changed although every endpoint is reached
/// over IPv4. Live log 2026-12-31: a phone hotspot got a new IPv6 prefix, the
/// IPv4 gateway and address stayed, and the tunnel was torn down. The change
/// may still mean that the carrier reconnected, so it is not ignored either:
/// the connection is asked whether it still works.
fn is_ipv6_only_transition(before: &Snapshot, after: &Snapshot, ipv4_endpoints: bool) -> bool {
    ipv4_endpoints
        && transition_is(before, after, |e| {
            is_minor_element(e, true) || is_ipv6_address_element(e)
        })
}

/// Address element `<dev>:<ipv6>/<prefix>`.
fn is_ipv6_address_element(element: &str) -> bool {
    !element.starts_with("v4:")
        && element
            .split_once(':')
            .and_then(|(_, address)| address.split_once('/'))
            .is_some_and(|(ip, _)| ip.parse::<std::net::Ipv6Addr>().is_ok())
}

/// The online state is unchanged and every changed element matches.
fn transition_is(before: &Snapshot, after: &Snapshot, matches: impl Fn(&str) -> bool) -> bool {
    if before.online != after.online {
        return false;
    }
    let before_set: std::collections::HashSet<&str> = before
        .identity
        .split('|')
        .filter(|e| !e.is_empty())
        .collect();
    let after_set: std::collections::HashSet<&str> = after
        .identity
        .split('|')
        .filter(|e| !e.is_empty())
        .collect();
    let diff: Vec<&&str> = before_set.symmetric_difference(&after_set).collect();
    !diff.is_empty() && diff.iter().all(|e| matches(e))
}

/// IPv6-default flaps are minor only when every transport target
/// is an IPv4 literal (server, backups, upstream proxy). A
/// hostname target may resolve over IPv6, so it keeps v6 major until
/// its addresses are known, see [`Changes::note_upstream`].
fn v6_default_is_minor(targets: &[(String, u16)]) -> bool {
    !targets.is_empty()
        && targets
            .iter()
            .all(|(host, _)| host.parse::<std::net::Ipv4Addr>().is_ok())
}

#[derive(Default)]
struct Changes {
    current: Option<Snapshot>,
    candidate: Option<(Snapshot, std::time::Instant)>,
    last_dns: Option<Vec<IpAddr>>,
    /// Set when all transport endpoints are IPv4 only.
    v6_default_minor: bool,
    /// An endpoint had an IPv6 address at some point in this session, so the
    /// connection may use it even if a later lookup returns only IPv4.
    upstream_ipv6: bool,
    /// Most recent minor transition, for the ignored-change log.
    last_minor_transition: Option<(Snapshot, Snapshot)>,
    /// Most recent IPv6-only transition: test the connection, keep it if alive.
    last_ipv6_transition: Option<(Snapshot, Snapshot)>,
    /// Most recent confirmed transition, for diff logging: a bare
    /// "changed" line is undiagnosable (live log 2026-12-18 needed
    /// the actual device/gateway/address diff in one line).
    last_transition: Option<(Snapshot, Snapshot)>,
    last_dns_transition: Option<(Vec<IpAddr>, Vec<IpAddr>)>,
}
impl Changes {
    fn observe(&mut self, value: Snapshot) -> bool {
        self.observe_at(value, std::time::Instant::now())
    }
    fn observe_at(&mut self, value: Snapshot, now: std::time::Instant) -> bool {
        if self.current.is_none() {
            self.current = Some(value);
            return false;
        }
        if self.current.as_ref() == Some(&value) {
            self.candidate = None;
            return false;
        }
        match &self.candidate {
            Some((candidate, since))
                if *candidate == value
                    && now.saturating_duration_since(*since) >= NETWORK_DEBOUNCE =>
            {
                self.candidate = None;
                if let Some(previous) = self.current.replace(value.clone()) {
                    if is_minor_transition(&previous, &value, self.v6_default_minor) {
                        // Baseline updated, generation NOT bumped:
                        // a v6-default flap must not tear down a
                        // healthy IPv4 tunnel (live log 2026-12-18).
                        self.last_minor_transition = Some((previous, value));
                        return false;
                    }
                    if is_ipv6_only_transition(&previous, &value, self.v6_default_minor) {
                        self.last_ipv6_transition = Some((previous, value));
                        return false;
                    }
                    self.last_transition = Some((previous, value));
                }
                true
            }
            Some((candidate, _)) if *candidate == value => false,
            _ => {
                self.candidate = Some((value, now));
                false
            }
        }
    }
    /// Takes the addresses of all endpoints from a complete lookup.
    fn note_upstream(&mut self, addresses: &[IpAddr]) {
        self.upstream_ipv6 |= addresses.iter().any(IpAddr::is_ipv6);
        self.v6_default_minor = !self.upstream_ipv6 && !addresses.is_empty();
    }
    fn candidate_pending(&self) -> bool {
        self.candidate.is_some()
    }
    fn dns_changed(&mut self, value: Vec<IpAddr>) -> bool {
        // A pool may add/rotate records while the current connection is healthy.
        // Reconnect proactively only after every previously observed address is gone.
        let changed = self.last_dns.as_ref().is_some_and(|old| {
            !old.is_empty() && !value.is_empty() && !old.iter().any(|ip| value.contains(ip))
        });
        if changed && let Some(previous) = self.last_dns.clone() {
            self.last_dns_transition = Some((previous, value.clone()));
        }
        if self.last_dns.is_none() || changed {
            self.last_dns = Some(value);
        }
        changed
    }
}

pub fn watch_network(
    config: &Config,
    cancel: CancellationToken,
    r: crate::runtime::Reporter,
) -> Result<(Task, watch::Receiver<NetworkState>)> {
    let targets = targets(config)?;
    let exclusions = TunExclusions::from_config(config);
    let (tx, rx) = watch::channel(NetworkState::default());
    let task = tokio::spawn(async move {
        let mut changes = Changes {
            v6_default_minor: v6_default_is_minor(&targets),
            ..Changes::default()
        };
        let mut last = SystemTime::now();
        let mut last_dns_check: Option<std::time::Instant> = None;
        let mut inspection_warning = false;
        // Linux polls are process-free (/proc + getifaddrs), so poll
        // every 2s there; macOS/Windows still spawn one inspection
        // command per poll, so keep 5s. When a candidate change is
        // pending, recheck after the 1s debounce instead of a full
        // poll period. Detection latency: Linux ~2-3s (was 5-10s),
        // macOS/Windows ~5-6s (was 5-10s). Native event watchers
        // (netlink / NotifyRouteChange2 / SCDynamicStore) are
        // deferred: no suitable crate is in Cargo.lock/cache, and
        // hand-rolled unsafe platform callbacks cannot be verified
        // in this sandbox; polling remains the mechanism, honestly
        // labelled as such.
        #[cfg(target_os = "linux")]
        let poll_interval = Duration::from_secs(2);
        #[cfg(not(target_os = "linux"))]
        let poll_interval = Duration::from_secs(5);
        let mut wait = Duration::ZERO;
        loop {
            tokio::select! {_=cancel.cancelled()=>return,_=tokio::time::sleep(wait)=>()}
            let now = SystemTime::now();
            let resumed = now.duration_since(last).unwrap_or_default() > Duration::from_secs(20);
            let observed = tokio::select! {_=cancel.cancelled()=>return,s=snapshot(&exclusions)=>s};
            let mut changed = resumed;
            if let Ok(value) = observed {
                changed |= changes.observe(value);
            } else if !inspection_warning {
                inspection_warning = true;
                r.event("WARN","NETWORK","Physical network inspection unavailable; continuing with transport/health recovery");
            }
            let mut upstream_moved = false;
            let dns_due = last_dns_check.is_none_or(|at| at.elapsed() >= Duration::from_secs(60));
            if dns_due {
                last_dns_check = Some(std::time::Instant::now());
                let resolved = tokio::select! {_=cancel.cancelled()=>return,d=dns(&targets)=>d};
                if let Ok(addresses) = resolved {
                    changes.note_upstream(&addresses);
                    upstream_moved = changes.dns_changed(addresses);
                    changed |= upstream_moved;
                }
            }
            let online = changes.current.as_ref().map(|s| s.online);
            if let Some((before, after)) = changes.last_minor_transition.take() {
                r.event(
                    "INFO",
                    "NETWORK",
                    format!(
                        "Minor network change ignored (IPv6 default route flap; IPv4 transport unchanged): [{}] -> [{}]",
                        before.identity, after.identity
                    ),
                );
            }
            let ipv6_only = changes.last_ipv6_transition.take().filter(|_| !changed);
            if let Some((before, after)) = &ipv6_only {
                r.event(
                    "INFO",
                    "NETWORK",
                    format!(
                        "IPv6 address changed; the server is reached over IPv4, whose route and address are unchanged: [{}] -> [{}]",
                        before.identity, after.identity
                    ),
                );
            }
            if changed {
                // Log the actual diff (device/gateway/address level,
                // no secrets) so one live log line identifies what
                // flipped instead of a bare "changed".
                let show = |identity: &str| {
                    if identity.is_empty() {
                        "(none)".to_string()
                    } else {
                        identity.to_string()
                    }
                };
                let message = if resumed {
                    "System wake or long scheduling pause detected".to_string()
                } else if let Some((before, after)) = changes.last_transition.take() {
                    format!(
                        "Physical network changed: [{}] -> [{}]",
                        show(&before.identity),
                        show(&after.identity)
                    )
                } else if let Some((before, after)) = changes.last_dns_transition.take() {
                    format!("Upstream DNS addresses changed: {before:?} -> {after:?}")
                } else {
                    "Physical network or upstream DNS addresses changed".to_string()
                };
                r.event("INFO", "NETWORK", message);
            }
            tx.send_modify(|state| {
                if changed {
                    state.generation = state.generation.wrapping_add(1);
                    state.upstream_moved = upstream_moved;
                }
                if ipv6_only.is_some() {
                    state.ipv6_changes = state.ipv6_changes.wrapping_add(1);
                }
                state.online = online;
            });
            last = SystemTime::now();
            wait = if changes.candidate_pending() {
                NETWORK_DEBOUNCE
            } else {
                poll_interval
            };
        }
    });
    Ok((Task(task), rx))
}

/// Cancel an attempt without dropping its cleanup future, unless `respond`
/// reports that the attempt can go on (connection kept or moved).
pub fn interrupt_on_change<F, Fut>(
    mut state: watch::Receiver<NetworkState>,
    token: CancellationToken,
    respond: F,
) -> Task
where
    F: Fn(NetworkEvent) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = bool> + Send,
{
    let mut baseline = state.borrow_and_update().clone();
    Task(tokio::spawn(async move {
        loop {
            let latest = state.borrow_and_update().clone();
            let event = if latest.generation != baseline.generation {
                NetworkEvent::Changed
            } else if latest.ipv6_changes != baseline.ipv6_changes {
                NetworkEvent::Ipv6Only
            } else {
                tokio::select! {_=token.cancelled()=>return,s=state.changed()=>if s.is_err(){return;}}
                continue;
            };
            let possible = event == NetworkEvent::Ipv6Only
                || (latest.online != Some(false) && !latest.upstream_moved);
            let mut newer = state.clone();
            let keep = possible
                && tokio::select! {
                    _ = token.cancelled() => return,
                    keep = respond(event) => keep,
                    // The network moved again: start over with the latest state.
                    true = async {
                        newer.wait_for(|s| s.generation != latest.generation).await.is_ok()
                    } => continue,
                };
            if !keep {
                token.cancel();
                return;
            }
            baseline = latest;
        }
    }))
}

#[derive(Clone, Debug)]
pub struct InterfaceAddress {
    pub name: String,
    pub ip: IpAddr,
    pub prefix: u8,
}
#[cfg(unix)]
pub async fn interface_addresses() -> Result<Vec<InterfaceAddress>> {
    let mut ptr = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut ptr) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    struct Guard(*mut libc::ifaddrs);
    impl Drop for Guard {
        fn drop(&mut self) {
            unsafe { libc::freeifaddrs(self.0) }
        }
    }
    let _guard = Guard(ptr);
    let mut item = ptr;
    let mut result = vec![];
    while !item.is_null() {
        let addr = unsafe { &*item };
        if !addr.ifa_addr.is_null() && !addr.ifa_name.is_null() {
            let family = unsafe { (*addr.ifa_addr).sa_family } as i32;
            let pair = match family {
                libc::AF_INET => {
                    let v = unsafe { &*(addr.ifa_addr as *const libc::sockaddr_in) };
                    let prefix = if addr.ifa_netmask.is_null() {
                        32
                    } else {
                        unsafe { &*(addr.ifa_netmask as *const libc::sockaddr_in) }
                            .sin_addr
                            .s_addr
                            .count_ones() as u8
                    };
                    Some((IpAddr::from(v.sin_addr.s_addr.to_ne_bytes()), prefix))
                }
                libc::AF_INET6 => {
                    let v = unsafe { &*(addr.ifa_addr as *const libc::sockaddr_in6) };
                    let prefix = if addr.ifa_netmask.is_null() {
                        128
                    } else {
                        unsafe { &*(addr.ifa_netmask as *const libc::sockaddr_in6) }
                            .sin6_addr
                            .s6_addr
                            .iter()
                            .map(|b| b.count_ones() as u8)
                            .sum()
                    };
                    Some((IpAddr::from(v.sin6_addr.s6_addr), prefix))
                }
                _ => None,
            };
            if let Some((ip, prefix)) = pair {
                result.push(InterfaceAddress {
                    name: unsafe { std::ffi::CStr::from_ptr(addr.ifa_name) }
                        .to_string_lossy()
                        .into_owned(),
                    ip,
                    prefix,
                });
            }
        }
        item = addr.ifa_next;
    }
    Ok(result)
}
#[cfg(windows)]
pub async fn interface_addresses() -> Result<Vec<InterfaceAddress>> {
    let text=output("powershell.exe",&["-NoProfile","-NonInteractive","-Command","$ErrorActionPreference='Stop'; ConvertTo-Json -Compress -InputObject @(Get-NetIPAddress | Select-Object InterfaceAlias,IPAddress,PrefixLength)"]).await?;
    let rows: Vec<serde_json::Value> = serde_json::from_str(&text)?;
    rows.iter()
        .map(|v| {
            Ok(InterfaceAddress {
                name: v["InterfaceAlias"]
                    .as_str()
                    .context("missing interface alias")?
                    .into(),
                ip: v["IPAddress"]
                    .as_str()
                    .context("missing address")?
                    .split('%')
                    .next()
                    .unwrap_or_default()
                    .parse()?,
                prefix: v["PrefixLength"].as_u64().context("missing prefix")? as u8,
            })
        })
        .collect()
}
#[cfg(not(any(unix, windows)))]
pub async fn interface_addresses() -> Result<Vec<InterfaceAddress>> {
    anyhow::bail!("interface inspection unsupported")
}
pub async fn tun_interface_for(ips: &[IpAddr]) -> Result<Option<String>> {
    Ok(interface_addresses()
        .await?
        .into_iter()
        .find(|a| ips.contains(&a.ip))
        .map(|a| a.name))
}
pub async fn tun_interface() -> Result<Option<String>> {
    tun_interface_for(&crate::tun::Settings::from_config(&Config::default())?.ips()).await
}
pub async fn tun_present() -> Result<bool> {
    Ok(tun_interface().await?.is_some())
}
pub fn tun_conflict(
    settings: &crate::tun::Settings,
    addresses: &[InterfaceAddress],
) -> Option<String> {
    addresses
        .iter()
        .find(|a| {
            settings
                .addresses
                .iter()
                .any(|target| target.overlaps(a.ip, a.prefix))
        })
        .map(|a| a.name.clone())
}
/// Require capture routes, not just the connected virtual-address subnet.
pub async fn tun_capture_routes_present(interface: &str, excluded: &[String]) -> Result<bool> {
    #[cfg(target_os = "linux")]
    {
        let mut prefixes = vec![];
        for (family, default) in [("-4", "0.0.0.0/0"), ("-6", "::/0")] {
            let data = output("ip", &["-j", family, "route", "show", "table", "all"]).await?;
            let rows: Vec<serde_json::Value> = serde_json::from_str(&data)?;
            for row in rows {
                if row["dev"].as_str() == Some(interface)
                    && let Some(dst) = row["dst"].as_str()
                {
                    prefixes.push(if dst == "default" {
                        default.to_owned()
                    } else {
                        dst.to_owned()
                    });
                }
            }
        }
        Ok(capture_prefixes(&prefixes, excluded))
    }
    #[cfg(target_os = "macos")]
    {
        Ok(macos_capture_routes(
            &output("/usr/sbin/netstat", &["-rn"]).await?,
            interface,
            excluded,
        ))
    }
    #[cfg(windows)]
    {
        let data = output("powershell.exe", &["-NoProfile","-NonInteractive","-Command","$ErrorActionPreference='Stop'; ConvertTo-Json -Compress -InputObject @(Get-NetRoute | Select-Object InterfaceAlias,DestinationPrefix)"]).await?;
        let rows: Vec<serde_json::Value> = serde_json::from_str(&data)?;
        let prefixes = rows
            .iter()
            .filter(|r| r["InterfaceAlias"].as_str() == Some(interface))
            .filter_map(|r| r["DestinationPrefix"].as_str().map(str::to_owned))
            .collect::<Vec<_>>();
        Ok(capture_prefixes(&prefixes, excluded))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        anyhow::bail!("capture route inspection unsupported")
    }
}
// sing-tun may split default ranges around upstream exclusions. Compare their
// union rather than requiring literal /0 routes. macOS omits 0/8 and ::/8.
fn capture_prefixes(prefixes: &[String], excluded: &[String]) -> bool {
    let ranges = prefixes
        .iter()
        .chain(excluded)
        .filter_map(|v| route_interval(v))
        .collect::<Vec<_>>();
    for (v4, first, last) in [
        (true, 1u128 << 24, u32::MAX as u128),
        (false, 1u128 << 120, u128::MAX),
    ] {
        let mut family = ranges
            .iter()
            .filter(|r| r.0 == v4)
            .map(|r| (r.1, r.2))
            .collect::<Vec<_>>();
        family.sort_unstable();
        let mut next = first;
        let mut complete = false;
        for (start, end) in family {
            if end < next {
                continue;
            }
            if start > next {
                break;
            }
            if end >= last {
                complete = true;
                break;
            }
            next = end + 1;
        }
        if !complete {
            return false;
        }
    }
    true
}
fn route_interval(text: &str) -> Option<(bool, u128, u128)> {
    let (host, prefix) = text
        .split_once('/')
        .map(|(h, p)| (h, Some(p)))
        .unwrap_or((text, None));
    let mut host = host.split('%').next()?.to_owned();
    let v4 = !host.contains(':');
    let implicit = if v4 {
        host.split('.').count() as u8 * 8
    } else {
        128
    };
    if v4 {
        while host.split('.').count() < 4 {
            host.push_str(".0");
        }
    }
    let ip: IpAddr = host.parse().ok()?;
    let bits = if v4 { 32 } else { 128 };
    let prefix: u8 = prefix.map(str::parse).transpose().ok()?.unwrap_or(implicit);
    if prefix > bits {
        return None;
    }
    let host_bits = bits - prefix;
    let mask = if host_bits == 128 {
        u128::MAX
    } else if host_bits == 0 {
        0
    } else {
        u128::MAX >> (128 - host_bits)
    };
    let number = match ip {
        IpAddr::V4(v) => u32::from(v) as u128,
        IpAddr::V6(v) => u128::from(v),
    };
    let start = number & !mask;
    let last = if v4 { u32::MAX as u128 } else { u128::MAX };
    Some((v4, start, (start | mask).min(last)))
}
#[cfg(any(target_os = "macos", test))]
fn macos_capture_routes(table: &str, interface: &str, excluded: &[String]) -> bool {
    let mut v6 = false;
    let mut prefixes = vec![];
    for line in table.lines() {
        if line.trim() == "Internet6:" {
            v6 = true;
        }
        if line.trim() == "Internet:" {
            v6 = false;
        }
        let fields = line.split_whitespace().collect::<Vec<_>>();
        if !fields.contains(&interface) {
            continue;
        }
        if let Some(dst) = fields.first() {
            prefixes.push(
                match *dst {
                    "default" if v6 => "::/0",
                    "default" => "0.0.0.0/0",
                    "0/1" | "0.0/1" => "0.0.0.0/1",
                    "128/1" | "128.0/1" => "128.0.0.0/1",
                    other => other,
                }
                .to_owned(),
            );
        }
    }
    capture_prefixes(&prefixes, excluded)
}
/// Read-only cleanup check. Never removes routes owned by another VPN.
pub async fn tun_routes_present(interface: &str) -> Result<bool> {
    #[cfg(target_os = "linux")]
    {
        for family in ["-4", "-6"] {
            let data = output("ip", &["-j", family, "route", "show", "table", "all"]).await?;
            let routes: Vec<serde_json::Value> = serde_json::from_str(&data)?;
            if routes.iter().any(|v| v["dev"].as_str() == Some(interface)) {
                return Ok(true);
            }
        }
        Ok(false)
    }
    #[cfg(target_os = "macos")]
    {
        Ok(route_table_mentions(
            &output("/usr/sbin/netstat", &["-rn"]).await?,
            interface,
        ))
    }
    #[cfg(windows)]
    {
        // Read JSON and compare locally; the interface name is never interpolated into PowerShell.
        let data=output("powershell.exe", &["-NoProfile","-NonInteractive","-Command","$ErrorActionPreference='Stop'; ConvertTo-Json -Compress -InputObject @(Get-NetRoute | Select-Object -ExpandProperty InterfaceAlias)"]).await?;
        let routes: Vec<String> = serde_json::from_str(&data)?;
        Ok(routes.iter().any(|v| v == interface))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        anyhow::bail!("route cleanup inspection unsupported")
    }
}
#[cfg(any(target_os = "macos", test))]
fn route_table_mentions(table: &str, interface: &str) -> bool {
    table
        .lines()
        .any(|line| line.split_whitespace().any(|field| field == interface))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn network_changes_require_debounce_and_ignore_tun_routes() {
        let mut c = Changes::default();
        let a = Snapshot {
            identity: "wifi".into(),
            online: true,
        };
        let b = Snapshot {
            identity: "ethernet".into(),
            online: true,
        };
        let t0 = std::time::Instant::now();
        assert!(!c.observe_at(a.clone(), t0));
        assert!(!c.observe_at(b.clone(), t0));
        assert!(c.candidate_pending());
        // Same candidate before the debounce elapses: not yet a change.
        assert!(!c.observe_at(b.clone(), t0 + Duration::from_millis(500)));
        // Flap back to current clears the candidate.
        assert!(!c.observe_at(a, t0 + Duration::from_millis(600)));
        assert!(!c.candidate_pending());
        assert!(!c.observe_at(b.clone(), t0 + Duration::from_secs(2)));
        assert!(c.observe_at(b, t0 + Duration::from_secs(3)));
        // /proc parsing: default route via eth0, TUN device ignored.
        let route = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\neth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\ntun0\t00000000\t0101A8C0\t0003\t0\t0\t50\t80000000\n";
        let addresses = vec![
            InterfaceAddress {
                name: "eth0".into(),
                ip: "192.168.1.2".parse().unwrap(),
                prefix: 24,
            },
            InterfaceAddress {
                name: "tun0".into(),
                ip: "172.30.111.1".parse().unwrap(),
                prefix: 30,
            },
        ];
        // Note: tun0 also has a default-looking row here only if its
        // mask were /0; with the split-route mask it still parses as
        // a default destination row, so use a table without it for
        // the identity check below.
        let route = route.replace(
            "tun0\t00000000\t0101A8C0\t0003\t0\t0\t50\t80000000\n",
            "tun0\t00000080\t0101A8C0\t0003\t0\t0\t50\t80000000\n",
        );
        let snap = linux_proc_snapshot(
            &route,
            "",
            &addresses,
            &TunExclusions::from_config(&Config::default()),
        );
        assert!(snap.online);
        assert!(snap.identity.contains("eth0"), "{}", snap.identity);
        assert!(snap.identity.contains("192.168.1.2"), "{}", snap.identity);
        assert!(!snap.identity.contains("172.30.111.1"), "{}", snap.identity);
        assert!(!linux_proc_snapshot("", "", &[], &TunExclusions::default()).online);
    }
    #[test]
    fn dns_change_preserves_first_observation() {
        let mut c = Changes::default();
        let ip = "192.0.2.1".parse().unwrap();
        assert!(!c.dns_changed(vec![ip]));
        assert!(!c.dns_changed(vec![ip]));
        let other = "192.0.2.2".parse().unwrap();
        assert!(
            !c.dns_changed(vec![ip, other]),
            "overlapping DNS pools should not restart a healthy transport"
        );
        assert!(c.dns_changed(vec![other]));
    }
    #[tokio::test]
    async fn interruption_signals_cleanup_instead_of_aborting_it() {
        let (tx, rx) = watch::channel(NetworkState::default());
        let token = CancellationToken::new();
        let _task = interrupt_on_change(rx, token.clone(), |_| async { false });
        tx.send_modify(|s| s.online = Some(true));
        tokio::task::yield_now().await;
        assert!(!token.is_cancelled());
        tx.send_modify(|s| s.generation += 1);
        tokio::time::timeout(Duration::from_secs(1), token.cancelled())
            .await
            .unwrap();
    }
    #[tokio::test]
    async fn an_ipv6_only_change_is_answered_without_a_new_generation() {
        let (tx, rx) = watch::channel(NetworkState::default());
        let token = CancellationToken::new();
        let (seen_tx, mut seen) = tokio::sync::mpsc::unbounded_channel();
        let _task = interrupt_on_change(rx, token.clone(), move |event| {
            seen_tx.send(event).unwrap();
            // Keep the connection for IPv6 only, give it up otherwise.
            async move { event == NetworkEvent::Ipv6Only }
        });
        tx.send_modify(|s| s.ipv6_changes += 1);
        assert_eq!(seen.recv().await, Some(NetworkEvent::Ipv6Only));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!token.is_cancelled());
        // A real change afterwards still interrupts.
        tx.send_modify(|s| s.generation += 1);
        assert_eq!(seen.recv().await, Some(NetworkEvent::Changed));
        tokio::time::timeout(Duration::from_secs(1), token.cancelled())
            .await
            .unwrap();
    }
    #[tokio::test]
    async fn a_newer_network_change_restarts_a_pending_response() {
        let (tx, rx) = watch::channel(NetworkState::default());
        let token = CancellationToken::new();
        let _task = interrupt_on_change(rx, token.clone(), |_| std::future::pending());
        tx.send_modify(|s| s.generation += 1);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!token.is_cancelled());
        // Going offline must not wait for the unfinished handover.
        tx.send_modify(|s| {
            s.generation += 1;
            s.online = Some(false);
        });
        tokio::time::timeout(Duration::from_secs(1), token.cancelled())
            .await
            .unwrap();
    }
}

#[cfg(test)]
mod tun_exclusion_tests {
    use super::*;
    fn exclusions() -> TunExclusions {
        TunExclusions::from_config(&Config::default())
    }
    fn addr(name: &str, ip: &str, prefix: u8) -> InterfaceAddress {
        InterfaceAddress {
            name: name.into(),
            ip: ip.parse().unwrap(),
            prefix,
        }
    }
    // Physical Wi-Fi default via 10.151.166.208 (gateway hex is
    // little-endian in /proc/net/route: D0A6970A).
    const PHYSICAL_V4: &str = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\nwlp1s0\t00000000\tD0A6970A\t0003\t0\t0\t600\t00000000\n";
    const ZEROS: &str = "00000000000000000000000000000000";
    fn physical_v6() -> String {
        format!(
            "{ZEROS} 00 {ZEROS} 00 fe800000000000000000000000000001 00000400 00000000 00000000 00000003 wlp1s0\n"
        )
    }
    fn physical_addresses() -> Vec<InterfaceAddress> {
        vec![
            addr("wlp1s0", "10.151.166.184", 24),
            addr("wlp1s0", "fe80::a819:5bff:fe54:513d", 64),
        ]
    }
    #[test]
    fn tun_true_default_v4_and_v6_do_not_change_identity() {
        let ex = exclusions();
        let physical = linux_proc_snapshot(PHYSICAL_V4, &physical_v6(), &physical_addresses(), &ex);
        assert!(physical.online);
        assert!(
            physical.identity.contains("v4:wlp1s0:10.151.166.208"),
            "{}",
            physical.identity
        );
        // sing-box auto_route/strict_route: true defaults via the
        // TunnelNest device, TUN addresses present (live log shape).
        let tun_v4 =
            format!("{PHYSICAL_V4}TunnelNest\t00000000\t026F1EAC\t0003\t0\t0\t0\t00000000\n");
        let tun_v6 = format!(
            "{}fdfe dcba placeholder\n",
            physical_v6()
        )
        .replace(
            "fdfe dcba placeholder",
            &format!(
                "{ZEROS} 00 {ZEROS} 00 fdfedcba987600000000000000000002 00000000 00000000 00000000 00000003 TunnelNest"
            ),
        );
        let mut addresses = physical_addresses();
        addresses.push(addr("TunnelNest", "172.30.111.1", 30));
        addresses.push(addr("TunnelNest", "fdfe:dcba:9876::1", 126));
        let with_tun = linux_proc_snapshot(&tun_v4, &tun_v6, &addresses, &ex);
        assert_eq!(with_tun, physical);
        // Renamed TUN device (tun0) holding the TUN address, and a
        // default via a TUN-subnet gateway on an unknown device:
        // both are ours and excluded.
        let renamed_v4 = format!(
            "{PHYSICAL_V4}tun0\t00000000\t00000000\t0005\t0\t0\t0\t00000000\nwg9\t00000000\t026F1EAC\t0003\t0\t0\t0\t00000000\n"
        );
        let mut renamed_addresses = physical_addresses();
        renamed_addresses.push(addr("tun0", "172.30.111.1", 30));
        assert_eq!(
            linux_proc_snapshot(&renamed_v4, &physical_v6(), &renamed_addresses, &ex),
            physical
        );
        // TUN-only table (physical gone) is offline, not "online
        // via ourselves".
        let tun_only = linux_proc_snapshot(
            "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\nTunnelNest\t00000000\t026F1EAC\t0003\t0\t0\t0\t00000000\n",
            "",
            &addresses,
            &ex,
        );
        assert!(!tun_only.online);
        assert!(tun_only.identity.is_empty());
    }
    #[test]
    fn tun_up_then_down_produces_zero_generation_changes() {
        let ex = exclusions();
        let physical = linux_proc_snapshot(PHYSICAL_V4, &physical_v6(), &physical_addresses(), &ex);
        let tun_v4 =
            format!("{PHYSICAL_V4}TunnelNest\t00000000\t026F1EAC\t0003\t0\t0\t0\t00000000\n");
        let mut addresses = physical_addresses();
        addresses.push(addr("TunnelNest", "172.30.111.1", 30));
        addresses.push(addr("TunnelNest", "fdfe:dcba:9876::1", 126));
        let with_tun = linux_proc_snapshot(&tun_v4, &physical_v6(), &addresses, &ex);
        let mut changes = Changes {
            v6_default_minor: false,
            ..Changes::default()
        };
        let t0 = std::time::Instant::now();
        assert!(!changes.observe_at(physical.clone(), t0));
        // TUN comes up ~1s after connect, stays, then tears down:
        // no candidate, no generation change at any point.
        for secs in [1, 2, 3, 30, 31, 60] {
            let snap = if secs < 30 {
                with_tun.clone()
            } else {
                physical.clone()
            };
            assert!(
                !changes.observe_at(snap, t0 + Duration::from_secs(secs)),
                "self-induced change at {secs}s"
            );
            assert!(!changes.candidate_pending());
        }
        assert!(changes.last_transition.is_none());
    }
    #[test]
    fn real_physical_change_still_detected_with_diff() {
        let ex = exclusions();
        let before = linux_proc_snapshot(PHYSICAL_V4, &physical_v6(), &physical_addresses(), &ex);
        // Wi-Fi roam: new gateway 192.168.1.1 (0101A8C0) + address.
        let after_table = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\nwlp1s0\t00000000\t0101A8C0\t0003\t0\t0\t600\t00000000\n";
        let after =
            linux_proc_snapshot(after_table, "", &[addr("wlp1s0", "192.168.1.50", 24)], &ex);
        let mut changes = Changes {
            v6_default_minor: false,
            ..Changes::default()
        };
        let t0 = std::time::Instant::now();
        assert!(!changes.observe_at(before.clone(), t0));
        assert!(!changes.observe_at(after.clone(), t0 + Duration::from_secs(2)));
        assert!(changes.observe_at(after.clone(), t0 + Duration::from_secs(3)));
        let (old, new) = changes.last_transition.clone().unwrap();
        assert_eq!(old, before);
        assert_eq!(new, after);
        assert!(new.identity.contains("192.168.1.1"), "{}", new.identity);
    }
    #[test]
    fn macos_self_captured_default_falls_back_to_physical() {
        let ex = exclusions();
        let addresses = vec![
            addr("en0", "192.168.1.50", 24),
            addr("utun9", "172.30.111.1", 30),
        ];
        // Normal split-route case: default stays physical.
        let normal = macos_snapshot(
            "   gateway: 192.168.1.1\n  interface: en0\n",
            "",
            &addresses,
            &ex,
        )
        .unwrap();
        assert_eq!(normal.identity, "gateway: 192.168.1.1|interface: en0");
        // Default captured by our utun: physical row from netstat wins.
        let captured = macos_snapshot(
            "   gateway: 172.30.111.2\n  interface: utun9\n",
            "Internet:\ndefault            172.30.111.2       UGScg                utun9\ndefault            192.168.1.1        UGSc                 en0\n",
            &addresses,
            &ex,
        )
        .unwrap();
        assert_eq!(captured.identity, "gateway: 192.168.1.1|interface: en0");
        // No physical default visible: None (watcher keeps previous
        // identity) rather than firing on our own capture.
        assert!(
            macos_snapshot(
                "   gateway: 172.30.111.2\n  interface: utun9\n",
                "Internet:\ndefault            172.30.111.2       UGScg                utun9\n",
                &addresses,
                &ex,
            )
            .is_none()
        );
    }
    #[test]
    fn windows_tun_rows_are_filtered() {
        let ex = exclusions();
        let value = serde_json::json!([
            {"InterfaceIndex": 12, "address4": "192.168.1.50", "gateway4": "192.168.1.1", "gateway6": null},
            {"InterfaceIndex": 30, "address4": "172.30.111.1", "gateway4": "172.30.111.2", "gateway6": "fdfe:dcba:9876::2"}
        ]);
        let snap = windows_snapshot(&value, &ex);
        assert!(snap.online);
        assert!(snap.identity.contains("192.168.1.1"), "{}", snap.identity);
        assert!(!snap.identity.contains("172.30.111"), "{}", snap.identity);
    }
}

#[cfg(test)]
mod minor_change_tests {
    use super::*;
    // Exact identity from the live log 2026-12-18 13:06:21, minus
    // lo elements (now excluded at parse time): only the IPv6
    // default route element was removed, then re-added 3s later.
    const WITH_V6: &str = "v4:wlp1s0:10.151.166.208|v6:wlp1s0:fe80000000000000a8195bfffe54513d|wlp1s0:10.151.166.184/24|wlp1s0:2001:16a4:9:b8b2:184b:b1e7:acc1:239a/64|wlp1s0:fe80::cb89:22d9:110:ff47/64";
    const WITHOUT_V6: &str = "v4:wlp1s0:10.151.166.208|wlp1s0:10.151.166.184/24|wlp1s0:2001:16a4:9:b8b2:184b:b1e7:acc1:239a/64|wlp1s0:fe80::cb89:22d9:110:ff47/64";
    fn snap(identity: &str) -> Snapshot {
        Snapshot {
            identity: identity.into(),
            online: true,
        }
    }
    fn confirm(c: &mut Changes, value: Snapshot, t0: std::time::Instant) -> bool {
        assert!(!c.observe_at(value.clone(), t0));
        c.observe_at(value, t0 + Duration::from_secs(2))
    }
    #[test]
    fn v6_default_flap_is_minor_for_ipv4_endpoint() {
        let mut c = Changes {
            v6_default_minor: true,
            ..Changes::default()
        };
        let t0 = std::time::Instant::now();
        assert!(!c.observe_at(snap(WITH_V6), t0));
        // Removed: no generation change, minor transition recorded.
        assert!(!confirm(
            &mut c,
            snap(WITHOUT_V6),
            t0 + Duration::from_secs(10)
        ));
        assert!(c.last_transition.is_none());
        let (old, new) = c.last_minor_transition.clone().unwrap();
        assert_eq!(old.identity, WITH_V6);
        assert_eq!(new.identity, WITHOUT_V6);
        // Re-added 3s later (attempt-3 abort in the log): also minor.
        assert!(!confirm(
            &mut c,
            snap(WITH_V6),
            t0 + Duration::from_secs(20)
        ));
        assert!(c.last_transition.is_none());
        // Link-local churn alone is minor too.
        let ll = WITH_V6.replace("fe80::cb89:22d9:110:ff47", "fe80::1");
        assert!(!confirm(&mut c, snap(&ll), t0 + Duration::from_secs(30)));
        assert!(c.last_transition.is_none());
    }
    #[test]
    fn v6_default_flap_is_major_for_ipv6_or_hostname_endpoint() {
        assert!(v6_default_is_minor(&[("212.129.0.35".into(), 443)]));
        assert!(!v6_default_is_minor(&[("2001:db8::1".into(), 443)]));
        assert!(!v6_default_is_minor(&[("example.com".into(), 443)]));
        assert!(!v6_default_is_minor(&[]));
        assert!(!v6_default_is_minor(&[
            ("212.129.0.35".into(), 443),
            ("2001:db8::1".into(), 443)
        ]));
        let mut c = Changes::default(); // v6 major
        let t0 = std::time::Instant::now();
        assert!(!c.observe_at(snap(WITH_V6), t0));
        assert!(confirm(
            &mut c,
            snap(WITHOUT_V6),
            t0 + Duration::from_secs(10)
        ));
    }
    /// Live log 2026-12-31: the IPv6 default route returned together with a
    /// new global address, while IPv4 stayed as it was.
    #[test]
    fn a_new_ipv6_prefix_only_asks_for_a_connection_test() {
        let t0 = std::time::Instant::now();
        let renewed = format!("{WITH_V6}|wlp1s0:2001:db8:5:1:a45d:6877:8ba4:5e2e/64");
        let mut c = Changes {
            v6_default_minor: true,
            ..Changes::default()
        };
        assert!(!c.observe_at(snap(WITHOUT_V6), t0));
        assert!(!confirm(
            &mut c,
            snap(&renewed),
            t0 + Duration::from_secs(10)
        ));
        assert!(c.last_transition.is_none());
        assert!(c.last_minor_transition.is_none());
        assert_eq!(c.last_ipv6_transition.take().unwrap().1.identity, renewed);
        // The old address expiring later is the same kind of change.
        assert!(!confirm(
            &mut c,
            snap(WITH_V6),
            t0 + Duration::from_secs(20)
        ));
        assert!(c.last_ipv6_transition.is_some());
        // With an IPv6 or hostname endpoint it stays a real change.
        let mut c = Changes::default();
        assert!(!c.observe_at(snap(WITHOUT_V6), t0));
        assert!(confirm(
            &mut c,
            snap(&renewed),
            t0 + Duration::from_secs(10)
        ));
        assert!(c.last_ipv6_transition.is_none());
    }
    /// Live log 2026-12-31: a server given by name with one IPv4 address.
    #[test]
    fn a_name_with_only_ipv4_addresses_counts_as_ipv4() {
        let t0 = std::time::Instant::now();
        let v4: IpAddr = "192.0.2.1".parse().unwrap();
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        let renewed = format!("{WITH_V6}|wlp1s0:2001:db8:5::5/64");
        let restarts = |lookups: &[&[IpAddr]]| {
            let mut c = Changes::default();
            assert!(!c.observe_at(snap(WITH_V6), t0));
            for addresses in lookups {
                c.note_upstream(addresses);
            }
            confirm(&mut c, snap(&renewed), t0 + Duration::from_secs(10))
        };
        assert!(!restarts(&[&[v4]]));
        // Unknown, or reachable over IPv6: a real change.
        assert!(restarts(&[]));
        assert!(restarts(&[&[]]));
        assert!(restarts(&[&[v4, v6]]));
        // The connection may still use the IPv6 address found first.
        assert!(restarts(&[&[v4, v6], &[v4]]));
    }
    #[test]
    fn major_changes_still_detected() {
        let mut c = Changes {
            v6_default_minor: true,
            ..Changes::default()
        };
        let t0 = std::time::Instant::now();
        assert!(!c.observe_at(snap(WITH_V6), t0));
        // IPv4 gateway change.
        let gw = WITH_V6.replace("10.151.166.208", "10.151.166.1");
        assert!(confirm(&mut c, snap(&gw), t0 + Duration::from_secs(10)));
        // IPv4 address change.
        let addr = gw.replace("10.151.166.184", "10.151.166.200");
        assert!(confirm(&mut c, snap(&addr), t0 + Duration::from_secs(20)));
        // IPv4 and IPv6 address change together.
        let both = addr
            .replace("10.151.166.200", "10.151.166.201")
            .replace("acc1:239a", "acc1:1");
        assert!(confirm(&mut c, snap(&both), t0 + Duration::from_secs(30)));
        assert!(c.last_ipv6_transition.is_none());
        // Online -> offline, even if only v6 elements differ.
        let offline = Snapshot {
            identity: String::new(),
            online: false,
        };
        assert!(confirm(&mut c, offline, t0 + Duration::from_secs(40)));
    }
    #[test]
    fn loopback_excluded_from_linux_identity() {
        let ex = TunExclusions::from_config(&Config::default());
        let v4 = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\nwlp1s0\t00000000\tD0A6970A\t0003\t0\t0\t600\t00000000\n";
        let zeros = "00000000000000000000000000000000";
        let v6 = format!(
            "{zeros} 00 {zeros} 00 {zeros} 00000000 00000000 00000000 00000003 lo\n{zeros} 00 {zeros} 00 fe80000000000000a8195bfffe54513d 00000400 00000000 00000000 00000003 wlp1s0\n"
        );
        let addresses = vec![
            InterfaceAddress {
                name: "lo".into(),
                ip: "127.0.0.1".parse().unwrap(),
                prefix: 8,
            },
            InterfaceAddress {
                name: "lo".into(),
                ip: "::1".parse().unwrap(),
                prefix: 128,
            },
            InterfaceAddress {
                name: "wlp1s0".into(),
                ip: "10.151.166.184".parse().unwrap(),
                prefix: 24,
            },
        ];
        let snap = linux_proc_snapshot(v4, &v6, &addresses, &ex);
        assert!(snap.online);
        assert!(!snap.identity.contains("lo:"), "{}", snap.identity);
        assert!(!snap.identity.contains("127.0.0.1"), "{}", snap.identity);
        assert!(snap.identity.contains("v6:wlp1s0:"), "{}", snap.identity);
    }
}

#[cfg(test)]
mod route_cleanup_tests {
    use super::*;
    #[test]
    fn route_detection_matches_the_owned_interface_exactly() {
        let routes = "Destination Gateway Flags Netif Expire\ndefault 192.0.2.1 UGSc en0\n0/1 172.30.111.1 UGSc utun9\n::/1 link#20 UGc utun9";
        assert!(route_table_mentions(routes, "utun9"));
        assert!(!route_table_mentions(routes, "utun"));
        assert!(!route_table_mentions("default 192.0.2.1 UGSc en0", "utun9"));
    }
}

#[cfg(test)]
mod capture_tests {
    use super::*;
    #[test]
    fn connected_subnets_and_other_interfaces_do_not_verify_capture() {
        let routes = "Internet:\n172.30.111/30 link#20 Uc utun9\nInternet6:\nfdfe:dcba:9876::/126 link#20 Uc utun9";
        assert!(!macos_capture_routes(routes, "utun9", &[]));
        let routes = format!(
            "{routes}\nInternet:\n0/1 link#20 Uc utun9\n128.0/1 link#20 Uc utun9\nInternet6:\n::/1 link#20 Uc utun9\n8000::/1 link#20 Uc utun9"
        );
        assert!(macos_capture_routes(&routes, "utun9", &[]));
        assert!(!macos_capture_routes(&routes, "utun8", &[]));
        assert!(!capture_prefixes(&["0.0.0.0/0".into()], &[]));
        assert!(capture_prefixes(&["0.0.0.0/0".into(), "::/0".into()], &[]));
    }
}

#[cfg(test)]
mod split_capture_tests {
    use super::*;
    #[test]
    fn split_capture_ranges_allow_only_the_declared_upstream_holes() {
        let prefixes = [
            "1/8", "2/7", "4/6", "8/5", "16/4", "32/3", "64/2", "128/1", "100::/8", "200::/7",
            "400::/6", "800::/5", "1000::/4", "2000::/3", "4000::/2", "8000::/1",
        ]
        .map(str::to_owned)
        .to_vec();
        assert!(capture_prefixes(&prefixes, &[]));
        let without_first = prefixes[1..].to_vec();
        assert!(!capture_prefixes(&without_first, &[]));
        // Model a split around one upstream IPv4 host without creating any routes.
        let mut ranges = (1..=32)
            .map(|prefix| {
                let address =
                    std::net::Ipv4Addr::from(u32::MAX.checked_shl(33 - prefix).unwrap_or(0));
                format!("{address}/{prefix}")
            })
            .collect::<Vec<_>>();
        ranges.push("::/0".into());
        assert!(!capture_prefixes(&ranges, &[]));
        assert!(capture_prefixes(&ranges, &["255.255.255.255/32".into()]));
    }
}
