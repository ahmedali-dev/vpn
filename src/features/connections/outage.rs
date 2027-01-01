//! Where a connection problem is
//!
//! A failed check through the tunnel does not say whether this device's
//! internet, the server or the tunnel itself is at fault. This tries the
//! internet and the server separately, outside the tunnel, with bare TCP
//! connections that carry no data. It runs beside the session only after a
//! failure, and never decides whether to reconnect.

use super::status::Reporter;
use crate::config::Config;
use anyhow::Result;
use serde_json::{Value, json};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::net::TcpSocket;
use tokio::task::JoinSet;

const TIMEOUT: Duration = Duration::from_secs(4);
/// Unrelated operators, so one blocked address does not look like an outage.
/// Literal addresses: DNS may be down as well.
const INTERNET: [&str; 5] = [
    "1.1.1.1:443",
    "8.8.8.8:443",
    "9.9.9.9:443",
    "[2606:4700:4700::1111]:443",
    "[2001:4860:4860::8888]:443",
];

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Target {
    /// Dial candidates; empty when a TCP connection would prove nothing.
    server: Vec<SocketAddr>,
    /// The TUN captures normal connections, so the internet test must pass it.
    tun: bool,
}
impl Target {
    /// None with an upstream proxy: this device may then have no direct
    /// internet access, and that is not a fault.
    pub(super) fn new(c: &Config, port: u16) -> Option<Self> {
        if !c.get("proxy-dial-addresses", "").is_empty() || !c.get("proxy", "").is_empty() {
            return None;
        }
        let server = if server_uses_tcp(c) {
            c.get("dial-addresses", "")
                .split(',')
                .filter_map(|ip| ip.trim().parse::<IpAddr>().ok())
                .map(|ip| SocketAddr::new(ip, port))
                .collect()
        } else {
            Vec::new()
        };
        Some(Self {
            server,
            tun: c.tun(),
        })
    }
}
fn server_uses_tcp(c: &Config) -> bool {
    if c.mode() == "ssh" {
        return true;
    }
    c.get("v2ray-config", "").is_empty()
        && c.protocol().is_ok_and(|p| {
            !p.is_udp()
                && !matches!(p.network.as_str(), "kcp" | "mkcp" | "quic")
                && p.alpn != ["h3"]
        })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cause {
    Internet,
    Server,
    Tunnel,
}
impl Cause {
    fn code(self) -> &'static str {
        match self {
            Self::Internet => "internet",
            Self::Server => "server",
            Self::Tunnel => "tunnel",
        }
    }
    fn message(self) -> &'static str {
        match self {
            Self::Internet => {
                "This device's internet connection is not working, so the server cannot be reached"
            }
            Self::Server => "The internet works, but the server is not answering",
            Self::Tunnel => {
                "The internet and the server both answer, but the tunnel carries no data"
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reach {
    Open,
    /// Something answered, so the network works, but the port is closed.
    Refused,
    Silent,
    /// Not tested, or the test could not be kept out of the tunnel.
    Unknown,
}

fn cause(internet: Reach, server: Reach) -> Option<Cause> {
    match (server, internet) {
        (Reach::Open, _) => Some(Cause::Tunnel),
        (Reach::Refused, _) => Some(Cause::Server),
        (Reach::Silent, Reach::Open | Reach::Refused) => Some(Cause::Server),
        (_, Reach::Silent) => Some(Cause::Internet),
        _ => None,
    }
}

async fn connect(address: SocketAddr, bypass: bool) -> Reach {
    let socket = if address.is_ipv4() {
        TcpSocket::new_v4()
    } else {
        TcpSocket::new_v6()
    };
    let Ok(socket) = socket else {
        return Reach::Silent;
    };
    // An unmarked connection would be accepted by the TUN itself and look
    // like working internet.
    if bypass && super::held_lookup::bypass_tun(&socket).is_err() {
        return Reach::Unknown;
    }
    match tokio::time::timeout(TIMEOUT, socket.connect(address)).await {
        Ok(Ok(_)) => Reach::Open,
        Ok(Err(error)) if error.kind() == std::io::ErrorKind::ConnectionRefused => Reach::Refused,
        _ => Reach::Silent,
    }
}

/// The best answer of all addresses; the first open one ends the wait.
async fn reach(addresses: &[SocketAddr], bypass: bool) -> Reach {
    let mut jobs = JoinSet::new();
    for &address in addresses {
        jobs.spawn(connect(address, bypass));
    }
    let mut best = Reach::Unknown;
    while let Some(result) = jobs.join_next().await {
        match result.unwrap_or(Reach::Unknown) {
            Reach::Open => return Reach::Open,
            Reach::Refused => best = Reach::Refused,
            Reach::Silent if best == Reach::Unknown => best = Reach::Silent,
            _ => {}
        }
    }
    best
}

async fn diagnose(target: &Target, internet: &[SocketAddr]) -> Option<Cause> {
    let (internet, server) = tokio::join!(
        reach(internet, target.tun),
        // The routes already keep the server's addresses out of the TUN.
        reach(&target.server, false)
    );
    cause(internet, server)
}

impl Reporter {
    pub(super) fn outage_target(&self, target: Option<Target>) {
        self.lock().outage_target = target;
    }
    fn outage_is(&self, causes: &[Cause]) -> bool {
        let status = self.lock();
        let found = status.outage["cause"].as_str();
        causes.iter().any(|cause| found == Some(cause.code()))
    }
    pub(super) fn internet_down(&self) -> bool {
        self.outage_is(&[Cause::Internet])
    }
    /// A new login could not reach the server at the moment.
    pub(super) fn outage_blocks_logins(&self) -> bool {
        self.outage_is(&[Cause::Internet, Cause::Server])
    }
    /// Starts one check beside the session, unless one is running.
    pub(super) fn check_outage(&self) {
        let internet: Result<Vec<SocketAddr>, _> = INTERNET.iter().map(|a| a.parse()).collect();
        let Ok(internet) = internet else { return };
        self.check_outage_with(internet);
    }
    fn check_outage_with(&self, internet: Vec<SocketAddr>) {
        let mut status = self.lock();
        let Some(target) = status.outage_target.clone() else {
            return;
        };
        if status
            .outage_check
            .as_ref()
            .is_some_and(|check| !check.is_finished())
        {
            return;
        }
        let report = self.clone();
        let check = tokio::spawn(async move {
            let found = diagnose(&target, &internet).await;
            report.outage_found(found);
        });
        status.outage_check = Some(check.abort_handle());
    }
    fn outage_found(&self, found: Option<Cause>) {
        let changed = {
            let mut status = self.lock();
            let before = status.outage["cause"].as_str().map(str::to_owned);
            status.outage = found.map_or(
                Value::Null,
                |cause| json!({"cause":cause.code(),"at":chrono::Utc::now().to_rfc3339()}),
            );
            before.as_deref() != found.map(Cause::code)
        };
        if let Some(cause) = found
            && changed
        {
            self.happened(crate::domain::history::Happened::Outage(cause.code()));
            self.event("WARN", "NETWORK", cause.message());
        }
    }
    /// The tunnel works again, or the failure has another known reason.
    pub(super) fn clear_outage(&self) {
        let mut status = self.lock();
        if let Some(check) = status.outage_check.take() {
            check.abort();
        }
        status.outage = Value::Null;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_only_what_the_tests_prove() {
        use Reach::*;
        for (internet, server, expected) in [
            (Silent, Silent, Some(Cause::Internet)),
            (Open, Silent, Some(Cause::Server)),
            (Refused, Silent, Some(Cause::Server)),
            (Silent, Refused, Some(Cause::Server)),
            (Open, Open, Some(Cause::Tunnel)),
            // The test addresses may be blocked while the server answers.
            (Silent, Open, Some(Cause::Tunnel)),
            // UDP servers cannot be tested this way.
            (Silent, Unknown, Some(Cause::Internet)),
            (Open, Unknown, None),
            // Without the bypass mark nothing is known about the internet.
            (Unknown, Silent, None),
        ] {
            assert_eq!(cause(internet, server), expected, "{internet:?} {server:?}");
        }
    }

    #[test]
    fn target_follows_the_profile() {
        let config = |extra: &[&str]| {
            let mut args = vec![
                "-mode",
                "ssh",
                "-H",
                "example.com",
                "-P",
                "443",
                "-u",
                "u",
                "-p",
                "p",
            ];
            args.extend(extra);
            let mut c =
                Config::parse(&args.iter().map(|a| a.to_string()).collect::<Vec<_>>()).unwrap();
            c.flags
                .insert("dial-addresses".into(), "192.0.2.1,2001:db8::1".into());
            c
        };
        let target = Target::new(&config(&[]), 443).unwrap();
        assert_eq!(
            target.server,
            [
                "192.0.2.1:443".parse().unwrap(),
                "[2001:db8::1]:443".parse().unwrap()
            ]
        );
        assert!(!target.tun);
        let mut proxied = config(&[]);
        proxied
            .flags
            .insert("proxy-dial-addresses".into(), "192.0.2.9".into());
        assert_eq!(Target::new(&proxied, 443), None);
    }

    /// An address that refuses connections, and one that accepts them.
    async fn endpoints() -> (SocketAddr, tokio::net::TcpListener) {
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = closed.local_addr().unwrap();
        drop(closed);
        (
            address,
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap(),
        )
    }

    #[tokio::test]
    async fn finds_the_cause_logs_it_once_and_clears_it() {
        let (closed, open) = endpoints().await;
        let r = Reporter::default();
        r.check_outage(); // no target yet: nothing to test
        assert_eq!(r.snapshot()["outage"], Value::Null);
        r.outage_target(Some(Target {
            server: vec![closed],
            tun: false,
        }));
        for _ in 0..2 {
            r.check_outage_with(vec![open.local_addr().unwrap()]);
            let check = r.lock().outage_check.clone().unwrap();
            while !check.is_finished() {
                tokio::task::yield_now().await;
            }
            assert_eq!(r.snapshot()["outage"]["cause"], "server");
        }
        assert!(r.flush_logs(Duration::from_secs(2)));
        let logs = r.snapshot()["logs"].as_str().unwrap().to_owned();
        assert_eq!(logs.matches("the server is not answering").count(), 1);
        r.clear_outage();
        assert_eq!(r.snapshot()["outage"], Value::Null);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_test_that_cannot_pass_the_tunnel_proves_nothing() {
        let (_, open) = endpoints().await;
        // Only the administrator helper may set the mark.
        if unsafe { libc::geteuid() } != 0 {
            assert_eq!(
                connect(open.local_addr().unwrap(), true).await,
                Reach::Unknown
            );
        }
    }
}
