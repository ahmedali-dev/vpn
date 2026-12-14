//! Connection preparation service
//!
//! Resolves upstream endpoints and validates route exclusions before networking starts.
//! The result is cached by the orchestrator across reconnects: re-resolving
//! on every attempt is slow, and while the TUN is held fail-closed the
//! system resolver is hijacked into the (down) tunnel, so reconnects must
//! dial the cached address. The cache is invalidated on network change
//! (after one fail-closed attempt with the cached endpoint) and when slow
//! retry begins without a held TUN.

use super::status::Reporter;
use crate::config::Config;
use crate::config::parse_proxy;
use crate::transport;
use anyhow::Result;
use anyhow::ensure;
use std::time::Duration;
use tokio::net::lookup_host;

/// Resolved upstream endpoint plus the route exclusions derived from it.
/// Restoring it into a fresh attempt reproduces exactly the dial addresses
/// and TUN exclusions of the attempt that resolved it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct EndpointCache {
    pub excluded: Vec<String>,
    pub dial_address: Option<String>,
    pub proxy_dial_address: Option<String>,
    /// Network generation at resolution time; a different generation means
    /// the physical network changed since resolution.
    pub generation: u64,
}

impl EndpointCache {
    pub fn apply(&self, c: &mut Config) {
        match &self.dial_address {
            Some(value) => {
                c.flags.insert("dial-address".into(), value.clone());
            }
            None => {
                c.flags.remove("dial-address");
            }
        }
        match &self.proxy_dial_address {
            Some(value) => {
                c.flags.insert("proxy-dial-address".into(), value.clone());
            }
            None => {
                c.flags.remove("proxy-dial-address");
            }
        }
    }

    fn capture(c: &Config, excluded: Vec<String>, generation: u64) -> Self {
        Self {
            excluded,
            dial_address: c.flags.get("dial-address").cloned(),
            proxy_dial_address: c.flags.get("proxy-dial-address").cloned(),
            generation,
        }
    }
}

pub(super) async fn prepare(
    c: &mut Config,
    r: &Reporter,
    generation: u64,
) -> Result<EndpointCache> {
    // A fresh resolution must not inherit dial addresses from a previous
    // endpoint (for example after cache invalidation).
    c.flags.remove("dial-address");
    c.flags.remove("proxy-dial-address");
    let mut excluded = vec![];
    let (host, port) = if c.mode() == "ssh" {
        (c.get("H", "").to_string(), c.number("P", 0)? as u16)
    } else if c.get("v2ray-config", "").is_empty() {
        let p = c.protocol()?;
        (p.address, p.port as u16)
    } else {
        return Ok(EndpointCache::capture(c, excluded, generation));
    };
    for (name, h, p) in [
        ("dial-address", host, port),
        (
            "proxy-dial-address",
            if c.get("proxy", "").is_empty() {
                String::new()
            } else {
                parse_proxy(c.get("proxy", ""))?
                    .host_str()
                    .unwrap()
                    .trim_matches(['[', ']'])
                    .into()
            },
            0,
        ),
    ] {
        if h.is_empty() {
            continue;
        }
        r.event(
            "INFO",
            "DNS",
            format!("Resolving {h} before tunnel activation"),
        );
        let ips: Vec<_> = tokio::time::timeout(
            Duration::from_secs(10),
            lookup_host(transport::authority(&h, p)),
        )
        .await??
        .map(|x| x.ip())
        .collect();
        ensure!(!ips.is_empty(), "upstream DNS returned no addresses");
        let ip = ips.iter().find(|x| x.is_ipv4()).unwrap_or(&ips[0]);
        r.event(
            "INFO",
            "DNS",
            format!("Resolved {h}: {} address(es); dial address {ip}", ips.len()),
        );
        c.flags.insert(name.into(), ip.to_string());
        for ip in ips {
            let bits = if ip.is_ipv4() { 32 } else { 128 };
            excluded.push(format!("{ip}/{bits}"));
        }
    }
    excluded.sort();
    excluded.dedup();
    Ok(EndpointCache::capture(c, excluded, generation))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_cache_restores_and_clears_dial_addresses() {
        let cache = EndpointCache {
            excluded: vec!["192.0.2.1/32".into()],
            dial_address: Some("192.0.2.1".into()),
            proxy_dial_address: None,
            generation: 7,
        };
        let mut c = Config::default();
        c.flags
            .insert("proxy-dial-address".into(), "198.51.100.9".into());
        cache.apply(&mut c);
        assert_eq!(c.get("dial-address", ""), "192.0.2.1");
        assert_eq!(c.get("proxy-dial-address", ""), "");
        // Capturing after apply reproduces the same cache (stable reconnects).
        assert_eq!(EndpointCache::capture(&c, cache.excluded.clone(), 7), cache);
    }
}
