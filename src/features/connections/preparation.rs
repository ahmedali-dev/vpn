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
    /// All resolved upstream addresses, IPv4-preferred first. Retries rotate
    /// through this list (roadmap R-2) instead of redialling one possibly
    /// blackholed address forever; every address is already in `excluded`,
    /// so rotation is safe while the TUN is held fail-closed.
    pub dial_addresses: Vec<String>,
    pub proxy_dial_addresses: Vec<String>,
    /// Network generation at resolution time; a different generation means
    /// the physical network changed since resolution.
    pub generation: u64,
}

impl EndpointCache {
    #[cfg(test)]
    pub fn apply(&self, c: &mut Config) {
        self.apply_rotated(c, 0);
    }
    /// Applies the cache with the dial address rotated by `attempt`
    /// (0 = preferred address, 1 = next, wrapping).
    pub fn apply_rotated(&self, c: &mut Config, attempt: u64) {
        let rotated = |list: &[String], fallback: &Option<String>| -> Option<String> {
            if list.is_empty() {
                fallback.clone()
            } else {
                Some(list[(attempt as usize) % list.len()].clone())
            }
        };
        let dial = rotated(&self.dial_addresses, &self.dial_address);
        let proxy = rotated(&self.proxy_dial_addresses, &self.proxy_dial_address);
        match &dial {
            Some(value) => {
                c.flags.insert("dial-address".into(), value.clone());
            }
            None => {
                c.flags.remove("dial-address");
            }
        }
        match &proxy {
            Some(value) => {
                c.flags.insert("proxy-dial-address".into(), value.clone());
            }
            None => {
                c.flags.remove("proxy-dial-address");
            }
        }
    }

    fn capture(c: &Config, excluded: Vec<String>, generation: u64) -> Self {
        Self::capture_lists(c, excluded, generation, Vec::new(), Vec::new())
    }
    fn capture_lists(
        c: &Config,
        excluded: Vec<String>,
        generation: u64,
        dial_addresses: Vec<String>,
        proxy_dial_addresses: Vec<String>,
    ) -> Self {
        Self {
            excluded,
            dial_address: c.flags.get("dial-address").cloned(),
            proxy_dial_address: c.flags.get("proxy-dial-address").cloned(),
            dial_addresses,
            proxy_dial_addresses,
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
    let mut dial_addresses: Vec<String> = vec![];
    let mut proxy_dial_addresses: Vec<String> = vec![];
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
        // Ordered fallback list: IPv4 addresses first (preferred), then IPv6,
        // deduplicated, resolution order preserved within each family.
        let mut ordered: Vec<String> = Vec::new();
        for ip in ips
            .iter()
            .filter(|x| x.is_ipv4())
            .chain(ips.iter().filter(|x| x.is_ipv6()))
        {
            let text = ip.to_string();
            if !ordered.contains(&text) {
                ordered.push(text);
            }
        }
        if name == "dial-address" {
            dial_addresses = ordered;
        } else {
            proxy_dial_addresses = ordered;
        }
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
    Ok(EndpointCache::capture_lists(
        c,
        excluded,
        generation,
        dial_addresses,
        proxy_dial_addresses,
    ))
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
            dial_addresses: vec!["192.0.2.1".into()],
            proxy_dial_addresses: vec![],
            generation: 7,
        };
        let mut c = Config::default();
        c.flags
            .insert("proxy-dial-address".into(), "198.51.100.9".into());
        cache.apply(&mut c);
        assert_eq!(c.get("dial-address", ""), "192.0.2.1");
        assert_eq!(c.get("proxy-dial-address", ""), "");
        // Capturing after apply reproduces the same dial address (stable
        // reconnects); the fallback list lives only in the cache.
        assert_eq!(
            EndpointCache::capture(&c, cache.excluded.clone(), 7).dial_address,
            cache.dial_address
        );
    }

    #[test]
    fn dial_address_rotates_per_attempt_and_wraps() {
        let cache = EndpointCache {
            excluded: vec![],
            dial_address: Some("192.0.2.1".into()),
            proxy_dial_address: None,
            dial_addresses: vec!["192.0.2.1".into(), "192.0.2.2".into(), "2001:db8::1".into()],
            proxy_dial_addresses: vec![],
            generation: 1,
        };
        let mut c = Config::default();
        for (attempt, expected) in [
            (0, "192.0.2.1"),
            (1, "192.0.2.2"),
            (2, "2001:db8::1"),
            (3, "192.0.2.1"),
        ] {
            cache.apply_rotated(&mut c, attempt);
            assert_eq!(c.get("dial-address", ""), expected, "attempt {attempt}");
        }
    }
}
