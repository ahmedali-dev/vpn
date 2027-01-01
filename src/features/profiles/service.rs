//! Profile business rules.
//!
//! Validates and canonicalizes a profile before persistence. This service performs no database or OS-keychain operations.

use super::Profile;
use crate::config::decode64;
use crate::config::{BOOL_FLAGS, Config, Protocol, WireGuard, valid_host_name};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};

/// Validate business rules before the repository writes or encrypts any profile.
pub fn prepare_for_save(mut p: Profile) -> Result<Profile> {
    p.name = p.name.trim().into();
    ensure!(
        !p.name.is_empty() && p.name.len() <= 100,
        "profile name must be 1–100 bytes"
    );
    p.group_name = p.group_name.trim().into();
    ensure!(
        p.group_name.len() <= 64 && !p.group_name.chars().any(char::is_control),
        "profile group must be at most 64 bytes without control characters"
    );
    ensure!(
        !p.args.is_empty() && p.args.len() <= 128,
        "invalid profile arguments"
    );
    let cfg = Config::parse(&p.args)?;
    ensure!(!cfg.boolean("ui"), "nested control servers are forbidden");
    p.mode = cfg.mode().into();
    p.args = cfg.canonical_args();
    Ok(p)
}

/// Import trust-warning flags derived from profile arguments (Phase 1).
///
/// Returns `(insecure, trust_on_first_use)`: `insecure` when a certificate
/// pin setting disables verification, `trust_on_first_use` when SSH
/// trust-on-first-use is enabled. Purely a reporting function for the UI;
/// it never changes connection behaviour.
pub fn trust_flags(args: &[String]) -> (bool, bool) {
    let mut insecure = false;
    let mut trust_on_first_use = false;
    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        match flag {
            "-ssh-trust-on-first-use" => trust_on_first_use = true,
            "-ssh-cert-sha256" | "-v2ray-cert-sha256" => {
                if args.get(i + 1).is_some_and(|v| v == "insecure") {
                    insecure = true;
                }
                i += 1;
            }
            _ => {
                if let Some(value) = flag.strip_prefix("-ssh-trust-on-first-use=") {
                    trust_on_first_use = value == "true";
                }
                for name in ["-ssh-cert-sha256=", "-v2ray-cert-sha256="] {
                    if flag.strip_prefix(name) == Some("insecure") {
                        insecure = true;
                    }
                }
            }
        }
        i += 1;
    }
    (insecure, trust_on_first_use)
}

/// Remove login secrets for profiles whose credentials should last only this session.
pub fn credentials_removed(args: &[String]) -> Vec<String> {
    let mut out = args.to_vec();
    let mut i = 0;
    while i < out.len() {
        if BOOL_FLAGS.contains(
            &out[i]
                .trim_start_matches('-')
                .split('=')
                .next()
                .unwrap_or_default(),
        ) {
            i += 1;
            continue;
        }
        if i + 1 >= out.len() {
            break;
        }
        match out[i].as_str() {
            "-u" | "-p" | "-v2ray-uuid" | "-v2ray-link" | "-wg-config" | "-ssh-key-passphrase" => {
                out[i + 1].clear()
            }
            "-proxy" => {
                if let Ok(mut u) = url::Url::parse(&out[i + 1]) {
                    let _ = u.set_username("");
                    let _ = u.set_password(None);
                    out[i + 1] = u.to_string();
                }
            }
            _ => (),
        };
        i += 2;
    }
    out
}

// --- Bulk import (Phase 6) ---
//
// Subscription URLs are deliberately NOT fetched: silently replacing or
// adding profiles from a remote URL would let a third party change the
// user's server list (and trust posture) without review. Bulk import is
// paste-only, with a per-link report the user can inspect. If subscription
// support is ever added it must be explicit-refresh with a diff review
// before applying, per the roadmap.

/// Maximum links accepted in one bulk-import paste.
pub const BULK_IMPORT_MAX_LINKS: usize = 200;
/// Maximum paste size accepted for bulk import, in bytes.
pub const BULK_IMPORT_MAX_BYTES: usize = 100_000;

/// One non-empty line of a bulk-import paste: either a ready-to-save profile
/// draft or a credential-free error naming the problem.
pub struct BulkLine {
    /// 1-based line number in the original paste.
    pub line: usize,
    pub result: Result<Profile>,
}

/// Parse a multi-line paste of share links into profile drafts.
///
/// Blank lines are skipped. Each link is validated with the same fail-loud
/// parser as single import; the fragment/`ps` name becomes the profile name
/// when present, otherwise `"<protocol> <address>:<port>"`. Error messages
/// name the offending parameter/field only and never echo the link, so
/// credentials cannot leak into the import report.
pub fn parse_bulk_import(text: &str) -> Result<Vec<BulkLine>> {
    ensure!(
        text.len() <= BULK_IMPORT_MAX_BYTES,
        "bulk import text is too large (max {BULK_IMPORT_MAX_BYTES} bytes)"
    );
    let mut out = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let link = raw.trim();
        if link.is_empty() {
            continue;
        }
        ensure!(
            out.len() < BULK_IMPORT_MAX_LINKS,
            "bulk import accepts at most {BULK_IMPORT_MAX_LINKS} links at a time"
        );
        let result = draft_from_link(link);
        out.push(BulkLine {
            line: index + 1,
            result,
        });
    }
    Ok(out)
}

fn draft_from_link(link: &str) -> Result<Profile> {
    let (name, mode, flag, value, server) = if ["wireguard://", "wg://"]
        .iter()
        .any(|scheme| link.starts_with(scheme))
    {
        let (config, name) = WireGuard::parse_link(link)?;
        let server = config.peers.first().cloned().unwrap_or_default();
        let server = format!("wireguard {}:{}", server.host, server.port);
        (name, "wireguard", "-wg-config", config.to_conf(), server)
    } else {
        let p = Protocol::parse_import(link)?;
        let server = format!("{} {}:{}", p.protocol, p.address, p.port);
        (p.name, "xray", "-v2ray-link", link.to_owned(), server)
    };
    let mut profile = Profile {
        name: if name.is_empty() { server } else { name },
        mode: mode.into(),
        args: vec!["-mode".into(), mode.into(), flag.into(), value],
        ..Default::default()
    };
    profile.refresh_derived();
    Ok(profile)
}

/// Dedupe identity for bulk import: profile name + server + mode.
/// The server is `address:port` from the parsed link (xray) or `-H`/`-P`
/// (ssh); unparseable stored profiles fall back to their raw arguments so
/// they only dedupe against byte-identical entries.
pub fn dedupe_key(profile: &Profile) -> (String, String, String) {
    let server = server_of(profile).unwrap_or_else(|| profile.args.join("\0"));
    (
        profile.name.trim().to_lowercase(),
        server.to_lowercase(),
        // Legacy "v2ray" and current "xray" are the same mode.
        if profile.mode == "v2ray" {
            "xray".into()
        } else {
            profile.mode.clone()
        },
    )
}

/// `address:port` of a profile's server, without any credentials, or `None`
/// when it cannot be determined (locked/session-only/custom config).
pub fn server_of(profile: &Profile) -> Option<String> {
    let get = |flag: &str| {
        profile
            .args
            .windows(2)
            .find(|pair| pair[0] == flag)
            .map(|pair| pair[1].clone())
    };
    if profile.mode == "ssh" {
        let host = get("-H")?;
        let port = get("-P").unwrap_or_else(|| "443".into());
        if host.is_empty() {
            return None;
        }
        return Some(format!("{host}:{port}"));
    }
    if profile.mode == "wireguard" {
        let config = WireGuard::parse(&get("-wg-config")?).ok()?;
        let first = config.peers.first()?;
        return Some(format!("{}:{}", first.host, first.port));
    }
    if let Some(link) = get("-v2ray-link")
        && !link.is_empty()
        && let Ok(protocol) = Protocol::parse(&link)
    {
        return Some(format!("{}:{}", protocol.address, protocol.port));
    }
    let host = get("-v2ray-addr")?;
    let port = get("-v2ray-port").unwrap_or_default();
    if host.is_empty() {
        return None;
    }
    Some(format!("{host}:{port}"))
}

/// The name of a website that the network sees instead of the server's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublicName {
    /// Sent when TLS starts.
    Sni(String),
    /// Sent by a WebSocket without TLS.
    Host(String),
    /// Sent just before each WireGuard handshake.
    Greeting(String),
}

impl PublicName {
    pub fn into_inner(self) -> String {
        match self {
            Self::Sni(name) | Self::Host(name) | Self::Greeting(name) => name,
        }
    }
}

/// `None` when the protocol of this server sends no such name.
pub fn public_name(args: &[String]) -> Option<PublicName> {
    let config = Config::parse(args).ok()?;
    if config.mode() == "ssh" {
        return Some(PublicName::Sni(config.get("S", "").into()));
    }
    if config.mode() == "wireguard" {
        return Some(PublicName::Greeting(config.get("wg-sni", "").into()));
    }
    let protocol = config.protocol().ok()?;
    if ["tls", "reality"].contains(&protocol.security.as_str()) {
        Some(PublicName::Sni(protocol.sni))
    } else if ["ws", "httpupgrade", "xhttp"].contains(&protocol.network.as_str()) {
        Some(PublicName::Host(protocol.host))
    } else {
        None
    }
}

/// Changes only this name. An empty one means the server's own name.
pub fn with_public_name(args: &[String], name: &str) -> Result<Vec<String>> {
    let name = name.trim();
    ensure!(
        name.is_empty() || valid_host_name(name),
        "The host must be a name such as web.example.com"
    );
    let current = public_name(args).context("This kind of server does not use an SNI host")?;
    let mut config = Config::parse(args)?;
    let flags = &mut config.flags;
    match current {
        PublicName::Sni(_) if flags.get("mode").is_none_or(|mode| mode == "ssh") => {
            flags.remove("S");
            if !name.is_empty() {
                flags.insert("S".into(), name.into());
            }
        }
        PublicName::Greeting(_) => {
            flags.remove("wg-sni");
            if !name.is_empty() {
                flags.insert("wg-sni".into(), name.into());
            }
        }
        // Kept also when empty: it then replaces the name inside the link.
        PublicName::Sni(_) => {
            flags.insert("v2ray-sni".into(), name.into());
        }
        PublicName::Host(_) => match flags.get("v2ray-link").filter(|link| !link.is_empty()) {
            Some(link) => {
                let link = link_with_host(link, name)?;
                flags.insert("v2ray-link".into(), link);
            }
            None => {
                flags.insert("v2ray-host".into(), name.into());
            }
        },
    }
    Ok(config.canonical_args())
}

/// The same link with another WebSocket host.
fn link_with_host(link: &str, host: &str) -> Result<String> {
    if let Some(rest) = link.trim().strip_prefix("vmess://") {
        let (encoded, label) = rest.split_once('#').unwrap_or((rest, ""));
        let mut fields: serde_json::Value = serde_json::from_slice(&decode64(encoded)?)?;
        fields["host"] = host.into();
        let encoded = STANDARD.encode(serde_json::to_vec(&fields)?);
        let label = if label.is_empty() {
            String::new()
        } else {
            format!("#{label}")
        };
        return Ok(format!("vmess://{encoded}{label}"));
    }
    let mut url = url::Url::parse(link.trim())?;
    let others: Vec<(String, String)> = url
        .query_pairs()
        .filter(|(key, _)| key != "host")
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect();
    url.query_pairs_mut().clear().extend_pairs(others);
    if !host.is_empty() {
        url.query_pairs_mut().append_pair("host", host);
    }
    Ok(url.into())
}

/// The servers that can take over from `chosen`, best first: the same group,
/// with a saved login that was not refused in the last test.
pub fn backups<'a>(
    chosen: &Profile,
    profiles: &'a [Profile],
    refused: impl Fn(i64) -> bool,
) -> Vec<&'a Profile> {
    let has = |profile: &Profile, flag: &str| profile.args.iter().any(|arg| arg == flag);
    let mut found: Vec<&Profile> = profiles
        .iter()
        .filter(|p| p.id != chosen.id && p.group_name == chosen.group_name)
        .filter(|p| !p.locked && !p.needs_credentials && !refused(p.id))
        // A change must never lower the protection without a question.
        .filter(|p| !p.insecure || chosen.insecure)
        // The address in a custom core file is not known.
        .filter(|p| !has(p, "-v2ray-config") && Config::parse(&p.args).is_ok())
        .collect();
    found.sort_by_key(|p| {
        (
            !p.favorite,
            p.consecutive_failures.min(3),
            p.last_latency_ms.unwrap_or(i64::MAX),
        )
    });
    found.truncate(crate::runtime::server::MAX_BACKUPS);
    found
}

#[cfg(test)]
mod backup_tests {
    use super::*;

    fn profile(id: i64, group: &str, delay: Option<i64>) -> Profile {
        let args = ["-H", "192.0.2.1", "-P", "443", "-u", "u", "-p", "p"];
        Profile {
            id,
            group_name: group.into(),
            last_latency_ms: delay,
            mode: "ssh".into(),
            args: args.map(String::from).to_vec(),
            ..Default::default()
        }
    }

    #[test]
    fn backups_are_usable_safe_and_sorted() {
        let mut all = vec![
            profile(1, "", None),
            profile(2, "", Some(90)),
            profile(3, "", Some(40)),
            profile(4, "work", Some(1)),
            profile(5, "", Some(2)),
            profile(6, "", Some(3)),
            profile(7, "", None),
        ];
        all[5].insecure = true;
        all[6].favorite = true;
        let ids: Vec<i64> = backups(&all[0], &all, |id| id == 5)
            .iter()
            .map(|p| p.id)
            .collect();
        assert_eq!(ids, [7, 3, 2]);
    }
}

#[cfg(test)]
mod sni_tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(ToString::to_string).collect()
    }

    fn name_of(args: &[String]) -> Option<String> {
        public_name(args).map(PublicName::into_inner)
    }

    #[test]
    fn wireguard_gets_a_name_that_can_be_removed_again() {
        let key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        let file = format!(
            "[Interface]\nAddress = 10.0.0.2/32\nPrivateKey = {key}\n[Peer]\nPublicKey = {key}\nAllowedIPs = 0.0.0.0/0\nEndpoint = 192.0.2.1:1024\n"
        );
        let plain = args(&["-mode", "wireguard", "-wg-config", &file]);
        assert_eq!(public_name(&plain), Some(PublicName::Greeting("".into())));
        let named = with_public_name(&plain, "web.example.com").unwrap();
        assert_eq!(name_of(&named).as_deref(), Some("web.example.com"));
        assert!(
            !with_public_name(&named, "")
                .unwrap()
                .contains(&"-wg-sni".to_string())
        );
        let bad = args(&["-mode", "wireguard", "-wg-config", &file, "-wg-sni", "a b"]);
        assert!(Config::parse(&bad).is_err());
    }

    #[test]
    fn without_tls_the_websocket_host_changes_inside_the_link() {
        let id = "11111111-1111-1111-1111-111111111111";
        let vmess = serde_json::json!({"v": "2", "ps": "My server", "add": "192.0.2.1", "port": "80",
            "id": id, "net": "ws", "path": "/a", "host": "old.example.com", "tls": ""});
        let vmess = format!("vmess://{}", STANDARD.encode(vmess.to_string()));
        let vless = format!(
            "vless://{id}@192.0.2.1:80?security=none&type=ws&host=old.example.com&path=%2Fa%3Fb%3D1#My%20server"
        );
        for link in [vmess, vless] {
            let before = args(&["-mode", "xray", "-v2ray-link", &link, "-tun"]);
            assert_eq!(
                public_name(&before),
                Some(PublicName::Host("old.example.com".into()))
            );
            let after = with_public_name(&before, "web.example.com").unwrap();
            assert_eq!(name_of(&after).as_deref(), Some("web.example.com"));
            let read = |args: &[String]| Config::parse(args).unwrap().protocol().unwrap();
            let (old, new) = (read(&before), read(&after));
            assert_eq!(
                (&old.uuid, &old.address, old.port, &old.path, &old.name),
                (&new.uuid, &new.address, new.port, &new.path, &new.name)
            );
            assert!(after.contains(&"-tun".to_string()));
            let empty = with_public_name(&after, "").unwrap();
            assert_eq!(name_of(&empty).as_deref(), Some(""));
        }
    }

    #[test]
    fn only_the_sni_host_changes_and_the_login_stays() {
        let ssh = args(&[
            "-H",
            "192.0.2.1",
            "-P",
            "443",
            "-u",
            "me",
            "-p",
            "secret",
            "-S",
            "old.example.com",
        ]);
        assert_eq!(name_of(&ssh).as_deref(), Some("old.example.com"));
        let changed = with_public_name(&ssh, " web.example.com ").unwrap();
        assert_eq!(name_of(&changed).as_deref(), Some("web.example.com"));
        assert!(changed.windows(2).any(|pair| pair == ["-p", "secret"]));
        assert_eq!(
            name_of(&with_public_name(&changed, "").unwrap()).as_deref(),
            Some("")
        );

        let link = "vless://11111111-1111-1111-1111-111111111111@192.0.2.1:443?security=tls&type=ws&sni=link.example.com";
        let xray = args(&["-mode", "xray", "-v2ray-link", link]);
        assert_eq!(name_of(&xray).as_deref(), Some("link.example.com"));
        let changed = with_public_name(&xray, "web.example.com").unwrap();
        assert_eq!(name_of(&changed).as_deref(), Some("web.example.com"));
        assert!(
            changed.contains(&link.to_string()),
            "the link stays as it is"
        );
        assert_eq!(
            name_of(&with_public_name(&xray, "").unwrap()).as_deref(),
            Some("")
        );
    }

    #[test]
    fn wrong_names_and_servers_without_sni_are_refused() {
        let ssh = args(&["-H", "192.0.2.1", "-P", "443", "-u", "u", "-p", "p"]);
        for bad in [
            "localhost",
            "a b.com",
            "-x.com",
            "https://web.example.com",
            "a..b",
            "192.0.2.1",
        ] {
            assert!(with_public_name(&ssh, bad).is_err(), "{bad}");
        }
        let plain =
            "vless://11111111-1111-1111-1111-111111111111@192.0.2.1:80?security=none&type=tcp";
        let plain = args(&["-mode", "xray", "-v2ray-link", plain]);
        assert_eq!(name_of(&plain), None);
        assert!(with_public_name(&plain, "web.example.com").is_err());
    }
}
