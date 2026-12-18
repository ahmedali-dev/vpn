//! Profile business rules.
//!
//! Validates and canonicalizes a profile before persistence. This service performs no database or OS-keychain operations.

use super::Profile;
use crate::config::{BOOL_FLAGS, Config, Protocol};
use anyhow::{Result, ensure};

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
            "-u" | "-p" | "-v2ray-uuid" | "-v2ray-link" | "-ssh-key-passphrase" => {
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
        let result = Protocol::parse_import(link).map(|protocol| {
            let name = if protocol.name.is_empty() {
                format!(
                    "{} {}:{}",
                    protocol.protocol, protocol.address, protocol.port
                )
            } else {
                protocol.name.clone()
            };
            let mut profile = Profile {
                name,
                mode: "xray".into(),
                args: vec![
                    "-mode".into(),
                    "xray".into(),
                    "-v2ray-link".into(),
                    link.to_owned(),
                ],
                ..Default::default()
            };
            profile.refresh_derived();
            profile
        });
        out.push(BulkLine {
            line: index + 1,
            result,
        });
    }
    Ok(out)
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
