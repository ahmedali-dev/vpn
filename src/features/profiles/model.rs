//! Saved profile model.
//!
//! The serialized fields are a compatibility contract: keep field names and defaults stable.
//! New fields are additive with serde defaults, so profile JSON written by older
//! builds (without them) still parses under `deny_unknown_fields`.

use super::service::PublicName;
use serde::{Deserialize, Serialize};
#[derive(Clone, Default, Serialize, Deserialize, Debug)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct Profile {
    pub id: i64,
    pub name: String,
    pub mode: String,
    pub args: Vec<String>,
    pub schema_version: u32,
    pub updated_at: String,
    pub session_only: bool,
    pub needs_credentials: bool,
    pub locked: bool,
    // --- Phase 6 selection metadata (local only; never shared) ---
    /// User-marked favourite. Updated through the profiles/save round-trip:
    /// the value sent on save is authoritative.
    pub favorite: bool,
    /// Free-form group label ("" = ungrouped). Updated through the
    /// profiles/save round-trip, like `favorite`. Serialized as `group`.
    #[serde(rename = "group")]
    pub group_name: String,
    /// Last measured credential-free probe latency in milliseconds, or null
    /// when never measured. Maintained by the backend; values sent on save
    /// are ignored so a stale editor copy cannot overwrite measurements.
    pub last_latency_ms: Option<i64>,
    /// When the latency probe last ran (RFC 3339), success or failure.
    pub last_checked_at: Option<String>,
    /// When a connection using this profile last succeeded (RFC 3339).
    /// Maintained by the backend via `Store::record_connection_success`.
    pub last_success_at: Option<String>,
    /// Consecutive failed connection attempts since the last success.
    /// Maintained by the backend; ignored on save.
    pub consecutive_failures: i64,
    /// Coarse 0-100 quality score derived from `last_latency_ms` and
    /// `consecutive_failures` (see [`quality_score`]); null until a latency
    /// has been measured. Computed on read, never stored or shared.
    pub quality_score: Option<i64>,
    // --- Phase 1 trust-warning data (computed from args, never stored) ---
    /// True when the profile arguments disable certificate verification
    /// (`-ssh-cert-sha256 insecure` / `-v2ray-cert-sha256 insecure`), so the
    /// UI can warn before the user trusts an imported profile.
    pub insecure: bool,
    /// True when the profile arguments enable SSH trust-on-first-use
    /// (`-ssh-trust-on-first-use`), so the UI can warn on import.
    pub trust_on_first_use: bool,
    /// The SNI host in use: null when this kind of server has none, "" when
    /// the server's own name is used. Derived like the fields above.
    pub sni: Option<String>,
    /// True when `sni` is the host of a WebSocket without TLS. It does the
    /// same job there: the name the network sees.
    pub sni_is_host: bool,
}

impl Profile {
    /// Recompute the derived fields (`quality_score`, trust flags) from the
    /// stored metadata and arguments. Called whenever a profile is
    /// materialised for the API; derived values sent by clients are ignored.
    pub fn refresh_derived(&mut self) {
        self.quality_score = quality_score(self.last_latency_ms, self.consecutive_failures);
        let (insecure, trust_on_first_use) = super::service::trust_flags(&self.args);
        self.insecure = insecure;
        self.trust_on_first_use = trust_on_first_use;
        let name = super::service::public_name(&self.args);
        self.sni_is_host = matches!(name, Some(PublicName::Host(_)));
        self.sni = name.map(PublicName::into_inner);
    }
}

/// Coarse profile quality score, 0-100, or `None` when no latency has been
/// measured yet (no fake precision from absent data).
///
/// Definition (documented, deliberately coarse):
/// - latency component: `100 * 300 / (300 + latency_ms)`, so ~86 at 50 ms,
///   75 at 100 ms, 50 at 300 ms, 23 at 1000 ms;
/// - reliability penalty: subtract 15 per consecutive connection failure,
///   capped at 60;
/// - result clamped to 0..=100 and rounded to an integer.
///
/// This is a sorting/display hint only; it is not a success-rate statistic
/// and must not drive automatic failover decisions on its own.
pub fn quality_score(last_latency_ms: Option<i64>, consecutive_failures: i64) -> Option<i64> {
    let latency = last_latency_ms?;
    if latency < 0 {
        return None;
    }
    let latency_component = 100.0 * 300.0 / (300.0 + latency as f64);
    let penalty = (consecutive_failures.max(0) * 15).min(60) as f64;
    Some((latency_component - penalty).round().clamp(0.0, 100.0) as i64)
}
