//! External networking core adapters.
//!
//! Configuration generation is separate from process lifecycle. Callers retain the original core API.
//!
//! # Elevated-helper binary allowlist (roadmap F-2)
//!
//! Profile fields `-tun-binary` / `-v2ray-binary` are user-controlled and pass
//! through elevation into the administrator helper. When this process is
//! elevated, an explicit core path is therefore only honoured when it points
//! at a bundled core location (the executable directory, its `cores/`
//! subdirectory, or macOS `../Resources/cores`), and the `PATH` search
//! fallback is dropped entirely — an elevated process must never execute a
//! binary planted on the user's `PATH`. Violations fail closed as a
//! permanent configuration error. Non-elevated runs keep the previous
//! behaviour: an explicit custom path is used as given and `PATH` is searched
//! after the bundled locations.
//!
//! # Runtime core integrity (roadmap F-3)
//!
//! Before a core is spawned, [`verify_core_integrity`] checks it against a
//! `core-manifest.json` beside the binary or beside its `cores/` directory
//! when that manifest carries a SHA-256 entry for the binary itself. A
//! mismatch is a permanent configuration error and the core is never started.
//! A missing manifest (development builds) or a manifest with no entry for
//! this binary (the current packaging manifest hashes the upstream release
//! archives, not the extracted binaries) is allowed but reported so the
//! caller can log a warning; packaging should emit per-binary hashes to make
//! this check load-bearing in shipped builds.

use crate::recovery::PermanentFailure;
use anyhow::Context;
use anyhow::Result;
use sha2::Digest;
use std::path::Path;
use std::path::PathBuf;

/// Directories a bundled core may live in, relative to the executable's
/// directory. Order matches the historical search order.
pub fn bundled_core_dirs(exe_parent: &Path) -> Vec<PathBuf> {
    let mut locations = vec![exe_parent.join("cores")];
    if cfg!(target_os = "macos") {
        locations.push(exe_parent.join("../Resources/cores"));
    }
    locations.push(exe_parent.to_path_buf());
    locations
}

/// True when `path` is a file directly inside one of the bundled core
/// directories. Both sides are canonicalised so `..`, symlinks and relative
/// spellings cannot smuggle a path past the allowlist; a path that cannot be
/// canonicalised (missing file) is not bundled.
pub fn is_bundled_core_path(path: &Path, exe_parent: &Path) -> bool {
    let Ok(canonical) = path.canonicalize() else {
        return false;
    };
    if !canonical.is_file() {
        return false;
    }
    let Some(parent) = canonical.parent() else {
        return false;
    };
    bundled_core_dirs(exe_parent)
        .iter()
        .any(|dir| dir.canonicalize().is_ok_and(|dir| dir == parent))
}

pub fn find_core(explicit: &str, names: &[&str]) -> Result<PathBuf> {
    let exe = std::env::current_exe()?;
    let parent = exe.parent().context("no executable directory")?;
    find_core_in(
        explicit,
        names,
        crate::infrastructure::privileges::is_admin(),
        parent,
        std::env::var_os("PATH").as_deref(),
    )
}

/// [`find_core`] with the elevation context and search roots injected, so the
/// allowlist policy is unit-testable without running as administrator.
pub fn find_core_in(
    explicit: &str,
    names: &[&str],
    elevated: bool,
    exe_parent: &Path,
    path_env: Option<&std::ffi::OsStr>,
) -> Result<PathBuf> {
    if !explicit.is_empty() {
        let path = PathBuf::from(explicit);
        if elevated && !is_bundled_core_path(&path, exe_parent) {
            return Err(anyhow::anyhow!(
                "refusing to run a non-bundled core binary with administrator privileges: \
                 the configured core path is outside the bundled core locations \
                 (cores/ beside the application). Clear the custom core path in the \
                 profile or place the core in the bundled cores/ directory."
            )
            .context(PermanentFailure::Configuration));
        }
        return Ok(path);
    }
    for name in names {
        let filename = format!("{name}{}", std::env::consts::EXE_SUFFIX);
        for dir in bundled_core_dirs(exe_parent) {
            let path = dir.join(&filename);
            if path.is_file() {
                return Ok(path);
            }
        }
        // Elevated: never fall back to PATH. A planted sing-box/xray earlier
        // on the inherited user PATH must not win in the helper.
        if !elevated && let Some(paths) = path_env {
            for dir in std::env::split_paths(paths) {
                let path = dir.join(&filename);
                if path.is_file() {
                    return Ok(path);
                }
            }
        }
    }
    Err(anyhow::anyhow!(
        "required core {} not found{}; put it in cores/ beside tunnel{}",
        names.join("/"),
        if elevated {
            " in the bundled core locations (PATH is not searched with administrator privileges)"
        } else {
            ""
        },
        if elevated {
            ""
        } else {
            " or set its binary path"
        }
    )
    .context(PermanentFailure::Configuration))
}

/// Outcome of a runtime core-integrity check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoreIntegrity {
    /// Manifest entry present and the binary hash matches.
    Verified,
    /// No `core-manifest.json` beside the binary or its `cores/` directory.
    MissingManifest,
    /// Manifest exists but carries no SHA-256 for this binary (for example
    /// the current packaging manifest, which hashes release archives).
    NoManifestEntry,
}

/// SHA-256 (lowercase hex) of a file, streamed so large cores are not loaded
/// into memory whole.
pub fn sha256_file(path: &Path) -> Result<String> {
    use std::io::Read;
    let mut file = std::fs::File::open(path)?;
    let mut hasher = sha2::Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Extracts the expected SHA-256 for `binary_name` from manifest JSON.
/// Supported shapes:
/// - map: `{"xray": "<sha256>", "sing-box": "<sha256>"}`
/// - map under `files`/`cores`/`binaries`: `{"files": {"xray": "<sha256>"}}`
///   (values may also be objects with a `sha256` field)
/// - list of entries with `asset`/`file`/`name`/`binary` naming the binary
///   file and a `sha256` field. Entries naming release archives (the current
///   packaging format) simply do not match a binary name.
pub fn manifest_sha256(manifest: &serde_json::Value, binary_name: &str) -> Option<String> {
    fn clean(value: &serde_json::Value) -> Option<String> {
        let raw = match value {
            serde_json::Value::String(s) => s.as_str(),
            serde_json::Value::Object(map) => map.get("sha256")?.as_str()?,
            _ => return None,
        };
        let raw = raw.strip_prefix("sha256:").unwrap_or(raw).trim();
        (raw.len() == 64 && raw.bytes().all(|b| b.is_ascii_hexdigit()))
            .then(|| raw.to_ascii_lowercase())
    }
    fn from_map(map: &serde_json::Map<String, serde_json::Value>, name: &str) -> Option<String> {
        map.iter()
            .find(|(key, _)| {
                Path::new(key)
                    .file_name()
                    .is_some_and(|f| f.to_string_lossy().eq_ignore_ascii_case(name))
            })
            .and_then(|(_, value)| clean(value))
    }
    match manifest {
        serde_json::Value::Object(map) => {
            if let Some(found) = from_map(map, binary_name) {
                return Some(found);
            }
            for key in ["files", "cores", "binaries"] {
                if let Some(serde_json::Value::Object(inner)) = map.get(key)
                    && let Some(found) = from_map(inner, binary_name)
                {
                    return Some(found);
                }
            }
            None
        }
        serde_json::Value::Array(entries) => entries.iter().find_map(|entry| {
            let named = ["asset", "file", "name", "binary", "path"]
                .iter()
                .filter_map(|key| entry.get(key).and_then(|v| v.as_str()))
                .any(|value| {
                    Path::new(value)
                        .file_name()
                        .is_some_and(|f| f.to_string_lossy().eq_ignore_ascii_case(binary_name))
                });
            named.then(|| entry.get("sha256").and_then(clean)).flatten()
        }),
        _ => None,
    }
}

/// Verifies `binary` against `core-manifest.json` beside it or beside its
/// parent directory (the packaged layout is `<app>/core-manifest.json` next
/// to `<app>/cores/<binary>`). A hash mismatch, or an unreadable/invalid
/// manifest that exists, fails closed as a permanent configuration error.
pub fn verify_core_integrity(binary: &Path) -> Result<CoreIntegrity> {
    let Some(dir) = binary.parent() else {
        return Ok(CoreIntegrity::MissingManifest);
    };
    let candidates = [
        dir.join("core-manifest.json"),
        dir.parent()
            .map(|parent| parent.join("core-manifest.json"))
            .unwrap_or_default(),
    ];
    let Some(manifest_path) = candidates.iter().find(|path| path.is_file()) else {
        return Ok(CoreIntegrity::MissingManifest);
    };
    let text = std::fs::read_to_string(manifest_path).map_err(|error| {
        anyhow::anyhow!("could not read core manifest: {error}")
            .context(PermanentFailure::Configuration)
    })?;
    let manifest: serde_json::Value = serde_json::from_str(&text).map_err(|error| {
        anyhow::anyhow!("core manifest is not valid JSON: {error}")
            .context(PermanentFailure::Configuration)
    })?;
    let name = binary
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let Some(expected) = manifest_sha256(&manifest, &name) else {
        return Ok(CoreIntegrity::NoManifestEntry);
    };
    let actual = sha256_file(binary).map_err(|error| {
        anyhow::anyhow!("could not hash core binary for integrity check: {error}")
            .context(PermanentFailure::Configuration)
    })?;
    if actual != expected {
        return Err(anyhow::anyhow!(
            "core binary {name} failed its SHA-256 integrity check against core-manifest.json; \
             refusing to start a modified core. Reinstall TunnelNest or restore the bundled core."
        )
        .context(PermanentFailure::Configuration));
    }
    Ok(CoreIntegrity::Verified)
}

mod process;
mod sing_box;
mod stats;
pub(crate) mod tun;
mod xray;
pub use process::CoreProcess;
pub use sing_box::{Controller, sing_box_config};
pub use stats::{SingBoxStatsSource, XrayStatsSource};
pub use tun::{DOH_BLOCK_DOMAINS, DOH_BLOCK_IPS, tun_config};
pub use xray::{CoreStatsSource, StatsDeltaTracker, xray_config, xray_config_with_stats};

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn layout() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let root = tempfile::tempdir().unwrap();
        let app = root.path().join("app");
        let cores = app.join("cores");
        fs::create_dir_all(&cores).unwrap();
        let bundled = cores.join(format!("sing-box{}", std::env::consts::EXE_SUFFIX));
        fs::write(&bundled, b"bundled").unwrap();
        (root, app, bundled)
    }

    #[test]
    fn elevated_explicit_path_must_be_bundled() {
        let (root, app, bundled) = layout();
        let outside = root.path().join("planted-sing-box");
        fs::write(&outside, b"planted").unwrap();
        assert_eq!(
            find_core_in(bundled.to_str().unwrap(), &["sing-box"], true, &app, None).unwrap(),
            bundled
        );
        let error =
            find_core_in(outside.to_str().unwrap(), &["sing-box"], true, &app, None).unwrap_err();
        assert!(crate::recovery::permanent(&error));
        assert!(format!("{error:#}").contains("non-bundled core binary"));
        let sneaky = app.join("cores/../..").join("planted-sing-box");
        assert!(find_core_in(sneaky.to_str().unwrap(), &["sing-box"], true, &app, None).is_err());
        assert!(find_core_in("/nonexistent/sing-box", &["sing-box"], true, &app, None).is_err());
        assert_eq!(
            find_core_in(outside.to_str().unwrap(), &["sing-box"], false, &app, None).unwrap(),
            outside
        );
    }

    #[test]
    fn elevated_search_never_uses_path() {
        let (root, app, _bundled) = layout();
        let path_dir = root.path().join("pathbin");
        fs::create_dir_all(&path_dir).unwrap();
        let planted = path_dir.join(format!("xray{}", std::env::consts::EXE_SUFFIX));
        fs::write(&planted, b"planted").unwrap();
        let path_env = std::env::join_paths([&path_dir]).unwrap();
        assert_eq!(
            find_core_in("", &["xray"], false, &app, Some(&path_env)).unwrap(),
            planted
        );
        let error = find_core_in("", &["xray"], true, &app, Some(&path_env)).unwrap_err();
        assert!(crate::recovery::permanent(&error));
        assert!(format!("{error:#}").contains("PATH is not searched"));
        assert!(
            find_core_in("", &["sing-box"], true, &app, Some(&path_env))
                .unwrap()
                .starts_with(app.join("cores"))
        );
    }

    #[test]
    fn manifest_tamper_is_detected_and_missing_manifest_is_reported() {
        let (_root, app, bundled) = layout();
        assert_eq!(
            verify_core_integrity(&bundled).unwrap(),
            CoreIntegrity::MissingManifest
        );
        let name = bundled.file_name().unwrap().to_string_lossy().into_owned();
        let good = sha256_file(&bundled).unwrap();
        fs::write(
            app.join("core-manifest.json"),
            serde_json::json!({ name.clone(): good }).to_string(),
        )
        .unwrap();
        assert_eq!(
            verify_core_integrity(&bundled).unwrap(),
            CoreIntegrity::Verified
        );
        fs::write(&bundled, b"tampered").unwrap();
        let error = verify_core_integrity(&bundled).unwrap_err();
        assert!(crate::recovery::permanent(&error));
        assert!(format!("{error:#}").contains("integrity check"));
        fs::write(
            app.join("core-manifest.json"),
            serde_json::json!([{"target":"x","repository":"SagerNet/sing-box","asset":"sing-box-1.0-linux-amd64.tar.gz","sha256":"a".repeat(64)}])
                .to_string(),
        )
        .unwrap();
        assert_eq!(
            verify_core_integrity(&bundled).unwrap(),
            CoreIntegrity::NoManifestEntry
        );
        fs::write(app.join("core-manifest.json"), "{nope").unwrap();
        assert!(verify_core_integrity(&bundled).is_err());
    }

    #[test]
    fn manifest_shapes_are_understood() {
        let hash = "b".repeat(64);
        for manifest in [
            serde_json::json!({"xray": hash}),
            serde_json::json!({"files": {"cores/xray": {"sha256": format!("sha256:{hash}")}}}),
            serde_json::json!([{"asset": "xray", "sha256": hash}]),
        ] {
            assert_eq!(manifest_sha256(&manifest, "xray"), Some(hash.clone()));
            assert_eq!(manifest_sha256(&manifest, "sing-box"), None);
        }
    }
}
