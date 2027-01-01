//! Local SQLite profile repository.
//!
//! Profile arguments are encrypted at rest with a per-install AES-256-GCM
//! key held in the OS keyring when one is available (`args_encrypted=2`);
//! see `cryptography.rs` for the scheme. Marker values:
//! `0` = plaintext JSON (keyring unavailable fallback), `1` = legacy locked
//! rows from older builds (never touched here), `2` = current keyring
//! scheme. On open, plaintext rows are migrated to `2` in one transaction
//! when a key can be obtained or created; any failure leaves the database
//! exactly as it was and the store keeps working in plaintext mode. Data
//! safety first: opening never fails because of the keyring, and no row is
//! ever deleted or overwritten by migration.
//!
//! Selection metadata (Phase 6) lives in additive columns with defaults, so
//! databases from older builds open unchanged and old rows read back with
//! `favorite=false`, `group=""` and null latency fields.

use super::cryptography::{KeyProvider, KeyringKeyProvider};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::Value;
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

pub struct Store {
    db: Connection,
    session: HashMap<i64, Vec<String>>,
    account: String,
    legacy_mode: String,
    /// At-rest key when the keyring provided one; `None` = plaintext fallback.
    key: Option<Zeroizing<[u8; 32]>>,
}

fn seal_with(key: Option<&Zeroizing<[u8; 32]>>, id: i64, raw: &str) -> Result<(String, i64)> {
    match key {
        Some(key) => Ok((
            STANDARD.encode(super::cryptography::encrypt(
                key.as_slice(),
                raw.as_bytes(),
                &args_aad(id),
            )?),
            2,
        )),
        None => Ok((raw.to_owned(), 0)),
    }
}

fn args_aad(id: i64) -> Vec<u8> {
    format!("tunnelnest-profile-args-v2:{id}").into_bytes()
}

impl Store {
    pub fn default_path() -> Result<PathBuf> {
        Ok(dirs::config_dir()
            .context("no user config directory")?
            .join("TunnelNestRust/profiles.sqlite3"))
    }
    /// Open with the OS keyring as the at-rest key provider.
    pub fn open(path: &Path) -> Result<Self> {
        use sha2::{Digest, Sha256};
        let account = hex::encode(Sha256::digest(path.to_string_lossy().as_bytes()));
        // Distinct from the legacy vault account (`account` itself), which
        // `clear_legacy` deletes: clearing legacy profiles must never
        // destroy the current encryption key.
        let provider = KeyringKeyProvider::new(format!("{account}-profile-key-v2"));
        Self::open_with_key_provider(path, Box::new(provider))
    }
    pub fn open_password(path: &Path) -> Result<Self> {
        Self::open(path)
    }
    /// Open with an explicit key provider (tests, plaintext fallback).
    pub fn open_with_key_provider(path: &Path, mut provider: Box<dyn KeyProvider>) -> Result<Self> {
        let parent = path.parent().context("no profile parent directory")?;
        std::fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
        }
        let db = Connection::open(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        }
        db.execute_batch("PRAGMA secure_delete=ON; CREATE TABLE IF NOT EXISTS profiles(id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT NOT NULL UNIQUE,mode TEXT NOT NULL,args TEXT NOT NULL,updated_at TEXT NOT NULL,session_only INTEGER NOT NULL DEFAULT 0,args_encrypted INTEGER NOT NULL DEFAULT 0); CREATE TABLE IF NOT EXISTS vault_metadata(id INTEGER PRIMARY KEY CHECK(id=1),mode TEXT NOT NULL,salt TEXT NOT NULL,check_value TEXT NOT NULL); CREATE TABLE IF NOT EXISTS app_settings(key TEXT PRIMARY KEY,value TEXT NOT NULL);")?;
        let columns = db
            .prepare("PRAGMA table_info(profiles)")?
            .query_map([], |r| r.get::<_, String>(1))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        if !columns.iter().any(|c| c == "args_encrypted") {
            // Rows from older builds contain ciphertext and stay explicitly marked
            // for the in-app, confirmed legacy-profile removal flow.
            db.execute(
                "ALTER TABLE profiles ADD COLUMN args_encrypted INTEGER NOT NULL DEFAULT 1",
                [],
            )?;
        }
        // Additive Phase 6 selection-metadata columns. Existing rows take
        // the defaults; nothing is rewritten.
        for (column, definition) in [
            ("favorite", "INTEGER NOT NULL DEFAULT 0"),
            ("group_name", "TEXT NOT NULL DEFAULT ''"),
            ("last_latency_ms", "INTEGER"),
            ("last_checked_at", "TEXT"),
            ("last_success_at", "TEXT"),
            ("consecutive_failures", "INTEGER NOT NULL DEFAULT 0"),
        ] {
            if !columns.iter().any(|c| c == column) {
                db.execute(
                    &format!("ALTER TABLE profiles ADD COLUMN {column} {definition}"),
                    [],
                )?;
            }
        }
        let mode = db
            .query_row("SELECT mode FROM vault_metadata WHERE id=1", [], |r| {
                r.get::<_, String>(0)
            })
            .optional()?
            .unwrap_or_default();
        use sha2::{Digest, Sha256};
        let account = hex::encode(Sha256::digest(path.to_string_lossy().as_bytes()));
        let legacy_mode = mode;
        // Obtain the at-rest key. Failure is never fatal: warn (without any
        // secret material) and continue in plaintext fallback mode.
        let key = match provider.get_or_create_key() {
            Ok(key) => key,
            Err(error) => {
                eprintln!(
                    "TunnelNest: profile encryption key unavailable ({error}); \
                     profiles remain stored without at-rest encryption"
                );
                None
            }
        };
        let mut store = Self {
            db,
            session: HashMap::new(),
            account,
            legacy_mode,
            key,
        };
        store.migrate_plaintext_rows();
        Ok(store)
    }

    /// Encrypt plaintext (`args_encrypted=0`) rows under the at-rest key.
    /// Runs in a single transaction; on any error the transaction rolls
    /// back and rows stay plaintext. Legacy (`1`) and already-encrypted
    /// (`2`) rows are never touched. Best-effort: never fails `open`.
    fn migrate_plaintext_rows(&mut self) {
        let Some(key) = self.key.as_ref().map(|k| **k) else {
            return;
        };
        let migrated = (|| -> Result<usize> {
            let rows = {
                let mut stmt = self
                    .db
                    .prepare("SELECT id,args FROM profiles WHERE args_encrypted=0")?;
                let rows =
                    stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))?;
                rows.collect::<rusqlite::Result<Vec<_>>>()?
            };
            if rows.is_empty() {
                return Ok(0);
            }
            let tx = self.db.transaction()?;
            for (id, raw) in &rows {
                let sealed = STANDARD.encode(super::cryptography::encrypt(
                    &key,
                    raw.as_bytes(),
                    &args_aad(*id),
                )?);
                tx.execute(
                    "UPDATE profiles SET args=?,args_encrypted=2 WHERE id=? AND args_encrypted=0",
                    params![sealed, id],
                )?;
            }
            tx.commit()?;
            Ok(rows.len())
        })();
        match migrated {
            Ok(0) => {}
            Ok(_) => {
                // Purge plaintext pages left in freelist/WAL so migrated
                // credentials do not linger in the database file.
                let _ = self.db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)");
                if let Err(error) = self.db.execute_batch("VACUUM") {
                    eprintln!(
                        "TunnelNest: profile database vacuum after encryption migration failed ({error})"
                    );
                }
            }
            Err(error) => {
                eprintln!(
                    "TunnelNest: encrypting stored profiles failed ({error}); \
                     profiles remain readable without at-rest encryption"
                );
            }
        }
    }

    /// Whether profile arguments are currently encrypted at rest.
    pub fn encryption_at_rest(&self) -> bool {
        self.key.is_some()
    }

    fn seal(&self, id: i64, raw: &str) -> Result<(String, i64)> {
        seal_with(self.key.as_ref(), id, raw)
    }

    fn unseal(&self, id: i64, raw: &str, marker: i64) -> Result<Vec<String>> {
        match marker {
            0 => Ok(serde_json::from_str(raw)?),
            2 => {
                let key = self
                    .key
                    .as_ref()
                    .context("profile encryption key unavailable")?;
                let sealed = STANDARD
                    .decode(raw)
                    .context("stored profile arguments are damaged")?;
                let plain = super::cryptography::decrypt(key.as_slice(), &sealed, &args_aad(id))
                    .context("stored profile arguments could not be decrypted")?;
                Ok(serde_json::from_slice(&plain)?)
            }
            _ => anyhow::bail!("legacy encrypted profile"),
        }
    }

    pub fn legacy_count(&self) -> Result<usize> {
        Ok(self.db.query_row(
            "SELECT COUNT(*) FROM profiles WHERE args_encrypted=1",
            [],
            |r| r.get::<_, i64>(0),
        )? as usize)
    }
    pub fn has_legacy_store(&self) -> Result<bool> {
        Ok(!self.legacy_mode.is_empty() || self.legacy_count()? > 0)
    }
    pub fn clear_legacy(&mut self) -> Result<usize> {
        if self.legacy_mode == "keychain" {
            match keyring::Entry::new("TunnelNestRust", &self.account)?.delete_credential() {
                Ok(()) | Err(keyring::Error::NoEntry) => (),
                Err(e) => return Err(e.into()),
            }
        }
        let tx = self.db.transaction()?;
        let count = tx.execute("DELETE FROM profiles WHERE args_encrypted=1", [])?;
        tx.execute("DELETE FROM vault_metadata", [])?;
        tx.commit()?;
        self.legacy_mode.clear();
        self.db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")?;
        Ok(count)
    }
    pub fn list(&self) -> Result<Vec<Profile>> {
        let mut stmt=self.db.prepare("SELECT id,name,mode,args,updated_at,session_only,args_encrypted,favorite,group_name,last_latency_ms,last_checked_at,last_success_at,consecutive_failures FROM profiles ORDER BY name COLLATE NOCASE")?;
        let rows = stmt.query_map([], |r| {
            Ok((
                Profile {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    mode: r.get(2)?,
                    updated_at: r.get(4)?,
                    session_only: r.get(5)?,
                    favorite: r.get(7)?,
                    group_name: r.get(8)?,
                    last_latency_ms: r.get(9)?,
                    last_checked_at: r.get(10)?,
                    last_success_at: r.get(11)?,
                    consecutive_failures: r.get(12)?,
                    schema_version: 1,
                    ..Default::default()
                },
                r.get::<_, String>(3)?,
                r.get::<_, i64>(6)?,
            ))
        })?;
        let mut out = vec![];
        for row in rows {
            let (mut p, raw, marker) = row?;
            if marker == 1 {
                // Legacy locked rows: metadata still lists, arguments stay sealed.
                p.locked = true;
            } else {
                match self.unseal(p.id, &raw, marker) {
                    Ok(args) => p.args = args,
                    Err(_) => {
                        // One unreadable row (key unavailable, damage) must
                        // not brick the whole library: list it as locked.
                        p.locked = true;
                    }
                }
                if !p.locked && p.session_only {
                    if let Some(args) = self.session.get(&p.id) {
                        p.args = args.clone();
                    } else {
                        p.needs_credentials = true;
                    }
                }
            }
            p.refresh_derived();
            out.push(p);
        }
        Ok(out)
    }
    pub fn get(&self, id: i64) -> Result<Profile> {
        let p = self
            .list()?
            .into_iter()
            .find(|p| p.id == id)
            .context("profile not found")?;
        ensure!(
            !p.locked && !p.needs_credentials,
            "profile credentials unavailable"
        );
        Ok(p)
    }
    pub fn save(&mut self, p: Profile) -> Result<Profile> {
        let mut p = crate::features::profiles::prepare_for_save(p)?;
        // Session-only profiles persist credential-stripped arguments; the
        // full arguments live only in this process's session map. This is
        // honoured end-to-end here regardless of encryption at rest.
        let stored_args = if p.session_only {
            credentials_removed(&p.args)
        } else {
            p.args.clone()
        };
        let raw = serde_json::to_string(&stored_args)?;
        p.updated_at = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        p.schema_version = 1;
        p.locked = false;
        p.needs_credentials = false;
        if p.id > 0 {
            // Preserve backend-maintained metadata on edit: latency/success
            // history in the database wins over whatever the client sent.
            // favorite/group are the save round-trip fields and are taken
            // from the client as authoritative.
            let existing = self
                .db
                .query_row(
                    "SELECT args_encrypted,last_latency_ms,last_checked_at,last_success_at,consecutive_failures FROM profiles WHERE id=?",
                    [p.id],
                    |r| {
                        Ok((
                            r.get::<_, i64>(0)?,
                            r.get::<_, Option<i64>>(1)?,
                            r.get::<_, Option<String>>(2)?,
                            r.get::<_, Option<String>>(3)?,
                            r.get::<_, i64>(4)?,
                        ))
                    },
                )
                .optional()?
                .context("profile not found")?;
            ensure!(
                existing.0 != 1,
                "legacy encrypted profiles cannot be edited; remove them first"
            );
            ensure!(
                existing.0 != 2 || self.key.is_some(),
                "profile encryption key unavailable; profile was not modified"
            );
            p.last_latency_ms = existing.1;
            p.last_checked_at = existing.2;
            p.last_success_at = existing.3;
            p.consecutive_failures = existing.4;
            let (sealed, marker) = self.seal(p.id, &raw)?;
            ensure!(self.db.execute("UPDATE profiles SET name=?,mode=?,args=?,updated_at=?,session_only=?,args_encrypted=?,favorite=?,group_name=? WHERE id=?",params![p.name,p.mode,sealed,p.updated_at,p.session_only,marker,p.favorite,p.group_name,p.id])?==1,"profile not found");
        } else {
            // New profiles start with clean measurement metadata.
            p.last_latency_ms = None;
            p.last_checked_at = None;
            p.last_success_at = None;
            p.consecutive_failures = 0;
            // Insert first so the row id can be bound as encryption AAD,
            // then seal in the same transaction.
            let tx = self.db.transaction()?;
            // When encrypting, insert a placeholder so plaintext arguments
            // never touch the database file, even transiently.
            let (initial_args, initial_marker) = if self.key.is_some() {
                ("", 2)
            } else {
                (raw.as_str(), 0)
            };
            tx.execute(
                "INSERT INTO profiles(name,mode,args,updated_at,session_only,args_encrypted,favorite,group_name) VALUES(?,?,?,?,?,?,?,?)",
                params![p.name, p.mode, initial_args, p.updated_at, p.session_only, initial_marker, p.favorite, p.group_name],
            )?;
            p.id = tx.last_insert_rowid();
            if self.key.is_some() {
                let (sealed, marker) = seal_with(self.key.as_ref(), p.id, &raw)?;
                tx.execute(
                    "UPDATE profiles SET args=?,args_encrypted=? WHERE id=?",
                    params![sealed, marker, p.id],
                )?;
            }
            tx.commit()?;
        }
        if p.session_only {
            self.session.insert(p.id, p.args.clone());
        } else {
            self.session.remove(&p.id);
        }
        p.refresh_derived();
        Ok(p)
    }
    pub fn import(&mut self, mut p: Profile) -> Result<Profile> {
        let base = p.name.clone();
        let existing = self.list()?;
        p.id = 0;
        for n in 1..=1000 {
            p.name = if n == 1 {
                base.clone()
            } else {
                format!("{} ({n})", base.chars().take(85).collect::<String>())
            };
            if !existing.iter().any(|v| v.name == p.name) {
                return self.save(p);
            }
        }
        anyhow::bail!("too many duplicate profile names")
    }
    pub fn delete(&mut self, id: i64) -> Result<()> {
        ensure!(
            id > 0 && self.db.execute("DELETE FROM profiles WHERE id=?", [id])? == 1,
            "profile not found"
        );
        // Never leave the remembered profile pointing at a deleted row.
        self.db.execute(
            "DELETE FROM app_settings WHERE key='last_profile_id' AND value=?",
            [id.to_string()],
        )?;
        self.db.execute(
            "DELETE FROM app_settings WHERE key=?",
            [Self::check_setting(id)],
        )?;
        self.session.remove(&id);
        Ok(())
    }
    /// Record a latency-probe result. `latency_ms` is `None` when the probe
    /// failed: `last_checked_at` still advances, the previous latency is
    /// kept, and connection-failure counters are untouched (a probe is not
    /// a connection attempt).
    /// Toggle only the favorite column. Deliberately never rewrites
    /// args/session_only: favouriting a session-only profile must neither
    /// persist its credentials nor destroy the in-session copy.
    pub fn set_favorite(&mut self, id: i64, favorite: bool) -> Result<Profile> {
        ensure!(
            id > 0
                && self.db.execute(
                    "UPDATE profiles SET favorite=? WHERE id=? AND args_encrypted!=1",
                    params![favorite, id],
                )? == 1,
            "profile not found"
        );
        self.list()?
            .into_iter()
            .find(|p| p.id == id)
            .context("profile not found")
    }
    pub fn record_latency(
        &mut self,
        id: i64,
        latency_ms: Option<i64>,
        checked_at: &str,
    ) -> Result<()> {
        let updated = match latency_ms {
            Some(ms) => self.db.execute(
                "UPDATE profiles SET last_latency_ms=?,last_checked_at=? WHERE id=?",
                params![ms, checked_at, id],
            )?,
            None => self.db.execute(
                "UPDATE profiles SET last_checked_at=? WHERE id=?",
                params![checked_at, id],
            )?,
        };
        ensure!(updated == 1, "profile not found");
        Ok(())
    }
    /// Record a successful connection for quality scoring. Wired by the
    /// connection engine; resets the consecutive-failure counter.
    pub fn record_connection_success(&mut self, id: i64) -> Result<()> {
        let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        ensure!(
            self.db.execute(
                "UPDATE profiles SET last_success_at=?,consecutive_failures=0 WHERE id=?",
                params![now, id],
            )? == 1,
            "profile not found"
        );
        Ok(())
    }
    /// Record a failed connection attempt for quality scoring.
    pub fn record_connection_failure(&mut self, id: i64) -> Result<()> {
        ensure!(
            self.db.execute(
                "UPDATE profiles SET consecutive_failures=consecutive_failures+1 WHERE id=?",
                [id],
            )? == 1,
            "profile not found"
        );
        Ok(())
    }
    /// The profile the user last selected/used, restored on the next launch.
    /// Stored in SQLite (not webview localStorage, which the desktop shell
    /// does not reliably retain between runs). Returns None when unset or
    /// when the remembered profile no longer exists.
    pub fn last_profile_id(&self) -> Result<Option<i64>> {
        Ok(self
            .db
            .query_row(
                "SELECT p.id FROM app_settings s JOIN profiles p \
                 ON p.id = CAST(s.value AS INTEGER) \
                 WHERE s.key='last_profile_id' AND p.args_encrypted!=1",
                [],
                |r| r.get::<_, i64>(0),
            )
            .optional()?
            .filter(|id| *id > 0))
    }
    pub fn set_last_profile_id(&mut self, id: i64) -> Result<()> {
        if id == 0 {
            self.db
                .execute("DELETE FROM app_settings WHERE key='last_profile_id'", [])?;
            return Ok(());
        }
        ensure!(
            self.db.query_row(
                "SELECT COUNT(*) FROM profiles WHERE id=? AND args_encrypted!=1",
                [id],
                |r| r.get::<_, i64>(0),
            )? == 1,
            "profile not found"
        );
        self.db.execute(
            "INSERT INTO app_settings(key,value) VALUES('last_profile_id',?) \
             ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            [id.to_string()],
        )?;
        Ok(())
    }

    // --- Results of "Test servers" ---

    fn check_setting(id: i64) -> String {
        format!("server_check.{id}")
    }
    /// Keeps the last test of a server. It holds no login and no address.
    pub fn save_check(&self, id: i64, result: &Value) -> Result<()> {
        self.db.execute(
            "INSERT INTO app_settings(key,value) VALUES(?,?) \
             ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            params![Self::check_setting(id), result.to_string()],
        )?;
        Ok(())
    }
    /// The last tests by profile id. A test from before the last change of the
    /// profile says nothing about it and is left out.
    pub fn checks(&self) -> Result<serde_json::Map<String, Value>> {
        let mut out = serde_json::Map::new();
        for profile in self.list()? {
            let saved: Option<String> = self
                .db
                .query_row(
                    "SELECT value FROM app_settings WHERE key=?",
                    [Self::check_setting(profile.id)],
                    |r| r.get(0),
                )
                .optional()?;
            let Some(check) = saved.and_then(|raw| serde_json::from_str::<Value>(&raw).ok()) else {
                continue;
            };
            let at = |text: &str| chrono::DateTime::parse_from_rfc3339(text).ok();
            let tested = at(check["checkedAt"].as_str().unwrap_or_default());
            if tested.is_some() && tested >= at(&profile.updated_at) {
                out.insert(profile.id.to_string(), check);
            }
        }
        Ok(out)
    }

    // --- SSH host keys accepted at first use ---
    //
    // The endpoint is hashed, like the endpoint latency records, so the
    // settings table never lists server names.

    fn host_key_setting(host: &str, port: u16) -> String {
        use sha2::{Digest, Sha256};
        let host = host.trim().to_ascii_lowercase();
        format!(
            "ssh_first_key.{}",
            hex::encode(Sha256::digest(format!("{host}:{port}").as_bytes()))
        )
    }
    pub fn remembered_host_key(&self, host: &str, port: u16) -> Result<Option<String>> {
        Ok(self
            .db
            .query_row(
                "SELECT value FROM app_settings WHERE key=?",
                [Self::host_key_setting(host, port)],
                |r| r.get(0),
            )
            .optional()?)
    }
    /// Remembers the first key only; an existing one is never replaced here.
    pub fn remember_host_key(&self, host: &str, port: u16, fingerprint: &str) -> Result<()> {
        ensure!(
            fingerprint.starts_with("SHA256:") && fingerprint.len() <= 64,
            "invalid host key fingerprint"
        );
        self.db.execute(
            "INSERT OR IGNORE INTO app_settings(key,value) VALUES(?,?)",
            params![Self::host_key_setting(host, port), fingerprint],
        )?;
        Ok(())
    }
    pub fn forget_host_key(&self, host: &str, port: u16) -> Result<bool> {
        Ok(self.db.execute(
            "DELETE FROM app_settings WHERE key=?",
            [Self::host_key_setting(host, port)],
        )? > 0)
    }

    // --- UI preferences (Phase 8 backend) ---
    //
    // Stored in app_settings under `pref.<key>` as JSON. Only allowlisted
    // keys with validated values can be written; reads always return the
    // full object with defaults filled in, so the UI has a stable shape.

    /// All preferences as a JSON object:
    /// `{theme, sidebar, connectionLog, closePolicy, shortcutsEnabled}`.
    pub fn prefs(&self) -> Result<Value> {
        let mut out = serde_json::json!({
            "theme": "system",
            "sidebar": "expanded",
            "connectionLog": "shown",
            // Preserves the historical close=disconnect behaviour by default.
            "closePolicy": "disconnect",
            "shortcutsEnabled": true,
            // Change to a backup server when the chosen one stays down.
            "failoverEnabled": false,
            "autostartEnabled": false,
            // 0 = unlimited attempts / automatic delays.
            "reconnectMaxAttempts": 0,
            "reconnectIntervalMs": 0,
            "reconnectMaxDelayMs": 0,
            // With full-device mode: "block" keeps traffic stopped.
            "afterRetryLimit": "release",
        });
        let mut stmt = self
            .db
            .prepare("SELECT key,value FROM app_settings WHERE key LIKE 'pref.%'")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        for row in rows {
            let (key, raw) = row?;
            if let Some(name) = key.strip_prefix("pref.")
                && out.get(name).is_some()
                && let Ok(value) = serde_json::from_str::<Value>(&raw)
                && validate_pref(name, &value).is_ok()
            {
                out[name] = value;
            }
        }
        Ok(out)
    }
    /// Validate and store one preference; returns the full preferences object.
    pub fn set_pref(&mut self, key: &str, value: &Value) -> Result<Value> {
        validate_pref(key, value)?;
        self.db.execute(
            "INSERT INTO app_settings(key,value) VALUES(?,?) \
             ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            params![format!("pref.{key}"), value.to_string()],
        )?;
        self.prefs()
    }
    /// Saves the reconnect settings together, or none of them.
    pub fn set_reconnect_prefs(&mut self, values: [(&str, u32); 3]) -> Result<Value> {
        let values = values.map(|(key, value)| (key, Value::from(value)));
        for (key, value) in &values {
            validate_pref(key, value)?;
        }
        let transaction = self.db.transaction()?;
        for (key, value) in &values {
            transaction.execute(
                "INSERT INTO app_settings(key,value) VALUES(?,?) \
                 ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                params![format!("pref.{key}"), value.to_string()],
            )?;
        }
        transaction.commit()?;
        self.prefs()
    }
}

/// Preference allowlist and value validation.
fn validate_pref(key: &str, value: &Value) -> Result<()> {
    let allowed: &[&str] = match key {
        "theme" => &["light", "dark", "system"],
        "sidebar" => &["expanded", "collapsed"],
        "connectionLog" => &["shown", "hidden"],
        "afterRetryLimit" => &["release", "block"],
        "closePolicy" => &["disconnect", "minimize", "ask"],
        "shortcutsEnabled" | "failoverEnabled" | "autostartEnabled" => {
            ensure!(value.is_boolean(), "{key} must be a boolean");
            return Ok(());
        }
        "reconnectMaxAttempts" => {
            ensure!(
                value.as_u64().is_some_and(|n| n <= 1000),
                "{key} must be 0 (unlimited) to 1000"
            );
            return Ok(());
        }
        "reconnectIntervalMs" => {
            ensure!(
                value
                    .as_u64()
                    .is_some_and(|n| n == 0 || (500..=600_000).contains(&n)),
                "{key} must be 0 (automatic) or 500 to 600000"
            );
            return Ok(());
        }
        "reconnectMaxDelayMs" => {
            ensure!(
                value
                    .as_u64()
                    .is_some_and(|n| n == 0 || (2000..=600_000).contains(&n)),
                "{key} must be 0 (automatic) or 2000 to 600000"
            );
            return Ok(());
        }
        _ => anyhow::bail!("unknown preference key"),
    };
    ensure!(
        value.as_str().is_some_and(|v| allowed.contains(&v)),
        "invalid value for preference {key} (expected one of: {})",
        allowed.join(", ")
    );
    Ok(())
}

pub use super::cryptography::{decrypt, derive, encrypt, random};
pub use crate::features::profiles::{Profile, credentials_removed};
// Re-exported for tests and callers constructing explicit key providers.
pub use super::cryptography::{
    InMemoryKeyProvider, KeyProvider as ProfileKeyProvider, NoKeyProvider,
};
