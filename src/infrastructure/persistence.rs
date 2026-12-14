//! Local SQLite profile repository. Profile arguments are stored as readable JSON.

use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OptionalExtension, params};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
};
pub struct Store {
    db: Connection,
    session: HashMap<i64, Vec<String>>,
    account: String,
    legacy_mode: String,
}
impl Store {
    pub fn default_path() -> Result<PathBuf> {
        Ok(dirs::config_dir()
            .context("no user config directory")?
            .join("TunnelNestRust/profiles.sqlite3"))
    }
    pub fn open(path: &Path) -> Result<Self> {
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
        let mode = db
            .query_row("SELECT mode FROM vault_metadata WHERE id=1", [], |r| {
                r.get::<_, String>(0)
            })
            .optional()?
            .unwrap_or_default();
        use sha2::{Digest, Sha256};
        let account = hex::encode(Sha256::digest(path.to_string_lossy().as_bytes()));
        let legacy_mode = mode;
        Ok(Self {
            db,
            session: HashMap::new(),
            account,
            legacy_mode,
        })
    }
    pub fn open_password(path: &Path) -> Result<Self> {
        Self::open(path)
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
        let mut stmt=self.db.prepare("SELECT id,name,mode,args,updated_at,session_only,args_encrypted FROM profiles ORDER BY name COLLATE NOCASE")?;
        let rows = stmt.query_map([], |r| {
            Ok((
                Profile {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    mode: r.get(2)?,
                    updated_at: r.get(4)?,
                    session_only: r.get(5)?,
                    schema_version: 1,
                    ..Default::default()
                },
                r.get::<_, String>(3)?,
                r.get::<_, bool>(6)?,
            ))
        })?;
        let mut out = vec![];
        for row in rows {
            let (mut p, raw, encrypted) = row?;
            if encrypted {
                p.locked = true;
            } else {
                p.args = serde_json::from_str(&raw)?;
                if p.session_only {
                    if let Some(args) = self.session.get(&p.id) {
                        p.args = args.clone();
                    } else {
                        p.needs_credentials = true;
                    }
                }
            }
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
        let args = if p.session_only {
            credentials_removed(&p.args)
        } else {
            p.args.clone()
        };
        let raw = serde_json::to_string(&args)?;
        p.updated_at = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        p.schema_version = 1;
        p.locked = false;
        p.needs_credentials = false;
        if p.id > 0 {
            ensure!(self.db.execute("UPDATE profiles SET name=?,mode=?,args=?,updated_at=?,session_only=?,args_encrypted=0 WHERE id=?",params![p.name,p.mode,raw,p.updated_at,p.session_only,p.id])?==1,"profile not found");
        } else {
            self.db.execute(
                "INSERT INTO profiles(name,mode,args,updated_at,session_only,args_encrypted) VALUES(?,?,?,?,?,0)",
                params![p.name, p.mode, raw, p.updated_at, p.session_only],
            )?;
            p.id = self.db.last_insert_rowid();
        }
        if p.session_only {
            self.session.insert(p.id, p.args.clone());
        } else {
            self.session.remove(&p.id);
        }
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
        self.session.remove(&id);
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
                 WHERE s.key='last_profile_id' AND p.args_encrypted=0",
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
                "SELECT COUNT(*) FROM profiles WHERE id=? AND args_encrypted=0",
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
}

pub use super::cryptography::{decrypt, derive, encrypt, random};
pub use crate::features::profiles::{Profile, credentials_removed};
