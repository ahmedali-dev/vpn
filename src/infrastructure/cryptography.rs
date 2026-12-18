//! Encryption primitives: password-protected profile sharing, and the
//! per-install key that encrypts profile arguments at rest (Phase 1).
//!
//! At-rest scheme: a random 32-byte AES-256-GCM key per install, stored in
//! the OS keyring (service `TunnelNestRust`, account derived from the
//! profile database path with a `-profile-key-v2` suffix so it can never
//! collide with the legacy vault entry that `clear_legacy` deletes).
//! Profile rows encrypted under it carry `args_encrypted=2` and store
//! base64(nonce || ciphertext) with the profile id bound as AAD, so
//! ciphertexts cannot be swapped between rows. When no key can be obtained
//! the store falls back to plaintext rows (`args_encrypted=0`) rather than
//! failing to open or losing data; legacy rows (`args_encrypted=1`) are
//! never touched by this scheme.

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use rand::RngCore;
use zeroize::Zeroizing;

pub fn random<const N: usize>() -> [u8; N] {
    let mut v = [0; N];
    rand::rngs::OsRng.fill_bytes(&mut v);
    v
}
pub fn derive(password: &str, salt: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let mut key = Zeroizing::new([0; 32]);
    scrypt::scrypt(
        password.as_bytes(),
        salt,
        &scrypt::Params::new(15, 8, 1, 32)?,
        key.as_mut(),
    )?;
    Ok(key)
}
pub fn encrypt(key: &[u8], raw: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let nonce = random::<12>();
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| anyhow::anyhow!("invalid key"))?;
    let encrypted = cipher
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: raw, aad })
        .map_err(|_| anyhow::anyhow!("encryption failed"))?;
    Ok([nonce.to_vec(), encrypted].concat())
}
pub fn decrypt(key: &[u8], raw: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    ensure!(raw.len() >= 28, "invalid encrypted data");
    Aes256Gcm::new_from_slice(key)
        .map_err(|_| anyhow::anyhow!("invalid key"))?
        .decrypt(
            Nonce::from_slice(&raw[..12]),
            Payload {
                msg: &raw[12..],
                aad,
            },
        )
        .map_err(|_| anyhow::anyhow!("incorrect password or damaged encrypted data"))
}

/// Source of the per-install at-rest encryption key.
///
/// Implementations must never overwrite an existing key they cannot parse:
/// doing so would orphan every row encrypted under the original. Returning
/// an error (or `Ok(None)`) makes the store stay in plaintext fallback mode.
pub trait KeyProvider: Send {
    /// Return the existing key, creating and persisting a fresh random one
    /// when none exists yet.
    fn get_or_create_key(&mut self) -> Result<Option<Zeroizing<[u8; 32]>>>;
}

/// OS-keyring backed provider (macOS Keychain, Windows Credential Manager,
/// Linux secret service via the `keyring` crate).
pub struct KeyringKeyProvider {
    account: String,
}
impl KeyringKeyProvider {
    /// `account` must be unique per profile database and distinct from the
    /// legacy vault account; callers pass `"<db-hash>-profile-key-v2"`.
    pub fn new(account: String) -> Self {
        Self { account }
    }
}
impl KeyProvider for KeyringKeyProvider {
    fn get_or_create_key(&mut self) -> Result<Option<Zeroizing<[u8; 32]>>> {
        let entry = keyring::Entry::new("TunnelNestRust", &self.account)
            .context("OS keyring unavailable")?;
        match entry.get_password() {
            Ok(encoded) => {
                let raw = STANDARD
                    .decode(encoded.trim())
                    .context("stored profile key is not valid base64; leaving it untouched")?;
                let key: [u8; 32] = raw.try_into().map_err(|_| {
                    anyhow::anyhow!("stored profile key has wrong length; leaving it untouched")
                })?;
                Ok(Some(Zeroizing::new(key)))
            }
            Err(keyring::Error::NoEntry) => {
                let key = random::<32>();
                entry
                    .set_password(&STANDARD.encode(key))
                    .context("could not store profile key in OS keyring")?;
                // Re-read and verify: only encrypt data under a key we have
                // proven we can retrieve again.
                let stored = entry
                    .get_password()
                    .context("could not re-read profile key from OS keyring")?;
                ensure!(
                    STANDARD.decode(stored.trim()).is_ok_and(|v| v == key),
                    "profile key verification failed after storing"
                );
                Ok(Some(Zeroizing::new(key)))
            }
            Err(error) => Err(error).context("OS keyring unavailable"),
        }
    }
}

/// In-memory provider for tests: holds one key, optionally simulating an
/// unavailable keyring.
pub struct InMemoryKeyProvider {
    key: Option<Zeroizing<[u8; 32]>>,
    available: bool,
}
impl InMemoryKeyProvider {
    pub fn new() -> Self {
        Self {
            key: None,
            available: true,
        }
    }
    pub fn with_key(key: [u8; 32]) -> Self {
        Self {
            key: Some(Zeroizing::new(key)),
            available: true,
        }
    }
    /// Simulate a keyring that cannot be reached at all.
    pub fn unavailable() -> Self {
        Self {
            key: None,
            available: false,
        }
    }
}
impl Default for InMemoryKeyProvider {
    fn default() -> Self {
        Self::new()
    }
}
impl KeyProvider for InMemoryKeyProvider {
    fn get_or_create_key(&mut self) -> Result<Option<Zeroizing<[u8; 32]>>> {
        if !self.available {
            anyhow::bail!("keyring unavailable (simulated)");
        }
        if self.key.is_none() {
            self.key = Some(Zeroizing::new(random::<32>()));
        }
        Ok(self.key.as_ref().map(|k| Zeroizing::new(**k)))
    }
}

/// Provider that never yields a key: the store stays in plaintext fallback.
/// Used by tests that need deterministic plaintext storage.
pub struct NoKeyProvider;
impl KeyProvider for NoKeyProvider {
    fn get_or_create_key(&mut self) -> Result<Option<Zeroizing<[u8; 32]>>> {
        Ok(None)
    }
}
