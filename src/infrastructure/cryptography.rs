//! Password-protected profile sharing primitives.
//!
//! Local profile storage is plain text; these functions protect only explicit
//! password-encrypted exports and imports.

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use anyhow::{Result, ensure};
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
