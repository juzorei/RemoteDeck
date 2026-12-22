use anyhow::{anyhow, Context, Result};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::rngs::OsRng;
use rand::RngCore;

pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 24;
pub const KEY_LEN: usize = 32;

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    OsRng.fill_bytes(&mut bytes);
    bytes
}

pub fn b64_encode(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

pub fn b64_decode(value: &str) -> Result<Vec<u8>> {
    STANDARD.decode(value).context("invalid base64")
}

pub fn derive_key(password: &str, salt: &[u8]) -> Result<[u8; KEY_LEN]> {
    if salt.len() < 8 {
        return Err(anyhow!("salt must be at least 8 bytes"));
    }
    let params = Params::new(19 * 1024, 2, 1, Some(KEY_LEN))
        .map_err(|err| anyhow!("invalid argon2 params: {err}"))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0u8; KEY_LEN];
    argon
        .hash_password_into(password.as_bytes(), salt, &mut key)
        .map_err(|err| anyhow!("argon2 failed: {err}"))?;
    Ok(key)
}

pub fn encrypt(key: &[u8; KEY_LEN], plaintext: &str) -> Result<(String, String)> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let nonce_bytes = random_bytes::<NONCE_LEN>();
    let nonce = XNonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(nonce, plaintext.as_bytes())
        .map_err(|_| anyhow!("encryption failed"))?;
    Ok((b64_encode(&nonce_bytes), b64_encode(&ciphertext)))
}

pub fn decrypt(key: &[u8; KEY_LEN], nonce_b64: &str, ciphertext_b64: &str) -> Result<String> {
    let nonce_bytes = b64_decode(nonce_b64).context("invalid nonce")?;
    if nonce_bytes.len() != NONCE_LEN {
        return Err(anyhow!("invalid nonce length"));
    }
    let ciphertext = b64_decode(ciphertext_b64).context("invalid ciphertext")?;
    let cipher = XChaCha20Poly1305::new(key.into());
    let nonce = XNonce::from_slice(&nonce_bytes);
    let plaintext = cipher
        .decrypt(nonce, ciphertext.as_slice())
        .map_err(|_| anyhow!("failed to decrypt password (wrong master password?)"))?;
    String::from_utf8(plaintext).context("decrypted password is not UTF-8")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let salt = random_bytes::<SALT_LEN>();
        let key = derive_key("master", &salt).unwrap();
        let (nonce, ciphertext) = encrypt(&key, "secret").unwrap();
        assert_ne!(ciphertext, "secret");
        assert_eq!(decrypt(&key, &nonce, &ciphertext).unwrap(), "secret");
    }

    #[test]
    fn wrong_key_fails() {
        let salt = random_bytes::<SALT_LEN>();
        let key = derive_key("master", &salt).unwrap();
        let wrong = derive_key("other", &salt).unwrap();
        let (nonce, ciphertext) = encrypt(&key, "secret").unwrap();
        assert!(decrypt(&wrong, &nonce, &ciphertext).is_err());
    }
}
