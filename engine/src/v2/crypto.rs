use aes_gcm::{Aes256Gcm, Nonce};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use anyhow::{Result, anyhow};
use rand::rngs::OsRng;
use rand::RngCore;

/// =======================
/// STRUCT (used in v1)
/// =======================

pub struct AesEncrypted {
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
}

/// =======================
/// BASIC AES (v1)
/// =======================

pub fn aes_encrypt(
    key: &[u8; 32],
    data: &[u8],
) -> Result<AesEncrypted> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| anyhow!("Invalid AES-256 key"))?;

    // Generate cryptographically secure random nonce
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);

    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce), data)
        .map_err(|e| anyhow!("AES-GCM encryption failed: {:?}", e))?;

    Ok(AesEncrypted { nonce, ciphertext })
}

pub fn aes_decrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| anyhow!("Invalid AES-256 key"))?;

    let plaintext = cipher
        .decrypt(Nonce::from_slice(nonce), ciphertext)
        .map_err(|e| anyhow!("AES-GCM authentication failed: {:?}", e))?;

    Ok(plaintext)
}

/// =======================
/// AES WITH AAD (v2)
/// =======================

pub fn encrypt_aad(
    key: &[u8; 32],
    nonce: &[u8; 12],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| anyhow!("Invalid AES-256 key"))?;

    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|e| anyhow!("AES-GCM (AAD) encryption failed: {:?}", e))?;

    Ok(ciphertext)
}

pub fn decrypt_aad(
    key: &[u8; 32],
    nonce: &[u8; 12],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| anyhow!("Invalid AES-256 key"))?;

    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|e| anyhow!("AES-GCM (AAD) authentication failed: {:?}", e))?;

    Ok(plaintext)
}