use anyhow::{Result, ensure};
use rand::rngs::OsRng;
use rand::RngCore;
use uuid::Uuid;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::keyderivation::{derive_keys, generate_salt};

use super::format::MeikaHeaderV2;
use super::crypto::{encrypt_aad, decrypt_aad};
use super::signature::{sign_data, verify_signature};
use super::constants::{MAGIC, VERSION_V2, FLAG_PASSWORD, FLAG_SIGNED};
use super::utils::read_u32_le;
use super::errors::MeikaError;

use ed25519_dalek::{SigningKey, VerifyingKey};

use base64::{engine::general_purpose, Engine as _};

pub fn encrypt_v2(
    data: &[u8],
    password: &str,
    signing_key: Option<&SigningKey>,
) -> Result<Vec<u8>> {

    let salt = generate_salt();
    let keys = derive_keys(password, &salt)?;

    let header = MeikaHeaderV2 {
        timestamp: SystemTime::now()
            .duration_since(UNIX_EPOCH)?
            .as_secs(),
        nonce_id: Uuid::new_v4().to_string(),
        sender_pubkey: signing_key.map(|k| {
            general_purpose::STANDARD.encode(k.verifying_key().to_bytes())
        }),
        version: "meika-v2".into(),
    };

    let header_bytes = serde_json::to_vec(&header)?;

    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);

    let ciphertext = encrypt_aad(
        &keys.aes_key,
        &nonce,
        data,
        &header_bytes,
    )?;

    let mut signed_data = Vec::new();
    signed_data.extend_from_slice(&header_bytes);
    signed_data.extend_from_slice(&nonce);
    signed_data.extend_from_slice(&ciphertext);

    let signature = signing_key.map(|k| sign_data(k, &signed_data));

    let mut out = Vec::new();
    out.extend_from_slice(MAGIC);
    out.push(VERSION_V2);

    // ✅ FLAG FIX
    let flags = if signing_key.is_some() {
        FLAG_PASSWORD | FLAG_SIGNED
    } else {
        FLAG_PASSWORD
    };
    out.push(flags);

    out.extend_from_slice(&salt);

    out.extend_from_slice(&(header_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(&header_bytes);

    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);

    if let Some(sig) = signature {
        out.extend_from_slice(&sig);
    }

    Ok(out)
}

pub fn decrypt_v2(
    data: &[u8],
    password: &str,
    verifying_key: Option<&VerifyingKey>,
) -> Result<Vec<u8>> {

    ensure!(data.len() >= 30, MeikaError::InvalidInput);

    ensure!(&data[..8] == MAGIC, MeikaError::InvalidMagic);
    ensure!(data[8] == VERSION_V2, MeikaError::InvalidVersion);

    // ✅ FLAG FIX
    let flags = data[9];
    let is_signed = (flags & FLAG_SIGNED) != 0;

    let salt = &data[10..26];

    // ✅ UTILS USED
    let header_len = read_u32_le(&data[26..30])? as usize;

    let header_start = 30;
    let header_end = header_start + header_len;

    ensure!(data.len() > header_end + 12, MeikaError::CorruptedData);

    let header_bytes = &data[header_start..header_end];
    let body_start = header_end;

    let nonce: &[u8; 12] = (&data[body_start..body_start + 12]).try_into()?;

    // ✅ FLAG-BASED SIGNATURE (NOT verifying_key)
    let sig_len = if is_signed { 64 } else { 0 };

    ensure!(data.len() >= body_start + 12 + sig_len, MeikaError::CorruptedData);

    let ciphertext = &data[body_start + 12..data.len() - sig_len];

    // ✅ VERIFY ONLY IF SIGNED
    if is_signed {
        let pubkey = verifying_key.ok_or(MeikaError::InvalidSignature)?;

        let sig: &[u8; 64] = (&data[data.len() - 64..]).try_into()?;

        let mut signed_data = Vec::new();
        signed_data.extend_from_slice(header_bytes);
        signed_data.extend_from_slice(nonce);
        signed_data.extend_from_slice(ciphertext);

        ensure!(
            verify_signature(pubkey, &signed_data, sig),
            MeikaError::InvalidSignature
        );
    }

    let keys = derive_keys(password, salt)?;

    let plaintext = decrypt_aad(
        &keys.aes_key,
        nonce,
        ciphertext,
        header_bytes,
    )?;

    Ok(plaintext)
}