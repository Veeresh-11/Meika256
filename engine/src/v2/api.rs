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
use super::replay::ReplayStore;
use super::context::IdentityContext;
use super::audit::log_event;
use ed25519_dalek::SigningKey;
use super::keystore::KeyStore;

/// =======================
/// PASSWORD VALIDATION
/// =======================
fn validate_password(password: &str) -> Result<()> {
    ensure!(password.len() >= 12, MeikaError::InvalidInput);

    let has_upper = password.chars().any(|c| c.is_uppercase());
    let has_lower = password.chars().any(|c| c.is_lowercase());
    let has_digit = password.chars().any(|c| c.is_numeric());

    ensure!(has_upper && has_lower && has_digit, MeikaError::InvalidInput);

    Ok(())
}

/// =======================
/// ENCRYPT V2
/// =======================
pub fn encrypt_v2(
    data: &[u8],
    password: &str,
    signing_key: Option<&SigningKey>,
    context: &IdentityContext,
) -> Result<Vec<u8>> {

    validate_password(password)?;

    let salt = generate_salt();
    let keys = derive_keys(password, &salt)?;

    let header = MeikaHeaderV2 {
        timestamp: SystemTime::now()
            .duration_since(UNIX_EPOCH)?
            .as_secs(),
        nonce_id: Uuid::new_v4().to_string(),
        kid: signing_key.map(|_| "default-key".to_string()),
        version: "meika-v2".into(),
    };

    let header_bytes = serde_json::to_vec(&header)?;

    // ✅ AAD = identity context (NOT header)
    let aad = serde_json::to_vec(context)?;

    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);

    let ciphertext = encrypt_aad(
        &keys.aes_key,
        &nonce,
        data,
        &aad,
    )?;

    let mut signed_data = Vec::new();
    signed_data.extend_from_slice(&header_bytes);
    signed_data.extend_from_slice(&nonce);
    signed_data.extend_from_slice(&ciphertext);

    let signature = signing_key.map(|k| sign_data(k, &signed_data));

    let mut out = Vec::new();
    out.extend_from_slice(MAGIC);
    out.push(VERSION_V2);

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

/// =======================
/// DECRYPT V2
/// =======================
pub fn decrypt_v2(
    data: &[u8],
    password: &str,
    keystore:&KeyStore,
    replay_store: &mut ReplayStore,
    context: &IdentityContext,
) -> Result<Vec<u8>> {

    validate_password(password)?;

    ensure!(data.len() >= 30, MeikaError::InvalidInput);
    ensure!(&data[..8] == MAGIC, MeikaError::InvalidMagic);
    ensure!(data[8] == VERSION_V2, MeikaError::InvalidVersion);

    let flags = data[9];
    let is_signed = (flags & FLAG_SIGNED) != 0;

    let salt = &data[10..26];

    let header_len = read_u32_le(&data[26..30])? as usize;

    let header_start = 30;
    let header_end = header_start + header_len;

    ensure!(data.len() > header_end + 12, MeikaError::CorruptedData);

    let header_bytes = &data[header_start..header_end];

    // ✅ Deserialize header
    let header: MeikaHeaderV2 = serde_json::from_slice(header_bytes)?;

    // ✅ REPLAY PROTECTION
    ensure!(
        replay_store.check_and_insert(&header.nonce_id),
        MeikaError::InvalidInput
    );

    let body_start = header_end;

    let nonce: &[u8; 12] =
        (&data[body_start..body_start + 12]).try_into()?;

    let sig_len = if is_signed { 64 } else { 0 };

    ensure!(
        data.len() >= body_start + 12 + sig_len,
        MeikaError::CorruptedData
    );

    let ciphertext = &data[body_start + 12..data.len() - sig_len];

    // ✅ ENFORCE SIGNED MODE (important security fix)
    ensure!(is_signed, MeikaError::InvalidSignature);

    let kid = header.kid.ok_or(MeikaError::InvalidSignature)?;
    let pubkey = keystore.get(&kid).ok_or(MeikaError::InvalidSignature)?;

    let sig: &[u8; 64] =
        (&data[data.len() - 64..]).try_into()?;

    let mut signed_data = Vec::new();
    signed_data.extend_from_slice(header_bytes);
    signed_data.extend_from_slice(nonce);
    signed_data.extend_from_slice(ciphertext);

    ensure!(
        verify_signature(pubkey, &signed_data, sig),
        MeikaError::InvalidSignature
    );

    let keys = derive_keys(password, salt)?;

    let aad = serde_json::to_vec(context)?;

    let plaintext = decrypt_aad(
        &keys.aes_key,
        nonce,
        ciphertext,
        &aad,
    )?;
    
    log_event("decrypt_success", &header.nonce_id);

    Ok(plaintext)
}