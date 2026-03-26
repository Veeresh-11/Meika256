use argon2::{Argon2, Params};
use hkdf::Hkdf;
use sha3::Sha3_256;
use anyhow::{Result, anyhow, ensure};
use zeroize::Zeroize;
use rand::RngCore;

/// Struct holding derived sub-keys
pub struct DerivedKeys {
    //pub meika_key: [u8; 32],
    pub aes_key: [u8; 32],
}

/// Generate a cryptographically secure random salt (16 bytes)
pub fn generate_salt() -> [u8; 16] {
    let mut salt = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut salt);
    salt
}

/// Derive independent keys for Meika transform and AES-GCM
pub fn derive_keys(password: &str, salt: &[u8]) -> Result<DerivedKeys> {
    // Basic validation (important for safety)
    ensure!(!password.is_empty(), "Password must not be empty");
    ensure!(salt.len() >= 16, "Salt must be at least 16 bytes");

    let mut master = [0u8; 32];

    // Argon2 parameters (balanced for security vs performance)
    let params = Params::new(65_536, 3, 1, Some(32))
        .map_err(|_| anyhow!("Invalid Argon2 parameters"))?;

    let argon = Argon2::new(
        argon2::Algorithm::Argon2id,
        argon2::Version::V0x13,
        params,
    );

    // Derive master key
    argon
        .hash_password_into(password.as_bytes(), salt, &mut master)
       .map_err(|_| anyhow!("Argon2 key derivation failed"))?;

    // HKDF expansion (domain separation)
    let hk = Hkdf::<Sha3_256>::new(None, &master);

    let mut meika_key = [0u8; 32];
    let mut aes_key = [0u8; 32];

    hk.expand(b"MEIKA256:MEIKA_KEY", &mut meika_key)
        .map_err(|_| anyhow!("HKDF expand failed for MEIKA_KEY"))?;

    hk.expand(b"MEIKA256:AES_KEY", &mut aes_key)
        .map_err(|_| anyhow!("HKDF expand failed for AES_KEY"))?;

    // Wipe master key from memory
    master.zeroize();

    Ok(DerivedKeys {
        //meika_key,
        aes_key,
    })
}