#![allow(dead_code)]
use thiserror::Error;

#[derive(Debug, Error)]

pub enum MeikaError {
    #[error("Invalid file format")]
    InvalidFormat,

    #[error("Invalid version")]
    InvalidVersion,

    #[error("Decryption failed")]
    DecryptionFailed,

    #[error("Authentication failed")]
    AuthenticationFailed,

    #[error("Signature verification failed")]
    InvalidSignature,

    #[error("Key derivation failed")]
    KeyDerivation,

    #[error("Invalid input")]
    InvalidInput,

    // 🔥 Added for protocol-level checks (very useful)
    #[error("Invalid magic header")]
    InvalidMagic,

    #[error("Corrupted or truncated data")]
    CorruptedData,
}