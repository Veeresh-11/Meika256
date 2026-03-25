use ed25519_dalek::{SigningKey, VerifyingKey, Signature, Signer, Verifier};

pub fn sign_data(key: &SigningKey, data: &[u8]) -> [u8; 64] {
    key.sign(data).to_bytes()
}

pub fn verify_signature(
    pubkey: &VerifyingKey,
    data: &[u8],
    sig: &[u8; 64],
) -> bool {
    let sig = Signature::from_bytes(sig);
    pubkey.verify(data, &sig).is_ok()
}