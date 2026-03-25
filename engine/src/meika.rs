use zeroize::Zeroize;

/// Meika-256 reversible transformation core
///
/// This is NOT a standalone cipher.
/// It is a diffusion layer applied before AEAD (AES-GCM).
pub struct Meika256 {
    key: [u8; 32],
}

impl Meika256 {
    /// Create a new Meika256 instance with a 256-bit key
    pub fn new(key: [u8; 32]) -> Self {
        Self { key }
    }

    /// Apply forward Meika transformation
    pub fn transform_forward(&self, data: &mut [u8]) {
        for round in 0..32 {
            self.round_forward(data, round);
        }
    }

    /// Apply inverse Meika transformation
    pub fn transform_inverse(&self, data: &mut [u8]) {
        for round in (0..32).rev() {
            self.round_inverse(data, round);
        }
    }

    /// One forward round
    fn round_forward(&self, data: &mut [u8], round: usize) {
        let key_len = self.key.len();
        let k = self.key[round % key_len];

        for i in 0..data.len() {
            let idx = (i + round) % key_len;

            data[i] = data[i].wrapping_add(k);
            data[i] ^= self.key[idx];
            data[i] = data[i].rotate_left(3);
        }

        // Lightweight diffusion (faster than reverse)
        data.rotate_left(1);
    }

    /// One inverse round
    fn round_inverse(&self, data: &mut [u8], round: usize) {
        let key_len = self.key.len();
        let k = self.key[round % key_len];

        // Reverse diffusion
        data.rotate_right(1);

        for i in 0..data.len() {
            let idx = (i + round) % key_len;

            data[i] = data[i].rotate_right(3);
            data[i] ^= self.key[idx];
            data[i] = data[i].wrapping_sub(k);
        }
    }
}

/// Ensure key material is wiped when dropped
impl Drop for Meika256 {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}