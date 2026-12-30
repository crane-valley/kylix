use rand_core::CryptoRng;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// The secret 32-byte key generation seed (FIPS 204 Algorithm 6), wiped on drop.
///
/// It cannot be recovered from an expanded signing key.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Seed {
    pub(crate) bytes: [u8; 32],
}

impl Seed {
    /// Generate a seed, drawing the same bytes as `Signer::keygen`.
    pub fn generate(rng: &mut impl CryptoRng) -> Self {
        let mut seed = Self { bytes: [0u8; 32] };
        rng.fill_bytes(&mut seed.bytes);
        seed
    }
}

kylix_core::impl_fixed_bytes!(
    for Seed,
    size: 32,
    error: InvalidKeyLength,
    as_bytes: &[u8]
);
