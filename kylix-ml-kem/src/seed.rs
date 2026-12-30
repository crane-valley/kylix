use rand_core::CryptoRng;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// The secret key generation seed `d || z` (FIPS 203 Algorithm 16), wiped on drop.
///
/// It cannot be recovered from an expanded decapsulation key.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Seed {
    bytes: [u8; 64],
}

impl Seed {
    /// Generate a seed, drawing the same bytes as `Kem::keygen`.
    pub fn generate(rng: &mut impl CryptoRng) -> Self {
        let mut seed = Self { bytes: [0u8; 64] };
        let (d, z) = seed.bytes.split_at_mut(32);
        rng.fill_bytes(d);
        rng.fill_bytes(z);
        seed
    }

    #[allow(clippy::expect_used)] // both halves of a 64-byte array
    pub(crate) fn halves(&self) -> (&[u8; 32], &[u8; 32]) {
        let (d, z) = (self.bytes.first_chunk(), self.bytes.last_chunk());
        d.zip(z).expect("infallible: the seed is 64 bytes")
    }
}

kylix_core::impl_fixed_bytes!(
    for Seed,
    size: 64,
    error: InvalidKeyLength,
    as_bytes: &[u8]
);
