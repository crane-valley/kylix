use rand_core::CryptoRng;
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Seed {
    pub(crate) bytes: [u8; 32],
}

impl Seed {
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
