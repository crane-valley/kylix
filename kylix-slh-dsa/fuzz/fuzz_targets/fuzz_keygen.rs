#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;

use kylix_core::Signer;
use kylix_slh_dsa::SlhDsaShake128f;

/// A deterministic RNG seeded from fuzzer input.
struct FuzzRng {
    seed: [u8; 32],
    counter: u64,
}

impl FuzzRng {
    fn new(seed: &[u8]) -> Self {
        let mut s = [0u8; 32];
        let len = seed.len().min(32);
        s[..len].copy_from_slice(&seed[..len]);
        Self {
            seed: s,
            counter: 0,
        }
    }

    fn next_bytes(&mut self, dest: &mut [u8]) {
        use shake::{
            digest::{ExtendableOutput, Update, XofReader},
            Shake256,
        };

        let mut hasher = Shake256::default();
        hasher.update(&self.seed);
        hasher.update(&self.counter.to_le_bytes());
        self.counter += 1;

        let mut reader = hasher.finalize_xof();
        reader.read(dest);
    }
}

impl rand_core::TryRng for FuzzRng {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        rand_core::utils::next_word_via_fill(self)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        rand_core::utils::next_word_via_fill(self)
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        self.next_bytes(dest);
        Ok(())
    }
}

impl rand_core::TryCryptoRng for FuzzRng {}

#[derive(Debug, Arbitrary)]
struct KeygenInput {
    seed: Vec<u8>,
}

fuzz_target!(|input: KeygenInput| {
    if input.seed.is_empty() {
        return;
    }

    let mut rng = FuzzRng::new(&input.seed);

    // Key generation should never panic
    let result = SlhDsaShake128f::keygen(&mut rng);
    assert!(result.is_ok(), "keygen should always succeed");

    let (sk, pk) = result.unwrap();

    // Keys should have correct sizes
    assert_eq!(sk.as_bytes().len(), SlhDsaShake128f::SIGNING_KEY_SIZE);
    assert_eq!(pk.as_bytes().len(), SlhDsaShake128f::VERIFICATION_KEY_SIZE);
});
