#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;

use kylix_ml_dsa::sign::ml_dsa_keygen;

#[derive(Debug, Arbitrary)]
struct KeyGenInput {
    seed: [u8; 32],
    variant: u8,
}

fuzz_target!(|input: KeyGenInput| {
    match input.variant % 3 {
        0 => {
            use kylix_ml_dsa::params::ml_dsa_44::*;
            let (sk, pk) = ml_dsa_keygen::<K, L, ETA>(&input.seed);
            let (sk2, pk2) = ml_dsa_keygen::<K, L, ETA>(&input.seed);
            assert_eq!(sk, sk2, "KeyGen should be deterministic");
            assert_eq!(pk, pk2, "KeyGen should be deterministic");
            assert_eq!(pk.len(), PK_BYTES, "ML-DSA-44 pk size mismatch");
            assert_eq!(sk.len(), SK_BYTES, "ML-DSA-44 sk size mismatch");
        }
        1 => {
            use kylix_ml_dsa::params::ml_dsa_65::*;
            let (sk, pk) = ml_dsa_keygen::<K, L, ETA>(&input.seed);
            let (sk2, pk2) = ml_dsa_keygen::<K, L, ETA>(&input.seed);
            assert_eq!(sk, sk2, "KeyGen should be deterministic");
            assert_eq!(pk, pk2, "KeyGen should be deterministic");
            assert_eq!(pk.len(), PK_BYTES, "ML-DSA-65 pk size mismatch");
            assert_eq!(sk.len(), SK_BYTES, "ML-DSA-65 sk size mismatch");
        }
        _ => {
            use kylix_ml_dsa::params::ml_dsa_87::*;
            let (sk, pk) = ml_dsa_keygen::<K, L, ETA>(&input.seed);
            let (sk2, pk2) = ml_dsa_keygen::<K, L, ETA>(&input.seed);
            assert_eq!(sk, sk2, "KeyGen should be deterministic");
            assert_eq!(pk, pk2, "KeyGen should be deterministic");
            assert_eq!(pk.len(), PK_BYTES, "ML-DSA-87 pk size mismatch");
            assert_eq!(sk.len(), SK_BYTES, "ML-DSA-87 sk size mismatch");
        }
    }
});
