#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;

use kylix_ml_dsa::sign::{ml_dsa_keygen, ml_dsa_sign, ml_dsa_verify};

#[derive(Debug, Arbitrary)]
struct RoundtripInput {
    seed: [u8; 32],
    rnd: [u8; 32],
    message: Vec<u8>,
    variant: u8,
}

fuzz_target!(|input: RoundtripInput| {
    if input.message.len() > 10000 {
        return;
    }

    match input.variant % 3 {
        0 => {
            use kylix_ml_dsa::params::ml_dsa_44::*;

            let (sk, pk) = ml_dsa_keygen::<K, L, ETA>(&input.seed);
            let sig = ml_dsa_sign::<K, L, ETA, BETA, GAMMA1, GAMMA2, TAU, OMEGA, C_TILDE_BYTES>(
                &sk,
                &input.message,
                &input.rnd,
            );

            if let Some(sig) = sig {
                let valid = ml_dsa_verify::<K, L, BETA, GAMMA1, GAMMA2, TAU, OMEGA, C_TILDE_BYTES>(
                    &pk,
                    &input.message,
                    &sig,
                );
                assert!(
                    valid,
                    "Roundtrip failed: valid signature rejected for ML-DSA-44"
                );

                let (sk2, pk2) = ml_dsa_keygen::<K, L, ETA>(&input.seed);
                let sig2 = ml_dsa_sign::<K, L, ETA, BETA, GAMMA1, GAMMA2, TAU, OMEGA, C_TILDE_BYTES>(
                    &sk2,
                    &input.message,
                    &input.rnd,
                );

                assert_eq!(sk, sk2, "KeyGen should be deterministic");
                assert_eq!(pk, pk2, "KeyGen should be deterministic");
                assert_eq!(
                    Some(sig.clone()),
                    sig2.clone(),
                    "Sign should be deterministic with same rnd"
                );

                if let Some(ref sig2_inner) = sig2 {
                    let valid2 =
                        ml_dsa_verify::<K, L, BETA, GAMMA1, GAMMA2, TAU, OMEGA, C_TILDE_BYTES>(
                            &pk2,
                            &input.message,
                            sig2_inner,
                        );
                    assert!(valid2, "Verification should be consistent");
                }
            }
        }
        1 => {
            use kylix_ml_dsa::params::ml_dsa_65::*;

            let (sk, pk) = ml_dsa_keygen::<K, L, ETA>(&input.seed);
            let sig = ml_dsa_sign::<K, L, ETA, BETA, GAMMA1, GAMMA2, TAU, OMEGA, C_TILDE_BYTES>(
                &sk,
                &input.message,
                &input.rnd,
            );

            if let Some(sig) = sig {
                let valid = ml_dsa_verify::<K, L, BETA, GAMMA1, GAMMA2, TAU, OMEGA, C_TILDE_BYTES>(
                    &pk,
                    &input.message,
                    &sig,
                );
                assert!(
                    valid,
                    "Roundtrip failed: valid signature rejected for ML-DSA-65"
                );

                let (sk2, pk2) = ml_dsa_keygen::<K, L, ETA>(&input.seed);
                let sig2 = ml_dsa_sign::<K, L, ETA, BETA, GAMMA1, GAMMA2, TAU, OMEGA, C_TILDE_BYTES>(
                    &sk2,
                    &input.message,
                    &input.rnd,
                );

                assert_eq!(sk, sk2, "KeyGen should be deterministic");
                assert_eq!(pk, pk2, "KeyGen should be deterministic");
                assert_eq!(
                    Some(sig.clone()),
                    sig2.clone(),
                    "Sign should be deterministic with same rnd"
                );

                if let Some(ref sig2_inner) = sig2 {
                    let valid2 =
                        ml_dsa_verify::<K, L, BETA, GAMMA1, GAMMA2, TAU, OMEGA, C_TILDE_BYTES>(
                            &pk2,
                            &input.message,
                            sig2_inner,
                        );
                    assert!(valid2, "Verification should be consistent");
                }
            }
        }
        _ => {
            use kylix_ml_dsa::params::ml_dsa_87::*;

            let (sk, pk) = ml_dsa_keygen::<K, L, ETA>(&input.seed);
            let sig = ml_dsa_sign::<K, L, ETA, BETA, GAMMA1, GAMMA2, TAU, OMEGA, C_TILDE_BYTES>(
                &sk,
                &input.message,
                &input.rnd,
            );

            if let Some(sig) = sig {
                let valid = ml_dsa_verify::<K, L, BETA, GAMMA1, GAMMA2, TAU, OMEGA, C_TILDE_BYTES>(
                    &pk,
                    &input.message,
                    &sig,
                );
                assert!(
                    valid,
                    "Roundtrip failed: valid signature rejected for ML-DSA-87"
                );

                let (sk2, pk2) = ml_dsa_keygen::<K, L, ETA>(&input.seed);
                let sig2 = ml_dsa_sign::<K, L, ETA, BETA, GAMMA1, GAMMA2, TAU, OMEGA, C_TILDE_BYTES>(
                    &sk2,
                    &input.message,
                    &input.rnd,
                );

                assert_eq!(sk, sk2, "KeyGen should be deterministic");
                assert_eq!(pk, pk2, "KeyGen should be deterministic");
                assert_eq!(
                    Some(sig.clone()),
                    sig2.clone(),
                    "Sign should be deterministic with same rnd"
                );

                if let Some(ref sig2_inner) = sig2 {
                    let valid2 =
                        ml_dsa_verify::<K, L, BETA, GAMMA1, GAMMA2, TAU, OMEGA, C_TILDE_BYTES>(
                            &pk2,
                            &input.message,
                            sig2_inner,
                        );
                    assert!(valid2, "Verification should be consistent");
                }
            }
        }
    }
});
