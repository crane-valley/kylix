#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;

use kylix_ml_dsa::sign::{ml_dsa_keygen, ml_dsa_sign};

#[derive(Debug, Arbitrary)]
struct SignInput {
    seed: [u8; 32],
    rnd: [u8; 32],
    message: Vec<u8>,
    variant: u8,
}

fuzz_target!(|input: SignInput| {
    if input.message.len() > 10000 {
        return;
    }

    match input.variant % 3 {
        0 => {
            use kylix_ml_dsa::params::ml_dsa_44::*;

            let (sk, _pk) = ml_dsa_keygen::<K, L, ETA>(&input.seed);
            let sig = ml_dsa_sign::<K, L, ETA, BETA, GAMMA1, GAMMA2, TAU, OMEGA, C_TILDE_BYTES>(
                &sk,
                &input.message,
                &input.rnd,
            );

            if let Some(sig) = sig {
                assert_eq!(sig.len(), SIG_BYTES, "ML-DSA-44 signature size mismatch");

                let sig2 = ml_dsa_sign::<K, L, ETA, BETA, GAMMA1, GAMMA2, TAU, OMEGA, C_TILDE_BYTES>(
                    &sk,
                    &input.message,
                    &input.rnd,
                );
                assert_eq!(
                    Some(sig),
                    sig2,
                    "Sign should be deterministic with same rnd"
                );
            }
        }
        1 => {
            use kylix_ml_dsa::params::ml_dsa_65::*;

            let (sk, _pk) = ml_dsa_keygen::<K, L, ETA>(&input.seed);
            let sig = ml_dsa_sign::<K, L, ETA, BETA, GAMMA1, GAMMA2, TAU, OMEGA, C_TILDE_BYTES>(
                &sk,
                &input.message,
                &input.rnd,
            );

            if let Some(sig) = sig {
                assert_eq!(sig.len(), SIG_BYTES, "ML-DSA-65 signature size mismatch");

                let sig2 = ml_dsa_sign::<K, L, ETA, BETA, GAMMA1, GAMMA2, TAU, OMEGA, C_TILDE_BYTES>(
                    &sk,
                    &input.message,
                    &input.rnd,
                );
                assert_eq!(
                    Some(sig),
                    sig2,
                    "Sign should be deterministic with same rnd"
                );
            }
        }
        _ => {
            use kylix_ml_dsa::params::ml_dsa_87::*;

            let (sk, _pk) = ml_dsa_keygen::<K, L, ETA>(&input.seed);
            let sig = ml_dsa_sign::<K, L, ETA, BETA, GAMMA1, GAMMA2, TAU, OMEGA, C_TILDE_BYTES>(
                &sk,
                &input.message,
                &input.rnd,
            );

            if let Some(sig) = sig {
                assert_eq!(sig.len(), SIG_BYTES, "ML-DSA-87 signature size mismatch");

                let sig2 = ml_dsa_sign::<K, L, ETA, BETA, GAMMA1, GAMMA2, TAU, OMEGA, C_TILDE_BYTES>(
                    &sk,
                    &input.message,
                    &input.rnd,
                );
                assert_eq!(
                    Some(sig),
                    sig2,
                    "Sign should be deterministic with same rnd"
                );
            }
        }
    }
});
