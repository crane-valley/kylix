//! Key type wrapper macros for ML-KEM.
//!
//! This module provides macros to generate the key type wrappers
//! (DecapsulationKey, EncapsulationKey, Ciphertext, SharedSecret)
//! and the whole variant module (marker type, `Kem` impl, tests)
//! for each ML-KEM variant.

/// Generate ML-KEM key types for a specific parameter set.
///
/// Creates DecapsulationKey, EncapsulationKey, Ciphertext, and SharedSecret
/// types with the appropriate sizes and implementations.
macro_rules! define_kem_types {
    (
        dk_size: $dk_size:expr,
        ek_size: $ek_size:expr,
        ct_size: $ct_size:expr,
        ss_size: $ss_size:expr
    ) => {
        /// Decapsulation key (secret key).
        #[derive(Clone)]
        pub struct DecapsulationKey {
            bytes: [u8; $dk_size],
        }

        impl ZeroizeOnDrop for DecapsulationKey {}

        impl Drop for DecapsulationKey {
            fn drop(&mut self) {
                self.zeroize();
            }
        }

        // Slice zeroization uses zeroize's bulk wipe with an optimization
        // barrier instead of a volatile write for every key byte.
        impl Zeroize for DecapsulationKey {
            fn zeroize(&mut self) {
                self.bytes.as_mut_slice().zeroize();
            }
        }

        ::kylix_core::impl_fixed_bytes!(
            for DecapsulationKey,
            size: $dk_size,
            error: InvalidKeyLength,
            as_bytes: &[u8]
        );

        /// Encapsulation key (public key).
        #[derive(Clone)]
        pub struct EncapsulationKey {
            bytes: [u8; $ek_size],
        }

        ::kylix_core::impl_fixed_bytes!(
            for EncapsulationKey,
            size: $ek_size,
            error: InvalidKeyLength,
            as_bytes: &[u8]
        );

        /// Ciphertext.
        #[derive(Clone)]
        pub struct Ciphertext {
            bytes: [u8; $ct_size],
        }

        ::kylix_core::impl_fixed_bytes!(
            for Ciphertext,
            size: $ct_size,
            error: InvalidCiphertextLength,
            as_bytes: &[u8]
        );

        /// Shared secret.
        #[derive(Clone, Zeroize, ZeroizeOnDrop)]
        pub struct SharedSecret {
            bytes: [u8; $ss_size],
        }

        impl AsRef<[u8]> for SharedSecret {
            fn as_ref(&self) -> &[u8] {
                &self.bytes
            }
        }
    };
}

pub(crate) use define_kem_types;

/// Generate a complete ML-KEM variant module for a specific parameter set.
///
/// Emits the key types (via [`define_kem_types`]), the algorithm marker struct,
/// its [`Kem`](kylix_core::Kem) implementation, and the shared variant test set.
/// The invoking module must import its parameter set (`use
/// crate::params::ml_kem_NNN::*;`) before the invocation.
///
/// The `*_size` arguments are the expected sizes asserted by the generated
/// tests; the implementation itself always reads the parameter constants, so a
/// mismatch between the two is a test failure rather than silent drift.
macro_rules! define_ml_kem_variant {
    (
        variant_doc: { $(#[$variant_doc:meta])* },
        variant_name: $variant_name:ident,
        dk_size: $dk_size:expr,
        ek_size: $ek_size:expr,
        ct_size: $ct_size:expr,
        ss_size: $ss_size:expr
    ) => {
        use crate::k_pke::CiphertextMut;
        use crate::kem::prepared::{embedded_ek, PreparedDk, PreparedEk};
        use crate::kem::{ml_kem_decaps_into, ml_kem_keygen_into, CheckedEk};
        use crate::Seed;
        use kylix_core::{Kem, Result};
        use rand_core::CryptoRng;
        use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

        const _: () = assert!(CIPHERTEXT_SIZE == 32 * (K * DU + DV));

        crate::types::define_kem_types! {
            dk_size: DECAPSULATION_KEY_SIZE,
            ek_size: ENCAPSULATION_KEY_SIZE,
            ct_size: CIPHERTEXT_SIZE,
            ss_size: SHARED_SECRET_SIZE
        }

        // Kept out of line, and owning every local that needs a wipe, so that
        // `keygen` can hand its own return slot to this call. Inlined, or with
        // a wiped local alive across the call in `keygen`, the pair lands in a
        // stack temporary that is moved out and left unwiped (seen in release
        // asm, panic=abort and panic=unwind).
        #[inline(never)]
        fn generate_keypair(
            rng: &mut impl CryptoRng,
        ) -> (DecapsulationKey, EncapsulationKey) {
            let mut d = Zeroizing::new([0u8; 32]);
            let mut z = Zeroizing::new([0u8; 32]);
            rng.fill_bytes(&mut *d);
            rng.fill_bytes(&mut *z);

            let mut dk = DecapsulationKey { bytes: [0u8; DECAPSULATION_KEY_SIZE] };
            let mut ek = [0u8; ENCAPSULATION_KEY_SIZE];
            ml_kem_keygen_into::<K, ETA1>(&d, &z, &mut dk.bytes, &mut ek);
            // Copy into the return value so Drop still wipes the local key buffer.
            (
                DecapsulationKey { bytes: dk.bytes },
                EncapsulationKey { bytes: ek },
            )
        }

        // Out of line for the same reason as `generate_keypair`.
        #[inline(never)]
        fn expand_seed(seed: &Seed) -> (DecapsulationKey, EncapsulationKey) {
            let (d, z) = seed.halves();
            let mut dk = DecapsulationKey { bytes: [0u8; DECAPSULATION_KEY_SIZE] };
            let mut ek = [0u8; ENCAPSULATION_KEY_SIZE];
            ml_kem_keygen_into::<K, ETA1>(d, z, &mut dk.bytes, &mut ek);
            (
                DecapsulationKey { bytes: dk.bytes },
                EncapsulationKey { bytes: ek },
            )
        }

        /// A checked public key and its expanded public matrix.
        /// Encapsulation recomputes the public key hash on each call.
        /// Created by [`EncapsulationKey::prepare`].
        pub struct PreparedEncapsulationKey<'a>(PreparedEk<'a, K>);

        /// A checked, borrowed secret key and the public matrix for re-encryption.
        /// Created by [`DecapsulationKey::prepare`].
        pub struct PreparedDecapsulationKey<'a>(PreparedDk<'a, K>);

        impl EncapsulationKey {
            /// Check this key once and expand the public matrix for repeated encapsulations.
            ///
            /// Returns an encoding error for out-of-range coefficients. The matrix
            /// occupies 2, 4.5 or 8 KiB for ML-KEM-512, 768 or 1024, respectively.
            pub fn prepare(&self) -> Result<PreparedEncapsulationKey<'_>> {
                PreparedEk::new(self.as_bytes()).map(PreparedEncapsulationKey)
            }
        }

        impl DecapsulationKey {
            /// Check the embedded public key and hash once for repeated decapsulations.
            ///
            /// Returns an encoding error on a hash mismatch or out-of-range public
            /// coefficients. The original key stays borrowed. Only the public matrix
            /// is expanded (2, 4.5 or 8 KiB for ML-KEM-512, 768 or 1024).
            pub fn prepare(&self) -> Result<PreparedDecapsulationKey<'_>> {
                PreparedDk::new(self.as_bytes()).map(PreparedDecapsulationKey)
            }

            /// Get the embedded encapsulation key after the hash check of FIPS 203
            /// section 7.3 and the modulus check of section 7.2.
            ///
            /// The secret vector and the implicit rejection value `z` are not checked.
            pub fn encapsulation_key(&self) -> Result<EncapsulationKey> {
                embedded_ek::<K>(self.as_bytes()).and_then(EncapsulationKey::from_bytes)
            }
        }

        impl PreparedEncapsulationKey<'_> {
            /// Encapsulate with fresh randomness and the prepared public matrix.
            pub fn encaps(&self, rng: &mut impl CryptoRng) -> Result<(Ciphertext, SharedSecret)> {
                Ok(encapsulate(rng, |m, c, ss| {
                    self.0.encaps_into::<ETA1, ETA2, DU, DV>(m, c, ss);
                }))
            }
        }

        impl PreparedDecapsulationKey<'_> {
            /// Decapsulate a ciphertext with the usual implicit rejection.
            pub fn decaps(&self, ct: &Ciphertext) -> Result<SharedSecret> {
                let mut ss = SharedSecret { bytes: [0u8; SHARED_SECRET_SIZE] };
                self.0.decaps_into::<ETA1, ETA2, DU, DV>(ct.as_bytes(), &mut ss.bytes)?;
                Ok(ss)
            }
        }

        // Returning the pair from an out-of-line helper avoids an additional
        // tuple copy in the MSVC release build. Wipe the local secret independently.
        #[inline(never)]
        fn encapsulate(
            rng: &mut impl CryptoRng,
            operation: impl FnOnce(&[u8; 32], CiphertextMut<'_, K, DU, DV>, &mut [u8; 32]),
        ) -> (Ciphertext, SharedSecret) {
            let mut ct = Ciphertext { bytes: [0u8; CIPHERTEXT_SIZE] };
            let destination = CiphertextMut::split(&mut ct.bytes);
            let mut m = Zeroizing::new([0u8; 32]);
            rng.fill_bytes(m.as_mut());
            let mut ss = Zeroizing::new([0u8; SHARED_SECRET_SIZE]);
            operation(&m, destination, &mut ss);
            (ct, SharedSecret { bytes: *ss })
        }

        $(#[$variant_doc])*
        pub struct $variant_name;

        impl $variant_name {
            /// Expand a seed into its key pair, as `Kem::keygen` does with a fresh one.
            pub fn keygen_from_seed(seed: &Seed) -> (DecapsulationKey, EncapsulationKey) {
                expand_seed(seed)
            }
        }

        impl Kem for $variant_name {
            type DecapsulationKey = DecapsulationKey;
            type EncapsulationKey = EncapsulationKey;
            type Ciphertext = Ciphertext;
            type SharedSecret = SharedSecret;

            const DECAPSULATION_KEY_SIZE: usize = DECAPSULATION_KEY_SIZE;
            const ENCAPSULATION_KEY_SIZE: usize = ENCAPSULATION_KEY_SIZE;
            const CIPHERTEXT_SIZE: usize = CIPHERTEXT_SIZE;
            const SHARED_SECRET_SIZE: usize = SHARED_SECRET_SIZE;

            fn keygen(
                rng: &mut impl CryptoRng,
            ) -> Result<(Self::DecapsulationKey, Self::EncapsulationKey)> {
                Ok(generate_keypair(rng))
            }

            fn encaps(
                ek: &Self::EncapsulationKey,
                rng: &mut impl CryptoRng,
            ) -> Result<(Self::Ciphertext, Self::SharedSecret)> {
                let checked = CheckedEk::<K>::new(ek.as_bytes())?;
                Ok(encapsulate(rng, |m, c, ss| {
                    checked.encaps_into::<ETA1, ETA2, DU, DV>(m, c, ss);
                }))
            }

            fn decaps(
                dk: &Self::DecapsulationKey,
                ct: &Self::Ciphertext,
            ) -> Result<Self::SharedSecret> {
                let mut ss = SharedSecret {
                    bytes: [0u8; SHARED_SECRET_SIZE],
                };
                ml_kem_decaps_into::<K, ETA1, ETA2, DU, DV>(
                    dk.as_bytes(),
                    ct.as_bytes(),
                    &mut ss.bytes,
                )?;
                Ok(ss)
            }
        }

        #[cfg(test)]
        #[allow(clippy::unwrap_used, clippy::expect_used)]
        mod tests {
            use super::*;
            use crate::kem::ml_kem_keygen;
            use kylix_core::Error;

            #[test]
            fn wipe_clears_entire_decapsulation_key() {
                let mut dk = DecapsulationKey { bytes: [0xa5; DECAPSULATION_KEY_SIZE] };
                dk.zeroize();
                assert!(dk.as_bytes().iter().all(|&byte| byte == 0));
            }

            #[test]
            fn test_key_sizes() {
                assert_eq!($variant_name::DECAPSULATION_KEY_SIZE, $dk_size);
                assert_eq!($variant_name::ENCAPSULATION_KEY_SIZE, $ek_size);
                assert_eq!($variant_name::CIPHERTEXT_SIZE, $ct_size);
                assert_eq!($variant_name::SHARED_SECRET_SIZE, $ss_size);
            }

            #[test]
            fn seed_expansion_matches_keygen_and_the_low_level_function() {
                use rand::{rngs::StdRng, SeedableRng};
                let seed = Seed::generate(&mut StdRng::from_seed([9; 32]));
                let (dk, ek) = $variant_name::keygen_from_seed(&seed);
                let (random_dk, random_ek) =
                    $variant_name::keygen(&mut StdRng::from_seed([9; 32])).unwrap();
                assert_eq!(dk.as_bytes(), random_dk.as_bytes());
                assert_eq!(ek.as_bytes(), random_ek.as_bytes());

                let mut bytes = [0x11; 64];
                bytes[32..].fill(0x22);
                let (dk, ek) =
                    $variant_name::keygen_from_seed(&Seed::from_bytes(&bytes).unwrap());
                let (raw_dk, raw_ek) = ml_kem_keygen::<K, ETA1>(&[0x11; 32], &[0x22; 32]);
                assert_eq!(dk.as_bytes(), raw_dk);
                assert_eq!(ek.as_bytes(), raw_ek);
                assert_eq!(dk.encapsulation_key().unwrap().as_bytes(), raw_ek);
            }

            #[test]
            fn encapsulation_key_rejects_a_damaged_public_part() {
                let seed = Seed::from_bytes(&[3; 64]).unwrap();
                let hash = DECAPSULATION_KEY_SIZE - 64;
                for offset in [hash - 1, hash] {
                    let (mut dk, _) = $variant_name::keygen_from_seed(&seed);
                    dk.bytes[offset] ^= 1;
                    assert!(matches!(dk.encapsulation_key(), Err(Error::EncodingError)));
                }
            }

            #[test]
            fn test_encapsulation_key_from_bytes() {
                let bytes = [0u8; ENCAPSULATION_KEY_SIZE];
                let ek = EncapsulationKey::from_bytes(&bytes).unwrap();
                assert_eq!(ek.as_bytes(), &bytes);
            }

            #[test]
            fn test_encapsulation_key_invalid_length() {
                let bytes = [0u8; 100];
                let result = EncapsulationKey::from_bytes(&bytes);
                assert!(matches!(result, Err(Error::InvalidKeyLength { .. })));
            }

            #[test]
            fn test_roundtrip() {
                use rand::rng;

                let (dk, ek) = $variant_name::keygen(&mut rng()).unwrap();
                let (ct, ss_sender) = $variant_name::encaps(&ek, &mut rng()).unwrap();
                let ss_receiver = $variant_name::decaps(&dk, &ct).unwrap();

                assert_eq!(ss_sender.as_ref(), ss_receiver.as_ref());
            }

            #[test]
            fn prepared_keys_match_repeated_one_shot_operations() {
                use crate::kem::{ml_kem_decaps, ml_kem_encaps};
                use rand::{rngs::StdRng, Rng, SeedableRng};
                let mut rng = StdRng::from_seed([42; 32]);
                let (dk, ek) = $variant_name::keygen(&mut rng).unwrap();
                let sender = ek.prepare().unwrap();
                let receiver = dk.prepare().unwrap();
                let mut rng = StdRng::from_seed([7; 32]);
                let mut reference = StdRng::from_seed([7; 32]);

                let mut low_level = StdRng::from_seed([7; 32]);
                let boundary = 32 * K * DU;
                for i in [0, CIPHERTEXT_SIZE / 2, boundary - 1, boundary, CIPHERTEXT_SIZE - 1] {
                    let mut m = [0; 32];
                    low_level.fill_bytes(&mut m);
                    let (raw, raw_secret) =
                        ml_kem_encaps::<K, ETA1, ETA2, DU, DV>(ek.as_bytes(), &m).unwrap();
                    let (expected, secret) = $variant_name::encaps(&ek, &mut reference).unwrap();
                    assert_eq!(expected.as_bytes(), raw);
                    assert_eq!(secret.as_ref(), raw_secret);
                    let (mut ct, sent) = sender.encaps(&mut rng).unwrap();
                    assert_eq!(ct.as_bytes(), expected.as_bytes());
                    assert_eq!(sent.as_ref(), secret.as_ref());
                    assert_eq!(receiver.decaps(&ct).unwrap().as_ref(), secret.as_ref());

                    ct.bytes[i] ^= 1;
                    let rejected = $variant_name::decaps(&dk, &ct).unwrap();
                    let raw_rejected =
                        ml_kem_decaps::<K, ETA1, ETA2, DU, DV>(dk.as_bytes(), ct.as_bytes()).unwrap();
                    let z = dk.as_bytes().last_chunk::<32>().unwrap();
                    let mut fallback = [0; 32];
                    crate::hash::hash_j(z, ct.as_bytes(), &mut fallback);
                    assert_ne!(rejected.as_ref(), secret.as_ref());
                    assert_eq!(rejected.as_ref(), fallback);
                    assert_eq!(raw_rejected, fallback);
                    assert_eq!(receiver.decaps(&ct).unwrap().as_ref(), fallback);
                }
            }

            #[test]
            fn prepare_checks_embedded_coefficients_even_with_a_matching_hash() {
                let (mut dk, _) = $variant_name::keygen(&mut rand::rng()).unwrap();
                let (_, rest) = dk.bytes.split_at_mut(K * 384);
                let (ek, tail) = rest.split_at_mut(ENCAPSULATION_KEY_SIZE);
                ek[0] = 0xff;
                ek[1] |= 0x0f;
                tail[..32].copy_from_slice(&crate::hash::hash_h(ek));
                assert!(matches!(dk.prepare(), Err(Error::EncodingError)));
                assert!(matches!(dk.encapsulation_key(), Err(Error::EncodingError)));
            }

            #[test]
            fn test_implicit_rejection() {
                use rand::rng;

                let (dk, ek) = $variant_name::keygen(&mut rng()).unwrap();
                let (ct, ss_sender) = $variant_name::encaps(&ek, &mut rng()).unwrap();

                // Corrupt ciphertext
                let mut ct_bytes = ct.as_bytes().to_vec();
                ct_bytes[0] ^= 0xFF;
                let ct_bad = Ciphertext::from_bytes(&ct_bytes).unwrap();

                // Decaps should succeed but return different key
                let ss_bad = $variant_name::decaps(&dk, &ct_bad).unwrap();
                assert_ne!(ss_sender.as_ref(), ss_bad.as_ref());
            }

            #[test]
            fn invalid_encapsulation_key_does_not_consume_randomness() {
                use rand::{rngs::StdRng, Rng, SeedableRng};
                let mut actual = StdRng::from_seed([7; 32]);
                let mut expected = StdRng::from_seed([7; 32]);
                let ek = EncapsulationKey::from_bytes(&[0xff; ENCAPSULATION_KEY_SIZE]).unwrap();
                assert!(matches!(
                    $variant_name::encaps(&ek, &mut actual),
                    Err(Error::EncodingError)
                ));
                assert_eq!(actual.next_u64(), expected.next_u64());
            }

            #[test]
            fn test_encaps_rejects_out_of_range_ek_coefficient() {
                use crate::params::common::{N, Q};
                use rand::rng;

                fn set_coeff(ek: &mut [u8], i: usize, v: u16) {
                    let b = &mut ek[3 * (i / 2)..3 * (i / 2) + 3];
                    if i % 2 == 0 {
                        b[0] = v as u8;
                        b[1] = (b[1] & 0xF0) | (v >> 8) as u8;
                    } else {
                        b[1] = (b[1] & 0x0F) | ((v & 0x0F) << 4) as u8;
                        b[2] = (v >> 4) as u8;
                    }
                }

                let (_, ek_bytes) = ml_kem_keygen::<K, ETA1>(&[0x42; 32], &[0x43; 32]);
                let ek = EncapsulationKey::from_bytes(&ek_bytes).unwrap();
                assert!($variant_name::encaps(&ek, &mut rng()).is_ok());

                let n = K * N;
                for i in [0, n / 2 + 1, (K - 1) * N, n - 1] {
                    let mut edge = ek_bytes.clone();
                    set_coeff(&mut edge, i, Q - 1);
                    let edge = EncapsulationKey::from_bytes(&edge).unwrap();
                    assert!(
                        $variant_name::encaps(&edge, &mut rng()).is_ok(),
                        "coefficient {i} = q - 1 must be accepted"
                    );

                    for v in [Q, 0x0FFF] {
                        let mut bad = ek_bytes.clone();
                        set_coeff(&mut bad, i, v);
                        let bad = EncapsulationKey::from_bytes(&bad).unwrap();
                        assert!(
                            matches!(
                                $variant_name::encaps(&bad, &mut rng()),
                                Err(Error::EncodingError)
                            ),
                            "coefficient {i} = {v} must be rejected"
                        );
                    }
                }
            }
        }
    };
}

pub(crate) use define_ml_kem_variant;
