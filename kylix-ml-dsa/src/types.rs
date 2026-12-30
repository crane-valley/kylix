//! Key type wrapper macros for ML-DSA.
//!
//! This module provides macros to generate the key type wrappers
//! (SigningKey, VerificationKey, Signature) and the whole variant
//! module (marker type, `Signer` impl, tests) for each ML-DSA variant.

/// Generate ML-DSA key types for a specific parameter set.
///
/// Creates SigningKey, VerificationKey, and Signature types
/// with the appropriate sizes and implementations.
macro_rules! define_dsa_types {
    (
        sk_size: $sk_size:expr,
        pk_size: $pk_size:expr,
        sig_size: $sig_size:expr,
        K: $K:expr,
        L: $L:expr
    ) => {
        /// Signing key (secret key).
        #[derive(Clone)]
        pub struct SigningKey {
            bytes: [u8; $sk_size],
        }

        impl ZeroizeOnDrop for SigningKey {}

        impl Drop for SigningKey {
            fn drop(&mut self) {
                self.zeroize();
            }
        }

        impl Zeroize for SigningKey {
            fn zeroize(&mut self) {
                // As in ML-KEM, wipe the full key slice with one optimization barrier.
                self.bytes.as_mut_slice().zeroize();
            }
        }

        ::kylix_core::impl_fixed_bytes!(
            for SigningKey,
            size: $sk_size,
            error: InvalidKeyLength,
            as_bytes: &[u8]
        );

        /// Verification key (public key).
        #[derive(Clone)]
        pub struct VerificationKey {
            bytes: [u8; $pk_size],
        }

        impl VerificationKey {
            /// Expand the verification key for fast repeated verification.
            ///
            /// Pre-computes expensive values that would otherwise be recomputed
            /// on every `verify()` call:
            /// - Matrix A expansion from SHAKE128
            /// - t1 * 2^D in NTT domain
            /// - H(pk) hash
            ///
            /// This is faster than regular `verify()` when verifying multiple
            /// signatures with the same public key.
            ///
            /// # Performance
            ///
            /// The speedup applies when verifying more than one signature with the
            /// same key. See BENCHMARKS.md in the Kylix repository for measurements.
            ///
            /// # Example
            ///
            /// ```ignore
            /// // Expand the verification key once
            /// let expanded = pk.expand()?;
            ///
            /// // Verify multiple (message, signature) pairs efficiently
            /// // Replace MlDsa65 with MlDsa44 or MlDsa87 as appropriate
            /// for (message, signature) in messages_and_signatures {
            ///     MlDsa65::verify_expanded(&expanded, message, &signature)?;
            /// }
            /// ```
            pub fn expand(&self) -> Result<ExpandedVerificationKey> {
                expand_verification_key::<$K, $L>(self.as_bytes()).ok_or(Error::EncodingError)
            }
        }

        ::kylix_core::impl_fixed_bytes!(
            for VerificationKey,
            size: $pk_size,
            error: InvalidKeyLength,
            as_bytes: &[u8]
        );

        /// Expanded verification key with pre-computed values for fast repeated verification.
        ///
        /// See [`VerificationKey::expand`] for usage and performance details.
        pub type ExpandedVerificationKey = crate::sign::ExpandedVerificationKey<$K, $L>;

        /// Signature.
        #[derive(Clone)]
        pub struct Signature {
            bytes: [u8; $sig_size],
        }

        ::kylix_core::impl_fixed_bytes!(
            for Signature,
            size: $sig_size,
            error: InvalidSignatureLength,
            as_bytes: &[u8]
        );
    };
}

pub(crate) use define_dsa_types;

/// Generate a complete ML-DSA variant module for a specific parameter set.
///
/// Emits the algorithm marker struct, the key types (via [`define_dsa_types`]),
/// the `Signer` implementation, the inherent `verify_expanded` method, and the
/// shared variant test set. The invoking module must import its parameter set
/// (`use crate::params::ml_dsa_NN::*;`) before the invocation.
///
/// The `*_size` arguments are the expected sizes asserted by the generated
/// tests; the implementation itself always reads the parameter constants, so a
/// mismatch between the two is a test failure rather than silent drift.
macro_rules! define_ml_dsa_variant {
    (
        marker_doc: { $(#[$marker_doc:meta])* },
        variant_name: $variant_name:ident,
        verify_expanded_doc: { $(#[$verify_expanded_doc:meta])* },
        sk_size: $sk_size:expr,
        pk_size: $pk_size:expr,
        sig_size: $sig_size:expr,
        message: $message:expr
    ) => {
        use crate::hash::{hash_pk, MessageHash};
        use crate::Seed;
        use crate::sign::{
            expand_verification_key, ml_dsa_keygen_into, recover_public_key, sign_internal,
            ml_dsa_verify_expanded_with_prefix, ml_dsa_verify_with_prefix,
            parse_and_validate_signature, signing_key_tr, verify_parsed, ParsedSignature,
            PreparedSigning, SigningInput,
        };
        use kylix_core::{Error, Result, Signer};
        use rand_core::CryptoRng;
        use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

        $(#[$marker_doc])*
        pub struct $variant_name;

        // Pure ML-DSA with the empty context, shared by all high-level entry points.
        const PURE_PREFIX: &[u8; 2] = &[0, 0];

        crate::types::define_dsa_types! {
            sk_size: SK_BYTES,
            pk_size: PK_BYTES,
            sig_size: SIG_BYTES,
            K: K,
            L: L
        }

        // Kept out of line, and owning every local that needs a wipe, so that
        // `keygen` can hand its own return slot to this call. Inlined, or with
        // a wiped local alive across the call in `keygen`, the pair lands in a
        // stack temporary that is moved out and left unwiped (seen in release
        // asm, panic=abort and panic=unwind).
        #[inline(never)]
        fn generate_keypair(rng: &mut impl CryptoRng) -> (SigningKey, VerificationKey) {
            let mut xi = Zeroizing::new([0u8; 32]);
            rng.fill_bytes(&mut *xi);

            let mut sk = SigningKey {bytes: [0u8; SK_BYTES]};
            let mut pk = [0u8; PK_BYTES];
            ml_dsa_keygen_into::<K, L, ETA>(&xi, &mut sk.bytes, &mut pk);
            (SigningKey { bytes: sk.bytes }, VerificationKey { bytes: pk })
        }

        // Out of line for the same reason as `generate_keypair`.
        #[inline(never)]
        fn expand_seed(seed: &Seed) -> (SigningKey, VerificationKey) {
            let mut sk = SigningKey { bytes: [0u8; SK_BYTES] };
            let mut pk = [0u8; PK_BYTES];
            ml_dsa_keygen_into::<K, L, ETA>(&seed.bytes, &mut sk.bytes, &mut pk);
            (SigningKey { bytes: sk.bytes }, VerificationKey { bytes: pk })
        }

        /// A borrowed signing key with its public matrix, created by [`SigningKey::prepare`].
        pub struct PreparedSigningKey<'a>(PreparedSigning<'a, K, L, ETA>);

        impl PreparedSigningKey<'_> {
            /// Sign deterministically with the same encoding and errors as [`Signer::sign`].
            pub fn sign(&self, message: &[u8]) -> Result<Signature> {
                self.signing_context().sign(message)
            }

            /// Start a new incremental signature using the prepared matrix.
            pub fn signing_context(&self) -> SigningContext<'_> {
                SigningContext {
                    input: SigningInput::Prepared(&self.0),
                    hash: MessageHash::new(self.0.tr(), PURE_PREFIX),
                }
            }
        }

        /// Incremental pure ML-DSA signing with an empty context.
        ///
        /// The key is borrowed for the entire operation. Dropping the context
        /// abandons signing without producing a signature.
        #[must_use = "call finish after the last chunk to produce a signature"]
        pub struct SigningContext<'a> {
            input: SigningInput<'a, K, L, ETA>,
            hash: MessageHash,
        }

        impl SigningKey {
            /// Recompute the corresponding verification key, at about the cost of keygen.
            ///
            /// # Errors
            /// Returns [`Error::EncodingError`] if the secret vectors, `t0` and `tr` are
            /// not consistent. The signing seed `K` cannot be checked.
            pub fn verification_key(&self) -> Result<VerificationKey> {
                let mut pk = VerificationKey { bytes: [0u8; PK_BYTES] };
                recover_public_key::<K, L, ETA>(self.as_bytes(), &mut pk.bytes)
                    .ok_or(Error::EncodingError)?;
                Ok(pk)
            }

            /// Expand the public matrix once for repeated signing (FIPS 204 §3.6.3).
            ///
            /// Preparation allocates 16, 30 or 56 KiB on the heap for the matrix
            /// in ML-DSA-44, -65 or -87, respectively.
            /// The original key stays borrowed. Secret polynomials and masks are
            /// unpacked or generated afresh for each signature. Preparation does
            /// not validate the contents of an imported signing key.
            ///
            /// # Errors
            /// Returns [`Error::EncodingError`] if the encoded layout has the wrong
            /// length. The fixed-size signing key already enforces this length.
            pub fn prepare(&self) -> Result<PreparedSigningKey<'_>> {
                PreparedSigning::new(self.as_bytes())
                    .map(PreparedSigningKey)
                    .ok_or(Error::EncodingError)
            }

            /// Start signing the same message as [`Signer::sign`], in chunks.
            pub fn signing_context(&self) -> SigningContext<'_> {
                SigningContext {
                    input: SigningInput::Encoded(self.as_bytes()),
                    hash: MessageHash::new(signing_key_tr(&self.bytes), PURE_PREFIX),
                }
            }
        }

        impl SigningContext<'_> {
            fn sign(mut self, message: &[u8]) -> Result<Signature> {
                self.update(message);
                self.finish()
            }

            /// Absorb the next message bytes. Empty chunks have no effect.
            pub fn update(&mut self, chunk: &[u8]) {
                self.hash.update(chunk);
            }

            /// Sign the concatenation of all chunks deterministically.
            ///
            /// # Errors
            /// Returns an error if signing fails.
            pub fn finish(self) -> Result<Signature> {
                let mut signature = Signature { bytes: [0; SIG_BYTES] };
                sign_internal::<K, L, ETA, BETA, GAMMA1, GAMMA2, TAU, OMEGA, C_TILDE_BYTES, _>(
                    &self.input, |_| self.hash.finish(), &[0; 32],
                    |_| &mut signature.bytes,
                ).ok_or(Error::EncodingError)?;
                Ok(signature)
            }
        }

        /// Incremental pure ML-DSA verification with an empty context.
        /// Only a successful [`finish`](Self::finish) authenticates the message.
        #[must_use = "call finish after the last chunk to verify the signature"]
        pub struct VerificationContext<'a> {
            key: &'a VerificationKey,
            parsed: ParsedSignature<'a, L>,
            hash: MessageHash,
        }

        impl VerificationKey {
            /// Start verification, borrowing both the key and signature until completion.
            ///
            /// # Errors
            /// Returns [`Error::VerificationFailed`] for malformed signatures.
            /// Success here only indicates that the structure was accepted.
            pub fn verification_context<'a>(
                &'a self,
                signature: &'a Signature,
            ) -> Result<VerificationContext<'a>> {
                let parsed = parse_and_validate_signature::<K, L, BETA, GAMMA1, OMEGA, C_TILDE_BYTES>(
                    signature.as_bytes(),
                ).ok_or(Error::VerificationFailed)?;
                let hash = MessageHash::new(&hash_pk(self.as_bytes()), PURE_PREFIX);
                Ok(VerificationContext { key: self, parsed, hash })
            }
        }

        impl VerificationContext<'_> {
            /// Absorb the next message bytes. Empty chunks have no effect.
            pub fn update(&mut self, chunk: &[u8]) {
                self.hash.update(chunk);
            }

            /// Verify the signature over the concatenation of all chunks.
            ///
            /// # Errors
            /// Returns [`Error::VerificationFailed`] if verification fails.
            pub fn finish(self) -> Result<()> {
                let valid = verify_parsed::<K, L, GAMMA2, TAU, OMEGA, C_TILDE_BYTES>(
                    self.key.as_bytes(), &self.hash.finish(), self.parsed,
                );
                if valid {
                    Ok(())
                } else {
                    Err(Error::VerificationFailed)
                }
            }
        }

        impl Signer for $variant_name {
            type SigningKey = SigningKey;
            type VerificationKey = VerificationKey;
            type Signature = Signature;

            const SIGNING_KEY_SIZE: usize = SK_BYTES;
            const VERIFICATION_KEY_SIZE: usize = PK_BYTES;
            const SIGNATURE_SIZE: usize = SIG_BYTES;

            fn keygen(
                rng: &mut impl CryptoRng,
            ) -> Result<(Self::SigningKey, Self::VerificationKey)> {
                Ok(generate_keypair(rng))
            }

            fn sign(sk: &Self::SigningKey, message: &[u8]) -> Result<Self::Signature> {
                sk.signing_context().sign(message)
            }

            fn verify(
                pk: &Self::VerificationKey,
                message: &[u8],
                signature: &Self::Signature,
            ) -> Result<()> {
                let valid = ml_dsa_verify_with_prefix::<
                    K,
                    L,
                    BETA,
                    GAMMA1,
                    GAMMA2,
                    TAU,
                    OMEGA,
                    C_TILDE_BYTES,
                >(pk.as_bytes(), PURE_PREFIX, message, signature.as_bytes());

                if valid {
                    Ok(())
                } else {
                    Err(Error::VerificationFailed)
                }
            }
        }

        impl $variant_name {
            /// Expand a seed into its key pair, as `Signer::keygen` does with a fresh one.
            pub fn keygen_from_seed(seed: &Seed) -> (SigningKey, VerificationKey) {
                expand_seed(seed)
            }

            $(#[$verify_expanded_doc])*
            pub fn verify_expanded(
                expanded: &ExpandedVerificationKey,
                message: &[u8],
                signature: &Signature,
            ) -> Result<()> {
                let valid = ml_dsa_verify_expanded_with_prefix::<
                    K,
                    L,
                    BETA,
                    GAMMA1,
                    GAMMA2,
                    TAU,
                    OMEGA,
                    C_TILDE_BYTES,
                >(expanded, PURE_PREFIX, message, signature.as_bytes());

                if valid {
                    Ok(())
                } else {
                    Err(Error::VerificationFailed)
                }
            }
        }

        #[cfg(test)]
        #[allow(clippy::unwrap_used, clippy::expect_used)]
        mod tests {
            use super::*;
            use crate::sign::{ml_dsa_keygen, ml_dsa_sign, ml_dsa_verify};
            #[cfg(not(feature = "std"))]
            use alloc::{format, vec::Vec};

            #[test]
            fn wipe_clears_entire_signing_key() {
                let mut sk = SigningKey { bytes: [0xa5; SK_BYTES] };
                sk.zeroize();
                assert!(sk.as_bytes().iter().all(|&b| b == 0));
            }

            #[test]
            fn test_key_sizes() {
                assert_eq!($variant_name::SIGNING_KEY_SIZE, $sk_size);
                assert_eq!($variant_name::VERIFICATION_KEY_SIZE, $pk_size);
                assert_eq!($variant_name::SIGNATURE_SIZE, $sig_size);
            }

            #[test]
            fn seed_expansion_matches_keygen_and_the_low_level_function() {
                use rand::{rngs::StdRng, SeedableRng};
                let seed = Seed::generate(&mut StdRng::from_seed([9; 32]));
                let (sk, pk) = $variant_name::keygen_from_seed(&seed);
                let (random_sk, random_pk) =
                    $variant_name::keygen(&mut StdRng::from_seed([9; 32])).unwrap();
                assert_eq!(sk.as_bytes(), random_sk.as_bytes());
                assert_eq!(pk.as_bytes(), random_pk.as_bytes());

                let (raw_sk, raw_pk) = ml_dsa_keygen::<K, L, ETA>(&seed.bytes);
                assert_eq!(sk.as_bytes(), raw_sk);
                assert_eq!(pk.as_bytes(), raw_pk);
                assert_eq!(sk.verification_key().unwrap().as_bytes(), raw_pk);
            }

            #[test]
            fn verification_key_rejects_every_inconsistent_field() {
                let (sk, _) = $variant_name::keygen_from_seed(&Seed { bytes: [3; 32] });
                let s1 = 128;
                let t0 = SK_BYTES - K * 416;
                let s2 = s1 + (t0 - s1) / (K + L) * L;
                // rho, tr, then the first and last bytes of s1, s2 and t0.
                for offset in [0, 64, 127, s1, s2 - 1, s2, t0 - 1, t0, SK_BYTES - 1] {
                    let mut bad = sk.clone();
                    bad.bytes[offset] ^= 1;
                    assert!(
                        matches!(bad.verification_key(), Err(Error::EncodingError)),
                        "offset {offset}"
                    );
                }
                for offset in [s1, s2] {
                    let mut bad = sk.clone();
                    bad.bytes[offset] = 0xff;
                    assert!(matches!(bad.verification_key(), Err(Error::EncodingError)));
                }
            }

            #[test]
            fn test_keygen() {
                let mut rng = rand::rng();
                let result = $variant_name::keygen(&mut rng);
                assert!(result.is_ok());

                let (sk, pk) = result.unwrap();
                assert_eq!(sk.as_bytes().len(), SK_BYTES);
                assert_eq!(pk.as_bytes().len(), PK_BYTES);
            }

            #[test]
            fn test_roundtrip() {
                let mut rng = rand::rng();
                let (sk, pk) = $variant_name::keygen(&mut rng).unwrap();

                let message = $message;
                let signature = $variant_name::sign(&sk, message).unwrap();

                assert_eq!(signature.as_bytes().len(), SIG_BYTES);

                let result = $variant_name::verify(&pk, message, &signature);
                assert!(result.is_ok(), "Verification failed: {:?}", result);
            }

            #[test]
            fn test_signer_uses_pure_ml_dsa_domain_separation() {
                let mut rng = rand::rng();
                let (sk, pk) = $variant_name::keygen(&mut rng).unwrap();
                let message = b"domain-separated message";
                let signature = $variant_name::sign(&sk, message).unwrap();

                let mut pure_message = Vec::with_capacity(message.len() + 2);
                pure_message.extend_from_slice(&[0, 0]);
                pure_message.extend_from_slice(message);

                let raw_valid =
                    ml_dsa_verify::<K, L, BETA, GAMMA1, GAMMA2, TAU, OMEGA, C_TILDE_BYTES>(
                        pk.as_bytes(),
                        message,
                        signature.as_bytes(),
                    );
                let pure_valid =
                    ml_dsa_verify::<K, L, BETA, GAMMA1, GAMMA2, TAU, OMEGA, C_TILDE_BYTES>(
                        pk.as_bytes(),
                        &pure_message,
                        signature.as_bytes(),
                    );

                assert!(!raw_valid);
                assert!(pure_valid);
            }

            #[test]
            fn streaming_matches_the_pure_message_encoding() {
                let (sk, pk) = $variant_name::keygen(&mut rand::rng()).unwrap();
                let expanded = pk.expand().unwrap();
                let prepared = sk.prepare().unwrap();
                // SHAKE256's first rate block has 70 bytes left after tr and the prefix.
                for len in [0, 1, 69, 70, 71, 135, 136, 137, 65_537] {
                    let message: Vec<_> = (0..len).map(|i| (i % 251) as u8).collect();
                    let mut encoded = Vec::from([0, 0]);
                    encoded.extend_from_slice(&message);
                    let expected = ml_dsa_sign::<
                        K, L, ETA, BETA, GAMMA1, GAMMA2, TAU, OMEGA, C_TILDE_BYTES,
                    >(sk.as_bytes(), &encoded, &[0; 32]).unwrap();

                    let mut signing = sk.signing_context();
                    let mut cached = prepared.signing_context();
                    for chunk in message.chunks(70) {
                        signing.update(&[]);
                        signing.update(chunk);
                        cached.update(chunk);
                        cached.update(&[]);
                    }
                    let sig = signing.finish().unwrap();
                    assert_eq!(sig.as_bytes(), expected.as_slice());
                    assert_eq!(cached.finish().unwrap().as_bytes(), expected.as_slice());
                    assert_eq!(prepared.sign(&message).unwrap().as_bytes(), expected.as_slice());
                    assert_eq!($variant_name::sign(&sk, &message).unwrap().as_bytes(), sig.as_bytes());
                    $variant_name::verify_expanded(&expanded, &message, &sig).unwrap();

                    let mut verifying = pk.verification_context(&sig).unwrap();
                    for chunk in message.chunks(37) {
                        verifying.update(chunk);
                        verifying.update(&[]);
                    }
                    verifying.finish().unwrap();
                }
            }

            #[test]
            fn prepared_signatures_keep_state_local_to_each_context() {
                let (sk, pk) = $variant_name::keygen(&mut rand::rng()).unwrap();
                assert!(SigningKey::from_bytes(&sk.as_bytes()[..SK_BYTES - 1]).is_err());
                assert!(SigningKey::from_bytes(&[0; SK_BYTES + 1]).is_err());
                let imported = SigningKey::from_bytes(sk.as_bytes()).unwrap();
                let prepared = imported.prepare().unwrap();
                assert!(core::mem::size_of_val(&prepared) < core::mem::size_of::<crate::poly::Poly>());
                let (other_sk, other_pk) = $variant_name::keygen(&mut rand::rng()).unwrap();
                let other = other_sk.prepare().unwrap();

                let mut first = prepared.signing_context();
                first.update(b"first");
                let mut abandoned = prepared.signing_context();
                abandoned.update(b"discard");
                drop(abandoned);
                let second = prepared.sign(b"second").unwrap();
                let third = other.sign(b"first message").unwrap();
                first.update(b" message");
                let sig = first.finish().unwrap();
                $variant_name::verify(&pk, b"first message", &sig).unwrap();
                $variant_name::verify(&pk, b"second", &second).unwrap();
                $variant_name::verify(&other_pk, b"first message", &third).unwrap();
                assert_eq!(sig.as_bytes(), prepared.sign(b"first message").unwrap().as_bytes());
                assert!($variant_name::verify(&pk, b"first message", &third).is_err());
            }

            #[test]
            fn streaming_rejects_bad_structure_before_input_and_bad_messages_at_finish() {
                let (sk, pk) = $variant_name::keygen(&mut rand::rng()).unwrap();
                let mut sig = $variant_name::sign(&sk, b"message").unwrap();
                let mut verifying = pk.verification_context(&sig).unwrap();
                verifying.update(b"mess");
                verifying.update(b"ages");
                assert!(matches!(verifying.finish(), Err(Error::VerificationFailed)));

                let mut malformed = sig.clone();
                // An all-zero packed z coefficient decodes to GAMMA1, outside the allowed norm.
                malformed.bytes[C_TILDE_BYTES..C_TILDE_BYTES + 3].fill(0);
                assert!(matches!(
                    pk.verification_context(&malformed),
                    Err(Error::VerificationFailed)
                ));

                let mut unordered = sig.clone();
                let hints = &mut unordered.bytes[SIG_BYTES - OMEGA - K..];
                hints[..OMEGA].fill(0);
                hints[..2].copy_from_slice(&[2, 1]);
                hints[OMEGA..].fill(2);
                assert!(matches!(
                    pk.verification_context(&unordered),
                    Err(Error::VerificationFailed)
                ));

                // The last hint count must be at most OMEGA.
                sig.bytes[SIG_BYTES - 1] = 255;
                assert!(matches!(
                    pk.verification_context(&sig),
                    Err(Error::VerificationFailed)
                ));
            }

            #[test]
            fn test_expanded_verify() {
                let mut rng = rand::rng();
                let (sk, pk) = $variant_name::keygen(&mut rng).unwrap();

                let expanded = pk.expand().expect("expand should succeed");

                let message = b"Test expanded verification";
                let signature = $variant_name::sign(&sk, message).unwrap();

                // Expanded verify should succeed
                let result = $variant_name::verify_expanded(&expanded, message, &signature);
                assert!(result.is_ok(), "Expanded verification failed: {:?}", result);

                // Regular verify should also succeed
                let result = $variant_name::verify(&pk, message, &signature);
                assert!(result.is_ok(), "Regular verification failed: {:?}", result);
            }

            #[test]
            fn test_expanded_verify_wrong_message() {
                let mut rng = rand::rng();
                let (sk, pk) = $variant_name::keygen(&mut rng).unwrap();

                let expanded = pk.expand().expect("expand should succeed");

                let message = b"Original message";
                let wrong_message = b"Wrong message";
                let signature = $variant_name::sign(&sk, message).unwrap();

                // Should fail with wrong message
                let result = $variant_name::verify_expanded(&expanded, wrong_message, &signature);
                assert!(result.is_err(), "Should fail with wrong message");
            }

            #[test]
            fn test_expanded_verify_multiple_signatures() {
                let mut rng = rand::rng();
                let (sk, pk) = $variant_name::keygen(&mut rng).unwrap();

                let expanded = pk.expand().expect("expand should succeed");

                // Verify multiple signatures with the same expanded key
                for i in 0..5 {
                    let message = format!("Message number {}", i);
                    let signature = $variant_name::sign(&sk, message.as_bytes()).unwrap();
                    let result =
                        $variant_name::verify_expanded(&expanded, message.as_bytes(), &signature);
                    assert!(result.is_ok(), "Verification {} failed: {:?}", i, result);
                }
            }
        }
    };
}

pub(crate) use define_ml_dsa_variant;
