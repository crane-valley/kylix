//! Key type wrapper macros for SLH-DSA.
//!
//! This module provides macros to generate the key type wrappers
//! (SigningKey, VerificationKey, Signature) and Signer implementation
//! for each SLH-DSA variant.

/// Generate SLH-DSA types and Signer implementation for a specific parameter set.
///
/// Creates SigningKey, VerificationKey, Signature types and implements
/// the Signer trait for the variant marker type.
///
/// The key types use fixed-size byte arrays for consistent API with ML-KEM/ML-DSA:
/// - `SigningKey`: `[u8; SK_BYTES]` with automatic zeroization
/// - `VerificationKey`: `[u8; PK_BYTES]`
/// - `Signature`: `Vec<u8>` (heap-allocated due to large size, up to 49KB)
macro_rules! define_slh_dsa_variant {
    (
        variant_name: $variant_name:ident,
        hash_type: $hash_type:ty,
        sk_size: $sk_size:expr,
        pk_size: $pk_size:expr,
        sig_size: $sig_size:expr
    ) => {
        extern crate alloc;
        use crate::sign::{
            slh_keygen_into, slh_sign_with_prefix, slh_verify_with_prefix, PublicKey, SecretKey,
        };
        #[cfg(test)]
        use crate::sign::slh_verify;
        use alloc::vec::Vec;

        use kylix_core::{Error, Result, Signer};
        use rand_core::CryptoRng;
        use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

        /// Signing key (secret key).
        ///
        /// Stores the key as a fixed-size byte array. Secret material is
        /// automatically zeroized when dropped.
        pub struct SigningKey {
            bytes: [u8; SK_BYTES],
        }

        impl SigningKey {
            /// Get the corresponding verification key.
            pub fn verification_key(&self) -> VerificationKey {
                // Extract pk_seed and pk_root from bytes
                // Layout: sk_seed || sk_prf || pk_seed || pk_root
                let mut pk_bytes = [0u8; PK_BYTES];
                pk_bytes.copy_from_slice(&self.bytes[2 * N..]);
                VerificationKey { bytes: pk_bytes }
            }
        }

        ::kylix_core::impl_fixed_bytes!(
            for SigningKey,
            size: SK_BYTES,
            error: InvalidKeyLength,
            as_bytes: &[u8]
        );

        impl Clone for SigningKey {
            fn clone(&self) -> Self {
                Self { bytes: self.bytes }
            }
        }

        impl Zeroize for SigningKey {
            fn zeroize(&mut self) {
                self.bytes.zeroize();
            }
        }

        impl ZeroizeOnDrop for SigningKey {}

        impl Drop for SigningKey {
            fn drop(&mut self) {
                self.zeroize();
            }
        }

        /// Verification key (public key).
        ///
        /// Stores the key as a fixed-size byte array.
        #[derive(Clone, Debug, PartialEq, Eq)]
        pub struct VerificationKey {
            bytes: [u8; PK_BYTES],
        }

        ::kylix_core::impl_fixed_bytes!(
            for VerificationKey,
            size: PK_BYTES,
            error: InvalidKeyLength,
            as_bytes: &[u8]
        );

        /// Signature.
        ///
        /// Stores the signature as a heap-allocated byte vector.
        /// SLH-DSA signatures can be up to 49KB, too large for stack allocation.
        #[derive(Clone, PartialEq, Eq)]
        pub struct Signature(Vec<u8>);

        impl Signature {
            /// Create a signature from bytes.
            ///
            /// Returns an error if the slice length doesn't match the expected signature size.
            pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
                if bytes.len() != SIG_BYTES {
                    return Err(Error::InvalidSignatureLength {
                        expected: SIG_BYTES,
                        actual: bytes.len(),
                    });
                }
                Ok(Self(bytes.to_vec()))
            }

            /// Get the signature bytes as a slice.
            pub fn as_bytes(&self) -> &[u8] {
                &self.0
            }
        }

        impl AsRef<[u8]> for Signature {
            fn as_ref(&self) -> &[u8] {
                &self.0
            }
        }

        impl core::fmt::Debug for Signature {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                // Only show first 32 bytes to avoid huge output
                write!(f, "Signature({:02x?}...)", &self.0[..32.min(SIG_BYTES)])
            }
        }

        const _: () = assert!(SK_BYTES == 4 * N && PK_BYTES == 2 * N);

        // Kept out of line, and owning every local that needs a wipe, so that
        // `keygen` can hand its own return slot to this call. Inlined, or built
        // through `SecretKey` and `write_to`, the seeds land in stack
        // temporaries that are moved out and left unwiped (seen in release
        // asm, panic=abort and panic=unwind).
        #[inline(never)]
        fn generate_keypair(rng: &mut impl CryptoRng) -> (SigningKey, VerificationKey) {
            let mut sk = Zeroizing::new([0u8; SK_BYTES]);
            let (sk_seed, rest) = sk.split_at_mut(N);
            let (sk_prf, rest) = rest.split_at_mut(N);
            let (pk_seed, pk_root) = rest.split_at_mut(N);
            slh_keygen_into::<$hash_type, WOTS_LEN, H_PRIME, D>(
                rng, sk_seed, sk_prf, pk_seed, pk_root,
            );

            let mut pk = [0u8; PK_BYTES];
            pk.copy_from_slice(&sk[2 * N..]);
            (SigningKey { bytes: *sk }, VerificationKey { bytes: pk })
        }

        /// Algorithm marker type.
        pub struct $variant_name;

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

            #[allow(clippy::expect_used)] // infallible: SigningKey has correct fixed size
            fn sign(sk: &Self::SigningKey, message: &[u8]) -> Result<Self::Signature> {
                // Convert bytes back to SecretKey for signing
                // This conversion is infallible since sk.bytes has the correct fixed size
                let secret_key = SecretKey::<N>::from_bytes(&sk.bytes)
                    .expect("infallible: SigningKey has correct size");

                let sig_vec = slh_sign_with_prefix::<
                    $hash_type,
                    N,
                    WOTS_LEN,
                    WOTS_LEN1,
                    H_PRIME,
                    D,
                    K,
                    A,
                    MD_BYTES,
                >(&secret_key, &[0, 0], message, None);

                Ok(Signature(sig_vec))
            }

            #[allow(clippy::expect_used)] // infallible: VerificationKey has correct fixed size
            fn verify(
                pk: &Self::VerificationKey,
                message: &[u8],
                signature: &Self::Signature,
            ) -> Result<()> {
                // Convert bytes back to PublicKey for verification
                // This conversion is infallible since pk.bytes has the correct fixed size
                let public_key = PublicKey::<N>::from_bytes(&pk.bytes)
                    .expect("infallible: VerificationKey has correct size");
                if slh_verify_with_prefix::<
                    $hash_type,
                    N,
                    WOTS_LEN,
                    WOTS_LEN1,
                    H_PRIME,
                    D,
                    K,
                    A,
                >(
                    &public_key,
                    &[0, 0],
                    message,
                    &signature.0,
                ) {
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
            use rand::SeedableRng;
            use rand_chacha::ChaCha20Rng;

            #[test]
            fn test_keygen_sign_verify() {
                let mut rng = ChaCha20Rng::seed_from_u64(42);
                let (sk, pk) = $variant_name::keygen(&mut rng).unwrap();

                let message = b"Hello, SLH-DSA!";
                let signature = $variant_name::sign(&sk, message).unwrap();

                assert!($variant_name::verify(&pk, message, &signature).is_ok());
            }

            #[test]
            fn test_signer_uses_pure_slh_dsa_domain_separation() {
                let mut rng = ChaCha20Rng::seed_from_u64(42);
                let (sk, pk) = $variant_name::keygen(&mut rng).unwrap();
                let message = b"domain-separated message";
                let signature = $variant_name::sign(&sk, message).unwrap();

                let mut pure_message = Vec::with_capacity(message.len() + 2);
                pure_message.extend_from_slice(&[0, 0]);
                pure_message.extend_from_slice(message);
                let public_key = PublicKey::<N>::from_bytes(pk.as_bytes()).unwrap();

                let raw_valid = slh_verify::<
                    $hash_type,
                    N,
                    WOTS_LEN,
                    WOTS_LEN1,
                    H_PRIME,
                    D,
                    K,
                    A,
                >(&public_key, message, signature.as_bytes());
                let pure_valid = slh_verify::<
                    $hash_type,
                    N,
                    WOTS_LEN,
                    WOTS_LEN1,
                    H_PRIME,
                    D,
                    K,
                    A,
                >(&public_key, &pure_message, signature.as_bytes());

                assert!(!raw_valid);
                assert!(pure_valid);
            }

            #[test]
            fn test_key_sizes() {
                assert_eq!($variant_name::SIGNING_KEY_SIZE, $sk_size);
                assert_eq!($variant_name::VERIFICATION_KEY_SIZE, $pk_size);
                assert_eq!($variant_name::SIGNATURE_SIZE, $sig_size);
            }

            #[test]
            fn test_key_serialization() {
                let mut rng = ChaCha20Rng::seed_from_u64(42);
                let (sk, pk) = $variant_name::keygen(&mut rng).unwrap();

                let sk_bytes = sk.as_bytes();
                let sk_restored = SigningKey::from_bytes(sk_bytes).unwrap();
                assert_eq!(sk.verification_key(), sk_restored.verification_key());

                let pk_bytes = pk.as_bytes();
                let pk_restored = VerificationKey::from_bytes(pk_bytes).unwrap();
                assert_eq!(pk, pk_restored);
            }

            #[test]
            fn test_signature_size() {
                let mut rng = ChaCha20Rng::seed_from_u64(42);
                let (sk, _pk) = $variant_name::keygen(&mut rng).unwrap();

                let message = b"Test message";
                let signature = $variant_name::sign(&sk, message).unwrap();

                assert_eq!(signature.as_bytes().len(), SIG_BYTES);
            }

            #[test]
            fn test_wrong_message_fails() {
                let mut rng = ChaCha20Rng::seed_from_u64(42);
                let (sk, pk) = $variant_name::keygen(&mut rng).unwrap();

                let message = b"Original message";
                let signature = $variant_name::sign(&sk, message).unwrap();

                let wrong_message = b"Wrong message";
                assert!($variant_name::verify(&pk, wrong_message, &signature).is_err());
            }
        }
    };
}

pub(crate) use define_slh_dsa_variant;
