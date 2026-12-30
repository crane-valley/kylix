#![cfg_attr(
    not(any(
        feature = "ml-kem",
        feature = "ml-dsa",
        feature = "slh-dsa",
        feature = "slh-dsa-sha2"
    )),
    allow(unused)
)]

use alloc::vec::Vec;

use rand_core::CryptoRng;
use zeroize::Zeroizing;

use super::{Algorithm, Error, PrivateKey, PublicKey};

pub(super) struct Pair {
    pub(super) private: Zeroizing<Vec<u8>>,
    pub(super) public: Vec<u8>,
}

pub(super) trait Backend {
    fn check_public(&self, _public: &[u8]) -> Option<()> {
        Some(())
    }

    fn derive_public(&self, private: &[u8]) -> Option<Vec<u8>>;

    fn expand(&self, _seed: &[u8]) -> Option<Pair> {
        None
    }

    fn generate(&self, _rng: &mut dyn CryptoRng) -> Option<Pair> {
        None
    }
}

fn require(key: &PublicKey, expected: Algorithm) -> Result<(), Error> {
    if key.algorithm() == expected {
        Ok(())
    } else {
        Err(Error::WrongAlgorithm {
            expected,
            actual: key.algorithm(),
        })
    }
}

macro_rules! conversions {
    ($marker:ident, $private:ty, $private_size:expr, $public:ty, $public_size:expr) => {
        const _: () = assert!(
            Algorithm::$marker.private_key_size() == $private_size
                && Algorithm::$marker.public_key_size() == $public_size
        );

        impl TryFrom<&PrivateKey> for $private {
            type Error = Error;

            fn try_from(key: &PrivateKey) -> Result<Self, Error> {
                require(key.public_key(), Algorithm::$marker)?;
                // Cloned out of a wiped temporary: `map_err` would move the key and
                // leave its first stack copy behind (seen with panic=unwind).
                match &Self::from_bytes(key.as_bytes()) {
                    Ok(typed) => Ok(typed.clone()),
                    Err(_) => Err(Error::InvalidKey(Algorithm::$marker)),
                }
            }
        }

        /// The result has no seed: an expanded key cannot give it back.
        impl TryFrom<&$private> for PrivateKey {
            type Error = Error;

            fn try_from(key: &$private) -> Result<Self, Error> {
                Self::from_bytes(Algorithm::$marker, key.as_bytes())
            }
        }

        impl TryFrom<&PublicKey> for $public {
            type Error = Error;

            fn try_from(key: &PublicKey) -> Result<Self, Error> {
                require(key, Algorithm::$marker)?;
                Self::from_bytes(key.as_bytes()).map_err(|_| Error::InvalidKey(Algorithm::$marker))
            }
        }

        impl TryFrom<&$public> for PublicKey {
            type Error = Error;

            fn try_from(key: &$public) -> Result<Self, Error> {
                Self::from_bytes(Algorithm::$marker, key.as_bytes())
            }
        }
    };
}

// The macros below borrow seeds and private keys instead of moving them out of a
// result or pair, because a move can leave the first stack copy unwiped.

#[cfg(feature = "ml-kem")]
macro_rules! ml_kem {
    ($($marker:ident: $module:ident;)*) => {$(
        impl Backend for crate::ml_kem::$marker {
            fn check_public(&self, public: &[u8]) -> Option<()> {
                let key = kylix_ml_kem::$module::EncapsulationKey::from_bytes(public).ok()?;
                key.prepare().ok()?;
                Some(())
            }

            fn derive_public(&self, private: &[u8]) -> Option<Vec<u8>> {
                let key = &kylix_ml_kem::$module::DecapsulationKey::from_bytes(private);
                let key = key.as_ref().ok()?;
                Some(key.encapsulation_key().ok()?.as_bytes().to_vec())
            }

            fn expand(&self, seed: &[u8]) -> Option<Pair> {
                let seed = &kylix_ml_kem::Seed::from_bytes(seed);
                let (private, public) = &Self::keygen_from_seed(seed.as_ref().ok()?);
                Some(Pair {
                    private: Zeroizing::new(private.as_bytes().to_vec()),
                    public: public.as_bytes().to_vec(),
                })
            }
        }

        conversions!(
            $marker,
            kylix_ml_kem::$module::DecapsulationKey,
            <crate::ml_kem::$marker as crate::traits::Kem>::DECAPSULATION_KEY_SIZE,
            kylix_ml_kem::$module::EncapsulationKey,
            <crate::ml_kem::$marker as crate::traits::Kem>::ENCAPSULATION_KEY_SIZE
        );
    )*};
}

#[cfg(feature = "ml-kem")]
ml_kem! {
    MlKem512: ml_kem_512;
    MlKem768: ml_kem_768;
    MlKem1024: ml_kem_1024;
}

#[cfg(feature = "ml-dsa")]
macro_rules! ml_dsa {
    ($($marker:ident: $module:ident;)*) => {$(
        impl Backend for crate::ml_dsa::$marker {
            fn derive_public(&self, private: &[u8]) -> Option<Vec<u8>> {
                let key = &kylix_ml_dsa::$module::SigningKey::from_bytes(private);
                let key = key.as_ref().ok()?;
                Some(key.verification_key().ok()?.as_bytes().to_vec())
            }

            fn expand(&self, seed: &[u8]) -> Option<Pair> {
                let seed = &kylix_ml_dsa::Seed::from_bytes(seed);
                let (private, public) = &Self::keygen_from_seed(seed.as_ref().ok()?);
                Some(Pair {
                    private: Zeroizing::new(private.as_bytes().to_vec()),
                    public: public.as_bytes().to_vec(),
                })
            }
        }

        conversions!(
            $marker,
            kylix_ml_dsa::$module::SigningKey,
            <crate::ml_dsa::$marker as crate::traits::Signer>::SIGNING_KEY_SIZE,
            kylix_ml_dsa::$module::VerificationKey,
            <crate::ml_dsa::$marker as crate::traits::Signer>::VERIFICATION_KEY_SIZE
        );
    )*};
}

#[cfg(feature = "ml-dsa")]
ml_dsa! {
    MlDsa44: ml_dsa_44;
    MlDsa65: ml_dsa_65;
    MlDsa87: ml_dsa_87;
}

#[cfg(any(feature = "slh-dsa", feature = "slh-dsa-sha2"))]
macro_rules! slh_dsa {
    ($($marker:ident: $module:ident;)*) => {$(
        impl Backend for crate::slh_dsa::$marker {
            fn derive_public(&self, private: &[u8]) -> Option<Vec<u8>> {
                let key = &kylix_slh_dsa::$module::SigningKey::from_bytes(private);
                let key = key.as_ref().ok()?;
                Some(key.verification_key().as_bytes().to_vec())
            }

            fn generate(&self, mut rng: &mut dyn CryptoRng) -> Option<Pair> {
                let pair = &<Self as crate::traits::Signer>::keygen(&mut rng);
                let (private, public) = pair.as_ref().ok()?;
                Some(Pair {
                    private: Zeroizing::new(private.as_bytes().to_vec()),
                    public: public.as_bytes().to_vec(),
                })
            }
        }

        conversions!(
            $marker,
            kylix_slh_dsa::$module::SigningKey,
            <crate::slh_dsa::$marker as crate::traits::Signer>::SIGNING_KEY_SIZE,
            kylix_slh_dsa::$module::VerificationKey,
            <crate::slh_dsa::$marker as crate::traits::Signer>::VERIFICATION_KEY_SIZE
        );
    )*};
}

#[cfg(feature = "slh-dsa")]
slh_dsa! {
    SlhDsaShake128s: slh_dsa_shake_128s;
    SlhDsaShake128f: slh_dsa_shake_128f;
    SlhDsaShake192s: slh_dsa_shake_192s;
    SlhDsaShake192f: slh_dsa_shake_192f;
    SlhDsaShake256s: slh_dsa_shake_256s;
    SlhDsaShake256f: slh_dsa_shake_256f;
}

#[cfg(feature = "slh-dsa-sha2")]
slh_dsa! {
    SlhDsaSha2_128s: slh_dsa_sha2_128s;
    SlhDsaSha2_128f: slh_dsa_sha2_128f;
    SlhDsaSha2_192s: slh_dsa_sha2_192s;
    SlhDsaSha2_192f: slh_dsa_sha2_192f;
    SlhDsaSha2_256s: slh_dsa_sha2_256s;
    SlhDsaSha2_256f: slh_dsa_sha2_256f;
}
