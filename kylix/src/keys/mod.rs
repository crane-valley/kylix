//! Standard key files: SubjectPublicKeyInfo and PKCS#8, as DER or PEM.
//!
//! The formats are those of RFC 9935 (ML-KEM), RFC 9881 (ML-DSA) and RFC 9909
//! (SLH-DSA). Each key names its own parameter set, so [`PrivateKey::decode`] and
//! [`PublicKey::decode`] need no hint from the caller.
//!
//! ```
//! # #[cfg(feature = "ml-dsa")]
//! # {
//! use kylix_pqc::keys::{Algorithm, Error, Family, PrivateKey, PublicKey};
//! use kylix_pqc::ml_dsa::{ml_dsa_65, MlDsa65, Signer};
//!
//! let key = PrivateKey::generate(Algorithm::MlDsa65, &mut rand::rng())?;
//! let private_pem = key.to_pem();
//! let public_pem = key.public_key().to_pem();
//!
//! let key = PrivateKey::decode(private_pem.as_bytes())?;
//! assert_eq!(key.algorithm(), Algorithm::MlDsa65);
//! assert_eq!(key.algorithm().family(), Family::MlDsa);
//!
//! let signing_key = ml_dsa_65::SigningKey::try_from(&key)?;
//! let signature = MlDsa65::sign(&signing_key, b"message").unwrap();
//! let public_key = PublicKey::decode(public_pem.as_bytes())?;
//! let public_key = ml_dsa_65::VerificationKey::try_from(&public_key)?;
//! MlDsa65::verify(&public_key, b"message", &signature).unwrap();
//!
//! assert_eq!(
//!     PublicKey::decode(private_pem.as_bytes()),
//!     Err(Error::UnexpectedPemLabel)
//! );
//! # }
//! # Ok::<(), kylix_pqc::keys::Error>(())
//! ```
//!
//! # What is written
//!
//! PKCS#8 version 0 without a public key. An ML-KEM or ML-DSA key that has a seed
//! is written as the seed alone, which both RFCs recommend. A key without one is
//! written in expanded form, because a seed cannot be recovered. Converting
//! through a typed key such as `ml_dsa_65::SigningKey` drops the seed.
//!
//! # What is read
//!
//! Private keys may hold the seed, the expanded key, or both, and the public key
//! as in PKCS#8 version 1. PKCS#8 attributes are checked for their outer structure
//! and then dropped. Anything else that is not canonical DER or a single PEM block
//! is an error, including text before or after the block.
//!
//! These checks run on every key:
//!
//! - A seed must expand to the private key stored next to it.
//! - A stored public key must belong to the private key.
//! - An ML-KEM public key must pass the modulus check, and an expanded ML-KEM
//!   private key also the hash check (FIPS 203 sections 7.2 and 7.3).
//! - The secret vectors, `t0` and `tr` of an expanded ML-DSA key must be consistent.
//!
//! These cannot be detected:
//!
//! - Damage to the secret vector or `z` of an ML-KEM key, or to `K` of an ML-DSA
//!   key, when the file holds no seed.
//! - An SLH-DSA key whose root does not belong to its seeds, since recomputing the
//!   root costs as much as generating the key. An object identifier replaced by
//!   that of another SLH-DSA set with the same key size is such a case. Verifying a
//!   new signature with the stored public key detects both.
//!
//! # Secrets
//!
//! [`PrivateKey`] and its encodings are wiped on drop. The caller owns, and should
//! wipe, the buffer that a private key is decoded from.

mod algorithm;
mod backend;
mod der;
mod error;
mod pem;

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use rand_core::CryptoRng;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub use algorithm::{Algorithm, Family};
pub use error::Error;

use backend::Pair;
use der::Reader;

fn check_length(algorithm: Algorithm, expected: usize, actual: usize) -> Result<(), Error> {
    if expected == actual {
        Ok(())
    } else {
        Err(Error::InvalidKeyLength {
            algorithm,
            expected,
            actual,
        })
    }
}

/// A public key of any parameter set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey {
    algorithm: Algorithm,
    bytes: Vec<u8>,
}

impl PublicKey {
    /// Creates a key from its raw FIPS encoding.
    pub fn from_bytes(algorithm: Algorithm, bytes: &[u8]) -> Result<Self, Error> {
        let backend = algorithm.backend()?;
        check_length(algorithm, algorithm.public_key_size(), bytes.len())?;
        backend
            .check_public(bytes)
            .ok_or(Error::InvalidKey(algorithm))?;
        Ok(Self {
            algorithm,
            bytes: bytes.to_vec(),
        })
    }

    /// Reads a SubjectPublicKeyInfo, as PEM if the input starts with a PEM header
    /// and as DER otherwise.
    pub fn decode(input: &[u8]) -> Result<Self, Error> {
        if pem::is_pem(input) {
            Self::from_der(&pem::decode(pem::PUBLIC_KEY, input)?)
        } else {
            Self::from_der(input)
        }
    }

    /// Reads a DER SubjectPublicKeyInfo.
    pub fn from_der(der: &[u8]) -> Result<Self, Error> {
        let mut info = Reader::document(der)?;
        let algorithm = info.algorithm()?;
        let bits = info.expect(der::BIT_STRING)?;
        info.finish()?;
        let [0, key @ ..] = bits else {
            return Err(Error::MalformedDer);
        };
        Self::from_bytes(algorithm, key)
    }

    /// Reads a PEM `PUBLIC KEY` block.
    pub fn from_pem(pem: &str) -> Result<Self, Error> {
        Self::from_der(&pem::decode(pem::PUBLIC_KEY, pem.as_bytes())?)
    }

    /// Parameter set of the key.
    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// Raw FIPS encoding.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Writes a DER SubjectPublicKeyInfo.
    pub fn to_der(&self) -> Vec<u8> {
        der::public_key_info(self.algorithm, &self.bytes)
    }

    /// Writes a PEM `PUBLIC KEY` block.
    pub fn to_pem(&self) -> String {
        pem::encode(pem::PUBLIC_KEY, &self.to_der())
    }

    fn require(&self, expected: Algorithm) -> Result<(), Error> {
        if self.algorithm == expected {
            Ok(())
        } else {
            Err(Error::WrongAlgorithm {
                expected,
                actual: self.algorithm,
            })
        }
    }
}

/// A private key of any parameter set with its public key, wiped on drop.
pub struct PrivateKey {
    seed: Option<Zeroizing<Vec<u8>>>,
    expanded: Zeroizing<Vec<u8>>,
    public: PublicKey,
}

impl PrivateKey {
    /// Generates a key. An ML-KEM or ML-DSA key keeps its seed.
    pub fn generate(algorithm: Algorithm, rng: &mut impl CryptoRng) -> Result<Self, Error> {
        let backend = algorithm.backend()?;
        let Some(size) = algorithm.seed_size() else {
            return Self::from_pair(algorithm, None, backend.generate(rng));
        };
        let mut seed = Zeroizing::new(vec![0; size]);
        // ML-KEM draws d and z separately; match it so that one generator state
        // gives the same key here and in `Kem::keygen`.
        for part in seed.chunks_mut(32) {
            rng.fill_bytes(part);
        }
        let pair = backend.expand(&seed);
        Self::from_pair(algorithm, Some(seed), pair)
    }

    /// Expands an ML-KEM (`d || z`) or ML-DSA seed, and keeps it.
    pub fn from_seed(algorithm: Algorithm, seed: &[u8]) -> Result<Self, Error> {
        let backend = algorithm.backend()?;
        let size = algorithm.seed_size().ok_or(Error::NoSeedForm(algorithm))?;
        check_length(algorithm, size, seed.len())?;
        let pair = backend.expand(seed);
        Self::from_pair(algorithm, Some(Zeroizing::new(seed.to_vec())), pair)
    }

    /// Creates a key without a seed from its raw FIPS encoding.
    pub fn from_bytes(algorithm: Algorithm, bytes: &[u8]) -> Result<Self, Error> {
        let backend = algorithm.backend()?;
        check_length(algorithm, algorithm.private_key_size(), bytes.len())?;
        let pair = backend.derive_public(bytes).map(|public| Pair {
            private: Zeroizing::new(bytes.to_vec()),
            public,
        });
        Self::from_pair(algorithm, None, pair)
    }

    fn from_pair(
        algorithm: Algorithm,
        seed: Option<Zeroizing<Vec<u8>>>,
        pair: Option<Pair>,
    ) -> Result<Self, Error> {
        let Pair { private, public } = pair.ok_or(Error::InvalidKey(algorithm))?;
        Ok(Self {
            seed,
            expanded: private,
            public: PublicKey {
                algorithm,
                bytes: public,
            },
        })
    }

    /// Reads a PKCS#8 key, as PEM if the input starts with a PEM header and as DER
    /// otherwise.
    pub fn decode(input: &[u8]) -> Result<Self, Error> {
        if pem::is_pem(input) {
            Self::from_der(&pem::decode(pem::PRIVATE_KEY, input)?)
        } else {
            Self::from_der(input)
        }
    }

    /// Reads a DER PKCS#8 key.
    pub fn from_der(der: &[u8]) -> Result<Self, Error> {
        let mut info = Reader::document(der)?;
        let has_public_key = match info.expect(der::INTEGER)? {
            [0] => false,
            [1] => true,
            _ => return Err(Error::MalformedDer),
        };
        let algorithm = info.algorithm()?;
        let private = info.expect(der::OCTET_STRING)?;
        if let Some(attributes) = info.optional(der::ATTRIBUTES)? {
            check_attributes(Reader::contents(attributes))?;
        }
        let public = info.optional(der::PUBLIC_KEY)?;
        info.finish()?;
        let public = match (has_public_key, public) {
            (false, None) => None,
            (true, Some([0, public @ ..])) => Some(public),
            _ => return Err(Error::MalformedDer),
        };
        let key = Self::from_private_field(algorithm, private)?;
        if public.is_some_and(|public| public != key.public.bytes) {
            return Err(Error::PublicKeyMismatch(algorithm));
        }
        Ok(key)
    }

    fn from_private_field(algorithm: Algorithm, field: &[u8]) -> Result<Self, Error> {
        if algorithm.seed_size().is_none() {
            return Self::from_bytes(algorithm, field);
        }
        let mut choice = Reader::contents(field);
        if let Some(seed) = choice.optional(der::SEED)? {
            choice.finish()?;
            return Self::from_seed(algorithm, seed);
        }
        if let Some(expanded) = choice.optional(der::OCTET_STRING)? {
            choice.finish()?;
            return Self::from_bytes(algorithm, expanded);
        }
        let mut both = choice.nested(der::SEQUENCE)?;
        let seed = both.expect(der::OCTET_STRING)?;
        let expanded = both.expect(der::OCTET_STRING)?;
        both.finish()?;
        choice.finish()?;
        check_length(algorithm, algorithm.private_key_size(), expanded.len())?;
        let key = Self::from_seed(algorithm, seed)?;
        if key.expanded.ct_eq(expanded).into() {
            Ok(key)
        } else {
            Err(Error::SeedMismatch(algorithm))
        }
    }

    /// Reads a PEM `PRIVATE KEY` block.
    pub fn from_pem(pem: &str) -> Result<Self, Error> {
        Self::from_der(&pem::decode(pem::PRIVATE_KEY, pem.as_bytes())?)
    }

    /// Parameter set of the key.
    pub fn algorithm(&self) -> Algorithm {
        self.public.algorithm
    }

    /// Raw FIPS encoding, in expanded form for ML-KEM and ML-DSA.
    pub fn as_bytes(&self) -> &[u8] {
        &self.expanded
    }

    /// Seed of an ML-KEM (`d || z`) or ML-DSA key, if it is known.
    pub fn seed(&self) -> Option<&[u8]> {
        self.seed.as_ref().map(|seed| seed.as_slice())
    }

    /// Public key that belongs to this key.
    pub fn public_key(&self) -> &PublicKey {
        &self.public
    }

    /// Writes a DER PKCS#8 key.
    pub fn to_der(&self) -> Zeroizing<Vec<u8>> {
        let algorithm = self.algorithm();
        match self.seed() {
            Some(seed) => der::private_key_info(algorithm, Some(der::SEED), seed),
            None => {
                let tag = algorithm.seed_size().map(|_| der::OCTET_STRING);
                der::private_key_info(algorithm, tag, &self.expanded)
            }
        }
    }

    /// Writes a PEM `PRIVATE KEY` block.
    pub fn to_pem(&self) -> Zeroizing<String> {
        Zeroizing::new(pem::encode(pem::PRIVATE_KEY, &self.to_der()))
    }
}

fn check_attributes(mut attributes: Reader<'_>) -> Result<(), Error> {
    while !attributes.is_empty() {
        let mut attribute = attributes.nested(der::SEQUENCE)?;
        attribute.expect(der::OID)?;
        attribute.expect(der::SET)?;
        attribute.finish()?;
    }
    Ok(())
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrivateKey")
            .field("algorithm", &self.algorithm())
            .finish_non_exhaustive()
    }
}

impl Zeroize for PrivateKey {
    fn zeroize(&mut self) {
        self.seed = None;
        self.expanded.zeroize();
    }
}

impl ZeroizeOnDrop for PrivateKey {}
