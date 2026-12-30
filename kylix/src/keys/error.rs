use core::fmt;

use super::Algorithm;

/// Why a key was rejected. No variant carries bytes of the input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The PEM armor or its base64 text is malformed or not canonical.
    InvalidPem,
    /// The PEM label is not the one for this kind of key, as when a private key is
    /// read as a public key.
    UnexpectedPemLabel,
    /// The input ends before the outer DER structure does.
    Truncated,
    /// The input is not DER, or not the expected structure.
    MalformedDer,
    /// A DER length is indefinite or not in its shortest form.
    NonCanonicalDer,
    /// Bytes follow a complete DER structure.
    TrailingData,
    /// The object identifier names no parameter set known to Kylix.
    UnknownAlgorithm,
    /// The algorithm identifier carries parameters, which must be absent.
    UnexpectedParameters,
    /// The parameter set is known, but its cargo feature is not enabled.
    UnsupportedAlgorithm(Algorithm),
    /// The key or seed length does not fit the parameter set.
    InvalidKeyLength {
        /// Parameter set that the key was read as.
        algorithm: Algorithm,
        /// Expected length in bytes.
        expected: usize,
        /// Actual length in bytes.
        actual: usize,
    },
    /// The key has the right length but fails a consistency check.
    InvalidKey(Algorithm),
    /// The seed does not expand to the private key stored next to it.
    SeedMismatch(Algorithm),
    /// The stored public key does not belong to the private key.
    PublicKeyMismatch(Algorithm),
    /// The parameter set has no seed form. This is so for all of SLH-DSA.
    NoSeedForm(Algorithm),
    /// The key belongs to another parameter set than the typed key asked for.
    WrongAlgorithm {
        /// Parameter set that was asked for.
        expected: Algorithm,
        /// Parameter set of the key.
        actual: Algorithm,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPem => f.write_str("invalid PEM"),
            Self::UnexpectedPemLabel => f.write_str("unexpected PEM label"),
            Self::Truncated => f.write_str("truncated DER"),
            Self::MalformedDer => f.write_str("malformed DER key structure"),
            Self::NonCanonicalDer => f.write_str("non-canonical DER length"),
            Self::TrailingData => f.write_str("trailing data after a DER structure"),
            Self::UnknownAlgorithm => f.write_str("unknown key algorithm"),
            Self::UnexpectedParameters => f.write_str("unexpected algorithm parameters"),
            Self::UnsupportedAlgorithm(algorithm) => {
                write!(f, "{algorithm} is not enabled in this build")
            }
            Self::InvalidKeyLength {
                algorithm,
                expected,
                actual,
            } => write!(
                f,
                "invalid {algorithm} key length: expected {expected}, got {actual}"
            ),
            Self::InvalidKey(algorithm) => write!(f, "invalid {algorithm} key"),
            Self::SeedMismatch(algorithm) => {
                write!(f, "{algorithm} seed does not match the private key")
            }
            Self::PublicKeyMismatch(algorithm) => {
                write!(f, "{algorithm} public key does not match the private key")
            }
            Self::NoSeedForm(algorithm) => write!(f, "{algorithm} has no seed form"),
            Self::WrongAlgorithm { expected, actual } => {
                write!(f, "expected an {expected} key, got {actual}")
            }
        }
    }
}

impl core::error::Error for Error {}
