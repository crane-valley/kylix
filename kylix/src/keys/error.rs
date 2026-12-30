use core::fmt;

use super::Algorithm;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    InvalidPem,
    UnexpectedPemLabel,
    Truncated,
    MalformedDer,
    NonCanonicalDer,
    TrailingData,
    UnknownAlgorithm,
    UnexpectedParameters,
    UnsupportedAlgorithm(Algorithm),
    InvalidKeyLength {
        algorithm: Algorithm,
        expected: usize,
        actual: usize,
    },
    InvalidKey(Algorithm),
    SeedMismatch(Algorithm),
    PublicKeyMismatch(Algorithm),
    NoSeedForm(Algorithm),
    WrongAlgorithm {
        expected: Algorithm,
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
