//! ML-DSA (FIPS 204) Implementation
//!
//! This crate provides a pure Rust implementation of the ML-DSA digital signature
//! algorithm as specified in FIPS 204.
//!
//! # Supported Parameter Sets
//!
//! | Variant | Security Level | Public Key | Signature |
//! |---------|----------------|------------|-----------|
//! | ML-DSA-44 | Level 2 | 1,312 bytes | 2,420 bytes |
//! | ML-DSA-65 | Level 3 | 1,952 bytes | 3,309 bytes |
//! | ML-DSA-87 | Level 5 | 2,592 bytes | 4,627 bytes |
//!
//! # Example
//!
//! ```no_run
//! # #[cfg(feature = "ml-dsa-65")]
//! # {
//! use kylix_ml_dsa::MlDsa65;
//! use kylix_core::Signer;
//!
//! let mut rng = rand::rng();
//! let (sk, pk) = MlDsa65::keygen(&mut rng).unwrap();
//!
//! let message = b"Hello, post-quantum world!";
//! let signature = MlDsa65::sign(&sk, message).unwrap();
//!
//! assert!(MlDsa65::verify(&pk, message, &signature).is_ok());
//!
//! // Reuse the public matrix across signatures made with this key.
//! let prepared: kylix_ml_dsa::ml_dsa_65::PreparedSigningKey<'_> = sk.prepare().unwrap();
//! assert_eq!(prepared.sign(message).unwrap().as_bytes(), signature.as_bytes());
//!
//! // The chunk boundaries need not match between signing and verification.
//! let mut signing = prepared.signing_context();
//! for chunk in message.chunks(5) {
//!     signing.update(chunk);
//! }
//! let streamed = signing.finish().unwrap();
//! assert_eq!(streamed.as_bytes(), signature.as_bytes());
//! let mut verifying = pk.verification_context(&streamed).unwrap();
//! for chunk in message.chunks(7) {
//!     verifying.update(chunk);
//! }
//! verifying.finish().unwrap();
//! # }
//! ```
//!
//! # Keeping the seed
//!
//! `keygen` returns only the expanded keys. To store the 32-byte seed instead,
//! generate it first and expand it when needed.
//!
//! ```
//! # #[cfg(feature = "ml-dsa-65")]
//! # {
//! use kylix_ml_dsa::{MlDsa65, Seed};
//!
//! let seed = Seed::generate(&mut rand::rng());
//! let (sk, pk) = MlDsa65::keygen_from_seed(&seed);
//!
//! let restored = Seed::from_bytes(seed.as_bytes()).unwrap();
//! assert_eq!(MlDsa65::keygen_from_seed(&restored).1.as_bytes(), pk.as_bytes());
//! assert_eq!(sk.verification_key().unwrap().as_bytes(), pk.as_bytes());
//! # }
//! ```

#![cfg_attr(not(feature = "std"), no_std)]
#![deny(unsafe_code)]
#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::unwrap_used, clippy::expect_used)]
#![warn(missing_docs, clippy::pedantic)]
#![allow(
    clippy::many_single_char_names,
    clippy::similar_names,
    clippy::too_many_arguments,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap,
    clippy::cast_lossless,
    clippy::module_name_repetitions,
    clippy::unreadable_literal,
    clippy::must_use_candidate,
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    clippy::doc_markdown,
    clippy::wildcard_imports,
    clippy::too_many_lines,
    clippy::items_after_statements,
    clippy::needless_borrow,
    clippy::needless_range_loop,
    clippy::assign_op_pattern,
    clippy::precedence,
    clippy::large_types_passed_by_value,
    clippy::manual_range_contains,
    clippy::redundant_closure_for_method_calls,
    clippy::uninlined_format_args,
    clippy::unnecessary_cast
)]

#[cfg(not(feature = "std"))]
extern crate alloc;

mod hash;
mod ntt;
mod packing;
/// ML-DSA parameter constants for all variants.
pub mod params;
mod poly;
mod polyvec;
mod reduce;
mod rounding;
mod sample;
#[cfg(any(feature = "ml-dsa-44", feature = "ml-dsa-65", feature = "ml-dsa-87"))]
mod seed;
// Public only for the ACVP vectors, the fuzz targets and the timing harness. The
// functions take the formatted message M' of FIPS 204, not M.
#[doc(hidden)]
pub mod sign;
#[cfg(any(feature = "ml-dsa-44", feature = "ml-dsa-65", feature = "ml-dsa-87"))]
mod types;

#[cfg(feature = "simd")]
pub(crate) mod simd;

#[cfg(feature = "ml-dsa-44")]
pub mod ml_dsa_44;
#[cfg(feature = "ml-dsa-65")]
pub mod ml_dsa_65;
#[cfg(feature = "ml-dsa-87")]
pub mod ml_dsa_87;

#[cfg(any(feature = "ml-dsa-44", feature = "ml-dsa-65", feature = "ml-dsa-87"))]
pub use seed::Seed;

#[cfg(feature = "ml-dsa-44")]
pub use ml_dsa_44::MlDsa44;
#[cfg(feature = "ml-dsa-65")]
pub use ml_dsa_65::MlDsa65;
#[cfg(feature = "ml-dsa-87")]
pub use ml_dsa_87::MlDsa87;

/// Deprecated alias for [`ml_dsa_44`].
#[cfg(feature = "ml-dsa-44")]
#[deprecated(since = "0.5.0", note = "renamed to `ml_dsa_44`")]
pub mod dsa44 {
    pub use crate::ml_dsa_44::*;
}

/// Deprecated alias for [`ml_dsa_65`].
///
/// ```no_run
/// #[allow(deprecated)]
/// use kylix_ml_dsa::dsa65; // prefer `kylix_ml_dsa::ml_dsa_65`
/// let _: Option<dsa65::SigningKey> = None;
/// ```
#[cfg(feature = "ml-dsa-65")]
#[deprecated(since = "0.5.0", note = "renamed to `ml_dsa_65`")]
pub mod dsa65 {
    pub use crate::ml_dsa_65::*;
}

/// Deprecated alias for [`ml_dsa_87`].
#[cfg(feature = "ml-dsa-87")]
#[deprecated(since = "0.5.0", note = "renamed to `ml_dsa_87`")]
pub mod dsa87 {
    pub use crate::ml_dsa_87::*;
}

pub use kylix_core::{Error, Result, Signer};
