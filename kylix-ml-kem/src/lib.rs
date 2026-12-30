//! # ML-KEM (FIPS 203)
//!
//! Implementation of the Module-Lattice-Based Key Encapsulation Mechanism
//! as specified in [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final).
//!
//! ## Parameter Sets
//!
//! | Parameter Set | Security Level | Public Key | Ciphertext | Shared Secret |
//! |---------------|----------------|------------|------------|---------------|
//! | ML-KEM-512    | 1 (128-bit)    | 800 bytes  | 768 bytes  | 32 bytes      |
//! | ML-KEM-768    | 3 (192-bit)    | 1184 bytes | 1088 bytes | 32 bytes      |
//! | ML-KEM-1024   | 5 (256-bit)    | 1568 bytes | 1568 bytes | 32 bytes      |
//!
//! ## Example
//!
//! ```no_run
//! # #[cfg(feature = "ml-kem-768")]
//! # fn main() -> kylix_core::Result<()> {
//! use kylix_ml_kem::{MlKem768, Kem};
//! use rand::rng;
//!
//! let (dk, ek) = MlKem768::keygen(&mut rng())?;
//! let (ct, ss_sender) = MlKem768::encaps(&ek, &mut rng())?;
//! let ss_receiver = MlKem768::decaps(&dk, &ct)?;
//!
//! assert_eq!(ss_sender.as_ref(), ss_receiver.as_ref());
//! # Ok(())
//! # }
//! # #[cfg(not(feature = "ml-kem-768"))]
//! # fn main() {}
//! ```
//!
//! ## Keeping the seed
//!
//! `keygen` returns only the expanded keys. To store the 64-byte seed instead,
//! generate it first and expand it when needed.
//!
//! ```
//! # #[cfg(feature = "ml-kem-768")]
//! # fn main() -> kylix_core::Result<()> {
//! use kylix_ml_kem::{MlKem768, Seed};
//!
//! let seed = Seed::generate(&mut rand::rng());
//! let (dk, ek) = MlKem768::keygen_from_seed(&seed);
//!
//! let restored = Seed::from_bytes(seed.as_bytes())?;
//! assert_eq!(MlKem768::keygen_from_seed(&restored).1.as_bytes(), ek.as_bytes());
//! assert_eq!(dk.encapsulation_key()?.as_bytes(), ek.as_bytes());
//! # Ok(())
//! # }
//! # #[cfg(not(feature = "ml-kem-768"))]
//! # fn main() {}
//! ```
//!
//! ## Repeated operations with one key
//!
//! Each prepared key borrows the original key and stores its public matrix
//! inline. Preparation checks the key once. Each encapsulation still needs
//! fresh randomness and each decapsulation still processes the full ciphertext.
//!
//! ```
//! # #[cfg(feature = "ml-kem-768")]
//! # fn main() -> kylix_core::Result<()> {
//! use kylix_ml_kem::{Kem, MlKem768};
//! let mut rng = rand::rng();
//! let (dk, ek) = MlKem768::keygen(&mut rng)?;
//! let sender = ek.prepare()?;
//! let receiver = dk.prepare()?;
//! for _ in 0..8 {
//!     let (ct, sent) = sender.encaps(&mut rng)?;
//!     let received = receiver.decaps(&ct)?;
//!     assert_eq!(sent.as_ref(), received.as_ref());
//! }
//! # Ok(())
//! # }
//! # #[cfg(not(feature = "ml-kem-768"))]
//! # fn main() {}
//! ```

#![cfg_attr(not(feature = "std"), no_std)]
#![warn(missing_docs)]
#![warn(clippy::all)]
// Denied unconditionally: only the simd module opts back in with a narrow
// allow, so enabling the simd feature no longer lifts the lint crate-wide.
#![deny(unsafe_code)]
#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

#[cfg(not(feature = "std"))]
extern crate alloc;

mod encode;
mod hash;
mod k_pke;
#[cfg(test)]
mod kat;
/// Low-level KEM functions, kept public only for ACVP vectors and timing
/// harnesses that need deterministic entry points.
///
/// Use `MlKem512`, `MlKem768`, or `MlKem1024` instead. This module is hidden
/// from rustdoc to discourage use; it is still part of the public API surface,
/// so changes to it remain semver-breaking.
#[doc(hidden)]
pub mod kem;
mod matrix;
mod ntt;
mod params;
mod poly;
mod polyvec;
mod reduce;
mod sample;
#[cfg(any(
    feature = "ml-kem-512",
    feature = "ml-kem-768",
    feature = "ml-kem-1024"
))]
mod seed;
#[cfg(any(
    feature = "ml-kem-512",
    feature = "ml-kem-768",
    feature = "ml-kem-1024"
))]
mod types;

#[cfg(feature = "simd")]
mod simd;

#[cfg(feature = "ml-kem-1024")]
pub mod ml_kem_1024;
#[cfg(feature = "ml-kem-512")]
pub mod ml_kem_512;
#[cfg(feature = "ml-kem-768")]
pub mod ml_kem_768;

pub use kylix_core::Kem;
pub use poly::Poly;
#[cfg(any(
    feature = "ml-kem-512",
    feature = "ml-kem-768",
    feature = "ml-kem-1024"
))]
pub use seed::Seed;

#[cfg(feature = "ml-kem-1024")]
pub use ml_kem_1024::MlKem1024;
#[cfg(feature = "ml-kem-512")]
pub use ml_kem_512::MlKem512;
#[cfg(feature = "ml-kem-768")]
pub use ml_kem_768::MlKem768;
