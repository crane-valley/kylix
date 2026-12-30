//! # Kylix Core
//!
//! Core traits and utilities for the Kylix post-quantum cryptography library.
//!
//! This crate provides:
//! - Common error types
//! - Cryptographic primitive traits (`Kem`, `Signer`)
//! - Modular arithmetic macros for lattice-based cryptography
//! - NTT (Number Theoretic Transform) macros for polynomial multiplication
//! - SIMD dispatch macros for platform-specific optimizations
//! - Secure memory handling with zeroize integration
//! - SHA3 and SHAKE whose Keccak state is wiped on drop ([`hash`])
//! - Keccak permutations of several states at once ([`lanes`])

#![cfg_attr(not(feature = "std"), no_std)]
#![warn(missing_docs)]
#![warn(clippy::all)]
#![deny(unsafe_code)]
#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

mod bytes;
mod error;
pub mod hash;
pub mod lanes;
mod ntt;
mod reduce;
mod simd;
mod traits;

pub use error::{Error, Result};
pub use traits::{Kem, Signer};

/// Re-export zeroize for convenience.
pub use zeroize::{Zeroize, ZeroizeOnDrop};
