#![cfg_attr(feature = "ml-kem-768", doc = include_str!("../README.md"))]
#![cfg_attr(not(feature = "std"), no_std)]
#![warn(clippy::all)]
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
// Public only for the ACVP vectors, the fuzz targets and the timing harness.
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
