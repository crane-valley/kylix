#![cfg_attr(feature = "ml-dsa-65", doc = include_str!("../README.md"))]
#![cfg_attr(not(feature = "std"), no_std)]
#![deny(unsafe_code)]
#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::unwrap_used, clippy::expect_used)]
#![warn(clippy::pedantic)]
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

#[cfg(feature = "ml-dsa-44")]
#[deprecated(since = "0.5.0", note = "renamed to `ml_dsa_44`")]
pub mod dsa44 {
    pub use crate::ml_dsa_44::*;
}

#[cfg(feature = "ml-dsa-65")]
#[deprecated(since = "0.5.0", note = "renamed to `ml_dsa_65`")]
pub mod dsa65 {
    pub use crate::ml_dsa_65::*;
}

#[cfg(feature = "ml-dsa-87")]
#[deprecated(since = "0.5.0", note = "renamed to `ml_dsa_87`")]
pub mod dsa87 {
    pub use crate::ml_dsa_87::*;
}

pub use kylix_core::{Error, Result, Signer};
