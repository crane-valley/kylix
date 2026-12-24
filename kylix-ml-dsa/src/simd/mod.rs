//! SIMD optimizations for ML-DSA
//!
//! This module provides platform-specific SIMD implementations for
//! performance-critical operations while maintaining constant-time properties.
//!
//! # Supported Platforms
//!
//! - **x86_64**: AVX2 (8x i32), optional AVX-512F (16x i32)
//! - **aarch64**: NEON (128-bit, 4x i32)
//! - **wasm32**: SIMD128 (128-bit, 4x i32)
//!
//! # Safety
//!
//! This module contains unsafe code for SIMD intrinsics. All functions
//! are marked with appropriate `#[target_feature]` attributes and safety
//! documentation.

#![allow(unsafe_code)]
#![allow(unsafe_op_in_unsafe_fn)]

use crate::poly::N;

#[cfg(all(
    feature = "simd",
    target_endian = "little",
    any(
        target_arch = "x86_64",
        all(target_arch = "aarch64", target_feature = "neon")
    )
))]
pub(crate) mod xof;

#[cfg(any(
    target_arch = "x86_64",
    all(target_arch = "aarch64", target_feature = "neon")
))]
pub(crate) mod dot;
#[cfg(any(
    target_arch = "x86_64",
    all(target_arch = "aarch64", target_feature = "neon")
))]
mod transform;

#[cfg(target_arch = "x86_64")]
mod avx512;
#[cfg(target_arch = "x86_64")]
pub(crate) use avx512::inverse_product;
#[cfg(target_arch = "x86_64")]
pub(crate) mod rounding;
#[cfg(target_arch = "x86_64")]
pub(crate) mod vbmi;

#[cfg(any(
    target_arch = "x86_64",
    all(target_arch = "aarch64", target_feature = "neon")
))]
pub(crate) mod norm;

// Platform-specific implementations
#[cfg(target_arch = "x86_64")]
mod avx2;
#[cfg(target_arch = "x86_64")]
pub(crate) mod single;

#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
mod neon;

#[cfg(target_arch = "wasm32")]
mod wasm;

// Generate has_avx2() / has_neon() detection functions
kylix_core::define_has_avx2!();

/// Check if SIMD128 is available (wasm32).
///
/// Returns true if compiled with simd128 target feature.
// Availability probe kept for parity with has_avx2()/has_neon(); the wasm
// dispatch arms test cfg(target_feature = "simd128") directly.
#[allow(dead_code)]
#[cfg(target_arch = "wasm32")]
#[inline]
pub const fn has_simd128() -> bool {
    cfg!(target_feature = "simd128")
}

// Pointwise multiplication dispatch (Pattern B: avx2 + neon + wasm)
kylix_core::define_simd_dispatch! {
    pub fn pointwise_mul(r: &mut [i32; N], a: &[i32; N], b: &[i32; N]) -> bool;
    avx2: avx2::pointwise_mul(r, a, b),
    neon: neon::pointwise_mul(r, a, b),
    wasm: wasm::pointwise_mul(r, a, b)
}

kylix_core::define_simd_dispatch! {
    pub fn pointwise_mul_acc(r: &mut [i32; N], a: &[i32; N], b: &[i32; N]) -> bool;
    avx2: avx2::pointwise_mul_acc(r, a, b),
    neon: neon::pointwise_mul_acc(r, a, b),
    wasm: wasm::pointwise_mul_acc(r, a, b)
}

// NTT dispatch (Pattern A: avx2 + neon)
kylix_core::define_simd_dispatch! {
    pub fn ntt(a: &mut [i32; N]) -> bool;
    avx2: avx512::transform::<false>(a),
    neon: neon::ntt_neon(a)
}

kylix_core::define_simd_dispatch! {
    pub fn inv_ntt(a: &mut [i32; N]) -> bool;
    avx2: avx512::transform::<true>(a),
    neon: neon::inv_ntt_neon(a)
}

// Barrett reduction dispatch (Pattern C: avx2 only)
kylix_core::define_simd_dispatch! {
    pub fn reduce(a: &mut [i32; N]) -> bool;
    avx2: avx2::reduce_avx2(a)
}

kylix_core::define_simd_dispatch! {
    pub fn caddq(a: &mut [i32; N]) -> bool;
    avx2: avx2::caddq_avx2(a)
}

#[cfg(any(
    target_arch = "x86_64",
    all(
        target_arch = "aarch64",
        target_feature = "neon",
        target_endian = "little"
    )
))]
pub(crate) mod unpack;
