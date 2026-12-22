//! SIMD optimizations for ML-KEM
//!
//! This module provides platform-specific SIMD implementations for
//! performance-critical operations while maintaining constant-time properties.
//!
//! # Supported Platforms
//!
//! - **x86_64**: AVX2 arithmetic, BMI1/2 single sponges, and AVX2 or
//!   AVX-512F/VL batched sponges (AVX-512 requires Rust 1.89+)
//! - **aarch64**: NEON (128-bit, 8x i16)
//!
//! # Key Advantage
//!
//! ML-KEM uses 16-bit coefficients (i16), allowing 16 parallel operations
//! per AVX2 instruction (vs 8 for ML-DSA's 32-bit coefficients).
//!
//! # Safety
//!
//! This module contains unsafe code for SIMD intrinsics. All functions
//! are marked with appropriate `#[target_feature]` attributes and safety
//! documentation.

#![allow(unsafe_code)]
#![allow(unsafe_op_in_unsafe_fn)]

use crate::params::common::N;
use crate::poly::Poly;

// Platform-specific implementations
#[cfg(target_arch = "x86_64")]
mod avx2;

#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
mod neon;

#[inline]
pub(crate) fn decode_12(bytes: &[u8; 384], poly: &mut Poly) -> bool {
    #[cfg(target_arch = "x86_64")]
    if has_avx2() {
        // SAFETY: AVX2 was detected above.
        unsafe { avx2::decode_12(bytes, &mut poly.coeffs) };
        return true;
    }
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    {
        neon::decode_12(bytes, &mut poly.coeffs);
        true
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        let _ = (bytes, poly);
        false
    }
}

#[inline]
pub(crate) fn max_12(bytes: &[u8]) -> Option<u16> {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    if bytes.len() % 24 == 0 {
        return Some(neon::max_12(bytes));
    }
    #[cfg(target_arch = "x86_64")]
    if bytes.len() % 24 == 0 && has_avx2() {
        // SAFETY: AVX2 and complete groups checked above.
        return Some(unsafe { avx2::max_12(bytes) });
    }
    let _ = bytes;
    None
}

// Generate has_avx2() / has_neon() detection functions
kylix_core::define_has_avx2!();

kylix_core::define_simd_dispatch! {
    pub fn encode_12(poly: &Poly, bytes: &mut [u8; 384]) -> bool;
    avx2: avx2::encode_12(&poly.coeffs, bytes),
    neon: neon::encode_12(&poly.coeffs, bytes)
}

/// Decode coefficients in (-q, q) when AVX2 is available.
#[cfg(target_arch = "x86_64")]
pub(crate) fn decode_message(poly: &Poly, m: &mut [u8; 32]) -> bool {
    if !has_avx2() {
        return false;
    }
    // SAFETY: AVX2 was detected above.
    unsafe { avx2::decode_message(&poly.coeffs, m) };
    true
}

#[cfg(target_arch = "x86_64")]
pub(crate) fn expand_message(m: &[u8; 32], poly: &mut Poly) -> bool {
    if !has_avx2() {
        return false;
    }
    // SAFETY: AVX2 was detected above.
    unsafe { avx2::expand_message(m, &mut poly.coeffs) };
    true
}

#[cfg(target_arch = "x86_64")]
/// Compress coefficients in (-q, q), as required by poly_compress.
pub(crate) fn compress_10(poly: &Poly, bytes: &mut [u8; 320]) -> bool {
    if !has_avx2() {
        return false;
    }
    // SAFETY: AVX2 was detected above.
    unsafe { avx2::compress_10(&poly.coeffs, bytes) };
    true
}

#[cfg(target_arch = "x86_64")]
pub(crate) fn decompress_10(bytes: &[u8; 320], poly: &mut Poly) -> bool {
    if !has_avx2() {
        return false;
    }
    // SAFETY: AVX2 was detected above.
    unsafe { avx2::decompress_10(bytes, &mut poly.coeffs) };
    true
}

#[cfg(target_arch = "x86_64")]
/// Compress coefficients in (-q, q), as required by poly_compress.
pub(crate) fn compress_11(poly: &Poly, bytes: &mut [u8; 352]) -> bool {
    if !has_avx2() {
        return false;
    }
    // SAFETY: AVX2 was detected above.
    unsafe { avx2::compress_11(&poly.coeffs, bytes) };
    true
}

#[cfg(target_arch = "x86_64")]
pub(crate) fn decompress_11(bytes: &[u8; 352], poly: &mut Poly) -> bool {
    if !has_avx2() {
        return false;
    }
    // SAFETY: AVX2 was detected above.
    unsafe { avx2::decompress_11(bytes, &mut poly.coeffs) };
    true
}

kylix_core::define_simd_dispatch! {
    pub fn reduce(poly: &mut Poly) -> bool;
    avx2: avx2::reduce(&mut poly.coeffs),
    neon: neon::reduce(&mut poly.coeffs)
}

kylix_core::define_simd_dispatch! {
    pub fn reduce_full(poly: &mut Poly) -> bool;
    avx2: avx2::reduce_full(&mut poly.coeffs),
    neon: neon::reduce_full(&mut poly.coeffs)
}

kylix_core::define_simd_dispatch! {
    pub fn to_mont(poly: &mut Poly) -> bool;
    avx2: avx2::to_mont(&mut poly.coeffs),
    neon: neon::to_mont(&mut poly.coeffs)
}

// NTT dispatch
kylix_core::define_simd_dispatch! {
    pub fn ntt(poly: &mut Poly) -> bool;
    avx2: avx2::ntt_avx2(&mut poly.coeffs),
    neon: neon::ntt_neon(&mut poly.coeffs)
}

kylix_core::define_simd_dispatch! {
    pub fn inv_ntt(poly: &mut Poly) -> bool;
    avx2: avx2::inv_ntt_avx2(&mut poly.coeffs),
    neon: neon::inv_ntt_neon(&mut poly.coeffs)
}

// Basemul accumulate dispatch
kylix_core::define_simd_dispatch! {
    pub fn poly_basemul_acc(r: &mut [i16; N], a: &[i16; N], b: &[i16; N]) -> bool;
    avx2: avx2::poly_basemul_acc_avx2(r, a, b),
    neon: neon::poly_basemul_acc_neon(r, a, b)
}

#[cfg(any(
    target_arch = "x86_64",
    all(target_arch = "aarch64", target_feature = "neon")
))]
mod shake;

#[cfg(target_arch = "x86_64")]
pub(crate) fn key_hash(input: &[u8]) -> Option<[u8; 32]> {
    shake::single::key_hash(input)
}

#[cfg(target_arch = "x86_64")]
pub(crate) use shake::mixed;

#[cfg(target_arch = "x86_64")]
pub(crate) use shake::bulk::{prepare_decaps, prepare_encaps};

pub(crate) fn sample_matrix<const K: usize>(
    rho: &[u8; 32],
    transpose: bool,
    out: &mut [[Poly; K]; K],
) -> bool {
    #[cfg(target_arch = "x86_64")]
    if !has_avx2() {
        return false;
    }
    #[cfg(any(
        target_arch = "x86_64",
        all(target_arch = "aarch64", target_feature = "neon")
    ))]
    {
        // SAFETY: AVX2 checked above or NEON enabled at compile time.
        unsafe {
            shake::matrix(rho, transpose, out);
        }
        true
    }
    #[cfg(not(any(
        target_arch = "x86_64",
        all(target_arch = "aarch64", target_feature = "neon")
    )))]
    {
        let _ = (rho, transpose, out);
        false
    }
}

kylix_core::define_simd_dispatch! {
    pub fn noise_512(seed:&[u8;32],first:&mut [Poly],second:&mut [Poly],last:Option<&mut Poly>) -> bool;
    avx2: shake::noise_512(seed,first,second,last),
    neon: shake::noise_512(seed,first,second,last)
}

kylix_core::define_simd_dispatch! {
    pub fn noise(seed:&[u8;32],first:&mut [Poly],second:&mut [Poly],last:Option<&mut Poly>) -> bool;
    avx2: shake::noise(seed,first,second,last),
    neon: shake::noise(seed,first,second,last)
}

kylix_core::define_simd_dispatch! {
    pub fn decapsulation_hashes(ek: &[u8], z: &[u8; 32], c: &[u8], h: &mut [u8; 32], j: &mut [u8; 32]) -> bool;
    avx2: shake::decapsulation_hashes(ek, z, c, h, j),
    neon: shake::decapsulation_hashes(ek, z, c, h, j)
}

// One copy of the twiddle per coefficient lets a shuffle select either
// half of each short butterfly without changing the coefficient layout.
#[cfg(any(
    target_arch = "x86_64",
    all(target_arch = "aarch64", target_feature = "neon")
))]
const fn short_zetas(len: usize, inverse: bool) -> [i16; N] {
    let mut z = [0; N];
    let mut i = 0;
    while i < N {
        let group = i / (2 * len);
        z[i] = if inverse {
            -crate::ntt::ZETAS[N / len - 1 - group]
        } else {
            crate::ntt::ZETAS[N / (2 * len) + group]
        };
        i += 1;
    }
    z
}
