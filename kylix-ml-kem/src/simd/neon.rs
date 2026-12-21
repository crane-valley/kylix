//! NEON SIMD optimizations for ML-KEM (aarch64)
//!
//! This module provides NEON-accelerated implementations of performance-critical
//! operations. All operations maintain constant-time properties.
//!
//! # Performance
//!
//! NEON provides 128-bit registers, allowing:
//! - 8x i16 operations in parallel (ML-KEM's coefficient size)
//!
//! # Safety
//!
//! All functions require NEON support. This module is compiled only when the
//! `neon` target feature is enabled; otherwise the scalar fallback is used.

#![allow(clippy::cast_possible_truncation)]
#![allow(clippy::cast_sign_loss)]
// Use explicit a = a + b form for consistency with ntt.rs scalar implementation
#![allow(clippy::assign_op_pattern)]

#[cfg(target_arch = "aarch64")]
use core::arch::aarch64::*;

use crate::ntt::ZETAS;
use crate::params::common::N;
use crate::reduce::INV_N_MONT;

/// ML-KEM modulus q = 3329
const Q: i16 = 3329;

/// Q inverse mod 2^16: q^(-1) mod 2^16 = -3327
const QINV: i16 = -3327i16;

/// Barrett constant V: floor(2^26 / q + 0.5) = 20159
const BARRETT_V: i16 = 20159;

// ============================================================================
// Core reduction operations for 16-bit coefficients
// ============================================================================

/// Barrett reduction on eight lanes. Doubling cannot saturate because
/// the second multiplier is the fixed constant 20159.
///
/// # Safety
/// Requires NEON support.
#[target_feature(enable = "neon")]
#[inline]
unsafe fn barrett_reduce_8x(a: int16x8_t) -> int16x8_t {
    let high = vqdmulhq_s16(a, vdupq_n_s16(BARRETT_V));
    vmlsq_s16(a, vshrq_n_s16::<11>(high), vdupq_n_s16(Q))
}

/// Montgomery multiplication on 8 values in parallel.
///
/// Computes r = a * b * R^(-1) mod q for 8 coefficient pairs where R = 2^16.
///
/// # Safety
///
/// Requires NEON support.
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
#[inline]
unsafe fn montgomery_mul_8x(
    a: int16x8_t,
    b: int16x8_t,
    q: int16x8_t,
    qinv: int16x8_t,
) -> int16x8_t {
    // The low halves cancel exactly. Subtract before narrowing so both
    // products and the correction share one extraction of the high halves.
    let t = vmulq_s16(vmulq_s16(a, b), qinv);
    let lo = vmull_s16(vget_low_s16(a), vget_low_s16(b));
    let hi = vmull_high_s16(a, b);
    let lo = vmlsl_s16(lo, vget_low_s16(t), vget_low_s16(q));
    let hi = vmlsl_high_s16(hi, t, q);
    vshrn_high_n_s32::<16>(vshrn_n_s32::<16>(lo), hi)
}

// ============================================================================
// Butterfly operations
// ============================================================================

/// Forward NTT butterfly for len >= 8.
///
/// # Safety
///
/// Requires NEON support.
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn butterfly_neon(a: &mut [i16; N], start: usize, len: usize, zeta: i16) {
    let zeta_v = vdupq_n_s16(zeta);
    let q = vdupq_n_s16(Q);
    let qinv = vdupq_n_s16(QINV);

    let mut j = start;
    while j + 8 <= start + len {
        let a_lo = vld1q_s16(a.as_ptr().add(j));
        let a_hi = vld1q_s16(a.as_ptr().add(j + len));

        // t = zeta * a[j + len] (Montgomery multiplication)
        let t = montgomery_mul_8x(zeta_v, a_hi, q, qinv);

        // a[j] = a[j] + t
        let new_lo = vaddq_s16(a_lo, t);
        // a[j+len] = a[j] - t
        let new_hi = vsubq_s16(a_lo, t);

        vst1q_s16(a.as_mut_ptr().add(j), new_lo);
        vst1q_s16(a.as_mut_ptr().add(j + len), new_hi);

        j += 8;
    }

    // Scalar fallback for any remaining elements when len is not a multiple of 8.
    // In the ML-KEM NTT (N = 256), all len values >= 8 are powers of 2 and thus
    // multiples of 8, so this loop is not entered in current usage, but it is
    // kept for correctness if butterfly_neon is ever used with other lengths.
    while j < start + len {
        let t = crate::reduce::montgomery_mul(zeta, a[j + len]);
        a[j + len] = a[j] - t;
        a[j] = a[j] + t;
        j += 1;
    }
}

/// Inverse NTT butterfly for len >= 8.
///
/// # Safety
///
/// Requires NEON support.
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn inv_butterfly_neon(a: &mut [i16; N], start: usize, len: usize, zeta: i16) {
    let zeta_v = vdupq_n_s16(zeta);
    let q = vdupq_n_s16(Q);
    let qinv = vdupq_n_s16(QINV);

    let mut j = start;
    while j + 8 <= start + len {
        let t = vld1q_s16(a.as_ptr().add(j));
        let a_hi = vld1q_s16(a.as_ptr().add(j + len));

        // a[j] = barrett_reduce(t + a[j+len]) to prevent overflow
        let sum = vaddq_s16(t, a_hi);
        let new_lo = barrett_reduce_8x(sum);

        // a[j+len] = (t - a[j+len]) * zeta
        let diff = vsubq_s16(t, a_hi);
        let new_hi = montgomery_mul_8x(zeta_v, diff, q, qinv);

        vst1q_s16(a.as_mut_ptr().add(j), new_lo);
        vst1q_s16(a.as_mut_ptr().add(j + len), new_hi);

        j += 8;
    }

    // Scalar fallback for any remaining elements when len is not a multiple of 8.
    // In the ML-KEM NTT (N = 256), all len values >= 8 are powers of 2 and thus
    // multiples of 8, so this loop is not entered in current usage, but it is
    // kept for correctness if inv_butterfly_neon is ever used with other lengths.
    while j < start + len {
        let t = a[j];
        a[j] = crate::reduce::barrett_reduce(t.wrapping_add(a[j + len]));
        a[j + len] = crate::reduce::montgomery_mul(zeta, t.wrapping_sub(a[j + len]));
        j += 1;
    }
}

// ============================================================================
// NTT implementations
// ============================================================================

// Unzipping groups of len coefficients keeps one twiddle per butterfly.
const fn packed_zetas(len: usize, inverse: bool) -> [i16; N / 2] {
    let full = super::short_zetas(len, inverse);
    let mut table = [0; N / 2];
    let mut i = 0;
    while i < N / 2 {
        table[i] = full[2 * len * (i / len)];
        i += 1;
    }
    table
}

// SAFETY: NEON dispatch, two vectors per 16 coefficients and one per eight twiddles.
#[target_feature(enable = "neon")]
unsafe fn short_stages<const INVERSE: bool>(a: &mut [i16; N]) {
    let q = vdupq_n_s16(Q);
    let qinv = vdupq_n_s16(QINV);
    for (i, chunk) in a.chunks_exact_mut(16).enumerate() {
        let mut x = vld1q_s16(chunk.as_ptr());
        let mut y = vld1q_s16(chunk.as_ptr().add(8));
        macro_rules! stage {
            ($len:literal) => {{
                const FORWARD: [i16; N / 2] = packed_zetas($len, false);
                const BACKWARD: [i16; N / 2] = packed_zetas($len, true);
                let table = if INVERSE { &BACKWARD } else { &FORWARD };
                let z = vld1q_s16(table.as_ptr().add(i * 8));
                let (lo, hi) = if $len == 2 {
                    let x = vreinterpretq_s32_s16(x);
                    let y = vreinterpretq_s32_s16(y);
                    (
                        vreinterpretq_s16_s32(vuzp1q_s32(x, y)),
                        vreinterpretq_s16_s32(vuzp2q_s32(x, y)),
                    )
                } else {
                    (
                        vcombine_s16(vget_low_s16(x), vget_low_s16(y)),
                        vcombine_s16(vget_high_s16(x), vget_high_s16(y)),
                    )
                };
                let (sum, diff) = if INVERSE {
                    (
                        barrett_reduce_8x(vaddq_s16(lo, hi)),
                        montgomery_mul_8x(z, vsubq_s16(lo, hi), q, qinv),
                    )
                } else {
                    let t = montgomery_mul_8x(z, hi, q, qinv);
                    (vaddq_s16(lo, t), vsubq_s16(lo, t))
                };
                if $len == 2 {
                    let sum = vreinterpretq_s32_s16(sum);
                    let diff = vreinterpretq_s32_s16(diff);
                    x = vreinterpretq_s16_s32(vzip1q_s32(sum, diff));
                    y = vreinterpretq_s16_s32(vzip2q_s32(sum, diff));
                } else {
                    x = vcombine_s16(vget_low_s16(sum), vget_low_s16(diff));
                    y = vcombine_s16(vget_high_s16(sum), vget_high_s16(diff));
                }
            }};
        }
        if INVERSE {
            stage!(2);
            stage!(4);
        } else {
            stage!(4);
            stage!(2);
        }
        vst1q_s16(chunk.as_mut_ptr(), x);
        vst1q_s16(chunk.as_mut_ptr().add(8), y);
    }
}

/// Forward NTT using NEON.
///
/// # Safety
///
/// Requires NEON support.
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
pub unsafe fn ntt_neon(a: &mut [i16; N]) {
    let mut k: usize = 1;
    let mut len: usize = 128;

    // len >= 8: use SIMD
    while len >= 8 {
        let mut start: usize = 0;
        while start < N {
            let zeta = ZETAS[k];
            k += 1;
            butterfly_neon(a, start, len, zeta);
            start += 2 * len;
        }
        len >>= 1;
    }

    short_stages::<false>(a);
}

/// Inverse NTT using NEON.
///
/// # Safety
///
/// Requires NEON support.
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
pub unsafe fn inv_ntt_neon(a: &mut [i16; N]) {
    short_stages::<true>(a);
    let mut k: usize = 31;

    // len >= 8: use SIMD
    let mut len: usize = 8;
    while len <= 128 {
        let mut start: usize = 0;
        while start < N {
            let zeta = -ZETAS[k];
            k = k.wrapping_sub(1);
            inv_butterfly_neon(a, start, len, zeta);
            start += 2 * len;
        }
        len <<= 1;
    }

    // Multiply by N^(-1) in Montgomery form using SIMD
    let inv_n = vdupq_n_s16(INV_N_MONT);
    let q = vdupq_n_s16(Q);
    let qinv = vdupq_n_s16(QINV);

    for i in (0..N).step_by(8) {
        let va = vld1q_s16(a.as_ptr().add(i));
        let vr = montgomery_mul_8x(inv_n, va, q, qinv);
        vst1q_s16(a.as_mut_ptr().add(i), vr);
    }
}

// ============================================================================
// Basemul SIMD operations
// ============================================================================

/// Accumulate polynomial basemul: r += a * b in NTT domain using NEON.
///
/// Deinterleaved loads put eight independent coefficient pairs in each batch.
///
/// # Safety
///
/// Requires NEON support.
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
pub unsafe fn poly_basemul_acc_neon(r: &mut [i16; N], a: &[i16; N], b: &[i16; N]) {
    let q = vdupq_n_s16(Q);
    let qinv = vdupq_n_s16(QINV);

    const TWIDDLES: [i16; N / 2] = {
        let mut table = [0; N / 2];
        let mut i = 0;
        while i < N / 4 {
            table[2 * i] = ZETAS[N / 4 + i];
            table[2 * i + 1] = -ZETAS[N / 4 + i];
            i += 1;
        }
        table
    };

    // Each load/store spans exactly 16 coefficients or eight twiddles.
    for i in (0..N).step_by(16) {
        let a = vld2q_s16(a.as_ptr().add(i));
        let b = vld2q_s16(b.as_ptr().add(i));
        let acc = vld2q_s16(r.as_ptr().add(i));
        let z = vld1q_s16(TWIDDLES.as_ptr().add(i / 2));

        let high = montgomery_mul_8x(a.1, b.1, q, qinv);
        let even = vaddq_s16(
            vaddq_s16(acc.0, montgomery_mul_8x(a.0, b.0, q, qinv)),
            montgomery_mul_8x(high, z, q, qinv),
        );
        let odd = vaddq_s16(
            vaddq_s16(acc.1, montgomery_mul_8x(a.0, b.1, q, qinv)),
            montgomery_mul_8x(a.1, b.0, q, qinv),
        );
        vst2q_s16(r.as_mut_ptr().add(i), int16x8x2_t(even, odd));
    }
}

// A 24-byte load separates the three bytes of eight ByteDecode12 pairs.
// The middle byte contributes its low nibble to even and high nibble to odd.
#[inline]
unsafe fn unpack_12(bytes: *const u8) -> (uint16x8_t, uint16x8_t) {
    let groups = vld3_u8(bytes);
    let middle = vmovl_u8(groups.1);
    let even = vorrq_u16(
        vmovl_u8(groups.0),
        vshlq_n_u16::<8>(vandq_u16(middle, vdupq_n_u16(15))),
    );
    let odd = vorrq_u16(vshrq_n_u16::<4>(middle), vshll_n_u8::<4>(groups.2));
    (even, odd)
}

// SAFETY: requires NEON. Each access spans a full group of eight coefficients.
#[target_feature(enable = "neon")]
pub(super) unsafe fn reduce(coeffs: &mut [i16; N]) {
    let v = vdupq_n_s16(BARRETT_V);
    let q = vdupq_n_s16(Q);
    for chunk in coeffs.chunks_exact_mut(8) {
        let ptr = chunk.as_mut_ptr();
        let a = vld1q_s16(ptr);
        // SQDMULH shifts by 15. Round the remaining 11 bits as in barrett_reduce.
        let t = vrshrq_n_s16::<11>(vqdmulhq_s16(a, v));
        vst1q_s16(ptr, vmlsq_s16(a, t, q));
    }
}

// SAFETY: requires NEON. Each iteration accesses a complete eight-lane group.
#[target_feature(enable = "neon")]
pub(super) unsafe fn reduce_full(coeffs: &mut [i16; N]) {
    let q = vdupq_n_u16(Q as u16);
    for chunk in coeffs.chunks_exact_mut(8) {
        let ptr = chunk.as_mut_ptr();
        let x = vreinterpretq_u16_s16(barrett_reduce_8x(vld1q_s16(ptr)));
        // The floor quotient can leave q for a negative multiple of q.
        vst1q_s16(ptr, vreinterpretq_s16_u16(vminq_u16(x, vsubq_u16(x, q))));
    }
}

// SAFETY: requires NEON.
#[target_feature(enable = "neon")]
pub(super) unsafe fn to_mont(coeffs: &mut [i16; N]) {
    let r2 = vdupq_n_s16(crate::reduce::MONT_R2 as i16);
    let q = vdupq_n_s16(Q);
    let qinv = vdupq_n_s16(QINV);
    for chunk in coeffs.chunks_exact_mut(8) {
        let ptr = chunk.as_mut_ptr();
        vst1q_s16(ptr, montgomery_mul_8x(vld1q_s16(ptr), r2, q, qinv));
    }
}

// SAFETY: requires NEON. Each 16-coefficient input produces exactly 24 bytes.
#[target_feature(enable = "neon")]
pub(super) unsafe fn encode_12(coeffs: &[i16; N], bytes: &mut [u8; 384]) {
    for i in 0..N / 16 {
        let pair = vld2q_u16(coeffs.as_ptr().add(i * 16).cast());
        let low = vmovn_u16(pair.0);
        let middle = vmovn_u16(vorrq_u16(
            vshrq_n_u16::<8>(pair.0),
            vshlq_n_u16::<4>(pair.1),
        ));
        let high = vshrn_n_u16::<4>(pair.1);
        vst3_u8(
            bytes.as_mut_ptr().add(i * 24),
            uint8x8x3_t(low, middle, high),
        );
    }
}

// Each 12-bit field contains two eta-3 coefficients. Counting the low
// three bits of each half leaves the high byte of every u16 clear.
#[target_feature(enable = "neon")]
pub(super) unsafe fn cbd3(bytes: &[u8], coeffs: &mut [i16; N]) {
    debug_assert_eq!(bytes.len(), 192);
    let count =
        |x| vreinterpretq_s16_u8(vcntq_u8(vreinterpretq_u8_u16(vandq_u16(x, vdupq_n_u16(7)))));
    let diff = |x| vsubq_s16(count(x), count(vshrq_n_u16::<3>(x)));
    for (src, dst) in bytes.chunks_exact(24).zip(coeffs.chunks_exact_mut(32)) {
        let (a, b) = unpack_12(src.as_ptr());
        vst4q_s16(
            dst.as_mut_ptr(),
            int16x8x4_t(
                diff(a),
                diff(vshrq_n_u16::<6>(a)),
                diff(b),
                diff(vshrq_n_u16::<6>(b)),
            ),
        );
    }
}

pub(super) fn decode_12(bytes: &[u8; 384], coeffs: &mut [i16; N]) {
    // SAFETY: NEON is enabled for this module. Each group reads 24 bytes
    // and writes 16 coefficients, exactly covering both arrays.
    unsafe {
        let q = vdupq_n_u16(Q as u16);
        // Fixed offsets also avoid length division in unoptimized decoders.
        for i in 0..N / 16 {
            let (even, odd) = unpack_12(bytes.as_ptr().add(24 * i));
            // A 12-bit input is below 2q. Underflow wraps above the input.
            let even = vminq_u16(even, vsubq_u16(even, q));
            let odd = vminq_u16(odd, vsubq_u16(odd, q));
            vst2q_s16(
                coeffs.as_mut_ptr().add(16 * i),
                int16x8x2_t(vreinterpretq_s16_u16(even), vreinterpretq_s16_u16(odd)),
            );
        }
    }
}

pub(super) fn max_12(bytes: &[u8]) -> u16 {
    debug_assert_eq!(bytes.len() % 24, 0);
    // SAFETY: NEON is enabled and every load has 24 bytes available.
    unsafe {
        let mut max = vdupq_n_u16(0);
        for group in bytes.chunks_exact(24) {
            let (even, odd) = unpack_12(group.as_ptr());
            max = vmaxq_u16(max, vmaxq_u16(even, odd));
        }
        vmaxvq_u16(max)
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
#[cfg(target_arch = "aarch64")]
mod tests {
    use super::*;

    #[test]
    fn reductions_match_signed_scalar_arithmetic() {
        for base in (i16::MIN as i32..=i16::MAX as i32).step_by(8) {
            let a: [i16; 8] = core::array::from_fn(|i| (base + i as i32) as i16);
            let b = a.map(|x| x.wrapping_mul(113).wrapping_add(17));
            let mut product = [0; 8];
            let mut reduced = [0; 8];
            // SAFETY: this module requires NEON and each array has eight lanes.
            unsafe {
                let x = vld1q_s16(a.as_ptr());
                let y = vld1q_s16(b.as_ptr());
                let p = montgomery_mul_8x(x, y, vdupq_n_s16(Q), vdupq_n_s16(QINV));
                vst1q_s16(product.as_mut_ptr(), p);
                vst1q_s16(reduced.as_mut_ptr(), barrett_reduce_8x(x));
            }
            for i in 0..8 {
                assert_eq!(product[i], crate::reduce::montgomery_mul(a[i], b[i]));
                let quotient = (i32::from(a[i]) * i32::from(BARRETT_V)) >> 26;
                assert_eq!(
                    i32::from(reduced[i]),
                    i32::from(a[i]) - quotient * i32::from(Q)
                );
            }
        }
    }

    #[test]
    fn test_ntt_simd_equivalence() {
        // Create test polynomial
        let mut poly_simd = [0i16; N];
        let mut poly_scalar = [0i16; N];
        for i in 0..N {
            let val = ((i * 173 + 31) % 6657) as i16 - 3328;
            poly_simd[i] = val;
            poly_scalar[i] = val;
        }

        // SIMD NTT
        unsafe {
            ntt_neon(&mut poly_simd);
        }

        // Scalar NTT (call scalar function directly to avoid SIMD dispatch)
        crate::ntt::ntt_scalar(&mut poly_scalar);

        assert_eq!(poly_simd, poly_scalar, "NTT SIMD vs scalar mismatch");
    }

    #[test]
    fn test_inv_ntt_simd_equivalence() {
        // Create test polynomial in NTT domain
        let mut poly_simd = [0i16; N];
        let mut poly_scalar = [0i16; N];
        for i in 0..N {
            let val = ((i * 233 + 47) % 6657) as i16 - 3328;
            poly_simd[i] = val;
            poly_scalar[i] = val;
        }

        // SIMD inverse NTT
        unsafe {
            inv_ntt_neon(&mut poly_simd);
        }

        // Scalar inverse NTT (call scalar function directly to avoid SIMD dispatch)
        crate::ntt::inv_ntt_scalar(&mut poly_scalar);

        // Compare mod Q (SIMD and scalar may use different canonical forms)
        for i in 0..N {
            let simd_val = crate::reduce::barrett_reduce_full(poly_simd[i]);
            let scalar_val = crate::reduce::barrett_reduce_full(poly_scalar[i]);
            assert_eq!(
                simd_val, scalar_val,
                "INVNTT SIMD vs scalar mismatch at index {}: {} vs {}",
                i, poly_simd[i], poly_scalar[i]
            );
        }
    }

    #[test]
    fn test_poly_basemul_acc_simd_equivalence() {
        let mut a = [0i16; N];
        let mut b = [0i16; N];
        let mut r_init = [0i16; N];
        for i in 0..N {
            a[i] = ((i * 173 + 31) % 6657) as i16 - 3328;
            b[i] = ((i * 233 + 47) % 6657) as i16 - 3328;
            r_init[i] = ((i * 7 + 3) % 3329) as i16;
        }

        let mut r_simd = r_init;
        unsafe {
            poly_basemul_acc_neon(&mut r_simd, &a, &b);
        }

        let a_poly = crate::poly::Poly::from_coeffs(a);
        let b_poly = crate::poly::Poly::from_coeffs(b);
        let mut r_poly = crate::poly::Poly::from_coeffs(r_init);
        crate::poly::poly_basemul_acc_scalar(&mut r_poly, &a_poly, &b_poly);

        // Compare mod q: lanes may hold different representatives
        for (i, (&simd, &scalar)) in r_simd.iter().zip(r_poly.coeffs.iter()).enumerate() {
            assert_eq!(
                crate::reduce::barrett_reduce_full(simd),
                crate::reduce::barrett_reduce_full(scalar),
                "poly_basemul_acc NEON vs scalar mismatch at index {}: {} vs {}",
                i,
                simd,
                scalar
            );
        }
    }

    #[test]
    fn test_ntt_roundtrip() {
        // Create test polynomial
        let mut poly = [0i16; N];
        for (i, coeff) in poly.iter_mut().enumerate() {
            *coeff = ((i * 13 + 7) % 3329) as i16;
        }
        let original = poly;

        // Forward NTT then inverse NTT
        unsafe {
            ntt_neon(&mut poly);
            inv_ntt_neon(&mut poly);
        }

        // Result should match original (after from_mont conversion)
        for (i, (&coeff, &orig)) in poly.iter().zip(original.iter()).enumerate() {
            let result = crate::reduce::barrett_reduce_full(crate::reduce::from_mont(coeff));
            let expected = crate::reduce::barrett_reduce_full(orig);
            assert_eq!(result, expected, "Roundtrip mismatch at index {}", i);
        }
    }
}
