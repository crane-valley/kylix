//! AVX2 SIMD optimizations for ML-DSA (x86_64)
//!
//! This module provides AVX2-accelerated implementations of performance-critical
//! operations. All operations maintain constant-time properties.
//!
//! # Performance
//!
//! AVX2 provides 256-bit registers, allowing:
//! - 8x i32 operations in parallel
//! - 4x i64 operations in parallel
//!
//! # Safety
//!
//! All functions require AVX2 support. Use `super::has_avx2()` to check availability.

#![allow(clippy::cast_possible_truncation)]
#![allow(clippy::cast_sign_loss)]

#[cfg(target_arch = "x86_64")]
use core::arch::x86_64::*;

use crate::poly::N;
use crate::reduce::{Q, QINV};

#[target_feature(enable = "avx2")]
#[inline]
unsafe fn montgomery_mul_8x(a: __m256i, b: __m256i) -> __m256i {
    super::transform::multiply(a, b, _mm256_mullo_epi32(b, _mm256_set1_epi32(QINV)))
}

/// Pointwise multiplication of two polynomials using AVX2.
///
/// Computes r[i] = a[i] * b[i] * R^(-1) mod q for all 256 coefficients.
///
/// # Safety
///
/// - Requires AVX2 support
/// - All arrays must have exactly N (256) elements
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
pub unsafe fn pointwise_mul(r: &mut [i32; N], a: &[i32; N], b: &[i32; N]) {
    for i in (0..N).step_by(8) {
        let va = _mm256_loadu_si256(a.as_ptr().add(i).cast());
        let vb = _mm256_loadu_si256(b.as_ptr().add(i).cast());

        let vr = montgomery_mul_8x(va, vb);

        _mm256_storeu_si256(r.as_mut_ptr().add(i).cast(), vr);
    }
}

/// Pointwise multiply-accumulate using AVX2.
///
/// Computes r[i] += a[i] * b[i] * R^(-1) mod q for all 256 coefficients.
///
/// # Safety
///
/// - Requires AVX2 support
/// - All arrays must have exactly N (256) elements
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
pub unsafe fn pointwise_mul_acc(r: &mut [i32; N], a: &[i32; N], b: &[i32; N]) {
    for i in (0..N).step_by(8) {
        let va = _mm256_loadu_si256(a.as_ptr().add(i).cast());
        let vb = _mm256_loadu_si256(b.as_ptr().add(i).cast());
        let vr_old = _mm256_loadu_si256(r.as_ptr().add(i).cast());

        let product = montgomery_mul_8x(va, vb);
        let vr_new = _mm256_add_epi32(vr_old, product);

        _mm256_storeu_si256(r.as_mut_ptr().add(i).cast(), vr_new);
    }
}

/// Polynomial addition using AVX2.
///
/// Computes r[i] = a[i] + b[i] for all 256 coefficients.
///
/// # Safety
///
/// - Requires AVX2 support
/// - All arrays must have exactly N (256) elements
// Not wired into the scalar poly paths yet; kept as prepared SIMD scaffolding.
#[allow(dead_code)]
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
pub unsafe fn poly_add(r: &mut [i32; N], a: &[i32; N], b: &[i32; N]) {
    for i in (0..N).step_by(8) {
        let va = _mm256_loadu_si256(a.as_ptr().add(i).cast());
        let vb = _mm256_loadu_si256(b.as_ptr().add(i).cast());

        let vr = _mm256_add_epi32(va, vb);

        _mm256_storeu_si256(r.as_mut_ptr().add(i).cast(), vr);
    }
}

/// Polynomial subtraction using AVX2.
///
/// Computes r[i] = a[i] - b[i] for all 256 coefficients.
///
/// # Safety
///
/// - Requires AVX2 support
/// - All arrays must have exactly N (256) elements
// Not wired into the scalar poly paths yet; kept as prepared SIMD scaffolding.
#[allow(dead_code)]
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
pub unsafe fn poly_sub(r: &mut [i32; N], a: &[i32; N], b: &[i32; N]) {
    for i in (0..N).step_by(8) {
        let va = _mm256_loadu_si256(a.as_ptr().add(i).cast());
        let vb = _mm256_loadu_si256(b.as_ptr().add(i).cast());

        let vr = _mm256_sub_epi32(va, vb);

        _mm256_storeu_si256(r.as_mut_ptr().add(i).cast(), vr);
    }
}

/// Barrett reduction on 8 values in parallel.
///
/// Reduces each coefficient to the range [0, q-1].
///
/// # Algorithm
///
/// Uses the approximation t ≈ floor(a / Q) based on Q ≈ 2^23:
/// 1. t = (a + 2^22) >> 23 (arithmetic shift for rounding)
/// 2. r = a - t * Q
/// 3. Conditional adjustments to ensure r ∈ [0, Q)
///
/// The rounding constant 2^22 ensures the approximation error is at most 1,
/// so r is in the range [-Q, 2Q) before the conditional steps.
///
/// # Input Range
///
/// This function is designed for ML-DSA coefficient reduction where inputs
/// are bounded by small multiples of Q (typically |a| < 256 * Q ≈ 2^31).
/// For inputs in range |a| < 2^30, correct behavior is guaranteed.
/// For very large inputs (|a| >= 2^31 - 2^22), the internal addition may
/// overflow; however, such values do not occur in normal ML-DSA operations.
///
/// # Safety
///
/// Requires AVX2 support.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
pub unsafe fn reduce_avx2(a: &mut [i32; N]) {
    let rounding = _mm256_set1_epi32(1 << 22);
    let q = _mm256_set1_epi32(Q);

    for i in (0..N).step_by(8) {
        let va = _mm256_loadu_si256(a.as_ptr().add(i).cast());

        // Approximate quotient: t ≈ floor(a / Q)
        // Uses Q ≈ 2^23, with rounding constant for better accuracy
        let t = _mm256_srai_epi32(_mm256_add_epi32(va, rounding), 23);

        // Compute remainder: r = a - t * Q
        // Due to approximation error, r might be in [-Q, 2Q)
        let tq = _mm256_mullo_epi32(t, q);
        let r = _mm256_sub_epi32(va, tq);

        // Conditional add Q if r < 0 (handles negative approximation error)
        let neg_mask = _mm256_srai_epi32(r, 31);
        let r = _mm256_add_epi32(r, _mm256_and_si256(q, neg_mask));

        // Conditional subtract Q if r >= Q (handles positive approximation error)
        let r_minus_q = _mm256_sub_epi32(r, q);
        let pos_mask = _mm256_srai_epi32(r_minus_q, 31);
        let result = _mm256_add_epi32(r_minus_q, _mm256_and_si256(q, pos_mask));

        _mm256_storeu_si256(a.as_mut_ptr().add(i).cast(), result);
    }
}

/// Conditional add q using AVX2.
///
/// For each coefficient: if a[i] < 0, add q.
///
/// # Safety
///
/// Requires AVX2 support.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
pub unsafe fn caddq_avx2(a: &mut [i32; N]) {
    let q = _mm256_set1_epi32(Q);

    for i in (0..N).step_by(8) {
        let va = _mm256_loadu_si256(a.as_ptr().add(i).cast());

        // mask = -1 if a < 0, 0 otherwise (arithmetic right shift by 31)
        let mask = _mm256_srai_epi32(va, 31);

        // result = a + (q & mask)
        let add = _mm256_and_si256(q, mask);
        let vr = _mm256_add_epi32(va, add);

        _mm256_storeu_si256(a.as_mut_ptr().add(i).cast(), vr);
    }
}

pub(super) use super::transform::{forward as ntt_avx2, inverse as inv_ntt_avx2};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn ntt_test_inputs() -> [[i32; N]; 2] {
        [
            core::array::from_fn(|i| (i as i32 * 12345) % Q),
            core::array::from_fn(|i| (i as i32 * 7919) % 9 - 4),
        ]
    }

    #[test]
    fn test_ntt_avx2_matches_scalar() {
        if !super::super::has_avx2() {
            return;
        }
        for input in ntt_test_inputs() {
            let mut expected = input;
            crate::ntt::ntt_scalar(&mut expected);
            let mut result = input;
            unsafe {
                ntt_avx2(&mut result);
            }
            assert_eq!(
                expected.map(|c| c.rem_euclid(Q)),
                result.map(|c| c.rem_euclid(Q))
            );
        }
    }

    #[test]
    fn test_inv_ntt_avx2_matches_scalar() {
        if !super::super::has_avx2() {
            return;
        }
        for input in ntt_test_inputs() {
            let mut expected = input;
            crate::ntt::inv_ntt_scalar(&mut expected);
            let mut result = input;
            unsafe {
                inv_ntt_avx2(&mut result);
            }
            assert_eq!(
                expected.map(|c| c.rem_euclid(Q)),
                result.map(|c| c.rem_euclid(Q))
            );
        }
    }

    #[test]
    fn test_montgomery_mul_equivalence() {
        if !super::super::has_avx2() {
            return; // Skip if AVX2 not available
        }

        let a = [
            123456i32, 234567, 345678, 456789, 567890, 678901, 789012, 890123,
        ];
        let b = [
            111111i32, 222222, 333333, 444444, 555555, 666666, 777777, 888888,
        ];

        // Scalar reference
        let mut expected = [0i32; 8];
        for i in 0..8 {
            expected[i] = crate::reduce::montgomery_mul(a[i], b[i]);
        }

        // SIMD version
        let mut result = [0i32; 8];
        unsafe {
            let va = _mm256_loadu_si256(a.as_ptr().cast());
            let vb = _mm256_loadu_si256(b.as_ptr().cast());
            let vr = montgomery_mul_8x(va, vb);
            _mm256_storeu_si256(result.as_mut_ptr().cast(), vr);
        }

        assert_eq!(expected, result);
    }

    #[test]
    fn test_pointwise_mul_equivalence() {
        if !super::super::has_avx2() {
            return;
        }

        let mut a = [0i32; N];
        let mut b = [0i32; N];
        for i in 0..N {
            a[i] = (i as i32 * 12345) % Q;
            b[i] = (i as i32 * 67890) % Q;
        }

        // Scalar reference
        let mut expected = [0i32; N];
        for i in 0..N {
            expected[i] = crate::reduce::montgomery_mul(a[i], b[i]);
        }

        // SIMD version
        let mut result = [0i32; N];
        unsafe {
            pointwise_mul(&mut result, &a, &b);
        }

        assert_eq!(expected, result);
    }

    #[test]
    fn test_caddq_equivalence() {
        if !super::super::has_avx2() {
            return;
        }

        let test_vals: [i32; N] = core::array::from_fn(|i| (i as i32 * 7919) % (2 * Q) - Q);

        // Scalar reference
        let mut expected = test_vals;
        for c in &mut expected {
            *c = crate::reduce::caddq(*c);
        }

        // SIMD version
        let mut result = test_vals;
        unsafe {
            caddq_avx2(&mut result);
        }

        assert_eq!(expected, result);
    }

    #[test]
    fn test_reduce_avx2_equivalence() {
        if !super::super::has_avx2() {
            return;
        }

        // A simple, correct reference implementation for testing.
        fn reduce_reference(a: i32) -> i32 {
            let mut r = (a as i64) % (Q as i64);
            if r < 0 {
                r += Q as i64;
            }
            r as i32
        }

        // Test with various input ranges within the practical ML-DSA range
        let test_cases: [i32; N] = core::array::from_fn(|i| {
            // Mix of positive, negative, small, and large values
            // Stay within |a| < 2^30 to avoid overflow edge cases
            (i as i32 * 123457) % (4 * Q) - 2 * Q
        });

        // Correct reference implementation
        let mut expected = test_cases;
        for c in &mut expected {
            *c = reduce_reference(*c);
        }

        // SIMD version
        let mut result = test_cases;
        unsafe {
            reduce_avx2(&mut result);
        }

        assert_eq!(expected, result);
    }

    #[test]
    fn test_reduce_avx2_edge_cases() {
        if !super::super::has_avx2() {
            return;
        }

        // Test specific edge cases with known-correct expected outputs.
        // The SIMD implementation correctly returns values in [0, Q-1] for all inputs.
        let edge_cases: [(i32, i32); 13] = [
            (0, 0),
            (1, 1),
            (Q - 1, Q - 1),
            (Q, 0),
            (Q + 1, 1),
            (2 * Q, 0),
            (2 * Q - 1, Q - 1),
            (-1, Q - 1),
            (-Q, 0),
            (-Q + 1, 1),
            (-Q - 1, Q - 1), // SIMD handles this correctly
            (Q * 100, 0),    // Q*100 is a multiple of Q
            (-Q * 100, 0),
        ];

        for &(val, expected) in &edge_cases {
            let mut input = [val; N];

            unsafe {
                reduce_avx2(&mut input);
            }

            for (i, &result) in input.iter().enumerate() {
                assert_eq!(
                    result, expected,
                    "Mismatch for input {val} at index {i}: got {result}, expected {expected}"
                );
            }
        }
    }

    #[test]
    fn test_reduce_avx2_output_range() {
        if !super::super::has_avx2() {
            return;
        }

        // Verify SIMD output is always in [0, Q-1] for various inputs
        let test_vals: [i32; N] = core::array::from_fn(|i| {
            let x = i as i32;
            // Generate values spread across the valid input range
            x.wrapping_mul(0x765431) % (1 << 28) - (1 << 27)
        });

        let mut result = test_vals;
        unsafe {
            reduce_avx2(&mut result);
        }

        for (i, &r) in result.iter().enumerate() {
            assert!(
                r >= 0 && r < Q,
                "Output at index {i} is {r}, not in [0, Q-1)"
            );
        }
    }
}
