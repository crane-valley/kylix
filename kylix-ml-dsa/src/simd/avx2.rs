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

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
pub unsafe fn reduce_avx2(a: &mut [i32; N]) {
    let rounding = _mm256_set1_epi32(1 << 22);
    let q = _mm256_set1_epi32(Q);

    for i in (0..N).step_by(8) {
        let va = _mm256_loadu_si256(a.as_ptr().add(i).cast());

        // Q is close to 2^23, so for |a| < 2^30 the quotient is off by at most one.
        let t = _mm256_srai_epi32(_mm256_add_epi32(va, rounding), 23);

        let tq = _mm256_mullo_epi32(t, q);
        let r = _mm256_sub_epi32(va, tq);

        let neg_mask = _mm256_srai_epi32(r, 31);
        let r = _mm256_add_epi32(r, _mm256_and_si256(q, neg_mask));

        let r_minus_q = _mm256_sub_epi32(r, q);
        let pos_mask = _mm256_srai_epi32(r_minus_q, 31);
        let result = _mm256_add_epi32(r_minus_q, _mm256_and_si256(q, pos_mask));

        _mm256_storeu_si256(a.as_mut_ptr().add(i).cast(), result);
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
pub unsafe fn caddq_avx2(a: &mut [i32; N]) {
    let q = _mm256_set1_epi32(Q);

    for i in (0..N).step_by(8) {
        let va = _mm256_loadu_si256(a.as_ptr().add(i).cast());

        let mask = _mm256_srai_epi32(va, 31);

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
            return;
        }

        let a = [
            123456i32, 234567, 345678, 456789, 567890, 678901, 789012, 890123,
        ];
        let b = [
            111111i32, 222222, 333333, 444444, 555555, 666666, 777777, 888888,
        ];

        let mut expected = [0i32; 8];
        for i in 0..8 {
            expected[i] = crate::reduce::montgomery_mul(a[i], b[i]);
        }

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

        let mut expected = [0i32; N];
        for i in 0..N {
            expected[i] = crate::reduce::montgomery_mul(a[i], b[i]);
        }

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

        let mut expected = test_vals;
        for c in &mut expected {
            *c = crate::reduce::caddq(*c);
        }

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

        fn reduce_reference(a: i32) -> i32 {
            let mut r = (a as i64) % (Q as i64);
            if r < 0 {
                r += Q as i64;
            }
            r as i32
        }

        let test_cases: [i32; N] = core::array::from_fn(|i| (i as i32 * 123457) % (4 * Q) - 2 * Q);

        let mut expected = test_cases;
        for c in &mut expected {
            *c = reduce_reference(*c);
        }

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
            (-Q - 1, Q - 1),
            (Q * 100, 0),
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

        let test_vals: [i32; N] = core::array::from_fn(|i| {
            let x = i as i32;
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
