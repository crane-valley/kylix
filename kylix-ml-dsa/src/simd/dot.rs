//! Accumulate each short matrix row in 64-bit lanes before reduction.
use crate::poly::N;
use crate::polyvec::{MatrixRows, PolyVecK, PolyVecL};
use crate::reduce::{Q, QINV};

pub(crate) fn product<const K: usize, const L: usize>(
    a: &MatrixRows<K, L>,
    s: &PolyVecL<L>,
    t: &mut PolyVecK<K>,
) -> bool {
    #[cfg(target_arch = "x86_64")]
    if try_product_wide(a, s, t) {
        return true;
    }
    #[cfg(target_arch = "x86_64")]
    if !super::has_avx2() {
        return false;
    }
    // SAFETY: AVX2 was detected above. NEON is required by the module gate.
    unsafe {
        inner(a, s, t);
    }
    true
}

#[cfg(target_arch = "x86_64")]
#[rustversion::before(1.89)]
fn try_product_wide<const K: usize, const L: usize>(
    _: &MatrixRows<K, L>,
    _: &PolyVecL<L>,
    _: &mut PolyVecK<K>,
) -> bool {
    false
}

#[cfg(target_arch = "x86_64")]
#[rustversion::since(1.89)]
fn try_product_wide<const K: usize, const L: usize>(
    a: &MatrixRows<K, L>,
    s: &PolyVecL<L>,
    t: &mut PolyVecK<K>,
) -> bool {
    if !super::xof::has_wide() {
        return false;
    }
    // SAFETY: AVX-512F detected. All operands have N coefficients per polynomial.
    unsafe { product_wide(a, s, t) };
    true
}

#[cfg(target_arch = "x86_64")]
#[rustversion::before(1.89)]
pub(crate) fn verify<const K: usize, const L: usize>(
    _: &MatrixRows<K, L>,
    _: &PolyVecL<L>,
    _: &crate::poly::Poly,
    _: &PolyVecK<K>,
    _: &mut PolyVecK<K>,
) -> bool {
    false
}

#[cfg(target_arch = "x86_64")]
#[rustversion::since(1.89)]
pub(crate) fn verify<const K: usize, const L: usize>(
    a: &MatrixRows<K, L>,
    z: &PolyVecL<L>,
    c: &crate::poly::Poly,
    t1: &PolyVecK<K>,
    w: &mut PolyVecK<K>,
) -> bool {
    if !super::xof::has_wide() {
        return false;
    }
    // SAFETY: AVX-512F detected. All operands have N coefficients per polynomial.
    unsafe { verify_wide(a, z, c, t1, w) };
    true
}

#[cfg(target_arch = "x86_64")]
#[rustversion::since(1.89)]
#[target_feature(enable = "avx512f")]
unsafe fn product_wide<const K: usize, const L: usize>(
    a: &MatrixRows<K, L>,
    s: &PolyVecL<L>,
    t: &mut PolyVecK<K>,
) {
    accumulate_wide(a, s, None, t);
}

#[cfg(target_arch = "x86_64")]
#[rustversion::since(1.89)]
#[target_feature(enable = "avx512f")]
unsafe fn verify_wide<const K: usize, const L: usize>(
    a: &MatrixRows<K, L>,
    z: &PolyVecL<L>,
    c: &crate::poly::Poly,
    t1: &PolyVecK<K>,
    w: &mut PolyVecK<K>,
) {
    accumulate_wide(a, z, Some((c, t1)), w);
}

// Specialize at the AVX-512F entry points so the signing and key generation
// loops do not carry the verification-only subtraction.
#[cfg(target_arch = "x86_64")]
#[rustversion::since(1.89)]
#[allow(clippy::inline_always)]
#[inline(always)]
unsafe fn accumulate_wide<const K: usize, const L: usize>(
    a: &MatrixRows<K, L>,
    z: &PolyVecL<L>,
    subtract: Option<(&crate::poly::Poly, &PolyVecK<K>)>,
    w: &mut PolyVecK<K>,
) {
    use core::arch::x86_64::*;
    let q = _mm512_set1_epi32(Q);
    let inv = _mm512_set1_epi32(QINV);
    for (r, (row, out)) in a.iter().zip(&mut w.polys).enumerate() {
        for i in (0..N).step_by(16) {
            let mut even = _mm512_setzero_si512();
            let mut odd = even;
            for (x, y) in row.polys.iter().zip(&z.polys) {
                let x = _mm512_loadu_epi32(x.coeffs.as_ptr().add(i));
                let y = _mm512_loadu_epi32(y.coeffs.as_ptr().add(i));
                even = _mm512_add_epi64(even, _mm512_mul_epi32(x, y));
                odd = _mm512_add_epi64(
                    odd,
                    _mm512_mul_epi32(_mm512_srli_epi64::<32>(x), _mm512_srli_epi64::<32>(y)),
                );
            }
            if let Some((c, t1)) = subtract {
                let x = _mm512_loadu_epi32(c.coeffs.as_ptr().add(i));
                let y = _mm512_loadu_epi32(t1.polys[r].coeffs.as_ptr().add(i));
                even = _mm512_sub_epi64(even, _mm512_mul_epi32(x, y));
                odd = _mm512_sub_epi64(
                    odd,
                    _mm512_mul_epi32(_mm512_srli_epi64::<32>(x), _mm512_srli_epi64::<32>(y)),
                );
            }
            let low = _mm512_mask_blend_epi32(0xaaaa, even, _mm512_slli_epi64::<32>(odd));
            let u = _mm512_mullo_epi32(low, inv);
            even = _mm512_sub_epi64(even, _mm512_mul_epi32(u, q));
            odd = _mm512_sub_epi64(odd, _mm512_mul_epi32(_mm512_srli_epi64::<32>(u), q));
            let value = _mm512_mask_blend_epi32(0xaaaa, _mm512_srli_epi64::<32>(even), odd);
            _mm512_storeu_epi32(out.coeffs.as_mut_ptr().add(i), value);
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn inner<const K: usize, const L: usize>(
    a: &MatrixRows<K, L>,
    s: &PolyVecL<L>,
    t: &mut PolyVecK<K>,
) {
    use core::arch::x86_64::*;
    let q = _mm256_set1_epi32(Q);
    let inv = _mm256_set1_epi32(QINV);
    for (row, out) in a.iter().zip(&mut t.polys) {
        for i in (0..N).step_by(8) {
            let mut even = _mm256_setzero_si256();
            let mut odd = even;
            // All polynomials have N coefficients, a multiple of eight.
            for (x, y) in row.polys.iter().zip(&s.polys) {
                let x = _mm256_loadu_si256(x.coeffs.as_ptr().add(i).cast());
                let y = _mm256_loadu_si256(y.coeffs.as_ptr().add(i).cast());
                even = _mm256_add_epi64(even, _mm256_mul_epi32(x, y));
                odd = _mm256_add_epi64(
                    odd,
                    _mm256_mul_epi32(_mm256_srli_epi64::<32>(x), _mm256_srli_epi64::<32>(y)),
                );
            }
            let low = _mm256_blend_epi32::<0xaa>(even, _mm256_slli_epi64::<32>(odd));
            let u = _mm256_mullo_epi32(low, inv);
            even = _mm256_sub_epi64(even, _mm256_mul_epi32(u, q));
            odd = _mm256_sub_epi64(odd, _mm256_mul_epi32(_mm256_srli_epi64::<32>(u), q));
            let value = _mm256_blend_epi32::<0xaa>(_mm256_srli_epi64::<32>(even), odd);
            _mm256_storeu_si256(out.coeffs.as_mut_ptr().add(i).cast(), value);
        }
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn inner<const K: usize, const L: usize>(
    a: &MatrixRows<K, L>,
    s: &PolyVecL<L>,
    t: &mut PolyVecK<K>,
) {
    use core::arch::aarch64::*;
    let q = vdupq_n_s32(Q);
    for (row, out) in a.iter().zip(&mut t.polys) {
        for i in (0..N).step_by(4) {
            let mut lo = vdupq_n_s64(0);
            let mut hi = lo;
            // All polynomials have N coefficients, a multiple of four.
            for (x, y) in row.polys.iter().zip(&s.polys) {
                let x = vld1q_s32(x.coeffs.as_ptr().add(i));
                let y = vld1q_s32(y.coeffs.as_ptr().add(i));
                lo = vmlal_s32(lo, vget_low_s32(x), vget_low_s32(y));
                hi = vmlal_high_s32(hi, x, y);
            }
            let low = vuzp1q_s32(vreinterpretq_s32_s64(lo), vreinterpretq_s32_s64(hi));
            let u = vmulq_n_s32(low, QINV);
            lo = vmlsl_s32(lo, vget_low_s32(u), vget_low_s32(q));
            hi = vmlsl_high_s32(hi, u, q);
            vst1q_s32(
                out.coeffs.as_mut_ptr().add(i),
                vuzp2q_s32(vreinterpretq_s32_s64(lo), vreinterpretq_s32_s64(hi)),
            );
        }
    }
}

#[cfg(all(test, target_arch = "x86_64"))]
#[test]
fn matrix_products_match_scalar_for_each_parameter_set() {
    use crate::reduce::montgomery_reduce;

    fn check<const K: usize, const L: usize>() {
        let mut a = crate::polyvec::Matrix::<K, L>::zero();
        let mut s = PolyVecL::<L>::zero();
        let mut expected = PolyVecK::<K>::zero();
        for (j, p) in s.polys.iter_mut().enumerate() {
            for (i, x) in p.coeffs.iter_mut().enumerate() {
                let limit = 9 * Q - 1 - (j * 79 + i * 173) as i32;
                *x = if (i + j) % 2 == 0 { limit } else { -limit };
            }
        }
        for (r, row) in a.rows.iter_mut().enumerate() {
            for i in 0..N {
                let mut sum = 0i64;
                for (j, p) in row.polys.iter_mut().enumerate() {
                    let x = ((r * 719_333 + j * 81_101 + i * 71_297) as i32) % Q;
                    p.coeffs[i] = x;
                    sum += i64::from(x) * i64::from(s.polys[j].coeffs[i]);
                }
                expected.polys[r].coeffs[i] = montgomery_reduce(sum);
            }
        }
        let mut avx2 = PolyVecK::zero();
        if super::has_avx2() {
            // SAFETY: AVX2 detected and all rows and polynomials have matching sizes.
            unsafe { inner(&a.rows, &s, &mut avx2) };
            for (got, want) in avx2.polys.iter().zip(&expected.polys) {
                assert_eq!(got.coeffs, want.coeffs);
            }
        }
        let mut wide = PolyVecK::zero();
        if try_product_wide(&a.rows, &s, &mut wide) {
            for (got, want) in wide.polys.iter().zip(&expected.polys) {
                assert_eq!(got.coeffs, want.coeffs);
            }
        }
    }
    check::<4, 4>();
    check::<6, 5>();
    check::<8, 7>();
}
