//! Accumulate each short matrix row in 64-bit lanes before reduction.
use crate::poly::N;
use crate::polyvec::{Matrix, PolyVecK, PolyVecL};
use crate::reduce::{Q, QINV};

pub(crate) fn product<const K: usize, const L: usize>(
    a: &Matrix<K, L>,
    s: &PolyVecL<L>,
    t: &mut PolyVecK<K>,
) -> bool {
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
#[target_feature(enable = "avx2")]
unsafe fn inner<const K: usize, const L: usize>(
    a: &Matrix<K, L>,
    s: &PolyVecL<L>,
    t: &mut PolyVecK<K>,
) {
    use core::arch::x86_64::*;
    let q = _mm256_set1_epi32(Q);
    let inv = _mm256_set1_epi32(QINV);
    for (row, out) in a.rows.iter().zip(&mut t.polys) {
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
    a: &Matrix<K, L>,
    s: &PolyVecL<L>,
    t: &mut PolyVecK<K>,
) {
    use core::arch::aarch64::*;
    let q = vdupq_n_s32(Q);
    for (row, out) in a.rows.iter().zip(&mut t.polys) {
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
