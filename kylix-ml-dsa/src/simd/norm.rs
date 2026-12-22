//! Fixed-length magnitude scans for centered coefficients.
use crate::poly::Poly;
use subtle::{Choice, ConstantTimeEq};

pub(crate) fn check(polys: &[Poly], bound: i32) -> Option<Choice> {
    #[cfg(target_arch = "x86_64")]
    if !super::has_avx2() {
        return None;
    }
    // SAFETY: AVX2 checked above or NEON required by the module gate.
    let failures = unsafe { scan(polys, bound) };
    Some(failures.ct_eq(&0))
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn scan(polys: &[Poly], bound: i32) -> u32 {
    use core::arch::x86_64::*;
    let mut maxima = _mm256_setzero_si256();
    for poly in polys {
        for chunk in poly.coeffs.chunks_exact(8) {
            let x = _mm256_loadu_si256(chunk.as_ptr().cast());
            maxima = _mm256_max_epu32(maxima, _mm256_abs_epi32(x));
        }
    }
    let limit = _mm256_set1_epi32(bound - 1);
    // Magnitudes are unsigned, at most 2^31. A negative difference
    // therefore identifies exactly the lanes at or above the bound.
    let delta = _mm256_sub_epi32(limit, maxima);
    _mm256_movemask_ps(_mm256_castsi256_ps(delta)) as u32
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn scan(polys: &[Poly], bound: i32) -> u32 {
    use core::arch::aarch64::*;
    let mut maxima = vdupq_n_u32(0);
    for poly in polys {
        for chunk in poly.coeffs.chunks_exact(4) {
            let x = vld1q_s32(chunk.as_ptr());
            maxima = vmaxq_u32(maxima, vreinterpretq_u32_s32(vabsq_s32(x)));
        }
    }
    (bound as u32 - 1).wrapping_sub(vmaxvq_u32(maxima)) >> 31
}
