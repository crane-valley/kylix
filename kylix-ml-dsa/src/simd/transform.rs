//! Fixed-width butterflies shared by the AVX2 and NEON transforms.
//! Each short stage splits two adjacent vectors into butterfly partners.

// Keep the intrinsics inside the target-feature entry points.
#![allow(clippy::inline_always)]

use crate::ntt::{INV_N_MONT, ZETAS};
use crate::poly::N;
use crate::reduce::{Q, QINV};

#[cfg(target_arch = "x86_64")]
mod lanes {
    use super::*;
    use core::arch::x86_64::*;
    pub(super) use core::arch::x86_64::{
        __m256i as V, _mm256_add_epi32 as add, _mm256_mullo_epi32 as mullo,
        _mm256_set1_epi32 as splat, _mm256_sub_epi32 as sub,
    };

    #[inline(always)]
    pub(in crate::simd) unsafe fn multiply(a: V, b: V, b_inv: V) -> V {
        // Keep even and odd products separate until their low halves cancel.
        let t = mullo(a, b_inv);
        let q = splat(Q);
        let even = _mm256_sub_epi64(_mm256_mul_epi32(a, b), _mm256_mul_epi32(t, q));
        let odd = _mm256_sub_epi64(
            _mm256_mul_epi32(_mm256_srli_epi64::<32>(a), _mm256_srli_epi64::<32>(b)),
            _mm256_mul_epi32(_mm256_srli_epi64::<32>(t), q),
        );
        _mm256_blend_epi32::<0xaa>(_mm256_srli_epi64::<32>(even), odd)
    }

    #[inline(always)]
    pub(super) unsafe fn split<const LEN: usize>(a: V, b: V) -> (V, V) {
        match LEN {
            4 => (
                _mm256_permute2x128_si256::<0x20>(a, b),
                _mm256_permute2x128_si256::<0x31>(a, b),
            ),
            2 => (_mm256_unpacklo_epi64(a, b), _mm256_unpackhi_epi64(a, b)),
            _ => {
                let (a, b) = (_mm256_castsi256_ps(a), _mm256_castsi256_ps(b));
                (
                    _mm256_castps_si256(_mm256_shuffle_ps::<0x88>(a, b)),
                    _mm256_castps_si256(_mm256_shuffle_ps::<0xdd>(a, b)),
                )
            }
        }
    }

    #[inline(always)]
    pub(super) unsafe fn join<const LEN: usize>(a: V, b: V) -> (V, V) {
        if LEN == 1 {
            (_mm256_unpacklo_epi32(a, b), _mm256_unpackhi_epi32(a, b))
        } else {
            split::<LEN>(a, b)
        }
    }
}
#[cfg(target_arch = "aarch64")]
mod lanes {
    use super::*;
    use core::arch::aarch64::*;
    pub(super) use core::arch::aarch64::{
        int32x4_t as V, vaddq_s32 as add, vdupq_n_s32 as splat, vmulq_s32 as mullo,
        vsubq_s32 as sub,
    };

    #[inline(always)]
    pub(in crate::simd) unsafe fn multiply(a: V, b: V, b_inv: V) -> V {
        let t = mullo(a, b_inv);
        let q = splat(Q);
        let lo = vmlsl_s32(
            vmull_s32(vget_low_s32(a), vget_low_s32(b)),
            vget_low_s32(t),
            vget_low_s32(q),
        );
        let hi = vmlsl_high_s32(vmull_high_s32(a, b), t, q);
        vuzp2q_s32(vreinterpretq_s32_s64(lo), vreinterpretq_s32_s64(hi))
    }

    #[inline(always)]
    pub(super) unsafe fn split<const LEN: usize>(a: V, b: V) -> (V, V) {
        if LEN == 1 {
            (vuzp1q_s32(a, b), vuzp2q_s32(a, b))
        } else {
            (
                vcombine_s32(vget_low_s32(a), vget_low_s32(b)),
                vcombine_s32(vget_high_s32(a), vget_high_s32(b)),
            )
        }
    }

    #[inline(always)]
    pub(super) unsafe fn join<const LEN: usize>(a: V, b: V) -> (V, V) {
        if LEN == 1 {
            (vzip1q_s32(a, b), vzip2q_s32(a, b))
        } else {
            split::<LEN>(a, b)
        }
    }
}
pub(super) use lanes::multiply;
use lanes::*;
const W: usize = core::mem::size_of::<V>() / 4;

const fn twiddles(len: usize, inverse: bool) -> [i32; N / 2] {
    let mut z = [0; N / 2];
    let mut i = 0;
    while i < N / 2 {
        // AVX2 unpack/shuffle instructions operate within each 128-bit half.
        let offset = if W == 8 && len < 4 {
            [0, 1, 4, 5, 2, 3, 6, 7][i % 8]
        } else {
            i % W
        };
        let group = (i / W * W + offset) / len;
        let first = N / (2 * len);
        z[i] = if inverse {
            -ZETAS[2 * first - 1 - group]
        } else {
            ZETAS[first + group]
        };
        i += 1;
    }
    z
}

// SAFETY: every access below covers exactly W initialized i32 elements.
// The caller guarantees the native vector feature, and every bit pattern is valid.
#[inline(always)]
unsafe fn load(slice: &[i32]) -> V {
    debug_assert!(slice.len() >= W);
    slice.as_ptr().cast::<V>().read_unaligned()
}
#[inline(always)]
unsafe fn store(slice: &mut [i32], v: V) {
    debug_assert!(slice.len() >= W);
    slice.as_mut_ptr().cast::<V>().write_unaligned(v);
}

#[inline(always)]
unsafe fn butterfly<const INV: bool>(lo: V, hi: V, z: V, zi: V) -> (V, V) {
    if INV {
        (add(lo, hi), multiply(sub(lo, hi), z, zi))
    } else {
        let t = multiply(hi, z, zi);
        (add(lo, t), sub(lo, t))
    }
}

#[inline(always)]
unsafe fn short<const LEN: usize, const INV: bool>(a: V, b: V, i: usize) -> (V, V) {
    let table = const { &twiddles(LEN, INV) };
    let z = load(&table[i..]);
    let (lo, hi) = split::<LEN>(a, b);
    let (x, y) = butterfly::<INV>(lo, hi, z, mullo(z, splat(QINV)));
    join::<LEN>(x, y)
}

#[inline(always)]
unsafe fn tails<const INV: bool>(p: &mut [i32; N]) {
    for (i, chunk) in p.chunks_exact_mut(2 * W).enumerate() {
        let (mut a, mut b) = (load(chunk), load(&chunk[W..]));
        if INV {
            (a, b) = short::<1, true>(a, b, i * W);
            (a, b) = short::<2, true>(a, b, i * W);
            #[cfg(target_arch = "x86_64")]
            {
                (a, b) = short::<4, true>(a, b, i * W);
            }
        } else {
            #[cfg(target_arch = "x86_64")]
            {
                (a, b) = short::<4, false>(a, b, i * W);
            }
            (a, b) = short::<2, false>(a, b, i * W);
            (a, b) = short::<1, false>(a, b, i * W);
        }
        store(chunk, a);
        store(&mut chunk[W..], b);
    }
}

#[inline(always)]
unsafe fn stage<const LEN: usize, const INV: bool>(p: &mut [i32; N]) {
    for (i, chunk) in p.chunks_exact_mut(2 * LEN).enumerate() {
        let first = N / (2 * LEN);
        let z = if INV {
            -ZETAS[2 * first - 1 - i]
        } else {
            ZETAS[first + i]
        };
        let zi = splat(z.wrapping_mul(QINV));
        let (lo, hi) = chunk.split_at_mut(LEN);
        for (a, b) in lo.chunks_exact_mut(W).zip(hi.chunks_exact_mut(W)) {
            let (x, y) = butterfly::<INV>(load(a), load(b), splat(z), zi);
            store(a, x);
            store(b, y);
        }
    }
}

#[cfg_attr(target_arch = "x86_64", target_feature(enable = "avx2"))]
#[cfg_attr(target_arch = "aarch64", target_feature(enable = "neon"))]
pub(super) unsafe fn forward(p: &mut [i32; N]) {
    stage::<128, false>(p);
    stage::<64, false>(p);
    stage::<32, false>(p);
    stage::<16, false>(p);
    stage::<8, false>(p);
    #[cfg(target_arch = "aarch64")]
    stage::<4, false>(p);
    tails::<false>(p);
}

#[cfg_attr(target_arch = "x86_64", target_feature(enable = "avx2"))]
#[cfg_attr(target_arch = "aarch64", target_feature(enable = "neon"))]
pub(super) unsafe fn inverse(p: &mut [i32; N]) {
    tails::<true>(p);
    #[cfg(target_arch = "aarch64")]
    stage::<4, true>(p);
    stage::<8, true>(p);
    stage::<16, true>(p);
    stage::<32, true>(p);
    stage::<64, true>(p);
    stage::<128, true>(p);
    for v in p.chunks_exact_mut(W) {
        store(
            v,
            multiply(
                load(v),
                splat(INV_N_MONT),
                splat(INV_N_MONT.wrapping_mul(QINV)),
            ),
        );
    }
}
