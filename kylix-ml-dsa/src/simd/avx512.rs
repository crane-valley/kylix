//! Sixteen butterflies per vector on AVX-512F.
use crate::poly::{Poly, N};

#[rustversion::before(1.89)]
pub(crate) fn inverse_product(_: &Poly, _: &Poly, _: &mut Poly) -> bool {
    false
}

#[rustversion::since(1.89)]
pub(crate) fn inverse_product(c: &Poly, key: &Poly, out: &mut Poly) -> bool {
    if !super::xof::has_wide() {
        return false;
    }
    // SAFETY: AVX-512F is available and each polynomial has N coefficients.
    unsafe { wide::product(&c.coeffs, &key.coeffs, &mut out.coeffs) };
    true
}

pub(super) unsafe fn transform<const INV: bool>(p: &mut [i32; N]) {
    if !try_wide::<INV>(p) {
        if INV {
            super::avx2::inv_ntt_avx2(p);
        } else {
            super::avx2::ntt_avx2(p);
        }
    }
}

#[rustversion::before(1.89)]
fn try_wide<const INV: bool>(_: &mut [i32; N]) -> bool {
    false
}

#[rustversion::since(1.89)]
fn try_wide<const INV: bool>(p: &mut [i32; N]) -> bool {
    if !super::xof::has_wide() {
        return false;
    }
    // SAFETY: the OS and CPU support AVX-512F.
    unsafe { wide::run::<INV>(p) }
    true
}

#[rustversion::since(1.89)]
mod wide {
    #![allow(clippy::inline_always)]
    use super::*;
    use crate::ntt::{INV_N_MONT, ZETAS};
    use crate::reduce::{Q, QINV};
    use core::arch::x86_64::{__m512i as V, *};

    #[inline(always)]
    unsafe fn mul(x: V, z: V, zi: V) -> V {
        let m = _mm512_mullo_epi32(x, zi);
        let q = _mm512_set1_epi32(Q);
        let even = _mm512_sub_epi64(_mm512_mul_epi32(x, z), _mm512_mul_epi32(m, q));
        let odd = _mm512_sub_epi64(
            _mm512_mul_epi32(_mm512_srli_epi64::<32>(x), _mm512_srli_epi64::<32>(z)),
            _mm512_mul_epi32(_mm512_srli_epi64::<32>(m), q),
        );
        _mm512_mask_blend_epi32(0xaaaa, _mm512_srli_epi64::<32>(even), odd)
    }

    #[inline(always)]
    unsafe fn butterfly<const INV: bool>(x: V, y: V, z: V, zi: V) -> (V, V) {
        if INV {
            (_mm512_add_epi32(x, y), mul(_mm512_sub_epi32(x, y), z, zi))
        } else {
            let t = mul(y, z, zi);
            (_mm512_add_epi32(x, t), _mm512_sub_epi32(x, t))
        }
    }

    const fn zeta(len: usize, inv: bool, pair: usize) -> i32 {
        let first = N / (2 * len);
        if inv {
            -ZETAS[2 * first - 1 - pair / len]
        } else {
            ZETAS[first + pair / len]
        }
    }

    #[inline(always)]
    unsafe fn stage<const LEN: usize, const INV: bool>(p: &mut [i32; N]) {
        for (i, chunk) in p.chunks_exact_mut(2 * LEN).enumerate() {
            let z = zeta(LEN, INV, i * LEN);
            let zi = _mm512_set1_epi32(z.wrapping_mul(QINV));
            let (a, b) = chunk.split_at_mut(LEN);
            for (lo, hi) in a.chunks_exact_mut(16).zip(b.chunks_exact_mut(16)) {
                let (x, y) = butterfly::<INV>(
                    _mm512_loadu_epi32(lo.as_ptr()),
                    _mm512_loadu_epi32(hi.as_ptr()),
                    _mm512_set1_epi32(z),
                    zi,
                );
                _mm512_storeu_epi32(lo.as_mut_ptr(), x);
                _mm512_storeu_epi32(hi.as_mut_ptr(), y);
            }
        }
    }

    // A register pair holds 32 consecutive coefficients. In layout L the
    // low register holds the first L of every 2L, the high register the rest.
    // Convert directly between successive layouts, keeping all four short
    // stages in registers. Layout 16 is ordinary memory order.
    const fn indices(from: usize, to: usize, half: usize) -> [i32; 16] {
        let mut index = [0; 16];
        let mut i = 0;
        while i < 16 {
            let n = (i / to) * 2 * to + half * to + i % to;
            index[i] = ((n / from % 2) * 16 + n / (2 * from) * from + n % from) as i32;
            i += 1;
        }
        index
    }

    #[inline(always)]
    unsafe fn layout<const FROM: usize, const TO: usize>((x, y): (V, V)) -> (V, V) {
        let lo = const { indices(FROM, TO, 0) };
        let hi = const { indices(FROM, TO, 1) };
        (
            _mm512_permutex2var_epi32(x, _mm512_loadu_epi32(lo.as_ptr()), y),
            _mm512_permutex2var_epi32(x, _mm512_loadu_epi32(hi.as_ptr()), y),
        )
    }

    const fn table(len: usize, inv: bool, factor: i32) -> [[i32; 16]; 8] {
        let mut z = [[0; 16]; 8];
        let mut i = 0;
        while i < N / 2 {
            z[i / 16][i % 16] = zeta(len, inv, i).wrapping_mul(factor);
            i += 1;
        }
        z
    }

    #[inline(always)]
    unsafe fn short<const FROM: usize, const LEN: usize, const INV: bool>(
        v: (V, V),
        i: usize,
    ) -> (V, V) {
        let (x, y) = layout::<FROM, LEN>(v);
        let t = const { &table(LEN, INV, 1) };
        let ti = const { &table(LEN, INV, QINV) };
        let z = _mm512_loadu_epi32(t[i].as_ptr());
        butterfly::<INV>(x, y, z, _mm512_loadu_epi32(ti[i].as_ptr()))
    }

    #[target_feature(enable = "avx512f")]
    pub(super) unsafe fn run<const INV: bool>(p: &mut [i32; N]) {
        transform::<INV>(p, None);
    }

    #[target_feature(enable = "avx512f")]
    pub(super) unsafe fn product(c: &[i32; N], key: &[i32; N], out: &mut [i32; N]) {
        transform::<true>(out, Some((c, key)));
    }

    // A closure here can be outlined without AVX-512F, forcing both
    // intermediate vectors through the stack on every iteration.
    #[inline(always)]
    unsafe fn load_product(c: &[i32; N], key: &[i32; N], offset: usize) -> V {
        let x = _mm512_loadu_epi32(c.as_ptr().add(offset));
        let y = _mm512_loadu_epi32(key.as_ptr().add(offset));
        mul(x, y, _mm512_mullo_epi32(y, _mm512_set1_epi32(QINV)))
    }

    #[inline(always)]
    unsafe fn transform<const INV: bool>(
        p: &mut [i32; N],
        product: Option<(&[i32; N], &[i32; N])>,
    ) {
        if !INV {
            stage::<128, false>(p);
            stage::<64, false>(p);
            stage::<32, false>(p);
            stage::<16, false>(p);
        }
        for (i, chunk) in p.chunks_exact_mut(32).enumerate() {
            let (lo, hi) = chunk.split_at_mut(16);
            // Feed each challenge product directly into the first inverse
            // butterflies without a round trip through the output polynomial.
            let v = if let Some((c, key)) = product {
                // Both 16-lane reads stay within chunk i of the N coefficients.
                (
                    load_product(c, key, i * 32),
                    load_product(c, key, i * 32 + 16),
                )
            } else {
                (
                    _mm512_loadu_epi32(lo.as_ptr()),
                    _mm512_loadu_epi32(hi.as_ptr()),
                )
            };
            let (x, y) = if INV {
                let v = short::<16, 1, true>(v, i);
                let v = short::<1, 2, true>(v, i);
                let v = short::<2, 4, true>(v, i);
                layout::<8, 16>(short::<4, 8, true>(v, i))
            } else {
                let v = short::<16, 8, false>(v, i);
                let v = short::<8, 4, false>(v, i);
                let v = short::<4, 2, false>(v, i);
                layout::<1, 16>(short::<2, 1, false>(v, i))
            };
            _mm512_storeu_epi32(lo.as_mut_ptr(), x);
            _mm512_storeu_epi32(hi.as_mut_ptr(), y);
        }
        if INV {
            stage::<16, true>(p);
            stage::<32, true>(p);
            stage::<64, true>(p);
            stage::<128, true>(p);
            for chunk in p.chunks_exact_mut(16) {
                let x = mul(
                    _mm512_loadu_epi32(chunk.as_ptr()),
                    _mm512_set1_epi32(INV_N_MONT),
                    _mm512_set1_epi32(INV_N_MONT.wrapping_mul(QINV)),
                );
                _mm512_storeu_epi32(chunk.as_mut_ptr(), x);
            }
        }
    }

    #[test]
    fn challenge_product_matches_scalar_at_transform_bounds() {
        if !super::super::xof::has_wide() {
            return;
        }
        let limit = 9 * Q - 1;
        let mut out = Poly::zero();
        for offset in 0..4 {
            let c = Poly::new(core::array::from_fn(|i| match (i + offset) % 4 {
                0 => limit,
                1 => -limit,
                _ => (i as i32 * 371_753) - limit,
            }));
            let key = Poly::new(core::array::from_fn(|i| match i % 4 {
                0 => -limit,
                1 => limit,
                _ => limit - (i as i32 * 531_127),
            }));
            let mut expected =
                core::array::from_fn(|i| crate::reduce::montgomery_mul(c.coeffs[i], key.coeffs[i]));
            crate::ntt::inv_ntt_scalar(&mut expected);
            assert!(super::inverse_product(&c, &key, &mut out));
            assert_eq!(out.coeffs, expected);
        }
    }

    #[test]
    fn wide_matches_scalar() {
        if !super::super::xof::has_wide() {
            return;
        }
        for seed in 0..16 {
            let p = core::array::from_fn(|i| {
                ((i as i32 * 31231 + seed * 751397) % (2 * Q - 1)) - Q + 1
            });
            let mut fwd = p;
            let mut inv = p;
            let mut expected = p;
            crate::ntt::ntt_scalar(&mut expected);
            assert!(try_wide::<false>(&mut fwd));
            assert_eq!(fwd, expected);
            expected = p;
            crate::ntt::inv_ntt_scalar(&mut expected);
            assert!(try_wide::<true>(&mut inv));
            assert_eq!(inv, expected);
        }
    }
}
