#![allow(clippy::manual_range_contains)]

use crate::params::common::N;
use crate::poly::Poly;
use crate::reduce::{barrett_reduce, montgomery_mul, INV_N_MONT};
use kylix_core::{define_ntt_forward, define_ntt_inverse};

pub const ZETAS: [i16; 128] = [
    2285, 2571, 2970, 1812, 1493, 1422, 287, 202, 3158, 622, 1577, 182, 962, 2127, 1855, 1468, 573,
    2004, 264, 383, 2500, 1458, 1727, 3199, 2648, 1017, 732, 608, 1787, 411, 3124, 1758, 1223, 652,
    2777, 1015, 2036, 1491, 3047, 1785, 516, 3321, 3009, 2663, 1711, 2167, 126, 1469, 2476, 3239,
    3058, 830, 107, 1908, 3082, 2378, 2931, 961, 1821, 2604, 448, 2264, 677, 2054, 2226, 430, 555,
    843, 2078, 871, 1550, 105, 422, 587, 177, 3094, 3038, 2869, 1574, 1653, 3083, 778, 1159, 3182,
    2552, 1483, 2727, 1119, 1739, 644, 2457, 349, 418, 329, 3173, 3254, 817, 1097, 603, 610, 1322,
    2044, 1864, 384, 2114, 3193, 1218, 1994, 2455, 220, 2142, 1670, 2144, 1799, 2051, 794, 1819,
    2475, 2459, 478, 3221, 3021, 996, 991, 958, 1869, 1522, 1628,
];

pub fn ntt(poly: &mut Poly) {
    #[cfg(feature = "simd")]
    {
        if crate::simd::ntt(poly) {
            return;
        }
    }

    ntt_scalar(&mut poly.coeffs);
}

define_ntt_forward! {
    name: ntt_scalar,
    coeff: i16,
    n: N,
    len_min: 2,
    zetas: ZETAS,
    montgomery_mul: montgomery_mul
}

// The scaling by INV_N_MONT leaves a factor R, which cancels the R^(-1) of a base
// product but remains after a plain round trip.
pub fn inv_ntt(poly: &mut Poly) {
    #[cfg(feature = "simd")]
    {
        if crate::simd::inv_ntt(poly) {
            return;
        }
    }

    inv_ntt_scalar(&mut poly.coeffs);
}

#[inline]
fn inv_ntt_sum(t: i16, x: i16) -> i16 {
    barrett_reduce(t.wrapping_add(x))
}

#[inline]
fn inv_ntt_diff(t: i16, x: i16) -> i16 {
    t.wrapping_sub(x)
}

define_ntt_inverse! {
    name: inv_ntt_scalar,
    coeff: i16,
    n: N,
    k_start: N / 2,
    len_start: 2,
    zetas: ZETAS,
    montgomery_mul: montgomery_mul,
    inv_n_mont: INV_N_MONT,
    butterfly_sum: inv_ntt_sum,
    butterfly_diff: inv_ntt_diff
}

#[inline]
pub fn basemul(r: &mut [i16], a: &[i16], b: &[i16], zeta: i16) {
    let t = montgomery_mul(a[1], b[1]);
    r[0] = montgomery_mul(t, zeta);
    r[0] += montgomery_mul(a[0], b[0]);

    r[1] = montgomery_mul(a[0], b[1]);
    r[1] += montgomery_mul(a[1], b[0]);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reduce::barrett_reduce_full;

    #[test]
    fn reduced_products_match_explicit_montgomery_conversions() {
        use crate::reduce::{barrett_reduce, from_mont, to_mont};
        for offset in 0..256 {
            let coeffs = core::array::from_fn(|i| (i * 257 + offset) as i16);
            let mut reduced = Poly::from_coeffs(coeffs.map(barrett_reduce));
            let mut converted = Poly::from_coeffs(coeffs.map(to_mont));
            inv_ntt(&mut reduced);
            inv_ntt(&mut converted);
            assert_eq!(
                reduced.coeffs.map(barrett_reduce_full),
                converted.coeffs.map(from_mont).map(barrett_reduce_full)
            );
        }
    }

    #[test]
    fn test_ntt_inv_ntt_roundtrip() {
        let mut poly = Poly::default();
        for (i, c) in poly.coeffs.iter_mut().enumerate() {
            *c = (i as i16) % 3329;
        }

        let mut original = Poly::default();
        for i in 0..256 {
            original.coeffs[i] = poly.coeffs[i];
        }

        ntt(&mut poly);
        inv_ntt(&mut poly);

        for i in 0..256 {
            let reduced = barrett_reduce_full(crate::reduce::from_mont(poly.coeffs[i]));
            let orig = barrett_reduce_full(original.coeffs[i]);
            assert_eq!(
                reduced, orig,
                "NTT roundtrip failed at index {}: got {}, expected {}",
                i, reduced, orig
            );
        }
    }

    #[test]
    fn test_ntt_zero_polynomial() {
        let mut poly = Poly::default();
        ntt(&mut poly);

        for (i, &c) in poly.coeffs.iter().enumerate() {
            assert_eq!(c, 0, "NTT of zero polynomial should be zero at index {}", i);
        }
    }

    #[test]
    fn test_ntt_inv_ntt_roundtrip_random_like() {
        let mut poly = Poly::default();
        for (i, c) in poly.coeffs.iter_mut().enumerate() {
            *c = ((i * 17 + 31) % 3329) as i16;
        }

        let mut original = Poly::default();
        for i in 0..256 {
            original.coeffs[i] = poly.coeffs[i];
        }

        ntt(&mut poly);
        inv_ntt(&mut poly);

        for i in 0..256 {
            let reduced = barrett_reduce_full(crate::reduce::from_mont(poly.coeffs[i]));
            let orig = barrett_reduce_full(original.coeffs[i]);
            assert_eq!(reduced, orig, "NTT roundtrip failed at index {}", i);
        }
    }

    #[test]
    fn test_zetas_in_valid_range() {
        for (i, &z) in ZETAS.iter().enumerate() {
            assert!(
                z >= 0 && z < 3329,
                "ZETAS[{}] = {} out of range [0, 3329)",
                i,
                z
            );
        }
    }

    #[test]
    fn test_zetas_first_value() {
        assert_eq!(ZETAS[0], 2285, "ZETAS[0] should be MONT (2285)");
    }

    #[test]
    fn test_basemul_basic() {
        let a = [2285i16, 0];
        let b = [2285i16, 0];
        let zeta = ZETAS[64];
        let mut r = [0i16; 2];

        basemul(&mut r, &a, &b, zeta);

        let r0 = barrett_reduce_full(crate::reduce::from_mont(r[0]));
        let r1 = barrett_reduce_full(crate::reduce::from_mont(r[1]));

        assert_eq!(r0, 1, "basemul(1, 1) constant term should be 1, got {}", r0);
        assert_eq!(r1, 0, "basemul(1, 1) linear term should be 0, got {}", r1);
    }

    #[test]
    fn test_ntt_modifies_polynomial() {
        let mut poly = Poly::default();
        for c in poly.coeffs.iter_mut() {
            *c = 1;
        }

        let _original_sum: i32 = poly.coeffs.iter().map(|&x| x as i32).sum();

        ntt(&mut poly);

        let _ntt_sum: i32 = poly.coeffs.iter().map(|&x| x as i32).sum();

        let mut same_count = 0;
        for &c in &poly.coeffs {
            if c == 1 {
                same_count += 1;
            }
        }
        assert!(same_count < 256, "NTT should modify coefficients");
    }
}
