#![allow(clippy::needless_range_loop)]
#![allow(clippy::manual_range_contains)]

use crate::ntt::{basemul, ZETAS};
use crate::params::common::{N, Q};
use crate::reduce::{barrett_reduce, barrett_reduce_full, caddq};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::Zeroize;

/// A polynomial in R_q = Z_q\[X\]/(X^256 + 1).
///
/// Coefficients are stored as `i16` values. Depending on the context:
/// - Standard form: coefficients in [0, q-1]
/// - NTT form: coefficients represent evaluations at roots of unity
/// - Montgomery form: coefficients multiplied by R = 2^16 mod q
#[derive(Clone)]
pub struct Poly {
    /// 256 coefficients of the polynomial.
    pub coeffs: [i16; N],
}

impl Zeroize for Poly {
    fn zeroize(&mut self) {
        self.coeffs.as_mut_slice().zeroize();
    }
}

impl Default for Poly {
    fn default() -> Self {
        Self { coeffs: [0i16; N] }
    }
}

impl Poly {
    /// Create a new zero polynomial.
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a polynomial from a coefficient array.
    pub fn from_coeffs(coeffs: [i16; N]) -> Self {
        Self { coeffs }
    }
}

impl Poly {
    /// Constant-time conditional selection.
    ///
    /// Returns `a` if `choice` is 1, `b` if `choice` is 0.
    /// This operation is constant-time with respect to `choice`.
    pub fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
        let mut r = Poly::default();
        for i in 0..N {
            r.coeffs[i] = i16::conditional_select(&b.coeffs[i], &a.coeffs[i], choice);
        }
        r
    }
}

impl ConstantTimeEq for Poly {
    fn ct_eq(&self, other: &Self) -> Choice {
        let mut eq = Choice::from(1u8);
        for i in 0..N {
            eq &= self.coeffs[i].ct_eq(&other.coeffs[i]);
        }
        eq
    }
}

pub fn poly_add(a: &Poly, b: &Poly) -> Poly {
    let mut r = Poly::default();
    for i in 0..N {
        r.coeffs[i] = a.coeffs[i] + b.coeffs[i];
    }
    r
}

pub fn poly_add_assign(a: &mut Poly, b: &Poly) {
    for i in 0..N {
        a.coeffs[i] += b.coeffs[i];
    }
}

#[allow(dead_code)]
pub fn poly_sub(a: &Poly, b: &Poly) -> Poly {
    let mut r = Poly::default();
    for i in 0..N {
        r.coeffs[i] = a.coeffs[i] - b.coeffs[i];
    }
    r
}

#[allow(dead_code)]
pub fn poly_sub_assign(a: &mut Poly, b: &Poly) {
    for i in 0..N {
        a.coeffs[i] -= b.coeffs[i];
    }
}

#[allow(dead_code)]
pub fn poly_basemul(a: &Poly, b: &Poly) -> Poly {
    let mut r = Poly::default();
    for i in 0..64 {
        let zeta = ZETAS[64 + i];
        basemul(
            &mut r.coeffs[4 * i..4 * i + 2],
            &a.coeffs[4 * i..4 * i + 2],
            &b.coeffs[4 * i..4 * i + 2],
            zeta,
        );
        basemul(
            &mut r.coeffs[4 * i + 2..4 * i + 4],
            &a.coeffs[4 * i + 2..4 * i + 4],
            &b.coeffs[4 * i + 2..4 * i + 4],
            -zeta,
        );
    }
    r
}

pub fn poly_basemul_acc(r: &mut Poly, a: &Poly, b: &Poly) {
    #[cfg(feature = "simd")]
    {
        if crate::simd::poly_basemul_acc(&mut r.coeffs, &a.coeffs, &b.coeffs) {
            return;
        }
    }
    poly_basemul_acc_scalar(r, a, b);
}

pub(crate) fn poly_basemul_acc_scalar(r: &mut Poly, a: &Poly, b: &Poly) {
    for i in 0..64 {
        let zeta = ZETAS[64 + i];
        let mut tmp = [0i16; 2];
        basemul(
            &mut tmp,
            &a.coeffs[4 * i..4 * i + 2],
            &b.coeffs[4 * i..4 * i + 2],
            zeta,
        );
        r.coeffs[4 * i] = r.coeffs[4 * i].wrapping_add(tmp[0]);
        r.coeffs[4 * i + 1] = r.coeffs[4 * i + 1].wrapping_add(tmp[1]);
        basemul(
            &mut tmp,
            &a.coeffs[4 * i + 2..4 * i + 4],
            &b.coeffs[4 * i + 2..4 * i + 4],
            -zeta,
        );
        r.coeffs[4 * i + 2] = r.coeffs[4 * i + 2].wrapping_add(tmp[0]);
        r.coeffs[4 * i + 3] = r.coeffs[4 * i + 3].wrapping_add(tmp[1]);
    }
}

pub fn poly_reduce(poly: &mut Poly) {
    #[cfg(feature = "simd")]
    if crate::simd::reduce(poly) {
        return;
    }
    for i in 0..N {
        poly.coeffs[i] = barrett_reduce(poly.coeffs[i]);
    }
}

pub fn poly_reduce_full(poly: &mut Poly) {
    #[cfg(feature = "simd")]
    if crate::simd::reduce_full(poly) {
        return;
    }
    for i in 0..N {
        poly.coeffs[i] = barrett_reduce_full(poly.coeffs[i]);
    }
}

pub fn poly_to_mont(poly: &mut Poly) {
    #[cfg(feature = "simd")]
    if crate::simd::to_mont(poly) {
        return;
    }
    use crate::reduce::to_mont;
    for i in 0..N {
        poly.coeffs[i] = to_mont(poly.coeffs[i]);
    }
}

// `v / q` can compile to a variable-latency divide, which leaks the secret
// dividend (KyberSlash). With this ceil(2^35 / q), (v * m) >> 35 equals v / q
// for every v < 2^23.
const DIV_Q_MUL: u64 = 10_321_340;
const DIV_Q_SHIFT: u32 = 35;

#[inline]
const fn div_q(v: u32) -> u32 {
    ((v as u64 * DIV_Q_MUL) >> DIV_Q_SHIFT) as u32
}

#[inline]
pub fn compress(x: i16, d: u32) -> u16 {
    // Needs x in (-q, q) and d <= 11 to keep the dividend below 2^23.
    let x = caddq(x) as u32;
    let quotient = div_q((x << d) + Q as u32 / 2);
    (quotient & ((1 << d) - 1)) as u16
}

#[inline]
pub fn decompress(y: u16, d: u32) -> i16 {
    let y = y as u32;
    let result = ((y * (Q as u32)) + (1 << (d - 1))) >> d;
    result as i16
}

pub fn poly_compress(poly: &Poly, d: u32, out: &mut [u8]) {
    match d {
        4 => poly_compress_4(poly, out),
        5 => poly_compress_5(poly, out),
        10 => poly_compress_10(poly, out),
        11 => poly_compress_11(poly, out),
        _ => panic!(
            "Unsupported compression parameter d={} (supported: 4, 5, 10, 11)",
            d
        ),
    }
}

pub fn poly_decompress(bytes: &[u8], d: u32) -> Poly {
    match d {
        4 => poly_decompress_4(bytes),
        5 => poly_decompress_5(bytes),
        10 => poly_decompress_10(bytes),
        11 => poly_decompress_11(bytes),
        _ => panic!(
            "Unsupported decompression parameter d={} (supported: 4, 5, 10, 11)",
            d
        ),
    }
}

fn poly_compress_4(poly: &Poly, out: &mut [u8]) {
    for i in 0..128 {
        let t0 = compress(poly.coeffs[2 * i], 4) as u8;
        let t1 = compress(poly.coeffs[2 * i + 1], 4) as u8;
        out[i] = t0 | (t1 << 4);
    }
}

fn poly_decompress_4(bytes: &[u8]) -> Poly {
    let mut poly = Poly::default();
    for i in 0..128 {
        poly.coeffs[2 * i] = decompress((bytes[i] & 0x0F) as u16, 4);
        poly.coeffs[2 * i + 1] = decompress((bytes[i] >> 4) as u16, 4);
    }
    poly
}

fn poly_compress_5(poly: &Poly, out: &mut [u8]) {
    for i in 0..32 {
        let mut t = [0u8; 8];
        for j in 0..8 {
            t[j] = compress(poly.coeffs[8 * i + j], 5) as u8;
        }
        out[5 * i] = t[0] | (t[1] << 5);
        out[5 * i + 1] = (t[1] >> 3) | (t[2] << 2) | (t[3] << 7);
        out[5 * i + 2] = (t[3] >> 1) | (t[4] << 4);
        out[5 * i + 3] = (t[4] >> 4) | (t[5] << 1) | (t[6] << 6);
        out[5 * i + 4] = (t[6] >> 2) | (t[7] << 3);
    }
}

fn poly_decompress_5(bytes: &[u8]) -> Poly {
    let mut poly = Poly::default();
    for i in 0..32 {
        let b = &bytes[5 * i..5 * i + 5];
        poly.coeffs[8 * i] = decompress((b[0] & 0x1F) as u16, 5);
        poly.coeffs[8 * i + 1] = decompress(((b[0] >> 5) | ((b[1] & 0x03) << 3)) as u16, 5);
        poly.coeffs[8 * i + 2] = decompress(((b[1] >> 2) & 0x1F) as u16, 5);
        poly.coeffs[8 * i + 3] = decompress(((b[1] >> 7) | ((b[2] & 0x0F) << 1)) as u16, 5);
        poly.coeffs[8 * i + 4] = decompress(((b[2] >> 4) | ((b[3] & 0x01) << 4)) as u16, 5);
        poly.coeffs[8 * i + 5] = decompress(((b[3] >> 1) & 0x1F) as u16, 5);
        poly.coeffs[8 * i + 6] = decompress(((b[3] >> 6) | ((b[4] & 0x07) << 2)) as u16, 5);
        poly.coeffs[8 * i + 7] = decompress((b[4] >> 3) as u16, 5);
    }
    poly
}

fn poly_compress_10(poly: &Poly, out: &mut [u8]) {
    #[cfg(all(feature = "simd", target_arch = "x86_64"))]
    if let Some(dst) = out.first_chunk_mut::<320>() {
        if crate::simd::compress_10(poly, dst) {
            return;
        }
    }
    for i in 0..64 {
        let mut t = [0u16; 4];
        for j in 0..4 {
            t[j] = compress(poly.coeffs[4 * i + j], 10);
        }
        out[5 * i] = t[0] as u8;
        out[5 * i + 1] = ((t[0] >> 8) | (t[1] << 2)) as u8;
        out[5 * i + 2] = ((t[1] >> 6) | (t[2] << 4)) as u8;
        out[5 * i + 3] = ((t[2] >> 4) | (t[3] << 6)) as u8;
        out[5 * i + 4] = (t[3] >> 2) as u8;
    }
}

fn poly_decompress_10(bytes: &[u8]) -> Poly {
    let mut poly = Poly::default();
    #[cfg(all(feature = "simd", target_arch = "x86_64"))]
    if let Some(src) = bytes.first_chunk::<320>() {
        if crate::simd::decompress_10(src, &mut poly) {
            return poly;
        }
    }
    for i in 0..64 {
        let b = &bytes[5 * i..5 * i + 5];
        poly.coeffs[4 * i] = decompress((b[0] as u16) | ((b[1] as u16 & 0x03) << 8), 10);
        poly.coeffs[4 * i + 1] = decompress(((b[1] >> 2) as u16) | ((b[2] as u16 & 0x0F) << 6), 10);
        poly.coeffs[4 * i + 2] = decompress(((b[2] >> 4) as u16) | ((b[3] as u16 & 0x3F) << 4), 10);
        poly.coeffs[4 * i + 3] = decompress(((b[3] >> 6) as u16) | ((b[4] as u16) << 2), 10);
    }
    poly
}

fn poly_compress_11(poly: &Poly, out: &mut [u8]) {
    #[cfg(all(feature = "simd", target_arch = "x86_64"))]
    if let Some(dst) = out.first_chunk_mut::<352>() {
        if crate::simd::compress_11(poly, dst) {
            return;
        }
    }
    for i in 0..32 {
        let mut t = [0u16; 8];
        for j in 0..8 {
            t[j] = compress(poly.coeffs[8 * i + j], 11);
        }
        out[11 * i] = t[0] as u8;
        out[11 * i + 1] = ((t[0] >> 8) | (t[1] << 3)) as u8;
        out[11 * i + 2] = ((t[1] >> 5) | (t[2] << 6)) as u8;
        out[11 * i + 3] = (t[2] >> 2) as u8;
        out[11 * i + 4] = ((t[2] >> 10) | (t[3] << 1)) as u8;
        out[11 * i + 5] = ((t[3] >> 7) | (t[4] << 4)) as u8;
        out[11 * i + 6] = ((t[4] >> 4) | (t[5] << 7)) as u8;
        out[11 * i + 7] = (t[5] >> 1) as u8;
        out[11 * i + 8] = ((t[5] >> 9) | (t[6] << 2)) as u8;
        out[11 * i + 9] = ((t[6] >> 6) | (t[7] << 5)) as u8;
        out[11 * i + 10] = (t[7] >> 3) as u8;
    }
}

fn poly_decompress_11(bytes: &[u8]) -> Poly {
    let mut poly = Poly::default();
    #[cfg(all(feature = "simd", target_arch = "x86_64"))]
    if let Some(src) = bytes.first_chunk::<352>() {
        if crate::simd::decompress_11(src, &mut poly) {
            return poly;
        }
    }
    for i in 0..32 {
        let b = &bytes[11 * i..11 * i + 11];
        poly.coeffs[8 * i] = decompress((b[0] as u16) | ((b[1] as u16 & 0x07) << 8), 11);
        poly.coeffs[8 * i + 1] = decompress(((b[1] >> 3) as u16) | ((b[2] as u16 & 0x3F) << 5), 11);
        poly.coeffs[8 * i + 2] = decompress(
            ((b[2] >> 6) as u16) | ((b[3] as u16) << 2) | ((b[4] as u16 & 0x01) << 10),
            11,
        );
        poly.coeffs[8 * i + 3] = decompress(((b[4] >> 1) as u16) | ((b[5] as u16 & 0x0F) << 7), 11);
        poly.coeffs[8 * i + 4] = decompress(((b[5] >> 4) as u16) | ((b[6] as u16 & 0x7F) << 4), 11);
        poly.coeffs[8 * i + 5] = decompress(
            ((b[6] >> 7) as u16) | ((b[7] as u16) << 1) | ((b[8] as u16 & 0x03) << 9),
            11,
        );
        poly.coeffs[8 * i + 6] = decompress(((b[8] >> 2) as u16) | ((b[9] as u16 & 0x1F) << 6), 11);
        poly.coeffs[8 * i + 7] = decompress(((b[9] >> 5) as u16) | ((b[10] as u16) << 3), 11);
    }
    poly
}

pub fn poly_cbd(eta: usize, bytes: &[u8], poly: &mut Poly) {
    match eta {
        2 => poly_cbd2(poly, bytes),
        3 => poly_cbd3(poly, bytes),
        _ => panic!("Unsupported eta value: {} (supported: 2, 3)", eta),
    }
}

fn poly_cbd2(poly: &mut Poly, bytes: &[u8]) {
    for i in 0..128 {
        let t = bytes[i] as u32;

        let d = (t & 0x55) + ((t >> 1) & 0x55);

        let a = (d & 0x3) as i16;
        let b = ((d >> 2) & 0x3) as i16;
        poly.coeffs[2 * i] = a - b;

        let a = ((d >> 4) & 0x3) as i16;
        let b = ((d >> 6) & 0x3) as i16;
        poly.coeffs[2 * i + 1] = a - b;
    }
}

fn poly_cbd3(poly: &mut Poly, bytes: &[u8]) {
    for i in 0..64 {
        let t = (bytes[3 * i] as u32)
            | ((bytes[3 * i + 1] as u32) << 8)
            | ((bytes[3 * i + 2] as u32) << 16);

        let d = (t & 0x249249) + ((t >> 1) & 0x249249) + ((t >> 2) & 0x249249);

        for j in 0..4 {
            let a = ((d >> (6 * j)) & 0x7) as i16;
            let b = ((d >> (6 * j + 3)) & 0x7) as i16;
            poly.coeffs[4 * i + j] = a - b;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn poly_cbd(eta: usize, bytes: &[u8]) -> Poly {
        let mut poly = Poly::default();
        super::poly_cbd(eta, bytes, &mut poly);
        poly
    }

    #[test]
    fn wipe_clears_all_coefficients() {
        let mut poly = Poly::from_coeffs([i16::MIN; N]);
        poly.zeroize();
        assert_eq!(poly.coeffs, [0; N]);
    }

    #[test]
    fn test_poly_add() {
        let mut a = Poly::default();
        let mut b = Poly::default();

        for i in 0..N {
            a.coeffs[i] = i as i16;
            b.coeffs[i] = (N - i) as i16;
        }

        let c = poly_add(&a, &b);

        for i in 0..N {
            assert_eq!(c.coeffs[i], N as i16, "poly_add failed at index {}", i);
        }
    }

    #[test]
    fn test_poly_sub() {
        let mut a = Poly::default();
        let mut b = Poly::default();

        for i in 0..N {
            a.coeffs[i] = (2 * i) as i16;
            b.coeffs[i] = i as i16;
        }

        let c = poly_sub(&a, &b);

        for i in 0..N {
            assert_eq!(c.coeffs[i], i as i16, "poly_sub failed at index {}", i);
        }
    }

    fn compress_ref(x: i16, d: u32) -> u16 {
        let q = Q as i64;
        let x = (x as i64).rem_euclid(q);
        ((((x << (d + 1)) + q) / (2 * q)) % (1 << d)) as u16
    }

    fn decompress_ref(y: u16, d: u32) -> i16 {
        let q = Q as i64;
        ((2 * q * y as i64 + (1 << d)) / (1 << (d + 1))) as i16
    }

    #[test]
    fn test_div_q_exhaustive() {
        assert_eq!(DIV_Q_MUL, (1u64 << DIV_Q_SHIFT).div_ceil(Q as u64));
        for v in 0..(1u32 << 23) {
            assert_eq!(div_q(v), v / Q as u32, "div_q({})", v);
        }
    }

    #[test]
    fn packed_10_matches_scalar_for_every_coefficient() {
        let mut poly = Poly::new();
        let mut packed = [0; 320];
        for start in (1 - Q as i32..Q as i32).step_by(N) {
            for (i, x) in poly.coeffs.iter_mut().enumerate() {
                *x = (start + i as i32).min(Q as i32 - 1) as i16;
            }
            poly_compress(&poly, 10, &mut packed);
            let decoded = poly_decompress(&packed, 10);
            for (i, &x) in poly.coeffs.iter().enumerate() {
                let offset = 10 * i / 8;
                let bytes = u16::from_le_bytes([packed[offset], packed[offset + 1]]);
                let y = (bytes >> (10 * i % 8)) & 1023;
                assert_eq!(y, compress(x, 10));
                assert_eq!(decoded.coeffs[i], decompress(y, 10));
            }
        }
    }

    #[test]
    fn test_compress_exhaustive() {
        for d in [1u32, 4, 5, 10, 11] {
            for x in -(Q as i16 - 1)..Q as i16 {
                assert_eq!(compress(x, d), compress_ref(x, d), "d={}, x={}", d, x);
            }
        }
    }

    #[test]
    fn test_decompress_exhaustive() {
        for d in [1u32, 4, 5, 10, 11] {
            for y in 0..(1u16 << d) {
                assert_eq!(decompress(y, d), decompress_ref(y, d), "d={}, y={}", d, y);
            }
        }
    }

    #[test]
    fn test_compress_decompress_roundtrip_d4() {
        for x in (0..(Q as i16 - 200)).step_by(100) {
            let compressed = compress(x, 4);
            let decompressed = decompress(compressed, 4);

            let max_error = ((Q as i32) + (1 << 5) - 1) / (1 << 5);
            let error = ((x as i32) - (decompressed as i32)).abs();

            assert!(
                error <= max_error,
                "Compression error too large: d=4, x={}, compressed={}, decompressed={}, error={}, max={}",
                x, compressed, decompressed, error, max_error
            );
        }
    }

    #[test]
    fn test_compress_decompress_roundtrip_d10() {
        for x in (0..Q as i16).step_by(50) {
            let compressed = compress(x, 10);
            let decompressed = decompress(compressed, 10);

            let max_error = ((Q as i32) + (1 << 10)) / (1 << 11);
            let error = ((x as i32) - (decompressed as i32)).abs();

            assert!(
                error <= max_error,
                "Compression error too large: d=10, x={}, compressed={}, decompressed={}, error={}, max={}",
                x, compressed, decompressed, error, max_error
            );
        }
    }

    #[test]
    fn test_compress_range() {
        for d in [4u32, 5, 10, 11] {
            for x in (0..Q as i16).step_by(100) {
                let c = compress(x, d);
                assert!(
                    c < (1 << d),
                    "Compressed value {} out of range for d={}",
                    c,
                    d
                );
            }
        }
    }

    #[test]
    fn test_poly_compress_decompress_d4() {
        let mut poly = Poly::default();
        for i in 0..N {
            poly.coeffs[i] = ((i * 13) % (Q as usize - 400)) as i16;
        }

        let mut compressed = [0u8; 128];
        poly_compress(&poly, 4, &mut compressed);
        let decompressed = poly_decompress(&compressed, 4);

        for i in 0..N {
            let max_error = ((Q as i32) + 31) / 32;
            let error = ((poly.coeffs[i] as i32) - (decompressed.coeffs[i] as i32)).abs();
            assert!(
                error <= max_error,
                "Poly compression error at {}: original={}, decompressed={}, error={}",
                i,
                poly.coeffs[i],
                decompressed.coeffs[i],
                error
            );
        }
    }

    #[test]
    fn reductions_and_montgomery_conversion_match_scalar_for_every_i16() {
        for start in (i16::MIN as i32..=i16::MAX as i32).step_by(N) {
            let mut reduced =
                Poly::from_coeffs(core::array::from_fn(|i| (start + i as i32) as i16));
            let mut rounded = reduced.clone();
            let mut mont = reduced.clone();
            poly_reduce(&mut rounded);
            poly_reduce_full(&mut reduced);
            poly_to_mont(&mut mont);
            for i in 0..N {
                let x = (start + i as i32) as i16;
                assert_eq!(rounded.coeffs[i], barrett_reduce(x));
                assert_eq!(reduced.coeffs[i], barrett_reduce_full(x));
                assert_eq!(mont.coeffs[i], crate::reduce::to_mont(x));
            }
        }
    }

    #[test]
    fn eleven_bit_encoding_matches_reference() {
        let mut poly = Poly::new();
        for start in (1 - Q as i16..Q as i16).step_by(N) {
            let mut expected = [0u8; 352];
            for (i, x) in poly.coeffs.iter_mut().enumerate() {
                *x = (start + i as i16).min(Q as i16 - 1);
                let code = compress_ref(*x, 11);
                for bit in 0..11 {
                    let offset = i * 11 + bit;
                    expected[offset / 8] |= (((code >> bit) & 1) as u8) << (offset % 8);
                }
            }
            let mut encoded = [0u8; 352];
            poly_compress(&poly, 11, &mut encoded);
            assert_eq!(encoded, expected);
            let decoded = poly_decompress(&expected, 11);
            for (x, y) in poly.coeffs.iter().zip(decoded.coeffs) {
                assert_eq!(y, decompress_ref(compress_ref(*x, 11), 11));
            }
        }
    }

    #[test]
    fn test_poly_compress_decompress_d10() {
        let mut poly = Poly::default();
        for i in 0..N {
            poly.coeffs[i] = ((i * 17) % Q as usize) as i16;
        }

        let mut compressed = [0u8; 320];
        poly_compress(&poly, 10, &mut compressed);
        let decompressed = poly_decompress(&compressed, 10);

        for i in 0..N {
            let max_error = ((Q as i32) + 1024) / 2048;
            let error = ((poly.coeffs[i] as i32) - (decompressed.coeffs[i] as i32)).abs();
            assert!(
                error <= max_error,
                "Poly compression error at {}: original={}, decompressed={}, error={}",
                i,
                poly.coeffs[i],
                decompressed.coeffs[i],
                error
            );
        }
    }

    #[test]
    fn test_cbd2_all_zeros() {
        let bytes = [0u8; 128];
        let poly = poly_cbd(2, &bytes);

        for i in 0..N {
            assert_eq!(
                poly.coeffs[i], 0,
                "CBD2 with zero input should give zero polynomial"
            );
        }
    }

    #[test]
    fn test_cbd2_range() {
        let bytes: [u8; 128] = core::array::from_fn(|i| (i * 37) as u8);
        let poly = poly_cbd(2, &bytes);

        for (i, &c) in poly.coeffs.iter().enumerate() {
            assert!(
                c >= -2 && c <= 2,
                "CBD2 coefficient {} at index {} out of range [-2, 2]",
                c,
                i
            );
        }
    }

    #[test]
    fn test_cbd3_range() {
        let bytes: [u8; 192] = core::array::from_fn(|i| (i * 41) as u8);
        let poly = poly_cbd(3, &bytes);

        for (i, &c) in poly.coeffs.iter().enumerate() {
            assert!(
                c >= -3 && c <= 3,
                "CBD3 coefficient {} at index {} out of range [-3, 3]",
                c,
                i
            );
        }
    }

    #[test]
    fn test_cbd2_all_ones() {
        let bytes = [0xFFu8; 128];
        let poly = poly_cbd(2, &bytes);

        for i in 0..N {
            assert_eq!(
                poly.coeffs[i], 0,
                "CBD2 with all-ones should give zero at index {}",
                i
            );
        }
    }

    #[test]
    fn test_poly_basemul_commutativity() {
        use crate::ntt::ntt;
        use crate::reduce::to_mont;

        let mut a = Poly::default();
        let mut b = Poly::default();

        for i in 0..N {
            a.coeffs[i] = to_mont(((i * 17) % Q as usize) as i16);
            b.coeffs[i] = to_mont(((i * 31) % Q as usize) as i16);
        }

        ntt(&mut a);
        ntt(&mut b);

        let ab = poly_basemul(&a, &b);
        let ba = poly_basemul(&b, &a);

        for i in 0..N {
            assert_eq!(
                barrett_reduce_full(ab.coeffs[i]),
                barrett_reduce_full(ba.coeffs[i]),
                "Basemul not commutative at index {}",
                i
            );
        }
    }

    #[test]
    fn test_conditional_select() {
        let mut a = Poly::default();
        let mut b = Poly::default();

        for i in 0..N {
            a.coeffs[i] = 1;
            b.coeffs[i] = 2;
        }

        let selected_a = Poly::conditional_select(&a, &b, Choice::from(1u8));
        let selected_b = Poly::conditional_select(&a, &b, Choice::from(0u8));

        for i in 0..N {
            assert_eq!(selected_a.coeffs[i], 1);
            assert_eq!(selected_b.coeffs[i], 2);
        }
    }

    #[test]
    fn test_constant_time_eq() {
        let mut a = Poly::default();
        let mut b = Poly::default();

        for i in 0..N {
            a.coeffs[i] = i as i16;
            b.coeffs[i] = i as i16;
        }

        assert!(bool::from(a.ct_eq(&b)));

        b.coeffs[100] = 9999;
        assert!(!bool::from(a.ct_eq(&b)));
    }
}
