#![allow(clippy::needless_range_loop)]

use crate::params::common::Q;
use crate::poly::{compress, Poly};
use crate::reduce::cond_reduce;
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};

#[inline]
fn unpack_12bit_coeffs(chunk: &[u8]) -> (u16, u16) {
    debug_assert_eq!(chunk.len(), 3);
    let b0 = chunk[0] as u16;
    let b1 = chunk[1] as u16;
    let b2 = chunk[2] as u16;
    let c0 = b0 | ((b1 & 0x0F) << 8);
    let c1 = (b1 >> 4) | (b2 << 4);
    (c0, c1)
}

pub fn poly_to_bytes(poly: &Poly, bytes: &mut [u8]) {
    #[cfg(feature = "simd")]
    if let Some(out) = bytes.first_chunk_mut::<384>() {
        if crate::simd::encode_12(poly, out) {
            return;
        }
    }
    for i in 0..128 {
        let c0 = poly.coeffs[2 * i] as u16;
        let c1 = poly.coeffs[2 * i + 1] as u16;

        bytes[3 * i] = c0 as u8;
        bytes[3 * i + 1] = ((c0 >> 8) | (c1 << 4)) as u8;
        bytes[3 * i + 2] = (c1 >> 4) as u8;
    }
}

pub(crate) fn poly_from_bytes_into(bytes: &[u8; 384], poly: &mut Poly) {
    #[cfg(feature = "simd")]
    if crate::simd::decode_12(bytes, poly) {
        return;
    }

    // Direct indexing: chunks_exact would divide the (public) length by 3,
    // leaving divide instructions in this secret-key decoder at some opt-levels.
    for i in 0..128 {
        let (c0, c1) = unpack_12bit_coeffs(&bytes[3 * i..3 * i + 3]);

        // `% q` can compile to a variable-latency divide. One conditional subtraction
        // is exact for 12-bit values. The secret key needs it, because only the
        // public key is checked for coefficients of at least q.
        poly.coeffs[2 * i] = cond_reduce(c0 as i16);
        poly.coeffs[2 * i + 1] = cond_reduce(c1 as i16);
    }
}

pub fn msg_to_poly(m: &[u8; 32], poly: &mut Poly) {
    #[cfg(all(feature = "simd", target_arch = "x86_64"))]
    if crate::simd::expand_message(m, poly) {
        return;
    }
    const HALF_Q: i16 = (Q as i16 + 1) / 2;

    for i in 0..32 {
        for j in 0..8 {
            let bit = Choice::from((m[i] >> j) & 1);
            poly.coeffs[8 * i + j] = i16::conditional_select(&0, &HALF_Q, bit);
        }
    }
}

pub fn poly_to_msg(poly: &Poly, m: &mut [u8; 32]) {
    #[cfg(all(feature = "simd", target_arch = "x86_64"))]
    if crate::simd::decode_message(poly, m) {
        return;
    }
    m.fill(0);

    for i in 0..32 {
        for j in 0..8 {
            m[i] |= (compress(poly.coeffs[8 * i + j], 1) as u8) << j;
        }
    }
}

pub(crate) fn check_ek_modulus(ek: &[u8]) -> bool {
    if ek.len() <= 32 {
        return false;
    }

    let t_len = ek.len() - 32;

    if t_len % 384 != 0 {
        return false;
    }

    let t_bytes = &ek[..t_len];
    #[cfg(feature = "simd")]
    if let Some(max) = crate::simd::max_12(t_bytes) {
        return bool::from(((max + (4096 - Q)) >> 12).ct_eq(&0));
    }
    // Adding 4096 - q sets bit 12 exactly for values >= q.
    let mut valid = Choice::from(1);
    for group in t_bytes.chunks_exact(24) {
        let mut carries = 0u16;
        for chunk in group.chunks_exact(3) {
            let (c0, c1) = unpack_12bit_coeffs(chunk);
            carries |= (c0 + (4096 - Q)) | (c1 + (4096 - Q));
        }
        valid &= (carries >> 12).ct_eq(&0);
    }
    bool::from(valid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::common::N;

    fn poly_from_bytes(bytes: &[u8; 384]) -> Poly {
        let mut poly = Poly::from_coeffs([-1; N]);
        poly_from_bytes_into(bytes, &mut poly);
        poly
    }

    fn msg_to_poly(m: &[u8; 32]) -> Poly {
        let mut poly = Poly::new();
        super::msg_to_poly(m, &mut poly);
        poly
    }

    fn poly_to_msg(poly: &Poly) -> [u8; 32] {
        let mut m = [0u8; 32];
        super::poly_to_msg(poly, &mut m);
        m
    }
    #[cfg(not(feature = "std"))]
    use alloc::vec;

    #[test]
    fn byte_encode_12_matches_bit_layout_without_overwriting_suffix() {
        let poly = Poly::from_coeffs(core::array::from_fn(|i| {
            ((313 * i + 79) % usize::from(Q)) as i16
        }));
        let mut bytes = [0xa5; 400];
        poly_to_bytes(&poly, &mut bytes);
        for (pair, encoded) in poly.coeffs.chunks_exact(2).zip(bytes.chunks_exact(3)) {
            let bits = pair[0] as u32 | ((pair[1] as u32) << 12);
            assert_eq!(encoded, &bits.to_le_bytes()[..3]);
        }
        assert_eq!(&bytes[384..], &[0xa5; 16]);
    }

    #[test]
    fn test_poly_to_bytes_from_bytes_roundtrip() {
        let mut poly = Poly::new();
        for i in 0..N {
            poly.coeffs[i] = (i as i16 * 13) % (Q as i16);
        }

        let mut bytes = [0u8; 384];
        poly_to_bytes(&poly, &mut bytes);
        let recovered = poly_from_bytes(&bytes);

        for i in 0..N {
            assert_eq!(
                poly.coeffs[i], recovered.coeffs[i],
                "Mismatch at index {}",
                i
            );
        }
    }

    #[test]
    fn test_poly_to_bytes_from_bytes_zero() {
        let poly = Poly::new();
        let mut bytes = [0u8; 384];
        poly_to_bytes(&poly, &mut bytes);
        let recovered = poly_from_bytes(&bytes);

        for i in 0..N {
            assert_eq!(recovered.coeffs[i], 0);
        }
        assert!(bytes.iter().all(|&b| b == 0));
    }

    #[test]
    fn test_poly_to_bytes_from_bytes_max() {
        let mut poly = Poly::new();
        for i in 0..N {
            poly.coeffs[i] = (Q - 1) as i16;
        }

        let mut bytes = [0u8; 384];
        poly_to_bytes(&poly, &mut bytes);
        let recovered = poly_from_bytes(&bytes);

        for i in 0..N {
            assert_eq!(recovered.coeffs[i], (Q - 1) as i16);
        }
    }

    #[test]
    fn test_poly_from_bytes_all_12bit_values() {
        for offset in [0usize, 1] {
            for base in (0..4096).step_by(N) {
                let value = |i: usize| ((base + i + offset) % 4096) as u16;
                let mut bytes = [0u8; 384];
                for i in 0..128 {
                    let (c0, c1) = (value(2 * i), value(2 * i + 1));
                    bytes[3 * i] = c0 as u8;
                    bytes[3 * i + 1] = ((c0 >> 8) | (c1 << 4)) as u8;
                    bytes[3 * i + 2] = (c1 >> 4) as u8;
                }
                let poly = poly_from_bytes(&bytes);
                for i in 0..N {
                    assert_eq!(
                        poly.coeffs[i],
                        (value(i) % Q) as i16,
                        "ByteDecode12 of {}",
                        value(i)
                    );
                }
            }
        }
    }

    #[test]
    fn test_poly_to_msg_exhaustive() {
        let expected_bit = |x: i16| {
            let x = x.rem_euclid(Q as i16);
            (833..=2496).contains(&x) as u8
        };
        let min = -(Q as i16 - 1);
        let mut start = min;
        while start < Q as i16 {
            let mut poly = Poly::new();
            for i in 0..N {
                poly.coeffs[i] = (start + i as i16).min(Q as i16 - 1);
            }
            let m = poly_to_msg(&poly);
            for i in 0..N {
                let bit = (m[i / 8] >> (i % 8)) & 1;
                assert_eq!(
                    bit,
                    expected_bit(poly.coeffs[i]),
                    "poly_to_msg bit for {}",
                    poly.coeffs[i]
                );
            }
            start = start.saturating_add(N as i16);
        }
    }

    #[test]
    fn test_poly_to_msg_boundaries() {
        for (x, bit) in [
            (0i16, 0u8),
            (832, 0),
            (833, 1),
            (1664, 1),
            (1665, 1),
            (2496, 1),
            (2497, 0),
            (3328, 0),
            (-1, 0),
            (-832, 0),
            (-833, 1),
            (-1664, 1),
            (-3328, 0),
        ] {
            let mut poly = Poly::new();
            poly.coeffs[0] = x;
            assert_eq!(poly_to_msg(&poly)[0] & 1, bit, "poly_to_msg bit for {}", x);
        }
    }

    #[test]
    fn decode_message_preserves_each_bit_position() {
        for bit in 0..256 {
            let mut poly = Poly::new();
            poly.coeffs[bit] = if bit % 2 == 0 { 833 } else { -833 };
            let mut expected = [0; 32];
            expected[bit / 8] = 1 << (bit % 8);
            assert_eq!(poly_to_msg(&poly), expected);
        }
    }

    #[test]
    fn expand_message_preserves_each_bit_position() {
        for bit in 0..256 {
            let mut m = [0; 32];
            m[bit / 8] = 1 << (bit % 8);
            let mut expected = [0; 256];
            expected[bit] = 1665;
            assert_eq!(msg_to_poly(&m).coeffs, expected);
        }
    }

    #[test]
    fn test_msg_to_poly_all_byte_values() {
        let half_q = ((Q as i16) + 1) / 2;
        for b in 0..=255u8 {
            let msg = [b; 32];
            let poly = msg_to_poly(&msg);
            for i in 0..N {
                let bit = ((b >> (i % 8)) & 1) as i16;
                assert_eq!(poly.coeffs[i], bit * half_q, "msg_to_poly byte {:#04x}", b);
            }
            assert_eq!(poly_to_msg(&poly), msg);
        }
    }

    #[test]
    fn test_msg_to_poly_to_msg_roundtrip() {
        let msg = [0x42u8; 32];
        let poly = msg_to_poly(&msg);
        let recovered = poly_to_msg(&poly);
        assert_eq!(msg, recovered);
    }

    #[test]
    fn test_msg_to_poly_all_zeros() {
        let msg = [0u8; 32];
        let poly = msg_to_poly(&msg);

        for i in 0..N {
            assert_eq!(poly.coeffs[i], 0);
        }
    }

    #[test]
    fn test_msg_to_poly_all_ones() {
        let msg = [0xFFu8; 32];
        let poly = msg_to_poly(&msg);
        let half_q = ((Q as i16) + 1) / 2;

        for i in 0..N {
            assert_eq!(poly.coeffs[i], half_q);
        }
    }

    #[test]
    fn check_each_12_bit_value_in_both_positions() {
        let mut ek = [0u8; 2 * 384 + 32];
        for x in 0..4096u16 {
            for shift in [0, 12] {
                ek[381..384].copy_from_slice(&((x as u32) << shift).to_le_bytes()[..3]);
                assert_eq!(check_ek_modulus(&ek), x < Q);
            }
        }
    }

    #[test]
    fn modulus_check_covers_every_coefficient_and_excludes_rho() {
        let mut ek = [0; 384 + 32];
        ek[384..].fill(0xff);
        assert!(check_ek_modulus(&ek));
        for pair in 0..128 {
            let start = 3 * pair;
            for shift in [0, 12] {
                ek[start..start + 3].copy_from_slice(&(u32::from(Q) << shift).to_le_bytes()[..3]);
                assert!(!check_ek_modulus(&ek));
            }
            ek[start..start + 3].fill(0);
        }
    }

    #[test]
    fn test_check_ek_modulus_valid() {
        let ek_size = 3 * 384 + 32;
        let t_size = 3 * 384;

        let ek_zeros = vec![0u8; ek_size];
        assert!(check_ek_modulus(&ek_zeros));

        let mut ek_max = vec![0u8; ek_size];
        for chunk in ek_max[..t_size].chunks_exact_mut(3) {
            chunk[0] = 0x00;
            chunk[1] = 0x0D;
            chunk[2] = 0xD0;
        }
        assert!(check_ek_modulus(&ek_max));
    }

    #[test]
    fn test_check_ek_modulus_invalid() {
        let ek_size = 3 * 384 + 32;
        let t_size = 3 * 384;

        let mut ek = vec![0u8; ek_size];
        ek[0] = 0x01;
        ek[1] = 0x0D;
        assert!(!check_ek_modulus(&ek));

        let mut ek2 = vec![0u8; ek_size];
        ek2[1] = 0x10;
        ek2[2] = 0xD0;
        assert!(!check_ek_modulus(&ek2));

        let mut ek3 = vec![0u8; ek_size];
        ek3[0] = 0xFF;
        ek3[1] = 0x0F;
        assert!(!check_ek_modulus(&ek3));

        let mut ek3b = vec![0u8; ek_size];
        ek3b[1] = 0xF0;
        ek3b[2] = 0xFF;
        assert!(!check_ek_modulus(&ek3b));

        let mut ek4 = vec![0u8; ek_size];
        let mid = t_size / 2;
        let mid_aligned = mid - (mid % 3);
        ek4[mid_aligned] = 0x01;
        ek4[mid_aligned + 1] = 0x0D;
        assert!(!check_ek_modulus(&ek4));

        assert!(!check_ek_modulus(&[]));
        assert!(!check_ek_modulus(&[0u8; 31]));
        assert!(!check_ek_modulus(&[0u8; 32]));
        assert!(!check_ek_modulus(&[0u8; 35]));
        assert!(!check_ek_modulus(&[0u8; 32 + 383]));
        assert!(!check_ek_modulus(&[0u8; 32 + 384 + 1]));
    }
}
