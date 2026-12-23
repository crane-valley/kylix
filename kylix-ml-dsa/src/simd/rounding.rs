//! High-bit encoding and hint masks in coefficient order.
use crate::poly::{Poly, N};
use crate::reduce::Q;
use core::arch::x86_64::*;

pub(crate) fn encode<const G: i32>(w: &Poly, w1: &mut Poly, out: &mut [u8]) -> bool {
    if !super::has_avx2() {
        return false;
    }
    assert_eq!(out.len(), if G == 261_888 { 128 } else { 192 });
    // SAFETY: AVX2 detected, with room for all eight blocks.
    unsafe { encode_avx2::<G>(w, Some(w1), out) };
    true
}

pub(crate) fn encode_hinted<const G: i32>(w: &mut Poly, positions: &[u8], out: &mut [u8]) -> bool {
    if !super::has_avx2() {
        return false;
    }
    assert_eq!(out.len(), if G == 261_888 { 128 } else { 192 });
    // Each validated public index occurs once. HighBits(k * 2G) = k
    // for every possible UseHint result, including wraparound to zero.
    for &index in positions {
        let x = &mut w.coeffs[index as usize];
        *x = crate::rounding::use_hint(1, *x, G) * (2 * G);
    }
    // SAFETY: AVX2 detected and the output length covers all eight blocks.
    unsafe { encode_avx2::<G>(w, None, out) };
    true
}

pub(crate) fn subtract_low<const G: i32>(w: &mut Poly, product: &mut Poly) -> bool {
    if !super::has_avx2() {
        return false;
    }
    // SAFETY: AVX2 detected. Both arrays contain N coefficients.
    unsafe { subtract_avx2::<G>(w, product) };
    true
}

pub(crate) fn hints(w: &Poly, w1: &Poly, ct0: &Poly, gamma2: i32, row: &mut [u32; N / 32]) -> bool {
    if !super::has_avx2() {
        return false;
    }
    // SAFETY: AVX2 detected. Each output word covers 32 coefficients.
    unsafe { hints_avx2(w, w1, ct0, gamma2, row) };
    true
}

// Lane-wise equivalent of rounding::decompose for canonical inputs.
#[inline]
#[target_feature(enable = "avx2")]
unsafe fn high(x: __m256i, gamma2: i32) -> __m256i {
    let t = _mm256_srli_epi32::<7>(_mm256_add_epi32(x, _mm256_set1_epi32(127)));
    if gamma2 == 261_888 {
        let a = _mm256_mullo_epi32(t, _mm256_set1_epi32(1025));
        let b = _mm256_srli_epi32::<22>(_mm256_add_epi32(a, _mm256_set1_epi32(1 << 21)));
        _mm256_and_si256(b, _mm256_set1_epi32(15))
    } else {
        let a = _mm256_mullo_epi32(t, _mm256_set1_epi32(11275));
        let b = _mm256_srli_epi32::<24>(_mm256_add_epi32(a, _mm256_set1_epi32(1 << 23)));
        _mm256_and_si256(b, _mm256_cmpgt_epi32(_mm256_set1_epi32(44), b))
    }
}

#[inline]
#[target_feature(enable = "avx2")]
unsafe fn canonical(x: __m256i) -> __m256i {
    let q = _mm256_set1_epi32(Q);
    let x = _mm256_add_epi32(x, _mm256_and_si256(_mm256_srai_epi32::<31>(x), q));
    let x = _mm256_sub_epi32(x, q);
    _mm256_add_epi32(x, _mm256_and_si256(_mm256_srai_epi32::<31>(x), q))
}

#[target_feature(enable = "avx2")]
unsafe fn encode_avx2<const G: i32>(w: &Poly, mut w1: Option<&mut Poly>, out: &mut [u8]) {
    let width = if G == 261_888 { 4 } else { 6 };
    let weights = _mm256_set1_epi32(1 | (1 << (16 + width)));
    for (block, bytes) in out.chunks_exact_mut(4 * width).enumerate() {
        let base = block * 32;
        let mut v = [_mm256_setzero_si256(); 4];
        for (j, lane) in v.iter_mut().enumerate() {
            let i = base + 8 * j;
            *lane = high(_mm256_loadu_si256(w.coeffs.as_ptr().add(i).cast()), G);
            if let Some(high_bits) = &mut w1 {
                _mm256_storeu_si256(high_bits.coeffs.as_mut_ptr().add(i).cast(), *lane);
            }
        }
        // Each pack operates within 128-bit halves. Restore the order
        // once, after combining adjacent coefficients into pairs.
        let a = _mm256_madd_epi16(_mm256_packs_epi32(v[0], v[1]), weights);
        let b = _mm256_madd_epi16(_mm256_packs_epi32(v[2], v[3]), weights);
        let pairs = _mm256_packs_epi32(a, b);
        if width == 4 {
            let packed = _mm_packus_epi16(
                _mm256_castsi256_si128(pairs),
                _mm256_extracti128_si256::<1>(pairs),
            );
            let order = _mm_setr_epi8(0, 1, 8, 9, 2, 3, 10, 11, 4, 5, 12, 13, 6, 7, 14, 15);
            _mm_storeu_si128(bytes.as_mut_ptr().cast(), _mm_shuffle_epi8(packed, order));
        } else {
            let groups = _mm256_madd_epi16(pairs, _mm256_set1_epi32(1 | (4096 << 16)));
            let groups =
                _mm256_permutevar8x32_epi32(groups, _mm256_setr_epi32(0, 4, 1, 5, 2, 6, 3, 7));
            let select = _mm_setr_epi8(0, 1, 2, 4, 5, 6, 8, 9, 10, 12, 13, 14, -1, -1, -1, -1);
            let packed = _mm256_shuffle_epi8(groups, _mm256_broadcastsi128_si256(select));
            // Store exactly twelve bytes per half, including the final block.
            for (dst, half) in bytes.chunks_exact_mut(12).zip([
                _mm256_castsi256_si128(packed),
                _mm256_extracti128_si256::<1>(packed),
            ]) {
                _mm_storel_epi64(dst.as_mut_ptr().cast(), half);
                dst.as_mut_ptr()
                    .add(8)
                    .cast::<i32>()
                    .write_unaligned(_mm_extract_epi32::<2>(half));
            }
        }
    }
}

#[target_feature(enable = "avx2")]
unsafe fn subtract_avx2<const G: i32>(w: &mut Poly, product: &mut Poly) {
    for i in (0..N).step_by(8) {
        let a = w.coeffs.as_mut_ptr().add(i).cast();
        let b = product.coeffs.as_mut_ptr().add(i).cast();
        let r = canonical(_mm256_sub_epi32(
            _mm256_loadu_si256(a),
            _mm256_loadu_si256(b),
        ));
        _mm256_storeu_si256(a, r);
        let low = _mm256_sub_epi32(r, _mm256_mullo_epi32(high(r, G), _mm256_set1_epi32(2 * G)));
        let wrap = _mm256_cmpgt_epi32(low, _mm256_set1_epi32(Q / 2));
        _mm256_storeu_si256(
            b,
            _mm256_sub_epi32(low, _mm256_and_si256(wrap, _mm256_set1_epi32(Q))),
        );
    }
}

#[target_feature(enable = "avx2")]
unsafe fn hints_avx2(w: &Poly, w1: &Poly, ct0: &Poly, gamma2: i32, row: &mut [u32; N / 32]) {
    for (group, word) in row.iter_mut().enumerate() {
        let mut equal = 0;
        for j in 0..4 {
            let i = group * 32 + j * 8;
            let a = _mm256_loadu_si256(w.coeffs.as_ptr().add(i).cast());
            let b = _mm256_loadu_si256(ct0.coeffs.as_ptr().add(i).cast());
            let expected = _mm256_loadu_si256(w1.coeffs.as_ptr().add(i).cast());
            let actual = high(canonical(_mm256_add_epi32(a, b)), gamma2);
            let matches = _mm256_cmpeq_epi32(expected, actual);
            equal |= (_mm256_movemask_ps(_mm256_castsi256_ps(matches)) as u32) << (8 * j);
        }
        *word = !equal;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        packing::pack_w1,
        rounding::{highbits, lowbits, make_hint},
    };

    fn check<const G: i32>() {
        let mut w = Poly::zero();
        let mut w1 = Poly::zero();
        let mut product = Poly::zero();
        let mut expected = Poly::zero();
        let mut row = [0u32; N / 32];
        let len = if G == 261_888 { 128 } else { 192 };
        let mut bytes = [0u8; 192];
        let mut reference = [0u8; 192];
        for offset in [-1, 0, 1] {
            for i in 0..N {
                let x = (i as i32 * G + offset).rem_euclid(Q - 1);
                w.coeffs[i] = if i == 0 { Q - 1 } else { x };
                expected.coeffs[i] = highbits(w.coeffs[i], G);
                product.coeffs[i] = [0, Q - 1, 1 - Q, -G, 1, G, -1, 0][i % 8];
            }
            pack_w1(&expected, G, &mut reference[..len]);
            assert!(encode::<G>(&w, &mut w1, &mut bytes[..len]));
            assert_eq!(bytes, reference);
            assert_eq!(w1.coeffs, expected.coeffs);
            let original = w.coeffs;
            let delta = product.coeffs;
            assert!(subtract_low::<G>(&mut w, &mut product));
            assert!(hints(&w, &w1, &product, G, &mut row));
            for i in 0..N {
                let v = (original[i] - delta[i]).rem_euclid(Q);
                assert_eq!(w.coeffs[i], v);
                assert_eq!(product.coeffs[i], lowbits(v, G));
                let r = (v + product.coeffs[i]).rem_euclid(Q);
                assert_eq!(
                    (row[i / 32] >> (i % 32)) & 1,
                    make_hint(expected.coeffs[i], r, G) as u32
                );
            }
        }
    }

    #[test]
    fn signing_rounding_matches_scalar_at_wraps_and_ties() {
        if super::super::has_avx2() {
            check::<95_232>();
            check::<261_888>();
        }
    }
}
