//! Decode 10-bit public-key or 18/20-bit signature coefficients.
//! Two overlapping 16-byte reads stay inside each 18- or 20-byte group.
use crate::poly::{Poly, N};

#[cfg(target_arch = "x86_64")]
pub(crate) fn scaled_t1(input: &[u8], poly: &mut Poly) -> bool {
    assert_eq!(input.len(), N * 10 / 8);
    if !super::has_avx2() {
        return false;
    }
    // SAFETY: AVX2 detected. Each 20-byte block produces 16 coefficients.
    unsafe { scaled_t1_avx2(input, poly) };
    true
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn scaled_t1_avx2(input: &[u8], poly: &mut Poly) {
    use core::arch::x86_64::*;
    // The second load starts four bytes into the block. Its first
    // coefficient starts at byte ten, hence shuffle index six.
    let pairs = _mm256_setr_epi8(
        0, 1, 1, 2, 2, 3, 3, 4, 5, 6, 6, 7, 7, 8, 8, 9, 6, 7, 7, 8, 8, 9, 9, 10, 11, 12, 12, 13,
        13, 14, 14, 15,
    );
    // Align fields starting at bits 0, 2, 4, 6 to bits 6..15 of each
    // word. Widen unsigned before applying the remaining D - 6 bits.
    let align = _mm256_setr_epi16(64, 16, 4, 1, 64, 16, 4, 1, 64, 16, 4, 1, 64, 16, 4, 1);
    const SHIFT: i32 = crate::rounding::D as i32 - 6;
    for (src, dst) in input.chunks_exact(20).zip(poly.coeffs.chunks_exact_mut(16)) {
        let lo = _mm_loadu_si128(src.as_ptr().cast());
        let hi = _mm_loadu_si128(src.as_ptr().add(4).cast());
        let x = _mm256_shuffle_epi8(_mm256_set_m128i(hi, lo), pairs);
        let words = _mm256_and_si256(_mm256_mullo_epi16(x, align), _mm256_set1_epi16(-64));
        let a = _mm256_cvtepu16_epi32(_mm256_castsi256_si128(words));
        let b = _mm256_cvtepu16_epi32(_mm256_extracti128_si256::<1>(words));
        _mm256_storeu_si256(dst.as_mut_ptr().cast(), _mm256_slli_epi32::<SHIFT>(a));
        _mm256_storeu_si256(
            dst.as_mut_ptr().add(8).cast(),
            _mm256_slli_epi32::<SHIFT>(b),
        );
    }
}

pub(crate) fn z<const BITS: usize>(input: &[u8], poly: &mut Poly) -> bool {
    const { assert!(BITS == 18 || BITS == 20) };
    assert_eq!(input.len(), N * BITS / 8);
    #[cfg(target_arch = "x86_64")]
    if super::vbmi::unpack::<BITS>(input, poly) {
        return true;
    }
    #[cfg(target_arch = "x86_64")]
    if !super::has_avx2() {
        return false;
    }
    // SAFETY: feature checked above or guaranteed at compile time.
    unsafe { inner::<BITS>(input, poly) }
    true
}

// Three bytes contain the coefficient including its initial bit offset.
// The fourth byte is selected out of range to zero it in both backends.
const fn shuffle(bits: usize, second: bool) -> [u8; 16] {
    let start = if second { 16 - bits / 2 } else { 0 };
    let mut idx = [255; 16];
    let mut i = 0;
    while i < 4 {
        let pos = start + i * bits / 8;
        idx[4 * i] = pos as u8;
        idx[4 * i + 1] = (pos + 1) as u8;
        idx[4 * i + 2] = (pos + 2) as u8;
        i += 1;
    }
    idx
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn inner<const BITS: usize>(input: &[u8], poly: &mut Poly) {
    use core::arch::x86_64::*;
    let lo = const { shuffle(BITS, false) };
    let hi = const { shuffle(BITS, true) };
    let idx = _mm256_set_m128i(
        _mm_loadu_si128(hi.as_ptr().cast()),
        _mm_loadu_si128(lo.as_ptr().cast()),
    );
    let shifts = if BITS == 18 {
        _mm256_setr_epi32(0, 2, 4, 6, 0, 2, 4, 6)
    } else {
        _mm256_setr_epi32(0, 4, 0, 4, 0, 4, 0, 4)
    };
    for (src, dst) in input
        .chunks_exact(BITS)
        .zip(poly.coeffs.chunks_exact_mut(8))
    {
        let x = _mm_loadu_si128(src.as_ptr().cast());
        let y = _mm_loadu_si128(src.as_ptr().add(BITS - 16).cast());
        let raw = _mm256_shuffle_epi8(_mm256_set_m128i(y, x), idx);
        let values = _mm256_and_si256(
            _mm256_srlv_epi32(raw, shifts),
            _mm256_set1_epi32((1 << BITS) - 1),
        );
        _mm256_storeu_si256(
            dst.as_mut_ptr().cast(),
            _mm256_sub_epi32(_mm256_set1_epi32(1 << (BITS - 1)), values),
        );
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn inner<const BITS: usize>(input: &[u8], poly: &mut Poly) {
    use core::arch::aarch64::*;
    let lo = vld1q_u8(const { shuffle(BITS, false) }.as_ptr());
    let hi = vld1q_u8(const { shuffle(BITS, true) }.as_ptr());
    let shifts = if BITS == 18 {
        vld1q_s32([0, -2, -4, -6].as_ptr())
    } else {
        vld1q_s32([0, -4, 0, -4].as_ptr())
    };
    for (src, dst) in input
        .chunks_exact(BITS)
        .zip(poly.coeffs.chunks_exact_mut(8))
    {
        for (pos, idx, out) in [(0, lo, 0), (BITS - 16, hi, 4)] {
            let raw = vreinterpretq_u32_u8(vqtbl1q_u8(vld1q_u8(src.as_ptr().add(pos)), idx));
            let values = vandq_u32(vshlq_u32(raw, shifts), vdupq_n_u32((1 << BITS) - 1));
            vst1q_s32(
                dst.as_mut_ptr().add(out),
                vsubq_s32(vdupq_n_s32(1 << (BITS - 1)), vreinterpretq_s32_u32(values)),
            );
        }
    }
}

#[test]
fn unpack_matches_bitstream_across_group_boundaries() {
    fn check<const BITS: usize>() {
        #[cfg(target_arch = "x86_64")]
        if !super::has_avx2() {
            return;
        }
        let mut input = [0u8; 640];
        for (i, b) in input.iter_mut().enumerate() {
            *b = (i * 73 + i / 13) as u8;
        }
        let mut p = Poly::zero();
        assert!(z::<BITS>(&input[..N * BITS / 8], &mut p));
        #[cfg(target_arch = "x86_64")]
        {
            let mut avx2 = Poly::zero();
            // SAFETY: The test checks AVX2 and the slice contains all N fields.
            unsafe { inner::<BITS>(&input[..N * BITS / 8], &mut avx2) };
            assert_eq!(avx2.coeffs, p.coeffs);
        }
        for (i, &value) in p.coeffs.iter().enumerate() {
            let mut x = 0;
            for bit in 0..BITS {
                let pos = i * BITS + bit;
                x |= i32::from((input[pos / 8] >> (pos % 8)) & 1) << bit;
            }
            assert_eq!(value, (1 << (BITS - 1)) - x);
        }
    }
    check::<18>();
    check::<20>();
}
