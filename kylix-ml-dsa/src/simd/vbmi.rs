//! Fixed-width ML-DSA fields in groups of sixteen coefficients.
use crate::poly::Poly;

#[rustversion::before(1.89)]
pub(crate) fn unpack<const BITS: usize>(_: &[u8], _: &mut Poly) -> bool {
    false
}

#[rustversion::before(1.89)]
pub(crate) fn pack_z<const BITS: usize>(_: &Poly, _: &mut [u8]) -> bool {
    false
}

#[rustversion::since(1.89)]
pub(crate) use wide::{pack_z, unpack};

// Select a four-byte window starting at each packed field's first byte.
// This also covers the three-byte candidates used by ExpandA.
#[rustversion::since(1.89)]
pub(super) const fn byte_offsets(bits: usize) -> [u8; 64] {
    let mut offsets = [0; 64];
    let mut i = 0;
    while i < 64 {
        offsets[i] = (i / 4 * bits / 8 + i % 4) as u8;
        i += 1;
    }
    offsets
}

#[rustversion::since(1.89)]
mod wide {
    use super::Poly;
    use crate::poly::N;
    use core::arch::x86_64::*;

    fn available() -> bool {
        #[cfg(feature = "std")]
        {
            std::is_x86_feature_detected!("avx512f")
                && std::is_x86_feature_detected!("avx512bw")
                && std::is_x86_feature_detected!("avx512vbmi")
        }
        #[cfg(not(feature = "std"))]
        {
            cfg!(all(
                target_feature = "avx512f",
                target_feature = "avx512bw",
                target_feature = "avx512vbmi"
            ))
        }
    }

    pub(crate) fn unpack<const BITS: usize>(src: &[u8], dst: &mut Poly) -> bool {
        const { assert!(matches!(BITS, 3 | 4 | 13 | 18 | 20)) };
        if !available() {
            return false;
        }
        assert_eq!(src.len(), N * BITS / 8);
        // SAFETY: All three features checked. Each 16-field block is 2 * BITS bytes.
        unsafe { decode::<BITS>(src, dst) };
        true
    }

    pub(crate) fn pack_z<const BITS: usize>(src: &Poly, dst: &mut [u8]) -> bool {
        const { assert!(BITS == 18 || BITS == 20) };
        if !available() {
            return false;
        }
        assert_eq!(dst.len(), N * BITS / 8);
        // SAFETY: Features checked above. The store mask covers exactly one block.
        unsafe { encode::<BITS>(src, dst) };
        true
    }

    #[target_feature(enable = "avx512f,avx512bw,avx512vbmi")]
    unsafe fn decode<const BITS: usize>(src: &[u8], dst: &mut Poly) {
        let center = match BITS {
            3 => 2,
            4 => 4,
            _ => 1 << (BITS - 1),
        };
        // Put the first byte of each field into the low byte of its lane.
        // Any trailing bits from the next field are discarded after shifting.
        let offsets = const { super::byte_offsets(BITS) };
        let shifts: [i32; 16] = core::array::from_fn(|i| (i * BITS % 8) as i32);
        let index = _mm512_loadu_si512(offsets.as_ptr().cast());
        let shift = _mm512_loadu_epi32(shifts.as_ptr());
        let mask = _mm512_set1_epi32((1 << BITS) - 1);
        for (input, output) in src
            .chunks_exact(2 * BITS)
            .zip(dst.coeffs.chunks_exact_mut(16))
        {
            let raw = _mm512_maskz_loadu_epi8((1 << (2 * BITS)) - 1, input.as_ptr().cast());
            let words = _mm512_permutexvar_epi8(index, raw);
            let fields = _mm512_and_si512(_mm512_srlv_epi32(words, shift), mask);
            _mm512_storeu_epi32(
                output.as_mut_ptr(),
                _mm512_sub_epi32(_mm512_set1_epi32(center), fields),
            );
        }
    }

    // Consecutive fields can share a byte, but fields of the same parity never
    // overlap. For z within the accepted norm, each shifted 18/20-bit
    // field fits in three bytes. Index 3 therefore selects a zero byte.
    const fn indices(bits: usize, parity: usize) -> [u8; 64] {
        let mut pick = [3; 64];
        let mut lane = parity;
        while lane < 16 {
            let start = lane * bits / 8;
            let mut i = start;
            while i < ((lane + 1) * bits).div_ceil(8) {
                pick[i] = (4 * lane + i - start) as u8;
                i += 1;
            }
            lane += 2;
        }
        pick
    }

    #[target_feature(enable = "avx512f,avx512bw,avx512vbmi")]
    unsafe fn encode<const BITS: usize>(src: &Poly, dst: &mut [u8]) {
        let even = const { indices(BITS, 0) };
        let odd = const { indices(BITS, 1) };
        let even = _mm512_loadu_si512(even.as_ptr().cast());
        let odd = _mm512_loadu_si512(odd.as_ptr().cast());
        let shifts: [i32; 16] = core::array::from_fn(|i| (i * BITS % 8) as i32);
        let shift = _mm512_loadu_epi32(shifts.as_ptr());
        let gamma = _mm512_set1_epi32(1 << (BITS - 1));
        for (input, output) in src
            .coeffs
            .chunks_exact(16)
            .zip(dst.chunks_exact_mut(2 * BITS))
        {
            let fields = _mm512_sub_epi32(gamma, _mm512_loadu_epi32(input.as_ptr()));
            let x = _mm512_sllv_epi32(fields, shift);
            let bytes = _mm512_or_si512(
                _mm512_permutexvar_epi8(even, x),
                _mm512_permutexvar_epi8(odd, x),
            );
            _mm512_mask_storeu_epi8(output.as_mut_ptr().cast(), (1 << (2 * BITS)) - 1, bytes);
        }
    }

    #[test]
    fn packed_fields_match_bit_stream() {
        if !available() {
            return;
        }
        fn check<const BITS: usize>(center: i32) {
            let mut bytes = [0u8; 641];
            let mut encoded = [0xa5; 642];
            for pass in 0..5 {
                for (i, b) in bytes.iter_mut().enumerate() {
                    *b = match pass {
                        0 => 0,
                        1 => 255,
                        _ => (i * 59 + pass * 113 + i / 5) as u8,
                    };
                }
                let n = N * BITS / 8;
                let input = &bytes[1..=n];
                let mut p = Poly::zero();
                assert!(unpack::<BITS>(input, &mut p));
                for (i, &x) in p.coeffs.iter().enumerate() {
                    let mut v = 0;
                    for bit in 0..BITS {
                        let pos = i * BITS + bit;
                        v |= i32::from((input[pos / 8] >> (pos % 8)) & 1) << bit;
                    }
                    assert_eq!(x, center - v);
                }
                if BITS == 18 {
                    assert!(pack_z::<18>(&p, &mut encoded[1..=n]));
                } else if BITS == 20 {
                    assert!(pack_z::<20>(&p, &mut encoded[1..=n]));
                } else {
                    continue;
                }
                assert_eq!(&encoded[1..=n], input);
                assert_eq!((encoded[0], encoded[n + 1]), (0xa5, 0xa5));
            }
        }
        check::<3>(2);
        check::<4>(4);
        check::<13>(1 << 12);
        check::<18>(1 << 17);
        check::<20>(1 << 19);
    }
}
