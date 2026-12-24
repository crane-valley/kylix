//! Fixed-width ML-DSA fields using AVX-512 byte permutations.
use crate::poly::Poly;

#[rustversion::before(1.89)]
pub(crate) fn unpack<const BITS: usize>(_: &[u8], _: &mut Poly) -> bool {
    false
}

#[rustversion::before(1.89)]
pub(crate) fn pack_z<const BITS: usize>(_: &Poly, _: &mut [u8]) -> bool {
    false
}

#[rustversion::before(1.89)]
pub(super) fn encode_w1<const G: i32>(_: &Poly, _: &mut Poly, _: &mut [u8]) -> bool {
    false
}

#[rustversion::since(1.89)]
pub(super) use wide::encode_w1;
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

    pub(crate) fn encode_w1<const G: i32>(w: &Poly, w1: &mut Poly, out: &mut [u8]) -> bool {
        if !available() {
            return false;
        }
        assert_eq!(out.len(), if G == 261_888 { 128 } else { 192 });
        // SAFETY: Features checked. Each 64-coefficient group fills 32 or 48 bytes.
        unsafe { high_bits::<G>(w, w1, out) };
        true
    }

    // The two signed packs below interleave four sources within each
    // 128-bit lane. Restore coefficient order and drop the padding bytes.
    const fn group_order(gamma2: i32) -> [u8; 64] {
        let size = if gamma2 == 261_888 { 2 } else { 3 };
        let mut order = [0; 64];
        let mut i = 0;
        while i < 16 * size {
            let group = i / size;
            let byte = if size == 2 { 2 * (i % 2) } else { i % 3 };
            order[i] = (16 * (group % 4) + 4 * (group / 4) + byte) as u8;
            i += 1;
        }
        order
    }

    #[target_feature(enable = "avx512f,avx512bw,avx512vbmi")]
    unsafe fn high_bits<const G: i32>(w: &Poly, w1: &mut Poly, out: &mut [u8]) {
        let width = if G == 261_888 { 4 } else { 6 };
        let order = const { group_order(G) };
        let index = _mm512_loadu_si512(order.as_ptr().cast());
        let weights = _mm512_set1_epi32(1 | (1 << (16 + width)));
        for (block, bytes) in out.chunks_exact_mut(8 * width).enumerate() {
            let mut v = [_mm512_setzero_si512(); 4];
            for (j, lane) in v.iter_mut().enumerate() {
                let i = 64 * block + 16 * j;
                let x = _mm512_loadu_epi32(w.coeffs.as_ptr().add(i));
                let t = _mm512_srli_epi32::<7>(_mm512_add_epi32(x, _mm512_set1_epi32(127)));
                *lane = if G == 261_888 {
                    let a = _mm512_mullo_epi32(t, _mm512_set1_epi32(1025));
                    let b =
                        _mm512_srli_epi32::<22>(_mm512_add_epi32(a, _mm512_set1_epi32(1 << 21)));
                    _mm512_and_si512(b, _mm512_set1_epi32(15))
                } else {
                    let a = _mm512_mullo_epi32(t, _mm512_set1_epi32(11275));
                    let b =
                        _mm512_srli_epi32::<24>(_mm512_add_epi32(a, _mm512_set1_epi32(1 << 23)));
                    _mm512_maskz_mov_epi32(_mm512_cmplt_epi32_mask(b, _mm512_set1_epi32(44)), b)
                };
                _mm512_storeu_epi32(w1.coeffs.as_mut_ptr().add(i), *lane);
            }
            let a = _mm512_madd_epi16(_mm512_packs_epi32(v[0], v[1]), weights);
            let b = _mm512_madd_epi16(_mm512_packs_epi32(v[2], v[3]), weights);
            let pairs = _mm512_packs_epi32(a, b);
            let groups = if width == 4 {
                pairs
            } else {
                _mm512_madd_epi16(pairs, _mm512_set1_epi32(1 | (4096 << 16)))
            };
            let packed = _mm512_permutexvar_epi8(index, groups);
            _mm512_mask_storeu_epi8(bytes.as_mut_ptr().cast(), (1 << (8 * width)) - 1, packed);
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
