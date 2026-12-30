use super::Poly;

mod encaps;
pub(crate) use encaps::prepare_encaps;

#[rustversion::before(1.89)]
pub(super) unsafe fn matrix_batches<const K: usize>(
    _: &[u8; 32],
    _: bool,
    _: &mut [[Poly; K]; K],
) -> usize {
    0
}

#[rustversion::before(1.89)]
pub(super) unsafe fn try_noise(
    _: &[u8; 32],
    _: &mut [Poly],
    _: &mut [Poly],
    _: Option<&mut Poly>,
) -> bool {
    false
}

#[rustversion::since(1.89)]
pub(super) unsafe fn matrix_batches<const K: usize>(
    rho: &[u8; 32],
    transpose: bool,
    out: &mut [[Poly; K]; K],
) -> usize {
    if K * K < 8 || !super::has_vl() {
        return 0;
    }
    // SAFETY: the caller checked AVX2, and `has_vl` checked AVX-512F and VL.
    unsafe { backend::matrix(rho, transpose, out) }
}

#[rustversion::since(1.89)]
pub(super) unsafe fn try_noise(
    seed: &[u8; 32],
    first: &mut [Poly],
    second: &mut [Poly],
    last: Option<&mut Poly>,
) -> bool {
    let count = first.len() + second.len() + usize::from(last.is_some());
    if !(5..=9).contains(&count) || !super::has_vl() {
        return false;
    }
    // SAFETY: the caller checked AVX2, and `has_vl` checked AVX-512F and VL.
    unsafe {
        if count == 9 {
            let Some(tail) = last else {
                return false;
            };
            backend::noise(seed, first, second, None);
            super::noise_tail(seed, tail);
        } else {
            backend::noise(seed, first, second, last);
        }
    }
    true
}

pub(super) type Reject = unsafe fn(&[u8; super::XOF_BLOCK_BYTES], &mut Poly, &mut usize);

#[rustversion::since(1.89)]
pub(super) fn packed_rejection() -> Option<Reject> {
    if super::has_vl() && backend::packed_available() {
        Some(backend::reject_packed)
    } else {
        None
    }
}

#[rustversion::before(1.89)]
pub(super) fn packed_rejection() -> Option<Reject> {
    None
}

#[rustversion::since(1.89)]
mod backend {
    use super::super::{mixed, read_word, reject, Poly, Sponges, N, XOF_BLOCK_BYTES};
    use core::arch::x86_64::*;

    pub(super) type State = [__m512i; 25];

    #[target_feature(enable = "avx512f")]
    pub(super) unsafe fn absorb(
        state: &mut State,
        seed: &[u8; 32],
        suffixes: [u64; 8],
        last_word: usize,
    ) {
        for (i, b) in seed.chunks_exact(8).enumerate() {
            state[i] = _mm512_set1_epi64(read_word(b) as i64);
        }
        state[4] = _mm512_loadu_si512(suffixes.as_ptr().cast());
        state[last_word] = _mm512_set1_epi64(i64::MIN);
    }

    #[inline(always)]
    unsafe fn transpose(a: &[__m512i], mut store: impl FnMut(usize, __m512i)) {
        for odd in 0..2 {
            let pair = |i: usize| {
                if odd == 0 {
                    _mm512_unpacklo_epi64(a[i], a[i + 1])
                } else {
                    _mm512_unpackhi_epi64(a[i], a[i + 1])
                }
            };
            let (p, q, r, t) = (pair(0), pair(2), pair(4), pair(6));
            let x = _mm512_shuffle_i64x2::<0x88>(p, q);
            let y = _mm512_shuffle_i64x2::<0x88>(r, t);
            store(odd, _mm512_shuffle_i64x2::<0x88>(x, y));
            store(odd + 4, _mm512_shuffle_i64x2::<0xdd>(x, y));
            let x = _mm512_shuffle_i64x2::<0xdd>(p, q);
            let y = _mm512_shuffle_i64x2::<0xdd>(r, t);
            store(odd + 2, _mm512_shuffle_i64x2::<0x88>(x, y));
            store(odd + 6, _mm512_shuffle_i64x2::<0xdd>(x, y));
        }
    }

    #[target_feature(enable = "avx512f")]
    pub(super) unsafe fn extract(state: &State, blocks: &mut [[u8; XOF_BLOCK_BYTES]; 8]) {
        for pos in (0..XOF_BLOCK_BYTES).step_by(64) {
            transpose(&state[pos / 8..][..8], |lane, value| {
                let dst = blocks[lane].as_mut_ptr().add(pos);
                if XOF_BLOCK_BYTES - pos == 40 {
                    _mm512_mask_storeu_epi64(dst.cast(), 0x1f, value);
                } else {
                    _mm512_storeu_si512(dst.cast(), value);
                }
            });
        }
    }

    #[target_feature(enable = "avx2,avx512f,avx512vl,avx512bw,avx512vbmi2,popcnt")]
    pub(super) unsafe fn reject_packed(
        block: &[u8; XOF_BLOCK_BYTES],
        poly: &mut Poly,
        n: &mut usize,
    ) {
        for chunk in block.chunks_exact(24) {
            if *n == N {
                break;
            }
            let x = crate::simd::avx2::unpack_12(chunk.as_ptr());
            let mask =
                _mm256_cmplt_epi16_mask(x, _mm256_set1_epi16(crate::params::common::Q as i16));
            let packed = _mm256_maskz_compress_epi16(mask, x);
            let dst = poly.coeffs.as_mut_ptr().add(*n);
            let count = (mask.count_ones() as usize).min(N - *n);
            if *n <= N - 16 {
                _mm256_storeu_si256(dst.cast(), packed);
            } else {
                _mm256_mask_storeu_epi16(dst.cast(), ((1u32 << count) - 1) as u16, packed);
            }
            *n += count;
        }
    }

    #[inline]
    pub(super) fn packed_available() -> bool {
        #[cfg(feature = "std")]
        {
            std::is_x86_feature_detected!("avx512bw")
                && std::is_x86_feature_detected!("avx512vbmi2")
                && std::is_x86_feature_detected!("popcnt")
        }
        #[cfg(not(feature = "std"))]
        {
            cfg!(all(
                target_feature = "avx512bw",
                target_feature = "avx512vbmi2",
                target_feature = "popcnt"
            ))
        }
    }

    #[target_feature(enable = "avx2,avx512f")]
    pub(super) unsafe fn matrix<const K: usize>(
        rho: &[u8; 32],
        transpose: bool,
        out: &mut [[Poly; K]; K],
    ) -> usize {
        let mut base = 0;
        while base + 8 <= K * K {
            let mut state = Sponges::<8>::new();
            let suffixes = core::array::from_fn(|i| {
                let r = ((base + i) / K) as u8;
                let c = ((base + i) % K) as u8;
                let suffix = if transpose { [r, c] } else { [c, r] };
                0x1f0000 | u64::from(u16::from_le_bytes(suffix))
            });
            absorb(&mut state, rho, suffixes, 20);
            let mut counts = [0; 8];
            let packed = packed_available();
            while counts.iter().any(|&n| n < N) {
                state.permute();
                let mut blocks = [[0; XOF_BLOCK_BYTES]; 8];
                extract(&state, &mut blocks);
                for (i, n) in counts.iter_mut().enumerate() {
                    if *n < N {
                        let poly = &mut out[(base + i) / K][(base + i) % K];
                        if packed {
                            reject_packed(&blocks[i], poly, n);
                        } else {
                            reject(&blocks[i], poly, n);
                        }
                    }
                }
            }
            base += 8;
        }
        base
    }

    #[target_feature(enable = "avx2,avx512f")]
    pub(super) unsafe fn noise(
        seed: &[u8; 32],
        first: &mut [Poly],
        second: &mut [Poly],
        last: Option<&mut Poly>,
    ) {
        let mut state = Sponges::<8>::new();
        let suffixes = core::array::from_fn(|i| 0x1f00 | i as u64);
        absorb(&mut state, seed, suffixes, 16);
        state.permute();
        let mut last = last;
        for (i, words) in state[..16].chunks_exact(8).enumerate() {
            transpose(words, |lane, value| {
                let dst = if lane < first.len() {
                    &mut first[lane]
                } else if lane < first.len() + second.len() {
                    &mut second[lane - first.len()]
                } else if lane == first.len() + second.len() {
                    let Some(dst) = last.as_deref_mut() else {
                        return;
                    };
                    dst
                } else {
                    return;
                };
                let out = &mut dst.coeffs[i * 128..][..128];
                mixed::cbd2(_mm512_castsi512_si256(value), &mut out[..64]);
                mixed::cbd2(_mm512_extracti64x4_epi64::<1>(value), &mut out[64..]);
            });
        }
    }

    #[test]
    fn packed_rejection_matches_scalar_near_end() {
        if !crate::simd::has_avx2() || !super::super::has_vl() || !packed_available() {
            return;
        }
        for byte in [0, 1, 5, 19, 127, 255] {
            let block = core::array::from_fn(|i| {
                if byte == 255 {
                    byte
                } else {
                    (i as u8).wrapping_mul(byte)
                }
            });
            for start in N - 32..N {
                let mut expected = Poly::new();
                let mut got = Poly::new();
                let (mut n, mut count) = (start, start);
                crate::sample::sample_block(&block, &mut expected, &mut n);
                unsafe { reject_packed(&block, &mut got, &mut count) };
                assert_eq!(count, n);
                assert_eq!(got.coeffs[..count], expected.coeffs[..n]);
            }
        }
    }
}
