//! ML-KEM-1024 encapsulation uses only public data here. Lane zero computes
//! SHA3-256(ek) while the other lanes sample successive entries of A^T.
//! The twelve hash blocks cover four groups of three SHAKE128 blocks:
//! seven streams in a ZMM batch, then three streams in each of three YMM batches.

#[rustversion::before(1.89)]
pub(crate) fn prepare_encaps<const K: usize>(
    _: &[u8],
) -> Option<([u8; 32], [[super::Poly; K]; K])> {
    None
}

#[rustversion::since(1.89)]
pub(crate) use avx512::prepare_encaps;

#[rustversion::since(1.89)]
mod avx512 {
    use super::super::backend::{absorb, extract, packed_available, permute, reject_packed, State};
    use crate::simd::shake::{has_vl, permute_vl, read_word, Poly, N, XOF_BLOCK_BYTES};
    use core::arch::x86_64::*;

    const RATE: usize = 136;
    const EK_BYTES: usize = 4 * 384 + 32;

    #[inline]
    pub(crate) fn prepare_encaps<const K: usize>(ek: &[u8]) -> Option<([u8; 32], [[Poly; K]; K])> {
        if K != 4 || !crate::simd::has_avx2() || !has_vl() || !packed_available() {
            return None;
        }
        let key: &[u8; EK_BYTES] = ek.try_into().ok()?;
        let rho = ek[EK_BYTES - 32..].try_into().ok()?;
        let mut matrix: [[Poly; K]; K] =
            core::array::from_fn(|_| core::array::from_fn(|_| Poly::new()));
        // SAFETY: AVX2, AVX-512F/VL, BW, VBMI2 and POPCNT were checked above.
        let h = unsafe { hash_and_matrix(key, rho, matrix.as_flattened_mut()) };
        Some((h, matrix))
    }

    // For A^T, FIPS 203 absorbs the row first, then the column.
    fn suffix(index: usize) -> i64 {
        0x1f0000 | (index / 4) as i64 | (((index % 4) as i64) << 8)
    }

    #[test]
    fn fused_public_inputs_match_independent_sponges() {
        use crate::sample::sample_ntt_from_seed;
        use sha3::{Digest, Sha3_256};

        if !crate::simd::has_avx2() || !has_vl() || !packed_available() {
            return;
        }
        // Force a fourth SHAKE block in each batch without advancing H(ek).
        for (byte, entry) in [(1, 2), (94, 9), (19, 11), (17, 13)] {
            let rho = [byte; 32];
            let mut xof = crate::hash::Xof::new(&rho, entry % 4, entry / 4);
            let mut blocks = [0; 3 * XOF_BLOCK_BYTES];
            xof.squeeze(&mut blocks);
            let mut filled = 0;
            crate::sample::sample_block(&blocks, &mut Poly::new(), &mut filled);
            assert!(filled < N);
            let mut ek = core::array::from_fn::<_, EK_BYTES, _>(|i| (i * 17 + 9) as u8);
            ek[EK_BYTES - 32..].copy_from_slice(&rho);
            let Some((h, matrix)) = prepare_encaps::<4>(&ek) else {
                panic!("expected the AVX-512 encapsulation path");
            };
            let expected: [u8; 32] = Sha3_256::digest(ek).into();
            assert_eq!(h, expected);
            for (row, polys) in matrix.iter().enumerate() {
                for (col, poly) in polys.iter().enumerate() {
                    let reference = sample_ntt_from_seed(&rho, col as u8, row as u8);
                    assert_eq!(
                        poly.coeffs, reference.coeffs,
                        "seed {byte}, row {row}, col {col}"
                    );
                }
            }
        }
    }

    #[target_feature(enable = "avx2,avx512f,avx512vl,avx512bw,avx512vbmi2,popcnt")]
    unsafe fn hash_and_matrix(ek: &[u8; EK_BYTES], rho: &[u8; 32], out: &mut [Poly]) -> [u8; 32] {
        let mut state = [_mm512_setzero_si512(); 25];
        let suffixes = core::array::from_fn(|i| if i == 0 { 0 } else { suffix(i - 1) as u64 });
        absorb(&mut state, rho, suffixes, 20);
        // Clear the SHAKE input and padding in lane zero before absorbing ek.
        for i in [0, 1, 2, 3, 20] {
            state[i] = _mm512_maskz_mov_epi64(0xfe, state[i]);
        }
        let mut counts = [0; 7];
        for block in ek[..3 * RATE].chunks_exact(RATE) {
            for (word, src) in state.iter_mut().zip(block.chunks_exact(8)) {
                *word = _mm512_mask_xor_epi64(
                    *word,
                    1,
                    *word,
                    _mm512_set1_epi64(read_word(src) as i64),
                );
            }
            permute(&mut state);
            sample_seven(&state, &mut out[..7], &mut counts);
        }

        // Preserve the hash before any extra squeezes required by public rejection.
        let mut narrow = state.map(|v| _mm512_castsi512_si256(v));
        while counts.iter().any(|&n| n < N) {
            permute(&mut state);
            sample_seven(&state, &mut out[..7], &mut counts);
        }

        for (batch, polys) in out[7..].chunks_exact_mut(3).enumerate() {
            let base = 7 + 3 * batch;
            for (word, src) in narrow.iter_mut().zip(rho.chunks_exact(8)) {
                *word =
                    _mm256_blend_epi32::<0xfc>(*word, _mm256_set1_epi64x(read_word(src) as i64));
            }
            narrow[4] = _mm256_blend_epi32::<0xfc>(
                narrow[4],
                _mm256_setr_epi64x(0, suffix(base), suffix(base + 1), suffix(base + 2)),
            );
            for word in &mut narrow[5..] {
                *word = _mm256_maskz_mov_epi64(1, *word);
            }
            narrow[20] = _mm256_blend_epi32::<0xfc>(narrow[20], _mm256_set1_epi64x(i64::MIN));
            let mut counts = [0; 3];
            for i in 0..3 {
                let block = 3 + 3 * batch + i;
                let start = block * RATE;
                let chunk = &ek[start..(start + RATE).min(EK_BYTES)];
                for (word, src) in narrow.iter_mut().zip(chunk.chunks_exact(8)) {
                    *word = _mm256_mask_xor_epi64(
                        *word,
                        1,
                        *word,
                        _mm256_set1_epi64x(read_word(src) as i64),
                    );
                }
                if chunk.len() < RATE {
                    // SHA3-256 domain separator and final bit belong only to lane zero.
                    let pad = &mut narrow[chunk.len() / 8];
                    *pad = _mm256_xor_si256(*pad, _mm256_setr_epi64x(0x06, 0, 0, 0));
                    narrow[16] =
                        _mm256_xor_si256(narrow[16], _mm256_setr_epi64x(i64::MIN, 0, 0, 0));
                }
                permute_vl(&mut narrow);
                sample_three(&narrow, polys, &mut counts);
            }
            if counts.iter().any(|&n| n < N) {
                let mut extra = narrow;
                while counts.iter().any(|&n| n < N) {
                    permute_vl(&mut extra);
                    sample_three(&extra, polys, &mut counts);
                }
            }
        }
        let mut h = [0; 32];
        for (dst, &word) in h.chunks_exact_mut(8).zip(&narrow) {
            dst.copy_from_slice(&_mm256_extract_epi64::<0>(word).to_le_bytes());
        }
        h
    }

    #[target_feature(enable = "avx2,avx512f,avx512vl,avx512bw,avx512vbmi2,popcnt")]
    unsafe fn sample_seven(state: &State, polys: &mut [Poly], counts: &mut [usize; 7]) {
        let mut blocks = [[0; XOF_BLOCK_BYTES]; 8];
        extract(state, &mut blocks);
        for ((block, poly), n) in blocks[1..].iter().zip(polys).zip(counts) {
            if *n < N {
                reject_packed(block, poly, n);
            }
        }
    }

    #[target_feature(enable = "avx2,avx512f,avx512vl,avx512bw,avx512vbmi2,popcnt")]
    unsafe fn sample_three(state: &[__m256i; 25], polys: &mut [Poly], counts: &mut [usize; 3]) {
        let mut blocks = [[0; XOF_BLOCK_BYTES]; 3];
        for (i, words) in state[..20].chunks_exact(4).enumerate() {
            let a = _mm256_unpacklo_epi64(words[0], words[1]);
            let b = _mm256_unpackhi_epi64(words[0], words[1]);
            let c = _mm256_unpacklo_epi64(words[2], words[3]);
            let d = _mm256_unpackhi_epi64(words[2], words[3]);
            let lanes = [
                _mm256_permute2x128_si256::<0x20>(b, d),
                _mm256_permute2x128_si256::<0x31>(a, c),
                _mm256_permute2x128_si256::<0x31>(b, d),
            ];
            for (block, lane) in blocks.iter_mut().zip(lanes) {
                _mm256_storeu_si256(block[i * 32..][..32].as_mut_ptr().cast(), lane);
            }
        }
        let last = crate::simd::shake::unpack(state[20]);
        for (i, (block, n)) in blocks.iter_mut().zip(counts).enumerate() {
            if *n < N {
                block[160..].copy_from_slice(&last[i + 1].to_le_bytes());
                reject_packed(block, &mut polys[i], n);
            }
        }
    }
}
