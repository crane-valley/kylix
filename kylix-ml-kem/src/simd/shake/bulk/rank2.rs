//! ML-KEM-512 has six rate blocks for H(ek) and J(z || c). While those
//! hashes advance in lanes 0 and 1, lanes 2 and 3 each squeeze three
//! SHAKE128 blocks for one entry of a row of A^T. Repeat for the second row.

use super::super::{pair_words, permute, read_word, wide, Poly, N};
use super::{sample, RATE};
use core::arch::x86_64::*;
use zeroize::Zeroizing;

const EK_BYTES: usize = 2 * 384 + 32;
const CT_BYTES: usize = 32 * (2 * 10 + 4);
type Rejection<'a> = (&'a [u8; 32], &'a [u8; CT_BYTES], &'a mut [u8; 32]);

#[inline]
pub(super) fn prepare<const K: usize>(
    ek: &[u8],
    rejection: Option<Rejection<'_>>,
) -> Option<([u8; 32], [[Poly; K]; K])> {
    if K != 2 || !crate::simd::has_avx2() {
        return None;
    }
    let reject = wide::packed_rejection()?;
    let key = ek.try_into().ok()?;
    let mut matrix: [[Poly; K]; K] =
        core::array::from_fn(|_| core::array::from_fn(|_| Poly::new()));
    // SAFETY: AVX2 was detected above. packed_rejection checks the remaining
    // CPU features and is unavailable on compilers without AVX-512 support.
    let h = unsafe { hash_and_matrix(key, rejection, matrix.as_flattened_mut(), reject) };
    Some((h, matrix))
}

// SAFETY: requires AVX2 and the CPU features of the supplied rejection sampler.
#[target_feature(enable = "avx2")]
unsafe fn hash_and_matrix(
    ek: &[u8; EK_BYTES],
    rejection: Option<Rejection<'_>>,
    out: &mut [Poly],
    reject: wide::Reject,
) -> [u8; 32] {
    let rho = &ek[EK_BYTES - 32..];
    let mut state = Zeroizing::new([_mm256_setzero_si256(); 25]);
    for (row, polys) in out.chunks_exact_mut(2).enumerate() {
        // Preserve both hash lanes. A^T absorbs rho || row || column.
        for (word, src) in state.iter_mut().zip(rho.chunks_exact(8)) {
            *word = _mm256_blend_epi32::<0xf0>(*word, _mm256_set1_epi64x(read_word(src) as i64));
        }
        let suffix = 0x1f0000 | row as i64;
        state[4] =
            _mm256_blend_epi32::<0xf0>(state[4], _mm256_setr_epi64x(0, 0, suffix, suffix | 0x100));
        for word in &mut state[5..] {
            *word = _mm256_blend_epi32::<0xf0>(*word, _mm256_setzero_si256());
        }
        state[20] = _mm256_blend_epi32::<0xf0>(state[20], _mm256_set1_epi64x(i64::MIN));

        let mut counts = [0; 2];
        for block in 3 * row..3 * row + 3 {
            let offset = block * RATE;
            let bytes = &ek[offset..(offset + RATE).min(EK_BYTES)];
            for (i, (word, src)) in state.iter_mut().zip(bytes.chunks_exact(8)).enumerate() {
                let pos = offset + 8 * i;
                let other = match &rejection {
                    Some((z, _, _)) if pos < 32 => read_word(&z[pos..pos + 8]),
                    Some((_, c, _)) => read_word(&c[pos - 32..][..8]),
                    None => 0,
                };
                *word = _mm256_xor_si256(*word, pair_words(read_word(src), other));
            }
            if bytes.len() < RATE {
                // Both 800-byte inputs end at word 15, with distinct suffixes.
                state[15] = _mm256_xor_si256(state[15], pair_words(0x06, 0x1f));
                state[16] = _mm256_xor_si256(state[16], pair_words(1 << 63, 1 << 63));
            }
            permute(&mut state);
            sample(&state, polys, &mut counts, reject);
        }

        // A public stream may need more output. Copy only the matrix lanes
        // so extra squeezes neither advance H/J nor duplicate secret state.
        if counts != [N; 2] {
            let mut extra = [_mm256_setzero_si256(); 25];
            for (dst, &word) in extra.iter_mut().zip(state.iter()) {
                *dst = _mm256_blend_epi32::<0xf0>(_mm256_setzero_si256(), word);
            }
            while counts != [N; 2] {
                permute(&mut extra);
                sample(&extra, polys, &mut counts, reject);
            }
        }
    }
    let mut h = [0; 32];
    for (dst, &word) in h.chunks_exact_mut(8).zip(state.iter()) {
        dst.copy_from_slice(&_mm256_extract_epi64::<0>(word).to_le_bytes());
    }
    if let Some((_, _, j)) = rejection {
        for (dst, &word) in j.chunks_exact_mut(8).zip(state.iter()) {
            dst.copy_from_slice(&_mm256_extract_epi64::<1>(word).to_le_bytes());
        }
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::{hash_j, Xof, XOF_BLOCK_BYTES};
    use crate::sample::{sample_block, sample_ntt_from_seed};
    use sha3::{Digest, Sha3_256};

    #[test]
    fn rank2_hashes_and_matrix_match_independent_sponges() {
        if !crate::simd::has_avx2() {
            return;
        }
        // Exercise the same lane schedule on AVX2-only test hosts.
        let reject = wide::packed_rejection().unwrap_or(super::super::reject);
        let z = core::array::from_fn(|i| (i * 5 + 7) as u8);
        let c = core::array::from_fn(|i| (i * 31 + 1) as u8);
        let mut expected_j = [0; 32];
        hash_j(&z, &c, &mut expected_j);
        // Force a fourth block in each public lane, in each of the two rows.
        for (byte, row, col) in [(13, 0, 0), (39, 0, 1), (2, 1, 0), (44, 1, 1)] {
            let rho = [byte; 32];
            let mut xof = Xof::new(&rho, col, row);
            let mut blocks = [0; 3 * XOF_BLOCK_BYTES];
            xof.squeeze(&mut blocks);
            let mut filled = 0;
            sample_block(&blocks, &mut Poly::new(), &mut filled);
            assert!(filled < N);

            let mut ek = core::array::from_fn(|i| (i * 17 + 9) as u8);
            ek[EK_BYTES - 32..].copy_from_slice(&rho);
            let expected_h: [u8; 32] = Sha3_256::digest(ek).into();
            let mut j = [0; 32];
            for rejection in [None, Some((&z, &c, &mut j))] {
                let mut polys: [Poly; 4] = core::array::from_fn(|_| Poly::new());
                // SAFETY: AVX2 and any additional packed sampler features checked above.
                let h = unsafe { hash_and_matrix(&ek, rejection, &mut polys, reject) };
                assert_eq!(h, expected_h);
                for (i, poly) in polys.iter().enumerate() {
                    let expected = sample_ntt_from_seed(&rho, (i % 2) as u8, (i / 2) as u8);
                    assert_eq!(poly.coeffs, expected.coeffs);
                }
            }
            assert_eq!(j, expected_j);
        }
    }
}
