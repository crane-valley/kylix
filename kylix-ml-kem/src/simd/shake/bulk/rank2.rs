// H(ek) in lane 0 and J(z || c) in lane 1 both take six blocks. Lanes 2 and 3
// sample the two rows of A^T meanwhile, three blocks each.

use super::super::{pair_words, read_word, wide, Poly, Sponges, N, WIDTH};
use super::{sample, RATE};
use core::arch::x86_64::*;

const EK_BYTES: usize = 2 * 384 + 32;
const CT_BYTES: usize = 32 * (2 * 10 + 4);
type Rejection<'a> = (&'a [u8; 32], &'a [u8; CT_BYTES], &'a mut [u8; 32]);

#[inline]
pub(super) fn prepare<const K: usize>(
    ek: &[u8],
    rejection: Option<Rejection<'_>>,
) -> Option<([u8; 32], [[Poly; K]; K])> {
    if !crate::simd::has_avx2() {
        return None;
    }
    let reject = wide::packed_rejection().unwrap_or(super::reject);
    let key = ek.try_into().ok()?;
    let mut matrix: [[Poly; K]; K] =
        core::array::from_fn(|_| core::array::from_fn(|_| Poly::new()));
    let polys = matrix.as_flattened_mut().try_into().ok()?;
    // SAFETY: AVX2 was checked above, and `packed_rejection` checks the features
    // of the function that it returns.
    let h = unsafe { hash_and_matrix(key, rejection, polys, reject) };
    Some((h, matrix))
}

#[target_feature(enable = "avx2")]
unsafe fn hash_and_matrix(
    ek: &[u8; EK_BYTES],
    rejection: Option<Rejection<'_>>,
    out: &mut [Poly; 4],
    reject: wide::Reject,
) -> [u8; 32] {
    let rho = &ek[EK_BYTES - 32..];
    let mut state = Sponges::<WIDTH>::new();
    // Encapsulation discards lane 1 and feeds it the public key, so that both
    // modes share one schedule without copying z || c to a buffer.
    let (prefix, body) = match &rejection {
        Some((z, c, _)) => (z.as_slice(), c.as_slice()),
        None => ek.split_at(32),
    };
    let mut input = ek
        .chunks_exact(8)
        .zip(prefix.chunks_exact(8).chain(body.chunks_exact(8)));
    for (row, polys) in out.chunks_exact_mut(2).enumerate() {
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
            for (word, (h, j)) in state[..RATE / 8].iter_mut().zip(&mut input) {
                *word = _mm256_xor_si256(*word, pair_words(read_word(h), read_word(j)));
            }
            if block == EK_BYTES / RATE {
                state[15] = _mm256_xor_si256(state[15], pair_words(0x06, 0x1f));
                state[16] = _mm256_xor_si256(state[16], pair_words(1 << 63, 1 << 63));
            }
            state.permute();
            sample(&state, polys, &mut counts, reject);
        }

        // Copy only the public matrix lanes, so that extra blocks neither advance
        // H and J nor duplicate their secret state.
        if counts != [N; 2] {
            let mut extra = Sponges::<WIDTH>::new();
            for (dst, &word) in extra.iter_mut().zip(state.iter()) {
                *dst = _mm256_blend_epi32::<0xf0>(_mm256_setzero_si256(), word);
            }
            while counts != [N; 2] {
                extra.permute();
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
    fn rank2_dispatch_checks_features_and_lengths_before_writing() {
        use super::super::{prepare_decaps, prepare_encaps};

        let ek = [0x52; EK_BYTES];
        let z = [0x37; 32];
        let c = [0x23; CT_BYTES];
        let mut j = [0xa5; 32];
        assert!(prepare_encaps::<2>(&ek[1..]).is_none());
        assert!(prepare_decaps::<2>(&ek[1..], &z, &c, &mut j).is_none());
        assert!(prepare_decaps::<2>(&ek, &z, &c[1..], &mut j).is_none());
        assert_eq!(j, [0xa5; 32]);

        let supported = crate::simd::has_avx2();
        let enc = prepare_encaps::<2>(&ek);
        let dec = prepare_decaps::<2>(&ek, &z, &c, &mut j);
        assert_eq!(enc.is_some(), supported);
        assert_eq!(dec.is_some(), supported);
        if let (Some((h, _)), Some((h2, _))) = (enc, dec) {
            let expected: [u8; 32] = Sha3_256::digest(ek).into();
            let mut expected_j = [0; 32];
            hash_j(&z, &c, &mut expected_j);
            assert_eq!(h, expected);
            assert_eq!(h2, expected);
            assert_eq!(j, expected_j);
        } else {
            assert_eq!(j, [0xa5; 32]);
        }
    }

    #[test]
    fn rank2_hashes_and_matrix_match_independent_sponges() {
        if !crate::simd::has_avx2() {
            return;
        }
        let reject = wide::packed_rejection().unwrap_or(super::super::reject);
        let z = core::array::from_fn(|i| (i * 5 + 7) as u8);
        let c = core::array::from_fn(|i| (i * 31 + 1) as u8);
        let mut expected_j = [0; 32];
        hash_j(&z, &c, &mut expected_j);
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
