//! Four independent AVX2 sponges. Only public matrix lanes reach rejection sampling.
use super::{
    absorb_seed, mixed, reject, rows::permute, wide, Poly, State, Word, N, XOF_BLOCK_BYTES,
};
use core::arch::x86_64::*;

mod rank2;

#[inline(always)]
unsafe fn transpose(words: &[Word], mut emit: impl FnMut(usize, Word)) {
    let a = _mm256_unpacklo_epi64(words[0], words[1]);
    let b = _mm256_unpackhi_epi64(words[0], words[1]);
    let c = _mm256_unpacklo_epi64(words[2], words[3]);
    let d = _mm256_unpackhi_epi64(words[2], words[3]);
    emit(0, _mm256_permute2x128_si256::<0x20>(a, c));
    emit(1, _mm256_permute2x128_si256::<0x20>(b, d));
    emit(2, _mm256_permute2x128_si256::<0x31>(a, c));
    emit(3, _mm256_permute2x128_si256::<0x31>(b, d));
}

// The first 4 - P lanes are reserved for hashes. Never stage those lanes
// in a public buffer, including the final eight bytes of the SHAKE128 rate.
#[inline(always)]
unsafe fn sample<const P: usize>(
    state: &State,
    out: &mut [Poly],
    counts: &mut [usize; P],
    reject: wide::Reject,
) {
    let mut blocks = [[0; XOF_BLOCK_BYTES]; P];
    for (i, words) in state[..20].chunks_exact(4).enumerate() {
        transpose(words, |lane, v| {
            if lane >= 4 - P {
                _mm256_storeu_si256(
                    blocks[lane - (4 - P)][i * 32..][..32].as_mut_ptr().cast(),
                    v,
                );
            }
        });
    }
    for (lane, (block, (dst, n))) in blocks
        .iter_mut()
        .zip(out.iter_mut().zip(counts))
        .enumerate()
    {
        if *n < N {
            let tail = match lane + 4 - P {
                0 => _mm256_extract_epi64::<0>(state[20]),
                1 => _mm256_extract_epi64::<1>(state[20]),
                2 => _mm256_extract_epi64::<2>(state[20]),
                _ => _mm256_extract_epi64::<3>(state[20]),
            };
            block[160..].copy_from_slice(&tail.to_le_bytes());
            reject(block, dst, n);
        }
    }
}

#[target_feature(enable = "avx2")]
pub(super) unsafe fn matrix<const K: usize>(
    rho: &[u8; 32],
    transpose: bool,
    base: usize,
    out: &mut [Poly],
) {
    for (group, polys) in out.chunks_exact_mut(4).enumerate() {
        let mut state = [_mm256_setzero_si256(); 25];
        absorb_seed(&mut state, rho);
        let mut suffix = [0; 4];
        for (lane, value) in suffix.iter_mut().enumerate() {
            let idx = base + group * 4 + lane;
            let (row, col) = ((idx / K) as u8, (idx % K) as u8);
            let bytes = if transpose { [row, col] } else { [col, row] };
            *value = 0x1f0000 | u64::from(u16::from_le_bytes(bytes));
        }
        state[4] = super::pack(suffix);
        state[20] = _mm256_set1_epi64x(i64::MIN);
        let mut counts = [0; 4];
        while counts.iter().any(|&n| n < N) {
            permute(&mut state);
            sample(&state, polys, &mut counts, reject);
        }
    }
}

#[target_feature(enable = "avx2")]
pub(super) unsafe fn noise(state: &State, mut dst: [Option<&mut Poly>; 4]) {
    for (i, words) in state[..16].chunks_exact(4).enumerate() {
        transpose(words, |lane, v| {
            if let Some(poly) = &mut dst[lane] {
                mixed::cbd2(v, &mut poly.coeffs[i * 64..][..64]);
            }
        });
    }
}

// H(ek) occupies lane zero. Decapsulation also needs J(z || c) in
// lane one. Both consume exactly twelve 136-byte blocks for ML-KEM-1024.
const EK_BYTES: usize = 4 * 384 + 32;
const CT_BYTES: usize = 32 * (4 * 11 + 5);
const J_BYTES: usize = 32 + CT_BYTES;
const RATE: usize = 136;

pub(crate) fn prepare_encaps<const K: usize>(ek: &[u8]) -> Option<([u8; 32], [[Poly; K]; K])> {
    if K == 2 {
        return rank2::prepare(ek, None);
    }
    if K != 4 || !crate::simd::has_avx2() || super::has_vl() {
        return super::wide::prepare_encaps(ek);
    }
    let key = ek.try_into().ok()?;
    // SAFETY: AVX2 detected above. Three public lanes accompany H.
    Some(unsafe { prepare::<K, 3>(key, None) })
}

pub(crate) fn prepare_decaps<const K: usize>(
    ek: &[u8],
    z: &[u8; 32],
    c: &[u8],
    j: &mut [u8; 32],
) -> Option<([u8; 32], [[Poly; K]; K])> {
    if K == 2 {
        return rank2::prepare(ek, Some((z, c.try_into().ok()?, j)));
    }
    if K != 4 || !crate::simd::has_avx2() || super::has_vl() {
        return None;
    }
    let key = ek.try_into().ok()?;
    let ct = c.try_into().ok()?;
    // SAFETY: AVX2 detected above. Only lanes two and three are public.
    Some(unsafe { prepare::<K, 2>(key, Some((z, ct, j))) })
}

type Rejection<'a> = (&'a [u8; 32], &'a [u8; CT_BYTES], &'a mut [u8; 32]);

#[target_feature(enable = "avx2")]
unsafe fn prepare<const K: usize, const P: usize>(
    ek: &[u8; EK_BYTES],
    rejection: Option<Rejection<'_>>,
) -> ([u8; 32], [[Poly; K]; K]) {
    use super::{pair_words, read_word, single, xor};
    use zeroize::Zeroizing;

    assert!(K == 4 && P == if rejection.is_some() { 2 } else { 3 });
    let Some(rho) = ek.last_chunk::<32>() else {
        unreachable!("ML-KEM-1024 key includes rho")
    };
    let mut a = core::array::from_fn(|_| core::array::from_fn(|_| Poly::new()));
    let polys = a.as_flattened_mut();
    let mut h = [0; 32];
    {
        let mut state = Zeroizing::new([_mm256_setzero_si256(); 25]);
        for group in 0..4 {
            let base = group * P;
            // Preserve the low hash lanes while starting P new public A^T streams.
            let mut suffix = [0; 4];
            for (i, value) in suffix[4 - P..].iter_mut().enumerate() {
                let index = base + i;
                *value = 0x1f0000 | (index / 4) as u64 | (((index % 4) as u64) << 8);
            }
            for (i, word) in state.iter_mut().enumerate() {
                let value = match i {
                    0..=3 => _mm256_set1_epi64x(read_word(&rho[8 * i..8 * i + 8]) as i64),
                    4 => super::pack(suffix),
                    20 => _mm256_set1_epi64x(i64::MIN),
                    _ => _mm256_setzero_si256(),
                };
                *word = if P == 2 {
                    _mm256_blend_epi32::<0xf0>(*word, value)
                } else {
                    _mm256_blend_epi32::<0xfc>(*word, value)
                };
            }
            let mut counts = [0; P];
            for block in 3 * group..3 * group + 3 {
                for (i, word) in state[..RATE / 8].iter_mut().enumerate() {
                    let offset = block * RATE + 8 * i;
                    let h_word = match offset {
                        0..EK_BYTES => read_word(&ek[offset..offset + 8]),
                        EK_BYTES => 0x06,
                        _ => 0,
                    };
                    let j_word = if let Some((z, c, _)) = &rejection {
                        match offset {
                            0..32 => read_word(&z[offset..offset + 8]),
                            32..J_BYTES => read_word(&c[offset - 32..][..8]),
                            J_BYTES => 0x1f,
                            _ => 0,
                        }
                    } else {
                        0
                    };
                    *word = xor(*word, pair_words(h_word, j_word));
                }
                if block == 11 {
                    let pad = 1 << 63;
                    state[16] = xor(state[16], pair_words(pad, if P == 2 { pad } else { 0 }));
                }
                permute(&mut state);
                sample(&state, &mut polys[base..base + P], &mut counts, reject);
            }
            // A public stream may need more than three blocks. Restart just
            // that polynomial without duplicating or advancing the secret sponge.
            for (i, n) in counts.into_iter().enumerate() {
                if n < N {
                    let index = base + i;
                    let (row, col) = ((index / 4) as u8, (index % 4) as u8);
                    if single::available() {
                        single::sample(rho, col, row, &mut polys[index]);
                    } else {
                        polys[index] = crate::sample::sample_ntt_from_seed(rho, col, row);
                    }
                }
            }
        }
        for (dst, &word) in h.chunks_exact_mut(8).zip(state.iter()) {
            dst.copy_from_slice(&_mm256_extract_epi64::<0>(word).to_le_bytes());
        }
        if let Some((_, _, j)) = rejection {
            for (dst, &word) in j.chunks_exact_mut(8).zip(state.iter()) {
                dst.copy_from_slice(&_mm256_extract_epi64::<1>(word).to_le_bytes());
            }
        }
    }
    matrix::<4>(rho, true, 4 * P, &mut polys[4 * P..]);
    (h, a)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::{hash_j, Xof};
    use crate::sample::{sample_block, sample_ntt_from_seed};
    use sha3::{Digest, Sha3_256};

    #[test]
    fn full_matrix_batches_match_non_transposed_streams() {
        if !crate::simd::has_avx2() {
            return;
        }
        fn check<const K: usize>() {
            let rho = [0x37; 32];
            let mut a: [[Poly; K]; K] =
                core::array::from_fn(|_| core::array::from_fn(|_| Poly::new()));
            // SAFETY: the caller checked AVX2. Only complete batches are consumed.
            unsafe { matrix::<K>(&rho, false, 0, a.as_flattened_mut()) };
            for (i, poly) in a.as_flattened().iter().enumerate() {
                if i < K * K / 4 * 4 {
                    let reference = sample_ntt_from_seed(&rho, (i / K) as u8, (i % K) as u8);
                    assert_eq!(poly.coeffs, reference.coeffs);
                } else {
                    assert_eq!(poly.coeffs, [0; N]);
                }
            }
        }
        check::<2>();
        check::<3>();
        check::<4>();
    }

    #[test]
    fn full_and_partial_noise_batches_match_scalar_cbd() {
        if !crate::simd::has_avx2() {
            return;
        }
        let bytes: [[u8; 128]; 4] =
            core::array::from_fn(|lane| core::array::from_fn(|i| (i * 17 + lane * 31) as u8));
        let mut words = [[0; 4]; 25];
        for (i, word) in words[..16].iter_mut().enumerate() {
            *word =
                core::array::from_fn(|lane| super::super::read_word(&bytes[lane][8 * i..][..8]));
        }
        for count in 1..=4 {
            let mut polys: [Poly; 4] = core::array::from_fn(|_| Poly::new());
            let mut dst = polys[..count].iter_mut();
            // SAFETY: AVX2 checked above. Each active lane owns a distinct polynomial.
            unsafe {
                noise(
                    &words.map(|w| super::super::pack(w)),
                    core::array::from_fn(|_| dst.next()),
                )
            };
            for (lane, poly) in polys.iter().enumerate() {
                let mut reference = Poly::new();
                if lane < count {
                    crate::poly::poly_cbd(2, &bytes[lane], &mut reference);
                }
                assert_eq!(poly.coeffs, reference.coeffs);
            }
        }
    }

    #[test]
    fn fused_hashes_and_transposed_matrix_match_scalar() {
        if !crate::simd::has_avx2() {
            return;
        }
        let z = core::array::from_fn(|i| (i * 5 + 7) as u8);
        let c = core::array::from_fn(|i| (i * 31 + 1) as u8);
        let mut expected_j = [0; 32];
        hash_j(&z, &c, &mut expected_j);
        // Entry two with rho = [1; 32] needs another public block before
        // the other hash groups finish. Entries nine and eleven exercise
        // the last mixed batch on encapsulation.
        for (byte, index) in [(1, 2), (94, 9), (19, 11)] {
            let rho = [byte; 32];
            let mut xof = Xof::new(&rho, index % 4, index / 4);
            let mut blocks = [0; 3 * XOF_BLOCK_BYTES];
            xof.squeeze(&mut blocks);
            let mut filled = 0;
            sample_block(&blocks, &mut Poly::new(), &mut filled);
            assert!(filled < N);
            let mut ek = core::array::from_fn(|i| (i * 17 + 9) as u8);
            ek[EK_BYTES - 32..].copy_from_slice(&rho);
            let expected_h: [u8; 32] = Sha3_256::digest(ek).into();
            let mut j = [0; 32];
            // SAFETY: AVX2 checked above. Exercise both layouts even on VL hardware.
            let (enc, dec) = unsafe {
                (
                    prepare::<4, 3>(&ek, None),
                    prepare::<4, 2>(&ek, Some((&z, &c, &mut j))),
                )
            };
            assert_eq!(j, expected_j);
            assert_eq!(enc.0, expected_h);
            assert_eq!(dec.0, expected_h);
            for row in 0..4 {
                for col in 0..4 {
                    let expected = sample_ntt_from_seed(&rho, col as u8, row as u8);
                    assert_eq!(enc.1[row][col].coeffs, expected.coeffs);
                    assert_eq!(dec.1[row][col].coeffs, expected.coeffs);
                }
            }
        }
    }
}
