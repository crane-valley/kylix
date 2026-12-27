//! Four-lane Keccak for matrix and noise sampling and single-stream ML-KEM hashes.

use super::{absorb_seed, has_vl, permute, read_word, reject, wide, Poly, N, XOF_BLOCK_BYTES};
use core::arch::x86_64::*;
use zeroize::Zeroizing;

#[inline]
fn available() -> bool {
    crate::simd::has_avx2() && has_vl()
}

/// Sample the eight full matrix lanes, then share the ninth stream with
/// the six or seven eta=2 noise streams of ML-KEM-768.
#[inline]
pub(crate) fn sample_768<const K: usize>(
    rho: &[u8; 32],
    transpose: bool,
    seed: &[u8; 32],
    first: &mut [Poly; K],
    second: &mut [Poly; K],
    last: Option<&mut Poly>,
) -> Option<[[Poly; K]; K]> {
    if K != 3 || !available() {
        return None;
    }
    let mut matrix = core::array::from_fn(|_| core::array::from_fn(|_| Poly::new()));
    // SAFETY: AVX2 checked here. The wide backend checks AVX-512F/VL
    // before writing anything and returns zero on older CPUs or compilers.
    unsafe {
        if wide::matrix_batches(rho, transpose, &mut matrix) != 8 {
            return None;
        }
        tail_and_noise(rho, &mut matrix[2][2], seed, first, second, last);
    }
    Some(matrix)
}

// SAFETY: requires AVX2. Lane 0 is always the public SHAKE128 stream for
// A[2][2] (also the final entry of A^T). Lanes 1..3 start fresh SHAKE256
// streams each time. Keccak never mixes the four independent lanes.
#[target_feature(enable = "avx2")]
unsafe fn tail_and_noise(
    rho: &[u8; 32],
    tail: &mut Poly,
    seed: &[u8; 32],
    first: &mut [Poly],
    second: &mut [Poly],
    last: Option<&mut Poly>,
) {
    let mut state = Zeroizing::new([_mm256_setzero_si256(); 25]);
    absorb_seed(&mut state, rho);
    state[4] = _mm256_set1_epi64x(0x1f0202);
    state[20] = _mm256_set1_epi64x(i64::MIN);
    let mut polys = first.iter_mut().chain(second).chain(last);

    let mut filled = 0;
    for base in [0, 3, 6] {
        // Keep the loads inside the loop. Otherwise rustc can hoist the
        // broadcast seed into stack slots outside the zeroizing state.
        let seed = core::hint::black_box(seed);
        for (word, src) in state.iter_mut().zip(seed.chunks_exact(8)) {
            *word = _mm256_blend_epi32::<0xfc>(*word, _mm256_set1_epi64x(read_word(src) as i64));
        }
        let suffix = 0x1f00 + base;
        state[4] = _mm256_blend_epi32::<0xfc>(
            state[4],
            _mm256_setr_epi64x(0, suffix, suffix + 1, suffix + 2),
        );
        for word in &mut state[5..] {
            *word = _mm256_blend_epi32::<0xfc>(*word, _mm256_setzero_si256());
        }
        state[16] = _mm256_blend_epi32::<0xfc>(state[16], _mm256_set1_epi64x(i64::MIN));
        permute(&mut state);
        let mut noise = [polys.next(), polys.next(), polys.next()];
        let mut block = [0; XOF_BLOCK_BYTES];
        for (i, words) in state[..16].chunks_exact(4).enumerate() {
            // Transpose four 64-bit words at once. Only lane zero goes
            // into public rejection sampling. Decode noise in registers.
            let lo = _mm256_unpacklo_epi64(words[0], words[1]);
            let hi = _mm256_unpackhi_epi64(words[0], words[1]);
            let lo2 = _mm256_unpacklo_epi64(words[2], words[3]);
            let hi2 = _mm256_unpackhi_epi64(words[2], words[3]);
            let public = _mm256_permute2x128_si256::<0x20>(lo, lo2);
            _mm256_storeu_si256(block.as_mut_ptr().add(i * 32).cast(), public);
            let lanes = [
                _mm256_permute2x128_si256::<0x20>(hi, hi2),
                _mm256_permute2x128_si256::<0x31>(lo, lo2),
                _mm256_permute2x128_si256::<0x31>(hi, hi2),
            ];
            for (dst, lane) in noise.iter_mut().zip(lanes) {
                if let Some(poly) = dst {
                    cbd2(lane, &mut poly.coeffs[i * 64..][..64]);
                }
            }
        }
        for (dst, &word) in block[128..].chunks_exact_mut(8).zip(&state[16..]) {
            dst.copy_from_slice(&_mm256_extract_epi64::<0>(word).to_le_bytes());
        }
        reject(&block, tail, &mut filled);
    }
    // Three 168-byte blocks give at most 336 samples. Continue only if
    // rejection on the public lane left the polynomial incomplete.
    while filled < N {
        permute(&mut state);
        let mut block = [0; XOF_BLOCK_BYTES];
        for (dst, &word) in block.chunks_exact_mut(8).zip(state.iter()) {
            dst.copy_from_slice(&_mm256_extract_epi64::<0>(word).to_le_bytes());
        }
        reject(&block, tail, &mut filled);
    }
}

// Each nibble contributes popcount(bits 0..2) - popcount(bits 2..4).
// PSHUFB selects within a register, without secret-indexed memory loads.
#[target_feature(enable = "avx2")]
pub(super) unsafe fn cbd2(bytes: __m256i, dst: &mut [i16]) {
    let table = _mm256_broadcastsi128_si256(_mm_setr_epi8(
        0, 1, 1, 2, -1, 0, 0, 1, -1, 0, 0, 1, -2, -1, -1, 0,
    ));
    let mask = _mm256_set1_epi8(15);
    let even = _mm256_shuffle_epi8(table, _mm256_and_si256(bytes, mask));
    let odd = _mm256_shuffle_epi8(table, _mm256_and_si256(_mm256_srli_epi16::<4>(bytes), mask));
    let lo = _mm256_unpacklo_epi8(even, odd);
    let hi = _mm256_unpackhi_epi8(even, odd);
    let groups = [
        _mm256_castsi256_si128(lo),
        _mm256_castsi256_si128(hi),
        _mm256_extracti128_si256::<1>(lo),
        _mm256_extracti128_si256::<1>(hi),
    ];
    for (chunk, group) in dst.chunks_exact_mut(16).zip(groups) {
        _mm256_storeu_si256(chunk.as_mut_ptr().cast(), _mm256_cvtepi8_epi16(group));
    }
}

// The prepared key already holds the public matrix, so there is no
// matrix work to batch with J. Use the same single-stream backend as G.
pub(crate) fn try_j(z: &[u8; 32], c: &[u8], out: &mut [u8; 32]) -> bool {
    if c.len() % 8 != 0 || !available() {
        return false;
    }
    // SAFETY: available() checked AVX2 and the input ends on a word boundary.
    unsafe { j(z, c, out) };
    true
}

#[target_feature(enable = "avx2")]
unsafe fn j(z: &[u8; 32], c: &[u8], out: &mut [u8; 32]) {
    const RATE_WORDS: usize = 136 / 8;
    debug_assert_eq!(c.len() % 8, 0);
    let mut state = Zeroizing::new([_mm256_setzero_si256(); 25]);
    let mut pos = 0;
    for src in z.chunks_exact(8).chain(c.chunks_exact(8)) {
        let word = _mm256_set1_epi64x(read_word(src) as i64);
        state[pos] = _mm256_xor_si256(state[pos], word);
        pos += 1;
        if pos == RATE_WORDS {
            permute(&mut state);
            pos = 0;
        }
    }
    state[pos] = _mm256_xor_si256(state[pos], _mm256_set1_epi64x(0x1f));
    state[RATE_WORDS - 1] = _mm256_xor_si256(state[RATE_WORDS - 1], _mm256_set1_epi64x(i64::MIN));
    permute(&mut state);
    for (dst, &word) in out.chunks_exact_mut(8).zip(state.iter()) {
        dst.copy_from_slice(&_mm256_extract_epi64::<0>(word).to_le_bytes());
    }
}

pub(crate) fn try_g(a: &[u8], b: &[u8], out: &mut [u8; 64]) -> bool {
    if a.len() != 32 || !matches!(b.len(), 1 | 32) || !available() {
        return false;
    }
    // SAFETY: AVX2 and both ML-KEM input lengths checked above.
    unsafe { g(a, b, out) };
    true
}

// Both inputs fit in one SHA3-512 rate block. As for H(ek), only use
// this single-sponge layout when VL rotates and ternary logic are available.
// The AVX2 entry point lets us test the same padding without AVX-512.
#[target_feature(enable = "avx2")]
unsafe fn g(a: &[u8], b: &[u8], out: &mut [u8; 64]) {
    debug_assert_eq!(a.len(), 32);
    debug_assert!(matches!(b.len(), 1 | 32));
    let mut state = Zeroizing::new([_mm256_setzero_si256(); 25]);
    for (word, bytes) in state.iter_mut().zip(a.chunks_exact(8)) {
        *word = _mm256_set1_epi64x(read_word(bytes) as i64);
    }
    if b.len() == 1 {
        state[4] = _mm256_set1_epi64x(0x0600 | i64::from(b[0]));
        state[8] = _mm256_set1_epi64x(i64::MIN);
    } else {
        for (word, bytes) in state[4..].iter_mut().zip(b.chunks_exact(8)) {
            *word = _mm256_set1_epi64x(read_word(bytes) as i64);
        }
        state[8] = _mm256_set1_epi64x(i64::MIN | 0x06);
    }
    permute(&mut state);
    for (dst, &word) in out.chunks_exact_mut(8).zip(state.iter()) {
        dst.copy_from_slice(&_mm256_extract_epi64::<0>(word).to_le_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::{prf, Xof};
    use crate::poly::poly_cbd;
    use crate::sample::sample_ntt_from_seed;

    #[test]
    fn tail_and_noise_match_independent_sponges() {
        if !crate::simd::has_avx2() {
            return;
        }
        for byte in [0, 114, 255] {
            let rho = [byte; 32];
            if byte == 114 {
                // This seed needs a fourth block after the three noise batches.
                let mut xof = Xof::new(&rho, 2, 2);
                let mut block = [0; XOF_BLOCK_BYTES];
                let mut n = 0;
                let mut tmp = Poly::new();
                for _ in 0..3 {
                    xof.squeeze(&mut block);
                    crate::sample::sample_block(&block, &mut tmp, &mut n);
                }
                assert_eq!(n, 251);
            }
            let expected_tail = sample_ntt_from_seed(&rho, 2, 2);
            for seed in [[0; 32], [0xa5; 32]] {
                for encrypt in [false, true] {
                    let mut first = core::array::from_fn::<_, 3, _>(|_| Poly::new());
                    let mut second = first.clone();
                    let mut last = encrypt.then(Poly::new);
                    let mut tail = Poly::new();
                    // SAFETY: AVX2 checked above. Exercise the same lane schedule
                    // even on test hosts where production uses the fallback.
                    unsafe {
                        tail_and_noise(
                            &rho,
                            &mut tail,
                            &seed,
                            &mut first,
                            &mut second,
                            last.as_mut(),
                        )
                    };
                    assert_eq!(tail.coeffs, expected_tail.coeffs);
                    check_noise(&seed, &first, &second, last.as_ref());
                }
            }
        }
    }

    #[test]
    fn combined_sampler_preserves_matrix_order_and_nonces() {
        let rho = [114; 32];
        let seed = [0x37; 32];
        for transpose in [false, true] {
            let mut first: [Poly; 3] = core::array::from_fn(|_| Poly::new());
            let mut second = first.clone();
            let mut last = transpose.then(Poly::new);
            let matrix = sample_768(
                &rho,
                transpose,
                &seed,
                &mut first,
                &mut second,
                last.as_mut(),
            );
            assert_eq!(matrix.is_some(), available());
            if let Some(matrix) = matrix {
                for (i, row) in matrix.iter().enumerate() {
                    for (j, got) in row.iter().enumerate() {
                        let (r, c) = if transpose { (j, i) } else { (i, j) };
                        let expected = sample_ntt_from_seed(&rho, r as u8, c as u8);
                        assert_eq!(got.coeffs, expected.coeffs);
                    }
                }
                check_noise(&seed, &first, &second, last.as_ref());
            }
        }
    }

    fn check_noise(seed: &[u8; 32], first: &[Poly], second: &[Poly], last: Option<&Poly>) {
        for (nonce, got) in first.iter().chain(second).chain(last).enumerate() {
            let mut buf = [0; 128];
            prf(seed, nonce as u8, &mut buf);
            let mut expected = Poly::new();
            poly_cbd(2, &buf, &mut expected);
            assert_eq!(got.coeffs, expected.coeffs);
        }
    }

    #[test]
    fn prepared_rejection_matches_shake256_across_rate_boundaries() {
        use shake::{
            digest::{ExtendableOutput, Update, XofReader},
            Shake256,
        };

        let z = core::array::from_fn(|i| (i * 13 + 5) as u8);
        let c: [u8; 1568] = core::array::from_fn(|i| (i * 31 + 7) as u8);
        for len in [0, 96, 103, 104, 105, 112, 232, 240, 248, 768, 1088, 1568] {
            let mut reference = Shake256::default();
            reference.update(&z);
            reference.update(&c[..len]);
            let mut expected = [0; 32];
            reference.finalize_xof().read(&mut expected);

            let mut out = [0xa5; 32];
            let dispatched = try_j(&z, &c[..len], &mut out);
            assert_eq!(dispatched, len % 8 == 0 && available());
            assert_eq!(out, if dispatched { expected } else { [0xa5; 32] });
            let mut via_dispatch = [0; 32];
            crate::hash::hash_j(&z, &c[..len], &mut via_dispatch);
            assert_eq!(via_dispatch, expected);

            if len % 8 == 0 && crate::simd::has_avx2() {
                let mut out = [0; 32];
                // Exercise the word schedule even on AVX2-only test hosts.
                // SAFETY: AVX2 and the input shape were checked above.
                unsafe { j(&z, &c[..len], &mut out) };
                assert_eq!(out, expected);
            }
        }
    }

    #[test]
    fn g_matches_sha3_512_for_both_input_shapes() {
        use sha3::{Digest, Sha3_512};
        if !crate::simd::has_avx2() {
            return;
        }
        let a = core::array::from_fn::<_, 32, _>(|i| (13 * i) as u8);
        let mut guarded = [0x5a; 64];
        for (left, right) in [(31, 1), (32, 0), (32, 2), (32, 31)] {
            assert!(!try_g(&a[..left], &a[..right], &mut guarded));
            assert_eq!(guarded, [0x5a; 64]);
        }
        for b in [&[2u8][..], &[3], &[4], &[0xab; 32]] {
            let mut out = [0; 64];
            // SAFETY: AVX2 checked above and input sizes match ML-KEM.
            unsafe { g(&a, b, &mut out) };
            let expected: [u8; 64] = Sha3_512::new()
                .chain_update(a)
                .chain_update(b)
                .finalize()
                .into();
            assert_eq!(out, expected);
            assert_eq!(try_g(&a, b, &mut guarded), available());
            if available() {
                assert_eq!(guarded, expected);
            }
        }
    }
}
