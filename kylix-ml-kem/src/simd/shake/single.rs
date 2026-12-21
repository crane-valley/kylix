//! Single public sponges for the key hash and odd matrix tail.
//! BMI1/2 allow ANDN and non-destructive rotations on scalar words.

use super::{read_word, reject, Poly, N, RC, XOF_BLOCK_BYTES};

#[inline]
pub(super) fn available() -> bool {
    #[cfg(feature = "std")]
    {
        std::is_x86_feature_detected!("bmi1") && std::is_x86_feature_detected!("bmi2")
    }
    #[cfg(not(feature = "std"))]
    {
        cfg!(all(target_feature = "bmi1", target_feature = "bmi2"))
    }
}

#[target_feature(enable = "bmi1,bmi2")]
unsafe fn permute(a: &mut [u64; 25]) {
    for rc in RC {
        let mut c = [0; 5];
        for i in 0..5 {
            c[i] = (a[i] ^ a[i + 5]) ^ (a[i + 10] ^ (a[i + 15] ^ a[i + 20]));
        }
        for i in 0..5 {
            let d = c[(i + 4) % 5] ^ c[(i + 1) % 5].rotate_left(1);
            for row in a.chunks_exact_mut(5) {
                row[i] ^= d;
            }
        }
        macro_rules! cycle {
            ($($dest:literal => $shift:literal),*) => {{
                let mut t = a[1];
                $(t = core::mem::replace(&mut a[$dest], t.rotate_left($shift));)*
                a[1] = t.rotate_left(44);
            }};
        }
        rho_pi!(cycle);
        for row in a.chunks_exact_mut(5) {
            let (x, y) = (row[0], row[1]);
            for i in 0..3 {
                row[i] ^= !row[i + 1] & row[i + 2];
            }
            row[3] ^= !row[4] & x;
            row[4] ^= !x & y;
        }
        a[0] ^= rc;
    }
}

// SAFETY: requires AVX2 for rejection and BMI1/2 for the permutation.
#[target_feature(enable = "avx2,bmi1,bmi2")]
pub(super) unsafe fn sample(rho: &[u8; 32], i: u8, j: u8, poly: &mut Poly) {
    let mut a = [0; 25];
    for (word, src) in a.iter_mut().zip(rho.chunks_exact(8)) {
        *word = read_word(src);
    }
    a[4] = 0x1f0000 | u64::from(u16::from_le_bytes([j, i]));
    a[20] = 1 << 63;
    let mut n = 0;
    while n < N {
        permute(&mut a);
        let mut block = [0; XOF_BLOCK_BYTES];
        for (dst, word) in block.chunks_exact_mut(8).zip(&a) {
            dst.copy_from_slice(&word.to_le_bytes());
        }
        reject(&block, poly, &mut n);
    }
}

// The 32 vector registers can hold all 25 Keccak words, avoiding the
// spills in the scalar round even when only one hash is needed.
#[rustversion::since(1.89)]
#[target_feature(enable = "avx2,avx512f,avx512vl")]
unsafe fn key_hash_vl(input: &[u8]) -> [u8; 32] {
    use core::arch::x86_64::*;
    debug_assert_eq!(input.len() % 8, 0);
    let mut state = [_mm256_setzero_si256(); 25];
    let mut blocks = input.chunks_exact(136);
    for block in blocks.by_ref() {
        for (word, src) in state.iter_mut().zip(block.chunks_exact(8)) {
            *word = _mm256_xor_si256(*word, _mm256_set1_epi64x(read_word(src) as i64));
        }
        super::permute_rounds(&mut state);
    }
    let tail = blocks.remainder();
    for (word, src) in state.iter_mut().zip(tail.chunks_exact(8)) {
        *word = _mm256_xor_si256(*word, _mm256_set1_epi64x(read_word(src) as i64));
    }
    let pad = &mut state[tail.len() / 8];
    *pad = _mm256_xor_si256(*pad, _mm256_set1_epi64x(0x06));
    state[16] = _mm256_xor_si256(state[16], _mm256_set1_epi64x(i64::MIN));
    super::permute_rounds(&mut state);
    let mut h = [0; 32];
    for (dst, &word) in h.chunks_exact_mut(8).zip(&state) {
        dst.copy_from_slice(&_mm256_extract_epi64::<0>(word).to_le_bytes());
    }
    h
}

#[rustversion::since(1.89)]
fn try_vl(input: &[u8]) -> Option<[u8; 32]> {
    if crate::simd::has_avx2() && super::has_vl() {
        // SAFETY: AVX2 and AVX-512F/VL were checked above.
        return Some(unsafe { key_hash_vl(input) });
    }
    None
}

#[rustversion::before(1.89)]
fn try_vl(_: &[u8]) -> Option<[u8; 32]> {
    None
}

pub(in crate::simd) fn key_hash(input: &[u8]) -> Option<[u8; 32]> {
    if input.len() % 8 != 0 || !available() {
        return None;
    }
    if let Some(h) = try_vl(input) {
        return Some(h);
    }
    let mut a = [0; 25];
    let mut blocks = input.chunks_exact(136);
    for block in blocks.by_ref() {
        for (word, src) in a.iter_mut().zip(block.chunks_exact(8)) {
            *word ^= read_word(src);
        }
        // SAFETY: BMI1 and BMI2 were detected above.
        unsafe { permute(&mut a) };
    }
    let tail = blocks.remainder();
    for (word, src) in a.iter_mut().zip(tail.chunks_exact(8)) {
        *word ^= read_word(src);
    }
    a[tail.len() / 8] ^= 0x06;
    a[16] ^= 1 << 63;
    // SAFETY: BMI1 and BMI2 were detected above.
    unsafe { permute(&mut a) };
    let mut h = [0; 32];
    for (dst, word) in h.chunks_exact_mut(8).zip(&a) {
        dst.copy_from_slice(&word.to_le_bytes());
    }
    Some(h)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha3::{Digest, Sha3_256};

    #[test]
    fn key_hash_matches_sha3_across_rate_boundaries() {
        let ek: [u8; 1568] = core::array::from_fn(|i| (i * 17 + 3) as u8);
        for len in [0, 8, 128, 135, 136, 137, 144, 264, 272, 800, 1184, 1568] {
            let expected: [u8; 32] = Sha3_256::digest(&ek[..len]).into();
            assert_eq!(
                key_hash(&ek[..len]),
                (available() && len % 8 == 0).then_some(expected)
            );
            assert_eq!(crate::hash::hash_h(&ek[..len]), expected);
        }
    }

    #[test]
    fn matrix_tail_matches_independent_streams() {
        if !available() || !crate::simd::has_avx2() {
            return;
        }
        for byte in 0..16 {
            let rho = [byte; 32];
            for (i, j) in [(0, 1), (1, 0), (2, 2)] {
                let mut got = Poly::new();
                // SAFETY: AVX2 and BMI1/2 were checked above.
                unsafe { sample(&rho, i, j, &mut got) };
                let expected = crate::sample::sample_ntt_from_seed(&rho, i, j);
                assert_eq!(got.coeffs, expected.coeffs);
            }
        }
    }
}
