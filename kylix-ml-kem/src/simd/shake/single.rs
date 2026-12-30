use super::{read_word, reject, Poly, N, XOF_BLOCK_BYTES};
use kylix_core::lanes::{Engine, State};

pub(super) fn sample(rho: &[u8; 32], i: u8, j: u8, poly: &mut Poly) -> bool {
    let Some(engine) = Engine::<1>::detect() else {
        return false;
    };
    if !crate::simd::has_avx2() {
        return false;
    }
    let mut state = State::new();
    for (word, src) in state.words.iter_mut().zip(rho.chunks_exact(8)) {
        *word = [read_word(src)];
    }
    state.words[4] = [0x1f0000 | u64::from(u16::from_le_bytes([j, i]))];
    state.words[20] = [1 << 63];
    let mut n = 0;
    while n < N {
        engine.permute(&mut state);
        let mut block = [0; XOF_BLOCK_BYTES];
        for (dst, [word]) in block.chunks_exact_mut(8).zip(&state.words) {
            dst.copy_from_slice(&word.to_le_bytes());
        }
        // SAFETY: AVX2 was checked above.
        unsafe { reject(&block, poly, &mut n) };
    }
    true
}

pub(in crate::simd) fn key_hash(input: &[u8]) -> Option<[u8; 32]> {
    let mut h = [0; 32];
    hash::<136>([&[], input], 0x06, &mut h).then_some(h)
}

#[cfg(test)]
pub(super) fn available() -> bool {
    Engine::<1>::detect().is_some() || super::has_vl()
}

pub(super) fn hash<const RATE: usize>(inputs: [&[u8]; 2], suffix: u8, out: &mut [u8]) -> bool {
    if inputs[0].len() % 8 != 0 || inputs[0].len() > RATE || out.len() % 8 != 0 || out.len() > RATE
    {
        return false;
    }
    // Four equal lanes, because AVX-512VL registers hold all 25 words of a state.
    if let Some(engine) = Engine::<4>::detect().filter(|engine| engine.is_extended()) {
        sponge::<4, RATE>(engine, inputs, suffix, out);
    } else if let Some(engine) = Engine::<1>::detect() {
        sponge::<1, RATE>(engine, inputs, suffix, out);
    } else {
        return false;
    }
    true
}

pub(super) fn sponge<const L: usize, const RATE: usize>(
    engine: Engine<L>,
    [first, second]: [&[u8]; 2],
    suffix: u8,
    out: &mut [u8],
) {
    let last = second
        .chunks_exact(8)
        .remainder()
        .iter()
        .rfold(u64::from(suffix), |word, &byte| word << 8 | u64::from(byte));
    let pad = |state: &mut State<L>, len: usize| {
        for (i, input) in [(len / 8, last), (RATE / 8 - 1, 1 << 63)] {
            state.words[i] = state.words[i].map(|lane| lane ^ input);
        }
    };
    let (head, rest) = second.split_at(second.len().min(RATE - first.len()));
    let mut blocks = rest.chunks_exact(RATE);
    let mut state = State::new();
    absorb(&mut state.words, first);
    absorb(&mut state.words[first.len() / 8..], head);
    let mut padded = first.len() + head.len() < RATE;
    if padded {
        pad(&mut state, first.len() + head.len());
    }
    engine.permute_while(
        &mut state,
        // Out of line, this closure is compiled without AVX. The 16-byte halves
        // that it stores then stall the 32-byte loads of the next permutation.
        #[inline(always)]
        |state| {
            if let Some(block) = blocks.next() {
                absorb(&mut state.words, block);
            } else if padded {
                return false;
            } else {
                absorb(&mut state.words, blocks.remainder());
                pad(state, blocks.remainder().len());
                padded = true;
            }
            true
        },
    );
    for (dst, words) in out.chunks_exact_mut(8).zip(&state.words) {
        dst.copy_from_slice(&words[0].to_le_bytes());
    }
}

#[inline(always)]
fn absorb<const L: usize>(words: &mut [[u64; L]], bytes: &[u8]) {
    for (word, bytes) in words.iter_mut().zip(bytes.chunks_exact(8)) {
        let input = read_word(bytes);
        *word = word.map(|lane| lane ^ input);
    }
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
            assert_eq!(key_hash(&ek[..len]), available().then_some(expected));
            if let Some(engine) = Engine::<4>::detect() {
                let mut h = [0; 32];
                sponge::<4, 136>(engine, [&[], &ek[..len]], 0x06, &mut h);
                assert_eq!(h, expected);
            }
            assert_eq!(crate::hash::hash_h(&ek[..len]), expected);
        }
    }

    #[test]
    fn matrix_tail_matches_independent_streams() {
        for byte in 0..16 {
            let rho = [byte; 32];
            for (i, j) in [(0, 1), (1, 0), (2, 2)] {
                let mut got = Poly::new();
                if !sample(&rho, i, j, &mut got) {
                    return;
                }
                let expected = crate::sample::sample_ntt_from_seed(&rho, i, j);
                assert_eq!(got.coeffs, expected.coeffs);
            }
        }
    }
}
