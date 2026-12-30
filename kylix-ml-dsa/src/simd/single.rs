#![allow(clippy::inline_always)]

use kylix_core::lanes::{Engine, State};

const RATE: usize = 136;

pub(crate) fn first_block(first: &[u8], second: &[u8], out: &mut [u8]) -> bool {
    if first.len() > RATE
        || first.len() % 8 != 0
        || second.len() % 8 != 0
        || out.len() > RATE
        || out.len() % 8 != 0
    {
        return false;
    }
    // Four equal AVX-512VL lanes keep all 25 words of one state in registers.
    if let Some(engine) = Engine::<4>::detect().filter(|engine| engine.is_extended()) {
        hash(engine, first, second, out);
    } else if let Some(engine) = Engine::<1>::detect() {
        hash(engine, first, second, out);
    } else {
        return false;
    }
    true
}

fn hash<const L: usize>(engine: Engine<L>, first: &[u8], second: &[u8], out: &mut [u8]) {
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
        let input = u64::from_le_bytes(core::array::from_fn(|i| bytes[i]));
        *word = word.map(|lane| lane ^ input);
    }
}

#[inline(always)]
fn pad<const L: usize>(state: &mut State<L>, len: usize) {
    state.words[len / 8] = state.words[len / 8].map(|lane| lane ^ 0x1f);
    state.words[RATE / 8 - 1] = state.words[RATE / 8 - 1].map(|lane| lane ^ 1 << 63);
}

#[test]
fn hash_matches_shake_across_rate_boundaries() {
    use shake::digest::{ExtendableOutput, Update, XofReader};
    let input: [u8; 2592] = core::array::from_fn(|i| i as u8);
    for len in [0, 8, 128, 136, 144, 272, 832, 1088, 1312, 1952, 2592] {
        let mut reference = shake::Shake256::default();
        reference.update(&input[..len]);
        let mut expected = [0; 136];
        reference.finalize_xof().read(&mut expected);
        let mut result = [0; 136];
        for size in [64, 128, 136] {
            for split in [0, 64.min(len), len] {
                if first_block(&input[..split], &input[split..len], &mut result[..size]) {
                    assert_eq!(&result[..size], &expected[..size]);
                }
            }
        }
    }
}
