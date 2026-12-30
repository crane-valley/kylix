use kylix_core::lanes::{Engine, State};

pub(crate) fn first_block(first: &[u8], second: &[u8], out: &mut [u8]) -> bool {
    if first.len() % 8 != 0 || second.len() % 8 != 0 || out.len() > 136 || out.len() % 8 != 0 {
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
    let mut state = State::new();
    let mut pos = 0;
    for bytes in first.chunks_exact(8).chain(second.chunks_exact(8)) {
        let word = u64::from_le_bytes(core::array::from_fn(|i| bytes[i]));
        state.words[pos] = state.words[pos].map(|lane| lane ^ word);
        pos += 1;
        if pos == 17 {
            engine.permute(&mut state);
            pos = 0;
        }
    }
    state.words[pos] = state.words[pos].map(|lane| lane ^ 0x1f);
    state.words[16] = state.words[16].map(|lane| lane ^ 1 << 63);
    engine.permute(&mut state);
    for (dst, words) in out.chunks_exact_mut(8).zip(&state.words) {
        dst.copy_from_slice(&words[0].to_le_bytes());
    }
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
