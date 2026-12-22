//! SHAKE256 for the word-aligned ML-DSA public key and challenge inputs.
//! BMI1 and BMI2 provide ANDN and non-destructive rotates for scalar Keccak.
use super::xof::RC;
use zeroize::Zeroizing;

#[inline]
fn available() -> bool {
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
        cycle!(10=>1, 7=>3, 11=>6, 17=>10, 18=>15, 3=>21, 5=>28, 16=>36,
               8=>45, 21=>55, 24=>2, 4=>14, 15=>27, 23=>41, 19=>56, 13=>8,
               12=>25, 2=>43, 20=>62, 14=>18, 22=>39, 9=>61, 6=>20);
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

/// Absorb whole u64 words and squeeze up to one SHAKE256 block.
pub(crate) fn first_block(first: &[u8], second: &[u8], out: &mut [u8]) -> bool {
    if first.len() % 8 != 0 || second.len() % 8 != 0 || out.len() > 136 || out.len() % 8 != 0 {
        return false;
    }
    if super::xof::first_block_vl(first, second, out) {
        return true;
    }
    if !available() {
        return false;
    }
    let mut state = Zeroizing::new([0u64; 25]);
    let mut pos = 0;
    for input in [first, second] {
        for word in input.chunks_exact(8) {
            state[pos] ^= u64::from_le_bytes(core::array::from_fn(|i| word[i]));
            pos += 1;
            if pos == 17 {
                // SAFETY: available() checked BMI1 and BMI2.
                unsafe { permute(&mut state) };
                pos = 0;
            }
        }
    }
    state[pos] ^= 0x1f;
    state[16] ^= 1 << 63;
    // SAFETY: available() checked BMI1 and BMI2.
    unsafe { permute(&mut state) };
    for (word, dst) in state.iter().zip(out.chunks_exact_mut(8)) {
        dst.copy_from_slice(&word.to_le_bytes());
    }
    true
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
