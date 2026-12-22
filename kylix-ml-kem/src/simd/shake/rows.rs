//! AVX2 has only 16 vector registers for the 25 Keccak words.
//! Fuse theta, rho and pi into each output row before applying chi.
use super::{xor, State, RC};
use core::arch::x86_64::*;
use zeroize::Zeroizing;

#[target_feature(enable = "avx2")]
pub(super) unsafe fn permute(a: &mut State) {
    let mut tmp = Zeroizing::new([_mm256_setzero_si256(); 25]);
    for rc in RC.chunks_exact(2) {
        round(a, &mut tmp, rc[0]);
        round(&tmp, a, rc[1]);
    }
}

#[inline(always)]
unsafe fn round(a: &State, b: &mut State, rc: u64) {
    let mut c = [a[0]; 5];
    for i in 0..5 {
        c[i] = xor(
            xor(a[i], a[i + 5]),
            xor(xor(a[i + 10], a[i + 15]), a[i + 20]),
        );
    }
    let mut d = [a[0]; 5];
    for i in 0..5 {
        d[i] = xor(c[(i + 4) % 5], rot!(c[(i + 1) % 5], 1));
    }
    macro_rules! row {
        ($base:literal, $($src:literal => $shift:literal),+) => {{
            let r = [$(rot!(xor(a[$src], d[$src%5]), $shift)),+];
            for i in 0..5 {
                b[$base+i] = xor(r[i], _mm256_andnot_si256(r[(i+1)%5], r[(i+2)%5]));
            }
        }};
    }
    // FIPS 202: inverse pi source indices with the rho offsets of those sources.
    row!(0, 0=>0, 6=>44, 12=>43, 18=>21, 24=>14);
    row!(5, 3=>28, 9=>20, 10=>3, 16=>45, 22=>61);
    row!(10, 1=>1, 7=>6, 13=>25, 19=>8, 20=>18);
    row!(15, 4=>27, 5=>36, 11=>10, 17=>15, 23=>56);
    row!(20, 2=>62, 8=>55, 14=>39, 15=>41, 21=>2);
    b[0] = xor(b[0], _mm256_set1_epi64x(rc as i64));
}

#[test]
fn independent_lanes_match_sha3_256() {
    use sha3::{Digest, Sha3_256};
    if !crate::simd::has_avx2() {
        return;
    }
    let mut words = [[0u64; 4]; 25];
    for (i, word) in words[..16].iter_mut().enumerate() {
        *word = core::array::from_fn(|lane| (i * 4 + lane) as u64);
    }
    words[16] = [0x8000_0000_0000_0006; 4];
    // SAFETY: AVX2 detected above. The four input blocks are public test data.
    let output = unsafe {
        let mut state = words.map(|w| super::pack(w));
        permute(&mut state);
        state.map(|w| super::unpack(w))
    };
    for lane in 0..4 {
        let mut h = Sha3_256::new();
        for word in &words[..16] {
            h.update(word[lane].to_le_bytes());
        }
        for (expected, word) in h.finalize().chunks_exact(8).zip(output) {
            assert_eq!(expected, word[lane].to_le_bytes());
        }
    }
}
