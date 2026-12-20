//! Batched Keccak permutations for ML-KEM. Each vector holds one Keccak
//! word from each of four (AVX2) or two (NEON) independent sponges.

use crate::hash::{Xof, XOF_BLOCK_BYTES};
use crate::params::common::N;
use crate::poly::{poly_cbd, Poly};
use crate::sample::sample_block;
use zeroize::Zeroizing;

#[cfg(target_arch = "aarch64")]
use core::arch::aarch64::{uint64x2_t as Word, veorq_u64 as xor, *};
#[cfg(target_arch = "x86_64")]
use core::arch::x86_64::{__m256i as Word, _mm256_xor_si256 as xor, *};

const WIDTH: usize = core::mem::size_of::<Word>() / 8;
type State = [Word; 25];

#[cfg(target_arch = "x86_64")]
macro_rules! rot {
    ($v:expr, $n:literal) => {{
        let v = $v;
        _mm256_or_si256(
            _mm256_slli_epi64::<$n>(v),
            _mm256_srli_epi64::<{ 64 - $n }>(v),
        )
    }};
}
#[cfg(all(target_arch = "aarch64", not(target_feature = "sha3")))]
macro_rules! rot {
    ($v:expr, $n:literal) => {{
        let v = $v;
        vsriq_n_u64::<{ 64 - $n }>(vshlq_n_u64::<$n>(v), v)
    }};
}

// SAFETY: the only callers are in the corresponding target-feature functions.
// All components are u64, with identical size and unrestricted bit patterns.
#[inline(always)]
unsafe fn pack(words: [u64; WIDTH]) -> Word {
    core::mem::transmute(words)
}

#[inline(always)]
unsafe fn unpack(word: Word) -> [u64; WIDTH] {
    core::mem::transmute(word)
}

// FIPS 202, Algorithms 1-5. The rho/pi cycle uses immediate rotations.
#[cfg_attr(target_arch = "x86_64", target_feature(enable = "avx2"))]
#[cfg_attr(target_arch = "aarch64", target_feature(enable = "neon"))]
unsafe fn permute(a: &mut State) {
    const RC: [u64; 24] = [
        0x0000000000000001,
        0x0000000000008082,
        0x800000000000808a,
        0x8000000080008000,
        0x000000000000808b,
        0x0000000080000001,
        0x8000000080008081,
        0x8000000000008009,
        0x000000000000008a,
        0x0000000000000088,
        0x0000000080008009,
        0x000000008000000a,
        0x000000008000808b,
        0x800000000000008b,
        0x8000000000008089,
        0x8000000000008003,
        0x8000000000008002,
        0x8000000000000080,
        0x000000000000800a,
        0x800000008000000a,
        0x8000000080008081,
        0x8000000000008080,
        0x0000000080000001,
        0x8000000080008008,
    ];
    for rc in RC {
        let c: [Word; 5] = core::array::from_fn(|i| {
            xor(
                xor(a[i], a[i + 5]),
                xor(a[i + 10], xor(a[i + 15], a[i + 20])),
            )
        });
        // Arm SHA-3 can fold the theta correction into each rho rotation.
        // Keep the same pi cycle and rotation constants on every backend.
        #[cfg(all(target_arch = "aarch64", target_feature = "sha3"))]
        let d: [Word; 5] = core::array::from_fn(|i| vrax1q_u64(c[(i + 4) % 5], c[(i + 1) % 5]));
        #[cfg(all(target_arch = "aarch64", target_feature = "sha3"))]
        {
            a[0] = xor(a[0], d[0]);
        }
        #[cfg(not(all(target_arch = "aarch64", target_feature = "sha3")))]
        for i in 0..5 {
            let d = xor(c[(i + 4) % 5], rot!(c[(i + 1) % 5], 1));
            for row in a.chunks_exact_mut(5) {
                row[i] = xor(row[i], d);
            }
        }

        macro_rules! cycle {
            ($($dest:literal => $shift:literal),*) => {{
                let mut t = a[1];
                #[cfg(all(target_arch = "aarch64", target_feature = "sha3"))]
                let mut src = 1;
                $(
                    #[cfg(all(target_arch = "aarch64", target_feature = "sha3"))]
                    let next = {
                        let v = vxarq_u64::<{64 - $shift}>(t, d[src % 5]);
                        src = $dest;
                        v
                    };
                    #[cfg(not(all(target_arch = "aarch64", target_feature = "sha3")))]
                    let next = rot!(t, $shift);
                    t = core::mem::replace(&mut a[$dest], next);
                )*
                #[cfg(all(target_arch = "aarch64", target_feature = "sha3"))]
                let last = vxarq_u64::<{64 - 44}>(t, d[src % 5]);
                #[cfg(not(all(target_arch = "aarch64", target_feature = "sha3")))]
                let last = rot!(t, 44);
                a[1] = last;
            }};
        }
        cycle!(10=>1, 7=>3, 11=>6, 17=>10, 18=>15, 3=>21, 5=>28, 16=>36,
               8=>45, 21=>55, 24=>2, 4=>14, 15=>27, 23=>41, 19=>56, 13=>8,
               12=>25, 2=>43, 20=>62, 14=>18, 22=>39, 9=>61, 6=>20);
        for row in a.chunks_exact_mut(5) {
            let first = row[0];
            let second = row[1];
            for i in 0..5 {
                let b = if i == 4 { first } else { row[i + 1] };
                let c = match i {
                    3 => first,
                    4 => second,
                    _ => row[i + 2],
                };
                #[cfg(target_arch = "x86_64")]
                let mask = _mm256_andnot_si256(b, c);
                #[cfg(target_arch = "aarch64")]
                let mask = vbicq_u64(c, b);
                row[i] = xor(row[i], mask);
            }
        }
        a[0] = xor(a[0], pack([rc; WIDTH]));
    }
}

#[inline]
fn read_word(b: &[u8]) -> u64 {
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

#[inline(always)]
unsafe fn absorb_seed(a: &mut State, seed: &[u8; 32]) {
    for (i, b) in seed.chunks_exact(8).enumerate() {
        let v = read_word(b);
        a[i] = pack([v; WIDTH]);
    }
}

// Entry m packs the accepted 12-bit candidates in their original order.
// The mask is derived from the public matrix seed only.
const fn rejection_table() -> [[u8; 16]; 256] {
    let mut table = [[0xff; 16]; 256];
    let mut m = 0;
    while m < 256 {
        let mut i = 0;
        let mut j = 0;
        while i < 8 {
            if m & (1 << i) != 0 {
                table[m][j] = (2 * i) as u8;
                table[m][j + 1] = (2 * i + 1) as u8;
                j += 2;
            }
            i += 1;
        }
        m += 1;
    }
    table
}

static PACK: [[u8; 16]; 256] = rejection_table();

// SAFETY: callers supply a full public SHAKE128 block and a partially
// filled polynomial. Each iteration has 16 readable bytes and eight slots.
#[cfg_attr(target_arch = "x86_64", target_feature(enable = "avx2"))]
#[cfg_attr(target_arch = "aarch64", target_feature(enable = "neon"))]
unsafe fn reject(block: &[u8; XOF_BLOCK_BYTES], poly: &mut Poly, n: &mut usize) {
    if cfg!(target_endian = "big") {
        sample_block(block, poly, n);
        return;
    }
    const PAIRS: [u8; 16] = [0, 1, 1, 2, 3, 4, 4, 5, 6, 7, 7, 8, 9, 10, 10, 11];
    let mut pos = 0;
    while pos + 16 <= block.len() && *n <= N - 8 {
        #[cfg(target_arch = "x86_64")]
        let mask = {
            let bytes = _mm_loadu_si128(block.as_ptr().add(pos).cast());
            let pairs = _mm_shuffle_epi8(bytes, _mm_loadu_si128(PAIRS.as_ptr().cast()));
            let x = _mm_blend_epi16::<0xaa>(
                _mm_and_si128(pairs, _mm_set1_epi16(4095)),
                _mm_srli_epi16::<4>(pairs),
            );
            let valid = _mm_cmplt_epi16(x, _mm_set1_epi16(crate::params::common::Q as i16));
            let m = _mm_movemask_epi8(_mm_packs_epi16(valid, valid)) as u8;
            let packed = _mm_shuffle_epi8(x, _mm_loadu_si128(PACK[m as usize].as_ptr().cast()));
            _mm_storeu_si128(poly.coeffs.as_mut_ptr().add(*n).cast(), packed);
            m
        };
        #[cfg(target_arch = "aarch64")]
        let mask = {
            let bytes = vld1q_u8(block.as_ptr().add(pos));
            let pairs = vreinterpretq_u16_u8(vqtbl1q_u8(bytes, vld1q_u8(PAIRS.as_ptr())));
            let shifts = [0i16, -4, 0, -4, 0, -4, 0, -4];
            let x = vandq_u16(
                vshlq_u16(pairs, vld1q_s16(shifts.as_ptr())),
                vdupq_n_u16(4095),
            );
            let valid = vcltq_u16(x, vdupq_n_u16(crate::params::common::Q));
            let bits = [1u8, 2, 4, 8, 16, 32, 64, 128];
            let m = vaddv_u8(vand_u8(vmovn_u16(valid), vld1_u8(bits.as_ptr())));
            let packed = vqtbl1q_u8(vreinterpretq_u8_u16(x), vld1q_u8(PACK[m as usize].as_ptr()));
            vst1q_s16(
                poly.coeffs.as_mut_ptr().add(*n),
                vreinterpretq_s16_u8(packed),
            );
            m
        };
        *n += mask.count_ones() as usize;
        pos += 12;
    }
    if *n < N {
        sample_block(&block[pos..], poly, n);
    }
}

/// # Safety
/// Requires AVX2 on x86-64 or NEON on AArch64.
#[cfg_attr(target_arch = "x86_64", target_feature(enable = "avx2"))]
#[cfg_attr(target_arch = "aarch64", target_feature(enable = "neon"))]
pub(super) unsafe fn matrix<const K: usize>(
    rho: &[u8; 32],
    transpose: bool,
    out: &mut [[Poly; K]; K],
) {
    let mut base = 0;
    while base + WIDTH <= K * K {
        let mut state = [pack([0; WIDTH]); 25];
        absorb_seed(&mut state, rho);
        state[4] = pack(core::array::from_fn(|i| {
            let row = ((base + i) / K) as u8;
            let col = ((base + i) % K) as u8;
            let suffix = if transpose { [row, col] } else { [col, row] };
            0x1f0000 | u64::from(u16::from_le_bytes(suffix))
        }));
        state[20] = pack([1 << 63; WIDTH]);
        let mut counts = [0; WIDTH];
        // All rejection decisions depend exclusively on the public seed.
        while counts.iter().any(|&n| n < N) {
            permute(&mut state);
            for (i, n) in counts.iter_mut().enumerate() {
                if *n == N {
                    continue;
                }
                let mut block = [0; XOF_BLOCK_BYTES];
                for (dst, &word) in block.chunks_exact_mut(8).zip(&state) {
                    dst.copy_from_slice(&unpack(word)[i].to_le_bytes());
                }
                reject(&block, &mut out[(base + i) / K][(base + i) % K], n);
            }
        }
        base += WIDTH;
    }
    for idx in base..K * K {
        let (r, c) = (idx / K, idx % K);
        let (i, j) = if transpose { (c, r) } else { (r, c) };
        // ML-KEM-768 has one polynomial left. Keep SIMD rejection even
        // when a single SHAKE128 stream suffices.
        let mut xof = Xof::new(rho, i as u8, j as u8);
        let mut block = [0; XOF_BLOCK_BYTES];
        let mut n = 0;
        while n < N {
            xof.squeeze(&mut block);
            reject(&block, &mut out[r][c], &mut n);
        }
    }
}

/// Compute H(ek) and J(z || c) in independent lanes of one sponge batch.
///
/// # Safety
/// Requires AVX2 on x86-64 or NEON on AArch64.
#[cfg_attr(target_arch = "x86_64", target_feature(enable = "avx2"))]
#[cfg_attr(target_arch = "aarch64", target_feature(enable = "neon"))]
pub(super) unsafe fn decapsulation_hashes(
    ek: &[u8],
    z: &[u8; 32],
    c: &[u8],
    h: &mut [u8; 32],
    j: &mut [u8; 32],
) {
    const RATE: usize = 136;
    const RATE_WORDS: usize = RATE / 8;
    // Only word-aligned inputs with equal permutation counts can share this loop.
    if ek.len() % 8 != 0 || c.len() % 8 != 0 || ek.len() / RATE != (z.len() + c.len()) / RATE {
        crate::hash::hash_j(z, c, j);
        *h = crate::hash::hash_h(ek);
        return;
    }

    let mut state = Zeroizing::new([pack([0; WIDTH]); 25]);
    let key = ek.chunks_exact(8);
    let rejection = z.chunks_exact(8).chain(c.chunks_exact(8));
    let blocks = ek.len() / RATE;

    // Append each domain suffix at its own word boundary, then zero-pad.
    let mut key = key.map(read_word).chain([0x06]);
    let mut rejection = rejection.map(read_word).chain([0x1f]);
    for block in 0..=blocks {
        for word in &mut state[..RATE_WORDS] {
            let a = key.next().unwrap_or_default();
            let b = rejection.next().unwrap_or_default();
            #[cfg(target_arch = "aarch64")]
            let pair = vcombine_u64(vcreate_u64(a), vcreate_u64(b));
            #[cfg(target_arch = "x86_64")]
            let pair = _mm256_setr_epi64x(a as i64, b as i64, 0, 0);
            *word = xor(*word, pair);
        }
        if block == blocks {
            state[RATE_WORDS - 1] = xor(state[RATE_WORDS - 1], pack([1 << 63; WIDTH]));
        }
        permute(&mut state);
    }
    for ((h, j), &word) in h
        .chunks_exact_mut(8)
        .zip(j.chunks_exact_mut(8))
        .zip(state.iter())
    {
        #[cfg(target_arch = "aarch64")]
        let (a, b) = (vgetq_lane_u64::<0>(word), vgetq_lane_u64::<1>(word));
        #[cfg(target_arch = "x86_64")]
        let (a, b) = (
            _mm256_extract_epi64::<0>(word) as u64,
            _mm256_extract_epi64::<1>(word) as u64,
        );
        h.copy_from_slice(&a.to_le_bytes());
        j.copy_from_slice(&b.to_le_bytes());
    }
}

/// # Safety
/// Requires AVX2 on x86-64 or NEON on AArch64.
#[cfg_attr(target_arch = "x86_64", target_feature(enable = "avx2"))]
#[cfg_attr(target_arch = "aarch64", target_feature(enable = "neon"))]
pub(super) unsafe fn noise(
    seed: &[u8; 32],
    first: &mut [Poly],
    second: &mut [Poly],
    last: Option<&mut Poly>,
) {
    let mut polys = first.iter_mut().chain(second).chain(last);
    let mut buf = Zeroizing::new([0u8; 128]);
    let mut base = 0;
    while let Some(poly) = polys.next() {
        // eta=2 needs exactly 128 bytes, within one SHAKE256 rate block.
        let mut state = Zeroizing::new([pack([0; WIDTH]); 25]);
        absorb_seed(&mut state, seed);
        state[4] = pack(core::array::from_fn(|i| {
            0x1f00 | u64::from((base + i) as u8)
        }));
        state[16] = pack([1 << 63; WIDTH]);
        permute(&mut state);
        for (i, dst) in core::iter::once(poly)
            .chain(polys.by_ref().take(WIDTH - 1))
            .enumerate()
        {
            for (chunk, &word) in buf.chunks_exact_mut(8).zip(state.iter()) {
                chunk.copy_from_slice(&unpack(word)[i].to_le_bytes());
            }
            poly_cbd(2, &buf[..], dst);
        }
        base += WIDTH;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejection_matches_scalar_for_every_mask_and_tail() {
        #[cfg(target_arch = "x86_64")]
        if !super::super::has_avx2() {
            return;
        }
        for mask in 0..256 {
            let mut block = [0xff; XOF_BLOCK_BYTES];
            for (i, b) in block[..12].chunks_exact_mut(3).enumerate() {
                let value = |j: usize| {
                    if mask & (1 << j) == 0 {
                        3329u32
                    } else {
                        3328 - j as u32
                    }
                };
                b.copy_from_slice(&(value(2 * i) | (value(2 * i + 1) << 12)).to_le_bytes()[..3]);
            }
            for start in [0, N - 9, N - 8, N - 7, N - 2, N - 1] {
                let mut expected = Poly::new();
                let mut got = Poly::new();
                let mut n = start;
                let mut count = start;
                sample_block(&block, &mut expected, &mut n);
                // SAFETY: AVX2 checked above or NEON enabled at compile time.
                unsafe {
                    reject(&block, &mut got, &mut count);
                }
                assert_eq!(count, n);
                assert_eq!(&got.coeffs[..n], &expected.coeffs[..n]);
            }
        }
    }
}
