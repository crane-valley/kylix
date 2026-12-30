#![allow(clippy::inline_always)]

use crate::hash::Shake128Xof;
use crate::packing::{unpack_z_17, unpack_z_19};
use crate::poly::Poly;
use crate::polyvec::MatrixRows;
use crate::sample::{sample_eta, sample_ntt};
use kylix_core::lanes::{Engine, State};
use zeroize::Zeroize;

// Wipe the contiguous output in one pass. Array Zeroize would emit a
// separate volatile store and fence for every u64 on every signing attempt.
struct Blocks<const W: usize, const COUNT: usize>([[[u64; 17]; COUNT]; W]);

impl<const W: usize, const COUNT: usize> Drop for Blocks<W, COUNT> {
    fn drop(&mut self) {
        self.0.as_flattened_mut().as_flattened_mut().zeroize();
    }
}

macro_rules! backend {
    ($width:literal, $features:literal) => {
        const W: usize = $width;

        #[target_feature(enable = $features)]
        unsafe fn squeeze<const RATE: usize, const BLOCKS: usize>(
            engine: Engine<W>,
            state: &mut State<W>,
            seed: &[u8],
            suffix: [u64; W],
            out: &mut [[[u64; RATE]; BLOCKS]; W],
        ) {
            state.words = [[0; W]; 25];
            for (words, v) in state.words.iter_mut().zip(seed.chunks_exact(8)) {
                *words = [u64::from_le_bytes(core::array::from_fn(|j| v[j])); W];
            }
            state.words[seed.len() / 8] = suffix;
            state.words[RATE - 1] = [1 << 63; W];
            let mut block = 0;
            engine.permute_while(state, |state| {
                #[cfg(target_arch = "x86_64")]
                let first = {
                    let end = RATE / W * W;
                    for pos in (0..end).step_by(W) {
                        // SAFETY: `[u64; W]` has the size of `Word`, and
                        // pos + W <= RATE keeps the store in this lane's block.
                        let group = core::array::from_fn(|i| {
                            state.words[pos + i]
                                .as_ptr()
                                .cast::<Word>()
                                .read_unaligned()
                        });
                        transpose(group, |lane, word| {
                            out[lane][block][pos..]
                                .as_mut_ptr()
                                .cast::<Word>()
                                .write_unaligned(word);
                        });
                    }
                    end
                };
                #[cfg(target_arch = "aarch64")]
                let first = 0;
                for j in first..RATE {
                    for lane in 0..W {
                        out[lane][block][j] = state.words[j][lane];
                    }
                }
                block += 1;
                block < BLOCKS
            });
        }

        #[target_feature(enable = $features)]
        pub(super) unsafe fn matrix<const K: usize, const L: usize>(
            engine: Engine<W>,
            rho: &[u8; 32],
            a: &mut MatrixRows<K, L>,
        ) {
            let mut state = State::new();
            for start in (0..K * L).step_by(W) {
                let suffix = core::array::from_fn(|lane| {
                    let n = start + lane;
                    0x1f_0000 | ((n / L) as u8 as u64) << 8 | (n % L) as u8 as u64
                });
                let mut buf = [[[0; 21]; 5]; W];
                squeeze(engine, &mut state, rho, suffix, &mut buf);
                for (lane, words) in buf.iter().take((K * L - start).min(W)).enumerate() {
                    let (i, j) = ((start + lane) / L, (start + lane) % L);
                    let p = &mut a[i].polys[j];
                    if decode(bytes(words), &mut p.coeffs) != crate::poly::N {
                        // Five blocks give 280 candidates, so this needs 25 rejections.
                        *p = sample_ntt(&mut Shake128Xof::new(rho, i as u8, j as u8));
                    }
                }
            }
        }

        #[target_feature(enable = $features)]
        pub(super) unsafe fn masks(
            engine: Engine<W>,
            seed: &[u8; 64],
            base: u16,
            bits: u32,
            polys: &mut [Poly],
        ) {
            let mut state = State::new();
            let mut buf = Blocks([[[0; 17]; 5]; W]);
            for (chunk, group) in polys.chunks_mut(W).enumerate() {
                let suffix = core::array::from_fn(|lane| {
                    0x1f_0000 | u64::from(base.wrapping_add((chunk * W + lane) as u16))
                });
                squeeze(engine, &mut state, seed, suffix, &mut buf.0);
                for (p, words) in group.iter_mut().zip(buf.0.iter()) {
                    if bits == 17 {
                        unpack_z_17(&bytes(words)[..576], p);
                    } else {
                        unpack_z_19(&bytes(words)[..640], p);
                    }
                }
            }
        }

        #[target_feature(enable = $features)]
        pub(super) unsafe fn noise<const ETA: usize>(
            engine: Engine<W>,
            seed: &[u8; 64],
            s1: &mut [Poly],
            s2: &mut [Poly],
        ) {
            let mut state = State::new();
            let mut buf = Blocks([[[0; 17]; 2]; W]);
            let count = s1.len() + s2.len();
            let mut polys = s1.iter_mut().chain(s2.iter_mut()).enumerate();
            for start in (0..count).step_by(W) {
                let suffix =
                    core::array::from_fn(|lane| 0x1f_0000 | ((start + lane) as u16 as u64));
                squeeze(engine, &mut state, seed, suffix, &mut buf.0);
                for ((i, p), words) in polys.by_ref().take(W).zip(buf.0.iter()) {
                    if !unpack_eta::<ETA>(bytes(words), p) {
                        sample_eta::<ETA>(seed, i as u16, p);
                    }
                }
            }
        }
    };
}

fn bytes<const RATE: usize, const BLOCKS: usize>(words: &[[u64; RATE]; BLOCKS]) -> &[u8] {
    // SAFETY: the integers are contiguous and initialized.
    unsafe { core::slice::from_raw_parts(words.as_ptr().cast(), RATE * BLOCKS * 8) }
}

#[cfg(target_arch = "x86_64")]
mod avx2 {
    use super::*;
    use core::arch::x86_64::{__m256i as Word, *};
    #[inline(always)]
    unsafe fn transpose(words: [Word; 4], mut emit: impl FnMut(usize, Word)) {
        let a = _mm256_unpacklo_epi64(words[0], words[1]);
        let b = _mm256_unpackhi_epi64(words[0], words[1]);
        let c = _mm256_unpacklo_epi64(words[2], words[3]);
        let d = _mm256_unpackhi_epi64(words[2], words[3]);
        emit(0, _mm256_permute2x128_si256::<0x20>(a, c));
        emit(1, _mm256_permute2x128_si256::<0x20>(b, d));
        emit(2, _mm256_permute2x128_si256::<0x31>(a, c));
        emit(3, _mm256_permute2x128_si256::<0x31>(b, d));
    }

    backend!(4, "avx2");
}

#[cfg(target_arch = "x86_64")]
#[rustversion::since(1.89)]
mod wide {
    use super::*;
    use core::arch::x86_64::{__m512i as Word, *};
    #[inline(always)]
    unsafe fn transpose(a: [Word; 8], mut store: impl FnMut(usize, Word)) {
        for odd in 0..2 {
            let pair = |i: usize| {
                if odd == 0 {
                    _mm512_unpacklo_epi64(a[i], a[i + 1])
                } else {
                    _mm512_unpackhi_epi64(a[i], a[i + 1])
                }
            };
            let (p, q, r, t) = (pair(0), pair(2), pair(4), pair(6));
            let x = _mm512_shuffle_i64x2::<0x88>(p, q);
            let y = _mm512_shuffle_i64x2::<0x88>(r, t);
            store(odd, _mm512_shuffle_i64x2::<0x88>(x, y));
            store(odd + 4, _mm512_shuffle_i64x2::<0xdd>(x, y));
            let x = _mm512_shuffle_i64x2::<0xdd>(p, q);
            let y = _mm512_shuffle_i64x2::<0xdd>(r, t);
            store(odd + 2, _mm512_shuffle_i64x2::<0x88>(x, y));
            store(odd + 6, _mm512_shuffle_i64x2::<0xdd>(x, y));
        }
    }

    #[target_feature(enable = "avx2,avx512f")]
    unsafe fn decode(buf: &[u8], dst: &mut [i32]) -> usize {
        #[cfg(feature = "std")]
        let vbmi = std::is_x86_feature_detected!("avx512vbmi");
        #[cfg(not(feature = "std"))]
        let vbmi = cfg!(target_feature = "avx512vbmi");
        if vbmi {
            decode_triples(buf, dst)
        } else {
            super::decode(buf, dst)
        }
    }

    #[target_feature(enable = "avx512f,avx512vbmi")]
    unsafe fn decode_triples(buf: &[u8], dst: &mut [i32]) -> usize {
        let indices = const { crate::simd::vbmi::byte_offsets(24) };
        let index = _mm512_loadu_si512(indices.as_ptr().cast());
        let mut n = 0;
        let mut pos = 0;
        while pos + 64 <= buf.len() && n + 16 <= dst.len() {
            let bytes = _mm512_loadu_si512(buf.as_ptr().add(pos).cast());
            let v = _mm512_and_si512(
                _mm512_permutexvar_epi8(index, bytes),
                _mm512_set1_epi32(0x7f_ffff),
            );
            let keep = _mm512_cmplt_epi32_mask(v, _mm512_set1_epi32(crate::reduce::Q));
            // Branching is safe here because ExpandA output is public.
            if keep == u16::MAX {
                _mm512_storeu_epi32(dst.as_mut_ptr().add(n), v);
                n += 16;
            } else {
                _mm512_storeu_epi32(
                    dst.as_mut_ptr().add(n),
                    _mm512_maskz_compress_epi32(keep, v),
                );
                n += keep.count_ones() as usize;
            }
            pos += 48;
        }
        super::tail(&buf[pos..], dst, n)
    }

    // Compact in registers, because a lookup indexed by the rejected secret
    // nibbles would leak them. The spare vector allows a full store at n == 256.
    #[target_feature(enable = "avx2,avx512f")]
    unsafe fn unpack_eta<const ETA: usize>(buf: &[u8], p: &mut Poly) -> bool {
        struct Padded([i32; 256 + 16]);
        impl Drop for Padded {
            fn drop(&mut self) {
                self.0.as_mut_slice().zeroize();
            }
        }
        let mut packed = Padded([0; 256 + 16]);
        let mut n = 0usize;
        let bound = _mm512_set1_epi32(if ETA == 2 { 15 } else { 9 });
        let eta2 = _mm512_setr_epi32(2, 1, 0, -1, -2, 2, 1, 0, -1, -2, 2, 1, 0, -1, -2, 0);
        for chunk in buf.chunks_exact(8) {
            let x = _mm_loadl_epi64(chunk.as_ptr().cast());
            let pairs = _mm_unpacklo_epi8(x, _mm_srli_epi16::<4>(x));
            let t = _mm512_cvtepu8_epi32(_mm_and_si128(pairs, _mm_set1_epi8(15)));
            let valid = _mm512_cmplt_epi32_mask(t, bound);
            let values = if ETA == 2 {
                _mm512_permutexvar_epi32(t, eta2)
            } else {
                _mm512_sub_epi32(_mm512_set1_epi32(4), t)
            };
            let v = _mm512_maskz_compress_epi32(valid, values);
            // SAFETY: n <= 256, and packed has room for 272 elements.
            _mm512_storeu_epi32(packed.0.as_mut_ptr().add(n), v);
            n = (n + valid.count_ones() as usize).min(256);
        }
        p.coeffs.copy_from_slice(&packed.0[..256]);
        use subtle::ConstantTimeEq;
        bool::from((n as u32).ct_eq(&256))
    }

    backend!(8, "avx2,avx512f");
}

#[cfg(target_arch = "aarch64")]
mod neon {
    use super::*;
    backend!(2, "neon");
}

#[cfg(target_arch = "x86_64")]
#[rustversion::since(1.89)]
pub(super) fn has_wide() -> bool {
    #[cfg(feature = "std")]
    {
        std::is_x86_feature_detected!("avx512f")
    }
    #[cfg(not(feature = "std"))]
    {
        cfg!(target_feature = "avx512f")
    }
}

#[cfg(target_arch = "x86_64")]
#[rustversion::since(1.89)]
macro_rules! try_wide {
    ($name:ident $(::<$eta:ident>)? ($($arg:expr),+)) => {
        if let Some(engine) = Engine::<8>::detect() {
            unsafe {wide::$name $(::<$eta>)? (engine, $($arg),+)};
            return true;
        }
    }
}
#[cfg(target_arch = "x86_64")]
#[rustversion::before(1.89)]
macro_rules! try_wide {
    ($($args:tt)*) => {};
}

macro_rules! dispatch {
    ($name:ident $(::<$eta:ident>)? ($($arg:expr),+)) => {{
        // SAFETY: `Engine::<4>` and `Engine::<8>` prove AVX2 and AVX-512F, and
        // this module is only compiled for AArch64 targets with NEON.
        #[cfg(target_arch="x86_64")]
        if let Some(engine) = Engine::<4>::detect() {
            try_wide!($name $(::<$eta>)? ($($arg),+));
            unsafe {avx2::$name $(::<$eta>)? (engine, $($arg),+)};
            return true;
        }
        #[cfg(target_arch="aarch64")]
        if let Some(engine) = Engine::<2>::detect() {
            unsafe {neon::$name $(::<$eta>)? (engine, $($arg),+)};
            return true;
        }
        false
    }};
}

pub(crate) fn matrix<const K: usize, const L: usize>(
    rho: &[u8; 32],
    a: &mut MatrixRows<K, L>,
) -> bool {
    dispatch!(matrix(rho, a))
}

// Two consecutive attempts fill eight lanes for L=4, or three
// four-lane batches for L=5. All other widths already fill their
// batches or require just as many permutations when paired.
#[cfg(target_arch = "x86_64")]
pub(crate) fn pair_masks(len: usize) -> bool {
    if !super::has_avx2() {
        return false;
    }
    pair_for_width(len)
}

#[cfg(target_arch = "x86_64")]
#[rustversion::since(1.89)]
fn pair_for_width(len: usize) -> bool {
    if has_wide() {
        len == 4
    } else {
        len == 5
    }
}

#[cfg(target_arch = "x86_64")]
#[rustversion::before(1.89)]
fn pair_for_width(len: usize) -> bool {
    len == 5
}

pub(crate) fn masks(seed: &[u8; 64], base: u16, bits: u32, polys: &mut [Poly]) -> bool {
    dispatch!(masks(seed, base, bits, polys))
}
pub(crate) fn noise<const ETA: usize>(seed: &[u8; 64], s1: &mut [Poly], s2: &mut [Poly]) -> bool {
    dispatch!(noise::<ETA>(seed, s1, s2))
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn decode(buf: &[u8], dst: &mut [i32]) -> usize {
    use core::arch::x86_64::*;
    let idx = _mm_setr_epi8(0, 1, 2, -1, 3, 4, 5, -1, 6, 7, 8, -1, 9, 10, 11, -1);
    let mask = _mm256_broadcastsi128_si256(idx);
    let mut n = 0;
    let mut i = 0;
    // The 16-byte load at i + 12 reads four bytes past the 24 it uses.
    while i + 28 <= buf.len() && n + 8 <= dst.len() {
        let lo = _mm_loadu_si128(buf.as_ptr().add(i).cast());
        let hi = _mm_loadu_si128(buf.as_ptr().add(i + 12).cast());
        let x = _mm256_and_si256(
            _mm256_shuffle_epi8(_mm256_set_m128i(hi, lo), mask),
            _mm256_set1_epi32(0x7f_ffff),
        );
        let reject = _mm256_cmpgt_epi32(x, _mm256_set1_epi32(crate::reduce::Q - 1));
        let bits = _mm256_movemask_ps(_mm256_castsi256_ps(reject)) as usize;
        if bits == 0 {
            _mm256_storeu_si256(dst.as_mut_ptr().add(n).cast(), x);
            n += 8;
        } else {
            // The shuffle index depends only on public ExpandA bytes.
            let order = _mm256_cvtepu8_epi32(_mm_loadl_epi64(ORDER[bits].as_ptr().cast()));
            let packed = _mm256_permutevar8x32_epi32(x, order);
            _mm256_storeu_si256(dst.as_mut_ptr().add(n).cast(), packed);
            n += 8 - bits.count_ones() as usize;
        }
        i += 24;
    }
    tail(&buf[i..], dst, n)
}

#[cfg(target_arch = "x86_64")]
const ORDER: [[u8; 8]; 256] = {
    let mut table = [[0; 8]; 256];
    let mut mask = 0;
    while mask < 256 {
        let mut n = 0;
        let mut i = 0;
        while i < 8 {
            if mask & (1 << i) == 0 {
                table[mask][n] = i as u8;
                n += 1;
            }
            i += 1;
        }
        mask += 1;
    }
    table
};

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn decode(buf: &[u8], dst: &mut [i32]) -> usize {
    use core::arch::aarch64::*;
    let idx = vld1q_u8([0, 1, 2, 255, 3, 4, 5, 255, 6, 7, 8, 255, 9, 10, 11, 255].as_ptr());
    let mut n = 0;
    let mut pos = 0;
    while pos + 16 <= buf.len() && n + 4 <= dst.len() {
        let v = vld1q_u8(buf.as_ptr().add(pos));
        let x = vandq_s32(
            vreinterpretq_s32_u8(vqtbl1q_u8(v, idx)),
            vdupq_n_s32(0x7f_ffff),
        );
        if vmaxvq_s32(x) < crate::reduce::Q {
            vst1q_s32(dst.as_mut_ptr().add(n), x);
            n += 4;
        } else {
            n = tail(&buf[pos..pos + 12], dst, n);
        }
        pos += 12;
    }
    tail(&buf[pos..], dst, n)
}

fn tail(buf: &[u8], dst: &mut [i32], mut n: usize) -> usize {
    for b in buf.chunks_exact(3) {
        if n == dst.len() {
            break;
        }
        let x = i32::from_le_bytes([b[0], b[1], b[2] & 127, 0]);
        if x < crate::reduce::Q {
            dst[n] = x;
            n += 1;
        }
    }
    n
}

fn unpack_eta<const ETA: usize>(buf: &[u8], p: &mut Poly) -> bool {
    let mut n = 0;
    for &b in buf {
        for t in [b & 15, b >> 4] {
            let t = i32::from(t);
            let (bound, value) = if ETA == 2 {
                (15, 2 - (t - (205 * t >> 10) * 5))
            } else {
                (9, 4 - t)
            };
            p.coeffs[n] = value;
            n += ((t - bound) as u32 >> 31) as usize;
            if n == 256 {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sample::sample_mask;

    fn check<const K: usize, const L: usize, const ETA: usize>(bits: u32, force_four_lanes: bool) {
        #[cfg(target_arch = "x86_64")]
        let Some(engine) = Engine::<4>::detect() else {
            return;
        };
        #[cfg(target_arch = "aarch64")]
        assert!(!force_four_lanes);
        let rho = core::array::from_fn(|i| (i * 7) as u8);
        use crate::polyvec::Matrix;
        let mut a = Matrix::<K, L>::zero();
        assert!(matrix(&rho, &mut a.rows));
        #[cfg(target_arch = "x86_64")]
        if force_four_lanes {
            a = Matrix::zero();
            unsafe { avx2::matrix(engine, &rho, &mut a.rows) };
        }
        for i in 0..K {
            for j in 0..L {
                let expected = sample_ntt(&mut Shake128Xof::new(&rho, i as u8, j as u8));
                assert_eq!(a.rows[i].polys[j].coeffs, expected.coeffs);
            }
        }
        let mut x: [Poly; L] = core::array::from_fn(|_| Poly::zero());
        let mut y: [Poly; K] = core::array::from_fn(|_| Poly::zero());
        // For ETA=4, nonce 7 accepts only 249 nibbles from the first
        // two blocks. This exercises the fallback in the second vector.
        let mut short_seed = [0u8; 64];
        short_seed[..4].copy_from_slice(&25_145u32.to_le_bytes());
        for seed in [
            short_seed,
            [0; 64],
            core::array::from_fn(|i| i as u8),
            [255; 64],
        ] {
            if force_four_lanes {
                #[cfg(target_arch = "x86_64")]
                unsafe {
                    avx2::noise::<ETA>(engine, &seed, &mut x, &mut y);
                }
            } else {
                assert!(noise::<ETA>(&seed, &mut x, &mut y));
            }
            for (nonce, p) in x.iter().chain(&y).enumerate() {
                let mut expected = Poly::zero();
                sample_eta::<ETA>(&seed, nonce as u16, &mut expected);
                assert_eq!(p.coeffs, expected.coeffs);
            }
            for base in [0, 254, u16::MAX - (L - 1) as u16] {
                if force_four_lanes {
                    #[cfg(target_arch = "x86_64")]
                    unsafe {
                        avx2::masks(engine, &seed, base, bits, &mut x);
                    }
                } else {
                    assert!(masks(&seed, base, bits, &mut x));
                }
                for (lane, p) in x.iter().enumerate() {
                    let mut expected = Poly::zero();
                    sample_mask(&seed, base + lane as u16, bits, &mut expected);
                    assert_eq!(p.coeffs, expected.coeffs);
                }
            }
        }
    }

    #[test]
    fn batches_match_scalar_including_partial_vectors() {
        check::<4, 4, 2>(17, false);
        check::<6, 5, 4>(19, false);
        check::<8, 7, 2>(19, false);
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn four_lane_batches_match_scalar_even_on_wide_hosts() {
        check::<4, 4, 2>(17, true);
        check::<6, 5, 4>(19, true);
        check::<8, 7, 2>(19, true);
    }

    #[test]
    fn public_compaction_matches_scalar_for_all_masks_and_short_inputs() {
        #[cfg(target_arch = "x86_64")]
        if !crate::simd::has_avx2() {
            return;
        }
        for mask in 0..256 {
            let mut buf = [0u8; 840];
            for (i, bytes) in buf.chunks_exact_mut(3).enumerate() {
                let x = if i < 8 && mask & (1 << i) != 0 {
                    crate::reduce::Q
                } else {
                    (i as i32) | 0x80_0000
                };
                bytes.copy_from_slice(&x.to_le_bytes()[..3]);
            }
            for len in [0, 15, 24, 27, 28, 767, 768, 840] {
                let mut expected = [0; 256];
                let mut actual = [0; 256];
                let n = tail(&buf[..len], &mut expected, 0);
                assert_eq!(unsafe { decode(&buf[..len], &mut actual) }, n);
                assert_eq!(&actual[..n], &expected[..n]);
            }
        }
    }

    #[test]
    fn short_noise_stream_requests_scalar_continuation() {
        let mut poly = Poly::zero();
        assert!(!unpack_eta::<2>(&[255; 272], &mut poly));
        assert!(!unpack_eta::<4>(&[153; 272], &mut poly));
    }
}
