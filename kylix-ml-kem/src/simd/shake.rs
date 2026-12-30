use crate::hash::{Xof, XOF_BLOCK_BYTES};
use crate::params::common::N;
use crate::poly::Poly;
use crate::sample::sample_block;
use core::ops::{Deref, DerefMut};
use kylix_core::lanes::{Engine, State as Lanes};
use zeroize::Zeroizing;

#[cfg(target_arch = "aarch64")]
use core::arch::aarch64::{uint64x2_t as Word, veorq_u64 as xor, *};
#[cfg(target_arch = "x86_64")]
use core::arch::x86_64::{__m256i as Word, _mm256_xor_si256 as xor, *};

const WIDTH: usize = core::mem::size_of::<Word>() / 8;
type State = [Word; 25];

struct Sponges<const L: usize> {
    state: Lanes<L>,
    engine: Engine<L>,
}

impl<const L: usize> Sponges<L> {
    #[inline(always)]
    fn new() -> Self {
        let Some(engine) = Engine::detect() else {
            unreachable!("dispatch checked the CPU features of this width")
        };
        Self {
            state: Lanes::new(),
            engine,
        }
    }

    #[inline(always)]
    fn permute(&mut self) {
        self.engine.permute(&mut self.state);
    }
}

macro_rules! view {
    ($lanes:literal, $vector:ty) => {
        const _: () = assert!(
            size_of::<$vector>() == size_of::<[u64; $lanes]>()
                && align_of::<$vector>() <= align_of::<Lanes<$lanes>>()
                && core::mem::offset_of!(Lanes<$lanes>, words) == 0
        );

        impl Deref for Sponges<$lanes> {
            type Target = [$vector; 25];

            #[inline(always)]
            fn deref(&self) -> &[$vector; 25] {
                let words: &[[u64; $lanes]; 25] = &self.state.words;
                // SAFETY: integer vectors accept any bit pattern, and the assertion
                // above covers their size and alignment.
                unsafe { &*words.as_ptr().cast() }
            }
        }

        impl DerefMut for Sponges<$lanes> {
            #[inline(always)]
            fn deref_mut(&mut self) -> &mut [$vector; 25] {
                let words: &mut [[u64; $lanes]; 25] = &mut self.state.words;
                // SAFETY: as in `deref`.
                unsafe { &mut *words.as_mut_ptr().cast() }
            }
        }
    };
}

#[cfg(target_arch = "aarch64")]
view!(2, uint64x2_t);
#[cfg(target_arch = "x86_64")]
view!(4, __m256i);
#[cfg(target_arch = "x86_64")]
#[rustversion::since(1.89)]
view!(8, __m512i);

#[inline(always)]
unsafe fn pack(words: [u64; WIDTH]) -> Word {
    core::mem::transmute(words)
}

#[inline(always)]
unsafe fn unpack(word: Word) -> [u64; WIDTH] {
    core::mem::transmute(word)
}

#[cfg(target_arch = "x86_64")]
pub(super) mod wide;

#[cfg(target_arch = "x86_64")]
pub(super) mod single;

#[cfg(target_arch = "x86_64")]
pub(super) mod bulk;

#[cfg(target_arch = "x86_64")]
#[inline]
fn has_vl() -> bool {
    Engine::<4>::detect().is_some_and(Engine::is_extended)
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

// Indexes a table with the block, so the block must be public.
#[cfg_attr(target_arch = "x86_64", target_feature(enable = "avx2"))]
#[cfg_attr(target_arch = "aarch64", target_feature(enable = "neon"))]
unsafe fn reject(block: &[u8; XOF_BLOCK_BYTES], poly: &mut Poly, n: &mut usize) {
    if cfg!(target_endian = "big") {
        sample_block(block, poly, n);
        return;
    }
    const PAIRS: [u8; 16] = [0, 1, 1, 2, 3, 4, 4, 5, 6, 7, 7, 8, 9, 10, 10, 11];
    let mut pos = 0;
    #[cfg(target_arch = "x86_64")]
    while pos + 24 <= block.len() && *n <= N - 16 {
        let x = super::avx2::unpack_12(block.as_ptr().add(pos));
        let valid = _mm256_cmpgt_epi16(_mm256_set1_epi16(crate::params::common::Q as i16), x);
        let lo = _mm256_castsi256_si128(valid);
        let hi = _mm256_extracti128_si256::<1>(valid);
        let bits = _mm_movemask_epi8(_mm_packs_epi16(lo, hi)) as usize;
        let first = bits & 255;
        let second = bits >> 8;
        let order = _mm256_set_m128i(
            _mm_loadu_si128(PACK[second].as_ptr().cast()),
            _mm_loadu_si128(PACK[first].as_ptr().cast()),
        );
        let packed = _mm256_shuffle_epi8(x, order);
        _mm_storeu_si128(
            poly.coeffs.as_mut_ptr().add(*n).cast(),
            _mm256_castsi256_si128(packed),
        );
        *n += first.count_ones() as usize;
        _mm_storeu_si128(
            poly.coeffs.as_mut_ptr().add(*n).cast(),
            _mm256_extracti128_si256::<1>(packed),
        );
        *n += second.count_ones() as usize;
        pos += 24;
    }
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

#[cfg_attr(target_arch = "x86_64", target_feature(enable = "avx2"))]
#[cfg_attr(target_arch = "aarch64", target_feature(enable = "neon"))]
pub(super) unsafe fn matrix<const K: usize>(
    rho: &[u8; 32],
    transpose: bool,
    out: &mut [[Poly; K]; K],
) {
    #[cfg(target_arch = "x86_64")]
    let mut base = wide::matrix_batches(rho, transpose, out);
    #[cfg(target_arch = "aarch64")]
    let mut base = 0;
    #[cfg(target_arch = "x86_64")]
    let packed = if K == 2 {
        wide::packed_rejection()
    } else {
        None
    };
    #[cfg(target_arch = "x86_64")]
    if !has_vl() {
        bulk::matrix::<K>(rho, transpose, 0, out.as_flattened_mut());
        base = (K * K / WIDTH) * WIDTH;
    }
    while base + WIDTH <= K * K {
        let mut state = Sponges::<WIDTH>::new();
        absorb_seed(&mut state, rho);
        state[4] = pack(core::array::from_fn(|i| {
            let row = ((base + i) / K) as u8;
            let col = ((base + i) % K) as u8;
            let suffix = if transpose { [row, col] } else { [col, row] };
            0x1f0000 | u64::from(u16::from_le_bytes(suffix))
        }));
        state[20] = pack([1 << 63; WIDTH]);
        let mut counts = [0; WIDTH];
        while counts.iter().any(|&n| n < N) {
            state.permute();
            for (i, n) in counts.iter_mut().enumerate() {
                if *n == N {
                    continue;
                }
                let mut block = [0; XOF_BLOCK_BYTES];
                for (dst, &word) in block.chunks_exact_mut(8).zip(state.iter()) {
                    dst.copy_from_slice(&unpack(word)[i].to_le_bytes());
                }
                let poly = &mut out[(base + i) / K][(base + i) % K];
                #[cfg(target_arch = "x86_64")]
                if let Some(reject_packed) = packed {
                    reject_packed(&block, poly, n);
                    continue;
                }
                reject(&block, poly, n);
            }
        }
        base += WIDTH;
    }
    for idx in base..K * K {
        let (r, c) = (idx / K, idx % K);
        let (i, j) = if transpose { (c, r) } else { (r, c) };
        #[cfg(target_arch = "x86_64")]
        if single::sample(rho, i as u8, j as u8, &mut out[r][c]) {
            continue;
        }
        let mut xof = Xof::new(rho, i as u8, j as u8);
        let mut block = [0; XOF_BLOCK_BYTES];
        let mut n = 0;
        while n < N {
            xof.squeeze(&mut block);
            reject(&block, &mut out[r][c], &mut n);
        }
    }
}

#[cfg(target_arch = "x86_64")]
pub(crate) mod mixed;

#[inline(always)]
unsafe fn pair_words(a: u64, b: u64) -> Word {
    #[cfg(target_arch = "aarch64")]
    return vcombine_u64(vcreate_u64(a), vcreate_u64(b));
    #[cfg(target_arch = "x86_64")]
    return _mm256_setr_epi64x(a as i64, b as i64, 0, 0);
}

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
    if ek.len() < RATE
        || ek.len() % 8 != 0
        || c.len() % 8 != 0
        || ek.len() / RATE != (z.len() + c.len()) / RATE
    {
        crate::hash::hash_j(z, c, j);
        *h = crate::hash::hash_h(ek);
        return;
    }

    let mut state = Sponges::<WIDTH>::new();
    let mut keys = ek[RATE..].chunks_exact(RATE);
    let mut ciphertexts = c[RATE - z.len()..].chunks_exact(RATE);
    for (word, (a, b)) in state.iter_mut().zip(
        ek[..RATE]
            .chunks_exact(8)
            .zip(z.chunks_exact(8).chain(c.chunks_exact(8))),
    ) {
        *word = pair_words(read_word(a), read_word(b));
    }
    state.permute();
    for (key, ct) in keys.by_ref().zip(ciphertexts.by_ref()) {
        for (word, (a, b)) in state
            .iter_mut()
            .zip(key.chunks_exact(8).zip(ct.chunks_exact(8)))
        {
            *word = xor(*word, pair_words(read_word(a), read_word(b)));
        }
        state.permute();
    }

    let mut key = keys
        .remainder()
        .chunks_exact(8)
        .map(read_word)
        .chain([0x06]);
    let mut rejection = ciphertexts
        .remainder()
        .chunks_exact(8)
        .map(read_word)
        .chain([0x1f]);
    for word in &mut state[..RATE_WORDS] {
        let pair = pair_words(
            key.next().unwrap_or_default(),
            rejection.next().unwrap_or_default(),
        );
        *word = xor(*word, pair);
    }
    state[RATE_WORDS - 1] = xor(state[RATE_WORDS - 1], pack([1 << 63; WIDTH]));
    state.permute();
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

fn noise_bytes(storage: &mut [Word]) -> &mut [u8] {
    let len = core::mem::size_of_val(storage);
    // SAFETY: integer vectors have no padding and accept any bit pattern.
    unsafe { core::slice::from_raw_parts_mut(storage.as_mut_ptr().cast(), len) }
}

#[cfg_attr(target_arch = "x86_64", target_feature(enable = "avx2"))]
#[cfg_attr(target_arch = "aarch64", target_feature(enable = "neon"))]
pub(super) unsafe fn noise_512(
    seed: &[u8; 32],
    first: &mut [Poly],
    second: &mut [Poly],
    last: Option<&mut Poly>,
) {
    debug_assert_eq!((first.len(), second.len()), (2, 2));
    let encrypt = last.is_some();
    let mut outputs = first.iter_mut().chain(second);
    // Keep the buffer in vector words so Zeroizing wipes a full word per store.
    let mut storage = Zeroizing::new([pack([0; WIDTH]); 24]);
    let bytes = noise_bytes(&mut storage[..]);
    for base in (0..4).step_by(WIDTH) {
        let mut state = Sponges::<WIDTH>::new();
        absorb_seed(&mut state, seed);
        state[4] = pack(core::array::from_fn(|i| 0x1f00 | (base + i) as u64));
        state[16] = pack([1 << 63; WIDTH]);
        state.permute();
        for (lane, buf) in bytes.chunks_exact_mut(192).enumerate() {
            for (dst, &word) in buf[..136].chunks_exact_mut(8).zip(state.iter()) {
                dst.copy_from_slice(&unpack(word)[lane].to_le_bytes());
            }
        }

        // Eta 3 needs a second block, but in encryption only for nonces 0 and 1.
        if !encrypt || base == 0 {
            #[cfg(target_arch = "x86_64")]
            if encrypt {
                // The finished third lane computes nonce 4 in the same permutation.
                for (i, word) in state.iter_mut().enumerate() {
                    let x = match i {
                        0..=3 => read_word(&seed[8 * i..8 * i + 8]),
                        4 => 0x1f04,
                        16 => 1 << 63,
                        _ => 0,
                    };
                    *word = _mm256_blend_epi32::<0xf0>(*word, _mm256_set1_epi64x(x as i64));
                }
            }
            state.permute();
            let count = if encrypt { 2 } else { WIDTH };
            for (lane, buf) in bytes.chunks_exact_mut(192).take(count).enumerate() {
                for (dst, &word) in buf[136..].chunks_exact_mut(8).zip(state.iter()) {
                    dst.copy_from_slice(&unpack(word)[lane].to_le_bytes());
                }
            }
        }
        for (lane, (buf, dst)) in bytes.chunks_exact(192).zip(&mut outputs).enumerate() {
            if encrypt && base + lane >= 2 {
                decode_eta2(&buf[..128], dst);
            } else {
                #[cfg(target_arch = "x86_64")]
                super::avx2::cbd3(buf, &mut dst.coeffs);
                #[cfg(target_arch = "aarch64")]
                super::neon::cbd3(buf, &mut dst.coeffs);
            }
        }
        #[cfg(target_arch = "x86_64")]
        if encrypt {
            for (chunk, &word) in bytes[..128].chunks_exact_mut(8).zip(state.iter()) {
                chunk.copy_from_slice(&unpack(word)[2].to_le_bytes());
            }
        }
    }
    if let Some(dst) = last {
        #[cfg(target_arch = "aarch64")]
        crate::hash::prf(seed, 4, &mut bytes[..128]);
        decode_eta2(&bytes[..128], dst);
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn decode_eta2(bytes: &[u8], dst: &mut Poly) {
    for (chunk, coeffs) in bytes.chunks_exact(32).zip(dst.coeffs.chunks_exact_mut(64)) {
        mixed::cbd2(_mm256_loadu_si256(chunk.as_ptr().cast()), coeffs);
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn decode_eta2(bytes: &[u8], dst: &mut Poly) {
    // Each nibble maps to popcount(low two bits) - popcount(high two bits). TBL
    // selects within a register, so no address depends on the secret nibble.
    let values: [i8; 16] = [0, 1, 1, 2, -1, 0, 0, 1, -1, 0, 0, 1, -2, -1, -1, 0];
    let table = vld1q_s8(values.as_ptr());
    for (chunk, coeffs) in bytes.chunks_exact(16).zip(dst.coeffs.chunks_exact_mut(32)) {
        let input = vld1q_u8(chunk.as_ptr());
        let even = vqtbl1q_s8(table, vandq_u8(input, vdupq_n_u8(15)));
        let odd = vqtbl1q_s8(table, vshrq_n_u8::<4>(input));
        let out = coeffs.as_mut_ptr();
        vst2q_s16(
            out,
            int16x8x2_t(vmovl_s8(vget_low_s8(even)), vmovl_s8(vget_low_s8(odd))),
        );
        vst2q_s16(
            out.add(16),
            int16x8x2_t(vmovl_high_s8(even), vmovl_high_s8(odd)),
        );
    }
}

#[cfg(target_arch = "x86_64")]
#[rustversion::since(1.89)]
#[target_feature(enable = "avx2")]
unsafe fn noise_tail(seed: &[u8; 32], dst: &mut Poly) {
    let mut state = Sponges::<WIDTH>::new();
    absorb_seed(&mut state, seed);
    state[4] = _mm256_set1_epi64x(0x1f08);
    state[16] = _mm256_set1_epi64x(i64::MIN);
    state.permute();
    for (words, coeffs) in state[..16]
        .chunks_exact(4)
        .zip(dst.coeffs.chunks_exact_mut(64))
    {
        let lo = _mm256_unpacklo_epi64(words[0], words[1]);
        let hi = _mm256_unpacklo_epi64(words[2], words[3]);
        mixed::cbd2(_mm256_permute2x128_si256::<0x20>(lo, hi), coeffs);
    }
}

#[cfg_attr(target_arch = "x86_64", target_feature(enable = "avx2"))]
#[cfg_attr(target_arch = "aarch64", target_feature(enable = "neon"))]
pub(super) unsafe fn noise(
    seed: &[u8; 32],
    first: &mut [Poly],
    second: &mut [Poly],
    last: Option<&mut Poly>,
) {
    #[cfg(target_arch = "x86_64")]
    let last = {
        let mut last = last;
        if wide::try_noise(seed, first, second, last.as_deref_mut()) {
            return;
        }
        last
    };
    let mut polys = first.iter_mut().chain(second).chain(last);
    let mut storage = Zeroizing::new([pack([0; WIDTH]); 16 / WIDTH]);
    let buf = noise_bytes(&mut storage[..]);
    let mut base = 0;
    while let Some(poly) = polys.next() {
        let mut state = Sponges::<WIDTH>::new();
        absorb_seed(&mut state, seed);
        state[4] = pack(core::array::from_fn(|i| {
            0x1f00 | u64::from((base + i) as u8)
        }));
        state[16] = pack([1 << 63; WIDTH]);
        state.permute();
        #[cfg(target_arch = "x86_64")]
        if !has_vl() {
            bulk::noise(
                &state,
                [Some(poly), polys.next(), polys.next(), polys.next()],
            );
            base += WIDTH;
            continue;
        }
        for (i, dst) in core::iter::once(poly)
            .chain(polys.by_ref().take(WIDTH - 1))
            .enumerate()
        {
            for (chunk, &word) in buf.chunks_exact_mut(8).zip(state.iter()) {
                chunk.copy_from_slice(&unpack(word)[i].to_le_bytes());
            }
            decode_eta2(buf, dst);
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
            for (i, b) in block[..24].chunks_exact_mut(3).enumerate() {
                let value = |j: usize| {
                    if (mask | ((255 - mask) << 8)) & (1 << j) == 0 {
                        3329u32
                    } else {
                        3328 - j as u32
                    }
                };
                b.copy_from_slice(&(value(2 * i) | (value(2 * i + 1) << 12)).to_le_bytes()[..3]);
            }
            for start in [0, N - 17, N - 16, N - 15, N - 9, N - 8, N - 7, N - 2, N - 1] {
                let mut expected = Poly::new();
                let mut got = Poly::new();
                let mut n = start;
                let mut count = start;
                sample_block(&block, &mut expected, &mut n);
                unsafe {
                    reject(&block, &mut got, &mut count);
                }
                assert_eq!(count, n);
                assert_eq!(&got.coeffs[..n], &expected.coeffs[..n]);
            }
        }
    }
}
