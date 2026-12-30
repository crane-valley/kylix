//! Fixed-input SHAKE batches for ExpandA, ExpandS and ExpandMask.
//! Each vector contains the same Keccak word from independent nonce streams.

// Keep each round inside the target-feature entry point.
#![allow(clippy::inline_always)]

use crate::hash::Shake128Xof;
use crate::packing::{unpack_z_17, unpack_z_19};
use crate::poly::Poly;
use crate::polyvec::MatrixRows;
use crate::sample::{sample_eta, sample_ntt};
use zeroize::{Zeroize, Zeroizing};

// Wipe the contiguous output in one pass. Array Zeroize would emit a
// separate volatile store and fence for every u64 on every signing attempt.
struct Blocks<const W: usize, const COUNT: usize>([[[u64; 17]; COUNT]; W]);

impl<const W: usize, const COUNT: usize> Drop for Blocks<W, COUNT> {
    fn drop(&mut self) {
        self.0.as_flattened_mut().as_flattened_mut().zeroize();
    }
}

pub(super) const RC: [u64; 24] = [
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

// FIPS 202: inverse pi source positions and their rho offsets. Producing
// one row at a time also fits the 16-register AVX2 register file.
#[cfg(not(all(target_arch = "aarch64", target_feature = "sha3")))]
macro_rules! rho {
    ($v:expr,$d:expr,$n:literal) => {
        rot!(xor($v, $d), $n)
    };
}
#[cfg(all(target_arch = "aarch64", target_feature = "sha3"))]
macro_rules! rho {
    ($v:expr,$d:expr,$n:literal) => {
        vxarq_u64::<{ (64 - $n) % 64 }>($v, $d)
    };
}
macro_rules! row {
    ($a:ident, $b:ident, $d:ident, $base:literal, $($src:literal => $shift:literal),+) => {{
        let r = [$(rho!($a[$src], $d[$src%5], $shift)),+];
        for i in 0..5 {
            $b[$base+i] = chi(r[i], r[(i+1)%5], r[(i+2)%5]);
        }
    }};
}

macro_rules! backend {
    ($width:literal, $features:literal) => {
        const W: usize = $width;
        type State = [Word; 25];

        #[inline(always)]
        unsafe fn splat(x: u64) -> Word {
            core::mem::transmute::<[u64; W], Word>([x; W])
        }

        #[inline(always)]
        unsafe fn round(a: &State, b: &mut State, rc: u64) {
            let mut c = [a[0]; 5];
            for i in 0..5 {
                c[i] = xor(xor(a[i], a[i+5]), xor(xor(a[i+10],a[i+15]),a[i+20]));
            }
            let mut d = [a[0]; 5];
            for i in 0..5 {
                #[cfg(all(target_arch="aarch64",target_feature="sha3"))]
                { d[i] = vrax1q_u64(c[(i+4)%5],c[(i+1)%5]); }
                #[cfg(not(all(target_arch="aarch64",target_feature="sha3")))]
                { d[i] = xor(c[(i+4)%5], rot!(c[(i+1)%5], 1)); }
            }
            row!(a,b,d,0, 0=>0, 6=>44, 12=>43, 18=>21, 24=>14);
            row!(a,b,d,5, 3=>28, 9=>20, 10=>3, 16=>45, 22=>61);
            row!(a,b,d,10, 1=>1, 7=>6, 13=>25, 19=>8, 20=>18);
            row!(a,b,d,15, 4=>27, 5=>36, 11=>10, 17=>15, 23=>56);
            row!(a,b,d,20, 2=>62, 8=>55, 14=>39, 15=>41, 21=>2);
            b[0] = xor(b[0], splat(rc));
        }

        #[inline(always)]
        unsafe fn permute(a: &mut State, b: &mut State) {
            for rc in RC.chunks_exact(2) {
                round(a, b, rc[0]);
                round(b, a, rc[1]);
            }
        }

        // RATE is expressed in u64 words. Both input formats fit in one block.
        // The output is lane-major so the scalar unpackers see ordinary byte strings.
        #[target_feature(enable = $features)]
        unsafe fn squeeze<const RATE: usize, const BLOCKS: usize>(
            seed: &[u8], suffix: [u64; W], out: &mut [[[u64; RATE]; BLOCKS]; W],
        ) {
            let mut a = Zeroizing::new([splat(0); 25]);
            let mut b = Zeroizing::new([splat(0); 25]);
            for (i, v) in seed.chunks_exact(8).enumerate() {
                a[i] = splat(u64::from_le_bytes(core::array::from_fn(|j| v[j])));
            }
            a[seed.len()/8] = core::mem::transmute::<[u64; W], Word>(suffix);
            a[RATE-1] = splat(1 << 63);
            for block in 0..BLOCKS {
                permute(&mut a, &mut b);
                // Transpose full vector groups before extracting the rate tail.
                #[cfg(target_arch="x86_64")]
                let first = {
                    let end=RATE/W*W;
                    for pos in (0..end).step_by(W) {
                        transpose(&a[pos..pos+W], |lane,word| {
                            // SAFETY: the entire group fits within this lane's rate.
                            out[lane][block][pos..].as_mut_ptr().cast::<Word>().write_unaligned(word);
                        });
                    }
                    end
                };
                #[cfg(target_arch="aarch64")]
                let first = 0;
                for j in first..RATE {
                    let w = core::mem::transmute::<Word, [u64; W]>(a[j]);
                    for lane in 0..W {
                        out[lane][block][j] = w[lane];
                    }
                }
            }
        }

        #[target_feature(enable = $features)]
        pub(super) unsafe fn matrix<const K:usize,const L:usize>(rho:&[u8;32], a:&mut MatrixRows<K,L>) {
            for start in (0..K*L).step_by(W) {
                let suffix = core::array::from_fn(|lane| {
                    let n = start+lane;
                    0x1f_0000 | ((n/L) as u8 as u64)<<8 | (n%L) as u8 as u64
                });
                let mut buf = [[[0;21];5];W];
                squeeze(rho,suffix,&mut buf);
                for (lane, words) in buf.iter().take((K*L-start).min(W)).enumerate() {
                    let (i,j) = ((start+lane)/L,(start+lane)%L);
                    let p = &mut a[i].polys[j];
                    if decode(bytes(words), &mut p.coeffs) != crate::poly::N {
                        // Five blocks give 280 candidates. Restart just this public
                        // stream if more than 24 were rejected.
                        *p = sample_ntt(&mut Shake128Xof::new(rho,i as u8,j as u8));
                    }
                }
            }
        }

        #[target_feature(enable = $features)]
        pub(super) unsafe fn masks(seed:&[u8;64], base:u16, bits:u32, polys:&mut [Poly]) {
            let mut buf = Blocks([[[0;17];5];W]);
            for (chunk,group) in polys.chunks_mut(W).enumerate() {
                let suffix = core::array::from_fn(|lane| {
                    0x1f_0000 | u64::from(base.wrapping_add((chunk*W+lane) as u16))
                });
                squeeze(seed,suffix,&mut buf.0);
                for (p,words) in group.iter_mut().zip(buf.0.iter()) {
                    if bits==17 { unpack_z_17(&bytes(words)[..576],p); }
                    else { unpack_z_19(&bytes(words)[..640],p); }
                }
            }
        }

        #[target_feature(enable = $features)]
        pub(super) unsafe fn noise<const ETA:usize>(seed:&[u8;64], s1:&mut [Poly], s2:&mut [Poly]) {
            let mut buf = Blocks([[[0;17];2];W]);
            let count = s1.len()+s2.len();
            let mut polys = s1.iter_mut().chain(s2.iter_mut()).enumerate();
            for start in (0..count).step_by(W) {
                let suffix = core::array::from_fn(|lane| 0x1f_0000 | ((start+lane) as u16 as u64));
                squeeze(seed,suffix,&mut buf.0);
                for ((i,p),words) in polys.by_ref().take(W).zip(buf.0.iter()) {
                    if !unpack_eta::<ETA>(bytes(words),p) {
                        sample_eta::<ETA>(seed,i as u16,p);
                    }
                }
            }
        }
    };
}

fn bytes<const RATE: usize, const BLOCKS: usize>(words: &[[u64; RATE]; BLOCKS]) -> &[u8] {
    // SAFETY: contiguous initialized integers, little-endian targets only.
    unsafe { core::slice::from_raw_parts(words.as_ptr().cast(), RATE * BLOCKS * 8) }
}

#[cfg(target_arch = "x86_64")]
mod avx2 {
    use super::*;
    use core::arch::x86_64::{__m256i as Word, _mm256_xor_si256 as xor, *};
    macro_rules! rot {
        ($v:expr,$n:literal) => {{
            let v = $v;
            _mm256_or_si256(
                _mm256_slli_epi64::<$n>(v),
                _mm256_srli_epi64::<{ 64 - $n }>(v),
            )
        }};
    }
    #[inline(always)]
    unsafe fn chi(a: Word, b: Word, c: Word) -> Word {
        xor(a, _mm256_andnot_si256(b, c))
    }
    #[inline(always)]
    unsafe fn transpose(words: &[Word], mut emit: impl FnMut(usize, Word)) {
        let a = _mm256_unpacklo_epi64(words[0], words[1]);
        let b = _mm256_unpackhi_epi64(words[0], words[1]);
        let c = _mm256_unpacklo_epi64(words[2], words[3]);
        let d = _mm256_unpackhi_epi64(words[2], words[3]);
        emit(0, _mm256_permute2x128_si256::<0x20>(a, c));
        emit(1, _mm256_permute2x128_si256::<0x20>(b, d));
        emit(2, _mm256_permute2x128_si256::<0x31>(a, c));
        emit(3, _mm256_permute2x128_si256::<0x31>(b, d));
    }

    // AVX-512VL provides 32 vector registers and native 64-bit rotates.
    // Broadcast one aligned SHAKE stream so the round can keep all words
    // in registers even for a single public key or challenge hash.
    #[rustversion::since(1.89)]
    #[target_feature(enable = "avx2,avx512f,avx512vl")]
    pub(super) unsafe fn first_block(first: &[u8], second: &[u8], out: &mut [u8]) {
        let mut a = Zeroizing::new([splat(0); 25]);
        let mut b = Zeroizing::new([splat(0); 25]);
        let mut pos = 0;
        for input in [first, second] {
            for src in input.chunks_exact(8) {
                let v = u64::from_le_bytes(core::array::from_fn(|i| src[i]));
                a[pos] = xor(a[pos], splat(v));
                pos += 1;
                if pos == 17 {
                    permute(&mut a, &mut b);
                    pos = 0;
                }
            }
        }
        a[pos] = xor(a[pos], splat(0x1f));
        a[16] = xor(a[16], splat(1 << 63));
        permute(&mut a, &mut b);
        for (dst, &v) in out.chunks_exact_mut(8).zip(a.iter()) {
            dst.copy_from_slice(&_mm256_extract_epi64::<0>(v).to_le_bytes());
        }
    }

    backend!(4, "avx2");
}

#[cfg(target_arch = "x86_64")]
#[rustversion::since(1.89)]
mod wide {
    use super::*;
    use core::arch::x86_64::{__m512i as Word, _mm512_xor_si512 as xor, *};
    macro_rules! rot {
        ($v:expr,$n:literal) => {
            _mm512_rol_epi64::<$n>($v)
        };
    }
    #[inline(always)]
    unsafe fn chi(a: Word, b: Word, c: Word) -> Word {
        _mm512_ternarylogic_epi64::<0xd2>(a, b, c)
    }
    // Transpose eight words from each of eight sponges at a time. The
    // first shuffle groups lanes modulo four, the second separates them.
    // SAFETY: inline only inside AVX-512F functions, with eight state words.
    #[inline(always)]
    unsafe fn transpose(a: &[__m512i], mut store: impl FnMut(usize, __m512i)) {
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

    // Expand 16 three-byte candidates with one byte permutation. The high
    // byte of each dword is discarded by the same mask as the sign bit.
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
            // A full group is overwhelmingly likely for public ExpandA.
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

    // The input contains exactly two SHAKE256 blocks. Compact in registers
    // without a lookup indexed by the rejected nibbles. The spare vector
    // allows a full store even after all 256 coefficients were accepted.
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
    use core::arch::aarch64::{uint64x2_t as Word, veorq_u64 as xor, *};
    #[cfg(not(target_feature = "sha3"))]
    macro_rules! rot {
        ($v:expr,$n:literal) => {{
            let v = $v;
            vsriq_n_u64::<{ 64 - $n }>(vshlq_n_u64::<$n>(v), v)
        }};
    }
    #[inline(always)]
    unsafe fn chi(a: Word, b: Word, c: Word) -> Word {
        #[cfg(target_feature = "sha3")]
        {
            vbcaxq_u64(a, c, b)
        }
        #[cfg(not(target_feature = "sha3"))]
        {
            xor(a, vbicq_u64(c, b))
        }
    }
    backend!(2, "neon");
}

#[cfg(target_arch = "x86_64")]
#[rustversion::since(1.89)]
pub(super) fn first_block_vl(first: &[u8], second: &[u8], out: &mut [u8]) -> bool {
    #[cfg(feature = "std")]
    let vl = std::is_x86_feature_detected!("avx512vl");
    #[cfg(not(feature = "std"))]
    let vl = cfg!(target_feature = "avx512vl");
    if !vl || !has_wide() || !super::has_avx2() {
        return false;
    }
    // SAFETY: all three target features checked above.
    unsafe {
        avx2::first_block(first, second, out);
    }
    true
}

#[cfg(target_arch = "x86_64")]
#[rustversion::before(1.89)]
pub(super) fn first_block_vl(_: &[u8], _: &[u8], _: &mut [u8]) -> bool {
    false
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
        if has_wide() {
            unsafe {wide::$name $(::<$eta>)? ($($arg),+)};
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
        // SAFETY: check each backend's target features before its first call.
        #[cfg(target_arch="x86_64")]
        if super::has_avx2() {
            try_wide!($name $(::<$eta>)? ($($arg),+));
            unsafe {avx2::$name $(::<$eta>)? ($($arg),+)};
            return true;
        }
        #[cfg(target_arch="aarch64")]
        unsafe {neon::$name $(::<$eta>)? ($($arg),+)};
        cfg!(target_arch="aarch64")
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

// Read eight little-endian triples at a time. Each 16-byte load
// needs four extra bytes, so finish the last partial group below.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn decode(buf: &[u8], dst: &mut [i32]) -> usize {
    use core::arch::x86_64::*;
    let idx = _mm_setr_epi8(0, 1, 2, -1, 3, 4, 5, -1, 6, 7, 8, -1, 9, 10, 11, -1);
    let mask = _mm256_broadcastsi128_si256(idx);
    let mut n = 0;
    let mut i = 0;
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

    fn check<const K: usize, const L: usize, const ETA: usize>(bits: u32, force_avx2: bool) {
        // Exercise the four-lane implementation even when dispatch selects eight lanes.
        #[cfg(target_arch = "x86_64")]
        if !crate::simd::has_avx2() {
            return;
        }
        #[cfg(target_arch = "aarch64")]
        assert!(!force_avx2);
        let rho = core::array::from_fn(|i| (i * 7) as u8);
        use crate::polyvec::Matrix;
        let mut a = Matrix::<K, L>::zero();
        assert!(matrix(&rho, &mut a.rows));
        #[cfg(target_arch = "x86_64")]
        if force_avx2 {
            a = Matrix::zero();
            // SAFETY: AVX2 was detected above.
            unsafe { avx2::matrix(&rho, &mut a.rows) };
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
            if force_avx2 {
                #[cfg(target_arch = "x86_64")]
                // SAFETY: AVX2 was detected above.
                unsafe {
                    avx2::noise::<ETA>(&seed, &mut x, &mut y);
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
                if force_avx2 {
                    #[cfg(target_arch = "x86_64")]
                    // SAFETY: AVX2 was detected above.
                    unsafe {
                        avx2::masks(&seed, base, bits, &mut x);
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
                // SAFETY: AVX2 checked above or NEON enabled by the module gate.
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
