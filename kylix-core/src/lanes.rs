//! Keccak-f\[1600\] on several independent states at once. Callers absorb, pad
//! and squeeze, because one batch can mix lanes of different hash functions.

#![allow(unsafe_code)]

use zeroize::{Zeroize, ZeroizeOnDrop};

/// `L` Keccak states, wiped on drop. Moving one leaves its old copy behind.
#[repr(C, align(64))]
pub struct State<const L: usize> {
    /// Word `i` (FIPS 202: lane `(i % 5, i / 5)`) of state `l` is `words[i][l]`.
    pub words: [[u64; L]; 25],
    scratch: [[u64; L]; 25],
}

impl<const L: usize> State<L> {
    /// Create `L` all-zero states.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            words: [[0; L]; 25],
            scratch: [[0; L]; 25],
        }
    }
}

impl<const L: usize> Default for State<L> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const L: usize> Drop for State<L> {
    fn drop(&mut self) {
        self.words.as_flattened_mut().zeroize();
        self.scratch.as_flattened_mut().zeroize();
    }
}

impl<const L: usize> ZeroizeOnDrop for State<L> {}

/// Proof that this CPU can permute `L` states in one vector: 8 with AVX-512F
/// (Rust 1.89 or newer), 4 with AVX2, 2 with the AArch64 SHA-3 extension.
#[derive(Clone, Copy, Debug)]
pub struct Engine<const L: usize> {
    _detected: (),
}

impl<const L: usize> Engine<L> {
    /// Query the CPU with `std`, or the enabled target features without it.
    #[inline]
    #[must_use]
    pub fn detect() -> Option<Self> {
        let supported = match L {
            #[cfg(all(feature = "simd", target_arch = "x86_64"))]
            8 => avx512::available(),
            #[cfg(all(feature = "simd", target_arch = "x86_64"))]
            4 => avx2::available(),
            #[cfg(all(feature = "simd", target_arch = "aarch64", target_feature = "neon"))]
            2 => neon::available(),
            _ => false,
        };
        supported.then_some(Self { _detected: () })
    }

    /// Apply Keccak-f\[1600\] to every state.
    #[inline]
    pub fn permute(self, state: &mut State<L>) {
        let words = state.words.as_mut_ptr();
        let scratch = state.scratch.as_mut_ptr();
        // SAFETY: `detect` is the only constructor, so the CPU has the features
        // of the backend selected by `L`. Each backend asserts with `fits` that
        // both exclusively borrowed arrays have the layout of its vectors.
        match L {
            #[cfg(all(feature = "simd", target_arch = "x86_64"))]
            8 => unsafe { avx512::permute(&mut *words.cast(), &mut *scratch.cast()) },
            #[cfg(all(feature = "simd", target_arch = "x86_64"))]
            4 => unsafe { avx2::permute(&mut *words.cast(), &mut *scratch.cast()) },
            #[cfg(all(feature = "simd", target_arch = "aarch64", target_feature = "neon"))]
            2 => unsafe { neon::permute(&mut *words.cast(), &mut *scratch.cast()) },
            _ => {
                let _ = (words, scratch);
                unreachable!("no engine has this width");
            }
        }
    }
}

#[allow(dead_code)]
const fn fits<V, const L: usize>() -> bool {
    size_of::<V>() == size_of::<[u64; L]>()
        && align_of::<State<L>>() % align_of::<V>() == 0
        && core::mem::offset_of!(State<L>, words) % align_of::<V>() == 0
        && core::mem::offset_of!(State<L>, scratch) % align_of::<V>() == 0
}

#[cfg(all(
    feature = "simd",
    any(
        target_arch = "x86_64",
        all(target_arch = "aarch64", target_feature = "neon")
    )
))]
mod rounds {
    const RC: [u64; 24] = [
        0x0000_0000_0000_0001,
        0x0000_0000_0000_8082,
        0x8000_0000_0000_808A,
        0x8000_0000_8000_8000,
        0x0000_0000_0000_808B,
        0x0000_0000_8000_0001,
        0x8000_0000_8000_8081,
        0x8000_0000_0000_8009,
        0x0000_0000_0000_008A,
        0x0000_0000_0000_0088,
        0x0000_0000_8000_8009,
        0x0000_0000_8000_000A,
        0x0000_0000_8000_808B,
        0x8000_0000_0000_008B,
        0x8000_0000_0000_8089,
        0x8000_0000_0000_8003,
        0x8000_0000_0000_8002,
        0x8000_0000_0000_0080,
        0x0000_0000_0000_800A,
        0x8000_0000_8000_000A,
        0x8000_0000_8000_8081,
        0x8000_0000_0000_8080,
        0x0000_0000_8000_0001,
        0x8000_0000_8000_8008,
    ];

    pub(super) trait Word: Copy {
        unsafe fn splat(x: u64) -> Self;
        unsafe fn xor(self, other: Self) -> Self;
        unsafe fn xor5(v: [Self; 5]) -> Self;
        unsafe fn xor_rol1(self, other: Self) -> Self;
        unsafe fn xor_then_rol<const LEFT: i32, const RIGHT: i32>(self, other: Self) -> Self;
        unsafe fn chi(self, b: Self, c: Self) -> Self;
    }

    // Theta, rho and pi are fused into each output row before chi. AVX2 has
    // only 16 registers for the 25 words, and this order needs few spills.
    #[inline(always)]
    unsafe fn round<W: Word>(a: &[W; 25], b: &mut [W; 25], rc: u64) {
        unsafe {
            let mut c = [a[0]; 5];
            for i in 0..5 {
                c[i] = W::xor5([a[i], a[i + 5], a[i + 10], a[i + 15], a[i + 20]]);
            }
            let mut d = c;
            for i in 0..5 {
                d[i] = c[(i + 4) % 5].xor_rol1(c[(i + 1) % 5]);
            }
            macro_rules! rho {
                ($src:literal, 0) => {
                    a[$src].xor(d[$src % 5])
                };
                ($src:literal, $n:tt) => {
                    a[$src].xor_then_rol::<$n, { 64 - $n }>(d[$src % 5])
                };
            }
            macro_rules! row {
                ($base:literal, $($src:literal => $n:tt),+) => {{
                    let r = [$(rho!($src, $n)),+];
                    for i in 0..5 {
                        b[$base + i] = r[i].chi(r[(i + 1) % 5], r[(i + 2) % 5]);
                    }
                }};
            }
            // FIPS 202: source of each output word under pi, and its rho offset.
            row!(0, 0 => 0, 6 => 44, 12 => 43, 18 => 21, 24 => 14);
            row!(5, 3 => 28, 9 => 20, 10 => 3, 16 => 45, 22 => 61);
            row!(10, 1 => 1, 7 => 6, 13 => 25, 19 => 8, 20 => 18);
            row!(15, 4 => 27, 5 => 36, 11 => 10, 17 => 15, 23 => 56);
            row!(20, 2 => 62, 8 => 55, 14 => 39, 15 => 41, 21 => 2);
            b[0] = b[0].xor(W::splat(rc));
        }
    }

    #[inline(always)]
    pub(super) unsafe fn permute<W: Word>(a: &mut [W; 25], b: &mut [W; 25]) {
        for rc in RC.chunks_exact(2) {
            unsafe {
                round(a, b, rc[0]);
                round(b, a, rc[1]);
            }
        }
    }
}

#[cfg(all(feature = "simd", target_arch = "x86_64"))]
mod avx2 {
    use super::rounds;
    use core::arch::x86_64::*;

    const _: () = assert!(super::fits::<__m256i, 4>());

    impl rounds::Word for __m256i {
        #[inline(always)]
        unsafe fn splat(x: u64) -> Self {
            unsafe { _mm256_set1_epi64x(x as i64) }
        }
        #[inline(always)]
        unsafe fn xor(self, other: Self) -> Self {
            unsafe { _mm256_xor_si256(self, other) }
        }
        #[inline(always)]
        unsafe fn xor5(v: [Self; 5]) -> Self {
            unsafe { v[0].xor(v[1]).xor(v[2].xor(v[3]).xor(v[4])) }
        }
        #[inline(always)]
        unsafe fn xor_rol1(self, other: Self) -> Self {
            unsafe {
                let double = _mm256_add_epi64(other, other);
                self.xor(_mm256_or_si256(double, _mm256_srli_epi64::<63>(other)))
            }
        }
        #[inline(always)]
        unsafe fn xor_then_rol<const LEFT: i32, const RIGHT: i32>(self, other: Self) -> Self {
            unsafe {
                let v = self.xor(other);
                _mm256_or_si256(_mm256_slli_epi64::<LEFT>(v), _mm256_srli_epi64::<RIGHT>(v))
            }
        }
        #[inline(always)]
        unsafe fn chi(self, b: Self, c: Self) -> Self {
            unsafe { self.xor(_mm256_andnot_si256(b, c)) }
        }
    }

    #[inline]
    pub(super) fn available() -> bool {
        #[cfg(feature = "std")]
        {
            std::arch::is_x86_feature_detected!("avx2")
        }
        #[cfg(not(feature = "std"))]
        {
            cfg!(target_feature = "avx2")
        }
    }

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn permute(a: &mut [__m256i; 25], b: &mut [__m256i; 25]) {
        unsafe { rounds::permute(a, b) }
    }
}

#[cfg(all(feature = "simd", target_arch = "x86_64"))]
#[rustversion::since(1.89)]
mod avx512 {
    use super::rounds;
    use core::arch::x86_64::*;

    const _: () = assert!(super::fits::<__m512i, 8>());

    impl rounds::Word for __m512i {
        #[inline(always)]
        unsafe fn splat(x: u64) -> Self {
            unsafe { _mm512_set1_epi64(x as i64) }
        }
        #[inline(always)]
        unsafe fn xor(self, other: Self) -> Self {
            unsafe { _mm512_xor_si512(self, other) }
        }
        #[inline(always)]
        unsafe fn xor5(v: [Self; 5]) -> Self {
            unsafe {
                let w = _mm512_ternarylogic_epi64::<0x96>(v[0], v[1], v[2]);
                _mm512_ternarylogic_epi64::<0x96>(w, v[3], v[4])
            }
        }
        #[inline(always)]
        unsafe fn xor_rol1(self, other: Self) -> Self {
            unsafe { self.xor(_mm512_rol_epi64::<1>(other)) }
        }
        #[inline(always)]
        unsafe fn xor_then_rol<const LEFT: i32, const RIGHT: i32>(self, other: Self) -> Self {
            unsafe { _mm512_rol_epi64::<LEFT>(self.xor(other)) }
        }
        #[inline(always)]
        unsafe fn chi(self, b: Self, c: Self) -> Self {
            unsafe { _mm512_ternarylogic_epi64::<0xd2>(self, b, c) }
        }
    }

    #[inline]
    pub(super) fn available() -> bool {
        #[cfg(feature = "std")]
        {
            std::arch::is_x86_feature_detected!("avx512f")
        }
        #[cfg(not(feature = "std"))]
        {
            cfg!(target_feature = "avx512f")
        }
    }

    #[target_feature(enable = "avx512f")]
    pub(super) unsafe fn permute(a: &mut [__m512i; 25], b: &mut [__m512i; 25]) {
        unsafe { rounds::permute(a, b) }
    }
}

#[cfg(all(feature = "simd", target_arch = "x86_64"))]
#[rustversion::before(1.89)]
mod avx512 {
    pub(super) fn available() -> bool {
        false
    }

    pub(super) unsafe fn permute(_: &mut [[u64; 8]; 25], _: &mut [[u64; 8]; 25]) {
        unreachable!("AVX-512 intrinsics need Rust 1.89");
    }
}

#[cfg(all(feature = "simd", target_arch = "aarch64", target_feature = "neon"))]
mod neon {
    use super::rounds;
    use core::arch::aarch64::*;

    const _: () = assert!(super::fits::<uint64x2_t, 2>());

    impl rounds::Word for uint64x2_t {
        #[inline(always)]
        unsafe fn splat(x: u64) -> Self {
            unsafe { vdupq_n_u64(x) }
        }
        #[inline(always)]
        unsafe fn xor(self, other: Self) -> Self {
            unsafe { veorq_u64(self, other) }
        }
        #[inline(always)]
        unsafe fn xor5(v: [Self; 5]) -> Self {
            unsafe { veor3q_u64(veor3q_u64(v[0], v[1], v[2]), v[3], v[4]) }
        }
        #[inline(always)]
        unsafe fn xor_rol1(self, other: Self) -> Self {
            unsafe { vrax1q_u64(self, other) }
        }
        #[inline(always)]
        unsafe fn xor_then_rol<const LEFT: i32, const RIGHT: i32>(self, other: Self) -> Self {
            unsafe { vxarq_u64::<RIGHT>(self, other) }
        }
        #[inline(always)]
        unsafe fn chi(self, b: Self, c: Self) -> Self {
            unsafe { vbcaxq_u64(self, c, b) }
        }
    }

    #[inline]
    pub(super) fn available() -> bool {
        #[cfg(feature = "std")]
        {
            std::arch::is_aarch64_feature_detected!("sha3")
        }
        #[cfg(not(feature = "std"))]
        {
            cfg!(target_feature = "sha3")
        }
    }

    #[target_feature(enable = "neon,sha3")]
    pub(super) unsafe fn permute(a: &mut [uint64x2_t; 25], b: &mut [uint64x2_t; 25]) {
        unsafe { rounds::permute(a, b) }
    }
}

#[cfg(test)]
mod tests {
    use super::{Engine, State};

    fn check<const L: usize>() {
        let Some(engine) = Engine::<L>::detect() else {
            return;
        };
        let mut state = State::<L>::new();
        let mut expected = [[0u64; 25]; L];
        for (l, lane) in expected.iter_mut().enumerate() {
            for (i, word) in lane.iter_mut().enumerate() {
                *word = ((25 * l + i) as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15);
                state.words[i][l] = *word;
            }
        }
        for _ in 0..2 {
            engine.permute(&mut state);
            for (l, lane) in expected.iter_mut().enumerate() {
                keccak::Keccak::new().with_f1600(|f| f(lane));
                for (i, word) in lane.iter().enumerate() {
                    assert_eq!(state.words[i][l], *word, "{L} lanes, lane {l}, word {i}");
                }
            }
        }
    }

    #[test]
    fn every_available_width_matches_the_keccak_crate() {
        check::<2>();
        check::<4>();
        check::<8>();
    }
}
