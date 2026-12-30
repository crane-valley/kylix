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

/// Proof that this CPU can permute `L` states at once: 8 with AVX-512F (Rust
/// 1.89 or newer), 4 with AVX2, 2 with NEON, 1 with BMI1 and BMI2.
#[derive(Clone, Copy, Debug)]
pub struct Engine<const L: usize> {
    extended: bool,
}

#[allow(unused_macros)]
macro_rules! detected {
    ($query:ident, $($feature:tt),+) => {{
        #[cfg(feature = "std")]
        {
            $(std::arch::$query!($feature))&&+
        }
        #[cfg(not(feature = "std"))]
        {
            cfg!(all($(target_feature = $feature),+))
        }
    }};
}

impl<const L: usize> Engine<L> {
    /// Query the CPU with `std`, or the enabled target features without it.
    /// NEON must always be enabled at compile time.
    #[inline]
    #[must_use]
    pub fn detect() -> Option<Self> {
        let (supported, extended) = match L {
            #[cfg(all(feature = "simd", target_arch = "x86_64"))]
            8 => (avx512::available(), false),
            #[cfg(all(feature = "simd", target_arch = "x86_64"))]
            4 => (
                detected!(is_x86_feature_detected, "avx2"),
                avx512::vl_available(),
            ),
            #[cfg(all(feature = "simd", target_arch = "x86_64"))]
            1 => (detected!(is_x86_feature_detected, "bmi1", "bmi2"), false),
            #[cfg(all(feature = "simd", target_arch = "aarch64", target_feature = "neon"))]
            2 => (true, detected!(is_aarch64_feature_detected, "sha3")),
            _ => (false, false),
        };
        supported.then_some(Self { extended })
    }

    /// Whether four lanes use AVX-512VL, or two lanes the AArch64 SHA-3
    /// extension. Both have rotates and three-input logic that shorten a round.
    #[inline]
    #[must_use]
    pub const fn is_extended(self) -> bool {
        self.extended
    }

    /// Apply Keccak-f\[1600\] to every state.
    #[inline]
    pub fn permute(self, state: &mut State<L>) {
        self.permute_while(state, |_| false);
    }

    /// Permute every state, call `next`, and repeat while it returns `true`.
    ///
    /// `next` reads or absorbs a block. On `x86_64` it is compiled into the loop,
    /// so the states can stay in registers from one permutation to the next. Mark
    /// a closure `#[inline(always)]` unless it is defined in a function with the
    /// target features of the engine.
    #[inline]
    pub fn permute_while(self, state: &mut State<L>, next: impl FnMut(&mut State<L>) -> bool) {
        // SAFETY: only `detect` constructs an engine, so the CPU has the features
        // of the backend selected by `L` and `extended`.
        match (L, self.extended) {
            #[cfg(all(feature = "simd", target_arch = "x86_64"))]
            (8, _) => unsafe { avx512::run(state, next) },
            #[cfg(all(feature = "simd", target_arch = "x86_64"))]
            (4, true) => unsafe { avx512::run_vl(state, next) },
            #[cfg(all(feature = "simd", target_arch = "x86_64"))]
            (4, false) => unsafe { avx2::run(state, next) },
            #[cfg(all(feature = "simd", target_arch = "x86_64"))]
            (1, _) => unsafe { bmi::run(state, next) },
            #[cfg(all(feature = "simd", target_arch = "aarch64", target_feature = "neon"))]
            (2, true) => unsafe { neon::run(state, next, neon::permute_sha3) },
            #[cfg(all(feature = "simd", target_arch = "aarch64", target_feature = "neon"))]
            (2, false) => unsafe { neon::run(state, next, neon::permute) },
            _ => {
                let _ = (state, next);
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
#[allow(dead_code)]
mod rounds {
    use super::State;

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
            row!(0, 0 => 0, 6 => 44, 12 => 43, 18 => 21, 24 => 14);
            row!(5, 3 => 28, 9 => 20, 10 => 3, 16 => 45, 22 => 61);
            row!(10, 1 => 1, 7 => 6, 13 => 25, 19 => 8, 20 => 18);
            row!(15, 4 => 27, 5 => 36, 11 => 10, 17 => 15, 23 => 56);
            row!(20, 2 => 62, 8 => 55, 14 => 39, 15 => 41, 21 => 2);
            b[0] = b[0].xor(W::splat(rc));
        }
    }

    // A vector-aligned local makes LLVM realign the frame. Without it, spill
    // slots are 16-byte aligned, and AVX2 loses up to 20% on cache line splits.
    #[inline(always)]
    unsafe fn align_frame<W: Word>() {
        if align_of::<W>() > 16 {
            core::hint::black_box(&unsafe { W::splat(0) });
        }
    }

    #[inline(always)]
    fn vectors<W: Word, const L: usize>(state: &mut State<L>) -> [&mut [W; 25]; 2] {
        assert!(super::fits::<W, L>());
        // SAFETY: every `Word` accepts any bit pattern, and `fits` checked the layout.
        unsafe {
            [
                &mut *state.words.as_mut_ptr().cast(),
                &mut *state.scratch.as_mut_ptr().cast(),
            ]
        }
    }

    #[inline(always)]
    pub(super) unsafe fn run<W: Word, const L: usize>(
        state: &mut State<L>,
        mut next: impl FnMut(&mut State<L>) -> bool,
    ) {
        unsafe { align_frame::<W>() };
        loop {
            let [a, b] = vectors::<W, L>(state);
            for rc in RC.chunks_exact(2) {
                unsafe {
                    round(a, b, rc[0]);
                    round(b, a, rc[1]);
                }
            }
            if !next(state) {
                return;
            }
        }
    }

    // 32 vector registers hold the whole state, so no round has to store it.
    #[inline(always)]
    pub(super) unsafe fn run_in_registers<W: Word, const L: usize>(
        state: &mut State<L>,
        mut next: impl FnMut(&mut State<L>) -> bool,
    ) {
        unsafe { align_frame::<W>() };
        loop {
            let [words, _] = vectors::<W, L>(state);
            let mut a = *words;
            let mut b = [unsafe { W::splat(0) }; 25];
            for rc in RC.chunks_exact(2) {
                unsafe {
                    round(&a, &mut b, rc[0]);
                    round(&b, &mut a, rc[1]);
                }
            }
            *words = a;
            if !next(state) {
                return;
            }
        }
    }
}

#[cfg(all(feature = "simd", target_arch = "x86_64"))]
mod bmi {
    use super::{rounds, State};

    const _: () = assert!(super::fits::<u64, 1>());

    impl rounds::Word for u64 {
        #[inline(always)]
        unsafe fn splat(x: u64) -> Self {
            x
        }
        #[inline(always)]
        unsafe fn xor(self, other: Self) -> Self {
            self ^ other
        }
        #[inline(always)]
        unsafe fn xor5(v: [Self; 5]) -> Self {
            v[0] ^ v[1] ^ v[2] ^ v[3] ^ v[4]
        }
        #[inline(always)]
        unsafe fn xor_rol1(self, other: Self) -> Self {
            self ^ other.rotate_left(1)
        }
        #[inline(always)]
        unsafe fn xor_then_rol<const LEFT: i32, const RIGHT: i32>(self, other: Self) -> Self {
            (self ^ other).rotate_left(LEFT as u32)
        }
        #[inline(always)]
        unsafe fn chi(self, b: Self, c: Self) -> Self {
            self ^ (!b & c)
        }
    }

    #[target_feature(enable = "bmi1,bmi2")]
    pub(super) unsafe fn run<const L: usize>(
        state: &mut State<L>,
        next: impl FnMut(&mut State<L>) -> bool,
    ) {
        unsafe { rounds::run::<u64, L>(state, next) }
    }
}

#[cfg(all(feature = "simd", target_arch = "x86_64"))]
mod avx2 {
    use super::{rounds, State};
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

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn run<const L: usize>(
        state: &mut State<L>,
        next: impl FnMut(&mut State<L>) -> bool,
    ) {
        unsafe { rounds::run::<__m256i, L>(state, next) }
    }
}

#[cfg(all(feature = "simd", target_arch = "x86_64"))]
#[rustversion::since(1.89)]
mod avx512 {
    use super::{rounds, State};
    use core::arch::x86_64::*;

    // A separate type, because `__m256i` already has the AVX2 operations.
    #[derive(Clone, Copy)]
    #[repr(transparent)]
    pub(super) struct Vl(__m256i);

    #[derive(Clone, Copy)]
    #[repr(transparent)]
    pub(super) struct Wide(__m512i);

    const _: () = assert!(super::fits::<Vl, 4>());
    const _: () = assert!(super::fits::<Wide, 8>());

    macro_rules! impl_word {
        ($word:ident, $splat:ident, $xor:ident, $ternary:ident, $rol:ident) => {
            impl rounds::Word for $word {
                #[inline(always)]
                unsafe fn splat(x: u64) -> Self {
                    unsafe { Self($splat(x as i64)) }
                }
                #[inline(always)]
                unsafe fn xor(self, other: Self) -> Self {
                    unsafe { Self($xor(self.0, other.0)) }
                }
                #[inline(always)]
                unsafe fn xor5(v: [Self; 5]) -> Self {
                    unsafe {
                        let w = $ternary::<0x96>(v[0].0, v[1].0, v[2].0);
                        Self($ternary::<0x96>(w, v[3].0, v[4].0))
                    }
                }
                #[inline(always)]
                unsafe fn xor_rol1(self, other: Self) -> Self {
                    unsafe { self.xor(Self($rol::<1>(other.0))) }
                }
                #[inline(always)]
                unsafe fn xor_then_rol<const LEFT: i32, const RIGHT: i32>(
                    self,
                    other: Self,
                ) -> Self {
                    unsafe { Self($rol::<LEFT>(self.xor(other).0)) }
                }
                #[inline(always)]
                unsafe fn chi(self, b: Self, c: Self) -> Self {
                    unsafe { Self($ternary::<0xd2>(self.0, b.0, c.0)) }
                }
            }
        };
    }
    impl_word!(
        Vl,
        _mm256_set1_epi64x,
        _mm256_xor_si256,
        _mm256_ternarylogic_epi64,
        _mm256_rol_epi64
    );
    impl_word!(
        Wide,
        _mm512_set1_epi64,
        _mm512_xor_si512,
        _mm512_ternarylogic_epi64,
        _mm512_rol_epi64
    );

    #[inline]
    pub(super) fn available() -> bool {
        detected!(is_x86_feature_detected, "avx512f")
    }

    #[inline]
    pub(super) fn vl_available() -> bool {
        detected!(is_x86_feature_detected, "avx512f", "avx512vl")
    }

    #[target_feature(enable = "avx512f")]
    pub(super) unsafe fn run<const L: usize>(
        state: &mut State<L>,
        next: impl FnMut(&mut State<L>) -> bool,
    ) {
        unsafe { rounds::run_in_registers::<Wide, L>(state, next) }
    }

    #[target_feature(enable = "avx512f,avx512vl")]
    pub(super) unsafe fn run_vl<const L: usize>(
        state: &mut State<L>,
        next: impl FnMut(&mut State<L>) -> bool,
    ) {
        unsafe { rounds::run_in_registers::<Vl, L>(state, next) }
    }
}

#[cfg(all(feature = "simd", target_arch = "x86_64"))]
#[rustversion::before(1.89)]
mod avx512 {
    use super::State;

    pub(super) fn available() -> bool {
        false
    }

    pub(super) fn vl_available() -> bool {
        false
    }

    pub(super) unsafe fn run<const L: usize>(
        _: &mut State<L>,
        _: impl FnMut(&mut State<L>) -> bool,
    ) {
        unreachable!("AVX-512 intrinsics need Rust 1.89");
    }

    pub(super) unsafe fn run_vl<const L: usize>(
        _: &mut State<L>,
        _: impl FnMut(&mut State<L>) -> bool,
    ) {
        unreachable!("AVX-512 intrinsics need Rust 1.89");
    }
}

#[cfg(all(feature = "simd", target_arch = "aarch64", target_feature = "neon"))]
mod neon {
    use super::{rounds, State};
    use core::arch::aarch64::*;

    #[derive(Clone, Copy)]
    #[repr(transparent)]
    pub(super) struct Sha3(uint64x2_t);

    const _: () = assert!(super::fits::<uint64x2_t, 2>());
    const _: () = assert!(super::fits::<Sha3, 2>());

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
            unsafe { v[0].xor(v[1]).xor(v[2].xor(v[3]).xor(v[4])) }
        }
        #[inline(always)]
        unsafe fn xor_rol1(self, other: Self) -> Self {
            unsafe { self.xor(vsriq_n_u64::<63>(vaddq_u64(other, other), other)) }
        }
        #[inline(always)]
        unsafe fn xor_then_rol<const LEFT: i32, const RIGHT: i32>(self, other: Self) -> Self {
            unsafe {
                let v = self.xor(other);
                vsriq_n_u64::<RIGHT>(vshlq_n_u64::<LEFT>(v), v)
            }
        }
        #[inline(always)]
        unsafe fn chi(self, b: Self, c: Self) -> Self {
            unsafe { self.xor(vbicq_u64(c, b)) }
        }
    }

    impl rounds::Word for Sha3 {
        #[inline(always)]
        unsafe fn splat(x: u64) -> Self {
            unsafe { Self(vdupq_n_u64(x)) }
        }
        #[inline(always)]
        unsafe fn xor(self, other: Self) -> Self {
            unsafe { Self(veorq_u64(self.0, other.0)) }
        }
        #[inline(always)]
        unsafe fn xor5(v: [Self; 5]) -> Self {
            unsafe {
                Self(veor3q_u64(
                    veor3q_u64(v[0].0, v[1].0, v[2].0),
                    v[3].0,
                    v[4].0,
                ))
            }
        }
        #[inline(always)]
        unsafe fn xor_rol1(self, other: Self) -> Self {
            unsafe { Self(vrax1q_u64(self.0, other.0)) }
        }
        #[inline(always)]
        unsafe fn xor_then_rol<const LEFT: i32, const RIGHT: i32>(self, other: Self) -> Self {
            unsafe { Self(vxarq_u64::<RIGHT>(self.0, other.0)) }
        }
        #[inline(always)]
        unsafe fn chi(self, b: Self, c: Self) -> Self {
            unsafe { Self(vbcaxq_u64(self.0, c.0, b.0)) }
        }
    }

    #[inline(always)]
    pub(super) unsafe fn run<const L: usize>(
        state: &mut State<L>,
        mut next: impl FnMut(&mut State<L>) -> bool,
        permute: unsafe fn(&mut State<L>),
    ) {
        loop {
            unsafe { permute(state) };
            if !next(state) {
                return;
            }
        }
    }

    // Not inlined: with the block loop of ML-DSA around it, LLVM spills more words,
    // and each permutation took about 15 ns longer on an Apple M1.
    #[inline(never)]
    #[target_feature(enable = "neon,sha3")]
    pub(super) unsafe fn permute_sha3<const L: usize>(state: &mut State<L>) {
        unsafe { rounds::run_in_registers::<Sha3, L>(state, |_| false) }
    }

    #[inline(never)]
    #[target_feature(enable = "neon")]
    pub(super) unsafe fn permute<const L: usize>(state: &mut State<L>) {
        unsafe { rounds::run_in_registers::<uint64x2_t, L>(state, |_| false) }
    }
}

#[cfg(test)]
mod tests {
    use super::{Engine, State};

    fn check<const L: usize>() {
        let Some(best) = Engine::<L>::detect() else {
            return;
        };
        for engine in [best, Engine { extended: false }] {
            check_engine(engine);
        }
    }

    fn check_engine<const L: usize>(engine: Engine<L>) {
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
                    assert_eq!(state.words[i][l], *word, "{engine:?}, lane {l}, word {i}");
                }
            }
        }
    }

    #[test]
    fn every_available_backend_matches_the_keccak_crate() {
        check::<1>();
        check::<2>();
        check::<4>();
        check::<8>();
    }
}
