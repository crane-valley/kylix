//! Eight independent SHAKE streams for x86-64. Older compilers retain
//! the four-stream AVX2 implementation.

use super::Poly;

#[rustversion::before(1.89)]
pub(super) unsafe fn matrix_batches<const K: usize>(
    _: &[u8; 32],
    _: bool,
    _: &mut [[Poly; K]; K],
) -> usize {
    0
}

#[rustversion::before(1.89)]
pub(super) unsafe fn try_noise(
    _: &[u8; 32],
    _: &mut [Poly],
    _: &mut [Poly],
    _: Option<&mut Poly>,
) -> bool {
    false
}

#[rustversion::since(1.89)]
pub(super) unsafe fn matrix_batches<const K: usize>(
    rho: &[u8; 32],
    transpose: bool,
    out: &mut [[Poly; K]; K],
) -> usize {
    if K * K < 8 || !super::has_vl() {
        return 0;
    }
    // SAFETY: the parent has checked AVX2, and we checked AVX-512F/VL.
    unsafe { backend::matrix(rho, transpose, out) }
}

#[rustversion::since(1.89)]
pub(super) unsafe fn try_noise(
    seed: &[u8; 32],
    first: &mut [Poly],
    second: &mut [Poly],
    last: Option<&mut Poly>,
) -> bool {
    let count = first.len() + second.len() + usize::from(last.is_some());
    if !(5..=8).contains(&count) || !super::has_vl() {
        return false;
    }
    // SAFETY: the parent has checked AVX2, and we checked AVX-512F/VL.
    unsafe { backend::noise(seed, first, second, last) };
    true
}

#[rustversion::since(1.89)]
mod backend {
    use super::super::{poly_cbd, read_word, reject, Poly, N, RC, XOF_BLOCK_BYTES};
    use core::arch::x86_64::*;
    use zeroize::Zeroizing;

    type State = [__m512i; 25];

    #[target_feature(enable = "avx512f")]
    unsafe fn permute(a: &mut State) {
        for rc in RC {
            let mut c = [a[0]; 5];
            for i in 0..5 {
                let p = _mm512_ternarylogic_epi64::<0x96>(a[i], a[i + 5], a[i + 10]);
                c[i] = _mm512_ternarylogic_epi64::<0x96>(p, a[i + 15], a[i + 20]);
            }
            for i in 0..5 {
                let d = _mm512_xor_si512(c[(i + 4) % 5], _mm512_rol_epi64::<1>(c[(i + 1) % 5]));
                for row in a.chunks_exact_mut(5) {
                    row[i] = _mm512_xor_si512(row[i], d);
                }
            }
            macro_rules! cycle {
                ($($dest:literal => $shift:literal),*) => {{
                    let mut t = a[1];
                    $(t = core::mem::replace(&mut a[$dest], _mm512_rol_epi64::<$shift>(t));)*
                    a[1] = _mm512_rol_epi64::<44>(t);
                }};
            }
            rho_pi!(cycle);
            for row in a.chunks_exact_mut(5) {
                let (x, y) = (row[0], row[1]);
                // Chi(a,b,c) = a XOR ((NOT b) AND c).
                for i in 0..3 {
                    row[i] = _mm512_ternarylogic_epi64::<0xd2>(row[i], row[i + 1], row[i + 2]);
                }
                row[3] = _mm512_ternarylogic_epi64::<0xd2>(row[3], row[4], x);
                row[4] = _mm512_ternarylogic_epi64::<0xd2>(row[4], x, y);
            }
            a[0] = _mm512_xor_si512(a[0], _mm512_set1_epi64(rc as i64));
        }
    }

    #[target_feature(enable = "avx512f")]
    unsafe fn absorb(state: &mut State, seed: &[u8; 32], suffixes: [u64; 8], last_word: usize) {
        for (i, b) in seed.chunks_exact(8).enumerate() {
            state[i] = _mm512_set1_epi64(read_word(b) as i64);
        }
        state[4] = _mm512_loadu_si512(suffixes.as_ptr().cast());
        state[last_word] = _mm512_set1_epi64(i64::MIN);
    }

    #[target_feature(enable = "avx512f")]
    unsafe fn extract(state: &State, index: usize, bytes: &mut [u8]) {
        let lane = _mm512_set1_epi64(index as i64);
        for (dst, &word) in bytes.chunks_exact_mut(8).zip(state) {
            let v = _mm512_permutexvar_epi64(lane, word);
            let x = _mm_cvtsi128_si64(_mm512_castsi512_si128(v));
            dst.copy_from_slice(&x.to_le_bytes());
        }
    }

    #[target_feature(enable = "avx2,avx512f")]
    pub(super) unsafe fn matrix<const K: usize>(
        rho: &[u8; 32],
        transpose: bool,
        out: &mut [[Poly; K]; K],
    ) -> usize {
        let mut base = 0;
        while base + 8 <= K * K {
            let mut state = [_mm512_setzero_si512(); 25];
            let suffixes = core::array::from_fn(|i| {
                let r = ((base + i) / K) as u8;
                let c = ((base + i) % K) as u8;
                let suffix = if transpose { [r, c] } else { [c, r] };
                0x1f0000 | u64::from(u16::from_le_bytes(suffix))
            });
            absorb(&mut state, rho, suffixes, 20);
            let mut counts = [0; 8];
            // Rejection depends only on the public seed. Each lane keeps its
            // own count if it needs another SHAKE128 block.
            while counts.iter().any(|&n| n < N) {
                permute(&mut state);
                for (i, n) in counts.iter_mut().enumerate() {
                    if *n < N {
                        let mut block = [0; XOF_BLOCK_BYTES];
                        extract(&state, i, &mut block);
                        reject(&block, &mut out[(base + i) / K][(base + i) % K], n);
                    }
                }
            }
            base += 8;
        }
        base
    }

    #[target_feature(enable = "avx512f")]
    pub(super) unsafe fn noise(
        seed: &[u8; 32],
        first: &mut [Poly],
        second: &mut [Poly],
        last: Option<&mut Poly>,
    ) {
        let mut state = Zeroizing::new([_mm512_setzero_si512(); 25]);
        let suffixes = core::array::from_fn(|i| 0x1f00 | i as u64);
        absorb(&mut state, seed, suffixes, 16);
        permute(&mut state);
        let mut buf = Zeroizing::new([0; 128]);
        for (i, poly) in first.iter_mut().chain(second).chain(last).enumerate() {
            extract(&state, i, &mut buf[..]);
            poly_cbd(2, &buf[..], poly);
        }
    }
}
