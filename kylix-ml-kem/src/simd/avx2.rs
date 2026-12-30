//! AVX2 SIMD optimizations for ML-KEM (x86_64)
//!
//! This module provides AVX2-accelerated implementations of performance-critical
//! operations. All operations maintain constant-time properties.
//!
//! # Performance
//!
//! AVX2 provides 256-bit registers, allowing:
//! - 16x i16 operations in parallel (ML-KEM's coefficient size)
//!
//! This is 2x more parallelism than ML-DSA's 32-bit coefficients.
//!
//! # Safety
//!
//! All functions require AVX2 support. Use `super::has_avx2()` to check availability.

#![allow(clippy::cast_possible_truncation)]
#![allow(clippy::cast_sign_loss)]
// Use explicit a = a + b form for consistency with ntt.rs scalar implementation
#![allow(clippy::assign_op_pattern)]

#[cfg(target_arch = "x86_64")]
use core::arch::x86_64::*;

use crate::ntt::ZETAS;
use crate::params::common::N;
use crate::reduce::INV_N_MONT;

/// ML-KEM modulus q = 3329
const Q: i16 = 3329;

/// Q inverse mod 2^16: q^(-1) mod 2^16 = -3327
const QINV: i16 = -3327i16;

/// Barrett constant V: floor(2^26 / q + 0.5) = 20159
/// This fits in i16 (20159 < 32768)
const BARRETT_V: i16 = 20159;

// ============================================================================
// Core reduction operations for 16-bit coefficients
// ============================================================================

/// Efficient Barrett reduction on 16 values in parallel (16-bit only).
///
/// Uses the pqcrystals/kyber approach: only 16-bit SIMD operations.
/// Pattern: vpmulhw -> vpsraw -> vpmullw -> vpsubw
///
/// For input a in range [-2^15, 2^15], computes a mod q.
///
/// # Safety
///
/// Requires AVX2 support.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[inline]
unsafe fn barrett_reduce_16x(a: __m256i) -> __m256i {
    let v = _mm256_set1_epi16(BARRETT_V);
    let q = _mm256_set1_epi16(Q);

    // t = (a * v) >> 16 (high 16 bits of signed multiply)
    let t = _mm256_mulhi_epi16(a, v);

    // t = t >> 10 (total shift: >> 26, since mulhi already gives >> 16)
    let t = _mm256_srai_epi16(t, 10);

    // t = t * q (low 16 bits)
    let t = _mm256_mullo_epi16(t, q);

    // result = a - t
    _mm256_sub_epi16(a, t)
}

/// Montgomery multiplication on 16 values in parallel.
///
/// Computes r = a * b * R^(-1) mod q for 16 coefficient pairs where R = 2^16.
///
/// # Algorithm
///
/// For 16-bit Montgomery multiplication:
/// 1. ab_lo = (a * b) mod 2^16   (low 16 bits)
/// 2. ab_hi = (a * b) >> 16      (high 16 bits, signed)
/// 3. t = ab_lo * QINV mod 2^16
/// 4. tq_hi = (t * q) >> 16      (high 16 bits, signed)
/// 5. result = ab_hi - tq_hi
///
/// # Safety
///
/// Requires AVX2 support.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
#[inline]
unsafe fn montgomery_mul_16x(a: __m256i, b: __m256i, q: __m256i, qinv: __m256i) -> __m256i {
    // Step 1-2: Compute a * b, get low and high 16 bits
    let ab_lo = _mm256_mullo_epi16(a, b); // Low 16 bits of each product
    let ab_hi = _mm256_mulhi_epi16(a, b); // High 16 bits (signed)

    // Step 3: t = ab_lo * QINV mod 2^16
    let t = _mm256_mullo_epi16(ab_lo, qinv);

    // Step 4: tq_hi = (t * q) >> 16
    let tq_hi = _mm256_mulhi_epi16(t, q);

    // Step 5: result = ab_hi - tq_hi
    _mm256_sub_epi16(ab_hi, tq_hi)
}

// ============================================================================
// Butterfly operations
// ============================================================================

/// Forward NTT butterfly for len >= 16.
///
/// Processes 16 coefficient pairs at a time.
///
/// ```text
///   t = zeta * a[j + len]       (Montgomery multiplication)
///   a[j + len] = a[j] - t
///   a[j] = a[j] + t
/// ```
///
/// # Safety
///
/// Requires AVX2 support.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn butterfly_avx2(a: &mut [i16; N], start: usize, len: usize, zeta: i16) {
    let zeta_v = _mm256_set1_epi16(zeta);
    let scaled = _mm256_set1_epi16(zeta.wrapping_mul(QINV));

    let mut j = start;
    while j + 16 <= start + len {
        let a_lo = _mm256_loadu_si256(a.as_ptr().add(j).cast());
        let a_hi = _mm256_loadu_si256(a.as_ptr().add(j + len).cast());

        // t = zeta * a[j + len] (Montgomery multiplication)
        let t = mul_twiddle(a_hi, zeta_v, scaled);

        // a[j] = a[j] + t
        let new_lo = _mm256_add_epi16(a_lo, t);
        // a[j+len] = a[j] - t
        let new_hi = _mm256_sub_epi16(a_lo, t);

        _mm256_storeu_si256(a.as_mut_ptr().add(j).cast(), new_lo);
        _mm256_storeu_si256(a.as_mut_ptr().add(j + len).cast(), new_hi);

        j += 16;
    }

    // Scalar fallback. For ML-KEM's NTT usage, len is always a power of 2 >= 16,
    // so the SIMD loop above processes all elements and this loop is not entered.
    while j < start + len {
        let t = crate::reduce::montgomery_mul(zeta, a[j + len]);
        a[j + len] = a[j] - t;
        a[j] = a[j] + t;
        j += 1;
    }
}

/// Inverse NTT butterfly for len >= 16.
///
/// Processes 16 coefficient pairs at a time.
///
/// ```text
///   t = a[j]
///   a[j] = t + a[j + len]
///   a[j + len] = (t - a[j + len]) * zeta (Montgomery multiplication)
/// ```
///
/// # Safety
///
/// Requires AVX2 support.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn inv_butterfly_avx2(a: &mut [i16; N], start: usize, len: usize, zeta: i16) {
    let zeta_v = _mm256_set1_epi16(zeta);
    let scaled = _mm256_set1_epi16(zeta.wrapping_mul(QINV));

    let mut j = start;
    while j + 16 <= start + len {
        let t = _mm256_loadu_si256(a.as_ptr().add(j).cast());
        let a_hi = _mm256_loadu_si256(a.as_ptr().add(j + len).cast());

        // a[j] = barrett_reduce(t + a[j+len]) to prevent overflow
        let sum = _mm256_add_epi16(t, a_hi);
        let new_lo = barrett_reduce_16x(sum);

        // a[j+len] = (t - a[j+len]) * zeta
        let diff = _mm256_sub_epi16(t, a_hi);
        let new_hi = mul_twiddle(diff, zeta_v, scaled);

        _mm256_storeu_si256(a.as_mut_ptr().add(j).cast(), new_lo);
        _mm256_storeu_si256(a.as_mut_ptr().add(j + len).cast(), new_hi);

        j += 16;
    }

    // Scalar fallback. For ML-KEM's NTT usage, len is always a power of 2 >= 16,
    // so the SIMD loop above processes all elements and this loop is not entered.
    while j < start + len {
        let t = a[j];
        a[j] = crate::reduce::barrett_reduce(t.wrapping_add(a[j + len]));
        a[j + len] = crate::reduce::montgomery_mul(zeta, t.wrapping_sub(a[j + len]));
        j += 1;
    }
}

// The low half of a product with a fixed twiddle can use zeta * QINV
// directly, in parallel with the high half.
#[inline(always)]
unsafe fn mul_twiddle(x: __m256i, z: __m256i, scaled: __m256i) -> __m256i {
    let t = _mm256_mullo_epi16(x, scaled);
    _mm256_sub_epi16(
        _mm256_mulhi_epi16(x, z),
        _mm256_mulhi_epi16(t, _mm256_set1_epi16(Q)),
    )
}

// Short butterflies pair two registers. Unpacks and shuffles for lengths
// 4 and 2 act independently in each 128-bit half.
const fn twiddles(len: usize, inverse: bool) -> [[i16; 16]; 16] {
    let full = super::short_zetas(len, inverse);
    let mut result = [[0; 16]; 16];
    let mut i = 0;
    while i < N / 2 {
        let lane = i % 16;
        let start = if len == 8 {
            (lane / 8) * 16
        } else {
            (lane / 8) * 8 + ((lane / 4) % 2) * 16 + ((lane % 4) / len) * 2 * len
        };
        let z = full[(i / 16) * 32 + start];
        result[2 * (i / 16)][lane] = z;
        result[2 * (i / 16) + 1][lane] = z.wrapping_mul(QINV);
        i += 1;
    }
    result
}

#[target_feature(enable = "avx2")]
unsafe fn short_stages<const INVERSE: bool>(a: &mut [i16; N]) {
    for (i, chunk) in a.chunks_exact_mut(32).enumerate() {
        let mut x = _mm256_loadu_si256(chunk.as_ptr().cast());
        let mut y = _mm256_loadu_si256(chunk.as_ptr().add(16).cast());
        macro_rules! stage {
            ($len:literal) => {{
                const FWD: [[i16; 16]; 16] = twiddles($len, false);
                const INV: [[i16; 16]; 16] = twiddles($len, true);
                let table = if INVERSE { &INV } else { &FWD };
                let z = _mm256_loadu_si256(table[2 * i].as_ptr().cast());
                let scaled = _mm256_loadu_si256(table[2 * i + 1].as_ptr().cast());
                let (lo, hi) = match $len {
                    8 => (
                        _mm256_permute2x128_si256::<0x20>(x, y),
                        _mm256_permute2x128_si256::<0x31>(x, y),
                    ),
                    4 => (_mm256_unpacklo_epi64(x, y), _mm256_unpackhi_epi64(x, y)),
                    _ => {
                        let x = _mm256_castsi256_ps(x);
                        let y = _mm256_castsi256_ps(y);
                        (
                            _mm256_castps_si256(_mm256_shuffle_ps::<0x88>(x, y)),
                            _mm256_castps_si256(_mm256_shuffle_ps::<0xdd>(x, y)),
                        )
                    }
                };
                let (sum, diff) = if INVERSE {
                    (
                        barrett_reduce_16x(_mm256_add_epi16(lo, hi)),
                        mul_twiddle(_mm256_sub_epi16(lo, hi), z, scaled),
                    )
                } else {
                    let t = mul_twiddle(hi, z, scaled);
                    (_mm256_add_epi16(lo, t), _mm256_sub_epi16(lo, t))
                };
                (x, y) = match $len {
                    8 => (
                        _mm256_permute2x128_si256::<0x20>(sum, diff),
                        _mm256_permute2x128_si256::<0x31>(sum, diff),
                    ),
                    4 => (
                        _mm256_unpacklo_epi64(sum, diff),
                        _mm256_unpackhi_epi64(sum, diff),
                    ),
                    _ => (
                        _mm256_unpacklo_epi32(sum, diff),
                        _mm256_unpackhi_epi32(sum, diff),
                    ),
                };
            }};
        }
        if INVERSE {
            stage!(2);
            stage!(4);
            stage!(8);
        } else {
            stage!(8);
            stage!(4);
            stage!(2);
        }
        _mm256_storeu_si256(chunk.as_mut_ptr().cast(), x);
        _mm256_storeu_si256(chunk.as_mut_ptr().add(16).cast(), y);
    }
}

/// Forward NTT using AVX2.
///
/// Transforms polynomial from coefficient representation to NTT domain.
/// Uses Cooley-Tukey butterfly with decimation-in-time.
///
/// # Safety
///
/// Requires AVX2 support.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
pub unsafe fn ntt_avx2(a: &mut [i16; N]) {
    let mut k: usize = 1;
    let mut len: usize = 128;

    // len >= 16: use full SIMD
    while len >= 16 {
        let mut start: usize = 0;
        while start < N {
            let zeta = ZETAS[k];
            k += 1;
            butterfly_avx2(a, start, len, zeta);
            start += 2 * len;
        }
        len >>= 1;
    }

    short_stages::<false>(a);
}

/// Inverse NTT using AVX2.
///
/// Transforms polynomial from NTT domain back to coefficient representation.
/// Uses Gentleman-Sande butterfly with decimation-in-frequency.
///
/// # Safety
///
/// Requires AVX2 support.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
pub unsafe fn inv_ntt_avx2(a: &mut [i16; N]) {
    short_stages::<true>(a);
    let mut k: usize = 15;

    // len >= 16: use full SIMD
    let mut len: usize = 16;
    while len <= 128 {
        let mut start: usize = 0;
        while start < N {
            let zeta = -ZETAS[k];
            k = k.wrapping_sub(1);
            inv_butterfly_avx2(a, start, len, zeta);
            start += 2 * len;
        }
        len <<= 1;
    }

    // Multiply by N^(-1) in Montgomery form using SIMD
    let inv_n = _mm256_set1_epi16(INV_N_MONT);
    let q = _mm256_set1_epi16(Q);
    let qinv = _mm256_set1_epi16(QINV);

    for i in (0..N).step_by(16) {
        let va = _mm256_loadu_si256(a.as_ptr().add(i).cast());
        let vr = montgomery_mul_16x(inv_n, va, q, qinv);
        _mm256_storeu_si256(a.as_mut_ptr().add(i).cast(), vr);
    }
}

// ============================================================================
// Basemul SIMD operations
// ============================================================================

// packs_epi32 preserves every signed 16-bit value after sign extension.
// The lane-local order lets unpacklo/hi restore the two input vectors.
#[inline(always)]
unsafe fn split_pairs(ptr: *const i16) -> (__m256i, __m256i) {
    let x = _mm256_loadu_si256(ptr.cast());
    let y = _mm256_loadu_si256(ptr.add(16).cast());
    let even = _mm256_packs_epi32(
        _mm256_srai_epi32::<16>(_mm256_slli_epi32::<16>(x)),
        _mm256_srai_epi32::<16>(_mm256_slli_epi32::<16>(y)),
    );
    let odd = _mm256_packs_epi32(_mm256_srai_epi32::<16>(x), _mm256_srai_epi32::<16>(y));
    (even, odd)
}

/// Accumulate 16 independent coefficient pairs per iteration.
///
/// # Safety
/// Requires AVX2 support.
#[target_feature(enable = "avx2")]
pub unsafe fn poly_basemul_acc_avx2(r: &mut [i16; N], a: &[i16; N], b: &[i16; N]) {
    const TABLE: [[i16; 16]; 16] = {
        let mut result = [[0; 16]; 16];
        let mut i = 0;
        while i < N / 2 {
            let lane = i % 16;
            let pos = (lane & 3) + ((lane & 4) << 1) + ((lane & 8) >> 1);
            let z = ZETAS[64 + i / 2];
            let z = if i % 2 == 0 { z } else { -z };
            result[2 * (i / 16)][pos] = z;
            result[2 * (i / 16) + 1][pos] = z.wrapping_mul(QINV);
            i += 1;
        }
        result
    };
    let q = _mm256_set1_epi16(Q);
    let qinv = _mm256_set1_epi16(QINV);
    for i in 0..N / 32 {
        let (a0, a1) = split_pairs(a.as_ptr().add(i * 32));
        let (b0, b1) = split_pairs(b.as_ptr().add(i * 32));
        let z = _mm256_loadu_si256(TABLE[2 * i].as_ptr().cast());
        let scaled = _mm256_loadu_si256(TABLE[2 * i + 1].as_ptr().cast());
        let even = _mm256_add_epi16(
            montgomery_mul_16x(a0, b0, q, qinv),
            mul_twiddle(montgomery_mul_16x(a1, b1, q, qinv), z, scaled),
        );
        let odd = _mm256_add_epi16(
            montgomery_mul_16x(a0, b1, q, qinv),
            montgomery_mul_16x(a1, b0, q, qinv),
        );
        let lo = r.as_mut_ptr().add(i * 32).cast();
        let hi = r.as_mut_ptr().add(i * 32 + 16).cast();
        _mm256_storeu_si256(
            lo,
            _mm256_add_epi16(_mm256_loadu_si256(lo), _mm256_unpacklo_epi16(even, odd)),
        );
        _mm256_storeu_si256(
            hi,
            _mm256_add_epi16(_mm256_loadu_si256(hi), _mm256_unpackhi_epi16(even, odd)),
        );
    }
}

// SAFETY: requires AVX2 and 24 readable bytes. Overlap the two loads
// by eight bytes so the last group never reads past the input.
#[inline(always)]
pub(super) unsafe fn unpack_12(ptr: *const u8) -> __m256i {
    let bytes = _mm256_set_m128i(
        _mm_loadu_si128(ptr.add(8).cast()),
        _mm_loadu_si128(ptr.cast()),
    );
    let order = _mm256_setr_epi8(
        0, 1, 1, 2, 3, 4, 4, 5, 6, 7, 7, 8, 9, 10, 10, 11, 4, 5, 5, 6, 7, 8, 8, 9, 10, 11, 11, 12,
        13, 14, 14, 15,
    );
    let pairs = _mm256_shuffle_epi8(bytes, order);
    _mm256_blend_epi16::<0xaa>(
        _mm256_and_si256(pairs, _mm256_set1_epi16(4095)),
        _mm256_srli_epi16::<4>(pairs),
    )
}

// Two eta-3 coefficients fit in each 12-bit field. Sum the three
// bit planes in parallel, then subtract the adjacent 3-bit counts.
// SAFETY: requires AVX2. Each 24-byte chunk produces 32 coefficients.
#[target_feature(enable = "avx2")]
pub(super) unsafe fn cbd3(bytes: &[u8], coeffs: &mut [i16; N]) {
    debug_assert_eq!(bytes.len(), 192);
    for (src, dst) in bytes.chunks_exact(24).zip(coeffs.chunks_exact_mut(32)) {
        let x = unpack_12(src.as_ptr());
        let mask = _mm256_set1_epi16(0x249);
        let d = _mm256_add_epi16(
            _mm256_and_si256(x, mask),
            _mm256_add_epi16(
                _mm256_and_si256(_mm256_srli_epi16::<1>(x), mask),
                _mm256_and_si256(_mm256_srli_epi16::<2>(x), mask),
            ),
        );
        let diff = |v| {
            _mm256_sub_epi16(
                _mm256_and_si256(v, _mm256_set1_epi16(7)),
                _mm256_and_si256(_mm256_srli_epi16::<3>(v), _mm256_set1_epi16(7)),
            )
        };
        let even = diff(d);
        let odd = diff(_mm256_srli_epi16::<6>(d));
        let lo = _mm256_unpacklo_epi16(even, odd);
        let hi = _mm256_unpackhi_epi16(even, odd);
        _mm256_storeu_si256(
            dst.as_mut_ptr().cast(),
            _mm256_permute2x128_si256::<0x20>(lo, hi),
        );
        _mm256_storeu_si256(
            dst.as_mut_ptr().add(16).cast(),
            _mm256_permute2x128_si256::<0x31>(lo, hi),
        );
    }
}

// SAFETY: requires AVX2. Sixteen groups span exactly 384 bytes and N coefficients.
#[target_feature(enable = "avx2")]
pub(super) unsafe fn decode_12(bytes: &[u8; 384], coeffs: &mut [i16; N]) {
    for i in 0..N / 16 {
        let x = unpack_12(bytes.as_ptr().add(24 * i));
        // Values are below 2q, so unsigned underflow selects x.
        let reduced = _mm256_min_epu16(x, _mm256_sub_epi16(x, _mm256_set1_epi16(Q)));
        _mm256_storeu_si256(coeffs.as_mut_ptr().add(16 * i).cast(), reduced);
    }
}

// SAFETY: requires AVX2. The caller checks that the length is a multiple of 24.
#[target_feature(enable = "avx2")]
pub(super) unsafe fn max_12(bytes: &[u8]) -> u16 {
    let mut max = _mm256_setzero_si256();
    for group in bytes.chunks_exact(24) {
        max = _mm256_max_epu16(max, unpack_12(group.as_ptr()));
    }
    let max = _mm_max_epu16(
        _mm256_castsi256_si128(max),
        _mm256_extracti128_si256::<1>(max),
    );
    // Inverting turns the horizontal minimum into a maximum.
    let min = _mm_minpos_epu16(_mm_xor_si128(max, _mm_set1_epi16(-1)));
    !(_mm_extract_epi16::<0>(min) as u16)
}

// SAFETY: requires AVX2. Each access spans a full group of 16 coefficients.
#[target_feature(enable = "avx2")]
pub(super) unsafe fn reduce(coeffs: &mut [i16; N]) {
    let v = _mm256_set1_epi16(BARRETT_V);
    let q = _mm256_set1_epi16(Q);
    for chunk in coeffs.chunks_exact_mut(16) {
        let ptr = chunk.as_mut_ptr().cast();
        let a = _mm256_loadu_si256(ptr);
        // After taking the signed high half, rounding the remaining ten
        // bits is exactly (a * V + 2^25) >> 26. MULHRS rounds at bit 15.
        let high = _mm256_mulhi_epi16(a, v);
        let t = _mm256_mulhrs_epi16(high, _mm256_set1_epi16(1 << 5));
        _mm256_storeu_si256(ptr, _mm256_sub_epi16(a, _mm256_mullo_epi16(t, q)));
    }
}

// SAFETY: requires AVX2. Each iteration accesses a complete 16-lane group.
#[target_feature(enable = "avx2")]
pub(super) unsafe fn reduce_full(coeffs: &mut [i16; N]) {
    let q = _mm256_set1_epi16(Q);
    for chunk in coeffs.chunks_exact_mut(16) {
        let ptr = chunk.as_mut_ptr().cast();
        let x = barrett_reduce_16x(_mm256_loadu_si256(ptr));
        // The floor quotient leaves values in [0, q], including q for
        // negative multiples. Unsigned minimum maps that endpoint to zero.
        _mm256_storeu_si256(ptr, _mm256_min_epu16(x, _mm256_sub_epi16(x, q)));
    }
}

// SAFETY: requires AVX2.
#[target_feature(enable = "avx2")]
pub(super) unsafe fn to_mont(coeffs: &mut [i16; N]) {
    let r2 = crate::reduce::MONT_R2 as i16;
    let z = _mm256_set1_epi16(r2);
    let scaled = _mm256_set1_epi16(r2.wrapping_mul(QINV));
    for chunk in coeffs.chunks_exact_mut(16) {
        let ptr = chunk.as_mut_ptr().cast();
        _mm256_storeu_si256(ptr, mul_twiddle(_mm256_loadu_si256(ptr), z, scaled));
    }
}

// SAFETY: requires AVX2. Each 16-coefficient input produces exactly 24 bytes.
#[target_feature(enable = "avx2")]
pub(super) unsafe fn encode_12(coeffs: &[i16; N], bytes: &mut [u8; 384]) {
    let order = _mm256_broadcastsi128_si256(_mm_setr_epi8(
        0, 1, 2, 4, 5, 6, 8, 9, 10, 12, 13, 14, -1, -1, -1, -1,
    ));
    for i in 0..N / 16 {
        let x = _mm256_loadu_si256(coeffs.as_ptr().add(i * 16).cast());
        let pairs = _mm256_madd_epi16(x, _mm256_set1_epi32((4096 << 16) | 1));
        let packed = _mm256_shuffle_epi8(pairs, order);
        let lo = _mm256_castsi256_si128(packed);
        let hi = _mm256_extracti128_si256::<1>(packed);
        let dst = bytes.as_mut_ptr().add(i * 24);
        _mm_storeu_si128(dst.cast(), _mm_or_si128(lo, _mm_slli_si128::<12>(hi)));
        _mm_storel_epi64(dst.add(16).cast(), _mm_srli_si128::<4>(hi));
    }
}

// The caller supplies reduced coefficients in (-q, q).
// SAFETY: requires AVX2. Each 16-coefficient group occupies exactly 20 bytes.
#[target_feature(enable = "avx2")]
pub(super) unsafe fn compress_10(coeffs: &[i16; N], bytes: &mut [u8; 320]) {
    let order = _mm256_broadcastsi128_si256(_mm_setr_epi8(
        0, 1, 2, 3, 4, 8, 9, 10, 11, 12, -1, -1, -1, -1, -1, -1,
    ));
    for i in 0..N / 16 {
        let a = _mm256_loadu_si256(coeffs.as_ptr().add(i * 16).cast());
        let x = _mm256_add_epi16(
            a,
            _mm256_and_si256(_mm256_srai_epi16::<15>(a), _mm256_set1_epi16(Q)),
        );
        // 2^32 = 1290167*q + 1353. Center the reciprocal error at q/2.
        // For x in [0,q), every rounded result matches Compress_10 (tested
        // exhaustively). A carry out of bit 31 implements reduction mod 1024.
        let scale = |v| {
            let product = _mm256_mullo_epi32(v, _mm256_set1_epi32(1_290_167));
            _mm256_srli_epi32::<22>(_mm256_add_epi32(
                product,
                _mm256_set1_epi32((1 << 21) + 1353 / 2),
            ))
        };
        let lo = scale(_mm256_unpacklo_epi16(x, _mm256_setzero_si256()));
        let hi = scale(_mm256_unpackhi_epi16(x, _mm256_setzero_si256()));
        let pairs = _mm256_madd_epi16(
            _mm256_packs_epi32(lo, hi),
            _mm256_set1_epi32((1024 << 16) | 1),
        );
        let quads = _mm256_or_si256(
            _mm256_and_si256(pairs, _mm256_set1_epi64x(0xfffff)),
            _mm256_slli_epi64::<20>(_mm256_srli_epi64::<32>(pairs)),
        );
        let packed = _mm256_shuffle_epi8(quads, order);
        let lo = _mm256_castsi256_si128(packed);
        let hi = _mm256_extracti128_si256::<1>(packed);
        let dst = bytes.as_mut_ptr().add(i * 20);
        _mm_storeu_si128(dst.cast(), _mm_or_si128(lo, _mm_slli_si128::<10>(hi)));
        _mm_storeu_si32(dst.add(16).cast(), _mm_srli_si128::<6>(hi));
    }
}

// SAFETY: requires AVX2. Both overlapping loads stay inside the 20-byte group.
#[target_feature(enable = "avx2")]
pub(super) unsafe fn decompress_10(bytes: &[u8; 320], coeffs: &mut [i16; N]) {
    let order = _mm256_setr_epi8(
        0, 1, 1, 2, 2, 3, 3, 4, 5, 6, 6, 7, 7, 8, 8, 9, 6, 7, 7, 8, 8, 9, 9, 10, 11, 12, 12, 13,
        13, 14, 14, 15,
    );
    let shifts = _mm256_set1_epi64x(0x0001_0004_0010_0040);
    for i in 0..N / 16 {
        let src = bytes.as_ptr().add(i * 20);
        let data = _mm256_set_m128i(
            _mm_loadu_si128(src.add(4).cast()),
            _mm_loadu_si128(src.cast()),
        );
        let aligned = _mm256_mullo_epi16(_mm256_shuffle_epi8(data, order), shifts);
        // Position the ten bits at 5..15 for a rounded multiply by q / 2^15.
        let y = _mm256_and_si256(_mm256_srli_epi16::<1>(aligned), _mm256_set1_epi16(0x7fe0));
        let values = _mm256_mulhrs_epi16(y, _mm256_set1_epi16(Q));
        _mm256_storeu_si256(coeffs.as_mut_ptr().add(i * 16).cast(), values);
    }
}

// SAFETY: requires AVX2. Each group has 16 coefficients in (-q, q) and 22 output bytes.
#[target_feature(enable = "avx2")]
pub(super) unsafe fn compress_11(coeffs: &[i16; N], bytes: &mut [u8; 352]) {
    for i in 0..N / 16 {
        let a = _mm256_loadu_si256(coeffs.as_ptr().add(i * 16).cast());
        let x = _mm256_add_epi16(
            a,
            _mm256_and_si256(_mm256_srai_epi16::<15>(a), _mm256_set1_epi16(Q)),
        );
        // 2^32 / q = 1290167 + 1353/q. Adding floor(x/2) keeps the
        // error below 312 for 0 <= x < q, less than half a 1/q step
        // at scale 2^21 (about 315). The rounded result fits in 11 bits.
        let scale = |v| {
            let product = _mm256_mullo_epi32(v, _mm256_set1_epi32(1_290_167));
            let bias = _mm256_add_epi32(_mm256_srli_epi32::<1>(v), _mm256_set1_epi32(1 << 20));
            _mm256_srli_epi32::<21>(_mm256_add_epi32(product, bias))
        };
        let lo = scale(_mm256_unpacklo_epi16(x, _mm256_setzero_si256()));
        let hi = scale(_mm256_unpackhi_epi16(x, _mm256_setzero_si256()));
        let pairs = _mm256_madd_epi16(
            _mm256_packs_epi32(lo, hi),
            _mm256_set1_epi32((2048 << 16) | 1),
        );
        let quads = _mm256_or_si256(
            _mm256_and_si256(pairs, _mm256_set1_epi64x(0x3fffff)),
            _mm256_slli_epi64::<22>(_mm256_srli_epi64::<32>(pairs)),
        );
        // Concatenate two 44-bit groups per 128-bit lane, then two 11-byte lanes.
        let upper = _mm256_slli_epi64::<4>(_mm256_srli_si256::<8>(quads));
        let packed = _mm256_or_si256(
            _mm256_slli_si256::<5>(upper),
            _mm256_blend_epi32::<0xcc>(quads, _mm256_setzero_si256()),
        );
        let lo = _mm256_castsi256_si128(packed);
        let hi = _mm256_extracti128_si256::<1>(packed);
        let dst = bytes.as_mut_ptr().add(i * 22);
        _mm_storeu_si128(dst.cast(), _mm_or_si128(lo, _mm_slli_si128::<11>(hi)));
        _mm_storel_epi64(dst.add(14).cast(), _mm_srli_si128::<3>(hi));
    }
}

// SAFETY: requires AVX2. Both overlapping loads stay inside each 22-byte group.
#[target_feature(enable = "avx2")]
pub(super) unsafe fn decompress_11(bytes: &[u8; 352], coeffs: &mut [i16; N]) {
    // The four 22-bit pairs start at bit offsets 0, 6, 4 and 2 in their first bytes.
    let order = _mm256_setr_epi8(
        0, 1, 2, -1, 2, 3, 4, 5, 5, 6, 7, 8, 8, 9, 10, -1, 5, 6, 7, -1, 7, 8, 9, 10, 10, 11, 12,
        13, 13, 14, 15, -1,
    );
    let shifts = _mm256_setr_epi32(0, 6, 4, 2, 0, 6, 4, 2);
    for i in 0..N / 16 {
        let src = bytes.as_ptr().add(i * 22);
        let data = _mm256_set_m128i(
            _mm_loadu_si128(src.add(6).cast()),
            _mm_loadu_si128(src.cast()),
        );
        let pairs = _mm256_srlv_epi32(_mm256_shuffle_epi8(data, order), shifts);
        let unpacked = _mm256_blend_epi16::<0xaa>(pairs, _mm256_slli_epi32::<5>(pairs));
        let y = _mm256_and_si256(_mm256_slli_epi16::<4>(unpacked), _mm256_set1_epi16(0x7ff0));
        let values = _mm256_mulhrs_epi16(y, _mm256_set1_epi16(Q));
        _mm256_storeu_si256(coeffs.as_mut_ptr().add(i * 16).cast(), values);
    }
}

// Compress_1 is symmetric under negation modulo q. For coefficients in
// (-q, q), the bit is set exactly when q/4 < |x| < 3q/4.
// SAFETY: requires AVX2. Each load reads one full group of 16 coefficients.
#[target_feature(enable = "avx2")]
pub(super) unsafe fn decode_message(coeffs: &[i16; N], m: &mut [u8; 32]) {
    let lower = _mm256_set1_epi16(Q / 4);
    let upper = _mm256_set1_epi16(3 * Q / 4 + 1);
    for (src, dst) in coeffs.chunks_exact(16).zip(m.chunks_exact_mut(2)) {
        let x = _mm256_abs_epi16(_mm256_loadu_si256(src.as_ptr().cast()));
        let bits = _mm256_and_si256(_mm256_cmpgt_epi16(x, lower), _mm256_cmpgt_epi16(upper, x));
        let lo = _mm256_castsi256_si128(bits);
        let hi = _mm256_extracti128_si256::<1>(bits);
        let mask = _mm_movemask_epi8(_mm_packs_epi16(lo, hi)) as u16;
        dst.copy_from_slice(&mask.to_le_bytes());
    }
}

// SAFETY: requires AVX2. Each pair of bytes expands to 16 coefficients.
#[target_feature(enable = "avx2")]
pub(super) unsafe fn expand_message(m: &[u8; 32], coeffs: &mut [i16; N]) {
    // Move a different message bit to each sign bit using fixed multipliers.
    let shifts = _mm256_setr_epi16(
        i16::MIN,
        16384,
        8192,
        4096,
        2048,
        1024,
        512,
        256,
        128,
        64,
        32,
        16,
        8,
        4,
        2,
        1,
    );
    for i in 0..N / 16 {
        let x = _mm256_set1_epi16(i16::from_le_bytes([m[2 * i], m[2 * i + 1]]));
        let mask = _mm256_srai_epi16::<15>(_mm256_mullo_epi16(x, shifts));
        let values = _mm256_and_si256(mask, _mm256_set1_epi16((Q + 1) / 2));
        _mm256_storeu_si256(coeffs.as_mut_ptr().add(i * 16).cast(), values);
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn test_montgomery_mul_16x_equivalence() {
        if !super::super::has_avx2() {
            return; // Skip if AVX2 not available
        }

        let a: [i16; 16] = [
            123, 234, 345, 456, 567, 678, 789, 890, 901, 1012, 1123, 1234, 1345, 1456, 1567, 1678,
        ];
        let b: [i16; 16] = [
            111, 222, 333, 444, 555, 666, 777, 888, 999, 1110, 1221, 1332, 1443, 1554, 1665, 1776,
        ];

        // Scalar reference
        let mut expected = [0i16; 16];
        for i in 0..16 {
            expected[i] = crate::reduce::montgomery_mul(a[i], b[i]);
        }

        // SIMD version
        let mut result = [0i16; 16];
        unsafe {
            let va = _mm256_loadu_si256(a.as_ptr().cast());
            let vb = _mm256_loadu_si256(b.as_ptr().cast());
            let q = _mm256_set1_epi16(Q);
            let qinv = _mm256_set1_epi16(QINV);
            let vr = montgomery_mul_16x(va, vb, q, qinv);
            _mm256_storeu_si256(result.as_mut_ptr().cast(), vr);
        }

        assert_eq!(expected, result);
    }

    #[test]
    fn test_ntt_simd_equivalence() {
        if !super::super::has_avx2() {
            return;
        }

        // Create test polynomial
        let mut poly_simd = [0i16; N];
        let mut poly_scalar = [0i16; N];
        for i in 0..N {
            let val = ((i * 17 + 31) % 3329) as i16;
            poly_simd[i] = val;
            poly_scalar[i] = val;
        }

        // SIMD NTT
        unsafe {
            ntt_avx2(&mut poly_simd);
        }

        // Scalar NTT (call scalar function directly to avoid SIMD dispatch)
        crate::ntt::ntt_scalar(&mut poly_scalar);

        assert_eq!(poly_simd, poly_scalar, "NTT SIMD vs scalar mismatch");
    }

    #[test]
    fn test_inv_ntt_simd_equivalence() {
        if !super::super::has_avx2() {
            return;
        }

        // Create test polynomial in NTT domain
        let mut poly_simd = [0i16; N];
        let mut poly_scalar = [0i16; N];
        for i in 0..N {
            let val = ((i * 23 + 47) % 3329) as i16;
            poly_simd[i] = val;
            poly_scalar[i] = val;
        }

        // SIMD inverse NTT
        unsafe {
            inv_ntt_avx2(&mut poly_simd);
        }

        // Scalar inverse NTT (call scalar function directly to avoid SIMD dispatch)
        crate::ntt::inv_ntt_scalar(&mut poly_scalar);

        // Compare mod Q (SIMD and scalar may use different canonical forms)
        for i in 0..N {
            let simd_val = crate::reduce::barrett_reduce_full(poly_simd[i]);
            let scalar_val = crate::reduce::barrett_reduce_full(poly_scalar[i]);
            assert_eq!(
                simd_val, scalar_val,
                "INVNTT SIMD vs scalar mismatch at index {}: {} vs {}",
                i, poly_simd[i], poly_scalar[i]
            );
        }
    }

    #[test]
    fn test_ntt_roundtrip() {
        if !super::super::has_avx2() {
            return;
        }

        // Create test polynomial
        let mut poly = [0i16; N];
        for (i, coeff) in poly.iter_mut().enumerate() {
            *coeff = ((i * 13 + 7) % 3329) as i16;
        }
        let original = poly;

        // Forward NTT then inverse NTT
        unsafe {
            ntt_avx2(&mut poly);
            inv_ntt_avx2(&mut poly);
        }

        // Result should match original (after from_mont conversion)
        for (i, (&coeff, &orig)) in poly.iter().zip(original.iter()).enumerate() {
            let result = crate::reduce::barrett_reduce_full(crate::reduce::from_mont(coeff));
            let expected = crate::reduce::barrett_reduce_full(orig);
            assert_eq!(result, expected, "Roundtrip mismatch at index {}", i);
        }
    }

    #[test]
    fn test_poly_basemul_acc_simd_equivalence() {
        if !super::super::has_avx2() {
            return;
        }

        // Create test polynomials in NTT domain
        let mut a = [0i16; N];
        let mut b = [0i16; N];
        for i in 0..N {
            a[i] = ((i * 17 + 31) % 3329) as i16;
            b[i] = ((i * 23 + 47) % 3329) as i16;
        }

        let initial = core::array::from_fn(|i| (i as i16).wrapping_mul(971));
        let mut r_simd = initial;
        unsafe {
            poly_basemul_acc_avx2(&mut r_simd, &a, &b);
        }

        // Scalar version
        let mut r_scalar = initial;
        let a_poly = crate::poly::Poly::from_coeffs(a);
        let b_poly = crate::poly::Poly::from_coeffs(b);
        let mut r_poly = crate::poly::Poly::from_coeffs(r_scalar);
        crate::poly::poly_basemul_acc_scalar(&mut r_poly, &a_poly, &b_poly);
        r_scalar = r_poly.coeffs;

        // Compare mod Q (values may differ by multiples of q)
        for i in 0..N {
            let simd_val = crate::reduce::barrett_reduce_full(r_simd[i]);
            let scalar_val = crate::reduce::barrett_reduce_full(r_scalar[i]);
            assert_eq!(
                simd_val, scalar_val,
                "poly_basemul_acc SIMD vs scalar mismatch at index {}: {} vs {}",
                i, r_simd[i], r_scalar[i]
            );
        }
    }
}
