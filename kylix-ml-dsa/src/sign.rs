//! Core ML-DSA signing algorithms
//!
//! Implements KeyGen, Sign, Verify per FIPS 204.

#[cfg(all(
    not(feature = "std"),
    any(feature = "ml-dsa-44", feature = "ml-dsa-65", feature = "ml-dsa-87")
))]
use alloc::boxed::Box;
#[cfg(not(feature = "std"))]
use alloc::{vec, vec::Vec};

use crate::hash::{h2, hash_message_parts, hash_pk, Shake128Xof};
use crate::packing::*;
use crate::poly::{Poly, N};
use crate::polyvec::{Matrix, MatrixRows, PolyVecK, PolyVecL};
#[cfg(test)]
use crate::reduce::freeze;
use crate::reduce::{caddq, Q};
use crate::rounding::{highbits, lowbits, make_hint, power2round, use_hint, D};
use crate::sample::{sample_eta, sample_in_ball, sample_mask, sample_ntt, EtaCheck};

#[cfg(any(feature = "ml-dsa-44", feature = "ml-dsa-65", feature = "ml-dsa-87"))]
use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroizing;

// ---------------------------------------------------------------------------
// Compile-time parameter guards
// ---------------------------------------------------------------------------

// `parse_z` and `encode_z` dispatch on runtime `gamma1_bits` values
// that always originate from the const generics below, and
// `signature_layout` picks 19 bits for anything that is not 2^17 -- a wrong
// parameter set would silently produce a mis-sized signature. Forcing these
// associated constants at every generic entry point turns that into a compile
// error. The runtime `unreachable!` arms are kept as defence in depth.

/// Compile-time guard for the mask bound (`gamma1_bits` dispatch).
struct Gamma1Check<const GAMMA1: i32>;

impl<const GAMMA1: i32> Gamma1Check<GAMMA1> {
    const SUPPORTED: () = assert!(
        GAMMA1 == (1 << 17) || GAMMA1 == (1 << 19),
        "unsupported GAMMA1: FIPS 204 defines only 2^17 and 2^19"
    );
}

/// Compile-time guard for the low-order rounding range (`w1` encoding dispatch).
struct Gamma2Check<const GAMMA2: i32>;

impl<const GAMMA2: i32> Gamma2Check<GAMMA2> {
    const SUPPORTED: () = assert!(
        GAMMA2 == 261_888 || GAMMA2 == 95_232,
        "unsupported GAMMA2: FIPS 204 defines only (Q-1)/32 and (Q-1)/88"
    );
}

// ---------------------------------------------------------------------------
// Helper functions
// ---------------------------------------------------------------------------

/// Validate hint encoding per FIPS 204 canonical requirements.
///
/// Checks that hint positions are within bounds, strictly increasing per
/// polynomial, and unused slots are zero. Returns total hint count if valid,
/// `None` if invalid.
fn validate_hints<const K: usize, const OMEGA: usize>(h: &[u8]) -> Option<usize> {
    if h.len() != OMEGA + K {
        return None;
    }

    let mut hint_count = 0;
    for i in 0..K {
        let start = if i == 0 { 0 } else { h[OMEGA + i - 1] as usize };
        let end = h[OMEGA + i] as usize;

        if end > OMEGA || end < start {
            return None;
        }

        let mut prev_pos: Option<u8> = None;
        for idx in start..end {
            let pos = h[idx];
            if pos as usize >= N {
                return None;
            }
            if let Some(p) = prev_pos {
                if pos <= p {
                    return None;
                }
            }
            prev_pos = Some(pos);
        }

        hint_count = end;
    }

    // Verify unused hint slots are zero (canonical encoding per FIPS 204).
    // This prevents signature malleability where non-zero padding would be ignored.
    for i in hint_count..OMEGA {
        if h[i] != 0 {
            return None;
        }
    }

    Some(hint_count)
}

/// Apply the validated, strictly increasing hints to canonical w' and
/// encode each polynomial directly into the hash input.
fn encode_hinted<'a, const K: usize, const OMEGA: usize, const G: i32>(
    w: &mut PolyVecK<K>,
    h: &[u8],
    scratch: &'a mut [[u8; 192]; K],
) -> &'a [u8] {
    let stride = if G == 261_888 { 128 } else { 192 };
    let encoded = &mut scratch.as_flattened_mut()[..K * stride];
    // Reuse the signing encoder with a single polynomial of scratch.
    #[cfg(all(feature = "simd", target_arch = "x86_64"))]
    let mut high = Poly::zero();
    let mut start = 0;
    for ((p, &end), out) in w
        .polys
        .iter_mut()
        .zip(&h[OMEGA..])
        .zip(encoded.chunks_exact_mut(stride))
    {
        let positions = &h[start..end as usize];
        start = end as usize;
        // Each validated public index occurs once. HighBits(k * 2G) = k
        // for every possible UseHint result, including wraparound to zero.
        for &index in positions {
            let x = &mut p.coeffs[index as usize];
            *x = use_hint(1, *x, G) * (2 * G);
        }
        #[cfg(all(feature = "simd", target_arch = "x86_64"))]
        if crate::simd::rounding::encode::<G>(p, &mut high, out) {
            continue;
        }
        for x in &mut p.coeffs {
            *x = highbits(*x, G);
        }
        pack_w1(p, G, out);
    }
    encoded
}

#[cfg(test)]
/// Encode w1 polynomial vector for hashing.
///
/// The encoding length depends on the ML-DSA parameter set via `gamma2`:
/// - `(Q - 1) / 32 = 261_888` → 128 bytes per polynomial (ML-DSA-65/87)
/// - `(Q - 1) / 88 =  95_232` → 192 bytes per polynomial (ML-DSA-44)
fn encode_w1<const K: usize>(w1: &PolyVecK<K>, gamma2: i32) -> Vec<u8> {
    let w1_bytes = match gamma2 {
        261_888 => 128,
        95_232 => 192,
        _ => unreachable!("encode_w1: unsupported gamma2 value {gamma2}"),
    };
    let mut w1_encoded = vec![0u8; K * w1_bytes];
    for i in 0..K {
        pack_w1(
            &w1.polys[i],
            gamma2,
            &mut w1_encoded[i * w1_bytes..(i + 1) * w1_bytes],
        );
    }
    w1_encoded
}

/// Parse z vector from signature bytes.
///
/// # Panics
///
/// Panics if `sig` is shorter than `c_tilde_bytes + L * z_bytes`.
/// Callers must validate signature length before calling this function.
fn parse_z<const L: usize>(
    sig: &[u8],
    c_tilde_bytes: usize,
    gamma1_bits: u32,
    z_bytes: usize,
) -> PolyVecL<L> {
    assert!(
        sig.len() >= c_tilde_bytes + L * z_bytes,
        "parse_z: sig too short ({} < {})",
        sig.len(),
        c_tilde_bytes + L * z_bytes
    );
    let mut z = PolyVecL::<L>::zero();
    for i in 0..L {
        let offset = c_tilde_bytes + i * z_bytes;
        match gamma1_bits {
            17 => unpack_z_17(&sig[offset..offset + z_bytes], &mut z.polys[i]),
            19 => unpack_z_19(&sig[offset..offset + z_bytes], &mut z.polys[i]),
            _ => unreachable!("parse_z: unsupported gamma1_bits {gamma1_bits}"),
        }
    }
    z
}

/// Convert a rejection-sampling attempt and polynomial index into a mask nonce.
///
/// Returns `None` if the nonce would overflow the 16-bit domain used by
/// `ExpandMask`.
fn mask_nonce<const L: usize>(kappa: u32, poly_index: usize) -> Option<u16> {
    let base_nonce = kappa.checked_mul(L as u32)?;
    let nonce = base_nonce.checked_add(poly_index as u32)?;
    u16::try_from(nonce).ok()
}

// The inverse transform finishes with a Montgomery multiplication by
// 41978, so its output has magnitude <= Q/2 + 20989. Adding a mask
// (at most 2^19) leaves ample headroom for a signed subtraction.
// Only the aggregate rejection decision crosses the Choice barrier.
fn centered_norm(polys: &[Poly], bound: i32) -> bool {
    use subtle::ConstantTimeEq;
    if bound <= 0 {
        return false;
    }
    #[cfg(all(
        feature = "simd",
        any(
            target_arch = "x86_64",
            all(target_arch = "aarch64", target_feature = "neon")
        )
    ))]
    if let Some(pass) = crate::simd::norm::check(polys, bound) {
        return bool::from(pass);
    }
    let mut failures = 0;
    for poly in polys {
        for &c in &poly.coeffs {
            let sign = c >> 31;
            let magnitude = (c ^ sign).wrapping_sub(sign);
            failures |= (bound - 1).wrapping_sub(magnitude);
        }
    }
    bool::from((failures >> 31).ct_eq(&0))
}

// One canonical coefficient plus or minus a centered inverse transform.
#[inline]
fn canonical_sum(x: i32) -> i32 {
    caddq(caddq(x) - Q)
}

fn expand_masks(seed: &[u8; 64], base: u16, bits: u32, out: &mut [Poly]) {
    #[cfg(all(
        feature = "simd",
        target_endian = "little",
        any(
            target_arch = "x86_64",
            all(target_arch = "aarch64", target_feature = "neon")
        )
    ))]
    if crate::simd::xof::masks(seed, base, bits, out) {
        return;
    }
    for (i, poly) in out.iter_mut().enumerate() {
        sample_mask(seed, base + i as u16, bits, poly);
    }
}

/// Compute MakeHint vector for the signature.
///
/// Writes hint encoding into `h` (length `OMEGA + K`). Returns `Some(())`
/// on success, or `None` if too many hints (caller should retry with a new mask).
fn compute_hints<const K: usize, const OMEGA: usize>(
    w: &PolyVecK<K>,
    w1: &PolyVecK<K>,
    ct0: &PolyVecK<K>,
    gamma2: i32,
    h: &mut [u8],
) -> Option<()> {
    debug_assert_eq!(h.len(), OMEGA + K);
    // Count every hint before emitting positions. Rejected attempts never
    // branch on individual positions, and the accepted bitmap is public.
    let mut bits = Zeroizing::new([[0u32; N / 32]; K]);
    let mut count = 0;
    for (i, row) in bits.iter_mut().enumerate() {
        #[cfg(all(feature = "simd", target_arch = "x86_64"))]
        if crate::simd::rounding::hints(&w.polys[i], &w1.polys[i], &ct0.polys[i], gamma2, row) {
            count += row
                .iter()
                .map(|word| word.count_ones() as usize)
                .sum::<usize>();
            continue;
        }
        for (group, word) in row.iter_mut().enumerate() {
            let mut mask = 0u32;
            for lane in 0..32 {
                let j = group * 32 + lane;
                let r = canonical_sum(w.polys[i].coeffs[j] + ct0.polys[i].coeffs[j]);
                let hint = make_hint(w1.polys[i].coeffs[j], r, gamma2);
                mask |= (hint as u32) << lane;
            }
            *word = mask;
            count += mask.count_ones() as usize;
        }
    }
    use subtle::ConstantTimeGreater;
    if bool::from((count as u64).ct_gt(&(OMEGA as u64))) {
        return None;
    }
    h.fill(0);
    let mut pos = 0;
    for (i, row) in bits.iter().enumerate() {
        for (group, &word) in row.iter().enumerate() {
            let mut mask = word;
            while mask != 0 {
                h[pos] = (group * 32 + mask.trailing_zeros() as usize) as u8;
                pos += 1;
                mask &= mask - 1;
            }
        }
        h[OMEGA + i] = pos as u8;
    }

    Some(())
}

const fn z_bytes_per_poly(gamma1_bits: u32) -> usize {
    match gamma1_bits {
        17 => 576,
        19 => 640,
        _ => unreachable!(),
    }
}

/// Pack the accepted, centered z coefficients into the signature.
fn encode_z<const L: usize>(z: &PolyVecL<L>, packed: &mut [u8], gamma1_bits: u32) {
    let pack = match gamma1_bits {
        17 => pack_z_17,
        19 => pack_z_19,
        _ => unreachable!("encode_z: unsupported gamma1_bits {gamma1_bits}"),
    };
    let z_bytes = z_bytes_per_poly(gamma1_bits);
    assert_eq!(packed.len(), L * z_bytes, "z length mismatch");
    for (poly, dst) in z.polys.iter().zip(packed.chunks_exact_mut(z_bytes)) {
        pack(poly, dst);
    }
}

// ---------------------------------------------------------------------------
// Expanded verification
// ---------------------------------------------------------------------------

/// Expanded verification key with pre-computed values for fast repeated verification.
///
/// This structure stores pre-computed values that would otherwise be
/// recomputed on every `verify()` call:
/// - `a_hat`: Expanded matrix A in NTT domain
/// - `t1_2d_hat`: t1 * 2^D in NTT domain
/// - `tr`: Hash of public key (H(pk))
///
/// # Usage
///
/// ```ignore
/// let pk = VerificationKey::from_bytes(&pk_bytes)?;
/// let expanded = pk.expand()?;
///
/// // Fast repeated verification of multiple signatures
/// for (msg, sig) in messages_and_signatures {
///     MlDsa65::verify_expanded(&expanded, msg, &sig)?;
/// }
/// ```
///
/// # Performance
///
/// Timings vary by parameter set. Example for ML-DSA-65:
///
/// | Operation | Time |
/// |-----------|------|
/// | `expand()` | ~68 µs |
/// | `verify_expanded()` | ~38 µs |
/// | `verify()` (regular) | ~101 µs |
///
/// Break-even point: 2 verifications with the same key.
pub struct ExpandedVerificationKey<const K: usize, const L: usize> {
    /// Expanded matrix A in NTT domain
    pub(crate) a_hat: Matrix<K, L>,
    /// t1 * 2^D in NTT domain
    pub(crate) t1_2d_hat: PolyVecK<K>,
    /// Hash of public key: tr = H(pk)
    pub(crate) tr: [u8; 64],
}

/// Decode the public key after rho and transform t1 * 2^D.
fn decode_t1_hat<const K: usize>(encoded: &[u8]) -> PolyVecK<K> {
    debug_assert_eq!(encoded.len(), 320 * K);
    let mut t1 = PolyVecK::<K>::zero();
    for (bytes, p) in encoded.chunks_exact(320).zip(&mut t1.polys) {
        #[cfg(all(feature = "simd", target_arch = "x86_64"))]
        if crate::simd::unpack::scaled_t1(bytes, p) {
            continue;
        }
        unpack_t1(bytes, p);
        p.shift_left(D);
    }
    t1.ntt();
    t1
}

/// Expand a verification key for fast repeated verification.
///
/// Pre-computes:
/// - `expand_a()`: K×L polynomials from SHAKE128 (most expensive)
/// - `hash_pk()`: SHA3-512 hash of public key
/// - `t1 * 2^D` in NTT domain
#[allow(clippy::expect_used)] // infallible: slice sizes guaranteed by pk length check
pub fn expand_verification_key<const K: usize, const L: usize>(
    pk: &[u8],
) -> Option<ExpandedVerificationKey<K, L>> {
    if pk.len() != 32 + K * 320 {
        return None;
    }

    // Parse rho from public key
    let rho: [u8; 32] = pk[0..32]
        .try_into()
        .expect("infallible: rho slice is 32 bytes after pk length check");

    // Pre-compute expand_a
    let a_hat = expand_a::<K, L>(&rho);

    let t1_2d_hat = decode_t1_hat::<K>(&pk[32..]);

    // Pre-compute tr = H(pk)
    let tr = hash_pk(pk);

    Some(ExpandedVerificationKey {
        a_hat,
        t1_2d_hat,
        tr,
    })
}

/// ML-DSA Verify using pre-expanded verification key.
///
/// This is faster than `ml_dsa_verify` when verifying multiple signatures
/// with the same public key.
pub fn ml_dsa_verify_expanded<
    const K: usize,
    const L: usize,
    const BETA: i32,
    const GAMMA1: i32,
    const GAMMA2: i32,
    const TAU: usize,
    const OMEGA: usize,
    const C_TILDE_BYTES: usize,
>(
    expanded: &ExpandedVerificationKey<K, L>,
    message: &[u8],
    sig: &[u8],
) -> bool {
    ml_dsa_verify_expanded_with_prefix::<K, L, BETA, GAMMA1, GAMMA2, TAU, OMEGA, C_TILDE_BYTES>(
        expanded,
        &[],
        message,
        sig,
    )
}

/// Derived signature-encoding lengths: (`gamma1_bits`, `z_bytes`, `expected_sig_len`).
const fn signature_layout<
    const K: usize,
    const L: usize,
    const GAMMA1: i32,
    const OMEGA: usize,
    const C_TILDE_BYTES: usize,
>() -> (u32, usize, usize) {
    let gamma1_bits: u32 = if GAMMA1 == (1 << 17) { 17 } else { 19 };
    let z_bytes = z_bytes_per_poly(gamma1_bits);
    (
        gamma1_bits,
        z_bytes,
        C_TILDE_BYTES + L * z_bytes + OMEGA + K,
    )
}

/// Structurally valid signature: length-checked, z parsed and norm-checked,
/// hint encoding checked for FIPS 204 canonicality.
pub(crate) struct ParsedSignature<'a, const L: usize> {
    c_tilde: &'a [u8],
    z: PolyVecL<L>,
    h: &'a [u8],
}

/// Cheap structural validation of a signature: length, z norm, hint canonicality.
///
/// Runs before any expensive key expansion so that malformed signatures are
/// rejected without forcing SHAKE work.
pub(crate) fn parse_and_validate_signature<
    const K: usize,
    const L: usize,
    const BETA: i32,
    const GAMMA1: i32,
    const OMEGA: usize,
    const C_TILDE_BYTES: usize,
>(
    sig: &[u8],
) -> Option<ParsedSignature<'_, L>> {
    let () = Gamma1Check::<GAMMA1>::SUPPORTED;

    let (gamma1_bits, z_bytes, expected_sig_len) =
        signature_layout::<K, L, GAMMA1, OMEGA, C_TILDE_BYTES>();

    if sig.len() != expected_sig_len {
        return None;
    }

    let c_tilde = &sig[0..C_TILDE_BYTES];
    let z = parse_z::<L>(sig, C_TILDE_BYTES, gamma1_bits, z_bytes);

    let h_start = C_TILDE_BYTES + L * z_bytes;
    let h = &sig[h_start..];

    if !centered_norm(&z.polys, GAMMA1 - BETA) {
        return None;
    }

    validate_hints::<K, OMEGA>(h)?;

    Some(ParsedSignature { c_tilde, z, h })
}

/// Mathematical half of ML-DSA verification, shared by the plain and
/// pre-expanded entry points.
///
/// `t1_2d_hat` is t1 * 2^D in the NTT domain.
fn verify_core<
    const K: usize,
    const L: usize,
    const GAMMA2: i32,
    const TAU: usize,
    const OMEGA: usize,
    const C_TILDE_BYTES: usize,
>(
    mu: &[u8; 64],
    a_hat: &Matrix<K, L>,
    t1_2d_hat: &PolyVecK<K>,
    mut parsed: ParsedSignature<'_, L>,
) -> bool {
    let () = Gamma2Check::<GAMMA2>::SUPPORTED;

    // c = SampleInBall(c_tilde)
    let mut c_hat = Poly::zero();
    sample_in_ball(parsed.c_tilde, TAU, &mut c_hat);

    // NTT of c, z
    c_hat.ntt();

    parsed.z.ntt();

    // w' = A*z - c * (t1 * 2^d) (in NTT domain)
    let mut w_prime = PolyVecK::zero();
    a_hat.mul_for_verify(&parsed.z, &c_hat, t1_2d_hat, &mut w_prime);
    w_prime.inv_ntt();
    w_prime.caddq();

    // Apply hints to get w'1
    let mut scratch = [[0u8; 192]; K];
    let w1_encoded = encode_hinted::<K, OMEGA, GAMMA2>(&mut w_prime, parsed.h, &mut scratch);

    // c_tilde' = H(mu || w1Encode(w'1))
    let mut c_tilde_prime = [0u8; 64];
    h2(mu, w1_encoded, &mut c_tilde_prime);

    // Verify c_tilde == c_tilde'
    parsed.c_tilde == &c_tilde_prime[..C_TILDE_BYTES]
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn ml_dsa_verify_expanded_with_prefix<
    const K: usize,
    const L: usize,
    const BETA: i32,
    const GAMMA1: i32,
    const GAMMA2: i32,
    const TAU: usize,
    const OMEGA: usize,
    const C_TILDE_BYTES: usize,
>(
    expanded: &ExpandedVerificationKey<K, L>,
    message_prefix: &[u8],
    message: &[u8],
    sig: &[u8],
) -> bool {
    let Some(parsed) =
        parse_and_validate_signature::<K, L, BETA, GAMMA1, OMEGA, C_TILDE_BYTES>(sig)
    else {
        return false;
    };

    let mu = hash_message_parts(&expanded.tr, message_prefix, message);
    verify_core::<K, L, GAMMA2, TAU, OMEGA, C_TILDE_BYTES>(
        &mu,
        &expanded.a_hat,
        &expanded.t1_2d_hat,
        parsed,
    )
}

// ---------------------------------------------------------------------------
// Key generation helpers
// ---------------------------------------------------------------------------

/// Expand matrix A from seed rho.
pub fn expand_a<const K: usize, const L: usize>(rho: &[u8; 32]) -> Matrix<K, L> {
    let mut a = Matrix::<K, L>::zero();
    expand_a_into(rho, &mut a.rows);
    a
}

// Fill the caller's matrix directly. Returning a separate matrix from
// each dispatch arm can copy up to 56 KiB after expansion.
fn expand_a_into<const K: usize, const L: usize>(rho: &[u8; 32], a: &mut MatrixRows<K, L>) {
    #[cfg(all(
        feature = "simd",
        target_endian = "little",
        any(
            target_arch = "x86_64",
            all(target_arch = "aarch64", target_feature = "neon")
        )
    ))]
    if crate::simd::xof::matrix(rho, a) {
        return;
    }

    for i in 0..K {
        for j in 0..L {
            let mut xof = Shake128Xof::new(rho, i as u8, j as u8);
            a[i].polys[j] = sample_ntt(&mut xof);
        }
    }
}

/// Expand secret vectors s1, s2 from seed rho'.
///
/// The returned vectors are secret and are not wiped on drop; the caller is
/// responsible for wiping them.
pub fn expand_s<const K: usize, const L: usize, const ETA: usize>(
    rho_prime: &[u8],
) -> (PolyVecL<L>, PolyVecK<K>) {
    let mut s1 = PolyVecL::<L>::zero();
    let mut s2 = PolyVecK::<K>::zero();
    expand_s_into::<K, L, ETA>(rho_prime, &mut s1, &mut s2);
    (s1, s2)
}

pub(crate) fn expand_s_into<const K: usize, const L: usize, const ETA: usize>(
    rho_prime: &[u8],
    s1: &mut PolyVecL<L>,
    s2: &mut PolyVecK<K>,
) {
    #[cfg(all(
        feature = "simd",
        target_endian = "little",
        any(
            target_arch = "x86_64",
            all(target_arch = "aarch64", target_feature = "neon")
        )
    ))]
    if let Ok(seed) = rho_prime.try_into() {
        if crate::simd::xof::noise::<ETA>(seed, &mut s1.polys, &mut s2.polys) {
            return;
        }
    }
    for i in 0..L {
        sample_eta::<ETA>(rho_prime, i as u16, &mut s1.polys[i]);
    }

    for i in 0..K {
        sample_eta::<ETA>(rho_prime, (L + i) as u16, &mut s2.polys[i]);
    }
}

// ---------------------------------------------------------------------------
// ML-DSA.KeyGen (Algorithm 1)
// ---------------------------------------------------------------------------

const fn packed_eta_bytes<const ETA: usize>() -> usize {
    let () = EtaCheck::<ETA>::SUPPORTED;
    if ETA == 2 {
        96
    } else {
        128
    }
}

/// ML-DSA Key Generation (Algorithm 1 - ML-DSA.KeyGen_internal)
///
/// Returns (sk, pk) where:
/// - sk = (rho, K, tr, s1, s2, t0)
/// - pk = (rho, t1)
pub fn ml_dsa_keygen<const K: usize, const L: usize, const ETA: usize>(
    xi: &[u8; 32],
) -> (Vec<u8>, Vec<u8>) {
    let eta_bytes = packed_eta_bytes::<ETA>();
    let mut sk = vec![0u8; 32 + 32 + 64 + (L + K) * eta_bytes + K * 416];
    let mut pk = vec![0u8; 32 + K * 320];
    ml_dsa_keygen_into::<K, L, ETA>(xi, &mut sk, &mut pk);
    (sk, pk)
}

pub(crate) fn ml_dsa_keygen_into<const K: usize, const L: usize, const ETA: usize>(
    xi: &[u8; 32],
    sk: &mut [u8],
    pk: &mut [u8],
) {
    let eta_bytes = packed_eta_bytes::<ETA>();

    // Checked before the first write so a wrong-sized buffer cannot panic
    // with key bytes already in it.
    assert!(sk.len() == 32 + 32 + 64 + (L + K) * eta_bytes + K * 416 && pk.len() == 32 + K * 320);

    // 1. Expand seed with domain separation: (rho, rho', K) = H(xi || k || l, 128)
    // Per FIPS 204 Algorithm 1, step 1
    let mut expanded = Zeroizing::new([0u8; 128]);
    h2(xi, &[K as u8, L as u8], &mut *expanded);

    let mut rho = [0u8; 32];
    let mut rho_prime = Zeroizing::new([0u8; 64]);
    let mut key_k = Zeroizing::new([0u8; 32]);

    rho.copy_from_slice(&expanded[0..32]);
    rho_prime.copy_from_slice(&expanded[32..96]);
    key_k.copy_from_slice(&expanded[96..128]);

    // 2. Sample secret vectors s1, s2
    let mut s1 = Zeroizing::new(PolyVecL::<L>::zero());
    let mut s2 = Zeroizing::new(PolyVecK::<K>::zero());
    expand_s_into::<K, L, ETA>(&*rho_prime, &mut s1, &mut s2);

    // 3-6. Compute the public key, tr = H(pk) and t0
    let mut t0 = Zeroizing::new(PolyVecK::<K>::zero());
    let tr = public_key_into(&rho, &s1, &s2, pk, &mut t0);

    // 7. Pack secret key: sk = rho || K || tr || s1 || s2 || t0
    let (sk_rho, rest) = sk.split_at_mut(32);
    let (sk_key, rest) = rest.split_at_mut(32);
    let (sk_tr, rest) = rest.split_at_mut(64);
    let (sk_s1, rest) = rest.split_at_mut(L * eta_bytes);
    let (sk_s2, sk_t0) = rest.split_at_mut(K * eta_bytes);

    sk_rho.copy_from_slice(&rho);
    sk_key.copy_from_slice(&*key_k);
    sk_tr.copy_from_slice(&tr);

    for (poly, out) in s1.polys.iter().zip(sk_s1.chunks_exact_mut(eta_bytes)) {
        if ETA == 2 {
            pack_eta2(poly, out);
        } else {
            pack_eta4(poly, out);
        }
    }

    for (poly, out) in s2.polys.iter().zip(sk_s2.chunks_exact_mut(eta_bytes)) {
        if ETA == 2 {
            pack_eta2(poly, out);
        } else {
            pack_eta4(poly, out);
        }
    }

    for (poly, out) in t0.polys.iter().zip(sk_t0.chunks_exact_mut(416)) {
        pack_t0(poly, out);
    }
}

/// Writes pk = rho || t1, leaves t0 in `t` and returns tr = H(pk).
fn public_key_into<const K: usize, const L: usize>(
    rho: &[u8; 32],
    s1: &PolyVecL<L>,
    s2: &PolyVecK<K>,
    pk: &mut [u8],
    t: &mut PolyVecK<K>,
) -> [u8; 64] {
    let mut a = Matrix::<K, L>::zero();
    expand_a_into(rho, &mut a.rows);

    // Copied in place: `s1.clone()` builds the copy in a stack temporary that
    // is moved into the `Zeroizing` and left unwiped (seen in release asm).
    let mut s1_ntt = Zeroizing::new(PolyVecL::<L>::zero());
    for (dst, src) in s1_ntt.polys.iter_mut().zip(s1.polys.iter()) {
        dst.coeffs.copy_from_slice(&src.coeffs);
    }
    s1_ntt.ntt();

    Matrix::mul_for_inverse(&a.rows, &s1_ntt, t);
    t.inv_ntt();
    // Add s2 before normalizing. The final inverse multiplication
    // bounds |t| by Q/2 + 20989 and |s2| <= 11 (imported), so one caddq suffices.
    // Keep the low bits in the wiped product buffer.
    let (pk_rho, pk_t1) = pk.split_at_mut(32);
    pk_rho.copy_from_slice(rho);
    let mut high = Poly::zero();
    for ((low, noise), out) in t
        .polys
        .iter_mut()
        .zip(&s2.polys)
        .zip(pk_t1.chunks_exact_mut(320))
    {
        for j in 0..N {
            let x = caddq(low.coeffs[j] + noise.coeffs[j]);
            (high.coeffs[j], low.coeffs[j]) = power2round(x);
        }
        pack_t1(&high, out);
    }

    hash_pk(pk)
}

// ---------------------------------------------------------------------------
// ML-DSA.Sign (Algorithm 2)
// ---------------------------------------------------------------------------

/// ML-DSA Sign (Algorithm 2)
///
/// Signs message with secret key, optionally using randomness rnd.
pub fn ml_dsa_sign<
    const K: usize,
    const L: usize,
    const ETA: usize,
    const BETA: i32,
    const GAMMA1: i32,
    const GAMMA2: i32,
    const TAU: usize,
    const OMEGA: usize,
    const C_TILDE_BYTES: usize,
>(
    sk: &[u8],
    message: &[u8],
    rnd: &[u8; 32],
) -> Option<Vec<u8>> {
    sign_internal::<K, L, ETA, BETA, GAMMA1, GAMMA2, TAU, OMEGA, C_TILDE_BYTES, _>(
        &SigningInput::Encoded(sk),
        |tr| hash_message_parts(tr, &[], message),
        rnd,
        |len| vec![0; len],
    )
}

/// ML-DSA.Sign_internal on a caller-supplied mu (FIPS 204 external mu).
///
/// Not part of the supported API: exists for ACVP `externalMu` vectors.
#[doc(hidden)]
pub fn ml_dsa_sign_mu<
    const K: usize,
    const L: usize,
    const ETA: usize,
    const BETA: i32,
    const GAMMA1: i32,
    const GAMMA2: i32,
    const TAU: usize,
    const OMEGA: usize,
    const C_TILDE_BYTES: usize,
>(
    sk: &[u8],
    mu: &[u8; 64],
    rnd: &[u8; 32],
) -> Option<Vec<u8>> {
    sign_internal::<K, L, ETA, BETA, GAMMA1, GAMMA2, TAU, OMEGA, C_TILDE_BYTES, _>(
        &SigningInput::Encoded(sk),
        |_| *mu,
        rnd,
        |len| vec![0; len],
    )
}

/// Decode the public key hash from a complete signing key header.
#[allow(clippy::expect_used)] // The compile-time check guarantees a 64-byte field.
pub(crate) fn signing_key_tr<const LEN: usize>(sk: &[u8; LEN]) -> &[u8; 64] {
    const { assert!(LEN >= 128) };
    sk[64..128].try_into().expect("fixed-size tr field")
}

/// Borrow the encoded fields without unpacking any secret polynomials.
struct SigningKeyParts<'a> {
    rho: &'a [u8; 32],
    key: &'a [u8; 32],
    tr: &'a [u8; 64],
    s1: &'a [u8],
    s2: &'a [u8],
    t0: &'a [u8],
}

impl<'a> SigningKeyParts<'a> {
    fn parse<const K: usize, const L: usize, const ETA: usize>(sk: &'a [u8]) -> Option<Self> {
        let eta_bytes = packed_eta_bytes::<ETA>();
        let (header, polys) = sk.split_first_chunk::<128>()?;
        let (s1, rest) = polys.split_at_checked(L * eta_bytes)?;
        let (s2, t0) = rest.split_at_checked(K * eta_bytes)?;
        if t0.len() != K * 416 {
            return None;
        }
        let (rho, rest) = header.split_first_chunk::<32>()?;
        Some(Self {
            rho,
            key: rest.first_chunk()?,
            tr: signing_key_tr(header),
            s1,
            s2,
            t0,
        })
    }
}

fn unpack_eta_vec<const ETA: usize>(bytes: &[u8], out: &mut [Poly]) {
    let stride = packed_eta_bytes::<ETA>();
    debug_assert_eq!(bytes.len(), out.len() * stride);
    for (chunk, poly) in bytes.chunks_exact(stride).zip(out) {
        if ETA == 2 {
            unpack_eta2(chunk, poly);
        } else {
            unpack_eta4(chunk, poly);
        }
    }
}

#[cfg(any(feature = "ml-dsa-44", feature = "ml-dsa-65", feature = "ml-dsa-87"))]
pub(crate) fn recover_public_key<const K: usize, const L: usize, const ETA: usize>(
    sk: &[u8],
    pk: &mut [u8],
) -> Option<()> {
    let parts = SigningKeyParts::parse::<K, L, ETA>(sk)?;
    let mut s1 = Zeroizing::new(PolyVecL::<L>::zero());
    let mut s2 = Zeroizing::new(PolyVecK::<K>::zero());
    unpack_eta_vec::<ETA>(parts.s1, &mut s1.polys);
    unpack_eta_vec::<ETA>(parts.s2, &mut s2.polys);

    // Run every check and branch once, so timing does not show which one failed.
    let mut valid = Choice::from(1);
    for poly in s1.polys.iter().chain(&s2.polys) {
        valid &= poly.check_norm_ct(ETA as i32 + 1);
    }
    let mut t0 = Zeroizing::new(PolyVecK::<K>::zero());
    let tr = public_key_into(parts.rho, &s1, &s2, pk, &mut t0);
    valid &= tr.ct_eq(parts.tr);
    let mut packed = Zeroizing::new([0u8; 416]);
    for (poly, expected) in t0.polys.iter().zip(parts.t0.chunks_exact(416)) {
        pack_t0(poly, packed.as_mut_slice());
        valid &= packed.as_slice().ct_eq(expected);
    }
    bool::from(valid).then_some(())
}

// Keep the matrix and the encoded key it came from inseparable at every entry point.
#[cfg(any(feature = "ml-dsa-44", feature = "ml-dsa-65", feature = "ml-dsa-87"))]
pub(crate) struct PreparedSigning<'a, const K: usize, const L: usize, const ETA: usize> {
    parts: SigningKeyParts<'a>,
    matrix: Box<MatrixRows<K, L>>,
}

#[cfg(any(feature = "ml-dsa-44", feature = "ml-dsa-65", feature = "ml-dsa-87"))]
impl<'a, const K: usize, const L: usize, const ETA: usize> PreparedSigning<'a, K, L, ETA> {
    pub(crate) fn new(sk: &'a [u8]) -> Option<Self> {
        let parts = SigningKeyParts::parse::<K, L, ETA>(sk)?;
        // Box::new(Matrix::zero()) still builds a full stack temporary at opt-level=z.
        let mut rows = Vec::with_capacity(K);
        rows.resize_with(K, PolyVecL::<L>::zero);
        let mut matrix: Box<MatrixRows<K, L>> = rows.into_boxed_slice().try_into().ok()?;
        expand_a_into(parts.rho, &mut matrix);
        Some(Self { parts, matrix })
    }

    pub(crate) fn tr(&self) -> &[u8; 64] {
        self.parts.tr
    }
}

pub(crate) enum SigningInput<'a, const K: usize, const L: usize, const ETA: usize> {
    Encoded(&'a [u8]),
    #[cfg(any(feature = "ml-dsa-44", feature = "ml-dsa-65", feature = "ml-dsa-87"))]
    Prepared(&'a PreparedSigning<'a, K, L, ETA>),
}

/// After checking the key length, request exactly the encoded signature length from `output`.
/// A size mismatch or signing failure returns `None` without modifying the buffer.
/// On acceptance, overwrite every byte, including the hint padding.
pub(crate) fn sign_internal<
    const K: usize,
    const L: usize,
    const ETA: usize,
    const BETA: i32,
    const GAMMA1: i32,
    const GAMMA2: i32,
    const TAU: usize,
    const OMEGA: usize,
    const C_TILDE_BYTES: usize,
    S: AsMut<[u8]>,
>(
    input: &SigningInput<'_, K, L, ETA>,
    mu_from_tr: impl FnOnce(&[u8; 64]) -> [u8; 64],
    rnd: &[u8; 32],
    output: impl FnOnce(usize) -> S,
) -> Option<S> {
    let () = Gamma1Check::<GAMMA1>::SUPPORTED;
    let () = Gamma2Check::<GAMMA2>::SUPPORTED;

    let decoded;
    let (parts, matrix) = match input {
        SigningInput::Encoded(sk) => {
            decoded = SigningKeyParts::parse::<K, L, ETA>(sk)?;
            (&decoded, None)
        }
        #[cfg(any(feature = "ml-dsa-44", feature = "ml-dsa-65", feature = "ml-dsa-87"))]
        SigningInput::Prepared(prepared) => (&prepared.parts, Some(prepared.matrix.as_ref())),
    };
    let (_, _, sig_len) = signature_layout::<K, L, GAMMA1, OMEGA, C_TILDE_BYTES>();
    let mut signature = output(sig_len);
    let sig = signature.as_mut();
    if sig.len() != sig_len {
        return None;
    }
    let mu = mu_from_tr(parts.tr);
    let mut sign = |a: &MatrixRows<K, L>| {
        sign_with_matrix::<K, L, ETA, BETA, GAMMA1, GAMMA2, TAU, OMEGA, C_TILDE_BYTES>(
            parts, a, &mu, rnd, sig,
        )
    };
    match matrix {
        Some(a) => sign(a),
        None => with_signing_matrix(parts.rho, sign),
    }?;
    Some(signature)
}

// Keep the one-shot matrix (up to 56 KiB) out of the prepared call's stack frame.
#[inline(never)]
fn with_signing_matrix<const K: usize, const L: usize>(
    rho: &[u8; 32],
    sign: impl FnOnce(&MatrixRows<K, L>) -> Option<()>,
) -> Option<()> {
    let mut a = Matrix::zero();
    expand_a_into(rho, &mut a.rows);
    sign(&a.rows)
}

fn sign_with_matrix<
    const K: usize,
    const L: usize,
    const ETA: usize,
    const BETA: i32,
    const GAMMA1: i32,
    const GAMMA2: i32,
    const TAU: usize,
    const OMEGA: usize,
    const C_TILDE_BYTES: usize,
>(
    sk: &SigningKeyParts<'_>,
    a: &MatrixRows<K, L>,
    mu: &[u8; 64],
    rnd: &[u8; 32],
    sig: &mut [u8],
) -> Option<()> {
    let (gamma1_bits, z_bytes, _) = signature_layout::<K, L, GAMMA1, OMEGA, C_TILDE_BYTES>();
    let (challenge, rest) = sig.split_at_mut(C_TILDE_BYTES);
    let (packed, hints) = rest.split_at_mut(L * z_bytes);

    let mut s1 = Zeroizing::new(PolyVecL::<L>::zero());
    let mut s2 = Zeroizing::new(PolyVecK::<K>::zero());
    let mut t0 = Zeroizing::new(PolyVecK::<K>::zero());
    unpack_eta_vec::<ETA>(sk.s1, &mut s1.polys);
    unpack_eta_vec::<ETA>(sk.s2, &mut s2.polys);
    for (chunk, poly) in sk.t0.chunks_exact(416).zip(&mut t0.polys) {
        unpack_t0(chunk, poly);
    }

    // Compute rho'' = H(K || rnd || mu)
    let mut rho_prime = Zeroizing::new([0u8; 64]);
    crate::hash::h3(sk.key, rnd, mu, &mut *rho_prime);

    // NTT of s1, s2, t0
    s1.ntt();
    s2.ntt();
    t0.ntt();

    // Rejection sampling loop
    // Use u32 for kappa to avoid overflow with larger L values
    let mut kappa: u32 = 0;
    // Safety limit for rejection sampling.
    //
    // For the ML-DSA parameter sets we target, the expected number of
    // rejection-sampling iterations is very small (typically 1–2 attempts,
    // and only rarely more than a handful). Setting MAX_ATTEMPTS to 10,000
    // therefore gives an extremely conservative upper bound: under normal
    // operation this limit is never reached, while still providing a hard
    // cap to prevent an unbounded loop in the presence of malformed inputs,
    // implementation bugs, or hardware faults. In other words, 10,000 is
    // chosen to be orders of magnitude larger than any realistic number of
    // attempts, making the probability of hitting this limit negligibly
    // small while retaining a clear safety guard.
    const MAX_ATTEMPTS: u32 = 10000;
    // z replaces y_hat and ct0 replaces r0 after their last use. Each polynomial
    // is overwritten before reuse, with one zeroizing owner per dimension.
    let mut l_scratch = Zeroizing::new(PolyVecL::<L>::zero());
    let mut k_scratch = Zeroizing::new(PolyVecK::<K>::zero());
    #[cfg(all(feature = "simd", target_arch = "x86_64"))]
    let paired = crate::simd::xof::pair_masks(L);
    #[cfg(not(all(feature = "simd", target_arch = "x86_64")))]
    let paired = false;
    // The buffer belongs to this signing call only. Wipe even the unused
    // second mask when the first attempt succeeds.
    let mut masks = Zeroizing::new(vec![Poly::zero(); if paired { 2 * L } else { L }]);
    let mut w = Zeroizing::new(PolyVecK::<K>::zero());
    let mut w1 = Zeroizing::new(PolyVecK::<K>::zero());
    let stride = if GAMMA2 == 261_888 { 128 } else { 192 };
    let mut w1_encoded = Zeroizing::new(vec![0u8; K * stride]);
    loop {
        if kappa >= MAX_ATTEMPTS {
            return None;
        }

        let offset = if paired && kappa & 1 != 0 { L } else { 0 };
        if offset == 0 {
            // Validate every nonce before generating either attempt.
            mask_nonce::<L>(kappa, masks.len().checked_sub(1)?)?;
            let base = mask_nonce::<L>(kappa, 0)?;
            expand_masks(&rho_prime, base, gamma1_bits, &mut masks);
        }
        let y = &masks[offset..offset + L];

        // w = A * NTT(y)
        let y_hat = &mut *l_scratch;
        for (dst, src) in y_hat.polys.iter_mut().zip(y) {
            dst.coeffs.copy_from_slice(&src.coeffs);
        }
        y_hat.ntt();

        Matrix::mul_for_inverse(a, y_hat, &mut w);
        w.inv_ntt();
        w.caddq();

        // Retain HighBits(w) for MakeHint and encode the same values for H.
        for ((src, poly), out) in w
            .polys
            .iter()
            .zip(&mut w1.polys)
            .zip(w1_encoded.chunks_exact_mut(stride))
        {
            #[cfg(all(feature = "simd", target_arch = "x86_64"))]
            if crate::simd::rounding::encode::<GAMMA2>(src, poly, out) {
                continue;
            }
            for (dst, &x) in poly.coeffs.iter_mut().zip(&src.coeffs) {
                *dst = highbits(x, GAMMA2);
            }
            pack_w1(poly, GAMMA2, out);
        }

        let mut c_tilde_full = Zeroizing::new([0u8; 64]); // Full hash output
        h2(mu, &w1_encoded, &mut *c_tilde_full);
        let c_tilde = &c_tilde_full[..C_TILDE_BYTES];

        // c = SampleInBall(c_tilde)
        let mut c_hat = Zeroizing::new(Poly::zero());
        sample_in_ball(c_tilde, TAU, &mut c_hat);

        // z = y + c * s1
        c_hat.ntt();

        // Each forward transform starts with |x| < Q and adds at
        // most Q per stage. 9Q * 9Q < 2^31 Q, so each Montgomery
        // product is already in (-Q, Q), the inverse NTT input range.
        let z = &mut *l_scratch;
        for i in 0..L {
            let dst = &mut z.polys[i];
            c_hat.pointwise_into(&s1.polys[i], dst);
            dst.inv_ntt();
            dst.add_assign(&y[i]);
        }
        if !centered_norm(&z.polys, GAMMA1 - BETA) {
            kappa += 1;
            continue;
        }

        // Keep w - c*s2 in w for MakeHint.
        let r0 = &mut *k_scratch;
        for i in 0..K {
            let dst = &mut r0.polys[i];
            c_hat.pointwise_into(&s2.polys[i], dst);
            dst.inv_ntt();
            #[cfg(all(feature = "simd", target_arch = "x86_64"))]
            if crate::simd::rounding::subtract_low::<GAMMA2>(&mut w.polys[i], dst) {
                continue;
            }
            for (v, x) in w.polys[i].coeffs.iter_mut().zip(&mut dst.coeffs) {
                *v = canonical_sum(*v - *x);
                *x = lowbits(*v, GAMMA2);
            }
        }
        if !centered_norm(&r0.polys, GAMMA2 - BETA) {
            kappa += 1;
            continue;
        }

        let ct0 = &mut *k_scratch;
        for i in 0..K {
            c_hat.pointwise_into(&t0.polys[i], &mut ct0.polys[i]);
            ct0.polys[i].inv_ntt();
        }
        if !centered_norm(&ct0.polys, GAMMA2) {
            kappa += 1;
            continue;
        }

        // Rejected attempts never write to the signature.
        if compute_hints::<K, OMEGA>(&w, &w1, ct0, GAMMA2, hints).is_none() {
            kappa += 1;
            continue;
        }

        challenge.copy_from_slice(c_tilde);
        encode_z(z, packed, gamma1_bits);
        return Some(());
    }
}

// ---------------------------------------------------------------------------
// ML-DSA.Verify (Algorithm 3)
// ---------------------------------------------------------------------------

/// ML-DSA Verify (Algorithm 3)
///
/// Verifies signature on message with public key.
#[allow(clippy::expect_used)] // infallible: rho slice size guaranteed by pk length check
pub fn ml_dsa_verify<
    const K: usize,
    const L: usize,
    const BETA: i32,
    const GAMMA1: i32,
    const GAMMA2: i32,
    const TAU: usize,
    const OMEGA: usize,
    const C_TILDE_BYTES: usize,
>(
    pk: &[u8],
    message: &[u8],
    sig: &[u8],
) -> bool {
    ml_dsa_verify_with_prefix::<K, L, BETA, GAMMA1, GAMMA2, TAU, OMEGA, C_TILDE_BYTES>(
        pk,
        &[],
        message,
        sig,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn ml_dsa_verify_with_prefix<
    const K: usize,
    const L: usize,
    const BETA: i32,
    const GAMMA1: i32,
    const GAMMA2: i32,
    const TAU: usize,
    const OMEGA: usize,
    const C_TILDE_BYTES: usize,
>(
    pk: &[u8],
    message_prefix: &[u8],
    message: &[u8],
    sig: &[u8],
) -> bool {
    verify_internal::<K, L, BETA, GAMMA1, GAMMA2, TAU, OMEGA, C_TILDE_BYTES>(pk, sig, |tr| {
        hash_message_parts(tr, message_prefix, message)
    })
}

/// ML-DSA.Verify_internal on a caller-supplied mu (FIPS 204 external mu).
///
/// Not part of the supported API: exists for ACVP `externalMu` vectors.
#[doc(hidden)]
pub fn ml_dsa_verify_mu<
    const K: usize,
    const L: usize,
    const BETA: i32,
    const GAMMA1: i32,
    const GAMMA2: i32,
    const TAU: usize,
    const OMEGA: usize,
    const C_TILDE_BYTES: usize,
>(
    pk: &[u8],
    mu: &[u8; 64],
    sig: &[u8],
) -> bool {
    verify_internal::<K, L, BETA, GAMMA1, GAMMA2, TAU, OMEGA, C_TILDE_BYTES>(pk, sig, |_| *mu)
}

fn verify_internal<
    const K: usize,
    const L: usize,
    const BETA: i32,
    const GAMMA1: i32,
    const GAMMA2: i32,
    const TAU: usize,
    const OMEGA: usize,
    const C_TILDE_BYTES: usize,
>(
    pk: &[u8],
    sig: &[u8],
    mu_from_tr: impl FnOnce(&[u8; 64]) -> [u8; 64],
) -> bool {
    // Reject malformed input before hashing the message or expanding the matrix.
    let Some(parsed) =
        parse_and_validate_signature::<K, L, BETA, GAMMA1, OMEGA, C_TILDE_BYTES>(sig)
    else {
        return false;
    };
    if pk.len() != 32 + K * 320 {
        return false;
    }

    let mu = mu_from_tr(&hash_pk(pk));
    verify_parsed::<K, L, GAMMA2, TAU, OMEGA, C_TILDE_BYTES>(pk, &mu, parsed)
}

/// Defer matrix expansion until the entire message has been received.
pub(crate) fn verify_parsed<
    const K: usize,
    const L: usize,
    const GAMMA2: i32,
    const TAU: usize,
    const OMEGA: usize,
    const C_TILDE_BYTES: usize,
>(
    pk: &[u8],
    mu: &[u8; 64],
    parsed: ParsedSignature<'_, L>,
) -> bool {
    let Some((rho, t1)) = pk.split_first_chunk::<32>() else {
        return false;
    };
    if t1.len() != K * 320 {
        return false;
    }
    let mut a = Matrix::<K, L>::zero();
    expand_a_into(rho, &mut a.rows);
    let t1_2d_hat = decode_t1_hat::<K>(t1);

    verify_core::<K, L, GAMMA2, TAU, OMEGA, C_TILDE_BYTES>(mu, &a, &t1_2d_hat, parsed)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    mod test_params {
        #[cfg(feature = "ml-dsa-44")]
        pub use crate::params::ml_dsa_44::*;
        #[cfg(all(not(feature = "ml-dsa-44"), feature = "ml-dsa-65"))]
        pub use crate::params::ml_dsa_65::*;
        #[cfg(all(
            not(feature = "ml-dsa-44"),
            not(feature = "ml-dsa-65"),
            feature = "ml-dsa-87"
        ))]
        pub use crate::params::ml_dsa_87::*;
    }

    #[cfg(any(feature = "ml-dsa-44", feature = "ml-dsa-65", feature = "ml-dsa-87"))]
    #[test]
    fn recover_public_key_rejects_out_of_range_secrets_with_matching_tr_and_t0() {
        fn check<const K: usize, const L: usize, const ETA: usize>() {
            let s2_start = 128 + L * packed_eta_bytes::<ETA>();
            let t0_start = s2_start + K * packed_eta_bytes::<ETA>();
            // 0x00 packs the largest valid coefficient, 0xff one below -eta.
            for (range, fill) in [
                (128..t0_start, 0x00),
                (128..s2_start, 0xff),
                (s2_start..t0_start, 0xff),
            ] {
                let mut sk = vec![0u8; t0_start + K * 416];
                sk[range].fill(fill);
                let mut s1 = PolyVecL::<L>::zero();
                let mut s2 = PolyVecK::<K>::zero();
                unpack_eta_vec::<ETA>(&sk[128..s2_start], &mut s1.polys);
                unpack_eta_vec::<ETA>(&sk[s2_start..t0_start], &mut s2.polys);

                let mut pk = vec![0u8; 32 + K * 320];
                let mut t0 = PolyVecK::<K>::zero();
                let tr = public_key_into(&[0; 32], &s1, &s2, &mut pk, &mut t0);
                sk[64..128].copy_from_slice(&tr);
                for (poly, out) in t0.polys.iter().zip(sk[t0_start..].chunks_exact_mut(416)) {
                    pack_t0(poly, out);
                }

                let mut recovered = vec![0u8; pk.len()];
                let result = recover_public_key::<K, L, ETA>(&sk, &mut recovered);
                assert_eq!(result.is_some(), fill == 0x00);
                assert_eq!(recovered, pk);
            }
        }
        check::<4, 4, 2>();
        check::<6, 5, 4>();
    }

    #[test]
    fn scaled_public_key_matches_scalar_for_all_ten_bit_values() {
        let mut encoded = [0u8; 1 + 4 * 320];
        let mut expected = PolyVecK::<4>::zero();
        for (k, p) in expected.polys.iter_mut().enumerate() {
            for (i, x) in p.coeffs.iter_mut().enumerate() {
                *x = (k * N + i) as i32;
            }
            let start = 1 + k * 320;
            pack_t1(p, &mut encoded[start..start + 320]);
            p.shift_left(D);
        }
        expected.ntt();
        let actual = decode_t1_hat::<4>(&encoded[1..]);
        for (a, b) in actual.polys.iter().zip(&expected.polys) {
            assert_eq!(a.coeffs, b.coeffs);
        }
    }

    #[test]
    fn hinted_encoding_matches_use_hint_at_ties_and_wraps() {
        fn check<const G: i32>() {
            // Include empty rows, both endpoints and adjacent packing blocks.
            let h = [
                0, 1, 7, 8, 15, 16, 31, 32, 127, 128, 254, 255, 0, 255, 12, 12, 14,
            ];
            assert_eq!(validate_hints::<3, 14>(&h), Some(14));
            for boundary in 0..=(Q - 1) / G {
                for offset in [-1, 0, 1] {
                    let mut w = PolyVecK::<3>::zero();
                    let mut expected = PolyVecK::<3>::zero();
                    let mut start = 0;
                    for (k, p) in w.polys.iter_mut().enumerate() {
                        let end = h[14 + k] as usize;
                        for (i, x) in p.coeffs.iter_mut().enumerate() {
                            *x = (boundary * G + offset + (i as i32 % 7) * G).rem_euclid(Q);
                            let hint = i32::from(h[start..end].contains(&(i as u8)));
                            expected.polys[k].coeffs[i] = use_hint(hint, *x, G);
                        }
                        start = end;
                    }
                    assert_eq!(
                        encode_hinted::<3, 14, G>(&mut w, &h, &mut [[0xa5; 192]; 3]),
                        encode_w1(&expected, G)
                    );
                }
            }
        }
        check::<95_232>();
        check::<261_888>();
    }

    #[test]
    fn consecutive_masks_match_independent_attempts() {
        for (len, bits) in [(4, 17), (5, 19)] {
            let seed = [83; 64];
            let base = u16::MAX - (2 * len - 1) as u16;
            let mut masks = vec![Poly::zero(); 2 * len];
            expand_masks(&seed, base, bits, &mut masks);
            for (i, p) in masks.iter().enumerate() {
                let mut expected = Poly::zero();
                sample_mask(&seed, base + i as u16, bits, &mut expected);
                assert_eq!(p.coeffs, expected.coeffs);
            }
        }
    }

    #[test]
    fn centered_decisions_match_canonical_checks() {
        for bound in [0, 1, 95_232 - 78, 261_888 - 196, (1 << 19) - 120] {
            for c in [
                -bound - 1,
                -bound,
                1 - bound,
                0,
                bound - 1,
                bound,
                bound + 1,
            ] {
                let mut v = PolyVecL::<2>::zero();
                v.polys[1].coeffs[N - 1] = c;
                let decision = centered_norm(&v.polys, bound);
                v.reduce();
                assert_eq!(decision, v.check_norm(bound));
            }
        }
        for c in [-Q + 1, -1, 0, 1, Q - 1, Q, 2 * Q - 2] {
            assert_eq!(canonical_sum(c), c.rem_euclid(Q));
        }
    }

    #[test]
    fn norm_checks_every_lane_and_sign() {
        let mut p = Poly::zero();
        for i in 0..N {
            p.coeffs[i] = if i & 1 == 0 { 95_232 } else { -95_232 };
            assert!(!centered_norm(core::slice::from_ref(&p), 95_232));
            assert!(centered_norm(core::slice::from_ref(&p), 95_233));
            p.coeffs[i] = 0;
        }
    }

    #[test]
    fn packed_hints_cross_words_and_reject_excess() {
        for gamma in [95_232, 261_888] {
            let w1 = PolyVecK::<2>::zero();
            let mut w = PolyVecK::<2>::zero();
            let mut delta = PolyVecK::<2>::zero();
            for i in [0, 31, 32, 255] {
                w.polys[0].coeffs[i] = gamma;
                delta.polys[0].coeffs[i] = 1;
            }
            delta.polys[1].coeffs[63] = -gamma;
            let mut h = [255; 7];
            assert!(compute_hints::<2, 5>(&w, &w1, &delta, gamma, &mut h).is_some());
            assert_eq!(h, [0, 31, 32, 255, 0, 4, 4]);
            delta.polys[1].coeffs[63] -= 1;
            assert!(compute_hints::<2, 5>(&w, &w1, &delta, gamma, &mut h).is_some());
            assert_eq!(h, [0, 31, 32, 255, 63, 4, 5]);
            delta.polys[1].coeffs[64] = gamma + 1;
            h.fill(0xa5);
            assert!(compute_hints::<2, 5>(&w, &w1, &delta, gamma, &mut h).is_none());
            assert_eq!(h, [0xa5; 7]);
        }
    }

    #[test]
    fn test_expand_a_deterministic() {
        let rho = [0u8; 32];
        let a1 = expand_a::<4, 4>(&rho);
        let a2 = expand_a::<4, 4>(&rho);

        for i in 0..4 {
            for j in 0..4 {
                assert_eq!(a1.rows[i].polys[j].coeffs, a2.rows[i].polys[j].coeffs);
            }
        }
    }

    #[test]
    fn test_keygen_produces_valid_sizes() {
        let xi = [42u8; 32];
        let (sk, pk) = ml_dsa_keygen::<4, 4, 2>(&xi);

        // ML-DSA-44: pk = 1312, sk = 2560
        assert_eq!(pk.len(), 1312);
        assert_eq!(sk.len(), 2560);
    }

    #[cfg(any(feature = "ml-dsa-44", feature = "ml-dsa-65", feature = "ml-dsa-87"))]
    #[test]
    fn test_verify_rejects_short_public_key() {
        use test_params::{BETA, C_TILDE_BYTES, ETA, GAMMA1, GAMMA2, K, L, OMEGA, TAU};

        let xi = [42u8; 32];
        let rnd = [7u8; 32];
        let message = b"test message";
        let (sk, pk) = ml_dsa_keygen::<K, L, ETA>(&xi);
        let sig = ml_dsa_sign::<
            K,
            L,
            ETA,
            { BETA },
            { GAMMA1 },
            { GAMMA2 },
            { TAU },
            { OMEGA },
            { C_TILDE_BYTES },
        >(&sk, message, &rnd)
        .expect("signing should succeed");

        let short_pk = &pk[..pk.len() - 1];
        assert!(!ml_dsa_verify::<
            K,
            L,
            { BETA },
            { GAMMA1 },
            { GAMMA2 },
            { TAU },
            { OMEGA },
            { C_TILDE_BYTES },
        >(short_pk, message, &sig,));
    }

    #[cfg(any(feature = "ml-dsa-44", feature = "ml-dsa-65", feature = "ml-dsa-87"))]
    #[test]
    fn test_expand_verification_key_rejects_overlong_public_key() {
        use test_params::{ETA, K, L};

        let xi = [42u8; 32];
        let (_, mut pk) = ml_dsa_keygen::<K, L, ETA>(&xi);
        pk.push(0);

        assert!(expand_verification_key::<K, L>(&pk).is_none());
    }

    #[test]
    fn test_mask_nonce_rejects_overflow() {
        assert_eq!(mask_nonce::<7>(9361, 6), Some(65533));
        assert_eq!(mask_nonce::<7>(9362, 1), Some(65535));
        assert_eq!(mask_nonce::<7>(9362, 2), None);
    }

    #[cfg(any(feature = "ml-dsa-44", feature = "ml-dsa-65", feature = "ml-dsa-87"))]
    #[test]
    fn test_sign_rejects_incorrect_key_lengths_before_hashing_or_allocating() {
        use test_params::{BETA, C_TILDE_BYTES, ETA, GAMMA1, GAMMA2, K, L, OMEGA, TAU};

        let len = test_params::SK_BYTES;
        let bytes = vec![0; len + 1];
        for size in [
            0,
            127,
            128,
            128 + L * packed_eta_bytes::<ETA>(),
            len - 1,
            len + 1,
        ] {
            let sk = &bytes[..size];
            assert!(PreparedSigning::<K, L, ETA>::new(sk).is_none());
            assert!(
                ml_dsa_sign::<K, L, ETA, BETA, GAMMA1, GAMMA2, TAU, OMEGA, C_TILDE_BYTES>(
                    sk, b"test", &[0; 32],
                )
                .is_none()
            );
            let sig = sign_internal::<
                K,
                L,
                ETA,
                BETA,
                GAMMA1,
                GAMMA2,
                TAU,
                OMEGA,
                C_TILDE_BYTES,
                Vec<u8>,
            >(
                &SigningInput::Encoded(sk),
                |_| unreachable!("invalid keys must not hash the message"),
                &[0; 32],
                |_| unreachable!("invalid keys must not request signature storage"),
            );
            assert!(sig.is_none());
        }
    }

    #[cfg(any(feature = "ml-dsa-44", feature = "ml-dsa-65", feature = "ml-dsa-87"))]
    #[test]
    fn incorrect_output_length_leaves_the_buffer_untouched() {
        use test_params::{BETA, C_TILDE_BYTES, ETA, GAMMA1, GAMMA2, K, L, OMEGA, SIG_BYTES, TAU};

        let (sk, _) = ml_dsa_keygen::<K, L, ETA>(&[42; 32]);
        for len in [SIG_BYTES - 1, SIG_BYTES + 1] {
            let mut out = vec![0xa5; len];
            let sig = sign_internal::<K, L, ETA, BETA, GAMMA1, GAMMA2, TAU, OMEGA, C_TILDE_BYTES, _>(
                &SigningInput::Encoded(&sk),
                |_| unreachable!("invalid storage must be rejected before hashing"),
                &[0; 32],
                |requested| {
                    assert_eq!(requested, SIG_BYTES);
                    out.as_mut_slice()
                },
            );
            assert!(sig.is_none());
            assert!(out.iter().all(|&byte| byte == 0xa5));
        }
    }

    /// Verify the fundamental identity: A*s1 = t1*2^d + t0 - s2
    /// This is critical for the sign/verify relationship to hold.
    #[test]
    fn test_keygen_identity() {
        let xi = [42u8; 32];
        const K: usize = 4;
        const L: usize = 4;
        const ETA: usize = 2;
        const D: u32 = 13;

        // 1. Expand seed
        let mut expanded = [0u8; 128];
        h2(&xi, &[], &mut expanded);
        let mut rho = [0u8; 32];
        let mut rho_prime = [0u8; 64];
        rho.copy_from_slice(&expanded[0..32]);
        rho_prime.copy_from_slice(&expanded[32..96]);

        // 2. Sample A, s1, s2
        let a = expand_a::<K, L>(&rho);
        let (s1, s2) = expand_s::<K, L, ETA>(&rho_prime);

        // 3. Compute A*s1 + s2 = t
        let mut s1_ntt = s1.clone();
        s1_ntt.ntt();
        let mut t = a.mul_vec(&s1_ntt);
        t.reduce();
        t.inv_ntt();
        t.add_assign(&s2);
        t.freeze();

        // 4. Power2Round
        let mut t1 = PolyVecK::<K>::zero();
        let mut t0 = PolyVecK::<K>::zero();
        for i in 0..K {
            for j in 0..N {
                let (t1_j, t0_j) = crate::rounding::power2round(t.polys[i].coeffs[j]);
                t1.polys[i].coeffs[j] = t1_j;
                t0.polys[i].coeffs[j] = t0_j;
            }
        }

        // 5. Verify t = t1*2^d + t0
        for i in 0..K {
            for j in 0..N {
                let reconstructed = t1.polys[i].coeffs[j] * (1 << D) + t0.polys[i].coeffs[j];
                assert_eq!(
                    reconstructed, t.polys[i].coeffs[j],
                    "Power2Round identity failed at [{i}][{j}]"
                );
            }
        }

        // 6. Compute A*s1 directly and verify = t - s2 = t1*2^d + t0 - s2
        // First, compute t1*2^d + t0 - s2
        let mut expected = PolyVecK::<K>::zero();
        for i in 0..K {
            for j in 0..N {
                expected.polys[i].coeffs[j] = t1.polys[i].coeffs[j] * (1 << D)
                    + t0.polys[i].coeffs[j]
                    - s2.polys[i].coeffs[j];
            }
        }
        expected.reduce();
        expected.freeze();

        // Now compute A*s1 directly
        let mut as1 = a.mul_vec(&s1_ntt);
        as1.reduce();
        as1.inv_ntt();
        as1.caddq();

        // Compare
        for i in 0..K {
            for j in 0..N {
                let a = freeze(as1.polys[i].coeffs[j]);
                let e = freeze(expected.polys[i].coeffs[j]);
                assert_eq!(
                    a, e,
                    "A*s1 != t1*2^d + t0 - s2 at [{i}][{j}]: A*s1={a}, expected={e}"
                );
            }
        }
    }

    fn sha3_256_hex(data: &[u8]) -> [u8; 64] {
        use sha3::{Digest, Sha3_256};
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let digest = Sha3_256::digest(data);
        let mut out = [0u8; 64];
        for (i, b) in digest.iter().enumerate() {
            out[2 * i] = HEX[(b >> 4) as usize];
            out[2 * i + 1] = HEX[(b & 0x0f) as usize];
        }
        out
    }

    fn assert_keygen_digests<const K: usize, const L: usize, const ETA: usize>(
        xi_prefix: [u8; 9],
        pk_sha3_256: &str,
        sk_sha3_256: &str,
    ) {
        let mut xi = [0u8; 32];
        xi[..9].copy_from_slice(&xi_prefix);
        let (sk, pk) = ml_dsa_keygen::<K, L, ETA>(&xi);
        let pk_digest = sha3_256_hex(&pk);
        let sk_digest = sha3_256_hex(&sk);
        assert_eq!(
            core::str::from_utf8(&pk_digest).unwrap(),
            pk_sha3_256,
            "pk mismatch for K={K}"
        );
        assert_eq!(
            core::str::from_utf8(&sk_digest).unwrap(),
            sk_sha3_256,
            "sk mismatch for K={K}"
        );
    }

    // For these seeds some coefficient has (A*s1 mod q) + s2 >= q, so t reaches
    // q before Power2Round unless it is canonicalized after adding s2. Expected digests are SHA3-256 of the raw keys produced by OpenSSL
    // 3.6.0: `openssl genpkey -algorithm ML-DSA-<n> -pkeyopt hexseed:<xi>`,
    // then the `priv:` and `pub:` fields of `openssl pkey -text -noout`.
    #[test]
    fn test_keygen_t_boundary_seeds_match_openssl() {
        assert_keygen_digests::<4, 4, 2>(
            [0x79, 0x73, 0, 0, 0, 0, 0, 0, 0xa5],
            "31685711182c7a0c58d138c372a19b41cc7edea6d8a08025cf020aa159ca1b62",
            "04ca112d97a9ff522f027d0473e396c72ca8d361b38326d674080bb6418a8a6a",
        );
        assert_keygen_digests::<6, 5, 4>(
            [0xd5, 0x16, 0, 0, 0, 0, 0, 0, 0xa5],
            "0fe09bb595b9fcb6aeb756bed3395dc1b906525c6a5a06c9f808dfabf3b38186",
            "d4abef27546d3e185099938e236ff6f2c36fb2afb73ee71753073c862f2f0ec3",
        );
        assert_keygen_digests::<8, 7, 2>(
            [0x01, 0x12, 0, 0, 0, 0, 0, 0, 0xa5],
            "1ac6dc7e7eb7242ff2db24f6e0ea80667bb13f04e8245b01b7463dfb159a1ed9",
            "c84147dada306e2d67e1791635b5991a68fa887b1ed3b174cd8fe7ab779575d2",
        );
    }

    // Expected digests are SHA3-256 of the signatures produced by OpenSSL 3.5.9:
    // `openssl genpkey -algorithm ML-DSA-<n> -pkeyopt hexseed:<xi>`, then
    // `openssl pkeyutl -sign -rawin -pkeyopt deterministic:1` over the message.
    fn assert_sign_digest<
        const K: usize,
        const L: usize,
        const ETA: usize,
        const BETA: i32,
        const GAMMA1: i32,
        const GAMMA2: i32,
        const TAU: usize,
        const OMEGA: usize,
        const C_TILDE_BYTES: usize,
    >(
        xi_prefix: [u8; 2],
        message: &[u8],
        sig_sha3_256: &str,
    ) {
        let mut xi = [0u8; 32];
        xi[..2].copy_from_slice(&xi_prefix);
        let (sk, _) = ml_dsa_keygen::<K, L, ETA>(&xi);
        let sig = sign_internal::<K, L, ETA, BETA, GAMMA1, GAMMA2, TAU, OMEGA, C_TILDE_BYTES, _>(
            &SigningInput::Encoded(&sk),
            |tr| hash_message_parts(tr, &[0, 0], message),
            &[0; 32],
            // Nonzero storage checks that accepted hints include canonical zero padding.
            |len| vec![0xa5; len],
        )
        .unwrap();
        assert_eq!(
            core::str::from_utf8(&sha3_256_hex(&sig)).unwrap(),
            sig_sha3_256,
            "signature mismatch for K={K}"
        );
    }

    // Signing this input rejects an attempt on ||c*t0||_inf >= gamma2 before it
    // emits the signature. The bound is unreachable for ML-DSA-65/87, where
    // tau * 2^12 < gamma2.
    #[test]
    fn test_sign_ct0_rejection_matches_openssl_44() {
        assert_sign_digest::<4, 4, 2, 78, { 1 << 17 }, 95_232, 39, 80, 32>(
            [0x05, 0x5a],
            &34_754u64.to_le_bytes(),
            "306fe05785ae406452b44c724fbcb22603cfbe16843b0aeba4fcbbb60cbd3b01",
        );
    }

    // Signing each of these inputs rejects an attempt with OMEGA + 1 hints before
    // it emits the signature.
    #[test]
    fn test_sign_hint_count_rejection_matches_openssl_44() {
        assert_sign_digest::<4, 4, 2, 78, { 1 << 17 }, 95_232, 39, 80, 32>(
            [0x0d, 0x5a],
            &3u64.to_le_bytes(),
            "d1b7486e62a4c486b0cd4b8b0ed08b1df69a0c173a0c52792cf40c4ef208722e",
        );
    }

    #[test]
    fn test_sign_hint_count_rejection_matches_openssl_65() {
        assert_sign_digest::<6, 5, 4, 196, { 1 << 19 }, 261_888, 49, 55, 48>(
            [0x02, 0x5a],
            &78u64.to_le_bytes(),
            "43b4860ed89bc7d149d90e4c61dbb000f45aaf80906d89fa99a3bd714a21e26c",
        );
    }

    #[test]
    fn test_sign_hint_count_rejection_matches_openssl_87() {
        assert_sign_digest::<8, 7, 2, 120, { 1 << 19 }, 261_888, 60, 75, 64>(
            [0x09, 0x5a],
            &195u64.to_le_bytes(),
            "f319399e89ec94ed184cafd0f9be863819d0ca55501cb5b7b4bf548717e4c78e",
        );
    }

    fn zero_t1_signature<
        const K: usize,
        const L: usize,
        const GAMMA1: i32,
        const GAMMA2: i32,
        const OMEGA: usize,
        const C_TILDE_BYTES: usize,
    >(
        pk: &[u8],
        message: &[u8],
        z00: i32,
    ) -> Vec<u8> {
        let rho: [u8; 32] = pk[..32].try_into().unwrap();
        let mut z = PolyVecL::<L>::zero();
        z.polys[0].coeffs[0] = z00;

        let mut z_hat = z.clone();
        z_hat.ntt();
        let mut w = expand_a::<K, L>(&rho).mul_vec(&z_hat);
        w.reduce();
        w.inv_ntt();
        w.caddq();
        let mut w1 = PolyVecK::<K>::zero();
        for i in 0..K {
            for j in 0..N {
                w1.polys[i].coeffs[j] = highbits(freeze(w.polys[i].coeffs[j]), GAMMA2);
            }
        }

        let mu = hash_message_parts(&hash_pk(pk), &[], message);
        let mut c_tilde = [0u8; 64];
        h2(&mu, &encode_w1::<K>(&w1, GAMMA2), &mut c_tilde);

        let (gamma1_bits, z_bytes, sig_len) =
            signature_layout::<K, L, GAMMA1, OMEGA, C_TILDE_BYTES>();
        let mut sig = vec![0; sig_len];
        let (challenge, rest) = sig.split_at_mut(C_TILDE_BYTES);
        challenge.copy_from_slice(&c_tilde[..C_TILDE_BYTES]);
        encode_z(&z, &mut rest[..L * z_bytes], gamma1_bits);
        sig
    }

    fn assert_verify_enforces_z_norm_bound<
        const K: usize,
        const L: usize,
        const BETA: i32,
        const GAMMA1: i32,
        const GAMMA2: i32,
        const TAU: usize,
        const OMEGA: usize,
        const C_TILDE_BYTES: usize,
    >() {
        // With t1 = 0 the verifier's w' = A*z does not depend on the challenge,
        // so a signature built for any z passes every check except the z norm.
        let mut pk = vec![0u8; 32 + K * 320];
        pk[..32].fill(0x5a);
        let expanded = expand_verification_key::<K, L>(&pk).unwrap();
        let message = b"z norm bound";

        for (z00, accepted) in [
            (GAMMA1 - BETA - 1, true),
            (GAMMA1 - BETA, false),
            (-(GAMMA1 - BETA - 1), true),
            (-(GAMMA1 - BETA), false),
        ] {
            let sig =
                zero_t1_signature::<K, L, GAMMA1, GAMMA2, OMEGA, C_TILDE_BYTES>(&pk, message, z00);
            assert_eq!(
                ml_dsa_verify::<K, L, BETA, GAMMA1, GAMMA2, TAU, OMEGA, C_TILDE_BYTES>(
                    &pk, message, &sig
                ),
                accepted,
                "verify, K={K}, z={z00}"
            );
            assert_eq!(
                ml_dsa_verify_expanded::<K, L, BETA, GAMMA1, GAMMA2, TAU, OMEGA, C_TILDE_BYTES>(
                    &expanded, message, &sig
                ),
                accepted,
                "verify_expanded, K={K}, z={z00}"
            );
        }
    }

    #[test]
    fn test_verify_enforces_z_norm_bound_44() {
        assert_verify_enforces_z_norm_bound::<4, 4, 78, { 1 << 17 }, 95_232, 39, 80, 32>();
    }

    #[test]
    fn test_verify_enforces_z_norm_bound_65() {
        assert_verify_enforces_z_norm_bound::<6, 5, 196, { 1 << 19 }, 261_888, 49, 55, 48>();
    }

    #[test]
    fn test_verify_enforces_z_norm_bound_87() {
        assert_verify_enforces_z_norm_bound::<8, 7, 120, { 1 << 19 }, 261_888, 60, 75, 64>();
    }

    // -----------------------------------------------------------------------
    // validate_hints tests
    // -----------------------------------------------------------------------

    /// Use ML-DSA-44 parameters for hint tests: K=4, OMEGA=80.
    const TEST_K: usize = 4;
    const TEST_OMEGA: usize = 80;
    const TEST_H_LEN: usize = TEST_OMEGA + TEST_K; // 84

    /// Valid encoding with zero hints.
    #[test]
    fn test_validate_hints_empty() {
        let h = [0u8; TEST_H_LEN];
        assert_eq!(validate_hints::<TEST_K, TEST_OMEGA>(&h), Some(0));
    }

    /// Valid encoding with one hint in the first polynomial.
    #[test]
    fn test_validate_hints_single_hint() {
        let mut h = [0u8; TEST_H_LEN];
        h[0] = 42; // hint at position 42 in poly 0
        h[TEST_OMEGA] = 1; // poly 0 has 1 hint
        h[TEST_OMEGA + 1] = 1;
        h[TEST_OMEGA + 2] = 1;
        h[TEST_OMEGA + 3] = 1;
        assert_eq!(validate_hints::<TEST_K, TEST_OMEGA>(&h), Some(1));
    }

    /// Valid encoding with hints across multiple polynomials.
    #[test]
    fn test_validate_hints_multi_poly() {
        let mut h = [0u8; TEST_H_LEN];
        // Poly 0: hints at positions 10, 20
        h[0] = 10;
        h[1] = 20;
        h[TEST_OMEGA] = 2;
        // Poly 1: hint at position 5
        h[2] = 5;
        h[TEST_OMEGA + 1] = 3;
        // Poly 2: no hints
        h[TEST_OMEGA + 2] = 3;
        // Poly 3: hint at position 100
        h[3] = 100;
        h[TEST_OMEGA + 3] = 4;
        assert_eq!(validate_hints::<TEST_K, TEST_OMEGA>(&h), Some(4));
    }

    /// Wrong length (too short).
    #[test]
    fn test_validate_hints_wrong_length_short() {
        let h = [0u8; TEST_H_LEN - 1];
        assert_eq!(validate_hints::<TEST_K, TEST_OMEGA>(&h), None);
    }

    /// Wrong length (too long).
    #[test]
    fn test_validate_hints_wrong_length_long() {
        let h = [0u8; TEST_H_LEN + 1];
        assert_eq!(validate_hints::<TEST_K, TEST_OMEGA>(&h), None);
    }

    /// Hint position at maximum valid value (N-1 = 255).
    #[test]
    fn test_validate_hints_max_valid_position() {
        let mut h = [0u8; TEST_H_LEN];
        h[0] = 255; // N-1, valid
        h[TEST_OMEGA] = 1;
        h[TEST_OMEGA + 1] = 1;
        h[TEST_OMEGA + 2] = 1;
        h[TEST_OMEGA + 3] = 1;
        assert_eq!(validate_hints::<TEST_K, TEST_OMEGA>(&h), Some(1));
    }

    /// Non-strictly-increasing positions within a polynomial.
    #[test]
    fn test_validate_hints_non_increasing() {
        let mut h = [0u8; TEST_H_LEN];
        h[0] = 20;
        h[1] = 10; // out of order
        h[TEST_OMEGA] = 2;
        h[TEST_OMEGA + 1] = 2;
        h[TEST_OMEGA + 2] = 2;
        h[TEST_OMEGA + 3] = 2;
        assert_eq!(validate_hints::<TEST_K, TEST_OMEGA>(&h), None);
    }

    /// Duplicate positions (equal, not strictly increasing).
    #[test]
    fn test_validate_hints_duplicate_positions() {
        let mut h = [0u8; TEST_H_LEN];
        h[0] = 10;
        h[1] = 10; // duplicate
        h[TEST_OMEGA] = 2;
        h[TEST_OMEGA + 1] = 2;
        h[TEST_OMEGA + 2] = 2;
        h[TEST_OMEGA + 3] = 2;
        assert_eq!(validate_hints::<TEST_K, TEST_OMEGA>(&h), None);
    }

    /// end > OMEGA is invalid.
    #[test]
    fn test_validate_hints_end_exceeds_omega() {
        let mut h = [0u8; TEST_H_LEN];
        h[TEST_OMEGA] = (TEST_OMEGA + 1) as u8; // end > OMEGA
        h[TEST_OMEGA + 1] = (TEST_OMEGA + 1) as u8;
        h[TEST_OMEGA + 2] = (TEST_OMEGA + 1) as u8;
        h[TEST_OMEGA + 3] = (TEST_OMEGA + 1) as u8;
        assert_eq!(validate_hints::<TEST_K, TEST_OMEGA>(&h), None);
    }

    /// end < start (non-monotonic cumulative counts).
    #[test]
    fn test_validate_hints_end_less_than_start() {
        let mut h = [0u8; TEST_H_LEN];
        h[0] = 5;
        h[TEST_OMEGA] = 2; // poly 0 ends at 2
        h[TEST_OMEGA + 1] = 1; // poly 1 ends at 1, but start = 2 → invalid
        h[TEST_OMEGA + 2] = 1;
        h[TEST_OMEGA + 3] = 1;
        assert_eq!(validate_hints::<TEST_K, TEST_OMEGA>(&h), None);
    }

    /// Non-zero bytes in unused hint slots (malleability).
    #[test]
    fn test_validate_hints_nonzero_unused_slots() {
        let mut h = [0u8; TEST_H_LEN];
        h[0] = 10;
        h[TEST_OMEGA] = 1;
        h[TEST_OMEGA + 1] = 1;
        h[TEST_OMEGA + 2] = 1;
        h[TEST_OMEGA + 3] = 1;
        h[1] = 0xFF; // non-zero in unused slot
        assert_eq!(validate_hints::<TEST_K, TEST_OMEGA>(&h), None);
    }
}
