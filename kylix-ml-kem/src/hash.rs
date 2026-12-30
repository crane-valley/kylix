//! FIPS 203 hash functions for ML-KEM.
//!
//! This module provides the hash and XOF functions used in ML-KEM:
//! - H = SHA3-256: Hash encapsulation key
//! - G = SHA3-512: Derive seeds and keys
//! - J = SHAKE256: Implicit rejection PRF
//! - XOF = SHAKE128: Sample matrix A
//! - PRF = SHAKE256: Sample noise vectors

use sha3::Sha3_256;
use shake::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake128,
};

pub(crate) const XOF_BLOCK_BYTES: usize = 168;

/// H function: SHA3-256.
///
/// Used to hash the encapsulation key for domain separation.
///
/// # Arguments
/// * `input` - Data to hash
///
/// # Returns
/// 32-byte hash output
#[inline]
pub fn hash_h(input: &[u8]) -> [u8; 32] {
    #[cfg(all(feature = "simd", target_arch = "x86_64"))]
    if let Some(h) = crate::simd::key_hash(input) {
        return h;
    }
    use sha3::Digest;
    let mut hasher = Sha3_256::new();
    Digest::update(&mut hasher, input);
    let result = hasher.finalize();
    let mut output = [0u8; 32];
    output.copy_from_slice(&result);
    output
}

/// G function: SHA3-512 over `a || b`.
///
/// Used to derive seeds and keys:
/// - G(d || k) -> (rho, sigma) for K-PKE.KeyGen
/// - G(m || H(ek)) -> (K, r) for ML-KEM.Encaps
#[inline]
#[allow(clippy::expect_used)] // SHA3-512 always produces two full 32-byte halves.
pub(crate) fn hash_g<'a>(
    a: &[u8],
    b: &[u8],
    out: &'a mut [u8; 64],
) -> (&'a [u8; 32], &'a [u8; 32]) {
    hash_g_into(a, b, out);
    (
        out.first_chunk().expect("first half"),
        out.last_chunk().expect("second half"),
    )
}

#[inline]
fn hash_g_into(a: &[u8], b: &[u8], out: &mut [u8; 64]) {
    #[cfg(all(feature = "simd", target_arch = "x86_64"))]
    if crate::simd::mixed::try_g(a, b, out) {
        return;
    }
    let mut hasher = kylix_core::hash::Sha3_512::new();
    hasher.update(a);
    hasher.update(b);
    hasher.finalize_into(out);
}

/// J function: SHAKE256 for implicit rejection.
///
/// Used to derive a pseudorandom shared secret when ciphertext
/// verification fails, providing CCA security.
///
/// J(z || c) -> K_bar
///
/// # Arguments
/// * `z` - 32-byte implicit rejection secret from decapsulation key
/// * `ciphertext` - The ciphertext bytes
/// * `output` - 32-byte buffer for the rejection key
#[inline]
pub fn hash_j(z: &[u8; 32], ciphertext: &[u8], output: &mut [u8; 32]) {
    #[cfg(all(feature = "simd", target_arch = "x86_64"))]
    if crate::simd::mixed::try_j(z, ciphertext, output) {
        return;
    }
    let mut hasher = kylix_core::hash::Shake256::new();
    hasher.update(z);
    hasher.update(ciphertext);
    hasher.finalize_xof().read(output);
}

/// All three ML-KEM parameter sets need the same number of 136-byte
/// blocks for H and J. Keep the independent hashes for other input shapes.
pub(crate) fn decapsulation_hashes(
    ek: &[u8],
    z: &[u8; 32],
    c: &[u8],
    j: &mut [u8; 32],
) -> [u8; 32] {
    #[cfg(feature = "simd")]
    {
        let mut h = [0; 32];
        if crate::simd::decapsulation_hashes(ek, z, c, &mut h, j) {
            return h;
        }
    }
    hash_j(z, c, j);
    hash_h(ek)
}

/// XOF (Extendable Output Function) for sampling matrix A.
///
/// Uses SHAKE128 initialized with `rho || j || i` for `A[i][j]`.
/// Note: FIPS 203 specifies column-major indexing.
pub struct Xof {
    reader: shake::Shake128Reader,
    block: [u8; XOF_BLOCK_BYTES],
    block_pos: usize,
    block_len: usize,
}

impl Xof {
    /// Create a new XOF for sampling `A[i][j]`.
    ///
    /// # Arguments
    /// * `rho` - 32-byte public seed
    /// * `i` - Row index
    /// * `j` - Column index
    ///
    /// # Note
    /// The initialization follows FIPS 203: XOF(rho || j || i)
    /// where j is the column and i is the row (column-major order).
    pub fn new(rho: &[u8; 32], i: u8, j: u8) -> Self {
        let mut hasher = Shake128::default();
        hasher.update(rho);
        hasher.update(&[j, i]); // FIPS 203: column-major order
        let reader = hasher.finalize_xof();
        Self {
            reader,
            block: [0u8; XOF_BLOCK_BYTES],
            block_pos: 0,
            block_len: 0,
        }
    }

    /// Read bytes from the XOF.
    ///
    /// # Arguments
    /// * `out` - Buffer to fill with XOF output
    #[cfg(any(
        test,
        all(
            feature = "simd",
            any(
                target_arch = "x86_64",
                all(target_arch = "aarch64", target_feature = "neon")
            )
        )
    ))]
    #[inline]
    pub fn squeeze(&mut self, out: &mut [u8]) {
        let mut written = 0;

        if self.block_pos < self.block_len {
            let available = self.block_len - self.block_pos;
            let to_copy = available.min(out.len());
            out[..to_copy].copy_from_slice(&self.block[self.block_pos..self.block_pos + to_copy]);
            self.block_pos += to_copy;
            written = to_copy;

            if self.block_pos == self.block_len {
                self.block_pos = 0;
                self.block_len = 0;
            }
        }

        if written < out.len() {
            self.reader.read(&mut out[written..]);
        }
    }

    /// Consume a prefix of the buffered triples, retaining the rest for the next read.
    #[inline]
    pub(crate) fn consume_triples(&mut self, consume: impl FnOnce(&[u8]) -> usize) {
        if self.block_len - self.block_pos < 3 {
            let carry = self.block_len - self.block_pos;
            self.block.copy_within(self.block_pos..self.block_len, 0);
            self.reader.read(&mut self.block[carry..]);
            self.block_pos = 0;
            self.block_len = XOF_BLOCK_BYTES;
        }
        let used = consume(&self.block[self.block_pos..self.block_len]);
        assert!(used <= self.block_len - self.block_pos && used % 3 == 0);
        self.block_pos += used;
    }
}

/// PRF function: SHAKE256 for sampling noise.
///
/// PRF(sigma, N) produces pseudorandom bytes for CBD sampling.
///
/// # Arguments
/// * `sigma` - 32-byte secret seed
/// * `nonce` - Single-byte nonce (counter)
/// * `output` - Buffer for PRF output
#[inline]
pub fn prf(sigma: &[u8; 32], nonce: u8, output: &mut [u8]) {
    let mut hasher = kylix_core::hash::Shake256::new();
    hasher.update(sigma);
    hasher.update(&[nonce]);
    hasher.finalize_xof().read(output);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paired_hashes_match_independent_sponges() {
        let ek: [u8; 1568] = core::array::from_fn(|i| (i * 17 + 3) as u8);
        let c: [u8; 1568] = core::array::from_fn(|i| (i * 31 + 7) as u8);
        let z = core::array::from_fn(|i| (i * 13 + 5) as u8);
        for (key_len, ct_len) in [
            (800, 768),
            (1184, 1088),
            (1568, 1568),
            (128, 96),
            (136, 104),
            (264, 104),
            (136, 232),
            (135, 96),
            (128, 95),
            (136, 96),
            (128, 104),
        ] {
            let (ek, c) = (&ek[..key_len], &c[..ct_len]);
            let mut j = [0; 32];
            let h = decapsulation_hashes(ek, &z, c, &mut j);
            let mut expected = [0; 32];
            hash_j(&z, c, &mut expected);
            assert_eq!(h, hash_h(ek));
            assert_eq!(j, expected);
        }
    }

    #[test]
    fn test_hash_h_deterministic() {
        let input = b"test input";
        let h1 = hash_h(input);
        let h2 = hash_h(input);
        assert_eq!(h1, h2);
    }

    #[test]
    fn test_hash_h_different_inputs() {
        let h1 = hash_h(b"input1");
        let h2 = hash_h(b"input2");
        assert_ne!(h1, h2);
    }

    #[test]
    fn test_hash_g_deterministic() {
        let mut g1 = [0u8; 64];
        let mut g2 = [0u8; 64];
        hash_g(b"test ", b"input", &mut g1);
        hash_g(b"test input", b"", &mut g2);
        assert_eq!(g1, g2);
    }

    #[test]
    fn test_hash_g_different_inputs() {
        let mut g1 = [0u8; 64];
        let mut g2 = [0u8; 64];
        hash_g(b"input1", b"", &mut g1);
        hash_g(b"input2", b"", &mut g2);
        assert_ne!(g1, g2);
    }

    #[test]
    fn test_hash_j_deterministic() {
        let z = [0x42u8; 32];
        let ct = [0x01, 0x02, 0x03, 0x04];
        let mut out1 = [0u8; 32];
        let mut out2 = [0u8; 32];
        hash_j(&z, &ct, &mut out1);
        hash_j(&z, &ct, &mut out2);
        assert_eq!(out1, out2);
    }

    #[test]
    fn test_hash_j_different_z() {
        let z1 = [0x00u8; 32];
        let z2 = [0x01u8; 32];
        let ct = [0x01, 0x02, 0x03, 0x04];
        let mut out1 = [0u8; 32];
        let mut out2 = [0u8; 32];
        hash_j(&z1, &ct, &mut out1);
        hash_j(&z2, &ct, &mut out2);
        assert_ne!(out1, out2);
    }

    #[test]
    fn test_xof_deterministic() {
        let rho = [0x42u8; 32];
        let mut xof1 = Xof::new(&rho, 0, 0);
        let mut xof2 = Xof::new(&rho, 0, 0);
        let mut out1 = [0u8; 100];
        let mut out2 = [0u8; 100];
        xof1.squeeze(&mut out1);
        xof2.squeeze(&mut out2);
        assert_eq!(out1, out2);
    }

    #[test]
    fn test_xof_different_indices() {
        let rho = [0x42u8; 32];
        let mut xof1 = Xof::new(&rho, 0, 0);
        let mut xof2 = Xof::new(&rho, 0, 1);
        let mut out1 = [0u8; 100];
        let mut out2 = [0u8; 100];
        xof1.squeeze(&mut out1);
        xof2.squeeze(&mut out2);
        assert_ne!(out1, out2);
    }

    #[test]
    fn test_xof_consume_triples_preserves_stream_position() {
        let rho = [0x42u8; 32];
        let mut buffered = Xof::new(&rho, 0, 0);
        let mut reference = Xof::new(&rho, 0, 0);

        for count in [56, 112, 159] {
            for _ in 0..count {
                let mut out = [0u8; 3];
                reference.squeeze(&mut out);
                buffered.consume_triples(|block| {
                    assert_eq!(&block[..3], &out);
                    3
                });
            }

            let mut buffered_tail = [0u8; 32];
            let mut reference_tail = [0u8; 32];
            buffered.squeeze(&mut buffered_tail);
            reference.squeeze(&mut reference_tail);

            assert_eq!(buffered_tail, reference_tail);
        }
    }

    #[test]
    fn triples_after_a_partial_read_cross_the_rate_boundary() {
        for skip in [1, 2] {
            let mut buffered = Xof::new(&[7; 32], 0, 1);
            let mut reference = Xof::new(&[7; 32], 0, 1);
            let mut stream = [0; 170];
            reference.squeeze(&mut stream);
            buffered.consume_triples(|_| 165);
            buffered.squeeze(&mut [0; 2][..skip]);
            buffered.consume_triples(|block| {
                assert_eq!(&block[..3], &stream[165 + skip..168 + skip]);
                3
            });
        }
    }

    #[test]
    fn test_prf_deterministic() {
        let sigma = [0x42u8; 32];
        let mut out1 = [0u8; 128];
        let mut out2 = [0u8; 128];
        prf(&sigma, 0, &mut out1);
        prf(&sigma, 0, &mut out2);
        assert_eq!(out1, out2);
    }

    #[test]
    fn test_prf_different_nonces() {
        let sigma = [0x42u8; 32];
        let mut out1 = [0u8; 128];
        let mut out2 = [0u8; 128];
        prf(&sigma, 0, &mut out1);
        prf(&sigma, 1, &mut out2);
        assert_ne!(out1, out2);
    }
}
