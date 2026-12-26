//! Hash functions for ML-DSA
//!
//! Uses SHAKE128 and SHAKE256 from FIPS 202.

use shake::{
    digest::{ExtendableOutput, Update, XofReader},
    Shake128,
};

/// SHAKE128 rate in bytes: the natural squeeze granularity of the sponge.
const XOF_BLOCK_BYTES: usize = 168;

/// SHAKE128 XOF wrapper for matrix expansion.
pub struct Shake128Xof {
    reader: shake::Shake128Reader,
    block: [u8; XOF_BLOCK_BYTES],
    block_pos: usize,
    block_len: usize,
}

impl Shake128Xof {
    /// Create SHAKE128 from rho and indices.
    pub fn new(rho: &[u8; 32], i: u8, j: u8) -> Self {
        let mut hasher = Shake128::default();
        hasher.update(rho);
        hasher.update(&[j, i]); // Note: column-major order per FIPS 204
        Self {
            reader: hasher.finalize_xof(),
            block: [0u8; XOF_BLOCK_BYTES],
            block_pos: 0,
            block_len: 0,
        }
    }

    /// Squeeze bytes from the XOF.
    // Not called from production paths; exercised by this module's unit tests.
    #[allow(dead_code)]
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

    /// Read the next 3 bytes while buffering one SHAKE128 rate block internally.
    ///
    /// Rejection sampling consumes 3 bytes at a time; squeezing them one triple
    /// per call costs a sponge permutation per 3 bytes, so buffer a full rate
    /// block instead. The emitted byte stream is unchanged.
    #[inline]
    pub fn squeeze_three(&mut self) -> [u8; 3] {
        if self.block_len - self.block_pos < 3 {
            let carry = self.block_len - self.block_pos;
            if carry > 0 {
                self.block.copy_within(self.block_pos..self.block_len, 0);
            }
            self.reader.read(&mut self.block[carry..]);
            self.block_pos = 0;
            self.block_len = XOF_BLOCK_BYTES;
        }

        let bytes = [
            self.block[self.block_pos],
            self.block[self.block_pos + 1],
            self.block[self.block_pos + 2],
        ];
        self.block_pos += 3;

        if self.block_pos == self.block_len {
            self.block_pos = 0;
            self.block_len = 0;
        }

        bytes
    }
}

/// H function with two inputs concatenated.
pub fn h2(a: &[u8], b: &[u8], output: &mut [u8]) {
    #[cfg(all(feature = "simd", target_arch = "x86_64"))]
    if crate::simd::single::first_block(a, b, output) {
        return;
    }
    h3(a, b, &[], output);
}

/// H function with three inputs concatenated.
pub fn h3(a: &[u8], b: &[u8], c: &[u8], output: &mut [u8]) {
    let mut hasher = kylix_core::hash::Shake256::new();
    hasher.update(a);
    hasher.update(b);
    hasher.update(c);
    hasher.finalize_xof().read(output);
}

/// Compute tr = H(pk, 64) - hash of public key.
pub fn hash_pk(pk: &[u8]) -> [u8; 64] {
    let mut tr = [0u8; 64];
    #[cfg(all(feature = "simd", target_arch = "x86_64"))]
    if crate::simd::single::first_block(pk, &[], &mut tr) {
        return tr;
    }
    let mut hasher = shake::Shake256::default();
    hasher.update(pk);
    hasher.finalize_xof().read(&mut tr);
    tr
}

/// Incremental H(tr || prefix || M, 64). Never accepts an external mu.
pub(crate) struct MessageHash(shake::Shake256);

impl MessageHash {
    pub(crate) fn new(tr: &[u8; 64], prefix: &[u8]) -> Self {
        let mut hash = shake::Shake256::default();
        hash.update(tr);
        hash.update(prefix);
        Self(hash)
    }

    pub(crate) fn update(&mut self, chunk: &[u8]) {
        self.0.update(chunk);
    }

    pub(crate) fn finish(self) -> [u8; 64] {
        let mut mu = [0u8; 64];
        self.0.finalize_xof().read(&mut mu);
        mu
    }
}

/// Compute mu = H(tr || prefix || M, 64) without concatenating the inputs.
pub fn hash_message_parts(tr: &[u8; 64], prefix: &[u8], message: &[u8]) -> [u8; 64] {
    let mut hash = MessageHash::new(tr, prefix);
    hash.update(message);
    hash.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abandoned_message_hash_uses_a_zeroizing_sponge() {
        fn require_wipe<T: zeroize::ZeroizeOnDrop>(_: &T) {}
        let hash = MessageHash::new(&[0; 64], &[0, 0]);
        require_wipe(&hash.0);
    }

    #[test]
    fn test_shake256_deterministic() {
        let input = b"test input";
        let mut out1 = [0u8; 32];
        let mut out2 = [0u8; 32];

        h2(input, &[], &mut out1);
        h2(input, &[], &mut out2);

        assert_eq!(out1, out2);
    }

    #[test]
    fn test_shake128_deterministic() {
        let rho = [0u8; 32];
        let mut xof1 = Shake128Xof::new(&rho, 0, 0);
        let mut xof2 = Shake128Xof::new(&rho, 0, 0);

        let mut out1 = [0u8; 100];
        let mut out2 = [0u8; 100];

        xof1.squeeze(&mut out1);
        xof2.squeeze(&mut out2);

        assert_eq!(out1, out2);
    }

    #[test]
    fn test_shake128_different_indices() {
        let rho = [0u8; 32];
        let mut xof1 = Shake128Xof::new(&rho, 0, 0);
        let mut xof2 = Shake128Xof::new(&rho, 0, 1);

        let mut out1 = [0u8; 32];
        let mut out2 = [0u8; 32];

        xof1.squeeze(&mut out1);
        xof2.squeeze(&mut out2);

        assert_ne!(out1, out2);
    }

    #[test]
    fn test_shake128_squeeze_three_preserves_stream_position() {
        let rho = [0x42u8; 32];
        let mut buffered = Shake128Xof::new(&rho, 0, 0);
        let mut reference = Shake128Xof::new(&rho, 0, 0);

        // 159 triples span several 168-byte rate blocks.
        for _ in 0..159 {
            let mut out = [0u8; 3];
            reference.squeeze(&mut out);
            assert_eq!(buffered.squeeze_three(), out);
        }

        let mut buffered_tail = [0u8; 32];
        let mut reference_tail = [0u8; 32];
        buffered.squeeze(&mut buffered_tail);
        reference.squeeze(&mut reference_tail);

        assert_eq!(buffered_tail, reference_tail);
    }
}
