//! Polynomial vector operations for ML-KEM.
//!
//! This module provides the `PolyVec` type representing a vector of K polynomials,
//! along with arithmetic operations, NTT transforms, and serialization.

use crate::encode::{poly_from_bytes_into, poly_to_bytes};
use crate::ntt::ntt;
use crate::poly::{poly_add, poly_basemul_acc, poly_decompress, poly_reduce_full, Poly};
use zeroize::{Zeroize, Zeroizing};

/// A vector of K polynomials.
///
/// Used to represent vectors s, e, r and u in ML-KEM.
#[derive(Clone)]
pub struct PolyVec<const K: usize> {
    /// The K polynomials in the vector.
    pub polys: [Poly; K],
}

impl<const K: usize> Default for PolyVec<K> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const K: usize> Zeroize for PolyVec<K> {
    fn zeroize(&mut self) {
        for poly in &mut self.polys {
            poly.zeroize();
        }
    }
}

impl<const K: usize> PolyVec<K> {
    /// Create a new zero polynomial vector.
    pub fn new() -> Self {
        Self {
            polys: core::array::from_fn(|_| Poly::new()),
        }
    }

    /// Apply forward NTT to all polynomials in the vector.
    pub fn ntt(&mut self) {
        for poly in &mut self.polys {
            ntt(poly);
        }
    }

    /// Reduce all coefficients to canonical form [0, q-1].
    pub fn reduce_full(&mut self) {
        for poly in &mut self.polys {
            poly_reduce_full(poly);
        }
    }

    /// Add two polynomial vectors element-wise.
    // Not called from production paths; exercised by this module's unit tests.
    #[allow(dead_code)]
    pub fn add(&self, other: &Self) -> Self {
        let mut result = Self::new();
        for i in 0..K {
            result.polys[i] = poly_add(&self.polys[i], &other.polys[i]);
        }
        result
    }

    /// Overwrite the destination with one row of a matrix-vector product in the NTT domain.
    pub(crate) fn row_product_into(&self, row: &[Poly; K], out: &mut Poly) {
        out.coeffs.fill(0);
        for (a, b) in row.iter().zip(&self.polys) {
            poly_basemul_acc(out, a, b);
        }
    }

    /// Overwrite the destination with the inner product of two NTT-domain
    /// vectors. Decode public t or secret s one polynomial at a time into
    /// the same wipeable buffer.
    ///
    /// # Panics
    /// Panics if the encoded vector is not exactly K × 384 bytes.
    #[allow(clippy::expect_used)] // The length check guarantees K complete polynomials.
    pub(crate) fn encoded_product_into(&self, mut encoded: &[u8], out: &mut Poly) {
        assert_eq!(encoded.len(), K * 384, "wrong encoded key vector length");
        let mut decoded = Zeroizing::new(Poly::new());
        out.coeffs.fill(0);
        for rhs in &self.polys {
            let (poly, rest) = encoded.split_first_chunk().expect("complete polynomial");
            poly_from_bytes_into(poly, &mut decoded);
            poly_basemul_acc(out, &decoded, rhs);
            encoded = rest;
        }
    }

    /// Encode the polynomial vector to bytes (d=12, uncompressed).
    ///
    /// Each polynomial is encoded as 384 bytes, total K*384 bytes.
    pub fn to_bytes(&self, bytes: &mut [u8]) {
        for i in 0..K {
            poly_to_bytes(&self.polys[i], &mut bytes[i * 384..(i + 1) * 384]);
        }
    }

    /// Decompress bytes to a polynomial vector.
    ///
    /// # Arguments
    /// * `bytes` - Compressed bytes
    /// * `du` - Compression parameter (10 or 11)
    pub fn decompress(bytes: &[u8], du: usize) -> Self {
        let mut result = Self::new();
        let bytes_per_poly = 32 * du;
        for i in 0..K {
            result.polys[i] = poly_decompress(
                &bytes[i * bytes_per_poly..(i + 1) * bytes_per_poly],
                du as u32,
            );
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::common::{N, Q};
    use crate::poly::poly_compress;

    #[test]
    fn test_polyvec_new() {
        let pv: PolyVec<3> = PolyVec::new();
        for poly in &pv.polys {
            for &c in &poly.coeffs {
                assert_eq!(c, 0);
            }
        }
    }

    #[test]
    fn test_polyvec_add() {
        let mut pv1: PolyVec<2> = PolyVec::new();
        let mut pv2: PolyVec<2> = PolyVec::new();

        for i in 0..2 {
            for j in 0..N {
                pv1.polys[i].coeffs[j] = (j as i16) % 100;
                pv2.polys[i].coeffs[j] = ((j + 50) as i16) % 100;
            }
        }

        let result = pv1.add(&pv2);
        for i in 0..2 {
            for j in 0..N {
                assert_eq!(
                    result.polys[i].coeffs[j],
                    pv1.polys[i].coeffs[j] + pv2.polys[i].coeffs[j]
                );
            }
        }
    }

    #[test]
    fn test_polyvec_to_bytes_from_bytes_roundtrip() {
        let mut pv: PolyVec<3> = PolyVec::new();
        for (i, poly) in pv.polys.iter_mut().enumerate() {
            for (j, c) in poly.coeffs.iter_mut().enumerate() {
                *c = ((i * N + j) as i16 * 13) % (Q as i16);
            }
        }

        let mut bytes = [[0u8; 384]; 3];
        pv.to_bytes(bytes.as_flattened_mut());

        let mut recovered = Poly::new();
        for (original, encoded) in pv.polys.iter().zip(&bytes) {
            poly_from_bytes_into(encoded, &mut recovered);
            assert_eq!(original.coeffs, recovered.coeffs);
        }
    }

    #[test]
    fn test_polyvec_compress_decompress_roundtrip() {
        let mut pv: PolyVec<2> = PolyVec::new();
        for poly in pv.polys.iter_mut() {
            for (j, c) in poly.coeffs.iter_mut().enumerate() {
                // Use values that compress well
                *c = ((j as i16) * 13) % (Q as i16);
            }
        }

        // Test with du=10
        let mut compressed = [0u8; 2 * 320];
        for (poly, dest) in pv.polys.iter().zip(compressed.chunks_exact_mut(320)) {
            poly_compress(poly, 10, dest);
        }

        let decompressed: PolyVec<2> = PolyVec::decompress(&compressed, 10);

        // Compression is lossy, but should be close
        for i in 0..2 {
            for j in 0..N {
                let orig = pv.polys[i].coeffs[j];
                let recov = decompressed.polys[i].coeffs[j];
                let diff = (orig - recov).abs();
                // Maximum error for d=10 compression is about q/2^10 ≈ 3.25
                assert!(
                    diff < 5 || (Q as i16 - diff) < 5,
                    "Coefficient error too large: orig={}, recov={}, diff={}",
                    orig,
                    recov,
                    diff
                );
            }
        }
    }

    #[test]
    fn row_product_overwrites_nonzero_output_for_zero_vector() {
        let row = core::array::from_fn(|_| Poly::from_coeffs([42; N]));
        let mut out = Poly::from_coeffs([17; N]);
        PolyVec::<2>::new().row_product_into(&row, &mut out);
        assert_eq!(out.coeffs, [0; N]);
    }

    #[test]
    #[should_panic(expected = "wrong encoded key vector length")]
    fn encoded_product_rejects_a_truncated_vector() {
        PolyVec::<2>::new().encoded_product_into(&[0; 2 * 384 - 1], &mut Poly::new());
    }

    #[test]
    #[should_panic(expected = "wrong encoded key vector length")]
    fn encoded_product_rejects_an_unused_suffix() {
        PolyVec::<2>::new().encoded_product_into(&[0; 2 * 384 + 1], &mut Poly::new());
    }

    #[test]
    fn encoded_product_matches_matrix_row_and_overwrites_output() {
        fn check<const K: usize>() {
            let mut lhs = PolyVec::<K>::new();
            let mut rhs = PolyVec::<K>::new();
            for i in 0..K {
                for j in 0..N {
                    lhs.polys[i].coeffs[j] = ((i + 1) * (j + 1)) as i16;
                    rhs.polys[i].coeffs[j] = (3 * i + j + 1) as i16;
                }
            }
            let mut encoded = [0u8; 4 * 384];
            lhs.to_bytes(&mut encoded[..K * 384]);

            let mut out = Poly::from_coeffs([-1; N]);
            let mut expected = Poly::new();
            rhs.row_product_into(&lhs.polys, &mut expected);
            assert!(expected.coeffs.iter().any(|&x| x != 0));
            rhs.encoded_product_into(&encoded[..K * 384], &mut out);
            assert_eq!(out.coeffs, expected.coeffs);
        }

        check::<2>();
        check::<3>();
        check::<4>();
    }

    #[test]
    fn test_polyvec_zeroize() {
        let mut pv: PolyVec<2> = PolyVec::new();
        for poly in pv.polys.iter_mut() {
            for c in poly.coeffs.iter_mut() {
                *c = 42;
            }
        }

        pv.zeroize();

        for poly in &pv.polys {
            for &c in &poly.coeffs {
                assert_eq!(c, 0);
            }
        }
    }
}
