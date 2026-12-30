#![allow(clippy::needless_range_loop)]

use crate::poly::Poly;
use crate::sample::sample_ntt_from_seed;

pub fn sample_matrix<const K: usize>(rho: &[u8; 32], transpose: bool) -> [[Poly; K]; K] {
    let mut a: [[Poly; K]; K] = core::array::from_fn(|_| core::array::from_fn(|_| Poly::new()));

    #[cfg(feature = "simd")]
    if crate::simd::sample_matrix(rho, transpose, &mut a) {
        return a;
    }

    for i in 0..K {
        for j in 0..K {
            if transpose {
                a[i][j] = sample_ntt_from_seed(rho, j as u8, i as u8);
            } else {
                a[i][j] = sample_ntt_from_seed(rho, i as u8, j as u8);
            }
        }
    }

    a
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::params::common::Q;

    #[test]
    fn matrix_matches_independent_streams() {
        fn check<const K: usize>() {
            for byte in 0..16 {
                let seed = [byte; 32];
                for transposed in [false, true] {
                    let a = sample_matrix::<K>(&seed, transposed);
                    for i in 0..K {
                        for j in 0..K {
                            let (r, c) = if transposed { (j, i) } else { (i, j) };
                            let expected = sample_ntt_from_seed(&seed, r as u8, c as u8);
                            assert_eq!(a[i][j].coeffs, expected.coeffs);
                        }
                    }
                }
            }
        }
        check::<2>();
        check::<3>();
        check::<4>();
    }

    #[test]
    fn test_sample_matrix_deterministic() {
        let rho = [0x42u8; 32];
        let a1: [[Poly; 3]; 3] = sample_matrix(&rho, false);
        let a2: [[Poly; 3]; 3] = sample_matrix(&rho, false);

        for i in 0..3 {
            for j in 0..3 {
                for k in 0..256 {
                    assert_eq!(a1[i][j].coeffs[k], a2[i][j].coeffs[k]);
                }
            }
        }
    }

    #[test]
    fn test_sample_matrix_coefficients_in_range() {
        let rho = [0x42u8; 32];
        let a: [[Poly; 2]; 2] = sample_matrix(&rho, false);

        for i in 0..2 {
            for j in 0..2 {
                for k in 0..256 {
                    assert!(
                        a[i][j].coeffs[k] >= 0 && a[i][j].coeffs[k] < Q as i16,
                        "A[{}][{}][{}] = {} out of range [0, q-1]",
                        i,
                        j,
                        k,
                        a[i][j].coeffs[k]
                    );
                }
            }
        }
    }

    #[test]
    fn test_sample_matrix_transpose() {
        let rho = [0x42u8; 32];
        let a: [[Poly; 2]; 2] = sample_matrix(&rho, false);
        let at: [[Poly; 2]; 2] = sample_matrix(&rho, true);

        for i in 0..2 {
            for j in 0..2 {
                for k in 0..256 {
                    assert_eq!(
                        at[i][j].coeffs[k], a[j][i].coeffs[k],
                        "Transpose mismatch at [{},{}][{}]",
                        i, j, k
                    );
                }
            }
        }
    }
}
