use crate::ntt::pointwise_acc;
use crate::poly::Poly;
use subtle::Choice;
use zeroize::Zeroize;

#[derive(Clone, Zeroize)]
pub struct PolyVecK<const K: usize> {
    pub polys: [Poly; K],
}

impl<const K: usize> Default for PolyVecK<K> {
    fn default() -> Self {
        Self::zero()
    }
}

impl<const K: usize> PolyVecK<K> {
    pub fn zero() -> Self {
        Self {
            polys: core::array::from_fn(|_| Poly::zero()),
        }
    }

    pub fn ntt(&mut self) {
        for p in &mut self.polys {
            p.ntt();
        }
    }

    pub fn inv_ntt(&mut self) {
        for p in &mut self.polys {
            p.inv_ntt();
        }
    }

    #[must_use]
    pub fn add(&self, other: &Self) -> Self {
        let mut r = Self::zero();
        for i in 0..K {
            r.polys[i] = self.polys[i].add(&other.polys[i]);
        }
        r
    }

    pub fn add_assign(&mut self, other: &Self) {
        for i in 0..K {
            self.polys[i].add_assign(&other.polys[i]);
        }
    }

    #[must_use]
    pub fn sub(&self, other: &Self) -> Self {
        let mut r = Self::zero();
        for i in 0..K {
            r.polys[i] = self.polys[i].sub(&other.polys[i]);
        }
        r
    }

    pub fn reduce(&mut self) {
        for p in &mut self.polys {
            p.reduce();
        }
    }

    pub fn freeze(&mut self) {
        for p in &mut self.polys {
            p.freeze();
        }
    }

    pub fn check_norm(&self, bound: i32) -> bool {
        let mut pass = Choice::from(1u8);
        for p in &self.polys {
            pass &= p.check_norm_ct(bound);
        }
        bool::from(pass)
    }

    pub fn caddq(&mut self) {
        for p in &mut self.polys {
            p.caddq();
        }
    }
}

#[derive(Clone, Zeroize)]
pub struct PolyVecL<const L: usize> {
    pub polys: [Poly; L],
}

impl<const L: usize> Default for PolyVecL<L> {
    fn default() -> Self {
        Self::zero()
    }
}

impl<const L: usize> PolyVecL<L> {
    pub fn zero() -> Self {
        Self {
            polys: core::array::from_fn(|_| Poly::zero()),
        }
    }

    pub fn ntt(&mut self) {
        for p in &mut self.polys {
            p.ntt();
        }
    }

    pub fn inv_ntt(&mut self) {
        for p in &mut self.polys {
            p.inv_ntt();
        }
    }

    #[must_use]
    pub fn add(&self, other: &Self) -> Self {
        let mut r = Self::zero();
        for i in 0..L {
            r.polys[i] = self.polys[i].add(&other.polys[i]);
        }
        r
    }

    #[must_use]
    pub fn sub(&self, other: &Self) -> Self {
        let mut r = Self::zero();
        for i in 0..L {
            r.polys[i] = self.polys[i].sub(&other.polys[i]);
        }
        r
    }

    pub fn reduce(&mut self) {
        for p in &mut self.polys {
            p.reduce();
        }
    }

    pub fn freeze(&mut self) {
        for p in &mut self.polys {
            p.freeze();
        }
    }

    pub fn check_norm(&self, bound: i32) -> bool {
        let mut pass = Choice::from(1u8);
        for p in &self.polys {
            pass &= p.check_norm_ct(bound);
        }
        bool::from(pass)
    }

    pub fn caddq(&mut self) {
        for p in &mut self.polys {
            p.caddq();
        }
    }
}

pub(crate) type MatrixRows<const K: usize, const L: usize> = [PolyVecL<L>; K];

pub struct Matrix<const K: usize, const L: usize> {
    pub rows: [PolyVecL<L>; K],
}

impl<const K: usize, const L: usize> Matrix<K, L> {
    pub fn zero() -> Self {
        Self {
            rows: core::array::from_fn(|_| PolyVecL::zero()),
        }
    }

    pub fn mul_vec(&self, s: &PolyVecL<L>) -> PolyVecK<K> {
        let mut t = PolyVecK::zero();

        Self::mul_vec_into(&self.rows, s, &mut t);
        t
    }

    // |A| < Q, |s_hat| < 9Q and at most seven columns keep each sum below
    // 63 Q^2 < 2^31 Q, so one Montgomery reduction yields values in (-Q, Q).
    pub(crate) fn mul_for_inverse(rows: &MatrixRows<K, L>, s: &PolyVecL<L>, t: &mut PolyVecK<K>) {
        #[cfg(all(
            feature = "simd",
            any(
                target_arch = "x86_64",
                all(target_arch = "aarch64", target_feature = "neon")
            )
        ))]
        if L <= 7 && crate::simd::dot::product(rows, s, t) {
            return;
        }
        Self::mul_vec_into(rows, s, t);
        t.reduce();
    }

    // |A| < Q and the transforms are below 9Q, so the fused sum stays below
    // (7*9 + 9*9) Q^2 < 2^31 Q and one Montgomery reduction suffices.
    pub(crate) fn mul_for_verify(
        &self,
        z: &PolyVecL<L>,
        c: &Poly,
        t1: &PolyVecK<K>,
        w: &mut PolyVecK<K>,
    ) {
        #[cfg(all(feature = "simd", target_arch = "x86_64"))]
        if L <= 7 && crate::simd::dot::verify(&self.rows, z, c, t1, w) {
            return;
        }
        Self::mul_for_inverse(&self.rows, z, w);
        for (dst, key) in w.polys.iter_mut().zip(&t1.polys) {
            dst.sub_assign(&c.pointwise_mul(key));
        }
        w.reduce();
    }

    fn mul_vec_into(rows: &MatrixRows<K, L>, s: &PolyVecL<L>, t: &mut PolyVecK<K>) {
        for i in 0..K {
            t.polys[i].coeffs.fill(0);
            for j in 0..L {
                pointwise_acc(
                    &mut t.polys[i].coeffs,
                    &rows[i].polys[j].coeffs,
                    &s.polys[j].coeffs,
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verification_product_matches_separate_reductions_at_bounds() {
        use crate::reduce::{montgomery_mul, Q};

        fn check<const L: usize>() {
            let mut a = Matrix::<2, L>::zero();
            let mut z = PolyVecL::<L>::zero();
            let mut c = Poly::zero();
            let mut t1 = PolyVecK::<2>::zero();
            let limit = 9 * Q - 1;
            for i in 0..crate::poly::N {
                let x = if i % 2 == 0 { limit } else { -limit };
                c.coeffs[i] = x;
                t1.polys[0].coeffs[i] = -limit;
                t1.polys[1].coeffs[i] = (i as i32 * 379_513) % (2 * limit) - limit;
                for j in 0..L {
                    z.polys[j].coeffs[i] = x;
                    a.rows[0].polys[j].coeffs[i] = Q - 1;
                    a.rows[1].polys[j].coeffs[i] = ((j * 11_923 + i * 71_297) as i32) % Q;
                }
            }
            let mut w = PolyVecK::zero();
            a.mul_for_verify(&z, &c, &t1, &mut w);
            for k in 0..2 {
                for (i, &actual) in w.polys[k].coeffs.iter().enumerate() {
                    let mut expected = -montgomery_mul(c.coeffs[i], t1.polys[k].coeffs[i]);
                    for j in 0..L {
                        expected +=
                            montgomery_mul(a.rows[k].polys[j].coeffs[i], z.polys[j].coeffs[i]);
                    }
                    assert!(actual.abs() < Q);
                    assert_eq!(actual.rem_euclid(Q), expected.rem_euclid(Q));
                }
            }
        }
        check::<4>();
        check::<5>();
        check::<7>();
    }

    #[test]
    fn inverse_inputs_match_separate_reductions() {
        use crate::reduce::Q;
        fn check<const L: usize>() {
            let mut a = Matrix::<2, L>::zero();
            let mut v = PolyVecL::<L>::zero();
            for j in 0..L {
                for i in 0..crate::poly::N {
                    a.rows[0].polys[j].coeffs[i] = Q - 1;
                    a.rows[1].polys[j].coeffs[i] = ((j * 11923 + i * 71297) as i32) % Q;
                    v.polys[j].coeffs[i] = if i % 2 == 0 { 9 * Q - 1 } else { 1 - 9 * Q };
                }
            }
            let mut result = PolyVecK::zero();
            Matrix::mul_for_inverse(&a.rows, &v, &mut result);
            let mut expected = a.mul_vec(&v);
            expected.reduce();
            for (p, reference) in result.polys.iter().zip(&expected.polys) {
                assert!(p.coeffs.iter().all(|x| x.abs() < Q));
                assert_eq!(p.coeffs.map(|x| x.rem_euclid(Q)), reference.coeffs);
            }
        }
        check::<4>();
        check::<5>();
        check::<7>();
    }

    #[test]
    fn test_polyvec_add_sub() {
        let mut v1 = PolyVecK::<4>::zero();
        let mut v2 = PolyVecK::<4>::zero();

        v1.polys[0].coeffs[0] = 100;
        v2.polys[0].coeffs[0] = 50;

        let sum = v1.add(&v2);
        assert_eq!(sum.polys[0].coeffs[0], 150);

        let diff = v1.sub(&v2);
        assert_eq!(diff.polys[0].coeffs[0], 50);
    }

    #[test]
    fn test_polyvec_check_norm() {
        let mut v = PolyVecK::<4>::zero();
        assert!(v.check_norm(1));

        v.polys[0].coeffs[0] = 100;
        assert!(v.check_norm(101));
        assert!(!v.check_norm(100));
    }

    #[test]
    fn test_polyvec_check_norm_non_first_poly() {
        use crate::reduce::Q;

        let mut v = PolyVecK::<4>::zero();
        v.polys[2].coeffs[100] = Q - 75;
        assert!(v.check_norm(76));
        assert!(!v.check_norm(75));

        let mut v2 = PolyVecK::<4>::zero();
        v2.polys[3].coeffs[255] = 200;
        assert!(v2.check_norm(201));
        assert!(!v2.check_norm(200));
    }
}
