use crate::ntt::{inv_ntt, ntt};
use crate::reduce::{caddq, freeze, montgomery_mul, reduce32, Q};
use zeroize::Zeroize;

pub const N: usize = 256;

#[derive(Clone)]
pub struct Poly {
    pub coeffs: [i32; N],
}

impl Zeroize for Poly {
    fn zeroize(&mut self) {
        // The slice form wipes in bulk, the array form coefficient by coefficient.
        self.coeffs.as_mut_slice().zeroize();
    }
}

impl Default for Poly {
    fn default() -> Self {
        Self::zero()
    }
}

impl Poly {
    #[inline]
    pub const fn zero() -> Self {
        Self { coeffs: [0; N] }
    }

    #[inline]
    pub const fn new(coeffs: [i32; N]) -> Self {
        Self { coeffs }
    }

    pub fn reduce(&mut self) {
        #[cfg(feature = "simd")]
        if crate::simd::reduce(&mut self.coeffs) {
            return;
        }
        for c in &mut self.coeffs {
            *c = reduce32(*c);
        }
    }

    pub fn caddq(&mut self) {
        #[cfg(feature = "simd")]
        if crate::simd::caddq(&mut self.coeffs) {
            return;
        }
        for c in &mut self.coeffs {
            *c = caddq(*c);
        }
    }

    pub fn freeze(&mut self) {
        for c in &mut self.coeffs {
            *c = freeze(*c);
        }
    }

    pub fn ntt(&mut self) {
        ntt(&mut self.coeffs);
    }

    pub fn inv_ntt(&mut self) {
        inv_ntt(&mut self.coeffs);
    }

    #[must_use]
    pub fn add(&self, other: &Self) -> Self {
        let mut r = Self::zero();
        for i in 0..N {
            r.coeffs[i] = self.coeffs[i] + other.coeffs[i];
        }
        r
    }

    pub fn add_assign(&mut self, other: &Self) {
        for i in 0..N {
            self.coeffs[i] += other.coeffs[i];
        }
    }

    #[must_use]
    pub fn sub(&self, other: &Self) -> Self {
        let mut r = Self::zero();
        for i in 0..N {
            r.coeffs[i] = self.coeffs[i] - other.coeffs[i];
        }
        r
    }

    pub fn sub_assign(&mut self, other: &Self) {
        for i in 0..N {
            self.coeffs[i] -= other.coeffs[i];
        }
    }

    #[must_use]
    pub fn pointwise_mul(&self, other: &Self) -> Self {
        let mut r = Self::zero();

        self.pointwise_into(other, &mut r);
        r
    }

    pub(crate) fn pointwise_into(&self, other: &Self, r: &mut Self) {
        #[cfg(feature = "simd")]
        if crate::simd::pointwise_mul(&mut r.coeffs, &self.coeffs, &other.coeffs) {
            return;
        }
        for i in 0..N {
            r.coeffs[i] = montgomery_mul(self.coeffs[i], other.coeffs[i]);
        }
    }

    pub fn pointwise_mul_acc(&mut self, a: &Self, b: &Self) {
        #[cfg(feature = "simd")]
        {
            if crate::simd::pointwise_mul_acc(&mut self.coeffs, &a.coeffs, &b.coeffs) {
                return;
            }
        }

        for i in 0..N {
            self.coeffs[i] += montgomery_mul(a.coeffs[i], b.coeffs[i]);
        }
    }

    pub fn shift_left(&mut self, d: u32) {
        for c in &mut self.coeffs {
            *c <<= d;
        }
    }

    pub fn check_norm(&self, bound: i32) -> bool {
        bool::from(self.check_norm_ct(bound))
    }

    pub(crate) fn check_norm_ct(&self, bound: i32) -> subtle::Choice {
        use subtle::ConstantTimeEq;
        if bound <= 0 {
            return subtle::Choice::from(0u8);
        }

        // Accepts reduced and centered coefficients: above Q/2 the magnitude is
        // Q - c. Only the combined borrow bit crosses subtle's barrier.
        let limit = (bound - 1) as u64;
        let mut failures = 0u64;
        for &c in &self.coeffs {
            let reduced = (((Q / 2).wrapping_sub(c) & !c) >> 31) as u32;
            let magnitude =
                (c.unsigned_abs() & !reduced) | ((Q as u32).wrapping_sub(c as u32) & reduced);
            failures |= limit.wrapping_sub(u64::from(magnitude));
        }
        (failures >> 63).ct_eq(&0)
    }

    pub fn norm_inf(&self) -> i32 {
        let mut max = 0;
        for &c in &self.coeffs {
            let mut t = freeze(c);
            if t > (Q - 1) / 2 {
                t = Q - t;
            }
            if t > max {
                max = t;
            }
        }
        max
    }
}

impl core::ops::Index<usize> for Poly {
    type Output = i32;

    fn index(&self, i: usize) -> &Self::Output {
        &self.coeffs[i]
    }
}

impl core::ops::IndexMut<usize> for Poly {
    fn index_mut(&mut self, i: usize) -> &mut Self::Output {
        &mut self.coeffs[i]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_poly_add_sub() {
        let mut a = Poly::zero();
        let mut b = Poly::zero();
        a.coeffs[0] = 100;
        a.coeffs[1] = 200;
        b.coeffs[0] = 50;
        b.coeffs[1] = 100;

        let c = a.add(&b);
        assert_eq!(c.coeffs[0], 150);
        assert_eq!(c.coeffs[1], 300);

        let d = a.sub(&b);
        assert_eq!(d.coeffs[0], 50);
        assert_eq!(d.coeffs[1], 100);
    }

    #[test]
    fn pointwise_into_overwrites_reused_storage() {
        let a = Poly { coeffs: [7; N] };
        let b = Poly { coeffs: [-3; N] };
        let mut dst = Poly { coeffs: [101; N] };
        a.pointwise_into(&b, &mut dst);
        assert_eq!(dst.coeffs, [montgomery_mul(7, -3); N]);
    }

    #[test]
    fn norm_scan_handles_both_representations_and_extremes() {
        let mut p = Poly::zero();
        for c in [
            i32::MIN,
            -Q,
            -1,
            0,
            1,
            Q / 2,
            Q / 2 + 1,
            Q - 1,
            Q,
            Q + 1,
            i32::MAX,
        ] {
            let expected = if c > Q / 2 {
                (Q as u32).wrapping_sub(c as u32)
            } else {
                c.unsigned_abs()
            };
            for index in [0, 1, 127, 255] {
                p.coeffs[index] = c;
                for bound in [1, 2, Q / 2, Q / 2 + 1, Q, Q + 1, i32::MAX] {
                    assert_eq!(p.check_norm(bound), expected < bound as u32);
                }
                p.coeffs[index] = 0;
            }
        }
    }

    #[test]
    fn test_poly_check_norm() {
        let mut p = Poly::zero();
        assert!(p.check_norm(1));

        p.coeffs[0] = 100;
        assert!(p.check_norm(101));
        assert!(!p.check_norm(100));
    }

    #[test]
    fn test_poly_check_norm_reduced_form() {
        let mut p = Poly::zero();

        p.coeffs[0] = Q - 50;
        assert!(p.check_norm(51));
        assert!(!p.check_norm(50));

        let mut p2 = Poly::zero();
        p2.coeffs[200] = Q - 1;
        assert!(p2.check_norm(2));
        assert!(!p2.check_norm(1));
    }

    #[test]
    fn test_poly_check_norm_non_positive_bound() {
        let p = Poly::zero();
        assert!(!p.check_norm(0));
        assert!(!p.check_norm(-1));
        assert!(!p.check_norm(i32::MIN));

        assert!(!bool::from(p.check_norm_ct(0)));
        assert!(!bool::from(p.check_norm_ct(-1)));
    }

    #[test]
    fn test_poly_norm_inf() {
        let mut p = Poly::zero();
        p.coeffs[0] = 50;
        p.coeffs[100] = 200;
        p.coeffs[200] = Q - 100;

        let norm = p.norm_inf();
        assert_eq!(norm, 200);
    }
}
