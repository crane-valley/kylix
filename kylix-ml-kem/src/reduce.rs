use crate::params::common::Q;
use kylix_core::{
    define_barrett_reduce_rounded, define_caddq, define_montgomery_mul, define_montgomery_reduce,
};

pub const QINV: i32 = -3327;

#[allow(dead_code)]
pub const MONT: i16 = 2285;

pub const MONT_R2: i32 = 1353;

pub const BARRETT_MUL: i32 = 20159;

pub const INV_N_MONT: i16 = 1441;

define_barrett_reduce_rounded! {
    name: barrett_reduce,
    coeff: i16,
    wide: i32,
    q: Q,
    barrett_mul: BARRETT_MUL,
    shift: 26
}

define_montgomery_reduce! {
    name: montgomery_reduce,
    coeff: i16,
    wide: i32,
    q: Q,
    qinv: QINV,
    shift: 16
}

define_montgomery_mul! {
    name: montgomery_mul,
    coeff: i16,
    wide: i32,
    montgomery_reduce: montgomery_reduce
}

define_caddq! {
    name: caddq,
    coeff: i16,
    q: Q as i16
}

#[inline]
pub const fn cond_reduce(r: i16) -> i16 {
    let r_minus_q = r - Q as i16;
    let mask = r_minus_q >> 15;
    (r & mask) | (r_minus_q & !mask)
}

#[inline]
pub const fn barrett_reduce_full(a: i16) -> i16 {
    caddq(barrett_reduce(a))
}

#[inline]
pub const fn to_mont(a: i16) -> i16 {
    montgomery_reduce((a as i32) * MONT_R2)
}

#[cfg(test)]
#[inline]
pub const fn from_mont(a: i16) -> i16 {
    montgomery_reduce(a as i32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_barrett_reduce_small_positive() {
        for a in 0..Q as i16 {
            let r = barrett_reduce_full(a);
            assert!(
                r >= 0 && r < Q as i16,
                "barrett_reduce_full({}) = {} not in [0, q)",
                a,
                r
            );
            assert_eq!(r, a, "barrett_reduce_full({}) = {} (expected {})", a, r, a);
        }
    }

    #[test]
    fn test_barrett_reduce_at_q() {
        assert_eq!(barrett_reduce_full(Q as i16), 0);
        assert_eq!(barrett_reduce_full(Q as i16 + 1), 1);
        assert_eq!(barrett_reduce_full(2 * Q as i16), 0);
    }

    #[test]
    fn test_barrett_reduce_negative() {
        assert_eq!(barrett_reduce_full(-1), Q as i16 - 1);
        assert_eq!(barrett_reduce_full(-(Q as i16)), 0);
    }

    #[test]
    fn test_barrett_reduce_full_exhaustive() {
        for a in i16::MIN..=i16::MAX {
            let r = barrett_reduce(a);
            assert!(
                r > -(Q as i16) && r < Q as i16,
                "barrett_reduce({}) = {} outside (-q, q)",
                a,
                r
            );
            assert_eq!(
                barrett_reduce_full(a),
                a.rem_euclid(Q as i16),
                "barrett_reduce_full({})",
                a
            );
        }
    }

    #[test]
    fn test_caddq_exhaustive() {
        for a in -(Q as i16 - 1)..Q as i16 {
            assert_eq!(caddq(a), a.rem_euclid(Q as i16), "caddq({})", a);
        }
    }

    #[test]
    fn test_cond_reduce_exhaustive() {
        for r in 0..2 * Q as i16 {
            assert_eq!(cond_reduce(r), r % Q as i16, "cond_reduce({})", r);
        }
    }

    #[test]
    fn test_montgomery_reduce_basic() {
        let r = montgomery_reduce(1 << 16);
        let r_normalized = barrett_reduce_full(r);
        assert_eq!(
            r_normalized, 1,
            "montgomery_reduce(2^16) should be 1, got {}",
            r_normalized
        );
    }

    #[test]
    fn test_montgomery_roundtrip() {
        for a in (0..Q as i16).step_by(100) {
            let mont = to_mont(a);
            let back = from_mont(mont);
            let normalized = barrett_reduce_full(back);
            assert_eq!(
                normalized, a,
                "Montgomery roundtrip failed for {}: to_mont={}, back={}, normalized={}",
                a, mont, back, normalized
            );
        }
    }

    #[test]
    fn test_montgomery_mul_correctness() {
        let test_values = [0i16, 1, 100, 500, 1000, 2000, 3000, 3328];

        for &a in &test_values {
            for &b in &test_values {
                let expected = ((a as i32 * b as i32) % Q as i32) as i16;

                let mont_a = to_mont(a);
                let mont_b = to_mont(b);
                let mont_result = montgomery_mul(mont_a, mont_b);
                let result = from_mont(mont_result);
                let result_normalized = barrett_reduce_full(result);

                assert_eq!(
                    result_normalized, expected,
                    "Montgomery mul failed: {} * {} = {} (expected {})",
                    a, b, result_normalized, expected
                );
            }
        }
    }

    #[test]
    fn test_montgomery_mul_associativity() {
        let a = to_mont(123);
        let b = to_mont(456);
        let c = to_mont(789);

        let ab = montgomery_mul(a, b);
        let abc1 = montgomery_mul(ab, c);

        let bc = montgomery_mul(b, c);
        let abc2 = montgomery_mul(a, bc);

        let r1 = barrett_reduce_full(from_mont(abc1));
        let r2 = barrett_reduce_full(from_mont(abc2));

        assert_eq!(r1, r2, "Montgomery multiplication not associative");
    }

    #[test]
    fn test_constants() {
        assert_eq!((1i32 << 16) % Q as i32, MONT as i32);

        assert_eq!((1i64 << 32) % Q as i64, MONT_R2 as i64);

        let floor_val = (1i32 << 26) / Q as i32;
        assert!(
            BARRETT_MUL == floor_val || BARRETT_MUL == floor_val + 1,
            "BARRETT_MUL should be floor or ceiling of 2^26/q"
        );
    }
}
