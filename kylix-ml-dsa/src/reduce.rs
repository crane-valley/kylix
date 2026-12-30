use kylix_core::{
    define_barrett_reduce, define_caddq, define_freeze, define_montgomery_mul,
    define_montgomery_reduce,
};

pub const Q: i32 = 8_380_417;

pub const QINV: i32 = 58_728_449;

pub const BARRETT_MUL: i64 = 33_587_228;

define_barrett_reduce! {
    name: reduce32_approx,
    coeff: i32,
    wide: i64,
    q: Q,
    barrett_mul: BARRETT_MUL,
    shift: 48
}

define_montgomery_reduce! {
    name: montgomery_reduce,
    coeff: i32,
    wide: i64,
    q: Q,
    qinv: QINV,
    shift: 32
}

define_montgomery_mul! {
    name: montgomery_mul,
    coeff: i32,
    wide: i64,
    montgomery_reduce: montgomery_reduce
}

define_caddq! {
    name: caddq,
    coeff: i32,
    q: Q
}

// Canonical for every input in [-2^30, i32::MAX]. Some inputs below -170q yield a
// negative representative.
define_freeze! {
    name: reduce32,
    coeff: i32,
    q: Q,
    reduce_approx: reduce32_approx
}

#[inline]
pub const fn freeze(a: i32) -> i32 {
    reduce32(a)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_reduce32() {
        assert_eq!(reduce32(0), 0);
        assert_eq!(reduce32(Q), 0);
        assert_eq!(reduce32(Q + 1), 1);
        assert_eq!(reduce32(2 * Q), 0);
        assert_eq!(reduce32(-1), Q - 1);
        assert_eq!(reduce32(-Q), 0);
    }

    #[test]
    fn test_barrett_mul_is_floor_2_48_over_q() {
        assert_eq!(BARRETT_MUL, (1i64 << 48) / Q as i64);
    }

    #[test]
    fn test_reduce32_canonical_on_documented_domain() {
        let edges = [
            -(1 << 30),
            -(1 << 30) + 1,
            -8 * Q - 1,
            -2 * Q - 1,
            -Q - 1,
            -Q + 1,
            2 * Q - 1,
            i32::MAX - 1,
            i32::MAX,
        ];
        for a in edges {
            assert_eq!(reduce32(a), a.rem_euclid(Q), "reduce32({a})");
        }
        let mut a: i64 = -(1 << 30);
        while a <= i64::from(i32::MAX) {
            let x = a as i32;
            assert_eq!(reduce32(x), x.rem_euclid(Q), "reduce32({x})");
            a += 4093;
        }
        for x in -4 * Q..=4 * Q {
            assert_eq!(reduce32(x), x.rem_euclid(Q), "reduce32({x})");
        }
    }

    #[test]
    fn test_q_properties() {
        assert_eq!(Q, (1 << 23) - (1 << 13) + 1);
        assert_eq!(Q, 8_380_417);
    }

    #[test]
    fn test_freeze() {
        assert_eq!(freeze(0), 0);
        assert_eq!(freeze(Q), 0);
        assert_eq!(freeze(Q + 100), 100);
        assert_eq!(freeze(-100), Q - 100);
    }

    #[test]
    fn test_caddq() {
        assert_eq!(caddq(0), 0);
        assert_eq!(caddq(100), 100);
        assert_eq!(caddq(-1), Q - 1);
        assert_eq!(caddq(-100), Q - 100);
    }

    #[test]
    fn test_montgomery_reduce() {
        let r = montgomery_reduce(1i64 << 32);
        assert_eq!(freeze(r), 1);

        assert_eq!(freeze(montgomery_reduce(0i64)), 0);

        assert_eq!(freeze(montgomery_reduce((Q as i64) << 32)), 0);

        assert_eq!(freeze(montgomery_reduce(-(1i64 << 32))), Q - 1);

        assert_eq!(freeze(montgomery_reduce(2i64 << 32)), 2);
    }

    #[test]
    fn test_montgomery_mul() {
        let mont_r_mod_q = ((1i64 << 32) % Q as i64) as i32;
        let result = montgomery_mul(mont_r_mod_q, mont_r_mod_q);
        assert_eq!(freeze(result), mont_r_mod_q);

        assert_eq!(freeze(montgomery_mul(0, 1000)), 0);

        assert_eq!(freeze(montgomery_mul(mont_r_mod_q, 1)), 1);
    }
}
