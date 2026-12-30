use crate::reduce::Q;

pub const D: u32 = 13;

#[inline]
pub fn power2round(r: i32) -> (i32, i32) {
    debug_assert!((0..Q).contains(&r), "power2round input {r} not in [0, q)");
    let r1 = (r + (1 << (D - 1)) - 1) >> D;
    let r0 = r - (r1 << D);
    (r1, r0)
}

#[inline]
pub fn decompose(r: i32, gamma2: i32) -> (i32, i32) {
    let alpha = 2 * gamma2;

    // Exact for r in [0, Q). 1025 = round(2^22 / 4092) and 11275 = round(2^24 / 1488)
    // divide by alpha / 128. The mask and the XOR wrap r1 = (Q - 1) / alpha to 0
    // without a branch.
    let mut r1 = (r + 127) >> 7;
    if gamma2 == 261888 {
        r1 = (r1 * 1025 + (1 << 21)) >> 22;
        r1 &= 15;
    } else {
        r1 = (r1 * 11275 + (1 << 23)) >> 24;
        r1 ^= ((43 - r1) >> 31) & r1;
    }

    let mut r0 = r - r1 * alpha;

    r0 -= (((Q - 1) / 2 - r0) >> 31) & Q;

    (r1, r0)
}

#[inline]
pub fn highbits(r: i32, gamma2: i32) -> i32 {
    decompose(r, gamma2).0
}

#[inline]
pub fn lowbits(r: i32, gamma2: i32) -> i32 {
    decompose(r, gamma2).1
}

#[inline]
pub fn make_hint(h1: i32, r: i32, gamma2: i32) -> i32 {
    let diff = (highbits(r, gamma2) ^ h1) as u32;
    ((diff | diff.wrapping_neg()) >> 31) as i32
}

#[inline]
pub fn use_hint(hint: i32, r: i32, gamma2: i32) -> i32 {
    let (r1, r0) = decompose(r, gamma2);

    if hint == 0 {
        return r1;
    }

    let m = if gamma2 == 261888 { 16 } else { 44 };

    if r0 > 0 {
        if r1 == m - 1 {
            0
        } else {
            r1 + 1
        }
    } else if r1 == 0 {
        m - 1
    } else {
        r1 - 1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_power2round() {
        for r in [0, 100, 1000, Q - 1, Q / 2] {
            let (r1, r0) = power2round(r);
            let reconstructed = r1 * (1 << D) + r0;
            assert_eq!(reconstructed, r, "Failed for r={r}");
        }
    }

    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "power2round input")]
    fn test_power2round_rejects_non_canonical_input() {
        let _ = power2round(Q);
    }

    #[test]
    fn test_power2round_r0_range() {
        let bound = 1 << (D - 1);
        for r in [0, 100, 1000, Q - 1, Q / 2, 4096, 4097, 8191, 8192] {
            let (_, r0) = power2round(r);
            assert!(r0 > -bound && r0 <= bound, "r0={r0} out of range for r={r}");
        }
    }

    #[test]
    fn test_decompose_gamma2_95232() {
        let gamma2 = 95232;
        for r in [0, 100, 1000, Q - 1, Q / 2] {
            let (_r1, r0) = decompose(r, gamma2);
            assert!(r0.abs() <= gamma2, "r0={r0} out of range");
        }
    }

    #[test]
    fn test_decompose_gamma2_261888() {
        let gamma2 = 261888;
        for r in [0, 100, 1000, Q - 1, Q / 2] {
            let (r1, _r0) = decompose(r, gamma2);
            assert!(r1 >= 0 && r1 < 16, "r1={r1} out of range");
        }
    }

    #[test]
    fn test_highbits_lowbits() {
        let gamma2 = 261888;
        for r in [0, 100, 1000, Q - 1, Q / 2] {
            let h = highbits(r, gamma2);
            let l = lowbits(r, gamma2);
            let (h2, l2) = decompose(r, gamma2);
            assert_eq!(h, h2);
            assert_eq!(l, l2);
        }
    }

    #[test]
    fn test_make_use_hint() {
        let gamma2 = 261888;
        let r = 1000000;

        let h = highbits(r, gamma2);
        let recovered = use_hint(0, r, gamma2);
        assert_eq!(h, recovered);
    }
}
