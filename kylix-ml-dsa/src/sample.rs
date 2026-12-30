use crate::hash::Shake128Xof;
use crate::poly::{Poly, N};
use crate::reduce::Q;
use kylix_core::hash::Shake256;
use zeroize::Zeroizing;

const REJECTION_BOUND: i32 = Q;

pub fn sample_ntt(xof: &mut Shake128Xof) -> Poly {
    let mut poly = Poly::zero();
    let mut ctr = 0;

    while ctr < N {
        let buf = xof.squeeze_three();

        let t = (buf[0] as i32) | ((buf[1] as i32) << 8) | (((buf[2] & 0x7F) as i32) << 16);

        if t < REJECTION_BOUND {
            poly.coeffs[ctr] = t;
            ctr += 1;
        }
    }

    poly
}

pub(crate) struct EtaCheck<const ETA: usize>;

impl<const ETA: usize> EtaCheck<ETA> {
    pub(crate) const SUPPORTED: () = assert!(
        ETA == 2 || ETA == 4,
        "unsupported eta: FIPS 204 defines only eta = 2 or 4"
    );
}

pub fn sample_eta<const ETA: usize>(seed: &[u8], nonce: u16, poly: &mut Poly) {
    let () = EtaCheck::<ETA>::SUPPORTED;

    let mut hasher = Shake256::new();
    hasher.update(seed);
    hasher.update(&nonce.to_le_bytes());
    let mut xof = hasher.finalize_xof();
    let mut buf = Zeroizing::new([0u8; 136]);

    if ETA == 2 {
        let mut ctr = 0;
        while ctr < N {
            xof.read(&mut buf[..]);

            let mut pos = 0;
            while ctr < N && pos < buf.len() {
                let t0 = (buf[pos] & 0x0F) as i32;
                let t1 = (buf[pos] >> 4) as i32;
                pos += 1;

                if t0 < 15 {
                    let a = t0 - (205 * t0 >> 10) * 5;
                    poly.coeffs[ctr] = 2 - a;
                    ctr += 1;
                }
                if ctr < N && t1 < 15 {
                    let a = t1 - (205 * t1 >> 10) * 5;
                    poly.coeffs[ctr] = 2 - a;
                    ctr += 1;
                }
            }
        }
    } else if ETA == 4 {
        let mut ctr = 0;
        while ctr < N {
            xof.read(&mut buf[..]);

            let mut pos = 0;
            while ctr < N && pos < buf.len() {
                let t0 = (buf[pos] & 0x0F) as i32;
                let t1 = (buf[pos] >> 4) as i32;
                pos += 1;

                if t0 < 9 {
                    poly.coeffs[ctr] = 4 - t0;
                    ctr += 1;
                }
                if ctr < N && t1 < 9 {
                    poly.coeffs[ctr] = 4 - t1;
                    ctr += 1;
                }
            }
        }
    } else {
        unreachable!("sample_eta: unsupported eta");
    }
}

pub fn sample_mask(seed: &[u8; 64], nonce: u16, gamma1_bits: u32, poly: &mut Poly) {
    let mut hasher = Shake256::new();
    hasher.update(seed);
    hasher.update(&nonce.to_le_bytes());
    let mut xof = hasher.finalize_xof();

    if gamma1_bits == 17 {
        let mut buf = Zeroizing::new([0u8; 576]);
        xof.read(&mut buf[..]);

        for i in 0..N {
            let idx = i * 18 / 8;
            let off = (i * 18) % 8;

            let mut t = (buf[idx] as i32) >> off;
            t |= (buf[idx + 1] as i32) << (8 - off);
            t |= ((buf[idx + 2] as i32) << (16 - off)) & 0x3FFFF;
            t &= 0x3FFFF;

            poly.coeffs[i] = (1 << 17) - t;
        }
    } else {
        let mut buf = Zeroizing::new([0u8; 640]);
        xof.read(&mut buf[..]);

        for i in 0..N {
            let idx = i * 20 / 8;
            let off = (i * 20) % 8;

            let mut t = (buf[idx] as i32) >> off;
            t |= (buf[idx + 1] as i32) << (8 - off);
            t |= (buf[idx + 2] as i32) << (16 - off);
            if off > 4 {
                t |= (buf[idx + 3] as i32) << (24 - off);
            }
            t &= 0xFFFFF;

            poly.coeffs[i] = (1 << 19) - t;
        }
    }
}

pub fn sample_in_ball(seed: &[u8], tau: usize, poly: &mut Poly) {
    let mut buf = Zeroizing::new([0u8; 136]);
    #[cfg(all(feature = "simd", target_arch = "x86_64"))]
    if crate::simd::single::first_block(seed, &[], &mut buf[..])
        && fill_ball(tau, poly, &mut buf, |_| false)
    {
        return;
    }
    // If the first block above held too few indices, this replays the stream from
    // the start, so that no candidate is skipped.
    let mut hasher = Shake256::new();
    hasher.update(seed);
    let mut xof = hasher.finalize_xof();
    xof.read(&mut buf[..]);
    fill_ball(tau, poly, &mut buf, |next| {
        xof.read(next);
        true
    });
}

fn fill_ball(
    tau: usize,
    poly: &mut Poly,
    buf: &mut [u8; 136],
    mut refill: impl FnMut(&mut [u8]) -> bool,
) -> bool {
    poly.coeffs.fill(0);
    let mut sign_bits = Zeroizing::new(u64::from_le_bytes(core::array::from_fn(|i| buf[i])));
    let mut pos = 8;
    for i in (N - tau)..N {
        loop {
            if pos == buf.len() {
                if !refill(buf) {
                    return false;
                }
                pos = 0;
            }
            let j = buf[pos] as usize;
            pos += 1;
            if j <= i {
                poly.coeffs[i] = poly.coeffs[j];
                poly.coeffs[j] = 1 - 2 * (*sign_bits as i32 & 1);
                *sign_bits >>= 1;
                break;
            }
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn challenge_refill_preserves_signs_and_positions() {
        let mut p = Poly::zero();
        let mut block = [255; 136];
        assert!(!fill_ball(2, &mut p, &mut block, |_| false));
        assert!(fill_ball(2, &mut p, &mut block, |more| {
            more.fill(0);
            true
        }));
        assert_eq!(p.coeffs[0], -1);
        assert_eq!(p.coeffs[255], -1);
        assert_eq!(p.coeffs.iter().filter(|&&x| x != 0).count(), 2);
    }

    #[test]
    fn test_sample_eta2() {
        let seed = [0u8; 32];
        let mut poly = Poly::zero();
        sample_eta::<2>(&seed, 0, &mut poly);

        for &c in &poly.coeffs {
            assert!(c >= -2 && c <= 2, "coefficient {c} out of range");
        }
    }

    #[test]
    fn test_sample_eta4() {
        let seed = [0u8; 32];
        let mut poly = Poly::zero();
        sample_eta::<4>(&seed, 0, &mut poly);

        for &c in &poly.coeffs {
            assert!(c >= -4 && c <= 4, "coefficient {c} out of range");
        }
    }

    #[test]
    fn test_sample_in_ball() {
        let seed = [0u8; 32];
        let tau = 39;
        let mut poly = Poly::zero();
        sample_in_ball(&seed, tau, &mut poly);

        let mut count = 0;
        for &c in &poly.coeffs {
            if c != 0 {
                assert!(c == 1 || c == -1, "non-zero coefficient must be +/-1");
                count += 1;
            }
        }
        assert_eq!(count, tau, "should have exactly tau non-zero coefficients");
    }

    #[test]
    fn test_sample_deterministic() {
        let seed = [42u8; 32];
        let mut poly1 = Poly::zero();
        sample_eta::<2>(&seed, 0, &mut poly1);
        let mut poly2 = Poly::zero();
        sample_eta::<2>(&seed, 0, &mut poly2);

        assert_eq!(poly1.coeffs, poly2.coeffs);
    }
}
