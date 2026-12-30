use crate::address::{Address, AdrsType};
use crate::hash::{HashSuite, WotsHash, MAX_N};
use crate::lanes;
use crate::params::common::{LG_W, W};
use crate::utils::{base_2b, wots_checksum};
use zeroize::Zeroizing;

#[cfg(all(test, not(feature = "std")))]
use alloc::vec;
#[cfg(not(feature = "std"))]
use alloc::vec::Vec;

const MAX_WOTS_LEN: usize = 67;

pub(crate) fn encode_checksum(msg: &[u32], wots_len: usize, wots_len1: usize) -> Vec<u32> {
    let w = W as u32;
    let csum = wots_checksum(msg, w);

    let len2 = wots_len - wots_len1;
    let shift = (8 - ((len2 * LG_W) % 8)) % 8;
    let csum_bytes = ((csum as u64) << shift) as u32;
    let csum_total_bits = len2 * LG_W;
    let csum_bytes_needed = csum_total_bits.div_ceil(8);

    let mut csum_buf = [0u8; 4];
    csum_buf[4 - csum_bytes_needed..]
        .copy_from_slice(&csum_bytes.to_be_bytes()[4 - csum_bytes_needed..]);
    base_2b(&csum_buf[4 - csum_bytes_needed..], LG_W, len2)
}

fn wots_chain_to(
    out: &mut [u8],
    x: &[u8],
    i: u32,
    s: u32,
    hash: &impl WotsHash,
    adrs: &mut Address,
) {
    let n = out.len();

    out.copy_from_slice(x);

    if s == 0 {
        return;
    }

    let mut tmp = Zeroizing::new([0u8; MAX_N]);

    for j in i..(i + s) {
        adrs.set_hash(j);
        hash.f_to(&mut tmp[..n], adrs, out);
        out.copy_from_slice(&tmp[..n]);
    }
}

fn generate_chains<H: HashSuite>(
    out: &mut [u8],
    sk_seed: &[u8],
    pk_seed: &[u8],
    adrs: &Address,
    steps: impl Fn(usize) -> u32,
) {
    if H::is_shake(lanes::Internal) && lanes::wots_generate(out, sk_seed, pk_seed, adrs, &steps) {
        return;
    }
    let hash = H::wots_hash(pk_seed);
    let mut adrs = *adrs;
    let mut sk_adrs = adrs.with_type(AdrsType::WotsPrf);
    for (i, chain) in out.chunks_exact_mut(H::N).enumerate() {
        let mut sk_buf = Zeroizing::new([0u8; MAX_N]);
        sk_adrs.set_chain(i as u32);
        hash.prf_to(&mut sk_buf[..H::N], sk_seed, &sk_adrs);
        adrs.set_chain(i as u32);
        wots_chain_to(chain, &sk_buf[..H::N], 0, steps(i), &hash, &mut adrs);
    }
}

#[cfg(test)]
pub fn wots_pk_gen<H: HashSuite, const WOTS_LEN: usize>(
    sk_seed: &[u8],
    pk_seed: &[u8],
    adrs: &Address,
) -> Vec<u8> {
    let mut pk = vec![0u8; H::N];
    wots_pk_gen_to::<H, WOTS_LEN>(&mut pk, sk_seed, pk_seed, adrs);
    pk
}

pub fn wots_pk_gen_to<H: HashSuite, const WOTS_LEN: usize>(
    out: &mut [u8],
    sk_seed: &[u8],
    pk_seed: &[u8],
    adrs: &Address,
) {
    let n = H::N;
    let w = W as u32;
    debug_assert_eq!(out.len(), n);

    let wots_pk_adrs = adrs.with_type(AdrsType::WotsPk);
    let tmp_len = WOTS_LEN * n;
    let mut stack_tmp = [0u8; MAX_WOTS_LEN * MAX_N];
    let mut heap_tmp = Vec::new();
    let tmp = if tmp_len <= MAX_WOTS_LEN * MAX_N {
        &mut stack_tmp[..tmp_len]
    } else {
        heap_tmp.resize(tmp_len, 0);
        heap_tmp.as_mut()
    };

    generate_chains::<H>(tmp, sk_seed, pk_seed, adrs, |_| w - 1);
    H::t_l_to(out, pk_seed, &wots_pk_adrs, tmp);
}

pub fn wots_sign_to<H: HashSuite, const WOTS_LEN: usize, const WOTS_LEN1: usize>(
    out: &mut [u8],
    message: &[u8],
    sk_seed: &[u8],
    pk_seed: &[u8],
    adrs: &Address,
) {
    let n = H::N;
    debug_assert_eq!(out.len(), WOTS_LEN * n);

    let mut msg = base_2b(message, LG_W, WOTS_LEN1);
    msg.extend(encode_checksum(&msg, WOTS_LEN, WOTS_LEN1));

    generate_chains::<H>(&mut out[..WOTS_LEN * n], sk_seed, pk_seed, adrs, |i| msg[i]);
}

#[cfg(test)]
pub fn wots_sign<H: HashSuite, const WOTS_LEN: usize, const WOTS_LEN1: usize>(
    message: &[u8],
    sk_seed: &[u8],
    pk_seed: &[u8],
    adrs: &Address,
) -> Vec<u8> {
    let mut sig = vec![0u8; WOTS_LEN * H::N];
    wots_sign_to::<H, WOTS_LEN, WOTS_LEN1>(&mut sig, message, sk_seed, pk_seed, adrs);
    sig
}

#[cfg(test)]
pub fn wots_pk_from_sig<H: HashSuite, const WOTS_LEN: usize, const WOTS_LEN1: usize>(
    sig: &[u8],
    message: &[u8],
    pk_seed: &[u8],
    adrs: &Address,
) -> Vec<u8> {
    let mut pk = vec![0u8; H::N];
    wots_pk_from_sig_to::<H, WOTS_LEN, WOTS_LEN1>(&mut pk, sig, message, pk_seed, adrs);
    pk
}

pub fn wots_pk_from_sig_to<H: HashSuite, const WOTS_LEN: usize, const WOTS_LEN1: usize>(
    out: &mut [u8],
    sig: &[u8],
    message: &[u8],
    pk_seed: &[u8],
    adrs: &Address,
) {
    let w = W as u32;
    let n = H::N;
    debug_assert_eq!(out.len(), n);

    let mut msg = base_2b(message, LG_W, WOTS_LEN1);
    msg.extend(encode_checksum(&msg, WOTS_LEN, WOTS_LEN1));

    let wots_pk_adrs = adrs.with_type(AdrsType::WotsPk);

    let tmp_len = WOTS_LEN * n;
    let fill_tmp = |tmp: &mut [u8]| {
        let hash = H::wots_hash(pk_seed);
        let mut adrs = *adrs;
        for i in 0..WOTS_LEN {
            adrs.set_chain(i as u32);
            let sig_i = &sig[i * n..(i + 1) * n];
            wots_chain_to(
                &mut tmp[i * n..(i + 1) * n],
                sig_i,
                msg[i],
                w - 1 - msg[i],
                &hash,
                &mut adrs,
            );
        }
    };

    let mut stack_tmp = [0u8; MAX_WOTS_LEN * MAX_N];
    let mut heap_tmp = Vec::new();
    let tmp = if tmp_len <= MAX_WOTS_LEN * MAX_N {
        &mut stack_tmp[..tmp_len]
    } else {
        heap_tmp.resize(tmp_len, 0);
        heap_tmp.as_mut()
    };

    if !(H::is_shake(lanes::Internal)
        && lanes::wots_complete(tmp, &sig[..tmp_len], &msg, pk_seed, adrs))
    {
        fill_tmp(tmp);
    }
    H::t_l_to(out, pk_seed, &wots_pk_adrs, tmp);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash_shake::Shake128Hash;

    const N: usize = 16;
    const WOTS_LEN: usize = 35;
    const WOTS_LEN1: usize = 32;

    fn wots_chain<H: HashSuite>(
        x: &[u8],
        i: u32,
        s: u32,
        pk_seed: &[u8],
        adrs: &mut Address,
    ) -> Vec<u8> {
        let n = H::N;
        let mut out = vec![0u8; n];
        wots_chain_to(&mut out, x, i, s, &H::wots_hash(pk_seed), adrs);
        out
    }

    #[test]
    fn test_wots_chain_zero_steps() {
        let x = [0u8; N];
        let pk_seed = [1u8; N];
        let mut adrs = Address::wots_hash(0, 0, 0, 0, 0);

        let result = wots_chain::<Shake128Hash>(&x, 0, 0, &pk_seed, &mut adrs);
        assert_eq!(result, x.to_vec());
    }

    #[test]
    fn test_wots_chain_determinism() {
        let x = [0u8; N];
        let pk_seed = [1u8; N];
        let mut adrs1 = Address::wots_hash(0, 0, 0, 0, 0);
        let mut adrs2 = Address::wots_hash(0, 0, 0, 0, 0);

        let result1 = wots_chain::<Shake128Hash>(&x, 0, 5, &pk_seed, &mut adrs1);
        let result2 = wots_chain::<Shake128Hash>(&x, 0, 5, &pk_seed, &mut adrs2);

        assert_eq!(result1, result2);
        assert_eq!(result1.len(), N);
    }

    #[test]
    fn test_wots_chain_composition() {
        let x = [0u8; N];
        let pk_seed = [1u8; N];
        let mut adrs = Address::wots_hash(0, 0, 0, 0, 0);

        let full = wots_chain::<Shake128Hash>(&x, 0, 5, &pk_seed, &mut adrs);

        let mut adrs1 = Address::wots_hash(0, 0, 0, 0, 0);
        let mut adrs2 = Address::wots_hash(0, 0, 0, 0, 0);
        let partial1 = wots_chain::<Shake128Hash>(&x, 0, 3, &pk_seed, &mut adrs1);
        let partial2 = wots_chain::<Shake128Hash>(&partial1, 3, 2, &pk_seed, &mut adrs2);

        assert_eq!(full, partial2);
    }

    #[test]
    fn test_wots_pk_gen() {
        let sk_seed = [1u8; N];
        let pk_seed = [2u8; N];
        let adrs = Address::wots_hash(0, 0, 0, 0, 0);

        let pk = wots_pk_gen::<Shake128Hash, WOTS_LEN>(&sk_seed, &pk_seed, &adrs);
        assert_eq!(pk.len(), N);

        let adrs2 = Address::wots_hash(0, 0, 0, 0, 0);
        let pk2 = wots_pk_gen::<Shake128Hash, WOTS_LEN>(&sk_seed, &pk_seed, &adrs2);
        assert_eq!(pk, pk2);
    }

    #[test]
    fn test_wots_sign_verify_roundtrip() {
        let sk_seed = [1u8; N];
        let pk_seed = [2u8; N];
        let message = [3u8; N];
        let adrs = Address::wots_hash(0, 0, 0, 0, 0);

        let pk_adrs = Address::wots_hash(0, 0, 0, 0, 0);
        let pk = wots_pk_gen::<Shake128Hash, WOTS_LEN>(&sk_seed, &pk_seed, &pk_adrs);

        let sig =
            wots_sign::<Shake128Hash, WOTS_LEN, WOTS_LEN1>(&message, &sk_seed, &pk_seed, &adrs);
        assert_eq!(sig.len(), WOTS_LEN * N);

        let verify_adrs = Address::wots_hash(0, 0, 0, 0, 0);
        let recovered_pk = wots_pk_from_sig::<Shake128Hash, WOTS_LEN, WOTS_LEN1>(
            &sig,
            &message,
            &pk_seed,
            &verify_adrs,
        );

        assert_eq!(pk, recovered_pk);
    }

    #[test]
    fn test_wots_wrong_message_fails() {
        let sk_seed = [1u8; N];
        let pk_seed = [2u8; N];
        let message = [3u8; N];
        let wrong_message = [4u8; N];
        let adrs = Address::wots_hash(0, 0, 0, 0, 0);

        let pk_adrs = Address::wots_hash(0, 0, 0, 0, 0);
        let pk = wots_pk_gen::<Shake128Hash, WOTS_LEN>(&sk_seed, &pk_seed, &pk_adrs);

        let sig =
            wots_sign::<Shake128Hash, WOTS_LEN, WOTS_LEN1>(&message, &sk_seed, &pk_seed, &adrs);

        let verify_adrs = Address::wots_hash(0, 0, 0, 0, 0);
        let recovered_pk = wots_pk_from_sig::<Shake128Hash, WOTS_LEN, WOTS_LEN1>(
            &sig,
            &wrong_message,
            &pk_seed,
            &verify_adrs,
        );

        assert_ne!(pk, recovered_pk);
    }

    #[test]
    fn test_wots_different_addresses() {
        let sk_seed = [1u8; N];
        let pk_seed = [2u8; N];

        let adrs1 = Address::wots_hash(0, 0, 0, 0, 0);
        let adrs2 = Address::wots_hash(0, 0, 1, 0, 0);

        let pk1 = wots_pk_gen::<Shake128Hash, WOTS_LEN>(&sk_seed, &pk_seed, &adrs1);
        let pk2 = wots_pk_gen::<Shake128Hash, WOTS_LEN>(&sk_seed, &pk_seed, &adrs2);

        assert_ne!(pk1, pk2);
    }
}
