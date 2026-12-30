use crate::address::{Address, AdrsType};
use crate::hash::{HashSuite, MAX_N};
#[cfg(test)]
use crate::wots::wots_pk_gen;
use crate::wots::{wots_pk_from_sig_to, wots_pk_gen_to, wots_sign_to};
use zeroize::Zeroize;

#[cfg(all(test, not(feature = "std")))]
use alloc::vec;
#[cfg(test)]
use alloc::vec::Vec;

#[cfg(test)]
pub fn xmss_node<H: HashSuite, const WOTS_LEN: usize>(
    sk_seed: &[u8],
    i: u32,
    z: u32,
    pk_seed: &[u8],
    adrs: &Address,
) -> Vec<u8> {
    if z == 0 {
        let mut leaf_adrs = *adrs;
        leaf_adrs.set_type(AdrsType::WotsHash);
        leaf_adrs.set_keypair(i);
        wots_pk_gen::<H, WOTS_LEN>(sk_seed, pk_seed, &leaf_adrs)
    } else {
        let left = xmss_node::<H, WOTS_LEN>(sk_seed, 2 * i, z - 1, pk_seed, adrs);
        let right = xmss_node::<H, WOTS_LEN>(sk_seed, 2 * i + 1, z - 1, pk_seed, adrs);

        let mut node_adrs = *adrs;
        node_adrs.set_type(AdrsType::Tree);
        node_adrs.set_tree_height(z);
        node_adrs.set_tree_index(i);
        H::h(pk_seed, &node_adrs, &left, &right)
    }
}

pub fn xmss_node_to<H: HashSuite, const WOTS_LEN: usize>(
    out: &mut [u8],
    sk_seed: &[u8],
    i: u32,
    z: u32,
    pk_seed: &[u8],
    adrs: &Address,
) {
    let n = H::N;
    debug_assert_eq!(out.len(), n);

    if z == 0 {
        let mut leaf_adrs = *adrs;
        leaf_adrs.set_type(AdrsType::WotsHash);
        leaf_adrs.set_keypair(i);
        wots_pk_gen_to::<H, WOTS_LEN>(out, sk_seed, pk_seed, &leaf_adrs);
    } else {
        let mut left = [0u8; MAX_N];
        let mut right = [0u8; MAX_N];
        xmss_node_to::<H, WOTS_LEN>(&mut left[..n], sk_seed, 2 * i, z - 1, pk_seed, adrs);
        xmss_node_to::<H, WOTS_LEN>(&mut right[..n], sk_seed, 2 * i + 1, z - 1, pk_seed, adrs);

        let mut node_adrs = *adrs;
        node_adrs.set_type(AdrsType::Tree);
        node_adrs.set_tree_height(z);
        node_adrs.set_tree_index(i);
        H::h_to(out, pk_seed, &node_adrs, &left[..n], &right[..n]);
        left.zeroize();
        right.zeroize();
    }
}

pub fn xmss_sign_to<H: HashSuite, const WOTS_LEN: usize, const WOTS_LEN1: usize>(
    out: &mut [u8],
    message: &[u8],
    sk_seed: &[u8],
    idx: u32,
    pk_seed: &[u8],
    adrs: &Address,
    h_prime: usize,
) {
    let n = H::N;
    let wots_sig_len = WOTS_LEN * n;
    debug_assert_eq!(out.len(), wots_sig_len + h_prime * n);

    let mut wots_adrs = *adrs;
    wots_adrs.set_type(AdrsType::WotsHash);
    wots_adrs.set_keypair(idx);
    wots_sign_to::<H, WOTS_LEN, WOTS_LEN1>(
        &mut out[..wots_sig_len],
        message,
        sk_seed,
        pk_seed,
        &wots_adrs,
    );

    for j in 0..h_prime {
        let sibling_idx = (idx >> j) ^ 1;
        xmss_node_to::<H, WOTS_LEN>(
            &mut out[wots_sig_len + j * n..wots_sig_len + (j + 1) * n],
            sk_seed,
            sibling_idx,
            j as u32,
            pk_seed,
            adrs,
        );
    }
}

#[cfg(test)]
pub fn xmss_sign<H: HashSuite, const WOTS_LEN: usize, const WOTS_LEN1: usize>(
    message: &[u8],
    sk_seed: &[u8],
    idx: u32,
    pk_seed: &[u8],
    adrs: &Address,
    h_prime: usize,
) -> Vec<u8> {
    let n = H::N;
    let mut sig = vec![0u8; WOTS_LEN * n + h_prime * n];
    xmss_sign_to::<H, WOTS_LEN, WOTS_LEN1>(&mut sig, message, sk_seed, idx, pk_seed, adrs, h_prime);
    sig
}

#[cfg(test)]
pub fn xmss_pk_from_sig<H: HashSuite, const WOTS_LEN: usize, const WOTS_LEN1: usize>(
    idx: u32,
    sig_xmss: &[u8],
    message: &[u8],
    pk_seed: &[u8],
    adrs: &Address,
    h_prime: usize,
) -> Vec<u8> {
    let mut root = vec![0u8; H::N];
    xmss_pk_from_sig_to::<H, WOTS_LEN, WOTS_LEN1>(
        &mut root, idx, sig_xmss, message, pk_seed, adrs, h_prime,
    );
    root
}

pub fn xmss_pk_from_sig_to<H: HashSuite, const WOTS_LEN: usize, const WOTS_LEN1: usize>(
    out: &mut [u8],
    idx: u32,
    sig_xmss: &[u8],
    message: &[u8],
    pk_seed: &[u8],
    adrs: &Address,
    h_prime: usize,
) {
    let n = H::N;
    let wots_sig_len = WOTS_LEN * n;
    debug_assert_eq!(out.len(), n);

    let sig_wots = &sig_xmss[..wots_sig_len];
    let auth = &sig_xmss[wots_sig_len..];

    let mut wots_adrs = *adrs;
    wots_adrs.set_type(AdrsType::WotsHash);
    wots_adrs.set_keypair(idx);
    let mut node = [0u8; MAX_N];
    wots_pk_from_sig_to::<H, WOTS_LEN, WOTS_LEN1>(
        &mut node[..n],
        sig_wots,
        message,
        pk_seed,
        &wots_adrs,
    );

    let mut tree_adrs = *adrs;
    tree_adrs.set_type(AdrsType::Tree);
    let mut tmp = [0u8; MAX_N];

    for j in 0..h_prime {
        tree_adrs.set_tree_height((j + 1) as u32);
        tree_adrs.set_tree_index(idx >> (j + 1));

        let auth_j = &auth[j * n..(j + 1) * n];

        if (idx >> j) & 1 == 0 {
            H::h_to(&mut tmp[..n], pk_seed, &tree_adrs, &node[..n], auth_j);
        } else {
            H::h_to(&mut tmp[..n], pk_seed, &tree_adrs, auth_j, &node[..n]);
        }
        node[..n].copy_from_slice(&tmp[..n]);
    }

    out.copy_from_slice(&node[..n]);
    node.zeroize();
    tmp.zeroize();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash_shake::Shake128Hash;

    const N: usize = 16;
    const WOTS_LEN: usize = 35;
    const WOTS_LEN1: usize = 32;
    const H_PRIME: usize = 4;

    #[test]
    fn test_xmss_node_leaf() {
        let sk_seed = [1u8; N];
        let pk_seed = [2u8; N];
        let adrs = Address::tree_node(0, 0, 0, 0);

        let leaf = xmss_node::<Shake128Hash, WOTS_LEN>(&sk_seed, 0, 0, &pk_seed, &adrs);
        assert_eq!(leaf.len(), N);

        let adrs2 = Address::tree_node(0, 0, 0, 0);
        let leaf2 = xmss_node::<Shake128Hash, WOTS_LEN>(&sk_seed, 0, 0, &pk_seed, &adrs2);
        assert_eq!(leaf, leaf2);
    }

    #[test]
    fn test_xmss_node_different_indices() {
        let sk_seed = [1u8; N];
        let pk_seed = [2u8; N];
        let adrs1 = Address::tree_node(0, 0, 0, 0);
        let adrs2 = Address::tree_node(0, 0, 0, 0);

        let leaf0 = xmss_node::<Shake128Hash, WOTS_LEN>(&sk_seed, 0, 0, &pk_seed, &adrs1);
        let leaf1 = xmss_node::<Shake128Hash, WOTS_LEN>(&sk_seed, 1, 0, &pk_seed, &adrs2);

        assert_ne!(leaf0, leaf1);
    }

    #[test]
    fn test_xmss_node_internal() {
        let sk_seed = [1u8; N];
        let pk_seed = [2u8; N];
        let adrs = Address::tree_node(0, 0, 0, 0);

        let root = xmss_node::<Shake128Hash, WOTS_LEN>(&sk_seed, 0, 2, &pk_seed, &adrs);
        assert_eq!(root.len(), N);
    }

    #[test]
    fn test_xmss_sign_verify_roundtrip() {
        let sk_seed = [1u8; N];
        let pk_seed = [2u8; N];
        let message = [3u8; N];
        let idx = 0u32;

        let root_adrs = Address::tree_node(0, 0, 0, 0);
        let expected_root =
            xmss_node::<Shake128Hash, WOTS_LEN>(&sk_seed, 0, H_PRIME as u32, &pk_seed, &root_adrs);

        let sign_adrs = Address::tree_node(0, 0, 0, 0);
        let sig = xmss_sign::<Shake128Hash, WOTS_LEN, WOTS_LEN1>(
            &message, &sk_seed, idx, &pk_seed, &sign_adrs, H_PRIME,
        );

        assert_eq!(sig.len(), WOTS_LEN * N + H_PRIME * N);

        let verify_adrs = Address::tree_node(0, 0, 0, 0);
        let recovered_root = xmss_pk_from_sig::<Shake128Hash, WOTS_LEN, WOTS_LEN1>(
            idx,
            &sig,
            &message,
            &pk_seed,
            &verify_adrs,
            H_PRIME,
        );

        assert_eq!(expected_root, recovered_root);
    }

    #[test]
    fn test_xmss_different_leaf_indices() {
        let sk_seed = [1u8; N];
        let pk_seed = [2u8; N];
        let message = [3u8; N];

        let root_adrs = Address::tree_node(0, 0, 0, 0);
        let expected_root =
            xmss_node::<Shake128Hash, WOTS_LEN>(&sk_seed, 0, H_PRIME as u32, &pk_seed, &root_adrs);

        for idx in 0..(1u32 << H_PRIME) {
            let sign_adrs = Address::tree_node(0, 0, 0, 0);
            let sig = xmss_sign::<Shake128Hash, WOTS_LEN, WOTS_LEN1>(
                &message, &sk_seed, idx, &pk_seed, &sign_adrs, H_PRIME,
            );

            let verify_adrs = Address::tree_node(0, 0, 0, 0);
            let recovered_root = xmss_pk_from_sig::<Shake128Hash, WOTS_LEN, WOTS_LEN1>(
                idx,
                &sig,
                &message,
                &pk_seed,
                &verify_adrs,
                H_PRIME,
            );

            assert_eq!(expected_root, recovered_root, "Failed for leaf index {idx}");
        }
    }

    #[test]
    fn test_xmss_wrong_message_fails() {
        let sk_seed = [1u8; N];
        let pk_seed = [2u8; N];
        let message = [3u8; N];
        let wrong_message = [4u8; N];
        let idx = 0u32;

        let root_adrs = Address::tree_node(0, 0, 0, 0);
        let expected_root =
            xmss_node::<Shake128Hash, WOTS_LEN>(&sk_seed, 0, H_PRIME as u32, &pk_seed, &root_adrs);

        let sign_adrs = Address::tree_node(0, 0, 0, 0);
        let sig = xmss_sign::<Shake128Hash, WOTS_LEN, WOTS_LEN1>(
            &message, &sk_seed, idx, &pk_seed, &sign_adrs, H_PRIME,
        );

        let verify_adrs = Address::tree_node(0, 0, 0, 0);
        let recovered_root = xmss_pk_from_sig::<Shake128Hash, WOTS_LEN, WOTS_LEN1>(
            idx,
            &sig,
            &wrong_message,
            &pk_seed,
            &verify_adrs,
            H_PRIME,
        );

        assert_ne!(expected_root, recovered_root);
    }

    #[test]
    fn test_xmss_wrong_index_fails() {
        let sk_seed = [1u8; N];
        let pk_seed = [2u8; N];
        let message = [3u8; N];
        let idx = 0u32;
        let wrong_idx = 1u32;

        let root_adrs = Address::tree_node(0, 0, 0, 0);
        let expected_root =
            xmss_node::<Shake128Hash, WOTS_LEN>(&sk_seed, 0, H_PRIME as u32, &pk_seed, &root_adrs);

        let sign_adrs = Address::tree_node(0, 0, 0, 0);
        let sig = xmss_sign::<Shake128Hash, WOTS_LEN, WOTS_LEN1>(
            &message, &sk_seed, idx, &pk_seed, &sign_adrs, H_PRIME,
        );

        let verify_adrs = Address::tree_node(0, 0, 0, 0);
        let recovered_root = xmss_pk_from_sig::<Shake128Hash, WOTS_LEN, WOTS_LEN1>(
            wrong_idx,
            &sig,
            &message,
            &pk_seed,
            &verify_adrs,
            H_PRIME,
        );

        assert_ne!(expected_root, recovered_root);
    }
}
