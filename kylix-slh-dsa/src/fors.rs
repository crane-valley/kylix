//! FORS (Forest of Random Subsets) implementation.
//!
//! FORS is a few-time signature scheme that signs the message hash in SLH-DSA.
//! It uses k trees of height a, providing k*a bits of security against
//! message-dependent attacks.
//!
//! FIPS 205, Algorithms 14-17.

use crate::address::{Address, AdrsType};
use crate::hash::{HashSuite, SeededHash, MAX_N};
use crate::lanes;
use crate::utils::base_2b;
#[cfg(feature = "parallel")]
use rayon::prelude::*;
use zeroize::{Zeroize, Zeroizing};

#[cfg(all(test, not(feature = "std")))]
use alloc::vec;
#[cfg(not(feature = "std"))]
use alloc::vec::Vec;

/// Maximum number of FORS roots across all supported parameter sets.
const MAX_FORS_TREES: usize = 35;

/// FIPS 205, Algorithm 14. Both the revealed element and the private
/// inputs to F use the same global leaf index and FORS_PRF domain.
fn fors_sk_gen_to(
    out: &mut [u8],
    sk_seed: &[u8],
    index: u32,
    adrs: &Address,
    hash: &impl SeededHash,
) {
    let mut sk_adrs = adrs.with_type(AdrsType::ForsPrf);
    sk_adrs.set_tree_index(index);
    hash.prf_to(out, sk_seed, &sk_adrs);
}

/// FIPS 205, Algorithm 15. The node index spans all trees at this height.
fn fors_tree_node_to<H: HashSuite>(
    out: &mut [u8],
    sk_seed: &[u8],
    index: u32,
    height: u32,
    pk_seed: &[u8],
    adrs: &Address,
    hash: &impl SeededHash,
) {
    let n = H::N;
    debug_assert_eq!(out.len(), n);
    let mut node = adrs.with_type(AdrsType::ForsTree);
    node.set_tree_height(height);
    node.set_tree_index(index);

    if height == 0 {
        let mut sk = Zeroizing::new([0u8; MAX_N]);
        fors_sk_gen_to(&mut sk[..n], sk_seed, index, adrs, hash);
        hash.f_to(out, &node, &sk[..n]);
    } else {
        let mut left = Zeroizing::new([0u8; MAX_N]);
        let mut right = Zeroizing::new([0u8; MAX_N]);
        fors_tree_node_to::<H>(
            &mut left[..n],
            sk_seed,
            2 * index,
            height - 1,
            pk_seed,
            adrs,
            hash,
        );
        fors_tree_node_to::<H>(
            &mut right[..n],
            sk_seed,
            2 * index + 1,
            height - 1,
            pk_seed,
            adrs,
            hash,
        );
        H::h_to(out, pk_seed, &node, &left[..n], &right[..n]);
    }
}

fn global_leaves(md: &[u8], k: usize, a: usize) -> Vec<u32> {
    let mut leaves = base_2b(md, a, k);
    for (i, leaf) in leaves.iter_mut().enumerate() {
        *leaf += (i as u32) << a;
    }
    leaves
}

/// Write one revealed element and its authentication path. Constructing
/// the hash here also keeps a custom suite's state local to each worker.
fn sign_tree_to<H: HashSuite>(
    out: &mut [u8],
    leaf: u32,
    sk_seed: &[u8],
    pk_seed: &[u8],
    adrs: &Address,
) {
    let hash = H::fors_hash(pk_seed);
    let (element, auth) = out.split_at_mut(H::N);
    fors_sk_gen_to(element, sk_seed, leaf, adrs, &hash);
    for (height, sibling) in auth.chunks_exact_mut(H::N).enumerate() {
        let index = (leaf >> height) ^ 1;
        fors_tree_node_to::<H>(sibling, sk_seed, index, height as u32, pk_seed, adrs, &hash);
    }
}

/// Generate a FORS signature into a pre-allocated buffer.
///
/// FIPS 205, Algorithm 16: fors_sign(md, SK.seed, PK.seed, ADRS)
///
/// Signs a message digest using FORS, writing the result directly
/// into the provided output buffer.
///
/// # Arguments
/// * `out` - Output buffer (must be exactly k * (1 + a) * n bytes)
/// * `md` - Message digest (determines which leaves to reveal)
/// * `sk_seed` - Secret seed
/// * `pk_seed` - Public seed
/// * `adrs` - Base address of the forest
/// * `k` - Number of FORS trees
/// * `a` - Height of each FORS tree
///
/// # Panics
/// Panics if `out` is not exactly `k * (1 + a) * n` bytes.
pub(crate) fn fors_sign_to<H: HashSuite>(
    out: &mut [u8],
    md: &[u8],
    sk_seed: &[u8],
    pk_seed: &[u8],
    adrs: &Address,
    k: usize,
    a: usize,
) {
    let chunk_size = (1 + a) * H::N;
    assert_eq!(out.len(), k * chunk_size);
    let leaves = global_leaves(md, k, a);
    if H::is_shake(lanes::Internal) && lanes::fors_sign(out, &leaves, sk_seed, pk_seed, adrs) {
        return;
    }

    #[cfg(feature = "parallel")]
    let trees = out.par_chunks_exact_mut(chunk_size);
    #[cfg(not(feature = "parallel"))]
    let trees = out.chunks_exact_mut(chunk_size);

    trees.enumerate().for_each(|(i, tree)| {
        sign_tree_to::<H>(tree, leaves[i], sk_seed, pk_seed, adrs);
    });
}

/// Generate a FORS signature.
///
/// FIPS 205, Algorithm 16: fors_sign(md, SK.seed, PK.seed, ADRS)
///
/// Signs a message digest using FORS.
///
/// # Arguments
/// * `md` - Message digest (determines which leaves to reveal)
/// * `sk_seed` - Secret seed
/// * `pk_seed` - Public seed
/// * `adrs` - Base address of the forest
/// * `k` - Number of FORS trees
/// * `a` - Height of each FORS tree
///
/// # Returns
/// FORS signature: k * (secret key element || authentication path)
#[cfg(test)]
pub fn fors_sign<H: HashSuite>(
    md: &[u8],
    sk_seed: &[u8],
    pk_seed: &[u8],
    adrs: &Address,
    k: usize,
    a: usize,
) -> Vec<u8> {
    let n = H::N;
    let mut sig = vec![0u8; k * (n + a * n)];
    fors_sign_to::<H>(&mut sig, md, sk_seed, pk_seed, adrs, k, a);
    sig
}

/// Compute FORS public key from signature.
///
/// Recovers the FORS public key from a signature and message digest.
///
/// # Arguments
/// * `sig_fors` - FORS signature
/// * `md` - Message digest
/// * `pk_seed` - Public seed
/// * `adrs` - Address (will be modified during computation)
/// * `k` - Number of FORS trees
/// * `a` - Height of each FORS tree
///
/// # Returns
/// Recovered FORS public key (n bytes)
#[cfg(test)]
pub fn fors_pk_from_sig<H: HashSuite>(
    sig_fors: &[u8],
    md: &[u8],
    pk_seed: &[u8],
    adrs: &mut Address,
    k: usize,
    a: usize,
) -> Vec<u8> {
    let mut pk = vec![0u8; H::N];
    fors_pk_from_sig_to::<H>(&mut pk, sig_fors, md, pk_seed, adrs, k, a);
    pk
}

/// Recover a FORS public key from a signature into a caller-provided buffer.
pub fn fors_pk_from_sig_to<H: HashSuite>(
    out: &mut [u8],
    sig_fors: &[u8],
    md: &[u8],
    pk_seed: &[u8],
    adrs: &mut Address,
    k: usize,
    a: usize,
) {
    let n = H::N;
    debug_assert_eq!(out.len(), n);

    let leaves = global_leaves(md, k, a);
    let fors_pk_adrs = adrs.with_type(AdrsType::ForsPk);

    let sig_elem_size = n + a * n; // sk element + auth path
    let roots_len = k * n;
    let forest_adrs = *adrs;
    let mut fill_roots = |roots: &mut [u8]| {
        let mut node = [0u8; MAX_N];
        let mut tmp = [0u8; MAX_N];

        for i in 0..k {
            let sig_i = &sig_fors[i * sig_elem_size..(i + 1) * sig_elem_size];
            let sk = &sig_i[..n];
            let auth = &sig_i[n..];

            let leaf = leaves[i];

            // Compute leaf from secret key
            adrs.set_type(AdrsType::ForsTree);
            adrs.set_tree_height(0);
            adrs.set_tree_index(leaf);
            H::f_to(&mut node[..n], pk_seed, adrs, sk);

            // Climb the tree using authentication path
            for j in 0..a {
                let auth_j = &auth[j * n..(j + 1) * n];

                // Compute parent node
                adrs.set_tree_height((j + 1) as u32);
                adrs.set_tree_index(leaf >> (j + 1));

                if (leaf >> j) & 1 == 0 {
                    H::h_to(&mut tmp[..n], pk_seed, adrs, &node[..n], auth_j);
                } else {
                    H::h_to(&mut tmp[..n], pk_seed, adrs, auth_j, &node[..n]);
                }
                node[..n].copy_from_slice(&tmp[..n]);
            }

            roots[i * n..(i + 1) * n].copy_from_slice(&node[..n]);
        }

        node.zeroize();
        tmp.zeroize();
    };

    let mut stack_roots = [0u8; MAX_FORS_TREES * MAX_N];
    let mut heap_roots = Vec::new();
    let roots = if roots_len <= MAX_FORS_TREES * MAX_N {
        &mut stack_roots[..roots_len]
    } else {
        heap_roots.resize(roots_len, 0);
        heap_roots.as_mut()
    };

    if !(H::is_shake(lanes::Internal)
        && lanes::fors_roots(
            roots,
            &sig_fors[..k * sig_elem_size],
            &leaves,
            pk_seed,
            &forest_adrs,
        ))
    {
        fill_roots(roots);
    }
    H::t_l_to(out, pk_seed, &fors_pk_adrs, roots);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash_shake::Shake128Hash;

    const N: usize = 16;
    const K: usize = 4; // Small for testing
    const A: usize = 3; // Small tree height

    /// Test helper: generate a FORS secret key element.
    fn fors_sk_gen<H: HashSuite>(
        sk_seed: &[u8],
        pk_seed: &[u8],
        adrs: &Address,
    ) -> Zeroizing<Vec<u8>> {
        H::prf(pk_seed, sk_seed, adrs)
    }

    /// Test helper: compute FORS public key from secret seed.
    fn fors_pk_gen<H: HashSuite>(
        sk_seed: &[u8],
        pk_seed: &[u8],
        adrs: &Address,
        k: usize,
        a: usize,
    ) -> Vec<u8> {
        let n = H::N;
        let mut roots = vec![0u8; k * n];
        for (i, root) in roots.chunks_exact_mut(n).enumerate() {
            fors_tree_node_to::<H>(
                root,
                sk_seed,
                i as u32,
                a as u32,
                pk_seed,
                adrs,
                &H::fors_hash(pk_seed),
            );
        }
        let fors_pk_adrs = adrs.with_type(AdrsType::ForsPk);
        H::t_l(pk_seed, &fors_pk_adrs, &roots)
    }

    #[test]
    fn test_fors_sk_gen_determinism() {
        let sk_seed = [1u8; N];
        let pk_seed = [2u8; N];
        let adrs = Address::fors_prf(0, 0, 0, 0, 0);

        let sk1 = fors_sk_gen::<Shake128Hash>(&sk_seed, &pk_seed, &adrs);
        let sk2 = fors_sk_gen::<Shake128Hash>(&sk_seed, &pk_seed, &adrs);

        assert_eq!(sk1.len(), N);
        assert_eq!(sk1, sk2);
    }

    #[test]
    fn test_fors_sk_gen_different_indices() {
        let sk_seed = [1u8; N];
        let pk_seed = [2u8; N];
        let adrs1 = Address::fors_prf(0, 0, 0, 0, 0);
        let adrs2 = Address::fors_prf(0, 0, 0, 0, 1);

        let sk1 = fors_sk_gen::<Shake128Hash>(&sk_seed, &pk_seed, &adrs1);
        let sk2 = fors_sk_gen::<Shake128Hash>(&sk_seed, &pk_seed, &adrs2);

        assert_ne!(sk1, sk2);
    }

    #[test]
    fn test_fors_tree_node_leaf() {
        let sk_seed = [1u8; N];
        let pk_seed = [2u8; N];
        let adrs = Address::fors_tree(1, 2, 3, 4, 5);
        let mut leaf = [0u8; N];
        fors_tree_node_to::<Shake128Hash>(
            &mut leaf,
            &sk_seed,
            17,
            0,
            &pk_seed,
            &adrs,
            &Shake128Hash::fors_hash(&pk_seed),
        );
        let sk = Shake128Hash::prf(&pk_seed, &sk_seed, &Address::fors_prf(1, 2, 3, 0, 17));
        assert_eq!(
            leaf.as_slice(),
            Shake128Hash::f(&pk_seed, &Address::fors_tree(1, 2, 3, 0, 17), &sk)
        );
    }

    #[test]
    fn test_fors_tree_node_root() {
        let sk_seed = [1u8; N];
        let pk_seed = [2u8; N];
        let adrs = Address::fors_tree(1, 2, 3, 4, 5);
        let mut root = [0u8; N];
        fors_tree_node_to::<Shake128Hash>(
            &mut root,
            &sk_seed,
            3,
            1,
            &pk_seed,
            &adrs,
            &Shake128Hash::fors_hash(&pk_seed),
        );
        let leaf = |i| {
            let sk = Shake128Hash::prf(&pk_seed, &sk_seed, &Address::fors_prf(1, 2, 3, 0, i));
            Shake128Hash::f(&pk_seed, &Address::fors_tree(1, 2, 3, 0, i), &sk)
        };
        assert_eq!(
            root.as_slice(),
            Shake128Hash::h(
                &pk_seed,
                &Address::fors_tree(1, 2, 3, 1, 3),
                &leaf(6),
                &leaf(7)
            ),
        );
    }

    #[test]
    fn fors_does_not_call_custom_wots_hash() {
        use core::sync::atomic::{AtomicUsize, Ordering};
        static WOTS_CALLS: AtomicUsize = AtomicUsize::new(0);

        struct CustomSuite(core::marker::PhantomData<*const ()>);

        impl HashSuite for CustomSuite {
            const N: usize = Shake128Hash::N;

            fn wots_hash(pk_seed: &[u8]) -> impl crate::WotsHash {
                WOTS_CALLS.fetch_add(1, Ordering::Relaxed);
                Shake128Hash::wots_hash(pk_seed)
            }

            fn f_to(out: &mut [u8], seed: &[u8], adrs: &Address, m: &[u8]) {
                Shake128Hash::f_to(out, seed, adrs, m);
            }

            fn h_to(out: &mut [u8], seed: &[u8], adrs: &Address, left: &[u8], right: &[u8]) {
                Shake128Hash::h_to(out, seed, adrs, left, right);
            }

            fn prf_to(out: &mut [u8], seed: &[u8], sk_seed: &[u8], adrs: &Address) {
                Shake128Hash::prf_to(out, seed, sk_seed, adrs);
            }

            fn t_l_to(_: &mut [u8], _: &[u8], _: &Address, _: &[u8]) {
                unreachable!()
            }

            fn prf_msg_to(_: &mut [u8], _: &[u8], _: &[u8], _: &[u8]) {
                unreachable!()
            }

            fn h_msg_to(_: &mut [u8], _: &[u8], _: &[u8], _: &[u8], _: &[u8]) {
                unreachable!()
            }
        }

        let adrs = Address::fors_tree(1, 2, 3, 0, 0);
        let md = [0x55u8; 8];
        let sk = [1; N];
        let pk = [2; N];
        assert_eq!(
            fors_sign::<CustomSuite>(&md, &sk, &pk, &adrs, K, A),
            fors_sign::<Shake128Hash>(&md, &sk, &pk, &adrs, K, A)
        );
        assert_eq!(WOTS_CALLS.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn fors_binds_one_worker_local_hash_per_tree() {
        use core::marker::PhantomData;
        use core::sync::atomic::{AtomicUsize, Ordering};
        static TREES: AtomicUsize = AtomicUsize::new(0);

        // Both the suite and its per-tree state are !Send and !Sync.
        struct LocalSuite(PhantomData<*const ()>);
        struct LocalHash<'a>(&'a [u8], PhantomData<*const ()>);

        impl SeededHash for LocalHash<'_> {
            fn f_to(&self, out: &mut [u8], adrs: &Address, input: &[u8]) {
                Shake128Hash::f_to(out, self.0, adrs, input);
            }

            fn prf_to(&self, out: &mut [u8], sk_seed: &[u8], adrs: &Address) {
                Shake128Hash::prf_to(out, self.0, sk_seed, adrs);
            }
        }

        impl HashSuite for LocalSuite {
            const N: usize = Shake128Hash::N;

            fn fors_hash(pk_seed: &[u8]) -> impl SeededHash {
                TREES.fetch_add(1, Ordering::Relaxed);
                LocalHash(pk_seed, PhantomData)
            }

            fn h_to(out: &mut [u8], seed: &[u8], adrs: &Address, left: &[u8], right: &[u8]) {
                Shake128Hash::h_to(out, seed, adrs, left, right);
            }

            fn f_to(_: &mut [u8], _: &[u8], _: &Address, _: &[u8]) {
                unreachable!("F must use the tree's seeded hash")
            }

            fn prf_to(_: &mut [u8], _: &[u8], _: &[u8], _: &Address) {
                unreachable!("PRF must use the tree's seeded hash")
            }

            fn t_l_to(_: &mut [u8], _: &[u8], _: &Address, _: &[u8]) {
                unreachable!()
            }

            fn prf_msg_to(_: &mut [u8], _: &[u8], _: &[u8], _: &[u8]) {
                unreachable!()
            }

            fn h_msg_to(_: &mut [u8], _: &[u8], _: &[u8], _: &[u8], _: &[u8]) {
                unreachable!()
            }
        }

        let adrs = Address::fors_tree(1, 2, 3, 0, 0);
        let md = [0xa5; 8];
        let sk = [1; N];
        let pk = [2; N];
        assert_eq!(
            fors_sign::<LocalSuite>(&md, &sk, &pk, &adrs, K, A),
            fors_sign::<Shake128Hash>(&md, &sk, &pk, &adrs, K, A)
        );
        assert_eq!(TREES.load(Ordering::Relaxed), K);
    }

    #[test]
    fn test_fors_sign_size() {
        let sk_seed = [1u8; N];
        let pk_seed = [2u8; N];
        let md = [0u8; 8]; // Enough for K * A bits
        let adrs = Address::fors_tree(0, 0, 0, 0, 0);

        let sig = fors_sign::<Shake128Hash>(&md, &sk_seed, &pk_seed, &adrs, K, A);

        // Expected size: K * (N + A * N) = K * N * (1 + A)
        assert_eq!(sig.len(), K * N * (1 + A));
    }

    #[test]
    fn test_fors_roundtrip() {
        let sk_seed = [1u8; N];
        let pk_seed = [2u8; N];
        let md = [0x55u8; 8]; // Some arbitrary digest

        // Compute expected public key
        let pk_adrs = Address::fors_tree(0, 0, 0, 0, 0);
        let expected_pk = fors_pk_gen::<Shake128Hash>(&sk_seed, &pk_seed, &pk_adrs, K, A);

        // Sign
        let sign_adrs = Address::fors_tree(0, 0, 0, 0, 0);
        let sig = fors_sign::<Shake128Hash>(&md, &sk_seed, &pk_seed, &sign_adrs, K, A);

        // Verify
        let mut verify_adrs = Address::fors_tree(0, 0, 0, 0, 0);
        let recovered_pk =
            fors_pk_from_sig::<Shake128Hash>(&sig, &md, &pk_seed, &mut verify_adrs, K, A);

        assert_eq!(expected_pk, recovered_pk);
    }

    #[test]
    fn test_fors_different_messages() {
        let sk_seed = [1u8; N];
        let pk_seed = [2u8; N];

        // Compute expected pk
        let pk_adrs = Address::fors_tree(0, 0, 0, 0, 0);
        let expected_pk = fors_pk_gen::<Shake128Hash>(&sk_seed, &pk_seed, &pk_adrs, K, A);

        // Test with multiple different message digests
        for byte in 0..=255u8 {
            let md = [byte; 8];
            let sign_adrs = Address::fors_tree(0, 0, 0, 0, 0);
            let sig = fors_sign::<Shake128Hash>(&md, &sk_seed, &pk_seed, &sign_adrs, K, A);

            let mut verify_adrs = Address::fors_tree(0, 0, 0, 0, 0);
            let recovered_pk =
                fors_pk_from_sig::<Shake128Hash>(&sig, &md, &pk_seed, &mut verify_adrs, K, A);

            assert_eq!(expected_pk, recovered_pk, "Failed for md byte {byte}");
        }
    }

    #[test]
    fn test_fors_wrong_md_fails() {
        let sk_seed = [1u8; N];
        let pk_seed = [2u8; N];
        let md = [0x55u8; 8];
        let wrong_md = [0xAAu8; 8];

        // Compute expected pk
        let pk_adrs = Address::fors_tree(0, 0, 0, 0, 0);
        let expected_pk = fors_pk_gen::<Shake128Hash>(&sk_seed, &pk_seed, &pk_adrs, K, A);

        // Sign with correct md
        let sign_adrs = Address::fors_tree(0, 0, 0, 0, 0);
        let sig = fors_sign::<Shake128Hash>(&md, &sk_seed, &pk_seed, &sign_adrs, K, A);

        // Verify with wrong md
        let mut verify_adrs = Address::fors_tree(0, 0, 0, 0, 0);
        let recovered_pk =
            fors_pk_from_sig::<Shake128Hash>(&sig, &wrong_md, &pk_seed, &mut verify_adrs, K, A);

        assert_ne!(expected_pk, recovered_pk);
    }
}
