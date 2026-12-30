use crate::address::{Address, AdrsType};
use crate::fors::{fors_pk_from_sig_to, fors_sign_to};
use crate::hash::{HashSuite, MAX_M_DIGEST_BYTES, MAX_N};
use crate::hypertree::{ht_root, ht_sign_to, ht_verify};

use rand_core::CryptoRng;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

#[cfg(not(feature = "std"))]
use alloc::{vec, vec::Vec};

struct BufferShape<const N: usize, const SIZE: usize>;

impl<const N: usize, const SIZE: usize> BufferShape<N, SIZE> {
    const IS_4N: () = assert!(SIZE == N * 4, "secret key buffer size must be 4*N");
    const IS_2N: () = assert!(SIZE == N * 2, "public key buffer size must be 2*N");
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey<const N: usize> {
    sk_seed: [u8; N],
    sk_prf: [u8; N],
    pk_seed: [u8; N],
    pk_root: [u8; N],
}

pub(crate) struct SecretKeyRef<'a, const N: usize> {
    sk_seed: &'a [u8; N],
    sk_prf: &'a [u8; N],
    pk_seed: &'a [u8; N],
    pk_root: &'a [u8; N],
}

impl<'a, const N: usize> SecretKeyRef<'a, N> {
    pub(crate) fn from_bytes(bytes: &'a [u8]) -> Option<Self> {
        let (sk_seed, rest) = bytes.split_first_chunk()?;
        let (sk_prf, rest) = rest.split_first_chunk()?;
        let (pk_seed, rest) = rest.split_first_chunk()?;
        let pk_root = rest.try_into().ok()?;
        Some(Self {
            sk_seed,
            sk_prf,
            pk_seed,
            pk_root,
        })
    }
}

impl<'a, const N: usize> From<&'a SecretKey<N>> for SecretKeyRef<'a, N> {
    fn from(sk: &'a SecretKey<N>) -> Self {
        Self {
            sk_seed: &sk.sk_seed,
            sk_prf: &sk.sk_prf,
            pk_seed: &sk.pk_seed,
            pk_root: &sk.pk_root,
        }
    }
}

impl<const N: usize> SecretKey<N> {
    pub fn write_to<const SIZE: usize>(&self, out: &mut [u8; SIZE]) {
        let () = BufferShape::<N, SIZE>::IS_4N;
        out[..N].copy_from_slice(&self.sk_seed);
        out[N..2 * N].copy_from_slice(&self.sk_prf);
        out[2 * N..3 * N].copy_from_slice(&self.pk_seed);
        out[3 * N..].copy_from_slice(&self.pk_root);
    }

    pub fn to_bytes(&self) -> zeroize::Zeroizing<Vec<u8>> {
        let mut bytes = zeroize::Zeroizing::new(Vec::with_capacity(N * 4));
        bytes.extend_from_slice(&self.sk_seed);
        bytes.extend_from_slice(&self.sk_prf);
        bytes.extend_from_slice(&self.pk_seed);
        bytes.extend_from_slice(&self.pk_root);
        bytes
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let parts = SecretKeyRef::<N>::from_bytes(bytes)?;
        // Not try_into, which could leave a copy of the seeds on the stack.
        let mut key = Self {
            sk_seed: [0u8; N],
            sk_prf: [0u8; N],
            pk_seed: [0u8; N],
            pk_root: [0u8; N],
        };
        key.sk_seed.copy_from_slice(parts.sk_seed);
        key.sk_prf.copy_from_slice(parts.sk_prf);
        key.pk_seed.copy_from_slice(parts.pk_seed);
        key.pk_root.copy_from_slice(parts.pk_root);
        Some(key)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey<const N: usize> {
    pub pk_seed: [u8; N],
    pub pk_root: [u8; N],
}

impl<const N: usize> PublicKey<N> {
    pub fn write_to<const SIZE: usize>(&self, out: &mut [u8; SIZE]) {
        let () = BufferShape::<N, SIZE>::IS_2N;
        out[..N].copy_from_slice(&self.pk_seed);
        out[N..].copy_from_slice(&self.pk_root);
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(N * 2);
        bytes.extend_from_slice(&self.pk_seed);
        bytes.extend_from_slice(&self.pk_root);
        bytes
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != N * 2 {
            return None;
        }
        let mut pk_seed = [0u8; N];
        let mut pk_root = [0u8; N];
        pk_seed.copy_from_slice(&bytes[..N]);
        pk_root.copy_from_slice(&bytes[N..]);
        Some(Self { pk_seed, pk_root })
    }
}

pub fn slh_keygen<
    H: HashSuite,
    const N: usize,
    const WOTS_LEN: usize,
    const H_PRIME: usize,
    const D: usize,
>(
    rng: &mut impl CryptoRng,
) -> (SecretKey<N>, PublicKey<N>) {
    let mut sk = SecretKey {
        sk_seed: [0u8; N],
        sk_prf: [0u8; N],
        pk_seed: [0u8; N],
        pk_root: [0u8; N],
    };
    slh_keygen_into::<H, WOTS_LEN, H_PRIME, D>(
        rng,
        &mut sk.sk_seed,
        &mut sk.sk_prf,
        &mut sk.pk_seed,
        &mut sk.pk_root,
    );

    let pk = PublicKey {
        pk_seed: sk.pk_seed,
        pk_root: sk.pk_root,
    };
    (sk, pk)
}

pub(crate) fn slh_keygen_into<
    H: HashSuite,
    const WOTS_LEN: usize,
    const H_PRIME: usize,
    const D: usize,
>(
    rng: &mut impl CryptoRng,
    sk_seed: &mut [u8],
    sk_prf: &mut [u8],
    pk_seed: &mut [u8],
    pk_root: &mut [u8],
) {
    // Checked before the first write so a wrong-sized buffer cannot panic
    // with key bytes already in it.
    assert!(
        sk_seed.len() == H::N
            && sk_prf.len() == H::N
            && pk_seed.len() == H::N
            && pk_root.len() == H::N
    );

    rng.fill_bytes(sk_seed);
    rng.fill_bytes(sk_prf);
    rng.fill_bytes(pk_seed);

    let root = ht_root::<H, WOTS_LEN>(sk_seed, pk_seed, H_PRIME, D);
    pk_root.copy_from_slice(&root);
}

pub fn slh_keygen_internal<
    H: HashSuite,
    const N: usize,
    const WOTS_LEN: usize,
    const H_PRIME: usize,
    const D: usize,
>(
    mut sk_seed: [u8; N],
    mut sk_prf: [u8; N],
    pk_seed: [u8; N],
) -> (SecretKey<N>, PublicKey<N>) {
    let pk_root_vec = ht_root::<H, WOTS_LEN>(&sk_seed, &pk_seed, H_PRIME, D);
    let mut pk_root = [0u8; N];
    pk_root.copy_from_slice(&pk_root_vec);

    let sk = SecretKey {
        sk_seed,
        sk_prf,
        pk_seed,
        pk_root,
    };
    sk_seed.zeroize();
    sk_prf.zeroize();

    let pk = PublicKey { pk_seed, pk_root };

    (sk, pk)
}

fn scratch_slice<'a, const STACK_LEN: usize>(
    stack: &'a mut [u8; STACK_LEN],
    heap: &'a mut Vec<u8>,
    len: usize,
) -> &'a mut [u8] {
    if len <= STACK_LEN {
        &mut stack[..len]
    } else {
        heap.resize(len, 0);
        heap.as_mut_slice()
    }
}

fn digest_lengths<const K: usize, const A: usize, const H_PRIME: usize, const D: usize>(
) -> (usize, usize) {
    let md_bytes = message_digest_bytes::<K, A>();
    let digest_len = md_bytes + (H_PRIME * (D - 1)).div_ceil(8) + H_PRIME.div_ceil(8);
    (md_bytes, digest_len)
}

fn message_digest_bytes<const K: usize, const A: usize>() -> usize {
    (K * A).div_ceil(8)
}

fn fors_signature_len<const N: usize, const K: usize, const A: usize>() -> usize {
    K * (A + 1) * N
}

fn hypertree_signature_len<
    const N: usize,
    const WOTS_LEN: usize,
    const H_PRIME: usize,
    const D: usize,
>() -> usize {
    D * (WOTS_LEN * N + H_PRIME * N)
}

fn signature_lengths<
    const N: usize,
    const WOTS_LEN: usize,
    const H_PRIME: usize,
    const D: usize,
    const K: usize,
    const A: usize,
>() -> (usize, usize) {
    let fors_sig_len = fors_signature_len::<N, K, A>();
    let sig_len = N + fors_sig_len + hypertree_signature_len::<N, WOTS_LEN, H_PRIME, D>();
    (fors_sig_len, sig_len)
}

fn fors_tree_address(idx_tree: u64, idx_leaf: u32) -> Address {
    let mut adrs = Address::new();
    adrs.set_type(AdrsType::ForsTree);
    adrs.set_tree(idx_tree);
    adrs.set_keypair(idx_leaf);
    adrs
}

pub fn slh_sign<
    H: HashSuite,
    const N: usize,
    const WOTS_LEN: usize,
    const WOTS_LEN1: usize,
    const H_PRIME: usize,
    const D: usize,
    const K: usize,
    const A: usize,
    const MD_BYTES: usize,
>(
    sk: &SecretKey<N>,
    message: &[u8],
    opt_rand: Option<&[u8]>,
) -> Vec<u8> {
    slh_sign_with_prefix::<H, N, WOTS_LEN, WOTS_LEN1, H_PRIME, D, K, A, MD_BYTES>(
        &sk.into(),
        &[],
        message,
        opt_rand,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn slh_sign_with_prefix<
    H: HashSuite,
    const N: usize,
    const WOTS_LEN: usize,
    const WOTS_LEN1: usize,
    const H_PRIME: usize,
    const D: usize,
    const K: usize,
    const A: usize,
    const MD_BYTES: usize,
>(
    sk: &SecretKeyRef<'_, N>,
    message_prefix: &[u8],
    message: &[u8],
    opt_rand: Option<&[u8]>,
) -> Vec<u8> {
    let randomness = opt_rand.unwrap_or(sk.pk_seed);

    let mut r = Zeroizing::new([0u8; MAX_N]);
    H::prf_msg_parts_to(&mut r[..N], sk.sk_prf, randomness, message_prefix, message);

    let (md_bytes, digest_len) = digest_lengths::<K, A, H_PRIME, D>();

    let mut digest_stack = [0u8; MAX_M_DIGEST_BYTES];
    let mut digest_heap = Vec::new();
    let digest = scratch_slice(&mut digest_stack, &mut digest_heap, digest_len);
    H::h_msg_parts_to(
        digest,
        &r[..N],
        sk.pk_seed,
        sk.pk_root,
        message_prefix,
        message,
    );

    let mut md_stack = [0u8; MAX_M_DIGEST_BYTES];
    let mut md_heap = Vec::new();
    let md = scratch_slice(&mut md_stack, &mut md_heap, md_bytes);
    let (md_len, idx_tree, idx_leaf) = parse_digest_to::<K, A, H_PRIME, D>(md, digest);

    let adrs = fors_tree_address(idx_tree, idx_leaf);

    let (fors_sig_len, sig_len) = signature_lengths::<N, WOTS_LEN, H_PRIME, D, K, A>();
    let mut signature = vec![0u8; sig_len];

    signature[..N].copy_from_slice(&r[..N]);

    fors_sign_to::<H>(
        &mut signature[N..N + fors_sig_len],
        &md[..md_len],
        sk.sk_seed,
        sk.pk_seed,
        &adrs,
        K,
        A,
    );

    let mut pk_fors = [0u8; MAX_N];
    fors_pk_from_sig_to::<H>(
        &mut pk_fors[..N],
        &signature[N..N + fors_sig_len],
        &md[..md_len],
        sk.pk_seed,
        &adrs,
        K,
        A,
    );

    ht_sign_to::<H, WOTS_LEN, WOTS_LEN1>(
        &mut signature[N + fors_sig_len..],
        &pk_fors[..N],
        sk.sk_seed,
        sk.pk_seed,
        idx_tree,
        idx_leaf,
        H_PRIME,
        D,
    );

    signature
}

#[allow(clippy::too_many_arguments)]
pub fn slh_verify<
    H: HashSuite,
    const N: usize,
    const WOTS_LEN: usize,
    const WOTS_LEN1: usize,
    const H_PRIME: usize,
    const D: usize,
    const K: usize,
    const A: usize,
>(
    pk: &PublicKey<N>,
    message: &[u8],
    signature: &[u8],
) -> bool {
    slh_verify_with_prefix::<H, N, WOTS_LEN, WOTS_LEN1, H_PRIME, D, K, A>(
        pk,
        &[],
        message,
        signature,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn slh_verify_with_prefix<
    H: HashSuite,
    const N: usize,
    const WOTS_LEN: usize,
    const WOTS_LEN1: usize,
    const H_PRIME: usize,
    const D: usize,
    const K: usize,
    const A: usize,
>(
    pk: &PublicKey<N>,
    message_prefix: &[u8],
    message: &[u8],
    signature: &[u8],
) -> bool {
    slh_verify_impl::<H, N, WOTS_LEN, WOTS_LEN1, H_PRIME, D, K, A>(
        pk,
        message_prefix,
        message,
        signature,
    )
}

#[allow(clippy::too_many_arguments)]
fn slh_verify_impl<
    H: HashSuite,
    const N: usize,
    const WOTS_LEN: usize,
    const WOTS_LEN1: usize,
    const H_PRIME: usize,
    const D: usize,
    const K: usize,
    const A: usize,
>(
    pk: &PublicKey<N>,
    message_prefix: &[u8],
    message: &[u8],
    signature: &[u8],
) -> bool {
    let (fors_sig_len, expected_sig_len) = signature_lengths::<N, WOTS_LEN, H_PRIME, D, K, A>();

    if signature.len() != expected_sig_len {
        return false;
    }

    let r = &signature[..N];
    let sig_fors = &signature[N..N + fors_sig_len];
    let sig_ht = &signature[N + fors_sig_len..];

    let (md_bytes, digest_len) = digest_lengths::<K, A, H_PRIME, D>();

    let mut digest_stack = [0u8; MAX_M_DIGEST_BYTES];
    let mut digest_heap = Vec::new();
    let digest = scratch_slice(&mut digest_stack, &mut digest_heap, digest_len);
    H::h_msg_parts_to(digest, r, &pk.pk_seed, &pk.pk_root, message_prefix, message);

    let mut md_stack = [0u8; MAX_M_DIGEST_BYTES];
    let mut md_heap = Vec::new();
    let md = scratch_slice(&mut md_stack, &mut md_heap, md_bytes);
    let (md_len, idx_tree, idx_leaf) = parse_digest_to::<K, A, H_PRIME, D>(md, digest);

    let adrs = fors_tree_address(idx_tree, idx_leaf);

    let mut pk_fors = [0u8; MAX_N];
    fors_pk_from_sig_to::<H>(
        &mut pk_fors[..N],
        sig_fors,
        &md[..md_len],
        &pk.pk_seed,
        &adrs,
        K,
        A,
    );

    ht_verify::<H, WOTS_LEN, WOTS_LEN1>(
        &pk_fors[..N],
        sig_ht,
        &pk.pk_seed,
        idx_tree,
        idx_leaf,
        &pk.pk_root,
        H_PRIME,
        D,
    )
}

fn parse_digest_to<const K: usize, const A: usize, const H_PRIME: usize, const D: usize>(
    md_out: &mut [u8],
    digest: &[u8],
) -> (usize, u64, u32) {
    let tree_bits = H_PRIME * (D - 1);
    let leaf_bits = H_PRIME;

    let md_bytes = message_digest_bytes::<K, A>();
    let tree_bytes = tree_bits.div_ceil(8);
    let leaf_bytes = leaf_bits.div_ceil(8);

    md_out[..md_bytes].copy_from_slice(&digest[..md_bytes]);

    let tree_start = md_bytes;
    let mut idx_tree: u64 = 0;
    for i in 0..tree_bytes {
        if tree_start + i < digest.len() {
            idx_tree = (idx_tree << 8) | (digest[tree_start + i] as u64);
        }
    }
    if tree_bits > 0 && tree_bits < 64 {
        idx_tree &= (1u64 << tree_bits) - 1;
    }

    let leaf_start = tree_start + tree_bytes;
    let mut idx_leaf: u32 = 0;
    for i in 0..leaf_bytes {
        if leaf_start + i < digest.len() {
            idx_leaf = (idx_leaf << 8) | (digest[leaf_start + i] as u32);
        }
    }
    if leaf_bits > 0 && leaf_bits < 32 {
        idx_leaf &= (1u32 << leaf_bits) - 1;
    }

    (md_bytes, idx_tree, idx_leaf)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::hash_shake::Shake128Hash;
    use alloc::vec;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    const N: usize = 16;
    const WOTS_LEN: usize = 35;
    const WOTS_LEN1: usize = 32;
    const H_PRIME: usize = 3;
    const D: usize = 2;
    const K: usize = 4;
    const A: usize = 3;
    const MD_BYTES: usize = 8;

    #[test]
    fn test_keygen_determinism() {
        let mut rng1 = ChaCha20Rng::seed_from_u64(42);
        let mut rng2 = ChaCha20Rng::seed_from_u64(42);

        let (sk1, pk1) = slh_keygen::<Shake128Hash, N, WOTS_LEN, H_PRIME, D>(&mut rng1);
        let (sk2, pk2) = slh_keygen::<Shake128Hash, N, WOTS_LEN, H_PRIME, D>(&mut rng2);

        assert_eq!(sk1.sk_seed, sk2.sk_seed);
        assert_eq!(sk1.pk_root, sk2.pk_root);
        assert_eq!(pk1.pk_seed, pk2.pk_seed);
        assert_eq!(pk1.pk_root, pk2.pk_root);
    }

    #[test]
    fn test_secret_key_golden_byte_layout() {
        const SK_SEED: [u8; N] = [0xA1; N];
        const SK_PRF: [u8; N] = [0xB2; N];
        const PK_SEED: [u8; N] = [0xC3; N];
        const PK_ROOT: [u8; N] = [0xD4; N];

        let mut golden = [0u8; 4 * N];
        golden[..N].copy_from_slice(&SK_SEED);
        golden[N..2 * N].copy_from_slice(&SK_PRF);
        golden[2 * N..3 * N].copy_from_slice(&PK_SEED);
        golden[3 * N..].copy_from_slice(&PK_ROOT);

        let view = SecretKeyRef::<N>::from_bytes(&golden).expect("exactly four fields");
        for (field, bytes) in [view.sk_seed, view.sk_prf, view.pk_seed, view.pk_root]
            .iter()
            .zip(golden.chunks_exact(N))
        {
            assert_eq!(field.as_ptr(), bytes.as_ptr());
        }

        let sk = SecretKey::<N>::from_bytes(&golden).expect("golden length is 4*N");
        assert_eq!(sk.sk_seed, SK_SEED);
        assert_eq!(sk.sk_prf, SK_PRF);
        assert_eq!(sk.pk_seed, PK_SEED);
        assert_eq!(sk.pk_root, PK_ROOT);

        assert_eq!(&sk.to_bytes()[..], &golden[..]);

        let mut written = [0u8; 4 * N];
        sk.write_to(&mut written);
        assert_eq!(written, golden);

        assert!(SecretKey::<N>::from_bytes(&golden[..4 * N - 1]).is_none());
        assert!(SecretKey::<N>::from_bytes(&[0u8; 4 * N + 1]).is_none());
    }

    #[test]
    fn test_key_serialization() {
        let mut rng = ChaCha20Rng::seed_from_u64(42);
        let (sk, pk) = slh_keygen::<Shake128Hash, N, WOTS_LEN, H_PRIME, D>(&mut rng);

        let sk_bytes = sk.to_bytes();
        let sk_restored = SecretKey::<N>::from_bytes(&sk_bytes).unwrap();
        assert_eq!(sk.sk_seed, sk_restored.sk_seed);
        assert_eq!(sk.sk_prf, sk_restored.sk_prf);
        assert_eq!(sk.pk_seed, sk_restored.pk_seed);
        assert_eq!(sk.pk_root, sk_restored.pk_root);

        let pk_bytes = pk.to_bytes();
        let pk_restored = PublicKey::<N>::from_bytes(&pk_bytes).unwrap();
        assert_eq!(pk, pk_restored);
    }

    #[test]
    fn test_sign_verify_roundtrip() {
        let mut rng = ChaCha20Rng::seed_from_u64(42);
        let (sk, pk) = slh_keygen::<Shake128Hash, N, WOTS_LEN, H_PRIME, D>(&mut rng);

        let message = b"Hello, SLH-DSA!";

        // This generic caller must compile even if another dependency enables parallel.
        fn sign<H: HashSuite>(sk: &SecretKey<N>, message: &[u8]) -> Vec<u8> {
            slh_sign::<H, N, WOTS_LEN, WOTS_LEN1, H_PRIME, D, K, A, MD_BYTES>(sk, message, None)
        }
        let signature = sign::<Shake128Hash>(&sk, message);

        let valid = slh_verify::<Shake128Hash, N, WOTS_LEN, WOTS_LEN1, H_PRIME, D, K, A>(
            &pk, message, &signature,
        );

        assert!(valid, "Signature verification failed");
    }

    #[test]
    fn test_sign_verify_roundtrip_with_heap_backed_scratch() {
        const BIG_WOTS_LEN: usize = 68;
        const BIG_WOTS_LEN1: usize = BIG_WOTS_LEN;
        const BIG_H_PRIME: usize = 2;
        const BIG_D: usize = 2;
        const BIG_K: usize = 50;
        const BIG_A: usize = 8;
        const BIG_MD_BYTES: usize = 50;

        let mut rng = ChaCha20Rng::seed_from_u64(7);
        let (sk, pk) = slh_keygen::<Shake128Hash, N, BIG_WOTS_LEN, BIG_H_PRIME, BIG_D>(&mut rng);
        let message = b"Exercises heap-backed scratch";

        let signature = slh_sign::<
            Shake128Hash,
            N,
            BIG_WOTS_LEN,
            BIG_WOTS_LEN1,
            BIG_H_PRIME,
            BIG_D,
            BIG_K,
            BIG_A,
            BIG_MD_BYTES,
        >(&sk, message, None);

        let valid = slh_verify::<
            Shake128Hash,
            N,
            BIG_WOTS_LEN,
            BIG_WOTS_LEN1,
            BIG_H_PRIME,
            BIG_D,
            BIG_K,
            BIG_A,
        >(&pk, message, &signature);

        assert!(valid, "Heap-backed scratch roundtrip failed");
    }

    #[test]
    fn test_sign_determinism() {
        let mut rng = ChaCha20Rng::seed_from_u64(42);
        let (sk, _pk) = slh_keygen::<Shake128Hash, N, WOTS_LEN, H_PRIME, D>(&mut rng);

        let message = b"Test message";

        let sig1 = slh_sign::<Shake128Hash, N, WOTS_LEN, WOTS_LEN1, H_PRIME, D, K, A, MD_BYTES>(
            &sk, message, None,
        );
        let sig2 = slh_sign::<Shake128Hash, N, WOTS_LEN, WOTS_LEN1, H_PRIME, D, K, A, MD_BYTES>(
            &sk, message, None,
        );

        assert_eq!(
            sig1, sig2,
            "Deterministic signing should produce same signature"
        );
    }

    #[test]
    fn test_signature_size() {
        let mut rng = ChaCha20Rng::seed_from_u64(42);
        let (sk, _pk) = slh_keygen::<Shake128Hash, N, WOTS_LEN, H_PRIME, D>(&mut rng);

        let message = b"Test message";
        let signature = slh_sign::<Shake128Hash, N, WOTS_LEN, WOTS_LEN1, H_PRIME, D, K, A, MD_BYTES>(
            &sk, message, None,
        );

        let (_, expected_size) = signature_lengths::<N, WOTS_LEN, H_PRIME, D, K, A>();

        assert_eq!(signature.len(), expected_size);
    }

    #[test]
    fn test_wrong_message_fails() {
        let mut rng = ChaCha20Rng::seed_from_u64(42);
        let (sk, pk) = slh_keygen::<Shake128Hash, N, WOTS_LEN, H_PRIME, D>(&mut rng);

        let message = b"Original message";
        let wrong_message = b"Modified message";

        let signature = slh_sign::<Shake128Hash, N, WOTS_LEN, WOTS_LEN1, H_PRIME, D, K, A, MD_BYTES>(
            &sk, message, None,
        );

        let valid = slh_verify::<Shake128Hash, N, WOTS_LEN, WOTS_LEN1, H_PRIME, D, K, A>(
            &pk,
            wrong_message,
            &signature,
        );

        assert!(!valid, "Verification should fail for wrong message");
    }

    #[test]
    fn test_wrong_signature_fails() {
        let mut rng = ChaCha20Rng::seed_from_u64(42);
        let (sk, pk) = slh_keygen::<Shake128Hash, N, WOTS_LEN, H_PRIME, D>(&mut rng);

        let message = b"Test message";
        let mut signature =
            slh_sign::<Shake128Hash, N, WOTS_LEN, WOTS_LEN1, H_PRIME, D, K, A, MD_BYTES>(
                &sk, message, None,
            );

        signature[10] ^= 0xFF;

        let valid = slh_verify::<Shake128Hash, N, WOTS_LEN, WOTS_LEN1, H_PRIME, D, K, A>(
            &pk, message, &signature,
        );

        assert!(!valid, "Verification should fail for corrupted signature");
    }

    #[test]
    fn test_wrong_public_key_fails() {
        let mut rng = ChaCha20Rng::seed_from_u64(42);
        let (sk, _pk) = slh_keygen::<Shake128Hash, N, WOTS_LEN, H_PRIME, D>(&mut rng);

        let mut rng2 = ChaCha20Rng::seed_from_u64(99);
        let (_sk2, pk2) = slh_keygen::<Shake128Hash, N, WOTS_LEN, H_PRIME, D>(&mut rng2);

        let message = b"Test message";
        let signature = slh_sign::<Shake128Hash, N, WOTS_LEN, WOTS_LEN1, H_PRIME, D, K, A, MD_BYTES>(
            &sk, message, None,
        );

        let valid = slh_verify::<Shake128Hash, N, WOTS_LEN, WOTS_LEN1, H_PRIME, D, K, A>(
            &pk2, message, &signature,
        );

        assert!(!valid, "Verification should fail for wrong public key");
    }

    #[test]
    fn test_different_messages() {
        let mut rng = ChaCha20Rng::seed_from_u64(42);
        let (sk, pk) = slh_keygen::<Shake128Hash, N, WOTS_LEN, H_PRIME, D>(&mut rng);

        let messages = [
            b"Message 1".as_slice(),
            b"Message 2".as_slice(),
            b"A longer message for testing".as_slice(),
            b"".as_slice(),
            &[0u8; 1000],
        ];

        for message in &messages {
            let signature =
                slh_sign::<Shake128Hash, N, WOTS_LEN, WOTS_LEN1, H_PRIME, D, K, A, MD_BYTES>(
                    &sk, message, None,
                );

            let valid = slh_verify::<Shake128Hash, N, WOTS_LEN, WOTS_LEN1, H_PRIME, D, K, A>(
                &pk, message, &signature,
            );

            assert!(valid, "Failed for message of length {}", message.len());
        }
    }

    #[test]
    fn test_parse_digest() {
        let digest = vec![
            0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0, 0x11, 0x22, 0x33, 0x44,
        ];
        let mut md = [0u8; MAX_M_DIGEST_BYTES];
        let (md_len, idx_tree, idx_leaf) = parse_digest_to::<K, A, H_PRIME, D>(&mut md, &digest);

        assert_eq!(md_len, 2);
        assert_eq!(&md[..md_len], &[0x12, 0x34]);

        assert!(idx_tree < 8, "idx_tree should be < 2^3");

        assert!(idx_leaf < 8, "idx_leaf should be < 2^3");
    }
}
