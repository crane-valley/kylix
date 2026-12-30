#[cfg(all(test, not(feature = "std")))]
use alloc::vec;

use crate::encode::{msg_to_poly, poly_to_bytes, poly_to_msg};
use crate::hash::{hash_g, prf};
use crate::matrix::sample_matrix;
use crate::ntt::inv_ntt;
use crate::params::common::N;
use crate::poly::{
    poly_add_assign, poly_cbd, poly_compress, poly_decompress, poly_reduce, poly_reduce_full,
    poly_to_mont, Poly,
};
use crate::polyvec::PolyVec;
use zeroize::Zeroizing;

struct EtaCheck<const ETA: usize>;

impl<const ETA: usize> EtaCheck<ETA> {
    const SUPPORTED: () = assert!(
        ETA == 2 || ETA == 3,
        "unsupported eta: FIPS 203 defines CBD only for eta = 2 or 3"
    );
}

struct CompressCheck<const D: usize>;

impl<const D: usize> CompressCheck<D> {
    const SUPPORTED: () = assert!(
        D == 4 || D == 5 || D == 10 || D == 11,
        "unsupported compression parameter: supported values are 4, 5, 10, 11"
    );
}

fn sample_noise<const ETA1: usize, const ETA2: usize>(
    seed: &[u8; 32],
    first: &mut [Poly],
    second: &mut [Poly],
    mut last: Option<&mut Poly>,
) {
    #[cfg(feature = "simd")]
    if ETA1 == 3
        && first.len() == 2
        && second.len() == 2
        && ((ETA2 == 3 && last.is_none()) || (ETA2 == 2 && last.is_some()))
        && crate::simd::noise_512(seed, first, second, last.as_deref_mut())
    {
        return;
    }
    #[cfg(feature = "simd")]
    if ETA1 == 2 && ETA2 == 2 && crate::simd::noise(seed, first, second, last.as_deref_mut()) {
        return;
    }
    let mut output = Zeroizing::new([0u8; 192]);
    let split = first.len();
    for (i, poly) in first
        .iter_mut()
        .chain(second)
        .chain(last.take())
        .enumerate()
    {
        let eta = if i < split { ETA1 } else { ETA2 };
        let buf = &mut output[..64 * eta];
        prf(seed, i as u8, buf);
        poly_cbd(eta, buf, poly);
    }
}

#[cfg(all(feature = "simd", target_arch = "x86_64"))]
#[inline]
fn sample_inputs<const K: usize, const ETA1: usize, const ETA2: usize>(
    rho: &[u8; 32],
    transpose: bool,
    seed: &[u8; 32],
    first: &mut PolyVec<K>,
    second: &mut PolyVec<K>,
    mut last: Option<&mut Poly>,
) -> [[Poly; K]; K] {
    if K == 3 && ETA1 == 2 && ETA2 == 2 {
        if let Some(matrix) = crate::simd::mixed::sample_768(
            rho,
            transpose,
            seed,
            &mut first.polys,
            &mut second.polys,
            last.as_deref_mut(),
        ) {
            return matrix;
        }
    }
    let matrix = sample_matrix(rho, transpose);
    sample_noise::<ETA1, ETA2>(seed, &mut first.polys, &mut second.polys, last.take());
    matrix
}

pub(crate) fn k_pke_keygen<const K: usize, const ETA1: usize>(
    d: &[u8; 32],
    ek_pke: &mut [u8],
    dk_pke: &mut [u8],
) {
    let () = EtaCheck::<ETA1>::SUPPORTED;

    let mut g_output = Zeroizing::new([0u8; 64]);
    let (rho, sigma) = hash_g(d, &[K as u8], &mut g_output);

    #[cfg(not(all(feature = "simd", target_arch = "x86_64")))]
    let a: [[Poly; K]; K] = sample_matrix(rho, false);

    let mut s = Zeroizing::new(PolyVec::<K>::new());
    let mut e = Zeroizing::new(PolyVec::<K>::new());
    #[cfg(not(all(feature = "simd", target_arch = "x86_64")))]
    sample_noise::<ETA1, ETA1>(sigma, &mut s.polys, &mut e.polys, None);
    #[cfg(all(feature = "simd", target_arch = "x86_64"))]
    let a = sample_inputs::<K, ETA1, ETA1>(rho, false, sigma, &mut s, &mut e, None);

    s.ntt();
    e.ntt();

    let mut t = Zeroizing::new(Poly::new());
    for i in 0..K {
        s.row_product_into(&a[i], &mut t);
        poly_to_mont(&mut t);
        poly_add_assign(&mut t, &e.polys[i]);
        poly_reduce_full(&mut t);
        poly_to_bytes(&t, &mut ek_pke[i * 384..(i + 1) * 384]);
    }
    ek_pke[K * 384..].copy_from_slice(rho);

    s.reduce_full();
    s.to_bytes(dk_pke);
}

pub(crate) struct CiphertextMut<'a, const K: usize, const DU: usize, const DV: usize> {
    c1: &'a mut [u8],
    c2: &'a mut [u8],
}

impl<'a, const K: usize, const DU: usize, const DV: usize> CiphertextMut<'a, K, DU, DV> {
    pub(crate) fn from_parts(c1: &'a mut [[[u8; 32]; DU]; K], c2: &'a mut [[u8; 32]; DV]) -> Self {
        Self {
            c1: c1.as_flattened_mut().as_flattened_mut(),
            c2: c2.as_flattened_mut(),
        }
    }

    pub(crate) fn split(c: &'a mut [u8]) -> Self {
        assert_eq!(
            c.len(),
            32 * (K * DU + DV),
            "wrong K-PKE destination length"
        );
        let (c1, c2) = c.split_at_mut(K * 32 * DU);
        Self { c1, c2 }
    }
}

#[allow(clippy::expect_used)]
pub(crate) fn k_pke_encrypt<
    const K: usize,
    const ETA1: usize,
    const ETA2: usize,
    const DU: usize,
    const DV: usize,
>(
    ek_pke: &[u8],
    m: &[u8; 32],
    r: &[u8; 32],
    ciphertext: CiphertextMut<'_, K, DU, DV>,
) {
    let () = EtaCheck::<ETA1>::SUPPORTED;
    let () = EtaCheck::<ETA2>::SUPPORTED;

    let t_bytes = &ek_pke[..K * 384];
    let rho: &[u8; 32] = ek_pke[K * 384..K * 384 + 32]
        .try_into()
        .expect("infallible: ek_pke slice is exactly 32 bytes");

    #[cfg(not(all(feature = "simd", target_arch = "x86_64")))]
    let a_t: [[Poly; K]; K] = sample_matrix(rho, true);

    let mut r_vec = Zeroizing::new(PolyVec::<K>::new());
    let mut e1 = Zeroizing::new(PolyVec::<K>::new());
    let mut e2 = Zeroizing::new(Poly::new());
    #[cfg(not(all(feature = "simd", target_arch = "x86_64")))]
    sample_noise::<ETA1, ETA2>(r, &mut r_vec.polys, &mut e1.polys, Some(&mut e2));
    #[cfg(all(feature = "simd", target_arch = "x86_64"))]
    let a_t = sample_inputs::<K, ETA1, ETA2>(rho, true, r, &mut r_vec, &mut e1, Some(&mut e2));

    encrypt_sampled::<K, DU, DV>(t_bytes, &a_t, &mut r_vec, &e1, &e2, m, ciphertext);
}

pub(crate) fn encrypt_prepared<
    const K: usize,
    const ETA1: usize,
    const ETA2: usize,
    const DU: usize,
    const DV: usize,
>(
    ek: &[u8],
    m: &[u8; 32],
    r: &[u8; 32],
    ciphertext: CiphertextMut<'_, K, DU, DV>,
    a_t: &[[Poly; K]; K],
) {
    let () = EtaCheck::<ETA1>::SUPPORTED;
    let () = EtaCheck::<ETA2>::SUPPORTED;
    let t_bytes = &ek[..K * 384];
    let mut r_vec = Zeroizing::new(PolyVec::<K>::new());
    let mut e1 = Zeroizing::new(PolyVec::<K>::new());
    let mut e2 = Zeroizing::new(Poly::new());
    sample_noise::<ETA1, ETA2>(r, &mut r_vec.polys, &mut e1.polys, Some(&mut e2));
    encrypt_sampled::<K, DU, DV>(t_bytes, a_t, &mut r_vec, &e1, &e2, m, ciphertext);
}

#[inline]
fn encrypt_sampled<const K: usize, const DU: usize, const DV: usize>(
    t_bytes: &[u8],
    a_t: &[[Poly; K]; K],
    r_vec: &mut PolyVec<K>,
    e1: &PolyVec<K>,
    e2: &Poly,
    m: &[u8; 32],
    ciphertext: CiphertextMut<'_, K, DU, DV>,
) {
    let () = CompressCheck::<DU>::SUPPORTED;
    let () = CompressCheck::<DV>::SUPPORTED;
    r_vec.ntt();

    {
        let mut u = Zeroizing::new(Poly::new());
        for i in 0..K {
            r_vec.row_product_into(&a_t[i], &mut u);
            // Keeps the first butterfly of the inverse NTT from wrapping.
            poly_reduce(&mut u);
            inv_ntt(&mut u);
            poly_add_assign(&mut u, &e1.polys[i]);
            poly_reduce(&mut u);
            poly_compress(
                &u,
                DU as u32,
                &mut ciphertext.c1[i * 32 * DU..(i + 1) * 32 * DU],
            );
        }
    }

    let mut v = Zeroizing::new(Poly::new());
    r_vec.encoded_product_into(t_bytes, &mut v);
    poly_reduce(&mut v);
    inv_ntt(&mut v);

    for i in 0..N {
        v.coeffs[i] = v.coeffs[i].wrapping_add(e2.coeffs[i]);
    }

    let mut mu = Zeroizing::new(Poly::new());
    msg_to_poly(m, &mut mu);
    for i in 0..N {
        v.coeffs[i] = v.coeffs[i].wrapping_add(mu.coeffs[i]);
    }
    poly_reduce(&mut v);

    poly_compress(&v, DV as u32, ciphertext.c2);
}

pub(crate) fn k_pke_decrypt<const K: usize, const DU: usize, const DV: usize>(
    dk_pke: &[u8],
    c: &[u8],
    m: &mut [u8; 32],
) {
    let () = CompressCheck::<DU>::SUPPORTED;
    let () = CompressCheck::<DV>::SUPPORTED;

    let c1_len = K * 32 * DU;
    let c1 = &c[..c1_len];
    let c2 = &c[c1_len..];

    let mut u = Zeroizing::new(PolyVec::<K>::decompress(c1, DU));

    let v = Zeroizing::new(poly_decompress(c2, DV as u32));

    u.ntt();
    let mut w = Zeroizing::new(Poly::new());
    u.encoded_product_into(dk_pke, &mut w);
    poly_reduce(&mut w);
    inv_ntt(&mut w);

    for i in 0..N {
        w.coeffs[i] = v.coeffs[i].wrapping_sub(w.coeffs[i]);
    }
    poly_reduce(&mut w);

    poly_to_msg(&w, m);
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    #[cfg(not(feature = "std"))]
    use alloc::vec::Vec;

    fn k_pke_decrypt<const K: usize, const DU: usize, const DV: usize>(
        dk_pke: &[u8],
        c: &[u8],
    ) -> [u8; 32] {
        let mut m = [0u8; 32];
        super::k_pke_decrypt::<K, DU, DV>(dk_pke, c, &mut m);
        m
    }

    fn keygen_vecs<const K: usize, const ETA1: usize>(d: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
        let mut ek = vec![0u8; K * 384 + 32];
        let mut dk = vec![0u8; K * 384];
        k_pke_keygen::<K, ETA1>(d, &mut ek, &mut dk);
        (ek, dk)
    }

    fn encrypt_vec<
        const K: usize,
        const ETA1: usize,
        const ETA2: usize,
        const DU: usize,
        const DV: usize,
    >(
        ek: &[u8],
        m: &[u8; 32],
        r: &[u8; 32],
    ) -> Vec<u8> {
        let mut ct = vec![0u8; 32 * (K * DU + DV)];
        k_pke_encrypt::<K, ETA1, ETA2, DU, DV>(ek, m, r, CiphertextMut::split(&mut ct));
        ct
    }

    #[test]
    #[should_panic(expected = "wrong K-PKE destination length")]
    fn disallow_truncated_ciphertext_destination() {
        let mut truncated = [0; 32 * (K512 * DU_512 + DV_512) - 1];
        CiphertextMut::<K512, DU_512, DV_512>::split(&mut truncated);
    }

    #[test]
    #[should_panic(expected = "wrong K-PKE destination length")]
    fn disallow_unused_ciphertext_suffix() {
        let mut oversized = [0; 32 * (K512 * DU_512 + DV_512) + 1];
        CiphertextMut::<K512, DU_512, DV_512>::split(&mut oversized);
    }

    const K512: usize = 2;
    const ETA1_512: usize = 3;
    const ETA2_512: usize = 2;
    const DU_512: usize = 10;
    const DV_512: usize = 4;

    const K768: usize = 3;
    const ETA1_768: usize = 2;
    const ETA2_768: usize = 2;
    const DU_768: usize = 10;
    const DV_768: usize = 4;

    #[test]
    fn batched_noise_matches_sequential_nonces() {
        fn check<const K: usize, const ETA: usize, const SECOND: usize>(encrypt: bool) {
            let seed = core::array::from_fn(|i| i as u8);
            let mut first = PolyVec::<K>::new();
            let mut second = PolyVec::<K>::new();
            let mut last = Poly::new();
            sample_noise::<ETA, SECOND>(
                &seed,
                &mut first.polys,
                &mut second.polys,
                encrypt.then_some(&mut last),
            );
            for (i, got) in first
                .polys
                .iter()
                .chain(&second.polys)
                .chain(encrypt.then_some(&last))
                .enumerate()
            {
                let mut expected = Poly::new();
                let mut buf = [0u8; 192];
                let eta = if i < K { ETA } else { SECOND };
                let buf = &mut buf[..64 * eta];
                prf(&seed, i as u8, buf);
                poly_cbd(eta, buf, &mut expected);
                assert_eq!(got.coeffs, expected.coeffs);
            }
        }
        check::<2, 3, 3>(false);
        check::<2, 3, 2>(true);
        check::<3, 2, 2>(false);
        check::<3, 2, 2>(true);
        check::<4, 2, 2>(false);
        check::<4, 2, 2>(true);
    }

    #[test]
    fn test_k_pke_keygen_deterministic() {
        let d = [0x42u8; 32];
        let (ek1, dk1) = keygen_vecs::<K768, ETA1_768>(&d);
        let (ek2, dk2) = keygen_vecs::<K768, ETA1_768>(&d);
        assert_eq!(ek1, ek2);
        assert_eq!(dk1, dk2);
    }

    #[test]
    fn test_k_pke_keygen_key_sizes_768() {
        let d = [0x42u8; 32];
        let (ek, dk) = keygen_vecs::<K768, ETA1_768>(&d);
        assert_eq!(ek.len(), K768 * 384 + 32);
        assert_eq!(dk.len(), K768 * 384);
    }

    #[test]
    fn test_k_pke_keygen_key_sizes_512() {
        let d = [0x42u8; 32];
        let (ek, dk) = keygen_vecs::<K512, ETA1_512>(&d);
        assert_eq!(ek.len(), K512 * 384 + 32);
        assert_eq!(dk.len(), K512 * 384);
    }

    #[test]
    fn test_k_pke_encrypt_decrypt_roundtrip_768() {
        let d = [0x42u8; 32];
        let (ek, dk) = keygen_vecs::<K768, ETA1_768>(&d);

        let msg = [0x55u8; 32];
        let r = [0xAAu8; 32];

        let ciphertext = encrypt_vec::<K768, ETA1_768, ETA2_768, DU_768, DV_768>(&ek, &msg, &r);
        let decrypted = k_pke_decrypt::<K768, DU_768, DV_768>(&dk, &ciphertext);

        assert_eq!(msg, decrypted);
    }

    #[test]
    fn test_k_pke_encrypt_decrypt_roundtrip_512() {
        let d = [0x42u8; 32];
        let (ek, dk) = keygen_vecs::<K512, ETA1_512>(&d);

        let msg = [0x55u8; 32];
        let r = [0xAAu8; 32];

        let ciphertext = encrypt_vec::<K512, ETA1_512, ETA2_512, DU_512, DV_512>(&ek, &msg, &r);
        let decrypted = k_pke_decrypt::<K512, DU_512, DV_512>(&dk, &ciphertext);

        assert_eq!(msg, decrypted);
    }

    #[test]
    fn test_k_pke_encrypt_deterministic() {
        let d = [0x42u8; 32];
        let (ek, _) = keygen_vecs::<K768, ETA1_768>(&d);

        let msg = [0x55u8; 32];
        let r = [0xAAu8; 32];

        let ct1 = encrypt_vec::<K768, ETA1_768, ETA2_768, DU_768, DV_768>(&ek, &msg, &r);
        let ct2 = encrypt_vec::<K768, ETA1_768, ETA2_768, DU_768, DV_768>(&ek, &msg, &r);

        assert_eq!(ct1, ct2);
    }

    #[test]
    fn test_k_pke_ciphertext_size_768() {
        let d = [0x42u8; 32];
        let (ek, _) = keygen_vecs::<K768, ETA1_768>(&d);

        let msg = [0x55u8; 32];
        let r = [0xAAu8; 32];

        let ciphertext = encrypt_vec::<K768, ETA1_768, ETA2_768, DU_768, DV_768>(&ek, &msg, &r);

        assert_eq!(ciphertext.len(), K768 * 32 * DU_768 + 32 * DV_768);
    }

    #[test]
    fn test_k_pke_different_messages() {
        let d = [0x42u8; 32];
        let (ek, dk) = keygen_vecs::<K768, ETA1_768>(&d);

        let r = [0xAAu8; 32];

        let msg1 = [0x00u8; 32];
        let ct1 = encrypt_vec::<K768, ETA1_768, ETA2_768, DU_768, DV_768>(&ek, &msg1, &r);
        let dec1 = k_pke_decrypt::<K768, DU_768, DV_768>(&dk, &ct1);
        assert_eq!(msg1, dec1);

        let msg2 = [0xFFu8; 32];
        let ct2 = encrypt_vec::<K768, ETA1_768, ETA2_768, DU_768, DV_768>(&ek, &msg2, &r);
        let dec2 = k_pke_decrypt::<K768, DU_768, DV_768>(&dk, &ct2);
        assert_eq!(msg2, dec2);

        assert_ne!(ct1, ct2);
    }

    #[test]
    fn test_k_pke_different_randomness() {
        let d = [0x42u8; 32];
        let (ek, _) = keygen_vecs::<K768, ETA1_768>(&d);

        let msg = [0x55u8; 32];
        let r1 = [0xAAu8; 32];
        let r2 = [0xBBu8; 32];

        let ct1 = encrypt_vec::<K768, ETA1_768, ETA2_768, DU_768, DV_768>(&ek, &msg, &r1);
        let ct2 = encrypt_vec::<K768, ETA1_768, ETA2_768, DU_768, DV_768>(&ek, &msg, &r2);

        assert_ne!(ct1, ct2);
    }
}
