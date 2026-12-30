#[cfg(not(feature = "std"))]
use alloc::{vec, vec::Vec};

use crate::encode::check_ek_modulus;
use crate::hash::{decapsulation_hashes, hash_g, hash_h};
use crate::k_pke::{encrypt_prepared, k_pke_decrypt, k_pke_encrypt, k_pke_keygen, CiphertextMut};
use crate::poly::Poly;
use kylix_core::{Error, Result};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::{Zeroize, Zeroizing};

#[cfg(any(
    feature = "ml-kem-512",
    feature = "ml-kem-768",
    feature = "ml-kem-1024"
))]
pub(crate) mod prepared;

type Matrix<const K: usize> = [[Poly; K]; K];

pub fn ml_kem_keygen<const K: usize, const ETA1: usize>(
    d: &[u8; 32],
    z: &[u8; 32],
) -> (Vec<u8>, Vec<u8>) {
    let mut dk = vec![0u8; K * 768 + 96];
    let mut ek = vec![0u8; K * 384 + 32];
    ml_kem_keygen_into::<K, ETA1>(d, z, &mut dk, &mut ek);
    (dk, ek)
}

pub(crate) fn ml_kem_keygen_into<const K: usize, const ETA1: usize>(
    d: &[u8; 32],
    z: &[u8; 32],
    dk: &mut [u8],
    ek_out: &mut [u8],
) {
    let dk_pke_size = K * 384;
    let ek_size = K * 384 + 32;

    // Checked before the first write so a wrong-sized buffer cannot panic
    // with key bytes already in it.
    assert!(dk.len() == dk_pke_size + ek_size + 64 && ek_out.len() == ek_size);

    let (dk_pke, rest) = dk.split_at_mut(dk_pke_size);
    let (ek, rest) = rest.split_at_mut(ek_size);
    let (h_ek, z_out) = rest.split_at_mut(32);
    k_pke_keygen::<K, ETA1>(d, ek, dk_pke);
    h_ek.copy_from_slice(&hash_h(ek));
    z_out.copy_from_slice(z);
    ek_out.copy_from_slice(ek);
}

pub fn ml_kem_encaps<
    const K: usize,
    const ETA1: usize,
    const ETA2: usize,
    const DU: usize,
    const DV: usize,
>(
    ek: &[u8],
    m: &[u8; 32],
) -> Result<(Vec<u8>, [u8; 32])> {
    let checked = CheckedEk::<K>::new(ek)?;
    let mut shared_secret = Zeroizing::new([0u8; 32]);
    let mut c = vec![0u8; 32 * (K * DU + DV)];
    checked.encaps_into::<ETA1, ETA2, DU, DV>(m, CiphertextMut::split(&mut c), &mut shared_secret);
    Ok((c, *shared_secret))
}

pub(crate) struct CheckedEk<'a, const K: usize> {
    bytes: &'a [u8],
}

impl<'a, const K: usize> CheckedEk<'a, K> {
    pub(crate) fn new(ek: &'a [u8]) -> Result<Self> {
        let expected_ek_size = K * 384 + 32;
        if ek.len() != expected_ek_size {
            return Err(Error::InvalidKeyLength {
                expected: expected_ek_size,
                actual: ek.len(),
            });
        }

        if !check_ek_modulus(ek) {
            return Err(Error::EncodingError);
        }
        Ok(Self { bytes: ek })
    }

    pub(crate) fn encaps_into<
        const ETA1: usize,
        const ETA2: usize,
        const DU: usize,
        const DV: usize,
    >(
        &self,
        m: &[u8; 32],
        c: CiphertextMut<'_, K, DU, DV>,
        shared_secret: &mut [u8; 32],
    ) {
        let ek = self.bytes;
        #[cfg(all(feature = "simd", target_arch = "x86_64"))]
        let inputs = crate::simd::prepare_encaps::<K>(ek);
        #[cfg(all(feature = "simd", target_arch = "x86_64"))]
        let (h, matrix) = inputs
            .as_ref()
            .map_or_else(|| (hash_h(ek), None), |(h, a)| (*h, Some(a)));
        #[cfg(not(all(feature = "simd", target_arch = "x86_64")))]
        let (h, matrix) = (hash_h(ek), None);

        encaps_core::<K, ETA1, ETA2, DU, DV>(ek, matrix, &h, m, c, shared_secret);
    }
}

#[inline]
fn encrypt<
    const K: usize,
    const ETA1: usize,
    const ETA2: usize,
    const DU: usize,
    const DV: usize,
>(
    ek: &[u8],
    matrix: Option<&Matrix<K>>,
    m: &[u8; 32],
    r: &[u8; 32],
    c: CiphertextMut<'_, K, DU, DV>,
) {
    match matrix {
        Some(a) => encrypt_prepared::<K, ETA1, ETA2, DU, DV>(ek, m, r, c, a),
        None => k_pke_encrypt::<K, ETA1, ETA2, DU, DV>(ek, m, r, c),
    }
}

#[inline]
fn encaps_core<
    const K: usize,
    const ETA1: usize,
    const ETA2: usize,
    const DU: usize,
    const DV: usize,
>(
    ek: &[u8],
    matrix: Option<&Matrix<K>>,
    h: &[u8; 32],
    m: &[u8; 32],
    c: CiphertextMut<'_, K, DU, DV>,
    shared_secret: &mut [u8; 32],
) {
    let mut g_output = Zeroizing::new([0u8; 64]);
    let (k, r) = hash_g(m, h, &mut g_output);

    encrypt::<K, ETA1, ETA2, DU, DV>(ek, matrix, m, r, c);
    shared_secret.copy_from_slice(k);
}

pub fn ml_kem_decaps<
    const K: usize,
    const ETA1: usize,
    const ETA2: usize,
    const DU: usize,
    const DV: usize,
>(
    dk: &[u8],
    c: &[u8],
) -> Result<[u8; 32]> {
    let mut shared_secret = Zeroizing::new([0u8; 32]);
    ml_kem_decaps_into::<K, ETA1, ETA2, DU, DV>(dk, c, &mut shared_secret)?;
    Ok(*shared_secret)
}

pub(crate) fn ml_kem_decaps_into<
    const K: usize,
    const ETA1: usize,
    const ETA2: usize,
    const DU: usize,
    const DV: usize,
>(
    dk: &[u8],
    c: &[u8],
    shared_secret: &mut [u8; 32],
) -> Result<()> {
    let parts = DecapsulationKeyParts::<K>::parse(dk)?;
    check_ciphertext::<K, DU, DV>(c)?;
    let ek = parts.ek;
    let z = parts.z;

    // J does not depend on decryption. Computing it here lets it share
    // permutations with the key check.
    let mut k_bar = Zeroizing::new([0u8; 32]);
    #[cfg(all(feature = "simd", target_arch = "x86_64"))]
    let inputs = crate::simd::prepare_decaps::<K>(ek, z, c, &mut k_bar);
    #[cfg(all(feature = "simd", target_arch = "x86_64"))]
    let (computed_h, matrix) = inputs.as_ref().map_or_else(
        || (decapsulation_hashes(ek, z, c, &mut k_bar), None),
        |(h, a)| (*h, Some(a)),
    );
    #[cfg(not(all(feature = "simd", target_arch = "x86_64")))]
    let (computed_h, matrix) = (decapsulation_hashes(ek, z, c, &mut k_bar), None);
    parts.check(&computed_h)?;

    decaps_core::<K, ETA1, ETA2, DU, DV>(&parts, matrix, c, &k_bar, shared_secret);
    Ok(())
}

struct DecapsulationKeyParts<'a, const K: usize> {
    dk_pke: &'a [u8],
    ek: &'a [u8],
    h: &'a [u8; 32],
    z: &'a [u8; 32],
}

impl<'a, const K: usize> DecapsulationKeyParts<'a, K> {
    #[allow(clippy::expect_used)]
    fn parse(dk: &'a [u8]) -> Result<Self> {
        let dk_pke_size = K * 384;
        let ek_size = K * 384 + 32;
        let expected_dk_size = dk_pke_size + ek_size + 32 + 32;

        if dk.len() != expected_dk_size {
            return Err(Error::InvalidKeyLength {
                expected: expected_dk_size,
                actual: dk.len(),
            });
        }

        let (dk_pke, rest) = dk.split_at(dk_pke_size);
        let (ek, rest) = rest.split_at(ek_size);
        let (h_bytes, z_bytes) = rest.split_at(32);

        debug_assert_eq!(h_bytes.len(), 32);
        debug_assert_eq!(z_bytes.len(), 32);
        let h: &[u8; 32] = h_bytes
            .try_into()
            .expect("infallible: h_bytes is 32 bytes after dk length check");
        let z: &[u8; 32] = z_bytes
            .try_into()
            .expect("infallible: z_bytes is 32 bytes after dk length check");
        Ok(Self { dk_pke, ek, h, z })
    }

    fn check(&self, computed_h: &[u8; 32]) -> Result<()> {
        if !bool::from(self.h.ct_eq(computed_h)) {
            return Err(Error::EncodingError);
        }
        CheckedEk::<K>::new(self.ek).map(|_| ())
    }
}

fn check_ciphertext<const K: usize, const DU: usize, const DV: usize>(c: &[u8]) -> Result<()> {
    let expected_c_size = 32 * (K * DU + DV);
    if c.len() != expected_c_size {
        return Err(Error::InvalidCiphertextLength {
            expected: expected_c_size,
            actual: c.len(),
        });
    }
    Ok(())
}

// Stable const generics cannot express [u8; 32 * (K * DU + DV)].
struct Reencrypted<const K: usize, const DU: usize, const DV: usize> {
    c1: [[[u8; 32]; DU]; K],
    c2: [[u8; 32]; DV],
}

impl<const K: usize, const DU: usize, const DV: usize> Reencrypted<K, DU, DV> {
    fn destination(&mut self) -> CiphertextMut<'_, K, DU, DV> {
        CiphertextMut::from_parts(&mut self.c1, &mut self.c2)
    }

    fn matches(&self, c: &[u8]) -> Choice {
        let Some((c1, c2)) = c.split_at_checked(K * 32 * DU) else {
            return Choice::from(0);
        };
        words_equal(c1, self.c1.as_flattened().as_flattened())
            & words_equal(c2, self.c2.as_flattened())
    }
}

impl<const K: usize, const DU: usize, const DV: usize> Zeroize for Reencrypted<K, DU, DV> {
    fn zeroize(&mut self) {
        self.c1.as_flattened_mut().as_flattened_mut().zeroize();
        self.c2.as_flattened_mut().zeroize();
    }
}

impl<const K: usize, const DU: usize, const DV: usize> Drop for Reencrypted<K, DU, DV> {
    fn drop(&mut self) {
        self.zeroize();
    }
}

// subtle compares slices byte by byte. Comparing words keeps its barrier on each
// comparison and never returns early on the contents.
#[allow(clippy::expect_used)]
#[inline]
fn words_equal(a: &[u8], b: &[u8]) -> Choice {
    // Lengths are public. zip and chunks_exact would silently drop a suffix.
    if a.len() != b.len() || a.len() % 8 != 0 {
        return Choice::from(0);
    }
    let mut equal = Choice::from(1);
    for (x, y) in a.chunks_exact(8).zip(b.chunks_exact(8)) {
        let x = u64::from_le_bytes(x.try_into().expect("eight-byte chunk"));
        let y = u64::from_le_bytes(y.try_into().expect("eight-byte chunk"));
        equal &= x.ct_eq(&y);
    }
    equal
}

#[inline]
fn decaps_core<
    const K: usize,
    const ETA1: usize,
    const ETA2: usize,
    const DU: usize,
    const DV: usize,
>(
    dk: &DecapsulationKeyParts<'_, K>,
    matrix: Option<&Matrix<K>>,
    c: &[u8],
    k_bar: &[u8; 32],
    shared_secret: &mut [u8; 32],
) {
    let mut m_prime = Zeroizing::new([0u8; 32]);
    k_pke_decrypt::<K, DU, DV>(dk.dk_pke, c, &mut m_prime);

    let mut g_output = Zeroizing::new([0u8; 64]);
    let (k_prime, r_prime) = hash_g(&m_prime[..], dk.h, &mut g_output);

    let mut c_prime = Reencrypted::<K, DU, DV> {
        c1: [[[0; 32]; DU]; K],
        c2: [[0; 32]; DV],
    };
    encrypt::<K, ETA1, ETA2, DU, DV>(dk.ek, matrix, &m_prime, r_prime, c_prime.destination());

    let ciphertexts_equal = c_prime.matches(c);
    for i in 0..32 {
        shared_secret[i] = u8::conditional_select(&k_bar[i], &k_prime[i], ciphertexts_equal);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    #[cfg(not(feature = "std"))]
    use alloc::vec;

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

    const K1024: usize = 4;
    const ETA1_1024: usize = 2;
    const ETA2_1024: usize = 2;
    const DU_1024: usize = 11;
    const DV_1024: usize = 5;

    #[test]
    fn word_comparison_rejects_partial_and_extra_words() {
        assert!(!bool::from(words_equal(&[0; 9], &[0; 9])));
        assert!(!bool::from(words_equal(&[0; 8], &[0; 16])));
        assert!(!bool::from(words_equal(&[0; 16], &[0; 8])));
    }

    #[test]
    fn reencryption_wipes_both_parts() {
        fn check<const K: usize, const DU: usize, const DV: usize>() {
            let mut reencrypted = Reencrypted::<K, DU, DV> {
                c1: [[[0x5a; 32]; DU]; K],
                c2: [[0xa5; 32]; DV],
            };
            reencrypted.zeroize();
            assert_eq!(reencrypted.c1, [[[0; 32]; DU]; K]);
            assert_eq!(reencrypted.c2, [[0; 32]; DV]);
        }
        check::<K512, DU_512, DV_512>();
        check::<K768, DU_768, DV_768>();
        check::<K1024, DU_1024, DV_1024>();
    }

    #[test]
    fn reencryption_comparison_covers_every_byte() {
        fn check<const K: usize, const DU: usize, const DV: usize>() {
            let reencrypted = Reencrypted::<K, DU, DV> {
                c1: [[[0x5a; 32]; DU]; K],
                c2: [[0xa5; 32]; DV],
            };
            let mut c = vec![0; 32 * (K * DU + DV)];
            c[..K * 32 * DU].fill(0x5a);
            c[K * 32 * DU..].fill(0xa5);
            assert!(bool::from(reencrypted.matches(&c)));
            assert!(!bool::from(reencrypted.matches(&[])));
            assert!(!bool::from(reencrypted.matches(&c[..c.len() - 1])));
            c.push(0);
            assert!(!bool::from(reencrypted.matches(&c)));
            c.pop();
            for i in 0..c.len() {
                c[i] ^= 1;
                assert!(!bool::from(reencrypted.matches(&c)), "offset {i}");
                c[i] ^= 1;
            }
        }

        check::<K512, DU_512, DV_512>();
        check::<K768, DU_768, DV_768>();
        check::<K1024, DU_1024, DV_1024>();
    }

    #[test]
    fn test_ml_kem_keygen_deterministic() {
        let d = [0x42u8; 32];
        let z = [0x43u8; 32];
        let (dk1, ek1) = ml_kem_keygen::<K768, ETA1_768>(&d, &z);
        let (dk2, ek2) = ml_kem_keygen::<K768, ETA1_768>(&d, &z);
        assert_eq!(dk1, dk2);
        assert_eq!(ek1, ek2);
    }

    #[test]
    fn test_ml_kem_key_sizes_512() {
        let d = [0x42u8; 32];
        let z = [0x43u8; 32];
        let (dk, ek) = ml_kem_keygen::<K512, ETA1_512>(&d, &z);
        assert_eq!(dk.len(), 1632);
        assert_eq!(ek.len(), 800);
    }

    #[test]
    fn test_ml_kem_key_sizes_768() {
        let d = [0x42u8; 32];
        let z = [0x43u8; 32];
        let (dk, ek) = ml_kem_keygen::<K768, ETA1_768>(&d, &z);
        assert_eq!(dk.len(), 2400);
        assert_eq!(ek.len(), 1184);
    }

    #[test]
    fn test_ml_kem_key_sizes_1024() {
        let d = [0x42u8; 32];
        let z = [0x43u8; 32];
        let (dk, ek) = ml_kem_keygen::<K1024, ETA1_1024>(&d, &z);
        assert_eq!(dk.len(), 3168);
        assert_eq!(ek.len(), 1568);
    }

    #[test]
    fn test_ml_kem_roundtrip_512() {
        let d = [0x42u8; 32];
        let z = [0x43u8; 32];
        let m = [0x55u8; 32];

        let (dk, ek) = ml_kem_keygen::<K512, ETA1_512>(&d, &z);
        let (c, ss1) = ml_kem_encaps::<K512, ETA1_512, ETA2_512, DU_512, DV_512>(&ek, &m).unwrap();
        let ss2 = ml_kem_decaps::<K512, ETA1_512, ETA2_512, DU_512, DV_512>(&dk, &c).unwrap();

        assert_eq!(ss1, ss2);
    }

    #[test]
    fn test_ml_kem_roundtrip_768() {
        let d = [0x42u8; 32];
        let z = [0x43u8; 32];
        let m = [0x55u8; 32];

        let (dk, ek) = ml_kem_keygen::<K768, ETA1_768>(&d, &z);
        let (c, ss1) = ml_kem_encaps::<K768, ETA1_768, ETA2_768, DU_768, DV_768>(&ek, &m).unwrap();
        let ss2 = ml_kem_decaps::<K768, ETA1_768, ETA2_768, DU_768, DV_768>(&dk, &c).unwrap();

        assert_eq!(ss1, ss2);
    }

    #[test]
    fn test_ml_kem_roundtrip_1024() {
        let d = [0x42u8; 32];
        let z = [0x43u8; 32];
        let m = [0x55u8; 32];

        let (dk, ek) = ml_kem_keygen::<K1024, ETA1_1024>(&d, &z);
        let (c, ss1) =
            ml_kem_encaps::<K1024, ETA1_1024, ETA2_1024, DU_1024, DV_1024>(&ek, &m).unwrap();
        let ss2 = ml_kem_decaps::<K1024, ETA1_1024, ETA2_1024, DU_1024, DV_1024>(&dk, &c).unwrap();

        assert_eq!(ss1, ss2);
    }

    #[test]
    fn test_ml_kem_ciphertext_sizes() {
        let d = [0x42u8; 32];
        let z = [0x43u8; 32];
        let m = [0x55u8; 32];

        let (_, ek512) = ml_kem_keygen::<K512, ETA1_512>(&d, &z);
        let (c512, _) =
            ml_kem_encaps::<K512, ETA1_512, ETA2_512, DU_512, DV_512>(&ek512, &m).unwrap();
        assert_eq!(c512.len(), 768);

        let (_, ek768) = ml_kem_keygen::<K768, ETA1_768>(&d, &z);
        let (c768, _) =
            ml_kem_encaps::<K768, ETA1_768, ETA2_768, DU_768, DV_768>(&ek768, &m).unwrap();
        assert_eq!(c768.len(), 1088);

        let (_, ek1024) = ml_kem_keygen::<K1024, ETA1_1024>(&d, &z);
        let (c1024, _) =
            ml_kem_encaps::<K1024, ETA1_1024, ETA2_1024, DU_1024, DV_1024>(&ek1024, &m).unwrap();
        assert_eq!(c1024.len(), 1568);
    }

    #[test]
    fn test_ml_kem_implicit_rejection() {
        let d = [0x42u8; 32];
        let z = [0x43u8; 32];
        let m = [0x55u8; 32];

        let (dk, ek) = ml_kem_keygen::<K768, ETA1_768>(&d, &z);
        let (mut c, ss1) =
            ml_kem_encaps::<K768, ETA1_768, ETA2_768, DU_768, DV_768>(&ek, &m).unwrap();

        c[0] ^= 0xFF;

        let ss2 = ml_kem_decaps::<K768, ETA1_768, ETA2_768, DU_768, DV_768>(&dk, &c).unwrap();

        assert_ne!(ss1, ss2);

        let ss3 = ml_kem_decaps::<K768, ETA1_768, ETA2_768, DU_768, DV_768>(&dk, &c).unwrap();
        assert_eq!(ss2, ss3);

        c[0] ^= 0xff;
        let last = c.len() - 1;
        c[last] ^= 0x10;
        let mut rejected = [0; 32];
        crate::hash::hash_j(&z, &c, &mut rejected);
        let ss4 = ml_kem_decaps::<K768, ETA1_768, ETA2_768, DU_768, DV_768>(&dk, &c).unwrap();
        assert_eq!(ss4, rejected);
    }

    #[test]
    fn test_ml_kem_encaps_deterministic() {
        let d = [0x42u8; 32];
        let z = [0x43u8; 32];
        let m = [0x55u8; 32];

        let (_, ek) = ml_kem_keygen::<K768, ETA1_768>(&d, &z);
        let (c1, ss1) = ml_kem_encaps::<K768, ETA1_768, ETA2_768, DU_768, DV_768>(&ek, &m).unwrap();
        let (c2, ss2) = ml_kem_encaps::<K768, ETA1_768, ETA2_768, DU_768, DV_768>(&ek, &m).unwrap();

        assert_eq!(c1, c2);
        assert_eq!(ss1, ss2);
    }

    #[test]
    fn test_ml_kem_different_messages() {
        let d = [0x42u8; 32];
        let z = [0x43u8; 32];

        let (dk, ek) = ml_kem_keygen::<K768, ETA1_768>(&d, &z);

        let m1 = [0x00u8; 32];
        let m2 = [0xFFu8; 32];

        let (c1, ss1) =
            ml_kem_encaps::<K768, ETA1_768, ETA2_768, DU_768, DV_768>(&ek, &m1).unwrap();
        let (c2, ss2) =
            ml_kem_encaps::<K768, ETA1_768, ETA2_768, DU_768, DV_768>(&ek, &m2).unwrap();

        assert_ne!(c1, c2);
        assert_ne!(ss1, ss2);

        let dec_ss1 = ml_kem_decaps::<K768, ETA1_768, ETA2_768, DU_768, DV_768>(&dk, &c1).unwrap();
        let dec_ss2 = ml_kem_decaps::<K768, ETA1_768, ETA2_768, DU_768, DV_768>(&dk, &c2).unwrap();

        assert_eq!(ss1, dec_ss1);
        assert_eq!(ss2, dec_ss2);
    }

    #[test]
    fn test_ml_kem_encaps_invalid_ek_length() {
        let m = [0x55u8; 32];
        let expected_ek_len = K768 * 384 + 32;

        let short_ek = vec![0u8; 100];
        let result = ml_kem_encaps::<K768, ETA1_768, ETA2_768, DU_768, DV_768>(&short_ek, &m);
        assert!(matches!(
            result,
            Err(Error::InvalidKeyLength { expected, actual })
                if expected == expected_ek_len && actual == 100
        ));

        let long_ek = vec![0u8; 2000];
        let result = ml_kem_encaps::<K768, ETA1_768, ETA2_768, DU_768, DV_768>(&long_ek, &m);
        assert!(matches!(
            result,
            Err(Error::InvalidKeyLength { expected, actual })
                if expected == expected_ek_len && actual == 2000
        ));

        let result = ml_kem_encaps::<K768, ETA1_768, ETA2_768, DU_768, DV_768>(&[], &m);
        assert!(matches!(
            result,
            Err(Error::InvalidKeyLength { expected, actual })
                if expected == expected_ek_len && actual == 0
        ));
    }

    #[test]
    fn test_ml_kem_decaps_invalid_dk_length() {
        let d = [0x42u8; 32];
        let z = [0x43u8; 32];
        let m = [0x55u8; 32];
        let expected_dk_len = K768 * 768 + 96;
        let expected_ct_len = 32 * (K768 * DU_768 + DV_768);

        let (dk, ek) = ml_kem_keygen::<K768, ETA1_768>(&d, &z);
        let (c, _) = ml_kem_encaps::<K768, ETA1_768, ETA2_768, DU_768, DV_768>(&ek, &m).unwrap();

        let short_dk = vec![0u8; 100];
        let result = ml_kem_decaps::<K768, ETA1_768, ETA2_768, DU_768, DV_768>(&short_dk, &c);
        assert!(matches!(
            result,
            Err(Error::InvalidKeyLength { expected, actual })
                if expected == expected_dk_len && actual == 100
        ));

        let result = ml_kem_decaps::<K768, ETA1_768, ETA2_768, DU_768, DV_768>(&[], &c);
        assert!(matches!(
            result,
            Err(Error::InvalidKeyLength { expected, actual })
                if expected == expected_dk_len && actual == 0
        ));

        let result = ml_kem_decaps::<K768, ETA1_768, ETA2_768, DU_768, DV_768>(&dk, &[0u8; 100]);
        assert!(matches!(
            result,
            Err(Error::InvalidCiphertextLength { expected, actual })
                if expected == expected_ct_len && actual == 100
        ));

        let result = ml_kem_decaps::<K768, ETA1_768, ETA2_768, DU_768, DV_768>(&dk, &[]);
        assert!(matches!(
            result,
            Err(Error::InvalidCiphertextLength { expected, actual })
                if expected == expected_ct_len && actual == 0
        ));
    }

    #[test]
    fn test_ml_kem_decaps_rejects_mismatched_embedded_key_hash() {
        let d = [0x42u8; 32];
        let z = [0x43u8; 32];
        let m = [0x55u8; 32];

        let (mut dk, ek) = ml_kem_keygen::<K768, ETA1_768>(&d, &z);
        let (c, _) = ml_kem_encaps::<K768, ETA1_768, ETA2_768, DU_768, DV_768>(&ek, &m).unwrap();

        let embedded_hash_offset = K768 * 768 + 32;
        dk[embedded_hash_offset] ^= 1;

        let result = ml_kem_decaps::<K768, ETA1_768, ETA2_768, DU_768, DV_768>(&dk, &c);
        assert!(matches!(result, Err(Error::EncodingError)));
    }

    #[test]
    fn test_ml_kem_encaps_invalid_ek_coefficient() {
        let d = [0x42u8; 32];
        let z = [0x43u8; 32];
        let m = [0x55u8; 32];

        let (_, original_ek) = ml_kem_keygen::<K768, ETA1_768>(&d, &z);

        let mut ek = original_ek.clone();
        let b1_high = ek[1] & 0xF0;
        ek[0] = 0x01;
        ek[1] = b1_high | 0x0D;

        let result = ml_kem_encaps::<K768, ETA1_768, ETA2_768, DU_768, DV_768>(&ek, &m);
        assert!(matches!(result, Err(Error::EncodingError)));

        let mut ek2 = original_ek.clone();
        let b1_high = ek2[1] & 0xF0;
        ek2[0] = 0xFF;
        ek2[1] = b1_high | 0x0F;

        let result = ml_kem_encaps::<K768, ETA1_768, ETA2_768, DU_768, DV_768>(&ek2, &m);
        assert!(matches!(result, Err(Error::EncodingError)));

        let mut ek3 = original_ek.clone();
        let b1_low = ek3[1] & 0x0F;
        ek3[1] = b1_low | 0x10;
        ek3[2] = 0xD0;

        let result = ml_kem_encaps::<K768, ETA1_768, ETA2_768, DU_768, DV_768>(&ek3, &m);
        assert!(matches!(result, Err(Error::EncodingError)));
    }

    #[test]
    fn test_ml_kem_encaps_valid_ek_max_coefficient() {
        let m = [0x55u8; 32];
        let ek_size = K768 * 384 + 32;
        let t_size = K768 * 384;

        let mut ek = vec![0u8; ek_size];
        for chunk in ek[..t_size].chunks_exact_mut(3) {
            chunk[0] = 0x00;
            chunk[1] = 0x0D;
            chunk[2] = 0xD0;
        }
        for b in &mut ek[t_size..] {
            *b = 0xAA;
        }

        let result = ml_kem_encaps::<K768, ETA1_768, ETA2_768, DU_768, DV_768>(&ek, &m);
        assert!(result.is_ok());
    }

    #[test]
    fn test_ml_kem_validation_all_variants() {
        let m = [0x55u8; 32];

        let expected_ek_512 = K512 * 384 + 32;
        let result = ml_kem_encaps::<K512, ETA1_512, ETA2_512, DU_512, DV_512>(&[0u8; 1], &m);
        assert!(matches!(
            result,
            Err(Error::InvalidKeyLength { expected, actual })
                if expected == expected_ek_512 && actual == 1
        ));

        let expected_ek_1024 = K1024 * 384 + 32;
        let result = ml_kem_encaps::<K1024, ETA1_1024, ETA2_1024, DU_1024, DV_1024>(&[0u8; 1], &m);
        assert!(matches!(
            result,
            Err(Error::InvalidKeyLength { expected, actual })
                if expected == expected_ek_1024 && actual == 1
        ));

        let expected_dk_512 = K512 * 768 + 96;
        let expected_ct_512 = 32 * (K512 * DU_512 + DV_512);
        let result = ml_kem_decaps::<K512, ETA1_512, ETA2_512, DU_512, DV_512>(&[0u8; 1], &[]);
        assert!(matches!(
            result,
            Err(Error::InvalidKeyLength { expected, actual })
                if expected == expected_dk_512 && actual == 1
        ));

        let dk_512 = vec![0u8; expected_dk_512];
        let result = ml_kem_decaps::<K512, ETA1_512, ETA2_512, DU_512, DV_512>(&dk_512, &[0u8; 1]);
        assert!(matches!(
            result,
            Err(Error::InvalidCiphertextLength { expected, actual })
                if expected == expected_ct_512 && actual == 1
        ));

        let expected_dk_1024 = K1024 * 768 + 96;
        let expected_ct_1024 = 32 * (K1024 * DU_1024 + DV_1024);
        let result = ml_kem_decaps::<K1024, ETA1_1024, ETA2_1024, DU_1024, DV_1024>(&[0u8; 1], &[]);
        assert!(matches!(
            result,
            Err(Error::InvalidKeyLength { expected, actual })
                if expected == expected_dk_1024 && actual == 1
        ));

        let dk_1024 = vec![0u8; expected_dk_1024];
        let result =
            ml_kem_decaps::<K1024, ETA1_1024, ETA2_1024, DU_1024, DV_1024>(&dk_1024, &[0u8; 1]);
        assert!(matches!(
            result,
            Err(Error::InvalidCiphertextLength { expected, actual })
                if expected == expected_ct_1024 && actual == 1
        ));
    }

    #[test]
    fn test_ml_kem_decaps_invalid_ek_in_dk() {
        let dk_pke_size = K768 * 384;
        let ek_size = K768 * 384 + 32;
        let dk_size = dk_pke_size + ek_size + 32 + 32;
        let ct_size = 32 * (K768 * DU_768 + DV_768);

        let ct = vec![0u8; ct_size];

        let mut dk = vec![0u8; dk_size];
        dk[dk_pke_size] = 0x01;
        dk[dk_pke_size + 1] = 0x0D;
        let result = ml_kem_decaps::<K768, ETA1_768, ETA2_768, DU_768, DV_768>(&dk, &ct);
        assert!(matches!(result, Err(Error::EncodingError)));

        let mut dk2 = vec![0u8; dk_size];
        dk2[dk_pke_size + 1] = 0x10;
        dk2[dk_pke_size + 2] = 0xD0;
        let result = ml_kem_decaps::<K768, ETA1_768, ETA2_768, DU_768, DV_768>(&dk2, &ct);
        assert!(matches!(result, Err(Error::EncodingError)));
    }
}
