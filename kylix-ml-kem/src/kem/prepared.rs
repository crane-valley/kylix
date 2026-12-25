//! Borrow checked keys and retain only the public matrix (FIPS 203 §3.3).

#[cfg(not(feature = "std"))]
use alloc::vec::Vec;

use super::{check_ciphertext, check_ek, decaps_core, encaps_core, DecapsulationKeyParts, Matrix};
use crate::hash::{hash_h, hash_j};
use crate::matrix::sample_matrix;
use kylix_core::{Error, Result};
use zeroize::Zeroizing;

fn expand<const K: usize>(ek: &[u8]) -> Result<Matrix<K>> {
    let rho = ek.last_chunk::<32>().ok_or(Error::EncodingError)?;
    Ok(sample_matrix(rho, true))
}

pub(crate) struct PreparedEk<'a, const K: usize> {
    ek: &'a [u8],
    matrix: Matrix<K>,
}

impl<'a, const K: usize> PreparedEk<'a, K> {
    pub(crate) fn new(ek: &'a [u8]) -> Result<Self> {
        check_ek::<K>(ek)?;
        Ok(Self {
            ek,
            matrix: expand(ek)?,
        })
    }

    pub(crate) fn encaps_into<
        const ETA1: usize,
        const ETA2: usize,
        const DU: usize,
        const DV: usize,
    >(
        &self,
        m: &[u8; 32],
        shared_secret: &mut [u8; 32],
    ) -> Vec<u8> {
        // FIPS 203 §3.3 explicitly permits retaining A, but does not list H(ek).
        encaps_core::<K, ETA1, ETA2, DU, DV>(
            self.ek,
            Some(&self.matrix),
            &hash_h(self.ek),
            m,
            shared_secret,
        )
    }
}

pub(crate) struct PreparedDk<'a, const K: usize> {
    parts: DecapsulationKeyParts<'a, K>,
    matrix: Matrix<K>,
}

impl<'a, const K: usize> PreparedDk<'a, K> {
    pub(crate) fn new(dk: &'a [u8]) -> Result<Self> {
        let parts = DecapsulationKeyParts::parse(dk)?;
        #[cfg(all(feature = "simd", target_arch = "x86_64"))]
        if let Some((hash, matrix)) = crate::simd::prepare_encaps::<K>(parts.ek) {
            parts.check(&hash)?;
            return Ok(Self { parts, matrix });
        }
        parts.check(&hash_h(parts.ek))?;
        let matrix = expand(parts.ek)?;
        Ok(Self { parts, matrix })
    }

    pub(crate) fn decaps_into<
        const ETA1: usize,
        const ETA2: usize,
        const DU: usize,
        const DV: usize,
    >(
        &self,
        c: &[u8],
        shared_secret: &mut [u8; 32],
    ) -> Result<()> {
        check_ciphertext::<K, DU, DV>(c)?;
        let mut k_bar = Zeroizing::new([0u8; 32]);
        hash_j(self.parts.z, c, &mut *k_bar);
        decaps_core::<K, ETA1, ETA2, DU, DV>(
            &self.parts,
            Some(&self.matrix),
            c,
            &k_bar,
            shared_secret,
        );
        Ok(())
    }
}
