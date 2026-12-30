macro_rules! kem_keygen {
    ($algo:ty) => {{
        let (dk, ek) = <$algo>::keygen(&mut ::rand::rng())
            .map_err(|e| ::anyhow::anyhow!("Key generation failed: {:?}", e))?;
        (
            ek.as_bytes().to_vec(),
            ::zeroize::Zeroizing::new(dk.as_bytes().to_vec()),
        )
    }};
}

macro_rules! dsa_keygen {
    ($algo:ty) => {{
        let (sk, pk) = <$algo>::keygen(&mut ::rand::rng())
            .map_err(|e| ::anyhow::anyhow!("Key generation failed: {:?}", e))?;
        (
            pk.as_bytes().to_vec(),
            ::zeroize::Zeroizing::new(sk.as_bytes().to_vec()),
        )
    }};
}

macro_rules! kem_encaps {
    ($crate_:ident :: $submod:ident, $algo:ty, $pk_bytes:expr) => {{
        let ek = $crate_::$submod::EncapsulationKey::from_bytes(&$pk_bytes)
            .map_err(|e| ::anyhow::anyhow!("Invalid public key: {:?}", e))?;
        let (ct, ss) = <$algo>::encaps(&ek, &mut ::rand::rng())
            .map_err(|e| ::anyhow::anyhow!("Encapsulation failed: {:?}", e))?;
        (ct.as_bytes().to_vec(), ss.as_ref().to_vec())
    }};
}

macro_rules! kem_decaps {
    ($crate_:ident :: $submod:ident, $algo:ty, $sk_bytes:expr, $ct_bytes:expr) => {{
        let dk = $crate_::$submod::DecapsulationKey::from_bytes(&$sk_bytes)
            .map_err(|e| ::anyhow::anyhow!("Invalid secret key: {:?}", e))?;
        let ct = $crate_::$submod::Ciphertext::from_bytes(&$ct_bytes)
            .map_err(|e| ::anyhow::anyhow!("Invalid ciphertext: {:?}", e))?;
        let ss = <$algo>::decaps(&dk, &ct)
            .map_err(|e| ::anyhow::anyhow!("Decapsulation failed: {:?}", e))?;
        ss.as_ref().to_vec()
    }};
}

macro_rules! dispatch_signature {
    ($algorithm:expr, $ml:ident, $slh:ident) => {{
        use $crate::cli::Algorithm;
        match $algorithm {
            Algorithm::MlDsa44 => $ml!(ml_dsa_44),
            Algorithm::MlDsa65 => $ml!(ml_dsa_65),
            Algorithm::MlDsa87 => $ml!(ml_dsa_87),
            Algorithm::SlhDsaShake128s => $slh!(slh_dsa_shake_128s, SlhDsaShake128s),
            Algorithm::SlhDsaShake128f => $slh!(slh_dsa_shake_128f, SlhDsaShake128f),
            Algorithm::SlhDsaShake192s => $slh!(slh_dsa_shake_192s, SlhDsaShake192s),
            Algorithm::SlhDsaShake192f => $slh!(slh_dsa_shake_192f, SlhDsaShake192f),
            Algorithm::SlhDsaShake256s => $slh!(slh_dsa_shake_256s, SlhDsaShake256s),
            Algorithm::SlhDsaShake256f => $slh!(slh_dsa_shake_256f, SlhDsaShake256f),
            other @ (Algorithm::MlKem512 | Algorithm::MlKem768 | Algorithm::MlKem1024) => {
                ::anyhow::bail!("Algorithm {} is not a signature algorithm", other)
            }
        }
    }};
}
