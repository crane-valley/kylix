macro_rules! dispatch_kem {
    ($algorithm:expr, $kem:ident) => {{
        use ::kylix_pqc::keys::Algorithm;
        match $algorithm {
            Algorithm::MlKem512 => $kem!(ml_kem_512, MlKem512),
            Algorithm::MlKem768 => $kem!(ml_kem_768, MlKem768),
            Algorithm::MlKem1024 => $kem!(ml_kem_1024, MlKem1024),
            other => ::anyhow::bail!("Algorithm {} is not a key encapsulation algorithm", other),
        }
    }};
}

macro_rules! dispatch_signature {
    ($algorithm:expr, $ml:ident, $slh:ident) => {{
        use ::kylix_pqc::keys::Algorithm;
        match $algorithm {
            Algorithm::MlDsa44 => $ml!(ml_dsa_44, MlDsa44),
            Algorithm::MlDsa65 => $ml!(ml_dsa_65, MlDsa65),
            Algorithm::MlDsa87 => $ml!(ml_dsa_87, MlDsa87),
            Algorithm::SlhDsaShake128s => $slh!(slh_dsa_shake_128s, SlhDsaShake128s),
            Algorithm::SlhDsaShake128f => $slh!(slh_dsa_shake_128f, SlhDsaShake128f),
            Algorithm::SlhDsaShake192s => $slh!(slh_dsa_shake_192s, SlhDsaShake192s),
            Algorithm::SlhDsaShake192f => $slh!(slh_dsa_shake_192f, SlhDsaShake192f),
            Algorithm::SlhDsaShake256s => $slh!(slh_dsa_shake_256s, SlhDsaShake256s),
            Algorithm::SlhDsaShake256f => $slh!(slh_dsa_shake_256f, SlhDsaShake256f),
            other => ::anyhow::bail!("Algorithm {} is not a supported signature algorithm", other),
        }
    }};
}
