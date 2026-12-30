use crate::params::ml_kem_512::*;

crate::types::define_ml_kem_variant! {
    variant_doc: {},
    variant_name: MlKem512,
    dk_size: 1632,
    ek_size: 800,
    ct_size: 768,
    ss_size: 32
}
