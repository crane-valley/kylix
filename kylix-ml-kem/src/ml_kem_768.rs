use crate::params::ml_kem_768::*;

crate::types::define_ml_kem_variant! {
    variant_doc: {},
    variant_name: MlKem768,
    dk_size: 2400,
    ek_size: 1184,
    ct_size: 1088,
    ss_size: 32
}
