use crate::params::ml_kem_1024::*;

crate::types::define_ml_kem_variant! {
    variant_doc: {},
    variant_name: MlKem1024,
    dk_size: 3168,
    ek_size: 1568,
    ct_size: 1568,
    ss_size: 32
}
