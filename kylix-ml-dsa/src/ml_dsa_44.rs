use crate::params::ml_dsa_44::*;

crate::types::define_ml_dsa_variant! {
    marker_doc: {},
    variant_name: MlDsa44,
    verify_expanded_doc: {},
    sk_size: 2560,
    pk_size: 1312,
    sig_size: 2420,
    message: b"Hello, ML-DSA-44!"
}
