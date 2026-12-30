use crate::params::ml_dsa_65::*;

crate::types::define_ml_dsa_variant! {
    marker_doc: {},
    variant_name: MlDsa65,
    verify_expanded_doc: {},
    sk_size: 4032,
    pk_size: 1952,
    sig_size: 3309,
    message: b"Hello, ML-DSA-65!"
}
