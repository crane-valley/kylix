#![cfg_attr(
    all(
        doctest,
        feature = "keys",
        feature = "ml-kem",
        feature = "ml-dsa",
        feature = "slh-dsa"
    ),
    doc = include_str!("../../README.md")
)]
#![cfg_attr(not(feature = "std"), no_std)]
#![warn(clippy::all)]
#![deny(unsafe_code)]
#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

#[cfg(feature = "keys")]
extern crate alloc;

#[cfg(feature = "keys")]
pub mod keys;

pub use kylix_core::{Error, Result};

pub mod traits {
    pub use kylix_core::{Kem, Signer};
}

// Re-exported item by item: a glob would turn every `pub` item of the algorithm
// crates into supported `kylix-pqc` API, which leaked internals in 0.4.x.
#[cfg(feature = "ml-kem")]
pub mod ml_kem {
    pub use kylix_core::Kem;

    pub use kylix_ml_kem::{ml_kem_1024, ml_kem_512, ml_kem_768};
    pub use kylix_ml_kem::{MlKem1024, MlKem512, MlKem768, Seed};

    #[doc(hidden)]
    pub use kylix_ml_kem::kem;
}

#[cfg(feature = "ml-dsa")]
pub mod ml_dsa {
    pub use kylix_core::Signer;

    pub use kylix_ml_dsa::{ml_dsa_44, ml_dsa_65, ml_dsa_87};
    pub use kylix_ml_dsa::{Error, MlDsa44, MlDsa65, MlDsa87, Result, Seed};

    #[allow(deprecated)]
    pub use kylix_ml_dsa::{dsa44, dsa65, dsa87};

    #[doc(hidden)]
    pub use kylix_ml_dsa::sign;
}

#[cfg(any(feature = "slh-dsa", feature = "slh-dsa-sha2"))]
pub mod slh_dsa {
    pub use kylix_core::Signer;

    pub use kylix_slh_dsa::{Address, AdrsType, Error, HashSuite, Result, SeededHash, WotsHash};

    #[cfg(feature = "slh-dsa")]
    pub use kylix_slh_dsa::{hash_shake, Shake128Hash, Shake192Hash, Shake256Hash};
    #[cfg(feature = "slh-dsa")]
    pub use kylix_slh_dsa::{
        slh_dsa_shake_128f, slh_dsa_shake_128s, slh_dsa_shake_192f, slh_dsa_shake_192s,
        slh_dsa_shake_256f, slh_dsa_shake_256s,
    };
    #[cfg(feature = "slh-dsa")]
    pub use kylix_slh_dsa::{
        SlhDsaShake128f, SlhDsaShake128s, SlhDsaShake192f, SlhDsaShake192s, SlhDsaShake256f,
        SlhDsaShake256s,
    };

    #[cfg(feature = "slh-dsa-sha2")]
    pub use kylix_slh_dsa::{hash_sha2, Sha2_128Hash, Sha2_192Hash, Sha2_256Hash};
    #[cfg(feature = "slh-dsa-sha2")]
    pub use kylix_slh_dsa::{
        slh_dsa_sha2_128f, slh_dsa_sha2_128s, slh_dsa_sha2_192f, slh_dsa_sha2_192s,
        slh_dsa_sha2_256f, slh_dsa_sha2_256s,
    };
    #[cfg(feature = "slh-dsa-sha2")]
    pub use kylix_slh_dsa::{
        SlhDsaSha2_128f, SlhDsaSha2_128s, SlhDsaSha2_192f, SlhDsaSha2_192s, SlhDsaSha2_256f,
        SlhDsaSha2_256s,
    };

    #[doc(hidden)]
    pub use kylix_slh_dsa::sign;
}
