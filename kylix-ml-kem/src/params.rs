pub mod common {
    pub const N: usize = 256;

    pub const Q: u16 = 3329;

    #[allow(dead_code)]
    pub const SHARED_SECRET_SIZE: usize = 32;

    #[allow(dead_code)]
    pub const SEED_SIZE: usize = 32;
}

#[cfg(feature = "ml-kem-512")]
pub mod ml_kem_512 {

    pub const K: usize = 2;

    pub const DU: usize = 10;

    pub const DV: usize = 4;

    pub const ETA1: usize = 3;

    pub const ETA2: usize = 2;

    pub const ENCAPSULATION_KEY_SIZE: usize = 800;

    pub const DECAPSULATION_KEY_SIZE: usize = 1632;

    pub const CIPHERTEXT_SIZE: usize = 768;

    #[allow(dead_code)]
    pub const SHARED_SECRET_SIZE: usize = super::common::SHARED_SECRET_SIZE;
}

#[cfg(feature = "ml-kem-768")]
pub mod ml_kem_768 {

    pub const K: usize = 3;

    pub const DU: usize = 10;

    pub const DV: usize = 4;

    pub const ETA1: usize = 2;

    pub const ETA2: usize = 2;

    pub const ENCAPSULATION_KEY_SIZE: usize = 1184;

    pub const DECAPSULATION_KEY_SIZE: usize = 2400;

    pub const CIPHERTEXT_SIZE: usize = 1088;

    #[allow(dead_code)]
    pub const SHARED_SECRET_SIZE: usize = super::common::SHARED_SECRET_SIZE;
}

#[cfg(feature = "ml-kem-1024")]
pub mod ml_kem_1024 {

    pub const K: usize = 4;

    pub const DU: usize = 11;

    pub const DV: usize = 5;

    pub const ETA1: usize = 2;

    pub const ETA2: usize = 2;

    pub const ENCAPSULATION_KEY_SIZE: usize = 1568;

    pub const DECAPSULATION_KEY_SIZE: usize = 3168;

    pub const CIPHERTEXT_SIZE: usize = 1568;

    #[allow(dead_code)]
    pub const SHARED_SECRET_SIZE: usize = super::common::SHARED_SECRET_SIZE;
}
