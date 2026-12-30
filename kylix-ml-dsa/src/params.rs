use crate::reduce::Q;

pub mod common {
    use super::*;

    pub const N: usize = 256;

    pub const Q_VAL: i32 = Q;

    pub const Q_BITS: usize = 23;

    pub const D: usize = 13;

    pub const SEED_BYTES: usize = 32;

    pub const CRH_BYTES: usize = 64;
}

#[cfg(feature = "ml-dsa-44")]
pub mod ml_dsa_44 {
    pub use super::common::*;

    pub const K: usize = 4;
    pub const L: usize = 4;
    pub const ETA: usize = 2;
    pub const TAU: usize = 39;
    pub const BETA: i32 = 78;
    pub const GAMMA1: i32 = 1 << 17;
    pub const GAMMA2: i32 = (Q_VAL - 1) / 88;
    pub const OMEGA: usize = 80;

    pub const C_TILDE_BYTES: usize = 32;

    pub const PK_BYTES: usize = 1312;
    pub const SK_BYTES: usize = 2560;
    pub const SIG_BYTES: usize = 2420;

    pub const POLY_T1_PACKED_BYTES: usize = 320;
    pub const POLY_T0_PACKED_BYTES: usize = 416;
    pub const POLY_ETA_PACKED_BYTES: usize = 96;
    pub const POLY_Z_PACKED_BYTES: usize = 576;
}

#[cfg(feature = "ml-dsa-65")]
pub mod ml_dsa_65 {
    pub use super::common::*;

    pub const K: usize = 6;
    pub const L: usize = 5;
    pub const ETA: usize = 4;
    pub const TAU: usize = 49;
    pub const BETA: i32 = 196;
    pub const GAMMA1: i32 = 1 << 19;
    pub const GAMMA2: i32 = (Q_VAL - 1) / 32;
    pub const OMEGA: usize = 55;

    pub const C_TILDE_BYTES: usize = 48;

    pub const PK_BYTES: usize = 1952;
    pub const SK_BYTES: usize = 4032;
    pub const SIG_BYTES: usize = 3309;

    pub const POLY_T1_PACKED_BYTES: usize = 320;
    pub const POLY_T0_PACKED_BYTES: usize = 416;
    pub const POLY_ETA_PACKED_BYTES: usize = 128;
    pub const POLY_Z_PACKED_BYTES: usize = 640;
}

#[cfg(feature = "ml-dsa-87")]
pub mod ml_dsa_87 {
    pub use super::common::*;

    pub const K: usize = 8;
    pub const L: usize = 7;
    pub const ETA: usize = 2;
    pub const TAU: usize = 60;
    pub const BETA: i32 = 120;
    pub const GAMMA1: i32 = 1 << 19;
    pub const GAMMA2: i32 = (Q_VAL - 1) / 32;
    pub const OMEGA: usize = 75;

    pub const C_TILDE_BYTES: usize = 64;

    pub const PK_BYTES: usize = 2592;
    pub const SK_BYTES: usize = 4896;
    pub const SIG_BYTES: usize = 4627;

    pub const POLY_T1_PACKED_BYTES: usize = 320;
    pub const POLY_T0_PACKED_BYTES: usize = 416;
    pub const POLY_ETA_PACKED_BYTES: usize = 96;
    pub const POLY_Z_PACKED_BYTES: usize = 640;
}
