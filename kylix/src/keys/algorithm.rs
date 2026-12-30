use core::fmt;

use super::backend::Backend;
use super::Error;

/// Algorithm family of a parameter set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Family {
    /// ML-KEM (FIPS 203).
    MlKem,
    /// ML-DSA (FIPS 204).
    MlDsa,
    /// SLH-DSA (FIPS 205).
    SlhDsa,
}

macro_rules! algorithms {
    ($(
        $variant:ident = $name:literal, $family:ident, $module:ident::$marker:ident, $feature:literal,
        oid: $set:literal . $number:literal, public: $public:literal, private: $private:literal;
    )*) => {
        /// A parameter set that a key names through its object identifier.
        ///
        /// Every set is listed whichever cargo features are enabled, so a key of a
        /// disabled family gives [`Error::UnsupportedAlgorithm`] with its name.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        #[non_exhaustive]
        pub enum Algorithm {
            $(#[doc = $name] $variant,)*
        }

        impl Algorithm {
            /// Every parameter set.
            pub const ALL: &'static [Self] = &[$(Self::$variant),*];

            /// FIPS name, such as `SLH-DSA-SHAKE-128f`.
            pub const fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $name,)* }
            }

            /// Algorithm family.
            pub const fn family(self) -> Family {
                match self { $(Self::$variant => Family::$family,)* }
            }

            /// Object identifier in dotted form.
            pub const fn oid(self) -> &'static str {
                match self {
                    $(Self::$variant => concat!("2.16.840.1.101.3.4.", $set, ".", $number),)*
                }
            }

            pub(super) const fn oid_der(self) -> [u8; 9] {
                let (set, number) = match self { $(Self::$variant => ($set, $number),)* };
                [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, set, number]
            }

            /// Public key size in bytes.
            pub const fn public_key_size(self) -> usize {
                match self { $(Self::$variant => $public,)* }
            }

            /// Private key size in bytes, in expanded form for ML-KEM and ML-DSA.
            pub const fn private_key_size(self) -> usize {
                match self { $(Self::$variant => $private,)* }
            }

            pub(super) fn backend(self) -> Result<&'static dyn Backend, Error> {
                match self {
                    $(
                        #[cfg(feature = $feature)]
                        Self::$variant => Ok(&crate::$module::$marker),
                    )*
                    #[allow(unreachable_patterns)]
                    _ => Err(Error::UnsupportedAlgorithm(self)),
                }
            }
        }
    };
}

algorithms! {
    MlKem512 = "ML-KEM-512", MlKem, ml_kem::MlKem512, "ml-kem",
        oid: 4 . 1, public: 800, private: 1632;
    MlKem768 = "ML-KEM-768", MlKem, ml_kem::MlKem768, "ml-kem",
        oid: 4 . 2, public: 1184, private: 2400;
    MlKem1024 = "ML-KEM-1024", MlKem, ml_kem::MlKem1024, "ml-kem",
        oid: 4 . 3, public: 1568, private: 3168;
    MlDsa44 = "ML-DSA-44", MlDsa, ml_dsa::MlDsa44, "ml-dsa",
        oid: 3 . 17, public: 1312, private: 2560;
    MlDsa65 = "ML-DSA-65", MlDsa, ml_dsa::MlDsa65, "ml-dsa",
        oid: 3 . 18, public: 1952, private: 4032;
    MlDsa87 = "ML-DSA-87", MlDsa, ml_dsa::MlDsa87, "ml-dsa",
        oid: 3 . 19, public: 2592, private: 4896;
    SlhDsaSha2_128s = "SLH-DSA-SHA2-128s", SlhDsa, slh_dsa::SlhDsaSha2_128s, "slh-dsa-sha2",
        oid: 3 . 20, public: 32, private: 64;
    SlhDsaSha2_128f = "SLH-DSA-SHA2-128f", SlhDsa, slh_dsa::SlhDsaSha2_128f, "slh-dsa-sha2",
        oid: 3 . 21, public: 32, private: 64;
    SlhDsaSha2_192s = "SLH-DSA-SHA2-192s", SlhDsa, slh_dsa::SlhDsaSha2_192s, "slh-dsa-sha2",
        oid: 3 . 22, public: 48, private: 96;
    SlhDsaSha2_192f = "SLH-DSA-SHA2-192f", SlhDsa, slh_dsa::SlhDsaSha2_192f, "slh-dsa-sha2",
        oid: 3 . 23, public: 48, private: 96;
    SlhDsaSha2_256s = "SLH-DSA-SHA2-256s", SlhDsa, slh_dsa::SlhDsaSha2_256s, "slh-dsa-sha2",
        oid: 3 . 24, public: 64, private: 128;
    SlhDsaSha2_256f = "SLH-DSA-SHA2-256f", SlhDsa, slh_dsa::SlhDsaSha2_256f, "slh-dsa-sha2",
        oid: 3 . 25, public: 64, private: 128;
    SlhDsaShake128s = "SLH-DSA-SHAKE-128s", SlhDsa, slh_dsa::SlhDsaShake128s, "slh-dsa",
        oid: 3 . 26, public: 32, private: 64;
    SlhDsaShake128f = "SLH-DSA-SHAKE-128f", SlhDsa, slh_dsa::SlhDsaShake128f, "slh-dsa",
        oid: 3 . 27, public: 32, private: 64;
    SlhDsaShake192s = "SLH-DSA-SHAKE-192s", SlhDsa, slh_dsa::SlhDsaShake192s, "slh-dsa",
        oid: 3 . 28, public: 48, private: 96;
    SlhDsaShake192f = "SLH-DSA-SHAKE-192f", SlhDsa, slh_dsa::SlhDsaShake192f, "slh-dsa",
        oid: 3 . 29, public: 48, private: 96;
    SlhDsaShake256s = "SLH-DSA-SHAKE-256s", SlhDsa, slh_dsa::SlhDsaShake256s, "slh-dsa",
        oid: 3 . 30, public: 64, private: 128;
    SlhDsaShake256f = "SLH-DSA-SHAKE-256f", SlhDsa, slh_dsa::SlhDsaShake256f, "slh-dsa",
        oid: 3 . 31, public: 64, private: 128;
}

impl Algorithm {
    /// Seed size in bytes, or `None` for SLH-DSA, whose keys have no seed form.
    pub const fn seed_size(self) -> Option<usize> {
        match self.family() {
            Family::MlKem => Some(64),
            Family::MlDsa => Some(32),
            Family::SlhDsa => None,
        }
    }

    pub(super) fn from_oid(oid: &[u8]) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|algorithm| algorithm.oid_der() == oid)
    }
}

impl fmt::Display for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.as_str())
    }
}
