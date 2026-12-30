#![cfg(all(
    feature = "slh-dsa-shake-128s",
    feature = "slh-dsa-shake-128f",
    feature = "slh-dsa-shake-192s",
    feature = "slh-dsa-shake-192f",
    feature = "slh-dsa-shake-256s",
    feature = "slh-dsa-shake-256f",
    feature = "slh-dsa-sha2-128s",
    feature = "slh-dsa-sha2-128f",
    feature = "slh-dsa-sha2-192s",
    feature = "slh-dsa-sha2-192f",
    feature = "slh-dsa-sha2-256s",
    feature = "slh-dsa-sha2-256f"
))]

use shake::digest::{ExtendableOutput, Update, XofReader};
use shake::Shake256;

// The digests come from this crate, so they detect changes, not conformance errors.
const MESSAGE: &[u8] = b"kylix-fixture-v1";

fn digest_hex(signature: &[u8]) -> String {
    let mut xof = Shake256::default();
    xof.update(signature);
    let mut out = [0u8; 32];
    xof.finalize_xof().read(&mut out);
    hex::encode(out)
}

macro_rules! fixture {
    ($mod_name:ident, $hash:ty, $params:ident, $expected:literal) => {
        mod $mod_name {
            use super::{digest_hex, MESSAGE};
            use kylix_slh_dsa::params::$params::*;
            use kylix_slh_dsa::sign::{slh_keygen_internal, slh_sign};

            #[test]
            fn deterministic_signature_digest() {
                let sk_seed = [0x01u8; N];
                let sk_prf = [0x02u8; N];
                let pk_seed = [0x03u8; N];
                let opt_rand = [0x04u8; N];

                let (sk, _pk) =
                    slh_keygen_internal::<$hash, N, WOTS_LEN, H_PRIME, D>(sk_seed, sk_prf, pk_seed);

                let signature = slh_sign::<
                    $hash,
                    N,
                    WOTS_LEN,
                    WOTS_LEN1,
                    H_PRIME,
                    D,
                    K,
                    A,
                    MD_BYTES,
                >(&sk, MESSAGE, Some(&opt_rand));

                assert_eq!(signature.len(), SIG_BYTES, "unexpected signature length");
                assert_eq!(
                    digest_hex(&signature),
                    $expected,
                    "signature bytes changed for {}",
                    stringify!($mod_name)
                );
            }
        }
    };
}

fixture!(
    shake_128s,
    kylix_slh_dsa::Shake128Hash,
    slh_dsa_shake_128s,
    "cab906e46127c682618ee7063aabca8e2b33bd6160815d2a79b4b9d469568cba"
);
fixture!(
    shake_128f,
    kylix_slh_dsa::Shake128Hash,
    slh_dsa_shake_128f,
    "01fbaa2b8a01248d400d3473fa2b4988f5a89ad71d67e107351703f30ba4b6e2"
);
fixture!(
    shake_192s,
    kylix_slh_dsa::Shake192Hash,
    slh_dsa_shake_192s,
    "1782386afb2b4aa2f7c55db086c4b28af82cdedb3fc455f3f5a114e992b41cc3"
);
fixture!(
    shake_192f,
    kylix_slh_dsa::Shake192Hash,
    slh_dsa_shake_192f,
    "c62f6bd5009505a20d4a45bda1e5ee0cf6dab501275369c57dd0d04d0094b0f0"
);
fixture!(
    shake_256s,
    kylix_slh_dsa::Shake256Hash,
    slh_dsa_shake_256s,
    "1b7b5b619dc2c8a954ad8d19887effa0b64db4dc49dfa09b5abc4395be34e32c"
);
fixture!(
    shake_256f,
    kylix_slh_dsa::Shake256Hash,
    slh_dsa_shake_256f,
    "a99b87f2cca3df2bdc081f09b445a685faf59f81d36f51b873c9102235b3b4a0"
);
fixture!(
    sha2_128s,
    kylix_slh_dsa::Sha2_128Hash,
    slh_dsa_sha2_128s,
    "dcab09a2f2ac001440723231ffbdcd6274cf5a5d6605927f57b423ff96875973"
);
fixture!(
    sha2_128f,
    kylix_slh_dsa::Sha2_128Hash,
    slh_dsa_sha2_128f,
    "3f924a7bed71d4263077c1f1e93783851785cbd59cfb8c71e76531e82f55a4b8"
);
fixture!(
    sha2_192s,
    kylix_slh_dsa::Sha2_192Hash,
    slh_dsa_sha2_192s,
    "2c451462560af281c484b56f0970091c8791fada07c3bc8adbc72549b629c3f4"
);
fixture!(
    sha2_192f,
    kylix_slh_dsa::Sha2_192Hash,
    slh_dsa_sha2_192f,
    "73b98cd085634eec1f61a97431f657bf8eb31b756463d2971b7b54c96120c2b9"
);
fixture!(
    sha2_256s,
    kylix_slh_dsa::Sha2_256Hash,
    slh_dsa_sha2_256s,
    "c1915ce3c3ff9b5b5eaaa723df6b44f2cdff4f5de3d9fc2d6c70b8a4d85e7b43"
);
fixture!(
    sha2_256f,
    kylix_slh_dsa::Sha2_256Hash,
    slh_dsa_sha2_256f,
    "7a57b6b11c056835bbc978a2fdbf9ae3b62db2af9cdad3de8ed68a6e09a61208"
);
