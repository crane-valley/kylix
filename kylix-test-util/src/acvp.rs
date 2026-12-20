//! Shared NIST ACVP vector-loading scaffolding.
//!
//! Official vectors live under `<crate>/tests/acvp/`. Every ACVP test degrades
//! to a skip when a partial source archive omits that directory, unless
//! `KYLIX_REQUIRE_ACVP=1` is set, in which case the missing directory fails the test.

use rand_core::{TryCryptoRng, TryRng};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use std::fs;
use std::path::Path;

/// Path to the ACVP test vectors directory, relative to the crate root.
pub const ACVP_DIR: &str = "tests/acvp";

/// Check if ACVP test vectors are available.
/// Returns false when the source tree does not include the vector fixtures.
pub fn vectors_available() -> bool {
    Path::new(ACVP_DIR).exists()
}

/// Whether missing ACVP vectors must fail instead of skip (`KYLIX_REQUIRE_ACVP=1`).
pub fn vectors_required() -> bool {
    std::env::var_os("KYLIX_REQUIRE_ACVP").is_some_and(|v| v == "1")
}

/// Skip the enclosing test (returning early) if ACVP vectors are not available.
/// Panics instead when [`vectors_required`] is true.
#[macro_export]
macro_rules! skip_if_no_vectors {
    () => {
        if !$crate::acvp::vectors_available() {
            if $crate::acvp::vectors_required() {
                panic!(
                    "ACVP test vectors are missing from {} but KYLIX_REQUIRE_ACVP=1",
                    $crate::acvp::ACVP_DIR
                );
            }
            eprintln!("Skipping ACVP test: test vectors are not present in this source tree");
            return;
        }
    };
}

/// Decode a hex string from an ACVP vector field.
pub fn hex_decode(s: &str) -> Vec<u8> {
    hex::decode(s).expect("Invalid hex string")
}

/// Hands out the given seeds, in order, as RNG output, so the public
/// RNG-taking APIs (keygen, encaps) can be checked against ACVP seeds.
pub struct SeedRng {
    bytes: Vec<u8>,
    pos: usize,
}

impl SeedRng {
    pub fn new(seeds: &[&[u8]]) -> Self {
        Self {
            bytes: seeds.concat(),
            pos: 0,
        }
    }
}

impl TryRng for SeedRng {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        rand_core::utils::next_word_via_fill(self)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        rand_core::utils::next_word_via_fill(self)
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        let end = self.pos + dst.len();
        assert!(
            end <= self.bytes.len(),
            "SeedRng: {} bytes requested, {} left",
            dst.len(),
            self.bytes.len() - self.pos
        );
        dst.copy_from_slice(&self.bytes[self.pos..end]);
        self.pos = end;
        Ok(())
    }
}

impl TryCryptoRng for SeedRng {}

/// Load and deserialize an ACVP prompt or expected-results JSON file.
pub fn load_json<T: DeserializeOwned>(path: &str) -> T {
    let content = fs::read_to_string(path).expect("Failed to read ACVP prompt file");
    serde_json::from_str(&content).expect("Failed to parse ACVP prompt JSON")
}

/// Envelope of an ACVP prompt or expected-results file: a list of test groups.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AcvpFile<G> {
    pub test_groups: Vec<G>,
}

/// Test group in an expected-results file (no `parameterSet`).
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExpectedGroup<T> {
    pub tg_id: u32,
    pub tests: Vec<T>,
}

/// KeyGen expected result, shared by ML-DSA and SLH-DSA.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyGenExpected {
    pub tc_id: u32,
    pub pk: String,
    pub sk: String,
}

/// SigVer prompt test case (internal interface with message).
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SigVerInternalPrompt {
    pub tc_id: u32,
    pub pk: String,
    pub message: String,
    pub signature: String,
}

/// SigVer expected result.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SigVerExpected {
    pub tc_id: u32,
    pub test_passed: bool,
}
