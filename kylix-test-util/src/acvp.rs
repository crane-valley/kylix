use rand_core::{TryCryptoRng, TryRng};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use std::fs;
use std::path::Path;

pub const ACVP_DIR: &str = "tests/acvp";

pub fn vectors_available() -> bool {
    Path::new(ACVP_DIR).exists()
}

pub fn vectors_required() -> bool {
    std::env::var_os("KYLIX_REQUIRE_ACVP").is_some_and(|v| v == "1")
}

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

pub fn hex_decode(s: &str) -> Vec<u8> {
    hex::decode(s).expect("Invalid hex string")
}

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

pub fn load_json<T: DeserializeOwned>(path: &str) -> T {
    let content = fs::read_to_string(path).expect("Failed to read ACVP prompt file");
    serde_json::from_str(&content).expect("Failed to parse ACVP prompt JSON")
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AcvpFile<G> {
    pub test_groups: Vec<G>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExpectedGroup<T> {
    pub tg_id: u32,
    pub tests: Vec<T>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyGenExpected {
    pub tc_id: u32,
    pub pk: String,
    pub sk: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SigVerInternalPrompt {
    pub tc_id: u32,
    pub pk: String,
    pub message: String,
    pub signature: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SigVerExpected {
    pub tc_id: u32,
    pub test_passed: bool,
}
