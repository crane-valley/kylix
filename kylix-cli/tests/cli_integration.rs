//! Integration tests for the Kylix CLI.
//!
//! These tests exercise the CLI binary end-to-end, verifying that:
//! - Commands execute successfully
//! - Key generation produces valid keys
//! - Encapsulation/decapsulation roundtrip works
//! - Signing/verification roundtrip works
//! - Error handling is correct

use assert_cmd::Command;
use predicates::prelude::*;
use std::fs;
use tempfile::TempDir;

/// Get a command for the kylix binary
fn kylix() -> Command {
    #[allow(deprecated)]
    Command::cargo_bin("kylix").unwrap()
}

mod info_command {
    use super::*;

    #[test]
    fn test_info_displays_algorithms() {
        kylix()
            .arg("info")
            .assert()
            .success()
            .stdout(predicate::str::contains("ML-KEM"))
            .stdout(predicate::str::contains("ML-DSA"))
            .stdout(predicate::str::contains("ml-kem-512"))
            .stdout(predicate::str::contains("ml-kem-768"))
            .stdout(predicate::str::contains("ml-kem-1024"))
            .stdout(predicate::str::contains("ml-dsa-44"))
            .stdout(predicate::str::contains("ml-dsa-65"))
            .stdout(predicate::str::contains("ml-dsa-87"));
    }
}

mod keygen_command {
    use super::*;

    #[test]
    fn test_keygen_ml_kem_768_hex() {
        let tmp = TempDir::new().unwrap();
        let output = tmp.path().join("test_key");

        kylix()
            .args(["keygen", "-a", "ml-kem-768", "-o"])
            .arg(output.to_str().unwrap())
            .arg("-f")
            .arg("hex")
            .assert()
            .success()
            .stdout(predicate::str::contains("Public key written to"))
            .stdout(predicate::str::contains("Secret key written to"));

        // Verify files were created
        let pub_path = tmp.path().join("test_key.pub");
        let sec_path = tmp.path().join("test_key.sec");
        assert!(pub_path.exists(), "Public key file should exist");
        assert!(sec_path.exists(), "Secret key file should exist");

        // Verify hex format (all characters are hex digits)
        let pub_content = fs::read_to_string(&pub_path).unwrap();
        assert!(
            pub_content.trim().chars().all(|c| c.is_ascii_hexdigit()),
            "Public key should be hex encoded"
        );
    }

    #[test]
    fn test_keygen_ml_kem_512_base64() {
        let tmp = TempDir::new().unwrap();
        let output = tmp.path().join("test_key");

        kylix()
            .args(["keygen", "-a", "ml-kem-512", "-o"])
            .arg(output.to_str().unwrap())
            .arg("-f")
            .arg("base64")
            .assert()
            .success();

        let pub_path = tmp.path().join("test_key.pub");
        let pub_content = fs::read_to_string(&pub_path).unwrap();

        // Base64 characters
        assert!(
            pub_content
                .trim()
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '='),
            "Public key should be base64 encoded"
        );
    }

    #[test]
    fn test_keygen_ml_kem_1024_pem() {
        let tmp = TempDir::new().unwrap();
        let output = tmp.path().join("test_key");

        kylix()
            .args(["keygen", "-a", "ml-kem-1024", "-o"])
            .arg(output.to_str().unwrap())
            .arg("-f")
            .arg("pem")
            .assert()
            .success();

        let pub_path = tmp.path().join("test_key.pub");
        let pub_content = fs::read_to_string(&pub_path).unwrap();

        assert!(
            pub_content.starts_with("-----BEGIN ML-KEM PUBLIC KEY-----"),
            "PEM should have correct header"
        );
        assert!(
            pub_content.contains("-----END ML-KEM PUBLIC KEY-----"),
            "PEM should have correct footer"
        );
    }

    #[test]
    fn test_keygen_ml_dsa_65() {
        let tmp = TempDir::new().unwrap();
        let output = tmp.path().join("dsa_key");

        kylix()
            .args(["keygen", "-a", "ml-dsa-65", "-o"])
            .arg(output.to_str().unwrap())
            .assert()
            .success();

        let pub_path = tmp.path().join("dsa_key.pub");
        let sec_path = tmp.path().join("dsa_key.sec");
        assert!(pub_path.exists(), "Public key file should exist");
        assert!(sec_path.exists(), "Secret key file should exist");
    }

    #[test]
    fn test_keygen_all_algorithms() {
        let algorithms = [
            "ml-kem-512",
            "ml-kem-768",
            "ml-kem-1024",
            "ml-dsa-44",
            "ml-dsa-65",
            "ml-dsa-87",
            "slh-dsa-shake-128s",
            "slh-dsa-shake-128f",
            "slh-dsa-shake-192s",
            "slh-dsa-shake-192f",
            "slh-dsa-shake-256s",
            "slh-dsa-shake-256f",
        ];

        for algo in algorithms {
            let tmp = TempDir::new().unwrap();
            let output = tmp.path().join("key");

            kylix()
                .args(["keygen", "-a", algo, "-o"])
                .arg(output.to_str().unwrap())
                .assert()
                .success();
        }
    }
}

mod encaps_decaps_roundtrip {
    use super::*;

    #[test]
    fn test_ml_kem_768_roundtrip() {
        let tmp = TempDir::new().unwrap();
        let key_path = tmp.path().join("key");
        let ct_path = tmp.path().join("ciphertext");

        // Generate keys
        kylix()
            .args(["keygen", "-a", "ml-kem-768", "-o"])
            .arg(key_path.to_str().unwrap())
            .assert()
            .success();

        // Encapsulate
        kylix()
            .args(["encaps", "--pub"])
            .arg(tmp.path().join("key.pub").to_str().unwrap())
            .arg("-o")
            .arg(ct_path.to_str().unwrap())
            .arg("--secret-file")
            .arg(tmp.path().join("ss_encaps"))
            .assert()
            .success();

        let ss_encaps = fs::read_to_string(tmp.path().join("ss_encaps")).unwrap();

        // Decapsulate
        kylix()
            .args(["decaps", "--key"])
            .arg(tmp.path().join("key.sec").to_str().unwrap())
            .arg("-i")
            .arg(ct_path.to_str().unwrap())
            .arg("--secret-file")
            .arg(tmp.path().join("ss_decaps"))
            .assert()
            .success();

        let ss_decaps = fs::read_to_string(tmp.path().join("ss_decaps")).unwrap();

        // Both shared secrets should match
        assert_eq!(
            ss_encaps.trim(),
            ss_decaps.trim(),
            "Encapsulated and decapsulated shared secrets should match"
        );
    }

    #[test]
    fn test_ml_kem_512_roundtrip() {
        let tmp = TempDir::new().unwrap();
        let key_path = tmp.path().join("key");
        let ct_path = tmp.path().join("ciphertext");

        kylix()
            .args(["keygen", "-a", "ml-kem-512", "-o"])
            .arg(key_path.to_str().unwrap())
            .assert()
            .success();

        kylix()
            .args(["encaps", "--pub"])
            .arg(tmp.path().join("key.pub").to_str().unwrap())
            .arg("-o")
            .arg(ct_path.to_str().unwrap())
            .arg("--secret-file")
            .arg(tmp.path().join("ss_encaps"))
            .assert()
            .success();

        let ss_encaps = fs::read_to_string(tmp.path().join("ss_encaps")).unwrap();

        kylix()
            .args(["decaps", "--key"])
            .arg(tmp.path().join("key.sec").to_str().unwrap())
            .arg("-i")
            .arg(ct_path.to_str().unwrap())
            .arg("--secret-file")
            .arg(tmp.path().join("ss_decaps"))
            .assert()
            .success();

        let ss_decaps = fs::read_to_string(tmp.path().join("ss_decaps")).unwrap();
        assert_eq!(
            ss_encaps.trim(),
            ss_decaps.trim(),
            "Encapsulated and decapsulated shared secrets should match"
        );
    }

    /// Helper function to test ML-KEM roundtrip for any variant
    fn test_ml_kem_roundtrip(algo: &str) {
        let tmp = TempDir::new().unwrap();
        let key_path = tmp.path().join("key");
        let ct_path = tmp.path().join("ciphertext");

        // Generate keys
        kylix()
            .args(["keygen", "-a", algo, "-o"])
            .arg(key_path.to_str().unwrap())
            .assert()
            .success();

        // Encapsulate
        kylix()
            .args(["encaps", "--pub"])
            .arg(tmp.path().join("key.pub").to_str().unwrap())
            .arg("-o")
            .arg(ct_path.to_str().unwrap())
            .arg("--secret-file")
            .arg(tmp.path().join("ss_encaps"))
            .assert()
            .success();

        let ss_encaps = fs::read_to_string(tmp.path().join("ss_encaps")).unwrap();

        // Decapsulate
        kylix()
            .args(["decaps", "--key"])
            .arg(tmp.path().join("key.sec").to_str().unwrap())
            .arg("-i")
            .arg(ct_path.to_str().unwrap())
            .arg("--secret-file")
            .arg(tmp.path().join("ss_decaps"))
            .assert()
            .success();

        let ss_decaps = fs::read_to_string(tmp.path().join("ss_decaps")).unwrap();
        assert_eq!(
            ss_encaps.trim(),
            ss_decaps.trim(),
            "Encapsulated and decapsulated shared secrets should match for {}",
            algo
        );
    }

    #[test]
    fn test_ml_kem_1024_roundtrip() {
        test_ml_kem_roundtrip("ml-kem-1024");
    }
}

mod sign_verify_roundtrip {
    use super::*;
    use kylix_pqc::ml_dsa::{MlDsa44, MlDsa65, Signer};

    /// Helper function to test ML-DSA roundtrip for any variant
    fn test_ml_dsa_roundtrip(algo: &str, message: &[u8]) {
        let tmp = TempDir::new().unwrap();
        let key_path = tmp.path().join("key");
        let msg_path = tmp.path().join("message.txt");
        let sig_path = tmp.path().join("signature");

        // Create test message
        fs::write(&msg_path, message).unwrap();
        let message_size = format!("Message size: {} bytes", message.len());

        // Generate keys
        kylix()
            .args(["keygen", "-a", algo, "-o"])
            .arg(key_path.to_str().unwrap())
            .assert()
            .success();

        // Sign
        kylix()
            .args(["--verbose", "sign", "--key"])
            .arg(tmp.path().join("key.sec").to_str().unwrap())
            .arg("-i")
            .arg(msg_path.to_str().unwrap())
            .arg("-o")
            .arg(sig_path.to_str().unwrap())
            .assert()
            .success()
            .stderr(predicate::str::contains(message_size.clone()))
            .stdout(predicate::str::contains("Signature written to"));

        // Verify
        kylix()
            .args(["--verbose", "verify", "--pub"])
            .arg(tmp.path().join("key.pub").to_str().unwrap())
            .arg("-i")
            .arg(msg_path.to_str().unwrap())
            .arg("-s")
            .arg(sig_path.to_str().unwrap())
            .assert()
            .success()
            .stderr(predicate::str::contains(message_size))
            .stdout(predicate::str::contains("Signature is valid"));
    }

    #[test]
    fn test_ml_dsa_65_roundtrip() {
        test_ml_dsa_roundtrip("ml-dsa-65", b"Hello, post-quantum world!");
    }

    #[test]
    fn test_ml_dsa_44_roundtrip() {
        test_ml_dsa_roundtrip("ml-dsa-44", b"Test message for ML-DSA-44");
    }

    #[test]
    fn test_ml_dsa_87_roundtrip() {
        test_ml_dsa_roundtrip("ml-dsa-87", b"Test message for ML-DSA-87");
    }

    #[test]
    fn ml_dsa_streams_empty_and_multi_chunk_messages() {
        test_ml_dsa_roundtrip("ml-dsa-44", &[]);
        let message: Vec<u8> = (0..2 * 65536 + 1).map(|i| (i % 251) as u8).collect();
        test_ml_dsa_roundtrip("ml-dsa-65", &message);
        test_ml_dsa_roundtrip("ml-dsa-87", &message[..65536]);
    }

    #[test]
    fn ml_dsa_checks_every_chunk_against_a_one_shot_signature() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path();
        let (sk, pk) = MlDsa65::keygen(&mut rand::rng()).unwrap();
        let mut message = vec![0x5a; 2 * 65536 + 1];
        let signature = MlDsa65::sign(&sk, &message).unwrap();
        fs::write(dir.join("key.pub"), hex::encode(pk.as_bytes())).unwrap();
        fs::write(dir.join("sig"), hex::encode(signature.as_bytes())).unwrap();
        let verify = |bytes: &[u8]| {
            fs::write(dir.join("message"), bytes).unwrap();
            kylix()
                .args(["verify", "--pub"])
                .arg(dir.join("key.pub"))
                .arg("-s")
                .arg(dir.join("sig"))
                .arg("-i")
                .arg(dir.join("message"))
                .assert()
        };
        verify(&message).success();
        for offset in [0, 65536, 2 * 65536] {
            message[offset] ^= 1;
            verify(&message)
                .failure()
                .stderr(predicate::str::contains("Signature verification failed."));
            message[offset] ^= 1;
        }
    }

    #[test]
    fn signing_read_error_preserves_existing_output() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path();
        kylix()
            .args(["keygen", "-a", "ml-dsa-65", "-o"])
            .arg(dir.join("key"))
            .assert()
            .success();
        let sig = dir.join("sig");
        fs::write(&sig, b"keep this output").unwrap();
        kylix()
            .args(["sign", "--key"])
            .arg(dir.join("key.sec"))
            .arg("-i")
            .arg(dir)
            .arg("-o")
            .arg(&sig)
            .assert()
            .failure()
            .stderr(predicate::str::contains("Failed to read input file"));
        assert_eq!(fs::read(&sig).unwrap(), b"keep this output");
    }

    #[test]
    fn malformed_ml_dsa_signature_is_rejected_before_opening_the_message() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path();
        kylix()
            .args(["keygen", "-a", "ml-dsa-44", "-o"])
            .arg(dir.join("key"))
            .assert()
            .success();
        let mut signature = vec![0; MlDsa44::SIGNATURE_SIZE];
        *signature.last_mut().unwrap() = 255;
        fs::write(dir.join("sig"), hex::encode(signature)).unwrap();
        kylix()
            .args(["--verbose", "verify", "--pub"])
            .arg(dir.join("key.pub"))
            .arg("-s")
            .arg(dir.join("sig"))
            .arg("-i")
            .arg(dir.join("missing"))
            .assert()
            .failure()
            .stderr(predicate::str::contains(format!(
                "Signature size: {} bytes",
                MlDsa44::SIGNATURE_SIZE
            )))
            .stderr(predicate::str::contains("Signature verification failed."))
            .stderr(predicate::str::contains("Failed to read input file").not());
    }

    #[test]
    fn test_verification_fails_with_wrong_message() {
        let tmp = TempDir::new().unwrap();
        let key_path = tmp.path().join("key");
        let msg_path = tmp.path().join("message.txt");
        let wrong_msg_path = tmp.path().join("wrong_message.txt");
        let sig_path = tmp.path().join("signature");

        fs::write(&msg_path, b"Original message").unwrap();
        fs::write(&wrong_msg_path, b"Tampered message").unwrap();

        kylix()
            .args(["keygen", "-a", "ml-dsa-65", "-o"])
            .arg(key_path.to_str().unwrap())
            .assert()
            .success();

        kylix()
            .args(["sign", "--key"])
            .arg(tmp.path().join("key.sec").to_str().unwrap())
            .arg("-i")
            .arg(msg_path.to_str().unwrap())
            .arg("-o")
            .arg(sig_path.to_str().unwrap())
            .assert()
            .success();

        // Verification should fail with wrong message
        kylix()
            .args(["verify", "--pub"])
            .arg(tmp.path().join("key.pub").to_str().unwrap())
            .arg("-i")
            .arg(wrong_msg_path.to_str().unwrap())
            .arg("-s")
            .arg(sig_path.to_str().unwrap())
            .assert()
            .failure()
            .stderr(predicate::str::contains("verification failed"));
    }
}

mod slh_dsa_roundtrip {
    use super::*;

    fn ambiguous_128() -> impl Predicate<str> {
        predicate::str::contains("ambiguous")
            .and(predicate::str::contains("the key was generated for"))
            .and(predicate::str::contains("--algo slh-dsa-shake-128s"))
            .and(predicate::str::contains("--algo slh-dsa-shake-128f"))
    }

    /// Helper function to test SLH-DSA sign/verify roundtrip.
    /// SLH-DSA requires explicit --algo since s/f variants share key sizes.
    fn test_slh_dsa_roundtrip(algo: &str, message: &[u8]) {
        let tmp = TempDir::new().unwrap();
        let key_path = tmp.path().join("key");
        let msg_path = tmp.path().join("message.txt");
        let sig_path = tmp.path().join("signature");

        // Create test message
        fs::write(&msg_path, message).unwrap();

        // Generate keys
        kylix()
            .args(["keygen", "-a", algo, "-o"])
            .arg(&key_path)
            .assert()
            .success();

        // Sign (must pass --algo for SLH-DSA)
        kylix()
            .args(["sign", "--key"])
            .arg(tmp.path().join("key.sec"))
            .arg("-i")
            .arg(&msg_path)
            .arg("-o")
            .arg(&sig_path)
            .arg("--algo")
            .arg(algo)
            .assert()
            .success()
            .stdout(predicate::str::contains("Signature written to"));

        // Verify (must pass --algo for SLH-DSA)
        kylix()
            .args(["verify", "--pub"])
            .arg(tmp.path().join("key.pub"))
            .arg("-i")
            .arg(&msg_path)
            .arg("-s")
            .arg(&sig_path)
            .arg("--algo")
            .arg(algo)
            .assert()
            .success()
            .stdout(predicate::str::contains("Signature is valid"));
    }

    #[test]
    fn test_slh_dsa_shake_128f_roundtrip() {
        test_slh_dsa_roundtrip("slh-dsa-shake-128f", b"Hello, SLH-DSA!");
    }

    #[test]
    fn test_slh_dsa_sign_without_algo_fails() {
        let tmp = TempDir::new().unwrap();
        let key_path = tmp.path().join("key");
        let msg_path = tmp.path().join("message.txt");
        let sig_path = tmp.path().join("signature");

        fs::write(&msg_path, b"test message").unwrap();

        // Generate SLH-DSA keys
        kylix()
            .args(["keygen", "-a", "slh-dsa-shake-128f", "-o"])
            .arg(&key_path)
            .assert()
            .success();

        // Sign without --algo should fail (ambiguous s/f variant)
        kylix()
            .args(["sign", "--key"])
            .arg(tmp.path().join("key.sec"))
            .arg("-i")
            .arg(&msg_path)
            .arg("-o")
            .arg(&sig_path)
            .assert()
            .failure()
            .stderr(ambiguous_128());
    }

    #[test]
    fn test_slh_dsa_verify_without_algo_fails() {
        let tmp = TempDir::new().unwrap();
        let key_path = tmp.path().join("key");
        let msg_path = tmp.path().join("message.txt");
        let sig_path = tmp.path().join("signature");

        fs::write(&msg_path, b"test message").unwrap();

        // Generate SLH-DSA keys
        kylix()
            .args(["keygen", "-a", "slh-dsa-shake-128f", "-o"])
            .arg(&key_path)
            .assert()
            .success();

        // Sign with explicit --algo (required)
        kylix()
            .args(["sign", "--key"])
            .arg(tmp.path().join("key.sec"))
            .arg("-i")
            .arg(&msg_path)
            .arg("-o")
            .arg(&sig_path)
            .arg("--algo")
            .arg("slh-dsa-shake-128f")
            .assert()
            .success();

        // Verify without --algo should fail (ambiguous small/fast variant)
        kylix()
            .args(["verify", "--pub"])
            .arg(tmp.path().join("key.pub"))
            .arg("-i")
            .arg(&msg_path)
            .arg("-s")
            .arg(&sig_path)
            .assert()
            .failure()
            .stderr(ambiguous_128());
    }
}

mod slh_dsa_parameter_mismatch {
    use super::*;
    use std::path::Path;

    const MISMATCH: &str = "The signing key does not match";

    fn setup() -> TempDir {
        let tmp = TempDir::new().unwrap();
        fs::write(tmp.path().join("msg"), b"message").unwrap();
        tmp
    }

    fn keygen(dir: &Path, algo: &str) {
        kylix()
            .args(["keygen", "-a", algo, "-o"])
            .arg(dir.join("key"))
            .assert()
            .success();
    }

    fn sign(dir: &Path, algo: &str, extra: &[&str]) -> Command {
        let mut cmd = kylix();
        cmd.args(["sign", "--algo", algo])
            .args(extra)
            .arg("--key")
            .arg(dir.join("key.sec"))
            .arg("-i")
            .arg(dir.join("msg"))
            .arg("-o")
            .arg(dir.join("sig"));
        cmd
    }

    fn verify(dir: &Path, algo: &str) -> Command {
        let mut cmd = kylix();
        cmd.args(["verify", "--algo", algo, "--pub"])
            .arg(dir.join("key.pub"))
            .arg("-i")
            .arg(dir.join("msg"))
            .arg("-s")
            .arg(dir.join("sig"));
        cmd
    }

    fn assert_refused(mut sign: Command, parameter_set: &str) {
        sign.assert()
            .code(1)
            .stdout(predicate::str::is_empty())
            .stderr(
                predicate::str::contains(format!("{MISMATCH} {parameter_set}"))
                    .and(predicate::str::contains("--algo")),
            );
    }

    fn test_swap(generated: &str, algo: &str, parameter_set: &str) {
        let tmp = setup();
        keygen(tmp.path(), generated);
        assert_refused(sign(tmp.path(), algo, &[]), parameter_set);
        assert!(!tmp.path().join("sig").exists());
    }

    #[test]
    fn small_128_key_is_refused_for_the_fast_set() {
        test_swap(
            "slh-dsa-shake-128s",
            "slh-dsa-shake-128f",
            "SLH-DSA-SHAKE-128f",
        );
    }

    #[test]
    fn fast_128_key_is_refused_for_the_small_set() {
        test_swap(
            "slh-dsa-shake-128f",
            "slh-dsa-shake-128s",
            "SLH-DSA-SHAKE-128s",
        );
    }

    #[test]
    fn small_192_key_is_refused_for_the_fast_set() {
        test_swap(
            "slh-dsa-shake-192s",
            "slh-dsa-shake-192f",
            "SLH-DSA-SHAKE-192f",
        );
    }

    #[test]
    fn small_256_key_is_refused_for_the_fast_set() {
        test_swap(
            "slh-dsa-shake-256s",
            "slh-dsa-shake-256f",
            "SLH-DSA-SHAKE-256f",
        );
    }

    #[test]
    fn sha2_key_is_refused_for_the_shake_set() {
        let vector = acvp_pure_signatures::acvp_vector("keyGen", "SLH-DSA-SHA2-128f");
        let tmp = setup();
        fs::write(
            tmp.path().join("key.sec"),
            acvp_pure_signatures::hex_field(&vector, "sk"),
        )
        .unwrap();
        assert_refused(
            sign(tmp.path(), "slh-dsa-shake-128f", &[]),
            "SLH-DSA-SHAKE-128f",
        );
        assert!(!tmp.path().join("sig").exists());
    }

    #[test]
    fn refusal_keeps_an_existing_output_in_every_format() {
        let tmp = setup();
        let dir = tmp.path();
        keygen(dir, "slh-dsa-shake-128s");
        fs::write(dir.join("sig"), b"keep this output").unwrap();
        for format in ["hex", "base64", "pem"] {
            assert_refused(
                sign(
                    dir,
                    "slh-dsa-shake-128f",
                    &["--key-format", "hex", "-f", format],
                ),
                "SLH-DSA-SHAKE-128f",
            );
            assert_eq!(fs::read(dir.join("sig")).unwrap(), b"keep this output");
        }
    }

    #[cfg(unix)]
    #[test]
    fn refusal_writes_nothing_to_a_stdout_output() {
        let tmp = setup();
        keygen(tmp.path(), "slh-dsa-shake-128s");
        let mut cmd = kylix();
        cmd.args(["sign", "--algo", "slh-dsa-shake-128f", "--key"])
            .arg(tmp.path().join("key.sec"))
            .arg("-i")
            .arg(tmp.path().join("msg"))
            .args(["-o", "/dev/stdout"]);
        assert_refused(cmd, "SLH-DSA-SHAKE-128f");
    }

    #[test]
    fn verify_reports_a_signature_size_of_another_set() {
        let tmp = setup();
        let dir = tmp.path();
        keygen(dir, "slh-dsa-shake-128f");
        sign(dir, "slh-dsa-shake-128f", &[]).assert().success();

        verify(dir, "slh-dsa-shake-128s")
            .assert()
            .code(1)
            .stdout(predicate::str::is_empty())
            .stderr(
                predicate::str::contains(
                    "Signature size 17088 bytes does not match algorithm SLH-DSA-SHAKE-128s \
                     (expected 7856 bytes)",
                )
                .and(predicate::str::contains("--algo")),
            );
        verify(dir, "slh-dsa-shake-128s")
            .args(["--key-format", "hex", "-f", "base64"])
            .assert()
            .code(1)
            .stderr(predicate::str::contains("The signature looks like hex"));
    }
}

mod error_handling {
    use super::*;

    #[test]
    fn test_missing_required_args() {
        // keygen without output
        kylix()
            .arg("keygen")
            .assert()
            .failure()
            .stderr(predicate::str::contains("required"));
    }

    #[test]
    fn test_invalid_algorithm() {
        let tmp = TempDir::new().unwrap();
        let output = tmp.path().join("key");

        kylix()
            .args(["keygen", "-a", "invalid-algo", "-o"])
            .arg(output.to_str().unwrap())
            .assert()
            .failure();
    }

    #[test]
    fn test_nonexistent_key_file() {
        let tmp = TempDir::new().unwrap();

        kylix()
            .args(["encaps", "--pub", "/nonexistent/path/key.pub"])
            .arg("--secret-file")
            .arg(tmp.path().join("ss"))
            .assert()
            .failure()
            .stderr(predicate::str::contains("Failed to read public key file"));
    }

    #[test]
    #[cfg(feature = "bench")]
    fn test_bench_iterations_out_of_range() {
        for iterations in ["0", "1000001", "18446744073709551615"] {
            kylix()
                .args(["bench", "-a", "ml-kem-512", "--iterations", iterations])
                .assert()
                .failure()
                .stderr(predicate::str::contains("is not in 1..=1000000"))
                .stderr(predicate::str::contains("panicked").not());
        }
    }
}

#[cfg(feature = "bench")]
mod bench_command {
    use super::*;

    #[test]
    fn bench_defaults_to_ml_kem_and_ml_dsa() {
        let output = kylix()
            .args(["bench", "-i", "1", "--report", "json"])
            .assert()
            .success();
        let report: serde_json::Value =
            serde_json::from_slice(&output.get_output().stdout).unwrap();
        let algorithms: std::collections::BTreeSet<_> = report["results"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["algorithm"].as_str().unwrap())
            .collect();
        assert_eq!(
            algorithms,
            [
                "ML-KEM-512",
                "ML-KEM-768",
                "ML-KEM-1024",
                "ML-DSA-44",
                "ML-DSA-65",
                "ML-DSA-87"
            ]
            .into_iter()
            .collect()
        );
    }

    #[test]
    fn test_bench_single_algorithm() {
        kylix()
            .args(["bench", "-a", "ml-kem-768", "-i", "10"])
            .assert()
            .success()
            .stdout(predicate::str::contains("ML-KEM-768"))
            .stdout(predicate::str::contains("keygen"))
            .stdout(predicate::str::contains("encaps"))
            .stdout(predicate::str::contains("decaps"));
    }

    #[test]
    fn test_bench_json_output() {
        let output = kylix()
            .args(["bench", "-a", "ml-dsa-44", "-i", "5", "--report", "json"])
            .assert()
            .success();

        let stdout = String::from_utf8_lossy(&output.get_output().stdout);
        // Should be valid JSON
        assert!(
            serde_json::from_str::<serde_json::Value>(&stdout).is_ok(),
            "Output should be valid JSON"
        );
    }

    #[test]
    fn test_bench_markdown_output() {
        kylix()
            .args([
                "bench",
                "-a",
                "ml-kem-512",
                "-i",
                "5",
                "--report",
                "markdown",
            ])
            .assert()
            .success()
            .stdout(predicate::str::contains("| Algorithm |"))
            .stdout(predicate::str::contains("| ML-KEM-512 |"));
    }
}

mod format_auto_detection {
    use super::*;

    #[test]
    fn test_hex_format_auto_detection() {
        let tmp = TempDir::new().unwrap();
        let key_path = tmp.path().join("key");
        let ct_path = tmp.path().join("ct");

        // Generate in hex
        kylix()
            .args(["keygen", "-a", "ml-kem-768", "-o"])
            .arg(key_path.to_str().unwrap())
            .arg("-f")
            .arg("hex")
            .assert()
            .success();

        // Encaps should auto-detect hex format
        kylix()
            .args(["encaps", "--pub"])
            .arg(tmp.path().join("key.pub").to_str().unwrap())
            .arg("-o")
            .arg(ct_path.to_str().unwrap())
            .arg("--secret-file")
            .arg(tmp.path().join("ss_encaps"))
            .assert()
            .success();
    }

    #[test]
    fn test_base64_format_auto_detection() {
        let tmp = TempDir::new().unwrap();
        let key_path = tmp.path().join("key");
        let ct_path = tmp.path().join("ct");

        // Generate in base64
        kylix()
            .args(["keygen", "-a", "ml-kem-768", "-o"])
            .arg(key_path.to_str().unwrap())
            .arg("-f")
            .arg("base64")
            .assert()
            .success();

        // Encaps should auto-detect base64 format
        kylix()
            .args(["encaps", "--pub"])
            .arg(tmp.path().join("key.pub").to_str().unwrap())
            .arg("-o")
            .arg(ct_path.to_str().unwrap())
            .arg("--secret-file")
            .arg(tmp.path().join("ss_encaps"))
            .assert()
            .success();
    }

    #[test]
    fn test_pem_format_auto_detection() {
        let tmp = TempDir::new().unwrap();
        let key_path = tmp.path().join("key");
        let ct_path = tmp.path().join("ct");

        // Generate in PEM
        kylix()
            .args(["keygen", "-a", "ml-kem-768", "-o"])
            .arg(key_path.to_str().unwrap())
            .arg("-f")
            .arg("pem")
            .assert()
            .success();

        // Encaps should auto-detect PEM format
        kylix()
            .args(["encaps", "--pub"])
            .arg(tmp.path().join("key.pub").to_str().unwrap())
            .arg("-o")
            .arg(ct_path.to_str().unwrap())
            .arg("--secret-file")
            .arg(tmp.path().join("ss_encaps"))
            .assert()
            .success();
    }

    #[test]
    fn test_explicit_base64_roundtrip() {
        let tmp = TempDir::new().unwrap();
        let key_path = tmp.path().join("key");
        let ct_path = tmp.path().join("ct");
        let ss_enc_path = tmp.path().join("ss_enc");
        let ss_dec_path = tmp.path().join("ss_dec");

        // Generate keys in base64
        kylix()
            .args(["keygen", "-a", "ml-kem-768", "-o"])
            .arg(&key_path)
            .arg("-f")
            .arg("base64")
            .assert()
            .success();

        // Encaps with explicit base64 format
        kylix()
            .args(["encaps", "--pub"])
            .arg(tmp.path().join("key.pub"))
            .arg("-o")
            .arg(&ct_path)
            .arg("-f")
            .arg("base64")
            .arg("--secret-file")
            .arg(&ss_enc_path)
            .assert()
            .success();

        // Decaps with explicit base64 format
        kylix()
            .args(["decaps", "--key"])
            .arg(tmp.path().join("key.sec"))
            .arg("-i")
            .arg(&ct_path)
            .arg("-f")
            .arg("base64")
            .arg("--secret-file")
            .arg(&ss_dec_path)
            .assert()
            .success();

        let ss_enc = fs::read_to_string(&ss_enc_path).unwrap();
        let ss_dec = fs::read_to_string(&ss_dec_path).unwrap();
        assert_eq!(
            ss_enc.trim(),
            ss_dec.trim(),
            "Shared secrets should match with explicit base64 format"
        );
    }

    #[test]
    fn test_format_mismatch_error() {
        let tmp = TempDir::new().unwrap();
        let key_path = tmp.path().join("key");
        let ct_path = tmp.path().join("ct");

        // Generate keys in PEM format
        kylix()
            .args(["keygen", "-a", "ml-kem-768", "-o"])
            .arg(&key_path)
            .arg("-f")
            .arg("pem")
            .assert()
            .success();

        // Encaps without --format (auto-detect PEM -> succeeds)
        kylix()
            .args(["encaps", "--pub"])
            .arg(tmp.path().join("key.pub"))
            .arg("-o")
            .arg(&ct_path)
            .arg("--secret-file")
            .arg(tmp.path().join("ss_encaps"))
            .assert()
            .success();

        // Decaps with wrong explicit format (hex) should fail with helpful message
        kylix()
            .args(["decaps", "--key"])
            .arg(tmp.path().join("key.sec"))
            .arg("-i")
            .arg(&ct_path)
            .arg("-f")
            .arg("hex")
            .arg("--secret-file")
            .arg(tmp.path().join("ss_decaps"))
            .assert()
            .failure()
            .stderr(predicate::str::contains("--format"));
    }

    #[test]
    fn test_explicit_pem_roundtrip() {
        let tmp = TempDir::new().unwrap();
        let key_path = tmp.path().join("key");
        let ct_path = tmp.path().join("ct");
        let ss_enc_path = tmp.path().join("ss_enc");
        let ss_dec_path = tmp.path().join("ss_dec");

        // Generate keys in PEM
        kylix()
            .args(["keygen", "-a", "ml-kem-768", "-o"])
            .arg(&key_path)
            .arg("-f")
            .arg("pem")
            .assert()
            .success();

        // Encaps with explicit PEM format
        kylix()
            .args(["encaps", "--pub"])
            .arg(tmp.path().join("key.pub"))
            .arg("-o")
            .arg(&ct_path)
            .arg("-f")
            .arg("pem")
            .arg("--secret-file")
            .arg(&ss_enc_path)
            .assert()
            .success();

        // Decaps with explicit PEM format
        kylix()
            .args(["decaps", "--key"])
            .arg(tmp.path().join("key.sec"))
            .arg("-i")
            .arg(&ct_path)
            .arg("-f")
            .arg("pem")
            .arg("--secret-file")
            .arg(&ss_dec_path)
            .assert()
            .success();

        let ss_enc = fs::read_to_string(&ss_enc_path).unwrap();
        let ss_dec = fs::read_to_string(&ss_dec_path).unwrap();
        assert_eq!(
            ss_enc.trim(),
            ss_dec.trim(),
            "Shared secrets should match with explicit PEM format"
        );
        assert!(ss_dec.starts_with(
            "-----BEGIN SHARED SECRET-----
"
        ));
        assert!(ss_dec.ends_with(
            "
-----END SHARED SECRET-----"
        ));
    }

    #[test]
    fn test_default_output_is_hex() {
        let tmp = TempDir::new().unwrap();
        let key_path = tmp.path().join("key");

        // Generate keys without --format (should default to hex)
        kylix()
            .args(["keygen", "-a", "ml-kem-768", "-o"])
            .arg(&key_path)
            .assert()
            .success();

        let pub_content = fs::read_to_string(tmp.path().join("key.pub")).unwrap();
        let trimmed = pub_content.trim();
        // Hex output should be non-empty and contain only hex characters
        assert!(!trimmed.is_empty(), "Public key output should not be empty");
        assert!(
            trimmed.chars().all(|c| c.is_ascii_hexdigit()),
            "Default output should be hex, got: {}...",
            trimmed.get(..40).unwrap_or(trimmed)
        );
    }
}

mod secret_file {
    use super::*;

    #[test]
    fn test_encaps_secret_file() {
        let tmp = TempDir::new().unwrap();
        let key_path = tmp.path().join("key");
        let ct_path = tmp.path().join("ct");
        let ss_path = tmp.path().join("ss");

        kylix()
            .args(["keygen", "-a", "ml-kem-768", "-o"])
            .arg(key_path.to_str().unwrap())
            .assert()
            .success();

        // Encaps with both -o and --secret-file
        kylix()
            .args(["encaps", "--pub"])
            .arg(tmp.path().join("key.pub").to_str().unwrap())
            .arg("-o")
            .arg(ct_path.to_str().unwrap())
            .arg("--secret-file")
            .arg(ss_path.to_str().unwrap())
            .assert()
            .success()
            .stdout(predicate::str::contains("Shared secret").not());

        assert!(ss_path.exists(), "Secret file should exist");
        let ss_content = fs::read_to_string(&ss_path).unwrap();
        assert!(
            !ss_content.trim().is_empty(),
            "Secret file should not be empty"
        );
    }

    #[test]
    fn test_encaps_secret_file_without_output() {
        let tmp = TempDir::new().unwrap();
        let key_path = tmp.path().join("key");
        let ss_path = tmp.path().join("ss");

        kylix()
            .args(["keygen", "-a", "ml-kem-768", "-o"])
            .arg(key_path.to_str().unwrap())
            .assert()
            .success();

        // Encaps with --secret-file only (ciphertext to stdout)
        let output = kylix()
            .args(["encaps", "--pub"])
            .arg(tmp.path().join("key.pub").to_str().unwrap())
            .arg("--secret-file")
            .arg(ss_path.to_str().unwrap())
            .assert()
            .success();

        // Ciphertext should be on stdout
        let stdout = String::from_utf8_lossy(&output.get_output().stdout);
        assert!(!stdout.trim().is_empty(), "Ciphertext should be on stdout");
        // Shared secret should NOT be leaked to stderr
        let stderr = String::from_utf8_lossy(&output.get_output().stderr);
        assert!(
            !stderr.contains("Shared secret"),
            "Shared secret should not appear on stderr"
        );

        assert!(ss_path.exists(), "Secret file should exist");
    }

    #[test]
    fn test_decaps_secret_file() {
        let tmp = TempDir::new().unwrap();
        let key_path = tmp.path().join("key");
        let ct_path = tmp.path().join("ct");
        let ss_path = tmp.path().join("ss");

        kylix()
            .args(["keygen", "-a", "ml-kem-768", "-o"])
            .arg(key_path.to_str().unwrap())
            .assert()
            .success();

        kylix()
            .args(["encaps", "--pub"])
            .arg(tmp.path().join("key.pub").to_str().unwrap())
            .arg("-o")
            .arg(ct_path.to_str().unwrap())
            .arg("--secret-file")
            .arg(tmp.path().join("ss_encaps"))
            .assert()
            .success();

        // Decaps with --secret-file
        kylix()
            .args(["decaps", "--key"])
            .arg(tmp.path().join("key.sec").to_str().unwrap())
            .arg("-i")
            .arg(ct_path.to_str().unwrap())
            .arg("--secret-file")
            .arg(ss_path.to_str().unwrap())
            .assert()
            .success()
            .stdout(predicate::str::is_empty());

        assert!(ss_path.exists(), "Secret file should exist");
        let ss_content = fs::read_to_string(&ss_path).unwrap();
        assert!(
            !ss_content.trim().is_empty(),
            "Secret file should not be empty"
        );
    }

    #[test]
    fn test_secret_file_roundtrip() {
        let tmp = TempDir::new().unwrap();
        let key_path = tmp.path().join("key");
        let ct_path = tmp.path().join("ct");
        let ss_encaps_path = tmp.path().join("ss_encaps");
        let ss_decaps_path = tmp.path().join("ss_decaps");

        kylix()
            .args(["keygen", "-a", "ml-kem-768", "-o"])
            .arg(key_path.to_str().unwrap())
            .assert()
            .success();

        kylix()
            .args(["encaps", "--pub"])
            .arg(tmp.path().join("key.pub").to_str().unwrap())
            .arg("-o")
            .arg(ct_path.to_str().unwrap())
            .arg("--secret-file")
            .arg(ss_encaps_path.to_str().unwrap())
            .assert()
            .success();

        kylix()
            .args(["decaps", "--key"])
            .arg(tmp.path().join("key.sec").to_str().unwrap())
            .arg("-i")
            .arg(ct_path.to_str().unwrap())
            .arg("--secret-file")
            .arg(ss_decaps_path.to_str().unwrap())
            .assert()
            .success();

        let ss_encaps = fs::read_to_string(&ss_encaps_path).unwrap();
        let ss_decaps = fs::read_to_string(&ss_decaps_path).unwrap();
        assert_eq!(
            ss_encaps.trim(),
            ss_decaps.trim(),
            "Encaps and decaps shared secrets should match"
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_secret_file_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new().unwrap();
        let key_path = tmp.path().join("key");
        let ct_path = tmp.path().join("ct");
        let ss_path = tmp.path().join("ss");

        kylix()
            .args(["keygen", "-a", "ml-kem-768", "-o"])
            .arg(key_path.to_str().unwrap())
            .assert()
            .success();

        kylix()
            .args(["encaps", "--pub"])
            .arg(tmp.path().join("key.pub").to_str().unwrap())
            .arg("-o")
            .arg(ct_path.to_str().unwrap())
            .arg("--secret-file")
            .arg(ss_path.to_str().unwrap())
            .assert()
            .success();

        let mode = fs::metadata(&ss_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "Secret file should have 0o600 permissions");
    }
}

mod key_format {
    use super::*;

    #[test]
    fn test_kem_cross_format_roundtrip() {
        // PEM keys + hex ciphertext/shared secret
        let tmp = TempDir::new().unwrap();
        let key_path = tmp.path().join("key");
        let ct_path = tmp.path().join("ct");
        let ss_enc_path = tmp.path().join("ss_enc");
        let ss_dec_path = tmp.path().join("ss_dec");

        // Generate keys in PEM
        kylix()
            .args(["keygen", "-a", "ml-kem-768", "-o"])
            .arg(&key_path)
            .arg("-f")
            .arg("pem")
            .assert()
            .success();

        // Encaps: read PEM pub key via --key-format, output hex via --format
        kylix()
            .args(["encaps", "--pub"])
            .arg(tmp.path().join("key.pub"))
            .arg("-o")
            .arg(&ct_path)
            .arg("--key-format")
            .arg("pem")
            .arg("-f")
            .arg("hex")
            .arg("--secret-file")
            .arg(&ss_enc_path)
            .assert()
            .success();

        // Verify ciphertext is hex (not PEM)
        let ct_content = fs::read_to_string(&ct_path).unwrap();
        assert!(
            !ct_content.starts_with("-----BEGIN"),
            "Ciphertext should be hex, not PEM"
        );
        assert!(
            ct_content.trim().chars().all(|c| c.is_ascii_hexdigit()),
            "Ciphertext should be valid hex"
        );

        // Decaps: read PEM sec key via --key-format, hex ciphertext via --format
        kylix()
            .args(["decaps", "--key"])
            .arg(tmp.path().join("key.sec"))
            .arg("-i")
            .arg(&ct_path)
            .arg("--key-format")
            .arg("pem")
            .arg("-f")
            .arg("hex")
            .arg("--secret-file")
            .arg(&ss_dec_path)
            .assert()
            .success();

        let ss_enc = fs::read_to_string(&ss_enc_path).unwrap();
        let ss_dec = fs::read_to_string(&ss_dec_path).unwrap();
        assert_eq!(
            ss_enc.trim(),
            ss_dec.trim(),
            "Shared secrets must match in cross-format roundtrip"
        );
    }

    #[test]
    fn test_dsa_cross_format_roundtrip() {
        // PEM keys + hex signature
        let tmp = TempDir::new().unwrap();
        let key_path = tmp.path().join("key");
        let msg_path = tmp.path().join("msg.txt");
        let sig_path = tmp.path().join("sig");

        fs::write(&msg_path, "test message for signing").unwrap();

        // Generate DSA keys in PEM
        kylix()
            .args(["keygen", "-a", "ml-dsa-44", "-o"])
            .arg(&key_path)
            .arg("-f")
            .arg("pem")
            .assert()
            .success();

        // Sign: PEM key via --key-format, hex signature via --format
        kylix()
            .args(["sign", "--key"])
            .arg(tmp.path().join("key.sec"))
            .arg("-i")
            .arg(&msg_path)
            .arg("-o")
            .arg(&sig_path)
            .arg("--key-format")
            .arg("pem")
            .arg("-f")
            .arg("hex")
            .assert()
            .success();

        // Verify signature is hex (not PEM)
        let sig_content = fs::read_to_string(&sig_path).unwrap();
        assert!(
            !sig_content.starts_with("-----BEGIN"),
            "Signature should be hex, not PEM"
        );

        // Verify: PEM pub key via --key-format, hex signature via --format
        kylix()
            .args(["verify", "--pub"])
            .arg(tmp.path().join("key.pub"))
            .arg("-i")
            .arg(&msg_path)
            .arg("-s")
            .arg(&sig_path)
            .arg("--key-format")
            .arg("pem")
            .arg("-f")
            .arg("hex")
            .assert()
            .success()
            .stdout(predicate::str::contains("valid"));
    }

    #[test]
    fn test_key_format_alone_defaults_output_to_hex() {
        // --key-format without --format: output should default to hex
        let tmp = TempDir::new().unwrap();
        let key_path = tmp.path().join("key");
        let ct_path = tmp.path().join("ct");

        // Generate keys in PEM
        kylix()
            .args(["keygen", "-a", "ml-kem-768", "-o"])
            .arg(&key_path)
            .arg("-f")
            .arg("pem")
            .assert()
            .success();

        // Encaps with only --key-format (no --format -> hex output)
        kylix()
            .args(["encaps", "--pub"])
            .arg(tmp.path().join("key.pub"))
            .arg("-o")
            .arg(&ct_path)
            .arg("--key-format")
            .arg("pem")
            .arg("--secret-file")
            .arg(tmp.path().join("ss_encaps"))
            .assert()
            .success();

        // Verify output is hex
        let ct_content = fs::read_to_string(&ct_path).unwrap();
        assert!(
            ct_content.trim().chars().all(|c| c.is_ascii_hexdigit()),
            "Output should default to hex when only --key-format is used"
        );
    }

    #[test]
    fn test_key_format_with_base64_output() {
        // --key-format pem --format base64
        let tmp = TempDir::new().unwrap();
        let key_path = tmp.path().join("key");
        let ct_path = tmp.path().join("ct");
        let ss_enc_path = tmp.path().join("ss_enc");
        let ss_dec_path = tmp.path().join("ss_dec");

        // Generate keys in PEM
        kylix()
            .args(["keygen", "-a", "ml-kem-768", "-o"])
            .arg(&key_path)
            .arg("-f")
            .arg("pem")
            .assert()
            .success();

        // Encaps: PEM key, base64 output
        kylix()
            .args(["encaps", "--pub"])
            .arg(tmp.path().join("key.pub"))
            .arg("-o")
            .arg(&ct_path)
            .arg("--key-format")
            .arg("pem")
            .arg("-f")
            .arg("base64")
            .arg("--secret-file")
            .arg(&ss_enc_path)
            .assert()
            .success();

        // Decaps: PEM key, base64 ciphertext
        kylix()
            .args(["decaps", "--key"])
            .arg(tmp.path().join("key.sec"))
            .arg("-i")
            .arg(&ct_path)
            .arg("--key-format")
            .arg("pem")
            .arg("-f")
            .arg("base64")
            .arg("--secret-file")
            .arg(&ss_dec_path)
            .assert()
            .success();

        let ss_enc = fs::read_to_string(&ss_enc_path).unwrap();
        let ss_dec = fs::read_to_string(&ss_dec_path).unwrap();
        assert_eq!(
            ss_enc.trim(),
            ss_dec.trim(),
            "Shared secrets must match with PEM keys + base64 ciphertext"
        );
    }

    #[test]
    fn test_format_only_backward_compat() {
        // Verify that using --format alone (no --key-format) still works
        let tmp = TempDir::new().unwrap();
        let key_path = tmp.path().join("key");
        let ct_path = tmp.path().join("ct");
        let ss_enc_path = tmp.path().join("ss_enc");
        let ss_dec_path = tmp.path().join("ss_dec");

        kylix()
            .args(["keygen", "-a", "ml-kem-768", "-o"])
            .arg(&key_path)
            .arg("-f")
            .arg("pem")
            .assert()
            .success();

        kylix()
            .args(["encaps", "--pub"])
            .arg(tmp.path().join("key.pub"))
            .arg("-o")
            .arg(&ct_path)
            .arg("-f")
            .arg("pem")
            .arg("--secret-file")
            .arg(&ss_enc_path)
            .assert()
            .success();

        kylix()
            .args(["decaps", "--key"])
            .arg(tmp.path().join("key.sec"))
            .arg("-i")
            .arg(&ct_path)
            .arg("-f")
            .arg("pem")
            .arg("--secret-file")
            .arg(&ss_dec_path)
            .assert()
            .success();

        let ss_enc = fs::read_to_string(&ss_enc_path).unwrap();
        let ss_dec = fs::read_to_string(&ss_dec_path).unwrap();
        assert_eq!(
            ss_enc.trim(),
            ss_dec.trim(),
            "Backward compat: --format alone must still work"
        );
    }
}

mod acvp_pure_signatures {
    use super::*;

    const ACVP_VECTORS: &str = include_str!("fixtures/acvp_pure_empty_context.json");

    pub(super) fn acvp_vector(mode: &str, parameter_set: &str) -> serde_json::Value {
        let doc: serde_json::Value = serde_json::from_str(ACVP_VECTORS).unwrap();
        doc["vectors"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["mode"] == mode && v["parameterSet"] == parameter_set)
            .unwrap_or_else(|| panic!("no {mode} vector for {parameter_set}"))
            .clone()
    }

    pub(super) fn hex_field<'a>(vector: &'a serde_json::Value, name: &str) -> &'a str {
        vector[name].as_str().unwrap()
    }

    fn test_verify_binds_empty_context(algo: &str, parameter_set: &str) {
        let vector = acvp_vector("sigVer", parameter_set);
        let message = hex::decode(hex_field(&vector, "message")).unwrap();
        let prefixed_message = [&[0u8, 0u8][..], &message].concat();

        let tmp = TempDir::new().unwrap();
        let pub_path = tmp.path().join("key.pub");
        let sig_path = tmp.path().join("signature");
        let msg_path = tmp.path().join("message.bin");
        let prefixed_msg_path = tmp.path().join("prefixed_message.bin");
        fs::write(&pub_path, hex_field(&vector, "pk")).unwrap();
        fs::write(&sig_path, hex_field(&vector, "signature")).unwrap();
        fs::write(&msg_path, &message).unwrap();
        fs::write(&prefixed_msg_path, &prefixed_message).unwrap();

        kylix()
            .args(["verify", "--algo", algo, "-f", "hex", "--pub"])
            .arg(&pub_path)
            .arg("-i")
            .arg(&msg_path)
            .arg("-s")
            .arg(&sig_path)
            .assert()
            .success()
            .stdout(predicate::str::contains("Signature is valid"));

        kylix()
            .args(["verify", "--algo", algo, "-f", "hex", "--pub"])
            .arg(&pub_path)
            .arg("-i")
            .arg(&prefixed_msg_path)
            .arg("-s")
            .arg(&sig_path)
            .assert()
            .failure()
            .stderr(predicate::str::contains("Signature verification failed"));
    }

    #[test]
    fn test_ml_dsa_65_verify_binds_empty_context() {
        test_verify_binds_empty_context("ml-dsa-65", "ML-DSA-65");
    }

    #[test]
    fn test_slh_dsa_shake_128s_verify_binds_empty_context() {
        test_verify_binds_empty_context("slh-dsa-shake-128s", "SLH-DSA-SHAKE-128s");
    }

    #[test]
    fn test_ml_dsa_44_sign_matches_deterministic_vector() {
        let vector = acvp_vector("sigGen", "ML-DSA-44");

        let tmp = TempDir::new().unwrap();
        let sec_path = tmp.path().join("key.sec");
        let msg_path = tmp.path().join("message.bin");
        let sig_path = tmp.path().join("signature");
        fs::write(&sec_path, hex_field(&vector, "sk")).unwrap();
        fs::write(
            &msg_path,
            hex::decode(hex_field(&vector, "message")).unwrap(),
        )
        .unwrap();

        kylix()
            .args(["sign", "--algo", "ml-dsa-44", "-f", "hex", "--key"])
            .arg(&sec_path)
            .arg("-i")
            .arg(&msg_path)
            .arg("-o")
            .arg(&sig_path)
            .assert()
            .success();

        let signature = fs::read_to_string(&sig_path).unwrap();
        assert!(
            signature
                .trim()
                .eq_ignore_ascii_case(hex_field(&vector, "signature")),
            "Signature should match the ACVP deterministic pure ML-DSA-44 signature"
        );
    }
}

mod decapsulation_key_check {
    use super::*;

    #[test]
    fn test_decaps_rejects_mismatched_ek_hash() {
        let tmp = TempDir::new().unwrap();
        let key_path = tmp.path().join("key");
        let sec_path = tmp.path().join("key.sec");
        let ct_path = tmp.path().join("ciphertext");
        let ss_path = tmp.path().join("ss");

        kylix()
            .args(["keygen", "-a", "ml-kem-768", "-f", "hex", "-o"])
            .arg(&key_path)
            .assert()
            .success();

        kylix()
            .args(["encaps", "-f", "hex", "--pub"])
            .arg(tmp.path().join("key.pub"))
            .arg("-o")
            .arg(&ct_path)
            .arg("--secret-file")
            .arg(&ss_path)
            .assert()
            .success();

        kylix()
            .args(["decaps", "-f", "hex", "--key"])
            .arg(&sec_path)
            .arg("-i")
            .arg(&ct_path)
            .arg("--secret-file")
            .arg(&ss_path)
            .assert()
            .success();

        // FIPS 203 dk = dk_pke || ek || H(ek) || z, where H(ek) and z are 32 bytes each.
        let mut dk = hex::decode(fs::read_to_string(&sec_path).unwrap().trim()).unwrap();
        let ek_hash_start = dk.len() - 64;
        dk[ek_hash_start] ^= 0x01;
        fs::write(&sec_path, hex::encode(&dk)).unwrap();

        kylix()
            .args(["decaps", "-f", "hex", "--key"])
            .arg(&sec_path)
            .arg("-i")
            .arg(&ct_path)
            .arg("--secret-file")
            .arg(&ss_path)
            .assert()
            .failure()
            .stderr(predicate::str::contains("Decapsulation failed"));
    }
}

fn file_names(dir: &std::path::Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

mod keygen_pair_atomicity {
    use super::*;

    #[test]
    fn test_keygen_failure_keeps_existing_keys() {
        let tmp = TempDir::new().unwrap();
        let output = tmp.path().join("key");
        let pub_path = tmp.path().join("key.pub");
        let sec_path = tmp.path().join("key.sec");

        let keygen = || {
            let mut cmd = kylix();
            cmd.args(["keygen", "-a", "ml-kem-768", "-o"])
                .arg(output.to_str().unwrap());
            cmd
        };

        keygen().assert().success();
        let old_pub = fs::read(&pub_path).unwrap();
        let old_sec = fs::read(&sec_path).unwrap();

        fs::remove_file(&sec_path).unwrap();
        fs::create_dir(&sec_path).unwrap();
        keygen().assert().failure();
        assert!(
            fs::read(&pub_path).unwrap() == old_pub,
            "Public key must not change when the secret key cannot be written"
        );
        assert_eq!(file_names(tmp.path()), ["key.pub", "key.sec"]);

        fs::remove_dir(&sec_path).unwrap();
        fs::write(&sec_path, &old_sec).unwrap();
        fs::remove_file(&pub_path).unwrap();
        fs::create_dir(&pub_path).unwrap();
        keygen().assert().failure();
        assert!(
            fs::read(&sec_path).unwrap() == old_sec,
            "Secret key must not change when the public key cannot be written"
        );
        assert_eq!(file_names(tmp.path()), ["key.pub", "key.sec"]);
    }

    #[cfg(unix)]
    #[test]
    fn test_keygen_overwrite_keeps_public_key_mode_and_restricts_secret_key() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new().unwrap();
        let pub_path = tmp.path().join("key.pub");
        let sec_path = tmp.path().join("key.sec");
        let keygen = || {
            kylix()
                .args(["keygen", "-a", "ml-kem-768", "-o"])
                .arg(tmp.path().join("key"))
                .assert()
                .success();
        };
        let mode =
            |path: &std::path::Path| fs::metadata(path).unwrap().permissions().mode() & 0o7777;

        keygen();
        let old_pub = fs::read(&pub_path).unwrap();
        // No umask gives a new file an execute bit, so 0o750 can only come from the old file.
        fs::set_permissions(&pub_path, fs::Permissions::from_mode(0o750)).unwrap();
        fs::set_permissions(&sec_path, fs::Permissions::from_mode(0o644)).unwrap();

        keygen();

        assert!(
            fs::read(&pub_path).unwrap() != old_pub,
            "Public key must have been replaced"
        );
        assert_eq!(mode(&pub_path), 0o750);
        assert_eq!(mode(&sec_path), 0o600);
    }
}

#[cfg(windows)]
mod windows_secret_file_acl {
    use super::*;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use std::ptr;
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE};
    use windows_sys::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{
        EqualSid, GetAce, GetSecurityDescriptorControl, GetTokenInformation, TokenUser,
        ACCESS_ALLOWED_ACE, ACL, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
        SE_DACL_PROTECTED, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::Storage::FileSystem::FILE_ALL_ACCESS;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;

    #[derive(Debug, PartialEq)]
    struct FileSecurity {
        owner_is_current_user: bool,
        dacl_protected: bool,
        ace_count: u16,
        first_ace_type: u8,
        first_ace_mask: u32,
        first_ace_is_current_user: bool,
    }

    fn file_security(path: &Path) -> FileSecurity {
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        unsafe {
            let mut token: HANDLE = ptr::null_mut();
            assert_ne!(
                OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token),
                0
            );
            let mut user_buf = [0u64; 16];
            let mut returned = 0u32;
            let got_user = GetTokenInformation(
                token,
                TokenUser,
                user_buf.as_mut_ptr().cast(),
                std::mem::size_of_val(&user_buf) as u32,
                &mut returned,
            );
            CloseHandle(token);
            assert_ne!(got_user, 0);
            let user_sid = (*user_buf.as_ptr().cast::<TOKEN_USER>()).User.Sid;

            let mut owner = ptr::null_mut();
            let mut dacl: *mut ACL = ptr::null_mut();
            let mut descriptor = ptr::null_mut();
            let status = GetNamedSecurityInfoW(
                wide.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                ptr::null_mut(),
                &mut dacl,
                ptr::null_mut(),
                &mut descriptor,
            );
            assert_eq!(status, 0, "GetNamedSecurityInfoW failed for {:?}", path);
            assert!(!dacl.is_null(), "{:?} has no DACL", path);

            let mut control = 0u16;
            let mut revision = 0u32;
            assert_ne!(
                GetSecurityDescriptorControl(descriptor, &mut control, &mut revision),
                0
            );

            let mut ace = ptr::null_mut();
            assert_ne!(GetAce(dacl, 0, &mut ace), 0);
            let ace = ace.cast::<ACCESS_ALLOWED_ACE>();

            let security = FileSecurity {
                owner_is_current_user: EqualSid(owner, user_sid) != 0,
                dacl_protected: control & SE_DACL_PROTECTED != 0,
                ace_count: (*dacl).AceCount,
                first_ace_type: (*ace).Header.AceType,
                first_ace_mask: (*ace).Mask,
                first_ace_is_current_user: EqualSid(
                    ptr::addr_of_mut!((*ace).SidStart).cast(),
                    user_sid,
                ) != 0,
            };
            LocalFree(descriptor);
            security
        }
    }

    fn assert_owner_only(path: &Path) {
        assert_eq!(
            file_security(path),
            FileSecurity {
                owner_is_current_user: true,
                dacl_protected: true,
                ace_count: 1,
                first_ace_type: ACCESS_ALLOWED_ACE_TYPE,
                first_ace_mask: FILE_ALL_ACCESS,
                first_ace_is_current_user: true,
            },
            "{:?} must be owned by and accessible to the current user only",
            path
        );
    }

    fn keygen_and_encaps(dir: &Path) {
        kylix()
            .args(["keygen", "-a", "ml-kem-768", "-o"])
            .arg(dir.join("key").to_str().unwrap())
            .assert()
            .success();

        kylix()
            .args(["encaps", "--pub"])
            .arg(dir.join("key.pub").to_str().unwrap())
            .arg("-o")
            .arg(dir.join("ct").to_str().unwrap())
            .arg("--secret-file")
            .arg(dir.join("ss").to_str().unwrap())
            .assert()
            .success();
        fs::remove_file(dir.join("ss")).unwrap();
    }

    fn decaps_to_secret_file(dir: &Path) {
        kylix()
            .args(["decaps", "--key"])
            .arg(dir.join("key.sec").to_str().unwrap())
            .arg("-i")
            .arg(dir.join("ct").to_str().unwrap())
            .arg("--secret-file")
            .arg(dir.join("ss").to_str().unwrap())
            .assert()
            .success();
    }

    #[test]
    fn test_keygen_secret_key_is_owner_only() {
        let tmp = TempDir::new().unwrap();

        kylix()
            .args(["keygen", "-a", "ml-kem-768", "-o"])
            .arg(tmp.path().join("key").to_str().unwrap())
            .assert()
            .success()
            .stderr(predicate::str::contains("cannot be restricted").not());

        assert_owner_only(&tmp.path().join("key.sec"));
        assert_eq!(file_names(tmp.path()), ["key.pub", "key.sec"]);
    }

    #[test]
    fn test_decaps_secret_file_is_owner_only() {
        let tmp = TempDir::new().unwrap();
        keygen_and_encaps(tmp.path());

        decaps_to_secret_file(tmp.path());

        assert_owner_only(&tmp.path().join("ss"));
        assert_eq!(file_names(tmp.path()), ["ct", "key.pub", "key.sec", "ss"]);
    }

    #[test]
    fn test_overwritten_secret_file_loses_inherited_dacl() {
        let tmp = TempDir::new().unwrap();
        keygen_and_encaps(tmp.path());
        let ss_path = tmp.path().join("ss");
        fs::write(&ss_path, "stale").unwrap();
        assert!(
            !file_security(&ss_path).dacl_protected,
            "Precondition: a plain file in the temp directory inherits its DACL"
        );

        decaps_to_secret_file(tmp.path());

        assert_owner_only(&ss_path);
        assert_ne!(fs::read_to_string(&ss_path).unwrap(), "stale");
        assert_eq!(file_names(tmp.path()), ["ct", "key.pub", "key.sec", "ss"]);
    }
}

mod shared_secret_output {
    use super::*;
    use std::path::Path;

    fn keygen(dir: &Path) {
        kylix()
            .args(["keygen", "-a", "ml-kem-768", "-o"])
            .arg(dir.join("key"))
            .assert()
            .success();
    }

    fn refused() -> impl Predicate<str> {
        predicate::str::contains("stderr is not a terminal")
            .and(predicate::str::contains("Pass --secret-file <path>"))
            .and(predicate::str::contains("Shared secret:").not())
    }

    #[test]
    fn test_decaps_without_secret_file_is_refused_when_stderr_is_captured() {
        let tmp = TempDir::new().unwrap();
        keygen(tmp.path());
        let ct_path = tmp.path().join("ct");
        let ss_path = tmp.path().join("ss");
        kylix()
            .args(["encaps", "--pub"])
            .arg(tmp.path().join("key.pub"))
            .arg("-o")
            .arg(&ct_path)
            .arg("--secret-file")
            .arg(&ss_path)
            .assert()
            .success();
        let secret = fs::read_to_string(&ss_path).unwrap();
        assert_eq!(secret.len(), 64);

        kylix()
            .args(["decaps", "--key"])
            .arg(tmp.path().join("key.sec"))
            .arg("-i")
            .arg(&ct_path)
            .assert()
            .failure()
            .stdout(predicate::str::is_empty())
            .stderr(refused().and(predicate::str::contains(secret).not()));
    }

    #[test]
    fn test_encaps_without_secret_file_is_refused_before_any_output() {
        let tmp = TempDir::new().unwrap();
        keygen(tmp.path());
        let ct_path = tmp.path().join("ct");
        fs::write(&ct_path, "existing").unwrap();

        kylix()
            .args(["encaps", "--pub"])
            .arg(tmp.path().join("key.pub"))
            .arg("-o")
            .arg(&ct_path)
            .assert()
            .failure()
            .stdout(predicate::str::is_empty())
            .stderr(refused());
        assert_eq!(fs::read_to_string(&ct_path).unwrap(), "existing");

        kylix()
            .args(["encaps", "--pub"])
            .arg(tmp.path().join("key.pub"))
            .assert()
            .failure()
            .stdout(predicate::str::is_empty())
            .stderr(refused());
        assert_eq!(file_names(tmp.path()), ["ct", "key.pub", "key.sec"]);
    }

    #[test]
    fn test_refusal_comes_before_reading_any_input() {
        let tmp = TempDir::new().unwrap();

        for (command, key_flag) in [("encaps", "--pub"), ("decaps", "--key")] {
            kylix()
                .args([command, key_flag])
                .arg(tmp.path().join("missing"))
                .assert()
                .failure()
                .stderr(refused().and(predicate::str::contains("Failed to read").not()));
        }
    }

    #[test]
    fn test_encaps_stdout_carries_only_the_ciphertext() {
        let tmp = TempDir::new().unwrap();
        keygen(tmp.path());
        let ss_encaps_path = tmp.path().join("ss_encaps");
        let ss_decaps_path = tmp.path().join("ss_decaps");

        let encaps = kylix()
            .args(["encaps", "--pub"])
            .arg(tmp.path().join("key.pub"))
            .arg("--secret-file")
            .arg(&ss_encaps_path)
            .assert()
            .success()
            .stderr(predicate::str::is_empty());
        let secret = fs::read_to_string(&ss_encaps_path).unwrap();
        let ciphertext = String::from_utf8(encaps.get_output().stdout.clone()).unwrap();
        assert_eq!(
            ciphertext.trim_end().len(),
            2 * 1088,
            "stdout must carry the hex ciphertext and nothing else"
        );
        assert!(!ciphertext.contains(&secret));

        kylix()
            .args(["decaps", "--key"])
            .arg(tmp.path().join("key.sec"))
            .arg("--secret-file")
            .arg(&ss_decaps_path)
            .write_stdin(ciphertext)
            .assert()
            .success()
            .stdout(predicate::str::is_empty())
            .stderr(predicate::str::is_empty());
        assert_eq!(fs::read_to_string(&ss_decaps_path).unwrap(), secret);
    }

    #[test]
    fn test_encaps_emits_no_ciphertext_when_the_secret_file_cannot_be_created() {
        let tmp = TempDir::new().unwrap();
        keygen(tmp.path());
        let ct_path = tmp.path().join("ct");
        let existing_dir = tmp.path().join("dir");
        fs::create_dir(&existing_dir).unwrap();

        for ss_path in [tmp.path().join("missing-dir").join("ss"), existing_dir] {
            kylix()
                .args(["encaps", "--pub"])
                .arg(tmp.path().join("key.pub"))
                .arg("-o")
                .arg(&ct_path)
                .arg("--secret-file")
                .arg(&ss_path)
                .assert()
                .failure();
            assert!(!ct_path.exists());

            kylix()
                .args(["encaps", "--pub"])
                .arg(tmp.path().join("key.pub"))
                .arg("--secret-file")
                .arg(&ss_path)
                .assert()
                .failure()
                .stdout(predicate::str::is_empty());
        }
        assert_eq!(file_names(tmp.path()), ["dir", "key.pub", "key.sec"]);
    }

    #[test]
    fn test_encaps_keeps_the_old_secret_file_when_the_ciphertext_cannot_be_written() {
        let tmp = TempDir::new().unwrap();
        keygen(tmp.path());
        let ct_path = tmp.path().join("ct");
        let ss_path = tmp.path().join("ss");
        fs::create_dir(&ct_path).unwrap();
        fs::write(&ss_path, "old").unwrap();

        kylix()
            .args(["encaps", "--pub"])
            .arg(tmp.path().join("key.pub"))
            .arg("-o")
            .arg(&ct_path)
            .arg("--secret-file")
            .arg(&ss_path)
            .assert()
            .failure()
            .stderr(predicate::str::contains("Failed to write ciphertext"));

        assert_eq!(fs::read_to_string(&ss_path).unwrap(), "old");
        assert_eq!(
            file_names(tmp.path()),
            ["ct", "key.pub", "key.sec", "ss"],
            "the uncommitted temp file must be removed"
        );
    }
}

mod output_path_guard {
    use super::*;
    use std::path::{Path, PathBuf};

    fn keygen(dir: &Path) {
        kylix()
            .args(["keygen", "-a", "ml-kem-768", "-o"])
            .arg(dir.join("key"))
            .assert()
            .success();
    }

    fn same_file(flag: &str) -> impl Predicate<str> {
        predicate::str::contains(format!("--secret-file and {flag} refer to the same file"))
    }

    fn aliases(dir: &Path, name: &str) -> Vec<PathBuf> {
        let mut aliases = vec![dir.join(name), dir.join(".").join(name)];
        if cfg!(any(windows, target_os = "macos")) {
            aliases.push(dir.join(name.to_uppercase()));
        }
        aliases
    }

    fn existing_aliases(dir: &Path, name: &str) -> Vec<PathBuf> {
        let mut paths = aliases(dir, name);
        paths.retain(|path| path.exists());
        let hard_link = dir.join(format!("{name}.hard"));
        fs::hard_link(dir.join(name), &hard_link).unwrap();
        paths.push(hard_link);
        #[cfg(unix)]
        {
            let symlink = dir.join(format!("{name}.sym"));
            std::os::unix::fs::symlink(dir.join(name), &symlink).unwrap();
            paths.push(symlink);
        }
        #[cfg(windows)]
        {
            let symlink = dir.join(format!("{name}.sym"));
            match std::os::windows::fs::symlink_file(dir.join(name), &symlink) {
                Ok(()) => paths.push(symlink),
                // Creating symlinks requires Developer Mode or the corresponding privilege.
                Err(err) if err.raw_os_error() == Some(1314) => {}
                Err(err) => panic!("cannot create test symlink: {err}"),
            }
        }
        paths
    }

    #[test]
    fn sign_preserves_the_key_and_message_when_output_aliases_either() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path();
        kylix()
            .current_dir(dir)
            .args(["keygen", "-a", "ml-dsa-44", "-o", "key"])
            .assert()
            .success();
        fs::write(dir.join("message"), b"original").unwrap();
        let key = fs::read(dir.join("key.sec")).unwrap();
        for (name, flag) in [("key.sec", "--key"), ("message", "--input")] {
            for alias in existing_aliases(dir, name) {
                kylix()
                    .current_dir(dir)
                    .args(["sign", "--key", "key.sec", "-i", "message", "-o"])
                    .arg(alias)
                    .assert()
                    .code(1)
                    .stderr(predicate::str::contains(format!(
                        "--output and {flag} refer to the same file"
                    )));
                assert!(fs::read(dir.join("key.sec")).unwrap() == key);
                assert_eq!(fs::read(dir.join("message")).unwrap(), b"original");
            }
        }
    }

    #[test]
    fn encaps_preserves_the_public_key_and_existing_secret_when_output_aliases_the_key() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path();
        keygen(dir);
        let key = fs::read(dir.join("key.pub")).unwrap();
        fs::write(dir.join("ss"), b"original").unwrap();
        for alias in existing_aliases(dir, "key.pub") {
            kylix()
                .current_dir(dir)
                .args(["encaps", "--pub", "key.pub", "--secret-file", "ss", "-o"])
                .arg(alias)
                .assert()
                .code(1)
                .stderr(predicate::str::contains(
                    "--output and --pub refer to the same file",
                ));
            assert_eq!(fs::read(dir.join("key.pub")).unwrap(), key);
            assert_eq!(fs::read(dir.join("ss")).unwrap(), b"original");
        }
    }

    #[test]
    fn encaps_truncates_an_unrelated_existing_output() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path();
        keygen(dir);
        fs::write(dir.join("ct"), vec![b'x'; 4096]).unwrap();
        kylix()
            .current_dir(dir)
            .args([
                "encaps",
                "--pub",
                "key.pub",
                "--secret-file",
                "ss",
                "-o",
                "ct",
            ])
            .assert()
            .success();
        assert_eq!(fs::metadata(dir.join("ct")).unwrap().len(), 2 * 1088);
    }

    #[test]
    fn test_decaps_secret_file_must_not_be_the_key_or_the_ciphertext() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path();
        keygen(dir);
        kylix()
            .args(["encaps", "--pub"])
            .arg(dir.join("key.pub"))
            .arg("-o")
            .arg(dir.join("ct"))
            .arg("--secret-file")
            .arg(dir.join("ss"))
            .assert()
            .success();
        let key = fs::read(dir.join("key.sec")).unwrap();
        let ciphertext = fs::read(dir.join("ct")).unwrap();

        for (name, flag) in [("key.sec", "--key"), ("ct", "--input")] {
            for alias in aliases(dir, name) {
                kylix()
                    .args(["decaps", "--key"])
                    .arg(dir.join("key.sec"))
                    .arg("-i")
                    .arg(dir.join("ct"))
                    .arg("--secret-file")
                    .arg(&alias)
                    .assert()
                    .failure()
                    .stderr(same_file(flag));
            }
        }

        assert!(fs::read(dir.join("key.sec")).unwrap() == key);
        assert!(fs::read(dir.join("ct")).unwrap() == ciphertext);
        assert_eq!(file_names(dir), ["ct", "key.pub", "key.sec", "ss"]);
    }

    #[test]
    fn test_encaps_secret_file_must_not_be_the_public_key_or_the_ciphertext() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path();
        keygen(dir);
        let public_key = fs::read(dir.join("key.pub")).unwrap();

        for (name, flag) in [("key.pub", "--pub"), ("ct", "--output")] {
            for alias in aliases(dir, name) {
                kylix()
                    .args(["encaps", "--pub"])
                    .arg(dir.join("key.pub"))
                    .arg("-o")
                    .arg(dir.join("ct"))
                    .arg("--secret-file")
                    .arg(&alias)
                    .assert()
                    .failure()
                    .stderr(same_file(flag));
            }
        }

        assert!(fs::read(dir.join("key.pub")).unwrap() == public_key);
        assert_eq!(file_names(dir), ["key.pub", "key.sec"]);
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn test_encaps_rechecks_the_secret_file_once_the_ciphertext_exists() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path();
        keygen(dir);

        // Neither alias of the ciphertext file resolves to it before that file exists.
        #[cfg(windows)]
        let (secret_file, ciphertext_file, expected_files) = (
            dir.join("ct."),
            dir.join("ct"),
            ["ct", "key.pub", "key.sec"],
        );
        #[cfg(unix)]
        let (secret_file, ciphertext_file, expected_files) = {
            std::os::unix::fs::symlink(dir.join("ss"), dir.join("ct")).unwrap();
            (
                dir.join("ss"),
                dir.join("ss"),
                ["ct", "key.pub", "key.sec", "ss"],
            )
        };

        kylix()
            .args(["encaps", "--pub"])
            .arg(dir.join("key.pub"))
            .arg("-o")
            .arg(dir.join("ct"))
            .arg("--secret-file")
            .arg(&secret_file)
            .assert()
            .failure()
            .stderr(same_file("--output"));

        assert_eq!(
            fs::read_to_string(&ciphertext_file).unwrap().len(),
            2 * 1088,
            "the ciphertext must not be replaced by the shared secret"
        );
        assert_eq!(file_names(dir), expected_files);
    }
}

mod secret_key_decode_errors {
    use super::*;
    use std::path::Path;

    const BAD_CHARACTER: char = '!';
    const BAD_CHARACTER_OFFSET: usize = 100;

    fn keygen_corrupted(dir: &Path, algo: &str, format: &str) {
        kylix()
            .args(["keygen", "-a", algo, "-f", format, "-o"])
            .arg(dir.join("key"))
            .assert()
            .success();
        let key_path = dir.join("key.sec");
        let mut key = fs::read_to_string(&key_path).unwrap();
        key.replace_range(
            BAD_CHARACTER_OFFSET..=BAD_CHARACTER_OFFSET,
            &BAD_CHARACTER.to_string(),
        );
        fs::write(&key_path, key).unwrap();
    }

    fn quotes_the_key() -> impl Predicate<str> {
        predicate::str::contains(BAD_CHARACTER)
            .or(predicate::str::contains(format!(
                "{}",
                BAD_CHARACTER as u32
            )))
            .or(predicate::str::contains("symbol"))
            .or(predicate::str::contains("offset"))
            .or(predicate::str::contains("position"))
    }

    #[test]
    fn test_secret_key_decode_errors_do_not_quote_the_key() {
        let commands: [(&str, &str, &[&str]); 2] = [
            ("ml-kem-768", "decaps", &["--secret-file", "ss"]),
            ("ml-dsa-44", "sign", &["-o", "sig"]),
        ];

        for (algo, command, outputs) in commands {
            for format in ["hex", "base64", "pem"] {
                let tmp = TempDir::new().unwrap();
                keygen_corrupted(tmp.path(), algo, format);

                let flag_sets: [&[&str]; 3] =
                    [&["--format", format], &["--key-format", format], &[]];
                for flags in flag_sets {
                    kylix()
                        .current_dir(tmp.path())
                        .arg(command)
                        .args(flags)
                        .args(["--key", "key.sec", "-i", "input"])
                        .args(outputs)
                        .assert()
                        .failure()
                        .stderr(predicate::str::contains("decode").and(quotes_the_key().not()));
                }
            }
        }
    }
}

mod pem_label_check {
    use super::*;
    use std::path::Path;

    const DSA_PUBLIC: &[&str] = &["ML-DSA PUBLIC KEY", "SLH-DSA PUBLIC KEY"];
    const DSA_SECRET: &[&str] = &["ML-DSA SECRET KEY", "SLH-DSA SECRET KEY"];

    fn keygen_pem(dir: &Path, name: &str, algo: &str) {
        kylix()
            .args(["keygen", "-f", "pem", "-a", algo, "-o"])
            .arg(dir.join(name))
            .assert()
            .success();
    }

    fn encaps_pem(dir: &Path) {
        kylix()
            .args(["encaps", "-f", "pem", "--pub"])
            .arg(dir.join("kem.pub"))
            .arg("-o")
            .arg(dir.join("ct"))
            .arg("--secret-file")
            .arg(dir.join("ss"))
            .assert()
            .success();
    }

    fn sign(dir: &Path, key: &str, extra: &[&str]) -> Command {
        let mut cmd = kylix();
        cmd.arg("sign")
            .args(extra)
            .arg("--key")
            .arg(dir.join(key))
            .arg("-i")
            .arg(dir.join("msg"))
            .arg("-o")
            .arg(dir.join("sig"));
        cmd
    }

    fn verify(dir: &Path, key: &str, signature: &str) -> Command {
        let mut cmd = kylix();
        cmd.arg("verify")
            .arg("--pub")
            .arg(dir.join(key))
            .arg("-i")
            .arg(dir.join("msg"))
            .arg("-s")
            .arg(dir.join(signature));
        cmd
    }

    fn decaps(dir: &Path, key: &str, ciphertext: &str) -> Command {
        let mut cmd = kylix();
        cmd.arg("decaps")
            .arg("--key")
            .arg(dir.join(key))
            .arg("-i")
            .arg(dir.join(ciphertext))
            .arg("--secret-file")
            .arg(dir.join("ss.out"));
        cmd
    }

    fn encaps(dir: &Path, key: &str) -> Command {
        let mut cmd = kylix();
        cmd.arg("encaps")
            .arg("--pub")
            .arg(dir.join(key))
            .arg("--secret-file")
            .arg(dir.join("ss.out"));
        cmd
    }

    fn assert_wrong_label(mut cmd: Command, expected: &[&str], found: &str) {
        let output = cmd.assert().failure();
        let stderr = String::from_utf8_lossy(&output.get_output().stderr).into_owned();
        let expected = expected
            .iter()
            .map(|label| format!("'{label}'"))
            .collect::<Vec<_>>()
            .join(" or ");
        let message = format!("expected {expected}, found '{found}'");
        assert!(
            stderr.contains(&message),
            "stderr should contain \"{message}\", got: {stderr}"
        );
    }

    fn relabel(dir: &Path, from: &str, to: &str, old: &str, new: &str) {
        let pem = fs::read_to_string(dir.join(from)).unwrap();
        assert!(pem.contains(old));
        fs::write(dir.join(to), pem.replace(old, new)).unwrap();
    }

    #[test]
    fn test_public_key_is_rejected_as_secret_key() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path();
        fs::write(dir.join("msg"), b"message").unwrap();
        keygen_pem(dir, "kem", "ml-kem-768");
        keygen_pem(dir, "slh256", "slh-dsa-shake-256f");
        encaps_pem(dir);

        // A 64-byte SLH-DSA-256 public key has the size of an SLH-DSA-128 secret key.
        assert_wrong_label(
            sign(dir, "slh256.pub", &["--algo", "slh-dsa-shake-128f"]),
            DSA_SECRET,
            "SLH-DSA PUBLIC KEY",
        );
        assert!(!dir.join("sig").exists());
        assert_wrong_label(
            decaps(dir, "kem.pub", "ct"),
            &["ML-KEM SECRET KEY"],
            "ML-KEM PUBLIC KEY",
        );
    }

    #[test]
    fn test_secret_key_is_rejected_as_public_key() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path();
        fs::write(dir.join("msg"), b"message").unwrap();
        keygen_pem(dir, "kem", "ml-kem-768");
        keygen_pem(dir, "dsa", "ml-dsa-44");
        sign(dir, "dsa.sec", &["-f", "pem"]).assert().success();

        assert_wrong_label(
            encaps(dir, "kem.sec"),
            &["ML-KEM PUBLIC KEY"],
            "ML-KEM SECRET KEY",
        );
        assert_wrong_label(
            verify(dir, "dsa.sec", "sig"),
            DSA_PUBLIC,
            "ML-DSA SECRET KEY",
        );
    }

    #[test]
    fn test_keys_ciphertexts_signatures_and_secrets_are_not_interchangeable() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path();
        fs::write(dir.join("msg"), b"message").unwrap();
        keygen_pem(dir, "kem", "ml-kem-768");
        keygen_pem(dir, "dsa", "ml-dsa-44");
        encaps_pem(dir);

        assert_wrong_label(
            decaps(dir, "ct", "ct"),
            &["ML-KEM SECRET KEY"],
            "ML-KEM CIPHERTEXT",
        );
        assert_wrong_label(
            decaps(dir, "ss", "ct"),
            &["ML-KEM SECRET KEY"],
            "SHARED SECRET",
        );
        assert_wrong_label(
            decaps(dir, "kem.sec", "kem.pub"),
            &["ML-KEM CIPHERTEXT"],
            "ML-KEM PUBLIC KEY",
        );
        assert_wrong_label(
            verify(dir, "dsa.pub", "dsa.pub"),
            &["ML-DSA SIGNATURE"],
            "ML-DSA PUBLIC KEY",
        );
    }

    #[test]
    fn test_wrong_algorithm_family_is_rejected() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path();
        fs::write(dir.join("msg"), b"message").unwrap();
        keygen_pem(dir, "kem", "ml-kem-768");
        keygen_pem(dir, "dsa", "ml-dsa-44");
        encaps_pem(dir);
        sign(dir, "dsa.sec", &["-f", "pem"]).assert().success();

        assert_wrong_label(
            verify(dir, "kem.pub", "sig"),
            DSA_PUBLIC,
            "ML-KEM PUBLIC KEY",
        );
        assert_wrong_label(sign(dir, "kem.sec", &[]), DSA_SECRET, "ML-KEM SECRET KEY");
        assert_wrong_label(
            decaps(dir, "dsa.sec", "ct"),
            &["ML-KEM SECRET KEY"],
            "ML-DSA SECRET KEY",
        );

        // Right size for ML-DSA-44, wrong family in the label: only detectable once the
        // algorithm is known.
        relabel(dir, "dsa.sec", "relabelled.sec", "ML-DSA", "SLH-DSA");
        relabel(dir, "dsa.pub", "relabelled.pub", "ML-DSA", "SLH-DSA");
        relabel(dir, "sig", "relabelled.sig", "ML-DSA", "SLH-DSA");
        assert_wrong_label(
            sign(dir, "relabelled.sec", &[]),
            &["ML-DSA SECRET KEY"],
            "SLH-DSA SECRET KEY",
        );
        assert_wrong_label(
            verify(dir, "relabelled.pub", "sig"),
            &["ML-DSA PUBLIC KEY"],
            "SLH-DSA PUBLIC KEY",
        );
        assert_wrong_label(
            verify(dir, "dsa.pub", "relabelled.sig"),
            &["ML-DSA SIGNATURE"],
            "SLH-DSA SIGNATURE",
        );

        let mut explicit = verify(dir, "dsa.pub", "relabelled.sig");
        explicit.args(["-f", "pem"]);
        assert_wrong_label(explicit, &["ML-DSA SIGNATURE"], "SLH-DSA SIGNATURE");
    }

    #[test]
    fn test_reported_label_is_length_bounded() {
        let tmp = TempDir::new().unwrap();
        let label = "A".repeat(300);
        fs::write(
            tmp.path().join("key.pub"),
            format!("-----BEGIN {label}-----\nAAAA\n-----END {label}-----\n"),
        )
        .unwrap();

        assert_wrong_label(
            encaps(tmp.path(), "key.pub"),
            &["ML-KEM PUBLIC KEY"],
            &format!("{}...", "A".repeat(64)),
        );
    }

    #[test]
    fn test_slh_dsa_pem_roundtrip() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path();
        fs::write(dir.join("msg"), b"message").unwrap();
        keygen_pem(dir, "slh", "slh-dsa-shake-128f");

        sign(
            dir,
            "slh.sec",
            &["--algo", "slh-dsa-shake-128f", "-f", "pem"],
        )
        .assert()
        .success();
        assert!(fs::read_to_string(dir.join("sig"))
            .unwrap()
            .starts_with("-----BEGIN SLH-DSA SIGNATURE-----"));
        verify(dir, "slh.pub", "sig")
            .args(["--algo", "slh-dsa-shake-128f"])
            .assert()
            .success();
        verify(dir, "slh.pub", "sig")
            .args(["--algo", "slh-dsa-shake-128f", "-f", "pem"])
            .assert()
            .success();
    }
}

mod format_confusion {
    use super::*;

    fn sign(dir: &std::path::Path, algo: &str, flag: &str) -> Command {
        let mut cmd = kylix();
        cmd.args(["sign", "--algo", algo, flag, "base64", "--key"])
            .arg(dir.join("key.sec"))
            .arg("-i")
            .arg(dir.join("msg"))
            .arg("-o")
            .arg(dir.join("sig"));
        cmd
    }

    #[test]
    fn test_hex_looking_base64_key_is_accepted() {
        let tmp = TempDir::new().unwrap();
        fs::write(tmp.path().join("msg"), b"message").unwrap();
        // 4032 zero bytes, the size of an ML-DSA-65 secret key, are 5376 'A's in base64.
        fs::write(tmp.path().join("key.sec"), "A".repeat(5376)).unwrap();

        for flag in ["--key-format", "--format"] {
            sign(tmp.path(), "ml-dsa-65", flag).assert().success();
        }
    }

    #[test]
    fn test_hex_key_with_explicit_base64_fails_with_hex_hint() {
        let tmp = TempDir::new().unwrap();
        fs::write(tmp.path().join("msg"), b"message").unwrap();
        kylix()
            .args(["keygen", "-a", "slh-dsa-shake-128f", "-o"])
            .arg(tmp.path().join("key"))
            .assert()
            .success();
        kylix()
            .args(["keygen", "-a", "ml-kem-768", "-o"])
            .arg(tmp.path().join("kem"))
            .assert()
            .success();
        let hex_hint = |size_error: &str, hint: &str| {
            predicate::str::contains("looks like hex")
                .and(predicate::str::contains(hint))
                .and(predicate::str::contains(size_error))
        };

        for (flag, hint) in [
            ("--key-format", "Pass --key-format hex"),
            ("--format", "Pass --format hex"),
        ] {
            sign(tmp.path(), "slh-dsa-shake-128f", flag)
                .assert()
                .failure()
                .stderr(hex_hint("Key size 96 bytes does not match algorithm", hint));
        }
        kylix()
            .args(["encaps", "--key-format", "base64", "--pub"])
            .arg(tmp.path().join("kem.pub"))
            .arg("--secret-file")
            .arg(tmp.path().join("ss"))
            .assert()
            .failure()
            .stderr(hex_hint(
                "Unknown public key size: 1776 bytes",
                "Pass --key-format hex",
            ));
    }

    #[test]
    fn test_unknown_key_size_hints_at_format_flags() {
        let tmp = TempDir::new().unwrap();
        let key_path = tmp.path().join("key.pub");
        fs::write(&key_path, "00".repeat(10)).unwrap();

        kylix()
            .args(["encaps", "--pub"])
            .arg(&key_path)
            .arg("--secret-file")
            .arg(tmp.path().join("ss"))
            .assert()
            .failure()
            .stderr(
                predicate::str::contains("Unknown public key size: 10 bytes")
                    .and(predicate::str::contains("--key-format")),
            );
    }
}

mod signature_algorithm_argument {
    use super::*;

    #[test]
    fn test_sign_and_verify_reject_kem_algorithms_before_reading_files() {
        let tmp = TempDir::new().unwrap();
        let missing = tmp.path().join("missing");
        let rejected = || {
            predicate::str::contains("invalid value 'ml-kem-768'")
                .and(predicate::str::contains("ml-dsa-65"))
                .and(predicate::str::contains("slh-dsa-shake-128f"))
        };

        kylix()
            .args(["sign", "--algo", "ml-kem-768", "--key"])
            .arg(&missing)
            .arg("-i")
            .arg(&missing)
            .arg("-o")
            .arg(tmp.path().join("sig"))
            .assert()
            .failure()
            .stderr(rejected());
        kylix()
            .args(["verify", "--algo", "ml-kem-768", "--pub"])
            .arg(&missing)
            .arg("-i")
            .arg(&missing)
            .arg("-s")
            .arg(&missing)
            .assert()
            .failure()
            .stderr(rejected());
    }
}
