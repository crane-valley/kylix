mod common;

use assert_cmd::Command;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use common::write_old_key_pair;
use kylix_pqc::keys::{Algorithm, Family, PrivateKey, PublicKey};
use predicates::prelude::*;
use std::fs;
use std::path::Path;
use tempfile::TempDir;

const SHA2_128F_NUMBER: u8 = 21;
const UNASSIGNED_NUMBER: u8 = 127;
const KEY_AND_ARTIFACT_FORMATS: [(&str, &str); 3] =
    [("pem", "hex"), ("hex", "base64"), ("base64", "pem")];
const OLD_FORMAT_NOTICE: &str = "file is in the old Kylix format";

fn generate(algorithm: Algorithm) -> PrivateKey {
    PrivateKey::generate(algorithm, &mut rand::rng()).unwrap()
}

fn cli_name(algorithm: Algorithm) -> String {
    algorithm.as_str().to_lowercase()
}

fn workdir() -> TempDir {
    let tmp = TempDir::new().unwrap();
    fs::write(tmp.path().join("msg"), b"message").unwrap();
    tmp
}

fn write_pair(dir: &Path, key: &PrivateKey) {
    fs::write(dir.join("key.sec"), key.to_pem().as_bytes()).unwrap();
    fs::write(dir.join("key.pub"), key.public_key().to_pem()).unwrap();
}

fn kylix(dir: &Path, args: &[&str]) -> Command {
    #[allow(deprecated)]
    let mut cmd = Command::cargo_bin("kylix").unwrap();
    cmd.current_dir(dir).args(args);
    cmd
}

fn sign(dir: &Path) -> Command {
    kylix(dir, &["sign", "--key", "key.sec", "-i", "msg", "-o", "sig"])
}

fn verify(dir: &Path) -> Command {
    kylix(
        dir,
        &["verify", "--pub", "key.pub", "-i", "msg", "-s", "sig"],
    )
}

fn encaps(dir: &Path) -> Command {
    kylix(
        dir,
        &[
            "encaps",
            "--pub",
            "key.pub",
            "-o",
            "ct",
            "--secret-file",
            "ss",
        ],
    )
}

fn decaps(dir: &Path) -> Command {
    kylix(
        dir,
        &[
            "decaps",
            "--key",
            "key.sec",
            "-i",
            "ct",
            "--secret-file",
            "ss.out",
        ],
    )
}

fn pem(label: &str, der: &[u8]) -> String {
    let body = BASE64.encode(der);
    let lines: Vec<&str> = body
        .as_bytes()
        .chunks(64)
        .map(|line| std::str::from_utf8(line).unwrap())
        .collect();
    format!(
        "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
        lines.join("\n")
    )
}

fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
    let len = contents.len();
    let mut out = match len {
        0..=0x7f => vec![tag, len as u8],
        0x80..=0xff => vec![tag, 0x81, len as u8],
        _ => vec![tag, 0x82, (len >> 8) as u8, len as u8],
    };
    out.extend_from_slice(contents);
    out
}

fn seed_and_expanded_der(key: &PrivateKey, expanded: &[u8]) -> Vec<u8> {
    let version_and_algorithm = &key.to_der()[2..18];
    let both = [tlv(0x04, key.seed().unwrap()), tlv(0x04, expanded)].concat();
    let field = tlv(0x04, &tlv(0x30, &both));
    tlv(0x30, &[version_and_algorithm, &field].concat())
}

fn with_algorithm_number(mut der: Vec<u8>, algorithm: Algorithm, number: u8) -> Vec<u8> {
    let mut arcs = algorithm
        .oid()
        .rsplit('.')
        .map(|arc| arc.parse::<u8>().unwrap());
    let (old, set) = (arcs.next().unwrap(), arcs.next().unwrap());
    let oid = [0x65, 0x03, 0x04, set, old];
    let start = der.windows(oid.len()).position(|w| w == oid).unwrap();
    der[start + oid.len() - 1] = number;
    der
}

fn assert_refused(mut cmd: Command, dir: &Path, key_file: &str, message: &str) {
    let assert = cmd
        .assert()
        .code(1)
        .stdout(predicate::str::is_empty())
        .stderr(predicate::str::contains(message));
    let stderr = String::from_utf8_lossy(&assert.get_output().stderr).into_owned();
    let key = fs::read_to_string(dir.join(key_file)).unwrap();
    for line in key.lines().filter(|line| !line.starts_with("-----")) {
        for part in line.as_bytes().windows(8) {
            let part = std::str::from_utf8(part).unwrap();
            assert!(!stderr.contains(part), "stderr quotes the key: {stderr}");
        }
    }
    for output in ["sig", "ct", "ss", "ss.out"] {
        assert!(!dir.join(output).exists(), "{output} was written");
    }
}

fn sets_of(family: Family) -> impl Iterator<Item = Algorithm> {
    Algorithm::ALL
        .iter()
        .copied()
        .filter(move |set| set.family() == family && !set.as_str().contains("SHA2"))
}

fn test_signature_family(family: Family) {
    for set in sets_of(family) {
        let tmp = workdir();
        let dir = tmp.path();
        let key = generate(set);
        write_pair(dir, &key);
        sign(dir)
            .arg("--verbose")
            .assert()
            .success()
            .stderr(predicate::str::contains(format!(
                "Detected algorithm: {set}\n"
            )));
        verify(dir).assert().success();
        verify(dir)
            .args(["--algo", &cli_name(set)])
            .assert()
            .success();

        let der = key.public_key().to_der();
        for text in [hex::encode(&der), BASE64.encode(&der)] {
            fs::write(dir.join("key.pub"), text).unwrap();
            verify(dir).assert().success();
        }

        fs::write(dir.join("msg"), b"another message").unwrap();
        verify(dir).assert().failure();
    }
}

#[test]
fn ml_dsa_keys_name_their_algorithm() {
    test_signature_family(Family::MlDsa);
}

#[test]
fn slh_dsa_keys_name_their_algorithm() {
    test_signature_family(Family::SlhDsa);
}

#[test]
fn ml_kem_keys_name_their_algorithm() {
    for set in [
        Algorithm::MlKem512,
        Algorithm::MlKem768,
        Algorithm::MlKem1024,
    ] {
        let tmp = workdir();
        let dir = tmp.path();
        let key = generate(set);
        write_pair(dir, &key);
        let der = key.public_key().to_der();
        for text in [
            key.public_key().to_pem(),
            hex::encode(&der),
            BASE64.encode(&der),
        ] {
            fs::write(dir.join("key.pub"), text).unwrap();
            encaps(dir).assert().success();
            decaps(dir).assert().success();
            assert_eq!(
                fs::read(dir.join("ss")).unwrap(),
                fs::read(dir.join("ss.out")).unwrap()
            );
        }
    }
}

#[test]
fn private_keys_are_read_in_every_form_and_encoding() {
    for set in [
        Algorithm::MlKem512,
        Algorithm::MlDsa44,
        Algorithm::SlhDsaShake128f,
    ] {
        let tmp = workdir();
        let dir = tmp.path();
        let key = generate(set);
        write_pair(dir, &key);
        if set.family() == Family::MlKem {
            encaps(dir).assert().success();
        }
        let expanded = PrivateKey::from_bytes(set, key.as_bytes()).unwrap();
        let mut ders = vec![key.to_der().to_vec(), expanded.to_der().to_vec()];
        if key.seed().is_some() {
            ders.push(seed_and_expanded_der(&key, key.as_bytes()));
        }
        ders.dedup();
        for der in ders {
            for (format, text) in [
                ("pem", pem("PRIVATE KEY", &der)),
                ("hex", hex::encode(&der)),
                ("base64", BASE64.encode(&der)),
            ] {
                fs::write(dir.join("key.sec"), text).unwrap();
                for flags in [&["--key-format", format][..], &[]] {
                    if set.family() == Family::MlKem {
                        decaps(dir).args(flags).assert().success();
                        assert_eq!(
                            fs::read(dir.join("ss")).unwrap(),
                            fs::read(dir.join("ss.out")).unwrap()
                        );
                    } else {
                        sign(dir).args(flags).assert().success();
                        verify(dir).assert().success();
                    }
                }
            }
        }
    }
}

#[test]
fn contradicting_algo_is_refused_before_the_message_is_read() {
    for (set, algo) in [
        (Algorithm::SlhDsaShake128s, Algorithm::SlhDsaShake128f),
        (Algorithm::SlhDsaShake128f, Algorithm::SlhDsaShake128s),
        (Algorithm::MlDsa44, Algorithm::MlDsa65),
        (Algorithm::MlDsa44, Algorithm::SlhDsaShake128s),
    ] {
        let tmp = workdir();
        let dir = tmp.path();
        write_pair(dir, &generate(set));
        fs::remove_file(dir.join("msg")).unwrap();
        for (mut cmd, file, what) in [
            (sign(dir), "key.sec", "signing key"),
            (verify(dir), "key.pub", "public key"),
        ] {
            cmd.args(["--algo", &cli_name(algo)]);
            let message = format!("The {what} is an {set} key, but --algo names {algo}.");
            assert_refused(cmd, dir, file, &message);
        }
    }
}

fn assert_key_refused(
    command: fn(&Path) -> Command,
    file: &str,
    pem_label: &str,
    der: &[u8],
    der_message: &str,
    pem_message: &str,
) {
    let tmp = workdir();
    let dir = tmp.path();
    for (text, message) in [
        (hex::encode(der), der_message),
        (BASE64.encode(der), der_message),
        (pem(pem_label, der), pem_message),
    ] {
        fs::write(dir.join(file), text).unwrap();
        assert_refused(command(dir), dir, file, message);
    }
}

#[test]
fn key_of_the_other_role_is_refused_in_every_encoding() {
    for (set, public_command, private_command) in [
        (
            Algorithm::MlKem512,
            encaps as fn(&Path) -> Command,
            decaps as fn(&Path) -> Command,
        ),
        (Algorithm::MlDsa44, verify, sign),
    ] {
        let key = generate(set);
        assert_key_refused(
            private_command,
            "key.sec",
            "PUBLIC KEY",
            &key.public_key().to_der(),
            "file contains a public key.",
            "SECRET KEY', found 'PUBLIC KEY'",
        );
        assert_key_refused(
            public_command,
            "key.pub",
            "PRIVATE KEY",
            &key.to_der(),
            "The public key file contains a private key.",
            "PUBLIC KEY', found 'PRIVATE KEY'",
        );
    }
}

#[test]
fn key_of_another_family_is_refused_in_every_encoding() {
    for (set, needed, public_command, private_command) in [
        (
            Algorithm::MlDsa44,
            "ML-KEM",
            encaps as fn(&Path) -> Command,
            decaps as fn(&Path) -> Command,
        ),
        (Algorithm::MlKem512, "ML-DSA or SLH-DSA", verify, sign),
    ] {
        let key = generate(set);
        let message = format!("key is an {set} key, but this command needs an {needed} key.");
        let public = key.public_key().to_der();
        assert_key_refused(
            public_command,
            "key.pub",
            "PUBLIC KEY",
            &public,
            &message,
            &message,
        );
        let private = key.to_der();
        assert_key_refused(
            private_command,
            "key.sec",
            "PRIVATE KEY",
            &private,
            &message,
            &message,
        );
    }
}

#[test]
fn unusable_standard_keys_are_refused_with_the_reason() {
    let tmp = workdir();
    let dir = tmp.path();
    let set = Algorithm::SlhDsaShake128f;
    let der = generate(set).to_der().to_vec();
    let sha2 = with_algorithm_number(der.clone(), set, SHA2_128F_NUMBER);
    let unknown = with_algorithm_number(der.clone(), set, UNASSIGNED_NUMBER);
    let mut trailing = der.clone();
    trailing.push(0);
    let truncated = &der[..der.len() - 1];

    for (key, message) in [
        (
            &sha2[..],
            "The signing key is an SLH-DSA-SHA2-128f key, which kylix does not support.",
        ),
        (
            &unknown[..],
            "The signing key names an algorithm that kylix does not support.",
        ),
        (&trailing[..], "Invalid signing key: "),
        (truncated, "Invalid signing key: "),
    ] {
        for text in [
            hex::encode(key),
            BASE64.encode(key),
            pem("PRIVATE KEY", key),
        ] {
            fs::write(dir.join("key.sec"), text).unwrap();
            assert_refused(sign(dir), dir, "key.sec", message);
        }
    }

    fs::write(dir.join("key.sec"), hex::encode(pem("PRIVATE KEY", &der))).unwrap();
    assert_refused(sign(dir), dir, "key.sec", "Unknown signing key size");

    fs::write(dir.join("key.sec"), pem("ENCRYPTED PRIVATE KEY", &der)).unwrap();
    assert_refused(
        sign(dir),
        dir,
        "key.sec",
        "found 'ENCRYPTED PRIVATE KEY'. Encrypted keys are not supported",
    );
}

#[test]
fn private_key_with_the_seed_of_another_key_is_refused() {
    let tmp = workdir();
    let dir = tmp.path();
    let (key, other) = (generate(Algorithm::MlDsa44), generate(Algorithm::MlDsa44));
    let der = seed_and_expanded_der(&key, other.as_bytes());
    fs::write(dir.join("key.sec"), pem("PRIVATE KEY", &der)).unwrap();
    assert_refused(sign(dir), dir, "key.sec", "Invalid signing key: ");
}

#[test]
fn malformed_pem_is_refused_without_quoting_the_key() {
    let tmp = workdir();
    let dir = tmp.path();
    let good = generate(Algorithm::MlDsa44).to_pem().to_string();
    let mut bad_character = good.clone();
    bad_character.replace_range(40..41, "!");
    for text in [
        bad_character,
        good.replace("END PRIVATE", "END PUBLIC"),
        good.clone() + "text after the key",
    ] {
        fs::write(dir.join("key.sec"), text).unwrap();
        let cmd = sign(dir);
        assert_refused(cmd, dir, "key.sec", "Invalid signing key: invalid PEM\n");
    }
}

#[test]
fn hex_key_of_a_foreign_algorithm_is_not_read_as_an_old_key() {
    let ed25519 = tlv(0x30, &tlv(0x06, &[0x2b, 0x65, 0x70]));
    let private = tlv(
        0x30,
        &[
            &[0x02, 0x01, 0x00],
            &ed25519[..],
            &tlv(0x04, &tlv(0x04, &[7; 32])),
        ]
        .concat(),
    );
    let public = tlv(0x30, &[ed25519, tlv(0x03, &[0; 33])].concat());
    let pbes2 = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d];
    let pbes2 = tlv(0x30, &[tlv(0x06, &pbes2), tlv(0x30, &[])].concat());
    let encrypted = tlv(0x30, &[pbes2, tlv(0x04, &[7; 48])].concat());
    assert_eq!(private.len(), Algorithm::SlhDsaShake192f.public_key_size());

    let unknown = "names an algorithm that kylix does not support.";
    type NewCommand = fn(&Path) -> Command;
    for (command, file, der, message) in [
        (
            verify as NewCommand,
            "key.pub",
            private,
            "The public key file contains a private key.",
        ),
        (verify, "key.pub", public, unknown),
        (
            sign,
            "key.sec",
            encrypted,
            "The signing key is not an unencrypted private key",
        ),
    ] {
        let tmp = workdir();
        let dir = tmp.path();
        fs::write(dir.join(file), hex::encode(der)).unwrap();
        let mut cmd = command(dir);
        cmd.args(["--algo", "slh-dsa-shake-192f"]);
        assert_refused(cmd, dir, file, message);
    }
}

#[test]
fn damaged_standard_key_of_an_old_key_size_is_not_read_as_an_old_key() {
    let tmp = workdir();
    let dir = tmp.path();
    let der = generate(Algorithm::SlhDsaShake128f).public_key().to_der();
    let shorter = der[..Algorithm::SlhDsaShake192f.public_key_size()].to_vec();
    let mut longer = der.clone();
    longer.resize(Algorithm::SlhDsaShake256f.public_key_size(), 0);
    for (key, algo) in [
        (shorter, "slh-dsa-shake-192f"),
        (longer, "slh-dsa-shake-256f"),
    ] {
        fs::write(dir.join("key.pub"), hex::encode(key)).unwrap();
        let mut cmd = verify(dir);
        cmd.args(["--algo", algo]);
        assert_refused(cmd, dir, "key.pub", "Invalid public key: ");
    }
}

#[test]
fn slh_dsa_key_with_the_identifier_of_another_set_is_refused() {
    let tmp = workdir();
    let dir = tmp.path();
    let (from, to) = (Algorithm::SlhDsaShake128s, Algorithm::SlhDsaShake128f);
    let number = to.oid().rsplit('.').next().unwrap().parse().unwrap();
    let der = with_algorithm_number(generate(from).to_der().to_vec(), from, number);
    fs::write(dir.join("key.sec"), pem("PRIVATE KEY", &der)).unwrap();
    assert_refused(
        sign(dir),
        dir,
        "key.sec",
        &format!("The signing key does not match {to}"),
    );
}

#[test]
fn old_ml_dsa_key_that_differs_from_fips_204_still_signs() {
    let tmp = workdir();
    let dir = tmp.path();
    let old = include_str!("fixtures/old_ml_dsa_44.sec");
    let bytes = hex::decode(old.trim()).unwrap();
    assert!(PrivateKey::from_bytes(Algorithm::MlDsa44, &bytes).is_err());
    fs::write(dir.join("key.sec"), old).unwrap();
    fs::write(
        dir.join("key.pub"),
        include_str!("fixtures/old_ml_dsa_44.pub"),
    )
    .unwrap();
    sign(dir).assert().success();
    verify(dir).assert().success();
}

fn keygen(dir: &Path, set: Algorithm, flags: &[&str]) {
    kylix(dir, &["keygen", "-a", &cli_name(set), "-o", "key"])
        .args(flags)
        .assert()
        .success()
        .stderr(predicate::str::is_empty());
}

fn decode_standard(text: &str, format: &str, label: &str) -> Vec<u8> {
    match format {
        "hex" => hex::decode(text).unwrap(),
        "base64" => BASE64.decode(text).unwrap(),
        _ => {
            assert!(text.starts_with(&format!("-----BEGIN {label}-----\n")));
            assert!(text.ends_with(&format!("\n-----END {label}-----\n")));
            let body: String = text.lines().filter(|l| !l.starts_with("-----")).collect();
            BASE64.decode(body).unwrap()
        }
    }
}

fn assert_standard_pair(dir: &Path, set: Algorithm, format: &str) {
    let private = fs::read_to_string(dir.join("key.sec")).unwrap();
    let private_der = decode_standard(&private, format, "PRIVATE KEY");
    let public = fs::read_to_string(dir.join("key.pub")).unwrap();
    let public_der = decode_standard(&public, format, "PUBLIC KEY");

    let key = PrivateKey::from_der(&private_der).unwrap();
    assert_eq!(key.algorithm(), set);
    assert_eq!(key.public_key(), &PublicKey::from_der(&public_der).unwrap());
    if let Some(seed_size) = set.seed_size() {
        assert_eq!(key.seed().unwrap().len(), seed_size);
        assert_eq!(
            private_der.len(),
            22 + seed_size,
            "{set} stores more than the seed"
        );
    }
}

#[test]
fn keygen_writes_standard_pem_files_for_every_set() {
    for family in [Family::MlKem, Family::MlDsa, Family::SlhDsa] {
        for set in sets_of(family) {
            let tmp = workdir();
            keygen(tmp.path(), set, &[]);
            assert_standard_pair(tmp.path(), set, "pem");
        }
    }
}

#[test]
fn keygen_files_work_in_every_format_without_naming_it() {
    for set in [
        Algorithm::MlKem512,
        Algorithm::MlDsa44,
        Algorithm::SlhDsaShake128f,
    ] {
        for (key_format, artifact_format) in KEY_AND_ARTIFACT_FORMATS {
            let tmp = workdir();
            let dir = tmp.path();
            keygen(dir, set, &["-f", key_format]);
            assert_standard_pair(dir, set, key_format);

            let commands = if set.family() == Family::MlKem {
                [encaps(dir), decaps(dir)]
            } else {
                [sign(dir), verify(dir)]
            };
            for mut cmd in commands {
                cmd.args(["-f", artifact_format])
                    .assert()
                    .success()
                    .stderr(predicate::str::is_empty());
            }
            if set.family() == Family::MlKem {
                assert_eq!(
                    fs::read(dir.join("ss")).unwrap(),
                    fs::read(dir.join("ss.out")).unwrap()
                );
            }
        }
    }
}

fn assert_notices(private: &mut Command, public: fn(&Path) -> Command, dir: &Path, flags: &[&str]) {
    private.args(flags).assert().success().stderr(
        predicate::str::starts_with("Warning: the ")
            .and(predicate::str::contains(OLD_FORMAT_NOTICE))
            .and(predicate::str::contains("\n").count(1)),
    );
    public(dir)
        .args(flags)
        .assert()
        .success()
        .stderr(predicate::str::is_empty());
    public(dir)
        .args(flags)
        .arg("--verbose")
        .assert()
        .success()
        .stderr(predicate::str::contains(format!(
            "Note: the public key {OLD_FORMAT_NOTICE}"
        )));
}

#[test]
fn old_ml_kem_files_still_work_with_a_notice() {
    for set in sets_of(Family::MlKem) {
        for (key_format, artifact_format) in KEY_AND_ARTIFACT_FORMATS {
            let tmp = workdir();
            let dir = tmp.path();
            write_old_key_pair(dir, "key", &cli_name(set), key_format);
            let flags = ["-f", artifact_format];
            encaps(dir).args(flags).assert().success();
            decaps(dir).args(flags).assert().success();
            assert_eq!(
                fs::read(dir.join("ss")).unwrap(),
                fs::read(dir.join("ss.out")).unwrap()
            );
            assert_notices(&mut decaps(dir), encaps, dir, &flags);
        }
    }
}

fn test_old_signature_files(set: Algorithm, key_format: &str, artifact_format: &str) {
    let tmp = workdir();
    let dir = tmp.path();
    let algo = cli_name(set);
    write_old_key_pair(dir, "key", &algo, key_format);
    let flags = ["-f", artifact_format, "--algo", &algo];
    assert_notices(&mut sign(dir), verify, dir, &flags);
}

#[test]
fn old_ml_dsa_files_still_work_with_a_notice() {
    for set in sets_of(Family::MlDsa) {
        for (key_format, artifact_format) in KEY_AND_ARTIFACT_FORMATS {
            test_old_signature_files(set, key_format, artifact_format);
        }
    }
}

#[test]
fn old_slh_dsa_files_still_work_with_a_notice() {
    for set in sets_of(Family::SlhDsa) {
        test_old_signature_files(set, "pem", "hex");
    }
    for (key_format, artifact_format) in KEY_AND_ARTIFACT_FORMATS {
        test_old_signature_files(Algorithm::SlhDsaShake128f, key_format, artifact_format);
    }
}
