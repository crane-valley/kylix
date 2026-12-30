#![cfg(all(
    feature = "keys",
    feature = "ml-kem",
    feature = "ml-dsa",
    feature = "slh-dsa",
    feature = "slh-dsa-sha2"
))]

use std::collections::HashMap;

use kylix_pqc::keys::{Algorithm, Error, Family, PrivateKey, PublicKey};
use kylix_pqc::ml_dsa::{self, MlDsa44};
use kylix_pqc::ml_kem::{self, MlKem512};
use kylix_pqc::slh_dsa::{self, SlhDsaShake128f};
use kylix_pqc::traits::{Kem, Signer};
use rand::rngs::StdRng;
use rand::SeedableRng;

const SEQUENCE: u8 = 0x30;
const OCTET_STRING: u8 = 0x04;
const PER_FAMILY: [Algorithm; 3] = [
    Algorithm::MlKem512,
    Algorithm::MlDsa44,
    Algorithm::SlhDsaShake128f,
];

fn fixture(algorithm: Algorithm) -> HashMap<String, String> {
    let path = format!(
        "{}/tests/fixtures/{}.pem",
        env!("CARGO_MANIFEST_DIR"),
        algorithm.as_str().to_lowercase()
    );
    let text = std::fs::read_to_string(path).unwrap();
    text.split("\n[")
        .skip(1)
        .map(|block| {
            let (name, pem) = block.split_once("]\n").unwrap();
            (name.to_owned(), format!("{}\n", pem.trim_end()))
        })
        .collect()
}

fn private_key(algorithm: Algorithm) -> PrivateKey {
    let blocks = fixture(algorithm);
    let pem = blocks
        .get("seed-only")
        .unwrap_or_else(|| &blocks["private"]);
    PrivateKey::from_pem(pem).unwrap()
}

fn expanded_key(algorithm: Algorithm) -> PrivateKey {
    PrivateKey::from_bytes(algorithm, private_key(algorithm).as_bytes()).unwrap()
}

fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
    let len = contents.len();
    let mut out = vec![tag];
    match len {
        0..=0x7f => {}
        0x80..=0xff => out.push(0x81),
        _ => out.extend([0x82, (len >> 8) as u8]),
    }
    out.push(len as u8);
    out.extend(contents);
    out
}

fn algorithm_id(algorithm: Algorithm) -> Vec<u8> {
    let spki = private_key(algorithm).public_key().to_der();
    let start = spki.windows(2).position(|w| w == [0x30, 0x0b]).unwrap();
    spki[start..start + 13].to_vec()
}

fn sequence(parts: &[&[u8]]) -> Vec<u8> {
    tlv(SEQUENCE, &parts.concat())
}

fn pkcs8(algorithm: Algorithm, field: &[u8]) -> Vec<u8> {
    sequence(&[
        &[2, 1, 0],
        &algorithm_id(algorithm),
        &tlv(OCTET_STRING, field),
    ])
}

fn private_field(key: &PrivateKey) -> Vec<u8> {
    match (key.seed(), key.algorithm().family()) {
        (Some(seed), _) => tlv(0x80, seed),
        (None, Family::SlhDsa) => key.as_bytes().to_vec(),
        (None, _) => tlv(OCTET_STRING, key.as_bytes()),
    }
}

fn both(seed: &[u8], expanded: &[u8]) -> Vec<u8> {
    sequence(&[&tlv(OCTET_STRING, seed), &tlv(OCTET_STRING, expanded)])
}

fn private_error(der: &[u8]) -> Error {
    PrivateKey::from_der(der).unwrap_err()
}

#[test]
fn openssl_files_are_read_and_written_byte_for_byte() {
    for &algorithm in Algorithm::ALL {
        let blocks = fixture(algorithm);
        let public = PublicKey::decode(blocks["public"].as_bytes()).unwrap();
        assert_eq!(public.algorithm(), algorithm);
        assert_eq!(public.to_pem(), blocks["public"]);
        assert_eq!(PublicKey::decode(&public.to_der()).unwrap(), public);

        let read = |form: &str| {
            let key = PrivateKey::decode(blocks[form].as_bytes()).unwrap();
            assert_eq!(key.algorithm(), algorithm);
            assert_eq!(*key.public_key(), public, "{algorithm} {form}");
            let again = PrivateKey::decode(&key.to_der()).unwrap();
            assert_eq!(again.as_bytes(), key.as_bytes());
            assert_eq!(again.seed(), key.seed());
            key
        };
        let Some(seed_size) = algorithm.seed_size() else {
            let key = read("private");
            assert_eq!(key.seed(), None);
            assert_eq!(*key.to_pem(), blocks["private"]);
            continue;
        };
        let seed: Vec<u8> = (0..seed_size as u8).collect();
        let seed_only = read("seed-only");
        assert_eq!(seed_only.seed(), Some(&seed[..]));
        assert_eq!(*seed_only.to_pem(), blocks["seed-only"]);

        let expanded_only = read("priv-only");
        assert_eq!(expanded_only.seed(), None);
        assert_eq!(expanded_only.as_bytes(), seed_only.as_bytes());
        assert_eq!(*expanded_only.to_pem(), blocks["priv-only"]);

        let seed_and_expanded = read("seed-priv");
        assert_eq!(seed_and_expanded.as_bytes(), seed_only.as_bytes());
        assert_eq!(*seed_and_expanded.to_pem(), blocks["seed-only"]);
    }
}

#[test]
fn every_typed_key_converts_to_its_own_parameter_set() {
    macro_rules! check {
        ($($algorithm:ident: $family:ident::$module:ident, $private:ident, $public:ident;)*) => {$(
            let algorithm = Algorithm::$algorithm;
            let key = private_key(algorithm);
            let private = $family::$module::$private::try_from(&key).unwrap();
            let public = $family::$module::$public::try_from(key.public_key()).unwrap();
            let back = PrivateKey::try_from(&private).unwrap();
            assert_eq!(back.algorithm(), algorithm);
            assert_eq!(back.as_bytes(), key.as_bytes());
            assert_eq!(back.seed(), None);
            assert_eq!(PublicKey::try_from(&public).unwrap(), *key.public_key());
            for &other in Algorithm::ALL.iter().filter(|other| **other != algorithm) {
                let expected = Error::WrongAlgorithm { expected: algorithm, actual: other };
                let other = private_key(other);
                assert_eq!($family::$module::$private::try_from(&other).err(), Some(expected));
                assert_eq!(
                    $family::$module::$public::try_from(other.public_key()).err(),
                    Some(expected)
                );
            }
        )*};
    }
    check! {
        MlKem512: ml_kem::ml_kem_512, DecapsulationKey, EncapsulationKey;
        MlKem768: ml_kem::ml_kem_768, DecapsulationKey, EncapsulationKey;
        MlKem1024: ml_kem::ml_kem_1024, DecapsulationKey, EncapsulationKey;
        MlDsa44: ml_dsa::ml_dsa_44, SigningKey, VerificationKey;
        MlDsa65: ml_dsa::ml_dsa_65, SigningKey, VerificationKey;
        MlDsa87: ml_dsa::ml_dsa_87, SigningKey, VerificationKey;
        SlhDsaSha2_128s: slh_dsa::slh_dsa_sha2_128s, SigningKey, VerificationKey;
        SlhDsaSha2_128f: slh_dsa::slh_dsa_sha2_128f, SigningKey, VerificationKey;
        SlhDsaSha2_192s: slh_dsa::slh_dsa_sha2_192s, SigningKey, VerificationKey;
        SlhDsaSha2_192f: slh_dsa::slh_dsa_sha2_192f, SigningKey, VerificationKey;
        SlhDsaSha2_256s: slh_dsa::slh_dsa_sha2_256s, SigningKey, VerificationKey;
        SlhDsaSha2_256f: slh_dsa::slh_dsa_sha2_256f, SigningKey, VerificationKey;
        SlhDsaShake128s: slh_dsa::slh_dsa_shake_128s, SigningKey, VerificationKey;
        SlhDsaShake128f: slh_dsa::slh_dsa_shake_128f, SigningKey, VerificationKey;
        SlhDsaShake192s: slh_dsa::slh_dsa_shake_192s, SigningKey, VerificationKey;
        SlhDsaShake192f: slh_dsa::slh_dsa_shake_192f, SigningKey, VerificationKey;
        SlhDsaShake256s: slh_dsa::slh_dsa_shake_256s, SigningKey, VerificationKey;
        SlhDsaShake256f: slh_dsa::slh_dsa_shake_256f, SigningKey, VerificationKey;
    }
}

#[test]
fn generate_matches_typed_keygen_and_keeps_the_seed() {
    let rng = || StdRng::from_seed([7; 32]);
    let generate = |algorithm| PrivateKey::generate(algorithm, &mut rng()).unwrap();

    let key = generate(Algorithm::MlKem512);
    let (dk, ek) = MlKem512::keygen(&mut rng()).unwrap();
    assert_eq!(key.as_bytes(), dk.as_bytes());
    assert_eq!(key.public_key().as_bytes(), ek.as_bytes());
    assert_eq!(key.seed().map(<[u8]>::len), Some(64));

    let key = generate(Algorithm::MlDsa44);
    let (sk, pk) = MlDsa44::keygen(&mut rng()).unwrap();
    assert_eq!(key.as_bytes(), sk.as_bytes());
    assert_eq!(key.public_key().as_bytes(), pk.as_bytes());
    assert_eq!(key.seed().map(<[u8]>::len), Some(32));

    let key = generate(Algorithm::SlhDsaShake128f);
    let (sk, pk) = SlhDsaShake128f::keygen(&mut rng()).unwrap();
    assert_eq!(key.as_bytes(), sk.as_bytes());
    assert_eq!(key.public_key().as_bytes(), pk.as_bytes());
    assert_eq!(key.seed(), None);
}

#[test]
fn optional_pkcs8_fields_are_checked() {
    for algorithm in PER_FAMILY {
        let key = private_key(algorithm);
        let id = algorithm_id(algorithm);
        let field = tlv(OCTET_STRING, &private_field(&key));
        let mut bits = vec![0];
        bits.extend(key.public_key().as_bytes());
        let public = tlv(0x81, &bits);
        let attribute = sequence(&[&tlv(0x06, &[0x2a, 0x03]), &tlv(0x31, &[0x05, 0x00])]);
        let attributes = tlv(0xa0, &attribute.repeat(2));
        let [v0, v1]: [&[u8]; 2] = [&[2, 1, 0], &[2, 1, 1]];

        for parts in [
            &[v0, &id, &field, &attributes][..],
            &[v0, &id, &field, &tlv(0xa0, &[])],
            &[v1, &id, &field, &public],
            &[v1, &id, &field, &attributes, &public],
        ] {
            let read = PrivateKey::from_der(&sequence(parts)).unwrap();
            assert_eq!(read.as_bytes(), key.as_bytes());
            assert_eq!(*read.to_der(), *key.to_der());
        }

        let mut other_public = bits.clone();
        // Byte 1 holds the low bits of an ML-KEM coefficient, so it stays below q.
        other_public[1] ^= 1;
        let other_public = tlv(0x81, &other_public);
        let mut unused_bits = bits.clone();
        unused_bits[0] = 1;
        let unused_bits = tlv(0x81, &unused_bits);
        let mismatch = Error::PublicKeyMismatch(algorithm);
        for (parts, expected) in [
            (&[v1, &id, &field, &other_public][..], mismatch),
            (&[v1, &id, &field, &tlv(0x81, &[0])], mismatch),
            (&[v1, &id, &field, &unused_bits], Error::MalformedDer),
            (&[v1, &id, &field, &tlv(0x81, &[])], Error::MalformedDer),
            (&[v1, &id, &field], Error::MalformedDer),
            (&[v0, &id, &field, &public], Error::MalformedDer),
            (&[&[2, 1, 2], &id, &field, &public], Error::MalformedDer),
            (&[&[2, 2, 0, 0], &id, &field], Error::MalformedDer),
            (&[&[2, 0], &id, &field], Error::MalformedDer),
            (&[v1, &id, &field, &tlv(0xa1, &bits)], Error::TrailingData),
            (
                &[v1, &id, &field, &public, &attributes],
                Error::TrailingData,
            ),
            (&[v1, &id, &field, &public, &public], Error::TrailingData),
            (
                &[v0, &id, &field, &tlv(0xa0, &attribute[2..])],
                Error::MalformedDer,
            ),
            (
                &[v0, &id, &field, &tlv(0xa0, &sequence(&[&[6, 1, 0x2a]]))],
                Error::MalformedDer,
            ),
        ] {
            assert_eq!(private_error(&sequence(parts)), expected, "{algorithm}");
        }
    }
}

#[test]
fn truncation_and_trailing_data_are_rejected_at_every_level() {
    for algorithm in PER_FAMILY {
        let key = private_key(algorithm);
        let public = key.public_key().to_der();
        let mut files = vec![
            key.to_der().to_vec(),
            expanded_key(algorithm).to_der().to_vec(),
        ];
        if let Some(seed) = key.seed() {
            files.push(pkcs8(algorithm, &both(seed, key.as_bytes())));
        }
        for der in &files {
            for len in 0..der.len() {
                assert_eq!(private_error(&der[..len]), Error::Truncated, "{len}");
            }
            let mut longer = der.clone();
            longer.push(0);
            assert_eq!(private_error(&longer), Error::TrailingData);
        }
        for len in 0..public.len() {
            assert_eq!(PublicKey::from_der(&public[..len]), Err(Error::Truncated));
        }
        let mut longer = public.clone();
        longer.push(0);
        assert_eq!(PublicKey::from_der(&longer), Err(Error::TrailingData));

        let id = algorithm_id(algorithm);
        let mut bits = vec![0];
        bits.extend(key.public_key().as_bytes());
        let extra_field = sequence(&[&id, &tlv(0x03, &bits), &[5, 0]]);
        assert_eq!(PublicKey::from_der(&extra_field), Err(Error::TrailingData));
        bits[0] = 7;
        let unused_bits = sequence(&[&id, &tlv(0x03, &bits)]);
        assert_eq!(PublicKey::from_der(&unused_bits), Err(Error::MalformedDer));
    }

    for algorithm in [Algorithm::MlKem512, Algorithm::MlDsa44] {
        let key = private_key(algorithm);
        let seed = key.seed().unwrap();
        let mut long_both = both(seed, key.as_bytes());
        long_both.push(0);
        let mut long_seed = tlv(0x80, seed);
        long_seed.push(0);
        let mut long_expanded = tlv(OCTET_STRING, key.as_bytes());
        long_expanded.push(0);
        let third = sequence(&[
            &tlv(OCTET_STRING, seed),
            &tlv(OCTET_STRING, key.as_bytes()),
            &[5, 0],
        ]);
        for field in [long_both, long_seed, long_expanded, third] {
            assert_eq!(
                private_error(&pkcs8(algorithm, &field)),
                Error::TrailingData
            );
        }
    }
}

#[test]
fn algorithm_identifiers_are_exact() {
    let spki = private_key(Algorithm::MlKem512).public_key().to_der();
    let key = &spki[spki.len() - 801..];
    let read = |id: &[u8]| PublicKey::from_der(&sequence(&[id, &tlv(0x03, key)])).unwrap_err();
    let oid = &algorithm_id(Algorithm::MlKem512)[2..];

    let rsa = [6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1];
    assert_eq!(read(&sequence(&[&rsa, &[5, 0]])), Error::UnknownAlgorithm);
    for unknown in [
        [&oid[..10], &[4]].concat(),
        tlv(6, &oid[2..10]),
        tlv(6, &[&oid[2..], &[1]].concat()),
    ] {
        assert_eq!(read(&sequence(&[&unknown])), Error::UnknownAlgorithm);
    }
    assert_eq!(
        read(&sequence(&[oid, &[5, 0]])),
        Error::UnexpectedParameters
    );
    assert_eq!(read(&sequence(&[])), Error::MalformedDer);

    for (algorithm, expected) in [
        (Algorithm::MlKem768, 1184),
        (Algorithm::MlDsa44, 1312),
        (Algorithm::SlhDsaSha2_128s, 32),
    ] {
        assert_eq!(
            read(&algorithm_id(algorithm)),
            Error::InvalidKeyLength {
                algorithm,
                expected,
                actual: 800
            }
        );
    }
}

#[test]
fn private_key_forms_are_exact() {
    let kem = Algorithm::MlKem512;
    let key = private_key(kem);
    let (seed, expanded) = (key.seed().unwrap(), key.as_bytes());
    let length = |algorithm, expected, actual| Error::InvalidKeyLength {
        algorithm,
        expected,
        actual,
    };
    for (field, expected) in [
        (tlv(0xa0, seed), Error::MalformedDer),
        (tlv(0x24, expanded), Error::MalformedDer),
        (seed.to_vec(), Error::MalformedDer),
        (vec![], Error::MalformedDer),
        (sequence(&[&tlv(OCTET_STRING, seed)]), Error::MalformedDer),
        (both(expanded, seed), length(kem, 1632, 64)),
        (both(&seed[1..], expanded), length(kem, 64, 63)),
        (both(seed, &expanded[1..]), length(kem, 1632, 1631)),
        (tlv(0x80, &seed[1..]), length(kem, 64, 63)),
        (tlv(OCTET_STRING, &expanded[1..]), length(kem, 1632, 1631)),
    ] {
        assert_eq!(private_error(&pkcs8(kem, &field)), expected);
    }

    let slh = Algorithm::SlhDsaSha2_128s;
    let wrapped = tlv(OCTET_STRING, private_key(slh).as_bytes());
    assert_eq!(private_error(&pkcs8(slh, &wrapped)), length(slh, 64, 66));
    assert_eq!(
        PrivateKey::from_seed(slh, &[0; 48]).unwrap_err(),
        Error::NoSeedForm(slh)
    );
}

#[test]
fn lengths_must_be_canonical() {
    let algorithm = Algorithm::MlKem512;
    let id = algorithm_id(algorithm);
    let field = tlv(OCTET_STRING, &private_field(&private_key(algorithm)));
    let body = [&[2, 1, 0], &id[..], &field].concat();
    let len = body.len() as u8;
    for (header, expected) in [
        (&[0x30, 0x81, len][..], Error::NonCanonicalDer),
        (&[0x30, 0x82, 0, len], Error::NonCanonicalDer),
        (&[0x30, 0x80], Error::NonCanonicalDer),
        (&[0x30, 0x83, 0, 0, len], Error::MalformedDer),
        (&[0x30, 0x84, 0, 0, 0, len], Error::MalformedDer),
        (&[0x30, 0xff], Error::MalformedDer),
        (&[0x31, len], Error::MalformedDer),
    ] {
        assert_eq!(private_error(&[header, &body].concat()), expected);
    }
    let long_id = [&[0x30, 0x81], &id[1..]].concat();
    assert_eq!(
        private_error(&sequence(&[&[2, 1, 0], &long_id, &field])),
        Error::NonCanonicalDer
    );
    let long_field = [&[OCTET_STRING, field[1] + 1], &field[2..]].concat();
    assert_eq!(
        private_error(&sequence(&[&[2, 1, 0], &id, &long_field])),
        Error::MalformedDer
    );
}

#[test]
fn tags_must_have_the_right_constructed_bit() {
    let key = private_key(Algorithm::MlKem512);
    let id = algorithm_id(Algorithm::MlKem512);
    let private = key.to_der();
    let public = key.public_key().to_der();
    let (outer, version, identifier, oid, octets) = (0, 2, 5, 7, 5 + id.len());
    for offset in [outer, version, identifier, oid, octets] {
        let mut der = private.to_vec();
        der[offset] ^= 0x20;
        assert_eq!(private_error(&der), Error::MalformedDer, "offset {offset}");
    }
    let bits = 4 + id.len();
    for offset in [outer, bits] {
        let mut der = public.clone();
        der[offset] ^= 0x20;
        assert_eq!(PublicKey::from_der(&der), Err(Error::MalformedDer));
    }
}

#[test]
fn inconsistent_keys_are_rejected() {
    for algorithm in [
        Algorithm::MlKem512,
        Algorithm::MlKem768,
        Algorithm::MlKem1024,
        Algorithm::MlDsa44,
        Algorithm::MlDsa65,
        Algorithm::MlDsa87,
    ] {
        let key = private_key(algorithm);
        let (seed, expanded) = (key.seed().unwrap(), key.as_bytes());
        for offset in [0, seed.len() - 1] {
            let mut seed = seed.to_vec();
            seed[offset] ^= 1;
            assert_eq!(
                private_error(&pkcs8(algorithm, &both(&seed, expanded))),
                Error::SeedMismatch(algorithm)
            );
        }
        for offset in [0, expanded.len() - 1] {
            let mut expanded = expanded.to_vec();
            expanded[offset] ^= 1;
            assert_eq!(
                private_error(&pkcs8(algorithm, &both(seed, &expanded))),
                Error::SeedMismatch(algorithm)
            );
        }
        let (end_of_ek, start_of_tr) = (expanded.len() - 65, 64);
        let mut damaged = expanded.to_vec();
        match algorithm.family() {
            Family::MlKem => damaged[end_of_ek] ^= 1,
            _ => damaged[start_of_tr] ^= 1,
        }
        let field = tlv(OCTET_STRING, &damaged);
        assert_eq!(
            private_error(&pkcs8(algorithm, &field)),
            Error::InvalidKey(algorithm)
        );
    }

    let kem = Algorithm::MlKem768;
    let mut public = private_key(kem).public_key().as_bytes().to_vec();
    public[..2].fill(0xff);
    assert_eq!(
        PublicKey::from_bytes(kem, &public),
        Err(Error::InvalidKey(kem))
    );
}

#[test]
fn slh_dsa_root_is_not_checked() {
    let algorithm = Algorithm::SlhDsaShake128s;
    let key = private_key(algorithm);
    let mut damaged = key.as_bytes().to_vec();
    damaged[0] ^= 1;
    assert!(PrivateKey::from_der(&pkcs8(algorithm, &damaged)).is_ok());

    let relabelled = pkcs8(Algorithm::SlhDsaShake128f, key.as_bytes());
    let relabelled = PrivateKey::from_der(&relabelled).unwrap();
    assert_eq!(relabelled.algorithm(), Algorithm::SlhDsaShake128f);
}

#[test]
fn pem_armor_is_strict() {
    let key = private_key(Algorithm::MlKem512);
    let pem = key.to_pem();
    let body: Vec<&str> = pem.lines().filter(|line| !line.starts_with('-')).collect();
    let armor =
        |body: &str| format!("-----BEGIN PRIVATE KEY-----\n{body}\n-----END PRIVATE KEY-----\n");

    for accepted in [
        pem.replace('\n', "\r\n"),
        format!("\n \t{}\n\n", *pem),
        pem.trim_end().to_owned(),
        pem.replace("KEY-----\n", "KEY----- \n"),
        armor(&body.concat()),
        armor(&body.concat().replace('A', "A\t \r\n")),
    ] {
        let read = PrivateKey::decode(accepted.as_bytes()).unwrap();
        assert_eq!(read.seed(), key.seed());
    }

    // 86 bytes end in "8=", whose last symbol carries two unused bits.
    let text = body.concat();
    let symbols = text.strip_suffix("8=").unwrap();
    for rejected in [
        format!("comment\n{}", *pem),
        format!("{}comment\n", *pem),
        format!("{}{}", *pem, *pem),
        pem.replace("-----END PRIVATE KEY-----\n", ""),
        pem.replace("END PRIVATE", "END PUBLIC"),
        pem.replace("KEY-----\nM", "KEY-----M"),
        pem.replace('\n', " "),
        pem.replacen("KEY-----", "KEY", 1),
        pem.replace("=\n-", "=-"),
        pem.replace("BEGIN ", "begin "),
        armor(&format!("{symbols}9=")),
        armor(&format!("{symbols}8=A")),
        armor(&format!("{symbols}8=AAAA")),
        armor(&format!("={symbols}8")),
        armor(&format!("{symbols}\x0c8=")),
        armor(&format!("{symbols}\u{e9}=")),
        armor(&("A".repeat(87_388) + "AA==")),
    ] {
        assert_eq!(
            PrivateKey::from_pem(&rejected).unwrap_err(),
            Error::InvalidPem,
            "{rejected}"
        );
    }
    let without_last_group = &text[..text.len() - 4];
    assert_eq!(
        PrivateKey::from_pem(&armor(without_last_group)).unwrap_err(),
        Error::Truncated
    );

    let label = Err(Error::UnexpectedPemLabel);
    assert_eq!(PublicKey::decode(pem.as_bytes()), label);
    let public_pem = key.public_key().to_pem();
    assert_eq!(PrivateKey::from_pem(&public_pem).err(), label.clone().err());
    for other in [
        "ENCRYPTED PRIVATE KEY",
        "RSA PRIVATE KEY",
        "PRIVATE  KEY",
        "",
    ] {
        let pem = pem.replace("PRIVATE KEY", other);
        assert_eq!(PrivateKey::from_pem(&pem).err(), label.clone().err());
    }

    assert_eq!(private_error(pem.as_bytes()), Error::MalformedDer);
    assert_eq!(
        PrivateKey::decode(public_pem.as_bytes()).unwrap_err(),
        Error::UnexpectedPemLabel
    );
    assert_eq!(
        private_error(&key.public_key().to_der()),
        Error::MalformedDer
    );
    assert_eq!(PublicKey::from_der(&key.to_der()), Err(Error::MalformedDer));
}

#[test]
fn base64_must_be_exact() {
    let read = |pem: &str| {
        if pem.contains("PRIVATE") {
            PrivateKey::from_pem(pem).map(|key| key.algorithm())
        } else {
            PublicKey::from_pem(pem).map(|key| key.algorithm())
        }
    };
    let dsa = private_key(Algorithm::MlDsa44).to_pem();
    let kem = private_key(Algorithm::MlKem512).to_pem();
    let slh = private_key(Algorithm::SlhDsaShake256f)
        .public_key()
        .to_pem();
    for (pem, padding) in [(dsa.as_str(), 0), (kem.as_str(), 1), (slh.as_str(), 2)] {
        let lines: Vec<&str> = pem.lines().collect();
        let [begin, text @ .., end] = &lines[..] else {
            unreachable!()
        };
        let text = text.concat();
        let symbols = text.trim_end_matches('=');
        assert_eq!(text.len() - symbols.len(), padding);
        for count in 0..=5 {
            let pad = "=".repeat(count);
            let result = read(&format!("{begin}\n{symbols}{pad}\n{end}\n"));
            if count == padding {
                assert!(result.is_ok());
            } else {
                assert_eq!(result, Err(Error::InvalidPem), "{count} for {padding}");
            }
        }
        for other in ['-', '_', '.', '\0', '\x7f'] {
            let damaged = format!("{}{other}{}", &text[..40], &text[41..]);
            let result = read(&format!("{begin}\n{damaged}\n{end}\n"));
            assert_eq!(result, Err(Error::InvalidPem));
        }
    }
}

#[test]
fn debug_output_shows_only_the_algorithm() {
    assert_eq!(
        format!("{:?}", private_key(Algorithm::MlKem512)),
        "PrivateKey { algorithm: MlKem512, .. }"
    );
}
