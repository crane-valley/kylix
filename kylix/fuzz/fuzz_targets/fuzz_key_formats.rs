//! Fuzz target for reading SubjectPublicKeyInfo and PKCS#8 key files.
//!
//! Input layout: `mode (1) || body`. The modes are:
//! - 0, raw: the body is the file.
//! - 1, PEM: the body is the text inside a `PRIVATE KEY` or `PUBLIC KEY` block.
//! - 2, patched: `set (1) || form (1) || cut (1) || offset (u16 LE) || patch`. A
//!   valid file of that parameter set and form is XORed with the patch and loses
//!   its last `cut` bytes, or gains them if `form` has its top bit set.
//!
//! Each file is read both as a private and as a public key. An accepted key must
//! survive being written and read again, and RustCrypto `pkcs8` must accept the
//! same DER and find the same fields in it. A PEM block must give the same result
//! as the DER that RustCrypto `base64ct` finds in it.

#![no_main]

use base64ct::{Base64, Encoding};
use kylix_pqc::keys::{Algorithm, Error, PrivateKey, PublicKey};
use libfuzzer_sys::fuzz_target;
use pkcs8::{PrivateKeyInfoRef, SubjectPublicKeyInfoRef};

const SEQUENCE: u8 = 0x30;
const OCTET_STRING: u8 = 0x04;
const SEED: u8 = 0x80;

fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
    let [.., high, low] = contents.len().to_be_bytes();
    let mut out = vec![tag];
    match contents.len() {
        0..=0x7f => {}
        0x80..=0xff => out.push(0x81),
        _ => out.extend([0x82, high]),
    }
    out.push(low);
    out.extend(contents);
    out
}

fn valid_file(algorithm: Algorithm, form: u8) -> Vec<u8> {
    let key = match algorithm.seed_size() {
        Some(size) => PrivateKey::from_seed(algorithm, &vec![0x5a; size]),
        None => PrivateKey::from_bytes(algorithm, &vec![0x5a; algorithm.private_key_size()]),
    }
    .unwrap();
    let public = key.public_key().to_der();
    if form == 0 {
        return public;
    }
    let expanded = tlv(OCTET_STRING, key.as_bytes());
    let field = match (key.seed(), form % 4) {
        (None, _) => key.as_bytes().to_vec(),
        (Some(_), 1) => expanded,
        (Some(seed), 2) => tlv(SEQUENCE, &[tlv(OCTET_STRING, seed), expanded].concat()),
        (Some(seed), _) => tlv(SEED, seed),
    };
    let header = if public[1] < 0x80 { 2 } else { 4 };
    let identifier = &public[header..header + 13];
    let with_public_key = form & 4 != 0;
    let mut info = vec![2, 1, u8::from(with_public_key)];
    info.extend(identifier);
    info.extend(tlv(OCTET_STRING, &field));
    if form & 8 != 0 {
        info.extend([
            0xa0, 0x09, 0x30, 0x07, 0x06, 0x01, 0x2a, 0x31, 0x02, 0x05, 0x00,
        ]);
    }
    if with_public_key {
        let bits = [&[0], key.public_key().as_bytes()].concat();
        info.extend(tlv(0x81, &bits));
    }
    tlv(SEQUENCE, &info)
}

fn patched_file(body: &[u8]) -> Option<Vec<u8>> {
    let [set, form, cut, low, high, patch @ ..] = body else {
        return None;
    };
    let algorithm = Algorithm::ALL[usize::from(*set) % Algorithm::ALL.len()];
    let mut file = valid_file(algorithm, form & 0x0f);
    let offset = usize::from(u16::from_le_bytes([*low, *high])) % file.len();
    for (byte, patch) in file[offset..].iter_mut().zip(patch) {
        *byte ^= patch;
    }
    let cut = usize::from(*cut);
    if form & 0x80 != 0 {
        file.resize(file.len() + cut, 0);
    } else {
        file.truncate(file.len().saturating_sub(cut));
    }
    Some(file)
}

fn check_public(file: &[u8]) {
    let Ok(key) = PublicKey::from_der(file) else {
        return;
    };
    let der = key.to_der();
    assert_eq!(der, file, "accepted a second encoding of a public key");
    assert_eq!(PublicKey::from_der(&der).as_ref(), Ok(&key));
    assert_eq!(PublicKey::from_pem(&key.to_pem()).as_ref(), Ok(&key));

    let info = SubjectPublicKeyInfoRef::try_from(&der[..]).unwrap();
    assert_eq!(info.algorithm.oid.to_string(), key.algorithm().oid());
    assert!(info.algorithm.parameters.is_none());
    assert_eq!(info.subject_public_key.as_bytes(), Some(key.as_bytes()));
}

fn same_key(a: &PrivateKey, b: &PrivateKey) -> bool {
    a.public_key() == b.public_key() && a.as_bytes() == b.as_bytes() && a.seed() == b.seed()
}

fn check_private(file: &[u8]) {
    let Ok(key) = PrivateKey::from_der(file) else {
        return;
    };
    let again = PrivateKey::from_der(&key.to_der()).unwrap();
    assert!(same_key(&key, &again));
    assert!(same_key(
        &key,
        &PrivateKey::from_pem(&key.to_pem()).unwrap()
    ));
    let expanded = PrivateKey::from_bytes(key.algorithm(), key.as_bytes()).unwrap();
    assert_eq!(expanded.public_key(), key.public_key());

    let info = PrivateKeyInfoRef::try_from(file).unwrap();
    assert_eq!(info.algorithm.oid.to_string(), key.algorithm().oid());
    assert!(info.algorithm.parameters.is_none());
    if let Some(public) = info.public_key {
        assert_eq!(public.as_bytes(), Some(key.public_key().as_bytes()));
    }
    let field = info.private_key.as_bytes();
    let expanded = tlv(OCTET_STRING, key.as_bytes());
    match key.seed() {
        Some(seed) => assert!(
            field == tlv(SEED, seed)
                || field == tlv(SEQUENCE, &[tlv(OCTET_STRING, seed), expanded].concat())
        ),
        None => assert!(
            field == expanded || (key.algorithm().seed_size().is_none() && field == key.as_bytes())
        ),
    }
}

fn armor(label: &str, body: &[u8]) -> Vec<u8> {
    let begin = format!("-----BEGIN {label}-----\n");
    let end = format!("\n-----END {label}-----\n");
    [begin.as_bytes(), body, end.as_bytes()].concat()
}

fn check(file: &[u8]) {
    check_public(file);
    check_private(file);
}

fuzz_target!(|data: &[u8]| {
    let Some((mode, body)) = data.split_first() else {
        return;
    };
    match mode % 3 {
        0 => {
            check(body);
            let _ = PublicKey::decode(body);
            let _ = PrivateKey::decode(body);
        }
        1 => {
            let symbols: Vec<u8> = body
                .iter()
                .copied()
                .filter(|byte| !b" \t\r\n".contains(byte))
                .collect();
            let der = std::str::from_utf8(&symbols)
                .ok()
                .and_then(|symbols| Base64::decode_vec(symbols).ok());

            let private = PrivateKey::decode(&armor("PRIVATE KEY", body));
            let public = PublicKey::decode(&armor("PUBLIC KEY", body));
            match der {
                Some(der) => {
                    check(&der);
                    assert_eq!(public, PublicKey::from_der(&der));
                    match (private, PrivateKey::from_der(&der)) {
                        (Ok(a), Ok(b)) => assert!(same_key(&a, &b)),
                        (a, b) => assert_eq!(a.err(), b.err()),
                    }
                }
                None => {
                    assert_eq!(public, Err(Error::InvalidPem));
                    assert_eq!(private.err(), Some(Error::InvalidPem));
                }
            }
        }
        _ => {
            if let Some(file) = patched_file(body) {
                check(&file);
            }
        }
    }
});
