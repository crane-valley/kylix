use anyhow::{anyhow, bail, Result};
use kylix_pqc::keys::{self, PrivateKey, PublicKey};
use std::io::{self, Write};
use zeroize::Zeroizing;

use crate::cli::{Algorithm, OutputFormat, KEY_ENCODING_HINT};
use crate::io::{decode_input, require_pem_label, HexHint, InputFormat};

const PUBLIC_KEY_HEADER: &str = "-----BEGIN PUBLIC KEY-----";
const PRIVATE_KEY_HEADER: &str = "-----BEGIN PRIVATE KEY-----";

const NIST_KEY_OID_PREFIX: [u8; 9] = [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04];
const NIST_KEY_OID_SEARCH_LEN: usize = 24;

const ENCAPSULATION_KEY_LABELS: [&str; 2] = ["PUBLIC KEY", Algorithm::MlKem768.info().pub_label];
const DECAPSULATION_KEY_LABELS: [&str; 2] = ["PRIVATE KEY", Algorithm::MlKem768.info().sec_label];
const VERIFICATION_KEY_LABELS: [&str; 3] = [
    "PUBLIC KEY",
    Algorithm::MlDsa65.info().pub_label,
    Algorithm::SlhDsaShake128s.info().pub_label,
];
const SIGNING_KEY_LABELS: [&str; 3] = [
    "PRIVATE KEY",
    Algorithm::MlDsa65.info().sec_label,
    Algorithm::SlhDsaShake128s.info().sec_label,
];

#[derive(Clone, Copy)]
pub(crate) enum KeyRole {
    Encapsulation,
    Decapsulation,
    Verification,
    Signing,
}

impl KeyRole {
    fn name(self) -> &'static str {
        match self {
            KeyRole::Encapsulation | KeyRole::Verification => "public key",
            KeyRole::Decapsulation => "secret key",
            KeyRole::Signing => "signing key",
        }
    }

    fn is_private(self) -> bool {
        matches!(self, KeyRole::Decapsulation | KeyRole::Signing)
    }

    fn is_kem(self) -> bool {
        matches!(self, KeyRole::Encapsulation | KeyRole::Decapsulation)
    }

    fn pem_labels(self) -> &'static [&'static str] {
        match self {
            KeyRole::Encapsulation => &ENCAPSULATION_KEY_LABELS,
            KeyRole::Decapsulation => &DECAPSULATION_KEY_LABELS,
            KeyRole::Verification => &VERIFICATION_KEY_LABELS,
            KeyRole::Signing => &SIGNING_KEY_LABELS,
        }
    }

    fn standard_pem_header(self) -> &'static str {
        if self.is_private() {
            PRIVATE_KEY_HEADER
        } else {
            PUBLIC_KEY_HEADER
        }
    }
}

pub(crate) struct Key {
    pub(crate) algorithm: Algorithm,
    pub(crate) bytes: Zeroizing<Vec<u8>>,
    pub(crate) old_format: bool,
}

pub(crate) fn print_old_format_notice(role: KeyRole, verbose: bool) {
    let kind = match (role.is_private(), verbose) {
        (true, _) => "Warning",
        (false, true) => "Note",
        (false, false) => return,
    };
    let what = role.name();
    let _ = writeln!(
        io::stderr(),
        "{kind}: the {what} file is in the old Kylix format, which does not name its parameter \
         set. It still works, but key files from this version of keygen name theirs."
    );
}

pub(crate) fn read_key(
    text: &str,
    role: KeyRole,
    key_format: Option<OutputFormat>,
    algo: Option<Algorithm>,
) -> Result<Key> {
    let text = text.trim();
    let input = InputFormat::key(key_format, role.is_private());
    if input.accepts_pem() && text.starts_with(role.standard_pem_header()) {
        return standard_key(StandardKey::Pem(text), role, algo);
    }

    let decoded = decode_input(text, role.name(), input, role.pem_labels())?;
    let bytes = Zeroizing::new(decoded.bytes);
    if decoded.pem_label.is_none() && is_standard_der(&bytes) {
        return standard_key(StandardKey::Der(&bytes), role, algo);
    }
    old_key(bytes, decoded.pem_label, decoded.hex_hint, role, algo)
}

// Old hex and base64 files hold raw key bytes without a label. Nine fixed bytes near the start do
// not occur in them by chance, so a damaged standard key is never taken for a raw key.
fn is_standard_der(bytes: &[u8]) -> bool {
    let names_nist_algorithm = bytes[..bytes.len().min(NIST_KEY_OID_SEARCH_LEN)]
        .windows(NIST_KEY_OID_PREFIX.len())
        .any(|window| window == NIST_KEY_OID_PREFIX);
    names_nist_algorithm
        || [false, true].into_iter().any(|private| {
            !StandardKey::Der(bytes)
                .parse(private)
                .is_err_and(is_structure_error)
        })
}

fn is_structure_error(err: keys::Error) -> bool {
    matches!(
        err,
        keys::Error::Truncated
            | keys::Error::MalformedDer
            | keys::Error::NonCanonicalDer
            | keys::Error::TrailingData
    )
}

#[derive(Clone, Copy)]
enum StandardKey<'a> {
    Pem(&'a str),
    Der(&'a [u8]),
}

impl StandardKey<'_> {
    fn parse(self, private: bool) -> Result<(keys::Algorithm, Zeroizing<Vec<u8>>), keys::Error> {
        if private {
            let key = match self {
                Self::Pem(pem) => PrivateKey::from_pem(pem)?,
                Self::Der(der) => PrivateKey::from_der(der)?,
            };
            Ok((key.algorithm(), Zeroizing::new(key.as_bytes().to_vec())))
        } else {
            let key = match self {
                Self::Pem(pem) => PublicKey::from_pem(pem)?,
                Self::Der(der) => PublicKey::from_der(der)?,
            };
            Ok((key.algorithm(), Zeroizing::new(key.as_bytes().to_vec())))
        }
    }

    fn error(self, err: keys::Error, role: KeyRole) -> anyhow::Error {
        let what = role.name();
        if let (Self::Der(_), keys::Error::MalformedDer) = (self, err) {
            match self.parse(!role.is_private()) {
                // An encrypted private key has the outline of a public key.
                Err(keys::Error::UnknownAlgorithm) if role.is_private() => {
                    return anyhow!(
                        "The {what} is not an unencrypted private key of an algorithm that kylix supports."
                    )
                }
                Err(err) if is_structure_error(err) => {}
                _ if role.is_private() => return anyhow!("The {what} file contains a public key."),
                _ => return anyhow!("The {what} file contains a private key."),
            }
        }
        match err {
            keys::Error::UnsupportedAlgorithm(found) => unsupported(what, found),
            keys::Error::UnknownAlgorithm => unknown_algorithm(what),
            err => anyhow!("Invalid {what}: {err}"),
        }
    }
}

fn unknown_algorithm(what: &str) -> anyhow::Error {
    anyhow!(
        "The {what} names an algorithm that kylix does not support. \
         Run `kylix info` for the supported ones."
    )
}

fn unsupported(what: &str, found: keys::Algorithm) -> anyhow::Error {
    anyhow!(
        "The {what} is an {found} key, which kylix does not support. \
         Run `kylix info` for the supported algorithms."
    )
}

fn standard_key(input: StandardKey, role: KeyRole, algo: Option<Algorithm>) -> Result<Key> {
    let what = role.name();
    let (found, bytes) = input
        .parse(role.is_private())
        .map_err(|err| input.error(err, role))?;
    let algorithm = Algorithm::from_library(found).ok_or_else(|| unsupported(what, found))?;
    if algorithm.is_kem() != role.is_kem() {
        let needed = if role.is_kem() {
            "ML-KEM"
        } else {
            "ML-DSA or SLH-DSA"
        };
        bail!("The {what} is an {algorithm} key, but this command needs an {needed} key.");
    }
    if let Some(algo) = algo.filter(|algo| *algo != algorithm) {
        bail!("The {what} is an {algorithm} key, but --algo names {algo}.");
    }
    Ok(Key {
        algorithm,
        bytes,
        old_format: false,
    })
}

// Not imported through `keys::PrivateKey`: it rejects a small share of the ML-DSA keys made by
// releases up to 0.5.3, which differ from FIPS 204 but sign correctly (docs/adr/0003).
fn old_key(
    bytes: Zeroizing<Vec<u8>>,
    pem_label: Option<&'static str>,
    hex_hint: HexHint,
    role: KeyRole,
    algo: Option<Algorithm>,
) -> Result<Key> {
    let size = bytes.len();
    let algorithm = match (algo, role) {
        (Some(algo), _) => {
            let expected = if role.is_private() {
                algo.info().sec_key_size
            } else {
                algo.info().pub_key_size
            };
            if size == expected {
                Ok(algo)
            } else {
                Err(anyhow!(
                    "Key size {size} bytes does not match algorithm {algo} \
                     (expected {expected} bytes). {KEY_ENCODING_HINT}"
                ))
            }
        }
        (None, KeyRole::Encapsulation) => Algorithm::detect_kem_from_pub_key(size),
        (None, KeyRole::Decapsulation) => Algorithm::detect_kem_from_sec_key(size),
        (None, KeyRole::Verification) => Algorithm::detect_dsa_from_verification_key(size),
        (None, KeyRole::Signing) => Algorithm::detect_dsa_from_signing_key(size),
    }
    .map_err(|err| hex_hint.explain(err))?;
    let expected_label = if role.is_private() {
        algorithm.info().sec_label
    } else {
        algorithm.info().pub_label
    };
    require_pem_label(role.name(), pem_label, expected_label)?;
    Ok(Key {
        algorithm,
        bytes,
        old_format: true,
    })
}
