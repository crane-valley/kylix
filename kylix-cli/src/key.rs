use anyhow::{anyhow, bail, Result};
use kylix_pqc::keys::{self, Algorithm, Family, PrivateKey, PublicKey};
use std::io::{self, Write};
use zeroize::Zeroizing;

use crate::cli::{argument_name, supported_algorithms, OutputFormat};
use crate::io::{decode_input, require_pem_label, HexHint, InputFormat};

const PUBLIC_KEY_HEADER: &str = "-----BEGIN PUBLIC KEY-----";
const PRIVATE_KEY_HEADER: &str = "-----BEGIN PRIVATE KEY-----";
const KEY_ENCODING_HINT: &str =
    "If the encoding of the key file was not detected correctly, set --key-format.";

const NIST_KEY_OID_PREFIX: [u8; 9] = [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04];
const NIST_KEY_OID_SEARCH_LEN: usize = 24;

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

    fn old_pem_labels(self) -> &'static [(Family, &'static str)] {
        match self {
            KeyRole::Encapsulation => &[(Family::MlKem, "ML-KEM PUBLIC KEY")],
            KeyRole::Decapsulation => &[(Family::MlKem, "ML-KEM SECRET KEY")],
            KeyRole::Verification => &[
                (Family::MlDsa, "ML-DSA PUBLIC KEY"),
                (Family::SlhDsa, "SLH-DSA PUBLIC KEY"),
            ],
            KeyRole::Signing => &[
                (Family::MlDsa, "ML-DSA SECRET KEY"),
                (Family::SlhDsa, "SLH-DSA SECRET KEY"),
            ],
        }
    }

    fn old_pem_label(self, algorithm: Algorithm) -> Option<&'static str> {
        self.old_pem_labels()
            .iter()
            .find(|(family, _)| *family == algorithm.family())
            .map(|(_, label)| *label)
    }

    fn accepts(self, algorithm: Algorithm) -> bool {
        self.old_pem_label(algorithm).is_some()
    }

    fn standard_pem_label(self) -> &'static str {
        if self.is_private() {
            "PRIVATE KEY"
        } else {
            "PUBLIC KEY"
        }
    }

    fn key_size(self, algorithm: Algorithm) -> usize {
        if self.is_private() {
            algorithm.private_key_size()
        } else {
            algorithm.public_key_size()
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

    let mut labels = vec![role.standard_pem_label()];
    labels.extend(role.old_pem_labels().iter().map(|(_, label)| label));
    let decoded = decode_input(text, role.name(), input, &labels)?;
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
    fn parse(self, private: bool) -> Result<(Algorithm, Zeroizing<Vec<u8>>), keys::Error> {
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

fn unsupported(what: &str, found: Algorithm) -> anyhow::Error {
    anyhow!(
        "The {what} is an {found} key, which kylix does not support. \
         Run `kylix info` for the supported algorithms."
    )
}

fn standard_key(input: StandardKey, role: KeyRole, algo: Option<Algorithm>) -> Result<Key> {
    let what = role.name();
    let (algorithm, bytes) = input
        .parse(role.is_private())
        .map_err(|err| input.error(err, role))?;
    if !supported_algorithms().any(|supported| supported == algorithm) {
        return Err(unsupported(what, algorithm));
    }
    if !role.accepts(algorithm) {
        let needed = match role {
            KeyRole::Encapsulation | KeyRole::Decapsulation => "ML-KEM",
            KeyRole::Verification | KeyRole::Signing => "ML-DSA or SLH-DSA",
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
// releases up to 0.5.3, which differ from FIPS 204 but sign correctly (kylix-cli/docs/adr/0003).
fn old_key(
    bytes: Zeroizing<Vec<u8>>,
    pem_label: Option<&'static str>,
    hex_hint: HexHint,
    role: KeyRole,
    algo: Option<Algorithm>,
) -> Result<Key> {
    let algorithm = match algo {
        Some(algo) => check_size(bytes.len(), role, algo),
        None => find_by_size(bytes.len(), role),
    }
    .map_err(|err| hex_hint.explain(err))?;
    let expected_label = role
        .old_pem_label(algorithm)
        .ok_or_else(|| unsupported(role.name(), algorithm))?;
    require_pem_label(role.name(), pem_label, expected_label)?;
    Ok(Key {
        algorithm,
        bytes,
        old_format: true,
    })
}

fn check_size(size: usize, role: KeyRole, algorithm: Algorithm) -> Result<Algorithm> {
    let expected = role.key_size(algorithm);
    if size != expected {
        bail!(
            "Key size {size} bytes does not match algorithm {algorithm} \
             (expected {expected} bytes). {KEY_ENCODING_HINT}"
        );
    }
    Ok(algorithm)
}

fn find_by_size(size: usize, role: KeyRole) -> Result<Algorithm> {
    let accepted = || supported_algorithms().filter(|algorithm| role.accepts(*algorithm));
    let matches: Vec<_> = accepted()
        .filter(|algorithm| role.key_size(*algorithm) == size)
        .collect();
    match matches[..] {
        [algorithm] => Ok(algorithm),
        [] => {
            let mut sizes: Vec<_> = accepted()
                .map(|algorithm| role.key_size(algorithm).to_string())
                .collect();
            sizes.dedup();
            bail!(
                "Unknown {} size: {size} bytes. Expected one of {}. {KEY_ENCODING_HINT}",
                role.name(),
                sizes.join(", ")
            )
        }
        _ => {
            let options: Vec<_> = matches
                .iter()
                .map(|algorithm| format!("--algo {}", argument_name(*algorithm)))
                .collect();
            bail!(
                "SLH-DSA key detected ({size} bytes) but small vs fast variant is ambiguous. \
                 Pass the algorithm the key was generated for: {} (only SHAKE sets are supported).",
                options.join(" or ")
            )
        }
    }
}
