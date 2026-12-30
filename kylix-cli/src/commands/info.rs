use anyhow::Result;
use kylix_pqc::keys::Family;
use kylix_pqc::ml_dsa::{self, Signer};
use kylix_pqc::ml_kem::{self, Kem};
use kylix_pqc::slh_dsa;

use crate::cli::{argument_name, ParameterSet, PARAMETER_SETS};

macro_rules! ciphertext_size {
    ($module:ident, $scheme:ident) => {
        ml_kem::$scheme::CIPHERTEXT_SIZE
    };
}

macro_rules! ml_dsa_signature_size {
    ($module:ident, $scheme:ident) => {
        ml_dsa::$scheme::SIGNATURE_SIZE
    };
}

macro_rules! slh_dsa_signature_size {
    ($module:ident, $scheme:ident) => {
        slh_dsa::$scheme::SIGNATURE_SIZE
    };
}

fn print_family(family: Family, title: &str, name_width: usize) -> Result<()> {
    println!("  {title}");
    for ParameterSet {
        algorithm,
        level,
        detail,
    } in PARAMETER_SETS
        .iter()
        .filter(|set| set.algorithm.family() == family)
    {
        let (output, output_size) = if family == Family::MlKem {
            ("CT", dispatch_kem!(*algorithm, ciphertext_size))
        } else {
            (
                "SIG",
                dispatch_signature!(*algorithm, ml_dsa_signature_size, slh_dsa_signature_size),
            )
        };
        println!(
            "    {:<name_width$} Security Level {level} ({detail})  PK: {}B  SK: {}B  {output}: {output_size}B",
            argument_name(*algorithm),
            algorithm.public_key_size(),
            algorithm.private_key_size(),
        );
    }
    println!();
    Ok(())
}

pub(crate) fn cmd_info() -> Result<()> {
    println!("Kylix - Post-Quantum Cryptography Library");
    println!();
    println!("Supported algorithms:");
    println!();
    print_family(
        Family::MlKem,
        "ML-KEM (FIPS 203) - Key Encapsulation Mechanism",
        12,
    )?;
    print_family(
        Family::MlDsa,
        "ML-DSA (FIPS 204) - Digital Signature Algorithm",
        12,
    )?;
    print_family(
        Family::SlhDsa,
        "SLH-DSA (FIPS 205) - Stateless Hash-Based Digital Signature Algorithm",
        20,
    )?;

    println!("Output formats:");
    println!("    hex    - Hexadecimal encoding (default, except for key files)");
    println!("    base64 - Base64 encoding");
    println!("    pem    - PEM format with headers (default for key files)");
    Ok(())
}
