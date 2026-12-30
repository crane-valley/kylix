use anyhow::{Context, Result};
use kylix_pqc::ml_kem::{self, Kem};
use std::fs;
use std::io::{self, IsTerminal, Read};
use std::path::PathBuf;
use zeroize::Zeroizing;

use crate::cli::OutputFormat;
use crate::io::{
    decode_input, encode_output, ensure_distinct_from_secret_file, shared_secret_sink,
    write_secret_file, write_secret_to_stderr, InputFormat, KemCommand, CIPHERTEXT_LABEL,
};
use crate::key::{print_old_format_notice, read_key, KeyRole};

pub(crate) fn cmd_decaps(
    key: &PathBuf,
    input: Option<&PathBuf>,
    secret_file: Option<&PathBuf>,
    key_format: Option<OutputFormat>,
    format: Option<OutputFormat>,
    verbose: bool,
) -> Result<()> {
    shared_secret_sink(
        KemCommand::Decaps,
        secret_file.is_some(),
        io::stderr().is_terminal(),
        io::stdout().is_terminal(),
    )?;
    if let Some(sf_path) = secret_file {
        ensure_distinct_from_secret_file(sf_path, "--key", key)?;
        if let Some(ct_path) = input {
            ensure_distinct_from_secret_file(sf_path, "--input", ct_path)?;
        }
    }

    let sk_data =
        Zeroizing::new(fs::read_to_string(key).context("Failed to read secret key file")?);
    let key = read_key(&sk_data, KeyRole::Decapsulation, key_format, None)?;
    let old_format = key.old_format;
    let (algo, sk_bytes) = (key.algorithm, key.bytes);
    drop(sk_data);

    let out_format = format.unwrap_or_default();

    if verbose {
        eprintln!("Detected algorithm: {}", algo);
        eprintln!("Secret key size: {} bytes", sk_bytes.len());
    }

    let ct_data = if let Some(ct_path) = input {
        fs::read_to_string(ct_path).context("Failed to read ciphertext file")?
    } else {
        let mut buf = String::new();
        io::stdin()
            .read_to_string(&mut buf)
            .context("Failed to read ciphertext from stdin")?;
        buf
    };
    let ct_bytes = decode_input(
        &ct_data,
        "ciphertext",
        InputFormat::artifact(format),
        &[CIPHERTEXT_LABEL],
    )?
    .bytes;

    if verbose {
        eprintln!("Ciphertext size: {} bytes", ct_bytes.len());
    }

    macro_rules! decaps {
        ($module:ident, $scheme:ident) => {{
            let dk = ml_kem::$module::DecapsulationKey::from_bytes(&sk_bytes)
                .map_err(|e| anyhow::anyhow!("Invalid secret key: {:?}", e))?;
            let ct = ml_kem::$module::Ciphertext::from_bytes(&ct_bytes)
                .map_err(|e| anyhow::anyhow!("Invalid ciphertext: {:?}", e))?;
            let ss = ml_kem::$scheme::decaps(&dk, &ct)
                .map_err(|e| anyhow::anyhow!("Decapsulation failed: {:?}", e))?;
            Zeroizing::new(ss.as_ref().to_vec())
        }};
    }

    let ss_bytes = dispatch_kem!(algo, decaps);
    drop(sk_bytes);

    let ss_len = ss_bytes.len();
    let ss_encoded = encode_output(&ss_bytes, out_format, "SHARED SECRET");
    drop(ss_bytes);
    if let Some(sf_path) = secret_file {
        write_secret_file(sf_path, &ss_encoded)?;
        if verbose {
            eprintln!("Shared secret written to: {}", sf_path.display());
        }
    } else {
        write_secret_to_stderr("Shared secret", &ss_encoded)
            .context("Failed to write shared secret to stderr")?;
    }
    drop(ss_encoded);

    if verbose {
        eprintln!("Shared secret size: {} bytes", ss_len);
    }
    if old_format {
        print_old_format_notice(KeyRole::Decapsulation, verbose);
    }

    Ok(())
}
