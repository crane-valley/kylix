use anyhow::{Context, Result};
use kylix_pqc::ml_kem::{self, Kem};
use std::fs::File;
use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;
use zeroize::Zeroizing;

use crate::cli::OutputFormat;
use crate::io::{
    encode_output, ensure_distinct_from_secret_file, shared_secret_sink, write_secret_to_stderr,
    ArtifactOutput, KemCommand, ReservedSecretFile, CIPHERTEXT_LABEL,
};
use crate::key::{print_old_format_notice, read_key, KeyRole};

pub(crate) fn cmd_encaps(
    pubkey: &PathBuf,
    output: Option<&PathBuf>,
    secret_file: Option<&PathBuf>,
    key_format: Option<OutputFormat>,
    format: Option<OutputFormat>,
    verbose: bool,
) -> Result<()> {
    shared_secret_sink(
        KemCommand::Encaps,
        secret_file.is_some(),
        io::stderr().is_terminal(),
        io::stdout().is_terminal(),
    )?;
    if let Some(sf_path) = secret_file {
        ensure_distinct_from_secret_file(sf_path, "--pub", pubkey)?;
        if let Some(out_path) = output {
            ensure_distinct_from_secret_file(sf_path, "--output", out_path)?;
        }
    }

    let public_key = File::open(pubkey).context("Failed to read public key file")?;
    let pk_data = io::read_to_string(&public_key).context("Failed to read public key file")?;
    let key = read_key(&pk_data, KeyRole::Encapsulation, key_format, None)?;
    let old_format = key.old_format;
    let (algo, pk_bytes) = (key.algorithm, key.bytes);

    let out_format = format.unwrap_or_default();

    if verbose {
        eprintln!("Detected algorithm: {}", algo);
        eprintln!("Public key size: {} bytes", pk_bytes.len());
    }

    let ciphertext = output
        .map(|path| ArtifactOutput::new(path, [("--pub", public_key)]))
        .transpose()?;
    let reserved_secret = secret_file
        .map(|sf_path| ReservedSecretFile::create(sf_path))
        .transpose()?;

    macro_rules! encaps {
        ($module:ident, $scheme:ident) => {{
            let ek = ml_kem::$module::EncapsulationKey::from_bytes(&pk_bytes)
                .map_err(|e| anyhow::anyhow!("Invalid public key: {:?}", e))?;
            let (ct, ss) = ml_kem::$scheme::encaps(&ek, &mut rand::rng())
                .map_err(|e| anyhow::anyhow!("Encapsulation failed: {:?}", e))?;
            (ct.as_bytes().to_vec(), Zeroizing::new(ss.as_ref().to_vec()))
        }};
    }

    let (ct_bytes, ss_bytes) = dispatch_kem!(algo, encaps);

    let ct_encoded = encode_output(&ct_bytes, out_format, CIPHERTEXT_LABEL);

    let ss_len = ss_bytes.len();
    let ss_encoded = encode_output(&ss_bytes, out_format, "SHARED SECRET");
    drop(ss_bytes);

    // Written before the ciphertext, so that an unwritable secret file fails first; renamed only
    // afterwards, so that a failed ciphertext output leaves an existing secret file as it was.
    let pending_secret = reserved_secret
        .map(|reserved| reserved.write(&ss_encoded))
        .transpose()?;

    if let (Some(out_path), Some(ciphertext)) = (output, ciphertext) {
        ciphertext
            .write(ct_encoded.as_bytes())
            .context("Failed to write ciphertext")?;
        // Some aliases (a symlink to a missing target, a Windows trailing dot) resolve to the
        // ciphertext file only once it exists and pass the earlier check.
        if let Some(sf_path) = secret_file {
            ensure_distinct_from_secret_file(sf_path, "--output", out_path)
                .context("The ciphertext was written, but the shared secret was not saved")?;
        }
    } else {
        // Not println!: it panics on a closed pipe, and the abort in release builds would leave the
        // uncommitted secret file behind.
        let mut stdout = io::stdout().lock();
        writeln!(stdout, "{}", ct_encoded.as_str())
            .and_then(|()| stdout.flush())
            .context("Failed to write ciphertext to stdout")?;
    }

    if let Some(pending) = pending_secret {
        pending.commit()?;
    } else {
        write_secret_to_stderr("Shared secret", &ss_encoded)
            .context("Failed to write shared secret to stderr")?;
    }
    drop(ss_encoded);

    // Only after the commit, because eprintln! can panic in the same way.
    if verbose {
        if let Some(out_path) = output {
            eprintln!("Ciphertext written to: {}", out_path.display());
            eprintln!("Ciphertext size: {} bytes", ct_bytes.len());
        }
        if let Some(sf_path) = secret_file {
            eprintln!("Shared secret written to: {}", sf_path.display());
        }
        eprintln!("Shared secret size: {} bytes", ss_len);
    }
    if old_format {
        print_old_format_notice(KeyRole::Encapsulation, verbose);
    }

    Ok(())
}
