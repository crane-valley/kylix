use anyhow::{Context, Result};
use kylix_pqc::ml_kem::{self, Kem};
use std::fs;
use std::io::{self, IsTerminal, Read};
use std::path::PathBuf;
use zeroize::Zeroizing;

use crate::cli::{Algorithm, OutputFormat};
use crate::io::{
    decode_input, encode_output, ensure_distinct_from_secret_file, shared_secret_sink,
    write_secret_file, write_secret_to_stderr, InputFormat, KemCommand,
};

const SECRET_KEY_LABELS: [&str; 1] = [Algorithm::MlKem768.info().sec_label];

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
    let key = decode_input(
        &sk_data,
        "secret key",
        InputFormat::secret_key(key_format, format),
        &SECRET_KEY_LABELS,
    )?;
    let hex_hint = key.hex_hint;
    let sk_bytes = Zeroizing::new(key.bytes);
    drop(sk_data);

    let out_format = format.unwrap_or_default();
    let algo =
        Algorithm::detect_kem_from_sec_key(sk_bytes.len()).map_err(|err| hex_hint.explain(err))?;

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
        &[algo.output_label()],
    )?
    .bytes;

    if verbose {
        eprintln!("Ciphertext size: {} bytes", ct_bytes.len());
    }

    let ss_bytes_raw: Vec<u8> = match algo {
        Algorithm::MlKem512 => {
            kem_decaps!(ml_kem::ml_kem_512, ml_kem::MlKem512, sk_bytes, ct_bytes)
        }
        Algorithm::MlKem768 => {
            kem_decaps!(ml_kem::ml_kem_768, ml_kem::MlKem768, sk_bytes, ct_bytes)
        }
        Algorithm::MlKem1024 => {
            kem_decaps!(ml_kem::ml_kem_1024, ml_kem::MlKem1024, sk_bytes, ct_bytes)
        }
        _ => unreachable!(),
    };
    let ss_bytes = Zeroizing::new(ss_bytes_raw);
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

    Ok(())
}
