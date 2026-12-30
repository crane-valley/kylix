use anyhow::{bail, Context, Result};
use kylix_pqc::keys::Algorithm;
use kylix_pqc::ml_dsa::{self, Signer};
use kylix_pqc::slh_dsa;
use std::fs;
use std::path::PathBuf;

use crate::cli::OutputFormat;
use crate::io::{decode_input, signature_label, stream_message, InputFormat};
use crate::key::{print_old_format_notice, read_key, KeyRole};

pub(crate) fn cmd_verify(
    pubkey: &PathBuf,
    input: &PathBuf,
    signature: &PathBuf,
    key_format: Option<OutputFormat>,
    format: Option<OutputFormat>,
    explicit_algo: Option<Algorithm>,
    verbose: bool,
) -> Result<()> {
    let pk_data = fs::read_to_string(pubkey).context("Failed to read public key file")?;
    let key = read_key(&pk_data, KeyRole::Verification, key_format, explicit_algo)?;
    let old_format = key.old_format;
    let (algo, pk_bytes) = (key.algorithm, key.bytes);

    if verbose {
        eprintln!("Detected algorithm: {}", algo);
        eprintln!("Verification key size: {} bytes", pk_bytes.len());
    }

    let sig_data = fs::read_to_string(signature).context("Failed to read signature file")?;
    let signature = decode_input(
        &sig_data,
        "signature",
        InputFormat::artifact(format),
        &[signature_label(algo)],
    )?;
    let sig_bytes = signature.bytes;

    if verbose {
        eprintln!("Signature size: {} bytes", sig_bytes.len());
    }

    macro_rules! verify_ml_dsa {
        ($module:ident, $scheme:ident) => {{
            let pk = ml_dsa::$module::VerificationKey::from_bytes(&pk_bytes)
                .map_err(|e| anyhow::anyhow!("Invalid verification key: {:?}", e))?;
            let sig = ml_dsa::$module::Signature::from_bytes(&sig_bytes)
                .map_err(|e| anyhow::anyhow!("Invalid signature: {:?}", e))?;
            let mut verifying = pk
                .verification_context(&sig)
                .map_err(|_| anyhow::anyhow!("Signature verification failed."))?;
            let file = fs::File::open(input).context("Failed to read input file")?;
            let len = stream_message(file, |chunk| verifying.update(chunk))
                .context("Failed to read input file")?;
            (verifying.finish(), len)
        }};
    }

    macro_rules! verify_slh_dsa {
        ($module:ident, $scheme:ident) => {{
            let pk = slh_dsa::$module::VerificationKey::from_bytes(&pk_bytes)
                .map_err(|e| anyhow::anyhow!("Invalid verification key: {:?}", e))?;
            let sig = slh_dsa::$module::Signature::from_bytes(&sig_bytes).map_err(|_| {
                signature.hex_hint.explain(anyhow::anyhow!(
                    "Signature size {} bytes does not match algorithm {} (expected {} bytes). \
                     Check that --algo, if given, names the parameter set the signature was \
                     made with and that the signature file is complete.",
                    sig_bytes.len(),
                    algo,
                    slh_dsa::$scheme::SIGNATURE_SIZE
                ))
            })?;
            let message = fs::read(input).context("Failed to read input file")?;
            (
                slh_dsa::$scheme::verify(&pk, &message, &sig),
                message.len() as u64,
            )
        }};
    }

    let (result, message_len) = dispatch_signature!(algo, verify_ml_dsa, verify_slh_dsa);
    if verbose {
        eprintln!("Message size: {} bytes", message_len);
    }

    match result {
        Ok(()) => {
            println!("Signature is valid.");
            if old_format {
                print_old_format_notice(KeyRole::Verification, verbose);
            }
            Ok(())
        }
        Err(_) => {
            bail!("Signature verification failed.")
        }
    }
}
