use anyhow::{bail, Context, Result};
use kylix_pqc::ml_dsa::{self, Signer};
use kylix_pqc::slh_dsa;
use std::fs;
use std::path::PathBuf;

use crate::cli::{Algorithm, OutputFormat, KEY_ENCODING_HINT};
use crate::io::{decode_input, require_pem_label, stream_message, InputFormat};

const VERIFICATION_KEY_LABELS: [&str; 2] = [
    Algorithm::MlDsa65.info().pub_label,
    Algorithm::SlhDsaShake128s.info().pub_label,
];

/// Verify a signature with ML-DSA or SLH-DSA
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
    let key = decode_input(
        &pk_data,
        "public key",
        InputFormat::key(key_format, format),
        &VERIFICATION_KEY_LABELS,
    )?;
    let pk_bytes = key.bytes;

    // Use explicit algorithm if provided, otherwise detect from key size
    let algo = if let Some(a) = explicit_algo {
        // Validate key size matches the explicit algorithm
        if a.is_kem() {
            bail!("Algorithm {} is not a signature algorithm", a);
        }
        let expected_size = a.info().pub_key_size;
        if pk_bytes.len() != expected_size {
            return Err(key.hex_hint.explain(anyhow::anyhow!(
                "Key size {} bytes does not match algorithm {} (expected {} bytes). {}",
                pk_bytes.len(),
                a,
                expected_size,
                KEY_ENCODING_HINT
            )));
        }
        a
    } else {
        Algorithm::detect_dsa_from_verification_key(pk_bytes.len())
            .map_err(|err| key.hex_hint.explain(err))?
    };
    require_pem_label("public key", key.pem_label, algo.info().pub_label)?;

    if verbose {
        eprintln!("Detected algorithm: {}", algo);
        eprintln!("Verification key size: {} bytes", pk_bytes.len());
    }

    let sig_data = fs::read_to_string(signature).context("Failed to read signature file")?;
    let signature = decode_input(
        &sig_data,
        "signature",
        InputFormat::artifact(format),
        &[algo.output_label()],
    )?;
    let sig_bytes = signature.bytes;

    if verbose {
        eprintln!("Signature size: {} bytes", sig_bytes.len());
    }

    macro_rules! verify_ml_dsa {
        ($module:ident) => {{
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
                     Check that --algo names the parameter set the signature was made with and \
                     that the signature file is complete.",
                    sig_bytes.len(),
                    algo,
                    algo.info().output_size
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
            Ok(())
        }
        Err(_) => {
            bail!("Signature verification failed.")
        }
    }
}
