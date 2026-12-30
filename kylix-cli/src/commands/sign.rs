use anyhow::{Context, Result};
use kylix_pqc::keys::Algorithm;
use kylix_pqc::ml_dsa::{self, Signer};
use kylix_pqc::slh_dsa;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use zeroize::Zeroizing;

use crate::cli::OutputFormat;
use crate::io::{encode_output, signature_label, stream_message, ArtifactOutput};
use crate::key::{print_old_format_notice, read_key, KeyRole};

fn input_capacity(file: &File) -> Result<usize> {
    let len = file.metadata().map(|m| m.len()).unwrap_or_default();
    Ok(usize::try_from(len)?.saturating_add(1))
}

pub(crate) fn cmd_sign(
    key: &Path,
    input: &Path,
    output: &Path,
    key_format: Option<OutputFormat>,
    format: Option<OutputFormat>,
    explicit_algo: Option<Algorithm>,
    verbose: bool,
) -> Result<()> {
    let mut key_file = File::open(key).context("Failed to read signing key file")?;
    let mut sk_data = Zeroizing::new(String::new());
    sk_data
        .try_reserve(input_capacity(&key_file)?)
        .context("Failed to reserve signing key buffer")?;
    key_file
        .read_to_string(&mut sk_data)
        .context("Failed to read signing key file")?;
    let key = read_key(&sk_data, KeyRole::Signing, key_format, explicit_algo)?;
    let old_format = key.old_format;
    let (algo, sk_bytes) = (key.algorithm, key.bytes);
    drop(sk_data);

    let out_format = format.unwrap_or_default();

    if verbose {
        eprintln!("Detected algorithm: {}", algo);
        eprintln!("Signing key size: {} bytes", sk_bytes.len());
    }

    let mut input_file = File::open(input).context("Failed to read input file")?;
    let signature = ArtifactOutput::new(
        output,
        [
            ("--key", key_file),
            (
                "--input",
                input_file
                    .try_clone()
                    .context("Failed to retain input file")?,
            ),
        ],
    )?;

    macro_rules! sign_ml_dsa {
        ($module:ident, $scheme:ident) => {{
            let sk = ml_dsa::$module::SigningKey::from_bytes(&sk_bytes)
                .map_err(|e| anyhow::anyhow!("Invalid signing key: {:?}", e))?;
            drop(sk_bytes);
            let mut signing = sk.signing_context();
            let len = stream_message(&mut input_file, |chunk| signing.update(chunk))
                .context("Failed to read input file")?;
            let sig = signing
                .finish()
                .map_err(|e| anyhow::anyhow!("Signing failed: {:?}", e))?;
            (sig.as_bytes().to_vec(), len)
        }};
    }

    macro_rules! sign_slh_dsa {
        ($module:ident, $scheme:ident) => {{
            let sk = slh_dsa::$module::SigningKey::from_bytes(&sk_bytes)
                .map_err(|e| anyhow::anyhow!("Invalid signing key: {:?}", e))?;
            drop(sk_bytes);
            // PRF_msg and H_msg must see the same bytes, even if the file changes.
            let mut message = Vec::new();
            message
                .try_reserve(input_capacity(&input_file)?)
                .context("Failed to reserve message buffer")?;
            input_file
                .read_to_end(&mut message)
                .context("Failed to read input file")?;
            let sig = slh_dsa::$scheme::sign(&sk, &message)
                .map_err(|e| anyhow::anyhow!("Signing failed: {:?}", e))?;
            // Parameter sets of one security level have equal key sizes and the key bytes do not
            // name the set. A key of another set signs without an error, but its stored public
            // key rejects the result.
            slh_dsa::$scheme::verify(&sk.verification_key(), &message, &sig).map_err(|_| {
                anyhow::anyhow!(
                    "The signing key does not match {}: the new signature does not verify with \
                     the public key stored in the signing key. No signature was written. \
                     SLH-DSA parameter sets of the same security level have keys of the same \
                     size, so check that the key file is intact and that --algo, if given, names \
                     the set the key was generated for (only SHAKE sets are supported).",
                    algo
                )
            })?;
            (sig.as_bytes().to_vec(), message.len() as u64)
        }};
    }

    let (sig_bytes, message_len) = dispatch_signature!(algo, sign_ml_dsa, sign_slh_dsa);

    if verbose {
        eprintln!("Message size: {} bytes", message_len);
    }

    let sig_encoded = encode_output(&sig_bytes, out_format, signature_label(algo));
    signature
        .write(sig_encoded.as_bytes())
        .context("Failed to write signature")?;

    if verbose {
        eprintln!("Signature size: {} bytes", sig_bytes.len());
    }

    println!("Signature written to: {}", output.display());
    if old_format {
        print_old_format_notice(KeyRole::Signing, verbose);
    }

    Ok(())
}
