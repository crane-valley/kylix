use anyhow::{bail, Context, Result};
use kylix_pqc::ml_dsa::{self, Signer};
use kylix_pqc::slh_dsa;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use zeroize::Zeroizing;

use crate::cli::{Algorithm, OutputFormat, KEY_ENCODING_HINT};
use crate::io::{
    decode_input, encode_output, require_pem_label, stream_message, ArtifactOutput, InputFormat,
};

const SIGNING_KEY_LABELS: [&str; 2] = [
    Algorithm::MlDsa65.info().sec_label,
    Algorithm::SlhDsaShake128s.info().sec_label,
];

fn input_capacity(file: &File) -> Result<usize> {
    let len = file.metadata().map(|m| m.len()).unwrap_or_default();
    Ok(usize::try_from(len)?.saturating_add(1))
}

/// Sign a file with ML-DSA or SLH-DSA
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
    let key = decode_input(
        &sk_data,
        "signing key",
        InputFormat::secret_key(key_format, format),
        &SIGNING_KEY_LABELS,
    )?;
    let key_label = key.pem_label;
    let hex_hint = key.hex_hint;
    let sk_bytes = Zeroizing::new(key.bytes);
    drop(sk_data); // zeroize raw key string immediately after decoding

    let out_format = format.unwrap_or_default();

    // Use explicit algorithm if provided, otherwise detect from key size
    let algo = if let Some(a) = explicit_algo {
        // Validate key size matches the explicit algorithm
        if a.is_kem() {
            bail!("Algorithm {} is not a signature algorithm", a);
        }
        let expected_size = a.info().sec_key_size;
        if sk_bytes.len() != expected_size {
            return Err(hex_hint.explain(anyhow::anyhow!(
                "Key size {} bytes does not match algorithm {} (expected {} bytes). {}",
                sk_bytes.len(),
                a,
                expected_size,
                KEY_ENCODING_HINT
            )));
        }
        a
    } else {
        Algorithm::detect_dsa_from_signing_key(sk_bytes.len())
            .map_err(|err| hex_hint.explain(err))?
    };
    require_pem_label("signing key", key_label, algo.info().sec_label)?;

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
        ($module:ident) => {{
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
                     size, so check that --algo names the set the key was generated for (only \
                     SHAKE sets are supported) and that the key file is intact.",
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

    let sig_encoded = encode_output(&sig_bytes, out_format, algo.output_label());
    signature
        .write(sig_encoded.as_bytes())
        .context("Failed to write signature")?;

    if verbose {
        eprintln!("Signature size: {} bytes", sig_bytes.len());
    }

    println!("Signature written to: {}", output.display());

    Ok(())
}
