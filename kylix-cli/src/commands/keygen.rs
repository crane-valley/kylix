use anyhow::{Context, Result};
use kylix_pqc::keys::PrivateKey;
use zeroize::Zeroizing;

use crate::cli::{Algorithm, OutputFormat};
use crate::io::{encode_output, PendingFile};

pub(crate) fn cmd_keygen(
    algo: Algorithm,
    output: &str,
    format: Option<OutputFormat>,
    verbose: bool,
) -> Result<()> {
    if verbose {
        eprintln!("Generating {} key pair...", algo);
    }

    let key = PrivateKey::generate(algo.library(), &mut rand::rng())
        .map_err(|err| anyhow::anyhow!("Key generation failed: {err}"))?;
    let pk_size = key.public_key().as_bytes().len();
    let sk_size = key.as_bytes().len();
    let (pk_encoded, sk_encoded) = match format.unwrap_or(OutputFormat::Pem) {
        OutputFormat::Pem => (Zeroizing::new(key.public_key().to_pem()), key.to_pem()),
        format => (
            encode_output(&key.public_key().to_der(), format, "PUBLIC KEY"),
            encode_output(&key.to_der(), format, "PRIVATE KEY"),
        ),
    };
    drop(key);

    let pub_path = format!("{}.pub", output);
    let sec_path = format!("{}.sec", output);

    let pub_pending = PendingFile::public(pub_path.as_ref(), &pk_encoded)
        .context("Failed to write public key")?;
    let sec_pending = PendingFile::secret(sec_path.as_ref(), &sk_encoded)?;
    drop(sk_encoded);
    sec_pending.commit()?;
    pub_pending.commit().context("Failed to write public key")?;

    if verbose {
        eprintln!("Public key size: {} bytes", pk_size);
        eprintln!("Secret key size: {} bytes", sk_size);
    }

    println!("Public key written to: {}", pub_path);
    println!("Secret key written to: {}", sec_path);

    Ok(())
}
