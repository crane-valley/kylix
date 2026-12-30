# Key Format Fuzz Testing

This directory contains the `cargo-fuzz` target for `kylix_pqc::keys`, which reads
SubjectPublicKeyInfo and PKCS#8 key files.

## Available Targets

- **fuzz_key_formats**: Reads raw bytes, arbitrary text inside a PEM block, and patched
  valid files of all 18 parameter sets, each as a private and as a public key. An accepted
  key must survive being written and read again. RustCrypto `pkcs8` must accept the same
  DER and find the same fields in it, and a PEM block must give the same result as the DER
  that `base64ct` finds in it.

## Running

See `kylix-ml-dsa/fuzz/README.md` for the requirements.

```bash
cd kylix
cargo +nightly fuzz run fuzz_key_formats -- -max_len=10752 -max_total_time=60
```

Do not post findings in public. See `SECURITY.md`.
