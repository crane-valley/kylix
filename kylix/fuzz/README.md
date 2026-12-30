# Key Format Fuzz Testing

This directory contains the `cargo-fuzz` target for `kylix_pqc::keys`, which reads
SubjectPublicKeyInfo and PKCS#8 key files.

## Available Targets

- **fuzz_key_formats**: Reads raw bytes, arbitrary text inside a PEM block, and patched
  valid files of all 18 parameter sets, each as a private and as a public key. An accepted
  key must survive being written and read again. RustCrypto `pkcs8` must accept the same
  DER and find the same fields in it, and a PEM block must give the same result as the DER
  that `base64ct` finds in it.

## Input Layout

`mode (1) || body`. The modes are:

- 0, raw: the body is the file.
- 1, PEM: the body is the text inside a `PRIVATE KEY` or `PUBLIC KEY` block.
- 2, patched: `set (1) || form (1) || cut (1) || offset (u16 LE) || patch`. A valid file
  of that parameter set and form is XORed with the patch and loses its last `cut` bytes,
  or gains them if `form` has its top bit set.

## Running

See `kylix-ml-dsa/fuzz/README.md` for the requirements.

```bash
cd kylix
cargo +nightly fuzz run fuzz_key_formats -- -max_len=10752 -max_total_time=60
```

Do not post findings in public. See `SECURITY.md`.
