# Kylix CLI

Command-line interface for post-quantum cryptography operations using the [Kylix](../README.md) library.

## Security

> [!WARNING]
> This CLI and its library are experimental and have **NOT been audited**. They are **NOT intended for production use**.

See [SECURITY.md](../SECURITY.md) for the security policy and vulnerability reporting.

## Installation

Install from this repository with Rust 1.85 or later. Any `kylix-cli`
package on crates.io is unrelated to this project.

The first column of the following command's output identifies the latest
commit on `main`.

```sh
git ls-remote --exit-code https://github.com/crane-valley/kylix refs/heads/main
```

Review that commit on GitHub. To authenticate the source, compare its hash
with one from a trusted independent source. Record the full hash and
substitute it for `<commit>` below.

```sh
cargo install --locked --git https://github.com/crane-valley/kylix --rev "<commit>" kylix-cli
```

Add `--features bench` to include benchmarks. Use current stable Rust for
workspace tests and Criterion benchmarks.

## Usage

### Key Generation

```sh
# ML-KEM (Key Encapsulation)
kylix keygen -a ml-kem-768 -o kem

# ML-DSA (Digital Signature)
kylix keygen -a ml-dsa-65 -o dsa

# SLH-DSA (Stateless Hash-Based Signature)
kylix keygen -a slh-dsa-shake-128f -o slh
```

`keygen` writes the public key to `<name>.pub` and the private key to `<name>.sec`, as standard PEM files. See [Key files](#key-files).

### Encapsulation/Decapsulation (ML-KEM)

```sh
# Encapsulate (writes ciphertext to file and shared secret to owner-only file)
kylix encaps --pub kem.pub -o ciphertext.ct --secret-file sender.secret

# Decapsulate (recovers shared secret to owner-only file)
kylix decaps --key kem.sec -i ciphertext.ct --secret-file receiver.secret

# Without --secret-file, these commands only work interactively (stderr a terminal, and for decaps also stdout) and otherwise refuse with exit code 1
kylix encaps --pub kem.pub -o ciphertext.ct
kylix decaps --key kem.sec -i ciphertext.ct

# Without -o, encaps writes only the ciphertext to stdout (and the secret to --secret-file)
kylix encaps --pub kem.pub --secret-file sender.secret
```

### Secret handling

- **Shared secrets never go to stdout**: `encaps` and `decaps` write the shared secret to `--secret-file <path>` if given, or otherwise print it to stderr as `Shared secret: <value>` (for `-f pem`, a `Shared secret:` line followed by the PEM block) only when stderr is a terminal (`decaps` additionally requires stdout to be a terminal). Otherwise the command refuses before reading any input or doing any work (exit code 1, nothing on stdout, no secret printed, any existing `-o` file left untouched). Scripts and CI must use `--secret-file`. `--secret-file` must not refer to the same file as `--pub` or `--output` (`encaps`), or `--key` or `--input` (`decaps`); `encaps` repeats the `--output` check before committing `--secret-file` to catch aliases of a newly created output path, and the check remains best effort because it compares paths rather than open file identities, so shell redirections of stdout or stdin to `--secret-file` are not detected.
- **Owner-only atomic secret files**: `.sec` files from `keygen` and `--secret-file` outputs are created via a temporary file accessible only to the current user (mode `0600` on Unix, depending on the file system honouring permissions; an explicit protected ACL granting access to the current user only on Windows) and renamed over the destination, with temporary files removed on failure (though they can remain if the process is killed). On Windows file systems without ACL support (FAT/exFAT, some network shares), `kylix` prints a warning and continues.
- **Key-pair replacement**: `keygen` writes both files to temporary files first, then renames `.sec` and then `.pub`, so a failure before the first rename leaves an existing pair untouched. Overwriting an existing `.pub` preserves its Unix permission bits, and output paths that are directories are rejected up front. The two renames are not atomic as a pair: if renaming `.pub` fails after `.sec` succeeds, a new `.sec` sits next to the old `.pub`.

### Sign/Verify (ML-DSA, SLH-DSA)

ML-DSA signing and verification read the message in 64 KiB chunks. Message
buffering stays bounded as the file grows. Verification checks the signature
structure before opening the message. The current SLH-DSA signing and
verification APIs take the whole message. In particular, signing needs the
same bytes for two separate hashes.

```sh
# Create a file to sign
echo "hello" > document.txt

# Sign and verify with ML-DSA
kylix sign --key dsa.sec -i document.txt -o document.sig
kylix verify --pub dsa.pub -i document.txt -s document.sig

# Sign and verify with SLH-DSA
kylix sign --key slh.sec -i document.txt -o document.slh.sig
kylix verify --pub slh.pub -i document.txt -s document.slh.sig
```

`sign` checks each SLH-DSA signature with the public key stored in the
signing key. If they do not match, it exits with code 1 and writes no
signature.

ML-DSA and SLH-DSA use the pure signature interface defined in FIPS 204
and FIPS 205 with an empty context string.

For `sign` and `encaps`, use a separate output file. The CLI refuses to overwrite the signing key, input message, or encapsulation public key, including through hard links and symbolic links.

### Algorithm Information

```sh
kylix info
```

### Benchmarks (requires `bench` feature)

```sh
# Run all ML-KEM and ML-DSA benchmarks (SLH-DSA requires --algo)
kylix bench

# Benchmark specific algorithm
kylix bench -a ml-kem-768 -i 1000

# Compare with external tools (OpenSSL, liboqs)
kylix bench -a ml-kem-768 --compare

# Compare with OpenSSL
kylix bench -a ml-kem-768 --compare --with openssl
```

OpenSSL (3.5+) figures come from its own in-process `openssl speed` (which runs 1 second per operation regardless of `-i`), and liboqs figures come from its `speed_kem`/`speed_sig` tools. Each tool uses its own timing loop and inputs, so small differences are noise.

Pull requests run these comparisons in CI. See
[BENCHMARKS.md](../BENCHMARKS.md#comparison-benchmarks).

### Shell Completions

```sh
# Bash
mkdir -p ~/.local/share/bash-completion/completions
kylix completions bash > ~/.local/share/bash-completion/completions/kylix

# Zsh (add ~/.zfunc to fpath in .zshrc)
mkdir -p ~/.zfunc
kylix completions zsh > ~/.zfunc/_kylix

# Fish
mkdir -p ~/.config/fish/completions
kylix completions fish > ~/.config/fish/completions/kylix.fish
```

```powershell
# PowerShell (add to $PROFILE)
kylix completions powershell >> $PROFILE
```

## Supported Algorithms

| Algorithm | Type | NIST Level | Standard |
|-----------|------|------------|----------|
| ML-KEM-512 | KEM | 1 | FIPS 203 |
| ML-KEM-768 | KEM | 3 | FIPS 203 |
| ML-KEM-1024 | KEM | 5 | FIPS 203 |
| ML-DSA-44 | Signature | 2 | FIPS 204 |
| ML-DSA-65 | Signature | 3 | FIPS 204 |
| ML-DSA-87 | Signature | 5 | FIPS 204 |
| SLH-DSA-SHAKE-128s/f | Signature | 1 | FIPS 205 |
| SLH-DSA-SHAKE-192s/f | Signature | 3 | FIPS 205 |
| SLH-DSA-SHAKE-256s/f | Signature | 5 | FIPS 205 |

## Key Files

Key files are standard: SubjectPublicKeyInfo (`PUBLIC KEY`) and unencrypted PKCS#8 (`PRIVATE KEY`), as specified in RFC 9935 (ML-KEM), RFC 9881 (ML-DSA) and RFC 9909 (SLH-DSA). They were checked with OpenSSL 4.1.0 in both directions.

- The file names its algorithm, so commands that read a key need no `--algo`. `sign` and `verify` still accept it and stop if it contradicts the key.
- `keygen` writes PEM. With `-f hex` or `-f base64` it writes the DER content in that encoding.
- An ML-KEM or ML-DSA private key is stored as its seed. Files with the expanded key, or with both, can also be read.
- Encrypted private keys and the SLH-DSA SHA2 sets are not supported.

Commands that read a key file detect its encoding. `--key-format` enforces one; `--format` does not affect how a key file is read.

Versions up to 0.5.3 wrote raw key bytes, which do not name the parameter set. These files can still be read. `sign` and `decaps` then print a warning, and `verify` and `encaps` a note with `--verbose`. Old SLH-DSA key files need `--algo`, because the `-s` and `-f` sets of one security level have keys of the same size. Those versions cannot read the new files.

## Encoding Formats

In `encaps`, `decaps`, `sign` and `verify`, `--format` applies to ciphertexts, signatures and shared secrets:

- `hex` - Hexadecimal encoding (default output)
- `base64` - Base64 encoding
- `pem` - PEM format with algorithm-specific headers

When `--format` is omitted, inputs are auto-detected (PEM -> hex -> base64) and output defaults to hex. When it is specified, it applies to inputs and outputs and disables auto-detection. PEM input must carry the label the operation expects. Hex and base64 have no label and are identified by length.

```sh
# Base64 ciphertext (shared secret written to --secret-file)
kylix encaps --pub kem.pub -o ct.b64 -f base64 --secret-file sender64.secret

# No --format: auto-detect the ciphertext, hex output
kylix decaps --key kem.sec -i ct.b64 --secret-file receiver64.secret
```

## License

MIT License - see [LICENSE](../LICENSE) for details.
