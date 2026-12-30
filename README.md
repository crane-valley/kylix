# Kylix

[![CI](https://github.com/crane-valley/kylix/actions/workflows/ci.yml/badge.svg)](https://github.com/crane-valley/kylix/actions/workflows/ci.yml)
[![Benchmarks](https://img.shields.io/badge/Benchmarks-GitHub%20Pages-orange)](https://crane-valley.github.io/kylix/dev/bench/)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![MSRV](https://img.shields.io/badge/MSRV-1.85-blue.svg)](https://blog.rust-lang.org/2025/02/20/Rust-1.85.0/)

Kylix is an experimental implementation of NIST post-quantum cryptography
standards in pure Rust. It is available as source only.

## Security

> [!WARNING]
> This library is experimental and has **NOT been audited**. It is **NOT intended for production use**.

See [SECURITY.md](SECURITY.md) for security policy and vulnerability reporting.

## Features

- **ML-KEM** (FIPS 203): Module-Lattice-Based Key Encapsulation Mechanism
  - ML-KEM-512 (Security Level 1)
  - ML-KEM-768 (Security Level 3)
  - ML-KEM-1024 (Security Level 5)
- **ML-DSA** (FIPS 204): Module-Lattice-Based Digital Signature Algorithm
  - ML-DSA-44 (Security Level 2)
  - ML-DSA-65 (Security Level 3)
  - ML-DSA-87 (Security Level 5)
- **SLH-DSA** (FIPS 205): Stateless Hash-Based Digital Signature Algorithm
  - SHAKE-based variants (enabled by default):
    - SLH-DSA-SHAKE-128s/128f (Security Level 1)
    - SLH-DSA-SHAKE-192s/192f (Security Level 3)
    - SLH-DSA-SHAKE-256s/256f (Security Level 5)
  - SHA2-based variants (requires `slh-dsa-sha2` feature):
    - SLH-DSA-SHA2-128s/128f (Security Level 1)
    - SLH-DSA-SHA2-192s/192f (Security Level 3)
    - SLH-DSA-SHA2-256s/256f (Security Level 5)
- Standard key files with the `keys` feature: SubjectPublicKeyInfo and PKCS#8,
  as DER or PEM, interoperable with OpenSSL
- `no_std` compatible for embedded systems
- Constant-time coding for secret-dependent operations (best-effort, not
  formally verified; see [ARCHITECTURE.md](ARCHITECTURE.md#constant-time-operations))
- Secret keys and shared secrets zeroized on drop; coverage of intermediate
  values is best-effort (see [ARCHITECTURE.md](ARCHITECTURE.md#zeroization))
- SIMD backends for ML-KEM and ML-DSA (AVX2, NEON; WASM SIMD128 for ML-DSA)
  and for the SHAKE variants of SLH-DSA (AVX2, AVX-512, AArch64 SHA-3),
  enabled by the default `simd` feature where the target supports them, with
  a scalar fallback elsewhere (see
  [ARCHITECTURE.md](ARCHITECTURE.md#platform-detection))
- NIST ACVP vector tests for every parameter set (see
  [ARCHITECTURE.md](ARCHITECTURE.md#testing-strategy) for the covered groups)

## Installation

Kylix is [distributed from this repository](SECURITY.md#supported-versions).
We do not publish packages on crates.io. For reproducible builds, replace
`<commit>` in `Cargo.toml` with the full hash of a reviewed commit on `main`.

```toml
[dependencies]
kylix-pqc = { git = "https://github.com/crane-valley/kylix.git", rev = "<commit>" }
rand = "0.10"
```

The `slh-dsa-sha2` feature adds SHA2-based SLH-DSA variants to the defaults.

```toml
[dependencies]
kylix-pqc = { git = "https://github.com/crane-valley/kylix.git", rev = "<commit>", features = ["slh-dsa-sha2"] }
rand = "0.10"
```

For a SHA2-only SLH-DSA build, disable default features and enable
`slh-dsa-sha2`. Add `slh-dsa` to include the SHAKE variants as well.

```toml
[dependencies]
kylix-pqc = { git = "https://github.com/crane-valley/kylix.git", rev = "<commit>", default-features = false, features = ["std", "slh-dsa-sha2"] }
```

The facade's default features are `std`, `simd`, `ml-kem`, `ml-dsa` and
`slh-dsa`. `simd` enables the SIMD backends of all three families; with
`default-features = false`, add `simd` back to keep them. `keys` is off by
default. For `no_std`, disable the default features and enable only the
algorithms you need. The algorithm crates also have a flag per parameter set.

## Usage

For general use, take `MlKem768` for key encapsulation and `MlDsa65` for
signatures. `SlhDsaShake128f` rests on hash functions alone, at the cost of much
larger signatures.

### ML-KEM (Key Encapsulation)

```rust
use kylix_pqc::ml_kem::{MlKem768, Kem};
use rand::rng;

fn main() -> kylix_pqc::Result<()> {
    let mut rng = rng();

    // Generate a key pair
    let (decapsulation_key, encapsulation_key) = MlKem768::keygen(&mut rng)?;

    // Sender: Encapsulate a shared secret
    let (ciphertext, shared_secret_sender) = MlKem768::encaps(&encapsulation_key, &mut rng)?;

    // Receiver: Decapsulate the shared secret
    let shared_secret_receiver = MlKem768::decaps(&decapsulation_key, &ciphertext)?;

    // Both parties now have the same shared secret
    assert_eq!(shared_secret_sender.as_ref(), shared_secret_receiver.as_ref());

    Ok(())
}
```

### ML-DSA (Digital Signatures)

```rust
use kylix_pqc::ml_dsa::MlDsa65;
use kylix_pqc::traits::Signer;
use rand::rng;

fn main() -> kylix_pqc::Result<()> {
    let mut rng = rng();

    // Generate a signing key pair
    let (signing_key, verifying_key) = MlDsa65::keygen(&mut rng)?;

    // Sign a message (deterministic signing, no RNG needed)
    let message = b"Hello, post-quantum world!";
    let signature = MlDsa65::sign(&signing_key, message)?;

    // Verify the signature
    MlDsa65::verify(&verifying_key, message, &signature)?;

    Ok(())
}
```

For repeated ML-DSA signatures, call `let prepared = signing_key.prepare()?;`
once, then use `prepared.sign(message)?` or `prepared.signing_context()` for
each message. The prepared key borrows the original and allocates a public
matrix of 16, 30 or 56 KiB on the heap for ML-DSA-44, -65 or -87, respectively.

### SLH-DSA (Stateless Hash-Based Signatures)

```rust
use kylix_pqc::slh_dsa::SlhDsaShake128f;
use kylix_pqc::traits::Signer;
use rand::rng;

fn main() -> kylix_pqc::Result<()> {
    let mut rng = rng();

    // Generate a signing key pair
    let (signing_key, verifying_key) = SlhDsaShake128f::keygen(&mut rng)?;

    // Sign a message (deterministic signing, no RNG needed)
    let message = b"Hello, post-quantum world!";
    let signature = SlhDsaShake128f::sign(&signing_key, message)?;

    // Verify the signature
    SlhDsaShake128f::verify(&verifying_key, message, &signature)?;

    Ok(())
}
```

### Key Files

With the `keys` feature, `kylix_pqc::keys` reads and writes the formats of
RFC 9935, RFC 9881 and RFC 9909. A file names its own parameter set.

```rust
use kylix_pqc::keys::{Algorithm, Error, PrivateKey};
use kylix_pqc::ml_dsa::ml_dsa_65;

fn main() -> Result<(), Error> {
    let key = PrivateKey::generate(Algorithm::MlDsa65, &mut rand::rng())?;
    let pem = key.to_pem(); // wiped on drop

    // Accepts PEM or DER of any enabled parameter set
    let key = PrivateKey::decode(pem.as_bytes())?;
    println!("{}", key.algorithm()); // ML-DSA-65
    println!("{}", key.public_key().to_pem());

    // Use the key with the typed API
    let signing_key = ml_dsa_65::SigningKey::try_from(&key)?;
    let _context = signing_key.signing_context();

    Ok(())
}
```

ML-KEM and ML-DSA keys are written as their seed when it is known.
[Key files](kylix/docs/key-files.md) describes the API, the errors, what is
checked when a key is read, and what cannot be.

### Deterministic Signing

The `Signer::sign` implementations for ML-DSA and SLH-DSA sign deterministically (`rnd` set to 32 zero bytes in ML-DSA; `opt_rand = PK.seed` in SLH-DSA), so signing the same message with the same key always yields the same signature. Both FIPS 204 and FIPS 205 make hedged (randomized) signing the default, and deterministic signing gives up the extra protection hedging provides against fault-injection and some side-channel attacks; hedged signing and context strings are not exposed by the public API (tracked in [PLANS.md](PLANS.md)).

## Command-Line Interface

The `kylix` command generates keys, encapsulates, signs and verifies with
standard key files. Install it from a reviewed commit:

```sh
cargo install --locked --git https://github.com/crane-valley/kylix --rev "<commit>" kylix-cli
```

See the [CLI guide](kylix-cli/README.md) for its commands and file formats.

## Repository Guide

- [ARCHITECTURE.md](ARCHITECTURE.md) - crate graph, feature layout, security design, and testing
- [BENCHMARKS.md](BENCHMARKS.md) - current benchmark data and comparison notes
- [PLANS.md](PLANS.md) - active roadmap and near-term priorities
- [CLAUDE.md](CLAUDE.md) - contributor workflow and verification expectations

## Crate Structure

| Package | Path | Description |
|---------|------|-------------|
| `kylix-pqc` | `kylix/` | Facade crate with re-exports |
| `kylix-core` | `kylix-core/` | Core traits, errors, and shared macros |
| `kylix-ml-kem` | `kylix-ml-kem/` | ML-KEM (FIPS 203) implementation |
| `kylix-ml-dsa` | `kylix-ml-dsa/` | ML-DSA (FIPS 204) implementation |
| `kylix-slh-dsa` | `kylix-slh-dsa/` | SLH-DSA (FIPS 205) implementation |
| `kylix-cli` | `kylix-cli/` | The `kylix` command-line tool |
| `kylix-bench` | `kylix-bench/` | Criterion benchmarks and benchmark reports |

Plain Cargo commands cover the library crates. The CLI and the benchmarks need
`-p` or `--workspace`. The workspace excludes `timing/` (dudect-based timing
tests) and each crate's `fuzz/` directory.

## Changelog

See [CHANGELOG.md](CHANGELOG.md) for release history.

## Minimum Supported Rust Version

Kylix requires Rust 1.85 or later and uses Edition 2021. Pass an RNG
implementing `rand_core` 0.10's `CryptoRng`, such as `rand::rng()` from
`rand` 0.10. Custom RNGs must implement the new trait hierarchy.

For fresh builds on Rust 1.85, Kylix pins `keccak` to 0.2.2 and the
optional `sha2` dependency to 0.11.0. Projects that require a newer
patch of either crate in the same minor series may see a Cargo
resolution conflict. Development tools and tests use stable Rust.

## License

This project is licensed under the [MIT License](LICENSE).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for the workflow and checks, and
[CLAUDE.md](CLAUDE.md) for repository-specific guidance for coding agents.

## References

- [FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard](https://csrc.nist.gov/pubs/fips/203/final)
- [FIPS 204: Module-Lattice-Based Digital Signature Standard](https://csrc.nist.gov/pubs/fips/204/final)
- [FIPS 205: Stateless Hash-Based Digital Signature Standard](https://csrc.nist.gov/pubs/fips/205/final)
