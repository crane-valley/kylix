# Kylix

[![CI](https://github.com/crane-valley/kylix/actions/workflows/ci.yml/badge.svg)](https://github.com/crane-valley/kylix/actions/workflows/ci.yml)
[![Benchmarks](https://img.shields.io/badge/Benchmarks-GitHub%20Pages-orange)](https://crane-valley.github.io/kylix-cli/dev/bench/)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![MSRV](https://img.shields.io/badge/MSRV-1.85-blue.svg)](https://blog.rust-lang.org/2025/02/20/Rust-1.85.0/)

A post-quantum cryptography library implementing NIST FIPS standards in pure Rust.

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
- `no_std` compatible for embedded systems
- Constant-time coding for secret-dependent operations (best-effort, not
  formally verified; see [ARCHITECTURE.md](ARCHITECTURE.md#constant-time-operations))
- Secret keys and shared secrets zeroized on drop; coverage of intermediate
  values is best-effort (see [ARCHITECTURE.md](ARCHITECTURE.md#zeroization))
- SIMD backends for ML-KEM and ML-DSA (AVX2, NEON; WASM SIMD128 for ML-DSA),
  enabled by the default `simd` feature where the target supports them, with
  a scalar fallback elsewhere (see
  [ARCHITECTURE.md](ARCHITECTURE.md#platform-detection))
- NIST ACVP vector tests for every parameter set (see
  [ARCHITECTURE.md](ARCHITECTURE.md#testing-strategy) for the covered groups)

## Installation

The Kylix crates were removed from crates.io, and the workspace is
distributed from this repository as source only. This project publishes no
code on crates.io, so do not assume any `kylix-*` crate there comes from
this project (see [SECURITY.md](SECURITY.md)). Add the Git dependency to
your `Cargo.toml` and pin a `rev` for reproducible builds (replace
`<commit>` with the full hash of the commit you want):

```toml
[dependencies]
kylix-pqc = { git = "https://github.com/crane-valley/kylix.git", rev = "<commit>" }
rand = "0.10"
```

To enable SHA2-based SLH-DSA variants alongside the default algorithms:

```toml
[dependencies]
kylix-pqc = { git = "https://github.com/crane-valley/kylix.git", rev = "<commit>", features = ["slh-dsa-sha2"] }
rand = "0.10"
```

For a SHA2-only SLH-DSA build, disable default features and enable
`slh-dsa-sha2` on its own (add `slh-dsa` as well to keep the SHAKE variants):

```toml
[dependencies]
kylix-pqc = { git = "https://github.com/crane-valley/kylix.git", rev = "<commit>", default-features = false, features = ["std", "slh-dsa-sha2"] }
```

The facade's default features are `std`, `simd`, `ml-kem`, `ml-dsa` and
`slh-dsa`. `simd` enables the ML-KEM and ML-DSA SIMD backends; with
`default-features = false`, add `simd` back to keep them.

## Usage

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

The `Signer::sign` implementations for ML-DSA and SLH-DSA sign deterministically (`rnd` set to 32 zero bytes in ML-DSA; `opt_rand = PK.seed` in SLH-DSA), so signing the same message with the same key always yields the same signature. Both FIPS 204 and FIPS 205 make hedged (randomized) signing the default, and deterministic signing gives up the extra protection hedging provides against fault-injection and some side-channel attacks; hedged signing and context strings are not exposed by the public API (tracked in [PLANS.md](PLANS.md)).

## Command-Line Interface

The `kylix` CLI is available in a separate repository: [crane-valley/kylix-cli](https://github.com/crane-valley/kylix-cli)

```bash
# Linux/macOS
curl --proto '=https' --tlsv1.2 -LsSf https://github.com/crane-valley/kylix-cli/releases/latest/download/kylix-cli-installer.sh | sh
```

```powershell
# Windows PowerShell
powershell -ExecutionPolicy ByPass -c "irm https://github.com/crane-valley/kylix-cli/releases/latest/download/kylix-cli-installer.ps1 | iex"
```

```bash
# Install from source
cargo install --git https://github.com/crane-valley/kylix-cli kylix-cli
```

See the [kylix-cli repository](https://github.com/crane-valley/kylix-cli) for full usage documentation.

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

The default workspace excludes `timing/` (dudect-based timing tests) and each crate's `fuzz/` directory.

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

Contributions are welcome. Start with [CONTRIBUTING.md](CONTRIBUTING.md) for the
human-facing workflow and checks, then see [CLAUDE.md](CLAUDE.md) for additional
repository-specific guidance used by coding agents.

## References

- [FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard](https://csrc.nist.gov/pubs/fips/203/final)
- [FIPS 204: Module-Lattice-Based Digital Signature Standard](https://csrc.nist.gov/pubs/fips/204/final)
- [FIPS 205: Stateless Hash-Based Digital Signature Standard](https://csrc.nist.gov/pubs/fips/205/final)
