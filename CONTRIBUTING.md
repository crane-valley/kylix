# Contributing to Kylix

Thanks for contributing.

## Before You Open A PR

- Keep changes focused and scoped to a single concern when possible.
- Update docs and tests alongside behavior changes.
- Follow the "Security: Handling Sensitive Data" section in [CLAUDE.md](CLAUDE.md)
  when handling keys, seeds, or other sensitive material.

## Required Checks

Run these commands before opening a PR:

```sh
cargo fmt --all
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo clippy --all-targets --no-default-features -- -D warnings
cargo test --workspace --all-features
cargo run -p comment-check
```

Plain Cargo commands cover the library crates only. The `kylix` command-line
tool and `kylix-bench` need `--workspace` or `-p`. Do not combine `--workspace`
with `--no-default-features`: the CLI enables the default features of the
library, so scalar tests would use SIMD.

CI runs `cargo fmt --all --check` (instead of `cargo fmt --all`) and also fails a PR on the AArch64 clippy, documentation, MSRV (`1.85.0`), `no_std`, and `wasm32` SIMD128 checks below, as well as tests at `opt-level` 0 and `z`, the CLI tests on Linux, macOS and Windows, the `cargo audit` job ([.github/workflows/audit.yml](.github/workflows/audit.yml)), and the constant-time (dudect) gate (see [.github/workflows/ci.yml](.github/workflows/ci.yml)):

```sh
cargo clippy --all-targets --all-features --target aarch64-unknown-linux-gnu -- -D warnings
RUSTDOCFLAGS=-Dwarnings cargo doc --all-features --no-deps
cargo +1.85.0 check --workspace --all-features --exclude kylix-test-util --locked
cargo +1.85.0 check --manifest-path timing/Cargo.toml --locked

KEM=ml-kem-512,ml-kem-768,ml-kem-1024
DSA=ml-dsa-44,ml-dsa-65,ml-dsa-87
cargo build --package kylix-core --no-default-features --target thumbv7em-none-eabi
cargo build --package kylix-ml-kem --no-default-features --features "$KEM" --target thumbv7em-none-eabi
cargo build --package kylix-ml-dsa --no-default-features --features "$DSA" --target thumbv7em-none-eabi
cargo build --package kylix-slh-dsa --no-default-features --features slh-dsa-shake-128f --target thumbv7em-none-eabi
cargo build --package kylix-pqc --no-default-features --features ml-kem,ml-dsa,slh-dsa --target thumbv7em-none-eabi
cargo build --package kylix-core --no-default-features --target aarch64-unknown-none-softfloat
cargo build --package kylix-ml-kem --no-default-features --features "simd,$KEM" --target aarch64-unknown-none-softfloat
cargo build --package kylix-ml-dsa --no-default-features --features "simd,$DSA" --target aarch64-unknown-none-softfloat
cargo build --package kylix-slh-dsa --no-default-features --features simd,slh-dsa-shake-128f --target aarch64-unknown-none-softfloat
cargo build --package kylix-pqc --no-default-features --features ml-kem,ml-dsa,slh-dsa --target aarch64-unknown-none-softfloat

RUSTFLAGS="-Dwarnings -C target-feature=+simd128" cargo check --package kylix-ml-dsa --no-default-features --features simd,ml-dsa-44,ml-dsa-65,ml-dsa-87 --target wasm32-unknown-unknown
```

If your change touches `no_std` behavior or feature gating, also verify the
affected crate builds without default features.

NIST ACVP vector tests skip themselves when a crate's `tests/acvp/` directory
is absent (as in a partial source archive). Set `KYLIX_REQUIRE_ACVP=1` (as CI
does) to make an absent directory fail the tests instead. A vector file missing
from an existing `tests/acvp/` directory always fails the test that loads it.

```sh
KYLIX_REQUIRE_ACVP=1 cargo test --workspace --all-features
```

If your change touches secret-dependent code paths in ML-KEM, also run the
dudect timing harness, which lives in its own workspace under `timing/`:

```sh
cargo run --release --manifest-path timing/Cargo.toml --bin ml_kem
```

## Project Context

- [README.md](README.md) for package overview and public usage
- [ARCHITECTURE.md](ARCHITECTURE.md) for crate layout and design notes
- [CLAUDE.md](CLAUDE.md) for additional repository-specific guidance used by AI
  coding agents

## Pull Requests

- Use a clear title and describe the user-facing impact.
- Call out feature-flag, security, and compatibility implications explicitly.
- Maintainers handle merging and repository maintenance.
