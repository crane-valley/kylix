# kylix-core

Core traits, error types, and macros for the [Kylix](https://github.com/crane-valley/kylix) post-quantum cryptography library.

This crate is an internal building block — most users should depend on the
[`kylix-pqc`](https://github.com/crane-valley/kylix) facade or individual
algorithm crates instead.

## Contents

### Traits

- **`Kem`** — Key Encapsulation Mechanism (keygen, encaps, decaps). Used by `kylix-ml-kem`.
- **`Signer`** — Digital Signature (keygen, sign, verify). Used by `kylix-ml-dsa` and `kylix-slh-dsa`.

### Error Types

- **`Error`** — Unified error type (invalid lengths, verification failure, decapsulation failure, etc.)
- **`Result<T>`** — Alias for `core::result::Result<T, Error>`

### Macros

Compile-time code generation for lattice-based cryptography:

| Macro | Purpose |
|-------|---------|
| `define_barrett_reduce!` | Barrett modular reduction |
| `define_barrett_reduce_rounded!` | Barrett reduction with rounding (ML-KEM style) |
| `define_montgomery_reduce!` | Montgomery reduction |
| `define_montgomery_mul!` | Montgomery multiplication |
| `define_caddq!` | Constant-time conditional add q |
| `define_freeze!` | Canonical reduction to [0, q-1] |
| `define_ntt_forward!` | Cooley-Tukey forward NTT |
| `define_ntt_inverse!` | Gentleman-Sande inverse NTT |
| `define_simd_dispatch!` | Multi-platform SIMD dispatch (AVX2/NEON/WASM) |
| `define_has_avx2!` | Runtime SIMD feature detection |

### Hash

- `hash` module — SHA3-256, SHA3-512, SHAKE128 and SHAKE256 (FIPS 202) whose Keccak state is wiped after finalization and on drop, for hashing secret inputs
- `lanes` module — Keccak-f[1600] on 1, 2, 4 or 8 states at once, wiped on drop. `Engine::detect` returns `None` without the `simd` feature or a supported CPU

### Re-exports

- `zeroize::{Zeroize, ZeroizeOnDrop}` — Secure memory erasure

## Feature Flags

| Flag | Default | Description |
|------|---------|-------------|
| `std` | Yes | Enables the `std::error::Error` impl for `Error` and run-time CPU detection in `lanes` |
| `simd` | No | Compiles the vector backends of `lanes` |

### no_std

```toml
kylix-core = { git = "https://github.com/crane-valley/kylix.git", rev = "<commit>", default-features = false }
```

## License

MIT
