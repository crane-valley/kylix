# kylix-slh-dsa

Pure Rust implementation of **SLH-DSA** (Stateless Hash-Based Digital Signature Algorithm), as specified in [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final).

Part of the [Kylix](https://github.com/crane-valley/kylix) post-quantum cryptography library.

> [!WARNING]
> This library is experimental and has **NOT been audited**. Do not use in production.

## Features

- All 12 parameter sets: SHAKE and SHA2 variants at 128/192/256-bit security, fast and small
- Multi-lane Keccak for the SHAKE variants (AVX2, AVX-512, AArch64 SHA-3), with a scalar fallback
- Optional parallel signing via `rayon`
- `no_std` compatible (requires `alloc`)
- Constant-time comparisons via `subtle` (best-effort, not formally verified)
- Signing keys zeroized on drop via `zeroize`
- Tested against NIST ACVP vectors (keyGen and every sigVer group) for all 12
  parameter sets; signing is cross-checked against OpenSSL

## Usage

This crate is distributed from the Kylix repository rather than crates.io.
Add the Git dependency and pin a `rev` for reproducible builds (replace
`<commit>` with the full hash of the commit you want):

```toml
[dependencies]
kylix-slh-dsa = { git = "https://github.com/crane-valley/kylix.git", rev = "<commit>" }
rand = "0.10"
```

### Sign and Verify

```rust
use kylix_slh_dsa::{SlhDsaShake128f, Signer};

let mut rng = rand::rng();

// Key generation
let (sk, pk) = SlhDsaShake128f::keygen(&mut rng).unwrap();

// Sign a message
let message = b"Hello, post-quantum world!";
let signature = SlhDsaShake128f::sign(&sk, message).unwrap();

// Verify the signature
assert!(SlhDsaShake128f::verify(&pk, message, &signature).is_ok());
```

`Signer::sign` uses the deterministic variant of FIPS 205 (`opt_rand = PK.seed`), so signing the same message with the same key always yields the same signature. Unlike the hedged (randomized) signing default in FIPS 205, deterministic signing gives up extra protection against fault-injection and some side-channel attacks; hedged signing and context strings are not available in the public API (tracked in PLANS.md).

### Parallel Signing

Enable the `parallel` feature for faster signing via multi-threaded FORS computation:

```toml
kylix-slh-dsa = { git = "https://github.com/crane-valley/kylix.git", rev = "<commit>", features = ["parallel"] }
```

### Serialization

```rust
let sk_bytes = sk.as_bytes();
let pk_bytes = pk.as_bytes();
let sig_bytes = signature.as_bytes();

use kylix_slh_dsa::slh_dsa_shake_128f::{SigningKey, VerificationKey, Signature};
let sk = SigningKey::from_bytes(sk_bytes).unwrap();
let pk = VerificationKey::from_bytes(pk_bytes).unwrap();
let sig = Signature::from_bytes(sig_bytes).unwrap();
```

## Parameter Sets

### SHAKE-based (default)

| Variant | Security | PK | SK | Signature | Speed |
|---------|----------|-----|-----|-----------|-------|
| SHAKE-128s | Level 1 | 32 B | 64 B | 7,856 B | Slow |
| SHAKE-128f | Level 1 | 32 B | 64 B | 17,088 B | Fast |
| SHAKE-192s | Level 3 | 48 B | 96 B | 16,224 B | Slow |
| SHAKE-192f | Level 3 | 48 B | 96 B | 35,664 B | Fast |
| SHAKE-256s | Level 5 | 64 B | 128 B | 29,792 B | Slow |
| SHAKE-256f | Level 5 | 64 B | 128 B | 49,856 B | Fast |

### SHA2-based (optional)

Same sizes as SHAKE variants. Enable one or more of the per-variant features
such as `slh-dsa-sha2-128f` or `slh-dsa-sha2-256s`.

**Trade-off**: "fast" variants have larger signatures but significantly faster signing; "small" variants minimize signature size at ~10x slower signing.

## Feature Flags

| Flag | Default | Description |
|------|---------|-------------|
| `std` | Yes | Standard library support |
| `simd` | Yes | Multi-lane Keccak for the SHAKE variants |
| `slh-dsa-shake-128f` | Yes | Default variant |
| `slh-dsa-shake-{128s,192s,192f,256s,256f}` | No | Other SHAKE variants |
| `slh-dsa-sha2-{128s,128f,192s,192f,256s,256f}` | No | SHA2-based variants |
| `parallel` | No | Multi-threaded signing (requires `std`) |

### no_std

```toml
kylix-slh-dsa = { git = "https://github.com/crane-valley/kylix.git", rev = "<commit>", default-features = false, features = ["slh-dsa-shake-128f"] }
```

## WOTS+ and FORS hashing

The SHA2 variants compress the first public seed block once per WOTS+
operation and once per FORS tree during signing. Each PRF or F call starts
from that public prefix with a fresh hash state. The secret seed, chain
values and FORS leaf secrets are never part of the prefix.
The PRF keeps its wipeable compression routine. F uses the existing accelerated
backend with the limitations described in [ADR 0002](../docs/adr/0002-wipe-secret-sha2-state-in-slh-dsa.md).

Custom `HashSuite` implementations inherit independent `wots_hash` and
`fors_hash` methods that forward to their existing `prf_to` and `f_to`
methods. Both return an implementation of `SeededHash`, also available
under the original name `WotsHash`. The `parallel` feature keeps this
state local to each worker and adds no `Send` or `Sync` requirement.

## License

MIT
