# kylix-ml-dsa

Pure Rust implementation of **ML-DSA** (Module-Lattice-Based Digital Signature Algorithm), as specified in [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final).

Part of the [Kylix](https://github.com/crane-valley/kylix) post-quantum cryptography library.

> [!WARNING]
> This library is experimental and has **NOT been audited**. Do not use in production.

## Features

- All three parameter sets: ML-DSA-44, ML-DSA-65, ML-DSA-87
- SIMD acceleration: AVX2 (x86-64; detected at runtime with `std`), NEON
  (AArch64 targets with the `neon` target feature), WASM-SIMD128
- Expanded verification key for 2-3x faster repeated verification
- `no_std` compatible (requires `alloc`)
- Constant-time coding for secret data via `subtle` (best-effort, not
  formally verified); signing time varies by design because of rejection
  sampling
- Signing keys zeroized on drop via `zeroize`
- Tested against NIST ACVP vectors: keyGen and every sigGen and sigVer group

## Usage

This crate is distributed from the Kylix repository rather than crates.io.
Add the Git dependency and pin a `rev` for reproducible builds (replace
`<commit>` with the full hash of the commit you want):

```toml
[dependencies]
kylix-ml-dsa = { git = "https://github.com/crane-valley/kylix.git", rev = "<commit>" }
rand = "0.10"
```

### Sign and Verify

```rust
use kylix_ml_dsa::{MlDsa65, Signer};

let mut rng = rand::rng();

// Key generation
let (sk, pk) = MlDsa65::keygen(&mut rng).unwrap();

// Sign a message
let message = b"Hello, post-quantum world!";
let signature = MlDsa65::sign(&sk, message).unwrap();

// Verify the signature
assert!(MlDsa65::verify(&pk, message, &signature).is_ok());
```

`Signer::sign` uses the deterministic variant of FIPS 204 (`rnd = 0`, 32 zero bytes), so signing the same message with the same key always yields the same signature. Unlike the hedged (randomized) signing default in FIPS 204, deterministic signing gives up extra protection against fault-injection and some side-channel attacks; hedged signing and context strings are not available in the public API (tracked in PLANS.md).

### Keeping the seed

`keygen` returns only the expanded keys. To store the 32-byte seed instead,
generate it first and expand it when needed. The seed is wiped on drop and
cannot be recovered from an expanded signing key.

```rust
use kylix_ml_dsa::{MlDsa65, Seed};

let seed = Seed::generate(&mut rand::rng());
let (sk, pk) = MlDsa65::keygen_from_seed(&seed);

let restored = Seed::from_bytes(seed.as_bytes()).unwrap();
assert_eq!(MlDsa65::keygen_from_seed(&restored).1.as_bytes(), pk.as_bytes());
assert_eq!(sk.verification_key().unwrap().as_bytes(), pk.as_bytes());
```

`verification_key` recomputes the public key at about the cost of `keygen`. It
returns `Error::EncodingError` if the secret vectors, `t0` and `tr` are not
consistent. It cannot check the signing seed `K`.

### Repeated signing

Prepare a signing key once to reuse its public matrix across signatures:

```rust
use kylix_ml_dsa::{MlDsa65, Signer};

let (sk, pk) = MlDsa65::keygen(&mut rand::rng()).unwrap();
let prepared = sk.prepare().unwrap();
let signature = prepared.sign(b"message").unwrap();
assert_eq!(signature.as_bytes(), MlDsa65::sign(&sk, b"message").unwrap().as_bytes());
assert!(MlDsa65::verify(&pk, b"message", &signature).is_ok());
```

The prepared key borrows the signing key and holds the matrix on the heap (16,
30 or 56 KiB for ML-DSA-44, 65 or 87). Secret polynomials and masks are unpacked
or generated again for each signature. `prepare` does not validate the contents
of an imported signing key.

### Incremental signing and verification

For ML-DSA-44, ML-DSA-65 and ML-DSA-87, feed the original message bytes to
`update`. This is pure ML-DSA with the same empty context and deterministic
signatures as `Signer::sign`. Chunk boundaries and empty chunks have no effect.
Both contexts borrow their key. Verification also borrows the signature.
Prepared keys offer the same `signing_context`.
Memory use is independent of the message size.

```rust
use kylix_ml_dsa::{MlDsa65, Signer};

let (sk, pk) = MlDsa65::keygen(&mut rand::rng()).unwrap();
let mut signing = sk.signing_context();
signing.update(b"first ");
signing.update(b"second");
let signature = signing.finish().unwrap();

let mut verifying = pk.verification_context(&signature).unwrap();
verifying.update(b"first second");
verifying.finish().unwrap();
```

Verification checks signature structure up front. Only a successful `finish`
authenticates the message. On a read error, drop the context without calling
`finish` so the truncated input is never signed or accepted.

### Expanded Verification (Batch Optimization)

Pre-expand the verification key for faster repeated verification with the same public key:

```rust
use kylix_ml_dsa::{MlDsa65, Signer};

let (sk, pk) = MlDsa65::keygen(&mut rand::rng()).unwrap();

// One-time expansion (~68 µs)
let expanded = pk.expand().unwrap();

// Fast verification (~38 µs vs ~101 µs regular)
for msg in [b"first", b"other"] {
    let sig = MlDsa65::sign(&sk, msg).unwrap();
    MlDsa65::verify_expanded(&expanded, msg, &sig).unwrap();
}
```

Break-even at 2 verifications with the same key.

### Serialization

```rust
use kylix_ml_dsa::ml_dsa_65::{Signature, SigningKey, VerificationKey};
use kylix_ml_dsa::{MlDsa65, Signer};

let (sk, pk) = MlDsa65::keygen(&mut rand::rng()).unwrap();
let sig = MlDsa65::sign(&sk, b"message").unwrap();

let sk = SigningKey::from_bytes(sk.as_bytes()).unwrap();
let pk = VerificationKey::from_bytes(pk.as_bytes()).unwrap();
let sig = Signature::from_bytes(sig.as_bytes()).unwrap();
```

## Parameter Sets

| Variant | Security Level | Signing Key | Verification Key | Signature |
|---------|---------------|-------------|-----------------|-----------|
| ML-DSA-44 | 2 (128-bit) | 2,560 B | 1,312 B | 2,420 B |
| ML-DSA-65 | 3 (192-bit) | 4,032 B | 1,952 B | 3,309 B |
| ML-DSA-87 | 5 (256-bit) | 4,896 B | 2,592 B | 4,627 B |

## Feature Flags

| Flag | Default | Description |
|------|---------|-------------|
| `std` | Yes | Standard library support |
| `simd` | Yes | SIMD optimizations (AVX2/NEON/WASM-SIMD128) |
| `ml-dsa-44` | No | Enable ML-DSA-44 |
| `ml-dsa-65` | Yes | Enable ML-DSA-65 |
| `ml-dsa-87` | No | Enable ML-DSA-87 |

### no_std

```toml
kylix-ml-dsa = { git = "https://github.com/crane-valley/kylix.git", rev = "<commit>", default-features = false, features = ["ml-dsa-65"] }
```

## License

MIT
