# Kylix Architecture

Kylix is a pure-Rust implementation of the NIST post-quantum standards
ML-KEM (FIPS 203), ML-DSA (FIPS 204) and SLH-DSA (FIPS 205). The workspace is
distributed as source from this repository (all packages are
`publish = false`). MSRV: 1.85.

## Crate Dependency Graph

```
kylix-pqc (umbrella crate)
├── kylix-core         (traits, errors, macros)
├── kylix-ml-kem       (FIPS 203 — lattice KEM)
├── kylix-ml-dsa       (FIPS 204 — lattice signatures)
└── kylix-slh-dsa      (FIPS 205 — hash-based signatures)

kylix-cli (the `kylix` command) and kylix-bench depend on kylix-pqc
```

Each algorithm crate depends on `kylix-core` for shared infrastructure. The umbrella crate `kylix-pqc` re-exports all algorithms behind feature flags.

```
kylix-core provides:
├── Kem trait          → used by kylix-ml-kem
├── Signer trait       → used by kylix-ml-dsa, kylix-slh-dsa
├── Error / Result     → used by all
├── Reduction macros   → used by kylix-ml-kem (i16/q=3329), kylix-ml-dsa (i32/q=8380417)
├── NTT macros         → used by kylix-ml-kem, kylix-ml-dsa
├── SIMD dispatch      → used by kylix-ml-kem, kylix-ml-dsa
└── Multi-lane Keccak  → used by kylix-ml-kem, kylix-ml-dsa, kylix-slh-dsa
```

## Workspace Layout

| Path | Package | Notes |
|------|---------|-------|
| `kylix/` | `kylix-pqc` | Facade crate, and the key file formats in `src/keys/` |
| `kylix-core/` | `kylix-core` | Shared traits, errors, reduction/NTT/SIMD macros, wipeable and multi-lane Keccak |
| `kylix-ml-kem/` | `kylix-ml-kem` | ML-KEM implementation crate |
| `kylix-ml-dsa/` | `kylix-ml-dsa` | ML-DSA implementation crate |
| `kylix-slh-dsa/` | `kylix-slh-dsa` | SLH-DSA implementation crate |
| `kylix-cli/` | `kylix-cli` | The `kylix` command-line tool, with its own ADRs in `kylix-cli/docs/adr/` |
| `kylix-bench/` | `kylix-bench` | Criterion benchmarks, and the report types of `kylix bench` |
| `timing/` | `kylix-timing` | Dudect-based timing checks, excluded from the default workspace |
| `tools/comment-check/` | `comment-check` | Counts source comments against a recorded budget (`docs/adr/0008-count-source-comments-against-a-recorded-budget.md`) |
| `{crate}/fuzz/` | cargo-fuzz targets | Per-crate fuzz harnesses, excluded from the default workspace |

`default-members` lists the library crates, so plain Cargo commands leave out
the CLI, the benchmarks and the tools. Building the CLI in the same command
would enable the library's default features and turn a `--no-default-features`
build into a SIMD build
(`docs/adr/0009-merge-the-cli-repository.md`).

## Module Layout

Every algorithm crate shares a small common core (`lib.rs`, per-variant
wrapper modules, `types.rs`, `params.rs`, and `hash.rs`). Beyond that the
layout follows the algorithm family, so the lattice crates and SLH-DSA differ.

The lattice crates (ML-KEM, ML-DSA) are built around polynomial arithmetic:

```
kylix-ml-kem/src/            kylix-ml-dsa/src/
├── lib.rs                   ├── lib.rs
├── {variant}.rs             ├── {variant}.rs      # ml_dsa_65.rs, ...
├── types.rs                 ├── types.rs
├── params.rs                ├── params.rs
├── poly.rs                  ├── poly.rs
├── polyvec.rs               ├── polyvec.rs
├── ntt.rs                   ├── ntt.rs
├── reduce.rs                ├── reduce.rs
├── sample.rs                ├── sample.rs
├── hash.rs                  ├── hash.rs
├── encode.rs                ├── packing.rs        # bit-packing (no encode.rs)
├── matrix.rs                ├── rounding.rs       # Power2Round / Decompose
├── k_pke.rs                 ├── sign.rs
├── kem.rs                   └── simd/
└── simd/                        ├── avx2.rs
    ├── avx2.rs                  ├── neon.rs
    └── neon.rs                  └── wasm.rs       # ML-DSA only
```

`ntt.rs` and `reduce.rs` are generated via the kylix-core macros.

SLH-DSA is hash-based and has no polynomial layer, so its modules mirror the
FIPS 205 construction instead:

```
kylix-slh-dsa/src/
├── lib.rs
├── {variant}.rs        # slh_dsa_shake_128f.rs, slh_dsa_sha2_256s.rs, ...
├── types.rs
├── params.rs
├── sign.rs             # slh_keygen / slh_sign / slh_verify
├── wots.rs             # WOTS+ one-time signatures
├── fors.rs             # FORS signing and recovery, optional Rayon tree iteration
├── xmss.rs             # XMSS subtrees
├── hypertree.rs        # Hypertree (HT) over XMSS layers
├── address.rs          # ADRS structure
├── hash.rs             # HashSuite trait
├── hash_shake.rs       # SHAKE instantiation
├── hash_sha2.rs        # SHA2 instantiation
├── lanes.rs            # WOTS+ and FORS on multi-lane Keccak (SHAKE sets)
└── utils.rs            # base_2b, WOTS+ checksum
```

The `parallel` feature distributes FORS trees across Rayon workers.
Both modes use the same tree implementation and disjoint signature slices.

## SIMD Optimization

### Dispatch Mechanism

SIMD is implemented via `define_simd_dispatch!` from kylix-core:

```rust
kylix_core::define_simd_dispatch! {
    pub fn ntt(poly: &mut Poly) -> bool;
    avx2: avx2::ntt_avx2(&mut poly.coeffs),
    neon: neon::ntt_neon(&mut poly.coeffs)
}
```

The generated function returns `bool` indicating whether SIMD was used. Scalar fallback is always available.

### Platform Detection

| Platform | Detection | Method |
|----------|-----------|--------|
| x86-64 AVX2 | Runtime | `is_x86_feature_detected!("avx2")` (std) or compile-time flag |
| AArch64 NEON | Compile-time | `cfg!(target_feature = "neon")`; AArch64 targets without NEON (such as `aarch64-unknown-none-softfloat`) use scalar code |
| WASM-SIMD128 | Compile-time | `cfg!(target_feature = "simd128")` |

Multi-lane Keccak also has AVX-512F and AVX-512VL backends, compiled with Rust
1.89 or newer, and NEON backends with and without the AArch64 SHA-3 extension.
On x86-64, H, G and J of ML-KEM and word-aligned single hashes of ML-DSA use
AVX-512VL together with AVX2 and AVX-512F, or else BMI1 and BMI2. These x86-64
features are detected like AVX2. SHA-3 is also detected at run time with `std`.

### Parallelism by Coefficient Width

| Crate | Coefficient | Modulus | AVX2 (256-bit) | NEON (128-bit) | WASM (128-bit) |
|-------|------------|---------|----------------|----------------|----------------|
| ML-KEM | `i16` | q = 3329 | 16 parallel | 8 parallel | — |
| ML-DSA | `i32` | q = 8380417 | 8 parallel | 4 parallel | 4 parallel |

### Optimized Operations

- **NTT forward/inverse**: Cooley-Tukey butterflies with Montgomery multiplication
- **Basemul / Pointwise mul**: Polynomial multiplication in NTT domain
- **Barrett reduction**: Division-free modular reduction
- **Montgomery reduction**: Efficient modular arithmetic for NTT domain

## Security Design

### Constant-Time Operations

Secret-dependent selections and comparisons use `subtle` (`Choice`,
`ConditionallySelectable`, `ct_eq`) or mask arithmetic, and checks over
secret data accumulate a result instead of returning early:

```rust
// Accumulate results via bitwise operations — no early returns
let mut pass = Choice::from(1u8);
for p in &self.polys {
    pass &= p.check_norm_ct(bound);
}
bool::from(pass)
```

**Protected operations**: norm checking, hypertree verification, implicit
rejection (ML-KEM decapsulation), and ML-KEM compression and `ByteDecode12`,
which use a multiply-shift and a masked subtraction instead of division by q
(hardware division has operand-dependent latency at opt-level 0 and `z`).

This is a best-effort property of the source code. It is not formally
verified, and a compiler or target can still introduce variable-time
instructions. ML-DSA signing uses rejection sampling, so its running time
varies with the number of attempts by design. SLH-DSA control flow depends
only on public values (the message digest selects tree and leaf indices), and
SLH-DSA has no timing tests.

**Timing checks**: `timing/` holds dudect-bencher harnesses. The CI gate
covers ML-KEM-768 decapsulation only. It compares valid vs invalid and
fixed vs random ciphertexts for both one-shot and prepared decapsulation,
with 1M measurements per comparison. A bench
whose |max t| exceeds 10 is rerun, and it counts as a leak only if a majority
of up to three runs exceed 10; 4.5 < |max t| <= 10 is a warning. The job also
fails when a run exits abnormally or does not complete, when a bench result is
missing or unparsable, or when a threshold comparison fails. The gate catches
gross leaks, such as a branch on the implicit-rejection comparison (|t| near
1000 in a deliberate test), but a shared, noisy runner cannot reliably detect
small leaks: unchanged code once gave |t| = 16 there and 2 to 5 on other runs.
The limit of 10 is the "test failed" level of dudect. The gate says nothing
about ML-DSA, SLH-DSA, other ML-KEM operations, or builds other than the x86_64
release build it runs. The `ml_dsa` harness is for manual runs only. In addition, `timing/src/bin/ml_kem.rs` generates a
single decapsulation key from a `StdRng` seeded with `[42u8; 32]` and varies
only the ciphertext, so the gate cannot detect timing that depends only on the
secret-key value.

### Zeroization

Secret key types (signing keys, decapsulation keys) and shared secrets
implement `Zeroize + ZeroizeOnDrop`. Signing, key generation and
decapsulation hold secret intermediates such as polynomial vectors, seeds and
nonces in `Zeroizing` wrappers where the code controls the storage.

Hashes that absorb secret material run on wipeable state:

- The secret-absorbing SHA3/SHAKE calls in ML-KEM, ML-DSA and the SLH-DSA
  SHAKE sets (in SLH-DSA: PRF, PRF_msg and F) use the sponge in
  `kylix_core::hash`. Its Keccak state is its only storage and is wiped after
  finalization and on drop
  (`docs/adr/0001-wipe-secret-absorbing-hash-state.md`). With `simd` and a
  supported CPU, ML-KEM noise and J, ML-DSA secret and mask expansion (on
  x86-64 also G of ML-KEM and the word-aligned SHAKE256 hashes of ML-DSA) and
  batched SLH-DSA PRF, F and FORS H calls use `kylix_core::lanes::State`
  instead, which is also wiped on drop
  (`docs/adr/0005-share-one-multi-lane-keccak-engine.md`). Matrix expansion in
  both crates runs there too, although its input is public. Other hashes over
  public inputs (for example SLH-DSA H in XMSS trees, T_l and H_msg) stay on
  the `shake`, `sha3` and `sha2` crates.
- In the SLH-DSA SHA2 sets, PRF (SK.seed) and the HMAC PRF_msg (SK.prf) run on
  in-crate SHA-256/SHA-512 hashers whose state and buffer are wiped after
  finalization and on drop, and whose compression wipes its message schedule
  and working variables after every block. F uses `sha2::block_api::compress256` inside
  a wiped wrapper (`docs/adr/0002-wipe-secret-sha2-state-in-slh-dsa.md`).
  Each WOTS+ operation and each FORS signing tree reuse only the SHA-256
  state after the zero-padded public seed block. Each PRF call uses a fresh
  in-crate hasher that wipes the compression scratch. Each F call uses a
  fresh accelerated wrapper with the F-specific limitations described below.
  The defaults for `HashSuite::wots_hash` and `HashSuite::fors_hash` delegate
  independently to F and PRF for SHAKE and downstream hash suites.
  SLH-DSA signing borrows all four key fields. The fields of `sign::SecretKey`
  are private, because an array copied out of it would not be wiped. Unrevealed
  leaf secrets are scoped to one leaf in a `Zeroizing` buffer.
- ML-KEM writes CBD noise, message encodings, decoded secret polynomials,
  NTT products, m' and the shared secret into caller-owned zeroizing
  destinations. Matrix products are encoded one row at a time. Decryption
  decodes one secret polynomial at a time into a reusable slot.
- One-shot and prepared ML-KEM encapsulation write directly into the typed
  ciphertext. Decapsulation re-encrypts into two fixed-size buffers on the
  stack (768, 1088 or 1568 bytes in total). Both parts are compared in full
  before secret selection and wiped on drop. The low-level
  `kem::ml_kem_encaps` still allocates the returned `Vec`.

Coverage of intermediates is still best-effort. Known residuals, recorded in
the two ADRs and in `PLANS.md`:

- `kem::ml_kem_encaps` and `kem::ml_kem_decaps` return the shared secret as a
  plain `[u8; 32]`, and the `Kem` trait methods return `SharedSecret` by
  value, so the move out of the method can leave an unwiped copy.
- ML-DSA `mul_vec`, `pointwise_mul`, `Poly::add` and `expand_s` return fresh
  values that callers must wipe or wrap in `Zeroizing`.
- Registers and stack spills are not wiped: the per-lane word in absorb and
  squeeze, the scratch lanes inside `keccak::Keccak::with_f1600`, vector
  registers spilled by the multi-lane permutation (on AVX-512 and NEON its
  working copy of the state), and the round
  temporaries and byte-wise digest output of the in-crate SHA-2 compression.
- SLH-DSA SHA2 F: where `sha2` runs its portable backend (CPUs without
  SHA-NI, and targets without an accelerated backend such as thumbv7em),
  `sha2::block_api::compress256` copies the input block and chaining state into unwiped
  locals. These hold PK.seed, ADRSc and one-time WOTS+ or FORS values, not
  SK.seed or SK.prf.
- Moving a hasher after absorbing leaves an unwiped copy; every call site
  creates its hasher as a local and does not move it after the first update.
- Output buffers of the hash functions are the caller's to wipe.

### Input Validation

- `from_bytes()` validates length on all key/signature types
- ML-KEM and ML-DSA reject an eta, compression width or gamma that no FIPS
  parameter set uses at compile time (`EtaCheck`, `CompressCheck`,
  `Gamma1Check`, `Gamma2Check`). Combinations are not checked. Without the
  guards a wrong value would panic, produce a mis-sized signature or, for the
  ML-DSA eta, sample an all-zero secret.
- The low-level modules `kylix_ml_kem::kem` and `kylix_ml_dsa::sign` are public
  only for ACVP vectors, fuzz targets and the timing harness, which need
  deterministic entry points. Any other caller must supply fresh secret
  randomness and wipe secrets returned as plain arrays. The modules are hidden
  from rustdoc, but changes to them are still breaking.
- ML-KEM: FIPS 203 §7.2 modulus check and §7.3 decapsulation key hash check,
  including a modulus check on the embedded public key. Prepared keys run
  the key checks once and borrow the checked bytes. They retain the public
  matrix permitted by §3.3. Ciphertext checks still run on every call.
- ML-KEM: Implicit rejection — invalid ciphertexts produce pseudorandom secrets
- ML-DSA: Check hint encoding and signature norm bounds before accepting
  message chunks. Keep the checked signature and borrowed verification key
  together. Expand the public matrix only when verification finishes.

## Key Type System

Each algorithm crate uses macros to generate consistent key types:

```
define_kem_types!  → DecapsulationKey, EncapsulationKey, Ciphertext, SharedSecret
define_dsa_types!  → SigningKey, VerificationKey, Signature, ExpandedVerificationKey
define_slh_dsa_variant! → SigningKey, VerificationKey, Signature
```

All types provide:
- `from_bytes(&[u8]) -> Result<Self>` with length validation
- `as_bytes() -> &[u8]` for serialization
- Fixed-size arrays (stack-allocated) except SLH-DSA `Signature` (heap, up to 49 KB)

ML-KEM and ML-DSA also have a `Seed` type, one per crate and shared by all
parameter sets. `keygen_from_seed` expands it. Every private key type can
return its public key. ML-KEM checks the hash and the coefficients of the
embedded key, ML-DSA recomputes the key from the secret vectors, and SLH-DSA
copies the stored key without checking it.

The facade adds `keys::PublicKey` and `keys::PrivateKey`, which hold a key of
any parameter set on the heap together with its `Algorithm`. They read and
write standard key files and convert to and from the typed keys. An imported
key is checked as far as its contents allow. See
[ADR 0006](docs/adr/0006-in-house-key-file-encoding-in-the-facade.md).

## Feature Flag Design

### Umbrella Crate (kylix-pqc)

| Flag | Default | Effect |
|------|---------|--------|
| `std` | Yes | Standard library support |
| `simd` | Yes | SIMD backends (forwards to the members' `simd`) |
| `ml-kem` | Yes | All ML-KEM variants |
| `ml-dsa` | Yes | All ML-DSA variants |
| `slh-dsa` | Yes | SLH-DSA SHAKE variants |
| `slh-dsa-sha2` | No | SLH-DSA SHA2 variants; works on its own or together with `slh-dsa` |
| `keys` | No | SubjectPublicKeyInfo and PKCS#8 key files of the enabled families |

### Per-Crate Flags

Each algorithm crate supports:
- `std` — Standard library (default on)
- `simd` — SIMD optimizations (default on; in SLH-DSA, SHAKE sets only)
- Per-variant flags — Compile only needed parameter sets
- `parallel` — Multi-threaded signing (SLH-DSA only, requires `std`)

For SLH-DSA specifically, the facade crate exposes `slh-dsa-sha2`, while the
algorithm crate exposes per-variant SHA2 features such as
`slh-dsa-sha2-128f` and `slh-dsa-sha2-256s`.

### no_std

All crates support `no_std` with `alloc`. Disable default features and select variants:

```toml
kylix-ml-kem = { git = "https://github.com/crane-valley/kylix.git", rev = "<commit>", default-features = false, features = ["ml-kem-768"] }
```

## Testing Strategy

| Layer | Framework | Coverage |
|-------|-----------|----------|
| ACVP compliance | Custom (serde_json) | NIST vectors for every parameter set; see below |
| Interoperability | OpenSSL 3.6.0 outputs pinned in tests | SLH-DSA signing for all 12 sets; ML-DSA KeyGen boundary seeds |
| Key files | OpenSSL 4.1.0 files in `kylix/tests/fixtures/` | Every parameter set and private key form, read and written |
| Property-based | proptest | Roundtrip, determinism, size validation |
| Constant-time | dudect-bencher | ML-KEM-768 decaps (CI gate); ML-DSA sign harness for manual runs |
| Fuzz testing | cargo-fuzz (libFuzzer) | Keygen, sign, verify, roundtrip, and untrusted keys, key files, ciphertexts and signatures |
| Unit tests | Built-in | Reduction, NTT, encoding, parameter validation |
| Command-line tool | assert_cmd | Commands, key files from OpenSSL and old releases, on Linux, macOS and Windows |
| Dependency audit | cargo-audit | CI integration, weekly |

ACVP coverage:

- ML-KEM: keyGen, encapsulation and decapsulation, and the
  encapsulation-key and decapsulation-key check groups.
- ML-DSA: keyGen and every sigGen and sigVer group (internal, external pure,
  external pre-hash, external mu).
- SLH-DSA: keyGen and every sigVer group (internal, external pure, external
  pre-hash) for all 12 parameter sets. The repository has no SLH-DSA sigGen
  vectors, so signing is checked against OpenSSL instead.

Digests pinned from OpenSSL can be made again as follows. Fixtures in
`deterministic_fixtures.rs` come from this crate instead, so they detect
changes, not conformance errors.

- Keys: `openssl genpkey -algorithm <set> -pkeyopt hexseed:<seed>`. The SLH-DSA
  seed is the bytes 01, 02 and 03, each repeated n times.
- Signatures: `openssl pkeyutl -sign -rawin -pkeyopt deterministic:1 -inkey <key>
  -in <message>`, with the message of the test.
- ML-DSA pins the SHA3-256 digest of the signature, and of the bytes in the
  hexadecimal `priv:` and `pub:` fields of `openssl pkey -text -noout`. SLH-DSA
  pins the first 32 bytes of SHAKE256 of the signature.

ACVP test vectors (1.4-30 MB) are kept in the Git repository and omitted from
ad-hoc Cargo package archives. ACVP tests skip when the crate's `tests/acvp/`
directory is absent, unless `KYLIX_REQUIRE_ACVP=1` is set (as it is in CI), in
which case they fail. The check covers only the directory: if it exists but a
vector file inside it is missing, the test that loads that file fails.

## Build Profiles

The dev profile optimizes the crypto crates and their hash dependencies
because tests are otherwise slow (SLH-DSA is 10-15x slower at opt-level 0).
It is not needed for zeroization, which `zeroize` performs with volatile
writes at every opt-level. Cargo package overrides take exact package names
(`"*"` matches only non-workspace dependencies), so each package is listed
by name:

```toml
# Dev/test: per-package overrides, one entry per package
[profile.dev.package.kylix-core]
opt-level = 2
[profile.dev.package.kylix-ml-kem]
opt-level = 2
# ... likewise kylix-ml-dsa, kylix-slh-dsa, sha3, shake, keccak, digest, sha2, hmac, subtle

# Release: maximum optimization
[profile.release]
lto = true
codegen-units = 1
panic = "abort"
```

## Algorithm Notes

### ML-KEM (FIPS 203)

- Parameter sets: 512 (Category 1), 768 (Category 3), 1024 (Category 5)
- FIPS 203 section 7.2 modulus check on the encapsulation key in encaps and
  decaps; section 7.3 hash check of the decapsulation key before decaps
- Implicit rejection: an invalid ciphertext yields a pseudorandom shared secret

### ML-DSA (FIPS 204)

- Parameter sets: 44 (Category 2), 65 (Category 3), 87 (Category 5)
- Pure signing with an empty context; the high-level `Signer` API signs
  deterministically, and non-empty contexts and HashML-DSA are not exposed.
  Hedged signing is only reachable through the low-level doc-hidden `sign`
  functions, which take M' directly and do not add the context prefix
- `SigningContext` and `VerificationContext` absorb the public key hash,
  the empty-context prefix and the message chunks, in order. Their consuming
  `finish` methods keep the message representative internal. The `Signer`
  methods reuse the same incremental hash with one update. Expanded
  verification uses the previously computed key hash and matrix.
- `SigningKey::prepare` borrows the signing key and retains only the public
  matrix derived from its rho field (FIPS 204 §3.6.3) in a box. Both signing paths
  finish hashing the message before unpacking secret polynomials. The
  rejection loop, masks and scratch buffers belong to a single signature.
- WASM-SIMD128 is implemented for pointwise multiplication only

### SLH-DSA (FIPS 205)

- Stateless hash-based signatures, no lattice arithmetic
- Two hash families: SHAKE (default) and SHA2 (facade feature `slh-dsa-sha2`;
  per-crate features `slh-dsa-sha2-*`)
- Two speed tiers: f (fast signing, larger signatures) and s (small signatures)
- The SHAKE sets batch WOTS+ chains and FORS trees on multi-lane Keccak
  (`docs/adr/0005-share-one-multi-lane-keccak-engine.md`)
- The `parallel` feature (Rayon) parallelizes FORS signing only

## Performance Summary

### ML-KEM-768 (Intel i5-13500, AVX2)

Historical figures from the 2026-01-25 benchmark runs (Kylix and libcrux rows
from commit 57c10df, RustCrypto and pqcrypto rows from commit 85e3b23); they
predate the ML-KEM `H(ek)` decapsulation-key check and wipeable Keccak sponge
changes, have not been re-measured, and cannot be reproduced with the current
`kylix-bench` crate (see [BENCHMARKS.md](BENCHMARKS.md)).

| Library | Encaps |
|---------|--------|
| libcrux (verified + ASM) | ~11 µs |
| **Kylix** | **~23 µs** |
| RustCrypto ml-kem | ~33 µs |
| pqcrypto (C FFI) | ~42 µs |

### Bottleneck Analysis

- **ML-KEM/ML-DSA**: NTT/basemul and Keccak are SIMD-optimized. Matrix expansion, noise and mask sampling hash several inputs at once on AVX2, AVX-512 and NEON. The share of SHA3/SHAKE in the total time has not been re-measured since.
- **SLH-DSA**: Inherently hash-intensive (ms-scale). The SHAKE sets hash up to 8 (AVX-512), 4 (AVX2) or 2 (AArch64 SHA-3) inputs at once. The SHA2 sets hash one input at a time. The `parallel` feature helps signing via multi-threaded FORS computation.
