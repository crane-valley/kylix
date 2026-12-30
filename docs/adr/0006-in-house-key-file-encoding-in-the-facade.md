# 0006 - Read and write standard key files with an in-house codec in the facade

- Status: accepted
- Date: 2026-12-30

## Context and Problem Statement

Kylix keys were raw FIPS byte strings. A file did not say which parameter set
it held, and the size does not settle it: all four SLH-DSA sets of one
security category share their key sizes. No other tool could read the files.

RFC 9935 (ML-KEM), RFC 9881 (ML-DSA) and RFC 9909 (SLH-DSA) now define
SubjectPublicKeyInfo and PKCS#8 for these keys. The object identifier names
the parameter set. ML-KEM and ML-DSA private keys come in three forms: the
seed, the expanded key, or both.

Three decisions are recorded here: where the code lives, whether DER and PEM
come from a dependency, and what Kylix writes and accepts.

## Decision Drivers

- `no_std` with `alloc`, MSRV 1.85, and consumers that build without our
  lockfile.
- Audit surface of code that handles private keys.
- No unwiped copy of a seed or private key, on the heap or the stack.
- Distinct errors for damaged, unknown and inconsistent keys that never carry
  key bytes.
- Users who do not need key files should pay nothing.
- Interoperability with OpenSSL in both directions.

## Considered Options

Location:

1. A module in each algorithm crate, with shared code in `kylix-core`.
2. A new crate.
3. A module in the `kylix-pqc` facade behind a feature.

DER and PEM:

1. RustCrypto `pkcs8`, `spki`, `der`, `pem-rfc7468`, `base64ct`, `const-oid`.
2. A small codec in this repository.

Private key form written by Kylix:

1. Seed only.
2. Seed and expanded key, which OpenSSL 4.1.0 writes by default.
3. Expanded key only.

## Decision Outcome

### `kylix_pqc::keys`, behind the `keys` feature

Reading a key of unknown type needs all three algorithm crates, so the entry
point has to sit above them. Per-crate modules could not hold it. A new crate
would repeat the facade's feature matrix and be one more package to pin.

The feature is off by default. It needs an allocator, and it makes `zeroize`,
`subtle` and `rand_core` direct dependencies of the facade. The algorithm
crates already depend on all three, so the dependency tree does not grow.

Every parameter set is listed in `Algorithm` whichever family features are
on. A key of a disabled family is reported by name, not as unknown.

### An in-house codec

The six structures involved have a fixed shape. Reading them takes one tag, a
length of at most two bytes, and no recursion. RustCrypto would add six
crates that handle private keys. Patch releases of RustCrypto crates have
already raised their minimum Rust version, which forced the exact `keccak` and
`sha2` pins, and each new crate repeats that risk for consumers without our
lockfile.

The codec borrows from its input and allocates every output at its final
size, because a growing buffer leaves an unwiped copy behind. Base64 symbols
of a private key are converted without branches or table lookups.

The cost is that we maintain a parser of untrusted input. The
`fuzz_key_formats` target covers it, with RustCrypto `pkcs8` as a second
opinion: whatever Kylix accepts must also be accepted there with the same
fields. PEM bodies are compared with `base64ct` in both directions. The fuzz
crate is the only place that depends on them.

### Write the seed, read everything

A key with a seed is written as the seed alone. Both RFCs recommend this
form. It is the smallest, and it cannot contradict itself. A key without a
seed is written in expanded form, because the seed cannot be recovered. SLH-DSA
keys have no seed form and are stored as raw bytes, as RFC 9909 requires.
PKCS#8 output is v1 (encoded as 0) without a public key, like that of OpenSSL.

All three private key forms are read. When a file holds both, the seed is
expanded and compared, and a mismatch is an error. The RFCs require the
rejection of a mismatch that is found. An expanded key without a seed must
pass the checks that are possible: the hash and modulus checks for ML-KEM, and
recomputing `t0` and `tr` for ML-DSA.

A PKCS#8 v2 file (encoded as 1) must hold a public key and a v1 file must not,
as RFC 5958 says. OpenSSL 4.1.0 ignores a public key that does not match. Kylix
rejects it. PKCS#8 attributes are checked for their outer structure only, as in
RustCrypto: malformed contents of an attribute are not an error.
Attributes are not kept when the key is written again.

Otherwise, not canonical DER, bytes after any structure, algorithm parameters (even
NULL), text around a PEM block, and more than one PEM block are errors. OpenSSL
is more lenient about trailing data and surrounding text.

### Consequences

- Wiping is best effort. Every buffer that holds a secret is wiped, but safe Rust
  cannot rule out copies that the compiler spills to registers or the stack.
- The root of an SLH-DSA key is not recomputed on import, since that costs as
  much as generating the key: up to several hundred milliseconds for the `s`
  sets. An object identifier replaced by that of another SLH-DSA set with the
  same key size is therefore not detected. Verifying a new signature with the
  stored public key detects it.
- Damage to the ML-KEM secret vector or `z`, or to the ML-DSA `K`, is only
  detected when the file also holds the seed.
- Files with text around the PEM block, such as the output of
  `openssl pkey -text`, must be trimmed first.
- The raw, hex and custom PEM files of older CLI versions are not read here.
  The CLI can import them with `PrivateKey::from_bytes`.

## Verification

- `kylix/tests/key_files.rs` reads OpenSSL 4.1.0 files of all 18 parameter sets
  in every private key form, and writes the public, seed-only, expanded-only
  and SLH-DSA files again byte for byte.
