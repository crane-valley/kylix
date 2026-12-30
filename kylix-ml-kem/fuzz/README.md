# ML-KEM Fuzz Testing

This directory contains fuzz targets for testing ML-KEM operations using `cargo-fuzz` and libFuzzer.

## Available Targets

- **fuzz_keygen**: Key generation from arbitrary `d`/`z` seeds; checks determinism and key sizes
- **fuzz_encaps**: Encapsulation with an attacker-controlled encapsulation key of any length and
  content; checks that `EncapsulationKey::from_bytes` accepts exactly the keys of the right
  length, that `ml_kem_encaps` accepts exactly the keys that also pass the FIPS 203 section 7.2
  modulus check, and that encapsulation is deterministic
- **fuzz_decaps**: Decapsulation with attacker-controlled decapsulation keys and ciphertexts of any
  length and content, including structured keys whose embedded hash matches; checks
  accept/reject against the length, hash and modulus rules and typed/low-level agreement.
  Under a fixed key, the reference ciphertext must yield the reference shared secret and no
  other ciphertext may, and the reference ciphertext with 1 to 64 bytes changed must yield the
  implicit-rejection value `J(z || c)`
- **fuzz_roundtrip**: keygen -> encaps -> decaps with arbitrary seeds; checks shared-secret
  agreement and determinism

## Input Format

Selector bits 0-1 pick the parameter set. Lengths and offsets are `u16`, little-endian.

- **fuzz_encaps**: `selector || m (32) || ek (rest)`. Bit 2 resizes `ek` to the expected length
  and reduces every coefficient modulo q. Without it, random bytes almost never pass the modulus
  check and encryption is rarely reached.
- **fuzz_decaps**: `selector || body`, with the mode in bits 2-3
  - 0, raw: `dk_len || dk || ct (rest)`
  - 1, structured key: `dk_pke || ek || z || ct (rest)`. The target inserts H(ek), and bit 4
    reduces the ek coefficients modulo q.
  - 2 and 3, fixed key: `ct (rest)`, or with bit 4 `offset || patch`, of which at most 64 patch
    bytes are XORed into the reference ciphertext

## Requirements

- Rust nightly toolchain
- cargo-fuzz (CI pins 0.13.2: `cargo install cargo-fuzz --version 0.13.2 --locked`)
- Linux or WSL (CI runs on Ubuntu). Native Windows MSVC builds also work when the
  MSVC `bin/Hostx64/x64` directory, which ships the ASan runtime DLL, is on `PATH`.

## Running Fuzz Tests

```bash
# Install cargo-fuzz (if not already installed)
cargo install cargo-fuzz --version 0.13.2 --locked

# Navigate to the crate directory
cd kylix-ml-kem

# List available targets
cargo +nightly fuzz list

# Run a specific target (e.g., fuzz_decaps)
cargo +nightly fuzz run fuzz_decaps

# Run with a time limit (in seconds)
cargo +nightly fuzz run fuzz_decaps -- -max_total_time=60

# Run all targets sequentially
for target in fuzz_keygen fuzz_encaps fuzz_decaps fuzz_roundtrip; do
    cargo +nightly fuzz run $target -- -max_total_time=30
done
```

libFuzzer limits inputs to 4096 bytes (or the largest corpus input) unless `-max_len`
is given. The per-target values used in CI are in `.github/workflows/fuzz.yml`;
pass at least those so the fuzzer can reach full-size keys and ciphertexts.

## Coverage

All targets cover ML-KEM-512, ML-KEM-768 and ML-KEM-1024. Inputs an attacker controls in
practice (encapsulation keys, decapsulation keys, ciphertexts) are fuzzed as raw bytes by
`fuzz_encaps` and `fuzz_decaps`; the other targets only derive keys from fuzzed seeds.
