# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- ML-DSA signing and verification stream message files through a 64 KiB
  buffer. Verification rejects malformed signatures before opening the
  message. This preserves the pure ML-DSA signature encoding.
- Move `kylix-pqc` from 0.4.5 (`b0c7c1da`) to
  [Kylix `e6137946`](https://github.com/crane-valley/kylix/commit/e6137946d3bd0ab8c83174286df771d9edad4115)
  (workspace version 0.5.0) with `rand` 0.10 and `zeroize` 1.9.
  The library now supports reusing the ML-DSA matrix across signatures,
  shares the SLH-DSA FORS signing code and writes ML-KEM ciphertexts
  directly into output buffers. Hex, base64 and PEM keys from the 0.5.3
  release remain compatible for all 12 algorithms.
- **Pure signature interface** (breaking). `kylix sign` and `kylix verify`
  now use the FIPS 204 / FIPS 205 pure interface with an empty context
  (`0x00 || 0x00` before the message). Releases through v0.5.3 and source
  builds before [`0fc9480`](https://github.com/crane-valley/kylix-cli/commit/0fc948035527f0ba1c6a0504f45c20206264ca7d)
  used the internal interface on the raw message. For the same message,
  signatures do not verify across that change in either direction.
  Re-sign the original files. See the legacy signature warning under
  **Security**. A failed verification reports `Error: Signature verification failed.`
  and exits with code 1.
  With Kylix `e6137946`, signatures from `kylix sign` verified in OpenSSL
  3.6.0, and `kylix verify` accepted OpenSSL signatures for all nine CLI
  variants (ML-DSA-44/65/87 and SLH-DSA-SHAKE-128/192/256, both s and f).
  Earlier OpenSSL 3.5.9 checks covered the three ML-DSA variants and
  SLH-DSA-SHAKE-128s/128f. CLI tests also cover NIST ACVP vectors.
- **`--format` flag behavior** (breaking): `--format` now controls both input decoding and output encoding. Previously it only affected output while input was always auto-detected. If you relied on `--format` to set the output format only, remove the flag to restore auto-detect input with hex output, or ensure input files match the specified format.
- **Shared secret output** (breaking): `decaps` and `encaps` never write the shared secret to stdout. Both write it to `--secret-file <path>` when given, or otherwise print it to stderr as `Shared secret: <value>` (for `-f pem`, a `Shared secret:` line followed by the PEM block) only when stderr is a terminal (`decaps` additionally requires stdout to be a terminal). Otherwise the command refuses before reading any input or doing any work (exit code 1, nothing on stdout, no secret printed, any existing `-o` file left untouched), preventing secrets from landing in CI logs or `2>` redirects (or a 0.5.3-era `kylix decaps ... > ss.txt` exiting 0 with the secret in the log). When `-o` is omitted, `encaps` writes only the ciphertext to stdout. Scripts and CI must use `--secret-file`.
- **PEM label matching** (breaking): PEM input must carry the label the operation expects (kind: public key, secret key, ciphertext, or signature; and algorithm family). Mismatches fail with an error naming the expected and found labels (for example, a public key PEM can no longer be passed as a secret key, and PEM files with foreign labels are rejected). Hex and base64 inputs have no label and are still identified by length.
- **Atomic `keygen` staging**: `keygen` writes both keys to temporary files first, then renames the secret key followed by the public key, so a failure before the first rename leaves an existing pair untouched. The two renames are not atomic as a pair: if the second rename fails, a new `.sec` sits next to the old `.pub`. Overwriting an existing public key keeps its Unix permission bits, and output paths that are directories are rejected up front.
- **Signature `--algo` validation**: `sign` and `verify` `--algo` now accept only signature algorithms; KEM algorithm names are rejected during argument parsing with exit code 2.
- **`kylix bench` `--with` validation**: `--with` accepts only `openssl` or `liboqs` (unknown names were silently ignored) and requires `--compare`.
- **`kylix bench` warm-up runs**: Warm-up runs are `min(10, iterations)`.
- **`kylix bench` external-tool warnings**: Missing or unparseable external results, and algorithms an external tool cannot benchmark, now print a warning instead of silently omitting rows.
- **`kylix bench` liboqs detection**: liboqs detection requires `speed_kem` in the tool's `--help` output.
- **Minimum Rust version** (breaking): Building `kylix-cli` and `kylix-bench` now requires Rust 1.85 or later, up from 1.75.

### Added

- PEM label validation: reject labels with non-printable or control characters
- Early error for empty input files instead of cryptic algorithm-detection failures

### Security

- Zeroize intermediate buffers in PEM decoding (CRLF normalization, base64 body)
- **Legacy signature domain-separation ambiguity**: A signature made by 0.5.3 or earlier over a file whose bytes begin with `00 00` is a valid standard signature over the rest of the file (the content after those two bytes) in OpenSSL and in the new `kylix` build. Anyone who signed attacker-influenced files with an old build should treat those signatures accordingly.
- **ML-KEM decapsulation-key validation**: Enforce the FIPS 203 section 7.3 check in ML-KEM decapsulation, rejecting a secret key whose embedded `H(ek)` does not match its embedded encapsulation key with `Decapsulation failed: EncodingError` (previously decaps exited 0 and printed a shared secret). Keys generated by any `kylix-cli` version are unaffected.
- **ML-DSA signing `ct0` norm check**: Enforce the `ct0` norm check of FIPS 204 `ML-DSA.Sign_internal` during signing.
- **ML-KEM constant-time arithmetic**: Remove secret-dependent division (KyberSlash class; affected `opt-level` 0 and `z` builds).
- **Secret-absorbing state cleanup**: Wipe secret-absorbing hash state and intermediate secret buffers in ML-KEM, ML-DSA, and SLH-DSA.
- **ML-DSA KeyGen**: Fix the `Power2Round` input so keys from a small fraction of seeds now match FIPS 204.
- **Shared secret stdout exposure removed**: Shared secrets from `encaps` and `decaps` are never written to stdout, preventing capture by pipes, redirections, and command substitutions; terminal-only stderr printing keeps them out of CI logs and `2>` redirects.
- **Owner-only atomic secret files**: Secret files (`.sec` from `keygen` and `--secret-file`) are created via a temporary file accessible only to the current user (mode `0600` on Unix, depending on the file system honouring permissions; an explicit protected ACL granting access to the current user only on Windows) and renamed over the destination, with temporary files removed on failure (though they can remain if the process is killed). Previously Windows wrote a normal file with inherited permissions, non-atomically, with a warning. On Windows file systems without ACL support (FAT/exFAT, some network shares), `kylix` prints a warning and continues.
- **Single-allocation PEM secret encoding**: PEM text for secrets is built in a single zeroized allocation.
- **Same-path `--secret-file` guard**: `--secret-file` must not refer to the same file as `--key` or `--input` (`decaps`), or `--pub` or `--output` (`encaps`), failing with `--secret-file and <flag> refer to the same file: <path>`. Detection is repeated in `encaps` after the ciphertext has been written to `--output` and before the secret file is committed (renamed into place), catching aliases of an `--output` path that did not exist yet (such as a Windows trailing dot or a symlink to the future secret path) and exiting 1 with `The ciphertext was written, but the shared secret was not saved` (cause: `--secret-file and --output refer to the same file: <path>`), leaving the ciphertext file in place and the secret file neither created nor changed. The check remains best effort because it compares paths rather than open file identities, so a shell redirection of stdout or stdin to the same file as `--secret-file` is not detected.
- **Secret-key decode error redaction**: Secret-key decode errors (`decaps` and `sign`; hex, base64, and PEM base64 body) no longer quote the offending character or its position, reporting `The <what> is not valid hex/base64` instead.
- **Release build provenance attestations**: Release artifacts built after this change carry GitHub build provenance attestations: the platform archives and their checksum files, the installer scripts (`kylix-cli-installer.sh`, `kylix-cli-installer.ps1`), `sha256.sum`, and the source tarball. Releases v0.5.3 and earlier have none.
- **CI and release workflow hardening**: Apply least-privilege tokens (only the job that creates the GitHub release can write), pin all actions by commit SHA, checksum-verify cargo-dist tooling before it runs, restrict release triggers to `v*` version tags, isolate benchmark publishing from code that runs dependencies, run a `cargo audit` workflow on dependency changes and weekly, and build CI with `--locked`.
- **Dependencies**: Update `rand` 0.9.2 -> 0.9.5 (RUSTSEC-2026-0097) and `crossbeam-epoch` 0.9.18 -> 0.9.20 (RUSTSEC-2026-0204, dev dependency).

### Fixed

- **Input file protection**: Reject signature and ciphertext outputs that refer to an input file, including hard links and symbolic links.
- **Benchmark selection**: Clarify that `bench` runs ML-KEM and ML-DSA by default and requires `--algo` for SLH-DSA.
- **Hex-as-base64 key diagnostics**: A hex-encoded key passed with explicit `--format base64` or `--key-format base64` now fails with a message stating that the input looks like hex and which flag to change; key size errors also mention `--format` / `--key-format`.
- **Safe `encaps` `--secret-file` staging and stdout error handling**: With `--secret-file`, `encaps` creates the owner-only temp file before the KEM runs, writes the secret into it before the ciphertext is emitted, and renames it into place only after the ciphertext has been written, so an unwritable `--secret-file` path fails before any ciphertext is produced and a failed ciphertext write leaves an existing secret file unchanged. A failed write of the ciphertext to stdout (for example, a closed pipe) is now reported as an error instead of a panic.
- **`kylix bench` OpenSSL comparison**: `kylix bench --compare` previously timed a whole `openssl` process plus PEM file I/O per operation, which overstated OpenSSL times by several hundred times and printed misleading "Kylix Nx faster" ratios. OpenSSL is now measured with its own in-process benchmark (`openssl speed -seconds 1 -mr`) and covers ML-KEM, ML-DSA and SLH-DSA.
- **Dev/test `opt-level` override**: The dev/test `opt-level` override now targets the crates that do the cryptographic work instead of the `kylix-pqc` facade (debug builds and tests are much faster).
- **`kylix bench` iteration limit**: `kylix bench -i` with a very large value panicked; it is now limited to `1..=1000000`.

## [0.5.3] - 2026-02-11

### Changed

- **kylix-pqc v0.4.5**: Updated to latest library version
- **SLH-DSA ambiguous variant detection**: `detect_dsa_from_signing_key` / `detect_dsa_from_verification_key` now return an error for ambiguous s/f variants, requiring explicit `--algo`

### Security

- Zeroize encoded secret key string (`sk_encoded`) in `cmd_keygen` after writing to disk
- Replace manual `.zeroize()` calls with `Zeroizing::new()` wrappers for `ss_bytes` in `cmd_encaps`/`cmd_decaps` and `sk_bytes` in `cmd_decaps`/`cmd_sign`

### Fixed

- Add `eprintln!` warning on non-Unix platforms when secret key file permissions cannot be restricted
- Use release builds in `external-tool-compare` CI benchmark (was ~100x slower than liboqs due to debug mode)
- Optimize `kylix-pqc` in dev/test profiles with `opt-level = 2`
- Use `BTreeMap` instead of `HashMap` in bench comparison tables for deterministic output order

### Added

- SLH-DSA integration tests: 128f sign/verify roundtrip, `--algo` requirement test, and all 6 SLH-DSA variants in `test_keygen_all_algorithms`

## [0.5.2] - 2026-02-02

### Changed

- **kylix-pqc v0.4.4**: Updated to latest library version with consistent API across all algorithms
  - SLH-DSA `from_bytes()` now returns `Result<T, E>` (was `Option<T>`)
  - SLH-DSA byte access unified to `as_bytes()` (was `to_bytes()`)
- **Dispatch macros**: Introduced 6 macros to deduplicate 36 near-identical match arms across 5 command functions (`cmd_keygen`, `cmd_encaps`, `cmd_decaps`, `cmd_sign`, `cmd_verify`)

## [0.5.1] - 2026-01-28

### Changed

- **kylix-pqc v0.4.3**: Updated to latest library version with security and performance improvements

### Security

- **Secret key memory protection**: Improved handling of secret keys in memory:
  - Newly generated keys are wrapped in `Zeroizing<Vec<u8>>` for automatic cleanup on drop
  - Keys read from files are explicitly zeroized after use
- **Inherited from kylix-pqc v0.4.3**:
  - SLH-DSA `SigningKey::to_bytes()` returns `Zeroizing<Vec<u8>>`
  - SLH-DSA PRF outputs automatically zeroized

### Performance

- **Inherited from kylix-pqc v0.4.3**:
  - ML-KEM: Reduced buffer allocations in keygen and encrypt
  - ML-DSA: Reduced buffer allocations in keygen and sign

### Removed

- Unused `is_dsa()` method

## [0.5.0] - 2026-01-27

Initial release as a standalone repository. Previously part of [crane-valley/kylix](https://github.com/crane-valley/kylix).

### Added

- **CLI commands**: keygen, encaps, decaps, sign, verify, info, completions
- **Benchmark feature**: Performance benchmarking with `--features bench`
  - Compare with OpenSSL 3.5+ and liboqs
  - Multiple output formats: text, json, markdown
- **Binary distribution**: Pre-built binaries via cargo-dist
  - Linux (x64, ARM64)
  - macOS (x64, ARM64)
  - Windows (x64)
- **Shell completions**: Bash, Zsh, Fish, PowerShell

### Algorithms

All algorithms from kylix-pqc 0.4.x:

- **ML-KEM** (FIPS 203): ML-KEM-512, ML-KEM-768, ML-KEM-1024
- **ML-DSA** (FIPS 204): ML-DSA-44, ML-DSA-65, ML-DSA-87
- **SLH-DSA** (FIPS 205): All SHAKE variants (128s/f, 192s/f, 256s/f)

[Unreleased]: https://github.com/crane-valley/kylix-cli/compare/e544efcfff6bf311b548b443c2bfe318f4747657...main
[0.5.3]: https://github.com/crane-valley/kylix-cli/compare/a181b62b4bd3d3abc36f0095afba4af9966c079d...e544efcfff6bf311b548b443c2bfe318f4747657
[0.5.2]: https://github.com/crane-valley/kylix-cli/compare/980c7de0df4eb4681c10bc7689bdc0ef7d7d30c5...a181b62b4bd3d3abc36f0095afba4af9966c079d
[0.5.1]: https://github.com/crane-valley/kylix-cli/compare/208b4429e794c3d35ea86a9aca6c121ac8c02678...980c7de0df4eb4681c10bc7689bdc0ef7d7d30c5
[0.5.0]: https://github.com/crane-valley/kylix-cli/commit/208b4429e794c3d35ea86a9aca6c121ac8c02678
