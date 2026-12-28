# CLAUDE.md

- Source code, comments, logs, error messages: English
- PR titles, summaries, and comments: English

## Related Repository

- Library: [crane-valley/kylix](https://github.com/crane-valley/kylix) (`kylix-pqc` Git dependency)

## CI Notes

- CI uses `-Dwarnings`

## Code Quality Rules

Before committing or creating a PR, always run:
1. `cargo fmt --all`
2. `cargo clippy --workspace --all-features -- -D warnings`
3. `cargo clippy --workspace --no-default-features -- -D warnings`
4. `cargo test --workspace --all-features`

## Release

1. Update `CHANGELOG.md`: move Unreleased items to new `[X.Y.Z]` section, update comparison links
2. Ensure the `version` in `Cargo.toml` is set to `X.Y.Z` before creating the `vX.Y.Z` tag
3. Create a **tag only** with `git tag vX.Y.Z && git push origin vX.Y.Z`
   - Do NOT use `gh release create`. cargo-dist builds binaries and creates the release with installers.

## Dependencies

- `kylix-pqc` is pinned to a reviewed commit from the public Kylix repository
- When updating `kylix-pqc`, update its version and full commit SHA together in the workspace dependencies

## CLI Design

### Subcommands

keygen, encaps, decaps, sign, verify, info, completions, bench (feature-gated)

### Input Format Handling (io.rs)

- Auto-detection order: PEM (by header), hex (all hex digits + even length), base64 (fallback)
- PEM: BEGIN/END labels must match each other and the kind and algorithm family the operation expects; no fallback to hex/base64 after a PEM header
- Explicit base64 is always decoded as base64; a hex-looking input whose size then mismatches gets a hint naming the flag to change
- `--format` flag for explicit format override (hex/base64/pem)
- `--key-format` flag overrides `--format` for key file decoding (enables cross-format workflows)

### Output Security

- Secret outputs never go to stdout: shared secrets go to `--secret-file`, or to stderr only when it is a terminal (for decaps, stdout too); otherwise encaps/decaps refuse before doing any work. Secret keys go to files (docs/adr/0001)
- Secret files are written through `PendingFile` (io.rs): owner-only temp file (0o600 on Unix, protected owner-only DACL on Windows via io/windows_secret.rs), then rename
- All sensitive buffers wrapped in `Zeroizing<T>` for automatic drop-based cleanup
- PEM text is built in one exact-size zeroizing allocation (no intermediate strings)

### Module Structure

- cli.rs: clap derive-based argument parsing + CLI types/enums (dispatch is in main.rs)
- commands/: files for most subcommands (bench is in bench.rs, feature-gated)
- io.rs: hex/base64/PEM encode/decode with zeroization, atomic output files
- io/windows_secret.rs: the only `unsafe` (Windows owner-only file creation)
- macros.rs: algorithm dispatch, with a shared ML-DSA and SLH-DSA selection for signing and verification

### Benchmarking (kylix-bench crate)

- `cargo bench`: Criterion-based microbenchmarks (kylix-bench/benches/)
- `kylix bench` CLI subcommand: custom runner using kylix-bench report types
- Comparative benchmarks against liboqs (speed_kem/speed_sig) and OpenSSL (`openssl speed -mr`), via env var tool detection
- Dev/test profiles use opt-level=2 for kylix-core, kylix-ml-kem, kylix-ml-dsa, kylix-slh-dsa, sha3 and keccak (kylix-pqc is only a re-export facade)
