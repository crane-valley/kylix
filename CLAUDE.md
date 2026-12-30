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

Routine dependency updates stay on `main` without a release or tag.
Only resume distribution for an explicit release request.

1. Verify that the release workflow is active and check the tag trigger, installer builds and attestations. Update `README.md` and `SECURITY.md` for the intended distribution, including artifact verification.
2. Update the workspace and internal `kylix-bench` dependency versions together. Regenerate `Cargo.lock` and run the checks above.
3. Move Unreleased notes to `[X.Y.Z]` in `CHANGELOG.md`. Use the planned `vX.Y.Z` tag as the new comparison endpoint and the `[Unreleased]` base. Preserve historical commit links. Recheck links to the renamed headings.
4. Push only the approved `vX.Y.Z` tag at the reviewed commit. The workflow creates the GitHub release. Do not run `gh release create`.

## Dependencies

- `kylix-pqc` is pinned to a reviewed commit from the public Kylix repository
- When updating `kylix-pqc`, update its version and full commit SHA together in the workspace dependencies

## CLI Design

### Subcommands

keygen, encaps, decaps, sign, verify, info, completions, bench (feature-gated)

### Input Format Handling (io.rs)

- Auto-detection order: PEM (by header), hex (all hex digits + even length), base64 (fallback)
- PEM: BEGIN/END labels must match each other and what the operation expects; no fallback to hex/base64 after a PEM header
- Keys (key.rs): SPKI/PKCS#8 by PEM label, object identifier or structure, through `kylix_pqc::keys`; otherwise old raw keys by size, with a notice (docs/adr/0003)
- Explicit base64 is always decoded as base64; a hex-looking input whose size then mismatches gets a hint naming the flag to change
- `--format` forces a format (hex/base64/pem) for everything except key files that are read; `--key-format` does so for those
- `keygen` writes PEM by default; `-f hex`/`base64` hold the same DER

### Output Security

- Secret outputs never go to stdout: shared secrets go to `--secret-file`, or to stderr only when it is a terminal (for decaps, stdout too); otherwise encaps/decaps refuse before doing any work. Secret keys go to files (docs/adr/0001)
- Secret files are written through `PendingFile` (io.rs): owner-only temp file (0o600 on Unix, protected owner-only DACL on Windows via io/windows_secret.rs), then rename
- All sensitive buffers wrapped in `Zeroizing<T>` for automatic drop-based cleanup
- PEM text is built in one exact-size zeroizing allocation (no intermediate strings)

### Module Structure

- cli.rs: clap derive-based argument parsing + the table of supported parameter sets (dispatch is in main.rs)
- commands/: files for most subcommands (bench is in bench.rs, feature-gated)
- key.rs: reads standard and old key files
- io.rs: hex/base64/PEM encode/decode with zeroization, atomic output files
- io/windows_secret.rs: the only `unsafe` (Windows owner-only file creation)
- macros.rs: the only mapping from `kylix_pqc::keys::Algorithm` to the typed modules, one macro for ML-KEM and one for signatures

### Benchmarking (kylix-bench crate)

- `cargo bench`: Criterion-based microbenchmarks (kylix-bench/benches/)
- `kylix bench` CLI subcommand: custom runner using kylix-bench report types
- Comparative benchmarks against liboqs (speed_kem/speed_sig) and OpenSSL (`openssl speed -mr`), via env var tool detection
- Dev/test profiles use opt-level=2 for kylix-core, kylix-ml-kem, kylix-ml-dsa, kylix-slh-dsa, sha3 and keccak (kylix-pqc is only a re-export facade)
