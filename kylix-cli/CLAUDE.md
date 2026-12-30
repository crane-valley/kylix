# CLAUDE.md for kylix-cli

## Input Format Handling (io.rs)

- Auto-detection order: PEM (by header), hex (all hex digits + even length), base64 (fallback)
- PEM: BEGIN/END labels must match each other and what the operation expects; no fallback to hex/base64 after a PEM header
- Keys (key.rs): SPKI/PKCS#8 by PEM label, object identifier or structure, through `kylix_pqc::keys`; otherwise old raw keys by size, with a notice (kylix-cli/docs/adr/0003)
- Explicit base64 is always decoded as base64; a hex-looking input whose size then mismatches gets a hint naming the flag to change
- `--format` forces a format (hex/base64/pem) for everything except key files that are read; `--key-format` does so for those
- `keygen` writes PEM by default; `-f hex`/`base64` hold the same DER

## Output Security

- Secret outputs never go to stdout: shared secrets go to `--secret-file`, or to stderr only when it is a terminal (for decaps, stdout too); otherwise encaps/decaps refuse before doing any work. Secret keys go to files (kylix-cli/docs/adr/0001)
- Secret files are written through `PendingFile` (io.rs): owner-only temp file (0o600 on Unix, protected owner-only DACL on Windows via io/windows_secret.rs), then rename
- All sensitive buffers wrapped in `Zeroizing<T>` for automatic drop-based cleanup
- PEM text is built in one exact-size zeroizing allocation (no intermediate strings)

## Module Structure

- cli.rs: clap derive-based argument parsing + the table of supported parameter sets (dispatch is in main.rs)
- commands/: files for most subcommands (bench is in bench.rs, feature-gated)
- key.rs: reads standard and old key files
- io.rs: hex/base64/PEM encode/decode with zeroization, atomic output files
- io/windows_secret.rs: the only `unsafe` (Windows owner-only file creation)
- macros.rs: the only mapping from `kylix_pqc::keys::Algorithm` to the typed modules, one macro for ML-KEM and one for signatures

## Benchmarking (kylix-bench crate)

- `cargo bench -p kylix-bench`: Criterion-based microbenchmarks (kylix-bench/benches/)
- `kylix bench` CLI subcommand: custom runner using kylix-bench report types
- Comparative benchmarks against liboqs (speed_kem/speed_sig) and OpenSSL (`openssl speed -mr`), via env var tool detection
