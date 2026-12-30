# Kylix CLI

[![CI](https://github.com/crane-valley/kylix-cli/actions/workflows/ci.yml/badge.svg)](https://github.com/crane-valley/kylix-cli/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Command-line interface for post-quantum cryptography operations using the [Kylix](https://github.com/crane-valley/kylix) library.

## Security

> [!WARNING]
> This CLI uses the [Kylix](https://github.com/crane-valley/kylix) library, which is experimental and has **NOT been audited**. It is **NOT intended for production use**.

See [SECURITY.md](SECURITY.md) for this CLI's security policy and vulnerability reporting (issues in the cryptographic library go to [crane-valley/kylix](https://github.com/crane-valley/kylix/blob/main/SECURITY.md)).

## Installation

Install from this repository with Rust 1.85 or later. Any `kylix-cli`
package on crates.io is unrelated to this project.

The first column of the following command's output identifies the latest
commit on `main`.

```sh
git ls-remote --exit-code https://github.com/crane-valley/kylix-cli refs/heads/main
```

Review that commit on GitHub. Check that the Kylix Git sources in
`Cargo.lock` match the repository and revision pinned in `Cargo.toml`.
To authenticate the source, compare the CLI commit hash with one from a
trusted independent source. Record the full hash and substitute it for
`<cli-commit>` below.

```sh
cargo install --locked --git https://github.com/crane-valley/kylix-cli --rev "<cli-commit>" kylix-cli
```

Add `--features bench` to include benchmarks. Use current stable Rust for
workspace tests and Criterion benchmarks.

## Usage

### Key Generation

```sh
# ML-KEM (Key Encapsulation)
kylix keygen -a ml-kem-768 -o kem

# ML-DSA (Digital Signature)
kylix keygen -a ml-dsa-65 -o dsa

# SLH-DSA (Stateless Hash-Based Signature)
kylix keygen -a slh-dsa-shake-128f -o slh
```

`keygen` writes the public key to `<name>.pub` and the private key to `<name>.sec`, as standard PEM files. See [Key files](#key-files).

### Encapsulation/Decapsulation (ML-KEM)

```sh
# Encapsulate (writes ciphertext to file and shared secret to owner-only file)
kylix encaps --pub kem.pub -o ciphertext.ct --secret-file sender.secret

# Decapsulate (recovers shared secret to owner-only file)
kylix decaps --key kem.sec -i ciphertext.ct --secret-file receiver.secret

# Without --secret-file, these commands only work interactively (stderr a terminal, and for decaps also stdout) and otherwise refuse with exit code 1
kylix encaps --pub kem.pub -o ciphertext.ct
kylix decaps --key kem.sec -i ciphertext.ct

# Without -o, encaps writes only the ciphertext to stdout (and the secret to --secret-file)
kylix encaps --pub kem.pub --secret-file sender.secret
```

### Secret handling

- **Shared secrets never go to stdout**: `encaps` and `decaps` write the shared secret to `--secret-file <path>` if given, or otherwise print it to stderr as `Shared secret: <value>` (for `-f pem`, a `Shared secret:` line followed by the PEM block) only when stderr is a terminal (`decaps` additionally requires stdout to be a terminal). Otherwise the command refuses before reading any input or doing any work (exit code 1, nothing on stdout, no secret printed, any existing `-o` file left untouched). Scripts and CI must use `--secret-file`. `--secret-file` must not refer to the same file as `--pub` or `--output` (`encaps`), or `--key` or `--input` (`decaps`); `encaps` repeats the `--output` check before committing `--secret-file` to catch aliases of a newly created output path, and the check remains best effort because it compares paths rather than open file identities, so shell redirections of stdout or stdin to `--secret-file` are not detected.
- **Owner-only atomic secret files**: `.sec` files from `keygen` and `--secret-file` outputs are created via a temporary file accessible only to the current user (mode `0600` on Unix, depending on the file system honouring permissions; an explicit protected ACL granting access to the current user only on Windows) and renamed over the destination, with temporary files removed on failure (though they can remain if the process is killed). On Windows file systems without ACL support (FAT/exFAT, some network shares), `kylix` prints a warning and continues.
- **Key-pair replacement**: `keygen` writes both files to temporary files first, then renames `.sec` and then `.pub`, so a failure before the first rename leaves an existing pair untouched. Overwriting an existing `.pub` preserves its Unix permission bits, and output paths that are directories are rejected up front. The two renames are not atomic as a pair: if renaming `.pub` fails after `.sec` succeeds, a new `.sec` sits next to the old `.pub`.

### Sign/Verify (ML-DSA, SLH-DSA)

ML-DSA signing and verification read the message in 64 KiB chunks. Message
buffering stays bounded as the file grows. Verification checks the signature
structure before opening the message. The current SLH-DSA signing and
verification APIs take the whole message. In particular, signing needs the
same bytes for two separate hashes.

```sh
# Create a file to sign
echo "hello" > document.txt

# Sign and verify with ML-DSA
kylix sign --key dsa.sec -i document.txt -o document.sig
kylix verify --pub dsa.pub -i document.txt -s document.sig

# Sign and verify with SLH-DSA
kylix sign --key slh.sec -i document.txt -o document.slh.sig
kylix verify --pub slh.pub -i document.txt -s document.slh.sig
```

`sign` checks each SLH-DSA signature with the public key stored in the
signing key. If they do not match, it exits with code 1 and writes no
signature.

ML-DSA and SLH-DSA use the pure signature interface defined in FIPS 204
and FIPS 205 with an empty context string.

For `sign` and `encaps`, use a separate output file. The CLI refuses to overwrite the signing key, input message, or encapsulation public key, including through hard links and symbolic links.

### Algorithm Information

```sh
kylix info
```

### Benchmarks (requires `bench` feature)

```sh
# Run all ML-KEM and ML-DSA benchmarks (SLH-DSA requires --algo)
kylix bench

# Benchmark specific algorithm
kylix bench -a ml-kem-768 -i 1000

# Compare with external tools (OpenSSL, liboqs)
kylix bench -a ml-kem-768 --compare

# Compare with OpenSSL
kylix bench -a ml-kem-768 --compare --with openssl
```

OpenSSL (3.5+) figures come from its own in-process `openssl speed` (which runs 1 second per operation regardless of `-i`), and liboqs figures come from its `speed_kem`/`speed_sig` tools. Each tool uses its own timing loop and inputs, so small differences are noise.

#### Comparing ML-KEM and ML-DSA with liboqs in CI

The **External Tools** jobs run five trials on each of Linux x86-64 and
Apple Silicon. Each trial compares both families on the same runner.

| Parameter sets | Operations | liboqs command per set |
|---|---|---|
| ML-KEM-512, ML-KEM-768, ML-KEM-1024 | keygen, encaps, decaps | `speed_kem -d 3` |
| ML-DSA-44, ML-DSA-65, ML-DSA-87 | keygen, sign, verify | `speed_sig -d 3` |

Kylix runs 30,000 iterations per operation per trial. Both ML-DSA tools
use 50-byte messages. Kylix varies the message for each deterministic
signature so a trial samples different signing costs. liboqs uses its own
signing loop with a fixed message.

Each table shows the median of five mean times per library and operation.
Each family has nine comparisons. Only strictly lower Kylix medians count
as wins. Expand the trial tables to check the spread.

The job summary and same-repository PR comment include the runner's CPU
model when available. Each comment links to the workflow attempt that
produced the report. Rerunning one platform posts only that platform's
new result. If posting fails, rerun the affected **External Tools** job.
Rerunning the comment job alone posts nothing.
Reports remain available for seven days as
`external-bench-<attempt>-<platform>` artifacts.

#### Comparing two CLI revisions in CI

Open **Benchmarks → Compare** on a PR for Linux x86-64, Linux ARM64 or
Apple Silicon. Each job builds the GitHub test merge and its first parent
once on the same runner, with separate locked builds. Each invocation
uses a fresh Criterion directory.

**Read the assessment before interpreting a percentage.** The initial
screen alternates which revision runs first over four pairs. Each run
uses a 250 ms warm-up, a one-second measurement target and 20 samples.
The screen shows the median of `(candidate / base − 1) × 100` across pairs,
their range and the number of faster pairs. Negative means faster. Added
and removed cases have no ratio.

| Assessment | Interpretation |
|---|---|
| Screen only | The screen was below 3% and no recheck completed. Small regressions may go undetected. |
| Inconclusive | The increase did not repeat reliably or the recheck budget ran out. |
| Repeated slowdown | The increase cleared both checks on this runner. Inspect the workload and repeat on another runner before attributing a cause. |
| No repeated slowdown | The screen was below 3% and the forced recheck did not find a consistent increase. |
| Recheck only | A forced recheck found an increase that the screen missed. |
| Control only / Control signal | Same commit or identical executable. A signal means the recheck rule would have fired even on this control. |
| Check workload | The benchmark target or its source file changed. Compare the workloads manually. A signal means the recheck cleared the numerical threshold. |

A screen increase of **at least 3%** triggers a fresh, case-by-case
recheck. Each PR job spends up to ten minutes on rechecks. Comparable
cases that at least doubled go first. Other triggered cases follow in
order of estimated cost, with larger increases breaking ties. Optional
calibration, controls and changed workloads have lower priority. The job
uses the median runtime of at least three mixed blocks to estimate the
remaining cost. It only drops a running case early if another case could
use the remaining time. Cases that cannot finish get a `(budget)` suffix.

A warning and a same-repository PR comment require a repeated slowdown
**and** a median increase of at least 100% in both passes. If a comparable
case takes at least twice as long in the screen but runs out of recheck
time, a separate notice requests manual review. Timing signals are
advisory. Invalid measurements fail the job.

<details>
<summary>How the recheck distinguishes noise from a repeated change</summary>

Each case runs in four shuffled groups. Each group contains two ABBA
blocks, two BAAB blocks and one each of AAAA and BBBB, where A is base
and B is candidate. Each slot runs only that case, with 50 ms of warm-up,
a 200 ms measurement target, 10 samples and 1,000 resamples. Slow cases
can take longer. The initial pairs never enter the recheck statistics.

For each mixed block we divide the geometric mean of the two B times
by that of the two A times. For a control we compare the middle slots
to the outer slots of the same executable. Each control's noise estimate
is the median of `max(ratio, 1 / ratio) − 1` over its four blocks.

A repeated slowdown requires the screen threshold and **at least 15 of 16**
mixed blocks strictly above **both** 3% and the larger control estimate.
The displayed median interval spans ranks 4 through 13 of 16, with 97.9%
nominal coverage for independent blocks. Shared-runner measurements can
be correlated. The controls capture time variation within a job. They
cannot exclude persistent differences between builds or hosts. The
workload check compares the target name and its root Rust source file.
Review any changes to shared helpers, inputs or build settings separately.

</details>

To investigate, choose **Actions → Benchmarks → Run workflow** on `main`.
Enter two full lowercase CLI commit SHAs and a platform. For example,
choose `arm64-macos`, filter to `^ML-DSA-44/sign$`, select 12 pairs and
enable **Recheck all matched cases** to see controls even for a quiet
screen. Enter the same SHA twice for a calibration run. Each run and
attempt uses a separate shuffle seed. Full Criterion defaults apply
only to the initial pairs. A full unfiltered 12-pair screen can take
more than an hour.

A focused filter helps when several cases compete for the recheck budget.
If the estimate for a single case exceeds ten minutes, choose **60** for
the manual recheck budget. Cases that still exceed the limit need a
separate measurement.

Each `bench-output-<platform>` artifact keeps the original `pairs.csv`
with SHAs, order and ns/iter, plus `blocks.csv` with raw recheck slots,
`results.csv` with assessments, and `run.json` with environment, settings
and executable fingerprints for seven days. Even successful jobs can
retain partial blocks for cases that ran out of time. Use `results.csv`
to identify completed assessments. Only complete sets of 24 blocks count.

**Benchmark Track** publishes single-revision history on `main`. Separate
points can come from different hosts. Use the same-runner comparison
above to investigate a change.

### Shell Completions

```sh
# Bash
mkdir -p ~/.local/share/bash-completion/completions
kylix completions bash > ~/.local/share/bash-completion/completions/kylix

# Zsh (add ~/.zfunc to fpath in .zshrc)
mkdir -p ~/.zfunc
kylix completions zsh > ~/.zfunc/_kylix

# Fish
mkdir -p ~/.config/fish/completions
kylix completions fish > ~/.config/fish/completions/kylix.fish
```

```powershell
# PowerShell (add to $PROFILE)
kylix completions powershell >> $PROFILE
```

## Supported Algorithms

| Algorithm | Type | NIST Level | Standard |
|-----------|------|------------|----------|
| ML-KEM-512 | KEM | 1 | FIPS 203 |
| ML-KEM-768 | KEM | 3 | FIPS 203 |
| ML-KEM-1024 | KEM | 5 | FIPS 203 |
| ML-DSA-44 | Signature | 2 | FIPS 204 |
| ML-DSA-65 | Signature | 3 | FIPS 204 |
| ML-DSA-87 | Signature | 5 | FIPS 204 |
| SLH-DSA-SHAKE-128s/f | Signature | 1 | FIPS 205 |
| SLH-DSA-SHAKE-192s/f | Signature | 3 | FIPS 205 |
| SLH-DSA-SHAKE-256s/f | Signature | 5 | FIPS 205 |

## Key Files

Key files are standard: SubjectPublicKeyInfo (`PUBLIC KEY`) and unencrypted PKCS#8 (`PRIVATE KEY`), as specified in RFC 9935 (ML-KEM), RFC 9881 (ML-DSA) and RFC 9909 (SLH-DSA). They were checked with OpenSSL 4.1.0 in both directions.

- The file names its algorithm, so commands that read a key need no `--algo`. `sign` and `verify` still accept it and stop if it contradicts the key.
- `keygen` writes PEM. With `-f hex` or `-f base64` it writes the DER content in that encoding.
- An ML-KEM or ML-DSA private key is stored as its seed. Files with the expanded key, or with both, can also be read.
- Encrypted private keys and the SLH-DSA SHA2 sets are not supported.

Commands that read a key file detect its encoding. `--key-format` enforces one; `--format` does not affect how a key file is read.

Versions up to 0.5.3 wrote raw key bytes, which do not name the parameter set. These files can still be read. `sign` and `decaps` then print a warning, and `verify` and `encaps` a note with `--verbose`. Old SLH-DSA key files need `--algo`, because the `-s` and `-f` sets of one security level have keys of the same size. Those versions cannot read the new files.

## Encoding Formats

In `encaps`, `decaps`, `sign` and `verify`, `--format` applies to ciphertexts, signatures and shared secrets:

- `hex` - Hexadecimal encoding (default output)
- `base64` - Base64 encoding
- `pem` - PEM format with algorithm-specific headers

When `--format` is omitted, inputs are auto-detected (PEM -> hex -> base64) and output defaults to hex. When it is specified, it applies to inputs and outputs and disables auto-detection. PEM input must carry the label the operation expects. Hex and base64 have no label and are identified by length.

```sh
# Base64 ciphertext (shared secret written to --secret-file)
kylix encaps --pub kem.pub -o ct.b64 -f base64 --secret-file sender64.secret

# No --format: auto-detect the ciphertext, hex output
kylix decaps --key kem.sec -i ct.b64 --secret-file receiver64.secret
```

## License

MIT License - see [LICENSE](LICENSE) for details.
