# Kylix CLI

[![CI](https://github.com/crane-valley/kylix-cli/actions/workflows/ci.yml/badge.svg)](https://github.com/crane-valley/kylix-cli/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Command-line interface for post-quantum cryptography operations using the [Kylix](https://github.com/crane-valley/kylix) library.

## Security

> [!WARNING]
> This CLI uses the [Kylix](https://github.com/crane-valley/kylix) library, which is experimental and has **NOT been audited**. It is **NOT intended for production use**.

See [SECURITY.md](SECURITY.md) for this CLI's security policy and vulnerability reporting (issues in the cryptographic library go to [crane-valley/kylix](https://github.com/crane-valley/kylix/blob/main/SECURITY.md)).

## Installation

> [!WARNING]
> Historical releases through v0.5.3 exposed shared secrets on stdout and
> made non-standard signatures. Older source builds can have the same
> issues. Both old and current builds can report `0.5.3`. Read the
> [revision guidance](SECURITY.md#supported-versions) and
> [migration notes](CHANGELOG.md#unreleased) before reusing old files.

Use Rust 1.85 or later. Run the following in Bash or PowerShell 7+
from a full clone of this CLI repository. For a fresh clone, run
`git clone --no-tags https://github.com/crane-valley/kylix-cli` and
enter the `kylix-cli` directory.

```sh
git fetch --no-tags https://github.com/crane-valley/kylix-cli refs/heads/main &&
  git merge-base --is-ancestor 6d6767560508c9638c41a165f9568ce2343bcc69 FETCH_HEAD &&
  git rev-parse --verify FETCH_HEAD
```

Proceed only if the entire block succeeds and prints a full CLI commit
hash. This checks that `main` includes the input-file protection and the
earlier fixes described in [SECURITY.md](SECURITY.md#supported-versions).
Record the hash and substitute it for `<cli-commit>` below.

```sh
git show "<cli-commit>:CHANGELOG.md"
git show "<cli-commit>:Cargo.toml"
git show "<cli-commit>:Cargo.lock"
```

Review the selected CLI revision. Compare the full Kylix hash in that
revision's changelog link with the `kylix-pqc` pin and all five Kylix Git
sources in its lockfile. This checks consistency. To authenticate a build
input, compare its hash with a separately trusted commit hash.

Check `cargo install --list` for a previous Cargo-managed installation.
The command below also updates a Cargo-managed copy.

```sh
cargo install --locked --git https://github.com/crane-valley/kylix-cli --rev "<cli-commit>" kylix-cli
```

Add `--features bench` to include benchmarks. Use current stable Rust for
workspace tests and Criterion benchmarks.

The retired installers also used Cargo's bin directory by default.
If Cargo reports a conflict with an unmanaged legacy binary, move the
confirmed old copy out of that directory and off your PATH before retrying.
After installation, use `type -a kylix` in Bash or `Get-Command kylix -All`
in PowerShell to check that the newly installed binary comes first.

The GitHub releases, installers and tags have been removed. Any
`kylix-cli` package on crates.io is unrelated to this project. The removed
release revisions v0.5.0 through v0.5.3 require `kylix-pqc` from crates.io,
which can no longer supply it for a fresh build.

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

# SLH-DSA requires --algo to distinguish -s/-f variants
kylix sign --key slh.sec --algo slh-dsa-shake-128f -i document.txt -o document.slh.sig
kylix verify --pub slh.pub --algo slh-dsa-shake-128f -i document.txt -s document.slh.sig
```

Signatures use the FIPS 204/205 pure signature interface with an empty context string, so signatures made with 0.5.3 and earlier must be re-created from the original files. Do not rely on an old signature that still verifies: one made over a file beginning with the bytes `00 00` verifies against the rest of that file, which is not the content that was signed.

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

## Encoding Formats

- `hex` - Hexadecimal encoding (default output)
- `base64` - Base64 encoding
- `pem` - PEM format with algorithm-specific headers

When `--format` is omitted, all inputs are auto-detected (PEM -> hex -> base64) and output defaults to hex. When `--format` is specified, it applies to all inputs and outputs, disabling auto-detection. PEM input must carry the label the operation expects (kind and algorithm family); hex and base64 are identified by length.

Use `--key-format` to read key files in a different format from other artifacts. This is useful when keys are stored in PEM but ciphertexts or signatures use hex or base64. `--key-format` overrides `--format` for key file decoding only.

```sh
# Explicit format (all inputs and outputs are base64; shared secret written to --secret-file)
kylix keygen -a ml-kem-768 -o kem64 -f base64
kylix encaps --pub kem64.pub -o ct.b64 -f base64 --secret-file sender64.secret

# No --format: auto-detect all inputs, hex output (shared secret written to --secret-file)
kylix decaps --key kem64.sec -i ct.b64 --secret-file receiver64.secret

# PEM keys with hex ciphertext (cross-format; shared secret written to --secret-file)
kylix keygen -a ml-kem-768 -o kempem -f pem
kylix encaps --pub kempem.pub -o ct.hex --key-format pem -f hex --secret-file senderpem.secret
kylix decaps --key kempem.sec -i ct.hex --key-format pem -f hex --secret-file receiverpem.secret
```

## License

MIT License - see [LICENSE](LICENSE) for details.
