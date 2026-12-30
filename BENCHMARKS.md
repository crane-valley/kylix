# Kylix Benchmark Results

> Measurement provenance: the timings of Kylix alone were measured on
> 2026-12-31. The library comparisons date from 2026-01-25 and cannot be
> reproduced. Treat their absolute numbers as stale. Each table is labelled
> with the commit that it measured or that recorded it. Figures from
> different runs are not comparable with each other.

## SLH-DSA Performance

Benchmarks for SLH-DSA "fast" variants only. The "small" variants are significantly slower.

### Summary

Run: commit 977adff (2026-12-31), with
`cargo bench -p kylix-bench --bench slh_dsa` from CLI commit 6f28983 built
against it. Intel i5-13500 with run-time detected AVX2, Windows 11, Rust 1.100.1 with
default flags, one pinned P-core, no `parallel` feature. The values are the
point estimates of criterion.

| Algorithm | KeyGen | Sign | Verify |
|-----------|--------|------|--------|
| SLH-DSA-SHAKE-128f | 0.45 ms | 10.9 ms | 0.70 ms |
| SLH-DSA-SHAKE-192f | 0.71 ms | 18.5 ms | 1.06 ms |
| SLH-DSA-SHAKE-256f | 1.85 ms | 37.4 ms | 1.10 ms |

### Key/Signature Sizes

| Algorithm | Public Key | Secret Key | Signature |
|-----------|------------|------------|-----------|
| SLH-DSA-SHAKE-128f | 32 bytes | 64 bytes | 17,088 bytes |
| SLH-DSA-SHAKE-192f | 48 bytes | 96 bytes | 35,664 bytes |
| SLH-DSA-SHAKE-256f | 64 bytes | 128 bytes | 49,856 bytes |

### Library Comparison (SLH-DSA-SHAKE-128f)

Run: commit 57c10df (2026-01-25). Separate run, not comparable with the Summary
above. It predates the multi-lane Keccak engine, whose effect
[ADR 0005](docs/adr/0005-share-one-multi-lane-keccak-engine.md) measures under
equal conditions. These are historical figures and cannot be reproduced with
the current `kylix-bench` crate.

| Library | KeyGen | Sign | Verify |
|---------|--------|------|--------|
| RustCrypto | 2.35 ms | 56.3 ms | 3.34 ms |
| **Kylix** | **2.82 ms** | **61.4 ms** | **3.68 ms** |

### Notes

- SLH-DSA is hash-intensive and significantly slower than lattice-based ML-DSA
- Signing is the slowest operation due to hypertree computation
- "Small" variants (128s/192s/256s) have smaller signatures but are ~10x slower
- Enable `--features parallel` for multi-threaded FORS computation (improves signing performance)
- In the historical comparison run, Kylix was ~10% slower than RustCrypto

---

## ML-DSA Performance

Benchmarks run with `cargo bench -p kylix-bench --bench ml_dsa` using Criterion with SIMD enabled (default).

### Summary

Run: commit 0107e63 (2026-12-31), with CLI commit 6f28983 built against it.
Same machine and settings as the SLH-DSA Summary. Each value is the lowest
point estimate of at least three runs, because other programs shared the
machine.

| Algorithm | KeyGen | Sign | Verify |
|-----------|--------|------|--------|
| ML-DSA-44 | 17.5 µs | 52.1 µs | 16.9 µs |
| ML-DSA-65 | 30.7 µs | 85.3 µs | 27.7 µs |
| ML-DSA-87 | 46.6 µs | 104.8 µs | 43.5 µs |

Sign is the average over 1,000 messages, from a local benchmark that is not in
`kylix-bench`. The `sign` case of `kylix-bench` signs one fixed message.
Signing is deterministic, so that case always repeats the same number of
rejection loop iterations: 25.3 µs, 110.6 µs and 89.1 µs for the three sets.

### Key/Signature Sizes

| Algorithm | Public Key | Secret Key | Signature |
|-----------|------------|------------|-----------|
| ML-DSA-44 | 1,312 bytes | 2,560 bytes | 2,420 bytes |
| ML-DSA-65 | 1,952 bytes | 4,032 bytes | 3,309 bytes |
| ML-DSA-87 | 2,592 bytes | 4,896 bytes | 4,627 bytes |

### Performance vs Targets

Kylix column reuses the Summary run above (commit 0107e63). The target column
records historical goals that are no longer tracked in `PLANS.md`.

| Operation | Kylix | Target | Status |
|-----------|-------|--------|--------|
| ML-DSA-65 KeyGen | 30.7 µs | - | ✅ |
| ML-DSA-65 Sign | 85.3 µs | < 200 µs | ✅ Pass |
| ML-DSA-65 Verify | 27.7 µs | < 100 µs | ✅ Pass |

### Library Comparison (ML-DSA-65)

Run: commit 57c10df (2026-01-25). Separate run, not comparable with the Summary
above, and older than several optimizations of Kylix. Use this table only for the
relative ordering between libraries at that time. These are historical figures
and cannot be reproduced with the current `kylix-bench` crate.

| Library | KeyGen | Sign | Verify |
|---------|--------|------|--------|
| libcrux | 45.3 µs | 117.3 µs | 34.5 µs |
| **Kylix** | **108.5 µs** | **274.8 µs** | **115.2 µs** |
| pqcrypto | 135.2 µs | 451.3 µs | 119.2 µs |
| RustCrypto | 264.0 µs | 293.8 µs | 47.6 µs |

### Expanded Verification (Pre-computed Keys)

For repeated verification with the same public key, use `expand()` + `verify_expanded()`:

Run: commit 0107e63 (2026-12-31). The `regular` column is Verify from the
Summary above. The other columns come from a local benchmark that is not in
`kylix-bench`, under the same conditions.

| Variant | expand() | regular | expanded | Speedup |
|---------|----------|---------|----------|---------|
| ML-DSA-44 | 12.1 µs | 16.9 µs | 5.5 µs | 3.1x |
| ML-DSA-65 | 22.2 µs | 27.7 µs | 6.6 µs | 4.2x |
| ML-DSA-87 | 38.1 µs | 43.5 µs | 9.0 µs | 4.8x |

Break-even: 2 verifications with the same key.

### Notes

- SIMD optimizations (AVX2/NEON) are enabled by default for significant performance gains
- The January 2026 results were measured on Intel i5-13500 with `-C target-cpu=native`
- Sign performance includes rejection sampling loop iterations
- All benchmarks include RNG cost for fair comparison
- RustCrypto Verify is fast due to pre-computed expanded verification key (similar to Kylix `verify_expanded`)

---

## ML-KEM Performance

Benchmarks run with `cargo bench -p kylix-bench` using Criterion with SIMD enabled (default).

### Summary

Run: commit 0107e63 (2026-12-31), under the same conditions as the ML-DSA
Summary.

| Algorithm | KeyGen | Encaps | Decaps |
|-----------|--------|--------|--------|
| ML-KEM-512 | 4.38 µs | 4.74 µs | 5.95 µs |
| ML-KEM-768 | 7.44 µs | 7.98 µs | 11.1 µs |
| ML-KEM-1024 | 10.8 µs | 10.2 µs | 13.8 µs |

### Key/Ciphertext Sizes

| Algorithm | Public Key | Private Key | Ciphertext | Shared Secret |
|-----------|------------|-------------|------------|---------------|
| ML-KEM-512 | 800 bytes | 1,632 bytes | 768 bytes | 32 bytes |
| ML-KEM-768 | 1,184 bytes | 2,400 bytes | 1,088 bytes | 32 bytes |
| ML-KEM-1024 | 1,568 bytes | 3,168 bytes | 1,568 bytes | 32 bytes |

### Performance vs Targets

Kylix column reuses the Summary run above (commit 0107e63). The target column
records historical goals that `PLANS.md` no longer defines.

| Operation | Kylix | Target | Status |
|-----------|-------|--------|--------|
| ML-KEM-768 KeyGen | 7.44 µs | < 50 µs | ✅ Pass |
| ML-KEM-768 Encaps | 7.98 µs | < 60 µs | ✅ Pass |
| ML-KEM-768 Decaps | 11.1 µs | < 50 µs | ✅ Pass |

### Library Comparison (ML-KEM-768)

Run: commit 57c10df (2026-01-25) for the Kylix and libcrux rows, commit 85e3b23
for the RustCrypto and pqcrypto rows. Not comparable with the Summary above, and
older than several optimizations of Kylix. These are historical figures and cannot
be reproduced with the current `kylix-bench` crate. The
[pull request reports](#ml-kem-pull-request-reports) compare the current code
with liboqs.

| Library | KeyGen | Encaps | Decaps |
|---------|--------|--------|--------|
| libcrux | 11.8 µs | 11.1 µs | 11.3 µs |
| **Kylix** | **29.8 µs** | **22.6 µs** | **28.5 µs** |
| RustCrypto | 36.3 µs | 32.8 µs | 48.5 µs |
| pqcrypto | 41.5 µs | 41.5 µs | 52.2 µs |

### Notes

> - SIMD optimizations (AVX2/NEON) are enabled by default for significant performance gains
> - The January 2026 results were measured on Intel i5-13500 with `-C target-cpu=native`
> - All benchmarks include RNG cost for fair comparison
> - In the historical comparison run, Kylix was faster than RustCrypto and pqcrypto, and ~2.5x slower than libcrux (which uses formally verified, platform-specific assembly)

### Throughput

Derived as the reciprocal of the Summary run timings (commit 0107e63), not a
separate measurement.

| Algorithm | KeyGen | Encaps | Decaps |
|-----------|--------|--------|--------|
| ML-KEM-512 | 228,000 ops/sec | 211,000 ops/sec | 168,000 ops/sec |
| ML-KEM-768 | 134,000 ops/sec | 125,000 ops/sec | 90,100 ops/sec |
| ML-KEM-1024 | 92,600 ops/sec | 98,000 ops/sec | 72,500 ops/sec |

## Comparison Benchmarks

### Pull requests against their base

The [benchmark workflow](.github/workflows/benchmarks.yml) runs on PRs to
`main` that change library sources, a manifest, `Cargo.lock`, `.cargo/` or
the workflow itself. It measures the PR and its base in alternation on the
same runner, on x86_64 Linux, ARM64 Linux and ARM64 macOS. A PR that changes
only algorithm crates measures those families; any other change measures
ML-KEM, ML-DSA and SLH-DSA.

The job summary lists every case. Judge a change by the recheck table, not
by the first `Screen` value, which reaches +29% for identical code on macOS.
A job fails when the whole recheck interval of a case is at least 3% slower.
Slowdowns of 3% to 7% can pass on macOS, so read its intervals even when the
job is green. The SLH-DSA `s` and SHA-2 sets and the prepared-key and
multi-lane APIs are not measured.
[ADR 0007](docs/adr/0007-benchmark-pull-requests-against-their-base.md)
explains the rule and its measurements.

### Any two commits

Choose **Actions → Compare Benchmarks → Run workflow**. Enter two full lowercase
commit SHAs that contain `kylix-bench` and a platform. For example, choose
`arm64-macos`, filter to `^ML-DSA-44/sign$`, select 12 pairs and enable
**Recheck all matched cases** to see controls even for a quiet screen. Enter the same SHA twice for a calibration run. A focused
filter helps when several cases compete for the recheck budget. If the estimate
for a single case exceeds ten minutes, choose **60** for the recheck budget.
Cases that still exceed the limit need a separate measurement. A full
unfiltered 12-pair screen can take more than an hour.

### Reading a comparison

**Read the assessment before interpreting a percentage.** The initial
screen alternates which revision runs first over several pairs. Each run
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
recheck. On Apple Silicon a pull request job rechecks every case. Pull request
jobs spend up to 60 minutes on rechecks, manual ones 10 by default. Comparable
cases that at least doubled go first. Other triggered cases follow in
order of estimated cost, with larger increases breaking ties. Optional
calibration, controls and changed workloads have lower priority. The job
uses the median runtime of at least three mixed blocks to estimate the
remaining cost. It only drops a running case early if another case could
use the remaining time. Cases that cannot finish get a `(budget)` suffix.

Apart from the 3% rule for pull requests, results are advisory. A warning
requires a repeated slowdown **and** a median increase of at least 100% in both
passes. If a comparable case takes at least twice as long in the screen but runs
out of recheck time, a separate notice requests manual review. Invalid
measurements fail the job.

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

The artifact of each job keeps the original `pairs.csv` with SHAs, order and
ns/iter, plus `blocks.csv` with raw recheck slots, `results.csv` with
assessments, and `run.json` with environment, settings and executable
fingerprints for seven days. Even successful jobs can retain partial blocks for
cases that ran out of time. Use `results.csv` to identify completed
assessments. Only complete sets of 24 blocks count.

### ML-KEM and ML-DSA against liboqs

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

### History of `main`

**Benchmark Track** publishes [single-revision results](https://crane-valley.github.io/kylix/dev/bench/)
of every commit on `main`. Separate points can come from different hosts. Use a
same-runner comparison to investigate a change.

### ML-KEM pull request reports

The [ML-KEM comparison workflow](.github/workflows/ml-kem-comparison.yml)
runs on PRs to `main` that change `kylix-core/src/`, `kylix-ml-kem/src/` or
the workflow itself.
Each Linux and macOS job summarizes the comparison with liboqs. For
same-repository PRs, except Dependabot runs, a separate job posts one
comment per OS once both comparisons succeed, with a link to the producing
attempt.

If a comment is missing, rerun the appropriate `compare` job to post a
fresh report for that OS. Rerunning only `comment` succeeds without
reposting earlier results. Earlier comments remain unchanged.

### Using kylix CLI (Recommended)

Compare Kylix with external PQC implementations using the CLI:

```bash
# Compare with auto-detected tools (OpenSSL 3.5+, liboqs)
kylix bench --compare

# Compare specific algorithm
kylix bench --compare --algo ml-kem-768

# Output as markdown
kylix bench --compare --report markdown > comparison.md

# Output as JSON
kylix bench --compare --report json > comparison.json
```

Supported external tools:
- **OpenSSL 3.5+**: Detected via `openssl` command with PQC provider
- **liboqs**: Detected via `speed_kem`/`speed_sig` tools (PATH or vcpkg)

### Using Criterion (Rust Libraries)

The current `kylix-bench` crate has no `comparison` bench and no comparison Cargo features, so the libcrux, pqcrypto and RustCrypto figures in the Library Comparison tables above cannot be reproduced with it.

---

## Running Benchmarks

Benchmarks are in the `kylix-bench` crate.

```bash
# Run all benchmarks
cargo bench -p kylix-bench

# Run specific algorithm benchmarks
cargo bench -p kylix-bench --bench ml_kem
cargo bench -p kylix-bench --bench ml_dsa
cargo bench -p kylix-bench --bench slh_dsa

# Run specific benchmark group
cargo bench -p kylix-bench -- "ML-KEM-768/keygen"

# Save baseline for comparison
cargo bench -p kylix-bench -- --save-baseline main

# Compare against baseline
cargo bench -p kylix-bench -- --baseline main
```

## Environment

Benchmarks should be run on a quiet system with:
- CPU frequency scaling disabled (if possible)
- No other intensive processes running
- Same hardware for comparison purposes

## Notes

- Results are from optimized release builds with LTO enabled
- Randomness generation time is included in measurements
- Criterion uses statistical analysis with 100 samples per benchmark
