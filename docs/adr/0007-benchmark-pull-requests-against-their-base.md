# 0007 - Benchmark pull requests against their base

- Status: accepted
- Date: 2026-12-30

## Context and Problem Statement

The Criterion benchmarks for all three algorithm families and the scripts
that compare two revisions live in the CLI repository. A library pull
request was benchmarked only when `kylix-ml-kem/src/` changed. A slowdown
in ML-DSA, SLH-DSA or `kylix-core` stayed invisible until the CLI moved
its library pin.

How do library pull requests report slowdowns in every family before
merge, on shared runners whose timings drift?

## Decision Drivers

- Compare the pull request with its base on the same runner.
- Do not raise alarms from runner noise.
- Pull requests from forks must work: `contents: read` only, no secrets.
- The CLI repository will be merged into this one, so anything that
  fetches it must be easy to delete.

## Considered Options

1. Point the CLI workspace at each library revision with a Cargo patch.
2. Copy the benchmark crate into both library checkouts.
3. Write a separate harness in this repository.

For the verdict: report only, fail on the first measurement, or fail on
the repeated measurement.

## Decision Outcome

Chosen option: 2, with a job that fails on the repeated measurement.

### Measurement

- `.github/workflows/benchmarks.yml` compares the pull request merge
  commit with its first parent. They differ only by the pull request, even
  when its branch is behind `main`.
- `kylix-bench` from a pinned CLI commit becomes a workspace member of
  both checkouts. Each revision keeps its own `Cargo.toml`, `Cargo.lock`
  and `.cargo/config.toml`, so dependency and profile changes are measured
  too. Option 1 would use the CLI lockfile for both sides and hide them.
- The CLI comparison script runs unmodified. On Linux it measures four
  alternating pairs, then rechecks each case that looks at least 3% slower.
  Option 3 would duplicate that script and its tests.
- A recheck is 24 shuffled blocks of four measurements: 16 that mix both
  revisions and 8 controls that repeat one of them.
- On macOS the first pass has two pairs and every case is rechecked. Drift
  between runs there made a four-pair first pass miss a real 18% slowdown
  in one of four runs.
- A change confined to one algorithm crate runs that family. Any other
  build input, such as `kylix-core`, the facade, the workspace manifest, the
  lockfile, `.cargo/` or the workflow, runs all three.
- SLH-DSA uses the SHAKE-128f, 192f and 256f sets. The s sets run the same
  code with other tree sizes and take about ten times longer to sign.
- x86_64 Linux covers AVX2 and, on most runners, AVX-512. Both arm64 runners
  have the SHA-3 instructions, but only macOS enables them at compile time,
  which the NEON hashing of ML-KEM and ML-DSA needs. SLH-DSA detects them at
  run time.

### Verdict

The job fails when the lower end of the recheck median interval (nominal
97.9% coverage, 16 mixed blocks) is at least 3%. Identical executables and
changed benchmark sources never fail.

The read-only token cannot post a comment, so a red check is the only
signal on the pull request page. The check is not required by the branch
ruleset: a maintainer can still merge an accepted slowdown.

Measured on 2026-12-30:

- Identical source on both sides, 27 cases per platform. Largest change in
  the first pass: 0.06% on arm64 Linux, 1.8% on x86_64 Linux and 29% on
  macOS. Two macOS runs rechecked 50 cases (23 picked by the first pass,
  then all 27): medians from -3.2% to +3.6%, highest lower end +0.03%.
- A neutral source change that moves code: at most 1.9% on Linux. All
  five macOS rechecks had a lower end below zero.
- 111 recorded CLI comparisons, 740 rechecks with unchanged benchmark
  sources: one lower end above 3%, an SLH-DSA verification case at +3.4%
  whose sibling set measured +3.1% in the same run.
- An extra Keccak permutation in `kylix-core`: all nine SLH-DSA cases failed
  on all three platforms (+72% to +97%), and ML-KEM-512 failed on Linux
  (+4.5% to +5.7%).
- Extra hashing in ML-DSA signing: Linux failed all three sets, down to
  +3.2%. macOS failed ML-DSA-44 (+16% to +21%) in all six runs that
  rechecked it and none of the smaller slowdowns in the other two sets.

The first pass alone would fail on macOS noise. Requiring 15 of 16 blocks,
as the script does for its "Repeated slowdown" label, found the ML-DSA-44
slowdown on macOS in only two of those six runs.

## Consequences

- Linux detects slowdowns from about 3%. macOS misses ones of 3% to 7%, so a
  small regression limited to the SHA-3 code of ML-KEM or ML-DSA can pass. A
  green check does not prove that nothing became slower.
- All families take about 8 minutes on Linux and 21 on macOS, one family 5
  and 9. Linux took 28 minutes when 12 of 27 cases needed a recheck.
- Pull request code runs in the same job as the comparison, and a pull
  request can edit the workflow. The result is advice for reviewers, not a
  security control.
- SLH-DSA with SHA-2 is not measured because `kylix-bench` has no such
  benchmark.
- Until the repositories are merged, a change to the public API that the
  pinned benchmarks use fails the build in this workflow. Afterwards the
  CLI checkout and the step that adds the crate can be deleted, and the
  script path changes.
