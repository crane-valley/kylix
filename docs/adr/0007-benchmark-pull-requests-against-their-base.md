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
  alternating pairs, then 24 shuffled blocks for each case that looks at
  least 3% slower. Option 3 would duplicate that script and its tests.
- On macOS the first pass has two pairs and every case gets the 24 blocks.
  Drift between runs there made the first pass miss a real 18% slowdown in
  one of four runs.
- A change in one algorithm crate runs that family. Changes in
  `kylix-core`, the facade, the workspace manifest, the lockfile or the
  workflow run all three.
- SLH-DSA uses the SHAKE-128f, 192f and 256f sets. The s sets run the same
  code with other tree sizes and take about ten times longer to sign.
- x86_64 Linux, arm64 Linux and arm64 macOS cover AVX2, NEON, and NEON with
  the SHA-3 instructions.

### Verdict

The job fails when the lower end of the recheck median interval (nominal
97.9% coverage, 16 blocks) is at least 3%. Identical executables and
changed benchmark sources never fail.

The read-only token cannot post a comment, so a red check is the only
signal on the pull request page. The check is not required by the branch
ruleset: a maintainer can still merge an accepted slowdown.

Measured on 2026-12-30:

- Identical source on both sides, 27 cases per platform. Largest change in
  the first measurement: 0.06% on arm64 Linux, 1.8% on x86_64 Linux and 29%
  on macOS. The 23 macOS rechecks had medians from -1.4% to +3.6% and no
  lower end above +0.1%.
- A neutral source change that moves code: at most 1.9% on Linux. All
  five macOS rechecks had a lower end below zero.
- 111 recorded CLI comparisons, 740 rechecks with unchanged benchmark
  sources: one lower end above 3%, an SLH-DSA verification case at +3.4%
  whose sibling set measured +3.1% in the same run.

The first measurement alone would therefore fail on macOS noise.
Requiring 15 of 16 blocks, as the script does for its "Repeated slowdown"
label, missed a real 18% slowdown on macOS that the interval rule finds.

## Consequences

- Linux detects slowdowns from about 3%. macOS reliably shows only larger
  ones, so a small regression limited to the SHA-3 instruction path can
  pass. A green check does not prove that nothing became slower.
- A quiet run takes about 8 minutes on Linux and 11 to 22 on macOS for all
  families. A slowdown in most cases takes up to 28 minutes because each
  one is measured again.
- Pull request code runs in the same job as the comparison, and a pull
  request can edit the workflow. The result is advice for reviewers, not a
  security control.
- SLH-DSA with SHA-2 is not measured because `kylix-bench` has no such
  benchmark.
- Until the repositories are merged, a change to the public API that the
  pinned benchmarks use fails the build in this workflow. Afterwards the
  CLI checkout and the step that adds the crate can be deleted, and the
  script path changes.
