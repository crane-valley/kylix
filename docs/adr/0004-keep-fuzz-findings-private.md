# 0004 - Keep fuzz findings private

- Status: accepted
- Date: 2026-12-07

## Context and Problem Statement

Previously, the scheduled fuzz workflow (`.github/workflows/fuzz.yml`)
published crash reproducers directly in the public repository: fuzzer
output went to the public job log, plaintext crash files were uploaded as
a workflow artifact, and each failing target opened a public issue titled
`[Fuzz] Crash detected in <target>` with labels `fuzz`, `bug`, and
`security` containing the crash file list and a hex dump of a crash
input. The fuzz jobs themselves held `issues: write`.

For a public post-quantum cryptography library, publishing crash
reproducers is unsafe because a crashing input can be a working exploit.
At the same time, `SECURITY.md` instructs reporters not to disclose
security vulnerabilities in public issues and to report them privately to
`security@crane-valley.co.jp`.

How do we continue running scheduled fuzzing and detect failed runs
without exposing crash reproducers or fuzzer output in public logs,
artifacts, or issues?

## Decision Drivers

- Withhold fuzzer output, crash file names, crash inputs, panic messages,
  and backtraces from public job logs, job summaries, artifacts, and
  issues.
- Still notify maintainers when a scheduled fuzz run fails, including on
  infrastructure failures.
- Keep `issues: write` away from jobs that check out repository code or
  execute fuzz targets (`contents: read` only on fuzz jobs).
- Require no external secrets or separate infrastructure by default, while
  allowing opt-in encrypted capture for maintainers.
- Provide a way to exercise the abnormal-run path without fuzzing or
  creating noise on the notification issue.

## Considered Options

1. Keep the public issue with the hex dump.
2. Drop notification entirely.
3. Data-free issue from a separate job plus an opt-in `age`-encrypted
   bundle.
4. Run fuzzing in a private repository or private fork.

## Decision Outcome

Chosen option: 3, a data-free issue from a separate `notify` job plus an
opt-in `age`-encrypted crash bundle.

- Outside a self-test, the fuzz target is built in its own step so
  compiler errors stay readable while no fuzz input is executed there.
- In `.github/workflows/fuzz.yml` the run step has a 270-minute timeout,
  and `.github/scripts/fuzz-run.sh` caps `duration` at 14400 seconds, so
  a hung run fails the job and triggers the notification instead of being
  cancelled at the job limit. A run is abnormal when the fuzzer exits
  non-zero or leaves anything in its artifact directory; the step fails
  and withholds all fuzzer output from the job log, summary, and issues,
  while clean runs show only fixed status lines and libFuzzer's numeric
  statistics lines.
- In `.github/scripts/fuzz-bundle.sh`, if `FUZZ_CRASH_AGE_RECIPIENT` holds
  an `age` X25519 public key (`age1...`), only what the run left (the
  fuzzer log `kylix-fuzz-run.log`, the target's artifact path `<target>`,
  or both) is tarred, encrypted to that key with `age`, and uploaded as
  `crash-<family>-<target>.tar.age` (`<family>` is `ml-kem`, `ml-dsa`, or
  `slh-dsa`) kept for 14 days. The variable is unset by default, so no
  reproducer is kept and the target has to be rerun locally.
- In `.github/scripts/fuzz-summary.sh`, a failed or cancelled run step
  writes a fixed-text job summary naming `<family>/<target>` and stating
  whether a bundle was kept and why not.
- The corpus cache is saved only after a clean run, because pull requests,
  including from forks, can restore it.
- Fuzz jobs hold `contents: read` only, while a separate `notify` job
  (which checks out nothing and runs no fuzz target) is the only job with
  `issues: write`. When any fuzz job fails (including infrastructure
  failures or a timed-out run step) and `self_test` is not enabled,
  `notify` opens or comments on a single open issue titled
  `[Fuzz] Fuzz workflow run failed` (`fuzz` label), reusing only an open
  issue opened by `github-actions[bot]` and posting only fixed text and
  the URL for that run attempt.
- `workflow_dispatch` provides a boolean `self_test` input that skips
  the build step, does not save the Rust build cache, and exercises the
  abnormal-run path with dummy data instead of fuzzing, without opening or
  commenting on the notification issue. As in #196, `workflow_dispatch`
  inputs are passed via environment variables rather than interpolated
  into shell, and actions are pinned by commit SHA.

Rejected options:

- Option 1 (keep the public issue with the hex dump): publishing crash
  inputs, crash file lists, and fuzzer logs exposes potential exploits in
  a public repository.
- Option 2 (drop notification entirely): a failed run would go unnoticed.
- Option 4 (run fuzzing in a private repository or private fork): it needs
  a second repository kept in sync with this one and its own access
  management.

## Consequences

- Residual public exposure:
  - That a given target failed on a given date remains public; the job
    summary names `<family>/<target>` and states whether a bundle was kept
    and why not.
  - The size of the uploaded encrypted bundle and the run duration remain
    public.
  - The corpus cache must be treated as public because pull requests,
    including from forks, can restore it.
  - Anyone with write access to the repository can change
    `FUZZ_CRASH_AGE_RECIPIENT` or `.github/workflows/fuzz.yml`.
  - `age` X25519 is not post-quantum.
- Reproducers are lost on abnormal runs unless `FUZZ_CRASH_AGE_RECIPIENT`
  is set; investigating a failure without it requires rerunning the
  target locally.
- Infrastructure failures and fuzzer findings share the single
  `[Fuzz] Fuzz workflow run failed` issue, so maintainers have to open the
  run to tell them apart.
- `workflow_dispatch` provides `self_test` to exercise the abnormal-run
  path with dummy data.
