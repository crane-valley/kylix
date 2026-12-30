# 0009 - Merge the CLI repository into this one

- Status: accepted
- Date: 2026-12-31

## Context and Problem Statement

The `kylix` command-line tool and the benchmark crate live in
`crane-valley/kylix-cli`, which pins this library by full commit SHA. A
library change reaches the CLI and its benchmarks only when someone bumps
the pin: 18 of the 34 CLI commits between 2026-12-20 and 2026-12-30
changed it. A library pull request therefore cannot show its effect on the
CLI, and a slowdown can stay unnoticed until the next bump.

Should the two repositories become one, and what happens to the old one?

## Decision Drivers

- One pull request should be able to change the library, the CLI and the
  benchmarks together.
- CLI history must survive, including blame and commit links.
- Library users must not pay for the CLI in dependencies or features.
- The scalar tests of the library must keep testing scalar code.

## Considered Options

1. Merge the CLI into this repository and delete `crane-valley/kylix-cli`.
2. Merge the CLI and keep the old repository as a pointer or an archive.
3. Merge this library into the CLI repository.
4. Keep two repositories and only improve the cross-repository benchmarks.

## Decision Outcome

Option 1. The CLI history is joined with an unrelated-history merge, so
every CLI commit keeps its SHA. The pull request must land as a merge
commit, because squash or rebase would drop or rewrite that history.

- `kylix-cli/` and `kylix-bench/` stay top-level directories, as they are
  in the old repository. CLI documents move under `kylix-cli/`, including
  its ADRs, whose numbers collide with the ones here.
- The CLI and benchmark crates use path dependencies on the library.
- `default-members` lists the library crates only. Without it, the CLI
  enables the library's default features across the workspace, and
  `--no-default-features` builds silently use SIMD. CLI commands use
  `--workspace` or `-p`.
- The release workflow and the `dist` configuration are not carried over,
  since this repository is source-only. They stay in the imported history.
- `benchmarks.yml` keeps comparing pull requests with their base. Of the two
  benchmark workflows of the CLI, `external-tools.yml` compares with liboqs
  and `compare-benchmarks.yml` is started by hand for any two commits.
- One `Security Audit` job checks every lockfile with `cargo audit`, on pull
  requests, on `main` and weekly. It replaces `rustsec/audit-check`, which
  needs a token that can write checks.
- The published benchmark history moves to a `gh-pages` branch here.
- The old repository is deleted, without a pointer, once no workflow here
  uses it, the benchmark history is published from here, and its contents
  have been checked against this repository.

## Consequences

- Good, because the pin and its update commits disappear, and a library
  change is tested against the CLI in the same pull request.
- Bad, because `cargo install --git` for the CLI fetches this larger
  repository, and commands that use the old URL stop working.
- Bad, because the review discussions of the old pull requests exist only on
  GitHub and disappear with the repository. In CLI commits from before the
  merge, a reference such as `(#121)` means the old repository, although
  GitHub links it to a pull request here.
- Neutral, because library users who depend on `kylix-pqc` through Git are
  unaffected by the CLI's dependencies.

## Validation

On 2026-12-31 (library 95f96c9, CLI 6f28983), 10 root files conflicted. The
sources and tests of the CLI are unchanged except for one path in a comment.

- The library crates build with the same dependency features as before, and
  `--no-default-features` builds stay without `simd`. In a trial merge, that
  feature was active when the CLI was a default member.
- The shared lockfile contains only versions from the two old ones. It moves
  `proc-macro2`, `quote` and `syn`, which run at build time, and the
  development dependency `tempfile` to the newer versions that the CLI needs.
- Help, algorithm list and completions of the CLI are identical before and
  after the merge. The old and new CLI and OpenSSL 4.1.0 accepted each
  other's ML-DSA and SLH-DSA signatures and ML-KEM shared secrets.
