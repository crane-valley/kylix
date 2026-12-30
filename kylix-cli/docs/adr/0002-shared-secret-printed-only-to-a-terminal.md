# Shared secrets are printed only to a terminal

Status: accepted

## Context and Problem Statement

An audit found that writing the shared secret to stderr whenever `--secret-file` is omitted, as decided in [0001](0001-shared-secret-never-on-stdout.md), lands the secret in CI logs and `2>` redirects with exit code 0. A 0.5.3-era script such as `kylix decaps ... > ss.txt` would exit 0 with the shared secret printed into the log.

## Decision

Without `--secret-file`, `encaps` and `decaps` print the shared secret to stderr (as `Shared secret: <value>`, or for `-f pem` a `Shared secret:` line followed by the PEM block) only when stderr is a terminal; `decaps` additionally requires stdout to be a terminal.

Otherwise the command refuses before reading any input or doing any work, exiting with code 1, nothing on stdout, no secret printed, and any existing `-o` file left untouched:

- `Refusing to print the shared secret: stderr is not a terminal. Pass --secret-file <path> to write it to a file instead.`
- For `decaps` with only stdout redirected: `Refusing to print the shared secret: stdout is not a terminal, and the shared secret is never written to stdout. Pass --secret-file <path> to write it to a file instead.`

The shared secret is still never written to stdout. Scripts and CI must use `--secret-file`.

## Consequences

- Breaking for scripts that relied on stderr output when `--secret-file` was omitted: they now fail with exit code 1 and must use `--secret-file`.
- The terminal branch has no automated test because integration tests run with captured stderr; the decision logic (`shared_secret_sink`) is unit-tested.
- MSYS/mintty and Windows Terminal were observed to count as terminals.

## Alternatives Considered

- **Keep printing to stderr always**: Rejected. Stderr output lands in CI logs and `2>` redirects.
- **Refuse always without `--secret-file`**: Rejected. Breaks interactive use.
- **Add an opt-in flag to force printing**: Rejected. It would end up in CI scripts.
- **Refuse when not a terminal**: Chosen. Keeps interactive use working while blocking non-terminal capture in scripts and CI.
