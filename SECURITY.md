# Security Policy

## Important Notice

- Neither `kylix-cli` nor the underlying [Kylix](https://github.com/crane-valley/kylix) library has had an independent security audit.
- This software is experimental and is NOT intended for production use; do not use it to protect production secrets.

## Supported Versions

[Build the current tip of `main`](README.md#installation) and record the
CLI commit. Retired binaries, older source builds and current builds can
all report `0.5.3`. The first revision with both the pure
signature interface and the shared-secret stdout fix was
[`6a5e2b9`](https://github.com/crane-valley/kylix-cli/commit/6a5e2b9c8fb87bee730eea789e9d6d87c0d9a4ee).
That commit alone lacks later protections. For example,
[`6d67675`](https://github.com/crane-valley/kylix-cli/commit/6d6767560508c9638c41a165f9568ce2343bcc69)
added checks against overwriting input files. See the
[security changes](CHANGELOG.md#security) and [migration notes](CHANGELOG.md#unreleased).

| Revision | Receives fixes |
| -------- | -------------- |
| Current `main` | Yes |
| Older source revisions and releases through v0.5.3 | No |

## Reporting a Vulnerability

Please do NOT report security vulnerabilities through public GitHub issues.

Use GitHub private vulnerability reporting on this repository: Security tab -> "Report a vulnerability".

Include the following details where possible:

- `kylix-cli` version or commit
- Operating system
- Command line used
- Step-by-step instructions to reproduce the issue
- Impact assessment

## Scope

- **In scope**: The CLI in this repository (`crane-valley/kylix-cli`), such as key and secret file handling, output of secrets, and input parsing.
- **Out of scope**: Issues in the underlying cryptographic library belong in [crane-valley/kylix](https://github.com/crane-valley/kylix) and should be reported per its [SECURITY.md](https://github.com/crane-valley/kylix/blob/main/SECURITY.md).
