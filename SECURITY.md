# Security Policy

## Important Notice

- Neither `kylix-cli` nor the underlying [Kylix](https://github.com/crane-valley/kylix) library has had an independent security audit.
- This software is experimental and is NOT intended for production use; do not use it to protect production secrets.

## Supported Versions

Only the current tip of `main` is supported. Identify a [source build](README.md#installation)
by its full CLI commit hash. The lockfile at that commit identifies the
Kylix revision.

## Reporting a Vulnerability

Please do NOT report security vulnerabilities through public GitHub issues.

Use GitHub private vulnerability reporting on this repository: Security tab -> "Report a vulnerability".

Include the following details where possible:

- Full `kylix-cli` commit hash
- Operating system
- Command line used
- Step-by-step instructions to reproduce the issue
- Impact assessment

## Scope

- **In scope**: The CLI in this repository (`crane-valley/kylix-cli`), such as key and secret file handling, output of secrets, and input parsing.
- **Out of scope**: Issues in the underlying cryptographic library belong in [crane-valley/kylix](https://github.com/crane-valley/kylix) and should be reported per its [SECURITY.md](https://github.com/crane-valley/kylix/blob/main/SECURITY.md).
