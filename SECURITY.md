# Security Policy

## Important Notice

- This project is experimental and has NOT been independently audited.
- It is NOT intended for production use.
- This is an AI-assisted implementation experiment.
- Passing NIST test vectors does NOT guarantee security.

---

## Supported Versions

Kylix is distributed as source from this repository. Every workspace
package is `publish = false`. Pin a reviewed commit from `main`. The GitHub
releases and tags through 0.4.5 have been removed, as have the 0.4.x
crates on crates.io. This project publishes no code on crates.io, and any `kylix-*`
crate found there should not be assumed to come from this project or to
contain Kylix. The `main` branch carries the unreleased 0.5.0 workspace,
which contains security and correctness fixes that are not in any
published release (see [CHANGELOG.md](CHANGELOG.md)). Several of them
change signatures or keys, so they cannot be shipped as compatible 0.4.x
patch releases.

| Version | Supported |
| ------- | --------- |
| `main` (unreleased 0.5.0) | Yes: fixes land here |
| 0.4.x (formerly crates.io) | No: removed from crates.io; move to a pinned `main` revision |
| < 0.4   | No        |

Report issues against the current `main` branch. Reports that only affect
0.4.x are still welcome and will be recorded in the changelog.

---

## Reporting a Vulnerability

We take security vulnerabilities seriously. If you discover a security issue, please report it responsibly.

### How to Report

**Please do NOT report security vulnerabilities through public GitHub issues.**

Instead, please send an email to:

**security@crane-valley.co.jp**

Include the following information where possible:

- Type of vulnerability (e.g., buffer overflow, timing attack, key leakage)
- Affected algorithm and parameter set (ML-KEM / ML-DSA / SLH-DSA, variant)
- Architecture / target (e.g., x86_64 AVX2, aarch64 NEON, no_std)
- Full path to the affected source file(s)
- Step-by-step instructions to reproduce the issue
- Proof-of-concept or exploit code (if available)
- Impact assessment (confidentiality, integrity, authenticity)

---

## Automated Fuzzing

Findings from the scheduled fuzz workflow (`.github/workflows/fuzz.yml`) are handled privately. When a fuzz run exits non-zero, leaves anything in its artifact directory, or times out, fuzzer output is withheld from the public job log, the job summary, and issues. A separate `notify` job opens or comments on a single `[Fuzz] Fuzz workflow run failed` issue carrying only fixed text and the run-attempt URL, with no fuzz output or target data. Do not post fuzz inputs, crash files, panic messages, or backtraces in public issues or pull requests; report security findings via **security@crane-valley.co.jp** as described above.

### Enabling Encrypted Capture

By default `FUZZ_CRASH_AGE_RECIPIENT` is unset, so no reproducer is kept and a failing target has to be rerun locally to investigate. Maintainers can opt in to capturing encrypted crash bundles for failed or cancelled runs:

1. Generate an `age` X25519 key pair (keep `key.txt` private; it prints the public key):

   ```bash
   age-keygen -o key.txt
   ```

2. Set the public key (`age1...`) as the Actions repository variable `FUZZ_CRASH_AGE_RECIPIENT`.

3. Download the `crash-...` artifact from the failed run (retained for 14 days), then decrypt and extract it (`<family>` is `ml-kem`, `ml-dsa`, or `slh-dsa`); the archive holds only what the run left: the fuzzer log (`kylix-fuzz-run.log`), the target's artifact path (`<target>`), or both:

   ```bash
   age -d -i key.txt crash-<family>-<target>.tar.age | tar -xf -
   ```

4. Reproduce from the crate directory (`kylix-ml-kem`, `kylix-ml-dsa`, or `kylix-slh-dsa`):

   ```bash
   cargo +nightly fuzz run <target> <file>
   ```

### What Remains Public

- Whether a given target failed in a given run: the public job summary names `<family>/<target>` and states whether an encrypted bundle was kept and why not.
- The size of the uploaded encrypted bundle and the run duration.
- After a clean run, fixed status lines and libFuzzer's numeric statistics lines in the job log.
- The corpus cache: saved only after a clean run, and pull requests (including from forks) can restore it, so it must be treated as public.
- Repository configuration: anyone with write access to the repository can change `FUZZ_CRASH_AGE_RECIPIENT` or the workflow.
- Bundle encryption algorithm: `age` X25519 is not post-quantum.

---

## Response Timeline

- **Initial Response**: Within 48 hours (best-effort)
- **Status Update**: Within 7 days (best-effort)
- **Resolution Target**: Within 90 days (depending on severity and complexity)

## What to Expect

1. **Acknowledgment**: We will acknowledge receipt of your report.
2. **Assessment**: We will assess the issue and determine its severity and scope.
3. **Updates**: We will keep you informed of progress where possible.
4. **Fix**: If a fix is developed, we will coordinate disclosure with the reporter.
5. **Credit**: With your permission, we will acknowledge your contribution in release notes.

---

## Security Considerations

### Cryptographic Implementation

This library implements post-quantum cryptographic algorithms as specified in NIST FIPS standards.
However, the following limitations apply:

- **No Audit**: This library has NOT been independently audited.
- **No Warranty**: The software is provided "as is" without warranty of any kind.
- **Experimental**: This is an AI-assisted implementation experiment.
- **Use at Your Own Risk**: Do not use in production systems without independent evaluation.

### Side-Channel Considerations

We aim to implement the following protections against side-channel attacks (best-effort):

- Constant-time operations where practical (not formally verified)
- Memory zeroization using the `zeroize` crate
- Avoiding obvious secret-dependent branches

However, complete side-channel resistance is NOT guaranteed and depends on:

- Compiler behavior and optimization settings
- Target architecture and microarchitectural effects
- Operating system and runtime environment

### Known Limitations

1. **Randomness**: Security depends on the quality of the provided RNG.
2. **Memory Safety**: While Rust provides memory safety, `unsafe` code may exist.
3. **Platform-Specific Leakage**: Cache, timing, power, or other side channels may exist.
4. **Test Vectors**: Passing NIST test vectors does NOT imply real-world security.
5. **Deterministic Signing**: `Signer::sign` signs deterministically (`rnd = 0` in ML-DSA, `opt_rand = PK.seed` in SLH-DSA), so signing the same message with the same key always yields the same signature. Unlike the hedged (randomized) signing default in FIPS 204 and FIPS 205, deterministic signing gives up extra protection against fault-injection and some side-channel attacks. Hedged signing and context-string options are not exposed in the public API (tracked in [PLANS.md](PLANS.md)).

---

## Security Best Practices

If you experiment with this library:

1. Use a cryptographically secure random number generator (e.g., `rand::rng()` from `rand` 0.10). `SysRng` does not implement `rand_core` 0.10 `CryptoRng` and cannot be passed directly.
2. Keep sensitive material in memory for the minimum required time.
3. Ensure zeroization is triggered where applicable.
4. Keep dependencies and the library itself up to date.
5. For production systems, use audited and well-maintained alternatives such as RustCrypto.

---

## Coordinated Disclosure

We follow a coordinated disclosure process:

- We will work with reporters to understand and address issues.
- We aim to release fixes before public disclosure where feasible.
- Reporters will be credited with permission after fixes are released.
- We request a disclosure window of up to 90 days for complex issues.

---

## Bug Bounty

We do not currently operate a bug bounty program.
However, responsible disclosure is greatly appreciated, and contributors may be acknowledged in release notes.
