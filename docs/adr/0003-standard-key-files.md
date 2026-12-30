# Key files use SPKI and PKCS#8

Status: accepted, partly implemented. The CLI reads the standard files. Not done yet: the output of `keygen`, the end of `--format` for key files, and the notices about old files.

## Context and Problem Statement

Key files hold raw key bytes. In hex and base64 nothing says which algorithm they belong to, and the PEM labels name only the family. The CLI finds the parameter set from the key size, which fails for SLH-DSA: the `-s` and `-f` sets, and the SHAKE and SHA2 sets, of one security level have keys of the same size. Users must repeat `--algo` for every operation, and a wrong value used to produce signatures that nobody could verify. `kylix sign` now detects that by verifying each new SLH-DSA signature, but the key files still do not name their set, and other tools cannot read them.

## Decision

- `keygen` writes public keys as SubjectPublicKeyInfo and private keys as PKCS#8 (RFC 9935 for ML-KEM, RFC 9881 for ML-DSA, RFC 9909 for SLH-DSA). The object identifier names the parameter set.
- Key files are PEM by default, with the labels `PUBLIC KEY` and `PRIVATE KEY`. With `-f hex` or `-f base64` they contain the same DER. Ciphertexts, signatures and shared secrets keep their formats and the hex default.
- ML-KEM and ML-DSA private keys contain only the seed, the form both RFCs recommend. All three private key forms can be read.
- `--format` no longer applies to key files. Their encoding is detected, and `--key-format` still forces one.
- `--algo` is optional when the key names its set. A value that contradicts the key is an error.
- Old key files stay readable under the old rules. `sign` and `decaps` print a warning for an old private key. `verify` and `encaps` mention an old public key only with `--verbose`, because the person using it usually cannot replace it.
- Hex or base64 is read as a standard key if it has the structure of one or contains one of the standard object identifiers near its start. A damaged standard key, or a key of an algorithm that Kylix does not know, is therefore an error, even if its length is that of an old key.
- Old private keys get only the old length check, not the consistency checks that the library runs on standard keys. Releases up to 0.5.3 made a small share of ML-DSA keys (1 in 13,600 for ML-DSA-44, 1 in 4,900 for ML-DSA-65 and 1 in 6,800 for ML-DSA-87, estimated from the distribution) that differ from FIPS 204. They sign and verify, but fail those checks.
- The SLH-DSA SHA2 sets stay unsupported. Their keys fail with an error that says so.

## Consequences

- Breaking for scripts that read the hex text of a key file, that expect raw bytes from `keygen -f hex` or `-f base64`, or that use `--format` to choose the encoding of a key file.
- Versions up to 0.5.3 cannot read the new files. The released 0.5.3 Windows binary stopped with a key size error and wrote no output when given such files from OpenSSL.
- A private key stored as a seed is expanded again on every use.
- Size detection and the old PEM labels remain until support for old files ends.
- The check of each new SLH-DSA signature stays, because an identifier can be wrong and a file can be damaged.

## Alternatives Considered

- **Add the parameter set to the old PEM labels**: Rejected. Hex and base64 files would stay unnamed, and no other tool reads the labels.
- **Keep raw keys for `-f hex` and `-f base64`**: Rejected. Those files would keep the original problem.
- **Store the seed and the expanded key, as OpenSSL does by default**: Rejected. The files are much larger, and the two parts can contradict each other.
- **Let `--format` keep covering key files**: Rejected. With PEM keys and hex signatures as the defaults, `sign -f hex` would fail on a key that `keygen` had just written.
