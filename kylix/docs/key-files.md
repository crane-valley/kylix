# Key files

`kylix_pqc::keys` reads and writes SubjectPublicKeyInfo and PKCS#8, as DER or
PEM. The formats are those of RFC 9935 (ML-KEM), RFC 9881 (ML-DSA) and RFC 9909
(SLH-DSA). Enable the `keys` feature to use it. It needs an allocator.

```rust
use kylix_pqc::keys::{Algorithm, Error, Family, PrivateKey, PublicKey};
use kylix_pqc::ml_dsa::{ml_dsa_65, MlDsa65, Signer};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let key = PrivateKey::generate(Algorithm::MlDsa65, &mut rand::rng())?;
    let private_pem = key.to_pem();
    let public_pem = key.public_key().to_pem();

    let key = PrivateKey::decode(private_pem.as_bytes())?;
    assert_eq!(key.algorithm(), Algorithm::MlDsa65);
    assert_eq!(key.algorithm().family(), Family::MlDsa);

    let signing_key = ml_dsa_65::SigningKey::try_from(&key)?;
    let signature = MlDsa65::sign(&signing_key, b"message")?;
    let public_key = PublicKey::decode(public_pem.as_bytes())?;
    let public_key = ml_dsa_65::VerificationKey::try_from(&public_key)?;
    MlDsa65::verify(&public_key, b"message", &signature)?;

    assert_eq!(
        PublicKey::decode(private_pem.as_bytes()),
        Err(Error::UnexpectedPemLabel)
    );
    Ok(())
}
```

## Reading and creating keys

`PrivateKey` and `PublicKey` hold a key of any parameter set. Both have:

- `decode`: reads PEM if the input starts with a PEM header, and DER otherwise.
  The object identifier gives the parameter set.
- `from_der`, `from_pem`: read one of the two.
- `from_bytes`: reads the raw FIPS encoding of a parameter set that you name.
  Private keys are in expanded form and have no seed.
- `algorithm`, `as_bytes` (raw FIPS encoding), `to_der`, `to_pem`.

`PrivateKey` also has:

- `generate`: makes a new key and keeps the seed of an ML-KEM or ML-DSA key.
- `from_seed`: expands an ML-KEM seed (`d || z`, 64 bytes) or an ML-DSA seed (32
  bytes), and keeps it.
- `seed`, `public_key`.

`TryFrom` converts to and from the typed keys, such as `ml_dsa_65::SigningKey`.
A typed key does not hold the seed, so converting through one drops it.

`Algorithm` lists all 18 parameter sets, whichever features are enabled.

## What is written

PKCS#8 v1 (encoded as 0), without a public key. An ML-KEM or ML-DSA key that has
a seed is written as the seed alone, which both RFCs recommend. A key without one
is written in expanded form, because a seed cannot be recovered.

## What is read

Private keys may hold the seed, the expanded key, or both, and the public key as
in PKCS#8 v2. PKCS#8 attributes are checked for their outer structure and then
dropped. Anything else that is not canonical DER or a single PEM block is an
error, including text before or after the block.

These checks run on every key:

- A seed must expand to the private key stored next to it.
- A stored public key must belong to the private key.
- An ML-KEM public key must pass the modulus check, and an expanded ML-KEM private
  key also the hash check (FIPS 203 sections 7.2 and 7.3).
- The secret vectors, `t0` and `tr` of an expanded ML-DSA key must be consistent.

These cannot be detected:

- Damage to the secret vector or `z` of an ML-KEM key, or to `K` of an ML-DSA key,
  when the file holds no seed.
- An SLH-DSA key whose root does not belong to its seeds, since recomputing the
  root costs as much as generating the key. An object identifier replaced by that
  of another SLH-DSA set with the same key size is such a case. Verifying a new
  signature with the stored public key detects both.

## Errors

No error carries bytes of the input.

| Error | Meaning |
|-------|---------|
| `InvalidPem` | The PEM armor or its base64 text is malformed or not canonical |
| `UnexpectedPemLabel` | The PEM label is not the one for this kind of key |
| `Truncated` | The input ends before the outer DER structure does |
| `MalformedDer` | Not DER, or not the expected structure |
| `NonCanonicalDer` | A DER length is indefinite or not in its shortest form |
| `TrailingData` | Bytes follow a complete DER structure |
| `UnknownAlgorithm` | The object identifier names no parameter set known to Kylix |
| `UnexpectedParameters` | The algorithm identifier carries parameters |
| `UnsupportedAlgorithm` | The cargo feature of this parameter set is not enabled |
| `InvalidKeyLength` | The key or seed length does not fit the parameter set |
| `InvalidKey` | The key has the right length but fails a check |
| `SeedMismatch` | The seed does not expand to the private key next to it |
| `PublicKeyMismatch` | The stored public key does not belong to the private key |
| `NoSeedForm` | SLH-DSA keys have no seed form |
| `WrongAlgorithm` | A typed key of another parameter set was asked for |

## Secrets

`PrivateKey` and its encodings are wiped on drop. The caller owns, and should
wipe, the buffer that a private key is decoded from.

[ADR 0006](https://github.com/crane-valley/kylix/blob/main/docs/adr/0006-in-house-key-file-encoding-in-the-facade.md)
gives the reasons for these choices.
