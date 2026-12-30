# 0005 - Share one multi-lane Keccak engine

- Status: accepted
- Date: 2026-12-30

## Context and Problem Statement

ML-KEM, ML-DSA and SLH-DSA-SHAKE spend much of their time in Keccak-f[1600],
and most of that work is independent hashes of equal length that can run in
the lanes of one vector register.

ML-KEM and ML-DSA already do this, but each with its own code. The workspace
holds six hand-written permutation bodies and two round-constant tables: in
`kylix-ml-kem/src/simd/`, `shake.rs`, `shake/rows.rs`, `shake/wide.rs` and
`shake/single.rs`; in `kylix-ml-dsa/src/simd/`, `xof.rs` and `single.rs`.
SLH-DSA had no vector path at all and hashed one input at a time, although it
is the family that hashes the most.

Adding a seventh private body for SLH-DSA would have been the smallest change.
How should the workspace provide multi-lane Keccak to all three families?

## Decision Drivers

- One place to review and test the permutation and its `unsafe` code.
- No family gets slower. A migration that costs speed is not worth making for
  fewer lines.
- State that absorbed secrets is wiped at least as thoroughly as ADR 0001 and
  ADR 0002 require.
- Only public values may steer batching.
- MSRV 1.85, `no_std`, and a scalar path that stays independent of the engine.

## Considered Options

1. Keep private backends and add another one to `kylix-slh-dsa`.
2. A shared multi-lane sponge in `kylix-core`: absorb, pad, permute, squeeze.
3. A shared state and permutation in `kylix-core`. Each crate packs its own
   input and reads its own output.
4. Use a third-party multi-lane Keccak.

## Decision Outcome

Chosen option: 3, the module `kylix_core::lanes`.

- `State<L>` holds `L` states word by word, together with the scratch the
  rounds use, and wipes both on drop.
- `Engine<L>` is a zero-size token. `Engine::detect` is its only constructor
  and returns one only if the CPU supports that width, so
  `Engine::permute(&mut State<L>)` is a safe function. All `unsafe` code stays
  inside this one module.
- The round function is written once, generic over a private trait of lane-wise
  word operations. Each backend supplies the operations and one
  `#[target_feature]` instance.

Backends:

| `L` | Backend | Selected when |
|-----|---------|---------------|
| 8 | AVX-512F | detected, and compiled with Rust 1.89 or newer |
| 4 | AVX2 | detected |
| 2 | NEON with the SHA-3 extension | detected |
| - | none | `detect` returns `None`; callers use `kylix_core::hash` |

Detection happens at run time with `std` and at compile time without it.

A shared sponge (option 2) does not fit ML-KEM, which mixes hashes with
different rates, padding and output lengths in one batch
(`kylix-ml-kem/src/simd/shake/mixed.rs`). The permutation is what the families
have in common.

### What this supersedes in ADR 0001

ADR 0001 listed "no new `unsafe` code" and "keep the amount of hand-written
cryptographic code small" as drivers, and left the permutation upstream. For
multi-lane hashing this decision replaces both:

- `kylix-core` now contains `unsafe` code, limited to `lanes.rs`. The rest of
  the crate still denies it.
- `kylix-core` now contains a hand-written permutation. One shared body is the
  way to keep that code small, since the vector bodies already existed several
  times over.

Everything else in ADR 0001 and ADR 0002 stands. In particular, single hashes
still run on the sponge in `kylix_core::hash` over the `keccak` crate, which
makes it an independent reference for the engine.

### SLH-DSA

`kylix-slh-dsa/src/lanes.rs` batches F, H and PRF for the six SHAKE parameter
sets and contains no `unsafe` code. The SHA2 sets are unchanged.

- WOTS+ chains have different lengths. A lane that finishes its chain takes the
  next one, so lanes stay busy until the last few chains.
- FORS trees all have the same height, so `L` trees are computed in lockstep.
  With `parallel`, each Rayon worker takes a group of `L` trees.
- The scalar code remains for CPUs without a backend, for the SHA2 sets and for
  custom `HashSuite` implementations. A suite opts in through a hidden provided
  method that code outside the crate cannot override.

Batching branches on two kinds of values, and both are public. FORS leaf
numbers come from H_msg over the published randomizer, the public key and the
message. WOTS+ step counts are the digits of a FORS public key or an XMSS root,
and a verifier recomputes both from the signature. The scalar code already
looped on the same values. Key generation uses the same step count for every
chain.

Chain values and FORS secrets stay in `State` between hash calls. PRF outputs
wait for a free lane in a second `State`, so no secret that a signature does
not publish passes through a buffer without wiping.

The residual named in ADR 0001 also applies here: registers and stack spills
inside the permutation are not wiped.

### Measurements

Time per operation on an Intel Core i5-13500 (AVX2, `L = 4`), Windows 11,
rustc 1.100.1, LTO, no `parallel`. Both versions were linked into one program
pinned to one P-core and timed alternately (old, new, new, old). The ratio is
the median over all rounds of new to old. The control is the median ratio of
the two old runs in each round. The machine was running other work, so the
absolute times are higher than on an idle one.

| Parameter set | Operation | Before | After | Ratio | Control |
|---------------|-----------|-------:|------:|------:|--------:|
| SHAKE-128f | keygen | 2.96 ms | 1.08 ms | 0.37 | 1.04 |
| SHAKE-128f | sign | 88.5 ms | 29.4 ms | 0.34 | 0.98 |
| SHAKE-128f | verify | 4.11 ms | 1.59 ms | 0.39 | 0.99 |
| SHAKE-192f | keygen | 4.22 ms | 1.56 ms | 0.35 | 0.94 |
| SHAKE-192f | sign | 158.5 ms | 53.5 ms | 0.36 | 1.04 |
| SHAKE-192f | verify | 6.25 ms | 2.33 ms | 0.39 | 1.00 |
| SHAKE-256f | keygen | 12.0 ms | 4.09 ms | 0.35 | 1.04 |
| SHAKE-256f | sign | 138.7 ms | 67.3 ms | 0.45 | 1.00 |
| SHAKE-256f | verify | 3.39 ms | 1.77 ms | 0.51 | 1.00 |

The AVX-512 and NEON backends were not timed, because no such CPU was
available.

### ML-DSA and ML-KEM

Both families move to the engine in follow-up changes, ML-DSA first. Each
change measures the family before and after. A specialized body that is faster
than the shared one stays, and this record then names it with the numbers.

### Option 1: another private backend

- Good: smallest change, no risk for the other two families.
- Bad: a seventh body to review, and another `unsafe` region in a crate that
  had none.

### Option 2: shared sponge

- Good: callers would not handle padding.
- Bad: does not cover the mixed batches of ML-KEM, and refilling one lane while
  the others continue does not fit an absorb-then-squeeze interface.

### Option 4: third-party implementation

- Good: no permutation of our own.
- Bad: a new dependency would have to meet the wiping, `no_std` and MSRV
  requirements above. No candidate was evaluated in depth, because the vector
  code already existed in this workspace.

## Consequences

- `kylix-slh-dsa` gains a default `simd` feature, and the `simd` feature of
  `kylix-pqc` now forwards to it. Without the feature no backend is compiled
  and every hash takes the scalar path.
- A unit test compares every width the CPU offers with the `keccak` crate. The
  ACVP, OpenSSL, fixture and hash-suite tests run against whichever width
  `detect` picks, so the 8-lane and 2-lane paths are covered only on hosts that
  have them.
- AArch64 CPUs with NEON but without the SHA-3 extension use the scalar path in
  SLH-DSA. Two-lane Keccak without the extension needs several instructions for
  each rotation, and no such CPU was available to show a gain.
- `rustversion` becomes an optional dependency of `kylix-core` on x86-64. The
  other two families already used it.
