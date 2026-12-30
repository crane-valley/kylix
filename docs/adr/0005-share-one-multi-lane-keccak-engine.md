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
- `Engine<L>` is a token. `Engine::detect` is its only constructor and returns
  one only if the CPU supports that width, so `Engine::permute(&mut State<L>)`
  is a safe function. The `unsafe` code for the permutation stays inside this
  one module.
- The round function is written once, generic over a private trait of lane-wise
  word operations. Each backend supplies the operations and one
  `#[target_feature]` instance.

Backends:

| `L` | Backend | Selected when |
|-----|---------|---------------|
| 8 | AVX-512F | detected, and compiled with Rust 1.89 or newer |
| 4 | AVX-512VL (extended) | detected together with AVX2 and AVX-512F, and compiled with Rust 1.89 or newer |
| 4 | AVX2 | detected |
| 2 | NEON with the SHA-3 extension (extended) | target feature `neon`, and SHA-3 detected |
| 2 | NEON | target feature `neon` |
| 1 | BMI1 and BMI2 | detected |
| - | none | `detect` returns `None`; callers use a one-input sponge |

Detection happens at run time with `std` and at compile time without it.
`Engine::is_extended` tells a caller which of the two backends it got, because
the plain ones do not always pay off.

The 24 rounds run in one of two forms over the same round function. With 16
registers (AVX2, and the general registers for BMI) every round writes its
output to the scratch in `State`. With 32 vector registers (AVX-512 and NEON)
the state stays in locals and the scratch is not used. With the first form
everywhere, CI measured ML-DSA verification 5 to 6% slower on its x86-64 Linux
runner and 11 to 15% slower on macOS arm64, because every round stored all 25
words. The private bodies had been inlined into their callers, where the
compiler kept most of the state in registers.

`Engine::permute_while` takes a closure that reads or absorbs a block and
decides whether to permute again. On x86-64 it is compiled into the loop of the
backend, so the compiler may keep words in registers from one block to the next.
On AArch64 the permutation is a function of its own: with the closure in the
loop, CI measured ML-DSA key generation and verification 3 to 6% slower than
the private body on an Apple M1, and within 2% of it without.
`Engine::permute` is the same loop with one iteration. A closure that writes to
the state has to be inlined on x86-64 unless the function that defines it has
the vector features of the engine. Out of line it is compiled without AVX, and
the 16-byte halves that it stores stall the wider loads of the next permutation.
Such callers mark it `#[inline(always)]`.

On AVX2 and AVX-512 both forms keep one vector-aligned local that they never
read. Without it LLVM gives vector spills 16-byte slots, and on AVX2 one
permutation took 358, 408 or 440 ns depending on where the thread's stack
happened to start. The private bodies avoided this by accident, because they
held arrays of vectors.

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
that no engine takes still run on the sponge in `kylix_core::hash` over the
`keccak` crate, which makes it an independent reference for the engine.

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
inside the permutation are not wiped. With 32 registers this covers the
working copy of the state, of which optimized AVX-512 code spills a few words
per round. Wiping those copies would mean storing them first, which is the
cost that the second form avoids.

### Measurements

Time per operation on an Intel Core i5-13500 (AVX2, `L = 4`), Windows 11,
rustc 1.100.1, LTO. Both versions were linked into one program and timed
alternately (old, new, new, old) after checking that their keys and signatures
were identical. Times are medians. The ratio is the median over all rounds of
new to old, so it can differ slightly from the quotient of the two medians.

One thread, pinned to one P-core:

| Parameter set | Key generation | Signing | Verification |
|---------------|----------------|---------|--------------|
| SHAKE-128f | 1.24 to 0.51 ms (0.41) | 29.6 to 12.1 ms (0.41) | 1.74 to 0.83 ms (0.48) |
| SHAKE-192f | 1.87 to 0.77 ms (0.41) | 53.5 to 22.1 ms (0.41) | 3.05 to 1.41 ms (0.46) |
| SHAKE-256f | 5.66 to 2.21 ms (0.39) | 126 to 50.1 ms (0.36) | 2.93 to 1.25 ms (0.43) |
| SHAKE-128s | 91.9 to 38.6 ms (0.40) | 718 to 339 ms (0.45) | 0.63 to 0.29 ms (0.46) |
| SHAKE-192s | 149 to 59.1 ms (0.33) | 1245 to 623 ms (0.45) | 0.88 to 0.40 ms (0.46) |
| SHAKE-256s | 85.9 to 33.7 ms (0.40) | 1161 to 428 ms (0.38) | 1.37 to 0.60 ms (0.43) |

As a control, the ratio of the two old runs in each round had a median between
0.98 and 1.01 for the f sets. For the s sets it was between 0.91 and 1.13,
because key generation and signing ran only a few rounds.

With `parallel`, FORS signing now has `k / L` tasks instead of `k`, so it can
occupy fewer cores. Signing as a whole still took 0.36 to 0.42 of the old time
for the six sets on this 20-thread CPU, because the hypertree dominates. That
run shared the machine with other work.

The AVX-512 and AArch64 SHA-3 backends were not timed for this change, because
no such CPU was available.

These figures predate the aligned local described above. It cut the time of the
f sets again, to 0.84 to 0.91 of the figures in the table (three processes).

### ML-DSA

ExpandA, ExpandS and ExpandMask run on `L = 8`, 4 or 2. Transposing the output
and rejection sampling stay in `kylix-ml-dsa/src/simd/xof.rs`. The public key,
challenge and mask seed hashes run on `L = 1`, or on four equal lanes with
AVX-512VL, whose 32 registers hold a whole state. This removed two permutation
bodies and one round-constant table.

One `State` serves all batches of an operation and is wiped at its end. Wiping
one per batch made ML-DSA-65 verification slower.

Same machine and method as above, medians of one run. The ratio is the range of
five processes:

| Parameter set | Key generation | Signing | Verification |
|---------------|----------------|---------|--------------|
| ML-DSA-44 | 16.63 to 16.53 us (0.99 to 1.00) | 56.7 to 55.9 us (0.99) | 16.16 to 15.87 us (0.98 to 1.00) |
| ML-DSA-65 | 29.27 to 29.09 us (0.99 to 1.01) | 77.4 to 76.6 us (0.99 to 1.00) | 26.70 to 26.47 us (0.99 to 1.00) |
| ML-DSA-87 | 45.73 to 45.68 us (1.00 to 1.01) | 100.9 to 100.3 us (0.99 to 1.00) | 42.60 to 42.35 us (0.99 to 1.02) |

The control was between 0.996 and 1.002. On `L = 1` the generic round took 0.94
of the time of the in-place body it replaced (medians 184 and 197 ns).

The benchmark job of ADR 0007 measured the other backends. The time changed by
-27 to -14% on Neoverse-N2, -3 to +2% on an Apple M1 and +1 to +3% on an AMD EPYC
9V45 with AVX-512. The unchanged ML-KEM code moved by 0, -1 to +4 and 0 to +4%
in the same runs, so a slowdown of 1 to 2% with AVX-512 can not be excluded.

On AArch64 the SHA-3 instructions are now also used when only run-time
detection finds them. Before, ML-DSA needed them at compile time.

### ML-KEM

Matrix expansion, noise and the batches that mix public and secret hashes run
on `L = 8`, 4 or 2, and single hashes on `L = 1` or on four equal AVX-512VL
lanes. No specialized body had to stay. This removed the last four private
permutation bodies and their round-constant table, so the workspace has one
round function of its own left.

The mixed batches blend, mask and transpose whole vectors. `Sponges` in
`kylix-ml-kem/src/simd/shake.rs` therefore gives a vector view of a `State`. The
view exists only for the three vector types that the backends use, with
compile-time checks of size, alignment and offset. This crate already had
`unsafe` vector code there.

The unwiped residual is of the same kind as before: with 32 registers the
replaced bodies also kept the state in registers, and their optimized AVX-512
and AArch64 SHA-3 loops spilled words without wiping them.

G and J now also use BMI1 and BMI2 on CPUs without AVX-512VL, where they ran on
the scalar sponge before. The hash of the encapsulation key already did.

Same machine and method as above, medians of one run. The ratio is the range of
five processes:

| Parameter set | Key generation | Encapsulation | Decapsulation |
|---------------|----------------|---------------|---------------|
| ML-KEM-512 | 4.44 to 4.25 us (0.95 to 0.96) | 4.77 to 4.67 us (0.98 to 1.01) | 6.04 to 5.96 us (0.98 to 0.99) |
| ML-KEM-768 | 7.58 to 7.23 us (0.95 to 0.96) | 8.08 to 7.70 us (0.95) | 11.23 to 10.98 us (0.98) |
| ML-KEM-1024 | 10.83 to 10.53 us (0.97) | 10.21 to 10.13 us (0.98 to 1.00) | 13.67 to 13.68 us (1.00 to 1.03) |

The control was between 0.996 and 1.005.

The benchmark job changed by -15 to -11% on an AMD EPYC 9V45 with AVX-512, -23 to
-18% on Neoverse-N2 and -6 to +2% on an Apple M1, where runs of the same code
differ by several percent.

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
  and every hash takes the scalar path. The `simd` feature of `kylix-ml-dsa`
  and `kylix-ml-kem` now enables the one of `kylix-core`.
- A unit test compares every backend the CPU offers with the `keccak` crate,
  including the plain one where the extended one would be selected. The ACVP,
  OpenSSL, fixture and hash-suite tests run against whichever width `detect`
  picks, so the 8-lane and 2-lane paths are covered only on hosts that have
  them.
- AArch64 CPUs with NEON but without the SHA-3 extension use the scalar path in
  SLH-DSA. Two-lane Keccak without the extension needs two instructions for
  each rotation, and no such CPU was available to show a gain. ML-DSA uses the
  plain NEON backend there, as it did before.
- `rustversion` becomes an optional dependency of `kylix-core` on x86-64. The
  other two families already used it.
