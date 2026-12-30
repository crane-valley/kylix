# 0008 - Count source comments against a recorded budget

- Status: accepted
- Date: 2026-12-30

## Context and Problem Statement

About one line in six of the Rust sources was a comment. Apart from the docs
of the public API, nearly all of them restated names, formulas or parameter
lists. The few that explain why constant-time or wiping code is written in an
unusual way were hard to find among them.

After removing them, how does the repository keep unneeded comments from
coming back, when many parallel branches edit the same crates? Docs of the
public API are wanted and must stay free to grow.

## Decision Drivers

- Whether a comment is needed is a judgement, so a person must see each new
  one in the review.
- Text in string literals must not count as a comment.
- It runs locally with one command and in a CI job that is already required.
- Parallel branches must seldom conflict.

## Considered Options

1. A rule in the contributor guide only.
2. A regular expression over the sources.
3. A lint plugin for the compiler.
4. A small workspace crate with its own scanner and a recorded count per
   file.

## Decision Outcome

Chosen option: 4, `tools/comment-check`.

- `budget.txt` records the comment lines of each file. More lines than
  recorded fail, so an added comment needs a changed number in the diff. Fewer
  lines fail too, because the difference would let a later comment in unseen.
  `--lower` records removals and never raises a number.
- Doc comments and blocks over three lines are counted separately and have no
  entry unless a file still holds them. `doc any` exempts a file whose doc
  comments are program text, such as command-line help.
- Docs of the public API are not counted. That is a doc comment on a plain
  `pub` item or an `impl`, in a `pub enum` or `pub trait`, in the arguments of a
  macro call, or on an exported macro. The module must be one that `lib.rs`
  reaches through `pub mod` or `pub use`, and the `lib.rs` must turn on
  `missing_docs`. `//!` needs a chain of `pub mod`. `#[doc(hidden)]` makes an
  item or a module private.
- Each file name and each count has its own line, so changed counts of
  neighbouring files merge without a conflict.
- The rule itself is in the failure message, where the author of a rejected
  comment reads it.

Option 1 had not stopped the growth. Option 2 misreads raw strings and nested
comments. Option 3 needs a nightly compiler or unstable interfaces, and so does
reading the exact public API from rustdoc.

### Consequences

- The public API is an approximation by the names in the source. Docs pass
  unseen on a `pub` item that its module does not re-export, on the `impl` and
  `pub` methods of a private type, on the items that a macro generates in
  private modules, and in `#[doc = "..."]` attributes. Docs count, although
  rustdoc shows them, on the methods of a trait implementation, on methods of a
  public type in a file that is not public itself, and where `pub mod` or
  `pub use` is not at the top level of the parent file. Such docs need an entry.
- Two branches that each add one comment to the same file record the same
  number. They merge cleanly and the check then fails on `main`.
- The check counts Rust files only. Shell, YAML and TOML files rely on review.
- A comment can be replaced by a worse one without changing the count.

### Confirmation

Unit tests cover literals, nested comments, public items and modules, and the
budget. The scanner found the same comment lines as `rustc_lexer` in 4,000 files
sampled from the crates registry and the standard library. Against the rustdoc
pages of the four algorithm crates before the comments were removed (3,659 doc
lines), it let 83 lines pass that were on no page, and rejected none of the
public API.
