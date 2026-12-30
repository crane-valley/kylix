mod budget;
mod lex;
mod scan;
#[cfg(test)]
mod tests;

use budget::Budget;
use std::collections::BTreeMap;
use std::path::Path;
use std::process::{Command, ExitCode};

const BUDGET: &str = "tools/comment-check/budget.txt";

const RULE: &str = "\
Keep a comment only where the code deviates from the obvious implementation and a
reader could not tell why without it, in at most three `//` lines. Delete any other
comment. If this one is needed, raise its number in tools/comment-check/budget.txt by
hand, so that the review sees it. `///` and `//!` are for the public API of a library
crate only, that is a crate whose lib.rs turns on `missing_docs`. A file whose docs are
program text, such as command-line help, gets the entry `doc any`.";

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let result = match args.as_slice() {
        [] => run(false),
        [arg] if arg == "--lower" => run(true),
        _ => Err("usage: comment-check [--lower]".into()),
    };
    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

fn run(lower: bool) -> Result<bool, String> {
    let root = git(&["rev-parse", "--show-toplevel"])?;
    let root = root.trim_end();
    let list = git(&[
        "-C",
        root,
        "ls-files",
        "-z",
        "--cached",
        "--others",
        "--exclude-standard",
        "*.rs",
    ])?;
    let root = Path::new(root);
    let mut files = BTreeMap::new();
    for path in list.split_terminator('\0') {
        let full = root.join(path);
        if full.exists() {
            let source = std::fs::read_to_string(full).map_err(|e| format!("{path}: {e}"))?;
            files.insert(path.to_owned(), source);
        }
    }
    let files = scan::scan(&files);

    let budget_path = root.join(BUDGET);
    let text = std::fs::read_to_string(&budget_path).map_err(|e| format!("{BUDGET}: {e}"))?;
    let mut budget = Budget::parse(&text).map_err(|e| format!("{BUDGET}: {e}"))?;
    if lower {
        budget.lower(&files);
        std::fs::write(&budget_path, budget.render()).map_err(|e| format!("{BUDGET}: {e}"))?;
    }

    let problems = budget.problems(&files);
    for line in &problems.over {
        eprintln!("{line}");
    }
    if !problems.over.is_empty() {
        eprintln!("\n{RULE}");
    }
    if !problems.stale.is_empty() {
        eprintln!(
            "\nFewer comments than recorded in {}.\nRun `cargo run -p comment-check -- --lower` and commit {BUDGET}.",
            problems.stale.join(", ")
        );
    }
    Ok(problems.over.is_empty() && problems.stale.is_empty())
}

fn git(args: &[&str]) -> Result<String, String> {
    let output = Command::new("git")
        .args(args)
        .output()
        .map_err(|e| format!("git: {e}"))?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).into_owned());
    }
    String::from_utf8(output.stdout).map_err(|e| format!("git: {e}"))
}
