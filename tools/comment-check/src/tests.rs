use crate::budget::{Budget, Problems};
use crate::scan::Found;
use std::collections::BTreeMap;

fn scan_files(files: &[(&str, &str)]) -> BTreeMap<String, Found> {
    let files = files
        .iter()
        .map(|(path, text)| ((*path).to_owned(), (*text).to_owned()))
        .collect();
    crate::scan::scan(&files)
}

fn scan(source: &str) -> Found {
    scan_files(&[("a.rs", source)]).remove("a.rs").unwrap()
}

fn rejected_docs(source: &str) -> Vec<usize> {
    let source = format!("#![warn(missing_docs)] {source}");
    let mut files = scan_files(&[("a/src/lib.rs", &source)]);
    files.remove("a/src/lib.rs").unwrap().doc
}

fn found(doc: &[usize], comment: &[usize], long: &[usize]) -> Found {
    Found {
        doc: doc.into(),
        comment: comment.into(),
        long: long.into(),
    }
}

fn problems(budget: &str, source: &str) -> Problems {
    let files = BTreeMap::from([("a.rs".to_owned(), scan(source))]);
    Budget::parse(budget).unwrap().problems(&files)
}

#[test]
fn comment_like_text_in_literals_is_code() {
    for source in [
        r#"let a = "// x /* y */ /// z";"#,
        r#"let a = "\"// x";"#,
        r#"let a = "\\"; let b = "// x";"#,
        "let a = \"first\n// second\n/// third\";",
        r##"let a = r"\"; let b = r#"" // x"#;"##,
        r##"let a = br#"/* " "#; let b = cr"// x"; let c = c"// x"; let d = b"// x";"##,
        r#"let a = ['"', '\'', '\\', '/']; let b = "// x";"#,
        r#"let a = b'"'; let b = "// x"; let c = '\u{22}'; let d = "// x";"#,
        r#"fn a<'a>(b: &'a str, c: &'static str) -> &'a str { "// x" }"#,
        r#"let r#type = 1; let br = "// x";"#,
        "let a = b / c; let d = &*e; let f = g / *h;",
    ] {
        assert_eq!(scan(source), Found::default(), "{source}");
    }
}

#[test]
fn comments_are_found_after_literals() {
    for source in [
        r#"let a = "x"; // y"#,
        r#"let a = "\\"; // y"#,
        r##"let a = r#"" "#; // y"##,
        r"let a = '\''; // y",
        "let a = '\"'; // y",
        "fn a<'a>(b: &'a str) {} // y",
        "let a = /* y */ 1;",
        "/* /* x */ y */ let a = 1;",
        "//// y",
        "/*** y ***/",
        "/**/",
    ] {
        assert_eq!(scan(source), found(&[], &[1], &[]), "{source}");
    }
    assert_eq!(scan("a(/* x */ 1, /* y */ 2);").comment, [1, 1]);
}

#[test]
fn docs_are_rejected_outside_library_crates() {
    for source in ["/// x\npub fn a() {}", "//! x", "/** x */", "/*! x */"] {
        assert_eq!(scan(source), found(&[1], &[], &[]), "{source}");
    }
    assert_eq!(scan("/** x\n y */\nfn a() {}"), found(&[1, 2], &[], &[]));
    let files = scan_files(&[
        (
            "a/src/lib.rs",
            "//! 1\n/// 2\n#[warn(missing_docs)]\npub fn a() {}",
        ),
        ("b/src/lib.rs", "#![warn(missing_docs)]"),
        ("c/src/lib.rs", "//! 1\n#![allow(missing_docs)]"),
        ("b/src/main.rs", "//! 1"),
        ("b/tests/b.rs", "//! 1\n/// 2\npub fn b() {}"),
    ]);
    let docs: Vec<_> = files.values().map(|found| found.doc.as_slice()).collect();
    assert_eq!(docs, [&[1, 2][..], &[], &[1], &[1, 2], &[1]]);
}

#[test]
fn docs_of_public_items_are_allowed() {
    for source in [
        "//! x",
        "/// x\npub fn a() {}",
        "/// x\n/// y\n// z\n#[cfg(a)]\n#[b([c])]\npub fn a() {}",
        "pub struct A {\n/// x\npub a: u8 }",
        "pub enum A {\n/// x\nB {\n/// y\nb: u8 },\n/// z\nC(u8) }",
        "pub trait A: B {\n/// x\nfn a();\n/// y\nconst C: u8; }",
        "impl A {\n/// x\npub const fn a() {} }",
        "/// x\nimpl A for B {}",
        "#[macro_export]\nmacro_rules! a { () => {} }\n/// x\n#[macro_export]\nmacro_rules! b { () => {} }",
        "#[macro_export]\n/// x\nmacro_rules! a { () => {} }",
        "pub trait A<const B: usize, const C: usize> where D: E, F: G {\n/// x\nfn a(); }",
        "pub trait A { fn a() { b(); }\n/// x\nfn c(); }",
        "pub enum A { #[doc(hidden)] B,\n/// x\nC }",
        "pub mod a {\n//! x\n/// y\npub fn b() {} }",
        "a! { b,\n/// x\nB, doc: {\n/// y\n} }",
        "macro_rules! a { () => {\n/// x\npub struct A; } }",
    ] {
        assert_eq!(rejected_docs(source), [0; 0], "{source}");
    }
}

#[test]
fn docs_of_other_items_are_rejected() {
    for source in [
        "\n/// x\nfn a() {}",
        "\n/// x\npub(crate) fn a() {}",
        "\n/// x\n#[doc(hidden)]\npub fn a() {}",
        "\n/// x\nmacro_rules! a { () => {} }",
        "enum A {\n/// x\nB }",
        "pub(crate) enum A {\n/// x\nB }",
        "pub struct A {\n/// x\na: u8 }",
        "pub fn a() {\n/// x\nstruct B; }",
        "pub enum A { B }\n/// x\nfn a() {}",
        "pub enum A { B } mod c {\n/// x\nfn a() {} }",
        "impl A for B {\n/// x\nfn a() {} }",
        "mod a {\n//! x\n}",
        "a! { b }\n/// x\nfn a() {}",
        "a! {\n/// x\npub(crate) fn a() {} }",
        "macro_rules! a { () => {\n/// x\nstruct A; } }",
        "pub trait A {\n/// x\n#[doc(hidden)]\nfn a(); }",
        "#[doc(hidden)]\n/// x\npub fn a() {}",
        "#[doc(hidden)] pub enum A {\n/// x\nB }",
        "#[doc(hidden)] pub mod a {\n/// x\npub fn b() {} }",
        "mod a {\n/// x\npub fn b() {} }",
        "struct A {\n/// x\npub a: u8 }",
        "pub trait A { fn a() {\n/// x\nlet b = 1; } }",
    ] {
        assert_eq!(rejected_docs(source), [2], "{source}");
    }
}

#[test]
fn docs_need_a_module_that_users_reach() {
    let text = "//! 1\n/// 2\npub struct A;\n/// 4\n#[macro_export]\nmacro_rules! a { () => {\n/// 7\npub struct B; } }";
    let nested = format!("{text} pub mod n;");
    let files = scan_files(&[
        (
            "a/src/lib.rs",
            "#![warn(missing_docs)] pub mod b; mod c; mod d; mod g; pub use self::{d::A, g::A}; pub(crate) use c::A;
             #[doc(hidden)] pub mod e; #[doc(hidden)] pub use c::A; pub mod f; mod h { pub use c::A; pub mod c; }",
        ),
        ("a/src/b.rs", &nested),
        ("a/src/b/n.rs", text),
        ("a/src/c.rs", &nested),
        ("a/src/c/n.rs", text),
        ("a/src/d.rs", text),
        ("a/src/e.rs", text),
        ("a/src/f/mod.rs", &nested),
        ("a/src/f/n.rs", text),
        ("a/src/g.rs", text),
    ]);
    let rejected: Vec<_> = files
        .iter()
        .map(|(path, found)| (&path["a/src/".len()..], found.doc.as_slice()))
        .collect();
    assert_eq!(
        rejected,
        [
            ("b.rs", &[][..]),
            ("b/n.rs", &[]),
            ("c.rs", &[1, 2]),
            ("c/n.rs", &[1, 2]),
            ("d.rs", &[1]),
            ("e.rs", &[1, 2]),
            ("f/mod.rs", &[]),
            ("f/n.rs", &[]),
            ("g.rs", &[1]),
            ("lib.rs", &[]),
        ]
    );
}

#[test]
fn blocks_over_three_lines_are_long() {
    let three = "// 1\n// 2\n// 3\n";
    assert_eq!(scan(three), found(&[], &[1, 2, 3], &[]));
    assert_eq!(
        scan(&format!("{three}// 4\n// 5\n")),
        found(&[], &[1, 2, 3, 4, 5], &[1])
    );
    assert_eq!(scan("/*\n1\n2\n*/").long, [1]);
    assert_eq!(scan(&format!("a(); // 0\n    {three}")).long, [1]);
    assert_eq!(scan("/* 1\n2 */ // 2\n// 3\n// 4").long, [1]);
    assert_eq!(scan(&format!("{three}\n{three}")).long, [0; 0]);
    assert_eq!(scan(&format!("{three}a(); // 4")).long, [0; 0]);
    assert_eq!(scan(&"a(); // 1\n".repeat(5)).long, [0; 0]);
    assert_eq!(scan("/* 1\n2\n3 */ a(); /* 3\n4 */").long, [0; 0]);
}

#[test]
fn additions_exceed_the_budget() {
    let budget = "a.rs\n  comment 3\n";
    let recorded = "// 1\n// 2\n// 3\nfn a() {}\n";
    assert_eq!(problems(budget, recorded), Problems::default());
    for (added, message) in [
        ("// 4\n", "4 comment lines, 3 recorded: [1, 2, 3, 5]"),
        ("/// 4\n", "1 doc comment lines, 0 recorded: [5]"),
    ] {
        let problems = problems(budget, &format!("{recorded}{added}"));
        assert_eq!(problems.over, [format!("a.rs: {message}")]);
        assert_eq!(problems.stale, [""; 0]);
    }
    let long = problems("a.rs\n  comment 4\n", "// 1\n// 2\n// 3\n// 4\n");
    assert_eq!(
        long.over,
        ["a.rs: 1 comment blocks over three lines, 0 recorded: [1]"]
    );
    assert_eq!(problems("", "// 1").over.len(), 1);
}

#[test]
fn allowed_doc_comments_may_change_freely() {
    let budget = "a.rs\n  doc any\n";
    assert_eq!(problems(budget, "/// 1"), Problems::default());
    assert_eq!(problems(budget, "/// 1\n/// 2"), Problems::default());
    assert_eq!(problems(budget, "/// 1\n// 2").over.len(), 1);
    assert_eq!(problems(budget, "").stale, ["a.rs"]);
}

#[test]
fn removals_must_be_recorded() {
    let text = "# header\na.rs\n  doc 2\n  comment 5\n  long 1\nb.rs\n  comment 1\n";
    let files = BTreeMap::from([
        ("a.rs".to_owned(), scan("/// 1\n// 2\n// 3")),
        ("c.rs".to_owned(), scan("// 1")),
    ]);
    let mut budget = Budget::parse(text).unwrap();
    assert_eq!(budget.render(), text);
    assert_eq!(budget.problems(&files).stale, ["a.rs", "b.rs"]);
    budget.lower(&files);
    assert_eq!(budget.render(), "# header\na.rs\n  doc 1\n  comment 2\n");
    let problems = budget.problems(&files);
    assert_eq!(problems.stale, [""; 0]);
    assert_eq!(problems.over, ["c.rs: 1 comment lines, 0 recorded: [1]"]);
}

#[test]
fn malformed_budgets_are_rejected() {
    for budget in [
        "  comment 1\n",
        "a.rs\n  comment\n",
        "a.rs\n  comment -1\n",
        "a.rs\n  comment any\n",
        "a.rs\n  comment 1\n  comment 2\n",
        "a.rs\n  other 1\n",
        "a.rs\n  comment 1\na.rs\n  comment 1\n",
    ] {
        assert!(Budget::parse(budget).is_err(), "{budget}");
    }
}
