use crate::lex::{tokens, Kind, Token};
use std::collections::BTreeMap;

const MAX_BLOCK_LINES: usize = 3;

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Found {
    pub doc: Vec<usize>,
    pub comment: Vec<usize>,
    pub long: Vec<usize>,
}

impl Found {
    pub fn by_kind(&self) -> [&[usize]; 3] {
        [&self.doc, &self.comment, &self.long]
    }
}

#[derive(Default)]
struct Source {
    found: Found,
    macro_docs: Vec<usize>,
    item_docs: Vec<usize>,
    module_docs: Vec<usize>,
    public_modules: Vec<String>,
    reexported_modules: Vec<String>,
    wants_docs: bool,
}

type Sources = BTreeMap<String, Source>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Scope {
    PubItems,
    Everything,
    Nothing,
}

#[derive(Clone, Copy, Default)]
struct Item<'a> {
    is_pub: bool,
    is_hidden: bool,
    is_exported: bool,
    keyword: &'a str,
}

#[derive(Clone, Copy)]
struct Group<'a> {
    public: Scope,
    in_macro_body: bool,
    item: Item<'a>,
}

pub fn scan(files: &BTreeMap<String, String>) -> BTreeMap<String, Found> {
    let mut sources: Sources = files
        .iter()
        .map(|(path, text)| (path.clone(), Source::new(text)))
        .collect();
    let allowed: Vec<_> = sources
        .keys()
        .map(|path| {
            [
                wants_docs(&sources, path),
                is_public(&sources, path, true),
                is_public(&sources, path, false),
            ]
        })
        .collect();
    for (source, allowed) in sources.values_mut().zip(allowed) {
        let docs = [
            &mut source.macro_docs,
            &mut source.item_docs,
            &mut source.module_docs,
        ];
        for (docs, allowed) in docs.into_iter().zip(allowed) {
            if !allowed {
                source.found.doc.append(docs);
            }
        }
        source.found.doc.sort_unstable();
    }
    sources
        .into_iter()
        .map(|(path, source)| (path, source.found))
        .collect()
}

fn wants_docs(sources: &Sources, path: &str) -> bool {
    path.rsplit_once("/src/")
        .and_then(|(package, _)| sources.get(&format!("{package}/src/lib.rs")))
        .is_some_and(|root| root.wants_docs)
}

fn is_public(sources: &Sources, path: &str, or_reexported: bool) -> bool {
    if path.ends_with("/src/lib.rs") {
        return wants_docs(sources, path);
    }
    let module = path.trim_end_matches(".rs").trim_end_matches("/mod");
    let Some((dir, name)) = module.rsplit_once('/') else {
        return false;
    };
    [
        format!("{dir}/lib.rs"),
        format!("{dir}/mod.rs"),
        format!("{dir}.rs"),
    ]
    .iter()
    .any(|parent| {
        sources.get(parent).is_some_and(|source| {
            let has = |modules: &[String]| modules.iter().any(|module| module == name);
            has(&source.public_modules) || or_reexported && has(&source.reexported_modules)
        }) && is_public(sources, parent, or_reexported)
    })
}

impl Source {
    fn new(text: &str) -> Self {
        let tokens = tokens(text);
        let mut source = Self::default();
        source.find_comments(&tokens);
        source.find_docs(&tokens);
        source
    }

    fn find_comments(&mut self, tokens: &[Token]) {
        let mut block: Option<(usize, usize)> = None;
        let mut after_code = false;
        for token in tokens {
            match token.kind {
                Kind::Comment => {
                    self.found.comment.extend(token.first..=token.last);
                    let first = match block {
                        Some((first, last)) if !after_code && token.first <= last + 1 => first,
                        _ => token.first,
                    };
                    let long = &mut self.found.long;
                    if token.last - first >= MAX_BLOCK_LINES && long.last() != Some(&first) {
                        long.push(first);
                    }
                    block = Some((first, token.last));
                    after_code = false;
                }
                Kind::OuterDoc | Kind::InnerDoc => block = None,
                Kind::Word | Kind::Mark | Kind::Literal => after_code = true,
            }
        }
    }

    fn find_docs(&mut self, tokens: &[Token]) {
        let mut outer = Vec::new();
        let mut group = Group {
            public: Scope::PubItems,
            in_macro_body: false,
            item: Item::default(),
        };
        let mut at = 0;
        while let Some(token) = tokens.get(at) {
            let after = &tokens[at + 1..];
            let lines = token.first..=token.last;
            match (token.kind, token.text) {
                (Kind::OuterDoc, _) => {
                    let docs = match group.next_public_item(after) {
                        None => &mut self.found.doc,
                        Some(item) if item.is_exported || group.in_macro_body => {
                            &mut self.macro_docs
                        }
                        Some(_) => &mut self.item_docs,
                    };
                    docs.extend(lines);
                }
                (Kind::InnerDoc, _) if group.public == Scope::Nothing => {
                    self.found.doc.extend(lines);
                }
                (Kind::InnerDoc, _) => self.module_docs.extend(lines),
                (Kind::Mark, "#") => {
                    let attribute = attribute(after);
                    if !is_inner(attribute) {
                        group.item.apply(attribute);
                    } else if outer.is_empty() {
                        self.wants_docs |=
                            has_word(attribute, "missing_docs") && !has_word(attribute, "allow");
                    }
                    at += attribute.len();
                }
                (Kind::Mark, "(" | "[" | "{") => {
                    outer.push(group);
                    group = group.nested(&tokens[..at]);
                }
                (Kind::Mark, mark @ (")" | "]" | "}")) => {
                    group = outer.pop().unwrap_or(group);
                    if mark == "}" {
                        group.item = Item::default();
                    }
                }
                (Kind::Mark, ";") => group.item = Item::default(),
                (Kind::Mark, ",") if group.item.keyword.is_empty() => group.item = Item::default(),
                (Kind::Word, word) => {
                    group.item.read(word, after);
                    if outer.is_empty() && group.item.is_pub && !group.item.is_hidden {
                        self.read_module(word, after);
                    }
                }
                _ => {}
            }
            at += 1;
        }
    }

    fn read_module(&mut self, word: &str, after: &[Token]) {
        match (word, after) {
            ("mod", [name, end, ..]) if end.is(Kind::Mark, ";") => {
                self.public_modules.push(name.text.to_owned());
            }
            ("use", _) => {
                let path = after.iter().take_while(|token| !token.is(Kind::Mark, ";"));
                let names = path.filter(|token| token.kind == Kind::Word);
                self.reexported_modules
                    .extend(names.map(|token| token.text.to_owned()));
            }
            _ => {}
        }
    }
}

impl<'a> Item<'a> {
    fn read(&mut self, word: &'a str, after: &[Token]) {
        match word {
            "pub" => self.is_pub = !after.first().is_some_and(|t| t.is(Kind::Mark, "(")),
            "enum" | "fn" | "impl" | "macro_rules" | "mod" | "struct" | "trait" | "union"
                if self.keyword.is_empty() =>
            {
                self.keyword = word;
            }
            _ => {}
        }
    }

    fn apply(&mut self, attribute: &[Token]) {
        self.is_hidden |= has_word(attribute, "doc") && has_word(attribute, "hidden");
        self.is_exported |= has_word(attribute, "macro_export");
    }
}

impl<'a> Group<'a> {
    fn nested(self, before: &[Token]) -> Self {
        let is_macro_call = matches!(before, [.., name, bang]
            if name.kind == Kind::Word && bang.is(Kind::Mark, "!"));
        let public = match (self.public, self.item.keyword) {
            (Scope::Nothing, _) | (_, "fn") => Scope::Nothing,
            _ if self.item.is_hidden => Scope::Nothing,
            _ if is_macro_call => Scope::Everything,
            (_, "impl" | "macro_rules") => Scope::PubItems,
            (scope, "") => scope,
            _ if !self.item.is_pub => Scope::Nothing,
            (_, "enum" | "trait") => Scope::Everything,
            _ => Scope::PubItems,
        };
        Self {
            public,
            in_macro_body: self.in_macro_body || self.item.keyword == "macro_rules",
            item: Item::default(),
        }
    }

    fn next_public_item(&self, mut after: &[Token<'a>]) -> Option<Item<'a>> {
        let mut item = self.item;
        while let [token, rest @ ..] = after {
            after = match (token.kind, token.text) {
                (Kind::Comment | Kind::OuterDoc | Kind::InnerDoc, _) => rest,
                (Kind::Mark, "#") => {
                    let attribute = attribute(rest);
                    item.apply(attribute);
                    &rest[attribute.len()..]
                }
                (_, word) => {
                    item.read(word, rest);
                    let is_public = match (self.public, word) {
                        (Scope::Nothing, _) => false,
                        (_, "pub") => item.is_pub,
                        (_, "macro_rules") => item.is_exported,
                        (_, "impl") => true,
                        (scope, _) => scope == Scope::Everything,
                    };
                    return (is_public && !item.is_hidden).then_some(item);
                }
            };
        }
        None
    }
}

fn attribute<'a, 'b>(after_hash: &'a [Token<'b>]) -> &'a [Token<'b>] {
    let mut depth = 0;
    for (at, token) in after_hash.iter().enumerate() {
        match token.text {
            "!" if at == 0 => continue,
            "[" => depth += 1,
            "]" => depth -= 1,
            _ => {}
        }
        if depth == 0 {
            return if token.text == "]" {
                &after_hash[..=at]
            } else {
                &[]
            };
        }
    }
    &[]
}

fn is_inner(attribute: &[Token]) -> bool {
    attribute.first().is_some_and(|t| t.is(Kind::Mark, "!"))
}

fn has_word(tokens: &[Token], word: &str) -> bool {
    tokens.iter().any(|t| t.is(Kind::Word, word))
}
