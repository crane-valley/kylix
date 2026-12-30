#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Comment,
    OuterDoc,
    InnerDoc,
    Word,
    Mark,
    Literal,
}

pub struct Token<'a> {
    pub kind: Kind,
    pub text: &'a str,
    pub first: usize,
    pub last: usize,
}

impl Token<'_> {
    pub fn is(&self, kind: Kind, text: &str) -> bool {
        self.kind == kind && self.text == text
    }
}

pub fn tokens(mut src: &str) -> Vec<Token<'_>> {
    let mut found = Vec::new();
    let mut line = 1;
    while let Some(c) = src.chars().next() {
        let (kind, len) = next(src, c);
        let (text, rest) = src.split_at(len);
        let first = line;
        line += text.matches('\n').count();
        if let Some(kind) = kind {
            found.push(Token {
                kind,
                text,
                first,
                last: line,
            });
        }
        src = rest;
    }
    found
}

fn next(src: &str, c: char) -> (Option<Kind>, usize) {
    if src.starts_with("//") {
        let text = src.lines().next().unwrap_or_default();
        let kind = if text.starts_with("//!") {
            Kind::InnerDoc
        } else if text.starts_with("///") && !text.starts_with("////") {
            Kind::OuterDoc
        } else {
            Kind::Comment
        };
        (Some(kind), text.len())
    } else if src.starts_with("/*") {
        let len = block_comment_len(src);
        let text = &src[..len];
        let kind = if text.starts_with("/*!") {
            Kind::InnerDoc
        } else if text.starts_with("/**") && !text.starts_with("/***") && text != "/**/" {
            Kind::OuterDoc
        } else {
            Kind::Comment
        };
        (Some(kind), len)
    } else if c.is_whitespace() {
        (None, c.len_utf8())
    } else if is_word(c) {
        let end = src.find(|c| !is_word(c)).unwrap_or(src.len());
        let (word, after) = src.split_at(end);
        let raw = matches!(word, "r" | "br" | "cr").then(|| raw_string_len(after));
        match raw.flatten() {
            Some(len) => (Some(Kind::Literal), end + len),
            None => (Some(Kind::Word), end),
        }
    } else if let Some(len) = literal_len(src) {
        (Some(Kind::Literal), len)
    } else {
        (Some(Kind::Mark), c.len_utf8())
    }
}

fn is_word(c: char) -> bool {
    c == '_' || c.is_alphanumeric()
}

fn block_comment_len(src: &str) -> usize {
    let mut depth = 0;
    let mut at = 0;
    while at < src.len() {
        let rest = &src.as_bytes()[at..];
        if rest.starts_with(b"/*") {
            depth += 1;
            at += 2;
        } else if rest.starts_with(b"*/") {
            depth -= 1;
            at += 2;
            if depth == 0 {
                return at;
            }
        } else {
            at += 1;
        }
    }
    src.len()
}

fn raw_string_len(src: &str) -> Option<usize> {
    let hashes = src.len() - src.trim_start_matches('#').len();
    let body = src[hashes..].strip_prefix('"')?;
    let close = format!("\"{}", &src[..hashes]);
    let end = body.find(&close).map_or(body.len(), |at| at + close.len());
    Some(hashes + 1 + end)
}

fn literal_len(src: &str) -> Option<usize> {
    let quote = src.chars().next()?;
    let body = src.get(1..)?;
    match quote {
        '"' => Some(1 + quoted_len(body, '"')),
        '\'' if body.starts_with('\\') => Some(1 + quoted_len(body, '\'')),
        '\'' => {
            let first = body.chars().next()?.len_utf8();
            if body[first..].starts_with('\'') {
                return Some(first + 2);
            }
            let lifetime = body.find(|c| !is_word(c));
            Some(1 + lifetime.unwrap_or(body.len()))
        }
        _ => None,
    }
}

fn quoted_len(body: &str, quote: char) -> usize {
    let mut chars = body.char_indices();
    while let Some((at, c)) = chars.next() {
        if c == '\\' {
            chars.next();
        } else if c == quote {
            return at + 1;
        }
    }
    body.len()
}
