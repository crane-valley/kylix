use crate::scan::Found;
use std::collections::BTreeMap;

const KINDS: [(&str, &str); 3] = [
    ("doc", "doc comment lines"),
    ("comment", "comment lines"),
    ("long", "comment blocks over three lines"),
];

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Entry {
    any_doc: bool,
    limits: [usize; 3],
}

impl Entry {
    fn lowered(self, found: &Found) -> Self {
        let [doc, comment, long] = found.by_kind().map(<[usize]>::len);
        let any_doc = self.any_doc && doc > 0;
        Self {
            any_doc,
            limits: [
                if any_doc { 0 } else { self.limits[0].min(doc) },
                self.limits[1].min(comment),
                self.limits[2].min(long),
            ],
        }
    }
}

#[derive(Default)]
pub struct Budget {
    header: String,
    entries: BTreeMap<String, Entry>,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Problems {
    pub over: Vec<String>,
    pub stale: Vec<String>,
}

impl Budget {
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut budget = Self::default();
        let mut path = "";
        for line in text.lines().filter(|line| !line.is_empty()) {
            if line.starts_with('#') {
                budget.header += line;
                budget.header.push('\n');
            } else if let Some(limit) = line.strip_prefix("  ") {
                budget
                    .entries
                    .get_mut(path)
                    .and_then(|entry| set_limit(entry, limit))
                    .ok_or_else(|| format!("cannot read `{line}` after `{path}`"))?;
            } else {
                path = line;
                if budget
                    .entries
                    .insert(path.to_owned(), Entry::default())
                    .is_some()
                {
                    return Err(format!("`{path}` is listed twice"));
                }
            }
        }
        Ok(budget)
    }

    pub fn render(&self) -> String {
        let mut text = self.header.clone();
        for (path, entry) in &self.entries {
            text += &format!("{path}\n");
            if entry.any_doc {
                text += "  doc any\n";
            }
            for ((kind, _), limit) in KINDS.iter().zip(entry.limits) {
                if limit > 0 {
                    text += &format!("  {kind} {limit}\n");
                }
            }
        }
        text
    }

    pub fn lower(&mut self, files: &BTreeMap<String, Found>) {
        let gone = Found::default();
        for (path, entry) in &mut self.entries {
            *entry = entry.lowered(files.get(path).unwrap_or(&gone));
        }
        self.entries.retain(|_, entry| *entry != Entry::default());
    }

    pub fn problems(&self, files: &BTreeMap<String, Found>) -> Problems {
        let mut problems = Problems::default();
        for (path, found) in files {
            let entry = self.entries.get(path).copied().unwrap_or_default();
            for (at, lines) in found.by_kind().into_iter().enumerate() {
                let (kind, name) = KINDS[at];
                let limit = entry.limits[at];
                if lines.len() > limit && !(kind == "doc" && entry.any_doc) {
                    let count = lines.len();
                    problems.over.push(format!(
                        "{path}: {count} {name}, {limit} recorded: {lines:?}"
                    ));
                }
            }
        }
        let gone = Found::default();
        for (path, entry) in &self.entries {
            let lowered = entry.lowered(files.get(path).unwrap_or(&gone));
            if lowered != *entry || lowered == Entry::default() {
                problems.stale.push(path.clone());
            }
        }
        problems
    }
}

fn set_limit(entry: &mut Entry, limit: &str) -> Option<()> {
    if limit == "doc any" {
        entry.any_doc = true;
        return Some(());
    }
    let (kind, value) = limit.split_once(' ')?;
    let at = KINDS.iter().position(|(name, _)| *name == kind)?;
    if entry.limits[at] != 0 {
        return None;
    }
    entry.limits[at] = value.parse().ok()?;
    Some(())
}
