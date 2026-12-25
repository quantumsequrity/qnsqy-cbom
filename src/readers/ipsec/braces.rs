//! The settings of strongSwan in braces, as its programs read them
//! (`settings_lexer.l` and `settings_parser.y`): sections that can be opened
//! again, values that end at a line end, at `#` or at `}`, and sections that
//! take over what others say (`name : other { ... }`).

use super::{keep, Entry, Section};
use crate::limits::Limits;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

/// How deep sections are followed.
const MAX_DEPTH: usize = 16;
/// How many others one section takes from.
const MAX_SOURCES: usize = 64;
/// How many sections are looked at in one file, with those taken over.
pub(super) const MAX_SECTIONS: usize = 20_000;

#[derive(Debug, Default)]
struct Node {
    name: String,
    line: u32,
    parent: usize,
    entries: Rc<Vec<Entry>>,
    takes_from: Vec<String>,
    children: Vec<usize>,
    by_name: BTreeMap<String, usize>,
}

/// The sections of a text. The first one is the file itself.
#[derive(Debug)]
pub(super) struct Tree {
    nodes: Vec<Node>,
    /// The last line that was read
    pub end: u32,
    /// Something was left out, or the text ends inside a section.
    pub cut: bool,
}

struct Lexer<'a> {
    text: &'a str,
    at: usize,
    line: u32,
}

impl<'a> Lexer<'a> {
    fn rest(&self) -> &'a str {
        self.text.get(self.at..).unwrap_or("")
    }

    fn peek(&self) -> Option<char> {
        self.rest().chars().next()
    }

    fn step(&mut self) {
        if let Some(c) = self.peek() {
            self.at += c.len_utf8();
            self.line += u32::from(c == '\n');
        }
    }

    fn take(&mut self, wanted: impl Fn(char) -> bool) -> &'a str {
        let rest = self.rest();
        let end = rest.find(|c: char| !wanted(c)).unwrap_or(rest.len());
        let word = rest.get(..end).unwrap_or("");
        self.at += end;
        self.line += u32::try_from(word.matches('\n').count()).unwrap_or(0);
        word
    }

    /// Pass over blanks, line ends and comments.
    fn blanks(&mut self) {
        loop {
            self.take(char::is_whitespace);
            if self.peek() != Some('#') {
                return;
            }
            self.take(|c| c != '\n');
        }
    }

    /// A text in quotes, behind the first mark. `None` when it has no end.
    fn quoted(&mut self) -> Option<String> {
        let mut out = String::new();
        let mut chars = self.rest().char_indices();
        while let Some((at, c)) = chars.next() {
            match c {
                '"' => {
                    let read = self.rest().get(..=at).unwrap_or("");
                    self.line += u32::try_from(read.matches('\n').count()).unwrap_or(0);
                    self.at += read.len();
                    return Some(out);
                }
                '\\' => match chars.next()?.1 {
                    'n' | 'r' | 't' => out.push(' '),
                    '\r' | '\n' => {}
                    other => out.push(other),
                },
                '\r' => {}
                other => out.push(other),
            }
        }
        None
    }

    /// A value: words and texts in quotes, up to the end of the line, `#` or
    /// `}`. The second value is false when a quotation mark has no end.
    fn value(&mut self) -> (String, bool) {
        let mut out = String::new();
        loop {
            self.take(|c| matches!(c, ' ' | '\t' | '\r'));
            let mut whole = true;
            let part = match self.peek() {
                None | Some('\n' | '#' | '}') => return (out, true),
                Some('"') => {
                    self.at += 1;
                    self.quoted().unwrap_or_else(|| {
                        whole = false;
                        self.take(|c| c != '\n').to_string()
                    })
                }
                Some(_) => self
                    .take(|c| !matches!(c, '#' | '}' | '"' | '\r' | '\n' | '\t' | ' '))
                    .to_string(),
            };
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(&part);
            if !whole {
                return (out, false);
            }
        }
    }
}

fn in_name(c: char) -> bool {
    !c.is_whitespace() && !matches!(c, '#' | '{' | '}' | ',' | '=' | ':' | '"')
}

impl Tree {
    /// Read a text from the place `at`, which is in the line `line`. With
    /// `one` only the section that begins there.
    pub(super) fn read(text: &str, at: usize, line: u32, one: bool, limits: &Limits) -> Self {
        let mut tree = Self {
            nodes: vec![Node::default()],
            end: line,
            cut: false,
        };
        let mut lexer = Lexer { text, at, line };
        let mut open = 0usize;
        loop {
            lexer.blanks();
            tree.end = lexer.line;
            let Some(c) = lexer.peek() else {
                tree.cut |= open != 0;
                return tree;
            };
            if c == '}' {
                lexer.step();
                open = tree.nodes.get(open).map_or(0, |node| node.parent);
                if one && open == 0 {
                    return tree;
                }
                continue;
            }
            let line = lexer.line;
            let name = lexer.take(in_name).to_string();
            if name.is_empty() {
                // A sign that has no place here
                lexer.step();
                continue;
            }
            if name == "include" && matches!(lexer.peek(), Some(' ' | '\t')) {
                let before = (lexer.at, lexer.line);
                lexer.take(|c| matches!(c, ' ' | '\t'));
                if lexer.peek() != Some('=') {
                    lexer.take(|c| c != '\n');
                    continue;
                }
                (lexer.at, lexer.line) = before;
            }
            lexer.blanks();
            let mut takes_from = Vec::new();
            if lexer.peek() == Some(':') {
                lexer.step();
                loop {
                    lexer.blanks();
                    let other = lexer.take(in_name);
                    if other.is_empty() {
                        if lexer.peek() != Some(',') {
                            break;
                        }
                        lexer.step();
                    } else {
                        takes_from.push(other.to_string());
                    }
                }
            }
            match lexer.peek() {
                Some('{') => {
                    lexer.step();
                    if tree.nodes.len() >= MAX_SECTIONS {
                        tree.cut = true;
                        return tree;
                    }
                    open = tree.open(open, name, line, takes_from);
                }
                Some('=') => {
                    lexer.step();
                    let (value, whole) = lexer.value();
                    let fits = value.len() <= limits.text_max_line_bytes;
                    tree.cut |= !whole || !fits;
                    if let (true, Some(node)) = (fits, tree.nodes.get_mut(open)) {
                        let entry = Entry {
                            line,
                            key: name,
                            value,
                        };
                        let own = Rc::make_mut(&mut node.entries);
                        tree.cut |= keep(own, entry);
                    }
                }
                _ => {}
            }
        }
    }

    /// Open a section. One that is opened again goes on where it was.
    fn open(&mut self, parent: usize, name: String, line: u32, more: Vec<String>) -> usize {
        let same = self.child(parent, &name);
        let index = same.unwrap_or(self.nodes.len());
        if same.is_none() {
            self.nodes.push(Node {
                name: name.clone(),
                line,
                parent,
                ..Node::default()
            });
            if let Some(node) = self.nodes.get_mut(parent) {
                node.children.push(index);
                node.by_name.insert(name, index);
            }
        }
        if let Some(node) = self.nodes.get_mut(index) {
            node.takes_from.extend(more);
        }
        index
    }

    fn child(&self, parent: usize, name: &str) -> Option<usize> {
        self.nodes.get(parent)?.by_name.get(name).copied()
    }

    /// A section, and behind it those that it takes from, in their order.
    fn sources(&mut self, index: usize, seen: &mut Vec<usize>, depth: usize) {
        if seen.contains(&index) {
            return;
        }
        if depth > MAX_DEPTH || seen.len() > MAX_SOURCES {
            self.cut = true;
            return;
        }
        seen.push(index);
        let names = self
            .nodes
            .get(index)
            .map_or_else(Vec::new, |node| node.takes_from.clone());
        for name in names {
            let mut parts = name.split('.');
            match parts.try_fold(0, |at, part| self.child(at, part)) {
                Some(other) => self.sources(other, seen, depth + 1),
                // It stands in another file, or nowhere.
                None => self.cut = true,
            }
        }
    }

    /// Every section with what is in effect in it. A section of its own that
    /// others only take from is none of them. `left` says how many can still be
    /// looked at.
    pub(super) fn sections(&mut self, left: &mut usize) -> Vec<Section> {
        let mut out = Vec::new();
        let mut taken = BTreeSet::new();
        for node in &self.nodes {
            for name in &node.takes_from {
                taken.insert(name.split('.').next().unwrap_or("").to_string());
            }
        }
        taken.remove("connections");
        self.expand(&[0], "", false, 0, &taken, left, &mut out);
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn expand(
        &mut self,
        sources: &[usize],
        name: &str,
        known: bool,
        depth: usize,
        passed_over: &BTreeSet<String>,
        left: &mut usize,
        out: &mut Vec<Section>,
    ) {
        if depth > MAX_DEPTH || *left == 0 {
            self.cut = true;
            return;
        }
        *left -= 1;
        let mut section = Section {
            known,
            context: name.to_string(),
            ..Section::default()
        };
        let mut children: Vec<String> = Vec::new();
        let mut known_children: BTreeSet<&str> = BTreeSet::new();
        for node in sources.iter().filter_map(|index| self.nodes.get(*index)) {
            section.line = if section.line == 0 {
                node.line
            } else {
                section.line
            };
            section.levels.push(node.entries.clone());
            for child in node.children.iter().filter_map(|i| self.nodes.get(*i)) {
                if known_children.insert(&child.name) {
                    children.push(child.name.clone());
                }
            }
        }
        let place = out.len();
        out.push(section);
        for child in children {
            if depth == 0 && passed_over.contains(&child) {
                continue;
            }
            let mut of_child = Vec::new();
            for index in sources {
                if let Some(found) = self.child(*index, &child) {
                    self.sources(found, &mut of_child, 0);
                }
            }
            let begins = known || matches!(child.as_str(), "connections" | "children");
            let first = out.len();
            self.expand(&of_child, &child, begins, depth + 1, passed_over, left, out);
            // `local { auth = psk }` belongs to the connection around it.
            if child.starts_with("local") || child.starts_with("remote") {
                let methods = out.get(first).and_then(|s| s.setting("auth"));
                if let (Some(entry), Some(section)) = (methods, out.get_mut(place)) {
                    section.authentication.push(entry.value);
                }
            }
        }
    }
}
