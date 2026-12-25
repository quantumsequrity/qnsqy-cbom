//! What the names of a program in Rust stand for.
//!
//! `use ring::digest::{self, SHA256 as Sum};`, `type Mac = Hmac<Sha256>;`: the
//! name that a call goes by is given by the file. This module follows such
//! names through `use`, `extern crate`, type aliases, constants and variables,
//! each inside the block that it is known in. A name counts only where the
//! file says from which crate it is: a type, a function or a parameter of the
//! program itself is never taken for one of a library, whatever it is called.

use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::ops::Range;

use super::rust_tables as tables;
use super::split::Kind;
use super::Code;

/// The most names that are kept for one file. Behind them no name says
/// anything.
const MOST_NAMES: usize = 400_000;

/// The most meanings of names that are gone over for one file.
const MOST_WALKED: usize = 20_000_000;

/// The most tokens gone over in search of the ends of statements.
const MOST_LOOKED: usize = 30_000_000;

/// The most names of one path.
const MOST_OF_A_PATH: usize = 12;

/// The most braces inside one another in one `use`.
const MOST_BRACES: usize = 40;

/// The most steps from a name to what it stands for.
const MOST_STEPS: u32 = 6;

/// The most meanings that one name has in one block.
const MOST_BESIDE: usize = 4;

/// The most tokens between `<` and `>`.
const MOST_OF_TYPES: usize = 400;

/// The most tokens of one statement.
const MOST_OF_A_STATEMENT: usize = 4_000;

/// The most lines `use a::*;` that are asked for one name.
const MOST_STARS: usize = 64;

/// The names of a file with what they stand for.
#[derive(Default)]
pub(super) struct Names {
    known: HashMap<String, Vec<Named>>,
    count: usize,
    /// `use ring::signature::*;`: where it counts, and the path
    stars: Vec<(Range<usize>, Vec<String>)>,
    /// The same of what the tables do not have: `use openssl_sys::*;`
    other_stars: Vec<(Range<usize>, Vec<String>)>,
    /// The blocks of `mod x { ... }`, and whether all names of the module
    /// around it are known in it (`use super::*;`)
    modules: Vec<(Range<usize>, bool)>,
    /// Where nothing is used: lines that take names in, attributes, the
    /// entries of own types. The first token, and the place behind the last.
    pub(super) skipped: HashMap<usize, usize>,
    /// The type that stands beside a variable, by the place of its value:
    /// `let mac: Hmac<Sha256> = ...`
    pub(super) typed: HashMap<usize, Range<usize>>,
    walked: Cell<usize>,
    looked: usize,
}

/// One meaning of a name.
struct Named {
    /// The tokens between which it is known
    scope: Range<usize>,
    what: What,
    /// Whether it can stand for a type or a module
    of_types: bool,
    /// Whether it can stand for a value or a function
    of_values: bool,
}

#[derive(Debug, Clone, PartialEq)]
enum What {
    /// What a `use` or `extern crate` gives it
    Path(Vec<String>),
    /// The tokens of the type behind `type X =`
    Type(Range<usize>),
    /// The tokens of its value
    Value(Range<usize>),
    /// A type, a function or a module of the program
    Own,
    /// A parameter, and another name whose value the file does not say
    Given,
}

/// What a path in the code stands for.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum Stands {
    /// Something of a library, the crate first
    Library(Vec<String>),
    /// A type of the program that is only another name for the type between
    /// these tokens, and how many names of the path stand behind it
    Type(Range<usize>, usize),
    /// A constant or a variable of the file, by the tokens of its value
    Value(Range<usize>),
    /// The program's own
    Own,
    /// A parameter
    Given,
    /// The file does not say it
    Unknown,
}

/// `a::b::<T>::c` in the code.
pub(super) struct Path {
    /// The place of each name, and the types behind it
    pub(super) parts: Vec<(usize, Option<Range<usize>>)>,
    /// The place behind its last token
    pub(super) end: usize,
}

impl Path {
    pub(super) fn first(&self) -> usize {
        self.parts.first().map_or(0, |(at, _)| *at)
    }

    pub(super) fn last(&self) -> usize {
        self.parts.last().map_or(0, |(at, _)| *at)
    }

    /// The types behind the name that is `back` places before the last one.
    pub(super) fn types(&self, back: usize) -> Option<Range<usize>> {
        let at = self.parts.len().checked_sub(back + 1)?;
        self.parts.get(at)?.1.clone()
    }
}

impl<'a> Code<'a> {
    /// Whether `::` stands at a place.
    pub(super) fn is_double_colon(&self, at: usize) -> bool {
        self.is_sign(at, ":") && self.is_sign(at + 1, ":") && self.follows_closely(at + 1)
    }

    /// Whether a name is that of a lifetime: `'a`.
    fn is_lifetime(&self, at: usize) -> bool {
        self.tokens
            .get(at)
            .and_then(|token| token.start().checked_sub(1))
            .and_then(|before| self.data.get(before))
            == Some(&b'\'')
    }

    /// The `>` for the `<` at a place.
    pub(super) fn closes_types(&self, open: usize) -> Option<usize> {
        let mut depth = 0usize;
        let mut at = open;
        while at < open + MOST_OF_TYPES {
            if self.kind(at)? == Kind::Sign {
                match self.bytes(at) {
                    b"<" => depth += 1,
                    // `Fn(u8) -> u8`
                    b">" if !self.is_arrow(at) => {
                        depth = depth.checked_sub(1)?;
                        if depth == 0 {
                            return Some(at);
                        }
                    }
                    b"(" | b"[" | b"{" => {
                        at = self.closes(at)? + 1;
                        continue;
                    }
                    b";" | b")" | b"]" | b"}" => return None,
                    _ => {}
                }
            }
            at += 1;
        }
        None
    }

    fn is_arrow(&self, at: usize) -> bool {
        at.checked_sub(1)
            .is_some_and(|before| self.is_sign(before, "-") || self.is_sign(before, "="))
            && self.follows_closely(at)
    }

    /// The parts between the commas of a list of types.
    pub(super) fn list_of_types(&self, whole: &Range<usize>) -> Vec<Range<usize>> {
        let mut parts = Vec::new();
        let mut start = whole.start;
        let mut at = whole.start;
        while at < whole.end && parts.len() < 8 {
            if self.kind(at) == Some(Kind::Sign) {
                match self.bytes(at) {
                    b"<" => {
                        at = self.closes_types(at).map_or(at + 1, |close| close + 1);
                        continue;
                    }
                    b"(" | b"[" | b"{" => {
                        at = self.closes(at).map_or(at + 1, |close| close + 1);
                        continue;
                    }
                    b"," => {
                        parts.push(start..at);
                        start = at + 1;
                    }
                    _ => {}
                }
            }
            at += 1;
        }
        if start < whole.end {
            parts.push(start..whole.end);
        }
        parts
    }

    /// The path that begins at a name. In a type `Hmac<Sha256>` the types
    /// stand directly behind the name, in other code behind `::`.
    pub(super) fn path_of_rust(&self, first: usize, in_a_type: bool) -> Path {
        let mut parts = Vec::new();
        let mut at = first;
        loop {
            let mut next = at + 1;
            let open = if in_a_type && self.is_sign(next, "<") {
                Some(next)
            } else if self.is_double_colon(next) && self.is_sign(next + 2, "<") {
                Some(next + 2)
            } else {
                None
            };
            let close = open.and_then(|open| self.closes_types(open));
            let types = open.zip(close).map(|(open, close)| open + 1..close);
            if let Some(close) = close {
                next = close + 1;
            }
            parts.push((at, types));
            let goes_on = parts.len() < MOST_OF_A_PATH
                && self.is_double_colon(next)
                && self.word(next + 2).is_some();
            if !goes_on {
                return Path { parts, end: next };
            }
            at = next + 2;
        }
    }

    /// Whether a path begins at a name: not in the middle of one, not behind
    /// a point, and not where a name is given.
    pub(super) fn begins_a_path(&self, at: usize) -> bool {
        if self.is_lifetime(at) {
            return false;
        }
        let Some(before) = at.checked_sub(1) else {
            return true;
        };
        match self.kind(before) {
            Some(Kind::Sign) => match self.bytes(before) {
                // `x.name`, but `0..NAME`
                b"." => before
                    .checked_sub(1)
                    .is_some_and(|before| self.is_sign(before, ".")),
                b":" => {
                    let Some(joint) = before.checked_sub(1).filter(|at| self.is_double_colon(*at))
                    else {
                        return true;
                    };
                    // `::ring::digest`
                    joint.checked_sub(1).is_none_or(|owner| {
                        !self.is_sign(owner, ">")
                            && self.word(owner).is_none_or(|word| {
                                matches!(word, "return" | "in" | "match" | "else" | "use")
                            })
                    })
                }
                // `macro_rules!` and the names in it
                b"$" => false,
                _ => true,
            },
            Some(Kind::Word) => !matches!(
                self.text(before),
                "fn" | "struct" | "enum" | "union" | "trait" | "mod" | "type" | "macro_rules"
            ),
            _ => true,
        }
    }

    // ---- what the file says about its names

    /// Go over the file for the names that it gives.
    pub(super) fn names_of_rust(&mut self) -> Names {
        let whole = self.tokens.len();
        let mut names = Names::default();
        // The blocks around a place. Outside of all of them it is the file.
        let mut blocks: Vec<Range<usize>> = Vec::new();
        // The blocks of `impl` and `trait`: what they name is known as
        // `Self::NAME` only.
        let mut of_a_type: HashSet<usize> = HashSet::new();
        let mut at = 0;
        while at < whole {
            if names.count > MOST_NAMES || names.looked > MOST_LOOKED {
                self.stopped = true;
                break;
            }
            while blocks.last().is_some_and(|block| block.end <= at) {
                blocks.pop();
            }
            let block = blocks.last().cloned().unwrap_or(0..whole);
            let here = at;
            at += 1;
            match self.kind(here) {
                Some(Kind::Sign) => match self.bytes(here) {
                    b"{" => {
                        if let Some(close) = self.closes(here) {
                            blocks.push(here..close);
                        }
                    }
                    b"#" => {
                        // `#[derive(...)]`, `#![...]`
                        let open = here + 1 + usize::from(self.is_sign(here + 1, "!"));
                        if self.is_sign(open, "[") {
                            if let Some(close) = self.closes(open) {
                                names.skipped.insert(here, close + 1);
                                at = close + 1;
                            }
                        }
                    }
                    b"=" if self.is_sign(here + 1, ">") && self.follows_closely(here + 1) => {
                        self.names_in_an_arm(here, &block, &mut names);
                    }
                    b"|" => self.names_of_a_closure(here, &block, &mut names),
                    _ => {}
                },
                Some(Kind::Word) if !self.is_plain_name(here) => {
                    let inside = of_a_type.contains(&block.start) && block.start > 0;
                    match self.text(here) {
                        "use" if !self.is_sign(here + 1, "<") => {
                            at = self.taken_in_by_use(here + 1, &block, &mut names).max(at);
                            names.skipped.insert(here, at);
                        }
                        "extern" if self.is_word(here + 1, "crate") => {
                            if let Some(name) = self.word(here + 2) {
                                let alias = self
                                    .is_word(here + 3, "as")
                                    .then(|| self.word(here + 4))
                                    .flatten();
                                let path = vec![name.to_string()];
                                names.take_in(alias.unwrap_or(name), path, &block);
                            }
                            at = here + 3;
                            names.skipped.insert(here, at);
                        }
                        "mod" => {
                            if let Some(name) = self.word(here + 1) {
                                names.know(name, block.clone(), What::Own, true, false);
                            }
                            if let Some(close) = self.closes(here + 2) {
                                if self.is_sign(here + 2, "{") {
                                    names.modules.push((here + 2..close, false));
                                }
                            }
                        }
                        "struct" | "union" | "enum" | "trait" => {
                            let kind = self.text(here);
                            let Some(name) = self.word(here + 1) else {
                                continue;
                            };
                            names.know(name, block.clone(), What::Own, true, true);
                            let open = self.start_of_block(here + 2, &mut names.looked);
                            let Some((open, close)) =
                                open.and_then(|open| Some((open, self.closes(open)?)))
                            else {
                                continue;
                            };
                            self.type_parameters(here + 2, here..close, &mut names);
                            if kind == "enum" {
                                names.skipped.insert(open, close + 1);
                                at = close + 1;
                            } else if kind == "trait" {
                                of_a_type.insert(open);
                            }
                        }
                        "impl" if self.begins_an_item(here) => {
                            let open = self.start_of_block(here + 1, &mut names.looked);
                            if let Some((open, close)) =
                                open.and_then(|open| Some((open, self.closes(open)?)))
                            {
                                self.type_parameters(here + 1, here..close, &mut names);
                                of_a_type.insert(open);
                            }
                        }
                        "type" => self.another_name(here, &block, inside, &mut names),
                        "const" | "static" => {
                            self.constant_of_rust(here, &block, inside, &mut names);
                        }
                        "let" => self.variable_of_rust(here, &block, &mut names),
                        "for" => {
                            // `for x in list {`
                            let end = (here + 1..here + 40).find(|at| self.is_word(*at, "in"));
                            let open = end
                                .and_then(|end| self.start_of_block(end, &mut names.looked))
                                .and_then(|open| Some(open..self.closes(open)?));
                            if let (Some(end), Some(scope)) = (end, open) {
                                self.names_of_a_pattern(here + 1..end, &scope, &mut names);
                            }
                        }
                        "fn" => self.function_of_rust(here, &block, inside, &mut names),
                        "stringify" if self.is_sign(here + 1, "!") => {
                            if let Some(close) = self.closes(here + 2) {
                                names.skipped.insert(here, close + 1);
                                at = close + 1;
                            }
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
        }
        names.ready();
        names
    }

    /// Whether a word that can be a keyword is a name here: `x.type`,
    /// `r#type`, `$type`.
    fn is_plain_name(&self, at: usize) -> bool {
        at.checked_sub(1).is_some_and(|before| {
            self.is_sign(before, "$")
                || self.is_sign(before, ".")
                || (self.is_sign(before, "#") && self.follows_closely(at))
        }) || self.is_lifetime(at)
    }

    /// Whether something of a module or of a block begins at a word.
    fn begins_an_item(&self, at: usize) -> bool {
        let Some(before) = at.checked_sub(1) else {
            return true;
        };
        [";", "{", "}", "]"]
            .iter()
            .any(|sign| self.is_sign(before, sign))
            || self.is_word(before, "unsafe")
            || self.is_word(before, "default")
    }

    /// The `{` of the block that belongs to what begins at a place. `None`
    /// where a `;` comes first.
    fn start_of_block(&self, from: usize, looked: &mut usize) -> Option<usize> {
        let mut at = from;
        while at < from + MOST_OF_A_STATEMENT {
            *looked += 1;
            if self.kind(at)? == Kind::Sign {
                match self.bytes(at) {
                    b"{" => return Some(at),
                    b"(" | b"[" => {
                        at = self.closes(at)? + 1;
                        continue;
                    }
                    b";" | b"}" | b")" | b"]" => return None,
                    _ => {}
                }
            }
            at += 1;
        }
        None
    }

    /// The `;` that ends the statement which goes on at a place, or the end
    /// of the block.
    fn end_of_rust(&self, from: usize, looked: &mut usize) -> Option<usize> {
        let mut at = from;
        while at < from + MOST_OF_A_STATEMENT {
            *looked += 1;
            if self.kind(at)? == Kind::Sign {
                match self.bytes(at) {
                    b";" | b"}" | b")" | b"]" => return Some(at),
                    b"{" | b"(" | b"[" => {
                        at = self.closes(at)? + 1;
                        continue;
                    }
                    _ => {}
                }
            }
            at += 1;
        }
        None
    }

    /// `<'a, D: Digest, const N: usize>` behind the name of a function, a type
    /// or `impl`: names that stand for any type.
    fn type_parameters(&self, from: usize, scope: Range<usize>, names: &mut Names) {
        if !self.is_sign(from, "<") {
            return;
        }
        let Some(close) = self.closes_types(from) else {
            return;
        };
        names.looked += close - from;
        for part in self.list_of_types(&(from + 1..close)) {
            let constant = self.is_word(part.start, "const");
            let at = part.start + usize::from(constant);
            if let Some(name) = self.word(at).filter(|_| !self.is_lifetime(at)) {
                names.know(name, scope.clone(), What::Given, !constant, constant);
            }
        }
    }

    /// `type Mac = Hmac<Sha256>;`
    fn another_name(&self, at: usize, block: &Range<usize>, inside: bool, names: &mut Names) {
        let Some(name) = self.word(at + 1) else {
            return;
        };
        let mut sign = at + 2;
        let whole = if self.is_sign(sign, "<") {
            let Some(close) = self.closes_types(sign) else {
                return;
            };
            sign = close + 1;
            true
        } else {
            false
        };
        let end = self.end_of_rust(sign, &mut names.looked);
        let Some(end) = end.filter(|_| self.is_sign(sign, "=")) else {
            names.know(name, block.clone(), What::Own, true, false);
            return;
        };
        if whole {
            self.type_parameters(at + 2, at..end, names);
        }
        let what = What::Type(sign + 1..end);
        if inside {
            names.know(&format!("Self::{name}"), block.clone(), what, true, false);
        } else {
            names.know(name, block.clone(), what, true, false);
        }
    }

    /// `const ALGORITHM: &digest::Algorithm = &digest::SHA256;`
    fn constant_of_rust(&self, at: usize, block: &Range<usize>, inside: bool, names: &mut Names) {
        // Not `*const T`, a pointer.
        if at.checked_sub(1).is_some_and(|at| self.is_sign(at, "*")) {
            return;
        }
        let name = at + 1 + usize::from(self.is_word(at + 1, "mut"));
        let Some(word) = self.word(name).filter(|_| self.is_sign(name + 1, ":")) else {
            return;
        };
        let Some(end) = self.end_of_rust(name + 2, &mut names.looked) else {
            return;
        };
        let value = self.sign_of_a_value(name + 2, end);
        let what = value.map_or(What::Given, |sign| What::Value(sign + 1..end));
        if inside {
            names.know(&format!("Self::{word}"), block.clone(), what, false, true);
        } else {
            names.know(word, block.clone(), what, false, true);
        }
    }

    /// The `=` behind a type, not one between `<` and `>`.
    fn sign_of_a_value(&self, from: usize, to: usize) -> Option<usize> {
        let mut at = from;
        while at < to.min(from + MOST_OF_TYPES) {
            if self.kind(at) == Some(Kind::Sign) {
                match self.bytes(at) {
                    b"=" => return Some(at),
                    b"<" => {
                        at = self.closes_types(at)? + 1;
                        continue;
                    }
                    b"(" | b"[" => {
                        at = self.closes(at)? + 1;
                        continue;
                    }
                    _ => {}
                }
            }
            at += 1;
        }
        None
    }

    /// `let mut name: Type = value;`, `let (a, b) = value;`, `if let Some(x)
    /// = value {`.
    fn variable_of_rust(&self, at: usize, block: &Range<usize>, names: &mut Names) {
        let condition = at.checked_sub(1).is_some_and(|before| {
            self.is_word(before, "if")
                || self.is_word(before, "while")
                || self.is_sign(before, "&")
                || self.is_sign(before, "|")
        });
        if condition {
            let sign = self.sign_of_a_value(at + 1, at + MOST_OF_TYPES);
            let open = sign.and_then(|sign| self.start_of_block(sign, &mut names.looked));
            if let Some((sign, open, close)) =
                sign.and_then(|sign| Some((sign, open?, self.closes(open?)?)))
            {
                self.names_of_a_pattern(at + 1..sign, &(open..close), names);
            }
            return;
        }
        let Some(end) = self.end_of_rust(at + 1, &mut names.looked) else {
            // Too long to be followed: its name has some value.
            let scope = at..block.end;
            self.names_of_a_pattern(at + 1..at + 4, &scope, names);
            return;
        };
        let scope = end..block.end.max(end);
        let name = at + 1 + usize::from(self.is_word(at + 1, "mut"));
        let sign = self.sign_of_a_value(name, end);
        let simple = self.word(name).is_some()
            && (self.is_sign(name + 1, "=")
                || (self.is_sign(name + 1, ":") && !self.is_double_colon(name + 1)));
        if !simple {
            self.names_of_a_pattern(at + 1..sign.unwrap_or(end), &scope, names);
            return;
        }
        let what = sign.map_or(What::Given, |sign| What::Value(sign + 1..end));
        if let Some(sign) = sign.filter(|sign| *sign > name + 2) {
            names.typed.insert(sign + 1, name + 2..sign);
        }
        names.know(self.text(name), scope, what, false, true);
    }

    /// The names that a pattern gives: `Some((a, mut b))`, `Point { x, y: z }`.
    fn names_of_a_pattern(&self, part: Range<usize>, scope: &Range<usize>, names: &mut Names) {
        let end = part.end.min(part.start + 200);
        names.looked += end.saturating_sub(part.start);
        for at in part.start..end {
            let Some(word) = self.word(at) else {
                continue;
            };
            let gives = word.starts_with(|c: char| c.is_lowercase() || c == '_')
                && !matches!(word, "mut" | "ref" | "box" | "true" | "false" | "_" | "if")
                && !self.is_double_colon(at + 1)
                && !self.is_sign(at + 1, "(")
                && !self.is_sign(at + 1, "!")
                && self.begins_a_path(at);
            if gives {
                names.know(word, scope.clone(), What::Given, false, true);
            }
        }
    }

    /// `Some(name) => ...`: the names of the pattern are known up to the end
    /// of what stands behind it.
    fn names_in_an_arm(&self, arrow: usize, block: &Range<usize>, names: &mut Names) {
        let mut from = arrow;
        let mut depth = 0usize;
        for _ in 0..60 {
            let Some(before) = from.checked_sub(1).filter(|at| *at > block.start) else {
                break;
            };
            names.looked += 1;
            if self.kind(before) == Some(Kind::Sign) {
                match self.bytes(before) {
                    b")" | b"]" | b"}" => {
                        // The arm before ends with a block.
                        if depth == 0 && self.is_sign(before, "}") && self.is_a_body(before) {
                            break;
                        }
                        depth += 1;
                    }
                    b"(" | b"[" | b"{" => {
                        if depth == 0 {
                            break;
                        }
                        depth -= 1;
                    }
                    b"," | b";" if depth == 0 => break,
                    _ => {}
                }
            }
            from = before;
        }
        // Behind `if` stands no pattern.
        let end = (from..arrow)
            .find(|at| self.is_word(*at, "if"))
            .unwrap_or(arrow);
        let behind = arrow + 2;
        let close = if self.is_sign(behind, "{") {
            self.closes(behind)
        } else {
            self.end_of_an_arm(behind, &mut names.looked)
        };
        let scope = arrow..close.unwrap_or(block.end);
        self.names_of_a_pattern(from..end, &scope, names);
    }

    /// Whether a `}` ends a block and not the members of a pattern.
    fn is_a_body(&self, close: usize) -> bool {
        self.opens(close)
            .and_then(|open| open.checked_sub(1))
            .is_some_and(|before| self.word(before).is_none())
    }

    fn end_of_an_arm(&self, from: usize, looked: &mut usize) -> Option<usize> {
        let mut at = from;
        while at < from + MOST_OF_A_STATEMENT {
            *looked += 1;
            if self.kind(at)? == Kind::Sign {
                match self.bytes(at) {
                    b"," | b"}" | b")" | b"]" => return Some(at),
                    b"{" | b"(" | b"[" => {
                        at = self.closes(at)? + 1;
                        continue;
                    }
                    _ => {}
                }
            }
            at += 1;
        }
        None
    }

    /// `|a, b: &u8| ...`: known up to the end of the bracket around it.
    fn names_of_a_closure(&self, at: usize, block: &Range<usize>, names: &mut Names) {
        let begins = at.checked_sub(1).is_some_and(|before| {
            self.is_word(before, "move")
                || ["(", ",", "=", "{", "[", ";"]
                    .iter()
                    .any(|sign| self.is_sign(before, sign))
        });
        if !begins {
            return;
        }
        let Some(end) = (at + 1..at + 60).find(|at| self.is_sign(*at, "|")) else {
            return;
        };
        let close = self
            .end_of_an_arm(end + 1, &mut names.looked)
            .unwrap_or(block.end);
        for part in self.list_of_types(&(at + 1..end)) {
            let colon = (part.start..part.end)
                .find(|at| self.is_sign(*at, ":"))
                .unwrap_or(part.end);
            self.names_of_a_pattern(part.start..colon, &(end..close), names);
        }
    }

    /// `fn name<D: Digest>(key: &[u8]) -> Tag { ... }`
    fn function_of_rust(&self, at: usize, block: &Range<usize>, inside: bool, names: &mut Names) {
        // `fn(u8) -> u8` is a type.
        let Some(name) = self.word(at + 1) else {
            return;
        };
        if !inside {
            names.know(name, block.clone(), What::Own, false, true);
        }
        let mut open = at + 2;
        if self.is_sign(open, "<") {
            let Some(close) = self.closes_types(open) else {
                return;
            };
            open = close + 1;
        }
        let Some(close) = self.is_sign(open, "(").then(|| self.closes(open)).flatten() else {
            return;
        };
        let body = self
            .start_of_block(close + 1, &mut names.looked)
            .and_then(|start| self.closes(start));
        let scope = at..body.unwrap_or(close);
        self.type_parameters(at + 2, scope.clone(), names);
        for part in self.list_of_all(open + 1..close, &mut names.looked) {
            let colon = (part.start..part.end)
                .find(|at| self.is_sign(*at, ":"))
                .unwrap_or(part.end);
            self.names_of_a_pattern(part.start..colon, &(close..scope.end.max(close)), names);
        }
    }

    /// The parameters of a function, however many they are.
    fn list_of_all(&self, whole: Range<usize>, looked: &mut usize) -> Vec<Range<usize>> {
        let mut all = Vec::new();
        let mut start = whole.start;
        let end = whole.end.min(whole.start + MOST_OF_A_STATEMENT);
        while start < end {
            let parts = self.list_of_types(&(start..end));
            let Some(last) = parts.last() else {
                break;
            };
            *looked += last.end - start;
            start = last.end + 1;
            all.extend(parts);
        }
        all
    }

    /// `use ring::{aead, digest::{self, SHA256 as Sum}, signature::*};` Gives
    /// back the place behind the line.
    fn taken_in_by_use(&self, first: usize, block: &Range<usize>, names: &mut Names) -> usize {
        let mut path: Vec<&str> = Vec::new();
        // How long the path is, also where not all of it is kept, and the
        // same in front of each brace that is open.
        let mut length = 0usize;
        let mut above: Vec<usize> = Vec::new();
        let mut alias: Option<&str> = None;
        let mut entry = false;
        let mut at = first;
        while let Some(kind) = self.kind(at) {
            if kind == Kind::Word {
                let word = self.text(at);
                if word == "as" {
                    alias = self.word(at + 1);
                    at += 2;
                    continue;
                }
                if matches!(
                    word,
                    "fn" | "struct" | "impl" | "pub" | "let" | "use" | "mod"
                ) {
                    // The line has no end: the code is broken.
                    return at;
                }
                path.truncate(length);
                if path.len() < MOST_OF_A_PATH {
                    path.push(word);
                }
                length += 1;
                entry = true;
                at += 1;
                continue;
            }
            let sign = self.text(at);
            match sign {
                ":" => {}
                "#" => {
                    // `r#type`
                    path.pop();
                    length = length.saturating_sub(1);
                }
                "{" => {
                    if above.len() >= MOST_BRACES {
                        return at;
                    }
                    above.push(length);
                    entry = false;
                }
                "*" => {
                    if length <= MOST_OF_A_PATH {
                        names.star(&path, block);
                    }
                    entry = false;
                }
                "," | "}" | ";" => {
                    if entry && length <= MOST_OF_A_PATH {
                        let mut whole = path.as_slice();
                        // `digest::{self}` is `digest`.
                        if let ([before @ .., "self"], true) = (whole, length > 1) {
                            whole = before;
                        }
                        if let Some(last) = whole.last() {
                            let path = whole.iter().map(|word| (*word).to_string()).collect();
                            names.take_in(alias.unwrap_or(last), path, block);
                        }
                    }
                    entry = false;
                    alias = None;
                    if sign == "}" {
                        length = above.pop().unwrap_or(0);
                    } else {
                        length = above.last().copied().unwrap_or(0);
                    }
                    path.truncate(length);
                    if sign == ";" {
                        return at + 1;
                    }
                }
                _ => return at,
            }
            at += 1;
        }
        at
    }

    // ---- what a name stands for

    /// What a path in the code stands for. A single name can be a type or a
    /// value: `of_a_type` says which one is asked for.
    pub(super) fn stands_for_in_rust(&self, path: &Path, of_a_type: bool) -> Stands {
        let words: Vec<&str> = path.parts.iter().map(|(at, _)| self.text(*at)).collect();
        let first = path.first();
        // `::ring::digest`: the name of a crate for sure.
        if first
            .checked_sub(2)
            .is_some_and(|joint| self.is_double_colon(joint))
        {
            return Stands::Library(words.iter().map(|word| (*word).to_string()).collect());
        }
        self.rust.resolve(&words, first, of_a_type, 0)
    }

    /// Whether a function or a constant with the name of one of a library for
    /// C is from there. `X25519(key)` is as a rule an entry of an `enum`, and
    /// `crate::cipher::AES_encrypt(...)` a function of the program.
    pub(super) fn is_of_c_in_rust(&self, start: usize) -> bool {
        let path = self.path_of_rust(start, false);
        let words: Vec<&str> = path.parts.iter().map(|(at, _)| self.text(*at)).collect();
        self.rust.is_of_c(&words, start)
    }

    /// Whether a place is where nothing is used, and the place behind that.
    pub(super) fn skipped_in_rust(&self, at: usize) -> Option<usize> {
        self.rust.skipped.get(&at).copied().filter(|end| *end > at)
    }
}

/// Whether the name of a crate or of a module says that it hands on the
/// functions of a library for C: `ffi`, `openssl_sys`, the `aws_lc` of
/// `aws-lc-rs`.
fn hands_on_c(name: &str) -> bool {
    matches!(name, "ffi" | "sys" | "bindings" | "aws_lc")
        || name.ends_with("_sys")
        || name.ends_with("_ffi")
}

/// Whether a name is taken from such a module.
fn goes_through_c(path: &[String]) -> bool {
    let modules = path.len().saturating_sub(1);
    !is_in_a_type(path) && path.iter().take(modules).any(|name| hands_on_c(name))
}

fn is_own(path: &[String]) -> bool {
    path.first()
        .is_some_and(|first| matches!(first.as_str(), "crate" | "self" | "super" | "Self"))
}

/// `Key::X25519`: a type has a capital letter, and so has a module of the
/// crates for Windows.
fn is_in_a_type(path: &[String]) -> bool {
    path.iter().rev().nth(1).is_some_and(|owner| {
        owner != "Cryptography" && owner.starts_with(|c: char| c.is_ascii_uppercase())
    })
}

/// The meaning of a name that has too many to find the right one.
static NOT_FOUND_OUT: Named = Named {
    scope: 0..0,
    what: What::Given,
    of_types: true,
    of_values: true,
};

impl Names {
    /// Whether the names of the file were too many to be followed to the end.
    pub(super) fn gave_up(&self) -> bool {
        self.walked.get() > MOST_WALKED
    }

    fn know(
        &mut self,
        name: &str,
        scope: Range<usize>,
        what: What,
        of_types: bool,
        of_values: bool,
    ) {
        self.count += 1;
        self.known.entry(name.to_string()).or_default().push(Named {
            scope,
            what,
            of_types,
            of_values,
        });
    }

    fn take_in(&mut self, name: &str, path: Vec<String>, block: &Range<usize>) {
        // `use ring;` and `extern crate ring;` say what the name says itself.
        let itself = path.len() == 1 && path.first().is_some_and(|first| first == name);
        if name != "_" && !itself {
            self.know(name, block.clone(), What::Path(path), true, true);
        }
    }

    fn star(&mut self, path: &[&str], block: &Range<usize>) {
        self.count += 1;
        if path.iter().all(|word| *word == "super") {
            // The names of the module around it.
            if let Some(module) = self
                .modules
                .iter_mut()
                .rev()
                .find(|(module, _)| module.start <= block.start && block.end <= module.end)
            {
                module.1 = true;
            }
            return;
        }
        let path = path.iter().map(|word| (*word).to_string()).collect();
        self.stars.push((block.clone(), path));
    }

    /// Puts all meanings in the order of the places from which on they count.
    fn ready(&mut self) {
        for list in self.known.values_mut() {
            list.sort_by_key(|named| named.scope.start);
        }
        // What a star stands for is found out once. Only a library counts.
        let stars = std::mem::take(&mut self.stars);
        let mut found = Vec::new();
        let mut others = Vec::new();
        for (scope, path) in stars {
            let words: Vec<&str> = path.iter().map(String::as_str).collect();
            // One step on: `use md5::*;` names a crate and nothing in it.
            match self.resolve(&words, scope.start, true, 1) {
                Stands::Library(path)
                    if tables::is_crate(path.first().map_or("", String::as_str)) =>
                {
                    found.push((scope, path));
                }
                Stands::Library(path) => others.push((scope, path)),
                _ => others.push((scope, path)),
            }
        }
        self.stars = found;
        self.other_stars = others;
    }

    /// The paths of the lines `use a::*;` that count at a place.
    fn stars_at<'n>(
        &'n self,
        stars: &'n [(Range<usize>, Vec<String>)],
        at: usize,
    ) -> impl Iterator<Item = &'n Vec<String>> + 'n {
        stars
            .iter()
            .take_while(|_| {
                self.walked.set(self.walked.get() + 1);
                self.walked.get() <= MOST_WALKED
            })
            .filter(move |(scope, _)| scope.contains(&at) && self.is_seen(scope.start, at))
            .map(|(_, path)| path)
            .take(MOST_STARS)
    }

    /// Whether a name that a library for C has too is from there, as the file
    /// says it.
    fn is_of_c(&self, words: &[&str], at: usize) -> bool {
        // `EVP_sha256`, `CryptCreateHash`: Rust gives no such names.
        let speaks = words
            .last()
            .is_some_and(|name| name.contains('_') || name.contains("Crypt"));
        let mut path: Vec<String> = words.iter().map(|word| (*word).to_string()).collect();
        for _ in 0..MOST_STEPS {
            let Some(first) = path.first().cloned() else {
                return false;
            };
            let found = self.find(&first, at, path.len() > 1);
            let Some(named) = found.first() else {
                break;
            };
            let What::Path(taken) = &named.what else {
                // `mod ffi;`: its own module, with the names of the library.
                return goes_through_c(&path);
            };
            path = taken
                .iter()
                .cloned()
                .chain(path.into_iter().skip(1))
                .collect();
            if path.first() == Some(&first) {
                break;
            }
        }
        if path.len() > 1 {
            return goes_through_c(&path) || (speaks && !is_own(&path) && !is_in_a_type(&path));
        }
        self.stars_at(&self.other_stars, at).any(|star| {
            let mut path = star.clone();
            path.push(String::new());
            goes_through_c(&path) || (speaks && !is_own(&path) && !is_in_a_type(&path))
        })
    }

    /// The block of the innermost `mod x { ... }` around a place.
    fn module_around(&self, at: usize) -> Option<&(Range<usize>, bool)> {
        self.modules
            .iter()
            .rev()
            .take(1_000)
            .inspect(|_| self.walked.set(self.walked.get() + 1))
            .find(|(module, _)| module.contains(&at))
    }

    /// Whether what is known from a place on is known in the module of
    /// another place.
    fn is_seen(&self, from: usize, at: usize) -> bool {
        let mut at = at;
        for _ in 0..20 {
            match self.module_around(at) {
                Some((module, _)) if from >= module.start => return true,
                Some((module, true)) if module.start > 0 => at = module.start - 1,
                Some(_) => return false,
                None => return true,
            }
        }
        false
    }

    /// The meanings of a name at a place, those of the innermost block.
    fn find(&self, name: &str, at: usize, of_a_type: bool) -> Vec<&Named> {
        let Some(list) = self.known.get(name) else {
            return Vec::new();
        };
        let before = list.partition_point(|named| named.scope.start <= at);
        let mut found: Vec<&Named> = Vec::new();
        for named in list.iter().take(before).rev() {
            self.walked.set(self.walked.get() + 1);
            if self.walked.get() > MOST_WALKED {
                return vec![&NOT_FOUND_OUT];
            }
            let start = found.first().map(|first| first.scope.start);
            if start.is_some_and(|start| start != named.scope.start) || found.len() >= MOST_BESIDE {
                break;
            }
            let fits = if of_a_type {
                named.of_types
            } else {
                named.of_values
            };
            if fits && named.scope.end > at && self.is_seen(named.scope.start, at) {
                found.push(named);
            }
        }
        // What the program defines itself comes before what it takes in under
        // the same name for something of the other kind.
        found.sort_by_key(|named| matches!(named.what, What::Path(_)));
        found
    }

    /// What the names of a path stand for at a place.
    fn resolve(&self, words: &[&str], at: usize, of_a_type: bool, steps: u32) -> Stands {
        let Some((first, rest)) = words.split_first() else {
            return Stands::Unknown;
        };
        if steps > MOST_STEPS || words.len() > 2 * MOST_OF_A_PATH {
            return Stands::Unknown;
        }
        match *first {
            "crate" => return Stands::Own,
            "Self" => {
                let Some(name) = rest.first() else {
                    return Stands::Own;
                };
                let found = self.find(&format!("Self::{name}"), at, rest.len() > 1);
                return match found.first().map(|named| &named.what) {
                    Some(What::Type(range)) => Stands::Type(range.clone(), rest.len() - 1),
                    Some(What::Value(range)) if rest.len() == 1 => Stands::Value(range.clone()),
                    _ => Stands::Own,
                };
            }
            "self" | "super" => {
                let mut from = at;
                let mut words = words;
                while let Some((word, more)) = words
                    .split_first()
                    .filter(|(word, _)| matches!(**word, "self" | "super"))
                {
                    if *word == "super" {
                        match self.module_around(from) {
                            Some((module, _)) if module.start > 0 => from = module.start - 1,
                            // A module in another file.
                            _ => return Stands::Own,
                        }
                    }
                    words = more;
                }
                return match self.resolve(words, from, of_a_type, steps + 1) {
                    Stands::Unknown => Stands::Own,
                    found => found,
                };
            }
            _ => {}
        }
        let found = self.find(first, at, of_a_type || !rest.is_empty());
        let mut best = Stands::Unknown;
        for named in &found {
            let stands = match &named.what {
                What::Path(path) => {
                    let whole: Vec<&str> = path
                        .iter()
                        .map(String::as_str)
                        .chain(rest.iter().copied())
                        .collect();
                    // `use digest::SHA256;` behind `use ring::digest;`
                    let known = path.first().is_some_and(|start| start != first);
                    if known {
                        self.resolve(&whole, at, of_a_type, steps + 1)
                    } else {
                        Stands::Library(whole.iter().map(|word| (*word).to_string()).collect())
                    }
                }
                What::Type(range) => Stands::Type(range.clone(), rest.len()),
                What::Value(range) if rest.is_empty() => Stands::Value(range.clone()),
                What::Value(_) | What::Own => Stands::Own,
                What::Given => Stands::Given,
            };
            match &stands {
                Stands::Library(path) if !tables::knows(path) => {
                    if best == Stands::Unknown {
                        best = stands;
                    }
                }
                Stands::Unknown => {}
                _ => return stands,
            }
        }
        if !found.is_empty() {
            return best;
        }
        let whole = || words.iter().map(|word| (*word).to_string()).collect();
        if !rest.is_empty() || steps > 0 {
            // The name of a crate.
            if tables::is_crate(first) || matches!(*first, "std" | "core" | "alloc") {
                return Stands::Library(whole());
            }
        }
        for path in self.stars_at(&self.stars, at) {
            let path: Vec<String> = path
                .iter()
                .cloned()
                .chain(words.iter().map(|word| (*word).to_string()))
                .collect();
            if tables::knows(&path) {
                return Stands::Library(path);
            }
        }
        if steps > 0 && words.len() > 1 {
            // A crate that no table has.
            return Stands::Library(whole());
        }
        Stands::Unknown
    }
}
