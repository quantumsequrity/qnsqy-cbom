//! Which names of a program in Rust are none of a library: those that the
//! program gives itself, and those that it takes in from a module with another
//! name. `const MLKEM768: u16 = 36;` beside `use aws_lc_rs::digest;` is a
//! number of the program and no key of the library. A module of the program is
//! its own also where it is called like a library: `crate::ml_kem`.

use std::collections::{HashMap, HashSet};
use std::ops::Range;

use super::split::Kind;
use super::Code;

/// The most tokens of one `use` that are read.
const MOST_OF_A_LINE: usize = 2_000;

/// The names of a file that are none of a library.
#[derive(Default)]
pub(super) struct Others {
    /// Its constants, and what it takes in from elsewhere
    names: HashSet<String>,
    /// Its types and modules. A function can have the name of a module.
    types: HashSet<String>,
    /// Where the entries of its own types stand: `enum Level { MlKem768 }`
    entries: HashSet<usize>,
    /// Where one of its modules has the name of a library: `mod ml_kem;`,
    /// `use crate::{ml_kem::*};`
    modules: HashSet<usize>,
    /// What it takes in from the module `kx_group` of rustls
    pub(super) groups: HashSet<String>,
}

/// What the path of a `use` has named so far.
#[derive(Clone, Copy, Default)]
struct Path {
    /// Whether it begins in the program, `crate::ml_kem`, once it has begun
    is_own: Option<bool>,
    a_library: bool,
    the_groups: bool,
}

impl Code<'_> {
    /// The names that are none of a library. `is_library` knows the crates.
    pub(super) fn names_of_others(&self, is_library: impl Fn(&str) -> bool) -> Others {
        let mut found = Others::default();
        let mut entries: HashMap<&str, Vec<String>> = HashMap::new();
        let mut stars: Vec<&str> = Vec::new();
        // Modules in files of their own: `mod ml_kem;`. What stands in
        // `mod ml_kem { use ml_kem::MlKem768; }` is from the library.
        let declared: HashSet<&str> = (0..self.tokens.len())
            .filter(|at| self.is_word(*at, "mod") && self.is_sign(at + 2, ";"))
            .filter_map(|at| self.word(at + 1))
            .collect();
        // The end of the last `use` that was read.
        let mut end = 0;
        for at in 0..self.tokens.len() {
            match self.word(at) {
                // Not `*const T`, a pointer.
                Some("const" | "static") if !self.is_sign(at.wrapping_sub(1), "*") => {
                    let name = at + 1 + usize::from(self.is_word(at + 1, "mut"));
                    if self.is_sign(name + 1, ":") {
                        found.names.extend(self.word(name).map(str::to_string));
                    }
                }
                Some(what @ ("struct" | "trait" | "mod" | "type" | "union")) => {
                    found.types.extend(self.word(at + 1).map(str::to_string));
                    if what == "mod" {
                        found.modules.insert(at + 1);
                    }
                }
                Some("enum") => {
                    let Some(name) = self.word(at + 1) else {
                        continue;
                    };
                    found.types.insert(name.to_string());
                    let list = (at + 2..at + 40).find(|at| self.is_sign(*at, "{"));
                    let Some((list, close)) =
                        list.and_then(|list| Some((list, self.closes(list)?)))
                    else {
                        continue;
                    };
                    for part in self.parts(list + 1, close) {
                        let entry = self.behind_attributes(part);
                        if let Some(word) = self.word(entry) {
                            found.entries.insert(entry);
                            entries.entry(name).or_default().push(word.to_string());
                        }
                    }
                }
                // Not `impl Sized + use<'a>`.
                Some("use") if at >= end && !self.is_sign(at + 1, "<") => {
                    end = self.taken_in(at + 1, &is_library, &declared, &mut found, &mut stars);
                }
                _ => {}
            }
        }
        // `use Level::*;`
        for name in stars {
            found.names.extend(entries.remove(name).unwrap_or_default());
        }
        found
    }

    /// The place behind `#[default]` and the like.
    fn behind_attributes(&self, part: Range<usize>) -> usize {
        let mut at = part.start;
        while at < part.end && self.is_sign(at, "#") {
            at = self.closes(at + 1).map_or(at + 1, |close| close + 1);
        }
        at
    }

    /// `use crate::kem::{MlKem768, Level::{self, *}};`: the names that are
    /// from none of the crates, and those in front of a star. Gives back the
    /// place where the line ends.
    fn taken_in<'b>(
        &'b self,
        first: usize,
        is_library: &impl Fn(&str) -> bool,
        declared: &HashSet<&str>,
        found: &mut Others,
        stars: &mut Vec<&'b str>,
    ) -> usize {
        // The path so far, and the same in front of each brace that is open.
        let mut path = Path::default();
        let mut above: Vec<Path> = Vec::new();
        let mut last: Option<&str> = None;
        let end = self.tokens.len().min(first + MOST_OF_A_LINE);
        for at in first..end {
            if let Some(word) = self.word(at) {
                let is_own = *path.is_own.get_or_insert_with(|| {
                    // Not `::ml_kem`, which is the library in any case.
                    let is_absolute = self.is_sign(at.wrapping_sub(1), ":");
                    matches!(word, "crate" | "self" | "super")
                        || (declared.contains(word) && !is_absolute)
                });
                if is_own && is_library(word) {
                    found.modules.insert(at);
                }
                path.a_library |= !is_own && is_library(word);
                last = Some(word).filter(|word| *word != "self");
                if word == "kx_group" && !is_own {
                    path.the_groups = true;
                    last = None;
                }
                continue;
            }
            if self.kind(at) == Some(Kind::LineEnd) {
                continue;
            }
            let sign = self.text(at);
            if let (Some(name), "," | "}" | ";") = (last, sign) {
                if path.the_groups {
                    found.groups.insert(name.to_string());
                } else if !path.a_library {
                    found.names.insert(name.to_string());
                }
                last = None;
            }
            match sign {
                ":" => {}
                "{" => above.push(path),
                "," => path = above.last().copied().unwrap_or_default(),
                "}" => {
                    above.pop();
                }
                "*" => stars.extend(last.take()),
                _ => return at,
            }
        }
        end
    }

    /// Whether the name of a library at a place is that of a module of the
    /// program: `mod ml_kem;`, `crate::ml_kem`.
    pub(super) fn is_a_module(&self, at: usize, others: &Others) -> bool {
        let (parts, _) = self.path(at);
        others.modules.contains(&at)
            || parts
                .first()
                .is_some_and(|first| matches!(*first, "crate" | "self" | "super"))
    }

    /// Whether the name at a place is one of the program, or stands behind
    /// one of the program: `Level::MlKem768`, `crate::kem::MlKem768`.
    pub(super) fn is_of_others(&self, at: usize, others: &Others) -> bool {
        let (parts, _) = self.path(at);
        let Some(first) = parts.first().copied() else {
            return false;
        };
        let own = if parts.len() == 1 {
            self.own.contains(first)
        } else {
            matches!(first, "Self" | "self" | "crate" | "super") || others.types.contains(first)
        };
        own || others.entries.contains(&at) || others.names.contains(first)
    }
}
