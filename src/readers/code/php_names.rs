//! Other names that a program in PHP gives to functions, constants and
//! classes: `use function md5 as fingerprint;`, `use const
//! OPENSSL_ALGO_MD5 as OLD;`, `use Firebase\JWT\JWT as Token;`.
//!
//! PHP Manual, "Using namespaces: Aliasing/Importing" and "Name resolution
//! rules". A word that stands for such a name is read as the name that it
//! stands for, wherever it is used.

use super::split::Kind;
use super::{Code, Language};
use std::collections::HashMap;
use std::ops::Range;

/// The namespace of the classes of firebase/php-jwt.
const FIREBASE: &str = "firebase\\jwt\\";

/// How many tokens of one `use` are read.
const MOST_IN_A_USE: usize = 2_000;

/// What a `use` takes in.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum What {
    Class,
    Function,
    Constant,
}

/// One name that a `use` makes known.
struct Taken {
    what: What,
    /// The name in this file: in small letters, but for a constant
    name: String,
    /// The full name, without a sign in front
    path: String,
    /// The last word of the full name
    last: usize,
    /// Where the name counts: behind the `use`, up to the next namespace
    within: Range<usize>,
}

/// What the names of a program in PHP stand for.
#[derive(Default)]
pub(super) struct Names {
    taken: Vec<Taken>,
    /// Words that stand for another name, with the place of that name in the
    /// file
    pub(super) stand_for: HashMap<usize, Range<usize>>,
    /// Where classes are known, by the name in this file and by the full name
    /// in small letters, and whether each is one of firebase/php-jwt
    classes: HashMap<String, Vec<(Range<usize>, bool)>>,
}

impl Code<'_> {
    /// Whether a program in PHP takes in a name.
    pub(super) fn has_names_of_php(&self) -> bool {
        self.language == Language::Php
            && (0..self.tokens.len())
                .any(|at| self.is_word(at, "use") && !self.is_sign(at + 1, "("))
    }

    /// Read every `use` of the file, and what its names are used for.
    pub(super) fn names_of_php(&mut self) {
        let mut taken: Vec<Taken> = Vec::new();
        // Those of the namespace that is being read begin here.
        let mut first = 0;
        let mut at = 0;
        while at < self.tokens.len() {
            if self.is_word(at, "namespace")
                && !self.is_sign(at + 1, "\\")
                && !self.is_part_of_a_name(at)
            {
                for name in taken.iter_mut().skip(first) {
                    name.within.end = at;
                }
                first = taken.len();
                // The names inside the braces of a namespace are read too.
                while at < self.tokens.len() && !self.is_sign(at, ";") && !self.is_sign(at, "{") {
                    at += 1;
                }
            } else if self.is_sign(at, "{") {
                // `use` in a class takes in a trait.
                at = self.closes(at).unwrap_or(at);
            } else if self.is_word(at, "use")
                && !self.is_sign(at + 1, "(")
                && !self.is_part_of_a_name(at)
            {
                at = self.use_of_php(at, &mut taken);
            }
            at += 1;
        }
        // `use function Mine\md5;`: the function of PHP is `\md5` there.
        for name in &taken {
            if name.what == What::Function && name.path.contains('\\') {
                self.own.insert(name.name.clone());
            }
        }
        // Those that stand for a name of PHP or of the library. Under each name
        // they are in the order of the file.
        let mut by_name: HashMap<(What, &str), Vec<&Taken>> = HashMap::new();
        for name in &taken {
            let known = match name.what {
                What::Function | What::Constant => !name.path.contains('\\'),
                What::Class => name.path.to_ascii_lowercase().starts_with(FIREBASE),
            };
            if known {
                by_name
                    .entry((name.what, &name.name))
                    .or_default()
                    .push(name);
            }
        }
        let mut stand_for = HashMap::new();
        for at in 0..self.tokens.len() {
            let Some(word) = self.word(at).filter(|_| !by_name.is_empty()) else {
                continue;
            };
            let folded = word.to_ascii_lowercase();
            // A constant is written with its own letters. Of two that take in
            // one name, the later one before the word counts, in its namespace.
            // A word is used as one of the three at most.
            let name = [
                (What::Constant, word),
                (What::Class, folded.as_str()),
                (What::Function, folded.as_str()),
            ]
            .into_iter()
            .filter_map(|key| {
                let all = by_name.get(&key)?;
                let before = all.partition_point(|name| name.within.start <= at);
                all.get(before.checked_sub(1)?)
            })
            .find(|name| name.within.contains(&at) && self.is_used_as(at, name.what));
            if let Some(token) = name.and_then(|name| self.tokens.get(name.last)) {
                stand_for.insert(at, token.range());
            }
        }
        let mut classes: HashMap<String, Vec<(Range<usize>, bool)>> = HashMap::new();
        for name in taken.iter().filter(|name| name.what == What::Class) {
            let path = name.path.to_ascii_lowercase();
            let of_firebase = path.starts_with(FIREBASE);
            for key in [name.name.clone(), path] {
                if matches!(key.strip_prefix(FIREBASE).unwrap_or(&key), "jwt" | "key") {
                    let all = classes.entry(key).or_default();
                    all.push((name.within.clone(), of_firebase));
                }
            }
        }
        self.php = Names {
            taken,
            stand_for,
            classes,
        };
    }

    /// Whether a word is a member or the end of a longer name.
    fn is_part_of_a_name(&self, at: usize) -> bool {
        self.joined(at).is_some()
            || at
                .checked_sub(1)
                .is_some_and(|before| self.is_sign(before, "\\") || self.is_sign(before, "$"))
    }

    /// Whether a word stands where a name of this kind is used.
    fn is_used_as(&self, at: usize, what: What) -> bool {
        if self.is_part_of_a_name(at) || self.is_sign(at + 1, "\\") {
            return false;
        }
        let before = self.before(at);
        let behind = |word: &str| before.is_some_and(|before| self.is_word(before, word));
        let of_a_class = self.is_sign(at + 1, ":") && self.is_sign(at + 2, ":");
        match what {
            What::Class => of_a_class || behind("new"),
            What::Function => {
                self.is_sign(at + 1, "(")
                    && !behind("function")
                    && !behind("new")
                    // `function &name()`
                    && !before.is_some_and(|sign| {
                        self.is_sign(sign, "&")
                            && self
                                .before(sign)
                                .is_some_and(|word| self.is_word(word, "function"))
                    })
            }
            What::Constant => {
                // `f(name: 1)` names an argument.
                let is_argument = self.is_sign(at + 1, ":")
                    && before
                        .is_some_and(|sign| self.is_sign(sign, "(") || self.is_sign(sign, ","));
                !(of_a_class
                    || is_argument
                    || self.is_sign(at + 1, "(")
                    || behind("new")
                    || behind("const")
                    || behind("function"))
            }
        }
    }

    /// `use A\B;`, `use A\B as C, D;`, `use function a as b;`,
    /// `use A\{B, function c as d};`. Returns where it ends.
    fn use_of_php(&self, at: usize, taken: &mut Vec<Taken>) -> usize {
        let kind_at = |at: usize| match self.word(at) {
            // A name can begin with the word: `use Function\A;`
            _ if self.is_sign(at + 1, "\\") && self.follows_closely(at + 1) => None,
            Some(word) if word.eq_ignore_ascii_case("function") => Some(What::Function),
            Some(word) if word.eq_ignore_ascii_case("const") => Some(What::Constant),
            _ => None,
        };
        let mut place = self.next(at + 1);
        let of_all = kind_at(place);
        if of_all.is_some() {
            place += 1;
        }
        let end = self.tokens.len().min(at + MOST_IN_A_USE);
        let from = taken.len();
        let mut group = String::new();
        let mut path = String::new();
        let mut last = None;
        let mut alias = None;
        let mut renamed = false;
        let mut what = of_all.unwrap_or(What::Class);
        // Whether the statement was read to its end
        let mut whole = false;
        while place < end {
            match self.kind(place) {
                Some(Kind::Word) if self.is_word(place, "as") && !path.is_empty() => renamed = true,
                Some(Kind::Word) if renamed => alias = Some(place),
                Some(Kind::Word) if path.is_empty() && kind_at(place).is_some() => {
                    what = kind_at(place).unwrap_or(what);
                }
                Some(Kind::Word) => {
                    path.push_str(self.text(place));
                    last = Some(place);
                }
                Some(Kind::LineEnd) => {}
                Some(Kind::Sign) => match self.text(place) {
                    "\\" => {
                        if !path.is_empty() {
                            path.push('\\');
                        }
                    }
                    "{" => group = std::mem::take(&mut path),
                    sign @ ("," | ";" | "}") => {
                        if let Some(last) = last.take().filter(|_| !path.is_empty()) {
                            let name = self.text(alias.unwrap_or(last));
                            taken.push(Taken {
                                what,
                                name: if what == What::Constant {
                                    name.to_string()
                                } else {
                                    name.to_ascii_lowercase()
                                },
                                path: format!("{group}{path}"),
                                last,
                                within: 0..usize::MAX,
                            });
                        }
                        path.clear();
                        alias = None;
                        renamed = false;
                        what = of_all.unwrap_or(What::Class);
                        if sign == ";" {
                            whole = true;
                            break;
                        }
                    }
                    _ => break,
                },
                _ => break,
            }
            place += 1;
        }
        if !whole {
            taken.truncate(from);
            return at;
        }
        for name in taken.iter_mut().skip(from) {
            name.within.start = place;
        }
        place
    }

    /// Whether the program takes in a class whose name begins so.
    pub(super) fn takes_in_class_of_php(&self, names: &[&str]) -> bool {
        let begins = names.join("\\");
        self.php.taken.iter().any(|name| {
            name.what == What::Class
                && name
                    .path
                    .get(..begins.len())
                    .is_some_and(|path| path.eq_ignore_ascii_case(&begins))
        })
    }

    /// Whether a name in front of a class stands for the namespace of
    /// firebase/php-jwt: `JWT` itself, or `FJ` with `use Firebase\JWT as FJ;`.
    pub(super) fn is_space_of_firebase(&self, space: &str) -> bool {
        space.eq_ignore_ascii_case("jwt")
            || self.php.taken.iter().any(|name| {
                name.what == What::Class
                    && name.name.eq_ignore_ascii_case(space)
                    && name
                        .path
                        .eq_ignore_ascii_case(FIREBASE.trim_end_matches('\\'))
            })
    }

    /// Whether `JWT` or `Key` at the start of a name is a class of
    /// firebase/php-jwt (`Some(true)`) or another one (`Some(false)`), where
    /// the lines with `use` say so.
    pub(super) fn is_class_of_firebase(&self, start: usize) -> Option<bool> {
        if self.php.stand_for.contains_key(&start) {
            return Some(true);
        }
        if self.is_from_outside(start) || self.is_sign(start + 1, "\\") {
            return None;
        }
        let word = self.word(start)?;
        let word = word.to_ascii_lowercase();
        if !matches!(word.as_str(), "jwt" | "key") {
            return None;
        }
        // The namespaces follow each other: the first one that has not ended.
        let class = |name: &str| {
            let all = self.php.classes.get(name)?;
            let ended = all.partition_point(|(within, _)| within.end <= start);
            all.get(ended).filter(|(within, _)| within.contains(&start))
        };
        if let Some((_, of_firebase)) = class(&word) {
            return Some(*of_firebase);
        }
        // Taken in under another name: this one is a class of the program.
        class(&format!("{FIREBASE}{word}"))
            .is_some()
            .then_some(false)
    }
}

#[cfg(test)]
mod tests {
    use crate::readers::tests::scan;

    /// What a file of JWT says, by its line.
    fn lines(text: &str) -> Vec<(String, Option<u32>)> {
        let found = scan("a.php", text.as_bytes().to_vec());
        let place = |a: &crate::model::Asset| a.occurrences.first().and_then(|o| o.line);
        let mut all: Vec<_> = found
            .assets
            .iter()
            .map(|a| (a.name.clone(), place(a)))
            .collect();
        all.sort();
        all
    }

    /// Of two lines that take in one name the later one counts, up to the next
    /// namespace, and only a name that is known stands for something.
    #[test]
    fn a_name_that_is_taken_in_twice_counts_where_it_stands() {
        let text = "<?php\nnamespace A;\nuse function sha1 as f;\nf(1);\nuse function md5 as f;\n\
                    f(2);\nnamespace B;\nf(3);\nuse function crc as f;\nuse function sha1 as f;\nf(4);\n";
        let names: Vec<_> = lines(text)
            .into_iter()
            .map(|(name, line)| (name.replace('-', ""), line))
            .collect();
        assert_eq!(
            names,
            [
                ("MD5".to_string(), Some(6)),
                ("SHA1".to_string(), Some(4)),
                ("SHA1".to_string(), Some(11))
            ]
        );
    }

    #[test]
    fn many_names_cost_time_in_step_with_the_file() {
        let start = crate::worktime::used();
        for part in [
            "use App\\Hash;\n",
            "use function md5 as f; f(1);\n",
            "use Firebase\\JWT\\JWT; JWT::encode($a, $b, 'HS256');\n",
            "namespace A; use Firebase\\JWT\\JWT as T; new JWT($a);\n",
        ] {
            lines(&format!("<?php\n{}", part.repeat(8_000)));
        }
        let used = crate::worktime::used() - start;
        assert!(used.as_secs() < 60, "{used:?}");
    }
}
