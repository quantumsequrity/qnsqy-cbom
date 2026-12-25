//! Names that are given constants of libraries and that nothing ever takes.
//!
//! A name that only one function knows, or only one file, can be looked at
//! wherever it is able to stand. Where each of these places only gives it a
//! value, no call can get one of the values, and none is reported. Every other
//! place counts as a use, also one that is not understood: a use that is
//! missed is worse than a line too many.
//!
//! Sources:
//! * C11 (ISO/IEC 9899:2011, draft N1570), 6.2.1 "Scopes of identifiers",
//!   6.2.2 "Linkages of identifiers", 6.5.16 "Assignment operators" and 6.8.3
//!   "Expression and null statements": the value of an assignment that is a
//!   statement is given up. GCC manual, "Statement Expressions": the last
//!   statement in `({ ... })` is a value.
//! * The working draft of C++, \[dcl.ref\]: what is given to a reference is
//!   given to the object behind it.
//! * The C# standard (ECMA-334), "Declared accessibility" and "Reference
//!   variables".
//! * "The Swift Programming Language", chapters "Declarations" (observers of a
//!   variable), "Expressions" (an assignment has no value) and "Access
//!   Control" (`private(set)` is about setting alone).
//! * Embarcadero, RAD Studio, "Programs and Units (Delphi)": what the part
//!   `implementation` declares is private to the unit.
//! * C11, 6.10.1 "Conditional inclusion", 6.10.2 "Source file inclusion" and
//!   6.10.3.3 "The ## operator"; Embarcadero, "Include file (Delphi)"; Free
//!   Pascal, "Programmer's Guide", "Compiler directives": one of the parts of a
//!   condition is compiled, and the text of another file stands where it is
//!   taken in.

use std::cell::{OnceCell, RefCell};
use std::collections::{HashMap, HashSet};
use std::ops::Range;

use super::constants::Taker;
use super::split::Kind;
use super::{Code, Language};

/// How many places of one name are looked at.
const MOST_PLACES: usize = 300;
/// How far a statement and the head of a declaration are followed.
const MOST_OF_A_STATEMENT: usize = 400;
/// How many brackets and routines, one inside the other, are looked at.
const MOST_AROUND: usize = 64;
/// How many different `##` of the macros of a file are kept.
const MOST_PASTES: usize = 64;
/// How far in front of a name the words of its declaration may stand.
const MOST_IN_FRONT: usize = 40;

/// What is gathered of a file when it is first asked for.
#[derive(Default)]
pub(super) struct NeverTaken {
    /// By the place of a declaration: whether each place of the name only
    /// gives it a value
    only_set: RefCell<HashMap<usize, bool>>,
    /// The same for Pascal, by the name in small letters and the routine
    /// around the place that is asked for
    only_set_in_pascal: RefCell<HashMap<(String, Option<usize>), bool>>,
    /// What the macros of a file of C put into its functions
    of_macros: OnceCell<Macros>,
    routines: OnceCell<Routines>,
    /// Where another file is taken in, and where a condition of the compiler
    /// stands whose parts do not close what they open
    open_places: OnceCell<Vec<usize>>,
    /// Whether a block of the file has no end
    has_an_open_block: OnceCell<bool>,
}

/// The words in the macros of a file of C.
#[derive(Default)]
struct Macros {
    words: HashSet<String>,
    /// The two sides of each `##`; an argument can be any text
    pastes: HashSet<(String, String)>,
}

impl Macros {
    fn has(&self, name: &str) -> bool {
        self.words.contains(name)
            || self.pastes.iter().any(|(first, last)| {
                name.len() >= first.len() + last.len()
                    && name.starts_with(first.as_str())
                    && name.ends_with(last.as_str())
            })
    }
}

/// What a directive of the compiler does.
#[derive(Clone, Copy, PartialEq)]
enum Directive {
    If,
    Else,
    End,
    TakesIn,
}

/// The procedures and functions of a file of Pascal.
#[derive(Default)]
struct Routines {
    /// From the word `procedure` to the `end` of the body
    all: Vec<Range<usize>>,
    /// For each token the number of the innermost one around it
    around: Vec<Option<usize>>,
    /// Where one begins that has no such end
    cut: Vec<usize>,
    /// Where the part begins whose names only this file knows
    own_part: Option<usize>,
}

/// A part of a program of Pascal that has not ended yet.
#[derive(Clone, Copy, PartialEq)]
enum Part {
    Routine(usize),
    /// `begin`, `try`, `case`, `asm`
    Block,
    /// `record`, `class`
    Type,
}

impl Routines {
    fn around(&self, at: usize) -> Option<usize> {
        self.around.get(at).copied().flatten()
    }
}

impl Code<'_> {
    /// Whether nothing takes the value that a name is given: only this file,
    /// or only a function of it, knows the name, and wherever it stands there
    /// it is declared or given a value.
    pub(super) fn is_never_taken(&self, taker: Taker) -> bool {
        let Taker::Name(name) = taker else {
            return false;
        };
        if self.is_joint_before(name) {
            return false;
        }
        if self.language == Language::Pascal {
            // `var name: ALG_ID := CALG_MD5;`
            return self.is_never_taken_in_pascal(self.typed_name(name).unwrap_or(name));
        }
        let declared = self.declares_at(name);
        if declared && self.places_of_word(self.text(name)).len() == 1 {
            return !self.has_observers(name)
                && !self.a_macro_has(name)
                && if self.is_in_a_body(name) {
                    self.block_of(name)
                        .is_some_and(|block| self.is_all_here(name, &block))
                } else {
                    self.only_this_file_knows(name) && self.is_the_file_all_here(name)
                };
        }
        let Some((declaration, scope)) = self.declaration_of(name, declared) else {
            return false;
        };
        let known = self
            .never_taken
            .only_set
            .borrow()
            .get(&declaration)
            .copied();
        known.unwrap_or_else(|| {
            let of_a_function = self.is_in_a_body(declaration);
            let is_never = if of_a_function {
                self.is_all_here(declaration, &scope) && self.is_only_set(declaration, &scope, true)
            } else {
                self.only_this_file_knows(declaration)
                    && self.is_the_file_all_here(declaration)
                    && self.is_only_set(declaration, &(0..self.tokens.len()), false)
            };
            self.never_taken
                .only_set
                .borrow_mut()
                .insert(declaration, is_never);
            is_never
        })
    }

    /// Whether a name that is declared outside of the functions counts in this
    /// file only.
    fn only_this_file_knows(&self, name: usize) -> bool {
        match self.language {
            // A header is a part of other files, and a `static` member of a
            // class counts wherever the class does. A `const` of C++ does not
            // tell: a header can have declared it `extern` before.
            Language::C => {
                !self.in_a_header
                    && !self.is_in_a_class(name)
                    && (self.has_in_front(name, &["static"])
                        || self.is_in_a_namespace_without_a_name(name))
            }
            Language::Swift => self.has_in_front(name, &["private", "fileprivate"]),
            // "The default accessibility of members is private": but a class
            // can go on in another file.
            Language::CSharp => {
                self.has_in_front(name, &["private"])
                    && !self.has_in_front(name, &["protected"])
                    && self.places_of_word("partial").is_empty()
            }
            _ => false,
        }
    }

    /// Whether a place stands in the body of a function, and it can be told
    /// that none of the brackets around it is that of a type or of a module:
    /// `struct __attribute__((packed)) One {`, `MODULE_BEGIN {`.
    fn is_in_a_body(&self, at: usize) -> bool {
        if !self.is_in_a_function(at) {
            return false;
        }
        let mut place = at;
        let mut has_arguments = false;
        for _ in 0..MOST_AROUND {
            // Outside of the type that the function belongs to nothing changes.
            let open = self
                .is_in_a_function(place)
                .then(|| self.open_at(place))
                .flatten();
            let Some(open) = open else {
                // The outermost bracket is the body of the function.
                return has_arguments || self.language != Language::C;
            };
            place = open;
            if !self.is_sign(open, "{") || !self.is_in_a_function(open + 1) {
                continue;
            }
            match self.head_of_a_block(open) {
                Some(brackets) => has_arguments = brackets,
                None => return false,
            }
        }
        false
    }

    /// Whether round brackets stand in the head of a block. `None` for the
    /// head of a type or of a module.
    fn head_of_a_block(&self, open: usize) -> Option<bool> {
        let mut has_arguments = false;
        let mut of_a_type = false;
        let mut of_a_function = false;
        let ends_with_brackets = self
            .before(open)
            .is_some_and(|sign| self.is_sign(sign, ")"));
        let mut at = open;
        for _ in 0..MOST_OF_A_STATEMENT {
            let Some(before) = self.before(at) else {
                break;
            };
            at = before;
            if self.has_sign(at, &[";", "{", "}", "#"]) {
                break;
            }
            if self.is_sign(at, ")") {
                has_arguments = true;
                at = self.opens(at).unwrap_or(at);
                continue;
            }
            match self.word(at) {
                Some("func" | "init" | "subscript") => of_a_function = true,
                Some(
                    "struct" | "class" | "union" | "enum" | "namespace" | "record" | "interface"
                    | "implementation" | "extension" | "actor" | "protocol",
                ) => of_a_type = true,
                _ => {}
            }
        }
        let is_a_function = match self.language {
            // `struct one *f(void) {`
            Language::C => ends_with_brackets,
            Language::Swift => of_a_function,
            _ => false,
        };
        (!of_a_type || is_a_function).then_some(has_arguments)
    }

    /// Whether one of the words stands in the declaration in front of a name.
    fn has_in_front(&self, name: usize, words: &[&str]) -> bool {
        for place in (name.saturating_sub(MOST_IN_FRONT)..name).rev() {
            if let Some(word) = self.word(place) {
                // `private(set) var name` can be read everywhere.
                if words.contains(&word) && !self.is_sign(place + 1, "(") {
                    return true;
                }
            } else if self.kind(place) == Some(Kind::LineEnd)
                || self.has_sign(place, &[";", "{", "}", "#"])
            {
                return false;
            }
        }
        false
    }

    fn has_sign(&self, at: usize, signs: &[&str]) -> bool {
        signs.iter().any(|sign| self.is_sign(at, sign))
    }

    /// The places of a name in a part of the file. `None` for too many.
    fn places_in(&self, name: usize, part: &Range<usize>) -> Option<Vec<usize>> {
        let name = self.name_at(name);
        let places = self.places_of_word(&name);
        let place = |at: &u32| usize::try_from(*at).unwrap_or(usize::MAX);
        let first = places.partition_point(|at| place(at) < part.start);
        let found: Vec<usize> = places
            .iter()
            .skip(first)
            .map(place)
            .take_while(|at| *at < part.end)
            .take(MOST_PLACES + 1)
            .collect();
        (found.len() <= MOST_PLACES).then_some(found)
    }

    /// The declaration that a name belongs to, and the block in which it
    /// counts: the innermost around the name.
    fn declaration_of(&self, name: usize, declared: bool) -> Option<(usize, Range<usize>)> {
        if declared {
            return self
                .declares_a_variable(name)
                .and_then(|_| Some((name, self.block_of(name)?)));
        }
        if !self.is_a_statement_that_sets(name) {
            return None;
        }
        self.places_in(name, &(0..name))?
            .into_iter()
            .filter(|at| self.declares_a_variable(*at).is_some())
            .filter_map(|at| Some((at, self.block_of(at)?)))
            .filter(|(_, block)| block.contains(&name))
            .min_by_key(|(at, block)| (block.len(), *at))
    }

    /// Whether each place of a name in its scope declares it or gives it a
    /// value.
    fn is_only_set(&self, declaration: usize, scope: &Range<usize>, of_a_function: bool) -> bool {
        !self.a_macro_has(declaration)
            && self.places_in(declaration, scope).is_some_and(|places| {
                places.into_iter().all(|at| {
                    if at == declaration {
                        return true;
                    }
                    // `ctx->name` is no variable of a function.
                    if self.is_joint_before(at) {
                        return of_a_function;
                    }
                    // `RETURN name;` looks like a declaration without a value,
                    // but not in Swift.
                    self.declares_a_variable(at)
                        .is_some_and(|has_a_value| has_a_value || self.language == Language::Swift)
                        || self.is_a_statement_that_sets(at)
                })
            })
    }

    /// Whether a declaration stands at a place.
    fn declares_at(&self, at: usize) -> bool {
        // `#ifdef OLD`: that word is no type of the name in the next line.
        let is_behind_a_directive =
            self.language != Language::Swift && self.behind_directives(at) != at;
        !is_behind_a_directive
            && if self.language == Language::CSharp {
                self.is_typed(at)
            } else {
                self.declares_name(at, false)
            }
    }

    /// Whether a place declares a variable that keeps its value for itself,
    /// and if so, whether it gives it one.
    fn declares_a_variable(&self, at: usize) -> Option<bool> {
        // What is given to these goes to another place, or they are no
        // declarations.
        const ELSEWHERE: [&str; 8] = [
            "extern",
            "ref",
            "in",
            "out",
            "typedef",
            "co_return",
            "co_yield",
            "co_await",
        ];
        let is_declared = !self.is_joint_before(at) && self.declares_at(at);
        let is_another = self.before(at).is_some_and(|sign| self.is_sign(sign, "&"))
            || self.has_in_front(at, &ELSEWHERE)
            || self.has_observers(at);
        if !is_declared || is_another {
            return None;
        }
        let next = at + 1;
        if self.is_sign(next, "=") {
            return Some(true);
        }
        // An argument of a function or a place of a pattern is none.
        let is_whole = self.is_in_a_block(at)
            && if self.language == Language::Swift {
                self.is_sign(next, ":")
            } else {
                self.has_sign(next, &[";", ","]) && self.ends_with_a_semicolon(next)
            };
        is_whole.then_some(false)
    }

    /// Whether the innermost bracket around a place is that of a block.
    fn is_in_a_block(&self, at: usize) -> bool {
        self.open_at(at).is_none_or(|open| self.is_sign(open, "{"))
    }

    /// Whether a statement goes on from here to a `;`, and not to the end of
    /// a list: `new S { name = CALG_MD5 }`.
    fn ends_with_a_semicolon(&self, from: usize) -> bool {
        let mut at = from;
        for _ in 0..MOST_OF_A_STATEMENT {
            if self.is_sign(at, ";") {
                return true;
            }
            if self.has_sign(at, &["(", "[", "{"]) {
                match self.closes(at) {
                    Some(close) => at = close,
                    None => return false,
                }
            } else if self.kind(at).is_none() || self.has_sign(at, &[")", "]", "}"]) {
                return false;
            }
            at += 1;
        }
        false
    }

    /// `name = value;` in a function, as a statement of its own: nothing takes
    /// the value there.
    fn is_a_statement_that_sets(&self, at: usize) -> bool {
        if !self.is_sign(at + 1, "=") || self.is_sign(at + 2, "=") {
            return false;
        }
        let Some(open) = self.open_at(at).filter(|open| self.is_sign(*open, "{")) else {
            return false;
        };
        if self.language == Language::Swift {
            return true;
        }
        // `({ name = value; })` of GCC is a value.
        let is_a_value = self.language == Language::C
            && self
                .before(open)
                .is_some_and(|sign| self.is_sign(sign, "("));
        if is_a_value || !self.ends_with_a_semicolon(at + 2) {
            return false;
        }
        let Some(before) = self.before(self.behind_directives(at)) else {
            return false;
        };
        match self.word(before) {
            Some(word) => matches!(word, "else" | "do"),
            // `if (old) name = ...`, `case 1: name = ...`
            None => {
                self.has_sign(before, &[";", "{", "}", ")"])
                    || (self.is_sign(before, ":") && !self.is_the_other_value(before))
            }
        }
    }

    /// The first `#` of the lines `#if`, `#else`, `#endif` that stand in front
    /// of a place, or the place itself.
    fn behind_directives(&self, at: usize) -> usize {
        let mut place = at;
        for _ in 0..MOST_IN_FRONT {
            let Some(end) = self.before(place) else {
                break;
            };
            let line = self.line(end);
            if line == self.line(place) {
                break;
            }
            let Some(sign) = (end.saturating_sub(MOST_OF_A_STATEMENT)..=end)
                .rev()
                .take_while(|at| self.line(*at) == line)
                .find(|at| {
                    self.is_sign(*at, "#")
                        && self.word(*at + 1).is_some_and(|word| {
                            matches!(
                                word,
                                "if" | "ifdef"
                                    | "ifndef"
                                    | "elif"
                                    | "else"
                                    | "endif"
                                    | "pragma"
                                    | "region"
                                    | "endregion"
                            )
                        })
                })
            else {
                break;
            };
            place = sign;
        }
        place
    }

    /// Whether code runs when a variable of Swift is set or read:
    /// `var name = value { willSet { use(newValue) } }`.
    fn has_observers(&self, at: usize) -> bool {
        if self.language != Language::Swift {
            return false;
        }
        let mut place = at + 1;
        for _ in 0..MOST_IN_FRONT {
            if self.is_sign(place, "{") {
                let first = self.next(place + 1);
                return self.word(first).is_some_and(|word| {
                    matches!(
                        word,
                        "willSet" | "didSet" | "get" | "set" | "mutating" | "nonmutating"
                    )
                });
            }
            if self.has_sign(place, &["(", "["]) {
                place = self.closes(place).unwrap_or(place);
            } else if self.kind(place) == Some(Kind::LineEnd) {
                if !self.is_sign(self.next(place), "{") {
                    return false;
                }
            } else if self.kind(place).is_none() || self.has_sign(place, &[";", "}", ")"]) {
                return false;
            }
            place += 1;
        }
        false
    }

    /// Whether a macro of a file of C can put a name into a function.
    fn a_macro_has(&self, name: usize) -> bool {
        self.language == Language::C && self.macros_of_c().has(self.text(name))
    }

    /// The words in the bodies of the macros of a file of C, without those
    /// that a macro takes as its arguments.
    fn macros_of_c(&self) -> &Macros {
        self.never_taken.of_macros.get_or_init(|| {
            let mut all = Macros::default();
            let mut at = 0;
            while at < self.tokens.len() {
                at += 1;
                if !self.is_word(at, "define") || !self.is_sign(at - 1, "#") {
                    continue;
                }
                let open = at + 2;
                let has_arguments = self.is_sign(open, "(") && self.follows_closely(open);
                let close = has_arguments.then(|| self.closes(open)).flatten();
                let arguments: HashSet<&str> = (open..close.unwrap_or(open))
                    .filter_map(|at| self.word(at))
                    .collect();
                let side = |at: usize| {
                    self.word(at).map(|word| {
                        if arguments.contains(word) {
                            String::new()
                        } else {
                            word.to_string()
                        }
                    })
                };
                at = close.unwrap_or(at + 1) + 1;
                while self.kind(at).is_some_and(|kind| kind != Kind::LineEnd) {
                    if let Some(word) = self.word(at).filter(|word| !arguments.contains(word)) {
                        all.words.insert(word.to_string());
                    }
                    if self.is_sign(at, "#") && self.is_sign(at + 1, "#") {
                        if let (Some(first), Some(last)) = (side(at - 1), side(at + 2)) {
                            // Of too many each can be any name.
                            all.pastes.insert(if all.pastes.len() < MOST_PASTES {
                                (first, last)
                            } else {
                                (String::new(), String::new())
                            });
                        }
                    }
                    at += 1;
                }
            }
            all
        })
    }

    // ---- what the text of this file leaves open

    /// Whether the rest of the part in which a name counts stands here:
    /// nothing is taken in from another file, and the block ends where it
    /// seems to, whichever part of a condition is compiled.
    fn is_all_here(&self, declaration: usize, scope: &Range<usize>) -> bool {
        let places = self
            .never_taken
            .open_places
            .get_or_init(|| self.gathered_open_places());
        let next = places.partition_point(|at| *at <= declaration);
        places.get(next).is_none_or(|at| *at >= scope.end)
    }

    /// The same for a name that counts in the whole file: the file is not cut
    /// off inside of a block either.
    fn is_the_file_all_here(&self, declaration: usize) -> bool {
        let has_an_open_block = *self.never_taken.has_an_open_block.get_or_init(|| {
            (0..self.tokens.len()).any(|at| self.is_sign(at, "{") && self.closes(at).is_none())
        });
        // A place behind the last token counts too.
        !has_an_open_block && self.is_all_here(declaration, &(0..usize::MAX))
    }

    fn gathered_open_places(&self) -> Vec<usize> {
        let directives = match self.language {
            Language::C | Language::CSharp => self.directives_with_a_sign(),
            Language::Pascal => self.directives_of_pascal(),
            _ => Vec::new(),
        };
        let mut found = Vec::new();
        // For each open condition its directives, how many blocks the part so
        // far opens more than it closes, and whether this differed from none
        // at the end of a part.
        let mut open: Vec<(Vec<usize>, i64, bool)> = Vec::new();
        let mut last = 0;
        for (at, directive) in directives {
            if directive == Directive::TakesIn {
                found.push(at);
                continue;
            }
            if let Some((places, opened, is_uneven)) = open.last_mut() {
                *opened += self.opened_in(last..at);
                if directive != Directive::If {
                    *is_uneven |= *opened != 0;
                    *opened = 0;
                    places.push(at);
                }
            }
            match directive {
                Directive::If => open.push((vec![at], 0, false)),
                Directive::End => {
                    if let Some((places, _, true)) = open.pop() {
                        found.extend(places);
                    }
                }
                _ => {}
            }
            last = at;
        }
        // A condition without an end.
        found.extend(open.into_iter().flat_map(|(places, ..)| places));
        found.sort_unstable();
        found
    }

    /// How many blocks a part of the file opens more than it closes.
    fn opened_in(&self, part: Range<usize>) -> i64 {
        part.map(|at| {
            if self.language != Language::Pascal {
                return i64::from(self.is_sign(at, "{")) - i64::from(self.is_sign(at, "}"));
            }
            let word = self.word(at).filter(|_| !self.is_joint_before(at));
            match word.map(str::to_ascii_lowercase).as_deref() {
                Some("begin" | "try" | "case" | "asm" | "record") => 1,
                Some("end") => -1,
                _ => 0,
            }
        })
        .sum()
    }

    /// `#if`, `#else`, `#endif` and `#include` of C, and those of C#.
    fn directives_with_a_sign(&self) -> Vec<(usize, Directive)> {
        (0..self.tokens.len())
            .filter(|at| self.is_sign(*at, "#"))
            .filter_map(|at| {
                let directive = match self.word(at + 1)? {
                    "if" | "ifdef" | "ifndef" => Directive::If,
                    "elif" | "elifdef" | "elifndef" | "else" => Directive::Else,
                    "endif" => Directive::End,
                    "include" | "include_next" | "import" if self.language == Language::C => {
                        Directive::TakesIn
                    }
                    _ => return None,
                };
                Some((at, directive))
            })
            .collect()
    }

    /// `{$IFDEF Old}`, `(*$ELSE*)` and `{$I other.inc}` of Pascal, each with
    /// the token behind it. They stand between the tokens, as comments do.
    fn directives_of_pascal(&self) -> Vec<(usize, Directive)> {
        let mut found = Vec::new();
        let mut from = 0;
        for at in 0..=self.tokens.len() {
            let token = self.tokens.get(at);
            let to = token.map_or(self.data.len(), super::split::Token::start);
            let mut rest = self.data.get(from..to).unwrap_or_default();
            from = token.map_or(to, super::split::Token::end);
            while !rest.is_empty() {
                let (skipped, end): (usize, &[u8]) = if rest.starts_with(b"//") {
                    (2, b"\n")
                } else if rest.starts_with(b"{") {
                    (1, b"}")
                } else if rest.starts_with(b"(*") {
                    (2, b"*)")
                } else {
                    rest = rest.get(1..).unwrap_or_default();
                    continue;
                };
                let inside = rest.get(skipped..).unwrap_or_default();
                let length = crate::parse::pem::find(inside, end).unwrap_or(inside.len());
                let text = inside.get(..length).unwrap_or_default();
                if let Some(directive) = text.strip_prefix(b"$").and_then(directive_of_pascal) {
                    found.push((at, directive));
                }
                rest = inside.get(length + end.len()..).unwrap_or_default();
            }
        }
        found
    }

    // ---- Pascal

    /// The same for Pascal, whose variables are declared in front of the block
    /// that uses them.
    fn is_never_taken_in_pascal(&self, name: usize) -> bool {
        let key = (self.name_at(name), self.routines().around(name));
        let known = self
            .never_taken
            .only_set_in_pascal
            .borrow()
            .get(&key)
            .copied();
        known.unwrap_or_else(|| {
            let is_never = self.is_only_set_in_pascal(name);
            self.never_taken
                .only_set_in_pascal
                .borrow_mut()
                .insert(key, is_never);
            is_never
        })
    }

    fn is_only_set_in_pascal(&self, name: usize) -> bool {
        let routines = self.routines();
        let Some(places) = self.places_in(name, &(0..self.tokens.len())) else {
            return false;
        };
        let declared: Vec<usize> = places
            .iter()
            .copied()
            .filter(|at| self.declares_in_pascal(*at))
            .collect();
        let is_only_set = |part: &Range<usize>, of_a_function: bool| {
            let has = |word: &str| {
                self.places_of_word(word)
                    .iter()
                    .filter_map(|at| usize::try_from(*at).ok())
                    .any(|at| part.contains(&at))
            };
            // In `with list do name := value` it can be a field of the list.
            let first = declared.iter().find(|at| part.contains(at));
            let end = if of_a_function { part.end } else { usize::MAX };
            !has("with")
                && first.is_some_and(|first| self.is_all_here(*first, &(0..end)))
                && !routines.cut.iter().any(|at| part.contains(at))
                && places.iter().filter(|at| part.contains(at)).all(|at| {
                    declared.contains(at)
                        || (of_a_function && self.is_joint_before(*at))
                        || self.sets_in_pascal(*at)
                })
        };
        // The innermost routine around the name that declares it.
        let homes: Vec<Option<usize>> = declared.iter().map(|at| routines.around(*at)).collect();
        let mut place = name;
        for _ in 0..MOST_AROUND {
            let Some(number) = routines.around(place) else {
                break;
            };
            let Some(routine) = routines.all.get(number) else {
                break;
            };
            if homes.contains(&Some(number)) {
                return is_only_set(routine, true);
            }
            let Some(outside) = routine.start.checked_sub(1) else {
                break;
            };
            place = outside;
        }
        // A variable of the part `implementation`, or of a program.
        routines.own_part.is_some_and(|from| {
            declared
                .iter()
                .zip(&homes)
                .any(|(at, home)| *at > from && home.is_none())
                && is_only_set(&(0..self.tokens.len()), false)
        })
    }

    /// `name := value`, and not the counter of `for`.
    fn sets_in_pascal(&self, at: usize) -> bool {
        self.is_sign(at + 1, ":")
            && self.is_sign(at + 2, "=")
            && self.open_at(at).is_none()
            && !self.is_joint_before(at)
            && !self.has_word_before(at, &["for"])
    }

    fn has_word_before(&self, at: usize, words: &[&str]) -> bool {
        self.before(at)
            .and_then(|before| self.word(before))
            .is_some_and(|word| words.iter().any(|known| word.eq_ignore_ascii_case(known)))
    }

    /// Whether a place declares a variable of Pascal: `var one, name: ALG_ID;`,
    /// also between the statements of a block, or a constant.
    fn declares_in_pascal(&self, at: usize) -> bool {
        let begins = self.has_word_before(at, &["var", "const"])
            || self
                .before(at)
                .is_some_and(|sign| self.has_sign(sign, &[";", ","]));
        // In brackets it is an argument.
        if !begins || !self.has_sign(at + 1, &[":", ",", "="]) || self.open_at(at).is_some() {
            return false;
        }
        // Behind `;` in a block it is a statement.
        let is_new = (at.saturating_sub(MOST_OF_A_STATEMENT)..at)
            .rev()
            .find_map(|place| {
                let word = self.word(place)?.to_ascii_lowercase();
                match word.as_str() {
                    "var" => Some(!self.is_sign(at + 1, "=")),
                    "const" => Some(!self.is_sign(at + 1, ",")),
                    "begin" | "end" | "type" | "threadvar" | "label" | "record" | "class"
                    | "object" | "interface" | "procedure" | "function" | "then" | "else"
                    | "do" | "of" | "try" | "finally" | "except" | "repeat" | "until"
                    | "resourcestring" | "case" | "property" | "implementation" => Some(false),
                    _ => None,
                }
            });
        if is_new != Some(true) {
            return false;
        }
        // `var name: ALG_ID absolute other;` is another variable.
        (at..at + MOST_OF_A_STATEMENT)
            .take_while(|place| self.kind(*place).is_some() && !self.is_sign(*place, ";"))
            .all(|place| {
                self.word(place)
                    .is_none_or(|word| !word.eq_ignore_ascii_case("absolute"))
            })
    }

    fn routines(&self) -> &Routines {
        self.never_taken
            .routines
            .get_or_init(|| self.gathered_routines())
    }

    /// The procedures and functions of a file of Pascal with their bodies.
    fn gathered_routines(&self) -> Routines {
        let mut found = Routines::default();
        let mut open: Vec<Part> = Vec::new();
        let mut in_interface = false;
        let mut own_part = None;
        let mut last = (0, 0);
        for at in 0..self.tokens.len() {
            if self.kind(at) != Some(Kind::LineEnd) {
                last = (last.1, at);
            }
            let Some(word) = self.word(at) else {
                continue;
            };
            let word = word.to_ascii_lowercase();
            if self.is_joint_before(at) || (in_interface && word != "implementation") {
                continue;
            }
            let is_a_type = self
                .before(at)
                .is_some_and(|sign| self.has_sign(sign, &["=", ":"]))
                || self.has_word_before(at, &["packed", "of"]);
            let top = open.last().copied();
            match word.as_str() {
                "program" | "library" if own_part.is_none() && self.before(at).is_none() => {
                    own_part = Some(at);
                }
                "interface" if !is_a_type => in_interface = true,
                "implementation" if in_interface => {
                    in_interface = false;
                    own_part = Some(at);
                }
                "procedure" | "function" | "constructor" | "destructor" | "operator"
                    if top != Some(Part::Type) && !is_a_type =>
                {
                    // Without a name it is a value: `Run(procedure begin end)`.
                    let has_a_name = self.word(self.next(at + 1)).is_some_and(|word| {
                        !["begin", "var", "const", "type", "label", "of"]
                            .iter()
                            .any(|known| word.eq_ignore_ascii_case(known))
                    });
                    if has_a_name {
                        open.push(Part::Routine(at));
                    }
                }
                // The body stands in another place.
                "forward" | "external"
                    if matches!(top, Some(Part::Routine(_)))
                        && !self.has_word_before(at, &["var"])
                        && !self.has_sign(at + 1, &[":", ","]) =>
                {
                    open.pop();
                }
                "record" if is_a_type => open.push(Part::Type),
                "class" | "object" | "interface" | "dispinterface" if is_a_type => {
                    let next = self.next(at + 1);
                    let behind = if self.is_sign(next, "(") {
                        self.closes(next).map_or(next, |close| self.next(close + 1))
                    } else {
                        next
                    };
                    let is_whole = self.is_sign(behind, ";")
                        || self
                            .word(behind)
                            .is_some_and(|word| word.eq_ignore_ascii_case("of"));
                    if !is_whole {
                        open.push(Part::Type);
                    }
                }
                "case" if top == Some(Part::Type) => {}
                "begin" | "try" | "case" | "asm" => open.push(Part::Block),
                "end" => {
                    let was_a_block = open.pop() == Some(Part::Block);
                    if let (true, Some(Part::Routine(from))) = (was_a_block, open.last().copied()) {
                        open.pop();
                        found.all.push(from..at + 1);
                    }
                }
                _ => {}
            }
        }
        found.cut = open
            .into_iter()
            .filter_map(|part| match part {
                Part::Routine(from) => Some(from),
                _ => None,
            })
            .collect();
        // Without the last `end.` the rest of the file is missing.
        let is_whole = self.is_sign(last.1, ".")
            && self
                .word(last.0)
                .is_some_and(|word| word.eq_ignore_ascii_case("end"));
        found.own_part = own_part.filter(|_| is_whole);
        found.all.sort_by_key(|routine| routine.start);
        let mut inside: Vec<(usize, usize)> = Vec::new();
        let mut next = found.all.iter().enumerate().peekable();
        for at in 0..self.tokens.len() {
            while inside.last().is_some_and(|(_, end)| *end <= at) {
                inside.pop();
            }
            if let Some((number, routine)) = next.next_if(|(_, routine)| routine.start == at) {
                inside.push((number, routine.end));
            }
            found.around.push(inside.last().map(|(number, _)| *number));
        }
        found
    }
}

/// What stands behind the `$` of a directive of Pascal. `{$I+}` is a switch,
/// and `{$I %DATE%}` a text.
fn directive_of_pascal(text: &[u8]) -> Option<Directive> {
    let length = text
        .iter()
        .take_while(|c| c.is_ascii_alphanumeric())
        .count();
    let (word, rest) = text.split_at_checked(length)?;
    let is = |known: &str| word.eq_ignore_ascii_case(known.as_bytes());
    if ["IF", "IFDEF", "IFNDEF", "IFOPT"].into_iter().any(is) {
        Some(Directive::If)
    } else if ["ELSE", "ELSEIF"].into_iter().any(is) {
        Some(Directive::Else)
    } else if ["ENDIF", "IFEND"].into_iter().any(is) {
        Some(Directive::End)
    } else {
        let file = rest.trim_ascii_start();
        let takes_in = (is("I") && file.len() < rest.len() || is("INCLUDE"))
            && !file.starts_with(b"%")
            && !file.is_empty();
        takes_in.then_some(Directive::TakesIn)
    }
}
