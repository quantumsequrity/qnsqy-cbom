//! What a function of the file gives back, and what stands in a named field
//! of a value that the file writes out.
//!
//! `static string Alg() => "DES";` and `SymmetricAlgorithm.Create(Alg())`: the
//! algorithm is DES. `var use = (Alg: "MD5", Size: 5);` and `use.Alg`: it is
//! MD5. Both are followed only where the file settles it: the name stands for
//! one function or one value in the whole file, nothing else gives it another
//! one, and the function gives back one constant. A function that chooses
//! between two, that belongs to another object, or whose name a variable or
//! an argument has as well stays open.
//!
//! Sources:
//! * C# language reference, "Expression-bodied members" and "Tuple types".
//! * "The Swift Programming Language", "Functions With an Implicit Return",
//!   "Shorthand Getter Declaration" and "Tuples".
//! * Kotlin documentation, "Single-expression functions" and "Getters and
//!   setters". Scala 3 reference and tour, "Methods": the last expression in
//!   the body is the value of the method.
//! * "The Rust Reference", "Function bodies" and "Block expressions".
//! * Ruby, `doc/syntax/methods.rdoc`, "Return Values": by default a method
//!   gives the last expression that was evaluated.
//! * MDN, "Arrow function expressions".
//! * Python, `collections.namedtuple`, `typing.NamedTuple` and `dataclasses`.
//! * C11 (N1570), 6.7.9, "Initialization": designators.

use std::ops::Range;

use super::split::Kind;
use super::{native, Code, Language};
use crate::knowledge::{functions, names};
use crate::model::{AlgorithmSpec, Family};

/// With more places of one name it is not followed.
const MOST_PLACES: usize = 300;
/// How many tokens stand between the name of a function and its body.
const MOST_OF_A_HEAD: usize = 40;
/// How many tokens a constant has: `CCAlgorithm(kCCAlgorithmDES)`.
const MOST_OF_A_CONSTANT: usize = 24;
/// How many tokens of a body are looked at.
const MOST_OF_A_BODY: usize = 400;

/// What the functions of a file with one name give back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Given {
    value: Range<usize>,
    /// Whether it is called with brackets. `None` where both ways are right.
    called: Option<bool>,
}

/// A field of a class of Python, and the value that it has by default.
type Field = (String, Option<Range<usize>>);

/// Where the value of a function stands.
enum Body {
    /// One expression from this token on
    Expression(usize),
    /// Between brackets or words, and what a body without `return` says
    Block(Range<usize>, Last),
}

/// Which expression counts in a body without `return`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Last {
    None,
    /// The one that is all of the body
    Alone,
    /// The one that stands last
    Statement,
}

/// What a place says of a name.
enum Says {
    /// It only uses the name
    Uses,
    /// It gives the name a meaning that is not followed
    Open,
    Function(Body, Option<bool>),
}

/// Words that may stand in front of a name that is used.
const BEFORE_A_USE: &[&str] = &[
    "and", "as", "await", "case", "do", "else", "elsif", "if", "in", "is", "match", "not", "or",
    "return", "switch", "then", "throw", "try", "typeof", "unless", "until", "when", "while",
    "yield",
];

/// Words that no constant has in it.
const NO_CONSTANT: &[&str] = &[
    "await", "case", "catch", "do", "else", "for", "if", "match", "new", "rescue", "switch",
    "throw", "try", "unless", "until", "when", "while", "yield", "null", "nil", "None",
];

/// Words in the name of a field that holds the name of an algorithm.
const OF_AN_ALGORITHM: &[&str] = &[
    "alg",
    "algid",
    "algo",
    "algorithm",
    "cipher",
    "cra",
    "digest",
    "enc",
    "hash",
    "hmac",
    "mac",
    "md",
];

/// Whether a field is called after an algorithm: `cipher_name`, `hashAlgo`.
fn is_for_an_algorithm(field: &str) -> bool {
    let mut words = vec![String::new()];
    let mut was_small = false;
    for letter in field.chars() {
        if letter == '_' || letter.is_ascii_uppercase() && was_small {
            words.push(String::new());
        }
        was_small = letter.is_ascii_lowercase();
        if let Some(word) = words.last_mut().filter(|_| letter != '_') {
            word.push(letter.to_ascii_lowercase());
        }
    }
    words
        .iter()
        .any(|word| OF_AN_ALGORITHM.contains(&word.as_str()))
}

impl Code<'_> {
    /// The expression that stands for a part: what the function gives back that
    /// the part calls, or what the field holds that it names.
    pub(super) fn written_elsewhere(&self, from: usize, to: usize) -> Option<Range<usize>> {
        self.given_back(from, to)
            .or_else(|| self.in_a_field(from, to))
    }

    /// An argument as the file writes it out elsewhere, or as it stands. The
    /// call says the constant then, and the line of the constant does not.
    pub(super) fn as_given(&mut self, part: &Range<usize>) -> Range<usize> {
        let mut part = part.clone();
        for _ in 0..4 {
            let inner = self.without_types(&part);
            let Some(given) = self.written_elsewhere(inner.start, inner.end) else {
                break;
            };
            self.used.extend(given.clone());
            part = given;
        }
        part
    }

    // ---- functions

    fn given_back(&self, from: usize, to: usize) -> Option<Range<usize>> {
        let follows = matches!(
            self.language,
            Language::CSharp
                | Language::Java
                | Language::Swift
                | Language::Rust
                | Language::Ruby
                | Language::JavaScript
        );
        let end = to.checked_sub(1).filter(|end| *end >= from && follows)?;
        let called = self.is_sign(end, ")");
        let last = if called {
            self.opens(end)?.checked_sub(1)?
        } else {
            end
        };
        let name = self.word(last).filter(|_| last >= from)?;
        let front: Vec<&str> = (from..last).filter_map(|at| self.word(at)).collect();
        let only_a_path = (from..last)
            .all(|at| self.word(at).is_some() || self.is_sign(at, ".") || self.is_sign(at, ":"));
        let is_own = match front.as_slice() {
            [] => from == last,
            // A method of JavaScript is no function of that name.
            _ if self.language == Language::JavaScript => false,
            ["this" | "self" | "Self"] => true,
            [class] => self.defines_type(class, from),
            _ => false,
        };
        if !is_own || !only_a_path {
            return None;
        }
        let known = self.scopes.given.borrow().get(name).cloned();
        let given = known.unwrap_or_else(|| {
            let given = self.function_named(name);
            let mut all = self.scopes.given.borrow_mut();
            all.insert(name.to_string(), given.clone());
            given
        })?;
        given
            .called
            .is_none_or(|wants| wants == called)
            .then_some(given.value)
    }

    /// The one function of a name, when all the file says that it is.
    fn function_named(&self, name: &str) -> Option<Given> {
        let places = self.places_of_word(name);
        if places.len() > MOST_PLACES {
            return None;
        }
        let mut found = None;
        for at in places.iter().map(|at| *at as usize) {
            match self.says(at) {
                Says::Uses => {}
                Says::Function(body, called) if found.is_none() => found = Some((body, called)),
                Says::Function(..) | Says::Open => return None,
            }
        }
        let (body, called) = found?;
        let value = match body {
            Body::Expression(from) => from..self.end_of_an_expression(from),
            Body::Block(block, last) => self.value_of_a_block(block, last)?,
        };
        let value = self.as_a_constant(value)?;
        Some(Given { value, called })
    }

    fn is_double_arrow(&self, at: usize) -> bool {
        self.is_sign(at, "=") && self.is_sign(at + 1, ">")
    }

    /// The `>` of `List<String>`, and not the one of an arrow.
    fn ends_a_type_in_angles(&self, at: usize) -> bool {
        let is_arrow = at
            .checked_sub(1)
            .is_some_and(|front| self.is_sign(front, "=") || self.is_sign(front, "-"));
        self.is_sign(at, ">") && !is_arrow
    }

    /// `=` alone, and not `==`, `=>` or `=~`.
    fn is_assignment(&self, at: usize) -> bool {
        self.is_sign(at, "=")
            && !["=", ">", "~"]
                .iter()
                .any(|sign| self.is_sign(at + 1, sign))
    }

    fn inside(&self, open: usize) -> Range<usize> {
        open + 1..self.closes(open).unwrap_or(open + 1)
    }

    /// The first of these signs in the head of a function, on its first level.
    fn sign_behind(&self, from: usize, signs: &[&str]) -> Option<usize> {
        let mut at = from;
        while at < from + MOST_OF_A_HEAD && at < self.tokens.len() {
            if signs.iter().any(|sign| self.is_sign(at, sign)) {
                return Some(at);
            }
            if self.is_sign(at, ";") || self.is_sign(at, "}") || self.is_sign(at, ")") {
                return None;
            }
            at = if self.is_sign(at, "(") || self.is_sign(at, "[") {
                self.closes(at)?
            } else {
                at
            } + 1;
        }
        None
    }

    fn says(&self, at: usize) -> Says {
        let before = self.before(at);
        let word = before.and_then(|before| self.word(before));
        let head = if self.is_sign(at + 1, "(") {
            self.closes(at + 1).map(|close| close + 1)
        } else {
            None
        };
        let function = match self.language {
            Language::CSharp => self.function_of_c_sharp(at, before, word, head),
            Language::Java => self.function_of_java(at, word, head),
            Language::Swift => self.function_of_swift(at, word, head),
            Language::Rust => (word == Some("fn")).then(|| {
                match head.and_then(|head| self.sign_behind(head, &["{"])) {
                    Some(open) => {
                        Says::Function(Body::Block(self.inside(open), Last::Statement), Some(true))
                    }
                    None => Says::Open,
                }
            }),
            Language::Ruby => self.function_of_ruby(at, before, word, head),
            Language::JavaScript => self.function_of_javascript(at, before, word, head),
            _ => None,
        };
        match function {
            Some(says) => says,
            None if self.gives_a_name(at, before, word) => Says::Open,
            None => Says::Uses,
        }
    }

    /// Whether a place gives the name to a variable, an argument or a field.
    fn gives_a_name(&self, at: usize, before: Option<usize>, word: Option<&str>) -> bool {
        let is_called = self.is_sign(at + 1, "(");
        let is = |sign: &str| before.is_some_and(|before| self.is_sign(before, sign));
        if self.is_assignment(at + 1) || self.is_sign(at + 1, "-") && self.is_sign(at + 2, ">") {
            return true;
        }
        let open = self.open_at(at);
        let in_front = open.and_then(|open| self.before(open));
        let is_word = |known: &[&str]| {
            in_front
                .and_then(|front| self.word(front))
                .is_some_and(|word| known.contains(&word))
        };
        if self.is_sign(at + 1, ":") && !self.is_sign(at + 2, ":") {
            // `f(alg: String)`; `{ alg: 1 }` is the name of a field.
            return open.is_none_or(|open| self.is_sign(open, "("));
        }
        // `|alg|` of Rust and Ruby
        if is("|") && !is_called {
            return true;
        }
        if let Some(open) = open.filter(|_| !is_called) {
            let close = self.closes(open).unwrap_or(open);
            let takes_names = self.is_sign(open, "(")
                && (self.is_double_arrow(close + 1)
                    || in_front
                        .and_then(|front| self.before(front))
                        .is_some_and(|front| {
                            matches!(self.word(front), Some("def" | "function" | "fun"))
                        })
                    || self.language == Language::JavaScript && self.is_sign(close + 1, "{"));
            if takes_names || is_word(&["const", "let", "var", "import", "catch", "function"]) {
                return true;
            }
        }
        match word {
            // `puts alg`
            Some(word) if self.language == Language::Ruby => {
                matches!(word, "for" | "alias" | "undef")
                    || before
                        .and_then(|name| self.before(name))
                        .is_some_and(|def| self.is_word(def, "def"))
            }
            Some(word) => !BEFORE_A_USE.contains(&word),
            None => {
                // `:alg` in `attr_accessor :alg`, and `Func<string> alg` as an
                // argument
                self.language == Language::Ruby && is(":")
                    || before.is_some_and(|before| self.ends_a_type_in_angles(before))
            }
        }
    }

    fn function_of_c_sharp(
        &self,
        at: usize,
        before: Option<usize>,
        word: Option<&str>,
        head: Option<usize>,
    ) -> Option<Says> {
        let typed = match word {
            Some(word) => word != "new" && !BEFORE_A_USE.contains(&word),
            None => before.is_some_and(|before| {
                self.is_sign(before, "]")
                    || self.is_sign(before, "?")
                    || self.ends_a_type_in_angles(before)
            }),
        };
        let after = head.unwrap_or(at + 1);
        if !typed {
            return None;
        }
        let called = Some(head.is_some());
        if self.is_double_arrow(after) {
            return Some(Says::Function(Body::Expression(after + 2), called));
        }
        if head.is_some() {
            return Some(if self.is_sign(after, "{") {
                Says::Function(Body::Block(self.inside(after), Last::None), called)
            } else {
                Says::Open
            });
        }
        // `string Alg { get => "DES"; }`
        self.is_sign(after, "{")
            .then(|| self.getter(self.inside(after), Last::None))
    }

    /// The accessor `get` of a property that has no other one.
    fn getter(&self, within: Range<usize>, last: Last) -> Says {
        let sets = |at: usize| {
            matches!(
                self.word(at),
                Some("set" | "init" | "willSet" | "didSet" | "_modify")
            )
        };
        if within.len() > MOST_OF_A_BODY || within.clone().any(sets) {
            return Says::Open;
        }
        let first = self.next(within.start);
        if !self.is_word(first, "get") {
            // Swift needs no word where nothing is set.
            return if self.language == Language::Swift {
                Says::Function(Body::Block(within, last), Some(false))
            } else {
                Says::Open
            };
        }
        if self.is_double_arrow(first + 1) {
            Says::Function(Body::Expression(first + 3), Some(false))
        } else if self.is_sign(first + 1, "{") {
            Says::Function(Body::Block(self.inside(first + 1), last), Some(false))
        } else {
            Says::Open
        }
    }

    /// Java, and Kotlin, Scala and Groovy.
    fn function_of_java(&self, at: usize, word: Option<&str>, head: Option<usize>) -> Option<Says> {
        let after = head.unwrap_or(at + 1);
        match word {
            Some("fun") => {
                let body = self.sign_behind(after, &["=", "{"]);
                Some(match body {
                    Some(body) if self.is_sign(body, "=") => {
                        Says::Function(Body::Expression(self.next(body + 1)), Some(true))
                    }
                    Some(body) => {
                        Says::Function(Body::Block(self.inside(body), Last::None), Some(true))
                    }
                    None => Says::Open,
                })
            }
            Some("def") => Some(match self.sign_behind(after, &["=", "{"]) {
                Some(body) => {
                    let from = if self.is_sign(body, "=") {
                        self.next(body + 1)
                    } else {
                        body
                    };
                    let body = if self.is_sign(from, "{") {
                        Body::Block(self.inside(from), Last::Statement)
                    } else {
                        Body::Expression(from)
                    };
                    Says::Function(body, None)
                }
                None => Says::Open,
            }),
            // `val alg: String get() = "DES"`
            Some("val") => {
                let get = (after..after + MOST_OF_A_CONSTANT)
                    .take_while(|at| !["=", ";", "{", "}"].iter().any(|s| self.is_sign(*at, s)))
                    .find(|at| self.is_word(*at, "get") && self.is_sign(at + 1, "("))?;
                let body = self.closes(get + 1)? + 1;
                Some(if self.is_assignment(body) {
                    Says::Function(Body::Expression(self.next(body + 1)), Some(false))
                } else if self.is_sign(body, "{") {
                    Says::Function(Body::Block(self.inside(body), Last::None), Some(false))
                } else {
                    Says::Open
                })
            }
            _ => {
                let before = self.before(at)?;
                let typed = match word {
                    Some(word) => word != "new" && !BEFORE_A_USE.contains(&word),
                    None => self.is_sign(before, "]") || self.ends_a_type_in_angles(before),
                };
                let head = head.filter(|_| typed)?;
                let has_a_body = self.is_sign(head, "{") || self.is_word(head, "throws");
                Some(match self.sign_behind(head, &["{"]) {
                    Some(open) if has_a_body => {
                        Says::Function(Body::Block(self.inside(open), Last::None), Some(true))
                    }
                    _ => Says::Open,
                })
            }
        }
    }

    fn function_of_swift(
        &self,
        at: usize,
        word: Option<&str>,
        head: Option<usize>,
    ) -> Option<Says> {
        match word {
            Some("func") => Some(match head.and_then(|head| self.sign_behind(head, &["{"])) {
                Some(open) => {
                    Says::Function(Body::Block(self.inside(open), Last::Alone), Some(true))
                }
                None => Says::Open,
            }),
            // `var alg: Int { kCCAlgorithmDES }`
            Some("var") if self.is_sign(at + 1, ":") => {
                let open = self.sign_behind(at + 2, &["{", "="])?;
                (self.is_sign(open, "{") && self.line(open) == self.line(at))
                    .then(|| self.getter(self.inside(open), Last::Alone))
            }
            _ => None,
        }
    }

    fn function_of_ruby(
        &self,
        at: usize,
        before: Option<usize>,
        word: Option<&str>,
        head: Option<usize>,
    ) -> Option<Says> {
        // `def self.alg`
        let of_the_class = before
            .filter(|dot| self.is_sign(*dot, "."))
            .and_then(|dot| self.before(dot))
            .and_then(|owner| self.before(owner))
            .is_some_and(|def| self.is_word(def, "def"));
        if word != Some("def") && !of_the_class {
            return None;
        }
        let from = head.unwrap_or(at + 1);
        if self.is_sign(from, "=") {
            // `def alg=(value)` sets it.
            return Some(if self.is_sign(from + 1, "(") {
                Says::Open
            } else {
                Says::Function(Body::Expression(from + 1), None)
            });
        }
        let opens = |at: usize| {
            matches!(
                self.word(at),
                Some(
                    // What the last expression is worth depends on what
                    // happened with `rescue` and `ensure`.
                    "begin"
                        | "rescue"
                        | "ensure"
                        | "case"
                        | "class"
                        | "def"
                        | "do"
                        | "for"
                        | "if"
                        | "module"
                        | "unless"
                        | "until"
                        | "while"
                )
            )
        };
        let end = (from..self.tokens.len().min(from + MOST_OF_A_BODY))
            .find(|at| self.is_word(*at, "end") || opens(*at))
            .filter(|at| self.is_word(*at, "end"));
        Some(match end {
            Some(end) => Says::Function(Body::Block(from..end, Last::Statement), None),
            None => Says::Open,
        })
    }

    fn function_of_javascript(
        &self,
        at: usize,
        before: Option<usize>,
        word: Option<&str>,
        head: Option<usize>,
    ) -> Option<Says> {
        // What an `async` function gives back is a promise.
        let block = |head: Option<usize>| {
            let open = head.and_then(|head| self.sign_behind(head, &["{"]));
            open.map_or(Says::Open, |open| {
                Says::Function(Body::Block(self.inside(open), Last::None), Some(true))
            })
        };
        match word {
            Some("function") => {
                let is_async = before
                    .and_then(|before| self.before(before))
                    .is_some_and(|before| self.is_word(before, "async"));
                Some(if is_async { Says::Open } else { block(head) })
            }
            Some("const" | "let" | "var") => {
                let equals = self.sign_behind(at + 1, &["="])?;
                let from = self.next(equals + 1);
                if self.is_word(from, "function") && self.is_sign(from + 1, "(") {
                    return Some(block(self.closes(from + 1).map(|close| close + 1)));
                }
                let arrow = if self.is_sign(from, "(") {
                    let behind = self.closes(from)? + 1;
                    // `(): string => 'md5'`
                    let typed = self.is_sign(behind, ":");
                    (behind..behind + MOST_OF_A_CONSTANT)
                        .take_while(|at| *at == behind || typed && !self.is_sign(*at, ";"))
                        .find(|at| self.is_double_arrow(*at))?
                } else {
                    Some(from + 1)
                        .filter(|at| self.word(from).is_some() && self.is_double_arrow(*at))?
                };
                let body = self.next(arrow + 2);
                Some(Says::Function(
                    if self.is_sign(body, "{") {
                        Body::Block(self.inside(body), Last::None)
                    } else {
                        Body::Expression(body)
                    },
                    Some(true),
                ))
            }
            _ => None,
        }
    }

    /// Whether an expression goes on from one line to the next.
    fn goes_on(&self, last: usize, next: usize) -> bool {
        let is = |at: usize, signs: &[&str]| signs.iter().any(|sign| self.is_sign(at, sign));
        is(last, &[".", "+", "=", "(", ",", "&", "|", "?", ":"])
            || is(next, &[".", "+", "&", "|", "?", ":"])
    }

    /// The token behind an expression that ends with its line, or before a
    /// bracket that closes around it.
    fn end_of_an_expression(&self, from: usize) -> usize {
        let mut at = from;
        while at < self.tokens.len() && at <= from + MOST_OF_A_CONSTANT {
            let ends = [";", ",", ")", "]", "}"]
                .iter()
                .any(|sign| self.is_sign(at, sign))
                || self.kind(at) == Some(Kind::LineEnd)
                || at > from && self.line(at) > self.line(at - 1) && !self.goes_on(at - 1, at);
            if ends {
                break;
            }
            let opens = self.is_sign(at, "(") || self.is_sign(at, "[") || self.is_sign(at, "{");
            at = if opens {
                self.closes(at).unwrap_or(at)
            } else {
                at
            } + 1;
        }
        at
    }

    /// The one expression that a body gives back.
    fn value_of_a_block(&self, block: Range<usize>, last: Last) -> Option<Range<usize>> {
        if block.len() > MOST_OF_A_BODY {
            return None;
        }
        let is_end = |at: usize| self.is_sign(at, ";") || self.kind(at) == Some(Kind::LineEnd);
        let mut end = block.end;
        while end > block.start && is_end(end - 1) {
            // `"MD5";` of Rust is a statement that gives nothing.
            if self.language == Language::Rust && self.is_sign(end - 1, ";") {
                let returns = block.clone().any(|at| self.is_word(at, "return"));
                if !returns {
                    return None;
                }
            }
            end -= 1;
        }
        let mut returns = (block.start..end).filter(|at| self.is_word(*at, "return"));
        let (first, second) = (returns.next(), returns.next());
        // The statements of the body on its first level.
        let mut starts = vec![self.next(block.start)];
        let mut at = block.start;
        while at < end {
            if self.is_sign(at, "(") || self.is_sign(at, "[") || self.is_sign(at, "{") {
                let close = self.closes(at).filter(|close| *close < end)?;
                if self.is_sign(at, "{") {
                    starts.push(close + 1);
                }
                at = close + 1;
                continue;
            }
            let new_line =
                at > block.start && self.line(at) > self.line(at - 1) && !self.goes_on(at - 1, at);
            if new_line {
                starts.push(at);
            }
            if is_end(at) {
                starts.push(self.next(at + 1));
            }
            at += 1;
        }
        let from = starts.iter().copied().filter(|from| *from < end).max()?;
        match (first, second) {
            (Some(at), None) => (at == from).then_some(at + 1..end),
            (Some(_), Some(_)) => None,
            (None, _) => match last {
                Last::None => None,
                Last::Alone => (from == self.next(block.start)).then_some(from..end),
                // A block that ends the body may be a choice.
                Last::Statement => {
                    let ends = end.checked_sub(1).is_some_and(|at| self.is_sign(at, "}"));
                    (!ends).then_some(from..end)
                }
            },
        }
    }

    /// An expression that is one constant, by its form.
    fn as_a_constant(&self, part: Range<usize>) -> Option<Range<usize>> {
        let Range { start, mut end } = part;
        while end > start && self.kind(end - 1) == Some(Kind::LineEnd) {
            end -= 1;
        }
        let fits = |at: usize| match self.kind(at) {
            Some(Kind::Sign) => [".", ":", "(", ")", ",", "&", "+", "\\"].contains(&self.text(at)),
            Some(Kind::Word) => !NO_CONSTANT.contains(&self.text(at)),
            Some(_) => true,
            None => false,
        };
        (start < end && end - start <= MOST_OF_A_CONSTANT && (start..end).all(fits))
            .then_some(start..end)
    }

    // ---- fields

    /// `use.Alg`, where the file writes out one value for `use`.
    fn in_a_field(&self, from: usize, to: usize) -> Option<Range<usize>> {
        let follows = matches!(
            self.language,
            Language::CSharp | Language::Swift | Language::Python | Language::C
        );
        let is_a_field = follows && to == from + 3 && self.is_sign(from + 1, ".");
        let owner = self.word(from).filter(|_| is_a_field)?;
        let field = self.text(from + 2);
        let places = self.places_of_word(owner);
        if places.len() > MOST_PLACES {
            return None;
        }
        let mut found = None;
        let mut is_handed_on = false;
        for at in places.iter().map(|at| *at as usize) {
            let before = self.before(at);
            let is = |sign: &str| before.is_some_and(|before| self.is_sign(before, sign));
            if is(".") {
                continue;
            }
            let is_lent = is("&")
                || before
                    .and_then(|before| self.word(before))
                    .is_some_and(|word| matches!(word, "ref" | "out" | "inout" | "del" | "for"));
            if self.is_sign(at + 1, ".") {
                // `use.alg = ...` of any field, and `use.alg.method()`
                if is_lent || self.is_changed(at + 3) || self.is_one_of_many_set(at, at + 3) {
                    return None;
                }
                continue;
            }
            if self.is_one_of_many_set(at, at + 1) {
                return None;
            }
            let is_set = match self.sign_behind(at + 1, &["="]) {
                // `let use: (alg: Int, size: Int) = ...`
                Some(equals) => {
                    self.is_assignment(equals) && (equals == at + 1 || self.is_sign(at + 1, ":"))
                }
                None => false,
            };
            if is_lent || is_set && found.is_some() {
                return None;
            }
            if is_set {
                found = Some(at);
            } else if self.is_an_argument_of_a_head(at) {
                return None;
            } else {
                is_handed_on = true;
            }
        }
        let at = found?;
        let equals = self.sign_behind(at + 1, &["="])?;
        let part = match self.language {
            Language::Python => self.field_of_a_record(equals + 1, field, is_handed_on),
            Language::C => self.field_of_a_structure(self.next(equals + 1), field),
            _ => self.field_of_a_tuple(at, equals, field),
        }?;
        self.as_a_constant(part)
    }

    /// `= ...`, `+= ...` or `??= ...` from this token on.
    fn is_changed(&self, at: usize) -> bool {
        let signs = ["+", "-", "*", "/", "%", "&", "|", "^", "?", "@"];
        let is_sign = |at: &usize| signs.iter().any(|sign| self.is_sign(*at, sign));
        let behind = at + (at..at + 3).take_while(is_sign).count();
        self.is_assignment(behind)
    }

    /// Whether what stands here is one of several that a line sets at once:
    /// `(use.Alg, n) = ...`, `use.alg, n = ...`.
    fn is_one_of_many_set(&self, from: usize, to: usize) -> bool {
        if let Some(open) = self.open_at(from) {
            let is_list = self.is_sign(open, "(") || self.is_sign(open, "[");
            if is_list {
                return self
                    .closes(open)
                    .is_some_and(|close| self.is_assignment(close + 1));
            }
        }
        let in_a_list = self.is_sign(to, ",")
            || self
                .before(from)
                .is_some_and(|before| self.is_sign(before, ","));
        self.language == Language::Python
            && in_a_list
            && (to..to + MOST_OF_A_HEAD)
                .take_while(|at| self.kind(*at).is_some_and(|kind| kind != Kind::LineEnd))
                .any(|at| self.is_assignment(at))
    }

    /// Whether the file can change a field of an object of Python that is
    /// there: `self.alg = ...` in a method, `setattr(use, ...)`.
    fn can_set_a_field(&self, field: &str) -> bool {
        self.has_word(&["setattr", "__setattr__", "__dict__"])
            || self
                .places_of_word(field)
                .iter()
                .map(|at| *at as usize)
                .any(|at| {
                    let of_an_object = self.before(at).is_some_and(|dot| self.is_sign(dot, "."));
                    of_an_object
                        && (self.is_changed(at + 1)
                            || self.is_one_of_many_set(at.saturating_sub(2), at + 1))
                })
    }

    /// Whether a name stands among the arguments of a function that is
    /// defined there: `def f(use):`, `void F((string, int) use)`.
    fn is_an_argument_of_a_head(&self, at: usize) -> bool {
        let before = self.before(at);
        let typed = before.is_some_and(|before| match self.word(before) {
            Some(word) => !BEFORE_A_USE.contains(&word),
            None => self.is_sign(before, ")") || self.ends_a_type_in_angles(before),
        });
        let of_a_head = self
            .open_at(at)
            .and_then(|open| self.before(open))
            .and_then(|name| self.before(name))
            .is_some_and(|def| matches!(self.word(def), Some("def" | "func")));
        typed || of_a_head || self.is_sign(at + 1, ":")
    }

    fn field_of_a_tuple(&self, at: usize, equals: usize, field: &str) -> Option<Range<usize>> {
        if !self.is_sign(equals + 1, "(") || self.is_double_arrow(self.closes(equals + 1)? + 1) {
            return None;
        }
        let parts = self.arguments(equals);
        // The name that a part has: `Alg: "MD5"`.
        let label = |part: &Range<usize>| {
            self.word(part.start)
                .filter(|_| self.is_sign(part.start + 1, ":") && !self.is_sign(part.start + 2, ":"))
        };
        // The names in the type: `(string Alg, int Size) use`, `use: (alg: Int)`.
        let of_the_type = match self.language {
            Language::CSharp => self
                .before(at)
                .filter(|close| self.is_sign(*close, ")"))
                .and_then(|close| self.opens(close)),
            _ => Some(at + 2).filter(|open| self.is_sign(at + 1, ":") && self.is_sign(*open, "(")),
        };
        let types = of_the_type
            .and_then(|open| open.checked_sub(1))
            .map(|before| self.arguments(before))
            .unwrap_or_default();
        let in_the_type = types.iter().position(|part| match self.language {
            Language::CSharp => part.len() > 1 && self.is_word(part.end - 1, field),
            _ => label(part) == Some(field),
        });
        let number = match self.language {
            Language::CSharp => field.strip_prefix("Item").and_then(|n| n.parse().ok()),
            _ => field.parse::<usize>().ok().map(|n| n + 1),
        };
        let place = parts
            .iter()
            .position(|part| label(part) == Some(field))
            .or(in_the_type)
            .or(number.and_then(|n: usize| n.checked_sub(1)))?;
        let part = parts.get(place)?;
        let named = label(part).is_some();
        Some(part.start + if named { 2 } else { 0 }..part.end)
    }

    /// `Use('md5', 5)`, `Conf(alg='md5')` and `Conf()` of Python, for a tuple
    /// with names or a class of data in the same file.
    ///
    /// An object of a class of data can be changed by whom it is handed to,
    /// unless it is frozen.
    fn field_of_a_record(
        &self,
        class: usize,
        field: &str,
        is_handed_on: bool,
    ) -> Option<Range<usize>> {
        let name = self.word(class).filter(|_| self.is_sign(class + 1, "("))?;
        let close = self.closes(class + 1)?;
        if self
            .kind(close + 1)
            .is_some_and(|kind| kind != Kind::LineEnd)
            && !self.is_sign(close + 1, ";")
        {
            return None;
        }
        let given = self.arguments(class);
        if given.iter().any(|part| self.is_sign(part.start, "*")) {
            return None;
        }
        let keyword = |part: &Range<usize>| {
            self.word(part.start)
                .filter(|_| self.is_assignment(part.start + 1))
        };
        // What defines the name, and nothing else may.
        let mut defined = None;
        for at in self.places_of_word(name).iter().map(|at| *at as usize) {
            let is_class = self.before(at).is_some_and(|b| self.is_word(b, "class"));
            let is_set = self.is_assignment(at + 1) && self.open_at(at).is_none();
            if is_class || is_set {
                if defined.is_some() {
                    return None;
                }
                defined = Some((at, is_class));
            }
        }
        let (at, is_class) = defined?;
        let fields = if is_class {
            let (fields, can_change) = self.fields_of_a_class(at)?;
            if can_change && is_handed_on || self.can_set_a_field(field) {
                return None;
            }
            fields
        } else {
            self.fields_of_a_named_tuple(at + 2)?
        };
        let place = fields.iter().position(|(name, _)| name == field)?;
        if let Some(part) = given.iter().find(|part| keyword(part) == Some(field)) {
            return Some(part.start + 2..part.end);
        }
        match given.get(place).filter(|part| keyword(part).is_none()) {
            Some(part) => Some(part.clone()),
            None => fields.get(place)?.1.clone(),
        }
    }

    /// `namedtuple('Use', ['alg', 'size'])`, `namedtuple('Use', 'alg size')`
    fn fields_of_a_named_tuple(&self, from: usize) -> Option<Vec<Field>> {
        let last = (from..from + 4).find(|at| self.is_sign(at + 1, "("))?;
        if !self.is_word(last, "namedtuple") {
            return None;
        }
        let parts = self.arguments(last);
        // With `defaults=` or `rename=` the order is not all that counts.
        let [_, names] = parts.as_slice() else {
            return None;
        };
        let texts = names.clone().filter_map(|at| self.plain_text(at));
        let mut fields = Vec::new();
        for text in texts {
            let names = text.split([',', ' ']).filter(|name| !name.is_empty());
            fields.extend(names.map(|name| (name.to_string(), None)));
        }
        let only_texts = names.clone().all(|at| {
            self.plain_text(at).is_some()
                || self.kind(at) == Some(Kind::LineEnd)
                || ["[", "]", "(", ")", ","].contains(&self.text(at))
        });
        (only_texts && fields.len() < MOST_PLACES).then_some(fields)
    }

    /// The fields of a class of data or of a `NamedTuple`, with the values that
    /// they have by default, and whether an object of it can be changed.
    fn fields_of_a_class(&self, at: usize) -> Option<(Vec<Field>, bool)> {
        // With one of these the place of a field is not its place in a call
        // (`dataclasses.field`, "init" and "kw_only").
        let moves = |at: usize| {
            matches!(
                self.word(at),
                Some("init" | "kw_only" | "KW_ONLY" | "ClassVar" | "InitVar")
            )
        };
        let parents = if self.is_sign(at + 1, "(") {
            self.arguments(at)
        } else {
            Default::default()
        };
        let is_tuple = matches!(parents.as_slice(), [one]
            if one.end.checked_sub(1).is_some_and(|last| self.is_word(last, "NamedTuple")));
        let class = self.before(at)?;
        // `@dataclass`, `@dataclasses.dataclass(frozen=True)`
        let mut last = self.before(class)?;
        if self.is_sign(last, ")") {
            last = self.before(self.opens(last)?)?;
        }
        let is_data = self.is_word(last, "dataclass")
            && (last.saturating_sub(3)..last).any(|at| self.is_sign(at, "@"));
        if !is_tuple && !(is_data && parents.is_empty()) || (last..class).any(moves) {
            return None;
        }
        let is_frozen = (last..class).any(|at| {
            self.is_word(at, "frozen") && self.is_sign(at + 1, "=") && self.is_word(at + 2, "True")
        });
        let colon = self.sign_behind(at + 1, &[":"])?;
        let mut fields = Vec::new();
        let mut from = self.next(colon + 1);
        while fields.len() < MOST_PLACES {
            // A text that describes the class
            if self.kind(from) == Some(Kind::Text) {
                from = self.next(from + 1);
                continue;
            }
            let Some(name) = self.word(from).filter(|_| self.is_sign(from + 1, ":")) else {
                break;
            };
            let mut end = from;
            let mut equals = None;
            while end < self.tokens.len() && self.kind(end) != Some(Kind::LineEnd) {
                if equals.is_none() && self.is_assignment(end) {
                    equals = Some(end);
                }
                let opens = self.is_sign(end, "(") || self.is_sign(end, "[");
                end = if opens { self.closes(end)? } else { end } + 1;
            }
            if (from..end).any(moves) {
                return None;
            }
            let value = equals.map(|equals| equals + 1..end);
            // `field(default="md5")`
            let value = match value {
                Some(value) if self.is_word(value.start, "field") => self
                    .arguments(value.start)
                    .into_iter()
                    .find(|part| self.is_word(part.start, "default"))
                    .map(|part| part.start + 2..part.end),
                value => value,
            };
            fields.push((name.to_string(), value));
            from = self.next(end);
        }
        Some((fields, !is_tuple && !is_frozen))
    }

    /// `{ .cipher = "des-ede3", .n = 5 }`: the last of two values for one field
    /// counts (C11, 6.7.9, paragraph 19).
    fn field_of_a_structure(&self, open: usize, field: &str) -> Option<Range<usize>> {
        if !self.is_sign(open, "{") {
            return None;
        }
        let mut found = None;
        for part in self.parts_in_braces(open) {
            if self.is_sign(part.start, ".")
                && self.is_word(part.start + 1, field)
                && self.is_assignment(part.start + 2)
            {
                found = Some(part.start + 3..part.end);
            }
        }
        found
    }

    /// The algorithms that the fields of a structure in C are given by their
    /// names: `{ .alg = CALG_MD5 }`, `{ .cipher = "des-ede3" }`. A call takes
    /// them from a table by a number that only shows at run time, so the entry
    /// is what the file says. One that only gives a number its name (`{ .name =
    /// "md5", .id = CALG_MD5 }`) uses nothing.
    pub(super) fn fields_of_structures(&mut self) {
        // A file that calls nothing was not gone through yet.
        if self.other_bracket.is_empty() {
            self.match_brackets();
            self.collect();
        }
        let mut at = 0;
        while at < self.tokens.len() {
            let open = at;
            at += 1;
            if !self.is_sign(open, "{")
                || !self.is_sign(self.past_directives(self.next(open + 1)), ".")
            {
                continue;
            }
            // Those inside of a part have a bracket of their own.
            let mut fields = Vec::new();
            for part in self.parts_in_braces(open) {
                // `.base.cra_name = ...` is a field of a field ("designator-list:
                // designator-list designator", C11, 6.7.9, paragraph 1).
                let mut field = String::new();
                let begin = self.next(part.start);
                let mut sign = self.past_directives(begin);
                let is_one_of_two = sign != begin;
                while let Some(word) = self.word(sign + 1).filter(|_| self.is_sign(sign, ".")) {
                    field.push('.');
                    field.push_str(word);
                    sign += 2;
                }
                if field.is_empty() || !self.is_assignment(sign) {
                    continue;
                }
                // `= "cbc(des)"` can end at a line `#endif` instead of a comma.
                let end = (sign + 1..part.end).find(|at| self.past_directives(*at) != *at);
                let value = self.without_types(&(sign + 1..end.unwrap_or(part.end)));
                // "each initializer provided for a particular subobject
                // overriding any previously listed initializer for the same
                // subobject" (C11, 6.7.9, paragraph 19)
                // Behind `#else` the other value can be the one that is built.
                if !is_one_of_two {
                    fields.retain(|(other, _)| *other != field);
                }
                if value.len() == 1 {
                    fields.push((field, value.start));
                }
            }
            let text_of = |at: usize| self.plain_text(at).map(str::to_string);
            let texts: Vec<Family> = fields
                .iter()
                .filter_map(|(_, value)| names::parse(&text_of(*value)?))
                .map(|spec| spec.family)
                .collect();
            let mut found: Vec<(usize, String, AlgorithmSpec)> = Vec::new();
            for (symbol, value) in fields {
                if self.used.contains(&value) {
                    continue;
                }
                let field = symbol.rsplit('.').next().unwrap_or_default();
                if let Some(text) = text_of(value).filter(|_| is_for_an_algorithm(field)) {
                    let of_the_kernel = native::of_kernel(&text, 0).filter(|_| text.contains('('));
                    let all = of_the_kernel.unwrap_or_else(|| vec![text]);
                    let known = all.iter().filter_map(|name| names::parse(name));
                    let known = known.filter(|spec| spec.family != Family::Unknown);
                    found.extend(known.map(|spec| (value, symbol.clone(), spec)));
                } else if let Some(spec) = self
                    .word(value)
                    .filter(|word| word.starts_with("CALG_") || word.starts_with("kCCAlgorithm"))
                    .and_then(functions::constant)
                    .filter(|spec| !texts.contains(&spec.family))
                {
                    found.push((value, symbol, spec));
                }
            }
            for (value, symbol, spec) in found {
                self.used.insert(value);
                self.add(value, spec, None, symbol, false);
            }
            if self.stopped {
                return;
            }
        }
    }

    /// The place behind the lines `#ifdef X`, `#else` and `#endif` that begin
    /// here.
    fn past_directives(&self, mut at: usize) -> usize {
        while self.is_sign(at, "#")
            && self.word(at + 1).is_some_and(|word| {
                matches!(word, "if" | "ifdef" | "ifndef" | "elif" | "else" | "endif")
            })
        {
            let line = self.line(at);
            while at < self.tokens.len() && self.line(at) == line {
                at += 1;
            }
        }
        at
    }

    /// The parts between commas in curly brackets.
    fn parts_in_braces(&self, open: usize) -> Vec<Range<usize>> {
        let within = self.inside(open);
        let mut parts = Vec::new();
        let mut from = within.start;
        let mut at = within.start;
        while at < within.end {
            if self.is_sign(at, ",") {
                parts.push(from..at);
                from = at + 1;
            }
            let opens = self.is_sign(at, "(") || self.is_sign(at, "[") || self.is_sign(at, "{");
            at = if opens {
                self.closes(at).unwrap_or(at)
            } else {
                at
            } + 1;
        }
        if from < within.end {
            parts.push(from..within.end);
        }
        parts
    }
}
