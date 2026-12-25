//! The one value of a name in R, Tcl, Erlang and Elixir.
//!
//! These languages give a name its value with signs and words of their own
//! (`alg <- "md5"`, `set mode ecb`, `Alg = md5`), and end their functions with
//! words or full stops. This gathers for each name the places that may give it
//! a value, with the function that they stand in. It is no compiler: a name
//! that may have another value, also one from outside of the file, is open.

use std::collections::{BTreeSet, HashMap};
use std::ops::Range;

use super::split::Kind;
use super::{Code, Language};

/// The places that may give one name a value. With more, it is not followed.
const MOST_BINDS: usize = 300;
/// How many brackets around a place are looked at.
const MOST_AROUND: usize = 64;
/// How many tokens are looked at behind a name, a head or a value.
const MOST_BEHIND: usize = 400;
/// How many tokens all these looks may take together in one file. With more,
/// no name of the file is followed.
const MOST_STEPS: usize = 40_000_000;
/// How many names may stand for one another.
const MOST_NAMES: usize = 4;

/// The whole file, for what stands in no function.
const FILE: usize = 0;

/// A place that may give a name a value.
#[derive(Debug, Clone)]
struct Bind {
    at: usize,
    /// The function that it stands in
    home: usize,
    /// The tokens of the value; `None` where the file does not settle it
    value: Option<Range<usize>>,
    /// The block that never runs and holds this place
    off: Option<Range<usize>>,
}

/// A function, or a clause of one, in the order of the file.
#[derive(Debug, Clone)]
struct Scope {
    within: Range<usize>,
    around: usize,
    /// A method: its names can be those of the object
    shares: bool,
}

/// What a file says about its names.
#[derive(Debug, Default)]
pub(super) struct Bound {
    binds: HashMap<String, Vec<Bind>>,
    scopes: Vec<Scope>,
    /// The names that a function takes from outside (`global`, `variable`)
    links: HashMap<String, BTreeSet<usize>>,
    /// The blocks that never run (`if (FALSE)`)
    off: Vec<Range<usize>>,
    steps: usize,
}

impl Bound {
    /// The function around a place, and the file itself outside of all.
    fn home(&self, at: usize) -> usize {
        let mut found = self
            .scopes
            .partition_point(|scope| scope.within.start <= at)
            .saturating_sub(1);
        for _ in 0..MOST_AROUND {
            match self.scopes.get(found) {
                Some(scope) if found != FILE && !scope.within.contains(&at) => found = scope.around,
                _ => return found,
            }
        }
        FILE
    }

    fn add_scope(&mut self, within: Range<usize>, shares: bool) -> usize {
        let around = self.home(within.start);
        self.scopes.push(Scope {
            within,
            around,
            shares,
        });
        self.scopes.len() - 1
    }

    fn bind(&mut self, name: &str, at: usize, home: usize, value: Option<Range<usize>>) {
        let off = self.off.iter().rev().take(MOST_AROUND);
        let off = off.clone().find(|off| off.contains(&at)).cloned();
        let bind = Bind {
            at,
            home,
            value,
            off,
        };
        if let Some(binds) = self.binds.get_mut(name) {
            // One more than what is followed says that there are too many.
            if binds.len() <= MOST_BINDS {
                binds.push(bind);
            }
        } else {
            self.binds.insert(name.to_string(), vec![bind]);
        }
    }

    fn is_shared(&self, name: &str, scope: usize) -> bool {
        scope == FILE
            || self.scopes.get(scope).is_some_and(|scope| scope.shares)
            || self
                .links
                .get(name)
                .is_some_and(|links| links.contains(&scope))
    }
}

/// Commands of Tcl that give no variable a value, or that are read by
/// themselves here.
const QUIET_IN_TCL: &[&str] = &[
    "after",
    "break",
    "close",
    "concat",
    "constructor",
    "continue",
    "destructor",
    "error",
    "exec",
    "expr",
    "file",
    "for",
    "format",
    "global",
    "if",
    "info",
    "join",
    "lindex",
    "list",
    "llength",
    "lrange",
    "lsearch",
    "lsort",
    "method",
    "namespace",
    "open",
    "package",
    "proc",
    "puts",
    "rename",
    "return",
    "set",
    "source",
    "split",
    "string",
    "switch",
    "throw",
    "unset",
    "variable",
    "while",
];

/// Functions of R that read their arguments with other names in reach.
const WITH_OTHER_NAMES: &[&str] = &["with", "within", "eval", "evalq", "subset"];
/// Those that make columns, which count in the arguments behind them.
const WITH_COLUMNS: &[&str] = &["mutate", "transmute", "summarise", "summarize"];

impl Code<'_> {
    /// Whether the names of the language are gathered here.
    pub(super) fn is_bound(&self) -> bool {
        matches!(
            self.language,
            Language::R | Language::Tcl | Language::Erlang | Language::Elixir
        )
    }

    fn bound(&self) -> &Bound {
        self.bound.get_or_init(|| {
            let mut bound = Bound::default();
            bound.scopes.push(Scope {
                within: 0..usize::MAX,
                around: FILE,
                shares: false,
            });
            match self.language {
                Language::R => self.bound_in_r(&mut bound),
                Language::Tcl => self.bound_in_tcl(&mut bound),
                Language::Erlang => self.bound_in_erlang(&mut bound),
                Language::Elixir => self.bound_in_elixir(&mut bound),
                _ => {}
            }
            bound
        })
    }

    /// The value that the variable at a place has there, or `None` where the
    /// file says nothing about such a variable.
    pub(super) fn held_by_binding(&self, at: usize) -> Option<Option<Range<usize>>> {
        let name = self.word(at)?;
        let bound = self.bound();
        let binds = bound.binds.get(name)?;
        if bound.steps > MOST_STEPS || binds.len() > MOST_BINDS {
            return Some(None);
        }
        let home = bound.home(at);
        let mut around = vec![home];
        if self.language == Language::R {
            while let Some(scope) = around.last().and_then(|last| bound.scopes.get(*last)) {
                if around.last() == Some(&FILE) {
                    break;
                }
                around.push(scope.around);
                if around.len() > MOST_AROUND {
                    return Some(None);
                }
            }
        }
        let shared = self.language == Language::Tcl && bound.is_shared(name, home);
        let mut seen = false;
        let mut before = false;
        let mut one: Option<&Range<usize>> = None;
        for bind in binds {
            let counts =
                around.contains(&bind.home) || (shared && bound.is_shared(name, bind.home));
            let runs = bind.off.as_ref().is_none_or(|off| off.contains(&at));
            if !counts || !runs {
                continue;
            }
            let Some(value) = &bind.value else {
                return Some(None);
            };
            if one.is_some_and(|one| !self.are_the_same(one, value)) {
                return Some(None);
            }
            seen = true;
            // A value that the same function gives further down is not the
            // one that the name has here.
            before |= bind.at < at || bind.home != home;
            one = Some(value);
        }
        if !seen {
            return None;
        }
        if self.language == Language::R && self.has_other_names(at, name) {
            return Some(None);
        }
        Some(one.filter(|_| before).cloned())
    }

    /// The tokens that an argument stands for: those of the one value where it
    /// is a variable, and else its own. `None` where the value is open.
    pub(super) fn behind_a_binding(&self, part: Range<usize>) -> Option<Range<usize>> {
        let mut part = part;
        for _ in 0..MOST_NAMES {
            while self.kind(part.start) == Some(Kind::LineEnd) && part.start < part.end {
                part.start += 1;
            }
            while part.end > part.start && self.kind(part.end - 1) == Some(Kind::LineEnd) {
                part.end -= 1;
            }
            if part.len() != 1 || !self.is_bound() {
                return Some(part);
            }
            match self.held_by_binding(part.start) {
                None => return Some(part),
                Some(value) => part = value?,
            }
        }
        None
    }

    fn are_the_same(&self, one: &Range<usize>, other: &Range<usize>) -> bool {
        one.len() == other.len()
            && one
                .clone()
                .zip(other.clone())
                .all(|(a, b)| self.kind(a) == self.kind(b) && self.text(a) == self.text(b))
    }

    /// Whether a name begins like a variable of Erlang.
    fn is_variable_of_erlang(&self, at: usize) -> bool {
        self.word(at)
            .is_some_and(|word| word.starts_with(|c: char| c.is_uppercase() || c == '_'))
    }

    /// Whether a sign stands right behind the token before it.
    fn is_close_sign(&self, at: usize, sign: &str) -> bool {
        self.is_sign(at, sign) && self.follows_closely(at)
    }

    /// `=` alone, and not a part of `==`, `=>`, `=~`, `<=` and their like.
    fn is_equals(&self, at: usize) -> bool {
        self.is_sign(at, "=")
            && !["=", ">", "~", ":", "/", "<"].iter().any(|sign| {
                // `kind =:md5` of Elixir is an assignment.
                self.is_close_sign(at + 1, sign)
                    && (*sign != ":" || self.language == Language::Erlang)
            })
            && !(self.follows_closely(at)
                && at.checked_sub(1).is_some_and(|before| {
                    self.kind(before) == Some(Kind::Sign)
                        && matches!(
                            self.text(before),
                            "=" | "!" | "<" | ">" | ":" | "/" | "~" | "+" | "-" | "*"
                        )
                        // `<<A>>= B`
                        && !self.is_close_sign(before, ">")
                }))
    }

    /// Whether an expression of one token or two ends before this place.
    fn is_end_of_value(&self, at: usize) -> bool {
        match self.kind(at) {
            None | Some(Kind::LineEnd) => true,
            Some(Kind::Sign) => match self.text(at) {
                ")" | "}" | "]" | "," | ";" => true,
                "." => self.language == Language::Erlang && !self.follows_closely(at + 1),
                _ => false,
            },
            Some(Kind::Word) => match self.language {
                Language::R | Language::Elixir => matches!(self.text(at), "else" | "end"),
                Language::Erlang => self.is_word(at, "end"),
                _ => false,
            },
            _ => false,
        }
    }

    /// The tokens of a simple value: a text, a number, an atom, a name.
    fn value_alone(&self, from: usize) -> Option<Range<usize>> {
        let from = self.next(from);
        let end = match self.kind(from)? {
            Kind::Text if self.plain_text(from).is_some() => from + 1,
            Kind::Number => from + 1,
            Kind::Word => {
                // `openssl::sha256`
                let whole = self.language == Language::R
                    && self.is_close_sign(from + 1, ":")
                    && self.is_close_sign(from + 2, ":")
                    && self.word(from + 3).is_some();
                from + if whole { 4 } else { 1 }
            }
            Kind::Sign => {
                let marks: &[&str] = match self.language {
                    Language::Elixir => &[":", "@"],
                    Language::Erlang => &["?"],
                    _ => &[],
                };
                let marked = marks.contains(&self.text(from))
                    && self.follows_closely(from + 1)
                    && (self.word(from + 1).is_some() || self.plain_text(from + 1).is_some());
                marked.then_some(from + 2)?
            }
            _ => return None,
        };
        self.is_end_of_value(end).then_some(from..end)
    }

    /// Whether the name at a place is part of a pattern, which gives it a
    /// value: `{ok, Alg} = X`, `Alg <- List`, `{:ok, kind} ->`.
    fn is_in_a_pattern(&self, at: usize, steps: &mut usize) -> bool {
        let mut at = at;
        for _ in 0..MOST_AROUND {
            let mut place = at + 1;
            // Behind a comma another expression begins, but in a binary.
            if *steps > MOST_STEPS {
                return true;
            }
            let mut comma = false;
            let mut binaries = 0usize;
            let end = place + MOST_BEHIND;
            while place < end {
                *steps += 1;
                match self.kind(place) {
                    None => return false,
                    Some(Kind::LineEnd) => {
                        if !self.is_sign(place - 1, ",") {
                            break;
                        }
                    }
                    Some(Kind::Sign) => match self.text(place) {
                        "(" | "[" | "{" => match self.closes(place) {
                            Some(close) => place = close,
                            None => return false,
                        },
                        ")" | "]" | "}" | ";" => break,
                        "." if self.language == Language::Erlang => {
                            if !self.follows_closely(place + 1) {
                                return false;
                            }
                        }
                        "," => comma = true,
                        // `[f(Alg, X) || X <- List]`
                        "|" if self.language == Language::Erlang
                            && self.is_close_sign(place + 1, "|") =>
                        {
                            comma = true;
                        }
                        "<" if self.is_close_sign(place + 1, "<") => {
                            binaries += 1;
                            place += 1;
                        }
                        ">" if self.is_close_sign(place + 1, ">") => {
                            match binaries.checked_sub(1) {
                                Some(less) => binaries = less,
                                None => comma = false,
                            }
                            place += 1;
                        }
                        "<" if self.is_close_sign(place + 1, "-")
                            || (self.language == Language::Erlang
                                && self.is_close_sign(place + 1, "=")) =>
                        {
                            if !comma {
                                return true;
                            }
                        }
                        "-" if self.is_close_sign(place + 1, ">") => {
                            return self.language == Language::Elixir;
                        }
                        "=" if !comma && binaries == 0 && self.is_equals(place) => return true,
                        _ => {}
                    },
                    Some(Kind::Word) => {
                        let ends = match self.language {
                            Language::Erlang => matches!(self.text(place), "of" | "end" | "when"),
                            _ => matches!(self.text(place), "do" | "end" | "else" | "fn"),
                        };
                        if ends && !self.is_named_value(place) {
                            break;
                        }
                    }
                    _ => {}
                }
                place += 1;
            }
            let Some(close) = self.open_at(at).and_then(|open| self.closes(open)) else {
                return false;
            };
            at = close;
        }
        true
    }

    /// `name:`, and not `name::type`.
    fn is_named_value(&self, at: usize) -> bool {
        self.is_close_sign(at + 1, ":") && !self.is_close_sign(at + 2, ":")
    }

    // ---- Erlang

    /// A variable counts in one clause of a function, and has one value there.
    /// The branches of a `case` can each give it their own.
    fn bound_in_erlang(&self, bound: &mut Bound) {
        #[derive(Clone, Copy, PartialEq)]
        enum In {
            /// The patterns in front of an arrow
            Head,
            /// Behind `when`, or in an `if`: nothing gets a value
            Guard,
            Body,
        }
        // The block, by the word that begins it, and the part of it.
        let mut blocks: Vec<(&str, In)> = vec![("", In::Head)];
        let mut scope = None;
        for at in 0..self.tokens.len() {
            let home = match scope {
                Some(home) => home,
                None => {
                    // An attribute (`-define(...)`) is no function.
                    let start = if self.is_sign(at, "-") {
                        "-"
                    } else {
                        blocks.first().map_or("", |(word, _)| *word)
                    };
                    blocks = vec![(start, In::Head)];
                    let home = bound.add_scope(at..usize::MAX, false);
                    scope = Some(home);
                    home
                }
            };
            let depth = blocks.len();
            let Some((block, part)) = blocks.last_mut() else {
                return;
            };
            match self.kind(at) {
                Some(Kind::Sign) => {
                    let ends = match self.text(at) {
                        "." => !self.follows_closely(at + 1),
                        ";" => depth == 1,
                        _ => false,
                    };
                    if ends {
                        if let Some(scope) = bound.scopes.get_mut(home) {
                            scope.within.end = at + 1;
                        }
                        scope = None;
                        if self.is_sign(at, ".") {
                            blocks.clear();
                        }
                    } else if self.is_sign(at, "-") && self.is_close_sign(at + 1, ">") {
                        *part = In::Body;
                    } else if self.is_sign(at, ";") {
                        *part = if *block == "if" { In::Guard } else { In::Head };
                    }
                }
                Some(Kind::Word) if self.is_variable_of_erlang(at) => {
                    let is_macro = at
                        .checked_sub(1)
                        .is_some_and(|before| self.is_sign(before, "?"));
                    if is_macro {
                        continue;
                    }
                    let part = *part;
                    let is_attribute = blocks.first().is_some_and(|(word, _)| *word == "-");
                    if part == In::Head || is_attribute {
                        bound.bind(self.text(at), at, home, None);
                    } else if part == In::Body && self.is_equals(at + 1) {
                        bound.bind(self.text(at), at, home, self.value_alone(at + 2));
                    } else if part == In::Body && self.is_in_a_pattern(at, &mut bound.steps) {
                        bound.bind(self.text(at), at, home, None);
                    }
                }
                Some(Kind::Word) => {
                    // `foo:end`, `#case{`: no words of the language.
                    let word = self.text(at);
                    match word {
                        "when" => *part = In::Guard,
                        "of" => *part = In::Head,
                        "catch" if *block == "try" => *part = In::Head,
                        "after" if *block == "try" => *part = In::Body,
                        "after" if *block == "receive" => *part = In::Guard,
                        "else" if *block == "maybe" => *part = In::Head,
                        "case" | "try" | "begin" => blocks.push((word, In::Body)),
                        "if" => blocks.push((word, In::Guard)),
                        "receive" => blocks.push((word, In::Head)),
                        // An atom in files older than the word.
                        "maybe"
                            if !self.is_end_of_value(at + 1)
                                && !matches!(self.text(at + 1), "=" | "|" | "-" | ":" | "(") =>
                        {
                            blocks.push((word, In::Body));
                        }
                        // `fun(A) -> ... end`, and not `fun name/1`
                        "fun"
                            if self.is_sign(at + 1, "(")
                                || (self.is_variable_of_erlang(at + 1)
                                    && self.is_sign(at + 2, "(")) =>
                        {
                            blocks.push((word, In::Head));
                        }
                        "end" if depth > 1 => {
                            blocks.pop();
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
        }
    }

    // ---- Elixir

    /// A variable counts in one `def`, where it can get another value further
    /// down. A module does not see the variables around it.
    fn bound_in_elixir(&self, bound: &mut Bound) {
        let is_plain = |at: usize| {
            self.word(at).is_some()
                && !self.is_named_value(at)
                && !(self.follows_closely(at)
                    && at.checked_sub(1).is_some_and(|before| {
                        self.kind(before) == Some(Kind::Sign)
                            && matches!(self.text(before), ":" | "." | "@")
                    }))
        };
        // The `end` of each `do`.
        let mut ends: HashMap<usize, usize> = HashMap::new();
        let mut open = Vec::new();
        for at in (0..self.tokens.len()).filter(|at| is_plain(*at)) {
            match self.text(at) {
                "do" | "fn" => open.push(at),
                "end" => {
                    if let Some(start) = open.pop() {
                        ends.insert(start, at + 1);
                    }
                }
                _ => {}
            }
        }
        let mut head = 0;
        for at in 0..self.tokens.len() {
            if !is_plain(at) {
                continue;
            }
            let word = self.text(at);
            let defines = matches!(
                word,
                "def" | "defp" | "defmacro" | "defmacrop" | "defmodule" | "defimpl" | "defprotocol"
            ) || (matches!(word, "test" | "property")
                && self.kind(at + 1) == Some(Kind::Text));
            if defines && !self.is_sign(at + 1, "=") {
                let (behind, end) = self.end_of_def(at, &ends, &mut bound.steps);
                bound.add_scope(at..end, false);
                head = behind;
                continue;
            }
            // `kind(data)`, `kind.name`: no variable, or one that is only read
            let signs = ["(", "."];
            if signs.iter().any(|sign| self.is_close_sign(at + 1, sign)) {
                continue;
            }
            let pinned = at
                .checked_sub(1)
                .is_some_and(|before| self.is_sign(before, "^"));
            if pinned || matches!(word, "do" | "end" | "fn" | "else" | "when" | "nil") {
                continue;
            }
            let home = bound.home(at);
            if at < head {
                bound.bind(word, at, home, None);
            } else if self.is_equals(at + 1) {
                bound.bind(word, at, home, self.value_alone(at + 2));
            } else if self.is_in_a_pattern(at, &mut bound.steps) {
                bound.bind(word, at, home, None);
            }
        }
    }

    /// Where the head of a `def` ends, and where all of it does.
    fn end_of_def(
        &self,
        def: usize,
        ends: &HashMap<usize, usize>,
        steps: &mut usize,
    ) -> (usize, usize) {
        let mut at = def + 1;
        let most = (at + MOST_BEHIND).min(self.tokens.len());
        while at < most {
            if let Some(close) = self.closes(at) {
                at = close + 1;
                continue;
            }
            if self.is_word(at, "do") {
                break;
            }
            // `def hash(data)` alone says only that the function has clauses.
            let goes_on = self.is_sign(at.saturating_sub(1), ",")
                || self.is_word(self.next(at), "when")
                || self.is_word(at.saturating_sub(1), "when");
            if self.kind(at) == Some(Kind::LineEnd) && !goes_on {
                return (at, at);
            }
            at += 1;
        }
        if at >= most {
            return (at, at);
        }
        if !self.is_named_value(at) {
            let end = ends.get(&at).copied();
            return (at, end.unwrap_or(usize::MAX));
        }
        // `, do: ...`: up to the end of the expression.
        let head = at;
        at = self.next(at + 2);
        while at < self.tokens.len() && *steps <= MOST_STEPS {
            *steps += 1;
            if let Some(close) = self.closes(at) {
                at = close + 1;
                continue;
            }
            if let Some(end) = ends.get(&at) {
                at = *end;
                continue;
            }
            match self.kind(at) {
                Some(Kind::LineEnd) => {
                    let before = at.saturating_sub(1);
                    let next = self.next(at);
                    let goes_on = (self.kind(before) == Some(Kind::Sign)
                        && !matches!(self.text(before), ")" | "]" | "}"))
                        || self.is_sign(next, "|");
                    if !goes_on {
                        break;
                    }
                }
                Some(Kind::Sign) if matches!(self.text(at), ")" | "]" | "}") => break,
                Some(Kind::Word) if self.is_word(at, "end") => break,
                _ => {}
            }
            at += 1;
        }
        (head, at)
    }

    // ---- R

    /// The end of an expression of R that begins at a place.
    fn end_of_expression_of_r(&self, from: usize, steps: &mut usize) -> usize {
        let mut at = from;
        if self.is_sign(at, "{") {
            return self.closes(at).map_or(usize::MAX, |close| close + 1);
        }
        while at < self.tokens.len() {
            *steps += 1;
            if *steps > MOST_STEPS {
                return at;
            }
            if let Some(close) = self.closes(at) {
                at = close + 1;
                continue;
            }
            match self.kind(at) {
                Some(Kind::LineEnd) => {
                    let before = at.saturating_sub(1);
                    let goes_on = at > from
                        && self.kind(before) == Some(Kind::Sign)
                        && !matches!(self.text(before), ")" | "]" | "}");
                    if !goes_on {
                        break;
                    }
                }
                Some(Kind::Sign) if matches!(self.text(at), ")" | "]" | "}" | "," | ";") => break,
                Some(Kind::Word) if self.is_word(at, "else") => break,
                _ => {}
            }
            at += 1;
        }
        at
    }

    /// The number of the signs of an assignment to the left that begins at a
    /// place: `<-`, `<<-`, and 0 for none. `x < -1` compares.
    fn left_arrow(&self, at: usize) -> usize {
        let doubled = usize::from(self.is_close_sign(at + 1, "<"));
        if self.is_sign(at, "<") && self.is_close_sign(at + 1 + doubled, "-") {
            2 + doubled
        } else {
            0
        }
    }

    /// The same for `->` and `->>`.
    fn right_arrow(&self, at: usize) -> usize {
        if !self.is_sign(at, "-") || !self.is_close_sign(at + 1, ">") {
            return 0;
        }
        2 + usize::from(self.is_close_sign(at + 2, ">"))
    }

    /// Whether `=` at a place gives a variable a value, and does not name an
    /// argument.
    fn is_assignment_of_r(&self, at: usize) -> bool {
        if !self.is_equals(at) {
            return false;
        }
        let Some(open) = self.open_at(at) else {
            return true;
        };
        match self.text(open) {
            "{" => true,
            // `(alg = "md5")`
            "(" => open.checked_sub(1).is_none_or(|before| {
                self.kind(before) == Some(Kind::LineEnd)
                    || (self.kind(before) == Some(Kind::Sign)
                        && !matches!(self.text(before), ")" | "]" | "\\" | "`"))
            }),
            _ => false,
        }
    }

    /// The name that an assignment of R gives a value, and whether it gives
    /// it the whole value: not in `alg[1] <- "x"`.
    fn target_of_r(&self, last: usize) -> Option<(&str, bool)> {
        let is_field = |at: usize| {
            at.checked_sub(1).is_some_and(|before| {
                self.kind(before) == Some(Kind::Sign)
                    && matches!(self.text(before), "$" | "@" | ":")
            })
        };
        if self.is_sign(last, "`") {
            let name = last.checked_sub(1)?;
            let opened = name.checked_sub(1).is_some_and(|at| self.is_sign(at, "`"));
            return self.word(name).filter(|_| opened).map(|name| (name, true));
        }
        if let Some(open) = self.opens(last) {
            // `substr(alg, 1, 3) <- "sha"`
            let mut at = if self.is_sign(last, ")") {
                self.next(open + 1)
            } else {
                open.checked_sub(1)?
            };
            // `alg[["x"]][1] <- `
            while let Some(open) = self.opens(at) {
                at = open.checked_sub(1)?;
            }
            return self
                .word(at)
                .filter(|_| !is_field(at))
                .map(|name| (name, false));
        }
        let name = self.word(last).or_else(|| self.plain_text(last))?;
        (!is_field(last)).then_some((name, true))
    }

    /// What stands to the right of an assignment of R, over `a <- b <- "md5"`.
    fn value_of_r(&self, from: usize) -> Option<Range<usize>> {
        let mut at = self.next(from);
        for _ in 0..MOST_NAMES {
            let arrow = self.left_arrow(at + 1);
            if arrow > 0 {
                at = self.next(at + 1 + arrow);
            } else if self.is_equals(at + 1) {
                at = self.next(at + 2);
            } else {
                break;
            }
        }
        self.value_alone(at)
    }

    /// What stands to the left of `->`, over `"md5" -> a -> b`.
    fn value_in_front_of_r(&self, last: usize) -> Option<Range<usize>> {
        let mut at = last;
        for _ in 0..MOST_NAMES {
            let arrow = [3, 2].into_iter().find(|len| {
                at.checked_sub(*len)
                    .is_some_and(|start| self.right_arrow(start) == *len)
            });
            match arrow {
                Some(len) => at = at.checked_sub(len + 1)?,
                None => break,
            }
        }
        let begins = match at.checked_sub(1) {
            None => true,
            Some(before) => match self.kind(before) {
                Some(Kind::LineEnd) => true,
                Some(Kind::Sign) => matches!(self.text(before), ";" | "{" | "}" | "(" | ")"),
                Some(Kind::Word) => self.is_word(before, "else"),
                _ => false,
            },
        };
        let simple = self.word(at).is_some()
            || self.plain_text(at).is_some()
            || self.kind(at) == Some(Kind::Number);
        (begins && simple).then_some(at..at + 1)
    }

    /// Whether R looks for the name at a place in other places first:
    /// `with(settings, digest(x, algo = alg))`.
    fn has_other_names(&self, at: usize, name: &str) -> bool {
        let mut at = at;
        for _ in 0..MOST_AROUND {
            let Some(open) = self.open_at(at) else {
                return false;
            };
            if let Some(word) = open.checked_sub(1).and_then(|before| self.word(before)) {
                if WITH_OTHER_NAMES.contains(&word) {
                    return true;
                }
                if WITH_COLUMNS.contains(&word) {
                    let end = self.closes(open).unwrap_or(open);
                    return self
                        .parts(open + 1, end)
                        .iter()
                        .map(|part| self.next(part.start))
                        .any(|start| self.is_word(start, name) && self.is_equals(start + 1));
                }
            }
            at = open;
        }
        true
    }

    /// A name of R counts in its function and in those inside of it.
    fn bound_in_r(&self, bound: &mut Bound) {
        for at in 0..self.tokens.len() {
            match self.kind(at) {
                Some(Kind::Word) => self.word_of_r(at, bound),
                Some(Kind::Sign) => {}
                _ => continue,
            }
            if self.is_sign(at, "\\") && self.is_sign(at + 1, "(") {
                self.function_of_r(at, bound);
                continue;
            }
            // `a <- b` begins behind the name, and `<<-` is no `<-`.
            let goes_on = self.is_close_sign(at, "<")
                && at
                    .checked_sub(1)
                    .is_some_and(|before| self.is_sign(before, "<"));
            let left = if goes_on { 0 } else { self.left_arrow(at) };
            let equals = self.is_sign(at, "=") && self.is_assignment_of_r(at);
            if left > 0 || equals {
                let Some((name, whole)) = at.checked_sub(1).and_then(|last| self.target_of_r(last))
                else {
                    continue;
                };
                let value = self.value_of_r(at + left.max(1)).filter(|_| whole);
                let home = if left == 3 { FILE } else { bound.home(at) };
                bound.bind(name, at, home, value);
                continue;
            }
            // `alg %<>% toupper()`
            if self.is_sign(at, "%") && self.is_close_sign(at + 1, "<") {
                let name = at.checked_sub(1).and_then(|last| self.target_of_r(last));
                if let Some((name, _)) = name {
                    bound.bind(name, at, bound.home(at), None);
                }
                continue;
            }
            let right = self.right_arrow(at);
            if right > 0 && !self.is_close_sign(at, "<") {
                let target = self.next(at + right);
                let target = target + usize::from(self.is_sign(target, "`"));
                let Some(name) = self.word(target).or_else(|| self.plain_text(target)) else {
                    continue;
                };
                let whole = !["[", "(", "$", "@", ":"]
                    .iter()
                    .any(|sign| self.is_sign(target + 1, sign));
                let value = at
                    .checked_sub(1)
                    .and_then(|last| self.value_in_front_of_r(last))
                    .filter(|_| whole);
                let home = if right == 3 { FILE } else { bound.home(at) };
                bound.bind(name, target, home, value);
            }
        }
    }

    fn function_of_r(&self, at: usize, bound: &mut Bound) {
        let open = at + 1;
        let close = self.closes(open);
        let body = close.map_or(usize::MAX, |close| self.next(close + 1));
        let end = self.end_of_expression_of_r(body, &mut bound.steps);
        let home = bound.add_scope(at..end, false);
        for part in self.parts(open + 1, close.unwrap_or(open)) {
            let name = self.next(part.start);
            if let Some(word) = self.word(name) {
                bound.bind(word, name, home, None);
            }
        }
    }

    fn word_of_r(&self, at: usize, bound: &mut Bound) {
        if !self.is_sign(at + 1, "(") {
            return;
        }
        let first = self.next(at + 2);
        match self.text(at) {
            "function" => self.function_of_r(at, bound),
            "for" => {
                if let Some(name) = self.word(first) {
                    bound.bind(name, first, bound.home(at), None);
                }
            }
            "assign" | "delayedAssign" | "makeActiveBinding" => {
                let first = if self.is_sign(first + 1, "=") {
                    self.next(first + 2)
                } else {
                    first
                };
                if let Some(name) = self.plain_text(first) {
                    bound.bind(name, at, FILE, None);
                }
            }
            "if" => {
                let never = matches!(self.text(first), "FALSE" | "F" | "0");
                if let Some(close) = self
                    .closes(at + 1)
                    .filter(|close| never && *close == first + 1)
                {
                    let body = self.next(close + 1);
                    let end = self.end_of_expression_of_r(body, &mut bound.steps);
                    bound.off.push(body..end);
                }
            }
            _ => {}
        }
    }

    // ---- Tcl

    /// The words of a command of Tcl, by the blanks between them.
    fn words_of_tcl(&self, from: usize, end: usize) -> Vec<Range<usize>> {
        let mut words: Vec<Range<usize>> = Vec::new();
        let mut at = from;
        while at < end {
            let behind = self.closes(at).unwrap_or(at) + 1;
            match words.last_mut() {
                Some(word) if self.follows_closely(at) => word.end = behind,
                _ => words.push(at..behind),
            }
            at = behind;
        }
        words
    }

    /// The name of a variable: `mode`, and whether it is one of the program
    /// (`::mode`) or of a namespace (`settings::mode`).
    fn variable_of_tcl(&self, word: &Range<usize>) -> Option<(&str, bool)> {
        let last = word.end.checked_sub(1)?;
        let name = self.word(last)?;
        let signs = word
            .clone()
            .take(word.len() - 1)
            .all(|at| self.is_sign(at, ":") || self.word(at).is_some());
        signs.then_some((name, word.len() > 1))
    }

    /// A value of one word: `ecb`, `"ecb"`, `{ecb}`, `$other`.
    fn value_of_tcl(&self, word: Range<usize>) -> Option<Range<usize>> {
        let word = if self.is_sign(word.start, "{") && word.len() == 3 {
            word.start + 1..word.end - 1
        } else {
            word
        };
        let simple = self.word(word.start).is_some()
            || self.plain_text(word.start).is_some()
            || self.kind(word.start) == Some(Kind::Number);
        ((word.len() == 1 && simple) || self.is_sign(word.start, "$")).then_some(word)
    }

    /// The token that a word of a command stands for, by the variable that it
    /// is. `None` where it is made of parts or is open.
    pub(super) fn word_behind_tcl(&self, word: Range<usize>) -> Option<usize> {
        let mut word = self.value_of_tcl(word)?;
        for _ in 0..MOST_NAMES {
            if !self.is_sign(word.start, "$") {
                return Some(word.start);
            }
            let of_program = self.is_sign(word.start + 1, ":");
            let name = match word.len() {
                2 => word.start + 1,
                4 if of_program && self.is_sign(word.start + 2, ":") => word.start + 3,
                4 if self.is_sign(word.start + 1, "{") => word.start + 2,
                _ => return None,
            };
            let value = if of_program {
                self.of_the_program(name)
            } else {
                self.held_by_binding(name).flatten()
            };
            word = value?;
        }
        None
    }

    /// `$::mode`: what a function has in a variable of its own is not it.
    fn of_the_program(&self, name: usize) -> Option<Range<usize>> {
        let bound = self.bound();
        let word = self.word(name)?;
        let binds = bound.binds.get(word)?;
        if bound.steps > MOST_STEPS || binds.len() > MOST_BINDS {
            return None;
        }
        let mut one: Option<&Range<usize>> = None;
        for bind in binds {
            if !bound.is_shared(word, bind.home) || bind.off.is_some() {
                continue;
            }
            let value = bind.value.as_ref()?;
            if one.is_some_and(|one| !self.are_the_same(one, value)) {
                return None;
            }
            one = Some(value);
        }
        one.cloned()
    }

    /// The word of a command behind a place, counted from 0.
    pub(super) fn argument_of_tcl(
        &self,
        from: usize,
        end: usize,
        n: usize,
    ) -> Option<Range<usize>> {
        self.words_of_tcl(from, end).into_iter().nth(n)
    }

    /// The value of an option of a command: `-mode $mode`.
    pub(super) fn value_of_option_of_tcl(
        &self,
        from: usize,
        end: usize,
        value: usize,
    ) -> Option<usize> {
        let words = self.words_of_tcl(from, end);
        let word = words.into_iter().find(|word| word.start == value)?;
        self.word_behind_tcl(word)
    }

    fn bound_in_tcl(&self, bound: &mut Bound) {
        for at in 0..self.tokens.len() {
            let Some(command) = self.word(at) else {
                continue;
            };
            if !self.starts_command(at) || self.is_close_sign(at + 1, ":") {
                continue;
            }
            let end = self.end_of_command(at + 1, &mut false);
            bound.steps += end - at;
            let words = self.words_of_tcl(at + 1, end);
            let home = bound.home(at);
            match command {
                "proc" | "method" | "classmethod" | "constructor" | "destructor" => {
                    self.function_of_tcl(at, &words, end, command != "proc", bound);
                }
                "apply" => {
                    // `apply {{mode data} { ... }} ecb $data`
                    let Some(lambda) = words.first() else {
                        continue;
                    };
                    let inside = self.words_of_tcl(lambda.start + 1, lambda.end - 1);
                    if self.is_sign(lambda.start, "{") {
                        self.function_of_tcl(at, &inside, lambda.end, false, bound);
                    }
                }
                "if" => {
                    let never = words.first().is_some_and(|word| {
                        let inside = self.value_of_tcl(word.clone()).unwrap_or(0..0);
                        inside.len() == 1 && matches!(self.text(inside.start), "0" | "false")
                    });
                    let body = words
                        .iter()
                        .skip(1)
                        .find(|word| self.is_sign(word.start, "{"));
                    if let Some(body) = body.filter(|_| never) {
                        bound.off.push(body.clone());
                    }
                }
                "global" => {
                    for (name, _) in words.iter().filter_map(|word| self.variable_of_tcl(word)) {
                        bound
                            .links
                            .entry(name.to_string())
                            .or_default()
                            .insert(home);
                    }
                }
                "variable" => {
                    for pair in words.chunks(2) {
                        let name = pair.first().and_then(|word| self.variable_of_tcl(word));
                        let Some((name, _)) = name else {
                            continue;
                        };
                        bound
                            .links
                            .entry(name.to_string())
                            .or_default()
                            .insert(home);
                        if let Some(value) = pair.get(1) {
                            bound.bind(name, at, FILE, self.value_of_tcl(value.clone()));
                        }
                    }
                }
                "set" => {
                    let Some(name) = words.first() else {
                        continue;
                    };
                    let (name, outside) = match self.variable_of_tcl(name) {
                        Some(name) => name,
                        // `set "mode" ecb`, `set {mode} ecb`
                        None => match self.value_of_tcl(name.clone()) {
                            Some(name) if name.len() == 1 => (self.text(name.start), false),
                            _ => continue,
                        },
                    };
                    // `set mode` alone reads it.
                    if let Some(value) = words.get(1) {
                        let value = self.value_of_tcl(value.clone());
                        let value = value.filter(|_| words.len() == 2);
                        bound.bind(name, at, if outside { FILE } else { home }, value);
                    }
                }
                _ => self.other_command_of_tcl(at, command, &words, home, bound),
            }
        }
    }

    /// A command that may give the variables a value whose names it gets:
    /// `append mode x`, `foreach {mode key} $list`, `gets $file mode`.
    fn other_command_of_tcl(
        &self,
        at: usize,
        command: &str,
        words: &[Range<usize>],
        home: usize,
        bound: &mut Bound,
    ) {
        let reads = QUIET_IN_TCL.contains(&command)
            || (command == "dict"
                && words.first().is_some_and(|word| {
                    matches!(
                        self.text(word.start),
                        "get" | "getdef" | "exists" | "create" | "keys" | "values" | "size"
                    )
                }));
        if reads {
            return;
        }
        let lists = matches!(command, "foreach" | "lmap" | "dict" | "try");
        for word in words {
            if let Some((name, outside)) = self.variable_of_tcl(word) {
                bound.bind(name, at, if outside { FILE } else { home }, None);
            } else if lists && self.is_sign(word.start, "{") && word.len() < 20 {
                for name in word.clone().filter_map(|at| self.word(at)) {
                    bound.bind(name, at, home, None);
                }
            }
        }
    }

    /// `proc name {parameters} {body}`
    fn function_of_tcl(
        &self,
        at: usize,
        words: &[Range<usize>],
        end: usize,
        shares: bool,
        bound: &mut Bound,
    ) {
        // A body that is cut off goes on to the end of the file.
        let is_cut = words
            .last()
            .is_some_and(|body| self.is_sign(body.start, "{") && body.len() == 1);
        let end = if is_cut { usize::MAX } else { end };
        let home = bound.add_scope(at..end, shares);
        let Some((_, front)) = words.split_last() else {
            return;
        };
        if let Some(parameters) = front.last() {
            for name in parameters.clone().filter_map(|at| self.word(at)) {
                bound.bind(name, at, home, None);
            }
        }
    }
}
