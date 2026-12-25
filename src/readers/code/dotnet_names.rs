//! The names of a program for .NET: the block in which each one is declared,
//! and the one value that it has there.
//!
//! A name has no value here where a caller gives it, where the file gives it
//! several, and where a field is open to other files. What cannot be settled
//! stays unknown.

use std::collections::HashMap;
use std::ops::Range;

use super::split::Kind;
use super::{Code, Language};

/// The names that a file may declare. With more, none of them is followed.
const MOST_NAMES: usize = 100_000;

/// The values that a file may give. With more, no name is followed.
const MOST_VALUES: usize = 400_000;

/// The functions with a yes or a no as their result that are held.
const MOST_ANSWERS: usize = 10_000;

/// The blocks that may declare the same name. With more, it is not followed.
const MOST_BLOCKS_OF_A_NAME: usize = 300;

/// How many tokens a value may have.
const MOST_OF_A_VALUE: usize = 400;

/// How many brackets around a name are looked at.
const MOST_AROUND: usize = 64;

/// Words in front of a name that are no type.
const NO_TYPES: &[&str] = &[
    "and",
    "as",
    "await",
    "base",
    "break",
    "by",
    "case",
    "checked",
    "class",
    "const",
    "continue",
    "default",
    "delegate",
    "do",
    "else",
    "enum",
    "equals",
    "event",
    "explicit",
    "false",
    "goto",
    "group",
    "if",
    "implicit",
    "in",
    "interface",
    "internal",
    "into",
    "is",
    "nameof",
    "namespace",
    "new",
    "not",
    "null",
    "on",
    "operator",
    "or",
    "orderby",
    "out",
    "override",
    "private",
    "protected",
    "public",
    "readonly",
    "record",
    "ref",
    "return",
    "select",
    "sizeof",
    "stackalloc",
    "static",
    "struct",
    "switch",
    "this",
    "throw",
    "true",
    "typeof",
    "unchecked",
    "using",
    "when",
    "where",
    "while",
    "yield",
];

/// Words that are no name where a type may stand in front of them.
const NO_NAMES: &[&str] = &[
    "add", "and", "as", "get", "in", "init", "is", "not", "or", "remove", "set", "switch", "when",
    "where", "with",
];

/// The words of statements whose round brackets may declare a name that counts
/// behind them as well.
const STATEMENTS: &[&str] = &[
    "catch", "fixed", "for", "foreach", "if", "lock", "return", "switch", "using", "when", "while",
];

/// The words that begin a declaration in Visual Basic.
const DECLARES_IN_BASIC: &[&str] = &[
    "const",
    "dim",
    "each",
    "for",
    "friend",
    "private",
    "protected",
    "public",
    "readonly",
    "shared",
    "static",
    "using",
];

/// What a name has for a value.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum Worth {
    /// None so far
    Nothing,
    /// This expression, and no other one
    One(Range<usize>),
    /// Something that the file does not settle
    Open,
}

/// A name that a block declares.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Declared {
    /// The tokens in which it counts
    pub(super) within: Range<usize>,
    /// The name of the class whose field it is
    class: Option<usize>,
    /// The last word of its type
    of_type: Option<usize>,
    pub(super) worth: Worth,
}

/// The names of a file.
#[derive(Debug, Default)]
pub(super) struct Names {
    all: HashMap<String, Vec<Declared>>,
    count: usize,
}

/// What stands between two brackets.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Holds {
    /// The members of a class, by the token of its name
    Class(usize),
    Statements,
    /// The values of a new object or of a list, the names of an enumeration,
    /// the cases of a `switch`
    Values,
    /// Round and square brackets
    Others,
}

#[derive(Debug, Clone)]
struct Block {
    within: Range<usize>,
    holds: Holds,
}

/// A name that is given a value.
struct Given {
    at: usize,
    /// `None` where the value is not settled by an expression
    value: Option<Range<usize>>,
}

impl Names {
    fn declare(&mut self, name: String, declared: Declared, whole: &Range<usize>) {
        let all = self.all.entry(name).or_default();
        if all.len() >= MOST_BLOCKS_OF_A_NAME {
            // One entry that says nothing, for the whole file.
            all.clear();
            all.push(Declared {
                within: whole.clone(),
                class: None,
                of_type: None,
                worth: Worth::Open,
            });
            return;
        }
        self.count += 1;
        // The same name twice in the same block: two functions of one class,
        // or two loops. It is not known which one is meant.
        if let Some(twice) = all.iter_mut().find(|have| have.within == declared.within) {
            twice.worth = Worth::Open;
            twice.of_type = None;
            return;
        }
        all.push(declared);
    }

    fn innermost(&mut self, name: &str, at: usize, field: bool) -> Option<&mut Declared> {
        self.all
            .get_mut(name)?
            .iter_mut()
            .filter(|have| have.within.contains(&at) && (!field || have.class.is_some()))
            .min_by_key(|have| have.within.len())
    }
}

impl<'a> Code<'a> {
    /// Gather the names of the file and their values.
    pub(super) fn names_of_dotnet(&mut self) {
        self.dotnet.answers = self.answers();
        self.functions_with_an_arrow();
        let mut names = Names::default();
        let mut given = Vec::new();
        match self.language {
            Language::CSharp => self.names_of_csharp(&mut names, &mut given),
            Language::Basic => self.names_of_basic(&mut names, &mut given),
            _ => self.names_of_powershell(&mut names, &mut given),
        }
        if names.count > MOST_NAMES || given.len() > MOST_VALUES {
            return;
        }
        for Given { at, value } in given {
            let field = at.checked_sub(2).is_some_and(|owner| {
                self.is_sign(at - 1, ".")
                    && (self.is_word(owner, "this") || self.is_word(owner, "Me"))
            }) && self.language == Language::CSharp;
            let name = match self.language {
                Language::PowerShell => self.name_in_powershell(at),
                _ => self.folded(self.text(at)),
            };
            let Some(declared) = names.innermost(&name, at, field) else {
                continue;
            };
            declared.worth = match (&declared.worth, value) {
                (Worth::Nothing, Some(value)) => Worth::One(value),
                _ => Worth::Open,
            };
        }
        self.dotnet.names = names;
    }

    /// `byte[] HMAC(byte[] key, string text) => ...;` is a function of the
    /// file, as is one with its body in brackets.
    fn functions_with_an_arrow(&mut self) {
        if self.language != Language::CSharp {
            return;
        }
        for at in 1..self.tokens.len() {
            if !self.is_sign(at + 1, "(") || self.type_before(at).is_none() {
                continue;
            }
            let (Some(name), Some(close)) = (self.word(at), self.closes(at + 1)) else {
                continue;
            };
            let arrow = self.is_sign(close + 1, "=") && self.is_sign(close + 2, ">");
            if arrow && self.own.len() < MOST_NAMES {
                self.own.insert(name.to_string());
            }
        }
    }

    /// The functions of the file with a yes or a no as their result, and
    /// whether each one of that name only says yes.
    fn answers(&self) -> HashMap<String, bool> {
        let mut answers = HashMap::new();
        if self.language != Language::CSharp {
            return answers;
        }
        for at in 1..self.tokens.len() {
            if !self.is_word(at - 1, "bool") || !self.is_sign(at + 1, "(") {
                continue;
            }
            let (Some(name), Some(close)) = (self.word(at), self.closes(at + 1)) else {
                continue;
            };
            let arrow = self.is_sign(close + 1, "=") && self.is_sign(close + 2, ">");
            let body = if arrow { close + 3 } else { close + 1 };
            let yes = self.only_says_yes(body);
            if answers.len() < MOST_ANSWERS {
                *answers.entry(name.to_string()).or_insert(true) &= yes;
            } else {
                return HashMap::new();
            }
        }
        answers
    }

    // ---- C#

    fn names_of_csharp(&self, names: &mut Names, given: &mut Vec<Given>) {
        let mut around: Vec<Block> = Vec::new();
        for at in 0..self.tokens.len() {
            while around.last().is_some_and(|block| block.within.end <= at) {
                around.pop();
            }
            match self.kind(at) {
                Some(Kind::Sign) => match self.text(at) {
                    "{" | "(" | "[" => {
                        if let Some(close) = self.closes(at) {
                            let outer = around.last().map(|block| block.holds);
                            let holds = self.holds(at, outer);
                            around.push(Block {
                                within: at..close,
                                holds,
                            });
                        }
                    }
                    "=" if self.is_sign(at + 1, ">") => self.given_to_a_lambda(at, names),
                    "=" => self.taken_apart(at, given),
                    _ => {}
                },
                Some(Kind::Word) => self.word_in_csharp(at, &around, names, given),
                _ => {}
            }
            if names.count > MOST_NAMES || given.len() > MOST_VALUES {
                return;
            }
        }
    }

    fn whole(&self) -> Range<usize> {
        0..self.tokens.len()
    }

    fn word_in_csharp(
        &self,
        at: usize,
        around: &[Block],
        names: &mut Names,
        given: &mut Vec<Given>,
    ) {
        let text = self.text(at);
        if NO_NAMES.contains(&text) {
            return;
        }
        let twice = |at: usize, sign: &str| self.is_sign(at, sign) && self.is_sign(at + 1, sign);
        let before = at.checked_sub(1);
        // `x++`, `--x`
        let stepped = twice(at + 1, "+")
            || twice(at + 1, "-")
            || at
                .checked_sub(2)
                .is_some_and(|before| twice(before, "+") || twice(before, "-"));
        // `F(out x)`
        let lent = before.is_some_and(|before| matches!(self.text(before), "out" | "ref"))
            && (self.is_sign(at + 1, ",") || self.is_sign(at + 1, ")"));
        if stepped || lent {
            given.push(Given { at, value: None });
            return;
        }
        let Some(of_type) = self.type_before(at) else {
            self.assigned_in_csharp(at, around, given);
            return;
        };
        let next = at + 1;
        let equals = self.is_sign(next, "=") && !self.is_sign(next + 1, "=");
        let arrow = equals && self.is_sign(next + 1, ">");
        // `x is RSA rsa && ...`, `case RSA rsa when ...`
        let pattern = self
            .path_start(of_type)
            .checked_sub(1)
            .is_some_and(|word| matches!(self.text(word), "is" | "not" | "case" | "and" | "or"));
        let property = self.is_sign(next, "{");
        let ends =
            [";", ",", ")"].iter().any(|sign| self.is_sign(next, sign)) || self.is_word(next, "in");
        if !(equals || ends || property || pattern) {
            return;
        }
        let modifiers = self.modifiers(of_type);
        let mut worth = if pattern || self.is_word(next, "in") {
            Worth::Open
        } else if arrow {
            Worth::One(next + 2..self.end_of_value(next + 2))
        } else if equals {
            Worth::One(next + 1..self.end_of_value(next + 1))
        } else if property {
            self.worth_of_property(next)
        } else {
            Worth::Nothing
        };
        let place = around.last().cloned().unwrap_or(Block {
            within: self.whole(),
            holds: Holds::Statements,
        });
        let mut class = None;
        let within = match place.holds {
            Holds::Values => return,
            Holds::Statements => place.within,
            Holds::Class(name) => {
                class = Some(name);
                let has = |words: &[&str]| modifiers.iter().any(|word| words.contains(word));
                let shown = has(&["public", "protected", "internal"]);
                let settled = has(&["const", "readonly"]) || property || arrow;
                // Another file may give it a value, or another class its own.
                if (shown && !settled) || has(&["virtual", "abstract"]) {
                    worth = Worth::Open;
                }
                place.within
            }
            Holds::Others => {
                let open = place.within.start;
                let word = open.checked_sub(1).map_or("", |word| self.text(word));
                let statement = STATEMENTS.contains(&word);
                let body = if statement {
                    None
                } else {
                    self.body_behind(place.within.end)
                };
                if !statement || matches!(worth, Worth::Nothing) {
                    worth = Worth::Open;
                }
                match body {
                    Some(end) => open..end,
                    None => self.outer_block(around),
                }
            }
        };
        let declared = Declared {
            within,
            class,
            of_type: Some(of_type),
            worth,
        };
        names.declare(text.to_string(), declared, &self.whole());
    }

    /// The block of statements or members around round brackets.
    fn outer_block(&self, around: &[Block]) -> Range<usize> {
        around
            .iter()
            .rev()
            .take(MOST_AROUND)
            .find(|block| matches!(block.holds, Holds::Statements | Holds::Class(_)))
            .map_or_else(|| self.whole(), |block| block.within.clone())
    }

    /// `x = ...`, `this.x = ...`, `x += ...` where the name is declared
    /// elsewhere.
    fn assigned_in_csharp(&self, at: usize, around: &[Block], given: &mut Vec<Given>) {
        // `new X { Name = ... }` is a field of another object.
        if around
            .last()
            .is_some_and(|block| block.holds == Holds::Values)
        {
            return;
        }
        let of_another = at.checked_sub(1).is_some_and(|dot| {
            self.is_sign(dot, ".")
                && !dot
                    .checked_sub(1)
                    .is_some_and(|at| self.is_word(at, "this"))
        });
        if of_another {
            return;
        }
        let next = at + 1;
        if self.is_sign(next, "=") {
            if !self.is_sign(next + 1, "=") && !self.is_sign(next + 1, ">") {
                let value = next + 1..self.end_of_value(next + 1);
                let value = Some(value);
                given.push(Given { at, value });
            }
            return;
        }
        let adds = self.kind(next) == Some(Kind::Sign)
            && match self.text(next) {
                "+" | "-" | "*" | "/" | "%" | "&" | "|" | "^" => self.is_sign(next + 1, "="),
                // `??=`, `<<=`, `>>=`
                sign @ ("?" | "<" | ">") => {
                    self.is_sign(next + 1, sign) && self.is_sign(next + 2, "=")
                }
                _ => false,
            };
        if adds {
            given.push(Given { at, value: None });
        }
    }

    /// `(a, b) = F();`: each name in the brackets has a value that is not
    /// settled.
    fn taken_apart(&self, at: usize, given: &mut Vec<Given>) {
        let Some(open) = at
            .checked_sub(1)
            .filter(|_| !self.is_sign(at + 1, "="))
            .and_then(|close| self.opens(close))
            .filter(|open| self.is_sign(*open, "("))
        else {
            return;
        };
        for inside in open + 1..at.min(open + 60) {
            if self.kind(inside) == Some(Kind::Word)
                && (self.is_sign(inside + 1, ",") || self.is_sign(inside + 1, ")"))
            {
                let value = None;
                given.push(Given { at: inside, value });
            }
        }
    }

    /// `x => ...`, `(a, b) => ...`: names without a type.
    fn given_to_a_lambda(&self, at: usize, names: &mut Names) {
        let Some(before) = at.checked_sub(1) else {
            return;
        };
        let inside = match self.opens(before) {
            Some(open) if self.is_sign(open, "(") => open + 1..before.min(open + 60),
            Some(_) => return,
            None => before..before + 1,
        };
        let from = at + 2;
        let end = if self.is_sign(from, "{") {
            self.closes(from).unwrap_or(from)
        } else {
            self.end_of_value(from)
        };
        for name in inside {
            let alone =
                name == before || self.is_sign(name + 1, ",") || self.is_sign(name + 1, ")");
            let of_another = name
                .checked_sub(1)
                .is_some_and(|dot| self.is_sign(dot, "."));
            let Some(text) = self.word(name) else {
                continue;
            };
            if !alone || of_another || self.type_before(name).is_some() {
                continue;
            }
            let declared = Declared {
                within: name..end,
                class: None,
                of_type: None,
                worth: Worth::Open,
            };
            names.declare(text.to_string(), declared, &self.whole());
        }
    }

    /// The last word of the type in front of a name that is declared:
    /// `byte[] key`, `List<int>? sizes`.
    fn type_before(&self, at: usize) -> Option<usize> {
        let mut place = at.checked_sub(1)?;
        for _ in 0..6 {
            if self.kind(place)? == Kind::Word {
                return (!NO_TYPES.contains(&self.text(place))).then_some(place);
            }
            if self.kind(place)? != Kind::Sign {
                return None;
            }
            place = match self.text(place) {
                // Not `x ?? y`
                "?" if !self.is_sign(place.checked_sub(1)?, "?") => place - 1,
                "]" => self.opens(place)?.checked_sub(1)?,
                ">" => self.before_type_arguments(place)?,
                _ => return None,
            };
        }
        None
    }

    /// The word in front of `<...>` that ends at a place.
    fn before_type_arguments(&self, end: usize) -> Option<usize> {
        let mut depth = 0u32;
        for at in (end.saturating_sub(40)..=end).rev() {
            match self.kind(at)? {
                Kind::Word => {}
                Kind::Sign => match self.text(at) {
                    ">" => depth += 1,
                    "<" => {
                        depth -= 1;
                        if depth == 0 {
                            return at.checked_sub(1);
                        }
                    }
                    "," | "." | "?" | "[" | "]" => {}
                    _ => return None,
                },
                _ => return None,
            }
        }
        None
    }

    fn path_start(&self, last: usize) -> usize {
        self.path(last).1
    }

    /// The words in front of the type of a member.
    fn modifiers(&self, of_type: usize) -> Vec<&'a str> {
        let start = self.path_start(of_type);
        (start.saturating_sub(6)..start)
            .rev()
            .map_while(|at| self.word(at))
            .collect()
    }

    /// `{ get; }`, `{ get; } = value;`, `{ get; private set; }`.
    fn worth_of_property(&self, open: usize) -> Worth {
        let Some(close) = self.closes(open).filter(|close| *close < open + 60) else {
            return Worth::Open;
        };
        for at in open..close {
            let reads = self.is_word(at, "get") && !self.is_sign(at + 1, ";");
            let writes = self.is_word(at, "set") || self.is_word(at, "init");
            let own = at
                .checked_sub(1)
                .is_some_and(|before| self.is_word(before, "private"));
            if reads || (writes && !own) {
                return Worth::Open;
            }
        }
        if self.is_sign(close + 1, "=") {
            return Worth::One(close + 2..self.end_of_value(close + 2));
        }
        Worth::Nothing
    }

    /// The end of the body of a function whose round brackets close here.
    /// `None` for a call.
    fn body_behind(&self, close: usize) -> Option<usize> {
        let next = close + 1;
        if self.is_sign(next, "{") {
            return self.closes(next);
        }
        if self.is_sign(next, "=") && self.is_sign(next + 1, ">") {
            let from = next + 2;
            return if self.is_sign(from, "{") {
                self.closes(from)
            } else {
                Some(self.end_of_value(from))
            };
        }
        // `A(int x) : base(x) {`, `F<T>(T x) where T : new() {`
        if self.is_sign(next, ":") || self.is_word(next, "where") {
            let end = (next..next + 120).find(|at| {
                self.kind(*at).is_none() || self.is_sign(*at, "{") || self.is_sign(*at, ";")
            })?;
            return self.closes(end);
        }
        None
    }

    /// Whether what ends at a word is made there: `new X`, `new`, `stackalloc
    /// byte`.
    fn is_made(&self, last: usize) -> bool {
        let made = |at: usize| self.is_word(at, "new") || self.is_word(at, "stackalloc");
        made(last) || self.path_start(last).checked_sub(1).is_some_and(made)
    }

    fn holds(&self, at: usize, outer: Option<Holds>) -> Holds {
        if !self.is_sign(at, "{") {
            return Holds::Others;
        }
        let Some(before) = at.checked_sub(1) else {
            return Holds::Statements;
        };
        let is = |sign: &str| self.is_sign(before, sign);
        if is(">")
            && before
                .checked_sub(1)
                .is_some_and(|at| self.is_sign(at, "="))
        {
            return Holds::Statements;
        }
        let made = if is(")") || is("]") {
            self.opens(before)
                .and_then(|open| open.checked_sub(1))
                .is_some_and(|name| self.is_made(name))
        } else if is(">") {
            self.before_type_arguments(before)
                .is_some_and(|name| self.is_made(name))
        } else {
            self.kind(before) == Some(Kind::Word)
                && (matches!(self.text(before), "with" | "switch") || self.is_made(before))
        };
        let of_a_list = is("=") || is(",") || is("(") || (is("{") && outer == Some(Holds::Values));
        if made || of_a_list {
            return Holds::Values;
        }
        self.header(at)
    }

    /// What the words in front of `{` begin: a class, an enumeration, or
    /// statements.
    fn header(&self, open: usize) -> Holds {
        let mut place = open;
        for _ in 0..40 {
            let Some(before) = place.checked_sub(1) else {
                break;
            };
            place = before;
            match self.kind(place) {
                Some(Kind::Sign) => match self.text(place) {
                    ";" | "{" | "}" => break,
                    ")" | "]" => place = self.opens(place).unwrap_or(place),
                    _ => {}
                },
                Some(Kind::Word) => {
                    let of_a_type = place
                        .checked_sub(1)
                        .is_some_and(|at| self.is_sign(at, ":") || self.is_sign(at, ","));
                    match self.text(place) {
                        "enum" => return Holds::Values,
                        "class" | "struct" | "record" | "interface" if !of_a_type => {
                            let mut name = place + 1;
                            if matches!(self.text(name), "class" | "struct") {
                                name += 1;
                            }
                            return Holds::Class(name);
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
        }
        Holds::Statements
    }

    // ---- Visual Basic

    fn names_of_basic(&self, names: &mut Names, given: &mut Vec<Given>) {
        let procedures = self.procedures_of_basic();
        let mut next = procedures.iter().peekable();
        for at in 0..self.tokens.len() {
            while next.peek().is_some_and(|within| within.end <= at) {
                next.next();
            }
            let within = next
                .peek()
                .filter(|within| within.contains(&at))
                .map_or_else(|| self.whole(), |within| (*within).clone());
            if self.kind(at) == Some(Kind::Word) {
                self.word_in_basic(at, within, names, given);
            }
            if names.count > MOST_NAMES || given.len() > MOST_VALUES {
                return;
            }
        }
    }

    /// The functions of a file, each from its first word to its `End`.
    fn procedures_of_basic(&self) -> Vec<Range<usize>> {
        let mut procedures = Vec::new();
        let mut begun = None;
        for at in 0..self.tokens.len() {
            let begins = ["sub", "function", "operator"]
                .iter()
                .any(|word| self.is_word(at, word));
            if !begins {
                continue;
            }
            let before = at.checked_sub(1);
            let is = |word: &str| before.is_some_and(|before| self.is_word(before, word));
            if is("end") {
                if let Some(from) = begun.take() {
                    procedures.push(from..at);
                }
            } else if before.is_none_or(|before| {
                matches!(self.kind(before), Some(Kind::LineEnd))
                    || (self.kind(before) == Some(Kind::Word) && !is("exit") && !is("declare"))
            }) {
                begun = Some(at);
            }
        }
        procedures
    }

    fn word_in_basic(
        &self,
        at: usize,
        within: Range<usize>,
        names: &mut Names,
        given: &mut Vec<Given>,
    ) {
        let before = at.checked_sub(1);
        let is = |word: &str| before.is_some_and(|before| self.is_word(before, word));
        let begins = before.is_none_or(|before| {
            self.kind(before) == Some(Kind::LineEnd) || self.is_sign(before, ":")
        }) || ["then", "else", "let", "set"].iter().any(|word| is(word));
        let declares = DECLARES_IN_BASIC.iter().any(|word| is(word))
            && !DECLARES_IN_BASIC.iter().any(|word| self.is_word(at, word));
        // `key(31)`, `key()`
        let behind = match self.closes(at + 1) {
            Some(close) if self.is_sign(at + 1, "(") => close + 1,
            _ => at + 1,
        };
        let typed = self.is_word(behind, "as");
        let made = typed && self.is_word(behind + 1, "new");
        let of_type = typed
            .then(|| self.last_of_type(if made { behind + 2 } else { behind + 1 }))
            .flatten();
        let sign = if typed {
            // `As Byte() = ...`
            let last = of_type.unwrap_or(behind);
            match self.closes(last + 1) {
                Some(close) if self.is_sign(last + 1, "(") => close + 1,
                _ => last + 1,
            }
        } else {
            behind
        };
        let value = if made {
            Some(behind + 1..self.end_of_value(behind + 1))
        } else {
            self.is_sign(sign, "=")
                .then(|| sign + 1..self.end_of_value(sign + 1))
        };
        if declares {
            let modifiers = (at.saturating_sub(5)..at)
                .rev()
                .map_while(|at| self.word(at))
                .map(str::to_ascii_lowercase)
                .collect::<Vec<_>>();
            let has = |words: &[&str]| modifiers.iter().any(|m| words.contains(&m.as_str()));
            let shown = has(&["public", "friend", "protected"]) && !has(&["const", "readonly"]);
            let worth = match value {
                _ if shown || has(&["for", "each"]) => Worth::Open,
                Some(value) => Worth::One(value),
                None => Worth::Nothing,
            };
            let declared = Declared {
                within,
                class: None,
                of_type,
                worth,
            };
            names.declare(self.folded(self.text(at)), declared, &self.whole());
            return;
        }
        // `Sub F(ByVal key As Byte(), bits As Integer)`
        let given_by_a_caller = typed
            && (["byval", "byref", "optional", "paramarray"]
                .iter()
                .any(|word| is(word))
                || before.is_some_and(|at| self.is_sign(at, "(") || self.is_sign(at, ",")));
        if given_by_a_caller {
            let declared = Declared {
                within,
                class: None,
                of_type,
                worth: Worth::Open,
            };
            names.declare(self.folded(self.text(at)), declared, &self.whole());
            return;
        }
        if !begins {
            return;
        }
        let adds = matches!(self.text(at + 1), "+" | "-" | "*" | "/" | "&" | "\\" | "^")
            && self.is_sign(at + 2, "=");
        if !adds && !self.is_sign(at + 1, "=") {
            return;
        }
        // A name that is used without `Dim`.
        let name = self.folded(self.text(at));
        if names.innermost(&name, at, false).is_none() {
            let declared = Declared {
                within: self.whole(),
                class: None,
                of_type: None,
                worth: Worth::Nothing,
            };
            names.declare(name, declared, &self.whole());
        }
        given.push(Given {
            at,
            value: value.filter(|_| !adds),
        });
    }

    /// The last word of a type that begins here: `System.Text.Encoding`.
    fn last_of_type(&self, from: usize) -> Option<usize> {
        self.word(from)?;
        let mut last = from;
        for _ in 0..8 {
            if !self.is_sign(last + 1, ".") || self.word(last + 2).is_none() {
                break;
            }
            last += 2;
        }
        Some(last)
    }

    // ---- PowerShell

    /// The variable that begins at a token, by the token of its name and the
    /// one behind it: `$name`, `$script:name`, `${name}`. All names count for
    /// the whole file, so the scope in front makes no difference.
    pub(super) fn variable_at(&self, at: usize) -> Option<(usize, usize)> {
        let word = self.word(at).filter(|word| word.starts_with('$'))?;
        if word == "$" {
            let braced = self.is_sign(at + 1, "{")
                && self.word(at + 2).is_some()
                && self.is_sign(at + 3, "}");
            return braced.then_some((at + 2, at + 4));
        }
        let scope = ["$script", "$global", "$local", "$private", "$using"];
        if scope.iter().any(|scope| self.same(word, scope))
            && self.is_sign(at + 1, ":")
            && self.word(at + 2).is_some()
        {
            return Some((at + 2, at + 3));
        }
        Some((at, at + 1))
    }

    /// The name under which the token of a name is held: `$name`, and
    /// `command:parameter` for a key of `$PSDefaultParameterValues`.
    pub(super) fn name_in_powershell(&self, at: usize) -> String {
        let name = self.folded(self.text(at));
        match name.split_once(':') {
            // "Get-*:Algorithm": it may mean any command.
            Some((command, parameter)) if command.contains(['*', '?', '[']) => {
                format!("*:{parameter}")
            }
            Some(_) => name,
            None if name.starts_with('$') => name,
            None => format!("${name}"),
        }
    }

    /// A key of `$PSDefaultParameterValues` and its value:
    /// `['Get-FileHash:Algorithm'] = 'MD5'`, also in a table and in `Add`.
    fn default_in_powershell(&self, at: usize) -> Option<Given> {
        let (command, _) = self.plain_text(at)?.split_once(':')?;
        if !command.contains(['-', '*']) {
            return None;
        }
        let sign = at + 1 + usize::from(self.is_sign(at + 1, "]"));
        let value = (self.is_sign(sign, "=") || self.is_sign(sign, ","))
            .then(|| sign + 1..self.end_of_value(sign + 1))
            .filter(|value| !self.is_sign(value.end, ","));
        Some(Given { at, value })
    }

    /// The name that a command puts a value into: `Set-Variable h 'MD5'`,
    /// `-OutVariable h`.
    fn given_by_a_command(&self, at: usize) -> Option<usize> {
        let is = |words: &[&str]| words.iter().any(|word| self.is_word(at, word));
        let name = if is(&["Set-Variable", "New-Variable", "sv", "nv"]) {
            let named = self.is_sign(at + 1, "-") && self.is_word(at + 2, "Name");
            at + 1 + 2 * usize::from(named)
        } else if is(&["OutVariable", "ov", "PipelineVariable", "pv"])
            && at
                .checked_sub(1)
                .is_some_and(|before| self.is_sign(before, "-"))
        {
            at + 1
        } else {
            return None;
        };
        self.word(name).or_else(|| self.plain_text(name))?;
        Some(name)
    }

    fn names_of_powershell(&self, names: &mut Names, given: &mut Vec<Given>) {
        let mut give = |one: Given| {
            let name = self.name_in_powershell(one.at);
            if names.innermost(&name, one.at, false).is_none() {
                let declared = Declared {
                    within: self.whole(),
                    class: None,
                    of_type: None,
                    worth: Worth::Nothing,
                };
                names.declare(name, declared, &self.whole());
            }
            given.push(one);
            names.count <= MOST_NAMES && given.len() <= MOST_VALUES
        };
        let mut around: Vec<Range<usize>> = Vec::new();
        let mut defaults = false;
        for at in 0..self.tokens.len() {
            while around.last().is_some_and(|within| within.end <= at) {
                around.pop();
            }
            if self.is_sign(at, "(") || self.is_sign(at, "{") {
                if let Some(close) = self.closes(at) {
                    around.push(at..close);
                }
                continue;
            }
            defaults = defaults || self.is_word(at, "$PSDefaultParameterValues");
            let by_a_command = self
                .given_by_a_command(at)
                .map(|at| Given { at, value: None });
            let of_defaults = defaults.then(|| self.default_in_powershell(at)).flatten();
            if let Some(one) = by_a_command.or(of_defaults) {
                if !give(one) {
                    return;
                }
                continue;
            }
            let Some((name, next)) = self.variable_at(at) else {
                continue;
            };
            let inside = around
                .last()
                .map(|within| within.start)
                .filter(|open| self.is_sign(*open, "("));
            let of_a_function = inside.is_some_and(|open| {
                open.checked_sub(1)
                    .is_some_and(|word| self.is_word(word, "param"))
                    || open
                        .checked_sub(2)
                        .is_some_and(|word| self.is_word(word, "function"))
            });
            let equals = self.is_sign(next, "=");
            let adds = matches!(self.text(next), "+" | "-" | "*" | "/" | "%")
                && (self.is_sign(next + 1, "=") || self.text(next) == self.text(next + 1));
            let lent = at
                .checked_sub(2)
                .is_some_and(|word| self.is_word(word, "ref") && self.is_sign(at - 1, "]"));
            let looped = self.is_word(next, "in");
            if !(equals || adds || lent || looped || of_a_function) {
                continue;
            }
            // `$a, $b = 'SHA1', 'MD5'`: each has one of the values.
            let mut listed = at;
            while let Some(other) = listed.checked_sub(2).filter(|other| {
                equals
                    && self.is_sign(other + 1, ",")
                    && self.word(*other).is_some_and(|word| word.starts_with('$'))
            }) {
                let one = Given {
                    at: other,
                    value: None,
                };
                if !give(one) {
                    return;
                }
                listed = other;
            }
            // A value with a comma behind it is the first one of a list.
            let value = (equals && inside.is_none() && listed == at)
                .then(|| next + 1..self.end_of_value(next + 1))
                .filter(|value| !self.is_sign(value.end, ","));
            if !give(Given { at: name, value }) {
                return;
            }
        }
    }

    // ---- looking up

    /// The end of the expression that begins at a token.
    pub(super) fn end_of_value(&self, from: usize) -> usize {
        let ends_with_line = self.language != Language::CSharp;
        let end = self.tokens.len().min(from + MOST_OF_A_VALUE);
        let mut at = from;
        while at < end {
            match self.kind(at) {
                Some(Kind::LineEnd) if ends_with_line => break,
                Some(Kind::Sign) => match self.text(at) {
                    "(" | "[" | "{" => at = self.closes(at).unwrap_or(at),
                    ")" | "]" | "}" | ";" | "," => break,
                    _ => {}
                },
                _ => {}
            }
            at += 1;
        }
        at.min(end).max(from.min(end))
    }

    /// What the file says about a name that stands at a place.
    pub(super) fn declared(&self, parts: &[&str], at: usize) -> Option<&Declared> {
        let (last, owners) = parts.split_last()?;
        let all = self.dotnet.names.all.get(&self.folded(last))?;
        let of_class = |have: &&Declared, name: &str| {
            have.class
                .is_some_and(|class| self.same(self.text(class), name))
        };
        match owners {
            [] => all
                .iter()
                .filter(|have| have.within.contains(&at))
                .min_by_key(|have| have.within.len()),
            // The field of the class around this place, which may stand in
            // another class.
            ["this"] if self.language == Language::CSharp => all
                .iter()
                .filter(|have| have.within.contains(&at) && have.class.is_some())
                .min_by_key(|have| have.within.len()),
            ["this" | "Me" | "me"] => all
                .iter()
                .filter(|have| have.within.contains(&at))
                .max_by_key(|have| have.within.len()),
            // `Settings.KeySize`, a class of the file
            [.., owner] => {
                let mut found = all.iter().filter(|have| {
                    of_class(have, owner)
                        || (self.language == Language::Basic
                            && self.own.contains(&self.folded(owner)))
                });
                found.next().filter(|_| found.next().is_none())
            }
        }
    }

    /// The only value of a name.
    pub(super) fn one_value(&self, parts: &[&str], at: usize) -> Option<Range<usize>> {
        match &self.declared(parts, at)?.worth {
            Worth::One(value) => Some(value.clone()),
            _ => None,
        }
    }

    /// The class of a variable: the one that it is declared with, or that of
    /// its value.
    pub(super) fn class_of_name(&self, parts: &[&str], at: usize) -> Option<&'a str> {
        let declared = self.declared(parts, at)?;
        let of_type = declared.of_type.and_then(|at| self.word(at));
        match of_type {
            Some(class) if class != "var" => Some(class),
            _ => match &declared.worth {
                Worth::One(value) => self.class_of_value(value),
                _ => None,
            },
        }
    }

    /// The class of what an expression makes: `new ECDsaCng()`,
    /// `ECDsa.Create()`, `certificate.GetECDsaPrivateKey()`.
    pub(super) fn class_of_value(&self, value: &Range<usize>) -> Option<&'a str> {
        let made = self.is_word(value.start, "new") || self.is_word(value.start, "New-Object");
        if made {
            return self.word(self.last_of_type(value.start + 1)?);
        }
        let open = (value.start..value.end)
            .find(|at| self.is_sign(*at, "("))
            .filter(|open| {
                self.closes(*open)
                    .is_some_and(|close| self.next(close + 1) >= value.end)
            })?;
        self.class_of_call(open.checked_sub(1)?)
    }

    /// The class of what a call gives.
    pub(super) fn class_of_call(&self, last: usize) -> Option<&'a str> {
        let (parts, _) = self.path(last);
        let name = parts.last()?;
        // `X509Certificate2` and its extensions, in the folder
        // src/libraries/System.Security.Cryptography/ref
        for (call, class) in [
            ("GetECDsaPrivateKey", "ECDsa"),
            ("GetECDsaPublicKey", "ECDsa"),
            ("GetRSAPrivateKey", "RSA"),
            ("GetRSAPublicKey", "RSA"),
            ("GetDSAPrivateKey", "DSA"),
            ("GetDSAPublicKey", "DSA"),
        ] {
            if self.same(name, call) {
                return Some(class);
            }
        }
        let creates = self.same(name, "Create") || self.same(name, "new");
        parts
            .len()
            .checked_sub(2)
            .and_then(|owner| parts.get(owner))
            .copied()
            .filter(|_| creates)
    }
}

#[cfg(test)]
mod tests {
    use super::super::split::split;
    use super::super::{Code, Language};
    use super::Worth;

    /// The value of a name where it is used behind a mark `/*?*/`, as text.
    fn values(language: Language, text: &str) -> Vec<String> {
        let tokens = split(language, text.as_bytes());
        let mut code = Code::new(language, text.as_bytes(), tokens);
        code.match_brackets();
        code.collect();
        code.names_of_dotnet();
        let mut found = Vec::new();
        for at in 0..code.tokens.len() {
            let start = code.tokens[at].start();
            if !text[..start].ends_with("Use(") {
                continue;
            }
            // The name goes on up to the bracket.
            let last = code.closes(at - 1).unwrap() - 1;
            let (parts, _) = code.path(last);
            found.push(match code.declared(&parts, last).map(|have| &have.worth) {
                Some(Worth::One(value)) => (value.start..value.end)
                    .map(|at| code.text(at))
                    .collect::<String>(),
                Some(Worth::Nothing) => "nothing".to_string(),
                Some(Worth::Open) => "open".to_string(),
                None => "unknown".to_string(),
            });
        }
        found
    }

    #[test]
    fn a_name_has_the_value_of_its_block() {
        let text = "class A {\n\
             const int Bits = 2048; public int Shown = 1; internal static readonly int Fixed = 3;\n\
             int size; byte[]? later; int twice = 1;\n\
             public int Kept { get; } = 5; public int Free { get; set; } = 6;\n\
             int Own { get; private set; } = 7; int Made => 8; protected virtual int Over => 9;\n\
             A(int given) { this.size = given; later = new byte[4]; twice = 2; }\n\
             void One(int Bits) { Use(Bits); Use(this.Bits); Use(A.Bits); }\n\
             void Two() { Use(Bits); Use(size); Use(later); Use(twice); Use(Shown); Use(Fixed); }\n\
             void Three() { Use(Kept); Use(Free); Use(Own); Use(Made); Use(Over); Use(missing); }\n\
             void Four() { var key = 32; Use(key); { int inner = 5; } Use(inner); }\n\
             void Five() { var key = 16; Use(key); }\n\
             int Six(int key) => Use(key);\n\
             }\n";
        assert_eq!(
            values(Language::CSharp, text),
            [
                "open",
                "2048",
                "2048",
                "2048",
                "given",
                "newbyte[4]",
                "open",
                "open",
                "3",
                "5",
                "open",
                "7",
                "8",
                "open",
                "unknown",
                "32",
                "unknown",
                "16",
                "open",
            ]
        );
    }

    #[test]
    fn a_class_inside_another_one_has_its_own_fields() {
        let text = "class A {\n\
             int size = 1; int one = 2;\n\
             class B { int size = 3; void F(int size) { Use(this.size); Use(size); Use(one); } }\n\
             void G() { int size = 4; Use(this.size); Use(size); Use(B.size); Use(C.size); }\n\
             }\n";
        assert_eq!(
            values(Language::CSharp, text),
            ["3", "open", "2", "1", "4", "3", "unknown"]
        );
    }

    #[test]
    fn a_name_that_something_else_changes_has_no_value() {
        let text = "class A { void F() {\n\
             int a = 1; a++; Use(a); int b = 1; G(out b); Use(b); int c = 1; c <<= 2; Use(c);\n\
             int d = 1; (d, x) = G(); Use(d); for (int i = 0; i < 9; ++i) { Use(i); }\n\
             foreach (var e in all) Use(e); if (x is int f && f > 0) { Use(f); }\n\
             all.Select(g => Use(g)); H((h, k) => { Use(h); }); int m = 1; H(m => Use(m)); Use(m);\n\
             G(out var n); Use(n); using (var o = P()) { Use(o); } int q; q = 4; Use(q);\n\
             var r = new B { s = 5, t = 6 }; int s = 7; Use(s); r.s = 8; Use(s);\n\
             if (u == 3) Use(u); try { } catch (Error v) { Use(v); } int w = 1; if (y > w) Use(w);\n\
             int z = Big ? 1 : 2; Use(z); int zz = a ?? w; Use(w); } }\n\
             enum E { s = 1, w = 2 }\n";
        assert_eq!(
            values(Language::CSharp, text),
            [
                "open", "open", "open", "open", "open", "open", "open", "open", "open", "open",
                "1", "open", "P()", "4", "7", "7", "unknown", "open", "1", "Big?1:2", "1",
            ]
        );
    }

    #[test]
    fn visual_basic_and_powershell_have_their_own_ways() {
        let text = "Module A\n\
             Private Const Bits As Integer = 2048\n\
             Public Shown As Integer = 5\n\
             Sub One(ByVal given As Integer, other As Byte())\n\
             Dim key() As Byte = New Byte(31) {}\n\
             Dim iv As Byte() = Make()\n\
             Dim made As New Thing(4)\n\
             Use(Bits)\nUse(given)\nUse(other)\nUse(key)\nUse(iv)\nUse(made)\nUse(Shown)\n\
             If late = 3 Then Use(late)\n\
             End Sub\n\
             Function Two() As Integer\n\
             Dim key = 5\nUse(key)\nloose = 4\nUse(loose)\nkey += 1\n\
             End Function\n\
             End Module\n";
        assert_eq!(
            values(Language::Basic, text),
            [
                "2048",
                "open",
                "open",
                "NewByte(31){}",
                "Make()",
                "NewThing(4)",
                "open",
                "unknown",
                "open",
                "4",
            ]
        );
        let text = "param([int]$Bits = 2048, $Name)\n\
             $key = 32\n$twice = 1\n$twice = 2\n$added = 1\n$added += 1\n\
             function F([int]$size) { Use($size) }\n\
             foreach ($one in $all) { Use($one) }\n\
             Use($Bits); Use($Name); Use($KEY); Use($twice); Use($added)\n\
             if ($size -eq 3) { }\n";
        assert_eq!(
            values(Language::PowerShell, text),
            ["open", "open", "open", "open", "32", "open", "open"]
        );
    }

    #[test]
    fn too_many_names_are_not_followed() {
        let mut text = String::from("class A {\n");
        for _ in 0..super::MOST_BLOCKS_OF_A_NAME + 5 {
            text.push_str("void F() { int a = 1; }\n");
        }
        text.push_str("void G() { int a = 2; Use(a); int b = 3; Use(b); } }\n");
        assert_eq!(values(Language::CSharp, &text), ["2", "3"]);
        let mut text = String::from("class A { int b = 3; void G() { Use(b); }\n");
        for n in 0..super::MOST_NAMES + 5 {
            text.push_str(&format!("int a{n} = 1;\n"));
        }
        text.push_str("}\n");
        assert_eq!(values(Language::CSharp, &text), ["unknown"]);
    }
}
