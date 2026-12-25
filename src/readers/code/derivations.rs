//! The rounds and costs of password functions in languages whose call does
//! not hold the numbers itself: a value of a type of its own in Haskell
//! (`Parameters 500 32`), an object that another call takes in Dart
//! (`derivator.init(Pbkdf2Parameters(salt, 500, 32))`), and a variable of the
//! function in Erlang and Elixir.
//!
//! Only what the file settles is stated: a name counts where it is given one
//! value and nothing else in the file can be meant by it.
//!
//! Sources, read on 24 December 2026: `Crypto.KDF.PBKDF2`, `Crypto.KDF.Scrypt`,
//! `Crypto.KDF.BCrypt` and `Crypto.KDF.Argon2` of crypton; `api.dart` and the
//! files in `key_derivators` of pointycastle; the Haskell 2010 Report,
//! chapters 3 and 4.

use std::ops::Range;

use super::more;
use super::scopes::Held;
use super::split::Kind;
use super::{Code, Language};
use crate::model::{AlgorithmSpec, Family, Function};

/// How many places of a name are looked at. With more it is not followed.
const MOST_PLACES: usize = 300;
/// How far a value, a head or a line is read.
const MOST_OF_A_VALUE: usize = 400;
const MOST_OF_A_LINE: usize = 60;
/// How far back the value of a variable is looked for.
const MOST_BACK: usize = 600;
/// How many names may stand for one another.
const DEEPEST: u32 = 5;
/// The highest number that is taken for a cost.
const HIGHEST: u64 = u32::MAX as u64;

/// What the first argument of a function of crypton says.
enum First {
    /// The cost itself
    Cost,
    /// A value of this type with these fields: the name, the place, and the
    /// word for the report. Without a word it is the number of rounds.
    Fields(
        &'static str,
        &'static [(&'static str, usize, Option<&'static str>)],
    ),
}

fn first_of_haskell(symbol: &str) -> Option<First> {
    let (module, name) = symbol.rsplit_once('.')?;
    Some(match (module, name) {
        ("Crypto.KDF.PBKDF2", name)
            if name.starts_with("fastPBKDF2_") || name.starts_with("tryFastPBKDF2_") =>
        {
            First::Fields("Parameters", &[("iterCounts", 0, None)])
        }
        ("Crypto.KDF.Scrypt", "generate" | "tryGenerate") => First::Fields(
            "Parameters",
            &[
                ("n", 0, Some("N")),
                ("r", 1, Some("r")),
                ("p", 2, Some("p")),
            ],
        ),
        ("Crypto.KDF.Argon2", "hash") => First::Fields(
            "Options",
            &[
                ("memory", 1, Some("memory in KiB")),
                ("iterations", 0, Some("passes")),
                ("parallelism", 2, Some("lanes")),
            ],
        ),
        ("Crypto.KDF.BCrypt", "hashPassword" | "tryHashPassword" | "bcrypt" | "tryBcrypt") => {
            First::Cost
        }
        _ => return None,
    })
}

/// The classes of pointycastle that hold the numbers of a password function.
pub(super) const PARAMETERS_OF_DART: [(&str, Family); 3] = [
    ("Pbkdf2Parameters", Family::Pbkdf2),
    ("ScryptParameters", Family::Scrypt),
    ("Argon2Parameters", Family::Argon2),
];

impl Code<'_> {
    fn note_costs(&mut self, said: &[String]) {
        if let (Some(find), false) = (self.finds.last_mut(), said.is_empty()) {
            find.note = Some(said.join(", "));
        }
    }

    // ---- Haskell

    /// Gives the last find the numbers of its call: `fastPBKDF2_SHA1
    /// (Parameters 500 32) password salt`, `hashPassword 12 password`.
    pub(super) fn costs_of_haskell(&mut self, at: usize) {
        let first = self.finds.last().map(|find| first_of_haskell(&find.symbol));
        let Some(first) = first.flatten() else {
            return;
        };
        let Some(argument) = self.first_argument_of_haskell(at) else {
            return;
        };
        match first {
            First::Cost => {
                if let Some(cost) = self.number_of_haskell(argument, 0) {
                    self.note_costs(&[format!("cost {cost}")]);
                }
            }
            First::Fields(of_type, fields) => {
                let mut said = Vec::new();
                for (field, place, word) in fields {
                    let number = self.field_of_haskell(argument.clone(), of_type, field, *place, 0);
                    match (number, word) {
                        (Some(rounds), None) => self.state_rounds(rounds),
                        (Some(number), Some(word)) => said.push(format!("{word} {number}")),
                        (None, _) => {}
                    }
                }
                self.note_costs(&said);
            }
        }
    }

    /// How far a token stands from the start of its line.
    fn indent_of(&self, at: usize) -> usize {
        let start = self.tokens.get(at).map_or(0, super::Token::start);
        let from = start.saturating_sub(MOST_OF_A_VALUE);
        let before = self.data.get(from..start).unwrap_or_default();
        let line = before.iter().rposition(|byte| *byte == b'\n');
        line.map_or(before.len(), |end| before.len() - end - 1)
    }

    fn is_first_in_line(&self, at: usize) -> bool {
        at.checked_sub(1)
            .is_none_or(|before| self.kind(before) == Some(Kind::LineEnd))
    }

    fn first_of_line(&self, at: usize) -> usize {
        (at.saturating_sub(MOST_OF_A_VALUE)..=at)
            .rev()
            .find(|at| self.is_first_in_line(*at))
            .unwrap_or(at)
    }

    /// The first argument behind the name of a function. A line that goes on
    /// with an expression stands further to the right than its beginning.
    fn first_argument_of_haskell(&self, at: usize) -> Option<Range<usize>> {
        let mut place = self.next(at + 1);
        // `hashPassword @IO 12`
        for _ in 0..4 {
            if !self.is_sign(place, "@") {
                break;
            }
            place = self.next(self.end_of_haskell(place + 1)?);
        }
        if self.line(place) != self.line(at)
            && self.indent_of(place) <= self.indent_of(self.first_of_line(at))
        {
            return None;
        }
        Some(place..self.end_of_haskell(place)?)
    }

    /// The place behind an argument: a name, a number, what stands in
    /// brackets, each with the fields in `{ }` behind it.
    fn end_of_haskell(&self, from: usize) -> Option<usize> {
        let mut end = match self.kind(from)? {
            Kind::Number | Kind::Text => return Some(from + 1),
            Kind::Word => {
                let mut last = from;
                while self.is_sign(last + 1, ".")
                    && self.follows_closely(last + 1)
                    && self.follows_closely(last + 2)
                    && self.word(last + 2).is_some()
                {
                    last += 2;
                }
                last + 1
            }
            Kind::Sign if self.is_sign(from, "(") || self.is_sign(from, "[") => {
                self.closes(from)? + 1
            }
            _ => return None,
        };
        // Only spaces or a line further to the right stand between them.
        for _ in 0..4 {
            let open = self.next(end);
            let goes_on = open == end || self.indent_of(open) > 0;
            match self.closes(open).filter(|_| self.is_sign(open, "{")) {
                Some(close) if goes_on => end = close + 1,
                _ => break,
            }
        }
        Some(end)
    }

    /// Without the ends of lines around it and the brackets of its own.
    fn bare_of_haskell(&self, part: Range<usize>) -> Range<usize> {
        let (mut from, mut to) = (part.start, part.end);
        loop {
            from = self.next(from);
            while to > from && self.kind(to - 1) == Some(Kind::LineEnd) {
                to -= 1;
            }
            if from < to && self.is_sign(from, "(") && self.closes(from) == Some(to - 1) {
                from += 1;
                to -= 1;
            } else {
                return from..to.max(from);
            }
        }
    }

    /// The number that a field has in a value of a type.
    fn field_of_haskell(
        &self,
        part: Range<usize>,
        of_type: &str,
        field: &str,
        place: usize,
        depth: u32,
    ) -> Option<u32> {
        let part = self.bare_of_haskell(part);
        if depth > DEEPEST || self.word(part.start).is_none() {
            return None;
        }
        let whole = self.end_of_haskell(part.start)?;
        let end = (part.start..whole)
            .find(|at| self.is_sign(*at, "{"))
            .unwrap_or(whole);
        let last = (part.start..end)
            .rev()
            .find(|at| self.word(*at).is_some())?;
        // Of several `{ }` the last one that has the field counts.
        let mut open = end;
        let mut given = None;
        while open < whole {
            open = self.next(open);
            let Some(close) = self.closes(open) else {
                break;
            };
            for entry in self.parts(open + 1, close) {
                let sign = (entry.clone()).find(|at| self.is_sign(*at, "="));
                let Some(sign) = sign else {
                    // `Parameters { .. }`: the fields come from elsewhere.
                    let names = entry.clone().filter_map(|at| self.word(at));
                    if names.last().is_none_or(|name| name == field) {
                        given = None;
                        if self.is_word(last, of_type) {
                            return None;
                        }
                    }
                    continue;
                };
                if self.before(sign).is_some_and(|at| self.is_word(at, field)) {
                    given = Some(sign + 1..entry.end);
                }
            }
            open = close + 1;
        }
        if let Some(given) = given {
            return self.number_of_haskell(given, depth + 1);
        }
        if self.is_word(last, of_type) {
            if whole > end {
                return None;
            }
            let mut from = whole;
            for turn in 0..=place {
                from = self.next(from);
                let to = self.end_of_haskell(from).filter(|to| *to <= part.end)?;
                if turn == place {
                    return self.number_of_haskell(from..to, depth + 1);
                }
                from = to;
            }
        }
        // A name, with other fields or without: nothing else behind it.
        let alone = last == part.start && self.next(whole) >= part.end;
        let value = self.binding_of_haskell(last).filter(|_| alone)?;
        self.field_of_haskell(value, of_type, field, place, depth + 1)
    }

    /// `1_000`, `2 ^ 14`, `64 * 1024`, `(4 :: Int)`, `rounds`.
    fn number_of_haskell(&self, part: Range<usize>, depth: u32) -> Option<u32> {
        let mut part = self.bare_of_haskell(part);
        if depth > DEEPEST || part.is_empty() || part.len() > MOST_OF_A_LINE {
            return None;
        }
        // The type stands behind the whole expression.
        let typed = (part.start..part.end).find(|at| {
            self.is_sign(*at, ":") && self.is_sign(at + 1, ":") && self.open_at_most(&part, *at)
        });
        if let Some(typed) = typed {
            part.end = typed;
            return self.number_of_haskell(part, depth + 1);
        }
        for (sign, start) in [("+", 0u64), ("*", 1)] {
            let parts = self.split_at_sign(&part, sign);
            if parts.len() > 1 {
                let mut whole = start;
                for part in parts {
                    let number = u64::from(self.number_of_haskell(part, depth + 1)?);
                    whole = if sign == "+" {
                        whole.checked_add(number)?
                    } else {
                        whole.checked_mul(number)?
                    };
                }
                return u32::try_from(whole.min(HIGHEST + 1)).ok();
            }
        }
        if let [base, power] = self.split_at_sign(&part, "^").as_slice() {
            let base = self.number_of_haskell(base.clone(), depth + 1)?;
            let power = self.number_of_haskell(power.clone(), depth + 1)?;
            return base.checked_pow(power);
        }
        if part.len() != 1 {
            return None;
        }
        match self.kind(part.start)? {
            Kind::Number => super::number(self.text(part.start)),
            Kind::Word => {
                let value = self.binding_of_haskell(part.start)?;
                self.number_of_haskell(value, depth + 1)
            }
            _ => None,
        }
    }

    /// Whether a place stands in no bracket that begins inside the part.
    fn open_at_most(&self, part: &Range<usize>, at: usize) -> bool {
        self.open_at(at).is_none_or(|open| open < part.start)
    }

    fn split_at_sign(&self, part: &Range<usize>, sign: &str) -> Vec<Range<usize>> {
        let mut parts = Vec::new();
        let mut start = part.start;
        for at in part.clone() {
            if self.is_sign(at, sign) && self.open_at_most(part, at) {
                parts.push(start..at);
                start = at + 1;
            }
        }
        parts.push(start..part.end);
        parts
    }

    /// What a name is given, where the file binds it once and uses it for
    /// nothing else: no argument, no part of a pattern, no `name <- ...`.
    fn binding_of_haskell(&self, used: usize) -> Option<Range<usize>> {
        let name = self.word(used)?;
        if !name.starts_with(|c: char| c.is_ascii_lowercase() || c == '_') {
            return None;
        }
        let places = self.places_of_word(name);
        if places.len() > MOST_PLACES {
            return None;
        }
        let mut bound = None;
        for at in places {
            let at = usize::try_from(*at).ok()?;
            match self.meaning_in_haskell(at) {
                Meaning::Use => {}
                Meaning::Binding if bound.is_none() => bound = Some(at),
                Meaning::Binding | Meaning::Given => return None,
            }
        }
        let bound = bound?;
        // One of a function counts inside of it.
        if self.indent_of(bound) > 0 {
            let (from, to) = (bound.min(used), bound.max(used));
            let apart = to - from > MOST_OF_A_VALUE * 10
                || (from + 1..=to).any(|at| {
                    self.is_first_in_line(at)
                        && self.indent_of(at) == 0
                        && self.kind(at) != Some(Kind::LineEnd)
                });
            if apart {
                return None;
            }
        }
        let column = self.indent_of(bound);
        let from = bound + 2;
        let mut end = from;
        while end < from + MOST_OF_A_VALUE {
            let ends = match self.kind(end) {
                None => true,
                Some(Kind::Sign) => match self.text(end) {
                    ";" | "," | ")" | "]" | "}" | "|" => true,
                    "(" | "[" | "{" => {
                        end = self.closes(end)?;
                        false
                    }
                    _ => false,
                },
                Some(Kind::Word) => matches!(self.text(end), "in" | "where"),
                _ => false,
            };
            let next_line =
                self.is_first_in_line(end) && end > from && self.kind(end) != Some(Kind::LineEnd);
            if ends || (next_line && self.indent_of(end) <= column) {
                return Some(from..end);
            }
            end += 1;
        }
        None
    }

    fn meaning_in_haskell(&self, at: usize) -> Meaning {
        let before = at.checked_sub(1);
        let is_before = |sign: &str| before.is_some_and(|before| self.is_sign(before, sign));
        // `Config.rounds`: the name of another module, or of a field.
        if is_before(".") && self.follows_closely(at) {
            return Meaning::Use;
        }
        let single = |at: usize| {
            self.is_sign(at, "=")
                && !["=", ">", "<", "~"]
                    .iter()
                    .any(|sign| self.is_sign(at + 1, sign) && self.follows_closely(at + 1))
                && !["=", "<", ">", "/", "*", "+", "-", "|", "&", "!", ".", ":"]
                    .iter()
                    .any(|sign| self.is_sign(at - 1, sign) && self.follows_closely(at))
        };
        let arrow = |at: usize| {
            (self.is_sign(at, "<") && self.is_sign(at + 1, "-")
                || self.is_sign(at, "-") && self.is_sign(at + 1, ">"))
                && self.follows_closely(at + 1)
        };
        let open = self.open_at(at).filter(|open| self.is_sign(*open, "{"));
        let of_a_value = open
            .and_then(|open| self.before(open))
            .is_some_and(|before| {
                (self.word(before).is_some()
                    || self.is_sign(before, ")")
                    || self.is_sign(before, "}"))
                    && !matches!(self.text(before), "let" | "where" | "do" | "of")
            });
        if single(at + 1) {
            // `Parameters { iterCounts = 500 }`: a field.
            if of_a_value {
                return Meaning::Use;
            }
            let begins = self.is_first_in_line(at)
                || is_before(";")
                || is_before("{")
                || before.is_some_and(|word| matches!(self.text(word), "let" | "where"));
            return if begins {
                Meaning::Binding
            } else {
                Meaning::Given
            };
        }
        // `rounds :: Int`
        let typed = self.is_sign(at + 1, ":") && self.is_sign(at + 2, ":");
        if typed && self.is_first_in_line(at) {
            return Meaning::Use;
        }
        // A pattern: what stands behind it says so.
        let first = self.is_first_in_line(at).then(|| self.indent_of(at));
        let mut place = at + 1;
        for _ in 0..MOST_OF_A_LINE {
            match self.kind(place) {
                None => break,
                Some(Kind::LineEnd) => {
                    // The head of a function over several lines.
                    let next = self.next(place);
                    let goes_on = first.is_some_and(|column| {
                        self.indent_of(next) >= column.max(1)
                            && (at + 1..place).all(|at| {
                                self.word(at).is_some() || self.kind(at) == Some(Kind::LineEnd)
                            })
                    });
                    if !goes_on {
                        break;
                    }
                    place = next;
                    continue;
                }
                Some(Kind::Sign) => {
                    if single(place) || arrow(place) {
                        return Meaning::Given;
                    }
                    match self.text(place) {
                        ";" | "\\" | "$" => break,
                        "," if of_a_value => break,
                        "(" | "[" | "{" => place = self.closes(place).unwrap_or(place),
                        _ => {}
                    }
                }
                Some(Kind::Word)
                    if matches!(
                        self.text(place),
                        "of" | "then" | "else" | "in" | "where" | "do" | "let"
                    ) =>
                {
                    break;
                }
                _ => {}
            }
            place += 1;
        }
        Meaning::Use
    }

    // ---- Dart

    /// The last token of the name of an object or of a hash function of a
    /// library of Dart that a value is alone, and the place behind it:
    /// `SHA1Digest()`, `const pc.HMac(pc.SHA1Digest(), 64)`, `crypto.sha1`.
    pub(super) fn object_of_dart(&self, from: usize) -> Option<(usize, usize)> {
        if self.language != Language::Dart {
            return None;
        }
        let from = from + usize::from(self.is_word(from, "new") || self.is_word(from, "const"));
        let mut last = from;
        self.word(from)?;
        for _ in 0..3 {
            if self.is_sign(last + 1, ".") && self.word(last + 2).is_some() {
                last += 2;
            }
        }
        let called = self.is_sign(last + 1, "(");
        if !self.is_of_a_library_of_dart(last, called) {
            return None;
        }
        if !called {
            return Some((last, last + 1));
        }
        let mut end = self.closes(last + 1)? + 1;
        // `HMac(...)..init(key)` is still the object.
        while let Some((name, behind)) = self.cascade_of_dart(end) {
            end = if self.is_sign(name + 1, "(") {
                behind
            } else {
                return None;
            };
        }
        Some((last, end))
    }

    /// `..name(...)`: the name, and the place behind it.
    fn cascade_of_dart(&self, end: usize) -> Option<(usize, usize)> {
        let dots = self.next(end);
        if !self.is_sign(dots, ".") || !self.is_sign(dots + 1, ".") {
            return None;
        }
        self.word(dots + 2)?;
        let behind = self
            .is_sign(dots + 3, "(")
            .then(|| self.closes(dots + 3))
            .flatten();
        Some((dots + 2, behind.map_or(dots + 3, |close| close + 1)))
    }

    /// Whether a name is one of a library that makes an object, or a function
    /// that stands for itself (`crypto.sha1`).
    fn is_of_a_library_of_dart(&self, last: usize, called: bool) -> bool {
        let (parts, start) = self.path(last);
        let Some(full) = self.with_library(last, &parts, start) else {
            return false;
        };
        let full = full.join(".");
        more::rows(Language::Dart)
            .iter()
            .find(|(name, _, _)| *name == full)
            .is_some_and(|(name, algorithm, _)| {
                if called {
                    // `crypto.sha1.convert(...)` makes a value and no object.
                    name.starts_with("pointycastle.")
                } else {
                    name.starts_with("crypto.") && !algorithm.contains('{')
                }
            })
            || (called
                && PARAMETERS_OF_DART
                    .iter()
                    .any(|(name, _)| full == format!("pointycastle.{name}")))
    }

    /// The whole of a value that a name was followed to: with its brackets
    /// and the library in front, where it is an object of Dart.
    pub(super) fn whole_value(&self, last: usize) -> Range<usize> {
        if self.language != Language::Dart || self.word(last).is_none() {
            return last..last + 1;
        }
        let end = self
            .is_sign(last + 1, "(")
            .then(|| self.closes(last + 1))
            .flatten();
        self.path(last).1..end.map_or(last + 1, |close| close + 1)
    }

    /// Whether two values are written in the same way.
    pub(super) fn same_value(&self, a: usize, b: usize) -> bool {
        let (a, b) = (self.whole_value(a), self.whole_value(b));
        a.len() == b.len()
            && a.zip(b)
                .all(|(a, b)| self.kind(a) == self.kind(b) && self.text(a) == self.text(b))
    }

    /// Gives the last find the numbers of the objects that its `init` takes:
    /// `derivator.init(Pbkdf2Parameters(salt, 500, 32))`.
    pub(super) fn costs_of_dart(&mut self, at: usize) {
        let Some(family) = self.finds.last().map(|find| find.spec.family) else {
            return;
        };
        let mut found: Vec<usize> = Vec::new();
        let (taken, replaced) = self.taken_by_init(at);
        // What another `init` takes the place of is in no use.
        for part in replaced {
            let made = self.parameters_of_dart(part);
            self.used.extend(made);
        }
        for taken in taken {
            if let Some(made) = self.parameters_of_dart(taken) {
                if self.family_of_parameters(made) == Some(family) {
                    self.used.insert(made);
                    found.push(made);
                }
            }
        }
        self.state_lowest_costs(&found);
    }

    /// The numbers of the object that has the lowest first one.
    fn state_lowest_costs(&mut self, objects: &[usize]) -> bool {
        let lowest = objects
            .iter()
            .filter_map(|made| Some((*self.costs_of_parameters(*made).first()?, *made)))
            .min_by_key(|((_, number), _)| *number);
        let Some((_, made)) = lowest else {
            return false;
        };
        let costs = self.costs_of_parameters(made);
        if self.family_of_parameters(made) == Some(Family::Pbkdf2) {
            if let Some((_, rounds)) = costs.first() {
                self.state_rounds(*rounds);
            }
        } else {
            let said: Vec<String> = costs
                .iter()
                .map(|(word, number)| format!("{word} {number}"))
                .collect();
            self.note_costs(&said);
        }
        true
    }

    fn family_of_parameters(&self, made: usize) -> Option<Family> {
        let name = self.word(made)?;
        PARAMETERS_OF_DART
            .iter()
            .find(|(known, _)| *known == name)
            .map(|(_, family)| *family)
    }

    /// The numbers in the brackets of such an object, by `api.dart`. What
    /// `Argon2Parameters` takes without a name in the call is not stated.
    fn costs_of_parameters(&mut self, made: usize) -> Vec<(&'static str, u32)> {
        let arguments = self.arguments(made);
        let mut said = Vec::new();
        let mut add = |code: &mut Self, part: Option<Range<usize>>, word| {
            if let Some(number) = part.and_then(|part| code.worked_out(part, 0)) {
                said.push((word, number));
            }
        };
        match self.text(made) {
            "Pbkdf2Parameters" => add(self, arguments.get(1).cloned(), "iterations"),
            "ScryptParameters" => {
                for (place, word) in ["N", "r", "p"].into_iter().enumerate() {
                    add(self, arguments.get(place).cloned(), word);
                }
            }
            _ => {
                let named = |code: &Self, name: &str| {
                    arguments
                        .iter()
                        .find(|part| {
                            let first = code.next(part.start);
                            code.is_word(first, name) && code.is_sign(first + 1, ":")
                        })
                        .map(|part| code.next(part.start) + 2..part.end)
                };
                // "memoryPowerOf2 != null ? 1 << memoryPowerOf2 : memory"
                let (memory, word) = match named(self, "memoryPowerOf2") {
                    Some(power) => (Some(power), "log2 of the memory in KiB"),
                    None => (named(self, "memory"), "memory in KiB"),
                };
                add(self, memory, word);
                let (passes, lanes) = (named(self, "iterations"), named(self, "lanes"));
                add(self, passes, "passes");
                add(self, lanes, "lanes");
            }
        }
        said
    }

    /// The object with the numbers that an argument is or stands for.
    fn parameters_of_dart(&self, part: Range<usize>) -> Option<usize> {
        let from = self.next(part.start);
        let end = |end: usize| self.next(end) >= part.end;
        let made = match self.object_of_dart(from) {
            Some((made, behind)) if end(behind) => made,
            _ => {
                let last = (from..part.end).rev().find(|at| self.word(*at).is_some())?;
                let whole = (from..part.end).all(|at| {
                    self.word(at).is_some()
                        || self.is_sign(at, ".")
                        || self.is_sign(at, "!")
                        || self.kind(at) == Some(Kind::LineEnd)
                });
                match self.held(last) {
                    Held::One(made) if whole => made,
                    _ => return None,
                }
            }
        };
        (self.is_sign(made + 1, "(") && self.family_of_parameters(made).is_some()).then_some(made)
    }

    /// What the calls of `init` take on the object that is made at a place.
    /// Of two that stand behind one another only the last one counts: the other
    /// ones are given apart.
    fn taken_by_init(&self, at: usize) -> (Vec<Range<usize>>, Vec<Range<usize>>) {
        let mut taken = Vec::new();
        let mut replaced = Vec::new();
        let inside = |name: usize| {
            self.closes(name + 1)
                .map(|close| name + 2..close)
                .filter(|part| !part.is_empty())
        };
        let Some(close) = self.closes(at + 1) else {
            return (taken, replaced);
        };
        let mut end = close + 1;
        while let Some((name, behind)) = self.cascade_of_dart(end) {
            if self.is_word(name, "init") {
                if let Some(part) = inside(name) {
                    replaced.append(&mut taken);
                    taken.push(part);
                }
            }
            if !self.is_sign(name + 1, "(") {
                break;
            }
            end = behind;
        }
        // `PBKDF2KeyDerivator(mac).init(...)`
        if self.is_sign(end, ".") && self.is_word(end + 1, "init") {
            taken.extend(inside(end + 1));
        }
        // `final derivator = ...`, `this.derivator = ...`
        let mut start = self.path(at).1;
        if let Some(before) = self.before(start) {
            if self.is_word(before, "new") || self.is_word(before, "const") {
                start = before;
            }
        }
        let name = self
            .before(start)
            .filter(|sign| self.is_sign(*sign, "="))
            .and_then(|sign| self.before(sign))
            .and_then(|name| self.word(name));
        let places = name.map_or(&[][..], |name| self.places_of_word(name));
        if places.len() > MOST_PLACES {
            return (taken, replaced);
        }
        // The last `init`, where nothing uses the object behind it.
        let mut idle = (!taken.is_empty()).then_some(at);
        for place in places {
            let Ok(place) = usize::try_from(*place) else {
                continue;
            };
            let mut dot = place + 1;
            while ["!", "?", "."].iter().any(|sign| self.is_sign(dot, sign)) {
                dot += 1;
            }
            let calls = dot > place + 1 && self.is_word(dot, "init") && self.is_sign(dot + 1, "(");
            if self.held(place) != Held::One(at) {
                continue;
            }
            if let Some(part) = calls.then(|| inside(dot)).flatten() {
                if idle.is_some_and(|idle| self.follows_in_a_row(idle, place)) {
                    replaced.extend(taken.pop());
                }
                taken.push(part);
                idle = Some(place);
            } else if !self.is_sign(place + 1, "=") {
                idle = None;
            }
        }
        (taken, replaced)
    }

    /// Whether a statement always follows another one: both in one block, with
    /// no branch between them.
    fn follows_in_a_row(&self, before: usize, at: usize) -> bool {
        if before >= at || at - before > MOST_OF_A_VALUE || self.open_at(before) != self.open_at(at)
        {
            return false;
        }
        let begins = self.before(self.path(at).1).is_some_and(|before| {
            [";", "{", "}"]
                .iter()
                .any(|sign| self.is_sign(before, sign))
        });
        begins
            && !(before..at).any(|at| {
                matches!(
                    self.word(at),
                    Some("case" | "default" | "break" | "return" | "else" | "continue" | "throw")
                )
            })
    }

    /// Objects with numbers that no derivation of the file is seen to take:
    /// their class says which function they are for.
    pub(super) fn parameters_alone_in_dart(&mut self) {
        if crate::parse::pem::find(self.data, b"Parameters").is_none() {
            return;
        }
        for at in 0..self.tokens.len() {
            let Some(family) = self.family_of_parameters(at) else {
                continue;
            };
            if self.used.contains(&at) || !self.is_sign(at + 1, "(") || self.stopped {
                continue;
            }
            let (parts, start) = self.path(at);
            let is_one = self.with_library(at, &parts, start).is_some()
                && !self.is_declared(start, at, 0)
                && self.is_taken_in_dart(at, start);
            if !is_one || self.costs_of_parameters(at).is_empty() {
                continue;
            }
            let symbol = self.text(at).to_string();
            let known = self.finds.len();
            self.add(
                at,
                AlgorithmSpec::new(family),
                Some(Function::Keyderive),
                symbol,
                false,
            );
            if self.finds.len() > known {
                self.state_lowest_costs(&[at]);
            }
        }
    }

    /// Whether something takes an object: it stands in a call or is given
    /// back, or a name whose only value it is stands somewhere else.
    fn is_taken_in_dart(&self, at: usize, start: usize) -> bool {
        let mut sign = self.before(start);
        if sign.is_some_and(|before| self.is_word(before, "new") || self.is_word(before, "const")) {
            sign = sign.and_then(|before| self.before(before));
        }
        let Some(sign) = sign else { return false };
        if !self.is_sign(sign, "=") {
            return self.is_word(sign, "return")
                || ["(", ",", ">", ":", "?", "["]
                    .iter()
                    .any(|before| self.is_sign(sign, before));
        }
        let Some(name) = self.before(sign).and_then(|name| self.word(name)) else {
            return false;
        };
        let places = self.places_of_word(name);
        places.len() <= MOST_PLACES
            && places
                .iter()
                .filter_map(|place| usize::try_from(*place).ok())
                .any(|place| !self.is_sign(place + 1, "=") && self.held(place) == Held::One(at))
    }

    // ---- Erlang and Elixir

    /// What a variable of a function was given before this place, in the
    /// statements that always ran before it.
    pub(super) fn bound_before(&self, used: usize) -> Option<Range<usize>> {
        let name = self.word(used)?;
        let erlang = self.language == Language::Erlang;
        let mut blocks = 0u32;
        // Between an arrow and what begins its clause stand its arguments.
        let mut in_a_head = false;
        for at in (used.saturating_sub(MOST_BACK)..used).rev() {
            match self.kind(at)? {
                Kind::LineEnd => in_a_head &= erlang,
                Kind::Sign => match self.text(at) {
                    ">" if self.is_sign(at.wrapping_sub(1), "-") => in_a_head = blocks == 0,
                    ";" if erlang => return None,
                    // The end of a function.
                    "." if erlang && !self.follows_closely(at + 1) => return None,
                    _ => {}
                },
                Kind::Word if self.text(at) != name => match self.text(at) {
                    "of" | "fun" | "receive" if erlang => in_a_head = false,
                    "end" if !erlang => blocks += 1,
                    "do" | "fn" if !erlang && !self.is_sign(at + 1, ":") => {
                        in_a_head = false;
                        blocks = blocks.saturating_sub(1);
                    }
                    "def" | "defp" | "defmacro" | "defmacrop" if !erlang => return None,
                    _ => {}
                },
                Kind::Word if blocks > 0 => {}
                Kind::Word => {
                    let gives = self.is_sign(at + 1, "=")
                        && !["=", "~", ">", ":"]
                            .iter()
                            .any(|sign| self.is_sign(at + 2, sign));
                    if in_a_head {
                        return None;
                    }
                    if gives {
                        return self.value_of_statement(at, erlang);
                    }
                    if self.is_given_by_a_pattern(at) {
                        return None;
                    }
                }
                _ => {}
            }
        }
        None
    }

    /// The value of `name = value`, where that is a statement of its own.
    fn value_of_statement(&self, name: usize, erlang: bool) -> Option<Range<usize>> {
        let begins = match name.checked_sub(1) {
            None => true,
            Some(before) => {
                self.kind(before) == Some(Kind::LineEnd)
                    || self.is_word(before, "do")
                    || self.is_sign(before, ";")
                    || self.is_sign(before, ">")
                    || (erlang && (self.is_sign(before, ",") || self.is_word(before, "begin")))
            }
        };
        let from = name + 2;
        let end = (from..from + MOST_OF_A_LINE).find(|at| match self.kind(*at) {
            None => true,
            Some(Kind::LineEnd) => !erlang,
            Some(Kind::Sign) => {
                matches!(self.text(*at), "," | ";")
                    || (erlang && self.is_sign(*at, ".") && !self.follows_closely(at + 1))
            }
            _ => false,
        })?;
        begins.then_some(from..end)
    }

    /// `{:ok, name} = f()`, `name <- list`.
    fn is_given_by_a_pattern(&self, at: usize) -> bool {
        for place in at + 1..at + MOST_OF_A_LINE {
            match self.kind(place) {
                None | Some(Kind::LineEnd) => return false,
                Some(Kind::Sign) => {
                    let next = |sign: &str| self.is_sign(place + 1, sign);
                    if self.is_sign(place, "<") && next("-") {
                        return true;
                    }
                    if self.is_sign(place, "=") {
                        return !next("=")
                            && !next("~")
                            && !next(">")
                            && !["=", "!", "<", ">", "/", ":"]
                                .iter()
                                .any(|sign| self.is_sign(place - 1, sign));
                    }
                    if self.is_sign(place, "(") {
                        return false;
                    }
                }
                _ => {}
            }
        }
        false
    }
}

/// What a name does at a place of a program in Haskell.
#[derive(Clone, Copy)]
enum Meaning {
    Use,
    /// `name = ...`
    Binding,
    /// An argument, a part of a pattern, `name <- ...`
    Given,
}

#[cfg(test)]
mod tests {
    use super::super::tests::{scanned, NOW};
    use crate::scan::ScanOptions;

    /// `algorithm@line: what the call says of its work` for each password
    /// function in a file, and `!severity` where the rule finds the rounds too few.
    fn said(name: &str, text: &str) -> Vec<String> {
        let mut inventory = scanned(&[(name, text)], &ScanOptions::at(NOW));
        crate::assess::assess(&mut inventory);
        let mut out: Vec<String> = Vec::new();
        for asset in inventory.assets() {
            for place in &asset.occurrences {
                let context = place.context.as_deref().unwrap_or("");
                let work = context.split_once(": ").map_or("", |(work, _)| work);
                let line = place.line.unwrap_or(0);
                out.push(format!("{}@{line}: {work}", asset.name));
            }
        }
        for finding in &inventory.findings {
            if finding.rule == "protection/low-iteration-count" {
                out.push(format!("!{:?}", finding.severity));
            }
        }
        out.sort();
        out
    }

    fn check(name: &str, head: &str, cases: &[(&str, &[&str])]) {
        let mut wrong = Vec::new();
        for (body, want) in cases {
            let all = said(name, &format!("{head}{body}"));
            if all != *want {
                wrong.push(format!("{body}\n  is   {all:?}\n  want {want:?}"));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    /// `protection/low-iteration-count` below 1000 rounds, and below 10000.
    const LOW: &str = "!Medium";
    const FEW: &str = "!Low";

    #[test]
    fn rounds_and_costs_in_haskell() {
        let head = "import Crypto.KDF.PBKDF2\nimport qualified Crypto.KDF.Scrypt as S\nimport Crypto.KDF.BCrypt (hashPassword, bcrypt)\nimport qualified Crypto.KDF.Argon2 as A\n";
        check(
            "a.hs",
            head,
            &[
                (
                    "k p s = fastPBKDF2_SHA1 (Parameters 500 32) p s\n",
                    &[LOW, "PBKDF2-SHA-1@5: 500 iterations"],
                ),
                (
                    "k p s = fastPBKDF2_SHA256 Parameters { iterCounts = 1000, outputLength = 32 } p s\n",
                    &[FEW, "PBKDF2-SHA-256@5: 1000 iterations"],
                ),
                (
                    "k = fastPBKDF2_SHA512\n  Parameters\n    { outputLength = 32\n    , iterCounts = 5 * 10 ^ 2 -- 100000\n    }\n",
                    &[LOW, "PBKDF2-SHA-512@5: 500 iterations"],
                ),
                // The functions that give an error back, in later versions.
                (
                    "k p s = tryFastPBKDF2_SHA1 (Parameters 500 32) p s\n-- tryFastPBKDF2_SHA256 (Parameters 5 32) p s\nm = tryFastPBKDF2_SHA512 (Parameters 300000 32)\n",
                    &[
                        LOW,
                        "PBKDF2-SHA-1@5: 500 iterations",
                        "PBKDF2-SHA-512@7: 300000 iterations",
                    ],
                ),
                // A name with one value, over several steps.
                (
                    "few :: Int\nfew = 1_00\nparams :: Parameters\nparams = Parameters few 32\nk p s = fastPBKDF2_SHA1 params p s\nm = fastPBKDF2_SHA1 params { iterCounts = 200000 }\n",
                    &[
                        LOW,
                        "PBKDF2-SHA-1@10: 200000 iterations",
                        "PBKDF2-SHA-1@9: 100 iterations",
                    ],
                ),
                (
                    "k p s = fastPBKDF2_SHA1 (Parameters rounds 64) p s\n  where rounds = 250\n        other = 3\n",
                    &[LOW, "PBKDF2-SHA-1@5: 250 iterations"],
                ),
                (
                    "h p = do\n  let cost = 6\n  hashPassword cost p\n",
                    &["bcrypt@7: cost 6"],
                ),
                (
                    "h = hashPassword (4 :: Int)\ni s = bcrypt 5 s\n",
                    &["bcrypt@5: cost 4", "bcrypt@6: cost 5"],
                ),
                (
                    "s = S.generate (S.Parameters 1024 8 1 32)\nt = S.generate S.Parameters { S.p = 1, S.n = 2 ^ (14 :: Int), S.r = 8 }\n",
                    &["scrypt@5: N 1024, r 8, p 1", "scrypt@6: N 16384, r 8, p 1"],
                ),
                (
                    "a = A.hash A.defaultOptions { A.iterations = 2 }\nb = A.hash (A.Options 1 (64 * 1024) 4 A.Argon2id A.Version13)\n",
                    &[
                        "Argon2@5: passes 2",
                        "Argon2@6: memory in KiB 65536, passes 1, lanes 4",
                    ],
                ),
            ],
        );
    }

    #[test]
    fn what_haskell_leaves_open_is_not_stated() {
        let head = "import Crypto.KDF.PBKDF2\nimport Crypto.KDF.BCrypt (hashPassword)\n";
        for body in [
            // An argument, a pattern, and what a program gets while it runs.
            "k n = fastPBKDF2_SHA1 (Parameters n 32)\nn = 5\n",
            "k (Just n) p = fastPBKDF2_SHA1 (Parameters n 32)\n",
            "k = do\n  n <- readLn\n  return (fastPBKDF2_SHA1 (Parameters n 32))\n",
            "k = map (\\n -> fastPBKDF2_SHA1 (Parameters n 32)) [1, 2]\n",
            "k n\n  s = fastPBKDF2_SHA1 (Parameters n 32)\n",
            "k\n  n\n  s = fastPBKDF2_SHA1 (Parameters n 32)\n",
            // Set twice, and another one of another function.
            "#if OLD\nn = 5\n#else\nn = 100000\n#endif\nk = fastPBKDF2_SHA1 (Parameters n 32)\n",
            "j = n where n = 5\nk = fastPBKDF2_SHA1 (Parameters n 32)\n",
            // Commented out, a text, cut off, worked out.
            "-- n = 5\nk = fastPBKDF2_SHA1 (Parameters n 32)\n",
            "k = fastPBKDF2_SHA1 {- (Parameters 5 32) -} params\n",
            "k = fastPBKDF2_SHA1 (Parameters 5",
            "k = fastPBKDF2_SHA1 (Parameters",
            "k = fastPBKDF2_SHA1\nn = 5\n",
            "k = fastPBKDF2_SHA1 (Parameters (500 - x) 32)\n",
            "k = fastPBKDF2_SHA1 (Parameters (500 * x) 32)\n",
            "k = fastPBKDF2_SHA1 Parameters { outputLength = 32 }\n",
            "k iterCounts = fastPBKDF2_SHA1 Parameters { .. }\n",
            "n = n\nk = fastPBKDF2_SHA1 (Parameters n 32)\n",
            "n = 99999999999999999999\nk = fastPBKDF2_SHA1 (Parameters n 32)\n",
        ] {
            let all = said("a.hs", &format!("{head}{body}"));
            assert_eq!(all.len(), 1, "{body}: {all:?}");
            assert!(all[0].starts_with("PBKDF2-SHA-1@"), "{body}: {all:?}");
            assert!(all[0].ends_with(": "), "{body}: {all:?}");
        }
    }

    const DART: &str = "import 'package:pointycastle/export.dart';\n";

    #[test]
    fn rounds_and_costs_in_dart() {
        check(
            "a.dart",
            DART,
            &[
                (
                    "void f() {\n final d = PBKDF2KeyDerivator(HMac(SHA1Digest(), 64));\n d.init(Pbkdf2Parameters(Uint8List(16), 500, 32));\n}\n",
                    &[LOW, "PBKDF2-SHA-1@3: 500 iterations"],
                ),
                (
                    "final k = (KeyDerivator('SHA-256/HMAC/PBKDF2')\n  ..init(Pbkdf2Parameters(salt, 100000, 32)))\n  .process(p);\n",
                    &["PBKDF2-SHA-256@2: 100000 iterations"],
                ),
                // A name for the object, and a field with a constant.
                (
                    "void f() {\n final d = new PBKDF2KeyDerivator(new HMac(new SHA1Digest(), 64));\n final params = new Pbkdf2Parameters(salt, 1000, 32);\n d.init(params);\n}\n",
                    &[FEW, "PBKDF2-SHA-1@3: 1000 iterations"],
                ),
                (
                    "class A {\n static const int few = 10;\n late KeyDerivator d;\n A() { d = PBKDF2KeyDerivator(HMac(SHA256Digest(), 64)); }\n void go() { d.init(Pbkdf2Parameters(salt, few, 32)); }\n}\n",
                    &[LOW, "PBKDF2-SHA-256@5: 10 iterations"],
                ),
                // Set twice: the second one counts, and both where the first
                // one is used in between or where a branch decides.
                (
                    "void f() {\n final d = PBKDF2KeyDerivator(HMac(SHA1Digest(), 64));\n d.init(Pbkdf2Parameters(s, 7, 32));\n d.init(Pbkdf2Parameters(s, 100000, 32));\n}\n",
                    &["PBKDF2-SHA-1@3: 100000 iterations"],
                ),
                (
                    "void f() {\n final d = PBKDF2KeyDerivator(HMac(SHA1Digest(), 64));\n d.init(Pbkdf2Parameters(s, 7, 32));\n d.process(p);\n d.init(Pbkdf2Parameters(s, 100000, 32));\n}\n",
                    &[LOW, "PBKDF2-SHA-1@3: 7 iterations"],
                ),
                (
                    "void f() {\n final d = PBKDF2KeyDerivator(HMac(SHA1Digest(), 64));\n if (old) d.init(Pbkdf2Parameters(s, 7, 32));\n else d.init(Pbkdf2Parameters(s, 100000, 32));\n}\n",
                    &[LOW, "PBKDF2-SHA-1@3: 7 iterations"],
                ),
                // Which derivation takes them is not seen.
                (
                    "Pbkdf2Parameters f() => Pbkdf2Parameters(s, 300, 32);\n",
                    &[LOW, "PBKDF2@2: 300 iterations"],
                ),
                (
                    "void f(KeyDerivator d) { d.init(ScryptParameters(1024, 8, 1, 32, s)); }\n",
                    &["scrypt@2: N 1024, r 8, p 1"],
                ),
                (
                    "final s = KeyDerivator('scrypt')..init(ScryptParameters(1 << 14, 8, 1, 32, salt));\nfinal a = Argon2BytesGenerator()..init(Argon2Parameters(Argon2Parameters.ARGON2_id, salt, desiredKeyLength: 32, iterations: 1, memory: 1024, lanes: 2));\nfinal b = Argon2BytesGenerator()..init(Argon2Parameters(t, salt, desiredKeyLength: 32, memory: 5, memoryPowerOf2: 16));\n",
                    &[
                        "Argon2@3: memory in KiB 1024, passes 1, lanes 2",
                        "Argon2@4: log2 of the memory in KiB 16",
                        "scrypt@2: N 16384, r 8, p 1",
                    ],
                ),
                // Open, cut off, commented out, of the program itself.
                (
                    "void f(int n) {\n final d = PBKDF2KeyDerivator(HMac(SHA1Digest(), 64));\n // d.init(Pbkdf2Parameters(s, 1, 32));\n d.init(Pbkdf2Parameters(s, n, 32));\n}\n",
                    &["PBKDF2-SHA-1@3: "],
                ),
                (
                    "void f(bool old) {\n var p = Pbkdf2Parameters(s, 5, 32);\n p = Pbkdf2Parameters(s, 100000, 32);\n final d = PBKDF2KeyDerivator(HMac(SHA1Digest(), 64));\n d.init(p);\n}\n",
                    &["PBKDF2-SHA-1@5: "],
                ),
                (
                    "final d = PBKDF2KeyDerivator(HMac(SHA1Digest(), 64))..init(Pbkdf2Parameters(s, 500",
                    &["PBKDF2-SHA-1@2: "],
                ),
                ("final p = Pbkdf2Parameters(s, 5, 32);\n", &[]),
                (
                    "class Pbkdf2Parameters { Pbkdf2Parameters(this.a, this.b); }\nfinal p = g(Pbkdf2Parameters(s, 5));\n",
                    &[],
                ),
            ],
        );
        let other = "import 'own.dart';\nfinal p = g(Pbkdf2Parameters(s, 5, 32));\n";
        assert!(said("a.dart", other).is_empty());
    }

    #[test]
    fn an_object_of_dart_is_followed_to_its_one_value() {
        check(
            "a.dart",
            "import 'package:pointycastle/pointycastle.dart' as pc;\nimport 'package:crypto/crypto.dart' as crypto;\n",
            &[
                (
                    "var mac = pc.HMac(pc.SHA1Digest(), 64); var kdf = pc.PBKDF2KeyDerivator(mac);\n",
                    &["HMAC-SHA-1@3: ", "PBKDF2-SHA-1@3: "],
                ),
                (
                    "final hash = pc.SHA1Digest();\nfinal mac = pc.HMac(hash, 64)..init(k);\n",
                    &["HMAC-SHA-1@4: ", "SHA-1@3: "],
                ),
                (
                    "final engine = pc.DESedeEngine();\nfinal c = pc.ECBBlockCipher(engine);\n",
                    &["3DES-ECB@4: ", "3DES@3: "],
                ),
                (
                    "final hash = crypto.sha1;\nfinal mac = crypto.Hmac(hash, k);\n",
                    &["HMAC-SHA-1@4: "],
                ),
                // Two values, an argument, one of the program, a comment.
                (
                    "void f() {\n var mac = pc.HMac(pc.SHA1Digest(), 64);\n mac = pc.HMac(pc.SHA256Digest(), 64);\n g(pc.PBKDF2KeyDerivator(mac));\n}\n",
                    &["HMAC-SHA-1@4: ", "HMAC-SHA-256@5: ", "PBKDF2@6: "],
                ),
                (
                    "final mac = pc.HMac(pc.SHA1Digest(), 64);\nvoid f(pc.Mac mac) { g(pc.PBKDF2KeyDerivator(mac)); }\n",
                    &["HMAC-SHA-1@3: ", "PBKDF2@4: "],
                ),
                (
                    "// final mac = pc.HMac(pc.SHA1Digest(), 64);\nfinal kdf = pc.PBKDF2KeyDerivator(mac);\n",
                    &["PBKDF2@4: "],
                ),
                (
                    "final mac = pc.HMac(pc.SHA1Digest(), 64;\nfinal kdf = pc.PBKDF2KeyDerivator(mac);\n",
                    &["HMAC@3: ", "PBKDF2@4: ", "SHA-1@3: "],
                ),
            ],
        );
    }

    #[test]
    fn rounds_in_erlang_and_elixir() {
        let call = "crypto:pbkdf2_hmac(sha, P, S,";
        for (body, want) in [
            (format!("f(P, S) -> {call} 500, 32).\n"), "500 iterations"),
            (
                format!("-define(FEW, 1_00).\nf(P, S) ->\n {call} ?FEW, 32).\n"),
                "100 iterations",
            ),
            (
                format!("f(P, S) ->\n Iter = 5 * 100,\n g(Iter),\n {call} Iter, 32).\n"),
                "500 iterations",
            ),
            (format!("f(P, S, Iter) -> {call} Iter, 32).\n"), ""),
            (
                format!("g() -> Iter = 5, Iter.\nf(P, S, Iter) -> {call} Iter, 32).\n"),
                "",
            ),
            (
                format!("f(old) -> Iter = 5, Iter;\nf(Iter) -> {call} Iter, 32).\n"),
                "",
            ),
            (
                format!("f(P, S) ->\n Iter = 5,\n fun(Iter) -> {call} Iter, 32) end.\n"),
                "",
            ),
            (
                format!("f(P, S) ->\n %% Iter = 5,\n {{ok, Iter}} = g(),\n {call} Iter, 32).\n"),
                "",
            ),
            (
                format!("-ifdef(T).\n-define(N, 5).\n-else.\n-define(N, 90000).\n-endif.\nf(P, S) -> {call} ?N, 32).\n"),
                "",
            ),
            (format!("f(P, S) -> {call} 16#1F4, 32).\n"), ""),
            (format!("f(P, S) -> {call} 100000, 32).\n"), "100000 iterations"),
        ] {
            let all = said("a.erl", &format!("-module(a).\n{body}"));
            let one = all.iter().find(|one| one.starts_with("PBKDF2-SHA-1@"));
            let work = one.and_then(|one| one.split_once(": "));
            assert_eq!(work.map(|(_, work)| work), Some(want), "{body}: {all:?}");
            let few = matches!(want, "500 iterations" | "100 iterations");
            assert_eq!(all.contains(&LOW.to_string()), few, "{body}");
        }
        for (body, want) in [
            ("def f(p, s), do: :crypto.pbkdf2_hmac(:sha, p, s, 500, 32)", "500 iterations"),
            ("def f(p, s), do: :sha |> :crypto.pbkdf2_hmac(p, s, 500, 32)", "500 iterations"),
            ("def f(p, s) do\n :crypto.pbkdf2_hmac :sha, p, s, 500, 32\nend", "500 iterations"),
            ("@few 1_000\ndef f(p, s), do: :crypto.pbkdf2_hmac(:sha, p, s, @few, 32)", "1000 iterations"),
            ("@few 1\n@few 200_000\ndef f(p, s), do: :crypto.pbkdf2_hmac(:sha, p, s, @few, 32)", ""),
            ("@few 5 * 3\ndef f(p, s), do: :crypto.pbkdf2_hmac(:sha, p, s, @few, 32)", ""),
            ("# @few 5\ndef f(p, s), do: :crypto.pbkdf2_hmac(:sha, p, s, @few, 32)", ""),
            ("def f(p, s) do\n n = 1\n n = 900\n :crypto.pbkdf2_hmac(:sha, p, s, n, 32)\nend", "900 iterations"),
            ("def f(p, s) do\n if s do\n  n = 5\n end\n :crypto.pbkdf2_hmac(:sha, p, s, n, 32)\nend", ""),
            ("def f(p, s) do\n n = 5\n fn n -> :crypto.pbkdf2_hmac(:sha, p, s, n, 32) end\nend", ""),
            ("def g do\n n = 5\nend\ndef f(p, s, n), do: :crypto.pbkdf2_hmac(:sha, p, s, n, 32)", ""),
            ("def f(p, s) do\n n = 5\n {:ok, n} = g()\n :crypto.pbkdf2_hmac(:sha, p, s, n, 32)\nend", ""),
        ] {
            let all = said("a.ex", &format!("defmodule A do\n{body}\nend\n"));
            let one = all.iter().find(|one| one.starts_with("PBKDF2-SHA-1@"));
            let work = one.and_then(|one| one.split_once(": "));
            assert_eq!(work.map(|(_, work)| work), Some(want), "{body}: {all:?}");
        }
    }

    /// The time grows with the file and not with its square.
    #[test]
    fn many_derivations_end_soon() {
        let start = std::time::Instant::now();
        let many = 4_000;
        let dart = "void f() { final d = PBKDF2KeyDerivator(HMac(SHA1Digest(), 64)); d.init(Pbkdf2Parameters(s, n, 32)); }\n";
        said("a.dart", &format!("{DART}{}", dart.repeat(many)));
        let haskell = "f = fastPBKDF2_SHA1 (Parameters rounds 32)\n";
        said(
            "a.hs",
            &format!(
                "import Crypto.KDF.PBKDF2\nrounds = 5\n{}",
                haskell.repeat(many)
            ),
        );
        let nested = format!(
            "import Crypto.KDF.PBKDF2\nf = fastPBKDF2_SHA1 {}",
            "(".repeat(many)
        );
        said("a.hs", &nested);
        let erlang = "f(P, S) -> crypto:pbkdf2_hmac(sha, P, S, Iter, 32),\n";
        said("a.erl", &erlang.repeat(many));
        assert!(start.elapsed().as_secs() < 60, "{:?}", start.elapsed());
    }
}
