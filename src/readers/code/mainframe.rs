//! The calls of COBOL programs, and the words that choose the algorithm of a
//! service of the mainframe or of IBM i in the programs of all languages.
//!
//! `CALL 'CSNBOWH' USING ... RULE-COUNT RULE-ARRAY ...`: the name of the hash
//! stands in the data item `RULE-ARRAY`. It is there by its `VALUE`, by the
//! values of its parts, or by a `MOVE`. Where a program gives the item more
//! than one value, the `MOVE` in the same paragraph in front of the call
//! counts; where there is none, the algorithm is chosen at run time.

use std::collections::{BTreeSet, HashMap};

use super::split::Kind;
use super::{Code, Outcome, Token};
use crate::knowledge::functions;
use crate::knowledge::mainframe::{self, By, Description, Rules, Service, SystemCall};
use crate::knowledge::names;

/// The most assignments looked at for one name.
const MOST_MOVES: usize = 400;

/// The most parts of a data item.
const MOST_PARTS: usize = 64;

/// The most steps for all calls of a file.
const MOST_STEPS: usize = 4_000_000;

/// The most words behind `USING`.
const MOST_ARGUMENTS: usize = 80;

/// The words that begin a statement, so that they are no argument of the one
/// in front.
const VERBS: &[&str] = &[
    "ACCEPT",
    "ADD",
    "ALTER",
    "CALL",
    "CANCEL",
    "CLOSE",
    "COMPUTE",
    "CONTINUE",
    "COPY",
    "DELETE",
    "DISPLAY",
    "DIVIDE",
    "ELSE",
    "ENTRY",
    "EVALUATE",
    "EXCEPTION",
    "EXEC",
    "EXIT",
    "GIVING",
    "GO",
    "GOBACK",
    "IF",
    "INITIALIZE",
    "INSPECT",
    "INVOKE",
    "MERGE",
    "MOVE",
    "MULTIPLY",
    "NOT",
    "ON",
    "OPEN",
    "OVERFLOW",
    "PERFORM",
    "READ",
    "RELEASE",
    "RETURN",
    "RETURNING",
    "REWRITE",
    "SEARCH",
    "SET",
    "SORT",
    "START",
    "STOP",
    "STRING",
    "SUBTRACT",
    "THEN",
    "UNSTRING",
    "WHEN",
    "WRITE",
];

/// A data item: `05 RULE-1 PIC X(8) VALUE 'SHA-256 '.`
#[derive(Default)]
pub(super) struct Item {
    pub(super) level: u8,
    /// In capital letters; empty for one without a name
    pub(super) name: String,
    /// The token of its value, where that is a text
    pub(super) value: Option<usize>,
    /// The token of a value of another kind
    pub(super) other: Option<usize>,
}

/// `MOVE source TO name`: where it stands, and what is moved.
#[derive(Clone, Copy)]
pub(super) struct Move {
    pub(super) at: usize,
    /// The first token of what is moved, and the one behind the last
    pub(super) source: usize,
    pub(super) end: usize,
    /// The token of a number in brackets behind the name: `RULE (2)`
    pub(super) part: Option<usize>,
}

/// The data and the assignments of a program.
#[derive(Default)]
pub(super) struct Program {
    /// The tokens that are code: in fixed form the columns 8 to 72
    pub(super) code: Vec<usize>,
    pub(super) items: Vec<Item>,
    by_name: HashMap<String, Vec<usize>>,
    moves: HashMap<String, Vec<Move>>,
    /// Where the paragraphs begin, as places in `code`
    pub(super) paragraphs: Vec<usize>,
    steps: std::cell::Cell<usize>,
}

impl Program {
    /// Whether the program has an item with this name.
    pub(super) fn has_item(&self, name: &str) -> bool {
        self.by_name.contains_key(name)
    }

    /// A program with nothing known yet but which tokens are code.
    pub(super) fn of_code(code: Vec<usize>) -> Self {
        Self {
            code,
            paragraphs: vec![0],
            ..Self::default()
        }
    }

    /// Add a data item.
    pub(super) fn add_item(&mut self, item: Item) {
        if !item.name.is_empty() {
            let number = self.items.len();
            self.by_name
                .entry(item.name.clone())
                .or_default()
                .push(number);
        }
        self.items.push(item);
    }

    /// Add an assignment to a name in capital letters.
    pub(super) fn add_move(&mut self, name: String, one: Move) {
        let all = self.moves.entry(name).or_default();
        if all.len() <= MOST_MOVES {
            all.push(one);
        }
    }
}

/// What is known of the value of one item.
enum Known {
    /// Nothing is given to it here
    No,
    /// More than one value, or one from outside
    Open,
    Words(Vec<String>),
}

impl Code<'_> {
    /// The calls of a COBOL program: `CALL "NAME" USING ...`, and `CALL NAME`
    /// with the name in a data item.
    pub(super) fn calls_of_cobol(&mut self) {
        let program = self.cobol();
        for (place, at) in program.code.iter().enumerate() {
            if self.stopped {
                break;
            }
            if !self.is_word(*at, "CALL") {
                continue;
            }
            // `CALL PROCEDURE "X"`, `CALL LINKAGE TYPE IS PRC "X"` of IBM i.
            let mut place = place;
            while program.code.get(place + 1).is_some_and(|next| {
                ["PROCEDURE", "LINKAGE", "TYPE", "IS", "PRC", "PGM", "SYS"]
                    .iter()
                    .any(|word| self.is_word(*next, word))
            }) {
                place += 1;
            }
            let Some(called) = program.code.get(place + 1).copied() else {
                break;
            };
            let name = match self.plain_text(called) {
                Some(name) => name.trim().to_string(),
                None => {
                    let Some(item) = self.word(called) else {
                        continue;
                    };
                    let rules = self.words_of(&program, item, place, 0);
                    match (rules.words.as_slice(), rules.complete) {
                        ([one], true) => one.clone(),
                        _ => continue,
                    }
                }
            };
            let arguments = self.arguments_of_cobol(&program, place + 2);
            self.call_of_host(*at, name, &program, &arguments, place + 2);
        }
    }

    /// Reads the call of a service, of a program of IBM i or of a function of
    /// a library for C. `arguments`: a token for each; `place`: where in the
    /// code of the program the call stands.
    pub(super) fn call_of_host(
        &mut self,
        at: usize,
        name: String,
        program: &Program,
        arguments: &[usize],
        place: usize,
    ) {
        if let Some(service) = mainframe::service_named(&name.to_ascii_uppercase()) {
            let rules = self.rules_of(program, arguments, place, service);
            self.settle_service(at, service, &rules, name);
        } else if let Some(called) = mainframe::system_call(&name) {
            let spec = self.system_call_of_host(program, called, arguments, place);
            if let Some(spec) = spec {
                self.settle(at, Outcome::Known(spec), called.function, name);
            }
        } else if let Some(row) = functions::function(&name) {
            let step = functions::goes_on(&name);
            self.add(at, row.spec(), row.function, name, step);
        }
        self.stopped |= program.steps.get() >= MOST_STEPS;
    }

    pub(super) fn settle_service(
        &mut self,
        at: usize,
        service: &Service,
        rules: &Rules,
        name: String,
    ) {
        if let Some((spec, function)) = service.read(rules) {
            self.settle(at, Outcome::Known(spec), function, name);
        }
    }

    /// Whether the code of the program stands in the columns 8 to 72, as on
    /// punched cards: the first header or data item begins there.
    fn in_columns(&self) -> bool {
        for (at, token) in self.tokens.iter().enumerate().take(4_000) {
            if token.kind != Kind::Word {
                continue;
            }
            if self.is_word(at, "FREE") {
                return false;
            }
            let header = self.is_word(at + 1, "DIVISION") || self.is_word(at + 1, "SECTION");
            let level = matches!(self.text(at), "01" | "77");
            if header || level {
                return (7..12).contains(&self.column(token));
            }
        }
        false
    }

    /// The column of a token, counted from 0.
    pub(super) fn column(&self, token: &Token) -> usize {
        let start = token.range().start;
        let line = self
            .data
            .get(start.saturating_sub(300)..start)
            .unwrap_or_default();
        line.iter()
            .rev()
            .position(|c| *c == b'\n')
            .unwrap_or(line.len())
    }

    fn cobol(&self) -> Program {
        let columns = self.in_columns();
        let code: Vec<usize> = self
            .tokens
            .iter()
            .enumerate()
            .filter(|(_, token)| token.kind != Kind::LineEnd)
            .filter(|(_, token)| !columns || (7..72).contains(&self.column(token)))
            .map(|(at, _)| at)
            .collect();
        let mut program = Program::of_code(code);
        let mut place = 0;
        let mut begins = true;
        while let Some(at) = program.code.get(place).copied() {
            if self.ends_sentence(at) {
                begins = true;
                place += 1;
                continue;
            }
            if let Some(word) = self.word(at) {
                if begins {
                    if let Some(end) = self.item(&mut program, place) {
                        place = end;
                        continue;
                    }
                    let next = program.code.get(place + 1).copied();
                    let header = next.is_some_and(|next| {
                        self.ends_sentence(next) || self.is_word(next, "SECTION")
                    });
                    let statement = VERBS.iter().any(|verb| verb.eq_ignore_ascii_case(word))
                        || word
                            .get(..4)
                            .is_some_and(|w| w.eq_ignore_ascii_case("END-"));
                    if header && !statement {
                        program.paragraphs.push(place);
                    }
                }
                if self.is_word(at, "MOVE") {
                    self.moved(&mut program, place);
                }
            }
            begins = false;
            place += 1;
        }
        program
    }

    /// A period with a blank or the end of the line behind it.
    fn ends_sentence(&self, at: usize) -> bool {
        self.is_sign(at, ".")
            && self.tokens.get(at).is_some_and(|token| {
                self.data
                    .get(token.range().end)
                    .is_none_or(u8::is_ascii_whitespace)
            })
    }

    /// Reads a data item. Gives the place of the period behind it.
    fn item(&self, program: &mut Program, place: usize) -> Option<usize> {
        let at = *program.code.get(place)?;
        let level: u8 = self
            .word(at)
            .filter(|word| word.len() <= 2)?
            .parse()
            .ok()
            .filter(|level| matches!(level, 1..=49 | 77))?;
        let mut item = Item {
            level,
            name: String::new(),
            value: None,
            other: None,
        };
        let mut end = place + 1;
        while let Some(at) = program.code.get(end).copied() {
            if self.ends_sentence(at) || end > place + 200 {
                break;
            }
            if end == place + 1 {
                let keyword = ["PIC", "PICTURE", "VALUE", "FILLER", "REDEFINES", "OCCURS"];
                if let Some(name) = self.word(at) {
                    if !keyword.iter().any(|word| word.eq_ignore_ascii_case(name)) {
                        item.name = name.to_ascii_uppercase();
                    }
                }
            }
            if self.is_word(at, "VALUE") || self.is_word(at, "VALUES") {
                let mut value = end + 1;
                while program.code.get(value).is_some_and(|at| {
                    self.is_word(*at, "IS") || self.is_word(*at, "ARE") || self.is_word(*at, "ALL")
                }) {
                    value += 1;
                }
                let value = program.code.get(value).copied();
                item.value = value.filter(|value| self.kind(*value) == Some(Kind::Text));
                item.other = value.filter(|_| item.value.is_none());
            }
            end += 1;
        }
        program.add_item(item);
        Some(end)
    }

    /// `MOVE x TO a b (2) c OF d`.
    fn moved(&self, program: &mut Program, place: usize) {
        let code = |place: usize| program.code.get(place).copied();
        let Some(mut source) = code(place + 1) else {
            return;
        };
        if self.is_word(source, "ALL") {
            source = code(place + 2).unwrap_or(source);
        }
        let Some(to) = (place + 2..place + 12)
            .find(|next| code(*next).is_some_and(|at| self.is_word(at, "TO")))
        else {
            return;
        };
        let mut found: Vec<(String, Move)> = Vec::new();
        let mut next = to + 1;
        while let Some(at) = code(next).filter(|_| next < to + 60) {
            let Some(name) = self.word(at).filter(|word| !is_verb(word)) else {
                if self.is_sign(at, ",") {
                    next += 1;
                    continue;
                }
                break;
            };
            let bracket = code(next + 1).is_some_and(|at| self.is_sign(at, "("));
            let part = code(next + 2).filter(|_| bracket);
            found.push((
                name.to_ascii_uppercase(),
                Move {
                    at: place,
                    source,
                    end: source + 1,
                    part,
                },
            ));
            next += 1;
            if bracket {
                while code(next).is_some_and(|at| !self.is_sign(at, ")")) && next < to + 60 {
                    next += 1;
                }
                next += 1;
            }
            while code(next).is_some_and(|at| self.is_word(at, "OF") || self.is_word(at, "IN")) {
                next += 2;
            }
        }
        for (name, one) in found {
            program.add_move(name, one);
        }
    }

    /// The arguments of `CALL ... USING`: for each the token of its name.
    fn arguments_of_cobol(&self, program: &Program, using: usize) -> Vec<usize> {
        let code = |place: usize| program.code.get(place).copied();
        let mut arguments: Vec<usize> = Vec::new();
        if !code(using).is_some_and(|at| self.is_word(at, "USING")) {
            return arguments;
        }
        let mut place = using + 1;
        while let Some(at) = code(place).filter(|_| arguments.len() < MOST_ARGUMENTS) {
            let passed = ["BY", "REFERENCE", "CONTENT", "VALUE"]
                .iter()
                .any(|word| self.is_word(at, word));
            if passed || self.is_sign(at, ",") {
                place += 1;
                continue;
            }
            let of = code(place + 1).is_some_and(|at| self.is_word(at, "OF"));
            if of && (self.is_word(at, "ADDRESS") || self.is_word(at, "LENGTH")) {
                place += 2;
                continue;
            }
            match self.kind(at) {
                Some(Kind::Text) => arguments.push(at),
                Some(Kind::Word) if !self.word(at).is_some_and(is_verb) => arguments.push(at),
                _ => break,
            }
            place += 1;
            if code(place).is_some_and(|at| self.is_sign(at, "(")) {
                while code(place).is_some_and(|at| !self.is_sign(at, ")")) {
                    place += 1;
                }
                place += 1;
            }
            while code(place).is_some_and(|at| self.is_word(at, "OF") || self.is_word(at, "IN")) {
                place += 2;
            }
        }
        arguments
    }

    /// The rule words in the arguments of the call of a service.
    fn rules_of(
        &self,
        program: &Program,
        arguments: &[usize],
        call: usize,
        service: &Service,
    ) -> Rules {
        let mut rules = self.words_at(program, arguments.get(service.rules_at).copied(), call, 0);
        if service.takes_type() {
            let kind = arguments.get(service.rules_at + 1).copied();
            let kind = self.words_at(program, kind, call, 0);
            rules.words.extend(kind.words);
        }
        rules
    }

    /// The words that an assignment gives.
    fn words_given(&self, program: &Program, one: &Move, depth: u32) -> Rules {
        if one.end <= one.source + 1 {
            return self.words_at(program, Some(one.source), one.at, depth);
        }
        self.words_of_expression(program, one.source..one.end, one.at, depth)
    }

    /// The words of texts and names that are put together: `'AES     ' ||
    /// 'CBC     '`, `left('AES', 8) || MODE`. Anything else is open.
    fn words_of_expression(
        &self,
        program: &Program,
        parts: std::ops::Range<usize>,
        call: usize,
        depth: u32,
    ) -> Rules {
        let mut rules = Rules {
            words: Vec::new(),
            complete: true,
        };
        let mut whole = String::new();
        let mut at = parts.start;
        while at < parts.end {
            match self.kind(at) {
                Some(Kind::Text) => whole.push_str(self.text(at)),
                Some(Kind::Sign) if matches!(self.text(at), "|" | "!" | "+") => {}
                Some(Kind::LineEnd) => {}
                Some(Kind::Word) if self.is_word(at, "left") && self.is_sign(at + 1, "(") => {
                    // `left('AES', 8)`: filled up with blanks.
                    let size = self
                        .word(at + 4)
                        .and_then(|size| size.parse::<usize>().ok());
                    let known = self.kind(at + 2) == Some(Kind::Text)
                        && self.is_sign(at + 3, ",")
                        && self.is_sign(at + 5, ")");
                    let (Some(size), true) = (size.filter(|size| *size <= 256), known) else {
                        return Rules::default();
                    };
                    whole.extend(self.text(at + 2).chars().take(size));
                    let missing = size.saturating_sub(self.text(at + 2).chars().count());
                    whole.extend(std::iter::repeat_n(' ', missing));
                    at += 5;
                }
                Some(Kind::Word) if !self.is_sign(at + 1, "(") => {
                    rules.words.extend(mainframe::words_in(&whole));
                    whole.clear();
                    let more = self.words_at(program, Some(at), call, depth + 1);
                    if !more.complete {
                        return Rules::default();
                    }
                    rules.words.extend(more.words);
                }
                _ => return Rules::default(),
            }
            at += 1;
        }
        rules.words.extend(mainframe::words_in(&whole));
        rules
    }

    /// The words of an argument or of the source of a `MOVE`.
    fn words_at(&self, program: &Program, at: Option<usize>, call: usize, depth: u32) -> Rules {
        let Some(at) = at else {
            return Rules::default();
        };
        if self.kind(at) == Some(Kind::Text) {
            return Rules {
                words: mainframe::words_in(self.text(at)),
                complete: true,
            };
        }
        let Some(name) = self.word(at) else {
            return Rules::default();
        };
        let blank = [
            "SPACE",
            "SPACES",
            "LOW-VALUE",
            "LOW-VALUES",
            "ZERO",
            "ZEROS",
            "ZEROES",
        ];
        if blank.iter().any(|word| word.eq_ignore_ascii_case(name)) {
            return Rules {
                words: Vec::new(),
                complete: true,
            };
        }
        self.words_of(program, name, call, depth)
    }

    /// The words that a data item holds at a call.
    pub(super) fn words_of(&self, program: &Program, name: &str, call: usize, depth: u32) -> Rules {
        let name = name.to_ascii_uppercase();
        let nothing = Rules::default();
        if depth > 3 {
            return nothing;
        }
        let number = match program.by_name.get(&name).map(Vec::as_slice) {
            Some([one]) => Some(*one),
            // Two items with one name: the program tells them apart, this
            // does not.
            Some(_) => return nothing,
            None => None,
        };
        let parts: Vec<&Item> = number
            .and_then(|number| {
                let level = program.items.get(number)?.level;
                Some(
                    program
                        .items
                        .get(number + 1..)?
                        .iter()
                        .take_while(|item| item.level > level && item.level != 77)
                        .take(MOST_PARTS + 1)
                        .collect(),
                )
            })
            .unwrap_or_default();
        // The words of an item with more parts than are read are not known.
        if parts.len() > MOST_PARTS {
            return nothing;
        }
        let item = number.and_then(|number| program.items.get(number));
        let whole = self.value_of_item(program, &name, item, call, depth);
        let (mut words, mut complete, since) = match whole {
            (Known::Words(words), since) => (words, true, since),
            (Known::Open, None) if !parts.is_empty() => {
                return self
                    .all_parts_moved(program, &parts, call, depth)
                    .unwrap_or_default()
            }
            (Known::Open, _) => return nothing,
            (Known::No, _) if parts.is_empty() => return nothing,
            (Known::No, _) => (Vec::new(), true, None),
        };
        let given = !words.is_empty() || since.is_some();
        for part in parts {
            let (known, at) = self.value_of_item(program, &part.name, Some(part), call, depth);
            match known {
                // What was moved to the whole item later is what counts.
                Known::Words(_) if given && at.is_none_or(|at| Some(at) < since) => {}
                Known::Words(more) => words.extend(more),
                Known::Open => complete = false,
                Known::No => {
                    let holds_parts = part.name.is_empty() || part.value.is_none();
                    complete &= given || (holds_parts && part.other.is_some());
                }
            }
        }
        // A group of groups: the outer ones hold no value of their own.
        if !given && !words.is_empty() {
            complete = complete || self.only_groups_are_empty(program, number);
        }
        words.dedup();
        Rules { words, complete }
    }

    /// The words of an item each part of which gets its value in front of the
    /// call, in the same paragraph: what the whole item held before no longer
    /// counts.
    fn all_parts_moved(
        &self,
        program: &Program,
        parts: &[&Item],
        call: usize,
        depth: u32,
    ) -> Option<Rules> {
        let mut words = Vec::new();
        for part in parts {
            match self.value_of_item(program, &part.name, Some(part), call, depth) {
                (Known::Words(more), Some(_)) => words.extend(more),
                _ => return None,
            }
        }
        Some(Rules {
            words,
            complete: true,
        })
    }

    /// Whether every elementary part of an item has a value.
    fn only_groups_are_empty(&self, program: &Program, number: Option<usize>) -> bool {
        let Some(number) = number else { return false };
        let Some(level) = program.items.get(number).map(|item| item.level) else {
            return false;
        };
        let rest = program.items.get(number + 1..).unwrap_or_default();
        let parts: Vec<&Item> = rest
            .iter()
            .take_while(|item| item.level > level && item.level != 77)
            .take(MOST_PARTS)
            .collect();
        parts.iter().enumerate().all(|(place, item)| {
            let group = parts
                .get(place + 1)
                .is_some_and(|next| next.level > item.level);
            group || item.value.is_some() || program.moves.contains_key(&item.name)
        })
    }

    /// What one item holds at a call, and where it was moved there, if that
    /// is in the paragraph of the call.
    fn value_of_item(
        &self,
        program: &Program,
        name: &str,
        item: Option<&Item>,
        call: usize,
        depth: u32,
    ) -> (Known, Option<usize>) {
        let empty = Vec::new();
        let moves = if name.is_empty() {
            &empty
        } else {
            program.moves.get(name).unwrap_or(&empty)
        };
        program
            .steps
            .set(program.steps.get().saturating_add(moves.len() + 1));
        if moves.len() > MOST_MOVES || program.steps.get() >= MOST_STEPS {
            return (Known::Open, None);
        }
        let begin = self.paragraph_of(program, call);
        let near: Vec<&Move> = moves
            .iter()
            .filter(|one| (begin..call).contains(&one.at))
            .collect();
        if let Some(last) = near.last() {
            // The last one for each place in the item, `RULE (1)`, `RULE (2)`.
            let mut words = Vec::new();
            let places: BTreeSet<Option<&str>> = near
                .iter()
                .map(|one| one.part.map(|part| self.text(part)))
                .collect();
            for place in places {
                let here: Vec<&&Move> = near
                    .iter()
                    .filter(|one| one.part.map(|part| self.text(part)) == place)
                    .collect();
                let Some(one) = here.last() else { continue };
                let others = here.iter().rev().nth(1);
                // `IF ... MOVE a TO x ELSE MOVE b TO x`: one of the two.
                if others.is_some_and(|other| self.branches(program, other.at, one.at)) {
                    return (Known::Open, Some(last.at));
                }
                let rules = self.words_given(program, one, depth + 1);
                if !rules.complete {
                    return (Known::Open, Some(last.at));
                }
                words.extend(rules.words);
            }
            return (Known::Words(words), Some(last.at));
        }
        // Set somewhere else: the one value that it has in the whole program.
        let mut values: Vec<Vec<String>> = Vec::new();
        let mut of_places: BTreeSet<Option<&str>> = BTreeSet::new();
        if let Some(value) = item.and_then(|item| item.value) {
            values.push(mainframe::words_in(self.text(value)));
        }
        for one in moves {
            let rules = self.words_given(program, one, depth + 1);
            if !rules.complete {
                return (Known::Open, None);
            }
            of_places.insert(one.part.map(|part| self.text(part)));
            if !rules.words.is_empty() && !values.contains(&rules.words) {
                values.push(rules.words);
            }
        }
        let filled = moves.len() + usize::from(item.is_some_and(|item| item.value.is_some()));
        match values.len() {
            0 if filled == 0 => (Known::No, None),
            0 | 1 => (Known::Words(values.pop().unwrap_or_default()), None),
            // One value for each place of a table.
            several if several == of_places.len() && !of_places.contains(&None) => {
                (Known::Words(values.concat()), None)
            }
            _ => (Known::Open, None),
        }
    }

    /// Whether `ELSE` or `WHEN` stands between two places.
    fn branches(&self, program: &Program, from: usize, to: usize) -> bool {
        let between = program.code.get(from..to).unwrap_or_default();
        program
            .steps
            .set(program.steps.get().saturating_add(between.len()));
        between.iter().any(|at| {
            ["ELSE", "WHEN", "ELSEIF", "OTHER", "OTHERWISE"]
                .iter()
                .any(|word| self.is_word(*at, word))
        })
    }

    // ---- IBM i

    /// The algorithm of a call of IBM i.
    fn system_call_of_host(
        &self,
        program: &Program,
        called: &SystemCall,
        arguments: &[usize],
        call: usize,
    ) -> Option<crate::model::AlgorithmSpec> {
        match called.by {
            By::Name(name) => names::parse(name),
            By::KeyType(at) => {
                let of = |at: usize| {
                    let at = arguments.get(at).copied()?;
                    self.single_value(program, at, call)
                };
                let size = of(at + 1).and_then(|size| size.parse().ok());
                Some(called.key(of(at).as_deref(), size))
            }
            By::Description(at) => {
                let format = self.words_at(program, arguments.get(at + 1).copied(), call, 0);
                let mut said = Description {
                    format: format.words.first().cloned(),
                    ..Description::default()
                };
                let name = arguments.get(at).and_then(|at| self.word(*at));
                let parts = name.map_or_else(Vec::new, |name| self.elementary(program, name));
                let value = |number: usize| {
                    let item = parts.get(number)?;
                    let at = self.settled(program, item, call, 0)?;
                    Some(self.text(at).trim().to_string())
                };
                said.algorithm = value(0);
                match said.format.as_deref() {
                    Some("ALGD0200") => said.mode = value(2),
                    Some("ALGD0400") => {
                        said.block = value(1);
                        said.hash = value(3);
                    }
                    _ => {}
                }
                called.described(&said)
            }
        }
    }

    /// The elementary items of a data item, in their order.
    fn elementary<'c>(&self, program: &'c Program, name: &str) -> Vec<&'c Item> {
        let numbers = program.by_name.get(&name.to_ascii_uppercase());
        let Some([number]) = numbers.map(Vec::as_slice) else {
            return Vec::new();
        };
        let items = program.items.get(*number..).unwrap_or_default();
        let Some(level) = items.first().map(|item| item.level) else {
            return Vec::new();
        };
        let count = items
            .iter()
            .skip(1)
            .take_while(|item| item.level > level && item.level != 77)
            .take(MOST_PARTS)
            .count();
        (0..=count)
            .filter_map(|place| {
                let item = items.get(place)?;
                let group = place < count
                    && items
                        .get(place + 1)
                        .is_some_and(|next| next.level > item.level);
                (!group).then_some(item)
            })
            .collect()
    }

    /// The token of the one value that an elementary item has at a call.
    fn settled(&self, program: &Program, item: &Item, call: usize, depth: u32) -> Option<usize> {
        let empty = Vec::new();
        let moves = program.moves.get(&item.name).unwrap_or(&empty);
        program
            .steps
            .set(program.steps.get().saturating_add(moves.len() + 1));
        if moves.len() > MOST_MOVES || program.steps.get() >= MOST_STEPS {
            return None;
        }
        let simple = |at: usize| {
            self.kind(at) == Some(Kind::Text)
                || self
                    .word(at)
                    .is_some_and(|word| word.bytes().all(|c| c.is_ascii_digit()))
        };
        let begin = self.paragraph_of(program, call);
        let mut near = moves
            .iter()
            .rev()
            .filter(|one| (begin..call).contains(&one.at));
        if let Some(last) = near.next() {
            if last.end != last.source + 1
                || near
                    .next()
                    .is_some_and(|other| self.branches(program, other.at, last.at))
            {
                return None;
            }
            return self
                .behind_a_name(program, last.source, last.at, depth)
                .filter(|at| simple(*at));
        }
        let mut one = item.value.or(item.other);
        for other in moves {
            match one {
                _ if other.end != other.source + 1 => return None,
                Some(have) if self.text(have) != self.text(other.source) => return None,
                _ => one = Some(other.source),
            }
        }
        one.and_then(|at| self.behind_a_name(program, at, call, depth))
            .filter(|at| simple(*at))
    }

    /// The value of a name that holds one: `dcl-c AES 22;`, `keyType = 22;`.
    /// Anything else stays as it is.
    fn behind_a_name(
        &self,
        program: &Program,
        at: usize,
        call: usize,
        depth: u32,
    ) -> Option<usize> {
        let name = self
            .word(at)
            .filter(|word| !word.bytes().all(|c| c.is_ascii_digit()));
        let Some(name) = name.map(str::to_ascii_uppercase) else {
            return Some(at);
        };
        match program.by_name.get(&name).map(Vec::as_slice) {
            Some([number]) if depth < 3 => {
                self.settled(program, program.items.get(*number)?, call, depth + 1)
            }
            _ => None,
        }
    }

    /// The value of an argument that is one item, a number or a text.
    fn single_value(&self, program: &Program, at: usize, call: usize) -> Option<String> {
        let word = self.word(at)?;
        if word.bytes().all(|c| c.is_ascii_digit()) {
            return Some(word.to_string());
        }
        let parts = self.elementary(program, word);
        // An item that is declared in another file.
        let elsewhere = Item {
            name: word.to_ascii_uppercase(),
            ..Item::default()
        };
        let item = match parts.as_slice() {
            [item] => *item,
            [] if !program.by_name.contains_key(&elsewhere.name) => &elsewhere,
            _ => return None,
        };
        let at = self.settled(program, item, call, 0)?;
        Some(self.text(at).trim().to_string())
    }

    fn paragraph_of(&self, program: &Program, call: usize) -> usize {
        program
            .paragraphs
            .partition_point(|start| *start <= call)
            .checked_sub(1)
            .and_then(|number| program.paragraphs.get(number).copied())
            .unwrap_or(0)
    }

    /// The algorithm of a call of IBM i in C: the fields of the structure are
    /// set in front of the call, `algD.Block_Cipher_Alg = Qc3_AES;`.
    pub(super) fn system_call_of_c(
        &self,
        at: usize,
        called: &SystemCall,
        arguments: &[std::ops::Range<usize>],
    ) -> Option<crate::model::AlgorithmSpec> {
        let last_word = |number: usize| {
            let part = arguments.get(number).cloned()?;
            part.rev().find_map(|at| self.word(at))
        };
        match called.by {
            By::Name(name) => names::parse(name),
            By::KeyType(kind) => {
                let kind = last_word(kind)
                    .map(|word| self.assigned(at, word).unwrap_or_else(|| word.to_string()));
                let size = arguments
                    .get(called_size(called))
                    .cloned()
                    .and_then(|part| part.rev().find_map(|at| self.word_or_number(at)))
                    .and_then(|word| {
                        let given = self.assigned(at, word);
                        given.as_deref().unwrap_or(word).parse().ok()
                    });
                Some(called.key(kind.as_deref(), size))
            }
            By::Description(place) => {
                let format = arguments.get(place + 1).cloned();
                let text = format.and_then(|part| self.words_of_text(part));
                let mut said = Description {
                    format: text.and_then(|words| words.first().cloned()),
                    ..Description::default()
                };
                let name = last_word(place)?;
                self.fields_of_c(at, name, &mut said);
                called.described(&said)
            }
        }
    }

    fn word_or_number(&self, at: usize) -> Option<&str> {
        matches!(self.kind(at), Some(Kind::Word | Kind::Number)).then(|| self.text(at))
    }

    /// The value given to a variable in front of a call: `keyType = Qc3_AES;`.
    fn assigned(&self, call: usize, name: &str) -> Option<String> {
        let mut branch = false;
        for at in (call.saturating_sub(3_000)..call).rev() {
            branch |= matches!(self.word(at), Some("else" | "case"));
            if self.word(at) == Some(name)
                && self.is_sign(at + 1, "=")
                && self.is_sign(at + 3, ";")
                && !self.is_sign(at.wrapping_sub(1), ".")
            {
                return self
                    .word_or_number(at + 2)
                    .filter(|_| !branch)
                    .map(str::to_string);
            }
        }
        None
    }

    /// `algD.Mode = Qc3_CBC;` and the type of `algD`.
    fn fields_of_c(&self, call: usize, name: &str, said: &mut Description) {
        let mut branch = false;
        for at in (call.saturating_sub(3_000)..call).rev() {
            branch |= matches!(self.word(at), Some("else" | "case"));
            if self.word(at) != Some(name) {
                continue;
            }
            let kind = at.checked_sub(1).and_then(|at| self.word(at));
            if let Some(kind) = kind.and_then(|kind| kind.strip_prefix("Qc3_Format_")) {
                said.format
                    .get_or_insert_with(|| kind.trim_end_matches("_T").to_string());
                return;
            }
            if !self.is_sign(at + 1, ".") || !self.is_sign(at + 3, "=") || branch {
                continue;
            }
            let field = self.word(at + 2).unwrap_or_default().to_ascii_lowercase();
            let value = match self.kind(at + 4) {
                Some(Kind::Word | Kind::Number | Kind::Text) if self.is_sign(at + 5, ";") => {
                    self.text(at + 4).to_string()
                }
                _ => String::new(),
            };
            let place = if field.contains("hash_alg") && field.contains("sign") {
                &mut said.hash
            } else if field.contains("alg") {
                &mut said.algorithm
            } else if field == "mode" {
                &mut said.mode
            } else if field.contains("block_format") {
                &mut said.block
            } else {
                continue;
            };
            place.get_or_insert(value);
        }
    }

    // ---- the same services in C

    /// The rule words that a C program gives a service: a text in the call,
    /// or what is copied to the variable in front of it.
    pub(super) fn rules_of_c(
        &self,
        at: usize,
        arguments: &[std::ops::Range<usize>],
        service: &Service,
    ) -> Rules {
        let mut rules = self.words_of_c(at, arguments.get(service.rules_at).cloned());
        if service.takes_type() {
            let kind = self.words_of_c(at, arguments.get(service.rules_at + 1).cloned());
            rules.words.extend(kind.words);
        }
        rules
    }

    /// The words of an argument that is a text, or several in a row. `None`
    /// where it is something else, or one of two texts.
    fn words_of_text(&self, argument: std::ops::Range<usize>) -> Option<Vec<String>> {
        let mut whole = String::new();
        for at in argument {
            match self.kind(at) {
                Some(Kind::Text) => whole.push_str(self.plain_text(at)?),
                Some(Kind::Sign) if matches!(self.text(at), "?" | ":" | "+") => return None,
                _ => {}
            }
        }
        (!whole.is_empty()).then(|| mainframe::words_in(&whole))
    }

    fn words_of_c(&self, call: usize, argument: Option<std::ops::Range<usize>>) -> Rules {
        let Some(argument) = argument else {
            return Rules::default();
        };
        if let Some(words) = self.words_of_text(argument.clone()) {
            return Rules {
                words,
                complete: true,
            };
        }
        // `(unsigned char *) rules`, `&rules[0]`: the last name that is no
        // type.
        let names: Vec<usize> = argument
            .filter(|at| self.kind(*at) == Some(Kind::Word))
            .collect();
        let Some(name) = names
            .iter()
            .rev()
            .filter_map(|at| self.word(*at))
            .find(|word| !word.starts_with(|c: char| c.is_ascii_digit()))
        else {
            return Rules::default();
        };
        let mut words: Vec<String> = Vec::new();
        let mut branch = false;
        for at in (call.saturating_sub(3_000)..call).rev() {
            let Some(word) = self.word(at) else { continue };
            if matches!(word, "else" | "case") {
                branch = true;
            }
            // `memcpy(rules, "SHA-256 ONLY    ", 16)`, also `rules + 8`.
            let copies = matches!(
                word,
                "memcpy" | "strcpy" | "strncpy" | "strcat" | "strncat" | "memmove"
            ) && self.is_sign(at + 1, "(");
            if copies {
                let given = self.arguments(at);
                let target = given.first().cloned().unwrap_or(0..0);
                if !target.clone().any(|at| self.word(at) == Some(name)) {
                    continue;
                }
                let text = given
                    .get(1)
                    .cloned()
                    .and_then(|part| self.words_of_text(part));
                let Some(mut more) = text.filter(|_| !branch) else {
                    return Rules::default();
                };
                more.retain(|word| !words.contains(word));
                words.splice(0..0, more);
                let whole = target.len() == 1 && !word.ends_with("cat");
                if whole {
                    return Rules {
                        words,
                        complete: true,
                    };
                }
                continue;
            }
            // `char rules[] = "SHA-256 ONLY    ";`
            if word == name {
                let mut next = at + 1;
                if self.is_sign(next, "[") {
                    next = self.closes(next).map_or(next, |close| close + 1);
                }
                if self.is_sign(next, "=") {
                    let from = next + 1;
                    let to = (from..from + 60)
                        .find(|at| self.is_sign(*at, ";"))
                        .unwrap_or(from);
                    let texts: String = (from..to).filter_map(|at| self.plain_text(at)).collect();
                    if texts.is_empty() && words.is_empty() {
                        return Rules::default();
                    }
                    let mut more = mainframe::words_in(&texts);
                    more.retain(|word| !words.contains(word));
                    words.splice(0..0, more);
                    return Rules {
                        words,
                        complete: true,
                    };
                }
            }
        }
        // A name that is given its text once in the whole file.
        let value = self.values.get(&self.folded(name)).copied().flatten();
        if let (Some(value), true) = (value, words.is_empty()) {
            if let Some(text) = self.plain_text(value) {
                return Rules {
                    words: mainframe::words_in(text),
                    complete: true,
                };
            }
        }
        Rules {
            words,
            complete: false,
        }
    }
}

/// The place of the size behind the type of a key.
fn called_size(called: &SystemCall) -> usize {
    match called.by {
        By::KeyType(at) => at + 1,
        By::Description(_) | By::Name(_) => usize::MAX,
    }
}

fn is_verb(word: &str) -> bool {
    VERBS.iter().any(|verb| verb.eq_ignore_ascii_case(word))
        || word
            .get(..4)
            .is_some_and(|begin| begin.eq_ignore_ascii_case("END-"))
}
