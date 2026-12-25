//! The calls of the cryptographic services of IBM machines in RPG, PL/I,
//! REXX and the assembler of the mainframe.
//!
//! Each language has its own way to name a service, to give it its arguments
//! and to fill the variable that holds the rule words. What is read here is
//! turned into the items and assignments of a [`Program`], and the rules for
//! what a variable holds at a call are the same as for COBOL
//! (`mainframe.rs`).

use std::collections::HashMap;
use std::ops::Range;

use super::mainframe::{Item, Move, Program};
use super::split::Kind;
use super::Code;
use crate::knowledge::mainframe::{self as services, Rules};

/// The most arguments taken from one call.
const MOST_ARGUMENTS: usize = 80;

/// The most prefixes in front of a statement (`IF a THEN IF b THEN ...`).
const MOST_PREFIXES: usize = 40;

/// The levels of items: one by itself, and a structure with its parts.
const ALONE: u8 = 77;
const WHOLE: u8 = 1;
const PART: u8 = 2;

/// A call: where it stands, the name of what is called, and a token for each
/// argument.
struct Call {
    at: usize,
    name: String,
    arguments: Vec<usize>,
    /// Whether the name is the one of an item that holds what is called
    in_item: bool,
}

/// What the definitions of an RPG program are in the middle of.
#[derive(Default, PartialEq)]
enum Inside {
    #[default]
    Nothing,
    /// The prototype of a call, by its name in this program
    Prototype(String),
    /// The parameters of the program or of a procedure
    Parameters,
    /// A data structure, with what stands in front of the names of its parts
    Structure(String),
}

/// The definitions of an RPG program.
#[derive(Default)]
struct Rpg {
    program: Program,
    /// The names of prototypes, and what they call
    names: HashMap<String, String>,
    inside: Inside,
    /// A long name that has a line of its own
    pending: Option<usize>,
}

impl Code<'_> {
    /// A program all tokens of which are code.
    fn program(&self) -> Program {
        Program::of_code((0..self.tokens.len()).collect())
    }

    fn capitals(&self, at: usize) -> String {
        self.word(at).unwrap_or_default().to_ascii_uppercase()
    }

    fn is_one_of(&self, at: usize, words: &[&str]) -> bool {
        self.word(at)
            .is_some_and(|word| words.iter().any(|known| known.eq_ignore_ascii_case(word)))
    }

    /// The end of a part of a list, over the brackets inside it.
    fn end_of_part(&self, from: usize, end: usize, sign: &str) -> usize {
        let mut at = from;
        while at < end {
            if self.is_sign(at, sign) {
                return at;
            }
            at = self.closes(at).map_or(at + 1, |close| close + 1);
        }
        end
    }

    /// A token for each argument between two brackets: the argument itself
    /// where it is one token, else a sign, of which the value is open.
    fn arguments_between(&self, open: usize, sign: &str, forms: bool) -> Vec<usize> {
        let mut arguments = Vec::new();
        let Some(close) = self.closes(open).filter(|_| self.is_sign(open, "(")) else {
            return arguments;
        };
        let mut at = open + 1;
        while at < close && arguments.len() < MOST_ARGUMENTS {
            let end = self.end_of_part(at, close, sign);
            let mut tokens = (at..end)
                .filter(|at| self.kind(*at) != Some(Kind::LineEnd))
                .filter(|at| !(forms && self.is_form(*at)));
            arguments.push(match (tokens.next(), tokens.next()) {
                (Some(only), None) => only,
                _ => open,
            });
            at = end + 1;
        }
        arguments
    }

    /// The texts in a list of values, where there is nothing else in it.
    fn only_texts(&self, inside: Range<usize>) -> Option<Vec<usize>> {
        let mut texts = Vec::new();
        for at in inside {
            match self.kind(at)? {
                Kind::Text => texts.push(at),
                Kind::Sign if matches!(self.text(at), "," | "|" | "!") => {}
                _ => return None,
            }
        }
        (!texts.is_empty()).then_some(texts)
    }

    /// Add an item with its values: one, or one for each part.
    fn add_values(program: &mut Program, level: u8, name: String, texts: &[usize]) {
        match texts {
            [] | [_] => program.add_item(Item {
                level,
                name,
                value: texts.first().copied(),
                other: None,
            }),
            several => {
                let level = if level == ALONE { WHOLE } else { level };
                program.add_item(Item {
                    level,
                    name,
                    ..Item::default()
                });
                for value in several {
                    program.add_item(Item {
                        level: level.saturating_add(1),
                        value: Some(*value),
                        ..Item::default()
                    });
                }
            }
        }
    }

    fn read_calls(&mut self, program: &Program, calls: Vec<Call>) {
        for call in calls {
            if self.stopped {
                break;
            }
            let mut name = call.name;
            if call.in_item {
                let rules = self.words_of(program, &name, call.at, 0);
                let ([one], true) = (rules.words.as_slice(), rules.complete) else {
                    continue;
                };
                name.clone_from(one);
            }
            self.call_of_host(call.at, name, program, &call.arguments, call.at);
        }
    }

    // ---- RPG

    /// The calls of an RPG program: `CALLP NAME(a : b)`, `NAME(a : b);`, and
    /// `CALL 'NAME'` with `PARM` on the lines behind it.
    pub(super) fn calls_of_rpg(&mut self) {
        self.match_brackets();
        let free = self
            .data
            .get(..6)
            .is_some_and(|start| start.eq_ignore_ascii_case(b"**FREE"));
        let mut rpg = Rpg {
            program: self.program(),
            ..Rpg::default()
        };
        let mut code: Vec<(Option<char>, Range<usize>)> = Vec::new();
        for (form, statement) in self.statements_of_rpg(free) {
            let defines = match form {
                Some('D') => {
                    self.definition_in_columns(&mut rpg, statement.clone());
                    true
                }
                Some('P') => {
                    rpg.program.paragraphs.push(statement.start);
                    rpg.inside = Inside::Nothing;
                    true
                }
                Some('C') => false,
                Some(_) => true,
                None => self.definition_of_rpg(&mut rpg, statement.clone()),
            };
            if !defines {
                code.push((form, statement));
            }
        }
        // The structure of the format `ALGD0200` that `/copy QC3CCI` brings
        // in: the examples in RPG of IBM's manual fill these names.
        if !rpg.program.has_item("QC3D0200") {
            let names = ["QC3D0200", "QC3BCA", "QC3BL", "QC3MODE", "QC3PO"];
            for name in names {
                rpg.program.add_item(Item {
                    level: if name == "QC3D0200" { WHOLE } else { PART },
                    name: name.to_string(),
                    ..Item::default()
                });
            }
        }
        let mut calls = Vec::new();
        let mut lists: HashMap<String, Vec<usize>> = HashMap::new();
        for (number, (form, statement)) in code.iter().enumerate() {
            let rest = code.get(number + 1..).unwrap_or_default();
            if form.is_some() {
                self.operation_of_rpg(&mut rpg, statement.clone(), rest, &mut calls, &mut lists);
            } else {
                self.assignment_of_rpg(&mut rpg.program, statement.clone(), false);
            }
            for at in statement.clone() {
                if self.is_sign(at + 1, "(") && self.kind(at) == Some(Kind::Word) {
                    let name = self.capitals(at);
                    let called = rpg.names.get(&name).cloned().or_else(|| {
                        let known = services::service_named(&name).is_some()
                            || services::system_call(&name).is_some();
                        known.then(|| self.text(at).to_string())
                    });
                    if let Some(name) = called {
                        calls.push(Call {
                            at,
                            name,
                            arguments: self.arguments_between(at + 1, ":", !free),
                            in_item: false,
                        });
                    }
                }
            }
        }
        self.read_calls(&rpg.program, calls);
    }

    /// Whether a token is the letter in column 6 that says the kind of a
    /// line.
    fn is_form(&self, at: usize) -> bool {
        let first = at
            .checked_sub(1)
            .is_none_or(|before| self.kind(before) == Some(Kind::LineEnd));
        first
            && self
                .tokens
                .get(at)
                .is_some_and(|token| token.range().len() == 1 && self.column(token) == 5)
    }

    fn column_of(&self, at: usize) -> usize {
        self.tokens
            .get(at)
            .map_or(usize::MAX, |token| self.column(token))
    }

    /// The statements of an RPG program: a line in columns with its kind, or
    /// free code up to a semicolon.
    fn statements_of_rpg(&self, free: bool) -> Vec<(Option<char>, Range<usize>)> {
        let mut statements = Vec::new();
        let mut at = 0;
        while at < self.tokens.len() {
            if self.kind(at) == Some(Kind::LineEnd) {
                at += 1;
                continue;
            }
            let start = at;
            if !free && self.is_form(at) {
                while at < self.tokens.len() && self.kind(at) != Some(Kind::LineEnd) {
                    at += 1;
                }
                let form = self.text(start).chars().next();
                statements.push((form.map(|c| c.to_ascii_uppercase()), start + 1..at));
                continue;
            }
            while at < self.tokens.len()
                && !self.is_sign(at, ";")
                && (free || at == start || !self.is_form(at))
            {
                at += 1;
            }
            statements.push((None, start..at));
            if self.is_sign(at, ";") {
                at += 1;
            }
        }
        statements
    }

    /// The bracket behind a keyword: `INZ('X')`.
    fn keyword(&self, statement: Range<usize>, words: &[&str]) -> Option<Range<usize>> {
        let at = statement
            .clone()
            .find(|at| self.is_one_of(*at, words) && self.is_sign(*at + 1, "("))?;
        let close = self.closes(at + 1)?;
        Some(at + 2..close)
    }

    /// What a prototype calls: `EXTPROC('Qc3EncryptData')`,
    /// `EXTPROC(*DCLCASE)`, or the name itself.
    fn external_name(&self, statement: Range<usize>) -> Option<String> {
        let inside = self.keyword(statement, &["EXTPROC", "EXTPGM"])?;
        inside
            .rev()
            .find_map(|at| self.plain_text(at))
            .map(|name| name.trim().rsplit('/').next().unwrap_or(name).to_string())
    }

    /// The value of an item: the token of a text, or of something else.
    fn value_of_rpg(
        &self,
        statement: Range<usize>,
        words: &[&str],
    ) -> (Option<usize>, Option<usize>) {
        let Some(inside) = self.keyword(statement, words) else {
            return (None, None);
        };
        let at = if inside.len() == 1 {
            inside.start
        } else {
            inside.start - 1
        };
        if self.kind(at) == Some(Kind::Text) {
            (Some(at), None)
        } else {
            (None, Some(at))
        }
    }

    fn structure_of_rpg(&self, rpg: &mut Rpg, name: &str, statement: Range<usize>) {
        let qualified = statement
            .clone()
            .any(|at| self.is_one_of(at, &["QUALIFIED", "LIKEDS"]));
        let prefix = if qualified {
            format!("{name}.")
        } else {
            String::new()
        };
        rpg.program.add_item(Item {
            level: WHOLE,
            name: name.to_string(),
            ..Item::default()
        });
        // `LIKEDS(x)`: the parts of the other one, and with `INZ(*LIKEDS)`
        // also their values.
        if let Some(other) = self.keyword(statement.clone(), &["LIKEDS"]) {
            let other = self.capitals(other.start);
            let same = self
                .keyword(statement, &["INZ"])
                .is_some_and(|inside| inside.clone().any(|at| self.is_word(at, "LIKEDS")));
            let from = rpg
                .program
                .items
                .iter()
                .position(|item| item.level == WHOLE && item.name == other);
            let parts: Vec<Item> = from
                .and_then(|from| rpg.program.items.get(from + 1..))
                .unwrap_or_default()
                .iter()
                .take_while(|item| item.level == PART)
                .map(|item| Item {
                    level: PART,
                    name: format!(
                        "{prefix}{}",
                        item.name.rsplit('.').next().unwrap_or_default()
                    ),
                    value: item.value.filter(|_| same),
                    other: item.other.filter(|_| same),
                })
                .take(64)
                .collect();
            for part in parts {
                rpg.program.add_item(part);
            }
            rpg.inside = Inside::Nothing;
            return;
        }
        rpg.inside = Inside::Structure(prefix);
    }

    /// A part of a structure, or a parameter.
    fn part_of_rpg(&self, rpg: &mut Rpg, name: &str, statement: Range<usize>) {
        let (level, name) = match &rpg.inside {
            Inside::Structure(prefix) => (PART, format!("{prefix}{name}")),
            Inside::Parameters => (ALONE, name.to_string()),
            Inside::Prototype(_) | Inside::Nothing => return,
        };
        let (value, other) = self.value_of_rpg(statement, &["INZ"]);
        rpg.program.add_item(Item {
            level,
            name,
            value,
            other,
        });
    }

    /// Reads a definition in free code. Whether the statement is one.
    fn definition_of_rpg(&self, rpg: &mut Rpg, statement: Range<usize>) -> bool {
        let first = statement.start;
        let name = self.capitals(first + 1);
        let ends = |word: &str| statement.clone().any(|at| self.is_word(at, word));
        match self.capitals(first).as_str() {
            "DCL-PR" => {
                let called = self
                    .external_name(statement.clone())
                    .unwrap_or_else(|| self.text(first + 1).to_string());
                rpg.names.insert(name.clone(), called);
                rpg.inside = if ends("END-PR") {
                    Inside::Nothing
                } else {
                    Inside::Prototype(name)
                };
            }
            "DCL-PI" => {
                rpg.inside = if ends("END-PI") {
                    Inside::Nothing
                } else {
                    Inside::Parameters
                };
            }
            "DCL-DS" => {
                let ended = ends("END-DS");
                self.structure_of_rpg(rpg, &name, statement);
                if ended {
                    rpg.inside = Inside::Nothing;
                }
            }
            "DCL-S" | "DCL-C" => {
                rpg.inside = Inside::Nothing;
                let (mut value, mut other) =
                    self.value_of_rpg(statement.clone(), &["INZ", "CONST"]);
                // `dcl-c NAME 'X';`, `dcl-c NAME 22;`
                let alone = first + 2;
                if self.is_word(first, "DCL-C") && statement.end == alone + 1 {
                    if self.kind(alone) == Some(Kind::Text) {
                        value = Some(alone);
                    } else {
                        other = Some(alone);
                    }
                }
                rpg.program.add_item(Item {
                    level: ALONE,
                    name,
                    value,
                    other,
                });
            }
            "DCL-SUBF" | "DCL-PARM" => self.part_of_rpg(rpg, &name, statement),
            "END-DS" | "END-PR" | "END-PI" => rpg.inside = Inside::Nothing,
            "DCL-PROC" | "BEGSR" => {
                rpg.program.paragraphs.push(first);
                rpg.inside = Inside::Nothing;
            }
            "CTL-OPT" | "DCL-F" | "END-PROC" => rpg.inside = Inside::Nothing,
            _ if rpg.inside != Inside::Nothing => {
                let name = self.capitals(first);
                self.part_of_rpg(rpg, &name, statement);
            }
            _ => return false,
        }
        true
    }

    /// Reads a line of definitions in columns: the name from column 7 on, the
    /// kind in the columns 24 and 25, the keywords from column 44 on.
    fn definition_in_columns(&self, rpg: &mut Rpg, statement: Range<usize>) {
        let named = Some(statement.start)
            .filter(|at| statement.contains(at) && self.kind(*at) == Some(Kind::Word))
            .filter(|at| self.column_of(*at) < 21);
        if let Some(at) = named.filter(|at| self.is_sign(at + 1, ".") && self.is_sign(at + 2, "."))
        {
            rpg.pending = Some(at);
            return;
        }
        let given = named.or(rpg.pending.take());
        let name = given.map_or_else(String::new, |at| self.capitals(at));
        let kind = statement
            .clone()
            .find(|at| matches!(self.column_of(*at), 23 | 24))
            .map(|at| self.capitals(at))
            .unwrap_or_default();
        let keywords = statement
            .clone()
            .find(|at| self.column_of(*at) >= 43)
            .unwrap_or(statement.end)..statement.end;
        match kind.as_str() {
            "PR" => {
                let called = self
                    .external_name(keywords)
                    .or_else(|| given.map(|at| self.text(at).to_string()));
                rpg.names.insert(name.clone(), called.unwrap_or_default());
                rpg.inside = Inside::Prototype(name);
            }
            "PI" => rpg.inside = Inside::Parameters,
            "DS" => self.structure_of_rpg(rpg, &name, keywords),
            "S" | "C" => {
                rpg.inside = Inside::Nothing;
                let (mut value, mut other) = self.value_of_rpg(keywords.clone(), &["INZ", "CONST"]);
                if kind == "C" && keywords.len() == 1 {
                    if self.kind(keywords.start) == Some(Kind::Text) {
                        value = Some(keywords.start);
                    } else {
                        other = Some(keywords.start);
                    }
                }
                rpg.program.add_item(Item {
                    level: ALONE,
                    name,
                    value,
                    other,
                });
            }
            _ if given.is_some() => self.part_of_rpg(rpg, &name, keywords),
            // Keywords that go on from the line in front.
            _ => {
                if let Inside::Prototype(name) = &rpg.inside {
                    if let Some(called) = self.external_name(keywords) {
                        rpg.names.insert(name.clone(), called);
                    }
                } else if let (Some(value), Some(last)) = (
                    self.value_of_rpg(keywords, &["INZ"]).0,
                    rpg.program.items.last_mut(),
                ) {
                    last.value = Some(value);
                }
            }
        }
    }

    /// `NAME = value;`, `eval NAME.PART = value`. `goes_on`: whether the
    /// value goes on behind the statement.
    fn assignment_of_rpg(&self, program: &mut Program, statement: Range<usize>, goes_on: bool) {
        let mut at = statement.start;
        if self.is_one_of(at, &["EVAL", "EVALR"]) {
            at += 1;
            if self.is_sign(at, "(") {
                at = self.closes(at).map_or(at + 1, |close| close + 1);
            }
        }
        let begin = at;
        let mut part = None;
        let name = if self.is_sign(at, "%") && self.is_word(at + 1, "SUBST") {
            // `%subst(NAME : 1 : 8) = 'X'`
            part = Some(at + 5);
            let name = self.capitals(at + 3);
            at = self.closes(at + 2).map_or(at + 1, |close| close + 1);
            name
        } else {
            let mut name = self.capitals(at);
            at += 1;
            while self.is_sign(at, ".") && self.kind(at + 1) == Some(Kind::Word) {
                name.push('.');
                name.push_str(&self.capitals(at + 1));
                at += 2;
            }
            if self.is_sign(at, "(") {
                part = Some(at + 1);
                at = self.closes(at).map_or(at + 1, |close| close + 1);
            }
            name
        };
        if name.is_empty() {
            return;
        }
        let changes = matches!(self.text(at), "+" | "-" | "*" | "/") && self.is_sign(at + 1, "=");
        if !(changes || self.is_sign(at, "=")) || at >= statement.end {
            return;
        }
        let one = self.moved_here(begin, at, statement.end, part, goes_on || changes);
        program.add_move(name, one);
    }

    /// An assignment by its sign. One that is `open` has no value that this
    /// tool knows.
    fn moved_here(
        &self,
        begin: usize,
        sign: usize,
        end: usize,
        part: Option<usize>,
        open: bool,
    ) -> Move {
        let source = self.next(sign + 1);
        let mut last = end;
        while last > source && self.kind(last - 1) == Some(Kind::LineEnd) {
            last -= 1;
        }
        let known = !open && source < last;
        Move {
            at: begin,
            source: if known { source } else { sign },
            end: if known { last } else { sign + 1 },
            part,
        }
    }

    /// Reads an operation in columns: its name in column 26, or in column 28
    /// in the older language, with the factors in columns of their own.
    fn operation_of_rpg(
        &self,
        rpg: &mut Rpg,
        statement: Range<usize>,
        rest: &[(Option<char>, Range<usize>)],
        calls: &mut Vec<Call>,
        lists: &mut HashMap<String, Vec<usize>>,
    ) {
        let Some((at, old)) = self.operation_at(&statement) else {
            return;
        };
        let (first, second, result) = if old {
            (17..27, 32..42, 42..48)
        } else {
            (11..25, 35..49, 49..63)
        };
        let field = |statement: &Range<usize>, columns: &Range<usize>| {
            statement
                .clone()
                .find(|at| columns.contains(&self.column_of(*at)))
        };
        let name = self.capitals(at);
        let moves = matches!(name.as_str(), "MOVE" | "MOVEL")
            || (name == "Z" && self.is_sign(at + 1, "-") && self.is_word(at + 2, "ADD"));
        if moves {
            let source = field(&statement, &second);
            let target = field(&statement, &result);
            if let (Some(source), Some(target)) = (source, target) {
                let one = Move {
                    at,
                    source,
                    end: source + 1,
                    part: self.is_sign(target + 1, "(").then_some(target + 2),
                };
                rpg.program.add_move(self.capitals(target), one);
            }
            return;
        }
        // The arguments on the lines behind: the second factor is given to
        // the variable in front of the call.
        let given = || -> Vec<usize> {
            rest.iter()
                .map_while(|(form, line)| {
                    form.filter(|form| *form == 'C')?;
                    let (at, _) = self.operation_at(line)?;
                    if !self.is_word(at, "PARM") {
                        return None;
                    }
                    field(line, &second).or_else(|| field(line, &result))
                })
                .take(MOST_ARGUMENTS)
                .collect()
        };
        match name.as_str() {
            "BEGSR" => rpg.program.paragraphs.push(at),
            "PLIST" => {
                if let Some(name) = field(&statement, &first) {
                    lists.insert(self.capitals(name), given());
                }
            }
            "CALL" | "CALLB" => {
                let Some(called) = field(&statement, &second) else {
                    return;
                };
                let text = self.plain_text(called);
                let name = match text {
                    Some(name) => name.trim().rsplit('/').next().unwrap_or(name).to_string(),
                    None => self.capitals(called),
                };
                let mut arguments = given();
                if let Some(list) = field(&statement, &result).filter(|_| arguments.is_empty()) {
                    arguments = lists.get(&self.capitals(list)).cloned().unwrap_or_default();
                }
                calls.push(Call {
                    at,
                    name,
                    arguments,
                    in_item: text.is_none(),
                });
            }
            "EVAL" | "EVALR" => {
                let begin = statement.clone().find(|at| self.column_of(*at) >= 35);
                let goes_on = rest.first().is_some_and(|(form, line)| {
                    *form == Some('C')
                        && line.clone().next().is_some()
                        && line.clone().all(|at| self.column_of(at) >= 35)
                });
                if let Some(begin) = begin {
                    self.assignment_of_rpg(&mut rpg.program, begin..statement.end, goes_on);
                }
            }
            _ => {}
        }
    }

    /// The operation of a line of code in columns, and whether the line is in
    /// the older language.
    fn operation_at(&self, statement: &Range<usize>) -> Option<(usize, bool)> {
        let at = |column: usize| {
            statement
                .clone()
                .find(|at| self.kind(*at) == Some(Kind::Word) && self.column_of(*at) == column)
        };
        at(25).map(|at| (at, false)).or_else(|| {
            let old = [
                "CALL", "PARM", "PLIST", "MOVE", "MOVEL", "Z", "BEGSR", "CALLB",
            ];
            at(27)
                .filter(|at| self.is_one_of(*at, &old))
                .map(|at| (at, true))
        })
    }

    // ---- PL/I

    /// The calls of a PL/I program: `CALL NAME(a, b);`.
    pub(super) fn calls_of_pli(&mut self) {
        self.match_brackets();
        let mut program = self.program();
        let mut names: HashMap<String, String> = HashMap::new();
        let mut calls = Vec::new();
        let mut begin = 0;
        for end in 0..=self.tokens.len() {
            if end == self.tokens.len() || self.is_sign(end, ";") {
                self.statement_of_pli(begin..end, &mut program, &mut names, &mut calls);
                begin = end + 1;
            }
        }
        for call in &mut calls {
            if let Some(called) = names.get(&call.name) {
                call.name.clone_from(called);
            }
        }
        self.read_calls(&program, calls);
    }

    fn statement_of_pli(
        &self,
        statement: Range<usize>,
        program: &mut Program,
        names: &mut HashMap<String, String>,
        calls: &mut Vec<Call>,
    ) {
        let mut at = statement.start;
        for _ in 0..MOST_PREFIXES {
            if self.kind(at) == Some(Kind::Word) && self.is_sign(at + 1, ":") {
                if self.is_one_of(at + 2, &["PROC", "PROCEDURE"]) {
                    program.paragraphs.push(at);
                }
                at += 2;
            } else if self.is_word(at, "IF") {
                let then = (at..statement.end).find(|at| self.is_word(*at, "THEN"));
                let Some(then) = then else { return };
                at = then + 1;
            } else if self.is_one_of(at, &["ELSE", "THEN", "OTHERWISE", "OTHER"]) {
                at += 1;
            } else if self.is_word(at, "WHEN") && self.is_sign(at + 1, "(") {
                at = self.closes(at + 1).map_or(statement.end, |close| close + 1);
            } else {
                break;
            }
        }
        if at >= statement.end {
            return;
        }
        if self.is_one_of(at, &["DCL", "DECLARE"]) {
            at += 1;
            while at < statement.end {
                let end = self.end_of_part(at, statement.end, ",");
                self.declaration_of_pli(at..end, program, names);
                at = end + 1;
            }
        } else if self.is_word(at, "CALL") {
            if self.kind(at + 1) == Some(Kind::Word) && at + 1 < statement.end {
                calls.push(Call {
                    at,
                    name: self.capitals(at + 1),
                    arguments: self.arguments_between(at + 2, ",", false),
                    in_item: false,
                });
            }
        } else {
            self.assignment_of_pli(at, statement.end, program);
        }
    }

    /// `1 RULES, 2 MODE CHAR(8) INIT('CBC')`, `(A, B) CHAR(8)`, `CIPHER ENTRY
    /// EXTERNAL('CSNBENC')`: one part of a declaration.
    fn declaration_of_pli(
        &self,
        part: Range<usize>,
        program: &mut Program,
        names: &mut HashMap<String, String>,
    ) {
        let mut at = part.start;
        let level = self
            .word(at)
            .and_then(|word| word.parse::<u8>().ok())
            .filter(|level| (1..ALONE).contains(level));
        if level.is_some() {
            at += 1;
        }
        let declared: Vec<String> = if self.is_sign(at, "(") {
            let close = self.closes(at).unwrap_or(at).min(part.end);
            (at + 1..close)
                .filter(|at| self.kind(*at) == Some(Kind::Word))
                .filter(|at| !self.text(*at).starts_with(|c: char| c.is_ascii_digit()))
                .map(|at| self.capitals(at))
                .collect()
        } else {
            vec![self.capitals(at)]
        };
        let value = self.keyword(part.clone(), &["INIT", "INITIAL", "VALUE"]);
        let texts = value.clone().and_then(|inside| self.only_texts(inside));
        let external = self
            .keyword(part, &["EXTERNAL", "EXT"])
            .and_then(|inside| self.plain_text(inside.start));
        for name in declared.into_iter().filter(|name| !name.is_empty()) {
            if let Some(external) = external {
                names.insert(name.clone(), external.trim().to_string());
            }
            match (&texts, &value) {
                (None, Some(inside)) => program.add_item(Item {
                    level: level.unwrap_or(ALONE),
                    name,
                    value: None,
                    other: Some(inside.start),
                }),
                (texts, _) => Self::add_values(
                    program,
                    level.unwrap_or(ALONE),
                    name,
                    texts.as_deref().unwrap_or_default(),
                ),
            }
        }
    }

    /// `RULES = 'SHA-1';`, `RULE(2) = 'ONLY';`, `SUBSTR(RULES, 1, 8) = ...`,
    /// `A, B = ...`.
    fn assignment_of_pli(&self, begin: usize, end: usize, program: &mut Program) {
        let mut at = begin;
        let mut targets: Vec<(String, Option<usize>)> = Vec::new();
        while at < end && targets.len() < MOST_PREFIXES {
            let mut part = None;
            let name;
            if self.is_word(at, "SUBSTR") && self.is_sign(at + 1, "(") {
                name = self.capitals(at + 2);
                part = Some(at + 4);
                at = self.closes(at + 1).map_or(end, |close| close + 1);
            } else {
                if self.kind(at) != Some(Kind::Word) {
                    return;
                }
                while self.is_sign(at + 1, ".") && self.kind(at + 2) == Some(Kind::Word) {
                    at += 2;
                }
                name = self.capitals(at);
                at += 1;
                if self.is_sign(at, "(") {
                    part = Some(at + 1);
                    at = self.closes(at).map_or(end, |close| close + 1);
                }
            }
            targets.push((name, part));
            if self.is_sign(at, ",") {
                at += 1;
                continue;
            }
            let changes = (at..end.min(at + 3)).find(|at| self.is_sign(*at, "="));
            let Some(sign) = changes else { return };
            let open = sign != at;
            if open && !(at..sign).all(|at| "|!+-*/&".contains(self.text(at))) {
                return;
            }
            for (name, part) in targets {
                program.add_move(name, self.moved_here(begin, sign, end, part, open));
            }
            return;
        }
    }

    // ---- REXX

    /// The calls of a REXX program: `ADDRESS LINKPGM "CSNBENC rc rs ..."`.
    /// Behind the name of the service stand the names of its variables.
    pub(super) fn calls_of_rexx(&mut self) {
        self.match_brackets();
        let mut program = self.program();
        let mut commands = Vec::new();
        let mut begin = 0;
        for end in 0..=self.tokens.len() {
            if end == self.tokens.len() || self.kind(end) == Some(Kind::LineEnd) {
                self.clause_of_rexx(begin..end, &mut program, &mut commands);
                begin = end + 1;
            }
        }
        for command in commands {
            if self.stopped {
                break;
            }
            self.command_of_rexx(&program, command);
        }
    }

    fn clause_of_rexx(
        &self,
        clause: Range<usize>,
        program: &mut Program,
        commands: &mut Vec<Range<usize>>,
    ) {
        let mut at = clause.start;
        for _ in 0..MOST_PREFIXES {
            if self.kind(at) == Some(Kind::Word) && self.is_sign(at + 1, ":") {
                program.paragraphs.push(at);
                at += 2;
            } else if self.is_one_of(at, &["IF", "WHEN"]) {
                let then = (at..clause.end).find(|at| self.is_word(*at, "THEN"));
                let Some(then) = then else { return };
                at = then + 1;
            } else if self.is_one_of(at, &["ELSE", "THEN", "OTHERWISE"]) {
                at += 1;
            } else {
                break;
            }
        }
        if at >= clause.end {
            return;
        }
        if self.kind(at) == Some(Kind::Text) {
            commands.push(at..clause.end);
        } else if self.is_word(at, "ADDRESS") {
            let links = [
                "LINKPGM", "LINK", "LINKMVS", "ATTACH", "ATTCHPGM", "ATTCHMVS",
            ];
            let to = self.text(at + 1).trim();
            if links.iter().any(|link| link.eq_ignore_ascii_case(to)) && at + 2 < clause.end {
                commands.push(at + 2..clause.end);
            }
        } else if self.is_one_of(at, &["PARSE", "ARG", "PULL", "USE"]) {
            // What comes from outside is not known.
            for word in at + 1..clause.end {
                if self.kind(word) == Some(Kind::Word) {
                    let one = Move {
                        at,
                        source: clause.end,
                        end: clause.end + 1,
                        part: None,
                    };
                    program.add_move(self.capitals(word), one);
                }
            }
        } else if self.kind(at) == Some(Kind::Word)
            && self.is_sign(at + 1, "=")
            && !self.is_sign(at + 2, "=")
        {
            let one = self.moved_here(at, at + 1, clause.end, None, false);
            program.add_move(self.capitals(at), one);
        }
    }

    fn command_of_rexx(&mut self, program: &Program, command: Range<usize>) {
        // The words of the command; one that a variable gives is not known.
        let mut words: Vec<Option<String>> = Vec::new();
        for at in command.clone() {
            match self.kind(at) {
                Some(Kind::Text) => words.extend(
                    self.text(at)
                        .split_ascii_whitespace()
                        .take(MOST_ARGUMENTS)
                        .map(|word| Some(word.to_ascii_uppercase())),
                ),
                Some(Kind::Word) if words.is_empty() => {
                    let rules = self.words_of(program, self.text(at), at, 0);
                    match (rules.words.as_slice(), rules.complete) {
                        ([one], true) => words.push(Some(one.clone())),
                        _ => return,
                    }
                }
                Some(Kind::Word) => {
                    // What it holds may be several words.
                    words.push(None);
                    break;
                }
                Some(Kind::Sign) if self.is_sign(at, "|") => {}
                _ => break,
            }
            if words.len() > MOST_ARGUMENTS {
                break;
            }
        }
        let Some(Some(name)) = words.first().cloned() else {
            return;
        };
        let Some(service) = services::service_named(&name) else {
            return;
        };
        let mut rules = Rules::default();
        if let Some(Some(item)) = words.get(service.rules_at + 1) {
            rules = self.words_of(program, item, command.start, 0);
        }
        if service.takes_type() {
            if let Some(Some(item)) = words.get(service.rules_at + 2) {
                let kind = self.words_of(program, item, command.start, 0);
                rules.words.extend(kind.words);
            }
        }
        self.settle_service(command.start, service, &rules, name);
    }

    // ---- the assembler of the mainframe

    /// The calls of an assembler program: `CALL NAME,(a,b)`, `LINK EP=NAME`,
    /// and the address of a service (`=V(NAME)`).
    pub(super) fn calls_of_assembler(&mut self) {
        self.match_brackets();
        let mut program = self.program();
        let mut calls = Vec::new();
        let mut data = Data::default();
        let mut begin = 0;
        for end in 0..=self.tokens.len() {
            if end < self.tokens.len() && self.kind(end) != Some(Kind::LineEnd) {
                continue;
            }
            self.statement_of_assembler(begin..end, &mut program, &mut data, &mut calls);
            begin = end + 1;
        }
        self.read_calls(&program, calls);
    }

    fn statement_of_assembler(
        &self,
        statement: Range<usize>,
        program: &mut Program,
        data: &mut Data,
        calls: &mut Vec<Call>,
    ) {
        let begin = statement.start;
        if statement.is_empty() {
            return;
        }
        let named = self.column_of(begin) == 0;
        // The operation: the first token behind a blank.
        let operation = if named {
            (begin + 1..statement.end).find(|at| !self.follows_closely(*at))
        } else {
            Some(begin)
        };
        let Some(operation) = operation else { return };
        let operands = operation + 1..statement.end;
        let name = if named {
            self.capitals(begin)
        } else {
            String::new()
        };
        let does = self.capitals(operation);
        if matches!(does.as_str(), "DC" | "DS") && !self.is_a_place(operands.clone()) {
            self.data_of_assembler(name, does == "DC", operands.clone(), program, data);
        } else {
            *data = Data::default();
            if named && does != "EQU" {
                program.paragraphs.push(begin);
            }
        }
        match does.as_str() {
            "MVC" => self.copied_by_assembler(begin, operands, program),
            "CALL" => {
                let at = operands.start;
                if self.kind(at) == Some(Kind::Word) && at < statement.end {
                    calls.push(Call {
                        at: operation,
                        name: self.capitals(at),
                        arguments: self.arguments_between(at + 2, ",", false),
                        in_item: false,
                    });
                }
            }
            "LINK" | "LINKX" | "ATTACH" | "ATTACHX" | "XCTL" | "XCTLX" | "LOAD" | "SYNCHX" => {
                let behind = |word: &str| {
                    operands
                        .clone()
                        .find(|at| self.is_word(*at, word) && self.is_sign(at + 1, "="))
                        .map(|at| at + 2)
                };
                let entry = behind("EP");
                if let Some(at) = entry.or_else(|| behind("EPLOC")) {
                    calls.push(Call {
                        at: operation,
                        name: self.capitals(at),
                        in_item: entry.is_none(),
                        arguments: behind("PARAM")
                            .map_or_else(Vec::new, |open| self.arguments_between(open, ",", false)),
                    });
                }
            }
            _ => {
                // `L 15,=V(CSNBENC)`, `DC V(CSNBENC)`: the address of one.
                let address = operands.clone().find(|at| {
                    self.is_one_of(*at, &["V", "A"])
                        && self.is_sign(at + 1, "(")
                        && self.is_sign(at + 3, ")")
                        && services::service_named(&self.capitals(at + 2)).is_some()
                });
                if let Some(at) = address {
                    calls.push(Call {
                        at: operation,
                        name: self.capitals(at + 2),
                        arguments: Vec::new(),
                        in_item: false,
                    });
                }
            }
        }
    }

    /// `DS 0H`, `DS 0F`: no data, but a place in the program.
    fn is_a_place(&self, operands: Range<usize>) -> bool {
        self.word(operands.start).is_some_and(|word| {
            word.starts_with('0') && !word.to_ascii_uppercase().contains(['C', 'X'])
        })
    }

    /// `RULES DC CL8'AES',CL8'CBC'`: the texts of an item, also of those
    /// without a name on the lines behind it.
    fn data_of_assembler(
        &self,
        name: String,
        values: bool,
        operands: Range<usize>,
        program: &mut Program,
        data: &mut Data,
    ) {
        let mut texts = Vec::new();
        let mut size = 0usize;
        let mut group = None;
        let mut at = operands.start;
        while at < operands.end {
            let end = self.end_of_part(at, operands.end, ",");
            let word = self.capitals(at);
            let digits = word.chars().take_while(char::is_ascii_digit).count();
            let count = word
                .get(..digits)
                .filter(|count| !count.is_empty())
                .map_or(1, |count| count.parse::<usize>().unwrap_or(1));
            let kind = word.get(digits..).unwrap_or_default();
            let length = kind
                .get(1..)
                .and_then(|rest| rest.strip_prefix('L'))
                .and_then(|length| length.parse::<usize>().ok());
            let text = Some(at + 1).filter(|at| self.kind(*at) == Some(Kind::Text) && *at < end);
            let one = match (length, kind.chars().next()) {
                (Some(length), _) => length,
                (None, Some('C')) => text.map_or(1, |at| self.text(at).len()),
                (None, Some('H' | 'Y')) => 2,
                (None, Some('F' | 'A' | 'V' | 'E')) => 4,
                (None, Some('D')) => 8,
                _ => 1,
            };
            if count == 0 && length.is_some() {
                group = length;
            }
            size = size.saturating_add(one.saturating_mul(count));
            texts.extend(text.filter(|_| values && count > 0));
            at = end + 1;
        }
        if let Some(length) = group {
            // `RULES DS 0CL16`: the items behind it are its parts.
            program.add_item(Item {
                level: WHOLE,
                name,
                ..Item::default()
            });
            data.left = length;
            data.last = None;
            return;
        }
        let level = if data.left > 0 { PART } else { WHOLE };
        data.left = data.left.saturating_sub(size);
        if name.is_empty() {
            let Some(last) = data.last.filter(|_| level == WHOLE) else {
                Self::add_values(program, level, name, &texts);
                return;
            };
            // It goes on with the item in front.
            let first = program
                .items
                .get_mut(last)
                .and_then(|item| item.value.take());
            for value in first.into_iter().chain(texts) {
                program.add_item(Item {
                    level: PART,
                    value: Some(value),
                    ..Item::default()
                });
            }
            return;
        }
        data.last = Some(program.items.len());
        Self::add_values(program, level, name, &texts);
    }

    /// `MVC RULES+8(8),=CL8'ONLY'`
    fn copied_by_assembler(&self, begin: usize, operands: Range<usize>, program: &mut Program) {
        let target = operands.start;
        let name = self.capitals(target);
        if name.is_empty() || name.starts_with(|c: char| c.is_ascii_digit()) {
            return;
        }
        let part = self.is_sign(target + 1, "+").then_some(target + 2);
        let from = self.end_of_part(target, operands.end, ",") + 1;
        // A text in the statement (`=CL8'X'`), or the name of an item.
        let source = if self.is_sign(from, "=") {
            from + 2
        } else {
            from
        };
        let known = source + 1 == operands.end
            && matches!(self.kind(source), Some(Kind::Text | Kind::Word));
        program.add_move(
            name,
            Move {
                at: begin,
                source: if known { source } else { from - 1 },
                end: if known { source + 1 } else { from },
                part,
            },
        );
    }
}

/// Where the data of an assembler program are.
#[derive(Default)]
struct Data {
    /// The bytes that are left of a group (`DS 0CL16`)
    left: usize,
    /// The last item with a name
    last: Option<usize>,
}
