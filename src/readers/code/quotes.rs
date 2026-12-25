//! Quotes and comments that only some languages have, and code that is
//! switched off.
//!
//! A text that is taken for code gives calls that are none. A quote that is
//! not understood takes the code behind it for a text, and hides the calls in
//! it. Both happen without a word, so each language is read by its own rules.
//!
//! Sources, the manual of each language:
//!
//! - C: GNU, "The C Preprocessor", 4.3 "Deleted Code": "`#if 0` can be counted
//!   on to fail", and conditionals inside it must be whole ones
//! - C#: Microsoft, "C# language specification", "Lexical structure": raw
//!   texts between three or more quotes, and conditional compilation
//! - Visual Basic: Microsoft, "`#If...Then...#Else` Directives", "Interpolated
//!   Strings", and [MS-VBAL], 3.3.1, on comments that go on
//! - JavaScript: ECMA-262, 12.9.5 "Regular Expression Literals" and B.1.1
//!   "HTML-like Comments"
//! - PowerShell: "Windows PowerShell Language Specification", 2.2.3 "Comments"
//! - Razor: Microsoft, "Razor syntax reference", "Comments"
//! - Swift: "The Swift Programming Language", "Lexical Structure"
//! - Kotlin: "Kotlin language specification", "Syntax and grammar"
//! - Scala: "Scala Language Specification", 2.13 and 3.4, "Lexical Syntax"
//! - Groovy: "Syntax", 4.6 "Slashy string" and 4.7 "Dollar slashy string"
//! - Ruby: "Literals", "Percent Literals" and "Character Literal"
//! - Perl: `perlop`, "Quote-Like Operators", `perlform` and `perlmod`
//! - PHP: "Execution Operators"
//! - Oracle: "SQL Language Reference", "Literals", "alternative quoting"
//! - PostgreSQL: "Lexical Structure", 4.1.2.2 (`E'...'`), 4.1.2.4
//!   "Dollar-Quoted String Constants" and 4.1.5 "Comments", and "COPY"
//! - MySQL: "Comments"
//! - Microsoft: "Transact-SQL reference", "Slash Star (Block Comment)" and
//!   "Database identifiers"
//! - shells: the manual page of bash, "QUOTING"
//! - Free Pascal: "Reference guide", 1.2 "Comments"

use super::split::{closing, Escape, Kind, Splitter, Token, Waiting};
use super::{Code, Language};

/// The language of a file, where several are read under one name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum Dialect {
    /// Not known: what all of them have in common
    #[default]
    Any,
    Java,
    Kotlin,
    Scala,
    Groovy,
    /// Visual Basic up to 6, and VBA
    OldBasic,
}

impl Dialect {
    /// By the ending of the name, or by the first line of a script.
    pub(super) fn of(path: &str, data: &[u8]) -> Self {
        let name = path.rsplit(['/', '!']).next().unwrap_or(path);
        let ending = name.rsplit_once('.').map(|(_, ending)| ending);
        match ending.map(str::to_ascii_lowercase).as_deref() {
            Some("java" | "jsp" | "jspf" | "jspx" | "tag" | "tagf" | "tagx") => Self::Java,
            Some("kt" | "kts") => Self::Kotlin,
            Some("scala" | "sc") => Self::Scala,
            Some("groovy" | "gvy" | "gradle" | "gsp") => Self::Groovy,
            Some("bas" | "cls" | "frm" | "ctl" | "vba") => Self::OldBasic,
            _ => {
                let first = data.split(|c| *c == b'\n').next().unwrap_or_default();
                let first = first.get(..first.len().min(200)).unwrap_or_default();
                let has = |word: &[u8]| crate::parse::pem::find(first, word).is_some();
                if !first.starts_with(b"#!") {
                    Self::Any
                } else if has(b"groovy") {
                    Self::Groovy
                } else if has(b"scala") {
                    Self::Scala
                } else {
                    Self::Any
                }
            }
        }
    }
}

/// A group of `#if`, `#elif`, `#else` that is open where the reading stands.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Group {
    /// Every part up to here was switched off for certain
    NoneYet,
    /// Which part counts is not known
    Open,
    /// One part counts for certain: none behind it does
    Taken,
}

/// What a condition comes to.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Truth {
    Yes,
    No,
    Open,
}

/// What stands in a line of the preprocessor.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Directive {
    If,
    ElseIf,
    Else,
    End,
    Other,
}

/// What this module keeps while a file is split.
#[derive(Default)]
pub(super) struct Quotes {
    dialect: Dialect,
    groups: Vec<Group>,
    /// No value is put into the text that is being read: `${` is only text
    pub(super) as_written: bool,
    /// Comments hold comments of their own (Free Pascal)
    nests: bool,
    /// Names stand between backticks: a dialect of MySQL
    backticks: bool,
}

impl Quotes {
    pub(super) fn new(language: Language, dialect: Dialect, data: &[u8]) -> Self {
        let has = |word: &[u8]| {
            data.windows(word.len())
                .any(|part| part.eq_ignore_ascii_case(word))
        };
        Self {
            dialect,
            nests: language == Language::Pascal
                && (has(b"{$mode objfpc") || has(b"{$mode fpc") || has(b"nestedcomments")),
            backticks: language == Language::Sql && data.contains(&b'`'),
            ..Self::default()
        }
    }

    /// For code inside a text of the same file.
    pub(super) fn inside(&self) -> Self {
        Self {
            dialect: self.dialect,
            nests: self.nests,
            backticks: self.backticks,
            ..Self::default()
        }
    }
}

/// The words of Perl that a text can follow without a blank. Behind any other
/// name a quote parts the name of a package from that of a function (`isn't`).
const WORDS_OF_PERL: &[&[u8]] = &[
    b"and", b"chdir", b"cmp", b"defined", b"die", b"do", b"else", b"eq", b"eval", b"exec",
    b"exists", b"ge", b"gt", b"if", b"index", b"join", b"lc", b"le", b"length", b"lt", b"mkdir",
    b"ne", b"no", b"not", b"open", b"opendir", b"or", b"pack", b"print", b"printf", b"push",
    b"ref", b"require", b"return", b"reverse", b"rmdir", b"say", b"sort", b"split", b"sprintf",
    b"system", b"uc", b"unless", b"unlink", b"unpack", b"unshift", b"until", b"use", b"warn",
    b"while", b"x", b"xor",
];

/// The words of PowerShell that a comment can follow without a blank.
const KEYWORDS_OF_POWERSHELL: &[&[u8]] = &[
    b"begin",
    b"break",
    b"catch",
    b"clean",
    b"continue",
    b"default",
    b"do",
    b"dynamicparam",
    b"else",
    b"end",
    b"exit",
    b"finally",
    b"in",
    b"process",
    b"return",
    b"throw",
    b"trap",
    b"try",
];

/// The most tokens of the condition behind an `if` that are gone back over.
const MOST_OF_CONDITION: usize = 400;

/// The most bytes of the name behind `<<`, of a tag of PostgreSQL and of a
/// name in brackets of Transact-SQL.
const MOST_NAME: usize = 130;

/// The most tokens of a `COPY` in front of its rows.
const MOST_OF_COPY: usize = 400;

/// The length in bytes of the letter that starts with this byte.
fn width(first: u8) -> usize {
    match first {
        0xc0..=0xdf => 2,
        0xe0..=0xef => 3,
        0xf0..=0xf7 => 4,
        _ => 1,
    }
}

fn is_name(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c >= 0x80
}

/// What a condition comes to. Only what the line itself settles counts: a
/// name can be given a value on the command line.
fn truth(language: Language, condition: &str) -> Truth {
    let condition = condition.trim();
    let whole = condition
        .strip_prefix('(')
        .and_then(|rest| rest.strip_suffix(')'))
        .unwrap_or(condition);
    let of_one = |term: &str| {
        let term = term.trim();
        let (term, turned) = match term.strip_prefix('!') {
            Some(rest) => (rest.trim(), true),
            None => (term, false),
        };
        let of_basic = language == Language::Basic;
        let is = |word: &str| term == word || (of_basic && term.eq_ignore_ascii_case(word));
        let digits = if language == Language::C {
            term.trim_end_matches(['u', 'U', 'l', 'L'])
        } else {
            term
        };
        let holds = if is("false") || digits == "0" {
            Truth::No
        // Before C23 `true` is a name like any other, and has no value.
        } else if digits == "1" || (is("true") && language != Language::C) {
            Truth::Yes
        } else {
            Truth::Open
        };
        match (holds, turned) {
            (Truth::Yes, true) => Truth::No,
            (Truth::No, true) => Truth::Yes,
            _ => holds,
        }
    };
    let mut all_no = true;
    for any in whole.split("||") {
        let mut part = Truth::Yes;
        for all in any.split("&&") {
            match of_one(all) {
                Truth::No => {
                    part = Truth::No;
                    break;
                }
                Truth::Open => part = Truth::Open,
                Truth::Yes => {}
            }
        }
        match part {
            Truth::Yes => return Truth::Yes,
            Truth::Open => all_no = false,
            Truth::No => {}
        }
    }
    if all_no {
        Truth::No
    } else {
        Truth::Open
    }
}

impl Splitter<'_> {
    fn dialect(&self) -> Dialect {
        self.quotes.dialect
    }

    fn previous(&self) -> Option<u8> {
        self.at
            .checked_sub(1)
            .and_then(|at| self.data.get(at))
            .copied()
    }

    fn slice(&self, from: usize, to: usize) -> &[u8] {
        self.data.get(from..to).unwrap_or_default()
    }

    /// The last token, where it is a word that ends right here.
    fn word_in_front(&self) -> Option<&[u8]> {
        self.before()
            .filter(|last| last.kind == Kind::Word && last.end() == self.at)
            .map(|last| self.text_of(last))
    }

    /// Whether the sign here opens an argument of a method that is called
    /// without brackets: `puts %q{...}`, `match /.../`. A blank stands in
    /// front of it and none behind.
    fn opens_an_argument(&self) -> bool {
        self.before().is_some_and(|last| last.kind == Kind::Word)
            && matches!(self.previous(), Some(b' ' | b'\t'))
            && !self.peek(1).is_ascii_whitespace()
            && self.peek(1) != b'='
    }

    // ---- comments

    /// Leave out what only some languages or dialects have as a comment, and
    /// code that is switched off. Returns false where none begins.
    pub(super) fn odd_comment(&mut self) -> bool {
        use Language as L;
        let c = self.peek(0);
        match self.language() {
            L::C | L::CSharp | L::Swift | L::Basic if c == b'#' => self.switched_off(),
            // `@* ... *@` in a page of Razor. No other code has the two signs.
            L::CSharp if self.starts(b"@*") => {
                let end = self.behind(self.at + 2, b"*@");
                self.go_to(end);
                true
            }
            // `<!--` and, at the start of a line, `-->`: by ECMAScript, B.1.1,
            // a comment to the end of the line in a script.
            L::JavaScript
                if self.starts(b"<!--") || (self.starts(b"-->") && self.first_on_line()) =>
            {
                self.skip_line();
                true
            }
            L::Java
                if matches!(self.dialect(), Dialect::Kotlin | Dialect::Scala)
                    && self.starts(b"/*") =>
            {
                self.nested_comment(b"/*", b"*/");
                true
            }
            L::Pascal if self.quotes.nests && self.starts(b"(*") => {
                self.nested_comment(b"(*", b"*)");
                true
            }
            L::Pascal if self.quotes.nests && c == b'{' => {
                self.nested_comment(b"{", b"}");
                true
            }
            L::Sql if self.starts(b"/*!") || self.starts(b"/*M!") => self.code_of_mysql(),
            L::Sql if self.starts(b"/*") => {
                self.nested_comment(b"/*", b"*/");
                true
            }
            // `#` with a blank behind it is no name of a table (`#rows`).
            L::Sql if c == b'#' && matches!(self.peek(1), b' ' | b'\t') => {
                let line = self.slice(self.at, self.end_of_line());
                let quotes = line.iter().filter(|c| **c == b'\'').count();
                let is_comment = self.quotes.backticks || quotes % 2 == 1;
                if is_comment {
                    self.skip_line();
                }
                is_comment
            }
            L::Perl if c == b'f' && self.starts(b"format ") && self.starts_line() => {
                self.form_of_perl()
            }
            _ => false,
        }
    }

    /// Leave out a comment of Visual Basic. In Visual Basic 6 and in VBA it
    /// goes on in the next line behind a blank and a low line ([MS-VBAL],
    /// 3.3.1 "Separator and Special Tokens"), in Visual Basic .NET it does not.
    pub(super) fn comment_of_basic(&mut self) {
        loop {
            let end = self.end_of_line();
            let line = self.slice(self.at, end);
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            let goes_on = self.dialect() == Dialect::OldBasic
                && (line.ends_with(b" _") || line.ends_with(b"\t_"));
            self.skip_line();
            if !goes_on || self.at >= self.data.len() {
                return;
            }
            self.go_to(end + 1);
        }
    }

    /// Whether the sign `#` here stands within a word of PowerShell, where it
    /// begins no comment (`echo a#b`): language specification, 2.2.3.
    pub(super) fn is_within_a_word_of_powershell(&self) -> bool {
        // The whole word: `C:\a.b#c`. In `$a.Length#c` a value ends.
        let mut start = self.at;
        let mut first: &[u8] = b"";
        for token in self.out.iter().rev().take(MOST_NAME) {
            let text = self.text_of(token);
            let is_part = token.kind == Kind::Word
                || token.kind == Kind::Number
                || token.kind == Kind::Sign
                    && matches!(text, b"." | b"\\" | b"/" | b":" | b"-" | b"#" | b"~" | b"%");
            if token.end() != start || !is_part {
                break;
            }
            start = token.start();
            first = text;
        }
        first.first().is_some_and(u8::is_ascii_alphabetic)
            && !KEYWORDS_OF_POWERSHELL
                .iter()
                .any(|keyword| first.eq_ignore_ascii_case(keyword))
    }

    /// Whether the bracket in front of here closes the condition of an `if`
    /// or of a loop: a statement follows, which can begin with a pattern.
    pub(super) fn closes_a_condition(&self) -> bool {
        let mut depth = 0u32;
        let mut behind = self.out.iter().rev().take(MOST_OF_CONDITION);
        while let Some(token) = behind.next() {
            if token.kind != Kind::Sign {
                continue;
            }
            match self.text_of(token) {
                b")" => depth += 1,
                b"(" => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        let is_keyword = behind.next().is_some_and(|word| {
                            word.kind == Kind::Word
                                && matches!(
                                    self.text_of(word),
                                    b"if" | b"while" | b"for" | b"with" | b"await"
                                )
                        });
                        // `list.with(0, a) / 2`
                        let is_name = behind.next().is_some_and(|sign| {
                            sign.kind == Kind::Sign && self.text_of(sign) == b"."
                        });
                        return is_keyword && !is_name;
                    }
                }
                _ => {}
            }
        }
        false
    }

    /// Whether the two signs in front of here are the `++` or `--` behind a
    /// name: what follows is an operator (`a++ / 2`).
    pub(super) fn counts_up(&self) -> bool {
        let mut behind = self.out.iter().rev();
        let (Some(second), Some(first), Some(name)) = (behind.next(), behind.next(), behind.next())
        else {
            return false;
        };
        first.kind == Kind::Sign
            && first.end() == second.start()
            && self.text_of(first) == self.text_of(second)
            && first.line == name.line
            && (name.kind == Kind::Word || matches!(self.text_of(name), b")" | b"]"))
    }

    /// Leave out a comment that can hold comments. In the dialects of SQL
    /// that do not know this, the first end counts: there the count of the
    /// ends does not come out even.
    fn nested_comment(&mut self, open: &[u8], close: &[u8]) {
        let from = self.at + open.len();
        let first = self.behind(from, close);
        let has_another = crate::parse::pem::find(self.slice(from, first), open).is_some();
        if !has_another || !self.may_search() {
            self.go_to(first);
            return;
        }
        let mut at = from;
        let mut depth = 1u32;
        while depth > 0 {
            let Some(rest) = self.data.get(at..).filter(|rest| !rest.is_empty()) else {
                self.in_vain = self.in_vain.saturating_add(at - from);
                self.go_to(first);
                return;
            };
            if rest.starts_with(close) {
                depth -= 1;
                at += close.len();
            } else if rest.starts_with(open) {
                depth = depth.saturating_add(1);
                at += open.len();
            } else {
                at += 1;
            }
        }
        self.go_to(at);
    }

    /// `/*!50003 CREATE TRIGGER ... */`: MySQL runs what stands in it.
    fn code_of_mysql(&mut self) -> bool {
        let sign = if self.starts(b"/*M!") { 4 } else { 3 };
        let digits = self
            .slice(self.at + sign, self.at + sign + 7)
            .iter()
            .take_while(|c| c.is_ascii_digit())
            .count();
        // Without a version (`/*! STRAIGHT_JOIN */`) every version runs it.
        self.at += sign + if digits < 5 { 0 } else { digits };
        true
    }

    /// `format STDOUT =` of Perl: a picture of the output, up to a line with
    /// one dot.
    fn form_of_perl(&mut self) -> bool {
        let line = self.slice(self.at, self.end_of_line()).trim_ascii_end();
        if !line.ends_with(b"=") || line.contains(&b'(') || !self.may_search() {
            return false;
        }
        let rest = self.data.get(self.at..).unwrap_or_default();
        let end = [b"\n.\n".as_slice(), b"\n.\r\n"]
            .iter()
            .filter_map(|end| crate::parse::pem::find(rest, end))
            .min();
        match end {
            Some(end) => {
                let behind = self.at + end + 2;
                self.go_to(behind);
                true
            }
            None => {
                self.in_vain = self.in_vain.saturating_add(rest.len());
                false
            }
        }
    }

    // ---- code that is switched off

    /// The word of the preprocessor behind the `#` at a place, and where the
    /// rest of the line starts.
    fn directive_at(&self, at: usize) -> (Directive, usize) {
        let blanks = |from: usize| {
            self.data
                .get(from..)
                .unwrap_or_default()
                .iter()
                .take_while(|c| matches!(c, b' ' | b'\t'))
                .count()
        };
        let letters = |from: usize| {
            self.data
                .get(from..)
                .unwrap_or_default()
                .iter()
                .take(16)
                .take_while(|c| c.is_ascii_alphabetic())
                .count()
        };
        let from = at + 1 + blanks(at + 1);
        let end = from + letters(from);
        let mut word = self.slice(from, end).to_vec();
        if self.language() == Language::Basic {
            word.make_ascii_lowercase();
            if word == b"end" {
                let second = end + blanks(end);
                let of_second = self.slice(second, second + letters(second));
                let ends = of_second.eq_ignore_ascii_case(b"if");
                return (
                    if ends {
                        Directive::End
                    } else {
                        Directive::Other
                    },
                    end,
                );
            }
        }
        let directive = match word.as_slice() {
            b"if" | b"ifdef" | b"ifndef" => Directive::If,
            b"elif" | b"elifdef" | b"elifndef" | b"elseif" => Directive::ElseIf,
            b"else" => Directive::Else,
            b"endif" => Directive::End,
            _ => Directive::Other,
        };
        // `#ifdef 0` names something, it is no condition.
        (directive, end)
    }

    /// The condition of the line at a place, without comments.
    fn condition(&self, from: usize) -> String {
        let named = self.slice(from.saturating_sub(3), from);
        if named == b"def" {
            return String::new();
        }
        let rest = self.data.get(from..).unwrap_or_default();
        let line = rest.split(|c| *c == b'\n').next().unwrap_or_default();
        let line = line.get(..line.len().min(400)).unwrap_or_default();
        let line = String::from_utf8_lossy(line);
        let line = line.trim();
        // What goes on in the next line is not settled by this one.
        if line.ends_with('\\') {
            return String::new();
        }
        let line = line.split("//").next().unwrap_or_default();
        let line = match line.split_once("/*") {
            Some((front, comment)) => match comment.split_once("*/") {
                Some((_, behind)) if !behind.trim().is_empty() => return String::new(),
                _ => front,
            },
            None => line,
        };
        let line = line.trim();
        if self.language() == Language::Basic {
            let line = line.split('\'').next().unwrap_or_default().trim();
            let cut = line.len().saturating_sub(4);
            return match (line.get(..cut), line.get(cut..)) {
                (Some(front), Some(then)) if then.eq_ignore_ascii_case("then") => {
                    front.trim().to_string()
                }
                _ => line.to_string(),
            };
        }
        line.to_string()
    }

    /// Follows the conditions of the preprocessor and leaves out a part that
    /// is switched off for certain. Whether one was left out.
    fn switched_off(&mut self) -> bool {
        if !self.first_on_line() {
            return false;
        }
        let (directive, rest) = self.directive_at(self.at);
        let of_line = || truth(self.language(), &self.condition(rest));
        let counts = match directive {
            Directive::Other => return false,
            Directive::End => {
                self.quotes.groups.pop();
                return false;
            }
            Directive::If => {
                let holds = of_line();
                self.quotes.groups.push(match holds {
                    Truth::Yes => Group::Taken,
                    Truth::No => Group::NoneYet,
                    Truth::Open => Group::Open,
                });
                holds
            }
            Directive::ElseIf => {
                let holds = of_line();
                match self.quotes.groups.last_mut() {
                    None => return false,
                    Some(Group::Taken) => Truth::No,
                    Some(group) => {
                        match holds {
                            Truth::Yes => *group = Group::Taken,
                            Truth::Open => *group = Group::Open,
                            Truth::No => {}
                        }
                        holds
                    }
                }
            }
            Directive::Else => match self.quotes.groups.last() {
                Some(Group::Taken) => Truth::No,
                _ => return false,
            },
        };
        if counts != Truth::No || !self.may_search() {
            return false;
        }
        match self.end_of_part() {
            Some(end) => {
                // In C a line ends nothing.
                if self.language() != Language::C {
                    self.push(Kind::LineEnd, self.at, self.at, self.line, true);
                }
                self.go_to(end);
                true
            }
            // A part of a file: nothing is left out.
            None => {
                let left = self.data.len().saturating_sub(self.at);
                self.in_vain = self.in_vain.saturating_add(left);
                false
            }
        }
    }

    /// The start of the line with the `#elif`, `#else` or `#endif` that ends
    /// the part behind the line here.
    fn end_of_part(&self) -> Option<usize> {
        let mut at = self.end_of_skipped_line(self.at);
        let mut depth = 0u32;
        while at < self.data.len() {
            let start = at + 1;
            let blanks = self
                .data
                .get(start..)
                .unwrap_or_default()
                .iter()
                .take_while(|c| matches!(c, b' ' | b'\t' | b'\r'))
                .count();
            let first = start + blanks;
            if self.data.get(first) == Some(&b'#') {
                match self.directive_at(first).0 {
                    Directive::If => depth = depth.saturating_add(1),
                    Directive::ElseIf | Directive::Else | Directive::End if depth == 0 => {
                        return Some(start);
                    }
                    Directive::End => depth -= 1,
                    _ => {}
                }
            }
            at = self.end_of_skipped_line(first);
        }
        None
    }

    /// The end of a line of code that is switched off. In C and Swift it is
    /// still split into words: a comment in it can go over lines. In C# and
    /// Visual Basic only the lines count.
    fn end_of_skipped_line(&self, from: usize) -> usize {
        let of_c = matches!(self.language(), Language::C | Language::Swift);
        let mut at = from;
        let mut quote = None;
        while let Some(c) = self.data.get(at).copied() {
            match c {
                b'\n' => return at,
                _ if !of_c => {}
                b'\\' => {
                    at += 2;
                    continue;
                }
                b'"' | b'\'' => match quote {
                    Some(open) if open == c => quote = None,
                    Some(_) => {}
                    None => quote = Some(c),
                },
                b'/' if quote.is_none() && self.data.get(at + 1) == Some(&b'*') => {
                    at = self.behind(at + 2, b"*/");
                    continue;
                }
                b'/' if quote.is_none() && self.data.get(at + 1) == Some(&b'/') => {
                    return self.behind(at, b"\n").saturating_sub(1).max(at);
                }
                _ => {}
            }
            at += 1;
        }
        self.data.len()
    }

    // ---- texts

    /// Read a text that only some languages have in this form. Returns false
    /// where none begins.
    pub(super) fn odd_text(&mut self, c: u8) -> bool {
        use Language as L;
        match (self.language(), c) {
            (L::Java, b'"' | b'\'' | b'/' | b'$' | b'`') => self.text_of_java(c),
            (L::Sql, b'\'') => {
                let letters = self.letters_in_front();
                match letters.as_slice() {
                    b"q" | b"nq" => self.text_of_oracle(),
                    b"e" => {
                        // `E'it\'s'`: a backslash counts, and two quotes too.
                        let before = std::mem::replace(&mut self.backslashes, true);
                        self.quoted(1, b"'", Escape::Doubled, true, b"");
                        self.backslashes = before;
                        true
                    }
                    _ => false,
                }
            }
            (L::Sql, b'$') => self.text_of_postgres(),
            (L::Sql, b'[') => self.name_in_brackets(),
            (L::Sql, b';') => self.rows_of_copy(),
            (L::Ruby, b'/') if self.opens_an_argument() => self.pattern(),
            (L::Ruby, b'%') if self.value_expected() || self.opens_an_argument() => {
                self.percent_of_ruby()
            }
            // `old ?'a':'b'` is a choice, `[?', ?"]` are two letters.
            (L::Ruby, b'?')
                if matches!(self.peek(1), b'"' | b'\'')
                    && (!self.value_expected() || is_name(self.peek(2))) =>
            {
                self.push(Kind::Sign, self.at, self.at + 1, self.line, true);
                self.at += 1;
                true
            }
            (L::Ruby | L::Perl, b'<') if self.starts(b"<<") => self.announced_in_small_letters(),
            (L::Perl, b'\'') => {
                let of_package = is_name(self.peek(1))
                    && !self.peek(1).is_ascii_digit()
                    && self
                        .word_in_front()
                        .is_some_and(|word| !WORDS_OF_PERL.contains(&word));
                if of_package {
                    self.at += 1;
                }
                of_package
            }
            (L::Php, b'`') => {
                self.quoted(1, b"`", Escape::Backslash, true, b"$");
                true
            }
            // `'é'`: a letter of several bytes, and no lifetime.
            (L::Rust, b'\'') => {
                let letter = width(self.peek(1));
                let is_letter = letter > 1 && self.peek(1 + letter) == b'\'';
                if is_letter {
                    self.at += letter + 2;
                }
                is_letter
            }
            (L::Swift, b'/')
                if self.value_expected() && !matches!(self.peek(1), b' ' | b'\t' | b'\n') =>
            {
                self.pattern()
            }
            (L::Swift, b'#') if self.peek(1) == b'/' => {
                self.quoted(2, b"/#", Escape::Never, true, b"");
                true
            }
            _ => false,
        }
    }

    /// The texts of Java, Kotlin, Scala and Groovy.
    fn text_of_java(&mut self, c: u8) -> bool {
        let dialect = self.dialect();
        match c {
            // The name of a function can be any text: fun `it's locked`().
            b'`' if matches!(dialect, Dialect::Kotlin | Dialect::Scala) => {
                let start = self.at + 1;
                let line = self.slice(start, self.end_of_line());
                let Some(length) = line.iter().position(|c| *c == b'`') else {
                    return false;
                };
                self.push(Kind::Word, start, start + length, self.line, true);
                self.at = start + length + 1;
                return true;
            }
            b'/' if dialect == Dialect::Groovy && self.value_expected() => {
                self.quoted(1, b"/", Escape::Backslash, true, b"$");
                return true;
            }
            // `$/ ... /$` of Groovy. `$$` and `$/` in it are a dollar and a
            // slash, and `${...}` puts a value in.
            b'$' if matches!(dialect, Dialect::Groovy | Dialect::Any) && self.peek(1) == b'/' => {
                self.quoted(2, b"/$", Escape::Never, true, b"$");
                return true;
            }
            b'"' | b'\'' => {}
            _ => return false,
        }
        if dialect == Dialect::Scala && c == b'\'' {
            // `'a'` is a letter, `'abc` a symbol, `'{ ... }` quoted code.
            let letter = width(self.peek(1));
            if self.peek(1) != b'\\' {
                let is_letter = self.peek(1 + letter) == b'\'';
                self.at += if is_letter { letter + 2 } else { 1 };
                return true;
            }
        }
        // `sql"..."`: in Scala any name in front of a text puts values in.
        let named = self.word_in_front().is_some();
        let letters = self.letters_in_front();
        let puts_in = match dialect {
            Dialect::Any => c == b'"' || !letters.is_empty(),
            Dialect::Java | Dialect::OldBasic => false,
            Dialect::Kotlin | Dialect::Groovy => c == b'"',
            Dialect::Scala => named,
        };
        let marks: &[u8] = if puts_in { b"$" } else { b"" };
        let is_three = self.peek(1) == c && self.peek(2) == c;
        let three = [c, c, c];
        let before = std::mem::replace(
            &mut self.quotes.as_written,
            !puts_in && dialect != Dialect::Any,
        );
        if is_three && matches!(dialect, Dialect::Kotlin | Dialect::Scala) {
            // Nothing is escaped, and quotes at the end belong to the text.
            self.quoted(3, &three, Escape::Never, true, marks);
            while self.peek(0) == c && self.previous() == Some(c) {
                self.at += 1;
            }
        } else if is_three {
            self.quoted(3, &three, Escape::Backslash, true, marks);
        } else {
            self.quoted(1, &[c], Escape::Backslash, false, marks);
        }
        self.quotes.as_written = before;
        true
    }

    /// `%q{...}`, `%w[...]`, `%(...)` of Ruby. Behind a letter any sign can
    /// open the text.
    fn percent_of_ruby(&mut self) -> bool {
        let known = matches!(
            self.peek(1),
            b'w' | b'W' | b'q' | b'Q' | b'r' | b'i' | b'I' | b'x' | b's'
        );
        let opens = if known {
            self.peek(2).is_ascii_punctuation()
        } else {
            matches!(
                self.peek(1),
                b'(' | b'[' | b'{' | b'<' | b'|' | b'!' | b'/' | b'"' | b'\''
            )
        };
        if !opens {
            return false;
        }
        self.at += if known { 2 } else { 1 };
        self.bracketed(false);
        true
    }

    /// `<<eot`, `<<-sql`, `<<~sql`: a text that begins on the next line, with
    /// a name in small letters. It is one only where a line with that name
    /// ends it: `list <<item` looks the same.
    fn announced_in_small_letters(&mut self) -> bool {
        let indented = matches!(self.peek(2), b'~' | b'-');
        let start = self.at + 2 + usize::from(indented);
        let name: Vec<u8> = self
            .data
            .get(start..)
            .unwrap_or_default()
            .iter()
            .take(MOST_NAME)
            .take_while(|c| c.is_ascii_alphanumeric() || **c == b'_')
            .copied()
            .collect();
        let small = name
            .first()
            .is_some_and(|c| c.is_ascii_lowercase() || *c == b'_');
        let place = self.value_expected()
            || matches!(self.previous(), Some(b' ' | b'\t' | b'(' | b',' | b'='));
        if !small || !place || !self.may_search() {
            return false;
        }
        let rest = self
            .data
            .get(self.end_of_line().saturating_add(1)..)
            .unwrap_or_default();
        let ends = rest.split(|c| *c == b'\n').any(|line| {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            let line = if indented {
                line.trim_ascii_start()
            } else {
                line
            };
            line == name.as_slice()
        });
        if !ends {
            self.in_vain = self.in_vain.saturating_add(rest.len());
            return false;
        }
        let end = start + name.len();
        self.waiting.push(Waiting {
            end: name,
            indented,
            takes_values: true,
            place: self.out.len(),
        });
        self.push(Kind::Text, start, end, self.line, false);
        self.at = end;
        true
    }

    // ---- SQL

    /// `q'[it's]'`, `nq'{...}'` and `q'!...!'` of Oracle.
    fn text_of_oracle(&mut self) -> bool {
        let first = self.peek(1);
        let long = width(first);
        let from = self.at + 1;
        let mut end = self.slice(from, from + long).to_vec();
        if end.len() != long || first.is_ascii_whitespace() {
            return false;
        }
        if let [open] = end.as_mut_slice() {
            *open = closing(*open);
        }
        end.push(b'\'');
        let before = std::mem::replace(&mut self.backslashes, false);
        self.quoted(1 + long, &end, Escape::Never, true, b"");
        self.backslashes = before;
        true
    }

    /// `$$ it's $$`, `$tag$ ... $tag$` of PostgreSQL. Behind `AS` and `DO` it
    /// is the body of a function: code.
    fn text_of_postgres(&mut self) -> bool {
        if self.previous().is_some_and(is_name) || self.peek(1).is_ascii_digit() {
            return false;
        }
        let rest = self.data.get(self.at + 1..).unwrap_or_default();
        let tag = rest
            .iter()
            .take(MOST_NAME)
            .take_while(|c| is_name(**c))
            .count();
        if rest.get(tag) != Some(&b'$') || !self.may_search() {
            return false;
        }
        let mark = self.slice(self.at, self.at + tag + 2).to_vec();
        let from = self.at + mark.len();
        let rest = self.data.get(from..).unwrap_or_default();
        let Some(length) = crate::parse::pem::find(rest, &mark) else {
            self.in_vain = self.in_vain.saturating_add(rest.len());
            return false;
        };
        let to = from + length;
        let line = self.line;
        let is_body = self.is_body();
        if !is_body {
            self.push(Kind::Text, from, to, line, true);
        }
        self.go_to(to + mark.len());
        if is_body {
            self.code_inside(from, to, line);
        }
        true
    }

    /// Whether a text that starts here is the body of a function: `AS $$`,
    /// `DO $$`, `DO LANGUAGE plpgsql $$`.
    fn is_body(&self) -> bool {
        let mut last = self.out.iter().rev().map(|token: &Token| {
            if token.kind == Kind::Word {
                self.text_of(token).to_ascii_lowercase()
            } else {
                Vec::new()
            }
        });
        match last.next().as_deref() {
            Some(b"as" | b"do") => true,
            Some(_) => {
                last.next().as_deref() == Some(b"language") && last.next().as_deref() == Some(b"do")
            }
            None => false,
        }
    }

    /// `[it's a column]` of Transact-SQL. Only a name with a single quote in
    /// it needs this: `ARRAY['a']` stands in brackets as well.
    fn name_in_brackets(&mut self) -> bool {
        let start = self.at + 1;
        let behind_a_value = self
            .previous()
            .is_some_and(|c| is_name(c) || matches!(c, b')' | b']' | b'\'' | b'"'));
        if behind_a_value || !is_name(self.peek(1)) {
            return false;
        }
        let line = self.slice(start, self.end_of_line().min(start + MOST_NAME));
        let Some(length) = line.iter().position(|c| *c == b']') else {
            return false;
        };
        let name = line.get(..length).unwrap_or_default();
        let odd = |quote: u8| name.iter().filter(|c| **c == quote).count() % 2 == 1;
        if !odd(b'\'') && !odd(b'"') {
            return false;
        }
        self.push(Kind::Word, start, start + length, self.line, true);
        self.at = start + length + 1;
        true
    }

    /// `COPY t (a, b) FROM stdin;` of PostgreSQL: rows of data follow, up to
    /// a line with `\.`. A dump of a database is full of them.
    fn rows_of_copy(&mut self) -> bool {
        let mut from_stdin = false;
        let mut first: Vec<u8> = Vec::new();
        for token in self.out.iter().rev().take(MOST_OF_COPY) {
            if token.kind == Kind::Sign && self.text_of(token) == b";" {
                break;
            }
            if token.kind == Kind::Word {
                first = self.text_of(token).to_ascii_lowercase();
                from_stdin |= first == b"stdin";
            }
        }
        if !from_stdin || first != b"copy" || !self.may_search() {
            return false;
        }
        let rest = self.data.get(self.at..).unwrap_or_default();
        let Some(end) = crate::parse::pem::find(rest, b"\n\\.") else {
            self.in_vain = self.in_vain.saturating_add(rest.len());
            return false;
        };
        self.push(Kind::Sign, self.at, self.at + 1, self.line, true);
        let end = self.at + end + 3;
        self.go_to(end);
        true
    }

    // ---- shells

    /// The rest of `$'it\'s'`, from its dollar on. Whether it stands there as
    /// it is.
    pub(super) fn dollar_quote(&mut self) -> bool {
        let mut at = self.at + 2;
        let mut plain = true;
        while let Some(c) = self.data.get(at) {
            match c {
                b'\\' => {
                    plain = false;
                    at += 2;
                }
                b'\'' => {
                    at += 1;
                    break;
                }
                _ => at += 1,
            }
        }
        self.go_to(at);
        plain
    }
}

/// The most tokens of a line of the preprocessor that are passed over.
const MOST_OF_DIRECTIVE: usize = 2_000;

/// The words behind the sign of a line of the preprocessor, in C and in C#.
const DIRECTIVES: &[&str] = &[
    "if",
    "ifdef",
    "ifndef",
    "elif",
    "elifdef",
    "elifndef",
    "else",
    "endif",
    "define",
    "undef",
    "include",
    "import",
    "pragma",
    "error",
    "warning",
    "line",
    "region",
    "endregion",
    "nullable",
];

impl Code<'_> {
    /// The last token of the code in front of a place. The lines of the
    /// preprocessor between them are passed over: the `endif` of the line
    /// before is no type in front of the name of a function.
    pub(super) fn before_in_code(&self, at: usize) -> Option<usize> {
        let nearest = self.before(at)?;
        if !matches!(self.language, Language::C | Language::CSharp) {
            return Some(nearest);
        }
        let mut end = at;
        let mut last = nearest;
        loop {
            // In C such a line has an end of its own, for it can go on over
            // several lines. In C# it is one line.
            let own_line = match self.language {
                Language::C => {
                    (last + 1..end).any(|at| self.kind(at) == Some(super::Kind::LineEnd))
                }
                _ => self.line(last) < self.line(end),
            };
            if !own_line {
                return Some(last);
            }
            let start = (last.saturating_sub(MOST_OF_DIRECTIVE)..=last)
                .rev()
                .take_while(|at| self.language == Language::C || self.line(*at) == self.line(last))
                .find(|at| {
                    self.is_sign(*at, "#")
                        && self
                            .word(*at + 1)
                            .is_some_and(|word| DIRECTIVES.contains(&word))
                });
            let Some(start) = start else {
                return Some(last);
            };
            last = self.before(start)?;
            end = start;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::split::split_as;
    use super::super::tests::{finds, scanned, NOW};
    use super::*;
    use crate::scan::ScanOptions;
    use std::time::Duration;

    /// The finds in a file with this name, as `algorithm@line`.
    fn of(name: &str, text: &str) -> Vec<String> {
        let inv = scanned(&[(name, text)], &ScanOptions::at(NOW));
        let mut all: Vec<(u32, String)> = inv
            .assets()
            .flat_map(|asset| {
                asset
                    .occurrences
                    .iter()
                    .map(|place| (place.line.unwrap_or(0), asset.name.clone()))
            })
            .collect();
        all.sort();
        all.iter()
            .map(|(line, name)| format!("{name}@{line}"))
            .collect()
    }

    /// The finds in the body of a function of C, with the lines of the body: a
    /// line of the preprocessor begins with its sign.
    fn in_a_function(body: &str) -> Vec<String> {
        finds(Language::C, &format!("void f(void) {{\n{body}\n}}\n"))
            .iter()
            .map(|find| match find.rsplit_once('@') {
                Some((name, line)) => format!("{name}@{}", line.parse::<u32>().unwrap() - 1),
                None => find.clone(),
            })
            .collect()
    }

    #[test]
    fn the_first_call_behind_a_line_of_the_preprocessor_is_found() {
        let text = "#ifdef X\nMD5_Init(&c);\n#elif defined(Y) && Z\nSHA1(a, b, c);\n#else\n\
                    MD4(a, b, c);\n#endif\n#define A(x) #x\n\nMD5(a, b, c);";
        assert_eq!(in_a_function(text), ["MD5@2", "SHA-1@4", "MD4@6", "MD5@10"]);
        // A type in front of the line is one still, and so is a function that
        // the program declares outside of any other.
        let text = "int\n#ifdef X\nMD5_Init(MD5_CTX *c);\n#endif\nint a;\n#endif\nMD4_Init(c);\n";
        assert!(finds(Language::C, text).is_empty());
    }

    #[test]
    fn code_that_is_switched_off_is_no_call() {
        let c = |text: &str| in_a_function(text);
        assert_eq!(
            c("#if 0\nMD5_Init(&c);\n#endif\nSHA1(a, b, c);"),
            ["SHA-1@4"]
        );
        // The other part counts, and which one does is not guessed.
        for (text, want) in [
            ("#if 0\nMD5_Init(&c);\n#else\nMD4_Init(&c);\n#endif", vec!["MD4@4"]),
            ("#if 1\nMD5_Init(&c);\n#else\nMD4_Init(&c);\n#endif", vec!["MD5@2"]),
            ("#if 1\nMD5_Init(&c);\n#elif X\nMD4_Init(&c);\n#endif", vec!["MD5@2"]),
            (
                "#if 0\nMD5_Init(&c);\n#elif defined(X)\nMD4_Init(&c);\n#else\nSHA1_Init(&c);\n#endif",
                vec!["MD4@4", "SHA-1@6"],
            ),
            (
                "#ifdef X\nMD5_Init(&c);\n#else\nMD4_Init(&c);\n#endif",
                vec!["MD5@2", "MD4@4"],
            ),
            ("#if X\nMD5_Init(&c);\n#elif 0\nMD4_Init(&c);\n#endif", vec!["MD5@2"]),
            ("#if 0 || X\nMD5_Init(&c);\n#endif", vec!["MD5@2"]),
            ("#if X && 0\nMD5_Init(&c);\n#endif", vec![]),
            ("#if (0)\nMD5_Init(&c);\n#endif", vec![]),
            ("#  if 0 /* old */\nMD5_Init(&c);\n#  endif", vec![]),
            ("#if 0 // old\nMD5_Init(&c);\n#endif", vec![]),
            ("#if !1\nMD5_Init(&c);\n#endif", vec![]),
            ("#if 0L\nMD5_Init(&c);\n#endif", vec![]),
            // Before C23 `true` is only a name.
            ("#if true\nMD5_Init(&c);\n#else\nMD4_Init(&c);\n#endif", vec!["MD5@2", "MD4@4"]),
            // It goes on in the next line.
            ("#if 0 \\\n || X\nMD5_Init(&c);\n#endif", vec!["MD5@3"]),
            ("#ifdef 0\nMD5_Init(&c);\n#endif", vec!["MD5@2"]),
            // Whole groups inside, an apostrophe, and an end in a comment.
            (
                "#if 0\n#if A\nMD5_Init(&c);\n#else\nMD5_Init(&c);\n#endif\nMD5_Init(&c);\n#endif\nMD4_Init(&c);",
                vec!["MD4@9"],
            ),
            (
                "#if 0\nit's old\n/*\n#endif\n*/\nMD5_Init(&c);\n#endif\nMD4_Init(&c);",
                vec!["MD4@8"],
            ),
            ("#if 0 /* it\n#endif\n*/\nMD5_Init(&c);\n#endif\nMD4_Init(&c);", vec!["MD4@6"]),
            // The end is missing: nothing is passed over without a word.
            ("#if 0\nMD5_Init(&c);", vec!["MD5@2"]),
            ("#endif\n#else\nMD5_Init(&c);", vec!["MD5@3"]),
        ] {
            assert_eq!(c(text), want, "{text}");
        }
        let sharp = "#if false\nit's /* MD5.Create();\n#endif\nvar a = SHA1.Create();\n";
        assert_eq!(finds(Language::CSharp, sharp), ["SHA-1@4"]);
        let sharp = "#if true\nMD5.Create();\n#else\nSHA1.Create();\n#endif\n#region Don't\nSHA256.Create();\n#endregion";
        assert_eq!(finds(Language::CSharp, sharp), ["MD5@2", "SHA-256@7"]);
        let sharp = "#if DEBUG\nMD5.Create();\n#endif\n";
        assert_eq!(finds(Language::CSharp, sharp), ["MD5@2"]);
        let basic = "#If False Then\nx = MD5.Create()\n#Else\nx = SHA1.Create()\n#End If\n#Region \"it's\"\nx = SHA256.Create()\n#End Region\n";
        assert_eq!(finds(Language::Basic, basic), ["SHA-1@4", "SHA-256@7"]);
        let swift = "import CryptoKit\n#if false\nlet a = Insecure.MD5.hash(data: d)\n#else\nlet a = Insecure.SHA1.hash(data: d)\n#endif\n";
        assert_eq!(finds(Language::Swift, swift), ["SHA-1@5"]);
    }

    #[test]
    fn comments_nest_where_the_language_says_so() {
        let text = "/* a /* b */ Cipher.getInstance(\"DES\") */ val x = MessageDigest.getInstance(\"MD5\")\n";
        assert_eq!(of("a.kt", text), ["MD5@1"]);
        assert_eq!(of("a.scala", text), ["MD5@1"]);
        // In Java and Groovy the first end counts.
        assert_eq!(of("A.java", text), ["DES@1", "MD5@1"]);
        assert_eq!(of("a.groovy", text), ["DES@1", "MD5@1"]);
        let sql = |text: &str| finds(Language::Sql, text);
        assert_eq!(
            sql("/* a /* b */ SELECT md5(x) */ SELECT sha1(x);"),
            ["SHA-1@1"]
        );
        // MySQL and Oracle do not nest: the ends do not come out even.
        assert_eq!(sql("/* a /* b */ SELECT md5(x);\n/* c */"), ["MD5@1"]);
        let fpc =
            "{$mode objfpc}\n{ a { b } MD5_Init(c); }\n(* (* *) MD5_Init(c); *)\nMD4_Init(c);\n";
        assert_eq!(finds(Language::Pascal, fpc), ["MD4@4"]);
        assert_eq!(
            finds(Language::Pascal, "{ a { b }\nMD5_Init(c);\n{ c }"),
            ["MD5@2"]
        );
    }

    #[test]
    fn odd_texts_are_texts_and_the_call_behind_them_is_found() {
        let shell = |text: &str| finds(Language::Shell, text);
        for text in [
            "echo $'it\\'s'\nopenssl dgst -md5 f",
            "x=$(printf '%s' $'a\\'b')\nopenssl dgst -md5 f",
            "IFS=$'\\n'\nopenssl dgst -md5 f",
            "echo $'a\\\\'\nopenssl dgst -md5 f",
            "echo $\"it's\"\nopenssl dgst -md5 f",
        ] {
            assert_eq!(shell(text), ["MD5@2"], "{text}");
        }
        assert!(shell("echo $'\\'; openssl dgst -md5 f; \\''\n").is_empty());
        let sql = |text: &str| finds(Language::Sql, text);
        for text in [
            "SELECT q'[it's]' FROM dual;\nSELECT md5(x);",
            "SELECT Q'{it's sha1(x) and '' and ]'}';\nSELECT md5(x);",
            "SELECT nq'<it's>', q'(a'b)', q'!it's!', q''it's'';\nSELECT md5(x);",
            "SELECT q'éit'sé';\nSELECT md5(x);",
            "SELECT $$ it's sha1(x) $$;\nSELECT md5(x);",
            "SELECT $a$ it's $$ sha1(x) $b$ $a$;\nSELECT md5(x);",
            "SELECT E'it\\'s', E'\\'', e'\\\\';\nSELECT md5(x);",
            "SELECT 1 # it's\n, md5(x);",
            "SELECT [it's] FROM t;\nSELECT md5(x);",
        ] {
            assert_eq!(sql(text), ["MD5@2"], "{text}");
        }
        // A parameter, a view of Oracle, an array.
        assert_eq!(
            sql("SELECT md5($1 || $2), 'a';\nSELECT sha1(x) FROM v$session;"),
            ["MD5@1", "SHA-1@2"]
        );
        assert_eq!(sql("SELECT ARRAY['a', md5(x)];"), ["MD5@1"]);
        assert_eq!(sql("SELECT 17 # 5, md5(x);"), ["MD5@1"]);
        // The body of a function is code, and a text in it a text.
        let body = "CREATE FUNCTION f() RETURNS text AS $f$\n-- it's sha1(x)\nBEGIN\nRAISE NOTICE $x$don't sha1(x)$x$;\nRETURN md5(a);\nEND $f$ LANGUAGE plpgsql;\nDO LANGUAGE plpgsql $$ BEGIN PERFORM md5(a); END $$;\nDO $$ BEGIN PERFORM md5(a); END $$;\nSELECT digest(x, 'sha1');";
        assert_eq!(sql(body), ["MD5@5", "MD5@7", "MD5@8", "SHA-1@9"]);
        // What MySQL runs, though it looks like a comment, and rows of data.
        let dump = "/*!50003 CREATE*/ /*!50003 TRIGGER t BEFORE INSERT ON u FOR EACH ROW SET NEW.p = MD5(NEW.p) */;;\n/*! it's sha1(x) */ SELECT 1;";
        assert_eq!(sql(dump), ["MD5@1"]);
        let copy =
            "COPY t (a, b) FROM stdin;\n1\tit's\n2\tsha1(x)\n\\.\nCREATE INDEX i ON t (md5(a));";
        assert_eq!(sql(copy), ["MD5@5"]);
    }

    #[test]
    fn the_quotes_of_java_kotlin_scala_and_groovy_differ() {
        let call = "MessageDigest.getInstance(\"MD5\")";
        for (name, text) in [
            (
                "a.scala",
                format!("val s = 'abc; val c = '\"'; val d = '\\''; def f = {call}"),
            ),
            (
                "a.scala",
                format!("val s = \"\"\"C:\\\"\"\"; def f = {call}"),
            ),
            (
                "a.scala",
                format!("val s = \"\"\"a\"\"\"\"; def f = {call}"),
            ),
            ("a.scala", format!("val s = \"${{\"; def f = {call}")),
            (
                "a.scala",
                format!("val m = '{{ 1 }}; val é = 'é'; def `it's` = {call}"),
            ),
            ("a.kt", format!("fun `it's \"locked\"`() = {call}")),
            ("a.kt", format!("val s = \"\"\"C:\\\"\"\"; val f = {call}")),
            (
                "a.groovy",
                format!("def a = /it's \"/; def b = $/ it's \" $/$ /$; def c = {call}"),
            ),
            (
                "a.groovy",
                format!("def a = 1 / 2; def b = {call}; def c = 3 / 4"),
            ),
            (
                "A.java",
                format!("String a = \"${{\"; char b = '\"'; x = {call};"),
            ),
        ] {
            assert_eq!(of(name, &text), ["MD5@1"], "{name} {text}");
        }
        for (name, text) in [
            (
                "a.groovy",
                format!("def a = $/ {call} /$\ndef b = /{call}/\ndef c = '${{{call}}}'"),
            ),
            ("a.groovy", format!("def a = '''\n{call}\n'''")),
            (
                "A.java",
                "String a = \"${MessageDigest.getInstance(NAME)}\";".to_string(),
            ),
            (
                "a.scala",
                "val a = \"${MessageDigest.getInstance(NAME)}\"".to_string(),
            ),
        ] {
            assert_eq!(of(name, &text), Vec::<String>::new(), "{name} {text}");
        }
        // A value that is put into a text is code.
        assert_eq!(
            of(
                "a.scala",
                "val a = s\"${MessageDigest.getInstance(\"MD5\")}\""
            ),
            ["MD5@1"]
        );
        assert_eq!(
            of(
                "a.kt",
                "val a = \"\"\"${MessageDigest.getInstance(\"MD5\")}\"\"\""
            ),
            ["MD5@1"]
        );
    }

    #[test]
    fn the_quotes_of_the_other_languages() {
        for (language, text) in [
            (
                Language::Ruby,
                "puts %q{it's OpenSSL::Digest::SHA1.new}; Digest::MD5.new",
            ),
            (
                Language::Ruby,
                "puts %q:it's:, %w'a b', %(it's); Digest::MD5.new",
            ),
            (Language::Ruby, "x.should match /it's/; Digest::MD5.new"),
            (
                Language::Ruby,
                "a = b ?'x':'y'; c = [?', ?\"]; Digest::MD5.new",
            ),
            (Language::Ruby, "a = 5 % 3; b = c %d; Digest::MD5.new"),
            (
                Language::Perl,
                "use Digest::MD5; isn't($a, 1); Digest::MD5->new;",
            ),
            (
                Language::Perl,
                "use Digest::MD5; return'it' if $a eq'b'; Digest::MD5->new;",
            ),
            (Language::Php, "<?php $a = `echo it's`; md5($b);"),
            (
                Language::Rust,
                "use md5::Md5; let a = ['é','\"']; Md5::new();",
            ),
            (Language::C, "void f(void) { int a = 1'000; MD5_Init(&c); }"),
            (
                Language::Swift,
                "let a = /\"/; let b = #/\"/#; Insecure.MD5.hash(data: d)",
            ),
            (
                Language::CSharp,
                "var a = @\"\"\"it\"\" is\"; MD5.Create();",
            ),
            (
                Language::CSharp,
                "var a = \"\"\"\"a \"\"\" b\"\"\"\"; MD5.Create();",
            ),
        ] {
            assert_eq!(finds(language, text), ["MD5@1"], "{language:?} {text}");
        }
        for (language, text) in [
            (Language::Ruby, "execute <<-sql\nit's\nsql\nDigest::MD5.new"),
            (Language::Ruby, "list <<item\nx = 'a'\n\nDigest::MD5.new"),
            (
                Language::Perl,
                "use Digest::MD5; print <<eot;\nit's\neot\nDigest::MD5->new;",
            ),
            (
                Language::Perl,
                "format OUT =\nIt's @<<<\n.\nuse Digest::MD5; Digest::MD5->new;",
            ),
        ] {
            assert_eq!(finds(language, text), ["MD5@4"], "{language:?} {text}");
        }
        assert!(finds(
            Language::Ruby,
            "puts %q{Digest::MD5.new}\nx.match /Digest::MD5.new/"
        )
        .is_empty());
        assert!(finds(Language::Php, "<?php `md5($a)`;").is_empty());
    }

    #[test]
    fn hostile_quotes_end_soon() {
        let many = 15_000;
        for (language, dialect, text) in [
            (Language::C, Dialect::Any, "#if 0\n".repeat(many)),
            (Language::C, Dialect::Any, "#if 0\n#else\n".repeat(many)),
            (Language::C, Dialect::Any, "#if 0\n/*".repeat(many)),
            (
                Language::CSharp,
                Dialect::Any,
                "#if false\n#elif false\n".repeat(many),
            ),
            (
                Language::Basic,
                Dialect::Any,
                "#If 0 Then\n#End\n".repeat(many),
            ),
            (Language::Java, Dialect::Kotlin, "/*".repeat(many)),
            (Language::Java, Dialect::Kotlin, "/* /* */ ".repeat(many)),
            (Language::Java, Dialect::Kotlin, "`".repeat(many)),
            (Language::Java, Dialect::Scala, "'".repeat(many)),
            (Language::Java, Dialect::Scala, "s\"\"\"${".repeat(many)),
            (Language::Java, Dialect::Groovy, "$/ ".repeat(many)),
            (Language::Java, Dialect::Groovy, "= / ".repeat(many)),
            (Language::Sql, Dialect::Any, "$a$ $b$ ".repeat(many)),
            (
                Language::Sql,
                Dialect::Any,
                (0..many).map(|n| format!("AS $a{n}$ ")).collect(),
            ),
            (Language::Sql, Dialect::Any, "AS $a$ x $a$ ".repeat(many)),
            (Language::Sql, Dialect::Any, "q'[".repeat(many)),
            (Language::Sql, Dialect::Any, "/* /* */ ".repeat(many)),
            (
                Language::Sql,
                Dialect::Any,
                "COPY t FROM stdin;".repeat(many),
            ),
            (Language::Sql, Dialect::Any, "[it's ".repeat(many)),
            (Language::Sql, Dialect::Any, "/*!50000 ".repeat(many)),
            (Language::Ruby, Dialect::Any, "x <<a ".repeat(many)),
            (
                Language::Ruby,
                Dialect::Any,
                (0..many).map(|n| format!("x <<a{n}\n")).collect(),
            ),
            (Language::Ruby, Dialect::Any, "x %q{".repeat(many)),
            (Language::Perl, Dialect::Any, "format A =\n".repeat(many)),
            (Language::Shell, Dialect::Any, "$'".repeat(many)),
            (
                Language::Pascal,
                Dialect::Any,
                format!("{{$mode fpc}}{}", "{".repeat(many)),
            ),
        ] {
            let start = crate::worktime::used();
            let shown: String = text.chars().take(20).collect();
            let mut code = Code::new(
                language,
                text.as_bytes(),
                split_as(language, dialect, text.as_bytes()),
            );
            code.look();
            let took = crate::worktime::used() - start;
            assert!(
                took < Duration::from_secs(20),
                "{language:?} {shown}: {took:?}"
            );
        }
        // Cut anywhere, nothing goes wrong.
        let text = "#if 0\n/* /* */ */ $/ $$ /$ `it's` q'[it's]' $a$ b $a$ /*!50003 x */ [it's] %q{a} <<~a\n#endif";
        for cut in 0..=text.len() {
            for language in Language::ALL {
                for dialect in [
                    Dialect::Any,
                    Dialect::Kotlin,
                    Dialect::Scala,
                    Dialect::Groovy,
                ] {
                    let part = text.as_bytes().get(..cut).unwrap();
                    let mut code = Code::new(language, part, split_as(language, dialect, part));
                    code.look();
                }
            }
        }
    }
}
