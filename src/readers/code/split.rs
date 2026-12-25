//! Splits the text of a program into words, texts, numbers and signs.
//!
//! No grammar is checked, so broken and partial code is read like any other.
//! What stands in a comment is left out, and what stands between quotes is
//! one text: a name in a comment or in a message is never taken for code.

use std::ops::Range;

use super::markup::Left;
use super::quotes::{Dialect, Quotes};
use super::{pages, Language};

/// What a token is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    /// A name or a keyword
    Word,
    /// What stands between quotes
    Text,
    /// A number
    Number,
    /// One sign (`(`, `.`, `=`)
    Sign,
    /// The end of a line, in the languages where it ends a statement
    LineEnd,
}

/// One token: a part of the file.
#[derive(Debug, Clone, Copy)]
pub(super) struct Token {
    pub(super) kind: Kind,
    /// Where it starts and ends in the file. For a text: without its quotes.
    start: u32,
    end: u32,
    /// Its line, counted from 1
    pub(super) line: u32,
    /// For a text: that it stands there as it is, with nothing put in at run
    /// time and nothing written in another way
    pub(super) plain: bool,
}

impl Token {
    /// Where its text stands in the file.
    pub(super) fn range(&self) -> Range<usize> {
        self.start()..self.end()
    }

    pub(super) fn start(&self) -> usize {
        usize::try_from(self.start).unwrap_or(usize::MAX)
    }

    pub(super) fn end(&self) -> usize {
        usize::try_from(self.end).unwrap_or(usize::MAX)
    }
}

/// A place in a file. No file is read whole that needs more than 32 bits.
pub(super) fn place(at: usize) -> u32 {
    u32::try_from(at).unwrap_or(u32::MAX)
}

/// How a quote is written inside a text of that quote.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Escape {
    /// Behind a backslash
    Backslash,
    /// Twice
    Doubled,
    /// Behind a backtick, or twice (PowerShell)
    Backtick,
    /// Not at all
    Never,
}

/// The most lines a text may go over before its quote is taken for a stray
/// one.
const MOST_LINES: u32 = 400;

/// The most bytes that a pattern (`/.../`) or a value inside a text goes over.
const MOST_PATTERN: usize = 4096;
/// How many `$` in front of a text of C# are counted.
const MOST_DOLLARS: usize = 16;

/// The most commands inside one another that are read (shell).
const MOST_DEPTH: u32 = 40;

/// The most tokens of one command that are looked at for a shell.
const MOST_OF_COMMAND: usize = 400;

/// The options of ssh that have a value behind them (ssh(1)).
const OF_SSH_WITH_VALUE: &[u8] = b"BbcDEeFIiJLlmOoPpQRSWw";

/// The most tokens read from one file.
pub(super) const MOST_TOKENS: usize = 8_000_000;

pub(super) struct Splitter<'a> {
    language: Language,
    pub(super) data: &'a [u8],
    pub(super) at: usize,
    pub(super) line: u32,
    pub(super) out: Vec<Token>,
    /// Where the comments stand, for the one who asks for them
    comments: Option<Vec<Range<usize>>>,
    /// Open `${` of template texts (JavaScript): the depth of braces at each
    pub(super) templates: Vec<u32>,
    pub(super) braces: u32,
    /// Elements of JSX that were left for the code in them
    pub(super) left: Vec<Left>,
    /// The bytes gone over in search of closing tags
    pub(super) searched: usize,
    /// Inside a line of the C preprocessor
    directive: bool,
    /// Texts that begin on the next line (`<<EOT`)
    pub(super) waiting: Vec<Waiting>,
    /// How many such texts had no end
    endless: u32,
    /// Commands inside commands (shell)
    depth: u32,
    /// Whether a backslash writes a quote inside a text (SQL as MySQL has it)
    pub(super) backslashes: bool,
    /// The bytes gone over in search of an end that was not there
    pub(super) in_vain: usize,
    pub(super) no_quasiquote_end: bool,
    /// What only some languages have
    pub(super) quotes: Quotes,
}

/// A text that begins on the next line, as `<<EOT` announced it.
pub(super) struct Waiting {
    /// The word that ends it
    pub(super) end: Vec<u8>,
    /// Whether blanks can stand in front of that word
    pub(super) indented: bool,
    /// Whether values are put into it
    pub(super) takes_values: bool,
    /// How many tokens stand in front of the announcement
    pub(super) place: usize,
}

/// Split a program into its tokens.
#[cfg(test)]
pub(super) fn split(language: Language, data: &[u8]) -> Vec<Token> {
    split_as(language, Dialect::Any, data)
}

/// The same for a file whose language is known more exactly.
pub(super) fn split_as(language: Language, dialect: Dialect, data: &[u8]) -> Vec<Token> {
    whole(Splitter::new(language, dialect, data)).out
}

/// The same, and where the comments stand that were left out. For the
/// languages that are read by [`Splitter::code`].
pub(super) fn split_apart(
    language: Language,
    dialect: Dialect,
    data: &[u8],
) -> (Vec<Token>, Vec<Range<usize>>) {
    let mut splitter = Splitter::new(language, dialect, data);
    splitter.comments = Some(Vec::new());
    let splitter = whole(splitter);
    (splitter.out, splitter.comments.unwrap_or_default())
}

/// Read a whole file by the rules of its language.
fn whole(mut splitter: Splitter<'_>) -> Splitter<'_> {
    match splitter.language {
        Language::Shell => splitter.shell(None),
        Language::Cobol => splitter.cobol(),
        Language::Php => {
            splitter.php();
        }
        Language::Rpg => splitter.rpg(),
        Language::Pli => splitter.pli(),
        Language::Rexx => splitter.rexx(),
        Language::Assembler => splitter.assembler(),
        _ => splitter.code(false),
    }
    splitter
}

/// The same for a page that holds code in some of its parts. Each part is read
/// by itself: a comment and a text end with it.
pub(super) fn split_parts(
    language: Language,
    dialect: Dialect,
    data: &[u8],
    parts: &[Range<usize>],
) -> Vec<Token> {
    let mut splitter = Splitter::new(language, dialect, data);
    for part in parts {
        splitter.go_to(part.start);
        splitter.code_inside(part.start, part.end, splitter.line);
        splitter.go_to(part.end);
        splitter.push(Kind::LineEnd, part.end, part.end, splitter.line, true);
    }
    splitter.out
}

/// A page of PHP with blanks for its code.
pub(super) fn outside_php(data: &[u8]) -> Vec<u8> {
    let outside = Splitter::new(Language::Php, Dialect::Any, data).php();
    pages::only(data, &outside)
}

fn is_word(language: Language, c: u8) -> bool {
    c.is_ascii_alphanumeric()
        || c == b'_'
        || c >= 0x80
        || (c == b'$'
            && matches!(
                language,
                Language::JavaScript
                    | Language::Java
                    | Language::Php
                    | Language::Perl
                    | Language::PowerShell
            ))
        || (c == b'@' && matches!(language, Language::Ruby | Language::Sql))
        // `foldl'` in Haskell, `read.csv` in R.
        || (c == b'\'' && language == Language::Haskell)
        || (c == b'.' && language == Language::R)
}

/// Whether a command takes commands from its input: a shell without a script
/// (sh(1): "if there are no operands and the -c option is not specified"),
/// also one that another program starts (`sudo bash -s`, `ssh host sh`).
fn takes_commands(words: &[&[u8]], depth: u32) -> bool {
    let program = |word: &[u8]| -> Vec<u8> {
        let name = word.rsplit(|c| *c == b'/').next().unwrap_or(word);
        name.to_vec()
    };
    let known: [&[u8]; 10] = [
        b"sh",
        b"bash",
        b"ash",
        b"dash",
        b"ksh",
        b"zsh",
        b"$SHELL",
        b"${SHELL}",
        b"ssh",
        b"su",
    ];
    let Some(at) = words
        .iter()
        .position(|word| known.contains(&program(word).as_slice()))
    else {
        return false;
    };
    let name = words.get(at).map(|word| program(word)).unwrap_or_default();
    let mut behind = words.get(at + 1..).unwrap_or_default().iter();
    let with_value: &[u8] = match name.as_slice() {
        b"ssh" => OF_SSH_WITH_VALUE,
        b"su" => b"gGsw",
        _ => b"oO",
    };
    let mut others: Vec<&[u8]> = Vec::new();
    while let Some(word) = behind.next() {
        let option = word
            .strip_prefix(b"-")
            .or_else(|| word.strip_prefix(b"+"))
            .filter(|option| others.is_empty() && !option.is_empty());
        let Some(option) = option else {
            others.push(word);
            continue;
        };
        if option.starts_with(b"-") {
            continue;
        }
        if name != b"ssh" && option.contains(&b'c') {
            // The command itself
            let command = behind.next().copied().unwrap_or_default();
            return name == b"su" && depth < 4 && takes_commands(&words_of(command), depth + 1);
        }
        if name != b"ssh" && name != b"su" && option.contains(&b's') {
            return true;
        }
        if option.last().is_some_and(|last| with_value.contains(last)) {
            behind.next();
        }
    }
    match name.as_slice() {
        // The name of the user, and `-`
        b"su" => true,
        b"ssh" => {
            let command: Vec<&[u8]> = others
                .get(1..)
                .unwrap_or_default()
                .iter()
                .flat_map(|word| words_of(word))
                .collect();
            !others.is_empty()
                && (command.is_empty() || depth < 4 && takes_commands(&command, depth + 1))
        }
        _ => others.is_empty() || others == [b"-"],
    }
}

fn words_of(text: &[u8]) -> Vec<&[u8]> {
    text.split(u8::is_ascii_whitespace)
        .filter(|word| !word.is_empty())
        .collect()
}

/// The bracket that closes a text opened with this sign.
pub(super) fn closing(open: u8) -> u8 {
    match open {
        b'(' => b')',
        b'[' => b']',
        b'{' => b'}',
        b'<' => b'>',
        other => other,
    }
}

impl<'a> Splitter<'a> {
    fn new(language: Language, dialect: Dialect, data: &'a [u8]) -> Self {
        Self {
            language,
            data,
            at: 0,
            line: 1,
            out: Vec::new(),
            comments: None,
            templates: Vec::new(),
            braces: 0,
            left: Vec::new(),
            searched: 0,
            directive: false,
            waiting: Vec::new(),
            endless: 0,
            depth: 0,
            backslashes: language == Language::Sql && {
                let has = |text: &[u8]| crate::parse::pem::find(data, text).is_some();
                has(b"\\'") && (has(b"`") || has(b"\\n") || has(b"\\\""))
            },
            in_vain: 0,
            no_quasiquote_end: false,
            quotes: Quotes::new(language, dialect, data),
        }
    }
}

impl Splitter<'_> {
    pub(super) fn language(&self) -> Language {
        self.language
    }

    pub(super) fn peek(&self, ahead: usize) -> u8 {
        self.data
            .get(self.at.saturating_add(ahead))
            .copied()
            .unwrap_or(0)
    }

    pub(super) fn starts(&self, text: &[u8]) -> bool {
        self.data
            .get(self.at..)
            .is_some_and(|rest| rest.starts_with(text))
    }

    /// Whether only blanks stand between the start of the line and here.
    pub(super) fn first_on_line(&self) -> bool {
        self.data
            .get(..self.at)
            .unwrap_or_default()
            .iter()
            .rev()
            .take_while(|c| **c != b'\n')
            .all(|c| matches!(c, b' ' | b'\t' | b'\r'))
    }

    /// Whether this is the first byte of a line.
    pub(super) fn starts_line(&self) -> bool {
        self.at
            .checked_sub(1)
            .is_none_or(|before| self.data.get(before) == Some(&b'\n'))
    }

    pub(super) fn push(&mut self, kind: Kind, start: usize, end: usize, line: u32, plain: bool) {
        if self.out.len() < MOST_TOKENS {
            self.out.push(Token {
                kind,
                start: place(start),
                end: place(end),
                line,
                plain,
            });
        }
    }

    /// Go on to a place, counting the lines on the way.
    pub(super) fn go_to(&mut self, place: usize) {
        let place = place.min(self.data.len());
        let lines = self
            .data
            .get(self.at..place)
            .unwrap_or_default()
            .iter()
            .filter(|c| **c == b'\n')
            .count();
        self.line = self
            .line
            .saturating_add(u32::try_from(lines).unwrap_or(u32::MAX));
        self.at = place;
    }

    /// Whether one more search for the end of a text is allowed. One that
    /// finds none is followed by the next opening, which searches the same
    /// bytes again: a file of openings alone would take time without end.
    pub(super) fn may_search(&self) -> bool {
        self.in_vain <= self.data.len().saturating_mul(4).saturating_add(1 << 20)
    }

    /// The place behind the next occurrence of a text, or the end.
    pub(super) fn behind(&self, from: usize, text: &[u8]) -> usize {
        self.data
            .get(from..)
            .and_then(|rest| crate::parse::pem::find(rest, text))
            .map_or(self.data.len(), |found| from + found + text.len())
    }

    pub(super) fn end_of_line(&self) -> usize {
        self.data
            .get(self.at..)
            .and_then(|rest| rest.iter().position(|c| *c == b'\n'))
            .map_or(self.data.len(), |n| self.at + n)
    }

    /// Leave out the rest of the line.
    pub(super) fn skip_line(&mut self) {
        self.at = self.end_of_line();
    }

    /// The last token that is not the end of a line.
    pub(super) fn before(&self) -> Option<&Token> {
        self.out.last()
    }

    pub(super) fn text_of(&self, token: &Token) -> &[u8] {
        self.data.get(token.range()).unwrap_or_default()
    }

    /// Whether a value can stand here, and not an operator behind one: what
    /// tells the start of a pattern (`/.../`) from a division.
    pub(super) fn value_expected(&self) -> bool {
        let Some(last) = self.before() else {
            return true;
        };
        match last.kind {
            Kind::LineEnd => true,
            Kind::Number | Kind::Text => false,
            Kind::Sign if self.language == Language::JavaScript => match self.text_of(last) {
                b")" => self.closes_a_condition(),
                b"]" => false,
                b"+" | b"-" => !self.counts_up(),
                _ => true,
            },
            Kind::Sign => !matches!(self.text_of(last), b")" | b"]"),
            Kind::Word => matches!(
                self.text_of(last),
                b"return"
                    | b"typeof"
                    | b"case"
                    | b"in"
                    | b"of"
                    | b"delete"
                    | b"void"
                    | b"throw"
                    | b"new"
                    | b"do"
                    | b"else"
                    | b"split"
                    | b"grep"
                    | b"map"
                    | b"if"
                    | b"elsif"
                    | b"unless"
                    | b"while"
                    | b"until"
                    | b"when"
                    | b"and"
                    | b"or"
                    | b"not"
                    | b"push"
            ),
        }
    }

    // ---- languages that are read the same way

    /// Read code. `inside_page`: until the end of the code in a page (`?>`).
    fn code(&mut self, inside_page: bool) {
        while self.at < self.data.len() {
            if inside_page && self.starts(b"?>") {
                self.at += 2;
                self.push(Kind::Sign, self.at - 2, self.at - 1, self.line, true);
                return;
            }
            let c = self.peek(0);
            let from = self.at;
            match c {
                b'\n' => self.new_line(),
                b' ' | b'\t' | b'\r' | 0x0b | 0x0c => self.at += 1,
                b'\\' if matches!(self.peek(1), b'\n' | b'\r') => {
                    // The line goes on.
                    let next = self.behind(self.at, b"\n");
                    self.go_to(next);
                }
                _ if self.comment(inside_page) => {
                    if let Some(comments) = &mut self.comments {
                        comments.push(from..self.at);
                    }
                }
                _ if self.quoted_text(c) => {}
                b'0'..=b'9' => self.number(),
                // `$8003` in Delphi, `&H8003&` in Visual Basic.
                b'$' if self.language == Language::Pascal && self.peek(1).is_ascii_hexdigit() => {
                    self.number_behind(1);
                }
                b'&' if self.language == Language::Basic
                    && self.peek(1).eq_ignore_ascii_case(&b'h')
                    && self.peek(2).is_ascii_hexdigit() =>
                {
                    self.number_behind(2);
                }
                _ if is_word(self.language, c) => self.word(),
                b'<' if self.language == Language::JavaScript && self.element() => {}
                _ => self.sign(c),
            }
        }
    }

    fn new_line(&mut self) {
        let ends = self.directive
            || matches!(
                self.language,
                Language::Python
                    | Language::Ruby
                    | Language::Go
                    | Language::Basic
                    | Language::PowerShell
                    | Language::Swift
                    | Language::Tcl
                    | Language::Elixir
                    | Language::R
                    | Language::Julia
                    | Language::Haskell
            );
        // A line of Visual Basic goes on behind a blank and a low line, one of
        // PowerShell behind a grave accent.
        let goes_on = match self.language {
            Language::Basic => Some((Kind::Word, b"_")),
            Language::PowerShell => Some((Kind::Sign, b"`")),
            _ => None,
        }
        .is_some_and(|(kind, sign)| {
            self.before()
                .is_some_and(|last| last.kind == kind && self.text_of(last) == sign)
        });
        if goes_on {
            self.out.pop();
        } else if ends {
            self.push(Kind::LineEnd, self.at, self.at, self.line, true);
        }
        self.directive = false;
        self.at += 1;
        self.line = self.line.saturating_add(1);
        if !self.waiting.is_empty() {
            self.waiting_texts();
        }
    }

    /// Leave out the texts that `<<EOT` announced on the line before.
    fn waiting_texts(&mut self) {
        for text in std::mem::take(&mut self.waiting) {
            let (from, first) = (self.at, self.line);
            let end = &text.end;
            let to = loop {
                if self.at >= self.data.len() {
                    // It has no end: nothing is left out for it.
                    self.at = from;
                    self.line = first;
                    self.endless += 1;
                    self.keep_parameters(from, self.data.len(), &text);
                    return;
                }
                let start = self.at;
                let stop = self.end_of_line();
                let line = self.data.get(self.at..stop).unwrap_or_default();
                let line = line.strip_suffix(b"\r").unwrap_or(line);
                let line = if text.indented {
                    line.trim_ascii_start()
                } else {
                    line
                };
                let last = line == end.as_slice()
                    || (self.language == Language::Php
                        && line.trim_ascii_start().starts_with(end)
                        && !line
                            .trim_ascii_start()
                            .get(end.len())
                            .is_some_and(|c| is_word(self.language, *c)));
                if last && self.language == Language::Php {
                    // The statement goes on behind the word: `EOT, $b);`.
                    let blanks = line.len() - line.trim_ascii_start().len();
                    self.at += blanks + end.len();
                    break start;
                }
                self.go_to(stop.saturating_add(1));
                if last {
                    break start;
                }
            };
            if self.language != Language::Shell {
                if text.takes_values {
                    self.values_inside(from, to, first);
                }
            } else if self.runs_its_input(text.place) {
                self.read_part(from, to, first, |part| part.shell(None));
            } else {
                let line = std::mem::replace(&mut self.line, first);
                self.keep_parameters(from, to, &text);
                self.line = line;
                if text.takes_values {
                    self.read_part(from, to, first, |part| part.values_in_shell());
                }
            }
        }
    }

    /// Keeps a text for a program that says which key GnuPG is to make. Every
    /// other one is data, and is left out.
    fn keep_parameters(&mut self, from: usize, to: usize, text: &Waiting) {
        let data = self.data.get(from..to).unwrap_or_default();
        // `: <<EOF` is how a script comments a part of itself out.
        let before = text.place.checked_sub(1).and_then(|at| self.out.get(at));
        let is_comment = before.is_some_and(|token| self.text_of(token) == b":");
        let keeps = self.language == Language::Shell && !is_comment;
        if keeps && super::gpg::asks_for_a_key(data) {
            self.push(Kind::Text, from, to, self.line, !text.takes_values);
            self.push(Kind::LineEnd, to, to, self.line, true);
        }
    }

    /// The code in the values that are put into a text without quotes around
    /// it, from one place to another.
    fn values_inside(&mut self, from: usize, to: usize, mut line: u32) {
        let mut at = from;
        let mut written = from;
        while at < to {
            match self.data.get(at) {
                Some(b'\\') => {
                    at += 1;
                    if self.data.get(at) != Some(&b'\n') {
                        at += 1;
                    }
                    written = at;
                }
                Some(b'\n') => {
                    line = line.saturating_add(1);
                    at += 1;
                }
                Some(open @ (b'{' | b'(' | b'[')) if self.interpolates(at, written) => {
                    let behind = self.end_of_inside(at, *open).min(to);
                    if behind > at + 2 {
                        self.code_inside(at + 1, behind - 1, line);
                    }
                    at = behind;
                }
                _ => at += 1,
            }
        }
    }

    pub(super) fn sign(&mut self, c: u8) {
        if c == b'#' && self.language == Language::C && self.first_on_line() {
            self.directive = true;
        }
        match c {
            b'{' => self.braces = self.braces.saturating_add(1),
            b'}' => {
                if self.back_in_markup() {
                    return;
                }
                if self.templates.last() == Some(&self.braces) {
                    // The end of `${`: the template text goes on.
                    self.templates.pop();
                    self.push(Kind::Sign, self.at, self.at + 1, self.line, true);
                    self.at += 1;
                    self.template();
                    return;
                }
                self.braces = self.braces.saturating_sub(1);
            }
            _ => {}
        }
        self.push(Kind::Sign, self.at, self.at + 1, self.line, true);
        self.at += 1;
    }

    /// A number behind the signs that say how it is written.
    fn number_behind(&mut self, signs: usize) {
        let start = self.at;
        self.at += signs;
        while self.peek(0).is_ascii_alphanumeric() {
            self.at += 1;
        }
        self.push(Kind::Number, start, self.at, self.line, true);
        if self.language == Language::Basic && self.peek(0) == b'&' {
            self.at += 1;
        }
    }

    fn number(&mut self) {
        let start = self.at;
        while self.peek(0).is_ascii_alphanumeric()
            || self.peek(0) == b'_'
            || (self.peek(0) == b'.' && self.peek(1).is_ascii_digit())
            // `100'000` since C++14 and C23.
            || (self.peek(0) == b'\''
                && self.language == Language::C
                && self.peek(1).is_ascii_alphanumeric())
        {
            self.at += 1;
        }
        self.push(Kind::Number, start, self.at, self.line, true);
    }

    fn word(&mut self) {
        let start = self.at;
        // The special variables of Perl that are written with a quote.
        if self.language == Language::Perl
            && self.peek(0) == b'$'
            && matches!(
                self.peek(1),
                b'\'' | b'"' | b'`' | b'/' | b'&' | b';' | b'#' | b'$' | b'\\' | b'!' | b'@'
            )
        {
            self.at += 2;
            self.push(Kind::Word, start, self.at, self.line, true);
            return;
        }
        while is_word(self.language, self.peek(0))
            || (self.language == Language::PowerShell
                && self.peek(0) == b'-'
                && self.peek(1).is_ascii_alphabetic()
                && self.at > start)
        {
            self.at += 1;
        }
        if self.at == start {
            self.at += 1;
        }
        if self.language == Language::Perl && self.quote_words(start) {
            return;
        }
        if self.language == Language::Basic
            && self
                .data
                .get(start..self.at)
                .is_some_and(|word| word.eq_ignore_ascii_case(b"rem"))
            && self
                .before()
                .is_none_or(|last| last.kind == Kind::LineEnd || self.text_of(last) == b":")
        {
            self.comment_of_basic();
            return;
        }
        self.push(Kind::Word, start, self.at, self.line, true);
    }

    // ---- comments

    fn comment(&mut self, inside_page: bool) -> bool {
        use Language as L;
        if self.odd_comment() {
            return true;
        }
        let slashes = matches!(
            self.language,
            L::C | L::Java
                | L::Go
                | L::Rust
                | L::JavaScript
                | L::CSharp
                | L::Php
                | L::Pascal
                | L::Swift
        );
        if slashes && self.starts(b"//") {
            self.line_comment(inside_page);
            return true;
        }
        if (slashes && self.language != L::Pascal || self.language == L::Sql) && self.starts(b"/*")
        {
            let end = if matches!(self.language, L::Rust | L::Swift) {
                self.end_of_nested()
            } else {
                self.behind(self.at + 2, b"*/")
            };
            self.go_to(end);
            return true;
        }
        match self.language {
            L::Python | L::Ruby | L::Php | L::Perl | L::PowerShell if self.peek(0) == b'#' => {
                if self.language == L::Php && self.peek(1) == b'[' {
                    return false;
                }
                // In Perl the sign also stands in patterns and in `$#list`.
                let previous = self.at.checked_sub(1).and_then(|at| self.data.get(at));
                if self.language == L::Perl
                    && !previous.is_none_or(|c| {
                        c.is_ascii_whitespace() || matches!(c, b';' | b'{' | b'}' | b')' | b',')
                    })
                {
                    return false;
                }
                if self.language == L::PowerShell && self.is_within_a_word_of_powershell() {
                    return false;
                }
                self.line_comment(inside_page);
                true
            }
            L::PowerShell if self.starts(b"<#") => {
                let end = self.behind(self.at + 2, b"#>");
                self.go_to(end);
                true
            }
            L::Ruby if self.starts(b"=begin") && self.starts_line() => {
                let end = self.behind(self.at, b"\n=end");
                self.go_to(end);
                self.skip_line();
                true
            }
            L::Perl
                if self.peek(0) == b'='
                    && self.peek(1).is_ascii_alphabetic()
                    && self.starts_line() =>
            {
                let end = self.behind(self.at, b"\n=cut");
                self.go_to(end);
                self.skip_line();
                true
            }
            L::Perl | L::Ruby
                if (self.starts(b"__END__") || self.starts(b"__DATA__")) && self.starts_line() =>
            {
                self.go_to(self.data.len());
                true
            }
            L::Sql if self.starts(b"--") => {
                self.skip_line();
                true
            }
            L::Sql if self.peek(0) == b'#' && self.first_on_line() => {
                self.skip_line();
                true
            }
            L::Basic if self.peek(0) == b'\'' => {
                self.comment_of_basic();
                true
            }
            L::Pascal if self.peek(0) == b'{' => {
                let end = self.behind(self.at, b"}");
                self.go_to(end);
                true
            }
            L::Pascal if self.starts(b"(*") => {
                let end = self.behind(self.at + 2, b"*)");
                self.go_to(end);
                true
            }
            _ => self.comment_of_more(),
        }
    }

    /// A comment to the end of the line, or of the code in a page.
    fn line_comment(&mut self, inside_page: bool) {
        let mut end = if inside_page {
            let rest = self.data.get(self.at..).unwrap_or_default();
            let mut signs = rest.iter().zip(rest.iter().skip(1).chain([&0]));
            signs
                .position(|(sign, next)| *sign == b'\n' || (*sign == b'?' && *next == b'>'))
                .map_or(self.data.len(), |ends| self.at + ends)
        } else {
            self.end_of_line()
        };
        // A backslash at the end takes the next line into the comment (C).
        if self.language == Language::C {
            while end < self.data.len()
                && self
                    .data
                    .get(..end)
                    .map(|text| text.strip_suffix(b"\r").unwrap_or(text))
                    .is_some_and(|text| text.ends_with(b"\\"))
            {
                self.go_to(end + 1);
                end = self.end_of_line();
            }
        }
        self.go_to(end);
    }

    pub(super) fn end_of_nested(&self) -> usize {
        let mut at = self.at + 2;
        let mut depth = 1u32;
        while depth > 0 {
            match self.data.get(at..at + 2) {
                Some(b"/*") => {
                    depth = depth.saturating_add(1);
                    at += 2;
                }
                Some(b"*/") => {
                    depth -= 1;
                    at += 2;
                }
                Some(_) => at += 1,
                None => return self.data.len(),
            }
        }
        at
    }

    // ---- texts

    /// Take the letters in front of a quote off the last word (`L"..."`,
    /// `r'...'`), and say which they were.
    pub(super) fn letters_in_front(&mut self) -> Vec<u8> {
        let Some(last) = self.out.last().copied() else {
            return Vec::new();
        };
        if last.kind != Kind::Word || last.end() != self.at || last.range().len() > 3 {
            return Vec::new();
        }
        let word = self.text_of(&last).to_ascii_lowercase();
        let known: &[&[u8]] = match self.language {
            Language::C => &[b"l", b"u", b"u8", b"r", b"lr", b"ur", b"u8r"],
            Language::Python => &[
                b"r", b"u", b"b", b"f", b"t", b"br", b"rb", b"fr", b"rf", b"tr", b"rt",
            ],
            Language::Rust => &[b"r", b"b", b"br", b"c", b"cr"],
            Language::Java => &[b"s", b"f", b"raw"],
            Language::Dart | Language::R => &[b"r"],
            Language::Julia => &[b"raw"],
            Language::Sql => &[b"n", b"e", b"b", b"x", b"q", b"nq"],
            _ => &[],
        };
        if known.contains(&word.as_slice()) {
            self.out.pop();
            word
        } else {
            Vec::new()
        }
    }

    fn quoted_text(&mut self, c: u8) -> bool {
        use Language as L;
        if self.odd_text(c) {
            return true;
        }
        match (self.language, c) {
            (L::JavaScript, b'`') => {
                self.at += 1;
                self.template();
                true
            }
            (L::JavaScript | L::Ruby | L::Perl, b'/') if self.value_expected() => self.pattern(),
            (L::Go, b'`') => {
                self.quoted(1, b"`", Escape::Never, true, b"");
                true
            }
            (L::Ruby | L::Perl, b'`') => {
                self.quoted(1, b"`", Escape::Backslash, true, b"$#");
                true
            }
            (L::Rust, b'\'') => {
                // A character, or the name of a lifetime.
                if self.peek(1) == b'\\' || self.peek(2) == b'\'' {
                    self.quoted(1, b"'", Escape::Backslash, false, b"");
                } else {
                    self.at += 1;
                }
                true
            }
            (L::Rust, b'"' | b'#') => self.rust_text(),
            (L::Swift, b'"') => {
                if self.starts(b"\"\"\"") {
                    self.quoted(3, b"\"\"\"", Escape::Backslash, true, b"");
                } else {
                    self.quoted(1, b"\"", Escape::Backslash, false, b"");
                }
                true
            }
            (L::Swift, b'#') => self.raw_text_of_swift(),
            (L::C, b'"' | b'\'') => {
                let letters = self.letters_in_front();
                if c == b'"' && letters.ends_with(b"r") {
                    self.raw_text_of_c();
                } else {
                    let end = [c];
                    self.quoted(1, &end, Escape::Backslash, false, b"");
                }
                true
            }
            (L::Python, b'"' | b'\'') => {
                let letters = self.letters_in_front();
                let marks: &[u8] = if letters.contains(&b'f') { b"{" } else { b"" };
                let three = [c, c, c];
                if self.starts(&three) {
                    self.quoted(3, &three, Escape::Backslash, true, marks);
                } else {
                    let end = [c];
                    self.quoted(1, &end, Escape::Backslash, false, marks);
                }
                true
            }
            (L::CSharp, b'"' | b'\'') => {
                self.text_of_c_sharp(c);
                true
            }
            (L::JavaScript | L::Go, b'"' | b'\'') => {
                let end = [c];
                self.quoted(1, &end, Escape::Backslash, false, b"");
                true
            }
            (L::Php, b'<') if self.starts(b"<<<") => self.announced(3),
            (L::Php, b'"' | b'\'') => {
                let end = [c];
                let marks: &[u8] = if c == b'"' { b"$" } else { b"" };
                self.quoted(1, &end, Escape::Backslash, true, marks);
                true
            }
            (L::Perl | L::Ruby, b'<') if self.starts(b"<<") => self.announced(2),
            (L::Perl | L::Ruby, b'"' | b'\'') => {
                let end = [c];
                let marks: &[u8] = match (self.language, c) {
                    (_, b'\'') => b"",
                    (L::Perl, _) => b"$@",
                    _ => b"#",
                };
                self.quoted(1, &end, Escape::Backslash, true, marks);
                true
            }
            (L::Ruby, b'?') if matches!(self.peek(1), b'"' | b'\'' | b'#') => {
                self.at += 2;
                true
            }
            (L::Basic, b'"') => {
                // `$"the sum is {MD5.Create()}"` goes over lines and takes in
                // values. In `Left$("a", 1)` a bracket parts the two signs.
                let puts_in = self.before().is_some_and(|last| {
                    last.end() == self.at && last.kind == Kind::Sign && self.text_of(last) == b"$"
                });
                let marks: &[u8] = if puts_in { b"{" } else { b"" };
                self.quoted(1, b"\"", Escape::Doubled, puts_in, marks);
                true
            }
            (L::Pascal, b'\'') => {
                self.quoted(1, b"'", Escape::Doubled, false, b"");
                true
            }
            (L::Sql, b'\'' | b'"' | b'`') => {
                self.letters_in_front();
                let end = [c];
                self.quoted(1, &end, Escape::Doubled, true, b"");
                true
            }
            (L::PowerShell, b'@') if matches!(self.peek(1), b'"' | b'\'') => {
                let end = [b'\n', self.peek(1), b'@'];
                let marks: &[u8] = if self.peek(1) == b'"' { b"$" } else { b"" };
                self.quoted(2, &end, Escape::Never, true, marks);
                true
            }
            (L::PowerShell, b'\'') => {
                self.quoted(1, b"'", Escape::Doubled, true, b"");
                true
            }
            (L::PowerShell, b'"') => {
                self.quoted(1, b"\"", Escape::Backtick, true, b"$");
                true
            }
            _ => self.text_of_more(c),
        }
    }

    /// Read a text from its opening quote (`open` bytes) to its end. A quote
    /// that never ends is taken for a sign.
    pub(super) fn quoted(
        &mut self,
        open: usize,
        end: &[u8],
        escape: Escape,
        many_lines: bool,
        marks: &[u8],
    ) {
        let start = self.at + open;
        let line = self.line;
        let mut at = start;
        let mut lines = 0u32;
        let mut plain = true;
        let many_lines = many_lines && self.may_search();
        // Code whose value is put into the text: `"#{Digest::MD5.new}"`.
        let mut inside: Vec<(usize, usize, u32)> = Vec::new();
        // The place behind the last sign that was written with another one in
        // front of it: `\$` is a dollar and nothing else.
        let mut written = start;
        loop {
            let Some(c) = self.data.get(at).copied() else {
                // The end of the file: a stray quote where the text went over
                // lines.
                if lines > 0 {
                    self.in_vain = self.in_vain.saturating_add(at - start);
                    self.push(Kind::Sign, self.at, start, line, true);
                    self.at = start;
                } else {
                    self.push(Kind::Text, start, at, line, false);
                    self.go_to(at);
                }
                return;
            };
            if self
                .data
                .get(at..)
                .is_some_and(|rest| rest.starts_with(end))
            {
                let behind = at + end.len();
                let twice = matches!(escape, Escape::Doubled | Escape::Backtick)
                    && self
                        .data
                        .get(behind..)
                        .is_some_and(|rest| rest.starts_with(end));
                if twice {
                    plain = false;
                    at = behind + end.len();
                    continue;
                }
                self.push(Kind::Text, start, at, line, plain);
                self.go_to(behind);
                for (number, (from, to, line)) in inside.into_iter().enumerate() {
                    // `{one} {two}` is no declaration of `two`: a sign without a
                    // text parts them.
                    if number > 0 && matches!(self.language, Language::CSharp | Language::Swift) {
                        self.push(Kind::Sign, from, from, line, true);
                    }
                    self.code_inside(from, to, line);
                }
                return;
            }
            match c {
                // `"the sum is \(SHA256.hash(data: text))"` in Swift, and
                // `#"the sum is \#(SHA256.hash(data: text))"#`.
                b'\\' if self.opens_in_swift(at, end).is_some() => {
                    plain = false;
                    let open = self.opens_in_swift(at, end).unwrap_or(at);
                    let behind = self.end_of_inside(open, b'(');
                    if behind > open + 2 {
                        let more = self.lines_in(open, behind);
                        inside.push((open + 1, behind - 1, line.saturating_add(lines)));
                        lines = lines.saturating_add(more);
                    }
                    at = behind;
                }
                b'\\' if escape == Escape::Backslash || self.backslashes => {
                    plain = false;
                    // The text goes on in the next line.
                    if self.data.get(at + 1) == Some(&b'\r')
                        && self.data.get(at + 2) == Some(&b'\n')
                    {
                        at += 1;
                    }
                    if self.data.get(at + 1) == Some(&b'\n') {
                        lines += 1;
                    }
                    at += 2;
                    written = at;
                }
                // In the dialects of SQL that know it, `it\'s`.
                b'\\'
                    if self.language == Language::Sql
                        && self
                            .data
                            .get(at + 1..)
                            .is_some_and(|rest| rest.starts_with(end))
                        && self.data.get(at + 2).is_some_and(u8::is_ascii_alphabetic) =>
                {
                    plain = false;
                    at += 2;
                }
                b'`' if escape == Escape::Backtick => {
                    plain = false;
                    at += 2;
                    written = at;
                }
                b'\n' => {
                    lines += 1;
                    if !many_lines {
                        // Not closed on its line: the line ends it.
                        self.push(Kind::Text, start, at, line, false);
                        self.go_to(at);
                        return;
                    }
                    if lines > MOST_LINES {
                        self.in_vain = self.in_vain.saturating_add(at - start);
                        self.push(Kind::Sign, self.at, start, line, true);
                        self.at = start;
                        return;
                    }
                    at += 1;
                }
                b'{' if marks.starts_with(b"{{") => {
                    let rest = self.data.get(at..).unwrap_or_default();
                    let run = rest.iter().take_while(|c| **c == b'{').count();
                    at += run;
                    if run >= marks.len() {
                        plain = false;
                        let behind = self.end_of_inside(at - 1, b'{');
                        if behind > at + 1 {
                            let more = self.lines_in(at, behind);
                            inside.push((at, behind - 1, line.saturating_add(lines)));
                            lines = lines.saturating_add(more);
                        }
                        at = behind;
                    }
                }
                // `{{` in a text that values are put into is a brace.
                b'{' if marks == b"{" && self.data.get(at + 1) == Some(&b'{') => at += 2,
                // Escaped dollar or slash in Groovy dollar-slashy text.
                b'$' if end == b"/$" && matches!(self.data.get(at + 1), Some(b'$' | b'/')) => {
                    plain = false;
                    at += 2;
                    if self.data.get(at - 1) == Some(&b'$') && self.data.get(at) == Some(&b'{') {
                        at += 1;
                    }
                }
                // A value put in at run time, with quotes of its own.
                b'{' | b'(' | b'['
                    if marks == b"{" && c == b'{'
                        || (!marks.is_empty() && self.interpolates(at, written)) =>
                {
                    plain = false;
                    let behind = self.end_of_inside(at, c);
                    if behind > at + 2 {
                        let more = self.lines_in(at, behind);
                        inside.push((at + 1, behind - 1, line.saturating_add(lines)));
                        lines = lines.saturating_add(more);
                    }
                    at = behind;
                }
                _ => {
                    if marks.contains(&c) {
                        plain = false;
                    }
                    at += 1;
                }
            }
        }
    }

    /// Whether the bracket at a place inside a text opens code (`#{`, `${`,
    /// `$(`, in Tcl `[`, in PHP `{$`, in Perl `@{[` and `${\`). A sign in front of
    /// `written` belongs to one that is written with a backslash.
    fn interpolates(&self, at: usize, written: usize) -> bool {
        if self.quotes.as_written {
            return false;
        }
        let previous = at
            .checked_sub(1)
            .filter(|at| *at >= written)
            .and_then(|at| self.data.get(at));
        let bracket = self.data.get(at);
        let is = |mark: u8, open: u8| previous == Some(&mark) && bracket == Some(&open);
        let next = self.data.get(at + 1);
        match self.language {
            Language::Ruby | Language::Elixir => is(b'#', b'{'),
            Language::Java | Language::Dart => is(b'$', b'{'),
            Language::PowerShell | Language::Julia => is(b'$', b'('),
            Language::Tcl => bracket == Some(&b'['),
            Language::Php => bracket == Some(&b'{') && next == Some(&b'$'),
            Language::Perl => {
                is(b'@', b'{') && next == Some(&b'[') || is(b'$', b'{') && next == Some(&b'\\')
            }
            _ => false,
        }
    }

    /// The bracket of `\(`, by which a text of Swift takes in a value. A text
    /// between `#"` and `"#` has as many of these signs there too (`\#(`).
    fn opens_in_swift(&self, at: usize, end: &[u8]) -> Option<usize> {
        if self.language != Language::Swift {
            return None;
        }
        let hashes = end.iter().filter(|c| **c == b'#').count();
        let open = at + 1 + hashes;
        let between = self.data.get(at + 1..open)?;
        (between.iter().all(|c| *c == b'#') && self.data.get(open) == Some(&b'(')).then_some(open)
    }

    /// The place behind the bracket that closes the one at `at`, on the same
    /// line, or the place behind the opening one.
    fn end_of_inside(&mut self, at: usize, open: u8) -> usize {
        if !self.may_search() {
            return at + 1;
        }
        let close = closing(open);
        let mut depth = 0u32;
        let mut looked = 0;
        // A value in a text of C# 11 and of Swift can go over lines.
        let goes_on = matches!(self.language, Language::CSharp | Language::Swift);
        let rest = self.data.get(at..).unwrap_or_default();
        for (n, c) in rest.iter().take(MOST_PATTERN).enumerate() {
            if *c == open {
                depth += 1;
            } else if *c == close {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return at + n + 1;
                }
            } else if *c == b'\n' && !goes_on {
                break;
            }
            looked = n;
        }
        self.in_vain = self.in_vain.saturating_add(looked);
        at + 1
    }

    /// How many lines end in a part of the file.
    fn lines_in(&self, from: usize, to: usize) -> u32 {
        let part = self.data.get(from..to).unwrap_or_default();
        place(part.iter().filter(|c| **c == b'\n').count())
    }

    /// The tokens of code inside a text, put behind the text.
    pub(super) fn code_inside(&mut self, from: usize, to: usize, line: u32) {
        self.read_part(from, to, line, |part| part.code(false));
    }

    /// The tokens of a part of the file that is read by itself, put behind
    /// those that were read so far.
    fn read_part(
        &mut self,
        from: usize,
        to: usize,
        line: u32,
        read: impl FnOnce(&mut Splitter<'_>),
    ) {
        if self.depth >= MOST_DEPTH {
            return;
        }
        let mut inner = Splitter {
            language: self.language,
            data: self.data.get(..to).unwrap_or_default(),
            at: from,
            line,
            out: Vec::new(),
            comments: None,
            templates: Vec::new(),
            braces: 0,
            left: Vec::new(),
            searched: self.searched,
            directive: false,
            waiting: Vec::new(),
            endless: 0,
            depth: self.depth + 1,
            backslashes: self.backslashes,
            in_vain: self.in_vain,
            no_quasiquote_end: false,
            quotes: self.quotes.inside(),
        };
        read(&mut inner);
        self.in_vain = inner.in_vain;
        for token in inner.out {
            self.push(
                token.kind,
                token.start(),
                token.end(),
                token.line,
                token.plain,
            );
        }
    }

    /// The parts of a template text of JavaScript, up to its end or to the
    /// code in it.
    fn template(&mut self) {
        let start = self.at;
        let line = self.line;
        let mut at = start;
        if !self.may_search() {
            return;
        }
        loop {
            match self.data.get(at) {
                None => {
                    // Never closed: a stray quote.
                    self.in_vain = self.in_vain.saturating_add(at - start);
                    self.at = start;
                    return;
                }
                Some(b'\\') => at += 2,
                Some(b'`') => {
                    // Plain only where the whole text is one part.
                    let whole = start
                        .checked_sub(1)
                        .and_then(|before| self.data.get(before))
                        == Some(&b'`');
                    self.push(Kind::Text, start, at, line, whole);
                    self.go_to(at + 1);
                    return;
                }
                Some(b'$') if self.data.get(at + 1) == Some(&b'{') => {
                    self.push(Kind::Text, start, at, line, false);
                    self.go_to(at + 2);
                    self.templates.push(self.braces);
                    self.push(Kind::Sign, at + 1, at + 2, self.line, true);
                    return;
                }
                Some(_) => at += 1,
            }
        }
    }

    /// A pattern between slashes, on one line.
    pub(super) fn pattern(&mut self) -> bool {
        if !self.may_search() {
            return false;
        }
        let mut at = self.at + 1;
        let mut in_class = false;
        loop {
            if at - self.at > MOST_PATTERN {
                self.in_vain = self.in_vain.saturating_add(MOST_PATTERN);
                return false;
            }
            match self.data.get(at) {
                None | Some(b'\n') => {
                    self.in_vain = self.in_vain.saturating_add(at - self.at);
                    return false;
                }
                Some(b'\\') => at += 1,
                Some(b'[') => in_class = true,
                Some(b']') => in_class = false,
                Some(b'/') if !in_class => break,
                Some(_) => {}
            }
            at += 1;
        }
        self.push(Kind::Text, self.at + 1, at, self.line, false);
        self.at = at + 1;
        while self.peek(0).is_ascii_alphabetic() {
            self.at += 1;
        }
        true
    }

    fn rust_text(&mut self) -> bool {
        let letters = self.letters_in_front();
        if letters.ends_with(b"r") {
            let hashes = self
                .data
                .get(self.at..)
                .unwrap_or_default()
                .iter()
                .take_while(|c| **c == b'#')
                .count();
            if self.peek(hashes) == b'"' {
                let mut end = vec![b'"'];
                end.resize(hashes + 1, b'#');
                self.quoted(hashes + 1, &end, Escape::Never, true, b"");
                return true;
            }
        }
        if self.peek(0) == b'"' {
            self.quoted(1, b"\"", Escape::Backslash, true, b"");
            return true;
        }
        false
    }

    /// `#"..."#` and `##"..."##` of Swift: what is between them stands as it
    /// is.
    fn raw_text_of_swift(&mut self) -> bool {
        let rest = self.data.get(self.at..).unwrap_or_default();
        // One more than are read says that there are too many.
        let hashes = rest.iter().take(17).take_while(|c| **c == b'#').count();
        if hashes > 16 || self.peek(hashes) != b'"' {
            return false;
        }
        let quotes = if self.peek(hashes + 1) == b'"' && self.peek(hashes + 2) == b'"' {
            3
        } else {
            1
        };
        let mut end = vec![b'"'; quotes];
        end.resize(quotes + hashes, b'#');
        self.quoted(hashes + quotes, &end, Escape::Never, quotes == 3, b"");
        true
    }

    fn raw_text_of_c(&mut self) {
        let rest = self.data.get(self.at + 1..).unwrap_or_default();
        let name = rest.iter().take(17).position(|c| *c == b'(');
        let Some(name) = name.and_then(|n| rest.get(..n)) else {
            self.quoted(1, b"\"", Escape::Backslash, false, b"");
            return;
        };
        let mut end = vec![b')'];
        end.extend_from_slice(name);
        end.push(b'"');
        self.quoted(name.len() + 2, &end, Escape::Never, true, b"");
    }

    fn text_of_c_sharp(&mut self, c: u8) {
        if c == b'\'' {
            self.quoted(1, b"'", Escape::Backslash, false, b"");
            return;
        }
        // The signs in front: `$` puts values in, `@` reads as written.
        let mut interpolated = false;
        let mut verbatim = false;
        while let Some(last) = self.out.last() {
            if last.kind != Kind::Sign
                || last.end()
                    != self
                        .at
                        .saturating_sub(usize::from(interpolated) + usize::from(verbatim))
            {
                break;
            }
            match self.text_of(last) {
                b"$" if !interpolated => interpolated = true,
                b"@" if !verbatim => verbatim = true,
                _ => break,
            }
            self.out.pop();
        }
        // `$$"""{ "id": {{id}} }"""`: as many braces as there are dollars.
        let dollars = self
            .data
            .get(..self.at)
            .unwrap_or_default()
            .iter()
            .rev()
            .take(MOST_DOLLARS)
            .take_while(|c| **c == b'$')
            .count();
        let braces = [b'{'; MOST_DOLLARS];
        let marks = if !interpolated {
            b"".as_slice()
        } else if verbatim {
            b"{".as_slice()
        } else {
            braces.get(..dollars).unwrap_or_default()
        };
        if self.starts(b"\"\"\"") && !verbatim {
            // As many quotes as open the text end it.
            let rest = self.data.get(self.at..).unwrap_or_default();
            let quotes = rest.iter().take(64).take_while(|c| **c == b'"').count();
            let end = vec![b'"'; quotes];
            self.quoted(quotes, &end, Escape::Never, true, marks);
        } else if verbatim {
            self.quoted(1, b"\"", Escape::Doubled, true, marks);
        } else {
            self.quoted(1, b"\"", Escape::Backslash, false, marks);
        }
    }

    /// A text that begins on the next line: `<<EOT`, `<<"EOT"`, `<<~EOT`.
    fn announced(&mut self, signs: usize) -> bool {
        if self.endless > 8 {
            return false;
        }
        let mut at = self.at + signs;
        if self.language == Language::Php {
            while matches!(self.data.get(at), Some(b' ' | b'\t')) {
                at += 1;
            }
        }
        let indented = matches!(self.data.get(at), Some(b'~' | b'-'));
        if indented {
            at += 1;
        }
        let quote = self
            .data
            .get(at)
            .copied()
            .filter(|c| matches!(c, b'"' | b'\''));
        if quote.is_some() {
            at += 1;
        }
        let start = at;
        while self
            .data
            .get(at)
            .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_')
        {
            at += 1;
        }
        let name = self.data.get(start..at).unwrap_or_default();
        if name.is_empty()
            || name.first().is_some_and(u8::is_ascii_digit)
            || (quote.is_some() && self.data.get(at).copied() != quote)
            || (quote.is_none()
                && self.language != Language::Php
                && !name.first().is_some_and(u8::is_ascii_uppercase))
        {
            return false;
        }
        self.waiting.push(Waiting {
            end: name.to_vec(),
            indented,
            takes_values: quote != Some(b'\''),
            place: self.out.len(),
        });
        self.push(Kind::Text, start, at, self.line, false);
        self.at = at + usize::from(quote.is_some());
        true
    }

    /// A text between brackets that may hold brackets of the same kind, or
    /// between two equal signs. Its plain content is one text, or one for
    /// each word.
    pub(super) fn bracketed(&mut self, words: bool) {
        let open = self.peek(0);
        let close = closing(open);
        let start = self.at + 1;
        let mut at = start;
        let mut depth = 1u32;
        let mut plain = true;
        let allowed = self.may_search();
        loop {
            match self.data.get(at).copied().filter(|_| allowed) {
                None => {
                    self.in_vain = self.in_vain.saturating_add(at - start);
                    self.push(Kind::Sign, self.at, start, self.line, true);
                    self.at = start;
                    return;
                }
                Some(b'\\') => {
                    plain = false;
                    at += 2;
                    continue;
                }
                Some(c) if c == close => {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                Some(c) if c == open => depth += 1,
                Some(b'$' | b'@' | b'#') => plain = false,
                Some(_) => {}
            }
            at += 1;
        }
        if words {
            let mut from = start;
            while from < at {
                let rest = self.data.get(from..at).unwrap_or_default();
                let blank = rest.iter().take_while(|c| c.is_ascii_whitespace()).count();
                let word = rest
                    .iter()
                    .skip(blank)
                    .take_while(|c| !c.is_ascii_whitespace())
                    .count();
                if word > 0 {
                    self.push(
                        Kind::Text,
                        from + blank,
                        from + blank + word,
                        self.line,
                        true,
                    );
                }
                from += (blank + word).max(1);
            }
        } else {
            self.push(Kind::Text, start, at, self.line, plain);
        }
        self.go_to(at + 1);
    }

    /// The words of Perl that quote what follows: `q(...)`, `qw(...)`,
    /// `m{...}`, `s/.../.../`. The word stands from `start` to here.
    fn quote_words(&mut self, start: usize) -> bool {
        let word = self.data.get(start..self.at).unwrap_or_default();
        let parts = match word {
            b"q" | b"qq" | b"qw" | b"qr" | b"m" => 1,
            b"s" | b"tr" | b"y" => 2,
            _ => return false,
        };
        let words = word == b"qw";
        // `$h{s}`, `s => 1`, `->y(`: a name.
        if self
            .before()
            .is_some_and(|last| matches!(self.text_of(last), b">" | b"{" | b"sub" | b"&"))
            && self.peek(0) == b'}'
        {
            return false;
        }
        if self
            .before()
            .is_some_and(|last| matches!(self.text_of(last), b">" | b"sub" | b"&" | b"-"))
        {
            return false;
        }
        let blanks = self
            .data
            .get(self.at..)
            .unwrap_or_default()
            .iter()
            .take_while(|c| matches!(c, b' ' | b'\t'))
            .count();
        let quote = self.peek(blanks);
        if quote == 0
            || quote.is_ascii_alphanumeric()
            || quote.is_ascii_whitespace()
            || matches!(
                quote,
                b'_' | b'='
                    | b','
                    | b';'
                    | b')'
                    | b'}'
                    | b'$'
                    | b'-'
                    | b'.'
                    | b'?'
                    | b':'
                    | b'&'
                    | b'*'
            )
            || (quote == b'#' && blanks > 0)
        {
            return false;
        }
        self.at += blanks;
        self.bracketed(words);
        if parts == 2 {
            // The second part: in brackets of its own, or up to the next sign.
            if closing(quote) == quote {
                self.at = self.at.saturating_sub(1);
            } else {
                while self.peek(0).is_ascii_whitespace() {
                    let next = self.at + 1;
                    self.go_to(next);
                }
            }
            if self.at < self.data.len() {
                self.bracketed(false);
                self.out.pop();
            }
        }
        while self.peek(0).is_ascii_alphabetic() && word != b"q" && !words && word != b"qq" {
            self.at += 1;
        }
        true
    }

    // ---- languages with a form of their own

    /// PHP: the code stands between `<?php` and `?>`. A text without them is
    /// read as code. Gives the places of what stands outside.
    fn php(&mut self) -> Vec<Range<usize>> {
        let mut outside = Vec::new();
        let has_marks = crate::parse::pem::find(self.data, b"<?").is_some();
        if !has_marks {
            self.code(false);
            return outside;
        }
        while self.at < self.data.len() {
            let next = self.behind(self.at, b"<?");
            outside.push(self.at..next);
            self.go_to(next);
            if self.starts(b"xml") {
                continue;
            }
            if self.starts(b"php") {
                self.at += 3;
            } else if self.peek(0) == b'=' {
                self.at += 1;
            }
            self.code(true);
        }
        outside
    }

    /// Leave out a line of COBOL with the sign of a comment in column 7.
    fn cobol_comment(&mut self) {
        let area = self.data.get(self.at..self.at + 7).unwrap_or_default();
        if matches!(area.last(), Some(b'*' | b'/')) && area.len() == 7 && !area.contains(&b'\n') {
            self.skip_line();
        }
    }

    /// COBOL: a comment has a sign in column 7, or `*>` in front of it.
    fn cobol(&mut self) {
        self.cobol_comment();
        while self.at < self.data.len() {
            let c = self.peek(0);
            match c {
                b'\n' => {
                    self.push(Kind::LineEnd, self.at, self.at, self.line, true);
                    self.at += 1;
                    self.line = self.line.saturating_add(1);
                    self.cobol_comment();
                }
                b'*' if self.first_on_line() || self.peek(1) == b'>' => self.skip_line(),
                b' ' | b'\t' | b'\r' => self.at += 1,
                b'"' | b'\'' => {
                    let end = [c];
                    self.quoted(1, &end, Escape::Doubled, false, b"");
                }
                _ if c.is_ascii_alphanumeric() || c == b'_' || c >= 0x80 => {
                    let start = self.at;
                    while self.peek(0).is_ascii_alphanumeric()
                        || matches!(self.peek(0), b'-' | b'_')
                        || self.peek(0) >= 0x80
                    {
                        self.at += 1;
                    }
                    self.push(Kind::Word, start, self.at, self.line, true);
                }
                _ => self.sign(c),
            }
        }
    }

    /// Shell: words between blanks, with the commands inside `$(...)`.
    /// `until`: the sign that ends the command inside a word.
    fn shell(&mut self, until: Option<u8>) {
        while self.at < self.data.len() {
            let c = self.peek(0);
            if until == Some(c) {
                self.push(Kind::Sign, self.at, self.at, self.line, true);
                self.at += 1;
                return;
            }
            match c {
                b'\n' => {
                    self.push(Kind::LineEnd, self.at, self.at, self.line, true);
                    self.at += 1;
                    self.line = self.line.saturating_add(1);
                    if !self.waiting.is_empty() {
                        self.waiting_texts();
                    }
                }
                b' ' | b'\t' | b'\r' => self.at += 1,
                b'\\' if matches!(self.peek(1), b'\n' | b'\r') => {
                    let next = self.behind(self.at, b"\n");
                    self.go_to(next);
                }
                b'#' => self.skip_line(),
                // The word behind it is the text itself, and no end of one.
                b'<' if self.starts(b"<<<") => {
                    for _ in 0..3 {
                        self.sign(c);
                    }
                }
                b'<' if self.starts(b"<<") => {
                    let blanks = self
                        .data
                        .get(self.at + 2..)
                        .unwrap_or_default()
                        .iter()
                        .take_while(|c| **c == b' ')
                        .count();
                    if !self.announced_in_shell(blanks) {
                        self.sign(c);
                    }
                }
                b';' | b'|' | b'&' | b'(' | b')' | b'<' | b'>' => self.sign(c),
                b'{' | b'}' if self.peek(1).is_ascii_whitespace() => self.sign(c),
                _ => self.shell_word(until),
            }
        }
    }

    fn announced_in_shell(&mut self, blanks: usize) -> bool {
        if self.endless > 8 {
            return false;
        }
        let mut at = self.at + 2 + blanks;
        let indented = self.data.get(at) == Some(&b'-');
        if indented {
            at += 1;
        }
        let quoted = matches!(self.data.get(at), Some(b'"' | b'\'' | b'\\'));
        if quoted {
            at += 1;
        }
        let start = at;
        while self
            .data
            .get(at)
            .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_')
        {
            at += 1;
        }
        let name = self.data.get(start..at).unwrap_or_default();
        if name.is_empty() || name.first().is_some_and(u8::is_ascii_digit) {
            return false;
        }
        self.waiting.push(Waiting {
            end: name.to_vec(),
            indented,
            takes_values: !quoted,
            place: self.out.len(),
        });
        self.at = at;
        if matches!(self.peek(0), b'"' | b'\'') {
            self.at += 1;
        }
        true
    }

    /// The commands whose output is put into a text without quotes around it.
    /// A quote in it is a sign like any other.
    fn values_in_shell(&mut self) {
        while self.at < self.data.len() {
            match self.peek(0) {
                b'\\' => {
                    let next = self.at + 2;
                    self.go_to(next);
                }
                b'$' if self.peek(1) == b'(' => {
                    self.at += 2;
                    self.command_inside(b')');
                }
                b'`' => {
                    self.at += 1;
                    self.command_inside(b'`');
                }
                _ => {
                    let next = self.at + 1;
                    self.go_to(next);
                }
            }
        }
        self.push(Kind::LineEnd, self.at, self.at, self.line, true);
    }

    /// Whether the command that gets the text announced behind this many
    /// tokens runs it: `sh <<EOF`, `ssh host <<EOF`, `cat <<EOF | sh`.
    fn runs_its_input(&self, place: usize) -> bool {
        let is_sign = |at: usize, signs: &[&[u8]]| {
            self.out.get(at).is_some_and(|token| {
                token.kind == Kind::Sign && signs.contains(&self.text_of(token))
            })
        };
        // `>&2` and `&> file` say where the output goes.
        let ends = |at: usize| match self.out.get(at).map(|token| token.kind) {
            None | Some(Kind::LineEnd) => true,
            Some(Kind::Sign) => {
                is_sign(at, &[b";", b"|", b"(", b")", b"{", b"}"])
                    || is_sign(at, &[b"&"])
                        && !is_sign(at + 1, &[b">"])
                        && !at
                            .checked_sub(1)
                            .is_some_and(|at| is_sign(at, &[b">", b"<"]))
            }
            _ => false,
        };
        let mut from = place;
        while let Some(before) = from.checked_sub(1).filter(|at| !ends(*at)) {
            if place - before > MOST_OF_COMMAND {
                return false;
            }
            from = before;
        }
        loop {
            let to = (from.max(place)..self.out.len())
                .take(MOST_OF_COMMAND)
                .find(|at| ends(*at))
                .unwrap_or(self.out.len());
            let mut words: Vec<&[u8]> = Vec::new();
            let mut to_a_file = false;
            for at in from..to {
                let Some(token) = self.out.get(at) else {
                    break;
                };
                if token.kind == Kind::Sign {
                    to_a_file = true;
                } else if !std::mem::take(&mut to_a_file) {
                    let text = self.text_of(token);
                    // The number in `2>file`
                    let of_an_output = text.iter().all(u8::is_ascii_digit)
                        && is_sign(at + 1, &[b">", b"<"])
                        && self.out.get(at + 1).map(Token::start) == Some(token.end());
                    if !of_an_output {
                        words.push(text);
                    }
                }
            }
            if takes_commands(&words, 0) {
                return true;
            }
            // `cat <<EOF | sh`
            if !is_sign(to, &[b"|"]) || is_sign(to + 1, &[b"|"]) {
                return false;
            }
            from = to + 1;
        }
    }

    /// One word of a command. Quotes around the whole word are taken off.
    fn shell_word(&mut self, until: Option<u8>) {
        let start = self.at;
        let line = self.line;
        let mut plain = true;
        // The commands inside the word are read after it.
        while self.at < self.data.len() {
            let c = self.peek(0);
            if until == Some(c) {
                break;
            }
            match c {
                b' ' | b'\t' | b'\r' | b'\n' | b';' | b'|' | b'&' | b'(' | b')' | b'<' | b'>' => {
                    break
                }
                b'\'' => {
                    let end = self.behind(self.at + 1, b"'");
                    self.go_to(end);
                }
                b'"' => {
                    self.at += 1;
                    plain &= self.double_quotes(start);
                }
                b'$' if self.peek(1) == b'\'' => plain &= self.dollar_quote(),
                b'$' if self.peek(1) == b'(' => {
                    plain = false;
                    self.at += 2;
                    self.command_inside(b')');
                }
                b'`' if until != Some(b'`') => {
                    plain = false;
                    self.at += 1;
                    self.command_inside(b'`');
                }
                b'\\' => {
                    plain = false;
                    let next = self.at + 2;
                    self.go_to(next);
                }
                b'$' => {
                    plain = false;
                    self.at += 1;
                }
                _ => self.at += 1,
            }
        }
        if self.at == start {
            self.at += 1;
        }
        let end = self.at.min(self.data.len());
        let text = self.data.get(start..end).unwrap_or_default();
        let quote = text.first().copied().filter(|c| matches!(c, b'"' | b'\''));
        let whole = quote.is_some_and(|quote| {
            text.len() > 1
                && text.last() == Some(&quote)
                && text.iter().filter(|c| **c == quote).count() == 2
        });
        if whole {
            self.push(Kind::Text, start + 1, end - 1, line, plain);
        } else {
            self.push(Kind::Word, start, end, line, plain);
        }
    }

    /// The commands of `$(...)` in a word, between two signs.
    fn command_inside(&mut self, end: u8) {
        if self.depth >= MOST_DEPTH {
            return;
        }
        self.depth += 1;
        self.push(Kind::Sign, self.at - 1, self.at, self.line, true);
        self.shell(Some(end));
        self.depth -= 1;
    }

    /// The rest of a text in double quotes. Whether nothing is put into it at
    /// run time.
    fn double_quotes(&mut self, _start: usize) -> bool {
        let mut plain = true;
        while self.at < self.data.len() {
            match self.peek(0) {
                b'"' => {
                    self.at += 1;
                    return plain;
                }
                b'\\' => {
                    plain = false;
                    let next = self.at + 2;
                    self.go_to(next);
                }
                b'$' if self.peek(1) == b'(' => {
                    plain = false;
                    self.at += 2;
                    self.command_inside(b')');
                }
                b'`' => {
                    plain = false;
                    self.at += 1;
                    self.command_inside(b'`');
                }
                c => {
                    if c == b'$' {
                        plain = false;
                    }
                    let next = self.at + 1;
                    self.go_to(next);
                }
            }
        }
        plain
    }
}
