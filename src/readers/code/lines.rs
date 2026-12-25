//! Splits programs whose lines have an order of their own: RPG, PL/I, REXX
//! and the assembler of the mainframe.
//!
//! What stands in a comment, in the columns for remarks or in those for the
//! numbers of the lines is left out. Numbers are words here, as in COBOL.

use super::split::{Escape, Kind, Splitter};

impl Splitter<'_> {
    /// A name or a number, with the signs that names have in the language.
    fn name_with(&mut self, signs: &[u8]) {
        let start = self.at;
        while self.peek(0).is_ascii_alphanumeric()
            || self.peek(0) >= 0x80
            || signs.contains(&self.peek(0))
        {
            self.at += 1;
        }
        self.push(Kind::Word, start, self.at, self.line, true);
    }

    /// A text between quotes. `X'00'` and `'00'X` are no texts: the letter in
    /// front of the quote or behind it says so.
    fn text_or_bits(&mut self, letter_behind: bool) {
        let quote = self.peek(0);
        let glued = self
            .at
            .checked_sub(1)
            .and_then(|before| self.data.get(before))
            .is_some_and(u8::is_ascii_alphanumeric);
        self.quoted(1, &[quote], Escape::Doubled, false, b"");
        let behind = letter_behind && self.peek(0).is_ascii_alphabetic();
        if behind {
            while self.peek(0).is_ascii_alphanumeric() {
                self.at += 1;
            }
        }
        if behind || (glued && !letter_behind) {
            if let Some(last) = self.out.last_mut() {
                last.kind = Kind::Number;
            }
        }
    }

    fn end_line(&mut self) {
        let end = self.end_of_line();
        self.push(Kind::LineEnd, end, end, self.line, true);
        self.go_to(end.saturating_add(1));
    }

    // ---- RPG

    /// RPG. With `**FREE` on the first line the code begins in column 1. Else
    /// column 6 says the kind of a line, a sign in column 7 a comment or an
    /// order to the compiler, and behind column 80 stands a comment.
    pub(super) fn rpg(&mut self) {
        let free = self
            .data
            .get(..6)
            .is_some_and(|start| start.eq_ignore_ascii_case(b"**FREE"));
        if free {
            self.end_line();
        }
        // Whether a text goes on behind the line, with `+` or `-` at its end.
        let mut goes_on = false;
        while self.at < self.data.len() {
            let start = self.at;
            let mut stop = self.end_of_line();
            let order = free && {
                let line = self.data.get(start..stop).unwrap_or_default();
                let line = line.trim_ascii_start();
                line.first() == Some(&b'/') && line.get(1).is_some_and(u8::is_ascii_alphabetic)
            };
            if order {
                self.end_line();
                continue;
            }
            if !free {
                stop = stop.min(start + 80);
                let line = self.data.get(start..stop).unwrap_or_default();
                if matches!(line.get(6), Some(b'*' | b'/' | b'+')) {
                    self.end_line();
                    continue;
                }
                if let Some(
                    b'H' | b'F' | b'D' | b'P' | b'I' | b'C' | b'O' | b'h' | b'f' | b'd' | b'p'
                    | b'i' | b'c' | b'o',
                ) = line.get(5)
                {
                    self.push(Kind::Word, start + 5, start + 6, self.line, true);
                    self.at = start + 6;
                }
            }
            if goes_on {
                let line = self.data.get(self.at..stop).unwrap_or_default();
                goes_on = false;
                match line.iter().position(|c| *c == b'\'') {
                    Some(quote) => self.at += quote + 1,
                    None => {
                        goes_on = matches!(line.trim_ascii_end().last(), Some(b'+' | b'-'));
                        self.at = stop;
                    }
                }
            }
            while self.at < stop {
                match self.peek(0) {
                    b' ' | b'\t' | b'\r' => self.at += 1,
                    b'/' if self.peek(1) == b'/' => break,
                    b'\'' => {
                        let begin = self.at;
                        self.text_or_bits(false);
                        let text = self.data.get(begin + 1..self.at).unwrap_or_default();
                        goes_on = self.data.get(self.at).is_none_or(|c| *c == b'\n')
                            && matches!(text.trim_ascii_end().last(), Some(b'+' | b'-'));
                    }
                    c if c.is_ascii_alphanumeric() || c >= 0x80 || b"_#$@".contains(&c) => {
                        let begin = self.at;
                        self.name_with(b"_#$@");
                        // `dcl-ds`, `end-ds`, `ctl-opt` are one word.
                        let word = self.data.get(begin..self.at).unwrap_or_default();
                        let order = [&b"dcl"[..], b"end", b"ctl"]
                            .iter()
                            .any(|start| word.eq_ignore_ascii_case(start));
                        if order && self.peek(0) == b'-' && self.peek(1).is_ascii_alphabetic() {
                            self.out.pop();
                            self.at = begin;
                            self.name_with(b"_#$@-");
                        }
                    }
                    c => self.sign(c),
                }
            }
            self.end_line();
        }
    }

    // ---- PL/I

    /// PL/I: a semicolon ends a statement, and the numbers of the lines stand
    /// in the columns 73 to 80.
    pub(super) fn pli(&mut self) {
        while self.at < self.data.len() {
            match self.peek(0) {
                b'\n' => {
                    self.at += 1;
                    self.line = self.line.saturating_add(1);
                }
                b'/' if self.peek(1) == b'*' => {
                    let end = self.behind(self.at + 2, b"*/");
                    self.go_to(end);
                }
                b'\'' | b'"' => self.text_or_bits(true),
                c if c.is_ascii_digit() && self.is_line_number() => self.skip_line(),
                c if c.is_ascii_alphanumeric() || c >= 0x80 || b"_#$@".contains(&c) => {
                    self.name_with(b"_#$@");
                }
                c if c <= b' ' => self.at += 1,
                c => self.sign(c),
            }
        }
    }

    /// Whether eight digits stand here in the columns 73 to 80, and nothing
    /// behind them.
    fn is_line_number(&self) -> bool {
        let line = self
            .at
            .checked_sub(72)
            .and_then(|start| self.data.get(start..self.at + 8));
        let begins = self
            .at
            .checked_sub(72)
            .is_some_and(|start| start == 0 || self.data.get(start - 1) == Some(&b'\n'));
        begins
            && line.is_some_and(|line| {
                !line.contains(&b'\n')
                    && line
                        .get(72..)
                        .is_some_and(|number| number.iter().all(u8::is_ascii_digit))
            })
            && matches!(self.peek(8), b'\n' | b'\r' | 0)
    }

    // ---- REXX

    /// REXX: a line is a clause, and one with a comma at its end goes on.
    pub(super) fn rexx(&mut self) {
        while self.at < self.data.len() {
            match self.peek(0) {
                b'\n' => {
                    let goes_on = self
                        .out
                        .last()
                        .is_some_and(|last| last.kind == Kind::Sign && self.text_of(last) == b",");
                    if goes_on {
                        self.out.pop();
                    } else {
                        self.push(Kind::LineEnd, self.at, self.at, self.line, true);
                    }
                    self.at += 1;
                    self.line = self.line.saturating_add(1);
                }
                b';' => {
                    self.push(Kind::LineEnd, self.at, self.at, self.line, true);
                    self.at += 1;
                }
                b'/' if self.peek(1) == b'*' => {
                    let end = self.end_of_nested();
                    self.go_to(end);
                }
                b'\'' | b'"' => {
                    self.text_or_bits(false);
                    // `'01'x`, `'0101'b`: bits, where no name begins.
                    let bits = matches!(self.peek(0), b'x' | b'X' | b'b' | b'B')
                        && !(self.peek(1).is_ascii_alphanumeric()
                            || b"_.!?".contains(&self.peek(1)));
                    if bits {
                        self.at += 1;
                        if let Some(last) = self.out.last_mut() {
                            last.kind = Kind::Number;
                        }
                    }
                }
                c if c.is_ascii_alphanumeric() || c >= 0x80 || b"_.!?@#$".contains(&c) => {
                    self.name_with(b"_.!?@#$");
                }
                c if c <= b' ' => self.at += 1,
                c => self.sign(c),
            }
        }
    }

    // ---- the assembler of the mainframe

    /// The assembler of the mainframe (HLASM): a name from column 1 on, the
    /// operation, its operands up to a blank, and then remarks. A sign in
    /// column 72 takes the statement on to column 16 of the next line, and
    /// the columns behind it hold numbers of lines.
    pub(super) fn assembler(&mut self) {
        while self.at < self.data.len() {
            if self.peek(0) == b'*' || (self.peek(0) == b'.' && self.peek(1) == b'*') {
                self.end_line();
                continue;
            }
            let mut start = self.at;
            let mut stop = self.end_of_line().min(start + 71);
            // The name and the operation.
            for _ in 0..2 {
                while self.at < stop && self.peek(0) <= b' ' {
                    self.at += 1;
                }
                let first = self.at == start;
                while self.at < stop && self.peek(0) > b' ' {
                    match self.peek(0) {
                        c if c.is_ascii_alphanumeric() || c >= 0x80 || b"_#$@".contains(&c) => {
                            self.name_with(b"_#$@");
                        }
                        c => self.sign(c),
                    }
                }
                if !first {
                    break;
                }
            }
            while self.at < stop && self.peek(0) <= b' ' {
                self.at += 1;
            }
            // The operands, over the lines that go on.
            let mut remarks = false;
            for _ in 0..MOST_CONTINUED {
                if !remarks {
                    remarks = self.operands_of_assembler(stop);
                }
                let goes_on = self
                    .data
                    .get(start + 71)
                    .filter(|_| self.end_of_line_from(start) > start + 71)
                    .is_some_and(|c| *c > b' ');
                if !goes_on {
                    break;
                }
                self.go_to(start);
                let next = self.end_of_line().saturating_add(1);
                self.go_to(next);
                start = self.at;
                stop = self.end_of_line().min(start + 71);
                self.at = stop.min(start + 15);
            }
            self.at = start;
            self.end_line();
        }
    }

    fn end_of_line_from(&self, start: usize) -> usize {
        self.data
            .get(start..)
            .and_then(|rest| rest.iter().position(|c| *c == b'\n'))
            .map_or(self.data.len(), |n| start + n)
    }

    /// The operands on one line. Whether they end there: a blank behind
    /// anything but a comma.
    fn operands_of_assembler(&mut self, stop: usize) -> bool {
        while self.at < stop {
            match self.peek(0) {
                c if c <= b' ' => {
                    return !self
                        .out
                        .last()
                        .is_some_and(|last| last.kind == Kind::Sign && self.text_of(last) == b",");
                }
                b'\'' if self.is_attribute() => self.at += 1,
                b'\'' => {
                    let kind = self
                        .out
                        .last()
                        .filter(|last| last.kind == Kind::Word && last.end() == self.at)
                        .map(|last| self.text_of(last).to_ascii_uppercase());
                    self.quoted(1, b"'", Escape::Doubled, false, b"");
                    // `C'...'`, `CL8'...'` are texts, `X'00'` and `F'1'` not.
                    let bits = kind.is_some_and(|kind| {
                        let digits = kind.iter().take_while(|c| c.is_ascii_digit()).count();
                        kind.get(digits) != Some(&b'C')
                    });
                    if bits {
                        if let Some(last) = self.out.last_mut() {
                            last.kind = Kind::Number;
                        }
                    }
                }
                c if c.is_ascii_alphanumeric() || c >= 0x80 || b"_#$@".contains(&c) => {
                    self.name_with(b"_#$@");
                }
                c => self.sign(c),
            }
        }
        false
    }

    /// `L'NAME`, `T'&PARM`: a quote that begins no text.
    fn is_attribute(&self) -> bool {
        let letter = |back: usize| {
            self.at
                .checked_sub(back)
                .and_then(|at| self.data.get(at))
                .copied()
                .unwrap_or(b' ')
        };
        b"LTKNSIDO".contains(&letter(1).to_ascii_uppercase())
            && !letter(2).is_ascii_alphanumeric()
            && (self.peek(1).is_ascii_alphabetic() || b"&@#$_*=".contains(&self.peek(1)))
    }
}

/// The most lines of one statement of the assembler.
const MOST_CONTINUED: usize = 400;
