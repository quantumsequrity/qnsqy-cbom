//! The comments and texts of Lua, Tcl, Dart, Erlang, Elixir, R, Julia,
//! Haskell, Ada and ABAP.
//!
//! Each language has its own signs for both, and in some of them one sign
//! means two things: `'` opens a character in Ada, Julia and Haskell and is
//! part of a name or an operator elsewhere, and `"` begins a comment in ABAP.

use super::split::{Escape, Kind, Splitter};
use super::Language;

/// The signs that names of Haskell's operators are made of: `-->` is one of
/// them and no comment.
const SIGNS_OF_HASKELL: &[u8] = b"!#$%&*+./<=>?@\\^|~:";

impl Splitter<'_> {
    /// Leave out a comment. Returns false where none begins.
    pub(super) fn comment_of_more(&mut self) -> bool {
        use Language as L;
        let c = self.peek(0);
        match self.language() {
            L::Lua if c == b'-' && self.peek(1) == b'-' => {
                match self.long_bracket(self.at + 2) {
                    Some(level) => {
                        let end = self.end_of_long(self.at + 4 + level, level);
                        self.go_to(end);
                    }
                    None => self.skip_line(),
                }
                true
            }
            L::Tcl if c == b'#' && self.a_command_starts() => {
                // A backslash at the end takes the next line into the comment.
                loop {
                    self.skip_line();
                    let goes_on = self
                        .data
                        .get(..self.at)
                        .map(|text| text.strip_suffix(b"\r").unwrap_or(text))
                        .is_some_and(|text| text.ends_with(b"\\"));
                    if !goes_on || self.at >= self.data.len() {
                        break;
                    }
                    self.go_to(self.at + 1);
                }
                true
            }
            L::Erlang if c == b'%' => {
                self.skip_line();
                true
            }
            L::Julia if c == b'#' && self.peek(1) == b'=' => {
                let end = self.end_of_pairs(b"#=", b"=#");
                self.go_to(end);
                true
            }
            L::Elixir | L::R | L::Julia if c == b'#' => {
                self.skip_line();
                true
            }
            L::Haskell if c == b'{' && self.peek(1) == b'-' => {
                let end = self.end_of_pairs(b"{-", b"-}");
                self.go_to(end);
                true
            }
            L::Haskell if c == b'-' && self.peek(1) == b'-' => {
                let mut behind = self.at;
                while self.data.get(behind) == Some(&b'-') {
                    behind += 1;
                }
                let an_operator = |c: Option<&u8>| c.is_some_and(|c| SIGNS_OF_HASKELL.contains(c));
                let before = self.at.checked_sub(1).and_then(|at| self.data.get(at));
                if an_operator(self.data.get(behind)) || an_operator(before) {
                    self.at = behind;
                } else {
                    self.skip_line();
                }
                true
            }
            L::Ada if c == b'-' && self.peek(1) == b'-' => {
                self.skip_line();
                true
            }
            L::Abap if c == b'"' || (c == b'*' && self.starts_line()) => {
                self.skip_line();
                true
            }
            L::Dart if c == b'/' && self.peek(1) == b'/' => {
                self.skip_line();
                true
            }
            L::Dart if c == b'/' && self.peek(1) == b'*' => {
                let end = self.end_of_nested();
                self.go_to(end);
                true
            }
            _ => false,
        }
    }

    /// Read a text. Returns false where none begins.
    pub(super) fn text_of_more(&mut self, c: u8) -> bool {
        use Language as L;
        let previous = self.at.checked_sub(1).and_then(|at| self.data.get(at));
        let behind_a_value = previous.is_some_and(|c| {
            c.is_ascii_alphanumeric() || matches!(c, b'_' | b')' | b']' | b'}' | b'\'' | b'.')
        });
        let one = [c];
        let three = [c, c, c];
        let is_three = self.peek(1) == c && self.peek(2) == c;
        match (self.language(), c) {
            (L::Lua, b'[') => {
                let Some(level) = self.long_bracket(self.at) else {
                    return false;
                };
                let start = self.at + 2 + level;
                let end = self.end_of_long(start, level);
                let line = self.line;
                self.push(
                    Kind::Text,
                    start,
                    end.saturating_sub(2 + level).max(start),
                    line,
                    true,
                );
                self.go_to(end);
                true
            }
            (L::R, b'"') if !self.letters_in_front().is_empty() => {
                let mut open = 1;
                while self.peek(open) == b'-' {
                    open += 1;
                }
                let close = match self.peek(open) {
                    b'(' => b')',
                    b'[' => b']',
                    b'{' => b'}',
                    _ => {
                        self.quoted(1, &one, Escape::Backslash, true, b"");
                        return true;
                    }
                };
                let mut end = Vec::with_capacity(open + 1);
                end.push(close);
                end.resize(open, b'-');
                end.push(c);
                self.quoted(open + 1, &end, Escape::Never, true, b"");
                true
            }
            (L::Lua | L::R, b'"' | b'\'') => {
                self.quoted(1, &one, Escape::Backslash, self.is_r(), b"");
                true
            }
            (L::R, b'`') => {
                self.quoted(1, &one, Escape::Never, false, b"");
                true
            }
            // A sign that is written with a backslash is only a sign.
            (L::Tcl, b'\\') => {
                self.at += 2;
                true
            }
            (L::Tcl, b'"') => {
                let opens = previous.is_none_or(|c| {
                    c.is_ascii_whitespace() || matches!(c, b'[' | b'{' | b'(' | b';')
                });
                if opens && !matches!(self.peek(1), b'}' | b']') {
                    self.quoted(1, &one, Escape::Backslash, true, b"$");
                } else {
                    self.at += 1;
                }
                true
            }
            // `$"` is a character.
            (L::Erlang, b'$') => {
                self.at += if self.peek(1) == b'\\' { 3 } else { 2 };
                true
            }
            (L::Erlang, b'"') if is_three => {
                self.quoted(3, &three, Escape::Never, true, b"");
                true
            }
            (L::Erlang, b'"' | b'\'') => {
                self.quoted(1, &one, Escape::Backslash, c == b'"', b"");
                true
            }
            (L::Elixir, b'?')
                if !behind_a_value && matches!(self.peek(1), b'"' | b'\'' | b'#' | b'\\') =>
            {
                self.at += if self.peek(1) == b'\\' { 3 } else { 2 };
                true
            }
            (L::Elixir, b'~') if self.peek(1).is_ascii_alphabetic() => {
                self.sigil();
                true
            }
            (L::Elixir, b'"' | b'\'') if is_three => {
                self.quoted(3, &three, Escape::Backslash, true, b"#");
                true
            }
            (L::Elixir, b'"' | b'\'') => {
                self.quoted(1, &one, Escape::Backslash, true, b"#");
                true
            }
            (L::Julia, b'"' | b'`') => {
                let marks: &[u8] = if self.letters_in_front().is_empty() {
                    b"$"
                } else {
                    b""
                };
                if is_three {
                    self.quoted(3, &three, Escape::Backslash, true, marks);
                } else {
                    self.quoted(1, &one, Escape::Backslash, true, marks);
                }
                true
            }
            // Behind a value it is an operator, or part of a name.
            (L::Julia, b'\'') if !behind_a_value => {
                self.quoted(1, &one, Escape::Backslash, false, b"");
                true
            }
            (L::Haskell, b'[') if !self.no_quasiquote_end => {
                let mut bar = self.at + 1;
                while self
                    .data
                    .get(bar)
                    .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'\''))
                {
                    bar += 1;
                }
                let name = self.data.get(self.at + 1..bar).unwrap_or_default();
                if name.is_empty()
                    || matches!(name, b"e" | b"d" | b"p" | b"t")
                    || self.data.get(bar) != Some(&b'|')
                {
                    return false;
                }
                // Without a closing delimiter it may be a list comprehension.
                // Never search the same suffix for a missing delimiter again.
                let rest = self.data.get(bar + 1..).unwrap_or_default();
                let Some(end) = crate::parse::pem::find(rest, b"|]") else {
                    self.no_quasiquote_end = true;
                    return false;
                };
                let end = bar + 1 + end;
                self.push(Kind::Text, bar + 1, end, self.line, true);
                self.go_to(end + 2);
                true
            }
            (L::Haskell, b'\'') => {
                if self.peek(1) == b'\\' || self.peek(2) == b'\'' {
                    self.quoted(1, &one, Escape::Backslash, false, b"");
                } else {
                    self.at += 1;
                }
                true
            }
            (L::Haskell, b'"') => {
                self.quoted(1, &one, Escape::Backslash, false, b"");
                true
            }
            (L::Ada, b'"') => {
                self.quoted(1, &one, Escape::Doubled, false, b"");
                true
            }
            (L::Ada, b'\'') => {
                // A character, or an attribute (`Text'Length`).
                let character = self.peek(2) == b'\'' && !behind_a_value;
                self.at += if character { 3 } else { 1 };
                true
            }
            (L::Abap, b'\'' | b'`') => {
                self.quoted(1, &one, Escape::Doubled, false, b"");
                true
            }
            (L::Abap, b'|') => {
                self.quoted(1, &one, Escape::Backslash, false, b"{");
                true
            }
            (L::Dart, b'"' | b'\'') => {
                let raw = self.letters_in_front().ends_with(b"r");
                let (escape, marks): (Escape, &[u8]) = if raw {
                    (Escape::Never, b"")
                } else {
                    (Escape::Backslash, b"$")
                };
                if is_three {
                    self.quoted(3, &three, escape, true, marks);
                } else {
                    self.quoted(1, &one, escape, false, marks);
                }
                true
            }
            _ => false,
        }
    }

    fn is_r(&self) -> bool {
        self.language() == Language::R
    }

    /// Whether a command of Tcl can start here.
    fn a_command_starts(&self) -> bool {
        self.data
            .get(..self.at)
            .unwrap_or_default()
            .iter()
            .rev()
            .find(|c| !matches!(c, b' ' | b'\t' | b'\r'))
            .is_none_or(|c| matches!(c, b'\n' | b';' | b'{' | b'['))
    }

    /// `[[`, `[==[` of Lua: the number of `=` in the bracket at a place.
    fn long_bracket(&self, at: usize) -> Option<usize> {
        let rest = self.data.get(at..)?.strip_prefix(b"[")?;
        let level = rest.iter().take(64).take_while(|c| **c == b'=').count();
        (rest.get(level) == Some(&b'[')).then_some(level)
    }

    /// The place behind `]==]`, or the end of the file.
    fn end_of_long(&self, from: usize, level: usize) -> usize {
        let mut end = vec![b']'];
        end.resize(level + 1, b'=');
        end.push(b']');
        self.behind(from, &end)
    }

    /// The place behind a comment that can hold comments of its own.
    fn end_of_pairs(&self, open: &[u8], close: &[u8]) -> usize {
        let mut at = self.at + open.len();
        let mut depth = 1u32;
        while depth > 0 {
            let Some(rest) = self.data.get(at..).filter(|rest| !rest.is_empty()) else {
                return self.data.len();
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
        at
    }

    /// `~s(...)`, `~w[md5 sha]a`, `~S"""` of Elixir: texts with an end of
    /// their own.
    fn sigil(&mut self) {
        let (escape, marks): (Escape, &[u8]) = if self.peek(1).is_ascii_uppercase() {
            (Escape::Never, b"")
        } else {
            (Escape::Backslash, b"#")
        };
        let mut open = 1;
        while self.peek(open).is_ascii_alphanumeric() {
            open += 1;
        }
        let c = self.peek(open);
        if self.peek(open + 1) == c && self.peek(open + 2) == c && matches!(c, b'"' | b'\'') {
            self.quoted(open + 3, &[c, c, c], escape, true, marks);
            return;
        }
        let end = match c {
            b'(' => b')',
            b'[' => b']',
            b'{' => b'}',
            b'<' => b'>',
            b'/' | b'|' | b'"' | b'\'' => c,
            _ => {
                self.at += 1;
                return;
            }
        };
        self.quoted(open + 1, &[end], escape, true, marks);
    }
}
