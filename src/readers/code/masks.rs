//! What a program takes out of a value, or only looks for in it.
//!
//! `protocols &= ~(SecurityProtocolType.Ssl3 | SecurityProtocolType.Tls)`
//! switches these two versions off, `(protocols & SslProtocols.Tls) != 0` asks
//! whether one is there. Neither puts a version to use. The signs are those of
//! C# (`~`, `&`), Visual Basic (`Not`, `And`) and PowerShell (`-bnot`,
//! `-band`).

use std::collections::HashSet;
use std::ops::Range;

use super::split::Kind;
use super::{Code, Language};

/// How many brackets around a name are looked at.
const MOST_BRACKETS: usize = 8;

/// How many words in front of a name are looked at for the start of its
/// statement.
const MOST_WORDS: usize = 200;

/// How many names that are taken out are followed.
const MOST_NAMES: usize = 200;

impl Code<'_> {
    /// Whether a sign or a word turns every bit of what follows it over.
    fn turns_over(&self, at: usize) -> bool {
        match self.language {
            Language::Basic => self.is_word(at, "not"),
            Language::PowerShell => self.is_word(at, "bnot"),
            _ => self.is_sign(at, "~"),
        }
    }

    /// Whether a sign or a word keeps only the bits that both sides have.
    fn keeps_both(&self, at: usize) -> bool {
        match self.language {
            Language::Basic => self.is_word(at, "and"),
            Language::PowerShell => self.is_word(at, "band"),
            _ => {
                self.is_sign(at, "&")
                    && !self.is_sign(at + 1, "&")
                    && !at.checked_sub(1).is_some_and(|at| self.is_sign(at, "&"))
            }
        }
    }

    /// Whether a comparison follows: `!= 0`, `== x`, `<> 0`, `-ne 0`.
    fn is_compared_behind(&self, at: usize) -> bool {
        match self.language {
            Language::Basic => {
                self.is_sign(at, "=") || (self.is_sign(at, "<") && self.is_sign(at + 1, ">"))
            }
            Language::PowerShell => {
                self.is_sign(at, "-") && (self.is_word(at + 1, "eq") || self.is_word(at + 1, "ne"))
            }
            _ => (self.is_sign(at, "!") || self.is_sign(at, "=")) && self.is_sign(at + 1, "="),
        }
    }

    /// Whether what starts at a place is taken out of a value or only looked
    /// for in it, by what stands in front of the brackets around it, or
    /// because it is the value of a name that serves for this alone.
    pub(super) fn is_taken_out(&mut self, start: usize) -> bool {
        let mut place = start;
        let mut kept = false;
        for _ in 0..MOST_BRACKETS {
            let Some(open) = self
                .bracket_around(place)
                .filter(|open| self.is_sign(*open, "("))
            else {
                break;
            };
            let Some(before) = self.before(open) else {
                break;
            };
            if self.turns_over(before) {
                return true;
            }
            let behind = self.closes(open).map_or(open, |close| self.next(close + 1));
            if (kept || self.holds_a_mask(open)) && self.is_compared_behind(behind) {
                return true;
            }
            kept |= self.keeps_both(before);
            // The brackets of a call or of a condition.
            let of_a_call = self.kind(before) == Some(Kind::Word)
                && !["and", "or", "band", "bor", "return"]
                    .iter()
                    .any(|word| self.is_word(before, word));
            if of_a_call {
                break;
            }
            place = open;
        }
        self.is_only_a_mask(start)
    }

    /// Whether the brackets that open at a place hold `one & other`.
    fn holds_a_mask(&self, open: usize) -> bool {
        let Some(close) = self.closes(open) else {
            return false;
        };
        let mut at = open + 1;
        while at < close.min(open + MOST_WORDS) {
            if self.is_sign(at, "(") {
                at = self.closes(at).map_or(at + 1, |close| close + 1);
                continue;
            }
            if self.keeps_both(at) {
                return true;
            }
            at += 1;
        }
        false
    }

    /// `var off = SslProtocols.Tls | SslProtocols.Tls11;` where the file uses
    /// `off` in `& ~off` alone.
    fn is_only_a_mask(&self, start: usize) -> bool {
        let names = self.dotnet.taken_out.get_or_init(|| self.names_of_masks());
        if names.is_empty() {
            return false;
        }
        let mut at = start;
        for _ in 0..MOST_WORDS {
            let Some(before) = at.checked_sub(1) else {
                return false;
            };
            at = before;
            match self.kind(at) {
                Some(Kind::Sign) => match self.text(at) {
                    "=" => {
                        return self
                            .name_given_at(at)
                            .is_some_and(|name| names.contains(&self.folded(name)));
                    }
                    "|" | "." | "[" | "]" | "(" | ")" | ":" | "-" => {}
                    _ => return false,
                },
                Some(Kind::Word | Kind::Number) => {}
                Some(Kind::LineEnd) if self.language == Language::CSharp => {}
                _ => return false,
            }
        }
        false
    }

    /// The name that gets a value at a sign `=`: `var off =`, `Dim off As T
    /// =`. None where the value is added to one or compared with it.
    fn name_given_at(&self, sign: usize) -> Option<&str> {
        let last = self.before(sign)?;
        if self.language == Language::Basic {
            // `Dim off As SslProtocols = ...`
            let of_type = (last.saturating_sub(8)..last)
                .rev()
                .take_while(|at| self.kind(*at) != Some(Kind::LineEnd))
                .find(|at| self.is_word(*at, "as"));
            if let Some(name) = of_type.and_then(|at| self.before(at)) {
                return self.word(name);
            }
        }
        self.word(last)
    }

    /// The names that a file uses to take something out, and for nothing else.
    fn names_of_masks(&self) -> HashSet<String> {
        let mut names = HashSet::new();
        for at in 0..self.tokens.len() {
            if names.len() >= MOST_NAMES {
                break;
            }
            if self.turns_over(at) {
                if let Some(name) = self.word(self.end_of_a_name(at + 1)) {
                    names.insert(self.folded(name));
                }
            }
        }
        if names.is_empty() {
            return names;
        }
        for at in 0..self.tokens.len() {
            let Some(name) = self.word(at).map(|name| self.folded(name)) else {
                continue;
            };
            if !names.contains(&name) || self.is_joint(at + 1) || self.gets_a_value(at) {
                continue;
            }
            let (_, start) = self.path(at);
            if !self.before(start).is_some_and(|sign| self.turns_over(sign)) {
                names.remove(&name);
            }
        }
        names
    }

    /// The last word of a name that starts at a place: `this.off`.
    fn end_of_a_name(&self, start: usize) -> usize {
        let mut at = start;
        for _ in 0..MOST_BRACKETS {
            if !self.is_joint(at + 1) {
                break;
            }
            at += if self.is_sign(at + 1, ".") { 2 } else { 3 };
        }
        at
    }

    /// Whether a name gets its value here, or is declared with a type.
    fn gets_a_value(&self, name: usize) -> bool {
        let sign = name + 1;
        (self.is_sign(sign, "=") && !self.is_sign(sign + 1, "=") && !self.is_sign(sign + 1, ">"))
            || (self.language == Language::Basic && self.is_word(sign, "as"))
    }

    /// The part behind a sign `~`: what stands in the brackets there, or the
    /// name, and the place behind it.
    pub(super) fn behind_a_tilde(&self, from: usize, end: usize) -> (Range<usize>, usize) {
        let from = self.next(from);
        if self.is_sign(from, "(") {
            if let Some(close) = self.closes(from).filter(|close| *close < end) {
                return (from + 1..close, close + 1);
            }
        }
        let last = self.end_of_a_name(from).min(end.saturating_sub(1));
        let behind = last.saturating_add(1).max(from);
        (from..behind, behind)
    }
}
