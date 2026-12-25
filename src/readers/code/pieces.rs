//! A program as its words, texts and signs, for the reader of another kind of
//! file that is a program too: the build file of Gradle.
//!
//! What stands in a comment is left out, by the rules of the language: in
//! Kotlin a comment can hold another one, in Groovy the first end counts, and
//! two slashes between quotes are no comment.

use super::quotes::Dialect;
use super::split::{self, Kind, Token};
use super::Language;

/// The language of a build file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::readers) enum Script {
    Groovy,
    Kotlin,
}

/// One part of a program.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::readers) enum Piece<'a> {
    /// A name, a keyword or a number
    Word(&'a str),
    /// What stands between quotes, as it is written there
    Text(&'a str),
    /// One sign
    Sign(&'a str),
}

/// The parts of a program in their order.
pub(in crate::readers) struct Pieces<'a> {
    text: &'a str,
    tokens: Vec<Token>,
}

impl<'a> Pieces<'a> {
    pub(in crate::readers) fn of(script: Script, text: &'a str) -> Self {
        let dialect = match script {
            Script::Groovy => Dialect::Groovy,
            Script::Kotlin => Dialect::Kotlin,
        };
        Self {
            text,
            tokens: split::split_as(Language::Java, dialect, text.as_bytes()),
        }
    }

    /// The part at a place.
    pub(in crate::readers) fn get(&self, at: usize) -> Option<Piece<'a>> {
        let token = self.tokens.get(at)?;
        let text = self.text.get(token.range()).unwrap_or("");
        Some(match token.kind {
            Kind::Word | Kind::Number => Piece::Word(text),
            Kind::Text => Piece::Text(text),
            Kind::Sign | Kind::LineEnd => Piece::Sign(text),
        })
    }

    /// The line of a part, counted from 1.
    pub(in crate::readers) fn line(&self, at: usize) -> u32 {
        self.tokens.get(at).map_or(0, |token| token.line)
    }

    /// Whether every part of the text is here, and every bracket that opens is
    /// closed. In a text that was cut off, one stays open.
    pub(in crate::readers) fn is_whole(&self) -> bool {
        let mut open = 0usize;
        for at in 0..self.tokens.len() {
            match self.get(at) {
                Some(Piece::Sign("(" | "[" | "{")) => open += 1,
                Some(Piece::Sign(")" | "]" | "}")) => open = open.saturating_sub(1),
                _ => {}
            }
        }
        open == 0 && self.tokens.len() < split::MOST_TOKENS
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all(script: Script, text: &str) -> Vec<String> {
        let pieces = Pieces::of(script, text);
        (0..)
            .map_while(|at| pieces.get(at).map(|piece| (pieces.line(at), piece)))
            .map(|(line, piece)| match piece {
                Piece::Word(word) => format!("{line} {word}"),
                Piece::Text(text) => format!("{line} '{text}'"),
                Piece::Sign(sign) => format!("{line} {sign}"),
            })
            .collect()
    }

    #[test]
    fn a_comment_is_no_part_of_a_program() {
        let text = "a /* 'b' */ 'c' // 'd'\n/* e\n'f' */ g('https://h/i', \"\"\"j\nk\"\"\")\n";
        for script in [Script::Groovy, Script::Kotlin] {
            assert_eq!(
                all(script, text),
                [
                    "1 a",
                    "1 'c'",
                    "3 g",
                    "3 (",
                    "3 'https://h/i'",
                    "3 ,",
                    "3 'j\nk'",
                    "4 )"
                ]
            );
        }
        let nested = "/* a /* b */ c */ d\n";
        assert_eq!(all(Script::Kotlin, nested), ["1 d"]);
        assert_eq!(all(Script::Groovy, nested), ["1 c", "1 *", "1 /", "1 d"]);
        // Between slashes nothing begins a comment.
        let slashes = "a = ~/b\\/*c/\nd 'e'\n";
        assert_eq!(
            all(Script::Groovy, slashes),
            ["1 a", "1 =", "1 ~", "1 'b\\/*c'", "2 d", "2 'e'"]
        );
    }

    #[test]
    fn a_bracket_that_stays_open_shows_where_a_text_was_cut_off() {
        let whole = |text: &str| Pieces::of(Script::Groovy, text).is_whole();
        assert!(whole(""));
        assert!(whole("a { b('{') } // {\n"));
        assert!(!whole("a {\n b 'c'\n"));
        assert!(!whole("a { /* b }\n"));
        // One that closes too much hides nothing.
        assert!(whole("a } }\n"));
    }
}
