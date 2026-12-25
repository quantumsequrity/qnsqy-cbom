//! Where the comments and the texts of a program stand, for the search for
//! names in a file in which no known call stands ([`crate::readers::unread`]).
//!
//! The languages are those that are read for the calls of a few libraries
//! ([`super::more`]). Which signs begin and end a comment or a text in each of
//! them is told by the parts that the reader of calls takes a program apart
//! into (`more_split.rs`).

use std::ops::Range;

use super::quotes::Dialect;
use super::split::{split_apart, Kind};
use super::{more, Language};

/// The longest text that can be a name.
const MOST_OF_A_NAME: usize = 200;

/// The parts of a program that are no code.
#[derive(Default)]
pub(crate) struct Parts<'a> {
    pub(crate) comments: Vec<Range<usize>>,
    /// What each text says, without its signs. What a program puts into a text
    /// is a part of it here
    pub(crate) texts: Vec<Range<usize>>,
    /// The texts that are one word, and the symbols (`:md5`) of the languages
    /// that have them, each with its line
    pub(crate) names: Vec<(u32, &'a str)>,
}

/// Whether a text is one word, and no longer than a name.
pub(crate) fn is_one_word(text: &str) -> bool {
    (1..=MOST_OF_A_NAME).contains(&text.len()) && !text.contains(char::is_whitespace)
}

/// The parts of a program, where the ending of its file or its first line says
/// that it is in one of these languages.
pub(crate) fn parts<'a>(ending: &str, program: &'a str) -> Option<Parts<'a>> {
    let data = program.as_bytes();
    let language = Language::of_ending(ending)
        .or_else(|| Language::of_first_line(data))
        .filter(|language| more::is_one(*language))?;
    let (tokens, comments) = split_apart(language, Dialect::Any, data);
    let mut out = Parts {
        comments,
        ..Parts::default()
    };
    // Where the last text ends. What a program puts into a text stands behind
    // it in the list.
    let mut end = 0;
    let mut colon = None;
    for token in &tokens {
        let range = token.range();
        let text = program.get(range.clone()).unwrap_or("");
        let is_symbol = token.kind == Kind::Word && colon == Some(range.start);
        if (token.kind == Kind::Text || is_symbol) && is_one_word(text) {
            out.names.push((token.line, text));
        }
        colon = (token.kind == Kind::Sign
            && text == ":"
            && matches!(language, Language::Elixir | Language::Julia)
            && begins_a_symbol(data, range.start))
        .then_some(range.end);
        if token.kind == Kind::Text && range.start >= end {
            end = range.end;
            out.texts.push(range);
        }
    }
    Some(out)
}

/// Whether a colon begins a symbol, which stands for itself: an atom of Elixir
/// ("Syntax reference", "Atoms"), a symbol of Julia (manual, "Metaprogramming",
/// "Symbols") or of Crystal, a keyword of Clojure or Lisp. Behind a name or a
/// bracket that closes, the sign is a part of something else.
pub(crate) fn begins_a_symbol(program: &[u8], colon: usize) -> bool {
    let before = colon.checked_sub(1).and_then(|at| program.get(at));
    before.is_none_or(|c| {
        c.is_ascii()
            && !c.is_ascii_alphanumeric()
            && !matches!(
                c,
                b'_' | b':' | b')' | b']' | b'}' | b'"' | b'\'' | b'!' | b'?'
            )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_a_whole_text_or_a_symbol() {
        for (ending, program, want) in [
            (
                "ex",
                "f(:md5, [:sha], \"rc4\") # :des\n\"Avoid :md2\"\nx = %{a: :md4}\n",
                &[(1, "md5"), (1, "sha"), (1, "rc4"), (3, "md4")][..],
            ),
            ("jl", "f(:md5)\na[1:n]\nb ? c : d\n", &[(1, "md5")]),
            (
                "ex",
                "a = \"\"\"\n\"md5\"\n\"\"\"\nb(:sha)\n",
                &[(4, "sha")],
            ),
            ("ex", "\"a #{f(\"md5\")} b\"", &[(1, "md5")]),
            // A colon is no such sign in the others.
            ("erl", "crypto:hash(x)\n", &[]),
            ("lua", "a = b:md5()\n", &[]),
            ("hs", "a = x :md5\n", &[]),
        ] {
            assert_eq!(parts(ending, program).unwrap().names, want, "{program}");
        }
    }

    #[test]
    fn only_some_languages_are_taken_apart() {
        assert!(parts("run", "#!/usr/bin/env lua\n-- md5\n").is_some());
        for ending in ["run", "c", "F#", "yml"] {
            assert!(parts(ending, "a = 1\n").is_none(), "{ending}");
        }
    }

    #[test]
    fn the_parts_of_a_program_that_is_cut_off_end_where_it_ends() {
        for (ending, program) in [
            ("lua", "a = [[ é"),
            ("lua", "--[[ é"),
            ("lua", "a = \"é"),
            ("jl", "#= é"),
            ("ex", "~s(é"),
            ("ex", "?é \"é\" ~é"),
            ("erl", "$é \"é\""),
            ("ada", "'é' \"é\""),
            ("adb", "'é' \"é\""),
            ("hs", "[é|é|] 'é'"),
            ("r", "r\"---(é"),
            ("abap", "|é{"),
            ("dart", "'é"),
            ("tcl", "\\é \"é"),
        ] {
            let parts = parts(ending, program).unwrap();
            for part in parts.comments.iter().chain(&parts.texts) {
                assert!(program.get(part.clone()).is_some(), "{program}: {part:?}");
            }
        }
    }
}
