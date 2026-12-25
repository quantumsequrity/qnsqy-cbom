//! Program code without its comments, in languages that no reader knows: no
//! name in a comment or in a text over several lines is a call.
//!
//! The signs are those of the manuals: "Lexical analysis" of the F#
//! specification, "Lexical conventions" of OCaml, "Lexical Analysis" of the
//! Nim manual, "Lexical" of the D specification, the readers of Racket and
//! Clojure, section 4.2.3 of the R6RS of Scheme, section 2.4.8.19 of the
//! Common Lisp HyperSpec, "Comments" of the manuals of Emacs Lisp, Solidity,
//! Zig, Crystal, Elm, PureScript, CoffeeScript, GDScript, AppleScript, AutoIt,
//! AutoHotkey, Raku, Vala, Haxe and CFML, the comment statement of SAS, and
//! "Comments" of the GNU assembler. OpenCL and CUDA have those of C, Verilog
//! has them too. A language that is not in the list is looked at line by line.

use std::ops::Range;

use zeroize::Zeroizing;

use crate::readers::code::{begins_a_symbol, is_one_word, Parts};

/// Program code without its comments, every line as long as it was. Each of
/// its texts stands between two `"`, whatever the signs of the language are,
/// and there is no other quote.
pub(super) struct Clean {
    pub(super) text: Zeroizing<String>,
    /// The same without the texts over several lines. Where such a text ends
    /// stands no quote
    pub(super) code: Zeroizing<String>,
}

impl Clean {
    pub(super) fn new(program: &str, parts: &Parts<'_>) -> Self {
        let is_long = |part: &Range<usize>| {
            let text = program.get(part.clone());
            text.is_some_and(|text| text.contains('\n'))
        };
        let mut bytes = Zeroizing::new(program.as_bytes().to_vec());
        for part in &parts.comments {
            blank(&mut bytes, part);
        }
        for byte in bytes.iter_mut() {
            if matches!(*byte, b'"' | b'\'' | b'`') {
                *byte = b' ';
            }
        }
        for part in &parts.texts {
            let end = (!is_long(part)).then_some(part.end);
            for at in [part.start.checked_sub(1), end].into_iter().flatten() {
                let byte = bytes.get_mut(at);
                if let Some(byte) = byte.filter(|c| c.is_ascii() && !c.is_ascii_control()) {
                    *byte = b'"';
                }
            }
        }
        let text = text_of(&bytes);
        for part in parts.texts.iter().filter(|part| is_long(part)) {
            blank(&mut bytes, part);
        }
        Self {
            text,
            code: text_of(&bytes),
        }
    }
}

/// Blanks in place of a part of a text. Its lines stay where they are.
fn blank(bytes: &mut [u8], part: &Range<usize>) {
    for byte in bytes.get_mut(part.clone()).into_iter().flatten() {
        if !matches!(*byte, b'\n' | b'\r') {
            *byte = b' ';
        }
    }
}

/// The parts begin and end at signs in ASCII: no letter is cut.
fn text_of(bytes: &[u8]) -> Zeroizing<String> {
    Zeroizing::new(String::from_utf8_lossy(bytes).into_owned())
}

/// A comment, or a text, with an end of its own.
#[derive(Clone, Copy)]
struct Ends {
    start: &'static str,
    end: &'static str,
    /// In a comment: another one can stand inside of it. In a text: a sign in
    /// it can be escaped.
    inner: bool,
    /// It begins only where nothing else stands in front of it on its line
    at_line_start: bool,
}

const fn ends(start: &'static str, end: &'static str, inner: bool) -> Ends {
    Ends {
        start,
        end,
        inner,
        at_line_start: false,
    }
}

const fn at_line_start(start: &'static str, end: &'static str) -> Ends {
    Ends {
        start,
        end,
        inner: false,
        at_line_start: true,
    }
}

/// How the comments and the texts of a language are written.
#[derive(Clone, Copy)]
struct Signs {
    /// What begins a comment up to the end of its line
    line: &'static [&'static str],
    /// They begin one only at the start of a line or behind a blank
    behind_a_blank: bool,
    /// The comments with an end of their own. The first that fits counts
    block: &'static [Ends],
    /// What takes a form out of a program of Lisp, and how many of its signs
    /// stand in front of that form
    forms: &'static [(&'static str, usize)],
    /// The texts with an end of their own
    long: &'static [Ends],
    /// The quotes that stand on both sides of a text
    quotes: &'static [u8],
    /// The sign in a text that takes the next one for a letter
    escape: Option<u8>,
    /// A text in quotes can go on on the next line
    over_lines: bool,
    /// `'` stands on both sides of one letter, and has other meanings
    letters: bool,
}

/// C, and most of what looks like it.
const C: Signs = Signs {
    line: &["//"],
    behind_a_blank: false,
    block: &[ends("/*", "*/", false)],
    forms: &[],
    long: &[],
    quotes: b"\"'",
    escape: Some(b'\\'),
    over_lines: false,
    letters: false,
};

const HASH: Signs = Signs {
    line: &["#"],
    block: &[],
    ..C
};

const LISP: Signs = Signs {
    line: &[";"],
    block: &[ends("#|", "|#", true)],
    quotes: b"\"",
    over_lines: true,
    ..C
};

const ELM: Signs = Signs {
    line: &["--"],
    block: &[ends("{-", "-}", true)],
    long: &[TRIPLE],
    quotes: b"\"",
    letters: true,
    ..C
};

const TRIPLE: Ends = ends("\"\"\"", "\"\"\"", true);
const TRIPLE_PLAIN: Ends = ends("\"\"\"", "\"\"\"", false);
const TRIPLE_SINGLE: Ends = ends("'''", "'''", true);

const SCHEME: Signs = Signs {
    forms: &[("#;", 2)],
    ..LISP
};

const PYTHON: Signs = Signs {
    long: &[TRIPLE, TRIPLE_SINGLE],
    ..HASH
};

/// The languages, by the names that the reader of code gives them.
const LANGUAGES: &[(&str, Signs)] = &[
    (
        "AppleScript",
        Signs {
            line: &["--", "#"],
            block: &[ends("(*", "*)", true)],
            quotes: b"\"",
            over_lines: true,
            ..C
        },
    ),
    (
        "AutoHotkey",
        Signs {
            line: &[";"],
            behind_a_blank: true,
            block: &[at_line_start("/*", "*/")],
            escape: Some(b'`'),
            ..C
        },
    ),
    (
        "AutoIt",
        Signs {
            line: &[";"],
            block: &[
                at_line_start("#cs", "#ce"),
                at_line_start("#comments-start", "#comments-end"),
            ],
            escape: None,
            ..C
        },
    ),
    (
        "Clojure",
        Signs {
            block: &[],
            forms: &[("#_", 2), ("(comment ", 0), ("(comment\n", 0)],
            ..LISP
        },
    ),
    (
        "CoffeeScript",
        Signs {
            block: &[ends("###", "###", false)],
            long: &[TRIPLE, TRIPLE_SINGLE],
            over_lines: true,
            ..HASH
        },
    ),
    (
        "ColdFusion",
        Signs {
            behind_a_blank: true,
            block: &[ends("<!---", "--->", true), ends("/*", "*/", false)],
            escape: None,
            ..C
        },
    ),
    (
        "Crystal",
        Signs {
            quotes: b"\"'`",
            over_lines: true,
            ..HASH
        },
    ),
    ("CUDA", C),
    (
        "D",
        Signs {
            block: &[ends("/*", "*/", false), ends("/+", "+/", true)],
            long: &[ends("`", "`", false), ends("r\"", "\"", false)],
            over_lines: true,
            ..C
        },
    ),
    ("Elm", ELM),
    (
        "F#",
        Signs {
            block: &[ends("(*", "*)", true)],
            long: &[TRIPLE_PLAIN, ends("@\"", "\"", false)],
            quotes: b"\"",
            over_lines: true,
            letters: true,
            ..C
        },
    ),
    ("GDScript", PYTHON),
    ("Haxe", C),
    (super::foreign::NOTEBOOK, PYTHON),
    ("Lisp", LISP),
    (
        "Nim",
        Signs {
            block: &[ends("##[", "]##", true), ends("#[", "]#", true)],
            long: &[TRIPLE_PLAIN],
            quotes: b"\"",
            letters: true,
            ..HASH
        },
    ),
    (
        "OCaml",
        Signs {
            line: &[],
            block: &[ends("(*", "*)", true)],
            quotes: b"\"",
            over_lines: true,
            letters: true,
            ..C
        },
    ),
    ("OpenCL", C),
    (
        "PureScript",
        Signs {
            block: &[ends("{-", "-}", false)],
            ..ELM
        },
    ),
    ("Racket", SCHEME),
    (
        "Raku",
        Signs {
            block: &[
                ends("#`(", ")", true),
                ends("#`[", "]", true),
                ends("#`{", "}", true),
                ends("#`<", ">", true),
                at_line_start("=begin", "=end"),
            ],
            ..HASH
        },
    ),
    (
        "SAS",
        Signs {
            line: &[],
            block: &[
                ends("/*", "*/", false),
                at_line_start("*", ";"),
                at_line_start("%*", ";"),
            ],
            escape: None,
            ..C
        },
    ),
    ("Scheme", SCHEME),
    ("Solidity", C),
    (
        "Vala",
        Signs {
            long: &[TRIPLE_PLAIN],
            ..C
        },
    ),
    ("Verilog", Signs { quotes: b"\"", ..C }),
    ("Zig", Signs { block: &[], ..C }),
    ("assembler", Signs { line: &[], ..C }),
];

fn signs_of(language: &str) -> Option<Signs> {
    let known = LANGUAGES.iter().find(|(name, _)| *name == language);
    known.map(|(_, signs)| *signs)
}

/// Whether the signs that most languages use have to be looked for on each
/// line besides: in an assembler, the sign of a comment up to the end of a
/// line is another one for each processor.
pub(super) fn also_by_lines(language: &str) -> bool {
    language == "assembler"
}

/// The parts of a program that are no code, where the signs of its language
/// are known.
pub(super) fn parts<'a>(language: &str, program: &'a str) -> Option<Parts<'a>> {
    let mut walk = Walk {
        bytes: program.as_bytes(),
        signs: signs_of(language)?,
        language,
        no_end: Vec::new(),
        no_end_on_line: Vec::new(),
    };
    let has_symbols = matches!(language, "Clojure" | "Crystal" | "Lisp" | "Raku");
    let mut out = Parts::default();
    let mut line = 1u32;
    let mut at = 0;
    while let Some(sign) = walk.bytes.get(at) {
        let from = at;
        let mut name = None;
        if let Some(end) = walk.comment(at) {
            out.comments.push(at..end);
            at = end.max(at + 1);
        } else if let Some(found) = walk.text(at) {
            at = found.behind.max(at + 1);
            name = Some(found.says.clone());
            out.texts.push(found.says);
        } else if *sign == b':' && has_symbols && begins_a_symbol(walk.bytes, at) {
            let word = walk.rest(at + 1).iter();
            let word = word.take_while(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'));
            at += 1 + word.count();
            name = Some(from + 1..at);
        } else {
            // `#\"` is a letter of Lisp.
            let letter = *sign == b'\\' && is_lisp(language);
            at += if letter { 2 } else { 1 };
        }
        let name = name.and_then(|name| program.get(name));
        if let Some(name) = name.filter(|name| is_one_word(name)) {
            out.names.push((line, name));
        }
        let passed = walk.bytes.get(from..at).unwrap_or_default();
        let lines = passed.iter().filter(|c| **c == b'\n').count();
        line = line.saturating_add(u32::try_from(lines).unwrap_or(u32::MAX));
    }
    Some(out)
}

/// The program in a text of literate Haskell: the lines behind `>`, and those
/// between `\begin{code}` and `\end{code}` (Haskell 2010 Report, section
/// 10.4). All others are comments.
pub(super) fn code_of_literate_haskell(text: &str) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(text.len()));
    let mut open = false;
    for line in text.split_inclusive('\n') {
        let word = line.trim_end();
        if word == "\\begin{code}" || word == "\\end{code}" {
            open = word == "\\begin{code}";
        } else if open {
            out.push_str(line);
            continue;
        } else if let Some(code) = line.strip_prefix('>') {
            out.push(' ');
            out.push_str(code);
            continue;
        }
        if line.ends_with('\n') {
            out.push('\n');
        }
    }
    out
}

fn is_lisp(language: &str) -> bool {
    matches!(language, "Clojure" | "Lisp" | "Racket" | "Scheme")
}

/// A text in a program.
struct Text {
    /// What it says, without its signs
    says: Range<usize>,
    /// The place behind it
    behind: usize,
}

impl Text {
    /// Between two places, with a sign of some length behind it.
    fn new(from: usize, end: usize, sign: usize) -> Self {
        Self {
            says: from..end,
            behind: end + sign,
        }
    }
}

struct Walk<'a> {
    bytes: &'a [u8],
    signs: Signs,
    language: &'a str,
    /// The quotes that do not stand a second time in the rest of the program
    no_end: Vec<u8>,
    /// The same for the rest of a line, with the end of that line
    no_end_on_line: Vec<(u8, usize)>,
}

impl Walk<'_> {
    fn rest(&self, at: usize) -> &[u8] {
        self.bytes.get(at..).unwrap_or_default()
    }

    fn end_of_line(&self, at: usize) -> usize {
        let end = self.rest(at).iter().position(|c| *c == b'\n');
        end.map_or(self.bytes.len(), |end| at + end)
    }

    /// Whether nothing but blanks stands in front of a place on its line.
    fn starts_line(&self, at: usize) -> bool {
        let before = self.bytes.get(..at).unwrap_or_default().iter().rev();
        before
            .copied()
            .find(|c| !matches!(c, b' ' | b'\t'))
            .is_none_or(|c| c == b'\n')
    }

    /// The place behind the comment that begins at a place.
    fn comment(&self, at: usize) -> Option<usize> {
        let rest = self.rest(at);
        for block in self.signs.block {
            // `(*)` is an operator of F#.
            let begins = rest.starts_with(block.start.as_bytes())
                && !(self.language == "F#" && rest.starts_with(b"(*)"))
                && (!block.at_line_start || self.starts_line(at));
            if begins {
                return Some(self.end_of_block(at, block));
            }
        }
        for (sign, before) in self.signs.forms {
            if rest.starts_with(sign.as_bytes()) {
                return Some(self.end_of_form(at + before));
            }
        }
        let begins = self
            .signs
            .line
            .iter()
            .any(|sign| rest.starts_with(sign.as_bytes()));
        let before = at.checked_sub(1).and_then(|at| self.bytes.get(at));
        let is_one = begins
            && (!self.signs.behind_a_blank || before.is_none_or(|c| c.is_ascii_whitespace()));
        is_one.then(|| self.end_of_line(at))
    }

    /// The place behind a comment with an end of its own, or the end of the
    /// program.
    fn end_of_block(&self, at: usize, block: &Ends) -> usize {
        let mut at = at + block.start.len();
        let mut depth = 1u32;
        // In a comment of Raku each bracket has to be closed.
        let again = block.start.strip_prefix("#`").unwrap_or(block.start);
        while depth > 0 {
            let rest = self.rest(at);
            if rest.is_empty() {
                return self.bytes.len();
            }
            if rest.starts_with(block.end.as_bytes()) {
                depth -= 1;
                at += block.end.len();
            } else if block.inner && rest.starts_with(again.as_bytes()) {
                depth = depth.saturating_add(1);
                at += again.len();
            } else {
                at += 1;
            }
        }
        at
    }

    /// The place behind the form of Lisp that begins at a place or behind the
    /// blanks there.
    fn end_of_form(&self, from: usize) -> usize {
        let blanks = self.rest(from).iter();
        let mut at = from + blanks.take_while(|c| c.is_ascii_whitespace()).count();
        let mut depth = 0usize;
        while let Some(sign) = self.bytes.get(at) {
            match sign {
                b'"' => {
                    let end = self.end_of_text(at + 1, b"\"", Some(b'\\'), true);
                    at = end.map_or(self.bytes.len(), |end| end + 1);
                }
                b'\\' => at += 2,
                b';' => at = self.end_of_line(at),
                b'(' | b'[' | b'{' => {
                    depth += 1;
                    at += 1;
                }
                b')' | b']' | b'}' if depth <= 1 => return at + depth,
                b')' | b']' | b'}' => {
                    depth -= 1;
                    at += 1;
                }
                c if depth == 0 && c.is_ascii_whitespace() => return at,
                _ => at += 1,
            }
        }
        self.bytes.len()
    }

    /// The text that begins at a place.
    fn text(&mut self, at: usize) -> Option<Text> {
        let rest = self.rest(at);
        let sign = *rest.first()?;
        for long in self.signs.long {
            if rest.starts_with(long.start.as_bytes()) {
                let escape = self.signs.escape.filter(|_| long.inner);
                return Some(self.long(at + long.start.len(), long.end.as_bytes(), escape));
            }
        }
        if self.language == "OCaml" && sign == b'{' {
            // `{|...|}` and `{name|...|name}`
            let name = rest.get(1..).unwrap_or_default().iter().take(64);
            let name = name.take_while(|c| c.is_ascii_lowercase() || **c == b'_');
            let name: Vec<u8> = name.copied().collect();
            if rest.get(1 + name.len()) == Some(&b'|') {
                let end = [b"|", name.as_slice(), b"}"].concat();
                return Some(self.long(at + name.len() + 2, &end, None));
            }
        }
        if self.language == "Zig" && rest.starts_with(b"\\\\") {
            // A line of a text over several lines, up to its end.
            let end = (self.end_of_line(at) + 1).min(self.bytes.len());
            return Some(Text {
                says: at + 2..end,
                behind: end,
            });
        }
        if self.signs.letters && sign == b'\'' {
            let behind = at + end_of_letter(rest)?;
            return Some(Text {
                says: at + 1..behind - 1,
                behind,
            });
        }
        if !self.signs.quotes.contains(&sign) {
            return None;
        }
        let escape = self.signs.escape;
        if self.signs.over_lines && !self.no_end.contains(&sign) {
            if let Some(end) = self.end_of_text(at + 1, &[sign], escape, true) {
                return Some(Text::new(at + 1, end, 1));
            }
            self.no_end.push(sign);
        }
        let known = |(quote, end): &(u8, usize)| *quote == sign && at < *end;
        if self.no_end_on_line.iter().any(known) {
            return None;
        }
        let Some(end) = self.end_of_text(at + 1, &[sign], escape, false) else {
            let end = self.end_of_line(at);
            self.no_end_on_line.retain(|(quote, _)| *quote != sign);
            self.no_end_on_line.push((sign, end));
            return None;
        };
        Some(Text::new(at + 1, end, 1))
    }

    /// The text from a place to a sign, or to the end of the program.
    fn long(&self, from: usize, sign: &[u8], escape: Option<u8>) -> Text {
        match self.end_of_text(from, sign, escape, true) {
            Some(end) => Text::new(from, end, sign.len()),
            None => Text::new(from, self.bytes.len(), 0),
        }
    }

    /// Where the sign stands that ends a text.
    fn end_of_text(
        &self,
        from: usize,
        sign: &[u8],
        escape: Option<u8>,
        over_lines: bool,
    ) -> Option<usize> {
        let mut at = from;
        loop {
            let rest = self.bytes.get(at..)?;
            let first = *rest.first()?;
            if escape == Some(first) {
                at += 2;
            } else if rest.starts_with(sign) {
                return Some(at);
            } else if first == b'\n' && !over_lines {
                return None;
            } else {
                at += 1;
            }
        }
    }
}

/// The length of a letter between two `'` with both of them: `'a'`, `'\n'`,
/// `'\x41'`. None where the sign means something else.
fn end_of_letter(rest: &[u8]) -> Option<usize> {
    let length = match rest.get(1)? {
        b'\\' => {
            let end = rest.iter().take(14).skip(3).position(|c| *c == b'\'');
            return end.map(|end| end + 4);
        }
        0..=0x7F => 1,
        0x80..=0xDF => 2,
        0xE0..=0xEF => 3,
        0xF0..=0xFF => 4,
    };
    (rest.get(1 + length) == Some(&b'\'')).then_some(length + 2)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What is left of a program, line by line, with one blank for several.
    fn of(language: &str, text: &str) -> (String, String) {
        let known = crate::readers::code::parts(language, text);
        let clean = Clean::new(text, &known.or_else(|| parts(language, text)).unwrap());
        let lines = |text: &str| {
            let words = |line: &str| line.split_whitespace().collect::<Vec<_>>().join(" ");
            text.lines().map(words).collect::<Vec<_>>().join("|")
        };
        assert_eq!(clean.text.len(), text.len(), "{text}");
        assert_eq!(clean.code.len(), text.len(), "{text}");
        (lines(&clean.text), lines(&clean.code))
    }

    #[test]
    fn the_comments_of_languages_with_known_libraries_are_left_out() {
        for (ending, text, want) in [
            (
                "lua",
                "a = [[md5]] --[[ \"x\"\n]] b = 'c\"d' -- e\n",
                "a = [\"md5\"]|b = \"c d\"",
            ),
            (
                "nse",
                "a = [==[\n]] md5\n]==] .. b\n",
                "a = [==\"|]] md5|]==] .. b",
            ),
            (
                "jl",
                "a = b' * \"c\" #= d #= e =# =# f # g\n",
                "a = b * \"c\" f",
            ),
            ("abap", "a = 'b'. \" c 'd'\n* e\n  * f\n", "a = \"b\".||* f"),
            // Of an operator the first signs are left out, and not the line.
            (
                "hs",
                "a = b --> c {- d {- e -} -} \"f\" -- g\n",
                "a = b > c \"f\"",
            ),
            (
                "dart",
                "a /* b */ (r'c'); /* d\n */ e(\"\"\"f\ng\"\"\"); // h\n",
                "a (r\"c\");|e( \"f|g );",
            ),
            ("erl", "a($\", \"b\"). % c\n", "a($ , \"b\")."),
            ("tcl", "a \"b\" ;# c\nd #e\n", "a \"b\" ;|d #e"),
        ] {
            assert_eq!(of(ending, text).0, want, "{text}");
        }
    }

    #[test]
    fn the_comments_of_each_language_are_left_out() {
        for (language, text, want) in [
            ("OpenCL", "a; /* b\nc */ d; // e\nf", "a;|d;|f"),
            ("Solidity", "a(\"//\"); /* b /* c */ d", "a(\"//\"); d"),
            ("Verilog", "a = 8'hFF; // b's\nc", "a = 8 hFF;|c"),
            ("D", "a /+ b /+ c +/ d +/ e /* /* */ f", "a e f"),
            ("Zig", "a /* b // c", "a /* b"),
            ("F#", "a (* b (* c *) d *) (*) e // f", "a (*) e"),
            ("OCaml", "a (* b (* c *) \n d *) e // f", "a|e // f"),
            ("Nim", "a #[ b #[ c ]# d ]# e ##[ f ]## g # h", "a e g"),
            ("CoffeeScript", "a ### b\n# ### c # d", "a|c"),
            ("Crystal", "a \"#{b}\" # c", "a \"#{b}\""),
            ("Raku", "a #`( b (c) d ) e # f", "a e"),
            ("Raku", "a\n=begin b\nc\n=end\nd", "a||||d"),
            ("Elm", "a {- b {- c -} d -} e -- f", "a e"),
            ("PureScript", "a' {- b -} c' -- d", "a c"),
            ("Lisp", "(a #| b #| c |# d |# #\\; e) ; f", "(a #\\; e)"),
            ("Racket", "(a #;(b \")\" (c)) d) ; e", "(a d)"),
            ("Scheme", "(a #; b c)", "(a c)"),
            (
                "Clojure",
                "(a #_(b [c]) d)\n(comment (e\n f)) g",
                "(a d)||g",
            ),
            ("AppleScript", "a (* b *) \"--\" -- c\nd # e", "a \"--\"|d"),
            ("AutoHotkey", "a;b ; c\n/* d\ne */ f", "a;b||f"),
            (
                "AutoIt",
                "a \"b;\\\" ; c\n#cs\nd\n#ce\ne",
                "a \"b;\\\"||||e",
            ),
            ("ColdFusion", "a <!--- b <!--- c ---> d ---> e", "a e"),
            ("SAS", "* a\n b; c * d; /* e */ f", "|c * d; f"),
            ("SAS", "%* a; %let b = c;", "%let b = c;"),
            ("assembler", "a /* b\n c */ d", "a|d"),
            ("Jupyter notebook", "a('#') # b", "a(\"#\")"),
        ] {
            assert_eq!(of(language, text).0, want, "{language}: {text}");
        }
        assert!(parts("Fortran", "a").is_none());
    }

    #[test]
    fn a_name_is_a_whole_text_or_a_symbol() {
        for (language, text, want) in [
            (
                "Crystal",
                "a(:md5, [:sha], \"rc4\") # :des\n\"no :md2\" b ? c : d; e::md4\n",
                &[(1, "md5"), (1, "sha"), (1, "rc4")][..],
            ),
            (
                "Clojure",
                "(a\n :sha-256 'b (c/md5 {:d \"md4\"}))",
                &[(2, "sha-256"), (2, "d"), (2, "md4")],
            ),
            ("Nim", "a(\"\"\"md5\"\"\", b :md4)\n", &[(1, "md5")]),
            ("OCaml", "a {|\nb|}\n {|md5|}", &[(3, "md5")]),
        ] {
            assert_eq!(parts(language, text).unwrap().names, want, "{text}");
        }
    }

    #[test]
    fn a_text_over_several_lines_is_no_code() {
        for (language, text, want) in [
            ("F#", "a \"\"\"b\nc\"\"\" d @\"e\\\" f", "a \"|d @\"e\\\" f"),
            (
                "OCaml",
                "a {|b\n|c|} d {e|f\n|} |e} g",
                "a {\"||} d {e\"||e} g",
            ),
            ("OCaml", "a '\"' (* b *) \"c\nd\" 'e f", "a \" \" \"|e f"),
            ("Nim", "a 1'u8 \"\"\"b\nc\"\"\" d", "a 1 u8 \"|d"),
            ("Zig", "a =\n  \\\\ b\n  \\\\ c\n;", "a =|\\\"|\\\"|;"),
            ("Vala", "a \"\"\"b\n\"\"\" c", "a \"|c"),
            (
                "GDScript",
                "a '''b\nc''' \"\"\"d\ne\\\"\"\"\" f",
                "a \"|\"|f",
            ),
            ("Lisp", "(a \"b \\\" c\n d\" e)", "(a \"|e)"),
            ("D", "a `b\nc` r\"d\\\" e", "a \"|r\"d\\\" e"),
            // One without an end goes on to the end of the program, and a
            // quote that stands alone means nothing.
            ("Nim", "a \"\"\"b\nc", "a \"|"),
            ("Crystal", "a \"b\nc # d\ne", "a b|c|e"),
            ("Solidity", "a 'b\nc // d", "a b|c"),
        ] {
            assert_eq!(of(language, text).1, want, "{language}: {text}");
        }
    }

    #[test]
    fn only_some_lines_of_literate_haskell_are_code() {
        for (text, want) in [
            (
                "a\n> b\n\\begin{code}\nc\n\\end{code}\nd >\n",
                "\n  b\n\nc\n\n\n",
            ),
            ("> a", "  a"),
            ("", ""),
        ] {
            assert_eq!(code_of_literate_haskell(text).as_str(), want);
        }
    }

    #[test]
    fn a_hostile_program_is_walked_through_in_time_that_grows_with_its_size() {
        for unit in [
            "\"",
            "\"\\",
            "\\\"",
            "'",
            "'\\'",
            "(*",
            "*)",
            "#[",
            "#_(",
            "#;",
            "{a|",
            "{",
            "/+",
            "\"\"\"",
            "@\"",
            "<!---",
            "* ",
            "\\\\",
            "`",
            "(comment ",
            "\u{e9}'",
            "\n\"\\\"",
        ] {
            let text = unit.repeat(100_000 / unit.len());
            for language in [
                "Clojure",
                "ColdFusion",
                "D",
                "F#",
                "Nim",
                "OCaml",
                "Racket",
                "SAS",
                "Zig",
            ] {
                let start = crate::worktime::used();
                let _ = parts(language, &text).map(|parts| Clean::new(&text, &parts));
                let took = crate::worktime::used() - start;
                assert!(took.as_secs() < 2, "{language} {unit}: {took:?}");
            }
        }
    }
}
