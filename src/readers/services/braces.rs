//! Statements with braces, as BIND, Palo Alto Networks and F5 write them.
//! Everything borrows the text. A text that does not end, nests too deep or
//! holds too many statements gives nothing, and the reader says so.

/// What ends a statement that has no braces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Ends {
    /// `algorithm hmac-md5;`
    Semicolon,
    /// `ciphers DEFAULT`
    Line,
}

/// The deepest nesting that is followed.
const MAX_DEPTH: usize = 64;
/// The most statements, and the most words, of one text.
const MAX_STATEMENTS: usize = 500_000;
const MAX_WORDS: usize = 2_000_000;

/// One statement: its words, each with its line, and what stands in the
/// braces behind them.
#[derive(Debug, Default)]
pub(super) struct Statement<'a> {
    pub line: u32,
    pub words: Vec<(u32, &'a str)>,
    pub inside: Vec<Statement<'a>>,
    /// It has braces, also when nothing stands in them
    pub block: bool,
}

impl<'a> Statement<'a> {
    pub(super) fn word(&self, at: usize) -> &'a str {
        self.words.get(at).map_or("", |word| word.1)
    }

    /// The first statement in the braces that starts with this word.
    pub(super) fn child(&self, name: &str) -> Option<&Self> {
        self.inside
            .iter()
            .find(|s| s.word(0).eq_ignore_ascii_case(name))
    }

    /// The words behind the first one, and those in the braces: a list may be
    /// written both ways.
    pub(super) fn values(&self) -> Vec<(u32, &'a str)> {
        let inside = self.inside.iter().flat_map(|s| s.words.iter());
        self.words.iter().skip(1).chain(inside).copied().collect()
    }
}

/// Where a quoted text ends: behind the next quote with no sign `\` before it.
fn closing_quote(rest: &str) -> Option<usize> {
    let mut escaped = false;
    for (at, byte) in rest.bytes().enumerate() {
        match byte {
            _ if escaped => escaped = false,
            b'\\' => escaped = true,
            b'"' => return Some(at),
            _ => {}
        }
    }
    None
}

/// The statements of a text whose first line has this number.
pub(super) fn read(text: &str, first_line: u32, ends: Ends) -> Option<Vec<Statement<'_>>> {
    let bytes = text.as_bytes();
    let mut line = first_line;
    let mut at = 0;
    let mut here: Vec<Statement<'_>> = Vec::new();
    let mut around: Vec<(Vec<Statement<'_>>, Statement<'_>)> = Vec::new();
    let mut current = Statement::default();
    let (mut statements, mut words) = (0_usize, 0_usize);
    let lines_in =
        |part: &str| u32::try_from(part.bytes().filter(|b| *b == b'\n').count()).unwrap_or(0);
    while let Some(byte) = bytes.get(at) {
        let rest = text.get(at..)?;
        let semicolons = ends == Ends::Semicolon;
        let ended = match byte {
            b'\n' => {
                line = line.saturating_add(1);
                at += 1;
                !semicolons
            }
            b';' if semicolons => {
                at += 1;
                true
            }
            b' ' | b'\t' | b'\r' => {
                at += 1;
                false
            }
            b'#' => {
                at += rest.find('\n').unwrap_or(rest.len());
                false
            }
            b'/' if semicolons && rest.starts_with("//") => {
                at += rest.find('\n').unwrap_or(rest.len());
                false
            }
            b'/' if semicolons && rest.starts_with("/*") => {
                let length = rest.find("*/")? + 2;
                line = line.saturating_add(lines_in(rest.get(..length)?));
                at += length;
                false
            }
            b'{' => {
                if around.len() >= MAX_DEPTH {
                    return None;
                }
                if current.words.is_empty() {
                    current.line = line;
                }
                current.block = true;
                around.push((std::mem::take(&mut here), std::mem::take(&mut current)));
                at += 1;
                continue;
            }
            b'}' => {
                if !current.words.is_empty() {
                    here.push(std::mem::take(&mut current));
                    statements += 1;
                }
                let (outer, mut statement) = around.pop()?;
                statement.inside = std::mem::replace(&mut here, outer);
                here.push(statement);
                statements += 1;
                at += 1;
                false
            }
            _ => {
                let (word, length) = if *byte == b'"' {
                    let end = closing_quote(rest.get(1..)?)?;
                    (rest.get(1..=end)?, end + 2)
                } else {
                    let stops = |c: char| {
                        c.is_ascii_whitespace()
                            || matches!(c, '{' | '}' | '"')
                            || (semicolons && c == ';')
                    };
                    let end = rest.find(stops).unwrap_or(rest.len());
                    (rest.get(..end)?, end)
                };
                if current.words.is_empty() {
                    current.line = line;
                }
                current.words.push((line, word));
                words += 1;
                line = line.saturating_add(lines_in(rest.get(..length)?));
                at += length;
                false
            }
        };
        if ended && !current.words.is_empty() {
            here.push(std::mem::take(&mut current));
            statements += 1;
        }
        if statements > MAX_STATEMENTS || words > MAX_WORDS {
            return None;
        }
    }
    if !around.is_empty() || (ends == Ends::Semicolon && !current.words.is_empty()) {
        return None;
    }
    if !current.words.is_empty() {
        here.push(current);
    }
    Some(here)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statements_keep_their_lines_words_and_braces() {
        let text = "// a { b\noptions { // c\n directory \"/a; b\"; };\n/* x\n y */ key \"k\" {\n algorithm hmac-md5; };\n";
        let all = read(text, 1, Ends::Semicolon).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(
            (all[0].word(0), all[0].line, all[0].block),
            ("options", 2, true)
        );
        assert_eq!(all[0].inside[0].words, [(3, "directory"), (3, "/a; b")]);
        assert_eq!((all[1].word(1), all[1].line), ("k", 5));
        assert_eq!(
            all[1].child("ALGORITHM").unwrap().values(),
            [(6, "hmac-md5")]
        );

        let text =
            "ltm a {\n ciphers A:!B\n options { x y }\n empty { }\n text \"a \\\" {\nb\"\n}\nc d\n";
        let all = read(text, 10, Ends::Line).unwrap();
        assert_eq!(all.len(), 2);
        let inside = &all[0].inside;
        assert_eq!(inside[0].words, [(11, "ciphers"), (11, "A:!B")]);
        assert_eq!(inside[1].values(), [(12, "x"), (12, "y")]);
        assert!(inside[2].block && inside[2].inside.is_empty());
        assert_eq!(inside[3].word(1), "a \\\" {\nb");
        assert_eq!((all[1].line, all[1].word(0)), (17, "c"));
    }

    #[test]
    fn a_text_that_does_not_end_gives_nothing() {
        for text in ["a {", "a }", "a \"b", "a", "/* a"] {
            assert!(read(text, 1, Ends::Semicolon).is_none(), "{text}");
        }
        let deep = format!("{}{}", "a { ".repeat(100), "}".repeat(100));
        assert!(read(&deep, 1, Ends::Semicolon).is_none());
    }
}
