//! A walk over a JSON or a TOML text, value by value, with the path of names
//! that leads to each value and its line.
//!
//! A lock file can hold a hundred thousand parts, of which a handful is
//! wanted. So nothing is built up here: a value is shown once and forgotten.
//! What does not follow the format ends the walk, and the caller says that
//! the file was read in part.
//!
//! The forms: RFC 8259 for JSON, <https://toml.io/en/v1.0.0> for TOML. Two
//! things that writers of such files leave behind are passed over: a comma
//! before a closing bracket, and a comment in JSON.

use std::borrow::Cow;

/// How deep lists and tables may lie in each other.
const MOST_DEPTH: usize = 200;

/// One step of the way to a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::readers) enum Step<'a> {
    /// The name of a member
    Name(Cow<'a, str>),
    /// Any item of a list
    Item,
}

/// What the walk sees at a path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::readers) enum Seen<'a> {
    /// A text
    Text(Cow<'a, str>),
    /// A number, a date, `true`, `false` or `null`, as it is written
    Bare(&'a str),
    /// An item of a list of tables begins (`[[package]]`)
    Begin,
    /// The table or the list with this path ends
    End,
}

/// The name at a place of the path.
pub(in crate::readers) fn name<'p>(path: &'p [Step<'_>], at: usize) -> Option<&'p str> {
    match path.get(at) {
        Some(Step::Name(name)) => Some(name.as_ref()),
        _ => None,
    }
}

/// Whether the path begins with these names.
pub(super) fn begins(path: &[Step<'_>], names: &[&str]) -> bool {
    names
        .iter()
        .enumerate()
        .all(|(at, wanted)| name(path, at) == Some(*wanted))
}

/// Where the walk stands in the text.
struct At<'a> {
    text: &'a str,
    at: usize,
    line: u32,
}

impl<'a> At<'a> {
    fn new(text: &'a str) -> Self {
        Self {
            text,
            at: 0,
            line: 1,
        }
    }

    fn byte(&self) -> Option<u8> {
        self.text.as_bytes().get(self.at).copied()
    }

    fn rest(&self) -> &'a str {
        self.text.get(self.at..).unwrap_or("")
    }

    /// Go over blanks and line ends, and over a comment that begins with one
    /// of these signs.
    fn blanks(&mut self, comment: &[&str], lines: bool) {
        while let Some(byte) = self.byte() {
            match byte {
                b'\n' if lines => {
                    self.line = self.line.saturating_add(1);
                    self.at += 1;
                }
                b' ' | b'\t' | b'\r' => self.at += 1,
                b'#' | b'/' if comment.iter().any(|sign| self.rest().starts_with(sign)) => {
                    if self.rest().starts_with("/*") {
                        let Some(end) = self.rest().find("*/") else {
                            self.at = self.text.len();
                            return;
                        };
                        let inside = self.rest().get(..end).unwrap_or("");
                        self.count(inside);
                        self.at += end + 2;
                    } else {
                        let end = self.rest().find('\n').unwrap_or(self.rest().len());
                        self.at += end;
                    }
                }
                _ => return,
            }
        }
    }

    fn count(&mut self, text: &str) {
        let more = text.bytes().filter(|byte| *byte == b'\n').count();
        self.line = self
            .line
            .saturating_add(u32::try_from(more).unwrap_or(u32::MAX));
    }

    /// The text in double quotes that begins here.
    fn quoted(&mut self) -> Option<Cow<'a, str>> {
        let start = self.at.checked_add(1)?;
        let bytes = self.text.as_bytes();
        let mut at = start;
        let mut plain = true;
        loop {
            match bytes.get(at)? {
                b'"' => break,
                b'\\' => {
                    plain = false;
                    at = at.checked_add(2)?;
                }
                // No line end stands in a text of one line.
                b'\n' => return None,
                _ => at += 1,
            }
        }
        let inside = self.text.get(start..at)?;
        self.at = at + 1;
        if plain {
            Some(Cow::Borrowed(inside))
        } else {
            unescaped(inside).map(Cow::Owned)
        }
    }

    /// A number or a word, up to the next sign of the format.
    fn bare(&mut self) -> &'a str {
        let rest = self.rest();
        let end = rest
            .find([',', ']', '}', '\n', '\r', '#', ' ', '\t'])
            .unwrap_or(rest.len());
        self.at += end;
        rest.get(..end).unwrap_or("")
    }
}

/// A text with its escapes undone, as JSON and TOML write them.
fn unescaped(text: &str) -> Option<String> {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('\\') {
        out.push_str(rest.get(..at)?);
        rest = rest.get(at + 1..)?;
        let sign = rest.chars().next()?;
        rest = rest.get(sign.len_utf8()..)?;
        let code = |text: &str, digits: usize| {
            let code = text.get(..digits)?;
            u32::from_str_radix(code, 16).ok()
        };
        match sign {
            'b' => out.push('\u{8}'),
            'f' => out.push('\u{c}'),
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            'e' => out.push('\u{1b}'),
            'u' => {
                let first = code(rest, 4)?;
                rest = rest.get(4..)?;
                // Two halves of a character beyond the first plane.
                let second = rest
                    .strip_prefix("\\u")
                    .filter(|_| (0xD800..0xDC00).contains(&first))
                    .and_then(|behind| code(behind, 4))
                    .filter(|second| (0xDC00..0xE000).contains(second));
                let whole = match second {
                    Some(second) => {
                        rest = rest.get(6..)?;
                        0x1_0000 + ((first - 0xD800) << 10) + (second - 0xDC00)
                    }
                    None => first,
                };
                out.push(char::from_u32(whole).unwrap_or('\u{fffd}'));
            }
            'U' => {
                out.push(char::from_u32(code(rest, 8)?).unwrap_or('\u{fffd}'));
                rest = rest.get(8..)?;
            }
            '"' | '\\' | '/' => out.push(sign),
            _ => return None,
        }
    }
    out.push_str(rest);
    Some(out)
}

/// Walk over a JSON text. Whether it was read to its end.
pub(super) fn json<'a>(text: &'a str, mut each: impl FnMut(&[Step<'a>], Seen<'a>, u32)) -> bool {
    const COMMENTS: &[&str] = &["//", "/*"];
    let mut at = At::new(text);
    let mut path: Vec<Step<'a>> = Vec::new();
    // For each open bracket whether it is a table.
    let mut open: Vec<bool> = Vec::new();
    let mut wants_name = false;
    // Whether a comma or an opening bracket stands in front.
    let mut parted = true;
    loop {
        at.blanks(COMMENTS, true);
        let Some(byte) = at.byte() else {
            // Nothing behind the last value.
            return open.is_empty() && !parted;
        };
        if open.is_empty() && !parted {
            return false;
        }
        let ended = match byte {
            b',' if !parted => {
                at.at += 1;
                parted = true;
                false
            }
            b'}' | b']' => {
                let table = byte == b'}';
                if open.pop() != Some(table) || (table && !wants_name) {
                    return false;
                }
                at.at += 1;
                if !table {
                    path.pop();
                }
                each(&path, Seen::End, at.line);
                true
            }
            _ if !parted => return false,
            b'"' if wants_name => {
                let Some(name) = at.quoted() else {
                    return false;
                };
                at.blanks(COMMENTS, true);
                if at.byte() != Some(b':') {
                    return false;
                }
                at.at += 1;
                path.push(Step::Name(name));
                wants_name = false;
                false
            }
            _ if wants_name => return false,
            b'{' | b'[' => {
                if open.len() >= MOST_DEPTH {
                    return false;
                }
                at.at += 1;
                let table = byte == b'{';
                open.push(table);
                if !table {
                    path.push(Step::Item);
                }
                wants_name = table;
                false
            }
            b'"' => {
                let line = at.line;
                let Some(value) = at.quoted() else {
                    return false;
                };
                each(&path, Seen::Text(value), line);
                true
            }
            _ => {
                let word = at.bare();
                let first = word.bytes().next();
                let good = matches!(word, "true" | "false" | "null")
                    || first.is_some_and(|c| c.is_ascii_digit() || c == b'-');
                if !good {
                    return false;
                }
                each(&path, Seen::Bare(word), at.line);
                true
            }
        };
        if ended {
            // The value is complete: its name goes.
            parted = false;
            wants_name = open.last() == Some(&true);
            if wants_name {
                path.pop();
            }
        }
    }
}

/// Walk over a TOML text. Whether it was read to its end.
pub(in crate::readers) fn toml<'a>(
    text: &'a str,
    mut each: impl FnMut(&[Step<'a>], Seen<'a>, u32),
) -> bool {
    let mut at = At::new(text);
    let mut path: Vec<Step<'a>> = Vec::new();
    loop {
        at.blanks(&["#"], true);
        match at.byte() {
            None => {
                each(&path, Seen::End, at.line);
                return true;
            }
            Some(b'[') => {
                let line = at.line;
                each(&path, Seen::End, line);
                path.clear();
                let list = at.rest().starts_with("[[");
                at.at += if list { 2 } else { 1 };
                if !names(&mut at, &mut path) {
                    return false;
                }
                let end = if list { "]]" } else { "]" };
                if !at.rest().starts_with(end) {
                    return false;
                }
                at.at += end.len();
                if list {
                    path.push(Step::Item);
                    each(&path, Seen::Begin, line);
                }
            }
            Some(_) => {
                if !member(&mut at, &mut path, &mut each, 0) {
                    return false;
                }
            }
        }
        // Nothing else stands on the line.
        at.blanks(&["#"], false);
        if !matches!(at.byte(), None | Some(b'\n')) {
            return false;
        }
    }
}

/// The names of a key with dots in it, added to the path.
fn names<'a>(at: &mut At<'a>, path: &mut Vec<Step<'a>>) -> bool {
    loop {
        at.blanks(&[], false);
        let name = match at.byte() {
            Some(b'"') => at.quoted(),
            Some(b'\'') => {
                let rest = at.rest().get(1..).unwrap_or("");
                let line = rest.find('\n').unwrap_or(rest.len());
                rest.find('\'').filter(|end| *end < line).map(|end| {
                    at.at += end + 2;
                    Cow::Borrowed(rest.get(..end).unwrap_or(""))
                })
            }
            _ => {
                let rest = at.rest();
                let end = rest
                    .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
                    .unwrap_or(rest.len());
                at.at += end;
                rest.get(..end)
                    .filter(|name| !name.is_empty())
                    .map(Cow::Borrowed)
            }
        };
        let Some(name) = name else {
            return false;
        };
        if path.len() >= MOST_DEPTH {
            return false;
        }
        path.push(Step::Name(name));
        at.blanks(&[], false);
        if at.byte() != Some(b'.') {
            return true;
        }
        at.at += 1;
    }
}

/// `name = value`.
fn member<'a>(
    at: &mut At<'a>,
    path: &mut Vec<Step<'a>>,
    each: &mut impl FnMut(&[Step<'a>], Seen<'a>, u32),
    depth: usize,
) -> bool {
    let before = path.len();
    if !names(at, path) || at.byte() != Some(b'=') {
        return false;
    }
    at.at += 1;
    at.blanks(&[], false);
    let read = value(at, path, each, depth);
    path.truncate(before);
    read
}

fn value<'a>(
    at: &mut At<'a>,
    path: &mut Vec<Step<'a>>,
    each: &mut impl FnMut(&[Step<'a>], Seen<'a>, u32),
    depth: usize,
) -> bool {
    // Deeper than any such file, and shallow enough for the stack.
    if depth > 32 {
        return false;
    }
    let line = at.line;
    match at.byte() {
        Some(quote @ (b'"' | b'\'')) => {
            let three = if quote == b'"' { "\"\"\"" } else { "'''" };
            if at.rest().starts_with(three) {
                // A text of several lines: no name or version stands in one.
                let Some(inside) = at.rest().get(3..) else {
                    return false;
                };
                let Some(end) = end_of_long(inside, three) else {
                    return false;
                };
                let whole = inside.get(..end).unwrap_or("");
                at.count(whole);
                at.at += end + 6;
                each(path, Seen::Text(Cow::Borrowed(whole)), line);
                return true;
            }
            let text = if quote == b'"' {
                at.quoted()
            } else {
                let rest = at.rest().get(1..).unwrap_or("");
                let line = rest.find('\n').unwrap_or(rest.len());
                rest.find('\'').filter(|end| *end < line).map(|end| {
                    at.at += end + 2;
                    Cow::Borrowed(rest.get(..end).unwrap_or(""))
                })
            };
            let Some(text) = text else {
                return false;
            };
            each(path, Seen::Text(text), line);
        }
        Some(b'[') => {
            at.at += 1;
            path.push(Step::Item);
            loop {
                at.blanks(&["#"], true);
                match at.byte() {
                    Some(b']') => break,
                    Some(_) if value(at, path, each, depth + 1) => {}
                    _ => return false,
                }
                at.blanks(&["#"], true);
                match at.byte() {
                    Some(b',') => at.at += 1,
                    Some(b']') => break,
                    _ => return false,
                }
            }
            at.at += 1;
            path.pop();
            each(path, Seen::End, at.line);
        }
        Some(b'{') => {
            at.at += 1;
            loop {
                at.blanks(&["#"], true);
                if at.byte() == Some(b'}') {
                    break;
                }
                if !member(at, path, each, depth + 1) {
                    return false;
                }
                at.blanks(&["#"], true);
                match at.byte() {
                    Some(b',') => at.at += 1,
                    Some(b'}') => break,
                    _ => return false,
                }
            }
            at.at += 1;
            each(path, Seen::End, at.line);
        }
        Some(_) => {
            let from = at.at;
            let mut word = at.bare();
            if word.is_empty() {
                return false;
            }
            // A date may have a blank before its time.
            let is_date = word.len() == 10 && word.bytes().filter(|c| *c == b'-').count() == 2;
            let behind = at.rest().as_bytes();
            if is_date && behind.first() == Some(&b' ') && behind.get(3) == Some(&b':') {
                at.at += 1;
                at.bare();
                word = at.text.get(from..at.at).unwrap_or(word);
            }
            each(path, Seen::Bare(word), line);
        }
        None => return false,
    }
    true
}

/// Where a text of several lines ends, before its three quotes. A quote
/// behind a backslash does not end it.
fn end_of_long(text: &str, three: &str) -> Option<usize> {
    let mut from = 0;
    loop {
        let end = from + text.get(from..)?.find(three)?;
        let behind = text
            .get(..end)?
            .bytes()
            .rev()
            .take_while(|byte| *byte == b'\\')
            .count();
        if three == "'''" || behind % 2 == 0 {
            return Some(end);
        }
        from = end + 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn way(path: &[Step<'_>]) -> String {
        let steps: Vec<&str> = path
            .iter()
            .map(|step| match step {
                Step::Name(name) => name.as_ref(),
                Step::Item => "*",
            })
            .collect();
        steps.join("/")
    }

    /// A walk that shows each value to the closure.
    type Walk = fn(&str, &mut dyn FnMut(&[Step<'_>], Seen<'_>, u32)) -> bool;

    fn all(text: &str, walk: Walk) -> (Vec<String>, bool) {
        let mut out = Vec::new();
        let whole = walk(text, &mut |path, seen, line| {
            let what = match seen {
                Seen::Text(text) => format!("'{text}'"),
                Seen::Bare(word) => word.to_string(),
                Seen::Begin => "begin".to_string(),
                Seen::End => return,
            };
            out.push(format!("{line} {} {what}", way(path)));
        });
        (out, whole)
    }

    fn of_json(text: &str) -> (Vec<String>, bool) {
        all(text, |text, each| json(text, |a, b, c| each(a, b, c)))
    }

    fn of_toml(text: &str) -> (Vec<String>, bool) {
        all(text, |text, each| toml(text, |a, b, c| each(a, b, c)))
    }

    #[test]
    fn a_json_text_is_gone_over_with_the_path_and_the_line_of_each_value() {
        let text = "{\n \"a\": {\"b\": \"x\", \"\": 1.5},\n \"l\": [true, {\"c\": null}, \"\\u00e9\\n\"],\n \
                    // said\n \"e\": \"\\ud83d\\ude00\",\n}\n";
        let (found, whole) = of_json(text);
        assert!(whole);
        assert_eq!(
            found,
            [
                "2 a/b 'x'",
                "2 a/ 1.5",
                "3 l/* true",
                "3 l/*/c null",
                "3 l/* 'é\n'",
                "5 e '\u{1f600}'",
            ]
        );
        assert_eq!(of_json("\"alone\"").0, ["1  'alone'"]);
    }

    #[test]
    fn a_json_text_that_breaks_the_rules_is_said_not_to_be_read_whole() {
        for text in [
            "",
            "{",
            "{\"a\"}",
            "{\"a\": }",
            "{\"a\": 1 \"b\": 2}",
            "{\"a\": 1]",
            "[1, 2}",
            "{\"a\": \"b}",
            "{\"a\": \"b\nc\"}",
            "{\"a\": word}",
            "{} {}",
            "{1: 2}",
            "[1",
            "{\"a\": \"\\x\"}",
            "{\"a\": /* no end",
        ] {
            assert!(!of_json(text).1, "{text}");
        }
        // Deep nesting ends the walk and not the program.
        assert!(!of_json(&"[".repeat(1_000_000)).1);
        assert!(!of_json(&"{\"a\":".repeat(1_000_000)).1);
        let deep = format!("{}1{}", "[".repeat(150), "]".repeat(150));
        assert!(of_json(&deep).1);
    }

    #[test]
    fn a_toml_text_is_gone_over_like_a_json_text() {
        let text = "# said\nname = 'x' # why\n[a.\"b.c\"]\nd = \"\\u00e9\"\ne = [\n  \"1\", # one\n  \
                    { f = 2, g.h = true },\n]\n[[package]]\nname = \"p\"\nlong = \"\"\"\n[no]\nq = 1\n\"\"\"\n\
                    [package.source]\ntype = \"git\"\n[[package]]\nat = 1979-05-27T07:32:00Z\n\
                    day = 1979-05-27 # a day\ntime = 1979-05-27 07:32:00 # a time\nlast = 1\n";
        let (found, whole) = of_toml(text);
        assert!(whole);
        assert_eq!(
            found,
            [
                "2 name 'x'",
                "4 a/b.c/d 'é'",
                "6 a/b.c/e/* '1'",
                "7 a/b.c/e/*/f 2",
                "7 a/b.c/e/*/g/h true",
                "9 package/* begin",
                "10 package/*/name 'p'",
                "11 package/*/long '\n[no]\nq = 1\n'",
                "16 package/source/type 'git'",
                "17 package/* begin",
                "18 package/*/at 1979-05-27T07:32:00Z",
                "19 package/*/day 1979-05-27",
                "20 package/*/time 1979-05-27 07:32:00",
                "21 package/*/last 1",
            ]
        );
    }

    #[test]
    fn a_toml_text_that_breaks_the_rules_is_said_not_to_be_read_whole() {
        for text in [
            "a",
            "a = ",
            "a = 1 b = 2",
            "[a",
            "[[a]",
            "[]",
            "a = \"x",
            "a = 'x",
            "a = \"\"\"x",
            "a = [1, 2",
            "a = [1 2]",
            "a = {b = 1",
            "a = {b}",
            "= 1",
        ] {
            assert!(!of_toml(text).1, "{text}");
        }
        assert!(!of_toml(&format!("a = {}", "[".repeat(1_000_000))).1);
        assert!(!of_toml(&format!("a = {}", "{a=".repeat(1_000_000))).1);
        assert!(!of_toml(&format!("[{}]", vec!["a"; 100_000].join("."))).1);
        assert_eq!(of_toml("").0, Vec::<String>::new());
        assert!(of_toml("").1);
    }
}
