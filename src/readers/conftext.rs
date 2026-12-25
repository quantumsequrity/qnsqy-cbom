//! Line-oriented configuration text: one setting per line, the way most
//! server configuration files are written.
//!
//! This is not a parser for any one format. It splits a line into a name,
//! what separates the name from the value, and the value, and leaves the
//! meaning to the reader that knows the names.

use crate::limits::Limits;
use std::borrow::Cow;

/// What stands between the name of a setting and its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sep {
    /// White space (`ssl_protocols TLSv1.2;`)
    Space,
    /// An equals sign (`MinProtocol = TLSv1.2`)
    Assign,
    /// A colon (`minVersion: VersionTLS12`)
    Colon,
}

/// One line of settings text, without its comment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    /// Line number, starting at 1. A setting continued over several lines
    /// has the number of its first line.
    pub number: u32,
    /// Leading white space of the line, in bytes
    pub indent: usize,
    /// How many bytes stand in front of the name: the white space, and the
    /// dash of an item of a list
    pub column: usize,
    /// The name of the setting. Empty for a line that does not start with a
    /// name.
    pub key: String,
    /// What stands between name and value
    pub sep: Sep,
    /// The value, without a closing `;` or `,`
    pub value: String,
    /// The whole line, trimmed, without its comment and without a leading
    /// list dash
    pub raw: String,
    /// The line is an item of a YAML list (`- item`)
    pub list_item: bool,
}

impl Line {
    /// The name in lower case.
    #[must_use]
    pub fn key_lower(&self) -> String {
        self.key.to_ascii_lowercase()
    }
}

/// The text of a line without its comment. A `#` starts a comment at the
/// start of the line or after white space, outside quotes.
fn strip_comment(body: &str) -> &str {
    if body.starts_with('#') || body.starts_with("//") || body.starts_with(';') {
        return "";
    }
    let mut quote: Option<char> = None;
    let mut previous = ' ';
    for (index, c) in body.char_indices() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None if c == '"' || c == '\'' => quote = Some(c),
            None if c == '#' && previous.is_whitespace() => {
                return body.get(..index).unwrap_or(body).trim_end();
            }
            None => {}
        }
        previous = c;
    }
    body
}

/// Blanks in place of a comment, one for each byte. Its lines stay lines.
fn blanks_for(comment: &str, out: &mut String) {
    for sign in comment.chars() {
        if sign == '\n' {
            out.push('\n');
        } else {
            out.extend(std::iter::repeat_n(' ', sign.len_utf8()));
        }
    }
}

/// A text with blanks in place of its comments, for a format that is not read
/// line by line: every other sign keeps its place. The second value says
/// whether the last comment has an end. Known are `/* ... */` and, behind one
/// of the marks in `to_the_end`, the rest of a line. What stands between two of
/// the `quotes` on one line is no comment.
pub(super) fn without_comments<'a>(
    text: &'a str,
    quotes: &[char],
    to_the_end: &[&str],
) -> (Cow<'a, str>, bool) {
    if !text.contains("/*") && !to_the_end.iter().any(|mark| text.contains(mark)) {
        return (Cow::Borrowed(text), true);
    }
    let mut out = String::with_capacity(text.len());
    let mut quote: Option<char> = None;
    let mut rest = text;
    while let Some(sign) = rest.chars().next() {
        let comment = if quote.is_some() {
            None
        } else if let Some(behind) = rest.strip_prefix("/*") {
            let end = behind.find("*/").map(|at| at + "/**/".len());
            Some(end.unwrap_or(rest.len() + 1))
        } else if to_the_end.iter().any(|mark| rest.starts_with(mark)) {
            Some(rest.find('\n').unwrap_or(rest.len()))
        } else {
            None
        };
        if let Some(end) = comment {
            let (inside, behind) = rest.split_at_checked(end).unwrap_or((rest, ""));
            blanks_for(inside, &mut out);
            if end > rest.len() {
                return (Cow::Owned(out), false);
            }
            rest = behind;
            continue;
        }
        let mut length = sign.len_utf8();
        match quote {
            _ if sign == '\n' => quote = None,
            // The sign behind it is itself, whatever it is.
            Some(_) if sign == '\\' => {
                let next = rest.get(length..).and_then(|rest| rest.chars().next());
                length += next.filter(|c| *c != '\n').map_or(0, char::len_utf8);
            }
            Some(mark) if sign == mark => quote = None,
            None if quotes.contains(&sign) => quote = Some(sign),
            _ => {}
        }
        let (taken, behind) = rest.split_at_checked(length).unwrap_or((rest, ""));
        out.push_str(taken);
        rest = behind;
    }
    (Cow::Owned(out), true)
}

/// The same for a text in HCL, the language of Vault, Nomad and Terraform:
/// `#`, `//` and `/* */` ("Comments and Whitespace" of its native syntax).
/// What stands in quotes is no comment, but in quotes a template can hold code
/// again (`"${f("a")}"`). A here-document, which begins behind `<<` and a word
/// and ends with a line that is this word, stays as it is.
pub(super) fn without_comments_of_hcl(text: &str) -> (Cow<'_, str>, bool) {
    if !["#", "//", "/*"].iter().any(|mark| text.contains(mark)) {
        return (Cow::Borrowed(text), true);
    }
    let mut out = String::with_capacity(text.len());
    let mut comment = false;
    let mut here: Option<&str> = None;
    for line in text.split_inclusive('\n') {
        if here.is_some() {
            out.push_str(line);
            here = here.filter(|word| line.trim() != *word);
            continue;
        }
        // The quotes and the braces of templates that are open, the last one
        // at the end.
        let mut open: Vec<char> = Vec::new();
        let mut rest = line;
        while let Some(sign) = rest.chars().next() {
            let quoted = open.last() == Some(&'"');
            let mut in_comment = true;
            let length = if comment {
                let end = rest.find("*/").map(|at| at + 2);
                comment = end.is_none();
                end.unwrap_or(rest.len())
            } else if !quoted && rest.starts_with("/*") {
                comment = true;
                2
            } else if !quoted && (sign == '#' || rest.starts_with("//")) {
                rest.len()
            } else {
                in_comment = false;
                let behind = rest.get(sign.len_utf8()..).unwrap_or("");
                let next = behind.chars().next();
                match sign {
                    '\\' if quoted => 1 + next.map_or(0, char::len_utf8),
                    // `$${` is no template.
                    '$' | '%' if quoted && next == Some(sign) => 2,
                    '$' | '%' if quoted && next == Some('{') => {
                        open.push('{');
                        2
                    }
                    '"' if quoted => {
                        open.pop();
                        1
                    }
                    '"' => {
                        open.push('"');
                        1
                    }
                    '{' if !quoted && !open.is_empty() => {
                        open.push('{');
                        1
                    }
                    '}' if !quoted && !open.is_empty() => {
                        open.pop();
                        1
                    }
                    '<' if open.is_empty() && next == Some('<') => {
                        let word = rest.get(2..).unwrap_or("").trim();
                        let word = word.strip_prefix('-').unwrap_or(word);
                        let is_word = |c: char| c.is_alphanumeric() || matches!(c, '_' | '-');
                        here = Some(word).filter(|w| !w.is_empty() && w.chars().all(is_word));
                        2
                    }
                    _ => sign.len_utf8(),
                }
            };
            let (taken, behind) = rest.split_at_checked(length).unwrap_or((rest, ""));
            if in_comment {
                blanks_for(taken, &mut out);
            } else {
                out.push_str(taken);
            }
            rest = behind;
        }
    }
    (Cow::Owned(out), !comment)
}

/// A value up to the mark that ends a text around it: settings that stand in
/// a string of a program end with the string, and its closing mark is no part
/// of the last of them. A mark that the value itself opened, and an apostrophe
/// inside a word, end nothing.
fn within_quotes(value: &str) -> &str {
    let mut open: Option<char> = None;
    for (at, c) in value.char_indices() {
        if !matches!(c, '"' | '\'' | '`') {
            continue;
        }
        let before = value.get(..at).and_then(|text| text.chars().next_back());
        if before == Some('\\') {
            continue;
        }
        let after = value.get(at + 1..).and_then(|text| text.chars().next());
        match open {
            Some(mark) if mark == c => open = None,
            Some(_) => {}
            // It opens a text where a word starts.
            None if before.is_none_or(|b| !b.is_alphanumeric() && !"\"'`".contains(b)) => {
                open = Some(c);
            }
            None if after.is_some_and(char::is_alphanumeric) => {}
            None => return value.get(..at).unwrap_or(value).trim_end(),
        }
    }
    value
}

pub(super) fn split(number: u32, indent: usize, text: &str) -> Option<Line> {
    let mut body = text.trim();
    if body.is_empty() {
        return None;
    }
    let mut list_item = false;
    let mut column = indent;
    if let Some(rest) = body.strip_prefix("- ") {
        let item = rest.trim_start();
        column += body.len() - item.len();
        body = item;
        list_item = true;
    }
    let raw = body.to_string();
    // A command-line flag (`--tls-min-version=VersionTLS12`).
    let named = body.strip_prefix("--").unwrap_or(body);
    let json_name = named.starts_with('"');
    let (key, rest) = match named.strip_prefix('"') {
        // A JSON member name.
        Some(after) => after.split_once('"').unwrap_or(("", named)),
        None => {
            let end = named
                .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-')))
                .unwrap_or(named.len());
            // `cipher@TLS = ...` (the policies of a system-wide crypto
            // policy) is another name than `cipher`.
            let end = match named.get(end..).filter(|rest| rest.starts_with('@')) {
                Some(rest) if end > 0 => rest
                    .find(|c: char| c.is_whitespace() || matches!(c, '=' | ':'))
                    .map_or(named.len(), |more| end + more),
                _ => end,
            };
            (
                named.get(..end).unwrap_or(""),
                named.get(end..).unwrap_or(""),
            )
        }
    };
    // A colon separates only when it follows the name at once (`key: value`).
    // After white space it is part of the value (`bind :443 ssl`).
    let colon_follows = rest.starts_with(':') || (json_name && rest.trim_start().starts_with(':'));
    let rest = rest.trim_start();
    let (sep, rest) = if let Some(after) = rest.strip_prefix('=') {
        if after.starts_with('>') {
            (Sep::Space, rest)
        } else {
            (Sep::Assign, after)
        }
    } else if colon_follows {
        (Sep::Colon, rest.strip_prefix(':').unwrap_or(rest))
    } else {
        (Sep::Space, rest)
    };
    let mut value = within_quotes(rest.trim());
    value = value.strip_suffix(';').unwrap_or(value).trim_end();
    value = value.strip_suffix(',').unwrap_or(value).trim_end();
    Some(Line {
        number,
        indent,
        column,
        key: key.to_string(),
        sep,
        value: value.to_string(),
        raw,
        list_item,
    })
}

/// The setting lines of a text. Comment lines and empty lines are left out;
/// a line that ends with a backslash is joined with the next. The second
/// value is true when a limit cut the reading short.
#[must_use]
pub fn lines(text: &str, limits: &Limits) -> (Vec<Line>, bool) {
    let mut out = Vec::new();
    let mut cut = false;
    let mut pending: Option<(u32, usize, String)> = None;
    for (index, physical) in text.lines().enumerate() {
        if index >= limits.text_max_lines {
            cut = true;
            break;
        }
        if physical.len() > limits.text_max_line_bytes {
            cut = true;
            pending = None;
            continue;
        }
        let number = u32::try_from(index + 1).unwrap_or(u32::MAX);
        let indent = physical.len() - physical.trim_start().len();
        let body = strip_comment(physical.trim());
        let (start, first_indent, mut joined) =
            pending.take().unwrap_or((number, indent, String::new()));
        if let Some(head) = body.strip_suffix('\\') {
            joined.push_str(head.trim_end());
            joined.push(' ');
            if joined.len() <= limits.text_max_line_bytes {
                pending = Some((start, first_indent, joined));
            } else {
                cut = true;
            }
            continue;
        }
        joined.push_str(body);
        if let Some(line) = split(start, first_indent, &joined) {
            out.push(line);
        }
    }
    (out, cut)
}

/// Whether [`lines`] leaves out a line for which `wanted` holds: one that is
/// too long, judged by its start, or one behind the last line that is read.
/// Files that are no settings have long lines too, and nothing is lost there.
pub(super) fn leaves_out(text: &str, limits: &Limits, wanted: impl Fn(&Line) -> bool) -> bool {
    let is_wanted = |line: &str| {
        let start: String = line.trim_start().chars().take(200).collect();
        split(0, 0, strip_comment(&start)).is_some_and(|line| wanted(&line))
    };
    // The length of a line that goes on in the next, and its start.
    let mut joined: Option<(usize, &str)> = None;
    for (index, line) in text.lines().enumerate() {
        if index >= limits.text_max_lines {
            if is_wanted(line) {
                return true;
            }
            continue;
        }
        let (before, first) = joined.take().unwrap_or((0, line));
        let length = before.saturating_add(line.len());
        if length > limits.text_max_line_bytes {
            if is_wanted(first) {
                return true;
            }
        } else if line.trim_end().ends_with('\\') {
            joined = Some((length, first));
        }
    }
    false
}

/// A value without one pair of surrounding quotes.
#[must_use]
pub fn unquote(value: &str) -> &str {
    let v = value.trim();
    for q in ['"', '\''] {
        if let Some(inner) = v.strip_prefix(q).and_then(|r| r.strip_suffix(q)) {
            return inner;
        }
    }
    v
}

/// The words of a value: split at white space and commas, without quotes
/// and brackets.
#[must_use]
pub fn words(value: &str) -> Vec<&str> {
    value
        .split(|c: char| c.is_whitespace() || c == ',')
        .map(|w| w.trim_matches(|c| matches!(c, '"' | '\'' | '[' | ']' | '(' | ')' | ';')))
        .filter(|w| !w.is_empty())
        .collect()
}

/// The most lines read of one list.
const MAX_LIST: usize = 1024;

/// The items of a list setting that starts at `lines[index]`: the items in
/// the value itself, or, for a YAML block list, a JSON array or a list in
/// program code written over several lines, the items on the lines that
/// follow.
#[must_use]
pub fn list_items(lines: &[Line], index: usize) -> Vec<String> {
    list_items_with_lines(lines, index)
        .0
        .into_iter()
        .map(|(_, value)| value)
        .collect()
}

/// List entries with the line on which each value was written. The second
/// value is true when the list goes on behind the last line that was read.
pub(super) fn list_items_with_lines(lines: &[Line], index: usize) -> (Vec<(u32, String)>, bool) {
    let Some(first) = lines.get(index) else {
        return (Vec::new(), false);
    };
    let inline = first.value.trim();
    let mut items = Vec::new();
    // A list in program code that goes on over several lines: `[]uint16{` in
    // Go, `vec![` or `&[` in Rust.
    if inline.len() > 1 && inline.ends_with(['{', '[']) && !inline.contains([',', '"', '\'']) {
        for (count, line) in lines.iter().skip(index + 1).enumerate() {
            let raw = line.raw.trim();
            if raw.starts_with(['}', ']', ')']) {
                break;
            }
            if count >= MAX_LIST {
                return (items, true);
            }
            let code = raw.split("//").next().unwrap_or(raw);
            items.extend(
                words(code)
                    .into_iter()
                    .map(|word| (line.number, word.to_string())),
            );
        }
        return (items, false);
    }
    if !inline.is_empty() && inline != "[" {
        items.extend(
            words(inline)
                .into_iter()
                .map(|word| (first.number, word.to_string())),
        );
        let open = inline.starts_with('[') && !inline.contains(']');
        if !open {
            return (items, false);
        }
    }
    for (count, line) in lines.iter().skip(index + 1).enumerate() {
        let raw = line.raw.trim();
        if raw.starts_with(']') {
            break;
        }
        let item = line.list_item || raw.starts_with(['"', '\'']);
        if item && line.sep != Sep::Colon && count >= MAX_LIST {
            return (items, true);
        }
        // `"A", "B",`: one line of a list with several names.
        let several = raw.starts_with('"') && raw.matches('"').count() > 2;
        if (line.list_item || raw.starts_with('\'') || several) && line.sep != Sep::Colon {
            items.extend(
                words(raw)
                    .into_iter()
                    .map(|word| (line.number, word.to_string())),
            );
        } else if raw.starts_with('"') && line.sep != Sep::Colon {
            items.push((line.number, line.key.clone()));
        } else {
            break;
        }
    }
    (items, false)
}

/// A value as the report shows it: the whole text, or its start with a mark
/// that says how long it is. This is for the eye only: what a value holds is
/// read from the value itself, never from the text that is shown.
#[must_use]
pub fn shown(text: &str, most: usize) -> String {
    let start: String = text.chars().take(most).collect();
    if start.len() == text.len() {
        return start;
    }
    format!("{start} ... ({} characters in all)", text.chars().count())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(text: &str) -> Vec<Line> {
        lines(text, &Limits::default()).0
    }

    #[test]
    fn the_three_separators() {
        let l = read(
            "ssl_protocols TLSv1.2 TLSv1.3;\nMinProtocol = TLSv1.2\nminVersion: VersionTLS12\n",
        );
        assert_eq!(l.len(), 3);
        assert_eq!(
            (l[0].key.as_str(), l[0].sep, l[0].value.as_str()),
            ("ssl_protocols", Sep::Space, "TLSv1.2 TLSv1.3")
        );
        assert_eq!(
            (l[1].key.as_str(), l[1].sep, l[1].value.as_str()),
            ("MinProtocol", Sep::Assign, "TLSv1.2")
        );
        assert_eq!(
            (l[2].key.as_str(), l[2].sep, l[2].value.as_str()),
            ("minVersion", Sep::Colon, "VersionTLS12")
        );
        assert_eq!(l[2].number, 3);
    }

    #[test]
    fn comments_and_empty_lines_are_left_out() {
        let l = read("# a comment\n\n  ; another\n// a third\nKexAlgorithms a,b # trailing\nssl_ciphers \"A:B#C\";\n");
        assert_eq!(l.len(), 2);
        assert_eq!(l[0].value, "a,b");
        assert_eq!(l[0].number, 5);
        // A hash inside quotes is not a comment.
        assert_eq!(unquote(&l[1].value), "A:B#C");
    }

    #[test]
    fn comments_in_hcl_become_blanks_but_not_what_only_looks_like_one() {
        for (text, wanted, whole) in [
            (
                "a = 1 // b\n# /* c\nd = 2 /* e\n f */ g = 3 #h",
                "a = 1 d = 2 g = 3",
                true,
            ),
            ("a = \"b//c#d/*\" # e", "a = \"b//c#d/*\"", true),
            // Code in quotes, with quotes of its own.
            (
                "a = \"${f(\"b/*\", {c = \"#\"})}//\" /* d */ e = \"$${\" // \"",
                "a = \"${f(\"b/*\", {c = \"#\"})}//\" e = \"$${\"",
                true,
            ),
            ("a = \"b \\\" # c\" # d", "a = \"b \\\" # c\"", true),
            // The text of another program.
            (
                "a = <<-EOT\n include /etc/*.conf; # b\n EOT\n/* c */ d = 1 << 2 # e\n",
                "a = <<-EOT include /etc/*.conf; # b EOT d = 1 << 2",
                true,
            ),
            ("# a <<EOT\nb = 1 # c\nEOT\n", "b = 1 EOT", true),
            ("a = 1 /* b\nc = 2", "a = 1", false),
            ("a = \"it is open\n/* b */ c", "a = \"it is open c", true),
            ("a = 1", "a = 1", true),
        ] {
            let (out, ends) = without_comments_of_hcl(text);
            assert_eq!(out.len(), text.len(), "{text}");
            assert_eq!(out.matches('\n').count(), text.matches('\n').count());
            let words: Vec<&str> = out.split_whitespace().collect();
            assert_eq!((words.join(" ").as_str(), ends), (wanted, whole), "{text}");
        }
        // One pass, however many texts and comments begin.
        for part in ["<<A\n", "/*\n", "\"${", "a = <<B\nB\n", "\"{\"", "#\n"] {
            let text = part.repeat(200_000);
            assert_eq!(without_comments_of_hcl(&text).0.len(), text.len());
        }
    }

    #[test]
    fn comments_become_blanks_and_everything_else_keeps_its_place() {
        let json = |text: &str| {
            let (out, whole) = without_comments(text, &['"'], &["//"]);
            assert_eq!(out.len(), text.len(), "{text}");
            assert_eq!(out.matches('\n').count(), text.matches('\n').count());
            (out.split_whitespace().collect::<Vec<_>>().join(" "), whole)
        };
        for (text, wanted, whole) in [
            ("{\"a\": 1} // b\n// c\n{}", "{\"a\": 1} {}", true),
            ("/* a\n é */{/**/}/***/", "{ }", true),
            ("\"https://*:5001\" // \"", "\"https://*:5001\"", true),
            ("\"a\\\"/* b\" /* \" */ c", "\"a\\\"/* b\" c", true),
            // A text in quotes does not go on in the next line.
            ("\"a\n/* b */ c", "\"a c", true),
            ("a /* b\n c", "a", false),
            ("a /*/ b", "a", false),
            ("a / b * c", "a / b * c", true),
            ("a \\", "a \\", true),
        ] {
            assert_eq!(json(text), (wanted.to_string(), whole), "{text}");
        }
        let (out, _) = without_comments("a = '/b/*.log' # c\nd /* e */", &['"', '\''], &["#"]);
        assert_eq!(out.trim_end(), "a = '/b/*.log'    \nd");
    }

    #[test]
    fn continued_lines_are_joined_under_the_first_line_number() {
        let l = read("jdk.tls.disabledAlgorithms=SSLv3, TLSv1, \\\n    RC4, DES\nnext=1\n");
        assert_eq!(l.len(), 2);
        assert_eq!(l[0].key, "jdk.tls.disabledAlgorithms");
        assert_eq!(l[0].value, "SSLv3, TLSv1, RC4, DES");
        assert_eq!(l[0].number, 1);
        assert_eq!(l[1].number, 3);
    }

    #[test]
    fn json_names_flags_and_list_dashes() {
        let l =
            read("\"cipher_suites\": [\"A\", \"B\"],\n- --tls-min-version=VersionTLS12\n- item\n");
        assert_eq!((l[0].key.as_str(), l[0].sep), ("cipher_suites", Sep::Colon));
        assert_eq!(words(&l[0].value), vec!["A", "B"]);
        assert_eq!(
            (l[1].key.as_str(), l[1].sep, l[1].value.as_str()),
            ("tls-min-version", Sep::Assign, "VersionTLS12")
        );
        assert!(l[1].list_item && l[2].list_item);
    }

    #[test]
    fn lists_inline_and_over_several_lines() {
        let yaml = read("cipher_suites:\n  - ECDHE-RSA-AES128-GCM-SHA256\n  - \"ECDHE-RSA-AES256-GCM-SHA384\"\nother: 1\n");
        assert_eq!(
            list_items(&yaml, 0),
            vec!["ECDHE-RSA-AES128-GCM-SHA256", "ECDHE-RSA-AES256-GCM-SHA384"]
        );
        let json = read("\"curves\": [\n  \"x25519\",\n  \"secp256r1\"\n],\n\"next\": 1\n");
        assert_eq!(list_items(&json, 0), vec!["x25519", "secp256r1"]);
        let inline = read("curvePreferences: [CurveP521, CurveP384]\n");
        assert_eq!(list_items(&inline, 0), vec!["CurveP521", "CurveP384"]);
        let scalar = read("ciphers = TLS_AES_128_GCM_SHA256,TLS_AES_256_GCM_SHA384\n");
        assert_eq!(list_items(&scalar, 0).len(), 2);
    }

    #[test]
    fn limits_cut_the_reading() {
        let limits = Limits {
            text_max_lines: 2,
            ..Limits::default()
        };
        let (l, cut) = lines("a 1\nb 2\nc 3\n", &limits);
        assert_eq!(l.len(), 2);
        assert!(cut);
        let limits = Limits {
            text_max_line_bytes: 8,
            ..Limits::default()
        };
        let (l, cut) = lines("a 1\nlonger-than-eight 2\nc 3\n", &limits);
        assert_eq!(l.len(), 2);
        assert!(cut);
    }

    #[test]
    fn a_line_that_is_left_out_is_judged_by_its_start() {
        let limits = Limits {
            text_max_lines: 4,
            text_max_line_bytes: 8,
            ..Limits::default()
        };
        let left = |text: &str| leaves_out(text, &limits, |l| l.key == "key");
        assert!(left("key = 1234567\n"));
        assert!(left("key = \\\n 12 \\\n 345\n"));
        assert!(left("a\nb\nc\nd\nkey = 1\n"));
        assert!(!left("key = 1\n"));
        assert!(!left("other = 1234567\n# key = 1234567\n"));
        assert!(!left("a\nb\nc\nd\ne\n"));
    }

    #[test]
    fn a_colon_after_white_space_belongs_to_the_value() {
        let l = read("bind :443 ssl\n\"name\" : 1\n");
        assert_eq!(
            (l[0].key.as_str(), l[0].sep, l[0].value.as_str()),
            ("bind", Sep::Space, ":443 ssl")
        );
        assert_eq!(
            (l[1].key.as_str(), l[1].sep, l[1].value.as_str()),
            ("name", Sep::Colon, "1")
        );
    }

    #[test]
    fn a_fat_arrow_is_not_an_assignment() {
        let l = read("ssl.openssl.ssl-conf-cmd = (\"MinProtocol\" => \"TLSv1.2\")\n");
        assert_eq!(l[0].sep, Sep::Assign);
        assert!(l[0].value.contains("=>"));
    }

    #[test]
    fn a_value_ends_where_the_text_around_it_ends() {
        for (text, value) in [
            ("MACs hmac-md5`", "hmac-md5"),
            ("MACs hmac-md5` + more(\"x\")", "hmac-md5"),
            ("a = des-cbc-md5\"\"\"", "des-cbc-md5"),
            ("a = des-cbc-md5'''  # noqa", "des-cbc-md5"),
            ("a = 3des-md5\");", "3des-md5"),
            // What a value opens it closes itself, and an apostrophe is none.
            ("a = \"b c\"", "\"b c\""),
            ("a = (\"b\" => \"c\")", "(\"b\" => \"c\")"),
            ("a = \"b", "\"b"),
            ("a = it's fine", "it's fine"),
            ("\"a\": \"b\\\"c\",", "\"b\\\"c\""),
            ("a = `b c`", "`b c`"),
            ("a = \"\"", "\"\""),
        ] {
            assert_eq!(split(1, 0, text).unwrap().value, value, "{text}");
        }
    }

    #[test]
    fn a_name_with_a_scope_is_another_name() {
        for (text, key, sep, value) in [
            (
                "cipher@TLS = AES-256-CCM",
                "cipher@TLS",
                Sep::Assign,
                "AES-256-CCM",
            ),
            ("mac@{a,b}=X", "mac@{a,b}", Sep::Assign, "X"),
            ("cipher@tls", "cipher@tls", Sep::Space, ""),
            ("cipher AES-256-GCM", "cipher", Sep::Space, "AES-256-GCM"),
            // An address behind the name is its value.
            ("mail a@b.test", "mail", Sep::Space, "a@b.test"),
            ("mail = a@b.test", "mail", Sep::Assign, "a@b.test"),
        ] {
            let line = split(1, 0, text).unwrap();
            assert_eq!(
                (line.key.as_str(), line.sep, line.value.as_str()),
                (key, sep, value),
                "{text}"
            );
        }
    }
}
