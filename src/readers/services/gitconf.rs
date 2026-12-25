//! The settings files of Git (`.gitconfig`, `.git/config`), by git-config(1),
//! "Syntax", and `git_parse_source` in its `config.c`.
//!
//! A section can have a name of its own behind it in quotes, a setting can
//! stand behind the header on one line, a value can go on in the next line,
//! and a comment needs no blank in front of it.

use std::ops::Range;
use zeroize::Zeroizing;

/// A setting, with what stands above it.
pub(super) struct Setting {
    /// The line of its name
    pub line: u32,
    /// The line of the header above it
    pub header: u32,
    /// The section, in small letters
    pub section: String,
    /// The name of its own that the section has in quotes. Capital letters in
    /// it count.
    pub own: Option<String>,
    /// Its name, in small letters
    pub name: String,
    /// Empty for a name without a value too
    pub value: String,
    /// It has no equal sign. That is a yes for a switch, and an error for a
    /// setting that is a text.
    pub bare: bool,
    /// Its bytes, with its line end
    place: Range<usize>,
}

struct Header {
    line: u32,
    section: String,
    own: Option<String>,
}

/// The settings of a file, and whether every line of it was understood. Git
/// takes no file with a line that breaks the rules. What stands in the other
/// lines is given all the same, but nothing below a broken header.
pub(super) fn settings(data: &str) -> (Vec<Setting>, bool) {
    let (found, _, whole) = parse(data);
    (found, whole)
}

/// The text without its comments and without the settings that another reader
/// has judged. Every line keeps its number. A line that breaks the rules stays
/// as it is.
pub(super) fn without(data: &str, judged: impl Fn(&Setting) -> bool) -> Zeroizing<String> {
    let (found, mut out, _) = parse(data);
    let settings = found.into_iter().filter(|setting| judged(setting));
    out.extend(settings.map(|setting| setting.place));
    out.sort_by_key(|place| place.start);
    // Reserved once, so that no copy is left behind.
    let mut text = Zeroizing::new(String::with_capacity(data.len()));
    let mut at = 0;
    for place in out {
        let start = place.start.max(at);
        text.push_str(data.get(at..start).unwrap_or(""));
        let blank = |sign| match sign {
            '\n' | '\r' => sign,
            _ => ' ',
        };
        let gone = data.get(start..place.end).unwrap_or("");
        text.extend(gone.chars().map(blank));
        at = place.end.max(at);
    }
    text.push_str(data.get(at..).unwrap_or(""));
    text
}

/// The settings, the places of the comments, and whether every line was
/// understood.
fn parse(data: &str) -> (Vec<Setting>, Vec<Range<usize>>, bool) {
    let mut found = Vec::new();
    let mut whole = true;
    let mut signs = Signs {
        rest: data.trim_start_matches('\u{feff}'),
        line: 0,
        last: '\n',
        length: data.len(),
        comments: Vec::new(),
    };
    let mut header: Option<Header> = None;
    loop {
        let start = signs.at();
        let Some(sign) = signs.next() else {
            break;
        };
        let line = signs.line;
        match sign {
            _ if sign.is_ascii_whitespace() => {}
            '#' | ';' => signs.comment(start),
            '[' => {
                header = signs
                    .header()
                    .map(|(section, own)| Header { line, section, own });
                whole &= header.is_some();
                if header.is_none() {
                    signs.end_the_line();
                }
            }
            _ => match (signs.setting(sign), &header) {
                (Some((name, value)), Some(header)) => found.push(Setting {
                    line,
                    header: header.line,
                    section: header.section.clone(),
                    own: header.own.clone(),
                    name,
                    bare: value.is_none(),
                    value: value.unwrap_or_default(),
                    place: start..signs.at(),
                }),
                // It belongs to no section.
                (Some(_), None) => {}
                (None, _) => {
                    whole = false;
                    signs.end_the_line();
                }
            },
        }
    }
    (found, signs.comments, whole)
}

/// The signs of a file, one by one.
struct Signs<'a> {
    rest: &'a str,
    /// The last one, and its line
    last: char,
    line: u32,
    /// The bytes of the whole file
    length: usize,
    /// The bytes of each comment, with its line end
    comments: Vec<Range<usize>>,
}

impl Signs<'_> {
    /// The next sign. The line end of Windows is one sign.
    fn next(&mut self) -> Option<char> {
        let sign = self.rest.chars().next()?;
        let (sign, length) = match sign {
            '\r' if self.rest.starts_with("\r\n") => ('\n', 2),
            _ => (sign, sign.len_utf8()),
        };
        self.rest = self.rest.get(length..).unwrap_or("");
        if self.last == '\n' {
            self.line = self.line.saturating_add(1);
        }
        self.last = sign;
        Some(sign)
    }

    /// Where the next sign is.
    fn at(&self) -> usize {
        self.length.saturating_sub(self.rest.len())
    }

    /// Pass over a comment that begins here.
    fn comment(&mut self, start: usize) {
        self.end_the_line();
        self.comments.push(start..self.at());
    }

    /// Pass over what is left of the line.
    fn end_the_line(&mut self) {
        while self.last != '\n' && self.next().is_some() {}
    }

    /// The section of a header, and the name of its own that it has in quotes.
    fn header(&mut self) -> Option<(String, Option<String>)> {
        let mut section = String::new();
        loop {
            match self.next()? {
                ']' => return Some((section, None)),
                ' ' | '\t' => break,
                sign if sign.is_ascii_alphanumeric() || matches!(sign, '-' | '.') => {
                    section.push(sign.to_ascii_lowercase());
                }
                _ => return None,
            }
        }
        while matches!(self.last, ' ' | '\t') {
            self.next()?;
        }
        if self.last != '"' {
            return None;
        }
        let mut own = String::new();
        loop {
            match self.next()? {
                '\n' => return None,
                '"' => break,
                // The sign behind it is itself, whatever it is.
                '\\' => own.push(self.next().filter(|sign| *sign != '\n')?),
                sign => own.push(sign),
            }
        }
        (self.next()? == ']').then_some((section, Some(own)))
    }

    /// The name that begins with this sign, and its value, if it has an equal
    /// sign.
    fn setting(&mut self, first: char) -> Option<(String, Option<String>)> {
        if !first.is_ascii_alphabetic() {
            return None;
        }
        let mut name = String::from(first.to_ascii_lowercase());
        let mut sign = self.next();
        while let Some(c) = sign.filter(|c| c.is_ascii_alphanumeric() || *c == '-') {
            name.push(c.to_ascii_lowercase());
            sign = self.next();
        }
        while matches!(sign, Some(' ' | '\t')) {
            sign = self.next();
        }
        match sign {
            None | Some('\n') => Some((name, None)),
            Some('=') => Some((name, Some(self.value()?))),
            Some(_) => None,
        }
    }

    /// The value behind an equal sign. It has quotes in any place, and its
    /// end is that of the line, or a comment.
    fn value(&mut self) -> Option<String> {
        let mut value = String::new();
        // Its length without the blanks at the end.
        let mut length = 0;
        let mut quoted = false;
        loop {
            let start = self.at();
            let Some(sign) = self.next().filter(|sign| *sign != '\n') else {
                break;
            };
            match sign {
                '#' | ';' if !quoted => {
                    self.comment(start);
                    break;
                }
                _ if sign.is_ascii_whitespace() && !quoted => {
                    if !value.is_empty() {
                        value.push(sign);
                    }
                    continue;
                }
                '"' => quoted = !quoted,
                '\\' => match self.next() {
                    // It goes on in the next line.
                    None | Some('\n') => {}
                    Some('t') => value.push('\t'),
                    Some('b') => value.push('\u{8}'),
                    Some('n') => value.push('\n'),
                    Some(sign @ ('\\' | '"')) => value.push(sign),
                    Some(_) => return None,
                },
                _ => value.push(sign),
            }
            length = value.len();
        }
        value.truncate(length);
        (!quoted).then_some(value)
    }
}

#[cfg(test)]
mod tests {
    use super::{settings, without};

    /// Each setting as `git config --list` writes it, with its line in front.
    fn list(text: &str) -> (Vec<String>, bool) {
        let (found, whole) = settings(text);
        let one = |s: &super::Setting| {
            let own = s
                .own
                .as_ref()
                .map_or(String::new(), |own| format!("{own}."));
            format!("{} {}.{own}{}={}", s.line, s.section, s.name, s.value)
        };
        (found.iter().map(one).collect(), whole)
    }

    /// The answers are those of `git config -f FILE --list` of Git 2.56.1,
    /// but for the lines.
    #[test]
    fn a_file_is_read_as_git_reads_it() {
        for (text, listed) in [
            ("[a] b = c", vec!["1 a.b=c"]),
            ("[x] [a]b=c\n", vec!["1 a.b=c"]),
            ("[a] # b = c\n;d=e\n\n\tF-1 = g\n", vec!["4 a.f-1=g"]),
            ("\u{feff}[A.B]\r\nc = d\r\n", vec!["2 a.b.c=d"]),
            ("[a \"X.]\\\"\\y\"]\nb = c\n", vec!["2 a.X.]\"y.b=c"]),
            (
                "[a]\nb = c#d\ne = \"c#d;\" f ;g\n",
                vec!["2 a.b=c", "3 a.e=c#d; f"],
            ),
            (
                "[a]\nb = \" c \"  \nd = c  e  \n",
                vec!["2 a.b= c ", "3 a.d=c  e"],
            ),
            (
                "[a]\nb = c\\\n  d\ne = \\\"f\\\\\\t\n",
                vec!["2 a.b=c  d", "4 a.e=\"f\\\t"],
            ),
            ("[a]\nb = c # d \\\ne = f\n", vec!["2 a.b=c", "3 a.e=f"]),
            (
                "[a]\nb\nc =\nd = \"\"\n",
                vec!["2 a.b=", "3 a.c=", "4 a.d="],
            ),
            ("b = c\n[a]\nb = d\r", vec!["3 a.b=d"]),
            ("", vec![]),
        ] {
            let listed = listed.into_iter().map(String::from).collect::<Vec<_>>();
            assert_eq!(list(text), (listed, true), "{text:?}");
        }
    }

    #[test]
    fn what_is_judged_and_the_comments_are_taken_out_and_no_line_moves() {
        for (text, left) in [
            ("[a] # x\nb = c ; y\nd = e", "[a]\nb = c"),
            ("\u{feff}[a] d=\\\r\n e;\u{e9}\r\nf\r\n", "\u{feff}[a]\n\nf"),
            (
                "[a]\nd\nb = \"#\"#\nd = \"e\nb = 1\n",
                "[a]\n\nb = \"#\"\nd = \"e\nb = 1",
            ),
            ("; x", ""),
            ("", ""),
        ] {
            let rest = without(text, |setting| setting.name == "d");
            let lines: Vec<&str> = rest.lines().map(str::trim_end).collect();
            assert_eq!(lines.join("\n").trim_end_matches('\n'), left, "{text:?}");
        }
    }

    /// Git says "bad config line" to each of these. What stands in the lines
    /// behind it is read, but for that below a header that has no end.
    #[test]
    fn a_line_that_git_does_not_take_is_not_passed_over_in_silence() {
        for (text, listed) in [
            ("[a ]\nb = c\n", vec![]),
            ("[ a]\nb = c\n", vec![]),
            ("[a\nb = c\n[d]\ne = f\n", vec!["4 d.e=f"]),
            ("[a_b]\nb = c\n", vec![]),
            ("[a \"b\nc = d\n", vec![]),
            ("[a \"b\" ]\nc = d\n", vec![]),
            ("[a]\nb c\nd = e\n", vec!["3 a.d=e"]),
            ("[a]\nb # c\nd = e\n", vec!["3 a.d=e"]),
            ("[a]\nb = \"c\nd = e\n", vec!["3 a.d=e"]),
            ("[a]\nb = \\c\nd = e\n", vec!["3 a.d=e"]),
            ("{% if x %}\n[a]\n1b = c\nd = e\n", vec!["4 a.d=e"]),
        ] {
            let listed = listed.into_iter().map(String::from).collect::<Vec<_>>();
            assert_eq!(list(text), (listed, false), "{text:?}");
        }
    }
}
