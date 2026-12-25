//! Pages that a server makes: code between the text of a page.
//!
//! What stands outside the marks is text for the people who read the page,
//! also where it shows a call, and a quote in it (`Don't`) opens nothing. The
//! parser of a page looks for the end of the code before anybody reads the
//! language: `%>` ends it in a comment and in a text too.
//!
//! The forms are those of the documents:
//!
//! - Jakarta Server Pages, "Comments", "Scripting Elements" and "JSP
//!   Documents" (`<jsp:scriptlet>`)
//! - Microsoft, "ASP.NET Web Pages Syntax Overview": blocks of code,
//!   `<script runat="server">`, comments of the server, and the directives
//! - Microsoft, "Razor syntax reference for ASP.NET Core"
//! - Ruby, "ERB"; EJS, "Tags"; Elixir, "EEx"

use std::ops::Range;

use super::{markup, Language};

/// The most pieces of code and elements inside one another that are followed.
const MOST_OPEN: usize = 200;
/// The most quotes that open a text of C# (`"""`).
const MOST_QUOTES: usize = 16;

/// How a page marks its code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Page {
    /// Java and Groovy: `<% ... %>`, or `<jsp:scriptlet>` where the page is XML
    Jsp,
    /// ASP and ASP.NET: `<% ... %>` and `<script runat="server">`
    Asp,
    /// A line about the page, and behind it a whole program (`.ashx`)
    Handler,
    /// `@{ ... }`, `@name(...)`, `@if (...) { ... }`
    Razor,
    /// `<% ... %>`, where `<%#` begins a comment
    Template,
}

/// What stands in a page.
#[derive(Debug, Default)]
pub(super) struct Parts {
    /// The code that the server runs, in the order of the page
    pub(super) code: Vec<Range<usize>>,
    /// All that the server takes out before it sends the page
    pub(super) kept: Vec<Range<usize>>,
}

impl Page {
    /// The kind of page by the ending of its name. Endings that other files
    /// have too count where the first part of the file has the marks.
    pub(super) fn of_file(ending: &str, head: &[u8]) -> Option<Self> {
        let marked = || {
            crate::parse::pem::find(head, b"<%").is_some()
                || crate::parse::pem::find(head, b"<jsp:").is_some()
        };
        match ending.to_ascii_lowercase().as_str() {
            "tag" | "tagf" | "tagx" | "gsp" if marked() => Some(Self::Jsp),
            "asax" | "master" if marked() => Some(Self::Asp),
            "rhtml" if marked() => Some(Self::Template),
            other => Self::of_ending(other),
        }
    }

    fn of_ending(ending: &str) -> Option<Self> {
        Some(match ending.to_ascii_lowercase().as_str() {
            "jsp" | "jspf" | "jspx" => Self::Jsp,
            "asp" | "aspx" | "ascx" => Self::Asp,
            "ashx" | "asmx" => Self::Handler,
            "cshtml" | "razor" => Self::Razor,
            "erb" | "ejs" | "eex" | "heex" | "leex" => Self::Template,
            _ => return None,
        })
    }

    /// Whether such a file is nothing but a program. A template can be one for
    /// a file of settings (`nginx.conf.erb`).
    pub(super) fn is_code(self) -> bool {
        self != Self::Template
    }

    /// The language of the code: the one that the page names (`<%@ Page
    /// Language="VB" %>`), else the usual one for its ending.
    pub(super) fn language(self, ending: &str, page: &[u8]) -> Language {
        let ending = ending.to_ascii_lowercase();
        match self {
            Self::Jsp => Language::Java,
            Self::Razor => Language::CSharp,
            Self::Asp | Self::Handler => named_language(page).unwrap_or(match ending.as_str() {
                "asp" => Language::Basic,
                _ => Language::CSharp,
            }),
            Self::Template => match ending.as_str() {
                "ejs" => Language::JavaScript,
                "erb" | "rhtml" => Language::Ruby,
                _ => Language::Elixir,
            },
        }
    }

    /// The parts of a page that are code.
    pub(super) fn parts(self, page: &[u8]) -> Parts {
        match self {
            Self::Jsp | Self::Asp | Self::Template => between_marks(self, page),
            Self::Handler => {
                let mut at = 0;
                loop {
                    let rest = page.get(at..).unwrap_or_default();
                    let blanks = rest.len() - rest.trim_ascii_start().len();
                    let from = at + blanks;
                    if starts(page, from, b"<%--") {
                        at = behind(page, from, b"--%>");
                    } else if starts(page, from, b"<%@") {
                        at = behind(page, from, b"%>");
                    } else {
                        break;
                    }
                }
                Parts {
                    code: std::iter::once(at..page.len()).collect(),
                    kept: std::iter::once(0..page.len()).collect(),
                }
            }
            Self::Razor => Razor::new(page).read(),
        }
    }
}

/// A file with blanks for all but some parts of it, so that every line keeps
/// its number.
pub(super) fn only(data: &[u8], parts: &[Range<usize>]) -> Vec<u8> {
    let mut out: Vec<u8> = data.iter().map(blank).collect();
    for part in parts {
        if let (Some(place), Some(text)) = (out.get_mut(part.clone()), data.get(part.clone())) {
            place.copy_from_slice(text);
        }
    }
    out
}

/// A file with blanks for some parts of it.
pub(super) fn without(data: &[u8], parts: &[Range<usize>]) -> Vec<u8> {
    let mut out = data.to_vec();
    for part in parts {
        for c in out.get_mut(part.clone()).into_iter().flatten() {
            *c = blank(c);
        }
    }
    out
}

fn blank(c: &u8) -> u8 {
    if *c == b'\n' {
        b'\n'
    } else {
        b' '
    }
}

fn starts(page: &[u8], at: usize, text: &[u8]) -> bool {
    page.get(at..).is_some_and(|rest| rest.starts_with(text))
}

/// The place of the next occurrence of a text, or the end.
fn place_of(page: &[u8], from: usize, text: &[u8]) -> usize {
    page.get(from..)
        .and_then(|rest| crate::parse::pem::find(rest, text))
        .map_or(page.len(), |found| from + found)
}

/// The place behind the next occurrence of a text, or the end.
fn behind(page: &[u8], from: usize, text: &[u8]) -> usize {
    page.len().min(place_of(page, from, text) + text.len())
}

/// A language by one of the names that a page has for it.
fn language_named(name: &str) -> Option<Language> {
    Some(match name.trim() {
        "vb" | "vbs" | "vbscript" | "visualbasic" | "visual basic" => Language::Basic,
        "c#" | "cs" | "csharp" | "c#v3.5" => Language::CSharp,
        "js" | "jscript" | "javascript" => Language::JavaScript,
        "perlscript" => Language::Perl,
        "python" => Language::Python,
        _ => return None,
    })
}

/// The language that the first directive with one names (`<%@ Page
/// Language="VB" %>`), or a script that the server runs.
fn named_language(page: &[u8]) -> Option<Language> {
    let mut at = place_of(page, 0, b"<%@");
    while at < page.len() {
        let from = at + 3;
        let end = place_of(page, from, b"%>");
        let text = page.get(from..end.min(from + 4096)).unwrap_or_default();
        let text = String::from_utf8_lossy(text).to_ascii_lowercase();
        let named = markup::attributes(&text)
            .into_iter()
            .find(|(name, _)| *name == "language")
            .and_then(|(_, value)| language_named(value));
        if named.is_some() {
            return named;
        }
        at = place_of(page, end, b"<%@");
    }
    let mut at = 0;
    while at < page.len() {
        at = behind(page, at, b"<");
        if !markup::is_tag(page, at.saturating_sub(1), b"<script") {
            continue;
        }
        let end = markup::end_of_tag(page, at - 1);
        if let Some(named) = page.get(at - 1..end).and_then(of_the_server) {
            if named.is_some() {
                return named;
            }
        }
        at = end;
    }
    None
}

/// Whether the server runs the script behind this tag, and the language that
/// the tag names.
fn of_the_server(tag: &[u8]) -> Option<Option<Language>> {
    let tag = String::from_utf8_lossy(tag).to_ascii_lowercase();
    let tag = tag.strip_prefix("<script").unwrap_or(&tag);
    let all = markup::attributes(tag.strip_suffix('>').unwrap_or(tag));
    let value = |wanted: &str| {
        let found = all.iter().find(|(name, _)| *name == wanted);
        found.map(|(_, value)| *value)
    };
    (value("runat") == Some("server") && value("src").is_none())
        .then(|| value("language").and_then(language_named))
}

/// The elements of a page in XML that hold code.
const ELEMENTS: [(&[u8], &[u8]); 3] = [
    (b"<jsp:scriptlet>", b"</jsp:scriptlet>"),
    (b"<jsp:expression>", b"</jsp:expression>"),
    (b"<jsp:declaration>", b"</jsp:declaration>"),
];

/// The code between `<%` and `%>`.
fn between_marks(kind: Page, page: &[u8]) -> Parts {
    let mut parts = Parts::default();
    let mut at = place_of(page, 0, b"<");
    while at < page.len() {
        // The place where to go on, and whether the server keeps what stands
        // up to there for itself.
        let (end, is_kept) = if starts(page, at, b"<%") {
            let from = at + 2;
            let is = |text: &[u8]| starts(page, from, text);
            if is(b"--") || is(b"!--") {
                (behind(page, from, b"--%>"), true)
            } else if is(b"%") {
                // `<%%` writes the sign itself.
                (from + 1, false)
            } else {
                let close = place_of(page, from, b"%>");
                let is_comment = is(b"@") || is(b"$") || kind == Page::Template && is(b"#");
                if !is_comment {
                    let text = page.get(from..close).unwrap_or_default();
                    let marks = text
                        .iter()
                        .take_while(|c| {
                            matches!(c, b'=' | b'!' | b':' | b'#')
                                || kind == Page::Template && matches!(c, b'-' | b'_' | b'|')
                        })
                        .count();
                    let mut to = close;
                    if kind == Page::Template && matches!(text.last(), Some(b'-' | b'_')) {
                        // `-%>`: no empty line is left.
                        to = to.saturating_sub(1).max(from + marks);
                    }
                    parts.code.push(from + marks..to);
                }
                (page.len().min(close + 2), true)
            }
        } else if let Some((open, close)) = ELEMENTS
            .iter()
            .find(|(open, _)| kind == Page::Jsp && starts(page, at, open))
        {
            let end = place_of(page, at, close);
            let mut code = at + open.len()..end;
            let text = page.get(code.clone()).unwrap_or_default();
            let inner = text.trim_ascii();
            if inner.starts_with(b"<![CDATA[") && inner.ends_with(b"]]>") {
                let blanks = text.len() - text.trim_ascii_start().len();
                let from = code.start + blanks;
                code = from + 9..from + inner.len() - 3;
            }
            parts.code.push(code);
            (page.len().min(end + close.len()), true)
        } else if kind == Page::Asp && markup::is_tag(page, at, b"<script") {
            let from = markup::end_of_tag(page, at);
            if page.get(at..from).and_then(of_the_server).is_some() {
                let mut to = place_of(page, from, b"</");
                while to < page.len() && !markup::is_tag(page, to, b"</script") {
                    to = place_of(page, to + 2, b"</");
                }
                parts.code.push(from..to);
                (to, true)
            } else {
                (from, false)
            }
        } else {
            at = place_of(page, at + 1, b"<");
            continue;
        };
        if is_kept {
            parts.kept.push(at..end);
        }
        at = place_of(page, end.max(at + 1), b"<");
    }
    parts
}

// ---- Razor

/// What stands behind a bracket that closes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Then {
    /// The text of the page
    Text,
    /// The body of a statement: `@if (...)`
    Body,
    /// Perhaps more of the statement: `else`, `catch`, `finally`
    Else,
    /// `while (...)`, behind `@do { ... }`
    While,
    /// Perhaps more of a value: `@Html.Raw(...).Length`
    Value,
}

/// What is open at a place of the page.
enum Open {
    /// Code up to the bracket that closes it
    Code { close: u8, depth: u32, then: Then },
    /// An element between statements, up to its closing tag
    Element {
        name: Range<usize>,
        depth: u32,
        /// In the opening tag, and in which quotes there
        tag: Option<Option<u8>>,
    },
    /// Text between statements up to a sign: `@: text`, `<!-- text -->`
    Until(&'static [u8]),
}

/// Words behind `@` that say something about the page, up to the end of the
/// line.
const DIRECTIVES: [&[u8]; 17] = [
    b"addTagHelper",
    b"attribute",
    b"implements",
    b"inherits",
    b"inject",
    b"layout",
    b"model",
    b"namespace",
    b"page",
    b"preservewhitespace",
    b"removeTagHelper",
    b"rendermode",
    b"sessionstate",
    b"tagHelperPrefix",
    b"typeparam",
    b"using",
    b"import",
];

/// Elements of HTML that have no closing tag.
const WITHOUT_END: [&[u8]; 13] = [
    b"area", b"base", b"br", b"col", b"embed", b"hr", b"img", b"input", b"link", b"meta",
    b"source", b"track", b"wbr",
];

/// A page in Razor, gone over once from its start to its end.
struct Razor<'a> {
    page: &'a [u8],
    at: usize,
    /// Where the piece of code begins that is being read
    from: usize,
    /// The last sign of this piece that is no blank
    last: u8,
    open: Vec<Open>,
    parts: Parts,
}

fn begins_name(c: u8) -> bool {
    c.is_ascii_alphabetic() || c == b'_' || c >= 0x80
}

impl<'a> Razor<'a> {
    fn new(page: &'a [u8]) -> Self {
        Self {
            page,
            at: 0,
            from: 0,
            last: 0,
            open: Vec::new(),
            parts: Parts::default(),
        }
    }

    fn read(mut self) -> Parts {
        while self.at < self.page.len() {
            match self.open.last() {
                Some(Open::Code { close, .. }) => {
                    let close = *close;
                    self.code(close);
                }
                _ => self.text(),
            }
        }
        if matches!(self.open.last(), Some(Open::Code { .. })) {
            // The page was cut off.
            self.leave();
        }
        self.parts
    }

    fn peek(&self, ahead: usize) -> u8 {
        self.page.get(self.at + ahead).copied().unwrap_or(0)
    }

    fn word(&self, at: usize) -> &'a [u8] {
        let rest = self.page.get(at..).unwrap_or_default();
        let len = rest
            .iter()
            .take_while(|c| begins_name(**c) || c.is_ascii_digit())
            .count();
        rest.get(..len).unwrap_or_default()
    }

    fn blanks(&mut self) {
        while self.peek(0).is_ascii_whitespace() {
            self.at += 1;
        }
    }

    fn go_to_end_of_line(&mut self) {
        self.at = place_of(self.page, self.at, b"\n");
    }

    /// The piece of code that is being read ends here.
    fn leave(&mut self) {
        let part = self.from..self.at.min(self.page.len());
        let text = self.page.get(part.clone()).unwrap_or_default();
        if !text.iter().all(u8::is_ascii_whitespace) {
            self.parts.code.push(part.clone());
            self.parts.kept.push(part);
        }
    }

    /// A piece of code begins here.
    fn begin(&mut self) {
        self.from = self.at;
        self.last = 0;
    }

    /// Text between two statements ends here.
    fn back(&mut self) {
        self.open.pop();
        self.begin();
    }

    /// Code begins behind the bracket that stands here.
    fn enter(&mut self, close: u8, then: Then) {
        self.at += 1;
        if self.open.len() < MOST_OPEN {
            let depth = 1;
            self.open.push(Open::Code { close, depth, then });
            self.begin();
        }
    }

    /// The body of a statement, where it stands here.
    fn body(&mut self, then: Then) {
        self.blanks();
        if self.word(self.at) == b"when" {
            // `catch (Exception e) when (...)`
            self.at += 4;
            self.blanks();
            if self.peek(0) == b'(' {
                self.enter(b')', Then::Body);
            }
        } else if self.peek(0) == b'{' {
            self.enter(b'}', then);
        }
    }

    // ---- the text of the page

    fn text(&mut self) {
        let c = self.peek(0);
        if let Some(Open::Until(end)) = self.open.last() {
            let end = *end;
            if starts(self.page, self.at, end) {
                self.at += end.len();
                self.back();
                return;
            }
        }
        if c == b'@' {
            self.mark();
            return;
        }
        self.at += 1;
        let before = self
            .at
            .checked_sub(2)
            .and_then(|at| self.page.get(at))
            .copied();
        let Some(Open::Element { name, depth, tag }) = self.open.last_mut() else {
            return;
        };
        match (*tag, c) {
            (Some(Some(quote)), c) => {
                if c == quote {
                    *tag = Some(None);
                }
            }
            (Some(None), b'"' | b'\'') => *tag = Some(Some(c)),
            (Some(None), b'>') => {
                *tag = None;
                let word = self.page.get(name.clone()).unwrap_or_default();
                let whole = before == Some(b'/')
                    || WITHOUT_END
                        .iter()
                        .any(|known| known.eq_ignore_ascii_case(word));
                if !whole {
                    *depth += 1;
                }
                if *depth == 0 {
                    self.back();
                }
            }
            (None, b'<') => {
                let closes = self.page.get(self.at) == Some(&b'/');
                let start = self.at + usize::from(closes);
                let word = self.page.get(name.clone()).unwrap_or_default();
                let end = start + word.len();
                let same = self
                    .page
                    .get(start..end)
                    .is_some_and(|here| here.eq_ignore_ascii_case(word))
                    && !self.page.get(end).copied().is_some_and(is_in_name_of_tag);
                if same && closes {
                    *depth = depth.saturating_sub(1);
                    let is_last = *depth == 0;
                    self.at = behind(self.page, end, b">");
                    if is_last {
                        self.back();
                    }
                } else if same {
                    self.at = end;
                    *tag = Some(None);
                }
            }
            _ => {}
        }
    }

    /// What stands behind a sign `@` in the text of the page.
    fn mark(&mut self) {
        match self.peek(1) {
            b'*' => self.comment(),
            // `@@` writes the sign itself.
            b'@' => self.at += 2,
            b'{' => {
                self.at += 1;
                self.enter(b'}', Then::Text);
            }
            b'(' => {
                self.at += 1;
                self.enter(b')', Then::Text);
            }
            c if begins_name(c) => self.name(),
            _ => self.at += 1,
        }
    }

    fn comment(&mut self) {
        let start = self.at;
        self.at = behind(self.page, self.at + 2, b"*@");
        self.parts.kept.push(start..self.at);
    }

    /// `@if (...)`, `@using System.Text`, `@Model.Name`.
    fn name(&mut self) {
        let before = self.at.checked_sub(1).and_then(|at| self.page.get(at));
        self.at += 1;
        if before.is_some_and(u8::is_ascii_alphanumeric) {
            // An address of mail
            return;
        }
        let start = self.at;
        let word = self.word(start);
        self.at += word.len();
        match word {
            b"code" | b"functions" => self.body(Then::Text),
            b"try" => self.body(Then::Else),
            b"do" => self.body(Then::While),
            b"if" | b"for" | b"foreach" | b"while" | b"switch" | b"lock" | b"using" => {
                self.blanks();
                if self.peek(0) == b'(' {
                    self.enter(b')', Then::Body);
                } else {
                    self.at = start;
                    self.go_to_end_of_line();
                }
            }
            // `@helper Row(string name) { ... }`
            b"helper" => {
                self.blanks();
                self.at += self.word(self.at).len();
                self.blanks();
                if self.peek(0) == b'(' {
                    self.enter(b')', Then::Body);
                }
            }
            // `@section Scripts { ... }` holds text of the page.
            b"section" => {}
            b"await" => {
                self.blanks();
                self.value();
            }
            word if DIRECTIVES.contains(&word) => self.go_to_end_of_line(),
            _ => {
                self.at = start;
                self.value();
            }
        }
    }

    /// A name with what belongs to it: `Html.Raw(x)`, `items[0]?.Name`.
    fn value(&mut self) {
        self.begin();
        self.at += self.word(self.at).len();
        self.more_of_the_value();
    }

    fn more_of_the_value(&mut self) {
        loop {
            match (self.peek(0), self.peek(1), self.peek(2)) {
                (open @ (b'(' | b'['), _, _) if self.open.len() < MOST_OPEN => {
                    self.at += 1;
                    self.open.push(Open::Code {
                        close: if open == b'(' { b')' } else { b']' },
                        depth: 1,
                        then: Then::Value,
                    });
                    return;
                }
                (b'.', c, _) if begins_name(c) => self.at += 1,
                (b'?', b'.', c) if begins_name(c) => self.at += 2,
                (b'?', b'[', _) | (b'!', b'.' | b'[' | b'(', _) => {
                    self.at += 1;
                    continue;
                }
                _ => break,
            }
            self.at += self.word(self.at).len();
        }
        self.leave();
    }

    // ---- the code

    fn code(&mut self, close: u8) {
        let c = self.peek(0);
        let next = self.peek(1);
        let statements = close == b'}' && matches!(self.last, 0 | b'{' | b'}' | b';' | b':');
        match c {
            b'/' if next == b'/' => self.go_to_end_of_line(),
            b'/' if next == b'*' => self.at = behind(self.page, self.at + 2, b"*/"),
            b'@' if next == b'*' => {
                self.leave();
                self.comment();
                self.from = self.at;
            }
            b'"' | b'\'' => self.quoted(false),
            b'@' | b'$' if next == b'"' || matches!(next, b'@' | b'$') && self.peek(2) == b'"' => {
                self.at += if next == b'"' { 1 } else { 2 };
                self.quoted(c == b'@' || next == b'@');
            }
            b'@' if next == b':' && statements => {
                self.leave();
                self.at += 2;
                self.between(Open::Until(b"\n"));
            }
            b'<' if statements && starts(self.page, self.at, b"<!--") => {
                self.leave();
                self.at += 4;
                self.between(Open::Until(b"-->"));
            }
            b'<' if statements && next.is_ascii_alphabetic() => {
                self.leave();
                let start = self.at + 1;
                let rest = self.page.get(start..).unwrap_or_default();
                let len = rest.iter().take_while(|c| is_in_name_of_tag(**c)).count();
                self.at = start + len;
                self.between(Open::Element {
                    name: start..start + len,
                    depth: 0,
                    tag: Some(None),
                });
            }
            _ => {
                if !c.is_ascii_whitespace() {
                    self.last = c;
                }
                self.bracket(c, close);
            }
        }
    }

    /// Text of the page begins between two statements.
    fn between(&mut self, open: Open) {
        if self.open.len() < MOST_OPEN {
            self.open.push(open);
        } else {
            self.begin();
        }
    }

    /// Count a bracket, and leave the code behind the last one.
    fn bracket(&mut self, c: u8, close: u8) {
        let Some(Open::Code { depth, then, .. }) = self.open.last_mut() else {
            return;
        };
        let then = *then;
        let opens = match close {
            b')' => b'(',
            b']' => b'[',
            _ => b'{',
        };
        if c == opens {
            *depth = depth.saturating_add(1);
        } else if c == close {
            *depth -= 1;
        }
        if c != close || *depth > 0 {
            self.at += 1;
            return;
        }
        if then == Then::Value {
            self.open.pop();
            self.at += 1;
            self.more_of_the_value();
            return;
        }
        self.leave();
        self.open.pop();
        self.at += 1;
        match then {
            Then::Body => self.body(Then::Else),
            Then::Else => self.goes_on(&[b"else", b"catch", b"finally"]),
            Then::While => self.goes_on(&[b"while"]),
            Then::Text | Then::Value => {}
        }
    }

    /// The next part of a statement that has several.
    fn goes_on(&mut self, words: &[&[u8]]) {
        let start = self.at;
        self.blanks();
        let word = self.word(self.at);
        if words.contains(&word) {
            self.at += word.len();
            self.blanks();
            if word == b"else" && self.word(self.at) == b"if" {
                self.at += 2;
                self.blanks();
            }
            match self.peek(0) {
                b'(' if word == b"while" => return self.enter(b')', Then::Text),
                b'(' => return self.enter(b')', Then::Body),
                b'{' => return self.enter(b'}', Then::Else),
                _ => {}
            }
        }
        self.at = start;
    }

    /// Go over a text of C#.
    fn quoted(&mut self, as_written: bool) {
        let quote = self.peek(0);
        self.last = quote;
        let rest = self.page.get(self.at..).unwrap_or_default();
        let quotes = rest.iter().take_while(|c| **c == b'"').count();
        if quotes > 2 && !as_written {
            let end = vec![b'"'; quotes.min(MOST_QUOTES)];
            self.at = behind(self.page, self.at + quotes, &end);
            return;
        }
        self.at += 1;
        while let Some(c) = self.page.get(self.at).copied() {
            self.at += 1;
            match c {
                b'\\' if !as_written => self.at += 1,
                b'\n' if !as_written => return,
                c if c == quote => {
                    if as_written && self.peek(0) == quote {
                        self.at += 1;
                    } else {
                        return;
                    }
                }
                _ => {}
            }
        }
    }
}

fn is_in_name_of_tag(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'-' | b':' | b'_' | b'.')
}

#[cfg(test)]
mod tests {
    use super::super::tests::found;
    use super::*;

    /// The code of a page, each part of it.
    fn code(ending: &str, page: &str) -> Vec<String> {
        let kind = Page::of_file(ending, page.as_bytes()).unwrap();
        let parts = kind.parts(page.as_bytes()).code;
        let mut last = 0;
        parts
            .into_iter()
            .map(|part| {
                assert!(part.start >= last, "{page}");
                last = part.end;
                page.get(part).unwrap().trim().to_string()
            })
            .collect()
    }

    #[test]
    fn code_stands_between_the_marks_of_a_page() {
        for (ending, page, parts) in [
            ("jsp", "a <% b %> c <%= d %><%! e %>", &["b", "d", "e"][..]),
            ("jsp", "<%@ page import=\"a\" %><%-- <% b %> --%><% c %>", &["c"]),
            ("jsp", "<% a = \"%\\>\"; %>", &["a = \"%\\>\";"]),
            ("jsp", "<!-- <% a %> --> it's <% b", &["a", "b"]),
            (
                "jspx",
                "<jsp:scriptlet>a</jsp:scriptlet><p>b</p><jsp:expression> c </jsp:expression>",
                &["a", "c"],
            ),
            (
                "jspx",
                "<jsp:declaration>\n<![CDATA[ a < b ]]>\n</jsp:declaration>",
                &["a < b"],
            ),
            ("aspx", "<%: a %><%# b %><%#: c %><%$ d %>", &["a", "b", "c"]),
            (
                "aspx",
                "<script>a</script><script runat=\"server\">b < c</script><SCRIPT LANGUAGE=vb RUNAT=server>d</SCRIPT>",
                &["b < c", "d"],
            ),
            ("ashx", "<%@ WebHandler Language=\"C#\" %>\nclass A {}", &["class A {}"]),
            ("html.erb", "", &[]),
            ("erb", "<%# a %><%- b -%><%== c %><%% d %><% e %>", &["b", "c", "e"]),
            ("ejs", "<%_ a _%><%- b %>", &["a", "b"]),
            ("heex", "<%!-- <% a %> --%><%= b %>", &["b"]),
        ] {
            let ending = ending.rsplit('.').next().unwrap();
            assert_eq!(code(ending, page), parts, "{ending}: {page}");
        }
    }

    #[test]
    fn endings_that_others_have_too_count_by_the_marks() {
        assert_eq!(
            Page::of_file("tag", b"<%@ tag body-content=\"empty\" %>"),
            Some(Page::Jsp)
        );
        assert_eq!(
            Page::of_file("tag", b"<my-tag><script>x()</script></my-tag>"),
            None
        );
        assert_eq!(Page::of_file("master", b"[settings]\nkey = value\n"), None);
        assert_eq!(
            Page::of_file("rhtml", b"<p><%= a %></p>"),
            Some(Page::Template)
        );
        assert_eq!(Page::of_file("JSP", b""), Some(Page::Jsp));
        assert_eq!(Page::of_file("html", b"<% a %>"), None);
    }

    #[test]
    fn a_page_of_asp_names_its_language() {
        let of = |ending: &str, page: &str| {
            let kind = Page::of_file(ending, page.as_bytes()).unwrap();
            kind.language(ending, page.as_bytes())
        };
        for (ending, page, language) in [
            ("asp", "<% x %>", Language::Basic),
            ("asp", "<%@ LANGUAGE=JScript %>", Language::JavaScript),
            (
                "asp",
                "<%@LANGUAGE=\"VBSCRIPT\" CODEPAGE=\"65001\"%>",
                Language::Basic,
            ),
            ("aspx", "<% x %>", Language::CSharp),
            (
                "aspx",
                "<%@ Import Namespace=\"A\" %><%@ Page Trace=\"true\" Language='VB' %>",
                Language::Basic,
            ),
            (
                "aspx",
                "<script language=\"vb\" runat=\"server\">",
                Language::Basic,
            ),
            ("aspx", "<script language=\"vb\">", Language::CSharp),
            (
                "ASHX",
                "<%@ WebHandler Language=\"VB\" Class=\"A\" %>",
                Language::Basic,
            ),
            ("master", "<%@ Master Language=\"c#\" %>", Language::CSharp),
            (
                "asax",
                "<%@ Application Language=\"VB\" %>",
                Language::Basic,
            ),
        ] {
            assert_eq!(of(ending, page), language, "{page}");
        }
    }

    #[test]
    fn code_of_razor() {
        for (page, parts) in [
            ("<p>it's</p> @{ a; }", &["a;"][..]),
            ("@{ a(\"}\"); } b", &["a(\"}\");"]),
            ("@{ a(@\"\\\"); } b", &["a(@\"\\\");"]),
            ("@{ a($@\"x\"\"}\"); } b", &["a($@\"x\"\"}\");"]),
            ("@{ a(\"\"\"}\"\"\"); } b", &["a(\"\"\"}\"\"\");"]),
            ("@{ a('}'); } b", &["a('}');"]),
            ("@{ // it's }\n a; } b", &["// it's }\n a;"]),
            ("@{ /* } */ a; } b", &["/* } */ a;"]),
            ("@{ a; @* } *@ b; } c", &["a;", "b;"]),
            ("@* a @b *@ @@c d@e.test @(g) h", &["g"]),
            (
                "@a.B(c, \")\").D[0]?.E!.F. G",
                &["a.B(c, \")\").D[0]?.E!.F"],
            ),
            ("@await A.B(c) d", &["A.B(c)"]),
            (
                "@using System.Text\n@model List<A>\n@page \"/a\"\n@a",
                &["a"],
            ),
            ("@using (Html.F()) { a; } b", &["Html.F()", "a;"]),
            (
                "@if (a) { b; } else if (c) { d; } else { e; } f",
                &["a", "b;", "c", "d;", "e;"],
            ),
            (
                "@try { a; } catch (B c) when (d) { e; } finally { f; } g",
                &["a;", "B c", "d", "e;", "f;"],
            ),
            ("@do { a; } while (b); c", &["a;", "b"]),
            ("@if (a) { b; } while c", &["a", "b;"]),
            (
                "@{ a; <p class=\"x > @b\">it's @c <p>d</p></p> e; } f",
                &["a;", "b", "c", "e;"],
            ),
            (
                "@{ <br> a; <img src=\"x\"/> b; <text>it's</text> c; }",
                &["a;", "b;", "c;"],
            ),
            (
                "@{ @: it's @a\n b; <!-- it's --> c; } d",
                &["a", "b;", "c;"],
            ),
            ("@{ if (a < b) { <p>it's</p> } }", &["if (a < b) {", "}"]),
            (
                "@foreach (var a in b) { <li>Don't @a</li> } c",
                &["var a in b", "a"],
            ),
            ("@code {\n void A() { b; }\n}\nc", &["void A() { b; }"]),
            ("@section S { <p>it's</p> @a } b", &["a"]),
            ("@helper R(string a) { <p>@a</p> } b", &["string a", "a"]),
            (
                "<a href=\"@Url.A(\"b\", new { c = 1 })\">d</a>",
                &["Url.A(\"b\", new { c = 1 })"],
            ),
            ("@{ a", &["a"]),
            ("@{ a(\"\\", &["a(\"\\"]),
        ] {
            assert_eq!(code("cshtml", page), parts, "{page}");
        }
    }

    #[test]
    fn a_page_gives_the_calls_of_the_server_and_of_the_browser() {
        // What stands on the page is not run, whatever it shows.
        let jsp = "<p>Don't</p>\n<% MessageDigest.getInstance(\"MD5\"); // it's %><%= MessageDigest.getInstance(\"SHA-1\") %>\n\
                   <script>var a = '<%= b(\"'\") %>'; CryptoJS.SHA256(a);</script>\n\
                   <%-- <script>CryptoJS.RIPEMD160(a);</script> --%>\n<p>MessageDigest.getInstance(\"MD2\")</p>";
        assert_eq!(found("a.jsp", jsp), ["MD5@2", "SHA-1@2", "SHA-256@3"]);
        let page = "<%@ Page Language=\"VB\" %>\n<script runat=\"server\">\nSub A()\nDim h = MD5.Create() ' it's\nEnd Sub\n</script>\n<p>Don't</p>\n<% Dim k = SHA1.Create() %>";
        assert_eq!(found("a.aspx", page), ["MD5@4", "SHA-1@8"]);
        let razor = "@using System.Security.Cryptography\n<p>Don't</p>\n@{\n  var h = MD5.Create();\n  <p>it's @SHA1.Create()</p>\n}\n<script>CryptoJS.SHA256('@h');</script>";
        assert_eq!(found("a.cshtml", razor), ["MD5@4", "SHA-1@5", "SHA-256@7"]);
        let php = "<p>Don't</p>\n<?php echo hash('md5', $a); ?>\n<script>CryptoJS.SHA256('<?= $b ?>');</script>";
        assert_eq!(found("a.php", php), ["MD5@2", "SHA-256@3"]);
        let erb = "<p>Don't</p>\n<%= Digest::MD5.hexdigest(a) %>\n<%# Digest::SHA1.hexdigest(a) %>";
        assert_eq!(found("a.html.erb", erb), ["MD5@2"]);
    }

    /// Files made of openings alone take no more time than others, and no
    /// end of a file is out of reach.
    #[test]
    fn broken_pages_end() {
        let many = 100_000;
        for (ending, text) in [
            ("jsp", "<%".repeat(many)),
            ("jsp", "<jsp:scriptlet>".repeat(many)),
            ("aspx", "<script runat=server>".repeat(many)),
            ("aspx", "<%@ ".repeat(many)),
            ("ashx", "<%@ %>".repeat(many)),
            ("cshtml", "@{".repeat(many)),
            ("cshtml", "@(".repeat(many)),
            ("cshtml", "@a(".repeat(many)),
            ("cshtml", format!("@{{ {}", "<p>".repeat(many))),
            ("cshtml", format!("@{{ {}", "\"\"\"".repeat(many))),
            ("cshtml", "@if (a) {} ".repeat(many)),
            ("erb", "<%-".repeat(many)),
        ] {
            let start = std::time::Instant::now();
            let kind = Page::of_ending(ending).unwrap();
            assert_eq!(Page::of_file(ending, text.as_bytes()), Some(kind));
            for page in [
                text.as_bytes(),
                text.get(..text.len() - 1).unwrap().as_bytes(),
            ] {
                let parts = kind.parts(page);
                kind.language(ending, page);
                for part in parts.code.iter().chain(&parts.kept) {
                    assert!(page.get(part.clone()).is_some(), "{ending}");
                }
            }
            assert!(start.elapsed().as_secs() < 20, "{ending}");
        }
    }
}
