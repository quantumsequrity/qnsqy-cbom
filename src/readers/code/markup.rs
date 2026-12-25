//! Markup around and between the code of a program: the elements of JSX, and
//! the pages of Vue, Svelte and HTML around their scripts.
//!
//! What stands between two tags is text for the people who read the page, also
//! where it shows a call. What stands in braces is code.
//!
//! The forms: <https://facebook.github.io/jsx/>,
//! <https://vuejs.org/api/sfc-spec.html>, <https://svelte.dev/docs/svelte/svelte-files>.

use std::ops::Range;

use super::split::{Kind, Splitter};

/// The most elements that are open at once.
const MOST_OPEN: usize = 500;

/// How often the file may be gone over in search of closing tags.
const MOST_SEARCHES: usize = 48;

/// Elements that were left for the code in their braces.
pub(super) struct Left {
    /// The depth of braces and the open template texts at the brace
    braces: u32,
    templates: usize,
    elements: Elements,
}

/// The elements that are open at a place.
struct Elements {
    /// Their names, the outer one first
    open: Vec<Range<usize>>,
    /// The name of the tag that this place is in
    tag: Option<Range<usize>>,
    /// Whether the outer one has a closing tag in the file
    closed: bool,
}

/// Whether a page with this ending holds its code in scripts.
pub(super) fn is_page(ending: &str) -> bool {
    ending.eq_ignore_ascii_case("vue") || ending.eq_ignore_ascii_case("svelte")
}

/// A page with blanks for all but its scripts, so that every line keeps its
/// number.
pub(super) fn scripts_of(page: &[u8]) -> Vec<u8> {
    scripts_where(page, |_| true)
}

/// The same for a page in HTML, of which only the scripts that a browser runs
/// count. By the HTML standard ("The script element") any type but the ones of
/// JavaScript makes a script a block of data, and what stands in a script with
/// `src` is not run.
pub(super) fn scripts_of_html(page: &[u8]) -> Vec<u8> {
    scripts_where(page, is_run)
}

/// Whether a type is one of JavaScript (MIME Sniffing standard, "JavaScript
/// MIME type"), or of what a library turns into it in the browser.
fn is_type_of_javascript(kind: &str) -> bool {
    let kind = kind.split(';').next().unwrap_or("").trim();
    let kind = ["application/", "text/"]
        .iter()
        .find_map(|start| kind.strip_prefix(start))
        .unwrap_or(kind);
    let kind = kind.strip_prefix("x-").unwrap_or(kind);
    matches!(
        kind,
        "module"
            | "javascript"
            | "ecmascript"
            | "jscript"
            | "livescript"
            | "babel"
            | "jsx"
            | "typescript"
    ) || kind.strip_prefix("javascript1.").is_some()
}

/// Whether a browser runs what stands behind this opening tag of a script.
fn is_run(tag: &[u8]) -> bool {
    let tag = String::from_utf8_lossy(tag).to_ascii_lowercase();
    let tag = tag.strip_prefix("<script").unwrap_or(&tag);
    let (mut kind, mut language) = (None, None);
    for (name, value) in attributes(tag.strip_suffix('>').unwrap_or(tag)) {
        match name {
            // The second one is a script of the server.
            "src" | "runat" => return false,
            "type" => kind = Some(value),
            "language" => language = Some(value),
            _ => {}
        }
    }
    match (kind, language) {
        (Some(""), _) | (None, None | Some("")) => true,
        (Some(kind), _) | (None, Some(kind)) => is_type_of_javascript(kind),
    }
}

/// The attributes that stand in a tag behind its name, each with its value,
/// which is empty where it has none.
pub(super) fn attributes(mut rest: &str) -> Vec<(&str, &str)> {
    let mut all = Vec::new();
    loop {
        rest = rest.trim_start_matches(|c: char| c.is_whitespace() || c == '/');
        if rest.is_empty() {
            return all;
        }
        let end = rest
            .find(|c: char| c.is_whitespace() || matches!(c, '=' | '/'))
            .unwrap_or(rest.len());
        let (name, behind) = rest.split_at(end.max(1));
        let value = match behind.trim_start().strip_prefix('=').map(str::trim_start) {
            None => {
                rest = behind;
                ""
            }
            Some(value) => {
                let quote = value.chars().next().filter(|c| matches!(c, '"' | '\''));
                let inner = value.get(quote.map_or(0, char::len_utf8)..).unwrap_or("");
                let end = match quote {
                    Some(quote) => inner.find(quote),
                    None => inner.find(char::is_whitespace),
                };
                let (value, behind) = inner.split_at(end.unwrap_or(inner.len()));
                rest = match quote {
                    Some(quote) => behind.strip_prefix(quote).unwrap_or(behind),
                    None => behind,
                };
                value.trim()
            }
        };
        all.push((name, value));
    }
}

/// Whether a tag with this name begins at a place, in capitals or not.
pub(super) fn is_tag(page: &[u8], at: usize, tag: &[u8]) -> bool {
    let end = at.saturating_add(tag.len());
    page.get(at..end)
        .is_some_and(|start| start.eq_ignore_ascii_case(tag))
        && page
            .get(end)
            .is_none_or(|c| !c.is_ascii_alphanumeric() && *c != b'-')
}

/// The place behind a tag, over the texts in it.
pub(super) fn end_of_tag(page: &[u8], tag: usize) -> usize {
    let mut quote = None;
    let mut at = tag;
    while let Some(c) = page.get(at) {
        at += 1;
        match (quote, *c) {
            (None, b'>') => break,
            (None, b'"' | b'\'') => quote = Some(*c),
            (Some(open), c) if c == open => quote = None,
            _ => {}
        }
    }
    at
}

/// A page with blanks for all but the scripts whose opening tag is taken.
fn scripts_where(page: &[u8], takes: impl Fn(&[u8]) -> bool) -> Vec<u8> {
    let mut scripts: Vec<u8> = page
        .iter()
        .map(|c| if *c == b'\n' { b'\n' } else { b' ' })
        .collect();
    let behind = |from: usize, text: &[u8]| {
        page.get(from..)
            .and_then(|rest| crate::parse::pem::find(rest, text))
            .map_or(page.len(), |found| from + found + text.len())
    };
    let mut at = 0;
    while at < page.len() {
        at = behind(at, b"<");
        let tag = at.saturating_sub(1);
        if page.get(at..).is_some_and(|rest| rest.starts_with(b"!--")) {
            at = behind(at, b"-->");
            continue;
        }
        if !is_tag(page, tag, b"<script") {
            continue;
        }
        let from = end_of_tag(page, tag);
        let mut to = from;
        while to < page.len() && !is_tag(page, to, b"</script") {
            to = behind(to.saturating_add(1), b"<")
                .saturating_sub(1)
                .max(to + 1);
            if page.get(to) != Some(&b'<') {
                to = page.len();
            }
        }
        if !page.get(tag..from).is_some_and(&takes) {
            at = to.max(at);
            continue;
        }
        if let (Some(place), Some(code)) = (scripts.get_mut(from..to), page.get(from..to)) {
            place.copy_from_slice(code);
        }
        at = to.max(at);
    }
    scripts
}

/// Whether the name of a tag can begin with this byte.
fn starts_name(c: u8) -> bool {
    c.is_ascii_alphabetic() || c == b'_' || c == b'$'
}

impl Splitter<'_> {
    /// The name of the tag at a place, which is empty for `<>`.
    fn name_of_tag(&self, at: usize) -> Range<usize> {
        let rest = self.data.get(at..).unwrap_or_default();
        let len = rest
            .iter()
            .take_while(|c| {
                c.is_ascii_alphanumeric() || matches!(c, b'_' | b'$' | b'.' | b'-' | b':')
            })
            .count();
        at..at + len
    }

    /// Whether the closing tag of an element stands behind a place.
    fn is_closed(&mut self, name: &Range<usize>) -> bool {
        let limit = self
            .data
            .len()
            .saturating_mul(MOST_SEARCHES)
            .saturating_add(1 << 20);
        if self.searched > limit {
            return false;
        }
        let mut tag = b"</".to_vec();
        tag.extend_from_slice(self.data.get(name.clone()).unwrap_or_default());
        let mut from = name.end;
        loop {
            let next = self.behind(from, &tag);
            self.searched = self
                .searched
                .saturating_add(next.saturating_sub(from).max(1));
            if next >= self.data.len() || self.searched > limit {
                return false;
            }
            match self.data.get(next) {
                Some(b'>' | b' ' | b'\t' | b'\r' | b'\n') => return true,
                _ => from = next,
            }
        }
    }

    /// Whether what follows the name of a tag can only belong to one: its end
    /// (`/>`) or an attribute with a value. `<T extends X = Y>(a: T) => ...`
    /// has none of them.
    fn has_attributes(&self, name: &Range<usize>) -> bool {
        let mut at = name.end;
        let blanks = |mut at: usize| {
            while self.data.get(at).is_some_and(u8::is_ascii_whitespace) {
                at += 1;
            }
            at
        };
        for _ in 0..12 {
            let next = blanks(at);
            match self.data.get(next) {
                Some(b'/') => return self.data.get(next + 1) == Some(&b'>'),
                Some(b'{') => return next > at,
                Some(c) if starts_name(*c) && next > at => {}
                _ => return false,
            }
            let attribute = self.name_of_tag(next);
            if self.data.get(attribute.clone()) == Some(b"extends") {
                return false;
            }
            let sign = blanks(attribute.end);
            if self.data.get(sign) == Some(&b'=') {
                return matches!(self.data.get(blanks(sign + 1)), Some(b'"' | b'\'' | b'{'));
            }
            at = attribute.end;
        }
        false
    }

    /// An element of JSX that starts here (`<p>...</p>`, `<Seal by={x} />`).
    /// The type in front of a value (`<any>x`) and those of a function
    /// (`<T>(a: T) => a`) have no closing tag.
    pub(super) fn element(&mut self) -> bool {
        let first = self.peek(1);
        if !starts_name(first) && first != b'>' {
            return false;
        }
        let word_before = self.out.last().filter(|last| last.kind == Kind::Word);
        let expected = self.value_expected()
            || word_before
                .is_some_and(|last| matches!(self.text_of(last), b"default" | b"await" | b"yield"));
        if !expected {
            return false;
        }
        let name = self.name_of_tag(self.at + 1);
        let closed = self.is_closed(&name);
        if !closed && (name.is_empty() || !self.has_attributes(&name)) {
            return false;
        }
        // It stands for a value, and no text of it is one of the program.
        self.push(Kind::Text, self.at, self.at, self.line, false);
        self.go_to(name.end);
        self.markup(Elements {
            open: Vec::new(),
            tag: Some(name),
            closed,
        });
        true
    }

    /// Go over tags and what stands between them, up to the end of the outer
    /// element or to the code in it.
    fn markup(&mut self, mut elements: Elements) {
        while self.at < self.data.len() {
            let c = self.peek(0);
            if c == b'{' {
                return self.leave(elements);
            }
            if let Some(name) = elements.tag.clone() {
                match c {
                    b'"' | b'\'' => {
                        let end = self.behind(self.at + 1, &[c]);
                        self.go_to(end);
                    }
                    b'/' if self.peek(1) == b'>' => {
                        self.at += 2;
                        elements.tag = None;
                        if elements.open.is_empty() {
                            return;
                        }
                    }
                    b'/' if self.peek(1) == b'*' => {
                        let end = self.behind(self.at + 2, b"*/");
                        self.go_to(end);
                    }
                    b'/' if self.peek(1) == b'/' => self.skip_line(),
                    b'>' => {
                        self.at += 1;
                        elements.tag = None;
                        if elements.open.is_empty() && !elements.closed {
                            return;
                        }
                        if elements.open.len() < MOST_OPEN {
                            elements.open.push(name);
                        }
                    }
                    _ => self.go_to(self.at + 1),
                }
                continue;
            }
            if c != b'<' {
                let rest = self.data.get(self.at..).unwrap_or_default();
                let next = rest.iter().position(|c| matches!(c, b'<' | b'{'));
                self.go_to(next.map_or(self.data.len(), |n| self.at + n));
                continue;
            }
            if self.peek(1) == b'/' {
                let name = self.name_of_tag(self.at + 2);
                let text = self.data.get(name.clone());
                let of_this = elements
                    .open
                    .iter()
                    .rposition(|open| self.data.get(open.clone()) == text);
                let end = self.behind(name.end, b">");
                self.go_to(end);
                if let Some(n) = of_this {
                    elements.open.truncate(n);
                    if elements.open.is_empty() {
                        return;
                    }
                }
            } else if starts_name(self.peek(1)) || self.peek(1) == b'>' {
                let name = self.name_of_tag(self.at + 1);
                self.go_to(name.end);
                elements.tag = Some(name);
            } else {
                self.at += 1;
            }
        }
    }

    /// Leave the elements for the code in braces.
    fn leave(&mut self, elements: Elements) {
        self.push(Kind::Sign, self.at, self.at + 1, self.line, true);
        self.at += 1;
        self.left.push(Left {
            braces: self.braces,
            templates: self.templates.len(),
            elements,
        });
    }

    /// Go on with the elements around a brace that closes here.
    pub(super) fn back_in_markup(&mut self) -> bool {
        let here = self.left.last().is_some_and(|left| {
            left.braces == self.braces && left.templates == self.templates.len()
        });
        if !here {
            return false;
        }
        self.push(Kind::Sign, self.at, self.at + 1, self.line, true);
        self.at += 1;
        if let Some(left) = self.left.pop() {
            self.markup(left.elements);
        }
        true
    }
}
