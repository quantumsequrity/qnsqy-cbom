//! Bounded XML subset. No external resources, entity expansion or recovery
//! from broken nesting. Values borrow the file buffer.
use super::Found;

pub(in crate::readers) struct Element<'a> {
    pub name: &'a str,
    pub line: u32,
    pub text: &'a str,
    pub attrs: Vec<(&'a str, &'a str, u32)>,
    pub children: Vec<Element<'a>>,
}

impl<'a> Element<'a> {
    pub fn attr(&self, name: &str) -> Option<&'a str> {
        self.attrs
            .iter()
            .find(|a| a.0.eq_ignore_ascii_case(name))
            .map(|a| a.1)
    }
    pub fn child(&self, name: &str) -> Option<&Self> {
        self.children.iter().find(|e| e.name == name)
    }
    pub fn disabled(&self) -> bool {
        self.attr("enabled").is_some_and(super::off)
            || self.child("enabled").is_some_and(|e| super::off(e.text))
    }
}

fn count(s: &str) -> u32 {
    u32::try_from(s.bytes().filter(|b| *b == b'\n').count()).unwrap_or(u32::MAX)
}

/// Where the text behind a document type begins. The declarations that it
/// may hold in brackets are passed over: no entity is ever put in.
fn document_type(text: &str) -> Option<usize> {
    let mut at = 0;
    let mut inside = false;
    loop {
        let rest = text.get(at..)?;
        let found = rest.find(['"', '\'', '[', ']', '>', '<'])?;
        let sign = rest.get(found..)?;
        let length = match sign.chars().next()? {
            '<' if sign.starts_with("<!--") => sign.find("-->")? + 3,
            '<' if sign.starts_with("<?") => sign.find("?>")? + 2,
            quote @ ('"' | '\'') => sign.get(1..)?.find(quote)? + 2,
            '[' => {
                inside = true;
                1
            }
            ']' => {
                inside = false;
                1
            }
            '>' if !inside => return Some(at + found + 1),
            _ => 1,
        };
        at += found + length;
    }
}

pub(in crate::readers) fn parse(mut data: &str) -> Option<Vec<Element<'_>>> {
    let mut result = Vec::new();
    let mut stack: Vec<Element<'_>> = Vec::new();
    let mut line = 1;
    let mut nodes = 0;
    while !data.is_empty() {
        let (text, rest) = data.split_once('<').unwrap_or((data, ""));
        if let Some(parent) = stack.last_mut() {
            if !text.trim().is_empty() {
                parent.text = text.trim();
            }
        } else if !text.trim().is_empty() {
            return None;
        }
        line += count(text);
        if rest.is_empty() {
            break;
        }
        if rest.starts_with("!--") || rest.starts_with('?') {
            let (skip, next) = rest.split_once(if rest.starts_with('?') { "?>" } else { "-->" })?;
            line += count(skip);
            data = next;
            continue;
        }
        if let Some(marked) = rest.strip_prefix("![CDATA[") {
            let (text, next) = marked.split_once("]]>")?;
            if let Some(parent) = stack.last_mut() {
                if !text.trim().is_empty() {
                    parent.text = text.trim();
                }
            }
            line += count(text);
            data = next;
            continue;
        }
        if rest.starts_with("!DOCTYPE") && stack.is_empty() && result.is_empty() {
            let end = document_type(rest)?;
            line += count(rest.get(..end)?);
            data = rest.get(end..)?;
            continue;
        }
        if rest.starts_with('!') {
            return None;
        }
        let mut quote = None;
        let end = rest.find(|c| {
            if quote == Some(c) {
                quote = None;
            } else if quote.is_none() && matches!(c, '"' | '\'') {
                quote = Some(c);
            }
            c == '>' && quote.is_none()
        })?;
        let tag = rest.get(..end)?;
        data = rest.get(end + 1..)?;
        let start = line;
        line += count(tag);
        let element = if let Some(close) = tag.strip_prefix('/') {
            let e = stack.pop()?;
            if close.trim() != e.name {
                return None;
            }
            e
        } else {
            nodes += 1;
            if nodes > 262_144 || stack.len() >= 64 {
                return None;
            }
            let closed = tag.ends_with('/');
            let tag = tag.trim_end_matches('/');
            let mut parts = tag.splitn(2, char::is_whitespace);
            let name = parts.next()?;
            if name.is_empty() {
                return None;
            }
            let mut e = Element {
                name,
                line: start,
                text: "",
                attrs: Vec::new(),
                children: Vec::new(),
            };
            let mut tail = parts.next().unwrap_or_default().trim_start();
            let mut pos = tag;
            let mut n = start;
            while !tail.is_empty() {
                n += count(pos.get(..pos.len().checked_sub(tail.len())?)?);
                pos = tail;
                let (key, after) = tail.split_once('=')?;
                let key = key.trim();
                let after = after.trim_start();
                let quote = after.chars().next()?;
                if !matches!(quote, '"' | '\'') || e.attrs.len() >= 128 || e.attr(key).is_some() {
                    return None;
                }
                let (value, rest) = after.get(1..)?.split_once(quote)?;
                e.attrs.push((key, value, n));
                tail = rest.trim_start();
            }
            if !closed {
                stack.push(e);
                continue;
            }
            e
        };
        if let Some(p) = stack.last_mut() {
            p.children.push(element);
        } else {
            result.push(element);
        }
    }
    stack.is_empty().then_some(result)
}

pub(super) fn roots<'a>(data: &'a str, out: &mut Found) -> Vec<Element<'a>> {
    parse(data).unwrap_or_else(|| {
        out.partly_read = true;
        Vec::new()
    })
}
