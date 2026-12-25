//! Which fields of a `tls.Config{...}` of a Go program are read with the calls
//! of the program, because their values are names, conversions or numbers.
//!
//! The reader of settings (`tlsconf.rs`) knows the fields by their lines, and
//! only the values that are written out. A config in which one of the four
//! fields for versions, suites and groups has another value is read as a whole
//! by the reader of programs (`tls.rs`), which follows names. Both ask here, so
//! that no field is read twice and none by neither, and so that the lowest and
//! the highest version of one config stay together.
//!
//! Sources: The Go Programming Language Specification, "Composite literals",
//! and the documentation of the package `crypto/tls`.

use crate::readers::tlsconf::go_token;
use std::collections::HashMap;
use std::ops::Range;

/// The fields for versions, for suites and for groups.
const FIELDS: [&[u8]; 4] = [
    b"MinVersion",
    b"MaxVersion",
    b"CipherSuites",
    b"CurvePreferences",
];

/// A field of a config that is read with the calls.
pub(crate) struct Field {
    /// Its name, its value and what stands between them
    pub(crate) part: Range<usize>,
    /// Where its config begins
    pub(crate) config: usize,
}

/// What a bracket holds.
#[derive(Default)]
struct Open {
    /// Where it begins, for the fields of a config
    config: Option<usize>,
    /// Those of its fields that count here
    fields: Vec<Range<usize>>,
    /// One of them has a value that is not written out
    by_name: bool,
    /// The one that is being read: where it begins, whether its name is
    /// through, and its value without comments and blanks
    field: Option<(usize, bool, Vec<u8>)>,
    /// A field can begin here
    begins: bool,
}

impl Open {
    /// The field that is being read ends at a place.
    fn end_field(&mut self, at: usize) {
        if let Some((from, true, value)) = self.field.take() {
            self.by_name |= !is_written_out(&value);
            self.fields.push(from..at);
        }
    }

    fn give(self, all: &mut Vec<Field>) {
        if let (Some(config), true) = (self.config, self.by_name) {
            let fields = self.fields.into_iter();
            all.extend(fields.map(|part| Field { part, config }));
        }
    }
}

/// The fields that are read with the calls, in the order of the program.
pub(crate) fn fields_by_name(program: &[u8]) -> Vec<Field> {
    let mut all = Vec::new();
    if crate::parse::pem::find(program, b"tls.").is_none() {
        return all;
    }
    let mut around: Vec<Open> = Vec::new();
    // Those of them that hold fields.
    let mut configs: Vec<usize> = Vec::new();
    // The sign in front, and how much of `tls.Config` stands there.
    let (mut before, mut type_ends) = (b' ', false);
    let mut at = 0usize;
    while let Some(rest) = program.get(at..).filter(|rest| !rest.is_empty()) {
        let here = at;
        let is_comment = matches!(rest, [b'/', b'/' | b'*', ..]);
        let word = rest
            .iter()
            .take_while(|b| b.is_ascii_alphanumeric() || **b == b'_' || **b >= 0x80)
            .count();
        let length = if word > 0 { word } else { go_token(rest) };
        at += length;
        let token = rest.get(..length).unwrap_or(rest);
        if is_comment || token.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let one = match token {
            [one] if word == 0 => *one,
            _ => b' ',
        };
        // A bracket belongs to the value that it stands in.
        if !matches!(one, b',' | b'}' | b')' | b']') {
            add(&mut around, &configs, token);
        }
        match one {
            b'{' | b'(' | b'[' => {
                let in_config = around.last().is_some_and(|open| open.config.is_some());
                let is_config = one == b'{'
                    && (type_ends || (in_config && matches!(before, b'{' | b',' | b':')));
                if is_config {
                    configs.push(around.len());
                }
                around.push(Open {
                    config: is_config.then_some(here),
                    begins: is_config,
                    ..Open::default()
                });
            }
            b'}' | b')' | b']' => {
                if let Some(mut open) = around.pop() {
                    if open.config.is_some() {
                        configs.pop();
                    }
                    open.end_field(here);
                    open.give(&mut all);
                }
                add(&mut around, &configs, token);
            }
            b',' => match around.last_mut().filter(|open| open.config.is_some()) {
                Some(open) => {
                    open.end_field(here);
                    open.begins = true;
                }
                None => add(&mut around, &configs, token),
            },
            _ => {
                if let Some(open) = around.last_mut().filter(|open| open.config.is_some()) {
                    match &mut open.field {
                        Some((_, through, _)) if !*through => {
                            if one == b':' {
                                *through = true;
                            } else {
                                open.field = None;
                            }
                        }
                        None if open.begins && FIELDS.contains(&token) => {
                            open.field = Some((here, false, Vec::new()));
                        }
                        _ => {}
                    }
                    open.begins = false;
                }
            }
        }
        type_ends = token == b"Config" && before == b'.' && {
            let front = program.get(..here).unwrap_or(&[]).trim_ascii_end();
            let front = front.strip_suffix(b".").unwrap_or(front).trim_ascii_end();
            front.ends_with(b"tls")
        };
        before = if one == b' ' { b'a' } else { one };
    }
    // The file ends inside of these: the field that is cut off says nothing.
    for open in around {
        open.give(&mut all);
    }
    all.sort_by_key(|field| field.part.start);
    all
}

/// Give a part of a value to the field that it belongs to.
fn add(around: &mut [Open], configs: &[usize], token: &[u8]) {
    let open = configs.last().and_then(|n| around.get_mut(*n));
    if let Some((_, true, value)) = open.and_then(|open| open.field.as_mut()) {
        value.extend_from_slice(token);
    }
}

/// Whether a value is written out: `tls.VersionTLS12`,
/// `[]uint16{tls.TLS_AES_128_GCM_SHA256}`, or none (`nil`, `0`).
fn is_written_out(value: &[u8]) -> bool {
    let Ok(value) = std::str::from_utf8(value) else {
        return false;
    };
    let is_name = |name: &str| {
        name.split('.')
            .all(|part| part.chars().all(|c| c.is_alphanumeric() || c == '_'))
    };
    if matches!(value, "" | "nil" | "0") {
        return true;
    }
    if let Some((of_type, items)) = value
        .strip_prefix("[]")
        .and_then(|rest| rest.strip_suffix('}')?.split_once('{'))
    {
        return is_name(of_type)
            && items.split(',').all(|item| {
                item.is_empty()
                    || (is_name(item)
                        && item
                            .rsplit_once('.')
                            .is_some_and(|(package, _)| package.ends_with("tls")))
            });
    }
    is_name(value)
        && value
            .rsplit_once('.')
            .is_some_and(|(_, name)| is_version(name))
}

/// Whether a word is a version of the package `crypto/tls`.
pub(super) fn is_version(word: &str) -> bool {
    matches!(
        word,
        "VersionTLS10" | "VersionTLS11" | "VersionTLS12" | "VersionTLS13" | "VersionSSL30"
    )
}

/// A program without some of its fields: blanks stand there, and the comments
/// and the ends of lines stay.
pub(crate) fn without_fields(program: &str, fields: &[Field]) -> String {
    let mut rest = String::with_capacity(program.len());
    let mut from = 0usize;
    for Field { part, .. } in fields {
        // One can stand inside the value of another one.
        let start = part.start.max(from);
        let Some(field) = program.get(start..part.end.max(start)) else {
            continue;
        };
        rest.push_str(program.get(from..start).unwrap_or(""));
        let mut at = 0usize;
        while let Some(behind) = field.get(at..).filter(|behind| !behind.is_empty()) {
            let is_comment = behind.starts_with("//") || behind.starts_with("/*");
            let next = behind.chars().next().map_or(1, char::len_utf8);
            let length = go_token(behind.as_bytes()).max(next);
            let token = behind.get(..length).unwrap_or(behind);
            if is_comment {
                rest.push_str(token);
            } else {
                rest.extend(token.chars().map(|c| if c == '\n' { c } else { ' ' }));
            }
            at += token.len();
        }
        from = start + field.len();
    }
    rest.push_str(program.get(from..).unwrap_or(""));
    rest
}

/// The config of each field, by the place of its name.
pub(super) fn configs_by_name(program: &[u8]) -> HashMap<usize, usize> {
    fields_by_name(program)
        .into_iter()
        .map(|field| (field.part.start, field.config))
        .collect()
}
