//! The commands for OpenSSL in a configuration of lighttpd:
//! `ssl.openssl.ssl-conf-cmd = ("MinProtocol" => "TLSv1.2", ...)`.
//!
//! From the source of lighttpd 1.4 (`config_tokenizer` in `configfile.c`,
//! `configparser.y`, `array.c` and `mod_openssl.c`):
//!
//! - A list ends at its closing bracket, on whatever line that is. Outside
//!   quotes a `#` starts a comment up to the end of the line.
//! - `=` sets it once: with a second one in the same block the server does not
//!   start ("Duplicate config variable"). `:=` replaces what stands before it
//!   in the block (`array_replace`).
//! - `+=` adds pairs to the list of the block. Where the block has none, it
//!   starts with a copy of the one of the nearest block around it
//!   (`configparser_get_variable`).
//! - A name that the list has already stops the server ("Duplicate array-key",
//!   "duplicate array-key"), unless `+=` gives it the value that it has.
//!   Capital letters make no other name.
//! - `Curves` and `Groups` are two names for one command, and the last one in
//!   the list counts (`mod_openssl_ssl_conf_cmd`).

use std::collections::HashMap;

use super::super::conftext::{self, Line, Sep};
use super::MAX_ITEMS;

/// The name of the setting.
const KEY: &str = "ssl.openssl.ssl-conf-cmd";

/// The most bytes that blocks take over from the blocks around them.
const MAX_TAKEN_OVER: usize = 4 << 20;

/// How many of the blocks around one are looked at for a list to add to, from
/// the inside.
const MOST_AROUND: usize = 200;

/// A command with the line that it stands on.
type Command = (u32, String, String);

/// What stands between the name of a setting and its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Operator {
    /// `=`
    Set,
    /// `:=`
    Replace,
    /// `+=`
    Add,
}

impl Operator {
    fn written(self) -> &'static str {
        match self {
            Self::Set => "=",
            Self::Replace => ":=",
            Self::Add => "+=",
        }
    }

    /// The operator that a text starts with, and what stands behind it.
    fn of(text: &str) -> Option<(Self, &str)> {
        let text = text.trim_start();
        [Self::Replace, Self::Add, Self::Set]
            .into_iter()
            .find_map(|operator| Some((operator, text.strip_prefix(operator.written())?)))
    }

    /// The operator of a line with this name.
    fn of_line(line: &Line) -> Option<(Self, &str)> {
        Self::of(line.raw.get(line.key.len()..)?)
    }
}

/// Whether a line replaces what stands before it (`:=`).
pub(super) fn replaces(line: &Line) -> bool {
    matches!(Operator::of_line(line), Some((Operator::Replace, _)))
}

/// The pairs of a list on one line. A comma in quotes belongs to the value:
/// `("Protocol" => "-ALL, TLSv1.2", "Groups" => "x25519")`.
pub(super) fn pairs(value: &str) -> impl Iterator<Item = (&str, &str)> {
    let mut quoted = false;
    value
        .trim_matches(['(', ')'])
        .split(move |c: char| {
            quoted ^= c == '"';
            c == ',' && !quoted
        })
        .filter_map(|pair| pair.split_once("=>"))
        .map(|(name, value)| (conftext::unquote(name), conftext::unquote(value)))
}

/// A list as it stands in the file.
#[derive(Debug, Default)]
struct List {
    commands: Vec<Command>,
    /// The last line that belongs to the list
    end: u32,
    /// It has a closing bracket, and everything in it was understood
    whole: bool,
}

/// One item of a list while it is read.
#[derive(Default)]
struct Item {
    name: Option<(u32, String)>,
    text: Option<(u32, String)>,
    /// A `+` waits for its second text
    joins: bool,
    /// A variable is part of it, whose value is not known here
    variable: bool,
}

impl Item {
    /// Take a text or a variable. Two that nothing joins are a mistake.
    fn take(&mut self, line: u32, text: Option<&str>) -> bool {
        if self.text.is_some() && !self.joins {
            return false;
        }
        self.joins = false;
        self.variable |= text.is_none();
        let (_, so_far) = self.text.get_or_insert_with(|| (line, String::new()));
        so_far.push_str(text.unwrap_or(""));
        true
    }

    /// Put the item into the list. Returns whether it was understood.
    fn end(&mut self, commands: &mut Vec<Command>) -> bool {
        let item = std::mem::take(self);
        match (item.name, item.text) {
            (None, None) => !item.joins,
            (Some((line, name)), Some((_, value))) if !item.joins && !item.variable => {
                if commands.len() >= MAX_ITEMS {
                    return false;
                }
                commands.push((line, name, value));
                true
            }
            _ => false,
        }
    }
}

/// The text behind an opening quote up to the closing one on the same line,
/// and its length with that quote. `\"` is a quote in the text.
fn quoted(text: &str) -> Option<(String, usize)> {
    let mut out = String::new();
    let mut escaped = false;
    for (at, c) in text.char_indices() {
        match c {
            '\n' => return None,
            '"' if escaped => {
                out.pop();
                out.push(c);
                escaped = false;
            }
            '"' => return Some((out, at + 1)),
            _ => {
                escaped = c == '\\';
                out.push(c);
            }
        }
    }
    None
}

/// Read a list from behind its opening bracket. It ends early where something
/// stands that no list can hold: another setting, or the end of the file.
fn list(text: &str, first: u32) -> List {
    let mut out = List {
        end: first,
        whole: true,
        ..List::default()
    };
    let mut item = Item::default();
    let mut line = first;
    let mut rest = text;
    while let Some(c) = rest.chars().next() {
        let behind = rest.get(c.len_utf8()..).unwrap_or("");
        let understood = match c {
            '\n' => {
                line = line.saturating_add(1);
                rest = behind;
                true
            }
            '#' => {
                rest = behind
                    .get(behind.find('\n').unwrap_or(behind.len())..)
                    .unwrap_or("");
                true
            }
            '"' => match quoted(behind) {
                Some((text, length)) => {
                    rest = behind.get(length..).unwrap_or("");
                    item.take(line, Some(&text))
                }
                None => false,
            },
            ',' => {
                out.whole &= item.end(&mut out.commands);
                rest = behind;
                true
            }
            '=' if behind.starts_with('>') && item.name.is_none() && !item.joins => {
                item.name = item.text.take();
                rest = behind.get(1..).unwrap_or("");
                item.name.is_some()
            }
            '+' if item.text.is_some() && !item.joins && !behind.starts_with('=') => {
                item.joins = true;
                rest = behind;
                true
            }
            ')' => {
                out.whole &= item.end(&mut out.commands);
                out.end = line;
                // `("a" => "b") + ("c" => "d")`
                let more = behind
                    .trim_start_matches([' ', '\t'])
                    .strip_prefix('+')
                    .and_then(|more| more.trim_start_matches([' ', '\t']).strip_prefix('('));
                match more {
                    Some(more) => {
                        rest = more;
                        true
                    }
                    None => return out,
                }
            }
            c if c.is_whitespace() => {
                rest = behind;
                true
            }
            c if c.is_ascii_alphanumeric() => {
                let in_name = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-');
                let length = rest.find(|c| !in_name(c)).unwrap_or(rest.len());
                let (word, more) = rest.split_at_checked(length).unwrap_or((rest, ""));
                rest = more;
                let number = word.bytes().all(|b| b.is_ascii_digit());
                item.take(line, number.then_some(word))
            }
            _ => false,
        };
        if !understood {
            // The line may hold a setting of its own.
            line = line.saturating_sub(1);
            break;
        }
    }
    item.end(&mut out.commands);
    out.end = line.max(first);
    out.whole = false;
    out
}

/// Where a line sets the commands: the operator, and the text behind the
/// opening bracket.
fn start(line: &str) -> Option<(Operator, &str)> {
    let line = line.trim_start_matches('\u{feff}').trim_start();
    if !line.get(..KEY.len())?.eq_ignore_ascii_case(KEY) {
        return None;
    }
    let (operator, value) = Operator::of(line.get(KEY.len()..)?)?;
    Some((operator, value.trim_start().strip_prefix('(')?))
}

/// Whether the commands are set on this line in a way that is not read: behind
/// something else (`$SERVER["socket"] == ":443" { ssl.openssl.ssl-conf-cmd =`),
/// or with a variable for the list.
fn is_set_otherwise(line: &str) -> bool {
    let mut rest = line.trim_start_matches('\u{feff}');
    // Whether nothing stands in front of the name, whether a sign of another
    // setting or a block does, and whether the name is in quotes.
    let (mut alone, mut behind, mut quoted) = (true, false, false);
    while let Some((before, after)) = rest.split_once(KEY) {
        for c in before.chars() {
            quoted ^= c == '"';
            if c == '#' && !quoted {
                return false;
            }
            alone &= c.is_whitespace();
            behind |= matches!(c, '{' | '=');
        }
        // A sentence in a document can hold the name too.
        if !quoted && (alone || behind) && Operator::of(after).is_some() {
            return true;
        }
        alone = false;
        rest = after;
    }
    false
}

/// The start of the block of a condition without its blanks, by which lighttpd
/// knows it: two blocks with one condition in the same block are one block
/// (`configparser_get_data_config`). A block behind `else` is not known by it.
pub(super) fn condition(raw: &str) -> Option<String> {
    let starts = ["$SERVER[", "$HTTP[", "$REQUEST_HEADER["];
    let text = raw.strip_suffix('{')?;
    if !starts.iter().any(|start| text.starts_with(start)) {
        return None;
    }
    let mut quoted = false;
    let kept = text.chars().filter(|c| {
        quoted ^= *c == '"';
        quoted || !c.is_whitespace()
    });
    Some(kept.collect())
}

/// Put one line for each command in the place of the lines of each list: the
/// first with the operator of the list, and those behind it with `+=`, which
/// says the same. The other settings of TLS get an equal sign for `:=`.
///
/// Returns whether the text has such a list, and whether something was not
/// read: a list without its closing bracket, a value that is a variable, or a
/// list that does not start its line.
pub(super) fn one_line_each(lines: &mut Vec<Line>, text: &str) -> (bool, bool) {
    let mut cut = false;
    for line in lines.iter_mut() {
        if !matches!(
            line.key_lower().as_str(),
            "ssl.engine" | "ssl.cipher-list" | "ssl.use-sslv2" | "ssl.use-sslv3"
        ) {
            continue;
        }
        match Operator::of_line(line) {
            Some((Operator::Replace, value)) => {
                let equal = format!("{} ={value}", line.key);
                if let Some(read) = conftext::split(line.number, line.indent, &equal) {
                    line.sep = read.sep;
                    line.value = read.value;
                }
            }
            Some((Operator::Add, _)) => cut = true,
            _ => {}
        }
    }
    let mut any = cut;
    let mut lists: Vec<(u32, Operator, List)> = Vec::new();
    let mut offset = 0usize;
    for (number, physical) in (1u32..).zip(text.split_inclusive('\n')) {
        let behind = offset + physical.len();
        // A line of a list that was read is no start of another.
        let inside = lists.last().is_some_and(|(_, _, list)| number <= list.end);
        if let Some((operator, value)) = start(physical).filter(|_| !inside) {
            let from = behind - value.len();
            let list = list(text.get(from..).unwrap_or(""), number);
            lists.push((number, operator, list));
        } else if !inside && is_set_otherwise(physical) {
            cut = true;
        }
        offset = behind;
    }
    if lists.is_empty() {
        return (any, cut);
    }
    any = true;
    let mut out: Vec<Line> = Vec::with_capacity(lines.len());
    let mut lists = lists.into_iter().peekable();
    // The last line of the list that was put in.
    let mut end = 0u32;
    for line in lines.drain(..) {
        if line.number <= end {
            continue;
        }
        // A list whose first line was too long, or a part of another.
        while lists
            .next_if(|(first, _, _)| *first < line.number)
            .is_some()
        {
            cut = true;
        }
        let Some((_, operator, list)) = lists.next_if(|(first, _, _)| *first == line.number) else {
            out.push(line);
            continue;
        };
        cut |= !list.whole;
        end = list.end;
        let mut put = |number: u32, operator: Operator, value: String| {
            out.push(Line {
                number,
                indent: line.indent,
                column: line.column,
                key: KEY.to_string(),
                sep: Sep::Assign,
                raw: format!("{KEY} {} {value}", operator.written()),
                value,
                list_item: false,
            });
        };
        if list.commands.is_empty() {
            put(line.number, operator, "()".to_string());
        }
        for (at, (number, name, value)) in list.commands.into_iter().enumerate() {
            let operator = if at == 0 { operator } else { Operator::Add };
            let bare = |text: String| text.replace(['"', '\n'], "");
            let pair = format!("(\"{}\" => \"{}\")", bare(name), bare(value));
            put(number, operator, pair);
        }
    }
    *lines = out;
    (any, cut)
}

/// What a line changes in the settings of its block.
#[derive(Debug, Default)]
pub(super) struct Change {
    /// The commands that the line replaces
    pub(super) gone: Vec<Command>,
    /// The commands of a block around this one, which hold here too
    pub(super) taken_over: Vec<Command>,
    /// What does not count, and what lighttpd refuses
    pub(super) said: Vec<String>,
    /// There was more to take over than is read
    pub(super) cut: bool,
}

/// The commands of each block, with the line that sets them first.
#[derive(Debug, Default)]
pub(super) struct Commands {
    of: HashMap<usize, (u32, Vec<Command>)>,
    taken_over: usize,
}

impl Commands {
    /// Take a line in, that stands in the last of these blocks.
    pub(super) fn take(&mut self, blocks: &[usize], line: &Line) -> Change {
        let mut change = Change::default();
        let n = line.number;
        let (own, around) = blocks
            .split_last()
            .map_or((0, blocks), |(own, a)| (*own, a));
        let operator = Operator::of_line(line).map_or(Operator::Set, |(operator, _)| operator);
        match (operator, self.of.get(&own)) {
            (Operator::Replace, Some((first, _))) => {
                change.said.push(format!(
                    "line {first} ({KEY}): line {n} replaces it with \":=\""
                ));
                change.gone = self
                    .of
                    .remove(&own)
                    .map(|(_, gone)| gone)
                    .unwrap_or_default();
            }
            (Operator::Set, Some((first, _))) => change.said.push(format!(
                "line {n} ({KEY}): line {first} sets it already, and lighttpd does not start \
                 when it is set twice with \"=\""
            )),
            (Operator::Add, None) => {
                let outer = around.iter().rev().chain(std::iter::once(&0));
                let above = outer.take(MOST_AROUND).find_map(|block| self.of.get(block));
                // The list may stand farther outside.
                change.cut = above.is_none() && around.len() >= MOST_AROUND && !self.of.is_empty();
                if let Some((_, commands)) = above {
                    let bytes: usize = commands.iter().map(|(_, n, v)| n.len() + v.len()).sum();
                    self.taken_over = self.taken_over.saturating_add(bytes);
                    if self.taken_over > MAX_TAKEN_OVER {
                        change.cut = true;
                    } else {
                        change.taken_over.clone_from(commands);
                    }
                }
            }
            _ => {}
        }
        let (_, commands) = self
            .of
            .entry(own)
            .or_insert_with(|| (n, change.taken_over.clone()));
        for (name, value) in pairs(&line.value) {
            let same = |other: &str| other.eq_ignore_ascii_case(name);
            let is_groups = |name: &str| {
                name.eq_ignore_ascii_case("groups") || name.eq_ignore_ascii_case("curves")
            };
            for (at, other, before) in commands.iter() {
                if same(other) && before != value {
                    change.said.push(format!(
                        "line {n} ({name}): line {at} gives it another value, and lighttpd does \
                         not start when a list names a command twice"
                    ));
                } else if is_groups(other) && is_groups(name) && !same(other) {
                    change.said.push(format!(
                        "line {at} ({other}): line {n} sets the groups again as {name}, and the \
                         last one counts"
                    ));
                    change.gone.push((*at, other.clone(), before.clone()));
                }
            }
            if name.eq_ignore_ascii_case("groups") || name.eq_ignore_ascii_case("curves") {
                commands.retain(|(_, other, _)| !is_groups(other) || same(other));
            }
            if commands.len() < MAX_ITEMS {
                commands.push((n, name.to_string(), value.to_string()));
            } else {
                change.cut = true;
            }
        }
        change
    }
}

#[cfg(test)]
mod tests;
