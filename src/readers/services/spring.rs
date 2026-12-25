//! TLS in the settings of Spring Boot, `application.properties` and
//! `application.yml`.
//!
//! What holds, by its reference ("Externalized Configuration", "Configure
//! SSL") and its source:
//!
//! - A file can hold several documents. They are taken from the first to the
//!   last, and a later one overrides what those in front of it set. A list is
//!   replaced as a whole.
//! - A document with `spring.config.activate.on-profile` or
//!   `on-cloud-platform` counts for some profiles or platforms only. The file
//!   does not say which ones are active, so such a document overrides nothing
//!   for certain.
//! - TLS is on for a server with settings under `ssl` unless `enabled` is false
//!   (`Ssl.java`).
//! - When `ssl.bundle` names a bundle, its versions and ciphers count, and not
//!   those that stand beside the name (`WebServerSslBundle.java`).

use super::{
    fields, goes_on, items, java, last_of_each, off, properties, properties_with_lists,
    say_what_is_whole, suites, tls, trim, versions, Earlier, Found, Setting, Version,
};
use crate::model::Basis;
use crate::readers::tlsoff::{only_here, Off, Reach};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

const PRODUCT: &str = "Spring Boot";
const SERVER: &str = "server.ssl";
const MANAGEMENT: &str = "management.server.ssl";
const BUNDLES: [&str; 2] = ["spring.ssl.bundle.jks", "spring.ssl.bundle.pem"];

/// How many places that do not count are named for one entry.
const MOST_NAMED: usize = 12;

/// A setting of a file: its line, its name and its value.
type Row<'a> = (u32, String, &'a str);

/// The documents of a file.
struct Documents {
    /// The lines at which the ones behind the first begin
    starts: Vec<u32>,
    /// The line that says when a document counts, by the place of the document
    conditions: BTreeMap<usize, u32>,
}

impl Documents {
    fn of(data: &str, in_properties: bool) -> Self {
        Self {
            starts: if in_properties {
                starts_in_properties(data)
            } else {
                starts_in_yaml(data)
            },
            conditions: BTreeMap::new(),
        }
    }

    /// The document that a line stands in.
    fn at(&self, line: u32) -> usize {
        self.starts.partition_point(|start| *start <= line)
    }

    fn counts_always(&self, document: usize) -> bool {
        !self.conditions.contains_key(&document)
    }

    /// Where settings stand, in the words of the report.
    fn context(&self, place: &str, document: usize) -> String {
        let mut parts = Vec::new();
        if place != SERVER {
            parts.push(place.to_string());
        }
        let condition = self.conditions.get(&document);
        if !self.starts.is_empty() || condition.is_some() {
            let start = document
                .checked_sub(1)
                .and_then(|before| self.starts.get(before));
            parts.push(format!("document, line {}", start.unwrap_or(&1)));
        }
        if let Some(line) = condition {
            parts.push(format!("only under the condition in line {line}"));
        }
        parts.join(", ")
    }
}

/// "The `---` line" of YAML, and `...`, the end of a document.
fn starts_in_yaml(data: &str) -> Vec<u32> {
    let is_mark = |line: &str| {
        let rest = line
            .strip_prefix("---")
            .or_else(|| line.strip_prefix("..."));
        rest.is_some_and(|rest| rest.is_empty() || rest.starts_with([' ', '\t']))
    };
    let marks = (1u32..).zip(data.lines()).filter(|(_, line)| is_mark(line));
    marks.map(|(line, _)| line).collect()
}

/// `#---` and `!---`, as `OriginTrackedPropertiesLoader.java` takes them: at
/// the start of the line, with nothing behind them, and not under a comment
/// with the same sign. A comment that follows the mark takes it back.
fn starts_in_properties(data: &str) -> Vec<u32> {
    let mut starts = Vec::new();
    // The sign of the comment in the line above, whether nothing is set in the
    // document yet, and whether the setting above goes on in this line.
    let (mut above, mut empty, mut inside) = (None, true, false);
    for (line, text) in (1u32..).zip(data.lines()) {
        if inside {
            inside = goes_on(text);
            continue;
        }
        let own = text.trim_start();
        let sign = own.chars().next().filter(|c| matches!(c, '#' | '!'));
        if sign.is_none() {
            above = None;
            empty &= own.is_empty();
            inside = goes_on(text);
            continue;
        }
        let is_mark = own.len() == text.len()
            && text.get(1..).is_some_and(|rest| rest.trim_end() == "---")
            && above != sign;
        if empty {
            starts.pop();
        }
        if is_mark {
            starts.push(line);
        } else {
            above = sign;
        }
        empty = is_mark;
    }
    starts
}

/// The lines of a properties file that another line overrides in every case:
/// one below it in the same document, or one in a later document that counts
/// always. `of_spring` says whether the file has documents at all.
pub(super) fn overridden(data: &str, of_spring: bool, out: &mut Found) -> BTreeSet<u32> {
    let mut documents = Documents::of(data, true);
    if !of_spring {
        documents.starts.clear();
    }
    let text = properties(data);
    let rows = fields(&text, false, out);
    for (line, key, _) in &rows {
        if of_spring && is_condition(&plain(key)) {
            let document = documents.at(*line);
            documents.conditions.entry(document).or_insert(*line);
        }
    }
    // From the end: the lines that count, by their names.
    let mut dropped = BTreeSet::new();
    let mut always: BTreeSet<&str> = BTreeSet::new();
    let mut here: (usize, BTreeSet<&str>) = (usize::MAX, BTreeSet::new());
    for (line, key, _) in rows.iter().rev() {
        let document = documents.at(*line);
        if here.0 != document {
            here = (document, BTreeSet::new());
        }
        if always.contains(key.as_str()) || !here.1.insert(key) {
            dropped.insert(*line);
        } else if documents.counts_always(document) {
            always.insert(key);
        }
    }
    dropped
}

/// A name without the signs that make no difference ("Relaxed Binding":
/// `enabled-protocols`, `enabledProtocols` and `enabled_protocols` are one
/// name), and without the number of an item in a list.
fn plain(key: &str) -> String {
    let mut name = String::with_capacity(key.len());
    let mut rest = key;
    while let Some(sign) = rest.chars().next() {
        let mut taken = sign.len_utf8();
        match sign {
            '[' => {
                let inside = rest.get(1..).unwrap_or("");
                let inside = inside.split(']').next().unwrap_or("");
                if inside.bytes().all(|b| b.is_ascii_digit()) {
                    taken += inside.len();
                } else {
                    name.push('.');
                }
            }
            ']' | '-' | '_' => {}
            _ => name.extend(sign.to_lowercase()),
        }
        rest = rest.get(taken..).unwrap_or("");
    }
    name
}

/// "Activation Properties", and `spring.profiles` of the versions before 2.4.
fn is_condition(name: &str) -> bool {
    matches!(
        name,
        "spring.config.activate.onprofile"
            | "spring.config.activate.oncloudplatform"
            | "spring.profiles"
    )
}

/// The settings that are read.
#[derive(Clone, Copy)]
enum Name {
    Address,
    Port,
    Enabled,
    Bundle,
    Protocol,
    Versions,
    Ciphers,
}

/// The place that a setting belongs to, how the report names it, and which
/// setting it is.
fn known(name: &str) -> Option<(&str, &'static str, Name)> {
    for (front, place) in [("server.", SERVER), ("management.server.", MANAGEMENT)] {
        if let Some(own) = name.strip_prefix(front) {
            let setting = match own {
                "address" => Name::Address,
                "port" => Name::Port,
                "ssl.enabled" => Name::Enabled,
                "ssl.bundle" => Name::Bundle,
                "ssl.protocol" => Name::Protocol,
                "ssl.enabledprotocols" => Name::Versions,
                "ssl.ciphers" => Name::Ciphers,
                _ => return None,
            };
            return Some((place, place, setting));
        }
    }
    let kind = BUNDLES.into_iter().find(|kind| name.starts_with(kind))?;
    let ends = [
        (".options.enabledprotocols", Name::Versions),
        (".options.ciphers", Name::Ciphers),
        (".protocol", Name::Protocol),
    ];
    ends.into_iter().find_map(|(end, setting)| {
        let place = name.strip_suffix(end)?;
        (place.len() > kind.len()).then_some((place, kind, setting))
    })
}

/// The values of one setting, each with its line, and what is said of the
/// lines that do not count.
#[derive(Default)]
struct Set<'a> {
    values: Vec<(u32, &'a str)>,
    earlier: Vec<String>,
}

/// The word behind `enabled`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Switch {
    On,
    Off,
    /// `${SSL_ENABLED:false}`: the value does not stand in the file
    Variable,
}

/// What one document says of TLS in one place.
#[derive(Default)]
struct Said<'a> {
    /// The switch, with its line
    enabled: Option<(u32, Switch)>,
    /// Whether a bundle is named, with the line
    bundle: Option<(u32, bool)>,
    /// Only the own computer reaches the address of the server
    here: Option<bool>,
    protocol: Set<'a>,
    versions: Set<'a>,
    ciphers: Set<'a>,
}

impl Said<'_> {
    fn switches_on(&self) -> bool {
        self.enabled.is_some_and(|(_, word)| word != Switch::Off)
    }
}

/// The lists of a document.
#[derive(Clone, Copy, PartialEq, Eq)]
enum List {
    Versions,
    /// The kind of context (`protocol`), which says something where no list of
    /// versions stands beside it
    Context,
    Ciphers,
}

impl List {
    fn of<'s, 'a>(self, said: &'s Said<'a>) -> &'s Set<'a> {
        match self {
            Self::Versions => &said.versions,
            Self::Context => &said.protocol,
            Self::Ciphers => &said.ciphers,
        }
    }

    /// Whether a document replaces the list of those in front of it.
    fn is_set_by(self, said: &Said<'_>) -> bool {
        let versions = self == Self::Context && !said.versions.values.is_empty();
        versions || !self.of(said).values.is_empty()
    }
}

/// What becomes of a list that no later document replaces.
enum Fate {
    InUse,
    /// TLS is off, by the switch in this document
    Off(usize),
    /// The settings of a bundle count, which this line names
    Bundle(u32),
}

/// A server or a bundle, with what each document says of it.
struct Place<'a> {
    name: &'static str,
    port: bool,
    documents: BTreeMap<usize, Said<'a>>,
}

/// Read a file of Spring Boot.
pub(super) fn read(data: &str, in_properties: bool, rel: &str, out: &mut Found) {
    let text = if in_properties {
        Cow::Owned(properties_with_lists(data))
    } else {
        Cow::Borrowed(data)
    };
    let rows = fields(&text, !in_properties, out);
    if !in_properties {
        say_what_is_whole(&rows, out);
    }
    let mut documents = Documents::of(data, in_properties);
    let mut parts: BTreeMap<usize, Vec<Row<'_>>> = BTreeMap::new();
    for row in rows {
        parts.entry(documents.at(row.0)).or_default().push(row);
    }
    let mut places: BTreeMap<String, Place<'_>> = BTreeMap::new();
    for (document, rows) in parts {
        // One key stands once in a map of YAML: Spring Boot refuses another.
        let (rows, earlier) = if in_properties {
            last_of_each(rows)
        } else {
            (rows, Earlier::new())
        };
        for (line, key, value) in rows {
            let name = plain(&key);
            if is_condition(&name) {
                documents.conditions.entry(document).or_insert(line);
            }
            let Some((place, shown, setting)) = known(&name) else {
                continue;
            };
            let place = places.entry(place.to_string()).or_insert_with(|| Place {
                name: shown,
                port: false,
                documents: BTreeMap::new(),
            });
            let said = place.documents.entry(document).or_default();
            let set = match setting {
                Name::Port => {
                    place.port |= !value.is_empty();
                    continue;
                }
                Name::Address => {
                    said.here = Some(!value.is_empty() && only_here(value));
                    continue;
                }
                Name::Enabled => {
                    let word = if off(value) {
                        Switch::Off
                    } else if value.contains("${") {
                        Switch::Variable
                    } else {
                        Switch::On
                    };
                    said.enabled = Some((line, word));
                    continue;
                }
                Name::Bundle => {
                    said.bundle = Some((line, !trim(value).is_empty()));
                    continue;
                }
                Name::Protocol => &mut said.protocol,
                Name::Versions => &mut said.versions,
                Name::Ciphers => &mut said.ciphers,
            };
            set.values.push((line, value));
            set.earlier.extend(earlier.get(&key).cloned());
        }
    }
    for place in places.values() {
        place.emit(&documents, rel, out);
    }
}

/// Some lines, in the words of the report.
fn told(lines: &BTreeSet<u32>) -> String {
    let some = lines.iter().take(MOST_NAMED);
    let mut some: Vec<String> = some.map(|line| format!("line {line}")).collect();
    if lines.len() > MOST_NAMED {
        some.push("others below".to_string());
    }
    some.join(", ")
}

impl Place<'_> {
    /// The last document that says something, of those that count always and
    /// the one in question. It decides over those in front of it.
    fn last<T>(
        &self,
        documents: &Documents,
        own: Option<usize>,
        get: impl Fn(&Said<'_>) -> Option<T>,
    ) -> Option<(usize, T)> {
        let mut all = self.documents.iter().rev();
        all.find_map(|(at, said)| {
            let counts = own == Some(*at) || documents.counts_always(*at);
            Some((*at, get(said).filter(|_| counts)?))
        })
    }

    /// What becomes of the list in the document `at` when no later one
    /// replaces it.
    fn fate(&self, documents: &Documents, at: usize, list: List) -> Fate {
        let switch = self.last(documents, Some(at), |said| said.enabled);
        if let Some((by, (_, Switch::Off))) = switch {
            // A document that counts under a condition can switch TLS on again,
            // and keeps the list unless it has one or a bundle of its own.
            let keeps = |(other, said): (&usize, &Said<'_>)| {
                let bundle = said.bundle.is_some_and(|(_, named)| named);
                said.switches_on() && !bundle && (*other < at || !list.is_set_by(said))
            };
            // Such a document speaks for itself where it switches TLS off.
            let own = by == at && !documents.counts_always(at);
            if own || !self.documents.range(by + 1..).any(keeps) {
                return Fate::Off(by);
            }
        }
        match self.last(documents, Some(at), |said| said.bundle) {
            Some((_, (line, true))) => Fate::Bundle(line),
            _ => Fate::InUse,
        }
    }

    fn emit(&self, documents: &Documents, rel: &str, out: &mut Found) {
        let mut off: BTreeMap<usize, BTreeSet<u32>> = BTreeMap::new();
        let mut in_bundles: BTreeMap<u32, BTreeSet<u32>> = BTreeMap::new();
        for list in [List::Versions, List::Context, List::Ciphers] {
            let last = |list: List| {
                let set = self.last(documents, None, |said| list.is_set_by(said).then_some(()));
                set.map(|(at, ())| at)
            };
            if list == List::Context && last(List::Versions).is_some() {
                continue;
            }
            let last = last(list);
            let mut in_use = Vec::new();
            let mut replaced = BTreeSet::new();
            for (at, said) in &self.documents {
                let set = list.of(said);
                if set.values.is_empty()
                    || list == List::Context && !said.versions.values.is_empty()
                {
                    continue;
                }
                let lines = set.values.iter().map(|(line, _)| *line);
                // The one that replaces it decides over it.
                let by = last.filter(|last| at < last).unwrap_or(*at);
                match self.fate(documents, by, list) {
                    Fate::InUse if by == *at => in_use.push((*at, set)),
                    Fate::InUse => replaced.extend(lines),
                    Fate::Off(by) => off.entry(by).or_default().extend(lines),
                    Fate::Bundle(line) => in_bundles.entry(line).or_default().extend(lines),
                }
            }
            for (at, set) in in_use {
                let replaced = replaced.iter().filter(|_| last == Some(at));
                let replaced = replaced.copied().collect();
                if let Some(s) = self.entry(documents, at, list, set, &replaced) {
                    s.emit(rel, out);
                }
            }
        }
        let last = self.last(documents, None, |said| said.enabled);
        let last = last.map(|(last, _)| last);
        for (at, said) in self.documents.range(last.unwrap_or(0)..) {
            let Some((line, Switch::Off)) = said.enabled else {
                continue;
            };
            let behind = at.saturating_add(1)..;
            let on_for_some = last == Some(*at)
                && self
                    .documents
                    .range(behind)
                    .any(|(_, said)| said.switches_on());
            let reach = if last != Some(*at) || on_for_some || self.is_part_of_the_server() {
                Reach::Part
            } else if self.is_here(documents) {
                Reach::Here
            } else {
                Reach::Server(None)
            };
            let setting = format!("{}.enabled is false", self.name);
            let mut entry = Off::new(PRODUCT, line, &setting, reach);
            entry.context = documents.context(self.name, *at);
            entry.lines = off.remove(at).unwrap_or_default();
            if on_for_some {
                entry.remark = "A document of this file that counts under a condition switches \
                                TLS on.";
            }
            entry.emit(rel, Basis::Read, out);
        }
        for (line, lines) in in_bundles {
            let mut s = self.setting(documents, line);
            for name in ["tls.versions", "tls.cipherList"] {
                s.note(name, "those of the bundle");
            }
            s.note(
                "tls.setting.notInEffect",
                format!(
                    "{}: line {line} names a bundle, and its settings count",
                    told(&lines)
                ),
            );
            s.emit(rel, out);
        }
    }

    /// The server for the management has settings of its own only when it has
    /// a port of its own (`ManagementServerProperties.java`).
    fn is_part_of_the_server(&self) -> bool {
        self.name == MANAGEMENT && !self.port
    }

    /// Whether only the own computer reaches the server, in every case.
    fn is_here(&self, documents: &Documents) -> bool {
        let last = self.last(documents, None, |said| said.here);
        last.is_some_and(|(last, _)| {
            let mut all = self.documents.range(last..);
            all.all(|(_, said)| said.here != Some(false))
        })
    }

    /// An entry for this line, with the place and the document that it is in.
    fn setting(&self, documents: &Documents, line: u32) -> Setting {
        let mut s = tls(PRODUCT, line);
        let context = documents.context(self.name, documents.at(line));
        if !context.is_empty() {
            s.note("tls.context", context);
        }
        s
    }

    /// The entry for a list that is in use. `replaced` are the lines of those
    /// that it replaces.
    fn entry(
        &self,
        documents: &Documents,
        at: usize,
        list: List,
        set: &Set<'_>,
        replaced: &BTreeSet<u32>,
    ) -> Option<Setting> {
        let (first, word) = *set.values.first()?;
        if list == List::Context && java::is_no_version(trim(word)) {
            return None;
        }
        let mut s;
        if list == List::Ciphers {
            s = self.setting(documents, first);
            for (line, names) in &set.values {
                suites(&mut s, *line, names);
            }
        } else {
            // The entry stands where the version is that must not be offered.
            let is_weak = |(_, names): &&(u32, &str)| {
                items(names).any(|word| Version::parse(word).is_some_and(|v| v.weak().is_some()))
            };
            let weak = set.values.iter().find(is_weak);
            s = self.setting(documents, weak.map_or(first, |(line, _)| *line));
            let words = set.values.iter().flat_map(|(_, names)| items(names));
            let words: Vec<&str> = words.filter(|word| !java::is_no_version(word)).collect();
            versions(&mut s, &words.join(","));
        }
        let switch = self.last(documents, Some(at), |said| said.enabled);
        if self.is_part_of_the_server() {
            s.note(
                "tls.switch.notSet",
                "management.server.port is not set here, and without it the settings of the \
                 server count. Another file of the same program can set it",
            );
        } else if let Some((_, (line, Switch::Variable))) = switch {
            s.note(
                "tls.switch.notSet",
                format!(
                    "{}.enabled in line {line} is a variable. With the value false TLS is not used",
                    self.name
                ),
            );
        }
        let mut earlier = set.earlier.clone();
        earlier.truncate(MOST_NAMED);
        if !replaced.is_empty() {
            earlier.push(format!(
                "{}: line {first} sets it again, and the last one counts",
                told(replaced)
            ));
        }
        if !earlier.is_empty() {
            s.note("tls.setting.notInEffect", earlier.join("; "));
        }
        Some(s)
    }
}

/// Whether a file has one of the names that Spring Boot looks for, without a
/// profile or with one (`application-prod.yml`).
pub(super) fn is_own(name: &str) -> bool {
    name.starts_with("application.") || name.starts_with("application-")
}

#[cfg(test)]
mod tests;
