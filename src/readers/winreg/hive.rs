//! The files that Windows keeps its registry in, the hives.
//!
//! A hive starts with a block of 4096 bytes. Behind it stands one area of
//! cells, and a cell leads to others by their places in that area: a key to
//! the lists of its keys and of its values, a value to its data. Only the keys
//! that lead to a place that is read are followed, so that even a large hive
//! costs little.
//!
//! What may be secret is never read: a hive with accounts (`SAM`) or with the
//! secrets of the system (`SECURITY`) is known by the names of its first keys
//! and is left at that, and of the other hives no name and no value is
//! reported but those of the places.
//!
//! Every number in a hive is untrusted. A place outside of the area is
//! refused, no path goes deeper than the longest place, and the bytes that are
//! read of one hive are held to [`WORK`], however often its cells lead to each
//! other.
//!
//! Sources: "Windows registry file format specification" by Maxim Suhanov,
//! and the description of the format by the libyal project.

use super::{fits, policy, stores, Data, Place, Section, Source, Values, MOST_KEYS, PLACES};
use crate::error::{Error, Result};
use crate::fsio::FileView;
use crate::model::{AssetKind, Found};
use crate::parse::{le_u16, le_u32};
use crate::readers::Ctx;
use zeroize::Zeroizing;

/// Where the area of the cells begins.
const AREA: u64 = 4096;
/// The bytes that are read of one hive. Following every place in the hive of
/// a real computer takes a few million.
const WORK: u64 = 128 * 1024 * 1024;
/// What a cell counts at least: small ones cost a call each.
const LEAST_WORK: u64 = 256;
/// The most keys or values that are looked at below one key.
const MOST_BELOW: usize = 65_536;
/// The characters that are kept of a name. Every name that is looked for is
/// shorter.
const MOST_NAME: usize = 64;
/// The largest value that is read. Windows advises to keep them under 2 KiB.
const MOST_DATA: usize = 1024 * 1024;
/// Data of more bytes than this stands in several cells.
const SEGMENT: usize = 16_344;
/// What was not read when the last changes are not in a hive.
const NOT_APPLIED: &str = "Windows registry changes that are only in a log";
/// What is said of a hive that this tool does not know how to read.
const OTHER_VERSION: &str = "Windows registry hive of another version";

/// Read a hive.
pub(super) fn read(view: &mut FileView, cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    let head = view.head();
    let number = |at: usize| head.get(at..).and_then(le_u32);
    let area = usize::try_from(AREA).ok().and_then(|at| head.get(at..));
    let (version, kind) = match (number(20), number(24), number(28), number(32)) {
        (Some(1), Some(version @ 3..=6), Some(kind), Some(1)) => (version, kind),
        // Any other file can start with these four letters.
        _ if area.is_some_and(|area| area.starts_with(b"hbin")) => {
            out.not_opened = Some(OTHER_VERSION);
            return Ok(());
        }
        _ => return Ok(()),
    };
    if kind != 0 {
        // A log with changes. That some are missing is said of the hive.
        return Ok(());
    }
    let clean = number(4) == number(8) && number(508) == Some(checksum(head));
    let (root, size) = (number(36).unwrap_or(0), number(40).unwrap_or(0));
    let rel = view.rel().to_string();
    let held = view.size().saturating_sub(AREA);
    let mut hive = Hive {
        damaged: u64::from(size) > held,
        size: u64::from(size).min(held),
        many_cells: version > 3,
        work: WORK,
        view,
    };
    let Some(root) = hive.key(root)? else {
        let detail = "it is damaged: its first key cannot be read";
        return Err(Error::invalid("Windows registry hive", detail));
    };
    let first = hive.below(&root)?;
    let (starts, current) = match hive.contents(&first)? {
        Contents::Of(starts, current) => (starts, current),
        Contents::Secret(why) => return Err(Error::invalid("Windows registry hive", why)),
    };
    let before = out.assets.len();
    let source = Source {
        rel: &rel,
        hive: true,
    };
    let mut forbidden = stores::Forbidden::default();
    // The settings first: there can be more certificates than one file may
    // add to the report.
    for certificates in [false, true] {
        let mut settings = Vec::new();
        let mut count = 0_usize;
        let mut keep = |section: Section| {
            count += 1;
            if certificates {
                // One at a time: they can be large.
                stores::certificate(&section, source, cx, &mut forbidden, out);
            } else {
                settings.push(section);
            }
            count < MOST_KEYS
        };
        let mut walk = Walk {
            hive: &mut hive,
            keep: &mut keep,
            current: current.as_deref(),
            places: PLACES
                .iter()
                .filter(|place| place.is_store() == certificates)
                .collect(),
            path: starts.to_vec(),
            own: Vec::new(),
        };
        walk.follow(&first)?;
        policy::judge(settings.iter(), source, out);
    }
    forbidden.report(source, out);
    out.partly_read |= hive.damaged;
    if !clean {
        out.partly_read = true;
        out.not_opened = Some(NOT_APPLIED);
        let new = out.assets.iter_mut().skip(before);
        // An algorithm or a certificate can stand in other files as well.
        for asset in new.filter(|a| matches!(a.kind, AssetKind::Protocol(_))) {
            asset.properties.insert(
                "registry.state".to_string(),
                "the hive was not closed cleanly; changes in its logs were not applied".to_string(),
            );
        }
    }
    Ok(())
}

/// The check value of the first block: its first 508 bytes, by groups of four.
/// Two results stand for others.
fn checksum(head: &[u8]) -> u32 {
    let groups = head.get(..508).unwrap_or_default().as_chunks::<4>().0;
    let groups = groups.iter().filter_map(|group| le_u32(group));
    match groups.fold(0, |sum, group| sum ^ group) {
        u32::MAX => u32::MAX - 1,
        0 => 1,
        sum => sum,
    }
}

/// What a hive has in it, by the names of its first keys.
enum Contents {
    /// The names on the way to its first key, and for the hive of the system
    /// the name of the set of settings that counts
    Of(&'static [&'static str], Option<String>),
    /// Secrets, and what is said of it
    Secret(&'static str),
}

/// A key of a hive.
struct Key {
    /// In lower case
    name: String,
    /// How many keys are below it, and where their list is
    keys: (u32, u32),
    /// How many values it has, and where their list is
    values: (u32, u32),
}

/// Names of values, in lower case.
type Names = &'static [&'static str];

struct Hive<'v> {
    view: &'v mut FileView,
    /// The size of the area with the cells, as far as the file has it
    size: u64,
    /// Data can stand in more than one cell
    many_cells: bool,
    work: u64,
    /// Something was not where it had to be, or was more than is read
    damaged: bool,
}

impl Hive<'_> {
    /// The first bytes of the cell at a place, at most `most` of them.
    fn cell(&mut self, at: u32, most: usize) -> Result<Option<Zeroizing<Vec<u8>>>> {
        const FIRST: usize = 1024;
        let start = u64::from(at);
        let room = self.size.saturating_sub(start);
        let cost = LEAST_WORK.max(most.min(FIRST) as u64);
        if !at.is_multiple_of(8) || room < 8 || self.work < cost {
            self.damaged = true;
            return Ok(None);
        }
        self.work -= cost;
        let mut cell = self
            .view
            .read_at(AREA + start, most.min(FIRST).saturating_add(4))?;
        // A cell that is in use has its size with a minus.
        let size = le_u32(&cell).map(u32::cast_signed).filter(|n| *n < 0);
        let size = size.map(|n| u64::from(n.unsigned_abs()));
        let Some(size) = size.filter(|size| (8..=room).contains(size)) else {
            self.damaged = true;
            return Ok(None);
        };
        let length = usize::try_from(size - 4).unwrap_or(usize::MAX).min(most);
        if length > FIRST {
            let cost = length as u64;
            if self.work < cost {
                self.damaged = true;
                return Ok(None);
            }
            self.work -= cost;
            cell = self.view.read_at(AREA + start + 4, length)?;
        } else {
            cell.drain(..4);
        }
        cell.truncate(length);
        Ok(Some(cell))
    }

    /// Whether no more of this hive is read.
    fn spent(&mut self) -> bool {
        let spent = self.work < LEAST_WORK;
        self.damaged |= spent;
        spent
    }

    fn broken<T>(&mut self, read: Option<T>) -> Option<T> {
        self.damaged |= read.is_none();
        read
    }

    fn key(&mut self, at: u32) -> Result<Option<Key>> {
        // The name of a key has 255 characters at most.
        let Some(cell) = self.cell(at, 76 + 510)? else {
            return Ok(None);
        };
        let key = || {
            let number = |at: usize| cell.get(at..).and_then(le_u32);
            let half = |at: usize| cell.get(at..).and_then(le_u16);
            if !cell.starts_with(b"nk") {
                return None;
            }
            let flags = half(2)?;
            let name = cell.get(76..76 + usize::from(half(72)?))?;
            // One kind of key has something else at the count of its values.
            let values = if flags & 0x40 == 0 { number(36)? } else { 0 };
            Some(Key {
                name: named(name, flags & 0x20 != 0),
                keys: (number(20)?, number(28)?),
                values: (values, number(40)?),
            })
        };
        let key = key();
        Ok(self.broken(key))
    }

    /// The keys below a key.
    fn below(&mut self, key: &Key) -> Result<Vec<Key>> {
        let (count, list) = key.keys;
        if count == 0 {
            return Ok(Vec::new());
        }
        let count = usize::try_from(count).unwrap_or(usize::MAX);
        let mut places = Vec::new();
        let mut lists = vec![list];
        // A list can lead to other lists, and these only to keys.
        let mut inner = false;
        while let Some(list) = lists.pop() {
            let Some(cell) = self.cell(list, 4 + 8 * usize::from(u16::MAX))? else {
                continue;
            };
            let entries = cell.get(2..).and_then(le_u16).unwrap_or(0);
            let step = match cell.get(..2) {
                Some(b"li" | b"ri") => 4,
                Some(b"lf" | b"lh") => 8,
                _ => {
                    self.damaged = true;
                    continue;
                }
            };
            let content = cell.get(4..).unwrap_or_default().chunks_exact(step);
            self.damaged |= content.len() < usize::from(entries);
            let entries = content.take(usize::from(entries)).filter_map(le_u32);
            if !cell.starts_with(b"ri") {
                places.extend(entries);
            } else if inner {
                self.damaged = true;
            } else {
                inner = true;
                lists = entries.collect();
                lists.reverse();
            }
            if places.len() > MOST_BELOW {
                break;
            }
        }
        self.damaged |= places.len() != count || count > MOST_BELOW;
        places.truncate(count.min(MOST_BELOW));
        let mut keys = Vec::new();
        for at in places {
            if self.spent() {
                break;
            }
            keys.extend(self.key(at)?);
        }
        Ok(keys)
    }

    /// The values of a key that have one of these names.
    fn values(&mut self, key: &Key, wanted: Names) -> Result<Values> {
        let mut values = Values::new();
        let (count, list) = key.values;
        let count = usize::try_from(count).unwrap_or(usize::MAX);
        if count == 0 {
            return Ok(values);
        }
        self.damaged |= count > MOST_BELOW;
        let count = count.min(MOST_BELOW);
        let Some(cell) = self.cell(list, 4 * count)? else {
            return Ok(values);
        };
        self.damaged |= cell.len() < 4 * count;
        for at in cell.as_chunks::<4>().0.iter().filter_map(|at| le_u32(at)) {
            if values.len() == wanted.len() || self.spent() {
                break;
            }
            if let Some((name, data)) = self.value(at, wanted)? {
                // The place in the file, which has at most 4 GiB.
                let at = u32::try_from(AREA + u64::from(at)).unwrap_or(u32::MAX);
                values.entry(name).or_insert((at, data));
            }
        }
        Ok(values)
    }

    /// A value, when it has one of these names.
    fn value(&mut self, at: u32, wanted: Names) -> Result<Option<(&'static str, Data)>> {
        // The longest name that counts has 24 letters.
        let Some(cell) = self.cell(at, 20 + 128)? else {
            return Ok(None);
        };
        let number = |at: usize| cell.get(at..).and_then(le_u32);
        let half = |at: usize| cell.get(at..).and_then(le_u16);
        let head = (half(2), number(4), number(8), number(12), half(16));
        let (Some(length), Some(size), Some(data), Some(kind), Some(flags)) = head else {
            self.damaged = true;
            return Ok(None);
        };
        if !cell.starts_with(b"vk") {
            self.damaged = true;
            return Ok(None);
        }
        // What is left where a value was taken away.
        if flags & 2 != 0 {
            return Ok(None);
        }
        // A longer name than what was read is none of these.
        let Some(name) = cell.get(20..20 + usize::from(length)) else {
            return Ok(None);
        };
        let name = named(name, flags & 1 != 0);
        let Some(name) = wanted.iter().copied().find(|v| *v == name) else {
            return Ok(None);
        };
        // Up to four bytes stand in the value itself.
        let bytes = if size >> 31 == 1 {
            let length = usize::try_from(size & 0x7FFF_FFFF).unwrap_or(usize::MAX);
            let own = cell.get(8..12).and_then(|own| own.get(..length));
            own.map(|own| Zeroizing::new(own.to_vec()))
        } else {
            self.data(data, usize::try_from(size).unwrap_or(usize::MAX))?
        };
        let data = match self.broken(bytes) {
            Some(bytes) => Data::read(kind, bytes),
            None => Data::Other,
        };
        Ok(Some((name, data)))
    }

    /// The data of a value, from its cell or from the cells of its parts.
    fn data(&mut self, at: u32, length: usize) -> Result<Option<Zeroizing<Vec<u8>>>> {
        if length == 0 {
            return Ok(Some(Zeroizing::new(Vec::new())));
        }
        if length > MOST_DATA {
            return Ok(None);
        }
        if !self.many_cells || length <= SEGMENT {
            let cell = self.cell(at, length)?;
            return Ok(cell.filter(|cell| cell.len() == length));
        }
        let Some(cell) = self.cell(at, 8)?.filter(|cell| cell.starts_with(b"db")) else {
            return Ok(None);
        };
        let parts = cell.get(2..).and_then(le_u16).map(usize::from);
        let (Some(parts), Some(list)) = (parts, cell.get(4..).and_then(le_u32)) else {
            return Ok(None);
        };
        if parts != length.div_ceil(SEGMENT) {
            return Ok(None);
        }
        let Some(list) = self.cell(list, 4 * parts)? else {
            return Ok(None);
        };
        let mut data = Zeroizing::new(Vec::with_capacity(length));
        for at in list.as_chunks::<4>().0.iter().filter_map(|at| le_u32(at)) {
            let Some(part) = self.cell(at, SEGMENT.min(length - data.len()))? else {
                return Ok(None);
            };
            data.extend_from_slice(&part);
        }
        Ok((data.len() == length).then_some(data))
    }

    /// What this hive is, by the names of its first keys.
    fn contents(&mut self, first: &[Key]) -> Result<Contents> {
        let has = |name: &str| first.iter().any(|key| key.name == name);
        if has("policy") && ["cache", "rxact", "sam"].into_iter().any(has) {
            return Ok(Contents::Secret(
                "it has the secrets of the system and of its accounts (SECURITY), so this tool \
                 does not read it",
            ));
        }
        // A program can have this name too, but not beside the usual keys.
        if has("sam") && !has("microsoft") && !has("software") {
            return Ok(Contents::Secret(
                "it has the password hashes of the accounts (SAM), so this tool does not read it",
            ));
        }
        // Only the hive of the system has sets of settings. They come first:
        // since Windows 10 it has a key `Software` as well, as every user has
        // (`HKLM\SYSTEM\Software\Microsoft`).
        let sets: Vec<&Key> = first
            .iter()
            .filter(|key| {
                let number = key.name.strip_prefix("controlset");
                number.is_some_and(|n| n.len() == 3 && n.bytes().all(|b| b.is_ascii_digit()))
            })
            .collect();
        if sets.is_empty() {
            // The classes of the computer are below the hive of its programs,
            // and no user has such a key.
            let user = has("software") && !has("classes");
            let start: &[&str] = if user {
                &["HKCU"]
            } else {
                &["HKLM", "SOFTWARE"]
            };
            return Ok(Contents::Of(start, None));
        }
        // The running system calls one of the sets `CurrentControlSet`, and
        // the hive says which. The others are older or for a repair.
        let mut current = None;
        if let Some(select) = first.iter().find(|key| key.name == "select") {
            current = match self.values(select, &["current"])?.get("current") {
                Some((_, Data::Number(n))) => Some(format!("controlset{n:03}")),
                _ => None,
            };
        }
        let current = current.filter(|name| sets.iter().any(|set| set.name == *name));
        let current = current.or_else(|| match sets.as_slice() {
            [only] => Some(only.name.clone()),
            _ => None,
        });
        if current.is_none() {
            // Which of several counts is not known: none is taken for it, and
            // no place starts like this.
            self.damaged = true;
            return Ok(Contents::Of(&[""], None));
        }
        Ok(Contents::Of(&["HKLM", "SYSTEM"], current))
    }
}

/// A name, in lower case. A short form has one byte for each character.
fn named(bytes: &[u8], short: bool) -> String {
    let name: String = if short {
        let letters = bytes.iter().map(|b| char::from(*b));
        letters.take(MOST_NAME).collect()
    } else {
        let units = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|unit| u16::from_le_bytes(*unit));
        char::decode_utf16(units)
            .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
            .take(MOST_NAME)
            .collect()
    };
    name.to_ascii_lowercase()
}

/// The way from the first key to the places.
struct Walk<'h, 'v> {
    hive: &'h mut Hive<'v>,
    /// What is done with a key that is one of the places. It says whether
    /// more are taken
    keep: &'h mut dyn FnMut(Section) -> bool,
    /// The key that is `CurrentControlSet`
    current: Option<&'h str>,
    places: Vec<&'static Place>,
    /// The names up to here, as the places have them
    path: Vec<&'static str>,
    /// Those that stand at a `*`
    own: Vec<String>,
}

impl Walk<'_, '_> {
    /// The names that the places have next, each once. An empty one stands
    /// for the end of a place.
    fn ahead(&self) -> Vec<&'static str> {
        let mut steps = Vec::new();
        for place in &self.places {
            let mut way = place.steps();
            if self.path.iter().all(|name| way.next() == Some(*name)) {
                let step = way.next().unwrap_or_default();
                if !steps.contains(&step) {
                    steps.push(step);
                }
            }
        }
        steps
    }

    /// Follow the keys that lead to one of the places. Every step makes the
    /// path longer, so this goes no deeper than the longest place, whatever
    /// the keys lead to. `false` when no more is taken.
    fn follow(&mut self, keys: &[Key]) -> Result<bool> {
        let steps = self.ahead();
        for key in keys {
            let name = match self.current {
                Some(current) if self.path.len() == 2 => {
                    if key.name != current {
                        continue;
                    }
                    "currentcontrolset"
                }
                _ => key.name.as_str(),
            };
            let steps = steps.iter().filter(|step| !step.is_empty());
            for step in steps.filter(|step| fits(step, name)) {
                self.path.push(step);
                if *step == "*" {
                    self.own.push(name.to_string());
                }
                let more = self.at(key)?;
                if *step == "*" {
                    self.own.pop();
                }
                self.path.pop();
                if !more {
                    self.hive.damaged = true;
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    /// Read a key when it is one of the places, and follow the keys below it
    /// when a place leads there.
    fn at(&mut self, key: &Key) -> Result<bool> {
        let steps = self.ahead();
        if steps.contains(&"") {
            let path = &self.path;
            let place = self.places.iter().copied();
            let mut place = place.filter(|place| place.steps().eq(path.iter().copied()));
            if let Some(place) = place.next() {
                let values = self.hive.values(key, place.values)?;
                let section = Section {
                    place,
                    names: self.own.clone(),
                    values,
                };
                if !section.values.is_empty() && !(self.keep)(section) {
                    return Ok(false);
                }
            }
        }
        if steps.iter().any(|step| !step.is_empty()) {
            let below = self.hive.below(key)?;
            return self.follow(&below);
        }
        Ok(true)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::error::Error;
    use crate::limits::Limits;
    use crate::parse::derw;
    use crate::readers::read_file;

    /// The data of a value, for a hive and for an export.
    #[derive(Clone)]
    enum Written {
        Number(u32),
        Text(&'static str),
        List(Vec<&'static str>),
        Bytes(Vec<u8>),
    }
    use Written::{Bytes, List, Number, Text};

    impl Written {
        /// The number of its type, and its bytes.
        fn bytes(&self) -> (u32, Vec<u8>) {
            let wide = |text: &str| text.encode_utf16().flat_map(u16::to_le_bytes).collect();
            match self {
                Number(n) => (4, n.to_le_bytes().to_vec()),
                Text(text) => (1, wide(&format!("{text}\0"))),
                List(list) => (7, wide(&format!("{}\0\0", list.join("\0")))),
                Bytes(bytes) => (3, bytes.clone()),
            }
        }

        /// As an export has it, in short lines.
        fn exported(&self) -> String {
            let (kind, bytes) = self.bytes();
            let start = match self {
                Number(n) => return format!("dword:{n:08x}"),
                Text(text) => return format!("\"{text}\""),
                List(_) => format!("hex({kind}):"),
                Bytes(_) => "hex:".to_string(),
            };
            let pairs: Vec<String> = bytes.iter().map(|b| format!("{b:02x}")).collect();
            let lines: Vec<String> = pairs.chunks(25).map(|line| line.join(",")).collect();
            start + &lines.join(",\\\r\n  ")
        }
    }

    /// A key, a value in it, and the data of the value.
    type Line = (&'static str, &'static str, Written);

    fn export(lines: &[Line]) -> Vec<u8> {
        let mut text = "\u{feff}Windows Registry Editor Version 5.00\r\n".to_string();
        for (key, value, data) in lines {
            text += &format!("\r\n[{key}]\r\n\"{value}\"={}\r\n", data.exported());
        }
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    /// A key as a hive has it.
    #[derive(Default)]
    struct Node {
        name: String,
        values: Vec<(String, u32, Vec<u8>)>,
        keys: Vec<Node>,
    }

    impl Node {
        /// The key at a path below this one. It is made where there is none.
        fn at(&mut self, path: &str) -> &mut Node {
            let mut node = self;
            for name in path.split('\\') {
                let place = node.keys.iter().position(|key| key.name == name);
                let place = place.unwrap_or_else(|| {
                    node.keys.push(Node {
                        name: name.to_string(),
                        ..Node::default()
                    });
                    node.keys.len() - 1
                });
                node = &mut node.keys[place];
            }
            node
        }
    }

    /// The form that a hive is written in.
    #[derive(Clone, Copy)]
    struct Form {
        /// 3 to 6
        version: u32,
        /// The kind of the lists of keys
        list: &'static [u8; 2],
        /// Names with two bytes for each character
        wide: bool,
    }

    const USUAL: Form = Form {
        version: 5,
        list: b"lh",
        wide: false,
    };

    /// The area of the cells while it is written.
    struct Writer {
        form: Form,
        area: Vec<u8>,
    }

    impl Writer {
        fn new(form: Form) -> Self {
            let mut area = b"hbin".to_vec();
            area.resize(32, 0);
            Self { form, area }
        }

        fn cell(&mut self, content: &[u8]) -> u32 {
            let at = self.area.len();
            let size = (content.len() + 4).next_multiple_of(8);
            let used = -i32::try_from(size).unwrap();
            self.area.extend(used.to_le_bytes());
            self.area.extend(content);
            self.area.resize(at + size, 0);
            u32::try_from(at).unwrap()
        }

        /// A cell with places in it.
        fn places(&mut self, start: &[u8], places: &[u32], between: &[u8]) -> u32 {
            let mut content = start.to_vec();
            for place in places {
                content.extend(place.to_le_bytes());
                content.extend(between);
            }
            self.cell(&content)
        }

        fn list(&mut self, keys: &[u32]) -> u32 {
            let start = |kind: &[u8; 2], count: usize| {
                let count = u16::try_from(count).unwrap().to_le_bytes();
                [&kind[..], &count].concat()
            };
            match self.form.list {
                b"ri" => {
                    let parts = keys.chunks(2);
                    let parts: Vec<u32> = parts
                        .map(|part| self.places(&start(b"lh", part.len()), part, b"hash"))
                        .collect();
                    self.places(&start(b"ri", parts.len()), &parts, b"")
                }
                b"li" => self.places(&start(b"li", keys.len()), keys, b""),
                kind => self.places(&start(kind, keys.len()), keys, b"hint"),
            }
        }

        fn name(&self, name: &str) -> Vec<u8> {
            if self.form.wide {
                name.encode_utf16().flat_map(u16::to_le_bytes).collect()
            } else {
                name.bytes().collect()
            }
        }

        fn data(&mut self, data: &[u8]) -> u32 {
            if data.len() <= SEGMENT || self.form.version == 3 {
                return self.cell(data);
            }
            let parts = data.chunks(SEGMENT);
            let parts: Vec<u32> = parts.map(|part| self.cell(part)).collect();
            let list = self.places(b"", &parts, b"");
            let count = u16::try_from(parts.len()).unwrap().to_le_bytes();
            self.cell(&[&b"db"[..], &count, &list.to_le_bytes(), &[0; 4]].concat())
        }

        fn value(&mut self, name: &str, kind: u32, data: &[u8]) -> u32 {
            let size = u32::try_from(data.len()).unwrap();
            let (size, place) = if data.len() <= 4 {
                let mut own = data.to_vec();
                own.resize(4, 0);
                (size | 1 << 31, own)
            } else {
                (size, self.data(data).to_le_bytes().to_vec())
            };
            let name = self.name(name);
            let length = u16::try_from(name.len()).unwrap().to_le_bytes();
            let flags = u16::from(!self.form.wide).to_le_bytes();
            let head = [&b"vk"[..], &length, &size.to_le_bytes(), &place];
            let rest = [&kind.to_le_bytes()[..], &flags, &[0; 2], &name];
            self.cell(&[head.concat(), rest.concat()].concat())
        }

        /// A key, from the counts and the places of what is in it.
        fn named_key(&mut self, name: &str, keys: (u32, u32), values: (u32, u32)) -> u32 {
            let mut key = vec![0; 76];
            let name = self.name(name);
            let flags = if self.form.wide { 0_u16 } else { 0x20 };
            let length = u16::try_from(name.len()).unwrap();
            key[..2].copy_from_slice(b"nk");
            key[2..4].copy_from_slice(&flags.to_le_bytes());
            for (at, number) in [(20, keys.0), (28, keys.1), (36, values.0), (40, values.1)] {
                key[at..at + 4].copy_from_slice(&number.to_le_bytes());
            }
            key[72..74].copy_from_slice(&length.to_le_bytes());
            key.extend(name);
            self.cell(&key)
        }

        fn key(&mut self, node: &Node) -> u32 {
            let count = |list: &[u32]| u32::try_from(list.len()).unwrap();
            let keys: Vec<u32> = node.keys.iter().map(|key| self.key(key)).collect();
            let values = node.values.iter();
            let values: Vec<u32> = values
                .map(|(name, kind, data)| self.value(name, *kind, data))
                .collect();
            let mut at = (u32::MAX, u32::MAX);
            if !keys.is_empty() {
                at.0 = self.list(&keys);
            }
            if !values.is_empty() {
                at.1 = self.places(b"", &values, b"");
            }
            self.named_key(&node.name, (count(&keys), at.0), (count(&values), at.1))
        }

        /// The whole file.
        fn file(mut self, root: u32) -> Vec<u8> {
            self.area.resize(self.area.len().next_multiple_of(4096), 0);
            let size = u32::try_from(self.area.len()).unwrap();
            self.area[8..12].copy_from_slice(&size.to_le_bytes());
            let mut file = b"regf".to_vec();
            file.resize(4096, 0);
            let numbers = [
                (4, 7),
                (8, 7),
                (20, 1),
                (24, self.form.version),
                (32, 1),
                (36, root),
                (40, size),
                (44, 1),
            ];
            for (at, number) in numbers {
                put(&mut file, at, number);
            }
            seal(&mut file);
            file.extend(self.area);
            file
        }
    }

    fn put(file: &mut [u8], at: usize, number: u32) {
        file[at..at + 4].copy_from_slice(&number.to_le_bytes());
    }

    /// Write the check value of the first block.
    fn seal(file: &mut [u8]) {
        let sum = checksum(file);
        put(file, 508, sum);
    }

    /// The hive of the keys that start with `root`.
    fn hive(root: &str, lines: &[Line], form: Form) -> Vec<u8> {
        let mut top = Node {
            name: "ROOT".to_string(),
            ..Node::default()
        };
        for (key, value, data) in lines {
            let Some(path) = key.strip_prefix(root) else {
                continue;
            };
            let (kind, data) = data.bytes();
            let values = &mut top.at(path).values;
            values.push((value.to_string(), kind, data));
        }
        let mut writer = Writer::new(form);
        let root = writer.key(&top);
        writer.file(root)
    }

    fn found(name: &str, file: Vec<u8>) -> (Found, Option<Error>) {
        let limits = Limits::default();
        let mut view = FileView::from_bytes(name, file, &limits);
        let cx = Ctx {
            limits: &limits,
            now_unix: 1_800_000_000,
        };
        read_file(&mut view, &cx)
    }

    /// The same with the reader of hives alone.
    fn only(file: Vec<u8>) -> Found {
        let limits = Limits::default();
        let mut view = FileView::from_bytes("a", file, &limits);
        let cx = Ctx {
            limits: &limits,
            now_unix: 1_800_000_000,
        };
        let mut found = Found::new();
        // A hive that cannot be read at all gives an error and nothing else.
        if read(&mut view, &cx, &mut found).is_err() {
            assert!(found.is_empty());
        }
        found
    }

    /// What is said of a file, without the places in it and without the
    /// encoding of a text.
    fn entries(found: &Found) -> Vec<String> {
        let assets = found.assets.iter();
        let mut entries: Vec<String> = assets
            .map(|a| {
                let places = a.occurrences.iter();
                let places: Vec<_> = places.map(|o| (&o.symbol, &o.context)).collect();
                let mut facts = a.properties.clone();
                facts.remove("file.encoding");
                format!("{} {:?} {facts:?} {places:?}", a.name, a.kind)
            })
            .collect();
        entries.sort();
        entries
    }

    /// A certificate with a key and a signature of filler bytes.
    fn certificate(name: &str) -> Vec<u8> {
        let oid = |dotted: &str| derw::oid(dotted).unwrap();
        let signature = derw::sequence(&[&oid("1.2.840.10045.4.3.3")]);
        let named = |name: &str| {
            let name = derw::element(0x0c, name.as_bytes());
            let attribute = derw::sequence(&[&oid("2.5.4.3"), &name]);
            derw::sequence(&[&derw::element(0x31, &attribute)])
        };
        let point = crate::parse::ecpoint::sample::point(crate::model::Curve::P256, 0x11);
        let key = derw::sequence(&[
            &derw::sequence(&[&oid("1.2.840.10045.2.1"), &oid("1.2.840.10045.3.1.7")]),
            &derw::bit_string(&point),
        ]);
        let validity = derw::sequence(&[
            &derw::element(0x17, b"250101000000Z"),
            &derw::element(0x17, b"491231235959Z"),
        ]);
        let version = derw::element(0xa0, &derw::element(0x02, &[2]));
        let serial = derw::element(0x02, &[0x01]);
        let content = derw::sequence(&[
            &version,
            &serial,
            &signature,
            &named("issuer.test"),
            &validity,
            &named(name),
            &key,
        ]);
        derw::sequence(&[&content, &signature, &derw::bit_string(&[0x42; 64])])
    }

    /// An entry of a store: the properties with these numbers in front of
    /// the certificate.
    fn blob(name: &str, properties: &[u32]) -> Written {
        let mut blob = Vec::new();
        let mut add = |number: u32, content: &[u8]| {
            let length = u32::try_from(content.len()).unwrap();
            for part in [number, 1, length] {
                blob.extend(part.to_le_bytes());
            }
            blob.extend(content);
        };
        for number in properties {
            add(*number, b"FILLER of the container of a key");
        }
        add(32, &certificate(name));
        Bytes(blob)
    }

    const SCHANNEL: [&str; 6] = [
        r"HKEY_LOCAL_MACHINE\SYSTEM\ControlSet001\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Server",
        r"HKEY_LOCAL_MACHINE\SYSTEM\ControlSet001\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.2\Client",
        r"HKEY_LOCAL_MACHINE\SYSTEM\ControlSet001\Control\SecurityProviders\SCHANNEL\Ciphers\RC4 128/128",
        r"HKEY_LOCAL_MACHINE\SYSTEM\ControlSet001\Control\SecurityProviders\SCHANNEL\Hashes\MD5",
        r"HKEY_LOCAL_MACHINE\SYSTEM\ControlSet001\Control\SecurityProviders\SCHANNEL\KeyExchangeAlgorithms\Diffie-Hellman",
        r"HKEY_LOCAL_MACHINE\SYSTEM\ControlSet001\Control\SecurityProviders\SCHANNEL\KeyExchangeAlgorithms\PKCS",
    ];
    const RDP: &str =
        r"HKEY_LOCAL_MACHINE\SYSTEM\ControlSet001\Control\Terminal Server\WinStations\RDP-Tcp";

    fn system() -> Vec<Line> {
        vec![
            (SCHANNEL[0], "Enabled", Number(u32::MAX)),
            (SCHANNEL[0], "DisabledByDefault", Number(0)),
            (SCHANNEL[1], "Enabled", Number(1)),
            (SCHANNEL[2], "Enabled", Number(u32::MAX)),
            (SCHANNEL[3], "Enabled", Number(1)),
            (SCHANNEL[4], "ClientMinKeyBitLength", Number(1024)),
            (SCHANNEL[5], "ClientMinKeyBitLength", Number(2048)),
            (
                r"HKEY_LOCAL_MACHINE\SYSTEM\ControlSet001\Control\Cryptography\Configuration\Local\SSL\00010002",
                "Functions",
                List(vec!["TLS_AES_256_GCM_SHA384", "TLS_RSA_WITH_RC4_128_MD5"]),
            ),
            (
                r"HKEY_LOCAL_MACHINE\SYSTEM\ControlSet001\Control\Lsa",
                "LmCompatibilityLevel",
                Number(3),
            ),
            (
                r"HKEY_LOCAL_MACHINE\SYSTEM\ControlSet001\Control\Lsa\FipsAlgorithmPolicy",
                "Enabled",
                Number(1),
            ),
            (
                r"HKEY_LOCAL_MACHINE\SYSTEM\ControlSet001\Services\LanmanServer\Parameters",
                "RequireSecuritySignature",
                Number(1),
            ),
            (
                r"HKEY_LOCAL_MACHINE\SYSTEM\ControlSet001\Services\LanmanWorkstation\Parameters",
                "RequireSecuritySignature",
                Number(0),
            ),
            (
                r"HKEY_LOCAL_MACHINE\SYSTEM\ControlSet001\Control\Terminal Server",
                "fDenyTSConnections",
                Number(0),
            ),
            (RDP, "SecurityLayer", Number(0)),
            (RDP, "MinEncryptionLevel", Number(3)),
        ]
    }

    fn software() -> Vec<Line> {
        vec![
            (
                r"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL\00010002",
                "Functions",
                Text("TLS_AES_256_GCM_SHA384,TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"),
            ),
            (
                r"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL\00010002",
                "EccCurves",
                List(vec!["NistP384", "curve25519"]),
            ),
            (
                r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\.NETFramework\v4.0.30319",
                "SchUseStrongCrypto",
                Number(1),
            ),
            (
                r"HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp",
                "DefaultSecureProtocols",
                Number(0xA00),
            ),
            (
                r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters",
                "SupportedEncryptionTypes",
                Number(0x1C),
            ),
            (
                r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\SystemCertificates\ROOT\Certificates\0011",
                "Blob",
                blob("root.test", &[3, 20]),
            ),
            (
                r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\SystemCertificates\Disallowed\Certificates\0022",
                "Blob",
                blob("blocked.test", &[]),
            ),
            (
                r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\SystemCertificates\FILLER\Certificates\0033",
                "Blob",
                blob("other.test", &[]),
            ),
        ]
    }

    fn user() -> Vec<Line> {
        vec![
            (
                r"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
                "SecureProtocols",
                Number(0xA80),
            ),
            (
                r"HKEY_CURRENT_USER\Software\Microsoft\SystemCertificates\My\Certificates\0044",
                "Blob",
                blob("user.test", &[2]),
            ),
        ]
    }

    const MACHINE: [&str; 2] = [
        r"HKEY_LOCAL_MACHINE\SYSTEM\",
        r"HKEY_LOCAL_MACHINE\SOFTWARE\",
    ];
    const USER: &str = r"HKEY_CURRENT_USER\";

    /// Which set of settings counts.
    fn select(set: u32) -> Line {
        let key = r"HKEY_LOCAL_MACHINE\SYSTEM\Select";
        (key, "Current", Number(set))
    }

    /// Few settings of each kind: these are read thousands of times.
    pub(crate) fn examples() -> Vec<(&'static str, Vec<u8>)> {
        let some = |lines: Vec<Line>, names: &[&str]| -> Vec<Line> {
            let mut taken = Vec::new();
            for line in lines {
                let first = !taken.iter().any(|other: &Line| other.1 == line.1);
                if first && names.contains(&line.1) {
                    taken.push(line);
                }
            }
            taken
        };
        let mut system = some(
            system(),
            &["Enabled", "MinEncryptionLevel", "SecurityLayer"],
        );
        system.push(select(1));
        let software = some(software(), &["SchUseStrongCrypto", "EccCurves", "Blob"]);
        let mut parts = USUAL;
        parts.list = b"ri";
        vec![
            ("SYSTEM", hive(MACHINE[0], &system, USUAL)),
            ("SOFTWARE", hive(MACHINE[1], &software, parts)),
            ("NTUSER.DAT", hive(USER, &user()[..1], USUAL)),
            ("software.reg", export(&software)),
        ]
    }

    #[test]
    fn a_hive_and_its_export_give_the_same_entries() {
        let mut system = system();
        system.push(select(1));
        let hives = [
            (MACHINE[0], system, 20),
            (MACHINE[1], software(), 13),
            (USER, user(), 3),
        ];
        for (root, lines, least) in hives {
            let (exported, error) = found("a.reg", export(&lines));
            assert!(error.is_none() && !exported.partly_read, "{root}");
            let expected = entries(&exported);
            assert!(expected.len() >= least, "{root}: {expected:#?}");
            for version in 3..=6 {
                for list in [b"li", b"lf", b"lh", b"ri"] {
                    for wide in [false, true] {
                        let form = Form {
                            version,
                            list,
                            wide,
                        };
                        let (read, error) = found("config/a", hive(root, &lines, form));
                        assert!(error.is_none(), "{error:?}");
                        assert!(!read.partly_read && read.not_opened.is_none());
                        assert_eq!(entries(&read), expected, "{root} {version} {list:?}");
                        // Each place is a byte of the file.
                        let places = read.assets.iter().flat_map(|a| &a.occurrences);
                        assert!(places
                            .into_iter()
                            .all(|o| o.line.is_none() && o.offset.is_some_and(|at| at > 4096)));
                    }
                }
            }
        }
    }

    const STORE: &str =
        r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\SystemCertificates\Disallowed\Certificates\";
    const POLICY: &str = r"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\SystemCertificates\Disallowed\Certificates\0001";
    const ENTRIES: [&str; 3] = [
        r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\SystemCertificates\Disallowed\Certificates\0001",
        r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\SystemCertificates\Disallowed\Certificates\0002",
        r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\SystemCertificates\DISALLOWED\Certificates\0003",
    ];

    /// The name of each entry, and where it stands. With a forbidden store
    /// comes nothing else: no algorithm, no key, no finding.
    fn told(found: &Found) -> Vec<(&str, Option<u32>)> {
        let assets = found.assets.iter();
        assets
            .map(|a| {
                assert_eq!(a.occurrences.len(), 1);
                (a.name.as_str(), a.occurrences[0].line)
            })
            .collect()
    }

    fn in_export(lines: &str) -> Found {
        let text = format!("Windows Registry Editor Version 5.00\n{lines}");
        let (read, error) = found("a.reg", text.into_bytes());
        assert!(error.is_none(), "{error:?}");
        read
    }

    /// An entry of a store in two lines of an export.
    fn two_lines(key: &str, blob: &Written) -> String {
        let blob = blob.exported().replace("\\\r\n  ", "");
        format!("[{key}]\n\"Blob\"={blob}\n")
    }

    #[test]
    fn forbidden_certificates_are_counted_and_not_listed() {
        let one = "Certificate store Disallowed of the computer: 1 certificate, forbidden";
        let two = "Certificate store Disallowed of the computer: 2 certificates, forbidden";
        let first = two_lines(ENTRIES[0], &blob("a.test", &[3]));
        let second = two_lines(ENTRIES[1], &blob("b.test", &[2]));
        // The same certificate again, with the store in capital letters.
        let again = two_lines(ENTRIES[2], &blob("b.test", &[]));
        let read = in_export(&first);
        assert_eq!(told(&read), [(one, Some(3))]);
        assert!(!read.partly_read);
        assert!(read.relations.is_empty());
        let entry = &read.assets[0];
        for (name, value) in [
            ("kind", "windows-store"),
            ("windows.store", "Disallowed of the computer"),
            ("windows.certificates", "1"),
            ("windows.standing", "forbidden"),
        ] {
            let told = entry.properties.get(name).map(String::as_str);
            assert_eq!(told, Some(value), "{name}");
        }
        let symbol = entry.occurrences[0].symbol.as_deref();
        assert_eq!(symbol, Some("certificate store Disallowed of the computer"));
        let mut inventory = crate::model::Inventory::new(100);
        inventory.absorb(read);
        inventory.finish();
        crate::assess::assess(&mut inventory);
        assert!(inventory.findings.is_empty(), "{:?}", inventory.findings);

        assert_eq!(told(&in_export(&again)), [(one, Some(3))]);
        // The first place in the file, whatever the names of the keys are.
        let read = in_export(&format!("{second}{first}{again}"));
        assert_eq!(told(&read), [(two, Some(3))]);

        // The stores of others are apart.
        let user = two_lines(
            r"HKEY_CURRENT_USER\Software\Microsoft\SystemCertificates\Disallowed\Certificates\0001",
            &blob("a.test", &[]),
        );
        let policy = two_lines(POLICY, &blob("a.test", &[]));
        let read = in_export(&format!("{first}{user}{policy}{second}"));
        assert_eq!(
            told(&read),
            [
                (
                    "Certificate store Disallowed of a user: 1 certificate, forbidden",
                    Some(5)
                ),
                (two, Some(3)),
                (
                    "Certificate store Disallowed of the computer, by a policy: 1 certificate, forbidden",
                    Some(7)
                ),
            ]
        );
    }

    #[test]
    fn a_certificate_in_another_store_is_listed_beside_a_forbidden_one() {
        let root =
            r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\SystemCertificates\ROOT\Certificates\0001";
        // Also the same certificate.
        for name in ["a.test", "b.test"] {
            let trusted = two_lines(root, &blob(name, &[2]));
            let alone = in_export(&trusted);
            assert!(alone.assets.iter().any(|a| a.name.contains(name)));
            let forbidden = two_lines(ENTRIES[0], &blob("a.test", &[]));
            let both = in_export(&format!("{trusted}{forbidden}"));
            assert_eq!(
                (
                    both.assets[0].name.as_str(),
                    both.assets[0].occurrences[0].line
                ),
                (
                    "Certificate store Disallowed of the computer: 1 certificate, forbidden",
                    Some(5)
                )
            );
            assert_eq!(
                format!("{:?}", &both.assets[1..]),
                format!("{:?}", alone.assets)
            );
        }
    }

    #[test]
    fn a_certificate_that_another_program_keeps_is_still_found_in_an_export() {
        let forbidden = two_lines(ENTRIES[0], &blob("a.test", &[]));
        let own = two_lines(r"HKEY_LOCAL_MACHINE\SOFTWARE\FILLER", &blob("b.test", &[]));
        // A key in a comment does not lead to the values that count below it.
        let comment = format!("; [{}]\n", ENTRIES[1]);
        let own = own.replace("\n\"", &format!("\n{comment}\""));
        for text in [format!("{forbidden}{own}"), format!("{own}{forbidden}")] {
            let read = in_export(&text);
            let named: Vec<_> = told(&read)
                .into_iter()
                .map(|(name, _)| name)
                .filter(|name| name.contains("test") || name.contains("Disallowed"))
                .collect();
            assert_eq!(
                named,
                [
                    "Certificate store Disallowed of the computer: 1 certificate, forbidden",
                    "CN=b.test"
                ]
            );
        }
    }

    #[test]
    fn a_forbidden_certificate_that_is_gone_or_damaged_is_not_counted() {
        let one = "Certificate store Disallowed of the computer: 1 certificate, forbidden";
        let first = two_lines(ENTRIES[0], &blob("a.test", &[3]));
        let second = two_lines(ENTRIES[1], &blob("b.test", &[]));
        let key = ENTRIES[1];
        // Taken out: said in nothing, since nothing is missing.
        for gone in [
            format!("[-{key}]\n"),
            format!("[{key}]\n\"Blob\"=-\n"),
            format!("[{key}]\n\"BLOB\"=-\n"),
        ] {
            let read = in_export(&format!("{second}{gone}{first}"));
            let line = 4 + u32::try_from(gone.lines().count()).unwrap();
            assert_eq!(told(&read), [(one, Some(line + 1))], "{gone}");
            assert!(!read.partly_read);
            assert!(in_export(&format!("{second}{gone}")).is_empty());
        }
        let store = STORE.trim_end_matches(r"\Certificates\");
        assert!(in_export(&format!("{first}{second}[-{store}]\n")).is_empty());
        let comment = format!("; {}", second.replace("\n\"", "\n; \""));
        let read = in_export(&format!("{comment}{first}"));
        assert_eq!(told(&read), [(one, Some(5))]);
        assert!(!read.partly_read);
        // A key without its value.
        let read = in_export(&format!("[{key}]\n{first}"));
        assert_eq!(told(&read), [(one, Some(4))]);
        assert!(!read.partly_read);

        // Damaged, or without a certificate that can be read.
        let no_certificate = Bytes(
            [32, 1, 4, 0]
                .iter()
                .flat_map(|n: &u32| n.to_le_bytes())
                .collect(),
        );
        for damaged in [
            two_lines(key, &Bytes(vec![0x5A; 40])),
            two_lines(key, &no_certificate),
            format!("[{key}]\n\"Blob\"=dword:00000001\n"),
            format!("[{key}]\n\"Blob\"=hex:\n"),
        ] {
            let read = in_export(&format!("{first}{damaged}"));
            assert_eq!(told(&read), [(one, Some(3))], "{damaged}");
            assert!(read.partly_read, "{damaged}");
            let read = in_export(&damaged);
            assert!(read.is_empty() && read.partly_read, "{damaged}");
        }
        // Cut off anywhere in the data of the last one.
        let start = second.find("hex:").unwrap() + 4;
        for end in (start..second.len() - 1).step_by(7) {
            let read = in_export(&format!("{first}{}", &second[..end]));
            assert_eq!(told(&read), [(one, Some(3))], "{end}");
            assert!(read.partly_read, "{end}");
        }
    }

    #[test]
    fn a_hive_counts_the_forbidden_certificates_as_its_export_does() {
        let lines: Vec<Line> = vec![
            (ENTRIES[0], "Blob", blob("a.test", &[3])),
            (ENTRIES[1], "Blob", blob("b.test", &[])),
            (POLICY, "Blob", blob("a.test", &[])),
        ];
        let file = hive(MACHINE[1], &lines, USUAL);
        // The cells of the values, by the name behind their first 20 bytes.
        let cells: Vec<u64> = (4096..file.len() - 28)
            .filter(|at| {
                file[at + 4..].starts_with(b"vk\x04\0") && file[at + 24..].starts_with(b"Blob")
            })
            .map(|at| at as u64)
            .collect();
        assert_eq!(cells.len(), 3);
        let read = found("SOFTWARE", file).0;
        assert!(!read.partly_read);
        assert_eq!(entries(&read), entries(&found("a.reg", export(&lines)).0));
        let names: Vec<_> = read.assets.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "Certificate store Disallowed of the computer: 2 certificates, forbidden",
                "Certificate store Disallowed of the computer, by a policy: 1 certificate, forbidden",
            ]
        );
        let mut places: Vec<_> = read
            .assets
            .iter()
            .map(|a| a.occurrences[0].offset.unwrap())
            .collect();
        assert_eq!(places[0], cells[0]);
        places.dedup();
        assert!(places.len() == 2 && places.iter().all(|at| cells.contains(at)));

        // One of them is damaged.
        let mut lines = lines;
        lines[1].2 = Bytes(vec![0x5A; 40]);
        let read = found("SOFTWARE", hive(MACHINE[1], &lines, USUAL)).0;
        assert!(read.partly_read);
        assert_eq!(
            read.assets[0].name,
            "Certificate store Disallowed of the computer: 1 certificate, forbidden"
        );
    }

    #[test]
    fn the_settings_of_the_set_that_counts_are_read() {
        let old = SCHANNEL[0];
        let new = r"HKEY_LOCAL_MACHINE\SYSTEM\ControlSet002\Control\SecurityProviders\SCHANNEL\Protocols\SSL 3.0\Server";
        let sets = [(old, "Enabled", Number(1)), (new, "Enabled", Number(1))];
        let versions = |lines: &[Line]| {
            let (read, error) = found("SYSTEM", hive(MACHINE[0], lines, USUAL));
            assert!(error.is_none());
            let versions: Vec<String> = read
                .assets
                .iter()
                .filter_map(|a| a.properties.get("schannel.protocol").cloned())
                .collect();
            (versions, read.partly_read)
        };
        for (set, version) in [(1, "TLS 1.0"), (2, "SSL 3.0")] {
            let lines = [&sets[..], &[select(set)]].concat();
            assert_eq!(versions(&lines), (vec![version.to_string()], false));
        }
        // Which one counts is not known: nothing is claimed.
        for more in [vec![], vec![select(3)], vec![select(0)]] {
            let lines = [&sets[..], &more].concat();
            assert_eq!(versions(&lines), (vec![], true));
        }
        // The only one there is.
        assert_eq!(versions(&sets[..1]), (vec!["TLS 1.0".to_string()], false));
    }

    /// The hive of the system in Windows 10 and later: beside its sets it has a
    /// key with the name that programs have for each user.
    #[test]
    fn a_key_for_programs_does_not_make_the_system_a_user() {
        let of = |root: &str, lines: &[Line]| {
            let (read, error) = found("a", hive(root, lines, USUAL));
            assert!(error.is_none() && !read.partly_read);
            read
        };
        let mut system = system();
        system.push(select(1));
        let expected = entries(&of(MACHINE[0], &system));
        assert!(expected.len() >= 20, "{expected:#?}");
        for (more, value) in [
            (
                r"HKEY_LOCAL_MACHINE\SYSTEM\Software\Microsoft\BuildLayers\DesktopEditions",
                "BuildNumber",
            ),
            (
                r"HKEY_LOCAL_MACHINE\SYSTEM\Software\Microsoft\CTF",
                "FILLER",
            ),
            // Even where a setting of a user has the same name.
            (
                r"HKEY_LOCAL_MACHINE\SYSTEM\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
                "SecureProtocols",
            ),
        ] {
            for at in [0, system.len()] {
                let mut lines = system.clone();
                lines.insert(at, (more, value, Number(0xA80)));
                assert_eq!(entries(&of(MACHINE[0], &lines)), expected, "{more}");
            }
        }
        // Two sets, of which the second one counts.
        let second = r"HKEY_LOCAL_MACHINE\SYSTEM\ControlSet002\Control\SecurityProviders\SCHANNEL\Protocols\SSL 3.0\Server";
        let lines = [
            (SCHANNEL[0], "Enabled", Number(1)),
            (second, "Enabled", Number(1)),
            (
                r"HKEY_LOCAL_MACHINE\SYSTEM\Software\Microsoft\BuildLayers",
                "BuildNumber",
                Number(1),
            ),
            select(2),
        ];
        let read = of(MACHINE[0], &lines);
        assert_eq!(read.assets.len(), 1);
        let version = read.assets[0].properties.get("schannel.protocol");
        assert_eq!(version.map(String::as_str), Some("SSL 3.0"));

        // The other way round: a user stays one, also with a key `System`, and
        // so do the programs of the computer. A user has the versions of TLS,
        // and a certificate with its key and algorithms.
        let expected = entries(&of(USER, &user()));
        assert_eq!(expected.len(), 5, "{expected:#?}");
        let mut lines = user();
        lines.push((
            r"HKEY_CURRENT_USER\System\CurrentControlSet\Control\Lsa",
            "LmCompatibilityLevel",
            Number(0),
        ));
        assert_eq!(entries(&of(USER, &lines)), expected);
        let expected = entries(&of(MACHINE[1], &software()));
        let mut lines = software();
        for more in [
            r"HKEY_LOCAL_MACHINE\SOFTWARE\Classes\FILLER",
            r"HKEY_LOCAL_MACHINE\SOFTWARE\Software\FILLER",
        ] {
            lines.push((more, "FILLER", Number(1)));
        }
        assert_eq!(entries(&of(MACHINE[1], &lines)), expected);
    }

    #[test]
    fn a_hive_with_secrets_is_named_and_not_read() {
        let sam = [(
            r"SAM\Domains\Account\Users\000001F4",
            "V",
            Bytes(b"FILLER of a password hash".to_vec()),
        )];
        let security = [
            (
                r"Policy\Secrets\FILLER\CurrVal",
                "",
                Bytes(b"FILLER of a secret".to_vec()),
            ),
            ("Cache", "NL$1", Bytes(b"FILLER of a logon".to_vec())),
            // Even where a setting that is read elsewhere stands.
            (
                r"Microsoft\.NETFramework\v4.0.30319",
                "SchUseStrongCrypto",
                Number(0),
            ),
        ];
        for (name, lines, word) in [("SAM", &sam[..], "(SAM)"), ("b", &security, "(SECURITY)")] {
            let (read, error) = found(name, hive("", lines, USUAL));
            let reason = error.unwrap().reason();
            assert!(
                reason.contains(word) && reason.contains("does not read it"),
                "{reason}"
            );
            assert!(read.is_empty());
            assert!(!format!("{read:?} {reason}").contains("FILLER"));
        }
    }

    #[test]
    fn a_program_with_the_name_of_the_accounts_is_no_secret() {
        let mut lines = software();
        let more = r"HKEY_LOCAL_MACHINE\SOFTWARE\SAM\Settings";
        lines.push((more, "Enabled", Number(1)));
        let (read, error) = found("SOFTWARE", hive(MACHINE[1], &lines, USUAL));
        assert!(error.is_none() && !read.is_empty());
    }

    #[test]
    fn a_large_hive_is_read_at_the_places_that_count() {
        let mut lines = software();
        let other = r"HKEY_LOCAL_MACHINE\SOFTWARE\Classes\FILLER";
        lines.insert(0, (other, "Blob", Bytes(vec![0x11; 900_000])));
        let form = Form {
            version: 3,
            ..USUAL
        };
        let file = hive(MACHINE[1], &lines, form);
        let limits = Limits::default();
        let cx = Ctx {
            limits: &limits,
            now_unix: 1_800_000_000,
        };
        // As in the image of a disk, where only its start is held.
        let whole = FileView::from_bytes("SOFTWARE", file.clone(), &limits);
        let content = whole.shared().unwrap();
        let mut view = FileView::over("disk.img!/SOFTWARE", content, &limits).unwrap();
        let mut inside = Found::new();
        read(&mut view, &cx, &mut inside).unwrap();
        assert!(!inside.partly_read);
        assert_eq!(entries(&inside), entries(&only(file)));
        assert!(entries(&inside).len() >= 13);
        assert!(view.bytes_read() < 200_000, "{}", view.bytes_read());
    }

    #[test]
    fn a_hive_that_was_not_closed_cleanly_says_so() {
        let clean = hive(MACHINE[1], &software(), USUAL);
        let expected = found("SOFTWARE", clean.clone()).0;
        let mut newer = clean.clone();
        put(&mut newer, 4, 8);
        seal(&mut newer);
        let mut cut_off = clean.clone();
        put(&mut cut_off, 508, 0x1234);
        for file in [newer, cut_off] {
            let (read, error) = found("SOFTWARE", file);
            assert!(error.is_none() && read.partly_read);
            assert_eq!(read.not_opened, Some(NOT_APPLIED));
            assert_eq!(read.assets.len(), expected.assets.len());
            for asset in &read.assets {
                let setting = matches!(asset.kind, AssetKind::Protocol(_));
                assert_eq!(asset.properties.contains_key("registry.state"), setting);
            }
        }
        // Its logs start with the same letters. What they hold is said of
        // the hive.
        for kind in [1, 2, 6] {
            let mut log = clean.clone();
            put(&mut log, 28, kind);
            let (read, error) = found("SOFTWARE.LOG1", log);
            assert!(error.is_none() && read.is_empty() && !read.partly_read);
            assert_eq!(read.not_opened, None);
        }
    }

    #[test]
    fn what_cannot_be_read_as_a_hive_is_named() {
        let whole = hive(MACHINE[1], &software(), USUAL);
        for (at, number) in [(20, 2), (24, 2), (24, 7), (32, 0)] {
            let mut file = whole.clone();
            put(&mut file, at, number);
            let (read, error) = found("a", file);
            assert!(error.is_none() && read.is_empty());
            assert_eq!(read.not_opened, Some(OTHER_VERSION), "{at} {number}");
        }
        // No hive at all.
        let (read, error) = found("a", b"regf\0\x01 and other bytes".repeat(400));
        assert!(error.is_none() && read.is_empty() && read.not_opened.is_none());
        // Nothing but its first block, and a first key that is none.
        let mut lost = whole.clone();
        put(&mut lost, 36, 32);
        seal(&mut lost);
        for file in [whole[..4096].to_vec(), whole[..600].to_vec(), lost] {
            let (read, error) = found("a", file);
            assert!(read.is_empty());
            assert!(error.unwrap().reason().contains("damaged"));
        }
        for length in (4096..whole.len()).step_by(512) {
            let (read, error) = found("a", whole[..length].to_vec());
            assert!(read.partly_read || error.is_some(), "{length}");
        }
        // One key of many is lost: the others are read.
        let mut file = whole.clone();
        let name = b"Disallowed";
        let at = file.windows(name.len()).position(|part| part == name);
        file[at.unwrap() - 76] = 0;
        let (read, error) = found("a", file);
        assert!(error.is_none() && read.partly_read && read.not_opened.is_none());
        assert!(!read.is_empty());
        assert!(read.assets.len() < found("a", whole).0.assets.len());
    }

    #[test]
    fn a_value_in_several_cells_is_read() {
        let suites = vec!["TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"; 500];
        let key = r"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL\00010002";
        let lines = [(key, "Functions", List(suites))];
        assert!(lines[0].2.bytes().1.len() > 2 * SEGMENT);
        for version in [3, 5] {
            let form = Form { version, ..USUAL };
            let (read, error) = found("a", hive(MACHINE[1], &lines, form));
            assert!(error.is_none() && !read.partly_read);
            let suites = read.assets.iter().find_map(|a| match &a.kind {
                AssetKind::Protocol(p) => Some(p.cipher_suites.len()),
                _ => None,
            });
            assert_eq!(suites, Some(500));
        }
    }

    #[test]
    fn a_hive_that_leads_in_circles_ends() {
        // One list has the names of a way to the certificates, and is the
        // list of each of these keys.
        let mut writer = Writer::new(USUAL);
        let names = ["Microsoft", "SystemCertificates", "Certificates", "Root"];
        let most = usize::from(u16::MAX);
        let list = u32::try_from(writer.area.len()).unwrap();
        let place = |i: usize| {
            // The keys stand behind the list, 128 bytes for each.
            let first = list as usize + (4 + 4 + 8 * most).next_multiple_of(8);
            u32::try_from(first + 128 * (i % names.len())).unwrap()
        };
        let places: Vec<u32> = (0..most).map(place).collect();
        assert_eq!(writer.list(&places), list);
        for (i, name) in names.into_iter().enumerate() {
            let below = (u32::from(u16::MAX), list);
            writer.area.resize(place(i) as usize, 0);
            assert_eq!(writer.named_key(name, below, below), place(i));
        }
        let root = place(0);
        let (read, error) = found("a", writer.file(root));
        assert!(error.is_none() && read.is_empty() && read.partly_read);
    }

    #[test]
    fn counts_and_places_that_are_too_large_are_refused() {
        // Without algorithms and certificates: what is made of these is not
        // the matter here.
        let mut lines = software();
        lines.retain(|line| {
            !["Functions", "EccCurves", "SupportedEncryptionTypes"].contains(&line.1)
        });
        for (_, name, data) in &mut lines {
            if *name == "Blob" {
                *data = Bytes(vec![0x5A; 40]);
            }
        }
        let whole = hive(MACHINE[1], &lines, USUAL);
        let end = whole.iter().rposition(|byte| *byte != 0).unwrap();
        // Every number of the area becomes a very large one in turn.
        for at in (4096..end).step_by(4) {
            for number in [u32::MAX, 1 << 31, 0xFFFF, 8] {
                let mut file = whole.clone();
                put(&mut file, at, number);
                assert!(only(file).assets.len() < 60, "{at} {number}");
            }
        }
    }
}
