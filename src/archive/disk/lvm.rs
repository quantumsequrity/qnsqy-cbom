//! LVM2, which divides disks into volumes on many systems of Linux: Red Hat,
//! CentOS and Fedora put every file system but the one they start from into
//! such volumes.
//!
//! What lies where is described by a text on the disk. Volumes that lie on
//! this disk alone, one extent behind the other, are read. A volume that needs
//! another disk, or one of another build (a mirror, a thin volume and the
//! like), is named and not read.
//!
//! Source: the format description of the libyal project (libvslvm).

use super::{read_part, Disk, Out, Pieces, Whose};
use crate::parse::{le_u32, le_u64};
use std::rc::Rc;

/// The size of a sector in the numbers of LVM.
const SECTOR: u64 = 512;
/// The largest description that is read. By default there is room for one
/// megabyte.
const MAX_TEXT: u64 = 4 << 20;
/// How much more it costs to take a description apart than to read it.
const TEXT_WORK: u64 = 16;
/// How deep the sections of a description may lie in each other.
const MAX_DEPTH: u32 = 8;
/// The size of the header in front of the descriptions.
const AREA_HEADER: u64 = 512;

/// The place of the label: in one of the first four sectors.
fn label(head: &[u8]) -> Option<usize> {
    (0..4).map(|sector| sector * 512).find(|at| {
        let label = head.get(*at..).unwrap_or_default();
        label.starts_with(b"LABELONE") && label.get(24..32) == Some(b"LVM2 001")
    })
}

/// Whether a volume is one of the disks of LVM.
pub(super) fn is(head: &[u8]) -> bool {
    label(head).is_some()
}

/// A value in the description.
enum Value {
    Section(Vec<(String, Value)>),
    Text(String),
    Number(u64),
    List(Vec<Value>),
}

impl Value {
    fn get(&self, name: &str) -> Option<&Self> {
        match self {
            Self::Section(entries) => entries.iter().find(|(n, _)| n == name).map(|(_, v)| v),
            _ => None,
        }
    }

    fn number(&self, name: &str) -> Option<u64> {
        match self.get(name) {
            Some(Self::Number(n)) => Some(*n),
            _ => None,
        }
    }

    fn text(&self, name: &str) -> Option<&str> {
        match self.get(name) {
            Some(Self::Text(text)) => Some(text),
            _ => None,
        }
    }

    /// The sections in a section, with their names.
    fn sections(&self) -> impl Iterator<Item = (&str, &Self)> {
        let entries = match self {
            Self::Section(entries) => entries.as_slice(),
            _ => &[],
        };
        let sections = entries
            .iter()
            .filter(|(_, v)| matches!(v, Self::Section(_)));
        sections.map(|(name, value)| (name.as_str(), value))
    }
}

/// Reads a description from the front to the back.
struct Text<'t> {
    rest: &'t [u8],
}

impl Text<'_> {
    /// Pass over spaces, line ends and comments, and look at what follows.
    fn next(&mut self) -> Option<u8> {
        loop {
            match *self.rest.first()? {
                b'#' => {
                    let line = self.rest.iter().position(|b| *b == b'\n');
                    self.rest = self.rest.get(line?..)?;
                }
                b if b.is_ascii_whitespace() => self.rest = self.rest.get(1..)?,
                b => return Some(b),
            }
        }
    }

    /// Take as many bytes as belong to a word.
    fn word(&mut self) -> Option<String> {
        let ends = |b: &u8| b.is_ascii_whitespace() || b"={}[],\"#".contains(b);
        let length = self.rest.iter().position(ends).unwrap_or(self.rest.len());
        let (word, rest) = self.rest.split_at_checked(length)?;
        self.rest = rest;
        (!word.is_empty()).then(|| String::from_utf8_lossy(word).into_owned())
    }

    fn skip(&mut self) {
        self.rest = self.rest.get(1..).unwrap_or_default();
    }

    /// What stands behind an equals sign.
    fn value(&mut self) -> Option<Value> {
        match self.next()? {
            b'"' => {
                self.skip();
                let end = self.rest.iter().position(|b| *b == b'"')?;
                let text = String::from_utf8_lossy(self.rest.get(..end)?).into_owned();
                self.rest = self.rest.get(end + 1..)?;
                Some(Value::Text(text))
            }
            b'[' => {
                self.skip();
                let mut list = Vec::new();
                loop {
                    match self.next()? {
                        b']' => break,
                        b',' => self.skip(),
                        // A list holds no other list.
                        b'[' => return None,
                        _ => list.push(self.value()?),
                    }
                }
                self.skip();
                Some(Value::List(list))
            }
            _ => {
                let word = self.word()?;
                Some(word.parse().map_or(Value::Text(word), Value::Number))
            }
        }
    }

    /// The entries of a section up to its end.
    fn section(&mut self, depth: u32) -> Option<Value> {
        let mut entries = Vec::new();
        while let Some(next) = self.next() {
            if next == b'}' {
                self.skip();
                return Some(Value::Section(entries));
            }
            let name = self.word()?;
            let value = match self.next()? {
                b'=' => {
                    self.skip();
                    self.value()?
                }
                b'{' if depth < MAX_DEPTH => {
                    self.skip();
                    self.section(depth + 1)?
                }
                _ => return None,
            };
            entries.push((name, value));
        }
        // Only the outermost one ends with the text.
        (depth == 0).then_some(Value::Section(entries))
    }
}

/// The description in one of the areas for it. New ones are written behind
/// the old ones, and at the end of the area it goes on behind its header.
fn description(disk: &Disk, area: u64, out: &mut Out<'_>) -> Option<Value> {
    let header = out.table(&**disk, area, 512)?;
    if header.get(4..20)? != b" LVM2 x[5A%r0N*>" {
        return None;
    }
    let size = le_u64(header.get(32..)?)?;
    let place = header.get(40..)?;
    let (at, length) = (le_u64(place)?, le_u64(place.get(8..)?)?);
    // The last bit says that this copy does not count.
    if at == 0 || length == 0 || length > MAX_TEXT || le_u32(place.get(20..)?)? & 1 != 0 {
        return None;
    }
    if !out.step(length * TEXT_WORK) {
        return None;
    }
    let first = size.checked_sub(at)?.min(length);
    let mut text = out.table(&**disk, area.checked_add(at)?, usize::try_from(first).ok()?)?;
    if first < length {
        let rest = usize::try_from(length - first).ok()?;
        let more = out.table(&**disk, area.checked_add(AREA_HEADER)?, rest)?;
        text.extend_from_slice(&more);
    }
    let end = text.iter().position(|b| *b == 0).unwrap_or(text.len());
    let rest = text.get(..end)?;
    Text { rest }.section(0)
}

/// This disk: its name in the description, and where its extents begin.
struct Own<'v> {
    name: &'v str,
    start: u64,
    /// The size of an extent
    extent: u64,
}

/// A volume that is not read, with the reason.
const OTHER_DISK: &str = "LVM volume that needs another disk";
const OTHER_BUILD: &str = "LVM volume that is not linear";

/// The pieces of a volume on this disk.
fn pieces(disk: &Disk, volume: &Value, own: &Own<'_>) -> Result<Pieces, &'static str> {
    let mut parts = Vec::new();
    for (_, segment) in volume.sections() {
        let numbers = segment
            .number("start_extent")
            .zip(segment.number("extent_count"));
        let (Some((first, count)), Some(kind)) = (numbers, segment.text("type")) else {
            return Err(OTHER_BUILD);
        };
        let linear = matches!(kind, "striped" | "linear") && {
            // A stripe over one disk is no stripe.
            segment.number("stripe_count").unwrap_or(1) == 1
        };
        let Some(Value::List(stripes)) = segment.get("stripes").filter(|_| linear) else {
            return Err(OTHER_BUILD);
        };
        let [Value::Text(on), Value::Number(at)] = stripes.as_slice() else {
            return Err(OTHER_BUILD);
        };
        if on != own.name {
            return Err(OTHER_DISK);
        }
        parts.push((first, count, *at));
    }
    parts.sort_unstable();
    let mut pieces = Pieces::new(disk, 0);
    for (first, count, at) in parts {
        let place = at.checked_mul(own.extent);
        let place = place.and_then(|at| at.checked_add(own.start));
        let from = first.checked_mul(own.extent);
        let length = count.checked_mul(own.extent);
        let (Some(from), Some(length), Some(place)) = (from, length, place) else {
            return Err(OTHER_BUILD);
        };
        // One segment begins where the one before it ends.
        if from != pieces.size || !pieces.add(from, length, place) {
            return Err(OTHER_BUILD);
        }
        pieces.size = from.saturating_add(length);
    }
    pieces.filled = pieces.size;
    Ok(pieces)
}

/// Read the volumes on a disk.
pub(super) fn read(disk: &Disk, head: &[u8], out: &mut Out<'_>) {
    if volumes(disk, head, out).is_none() {
        out.closed("LVM volume");
    }
}

fn volumes(disk: &Disk, head: &[u8], out: &mut Out<'_>) -> Option<()> {
    let label = head.get(label(head)?..)?;
    let own = label.get(usize::try_from(le_u32(label.get(20..)?)?).ok()?..)?;
    let id = own.get(..32)?;
    // Two lists of places, each with an empty one at its end: the extents, and
    // the areas for descriptions.
    let mut lists = own.get(40..)?.as_chunks::<16>().0.iter();
    let is_end = |place: &&[u8; 16]| place.iter().all(|b| *b == 0);
    lists.by_ref().find(is_end)?;
    let areas: Vec<u64> = lists
        .take_while(|place| !is_end(place))
        .filter_map(|place| le_u64(place))
        .collect();
    let all = areas
        .iter()
        .find_map(|area| description(disk, *area, out))?;
    let (_, group) = all
        .sections()
        .find(|(_, section)| section.get("physical_volumes").is_some())?;
    let extent = group.number("extent_size")?.checked_mul(SECTOR)?;
    let is_own = |disk: &Value| {
        let stated = disk.text("id").unwrap_or_default().bytes();
        stated.filter(|b| *b != b'-').eq(id.iter().copied())
    };
    let disks = group.get("physical_volumes")?;
    let (name, own) = disks.sections().find(|(_, disk)| is_own(disk))?;
    let own = Own {
        name,
        start: own.number("pe_start")?.checked_mul(SECTOR)?,
        extent,
    };
    let place = out.place.clone();
    // A new disk of LVM can be without volumes.
    let volumes = group.get("logical_volumes");
    for (name, volume) in volumes.iter().flat_map(|all| all.sections()) {
        match pieces(disk, volume, &own) {
            Ok(content) => {
                let name = format!("volume {}", super::shown(name.as_bytes()));
                let content: Disk = Rc::new(content);
                read_part(&name, &content, Whose::Lvm, out);
                out.place.clone_from(&place);
            }
            Err(kind) => out.closed(kind),
        }
        if out.work == 0 {
            break;
        }
    }
    Some(())
}
