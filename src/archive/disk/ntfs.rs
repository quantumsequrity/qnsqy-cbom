//! NTFS, the file system of Windows since NT.
//!
//! Every file has a record in the master file table. The records are read one
//! after the other, and the path of a file is built from the folder that each
//! of its names states. The indexes of the folders are not needed for that,
//! so a loop in them cannot hold the reading up.
//!
//! Not read, and said with the path of the file: content that NTFS has
//! compressed or encrypted, and content that is kept elsewhere because the
//! file is deduplicated, packed or moved to another store.
//!
//! Sources: the format description of the libyal project (libfsntfs), and
//! `FILE_RECORD_SEGMENT_HEADER`, `ATTRIBUTE_RECORD_HEADER`,
//! `ATTRIBUTE_LIST_ENTRY` and `FILE_NAME` in the documentation of Microsoft.

use super::{
    exactly, is_no_name, join, start_of, wide, Disk, Out, Pieces, Small, MAX_PATH, NUMBER,
};
use crate::limits::hit;
use crate::parse::{le_u16, le_u32, le_u64};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::rc::Rc;
use zeroize::Zeroizing;

/// The record of the folder at the top.
const ROOT: u64 = 5;
/// The records before this number are the files of the file system itself, and
/// so is what lies in the folder `$Extend`, which is one of them.
const OWN: u64 = 16;
/// The first record of a file of the user. Those in front of it are kept for
/// the table itself, in use or not.
const FIRST: u64 = 24;
/// The record of the volume, with the mark for one that was not closed, and
/// the one of its journal.
const VOLUME: u64 = 3;
const JOURNAL: u64 = 2;

/// The types of the attributes that are read.
const STANDARD_INFORMATION: u32 = 0x10;
const ATTRIBUTE_LIST: u32 = 0x20;
const FILE_NAME: u32 = 0x30;
const VOLUME_INFORMATION: u32 = 0x70;
const DATA: u32 = 0x80;
const BITMAP: u32 = 0xB0;
const REPARSE_POINT: u32 = 0xC0;

/// The marks of a stream.
const COMPRESSED: u16 = 0x00FF;
const ENCRYPTED: u16 = 0x4000;
const SPARSE: u16 = 0x8000;

/// The least size of a volume. A smaller file that starts like one is a saved
/// boot sector.
const LEAST: u64 = 1 << 20;
/// How much of the table is read at once.
const CHUNK: usize = 256 * 1024;
/// The most bytes of one attribute list; Windows keeps none that is larger.
const MAX_LIST: u64 = 256 * 1024;
/// The most folders, and the most further records, that are remembered.
const MAX_KNOWN: usize = 4_000_000;
/// The most further records of one file, as a number and in bytes. The
/// largest list has room for as many, each with an entry of 32 bytes.
const MAX_RECORDS: usize = 8192;
const MAX_RECORD_BYTES: usize = 32 << 20;
/// What is held for a folder beside its name, and for an attribute.
const EACH_FOLDER: usize = 128;
const EACH_ATTRIBUTE: usize = 2 * std::mem::size_of::<Attribute<'static>>();
/// How much is read at once of the list of the records that are in use.
const PAGE: u64 = 4096;

/// What the first sector says of the volume.
struct Boot {
    /// Bytes in a cluster
    cluster: u64,
    /// Bytes in a record
    record: usize,
    /// Where the master file table begins, in bytes
    table: u64,
}

impl Boot {
    fn read(head: &[u8]) -> Option<Self> {
        if head.get(3..11) != Some(b"NTFS    ") {
            return None;
        }
        let sector = u64::from(le_u16(head.get(11..)?)?);
        let sectors = match *head.get(13)? {
            n @ 1..=128 => u64::from(n),
            n @ 244..=255 => 1u64 << (256 - u32::from(n)),
            _ => return None,
        };
        let cluster = sector * sectors;
        let known = |size: u64, least: u64, most: u64| {
            size.is_power_of_two() && (least..=most).contains(&size)
        };
        if !known(sector, 256, 4096) || !known(cluster, 256, 2 << 20) {
            return None;
        }
        let record = match *head.get(64)? {
            n @ 1..=127 => u64::from(n) * cluster,
            n @ 225..=255 => 1u64 << (256 - u32::from(n)),
            _ => return None,
        };
        if !known(record, 512, 65_536) {
            return None;
        }
        Some(Self {
            cluster,
            record: usize::try_from(record).ok()?,
            table: le_u64(head.get(48..)?)?.checked_mul(cluster)?,
        })
    }
}

/// Whether a volume starts as one of NTFS does.
pub(super) fn is(head: &[u8], size: u64) -> bool {
    size >= LEAST && Boot::read(head).is_some()
}

/// A record with the bytes put back that a guard stands for in each sector.
struct Record {
    number: u64,
    sequence: u16,
    in_use: bool,
    folder: bool,
    /// The record this one adds to, when it is not a file by itself
    base: Option<(u64, u16)>,
    bytes: Zeroizing<Vec<u8>>,
}

/// What is found where a record should be.
enum Found {
    Record(Record),
    /// Nothing was ever there
    Empty,
    Damaged,
}

/// Put the last two bytes of every sector back. The disk has a number there
/// that is the same in each sector of a record that was written whole.
/// `false` when one differs.
fn restore(bytes: &mut [u8]) -> Option<()> {
    let at = usize::from(le_u16(bytes.get(4..)?)?);
    let count = usize::from(le_u16(bytes.get(6..)?)?);
    let sectors = bytes.len() / 512;
    if count <= sectors {
        return None;
    }
    let saved = bytes.get(at..at.checked_add(2 * (sectors + 1))?)?.to_vec();
    let mut saved = saved.as_chunks::<2>().0.iter();
    let guard = saved.next()?;
    for (sector, value) in bytes.as_chunks_mut::<512>().0.iter_mut().zip(saved) {
        let end = sector.get_mut(510..)?;
        if end != guard {
            return None;
        }
        end.copy_from_slice(value);
    }
    Some(())
}

/// A reference to a record: its number and how often it was used.
fn reference(bytes: &[u8]) -> Option<(u64, u16)> {
    let value = le_u64(bytes)?;
    Some((value & 0xFFFF_FFFF_FFFF, le_u16(bytes.get(6..)?)?))
}

fn record(number: u64, bytes: &[u8]) -> Found {
    if bytes.iter().all(|b| *b == 0) {
        return Found::Empty;
    }
    let read = || {
        let mut bytes = Zeroizing::new(bytes.to_vec());
        if !bytes.starts_with(b"FILE") {
            return None;
        }
        restore(&mut bytes)?;
        let flags = le_u16(bytes.get(22..)?)?;
        let base = reference(bytes.get(32..)?)?;
        Some(Record {
            number,
            sequence: le_u16(bytes.get(16..)?)?,
            in_use: flags & 1 != 0,
            folder: flags & 2 != 0,
            base: (base != (0, 0)).then_some(base),
            bytes,
        })
    };
    read().map_or(Found::Damaged, Found::Record)
}

/// Where the content of an attribute is.
enum Body<'r> {
    /// In the record
    Here(&'r [u8]),
    /// In clusters of the disk: the part from the cluster `first` to `last`
    /// of the stream. The sizes stand in the part that begins at 0
    Away {
        first: u64,
        last: u64,
        size: u64,
        filled: u64,
        runs: &'r [u8],
    },
}

/// One attribute of a record.
struct Attribute<'r> {
    kind: u32,
    name: &'r [u8],
    flags: u16,
    body: Body<'r>,
}

/// The attribute at the start of `bytes`, and its length.
fn attribute(bytes: &[u8]) -> Option<(Attribute<'_>, usize)> {
    let kind = le_u32(bytes)?;
    // The upper half of the length holds other things in some records, and no
    // record is longer than the lower half can say.
    let length = usize::from(le_u16(bytes.get(4..)?)?);
    let whole = bytes.get(..length).filter(|_| length >= 24)?;
    let name_length = 2 * usize::from(*whole.get(9)?);
    let name_at = usize::from(le_u16(whole.get(10..)?)?);
    let name = match name_length {
        0 => &[][..],
        n => whole.get(name_at..name_at.checked_add(n)?)?,
    };
    let body = if *whole.get(8)? == 0 {
        let size = usize::try_from(le_u32(whole.get(16..)?)?).ok()?;
        let at = usize::from(le_u16(whole.get(20..)?)?);
        Body::Here(whole.get(at..at.checked_add(size)?)?)
    } else {
        let number = |at: usize| le_u64(whole.get(at..)?);
        Body::Away {
            first: number(16)?,
            last: number(24)?,
            size: number(48)?,
            filled: number(56)?,
            runs: whole.get(usize::from(le_u16(whole.get(32..)?)?)..)?,
        }
    };
    let flags = le_u16(whole.get(12..)?)?;
    let attribute = Attribute {
        kind,
        name,
        flags,
        body,
    };
    Some((attribute, length))
}

/// The attributes of a record, and whether its end was reached without a
/// damaged one.
fn attributes(record: &[u8]) -> (Vec<Attribute<'_>>, bool) {
    let mut found = Vec::new();
    let mut at = record.get(20..).and_then(le_u16).map_or(0, usize::from);
    loop {
        let Some(rest) = record.get(at..).filter(|_| at >= 24) else {
            return (found, false);
        };
        if le_u32(rest) == Some(u32::MAX) {
            return (found, true);
        }
        let Some((attribute, length)) = attribute(rest) else {
            return (found, false);
        };
        found.push(attribute);
        at += length;
    }
}

/// A number of up to eight bytes with the low byte first. `signed` makes the
/// highest bit the sign.
fn number(bytes: &[u8], signed: bool) -> i64 {
    let negative = signed && bytes.last().is_some_and(|b| b & 0x80 != 0);
    let mut value = if negative { [0xFF; 8] } else { [0; 8] };
    for (to, byte) in value.iter_mut().zip(bytes) {
        *to = *byte;
    }
    i64::from_le_bytes(value)
}

/// Add the clusters of one part of a stream to its pieces. The list has a
/// length and a distance from the cluster before for each run; one without a
/// distance is a hole. `None` when the list is damaged or does not cover what
/// the part is said to.
fn add_runs(pieces: &mut Pieces, first: u64, last: u64, runs: &[u8], cluster: u64) -> Option<()> {
    let mut at = first;
    let mut place = 0i64;
    let mut rest = runs;
    while let Some((&sizes, behind)) = rest.split_first().filter(|(sizes, _)| **sizes != 0) {
        let (count_size, place_size) = (usize::from(sizes & 15), usize::from(sizes >> 4));
        if !(1..=8).contains(&count_size) || place_size > 8 {
            return None;
        }
        let count = u64::try_from(number(behind.get(..count_size)?, false)).ok()?;
        let behind = behind.get(count_size..)?;
        if count == 0 {
            return None;
        }
        if place_size > 0 {
            place = place.checked_add(number(behind.get(..place_size)?, true))?;
            let on_disk = u64::try_from(place).ok()?.checked_mul(cluster)?;
            let from = at.checked_mul(cluster)?;
            if !pieces.add(from, count.checked_mul(cluster)?, on_disk) {
                return None;
            }
        }
        at = at.checked_add(count)?;
        rest = behind.get(place_size..)?;
    }
    // An empty part ends before it begins.
    (at == last.wrapping_add(1)).then_some(())
}

/// What an attribute list says: which part of which attribute is in which
/// record.
fn list_entries(list: &[u8]) -> Option<Vec<(u32, u64, u64)>> {
    let mut found = Vec::new();
    let mut rest = list;
    while !rest.is_empty() {
        let length = usize::from(le_u16(rest.get(4..)?)?);
        if length < 26 {
            return None;
        }
        let first = le_u64(rest.get(8..)?)?;
        let (record, _) = reference(rest.get(16..)?)?;
        found.push((le_u32(rest)?, first, record));
        rest = rest.get(length..)?;
    }
    Some(found)
}

/// The master file table. It is read in pieces of many records, because
/// nearly all of it is needed.
struct Table {
    disk: Disk,
    record: usize,
    count: u64,
    /// The number of the first record in `held`
    first: u64,
    held: Zeroizing<Vec<u8>>,
    /// One bit for each record: whether it is in use
    used: Option<Disk>,
    /// The part of them that is held, and where it begins
    bits: (u64, Zeroizing<Vec<u8>>),
}

impl Table {
    fn new(disk: Disk, record: usize, used: Option<Disk>) -> Self {
        let count = disk.size() / record as u64;
        Self {
            disk,
            record,
            count,
            first: 0,
            held: Zeroizing::new(Vec::new()),
            used,
            bits: (0, Zeroizing::new(Vec::new())),
        }
    }

    /// Whether the table says that this record is in use. A record that is not
    /// there although it does so is a file or folder that is lost.
    fn is_used(&mut self, number: u64, out: &mut Out<'_>) -> bool {
        let Some(used) = &self.used else {
            return false;
        };
        let (at, bit) = (number / 8, number % 8);
        let first = at - at % PAGE;
        if self.bits.1.is_empty() || self.bits.0 != first {
            let length = used.size().saturating_sub(first).min(PAGE);
            let length = usize::try_from(length).unwrap_or(0);
            if length == 0 {
                return false;
            }
            let read = out.table(&**used, first, length);
            self.bits = (first, read.unwrap_or_default());
        }
        let byte = usize::try_from(at - first).ok();
        let byte = byte.and_then(|at| self.bits.1.get(at));
        byte.is_some_and(|byte| byte >> bit & 1 != 0)
    }

    /// The record with this number, when the ones before it were asked for
    /// already.
    fn next(&mut self, number: u64, out: &mut Out<'_>) -> Found {
        let place = |number: u64, first: u64| {
            let behind = usize::try_from(number.checked_sub(first)?).ok()?;
            let at = behind.checked_mul(self.record)?;
            Some(at..at.checked_add(self.record)?)
        };
        if let Some(bytes) = place(number, self.first).and_then(|range| self.held.get(range)) {
            return record(number, bytes);
        }
        let many = (CHUNK / self.record).max(1) as u64;
        let many = usize::try_from(many.min(self.count.saturating_sub(number))).unwrap_or(0);
        self.first = number;
        self.held.clear();
        if many == 0 || !out.step((many * self.record) as u64) {
            return Found::Empty;
        }
        let at = number.saturating_mul(self.record as u64);
        match exactly(&*self.disk, at, many * self.record) {
            Ok(bytes) => self.held = bytes,
            // A piece that goes over the end of a cut image may still have
            // records in front of the end.
            Err(_) => return self.single(number, out),
        }
        match self.held.get(..self.record) {
            Some(bytes) => record(number, bytes),
            None => Found::Damaged,
        }
    }

    /// One record by itself.
    fn single(&self, number: u64, out: &mut Out<'_>) -> Found {
        if number >= self.count || !out.step(self.record as u64) {
            return Found::Damaged;
        }
        let at = number.saturating_mul(self.record as u64);
        exactly(&*self.disk, at, self.record).map_or(Found::Damaged, |bytes| record(number, &bytes))
    }
}

/// Find the whole of the master file table, from its own first record.
fn master_table(disk: &Disk, boot: &Boot, out: &mut Out<'_>) -> Option<Table> {
    let bytes = out.table(&**disk, boot.table, boot.record)?;
    let Found::Record(own) = record(0, &bytes) else {
        return None;
    };
    let (found, sound) = attributes(&own.bytes);
    out.whole &= sound;
    let is_table = |a: &&Attribute<'_>| a.kind == DATA && a.name.is_empty();
    let mut pieces = None;
    if let Some(Attribute {
        body:
            Body::Away {
                first: 0,
                last,
                size,
                filled,
                runs,
            },
        ..
    }) = found.iter().find(is_table)
    {
        // The table cannot be larger than the disk it is on.
        out.whole &= *size <= disk.size();
        let mut table = Pieces::new(disk, (*size).min(disk.size()));
        table.filled = *filled;
        add_runs(&mut table, 0, *last, runs, boot.cluster)?;
        pieces = Some((table, last.wrapping_add(1)));
    }
    let (mut pieces, mut covered) = pieces?;
    let size = pieces.size;
    // The rest of a table in many parts is described by records in the parts
    // that are known already.
    let mut parts = match found.iter().find(|a| a.kind == ATTRIBUTE_LIST) {
        Some(list) => {
            let list = content(disk, list, boot, out)?;
            list_entries(&list)?
        }
        None => Vec::new(),
    };
    let has_bits = |(kind, _, record): &&(u32, u64, u64)| *kind == BITMAP && *record != 0;
    let elsewhere: BTreeSet<u64> = parts.iter().filter(has_bits).map(|part| part.2).collect();
    parts.retain(|(kind, first, record)| *kind == DATA && *first > 0 && *record != 0);
    parts.sort_unstable_by_key(|(_, first, _)| *first);
    for (_, first, number) in parts {
        let at = number.checked_mul(boot.record as u64)?;
        // A record that is not in what is known so far cannot be found.
        let known = covered.saturating_mul(boot.cluster).min(size);
        let there = at.checked_add(boot.record as u64)? <= known;
        if !there || first != covered || !out.step(boot.record as u64) {
            out.whole = false;
            break;
        }
        let Ok(bytes) = exactly(&pieces, at, boot.record) else {
            out.whole = false;
            break;
        };
        let Found::Record(more) = record(number, &bytes) else {
            out.whole = false;
            break;
        };
        let (found, _) = attributes(&more.bytes);
        let part = found.iter().filter(is_table).find_map(|a| match &a.body {
            Body::Away {
                first: from,
                last,
                runs,
                ..
            } if *from == first => Some((*last, *runs)),
            _ => None,
        });
        let Some((last, runs)) = part.filter(|_| more.in_use) else {
            out.whole = false;
            break;
        };
        if add_runs(&mut pieces, first, last, runs, boot.cluster).is_none() {
            out.whole = false;
            break;
        }
        covered = last.saturating_add(1);
    }
    // What no part covers is not a hole but missing.
    let known = covered.saturating_mul(boot.cluster);
    if known < size {
        out.whole = false;
        pieces.size = known;
    }
    let mut table = Table::new(Rc::new(pieces), boot.record, None);
    let used = used_records(disk, boot, &own, &elsewhere, &table, out);
    // Every table has this list, with a bit for each of its records.
    let says_all = |used: &Disk| used.size().saturating_mul(8) >= table.count;
    out.whole &= used.as_ref().is_some_and(says_all);
    table.used = used;
    Some(table)
}

/// The list of the records that are in use, which the table has beside its
/// content. A table in many parts has it in the records with these numbers.
fn used_records(
    disk: &Disk,
    boot: &Boot,
    own: &Record,
    elsewhere: &BTreeSet<u64>,
    table: &Table,
    out: &mut Out<'_>,
) -> Option<Disk> {
    let mut records = Vec::new();
    for number in elsewhere.iter().take(MAX_RECORD_BYTES / boot.record / 8) {
        match table.single(*number, out) {
            Found::Record(more) if more.in_use => records.push(more),
            _ => return None,
        }
    }
    let all = std::iter::once(own).chain(&records);
    let found: Vec<Attribute<'_>> = all.flat_map(|r| attributes(&r.bytes).0).collect();
    let mut parts: Vec<_> = found.iter().filter(|a| a.kind == BITMAP).collect();
    if parts.is_empty() {
        return None;
    }
    stream(disk, boot, &mut parts)
}

/// The content of an attribute that is read whole: a list of attributes.
fn content(
    disk: &Disk,
    attribute: &Attribute<'_>,
    boot: &Boot,
    out: &mut Out<'_>,
) -> Option<Zeroizing<Vec<u8>>> {
    match &attribute.body {
        Body::Here(bytes) => Some(Zeroizing::new(bytes.to_vec())),
        Body::Away {
            first: 0,
            last,
            size,
            filled,
            runs,
        } if *size <= MAX_LIST => {
            let mut pieces = Pieces::new(disk, *size);
            pieces.filled = *filled;
            add_runs(&mut pieces, 0, *last, runs, boot.cluster)?;
            out.table(&pieces, 0, usize::try_from(*size).ok()?)
        }
        Body::Away { .. } => None,
    }
}

/// A folder as its record describes it.
struct Folder {
    parent: (u64, u16),
    name: Box<str>,
}

/// What the first pass over the table finds.
#[derive(Default)]
struct Known {
    /// How often the record of each folder was used
    folders: HashMap<u64, u16>,
    /// The folder each folder is in, and its name
    names: HashMap<u64, Folder>,
    /// The further records of the files that need more than one
    more: HashMap<u64, Vec<u64>>,
}

/// Where a name leads to.
enum Where {
    Path(String),
    /// Below the files of the file system itself
    Own,
    /// More folders above it than are followed
    TooDeep,
    /// Its folder is not there
    Lost,
}

impl Known {
    /// The path of the folder with this reference.
    fn path(&self, folder: (u64, u16), most: u32) -> Where {
        let mut names: Vec<&str> = Vec::new();
        let mut seen: Vec<u64> = Vec::new();
        let (mut number, mut sequence) = folder;
        for _ in 0..=most {
            if number == ROOT {
                // Of a path that is too long only the end is needed.
                let mut length = 0usize;
                let enough = |name: &&&str| {
                    let before = length;
                    length = length.saturating_add(name.chars().count() + 1);
                    before <= MAX_PATH
                };
                let mut last: Vec<&str> = names.iter().take_while(enough).copied().collect();
                last.reverse();
                return Where::Path(last.join("/"));
            }
            if number < OWN {
                return Where::Own;
            }
            let (Some(used), Some(entry)) = (self.folders.get(&number), self.names.get(&number))
            else {
                return Where::Lost;
            };
            if *used != sequence {
                return Where::Lost;
            }
            seen.push(number);
            names.push(&entry.name);
            (number, sequence) = entry.parent;
        }
        // Folders that lie in each other lead nowhere either.
        let all = seen.len();
        seen.sort_unstable();
        seen.dedup();
        match seen.len() == all {
            true => Where::TooDeep,
            false => Where::Lost,
        }
    }
}

/// A name of a file: its folder and how it is written. `None` for one that
/// cannot be read.
fn name_of(attribute: &Attribute<'_>) -> Option<((u64, u16), u8, String)> {
    let Body::Here(bytes) = attribute.body else {
        return None;
    };
    let length = 2 * usize::from(*bytes.get(64)?);
    let name = bytes.get(66..66 + length)?;
    Some((reference(bytes)?, *bytes.get(65)?, wide(name)))
}

/// The short name that a file has beside its real one.
const SHORT: u8 = 2;

/// The first pass: the folders with their names, and which records belong
/// together.
fn survey(table: &mut Table, out: &mut Out<'_>) -> Known {
    let mut known = Known::default();
    for number in 0..table.count {
        let record = match table.next(number, out) {
            Found::Record(record) if record.in_use => record,
            Found::Damaged => {
                out.whole = false;
                continue;
            }
            _ if out.work == 0 => break,
            // Nothing is there. That is what is left of a file that was deleted,
            // and of one that is lost.
            _ => {
                if number >= FIRST && table.is_used(number, out) {
                    out.whole = false;
                }
                continue;
            }
        };
        if known.names.len() >= MAX_KNOWN || known.more.len() >= MAX_KNOWN {
            out.hits.insert(hit::ARCHIVE_ENTRIES.to_string());
            break;
        }
        let owner = record.base.map_or(number, |(base, _)| base);
        if record.base.is_some() {
            known.more.entry(owner).or_default().push(number);
        } else if record.folder {
            known.folders.insert(number, record.sequence);
        } else {
            continue;
        }
        if !out.hold(3 * NUMBER) {
            break;
        }
        let (found, sound) = attributes(&record.bytes);
        out.whole &= sound;
        for attribute in found.iter().filter(|a| a.kind == FILE_NAME) {
            let Some((parent, space, name)) = name_of(attribute) else {
                out.whole = false;
                continue;
            };
            if space != SHORT || !known.names.contains_key(&owner) {
                let name = name.into_boxed_str();
                if !out.hold(EACH_FOLDER + name.len()) {
                    return known;
                }
                let before = known.names.insert(owner, Folder { parent, name });
                if let Some(before) = before {
                    out.let_go(EACH_FOLDER + before.name.len());
                }
            }
        }
    }
    known
}

/// Read a volume.
pub(super) fn read(disk: &Disk, head: &[u8], out: &mut Out<'_>) {
    let Some(boot) = Boot::read(head) else {
        out.whole = false;
        return;
    };
    let Some(mut table) = master_table(disk, &boot, out) else {
        out.whole = false;
        return;
    };
    if was_not_closed(disk, &boot, &table, out) {
        out.closed("journal of NTFS with changes that were not applied");
    }
    let known = survey(&mut table, out);
    for number in OWN..table.count {
        let record = match table.next(number, out) {
            Found::Record(record) => record,
            _ if out.work == 0 => return,
            // Said in the first pass.
            _ => continue,
        };
        if !record.in_use || record.folder || record.base.is_some() {
            continue;
        }
        // What is held for one file is let go behind it.
        let room = out.room;
        if !file(disk, &boot, &table, record, &known, out) {
            return;
        }
        out.room = room;
    }
}

/// Whether the volume was not closed properly: it is marked so, or its
/// journal is still open.
fn was_not_closed(disk: &Disk, boot: &Boot, table: &Table, out: &mut Out<'_>) -> bool {
    let Found::Record(record) = table.single(VOLUME, out) else {
        out.whole = false;
        return false;
    };
    let (found, _) = attributes(&record.bytes);
    let marked = found.iter().any(|attribute| match attribute.body {
        Body::Here(bytes) if attribute.kind == VOLUME_INFORMATION => {
            bytes.get(10..).and_then(le_u16).is_some_and(|f| f & 1 != 0)
        }
        _ => false,
    });
    marked || {
        let journal = table.single(JOURNAL, out);
        let open = match journal {
            Found::Record(record) => is_open(disk, boot, &record, out),
            _ => None,
        };
        // Without a journal nothing is known of its changes.
        out.whole &= open.is_some();
        open == Some(true)
    }
}

/// Whether a journal is one that was not closed. It begins with two pages
/// that say so; the one that was written last counts. One that was emptied
/// has neither. `None` when its record does not lead to it. Source: `logfile.h`
/// of NTFS-3G.
fn is_open(disk: &Disk, boot: &Boot, journal: &Record, out: &mut Out<'_>) -> Option<bool> {
    let (found, _) = attributes(&journal.bytes);
    let mut parts: Vec<_> = found
        .iter()
        .filter(|a| a.kind == DATA && a.name.is_empty())
        .collect();
    let content = stream(disk, boot, &mut parts)?;
    let mut page = |at: u64| {
        let page = out
            .table(&*content, at, 512)
            .filter(|p| p.starts_with(b"RSTR"))?;
        let area = page.get(usize::from(le_u16(page.get(24..)?)?)..)?;
        let is_open = le_u16(area.get(12..)?)? != u16::MAX && le_u16(area.get(14..)?)? & 2 == 0;
        Some((le_u64(area)?, is_open, le_u32(page.get(16..)?)?))
    };
    let first = page(0);
    let size = first.map_or(4096, |(_, _, size)| u64::from(size).clamp(512, 65_536));
    let second = page(size);
    let last = first.into_iter().chain(second).max_by_key(|page| page.0);
    Some(last.is_some_and(|(_, is_open, _)| is_open))
}

/// What kind of file one with a reparse point is.
enum Points {
    /// A link, or a device: it has no content of its own
    Link,
    /// Its content is kept elsewhere, when it is not in the file
    Away(&'static str),
}

/// How the content of a link or a device begins that a system of Unix has
/// written: Windows shows a file with the mark of a system file (`layout.h` of
/// NTFS-3G).
const UNIX: [&[u8; 8]; 3] = [b"IntxLNK\x01", b"IntxCHR\0", b"IntxBLK\0"];

/// What the number of a reparse point stands for ([MS-FSCC] 2.1.2.1 and the
/// table in the description of libfsntfs).
fn points(tag: u32) -> Points {
    match tag {
        // Junctions, symbolic links, those of WSL, and pipes, sockets and
        // devices.
        0xA000_0003
        | 0xA000_000C
        | 0xA000_001D
        | 0xA000_0019
        | 0x8000_0014
        | 0x8000_001B
        | 0x8000_0023..=0x8000_0025
        | 0x8000_0036 => Points::Link,
        0x8000_0013 => Points::Away("file deduplicated by Windows"),
        0x8000_0017 => Points::Away("file packed by Windows (WOF)"),
        _ => Points::Away("file whose content is kept in another store"),
    }
}

/// Hand on one file under each of its names. `false` when the image may give
/// no more.
fn file(
    disk: &Disk,
    boot: &Boot,
    table: &Table,
    base: Record,
    known: &Known,
    out: &mut Out<'_>,
) -> bool {
    let own = (base.number, base.sequence);
    let mut records = vec![base];
    // The records that a file needs beside its first say so themselves.
    let more = known.more.get(&own.0).map_or(&[][..], Vec::as_slice);
    let most = MAX_RECORDS.min(MAX_RECORD_BYTES / boot.record);
    for number in more.iter().take(most) {
        match table.single(*number, out) {
            Found::Record(more) if more.in_use && more.base == Some(own) => {
                if !out.hold(boot.record) {
                    return false;
                }
                records.push(more);
            }
            Found::Record(_) => {}
            _ => out.whole = false,
        }
    }
    let mut sound = more.len() <= most;
    let mut found = Vec::new();
    for record in &records {
        let (attributes, whole) = attributes(&record.bytes);
        sound &= whole;
        if !out.hold(attributes.len() * EACH_ATTRIBUTE) {
            return false;
        }
        found.extend(attributes);
    }
    // A file that is in use has a name.
    if own.0 >= FIRST && !found.iter().any(|a| a.kind == FILE_NAME) {
        out.whole = false;
    }
    // A record that the list names and that is not there is a loss.
    for list in found.iter().filter(|a| a.kind == ATTRIBUTE_LIST) {
        let entries = content(disk, list, boot, out).and_then(|bytes| list_entries(&bytes));
        sound &= entries.is_some_and(|entries| {
            entries
                .iter()
                .all(|(_, _, number)| records.iter().any(|r| r.number == *number))
        });
    }
    let paths = paths(&found, known, out);
    if out.work == 0 {
        return false;
    }
    if paths.is_empty() {
        out.whole &= sound;
        return true;
    }
    if !sound {
        for path in &paths {
            out.damaged(path);
        }
        return true;
    }
    streams(disk, boot, &found, &paths, out)
}

/// The paths of a file: one for each folder it is in.
fn paths(found: &[Attribute<'_>], known: &Known, out: &mut Out<'_>) -> BTreeSet<String> {
    let mut names = Vec::new();
    for attribute in found.iter().filter(|a| a.kind == FILE_NAME) {
        match name_of(attribute) {
            Some(name) if !is_no_name(&name.2) => names.push(name),
            _ => out.whole = false,
        }
    }
    if names.iter().any(|(_, space, _)| *space != SHORT) {
        names.retain(|(_, space, _)| *space != SHORT);
    }
    let mut paths = BTreeSet::new();
    for (parent, _, name) in names {
        // The longest path that is kept, with four bytes for a character.
        if !out.hold(4 * MAX_PATH) {
            break;
        }
        match known.path(parent, out.limits.max_depth) {
            Where::Path(folder) => {
                paths.insert(join(&folder, &name));
            }
            Where::Own => {}
            Where::TooDeep => {
                out.hits.insert(hit::DEPTH.to_string());
            }
            // The file is in use and its folder is not known.
            Where::Lost => {
                out.whole = false;
                paths.insert(join("?", &name));
            }
        }
    }
    paths
}

/// Hand on the content of a file, and that of the further streams it has.
fn streams(
    disk: &Disk,
    boot: &Boot,
    found: &[Attribute<'_>],
    paths: &BTreeSet<String>,
    out: &mut Out<'_>,
) -> bool {
    let tag = found.iter().find_map(|a| match a.body {
        Body::Here(bytes) if a.kind == REPARSE_POINT => le_u32(bytes),
        _ => None,
    });
    let away = match tag.map(points) {
        Some(Points::Link) => {
            out.passed_over(true);
            return true;
        }
        Some(Points::Away(kind)) => Some(kind),
        None => None,
    };
    let mut streams: BTreeMap<&[u8], Vec<&Attribute<'_>>> = BTreeMap::new();
    for attribute in found.iter().filter(|a| a.kind == DATA) {
        streams.entry(attribute.name).or_default().push(attribute);
    }
    // Such a file has a hole where its content belongs, and more streams that
    // hold it in another form.
    let hollow = |parts: &Vec<&Attribute<'_>>| parts.iter().any(|a| a.flags & SPARSE != 0);
    if let Some(kind) = away.filter(|_| streams.get(&[][..]).is_none_or(hollow)) {
        for path in paths {
            out.unread(path, kind);
        }
        return true;
    }
    // Every file has a stream without a name, be it an empty one.
    if !streams.contains_key(&[][..]) {
        for path in paths {
            out.damaged(path);
        }
    }
    let is_system = found.iter().any(|a| match a.body {
        Body::Here(bytes) if a.kind == STANDARD_INFORMATION => {
            bytes.get(32..).and_then(le_u32).is_some_and(|f| f & 4 != 0)
        }
        _ => false,
    });
    for (name, parts) in &mut streams {
        let shown = |path: &String| match name.is_empty() {
            true => path.clone(),
            false => format!("{path}:{}", wide(name)),
        };
        let flags = parts.iter().fold(0, |flags, a| flags | a.flags);
        let closed = if flags & ENCRYPTED != 0 {
            Some("file encrypted by NTFS (EFS)")
        } else if flags & COMPRESSED != 0 && !parts.iter().all(|a| matches!(a.body, Body::Here(_)))
        {
            Some("file compressed by NTFS")
        } else {
            None
        };
        let content = match closed {
            Some(_) => None,
            None => stream(disk, boot, parts),
        };
        let mark = |content: &Disk| {
            let start = start_of(&**content, 8);
            UNIX.iter().find(|mark| start.as_slice() == **mark)
        };
        let of_unix = content.as_ref().filter(|_| is_system && name.is_empty());
        if let Some(mark) = of_unix.and_then(mark) {
            out.passed_over(mark.starts_with(b"IntxLNK"));
            return true;
        }
        for path in paths {
            let path = shown(path);
            match (closed, &content) {
                (Some(kind), _) => out.unread(&path, kind),
                (None, Some(content)) => {
                    if !out.file(&path, Rc::clone(content)) {
                        return false;
                    }
                }
                (None, None) => out.damaged(&path),
            }
        }
    }
    true
}

/// The content of one stream, from all of its parts. `None` when a part is
/// damaged or missing.
fn stream(disk: &Disk, boot: &Boot, parts: &mut [&Attribute<'_>]) -> Option<Disk> {
    if let [Attribute {
        body: Body::Here(bytes),
        ..
    }] = parts
    {
        return Some(Rc::new(Small(Zeroizing::new(bytes.to_vec()))));
    }
    parts.sort_by_key(|a| match a.body {
        Body::Here(_) => 0,
        Body::Away { first, .. } => first,
    });
    let mut pieces: Option<Pieces> = None;
    let mut covered = 0u64;
    for part in parts {
        let Body::Away {
            first,
            last,
            size,
            filled,
            runs,
        } = part.body
        else {
            return None;
        };
        if first != covered {
            return None;
        }
        let pieces = pieces.get_or_insert_with(|| {
            let mut pieces = Pieces::new(disk, size);
            pieces.filled = filled;
            pieces
        });
        add_runs(pieces, first, last, runs, boot.cluster)?;
        covered = last.wrapping_add(1);
    }
    let pieces = pieces?;
    // A size beyond the clusters of the file would read as zeros.
    if covered.checked_mul(boot.cluster)? < pieces.size {
        return None;
    }
    Some(Rc::new(pieces))
}
