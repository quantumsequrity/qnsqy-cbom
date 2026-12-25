//! FAT12, FAT16 and FAT32, the file systems of MS-DOS and of Windows before
//! NT, of floppy disks and memory cards, and of the partition a computer with
//! UEFI starts from.
//!
//! Sources: the FAT32 File System Specification of Microsoft, version 1.03,
//! which describes all three and the long names, and `msdos_fs.h` of Linux
//! for the two marks of a short name in small letters.

use super::folders::{Folder, Folders};
use super::{is_no_name, join, shown, wide, Disk, Out, Pieces, STEP};
use crate::parse::{le_u16, le_u32};
use std::collections::HashSet;
use std::rc::Rc;
use zeroize::Zeroizing;

/// How much of the table is read at once.
const PAGE: u64 = 4096;
/// The size of an entry in a folder.
const ENTRY: usize = 32;
/// The most bytes of one folder: 65,536 entries.
const MAX_FOLDER: u64 = 2 << 20;

/// How many bits an entry of the table has.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Width {
    Twelve,
    Sixteen,
    ThirtyTwo,
}

/// What the first sector says of the volume. All places are in bytes.
struct Boot {
    width: Width,
    cluster: u64,
    /// The number of clusters, which are counted from 2
    clusters: u64,
    table: u64,
    /// The size of one copy of the table
    table_size: u64,
    /// Where the folder at the top is, when it is not in clusters
    root: u64,
    root_size: u64,
    /// The first cluster of the folder at the top of FAT32
    root_cluster: u32,
    data: u64,
}

impl Boot {
    fn read(head: &[u8]) -> Option<Self> {
        if !matches!(head.get(..3)?, [0xEB, _, 0x90] | [0xE9, _, _]) {
            return None;
        }
        let half = |at: usize| Some(u64::from(le_u16(head.get(at..)?)?));
        let word = |at: usize| Some(u64::from(le_u32(head.get(at..)?)?));
        let sector = half(11)?;
        let per_cluster = u64::from(*head.get(13)?);
        let reserved = half(14)?;
        let tables = u64::from(*head.get(16)?);
        let root_entries = half(17)?;
        let media = *head.get(21)?;
        let sound = matches!(sector, 512 | 1024 | 2048 | 4096)
            && per_cluster.is_power_of_two()
            && reserved > 0
            && matches!(tables, 1..=4)
            && (media >= 0xF8 || media == 0xF0)
            && (root_entries * ENTRY as u64).is_multiple_of(sector);
        if !sound {
            return None;
        }
        let sectors = match half(19)? {
            0 => word(32)?,
            sectors => sectors,
        };
        let (table_size, is_wide) = match half(22)? {
            0 => (word(36)?, true),
            size => (size, false),
        };
        // When the copies of the table are not kept alike, this says which
        // one counts (`BPB_ExtFlags`).
        let marks = if is_wide { half(40)? } else { 0 };
        let nth = if marks & 0x80 != 0 { marks & 0x0F } else { 0 };
        if nth >= tables {
            return None;
        }
        let root = reserved + tables * table_size;
        let root_sectors = root_entries * ENTRY as u64 / sector;
        let data = root + root_sectors;
        let clusters = sectors.checked_sub(data)? / per_cluster;
        // The number of clusters alone says which form it is.
        let width = match clusters {
            0..=4084 => Width::Twelve,
            4085..=65_524 => Width::Sixteen,
            _ => Width::ThirtyTwo,
        };
        if table_size == 0 || clusters == 0 || is_wide != (root_entries == 0) {
            return None;
        }
        // A small volume can have the fields of FAT32 all the same; then these
        // decide, as they do in every system.
        let width = if is_wide { Width::ThirtyTwo } else { width };
        if !is_wide && width == Width::ThirtyTwo {
            return None;
        }
        Some(Self {
            width,
            cluster: per_cluster * sector,
            clusters,
            table: (reserved + nth * table_size) * sector,
            table_size: table_size * sector,
            root: root * sector,
            root_size: root_sectors * sector,
            root_cluster: if is_wide { le_u32(head.get(44..)?)? } else { 0 },
            data: data * sector,
        })
    }
}

/// Whether a volume of `size` bytes starts as one of FAT does. The first
/// entry of its table repeats a byte of the first sector.
pub(super) fn is(head: &[u8], size: u64) -> bool {
    let Some(boot) = Boot::read(head) else {
        return false;
    };
    let first = usize::try_from(boot.table).ok().and_then(|at| head.get(at));
    size >= boot.data && first.is_none_or(|media| Some(media) == head.get(21))
}

/// The table that names, for each cluster, the one behind it.
struct Table<'d> {
    disk: &'d Disk,
    boot: Boot,
    /// Where the piece that is held begins in the table
    first: u64,
    held: Zeroizing<Vec<u8>>,
    /// The clusters that a file or folder was seen to have, one bit for each.
    /// Nothing is held for those behind the last one that was met.
    met: Vec<u8>,
    /// Those that a file has behind its content, held in the same way
    behind: Vec<u8>,
    /// Those that were met twice: two files have them, or one whose chain
    /// leads in a circle. Nothing says whose content is in them.
    shared: HashSet<u32>,
}

/// Note a cluster in a list with one bit for each. `Some(false)` when it was
/// there, and `None` when no more can be held.
fn note(list: &mut Vec<u8>, cluster: u32, out: &mut Out<'_>) -> Option<bool> {
    let (at, bit) = (cluster as usize / 8, 1u8 << (cluster % 8));
    if at >= list.len() {
        // In steps, so that a long chain does not ask for every byte.
        let more = (at + 1).next_multiple_of(PAGE as usize) - list.len();
        if !out.hold(more) {
            return None;
        }
        list.resize(list.len() + more, 0);
    }
    let byte = list.get_mut(at)?;
    let new = *byte & bit == 0;
    *byte |= bit;
    Some(new)
}

/// What follows a cluster.
enum Next {
    Cluster(u32),
    /// It was the last
    End,
    Damaged,
}

impl Table<'_> {
    /// Note that a file or folder has this cluster. `Some(false)` when that was
    /// known, and `None` when no more can be held.
    fn meet(&mut self, cluster: u32, out: &mut Out<'_>) -> Option<bool> {
        note(&mut self.met, cluster, out)
    }

    /// Whether the table has a cluster in use that neither a file nor a folder
    /// has. Its content is not read, and the name of what it belongs to is
    /// lost: most often the folder is damaged that had it.
    fn has_lost(&mut self, out: &mut Out<'_>) -> bool {
        // An image with holes can have a table that is larger than the image.
        // To look at a small part of it would say nothing.
        let bits: u64 = match self.boot.width {
            Width::Twelve => 12,
            Width::Sixteen => 16,
            Width::ThirtyTwo => 32,
        };
        let known = self.boot.table_size.saturating_mul(8) / bits;
        let end = known.min(self.boot.clusters + 2);
        if end.saturating_mul(bits) / 8 > out.work / 8 {
            return false;
        }
        for cluster in 2..u32::try_from(end).unwrap_or(u32::MAX) {
            let (value, bad) = self.value(cluster, out);
            // A cluster that is free, or that no one can use.
            let Some(value) = value else {
                return false;
            };
            let at = cluster as usize / 8;
            let of = |list: &[u8]| list.get(at).copied().unwrap_or(0) >> (cluster % 8) & 1 != 0;
            let met = of(&self.met) || of(&self.behind);
            if value != 0 && value != bad && !met {
                return true;
            }
        }
        false
    }

    /// One byte of the table.
    fn byte(&mut self, at: u64, out: &mut Out<'_>) -> Option<u8> {
        let first = at - at % PAGE;
        if first != self.first || self.held.is_empty() {
            let place = self.boot.table.checked_add(first)?;
            let left = self.disk.size().saturating_sub(place).min(PAGE);
            self.held = out.table(&**self.disk, place, usize::try_from(left).ok()?)?;
            self.first = first;
        }
        self.held.get(usize::try_from(at - first).ok()?).copied()
    }

    /// A number of the table, with its low byte first.
    fn number(&mut self, at: u64, bytes: u64, out: &mut Out<'_>) -> Option<u32> {
        let mut value = 0u32;
        for nth in (0..bytes).rev() {
            value = value << 8 | u32::from(self.byte(at + nth, out)?);
        }
        Some(value)
    }

    /// What the table says of a cluster, and the value that marks one that is
    /// bad. The values behind that one mark the last cluster of a chain.
    fn value(&mut self, cluster: u32, out: &mut Out<'_>) -> (Option<u32>, u32) {
        let own = u64::from(cluster);
        match self.boot.width {
            // Two entries share three bytes.
            Width::Twelve => {
                let both = self.number(own + own / 2, 2, out);
                let value = both.map(|both| match own % 2 {
                    0 => both & 0xFFF,
                    _ => both >> 4,
                });
                (value, 0xFF7)
            }
            Width::Sixteen => (self.number(own * 2, 2, out), 0xFFF7),
            // The upper four bits are kept for something else.
            Width::ThirtyTwo => {
                let value = self.number(own * 4, 4, out);
                (value.map(|value| value & 0x0FFF_FFFF), 0x0FFF_FFF7)
            }
        }
    }

    fn next(&mut self, cluster: u32, out: &mut Out<'_>) -> Next {
        let (value, bad) = self.value(cluster, out);
        match value {
            Some(value) if value > bad => Next::End,
            Some(value) if self.has(value) => Next::Cluster(value),
            _ => Next::Damaged,
        }
    }

    fn has(&self, cluster: u32) -> bool {
        cluster >= 2 && u64::from(cluster) - 2 < self.boot.clusters
    }

    /// Add a cluster to what is known of a chain. `Some(false)` when that
    /// cluster belongs to something already, which is noted, and `None` when it
    /// cannot be added or the image may be read no further.
    fn add(
        &mut self,
        cluster: u32,
        from: &mut u64,
        pieces: &mut Pieces,
        out: &mut Out<'_>,
    ) -> Option<bool> {
        let size = self.boot.cluster;
        // What is read of the table is counted elsewhere. This counts the
        // steps inside the piece of it that is held.
        if *from / size % 16 == 15 && !out.step(STEP) {
            return None;
        }
        if !self.has(cluster) {
            return None;
        }
        let new = self.meet(cluster, out)?;
        if !new {
            out.is_new(&mut self.shared, cluster)?;
        }
        let place = (u64::from(cluster) - 2).checked_mul(size)?;
        if !pieces.add(*from, size, self.boot.data.checked_add(place)?) {
            return None;
        }
        *from = from.checked_add(size)?;
        Some(new)
    }

    /// The pieces of a file from its first cluster on. Its chain has to be as
    /// long as the file, all of it has to be in use, and nothing else may have
    /// a part of it: neither another file, nor the same one in a circle.
    fn file(&mut self, first: u32, size: u64, out: &mut Out<'_>) -> Option<Pieces> {
        let mut pieces = Pieces::new(self.disk, size);
        let mut cluster = first;
        let mut from = 0u64;
        let mut is_alone = true;
        while from < size {
            if from > 0 {
                let Next::Cluster(next) = self.next(cluster, out) else {
                    return None;
                };
                cluster = next;
            }
            // What follows a cluster that was met was met as well.
            if !self.add(cluster, &mut from, &mut pieces, out)? {
                return None;
            }
            is_alone &= !self.shared.contains(&cluster);
        }
        let ends = size == 0 || self.ends_behind(cluster, out)?;
        (is_alone && ends).then_some(pieces)
    }

    /// Whether the chain of a file may go on as it does behind the last cluster
    /// of its content: some systems keep room for more there. A cluster that is
    /// free or bad holds something else. A chain that leads in a circle there,
    /// or into the room of another file, takes nothing from the content, but
    /// the table is damaged, and the image counts as read in part. `None` when
    /// the image may be read no further.
    fn ends_behind(&mut self, last: u32, out: &mut Out<'_>) -> Option<bool> {
        let mut cluster = last;
        let mut steps = 0u64;
        loop {
            cluster = match self.next(cluster, out) {
                Next::End => return Some(true),
                Next::Damaged => return Some(false),
                Next::Cluster(next) => next,
            };
            steps += 1;
            if steps.is_multiple_of(16) && !out.step(STEP) {
                return None;
            }
            if !note(&mut self.behind, cluster, out)? {
                out.whole = false;
                return Some(true);
            }
        }
    }

    /// Whether a chain leads behind the content of its file into a cluster that
    /// is the content of a file or folder, its own too.
    fn is_tangled(&self) -> bool {
        self.met.iter().zip(&self.behind).any(|(a, b)| a & b != 0)
    }

    /// The pieces of a folder. Its size is what its chain has. Where the chain
    /// is damaged, leads in a circle or into something else, or goes on for
    /// longer than a folder can, what is in front of that place is read, and
    /// the image counts as read in part. It does so too when something else
    /// leads into the folder.
    fn folder(&mut self, first: u32, out: &mut Out<'_>) -> Pieces {
        let mut pieces = Pieces::new(self.disk, 0);
        let mut from = 0u64;
        let mut next = Next::Cluster(first);
        loop {
            let cluster = match next {
                Next::Cluster(cluster) if from < MAX_FOLDER => cluster,
                Next::End => break,
                Next::Cluster(_) | Next::Damaged => {
                    out.whole = false;
                    break;
                }
            };
            if self.add(cluster, &mut from, &mut pieces, out) != Some(true) {
                out.whole = false;
                break;
            }
            out.whole &= !self.shared.contains(&cluster);
            pieces.size = from;
            pieces.filled = from;
            next = self.next(cluster, out);
        }
        pieces
    }
}

/// A name in parts: a long name stands in entries in front of the one with
/// the short name, the last part first.
#[derive(Default)]
struct Long {
    /// The parts, each with 13 characters
    parts: Vec<[u8; 26]>,
    /// The number of the part that has to come next
    expected: u8,
    /// The sum over the short name it belongs to
    sum: u8,
}

impl Long {
    fn add(&mut self, entry: &[u8]) -> Option<()> {
        let number = *entry.first()?;
        let sum = *entry.get(13)?;
        if number & 0x40 != 0 {
            self.parts.clear();
            self.expected = number & 0x3F;
            self.sum = sum;
        }
        if self.expected == 0 || number & 0x3F != self.expected || sum != self.sum {
            self.parts.clear();
            self.expected = 0;
            return None;
        }
        self.expected -= 1;
        let mut part = [0u8; 26];
        let text = [entry.get(1..11)?, entry.get(14..26)?, entry.get(28..32)?];
        for (to, byte) in part.iter_mut().zip(text.into_iter().flatten()) {
            *to = *byte;
        }
        self.parts.push(part);
        Some(())
    }

    /// The whole name, when all parts of it were there and belong to this
    /// short name.
    fn take(&mut self, short: &[u8]) -> Option<String> {
        let parts = std::mem::take(&mut self.parts);
        let sum = short
            .iter()
            .fold(0u8, |sum, byte| sum.rotate_right(1).wrapping_add(*byte));
        if parts.is_empty() || self.expected != 0 || sum != self.sum {
            return None;
        }
        let mut name: Vec<u8> = parts.into_iter().rev().flatten().collect();
        // A name that does not fill its last part ends with a zero.
        let end = name
            .as_chunks::<2>()
            .0
            .iter()
            .position(|unit| *unit == [0, 0]);
        name.truncate(end.map_or(name.len(), |end| end * 2));
        Some(wide(&name))
    }
}

/// The short name of an entry: eight characters and three, filled up with
/// spaces. Two marks of Windows NT say that a part is in small letters.
fn short_name(entry: &[u8]) -> Option<String> {
    let small = *entry.get(12)?;
    let part = |range: std::ops::Range<usize>, mark: u8| {
        let mut bytes = entry.get(range)?.to_vec();
        while bytes.last() == Some(&b' ') {
            bytes.pop();
        }
        if small & mark != 0 {
            bytes.make_ascii_lowercase();
        }
        Some(bytes)
    };
    let mut name = part(0..8, 0x08)?;
    // A name that begins with this byte would look like a deleted file.
    if name.first() == Some(&0x05) {
        if let Some(first) = name.first_mut() {
            *first = 0xE5;
        }
    }
    let ending = part(8..11, 0x10)?;
    if !ending.is_empty() {
        name.push(b'.');
        name.extend(ending);
    }
    Some(shown(&name))
}

/// Read a volume.
pub(super) fn read(disk: &Disk, head: &[u8], out: &mut Out<'_>) {
    let Some(boot) = Boot::read(head) else {
        out.whole = false;
        return;
    };
    // In the smaller forms the folder at the top has a place of its own.
    let top = (boot.width != Width::ThirtyTwo).then(|| {
        let mut top = Pieces::new(disk, boot.root_size);
        top.add(0, boot.root_size, boot.root);
        top
    });
    let root = boot.root_cluster;
    // In these forms the upper half of the number is something else (OS/2 kept
    // the place of the extended attributes there).
    let used = if top.is_some() { 0xFFFF } else { u32::MAX };
    let mut table = Table {
        disk,
        boot,
        first: 0,
        held: Zeroizing::new(Vec::new()),
        met: Vec::new(),
        behind: Vec::new(),
        shared: HashSet::new(),
    };
    // Where two files have the same cluster, only the last folder may show it.
    // So everything is gone through once before the first file is handed on.
    for hand_on in [false, true] {
        table.met.fill(0);
        table.behind.fill(0);
        let mut folders = Folders::from_top(u64::from(root), root);
        while let Some(folder) = folders.next(out) {
            let of_its_own = top.as_ref().filter(|_| folder.is_top());
            let chain = match of_its_own {
                Some(_) => None,
                None => Some(table.folder(folder.what, out)),
            };
            let Some(content) = chain.as_ref().or(of_its_own) else {
                return;
            };
            let found = entries(content, &table.boot, folder.is_top(), out);
            for mut entry in found {
                entry.cluster &= used;
                if !one(&entry, &folder, hand_on, &mut table, &mut folders, out) {
                    return;
                }
            }
            if out.work == 0 {
                return;
            }
        }
        folders.end(out);
    }
    out.whole &= !table.is_tangled() && !table.has_lost(out);
}

/// Go through the chain of one file and hand it on when that is wanted, or let
/// a folder wait. `false` when the image may be read no further.
fn one(
    entry: &Entry,
    folder: &Folder<u32>,
    hand_on: bool,
    table: &mut Table<'_>,
    folders: &mut Folders<u32>,
    out: &mut Out<'_>,
) -> bool {
    if entry.folder {
        let number = u64::from(entry.cluster);
        return folders.add(folder, &entry.name, number, entry.cluster, out);
    }
    // A file without content has no cluster.
    let content = match entry.size {
        0 => Some(Pieces::new(table.disk, 0)),
        size => table.file(entry.cluster, size, out),
    };
    if !hand_on {
        return out.work > 0;
    }
    let path = join(&folder.path, &entry.name);
    match content {
        Some(content) => out.file(&path, Rc::new(content)),
        None => {
            out.damaged(&path);
            out.work > 0
        }
    }
}

/// One file or folder in a folder.
struct Entry {
    name: String,
    folder: bool,
    cluster: u32,
    size: u64,
}

/// What is in a folder. Every folder but the one at the top begins with an
/// entry for itself and one for the folder above it.
fn entries(folder: &Pieces, boot: &Boot, is_top: bool, out: &mut Out<'_>) -> Vec<Entry> {
    const PART: usize = 512;
    let mut found = Vec::new();
    let mut long = Long::default();
    let mut first = [&b".          "[..], b"..         "]
        .into_iter()
        .filter(|_| !is_top);
    let mut ended = false;
    for at in (0..folder.size).step_by(PART) {
        let Some(part) = out.table(folder, at, PART) else {
            return found;
        };
        for entry in part.as_chunks::<ENTRY>().0 {
            if ended {
                // Something is behind the end, so the end is not one.
                if may_be_used(entry, boot) {
                    out.whole = false;
                    return found;
                }
                continue;
            }
            if let Some(own) = first.next() {
                out.whole &= entry.starts_with(own);
            }
            let mark = entry.get(11).copied().unwrap_or(0);
            match entry.first().copied() {
                // Nothing was ever behind this one.
                Some(0) | None => ended = true,
                // Deleted.
                Some(0xE5) => long = Long::default(),
                Some(_) if mark & 0x3F == 0x0F => {
                    let _ = long.add(entry);
                }
                // The name of the volume, which is all there is to it. Something
                // else with this mark is a file or folder that is lost.
                Some(_) if mark & 0x08 != 0 => {
                    long = Long::default();
                    out.whole &= mark & 0x10 == 0 && entry.get(26..32) == Some(&[0; 6]);
                }
                Some(_) => match file_entry(entry, mark, &mut long) {
                    Some(entry) if is_no_name(&entry.name) => {}
                    Some(entry) => found.push(entry),
                    None => out.whole = false,
                },
            }
        }
    }
    found
}

/// Whether 32 bytes are the entry of a file or folder that is in use. What
/// stands behind the end of a folder should be zeros, but some programs leave
/// there what was on the disk before, so everything has to be right.
fn may_be_used(entry: &[u8], boot: &Boot) -> bool {
    let half = |at: usize| entry.get(at..).and_then(le_u16).unwrap_or(0);
    let name = entry.get(..11).unwrap_or_default();
    let is_name = !matches!(name.first(), None | Some(0 | b' ' | 0xE5))
        && name.iter().all(|b| {
            let other = b.is_ascii_lowercase() || b"\"*+,./:;<=>?[\\]|\x7F".contains(b);
            *b >= b' ' && !other
        });
    let (mark, small) = (entry.get(11).copied(), entry.get(12).copied());
    let are_marks = mark.is_some_and(|m| m & 0xC8 == 0) && small.is_some_and(|m| m & !0x18 == 0);
    let high = match boot.width {
        Width::ThirtyTwo => half(20),
        Width::Twelve | Width::Sixteen => 0,
    };
    let cluster = u64::from(high) << 16 | u64::from(half(26));
    let is_folder = mark.is_some_and(|m| m & 0x10 != 0);
    let has_size = entry.get(28..32) != Some(&[0; 4]);
    is_name
        && are_marks
        && is_folder != has_size
        && (2..boot.clusters.saturating_add(2)).contains(&cluster)
}

fn file_entry(entry: &[u8], mark: u8, long: &mut Long) -> Option<Entry> {
    let name = match long.take(entry.get(..11)?) {
        Some(name) => name,
        None => short_name(entry)?,
    };
    let high = u32::from(le_u16(entry.get(20..)?)?);
    let low = u32::from(le_u16(entry.get(26..)?)?);
    Some(Entry {
        name,
        folder: mark & 0x10 != 0,
        cluster: high << 16 | low,
        size: u64::from(le_u32(entry.get(28..)?)?),
    })
}
