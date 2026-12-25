//! The tables that divide a disk: the master boot record with its chain of
//! extended partitions, and the GUID partition table.
//!
//! Sources: `include/linux/msdos_partition.h` and `block/partitions/efi.h` of
//! Linux, and the descriptions of both tables by the libyal project.

use super::{exactly, known, start_of, Disk, Out, Part, START};
use crate::parse::{le_u16, le_u32, le_u64};
use std::collections::BTreeSet;
use std::rc::Rc;
use zeroize::Zeroizing;

/// The size of a sector in the numbers of a master boot record.
const SECTOR: u64 = 512;
/// The most partitions of either table that are read.
const MOST: u32 = 1024;

/// One partition of a disk.
pub(super) struct Partition {
    /// Its number, counted as Linux and Windows do
    pub number: u32,
    pub at: u64,
    pub size: u64,
    pub purpose: Purpose,
}

impl Partition {
    /// The partition as a place of its own.
    pub(super) fn disk(&self, disk: &Disk) -> Disk {
        Rc::new(Part {
            of: Rc::clone(disk),
            at: self.at,
            size: self.size,
        })
    }

    /// What is in it, when that is known.
    pub(super) fn volume(&self, disk: &Disk) -> Option<known::Volume> {
        known::volume(&start_of(&*self.disk(disk), START), self.size)
    }
}

/// What is said of a partition in which nothing is recognised.
#[derive(Clone, Copy)]
pub(super) enum Purpose {
    /// Its type says that there is nothing in it
    Nothing,
    Other(&'static str),
}

/// One entry of a master boot record that is in use.
struct Entry {
    index: u32,
    kind: u8,
    start: u64,
    length: u64,
}

impl Entry {
    /// Whether it has a type and a size, as every partition does. Linux goes
    /// by the size alone, so one without a type is read like any other. What
    /// has a type and no size was there and is lost.
    fn has_both(&self) -> bool {
        self.kind != 0 && self.length != 0
    }
}

/// The entries of a sector that ends as a master boot record does. `None`
/// when one of them cannot be an entry: then the sector is something else.
fn entries(sector: &[u8]) -> Option<Vec<Entry>> {
    if sector.get(510..512) != Some(&[0x55, 0xAA]) {
        return None;
    }
    let mut found = Vec::new();
    for (index, entry) in (1u32..).zip(sector.get(446..510)?.as_chunks::<16>().0) {
        let (state, kind) = (*entry.first()?, *entry.get(4)?);
        let start = u64::from(le_u32(entry.get(8..)?)?);
        let length = u64::from(le_u32(entry.get(12..)?)?);
        if state != 0 && state != 0x80 {
            return None;
        }
        // The image of a CD can have one without a type that begins with the
        // disk: it stands for all of it.
        if kind != 0 || (length != 0 && start != 0) {
            found.push(Entry {
                index,
                kind,
                start,
                length,
            });
        }
    }
    Some(found)
}

/// Whether a partition holds others.
fn is_extended(kind: u8) -> bool {
    matches!(kind, 0x05 | 0x0F | 0x85)
}

/// The type of the one partition that stands in the old table for a disk with
/// a GUID partition table.
const PROTECTIVE: u8 = 0xEE;

/// The mark of a GUID partition table, in the second sector.
const GUID_TABLE: &[u8] = b"EFI PART";

/// The sizes of a sector that the second sector is looked for with.
const SECTORS: [usize; 2] = [512, 4096];

/// Whether a file starts with a table of partitions, of which at least one
/// begins in the file. A sector that was saved by itself is no image.
pub(super) fn is_table(head: &[u8], size: u64) -> bool {
    let guid = |sector: &usize| {
        head.get(*sector..)
            .is_some_and(|rest| rest.starts_with(GUID_TABLE))
    };
    if SECTORS.iter().any(guid) {
        return size > 34 * SECTOR;
    }
    entries(head).is_some_and(|mut found| {
        found.retain(Entry::has_both);
        found.iter().all(|entry| entry.start > 0)
            && found
                .iter()
                .any(|entry| entry.start * SECTOR + SECTOR < size)
    })
}

/// The partitions of a disk. What the tables name and the image does not have
/// makes the image one that was read in part.
pub(super) fn list(disk: &Disk, out: &mut Out<'_>) -> Vec<Partition> {
    let mut found = List {
        size: disk.size(),
        partitions: Vec::new(),
    };
    let Some(first) = out.table(&**disk, 0, 512) else {
        return Vec::new();
    };
    let table = entries(&first).unwrap_or_default();
    let is_protective = |entry: &Entry| entry.kind == PROTECTIVE;
    if !table.iter().any(Entry::has_both) || table.iter().any(is_protective) {
        if !guid_table(disk, &mut found, out) {
            out.whole = false;
        }
        // A disk can have both tables, for systems that know only the old
        // one. Then the same partitions stand in both.
        return found.partitions;
    }
    let mut number = 5;
    for entry in table {
        if entry.length == 0 {
            out.whole = false;
        } else if is_extended(entry.kind) {
            extended(disk, entry.start, &mut number, &mut found, out);
        } else {
            let purpose = old_purpose(entry.kind);
            let length = entry.length;
            found.add(entry.index, entry.start, length, SECTOR, purpose, out);
        }
    }
    found.partitions
}

/// What the type of an old partition says of its content, for one in which
/// nothing is recognised. The names are those of `pt-mbr-partnames.h` of
/// util-linux.
fn old_purpose(kind: u8) -> Purpose {
    Purpose::Other(match kind {
        0x42 => "dynamic disk of Windows (LDM)",
        0x63 => "partition of UnixWare or SCO UNIX",
        0xBF => "Solaris partition",
        0xA5 | 0xA6 | 0xA9 | 0xB7 => "BSD partition",
        0xFB => "VMFS file system",
        _ => UNKNOWN,
    })
}

const UNKNOWN: &str = "partition without a file system this tool knows";

/// The partitions that are found.
struct List {
    size: u64,
    partitions: Vec<Partition>,
}

impl List {
    /// Add a partition of `length` sectors from the sector `start` on.
    fn add(
        &mut self,
        number: u32,
        start: u64,
        length: u64,
        sector: u64,
        purpose: Purpose,
        out: &mut Out<'_>,
    ) {
        let at = start.checked_mul(sector);
        let size = length.checked_mul(sector);
        let (Some(at), Some(size)) = (at, size) else {
            out.whole = false;
            return;
        };
        // An image that ends before the partition does was cut.
        let there = self.size.saturating_sub(at).min(size);
        out.whole &= there == size;
        // No two partitions begin at one place.
        let known = self.partitions.iter().any(|other| other.at == at);
        out.whole &= !known;
        if there == 0 || known {
            return;
        }
        self.partitions.push(Partition {
            number,
            at,
            size: there,
            purpose,
        });
    }
}

/// Follow the chain of an extended partition. Each link is a sector like the
/// first of the disk: one entry is a partition, counted from this sector, and
/// one leads to the next link, counted from where the extended partition
/// begins.
fn extended(disk: &Disk, base: u64, number: &mut u32, found: &mut List, out: &mut Out<'_>) {
    let mut seen = BTreeSet::new();
    let mut next = Some(base);
    while let Some(link) = next.take() {
        if !seen.insert(link) || *number > MOST {
            out.whole = false;
            return;
        }
        let Some(sector) = link
            .checked_mul(SECTOR)
            .and_then(|at| out.table(&**disk, at, 512))
        else {
            out.whole = false;
            return;
        };
        let Some(entries) = entries(&sector) else {
            out.whole = false;
            return;
        };
        for entry in entries {
            // A link has two entries. Behind them can be anything.
            if entry.index > 2 && !entry.has_both() {
                continue;
            }
            if entry.length == 0 {
                out.whole = false;
            } else if is_extended(entry.kind) {
                next = base.checked_add(entry.start);
            } else {
                let start = link.saturating_add(entry.start);
                let purpose = old_purpose(entry.kind);
                found.add(*number, start, entry.length, SECTOR, purpose, out);
                *number += 1;
            }
        }
    }
}

/// The type of the partition that Microsoft keeps free, as it is stored.
const RESERVED: [u8; 16] = [
    0x16, 0xE3, 0xC9, 0xE3, 0x5C, 0x0B, 0xB8, 0x4D, 0x81, 0x7D, 0xF9, 0x2D, 0xF0, 0x02, 0x15, 0xAE,
];

/// Read the GUID partition table: the one in front, or its copy at the end of
/// the disk when the first is damaged. Without the sums that both have, a
/// table of zeros would look like one without a partition.
fn guid_table(disk: &Disk, found: &mut List, out: &mut Out<'_>) -> bool {
    let mut damaged = None;
    for sector in SECTORS {
        let last = (disk.size() / sector as u64)
            .saturating_sub(1)
            .saturating_mul(sector as u64);
        for at in [sector as u64, last] {
            let Ok(header) = exactly(&**disk, at, sector) else {
                continue;
            };
            let Some(table) = guid_entries(disk, &header, sector as u64, out) else {
                continue;
            };
            if table.sound {
                out.whole &= at == sector as u64;
                read_guid_entries(&table, found, out);
                return true;
            }
            damaged.get_or_insert(table);
        }
    }
    // The best there is.
    let Some(table) = damaged else {
        return false;
    };
    out.whole = false;
    read_guid_entries(&table, found, out);
    true
}

/// The entries of a GUID partition table.
struct GuidTable {
    bytes: Zeroizing<Vec<u8>>,
    /// The size of an entry
    size: usize,
    /// The size of the sectors that its numbers count
    sector: u64,
    /// Whether the header and the entries have the sums that the header states
    sound: bool,
}

/// The entries that a header of a GUID partition table leads to.
fn guid_entries(disk: &Disk, header: &[u8], sector: u64, out: &mut Out<'_>) -> Option<GuidTable> {
    if !header.starts_with(GUID_TABLE) {
        return None;
    }
    let at = le_u64(header.get(72..)?)?.checked_mul(sector)?;
    let count = le_u32(header.get(80..)?)?;
    let size = usize::try_from(le_u32(header.get(84..)?)?).ok()?;
    if !(128..=4096).contains(&size) || count == 0 {
        return None;
    }
    out.whole &= count <= MOST;
    let length = size.checked_mul(usize::try_from(count.min(MOST)).ok()?)?;
    if !out.step(length as u64) {
        return None;
    }
    let bytes = exactly(&**disk, at, length).ok()?;
    let sound = guid_header_sum(header) == le_u32(header.get(16..)?)
        && sum(bytes.iter().copied()) == le_u32(header.get(88..)?)?;
    Some(GuidTable {
        bytes,
        size,
        sector,
        sound,
    })
}

/// The sum over a header, whose own field counts as zeros in it. `None` when
/// the header cannot be as long as it says.
pub(super) fn guid_header_sum(header: &[u8]) -> Option<u32> {
    let size = usize::try_from(le_u32(header.get(12..)?)?).ok()?;
    let bytes = header.get(..size).filter(|bytes| bytes.len() >= 92)?;
    let own = |(at, byte): (usize, &u8)| match at {
        16..=19 => 0,
        _ => *byte,
    };
    Some(sum(bytes.iter().enumerate().map(own)))
}

/// CRC-32, the sum of ISO 3309 and of gzip (RFC 1952, 8).
pub(super) fn sum(bytes: impl Iterator<Item = u8>) -> u32 {
    let step = |sum: u32, _| match sum & 1 {
        0 => sum >> 1,
        _ => sum >> 1 ^ 0xEDB8_8320,
    };
    !bytes.fold(u32::MAX, |sum, byte| {
        (0..8).fold(sum ^ u32::from(byte), step)
    })
}

fn read_guid_entries(table: &GuidTable, found: &mut List, out: &mut Out<'_>) {
    let sector = table.sector;
    for (number, entry) in (1u32..).zip(table.bytes.chunks_exact(table.size)) {
        let Some(kind) = entry.get(..16).filter(|kind| *kind != [0; 16]) else {
            continue;
        };
        let first = entry.get(32..).and_then(le_u64);
        let last = entry.get(40..).and_then(le_u64);
        let (Some(first), Some(last)) = (first, last) else {
            continue;
        };
        let Some(length) = last.checked_sub(first).and_then(|n| n.checked_add(1)) else {
            out.whole = false;
            continue;
        };
        let purpose = if kind == RESERVED {
            Purpose::Nothing
        } else {
            Purpose::Other(UNKNOWN)
        };
        found.add(number, first, length, sector, purpose, out);
    }
}

/// Whether the mark at the end of a boot sector is there.
pub(super) fn has_boot_mark(head: &[u8]) -> bool {
    head.get(510..).and_then(le_u16) == Some(0xAA55)
}
