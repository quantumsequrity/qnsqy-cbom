//! Disk images: the disk of a computer as a file.
//!
//! An image is read only where its own tables say that something is, and
//! never as a whole. Its partitions are found, the file system in each one is
//! recognised, and every regular file in it is handed on as if it lay on
//! disk. Nothing is mounted and nothing is written. No journal is replayed: a
//! file system that was not closed properly is read as it stands, and that is
//! said. Links, devices and deleted files are passed over.
//!
//! Every size, offset and count is taken from the image, and an image can be
//! made to mislead. So a table is read in pieces of a bounded size, all that
//! is read is counted against a limit for the image, folders are followed to
//! a limited depth and each one once, no number from the image is used to
//! reserve memory, and the names and folders that are held are counted.
//!
//! An image can be damaged as well. Where its tables say that something is and
//! nothing sound is there, the image counts as read in part: nothing is passed
//! over without a word.

mod ext;
mod fat;
mod folders;
mod iso;
mod known;
mod lvm;
mod mapped;
mod ntfs;
mod partitions;
mod squash;
#[cfg(test)]
pub(crate) mod tests;
mod unpack;
pub(crate) use known::is_bitlocker;

use super::{Budget, Visitor};
use crate::error::Result;
use crate::fsio::{FileView, ReadAt};
use crate::limits::{hit, Limits};
use std::cell::RefCell;
use std::collections::{BTreeSet, HashSet};
use std::io;
use std::rc::Rc;
use zeroize::Zeroizing;

/// A place to read from: a whole image, a partition, or a file in it.
type Disk = Rc<dyn ReadAt>;

/// How much of the start of a volume is looked at to tell what it is. The
/// mark that is farthest behind is the one of btrfs, at 64 KiB and 64 bytes.
const START: usize = 72 * 1024;

/// The most pieces of one file that are kept. A file of 4 GB in clusters of
/// 4 KiB, none beside the next, has as many.
const MAX_PIECES: usize = 1 << 20;

/// The most characters of a path in an image that are shown.
const MAX_PATH: usize = 2_000;

/// The least and the most that may be read of the tables and folders of one
/// image. In between it is four times the size of the image.
const WORK: (u64, u64) = (1 << 30, 64 << 30);

/// What it costs at least to look something up.
const STEP: u64 = 256;

/// The least and the most bytes of names, folders and numbers that are held of
/// one image at a time. In between it is a quarter of the size of the image: a
/// folder needs more than that on the disk.
const HELD: (u64, u64) = (48 << 20, 1 << 30);

/// What a number in a set or a map of them needs.
const NUMBER: usize = 32;

/// The error for a place that the image does not have.
fn cut() -> io::Error {
    io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "the disk image ends before this place",
    )
}

/// Exactly `length` bytes from `at`. Nothing is reserved for bytes that are
/// not there.
fn exactly(disk: &dyn ReadAt, at: u64, length: usize) -> io::Result<Zeroizing<Vec<u8>>> {
    let end = at.checked_add(length as u64);
    if end.is_none_or(|end| end > disk.size()) {
        return Err(cut());
    }
    let mut out = Zeroizing::new(vec![0u8; length]);
    if disk.read_at(at, &mut out)? == length {
        Ok(out)
    } else {
        Err(cut())
    }
}

/// The first bytes of a place, up to `most`.
fn start_of(disk: &dyn ReadAt, most: usize) -> Zeroizing<Vec<u8>> {
    let length = usize::try_from(disk.size()).unwrap_or(most).min(most);
    let mut out = Zeroizing::new(vec![0u8; length]);
    let read = disk.read_at(0, &mut out).unwrap_or(0);
    out.truncate(read);
    out
}

/// A part of another place, such as a partition.
#[derive(Debug)]
pub(super) struct Part {
    pub(super) of: Disk,
    pub(super) at: u64,
    pub(super) size: u64,
}

impl ReadAt for Part {
    fn size(&self) -> u64 {
        self.size
    }

    fn read_at(&self, offset: u64, out: &mut [u8]) -> io::Result<usize> {
        let left = usize::try_from(self.size.saturating_sub(offset)).unwrap_or(usize::MAX);
        let wanted = left.min(out.len());
        let at = self.at.checked_add(offset).ok_or_else(cut)?;
        let out = out.get_mut(..wanted).unwrap_or_default();
        if self.of.read_at(at, out)? < wanted {
            return Err(cut());
        }
        Ok(wanted)
    }
}

/// Bytes that are held in memory: a small file that lies in a table.
#[derive(Debug)]
struct Small(Zeroizing<Vec<u8>>);

impl ReadAt for Small {
    fn size(&self) -> u64 {
        self.0.len() as u64
    }

    fn read_at(&self, offset: u64, out: &mut [u8]) -> io::Result<usize> {
        let from = usize::try_from(offset).unwrap_or(usize::MAX);
        let there = self.0.get(from..).unwrap_or_default();
        let length = there.len().min(out.len());
        for (to, byte) in out.iter_mut().zip(there) {
            *to = *byte;
        }
        Ok(length)
    }
}

/// One piece of a file that lies in one place.
#[derive(Debug, Clone, Copy)]
struct Run {
    /// Where it belongs in the file
    from: u64,
    length: u64,
    /// Where it lies on the disk
    at: u64,
}

/// A file as the pieces it lies in, in their order. What no piece covers is a
/// hole and reads as zeros.
#[derive(Debug)]
struct Pieces {
    disk: Disk,
    size: u64,
    /// Behind this place the file reads as zeros, whatever lies on the disk
    filled: u64,
    runs: Vec<Run>,
}

impl Pieces {
    fn new(disk: &Disk, size: u64) -> Self {
        Self {
            disk: Rc::clone(disk),
            size,
            filled: size,
            runs: Vec::new(),
        }
    }

    /// Put a piece behind the others. `false` when it cannot belong there, or
    /// when there are more than are kept.
    fn add(&mut self, from: u64, length: u64, at: u64) -> bool {
        if length == 0 {
            return true;
        }
        if from.checked_add(length).is_none() || at.checked_add(length).is_none() {
            return false;
        }
        if let Some(last) = self.runs.last_mut() {
            let behind = last.from.saturating_add(last.length);
            if from < behind {
                return false;
            }
            if from == behind && last.at.saturating_add(last.length) == at {
                last.length = last.length.saturating_add(length);
                return true;
            }
        }
        if self.runs.len() >= MAX_PIECES {
            return false;
        }
        self.runs.push(Run { from, length, at });
        true
    }
}

impl ReadAt for Pieces {
    fn size(&self) -> u64 {
        self.size
    }

    fn read_at(&self, offset: u64, out: &mut [u8]) -> io::Result<usize> {
        let left = usize::try_from(self.size.saturating_sub(offset)).unwrap_or(usize::MAX);
        let wanted = left.min(out.len());
        let mut rest = out.get_mut(..wanted).unwrap_or_default();
        let mut at = offset;
        let ends = |run: &Run| run.from.saturating_add(run.length);
        let mut next = self.runs.partition_point(|run| ends(run) <= offset);
        while !rest.is_empty() {
            let run = self.runs.get(next).filter(|_| at < self.filled);
            let (length, place) = match run {
                None => (u64::MAX, None),
                Some(run) if run.from > at => (run.from - at, None),
                Some(run) => {
                    let inside = at - run.from;
                    let length = (run.length - inside).min(self.filled - at);
                    (length, Some(run.at.saturating_add(inside)))
                }
            };
            let take = usize::try_from(length)
                .unwrap_or(usize::MAX)
                .min(rest.len());
            let (piece, behind) = std::mem::take(&mut rest).split_at_mut(take);
            match place {
                Some(place) if self.disk.read_at(place, piece)? < take => return Err(cut()),
                Some(_) => {}
                None => piece.fill(0),
            }
            rest = behind;
            at = at.saturating_add(take as u64);
            if run.is_some_and(|run| ends(run) <= at) {
                next += 1;
            }
        }
        Ok(wanted)
    }
}

/// Bytes that several places use.
type Shared = Rc<Zeroizing<Vec<u8>>>;

/// The most bytes that a cache keeps beside the piece that was asked for last.
const MAX_CACHED: usize = 32 << 20;

/// What was unpacked last, by its place on the disk.
#[derive(Debug)]
struct Cache {
    most: usize,
    held: RefCell<Vec<(u64, Shared)>>,
}

impl Cache {
    fn new(most: usize) -> Self {
        Self {
            most,
            held: RefCell::new(Vec::new()),
        }
    }

    /// What is held for this place, or else what `make` gives.
    fn get(
        &self,
        place: u64,
        make: impl FnOnce() -> io::Result<Zeroizing<Vec<u8>>>,
    ) -> io::Result<Shared> {
        let mut held = self.held.borrow_mut();
        if let Some(nth) = held.iter().position(|(at, _)| *at == place) {
            let found = held.remove(nth);
            let bytes = Rc::clone(&found.1);
            held.push(found);
            return Ok(bytes);
        }
        // The largest blocks have many megabytes. There has to be room for the
        // next one before it is made, and nothing says how large it is.
        let mut kept: usize = held.iter().map(|(_, bytes)| bytes.len()).sum();
        while held.len() >= self.most || kept > MAX_CACHED {
            kept -= held.remove(0).1.len();
        }
        drop(held);
        let made = Rc::new(make()?);
        self.held.borrow_mut().push((place, Rc::clone(&made)));
        Ok(made)
    }
}

/// What the reading of one image has at hand, and where its files go.
struct Out<'a> {
    limits: &'a Limits,
    budget: &'a mut Budget,
    hits: &'a mut BTreeSet<String>,
    visit: &'a mut dyn Visitor,
    /// How many bytes of tables and folders may still be read
    work: u64,
    /// How many more bytes of names, folders and numbers may be held
    room: usize,
    /// What stands in front of every path: the partition
    place: String,
    /// Whether everything there is was read
    whole: bool,
}

impl Out<'_> {
    /// Whether the scan was ended from outside, by its time or by whoever
    /// started it. That is recorded as a limit, and no work is left then.
    fn is_ended(&mut self) -> bool {
        let Some(why) = self.limits.watch.ends(None) else {
            return false;
        };
        self.hits.insert(why.to_string());
        self.work = 0;
        true
    }

    /// Count what a step reads. `false` when the image has used up what one
    /// image may cost, which is recorded as a limit.
    fn step(&mut self, bytes: u64) -> bool {
        if self.is_ended() {
            return false;
        }
        let left = self.work.checked_sub(bytes.max(STEP));
        let Some(left) = left.filter(|left| *left > 0) else {
            self.work = 0;
            self.hits.insert(hit::ARCHIVE_BYTES.to_string());
            return false;
        };
        self.work = left;
        true
    }

    /// Count bytes that are held until they are let go. `false` when one image
    /// may have no more, which is recorded as a limit and ends its reading.
    fn hold(&mut self, bytes: usize) -> bool {
        let Some(room) = self.room.checked_sub(bytes) else {
            self.work = 0;
            self.hits.insert(hit::ARCHIVE_ENTRIES.to_string());
            return false;
        };
        self.room = room;
        #[cfg(test)]
        tests::note_room(room);
        true
    }

    fn let_go(&mut self, bytes: usize) {
        self.room = self.room.saturating_add(bytes);
    }

    /// Whether a number is met for the first time. The numbers that were met
    /// are held. `None` when no more can be.
    fn is_new<T: Eq + std::hash::Hash>(&mut self, met: &mut HashSet<T>, one: T) -> Option<bool> {
        let new = met.insert(one);
        (!new || self.hold(NUMBER)).then_some(new)
    }

    /// A piece of a table or a folder. When it is not there, the image counts
    /// as read in part.
    fn table(&mut self, disk: &dyn ReadAt, at: u64, length: usize) -> Option<Zeroizing<Vec<u8>>> {
        if !self.step(length as u64) {
            return None;
        }
        let read = exactly(disk, at, length).ok();
        self.whole &= read.is_some();
        read
    }

    /// Hand on one file. `false` when the image may give no more.
    fn file(&mut self, path: &str, content: Disk) -> bool {
        if self.is_ended() {
            return false;
        }
        if self.budget.entries == 0 {
            self.hits.insert(hit::ARCHIVE_ENTRIES.to_string());
            return false;
        }
        if self.budget.bytes == 0 {
            self.hits.insert(hit::ARCHIVE_BYTES.to_string());
            return false;
        }
        self.budget.entries -= 1;
        let name = self.name(path);
        self.visit.placed(&name, content, self.budget);
        true
    }

    /// A file whose content this tool does not read, with the reason.
    fn unread(&mut self, path: &str, kind: &str) {
        let name = self.name(path);
        self.visit.closed(Some(&name), kind);
    }

    /// A file that is damaged in the image. Without work left it was not looked
    /// at: then only the limit is said.
    fn damaged(&mut self, path: &str) {
        if self.work == 0 {
            return;
        }
        let name = self.name(path);
        self.visit.damaged(&name);
    }

    /// A symbolic link, or else a device, a pipe or a socket.
    fn passed_over(&mut self, link: bool) {
        self.visit.passed_over(link);
    }

    /// A volume, or a part of it, of a kind that this tool does not open.
    fn closed(&mut self, kind: &str) {
        self.visit.closed(None, kind);
    }

    /// Whether folders may be followed to this depth; if not, that limit is
    /// recorded.
    fn may_enter(&mut self, depth: u32) -> bool {
        let may = depth <= self.limits.max_depth;
        if !may {
            self.hits.insert(hit::DEPTH.to_string());
        }
        may
    }

    /// The path of a file behind its partition. One that is far too long
    /// keeps its end, where the name of the file is.
    fn name(&self, path: &str) -> String {
        let length = path.chars().count();
        if length <= MAX_PATH {
            return format!("{}{path}", self.place);
        }
        let end: String = path.chars().skip(length - MAX_PATH).collect();
        format!("{}...{end}", self.place)
    }
}

/// The name of a file or folder as it is shown. The same rules hold as for a
/// folder on disk: a backslash is doubled and a byte that is no text is shown
/// by its number. A name cannot hold a slash; where one does, it must not
/// pass for a folder.
fn shown(name: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    for chunk in name.utf8_chunks() {
        for c in chunk.valid().chars() {
            match c {
                '\\' => out.push_str("\\\\"),
                '/' => out.push('?'),
                c if c.is_control() => out.push('?'),
                c => out.push(c),
            }
        }
        for byte in chunk.invalid() {
            let _ = write!(out, "\\x{byte:02X}");
        }
    }
    out
}

/// A name in UTF-16 with the low byte first, as it is shown.
fn wide(name: &[u8]) -> String {
    let units = name
        .as_chunks::<2>()
        .0
        .iter()
        .map(|unit| u16::from_le_bytes(*unit));
    let text: String = char::decode_utf16(units)
        .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect();
    shown(text.as_bytes())
}

/// Whether a name stands for the folder itself or the one above it, or for
/// nothing. Such an entry is no file.
fn is_no_name(name: &str) -> bool {
    matches!(name, "" | "." | "..")
}

/// Whether a name in a file system of Linux has a byte that none can have. The
/// file is still there, and something in front of its name is damaged.
fn has_wrong_bytes(name: &[u8]) -> bool {
    name.iter().any(|byte| matches!(byte, 0 | b'/'))
}

/// A path from the folder and the name in it. Of one that is too long to be
/// shown only the end is kept, with one character more than is shown: so it
/// still counts as too long.
fn join(folder: &str, name: &str) -> String {
    if folder.is_empty() {
        return name.to_string();
    }
    let path = format!("{folder}/{name}");
    // A character has at least one byte.
    if path.len() <= MAX_PATH {
        return path;
    }
    match path.chars().count().checked_sub(MAX_PATH + 1) {
        None | Some(0) => path,
        Some(over) => path.chars().skip(over).collect(),
    }
}

/// Whether a file is a disk image that this tool opens: a disk with a table
/// of partitions, or one file system.
pub(super) fn is(view: &FileView) -> bool {
    let (head, size) = (view.head(), view.size());
    matches!(known::volume(head, size), Some(known::Volume::Open(_)))
        || partitions::is_table(head, size)
        || mapped::form(head).is_some()
}

/// The kind of a disk image that is recognised by its first bytes, whether or
/// not this tool opens it: for one that cannot be opened where it is.
pub(super) fn named(head: &[u8], size: u64) -> Option<&'static str> {
    if let Some(form) = mapped::form(head) {
        return Some(form.name());
    }
    match known::volume(head, size) {
        Some(known::Volume::Open(system)) => Some(system.name()),
        Some(known::Volume::Closed(name)) => Some(name),
        None if partitions::is_table(head, size) => Some("disk image with partitions"),
        None => None,
    }
}

/// The kind of a volume that is not opened and has its mark behind the first
/// bytes that are read of every file. These have room for a program that
/// starts the computer; most often they are empty. Only then is more read.
pub(super) fn named_behind(view: &mut FileView) -> Option<&'static str> {
    let first = view.head().get(..512)?;
    let room = first.iter().all(|b| *b == 0) || partitions::has_boot_mark(first);
    if !room || view.size() <= view.head().len() as u64 {
        return None;
    }
    let head = view.read_at(0, START).ok()?;
    named(&head, view.size())
}

/// Hand every file in a disk image to the visitor. Returns whether all of the
/// image was read.
///
/// # Errors
///
/// When the image itself cannot be read.
pub(super) fn read(
    view: &mut FileView,
    limits: &Limits,
    budget: &mut Budget,
    hits: &mut BTreeSet<String>,
    visit: &mut dyn Visitor,
) -> Result<bool> {
    let disk = view.shared()?;
    let mut out = Out {
        limits,
        budget,
        hits,
        visit,
        work: disk.size().saturating_mul(4).clamp(WORK.0, WORK.1),
        room: usize::try_from((disk.size() / 4).clamp(HELD.0, HELD.1)).unwrap_or(usize::MAX),
        place: String::new(),
        whole: true,
    };
    let head = start_of(&*disk, START);
    let Some(form) = mapped::form(&head) else {
        disk_or_volume(&disk, &head, &mut out);
        return Ok(out.whole);
    };
    match mapped::open(form, &disk, &head, &mut out) {
        Ok(mapped) => {
            let disk: Disk = Rc::<mapped::Mapped>::clone(&mapped);
            let head = start_of(&*disk, START);
            if known::volume(&head, disk.size()).is_some()
                || partitions::is_table(&head, disk.size())
            {
                disk_or_volume(&disk, &head, &mut out);
            } else {
                // A disk that is empty, or has something this tool does not
                // know.
                out.closed(form.name());
            }
            if mapped.used_up() {
                out.hits.insert(hit::ARCHIVE_BYTES.to_string());
            }
        }
        Err(kind) => out.closed(kind),
    }
    Ok(out.whole)
}

/// Read a disk with partitions, or one file system by itself.
fn disk_or_volume(disk: &Disk, head: &[u8], out: &mut Out<'_>) {
    use known::{System, Volume};
    let volume = known::volume(head, disk.size());
    let mut partitions = match volume {
        // These begin with a sector of their own, which only looks like a
        // table.
        Some(Volume::Open(System::Ntfs | System::Fat)) => Vec::new(),
        _ if partitions::is_table(head, disk.size()) => partitions::list(disk, out),
        _ => Vec::new(),
    };
    match volume {
        // Such a disk also starts a computer when it is copied to a memory
        // stick: then it has partitions beside its files, or in them.
        Some(Volume::Open(System::Iso)) => {
            let files = iso::read(disk, head, out);
            partitions.retain(|p| p.at >= START as u64 && !files.contains(&p.at));
            partitions.retain(|p| p.volume(disk).is_some());
        }
        // What is left of an older file system is behind the table when a
        // disk was divided later.
        Some(volume) if !partitions.iter().any(|p| p.volume(disk).is_some()) => {
            open(volume, disk, head, out);
            return;
        }
        _ => {}
    }
    for partition in partitions {
        read_partition(disk, &partition, out);
    }
}

/// Read what is in one partition.
fn read_partition(disk: &Disk, partition: &partitions::Partition, out: &mut Out<'_>) {
    let name = format!("partition {}", partition.number);
    let whose = Whose::Table(partition.purpose);
    read_part(&name, &partition.disk(disk), whose, out);
    out.place.clear();
}

/// Where a part of a disk comes from.
#[derive(Clone, Copy)]
enum Whose {
    /// A table of partitions, with what it says about this one
    Table(partitions::Purpose),
    /// A description of LVM
    Lvm,
}

/// Read one part of a disk: a partition, or a volume of LVM. The place of the
/// files that come next is then the one of this part.
fn read_part(name: &str, part: &Disk, whose: Whose, out: &mut Out<'_>) {
    use known::{System, Volume};
    use partitions::Purpose;
    let head = start_of(&**part, START);
    match known::volume(&head, part.size()) {
        Some(volume) => {
            // What an encrypted volume says about its encryption is a finding.
            if known::is_encrypted(&head) {
                out.file(name, Rc::clone(part));
            }
            out.place = format!("{}{name}!/", out.place);
            match (whose, volume) {
                // The disk of a virtual computer in a volume of this one. It
                // is not followed: it could lie in itself.
                (Whose::Lvm, Volume::Open(System::Lvm)) => out.closed("LVM volume"),
                _ => open(volume, part, &head, out),
            }
        }
        // An image that was cut, or a disk that has a bad place here.
        None if head.is_empty() => out.whole = false,
        None => match whose {
            Whose::Table(Purpose::Nothing) => {}
            Whose::Table(Purpose::Other(kind)) => out.closed(kind),
            Whose::Lvm => out.closed("LVM volume without a file system this tool knows"),
        },
    }
}

/// Read a volume of a kind that is known.
fn open(volume: known::Volume, disk: &Disk, head: &[u8], out: &mut Out<'_>) {
    use known::{System, Volume};
    match volume {
        Volume::Open(System::Ntfs) => ntfs::read(disk, head, out),
        Volume::Open(System::Fat) => fat::read(disk, head, out),
        Volume::Open(System::Ext) => ext::read(disk, head, out),
        Volume::Open(System::Squash) => squash::read(disk, head, out),
        Volume::Open(System::Lvm) => lvm::read(disk, head, out),
        Volume::Open(System::Iso) => {
            iso::read(disk, head, out);
        }
        Volume::Closed(kind) => out.closed(kind),
    }
}
