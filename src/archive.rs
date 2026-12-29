//! Files inside archives: ZIP (and what is built on it: JAR, WAR, APK,
//! office documents), tar, gzip, Zstandard, compress (`.Z`), cpio, `ar`,
//! cabinet files of Windows, RPM and Debian packages.
//!
//! An archive is opened in memory, within limits, and each file in it is
//! handed to the readers as if it lay on disk. Nothing is written anywhere,
//! so the name of an entry is only ever a label: it cannot make the tool
//! touch another path.
//!
//! An archive is not trusted. Every size it states is checked against what
//! is really there, unpacking stops at fixed limits (the size of one entry,
//! the bytes and the number of entries of one archive, and how deep archives
//! may nest), and each limit that is reached is recorded.
//!
//! Encrypted entries are not opened. They are reported by the container
//! reader.

mod ar;
pub(crate) use ar::is as is_ar;
#[cfg(test)]
pub(crate) use ar::tests::examples as ar_examples;
mod behind;
#[cfg(test)]
pub(crate) use behind::tests::examples as behind_examples;
mod closed;
mod debian;
mod deflate;
mod disk;
pub(crate) use disk::is_bitlocker;
#[cfg(test)]
pub(crate) use disk::tests::{examples as disk_images, two_systems, volume_of};
mod electron;
#[cfg(test)]
mod many_blocks;
mod old;
mod out;
mod passing;
mod zstd;
#[cfg(test)]
pub(crate) use deflate::tests::empty_blocks;
#[cfg(test)]
pub(crate) use old::tests::{all_kinds as old_kinds, newc as cpio_file, package as rpm_package};
#[cfg(test)]
pub(crate) use zstd::tests::examples as zstandard_examples;

use crate::error::Result;
use crate::fsio::{FileView, ReadAt};
use crate::limits::{hit, Limits};
use crate::parse::{le_u16, le_u32, le_u64};
use deflate::{Deflate, Stream};
use out::{goes_on, passes_by, take, Out, Take};
use passing::{Blocks, FromStart, Held, Passing, Unpacking, Unpacks};
use std::cell::Cell;
use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeSet, HashSet};
use std::hash::{Hash, Hasher};
use std::io::Read;
use std::rc::Rc;
use zeroize::Zeroizing;

/// A kind of archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// ZIP and the formats built on it
    Zip,
    /// tar, with the `ustar` mark or in the older format without it
    Tar,
    /// gzip: one compressed file
    Gzip,
    /// Zstandard: one compressed file
    Zstandard,
    /// compress (`.Z`): one compressed file
    Compress,
    /// cpio, in each of its forms
    Cpio,
    /// A cabinet file of Windows
    Cabinet,
    /// A package of RPM, which holds a compressed cpio archive
    Rpm,
    /// A Debian binary package with a tar payload.
    Debian,
    /// An archive of `ar`: files, or the object files of a static library
    Ar,
    /// A disk image: a disk with partitions, or a file system by itself
    Disk,
    /// The archive of an Electron application
    Electron,
    /// An archive of one of these kinds behind a script or a program
    Behind,
}

/// The least number of blocks of packed data that one archive on disk may have,
/// and for how many of its bytes there may be one more. A program that packs a
/// file puts many kilobytes into a block, and one that writes line by line a
/// line. To build the codes of a block takes some microseconds, also when it
/// holds nothing.
const BLOCKS: (u64, u64) = (100_000, 8);

/// How many more blocks of packed data may be begun. The archive on disk and
/// everything nested in it take from one number, also while one is read out of
/// the other. It is none when more were asked for than there are.
#[derive(Debug, Clone)]
pub(crate) struct BlockCount(Rc<Cell<Option<u64>>>);

impl BlockCount {
    pub(crate) fn new(most: u64) -> Self {
        Self(Rc::new(Cell::new(Some(most))))
    }

    /// Those of an archive of `size` bytes on disk.
    fn of_size(size: u64) -> Self {
        Self::new(BLOCKS.0.saturating_add(size / BLOCKS.1))
    }

    /// Take one. `false` when there is none.
    fn take(&self) -> bool {
        self.0
            .set(self.0.get().and_then(|left| left.checked_sub(1)));
        !self.is_over()
    }

    /// Whether one was asked for that was not there.
    pub(crate) fn is_over(&self) -> bool {
        self.0.get().is_none()
    }

    #[cfg(test)]
    fn left(&self) -> u64 {
        self.0.get().unwrap_or(0)
    }
}

/// How much one archive on disk, with everything nested in it, may still
/// unpack.
#[derive(Debug, Clone)]
pub struct Budget {
    /// Entries still allowed
    pub entries: u64,
    /// Unpacked bytes still allowed
    pub bytes: u64,
    /// Bytes of large files that may be held beside those that are held now
    /// ([`Limits::archive_max_large_bytes`])
    pub large: u64,
    blocks: BlockCount,
}

impl Budget {
    /// The budget for one archive on disk.
    #[must_use]
    pub fn new(limits: &Limits) -> Self {
        Self {
            entries: limits.archive_max_entries,
            bytes: limits.archive_max_total_bytes,
            large: limits.archive_max_large_bytes,
            blocks: BlockCount::of_size(limits.max_file_bytes),
        }
    }

    /// Take the room for a content of `size` bytes, which a usual one does not
    /// need. Returns how much that is: it is added to `large` again when the
    /// content is let go.
    pub(crate) fn hold(&mut self, size: u64, limits: &Limits) -> u64 {
        let held = if size > limits.archive_max_entry_bytes {
            size.min(self.large)
        } else {
            0
        };
        self.large -= held;
        held
    }

    /// Count what was unpacked since `before` bytes were left. What was handed
    /// on is counted already; what was passed over, or is damaged, took as long.
    fn unpacked(&mut self, before: u64, made: u64) {
        self.bytes = self.bytes.min(before.saturating_sub(made));
    }

    /// The budget for an archive of `size` bytes on disk. One that is too
    /// large to be held in memory may unpack to more, in proportion to its
    /// size: the images of large programs have several gigabytes.
    #[must_use]
    pub fn of_size(limits: &Limits, size: u64) -> Self {
        let mut budget = Self::new(limits);
        budget.blocks = BlockCount::of_size(size);
        if size > limits.max_file_bytes {
            budget.bytes = budget.bytes.max(size.saturating_mul(20));
            budget.entries = budget.entries.max(size / 1024);
        } else {
            budget.bytes = budget.bytes.min(size.saturating_mul(24).max(64 << 20));
        }
        budget
    }
}

/// Takes what is inside an archive.
pub trait Visitor {
    /// A file with its content.
    fn file(&mut self, name: &str, content: Vec<u8>, budget: &mut Budget);

    /// A file that is too large to be held in memory. It passes by once, from
    /// the front to the back. Returns whether everything there is to do with
    /// it was done: otherwise the limit is recorded.
    fn large(&mut self, _name: &str, _content: &mut dyn Read, _budget: &mut Budget) -> bool {
        false
    }

    /// A file in a disk image, which can be read at any place. What is read
    /// of it is taken from the budget.
    fn placed(&mut self, name: &str, content: Rc<dyn ReadAt>, budget: &mut Budget) {
        let most = budget.bytes.min(1 << 20).min(content.size());
        let mut bytes = vec![0u8; usize::try_from(most).unwrap_or(0)];
        let read = content.read_at(0, &mut bytes).unwrap_or(0);
        bytes.truncate(read);
        budget.bytes = budget.bytes.saturating_sub(read as u64);
        self.file(name, bytes, budget);
    }

    /// Something in a disk image of a kind that this tool does not read: a
    /// file by its name, or a whole volume.
    fn closed(&mut self, _name: Option<&str>, _kind: &str) {}

    /// A file in a disk image that is damaged there.
    fn damaged(&mut self, _name: &str) {}

    /// A symbolic link, or else a device, a pipe or a socket. It has no
    /// content, and where it leads is not followed.
    fn passed_over(&mut self, _link: bool) {}
}

impl<F: FnMut(&str, Vec<u8>)> Visitor for F {
    fn file(&mut self, name: &str, content: Vec<u8>, _budget: &mut Budget) {
        self(name, content);
    }
}

/// What kind of archive a file is, from its first bytes. `None` for a file
/// that is no archive this tool opens.
#[must_use]
pub fn kind(head: &[u8]) -> Option<Kind> {
    if head.starts_with(b"PK\x03\x04") {
        Some(Kind::Zip)
    } else if head.starts_with(&[0x1F, 0x8B, 8]) {
        Some(Kind::Gzip)
    } else if zstd::is(head) && !zstd::needs_dictionary(head) {
        Some(Kind::Zstandard)
    } else if head.get(..512).is_some_and(tar_header) {
        Some(Kind::Tar)
    } else if matches!(head.get(..3), Some([0x1F, 0x9D, bits]) if (9..=16).contains(&(bits & 0x1F)))
    {
        Some(Kind::Compress)
    } else if head.starts_with(b"MSCF\0\0\0\0") {
        Some(Kind::Cabinet)
    } else if head.starts_with(&[0xED, 0xAB, 0xEE, 0xDB]) {
        Some(Kind::Rpm)
    } else if debian::is(head) {
        Some(Kind::Debian)
    } else if ar::is(head) {
        Some(Kind::Ar)
    } else if old::is_cpio(head) {
        Some(Kind::Cpio)
    } else if electron::is(head) {
        Some(Kind::Electron)
    } else {
        None
    }
}

/// The kind of an archive or compressed file that this tool recognises by
/// its first bytes and does not open: what is inside it is not examined,
/// and the scan says how many there were.
///
/// The first bytes are those the formats define: 7z (7-Zip,
/// `DOC/7zFormat.txt`), RAR 4 and 5 (the RAR technical note), xz (the .xz
/// file format, 2.1.1.1), Zstandard with a dictionary (RFC 8878,
/// 3.1.1.1.3), bzip2 (its stream and
/// block headers), compress (`.Z`), cpio in its three forms with digits and
/// its binary form, cabinet files of Windows (\[MS-CAB\] 2.1), LHA, and the
/// packages of RPM and Debian.
#[must_use]
pub fn not_opened(head: &[u8]) -> Option<&'static str> {
    if head.starts_with(&[b'7', b'z', 0xBC, 0xAF, 0x27, 0x1C]) {
        Some("7z")
    } else if head.starts_with(b"Rar!\x1A\x07") {
        Some("RAR")
    } else if head.starts_with(&[0xFD, b'7', b'z', b'X', b'Z', 0x00]) {
        Some("xz")
    } else if zstd::needs_dictionary(head) {
        Some("Zstandard with a dictionary")
    } else if head.starts_with(b"BZh")
        && head
            .get(3)
            .is_some_and(|level| (b'1'..=b'9').contains(level))
        && matches!(
            head.get(4..10),
            Some([0x31, 0x41, 0x59, 0x26, 0x53, 0x59] | [0x17, 0x72, 0x45, 0x38, 0x50, 0x90])
        )
    {
        Some("bzip2")
    } else if head.starts_with(b"MSCF\0\0\0\0") && old::has_other_method(head) {
        Some("cabinet (LZX or Quantum)")
    } else if matches!(head.get(2..7), Some([b'-', b'l', b'h' | b'z', _, b'-'])) {
        Some("LHA")
    } else if head.starts_with(b"!<arch>\ndebian-binary") && !debian::is(head) {
        Some("Debian package")
    } else {
        None
    }
}

/// The kind of a file that holds others and that this tool does not open: an
/// archive, a disk image or a packed file.
#[must_use]
pub fn closed(view: &mut FileView) -> Option<&'static str> {
    // An image that is opened says by itself what it did not read.
    if disk::is(view) {
        return None;
    }
    closed::by_end(view)
        .or_else(|| not_opened(view.head()))
        .or_else(|| disk::named(view.head(), view.size()))
        .or_else(|| closed::by_start(view.name(), view.head()))
        .or_else(|| disk::named_behind(view))
        .or_else(|| behind::named(view))
}

/// The same for a file that passes by, from its name and its first bytes,
/// [`CLOSED_START`] of them.
#[must_use]
pub fn closed_start(name: &str, start: &[u8]) -> Option<&'static str> {
    not_opened(start)
        // A disk image is read at many places, not from the front to the back.
        .or_else(|| disk::named(start, u64::MAX))
        .or_else(|| closed::by_start(name, start))
        .or_else(|| closed::is_hive(start).then_some("Windows registry hive"))
        .or_else(|| behind::of_a_system(start))
}

/// Whether the deep search looks through a file of this kind, which is not
/// opened.
pub(crate) fn is_searched_deep(kind: &str) -> bool {
    kind == behind::JAVA
}

/// How many of the first bytes [`closed_start`] needs.
pub const CLOSED_START: usize = closed::START;

/// The most characters of a name that are kept.
const MAX_LABEL: usize = 300;

/// A name from an archive, made safe to show: no control characters, and not
/// longer than [`MAX_LABEL`]. A longer name keeps its end, because the last
/// part is the name of the file.
fn label(name: &[u8]) -> String {
    let end = name.iter().position(|b| *b == 0).unwrap_or(name.len());
    let shown: Vec<char> = String::from_utf8_lossy(name.get(..end).unwrap_or(name))
        .chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect();
    if shown.len() <= MAX_LABEL {
        return shown.into_iter().collect();
    }
    let kept = shown.len() - (MAX_LABEL - 3);
    "...".chars().chain(shown.into_iter().skip(kept)).collect()
}

/// Add bytes to a buffer. When the buffer has to grow, the old copy is
/// cleared: what is unpacked may be a private key.
fn append(out: &mut Zeroizing<Vec<u8>>, more: &[u8]) {
    let needed = out.len().saturating_add(more.len());
    if needed > out.capacity() {
        grow(out, needed.max(out.capacity().saturating_mul(2)));
    }
    out.extend_from_slice(more);
}

/// Move what a buffer holds into one with more room, and clear the old one.
fn grow(out: &mut Zeroizing<Vec<u8>>, room: usize) {
    let mut larger = Zeroizing::new(Vec::with_capacity(room));
    larger.extend_from_slice(out);
    *out = larger;
}

/// Before `more` bytes are added to a content that has `stated` bytes, as its
/// archive says: make room for all of it when a `usual` size of it has come.
/// Not before, because an archive can state any size.
fn room_for_all(out: &mut Zeroizing<Vec<u8>>, more: usize, usual: u64, stated: u64) {
    let needed = out.len().saturating_add(more);
    let all = usize::try_from(stated).unwrap_or(usize::MAX);
    if needed > out.capacity() && needed as u64 > usual && needed <= all {
        grow(out, all);
    }
}

/// How the unpacking of one stream ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unpacked {
    /// At the end of the stream, which took this many bytes of the input
    Whole(usize),
    /// More comes out than is allowed
    TooLarge,
    /// It has more blocks than are allowed
    TooMany,
    /// The data is damaged or cut short
    Damaged,
}

/// Unpacks raw DEFLATE streams (RFC 1951). One decoder serves every stream
/// of a file, because a file may hold very many small ones.
struct Inflater(Deflate);

impl Inflater {
    fn new() -> Self {
        Self(Deflate::new())
    }

    /// Unpack one stream behind what `out` holds, which may grow to `limit`
    /// bytes.
    fn run(
        &mut self,
        data: &[u8],
        out: &mut Zeroizing<Vec<u8>>,
        limit: u64,
        blocks: &BlockCount,
    ) -> Unpacked {
        self.0.start();
        self.go(data, out, limit, None, blocks)
    }

    /// The same where the archive states how many bytes come out. In front of
    /// that number stands the usual size (see [`room_for_all`]).
    fn run_stated(
        &mut self,
        data: &[u8],
        out: &mut Zeroizing<Vec<u8>>,
        limit: u64,
        stated: (u64, u64),
        blocks: &BlockCount,
    ) -> Unpacked {
        self.0.start();
        self.go(data, out, limit, Some(stated), blocks)
    }

    /// The same for a stream of zlib, whose sum has to be right.
    fn run_zlib(
        &mut self,
        data: &[u8],
        out: &mut Zeroizing<Vec<u8>>,
        limit: u64,
        blocks: &BlockCount,
    ) -> Unpacked {
        self.0.start_zlib();
        self.go(data, out, limit, None, blocks)
    }

    fn go(
        &mut self,
        data: &[u8],
        out: &mut Zeroizing<Vec<u8>>,
        limit: u64,
        stated: Option<(u64, u64)>,
        blocks: &BlockCount,
    ) -> Unpacked {
        let mut at = 0usize;
        loop {
            // A step gives something or ends a block, so there is an end.
            let (used, stream) = self.0.step(data.get(at..).unwrap_or_default(), blocks);
            at += used;
            let room = limit.saturating_sub(out.len() as u64);
            let made = self.0.take(usize::try_from(room).unwrap_or(usize::MAX));
            if let Some((usual, all)) = stated {
                room_for_all(out, made.len(), usual, all);
            }
            append(out, made);
            if self.0.is_ready() {
                return Unpacked::TooLarge;
            }
            match stream {
                Stream::Open => {}
                Stream::Ended => return Unpacked::Whole(at),
                Stream::TooMany => return Unpacked::TooMany,
                Stream::Waits | Stream::Damaged => return Unpacked::Damaged,
            }
        }
    }
}

/// The first bytes of a DEFLATE stream, at most `most`, for a reader that needs
/// no more: a raw one, or one of `zlib`. Where the stream is damaged, what is
/// in front of that place. Where the stream ends within them, the number of
/// bytes of `data` that it takes.
pub(crate) fn deflate_start(
    data: &[u8],
    zlib: bool,
    most: usize,
    blocks: &BlockCount,
) -> (Zeroizing<Vec<u8>>, Option<usize>) {
    let mut deflate = Deflate::new();
    if zlib {
        deflate.start_zlib();
    }
    let mut out = Zeroizing::new(Vec::with_capacity(most));
    let (mut at, mut stream) = (0, Stream::Open);
    while stream == Stream::Open && out.len() < most {
        let (used, next) = deflate.step(data.get(at..).unwrap_or_default(), blocks);
        (at, stream) = (at + used, next);
        let room = most - out.len();
        out.extend_from_slice(deflate.take(room));
    }
    (out, (stream == Stream::Ended).then_some(at))
}

/// The longest path that a link can hold (`PATH_MAX` of Linux). An entry that
/// is called a link and has more content is read as a file.
const LONGEST_LINK: u64 = 4096;

/// The most bytes of a ZIP directory that are read.
const MAX_DIRECTORY: u64 = 64 * 1024 * 1024;

/// Where the directory of a ZIP archive is.
pub(crate) struct ZipDirectory {
    pub offset: u64,
    pub length: usize,
    pub total: u64,
    /// Bytes in front of the archive that its own offsets do not count
    prefix: u64,
    /// Whether everything the end of the file says agrees with the file
    consistent: bool,
}

/// Find the directory of a ZIP archive from the end of the file.
///
/// An end record whose comment ends where the file ends comes first. The
/// search goes forward, so that a second end mark inside the comment cannot
/// hide the directory. Only when there is none does a record with other
/// bytes behind it count: a line end or zero bytes that a transfer added
/// change nothing, and anything else is said to be not read.
pub(crate) fn zip_directory(view: &mut FileView) -> Result<Option<ZipDirectory>> {
    let tail = view.tail(65_557)?;
    let start = view.size().saturating_sub(tail.len() as u64);
    let ends = || {
        tail.windows(4).enumerate().filter_map(|(at, mark)| {
            if mark != b"PK\x05\x06" {
                return None;
            }
            let end = tail.get(at..)?;
            let length = 22 + usize::from(le_u16(end.get(20..)?)?);
            Some((at, end, length))
        })
    };
    for (at, end, _) in ends().filter(|(_, end, length)| end.len() == *length) {
        if let Some(found) = directory_of(view, end, start + at as u64)? {
            return Ok(Some(found));
        }
    }
    let mut last = None;
    for (at, end, length) in ends().filter(|(_, end, length)| end.len() != *length) {
        if let Some(mut found) = directory_of(view, end, start + at as u64)? {
            let padding = |b: &u8| *b == 0 || b.is_ascii_whitespace();
            let behind = end
                .get(length..)
                .is_some_and(|rest| rest.iter().all(padding));
            found.consistent &= behind && last.is_none();
            last = Some(found);
        }
    }
    Ok(last)
}

/// The directory an end record stands for, when there is one where the
/// record says. `end` starts with the record, which is at `end_pos`.
fn directory_of(view: &mut FileView, end: &[u8], end_pos: u64) -> Result<Option<ZipDirectory>> {
    let (Some(count), Some(size), Some(offset)) = (
        end.get(10..).and_then(le_u16),
        end.get(12..).and_then(le_u32),
        end.get(16..).and_then(le_u32),
    ) else {
        return Ok(None);
    };
    let mut total = u64::from(count);
    let mut bytes = u64::from(size);
    let mut relative = u64::from(offset);
    let mut end_pos = end_pos;
    let mut consistent =
        end.get(4..8) == Some(&[0; 4]) && end.get(8..).and_then(le_u16) == Some(count);
    // A normal archive may have exactly 65,535 entries. Only a ZIP64 locator
    // gives a different set of directory fields.
    if count == u16::MAX || size == u32::MAX || offset == u32::MAX {
        let locator_at = end_pos.saturating_sub(20);
        let locator = view.read_at(locator_at, 20)?;
        if locator.starts_with(b"PK\x06\x07") {
            // The place it states does not count bytes put in front of the
            // archive. The record then stands right before the locator.
            let stated = locator.get(8..).and_then(le_u64);
            let mut wide = None;
            for at in [stated, locator_at.checked_sub(56)].into_iter().flatten() {
                let record = view.read_at(at, 56)?;
                if record.len() == 56 && record.starts_with(b"PK\x06\x06") {
                    wide = Some((at, record));
                    break;
                }
            }
            let Some((at, record)) = wide else {
                return Ok(None);
            };
            let number = |i: usize| record.get(i..).and_then(le_u64);
            total = number(32).unwrap_or(u64::MAX);
            bytes = number(40).unwrap_or(u64::MAX);
            relative = number(48).unwrap_or(u64::MAX);
            consistent &= number(24) == Some(total) && record.get(16..24) == Some(&[0; 8]);
            end_pos = at;
        }
    }
    if bytes > MAX_DIRECTORY || total == 0 || bytes < 46 {
        return Ok(None);
    }
    let Some(offset) = end_pos.checked_sub(bytes) else {
        return Ok(None);
    };
    let Some(prefix) = offset.checked_sub(relative) else {
        return Ok(None);
    };
    if !view.read_at(offset, 4)?.starts_with(b"PK\x01\x02") {
        return Ok(None);
    }
    // What stands in front of the archive is another archive, and its
    // entries are not in this directory.
    if prefix > 0 && view.head().starts_with(b"PK\x03\x04") {
        consistent = false;
    }
    Ok(Some(ZipDirectory {
        offset,
        length: usize::try_from(bytes).unwrap_or(usize::MAX),
        total,
        prefix,
        consistent,
    }))
}

/// Whether a file may be a ZIP archive. Launchers and programs may have one
/// behind them, and so may any other file: then its last bytes are an end
/// record.
pub(crate) fn may_have_zip(view: &mut FileView) -> Result<bool> {
    let head = view.head();
    if head.starts_with(b"PK\x03\x04")
        || head.starts_with(b"#!")
        || head.starts_with(b"MZ")
        || head.starts_with(b"\x7fELF")
        || matches!(
            view.ext(),
            "zip" | "pyz" | "pyzw" | "jar" | "war" | "apk" | "docx" | "xlsx" | "pptx" | "exe"
        )
    {
        return Ok(true);
    }
    let tail = view.tail(22)?;
    Ok(tail.len() == 22 && tail.starts_with(b"PK\x05\x06") && tail.ends_with(&[0, 0]))
}

/// The kind of archive a file is, also when the archive is not at its start.
pub(crate) fn detect(view: &mut FileView) -> Result<Option<Kind>> {
    if let Some(k) = kind(view.head()) {
        // A static library is one program, unless other files are in it too.
        let library = k == Kind::Ar && !ar::has_files(view)?;
        return Ok((!library).then_some(k));
    }
    if electron::has_list(view)? {
        return Ok(Some(Kind::Electron));
    }
    // One that is damaged may end with a ZIP file that was packed into it.
    let electron = electron::is_by_name(view);
    if !electron && may_have_zip(view)? && zip_directory(view)?.is_some() {
        return Ok(Some(Kind::Zip));
    }
    if disk::is(view) {
        return Ok(Some(Kind::Disk));
    }
    if behind::is(view)? {
        return Ok(Some(Kind::Behind));
    }
    // A file of a kind that is not opened is named by that kind.
    Ok((electron && closed(view).is_none()).then_some(Kind::Electron))
}

/// The text of a script in front of something that is none, and whether that
/// is an archive: then it is opened or named, and nothing is left unsaid.
pub(crate) fn script_in_front<'a>(view: &mut FileView, data: &'a [u8]) -> Option<(&'a [u8], bool)> {
    let text = data.get(..behind::end_of_script(data)?)?;
    let known = matches!(detect(view), Ok(Some(_))) || closed(view).is_some();
    Some((text, known))
}

/// The values of the ZIP64 extra field of a directory entry.
fn zip64_values(extra: &[u8]) -> &[u8] {
    let mut rest = extra;
    while let (Some(id), Some(length)) = (le_u16(rest), rest.get(2..).and_then(le_u16)) {
        let end = 4 + usize::from(length);
        if id == 1 {
            return rest.get(4..end).unwrap_or(&[]);
        }
        rest = rest.get(end..).unwrap_or(&[]);
    }
    &[]
}

/// A size or a place in a directory entry. When its field is all ones, it is
/// the next value of the ZIP64 field, which holds only such values, in the
/// order unpacked size, packed size, place (APPNOTE, 4.5.3).
fn wide(field: u32, values: &mut &[u8]) -> Option<u64> {
    if field != u32::MAX {
        return Some(u64::from(field));
    }
    let value = le_u64(values)?;
    *values = values.get(8..)?;
    Some(value)
}

fn zip(
    view: &mut FileView,
    limits: &Limits,
    budget: &mut Budget,
    hits: &mut BTreeSet<String>,
    visit: &mut dyn Visitor,
) -> Result<bool> {
    let Some(info) = zip_directory(view)? else {
        return Ok(false);
    };
    let directory = view.read_at(info.offset, info.length)?;
    let mut inflater = Inflater::new();
    let mut at = 0usize;
    let mut parsed = 0u64;
    let mut complete = info.consistent && directory.len() == info.length;
    let mut places = Vec::new();
    while let Some(entry) = directory.get(at..).filter(|e| e.starts_with(b"PK\x01\x02")) {
        let (
            Some(flags),
            Some(method),
            Some(packed),
            Some(unpacked),
            Some(name_len),
            Some(extra_len),
            Some(comment_len),
            Some(local),
        ) = (
            entry.get(8..).and_then(le_u16),
            entry.get(10..).and_then(le_u16),
            entry.get(20..).and_then(le_u32),
            entry.get(24..).and_then(le_u32),
            entry.get(28..).and_then(le_u16),
            entry.get(30..).and_then(le_u16),
            entry.get(32..).and_then(le_u16),
            entry.get(42..).and_then(le_u32),
        )
        else {
            // An entry cut short.
            complete = false;
            break;
        };
        parsed += 1;
        let extra_at = 46 + usize::from(name_len);
        let Some(name) = entry.get(46..extra_at) else {
            return Ok(false);
        };
        let extra = entry
            .get(extra_at..extra_at + usize::from(extra_len))
            .unwrap_or(&[]);
        at += extra_at + usize::from(extra_len) + usize::from(comment_len);
        // The three stand in this order in the extra field of a large entry.
        let mut large = zip64_values(extra);
        let place = [unpacked, packed, local].map(|value| wide(value, &mut large));
        if let [_, Some(packed), Some(local)] = place {
            places.push((info.prefix.saturating_add(local), packed));
        } else {
            complete = false;
        }
        // A folder has nothing to read. One that states content says so.
        if name.ends_with(b"/") {
            complete &= unpacked == 0;
            continue;
        }
        // Written on a system of Unix or macOS, an entry has its type there.
        // The content of a link is the path that it leads to.
        let of_unix = matches!(entry.get(5), Some(3 | 19));
        let mode = entry.get(40..).and_then(le_u16).filter(|_| of_unix);
        let special = match mode.unwrap_or(0) & 0xF000 {
            0xA000 => Some(true),
            0x1000 | 0x2000 | 0x6000 | 0xC000 => Some(false),
            _ => None,
        };
        if let Some(link) = special.filter(|_| u64::from(unpacked) <= LONGEST_LINK) {
            visit.passed_over(link);
            continue;
        }
        // An encrypted entry is not opened (the container reader reports
        // it), and neither is one that is packed in a way this tool does not
        // unpack.
        if flags & 1 != 0 || (method != 0 && method != 8) {
            complete = false;
            continue;
        }
        let mut values = zip64_values(extra);
        let (Some(unpacked), Some(packed), Some(local)) = (
            wide(unpacked, &mut values),
            wide(packed, &mut values),
            wide(local, &mut values),
        ) else {
            complete = false;
            continue;
        };
        let allowed = match take(unpacked, limits, budget, hits) {
            Take::Go(n) => n,
            Take::Skip => {
                complete = false;
                continue;
            }
            Take::Stop => return Ok(false),
        };
        // Also bound each inflated member. A single very dense source
        // file can exhaust memory in its reader before the next member.
        let allowed = allowed.min(packed.saturating_mul(100).max(4 << 20));
        // A large one is held in both forms while it is unpacked. It gets the
        // room that it states, and no more.
        let large = unpacked > limits.archive_max_entry_bytes;
        let both = large && method != 0 && packed.saturating_add(unpacked) > budget.large;
        if packed > allowed || unpacked > allowed || both {
            hits.insert(hit::ARCHIVE_BYTES.to_string());
            complete = false;
            continue;
        }
        let allowed = if large { unpacked } else { allowed };
        // The local header says where the data starts.
        let Some(local) = info.prefix.checked_add(local) else {
            complete = false;
            continue;
        };
        let header = view.read_at(local, 30)?;
        let (true, Some(local_flags), Some(local_method), Some(local_name), Some(local_extra)) = (
            header.starts_with(b"PK\x03\x04"),
            header.get(6..).and_then(le_u16),
            header.get(8..).and_then(le_u16),
            header.get(26..).and_then(le_u16),
            header.get(28..).and_then(le_u16),
        ) else {
            complete = false;
            continue;
        };
        let data_at = local
            .saturating_add(30)
            .saturating_add(u64::from(local_name) + u64::from(local_extra));
        if local_flags & 1 != 0 || data_at.saturating_add(packed) > info.offset {
            complete = false;
            continue;
        }
        // The directory decides. A local header that gives another method or
        // another name is a second reading of the same bytes, which is not
        // followed: the archive is then not called read whole.
        let written = view.read_at(local.saturating_add(30), usize::from(local_name))?;
        complete &= local_method == method && written.as_slice() == name;
        budget.bytes = budget.bytes.saturating_sub(packed);
        let mut stored = view.read_at(data_at, usize::try_from(packed).unwrap_or(usize::MAX))?;
        if stored.len() as u64 != packed {
            complete = false;
            continue;
        }
        let mut content = Zeroizing::new(Vec::new());
        let outcome = if method == 0 {
            std::mem::swap(&mut content, &mut stored);
            Unpacked::Whole(content.len())
        } else {
            let stated = (limits.archive_max_entry_bytes, unpacked);
            let blocks = &budget.blocks;
            let outcome = inflater.run_stated(&stored, &mut content, allowed, stated, blocks);
            drop(stored);
            let made = match outcome {
                Unpacked::TooLarge => allowed,
                _ => content.len() as u64,
            };
            budget.bytes = budget.bytes.saturating_sub(made.saturating_sub(packed));
            outcome
        };
        match outcome {
            Unpacked::Whole(used) => {
                complete &= used as u64 == packed && content.len() as u64 == unpacked;
                visit.file(&label(name), std::mem::take(&mut *content), budget);
            }
            Unpacked::TooLarge | Unpacked::TooMany => {
                hits.insert(hit::ARCHIVE_BYTES.to_string());
                complete = false;
            }
            Unpacked::Damaged => complete = false,
        }
    }
    // Bytes in the directory that are no entry, or an entry that runs past
    // the directory's end.
    if at != directory.len() || parsed != info.total {
        complete = false;
    }
    Ok(complete && !has_an_entry_beside_its_directory(view, places, &info)?)
}

/// Whether the file of an entry stands in a ZIP archive that its directory
/// does not name. Programs that go by the directory do not see it, and those
/// that read an archive from its start do. It is looked for where one entry
/// ends and at the start, not in the content of the entries.
fn has_an_entry_beside_its_directory(
    view: &mut FileView,
    mut places: Vec<(u64, u64)>,
    info: &ZipDirectory,
) -> Result<bool> {
    const ENTRY: &[u8] = b"PK\x03\x04";
    places.sort_unstable();
    places.dedup();
    let named: BTreeSet<u64> = places.iter().map(|(at, _)| *at).collect();
    let mut ends = vec![info.prefix];
    for (at, packed) in places {
        let header = view.read_at(at, 30)?;
        let (true, Some(name), Some(extra)) = (
            header.starts_with(ENTRY),
            header.get(26..).and_then(le_u16),
            header.get(28..).and_then(le_u16),
        ) else {
            continue;
        };
        let head = 30 + u64::from(name) + u64::from(extra);
        ends.push(at.saturating_add(head).saturating_add(packed));
    }
    for end in ends {
        // Behind the data can stand its sizes again, in at most 24 bytes.
        for more in [0, 12, 16, 20, 24] {
            let at = end.saturating_add(more);
            if at < info.offset && !named.contains(&at) && view.read_at(at, 4)?.starts_with(ENTRY) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// An octal field or a positive GNU base-256 number in a tar header.
fn octal(field: &[u8]) -> Option<u64> {
    if let Some((&first, rest)) = field.split_first().filter(|(b, _)| **b & 0x80 != 0) {
        if first & 0x40 != 0 {
            return None;
        }
        return rest
            .iter()
            .try_fold(u64::from(first & 0x7f), |n, b| {
                n.checked_mul(256)?.checked_add(u64::from(*b))
            })
            .filter(|n| *n <= i64::MAX as u64);
    }
    let digits: String = field
        .iter()
        .skip_while(|b| **b == b' ')
        .take_while(|b| **b != 0 && **b != b' ')
        .map(|b| char::from(*b))
        .collect();
    if digits.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(&digits, 8).ok()
}

/// What the extended header records before an entry say of it (POSIX, the
/// pax interchange format). A record is its length, a space, a key, an equals
/// sign, a value and a line end; the length counts all of it.
#[derive(Debug, Default)]
struct TarRecords {
    name: Option<String>,
    /// The target of a link
    link: Option<String>,
    size: Option<u64>,
    /// The entry holds a map of the parts of a sparse file, not the file
    sparse: bool,
}

impl TarRecords {
    /// Read the records of one extended header. Returns whether all of it
    /// was understood.
    fn read(&mut self, body: &[u8]) -> bool {
        let mut rest = body;
        while !rest.is_empty() {
            let Some(space) = rest.iter().take(20).position(|b| *b == b' ') else {
                return false;
            };
            let length = rest
                .get(..space)
                .and_then(|digits| std::str::from_utf8(digits).ok())
                .and_then(|digits| digits.parse::<usize>().ok());
            let Some(record) = length.and_then(|n| rest.get(space + 1..n)) else {
                return false;
            };
            rest = rest.get(space + 1 + record.len()..).unwrap_or(&[]);
            let record = record.strip_suffix(b"\n").unwrap_or(record);
            let Some(equals) = record.iter().position(|b| *b == b'=') else {
                return false;
            };
            let value = record.get(equals + 1..).unwrap_or(&[]);
            match record.get(..equals).unwrap_or(&[]) {
                b"path" => self.name = Some(label(value)),
                b"linkpath" => self.link = Some(label(value)),
                b"GNU.sparse.name" => {
                    self.name = Some(label(value));
                    self.sparse = true;
                }
                b"size" => {
                    self.size = std::str::from_utf8(value).ok().and_then(|v| v.parse().ok());
                    if self.size.is_none() {
                        return false;
                    }
                }
                key if key.starts_with(b"GNU.sparse.") => self.sparse = true,
                _ => {}
            }
        }
        true
    }
}

/// Whether a block of 512 bytes is the header of a tar entry: it has the
/// mark `ustar`, or it is one of the format of Unix version 7, which has no
/// mark (`tar --format=v7`). That one has a name, zero bytes where the mark
/// would stand, and the sum of its bytes as an octal number, with the field
/// of the sum itself taken as spaces.
fn tar_header(block: &[u8]) -> bool {
    if block.get(257..262) == Some(b"ustar") {
        return true;
    }
    let Some(sum) = block.get(148..156) else {
        return false;
    };
    if block.first().is_none_or(|b| *b == 0)
        || !sum.iter().any(|b| (b'0'..=b'7').contains(b))
        || block
            .get(257..512)
            .is_none_or(|rest| rest.iter().any(|b| *b != 0))
    {
        return false;
    }
    let bytes: u64 = block.iter().map(|b| u64::from(*b)).sum();
    let field: u64 = sum.iter().map(|b| u64::from(*b)).sum();
    octal(sum) == Some(bytes - field + 8 * u64::from(b' '))
}

/// Whether a block of a tar archive can start an entry: it is a header, or
/// it is one of the zero blocks at the end, or the archive ends there.
fn tar_boundary(data: &mut dyn Blocks, at: u64) -> bool {
    match data.get(at, 512) {
        Some(block) => tar_header(block) || block.iter().all(|b| *b == 0),
        None => true,
    }
}

/// The hard links of a tar archive: a second name of a file, without its
/// content. When the archive does not hold that file under its first name,
/// its content was not seen.
#[derive(Debug, Default)]
struct SecondNames {
    /// The names of the entries, each as a number to keep little of them
    names: HashSet<u64>,
    /// The links whose target did not stand before them: name and target
    open: Vec<(u64, u64)>,
}

impl SecondNames {
    /// A name as a number. `./a` and `/a` are the name `a`.
    fn key(name: &str) -> u64 {
        let mut name = name;
        while let Some(rest) = name.strip_prefix("./").or_else(|| name.strip_prefix('/')) {
            name = rest;
        }
        let mut hasher = DefaultHasher::new();
        name.hash(&mut hasher);
        hasher.finish()
    }

    /// One link, by its name and its target.
    fn add(&mut self, name: &str, target: &str) {
        let (name, target) = (Self::key(name), Self::key(target));
        if self.names.contains(&target) {
            self.names.insert(name);
        } else {
            self.open.push((name, target));
        }
    }

    /// How many links lead to nothing in the archive.
    fn without_a_file(mut self) -> usize {
        // A file can stand behind the link to it, and a link behind another.
        // No program writes more than that, and a bound keeps it fast.
        for _ in 0..3 {
            let names = &mut self.names;
            self.open.retain(|(name, target)| {
                let found = names.contains(target);
                if found {
                    names.insert(*name);
                }
                !found
            });
        }
        self.open.len()
    }
}

fn tar(data: &mut dyn Blocks, to: &mut Out<'_>) -> bool {
    let mut second = SecondNames::default();
    let whole = tar_entries(data, to, &mut second);
    for _ in 0..second.without_a_file() {
        to.visit.passed_over(true);
    }
    whole
}

fn tar_entries(data: &mut dyn Blocks, to: &mut Out<'_>, second: &mut SecondNames) -> bool {
    let mut at = 0u64;
    let mut whole = true;
    let mut ended = false;
    let mut records = TarRecords::default();
    while let Some(header) = data
        .get(at, 512)
        .and_then(|block| <[u8; 512]>::try_from(block).ok())
    {
        // Two blocks of zero bytes end the archive. Another one may follow.
        if header.iter().all(|b| *b == 0) {
            ended = true;
            at += 512;
            continue;
        }
        if ended && !tar_header(&header) {
            // Something that is no archive stands behind the end.
            return false;
        }
        ended = false;
        let kind = header.get(156).copied().unwrap_or(0);
        let stated = header.get(124..136).and_then(octal);
        let extended = matches!(kind, b'L' | b'K' | b'x' | b'X' | b'g');
        // The size in an extended header counts for the entry itself, and
        // not for the headers between the two.
        let Some(mut size) = records.size.filter(|_| !extended).or(stated) else {
            return false;
        };
        let mut data_at = at + 512;
        if kind == b'S' && header.get(482).is_some_and(|more| *more != 0) {
            // The map of a sparse file goes on in blocks that the size does
            // not count.
            loop {
                let Some(more) = data.get(data_at, 512) else {
                    return false;
                };
                data_at += 512;
                if more.get(504) == Some(&0) {
                    break;
                }
            }
        }
        // Links, devices and folders have no content, whatever size some
        // writers give them. A link in the pax format may have content.
        let bare = matches!(kind, b'1'..=b'6');
        if bare && size > 0 && tar_boundary(data, data_at) {
            size = 0;
        }
        let Some(next) = size
            .checked_add(511)
            .map(|n| n / 512 * 512)
            .and_then(|padded| data_at.checked_add(padded))
        else {
            return false;
        };
        at = next;
        if extended {
            let body = usize::try_from(size)
                .ok()
                .filter(|_| size <= to.limits.archive_max_entry_bytes)
                .and_then(|length| data.get(data_at, length));
            let Some(body) = body else { return false };
            match kind {
                // A GNU long name: the body is the name of the next entry.
                b'L' => records.name = Some(label(body)),
                // The same for the target of a link.
                b'K' => records.link = Some(label(body)),
                b'x' | b'X' => whole &= records.read(body),
                // What holds for all entries.
                _ => {}
            }
            continue;
        }
        let TarRecords {
            name, link, sparse, ..
        } = std::mem::take(&mut records);
        let name = name.unwrap_or_else(|| {
            // GNU archives keep times where the POSIX format has the prefix.
            let posix = header.get(257..263) == Some(b"ustar\0");
            let prefix = header
                .get(345..500)
                .filter(|_| posix)
                .map(label)
                .unwrap_or_default();
            let base = header.get(..100).map(label).unwrap_or_default();
            if prefix.is_empty() {
                base
            } else {
                format!("{prefix}/{base}")
            }
        });
        match kind {
            // Not examined: the parts of a sparse file, and the rest of a
            // file that starts in another volume.
            b'S' | b'M' => {
                whole = false;
                continue;
            }
            // A volume label, a list of the names in a folder, and access
            // lists: no file.
            b'V' | b'D' | b'A' => continue,
            // A second name of a file. Mostly that file stands in the archive.
            b'1' if size == 0 => {
                let target = link.or_else(|| header.get(157..257).map(label));
                second.add(&name, &target.unwrap_or_default());
                continue;
            }
            b'2'..=b'6' => {
                if kind != b'5' {
                    second.names.insert(SecondNames::key(&name));
                    to.visit.passed_over(kind == b'2');
                }
                // None of them has content.
                whole &= size == 0;
                continue;
            }
            // A regular file, and every type a reader does not know (POSIX,
            // the `typeflag` field).
            _ => {}
        }
        second.names.insert(SecondNames::key(&name));
        if !data.can_hold(data_at, size) {
            // The archive ends inside this entry.
            return false;
        }
        whole &= !sparse;
        match to.file(&name, data, data_at, size) {
            Some(read) => whole &= read,
            None => return false,
        }
    }
    // Without an end mark the archive is cut off. Less than a block may
    // follow the end, and only zero bytes are padding.
    whole && ended && data.rest(at).iter().all(|b| *b == 0)
}

/// Read the header of a gzip member (RFC 1952, 2.3): where its compressed
/// data starts, and the name inside. `None` when it is no such header or is
/// cut short.
fn gzip_header(data: &[u8]) -> Option<(usize, Option<String>)> {
    if !data.starts_with(&[0x1F, 0x8B, 8]) {
        return None;
    }
    let flags = data.get(3).copied()?;
    if flags & 0xE0 != 0 {
        return None;
    }
    let mut at = 10usize;
    if flags & 0x04 != 0 {
        at += 2 + usize::from(le_u16(data.get(at..)?)?);
    }
    let mut inner = None;
    for bit in [0x08u8, 0x10] {
        if flags & bit != 0 {
            let rest = data.get(at..)?;
            let end = rest.iter().position(|b| *b == 0)?;
            if bit == 0x08 {
                inner = rest.get(..end).map(label);
            }
            at += end + 1;
        }
    }
    if flags & 0x02 != 0 {
        at += 2;
    }
    (at <= data.len()).then_some((at, inner))
}

/// The name of what a packed file holds: the name inside, else the file's own
/// name without its ending. Only the last part of a path is used.
fn inner_name(inner: Option<String>, outer: &str) -> String {
    let name = inner.filter(|n| !n.is_empty()).unwrap_or_else(|| {
        let lower = outer.to_ascii_lowercase();
        let endings = [
            (".tgz", ".tar"),
            (".tzst", ".tar"),
            (".gz", ""),
            (".zst", ""),
        ];
        endings
            .into_iter()
            .find(|(ending, _)| lower.ends_with(ending))
            .and_then(|(ending, then)| {
                Some(outer.get(..outer.len() - ending.len())?.to_string() + then)
            })
            .unwrap_or_else(|| "content".to_string())
    });
    name.rsplit(['/', '\\'])
        .next()
        .unwrap_or("content")
        .to_string()
}

/// A gzip file is one or more members, and what they hold is one stream
/// (RFC 1952, 2.2): a key or an archive may be cut over two of them.
fn gzip(
    data: &[u8],
    outer_name: &str,
    limits: &Limits,
    budget: &mut Budget,
    hits: &mut BTreeSet<String>,
    visit: &mut dyn Visitor,
) -> bool {
    let allowed = match take(0, limits, budget, hits) {
        Take::Go(n) => n,
        Take::Skip | Take::Stop => return false,
    };
    let mut inflater = Inflater::new();
    let mut content = Zeroizing::new(Vec::new());
    let mut name = None;
    let mut rest = data;
    let whole = loop {
        // Zero bytes behind the last member are padding.
        if name.is_some() && rest.iter().all(|b| *b == 0) {
            break true;
        }
        let Some((at, inner)) = gzip_header(rest) else {
            break false;
        };
        let stream = rest.get(at..).unwrap_or(&[]);
        let before = content.len();
        match inflater.run(stream, &mut content, allowed, &budget.blocks) {
            Unpacked::Whole(used) => {
                name.get_or_insert_with(|| inner_name(inner, outer_name));
                // The check value and the length follow the data.
                match stream.get(used + 8..) {
                    Some(next) => rest = next,
                    None => break false,
                }
            }
            outcome => {
                let more =
                    passes_by(kind(&content)) || before == 0 && goes_on(&content, limits, budget);
                if outcome == Unpacked::TooLarge && more {
                    return again(Kind::Gzip, outer_name, data, limits, budget, hits, visit);
                }
                // What the members before this one hold is whole.
                let made = match outcome {
                    Unpacked::TooLarge => allowed,
                    _ => content.len() as u64,
                };
                if outcome != Unpacked::Damaged {
                    hits.insert(hit::ARCHIVE_BYTES.to_string());
                }
                let made = made.saturating_sub(before as u64);
                budget.bytes = budget.bytes.saturating_sub(made);
                content.truncate(before);
                break false;
            }
        }
    };
    budget.bytes = budget.bytes.saturating_sub(content.len() as u64);
    if let Some(name) = name {
        visit.file(&name, std::mem::take(&mut *content), budget);
    }
    whole
}

/// A file packed with Zstandard is one or more frames, and what they hold is
/// one stream, as in a gzip file (RFC 8878, 3.1).
fn zstandard(
    data: &[u8],
    outer_name: &str,
    limits: &Limits,
    budget: &mut Budget,
    hits: &mut BTreeSet<String>,
    visit: &mut dyn Visitor,
) -> bool {
    let allowed = match take(0, limits, budget, hits) {
        Take::Go(n) => n,
        Take::Skip | Take::Stop => return false,
    };
    let mut packed = data;
    let mut frames = zstd::Zstandard::new(&mut packed, allowed, budget.blocks.clone());
    let mut content = Zeroizing::new(Vec::new());
    let mut piece = Zeroizing::new(vec![0u8; 64 * 1024]);
    while let Ok(n @ 1..) = frames.read(&mut piece) {
        append(&mut content, piece.get(..n).unwrap_or_default());
    }
    if frames.too_large {
        let more =
            passes_by(kind(&content)) || frames.sound == 0 && goes_on(&content, limits, budget);
        if more && !budget.blocks.is_over() {
            return again(
                Kind::Zstandard,
                outer_name,
                data,
                limits,
                budget,
                hits,
                visit,
            );
        }
        hits.insert(hit::ARCHIVE_BYTES.to_string());
    }
    budget.bytes = budget.bytes.saturating_sub(content.len() as u64);
    // What the frames before a damaged one hold is whole.
    if frames.sound > 0 || frames.whole {
        content.truncate(usize::try_from(frames.sound).unwrap_or(usize::MAX));
        let name = inner_name(None, outer_name);
        visit.file(&name, std::mem::take(&mut *content), budget);
    }
    frames.whole
}

/// Unpack a file from its start once more, because the archive in it turned out
/// to be too large to be held: now it passes by.
fn again(
    packed_with: Kind,
    outer_name: &str,
    data: &[u8],
    limits: &Limits,
    budget: &mut Budget,
    hits: &mut BTreeSet<String>,
    visit: &mut dyn Visitor,
) -> bool {
    let before = budget.bytes;
    let mut from = data;
    let whole = unpack(
        packed_with,
        outer_name,
        &mut from,
        limits,
        budget,
        hits,
        visit,
    );
    // The second time may have ended sooner than the first one did.
    budget.unpacked(before, limits.archive_max_entry_bytes);
    whole
}

/// Read a file packed with gzip or Zstandard that is too large to be held in
/// memory, or whose content is. An archive in it passes by; of anything else
/// as much is read as one file may have.
fn unpack(
    packed_with: Kind,
    outer_name: &str,
    packed: &mut dyn Read,
    limits: &Limits,
    budget: &mut Budget,
    hits: &mut BTreeSet<String>,
    visit: &mut dyn Visitor,
) -> bool {
    if !matches!(take(0, limits, budget, hits), Take::Go(_)) {
        return false;
    }
    let before = budget.bytes;
    let blocks = budget.blocks.clone();
    // One byte more shows that the content is larger than what is left.
    let most = before.saturating_add(1);
    let mut content: Box<dyn Unpacks + '_> = if packed_with == Kind::Zstandard {
        Box::new(zstd::Zstandard::new(packed, most, blocks))
    } else {
        Box::new(Unpacking::new(packed, most, blocks))
    };
    let mut start = Zeroizing::new(Vec::with_capacity(CLOSED_START));
    let wanted = CLOSED_START as u64;
    let mut sound = content
        .by_ref()
        .take(wanted)
        .read_to_end(&mut start)
        .is_ok();
    let state = content.state();
    let Some(inner) = state.name else {
        if state.too_large {
            hits.insert(hit::ARCHIVE_BYTES.to_string());
        }
        return false;
    };
    let name = inner_name(inner, outer_name);
    let by = matches!(kind(&start), Some(Kind::Tar | Kind::Cpio));
    let mut to = Out {
        limits,
        budget,
        hits,
        visit,
    };
    sound &= to.open_end(&name, start, &mut content, by);
    let state = content.state();
    budget.unpacked(before, state.made);
    if state.too_large {
        hits.insert(hit::ARCHIVE_BYTES.to_string());
    }
    sound && state.whole
}

/// Like [`entries`], for an archive that passes by once, from the front to the
/// back: tar, cpio, a package of RPM or Debian, or a file packed with gzip or
/// Zstandard. Any other kind is not read.
pub fn passing(
    kind: Kind,
    name: &str,
    content: &mut dyn Read,
    limits: &Limits,
    budget: &mut Budget,
    hits: &mut BTreeSet<String>,
    visit: &mut dyn Visitor,
) -> bool {
    if let Kind::Gzip | Kind::Zstandard = kind {
        return unpack(kind, name, content, limits, budget, hits, visit);
    }
    let mut data = Passing::new(content);
    let mut to = Out {
        limits,
        budget,
        hits,
        visit,
    };
    match kind {
        Kind::Tar => tar(&mut data, &mut to),
        Kind::Cpio => old::cpio(&mut data, &mut to),
        Kind::Rpm => old::rpm(&mut data, &mut to),
        Kind::Debian => debian::read(&mut data, &mut to),
        _ => {
            to.hits.insert(hit::ARCHIVE_BYTES.to_string());
            false
        }
    }
}

/// Call `visit` with the name and content of every file in an archive.
/// Returns whether the whole archive was read.
///
/// # Errors
///
/// When the archive file itself cannot be read.
pub fn entries(
    view: &mut FileView,
    kind: Kind,
    limits: &Limits,
    budget: &mut Budget,
    hits: &mut BTreeSet<String>,
    visit: &mut dyn Visitor,
) -> Result<bool> {
    match kind {
        Kind::Zip => zip(view, limits, budget, hits, visit),
        Kind::Disk => disk::read(view, limits, budget, hits, visit),
        Kind::Electron => electron::read(view, limits, budget, hits, visit),
        Kind::Ar => ar::read(view, false, limits, budget, hits, visit),
        Kind::Behind => behind::read(view, limits, budget, hits, visit),
        _ => {
            let name = view.name().to_string();
            if view.size() > limits.max_file_bytes {
                // Larger than what is read whole.
                let mut content = FromStart::new(view);
                return Ok(passing(
                    kind,
                    &name,
                    &mut content,
                    limits,
                    budget,
                    hits,
                    visit,
                ));
            }
            let Some(data) = view.full(limits.max_file_bytes)? else {
                hits.insert(hit::ARCHIVE_BYTES.to_string());
                return Ok(false);
            };
            let mut to = Out {
                limits,
                budget,
                hits,
                visit,
            };
            Ok(match kind {
                Kind::Tar => tar(&mut Held(data), &mut to),
                Kind::Gzip => gzip(data, &name, limits, budget, hits, visit),
                Kind::Zstandard => zstandard(data, &name, limits, budget, hits, visit),
                Kind::Compress => old::compressed(data, &name, &mut to),
                Kind::Cpio => old::cpio(&mut Held(data), &mut to),
                Kind::Rpm => old::rpm(&mut Held(data), &mut to),
                Kind::Debian => debian::read(&mut Held(data), &mut to),
                _ => old::cabinet(data, &mut to),
            })
        }
    }
}

#[cfg(test)]
pub(crate) mod testing {
    //! Archives built by code, for the tests of this module and of the scan.

    /// A ZIP archive of stored (not compressed) entries.
    pub(crate) fn zip_stored(entries: &[(&str, &[u8])]) -> Vec<u8> {
        zip_with(entries, 0, |data| data.to_vec())
    }

    /// A ZIP archive of DEFLATE entries.
    pub(crate) fn zip_deflated(entries: &[(&str, &[u8])]) -> Vec<u8> {
        zip_with(entries, 8, |data| {
            miniz_oxide::deflate::compress_to_vec(data, 6)
        })
    }

    pub(crate) fn zip_with(
        entries: &[(&str, &[u8])],
        method: u16,
        pack: impl Fn(&[u8]) -> Vec<u8>,
    ) -> Vec<u8> {
        let mut file = Vec::new();
        let mut directory = Vec::new();
        for (name, data) in entries {
            let packed = pack(data);
            let offset = u32::try_from(file.len()).unwrap();
            let sizes = [
                u32::try_from(packed.len()).unwrap().to_le_bytes(),
                u32::try_from(data.len()).unwrap().to_le_bytes(),
            ];
            let name_len = u16::try_from(name.len()).unwrap().to_le_bytes();
            file.extend_from_slice(b"PK\x03\x04\x14\x00\x00\x00");
            file.extend_from_slice(&method.to_le_bytes());
            file.extend_from_slice(&[0u8; 8]);
            file.extend_from_slice(&sizes[0]);
            file.extend_from_slice(&sizes[1]);
            file.extend_from_slice(&name_len);
            file.extend_from_slice(&[0, 0]);
            file.extend_from_slice(name.as_bytes());
            file.extend_from_slice(&packed);
            directory.extend_from_slice(b"PK\x01\x02\x14\x00\x14\x00\x00\x00");
            directory.extend_from_slice(&method.to_le_bytes());
            directory.extend_from_slice(&[0u8; 8]);
            directory.extend_from_slice(&sizes[0]);
            directory.extend_from_slice(&sizes[1]);
            directory.extend_from_slice(&name_len);
            directory.extend_from_slice(&[0u8; 12]);
            directory.extend_from_slice(&offset.to_le_bytes());
            directory.extend_from_slice(name.as_bytes());
        }
        let start = u32::try_from(file.len()).unwrap();
        let count = u16::try_from(entries.len()).unwrap().to_le_bytes();
        file.extend_from_slice(&directory);
        file.extend_from_slice(b"PK\x05\x06\x00\x00\x00\x00");
        file.extend_from_slice(&count);
        file.extend_from_slice(&count);
        file.extend_from_slice(&u32::try_from(directory.len()).unwrap().to_le_bytes());
        file.extend_from_slice(&start.to_le_bytes());
        file.extend_from_slice(&[0, 0]);
        file
    }

    /// A tar archive of regular files.
    pub(crate) fn tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut file = Vec::new();
        for (name, data) in entries {
            let mut header = [0u8; 512];
            header[..name.len()].copy_from_slice(name.as_bytes());
            header[100..107].copy_from_slice(b"0000644");
            let size = format!("{:011o}", data.len());
            header[124..135].copy_from_slice(size.as_bytes());
            header[156] = b'0';
            header[257..262].copy_from_slice(b"ustar");
            file.extend_from_slice(&header);
            file.extend_from_slice(data);
            file.resize(file.len().div_ceil(512) * 512, 0);
        }
        file.extend_from_slice(&[0u8; 1024]);
        file
    }

    /// A Debian package with these members behind its version.
    pub(crate) fn debian(members: &[(&str, &[u8])]) -> Vec<u8> {
        let mut file = b"!<arch>\n".to_vec();
        let version = ("debian-binary", b"2.0\n".as_slice());
        for (name, content) in [version].iter().chain(members) {
            let size = content.len();
            let head = format!(
                "{name:<16}{:<12}{:<6}{:<6}{:<8}{size:<10}`\n",
                0, 0, 0, 100_644
            );
            file.extend_from_slice(head.as_bytes());
            file.extend_from_slice(content);
            if size % 2 == 1 {
                file.push(b'\n');
            }
        }
        file
    }

    /// Bytes that are no text and that no program packs well.
    pub(crate) fn filler(length: usize) -> Vec<u8> {
        let mut state = 7u32;
        let mut next = || {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            state.to_be_bytes()[1]
        };
        (0..length).map(|_| next()).collect()
    }

    /// A frame of Zstandard around some content, which is not compressed.
    pub(crate) fn zstandard(content: &[u8]) -> Vec<u8> {
        super::zstd::stored(content)
    }

    /// A gzip file around some content, with or without a name inside.
    pub(crate) fn gzip(inner_name: Option<&str>, content: &[u8]) -> Vec<u8> {
        let stream = miniz_oxide::deflate::compress_to_vec(content, 6);
        gzip_of(inner_name, &stream)
    }

    /// The same around a stream that was packed already.
    pub(crate) fn gzip_of(inner_name: Option<&str>, stream: &[u8]) -> Vec<u8> {
        let mut file = vec![
            0x1F,
            0x8B,
            8,
            if inner_name.is_some() { 0x08 } else { 0 },
            0,
            0,
            0,
            0,
            0,
            3,
        ];
        if let Some(name) = inner_name {
            file.extend_from_slice(name.as_bytes());
            file.push(0);
        }
        file.extend_from_slice(stream);
        file.extend_from_slice(&[0u8; 8]);
        file
    }
}

#[cfg(test)]
mod tests {
    use super::old::tests::newc as old_cpio;
    use super::testing::{filler, gzip as make_gzip, tar as make_tar, zip_deflated, zip_stored};
    use super::*;

    /// The entries seen, whether the archive was read whole, and the limits reached.
    type Listed = (Vec<(String, Vec<u8>)>, bool, BTreeSet<String>);

    /// A tar or cpio file is read in both ways, and both have to give the same.
    fn list(name: &str, bytes: &[u8], limits: &Limits) -> Listed {
        let held = list_held(name, bytes, limits);
        if matches!(kind(bytes), Some(Kind::Tar | Kind::Cpio)) {
            assert_eq!(held, list_passing(name, bytes, limits), "passing by");
        }
        held
    }

    fn list_held(name: &str, bytes: &[u8], limits: &Limits) -> Listed {
        let mut view = FileView::from_bytes(name, bytes.to_vec(), limits);
        let kind = kind(view.head()).expect("an archive");
        let mut budget = Budget::new(limits);
        let mut hits = BTreeSet::new();
        let mut seen = Vec::new();
        let complete = entries(
            &mut view,
            kind,
            limits,
            &mut budget,
            &mut hits,
            &mut |n: &str, b: Vec<u8>| {
                seen.push((n.to_string(), b));
            },
        )
        .unwrap();
        (seen, complete, hits)
    }

    /// Gives what it holds in pieces of changing size.
    struct Dribble<'a>(&'a [u8], usize);

    impl Read for Dribble<'_> {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            self.1 = self.1 * 5 % 1_499 + 1;
            let n = self.1.min(out.len()).min(self.0.len());
            let (now, later) = self.0.split_at(n);
            out[..n].copy_from_slice(now);
            self.0 = later;
            Ok(n)
        }
    }

    /// The same archive, read while it passes by.
    fn list_passing(name: &str, bytes: &[u8], limits: &Limits) -> Listed {
        /// Reads the tar file that a packed file holds as well.
        struct Taker<'l> {
            limits: &'l Limits,
            packed: bool,
            seen: Vec<(String, Vec<u8>)>,
            whole: bool,
            hits: BTreeSet<String>,
        }
        impl Visitor for Taker<'_> {
            fn file(&mut self, name: &str, content: Vec<u8>, _: &mut Budget) {
                self.seen.push((name.to_string(), content));
            }
            fn large(&mut self, name: &str, content: &mut dyn Read, budget: &mut Budget) -> bool {
                let mut held = Vec::new();
                self.whole &= content.read_to_end(&mut held).is_ok();
                match kind(&held) {
                    Some(Kind::Tar | Kind::Cpio) if self.packed => {
                        let (inside, whole, hits) = list(name, &held, self.limits);
                        self.seen.extend(inside);
                        self.whole &= whole;
                        self.hits.extend(hits);
                        budget.entries > 0
                    }
                    Some(Kind::Tar | Kind::Cpio | Kind::Gzip | Kind::Zstandard) => {
                        self.seen.push((name.to_string(), held));
                        true
                    }
                    _ => false,
                }
            }
        }
        let outer = kind(bytes).expect("an archive");
        let mut taker = Taker {
            limits,
            packed: matches!(outer, Kind::Gzip | Kind::Zstandard),
            seen: Vec::new(),
            whole: true,
            hits: BTreeSet::new(),
        };
        let mut hits = BTreeSet::new();
        let whole = passing(
            outer,
            name,
            &mut Dribble(bytes, 3),
            limits,
            &mut Budget::new(limits),
            &mut hits,
            &mut taker,
        );
        hits.extend(taker.hits);
        (taker.seen, whole && taker.whole, hits)
    }

    #[test]
    fn an_archive_that_passes_by_gives_the_same_as_one_that_is_held() {
        let limits = Limits::default();
        let bodies: Vec<Vec<u8>> = [0usize, 1, 511, 512, 513, 5_000, 70_000]
            .iter()
            .map(|n| (0..*n).map(|i| (i * 7 % 251) as u8).collect())
            .collect();
        let long = format!("{}/name", "folder/".repeat(13));
        let mut files: Vec<(String, &[u8])> = bodies
            .iter()
            .enumerate()
            .map(|(i, body)| (format!("d/{i}"), body.as_slice()))
            .collect();
        files.push((long, b"long name"));
        let borrowed: Vec<(&str, &[u8])> = files.iter().map(|(n, b)| (n.as_str(), *b)).collect();
        let whole = make_tar(&borrowed);
        assert_eq!(list("a.tar", &whole, &limits).0.len(), 8);
        let mut cases = vec![whole.clone()];
        // Cut at every kind of place, and with bytes behind the end.
        cases.extend(
            (0..whole.len())
                .step_by(211)
                .skip(3)
                .map(|n| whole[..n].to_vec()),
        );
        for more in [&[0u8; 100][..], &[0u8; 1024], b"FILLER", &[b'F'; 600]] {
            cases.push([whole.as_slice(), more].concat());
        }
        for case in &cases {
            // It compares the two ways.
            list("a.tar", case, &limits);
        }
    }

    #[test]
    fn a_cpio_file_that_passes_by_gives_the_same_as_one_that_is_held() {
        let limits = Limits::default();
        let bodies: Vec<Vec<u8>> = [0, 1, 3, 4, 511, 5_000].into_iter().map(filler).collect();
        let files: Vec<(String, &[u8])> = bodies
            .iter()
            .enumerate()
            .map(|(i, body)| (format!("d/{i}"), body.as_slice()))
            .collect();
        let borrowed: Vec<(&str, &[u8])> = files.iter().map(|(n, b)| (n.as_str(), *b)).collect();
        let whole = old_cpio(&borrowed);
        assert_eq!(list("a.cpio", &whole, &limits).0.len(), 6);
        let mut cases = vec![whole.clone()];
        cases.extend(
            (0..whole.len())
                .step_by(97)
                .skip(2)
                .map(|n| whole[..n].to_vec()),
        );
        // Padding, a second archive, a packed one and something else behind it.
        for more in [
            vec![0u8; 700],
            [vec![0u8; 512], whole.clone()].concat(),
            [vec![0u8; 3], make_gzip(None, &whole)].concat(),
            make_tar(&[("late", b"content")]),
            b"FILLER".to_vec(),
        ] {
            cases.push([whole.as_slice(), &more].concat());
        }
        for case in &cases {
            // It compares the two ways.
            list("a.cpio", case, &limits);
        }
    }

    /// As a rule 1,000 bytes of a file are held, and 50,000 where there is
    /// room for them.
    fn narrow() -> Limits {
        Limits {
            archive_max_entry_bytes: 1_000,
            archive_max_large_bytes: 50_000,
            ..Limits::default()
        }
    }

    #[test]
    fn a_large_file_is_handed_on_whole_while_there_is_room_for_it() {
        type Pack = fn(&[(&str, &[u8])]) -> Vec<u8>;
        let packs: [(&str, Pack); 5] = [
            ("a.tar", make_tar),
            ("a.zip", zip_stored),
            ("b.zip", zip_deflated),
            ("a.cpio", old_cpio),
            ("a.asar", electron::example),
        ];
        let contents =
            |seen: &[(String, Vec<u8>)]| seen.iter().map(|(_, c)| c.clone()).collect::<Vec<_>>();
        for (name, pack) in packs {
            let large = filler(20_000);
            let (seen, whole, hits) = list(
                name,
                &pack(&[("large", &large), ("small", b"small"), ("second", &large)]),
                &narrow(),
            );
            assert!(whole && hits.is_empty(), "{name}: {hits:?}");
            assert!(
                contents(&seen) == [large.clone(), b"small".to_vec(), large],
                "{name}"
            );
            let (seen, whole, hits) = list(
                name,
                &pack(&[("large", &filler(50_001)), ("small", b"small")]),
                &narrow(),
            );
            assert!(!whole && hits.contains(hit::ARCHIVE_BYTES), "{name}");
            assert_eq!(contents(&seen), [b"small".to_vec()], "{name}");
        }
    }

    /// The size of what a packed file holds is not known before it is unpacked.
    #[test]
    fn the_large_content_of_a_packed_file_is_handed_on_when_it_is_no_text() {
        type Pack = fn(&[u8]) -> Vec<u8>;
        let packs: [(&str, Pack); 2] = [
            ("a.gz", |content| make_gzip(None, content)),
            ("a.zst", testing::zstandard),
        ];
        for (name, pack) in packs {
            for way in [list_held, list_passing] {
                let content = filler(30_000);
                let (seen, whole, hits) = way(name, &pack(&content), &narrow());
                assert!(whole && hits.is_empty(), "{name}: {hits:?}");
                assert!(seen.len() == 1 && seen[0].1 == content, "{name}");
                for content in [filler(50_001), b"a line of text\n".repeat(200)] {
                    let (seen, whole, hits) = way(name, &pack(&content), &narrow());
                    assert!(!whole && hits.contains(hit::ARCHIVE_BYTES), "{name}");
                    assert!(seen.is_empty(), "{name}");
                }
            }
        }
    }

    /// The memory holds such a content once. A buffer that doubles would have
    /// room for much that never comes.
    #[test]
    fn the_large_content_of_a_packed_file_takes_no_more_room_than_it_needs() {
        let content = filler(30_000);
        for (name, packed) in [
            ("a.gz", make_gzip(None, &content)),
            ("a.zst", testing::zstandard(&content)),
            ("a.Z", super::old::tests::pack(&content, 16)),
        ] {
            let (seen, whole, _) = list_held(name, &packed, &narrow());
            assert!(whole && seen[0].1 == content, "{name}");
            let room = seen[0].1.capacity();
            assert!(room <= 31_000, "{name}: {room} bytes");
        }
    }

    /// The first entry of a ZIP archive says that it unpacks to `size` bytes.
    fn stating(mut archive: Vec<u8>, size: u32) -> Vec<u8> {
        for (mark, at) in [(b"PK\x03\x04", 22), (b"PK\x01\x02", 24)] {
            let at = at + archive.windows(4).position(|four| four == mark).unwrap();
            archive[at..at + 4].copy_from_slice(&size.to_le_bytes());
        }
        archive
    }

    /// The room for a large entry was looked at by the size that it states. One
    /// that holds more does not get more.
    #[test]
    fn a_large_zip_entry_has_no_more_room_than_it_states() {
        let content = filler(3_000);
        for (size, all) in [(3_000, true), (2_999, false), (1_001, false)] {
            let archive = zip_deflated(&[("a", &content), ("b", b"next")]);
            let (seen, whole, hits) = list("a.zip", &stating(archive, size), &narrow());
            assert_eq!(whole, all, "{size}");
            assert_eq!(hits.contains(hit::ARCHIVE_BYTES), !all, "{size}");
            assert_eq!(seen.len(), if all { 2 } else { 1 }, "{size}");
            assert_eq!(seen.last().unwrap().0, "b", "{size}");
        }
    }

    /// The directory of a ZIP archive can state any size. Room for all of it is
    /// made when a usual size of it has come, and not before.
    #[test]
    fn a_size_that_a_zip_archive_only_states_takes_no_memory() {
        let content = filler(900);
        let archive = stating(zip_deflated(&[("a", &content)]), 20_000);
        let (seen, whole, _) = list("a.zip", &archive, &narrow());
        assert!(!whole && seen[0].1 == content);
        let room = seen[0].1.capacity();
        assert!(room < 2_000, "{room} bytes");
    }

    /// No more than 1,000 bytes are reserved for a file that states a size of
    /// thousands and has them not.
    #[test]
    fn a_large_file_that_is_cut_off_is_not_handed_on() {
        for (name, whole) in [
            (
                "a.tar",
                make_tar(&[("a", b"first"), ("b", &filler(20_000))]),
            ),
            (
                "a.cpio",
                old_cpio(&[("a", b"first"), ("b", &filler(20_000))]),
            ),
        ] {
            for kept in [900, 5_000, 20_000] {
                let (seen, complete, _) = list(name, &whole[..kept], &narrow());
                assert_eq!(seen, [("a".to_string(), b"first".to_vec())], "{name}");
                assert!(!complete, "{name}");
            }
        }
    }

    #[test]
    fn a_packed_file_that_passes_by_gives_the_same_as_one_that_is_held() {
        let limits = Limits::default();
        let inside = make_tar(&[("a", &[7u8; 90_000]), ("b", b"second")]);
        let one = make_gzip(Some("in.tar"), &inside);
        let text = make_gzip(None, b"filler text");
        let parts = [
            make_gzip(None, &inside[..70_000]),
            make_gzip(None, &inside[70_000..]),
        ]
        .concat();
        let mut cases = vec![one.clone(), text.clone(), parts.clone()];
        for more in [&[0u8; 9][..], &[0u8; 100_000], b"FILLER"] {
            cases.push([one.as_slice(), more].concat());
            cases.push([text.as_slice(), more].concat());
        }
        for whole in [&one, &text, &parts] {
            cases.extend((20..whole.len()).step_by(37).map(|n| whole[..n].to_vec()));
            let mut damaged = whole.to_vec();
            let middle = damaged.len() / 2;
            damaged[middle] ^= 0x55;
            cases.push(damaged);
        }
        for case in &cases {
            let (held, all, _) = list("x.gz", case, &limits);
            let (passed, passed_all, _) = list_passing("x.gz", case, &limits);
            assert_eq!(all, passed_all, "{} bytes", case.len());
            // Held in memory, the content is one file; passing by, a tar file
            // in it is taken apart at once.
            let (held, whole) = match held.first() {
                Some((name, content)) if kind(content) == Some(Kind::Tar) => {
                    let (inside, whole, _) = list(name, content, &limits);
                    (inside, whole)
                }
                _ => (held, true),
            };
            if all && whole {
                assert_eq!(held, passed, "{} bytes", case.len());
            }
        }
    }

    #[test]
    fn a_packed_file_cannot_pass_by_without_end() {
        // 64 MiB of zero bytes in one entry, in a file of 64 KiB.
        let mut limits = Limits::default();
        let bomb = make_gzip(None, &make_tar(&[("zeros", &vec![0u8; 64 << 20])]));
        limits.archive_max_entry_bytes = 1 << 20;
        limits.archive_max_total_bytes = 4 << 20;
        let mut read = 0u64;
        struct Count<'c>(&'c mut u64);
        impl Visitor for Count<'_> {
            fn file(&mut self, _: &str, _: Vec<u8>, _: &mut Budget) {}
            fn large(&mut self, _: &str, content: &mut dyn Read, _: &mut Budget) -> bool {
                let mut piece = [0u8; 4096];
                while let Ok(n @ 1..) = content.read(&mut piece) {
                    *self.0 += n as u64;
                }
                true
            }
        }
        let mut hits = BTreeSet::new();
        assert!(!passing(
            Kind::Gzip,
            "x.gz",
            &mut bomb.as_slice(),
            &limits,
            &mut Budget::new(&limits),
            &mut hits,
            &mut Count(&mut read),
        ));
        // One byte more shows that there is more than is allowed.
        assert!(read <= (4 << 20) + 1, "{read}");
        assert!(hits.contains(hit::ARCHIVE_BYTES));
        // A file on disk that is too large to be held may unpack to more.
        let large = Budget::of_size(&limits, 1 << 40);
        assert!(large.bytes > 1 << 40 && large.entries > limits.archive_max_entries);
        assert_eq!(
            Budget::of_size(&limits, 100).bytes,
            limits.archive_max_total_bytes
        );
    }

    #[test]
    fn archives_that_are_not_opened_are_known_by_their_first_bytes() {
        for (head, kind) in [
            (&b"MSCF\0\0\0\0\x10"[..], Some("cabinet (LZX or Quantum)")),
            (b"\x20\x10-lh5-", Some("LHA")),
            (b"\x20\x10-lzs-", Some("LHA")),
            (b"!<arch>\ndebian-binary   ", Some("Debian package")),
            // A library of object files, a text, a number.
            (b"!<arch>\n/               ", None),
            (b"0707 is a number", None),
            (b"\x1F\x9D\x00", None),
            (b"MSCF is a format", None),
            (b"a -lh5 option", None),
        ] {
            assert_eq!(not_opened(head), kind, "{head:?}");
        }
    }

    #[test]
    fn kinds_are_told_by_the_first_bytes() {
        assert_eq!(kind(b"PK\x03\x04rest"), Some(Kind::Zip));
        assert_eq!(kind(&[0x1F, 0x8B, 8, 0]), Some(Kind::Gzip));
        assert_eq!(kind(&make_tar(&[("a", b"x")])), Some(Kind::Tar));
        assert_eq!(kind(b"plain text"), None);
        assert_eq!(kind(b""), None);
    }

    #[test]
    fn repair_archive_limits_expansion_and_keeps_normal_entries() {
        let limits = Limits::default();
        let budget = Budget::of_size(&limits, 3_100_000);
        assert!(budget.bytes <= 100_000_000);
        let data = vec![b'j'; 5 << 20];
        let archive = zip_deflated(&[("big.json", &data), ("ok.class", b"filler")]);
        let (seen, complete, hits) = list("x.jar", &archive, &limits);
        assert!(!complete && hits.contains(hit::ARCHIVE_BYTES));
        assert_eq!(seen, [("ok.class".to_string(), b"filler".to_vec())]);
        let normal = zip_deflated(&[("small.class", &data[..1000])]);
        assert!(list("n.jar", &normal, &limits).1);
    }

    #[test]
    fn zip_entries_stored_and_compressed() {
        let limits = Limits::default();
        let data = vec![b'k'; 5000];
        for archive in [
            zip_stored(&[("a/key.pem", &data), ("b.txt", b"hello")]),
            zip_deflated(&[("a/key.pem", &data), ("b.txt", b"hello")]),
        ] {
            let (seen, complete, hits) = list("x.zip", &archive, &limits);
            assert!(complete);
            assert!(hits.is_empty());
            assert_eq!(seen.len(), 2);
            assert_eq!(seen[0], ("a/key.pem".to_string(), data.clone()));
            assert_eq!(seen[1], ("b.txt".to_string(), b"hello".to_vec()));
        }
    }

    #[test]
    fn repair_formats_binary_tar_size_keeps_the_member_after_it() {
        let mut tar = make_tar(&[("first", b"x"), ("nginx.conf", b"ssl_protocols TLSv1;\n")]);
        tar[124..136].fill(0);
        tar[124] = 0x80;
        tar[135] = 1;
        let (seen, complete, _) = list("a.tar", &tar, &Limits::default());
        assert!(complete);
        assert_eq!(seen[1].0, "nginx.conf");
        let mut size = [0u8; 12];
        size[0] = 0x80;
        size[7] = 2;
        assert_eq!(octal(&size), Some(8 << 30));
        size[4] = 0x80;
        assert_eq!(octal(&size), None);
        tar[124..136].fill(0xff);
        assert!(!list("a.tar", &tar, &Limits::default()).1);
    }

    #[test]
    fn repair_formats_zip_directory_is_read_beyond_the_file_limit() {
        let mut jar = vec![0u8; (32 << 20) + 1];
        jar.extend(zip_stored(&[("nginx.conf", b"ssl_protocols SSLv3;\n")]));
        let limits = Limits::default();
        let mut view = FileView::from_bytes("large.jar", jar, &limits);
        let mut files = Vec::new();
        assert!(entries(
            &mut view,
            Kind::Zip,
            &limits,
            &mut Budget::new(&limits),
            &mut BTreeSet::new(),
            &mut |s: &str, _: Vec<u8>| files.push(s.to_string())
        )
        .unwrap());
        assert_eq!(files, ["nginx.conf"]);
    }

    #[test]
    fn tar_and_gzip() {
        let limits = Limits::default();
        let archive = make_tar(&[("etc/key.pem", b"one"), ("etc/other.txt", &[b'z'; 600])]);
        let (seen, complete, _) = list("x.tar", &archive, &limits);
        assert!(complete);
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[0], ("etc/key.pem".to_string(), b"one".to_vec()));
        assert_eq!(seen[1].1.len(), 600);
        let (seen, complete, _) = list("backup.tgz", &make_gzip(None, &archive), &limits);
        assert!(complete);
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].0, "backup.tar");
        assert_eq!(seen[0].1, archive);
        let (seen, _, _) = list(
            "x.gz",
            &make_gzip(Some("dir/inner name.txt"), b"data"),
            &limits,
        );
        assert_eq!(seen[0], ("inner name.txt".to_string(), b"data".to_vec()));
    }

    #[test]
    fn gzip_members_are_one_file_and_garbage_after_them_is_reported() {
        let limits = Limits::default();
        let mut data = make_gzip(Some("a"), b"one");
        data.extend(make_gzip(Some("b"), b"two"));
        // RFC 1952, section 2.2: the members "simply appear one after another
        // in the file". What they hold is one stream, named by the first.
        let (seen, whole, _) = list("x.gz", &data, &limits);
        assert_eq!(seen, vec![("a".to_string(), b"onetwo".to_vec())]);
        assert!(whole);
        // Zero bytes after the last member are padding, not content.
        let mut padded = data.clone();
        padded.extend([0u8; 700]);
        assert!(list("x.gz", &padded, &limits).1);
        // Anything else is not read, and what stands before it is kept.
        for tail in [&[1u8][..], &[0, 0, 7], &[0x1F, 0x8B, 8]] {
            let mut garbage = data.clone();
            garbage.extend(tail);
            let (seen, whole, hits) = list("x.gz", &garbage, &limits);
            assert_eq!(seen.len(), 1, "{tail:?}");
            assert_eq!(seen[0].1, b"onetwo", "{tail:?}");
            assert!(!whole, "{tail:?}");
            assert!(hits.is_empty(), "{tail:?}");
        }
    }

    #[test]
    fn a_tar_cut_over_gzip_members_gives_every_file() {
        let limits = Limits::default();
        let archive = make_tar(&[("a.pem", &[b'k'; 900]), ("b.pem", b"second")]);
        let mut packed = Vec::new();
        for part in archive.chunks(700) {
            packed.extend(make_gzip(None, part));
        }
        // The empty member that block-wise writers put at the end.
        packed.extend(make_gzip(None, b""));
        let (seen, whole, _) = list("backup.tar.gz", &packed, &limits);
        assert!(whole);
        assert_eq!(seen, vec![("backup.tar".to_string(), archive)]);
    }

    #[test]
    fn many_empty_gzip_members_do_not_hold_the_scan_up() {
        let one = make_gzip(None, b"");
        let data = one.repeat(200_000);
        let start = crate::worktime::used();
        let (seen, whole, _) = list("many.gz", &data, &Limits::default());
        let took = crate::worktime::used() - start;
        assert_eq!(seen.len(), 1);
        assert!(whole);
        assert!(took.as_secs() < 20, "{took:?}");
    }

    #[test]
    fn damaged_data_is_not_called_a_limit() {
        let limits = Limits::default();
        let mut broken = make_gzip(None, &[b'x'; 4000]);
        let end = broken.len();
        broken[12..end].fill(0xFF);
        let (seen, whole, hits) = list("broken.gz", &broken, &limits);
        assert!(seen.is_empty());
        assert!(!whole);
        assert!(hits.is_empty(), "{hits:?}");
        let mut zip = zip_deflated(&[("a", &[b'x'; 4000]), ("b", b"good")]);
        zip[31..36].fill(0xFF);
        let (seen, whole, hits) = list("broken.zip", &zip, &limits);
        assert_eq!(seen, vec![("b".to_string(), b"good".to_vec())]);
        assert!(!whole);
        assert!(hits.is_empty(), "{hits:?}");
    }

    #[test]
    fn a_zip_entry_that_the_directory_does_not_name_is_said() {
        let limits = Limits::default();
        let whole = zip_stored(&[("a.txt", b"one"), ("key.pem", b"two"), ("b.txt", b"three")]);
        let (seen, complete, _) = list("a.zip", &whole, &limits);
        assert_eq!((seen.len(), complete), (3, true));
        let end = whole.len() - 22;
        let start = u32::from_le_bytes(whole[end + 16..end + 20].try_into().unwrap()) as usize;
        // Leave each entry out of the directory in turn.
        let mut entries = vec![start];
        while let Some(next) = whole[entries[entries.len() - 1] + 4..end]
            .windows(4)
            .position(|w| w == b"PK\x01\x02")
        {
            entries.push(entries[entries.len() - 1] + 4 + next);
        }
        entries.push(end);
        assert_eq!(entries.len(), 4);
        for left_out in 0..3 {
            let mut file = whole[..entries[left_out]].to_vec();
            file.extend_from_slice(&whole[entries[left_out + 1]..end]);
            let size = (file.len() - start) as u32;
            let mut tail = whole[end..].to_vec();
            tail[8..10].copy_from_slice(&2u16.to_le_bytes());
            tail[10..12].copy_from_slice(&2u16.to_le_bytes());
            tail[12..16].copy_from_slice(&size.to_le_bytes());
            file.extend_from_slice(&tail);
            let (seen, complete, _) = list("a.zip", &file, &limits);
            assert_eq!((seen.len(), complete), (2, false), "{left_out}");
        }
        // An archive that is the content of an entry is no hidden one.
        let outer = zip_stored(&[("in.zip", &whole), ("c.txt", b"x")]);
        assert!(list("a.zip", &outer, &limits).1);
    }

    #[test]
    fn a_zip_with_bytes_after_it_is_still_read() {
        let limits = Limits::default();
        let base = zip_stored(&[("a", b"first"), ("b", b"second")]);
        for (tail, whole) in [
            (&b"\n"[..], true),
            (&b"\r\n"[..], true),
            (&[0u8; 5000][..], true),
            (&b"signature block"[..], false),
        ] {
            let mut data = base.clone();
            data.extend(tail);
            let (seen, complete, _) = list("t.zip", &data, &limits);
            assert_eq!(seen.len(), 2, "{} bytes after", tail.len());
            assert_eq!(complete, whole, "{} bytes after", tail.len());
        }
        // Two archives in one file: the last is read, and the file is not
        // called read whole, because the entries of the first are not.
        let mut two = base.clone();
        two.extend(zip_stored(&[("c", b"third")]));
        let (seen, complete, _) = list("two.zip", &two, &limits);
        assert_eq!(seen, vec![("c".to_string(), b"third".to_vec())]);
        assert!(!complete);
    }

    #[test]
    fn a_local_header_that_differs_from_the_directory_loses_nothing() {
        let limits = Limits::default();
        let base = zip_deflated(&[("key.pem", &[b'k'; 400])]);
        // The bit for UTF-8 names and the one for a data descriptor differ
        // between the two places in archives of real tools.
        for bit in [0x08u8, 0x02] {
            let mut data = base.clone();
            let at = if bit == 0x08 { 7 } else { 6 };
            data[at] |= bit;
            let (seen, complete, _) = list("t.zip", &data, &limits);
            assert_eq!(seen.len(), 1);
            assert!(complete);
        }
        // Another method or another name contradicts the directory: the
        // content is read, and the archive is not called whole.
        for (at, value) in [(8usize, 0u8), (30, b'X')] {
            let mut data = base.clone();
            data[at] = value;
            let (seen, complete, _) = list("t.zip", &data, &limits);
            assert_eq!(seen.len(), 1, "byte {at}");
            assert_eq!(seen[0].1, vec![b'k'; 400], "byte {at}");
            assert!(!complete, "byte {at}");
        }
        // Encrypted by its own header only: not opened, and said.
        let mut data = base.clone();
        data[6] |= 1;
        let (seen, complete, _) = list("t.zip", &data, &limits);
        assert!(seen.is_empty());
        assert!(!complete);
        // Bytes left over behind the compressed stream of an entry.
        let mut data = zip_deflated(&[("a", b"content")]);
        let directory = data.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
        data.splice(directory..directory, *b"pad");
        let directory = directory + 3;
        let packed = u32::from_le_bytes(data[directory + 20..directory + 24].try_into().unwrap());
        data[directory + 20..directory + 24].copy_from_slice(&(packed + 3).to_le_bytes());
        let end = data.len() - 22;
        let start = u32::try_from(directory).unwrap().to_le_bytes();
        data[end + 16..end + 20].copy_from_slice(&start);
        let (seen, complete, hits) = list("t.zip", &data, &limits);
        assert_eq!(seen, vec![("a".to_string(), b"content".to_vec())]);
        assert!(!complete);
        assert!(hits.is_empty());
    }

    #[test]
    fn an_entry_whose_sizes_are_in_the_zip64_field_is_read() {
        let limits = Limits::default();
        let mut data = zip_stored(&[("big.pem", b"content")]);
        let directory = data.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
        // APPNOTE 4.5.3: the field holds, in this order, only the values
        // whose fixed field is all ones.
        for at in [20usize, 24, 42] {
            data[directory + at..directory + at + 4].fill(0xFF);
        }
        let mut field = vec![1u8, 0, 24, 0];
        for value in [7u64, 7, 0] {
            field.extend(value.to_le_bytes());
        }
        let length = u16::try_from(field.len()).unwrap().to_le_bytes();
        data[directory + 30..directory + 32].copy_from_slice(&length);
        let after_name = directory + 46 + 7;
        data.splice(after_name..after_name, field.iter().copied());
        let end = data.len() - 22;
        let size = u32::from_le_bytes(data[end + 12..end + 16].try_into().unwrap()) + 28;
        data[end + 12..end + 16].copy_from_slice(&size.to_le_bytes());
        let (seen, complete, _) = list("z64.zip", &data, &limits);
        assert_eq!(seen, vec![("big.pem".to_string(), b"content".to_vec())]);
        assert!(complete);
        // A field that is cut short gives nothing, and that is said.
        data[directory + 46 + 7 + 2] = 8;
        let (seen, complete, _) = list("z64.zip", &data, &limits);
        assert!(seen.is_empty());
        assert!(!complete);
    }

    #[test]
    fn a_zip64_archive_behind_a_launcher_is_found() {
        let limits = Limits::default();
        let base = zip_stored(&[("a", b"first")]);
        let end = base.len() - 22;
        let size = u32::from_le_bytes(base[end + 12..end + 16].try_into().unwrap());
        let offset = u32::from_le_bytes(base[end + 16..end + 20].try_into().unwrap());
        let mut data = b"#!/bin/sh\nexec java -jar $0\n".to_vec();
        data.extend(&base[..end]);
        // The ZIP64 end record, its locator, and an end record of all ones.
        data.extend(b"PK\x06\x06");
        data.extend(44u64.to_le_bytes());
        data.extend([45, 0, 45, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        for value in [1u64, 1, u64::from(size), u64::from(offset)] {
            data.extend(value.to_le_bytes());
        }
        data.extend(b"PK\x06\x07\0\0\0\0");
        data.extend(u64::try_from(end).unwrap().to_le_bytes());
        data.extend(1u32.to_le_bytes());
        data.extend(b"PK\x05\x06\0\0\0\0");
        data.extend([0xFF; 12]);
        data.extend([0, 0]);
        let mut view = FileView::from_bytes("app", data, &limits);
        assert_eq!(detect(&mut view).unwrap(), Some(Kind::Zip));
        let mut seen = Vec::new();
        let whole = entries(
            &mut view,
            Kind::Zip,
            &limits,
            &mut Budget::new(&limits),
            &mut BTreeSet::new(),
            &mut |n: &str, b: Vec<u8>| seen.push((n.to_string(), b)),
        )
        .unwrap();
        assert_eq!(seen, vec![("a".to_string(), b"first".to_vec())]);
        assert!(whole);
    }

    #[test]
    fn an_archive_at_the_end_of_any_file_is_found() {
        let limits = Limits::default();
        let base = zip_stored(&[("a", b"first")]);
        // No launcher and no name of an archive.
        let mut data = vec![0xCFu8, 0xFA, 0xED, 0xFE, 1, 2, 3];
        data.extend(&base);
        let mut view = FileView::from_bytes("tool.dat", data, &limits);
        assert_eq!(detect(&mut view).unwrap(), Some(Kind::Zip));
        // The mark of an end record alone is no archive.
        let mut data = vec![0xCFu8; 100];
        data.extend(b"PK\x05\x06");
        data.extend([0; 18]);
        let mut view = FileView::from_bytes("tool.dat", data, &limits);
        assert_eq!(detect(&mut view).unwrap(), None);
    }

    #[test]
    fn what_stands_behind_the_end_mark_of_a_tar_is_not_hidden() {
        let limits = Limits::default();
        let first = make_tar(&[("a", b"first")]);
        // Two archives one after the other.
        let mut two = first.clone();
        two.extend(make_tar(&[("b", b"second")]));
        let (seen, whole, _) = list("two.tar", &two, &limits);
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[1], ("b".to_string(), b"second".to_vec()));
        assert!(whole);
        // Zero blocks to the size of a tape record are padding.
        let mut padded = first.clone();
        padded.extend([0u8; 8192]);
        assert!(list("p.tar", &padded, &limits).1);
        // Anything else is said.
        let mut garbage = first;
        garbage.extend([7u8; 600]);
        let (seen, whole, _) = list("g.tar", &garbage, &limits);
        assert_eq!(seen.len(), 1);
        assert!(!whole);
    }

    #[test]
    fn tar_names_and_sizes_of_extended_headers_are_used() {
        let limits = Limits::default();
        let record = |text: &str| {
            // The length counts itself, the space and the line end.
            let mut length = text.len() + 3;
            while format!("{length} {text}\n").len() != length {
                length += 1;
            }
            format!("{length} {text}\n")
        };
        let long = format!("{}/id_ed25519.pub", "folder".repeat(30));
        let header = format!("{}{}", record("mtime=1.5"), record(&format!("path={long}")));
        let mut data = make_tar(&[("PaxHeaders/x", header.as_bytes()), ("cut", b"content")]);
        data[156] = b'x';
        let (seen, whole, _) = list("t.tar", &data, &limits);
        assert_eq!(seen, vec![(long, b"content".to_vec())]);
        assert!(whole);
        // A contiguous file is a file like any other (POSIX, `ustar`).
        let mut data = make_tar(&[("a", b"content")]);
        data[156] = b'7';
        assert_eq!(list("t.tar", &data, &limits).0.len(), 1);
        // The content of a sparse file and of a file that goes on from
        // another volume is not examined, and that is said.
        for kind in *b"SM" {
            let mut data = make_tar(&[("a", b"content"), ("b", b"next")]);
            data[156] = kind;
            let (seen, whole, _) = list("t.tar", &data, &limits);
            assert_eq!(seen.len(), 1);
            assert!(!whole);
        }
    }

    #[test]
    fn a_long_name_keeps_its_end() {
        let name = format!("{}/server.pem", "x".repeat(400));
        let shown = label(name.as_bytes());
        assert!(shown.ends_with("/server.pem"), "{shown}");
        assert!(shown.chars().count() <= 300);
    }

    #[test]
    fn zip_counts_comments_and_failed_inflation_never_hide_an_omission() {
        let limits = Limits::default();
        let base = zip_stored(&[("a", b"first"), ("b", b"second")]);
        let mut fake = base.clone();
        let end = fake.len() - 22;
        fake[end + 20..].copy_from_slice(&22u16.to_le_bytes());
        fake.extend_from_slice(b"PK\x05\x06");
        fake.extend([0; 18]);
        assert_eq!(list("t.zip", &fake, &limits).0.len(), 2);
        let mut wrong = base;
        wrong[end + 10..end + 12].copy_from_slice(&3u16.to_le_bytes());
        assert!(!list("t.zip", &wrong, &limits).1);
        let mut data = zip_deflated(&[("a", &[0; 10000])]);
        let p = data.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
        data[p + 24..p + 28].copy_from_slice(&1u32.to_le_bytes());
        let limits = Limits {
            archive_max_entry_bytes: 1024,
            archive_max_total_bytes: 1024,
            ..Default::default()
        };
        let mut budget = Budget::new(&limits);
        let mut view = FileView::from_bytes("t.zip", data, &limits);
        assert!(!entries(
            &mut view,
            Kind::Zip,
            &limits,
            &mut budget,
            &mut BTreeSet::new(),
            &mut |_: &str, _: Vec<u8>| panic!("over budget")
        )
        .unwrap());
        assert_eq!(budget.bytes, 0);
    }

    #[test]
    fn a_bomb_stops_at_the_limit_and_the_limit_is_recorded() {
        // 8 MiB of zero bytes compress to a few kilobytes.
        let big = vec![0u8; 8 * 1024 * 1024];
        let limits = Limits {
            archive_max_entry_bytes: 1024 * 1024,
            archive_max_large_bytes: 1024 * 1024,
            ..Limits::default()
        };
        let (seen, complete, hits) = list("bomb.gz", &make_gzip(None, &big), &limits);
        assert!(seen.is_empty());
        assert!(!complete);
        assert!(hits.contains(hit::ARCHIVE_BYTES));
        let (seen, complete, hits) = list(
            "bomb.zip",
            &zip_deflated(&[("big", &big), ("small", b"ok")]),
            &limits,
        );
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].0, "small");
        assert!(!complete);
        assert!(hits.contains(hit::ARCHIVE_BYTES));
        // The total of one archive is limited too.
        let limits = Limits {
            archive_max_total_bytes: 1500,
            ..Limits::default()
        };
        let chunk = [b'a'; 1000];
        let (seen, complete, hits) = list(
            "many.zip",
            &zip_stored(&[("1", &chunk), ("2", &chunk), ("3", &chunk)]),
            &limits,
        );
        assert_eq!(seen.len(), 1);
        assert!(!complete);
        assert!(hits.contains(hit::ARCHIVE_BYTES));
    }

    #[test]
    fn the_number_of_entries_is_limited() {
        let limits = Limits {
            archive_max_entries: 2,
            ..Limits::default()
        };
        let (seen, complete, hits) = list(
            "n.zip",
            &zip_stored(&[("1", b"a"), ("2", b"b"), ("3", b"c")]),
            &limits,
        );
        assert_eq!(seen.len(), 2);
        assert!(!complete);
        assert!(hits.contains(hit::ARCHIVE_ENTRIES));
        let (seen, complete, hits) = list(
            "n.tar",
            &make_tar(&[("1", b"a"), ("2", b"b"), ("3", b"c")]),
            &limits,
        );
        assert_eq!(seen.len(), 2);
        assert!(!complete);
        assert!(hits.contains(hit::ARCHIVE_ENTRIES));
    }

    #[test]
    fn zip64_marks_encrypted_entries_and_a_short_directory_are_not_passed_over() {
        let limits = Limits::default();
        let base = zip_stored(&[("a", b"hello"), ("b", b"world")]);
        let directory_at = base.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
        let end_at = base.windows(4).rposition(|w| w == b"PK\x05\x06").unwrap();
        // A ZIP64 mark in the first entry: packed size, unpacked size, local offset.
        for field in [20usize, 24, 42] {
            let mut marked = base.clone();
            marked[directory_at + field..directory_at + field + 4]
                .copy_from_slice(&u32::MAX.to_le_bytes());
            let (_, complete, _) = list("z64.zip", &marked, &limits);
            assert!(!complete, "field {field}");
        }
        // The ZIP64 mark of the entry count in the end record.
        let mut marked = base.clone();
        marked[end_at + 10..end_at + 12].copy_from_slice(&u16::MAX.to_le_bytes());
        let (_, complete, _) = list("z64.zip", &marked, &limits);
        assert!(!complete);
        // An encrypted entry is not opened: the archive is not read whole.
        let mut encrypted = base.clone();
        encrypted[directory_at + 8] |= 1;
        let (seen, complete, _) = list("enc.zip", &encrypted, &limits);
        assert_eq!(seen.len(), 1);
        assert!(!complete);
        // The end record states a directory larger than the entries in it.
        let mut short = base.clone();
        let size = u32::from_le_bytes(short[end_at + 12..end_at + 16].try_into().unwrap());
        short[end_at + 12..end_at + 16].copy_from_slice(&(size + 10).to_le_bytes());
        let (_, complete, _) = list("short.zip", &short, &limits);
        assert!(!complete);
    }

    #[test]
    fn sizes_that_lie_and_cut_archives_do_not_break_the_reading() {
        let limits = Limits::default();
        // A stated size larger than the file.
        let mut lying = zip_stored(&[("a", b"hello")]);
        let directory_at = lying.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
        lying[directory_at + 20..directory_at + 24].copy_from_slice(&5000u32.to_le_bytes());
        let (seen, complete, _) = list("lying.zip", &lying, &limits);
        assert!(seen.is_empty());
        assert!(!complete);
        // A tar that ends inside an entry.
        let whole = make_tar(&[("a", &[b'x'; 2000])]);
        let (seen, complete, _) = list("cut.tar", whole.get(..1000).unwrap(), &limits);
        assert!(seen.is_empty());
        assert!(!complete);
        // DEFLATE data that is not DEFLATE.
        let mut broken = make_gzip(None, b"data");
        let end = broken.len();
        broken[10..end].fill(0xFF);
        let (seen, complete, _) = list("broken.gz", &broken, &limits);
        assert!(seen.is_empty());
        assert!(!complete);
        // A name with control characters is made safe to show.
        let (seen, _, _) = list("n.tar", &make_tar(&[("a\u{1}b\nc", b"x")]), &limits);
        assert_eq!(seen[0].0, "a?b?c");
    }

    #[test]
    fn a_tar_archive_of_the_format_without_a_mark_is_opened() {
        // The entries of `tar`, turned into the older format.
        let old = |entries: &[(&str, &[u8])]| {
            let mut file = testing::tar(entries);
            let mut at = 0;
            for (_, data) in entries {
                let header = &mut file[at..at + 512];
                header[257..262].fill(0);
                header[148..156].fill(b' ');
                let sum: u32 = header.iter().map(|b| u32::from(*b)).sum();
                header[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
                at += 512 + data.len().div_ceil(512) * 512;
            }
            file
        };
        let two: &[(&str, &[u8])] = &[("a.pem", b"first"), ("b.pem", b"second")];
        let file = old(two);
        assert_eq!(kind(&file), Some(Kind::Tar));
        let limits = Limits::default();
        let mut names = Vec::new();
        let mut hits = BTreeSet::new();
        let whole = super::tar(
            &mut super::Held(&file),
            &mut super::Out {
                limits: &limits,
                budget: &mut Budget::new(&limits),
                hits: &mut hits,
                visit: &mut |name: &str, data: Vec<u8>| names.push((name.to_string(), data)),
            },
        );
        assert!(whole);
        assert_eq!(
            names,
            [
                ("a.pem".to_string(), b"first".to_vec()),
                ("b.pem".to_string(), b"second".to_vec())
            ]
        );
        // One wrong byte, no name, or something where the mark would be: no
        // archive. Neither is text, nor a block of zero bytes.
        for (at, byte) in [(0, 0u8), (20, 1), (150, b'9'), (300, 1)] {
            let mut other = file.clone();
            other[at] = byte;
            assert_eq!(kind(&other), None, "{at}");
        }
        assert_eq!(kind(&[0u8; 1024]), None);
        assert_eq!(kind(&b"0".repeat(1024)), None);
        assert_eq!(kind(&file[..511]), None);
    }
}
