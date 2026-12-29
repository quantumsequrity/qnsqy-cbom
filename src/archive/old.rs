//! Old kinds of archives: `compress` (`.Z`), cpio, cabinet files of Windows,
//! and the packages of RPM, whose content is a cpio archive.
//!
//! Sources: the manual of compress(1) and the format its files have; cpio(5);
//! \[MS-CAB\] and \[MS-MCI\] (the MSZIP method); the RPM package format.

use super::deflate::behind;
use super::out::{goes_on, take, Out, Pieces, Take};
use super::passing::{Blocks, Held};
use super::{append, label, room_for_all, BlockCount, Unpacked, CLOSED_START};
use crate::limits::hit;
use crate::parse::{be_u32, le_u16, le_u32};
use miniz_oxide::inflate::core::DecompressorOxide;
use zeroize::Zeroizing;

// ---------------------------------------------------------------- compress

/// The last code of one byte, and the code that empties the table.
const CLEAR: usize = 256;

/// The table of LZW: for each code the code before it and its last byte.
struct Codes {
    before: Vec<u16>,
    last: Vec<u8>,
    /// The next code that is given
    next: usize,
}

/// Unpack a file of `compress`: LZW, with codes that grow from 9 bits up to
/// the number that the third byte states. When more than `most` bytes come
/// out, `more` says of those that are there how many there may be in all.
fn lzw(data: &[u8], mut most: u64, more: impl Fn(&[u8]) -> u64, out: &mut Pieces) -> Unpacked {
    let (Some(flags), Some(body)) = (data.get(2), data.get(3..)) else {
        return Unpacked::Damaged;
    };
    let widest = usize::from(flags & 0x1F);
    let clears = flags & 0x80 != 0;
    let room = 1usize << widest;
    let mut codes = Codes {
        before: vec![0; room],
        last: vec![0; room],
        next: if clears { CLEAR + 1 } else { CLEAR },
    };
    let mut width = 9usize.min(widest);
    let (mut at, mut group) = (0usize, 0usize);
    let mut previous: Option<usize> = None;
    let mut first = 0u8;
    let mut turned: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::new());
    loop {
        // Codes stand in groups of eight. When their width changes, what is
        // left of a group is passed over.
        let turn = |at: usize, width: usize| group + (at - group).next_multiple_of(width * 8);
        if codes.next >= 1 << width && width < widest {
            at = turn(at, width);
            group = at;
            width += 1;
        }
        let Some(bytes) = body.get(at / 8..).filter(|b| b.len() * 8 >= at % 8 + width) else {
            return Unpacked::Whole(data.len());
        };
        let bits = bytes
            .iter()
            .take(3)
            .rev()
            .fold(0usize, |n, b| n << 8 | usize::from(*b));
        let code = bits >> (at % 8) & ((1 << width) - 1);
        at += width;
        let Some(old) = previous else {
            // The first code is a byte.
            let Ok(byte) = u8::try_from(code) else {
                return Unpacked::Damaged;
            };
            first = byte;
            previous = Some(code);
            out.add(&[byte]);
            continue;
        };
        if code == CLEAR && clears {
            let turn = group + (at - group).next_multiple_of(width * 8);
            at = turn;
            group = at;
            width = 9usize.min(widest);
            codes.next = CLEAR;
            continue;
        }
        let mut walk = code;
        turned.clear();
        if code >= codes.next {
            if code > codes.next {
                return Unpacked::Damaged;
            }
            turned.push(first);
            walk = old;
        }
        while walk >= 256 {
            let (Some(before), Some(last)) = (codes.before.get(walk), codes.last.get(walk)) else {
                return Unpacked::Damaged;
            };
            if turned.len() > room {
                return Unpacked::Damaged;
            }
            turned.push(*last);
            walk = usize::from(*before);
        }
        first = u8::try_from(walk).unwrap_or(0);
        turned.push(first);
        let made = (out.len() + turned.len()) as u64;
        if made > most {
            most = more(out.start());
            if made > most {
                return Unpacked::TooLarge;
            }
        }
        turned.reverse();
        out.add(&turned);
        if codes.next < room {
            if let (Some(before), Some(last)) = (
                codes.before.get_mut(codes.next),
                codes.last.get_mut(codes.next),
            ) {
                *before = u16::try_from(old).unwrap_or(0);
                *last = first;
            }
            codes.next += 1;
        }
        previous = Some(code);
    }
}

/// A file of `compress` holds one file, whose name is its own without `.Z`.
pub(super) fn compressed(data: &[u8], outer: &str, to: &mut Out<'_>) -> bool {
    let allowed = match take(0, to.limits, to.budget, to.hits) {
        Take::Go(n) => n,
        Take::Skip | Take::Stop => return false,
    };
    let mut content = Pieces::new(to.limits);
    let (limits, budget) = (to.limits, &*to.budget);
    let more = |content: &[u8]| {
        if goes_on(content, limits, budget) {
            budget.large.min(budget.bytes)
        } else {
            allowed
        }
    };
    let end = lzw(data, allowed, more, &mut content);
    if end == Unpacked::TooLarge {
        to.hits.insert(hit::ARCHIVE_BYTES.to_string());
    }
    to.budget.bytes = to.budget.bytes.saturating_sub(content.len() as u64);
    let lower = outer.to_ascii_lowercase();
    let stem = |n: usize| outer.get(..outer.len().saturating_sub(n)).unwrap_or(outer);
    let name = if lower.ends_with(".taz") {
        format!("{}.tar", stem(4))
    } else if lower.ends_with(".z") {
        stem(2).to_string()
    } else {
        "content".to_string()
    };
    to.visit
        .file(&name, std::mem::take(&mut *content.whole()), to.budget);
    matches!(end, Unpacked::Whole(_))
}

// -------------------------------------------------------------------- cpio

/// The mark of the binary form, which is a number of two bytes: lowest byte
/// first, and highest byte first.
const BINARY: [[u8; 2]; 2] = [[0xC7, 0x71], [0x71, 0xC7]];

/// The most bytes in front of the content of an entry: its head, its name and
/// what fills them up.
const HEAD: usize = 110 + 4096 + 3;

/// Whether an entry of a cpio archive starts here.
pub(super) fn is_cpio(data: &[u8]) -> bool {
    member(data).is_some()
}

/// One entry of a cpio archive.
struct Member {
    mode: u64,
    /// Where its name starts, and its length with the zero byte behind it
    name: (usize, usize),
    /// Where its content starts
    start: usize,
    size: usize,
    /// Where the next entry starts
    next: usize,
}

/// Read the head of an entry, in one of the forms of cpio(5).
fn member(data: &[u8]) -> Option<Member> {
    let field = |at: usize, len: usize, radix: u32| {
        let digits = std::str::from_utf8(data.get(at..at + len)?).ok()?;
        u64::from_str_radix(digits, radix).ok()
    };
    let (mode, name_size, size, head, step) = match data.get(..6)? {
        b"070701" | b"070702" => (
            field(14, 8, 16)?,
            field(94, 8, 16)?,
            field(54, 8, 16)?,
            110usize,
            4usize,
        ),
        b"070707" => (field(18, 6, 8)?, field(59, 6, 8)?, field(65, 11, 8)?, 76, 1),
        [a, b, ..] if BINARY.contains(&[*a, *b]) => {
            let highest_first = *a == 0x71;
            let word = |at: usize| {
                let two = <[u8; 2]>::try_from(data.get(at..at + 2)?).ok()?;
                Some(u64::from(if highest_first {
                    u16::from_be_bytes(two)
                } else {
                    u16::from_le_bytes(two)
                }))
            };
            let size = word(22)? << 16 | word(24)?;
            (word(6)?, word(20)?, size, 26, 2)
        }
        _ => return None,
    };
    let (name_size, size) = (
        usize::try_from(name_size).ok()?,
        usize::try_from(size).ok()?,
    );
    // A name is there, ends with a zero byte, and is no longer than a path.
    if !(2..=4096).contains(&name_size) || data.get(head + name_size - 1) != Some(&0) {
        return None;
    }
    let start = (head + name_size).next_multiple_of(step);
    Some(Member {
        mode,
        name: (head, name_size),
        start,
        size,
        next: start.checked_add(size)?.checked_next_multiple_of(step)?,
    })
}

/// The first byte from `at` on that is not zero. `None` when there is none.
fn behind_zeros(data: &mut dyn Blocks, mut at: u64) -> Option<u64> {
    loop {
        let piece = data.up_to(at, CLOSED_START);
        if piece.is_empty() {
            return None;
        }
        let zeros = piece.iter().take_while(|b| **b == 0).count();
        let all = zeros == piece.len();
        at = at.checked_add(zeros as u64)?;
        if !all {
            return Some(at);
        }
    }
}

pub(super) fn cpio(data: &mut dyn Blocks, to: &mut Out<'_>) -> bool {
    let mut at = 0u64;
    let mut whole = true;
    loop {
        let head = data.up_to(at, HEAD);
        let Some(member) = member(head) else {
            return false;
        };
        let name = head
            .get(member.name.0..member.name.0 + member.name.1)
            .map(label)
            .unwrap_or_default();
        let place = |of: usize| at.checked_add(of as u64);
        let (Some(start), Some(next)) = (place(member.start), place(member.next)) else {
            return false;
        };
        if name == "TRAILER!!!" {
            // Another archive may follow behind zero bytes, also a packed
            // one, as in the images that Linux starts from.
            let Some(more) = behind_zeros(data, next) else {
                return whole;
            };
            at = more;
            if is_cpio(data.up_to(at, HEAD)) {
                continue;
            }
            return to.rest("behind the archive", data, at) == Some(true) && whole;
        }
        let size = member.size as u64;
        if !data.can_hold(start, size) {
            return false;
        }
        // Only regular files have content that is a file.
        match member.mode & 0o170_000 {
            0o100_000 => match to.file(&name, data, start, size) {
                Some(read) => whole &= read,
                None => return false,
            },
            0o120_000 => to.visit.passed_over(true),
            0o010_000 | 0o020_000 | 0o060_000 | 0o140_000 => to.visit.passed_over(false),
            _ => {}
        }
        at = next;
    }
}

// --------------------------------------------------------------------- RPM

/// Where the packed content of an RPM package starts: behind a lead of 96
/// bytes and two headers, each with a count of entries and the size of its data.
fn payload(data: &mut dyn Blocks) -> Option<u64> {
    let mut header = |at: u64| {
        let head = data.get(at, 16)?;
        if !head.starts_with(&[0x8E, 0xAD, 0xE8]) {
            return None;
        }
        let number = |at: usize| Some(u64::from(be_u32(head.get(at..)?)?));
        at.checked_add(16 + number(8)? * 16 + number(12)?)
    };
    let signatures = header(96)?.checked_next_multiple_of(8)?;
    header(signatures)
}

pub(super) fn rpm(data: &mut dyn Blocks, to: &mut Out<'_>) -> bool {
    let Some(at) = payload(data) else {
        return false;
    };
    let start = data.up_to(at, CLOSED_START);
    if start.is_empty() {
        return false;
    }
    // A packed content that is not opened is counted by its own kind.
    let known = super::kind(start).is_some() || super::not_opened(start).is_some();
    to.rest("content", data, at) == Some(true) && known
}

// ----------------------------------------------------------------- cabinet

/// One folder of a cabinet: its files are packed as one piece.
struct Folder {
    start: usize,
    blocks: usize,
    method: u16,
}

/// What the head of a cabinet says.
struct Cabinet {
    folders: Vec<Folder>,
    /// Where the list of files starts, and how many there are
    files: (usize, usize),
    /// Bytes that are left free in front of each block
    reserved: usize,
    /// Whether it goes on from or into another cabinet
    alone: bool,
}

fn cabinet_head(data: &[u8]) -> Option<Cabinet> {
    if !data.starts_with(b"MSCF\0\0\0\0") {
        return None;
    }
    let word = |at: usize| data.get(at..).and_then(le_u16).map(usize::from);
    let long = |at: usize| le_u32(data.get(at..)?).and_then(|n| usize::try_from(n).ok());
    let files = (long(16)?, word(28)?);
    let (count, flags) = (word(26)?, word(30)?);
    let mut at = 36usize;
    let (mut in_folder, mut reserved) = (0usize, 0usize);
    if flags & 4 != 0 {
        in_folder = usize::from(*data.get(38)?);
        reserved = usize::from(*data.get(39)?);
        at = 40 + word(36)?;
    }
    // The names of the cabinet before and of the one behind it.
    for _ in 0..(flags & 1) * 2 + (flags >> 1 & 1) * 2 {
        at += data.get(at..)?.iter().take(256).position(|b| *b == 0)? + 1;
    }
    let mut folders = Vec::new();
    for _ in 0..count {
        folders.push(Folder {
            start: long(at)?,
            blocks: word(at + 4)?,
            method: le_u16(data.get(at + 6..)?)? & 0x0F,
        });
        at += 8 + in_folder;
    }
    Some(Cabinet {
        folders,
        files,
        reserved,
        alone: flags & 3 == 0,
    })
}

/// Whether a cabinet has a folder that is packed by a method this tool does
/// not unpack (Quantum and LZX), as far as its first bytes say.
pub(super) fn has_other_method(head: &[u8]) -> bool {
    cabinet_head(head).is_none_or(|cabinet| cabinet.folders.iter().any(|f| f.method > 1))
}

/// How many bytes `count` blocks from `at` on unpack to, as they say.
fn stated(data: &[u8], mut at: usize, count: usize, reserved: usize) -> u64 {
    let mut all = 0;
    for _ in 0..count {
        let word = |n: usize| data.get(at + n..).and_then(le_u16);
        let (Some(packed), Some(size)) = (word(4), word(6)) else {
            break;
        };
        all += u64::from(size);
        at += 8 + reserved + usize::from(packed);
    }
    all
}

/// Unpack a folder up to `limit` bytes, where as a rule there are up to
/// `usual` ones. A block of MSZIP is a stream of DEFLATE that looks back into
/// the blocks before it.
fn unpack(
    data: &[u8],
    folder: &Folder,
    reserved: usize,
    (usual, limit): (u64, usize),
    out: &mut Zeroizing<Vec<u8>>,
    blocks: &BlockCount,
) -> Unpacked {
    let mut state = Box::<DecompressorOxide>::default();
    let mut at = folder.start;
    for done in 0..folder.blocks {
        // One that holds nothing is a step too.
        let Some(head) = data.get(at..).filter(|_| blocks.take()) else {
            return Unpacked::Damaged;
        };
        let word = |at: usize| head.get(at..).and_then(le_u16).map(usize::from);
        let (Some(packed), Some(size)) = (word(4), word(6)) else {
            return Unpacked::Damaged;
        };
        let start = 8 + reserved;
        let Some(block) = head.get(start..start + packed) else {
            return Unpacked::Damaged;
        };
        let before = out.len();
        if before + size > limit {
            return Unpacked::TooLarge;
        }
        if before + size > out.capacity() && (before + size) as u64 > usual {
            let all = before as u64 + stated(data, at, folder.blocks - done, reserved);
            room_for_all(out, size, usual, all.min(limit as u64));
        }
        at += start + packed;
        if folder.method == 0 {
            append(out, block);
            if packed != size {
                return Unpacked::Damaged;
            }
            continue;
        }
        let Some(stream) = block.strip_prefix(b"CK") else {
            return Unpacked::Damaged;
        };
        append(out, &vec![0; size]);
        let (made, all) = behind(stream, out, before, &mut state, blocks);
        if !all {
            out.truncate(before + made.min(size));
            return Unpacked::Damaged;
        }
    }
    Unpacked::Whole(at)
}

pub(super) fn cabinet(data: &[u8], to: &mut Out<'_>) -> bool {
    let Some(cabinet) = cabinet_head(data) else {
        return false;
    };
    // The files by the folder they are in.
    let mut lists: Vec<Vec<(usize, usize, String)>> = Vec::new();
    lists.resize_with(cabinet.folders.len(), Vec::new);
    let mut whole = cabinet.alone;
    let mut at = cabinet.files.0;
    for _ in 0..cabinet.files.1 {
        let Some(head) = data.get(at..) else {
            return false;
        };
        let long = |at: usize| le_u32(head.get(at..)?).and_then(|n| usize::try_from(n).ok());
        let name = head.get(16..).unwrap_or_default();
        let (Some(size), Some(start), Some(folder), Some(end)) = (
            long(0),
            long(4),
            head.get(8..).and_then(le_u16),
            name.iter().take(1024).position(|b| *b == 0),
        ) else {
            return false;
        };
        at += 16 + end + 1;
        let name = label(name.get(..end).unwrap_or_default()).replace('\\', "/");
        match lists.get_mut(usize::from(folder)) {
            Some(list) => list.push((start, size, name)),
            // It goes on from or into another cabinet.
            None => whole = false,
        }
    }
    for (folder, files) in cabinet.folders.iter().zip(lists) {
        if files.is_empty() {
            continue;
        }
        if folder.method > 1 {
            whole = false;
            continue;
        }
        let before = to.budget.bytes;
        let blocks = to.budget.blocks.clone();
        // All of it is held in memory, like one large file.
        let limit = before.min(to.budget.large.max(to.limits.archive_max_entry_bytes));
        let mut content = Zeroizing::new(Vec::new());
        let limit = usize::try_from(limit).unwrap_or(usize::MAX);
        let most = (to.limits.archive_max_entry_bytes, limit);
        let end = unpack(data, folder, cabinet.reserved, most, &mut content, &blocks);
        whole &= matches!(end, Unpacked::Whole(_));
        if end == Unpacked::TooLarge || blocks.is_over() {
            to.hits.insert(hit::ARCHIVE_BYTES.to_string());
        }
        let held = to.budget.hold(content.len() as u64, to.limits);
        let mut ended = false;
        for (start, size, name) in files {
            let file = start
                .checked_add(size)
                .and_then(|end| content.get(start..end));
            match file.map(|file| to.file(&name, &mut Held(file), 0, file.len() as u64)) {
                Some(Some(read)) => whole &= read,
                Some(None) => {
                    ended = true;
                    break;
                }
                None => whole = false,
            }
        }
        to.budget.large = to.budget.large.saturating_add(held);
        if ended {
            return false;
        }
        // Many folders can lead to the same blocks.
        to.budget.unpacked(before, content.len() as u64);
    }
    whole
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::archive::{entries, kind, not_opened, Budget, Kind};
    use crate::fsio::FileView;
    use crate::limits::Limits;
    use std::collections::BTreeSet;

    /// The files of an archive.
    type Files = Vec<(String, Vec<u8>)>;

    /// Open an archive: whether all of it was read, the files in it, and
    /// whether the bytes of one archive were the limit.
    fn open_in(name: &str, data: &[u8], limits: &Limits) -> (bool, Files, bool) {
        let mut view = FileView::from_bytes(name, data.to_vec(), limits);
        let (mut files, mut hits) = (Vec::new(), BTreeSet::new());
        let whole = entries(
            &mut view,
            kind(data).unwrap(),
            limits,
            &mut Budget::new(limits),
            &mut hits,
            &mut |name: &str, content: Vec<u8>| files.push((name.to_string(), content)),
        )
        .unwrap();
        (whole, files, hits.contains(hit::ARCHIVE_BYTES))
    }

    fn open_with(name: &str, data: &[u8], limits: &Limits) -> (bool, Files) {
        let (whole, files, _) = open_in(name, data, limits);
        (whole, files)
    }

    fn open(name: &str, data: &[u8]) -> (bool, Files) {
        open_with(name, data, &Limits::default())
    }

    fn names(files: &[(String, Vec<u8>)]) -> Vec<&str> {
        files.iter().map(|(name, _)| name.as_str()).collect()
    }

    /// Pack as compress(1) does: codes from 9 bits up to `widest`, and the
    /// table emptied when it is full.
    pub(crate) fn pack(data: &[u8], widest: usize) -> Vec<u8> {
        let mut out = vec![0x1F, 0x9D, 0x80 | u8::try_from(widest).unwrap()];
        let (mut bits, mut used) = (Vec::<bool>::new(), 0usize);
        let mut table = std::collections::HashMap::<(usize, u8), usize>::new();
        let (mut next, mut width) = (257usize, 9usize);
        let mut put = |code: usize, width: usize, used: &mut usize| {
            bits.extend((0..width).map(|bit| bit < 16 && code >> bit & 1 == 1));
            *used += width;
        };
        let mut pads = Vec::new();
        let mut current = usize::from(data[0]);
        for byte in &data[1..] {
            if let Some(code) = table.get(&(current, *byte)) {
                current = *code;
                continue;
            }
            put(current, width, &mut used);
            if next < 1 << widest {
                table.insert((current, *byte), next);
                next += 1;
                // The reader is one code behind the writer.
                if next > 1 << width && width < widest {
                    pads.push((used, width));
                    let rest = used.next_multiple_of(width * 8) - used;
                    put(0, rest, &mut used);
                    used = 0;
                    width += 1;
                }
            } else {
                put(CLEAR, width, &mut used);
                let rest = used.next_multiple_of(width * 8) - used;
                put(0, rest, &mut used);
                used = 0;
                table.clear();
                (next, width) = (257, 9);
            }
            current = usize::from(*byte);
        }
        put(current, width, &mut used);
        for byte in bits.chunks(8) {
            out.push(
                byte.iter()
                    .enumerate()
                    .fold(0, |n, (at, bit)| n | u8::from(*bit) << at),
            );
        }
        out
    }

    /// Text that repeats in part, so that codes of every width are used.
    fn text(lines: usize) -> Vec<u8> {
        (0..lines)
            .flat_map(|n| format!("line {} of a file\n", n * 7919 % 100_003).into_bytes())
            .collect()
    }

    #[test]
    fn a_compressed_file_is_unpacked_with_codes_of_every_width() {
        for (widest, lines) in [(16, 40), (16, 20_000), (12, 5_000), (10, 900)] {
            let content = text(lines);
            let packed = pack(&content, widest);
            let (whole, files) = open("old.tar.Z", &packed);
            assert!(whole, "{widest} bits, {lines} lines");
            assert_eq!(names(&files), ["old.tar"]);
            assert!(files[0].1 == content, "{widest} bits, {lines} lines");
        }
        // A run of one byte uses each code in the step that makes it.
        let (whole, files) = open("a.Z", &pack(&[b'a'; 5000], 16));
        assert!(whole && files[0].1 == [b'a'; 5000]);
    }

    #[test]
    fn a_damaged_compressed_file_ends_and_is_said() {
        let (whole, _) = open("a.Z", &[0x1F, 0x9D, 0x90, 0xFF, 0xFF, 0xFF, 0xFF]);
        assert!(!whole);
        let small = Limits {
            archive_max_entry_bytes: 1000,
            ..Limits::default()
        };
        let (whole, files, at_the_limit) = open_in("a.Z", &pack(&text(200), 16), &small);
        assert!(!whole && files[0].1.len() <= 1000 && at_the_limit);
    }

    /// Of a large text only the start is of use. Anything else is unpacked
    /// whole where there is room for it.
    #[test]
    fn the_large_content_of_a_compressed_file_is_unpacked_when_it_is_no_text() {
        let content = [&[0, 1, 2][..], &text(200)].concat();
        let packed = pack(&content, 16);
        for (room, all) in [(content.len(), true), (content.len() - 1, false)] {
            let limits = Limits {
                archive_max_entry_bytes: 1000,
                archive_max_large_bytes: room as u64,
                ..Limits::default()
            };
            let (whole, files, at_the_limit) = open_in("a.Z", &packed, &limits);
            assert_eq!((whole, at_the_limit), (all, !all), "{room}");
            assert_eq!(files[0].1 == content, all, "{room}");
        }
    }

    /// One entry in a form of cpio.
    fn entry(form: &str, name: &str, mode: u32, content: &[u8]) -> Vec<u8> {
        let (names, size) = (name.len() + 1, content.len());
        let mut out = match form {
            "newc" => {
                let mut head = format!("070701{:08X}{mode:08X}", 7);
                head.push_str(&format!("{:08X}{:08X}{:08X}{:08X}", 0, 0, 1, 0));
                head.push_str(&format!("{size:08X}{:032X}{names:08X}{:08X}", 0, 0));
                head.into_bytes()
            }
            "odc" => {
                let mut head = format!("070707{:06o}{:06o}{mode:06o}", 1, 7);
                head.push_str(&format!("{:06o}{:06o}{:06o}{:06o}", 0, 0, 1, 0));
                head.push_str(&format!("{:011o}{names:06o}{size:011o}", 0));
                head.into_bytes()
            }
            _ => {
                let mut words = vec![0o070_707, 1, 7, mode, 0, 0, 1, 0, 0, 0];
                words.extend([names as u32, size as u32 >> 16, size as u32 & 0xFFFF]);
                let turned = form == "binary, highest first";
                words
                    .iter()
                    .flat_map(|word| {
                        let word = u16::try_from(*word).unwrap();
                        if turned {
                            word.to_be_bytes()
                        } else {
                            word.to_le_bytes()
                        }
                    })
                    .collect()
            }
        };
        let step = match form {
            "newc" => 4,
            "odc" => 1,
            _ => 2,
        };
        for part in [[name.as_bytes(), b"\0"].concat(), content.to_vec()] {
            out.extend(part);
            out.resize(out.len().next_multiple_of(step), 0);
        }
        out
    }

    /// An archive of these files, in the form that packages have.
    pub(crate) fn newc(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out: Vec<u8> = files
            .iter()
            .flat_map(|(name, content)| entry("newc", name, 0o100_644, content))
            .collect();
        out.extend(entry("newc", "TRAILER!!!", 0, b""));
        out
    }

    fn archive(form: &str) -> Vec<u8> {
        [
            entry(form, "etc", 0o040_755, b""),
            entry(form, "etc/old.conf", 0o100_644, b"ssl_ciphers RC4-MD5;\n"),
            entry(form, "etc/link", 0o120_777, b"old.conf"),
            entry(form, "etc/b", 0o100_600, b"second"),
            entry(form, "TRAILER!!!", 0, b""),
        ]
        .concat()
    }

    #[test]
    fn each_form_of_cpio_is_opened() {
        for form in ["newc", "odc", "binary", "binary, highest first"] {
            let mut data = archive(form);
            assert_eq!(kind(&data), Some(Kind::Cpio), "{form}");
            data.extend([0; 300]);
            let (whole, files) = open("a.cpio", &data);
            assert!(whole, "{form}");
            assert_eq!(names(&files), ["etc/old.conf", "etc/b"], "{form}");
            assert_eq!(files[0].1, b"ssl_ciphers RC4-MD5;\n", "{form}");
            // Cut off: what was read stays, and the rest is said.
            let cut = entry(form, "etc", 0, b"").len()
                + entry(form, "etc/old.conf", 0, &[0; 21]).len()
                + 10;
            let (whole, files) = open("a.cpio", &data[..cut]);
            assert!(!whole && files.len() == 1, "{form}");
            // What follows behind the end is handed on, not dropped.
            data.extend([0x1F, 0x8B, 8, 0, 1, 2, 3]);
            let (whole, files) = open("initrd.img", &data);
            assert!(whole);
            assert_eq!(names(&files)[2], "behind the archive");
        }
        // The digits alone are no archive.
        assert_eq!(kind(b"0707010000000000000000000000000000"), None);
        assert_eq!(kind(&[0xC7, 0x71, 1, 2, 3, 4]), None);
    }

    /// Made with the DEFLATE of zlib and read by 7-Zip as well: a folder of
    /// two blocks, the second one looks back into the first, and a folder
    /// that is not packed.
    const CABINET: &str = "4d534346000000003d0100000000000034000000000000000301020003000000d204000085000000020001002b0100000100000000800000000000000000215a0060200066696c6c2e747874002f000000008000000000215a00602000636f6e665c6f6c642e636f6e66000a000000000000000100215a00602000706c61696e2e747874000000000082000080434bedc8a10d8030100040cf142c800385a4b68605104d139a209afefe4907e14e5ec4f794d6df3a62bdaf7dcbe9389790524a29a594524a29a594524a29a594524a29a594524a29a594524a29a594524a29a594524a29a594524a29a594524a29a594524a29a594524a29a594524a29a594524a29a594524a29a594524a29ff95130000000014002f00434b23a8c3c53558d7d9c9d95837d8c3d19a0b00000000000a000a006e6f74207061636b6564";

    fn cabinet_file() -> Vec<u8> {
        let digits = |at: usize| u8::from_str_radix(&CABINET[at..at + 2], 16).unwrap();
        (0..CABINET.len()).step_by(2).map(digits).collect()
    }

    fn packed(content: &[u8]) -> Vec<u8> {
        crate::archive::testing::gzip(None, content)
    }

    /// One archive of every kind that is opened here.
    pub(crate) fn all_kinds() -> Vec<(&'static str, Vec<u8>)> {
        vec![
            ("old.conf.Z", pack(&text(60), 12)),
            ("new.cpio", archive("newc")),
            ("old.cpio", archive("odc")),
            ("binary.cpio", archive("binary")),
            ("setup.cab", cabinet_file()),
            ("odc.rpm", package(&packed(&archive("odc")))),
        ]
    }

    #[test]
    fn a_cabinet_is_opened_and_another_method_is_said() {
        let data = cabinet_file();
        let (whole, files) = open("setup.cab", &data);
        assert!(whole);
        assert_eq!(names(&files), ["fill.txt", "conf/old.conf", "plain.txt"]);
        assert_eq!(files[0].1.len(), 32_768);
        let conf = b"ssl_ciphers RC4-MD5;\nssl_ciphers DES-CBC3-SHA;\n";
        assert_eq!(files[1].1, conf);
        assert_eq!(files[2].1, b"not packed");
        assert_eq!(not_opened(&data), None);
        // The first folder by LZX: counted, and the other one is read.
        let mut lzx = data.clone();
        lzx[42] = 3;
        lzx[43] = 0x15;
        assert_eq!(not_opened(&lzx), Some("cabinet (LZX or Quantum)"));
        let (whole, files) = open("setup.cab", &lzx);
        assert!(!whole);
        assert_eq!(names(&files), ["plain.txt"]);
        // Damaged in the second block: the file before it stays.
        let mut damaged = data;
        let at = damaged.len() - 40;
        damaged[at] ^= 0xFF;
        let (whole, files) = open("setup.cab", &damaged);
        assert!(!whole && names(&files).contains(&"fill.txt"));
    }

    /// A cabinet with these files in one folder, which is not packed.
    fn plain_cabinet(files: &[(&str, &[u8])]) -> Vec<u8> {
        let short = |number: usize| u16::try_from(number).unwrap().to_le_bytes();
        let long = |number: usize| u32::try_from(number).unwrap().to_le_bytes();
        let content: Vec<u8> = files.iter().flat_map(|(_, of)| of.to_vec()).collect();
        let blocks: Vec<&[u8]> = content.chunks(32_768).collect();
        let list: usize = files.iter().map(|(name, _)| 17 + name.len()).sum();
        let mut out = b"MSCF".to_vec();
        out.resize(36, 0);
        out[16..20].copy_from_slice(&long(44));
        out[26..28].copy_from_slice(&short(1));
        out[28..30].copy_from_slice(&short(files.len()));
        out.extend(long(44 + list));
        out.extend(short(blocks.len()));
        out.extend([0, 0]);
        let mut at = 0;
        for (name, content) in files {
            out.extend(long(content.len()));
            out.extend(long(at));
            out.extend([0; 8]);
            out.extend(name.as_bytes());
            out.push(0);
            at += content.len();
        }
        for block in blocks {
            out.extend([0; 4]);
            out.extend([short(block.len()), short(block.len())].concat());
            out.extend(block);
        }
        out
    }

    /// The files of a folder are unpacked in one piece, and that is held in
    /// memory like a large file.
    #[test]
    fn a_folder_of_a_cabinet_is_unpacked_while_there_is_room_for_it() {
        let half = vec![7; 20_000];
        let data = plain_cabinet(&[("a", &half), ("b", &half)]);
        for (room, all) in [(40_000, true), (39_999, false)] {
            let limits = Limits {
                archive_max_entry_bytes: 20_000,
                archive_max_large_bytes: room,
                ..Limits::default()
            };
            let (whole, files, at_the_limit) = open_in("setup.cab", &data, &limits);
            assert_eq!((whole, at_the_limit), (all, !all), "{room}");
            assert_eq!(files.len(), if all { 2 } else { 1 }, "{room}");
            assert!(files.iter().all(|(_, content)| *content == half), "{room}");
        }
        // Beside the folder there is no more room for a large file of it.
        let data = plain_cabinet(&[("a", &half), ("b", &[7; 20_001])]);
        let limits = Limits {
            archive_max_entry_bytes: 20_000,
            archive_max_large_bytes: 50_000,
            ..Limits::default()
        };
        let (whole, files, at_the_limit) = open_in("setup.cab", &data, &limits);
        assert!(!whole && at_the_limit);
        assert_eq!(names(&files), ["a"]);
    }

    /// Each block of a folder says how much it holds. A buffer that doubles
    /// would have room for much that never comes.
    #[test]
    fn a_folder_of_a_cabinet_takes_no_more_room_than_it_needs() {
        let data = plain_cabinet(&[("a", &vec![7; 200_000])]);
        let cabinet = cabinet_head(&data).unwrap();
        let mut content = Zeroizing::new(Vec::new());
        let blocks = Budget::new(&Limits::default()).blocks;
        let most = (40_000, 300_000);
        let end = unpack(
            &data,
            &cabinet.folders[0],
            cabinet.reserved,
            most,
            &mut content,
            &blocks,
        );
        assert!(end == Unpacked::Whole(data.len()) && content.len() == 200_000);
        let room = content.capacity();
        assert!(room <= 201_000, "{room} bytes");
    }

    /// A package of RPM around a packed content.
    pub(crate) fn package(payload: &[u8]) -> Vec<u8> {
        let header = |entries: u32, data: &[u8]| {
            let mut out = vec![0x8E, 0xAD, 0xE8, 1, 0, 0, 0, 0];
            out.extend(entries.to_be_bytes());
            out.extend(u32::try_from(data.len()).unwrap().to_be_bytes());
            out.extend(vec![0; entries as usize * 16]);
            out.extend(data);
            out
        };
        let mut out = vec![0xED, 0xAB, 0xEE, 0xDB, 3, 0];
        out.resize(96, 0);
        out.extend(header(2, b"signature"));
        out.resize(out.len().next_multiple_of(8), 0);
        out.extend(header(3, b"names and more"));
        out.extend(payload);
        out
    }

    #[test]
    fn an_rpm_package_hands_on_its_packed_content() {
        let data = package(&[0x1F, 0x8B, 8, 0, 9]);
        assert_eq!(kind(&data), Some(Kind::Rpm));
        let (whole, files) = open("old.rpm", &data);
        assert!(whole);
        assert_eq!(files[0].1, [0x1F, 0x8B, 8, 0, 9]);
        // The packing of today is one that is counted.
        assert!(open("new.rpm", &package(&[0x28, 0xB5, 0x2F, 0xFD, 1])).0);
        assert!(!open("odd.rpm", &package(b"something else")).0);
        assert!(!open("cut.rpm", &data[..120]).0);
    }
}
