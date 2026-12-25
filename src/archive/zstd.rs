//! Zstandard, unpacked while it is read.
//!
//! Written from RFC 8878; the numbers in the comments are its sections. A
//! file is a row of frames, and a frame is a row of blocks of at most 128
//! KiB. Every number in it is a claim: what does not add up ends the reading,
//! and so does a check value that does not fit. The memory follows what was
//! really unpacked, whatever a frame says of its window, up to a limit.
//!
//! A dictionary is a file of its own, which this tool does not have. A frame
//! that names one is not opened.

mod bits;
mod checksum;
mod tables;
#[cfg(test)]
pub(super) mod tests;
mod window;

use std::io::{self, Read};

use zeroize::Zeroizing;

use super::passing::{State, Unpacks};
use super::BlockCount;
use crate::parse::{le_u16, le_u32};
use bits::Backward;
use checksum::Checksum;
use tables::{Huffman, States};
use window::Window;

/// The first bytes of a frame (3.1.1).
const MAGIC: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];
/// The most bytes that a block holds, packed or not (3.1.1.2.4).
const MOST_BLOCK: usize = 128 * 1024;
/// The largest window that is held. The standard asks for 8 MiB. `zstd`
/// itself opens up to this size unless it is told to use more memory.
const MOST_WINDOW: u64 = 128 * 1024 * 1024;
/// How much is asked for at once: little at first, since many files are
/// small, and then more up to the second number.
const PIECES: (usize, usize) = (16 * 1024, 256 * 1024);
/// The longest header of a frame, with its first bytes.
const HEADER: usize = 18;

/// The end of the length of a skippable frame, which may hold anything
/// (3.1.2). `None` when the data starts with something else.
fn skippable(data: &[u8]) -> Option<u64> {
    let [first, rest @ ..] = data.first_chunk::<4>()?;
    if first & 0xF0 != 0x50 || *rest != [0x2A, 0x4D, 0x18] {
        return None;
    }
    Some(8 + u64::from(le_u32(data.get(4..)?)?))
}

/// What the header of a frame says (3.1.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Header {
    /// How far back a match may go
    window: u64,
    /// The size of the content, when it is stated
    content: Option<u64>,
    /// A check value follows the last block
    checksum: bool,
    /// The number of the dictionary, 0 for none
    dictionary: u32,
    /// The length of the header, with the first bytes of the frame
    length: usize,
}

fn header(data: &[u8]) -> Option<Header> {
    let rest = data.strip_prefix(&MAGIC)?;
    let flags = *rest.first()?;
    // The reserved bit is to be refused.
    if flags & 0x08 != 0 {
        return None;
    }
    let single = flags & 0x20 != 0;
    let mut at = 1;
    let mut window = 0;
    if !single {
        let byte = u64::from(*rest.get(at)?);
        let base = 1u64 << (10 + (byte >> 3));
        window = base + base / 8 * (byte & 7);
        at += 1;
    }
    let mut number = |size: usize| -> Option<u64> {
        let bytes = rest.get(at..at + size)?;
        at += size;
        Some(
            bytes
                .iter()
                .rev()
                .fold(0, |number, byte| number << 8 | u64::from(*byte)),
        )
    };
    let dictionary = number(match flags & 3 {
        3 => 4,
        size => usize::from(size),
    })?;
    let content = match flags >> 6 {
        0 if !single => None,
        0 => Some(number(1)?),
        1 => Some(number(2)? + 256),
        2 => Some(number(4)?),
        _ => Some(number(8)?),
    };
    // Two values are reserved (3.1.1.1.4).
    if content.is_some_and(|size| size >= u64::MAX - 1) {
        return None;
    }
    if single {
        window = content?;
    }
    Some(Header {
        window,
        content,
        checksum: flags & 0x04 != 0,
        dictionary: u32::try_from(dictionary).ok()?,
        length: MAGIC.len() + at,
    })
}

/// The first frame that is not to be skipped, from the first bytes of a
/// file. Some writers put one short frame in front of it.
fn first_frame(data: &[u8]) -> Option<&[u8]> {
    let mut rest = data;
    for _ in 0..16 {
        let Some(size) = skippable(rest) else {
            break;
        };
        rest = rest.get(usize::try_from(size).ok()?..)?;
    }
    rest.starts_with(&MAGIC).then_some(rest)
}

/// Whether a file is packed with Zstandard, from its first bytes.
pub(super) fn is(head: &[u8]) -> bool {
    first_frame(head).is_some()
}

/// Whether its first frame names a dictionary.
pub(super) fn needs_dictionary(head: &[u8]) -> bool {
    first_frame(head)
        .and_then(header)
        .is_some_and(|header| header.dictionary != 0)
}

/// The codes for lengths (3.1.1.3.2.1.1): the lowest length, and the bits to
/// add to it.
static LITERALS: [(u32, u8); 36] = [
    (0, 0),
    (1, 0),
    (2, 0),
    (3, 0),
    (4, 0),
    (5, 0),
    (6, 0),
    (7, 0),
    (8, 0),
    (9, 0),
    (10, 0),
    (11, 0),
    (12, 0),
    (13, 0),
    (14, 0),
    (15, 0),
    (16, 1),
    (18, 1),
    (20, 1),
    (22, 1),
    (24, 2),
    (28, 2),
    (32, 3),
    (40, 3),
    (48, 4),
    (64, 6),
    (128, 7),
    (256, 8),
    (512, 9),
    (1024, 10),
    (2048, 11),
    (4096, 12),
    (8192, 13),
    (16384, 14),
    (32768, 15),
    (65536, 16),
];

/// The same for the lengths of matches from the code 32 on. The codes before
/// stand for the lengths 3 to 34.
static MATCHES: [(u32, u8); 21] = [
    (35, 1),
    (37, 1),
    (39, 1),
    (41, 1),
    (43, 2),
    (47, 2),
    (51, 3),
    (59, 3),
    (67, 4),
    (83, 4),
    (99, 5),
    (131, 7),
    (259, 8),
    (515, 9),
    (1027, 10),
    (2051, 11),
    (4099, 12),
    (8195, 13),
    (16387, 14),
    (32771, 15),
    (65539, 16),
];

/// The predefined points of the three kinds of codes (3.1.1.3.2.2).
static LITERALS_POINTS: [i16; 36] = [
    4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1,
    -1, -1, -1, -1,
];
static MATCHES_POINTS: [i16; 53] = [
    1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1,
];
static OFFSETS_POINTS: [i16; 29] = [
    1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1,
];

/// The table of one kind of codes: the predefined one, or that of a block.
struct Codes {
    predefined: States,
    own: States,
    /// Which of the two counts now, `None` before the first one of a frame
    is_own: Option<bool>,
    /// The largest table and the largest code
    most: (u32, u8),
}

impl Codes {
    fn new(points: &[i16], log: u32, most: (u32, u8)) -> Self {
        let mut predefined = States::new();
        let set = predefined.set(points, log);
        debug_assert!(set.is_some());
        Self {
            predefined,
            own: States::new(),
            is_own: None,
            most,
        }
    }

    /// Take the table that a block asks for. Returns how many bytes describe
    /// it (3.1.1.3.2.1).
    fn choose(&mut self, mode: u8, data: &[u8]) -> Option<usize> {
        let (log, symbol) = self.most;
        let used = match mode & 3 {
            0 => {
                self.is_own = Some(false);
                return Some(0);
            }
            1 => {
                self.own.set_one(*data.first().filter(|s| **s <= symbol)?);
                1
            }
            2 => self.own.describe(data, log, usize::from(symbol))?,
            // The table before stays.
            _ => return self.is_own.map(|_| 0),
        };
        self.is_own = Some(true);
        Some(used)
    }

    fn table(&self) -> Option<&States> {
        Some(if self.is_own? {
            &self.own
        } else {
            &self.predefined
        })
    }
}

/// Unpacks blocks. What one block leaves for the next ones of its frame:
/// the window, the last three distances and the tables.
struct Blocks {
    window: Window,
    literals: Zeroizing<Vec<u8>>,
    huffman: Huffman,
    lengths: Codes,
    offsets: Codes,
    matches: Codes,
    repeated: [u64; 3],
}

impl Blocks {
    fn new() -> Self {
        Self {
            window: Window::new(),
            literals: Zeroizing::new(Vec::new()),
            huffman: Huffman::new(),
            lengths: Codes::new(&LITERALS_POINTS, 6, (9, 35)),
            offsets: Codes::new(&OFFSETS_POINTS, 5, (8, 31)),
            matches: Codes::new(&MATCHES_POINTS, 6, (9, 52)),
            repeated: [1, 4, 8],
        }
    }

    /// Start a frame: nothing of an earlier one counts.
    fn start(&mut self, window: usize) {
        self.window.start(window);
        // Large enough from the start: a list that grows leaves copies.
        let most = window.min(MOST_BLOCK);
        if self.literals.capacity() < most {
            self.literals = Zeroizing::new(Vec::with_capacity(most));
        }
        self.huffman.forget();
        self.repeated = [1, 4, 8];
        for codes in [&mut self.lengths, &mut self.offsets, &mut self.matches] {
            codes.is_own = None;
        }
    }

    /// Unpack a compressed block (3.1.1.3) to at most `most` bytes. Returns
    /// how many there are.
    fn unpack(&mut self, data: &[u8], most: usize) -> Option<usize> {
        let used = self.literals(data, most)?;
        self.sequences(data.get(used..)?, most)
    }

    /// The bytes that are no repetition (3.1.1.3.1). Returns how long the
    /// section is.
    fn literals(&mut self, data: &[u8], most: usize) -> Option<usize> {
        let first = *data.first()?;
        let format = first >> 2 & 3;
        // The bits of the first bytes from `skip` on, as many as `bits`. All of
        // them together can be forty: more than a `usize` of 32 bits holds.
        let number = |bytes: usize, skip: u32, bits: u32| -> Option<usize> {
            let bytes = data.get(..bytes)?;
            let number = bytes
                .iter()
                .rev()
                .fold(0u64, |number, byte| number << 8 | u64::from(*byte));
            usize::try_from(number >> skip & ((1 << bits) - 1)).ok()
        };
        self.literals.clear();
        if first & 2 == 0 {
            let (start, size) = match format {
                1 => (2, number(2, 4, 12)?),
                3 => (3, number(3, 4, 20)?),
                _ => (1, number(1, 3, 5)?),
            };
            if size > most {
                return None;
            }
            // As they are, or one byte many times.
            return Some(if first & 1 == 0 {
                let end = start + size;
                self.literals.extend_from_slice(data.get(start..end)?);
                end
            } else {
                self.literals.resize(size, *data.get(start)?);
                start + 1
            });
        }
        let (start, bits, streams) = match format {
            0 => (3, 10, 1),
            1 => (3, 10, 4),
            2 => (4, 14, 4),
            _ => (5, 18, 4),
        };
        let size = number(start, 4, bits)?;
        let end = start + number(start, 4 + bits, bits)?;
        if size > most {
            return None;
        }
        let mut packed = data.get(start..end)?;
        if first & 1 == 0 {
            let used = self.huffman.describe(packed)?;
            packed = packed.get(used..)?;
        } else if !self.huffman.is_set() {
            return None;
        }
        self.literals.resize(size, 0);
        let mut out = self.literals.as_mut_slice();
        if streams == 4 {
            // The sizes of the first three streams. Each of them holds a
            // quarter, rounded up (3.1.1.3.1.6).
            let part = size.div_ceil(4);
            let (table, mut rest) = packed.split_at_checked(6)?;
            for size in table.as_chunks::<2>().0 {
                let (stream, later) = rest.split_at_checked(usize::from(le_u16(size)?))?;
                let (now, after) = out.split_at_mut_checked(part)?;
                self.huffman.unpack(stream, now)?;
                (rest, out) = (later, after);
            }
            packed = rest;
        }
        self.huffman.unpack(packed, out)?;
        Some(end)
    }

    /// Put the literals and the repetitions together (3.1.1.3.2, 3.1.1.4).
    fn sequences(&mut self, data: &[u8], most: usize) -> Option<usize> {
        let byte = |at: usize| data.get(at).copied().map(usize::from);
        let (count, mut at) = match byte(0)? {
            first @ 0..=127 => (first, 1),
            first @ 128..=254 => ((first - 128) << 8 | byte(1)?, 2),
            _ => (byte(1)? + (byte(2)? << 8) + 0x7F00, 3),
        };
        if count == 0 {
            if at != data.len() {
                return None;
            }
            self.window.push(&self.literals)?;
            return Some(self.literals.len());
        }
        let modes = *data.get(at)?;
        at += 1;
        if modes & 3 != 0 {
            return None;
        }
        at += self.lengths.choose(modes >> 6, data.get(at..)?)?;
        at += self.offsets.choose(modes >> 4, data.get(at..)?)?;
        at += self.matches.choose(modes >> 2, data.get(at..)?)?;
        let lengths = self.lengths.table()?;
        let offsets = self.offsets.table()?;
        let matches = self.matches.table()?;
        let mut bits = Backward::new(data.get(at..)?)?;
        let mut length_state = lengths.start(&mut bits);
        let mut offset_state = offsets.start(&mut bits);
        let mut match_state = matches.start(&mut bits);
        let mut literals = self.literals.as_slice();
        let mut made = 0usize;
        for left in (0..count).rev() {
            let length = lengths.row(length_state);
            let offset = offsets.row(offset_state);
            let again = matches.row(match_state);
            // The offset comes first, then the match, then the literals.
            let offset_code = u32::from(offset.symbol);
            let value = (1u64 << offset_code) + bits.read(offset_code);
            let match_length = match again.symbol.checked_sub(32) {
                None => usize::from(again.symbol) + 3,
                Some(code) => {
                    let (lowest, more) = *MATCHES.get(usize::from(code))?;
                    lowest as usize + bits.read(u32::from(more)) as usize
                }
            };
            let (lowest, more) = *LITERALS.get(usize::from(length.symbol))?;
            let literal_length = lowest as usize + bits.read(u32::from(more)) as usize;
            if left > 0 {
                length_state = length.next(&mut bits);
                match_state = again.next(&mut bits);
                offset_state = offset.next(&mut bits);
            }
            made += literal_length + match_length;
            if bits.is_over() || made > most {
                return None;
            }
            let (now, later) = literals.split_at_checked(literal_length)?;
            literals = later;
            self.window.push(now)?;
            let distance = distance(&mut self.repeated, value, literal_length == 0)?;
            self.window.repeat(distance, match_length)?;
        }
        made += literals.len();
        if !bits.is_done() || made > most {
            return None;
        }
        self.window.push(literals)?;
        Some(made)
    }
}

/// How far back a match goes, and the last three distances after it
/// (3.1.1.5). The values 1 to 3 stand for one of those; with no literals
/// before the match they count from the second one on.
fn distance(repeated: &mut [u64; 3], value: u64, bare: bool) -> Option<u64> {
    let [first, second, third] = *repeated;
    let (distance, after) = match value + u64::from(bare) {
        _ if value > 3 => (value - 3, [value - 3, first, second]),
        1 => (first, *repeated),
        2 => (second, [second, first, third]),
        3 => (third, [third, first, second]),
        _ => {
            let distance = first.checked_sub(1)?;
            (distance, [distance, first, second])
        }
    };
    *repeated = after;
    Some(distance)
}

/// The frame that is being read.
struct Frame {
    /// The most bytes of a block
    most: usize,
    content: Option<u64>,
    checksum: Option<Checksum>,
}

/// What a file packed with Zstandard holds, unpacked while it is read.
pub(super) struct Zstandard<'a> {
    from: &'a mut dyn Read,
    /// Packed bytes that were read and not yet unpacked
    packed: Zeroizing<Vec<u8>>,
    used: usize,
    /// How much is asked for next
    piece: usize,
    /// No more packed bytes come
    ended: bool,
    blocks: Blocks,
    frame: Option<Frame>,
    /// The bytes of the last block that were not given on: how far before
    /// the end they start, and how many they are
    ready: (usize, usize),
    /// How much may still be unpacked
    left: u64,
    /// How many blocks and frames may still be begun
    count: BlockCount,
    /// The bytes that whole frames held
    pub(super) sound: u64,
    /// The bytes of all frames
    total: u64,
    /// The header of a frame was read
    started: bool,
    /// Something was wrong: nothing more comes
    damaged: bool,
    /// A limit was reached
    pub(super) too_large: bool,
    /// The file was read to its end, and nothing was wrong with it
    pub(super) whole: bool,
}

impl Unpacks for Zstandard<'_> {
    fn state(&self) -> State {
        State {
            // The format has no place for a name.
            name: self.started.then_some(None),
            made: self.total,
            too_large: self.too_large,
            whole: self.whole,
        }
    }
}

/// Something in the file does not add up.
struct Damaged;

impl<'a> Zstandard<'a> {
    pub(super) fn new(from: &'a mut dyn Read, most: u64, count: BlockCount) -> Self {
        Self {
            from,
            packed: Zeroizing::new(Vec::new()),
            used: 0,
            piece: PIECES.0,
            ended: false,
            blocks: Blocks::new(),
            frame: None,
            ready: (0, 0),
            left: most,
            count,
            sound: 0,
            total: 0,
            started: false,
            damaged: false,
            too_large: false,
            whole: false,
        }
    }

    fn unread(&self) -> &[u8] {
        self.packed.get(self.used..).unwrap_or_default()
    }

    /// Have at least `wanted` packed bytes, when there are as many.
    fn fill(&mut self, wanted: usize) {
        if self.ended || self.unread().len() >= wanted {
            return;
        }
        let mut more = Zeroizing::new(Vec::with_capacity(wanted.max(self.piece)));
        self.piece = (4 * self.piece).min(PIECES.1);
        more.extend_from_slice(self.unread());
        self.used = 0;
        let missing = (more.capacity() - more.len()) as u64;
        let read = (&mut *self.from).take(missing).read_to_end(&mut more);
        self.ended = !matches!(read, Ok(n) if n as u64 == missing);
        self.packed = more;
    }

    /// Go on by some packed bytes.
    fn pass(&mut self, count: u64) -> Result<(), Damaged> {
        let mut left = count;
        while left > 0 {
            self.fill(1);
            let there = self.unread().len() as u64;
            if there == 0 {
                return Err(Damaged);
            }
            let now = there.min(left);
            self.used += usize::try_from(now).unwrap_or(0);
            left -= now;
        }
        Ok(())
    }

    /// Go to the first block of the next frame. `false` at the end.
    fn next_frame(&mut self) -> Result<bool, Damaged> {
        self.fill(HEADER);
        if self.unread().is_empty() {
            self.whole = true;
            return Ok(false);
        }
        if let Some(size) = skippable(self.unread()) {
            self.pass(size)?;
            return Ok(true);
        }
        let header = header(self.unread())
            .filter(|header| header.dictionary == 0)
            .ok_or(Damaged)?;
        let window = usize::try_from(header.window)
            .ok()
            .filter(|_| header.window <= MOST_WINDOW);
        let Some(window) = window else {
            self.too_large = true;
            return Ok(false);
        };
        self.started = true;
        self.used += header.length;
        self.blocks.start(window);
        self.frame = Some(Frame {
            most: window.min(MOST_BLOCK),
            content: header.content,
            checksum: header.checksum.then(Checksum::new),
        });
        Ok(true)
    }

    /// Unpack the next block of a frame (3.1.1.2).
    fn next_block(&mut self, mut frame: Frame) -> Result<(), Damaged> {
        self.fill(3);
        let start = self.unread().first_chunk::<3>().ok_or(Damaged)?;
        let [low, middle, high] = *start;
        let head = u32::from_le_bytes([low, middle, high, 0]);
        let size = usize::try_from(head >> 3).map_err(|_| Damaged)?;
        if size > frame.most {
            return Err(Damaged);
        }
        let kind = head >> 1 & 3;
        let length = if kind == 1 { 1 } else { size };
        self.fill(3 + length);
        self.used += 3;
        let packed = self.packed.get(self.used..).unwrap_or_default();
        let data = packed.get(..length).ok_or(Damaged)?;
        self.used += length;
        self.blocks.window.make_room();
        let made = match (kind, data) {
            (0, _) => self.blocks.window.push(data).map(|()| size),
            (1, [byte]) => self.blocks.window.fill(*byte, size).map(|()| size),
            (2, _) => self.blocks.unpack(data, frame.most),
            _ => None,
        }
        .ok_or(Damaged)?;
        let total = self.blocks.window.total;
        if frame.content.is_some_and(|size| total > size) {
            return Err(Damaged);
        }
        if let Some(checksum) = &mut frame.checksum {
            let (start, rest) = self.blocks.window.last(made);
            checksum.add(start);
            checksum.add(rest);
        }
        self.ready = (made, made);
        self.total += made as u64;
        if made as u64 > self.left {
            self.ready.1 = usize::try_from(self.left).unwrap_or(made);
            self.too_large = true;
            return Ok(());
        }
        self.left -= made as u64;
        if head & 1 == 0 {
            self.frame = Some(frame);
            return Ok(());
        }
        // The end of the frame.
        if frame.content.is_some_and(|size| total != size) {
            return Err(Damaged);
        }
        if let Some(checksum) = frame.checksum {
            self.fill(4);
            let stated = le_u32(self.unread()).ok_or(Damaged)?;
            self.used += 4;
            if u64::from(stated) != checksum.value() & u64::from(u32::MAX) {
                return Err(Damaged);
            }
        }
        self.sound = self.total;
        Ok(())
    }

    /// Give on what is ready.
    fn give(&mut self, out: &mut [u8]) -> usize {
        let (from_end, left) = self.ready;
        let (start, rest) = self.blocks.window.last(from_end);
        let piece = if start.is_empty() { rest } else { start };
        let count = piece.len().min(left).min(out.len());
        let Some((from, to)) = piece.get(..count).zip(out.get_mut(..count)) else {
            return 0;
        };
        to.copy_from_slice(from);
        self.ready = (from_end - count, left - count);
        count
    }
}

impl Read for Zstandard<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            if self.ready.1 > 0 {
                return Ok(self.give(out));
            }
            if self.too_large || self.whole || self.damaged {
                return Ok(0);
            }
            // The end of the file is met without a block.
            self.fill(1);
            if !self.unread().is_empty() && !self.count.take() {
                self.too_large = true;
                return Ok(0);
            }
            let step = match self.frame.take() {
                Some(frame) => self.next_block(frame).map(|()| true),
                None => self.next_frame(),
            };
            match step {
                Ok(true) => {}
                Ok(false) => return Ok(0),
                Err(Damaged) => {
                    self.damaged = true;
                    self.ready = (0, 0);
                    return Err(io::Error::from(io::ErrorKind::InvalidData));
                }
            }
        }
    }
}

/// A frame with a check value around some content, in blocks that are not
/// compressed.
#[cfg(test)]
pub(super) fn stored(content: &[u8]) -> Vec<u8> {
    // The largest window that a block needs: 128 KiB.
    let mut file = [MAGIC.as_slice(), &[0x04, 7 << 3]].concat();
    let mut blocks = content.chunks(MOST_BLOCK).peekable();
    if blocks.peek().is_none() {
        file.extend([1, 0, 0]);
    }
    while let Some(block) = blocks.next() {
        let size = u32::try_from(block.len()).unwrap();
        let head = size << 3 | u32::from(blocks.peek().is_none());
        file.extend_from_slice(&head.to_le_bytes()[..3]);
        file.extend_from_slice(block);
    }
    let mut checksum = Checksum::new();
    checksum.add(content);
    file.extend_from_slice(&checksum.value().to_le_bytes()[..4]);
    file
}
