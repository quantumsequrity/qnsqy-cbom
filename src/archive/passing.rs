//! Reading an archive once, from the front to the back.
//!
//! An archive of tar or cpio that is held in memory and one that passes by are
//! read by the same code, and so are the packages of RPM and Debian. The second
//! kind is for what is too large to be held: a saved container image, its
//! layers, a backup, the content of a package, each plain or packed with gzip
//! or Zstandard.

use std::io::{self, Read};

use zeroize::Zeroizing;

use super::deflate::{Deflate, Stream};
use super::BlockCount;
use crate::fsio::FileView;

/// How much is asked for at once.
const PIECE: usize = 128 * 1024;
/// The most that is held at one time of what passes by: the head of an entry,
/// its name, its first bytes. The entry itself is read piece by piece.
const MOST_HELD: usize = 256 * 1024 * 1024;

/// The bytes of an archive. The places that are asked for go forward.
pub(super) trait Blocks {
    /// The `length` bytes from `at` on, or fewer where the archive ends.
    fn up_to(&mut self, at: u64, length: usize) -> &[u8];
    /// The `length` bytes from `at` on. `None` when there are fewer.
    fn get(&mut self, at: u64, length: usize) -> Option<&[u8]> {
        Some(self.up_to(at, length)).filter(|found| found.len() == length)
    }
    /// How many bytes the archive has, when that is known.
    fn size(&self) -> Option<u64>;
    /// What stands from `at` to the end, when that is less than a block.
    fn rest(&mut self, at: u64) -> &[u8];
    /// Whether an entry of `length` bytes can stand at `at`.
    fn can_hold(&self, at: u64, length: u64) -> bool;
    /// A reader for the `length` bytes from `at` on.
    fn part(&mut self, at: u64, length: u64) -> Box<dyn Read + '_>;
}

/// An archive in memory.
pub(super) struct Held<'a>(pub &'a [u8]);

impl Held<'_> {
    fn from(&self, at: u64) -> &[u8] {
        usize::try_from(at)
            .ok()
            .and_then(|at| self.0.get(at..))
            .unwrap_or_default()
    }
}

impl Blocks for Held<'_> {
    fn up_to(&mut self, at: u64, length: usize) -> &[u8] {
        let from = self.from(at);
        from.get(..length).unwrap_or(from)
    }

    fn size(&self) -> Option<u64> {
        Some(self.0.len() as u64)
    }

    fn rest(&mut self, at: u64) -> &[u8] {
        self.from(at)
    }

    fn can_hold(&self, at: u64, length: u64) -> bool {
        self.from(at).len() as u64 >= length
    }

    fn part(&mut self, at: u64, length: u64) -> Box<dyn Read + '_> {
        Box::new(self.from(at).take(length))
    }
}

/// An archive that passes by.
pub(super) struct Passing<'a> {
    from: &'a mut dyn Read,
    /// The place of the first byte that is held
    at: u64,
    held: Zeroizing<Vec<u8>>,
}

impl<'a> Passing<'a> {
    pub(super) fn new(from: &'a mut dyn Read) -> Self {
        Self {
            from,
            at: 0,
            held: Zeroizing::new(Vec::new()),
        }
    }

    /// Let everything before `at` pass. `false` when the end came first.
    fn go_to(&mut self, at: u64) -> bool {
        let Some(over) = at.checked_sub(self.at) else {
            return false;
        };
        let known = (self.held.len() as u64).min(over);
        self.held.drain(..usize::try_from(known).unwrap_or(0));
        self.at += known;
        let mut left = over - known;
        let mut piece =
            Zeroizing::new(vec![0u8; PIECE.min(usize::try_from(left).unwrap_or(PIECE))]);
        while left > 0 {
            let wanted = usize::try_from(left).unwrap_or(PIECE).min(piece.len());
            match self.from.read(piece.get_mut(..wanted).unwrap_or_default()) {
                Ok(0) | Err(_) => return false,
                Ok(n) => {
                    left = left.saturating_sub(n as u64);
                    self.at += n as u64;
                }
            }
        }
        true
    }

    /// Hold up to `length` bytes.
    fn hold(&mut self, length: usize) {
        if self.held.len() >= length {
            return;
        }
        let mut more = Zeroizing::new(Vec::with_capacity(length));
        more.extend_from_slice(&self.held);
        self.held = more;
        let wanted = (length - self.held.len()) as u64;
        // What was read before an error is kept: the archive ends there.
        let _ = (&mut *self.from).take(wanted).read_to_end(&mut self.held);
    }
}

impl Blocks for Passing<'_> {
    fn up_to(&mut self, at: u64, length: usize) -> &[u8] {
        if length > MOST_HELD || !self.go_to(at) {
            return &[];
        }
        self.hold(length);
        self.held.get(..length).unwrap_or(&self.held)
    }

    fn size(&self) -> Option<u64> {
        None
    }

    fn rest(&mut self, at: u64) -> &[u8] {
        if self.go_to(at) {
            &self.held
        } else {
            &[]
        }
    }

    fn can_hold(&self, _at: u64, _length: u64) -> bool {
        true
    }

    fn part(&mut self, at: u64, length: u64) -> Box<dyn Read + '_> {
        let there = self.go_to(at);
        Box::new(Part {
            left: if there { length } else { 0 },
            of: self,
        })
    }
}

/// One entry of an archive that passes by.
struct Part<'p, 'a> {
    of: &'p mut Passing<'a>,
    left: u64,
}

impl Read for Part<'_, '_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let most = usize::try_from(self.left)
            .unwrap_or(usize::MAX)
            .min(out.len());
        let Some(out) = out.get_mut(..most).filter(|out| !out.is_empty()) else {
            return Ok(0);
        };
        let n = if self.of.held.is_empty() {
            self.of.from.read(out)?
        } else {
            let n = self.of.held.len().min(out.len());
            for (to, from) in out.iter_mut().zip(self.of.held.drain(..n)) {
                *to = from;
            }
            n
        };
        self.of.at += n as u64;
        self.left = self.left.saturating_sub(n as u64);
        Ok(n)
    }
}

/// A file on disk, from its start, in pieces.
pub(super) struct FromStart<'a> {
    view: &'a mut FileView,
    at: u64,
    piece: Zeroizing<Vec<u8>>,
    used: usize,
}

impl<'a> FromStart<'a> {
    pub(super) fn new(view: &'a mut FileView) -> Self {
        Self {
            view,
            at: 0,
            piece: Zeroizing::new(Vec::new()),
            used: 0,
        }
    }
}

impl Read for FromStart<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.used >= self.piece.len() {
            self.piece = self
                .view
                .read_at(self.at, PIECE)
                .map_err(|_| io::Error::from(io::ErrorKind::Other))?;
            self.at += self.piece.len() as u64;
            self.used = 0;
        }
        let rest = self.piece.get(self.used..).unwrap_or_default();
        let n = rest.len().min(out.len());
        for (to, from) in out.iter_mut().zip(rest) {
            *to = *from;
        }
        self.used += n;
        Ok(n)
    }
}

/// Gives what a packed file holds while it is read.
pub(super) trait Unpacks: Read {
    fn state(&self) -> State;
}

/// How far the reading of a packed file came.
pub(super) struct State {
    /// The name that the file states, once its first header was read
    pub(super) name: Option<Option<String>>,
    /// How many bytes were unpacked
    pub(super) made: u64,
    /// The limit was reached
    pub(super) too_large: bool,
    /// The file was read to its end, and nothing was wrong with it
    pub(super) whole: bool,
}

/// What a gzip file holds, unpacked while it is read.
pub(super) struct Unpacking<'a> {
    from: &'a mut dyn Read,
    /// Packed bytes that were read and not yet unpacked
    packed: Zeroizing<Vec<u8>>,
    used: usize,
    /// No more packed bytes come
    ended: bool,
    /// The file ends inside the last member
    cut: bool,
    deflate: Deflate,
    inside: bool,
    /// The name that the file states
    name: Option<Option<String>>,
    /// How much may be unpacked, and how much of that is left
    most: u64,
    left: u64,
    blocks: BlockCount,
    /// The limit was reached
    too_large: bool,
    /// The file was read to its end, and nothing was wrong with it
    whole: bool,
}

impl Unpacks for Unpacking<'_> {
    fn state(&self) -> State {
        State {
            name: self.name.clone(),
            made: self.most.saturating_sub(self.left),
            too_large: self.too_large,
            whole: self.whole,
        }
    }
}

impl<'a> Unpacking<'a> {
    pub(super) fn new(from: &'a mut dyn Read, most: u64, blocks: BlockCount) -> Self {
        Self {
            from,
            packed: Zeroizing::new(Vec::new()),
            used: 0,
            ended: false,
            cut: false,
            deflate: Deflate::new(),
            inside: false,
            name: None,
            most,
            left: most,
            blocks,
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
        let mut more = Zeroizing::new(Vec::with_capacity(wanted.max(PIECE)));
        more.extend_from_slice(self.unread());
        self.used = 0;
        let missing = (more.capacity() - more.len()) as u64;
        let read = (&mut *self.from).take(missing).read_to_end(&mut more);
        self.ended = !matches!(read, Ok(n) if n as u64 == missing);
        self.packed = more;
    }

    /// Go to the data of the next member (RFC 1952, 2.2). `false` at the end.
    fn next_member(&mut self) -> bool {
        self.fill(PIECE / 2);
        // Zero bytes behind the last member are padding.
        while self.name.is_some() && self.unread().first() == Some(&0) {
            let zeros = self.unread().iter().take_while(|b| **b == 0).count();
            self.used += zeros;
            self.fill(PIECE / 2);
        }
        if self.unread().is_empty() {
            self.whole = self.name.is_some() && !self.cut;
            return false;
        }
        let Some((at, name)) = super::gzip_header(self.unread()) else {
            return false;
        };
        self.used += at;
        self.name.get_or_insert(name);
        self.deflate.start();
        self.inside = true;
        true
    }

    /// Give on what was unpacked, as much as is allowed.
    fn give(&mut self, out: &mut [u8]) -> usize {
        let left = usize::try_from(self.left).unwrap_or(usize::MAX);
        let piece = self.deflate.take(left.min(out.len()));
        for (to, from) in out.iter_mut().zip(piece) {
            *to = *from;
        }
        self.left = self.left.saturating_sub(piece.len() as u64);
        piece.len()
    }
}

impl Read for Unpacking<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            if self.deflate.is_ready() {
                self.too_large |= self.left == 0;
                return Ok(self.give(out));
            }
            if self.too_large || !self.inside && !self.next_member() {
                return Ok(0);
            }
            self.fill(1);
            let packed = self.packed.get(self.used..).unwrap_or_default();
            let (used, stream) = self.deflate.step(packed, &self.blocks);
            self.used += used;
            match stream {
                Stream::Open => {}
                Stream::Ended => {
                    // The check value and the length follow the data.
                    self.fill(8);
                    self.inside = false;
                    self.cut = self.unread().len() < 8;
                    self.used = self.used.saturating_add(8).min(self.packed.len());
                }
                Stream::TooMany => self.too_large = true,
                // More was not there when it was asked for: the file is cut.
                Stream::Waits if used > 0 || self.deflate.is_ready() => {}
                Stream::Waits | Stream::Damaged => {
                    // What came out last is not given on.
                    self.deflate.take(usize::MAX);
                    return Err(io::Error::from(io::ErrorKind::InvalidData));
                }
            }
        }
    }
}
