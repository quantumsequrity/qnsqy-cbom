//! Bounded reading of a part of a file: a program, one program of several in
//! a file, or a member of a static library.

use std::collections::BTreeMap;

use sha2::{Digest, Sha256};

use crate::error::Result;
use crate::fsio::FileView;
use crate::parse::hex;

/// The largest file whose hash is formed.
const MOST_HASHED: u64 = 256 * 1024 * 1024;
/// How many bytes of it are read at once.
const PIECE: u64 = 1024 * 1024;
/// The size of a block that is read for a small piece.
const BLOCK: u64 = 4096;
/// The most blocks kept.
const MOST_BLOCKS: usize = 256;

/// The byte order of the numbers in a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Order {
    /// The low byte first
    Little,
    /// The high byte first
    Big,
}

impl Order {
    /// The number in `data` at `at`, of `size` bytes (up to 8).
    pub fn number(self, data: &[u8], at: usize, size: usize) -> Option<u64> {
        let bytes = data.get(at..at.checked_add(size)?)?;
        let add = |sum: u64, byte: &u8| sum << 8 | u64::from(*byte);
        Some(match self {
            Self::Little => bytes.iter().rev().fold(0, add),
            Self::Big => bytes.iter().fold(0, add),
        })
    }

    /// The number of 16 bits at `at`.
    pub fn u16(self, data: &[u8], at: usize) -> Option<u16> {
        self.number(data, at, 2).and_then(|n| u16::try_from(n).ok())
    }

    /// The number of 32 bits at `at`.
    pub fn u32(self, data: &[u8], at: usize) -> Option<u32> {
        self.number(data, at, 4).and_then(|n| u32::try_from(n).ok())
    }

    /// The number of 32 bits at `at`, for a place in a file.
    pub fn place(self, data: &[u8], at: usize) -> Option<u64> {
        self.number(data, at, 4)
    }
}

/// A part of a file, with its places counted from its own start.
pub(super) struct Part<'a> {
    view: &'a mut FileView,
    start: u64,
    size: u64,
    blocks: BTreeMap<u64, Vec<u8>>,
}

impl<'a> Part<'a> {
    /// The whole file.
    pub fn whole(view: &'a mut FileView) -> Self {
        let size = view.size();
        Self {
            view,
            start: 0,
            size,
            blocks: BTreeMap::new(),
        }
    }

    /// A part of this part. What lies outside is left out.
    pub fn inner(&mut self, start: u64, size: u64) -> Part<'_> {
        let start = start.min(self.size);
        Part {
            start: self.start.saturating_add(start),
            size: size.min(self.size - start),
            view: self.view,
            blocks: BTreeMap::new(),
        }
    }

    /// The size in bytes.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// The path of the file.
    pub fn rel(&self) -> &str {
        self.view.rel()
    }

    /// The SHA-256 of this part in lower-case hexadecimal; `None` for one
    /// that is too large to be read whole.
    pub fn sha256(&mut self) -> Result<Option<String>> {
        if self.size > MOST_HASHED {
            return Ok(None);
        }
        let mut hash = Sha256::new();
        let mut at = 0;
        while at < self.size {
            let data = self.up_to(at, PIECE)?;
            if data.is_empty() {
                return Ok(None);
            }
            hash.update(&data);
            at = at.saturating_add(data.len() as u64);
        }
        Ok(Some(hex(&hash.finalize())))
    }

    /// Where a place of this part lies in the file.
    pub fn in_file(&self, at: u64) -> u64 {
        self.start.saturating_add(at)
    }

    /// `len` bytes at `at`; `None` when they do not all lie in the part.
    /// Nothing is reserved for a size that the part does not have.
    pub fn bytes(&mut self, at: u64, len: u64) -> Result<Option<Vec<u8>>> {
        let inside = at.checked_add(len).is_some_and(|end| end <= self.size);
        let Some(len) = usize::try_from(len).ok().filter(|_| inside) else {
            return Ok(None);
        };
        let read = self.view.read_at(self.start.saturating_add(at), len)?;
        Ok((read.len() == len).then(|| read.to_vec()))
    }

    /// Up to `len` bytes at `at`: fewer at the end of the part.
    pub fn up_to(&mut self, at: u64, len: u64) -> Result<Vec<u8>> {
        let len = len.min(self.size.saturating_sub(at));
        Ok(self.bytes(at, len)?.unwrap_or_default())
    }

    /// A few bytes at `at`, up to `len`, through a small store of blocks: for
    /// tables that point at many names, one after the other.
    fn small(&mut self, at: u64, len: usize) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        let mut from = at;
        while out.len() < len && from < self.size {
            let block = from / BLOCK;
            if !self.blocks.contains_key(&block) {
                if self.blocks.len() >= MOST_BLOCKS {
                    self.blocks.clear();
                }
                let read = self.up_to(block * BLOCK, BLOCK)?;
                self.blocks.insert(block, read);
            }
            let held = self
                .blocks
                .get(&block)
                .and_then(|held| held.get(usize::try_from(from % BLOCK).unwrap_or(0)..))
                .unwrap_or(&[]);
            if held.is_empty() {
                break;
            }
            let take = held.len().min(len - out.len());
            out.extend(held.iter().take(take));
            from = from.saturating_add(take as u64);
        }
        Ok(out)
    }

    /// `len` bytes of a small table at `at`.
    pub fn entry(&mut self, at: u64, len: usize) -> Result<Option<Vec<u8>>> {
        let read = self.small(at, len)?;
        Ok((read.len() == len).then_some(read))
    }

    /// The name at `at`: what stands in front of the next zero byte, when it
    /// is printable and at most `most` characters long.
    pub fn name(&mut self, at: u64, most: usize) -> Result<Option<String>> {
        let read = self.small(at, most + 1)?;
        Ok(name_in(&read, 0, most).map(str::to_string))
    }
}

/// The name in `data` at `at`: what stands in front of the next zero byte,
/// when it is printable ASCII and at most `most` characters long.
pub(super) fn name_in(data: &[u8], at: usize, most: usize) -> Option<&str> {
    let rest = data.get(at..)?;
    let rest = rest.get(..rest.len().min(most.saturating_add(1)))?;
    let end = rest.iter().position(|byte| *byte == 0)?;
    let name = rest.get(..end)?;
    let plain = !name.is_empty() && name.iter().all(|b| (0x21..0x7F).contains(b) || *b == b' ');
    std::str::from_utf8(name).ok().filter(|_| plain)
}
