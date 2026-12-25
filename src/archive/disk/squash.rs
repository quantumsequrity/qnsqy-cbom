//! SquashFS 4, the packed file system of live systems, routers and other
//! devices.
//!
//! The content is unpacked block by block when it is asked for. Blocks packed
//! with zlib and with Zstandard are read; an image with another kind of
//! packing is named by it and not opened.
//!
//! Sources: `fs/squashfs/squashfs_fs.h` and `Documentation/filesystems/
//! squashfs.rst` of Linux.

use super::folders::{Folder, Folders};
use super::unpack::{damaged, Blocks, Method};
use super::{
    cut, exactly, has_wrong_bytes, is_no_name, join, shown, Disk, Out, Shared, MAX_PIECES,
};
use crate::fsio::ReadAt;
use crate::limits::hit;
use crate::parse::{le_u16, le_u32, le_u64};
use std::io;
use std::rc::Rc;

/// The most bytes a block of the tables holds when it is unpacked.
const TABLE_BLOCK: usize = 8192;
/// The mark of a file without a part in a block it shares with others.
const NO_FRAGMENT: u32 = u32::MAX;

/// What the superblock says.
struct System {
    method: Method,
    block: u64,
    fragments: u32,
    root: u64,
    inodes: u64,
    folders: u64,
    fragment_table: u64,
}

/// Whether a volume is one that is read.
pub(super) fn is(head: &[u8]) -> bool {
    System::read(head).is_some()
}

/// What is said of an image that is not read.
pub(super) fn closed(head: &[u8]) -> Option<&'static str> {
    if head.starts_with(b"sqsh") {
        return Some(OLD);
    }
    let read = head.starts_with(MARK).then(|| method(head))?;
    Some(read.err().unwrap_or("SquashFS image"))
}

const MARK: &[u8] = b"hsqs";
/// Versions before 4 had other tables, in both byte orders.
const OLD: &str = "SquashFS image of a version before 4";

/// How the blocks are packed, or the kind of an image that is not opened.
fn method(head: &[u8]) -> Result<Method, &'static str> {
    let half = |at: usize| head.get(at..).and_then(le_u16);
    match half(28) {
        Some(4) => {}
        Some(1..=3) => return Err(OLD),
        _ => return Err("SquashFS image"),
    }
    match half(20) {
        Some(1) => Ok(Method::Zlib),
        Some(6) => Ok(Method::Zstandard),
        Some(2) => Err("SquashFS image (LZMA)"),
        Some(3) => Err("SquashFS image (LZO)"),
        Some(4) => Err("SquashFS image (xz)"),
        Some(5) => Err("SquashFS image (LZ4)"),
        _ => Err("SquashFS image"),
    }
}

impl System {
    fn read(head: &[u8]) -> Option<Self> {
        let method = head.starts_with(MARK).then(|| method(head).ok())??;
        let wide = |at: usize| le_u64(head.get(at..)?);
        let block = u64::from(le_u32(head.get(12..)?)?);
        if !block.is_power_of_two() || !(4096..=1 << 20).contains(&block) {
            return None;
        }
        Some(Self {
            method,
            block,
            fragments: le_u32(head.get(16..)?)?,
            root: wide(32)?,
            inodes: wide(64)?,
            folders: wide(72)?,
            fragment_table: wide(80)?,
        })
    }
}

/// One block of a file.
#[derive(Debug, Clone, Copy)]
struct Block {
    at: u64,
    /// Its size on the disk; none for one that holds only zeros
    size: u32,
    /// Whether it is stored as it is
    plain: bool,
}

impl Block {
    /// The size as the tables have it, with a mark for a block that is not
    /// packed.
    fn new(at: u64, size: u32) -> Option<Self> {
        (size >> 25 == 0).then_some(Self {
            at,
            size: size & 0x00FF_FFFF,
            plain: size & 0x0100_0000 != 0,
        })
    }
}

/// A file whose blocks are unpacked when they are read.
#[derive(Debug)]
struct File {
    blocks: Rc<Blocks>,
    method: Method,
    /// The size of a whole block
    block: u64,
    size: u64,
    parts: Vec<Block>,
    /// The block it shares with others for its end, and the place in it
    end: Option<(Block, u64)>,
}

impl File {
    /// Copy from one unpacked or plain block.
    fn copy(&self, part: Block, inside: u64, to: &mut [u8]) -> io::Result<()> {
        if part.size == 0 {
            to.fill(0);
            return Ok(());
        }
        if part.plain {
            let end = inside.checked_add(to.len() as u64);
            if end.is_none_or(|end| end > u64::from(part.size)) {
                return Err(damaged());
            }
            let at = part.at.checked_add(inside).ok_or_else(cut)?;
            let read = self.blocks.disk.read_at(at, to)?;
            return if read == to.len() { Ok(()) } else { Err(cut()) };
        }
        let size = usize::try_from(part.size).map_err(|_| damaged())?;
        let most = usize::try_from(self.block).map_err(|_| damaged())?;
        let unpacked = self.blocks.get(self.method, part.at, size, most)?;
        let from = usize::try_from(inside).map_err(|_| damaged())?;
        let bytes = unpacked.get(from..).and_then(|rest| rest.get(..to.len()));
        to.copy_from_slice(bytes.ok_or_else(damaged)?);
        Ok(())
    }
}

impl ReadAt for File {
    fn size(&self) -> u64 {
        self.size
    }

    fn read_at(&self, offset: u64, out: &mut [u8]) -> io::Result<usize> {
        let left = usize::try_from(self.size.saturating_sub(offset)).unwrap_or(usize::MAX);
        let wanted = left.min(out.len());
        let mut rest = out.get_mut(..wanted).unwrap_or_default();
        let mut at = offset;
        while !rest.is_empty() {
            let (nth, inside) = (at / self.block, at % self.block);
            let here = usize::try_from(self.block - inside).unwrap_or(usize::MAX);
            let take = here.min(rest.len());
            let (piece, behind) = std::mem::take(&mut rest).split_at_mut(take);
            let part = usize::try_from(nth).ok().and_then(|n| self.parts.get(n));
            match (part, self.end) {
                (Some(part), _) => self.copy(*part, inside, piece)?,
                (None, Some((end, from))) => {
                    self.copy(end, from.saturating_add(inside), piece)?;
                }
                (None, None) => return Err(damaged()),
            }
            rest = behind;
            at = at.saturating_add(take as u64);
        }
        Ok(wanted)
    }
}

/// A place in a table: a block on the disk, and a byte in it when it is
/// unpacked.
struct Cursor {
    block: u64,
    inside: usize,
}

struct Volume {
    blocks: Rc<Blocks>,
    system: System,
}

impl Volume {
    /// A block of a table, and where the next one is. Its first two bytes are
    /// its size, with a mark for one that is not packed.
    fn table_block(&self, at: u64) -> io::Result<(Shared, u64)> {
        let header = exactly(&*self.blocks.disk, at, 2)?;
        let header = usize::from(le_u16(&header).ok_or_else(damaged)?);
        let size = match header & 0x7FFF {
            0 => 0x8000,
            size => size,
        };
        let data = at.checked_add(2).ok_or_else(cut)?;
        let next = data.checked_add(size as u64).ok_or_else(cut)?;
        let bytes = if header & 0x8000 != 0 {
            if size > TABLE_BLOCK {
                return Err(damaged());
            }
            Rc::new(exactly(&*self.blocks.disk, data, size)?)
        } else {
            let method = self.system.method;
            self.blocks.get(method, data, size, TABLE_BLOCK)?
        };
        Ok((bytes, next))
    }

    /// The next `length` bytes of a table, which can go over several blocks.
    fn take(&self, from: &mut Cursor, length: usize, out: &mut Out<'_>) -> Option<Vec<u8>> {
        let mut bytes = Vec::with_capacity(length.min(TABLE_BLOCK));
        while bytes.len() < length {
            if !out.step(0) {
                return None;
            }
            let (block, next) = self.table_block(from.block).ok()?;
            let there = block.get(from.inside..)?;
            let take = there.len().min(length - bytes.len());
            bytes.extend_from_slice(there.get(..take)?);
            from.inside += take;
            if from.inside >= block.len() {
                // An empty block would never end.
                if block.is_empty() {
                    return None;
                }
                *from = Cursor {
                    block: next,
                    inside: 0,
                };
            }
        }
        Some(bytes)
    }

    /// Where a reference to an inode or a folder leads: the block counted from
    /// the start of the table, and the place in it.
    fn cursor(table: u64, block: u64, inside: usize) -> Option<Cursor> {
        Some(Cursor {
            block: table.checked_add(block)?,
            inside: (inside < TABLE_BLOCK).then_some(inside)?,
        })
    }
}

/// Where the list of a folder is, and how long it is.
struct List {
    block: u64,
    inside: usize,
    size: u64,
}

/// What an inode is.
enum Inode {
    Folder(List),
    File(File),
    /// A link, a device or the like
    Other,
}

impl Volume {
    fn inode(&self, reference: u64, out: &mut Out<'_>) -> Option<Inode> {
        let inside = usize::try_from(reference & 0xFFFF).ok()?;
        let mut from = Self::cursor(self.system.inodes, reference >> 16, inside)?;
        let own = self.take(&mut from, 16, out)?;
        let half = |bytes: &[u8], at: usize| le_u16(bytes.get(at..)?);
        let word = |bytes: &[u8], at: usize| le_u32(bytes.get(at..)?);
        match half(&own, 0)? {
            1 => {
                let more = self.take(&mut from, 16, out)?;
                Some(Inode::Folder(List {
                    block: u64::from(word(&more, 0)?),
                    inside: usize::from(half(&more, 10)?),
                    size: u64::from(half(&more, 8)?),
                }))
            }
            8 => {
                let more = self.take(&mut from, 24, out)?;
                Some(Inode::Folder(List {
                    block: u64::from(word(&more, 8)?),
                    inside: usize::from(half(&more, 18)?),
                    size: u64::from(word(&more, 4)?),
                }))
            }
            2 => {
                let more = self.take(&mut from, 16, out)?;
                let start = u64::from(word(&more, 0)?);
                let end = (word(&more, 4)?, word(&more, 8)?);
                let size = u64::from(word(&more, 12)?);
                self.file(&mut from, start, size, end, out)
            }
            9 => {
                let more = self.take(&mut from, 40, out)?;
                let start = le_u64(&more)?;
                let size = le_u64(more.get(8..)?)?;
                let end = (word(&more, 28)?, word(&more, 32)?);
                self.file(&mut from, start, size, end, out)
            }
            3..=7 | 10..=14 => Some(Inode::Other),
            _ => None,
        }
    }

    /// The blocks of a file. Their sizes stand behind its inode; they lie one
    /// behind the other.
    fn file(
        &self,
        from: &mut Cursor,
        start: u64,
        size: u64,
        end: (u32, u32),
        out: &mut Out<'_>,
    ) -> Option<Inode> {
        let count = match end.0 {
            NO_FRAGMENT => size.div_ceil(self.system.block),
            _ => size / self.system.block,
        };
        let count = usize::try_from(count).ok().filter(|n| *n <= MAX_PIECES)?;
        let mut parts = Vec::new();
        let mut at = start;
        // The list is taken in pieces, so that a count that is not true ends
        // where the table does.
        while parts.len() < count {
            let many = (count - parts.len()).min(TABLE_BLOCK / 4);
            for size in self.take(from, many * 4, out)?.as_chunks::<4>().0 {
                let block = Block::new(at, le_u32(size)?)?;
                at = at.checked_add(u64::from(block.size))?;
                parts.push(block);
            }
        }
        let end = match end.0 {
            NO_FRAGMENT => None,
            number => Some((self.fragment(number, out)?, u64::from(end.1))),
        };
        Some(Inode::File(File {
            blocks: Rc::clone(&self.blocks),
            method: self.system.method,
            block: self.system.block,
            size,
            parts,
            end,
        }))
    }

    /// A block that holds the ends of several files. The table of them is in
    /// blocks like the others, and a list says where each of those is.
    fn fragment(&self, number: u32, out: &mut Out<'_>) -> Option<Block> {
        if number >= self.system.fragments {
            return None;
        }
        const ENTRY: usize = 16;
        let in_block = (TABLE_BLOCK / ENTRY) as u32;
        let list = u64::from(number / in_block) * 8;
        let at = self.system.fragment_table.checked_add(list)?;
        let block = le_u64(&out.table(&*self.blocks.disk, at, 8)?)?;
        let inside = usize::try_from(number % in_block).ok()? * ENTRY;
        let mut from = Cursor { block, inside };
        let entry = self.take(&mut from, ENTRY, out)?;
        Block::new(le_u64(&entry)?, le_u32(entry.get(8..)?)?)
    }

    /// Hand on what is in a folder. The names stand in groups whose inodes are
    /// in one block. `None` when the list is damaged: what is behind that place
    /// is not known. `Some(false)` when the image may be read no further.
    fn folder(
        &self,
        list: &List,
        folder: &Folder<u64>,
        folders: &mut Folders<u64>,
        out: &mut Out<'_>,
    ) -> Option<bool> {
        // The size counts the two entries for the folder itself and the one
        // above, which are not there, as three bytes.
        let mut left = list.size.checked_sub(3)?;
        let mut from = Self::cursor(self.system.folders, list.block, list.inside)?;
        while left > 0 {
            let header = self.take(&mut from, 12, out)?;
            let count = le_u32(&header)?.checked_add(1).filter(|n| *n <= 256)?;
            let block = u64::from(le_u32(header.get(4..)?)?);
            left = left.checked_sub(12)?;
            for _ in 0..count {
                let entry = self.take(&mut from, 8, out)?;
                let place = u64::from(le_u16(&entry)?);
                let kind = le_u16(entry.get(4..)?)?;
                let length = usize::from(le_u16(entry.get(6..)?)?) + 1;
                if length > 256 {
                    return None;
                }
                let name = self.take(&mut from, length, out)?;
                out.whole &= !has_wrong_bytes(&name);
                let name = shown(&name);
                left = left.checked_sub(8 + length as u64)?;
                if is_no_name(&name) {
                    return None;
                }
                if !self.entry(&name, kind, block << 16 | place, folder, folders, out) {
                    return Some(false);
                }
            }
        }
        Some(true)
    }

    /// Hand on one file, or let a folder wait. `false` when the image may be
    /// read no further.
    fn entry(
        &self,
        name: &str,
        kind: u16,
        reference: u64,
        folder: &Folder<u64>,
        folders: &mut Folders<u64>,
        out: &mut Out<'_>,
    ) -> bool {
        let inode = self.inode(reference, out);
        // The entry says the same of the type as its inode, which has a second
        // number for the longer form of each type.
        let kind = if kind > 7 { kind - 7 } else { kind };
        out.whole &= match &inode {
            Some(Inode::Folder(_)) => kind == 1,
            Some(Inode::File(_)) => kind == 2,
            Some(Inode::Other) => (3..=7).contains(&kind),
            None => true,
        };
        let more = match inode {
            Some(Inode::Folder(_)) => folders.add(folder, name, reference, reference, out),
            Some(Inode::File(file)) => out.file(&join(&folder.path, name), Rc::new(file)),
            Some(Inode::Other) => {
                out.passed_over(kind == 3);
                true
            }
            None => {
                out.damaged(&join(&folder.path, name));
                out.work > 0
            }
        };
        if self.blocks.used_up() {
            out.hits.insert(hit::ARCHIVE_BYTES.to_string());
            return false;
        }
        more
    }
}

/// Read a volume.
pub(super) fn read(disk: &Disk, head: &[u8], out: &mut Out<'_>) {
    let Some(system) = System::read(head) else {
        out.whole = false;
        return;
    };
    let volume = Volume {
        blocks: Rc::new(Blocks::new(disk, out.budget.blocks.clone())),
        system,
    };
    let mut folders = Folders::from_top(volume.system.root, volume.system.root);
    while let Some(folder) = folders.next(out) {
        let more = match volume.inode(folder.what, out) {
            Some(Inode::Folder(list)) => volume.folder(&list, &folder, &mut folders, out),
            _ => None,
        };
        out.whole &= more.is_some();
        if more == Some(false) || out.work == 0 {
            return;
        }
    }
}
