//! Files that hold a disk in another form than byte for byte: QCOW2 of QEMU,
//! VHD of Microsoft in the form that grows, and VMDK of VMware in the forms
//! that grow or are packed. The system image that Windows 7 makes of itself is
//! a VHD of this kind.
//!
//! All of them divide the disk into blocks of one size and have tables that
//! say where each block is in the file. A block that was never written is in
//! no table and reads as zeros. An image that holds only what changed against
//! another file is not opened: what is not in it cannot be known.
//!
//! Sources: `docs/interop/qcow2.rst` of QEMU, the VHD Image Format
//! Specification of Microsoft, and the descriptions of VHD and VMDK by the
//! libyal project.

use super::unpack::{damaged, Blocks, Method};
use super::{cut, exactly, Cache, Disk, Out};
use crate::fsio::ReadAt;
use crate::parse::{be_u32, le_u16, le_u32, le_u64};
use std::io;
use std::rc::Rc;
use zeroize::Zeroizing;

/// The unit in which VHD and VMDK count.
const SECTOR: u64 = 512;
/// How much of a table is read at once. The tables begin at a sector and their
/// numbers have 4 or 8 bytes, so none goes over the end of a page.
const PAGE: u64 = 4096;
/// How many of these pages are kept.
const PAGES: usize = 64;

/// The kinds of files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Form {
    Qcow2,
    Vhd,
    Vmdk,
}

/// The form of a file, by its first bytes.
pub(super) fn form(head: &[u8]) -> Option<Form> {
    if head.starts_with(b"QFI\xFB") {
        Some(Form::Qcow2)
    } else if head.starts_with(b"conectix") {
        Some(Form::Vhd)
    } else if head.starts_with(b"KDMV") {
        Some(Form::Vmdk)
    } else {
        None
    }
}

impl Form {
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Qcow2 => "QCOW2 disk image",
            Self::Vhd => "VHD disk image",
            Self::Vmdk => "VMDK disk image",
        }
    }
}

/// Where a block of the disk is in the file.
enum Place {
    /// It was never written
    Nowhere,
    Plain(u64),
    Packed {
        method: Method,
        at: u64,
        size: usize,
    },
}

/// The tables of a file.
#[derive(Debug)]
enum Tables {
    Qcow2 {
        first: u64,
        count: u64,
        bits: u32,
        packed: Method,
        /// Whether a mark says that a block holds only zeros
        zeros: bool,
    },
    Vhd {
        table: u64,
        count: u64,
        /// Bytes in front of the content of a block
        skip: u64,
    },
    Vmdk {
        first: u64,
        /// The numbers in a table of the second step
        entries: u64,
        packed: bool,
        zeros: bool,
    },
}

/// The disk in such a file.
#[derive(Debug)]
pub(super) struct Mapped {
    tables: Tables,
    size: u64,
    /// The size of a block
    block: u64,
    pages: Cache,
    blocks: Blocks,
}

fn be_u64(bytes: &[u8]) -> Option<u64> {
    Some(u64::from_be_bytes(*bytes.first_chunk()?))
}

impl Mapped {
    /// Whether as much was unpacked as one image may ask for.
    pub(super) fn used_up(&self) -> bool {
        self.blocks.used_up()
    }

    /// The number at the place `at` of a table.
    fn number<T>(&self, at: u64, read: impl Fn(&[u8]) -> Option<T>) -> io::Result<T> {
        let disk = &*self.blocks.disk;
        let page = at - at % PAGE;
        let held = self.pages.get(page, || {
            let length = disk.size().saturating_sub(page).min(PAGE);
            exactly(disk, page, usize::try_from(length).map_err(|_| cut())?)
        })?;
        let inside = usize::try_from(at - page).map_err(|_| cut())?;
        held.get(inside..).and_then(read).ok_or_else(cut)
    }

    /// Where the block with this number is.
    fn place(&self, number: u64) -> io::Result<Place> {
        // Every table ends in the file, so none of these sums is too large
        // for one that is sound.
        let entry = |table: u64, nth: u64, size: u64| {
            let at = nth.checked_mul(size).and_then(|n| table.checked_add(n));
            at.ok_or_else(damaged)
        };
        let place = match self.tables {
            Tables::Qcow2 {
                first,
                count,
                bits,
                packed,
                zeros,
            } => {
                let entries = self.block / 8;
                let (table, nth) = (number / entries, number % entries);
                if table >= count {
                    return Err(damaged());
                }
                let table = self.number(entry(first, table, 8)?, be_u64)? & OFFSET;
                if table == 0 {
                    return Ok(Place::Nowhere);
                }
                let value = self.number(entry(table, nth, 8)?, be_u64)?;
                if value & 1 << 62 != 0 {
                    // The place, and behind it how many further sectors the
                    // packed block goes over.
                    let width = 62 - (bits - 8);
                    let at = value & ((1 << width) - 1);
                    let sectors = (value & !(3 << 62)) >> width;
                    let size = (sectors + 1) * SECTOR - at % SECTOR;
                    // The last block of a file is not filled up to a sector.
                    let there = self.blocks.disk.size().saturating_sub(at);
                    Place::Packed {
                        method: packed,
                        at,
                        size: usize::try_from(size.min(there)).map_err(|_| damaged())?,
                    }
                } else if value & OFFSET == 0 || zeros && value & 1 != 0 {
                    Place::Nowhere
                } else {
                    Place::Plain(value & OFFSET)
                }
            }
            Tables::Vhd { table, count, skip } => {
                if number >= count {
                    return Err(damaged());
                }
                match self.number(entry(table, number, 4)?, be_u32)? {
                    u32::MAX => Place::Nowhere,
                    // The file begins with its own header, and not with a
                    // block.
                    0 => return Err(damaged()),
                    sector => Place::Plain(u64::from(sector) * SECTOR + skip),
                }
            }
            Tables::Vmdk {
                first,
                entries,
                packed,
                zeros,
            } => {
                let free = |sector: u32| sector == 0 || zeros && sector == 1;
                let table = self.number(entry(first, number / entries, 4)?, le_u32)?;
                if free(table) {
                    return Ok(Place::Nowhere);
                }
                let table = u64::from(table) * SECTOR;
                let sector = self.number(entry(table, number % entries, 4)?, le_u32)?;
                let at = u64::from(sector) * SECTOR;
                if free(sector) {
                    Place::Nowhere
                } else if packed {
                    // In front of each block stand its number and its size.
                    let header = exactly(&*self.blocks.disk, at, 12)?;
                    let size = header.get(8..).and_then(le_u32).ok_or_else(cut)?;
                    // One that cannot be packed grows a little.
                    let most = self.block.saturating_mul(2);
                    if u64::from(size) > most {
                        return Err(damaged());
                    }
                    Place::Packed {
                        method: Method::Zlib,
                        at: at + 12,
                        size: usize::try_from(size).map_err(|_| damaged())?,
                    }
                } else {
                    Place::Plain(at)
                }
            }
        };
        Ok(place)
    }
}

/// The part of a number in the tables of QCOW2 that is a place.
const OFFSET: u64 = 0x00FF_FFFF_FFFF_FE00;

impl ReadAt for Mapped {
    fn size(&self) -> u64 {
        self.size
    }

    fn read_at(&self, offset: u64, out: &mut [u8]) -> io::Result<usize> {
        let left = usize::try_from(self.size.saturating_sub(offset)).unwrap_or(usize::MAX);
        let wanted = left.min(out.len());
        let mut rest = out.get_mut(..wanted).unwrap_or_default();
        let mut at = offset;
        while !rest.is_empty() {
            let inside = at % self.block;
            let here = usize::try_from(self.block - inside).unwrap_or(usize::MAX);
            let take = here.min(rest.len());
            let (piece, behind) = std::mem::take(&mut rest).split_at_mut(take);
            match self.place(at / self.block)? {
                Place::Nowhere => piece.fill(0),
                Place::Plain(place) => {
                    let place = place.checked_add(inside).ok_or_else(cut)?;
                    if self.blocks.disk.read_at(place, piece)? < take {
                        return Err(cut());
                    }
                }
                Place::Packed { method, at, size } => {
                    let most = usize::try_from(self.block).map_err(|_| damaged())?;
                    let unpacked = self.blocks.get(method, at, size, most)?;
                    let from = usize::try_from(inside).map_err(|_| damaged())?;
                    let bytes = unpacked.get(from..).and_then(|rest| rest.get(..take));
                    piece.copy_from_slice(bytes.ok_or_else(damaged)?);
                }
            }
            rest = behind;
            at = at.saturating_add(take as u64);
        }
        Ok(wanted)
    }
}

/// Why the disk in a file is not read.
type Refused = &'static str;

/// The disk in a file of this form. An error is the kind that is said of a
/// file that is not opened.
pub(super) fn open(
    form: Form,
    file: &Disk,
    head: &[u8],
    out: &mut Out<'_>,
) -> Result<Rc<Mapped>, Refused> {
    let read = match form {
        Form::Qcow2 => qcow2(head, out),
        Form::Vhd => vhd(file, head),
        Form::Vmdk => vmdk(file, head, out),
    };
    let (tables, size, block) = read.unwrap_or(Err(form.name()))?;
    Ok(Rc::new(Mapped {
        tables,
        size,
        block,
        pages: Cache::new(PAGES),
        blocks: Blocks::new(file, out.budget.blocks.clone()),
    }))
}

/// The tables, the size of the disk and the size of a block. `None` when the
/// header says something that cannot be.
type Read = Option<Result<(Tables, u64, u64), Refused>>;

fn qcow2(head: &[u8], out: &mut Out<'_>) -> Read {
    let word = |at: usize| head.get(at..).and_then(be_u32);
    let wide = |at: usize| head.get(at..).and_then(be_u64);
    let version = word(4)?;
    // What an image needs that was made with a newer program.
    let features = match version {
        2 => 0,
        3 => wide(72)?,
        _ => return None,
    };
    if word(32)? != 0 {
        return Some(Err("encrypted QCOW2 disk image"));
    }
    if wide(8)? != 0 {
        return Some(Err("QCOW2 disk image that needs another file"));
    }
    if features & 0b100 != 0 {
        return Some(Err("QCOW2 disk image with its content in another file"));
    }
    if features & !0b1011 != 0 {
        return Some(Err("QCOW2 disk image of a newer kind"));
    }
    // An image that says of itself that it is damaged.
    out.whole &= features & 0b10 == 0;
    // Only the present state of the disk is read, not the ones that were kept.
    if word(60)? != 0 {
        out.closed("snapshot in a QCOW2 disk image");
    }
    let packed = match head.get(104).filter(|_| features & 0b1000 != 0) {
        None | Some(0) => Method::Deflate,
        Some(1) => Method::Zstandard,
        Some(_) => return Some(Err("QCOW2 disk image of a newer kind")),
    };
    let bits = word(20)?;
    if !(9..=21).contains(&bits) {
        return None;
    }
    let tables = Tables::Qcow2 {
        first: wide(40).filter(|at| at % 8 == 0)?,
        count: u64::from(word(36)?),
        bits,
        packed,
        zeros: version > 2,
    };
    Some(Ok((tables, wide(24)?, 1 << bits)))
}

fn vhd(file: &Disk, head: &[u8]) -> Read {
    match head.get(60..).and_then(be_u32)? {
        // The disk itself has been read as it is.
        2 => return None,
        3 => {}
        4 => return Some(Err("VHD disk image that needs another file")),
        _ => return None,
    }
    let size = head.get(40..).and_then(be_u64)?;
    let header = head.get(16..).and_then(be_u64)?;
    let header = exactly(&**file, header, 1024).ok()?;
    if !header.starts_with(b"cxsparse") {
        return None;
    }
    let block = u64::from(header.get(32..).and_then(be_u32)?);
    if !block.is_power_of_two() || !(4096..=1 << 28).contains(&block) {
        return None;
    }
    let tables = Tables::Vhd {
        table: header.get(16..).and_then(be_u64).filter(|at| at % 4 == 0)?,
        count: u64::from(header.get(28..).and_then(be_u32)?),
        // One bit for each sector, filled up to a whole sector.
        skip: (block / (SECTOR * 8)).next_multiple_of(SECTOR),
    };
    Some(Ok((tables, size, block)))
}

/// The end of a packed VMDK has a second header, which knows where the tables
/// are that were written after the content.
const AT_END: u64 = u64::MAX;

fn vmdk(file: &Disk, head: &[u8], out: &mut Out<'_>) -> Read {
    let word = |head: &[u8], at: usize| head.get(at..).and_then(le_u32);
    let wide = |head: &[u8], at: usize| head.get(at..).and_then(le_u64);
    if !matches!(word(head, 4)?, 1..=3) {
        return None;
    }
    let flags = word(head, 8)?;
    let packed = flags & 0x1_0000 != 0;
    if packed && le_u16(head.get(77..)?)? != 1 {
        return None;
    }
    if let Some(text) = vmdk_descriptor(file, wide(head, 28)?, wide(head, 36)?, out) {
        let value = |name: &str| {
            text.lines().find_map(|line| {
                let (key, value) = line.split_once('=')?;
                let same = key.trim().eq_ignore_ascii_case(name);
                same.then(|| value.trim().trim_matches('"').to_ascii_lowercase())
            })
        };
        if value("parentCID").is_some_and(|parent| parent != "ffffffff") {
            return Some(Err("VMDK disk image that needs another file"));
        }
    }
    let second = flags & 2 != 0;
    let place = if second { 48 } else { 56 };
    let mut first = wide(head, place)?;
    if first == AT_END {
        let end = file.size().checked_sub(1024)?;
        let footer = exactly(&**file, end, 512).ok()?;
        if !footer.starts_with(b"KDMV") {
            return None;
        }
        first = wide(&footer, place)?;
    }
    let block = wide(head, 20)?.checked_mul(SECTOR)?;
    let entries = u64::from(word(head, 44)?);
    if !block.is_power_of_two() || !(4096..=1 << 26).contains(&block) || entries == 0 {
        return None;
    }
    let tables = Tables::Vmdk {
        first: first.checked_mul(SECTOR).filter(|at| *at != 0)?,
        entries,
        packed,
        zeros: flags & 4 != 0,
    };
    Some(Ok((tables, wide(head, 12)?.checked_mul(SECTOR)?, block)))
}

/// The text in the file that describes it.
fn vmdk_descriptor(file: &Disk, at: u64, sectors: u64, out: &mut Out<'_>) -> Option<String> {
    if at == 0 {
        return None;
    }
    let at = at.checked_mul(SECTOR)?;
    let length = sectors.checked_mul(SECTOR)?.min(64 * 1024);
    let text: Zeroizing<Vec<u8>> = out.table(&**file, at, usize::try_from(length).ok()?)?;
    Some(String::from_utf8_lossy(&text).into_owned())
}
