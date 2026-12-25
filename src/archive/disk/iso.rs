//! ISO 9660, the file system of CDs and DVDs, with the two ways to longer
//! names: Rock Ridge, which Unix uses, and Joliet, which Windows uses.
//!
//! A disk can have a second tree of folders for Joliet. Most often it leads to
//! the same files, but nothing ensures it, so a file that only the second
//! tree has is read from there.
//!
//! Sources: ECMA-119, the Joliet specification of Microsoft, and
//! `fs/isofs/rock.h` of Linux for the entries of Rock Ridge.

use super::folders::{Folder, Folders};
use super::{is_no_name, join, shown, Disk, Out, Pieces};
use crate::parse::{le_u16, le_u32};
use std::collections::HashSet;
use std::rc::Rc;
use zeroize::Zeroizing;

/// The size of a sector, and with it the unit a folder is read in.
const SECTOR: usize = 2048;
/// Where the descriptors of the volume begin.
const DESCRIPTORS: usize = 16 * SECTOR;
/// How many descriptors are looked at.
const MAX_DESCRIPTORS: usize = 64;
/// The most continuations of the fields of one entry that are followed.
const MAX_CONTINUED: usize = 32;

/// The mark of a descriptor, behind its type.
const MARK: &[u8] = b"CD001";

/// Whether a volume has a descriptor of ISO 9660 that leads to a folder.
pub(super) fn is(head: &[u8], size: u64) -> bool {
    let descriptors = head.get(DESCRIPTORS..).unwrap_or_default();
    size > (DESCRIPTORS + SECTOR) as u64
        && descriptors
            .as_chunks::<SECTOR>()
            .0
            .iter()
            .take_while(|sector| sector.get(1..6) == Some(MARK))
            .any(|sector| Tree::read(sector).is_some())
}

/// Whether a volume has the descriptors of UDF, by itself or beside those of
/// ISO 9660 (ECMA-167, 2/9.1 and 3/9.1).
pub(super) fn has_udf(head: &[u8]) -> bool {
    head.get(DESCRIPTORS..)
        .unwrap_or_default()
        .as_chunks::<SECTOR>()
        .0
        .iter()
        .any(|sector| matches!(sector.get(1..6), Some(b"NSR02" | b"NSR03" | b"BEA01")))
}

/// How the names of a tree are written.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Names {
    Plain,
    Joliet,
    /// With so many bytes to skip in front of the fields of each entry
    RockRidge(usize),
}

/// One tree of folders.
struct Tree {
    /// The size of a logical block
    block: u64,
    root: (u64, u64),
    names: Names,
}

impl Tree {
    /// The tree that a volume descriptor leads to.
    fn read(descriptor: &[u8]) -> Option<Self> {
        let names = match *descriptor.first()? {
            1 => Names::Plain,
            // One of the three marks says that the names are in UCS-2.
            2 if matches!(descriptor.get(88..91)?, [0x25, 0x2F, 0x40 | 0x43 | 0x45]) => {
                Names::Joliet
            }
            _ => return None,
        };
        let block = u64::from(le_u16(descriptor.get(128..)?)?);
        if !matches!(block, 512 | 1024 | 2048) {
            return None;
        }
        let root = Record::read(descriptor.get(156..190)?)?;
        Some(Self {
            block,
            root: (root.at(block)?, root.size),
            names,
        })
    }
}

/// One entry of a folder.
struct Record<'a> {
    extent: u64,
    /// Blocks of attributes in front of the content
    attributes: u64,
    size: u64,
    flags: u8,
    interleaved: bool,
    name: &'a [u8],
    /// The fields of Rock Ridge
    system: &'a [u8],
}

impl<'a> Record<'a> {
    fn read(bytes: &'a [u8]) -> Option<Self> {
        let length = usize::from(*bytes.first()?);
        let record = bytes.get(..length)?;
        let name_length = usize::from(*record.get(32)?);
        let name = record.get(33..33 + name_length)?;
        // The name is filled up so that what follows is at an even place.
        let behind = 33 + name_length + usize::from(name_length % 2 == 0);
        Some(Self {
            extent: u64::from(le_u32(record.get(2..)?)?),
            attributes: u64::from(*record.get(1)?),
            size: u64::from(le_u32(record.get(10..)?)?),
            flags: *record.get(25)?,
            interleaved: record.get(26..28)? != [0, 0],
            name,
            system: record.get(behind..).unwrap_or_default(),
        })
    }

    fn at(&self, block: u64) -> Option<u64> {
        (self.extent + self.attributes).checked_mul(block)
    }

    fn is_folder(&self) -> bool {
        self.flags & 0x02 != 0
    }
}

/// What the fields of Rock Ridge say of an entry.
#[derive(Default)]
struct Rock {
    name: Vec<u8>,
    /// The type of the file, in the upper four bits
    mode: Option<u32>,
    /// The folder that stands elsewhere because it would be too deep here
    child: Option<u64>,
    /// This folder stands here instead of where it belongs
    moved: bool,
    link: bool,
    packed: bool,
}

impl Rock {
    /// Read the fields: each has two letters, its length and a version. `CE`
    /// leads to a place with more of them.
    fn read(system: &[u8], disk: &Disk, block: u64, out: &mut Out<'_>) -> Self {
        let mut rock = Self::default();
        let mut area = Zeroizing::new(system.to_vec());
        for _ in 0..MAX_CONTINUED {
            let mut next = None;
            let mut rest: &[u8] = &area;
            while let Some((field, behind)) = field(rest) {
                rest = behind;
                let number = |at: usize| field.get(at..).and_then(le_u32);
                match field.get(..2) {
                    Some(b"NM") => rock.name.extend(field.get(5..).unwrap_or_default()),
                    Some(b"PX") => rock.mode = number(4),
                    Some(b"SL") => rock.link = true,
                    Some(b"CL") => rock.child = number(4).map(u64::from),
                    Some(b"RE") => rock.moved = true,
                    Some(b"ZF") => rock.packed = true,
                    Some(b"CE") => next = number(4).zip(number(12)).zip(number(20)),
                    Some(b"ST") => break,
                    _ => {}
                }
            }
            let Some(((at, offset), length)) = next else {
                return rock;
            };
            let at = (u64::from(at) * block).saturating_add(u64::from(offset));
            // Such a place is inside of one sector.
            let length = usize::try_from(length).unwrap_or(SECTOR).min(SECTOR);
            match out.table(&**disk, at, length) {
                Some(more) => area = more,
                None => return rock,
            }
            // Nothing leads to a place without a field.
            let first = field(&area).and_then(|(field, _)| field.first_chunk::<2>());
            out.whole &= first.is_some_and(|mark| mark.is_ascii()) || length == 0;
        }
        out.whole = false;
        rock
    }
}

/// The first field of an area, and what is behind it.
fn field(area: &[u8]) -> Option<(&[u8], &[u8])> {
    let length = usize::from(*area.get(2)?);
    if length < 4 {
        return None;
    }
    Some((area.get(..length)?, area.get(length..)?))
}

/// The number of bytes in front of the fields of each entry, when the volume
/// has them: the first entry of the first folder says so.
fn rock_ridge(disk: &Disk, tree: &Tree, out: &mut Out<'_>) -> Option<usize> {
    let sector = out.table(&**disk, tree.root.0, SECTOR)?;
    let first = Record::read(&sector)?;
    let (field, _) = field(first.system)?;
    match field {
        [b'S', b'P', _, _, 0xBE, 0xEF, skip, ..] => Some(usize::from(*skip)),
        _ => None,
    }
}

/// Read a volume. Returns where the files begin that were handed on.
pub(super) fn read(disk: &Disk, head: &[u8], out: &mut Out<'_>) -> HashSet<u64> {
    let mut trees = Vec::new();
    // The set of descriptors ends with one that says so. Without it, one that
    // leads to more files may be missing.
    let mut ended = false;
    for number in 0..MAX_DESCRIPTORS {
        let at = DESCRIPTORS + number * SECTOR;
        let Some(descriptor) = out.table(&**disk, at as u64, SECTOR) else {
            break;
        };
        if descriptor.get(1..6) != Some(MARK) {
            break;
        }
        if descriptor.first() == Some(&255) {
            ended = true;
            break;
        }
        if let Some(tree) = Tree::read(&descriptor) {
            // Several trees of one kind come from a newer standard, and lead
            // to the same files.
            if trees.iter().all(|t: &Tree| t.root != tree.root) {
                trees.push(tree);
            }
        }
    }
    out.whole &= ended;
    if has_udf(head) {
        out.closed("UDF file system beside ISO 9660");
    }
    for tree in &mut trees {
        if tree.names == Names::Plain {
            if let Some(skip) = rock_ridge(disk, tree, out) {
                tree.names = Names::RockRidge(skip);
            }
        }
    }
    // The tree with the best names comes first.
    trees.sort_by_key(|tree| match tree.names {
        Names::RockRidge(_) => 0,
        Names::Joliet => 1,
        Names::Plain => 2,
    });
    let mut walk = Walk {
        disk,
        files: HashSet::new(),
        folders: Folders::none(),
        moved: Folders::none(),
    };
    for (nth, tree) in trees.iter().enumerate() {
        if !walk.tree(tree, nth > 0, out) {
            break;
        }
    }
    walk.files
}

/// What was met so far.
struct Walk<'d> {
    disk: &'d Disk,
    /// Where the files begin
    files: HashSet<u64>,
    /// The folders that wait, each one by the place where it begins
    folders: Folders<Extent>,
    /// Those that stand where they do not belong. They are read from where
    /// they do. One that nothing leads to is read where it stands.
    moved: Folders<Extent>,
}

/// The place of a folder on the disk.
#[derive(Clone, Copy)]
struct Extent {
    at: u64,
    size: u64,
}

/// A file of which only a part was read: the parts have one entry each, one
/// behind the other.
struct Parts {
    name: Vec<u8>,
    pieces: Pieces,
}

impl Walk<'_> {
    /// Follow the folders of a tree. With `again` only files that were not
    /// met before are handed on. `false` when the image may give no more.
    fn tree(&mut self, tree: &Tree, again: bool, out: &mut Out<'_>) -> bool {
        let (at, size) = tree.root;
        if self.folders.is_new(at, out).is_none() {
            return false;
        }
        self.folders.begin(Extent { at, size });
        loop {
            let folder = match self.folders.next(out) {
                Some(folder) => folder,
                None => match self.moved.next(out) {
                    Some(folder) => match self.folders.is_new(folder.what.at, out) {
                        Some(true) => folder,
                        Some(false) => continue,
                        None => return false,
                    },
                    None => return true,
                },
            };
            let mut parts: Option<Parts> = None;
            // The folder itself and the one above it come first.
            let mut own = [[0u8], [1]].into_iter();
            let mut at = 0u64;
            while at < folder.what.size {
                let place = folder.what.at.saturating_add(at);
                let Some(sector) = out.table(&**self.disk, place, SECTOR) else {
                    if out.work == 0 {
                        return false;
                    }
                    break;
                };
                at += SECTOR as u64;
                let mut rest: &[u8] = &sector;
                // A length of zero fills the rest of a sector. The size of the
                // folder counts no sector that has no entry.
                out.whole &= rest.first().is_some_and(|length| *length != 0);
                while rest.first().is_some_and(|length| *length != 0) {
                    let Some(record) = Record::read(rest) else {
                        out.whole = false;
                        break;
                    };
                    let length = usize::from(rest.first().copied().unwrap_or(0));
                    rest = rest.get(length..).unwrap_or_default();
                    let first = own.next();
                    out.whole &= first.is_none_or(|name| record.name == name);
                    if matches!(record.name, [0] | [1]) {
                        out.whole &= first.is_some();
                        continue;
                    }
                    let entry = Entry {
                        folder: &folder,
                        tree,
                        again,
                    };
                    if !self.entry(&entry, &record, &mut parts, out) {
                        return false;
                    }
                }
            }
            out.whole &= own.next().is_none() && parts.is_none();
        }
    }

    fn entry(
        &mut self,
        entry: &Entry<'_>,
        record: &Record<'_>,
        parts: &mut Option<Parts>,
        out: &mut Out<'_>,
    ) -> bool {
        let block = entry.tree.block;
        let rock = match entry.tree.names {
            Names::RockRidge(skip) => {
                let system = record.system.get(skip..).unwrap_or_default();
                Rock::read(system, self.disk, block, out)
            }
            _ => Rock::default(),
        };
        let mut name = match entry.tree.names {
            _ if !rock.name.is_empty() => shown(&rock.name),
            Names::Joliet => without_version(&big_endian(record.name)),
            _ => without_version(&shown(record.name)),
        };
        if is_no_name(&name) {
            out.whole = false;
            return true;
        }
        // A second file under the same name (ECMA-119, 6.5.4 and 9.1.6).
        if record.flags & 0x04 != 0 {
            name.push_str(":associated");
        }
        let path = join(&entry.folder.path, &name);
        let Some(at) = record.at(block) else {
            out.damaged(&path);
            return true;
        };
        if let Some(child) = rock.child {
            // Only the folder itself says how large it is.
            let at = child.saturating_mul(block);
            let own = out.table(&**self.disk, at, SECTOR);
            let size = own.and_then(|sector| Record::read(&sector).map(|own| own.size));
            let Some(size) = size else {
                out.whole = false;
                return out.work > 0;
            };
            return self.enter(entry.folder, &name, Extent { at, size }, out);
        }
        if record.is_folder() {
            let size = record.size;
            let place = Extent { at, size };
            if !rock.moved {
                return self.enter(entry.folder, &name, place, out);
            }
            return !entry.folder.may_enter(out)
                || self.moved.wait(entry.folder, &name, place, out);
        }
        if rock.link {
            out.passed_over(true);
            return true;
        }
        match rock.mode.map_or(0, |mode| mode & 0xF000) {
            // A file, or one of which the type is not said.
            0x8000 | 0 => {}
            // A device, a pipe, a link or a socket
            kind @ (0x1000 | 0x2000 | 0x6000 | 0xA000 | 0xC000) => {
                out.passed_over(kind == 0xA000);
                return true;
            }
            // The entry says that it is no folder.
            _ => {
                out.whole = false;
                return true;
            }
        }
        self.file(entry, record, at, &path, &rock, parts, out)
    }

    /// Let a folder wait that is met for the first time.
    fn enter(
        &mut self,
        above: &Folder<Extent>,
        name: &str,
        place: Extent,
        out: &mut Out<'_>,
    ) -> bool {
        if !above.may_enter(out) {
            return true;
        }
        match self.folders.is_new(place.at, out) {
            Some(true) => self.folders.wait(above, name, place, out),
            Some(false) => true,
            None => false,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn file(
        &mut self,
        entry: &Entry<'_>,
        record: &Record<'_>,
        at: u64,
        path: &str,
        rock: &Rock,
        parts: &mut Option<Parts>,
        out: &mut Out<'_>,
    ) -> bool {
        // The parts of a large file follow each other and have one name.
        let mut file = match parts.take() {
            Some(before) if before.name == record.name => before,
            other => {
                // The last part of the one before is missing.
                out.whole &= other.is_none();
                Parts {
                    name: record.name.to_vec(),
                    pieces: Pieces::new(self.disk, 0),
                }
            }
        };
        let from = file.pieces.size;
        file.pieces.size = from.saturating_add(record.size);
        file.pieces.filled = file.pieces.size;
        let sound = file.pieces.add(from, record.size, at);
        if record.flags & 0x80 != 0 {
            *parts = Some(file);
            return true;
        }
        let first = file.pieces.runs.first().map_or(at, |run| run.at);
        if file.pieces.size > 0 {
            match out.is_new(&mut self.files, first) {
                None => return false,
                Some(false) if entry.again => return true,
                Some(_) => {}
            }
        }
        if rock.packed {
            out.unread(path, "file compressed by zisofs");
            return true;
        }
        if record.interleaved {
            out.unread(path, "interleaved file of ISO 9660");
            return true;
        }
        if !sound {
            out.damaged(path);
            return true;
        }
        if file.pieces.size == 0 && entry.again {
            return true;
        }
        out.file(path, Rc::new(file.pieces))
    }
}

/// Where an entry stands.
struct Entry<'t> {
    folder: &'t Folder<Extent>,
    tree: &'t Tree,
    again: bool,
}

/// A name in UCS-2 with the high byte first, as it is shown.
fn big_endian(name: &[u8]) -> String {
    let units = name
        .as_chunks::<2>()
        .0
        .iter()
        .map(|unit| u16::from_be_bytes(*unit));
    let text: String = char::decode_utf16(units)
        .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect();
    shown(text.as_bytes())
}

/// The name without the number of the version, and without the full stop that
/// stands behind a name that has no ending.
fn without_version(name: &str) -> String {
    let name = match name.rsplit_once(';') {
        Some((name, version)) if version.bytes().all(|b| b.is_ascii_digit()) => name,
        _ => name,
    };
    name.strip_suffix('.').unwrap_or(name).to_string()
}
