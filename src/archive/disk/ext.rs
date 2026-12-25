//! ext2, ext3 and ext4, the file systems of most Linux computers.
//!
//! The folders are followed from the one at the top, so a deleted file is not
//! seen. The journal is not replayed: when the file system says that its
//! journal holds changes, the report says that they were not applied.
//!
//! Source: `Documentation/filesystems/ext4` of the Linux kernel, whose pages
//! are named beside what is taken from them.

use super::folders::{Folder, Folders};
use super::{exactly, has_wrong_bytes, is_no_name, join, shown, Disk, Out, Pieces, Small};
use crate::parse::{le_u16, le_u32};
use std::rc::Rc;
use zeroize::Zeroizing;

/// Where the superblock is.
const SUPERBLOCK: usize = 1024;
/// The folder at the top (`special_inodes.rst`).
const ROOT: u32 = 2;

/// The features without which a volume cannot be read as it says
/// (`super.rst`, `s_feature_incompat`).
mod feature {
    pub const FILE_TYPE: u32 = 0x2;
    pub const RECOVER: u32 = 0x4;
    pub const JOURNAL_DEVICE: u32 = 0x8;
    pub const META_GROUPS: u32 = 0x10;
    pub const WIDE: u32 = 0x80;
    pub const LARGE_FOLDERS: u32 = 0x4000;
    /// All that this reader knows how to read, or that change nothing for it:
    /// compression (said for each file), extents, multiple mount protection,
    /// flexible groups, large attributes, the seed of the checksums, large
    /// folders, inline data, encryption (said for each file) and folders
    /// without a difference of case.
    pub const KNOWN: u32 = 0x3E7D7 | FILE_TYPE;
}

/// The marks of a file (`inodes.rst`, `i_flags`).
const COMPRESSED: u32 = 0x4;
const ENCRYPTED: u32 = 0x800;
const EXTENTS: u32 = 0x8_0000;
const INLINE: u32 = 0x1000_0000;

/// What the superblock says.
struct System {
    /// Bytes in a block
    block: u64,
    /// The number of the first block of the first group
    first: u64,
    blocks_per_group: u64,
    inodes_per_group: u32,
    inodes: u32,
    inode_size: usize,
    /// Bytes in the description of a group
    description: u64,
    features: u32,
    /// The first group whose descriptions stand with it
    first_meta: u64,
    /// Whether only some of the groups have a copy of the superblock
    sparse: bool,
    /// Whether the tables end with a sum over them
    summed: bool,
    /// The two groups that have one, when only these do
    backups: Option<(u32, u32)>,
}

impl System {
    fn read(head: &[u8]) -> Option<Self> {
        let sb = head.get(SUPERBLOCK..SUPERBLOCK + 1024)?;
        let word = |at: usize| le_u32(sb.get(at..)?);
        let half = |at: usize| le_u16(sb.get(at..)?);
        if half(0x38)? != 0xEF53 || word(0x18)? > 6 || word(0x4C)? > 1 {
            return None;
        }
        let block = 1024u64 << word(0x18)?;
        let old = word(0x4C)? == 0;
        let features = if old { 0 } else { word(0x60)? };
        let compatible = if old { 0 } else { word(0x5C)? };
        let inode_size = if old { 128 } else { usize::from(half(0x58)?) };
        let description = match u64::from(half(0xFE)?) {
            size if features & feature::WIDE != 0 => size,
            _ => 32,
        };
        let system = Self {
            block,
            first: u64::from(word(0x14)?),
            blocks_per_group: u64::from(word(0x20)?),
            inodes_per_group: word(0x28)?,
            inodes: word(0)?,
            inode_size,
            description,
            features,
            first_meta: u64::from(word(0x104)?),
            sparse: !old && word(0x64)? & 1 != 0,
            summed: !old && word(0x64)? & 0x400 != 0,
            backups: match compatible & 0x200 {
                0 => None,
                _ => Some((word(0x24C)?, word(0x250)?)),
            },
        };
        let sound = system.first <= 1
            && system.blocks_per_group > 0
            && system.blocks_per_group <= 8 * 65_536 * 16
            && system.inodes_per_group > 0
            && system.inodes >= 11
            && inode_size.is_power_of_two()
            && (128..=block).contains(&(inode_size as u64))
            && description.is_power_of_two()
            && (32..=1024).contains(&description);
        sound.then_some(system)
    }

    fn has(&self, feature: u32) -> bool {
        self.features & feature != 0
    }

    /// Whether a group begins with a copy of the superblock: every group in
    /// the oldest form, else the first two and the powers of 3, 5 and 7
    /// (`blockgroup.rst`).
    fn has_superblock(&self, group: u64) -> bool {
        if let Some((one, two)) = self.backups {
            return group == 0 || group == u64::from(one) || group == u64::from(two);
        }
        let power_of = |base: u64| {
            let mut value = base;
            while value < group {
                value = value.saturating_mul(base);
            }
            value == group
        };
        !self.sparse || group <= 1 || [3, 5, 7].into_iter().any(power_of)
    }

    /// The entry of a folder at the start of `rest`. `None` when it cannot be
    /// one, by the rules of `__ext4_check_dir_entry` of Linux: then nothing is
    /// known of what is behind it either.
    fn entry<'b>(&self, rest: &'b [u8]) -> Option<Entry<'b>> {
        // With blocks of 64 KiB a length that fills the block does not fit in
        // the field (`ext4_rec_len_from_disk`). In a smaller block it is
        // damage, and so is a block of zeros.
        let length = match usize::from(le_u16(rest.get(4..)?)?) {
            0xFFFF if self.block == 65_536 => 65_536,
            // Old programs wrote it so, but none that writes sums.
            0 if self.block == 65_536 && !self.summed => 65_536,
            length => length,
        };
        // In the newer form the upper byte is the type of the file.
        let name_length = le_u16(rest.get(6..)?)?;
        let [low, high] = name_length.to_le_bytes();
        let (name_length, kind) = match self.has(feature::FILE_TYPE) {
            true => (usize::from(low), high),
            false => (usize::from(name_length), 0),
        };
        let sound = length >= 12
            && length.is_multiple_of(4)
            && length <= rest.len()
            && name_length.checked_add(8)? <= length;
        Some(Entry {
            number: le_u32(rest)?,
            kind,
            name: rest.get(8..8 + name_length).filter(|_| sound)?,
            length,
        })
    }

    /// Where the description of a group is, in bytes. They stand together
    /// behind the superblock, or, in the form for large volumes, with the
    /// first group of those that one block describes.
    fn description_at(&self, group: u64) -> Option<u64> {
        let in_block = self.block / self.description;
        let (nth, inside) = (group / in_block, (group % in_block) * self.description);
        let block = if self.has(feature::META_GROUPS) && nth >= self.first_meta {
            let first = nth.checked_mul(in_block)?;
            first
                .checked_mul(self.blocks_per_group)?
                .checked_add(self.first)?
                .checked_add(u64::from(self.has_superblock(first)))?
        } else {
            // With blocks of 1024 bytes the superblock fills block 1, else it
            // is in block 0.
            (SUPERBLOCK as u64 / self.block)
                .checked_add(1)?
                .checked_add(nth)?
        };
        block.checked_mul(self.block)?.checked_add(inside)
    }
}

/// Whether a volume has the superblock of ext2, ext3 or ext4.
pub(super) fn is(head: &[u8], size: u64) -> bool {
    size > 8 * 1024 && System::read(head).is_some()
}

/// Read a volume.
pub(super) fn read(disk: &Disk, head: &[u8], out: &mut Out<'_>) {
    let Some(system) = System::read(head) else {
        out.whole = false;
        return;
    };
    if system.has(feature::JOURNAL_DEVICE) {
        out.closed("journal of ext4 on a disk of its own");
        return;
    }
    if system.features & !feature::KNOWN != 0 {
        out.closed("ext4 file system with a feature this tool does not know");
        return;
    }
    if system.has(feature::RECOVER) {
        out.closed("journal of ext3 or ext4 with changes that were not applied");
    }
    let mut volume = Volume {
        disk,
        system,
        group: None,
    };
    volume.walk(out);
}

/// One entry of a folder (`directory.rst`).
struct Entry<'b> {
    /// The number of its inode; none for an entry that is not in use
    number: u32,
    /// What it says of the type of the file, or nothing
    kind: u8,
    name: &'b [u8],
    /// Where the next entry begins
    length: usize,
}

/// A file or folder as its inode describes it.
struct Inode {
    /// The type is in the upper four bits
    mode: u16,
    /// How many names lead to it
    links: u16,
    size: u64,
    flags: u32,
    bytes: Zeroizing<Vec<u8>>,
}

impl Inode {
    fn is_folder(&self) -> bool {
        self.mode & 0xF000 == 0x4000
    }

    fn is_file(&self) -> bool {
        self.mode & 0xF000 == 0x8000
    }

    /// The type as an entry of a folder says it. `None` for an inode that is
    /// not in use: it has no type or no name, and no folder may lead to it.
    fn kind(&self) -> Option<u8> {
        let kind = match self.mode >> 12 {
            0x8 => 1,
            0x4 => 2,
            0x2 => 3,
            0x6 => 4,
            0x1 => 5,
            0xC => 6,
            0xA => 7,
            _ => return None,
        };
        (self.links > 0).then_some(kind)
    }

    /// The 60 bytes that lead to the content (`ifork.rst`).
    fn fork(&self) -> &[u8] {
        self.bytes.get(0x28..0x64).unwrap_or_default()
    }

    /// The value that continues content which is kept in the inode: the
    /// attribute `system.data` in the room behind the inode's own fields
    /// (`inlinedata.rst`, `attributes.rst`).
    fn more_inline(&self) -> Option<&[u8]> {
        let own = 128 + usize::from(le_u16(self.bytes.get(0x80..)?)?);
        let area = self.bytes.get(own..)?;
        if le_u32(area)? != 0xEA02_0000 {
            return None;
        }
        let entries = area.get(4..)?;
        let mut rest = entries;
        while rest.get(..4)? != [0; 4] {
            let name = usize::from(*rest.first()?);
            let value_at = usize::from(le_u16(rest.get(2..)?)?);
            let value_size = usize::try_from(le_u32(rest.get(8..)?)?).ok()?;
            if *rest.get(1)? == 7 && rest.get(16..16 + name)? == b"data" {
                return entries.get(value_at..value_at.checked_add(value_size)?);
            }
            rest = rest.get((16 + name).next_multiple_of(4)..)?;
        }
        None
    }
}

/// How the content of a file was found.
enum Content {
    There(Disk),
    /// Not read, for this reason
    Closed(&'static str),
    Damaged,
}

struct Volume<'d> {
    disk: &'d Disk,
    system: System,
    /// The group asked for last, and where its inodes are
    group: Option<(u32, u64)>,
}

impl Volume<'_> {
    /// Follow the folders from the one at the top.
    fn walk(&mut self, out: &mut Out<'_>) {
        let mut folders = Folders::from_top(u64::from(ROOT), ROOT);
        while let Some(folder) = folders.next(out) {
            let inode = self.inode(folder.what, out);
            let Some(inode) = inode.filter(|inode| inode.kind() == Some(2)) else {
                out.whole = false;
                continue;
            };
            if !self.folder(&inode, &folder, &mut folders, out) {
                return;
            }
        }
    }

    /// Hand on what is in a folder. `false` when the image may be read no
    /// further. The index that a large folder has looks like entries that are
    /// not in use, so it needs no care (`directory.rst`).
    fn folder(
        &mut self,
        inode: &Inode,
        folder: &Folder<u32>,
        folders: &mut Folders<u32>,
        out: &mut Out<'_>,
    ) -> bool {
        if inode.flags & INLINE != 0 {
            // The number of the folder above comes first, in place of the two
            // entries that every other folder begins with.
            let own = inode.fork().get(4..).unwrap_or_default();
            let more = inode.more_inline().unwrap_or_default();
            return self.entries(own, false, inode, folder, folders, out)
                && self.entries(more, false, inode, folder, folders, out);
        }
        let Content::There(content) = self.content(inode, out) else {
            out.whole = false;
            return out.work > 0;
        };
        // Every folder has at least the block with these two.
        out.whole &= content.size() > 0;
        let block = usize::try_from(self.system.block).unwrap_or(usize::MAX);
        let mut at = 0u64;
        while at < content.size() {
            if !out.step(self.system.block) {
                return false;
            }
            match exactly(&*content, at, block) {
                Ok(bytes) => {
                    if !self.entries(&bytes, at == 0, inode, folder, folders, out) {
                        return false;
                    }
                }
                Err(_) => out.whole = false,
            }
            at = at.saturating_add(self.system.block);
        }
        true
    }

    /// The entries in one block of a folder. They fill it; where they do not,
    /// something is lost. The block a folder `begins` with has an entry for the
    /// folder itself and one for the folder above it in front of all others.
    fn entries(
        &mut self,
        block: &[u8],
        begins: bool,
        inode: &Inode,
        folder: &Folder<u32>,
        folders: &mut Folders<u32>,
        out: &mut Out<'_>,
    ) -> bool {
        let mut rest = block;
        let mut first = [&b"."[..], b".."].into_iter().filter(|_| begins);
        while !rest.is_empty() {
            let Some(entry) = self.system.entry(rest) else {
                out.whole = false;
                return true;
            };
            rest = rest.get(entry.length..).unwrap_or_default();
            if let Some(own) = first.next() {
                if entry.number != 0 && entry.name == own {
                    continue;
                }
                out.whole = false;
            }
            if entry.number == 0 {
                continue;
            }
            // A name that is encrypted can have any byte.
            out.whole &= inode.flags & ENCRYPTED != 0 || !has_wrong_bytes(entry.name);
            let name = shown(entry.name);
            if is_no_name(&name) {
                out.whole = false;
            } else if !self.entry(&entry, &name, folder, folders, out) {
                return false;
            }
        }
        // A block that ends before both were there.
        out.whole &= first.next().is_none();
        true
    }

    /// Hand on one file, or let a folder wait.
    fn entry(
        &mut self,
        entry: &Entry<'_>,
        name: &str,
        folder: &Folder<u32>,
        folders: &mut Folders<u32>,
        out: &mut Out<'_>,
    ) -> bool {
        let inode = self.inode(entry.number, out);
        let Some((inode, kind)) = inode.and_then(|inode| inode.kind().map(|kind| (inode, kind)))
        else {
            out.damaged(&join(&folder.path, name));
            return out.work > 0;
        };
        // One of the two is wrong.
        out.whole &= entry.kind == 0 || entry.kind == kind;
        if inode.is_folder() {
            let number = u64::from(entry.number);
            return folders.add(folder, name, number, entry.number, out);
        }
        if !inode.is_file() {
            out.passed_over(kind == 7);
            return true;
        }
        let path = join(&folder.path, name);
        match self.content(&inode, out) {
            Content::There(content) => out.file(&path, content),
            Content::Closed(kind) => {
                out.unread(&path, kind);
                true
            }
            Content::Damaged => {
                out.damaged(&path);
                out.work > 0
            }
        }
    }

    /// Read an inode by its number (`inodes.rst`, `group_descr.rst`).
    fn inode(&mut self, number: u32, out: &mut Out<'_>) -> Option<Inode> {
        let index = number
            .checked_sub(1)
            .filter(|_| number <= self.system.inodes)?;
        let (group, inside) = (
            index / self.system.inodes_per_group,
            index % self.system.inodes_per_group,
        );
        let table = match self.group {
            Some((held, table)) if held == group => table,
            _ => {
                let size = usize::try_from(self.system.description).ok()?;
                let at = self.system.description_at(u64::from(group))?;
                let description = out.table(&**self.disk, at, size)?;
                let low = u64::from(le_u32(description.get(8..)?)?);
                let high = match description.get(0x28..) {
                    Some(high) => u64::from(le_u32(high)?),
                    None => 0,
                };
                let table = (high << 32 | low).checked_mul(self.system.block)?;
                self.group = Some((group, table));
                table
            }
        };
        let at = u64::from(inside)
            .checked_mul(self.system.inode_size as u64)?
            .checked_add(table)?;
        let bytes = out.table(&**self.disk, at, self.system.inode_size)?;
        let mode = le_u16(&bytes)?;
        let low = u64::from(le_u32(bytes.get(4..)?)?);
        // For a folder this field is something else, unless folders may be
        // larger than its lower half can say.
        let wide = mode & 0xF000 == 0x8000 || self.system.has(feature::LARGE_FOLDERS);
        let high = match wide {
            true => u64::from(le_u32(bytes.get(0x6C..)?)?),
            false => 0,
        };
        Some(Inode {
            mode,
            links: le_u16(bytes.get(0x1A..)?)?,
            size: high << 32 | low,
            flags: le_u32(bytes.get(0x20..)?)?,
            bytes,
        })
    }

    /// Where the content of a file or folder is.
    fn content(&self, inode: &Inode, out: &mut Out<'_>) -> Content {
        if inode.flags & ENCRYPTED != 0 && inode.is_file() {
            return Content::Closed("file encrypted by ext4 (fscrypt)");
        }
        if inode.flags & COMPRESSED != 0 {
            return Content::Closed("file compressed by ext2");
        }
        if inode.flags & INLINE != 0 {
            return self.inline(inode);
        }
        let mut pieces = Pieces::new(self.disk, inode.size);
        let found = if inode.flags & EXTENTS != 0 {
            self.extents(inode.fork(), &mut pieces, out)
        } else {
            self.block_map(inode.fork(), &mut pieces, out)
        };
        match found {
            Some(()) => Content::There(Rc::new(pieces)),
            None => Content::Damaged,
        }
    }

    /// Content that is kept in the inode: up to 60 bytes where the blocks
    /// would be named, and the rest in an attribute.
    fn inline(&self, inode: &Inode) -> Content {
        let mut bytes = Zeroizing::new(Vec::with_capacity(self.system.inode_size));
        bytes.extend_from_slice(inode.fork());
        bytes.extend_from_slice(inode.more_inline().unwrap_or_default());
        match usize::try_from(inode.size) {
            Ok(size) if size <= bytes.len() => {
                bytes.truncate(size);
                Content::There(Rc::new(Small(bytes)))
            }
            _ => Content::Damaged,
        }
    }

    /// The pieces of a file from its tree of extents (`ifork.rst`). A node
    /// leads only to nodes one level lower, so the tree has an end.
    fn extents(&self, fork: &[u8], pieces: &mut Pieces, out: &mut Out<'_>) -> Option<()> {
        let size = usize::try_from(self.system.block).ok()?;
        let mut node = Zeroizing::new(fork.to_vec());
        let mut depth = le_u16(node.get(6..)?)?;
        if depth > 5 {
            return None;
        }
        // The nodes that are still to be read, the next one last, and their
        // depths.
        let mut nodes: Vec<(u64, u16)> = Vec::new();
        loop {
            if le_u16(&node)? != 0xF30A || le_u16(node.get(6..)?)? != depth {
                return None;
            }
            let count = usize::from(le_u16(node.get(2..)?)?);
            let entries = node.get(12..)?.get(..count.checked_mul(12)?)?;
            if depth == 0 {
                for entry in entries.as_chunks::<12>().0 {
                    self.extent(entry, pieces)?;
                }
            } else {
                for entry in entries.as_chunks::<12>().0.iter().rev() {
                    let low = u64::from(le_u32(entry.get(4..)?)?);
                    let high = u64::from(le_u16(entry.get(8..)?)?);
                    let at = (high << 32 | low).checked_mul(self.system.block)?;
                    nodes.push((at, depth - 1));
                }
            }
            let Some((at, next)) = nodes.pop() else {
                return Some(());
            };
            depth = next;
            node = out.table(&**self.disk, at, size)?;
        }
    }

    /// One extent. A length over 32,768 marks blocks that were set aside and
    /// never written: they read as zeros.
    fn extent(&self, entry: &[u8], pieces: &mut Pieces) -> Option<()> {
        let from = u64::from(le_u32(entry)?).checked_mul(self.system.block)?;
        let length = u64::from(le_u16(entry.get(4..)?)?);
        if length > 32_768 {
            return Some(());
        }
        let high = u64::from(le_u16(entry.get(6..)?)?);
        let low = u64::from(le_u32(entry.get(8..)?)?);
        let at = (high << 32 | low).checked_mul(self.system.block)?;
        pieces
            .add(from, length * self.system.block, at)
            .then_some(())
    }

    /// The pieces of a file from the older map: twelve blocks by their
    /// numbers, then blocks of numbers, in one, two and three steps
    /// (`blockmap.rst`). The number 0 is a hole.
    fn block_map(&self, fork: &[u8], pieces: &mut Pieces, out: &mut Out<'_>) -> Option<()> {
        let mut at = 0u64;
        for (index, number) in fork.as_chunks::<4>().0.iter().enumerate() {
            let steps = u32::try_from(index.saturating_sub(11)).ok()?;
            self.mapped(u64::from(le_u32(number)?), steps, &mut at, pieces, out)?;
        }
        // Whatever is behind three steps cannot be named.
        (at >= pieces.size).then_some(())
    }

    /// The blocks that one number leads to in so many steps. `at` is the
    /// place in the file that has been reached.
    fn mapped(
        &self,
        number: u64,
        steps: u32,
        at: &mut u64,
        pieces: &mut Pieces,
        out: &mut Out<'_>,
    ) -> Option<()> {
        if *at >= pieces.size {
            return Some(());
        }
        let numbers = self.system.block / 4;
        let covers = numbers.checked_pow(steps)?.checked_mul(self.system.block)?;
        let place = number.checked_mul(self.system.block)?;
        if number == 0 {
            *at = at.saturating_add(covers);
            return Some(());
        }
        if steps == 0 {
            let from = *at;
            *at = at.saturating_add(covers);
            return pieces.add(from, covers, place).then_some(());
        }
        let size = usize::try_from(self.system.block).ok()?;
        let table = out.table(&**self.disk, place, size)?;
        // A block of numbers without one is given back when the last of them
        // goes. So this one is lost, and is no hole.
        if table.iter().all(|b| *b == 0) {
            return None;
        }
        for number in table.as_chunks::<4>().0 {
            // At most three steps, so this ends.
            self.mapped(u64::from(le_u32(number)?), steps - 1, at, pieces, out)?;
            if *at >= pieces.size {
                break;
            }
        }
        Some(())
    }
}
