//! A file system of ext4 that is made by code, for what no program makes.

/// The type of a folder and of a file in the mode of an inode.
pub(super) const FOLDER: u16 = 0x41ED;
pub(super) const FILE: u16 = 0x81A4;

/// The number of the folder at the top, and the first one that is free.
pub(super) const ROOT: u32 = 2;
pub(super) const FIRST: u32 = 11;

/// The size of an inode.
const INODE: usize = 128;

/// An inode: its number, its mode, how many names lead to it, and which one of
/// the contents it has. Several can share one.
pub(super) type Node = (u32, u16, u16, usize);

/// Where the marks of an inode are in a volume with blocks of `block` bytes.
pub(super) fn flags_of(block: usize, inode: u32) -> usize {
    (1024 / block + 2) * block + (inode as usize - 1) * INODE + 0x20
}

/// A volume with blocks of `block` bytes. With `summed` it says that its tables
/// end with sums, which are not there.
pub(super) fn ext(block: usize, nodes: &[Node], contents: &[Vec<u8>], summed: bool) -> Vec<u8> {
    let count = nodes.iter().map(|node| node.0).max().unwrap().max(FIRST) as usize;
    let first = 1024 / block;
    let table = first + 2;
    let mut image = vec![0u8; (table + (count * INODE).div_ceil(block)) * block];
    let mut places = Vec::new();
    for content in contents {
        places.push((image.len() / block, content.len()));
        image.extend_from_slice(content);
        image.resize(image.len().next_multiple_of(block), 0);
    }
    let mut word = |at: usize, value: u32| {
        image[at..at + 4].copy_from_slice(&value.to_le_bytes());
    };
    let number = |n: usize| u32::try_from(n).unwrap();
    for (at, value) in [
        (0x00, number(count)),
        (0x14, number(first % 2)),
        (0x18, block.ilog2() - 10),
        (0x20, 8 * 65_536),
        (0x28, number(count)),
        (0x38, 0x1_EF53),
        (0x4C, 1),
        (0x58, number(INODE)),
        // The type stands in the entries of a folder, and extents are used.
        (0x60, 0x42),
        (0x64, if summed { 0x400 } else { 0 }),
    ] {
        word(1024 + at, value);
    }
    word((first + 1) * block + 8, number(table));
    for (inode, mode, links, content) in nodes {
        let at = table * block + (*inode as usize - 1) * INODE;
        let (place, size) = places[*content];
        word(at, u32::from(*mode));
        word(at + 0x04, number(size));
        word(at + 0x18, u32::from(*links) << 16);
        word(at + 0x20, 0x8_0000);
        // Extents of at most 32,768 blocks, four of which have room here.
        let blocks = size.div_ceil(block);
        let parts = blocks.div_ceil(32_768);
        assert!(parts <= 4);
        word(at + 0x28, number(parts) << 16 | 0xF30A);
        word(at + 0x2C, 4);
        for part in 0..parts {
            let from = part * 32_768;
            let length = (blocks - from).min(32_768);
            let entry = at + 0x34 + part * 12;
            word(entry, number(from));
            word(entry + 4, number(length));
            word(entry + 8, number(place + from));
        }
    }
    image
}

/// The blocks of a folder: an entry for itself and one for the folder above it,
/// and then these, each with a number, a type and a name.
pub(super) fn folder<'n>(
    block: usize,
    own: (u32, u32),
    entries: impl IntoIterator<Item = (u32, u8, &'n [u8])>,
) -> Vec<u8> {
    let first = [(own.0, 2, &b"."[..]), (own.1, 2, b"..")];
    let mut out: Vec<u8> = Vec::new();
    let mut last = 0;
    // The last entry of a block goes to its end.
    let fill = |out: &mut Vec<u8>, last: usize| {
        let end = out.len().next_multiple_of(block);
        let length = u16::try_from(end - last).unwrap();
        out[last + 4..last + 6].copy_from_slice(&length.to_le_bytes());
        out.resize(end, 0);
    };
    for (number, kind, name) in first.into_iter().chain(entries) {
        // An entry has room for a name of one byte at the least.
        let length = (8 + name.len().max(1)).next_multiple_of(4);
        let is_full = !out.is_empty() && out.len().is_multiple_of(block);
        if is_full || out.len() % block + length > block {
            fill(&mut out, last);
        }
        last = out.len();
        out.extend(number.to_le_bytes());
        out.extend(u16::try_from(length).unwrap().to_le_bytes());
        out.extend([u8::try_from(name.len()).unwrap(), kind]);
        out.extend(name);
        out.resize(last + length, 0);
    }
    fill(&mut out, last);
    out
}
