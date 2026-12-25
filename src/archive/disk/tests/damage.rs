//! Images in which something is missing that their tables say is there. What is
//! lost is said: an image in which a file is not found any more is never one
//! that was read whole.

use super::build::{ext, flags_of, folder, FILE, FIRST, FOLDER, ROOT};
use super::*;
use crate::parse::le_u32;

/// Images of every file system that is read, and of disks with one: in the
/// forms for virtual computers, with partitions, and with a volume of LVM.
fn made() -> Vec<(&'static str, Vec<u8>)> {
    let ntfs = [("NTFS", images::NTFS)];
    let made = PLAIN.into_iter().chain(ntfs).chain(FORMS);
    let made = made.map(|(what, image)| (what, unpacked(image)));
    let divided = [
        ("an old table", two_systems()),
        ("a chain", chain()),
        ("a GUID table", with_guid_table()),
        ("LVM", with_lvm()),
    ];
    made.chain(divided).collect()
}

/// The small file system in both partitions of a chain. Its links are in the
/// second sector, and behind the first of the two.
fn chain() -> Vec<u8> {
    let volume = unpacked(images::TINY_EXT2);
    let size = sectors(&volume);
    let mut disk = boot_record(&[(0x05, 1, 2 * size + 2)]);
    let links = [(0x83, 1, size), (0x05, size + 1, size + 1)];
    put(&mut disk, 1, &boot_record(&links));
    put(&mut disk, 2, &volume);
    let next = size as usize + 2;
    put(&mut disk, next, &boot_record(&[(0x83, 1, size)]));
    put(&mut disk, next + 1, &volume);
    disk
}

fn with_guid_table() -> Vec<u8> {
    let volume = unpacked(images::TINY_EXT2);
    let size = u64::from(sectors(&volume));
    let table = guid_table(512, &[(7, 40, 39 + size), (7, 40 + size, 39 + 2 * size)]);
    let mut disk = boot_record(&[(0xEE, 1, u32::MAX)]);
    put(&mut disk, 1, &table);
    put(&mut disk, 40, &[&volume[..], &volume[..]].concat());
    disk
}

fn with_lvm() -> Vec<u8> {
    let volume = unpacked(images::TINY_EXT2);
    let count = volume.len().div_ceil(4096);
    let root = format!(
        "root {{\nsegment1 {{\nstart_extent = 0\nextent_count = {count}\n\
         type = \"striped\"\nstripe_count = 1\nstripes = [\n\"pv1\", 2\n]\n}}\n}}"
    );
    lvm(512, &root, &[(2, &volume)])
}

/// Fill one piece of each image after the other with zeros and with ones, as a
/// place of a disk that cannot be read is in an image. On a CD that is a whole
/// sector: what is behind the last entry in one is zero anyhow. Of so many
/// pieces one is taken, with one of the two. Returns where a file was lost and
/// nothing was said.
fn silent_losses(one_of: usize) -> Vec<String> {
    let mut silent = Vec::new();
    for (what, image) in made() {
        let sound = seen(image.clone());
        assert!(sound.whole, "{what}");
        let size = match what {
            "Rock Ridge" | "Joliet" => 2048,
            // These images are of a few kilobytes.
            _ if what.starts_with("SquashFS") => 64,
            _ if image.len() < 200_000 => 512,
            _ => 1024,
        };
        // Not where nothing is, or a piece of one of the files with numbers.
        let has_more = |at: &usize| {
            let piece = &image[*at..image.len().min(at + size)];
            let same = piece.iter().all(|b| *b == piece[0]);
            !same && piece.iter().any(|b| !b.is_ascii_digit() && *b != b'\n')
        };
        let pieces: Vec<usize> = (0..image.len()).step_by(size).filter(has_more).collect();
        // All of them in a small image.
        let one_of = one_of.min(pieces.len() / 20).max(1);
        let mut tried = 0;
        for (nth, at) in pieces.into_iter().step_by(one_of).enumerate() {
            let values = match one_of {
                1 => &[0u8, 0xFF][..],
                _ if nth % 2 == 0 => &[0],
                _ => &[0xFF],
            };
            for value in values {
                let mut damaged = image.clone();
                damaged[at..image.len().min(at + size)].fill(*value);
                tried += one_of;
                if kind_of(&damaged) != Some(Kind::Disk) {
                    continue;
                }
                let seen = seen_with(damaged, &Limits::default());
                let (found, all) = (seen.files.len(), sound.files.len());
                let is_said = !seen.whole || seen.closed.len() > sound.closed.len();
                if !is_said && (found < all || !seen.twice.is_empty()) {
                    silent.push(format!("{what}: {value:#x} at {at}: {found} of {all}"));
                }
            }
        }
        assert!(tried > 10, "{what}: {tried}");
    }
    silent
}

/// An entry of an old table that has lost its type is read like any other, as
/// Linux does. One without its size is lost, and that is said.
#[test]
fn half_an_entry_of_an_old_table_is_not_passed_over() {
    let (primary, links) = (two_systems(), chain());
    let entry = |sector: usize, nth: usize| sector * 512 + 446 + nth * 16;
    for (what, disk, at) in [
        ("a partition", &primary, entry(0, 1)),
        ("one of a chain", &links, entry(1, 0)),
        ("a link", &links, entry(1, 1)),
    ] {
        let sound = seen(disk.clone());
        assert!(sound.whole && sound.closed.is_empty(), "{what}");
        let without = |from: usize, to: usize| {
            let mut disk = disk.clone();
            disk[at + from..at + to].fill(0);
            seen(disk)
        };
        let no_size = without(12, 16);
        assert!(!no_size.whole, "{what}");
        assert_eq!(no_size.files.len(), sound.files.len() / 2, "{what}");
        let no_kind = without(4, 5);
        if what == "a link" {
            assert_eq!(no_kind.closed.len(), 1, "{what}");
        } else {
            assert_eq!(no_kind.files, sound.files, "{what}");
            assert!(no_kind.whole, "{what}");
        }
        // Without all of it there is nothing that could be said.
        assert!(without(0, 16).whole, "{what}");
    }
    // The image of a CD that starts a computer from a memory stick too has
    // entries without a type, and nothing is wrong with it.
    let mut disc = unpacked(images::ROCK_RIDGE);
    let all = sectors(&disc);
    let table = boot_record(&[(0, 0, all), (0xEF, 80, 8), (0, 90, 8)]);
    disc[..512].copy_from_slice(&table);
    let disc = seen(disc);
    assert_same(&disc, &tree(), "a CD");
    assert!(disc.whole && disc.closed.is_empty());
}

#[test]
fn no_file_is_lost_without_a_word() {
    assert_eq!(silent_losses(9), Vec::<String>::new());
}

#[test]
#[ignore = "takes a minute: the same for all pieces, with zeros and with ones"]
fn no_file_is_lost_without_a_word_in_any_piece() {
    assert_eq!(silent_losses(1), Vec::<String>::new());
}

/// Every packed block of zlib has a sum behind it. Without a look at it a
/// changed byte in the tables could take a file away or change a name.
#[test]
fn a_changed_byte_in_what_zlib_packed_is_said() {
    let image = unpacked(images::SQUASH_ZLIB);
    let sound = seen(image.clone());
    let mut said = 0;
    // The superblock, and the last table, have no sum.
    for at in (96..image.len()).step_by(11) {
        let mut image = image.clone();
        image[at] ^= 1;
        let seen = seen(image);
        assert!(!seen.whole || seen.files == sound.files, "{at}");
        said += usize::from(!seen.whole);
    }
    assert!(said > image.len() / 20, "{said} of {}", image.len());
}

/// Every block of a folder is filled by its entries. One of zeros has lost
/// them, and a length that only a larger block can have is damage too.
#[test]
fn a_block_of_a_folder_of_ext_without_its_entries_is_said() {
    let image = unpacked(images::EXT2);
    let all = tree().len();
    let begins = |at: &usize| {
        let block = &image[*at..];
        block[4..9] == [12, 0, 1, 2, b'.'] && block[18..22] == [2, 2, b'.', b'.']
    };
    let folders: Vec<usize> = (0..image.len()).step_by(1024).filter(begins).collect();
    assert_eq!(folders.len(), 17);
    let mut missing = 0;
    for at in folders {
        for length in [0, 8, u16::MAX] {
            let mut image = image.clone();
            image[at..at + 1024].fill(0);
            image[at + 4..at + 6].copy_from_slice(&length.to_le_bytes());
            let seen = seen(image);
            assert!(!seen.whole, "{length} at {at}");
            missing = missing.max(all - seen.files.len());
        }
    }
    assert_eq!(missing, all);
}

/// In a block of 64 KiB an entry can be as long as the block, which its field
/// cannot say. Linux writes such a length in one way. Old programs did it in
/// another one, but none that writes sums.
#[test]
fn an_entry_as_long_as_its_block_is_known_only_in_the_largest_ones() {
    for (block, length, summed, whole) in [
        (65_536, u16::MAX, false, true),
        (65_536, u16::MAX, true, true),
        (65_536, 0, false, true),
        (65_536, 0, true, false),
        (32_768, u16::MAX, false, false),
        (32_768, 0, false, false),
        (32_768, 32_768, true, true),
    ] {
        let mut top = folder(block, (ROOT, ROOT), [(FIRST, 1, &b"id.pub"[..])]);
        // Another block, in which nothing is in use.
        top.resize(2 * block, 0);
        top[block + 4..block + 6].copy_from_slice(&length.to_le_bytes());
        let nodes = [(ROOT, FOLDER, 2, 0), (FIRST, FILE, 1, 1)];
        let seen = seen(ext(block, &nodes, &[top, b"key".to_vec()], summed));
        assert_eq!(seen.files.len(), 1);
        assert_eq!(seen.whole, whole, "{block}, {length}, {summed}");
    }
}

#[test]
fn what_is_wrong_in_a_folder_of_ext_is_said() {
    const KEY: u32 = FIRST + 1;
    type Entries<'n> = &'n [(u32, u8, &'n [u8])];
    let volume = |entries: Entries<'_>, links: u16, change: Option<(usize, u8)>| {
        let nodes = [
            (ROOT, FOLDER, 3, 0),
            (FIRST, FOLDER, 2, 1),
            (KEY, FILE, links, 2),
        ];
        let top = folder(1024, (ROOT, ROOT), [(FIRST, 2, &b"etc"[..])]);
        let mut etc = folder(1024, (FIRST, ROOT), entries.iter().copied());
        if let Some((at, value)) = change {
            etc[at] = value;
        }
        seen(ext(1024, &nodes, &[top, etc, vec![b'k'; 5000]], false))
    };
    let key = (KEY, 1, &b"id.pub"[..]);
    let sound = volume(&[key], 1, None);
    assert!(sound.whole && sound.files.contains_key("etc/id.pub"));
    // What the path leads to is not there: the path is said.
    for (what, entries, links) in [
        ("no such inode", [(KEY + 1, 1, &b"id.pub"[..])], 1),
        ("an inode that is not in use", [key], 0),
    ] {
        let seen = volume(&entries, links, None);
        assert_eq!(seen.damaged, ["etc/id.pub"], "{what}");
        assert!(!seen.whole && seen.files.is_empty(), "{what}");
    }
    // The folder is damaged, and the file is still found.
    let nothing = (KEY, 1, &b""[..]);
    let above = (ROOT, 2, &b"above"[..]);
    for (what, entries, change) in [
        ("another type", &[(KEY, 7, &b"id.pub"[..])][..], None),
        ("an entry without a name", &[nothing, key], None),
        ("a folder that is above itself", &[above, key], None),
        ("no entry for itself", &[key], Some((8, b'x'))),
        ("none for the one above", &[key], Some((21, b'x'))),
    ] {
        let seen = volume(entries, 1, change);
        assert!(
            !seen.whole && seen.files.contains_key("etc/id.pub"),
            "{what}"
        );
    }
}

/// No name on Linux has a zero or a slash in it, unless it is encrypted.
#[test]
fn a_name_that_cannot_be_one_is_said() {
    let nodes = [
        (ROOT, FOLDER, 3, 0),
        (FIRST, FOLDER, 2, 1),
        (FIRST + 1, FILE, 1, 2),
    ];
    for name in [&b"id.pub"[..], b"id\0pub", b"id/pub"] {
        let top = folder(1024, (ROOT, ROOT), [(FIRST, 2, &b"etc"[..])]);
        let etc = folder(1024, (FIRST, ROOT), [(FIRST + 1, 1, name)]);
        let mut image = ext(1024, &nodes, &[top, etc, vec![b'k'; 5000]], false);
        let read = seen(image.clone());
        assert_eq!(read.files.len(), 1);
        assert_eq!(read.whole, name == b"id.pub", "{name:?}");
        // The mark of the folder that its names are encrypted.
        image[flags_of(1024, FIRST) + 1] |= 0x08;
        assert!(seen(image).whole, "{name:?}");
    }
}

/// Which blocks a long file has stands in blocks of numbers. Zeros there are
/// holes one by one, but a block without any other number is a lost one.
#[test]
fn a_block_of_numbers_that_is_gone_is_said() {
    let image = unpacked(images::EXT2);
    let content = &tree()["large/lines.txt"][12 * 1024..];
    let mut blocks = image.as_chunks::<1024>().0.iter();
    let first = blocks
        .position(|block| block[..] == content[..1024])
        .unwrap() as u32;
    let numbers = [first.to_le_bytes(), (first + 1).to_le_bytes()].concat();
    let mut blocks = image.as_chunks::<1024>().0.iter();
    let at = 1024 * blocks.position(|b| b.starts_with(&numbers)).unwrap();
    let mut image = image.clone();
    image[at..at + 1024].fill(0);
    let seen = seen(image);
    assert_eq!(seen.damaged, ["large/lines.txt"]);
    assert_eq!(seen.files.len(), tree().len() - 1);
}

/// Where the content of an attribute of NTFS begins that is in clusters.
fn clusters_of(image: &[u8], record: usize, kind: u8) -> usize {
    let at = attribute_of(image, record, kind);
    let runs = at + usize::from(image[at + 32]);
    let from = runs + 1 + usize::from(image[runs] & 15);
    let place = &image[from..from + usize::from(image[runs] >> 4)];
    let number = place.iter().rev().fold(0, |n, b| n << 8 | usize::from(*b));
    512 * usize::from(image[13]) * number
}

/// The table of NTFS has a list of its records that are in use. One of these
/// that is not there is a file that is lost.
#[test]
fn a_record_of_ntfs_that_is_gone_is_said() {
    let image = unpacked(images::NTFS);
    let all = seen(image.clone()).files.len();
    let record = record_of(&image, "holes");
    for (from, to, value) in [
        (0, 1024, 0),
        (0, 1024, 0xFF),
        (0, 512, 0),
        (512, 1024, 0),
        (0, 4, 0),
    ] {
        let mut image = image.clone();
        image[record + from..record + to].fill(value);
        let seen = seen(image);
        assert!(!seen.whole, "{value} from {from} to {to}");
        assert_eq!(seen.files.len(), all - 1);
    }
    // One that is not in use may be empty.
    let table = record_of(&image, "$MFT");
    let bits = clusters_of(&image, table, 0xB0);
    let number = le_u32(&image[record + 44..]).unwrap() as usize;
    let mut free = image.clone();
    free[record..record + 1024].fill(0);
    let bit = 1u8 << (number % 8);
    assert!(free[bits + number / 8] & bit != 0);
    free[bits + number / 8] ^= bit;
    let free = seen(free);
    assert!(free.whole && free.files.len() == all - 1);
}

/// Where the folders of an image of FAT begin, but for the one at the top.
fn folders_of_fat(image: &[u8]) -> Vec<usize> {
    let begins = |at: &usize| {
        let folder = &image[*at..];
        folder.starts_with(b".          \x10") && folder[32..].starts_with(b"..         \x10")
    };
    let sectors = (0..image.len() - 511).step_by(512);
    sectors.filter(begins).collect()
}

fn entry_of_fat(image: &[u8], name: &[u8; 11]) -> usize {
    let mut entries = image.as_chunks::<32>().0.iter();
    32 * entries.position(|entry| entry.starts_with(name)).unwrap()
}

#[test]
fn a_folder_of_fat_that_is_gone_is_said() {
    let all = tree().len();
    for (what, image) in [
        ("FAT12", images::FAT12),
        ("FAT16", images::FAT16),
        ("FAT32", images::FAT32),
    ] {
        let image = unpacked(image);
        let folders = folders_of_fat(&image);
        assert_eq!(folders.len(), 15, "{what}");
        let top = entry_of_fat(&image, b"ETC        ") / 512 * 512;
        // The last image is a large one, so not all of its folders are tried.
        let one_of = if what == "FAT32" { 8 } else { 1 };
        for at in folders.into_iter().step_by(one_of).chain([top]) {
            for value in [0, 0xE5, 0xFF] {
                let mut image = image.clone();
                image[at..at + 512].fill(value);
                let seen = seen(image);
                assert!(!seen.whole, "{what}: {value:#x} at {at}");
                assert!(seen.files.len() < all, "{what}: {value:#x} at {at}");
            }
        }
    }
}

#[test]
fn what_is_wrong_in_fat_is_said() {
    let image = unpacked(images::FAT16);
    let table = 512 * usize::from(le_u16(&image[14..]).unwrap());
    let (key, many) = (
        entry_of_fat(&image, b"ID      PUB"),
        entry_of_fat(&image, b"MANY       "),
    );
    let first = &image[many + 26..many + 28];
    let chain = table + 2 * usize::from(le_u16(first).unwrap());
    let free = (2..).find(|n| image[table + 2 * n..][..2] == [0, 0]);
    let free = table + 2 * free.unwrap();
    for (what, at, bytes, whole) in [
        ("a folder that is a label", key + 11, &[0x18][..], false),
        ("an end in front of a file", key, &[0], false),
        ("a folder that begins nowhere", many + 26, &[0, 0], false),
        ("a folder in a circle", chain, first, false),
        ("a cluster of no file", free, &[0xFF, 0xFF], false),
        ("a cluster that is bad", free, &[0xF7, 0xFF], true),
    ] {
        let mut image = image.clone();
        image[at..at + bytes.len()].copy_from_slice(bytes);
        assert_eq!(seen(image).whole, whole, "{what}");
    }
}

/// An image of FAT, in which chains can be led somewhere else.
#[derive(Clone)]
struct Chains {
    image: Vec<u8>,
    /// How many bits an entry of the table has
    bits: usize,
    /// Where the table begins
    table: usize,
}

impl Chains {
    fn of(image: &str, bits: usize) -> Self {
        let image = unpacked(image);
        let table = 512 * usize::from(le_u16(&image[14..]).unwrap());
        Self { image, bits, table }
    }

    /// Where the entry of a cluster is, and which bits of four bytes it has.
    fn entry(&self, cluster: u32) -> (usize, u32, u32) {
        let at = self.table + cluster as usize * self.bits / 8;
        match self.bits {
            12 => (at, 4 * (cluster % 2), 0xFFF),
            16 => (at, 0, 0xFFFF),
            _ => (at, 0, 0x0FFF_FFFF),
        }
    }

    fn next(&self, cluster: u32) -> u32 {
        let (at, shift, mask) = self.entry(cluster);
        le_u32(&self.image[at..]).unwrap() >> shift & mask
    }

    /// Say that `to` follows a cluster.
    fn lead(&mut self, cluster: u32, to: u32) {
        let (at, shift, mask) = self.entry(cluster);
        let others = le_u32(&self.image[at..]).unwrap() & !(mask << shift);
        let value = others | (to & mask) << shift;
        self.image[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    /// The mark of a cluster that is bad. Those behind it mark the last one.
    fn bad(&self) -> u32 {
        self.entry(0).2 - 8
    }

    /// The clusters of a file or folder.
    fn all(&self, name: &[u8; 11]) -> Vec<u32> {
        let entry = &self.image[entry_of_fat(&self.image, name)..];
        let half = |at: usize| u32::from(le_u16(&entry[at..]).unwrap());
        let high = if self.bits == 32 { half(20) } else { 0 };
        let mut all = Vec::new();
        let mut next = high << 16 | half(26);
        while next < self.bad() {
            all.push(next);
            next = self.next(next);
        }
        all
    }

    /// Say that a file begins with this cluster.
    fn begin(&mut self, name: &[u8; 11], cluster: u32) {
        let at = entry_of_fat(&self.image, name);
        let bytes = cluster.to_le_bytes();
        self.image[at + 20..at + 22].copy_from_slice(&bytes[2..]);
        self.image[at + 26..at + 28].copy_from_slice(&bytes[..2]);
    }
}

/// On a damaged volume a file can lead into itself or into another one, or end
/// where nothing is in use. Nothing says whose content is there: such a file is
/// named and not read, and neither is the other one.
#[test]
fn a_cluster_that_two_files_of_fat_have_is_the_content_of_neither() {
    const KEY: &str = "etc/ssh/id.pub";
    const LINES: &str = "large/lines.txt";
    const HOLES: &str = "large/holes";
    for (what, image, bits) in [
        ("FAT12", images::FAT12, 12),
        ("FAT16", images::FAT16, 16),
        ("FAT32", images::FAT32, 32),
    ] {
        let sound = Chains::of(image, bits);
        let (lines, holes) = (sound.all(b"LINES   TXT"), sound.all(b"HOLES      "));
        assert!(lines.len() > 4 && holes.len() > 4, "{what}");
        // The last cluster of the one, and the one before the last of both.
        let (last, end) = (lines[lines.len() - 1], lines[lines.len() - 2]);
        let end_of_holes = holes[holes.len() - 2];
        let into = |from: u32, to: u32| vec![(from, to)];
        let mut and_free = into(holes[0], lines[1]);
        and_free.extend(holes[1..].iter().map(|cluster| (*cluster, 0)));
        for (case, leads, lost) in [
            ("one into itself", into(lines[0], lines[0]), &[LINES][..]),
            ("two in a circle", into(lines[1], lines[0]), &[LINES]),
            ("all in a circle", into(end, lines[0]), &[LINES]),
            ("into a file", into(holes[0], lines[1]), &[HOLES, LINES]),
            ("into its end", into(end_of_holes, last), &[HOLES, LINES]),
            ("the rest is free", and_free, &[HOLES, LINES]),
            ("the last is free", into(last, 0), &[LINES]),
            ("the last is bad", into(last, sound.bad()), &[LINES]),
            // What is behind the content of a file is no part of it. That the
            // table is damaged there is said.
            ("more than its size", into(last, holes[0]), &[]),
            ("a circle behind it", into(last, lines[0]), &[]),
        ] {
            let case = format!("{what}, {case}");
            let mut chains = sound.clone();
            for (from, to) in leads {
                chains.lead(from, to);
            }
            let mut seen = seen(chains.image);
            seen.damaged.sort();
            assert_eq!(seen.damaged, lost, "{case}");
            let mut wanted = tree();
            wanted.retain(|name, _| !lost.contains(&&**name));
            assert_same(&seen, &wanted, &case);
            assert!(!seen.whole, "{case}");
        }

        // By the entry of a file, which begins in another one or in a folder.
        // The key is in a folder that is read behind the one with many files.
        let folder = sound.all(b"MANY       ");
        for (case, cluster, lost, is_said) in [
            ("in a file", lines[1], &[KEY, LINES][..], true),
            ("in a folder", folder[0], &[KEY], false),
        ] {
            let case = format!("{what}, {case}");
            let mut chains = sound.clone();
            let own = sound.all(b"ID      PUB");
            chains.lead(own[0], 0);
            chains.begin(b"ID      PUB", cluster);
            let mut seen = seen(chains.image);
            seen.damaged.sort();
            assert_eq!(seen.damaged, lost, "{case}");
            assert_eq!(seen.said_whole, is_said, "{case}");
            let mut wanted = tree();
            wanted.retain(|name, _| !lost.contains(&&**name));
            assert_same(&seen, &wanted, &case);
        }
    }
}

/// Wherever one cluster leads: a file that is handed on has its own content, and
/// one that is lost is said. Of several changes one can hide the other, as when
/// a file leads into the part that another one has lost. Then the image is said
/// to be damaged, if not the file.
#[test]
fn no_file_of_fat_has_the_content_of_another() {
    let tree = tree();
    let mut seq = Sequence(0x2545_F491_4F6C_DD1D);
    let (mut lost, mut same) = (0, 0);
    for (what, image, bits, changes) in [
        ("FAT12", images::FAT12, 12, 1),
        ("FAT16", images::FAT16, 16, 1),
        ("FAT12", images::FAT12, 12, 4),
        ("FAT16", images::FAT16, 16, 4),
    ] {
        let sound = Chains::of(image, bits);
        let used: Vec<u32> = (2..1000).filter(|n| sound.next(*n) != 0).collect();
        for round in 0..75 {
            let mut chains = sound.clone();
            let mut leads = Vec::new();
            for _ in 0..changes {
                let from = used[seq.below(used.len())];
                let to = match seq.below(8) {
                    0 => 0,
                    1 => sound.bad(),
                    2 => sound.bad() + 8,
                    3 => seq.below(1000) as u32,
                    _ => used[seq.below(used.len())],
                };
                chains.lead(from, to);
                leads.push((from, to));
            }
            let seen = seen(chains.image);
            let case = format!("{what}, round {round}: {leads:?}");
            for (name, content) in &seen.files {
                // The text of a file that is read as a folder can look like
                // the name of a file without content.
                let is_empty = content.is_empty() && !seen.said_whole;
                let own = tree.get(name).map_or(is_empty, |own| own == content);
                assert!(own || changes > 1 && !seen.said_whole, "{case}: {name}");
            }
            let all = tree.keys().all(|name| seen.files.contains_key(name));
            assert!(all || !seen.whole, "{case}");
            lost += usize::from(!all);
            same += usize::from(all);
        }
    }
    // Few clusters are the last one of a file.
    assert!(lost > 100 && same > 0, "{lost} and {same}");
}

/// The folders of a CD with their sizes: each begins with an entry that leads
/// to the folder itself.
fn folders_of_cd(image: &[u8]) -> Vec<(usize, usize)> {
    let folder = |at: usize| {
        let word = |from: usize| le_u32(&image[at + from..]).unwrap() as usize;
        let own = image[at] >= 34 && image[at + 32..at + 34] == [1, 0];
        (own && word(2) * 2048 == at).then(|| (at, word(10)))
    };
    (0..image.len()).step_by(2048).filter_map(folder).collect()
}

#[test]
fn a_sector_of_a_folder_of_a_cd_that_is_gone_is_said() {
    for (what, image) in [
        ("Rock Ridge", images::ROCK_RIDGE),
        ("Joliet", images::JOLIET),
    ] {
        let image = unpacked(image);
        let folders = folders_of_cd(&image);
        assert!(folders.len() > 15, "{what}: {}", folders.len());
        assert!(folders.iter().any(|(_, size)| *size > 2048), "{what}");
        for (at, size) in folders {
            for sector in (at..at + size).step_by(2048) {
                let mut image = image.clone();
                image[sector..sector + 2048].fill(0);
                assert!(!seen(image).whole, "{what}: {sector}");
            }
        }
        // The list of trees has an end. Without it one may be missing.
        let mut sectors = (16 * 2048..image.len()).step_by(2048);
        let end = sectors.find(|at| image[*at] == 255).unwrap();
        let mut open = image.clone();
        open[end..end + 2048].fill(0);
        let open = seen(open);
        assert!(!open.whole && open.files.len() == tree().len(), "{what}");
    }
}

/// What does not fit into an entry of Rock Ridge stands in another place: here
/// the end of a name.
#[test]
fn a_name_of_a_cd_whose_end_is_gone_is_said() {
    let mut image = unpacked(images::ROCK_RIDGE);
    let find = |what: &[u8]| image.windows(what.len()).position(|bytes| bytes == what);
    // A sector with fields of another entry has room for more of them.
    let sector = find(b"RRIP_1991A").unwrap() / 2048;
    let from = find(b"NM\x0A\x01\0emptyPX\x24").unwrap() + 10;
    let number = |n: usize| [(n as u32).to_le_bytes(), (n as u32).to_be_bytes()].concat();
    let leads = [
        &b"CE\x1C\x01"[..],
        &number(sector),
        &number(1024),
        &number(8),
    ]
    .concat();
    // Both together are as long as the field that was there.
    let fields = [&leads[..], b"XX\x08\x01\0\0\0\0"].concat();
    image[from..from + 36].copy_from_slice(&fields);
    let at = 2048 * sector + 1024;
    for (end, name) in [
        (*b"NM\x08\x01\0two", "emptytwo"),
        ([0; 8], "empty"),
        ([0xFF; 8], "empty"),
    ] {
        image[at..at + 8].copy_from_slice(&end);
        let seen = seen(image.clone());
        assert!(seen.files.contains_key(name), "{end:?}");
        assert_eq!(seen.files.len(), tree().len());
        assert_eq!(seen.whole, name == "emptytwo", "{end:?}");
    }
}

/// The size of an empty folder is 3: two entries that are not written count so.
#[test]
fn a_folder_of_squashfs_has_a_size_also_when_it_is_empty() {
    let mut image = vec![0u8; 4096];
    image[..4].copy_from_slice(b"hsqs");
    image[12..16].copy_from_slice(&4096u32.to_le_bytes());
    // Packed with zlib, in version 4.
    (image[20], image[28]) = (1, 4);
    // Where the tables of the inodes and of the folders are. The first one has
    // a block that is not packed, with the folder at the top.
    (image[64], image[72]) = (96, 160);
    image[96..98].copy_from_slice(&0x8020u16.to_le_bytes());
    image[98] = 1;
    for (size, whole) in [(3, true), (0, false), (2, false), (40, false)] {
        image[98 + 24] = size;
        assert_eq!(seen(image.clone()).whole, whole, "{size}");
    }
}
