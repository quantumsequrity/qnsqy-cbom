//! Images that real programs made, tables built by code, and images that are
//! cut, damaged or made to mislead.

mod build;
mod damage;
mod held;
mod images;
mod packed;

use super::*;
use crate::archive::{detect, entries, Kind};
use crate::parse::le_u16;
use crate::robustness::Sequence;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use std::collections::BTreeMap;
use std::io::Read;

thread_local! {
    /// The least room that was left for what is held of an image
    static LEAST_ROOM: std::cell::Cell<usize> = const { std::cell::Cell::new(usize::MAX) };
}

/// Called with the room that is left whenever more is held.
pub(super) fn note_room(room: usize) {
    LEAST_ROOM.set(LEAST_ROOM.get().min(room));
}

/// What the reading of an image gave.
#[derive(Default)]
struct Seen {
    files: BTreeMap<String, Vec<u8>>,
    /// The files and volumes that are not read, with the reason
    closed: Vec<(String, String)>,
    damaged: Vec<String>,
    /// Paths that came more than once
    twice: Vec<String>,
    links: u32,
    devices: u32,
    hits: BTreeSet<String>,
    whole: bool,
    /// What the reader itself says, whatever became of single files
    said_whole: bool,
}

impl Visitor for Seen {
    fn file(&mut self, _name: &str, _content: Vec<u8>, _budget: &mut Budget) {}

    /// Read a file in pieces of uneven sizes, the last piece first.
    fn placed(&mut self, name: &str, content: Rc<dyn ReadAt>, budget: &mut Budget) {
        let size = content.size().min(4 << 20) as usize;
        let mut bytes = vec![0xEE; size];
        let mut sound = true;
        for at in (0..size).step_by(7001).rev() {
            let end = (at + 7001).min(size);
            let read = content.read_at(at as u64, &mut bytes[at..end]);
            sound &= read.is_ok_and(|read| read == end - at);
        }
        budget.bytes = budget.bytes.saturating_sub(size as u64);
        if sound {
            if self.files.insert(name.to_string(), bytes).is_some() {
                self.twice.push(name.to_string());
            }
        } else {
            self.damaged.push(name.to_string());
        }
    }

    fn closed(&mut self, name: Option<&str>, kind: &str) {
        let name = name.unwrap_or_default().to_string();
        self.closed.push((name, kind.to_string()));
    }

    fn damaged(&mut self, name: &str) {
        self.damaged.push(name.to_string());
    }

    fn passed_over(&mut self, link: bool) {
        if link {
            self.links += 1;
        } else {
            self.devices += 1;
        }
    }
}

fn unpacked(image: &str) -> Vec<u8> {
    let packed = STANDARD.decode(image).unwrap();
    let mut from: &[u8] = &packed;
    let mut content = Vec::new();
    let count = crate::archive::BlockCount::of_size(0);
    crate::archive::zstd::Zstandard::new(&mut from, 64 << 20, count)
        .read_to_end(&mut content)
        .unwrap();
    content
}

/// For the tests with damaged files of every kind.
pub(crate) fn examples() -> Vec<(&'static str, Vec<u8>)> {
    let ext2 = unpacked(images::TINY_EXT2);
    let mut disk = boot_record(&[(0x83, 2, sectors(&ext2))]);
    put(&mut disk, 2, &ext2);
    vec![
        ("disk.img", disk),
        ("live.squashfs", unpacked(images::TINY_SQUASH)),
        ("disk.qcow2", unpacked(images::QCOW2_OLD)),
    ]
}

/// A disk with two systems, each in a partition of its own.
pub(crate) fn two_systems() -> Vec<u8> {
    // The program that makes them does not write the empty blocks at the end.
    let [old, new] = [images::OLD_SYSTEM, images::NEW_SYSTEM].map(|image| {
        let mut volume = unpacked(image);
        volume.resize(60 * 1024, 0);
        volume
    });
    let next = 2 + sectors(&old);
    let mut disk = boot_record(&[(0x83, 2, sectors(&old)), (0x83, next, sectors(&new))]);
    put(&mut disk, 2, &old);
    put(&mut disk, next as usize, &new);
    disk
}

/// A volume of ext4 with these files in their folders.
pub(crate) fn volume_of(files: &[(&str, &[u8])]) -> Vec<u8> {
    const BLOCK: usize = 1024;
    // The folders with their numbers, and what is in each of them.
    let mut folders = BTreeMap::from([(String::new(), (build::ROOT, build::ROOT))]);
    let mut entries: BTreeMap<String, Vec<(u32, u8, String)>> = BTreeMap::new();
    entries.insert(String::new(), Vec::new());
    let mut nodes = Vec::new();
    let mut contents = Vec::new();
    let mut free = build::FIRST;
    for (path, content) in files {
        let mut above = String::new();
        let (parts, base) = path.rsplit_once('/').unwrap_or(("", path));
        for part in parts.split('/').filter(|part| !part.is_empty()) {
            let own = format!("{above}{part}/");
            if !folders.contains_key(&own) {
                folders.insert(own.clone(), (free, folders[&above].0));
                let entry = (free, 2, part.to_string());
                entries.get_mut(&above).unwrap().push(entry);
                entries.insert(own.clone(), Vec::new());
                free += 1;
            }
            above = own;
        }
        entries
            .get_mut(&above)
            .unwrap()
            .push((free, 1, base.to_string()));
        nodes.push((free, build::FILE, 1, contents.len()));
        contents.push(content.to_vec());
        free += 1;
    }
    for (path, numbers) in &folders {
        let inside = entries[path]
            .iter()
            .map(|(number, kind, name)| (*number, *kind, name.as_bytes()));
        nodes.push((numbers.0, build::FOLDER, 2, contents.len()));
        contents.push(build::folder(BLOCK, *numbers, inside));
    }
    build::ext(BLOCK, &nodes, &contents, false)
}

fn kind_of(image: &[u8]) -> Option<Kind> {
    let mut view = FileView::from_bytes("disk.img", image.to_vec(), &Limits::default());
    detect(&mut view).unwrap()
}

fn seen_with(image: Vec<u8>, limits: &Limits) -> Seen {
    let mut view = FileView::from_bytes("disk.img", image, limits);
    let mut budget = Budget::of_size(limits, view.size());
    let (mut seen, mut hits) = (Seen::default(), BTreeSet::new());
    let read = entries(
        &mut view,
        Kind::Disk,
        limits,
        &mut budget,
        &mut hits,
        &mut seen,
    );
    seen.said_whole = read.unwrap();
    seen.whole = seen.said_whole && hits.is_empty() && seen.damaged.is_empty();
    seen.hits = hits;
    seen
}

fn seen(image: Vec<u8>) -> Seen {
    assert_eq!(kind_of(&image), Some(Kind::Disk));
    let seen = seen_with(image, &Limits::default());
    assert!(seen.twice.is_empty(), "{:?}", seen.twice);
    seen
}

/// The files that every image was made of.
fn tree() -> BTreeMap<String, Vec<u8>> {
    let key = [
        &b"\0\0\0\x0bssh-ed25519\0\0\0 "[..],
        b"33333333333333333333333333333333",
    ]
    .concat();
    let line = format!("ssh-ed25519 {} test@host\n", STANDARD.encode(key));
    let mut holes = b"first\n".to_vec();
    holes.resize(200_000, 0);
    holes.extend(b"last\n");
    let mut lines: String = (1..=300).map(|n| format!("{n:0999}\n")).collect();
    lines.push_str(&line);
    let mut files = BTreeMap::new();
    let mut add = |name: &str, content: Vec<u8>| files.insert(name.to_string(), content);
    add("a/b/c/d/e/f/g/h/i/j/deep.pub", line.clone().into_bytes());
    add("empty", Vec::new());
    add("etc/ssh/id.pub", line.clone().into_bytes());
    add(
        "etc/ssh/sshd_config",
        b"Port 22\nCiphers aes256-ctr,3des-cbc\nMACs hmac-md5\n".to_vec(),
    );
    add("large/holes", holes);
    add("large/lines.txt", lines.into_bytes());
    add(
        "Long names/A key with spaces in its name.pub",
        line.into_bytes(),
    );
    for n in 1001..=1060 {
        add(
            &format!("many/file-{n}.txt"),
            format!("file {n}\n").into_bytes(),
        );
    }
    files
}

/// Compare without writing whole files out.
fn assert_same(seen: &Seen, wanted: &BTreeMap<String, Vec<u8>>, what: &str) {
    let names = |files: &BTreeMap<String, Vec<u8>>| files.keys().cloned().collect::<Vec<_>>();
    assert_eq!(names(&seen.files), names(wanted), "{what}");
    for (name, content) in wanted {
        assert!(seen.files[name] == *content, "{what}: {name} differs");
    }
}

/// The images whose files are exactly those of the tree.
const PLAIN: [(&str, &str); 10] = [
    ("ext2", images::EXT2),
    ("ext4", images::EXT4),
    ("ext4 with inline data", images::EXT4_INLINE),
    ("FAT12", images::FAT12),
    ("FAT16", images::FAT16),
    ("FAT32", images::FAT32),
    ("Rock Ridge", images::ROCK_RIDGE),
    ("Joliet", images::JOLIET),
    ("SquashFS with zlib", images::SQUASH_ZLIB),
    ("SquashFS with Zstandard", images::SQUASH_ZSTD),
];

#[test]
fn every_file_system_gives_the_files_that_were_put_into_it() {
    let tree = tree();
    for (what, image) in PLAIN {
        let seen = seen(unpacked(image));
        assert_same(&seen, &tree, what);
        assert_eq!(seen.closed, [], "{what}");
        assert!(seen.whole, "{what}");
    }
}

/// NTFS has more: a second name of a file, a stream beside the content, a file
/// whose list of places goes over two records, and one that it compressed.
#[test]
fn an_image_of_ntfs_gives_its_files_and_names_what_is_compressed() {
    let seen = seen(unpacked(images::NTFS));
    let mut wanted = tree();
    let key = wanted["etc/ssh/id.pub"].clone();
    wanted.insert("etc/ssh/linked.pub".to_string(), key.clone());
    wanted.insert("empty:stream.pub".to_string(), key.clone());
    let parts: String = (1001..=1400).map(|n| format!("{n:04095}\n")).collect();
    let parts = [parts.into_bytes(), key].concat();
    wanted.insert("large/in-parts.txt".to_string(), parts);
    assert_same(&seen, &wanted, "NTFS");
    let compressed = [(
        "packed/lines.txt".to_string(),
        "file compressed by NTFS".to_string(),
    )];
    assert_eq!(seen.closed, compressed);
    assert!(seen.whole);
}

/// One small file system in every form that a file can hold a disk in.
const FORMS: [(&str, &str); 8] = [
    ("QCOW2", images::QCOW2),
    ("QCOW2 with zlib", images::QCOW2_ZLIB),
    ("QCOW2 with Zstandard", images::QCOW2_ZSTD),
    ("QCOW2 of version 2", images::QCOW2_OLD),
    ("VHD that grows", images::VHD),
    ("VHD of a fixed size", images::VHD_FIXED),
    ("VMDK that grows", images::VMDK),
    ("VMDK for a stream", images::VMDK_STREAM),
];

#[test]
fn a_disk_in_another_form_gives_the_same_files() {
    let wanted = seen(unpacked(images::TINY_EXT2)).files;
    let names: Vec<&String> = wanted.keys().collect();
    assert_eq!(names, ["etc/sshd_config", "id.pub"]);
    assert_eq!(wanted["id.pub"], tree()["etc/ssh/id.pub"]);
    for (what, image) in FORMS {
        let seen = seen(unpacked(image));
        assert_same(&seen, &wanted, what);
        assert!(seen.closed.is_empty() && seen.whole, "{what}");
    }
}

/// What an image does not hold by itself is said, and nothing is made up from
/// the rest.
/// A scan that is ended from outside, by its time for example, ends inside an
/// image too. It says so, and it says nothing of the files that it did not
/// look at.
#[test]
fn a_scan_that_is_ended_ends_inside_an_image() {
    use crate::limits::Watch;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    let ntfs = [("NTFS", images::NTFS)];
    let made = PLAIN.into_iter().chain(FORMS).chain(ntfs);
    let made = made.map(|(what, image)| (what, unpacked(image)));
    for (what, image) in made.chain([("two systems", two_systems())]) {
        let asked = Arc::new(AtomicUsize::new(0));
        let ended_at = |step: usize| {
            asked.store(0, Ordering::Relaxed);
            let asked = Arc::clone(&asked);
            let watch = Watch::new(move |_| {
                (asked.fetch_add(1, Ordering::Relaxed) >= step).then_some(hit::TIME)
            });
            let limits = Limits {
                watch,
                ..Limits::default()
            };
            seen_with(image.clone(), &limits)
        };
        let all = ended_at(usize::MAX);
        let steps = asked.load(Ordering::Relaxed);
        assert!(steps > 2 && all.hits.is_empty(), "{what}");
        for step in [0, 1, steps / 4, steps / 2, steps - 1] {
            let part = ended_at(step);
            let case = format!("{what}, ended at {step} of {steps}");
            assert_eq!(part.hits, BTreeSet::from([hit::TIME.to_string()]), "{case}");
            assert!(!part.whole && part.files.len() <= all.files.len(), "{case}");
            assert!(part
                .files
                .iter()
                .all(|(name, content)| all.files[name] == *content));
            assert!(
                part.damaged.iter().all(|name| all.damaged.contains(name)),
                "{case}"
            );
            assert!(
                part.closed.iter().all(|one| all.closed.contains(one)),
                "{case}"
            );
        }
        assert!(ended_at(0).files.is_empty(), "{what}");
    }
}

#[test]
fn a_disk_that_needs_more_than_its_file_is_named_and_not_read() {
    let change = |image: &str, at: usize, bytes: &[u8]| {
        let mut image = unpacked(image);
        image[at..at + bytes.len()].copy_from_slice(bytes);
        let seen = seen(image);
        assert_eq!(seen.files.len(), 0);
        let kinds: Vec<String> = seen.closed.into_iter().map(|(_, kind)| kind).collect();
        kinds.join(", ")
    };
    for (what, image, at, bytes) in [
        (
            "QCOW2 disk image that needs another file",
            images::QCOW2,
            14,
            &[1u8][..],
        ),
        ("encrypted QCOW2 disk image", images::QCOW2, 35, &[2]),
        (
            "QCOW2 disk image with its content in another file",
            images::QCOW2,
            79,
            &[4],
        ),
        (
            "QCOW2 disk image of a newer kind",
            images::QCOW2,
            79,
            &[0x10],
        ),
        // A size of a block that no program uses.
        ("QCOW2 disk image", images::QCOW2, 23, &[40]),
        (
            "VHD disk image that needs another file",
            images::VHD,
            63,
            &[4],
        ),
        ("VHD disk image", images::VHD, 512, b"other"),
        ("VMDK disk image", images::VMDK, 44, &[0, 0, 0, 0]),
    ] {
        assert_eq!(change(image, at, bytes), what);
    }
    let vmdk = unpacked(images::VMDK);
    let at = vmdk.windows(9).position(|w| w == b"parentCID").unwrap() + 10;
    let kind = change(images::VMDK, at, b"12345678");
    assert_eq!(kind, "VMDK disk image that needs another file");
    // The present state is read, and the kept one is named.
    let mut kept = unpacked(images::QCOW2);
    kept[63] = 1;
    let kept = seen(kept);
    assert_eq!(kept.files.len(), 2);
    assert_eq!(kept.closed[0].1, "snapshot in a QCOW2 disk image");
}

/// The first sector of a disk with these entries: type, start and length.
fn boot_record(entries: &[(u8, u32, u32)]) -> Vec<u8> {
    let mut sector = vec![0u8; 512];
    for (nth, (kind, start, length)) in entries.iter().enumerate() {
        let entry = &mut sector[446 + nth * 16..][..16];
        entry[4] = *kind;
        entry[8..12].copy_from_slice(&start.to_le_bytes());
        entry[12..].copy_from_slice(&length.to_le_bytes());
    }
    sector[510..].copy_from_slice(&[0x55, 0xAA]);
    sector
}

/// Put bytes at a sector, and make the disk longer where that is needed.
fn put(disk: &mut Vec<u8>, sector: usize, bytes: &[u8]) {
    let at = sector * 512;
    disk.resize(disk.len().max(at + bytes.len()), 0);
    disk[at..at + bytes.len()].copy_from_slice(bytes);
}

/// The size of a volume in sectors.
fn sectors(volume: &[u8]) -> u32 {
    u32::try_from(volume.len().div_ceil(512)).unwrap()
}

/// The numbers of the partitions that gave files.
fn numbers(seen: &Seen) -> Vec<&str> {
    let mut found: Vec<&str> = seen
        .files
        .keys()
        .filter_map(|name| name.split_once("!/").map(|(place, _)| place))
        .collect();
    found.dedup();
    found
}

#[test]
fn a_disk_with_an_old_table_gives_every_partition_by_its_number() {
    let (ext2, squash) = (unpacked(images::EXT2), unpacked(images::SQUASH_ZLIB));
    let (long, short) = (sectors(&ext2), sectors(&squash));
    // The third entry holds others: one, a link to the next, and one there.
    let mut disk = boot_record(&[(0x83, 63, short), (0x05, 1000, long + 2000)]);
    disk.resize(512 * 63, 0);
    put(&mut disk, 63, &squash);
    let links = [(0x83, 8, long), (0x05, long + 100, short + 8)];
    put(&mut disk, 1000, &boot_record(&links));
    put(&mut disk, 1008, &ext2);
    let second = 1000 + long as usize + 100;
    put(&mut disk, second, &boot_record(&[(0x83, 8, short)]));
    put(&mut disk, second + 8, &squash);
    let whole = seen(disk.clone());
    assert_eq!(
        numbers(&whole),
        ["partition 1", "partition 5", "partition 6"]
    );
    assert!(whole.whole);
    let count = tree().len();
    assert_eq!(whole.files.len(), 3 * count);
    let name = "partition 6!/etc/ssh/id.pub";
    assert_eq!(whole.files[name], tree()["etc/ssh/id.pub"]);

    // A chain that leads back to where it was ends there.
    let mut circle = disk.clone();
    let back = [(0x83, 8, short), (0x05, long + 100, short + 8)];
    put(&mut circle, second, &boot_record(&back));
    let circle = seen(circle);
    assert_eq!(circle.files.len(), 3 * count);
    assert!(!circle.whole);

    // An image that ends in the second partition gives the first one.
    let cut = seen(disk[..512 * 1100].to_vec());
    assert_eq!(numbers(&cut)[0], "partition 1");
    assert!(!cut.whole);
}

/// A GUID partition table with these partitions, for sectors of `sector`
/// bytes: the header, and its entries behind it.
fn guid_table(sector: usize, partitions: &[(u8, u64, u64)]) -> Vec<u8> {
    let mut table = vec![0u8; sector * 2];
    table[..8].copy_from_slice(b"EFI PART");
    table[72] = 2;
    table[80] = 128;
    table[84] = 128;
    table.resize(sector + 128 * 128, 0);
    for (nth, (kind, first, last)) in partitions.iter().enumerate() {
        let entry = &mut table[sector + nth * 128..][..128];
        entry[..16].fill(*kind);
        entry[32..40].copy_from_slice(&first.to_le_bytes());
        entry[40..48].copy_from_slice(&last.to_le_bytes());
    }
    let entries = partitions::sum(table[sector..].iter().copied());
    table[88..92].copy_from_slice(&entries.to_le_bytes());
    table[12] = 92;
    seal(&mut table);
    table
}

/// Give the header of a GUID partition table its sum.
fn seal(header: &mut [u8]) {
    let sum = partitions::guid_header_sum(header).unwrap();
    header[16..20].copy_from_slice(&sum.to_le_bytes());
}

#[test]
fn a_disk_with_a_guid_table_is_read_from_either_copy() {
    let squash = unpacked(images::SQUASH_ZLIB);
    for sector in [512usize, 4096] {
        let per = squash.len().div_ceil(sector) as u64;
        let first = 64u64;
        // The second place is empty, the third is the other volume.
        let table = guid_table(
            sector,
            &[
                (7, first, first + per - 1),
                (0, 0, 0),
                (7, 2 * first, 2 * first + per - 1),
            ],
        );
        let mut disk = boot_record(&[(0xEE, 1, u32::MAX)]);
        disk.resize(sector * 200, 0);
        disk[sector..sector + table.len()].copy_from_slice(&table);
        for at in [64 * sector, 128 * sector] {
            disk[at..at + squash.len()].copy_from_slice(&squash);
        }
        let read = seen(disk.clone());
        assert_eq!(numbers(&read), ["partition 1", "partition 3"], "{sector}");
        assert!(read.whole, "{sector}");
        // The copy of the header is in the last sector, its entries before it.
        let mut copy = table[..sector].to_vec();
        copy[72..80].copy_from_slice(&150u64.to_le_bytes());
        seal(&mut copy);
        let entries = &table[sector..];
        disk[150 * sector..150 * sector + entries.len()].copy_from_slice(entries);
        let last = disk.len() - sector;
        disk[last..].copy_from_slice(&copy);
        assert!(seen(disk.clone()).whole);
        // The header in front is gone, or the entries behind it are.
        for at in [sector, 2 * sector] {
            let mut disk = disk.clone();
            disk[at..at + sector].fill(0);
            let mut view = FileView::from_bytes("a", disk.clone(), &Limits::default());
            assert_eq!(detect(&mut view).unwrap(), Some(Kind::Disk));
            let read = seen(disk);
            assert_eq!(numbers(&read), ["partition 1", "partition 3"], "{sector}");
            assert!(!read.whole, "a damaged table is said");
        }
        // Without a sound copy what is there is read, and the rest is said.
        disk[last..].fill(0);
        disk[2 * sector + 256..3 * sector].fill(0);
        let read = seen(disk);
        assert_eq!(numbers(&read), ["partition 1"], "{sector}");
        assert!(!read.whole, "{sector}");
    }
    assert_eq!(partitions::sum(b"123456789".iter().copied()), 0xCBF4_3926);
}

/// What is in a partition that is not read is named, and so is one in which
/// nothing is recognised.
#[test]
fn partitions_that_are_not_opened_are_named() {
    let mut disk = boot_record(&[
        (0x83, 200, 200),
        (0x8E, 400, 200),
        (0x82, 600, 200),
        (0x63, 800, 200),
    ]);
    disk.resize(512 * 1000, 0);
    put(&mut disk, 200, b"XFSB");
    put(
        &mut disk,
        401,
        b"LABELONE\x01\0\0\0\0\0\0\0\0\0\0\0\x20\0\0\0LVM2 001",
    );
    disk[600 * 512 + 4086..][..10].copy_from_slice(b"SWAPSPACE2");
    let seen = seen(disk);
    let kinds: Vec<&str> = seen.closed.iter().map(|(_, kind)| kind.as_str()).collect();
    assert_eq!(
        kinds,
        [
            "XFS file system",
            "LVM volume",
            "Linux swap area",
            "partition of UnixWare or SCO UNIX"
        ]
    );
    assert_eq!(seen.files.len(), 0);
}

/// An encrypted volume is handed on as a file, so that what it says about its
/// encryption is read, and is named as closed.
#[test]
fn an_encrypted_partition_is_handed_on_and_named() {
    let volume = crate::readers::containers::tests::bitlocker("later", 0x8004, &[0x0100]);
    let mut disk = boot_record(&[(7, 64, sectors(&volume))]);
    put(&mut disk, 64, &volume);
    let seen = seen(disk);
    assert_eq!(
        seen.closed,
        [(String::new(), "BitLocker volume".to_string())]
    );
    assert_eq!(seen.files.keys().collect::<Vec<_>>(), ["partition 1"]);
    assert!(seen.files["partition 1"] == volume);
}

#[test]
fn files_that_only_look_like_a_disk_are_none() {
    let limits = Limits::default();
    let ntfs = unpacked(images::NTFS);
    let mut record = boot_record(&[(0x83, 63, 1000)]);
    for (what, bytes) in [
        ("a saved boot sector of Windows", ntfs[..8192].to_vec()),
        ("a saved master boot record", record.clone()),
        ("a boot sector without a table", boot_record(&[])),
        ("text", b"XFSB and EFI PART are marks\n".repeat(4000)),
    ] {
        let mut view = FileView::from_bytes("a.bin", bytes, &limits);
        assert_eq!(detect(&mut view).unwrap(), None, "{what}");
    }
    // The state of an entry has two values.
    record.resize(512 * 200, 0);
    assert_eq!(kind_of(&record), Some(Kind::Disk));
    record[446] = 0x12;
    assert_eq!(kind_of(&record), None);
}

/// Where the record of the file with this name begins in an image of NTFS.
fn record_of(image: &[u8], name: &str) -> usize {
    let wide: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
    (0..image.len())
        .step_by(1024)
        .find(|at| {
            let record = &image[*at..(at + 1024).min(image.len())];
            // A folder holds the names of what is in it.
            record.starts_with(b"FILE")
                && record[22] == 1
                && record.windows(wide.len()).any(|part| part == wide)
        })
        .unwrap()
}

/// Where an attribute of this type begins in a record.
fn attribute_of(image: &[u8], record: usize, kind: u8) -> usize {
    let number = |at: usize| usize::from(le_u16(&image[at..]).unwrap());
    let mut at = record + number(record + 20);
    while image[at] != kind {
        assert_ne!(image[at], 0xFF);
        at += number(at + 4);
    }
    at
}

#[test]
fn a_file_of_ntfs_that_cannot_be_read_is_said_with_its_path() {
    let image = unpacked(images::NTFS);
    let record = record_of(&image, "holes");
    let data = attribute_of(&image, record, 0x80);
    let reason = |image: Vec<u8>| -> (Vec<(String, String)>, Vec<String>, bool) {
        let seen = seen(image);
        let file = "large/holes";
        assert!(!seen.files.contains_key(file));
        assert!(seen.files.contains_key("etc/ssh/id.pub"));
        let closed = seen.closed.into_iter().filter(|(name, _)| name == file);
        (closed.collect(), seen.damaged, seen.whole)
    };
    // Encrypted by NTFS.
    let mut encrypted = image.clone();
    encrypted[data + 13] |= 0x40;
    let kind = "file encrypted by NTFS (EFS)".to_string();
    let name = "large/holes".to_string();
    assert_eq!(reason(encrypted).0, [(name.clone(), kind)]);
    // Kept in the store of the files that are the same.
    let mut elsewhere = image.clone();
    let security = attribute_of(&image, record, 0x50);
    elsewhere[security] = 0xC0;
    let at = security + usize::from(elsewhere[security + 20]);
    elsewhere[at..at + 4].copy_from_slice(&0x8000_0013u32.to_le_bytes());
    let (closed, ..) = reason(elsewhere);
    assert_eq!(closed.len(), 1);
    assert!(closed[0].1.contains("deduplicat"), "{closed:?}");
    // A sector of the record is not the one that was written with the others.
    let mut torn = image.clone();
    torn[record + 510] ^= 1;
    let (closed, _, whole) = reason(torn);
    assert_eq!((closed.len(), whole), (0, false));
    // The list of its places leads out of the disk.
    let mut outside = image.clone();
    let runs = data + usize::from(outside[data + 32]);
    let sizes = outside[runs];
    let high = runs + usize::from((sizes & 15) + (sizes >> 4));
    outside[high] = 0x7F;
    let (closed, damaged, whole) = reason(outside);
    assert_eq!((closed.len(), damaged, whole), (0, vec![name], false));
}

/// A system of Unix writes its links to NTFS as files with a mark. They are
/// passed over, as links are everywhere.
#[test]
fn a_link_of_unix_on_ntfs_is_no_file() {
    let mut image = unpacked(images::NTFS);
    let record = record_of(&image, "id.pub");
    let data = attribute_of(&image, record, 0x80);
    let content = data + usize::from(image[data + 20]);
    image[content..content + 8].copy_from_slice(b"IntxLNK\x01");
    let path = "etc/ssh/id.pub";
    let first = seen(image.clone());
    assert!(first.files.contains_key(path));
    let before = first.links;
    // Only a file that is marked as one of the system is such a link.
    let information = attribute_of(&image, record, 0x10);
    let marks = information + usize::from(image[information + 20]) + 32;
    image[marks] |= 4;
    let seen = seen(image);
    assert!(!seen.files.contains_key(path) && !seen.files.contains_key("etc/ssh/linked.pub"));
    assert!(seen.whole);
    assert_eq!((seen.links, seen.devices), (before + 1, 0));
}

/// The journal of NTFS begins with two pages that say whether it was closed.
#[test]
fn an_open_journal_of_ntfs_is_said() {
    let mut image = unpacked(images::NTFS);
    let record = record_of(&image, "$LogFile");
    let data = attribute_of(&image, record, 0x80);
    let runs = data + usize::from(image[data + 32]);
    let (count, place) = (image[runs] & 15, image[runs] >> 4);
    let from = runs + 1 + usize::from(count);
    let number = |bytes: &[u8]| bytes.iter().rev().fold(0, |n, b| n << 8 | usize::from(*b));
    let cluster = 512 * usize::from(image[13]);
    let at = cluster * number(&image[from..from + usize::from(place)]);
    let page = |lsn: u8, in_use: u16, flags: u8| {
        let mut page = b"RSTR".to_vec();
        page.resize(16, 0);
        page.extend(4096u32.to_le_bytes());
        page.extend([0, 16, 0, 0, 48]);
        page.resize(48, 0);
        page.extend([lsn, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0xFF, 0xFF]);
        page.extend(in_use.to_le_bytes());
        page.extend([flags, 0]);
        page
    };
    let journals = |image: &[u8]| {
        let closed = seen(image.to_vec()).closed;
        let journal = |(_, kind): &&(String, String)| kind.starts_with("journal of NTFS");
        closed.iter().filter(journal).count()
    };
    assert_eq!(journals(&image), 0);
    for (first, second, wanted) in [
        (page(5, 0, 0), page(4, 0, 2), 1),
        (page(5, 0, 0), page(6, 0, 2), 0),
        // Windows 2000 and before: no part of it is in use.
        (page(5, u16::MAX, 0), page(4, 0, 0), 0),
    ] {
        image[at..at + first.len()].copy_from_slice(&first);
        image[at + 4096..][..second.len()].copy_from_slice(&second);
        assert_eq!(journals(&image), wanted);
    }
}

/// In FAT12 and FAT16 the field for the upper half of the cluster is used
/// for something else by OS/2.
#[test]
fn the_upper_half_of_a_cluster_counts_only_in_fat32() {
    for (image, read) in [
        (images::FAT12, true),
        (images::FAT16, true),
        (images::FAT32, false),
    ] {
        let mut image = unpacked(image);
        let at = image.windows(11).position(|w| w == b"ID      PUB").unwrap();
        image[at + 20] = 0x12;
        let seen = seen(image);
        assert_eq!(seen.files.contains_key("etc/ssh/id.pub"), read);
        assert_eq!(seen.damaged.is_empty(), read);
    }
}

/// The table of an image of FAT, by the numbers in its first sector.
struct TableOf {
    at: usize,
    size: usize,
    copies: usize,
    bits: usize,
}

impl TableOf {
    fn new(image: &[u8], bits: usize) -> Self {
        let number = |at: usize| usize::from(le_u16(&image[at..]).unwrap());
        let sector = number(11);
        let size = if bits == 32 { number(36) } else { number(22) };
        Self {
            at: number(14) * sector,
            size: size * sector,
            copies: usize::from(image[16]),
            bits,
        }
    }

    fn get(&self, image: &[u8], cluster: usize) -> usize {
        let at = self.at + cluster * self.bits / 8;
        let both = usize::from(le_u16(&image[at..]).unwrap());
        match (self.bits, cluster % 2) {
            (12, 0) => both & 0xFFF,
            (12, _) => both >> 4,
            (16, _) => both,
            _ => both | usize::from(le_u16(&image[at + 2..]).unwrap()) << 16,
        }
    }

    fn set(&self, image: &mut [u8], cluster: usize, value: usize) {
        for copy in 0..self.copies {
            let at = self.at + copy * self.size + cluster * self.bits / 8;
            let value = match (self.bits, cluster % 2) {
                (12, 0) => usize::from(image[at + 1] & 0xF0) << 8 | value,
                (12, _) => value << 4 | usize::from(image[at] & 0x0F),
                _ => value,
            };
            let length = if self.bits == 32 { 4 } else { 2 };
            image[at..at + length].copy_from_slice(&value.to_le_bytes()[..length]);
        }
    }
}

/// A chain may go on behind the content of its file. Where it leads in a
/// circle there or into something else, the content is read and the image is
/// said to be damaged. A cluster there that is free takes the file with it.
#[test]
fn a_chain_of_fat_has_to_end_behind_the_content() {
    const FILE: &str = "etc/ssh/id.pub";
    for (image, bits) in [
        (images::FAT12, 12),
        (images::FAT16, 16),
        (images::FAT32, 32),
    ] {
        let clean = unpacked(image);
        let table = TableOf::new(&clean, bits);
        let at = clean.windows(11).position(|w| w == b"ID      PUB").unwrap();
        let first = usize::from(le_u16(&clean[at + 26..]).unwrap());
        let size = usize::from(le_u16(&clean[at + 28..]).unwrap());
        let of_content = size.div_ceil(512 * usize::from(clean[13]));
        let last = (1..of_content).fold(first, |cluster, _| table.get(&clean, cluster));
        let end = table.get(&clean, last);
        assert!(end >> 3 == (1 << (bits.min(28) - 3)) - 1, "{bits}: {end:x}");
        let mut unused = (2..table.size * 8 / bits).filter(|n| table.get(&clean, *n) == 0);
        let (free, next) = (unused.next().unwrap(), unused.next().unwrap());
        // The first cluster of the folder that holds the file.
        let ssh = clean.windows(11).position(|w| w == b"SSH        ").unwrap();
        let folder = usize::from(le_u16(&clean[ssh + 26..]).unwrap());
        let of = |changes: &[(usize, usize)]| {
            let mut image = clean.clone();
            for (cluster, value) in changes {
                table.set(&mut image, *cluster, *value);
            }
            let seen = seen(image);
            let read = seen.files.contains_key(FILE);
            assert_eq!(read, !seen.damaged.contains(&FILE.to_string()), "{bits}");
            (read, seen.whole)
        };
        assert_eq!(of(&[]), (true, true), "{bits}: as it was");
        let room = [(last, free), (free, next), (next, end)];
        assert_eq!(of(&room), (true, true), "{bits}: room for more");
        let behind = |to: usize| vec![(last, free), (free, to)];
        let circle = vec![(last, free), (free, next), (next, free)];
        for (what, changes, is_read) in [
            ("itself", vec![(last, last)], true),
            ("a circle behind it", circle, true),
            ("back into it", behind(first), true),
            ("its folder", vec![(last, folder)], true),
            ("a free cluster", vec![(last, free)], false),
            ("a free cluster behind it", behind(next), false),
        ] {
            assert_eq!(of(&changes), (is_read, false), "{bits}: {what}");
        }
    }
}

/// Folders of NTFS that lie in each other have no path to the top.
#[test]
fn folders_in_a_circle_end() {
    let mut image = unpacked(images::NTFS);
    // `b` lies in `a`. Say that `a` lies in `b`.
    let record = |image: &[u8], name: &str| {
        let wide: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        (0..image.len())
            .step_by(1024)
            .find(|at| {
                let record = &image[*at..at + 1024];
                record.starts_with(b"FILE") && record[22] == 3 && {
                    let name = attribute_of(image, *at, 0x30) - at + 24;
                    record[name + 64] == 1 && record[name + 66..name + 68] == wide
                }
            })
            .unwrap()
    };
    let (a, b) = (record(&image, "a"), record(&image, "b"));
    let own = image[b + 44..b + 48].to_vec();
    let used = image[b + 16..b + 18].to_vec();
    let name = attribute_of(&image, a, 0x30) + 24;
    image[name..name + 4].copy_from_slice(&own);
    image[name + 6..name + 8].copy_from_slice(&used);
    let seen = seen(image);
    assert!(seen.files.contains_key("etc/ssh/id.pub"));
    let deep: Vec<&String> = seen.files.keys().filter(|n| n.contains("deep")).collect();
    assert_eq!(deep.len(), 1, "it is still read: {deep:?}");
    assert!(!seen.whole);
}

/// Places of an image that hold something.
fn held(image: &[u8]) -> Vec<usize> {
    let filled = |(nth, part): (usize, &[u8])| {
        let same = part.iter().all(|b| *b == part[0]);
        (!same).then_some(nth * 32)
    };
    image.chunks(32).enumerate().filter_map(filled).collect()
}

/// Cut and damaged images are read to an end, without a failure and without
/// more work than their limit allows.
#[test]
fn damaged_images_are_read_to_an_end() {
    let limits = Limits {
        archive_max_total_bytes: 64 << 20,
        ..Limits::default()
    };
    let mut seq = Sequence(0x5DEE_CE66_D1CE_4E5B);
    let ntfs = [("NTFS", images::NTFS)];
    let small = PLAIN.into_iter().filter(|(what, _)| *what != "FAT32");
    for (what, image) in small.chain(ntfs).chain(FORMS) {
        let image = unpacked(image);
        let places = held(&image);
        for round in 0..150 {
            let mut damaged = image.clone();
            if round % 10 == 0 {
                damaged.truncate(seq.below(image.len()));
            }
            for _ in 0..1 + seq.below(6) {
                let at = places[seq.below(places.len())] + seq.below(32);
                let length = [1, 2, 4, 8][seq.below(4)];
                let value = [0, 0xFF, 0x7F, 0x80, 1, seq.next() as u8][seq.below(6)];
                if let Some(bytes) = damaged.get_mut(at..at + length) {
                    bytes.fill(value);
                }
            }
            let started = crate::worktime::used();
            seen_with(damaged, &limits);
            let took = (crate::worktime::used() - started).as_secs();
            assert!(took < 10, "{what}, round {round}: {took} s");
        }
    }
}

/// A disk of LVM as its description says: the label in the second sector, the
/// area for descriptions behind it, and the extents from 128 KiB on. The text
/// starts `from` bytes into its area.
fn lvm(from: usize, volumes: &str, extents: &[(usize, &[u8])]) -> Vec<u8> {
    const AREA: usize = 4096;
    const SIZE: usize = 64 * 1024;
    let id = "0123456789abcdefghijABCDEFGHIJ01";
    let mut disk = vec![0u8; 512 * 1024];
    let label = &mut disk[512..1024];
    label[..8].copy_from_slice(b"LABELONE");
    label[8] = 1;
    label[20] = 32;
    label[24..32].copy_from_slice(b"LVM2 001");
    label[32..64].copy_from_slice(id.as_bytes());
    // One place for the extents and one for the text, each list with its end.
    label[72..80].copy_from_slice(&(128 * 1024u64).to_le_bytes());
    label[104..112].copy_from_slice(&(AREA as u64).to_le_bytes());
    label[112..120].copy_from_slice(&(SIZE as u64).to_le_bytes());
    let text = format!(
        "main {{ # the group\nid = \"x\"\nseqno = 3\nstatus = [\"RESIZEABLE\", \"READ\"]\nextent_size = 8\n\
         physical_volumes {{\npv0 {{\nid = \"other\"\npe_start = 1\n}}\npv1 {{\nid = \"012345-6789-abcd-efgh-ijAB-CDEF-GHIJ01\"\n\
         pe_start = 256\n}}\n}}\nlogical_volumes {{\n{volumes}\n}}\n}}\n# Generated by LVM2\nversion = 1\n"
    );
    let area = &mut disk[AREA..AREA + SIZE];
    area[4..20].copy_from_slice(b" LVM2 x[5A%r0N*>");
    area[20] = 1;
    area[24..32].copy_from_slice(&(AREA as u64).to_le_bytes());
    area[32..40].copy_from_slice(&(SIZE as u64).to_le_bytes());
    area[40..48].copy_from_slice(&(from as u64).to_le_bytes());
    area[48..56].copy_from_slice(&(text.len() as u64).to_le_bytes());
    for (nth, byte) in text.bytes().enumerate() {
        let at = from + nth;
        area[if at < SIZE { at } else { at - SIZE + 512 }] = byte;
    }
    for (extent, bytes) in extents {
        let at = 128 * 1024 + extent * 4096;
        disk[at..at + bytes.len()].copy_from_slice(bytes);
    }
    disk
}

#[test]
fn volumes_of_lvm_are_put_together_from_their_extents() {
    let ext2 = unpacked(images::TINY_EXT2);
    let segment = |nth: u32, first: u32, count: u32, disk: &str, at: u32| {
        format!(
            "segment{nth} {{\nstart_extent = {first}\nextent_count = {count}\ntype = \"striped\"\n\
             stripe_count = 1\nstripes = [\n\"{disk}\", {at}\n]\n}}\n"
        )
    };
    // The second half of the file system lies in front of the first.
    let root = segment(1, 0, 3, "pv1", 10) + &segment(2, 3, 4, "pv1", 2);
    let volumes = format!(
        "root {{\nid = \"r\"\nsegment_count = 2\n{root}}}\nfar {{\n{}}}\npool {{\nsegment1 {{\n\
         start_extent = 0\nextent_count = 1\ntype = \"thin-pool\"\n}}\n}}\nempty {{\n{}}}",
        segment(1, 0, 1, "pv0", 0),
        segment(1, 0, 1, "pv1", 30),
    );
    let extents = [(10, &ext2[..3 * 4096]), (2, &ext2[3 * 4096..])];
    // The text begins at the end of its area and goes on behind the header.
    for from in [512, 64 * 1024 - 100] {
        let disk = lvm(from, &volumes, &extents);
        let seen = seen(disk);
        let names: Vec<&String> = seen.files.keys().collect();
        let wanted = ["volume root!/etc/sshd_config", "volume root!/id.pub"];
        assert_eq!(names, wanted);
        assert_eq!(seen.files[wanted[1]], tree()["etc/ssh/id.pub"]);
        let kinds: Vec<&str> = seen.closed.iter().map(|(_, kind)| kind.as_str()).collect();
        assert_eq!(
            kinds,
            [
                "LVM volume that needs another disk",
                "LVM volume that is not linear",
                "LVM volume without a file system this tool knows"
            ]
        );
    }
    // In a partition both are in the path.
    let volume = lvm(512, &volumes, &extents);
    let mut disk = boot_record(&[(0x8E, 64, sectors(&volume))]);
    put(&mut disk, 64, &volume);
    let files = seen(disk).files;
    assert!(files.contains_key("partition 1!/volume root!/id.pub"));
}

/// The disk of another computer can lie in a volume, and a volume could be
/// made to hold itself. Neither is followed.
#[test]
fn a_disk_of_lvm_in_a_volume_of_lvm_is_named() {
    let itself = "self {\nsegment1 {\nstart_extent = 0\nextent_count = 64\ntype = \"striped\"\n\
                  stripes = [\"pv1\", 0]\n}\n}";
    let inner = lvm(512, "", &[]);
    let seen = seen(lvm(512, itself, &[(0, &inner[..64 * 1024])]));
    assert_eq!(seen.closed.len(), 1);
    assert_eq!(seen.closed[0].1, "LVM volume");
    assert_eq!(seen.files.len(), 0);
}

/// The file systems of old kinds of Unix are named, on a disk and in a
/// partition of it.
#[test]
fn file_systems_of_system_v_and_xenix_are_named() {
    for (at, bytes, kind) in [
        (2040, *b"\x44\x55\x2B\0\x02\0\0\0", "Xenix file system"),
        (2040, *b"\0\x2B\x55\x44\0\0\0\x01", "Xenix file system"),
        (1016, *b"\x20\x7E\x18\xFD\x03\0\0\0", "System V file system"),
        (
            19_448,
            *b"\xFD\x18\x7E\x20\0\0\0\x20",
            "System V file system",
        ),
    ] {
        let mut volume = vec![0u8; 100_000];
        volume[at..at + 8].copy_from_slice(&bytes);
        assert_eq!(super::named(&volume, 100_000), Some(kind));
        // Neither the number nor the size alone is enough.
        for half in [at, at + 4] {
            let mut other = volume.clone();
            other[half..half + 4].fill(0x77);
            assert_eq!(super::named(&other, 100_000), None);
        }
        let mut disk = boot_record(&[(0x63, 63, sectors(&volume))]);
        put(&mut disk, 63, &volume);
        assert_eq!(seen(disk).closed, [(String::new(), kind.to_string())]);
    }
}

/// Marks behind the first bytes that are read of every file, and the tables
/// of disks that are divided in another way.
#[test]
fn volumes_that_are_not_opened_are_named_by_their_marks() {
    type Marks<'m> = &'m [(usize, &'m [u8])];
    let filled = |marks: Marks<'_>| {
        let mut volume = vec![0u8; 200_000];
        for (at, bytes) in marks {
            volume[*at..at + bytes.len()].copy_from_slice(bytes);
        }
        volume
    };
    let kind = |volume: Vec<u8>| {
        // As the scan sees a file on disk: by its first bytes.
        let content = Rc::new(super::Small(Zeroizing::new(volume)));
        let mut view = FileView::over("disk", content, &Limits::default()).unwrap();
        crate::archive::closed(&mut view)
    };
    let bsd: &[u8] = b"\x57\x45\x56\x82";
    let cases: [(Marks<'_>, &str); 11] = [
        (&[(65_600, b"_BHRfS_M")], "btrfs file system"),
        (&[(65_588, b"ReIsEr2Fs")], "ReiserFS file system"),
        (&[(66_908, b"\x19\x01\x54\x19")], "UFS file system"),
        (
            &[(508, b"\xDA\xBE"), (0, b"\xDA"), (3, b"\xBE")],
            "disk with a Sun label",
        ),
        (
            &[(0, b"\x0B\xE5\xA9\x41"), (508, b"\xF4\x1A\x56\xBF")],
            "disk with an SGI volume header",
        ),
        (
            &[(0, b"ER\x02\0"), (512, b"PM")],
            "disk with an Apple partition map",
        ),
        (&[(512, bsd), (644, bsd)], "disk with a BSD label"),
        (
            &[(16_384, b"\x01\x01\0\0"), (16_500, b"pool_guid")],
            "ZFS storage pool",
        ),
        (&[(4086, b"LINHIB0001")], "Linux swap area"),
        (
            &[(1030, b"\x02\0\x02\0"), (1048, b"\x5A\x4D\0\0\0\x10")],
            "Minix file system",
        ),
        (&[(4096, b"OCFSV2")], "OCFS2 file system"),
    ];
    for (marks, wanted) in cases {
        assert_eq!(kind(filled(marks)), Some(wanted));
        // Every mark is needed.
        for nth in 0..marks.len() {
            let mut fewer = marks.to_vec();
            fewer.remove(nth);
            assert_eq!(kind(filled(&fewer)), None, "{wanted}");
        }
    }
    // The room in front of a mark that is far behind can have a program that
    // starts the computer. Another file is not read any further.
    let started: [(usize, &[u8]); 3] =
        [(0, b"\xEB\x3C"), (510, b"\x55\xAA"), (65_600, b"_BHRfS_M")];
    assert_eq!(kind(filled(&started)), Some("btrfs file system"));
    assert_eq!(kind(filled(&[started[0], started[2]])), None);
    // An image that is smaller than a sector is named with its packing too.
    for (packing, wanted) in [
        (2, "SquashFS image (LZMA)"),
        (3, "SquashFS image (LZO)"),
        (4, "SquashFS image (xz)"),
        (5, "SquashFS image (LZ4)"),
        (9, "SquashFS image"),
    ] {
        for size in [96, 473, 4096] {
            let mut image = vec![0u8; size];
            image[..4].copy_from_slice(b"hsqs");
            image[20] = packing;
            image[28] = 4;
            assert_eq!(kind(image), Some(wanted), "{size}");
        }
    }
    let old = Some("SquashFS image of a version before 4");
    assert_eq!(kind(b"sqsh".repeat(50)), old);
}

/// A description that cannot be read gives the name of what is there.
#[test]
fn a_damaged_description_of_lvm_is_said() {
    let whole = lvm(512, "", &[]);
    assert_eq!(seen(whole.clone()).closed, []);
    for (at, bytes) in [
        // The area has another mark, or the text is longer than it may be.
        (4096 + 4, &b"X"[..]),
        (4096 + 51, &[1]),
        // Sections without an end, and nothing but brackets.
        (4096 + 512, &[b'{'; 40]),
        (4096 + 512, b"a{b{c{d{e{f{g{h{i{j{k{l{m{n{"),
        // No disk with the identifier of this one.
        (512 + 32, b"Z"),
    ] {
        let mut damaged = whole.clone();
        damaged[at..at + bytes.len()].copy_from_slice(bytes);
        let seen = seen(damaged);
        assert_eq!(seen.closed.len(), 1, "{at}");
        assert_eq!(seen.closed[0].1, "LVM volume");
    }
}

/// A CD may hold a second file under the name of another one.
#[test]
fn an_associated_file_of_a_cd_has_a_name_of_its_own() {
    let mut image = unpacked(images::JOLIET);
    let name: Vec<u8> = "id.pub".encode_utf16().flat_map(u16::to_be_bytes).collect();
    let at = image
        .windows(name.len())
        .position(|window| window == name)
        .unwrap();
    // The flags stand eight bytes before the name (9.1).
    image[at - 8] |= 0x04;
    let files = seen(image).files;
    assert!(files.contains_key("etc/ssh/id.pub:associated"));
    assert!(!files.contains_key("etc/ssh/id.pub"));
}
