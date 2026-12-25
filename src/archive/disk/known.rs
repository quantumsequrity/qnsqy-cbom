//! What a volume is, from its first bytes: a file system this tool opens, or
//! one of the others, which are named and counted.

use super::{ext, fat, iso, lvm, ntfs, partitions, squash};
use crate::parse::{be_u32, le_u16, le_u32};

/// A file system this tool opens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum System {
    Ntfs,
    Fat,
    Ext,
    Iso,
    Squash,
    Lvm,
}

impl System {
    /// The name of an image of it that was not opened.
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Ntfs => "NTFS disk image",
            Self::Fat => "FAT disk image",
            Self::Ext => "ext2, ext3 or ext4 disk image",
            Self::Iso => "ISO 9660 disk image",
            Self::Squash => "SquashFS image",
            Self::Lvm => LVM,
        }
    }
}

/// What a volume is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Volume {
    Open(System),
    /// A kind that is not opened, by its name
    Closed(&'static str),
}

/// Bytes that a format has at a fixed place.
struct Mark {
    at: usize,
    bytes: &'static [u8],
    kind: &'static str,
}

const fn m(at: usize, bytes: &'static [u8], kind: &'static str) -> Mark {
    Mark { at, bytes, kind }
}

const LUKS: &str = "LUKS volume";
const BITLOCKER: &str = "BitLocker volume";
const LVM: &str = "LVM volume";
const REISERFS: &str = "ReiserFS file system";
const RAID: &str = "member of a Linux software RAID";
const VXFS: &str = "VxFS file system";
const OCFS2: &str = "OCFS2 file system";

/// The marks of what is not opened. Their places and bytes are those of
/// `include/uapi/linux/magic.h` of Linux and of the superblock tables of
/// util-linux (`libblkid/src/superblocks`), and for BitLocker those of the
/// description of its format by the libyal project.
static CLOSED: [Mark; 32] = [
    m(0, b"LUKS\xBA\xBE", LUKS),
    m(3, b"-FVE-FS-", BITLOCKER),
    m(3, b"EXFAT   ", "exFAT file system"),
    m(0, b"\0\0\0ReFS\0", "ReFS file system"),
    m(0, b"XFSB", "XFS file system"),
    m(0x1_0040, b"_BHRfS_M", "btrfs file system"),
    m(0x8000, b"JFS1", "JFS file system"),
    m(0x2034, b"ReIsErFs", REISERFS),
    m(0x2014, b"ReIsErFs", REISERFS),
    m(0x1_0034, b"ReIsErFs", REISERFS),
    m(0x1_0034, b"ReIsEr2Fs", REISERFS),
    m(0x1_0034, b"ReIsEr3Fs", REISERFS),
    m(0x1_0000, b"ReIsEr4", "Reiser4 file system"),
    m(32, b"NXSB", "APFS container"),
    m(1024, b"\x10\x20\xF5\xF2", "F2FS file system"),
    m(1024, b"\xE2\xE1\xF5\xE0", "EROFS file system"),
    m(0x1_0000, b"\x01\x16\x19\x70", "GFS2 file system"),
    m(1024, b"OCFSV2", OCFS2),
    m(2048, b"OCFSV2", OCFS2),
    m(4096, b"OCFSV2", OCFS2),
    m(8192, b"OCFSV2", OCFS2),
    m(
        4096 + 24,
        b"\xC6\x85\x73\xF6\x66\xCE\x90\xA9",
        "bcachefs file system",
    ),
    m(
        4096 + 24,
        b"\xC6\x85\x73\xF6\x4E\x1A\x45\xCA",
        "device of bcache",
    ),
    m(32, b"ORCLDISK", "disk of Oracle ASM"),
    m(8192, b"\x49\xE8\x95\xF9", "HPFS file system"),
    m(0, b"\xFC\x4E\x2B\xA9", RAID),
    m(4096, b"\xFC\x4E\x2B\xA9", RAID),
    m(1024, b"\xF5\xFC\x01\xA5", VXFS),
    m(8192, b"\xA5\x01\xFC\xF5", VXFS),
    m(1024, b"H+\0\x04", "HFS+ file system"),
    m(1024, b"HX\0\x05", "HFS+ file system"),
    m(0, b"-rom1fs-", "romfs file system"),
];

/// The mark of BitLocker To Go stands behind the start of a FAT file system,
/// which holds only the program that opens the volume: the identifier
/// 4967d63b-2e29-4ad8-8399-f6a339e3d001.
const TO_GO: Mark = m(
    424,
    &[
        0x3B, 0xD6, 0x67, 0x49, 0x29, 0x2E, 0xD8, 0x4A, 0x83, 0x99, 0xF6, 0xA3, 0x39, 0xE3, 0xD0,
        0x01,
    ],
    BITLOCKER,
);

fn has(head: &[u8], mark: &Mark) -> bool {
    head.get(mark.at..)
        .is_some_and(|rest| rest.starts_with(mark.bytes))
}

/// Whether a volume is encrypted and says so in its first bytes.
pub(super) fn is_encrypted(head: &[u8]) -> bool {
    head.starts_with(b"LUKS\xBA\xBE") || is_bitlocker(head)
}

/// Whether a volume starts as one that BitLocker has encrypted.
pub(crate) fn is_bitlocker(head: &[u8]) -> bool {
    has(head, &TO_GO) || head.get(3..11) == Some(b"-FVE-FS-")
}

/// The areas that Linux swaps memory to, for each size of a page, and the
/// images of a sleeping system in them.
fn is_swap(head: &[u8]) -> bool {
    const MARKS: [&[u8]; 6] = [
        b"SWAPSPACE2",
        b"SWAP-SPACE",
        b"S1SUSPEND",
        b"S2SUSPEND",
        b"ULSUSPEND",
        b"LINHIB0001",
    ];
    [4096usize, 8192, 16_384, 32_768, 65_536]
        .iter()
        .filter_map(|page| head.get(page - 10..*page))
        .any(|end| MARKS.iter().any(|mark| end.starts_with(mark)))
}

/// A pool of ZFS. It begins with a list of what it is, behind 16 KiB, whose
/// first bytes say how it is written; the number of the pool is always in it.
fn is_zfs(head: &[u8]) -> bool {
    let list = head.get(16_384..16_384 + 4096).unwrap_or_default();
    matches!(list, [1, 0 | 1, 0, 0, ..]) && list.windows(9).any(|name| name == b"pool_guid")
}

/// The tables of disks that are divided in another way: those of the
/// workstations of Sun, SGI and Apple, and of BSD. Sun and SGI fill the label
/// up so that its sum is zero. Sources: `block/partitions` of Linux and
/// `libblkid/src/partitions` of util-linux.
fn other_table(head: &[u8]) -> Option<&'static str> {
    const BSD: &[u8] = b"\x57\x45\x56\x82";
    let first = head.get(..512)?;
    let has = |at: usize, mark: &[u8]| head.get(at..).is_some_and(|rest| rest.starts_with(mark));
    let odd = |from: usize| first.iter().skip(from).step_by(2).fold(0, |sum, b| sum ^ b);
    let words = first
        .as_chunks::<4>()
        .0
        .iter()
        .map(|word| u32::from_be_bytes(*word));
    let apple = head.get(2..4).map_or(0, |size| match size {
        [high, low] => usize::from(*high) << 8 | usize::from(*low),
        _ => 0,
    });
    if has(508, b"\xDA\xBE") && odd(0) == 0 && odd(1) == 0 {
        Some("disk with a Sun label")
    } else if has(0, b"\x0B\xE5\xA9\x41") && words.fold(0u32, u32::wrapping_add) == 0 {
        Some("disk with an SGI volume header")
    } else if has(0, b"ER") && apple >= 512 && has(apple, b"PM") {
        Some("disk with an Apple partition map")
    } else if [64, 512]
        .iter()
        .any(|at| has(*at, BSD) && has(at + 132, BSD))
    {
        Some("disk with a BSD label")
    } else {
        None
    }
}

/// The first file system of the Macintosh. Its mark has two bytes only, so
/// the size of its blocks has to fit as well.
fn is_hfs(head: &[u8]) -> bool {
    let block = head.get(1024 + 20..).and_then(be_u32);
    head.get(1024..1026) == Some(b"BD")
        && block.is_some_and(|size| size >= 512 && size % 512 == 0 && size < 1 << 28)
}

/// The file system of BSD, Solaris and other systems of Unix, in both byte
/// orders. The superblock is at 8 KiB, at 64 KiB in the newer form.
fn is_ufs(head: &[u8]) -> bool {
    const MAGIC: [u32; 6] = [
        0x0001_1954,
        0x1954_0119,
        0x0019_5612,
        0x0009_5014,
        0x0061_2195,
        0x0523_1994,
    ];
    [8192usize, 65_536, 0].iter().any(|at| {
        let mark = head.get(at + 1372..).unwrap_or_default();
        [le_u32(mark), be_u32(mark)]
            .into_iter()
            .flatten()
            .any(|value| MAGIC.contains(&value))
    })
}

/// The file systems of System V, of SCO and of Xenix. The superblock ends with
/// a number of four bytes and the size of a block, in both byte orders, and
/// System V can have it behind 9, 15 or 18 kilobytes. Source: `fs/sysv/super.c`
/// and `include/linux/sysv_fs.h` of Linux 6.6.
fn system_v(head: &[u8]) -> Option<&'static str> {
    let fits = |at: usize, magic: u32| {
        let (number, size) = (head.get(at..)?, head.get(at + 4..)?);
        let both = [
            (le_u32(number)?, le_u32(size)?),
            (be_u32(number)?, be_u32(size)?),
        ];
        both.iter()
            .any(|(number, size)| *number == magic && matches!(size, 1..=3 | 0x10..=0x30))
            .then_some(())
    };
    let v = |at: &usize| fits(*at, 0xFD18_7E20).is_some();
    if fits(2040, 0x002B_5544).is_some() {
        Some("Xenix file system")
    } else if [1016, 10_232, 16_376, 19_448].iter().any(v) {
        Some("System V file system")
    } else {
        None
    }
}

/// The file system of Minix, and of the first years of Linux. Its mark has
/// two bytes, so the numbers around it have to fit: the size of a block is
/// 1024 bytes, and the counts of files and blocks are not zero. The third
/// version states the size of a block (`minix_fs.h` of Linux).
fn is_minix(head: &[u8]) -> bool {
    let number = |at: usize| head.get(1024 + at..).and_then(le_u16).unwrap_or(0);
    let third = number(0x18) == 0x4D5A
        && matches!(number(28), 1024 | 2048 | 4096 | 8192)
        && number(4) == 0
        && number(6) > 0
        && number(8) > 0;
    third
        || matches!(number(0x10), 0x137F | 0x138F | 0x2468 | 0x2478)
            && number(0) > 0
            && (1..=64).contains(&number(4))
            && (1..=1024).contains(&number(6))
            && number(10) == 0
}

/// The least size of a volume that has a mark of its own. A smaller file with
/// the same first bytes is a copy of a boot sector or something else.
const LEAST: u64 = 64 * 1024;

/// What a volume of `size` bytes is, from its first bytes. `None` when
/// nothing is recognised.
pub(super) fn volume(head: &[u8], size: u64) -> Option<Volume> {
    // The only one that can be smaller than a sector.
    if squash::is(head) {
        return Some(Volume::Open(System::Squash));
    }
    if let Some(kind) = squash::closed(head) {
        return Some(Volume::Closed(kind));
    }
    if size < 512 {
        return None;
    }
    if size >= LEAST {
        if has(head, &TO_GO) {
            return Some(Volume::Closed(TO_GO.kind));
        }
        if let Some(mark) = CLOSED.iter().find(|mark| has(head, mark)) {
            return Some(Volume::Closed(mark.kind));
        }
    }
    let open = if ntfs::is(head, size) {
        Some(System::Ntfs)
    } else if fat::is(head, size) {
        Some(System::Fat)
    } else if iso::is(head, size) {
        Some(System::Iso)
    } else if lvm::is(head) && size >= LEAST {
        Some(System::Lvm)
    } else if ext::is(head, size) {
        Some(System::Ext)
    } else {
        None
    };
    if let Some(system) = open {
        return Some(Volume::Open(system));
    }
    if size < LEAST {
        None
    } else if iso::has_udf(head) {
        Some(Volume::Closed("UDF disk image"))
    } else if is_swap(head) {
        Some(Volume::Closed("Linux swap area"))
    } else if is_hfs(head) {
        Some(Volume::Closed("HFS file system"))
    } else if is_zfs(head) {
        Some(Volume::Closed("ZFS storage pool"))
    } else if let Some(kind) = other_table(head) {
        Some(Volume::Closed(kind))
    } else if is_ufs(head) {
        Some(Volume::Closed("UFS file system"))
    } else if let Some(kind) = system_v(head) {
        Some(Volume::Closed(kind))
    } else if is_minix(head) && !partitions::has_boot_mark(head) {
        Some(Volume::Closed("Minix file system"))
    } else {
        None
    }
}
