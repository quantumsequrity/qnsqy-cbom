//! Disk images and packed files that this tool recognises and does not open.
//!
//! What is inside them is not examined. The scan counts them by kind and
//! says how many there were: silence would look like "nothing found".

use crate::fsio::FileView;
use crate::parse::{le_u16, le_u32, le_u64};

/// Bytes that a format has at a fixed place.
struct Mark {
    at: usize,
    bytes: &'static [u8],
    kind: &'static str,
}

const fn m(at: usize, bytes: &'static [u8], kind: &'static str) -> Mark {
    Mark { at, bytes, kind }
}

/// The volume descriptors of ISO 9660 and UDF start at sector 16 of 2048
/// bytes; one byte for the type stands before the name.
const VOLUME: usize = 16 * 2048 + 1;

/// How many of the first bytes of a file the marks need.
pub(super) const START: usize = VOLUME + 5;

/// The end of a disk image that has its mark there.
const FOOTER: usize = 512;

/// The marks. The sources: ECMA-119 (6.2.1, 8.1.2) and ECMA-167 (2/9.2),
/// with the names in `iso_fs.h` and `ecma_167.h` of Linux; `docs/interop/qcow2.txt`
/// of QEMU; `magic.h` of Linux for cramfs, in both byte orders;
/// the Virtual Disk Format of VMware for its sparse files;
/// \[MS-VHDX\] 2.2.1; the VHD Image Format Specification of Microsoft, whose
/// footer stands also in front when the disk grows with its content;
/// `wimlib/header.h`; `chm_lib.c`; `xar.h`; the frame formats of LZ4, with
/// the older one, and of snappy; the manual of lzip; `decompress_unlzo.c` of
/// Linux; the description of ZOO; the header of ACE.
static MARKS: [Mark; 20] = [
    m(VOLUME, b"CD001", "ISO 9660 disk image"),
    m(VOLUME, b"BEA01", "UDF disk image"),
    m(0, b"QFI\xFB", "QCOW2 disk image"),
    m(0, &[0x45, 0x3D, 0xCD, 0x28], "cramfs image"),
    m(0, &[0x28, 0xCD, 0x3D, 0x45], "cramfs image"),
    m(0, b"KDMV", "VMDK disk image"),
    m(0, b"COWD", "VMDK disk image"),
    m(0, b"vhdxfile", "VHDX disk image"),
    m(0, b"conectix", "VHD disk image"),
    m(0, b"MSWIM\0\0\0", "WIM image"),
    m(0, b"ITSF", "CHM"),
    m(0, b"xar!", "xar"),
    m(0, &[0x04, 0x22, 0x4D, 0x18], "LZ4"),
    m(0, &[0x02, 0x21, 0x4C, 0x18], "LZ4"),
    m(0, b"LZIP\x00", "lzip"),
    m(0, b"LZIP\x01", "lzip"),
    m(0, b"\x89LZO\0\r\n\x1A\n", "LZO"),
    m(0, b"\xFF\x06\0\0sNaPpY", "snappy"),
    m(20, &[0xDC, 0xA7, 0xC4, 0xFD], "ZOO"),
    m(7, b"**ACE**", "ACE"),
];

/// The kind of a disk image or packed file, from its name and its first
/// bytes ([`START`] of them, or the whole file when it is shorter).
///
/// Some formats have no mark. An installer of Windows is a compound file
/// like many others (\[MS-CFB\] 2.2), and a brotli stream has nothing that
/// tells it from other bytes (RFC 7932): here the name decides.
pub(super) fn by_start(name: &str, head: &[u8]) -> Option<&'static str> {
    let has = |m: &&Mark| {
        head.get(m.at..)
            .is_some_and(|rest| rest.starts_with(m.bytes))
    };
    if let Some(mark) = MARKS.iter().find(has) {
        return Some(mark.kind);
    }
    if is_arj(head) {
        return Some("ARJ");
    }
    let ends = |endings: &[&str]| {
        name.rsplit_once('.')
            .is_some_and(|(_, ending)| endings.iter().any(|e| ending.eq_ignore_ascii_case(e)))
    };
    if ends(&["msi", "msp", "msm", "mst"])
        && head.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1])
    {
        Some("MSI")
    } else if ends(&["lzma", "tlz"]) && is_lzma(head) {
        Some("LZMA")
    } else if ends(&["br"]) && !head.is_empty() && !is_text(head) {
        Some("brotli")
    } else if ends(&["vmdk"]) && !head.is_empty() && !is_text(head) {
        // The part with the content of a disk in two files has no mark.
        Some("VMDK disk image")
    } else if ends(&["vmdk"])
        && head
            .trim_ascii_start()
            .starts_with(b"# Disk DescriptorFile")
    {
        // The part that names the others.
        Some("VMDK disk image in several files")
    } else {
        None
    }
}

/// Whether a file starts like one with the registry of Windows, whose first
/// block of keys stands at 4096. Such a file is read, but not where it only
/// passes by: its keys lead to each other in any direction. Source: the
/// description of the format by the libyal project.
pub(super) fn is_hive(head: &[u8]) -> bool {
    let keys = head.get(4096..);
    head.starts_with(b"regf") && keys.is_some_and(|keys| keys.starts_with(b"hbin"))
}

/// The kind of a disk image that has its mark in its last 512 bytes: the
/// footer of a VHD of fixed size, and the trailer of a disk image of macOS
/// (UDIF). The end of a large file is read only when its name says that it
/// can be one: a scan does not read the end of every file.
pub(super) fn by_end(view: &mut FileView) -> Option<&'static str> {
    let whole = u64::try_from(view.head().len()).is_ok_and(|held| held == view.size());
    if !whole
        && !["dmg", "smi", "cdr", "vhd", "vpc", "img"]
            .iter()
            .any(|ending| view.ext().eq_ignore_ascii_case(ending))
    {
        return None;
    }
    let tail = view.tail(FOOTER).ok()?;
    if tail.len() < FOOTER {
        None
    } else if tail.starts_with(b"conectix") {
        Some("VHD disk image")
    } else if tail.starts_with(b"koly") {
        Some("DMG disk image")
    } else {
        None
    }
}

/// Whether a file starts with the main header of an ARJ archive: the mark
/// has two bytes only, so the sizes and the type of the header have to fit
/// (`technote.txt` and `defines.h` of ARJ: the first part has at least 30
/// bytes, all of it at most 2600, and the type 2 is the comment header).
fn is_arj(head: &[u8]) -> bool {
    let (Some(size), Some(&first), Some(&kind)) =
        (head.get(2..).and_then(le_u16), head.get(4), head.get(10))
    else {
        return false;
    };
    head.starts_with(&[0x60, 0xEA])
        && (30..=2600).contains(&size)
        && first >= 30
        && u16::from(first) <= size
        && kind == 2
}

/// Whether a file starts with a header of LZMA alone: properties that exist,
/// a dictionary of 2^n or 2^n + 2^(n-1) bytes, and an unpacked size that is
/// not known or below 256 GiB (`lzma-file-format.txt` of XZ Utils, 1.1).
fn is_lzma(head: &[u8]) -> bool {
    let (Some(&properties), Some(dictionary), Some(size)) = (
        head.first(),
        head.get(1..).and_then(le_u32),
        head.get(5..).and_then(le_u64),
    ) else {
        return false;
    };
    let fits = dictionary == u32::MAX
        || dictionary.is_power_of_two()
        || dictionary % 3 == 0 && (dictionary / 3).is_power_of_two();
    properties < 225 && fits && (size == u64::MAX || size < 256 << 30)
}

/// Whether the first bytes are those of a text.
pub(super) fn is_text(head: &[u8]) -> bool {
    let start = head.get(..512).unwrap_or(head);
    let valid = match std::str::from_utf8(start) {
        Ok(_) => true,
        // A character may be cut at the end of what is looked at.
        Err(e) => e.error_len().is_none(),
    };
    valid
        && !start
            .iter()
            .any(|b| *b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r' | 0x0C))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::Limits;

    fn at(place: usize, mark: &[u8], size: usize) -> Vec<u8> {
        let mut file = vec![0x11; size.max(place + mark.len())];
        file[place..place + mark.len()].copy_from_slice(mark);
        file
    }

    fn of(name: &str, file: &[u8]) -> Option<&'static str> {
        let mut view = FileView::from_bytes(name, file.to_vec(), &Limits::default());
        // A disk image of a kind that is opened is named by its reader when
        // there is nothing in it that can be read.
        crate::archive::closed(&mut view)
            .or_else(|| crate::archive::disk::named(view.head(), view.size()))
    }

    #[test]
    fn each_kind_is_named_by_its_own_mark() {
        for mark in &MARKS {
            assert!(mark.at + mark.bytes.len() <= START);
            let file = at(mark.at, mark.bytes, 40_000);
            assert_eq!(of("no-ending", &file), Some(mark.kind));
            // One byte less is not enough, nor is another place.
            let cut = &file[..mark.at + mark.bytes.len() - 1];
            assert_eq!(of("no-ending", cut), None, "{}", mark.kind);
            let moved = at(mark.at + 1, mark.bytes, 40_000);
            assert_eq!(of("no-ending", &moved), None, "{}", mark.kind);
        }
        assert_eq!(
            of("disk.vhd", &at(40_000 - 512, b"conectix", 40_000)),
            Some("VHD disk image")
        );
        assert_eq!(
            of("disk.dmg", &at(40_000 - 512, b"koly", 40_000)),
            Some("DMG disk image")
        );
        // A large one: its end is read when the name says so.
        let large = at(300_000 - 512, b"koly", 300_000);
        assert_eq!(of("disk.dmg", &large), Some("DMG disk image"));
        assert_eq!(of("disk.bin", &large), None);
    }

    #[test]
    fn kinds_without_a_mark_need_their_name_and_a_header_that_fits() {
        let compound = at(0, &[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1], 600);
        assert_eq!(of("setup.MSI", &compound), Some("MSI"));
        assert_eq!(of("letter.doc", &compound), None);
        let mut lzma = vec![0x5D, 0, 0, 0x80, 0];
        lzma.extend([0xFF; 8]);
        lzma.extend([0, 1, 2, 3]);
        assert_eq!(of("a.lzma", &lzma), Some("LZMA"));
        assert_eq!(of("a.bin", &lzma), None);
        for (dictionary, fits) in [
            (1_u32 << 23, true),
            (3 << 22, true),
            (5 << 20, false),
            (0, false),
            (u32::MAX, true),
        ] {
            lzma[1..5].copy_from_slice(&dictionary.to_le_bytes());
            assert_eq!(of("a.lzma", &lzma).is_some(), fits, "{dictionary}");
        }
        assert_eq!(of("a.lzma", b"A text on LZMA."), None);
        assert_eq!(
            of("page.html.br", &[0x1B, 0x2F, 0, 0xF8, 0x8D]),
            Some("brotli")
        );
        assert_eq!(
            of("man.br", "Pajenn e brezhoneg, gwelet: \u{f1}\n".as_bytes()),
            None
        );
        assert_eq!(
            of("disk.vmdk", b"# Disk DescriptorFile\nversion=1\n"),
            Some("VMDK disk image in several files")
        );
        assert_eq!(of("notes.vmdk", b"a text\n"), None);
        assert_eq!(
            of("disk-flat.vmdk", &[0xEB, 0x63, 0x90, 0]),
            Some("VMDK disk image")
        );
        let mut arj = vec![0x60, 0xEA, 43, 0, 34, 11, 1, 0, 0, 0, 2];
        arj.resize(60, 0);
        assert_eq!(of("a.arj", &arj), Some("ARJ"));
        arj[10] = 0;
        assert_eq!(of("a.arj", &arj), None);
        assert_eq!(of("a.bin", &[0x60, 0xEA]), None);
        assert_eq!(of("empty.br", b""), None);
    }
}
