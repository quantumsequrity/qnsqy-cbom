//! Archives that stand behind something else: an installer that is a script
//! with a packed folder behind its last line, a program that unpacks itself,
//! an AppImage, a container image of Apptainer.
//!
//! The system starts such a file from the front, and the readers of scripts
//! and programs look there too. Here the place is found where the part in
//! front ends. What stands there is opened like a file of its own, or named
//! when this tool does not open its kind.
//!
//! Where the part in front ends: a program of ELF with its last table or
//! segment (System V ABI, "ELF Header", "Section Header Table", "Program
//! Header"), one of Windows with its last section ("PE Format" of Microsoft,
//! "Section Table"), an Apptainer image where its list of parts says it
//! (`sif.go` and `descriptor.go` of the SIF library), and a script with the
//! line before the first one that is no text.

use std::io;
use std::rc::Rc;

use super::{closed, disk, kind, not_opened, Budget, Kind, Visitor};
use crate::error::Result;
use crate::fsio::{FileView, ReadAt};
use crate::limits::Limits;
use crate::parse::{be_u32, le_u16, le_u32, le_u64};
use std::collections::BTreeSet;

/// How much of a script is looked through for its end. The scripts that
/// makers of installers put in front have some ten kilobytes.
const SCRIPT: usize = 1 << 20;
/// The most bytes of a table in a program that are read.
const TABLE: usize = 1 << 20;
/// Zero bytes between a program and what stands behind it: up to a page.
const PADDING: usize = 4096;
/// How much is needed to tell the kind of what stands behind.
const ENOUGH: usize = 4096;

/// The rest of a file from a place on.
#[derive(Debug)]
struct Rest {
    of: Rc<dyn ReadAt>,
    at: u64,
}

impl ReadAt for Rest {
    fn size(&self) -> u64 {
        self.of.size().saturating_sub(self.at)
    }

    fn read_at(&self, offset: u64, out: &mut [u8]) -> io::Result<usize> {
        match self.at.checked_add(offset) {
            Some(at) if at < self.of.size() => self.of.read_at(at, out),
            _ => Ok(0),
        }
    }
}

/// Whether a character has no place in a text.
fn is_control(b: u8) -> bool {
    (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r' | 0x0C | 0x1B)) || b == 0x7F
}

/// The kind that the first bytes of an archive tell, opened or not.
fn is_archive(head: &[u8]) -> bool {
    kind(head).is_some() || not_opened(head).is_some()
}

/// Where the text of a script ends and something else begins, always at the
/// start of a line. `None` for a script that is text up to its end.
pub(super) fn end_of_script(data: &[u8]) -> Option<usize> {
    if !data.starts_with(b"#!") {
        return None;
    }
    let mut at = 0_usize;
    // Each byte is passed once.
    for line in data.split_inclusive(|b| *b == b'\n') {
        let control = line.iter().any(|b| is_control(*b));
        if control || !line.is_ascii() {
            // A letter of an old code page alone is still text.
            if control || data.get(at..).is_some_and(is_archive) {
                return Some(at).filter(|at| *at > 0);
            }
        }
        at += line.len();
    }
    None
}

/// A number of a program: two, four or eight bytes, in the order it states.
fn number(data: &[u8], at: usize, length: usize, little: bool) -> Option<u64> {
    let bytes = data.get(at..at.checked_add(length)?)?;
    match (length, little) {
        (2, true) => le_u16(bytes).map(u64::from),
        (4, true) => le_u32(bytes).map(u64::from),
        (8, true) => le_u64(bytes),
        (2, false) => Some(bytes.iter().fold(0, |n, b| n << 8 | u64::from(*b))),
        (4, false) => be_u32(bytes).map(u64::from),
        _ => Some(bytes.iter().fold(0, |n, b| n << 8 | u64::from(*b))),
    }
}

/// Where a program of ELF ends: behind its tables, its segments and its
/// sections, whichever comes last.
fn end_of_elf(view: &mut FileView) -> Option<u64> {
    let head = view.head().get(..64)?.to_vec();
    let little = match head.get(5)? {
        1 => true,
        2 => false,
        _ => return None,
    };
    let wide = match head.get(4)? {
        1 => false,
        2 => true,
        _ => return None,
    };
    let word = if wide { 8 } else { 4 };
    let of = |at: usize, length: usize| number(&head, at, length, little);
    // Where the tables stand, the size of an entry and how many there are;
    // then the fields of an entry: where its part stands and how long it is.
    let (segments, sections) = if wide {
        (
            (of(32, 8)?, of(54, 2)?, of(56, 2)?, 8, 32),
            (of(40, 8)?, of(58, 2)?, of(60, 2)?, 24, 32),
        )
    } else {
        (
            (of(28, 4)?, of(42, 2)?, of(44, 2)?, 4, 16),
            (of(32, 4)?, of(46, 2)?, of(48, 2)?, 16, 20),
        )
    };
    let mut end = 64_u64;
    for (is_sections, (at, size, count, place, length)) in [(false, segments), (true, sections)] {
        if at == 0 || count == 0 || size == 0 {
            continue;
        }
        let bytes = size.checked_mul(count)?;
        end = end.max(at.checked_add(bytes)?);
        let table = view
            .read_at(at, usize::try_from(bytes).ok()?.min(TABLE))
            .ok()?;
        for entry in table.chunks_exact(usize::try_from(size).ok()?) {
            // A section of the type 8 (NOBITS) has no bytes in the file.
            if is_sections && number(entry, 4, 4, little) == Some(8) {
                continue;
            }
            let (Some(at), Some(length)) = (
                number(entry, place, word, little),
                number(entry, length, word, little),
            ) else {
                continue;
            };
            end = end.max(at.saturating_add(length));
        }
    }
    Some(end)
}

/// Where the last section of a program of Windows ends.
fn end_of_windows_program(view: &mut FileView) -> Option<u64> {
    let start = u64::from(view.head().get(0x3C..).and_then(le_u32)?);
    let header = view.read_at(start, 24).ok()?;
    if !header.starts_with(b"PE\0\0") {
        return None;
    }
    let count = usize::from(header.get(6..).and_then(le_u16)?);
    let optional = u64::from(header.get(20..).and_then(le_u16)?);
    let table = view.read_at(start + 24 + optional, count * 40).ok()?;
    table
        .as_chunks::<40>()
        .0
        .iter()
        .filter_map(|section| {
            let size = section.get(16..).and_then(le_u32)?;
            let at = section.get(20..).and_then(le_u32)?;
            (size > 0).then_some(u64::from(at) + u64::from(size))
        })
        .max()
}

/// The mark of an image of Apptainer, behind the line that starts it.
fn is_sif(head: &[u8]) -> bool {
    head.get(32..)
        .is_some_and(|rest| rest.starts_with(b"SIF_MAGIC\0"))
}

/// Where the file system of an image of Apptainer stands: the first part
/// with the type "partition" (0x4004) in the list of its parts.
fn system_in_sif(view: &mut FileView) -> Option<u64> {
    let count = view.head().get(88..).and_then(le_u64)?.min(1024);
    let at = view.head().get(96..).and_then(le_u64)?;
    let list = view.read_at(at, usize::try_from(count).ok()? * 585).ok()?;
    let mut parts = list.as_chunks::<585>().0.iter();
    let part = parts.find(|part| le_u32(*part) == Some(0x4004) && part.get(4) == Some(&1))?;
    part.get(17..).and_then(le_u64)
}

/// What stands behind the part in front, as a file of its own.
fn rest(view: &mut FileView) -> Result<Option<FileView>> {
    let head = view.head();
    let place = if is_sif(head) {
        system_in_sif(view)
    } else if head.starts_with(b"#!") {
        let start = view.read_at(0, SCRIPT)?;
        end_of_script(&start).map(|at| at as u64)
    } else if head.starts_with(b"\x7fELF") {
        end_of_elf(view)
    } else if head.starts_with(b"MZ") {
        end_of_windows_program(view)
    } else {
        None
    };
    let Some(place) = place.filter(|at| *at > 0 && *at < view.size()) else {
        return Ok(None);
    };
    let start = view.read_at(place, PADDING)?;
    let Some(zeros) = start.iter().position(|b| *b != 0) else {
        return Ok(None);
    };
    let of = view.shared()?;
    let content = Rc::new(Rest {
        of,
        at: place + zeros as u64,
    });
    FileView::over(view.rel(), content, &Limits::default()).map(Some)
}

/// The kind of what stands behind, when it is opened.
fn opened(rest: &FileView) -> Option<Kind> {
    kind(rest.head()).or_else(|| disk::is(rest).then_some(Kind::Disk))
}

/// Whether an archive that is opened stands behind a script or a program.
pub(super) fn is(view: &mut FileView) -> Result<bool> {
    Ok(rest(view)?.is_some_and(|rest| opened(&rest).is_some()))
}

/// The kind of an archive behind a script or a program that is not opened,
/// and of some files that hold others and have no mark of an archive.
pub(super) fn named(view: &mut FileView) -> Option<&'static str> {
    if let Some(kind) = of_a_system(view.head()).or_else(|| in_text(view)) {
        return Some(kind);
    }
    let sif = is_sif(view.head());
    let Ok(Some(rest)) = rest(view) else {
        return sif.then_some("Apptainer image");
    };
    if opened(&rest).is_some() {
        return None;
    }
    let head = rest.head();
    not_opened(head)
        .or_else(|| disk::named(head, rest.size()))
        .or_else(|| closed::by_start("", head.get(..ENOUGH).unwrap_or(head)))
        .or(sif.then_some("Apptainer image"))
}

/// Hand every file of the archive behind a script or a program to the
/// visitor. Returns whether all of it was read.
pub(super) fn read(
    view: &mut FileView,
    limits: &Limits,
    budget: &mut Budget,
    hits: &mut BTreeSet<String>,
    visit: &mut dyn Visitor,
) -> Result<bool> {
    let Some(mut rest) = rest(view)? else {
        return Ok(false);
    };
    match opened(&rest) {
        // No reader sees the rest as a library.
        Some(Kind::Ar) => super::ar::read(&mut rest, true, limits, budget, hits, visit),
        Some(kind) => super::entries(&mut rest, kind, limits, budget, hits, visit),
        None => Ok(false),
    }
}

/// The parts of a mail that readers of their own look at: signed and
/// encrypted content of S/MIME and OpenPGP.
const READ_ELSEWHERE: [&str; 7] = ["p7s", "p7m", "p7c", "p7z", "asc", "sig", "pgp"];

/// The kernel of Linux is a small program with the packed kernel in it: the
/// mark `HdrS` of the boot protocol (`Documentation/arch/x86/boot.rst`, "The
/// Real-Mode Kernel Header"), and `zimg` on other processors
/// (`zboot-header.S`).
const KERNEL: &str = "packed Linux kernel (--deep searches only what is not packed)";
/// All modules of a Java runtime in one file (`imageFile.hpp` of OpenJDK).
pub(super) const JAVA: &str = "Java run-time image (only --deep searches it)";

/// Two files of a system that hold much and are no archive, from their first
/// bytes.
pub(super) fn of_a_system(head: &[u8]) -> Option<&'static str> {
    let has = |at: usize, mark: &[u8]| head.get(at..).is_some_and(|rest| rest.starts_with(mark));
    if (has(0x1FE, &[0x55, 0xAA]) && has(0x202, b"HdrS")) || (has(0, b"MZ") && has(4, b"zimg")) {
        Some(KERNEL)
    } else if has(0, &[0xDA, 0xDA, 0xFE, 0xCA]) || has(0, &[0xCA, 0xFE, 0xDA, 0xDA]) {
        Some(JAVA)
    } else {
        None
    }
}

/// Files that hold others as text.
fn in_text(view: &mut FileView) -> Option<&'static str> {
    let head = view.head();
    if is_uuencoded(head) {
        return Some("uuencoded file");
    }
    let is_mail = matches!(view.ext(), "eml" | "mbox")
        || [
            "From ",
            "Return-Path:",
            "Received:",
            "Delivered-To:",
            "MIME-Version:",
        ]
        .iter()
        .any(|first| head.starts_with(first.as_bytes()));
    if !is_mail {
        return None;
    }
    let data = view.full(Limits::default().max_file_bytes).ok()??;
    let has_name = |line: &[u8]| {
        let line = String::from_utf8_lossy(line.get(..line.len().min(500)).unwrap_or(line));
        let lower = line.to_ascii_lowercase();
        let name = lower.split_once("name=").map(|(_, name)| {
            let name = name.trim_start_matches('"');
            name.split(['"', ';', '\r'])
                .next()
                .unwrap_or(name)
                .trim()
                .to_string()
        });
        name.is_some_and(|name| {
            let ending = name.rsplit_once('.').map_or("", |(_, ending)| ending);
            !name.is_empty() && !READ_ELSEWHERE.contains(&ending)
        })
    };
    // `Content-Disposition: attachment; filename=` and the older `name=` of
    // `Content-Type:` (RFC 2183, RFC 2045), also on a line that goes on.
    let mut in_header = false;
    for line in data.split(|b| *b == b'\n') {
        let goes_on = in_header && line.first().is_some_and(|b| b" \t".contains(b));
        in_header = goes_on
            || line
                .get(..8)
                .is_some_and(|start| start.eq_ignore_ascii_case(b"content-"));
        if in_header && has_name(line) {
            return Some("mail with attachments");
        }
    }
    None
}

/// Whether a text has a file in it that `uuencode` wrote: a line `begin`
/// with the rights and the name, and a line of data whose first character
/// says its length (POSIX, `uuencode`, "STDOUT").
fn is_uuencoded(head: &[u8]) -> bool {
    let mut lines = head.split(|b| *b == b'\n');
    while let Some(line) = lines.next() {
        let Some(rest) = line.strip_prefix(b"begin ") else {
            continue;
        };
        let mut words = rest.splitn(2, |b| *b == b' ');
        let rights = words.next().unwrap_or(&[]);
        if !(3..=4).contains(&rights.len())
            || !rights.iter().all(|b| (b'0'..=b'7').contains(b))
            || words.next().is_none_or(<[u8]>::is_empty)
        {
            continue;
        }
        // The next line is looked at once: it is no `begin` itself.
        let data = lines.next().unwrap_or(&[]);
        let data = data.strip_suffix(b"\r").unwrap_or(data);
        let Some((first, data)) = data.split_first() else {
            continue;
        };
        let bytes = usize::from(first.wrapping_sub(b' ') & 0x3F);
        let fits = (33..=77).contains(first) && data.len() >= bytes.div_ceil(3) * 4;
        if fits && data.iter().all(|b| (b' '..=b'`').contains(b)) {
            return true;
        }
    }
    false
}

#[cfg(test)]
#[path = "behind_tests.rs"]
pub(crate) mod tests;
