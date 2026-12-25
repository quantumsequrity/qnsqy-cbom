//! Archives of `ar`: files one behind the other, each with a header of text.
//! Static libraries have this form, and so have the packages of Debian, which
//! have a reader of their own.
//!
//! The object files of a static library are passed over here: the reader of
//! programs takes them together, as one library. Every other file is read by
//! itself.
//!
//! Sources: `ar.h`; ar(5) of FreeBSD, for the two ways to write a long name
//! and for the tables that stand among the files; "PE Format" of Microsoft,
//! "Archive (Library) File Format".

use super::disk::Part;
use super::{label, take, Budget, Take, Visitor};
use crate::error::Result;
use crate::fsio::FileView;
use crate::limits::Limits;
use crate::readers::program;
use std::collections::BTreeSet;
use std::rc::Rc;

/// How such an archive begins.
const START: &[u8] = b"!<arch>\n";
/// The length of a header: a name, four numbers, the size and an end mark.
const HEADER: usize = 60;
/// The longest name that is read.
const NAME: u64 = 4096;
/// How much of a file is needed to tell an object file.
const ENOUGH: u64 = 64;
/// How many members are looked at for one that is a file of its own.
const LOOKED_AT: usize = 10_000;

/// The name and the size that a header states. `None` when it is none.
fn fields(header: &[u8]) -> Option<(&[u8], u64)> {
    let header = header.get(..HEADER).filter(|h| h.ends_with(b"`\n"))?;
    let name = header.get(..16)?.trim_ascii_end();
    Some((name, number(header.get(48..58)?)?))
}

/// A number in digits, with blanks behind it.
fn number(digits: &[u8]) -> Option<u64> {
    let digits = std::str::from_utf8(digits.trim_ascii_end()).ok()?;
    let is_one = digits.bytes().all(|b| b.is_ascii_digit());
    is_one.then(|| digits.parse().ok())?
}

/// Whether a file begins like such an archive: with a header behind the mark,
/// with the first part of one where the file is cut off, or with nothing. A
/// text about the format is none, and neither is a package of Debian.
pub(crate) fn is(head: &[u8]) -> bool {
    head.strip_prefix(START).is_some_and(|rest| {
        if rest.len() < HEADER {
            return rest.iter().all(|b| (0x20..0x7F).contains(b));
        }
        fields(rest).is_some_and(|(name, _)| !name.starts_with(b"debian-binary"))
    })
}

/// What a member of the archive is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum What {
    /// A table of the format itself: the symbols, or the long names
    Table,
    /// An object file, which is read with the library that it belongs to
    Object,
    /// Any other file
    File,
}

struct Member {
    what: What,
    name: Vec<u8>,
    /// Where its content stands
    at: u64,
    size: u64,
}

/// Goes from one member to the next.
struct Members<'v> {
    view: &'v mut FileView,
    at: u64,
    /// Where the table of the long names stands, and its size
    names: Option<(u64, u64)>,
    /// Whether everything so far is as the format has it
    whole: bool,
}

impl<'v> Members<'v> {
    fn new(view: &'v mut FileView) -> Self {
        Self {
            view,
            at: START.len() as u64,
            names: None,
            whole: true,
        }
    }

    /// The next member. `None` at the end, and where no header follows.
    fn next(&mut self) -> Result<Option<Member>> {
        let header = self.view.read_at(self.at, HEADER)?;
        // A line feed may stand behind the last member.
        if header.is_empty() || header.as_slice() == b"\n" {
            return Ok(None);
        }
        let Some((name, stated)) = fields(&header) else {
            self.whole = false;
            return Ok(None);
        };
        let start = self.at.saturating_add(HEADER as u64);
        // A header stands at an even place.
        self.at = start.saturating_add(stated).saturating_add(stated & 1);
        let size = stated.min(self.view.size().saturating_sub(start));
        self.whole &= size == stated;
        let mut member = Member {
            what: What::File,
            name: name.to_vec(),
            at: start,
            size,
        };
        if let Some(length) = name.strip_prefix(b"#1/").and_then(number) {
            // BSD writes a long name in front of the content, and macOS fills
            // it up with zeros.
            let length = length.min(size);
            let text = self.view.read_at(start, small(length.min(NAME)))?;
            member.name = first_of(&text, |b| b == 0);
            member.at = start.saturating_add(length);
            member.size = size - length;
        } else if let Some(place) = name.strip_prefix(b"/") {
            // System V, GNU and Microsoft end a name with a slash. Behind one
            // in front stands where a long name is, or the name of a table.
            let Some(place) = number(place) else {
                if place == b"/" {
                    self.names = Some((start, size));
                }
                member.what = What::Table;
                return Ok(Some(member));
            };
            match self.long_name(place)? {
                Some(name) => member.name = name,
                // The name decides who reads a file.
                None => self.whole = false,
            }
        }
        if member.name.starts_with(b"__.SYMDEF") {
            member.what = What::Table;
            return Ok(Some(member));
        }
        if member.name.ends_with(b"/") {
            member.name.pop();
        }
        self.whole &= !member.name.is_empty();
        let start = self
            .view
            .read_at(member.at, small(member.size.min(ENOUGH)))?;
        if program::is_object(&start, member.size) {
            member.what = What::Object;
        }
        Ok(Some(member))
    }

    /// The name at a place in the table of the long names, when there is one.
    fn long_name(&mut self, place: u64) -> Result<Option<Vec<u8>>> {
        let Some((at, size)) = self.names.filter(|(_, size)| place < *size) else {
            return Ok(None);
        };
        let most = small((size - place).min(NAME));
        let text = self.view.read_at(at.saturating_add(place), most)?;
        // GNU ends a name with a slash and a line feed, Microsoft with a zero.
        let name = first_of(&text, |b| matches!(b, b'\n' | 0));
        Ok(Some(name).filter(|name| !name.is_empty()))
    }
}

/// What stands in front of the first byte that ends a name.
fn first_of(text: &[u8], ends: impl Fn(u8) -> bool) -> Vec<u8> {
    let end = text.iter().position(|b| ends(*b)).unwrap_or(text.len());
    text.get(..end).unwrap_or_default().to_vec()
}

/// A number that is known to be small.
fn small(n: u64) -> usize {
    usize::try_from(n).unwrap_or(0)
}

/// Whether a file of its own is in the archive. A static library has none: it
/// is one program, and the reader of programs says when it is cut off. An
/// archive that breaks off before anything is seen of a library counts too,
/// so that it is said.
pub(super) fn has_files(view: &mut FileView) -> Result<bool> {
    let mut members = Members::new(view);
    let mut library = false;
    for _ in 0..LOOKED_AT {
        match members.next()?.map(|member| member.what) {
            Some(What::File) => return Ok(true),
            Some(What::Object) => library = true,
            Some(What::Table) => {}
            None => return Ok(!members.whole && !library),
        }
    }
    Ok(true)
}

/// Hand the files of the archive to the visitor, with the object files when
/// nobody else reads them. Returns whether all of it was read.
pub(super) fn read(
    view: &mut FileView,
    with_objects: bool,
    limits: &Limits,
    budget: &mut Budget,
    hits: &mut BTreeSet<String>,
    visit: &mut dyn Visitor,
) -> Result<bool> {
    let whole = view.shared()?;
    let mut members = Members::new(view);
    while let Some(member) = members.next()? {
        // A file is read where it lies, as in a disk image: only what is read
        // of it counts for the limits.
        if !matches!(take(0, limits, budget, hits), Take::Go(_)) {
            return Ok(false);
        }
        if member.what == What::File || (with_objects && member.what == What::Object) {
            let content = Part {
                of: Rc::clone(&whole),
                at: member.at,
                size: member.size,
            };
            visit.placed(&label(&member.name), Rc::new(content), budget);
        }
    }
    Ok(members.whole)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::super::{detect, Kind};
    use super::*;
    use crate::model::Inventory;
    use crate::scan::{scan, ScanOptions};

    const OLD: &[u8] = b"ssl_protocols TLSv1;\nssl_ciphers RC4-MD5;\n";
    const SSHD: &[u8] =
        b"Ciphers aes256-gcm@openssh.com\nKexAlgorithms diffie-hellman-group1-sha1\n";
    const OBJECT: &[u8] = b"\x7FELF\x02\x01\x01\0\0\0\0\0\0\0\0\0\x01\0";

    fn header(name: &str, size: usize) -> Vec<u8> {
        format!("{name:<16}{:<12}{:<6}{:<6}{:<8}{size:<10}`\n", 0, 0, 0, 644).into_bytes()
    }

    fn put(out: &mut Vec<u8>, name: &str, content: &[u8]) {
        out.extend(header(name, content.len()));
        out.extend(content);
        if content.len() % 2 == 1 {
            out.push(b'\n');
        }
    }

    /// An archive as GNU writes it: names of up to 15 characters in the
    /// header, longer ones in a table.
    pub(crate) fn gnu(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut table = String::new();
        let mut places = Vec::new();
        for (name, _) in files {
            if name.len() < 16 && !name.contains('/') {
                places.push(format!("{name}/"));
            } else {
                places.push(format!("/{}", table.len()));
                table.push_str(name);
                table.push_str("/\n");
            }
        }
        let mut out = START.to_vec();
        put(&mut out, "/", &[0, 0, 0, 0]);
        if !table.is_empty() {
            put(&mut out, "//", table.as_bytes());
        }
        for ((_, content), place) in files.iter().zip(&places) {
            put(&mut out, place, content);
        }
        out
    }

    /// The same as BSD and macOS write it.
    fn bsd(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = START.to_vec();
        for (name, content) in [("__.SYMDEF SORTED", &[0u8; 8][..])].iter().chain(files) {
            if name.len() <= 16 && !name.contains(' ') {
                put(&mut out, name, content);
            } else {
                // The name is filled up to an even length.
                let mut whole = name.as_bytes().to_vec();
                whole.resize(name.len().next_multiple_of(8), 0);
                let place = format!("#1/{}", whole.len());
                whole.extend(*content);
                put(&mut out, &place, &whole);
            }
        }
        out
    }

    /// Archives of this kind, for the tests that damage files.
    pub(crate) fn examples() -> Vec<(&'static str, Vec<u8>)> {
        let files: [(&str, &[u8]); 3] = [
            ("old.conf", OLD),
            ("a-long-name-for-a-file.conf", OLD),
            ("sshd_config", SSHD),
        ];
        vec![("files.ar", gnu(&files)), ("bsd.a", bsd(&files))]
    }

    /// What is handed on, and whether all was read.
    fn listed(archive: &[u8], with_objects: bool) -> (Vec<(String, Vec<u8>)>, bool) {
        let limits = Limits::default();
        let mut view = FileView::from_bytes("a.ar", archive.to_vec(), &limits);
        let mut seen = Vec::new();
        let whole = read(
            &mut view,
            with_objects,
            &limits,
            &mut Budget::new(&limits),
            &mut BTreeSet::new(),
            &mut |name: &str, content: Vec<u8>| seen.push((name.to_string(), content)),
        )
        .unwrap();
        (seen, whole)
    }

    fn found_as(name: &str, archive: &[u8]) -> Option<Kind> {
        let mut view = FileView::from_bytes(name, archive.to_vec(), &Limits::default());
        detect(&mut view).unwrap()
    }

    fn examine(name: &str, archive: &[u8]) -> Inventory {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(name);
        std::fs::write(&path, archive).unwrap();
        scan(&[path], &ScanOptions::at(1_800_000_000)).unwrap()
    }

    /// Every place, with its line, at which something was found.
    fn places(inventory: &Inventory) -> BTreeSet<(String, Option<u32>)> {
        let found = inventory.assets().flat_map(|a| &a.occurrences);
        found.map(|o| (o.location.clone(), o.line)).collect()
    }

    fn rules(inventory: &Inventory) -> BTreeSet<&'static str> {
        inventory.findings.iter().map(|f| f.rule).collect()
    }

    #[test]
    fn every_file_has_its_name_and_its_content() {
        let files: [(&str, &[u8]); 6] = [
            ("old.conf", OLD),
            ("odd", b"abc"),
            ("empty", b""),
            ("a-long-name-for-a-file.conf", b"long"),
            ("etc/ssh/sshd_config", SSHD),
            ("old.conf", b"the same name once more"),
        ];
        let expected: Vec<(String, Vec<u8>)> = files
            .iter()
            .map(|(name, content)| ((*name).to_string(), content.to_vec()))
            .collect();
        for archive in [gnu(&files), bsd(&files)] {
            assert_eq!(listed(&archive, false), (expected.clone(), true));
            assert_eq!(found_as("a.ar", &archive), Some(Kind::Ar));
            // The line feed behind an odd length is left out by some at the
            // end, and one more by others.
            let more = [&archive[..], b"\n"].concat();
            assert!(listed(&more, false).1);
            let odd = [("odd", &b"abc"[..])];
            let mut short = gnu(&odd);
            assert_eq!(short.pop(), Some(b'\n'));
            assert_eq!(listed(&short, false).0[0].1, b"abc");
            assert!(listed(&short, false).1);
        }
        // A name with a blank stands in front of the content.
        let spaced = bsd(&[("a b.conf", OLD)]);
        assert_eq!(listed(&spaced, false).0[0].0, "a b.conf");
        // Microsoft ends the names of the table with a zero.
        let mut zeros = START.to_vec();
        put(&mut zeros, "//", b"first-of-the-names.conf\0second.conf\0");
        put(&mut zeros, "/24", OLD);
        assert_eq!(listed(&zeros, false).0[0].0, "second.conf");
        assert!(listed(&zeros, false).1);
    }

    /// The tables of the format are no files, and the object files of a
    /// library are read with it.
    #[test]
    fn a_static_library_has_no_files_of_its_own() {
        // The short form of a function that a DLL has, and code of LLVM.
        let import = [&[0u8, 0, 0xFF, 0xFF, 0, 0, 0x64, 0x86][..], &[0; 20]].concat();
        let objects: [(&str, &[u8]); 3] = [
            ("a.o", OBJECT),
            ("a-long-name-for-an-object.o", b"BC\xC0\xDE\x35\x14\0\0"),
            ("lib.dll", &import),
        ];
        let mut tables = START.to_vec();
        for name in ["/", "/", "//", "/SYM64/", "/<ECSYMBOLS>/", "__.SYMDEF"] {
            put(&mut tables, name, &[0, 0, 0, 0]);
        }
        for library in [gnu(&objects), bsd(&objects), tables, START.to_vec()] {
            assert_eq!(listed(&library, false), (Vec::new(), true));
            assert_eq!(found_as("a.a", &library), None);
        }
        // Behind a program nobody else reads them.
        assert_eq!(listed(&gnu(&objects), true).0.len(), 3);
        // One more file, and it is handed on alone.
        let mut mixed = objects.to_vec();
        mixed.insert(1, ("old.conf", OLD));
        for library in [gnu(&mixed), bsd(&mixed)] {
            assert_eq!(found_as("a.a", &library), Some(Kind::Ar));
            let (seen, whole) = listed(&library, false);
            assert_eq!(seen, [("old.conf".to_string(), OLD.to_vec())]);
            assert!(whole);
        }
    }

    #[test]
    fn what_is_cut_off_or_wrong_is_said() {
        let files = [
            ("a-long-name-for-a-file.conf", OLD),
            ("b.conf", OLD),
            ("c.conf", b"x"),
        ];
        for archive in [gnu(&files), bsd(&files)] {
            // Where a file ends, nothing tells that there was one more.
            let mut ends = vec![START.len()];
            while let Some((_, size)) = fields(&archive[ends[ends.len() - 1]..]) {
                let size = usize::try_from(size).unwrap();
                let end = ends[ends.len() - 1] + HEADER + size;
                ends.extend([end, end + size % 2]);
            }
            assert_eq!(ends.last(), Some(&archive.len()));
            for length in START.len()..=archive.len() {
                let (seen, whole) = listed(&archive[..length], false);
                assert!(seen.len() <= 3);
                assert_eq!(whole, ends.contains(&length), "cut at {length}");
                if !whole {
                    assert_eq!(found_as("a.ar", &archive[..length]), Some(Kind::Ar));
                }
            }
            // What is there of a file that is cut off is read.
            let cut = archive.len() - 70;
            let (seen, whole) = listed(&archive[..cut], false);
            assert!(!whole);
            assert!(OLD.starts_with(&seen[1].1) && !seen[1].1.is_empty());
        }
        // A size that is none, and one that is far too large.
        for size in ["-1", "4 2", "", "9999999999"] {
            let mut wrong = gnu(&files);
            let at = wrong.windows(6).rposition(|w| w == b"b.conf").unwrap();
            wrong[at + 48..at + 58].copy_from_slice(format!("{size:<10}").as_bytes());
            let (seen, whole) = listed(&wrong, false);
            assert!(!whole, "{size}");
            assert_eq!(seen[0].0, "a-long-name-for-a-file.conf");
        }
        // A long name that is not in the table, and no table at all.
        for table in [&b"short.conf/\n"[..], b""] {
            let mut lost = START.to_vec();
            if !table.is_empty() {
                put(&mut lost, "//", table);
            }
            put(&mut lost, "/99", OLD);
            let (seen, whole) = listed(&lost, false);
            assert_eq!(seen, [("/99".to_string(), OLD.to_vec())]);
            assert!(!whole);
        }
    }

    #[test]
    fn a_text_about_the_format_is_no_archive() {
        for text in [
            &b"!<arch>\nis how an archive of ar begins.\nssl_protocols TLSv1;\n"[..],
            b"!<arch>\nshort\n",
            b"!<thin>\n/               0           0     0     0       4         `\n",
            b" !<arch>\n",
            b"",
        ] {
            assert!(!is(text));
        }
        let long = [START, &[b'a'; 200]].concat();
        assert!(!is(&long));
        // A package of Debian has a reader of its own.
        let mut package = START.to_vec();
        put(&mut package, "debian-binary", b"2.0\n");
        assert!(!is(&package));
    }

    /// Several files in one archive were taken for one text: with one entry
    /// for all of them, at lines that no file has.
    #[test]
    fn each_file_gives_its_own_answer() {
        let alone = examine("old.conf", OLD);
        let archive = gnu(&[("sshd_config", SSHD), ("old.conf", OLD), ("b.conf", OLD)]);
        for name in ["bundle.ar", "libconf.a", "no-ending"] {
            let found = examine(name, &archive);
            assert!(rules(&found).is_superset(&rules(&alone)));
            assert!(rules(&found).contains("weak/protocol-version"));
            let place = |file: &str, line: u32| (format!("{name}!/{file}"), Some(line));
            let places = places(&found);
            for at in [
                place("old.conf", 1),
                place("b.conf", 1),
                place("sshd_config", 2),
            ] {
                assert!(places.contains(&at), "{at:?} in {places:?}");
            }
            assert!(places.iter().all(|(at, _)| at.contains("!/")), "{places:?}");
            assert_eq!(found.scan.files_examined, 4);
            assert!(!found.scan.is_incomplete());
        }
    }

    #[test]
    fn an_archive_in_an_archive_is_opened_and_a_cut_one_is_said() {
        use crate::archive::testing::{gzip, tar};
        let packed = gzip(Some("old.conf"), OLD);
        let found = examine("packed.ar", &gnu(&[("old.conf.gz", &packed)]));
        assert!(rules(&found).contains("weak/protocol-version"));
        assert!(places(&found)
            .iter()
            .all(|(at, _)| at == "packed.ar!/old.conf.gz!/old.conf"));
        let inner = gnu(&[("old.conf", OLD)]);
        let found = examine("outer.tar", &tar(&[("inner.ar", &inner)]));
        assert!(places(&found)
            .iter()
            .all(|(at, _)| at == "outer.tar!/inner.ar!/old.conf"));
        assert!(rules(&found).contains("weak/protocol-version"));
        // Cut off in the second file.
        let two = gnu(&[("old.conf", OLD), ("b.conf", OLD)]);
        let found = examine("cut.ar", &two[..two.len() - 30]);
        assert!(found.scan.is_incomplete());
        assert_eq!(found.scan.partly_read_files, ["cut.ar"]);
        assert!(rules(&found).contains("weak/protocol-version"));
        let cut = examine("cut.ar", &two[..START.len() + 20]);
        assert_eq!(cut.scan.partly_read_files, ["cut.ar"]);
    }

    /// Without archives nothing of it is read, and no text is made of it.
    #[test]
    fn an_archive_that_is_not_opened_is_no_text() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bundle.ar");
        std::fs::write(&path, gnu(&[("old.conf", OLD)])).unwrap();
        let mut options = ScanOptions::at(1_800_000_000);
        options.archives = false;
        let found = scan(&[path], &options).unwrap();
        assert_eq!(found.assets().count(), 0);
    }

    #[test]
    fn the_number_of_files_is_limited() {
        let archive = gnu(&[("a", b"1"), ("b", b"2"), ("c", b"3")]);
        let limits = Limits::default();
        let mut view = FileView::from_bytes("a.ar", archive, &limits);
        let mut budget = Budget::new(&limits);
        // The table of the symbols, and two files.
        budget.entries = 3;
        let mut hits = BTreeSet::new();
        let mut seen = 0;
        let whole = read(
            &mut view,
            false,
            &limits,
            &mut budget,
            &mut hits,
            &mut |_: &str, _: Vec<u8>| seen += 1,
        );
        assert!(!whole.unwrap());
        assert_eq!(seen, 2);
        assert!(hits.contains(crate::limits::hit::ARCHIVE_ENTRIES));
    }
}
