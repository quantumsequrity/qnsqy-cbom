//! Tests with archives behind scripts and programs, built by code.

use super::super::testing::{gzip, tar, zip_stored};
use super::super::{closed as closed_kind, detect, electron, entries};
use super::*;

const SCRIPT_TEXT: &str = "#!/bin/sh\n# unpack\ntail -n +4 \"$0\" | tar xz\nexit 0\n";

fn packed() -> Vec<u8> {
    gzip(None, &tar(&[("etc/site.conf", b"ssl_protocols SSLv3;\n")]))
}

/// A program of ELF with one section, in either size and byte order.
pub(crate) fn elf(wide: bool, little: bool) -> Vec<u8> {
    let put = |to: &mut Vec<u8>, at: usize, length: usize, value: u64| {
        let bytes = value.to_le_bytes();
        for place in 0..length {
            let from = if little { place } else { length - 1 - place };
            to[at + place] = bytes[from];
        }
    };
    let mut file = vec![0x11; if wide { 64 + 16 + 64 } else { 52 + 16 + 40 }];
    let head = if wide { 64 } else { 52 };
    file[..head].fill(0);
    file[head + 16..].fill(0);
    file[..7].copy_from_slice(&[
        0x7F,
        b'E',
        b'L',
        b'F',
        if wide { 2 } else { 1 },
        if little { 1 } else { 2 },
        1,
    ]);
    let table = head + 16;
    let (word, places) = if wide {
        (8, [40, 58, 60, 24, 32])
    } else {
        (4, [32, 46, 48, 16, 20])
    };
    put(&mut file, places[0], word, table as u64);
    put(&mut file, places[1], 2, if wide { 64 } else { 40 });
    put(&mut file, places[2], 2, 1);
    put(&mut file, table + 4, 4, 1);
    put(&mut file, table + places[3], word, head as u64);
    put(&mut file, table + places[4], word, 16);
    file
}

/// A program of Windows with one section.
fn windows() -> Vec<u8> {
    let mut file = vec![0; 0x40 + 24 + 40 + 32];
    file[..2].copy_from_slice(b"MZ");
    file[0x3C] = 0x40;
    file[0x40..0x44].copy_from_slice(b"PE\0\0");
    file[0x46] = 1;
    let section = 0x40 + 24;
    file[section + 16] = 32;
    file[section + 20] = 0x40 + 24 + 40;
    file
}

/// An image of Apptainer with one part.
fn sif(kind: u32, system: &[u8]) -> Vec<u8> {
    let mut file = b"#!/usr/bin/env run-singularity\n\0SIF_MAGIC\0".to_vec();
    file.resize(128, 0);
    file[88] = 1;
    file[96] = 128;
    let mut part = vec![0; 585];
    part[..4].copy_from_slice(&kind.to_le_bytes());
    part[4] = 1;
    part[17..19].copy_from_slice(&4096_u16.to_le_bytes());
    file.extend(part);
    file.resize(4096, 0);
    file.extend(system);
    file
}

fn names(name: &str, file: Vec<u8>) -> (Option<&'static str>, Vec<String>) {
    let limits = Limits::default();
    let mut view = FileView::from_bytes(name, file, &limits);
    let closed = closed_kind(&mut view);
    let mut names = Vec::new();
    if let Some(kind) = detect(&mut view).unwrap() {
        entries(
            &mut view,
            kind,
            &limits,
            &mut Budget::new(&limits),
            &mut BTreeSet::new(),
            &mut |name: &str, _: Vec<u8>| names.push(name.to_string()),
        )
        .unwrap();
    }
    (closed, names)
}

/// Files with something behind them, for the tests with damaged input.
pub(crate) fn examples() -> Vec<(&'static str, Vec<u8>)> {
    let behind = |front: Vec<u8>| [front, packed()].concat();
    vec![
        ("install.run", behind(SCRIPT_TEXT.into())),
        ("setup.bin", behind(elf(true, true))),
        ("setup32.bin", behind(elf(false, false))),
        ("setup.exe", behind(windows())),
        ("app.sif", sif(0x4004, &packed())),
        (
            "app.asar",
            electron::example(&[("main.js", b"const c = 1;\n")]),
        ),
    ]
}

#[test]
fn an_archive_behind_a_script_or_a_program_is_opened() {
    for (name, file) in examples() {
        let (closed, inside) = names(name, file);
        assert_eq!(closed, None, "{name}");
        let first = if name == "app.asar" {
            "lib/main.js"
        } else {
            "content"
        };
        assert_eq!(inside, [first], "{name}");
    }
    // Zeros up to the next page, and a tar file that is not packed.
    let padded = [elf(true, false), vec![0; 300], packed()].concat();
    assert_eq!(names("a", padded), (None, vec!["content".to_string()]));
    let plain = [SCRIPT_TEXT.as_bytes(), &tar(&[("a.conf", b"x\n")])].concat();
    assert_eq!(names("a.run", plain), (None, vec!["a.conf".to_string()]));
    // A ZIP archive says itself where it starts.
    let zip = [elf(true, true), zip_stored(&[("a.conf", b"x\n")])].concat();
    assert_eq!(names("a", zip), (None, vec!["a.conf".to_string()]));
}

#[test]
fn an_archive_of_another_kind_behind_them_is_named() {
    let xz = [0xFD, b'7', b'z', b'X', b'Z', 0, 0, 4, 1, 2, 3, 4];
    let seven = [b'7', b'z', 0xBC, 0xAF, 0x27, 0x1C, 0, 4, 1, 2];
    let bzip = b"BZh91AY&SY\x01\x02\n\x03";
    for (behind, kind) in [(&xz[..], "xz"), (&seven[..], "7z"), (&bzip[..], "bzip2")] {
        for front in [SCRIPT_TEXT.into(), elf(true, true), windows()] {
            let file = [front, behind.to_vec()].concat();
            assert_eq!(names("a.run", file), (Some(kind), Vec::new()));
        }
    }
    assert_eq!(names("app.sif", sif(0x4004, &xz)).0, Some("xz"));
    for (part, system) in [(0x4001, &packed()[..]), (0x4004, b"unknown bytes")] {
        assert_eq!(
            names("app.sif", sif(part, system)).0,
            Some("Apptainer image")
        );
    }
}

#[test]
fn a_script_or_a_program_with_nothing_behind_it_stays_one() {
    let nothing = (None, Vec::new());
    for front in [
        SCRIPT_TEXT.as_bytes().to_vec(),
        // Letters of an old code page in a comment.
        b"#!/bin/sh\n# caf\xE9 \x1F\x8B\necho\n".to_vec(),
        b"#!/bin/sh\necho caf\xE9\n".to_vec(),
        elf(true, true),
        elf(false, true),
        windows(),
        [elf(true, true), vec![0; 9000]].concat(),
        // The signature of a kernel module.
        [elf(true, true), b"~Module signature appended~\n".to_vec()].concat(),
        b"\x7fELF".to_vec(),
        b"MZ".to_vec(),
        b"#!".to_vec(),
    ] {
        assert_eq!(names("a", front), nothing);
    }
    let at = |data: &[u8]| end_of_script(data);
    assert_eq!(at(b"#!a\nb\n\0\0\n"), Some(6));
    assert_eq!(at(b"#!a\0\n"), None);
    assert_eq!(at(b"text\n\0\n"), None);
}

#[test]
fn a_kernel_and_the_modules_of_java_are_named() {
    let mut kernel = vec![0; 1024];
    kernel[..2].copy_from_slice(b"MZ");
    kernel[0x1FE..0x200].copy_from_slice(&[0x55, 0xAA]);
    kernel[0x202..0x206].copy_from_slice(b"HdrS");
    let limits = Limits::default();
    for (file, kind) in [
        (kernel.clone(), Some(KERNEL)),
        (b"MZ\0\0zimg\0\0\0\0".to_vec(), Some(KERNEL)),
        (vec![0xDA, 0xDA, 0xFE, 0xCA, 0, 0, 1, 0], Some(JAVA)),
        (kernel[..0x205].to_vec(), None),
        (b"MZ\0\0zim".to_vec(), None),
    ] {
        // On disk and in an archive that passes by.
        assert_eq!(super::super::closed_start("a", &file), kind);
        let mut view = FileView::from_bytes("a", file, &limits);
        assert_eq!(closed_kind(&mut view), kind);
    }
    // The deep search passes over what is packed in a kernel.
    assert!(super::super::is_searched_deep(JAVA));
    assert!(!super::super::is_searched_deep(KERNEL));
}

#[test]
fn files_that_hold_others_as_text_are_named() {
    let mail = |header: &str| {
        format!(
            "From: a@example.org\nMIME-Version: 1.0\nContent-Type: multipart/mixed; \
             boundary=b\n\n--b\n{header}\n\nAAAA\n--b--\n"
        )
        .into_bytes()
    };
    let named = |name: &str, file: Vec<u8>| names(name, file).0;
    let attached = Some("mail with attachments");
    for header in [
        "Content-Disposition: attachment; filename=\"nginx.conf\"",
        "Content-Type: application/zip; name=a.zip",
        "Content-Disposition: attachment;\n\tfilename=\"a.zip\"",
    ] {
        assert_eq!(named("a.eml", mail(header)), attached, "{header}");
    }
    for header in [
        "Content-Type: text/plain",
        "Content-Disposition: attachment; filename=\"smime.p7s\"",
        "Content-Type: application/pgp-signature; name=\"signature.asc\"",
    ] {
        assert_eq!(named("a.eml", mail(header)), None, "{header}");
    }
    assert_eq!(named("a.txt", mail("Content-Type: a/b; name=a.zip")), None);
    let uu = "Hello\n\nbegin 644 nginx.conf\n#86)C\n`\nend\n";
    assert_eq!(named("a.txt", uu.into()), Some("uuencoded file"));
    for text in [
        "begin 644\n",
        "begin 2024 now\nand so on\n",
        "begin 644 a\n\nend\n",
    ] {
        assert_eq!(named("a.txt", text.into()), None, "{text}");
    }
    // Compiled Python holds one source and is no archive (PEP 3147).
    assert_eq!(named("a.pyc", b"\x2B\x0E\r\n\0\0\0\0".to_vec()), None);
}

#[test]
fn an_archive_of_electron_with_wrong_places_is_read_in_part() {
    let limits = Limits::default();
    let read = |file: Vec<u8>, limits: &Limits| {
        let mut view = FileView::from_bytes("app.asar", file, limits);
        let mut hits = BTreeSet::new();
        let mut names = Vec::new();
        let whole = electron::read(
            &mut view,
            limits,
            &mut Budget::new(limits),
            &mut hits,
            &mut |name: &str, content: Vec<u8>| names.push((name.to_string(), content.len())),
        )
        .unwrap();
        (whole, names, hits.len())
    };
    let good = electron::example(&[("a.js", b"const a = 1;"), ("b.js", b"x")]);
    assert_eq!(
        read(good.clone(), &limits),
        (
            true,
            vec![("lib/a.js".into(), 12), ("lib/b.js".into(), 1)],
            0
        )
    );
    let cut = good[..good.len() - 1].to_vec();
    assert!(!read(cut, &limits).0);
    let small = Limits {
        archive_max_entry_bytes: 4,
        archive_max_large_bytes: 4,
        ..Limits::default()
    };
    assert_eq!(
        read(good.clone(), &small),
        (false, vec![("lib/b.js".into(), 1)], 1)
    );
    // A list that is none, and one that is much longer than the file.
    let mut broken = good.clone();
    broken[16] = b'[';
    assert_eq!(read(broken, &limits).1, Vec::new());
    let mut long = good;
    long[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
    // The sizes do not fit into each other: no limit was reached.
    assert_eq!(read(long, &limits), (false, Vec::new(), 0));
}
