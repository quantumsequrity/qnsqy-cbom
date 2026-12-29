//! Files of every kind, made by code: small programs for processors that no
//! compiler of this project is for, and damaged ones.

use super::*;
use crate::limits::Limits;
use crate::model::{Mode, Primitive, ScanFacts};
use part::Order;

/// Numbers in one byte order.
pub(super) struct Bytes {
    order: Order,
    pub(super) data: Vec<u8>,
}

impl Bytes {
    pub(super) fn new(order: Order) -> Self {
        Self {
            order,
            data: Vec::new(),
        }
    }

    pub(super) fn number(&mut self, value: u64, size: usize) -> &mut Self {
        let bytes = value.to_le_bytes();
        let low = &bytes[..size];
        match self.order {
            Order::Little => self.data.extend(low),
            Order::Big => self.data.extend(low.iter().rev()),
        }
        self
    }

    pub(super) fn n2(&mut self, value: u64) -> &mut Self {
        self.number(value, 2)
    }

    pub(super) fn n4(&mut self, value: u64) -> &mut Self {
        self.number(value, 4)
    }

    pub(super) fn raw(&mut self, bytes: &[u8]) -> &mut Self {
        self.data.extend(bytes);
        self
    }

    pub(super) fn at(&mut self, place: usize) -> &mut Self {
        assert!(self.data.len() <= place, "{} > {place}", self.data.len());
        self.data.resize(place, 0);
        self
    }
}

/// What an ELF file made here holds.
struct Elf<'a> {
    order: Order,
    wide: bool,
    machine: u64,
    /// 1: an object, 2: a program, 3: a library
    kind: u64,
    libraries: &'a [&'a str],
    /// The name that the file gives itself, none when empty
    own_name: &'a str,
    imports: &'a [&'a str],
    own: &'a [&'a str],
    /// Data under these names, which a program takes from a library
    data: &'a [&'a str],
    text: &'a [u8],
    /// Whether it has a table of sections
    sections: bool,
}

impl Default for Elf<'_> {
    fn default() -> Self {
        Self {
            order: Order::Little,
            wide: true,
            machine: 62,
            kind: 2,
            libraries: &[],
            own_name: "",
            imports: &[],
            own: &[],
            data: &[],
            text: b"",
            sections: true,
        }
    }
}

/// A program that names nothing in its tables and holds these bytes.
pub(super) fn holding(text: &[u8]) -> Vec<u8> {
    let program = Elf {
        text,
        ..Elf::default()
    };
    program.bytes()
}

/// A program that takes these functions from OpenSSL.
pub(crate) fn calling(imports: &[&str]) -> Vec<u8> {
    let program = Elf {
        libraries: &["libcrypto.so.3"],
        imports,
        ..Elf::default()
    };
    program.bytes()
}

const TEXTS_AT: usize = 0x400;
const NAMES_AT: usize = 0x800;
const SYMBOLS_AT: usize = 0x1000;
const HASH_AT: usize = 0x1800;
const DYNAMIC_AT: usize = 0x1C00;
const SECTIONS_AT: usize = 0x2000;
const BASE: u64 = 0x10000;

impl Elf<'_> {
    fn bytes(&self) -> Vec<u8> {
        let word = if self.wide { 8 } else { 4 };
        let mut names = vec![0u8];
        let mut name = |text: &str| {
            let at = names.len() as u64;
            names.extend(text.as_bytes());
            names.push(0);
            at
        };
        // The libraries by tag 1, and the own name by tag 14.
        let mut needed: Vec<(u64, u64)> =
            self.libraries.iter().map(|text| (1, name(text))).collect();
        if !self.own_name.is_empty() {
            needed.push((14, name(self.own_name)));
        }
        let mut symbols = vec![(0u64, 0u64, 0u64)];
        for text in self.imports {
            symbols.push((name(text), 0x12, 0));
        }
        for text in self.own {
            symbols.push((name(text), 0x12, 1));
        }
        for text in self.data {
            symbols.push((name(text), 0x11, 1));
        }
        let mut out = Bytes::new(self.order);
        // The header.
        out.raw(b"\x7FELF")
            .raw(&[
                if self.wide { 2 } else { 1 },
                if self.order == Order::Big { 2 } else { 1 },
                1,
            ])
            .at(16)
            .n2(self.kind)
            .n2(self.machine)
            .n4(1)
            .number(BASE, word);
        let header = if self.wide { 64 } else { 52 };
        let object = self.kind == 1;
        out.number(if object { 0 } else { header }, word)
            .number(if self.sections { SECTIONS_AT as u64 } else { 0 }, word)
            .n4(0)
            .n2(header)
            .n2(if self.wide { 56 } else { 32 })
            .n2(if object { 0 } else { 2 })
            .n2(if self.wide { 64 } else { 40 })
            .n2(if self.sections { 5 } else { 0 })
            .n2(0);
        assert_eq!(out.data.len() as u64, header);
        let dynamic_entries = needed.len() as u64 + 5;
        // Two segments: everything, and the table of libraries.
        for (kind, at, size) in [
            (1u64, 0u64, SECTIONS_AT as u64),
            (2, DYNAMIC_AT as u64, dynamic_entries * 2 * word as u64),
        ] {
            out.n4(kind);
            if self.wide {
                out.n4(5);
            }
            out.number(at, word)
                .number(BASE + at, word)
                .number(BASE + at, word)
                .number(size, word)
                .number(size, word);
            if !self.wide {
                out.n4(5);
            }
            out.number(0x1000, word);
        }
        out.at(TEXTS_AT).raw(self.text);
        out.at(NAMES_AT).raw(&names);
        out.at(SYMBOLS_AT);
        for (name, info, section) in &symbols {
            out.n4(*name);
            if self.wide {
                out.raw(&[*info as u8, 0]).n2(*section);
                out.number(0, 8).number(0, 8);
            } else {
                out.n4(0).n4(0).raw(&[*info as u8, 0]).n2(*section);
            }
        }
        // The table of hashes: one bucket, and as many chains as symbols.
        out.at(HASH_AT).n4(1).n4(symbols.len() as u64).n4(1);
        out.at(DYNAMIC_AT);
        for (tag, at) in &needed {
            out.number(*tag, word).number(*at, word);
        }
        for (tag, value) in [
            (4u64, HASH_AT as u64 + BASE),
            (5, NAMES_AT as u64 + BASE),
            (6, SYMBOLS_AT as u64 + BASE),
            (10, names.len() as u64),
            (0, 0),
        ] {
            out.number(tag, word).number(value, word);
        }
        if self.sections {
            out.at(SECTIONS_AT);
            let symbol = if self.wide { 24 } else { 16 };
            let table = if object { 2u64 } else { 11 };
            for (kind, flags, at, size, link) in [
                (0u64, 0u64, 0usize, 0u64, 0u64),
                (1, 2, TEXTS_AT, self.text.len() as u64, 0),
                (3, 2, NAMES_AT, names.len() as u64, 0),
                (table, 2, SYMBOLS_AT, symbols.len() as u64 * symbol, 2),
                (
                    if object { 0 } else { 6 },
                    3,
                    DYNAMIC_AT,
                    dynamic_entries * 2 * word as u64,
                    2,
                ),
            ] {
                out.n4(0)
                    .n4(kind)
                    .number(flags, word)
                    .number(if at == 0 { 0 } else { BASE + at as u64 }, word)
                    .number(at as u64, word)
                    .number(size, word)
                    .n4(link)
                    .n4(0)
                    .number(8, word)
                    .number(0, word);
            }
        }
        out.data
    }
}

pub(super) fn limits(deep: bool) -> Limits {
    Limits {
        deep,
        ..Limits::default()
    }
}

/// 22 December 2026.
const NOW: i64 = 1_797_897_600;

pub(super) fn read_as(name: &str, data: Vec<u8>, limits: &Limits) -> Found {
    let mut view = FileView::from_bytes(name, data, limits);
    let mut found = Found::new();
    let cx = Ctx {
        limits,
        now_unix: NOW,
    };
    read(&mut view, &cx, &mut found).unwrap();
    found
}

fn read_plain(data: Vec<u8>) -> Found {
    read_as("bin/program", data, &limits(false))
}

/// What was found, as `reference: context` without the kind of the file.
pub(super) fn said(found: &Found) -> Vec<String> {
    let mut all: Vec<String> = found
        .assets
        .iter()
        .flat_map(|asset| {
            asset.occurrences.iter().map(|place| {
                let context = place.context.as_deref().unwrap_or("");
                let context = context.split(" (").next().unwrap_or(context);
                format!("{}: {context}", asset.bom_ref)
            })
        })
        .collect();
    all.sort();
    all
}

const OLD_PROGRAM: Elf<'static> = Elf {
    order: Order::Big,
    wide: false,
    machine: 8,
    kind: 2,
    libraries: &["libcrypto.so.0.9.8", "libc.so.6"],
    own_name: "",
    imports: &["MD5_Init", "MD5_Update", "DES_ecb_encrypt", "printf"],
    own: &["RC4_set_key", "main"],
    data: &[],
    text: b"",
    sections: true,
};

#[test]
fn custom_functions_match_the_compiled_symbol_table() {
    let mut limits = limits(false);
    limits.functions=crate::knowledge::custom::Functions::parse(br#"{"functions":[{"name":"team_digest","algorithm":"SHA-256"},{"name":"team_future","algorithm":"FILLER"}]}"#,"example.json").unwrap();
    let file = Elf {
        imports: &["team_digest", "team_future"],
        ..Elf::default()
    }
    .bytes();
    let found = read_as("program", file.clone(), &limits);
    assert!(found
        .assets
        .iter()
        .any(|a| a.name == "SHA-256" && a.occurrences[0].symbol.as_deref() == Some("team_digest")));
    assert!(found
        .assets
        .iter()
        .any(|a| a.name.contains("not identified")));
    assert!(!format!("{found:?}").contains("FILLER"));
    assert!(read_plain(file).assets.is_empty());
}

#[test]
fn a_program_for_an_old_processor_says_what_it_can_call() {
    // MIPS, SPARC, PowerPC, SPARC V9, PowerPC 64, S/390: the high byte first,
    // in 32 and 64 bits, with and without a table of sections.
    for (machine, wide, words) in [
        (8, false, "ELF, MIPS, 32 bits"),
        (2, false, "ELF, SPARC, 32 bits"),
        (20, false, "ELF, PowerPC, 32 bits"),
        (43, true, "ELF, SPARC V9, 64 bits"),
        (21, true, "ELF, PowerPC 64, 64 bits"),
        (22, true, "ELF, IBM S/390, 64 bits"),
    ] {
        for sections in [true, false] {
            let program = Elf {
                machine,
                wide,
                sections,
                ..OLD_PROGRAM
            };
            let found = read_plain(program.bytes());
            assert_eq!(
                said(&found),
                [
                    "crypto/library/libcrypto.so.0.9.8: is linked with it",
                    "crypto/program/des-ecb: can call it: takes DES_ecb_encrypt of OpenSSL from a library",
                    "crypto/program/md5: can call it: takes MD5_Init and 1 more of OpenSSL from a library",
                    "crypto/program/rc4: is built in: holds RC4_set_key",
                ],
                "{words}, sections: {sections}"
            );
            assert!(!found.partly_read, "{words}");
            assert!(found.program_read);
            for asset in &found.assets {
                let context = asset.occurrences[0].context.as_deref().unwrap();
                assert!(context.contains(words), "{context}");
                assert_eq!(asset.basis, Basis::Mentioned);
                assert!(is_from_program(asset));
            }
            let library = &found.assets.last().unwrap();
            assert_eq!(library.name, "libcrypto.so.0.9.8 (OpenSSL)");
            assert_eq!(library.properties.get(SUPPORT).unwrap(), ENDED);
        }
    }
}

#[test]
fn a_program_for_a_new_processor_is_read_the_same_way() {
    for (machine, wide, order) in [
        (62, true, Order::Little),
        (3, false, Order::Little),
        (40, false, Order::Little),
        (183, true, Order::Little),
        (243, true, Order::Little),
    ] {
        let program = Elf {
            machine,
            wide,
            order,
            libraries: &["libcrypto.so.3"],
            imports: &["EVP_aes_256_gcm", "EVP_get_digestbyname"],
            own: &[],
            ..OLD_PROGRAM
        };
        let found = read_plain(program.bytes());
        assert_eq!(
            said(&found),
            [
                "crypto/library/libcrypto.so.3: is linked with it",
                "crypto/program/aes-256-gcm: can call it: takes EVP_aes_256_gcm of OpenSSL from a library",
                "crypto/program/unknown-chosen-at-run-time: can call EVP_get_digestbyname; the algorithm is given at run time",
            ],
            "{machine}"
        );
        // Version 3 of the file may be one that is still repaired.
        let library = found.assets.last().unwrap();
        assert_eq!(library.properties.get(SUPPORT), None);
    }
}

#[test]
fn a_library_that_is_built_in_is_known_by_its_version_text() {
    let text = b"\0MD5 part of OpenSSL 1.0.1e 11 Feb 2013\0Stack part of OpenSSL 1.0.1e 11 Feb 2013\0OpenSSL 1.0.1e 11 Feb 2013\0";
    let found = read_plain(
        Elf {
            text,
            ..Elf::default()
        }
        .bytes(),
    );
    assert_eq!(
        said(&found),
        [
            "crypto/library/openssl-1.0.1e: is built in, by the text \"MD5 part of OpenSSL 1.0.1e 11 Feb 2013\"",
            "crypto/program/md5: is built in, by the text \"MD5 part of OpenSSL 1.0.1e 11 Feb 2013\"",
        ]
    );
    let library = found.assets.last().unwrap();
    assert_eq!(library.occurrences[0].offset, Some(TEXTS_AT as u64 + 13));
    let AssetKind::Library(held) = &library.kind else {
        panic!("{library:?}");
    };
    assert_eq!(held.library, "OpenSSL");
    assert_eq!(held.version.as_deref(), Some("1.0.1e"));

    // Linked with the library, the text only says for which version the
    // program was compiled.
    let found = read_plain(
        Elf {
            text: b"\0OpenSSL 3.5.7 9 Jun 2026\0",
            libraries: &["libcrypto.so.3"],
            ..Elf::default()
        }
        .bytes(),
    );
    assert_eq!(
        said(&found),
        ["crypto/library/libcrypto.so.3: is linked with it"]
    );
}

#[test]
fn a_text_across_two_pieces_of_a_large_file_is_found_once() {
    let text = b"\0OpenSSL 1.0.2k-fips  26 Jan 2017\0";
    for back in [0usize, 1, 10, 34, 35, 36] {
        let mut data = vec![b'.'; PIECE as usize - back];
        data.extend(text);
        data.resize(PIECE as usize * 2 + 100, b'.');
        let size = data.len() as u64;
        let limits = limits(false);
        let mut view = FileView::from_bytes("large", data, &limits);
        let mut tables = Tables::new(1 << 20);
        texts(&mut Part::whole(&mut view), &[(0, size)], &mut tables).unwrap();
        assert_eq!(tables.built_in.len(), 1, "{back}");
        let Text { at, .. } = tables.built_in.values().next().unwrap();
        assert_eq!(*at, PIECE - back as u64 + 1);
        assert!(!tables.cut);
    }
}

/// The words in front of a version are seen wherever two pieces of a large
/// file meet.
#[test]
fn the_words_around_a_text_are_seen_across_two_pieces() {
    for (sentence, counts) in [
        (
            &b"\0This app requires OpenSSL 1.0.2k-fips  26 Jan 2017\0"[..],
            false,
        ),
        (b"\0OpenSSL 1.0.2k-fips  26 Jan 2017 or newer\0", false),
        (b"\0built with OpenSSL 1.0.2k-fips  26 Jan 2017\0", true),
    ] {
        let name = find(sentence, b"OpenSSL").unwrap() as u64;
        for back in [
            0usize, 1, 5, 18, 19, 20, 30, 51, 52, 60, 199, 200, 219, 224, 243, 424, 443, 476,
        ] {
            let mut data = vec![b'.'; PIECE as usize - back];
            data.extend(sentence);
            data.resize(PIECE as usize * 2 + 100, b'.');
            let size = data.len() as u64;
            let limits = limits(false);
            let mut view = FileView::from_bytes("large", data, &limits);
            let mut tables = Tables::new(1 << 20);
            texts(&mut Part::whole(&mut view), &[(0, size)], &mut tables).unwrap();
            let places: Vec<u64> = tables.built_in.values().map(|text| text.at).collect();
            let place = PIECE - back as u64 + name;
            let expected = if counts { vec![place] } else { Vec::new() };
            assert_eq!(places, expected, "{back}");
        }
    }
}

/// `cbc(aes)` is what a program gives to the kernel of Linux. A call with
/// brackets, a part of a longer word and a name that is not known are none.
#[test]
fn the_names_of_the_kernel_are_read_as_what_they_stand_for() {
    let found = read_plain(
        Elf {
            text:
                b"\0cbc(aes)\0rfc4106(gcm(aes))\0authenc(hmac(sha1),cbc(des3_ede))\0phmac(sha256)\0\
                    lock(mutex)\0use ecb(aes)\0xhmac(md5)\0hmac(md5) \0hmac(%s)\0",
            ..Elf::default()
        }
        .bytes(),
    );
    let said = said(&found);
    for (asset, text) in [
        ("aes-cbc", "cbc(aes)"),
        ("aes-gcm", "rfc4106(gcm(aes))"),
        ("hmac-sha-1", "authenc(hmac(sha1),cbc(des3_ede))"),
        ("3des-cbc", "authenc(hmac(sha1),cbc(des3_ede))"),
        ("hmac-sha-256", "phmac(sha256)"),
    ] {
        let start = format!("crypto/program/{asset}: ");
        let line = said.iter().find(|line| line.starts_with(&start));
        assert!(
            line.is_some_and(|line| line.contains(text)),
            "{asset}: {said:?}"
        );
    }
    assert_eq!(said.len(), 5, "{said:?}");

    // The modes of the kernel for disks, files and Kerberos.
    let found = read_plain(
        Elf {
            text:
                b"\0cbc(aes)\0cts(cbc(camellia))\0essiv(cbc(aes),sha256)\0hctr2(aes)\0xctr(aes)\0\
                    adiantum(xchacha12,aes)\0cbcmac(aes)\0cts(mutex)\0hctr2(%s)\0xhctr2(aes)\0",
            ..Elf::default()
        }
        .bytes(),
    );
    let mut names: Vec<&str> = found
        .assets
        .iter()
        .filter(|asset| asset.bom_ref.starts_with("crypto/program/"))
        .map(|asset| asset.name.as_str())
        .collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "AES-CBC",
            "AES-HCTR2",
            "AES-XCTR",
            "CAMELLIA-CTS",
            "SHA-256",
            "Unknown (adiantum(xchacha12,aes))",
            "Unknown (cbcmac(aes))",
        ]
    );

    // The name with ESSIV is said also where a plain one comes before it.
    let cbc = found.assets.iter().find(|asset| asset.name == "AES-CBC");
    let context = cbc.and_then(|asset| asset.occurrences[0].context.as_deref());
    assert!(
        context.is_some_and(|said| said.contains("\"essiv(cbc(aes),sha256)\" and 1 more")),
        "{context:?}"
    );

    // On the border of two pieces a longer name is not cut to a shorter one.
    let mut names = BTreeSet::new();
    names_of_kernel(b"hmac(md5)\0", false, &mut names);
    assert!(names.is_empty());
    names_of_kernel(b"hmac(md5)\0", true, &mut names);
    assert_eq!(names.len(), 1);
    // Many brackets cost no more than their number.
    names.clear();
    names_of_kernel(&b"a(".repeat(200_000), true, &mut names);
    names_of_kernel(&b"a(b)".repeat(100_000), true, &mut names);
    assert!(names.is_empty());
}

/// A program keeps the version text of the library it was compiled for. That
/// the library itself is in the file shows by what only the library has.
#[test]
fn a_version_text_alone_does_not_say_that_the_library_is_built_in() {
    let text = b"\0OpenSSL 1.0.1e 11 Feb 2013\0";
    let with = |more: &[u8], own: &'static [&'static str]| {
        let text: &'static [u8] = [text, more].concat().leak();
        said(&read_as(
            "bin/tool",
            Elf {
                own,
                text,
                ..Elf::default()
            }
            .bytes(),
            &limits(false),
        ))
        .concat()
    };
    assert!(with(b"", &[]).contains("is built in, or was only there"));
    for (more, own) in [
        (&b"OPENSSLDIR: \"/usr/local/ssl\"\0"[..], &[][..]),
        (b"RC4 part of OpenSSL 1.0.1e 11 Feb 2013\0", &[]),
        (b"", &["RC4_set_key"]),
    ] {
        let said = with(more, own);
        assert!(
            said.contains("is built in, by the text \"OpenSSL 1.0.1e"),
            "{said}"
        );
        assert!(!said.contains("only there"), "{said}");
    }
}

/// A program that asks for a version, or warns of it, does not have it. One
/// that says that it was made with it does.
#[test]
fn a_version_that_a_program_only_speaks_of_is_no_library_of_it() {
    let with = |text: &'static [u8]| {
        said(&read_plain(
            Elf {
                text,
                ..Elf::default()
            }
            .bytes(),
        ))
    };
    for text in [
        &b"\0This app requires OpenSSL 1.0.2k 26 Jan 2017 or newer\0"[..],
        b"\0This app requires\nOpenSSL 1.0.2k 26 Jan 2017\0",
        b"\0OpenSSL 1.0.2k 26 Jan 2017 or newer\0",
        b"\0tested against OpenSSL 1.1.1w 11 Sep 2023\0",
        b"\0This app requires Libgcrypt 1.8.1 - The GNU Crypto Library\0",
        b"\0needs SSLeay 0.9.0b 29-Jun-1998 or later\0",
        b"\0wants $Header: x $ Version: NSS 3.12.4 or later\0",
        // Without the text that only the library has, a sentence says nothing.
        b"\0needs OpenSSL 1.0.2k 26 Jan 2017\0needs SSLeay 0.9.0b 29-Jun-1998\0",
    ] {
        let said = with(text);
        assert!(said.is_empty(), "{said:?}");
    }
    assert_eq!(
        with(b"\0built with OpenSSL 1.1.1w  11 Sep 2023\n\0"),
        [
            "crypto/library/openssl-1.1.1w: holds the text \"OpenSSL 1.1.1w  11 Sep 2023\": is built in, or was only there when the program was compiled"
        ]
    );
    // The linker keeps the end of the sentence and the same text of the
    // library once: the library is in the file all the same.
    let merged =
        b"\0This app requires OpenSSL 1.0.2k  26 Jan 2017\0OPENSSLDIR: \"/usr/local/ssl\"\0";
    assert_eq!(
        with(merged),
        ["crypto/library/openssl-1.0.2k: is built in, by the text \"OpenSSL 1.0.2k  26 Jan 2017\""]
    );
    // Its own text beside a sentence, and two sentences that do not agree.
    assert_eq!(
        with(
            b"\0needs OpenSSL 1.0.1e 11 Feb 2013\0OpenSSL 1.1.1w  11 Sep 2023\0OPENSSLDIR: \"/etc\"\0"
        ),
        ["crypto/library/openssl-1.1.1w: is built in, by the text \"OpenSSL 1.1.1w  11 Sep 2023\""]
    );
    let two = b"\0needs OpenSSL 1.0.1e 11 Feb 2013\0not OpenSSL 1.0.1f 6 Jan 2014\0OPENSSLDIR: \"/etc\"\0";
    assert!(with(two).is_empty());
    // BoringSSL and AWS-LC have the text for the folder too, but no version
    // of OpenSSL.
    let boring = b"\0needs OpenSSL 1.0.2k  26 Jan 2017\0OPENSSLDIR: n/a\0";
    assert!(with(boring).is_empty());
}

/// What a program takes from nettle, function by function, and the algorithm
/// that each group of them is.
#[test]
fn every_algorithm_that_a_program_takes_from_nettle_is_named() {
    let taken = |imports: &[&str]| {
        said(&read_plain(
            Elf {
                imports,
                ..Elf::default()
            }
            .bytes(),
        ))
    };
    let of = |slug: &str, first: &str, more: usize| {
        let more = match more {
            0 => String::new(),
            more => format!(" and {more} more"),
        };
        format!("crypto/program/{slug}: can call it: takes {first}{more} of nettle from a library")
    };
    let mut wrong = Vec::new();
    // The first name is the one that is shown.
    for (names, slug) in [
        ("nettle_cmac_des3_set_key nettle_cmac_des3_digest nettle_cmac_des3_update", "cmac-3des"),
        ("nettle_siv_cmac_aes128_decrypt_message nettle_siv_cmac_aes128_encrypt_message nettle_siv_cmac_aes128_set_key", "aes-128-siv"),
        ("nettle_siv_cmac_aes256_encrypt_message nettle_siv_cmac_aes256_set_key", "aes-256-siv"),
        ("nettle_xts_aes128_encrypt_message nettle_xts_aes128_set_encrypt_key", "aes-128-xts"),
        ("nettle_xts_aes256_decrypt_message nettle_xts_aes256_set_decrypt_key", "aes-256-xts"),
        ("nettle_ocb_aes128_encrypt_message nettle_ocb_aes128_set_encrypt_key", "aes-128-ocb"),
        ("nettle_umac32_set_key nettle_umac32_digest nettle_umac32_update", "umac-32"),
        ("nettle_umac128_set_key nettle_umac128_digest nettle_umac128_update", "umac-128"),
        ("nettle_poly1305_aes_set_key nettle_poly1305_aes_digest", "poly1305-aes"),
        ("nettle_poly1305_mac_set_key nettle_poly1305_mac_digest", "poly1305"),
        ("nettle_gosthash94cp_digest nettle_gosthash94cp_update", "gostr3411-94"),
        ("nettle_sha3_128_init nettle_sha3_128_shake nettle_sha3_128_update", "shake128"),
        ("nettle_MD5Final nettle_MD5Init nettle_MD5Update", "md5"),
        ("nettle_sm3_init nettle_sm3_digest nettle_sm3_update", "sm3"),
        ("nettle_hmac_sm3_set_key nettle_hmac_sm3_digest nettle_hmac_sm3_update", "hmac-sm3"),
        ("nettle_sm4_crypt nettle_sm4_set_encrypt_key", "sm4"),
        ("nettle_gcm_sm4_encrypt nettle_gcm_sm4_set_key", "sm4-gcm"),
        ("nettle_gostdsa_sign nettle_gostdsa_verify nettle_gostdsa_vko", "gostr3410"),
        ("nettle_ecc_ecdsa_sign nettle_ecc_ecdsa_verify", "ecdsa"),
        ("nettle_slh_dsa_sha2_128s_sign nettle_slh_dsa_sha2_128s_verify", "slh-dsa-sha2-128s"),
        ("nettle_slh_dsa_shake_128f_generate_keypair nettle_slh_dsa_shake_128f_root", "slh-dsa-shake-128f"),
        ("nettle_ml_kem_768_decap nettle_ml_kem_768_encap", "ml-kem-768"),
        ("nettle_sntrup761_encap nettle_sntrup761_generate_keypair", "sntrup761"),
        ("nettle_hkdf_expand nettle_hkdf_extract", "hkdf"),
        ("nettle_pbkdf2", "pbkdf2"),
        ("nettle_hmac_set_key nettle_hmac_digest nettle_hmac_update", "hmac"),
        ("nettle_cmac128_set_key nettle_cmac128_digest nettle_cmac128_update", "cmac"),
        ("nettle_pss_encode_mgf1 nettle_pss_verify_mgf1", "rsa-pss-sig"),
        // Tables of nettle, which a program hands on as a whole
        ("nettle_sha256", "sha-256"),
        ("nettle_cmac_des3", "cmac-3des"),
        ("nettle_gcm_aes128", "aes-128-gcm"),
        ("nettle_camellia192", "camellia-192"),
        ("nettle_arctwo_gutmann128", "rc2-128"),
    ] {
        let names: Vec<&str> = names.split(' ').collect();
        let said = taken(&names);
        if said != [of(slug, names[0], names.len() - 1)] {
            wrong.push((slug, said));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    // Those that this tool has no judgement on keep their name.
    for (name, algorithm) in [
        (
            "nettle_siv_gcm_aes128_encrypt_message",
            "Unknown (AES-128-GCM-SIV)",
        ),
        (
            "nettle_siv_gcm_aes256_decrypt_message",
            "Unknown (AES-256-GCM-SIV)",
        ),
        ("nettle_salsa20r12_crypt", "Unknown (Salsa20/12)"),
        ("nettle_balloon_sha256", "Unknown (Balloon)"),
        ("nettle_balloon", "Unknown (Balloon)"),
    ] {
        let file = Elf {
            imports: &[name],
            ..Elf::default()
        };
        let found = read_plain(file.bytes());
        assert_eq!(found.assets.len(), 1, "{name}");
        assert_eq!(found.assets[0].name, algorithm);
    }
    // Parts of the work, and what is no cryptography.
    for name in [
        "nettle_cbc_encrypt",
        "nettle_base64_encode_raw",
        "nettle_ecc_point_mul",
        "nettle_get_secp_256r1",
        "nettle_memeql_sec",
        "nettle_balloon_itch",
        "nettle_",
    ] {
        assert_eq!(taken(&[name]), Vec::<String>::new(), "{name}");
    }
}

/// The names of the entries of a program and the findings on them.
fn judged(data: Vec<u8>) -> (Vec<String>, Vec<(String, &'static str)>, bool) {
    let found = read_plain(data);
    let mut names: Vec<String> = found.assets.iter().map(|a| a.name.clone()).collect();
    names.sort();
    let partly = found.partly_read;
    let mut inventory = crate::model::Inventory::new(100);
    inventory.absorb(found);
    inventory.finish();
    crate::assess::assess(&mut inventory);
    let findings = inventory
        .findings
        .iter()
        .map(|finding| (finding.asset.clone(), finding.rule))
        .collect();
    (names, findings, partly)
}

const MODES_OF_NETTLE: &[&str] = &[
    "nettle_cmac_des3_set_key",
    "nettle_cmac_des3_update",
    "nettle_cmac_des3_digest",
    "nettle_siv_cmac_aes128_set_key",
    "nettle_siv_cmac_aes128_encrypt_message",
    "nettle_siv_cmac_aes256_set_key",
    "nettle_siv_cmac_aes256_encrypt_message",
];

#[test]
fn cmac_on_triple_des_and_both_sizes_of_siv_are_found_in_a_program_and_in_nettle() {
    let program = Elf {
        libraries: &["libnettle.so.8"],
        imports: MODES_OF_NETTLE,
        ..Elf::default()
    };
    let nettle = Elf {
        libraries: &["libc.so.6"],
        own_name: "libnettle.so.8",
        own: MODES_OF_NETTLE,
        ..Elf::default()
    };
    for file in [program, nettle] {
        let whole = file.bytes();
        let (names, findings, partly) = judged(whole.clone());
        assert_eq!(
            names,
            [
                "AES-128-SIV",
                "AES-256-SIV",
                "CMAC-3DES",
                "libnettle.so.8 (nettle)"
            ]
        );
        assert!(!partly);
        // 3DES by itself has the same rule. SIV gets none.
        assert_eq!(
            findings,
            [("crypto/program/cmac-3des".to_string(), "weak/triple-des")]
        );
        // Cut off half way: what is left is said to be read in part.
        let half = whole[..whole.len() / 2].to_vec();
        assert!(judged(half).2);
    }
}

#[test]
fn a_longer_name_that_begins_as_one_of_nettle_is_not_taken_for_it() {
    let file = Elf {
        imports: &[
            "nettle_cmac_des3_set_key_of_mine",
            "nettle_siv_cmac_aes1280_set_key",
            "nettle_umac1280_set_key",
            "nettle_xts_aes128_encrypt_message2",
            "my_nettle_umac64_set_key",
        ],
        ..Elf::default()
    };
    assert_eq!(said(&read_plain(file.bytes())), Vec::<String>::new());
}

/// `sha384_update` is `nettle_sha512_update` by the headers of nettle, so a
/// program with SHA-384 alone takes it too.
#[test]
fn a_function_of_nettle_that_several_algorithms_share_names_none_of_them() {
    let taken = |imports: &[&str]| -> Vec<String> {
        let file = Elf {
            imports,
            ..Elf::default()
        };
        let mut names: Vec<String> = read_plain(file.bytes())
            .assets
            .into_iter()
            .map(|asset| asset.name)
            .collect();
        names.sort();
        names
    };
    for (names, algorithm) in [
        (
            "nettle_sha224_init nettle_sha256_update nettle_sha224_digest",
            "SHA-224",
        ),
        (
            "nettle_sha256_init nettle_sha256_update nettle_sha256_digest",
            "SHA-256",
        ),
        (
            "nettle_sha384_init nettle_sha512_update nettle_sha384_digest",
            "SHA-384",
        ),
        (
            "nettle_sha512_256_init nettle_sha512_update nettle_sha512_256_digest",
            "SHA-512/256",
        ),
        (
            "nettle_sha512_init nettle_sha512_update nettle_sha512_digest",
            "SHA-512",
        ),
        (
            "nettle_hmac_sha224_set_key nettle_hmac_sha256_update nettle_hmac_sha224_digest",
            "HMAC-SHA-224",
        ),
        (
            "nettle_hmac_sha384_set_key nettle_hmac_sha512_update nettle_hmac_sha384_digest",
            "HMAC-SHA-384",
        ),
        (
            "nettle_camellia192_set_encrypt_key nettle_camellia256_crypt",
            "CAMELLIA-192",
        ),
        (
            "nettle_camellia256_set_encrypt_key nettle_camellia256_crypt",
            "CAMELLIA-256",
        ),
        (
            "nettle_sha3_256_init nettle_sha3_256_update nettle_sha3_256_digest",
            "SHA3-256",
        ),
        (
            "nettle_sha3_256_init nettle_sha3_256_update nettle_sha3_256_shake",
            "SHAKE256",
        ),
    ] {
        let names: Vec<&str> = names.split(' ').collect();
        assert_eq!(taken(&names), [algorithm], "{names:?}");
    }
}

#[test]
fn a_hash_function_that_a_program_picks_from_the_list_of_nettle_is_not_known() {
    for name in ["nettle_lookup_hash", "nettle_get_hashes", "nettle_get_macs"] {
        let file = Elf {
            imports: &[name],
            ..Elf::default()
        };
        let found = read_plain(file.bytes());
        assert_eq!(found.assets.len(), 1, "{name}");
        assert_eq!(found.assets[0].name, "Unknown (chosen at run time)");
        assert_eq!(found.assets[0].occurrences[0].symbol.as_deref(), Some(name));
    }
}

/// The loader copies the tables of a library into a program, so that they
/// stand in it as its own.
#[test]
fn a_table_that_is_copied_into_a_program_is_taken_from_the_library() {
    let file = |libraries: &'static [&'static str], own_name, own: &'static [&'static str]| Elf {
        libraries,
        own_name,
        own,
        data: &[
            "nettle_sha256",
            "nettle_hmac_sha256",
            "nettle_hashes_of_mine",
        ],
        ..Elf::default()
    };
    for sections in [true, false] {
        let program = Elf {
            sections,
            ..file(&["libnettle.so.8"], "", &["main"])
        };
        assert_eq!(
            said(&read_plain(program.bytes())),
            [
                "crypto/library/libnettle.so.8: is linked with it",
                "crypto/program/hmac-sha-256: can call it: takes nettle_hmac_sha256 of nettle from a library",
                "crypto/program/sha-256: can call it: takes nettle_sha256 of nettle from a library",
            ],
            "sections: {sections}"
        );
    }
    // nettle itself has them, and does not take them from anywhere.
    let nettle = file(&["libc.so.6"], "libnettle.so.8", &["nettle_sha256_digest"]);
    assert_eq!(
        said(&read_plain(nettle.bytes())),
        [
            "crypto/library/libnettle.so.8: is this library",
            "crypto/program/sha-256: is built in: holds nettle_sha256_digest",
        ]
    );
    // Without the library the names are the program's own.
    let alone = file(&["libc.so.6"], "", &["main"]);
    assert!(said(&read_plain(alone.bytes())).is_empty());
}

/// The libraries whose files have a number that is not their version say the
/// version in a text.
#[test]
fn a_library_says_its_version_in_a_text_of_its_own() {
    for (own_name, text, version, says) in [
        (
            "libgnutls.so.30",
            &b"\0Enabled GnuTLS 3.8.14 logging...\n\0"[..],
            "gnutls-3.8.14",
            "Enabled GnuTLS 3.8.14 logging...",
        ),
        (
            "libksba.so.8",
            b"\0\n\nThis is Libksba 1.6.7 - An X.509 and CMS Library\nCopyright\0",
            "libksba-1.6.7",
            "Libksba 1.6.7 - An X.509 and CMS Library",
        ),
        (
            "libssh.so.4",
            b"\0SSH-2.0-libssh_0.12.2\0",
            "libssh-0.12.2",
            "SSH-2.0-libssh_0.12.2",
        ),
        (
            "libssh2.so.1",
            b"\0SSH-2.0-libssh2_1.11.1\0",
            "libssh2-1.11.1",
            "SSH-2.0-libssh2_1.11.1",
        ),
    ] {
        let library = Elf {
            kind: 3,
            own_name,
            text,
            ..Elf::default()
        };
        let mut expected = vec![
            format!("crypto/library/{version}: is built in, by the text \"{says}\""),
            format!("crypto/library/{own_name}: is this library"),
        ];
        expected.sort();
        assert_eq!(said(&read_plain(library.bytes())), expected);
    }
    // The header of libssh2 has its text, so a program can have it alone.
    let holds = |libraries: &'static [&'static str], text: &'static [u8]| {
        said(&read_plain(
            Elf {
                libraries,
                text,
                ..Elf::default()
            }
            .bytes(),
        ))
    };
    assert_eq!(
        holds(&[], b"\0SSH-2.0-libssh2_1.11.1\0"),
        ["crypto/library/libssh2-1.11.1: holds the text \"SSH-2.0-libssh2_1.11.1\": is built in, or was only there when the program was compiled"]
    );
    // What only OpenSSL has says nothing of the other library.
    assert_eq!(
        holds(
            &[],
            b"\0SSH-2.0-libssh2_1.11.1\0OpenSSL 3.5.9 29 Sep 2026\0OPENSSLDIR: \"/etc\"\0"
        ),
        [
            "crypto/library/libssh2-1.11.1: holds the text \"SSH-2.0-libssh2_1.11.1\": is built in, or was only there when the program was compiled",
            "crypto/library/openssl-3.5.9: is built in, by the text \"OpenSSL 3.5.9 29 Sep 2026\"",
        ]
    );
    // libssh is another library than libssh2.
    assert_eq!(
        holds(&["libssh2.so.1"], b"\0SSH-2.0-libssh_0.12.2\0"),
        [
            "crypto/library/libssh-0.12.2: is built in, by the text \"SSH-2.0-libssh_0.12.2\"",
            "crypto/library/libssh2.so.1: is linked with it",
        ]
    );
    assert_eq!(
        holds(&["libssh2.so.1"], b"\0SSH-2.0-libssh2_1.11.1\0"),
        ["crypto/library/libssh2.so.1: is linked with it"]
    );
}

/// A static library of members, as GNU writes it.
fn archive(members: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let mut out = ARCHIVE.to_vec();
    for (name, data) in members {
        out.extend(
            format!(
                "{name:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
                0,
                0,
                0,
                644,
                data.len()
            )
            .bytes(),
        );
        out.extend(data);
        if data.len() % 2 == 1 {
            out.push(b'\n');
        }
    }
    out
}

#[test]
fn a_static_library_holds_what_its_members_hold() {
    let hash = Elf {
        kind: 1,
        own: &["MD5_Init", "MD5_Update"],
        text: b"\0MD5 part of OpenSSL 0.9.8zg 11 Jun 2015\0",
        ..Elf::default()
    };
    let user = Elf {
        kind: 1,
        imports: &["MD5_Init", "RC4"],
        ..Elf::default()
    };
    let data = archive(&[
        ("/", vec![0, 0, 0, 0]),
        ("md5_dgst.o/", hash.bytes()),
        ("odd/", b"abc".to_vec()),
        ("user.o/", user.bytes()),
    ]);
    let found = read_as("lib/libold.a", data.clone(), &limits(false));
    assert_eq!(
        said(&found),
        [
            "crypto/library/openssl-0.9.8zg: is built in, by the text \"MD5 part of OpenSSL 0.9.8zg 11 Jun 2015\"",
            "crypto/program/md5: is built in, by the text \"MD5 part of OpenSSL 0.9.8zg 11 Jun 2015\"",
            // What the second member takes from the first is built in.
            "crypto/program/md5: is built in: holds MD5_Init and 1 more",
            "crypto/program/rc4: can call it: takes RC4 of OpenSSL from a library",
        ]
    );
    assert!(!found.partly_read);
    // One of members that are not taken apart is said as such, and one
    // without members is nothing.
    let bitcode = archive(&[("a.bc/", b"BC\xC0\xDE\x35\x14\0\0".to_vec())]);
    let other = read_as("lib/libgpu.a", bitcode, &limits(false));
    assert_eq!(
        other.not_taken_apart,
        Some("static library of LLVM bitcode")
    );
    assert!(other.partly_read && other.program_read);
    let web = archive(&[("a.o/", b"\0asm\x01\0\0\0".to_vec())]);
    let other = read_as("lib/libweb.a", web, &limits(false));
    assert_eq!(
        other.not_taken_apart,
        Some("static library of WebAssembly objects")
    );
    assert!(other.partly_read && other.program_read);
    let empty = read_as("lib/libanl.a", archive(&[]), &limits(false));
    assert!(empty.is_empty() && !empty.partly_read && !empty.program_read);
    // The place of the text is that in the file.
    let library = found.assets.last().unwrap();
    let at = library.occurrences[0].offset.unwrap() as usize;
    assert!(data[at..].starts_with(b"OpenSSL 0.9.8zg"));

    // Cut off in the last member: the rest is read, and the file is said to
    // be read in part.
    let mut cut = data;
    cut.truncate(cut.len() - 5000);
    let found = read_as("lib/libold.a", cut, &limits(false));
    assert!(found.partly_read);
    assert!(said(&found).iter().any(|line| line.contains("md5")));

    // A package of Debian has the same form and is no library.
    let package = archive(&[
        ("debian-binary", b"2.0\n".to_vec()),
        ("control.tar.xz", vec![0xFD, b'7', b'z']),
    ]);
    let found = read_as("a.deb", package, &limits(true));
    assert!(found.is_empty() && !found.partly_read && !found.program_read);
}

/// A Windows program with imports, made in one section.
struct Pe<'a> {
    wide: bool,
    imports: &'a [(&'a str, &'a [&'a str])],
    /// Libraries loaded when first used, with addresses as in memory
    delayed: &'a [(&'a str, &'a [&'a str])],
    /// Whether the names stand in the table of addresses only
    borland: bool,
    text: &'a [u8],
    /// Classes of .NET, by name space and name
    classes: &'a [(&'a str, &'a str)],
}

const PE_BASE: u64 = 0x40_0000;
const PE_SECTION: u64 = 0x1000;
const PE_RAW: usize = 0x400;

impl Pe<'_> {
    fn bytes(&self) -> Vec<u8> {
        // The section is built with addresses first: its content lies at
        // `PE_SECTION` in memory.
        let word = if self.wide { 8 } else { 4 };
        let mut body = Bytes::new(Order::Little);
        let place = |body: &Bytes| PE_SECTION + body.data.len() as u64;
        let mut tables = Vec::new();
        for (list, base) in [(self.imports, 0), (self.delayed, PE_BASE)] {
            let mut rows = Vec::new();
            for (library, functions) in list {
                let name = place(&body);
                body.raw(library.as_bytes()).raw(b"\0");
                let hints: Vec<u64> = functions
                    .iter()
                    .map(|function| {
                        let at = place(&body);
                        body.n2(7).raw(function.as_bytes()).raw(b"\0");
                        at
                    })
                    .collect();
                while !body.data.len().is_multiple_of(8) {
                    body.raw(b"\0");
                }
                let names = place(&body);
                for hint in hints {
                    body.number(hint + base, word);
                }
                // One function by its number, then the end.
                body.number(1 << (word * 8 - 1) | 5, word).number(0, word);
                rows.push((name, names));
            }
            let at = place(&body);
            for (name, names) in &rows {
                if base == 0 {
                    let first = if self.borland { 0 } else { *names };
                    body.n4(first).n4(0).n4(0).n4(*name).n4(*names);
                } else {
                    body.n4(0).n4(name + base).n4(0).n4(0).n4(names + base);
                    body.n4(0).n4(0).n4(0);
                }
            }
            body.raw(&[0; 32]);
            tables.push(if rows.is_empty() { 0 } else { at });
        }
        let dotnet = if self.classes.is_empty() {
            0
        } else {
            let root = place(&body);
            let mut strings = vec![0u8];
            let mut name = |text: &str| {
                let at = strings.len() as u64;
                strings.extend(text.as_bytes());
                strings.push(0);
                at
            };
            let mut rows = Bytes::new(Order::Little);
            // Of the two first tables: one module, and the classes.
            rows.n4(0).raw(&[2, 0, 0, 1]).number(3, 8).number(0, 8);
            rows.n4(1).n4(self.classes.len() as u64);
            rows.n2(0).n2(0).n2(0).n2(0).n2(0);
            for (space, class) in self.classes {
                let (space, class) = (name(space), name(class));
                rows.n2(6).n2(class).n2(space);
            }
            body.raw(b"BSJB").n2(1).n2(1).n4(0).n4(12);
            body.raw(b"v4.0.30319\0\0").n2(0).n2(2);
            let tables_at = 32 + 12 + 20;
            body.n4(tables_at).n4(rows.data.len() as u64).raw(b"#~\0\0");
            body.n4(tables_at + rows.data.len() as u64);
            body.n4(strings.len() as u64).raw(b"#Strings\0\0\0\0");
            assert_eq!(place(&body) - root, tables_at);
            body.raw(&rows.data).raw(&strings);
            let at = place(&body);
            body.n4(72).n2(2).n2(5).n4(root).n4(0).raw(&[0; 56]);
            at
        };
        body.raw(self.text);

        let mut out = Bytes::new(Order::Little);
        out.raw(b"MZ").n2(0x90).n2(3).n2(0).n2(4).at(0x3C).n4(0x80);
        out.at(0x80).raw(b"PE\0\0");
        out.n2(if self.wide { 0x8664 } else { 0x014C }).n2(1);
        let optional = if self.wide { 240 } else { 224 };
        out.n4(0).n4(0).n4(0).n2(optional).n2(0x102);
        let start = out.data.len();
        out.n2(if self.wide { 0x20B } else { 0x10B });
        if self.wide {
            out.at(start + 24).number(PE_BASE, 8);
        } else {
            out.at(start + 28).n4(PE_BASE);
        }
        out.at(start + 60).n4(PE_RAW as u64);
        let directories = start + if self.wide { 112 } else { 96 };
        for (index, address) in [(1, tables[0]), (13, tables[1]), (14, dotnet)] {
            out.at(directories + index * 8).n4(address).n4(40);
        }
        out.at(start + optional as usize);
        let size = body.data.len() as u64;
        out.raw(b".rdata\0\0").n4(size).n4(PE_SECTION);
        out.n4(size).n4(PE_RAW as u64).n4(0).n4(0).n4(0);
        out.n4(0x4000_0040);
        out.at(PE_RAW).raw(&body.data);
        out.data
    }
}

const NO_PE: Pe<'static> = Pe {
    wide: false,
    imports: &[],
    delayed: &[],
    borland: false,
    text: b"",
    classes: &[],
};

#[test]
fn a_windows_program_says_what_it_imports_at_the_start_and_later() {
    for wide in [false, true] {
        for borland in [false, true] {
            let program = Pe {
                wide,
                borland,
                imports: &[
                    ("LIBEAY32.dll", &["MD5_Init", "RSA_generate_key"]),
                    ("ADVAPI32.dll", &["RegOpenKeyExA", "CryptCreateHash"]),
                    ("KERNEL32.dll", &["ExitProcess"]),
                ],
                delayed: if wide {
                    &[]
                } else {
                    &[("bcrypt.dll", &["BCryptOpenAlgorithmProvider"])]
                },
                text: b"\0SSLeay 0.9.0b 29-Jun-1998\0",
                ..NO_PE
            };
            let found = read_as("app.exe", program.bytes(), &limits(false));
            let run_time = if wide {
                "crypto/program/unknown-chosen-at-run-time: can call CryptCreateHash; the algorithm is given at run time"
            } else {
                "crypto/program/unknown-chosen-at-run-time: can call BCryptOpenAlgorithmProvider and 1 more; the algorithm is given at run time"
            };
            let mut expected = vec![
                "crypto/library/advapi32.dll: is linked with it",
                "crypto/library/bcrypt.dll: is linked with it",
                "crypto/library/libeay32.dll: is linked with it",
                "crypto/library/ssleay-0.9.0b: holds the text \"SSLeay 0.9.0b 29-Jun-1998\": is built in, or was only there when the program was compiled",
                "crypto/program/md5: can call it: takes MD5_Init of OpenSSL from a library",
                "crypto/program/rsa: can call it: takes RSA_generate_key of OpenSSL from a library",
                run_time,
            ];
            if wide {
                expected.remove(1);
            }
            assert_eq!(said(&found), expected, "wide: {wide}, borland: {borland}");
            assert!(!found.partly_read);
            let old = found
                .assets
                .iter()
                .find(|asset| asset.bom_ref.ends_with("libeay32.dll"))
                .unwrap();
            assert_eq!(old.properties.get(SUPPORT).unwrap(), ENDED);
        }
    }
    // Without a function for cryptography, the library for the registry and
    // for users is none of cryptography.
    let program = Pe {
        imports: &[("ADVAPI32.dll", &["RegOpenKeyExA"])],
        ..NO_PE
    };
    assert!(read_as("app.exe", program.bytes(), &limits(false)).is_empty());
}

#[test]
fn every_function_of_the_old_interface_of_windows_makes_its_library_count() {
    for wide in [false, true] {
        for symbol in [
            "CryptAcquireContextA",
            "CryptAcquireContextW",
            "CryptCreateHash",
            "CryptHashData",
            "CryptGenKey",
            "CryptDeriveKey",
            "CryptImportKey",
            "CryptEncrypt",
            "CryptDecrypt",
            "CryptGenRandom",
            "CryptSignHashA",
            "CryptVerifySignatureW",
            "CryptEnumProvidersA",
            "MD4Init",
            "MD5Init",
            "MD5Final",
            "A_SHAUpdate",
        ] {
            let program = Pe {
                wide,
                imports: &[("ADVAPI32.dll", &[symbol])],
                ..NO_PE
            };
            let found = said(&read_as("sample.exe", program.bytes(), &limits(false)));
            assert!(
                found
                    .iter()
                    .any(|line| line == "crypto/library/advapi32.dll: is linked with it"),
                "{symbol}, wide: {wide}: {found:?}"
            );
        }
        // Random numbers without a provider, the event log and the registry
        // are in nearly every program.
        let program = Pe {
            wide,
            imports: &[(
                "ADVAPI32.dll",
                &["SystemFunction036", "RegCloseKey", "ReportEventW"],
            )],
            ..NO_PE
        };
        assert!(read_as("sample.exe", program.bytes(), &limits(false)).is_empty());
    }
}

/// The number of a file is said, and not as the version of its library.
#[test]
fn the_number_in_the_name_of_a_file_is_told_from_a_version() {
    let program = Elf {
        libraries: &["libgnutls.so.30", "libcrypto.so.3", "libnettle.so.8"],
        ..Elf::default()
    };
    let found = read_plain(program.bytes());
    let told: Vec<(&str, Option<&str>, Option<&str>)> = found
        .assets
        .iter()
        .filter_map(|asset| match &asset.kind {
            AssetKind::Library(library) => Some((
                library.library.as_str(),
                library.version.as_deref(),
                asset.properties.get(FILE_NUMBER).map(String::as_str),
            )),
            _ => None,
        })
        .collect();
    assert_eq!(told.len(), 3, "{told:?}");
    for expected in [
        ("GnuTLS", None, Some("30")),
        ("nettle", None, Some("8")),
        ("OpenSSL", Some("3"), None),
    ] {
        assert!(told.contains(&expected), "{told:?}");
    }
}

/// The table of imports says from which file a function comes, not its name.
#[test]
fn a_function_of_a_windows_program_belongs_to_the_file_it_comes_from() {
    let md5: &[&str] = &["MD5Final", "MD5Init", "MD5Update"];
    let sha: &[&str] = &["A_SHAFinal", "A_SHAInit", "A_SHAUpdate"];
    type Imports<'a> = &'a [(&'a str, &'a [&'a str])];
    let windows = "crypto/library/advapi32.dll: is linked with it";
    let cases: &[(Imports<'_>, &[&str])] = &[
        (
            &[("ADVAPI32.dll", md5)],
            &[
                windows,
                "crypto/program/md5: can call it: takes MD5Init and 2 more of Windows CryptoAPI from a library",
            ],
        ),
        (
            &[("advapi32.dll", sha)],
            &[
                windows,
                "crypto/program/sha-1: can call it: takes A_SHAInit and 2 more of Windows CryptoAPI from a library",
            ],
        ),
        (
            &[("ntdll.dll", md5)],
            &["crypto/program/md5: can call it: takes MD5Init and 2 more of Windows from a library"],
        ),
        (
            &[("cryptdll.dll", &["MD5Init"])],
            &[
                "crypto/library/cryptdll.dll: is linked with it",
                "crypto/program/md5: can call it: takes MD5Init of Windows from a library",
            ],
        ),
        // The library itself, for Windows.
        (
            &[("libmd-0.dll", &["MD5Init"])],
            &[
                "crypto/library/libmd-0.dll: is linked with it",
                "crypto/program/md5: can call it: takes MD5Init of libmd from a library",
            ],
        ),
        // Windows adds ".dll" to a name without an ending.
        (
            &[("ADVAPI32", md5), ("KERNEL32", &["ExitProcess"])],
            &[
                windows,
                "crypto/program/md5: can call it: takes MD5Init and 2 more of Windows CryptoAPI from a library",
            ],
        ),
        (&[("ADVAPI32", &["RegOpenKeyExA"])], &[]),
        // One library, however it is written.
        (
            &[("ADVAPI32.dll", &["MD5Init"]), ("advapi32.DLL", &["MD5Final", "MD5Update"])],
            &[
                windows,
                "crypto/program/md5: can call it: takes MD5Init and 2 more of Windows CryptoAPI from a library",
            ],
        ),
        // Many libraries have a function with this name, few one with that.
        (
            &[("helper.dll", &["MD5Init", "SHA1_Init"])],
            &[
                "crypto/program/md5: can call it: takes MD5Init from a library",
                "crypto/program/sha-1: can call it: takes SHA1_Init of OpenSSL from a library",
            ],
        ),
        // The same algorithm from two files.
        (
            &[("ntdll.dll", &["MD5Init"]), ("LIBEAY32.dll", &["MD5_Init"])],
            &[
                "crypto/library/libeay32.dll: is linked with it",
                "crypto/program/md5: can call it: takes MD5Init and 1 more from a library",
            ],
        ),
    ];
    for (list, expected) in cases {
        for wide in [false, true] {
            let now = Pe {
                wide,
                imports: list,
                ..NO_PE
            };
            let later = Pe {
                wide: false,
                delayed: list,
                ..NO_PE
            };
            for program in [now, later] {
                let found = read_as("app.exe", program.bytes(), &limits(false));
                assert_eq!(said(&found), *expected, "wide: {wide}");
                assert!(!found.partly_read);
            }
        }
    }
    // On other systems the table does not say it, and the name is all there is.
    let program = Elf {
        libraries: &["libmd.so.0"],
        imports: md5,
        ..Elf::default()
    };
    assert_eq!(
        said(&read_plain(program.bytes())),
        [
            "crypto/library/libmd.so.0: is linked with it",
            "crypto/program/md5: can call it: takes MD5Init and 2 more of libmd from a library",
        ]
    );
}

#[test]
fn a_program_for_dotnet_names_the_classes_it_can_call() {
    let program = Pe {
        classes: &[
            ("System", "Object"),
            ("System.Security.Cryptography", "MD5CryptoServiceProvider"),
            (
                "System.Security.Cryptography",
                "TripleDESCryptoServiceProvider",
            ),
            // OAEP with SHA-1, which the name of the class does not say.
            (
                "System.Security.Cryptography",
                "RSAOAEPKeyExchangeFormatter",
            ),
            ("Own.Security.Cryptography", "MD5CryptoServiceProvider"),
            ("Org.BouncyCastle.Crypto.Engines", "RC4Engine"),
        ],
        ..NO_PE
    };
    let found = read_as("app.exe", program.bytes(), &limits(false));
    assert_eq!(
        said(&found),
        [
            "crypto/program/3des: can call it: names System.Security.Cryptography.TripleDESCryptoServiceProvider",
            "crypto/program/md5: can call it: names System.Security.Cryptography.MD5CryptoServiceProvider",
            "crypto/program/rc4: can call it: names Org.BouncyCastle.Crypto.Engines.RC4Engine",
            "crypto/program/rsa-oaep-sha-1-enc: can call it: names System.Security.Cryptography.RSAOAEPKeyExchangeFormatter",
        ]
    );
    let context = found.assets[0].occurrences[0].context.as_deref().unwrap();
    assert!(
        context.ends_with("(Windows, Intel 386, 32 bits, .NET)"),
        "{context}"
    );
    assert!(!found.partly_read);
}

/// The entry for each class of .NET alone: its identifier, what it is, its use
/// and the words at its place.
fn class_of_dotnet(space: &str, class: &str) -> Vec<(String, Primitive, Vec<Function>, String)> {
    let program = Pe {
        classes: &[("System", "Object"), (space, class)],
        ..NO_PE
    };
    read_as("app.exe", program.bytes(), &limits(false))
        .assets
        .iter()
        .map(|asset| {
            let AssetKind::Algorithm(algorithm) = &asset.kind else {
                panic!("{class}: {}", asset.bom_ref);
            };
            (
                asset.bom_ref.replace("crypto/program/", ""),
                algorithm.spec.primitive(),
                algorithm.functions.iter().copied().collect(),
                asset.occurrences[0].context.clone().unwrap(),
            )
        })
        .collect()
}

#[test]
fn a_class_of_dotnet_has_the_meaning_and_the_use_that_it_has_in_source_code() {
    use Function::{Decrypt, Encrypt, Keyderive, Sign, Tag, Verify};
    const SPACE: &str = "System.Security.Cryptography";
    for (class, id, primitive, function) in [
        ("MACTripleDES", "3des-cbc-mac", Primitive::Mac, Some(Tag)),
        (
            "RSAPKCS1SignatureFormatter",
            "rsa-pkcs1-1.5-sig",
            Primitive::Signature,
            Some(Sign),
        ),
        (
            "RSAPKCS1SignatureDeformatter",
            "rsa-pkcs1-1.5-sig",
            Primitive::Signature,
            Some(Verify),
        ),
        (
            "RSAPKCS1KeyExchangeFormatter",
            "rsa-pkcs1-1.5-enc",
            Primitive::Pke,
            Some(Encrypt),
        ),
        (
            "RSAPKCS1KeyExchangeDeformatter",
            "rsa-pkcs1-1.5-enc",
            Primitive::Pke,
            Some(Decrypt),
        ),
        (
            "RSAOAEPKeyExchangeDeformatter",
            "rsa-oaep-sha-1-enc",
            Primitive::Pke,
            Some(Decrypt),
        ),
        (
            "DSASignatureFormatter",
            "dsa-sha-1",
            Primitive::Signature,
            Some(Sign),
        ),
        (
            "DSASignatureDeformatter",
            "dsa-sha-1",
            Primitive::Signature,
            Some(Verify),
        ),
        ("SHA3_256", "sha3-256", Primitive::Hash, None),
        ("SHA3_384", "sha3-384", Primitive::Hash, None),
        ("SHA3_512", "sha3-512", Primitive::Hash, None),
        ("HMACSHA3_256", "hmac-sha3-256", Primitive::Mac, None),
        ("HMACSHA3_384", "hmac-sha3-384", Primitive::Mac, None),
        ("HMACSHA3_512", "hmac-sha3-512", Primitive::Mac, None),
        ("Shake128", "shake128", Primitive::Xof, None),
        ("Shake256", "shake256", Primitive::Xof, None),
        ("Kmac128", "unknown-kmac128", Primitive::Unknown, Some(Tag)),
        (
            "KmacXof256",
            "unknown-kmac256",
            Primitive::Unknown,
            Some(Tag),
        ),
        (
            "SP800108HmacCounterKdf",
            "hmac",
            Primitive::Mac,
            Some(Keyderive),
        ),
        ("X25519DiffieHellman", "x25519", Primitive::KeyAgree, None),
        (
            "X25519DiffieHellmanCng",
            "x25519",
            Primitive::KeyAgree,
            None,
        ),
        ("RSAOpenSsl", "rsa", Primitive::Unknown, None),
        ("DSAOpenSsl", "dsa", Primitive::Signature, None),
        ("ECDsaOpenSsl", "ecdsa", Primitive::Signature, None),
        ("ECDiffieHellmanOpenSsl", "ecdh", Primitive::KeyAgree, None),
        ("AesOpenSsl", "aes", Primitive::BlockCipher, None),
        ("TripleDESOpenSsl", "3des", Primitive::BlockCipher, None),
        ("MLKemCng", "ml-kem", Primitive::Kem, None),
        ("MLKemOpenSsl", "ml-kem", Primitive::Kem, None),
        ("MLDsaCng", "ml-dsa", Primitive::Signature, None),
        ("MLDsaOpenSsl", "ml-dsa", Primitive::Signature, None),
        ("SlhDsaCng", "slh-dsa", Primitive::Signature, None),
        ("SlhDsaOpenSsl", "slh-dsa", Primitive::Signature, None),
        // As before
        ("AesGcm", "aes-gcm", Primitive::Ae, None),
        ("TripleDES", "3des", Primitive::BlockCipher, None),
        ("RSACng", "rsa", Primitive::Unknown, None),
        ("HMACRIPEMD160", "hmac-ripemd-160", Primitive::Mac, None),
        ("Rfc2898DeriveBytes", "pbkdf2", Primitive::Kdf, None),
    ] {
        assert_eq!(
            class_of_dotnet(SPACE, class),
            [(
                id.to_string(),
                primitive,
                function.into_iter().collect(),
                format!("can call it: names {SPACE}.{class} (Windows, Intel 386, 32 bits, .NET)")
            )],
            "{class}"
        );
        for space in ["Own.Cryptography", "System.Security.Cryptography.Xml", ""] {
            assert_eq!(class_of_dotnet(space, class), [], "{space}.{class}");
        }
    }
    // Two algorithms work together, and an argument says which.
    for (class, id) in [
        (
            "CompositeMLDsa",
            "unknown-composite-ml-dsa-its-parts-not-known",
        ),
        (
            "CompositeMLKem",
            "unknown-composite-ml-kem-its-parts-not-known",
        ),
    ] {
        let found = class_of_dotnet(SPACE, class);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].0, id);
        assert!(
            found[0].3.contains("; the algorithm is given at run time"),
            "{found:?}"
        );
    }
}

#[test]
fn the_block_of_rijndael_is_said_to_be_the_default_and_not_seen() {
    let microsoft = "System.Security.Cryptography";
    let castle = "Org.BouncyCastle.Crypto.Engines";
    for (space, class) in [
        (microsoft, "Rijndael"),
        (microsoft, "RijndaelManaged"),
        (castle, "RijndaelEngine"),
    ] {
        let found = class_of_dotnet(space, class);
        assert_eq!(found.len(), 1);
        assert_eq!(
            (found[0].0.as_str(), found[0].1),
            ("aes", Primitive::BlockCipher)
        );
        assert_eq!(
            found[0].3,
            format!(
                "can call it: names {space}.{class}; AES is the block of 128 bits that {class} has \
                 by default, and whether the program sets another size was not seen (Windows, \
                 Intel 386, 32 bits, .NET)"
            )
        );
        assert_eq!(class_of_dotnet("Own", class), []);
    }
    for (space, class) in [(microsoft, "AesManaged"), (castle, "AesEngine")] {
        let found = class_of_dotnet(space, class);
        assert_eq!(found[0].0, "aes");
        assert!(!found[0].3.contains("block"), "{found:?}");
    }
    // Beside another class for AES, whichever comes first.
    let program = Pe {
        classes: &[(microsoft, "Aes"), (microsoft, "RijndaelManaged")],
        ..NO_PE
    };
    let found = read_as("app.exe", program.bytes(), &limits(false));
    assert_eq!(
        said(&found),
        [
            "crypto/program/aes: can call it: names System.Security.Cryptography.Aes and 1 more; \
             AES is the block of 128 bits that RijndaelManaged has by default, and whether the \
             program sets another size was not seen"
        ]
    );
}

/// A program of macOS.
pub(super) fn mac(
    order: Order,
    wide: bool,
    processor: u64,
    imports: &[&str],
    text: &[u8],
) -> Vec<u8> {
    let word = if wide { 8 } else { 4 };
    let mut names = vec![0u8];
    let mut symbols = Bytes::new(order);
    let count = imports.len() as u64 + 1;
    for (index, name) in imports.iter().chain([&"RC4_set_key"]).enumerate() {
        let own = index == imports.len();
        symbols.n4(names.len() as u64);
        symbols
            .raw(&[if own { 0x0F } else { 0x01 }, u8::from(own)])
            .n2(0);
        symbols.number(if own { 0x1000 } else { 0 }, word);
        names.extend(b"_");
        names.extend(name.as_bytes());
        names.push(0);
    }
    let library = b"/usr/lib/libcrypto.0.9.8.dylib\0\0";
    let mut out = Bytes::new(order);
    let magic = if wide { 0xFEED_FACF } else { 0xFEED_FACE };
    let segment = if wide { 72 + 80 } else { 56 + 68 };
    let size = 24 + library.len() as u64 + 24 + segment;
    out.n4(magic).n4(processor).n4(3).n4(2).n4(3).n4(size).n4(0);
    if wide {
        out.n4(0);
    }
    out.n4(0x0C)
        .n4(24 + library.len() as u64)
        .n4(24)
        .n4(2)
        .n4(0x90800);
    out.n4(0x90800).raw(library);
    let texts_at = 0x400;
    let symbols_at = 0x600;
    let names_at = 0x800;
    out.n4(2)
        .n4(24)
        .n4(symbols_at)
        .n4(count)
        .n4(names_at)
        .n4(names.len() as u64);
    out.n4(if wide { 0x19 } else { 1 }).n4(segment);
    out.raw(b"__TEXT\0\0\0\0\0\0\0\0\0\0");
    for _ in 0..4 {
        out.number(0, word);
    }
    out.n4(5).n4(5).n4(1).n4(0);
    out.raw(b"__cstring\0\0\0\0\0\0\0__TEXT\0\0\0\0\0\0\0\0\0\0");
    out.number(0x1400, word).number(text.len() as u64, word);
    out.n4(texts_at).n4(0).n4(0).n4(0).n4(2).n4(0).n4(0);
    if wide {
        out.n4(0);
    }
    out.at(texts_at as usize).raw(text);
    out.at(symbols_at as usize).raw(&symbols.data);
    out.at(names_at as usize).raw(&names);
    out.data
}

#[test]
fn a_program_of_macos_is_read_for_one_processor_and_for_several() {
    let expected = [
        "crypto/library/libcrypto.0.9.8.dylib: is linked with it",
        "crypto/program/3des-cbc: can call it: takes EVP_des_ede3_cbc of OpenSSL from a library",
        "crypto/program/md5: can call it: takes CC_MD5 of CommonCrypto from a library",
        "crypto/program/rc4: is built in: holds RC4_set_key",
    ];
    let imports = ["CC_MD5", "EVP_des_ede3_cbc", "printf"];
    let mut programs = Vec::new();
    for (order, wide, processor, words) in [
        (Order::Big, false, 18, "macOS, PowerPC, 32 bits"),
        (Order::Little, false, 7, "macOS, Intel 386, 32 bits"),
        (Order::Little, true, 0x0100_0007, "macOS, x86-64, 64 bits"),
        (Order::Little, true, 0x0100_000C, "macOS, ARM 64, 64 bits"),
    ] {
        let program = mac(order, wide, processor, &imports, b"");
        let found = read_plain(program.clone());
        assert_eq!(said(&found), expected, "{words}");
        assert!(!found.partly_read);
        let context = found.assets[0].occurrences[0].context.as_deref().unwrap();
        assert!(context.contains(words), "{context}");
        programs.push(program);
    }
    // All of them in one file, with a text in the last one.
    programs.push(mac(
        Order::Little,
        true,
        0x0100_000C,
        &[],
        b"\0LibreSSL 2.8.3\0",
    ));
    let mut file = Bytes::new(Order::Big);
    file.n4(0xCAFE_BABE).n4(programs.len() as u64);
    let mut at = 0x1000u64;
    for program in &programs {
        file.n4(7).n4(3).n4(at).n4(program.len() as u64).n4(12);
        at += 0x1000;
    }
    for (index, program) in programs.iter().enumerate() {
        file.at(0x1000 * (index + 1)).raw(program);
    }
    let data = file.data;
    let found = read_plain(data.clone());
    let mut all = expected.map(str::to_string).to_vec();
    all.insert(
        1,
        "crypto/library/libressl-2.8.3: is built in, by the text \"LibreSSL 2.8.3\"".to_string(),
    );
    assert_eq!(said(&found), all);
    let at = found.assets.last().unwrap().occurrences[0].offset.unwrap() as usize;
    assert!(data[at..].starts_with(b"LibreSSL 2.8.3"));
}

/// A class of Java with one method, whose code has calls: each a class, a
/// function, its type, and the instructions in front of the call.
pub(super) struct Java {
    pool: Bytes,
    count: u64,
    pub(super) code: Vec<u8>,
    /// Where the method goes on after an exception
    pub(super) handlers: Vec<u64>,
    /// Which instruction stands in which line, as the bytes of that table
    pub(super) lines: Vec<u8>,
    /// What a tool for debugging has put behind the methods
    pub(super) extra: Vec<u8>,
}

impl Java {
    pub(super) fn new() -> Self {
        Self {
            pool: Bytes::new(Order::Big),
            count: 0,
            code: Vec::new(),
            handlers: Vec::new(),
            lines: Vec::new(),
            extra: Vec::new(),
        }
    }

    fn text(&mut self, text: &str) -> u64 {
        self.pool
            .raw(&[1])
            .n2(text.len() as u64)
            .raw(text.as_bytes());
        self.count += 1;
        self.count
    }

    /// A method that is handed on as a value.
    pub(super) fn handle(&mut self, method: u64) {
        // 6 is the kind of a method that belongs to no object.
        self.pool.raw(&[15, 6]).n2(method);
        self.count += 1;
    }

    pub(super) fn class(&mut self, name: &str) -> u64 {
        let name = self.text(name);
        self.pool.raw(&[7]).n2(name);
        self.count += 1;
        self.count
    }

    pub(super) fn string(&mut self, text: &str) -> u64 {
        let text = self.text(text);
        self.pool.raw(&[8]).n2(text);
        self.count += 1;
        self.count
    }

    /// A method, or with 9 as its tag a field.
    pub(super) fn member(&mut self, tag: u8, class: &str, name: &str, kind: &str) -> u64 {
        let class = self.class(class);
        let (name, kind) = (self.text(name), self.text(kind));
        self.pool.raw(&[12]).n2(name).n2(kind);
        self.count += 1;
        self.pool.raw(&[tag]).n2(class).n2(self.count);
        self.count += 1;
        self.count
    }

    pub(super) fn method(&mut self, class: &str, name: &str, kind: &str) -> u64 {
        self.member(10, class, name, kind)
    }

    /// `Class.function(text)`, with other instructions between. Returns the
    /// number of the method.
    pub(super) fn call(
        &mut self,
        class: &str,
        kind: &str,
        text: Option<&str>,
        between: &[u8],
    ) -> u64 {
        if let Some(text) = text {
            let text = self.string(text);
            self.code.extend([0x13, (text >> 8) as u8, text as u8]);
        }
        self.code.extend(between);
        let method = self.method(class, "getInstance", kind);
        self.code.extend([0xB8, (method >> 8) as u8, method as u8]);
        self.code.push(0x57);
        method
    }

    /// The whole file. One without code has no method.
    pub(super) fn bytes(&mut self, own: &str) -> Vec<u8> {
        let own = self.class(own);
        let (name, kind) = (self.text("run"), self.text("()V"));
        let (code, lines) = (self.text("Code"), self.text("LineNumberTable"));
        let extra = self.text("SourceDebugExtension");
        let mut out = Bytes::new(Order::Big);
        out.n4(0xCAFE_BABE).n2(0).n2(52).n2(self.count + 1);
        // The access, the class, the one that it extends, and no interface
        // and no field.
        out.raw(&self.pool.data).n2(0x21).n2(own).n2(0).n2(0).n2(0);
        if self.code.is_empty() {
            out.n2(0);
        } else {
            out.n2(1).n2(1).n2(name).n2(kind).n2(1);
            let size = self.code.len() + 8 * self.handlers.len();
            let table = if self.lines.is_empty() {
                0
            } else {
                6 + self.lines.len()
            };
            out.n2(code).n4((12 + size + table) as u64);
            out.n2(9).n2(9).n4(self.code.len() as u64).raw(&self.code);
            out.n2(self.handlers.len() as u64);
            for handler in &self.handlers {
                out.n2(0).n2(*handler).n2(*handler).n2(0);
            }
            out.n2(u64::from(table > 0));
            if table > 0 {
                out.n2(lines).n4(self.lines.len() as u64).raw(&self.lines);
            }
        }
        out.n2(u64::from(!self.extra.is_empty()));
        if !self.extra.is_empty() {
            out.n2(extra).n4(self.extra.len() as u64).raw(&self.extra);
        }
        out.data
    }
}

pub(super) const ONE: &str = "(Ljava/lang/String;)Ljava/lang/Object;";
const TWO: &str = "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/Object;";

#[test]
fn custom_functions_distinguish_java_classes_with_the_same_method() {
    let mut options = limits(false);
    options.functions = crate::knowledge::custom::Functions::parse(
        br#"{"functions":[{"name":"org.example.Box.sign","algorithm":"Ed25519"}]}"#,
        "list.json",
    )
    .unwrap();
    for (class, expected) in [("org/example/Box", true), ("other/Box", false)] {
        let mut java = Java::new();
        let index = java.method(class, "sign", "()V");
        java.code.extend([0xB8, (index >> 8) as u8, index as u8]);
        let found = read_as("Sample.class", java.bytes("app/Sample"), &options);
        assert_eq!(found.assets.iter().any(|a| a.name == "Ed25519"), expected);
    }
}

#[test]
fn compiled_java_says_which_text_a_call_is_given() {
    let mut java = Java::new();
    java.call(
        "javax/crypto/Cipher",
        ONE,
        Some("DES/ECB/PKCS5Padding"),
        &[],
    );
    java.call("java/security/MessageDigest", ONE, Some("MD5"), &[]);
    // With a provider: a variable, and a text.
    java.call("javax/crypto/Mac", TWO, Some("HmacSHA1"), &[0x2B]);
    let provider = java.string("BC") as u8;
    java.call(
        "java/security/Signature",
        TWO,
        Some("SHA1withRSA"),
        &[0x12, provider],
    );
    // Not of cryptography, though it is given a name of an algorithm.
    let mut other = Java::new();
    other.call("java/util/Calendar", ONE, Some("RC4"), &[]);
    let other = other.bytes("com/example/Own");
    let nothing = read_as("Own.class", other, &limits(false));
    assert!(nothing.is_empty() && !nothing.partly_read);
    // From a variable: then the names that the class holds beside its calls
    // are said as well.
    java.call("javax/crypto/KeyGenerator", ONE, None, &[0x2A]);
    java.call("java/util/Calendar", ONE, Some("RC4"), &[]);
    let data = java.bytes("com/example/Own");
    let found = read_as(
        "app.jar!/com/example/Own.class",
        data.clone(),
        &limits(false),
    );
    assert_eq!(
        said(&found),
        [
            "crypto/program/des-ecb: can call it: names Cipher.getInstance(\"DES/ECB/PKCS5Padding\")",
            "crypto/program/hmac-sha-1: can call it: names Mac.getInstance(\"HmacSHA1\")",
            "crypto/program/md5: can call it: names MessageDigest.getInstance(\"MD5\")",
            "crypto/program/rc4: is only named: holds the text \"RC4\", and no call was seen that is given it",
            "crypto/program/rsa-pkcs1-1.5-sha-1-sig: can call it: names Signature.getInstance(\"SHA1withRSA\")",
            "crypto/program/unknown-chosen-at-run-time: can call KeyGenerator.getInstance; the algorithm is given at run time",
        ],
    );
    let cipher = found
        .assets
        .iter()
        .find(|asset| asset.bom_ref.contains("des-ecb"))
        .unwrap();
    assert_eq!(cipher.spec().unwrap().mode, Some(Mode::Ecb));
    assert_eq!(
        cipher.occurrences[0].symbol.as_deref(),
        Some("Cipher.getInstance(\"DES/ECB/PKCS5Padding\")")
    );
    assert!(!found.partly_read);

    // Cut off anywhere, it is said and never a wrong find. The first eight
    // bytes say what it is.
    for length in 0..data.len() {
        let cut = read_as("Own.class", data[..length].to_vec(), &limits(false));
        assert_eq!(cut.partly_read, length >= 8, "{length}");
        for line in said(&cut) {
            assert!(said(&found).contains(&line), "{length}: {line}");
        }
    }
}

#[test]
fn a_class_of_a_library_that_was_brought_along_is_built_in() {
    let mut java = Java::new();
    java.class("org/bouncycastle/crypto/engines/DESEngine");
    let user = java.bytes("com/example/User");
    let found = read_as("User.class", user, &limits(false));
    assert_eq!(
        said(&found),
        ["crypto/program/des: can call it: names org.bouncycastle.crypto.engines.DESEngine"]
    );
    let own = Java::new().bytes("org/bouncycastle/crypto/digests/MD5Digest");
    let found = read_as("MD5Digest.class", own, &limits(false));
    assert_eq!(
        said(&found),
        ["crypto/program/md5: is built in: holds org.bouncycastle.crypto.digests.MD5Digest"]
    );
}

/// What a class that names these classes of Bouncy Castle is said to call.
/// Behind a colon stands the type of a constructor that it calls.
fn castle(names: &[&str]) -> Vec<String> {
    let mut java = Java::new();
    for name in names {
        let (name, kind) = name.split_once(':').unwrap_or((name, ""));
        let name = format!("org/bouncycastle/crypto/{name}");
        java.class(&name);
        if !kind.is_empty() {
            java.method(&name, "<init>", kind);
        }
    }
    let found = read_as("User.class", java.bytes("com/example/User"), &limits(false));
    assert!(!found.partly_read);
    let mut ids: Vec<String> = said(&found)
        .iter()
        .map(|line| {
            let (id, _) = line.split_once(": ").unwrap();
            id.replace("crypto/program/", "")
        })
        .collect();
    ids.sort();
    ids
}

#[test]
fn a_class_of_bouncy_castle_says_no_more_than_its_name() {
    // The size and the number of rounds are arguments.
    assert_eq!(castle(&["digests/SHAKEDigest"]), ["shake"]);
    assert_eq!(castle(&["digests/SHA3Digest"]), ["sha3"]);
    assert_eq!(castle(&["digests/SHA512tDigest"]), ["unknown-sha-512-t"]);
    assert_eq!(castle(&["engines/ChaChaEngine:()V"]), ["chacha20"]);
    for given in ["engines/ChaChaEngine:(I)V", "engines/ChaChaEngine"] {
        assert_eq!(
            castle(&[given]),
            ["unknown-chacha-number-of-rounds-not-known"]
        );
    }
    assert_eq!(castle(&["engines/ChaCha7539Engine:()V"]), ["chacha20"]);
    assert_eq!(castle(&["engines/Salsa20Engine:()V"]), ["salsa20"]);
    assert_eq!(
        castle(&["engines/Salsa20Engine:(I)V"]),
        ["unknown-salsa20-number-of-rounds-not-known"]
    );
}

#[test]
fn the_classes_of_bouncy_castle_are_those_that_source_code_has() {
    for (class, id) in [
        ("digests/GOST3411Digest", "gostr3411-94"),
        ("digests/RIPEMD256Digest", "ripemd-256"),
        ("engines/TwofishEngine", "twofish"),
        ("engines/DESedeWrapEngine", "3des"),
        ("engines/AESWrapEngine", "aes-kw"),
        ("engines/SM2Engine", "sm2"),
        ("engines/TEAEngine", "unknown-tea"),
        ("macs/HMac", "hmac"),
        ("signers/ECDSASigner", "ecdsa"),
        ("signers/RSADigestSigner", "rsa-pkcs1-1.5-sig"),
        ("agreement/X25519Agreement", "x25519"),
        ("generators/PKCS5S2ParametersGenerator", "pbkdf2"),
        ("generators/BCrypt", "bcrypt"),
        ("generators/RSAKeyPairGenerator", "rsa"),
    ] {
        assert_eq!(castle(&[class]), [id], "{class}");
    }
    // The class says the algorithm, and one with an open part does not.
    for (class, says) in [
        ("digests/TigerDigest", "can call it: names "),
        (
            "digests/SHA512tDigest",
            "the algorithm is given at run time",
        ),
    ] {
        let mut java = Java::new();
        java.class(&format!("org/bouncycastle/crypto/{class}"));
        let found = said(&read_as(
            "User.class",
            java.bytes("com/example/User"),
            &limits(false),
        ));
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].contains(says), "{found:?}");
    }
    // These only hand on what another class does, or are no algorithm.
    for class in ["BufferedBlockCipher", "CipherParameters", "engines/Engine"] {
        assert_eq!(castle(&[class]), [""; 0], "{class}");
    }
    // A class of the program itself with such a name.
    let mut java = Java::new();
    java.class("com/example/crypto/engines/TwofishEngine");
    let user = java.bytes("com/example/User");
    assert_eq!(said(&read_as("User.class", user, &limits(false))), [""; 0]);
}

#[test]
fn a_mode_belongs_to_the_one_cipher_that_is_named_beside_it() {
    let cbc = "modes/CBCBlockCipher";
    assert_eq!(castle(&[cbc, "engines/DESEngine"]), ["des", "des-cbc"]);
    assert_eq!(
        castle(&[cbc, "engines/AESEngine", "engines/RC4Engine"]),
        ["aes", "aes-cbc", "rc4"]
    );
    assert_eq!(
        castle(&[cbc, "engines/AESEngine", "engines/DESEngine"]),
        ["aes", "des", "unknown-cbc-around-aes-or-des"]
    );
    assert_eq!(
        castle(&[cbc]),
        ["unknown-cbc-around-a-cipher-that-is-not-named"]
    );
    assert_eq!(
        castle(&["macs/CMac", "engines/AESEngine"]),
        ["aes", "cmac-aes"]
    );
    // The size of the segments of CFB is an argument that is not read, so the
    // mode has no name. That of OpenPGP takes whole blocks.
    let cfb = "modes/CFBBlockCipher";
    assert_eq!(castle(&[cfb, "engines/AESEngine"]), ["aes"]);
    assert_eq!(
        castle(&[cfb]),
        ["unknown-cfb-with-segments-of-a-size-that-is-not-known-around-a-cipher-that-is-not-named"]
    );
    assert_eq!(
        castle(&["modes/OpenPGPCFBBlockCipher", "engines/AESEngine"]),
        ["aes", "aes-cfb"]
    );
    // Ciphertext stealing goes around CBC.
    assert_eq!(
        castle(&["modes/NISTCTSBlockCipher", "engines/AESEngine"]),
        ["aes", "aes-cts"]
    );
    // A padding goes around RSA, a mode never does.

    assert_eq!(
        castle(&[
            "encodings/OAEPEncoding",
            "engines/RSAEngine",
            "engines/AESEngine"
        ]),
        ["aes", "rsa", "rsa-oaep-enc"]
    );
    // The library itself: a mode without a cipher is no use of one.
    let mut java = Java::new();
    java.class("org/bouncycastle/crypto/modes/GCMBlockCipher");
    let own = java.bytes("org/bouncycastle/crypto/modes/CBCBlockCipher");
    assert_eq!(said(&read_as("A.class", own, &limits(false))), [""; 0]);
}

#[test]
fn a_font_and_a_file_for_a_debugger_are_no_programs() {
    // The fonts of old Windows have the form of a program without one
    // segment, so without code.
    let mut font = Bytes::new(Order::Little);
    font.raw(b"MZ").n2(0x90).n2(3).n2(0).n2(4).at(0x3C).n4(0x80);
    font.at(0x80).raw(b"NE\x05\x0A").at(0x400);
    // What a debugger needs, kept in a file of its own: the sections are
    // listed, and the code and the tables are not in the file.
    let mut apart = Vec::new();
    for wide in [false, true] {
        let mut program = Pe {
            wide,
            imports: &[("LIBEAY32.dll", &["MD5_Init"])],
            ..NO_PE
        }
        .bytes();
        let section = 0x80 + 24 + if wide { 240 } else { 224 };
        program[section + 16..section + 24].fill(0);
        program[section + 36..section + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());
        apart.push(program);
    }
    for (name, data) in [
        ("fonts/coure.fon", font.data),
        ("x86/app.dbg", apart.remove(0)),
        ("x86_64/app.dbg", apart.remove(0)),
    ] {
        let found = read_as(name, data, &limits(false));
        assert!(
            found.is_empty()
                && !found.partly_read
                && !found.program_read
                && found.not_taken_apart.is_none(),
            "{name}: {:?} {}",
            found.not_taken_apart,
            found.partly_read
        );
    }
}

#[test]
fn older_kinds_are_named_and_not_taken_apart() {
    let mut windows = Bytes::new(Order::Little);
    windows
        .raw(b"MZ")
        .n2(0x90)
        .n2(3)
        .n2(0)
        .n2(4)
        .at(0x3C)
        .n4(0x80);
    windows.at(0x80).raw(b"NE\x05\x0A").at(0x80 + 0x1C).n2(2);
    windows.at(0x200).raw(b"\0SSLeay 0.6.6b 14-Jan-1997\0");
    let found = read_as("OLD.EXE", windows.data, &limits(false));
    assert_eq!(
        found.not_taken_apart,
        Some("16-bit Windows or OS/2 program (NE)")
    );
    assert!(found.partly_read, "it is said that the file was not read");
    // The version text of a library is found in any program.
    assert_eq!(
        said(&found),
        ["crypto/library/ssleay-0.6.6b: holds the text \"SSLeay 0.6.6b 14-Jan-1997\": is built in, or was only there when the program was compiled"]
    );
    // A text that begins with the same letters is no program.
    let text = b"MZ is how a text may start, and this one does, with a few more words behind it.\n";
    let found = read_as("notes.txt", text.to_vec(), &limits(true));
    assert!(found.is_empty() && !found.partly_read && !found.program_read);

    let mut facts = ScanFacts {
        program_files: 2,
        ..ScanFacts::default()
    };
    assert!(!statement(&facts).unwrap().contains("other kinds"));
    facts
        .programs_not_read
        .insert("16-bit Windows or OS/2 program (NE)".to_string(), 1);
    assert!(statement(&facts)
        .unwrap()
        .contains("(16-bit Windows or OS/2 program (NE): 1)"));
    assert_eq!(statement(&ScanFacts::default()), None);
}

#[test]
fn modules_of_web_assembly_and_bytecode_are_named_and_searched_for_texts() {
    let starts: [(&str, &[u8], &str); 6] = [
        ("app.wasm", b"\0asm\x01\0\0\0", "WebAssembly module"),
        (
            "m.beam",
            b"FOR1\0\0\x02\x10BEAMAtU8",
            "Erlang module (BEAM)",
        ),
        ("a.luac", b"\x1BLua\x54\0\x19\x93\r\n\x1A\n", "Lua bytecode"),
        ("a.ljbc", b"\x1BLJ\x02\x0A", "LuaJIT bytecode"),
        // No byte in it is zero, and the rest is text.
        ("small", b"\x1BLJ\x02\x02", "LuaJIT bytecode"),
        (
            "index.android.bundle",
            b"\xC6\x1F\xBC\x03\xC1\x03\x19\x1F\x60\0\0\0",
            "Hermes bytecode",
        ),
    ];
    for (name, start, label) in starts {
        let mut data = start.to_vec();
        // Cut off behind the start: still named.
        let found = read_as(name, data.clone(), &limits(false));
        assert_eq!(found.not_taken_apart, Some(label), "{name}");
        assert!(found.assets.is_empty() && found.partly_read && found.program_read);
        data.extend(if name == "small" { b"\n" } else { b"\0" });
        data.extend(b"OpenSSL 1.1.1k  25 Mar 2021");
        data.extend(if name == "small" { b"\n" } else { b"\0" });
        let found = read_as(name, data, &limits(false));
        assert_eq!(found.not_taken_apart, Some(label), "{name}");
        assert!(found.partly_read && found.program_read, "{name}");
        assert_eq!(
            said(&found),
            ["crypto/library/openssl-1.1.1k: holds the text \"OpenSSL 1.1.1k  25 Mar 2021\": is built in, or was only there when the program was compiled"],
            "{name}"
        );
    }
    // A sound file of the form IFF is no program.
    let found = read_as(
        "a.aiff",
        b"FOR1\0\0\x02\x10AIFFCOMM\0\0".to_vec(),
        &limits(false),
    );
    assert!(found.is_empty() && !found.partly_read && !found.program_read);
}

#[test]
fn compiled_python_is_said_not_to_be_read_unless_its_source_lies_beside_it() {
    let mut data = b"\x2B\x0E\r\n\0\0\0\0\0".to_vec();
    data.extend(b"OpenSSL 1.1.1k  25 Mar 2021\0");
    for (name, said) in [
        ("a.pyc", true),
        ("lib/A.PYC", true),
        // The optimised form of Python up to 3.4 (PEP 488).
        ("lib/a.pyo", true),
        ("__pycache__/a.cpython-34.pyo", false),
        // Only a folder with exactly this name has the meaning (PEP 3147).
        ("x__pycache__/a.pyc", true),
        ("lib/x__pycache__/a.pyc", true),
        ("__pycache__x/a.pyc", true),
        ("__PYCACHE__/a.pyc", true),
        // A name in an archive has no folders behind a backslash.
        ("app.zip!/lib\\__pycache__\\a.pyc", true),
        ("app.zip!/lib/x__pycache__/a.pyc", true),
        ("__pycache__/a.cpython-314.pyc", false),
        ("lib/__pycache__/a.cpython-314.pyc", false),
        ("app.zip!/__pycache__/a.cpython-314.pyc", false),
        ("app.zip!/lib/__pycache__/a.cpython-314.pyc", false),
        // The name alone makes no compiled Python.
        ("a.py", false),
    ] {
        for deep in [false, true] {
            let found = read_as(name, data.clone(), &limits(deep));
            let kind = said.then_some("compiled Python");
            assert_eq!(found.not_taken_apart, kind, "{name}");
            // A version in it is a text that the program compares or shows.
            assert!(found.assets.is_empty() || !said, "{name}");
            assert_eq!((found.partly_read, found.program_read), (said, false));
        }
    }
    for text in [&b"text\r\n"[..], b"\x2B\x0E\r", b""] {
        let found = read_as("a.pyc", text.to_vec(), &limits(false));
        assert!(found.is_empty() && found.not_taken_apart.is_none());
    }
    // It has a sentence of its own: it was not searched, and is no program
    // whose tables were read.
    let mut facts = ScanFacts::default();
    let kinds = &mut facts.programs_not_read;
    kinds.insert("compiled Python".to_string(), 1);
    let alone =
        "Compiled Python was not read for the cryptography that it names or calls (1 file).";
    assert_eq!(statement(&facts).as_deref(), Some(alone));
    facts.program_files = 1;
    let kinds = &mut facts.programs_not_read;
    kinds.insert("compiled Python".to_string(), 2);
    let two = statement(&facts).unwrap();
    assert!(two.ends_with(" calls (2 files).") && !two.contains("other kinds"));
    let kinds = &mut facts.programs_not_read;
    kinds.insert("WebAssembly module".to_string(), 1);
    let both = statement(&facts).unwrap();
    assert!(both.contains("libraries (WebAssembly module: 1). Compiled Python"));
}

/// The first substitution box of DES and the constants of SHA-256 with the
/// high byte first.
fn two_tables() -> Vec<u8> {
    let mut table = vec![14u8, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7];
    for word in [0x428A_2F98u32, 0x7137_4491, 0xB5C0_FBCF, 0xE9B5_DBA5] {
        table.extend(word.to_be_bytes());
    }
    table
}

#[test]
fn a_program_that_names_nothing_is_searched_for_fixed_tables_and_named() {
    let table = two_tables();
    let nameless = Elf {
        text: &table,
        machine: 8,
        order: Order::Big,
        wide: false,
        ..Elf::default()
    };
    let expected = [
        "crypto/program/des: is built in, by its fixed table",
        "crypto/program/sha-256: is built in, by its fixed table",
    ];
    for deep in [false, true] {
        let found = read_as("firmware/init", nameless.bytes(), &limits(deep));
        assert_eq!(said(&found), expected, "{deep}");
        assert_eq!(found.assets[0].occurrences[0].offset, Some(TEXTS_AT as u64));
        // What else is in it cannot be told, and that is said.
        assert_eq!(found.not_understood, Some(Unread::Nameless), "{deep}");
    }
    // One that names what it can call is not searched, unless that is asked.
    let named = Elf {
        imports: &["MD5_Init"],
        ..nameless
    };
    let found = read_as("bin/named", named.bytes(), &limits(false));
    assert_eq!(said(&found).len(), 1);
    assert_eq!(found.not_understood, None);
    let found = read_as("bin/named", named.bytes(), &limits(true));
    assert_eq!(said(&found).len(), 3);
    assert_eq!(found.not_understood, None);
    // One without cryptography is no gap.
    let found = read_plain(Elf::default().bytes());
    assert!(found.is_empty() && found.not_understood.is_none());
}

/// A version, a library and a function that takes any algorithm tell of none.
/// What is in the file without a name is found all the same.
#[test]
fn a_program_that_names_no_algorithm_is_searched_whatever_else_it_names() {
    const TABLES: [&str; 2] = [
        "crypto/program/des: is built in, by its fixed table",
        "crypto/program/sha-256: is built in, by its fixed table",
    ];
    let texts: [(&[u8], &str); 5] = [
        (
            b"\0Libgcrypt 1.10.0 - The GNU Crypto Library\0",
            "crypto/library/libgcrypt-1.10.0: is built in, by the text \"Libgcrypt 1.10.0 - The GNU Crypto Library\"",
        ),
        (
            b"\0mbed TLS 2.28.9\0",
            "crypto/library/mbed-tls-2.28.9: is built in, by the text \"mbed TLS 2.28.9\"",
        ),
        (
            b"\0OpenSSL 1.1.1w  11 Sep 2023\0",
            "crypto/library/openssl-1.1.1w: holds the text \"OpenSSL 1.1.1w  11 Sep 2023\": is built in, or was only there when the program was compiled",
        ),
        (
            b"\0cbc(aes)\0",
            "crypto/program/aes-cbc: is only named: holds the text \"cbc(aes)\", and no call was seen that is given it",
        ),
        (
            b"\0MD5 part of OpenSSL 1.0.2u  20 Dec 2019\0",
            "crypto/library/openssl-1.0.2u: is built in, by the text \"MD5 part of OpenSSL 1.0.2u  20 Dec 2019\"",
        ),
    ];
    for (text, entry) in texts {
        for with_tables in [true, false] {
            let mut data = if with_tables {
                two_tables()
            } else {
                Vec::new()
            };
            data.extend(text);
            let program = Elf {
                text: &data,
                order: Order::Big,
                ..Elf::default()
            };
            let found = read_plain(program.bytes());
            let said = said(&found);
            assert!(said.iter().any(|line| line == entry), "{entry}: {said:?}");
            for table in TABLES {
                let there = said.iter().any(|line| line == table);
                assert_eq!(there, with_tables, "{table} beside {entry}");
            }
            // Without a table nothing says that something was left out.
            let gap = with_tables.then_some(Unread::Nameless);
            assert_eq!(found.not_understood, gap, "{entry}");
        }
    }
    let of_library: [(&'static [&'static str], &'static [&'static str]); 4] = [
        (&["libssl.so.3"], &["SSL_connect"]),
        (&["libcrypto.so.3"], &["EVP_get_cipherbyname"]),
        (&["libssl.so.3"], &["TLSv1_2_method"]),
        (&["libgcrypt.so.20"], &["gcry_md_open"]),
    ];
    for (libraries, imports) in of_library {
        let program = Elf {
            text: &two_tables(),
            order: Order::Big,
            libraries,
            imports,
            ..Elf::default()
        };
        let found = read_plain(program.bytes());
        let said = said(&found);
        for table in TABLES {
            assert!(said.iter().any(|line| line == table), "{said:?}");
        }
        assert_eq!(found.not_understood, Some(Unread::Nameless), "{imports:?}");
    }
}

/// The report says in which programs the tables were looked for.
#[test]
fn the_report_says_which_programs_were_searched_for_tables() {
    let mut facts = ScanFacts {
        program_files: 1,
        ..ScanFacts::default()
    };
    let without = statement(&facts).unwrap();
    assert!(without.ends_with(
        "by the fixed tables of algorithms, in a file where no name tells an algorithm."
    ));
    facts.options.insert("deep".into(), "false".into());
    assert_eq!(statement(&facts).unwrap(), without);
    facts.options.insert("deep".into(), "true".into());
    assert!(statement(&facts)
        .unwrap()
        .ends_with("by the fixed tables of algorithms, in every file."));
}

#[test]
fn a_program_without_names_is_counted_and_listed_in_the_report() {
    let folder = tempfile::tempdir().unwrap();
    let program = Elf {
        text: &two_tables(),
        order: Order::Big,
        ..Elf::default()
    }
    .bytes();
    std::fs::write(folder.path().join("init"), program).unwrap();
    let inv = crate::scan::scan(
        &[folder.path().to_path_buf()],
        &crate::scan::ScanOptions::at(1_798_000_000),
    )
    .unwrap();
    assert_eq!(inv.scan.programs_without_names, 1);
    assert_eq!(inv.scan.not_understood_files.len(), 1);
    assert_eq!(
        inv.scan.not_understood_words().unwrap(),
        "1 program holds cryptography that was built in without the names of its functions"
    );
    assert_eq!(inv.scan.files_with_assets, 1);
    assert!(inv.scan.is_incomplete());
}

#[test]
fn a_library_that_is_only_known_by_its_name_is_said_to_be_that() {
    let program = Elf {
        libraries: &[
            "libmycrypto.so.2",
            "libfoo_tls.so",
            "libs2n.so.1",
            "libs2nd.so.1",
            "libtrustls.so.0",
            "libgnutlsxx.so.30",
            "libdescription.so.1",
            "libsubtitles.so.3",
        ],
        ..Elf::default()
    }
    .bytes();
    let found = read_plain(program);
    let names: Vec<&str> = found.assets.iter().map(|asset| &*asset.name).collect();
    assert_eq!(
        names,
        [
            "libfoo_tls.so (cryptographic by its name, not known to this tool)",
            "libgnutlsxx.so.30 (GnuTLS)",
            "libmycrypto.so.2 (cryptographic by its name, not known to this tool)",
            "libs2n.so.1 (cryptographic by its name, not known to this tool)",
        ]
    );
}

#[test]
fn the_interface_of_gnutls_for_cpp_is_a_library_that_uses_the_other_one() {
    let file = Elf {
        kind: 3,
        own_name: "libgnutlsxx.so.30",
        libraries: &["libgnutls.so.30"],
        imports: &["gnutls_hash_init"],
        ..Elf::default()
    }
    .bytes();
    let found = read_as("lib/libgnutlsxx.so.30.0.1", file, &limits(false));
    let mut names: Vec<&str> = found.assets.iter().map(|asset| &*asset.name).collect();
    names.sort_unstable();
    names.retain(|name| name.starts_with("lib"));
    assert_eq!(
        names,
        ["libgnutls.so.30 (GnuTLS)", "libgnutlsxx.so.30 (GnuTLS)"]
    );
}

#[test]
fn a_library_has_the_hash_of_its_file_when_there_is_one_such_file() {
    let library = |own: &[&str]| {
        let library = Elf {
            kind: 3,
            own_name: "libcrypto.so.3",
            own,
            ..Elf::default()
        };
        library.bytes()
    };
    let first = library(&["MD5_Init"]);
    let hash = crate::parse::sha256_hex(&first);
    let folder = tempfile::tempdir().unwrap();
    let hashes = || {
        let inv = crate::scan::scan(
            &[folder.path().to_path_buf()],
            &crate::scan::ScanOptions::at(1_798_000_000),
        )
        .unwrap();
        let version = crate::output::cyclonedx::SpecVersion::V1_6;
        let all = crate::output::cyclonedx::components(&inv, version);
        let one = all
            .iter()
            .find(|component| component["type"] == "library")
            .unwrap();
        one["hashes"].clone()
    };
    std::fs::write(folder.path().join("libcrypto.so.3"), &first).unwrap();
    let written = serde_json::json!([{ "alg": "SHA-256", "content": hash }]);
    assert_eq!(hashes(), written);
    // A copy is the same file; another one with this name is not.
    std::fs::write(folder.path().join("copy.so"), &first).unwrap();
    assert_eq!(hashes(), written);
    std::fs::write(folder.path().join("other.so"), library(&["MD4_Init"])).unwrap();
    assert!(hashes().is_null());
    std::fs::write(folder.path().join("third.so"), &first).unwrap();
    assert!(hashes().is_null());
}

#[test]
fn an_rsa_signature_is_known_by_what_stands_in_front_of_its_hashes() {
    let digest = |algorithm: &[u8], length: u8| {
        let mut inner = vec![0x06, algorithm.len() as u8];
        inner.extend(algorithm);
        inner.extend([5, 0]);
        let mut outer = vec![0x30, inner.len() as u8];
        outer.extend(inner);
        outer.extend([4, length]);
        let mut whole = vec![0x30, outer.len() as u8 + length];
        whole.extend(outer);
        whole
    };
    let sha = |last: u8| [0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, last];
    let mut both = digest(&sha(1), 32);
    both.resize(32, 0);
    both.extend(digest(&sha(2), 48));
    let read = |text: &[u8]| {
        let program = Elf {
            text,
            ..Elf::default()
        };
        said(&read_as("bin/verify", program.bytes(), &limits(false)))
    };
    assert_eq!(
        read(&both),
        ["crypto/program/rsa-pkcs1-1.5-sig: is built in, by the fixed beginnings of its signatures"]
    );
    // One alone also stands in signed data, in front of a hash.
    let mut alone = digest(&sha(1), 32);
    alone.extend((0..32u8).map(|byte| byte.wrapping_mul(37)));
    assert_eq!(read(&alone), [""; 0]);
    // The same one twice, and two far from each other.
    let mut twice = alone.clone();
    twice.extend(&alone);
    assert_eq!(read(&twice), [""; 0]);
    let mut far = alone.clone();
    far.resize(400, 7);
    far.extend(digest(&sha(2), 48));
    assert_eq!(read(&far), [""; 0]);
}

#[test]
fn a_file_without_a_header_is_searched_for_fixed_tables_when_that_is_asked() {
    let table = two_tables();
    // An image of a device has no header at all.
    let mut image = vec![0u8; 5000];
    image.extend(&table);
    image.push(0);
    let found = read_as("flash.bin", image.clone(), &limits(true));
    assert_eq!(said(&found).len(), 2);
    assert!(!found.partly_read);
    assert!(read_as("flash.bin", image, &limits(false)).is_empty());
}

#[test]
fn nothing_is_read_of_programs_when_that_is_switched_off() {
    let limits = Limits {
        programs: false,
        deep: true,
        ..Limits::default()
    };
    let found = read_as("bin/program", OLD_PROGRAM.bytes(), &limits);
    assert!(found.is_empty() && !found.program_read);
}

/// Every file made here, with a name.
fn all_kinds() -> Vec<(&'static str, Vec<u8>)> {
    let windows = Pe {
        imports: &[("LIBEAY32.dll", &["MD5_Init"])],
        delayed: &[("bcrypt.dll", &["BCryptOpenAlgorithmProvider"])],
        classes: &[("System.Security.Cryptography", "DESCryptoServiceProvider")],
        ..NO_PE
    };
    let mut java = Java::new();
    java.call("javax/crypto/Cipher", ONE, Some("DES"), &[]);
    vec![
        ("elf 32", OLD_PROGRAM.bytes()),
        (
            "elf 64 without sections",
            Elf {
                wide: true,
                sections: false,
                ..OLD_PROGRAM
            }
            .bytes(),
        ),
        (
            "archive",
            archive(&[(
                "a.o/",
                Elf {
                    kind: 1,
                    own: &["MD5_Init"],
                    ..Elf::default()
                }
                .bytes(),
            )]),
        ),
        ("windows", windows.bytes()),
        (
            "mac",
            mac(Order::Big, false, 18, &["CC_MD5"], b"\0LibreSSL 2.8.3\0"),
        ),
        ("java", java.bytes("Own")),
        ("android", dex_tests::sample()),
        ("kernel module", module::module_tests::sample()),
    ]
}

#[test]
fn a_damaged_program_ends_quickly_and_is_said() {
    let started = crate::worktime::used();
    let limits = limits(false);
    for (name, data) in all_kinds() {
        assert!(!read_as(name, data.clone(), &limits).partly_read, "{name}");
        // Every number of the headers at its largest, and at zero.
        for at in (0..data.len()).step_by(if data.len() > 4000 { 3 } else { 1 }) {
            for value in [0xFFu8, 0x7F, 0x00] {
                let mut damaged = data.clone();
                for byte in damaged.iter_mut().skip(at).take(4) {
                    *byte = value;
                }
                let found = read_as(name, damaged, &limits);
                assert!(found.assets.len() < 20, "{name} at {at}");
            }
        }
        // Cut off at any length: said, unless what is missing is not needed.
        for length in (0..data.len()).step_by(7) {
            read_as(name, data[..length].to_vec(), &limits);
        }
    }
    assert!(
        crate::worktime::used() - started < std::time::Duration::from_secs(60),
        "{:?}",
        crate::worktime::used() - started
    );
}

#[test]
fn a_header_that_points_outside_the_file_is_said() {
    let limits = limits(false);
    // The table of sections, and the table of names.
    let mut program = OLD_PROGRAM.bytes();
    program.truncate(SECTIONS_AT + 10);
    assert!(read_as("cut", program, &limits).partly_read);
    let mut program = OLD_PROGRAM.bytes();
    // The size of the table of symbols, in the fourth section.
    let at = SECTIONS_AT + 3 * 40 + 20;
    program[at..at + 4].copy_from_slice(&0x7FFF_FFF0u32.to_be_bytes());
    let found = read_as("large", program, &limits);
    assert!(found.partly_read);
    // What the rest of the tables say is still found.
    assert_eq!(
        said(&found),
        ["crypto/library/libcrypto.so.0.9.8: is linked with it"]
    );
    // A Windows program whose table of imports lies outside.
    let mut program = Pe {
        imports: &[("LIBEAY32.dll", &["MD5_Init"])],
        ..NO_PE
    }
    .bytes();
    let at = 0x80 + 24 + 96 + 8;
    program[at..at + 4].copy_from_slice(&0x7FFF_0000u32.to_le_bytes());
    let found = read_as("app.exe", program, &limits);
    assert!(found.partly_read && found.is_empty());
}

#[test]
fn a_file_that_states_very_many_names_ends_quickly() {
    let limits = limits(false);
    let started = crate::worktime::used();
    // A Windows program whose table of names points at itself: each entry
    // is a name, up to the limit.
    let mut program = Pe {
        imports: &[("LIBEAY32.dll", &["MD5_Init"])],
        ..NO_PE
    }
    .bytes();
    let first = PE_RAW + "LIBEAY32.dll\0".len();
    let entry = (PE_SECTION + (first - PE_RAW) as u64) as u32;
    let start = program.len();
    for _ in 0..2_000_000 {
        program.extend(entry.to_le_bytes());
    }
    // The section grows over the new table, and the first table points at
    // it.
    let size = (program.len() - PE_RAW) as u32;
    let section = 0x80 + 24 + 224;
    program[section + 8..section + 12].copy_from_slice(&size.to_le_bytes());
    program[section + 16..section + 20].copy_from_slice(&size.to_le_bytes());
    let table = program
        .windows(4)
        .position(|bytes| bytes == 0x1000u32.to_le_bytes())
        .filter(|at| *at > PE_RAW)
        .unwrap_or_else(|| {
            // The descriptor: names, 0, 0, the name of the library.
            let name = (PE_SECTION as u32).to_le_bytes();
            (PE_RAW..start)
                .find(|at| program[*at..at + 4] == name)
                .unwrap()
        });
    let names = (PE_SECTION as usize + start - PE_RAW) as u32;
    program[table - 12..table - 8].copy_from_slice(&names.to_le_bytes());
    let found = read_as("many.exe", program, &limits);
    assert!(found.partly_read, "the limit is said");
    assert_eq!(said(&found).len(), 2);

    // A static library of empty members, and one whose members state more
    // than there is.
    let members: Vec<(&str, Vec<u8>)> = (0..100_000).map(|_| ("a/", Vec::new())).collect();
    let found = read_as("lib.a", archive(&members), &limits);
    assert!(found.is_empty() && !found.partly_read);
    let mut lies = archive(&[("a.o/", OLD_PROGRAM.bytes())]);
    lies[8 + 48..8 + 58].copy_from_slice(b"9999999999");
    assert!(read_as("lib.a", lies, &limits).partly_read);
    assert!(
        crate::worktime::used() - started < std::time::Duration::from_secs(30),
        "{:?}",
        crate::worktime::used() - started
    );
}

/// Not a test of its own: writes what the tables of the files say that a
/// list names, one line for each name, to be compared with what `nm`,
/// `readelf` and `objdump` say of them.
#[test]
#[ignore = "needs lists of files and names in PROGRAMS and NAMES, and a new file in TABLES"]
fn what_the_tables_of_real_files_say() {
    use std::fmt::Write as _;
    let list = std::fs::read_to_string(std::env::var("PROGRAMS").unwrap()).unwrap();
    let limits = limits(false);
    let cx = Ctx {
        limits: &limits,
        now_unix: NOW,
    };
    let mut out = String::new();
    // Which of the names that the other tools gave this tool knows.
    for name in std::fs::read_to_string(std::env::var("NAMES").unwrap())
        .unwrap()
        .lines()
    {
        let mut tables = Tables::new(0);
        tables.import(name);
        for how in tables.finds.keys().map(|(how, _)| how) {
            writeln!(out, "\tKnown{how:?}\t{name}\t").unwrap();
        }
        tables.library(name);
        if !tables.libraries.is_empty() {
            writeln!(out, "\tKnownLibrary\t{name}\t").unwrap();
        }
    }
    for path in list.lines() {
        let Ok(Some(mut view)) = FileView::open(path.as_ref(), path, &limits) else {
            continue;
        };
        let mut found = Found::new();
        let Some(tables) = look(&mut view, &cx, &mut found).unwrap() else {
            continue;
        };
        for ((how, slug), find) in &tables.finds {
            for name in &find.names {
                writeln!(out, "{path}\t{how:?}\t{name}\t{slug}").unwrap();
            }
        }
        for name in tables.libraries.keys() {
            writeln!(out, "{path}\tLibrary\t{name}\t").unwrap();
        }
        for held in tables.built_in.values() {
            writeln!(out, "{path}\tBuiltIn\t{}\t", held.text).unwrap();
        }
        writeln!(
            out,
            "{path}\tKind\t{}\t{}",
            tables.kind,
            if found.partly_read { "in part" } else { "" }
        )
        .unwrap();
    }
    std::fs::write(std::env::var("TABLES").unwrap(), out).unwrap();
}

#[test]
fn a_function_for_one_version_of_tls_says_what_the_program_can_speak() {
    let program = Elf {
        imports: &[
            "SSLv2_client_method",
            "SSLv3_method",
            "SSLv3_client_method",
            "SSLv23_method",
            "TLS_client_method",
            "TLSv1_1_server_method",
            "wolfTLSv1_2_client_method",
            "DTLSv1_method",
            "SSL_CTX_set_ssl_version",
            "SSLv2x_method",
        ],
        ..Elf::default()
    };
    let found = read_as("bin/old", program.bytes(), &limits(false));
    assert_eq!(
        said(&found),
        [
            "crypto/program/dtls-1.0: can speak DTLS 1.0: takes DTLSv1_method from a library",
            "crypto/program/ssl-2.0: can speak SSL 2.0: takes SSLv2_client_method from a library",
            "crypto/program/ssl-3.0: can speak SSL 3.0: takes SSLv3_client_method from a library",
            "crypto/program/tls-1.1: can speak TLS 1.1: takes TLSv1_1_server_method from a library",
            "crypto/program/tls-1.2: can speak TLS 1.2: takes wolfTLSv1_2_client_method from a library",
        ]
    );
    let library = Elf {
        own: &["SSLv3_method"],
        ..Elf::default()
    };
    let held = read_as("lib/libssl.so", library.bytes(), &limits(false));
    assert_eq!(
        said(&held),
        [
            "crypto/library/libssl.so: is this library",
            "crypto/program/ssl-3.0: can speak SSL 3.0: holds SSLv3_method",
        ]
    );
    // An old version is a finding, less serious than in a setting that is in
    // force, and a version that is fit is none.
    let mut inventory = crate::model::Inventory::new(100);
    inventory.absorb(found);
    inventory.finish();
    crate::assess::assess(&mut inventory);
    let findings: Vec<(&str, crate::model::Severity, &str)> = inventory
        .findings
        .iter()
        .map(|found| (found.asset.as_str(), found.severity, found.rule))
        .collect();
    let medium = crate::model::Severity::Medium;
    assert_eq!(
        findings,
        ["dtls-1.0", "ssl-2.0", "ssl-3.0", "tls-1.1"]
            .map(|version| format!("crypto/program/{version}"))
            .iter()
            .map(|asset| (asset.as_str(), medium, "weak/protocol-version"))
            .collect::<Vec<_>>()
    );
    assert!(inventory.findings[0].message.contains("is not known"));
}

/// One damaged copy of a program. Half of the changes fall on the headers at
/// its start and on the tables that often stand at its end.
fn damaged(example: &[u8], seq: &mut crate::robustness::Sequence) -> Vec<u8> {
    let mut out = example.to_vec();
    for _ in 0..1 + seq.below(5) {
        let len = out.len();
        if len < 16 {
            break;
        }
        let at = match seq.below(4) {
            0 => seq.below(len.min(1024)),
            1 => len - 1 - seq.below(len.min(8192)),
            _ => seq.below(len),
        };
        match seq.below(8) {
            0 | 1 => out[at] ^= 1 << seq.below(8),
            2 => out[at] = [0x00, 0xFF, 0x7F, 0x80, 0x01][seq.below(5)],
            // A number of 2, 4 or 8 bytes in either order: a place or a size
            // at, just before or far behind the end of the file.
            3..=5 => {
                let width = [2usize, 4, 8][seq.below(3)];
                let size = len as u64;
                let value = match seq.below(8) {
                    0 => 0,
                    1 => u64::MAX,
                    2 => u64::MAX >> 1,
                    3 => 0xFFFF_FFFF,
                    4 => 0x7FFF_FFFF,
                    5 => size,
                    6 => size - 1 - seq.next() % size.min(64),
                    _ => seq.next() % size,
                };
                let bytes = if seq.below(2) == 0 {
                    value.to_le_bytes()[..width].to_vec()
                } else {
                    value.to_be_bytes()[8 - width..].to_vec()
                };
                let at = at.min(len - width);
                out[at..at + width].copy_from_slice(&bytes);
            }
            6 => out.truncate(at),
            // A part moved over another one: tables that overlap.
            _ => {
                let part = seq.below((len - at).min(512));
                let to = seq.below(len - part);
                out.copy_within(at..at + part, to);
            }
        }
    }
    out
}

/// Started by hand, since it takes minutes: programs of this computer and
/// those made here are damaged at random and read. None may make the reader
/// fail, take longer than a second or ask for much memory.
///
/// `PROGRAMS=<file with a list of files> VARIANTS=100000 cargo test --release
/// --lib damaged_programs_of_this_computer -- --ignored --nocapture`
#[test]
#[ignore = "takes minutes: damages the programs of the list in PROGRAMS at random"]
fn damaged_programs_of_this_computer() {
    use crate::robustness::Sequence;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, Instant};
    let mut examples: Vec<(String, Vec<u8>)> = all_kinds()
        .into_iter()
        .map(|(name, data)| (name.to_string(), data))
        .collect();
    if let Ok(list) = std::env::var("PROGRAMS") {
        for path in std::fs::read_to_string(list).unwrap().lines() {
            examples.push((path.to_string(), std::fs::read(path).unwrap()));
        }
    }
    let wanted: u64 = std::env::var("VARIANTS")
        .ok()
        .and_then(|number| number.parse().ok())
        .unwrap_or(100_000);
    let started = Instant::now();
    let done = AtomicU64::new(0);
    let slowest = std::sync::Mutex::new((Duration::ZERO, String::new()));
    std::thread::scope(|scope| {
        for thread in 0..4u64 {
            let (examples, done, slowest) = (&examples, &done, &slowest);
            scope.spawn(move || {
                let mut seq = Sequence(0x9E37_79B9_7F4A_7C15 ^ (thread + 1));
                while done.fetch_add(1, Ordering::Relaxed) < wanted
                    && started.elapsed() < Duration::from_secs(360)
                {
                    let (name, example) = &examples[seq.below(examples.len())];
                    let data = damaged(example, &mut seq);
                    let limits = limits(seq.below(4) == 0);
                    let begun = crate::worktime::used();
                    let archive = crate::archive::kind(&data[..data.len().min(512)]);
                    if let Some(kind) = archive {
                        let mut view = FileView::from_bytes(name, data, &limits);
                        let mut budget = crate::archive::Budget::new(&limits);
                        let _ = crate::archive::entries(
                            &mut view,
                            kind,
                            &limits,
                            &mut budget,
                            &mut BTreeSet::new(),
                            &mut |inner: &str, content: Vec<u8>| {
                                read_as(inner, content, &limits);
                            },
                        );
                    } else {
                        read_as(name, data, &limits);
                    }
                    let taken = crate::worktime::used() - begun;
                    let mut slowest = slowest.lock().unwrap();
                    if taken > slowest.0 {
                        *slowest = (taken, name.clone());
                    }
                }
            });
        }
    });
    let (taken, name) = slowest.into_inner().unwrap();
    let memory = std::fs::read_to_string("/proc/self/status")
        .unwrap_or_default()
        .lines()
        .find_map(|line| line.strip_prefix("VmHWM:").map(|at| at.trim().to_string()))
        .unwrap_or_default();
    let count = done.into_inner().min(wanted);
    eprintln!(
        "{count} damaged copies of {} programs in {:?}; the slowest took {taken:?} ({name}); \
         most memory: {memory}",
        examples.len(),
        started.elapsed()
    );
    assert!(count >= wanted, "ended by the time limit at {count}");
    assert!(taken < Duration::from_secs(1), "{name}: {taken:?}");
}

/// The links of what was found, as `from uses to` and `from implements to`,
/// and what the scanned folder depends on.
fn links(files: &[(&str, Vec<u8>)]) -> (Vec<String>, Vec<String>) {
    let mut inv = crate::model::Inventory::new(100);
    for (name, data) in files {
        inv.absorb(read_as(name, data.clone(), &limits(false)));
    }
    inv.finish();
    let mut links = Vec::new();
    let mut root = Vec::new();
    for entry in crate::output::cyclonedx::dependencies(&inv, Some("root")) {
        let from = entry["ref"].as_str().unwrap().to_string();
        for (member, word) in [("dependsOn", "uses"), ("provides", "implements")] {
            for to in entry[member].as_array().into_iter().flatten() {
                let to = to.as_str().unwrap();
                if from == "root" {
                    root.push(to.to_string());
                } else {
                    links.push(format!("{from} {word} {to}"));
                }
            }
        }
    }
    (links, root)
}

#[test]
fn a_file_that_is_no_program_is_no_library_by_its_name() {
    // Such files lie on a common Linux system: a manual page, settings that
    // may be empty, a cache of Python and a script for the linker.
    let page = [&[0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3][..], &[0x55; 200]].concat();
    let cache = [&[0x2b, 0x0e, 0x0d, 0x0a, 0, 0, 0, 0][..], &[0xe3; 90]].concat();
    let script = b"/* GNU ld script */\nINPUT(libcrypto.so.3)\n".to_vec();
    for (name, data) in [
        ("man7/libmd.7.gz", page),
        ("EMPTY/libssh.txt", Vec::new()),
        ("EMPTY/libcrypto.so.3", Vec::new()),
        ("__pycache__/libssh.cpython-314.pyc", cache),
        ("lib/libcrypto.so", script),
    ] {
        for deep in [false, true] {
            let found = read_as(name, data.clone(), &limits(deep));
            assert!(found.assets.is_empty(), "{name}: {:?}", found.assets);
        }
    }
}

#[test]
fn a_library_implements_what_it_holds_and_uses_what_it_calls() {
    let crypto = Elf {
        kind: 3,
        own_name: "libcrypto.so.3",
        libraries: &["libc.so.6"],
        own: &["MD5_Init", "AES_encrypt", "RC4_set_key"],
        text: b"\0OpenSSL 3.5.9 29 Sep 2026\0OPENSSLDIR: \"/etc/pki/tls\"\0",
        ..Elf::default()
    };
    let ssl = Elf {
        kind: 3,
        own_name: "libssl.so.3",
        libraries: &["libcrypto.so.3"],
        imports: &["MD5_Init"],
        own: &["TLSv1_2_method"],
        ..Elf::default()
    };
    let user = Elf {
        libraries: &["libssl.so.3"],
        imports: &["AES_encrypt", "TLSv1_2_method"],
        ..Elf::default()
    };
    // The names of the files are not those that a program is linked with.
    let crypto = ("lib64/libcrypto.so.3.5.9", crypto.bytes());
    let ssl = ("lib64/libssl.so.3.5.9", ssl.bytes());
    let user = ("bin/user", user.bytes());

    // The library alone: it is there, and nothing in it is in use.
    let (found, root) = links(std::slice::from_ref(&crypto));
    assert_eq!(
        found,
        [
            "crypto/library/libcrypto.so.3 implements crypto/program/aes",
            "crypto/library/libcrypto.so.3 implements crypto/program/md5",
            "crypto/library/libcrypto.so.3 implements crypto/program/rc4",
            "crypto/library/openssl-3.5.9 implements crypto/program/aes",
            "crypto/library/openssl-3.5.9 implements crypto/program/md5",
            "crypto/library/openssl-3.5.9 implements crypto/program/rc4",
        ]
    );
    assert_eq!(
        root,
        [
            "crypto/library/libcrypto.so.3",
            "crypto/library/openssl-3.5.9"
        ]
    );

    // A second library calls one of them: the folder still does not depend on
    // it by itself, whatever the order of the files.
    let (found, root) = links(&[crypto.clone(), ssl.clone()]);
    assert_eq!(
        (found.clone(), root.clone()),
        links(&[ssl.clone(), crypto.clone()])
    );
    for link in [
        "crypto/library/libssl.so.3 uses crypto/library/libcrypto.so.3",
        "crypto/library/libssl.so.3 uses crypto/program/md5",
        "crypto/library/libssl.so.3 implements crypto/program/tls-1.2",
    ] {
        assert!(found.iter().any(|found| found == link), "{link}: {found:?}");
    }
    assert_eq!(
        root,
        [
            "crypto/library/libcrypto.so.3",
            "crypto/library/libssl.so.3",
            "crypto/library/openssl-3.5.9",
        ]
    );

    // A program has no entry: the folder depends on what it calls, and the
    // library that implements it is still said.
    let (found, root) = links(&[user.clone(), crypto, ssl]);
    assert!(found.contains(&"crypto/library/libcrypto.so.3 implements crypto/program/aes".into()));
    assert!(found.contains(&"crypto/library/libssl.so.3 implements crypto/program/tls-1.2".into()));
    assert_eq!(
        root,
        [
            "crypto/library/libcrypto.so.3",
            "crypto/library/libssl.so.3",
            "crypto/library/openssl-3.5.9",
            "crypto/program/aes",
            "crypto/program/tls-1.2",
        ]
    );

    // Without the libraries nothing is said about who implements it.
    let (found, root) = links(&[user]);
    assert!(found.is_empty(), "{found:?}");
    assert_eq!(
        root,
        [
            "crypto/library/libssl.so.3",
            "crypto/program/aes",
            "crypto/program/tls-1.2",
        ]
    );
}

#[test]
fn a_library_that_is_built_into_a_program_implements_its_own_functions_only() {
    let whole = |text: &'static [u8]| {
        Elf {
            own: &["MD5_Init", "wc_Sha256Hash"],
            imports: &["AES_encrypt"],
            libraries: &["libcrypto.so.3"],
            text,
            ..Elf::default()
        }
        .bytes()
    };
    // The text is that of the library itself, and the function of another
    // library is none of it.
    let text = b"\0LibreSSL 3.9.2\0OPENSSLDIR: \"/etc/ssl\"\0";
    let (found, root) = links(&[("bin/program", whole(text))]);
    assert_eq!(
        found,
        ["crypto/library/libressl-3.9.2 implements crypto/program/md5"]
    );
    assert_eq!(
        root,
        [
            "crypto/library/libcrypto.so.3",
            "crypto/library/libressl-3.9.2",
            "crypto/program/aes",
            "crypto/program/sha-256",
        ]
    );
    // Two libraries with such functions: which one holds it is not known.
    let text = b"\0LibreSSL 3.9.2\0OPENSSLDIR: \"/etc/ssl\"\0AWS-LC 1.52.0\0";
    let (found, root) = links(&[("bin/program", whole(text))]);
    assert!(found.is_empty(), "{found:?}");
    assert!(root.contains(&"crypto/program/md5".to_string()));
    // A program that only has the name of such a library is none.
    let (found, _) = links(&[("bin/libcrypto-test", whole(b""))]);
    assert!(found.is_empty(), "{found:?}");
}

#[test]
fn a_hostile_name_of_a_library_gives_no_entry() {
    let long = "l".repeat(1500);
    for own_name in [
        long.as_str(),
        "../../libcrypto",
        "libc.so.6",
        "libcrypto.so.3\u{202e}",
        "\u{1b}[2Jlibcrypto.so.3",
    ] {
        let library = Elf {
            kind: 3,
            own_name,
            own: &["MD5_Init"],
            ..Elf::default()
        };
        let mut data = library.bytes();
        let found = read_as("lib/some.so", data.clone(), &limits(false));
        for asset in &found.assets {
            assert!(
                asset.bom_ref.bytes().all(|b| b.is_ascii_graphic()),
                "{}",
                asset.bom_ref
            );
            assert!(
                !asset.name.contains(['\u{1b}', '\u{202e}']),
                "{}",
                asset.name
            );
        }
        // Cut off at any length: no panic.
        while data.len() > 64 {
            data.truncate(data.len() * 2 / 3);
            let _ = read_as("lib/libcrypto.so.3", data.clone(), &limits(false));
        }
    }
}

#[test]
fn glib_imports_leave_the_digest_open() {
    for name in [
        "g_checksum_new",
        "g_hmac_new",
        "g_compute_checksum_for_string",
        "g_compute_hmac_for_bytes",
    ] {
        let mut tables = Tables::new(0);
        tables.import(name);
        assert!(tables
            .finds
            .values()
            .any(|f| f.names.contains(name) && f.spec.label.as_deref() == Some(AT_RUN_TIME)));
    }
    let mut tables = Tables::new(0);
    tables.import("g_checksum_type_get_length");
    assert!(tables.finds.is_empty());
}
