//! Modules of the Linux kernel made by code, with the names that real ones
//! state (Linux 6.17 and 7.4).

use super::super::part::Order;
use super::super::tests::{holding, limits, read_as, said, Bytes};
use super::*;
use crate::model::Found;

/// An object with these sections, their names and their bytes in the order
/// that the numbers have. The table of sections stands at the end.
fn object(order: Order, wide: bool, sections: &[(&str, &[u8])]) -> Vec<u8> {
    let word = if wide { 8 } else { 4 };
    let header = if wide { 64 } else { 52 };
    let entry = if wide { 64 } else { 40 };
    let mut names = vec![0u8];
    let mut content = Vec::new();
    let mut rows = vec![(0u64, 0u64, 0u64, 0u64)];
    for (name, data) in sections {
        rows.push((
            names.len() as u64,
            1,
            header + content.len() as u64,
            data.len() as u64,
        ));
        names.extend(name.bytes());
        names.push(0);
        content.extend(*data);
    }
    let own_name = names.len() as u64;
    names.extend(b".shstrtab\0");
    let at = header + content.len() as u64;
    rows.push((own_name, 3, at, names.len() as u64));
    content.extend(&names);
    let mut out = Bytes::new(order);
    out.raw(b"\x7FELF")
        .raw(&[
            if wide { 2 } else { 1 },
            if order == Order::Big { 2 } else { 1 },
            1,
        ])
        .at(16)
        .n2(1)
        .n2(if wide { 62 } else { 8 })
        .n4(1)
        .number(0, word)
        .number(0, word)
        .number(header + content.len() as u64, word)
        .n4(0)
        .n2(header)
        .n2(0)
        .n2(0)
        .n2(entry)
        .n2(rows.len() as u64)
        .n2(rows.len() as u64 - 1);
    assert_eq!(out.data.len() as u64, header);
    out.raw(&content);
    for (name, kind, at, size) in rows {
        out.n4(name)
            .n4(kind)
            .number(if kind == 1 { 2 } else { 0 }, word)
            .number(0, word)
            .number(at, word)
            .number(size, word)
            .n4(0)
            .n4(0)
            .number(1, word)
            .number(0, word);
    }
    out.data
}

/// What the kernel writes for these names, each once alone and once with
/// `crypto-`, between other statements of the module.
fn modinfo(names: &[&str]) -> Vec<u8> {
    let mut out = b"license=GPL\0description=DES & Triple DES EDE Cipher Algorithms\0".to_vec();
    for name in names {
        out.extend(format!("alias=crypto-{name}\0alias={name}\0").bytes());
    }
    out.extend(b"depends=libdes\0name=des_generic\0vermagic=7.3.10 SMP mod_unload \0");
    out
}

fn module(names: &[&str]) -> Vec<u8> {
    object(Order::Little, true, &[(SECTION, &modinfo(names))])
}

/// A module as it is on a disk, for the tests of all kinds of programs.
pub(in crate::readers::program) fn sample() -> Vec<u8> {
    module(&["des", "des-generic", "des3_ede", "des3_ede-generic"])
}

fn read_module(data: Vec<u8>) -> Found {
    read_as("lib/modules/some.ko", data, &limits(false))
}

/// The names of the entries for a module that states these names.
fn entries(names: &[&str]) -> Vec<String> {
    let found = read_module(module(names));
    assert!(!found.partly_read && found.program_read, "{names:?}");
    let mut all: Vec<String> = found
        .assets
        .iter()
        .map(|asset| {
            assert_eq!(asset.occurrences.len(), 1, "{}", asset.name);
            asset.name.clone()
        })
        .collect();
    all.sort_unstable();
    all
}

#[test]
fn a_module_of_the_kernel_provides_what_it_states() {
    for (order, wide) in [
        (Order::Little, true),
        (Order::Big, true),
        (Order::Little, false),
        (Order::Big, false),
    ] {
        let names = ["des", "des-generic", "des3_ede", "des3_ede-generic"];
        let found = read_module(object(order, wide, &[(SECTION, &modinfo(&names))]));
        assert!(!found.partly_read && found.program_read);
        assert_eq!(
            said(&found),
            [
                "crypto/program/3des: provides it to the Linux kernel: the module states \
                 \"des3_ede\"",
                "crypto/program/des: provides it to the Linux kernel: the module states \"des\"",
            ]
        );
        let symbols: Vec<_> = found
            .assets
            .iter()
            .map(|asset| (asset.name.as_str(), asset.occurrences[0].symbol.as_deref()))
            .collect();
        assert_eq!(symbols, [("3DES", Some("des3_ede")), ("DES", Some("des"))]);
    }
}

/// The modules of the audit, and others with the names of real files.
#[test]
fn names_of_algorithms_of_drivers_and_of_templates_are_told_apart() {
    for (names, want) in [
        // An algorithm beside its drivers.
        (&["des3_ede", "des3_ede-x86_64"][..], &["3DES"][..]),
        (&["cast5", "cast5-generic"], &["CAST5"]),
        (&["rmd160"], &["RIPEMD-160"]),
        (
            &["streebog512-generic", "streebog512", "streebog256"],
            &["GOSTR3411-2012"],
        ),
        (&["ecrdsa-generic", "ecrdsa"], &["GOSTR3410"]),
        (&["hmac(md5)", "hmac-md5-lib", "md5"], &["HMAC-MD5", "MD5"]),
        (
            &["cts(cbc(aes))", "cts-aes-keembay-ocs", "ecb(paes)"],
            &["AES-CTS", "AES-ECB"],
        ),
        (
            &["ecdsa-generic", "ecdsa-nist-p256", "x962", "p1363"],
            &["ECDSA-P-256"],
        ),
        // Only the drivers are stated (`padlock-sha.ko`, `aes_s390.ko`).
        (
            &["sha256-padlock", "sha1-padlock", "sha256-all", "sha1-all"],
            &["SHA-1", "SHA-256"],
        ),
        (&["aes-all"], &["AES"]),
        // No cryptography.
        (&["crc32"], &[]),
        (&["842", "842-generic", "lz4hc", "zstd", "pcrypt"], &[]),
        (&["xxhash64", "xxhash64-generic", "ecb(cipher_null)"], &[]),
        (&["authenc", "echainiv", "cryptd"], &[]),
        // Known to the kernel and not to this tool: said.
        (
            &["aegis128", "aegis128-aesni", "aegis128-generic"],
            &["Unknown (aegis128)"],
        ),
        (
            &["wp512", "wp384", "wp256"],
            &["Unknown (wp256)", "Unknown (wp384)", "Whirlpool"],
        ),
        (
            &["adiantum(xchacha12,aes)", "adiantum(xchacha12-lib,aes-lib)"],
            &["Unknown (adiantum(xchacha12,aes))"],
        ),
        (
            &["xchacha12", "xchacha12-x86", "chacha20", "chacha20-x86"],
            &["ChaCha20", "Unknown (xchacha12)"],
        ),
        // Another size or curve is no driver.
        (
            &["ecdsa-nist-p224", "ecdsa-nist-p256"],
            &["ECDSA-P-256", "Unknown (ecdsa-nist-p224)"],
        ),
        (
            &["sha3-999", "sha3-256"],
            &["SHA3-256", "Unknown (sha3-999)"],
        ),
        // Templates, around whatever they are asked for.
        (&["hmac"], &["HMAC"]),
        (&["cmac"], &["CMAC"]),
        (&["rfc7539", "rfc7539esp"], &["ChaCha20-Poly1305"]),
        (
            &["ccm_base", "ccm", "rfc4309", "cbcmac"],
            &["Unknown (cbcmac)", "Unknown (ccm)"],
        ),
        (
            &["gcm_base", "gcm", "rfc4106", "rfc4543"],
            &["Unknown (gcm)"],
        ),
    ] {
        assert_eq!(entries(names), want, "{names:?}");
    }
}

#[test]
fn a_text_and_a_statement_for_one_algorithm_are_one_place() {
    let texts = b"\0hmac(sha1)\0cbc(aes)\0";
    let stated = modinfo(&["hmac(sha1)"]);
    let found = read_module(object(
        Order::Little,
        true,
        &[(".rodata.str1.1", texts), (SECTION, &stated)],
    ));
    assert_eq!(
        said(&found),
        [
            "crypto/program/aes-cbc: is only named: holds the text \"cbc(aes)\", and no call was seen that \
             is given it",
            "crypto/program/hmac-sha-1: provides it to the Linux kernel: the module states \
             \"hmac(sha1)\"",
        ]
    );
}

#[test]
fn only_a_statement_in_the_section_for_it_counts() {
    let text = modinfo(&["des", "cbc(aes)"]);
    // The same bytes in an ordinary program, and in another section.
    assert!(read_module(holding(&text)).is_empty());
    let other = object(Order::Little, true, &[(".rodata", &text)]);
    assert!(read_module(other).is_empty());
    // Other statements, a name that is empty, and one without `crypto-`.
    let section = b"license=GPL\0alias=des\0parm=alias=crypto-des:text\0nothing\0\0\
        description=alias=crypto-md5\0myalias=crypto-rc4\0softdep=pre: crypto-aes\0alias=dm-crypt\0";
    let found = read_module(object(Order::Little, true, &[(SECTION, section)]));
    assert!(found.is_empty() && !found.partly_read);
    // Twice the same, and the form for what is part of the kernel itself.
    let section = b"alias=crypto-des\0alias=crypto-des\0md4.alias=crypto-md4\0";
    let found = read_module(object(Order::Little, true, &[(SECTION, section)]));
    let names: Vec<&str> = found.assets.iter().map(|a| a.name.as_str()).collect();
    assert_eq!(names, ["DES", "MD4"]);
}

#[test]
fn a_section_that_is_not_all_there_is_said() {
    // The last name does not end: it could go on, and is not taken.
    let cut = b"alias=crypto-md5\0alias=crypto-des";
    let found = read_module(object(Order::Little, true, &[(SECTION, cut)]));
    assert!(found.partly_read);
    assert_eq!(found.assets.len(), 1);
    assert_eq!(found.assets[0].name, "MD5");
    // A name that the kernel does not write, an empty one, one without end.
    let long = format!("alias=crypto-{}\0", "a".repeat(400));
    for section in [
        &b"alias=crypto-de\xFFs\0"[..],
        b"alias=crypto-\0",
        b"alias=crypto-a b\0",
        long.as_bytes(),
        b"alias=crypto-des",
    ] {
        let found = read_module(object(Order::Little, true, &[(SECTION, section)]));
        assert!(found.partly_read && found.is_empty(), "{section:?}");
    }

    // The place and the size of the section, outside of the file.
    let whole = sample();
    let table = whole.len() - 3 * 64;
    for (field, value, left) in [
        (24usize, u64::MAX, 0usize),
        (24, whole.len() as u64, 0),
        (32, u64::MAX, 0),
        // Larger than the rest of the file: what is there is read.
        (32, whole.len() as u64, 2),
    ] {
        let mut damaged = whole.clone();
        let at = table + 64 + field;
        damaged[at..at + 8].copy_from_slice(&value.to_le_bytes());
        let found = read_module(damaged);
        assert!(found.partly_read, "{field} {value}");
        assert_eq!(found.assets.len(), left, "{field} {value}");
    }
    // The file is cut off: the table of sections is at its end.
    for length in [100, 200, table, whole.len() - 1] {
        let found = read_module(whole[..length].to_vec());
        assert!(found.partly_read && found.is_empty(), "{length}");
    }
    // Very many names end at a limit.
    let many: Vec<String> = (0..MOST_ALIASES + 10).map(|n| format!("name{n}")).collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    let found = read_module(module(&many));
    assert!(found.partly_read);
    assert_eq!(found.assets.len(), MOST_ALIASES);
}

/// The kernel loads no module with two such sections, and a packed one is not
/// unpacked here: both are said, whatever the bytes are.
#[test]
fn a_second_section_and_a_packed_one_are_said() {
    let (first, second) = (modinfo(&["md5"]), modinfo(&["des"]));
    let found = read_module(object(
        Order::Little,
        true,
        &[(SECTION, &first), (SECTION, &second)],
    ));
    assert!(found.partly_read);
    assert_eq!(found.assets.len(), 1);
    assert_eq!(found.assets[0].name, "MD5");
    for (order, wide) in [(Order::Little, true), (Order::Big, false)] {
        let mut packed = object(order, wide, &[(SECTION, &first)]);
        let entry = if wide { 64 } else { 40 };
        // The flags of the first section behind the empty one: 0x802.
        let flags = packed.len() - 2 * entry + 8;
        let high = match (order, wide) {
            (Order::Little, _) => flags + 1,
            (Order::Big, true) => flags + 6,
            (Order::Big, false) => flags + 2,
        };
        packed[high] = 8;
        let found = read_module(packed);
        assert!(found.partly_read && found.is_empty());
    }
}

/// A name of the kernel has at most 127 characters, and many names with many
/// hyphens do not take long.
#[test]
fn long_names_and_many_of_them_do_not_take_long() {
    let most = "a".repeat(LONGEST);
    assert_eq!(entries(&[&most]).len(), 1);
    let more = "a".repeat(LONGEST + 1);
    let found = read_module(module(&[&more]));
    assert!(found.partly_read && found.is_empty());

    let begin = std::time::Instant::now();
    let many: Vec<String> = (0..MOST_ALIASES)
        .map(|n| format!("{}{n}", "a-".repeat(12)))
        .collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    let found = read_module(module(&many));
    assert!(!found.partly_read);
    assert_eq!(found.assets.len(), MOST_ALIASES);
    let section = b"license=GPL\0".repeat(100_000);
    let mut whole = object(Order::Little, true, &[(SECTION, &section)]);
    let row = whole[whole.len() - 128..whole.len() - 64].to_vec();
    for _ in 0..3000 {
        whole.extend(&row);
    }
    whole[60..62].copy_from_slice(&3003u16.to_le_bytes());
    assert!(read_module(whole).partly_read);
    assert!(begin.elapsed().as_secs() < 60, "{:?}", begin.elapsed());
}

/// A packed module is no program: its first bytes are those of the packer.
#[test]
fn a_packed_module_is_not_read_as_a_program() {
    for start in [&b"\xFD7zXZ\0\0\x04"[..], b"\x28\xB5\x2F\xFD\x04\x58"] {
        let mut data = start.to_vec();
        data.extend(modinfo(&["des"]));
        let found = read_as("lib/modules/des_generic.ko.xz", data, &limits(false));
        assert!(found.is_empty() && !found.program_read);
    }
}
