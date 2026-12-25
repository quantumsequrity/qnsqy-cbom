//! The instructions of compiled Java, written by hand, and what is said of the
//! calls among them. The forms are those that the compiler of Java 27 makes.

use super::tests::{limits, read_as, said, Java, ONE};
use crate::readers::Found;

const DIGEST: &str = "java/security/MessageDigest";
const WITH_PROVIDER: &str = "(Ljava/lang/String;Ljava/security/Provider;)Ljava/lang/Object;";

/// The bytes of some instructions, written as numbers in hexadecimal. A name
/// among them stands for the number of a constant.
fn written(code: &str, names: &[(&str, u64)]) -> Vec<u8> {
    let mut out = Vec::new();
    for word in code.split_whitespace() {
        match names.iter().find(|(name, _)| *name == word) {
            Some((_, index)) => out.extend((*index as u16).to_be_bytes()),
            None => out.extend(
                (0..word.len())
                    .step_by(2)
                    .map(|at| u8::from_str_radix(&word[at..at + 2], 16).unwrap()),
            ),
        }
    }
    out
}

/// A class with such code. Three texts, `OLD`, `NEW` and `OTHER`, are among
/// its constants.
fn class(code: &str, handlers: &[u64]) -> Vec<u8> {
    let own = "com/example/Own";
    let mut java = Java::new();
    let names = [
        ("OLD", java.string("MD5")),
        ("NEW", java.string("SHA-256")),
        ("OTHER", java.string("SHA-1")),
        ("GET", java.method(DIGEST, "getInstance", ONE)),
        ("GET2", java.method(DIGEST, "getInstance", WITH_PROVIDER)),
        (
            "PROVIDER",
            java.member(9, own, "provider", "Ljava/security/Provider;"),
        ),
        ("SIZE", java.member(9, own, "size", "J")),
        ("CLASS", java.class("com/example/Mine")),
        (
            "MAKE",
            java.method("com/example/Mine", "<init>", "(J[[JLjava/lang/String;)V"),
        ),
        ("READ", java.method(own, "read", "()Ljava/lang/String;")),
    ];
    java.code = written(code, &names);
    java.handlers = handlers.to_vec();
    java.bytes(own)
}

/// The entries in short: an algorithm that a call is given by its name, one
/// that is only named with brackets, and `?` for one that is chosen at run
/// time.
fn short(found: &Found) -> Vec<String> {
    let mut out: Vec<String> = said(found)
        .iter()
        .map(|line| {
            let line = line.strip_prefix("crypto/program/").unwrap();
            let (name, how) = line.split_once(": ").unwrap();
            if name == "unknown-chosen-at-run-time" {
                assert!(how.contains("MessageDigest.getInstance"), "{how}");
                "?".to_string()
            } else if how.starts_with("is only named") {
                format!("({name})")
            } else {
                assert!(how.contains("MessageDigest.getInstance(\""), "{how}");
                name.to_string()
            }
        })
        .collect();
    out.sort();
    out
}

#[test]
fn every_way_to_a_call_says_what_it_is_given() {
    const OPEN: &[&str] = &["(md5)", "(sha-1)", "(sha-256)", "?"];
    for (what, code, handlers, expected) in [
        ("a text", "13 OLD B8 GET 57 B1", &[][..], &["md5"][..]),
        (
            "one of two texts, by a condition",
            "1B 99 0009 13 OLD A7 0006 13 NEW B8 GET 57 B1",
            &[],
            &["md5", "sha-256"],
        ),
        (
            "an argument, and a text when it is null",
            "2B C6 0007 2B A7 0006 13 OLD B8 GET 57 B1",
            &[],
            &["(sha-1)", "(sha-256)", "?", "md5"],
        ),
        (
            "one of three, by a switch with a table",
            "1B AA 0000 00000023 00000001 00000002 00000017 0000001D \
             13 OLD A7 000C 13 OTHER A7 0006 13 NEW B8 GET 57 B1",
            &[],
            &["md5", "sha-1", "sha-256"],
        ),
        (
            "one of three, by a switch with a list",
            "1B AB 0000 00000027 00000002 00000005 0000001B 00000500 00000021 \
             13 OLD A7 000C 13 OTHER A7 0006 13 NEW B8 GET 57 B1",
            &[],
            &["md5", "sha-1", "sha-256"],
        ),
        ("a variable", "13 OLD 4C 2B B8 GET 57 B1", &[], &["md5"]),
        (
            "a variable with a number of its own byte",
            "13 OLD 3A 09 19 09 B8 GET 57 B1",
            &[],
            &["md5"],
        ),
        (
            "a variable with a number above 255",
            "13 OLD C4 3A 012C C4 19 012C B8 GET 57 B1",
            &[],
            &["md5"],
        ),
        (
            "a variable that is written again",
            "13 OLD 4C 13 NEW 4C 2B B8 GET 57 B1",
            &[],
            &["sha-256"],
        ),
        (
            "a variable that a loop changes",
            "13 OLD 4C 2B B8 GET 57 13 NEW 4C 1C 9A FFF6 B1",
            &[],
            &["md5", "sha-256"],
        ),
        (
            "a variable whose place a long number took",
            "13 OLD 4C 09 3F 2B B8 GET 57 B1",
            &[],
            OPEN,
        ),
        ("an argument", "2B B8 GET 57 B1", &[], OPEN),
        (
            "the result of another method",
            "B8 READ B8 GET 57 B1",
            &[],
            OPEN,
        ),
        (
            "a provider that is made for the call",
            "13 OLD BB CLASS 59 09 01 01 B7 MAKE B8 GET2 57 B1",
            &[],
            &["md5"],
        ),
        (
            "a provider from a field of the object",
            "13 OLD 2A B4 PROVIDER B8 GET2 57 B1",
            &[],
            &["md5"],
        ),
        (
            "a provider from a field of the class",
            "13 OLD B2 PROVIDER B8 GET2 57 B1",
            &[],
            &["md5"],
        ),
        (
            "numbers of two places beside the call",
            "B2 SIZE 2B B2 SIZE B5 SIZE 13 OLD B8 GET 57 58 B1",
            &[],
            &["md5"],
        ),
        (
            "a text that is said to be one",
            "13 OLD C0 CLASS B8 GET 57 B1",
            &[],
            &["md5"],
        ),
        (
            "changed places",
            "13 OLD 2B 5F B8 GET 57 57 B1",
            &[],
            &["md5"],
        ),
        ("a copy", "13 OLD 59 4C B8 GET 57 B1", &[], &["md5"]),
        (
            "a copy below one value",
            "2B 13 OLD 5A 57 57 B8 GET 57 B1",
            &[],
            &["md5"],
        ),
        (
            "a copy below two values",
            "2B 2B 13 OLD 5B 57 57 57 B8 GET 57 B1",
            &[],
            &["md5"],
        ),
        (
            "a copy of two values",
            "13 OLD 2B 5C 57 B8 GET 57 57 57 B1",
            &[],
            &["md5"],
        ),
        (
            "a copy of two values below one",
            "2C 13 OLD 2B 5D 57 57 57 57 B8 GET 57 B1",
            &[],
            &["md5"],
        ),
        (
            "a copy of two values below two",
            "2C 2C 13 OLD 2B 5E 57 57 57 57 57 B8 GET 57 B1",
            &[],
            &["md5"],
        ),
        (
            "a text when reading fails",
            "B8 READ 4C A7 0008 57 13 OLD 4C 2B B8 GET 57 B1",
            &[7],
            &["(sha-1)", "(sha-256)", "?", "md5"],
        ),
        (
            "a variable from before, behind an exception",
            "13 OLD 4C B8 READ 57 B1 57 2B B8 GET 57 B1",
            &[9],
            OPEN,
        ),
        (
            "inside of a subroutine of old Java",
            "13 OLD 4C A8 0004 B1 4D 2B B8 GET 57 A9 02",
            &[],
            &["md5"],
        ),
        (
            "behind a subroutine of old Java",
            "13 OLD 4C A8 0009 2B B8 GET 57 B1 4D A9 02",
            &[],
            OPEN,
        ),
        (
            "wide jumps",
            "1B 99 000B 13 OLD C8 00000008 13 NEW B8 GET 57 B1",
            &[],
            &["md5", "sha-256"],
        ),
        (
            "code that nothing leads to",
            "13 OLD B8 GET 57 B1 2B B8 GET 57 B1",
            &[],
            &["md5"],
        ),
        (
            "a number that looks like the call",
            "13 NEW B8 GET 57 C4 84 00B8 GET B1",
            &[],
            &["sha-256"],
        ),
    ] {
        let found = read_as("Own.class", class(code, handlers), &limits(false));
        assert_eq!(short(&found), expected, "{what}");
        assert!(!found.partly_read, "{what}");
    }
}

#[test]
fn only_the_code_of_a_method_holds_calls() {
    let cipher = "javax/crypto/Cipher";
    let expected =
        ["crypto/program/aes-gcm: can call it: names Cipher.getInstance(\"AES/GCM/NoPadding\")"];
    // The bytes of the call stand again in the table of lines, as the
    // instruction 184 and a line, and in what a tool for debugging left.
    let mut java = Java::new();
    let method = java.call(cipher, ONE, Some("AES/GCM/NoPadding"), &[]) as u16;
    let [high, low] = method.to_be_bytes();
    java.lines = vec![0, 1, 0, 0xB8, high, low];
    java.extra = vec![0xB8, high, low];
    let found = read_as("Own.class", java.bytes("com/example/Own"), &limits(false));
    assert_eq!(said(&found), expected);
    assert!(!found.partly_read);
    // A class that only names the method, without one of its own.
    let mut java = Java::new();
    let method = java.method(cipher, "getInstance", ONE) as u16;
    let [high, low] = method.to_be_bytes();
    java.extra = vec![0xB8, high, low];
    let found = read_as("Own.class", java.bytes("com/example/Own"), &limits(false));
    assert!(found.is_empty() && !found.partly_read, "{:?}", said(&found));
    // The same bytes as an instruction are a call.
    java.extra.clear();
    java.code = vec![0x2B, 0xB8, high, low, 0x57, 0xB1];
    let found = read_as("Own.class", java.bytes("com/example/Own"), &limits(false));
    assert_eq!(
        said(&found),
        ["crypto/program/unknown-chosen-at-run-time: can call Cipher.getInstance; the algorithm \
          is given at run time"]
    );
}

#[test]
fn a_method_that_is_handed_on_is_given_its_name_at_run_time() {
    for (class, name, expected) in [
        (
            DIGEST,
            "getInstance",
            &[
                "crypto/program/unknown-chosen-at-run-time: can call MessageDigest.getInstance; \
               the algorithm is given at run time",
            ][..],
        ),
        (
            "org/apache/commons/codec/digest/DigestUtils",
            "md5Hex",
            &["crypto/program/md5: can call it: names DigestUtils.md5Hex"],
        ),
        (DIGEST, "isEqual", &[]),
        ("java/util/Calendar", "getInstance", &[]),
    ] {
        let mut java = Java::new();
        let method = java.method(class, name, ONE);
        java.handle(method);
        java.code = vec![0xB1];
        let found = read_as("Own.class", java.bytes("com/example/Own"), &limits(false));
        assert_eq!(said(&found), expected, "{class}.{name}");
        assert!(!found.partly_read);
    }
}

#[test]
fn a_class_that_does_not_end_where_it_says_is_read_in_part() {
    // One that states 254 constants and has none.
    let few = [0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 52, 0, 254];
    let found = read_as("Own.class", few.to_vec(), &limits(false));
    assert!(found.partly_read && found.is_empty());
    // One without a word of cryptography, cut off anywhere and whole.
    let mut java = Java::new();
    java.call("java/util/Calendar", ONE, Some("a text"), &[]);
    let plain = java.bytes("com/example/Own");
    for length in 8..=plain.len() {
        let found = read_as("Own.class", plain[..length].to_vec(), &limits(false));
        assert!(found.is_empty(), "{length}");
        assert_eq!(found.partly_read, length < plain.len(), "{length}");
    }
    // Cut off behind its call, the call is known.
    let whole = class("13 OLD B8 GET 57 13 NEW B8 GET 57 B1", &[]);
    let call = whole
        .windows(2)
        .rposition(|pair| pair == [0x57, 0xB1])
        .unwrap();
    let cut = |length: usize| read_as("Own.class", whole[..length].to_vec(), &limits(false));
    assert_eq!(short(&cut(whole.len())), ["md5", "sha-256"]);
    assert!(!cut(whole.len()).partly_read);
    assert_eq!(short(&cut(call + 1)), ["md5", "sha-256"]);
    assert_eq!(short(&cut(call - 1)), ["md5"]);
    assert!(cut(call + 1).partly_read && cut(call - 1).partly_read);
    // More bytes behind the end.
    let mut longer = whole.clone();
    longer.push(0);
    let found = read_as("Own.class", longer, &limits(false));
    assert_eq!(short(&found), ["md5", "sha-256"]);
    assert!(found.partly_read);
}

#[test]
fn an_instruction_that_does_not_exist_ends_a_method_and_is_said() {
    for (what, code) in [
        ("no instruction", "13 OLD B8 GET 57 FF 13 NEW B8 GET 57 B1"),
        ("one that is cut off", "13 OLD B8 GET 57 13 00"),
        (
            "a switch with more places than there are",
            "13 OLD B8 GET 57 1B AA 00000000 00000000 7FFFFFFF 00000000",
        ),
        (
            "a switch whose last place is before its first one",
            "13 OLD B8 GET 57 1B AA 00000000 00000005 80000000 00000000",
        ),
        (
            "a list of a switch with less than nothing",
            "13 OLD B8 GET 57 1B AB 00000000 FFFFFFFF 00000000",
        ),
        (
            "an instruction that has no longer form",
            "13 OLD B8 GET 57 C4 57 0001 B1",
        ),
    ] {
        let found = read_as("Own.class", class(code, &[]), &limits(false));
        assert_eq!(short(&found), ["md5"], "{what}");
        assert!(found.partly_read, "{what}");
    }
    // Code that states another size than its eight bytes: what stands behind
    // it does not fit any more, or it is longer than code may be.
    let whole = class("13 OLD B8 GET 57 B1", &[]);
    let code = whole
        .windows(3)
        .rposition(|bytes| bytes[0] == 0x13 && bytes[1] == 0)
        .unwrap();
    for size in [0u32, 7, 9, 21, 65_536, u32::MAX] {
        let mut wrong = whole.clone();
        wrong[code - 4..code].copy_from_slice(&size.to_be_bytes());
        let found = read_as("Own.class", wrong, &limits(false));
        assert!(found.partly_read, "{size}");
    }
}

#[test]
fn a_class_that_states_much_ends_quickly() {
    let started = crate::worktime::used();
    // Very many calls, each with its text at the very beginning, and very many
    // ways to one call.
    let many = format!("2B 4D {} B1", "2C B8 GET 57 ".repeat(13_000));
    let ways = format!(
        "13 OLD 4C {} 2B B8 GET 57 B1",
        "1B 99 0005 2C 4D ".repeat(10_000)
    );
    for (what, code) in [("many calls", many), ("many ways", ways)] {
        let found = read_as("Own.class", class(&code, &[]), &limits(false));
        assert!(found.partly_read, "{what}");
    }
    assert!(
        (crate::worktime::used() - started).as_secs() < 20,
        "{:?}",
        crate::worktime::used() - started
    );
}
