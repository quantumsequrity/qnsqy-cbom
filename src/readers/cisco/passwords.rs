//! Passwords in the settings of a Cisco device, and how the device keeps them.
//!
//! The sources: Cisco, "Protecting Secrets on Cisco Network Devices", which has
//! a table of the types; "Cisco IOS Security Command Reference", on `enable
//! password`, `enable secret` and `username`; "User Security Configuration
//! Guide", on the marks of the types and on what is kept in the clear; "AAA
//! password types" of IOS XR; the notice of Cisco on type 4 (18 March 2013).
//!
//! Of a password nothing is looked at but the mark in front of a hash.

use crate::model::{AlgorithmSpec, Family, HashAlg, ProtocolType};
use crate::readers::network::{self, Setting};

const NOT_RECOGNISED: &str = "cisco.passwordType.notRecognised";

/// Whether a line begins with this text, in any case of the letters.
fn begins(line: &str, word: &str) -> bool {
    line.get(..word.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(word))
}

/// Whether a text is the configuration of a device, by the name of its file or
/// because it names the device and has an interface or a line for signing in.
/// FRRouting and Quagga share many commands and have types of their own; they
/// say who they are.
pub(super) fn is_device(text: &str, by_name: bool) -> bool {
    let (mut named, mut parts) = (by_name, by_name);
    for line in text.lines() {
        let others = ["frr ", "! zebra ", "! -*- "];
        if others.iter().any(|word| begins(line, word)) {
            return false;
        }
        named |= begins(line, "hostname ");
        parts |= begins(line, "interface ") || begins(line, "line ");
    }
    named && parts
}

/// The lines that are the text of a banner, each time the first and the last
/// one: `banner motd ^C`, the text, and `^C` behind it. Another sign can stand
/// in the place of `^C`. An ASA has none: each line of its text begins with
/// the command.
pub(super) fn banners(text: &str) -> Vec<(u32, u32)> {
    let mut found = Vec::new();
    let mut open: Option<(u32, &str)> = None;
    for (number, line) in (1u32..).zip(text.lines()) {
        if begins(line, "asa version ") || begins(line, "pix version ") {
            return Vec::new();
        }
        if begins(line, "banner ") {
            let word = line.split_ascii_whitespace().nth(2).unwrap_or_default();
            let end = if word.starts_with("^C") {
                2
            } else {
                let sign = |c: char| c.is_ascii_punctuation() || c.is_ascii_control();
                usize::from(word.starts_with(sign))
            };
            let behind = line.find(word).and_then(|at| line.get(at + end..));
            open = word
                .get(..end)
                .filter(|sign| !sign.is_empty() && !behind.unwrap_or_default().contains(sign))
                .map(|sign| (number.saturating_add(1), sign));
        } else if let Some((first, sign)) = open {
            let goes_on = ["interface ", "line ", "crypto ", "router "];
            if line.contains(sign) {
                found.push((first, number));
                open = None;
            } else if sign != "^C" && goes_on.iter().any(|word| begins(line, word)) {
                // A device without such signs goes on with its settings.
                open = None;
            }
        }
    }
    found
}

/// Where a line of the file stands.
#[derive(Default)]
pub(super) struct Place {
    /// The file is the configuration of a device.
    device: bool,
    block: Block,
    /// A line of the block stood further in.
    indented: bool,
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum Block {
    #[default]
    Other,
    /// `line con 0`, `line vty 0 4`
    Line,
    /// `username NAME` alone, as IOS XR writes a user
    User,
}

impl Place {
    pub(super) fn new(device: bool) -> Self {
        Self {
            device,
            ..Self::default()
        }
    }

    /// Goes on to the next line. A block ends with the first line that does not
    /// stand further in. Where nothing does, a password right below the first
    /// line of a block belongs to it.
    pub(super) fn enter(&mut self, raw: &str) {
        let words: Vec<&str> = raw.split_ascii_whitespace().take(8).collect();
        let is = |word: &str, own: &str| word.eq_ignore_ascii_case(own);
        self.block = match words.as_slice() {
            [] => return,
            _ if raw.starts_with([' ', '\t']) => {
                self.indented = true;
                return;
            }
            [first, ..] if !self.indented && (is(first, "password") || is(first, "secret")) => {
                return;
            }
            [first, _] if is(first, "username") => Block::User,
            [first, rest @ ..] if is(first, "line") && is_line(rest, self.device) => Block::Line,
            _ => Block::Other,
        };
        self.indented = false;
    }
}

/// Whether the words behind `line` name one: a kind and numbers, or numbers
/// alone. A sentence has other words.
fn is_line(words: &[&str], device: bool) -> bool {
    let is = |word: &str, kinds: &[&str]| kinds.iter().any(|own| word.eq_ignore_ascii_case(own));
    let number = |word: &&str| word.bytes().all(|b| b.is_ascii_digit() || b == b'/');
    match words {
        [] => false,
        [kind, rest @ ..] if is(kind, &["con", "console", "vty", "aux", "tty"]) => {
            rest.iter().all(number)
        }
        [kind, ..] => device && (is(kind, &["default", "template"]) || words.iter().all(number)),
    }
}

/// The password that a line sets. The words are in small letters.
pub(super) fn read(line: u32, words: &[&str], place: &Place) -> Option<Setting> {
    // Without a number a text is a password only where it cannot be a word of
    // a sentence: "Enable password protection" has the same form.
    let mut clear = place.device;
    let (word, behind) = match words {
        ["neighbor", _, "password", behind @ ..] if !behind.is_empty() => {
            // It goes into the MD5 option of TCP (RFC 2385).
            let mut s = Setting::new("Cisco routing authentication", ProtocolType::Other, line);
            s.algorithm(line, "authentication", HashAlg::Md5.spec());
            kept(&mut s, line, "password", behind, clear);
            return Some(s);
        }
        ["username", _, options @ ..] | ["enable", options @ ..] => {
            // A command behind `autocommand` goes up to the end of the line.
            let own = options.split(|word| *word == "autocommand").next()?;
            let at = own
                .iter()
                .position(|word| matches!(*word, "password" | "secret"))?;
            (*own.get(at)?, own.get(at + 1..)?)
        }
        ["passwd", behind @ ..] => ("password", behind),
        ["password-policy", _, word @ "password", behind @ ..] if place.block == Block::User => {
            (*word, behind)
        }
        [word @ ("password" | "secret"), behind @ ..] => {
            clear = match place.block {
                Block::Line => true,
                Block::User => place.device,
                // `password encryption aes`, and the passwords of other blocks
                Block::Other => false,
            };
            if !(clear || place.device || in_form(behind)) {
                return None;
            }
            (*word, behind)
        }
        _ => return None,
    };
    let mut s = Setting::new("Cisco credential storage", ProtocolType::Other, line);
    kept(&mut s, line, word, behind, clear).then_some(s)
}

/// The mark in front of a hash: `1` in `$1$`.
fn mark(text: &str) -> &str {
    text.strip_prefix('$')
        .and_then(|text| text.split_once('$'))
        .map_or("", |(mark, _)| mark)
}

/// One digit, or the 10 of IOS XR. `password 123 TEXT` is a password with a
/// blank in it.
fn is_type(word: &str) -> bool {
    word == "10" || (word.len() == 1 && word.bytes().all(|b| b.is_ascii_digit()))
}

/// Whether a file for other people has something in the place of a password:
/// `*****` or `<removed>`.
fn masked(text: &str) -> bool {
    text.starts_with('<') || text.bytes().all(|b| b == b'*')
}

/// Whether a template has the name of a value there.
fn variable(text: &str) -> bool {
    ["{{", "{%", "${", "$("]
        .iter()
        .any(|sign| text.starts_with(sign))
}

/// Whether a text can be a word of a sentence.
fn is_word(text: &str) -> bool {
    let word = text.trim_end_matches(|sign: char| sign.is_ascii_punctuation());
    !word.is_empty() && word.bytes().all(|b| b.is_ascii_alphabetic())
}

/// Whether a text has the form of type 7: two hexadecimal digits for each
/// character.
fn in_pairs(text: &str) -> bool {
    text.len() >= 4 && text.len().is_multiple_of(2) && text.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Whether a number and a text have the form of a stored password. The words
/// of "password 8 characters long" do not.
fn in_form(words: &[&str]) -> bool {
    match words {
        ["0", _] => true,
        ["7" | "encrypted", text, ..] => in_pairs(text),
        [number, text, ..] => matches!(
            (*number, mark(text)),
            ("5", "1" | "5")
                | ("8", "8" | "nx-pbkdf2")
                | ("9", "9" | "14" | "nx-scrypt")
                | ("10", "6")
        ),
        _ => false,
    }
}

/// Notes how the words behind `password` or `secret` keep it, and says whether
/// a password stands there at all. With `clear` a text without a number is one.
fn kept(s: &mut Setting, line: u32, word: &str, words: &[&str], clear: bool) -> bool {
    let words = match words {
        ["level", _, rest @ ..] => rest,
        _ => words,
    };
    match words {
        [] => return false,
        [number, behind @ ..] if is_type(number) => {
            let text = behind.first();
            // "Username and password 8 characters long" has the same form.
            let sentence = !clear && word == "password" && *number != "0";
            if sentence && text.is_none_or(|text| is_word(text)) {
                return false;
            }
            match text {
                Some(text) => return stored(s, line, (number, text), word, clear),
                None => s.unknown(NOT_RECOGNISED),
            }
        }
        // An ASA has these words behind the text.
        [text, way @ ("encrypted" | "pbkdf2"), ..]
        | [text, "level", _, way @ ("encrypted" | "pbkdf2"), ..]
            if clear || text.starts_with('$') || text.len() == 16 || masked(text) =>
        {
            stored_by_asa(s, line, text, way);
        }
        // IOS XR has them in front, for 7 and 0.
        ["encrypted", text, ..] if word == "password" && (clear || in_pairs(text)) => {
            return stored(s, line, ("7", text), word, clear);
        }
        _ if !clear => return false,
        ["clear", text, ..] => return stored(s, line, ("0", text), word, clear),
        // The hash of an ASA for MS-CHAP, and the words of other systems with
        // the same commands
        [_, "nt-encrypted" | "mschap", ..]
        | ["encrypted" | "md5" | "sha256" | "sha512" | "8a", _, ..] => s.unknown(NOT_RECOGNISED),
        [text, ..] if masked(text) => return false,
        // A hash without the number of its type
        [text, ..] if !mark(text).is_empty() => s.unknown(NOT_RECOGNISED),
        [text, ..] => return stored(s, line, ("0", text), word, clear),
    }
    true
}

/// What the number of a type says of how a password is stored, together with
/// the mark in front of the text. Where the two do not fit, nothing is said of
/// the kind.
fn stored(
    s: &mut Setting,
    line: u32,
    (number, text): (&str, &str),
    word: &str,
    clear: bool,
) -> bool {
    // NX-OS has `!` in the place of the hash for a user without a password, and
    // no hash looks like it.
    if (number, text) == ("5", "!") || (number == "0" && variable(text)) {
        return false;
    }
    // `secret` has the types 5, 8, 9 and 10 with one mark each in IOS and in
    // IOS XR, so that the number says enough. `password 8 TEXT` is no command of
    // these two: NX-OS has a mark of its own there, and FRRouting has crypt(3).
    let secret = word == "secret";
    let sure = secret || (clear && masked(text));
    let mark = match (number, mark(text)) {
        ("5", "") if secret => "1",
        ("8", "") if sure => "8",
        ("9", "") if sure => "9",
        ("10", "") if secret => "6",
        (_, mark) => mark,
    };
    let of = AlgorithmSpec::new;
    let (role, spec, how) = match (number, mark) {
        ("0", _) => ("", None, "in the clear"),
        ("7", "") => (
            "",
            None,
            "hidden with a key that is known to everyone: anyone can undo it",
        ),
        ("4", "") => {
            s.note("passwordHash.lowestCost", "1");
            (
                "passwordHash",
                Some(HashAlg::Sha256.spec()),
                "SHA-256 without a salt, one round",
            )
        }
        ("5", "1") => ("passwordHash", Some(of(Family::Md5Crypt)), "MD5 crypt"),
        // The type 5 of NX-OS
        ("5", "5") => (
            "passwordHash",
            Some(of(Family::Sha256Crypt)),
            "SHA-256 crypt",
        ),
        ("5", "") => {
            s.unknown(NOT_RECOGNISED);
            ("", None, "a hash whose kind is not stated")
        }
        ("6", "") => (
            "encryption",
            Some(of(Family::Aes).bits(128)),
            "encrypted, so that the device can get the password back",
        ),
        ("8", "8" | "nx-pbkdf2") => (
            "passwordHash",
            Some(of(Family::Pbkdf2).with_digest(HashAlg::Sha256)),
            "PBKDF2",
        ),
        // Cisco calls it strong: each try costs a scrypt too.
        ("9", "14") => (
            "passwordHash",
            Some(of(Family::Scrypt)),
            "scrypt over an older hash with MD5",
        ),
        ("9", "9" | "nx-scrypt") => ("passwordHash", Some(of(Family::Scrypt)), "scrypt"),
        // One page of Cisco calls it a hash with SHA-512, another one PBKDF2.
        ("10", "6") => (
            "passwordHash",
            Some(HashAlg::Sha512.spec()),
            "SHA-512, many rounds",
        ),
        _ => {
            s.unknown(NOT_RECOGNISED);
            return true;
        }
    };
    s.note("cisco.passwordType", number);
    s.note("cisco.passwordStorage", how);
    if let Some(spec) = spec {
        s.algorithm(line, role, spec);
    }
    true
}

/// The words `encrypted` and `pbkdf2` behind a password of an ASA: a hash that
/// is made with MD5, and PBKDF2 (release notes of Cisco ASA 9.7, on local
/// user names and the enable password). The text of PBKDF2 begins with its
/// hash function and its rounds (`$sha512$5000$`), and nothing else of it is
/// looked at.
fn stored_by_asa(s: &mut Setting, line: u32, text: &str, way: &str) {
    s.note("cisco.passwordType", way);
    if way == "encrypted" {
        s.algorithm(line, "passwordHash", HashAlg::Md5.spec());
        return;
    }
    let mut spec = AlgorithmSpec::new(Family::Pbkdf2);
    let mut parts = text.strip_prefix('$').unwrap_or_default().split('$');
    if let Some(digest) = parts.next().and_then(network::digest) {
        spec = spec.with_digest(digest);
        if let Some(rounds) = parts.next().and_then(|rounds| rounds.parse::<u32>().ok()) {
            s.note("passwordHash.lowestCost", rounds.to_string());
        }
    }
    s.algorithm(line, "passwordHash", spec);
}

#[cfg(test)]
mod tests {
    use crate::model::{Family, Found, Inventory, Severity};
    use crate::readers::network::{at, scan};

    /// What is said of each stored password: its line, its type, how it is
    /// kept (`?` where that is not recognised), and its weak points.
    fn said(found: Found) -> Vec<String> {
        let mut inventory = Inventory::new(100);
        inventory.absorb(found);
        inventory.finish();
        crate::assess::assess(&mut inventory);
        let mut all = Vec::new();
        for entry in inventory.assets().filter(|a| a.name.starts_with("Cisco ")) {
            let of = |name: &str| entry.properties.get(name).map(String::as_str);
            let mut words: Vec<&str> = Vec::new();
            words.extend(of("cisco.passwordType"));
            words.extend(of("cisco.passwordStorage"));
            words.extend(of(super::NOT_RECOGNISED).map(|_| "?"));
            let findings = inventory.findings.iter();
            let own = findings.filter(|f| f.asset == entry.bom_ref && f.rule.starts_with("weak"));
            let mut rules: Vec<&str> = own.map(|f| f.rule).collect();
            rules.sort_unstable();
            let line = entry.occurrences[0].line.unwrap();
            all.push((line, format!("{line}: {} {rules:?}", words.join(", "))));
        }
        all.sort();
        all.into_iter().map(|(_, entry)| entry).collect()
    }

    fn kept(name: &str, text: &str) -> Vec<String> {
        let found = scan(name, text);
        assert!(!found.partly_read, "{text}");
        said(found)
    }

    const CLEAR: &str = "0, in the clear [\"weak/password-hash\"]";
    const HIDDEN: &str =
        "7, hidden with a key that is known to everyone: anyone can undo it [\"weak/password-hash\"]";
    const MD5: &str = "5, MD5 crypt [\"weak/password-hash\"]";
    const UNKNOWN: &str = "? []";

    #[test]
    fn the_number_and_the_mark_say_how_a_password_is_kept() {
        for (line, wanted) in [
            ("username a secret 0 FILLER", CLEAR),
            ("username a password 0 FILLER", CLEAR),
            ("enable password 0 FILLER WORDS", CLEAR),
            ("username a password 7 0123456789AB", HIDDEN),
            ("enable password level 7 7 FILLER", HIDDEN),
            (
                "enable secret 4 FILLER",
                "4, SHA-256 without a salt, one round [\"weak/password-hash\"]",
            ),
            ("enable secret 5 $1$FILL$FILLER", MD5),
            ("enable password level 2 5 $1$FILLER$FILLER", MD5),
            ("username a secret 5 FILLER", MD5),
            (
                "username a password 5 $5$FILL$FILLER  role network-admin",
                "5, SHA-256 crypt []",
            ),
            (
                "username a password 6 FILLER",
                "6, encrypted, so that the device can get the password back []",
            ),
            ("enable secret 8 $8$FILL$FILLER", "8, PBKDF2 []"),
            (
                "username a password 8 $nx-pbkdf2$FILL$FILLER  role x",
                "8, PBKDF2 []",
            ),
            ("enable secret 9 $9$FILL$FILLER", "9, scrypt []"),
            (
                "enable secret 9 $14$FILL$FILLER",
                "9, scrypt over an older hash with MD5 []",
            ),
            (
                "username a password 9 $nx-scrypt$FILL$FILLER  role x",
                "9, scrypt []",
            ),
            (
                "username a secret 10 $6$FILL$FILLER",
                "10, SHA-512, many rounds []",
            ),
            // The number and the mark do not fit.
            ("username a password 5 $9$FILL$FILLER", UNKNOWN),
            ("username a password 5 $6$FILL$FILLER", UNKNOWN),
            ("username a secret 9 $1$FILL$FILLER", UNKNOWN),
            ("username a secret 8 $9$FILL$FILLER", UNKNOWN),
            ("username a password 7 $1$FILL$FILLER", UNKNOWN),
            ("enable password level 2 4 $1$FILL$FILLER", UNKNOWN),
            ("username a secret 10 $1$FILL$FILLER", UNKNOWN),
            // Without a mark: the kind of an NX-OS is open, and an IOS has no
            // such command.
            (
                "username a password 5 FILLER",
                "5, a hash whose kind is not stated, ? []",
            ),
            ("enable password 8 FILLER", UNKNOWN),
            ("username a password 9 FILLER", UNKNOWN),
            ("username a password 10 FILLER", UNKNOWN),
            // No type of these systems, and no text behind the number
            ("username a password 3 FILLER", UNKNOWN),
            ("username a secret sha512 $6$FILL$FILLER", UNKNOWN),
            (
                "username a password FILLER nt-encrypted privilege 1",
                UNKNOWN,
            ),
            ("username a password 7", UNKNOWN),
            // As an ASA writes them
            (
                "enable password FILLER encrypted",
                "encrypted [\"weak/broken-hash\"]",
            ),
            (
                "enable password FILLER level 7 encrypted",
                "encrypted [\"weak/broken-hash\"]",
            ),
            (
                "passwd FILLER encrypted",
                "encrypted [\"weak/broken-hash\"]",
            ),
            (
                "enable password $sha512$5000$FILLER==$FILLER== pbkdf2",
                "pbkdf2 []",
            ),
            ("username a password ***** pbkdf2 privilege 15", "pbkdf2 []"),
        ] {
            let found = kept("running-config", &format!("{line}\n"));
            assert_eq!(found, [format!("1: {wanted}")], "{line}");
            // In capital letters, with tabs and further in it is the same.
            let other = line.replace(' ', " \t ").replace("password", "PASSWORD");
            let found = kept("running-config", &format!("!\n {other}\r\n"));
            assert_eq!(found, [format!("2: {wanted}")], "{other}");
        }
    }

    #[test]
    fn a_password_without_a_number_is_in_the_clear() {
        for line in [
            "enable password FILLER",
            "enable password level 7 FILLER",
            "enable secret FILLER",
            "enable algorithm-type scrypt secret FILLER",
            "username a password FILLER",
            "username a privilege 15 secret FILLER WORDS",
            "username a one-time password FILLER",
            "username password password FILLER",
            // A type is one digit.
            "username a password 123 FILLER",
            "username a password 98 FILLER",
            "username a password clear FILLER",
            "passwd FILLER",
        ] {
            let wanted = [format!("1: {CLEAR}")];
            let found = kept("running-config", &format!("{line}\n"));
            assert_eq!(found, wanted, "{line}");
        }
        let hidden = [format!("1: {HIDDEN}")];
        let line = "username a password encrypted 0123456789AB\n";
        assert_eq!(kept("a.ios", line), hidden);
        // Without its number a hash is not judged.
        for line in [
            "enable secret $1$FILL$FILLER",
            "username a secret $9$FILL$FILLER",
        ] {
            let wanted = [format!("1: {UNKNOWN}")];
            let found = kept("running-config", &format!("{line}\n"));
            assert_eq!(found, wanted, "{line}");
        }
    }

    #[test]
    fn lines_that_set_no_password_give_nothing() {
        for line in [
            "!enable password FILLER",
            " ! enable password 7 0123456789AB",
            "no enable password FILLER",
            "no username a password 0 FILLER",
            "username a nopassword noescape autocommand show password FILLER",
            "username a privilege 15",
            "username a password 5 !  role network-admin",
            "enable last-resort password",
            "password encryption aes",
            "password strength-check",
            "service password-encryption",
            // Not in this file, or the name of a value
            "enable password *****",
            "username a password <removed>",
            "enable secret {{ secret }}",
            "enable secret 0 ${SECRET}",
            // The passwords of other blocks are not looked at.
            "crypto pki trustpoint a\n password FILLER",
        ] {
            let found = scan("running-config", &format!("{line}\n"));
            assert!(found.assets.is_empty(), "{line}: {:?}", found.assets);
        }
        // Where the number stands, it says the type.
        let without_the_text = "enable secret 9 <removed>\nusername a password 7 *****\n";
        assert_eq!(
            kept("running-config", without_the_text),
            ["1: 9, scrypt []".to_string(), format!("2: {HIDDEN}")]
        );
    }

    #[test]
    fn a_password_in_the_block_of_a_user_or_of_a_line_is_read() {
        let sha = "10, SHA-512, many rounds []";
        for (text, wanted) in [
            (
                "username a\n group b\n password 7 0123456789AB\n secret 10 $6$FILL$FILLER\n!\n",
                vec![format!("3: {HIDDEN}"), format!("4: {sha}")],
            ),
            (
                "username a\n password-policy b password 7 0123456789AB\n",
                vec![format!("2: {HIDDEN}")],
            ),
            (
                "username a\n secret 0 enc-type 10 FILLER\n",
                vec![format!("2: {CLEAR}")],
            ),
            (
                "line con 0\n password FILLER\n login\n",
                vec![format!("2: {CLEAR}")],
            ),
            (
                "line vty 0 4\n\texec-timeout 5\n\n\tpassword 0 FILLER WORDS\n",
                vec![format!("4: {CLEAR}")],
            ),
            (
                "LINE VTY 0 4\n password 7 0123456789AB extra\n",
                vec![format!("2: {HIDDEN}")],
            ),
            (
                "line 1 8\n password 123 FILLER\n",
                vec![format!("2: {CLEAR}")],
            ),
            ("line vty 0 4\n password <removed>\n", vec![]),
            // Without any indentation
            (
                "line con 0\npassword FILLER\nlogin\n",
                vec![format!("2: {CLEAR}")],
            ),
            // The block has ended.
            ("line con 0\n login\npassword FILLER\n", vec![]),
            ("line con 0\n login\n!\npassword FILLER\n", vec![]),
            ("line con 0\nlogin\npassword FILLER\n", vec![]),
            // Another block, with the number or the word of its type
            (
                "parser view a\n secret 5 $1$FILL$FILLER\n",
                vec![format!("2: {MD5}")],
            ),
            (
                "crypto pki trustpoint a\n password 7 0123456789AB\n",
                vec![format!("2: {HIDDEN}")],
            ),
            (
                "router bgp 1\n neighbor 192.0.2.1\n  password encrypted 0123456789AB\n",
                vec![format!("3: {HIDDEN}")],
            ),
        ] {
            assert_eq!(kept("running-config", text), wanted, "{text}");
        }
        // The password of a neighbor is kept in the same ways.
        for (behind, wanted) in [("FILLER", CLEAR), ("7 0123456789AB", HIDDEN)] {
            let text = format!("router bgp 1\n neighbor 192.0.2.1 password {behind}\n");
            let found = scan("running-config", &text);
            assert!(at(&found, 2, Family::Md5));
            let wanted = wanted.replace('[', "[\"weak/broken-hash\", ");
            assert_eq!(said(found), [format!("2: {wanted}")], "{text}");
        }
    }

    /// In a file whose name says nothing, the words of a sentence are not taken
    /// for a password.
    #[test]
    fn only_the_configuration_of_a_device_has_passwords_without_a_number() {
        let sentences = "Enable password protection for all users.\n\
            Enable password is encrypted\nEnable password 8 characters\n\
            Username and password are required.\nUsername and password 7 days\n\
            Password 8 characters long or more\nPassword 7 characters\n\
            Secret 5 of the list\nPassword needed\nusername b\n password c\n\
            Line 5 of the file\n password needed\nLine 12\n password needed\n\
            Line console is open\n password needed\n";
        for name in ["notes.txt", "a.conf", "README"] {
            let found = scan(name, sentences);
            assert!(found.assets.is_empty(), "{name}: {:?}", found.assets);
        }
        let lines = "enable password FILLER\nline vty 0 4\n password FILLER\n\
            username a\n secret 10 $6$FILL$FILLER\n password 7 0123456789AB\n";
        // A line for signing in says enough of itself, and a number with a mark
        // does so too.
        let part = [
            format!("3: {CLEAR}"),
            "5: 10, SHA-512, many rounds []".to_string(),
            format!("6: {HIDDEN}"),
        ];
        assert_eq!(kept("router.cfg", lines), part);
        // The name of the device and one of its parts say what the file is.
        for (name, head) in [
            ("router.cfg", "hostname r1"),
            ("r1-confg", "Hostname r1"),
            ("backup.txt", "HOSTNAME r1"),
        ] {
            let text = format!("{lines}!\n{head}\ninterface GigabitEthernet0/0\n");
            let whole = [vec![format!("1: {CLEAR}")], part.to_vec()].concat();
            assert_eq!(kept(name, &text), whole, "{name}");
        }
        // FRRouting and Quagga: their type 8 is crypt(3).
        for (name, first) in [
            ("frr.conf", "frr version 8.1"),
            ("running-config", "frr defaults traditional"),
            ("zebra.conf", "! Zebra configuration saved from vty"),
            ("ripd.conf", "! -*- rip -*-"),
        ] {
            let text = format!(
                "{first}\nhostname r1\npassword 8 FILLER.9/x\nenable password 8 FILLER.9/x\n\
                 enable password FILLER\ninterface eth0\nline vty\n"
            );
            assert_eq!(kept(name, &text), [format!("4: {UNKNOWN}")], "{name}");
        }
    }

    #[test]
    fn the_text_of_a_banner_is_no_setting() {
        let prose = "Username and password are checked.\nenable password FILLER\nip ssh version 1";
        let behind = "enable password FILLER\n";
        for (open, close) in [
            ("^C", "^C"),
            ("^CWelcome", "Bye ^C"),
            ("\u{3}", "\u{3}"),
            ("#", "#"),
            ("@ Hello", "Bye@"),
        ] {
            let text = format!("banner motd {open}\n{prose}\n{close}\n{behind}");
            let found = kept("running-config", &text);
            assert_eq!(found, [format!("6: {CLEAR}")], "{text}");
        }
        for text in [
            // On one line, and a sign that does not come again
            format!("banner motd ^CWelcome^C\n{behind}!^C\n"),
            format!("banner motd # Welcome #\n{behind}banner exec #\n"),
            format!("banner motd ^C\n{behind}"),
            // An ASA has no such sign.
            format!("banner motd Welcome\n{behind}"),
            format!("banner motd # Welcome\n{behind}interface a\n description #\n"),
            format!("banner motd # Welcome\n{behind}ASA Version 9.8(2)\nname a #\n"),
        ] {
            let found = kept("running-config", &text);
            assert_eq!(found, [format!("2: {CLEAR}")], "{text}");
        }
    }

    /// The finding says what can be done with the file, and is no more than a
    /// hint in a text that tells of such settings.
    #[test]
    fn a_password_that_can_be_read_has_a_finding_of_its_own() {
        let text =
            "enable password FILLER\nenable secret 4 FILLER\nusername a password 7 0123456789AB\n";
        for (name, severity) in [
            ("running-config", Severity::High),
            ("usr/share/doc/a/running-config", Severity::Medium),
        ] {
            let mut inventory = Inventory::new(100);
            inventory.absorb(scan(name, text));
            inventory.finish();
            crate::assess::assess(&mut inventory);
            let findings = inventory.findings.iter();
            let mut own: Vec<_> = findings
                .filter(|f| f.rule == "weak/password-hash")
                .map(|f| (f.location.as_ref().unwrap().line, f.cwe, f.severity))
                .collect();
            own.sort();
            assert_eq!(
                own,
                [
                    (Some(1), Some(256), severity),
                    (Some(2), Some(916), severity),
                    (Some(3), Some(261), severity),
                ],
                "{name}"
            );
        }
    }

    /// A file of more than 4 MB is read when its first lines are those of a
    /// device, and one that is not read as a whole is said to be cut.
    #[test]
    fn a_long_file_is_read_to_its_end_or_said_to_be_cut() {
        let long = format!(" description {}\n", "a".repeat(50_000)).repeat(100);
        let head = "hostname r1\ninterface a\n";
        let text = format!("{head}{long}!\nenable password FILLER\n");
        assert_eq!(kept("router.cfg", &text), [format!("104: {CLEAR}")]);
        let too_long = "a".repeat(70_000);
        for (line, said) in [
            ("enable secret FILLER", true),
            ("Line VTY 0 4", true),
            ("a line that no device has", false),
        ] {
            let found = scan("router.cfg", &format!("{line}\n! {too_long}\n"));
            assert_eq!(found.partly_read, said, "{line}");
            assert!(found.assets.is_empty());
        }
    }

    #[test]
    fn no_file_takes_long() {
        let begin = crate::worktime::used();
        for text in [
            "banner motd ^C\n".repeat(90_000),
            "banner motd #\na\n".repeat(90_000),
            "line con 0\n password\n".repeat(90_000),
            "username a password 0 FILLER\n".repeat(60_000),
            "username ".repeat(6_000),
        ] {
            let _ = scan("running-config", &text);
        }
        let used = crate::worktime::used() - begin;
        assert!(used.as_secs() < 60, "{used:?}");
    }
}
