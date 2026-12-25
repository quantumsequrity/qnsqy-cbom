//! Stored password hashes: `shadow` and `htpasswd` files, LDAP
//! `userPassword` values, the passwords of the boot loader GRUB and of an
//! installer, and the same forms in other text.
//!
//! A password hash says which scheme made it in its first characters
//! (`$6$` is SHA-512 crypt, `$2b$` is bcrypt, `{SSHA}` is salted SHA-1).
//! This reader counts the hashes of each scheme in a file. It reports the
//! scheme, how many there are, and the lowest cost it saw: never a user
//! name, and never a hash. In a file of passwords, a hash of a scheme that
//! is not known is counted and said to be one.
//!
//! The prefixes are those of the manual page crypt(5) of libxcrypt, of
//! RFC 2307, and of the schemes that OpenLDAP and Dovecot add. Django and
//! Werkzeug write a hash without a mark in front: such a text counts only when
//! every part of it has the form and the length that these programs write.
//!
//! A quantum computer does not change much here. The reason these are in
//! the inventory is the schemes that are weak today (MD5 crypt, DES crypt,
//! unsalted or single-pass digests).

use super::{keys, Ctx};
use crate::error::Result;
use crate::fsio::FileView;
use crate::model::{
    AlgorithmSpec, Asset, AssetKind, Basis, Family, Found, Function, HashAlg, MaterialAsset,
    MaterialType, Occurrence, Primitive, Related,
};
use crate::parse::looks_like_text;
use base64::Engine;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use zeroize::Zeroizing;

/// What this reader looks for.
pub const ABOUT: &str =
    "Stored password hashes (shadow, htpasswd, LDAP userPassword, members of YAML and \
     JSON files, GRUB, Kickstart and preseed files, commands of a script): the scheme of each, \
     counted, never the hash or the user";

/// The attributes of a directory that hold a password hash.
const DIRECTORY: [&str; 2] = ["userPassword", "olcRootPW"];

/// Whether a colon stands before the first characters of a hash somewhere in
/// a text: every text with a hash in a form of this reader has such a place.
fn may_hold_a_hash(text: &str) -> bool {
    text.match_indices(':').any(|(at, _)| {
        let rest = text.get(at + 1..).unwrap_or("");
        let value = rest.strip_prefix(' ').unwrap_or(rest);
        let value = value.strip_prefix(['"', '\'']).unwrap_or(value);
        let value = value.trim_start_matches('!');
        value.starts_with(['$', '{']) || starts_without_a_mark(value) || rest.starts_with(": ")
    })
}

/// How a hash starts that has no mark in front, but the name of its scheme:
/// those of Django ("Password management in Django"), and with colons those of
/// Werkzeug, which Flask uses (`generate_password_hash`).
const WITHOUT_A_MARK: [&str; 12] = [
    "pbkdf2_sha256$",
    "pbkdf2_sha1$",
    "argon2$argon2",
    "bcrypt_sha256$$2",
    "bcrypt$$2",
    "scrypt$",
    "md5$",
    "sha1$",
    "sha256$",
    "sha512$",
    "pbkdf2:",
    "scrypt:",
];

/// The longest hash of theirs that is looked for outside quotes.
const MAX_WITHOUT_A_MARK: usize = 512;

fn starts_without_a_mark(text: &str) -> bool {
    WITHOUT_A_MARK.iter().any(|start| text.starts_with(start))
}

/// The field that starts a text: up to the next colon. The parameters of
/// Werkzeug have colons of their own, before the salt.
fn first_field(text: &str) -> &str {
    let named = text.trim_start_matches('!');
    let own = if named.starts_with("pbkdf2:") || named.starts_with("scrypt:") {
        text.match_indices('$').nth(1).map_or(0, |(at, _)| at)
    } else {
        0
    };
    let rest = text.get(own..).unwrap_or("");
    let end = rest.find(':').map_or(text.len(), |at| own + at);
    text.get(..end).unwrap_or(text)
}

/// How the hashes of GRUB 2 start: `password_pbkdf2 root
/// grub.pbkdf2.sha512.10000.<salt>.<hash>` in `grub.cfg`, and
/// the line with `GRUB2_PASSWORD` in `user.cfg` (GNU GRUB manual,
/// "Using GRUB-Mkpasswd-Pbkdf2 to hash passwords").
const GRUB: &str = "grub.pbkdf2.";

/// The name of the password in `user.cfg` of GRUB 2.
const GRUB_USER: &str = "GRUB2_PASSWORD=";

/// Whether a character can stand in front of a hash that has no name with a
/// colon: `password --md5 $1$...` of GRUB Legacy, `rootpw --iscrypted
/// $6$...` of Kickstart, `d-i passwd/root-password-crypted password $1$...`
/// of the installer of Debian, `usermod -p '$6$...'`.
fn may_stand_before(byte: Option<u8>) -> bool {
    byte.is_none_or(|b| b.is_ascii_whitespace() || matches!(b, b'"' | b'\'' | b'=' | b','))
}

/// Whether a line sets a password by a command: only there a hash counts that
/// has no name with a colon in front of it.
fn sets_a_password(line: &str) -> bool {
    const FIRST: [&str; 7] = [
        "password",
        "password_pbkdf2",
        "rootpw",
        "sshpw",
        "user",
        "bootloader",
        "d-i",
    ];
    const COMMANDS: [&str; 2] = ["usermod", "useradd"];
    let first = line.split_ascii_whitespace().next().unwrap_or("");
    FIRST.contains(&first)
        || line.contains(GRUB)
        || line.contains(GRUB_USER)
        || line.contains("password-crypted")
        || line
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
            .any(|word| COMMANDS.contains(&word))
}

/// The words behind which a finished hash stands, also one that has no mark
/// of its own (DES crypt).
const BEFORE_A_HASH: [&str; 8] = [
    "--iscrypted",
    "password-crypted",
    "password --md5",
    "password --encrypted",
    "password_pbkdf2",
    GRUB_USER,
    "usermod",
    "useradd",
];

/// How the hashes of crypt(5) start, behind the first dollar sign.
const STARTS: [&str; 17] = [
    "1$", "5$", "6$", "2a$", "2b$", "2y$", "2x$", "y$", "apr1$", "7$", "gy$", "sm3$", "sm3y$",
    "sha1$", "md5$", "md5,", "3$$",
];

/// Whether a hash may stand in a text behind a blank, a quote or an equal
/// sign.
fn may_stand_behind_a_blank(text: &str) -> bool {
    let bytes = text.as_bytes();
    text.contains(GRUB)
        || BEFORE_A_HASH.iter().any(|words| text.contains(words))
        || text.match_indices('$').any(|(at, _)| {
            let next = text.get(at + 1..).unwrap_or("");
            STARTS.iter().any(|start| next.starts_with(start))
                && may_stand_before(at.checked_sub(1).and_then(|at| bytes.get(at)).copied())
        })
}

/// The scheme of a hash of GRUB 2: the hash function, the rounds, the salt and
/// the hash, with a dot between them.
fn grub(token: &str) -> Option<Scheme> {
    let mut parts = token.strip_prefix(GRUB)?.split('.');
    let hash = match parts.next()? {
        "sha512" => HashAlg::Sha512,
        "sha256" => HashAlg::Sha256,
        "sha1" => HashAlg::Sha1,
        _ => return None,
    };
    let cost = parts.next()?;
    if cost.is_empty() || !cost.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    // `grub-mkpasswd-pbkdf2` makes a salt and a hash of any length
    // (`--salt`, `--buflen`), and GRUB takes them.
    let written = |part: &&str| {
        !part.is_empty()
            && part.len().is_multiple_of(2)
            && part.bytes().all(|b| b.is_ascii_hexdigit())
    };
    let salt = parts.next().filter(written)?;
    parts.next().filter(written)?;
    parts.next().is_none().then_some(())?;
    let spec = digest(Family::Pbkdf2, hash);
    let label = format!("GRUB 2, {}", spec.name());
    let mut found = scheme("grub-pbkdf2", label, spec, iterations(Some(cost)))?;
    // NIST SP 800-132, section 5.1: at least 128 bits, 32 digits.
    found.short_salt = salt.len() < 32;
    Some(found)
}

/// Whether the last part of a hash in modular crypt format is as long as its
/// scheme writes it. Behind a blank nothing else says that a text with dollar
/// signs is a hash.
fn has_the_length_of_its_scheme(hash: &str) -> bool {
    let last = hash.rsplit('$').next().unwrap_or("");
    let length = match hash.split('$').nth(1) {
        Some("1" | "apr1" | "md5") => 22,
        Some(id) if id.starts_with("md5,") => 22,
        Some("sha1") => 28,
        Some("3") => 32,
        Some("5" | "y" | "7" | "gy" | "sm3" | "sm3y") => 43,
        Some("6") => 86,
        // The salt and the hash stand together.
        Some("2a" | "2b" | "2x" | "2y") => 53,
        _ => return false,
    };
    last.len() == length
        && last
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"./".contains(&b))
}

/// The hashes of one line that stand behind a blank, a quote or an equal
/// sign.
fn behind_a_blank(line: &str) -> Vec<(&str, Scheme)> {
    let bytes = line.as_bytes();
    let of_a_hash = |c: char| c.is_ascii_alphanumeric() || "./+=,-_$".contains(c);
    let starts = line
        .match_indices('$')
        .chain(line.match_indices(GRUB))
        .map(|(at, _)| at)
        .filter(|at| may_stand_before(at.checked_sub(1).and_then(|at| bytes.get(at)).copied()));
    let mut found = Vec::new();
    for at in starts {
        let rest = line.get(at..).unwrap_or("");
        let end = rest.find(|c: char| !of_a_hash(c)).unwrap_or(rest.len());
        let token = rest.get(..end).unwrap_or("");
        if let Some(scheme) = finished(token) {
            found.push((token, scheme));
        }
    }
    found
}

/// The scheme of a hash that is as long as its scheme writes it.
fn finished(token: &str) -> Option<Scheme> {
    grub(token).or_else(|| {
        has_the_length_of_its_scheme(token)
            .then(|| identify(token))
            .flatten()
    })
}

/// The place for one password in a command.
struct Place<'a> {
    value: &'a str,
    /// What the line sets, where a later line for the same takes its place
    sets: Option<String>,
    /// What must stand there
    holds: Holds,
}

/// What stands in the place for a password.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Holds {
    /// The password itself, by the command
    Clear,
    /// A hash, but scripts write other words there too
    MarkedHash,
    /// A finished hash, whatever it looks like
    Hash,
}

/// The place of the password in a line of GRUB, Kickstart, a preseed file or
/// a script, when the line gives one.
fn place(line: &str) -> Option<Place<'_>> {
    let words: Vec<&str> = line
        .split_ascii_whitespace()
        .map(|word| word.trim_matches(['"', '\'']))
        .collect();
    let word = |at: usize| words.get(at).copied();
    // The value of an option: `--password=x`, `--password x`.
    let option = |name: &str| {
        words.iter().enumerate().rev().find_map(|(at, word)| {
            let rest = word.strip_prefix(name)?;
            if rest.is_empty() {
                return words.get(at + 1).copied();
            }
            rest.strip_prefix('=').map(|v| v.trim_matches(['"', '\'']))
        })
    };
    let new = |value, sets, holds| Some(Place { value, sets, holds });
    let first = word(0)?;
    match first {
        "rootpw" | "sshpw" | "user" | "bootloader" => {
            let value = if matches!(first, "rootpw" | "sshpw") {
                words.iter().skip(1).copied().find(|w| !w.starts_with("--"))
            } else {
                option("--password")
            }?;
            let kind = words
                .iter()
                .rfind(|w| matches!(**w, "--iscrypted" | "--plaintext"));
            let holds = if kind == Some(&"--iscrypted") {
                Holds::Hash
            } else {
                Holds::Clear
            };
            new(value, (first == "rootpw").then(|| first.into()), holds)
        }
        "password_pbkdf2" => {
            let sets = Some(format!("user {}", word(1)?));
            new(word(2)?, sets, Holds::MarkedHash)
        }
        "password" => match word(1)? {
            // GRUB Legacy.
            "--md5" | "--encrypted" => new(word(2)?, None, Holds::Hash),
            user => new(word(2)?, Some(format!("user {user}")), Holds::Clear),
        },
        _ if first.starts_with(GRUB_USER) => new(
            first.strip_prefix(GRUB_USER)?.trim_matches(['"', '\'']),
            Some(GRUB_USER.into()),
            Holds::MarkedHash,
        ),
        // owner, question, type, value
        _ if word(1).is_some_and(|q| q.ends_with("password-crypted")) => {
            (word(2)? == "password").then_some(())?;
            let sets = Some(format!("question {}", word(1)?));
            new(word(3).unwrap_or(""), sets, Holds::Hash)
        }
        _ if words
            .iter()
            .any(|w| matches!(w.rsplit('/').next(), Some("usermod" | "useradd"))) =>
        {
            let value = option("--password").or_else(|| option("-p"))?;
            new(value, None, Holds::MarkedHash)
        }
        _ => None,
    }
}

/// The scheme of the hash in a place for one. Where a finished hash must
/// stand, one that is not known or that is cut off is said to be one.
fn in_place(value: &str, holds: Holds) -> Option<Scheme> {
    let known = finished(value);
    if known.is_some() || holds == Holds::Clear {
        return known;
    }
    let marked = value.starts_with(GRUB)
        || value
            .strip_prefix('$')
            .and_then(|rest| rest.split_once('$'))
            .is_some_and(|(id, _)| {
                !id.is_empty()
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-,=".contains(&b))
            });
    let word = holds == Holds::Hash
        && value.len() > 2
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"./".contains(&b));
    des_crypt(value).or_else(|| (marked || word).then(not_recognised).flatten())
}

fn not_recognised() -> Option<Scheme> {
    scheme(
        "not-recognised",
        "scheme not recognised",
        AlgorithmSpec::unknown("password hash of a scheme not recognised"),
        Cost::None,
    )
}

/// Which lines of a file run in any case, as far as that is easy to see: only
/// then does a later line take the place of an earlier one.
#[derive(Default)]
struct Blocks {
    /// Blocks of a script that are open (`if`, `function`)
    depth: usize,
    /// In a section of Kickstart, which holds a script
    section: bool,
    /// In a template, which leaves lines out
    template: bool,
}

impl Blocks {
    fn line(&mut self, line: &str) {
        const OPEN: [&str; 6] = ["if", "case", "for", "while", "until", "select"];
        const SECTIONS: [&str; 7] = [
            "%pre",
            "%post",
            "%pre-install",
            "%onerror",
            "%traceback",
            "%packages",
            "%addon",
        ];
        let first = line.split_ascii_whitespace().next().unwrap_or("");
        self.template |= line.contains("{%") || first == "#if";
        if first.starts_with('#') {
            return;
        }
        if first == "%end" {
            self.section = false;
        } else if SECTIONS.contains(&first) {
            self.section = true;
        }
        if OPEN.contains(&first) || line.ends_with('{') {
            self.depth += 1;
        }
        let closed = line
            .split(|c: char| c.is_whitespace() || c == ';')
            .filter(|word| matches!(*word, "fi" | "esac" | "done" | "}"))
            .count();
        self.depth = self.depth.saturating_sub(closed);
    }

    fn always(&self) -> bool {
        self.depth == 0 && !self.section && !self.template
    }
}

/// The longest value in base64 that is decoded, and the longest text of a
/// member that is looked at.
const MAX_ENCODED: usize = 4096;

/// What a stored hash says about its cost.
enum Cost {
    /// The scheme has no cost that can be set, or none that is read
    None,
    /// Rounds, or the logarithm for bcrypt
    Count(u64),
    /// Several numbers: how much work they make together, to sort them by, and
    /// the numbers as text (`m=65536,t=3,p=4`)
    Several(u128, String),
    /// The scheme states a cost, and here it could not be read
    NotRead,
    /// Outside of what the scheme allows: no password matches such a hash
    NotValid,
}

impl Cost {
    fn of(count: Option<u64>) -> Self {
        count.map_or(Self::NotRead, Self::Count)
    }

    /// A count for which the scheme has limits.
    fn within(count: Option<u64>, least: u64, most: u64) -> Self {
        count
            .filter(|count| (least..=most).contains(count))
            .map_or(Self::NotValid, Self::Count)
    }

    /// The numbers of Argon2: memory in KiB, passes, lanes (RFC 9106).
    fn argon2(rest: &str) -> Self {
        let field = parameters(rest);
        let of = |name| parameter(field, name);
        let (Some(m), Some(t), Some(p)) = (of("m"), of("t"), of("p")) else {
            return Self::NotRead;
        };
        Self::Several(
            u128::from(m).saturating_mul(t.into()),
            format!("m={m},t={t},p={p}"),
        )
    }

    /// The numbers of scrypt: blocks, size of a block, repetitions (RFC 7914).
    fn scrypt(n: Option<u64>, r: Option<u64>, p: Option<u64>) -> Self {
        let (Some(n), Some(r), Some(p)) = (n, r, p) else {
            return Self::NotRead;
        };
        Self::Several(
            u128::from(n)
                .saturating_mul(r.into())
                .saturating_mul(p.into()),
            format!("N={n},r={r},p={p}"),
        )
    }

    /// The numbers of `$7$`: one character for the logarithm of N, and five
    /// each for r and p (`crypt-scrypt.c` of libxcrypt).
    fn scrypt_of_crypt(rest: &str) -> Self {
        let mut signs = rest.bytes().map(crypt64);
        let n = signs.next().flatten().and_then(power_of_two);
        let mut fixed = || {
            let mut value = 0;
            for bits in [0, 6, 12, 18, 24] {
                value += signs.next().flatten()? << bits;
            }
            Some(value).filter(|value| *value > 0)
        };
        let r = fixed();
        let p = fixed();
        Self::scrypt(n, r, p)
    }

    /// The numbers of yescrypt, which stand before its salt (`yescrypt_r` in
    /// `alg-yescrypt-common.c` of libxcrypt): flags, the logarithm of N, r,
    /// and a set of bits for the numbers that follow.
    fn yescrypt(rest: &str) -> Self {
        let read = || {
            let mut signs = rest.split('$').next()?.bytes().peekable();
            varying(&mut signs, 0)?;
            let n = power_of_two(varying(&mut signs, 1)?)?;
            let r = varying(&mut signs, 1)?;
            let mut text = format!("N={n},r={r}");
            let mut work = u128::from(n).saturating_mul(r.into());
            if signs.peek().is_some() {
                let have = varying(&mut signs, 1)?;
                for (bit, name, least) in [(1, "p", 2), (2, "t", 1), (4, "g", 1)] {
                    if have & bit != 0 {
                        let value = varying(&mut signs, least)?;
                        let _ = write!(text, ",{name}={value}");
                        work = work.saturating_mul(u128::from(value) + 1);
                    }
                }
            }
            Some(Self::Several(work, text))
        };
        read().unwrap_or(Self::NotRead)
    }
}

/// The value of a character in the numbers of crypt(5): `./0-9A-Za-z`.
fn crypt64(sign: u8) -> Option<u64> {
    let (first, value) = match sign {
        b'.' | b'/' => (b'.', 0),
        b'0'..=b'9' => (b'0', 2),
        b'A'..=b'Z' => (b'A', 12),
        b'a'..=b'z' => (b'a', 38),
        _ => return None,
    };
    Some(u64::from(sign - first) + value)
}

fn power_of_two(logarithm: u64) -> Option<u64> {
    let shift = u32::try_from(logarithm).ok().filter(|shift| *shift > 0)?;
    1_u64.checked_shl(shift)
}

/// A number of yescrypt: its first character says how many follow
/// (`decode64_uint32` in `alg-yescrypt-common.c` of libxcrypt).
fn varying(signs: &mut impl Iterator<Item = u8>, least: u64) -> Option<u64> {
    let first = crypt64(signs.next()?)?;
    let (mut start, mut end, mut bits) = (0, 47, 0);
    let mut value = least;
    while first > end {
        value += (end + 1 - start) << bits;
        start = end + 1;
        end = start + (62 - end) / 2;
        bits += 6;
    }
    value += (first - start) << bits;
    while bits > 0 {
        bits -= 6;
        value += crypt64(signs.next()?)? << bits;
    }
    Some(value)
}

/// A count in digits and nothing else. Zero is none.
fn number(text: &str) -> Option<u64> {
    let digits = !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    digits
        .then(|| text.parse().ok())
        .flatten()
        .filter(|n| *n > 0)
}

/// The field with the parameters: the first one, or the one behind the
/// version (`v=19$m=65536,t=3,p=4$...`).
fn parameters(rest: &str) -> &str {
    let mut fields = rest.split('$');
    let first = fields.next().unwrap_or("");
    if first.starts_with("v=") {
        return fields.next().unwrap_or("");
    }
    first
}

/// The text of a parameter in any place of its field. One that is given
/// twice says nothing.
fn text_of<'a>(field: &'a str, name: &str) -> Option<&'a str> {
    let mut values = field
        .split(',')
        .filter_map(|part| part.split_once('='))
        .filter(|(key, _)| *key == name);
    let (_, value) = values.next()?;
    values.next().is_none().then_some(value)
}

/// The number of a parameter.
fn parameter(field: &str, name: &str) -> Option<u64> {
    text_of(field, name).and_then(number)
}

/// What one stored hash says about itself.
struct Scheme {
    /// A short stable name
    id: &'static str,
    /// The name for reports
    label: String,
    spec: AlgorithmSpec,
    cost: Cost,
    /// Less salt than NIST asks for
    short_salt: bool,
}

fn scheme(
    id: &'static str,
    label: impl Into<String>,
    spec: AlgorithmSpec,
    cost: Cost,
) -> Option<Scheme> {
    Some(Scheme {
        id,
        label: label.into(),
        spec,
        cost,
        short_salt: false,
    })
}

fn digest(family: Family, hash: HashAlg) -> AlgorithmSpec {
    AlgorithmSpec::new(family).with_digest(hash)
}

/// The iterations of PBKDF2: a positive number (RFC 8018, section 5.2).
fn iterations(stated: Option<&str>) -> Cost {
    match stated {
        Some(text) if !text.is_empty() && text.bytes().all(|b| b == b'0') => Cost::NotValid,
        _ => Cost::of(stated.and_then(number)),
    }
}

fn pbkdf2(hash: HashAlg, stated: Option<&str>) -> Option<Scheme> {
    let spec = digest(Family::Pbkdf2, hash);
    scheme("pbkdf2", spec.name(), spec, iterations(stated))
}

/// The logarithm that bcrypt writes with two digits: 4 to 31 (crypt(5)).
fn bcrypt(rest: &str) -> Option<Scheme> {
    let field = rest.split('$').next().unwrap_or("");
    let cost = number(field).filter(|_| field.len() == 2);
    scheme(
        "bcrypt",
        "bcrypt",
        AlgorithmSpec::new(Family::Bcrypt),
        Cost::within(cost, 4, 31),
    )
}

fn yescrypt(id: &'static str, rest: &str) -> Option<Scheme> {
    let spec = AlgorithmSpec::new(Family::Yescrypt);
    scheme(id, id, spec, Cost::yescrypt(rest))
}

/// The `rounds=N` field that SHA-crypt hashes may start with: 1,000 to
/// 999,999,999, without a zero in front (crypt(5)). Without the field the
/// scheme uses 5,000 rounds.
fn rounds(rest: &str) -> Cost {
    let Some(field) = rest.strip_prefix("rounds=") else {
        return Cost::Count(5000);
    };
    let field = field.split('$').next().unwrap_or("");
    let count = number(field).filter(|_| !field.starts_with('0'));
    Cost::within(count, 1000, 999_999_999)
}

/// The rounds of the scheme of Solaris: 4096, and those that the hash states
/// behind a comma or a dollar sign come on top (`crypt-sunmd5.c` of libxcrypt).
fn rounds_of_solaris(stated: Option<&str>, rest: &str) -> Cost {
    let behind = rest
        .strip_prefix("rounds=")
        .and_then(|r| r.split('$').next());
    match stated.or(behind) {
        None => Cost::Count(4096),
        Some(more) => Cost::of(number(more).and_then(|more| more.checked_add(4096))),
    }
}

/// The scheme of a hash of Django or Werkzeug, which has no mark in front.
/// Every part must have the form that these programs write.
fn without_a_mark(hash: &str) -> Option<Scheme> {
    // Django puts its own name before the whole hash of another library.
    if let Some(rest) = hash
        .strip_prefix("argon2")
        .filter(|r| r.starts_with("$argon2"))
    {
        return identify(rest);
    }
    let of_bcrypt = hash
        .strip_prefix("bcrypt_sha256$")
        .or_else(|| hash.strip_prefix("bcrypt$"));
    if let Some(rest) = of_bcrypt {
        return has_the_length_of_its_scheme(rest)
            .then(|| identify(rest))
            .flatten();
    }
    let digits = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    let salt = |text: &str| text.len() <= 256 && text.bytes().all(|b| b.is_ascii_graphic());
    let hex = |text: &str, bytes: usize| {
        text.len() == bytes * 2 && text.bytes().all(|b| b.is_ascii_hexdigit())
    };
    // Base64 with its filling.
    let base64 = |text: &str, bytes: usize| {
        text.len() == bytes.div_ceil(3) * 4
            && text.ends_with('=')
            && text
                .trim_end_matches('=')
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
    };
    let parts: Vec<&str> = hash.splitn(7, '$').collect();
    match *parts.as_slice() {
        [name @ ("pbkdf2_sha256" | "pbkdf2_sha1"), count, s, h] => {
            let (alg, bytes) = if name == "pbkdf2_sha1" {
                (HashAlg::Sha1, 20)
            } else {
                (HashAlg::Sha256, 32)
            };
            (digits(count) && !s.is_empty() && salt(s) && base64(h, bytes))
                .then(|| pbkdf2(alg, Some(count)))
                .flatten()
        }
        ["scrypt", n, s, r, p, h] => {
            ([n, r, p].into_iter().all(digits) && !s.is_empty() && salt(s) && base64(h, 64))
                .then(|| {
                    scheme(
                        "scrypt",
                        "scrypt",
                        AlgorithmSpec::new(Family::Scrypt),
                        Cost::scrypt(number(n), number(r), number(p)),
                    )
                })
                .flatten()
        }
        [method, s, h] if method.contains(':') => {
            if s.is_empty() || !salt(s) {
                return None;
            }
            let fields: Vec<&str> = method.splitn(5, ':').collect();
            match *fields.as_slice() {
                ["pbkdf2", name, count] if digits(count) => {
                    let (alg, bytes) = match name {
                        "md5" => (HashAlg::Md5, 16),
                        "sha1" => (HashAlg::Sha1, 20),
                        "sha224" => (HashAlg::Sha224, 28),
                        "sha256" => (HashAlg::Sha256, 32),
                        "sha384" => (HashAlg::Sha384, 48),
                        "sha512" => (HashAlg::Sha512, 64),
                        _ => return None,
                    };
                    hex(h, bytes).then(|| pbkdf2(alg, Some(count))).flatten()
                }
                ["scrypt", n, r, p] if [n, r, p].into_iter().all(digits) && hex(h, 64) => scheme(
                    "scrypt",
                    "scrypt",
                    AlgorithmSpec::new(Family::Scrypt),
                    Cost::scrypt(number(n), number(r), number(p)),
                ),
                _ => None,
            }
        }
        // One pass over the salt and the password: Django, and Werkzeug before
        // version 3, which wrote its names of a hash function here.
        [name, s, h] if salt(s) => {
            let (id, label, alg, bytes) = match name {
                "md5" => ("md5-one-pass", "MD5, one pass (md5$)", HashAlg::Md5, 16),
                "sha1" => (
                    "sha1-one-pass",
                    "SHA-1, one pass (sha1$)",
                    HashAlg::Sha1,
                    20,
                ),
                "sha256" => (
                    "sha256-one-pass",
                    "SHA-256, one pass (sha256$)",
                    HashAlg::Sha256,
                    32,
                ),
                "sha512" => (
                    "sha512-one-pass",
                    "SHA-512, one pass (sha512$)",
                    HashAlg::Sha512,
                    64,
                ),
                _ => return None,
            };
            hex(h, bytes)
                .then(|| scheme(id, label, alg.spec(), Cost::Count(1)))
                .flatten()
        }
        _ => None,
    }
}

/// The scheme of a stored password hash in modular crypt format or in an
/// LDAP scheme prefix.
fn identify(hash: &str) -> Option<Scheme> {
    if let Some(rest) = hash.strip_prefix('$') {
        let (id, rest) = rest.split_once('$')?;
        // Solaris writes the cost of its scheme into the prefix.
        let (id, stated) = id
            .strip_prefix("md5,rounds=")
            .map_or((id, None), |cost| ("md5", Some(cost)));
        // Salts, parameters and hashes are written in these characters: any
        // other text with two dollar signs is no password hash.
        let written = |b: u8| b.is_ascii_alphanumeric() || b"./+=,-_$".contains(&b);
        if rest.len() < 8 || !rest.bytes().all(written) {
            return None;
        }
        // Here the salt stands before the hash, and is not left out.
        if matches!(id, "1" | "apr1" | "5" | "6") && !rest.contains('$') {
            return None;
        }
        return match id {
            "1" => scheme(
                "md5crypt",
                "MD5 crypt",
                AlgorithmSpec::new(Family::Md5Crypt),
                Cost::None,
            ),
            "apr1" => scheme(
                "apr1",
                "Apache MD5 (apr1)",
                AlgorithmSpec::new(Family::Md5Crypt),
                Cost::None,
            ),
            "5" => scheme(
                "sha256crypt",
                "SHA-256 crypt",
                AlgorithmSpec::new(Family::Sha256Crypt),
                rounds(rest),
            ),
            "6" => scheme(
                "sha512crypt",
                "SHA-512 crypt",
                AlgorithmSpec::new(Family::Sha512Crypt),
                rounds(rest),
            ),
            "2a" | "2b" | "2x" | "2y" => bcrypt(rest),
            "y" => yescrypt("yescrypt", rest),
            // yescrypt, and an HMAC with a national hash over its result.
            "gy" => yescrypt("gost-yescrypt", rest),
            "sm3y" => yescrypt("sm3-yescrypt", rest),
            "7" => scheme(
                "scrypt",
                "scrypt",
                AlgorithmSpec::new(Family::Scrypt),
                Cost::scrypt_of_crypt(rest),
            ),
            // The form of passlib: `$scrypt$ln=16,r=8,p=1$salt$hash`.
            "scrypt" if rest.contains('$') => {
                let of = |name| parameter(parameters(rest), name);
                scheme(
                    "scrypt",
                    "scrypt",
                    AlgorithmSpec::new(Family::Scrypt),
                    Cost::scrypt(of("ln").and_then(power_of_two), of("r"), of("p")),
                )
            }
            // The schemes below have no family of their own: what is stated
            // is the function that they repeat.
            "sm3" => scheme("sm3crypt", "SM3 crypt", HashAlg::Sm3.spec(), rounds(rest)),
            "sha1" => scheme(
                "sha1crypt",
                "SHA-1 crypt (HMAC-SHA-1)",
                digest(Family::Hmac, HashAlg::Sha1),
                Cost::of(rest.split('$').next().and_then(number)),
            ),
            "md5" => scheme(
                "sunmd5",
                "Solaris MD5 crypt",
                HashAlg::Md5.spec(),
                rounds_of_solaris(stated, rest),
            ),
            // One pass of MD4 over the password, without a salt.
            "3" => rest
                .strip_prefix('$')
                .filter(|hash| hash.len() == 32 && hash.bytes().all(|b| b.is_ascii_hexdigit()))
                .and_then(|_| {
                    scheme(
                        "nt",
                        "NT hash (MD4, unsalted, one pass)",
                        HashAlg::Md4.spec(),
                        Cost::Count(1),
                    )
                }),
            "argon2id" | "argon2i" | "argon2d" => {
                let name = match id {
                    "argon2id" => "Argon2id",
                    "argon2i" => "Argon2i",
                    _ => "Argon2d",
                };
                scheme(
                    "argon2",
                    name,
                    AlgorithmSpec::new(Family::Argon2).set(name),
                    Cost::argon2(rest),
                )
            }
            // The second name for SHA-1 is that of `@phc/pbkdf2` for Node.js.
            "pbkdf2-sha256" | "pbkdf2-sha512" | "pbkdf2" | "pbkdf2-sha1" => {
                // passlib writes the bare number, the form of PHC `i=4096,l=32`.
                let field = parameters(rest);
                pbkdf2(
                    match id {
                        "pbkdf2-sha256" => HashAlg::Sha256,
                        "pbkdf2-sha512" => HashAlg::Sha512,
                        _ => HashAlg::Sha1,
                    },
                    text_of(field, "i").or(Some(field)),
                )
            }
            _ => None,
        };
    }
    // LDAP userPassword schemes (RFC 2307 and what directory servers add).
    let Some(rest) = hash.strip_prefix('{') else {
        return without_a_mark(hash);
    };
    let (name, value) = rest.split_once('}')?;
    // Base64, or a hash as above behind `{CRYPT}`.
    let start = value.as_bytes().get(..8)?;
    if !start
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || b"+/=$.-_".contains(b))
    {
        return None;
    }
    let plain = |id, label, hash: HashAlg| scheme(id, label, hash.spec(), Cost::Count(1));
    // Dovecot names the encoding behind a dot (`SSHA256.HEX`).
    let name = name.to_ascii_uppercase().replace('_', "-");
    let name = name.split('.').next().unwrap_or(&name);
    let digest_of_pbkdf2 = match name {
        "PBKDF2" | "PBKDF2-SHA1" => Some(HashAlg::Sha1),
        "PBKDF2-SHA256" => Some(HashAlg::Sha256),
        "PBKDF2-SHA512" => Some(HashAlg::Sha512),
        _ => None,
    };
    if let Some(hash) = digest_of_pbkdf2 {
        // OpenLDAP writes `rounds$salt$hash`, Dovecot `$1$salt$rounds$hash`.
        let cost = match value.strip_prefix("$1$") {
            Some(rest) => rest.split('$').nth(1),
            None => value.split_once('$').map(|(cost, _)| cost),
        };
        return pbkdf2(hash, cost);
    }
    // `{CRYPT}`, `{ARGON2}`, `{BLF-CRYPT}`: the value names its scheme.
    if value.starts_with('$') {
        return identify(value);
    }
    match name {
        // The second name is that of Dovecot, and so are the two of MD5: the
        // same in hexadecimal digits and in base64.
        "SHA" | "SHA1" => plain(
            "ldap-sha",
            "SHA-1, unsalted, one pass ({SHA})",
            HashAlg::Sha1,
        ),
        "SSHA" => plain(
            "ldap-ssha",
            "SHA-1, salted, one pass ({SSHA})",
            HashAlg::Sha1,
        ),
        "MD5" | "PLAIN-MD5" | "LDAP-MD5" => {
            plain("ldap-md5", "MD5, unsalted, one pass ({MD5})", HashAlg::Md5)
        }
        "SMD5" => plain("ldap-smd5", "MD5, salted, one pass ({SMD5})", HashAlg::Md5),
        "SSHA256" | "SHA256" => plain("ldap-sha256", "SHA-256, one pass", HashAlg::Sha256),
        "SSHA384" | "SHA384" => plain("ldap-sha384", "SHA-384, one pass", HashAlg::Sha384),
        "SSHA512" | "SHA512" => plain("ldap-sha512", "SHA-512, one pass", HashAlg::Sha512),
        "CRYPT" | "DES-CRYPT" => des_crypt(value),
        _ => None,
    }
}

/// The schemes on DES, which have no prefix that names them: only where the
/// place says that a password hash stands there.
fn des_crypt(field: &str) -> Option<Scheme> {
    let extended = field.strip_prefix('_').is_some_and(|rest| {
        rest.len() == 19
            && rest
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'/')
    });
    if extended {
        return scheme(
            "bsdicrypt",
            "DES crypt, extended (BSDI)",
            AlgorithmSpec::new(Family::DesCrypt),
            Cost::None,
        );
    }
    is_des_crypt(field)
        .then(|| AlgorithmSpec::new(Family::DesCrypt))
        .and_then(|spec| scheme("descrypt", "DES crypt", spec, Cost::None))
}

/// Whether a field where a password hash belongs has the form of one, though
/// its scheme is not known. A mark (`*LK*`, `!!`, `x`) and a word have none.
fn has_the_form_of_a_hash(field: &str) -> bool {
    let behind = match field.split_at_checked(1) {
        Some(("$", rest)) => rest.split_once('$').map(|(_, rest)| rest),
        Some(("{", rest)) => rest.split_once('}').map(|(_, rest)| rest),
        _ => Some(field).filter(|field| starts_without_a_mark(field)),
    };
    behind.is_some_and(|rest| {
        rest.len() >= 8 && rest.bytes().all(|b| b.is_ascii_graphic() && b != b'*')
    })
}

/// The value of an attribute in an LDIF file: as it stands, or in base64
/// behind a second colon (RFC 2849), as OpenLDAP writes passwords.
fn directory_value(text: &str) -> Zeroizing<String> {
    let Some(encoded) = text.strip_prefix(':') else {
        return Zeroizing::new(text.trim().to_string());
    };
    let encoded = encoded.trim();
    if encoded.len() > MAX_ENCODED {
        return Zeroizing::new(String::new());
    }
    let decoded = Zeroizing::new(
        base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .unwrap_or_default(),
    );
    Zeroizing::new(
        std::str::from_utf8(&decoded)
            .unwrap_or_default()
            .trim()
            .to_string(),
    )
}

/// Whether a field has the shape of a traditional DES crypt hash: 13
/// characters of the crypt alphabet.
fn is_des_crypt(field: &str) -> bool {
    field.len() == 13
        && field
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'/')
}

/// The members of a line whose text may be a password hash, as JSON and the
/// short form of YAML write them: `"name": "value"`, and `name: value` between
/// braces, any number on one line. The name, and the text without its quotes.
fn members(line: &str) -> Vec<(&str, Zeroizing<String>)> {
    let braces = line.find('{');
    line.match_indices(':')
        .filter_map(|(at, _)| {
            let value = member_value(line.get(at + 1..)?.trim_start())?;
            Some((member_name(line.get(..at)?, braces)?, value))
        })
        .collect()
}

/// The text of a member that starts here, when it starts like a hash and
/// nothing but the end of the member stands behind it.
fn member_value(text: &str) -> Option<Zeroizing<String>> {
    let (value, behind) = match text.chars().next()? {
        quote @ ('"' | '\'') => {
            let inside = text.get(1..)?;
            if !inside.starts_with(['$', '{', '!']) && !starts_without_a_mark(inside) {
                return None;
            }
            let mut escaped = false;
            let end = inside.char_indices().take(MAX_ENCODED).find(|(_, c)| {
                let ends = *c == quote && !escaped;
                escaped = *c == '\\' && !escaped;
                ends
            })?;
            (inside.get(..end.0)?, inside.get(end.0 + 1..)?)
        }
        '$' => {
            let ends = |c: char| c.is_whitespace() || matches!(c, ',' | '}' | ']' | ':');
            text.split_at_checked(text.find(ends).unwrap_or(text.len()))?
        }
        _ if starts_without_a_mark(text) => {
            let ends = |c: char| c.is_whitespace() || matches!(c, ',' | '}' | ']');
            let near = text.char_indices().nth(MAX_WITHOUT_A_MARK);
            let near = near.map_or(text, |(at, _)| text.get(..at).unwrap_or(""));
            let end = near.find(ends).unwrap_or(near.len());
            text.split_at_checked(first_field(text.get(..end)?).len())?
        }
        _ => return None,
    };
    let behind = behind.trim_start();
    let alone = behind.is_empty() || behind.starts_with([',', '}', ']', '#']);
    // JSON may write a slash as `\/`.
    alone.then(|| Zeroizing::new(value.replace("\\/", "/")))
}

/// The name of a member that ends here: in quotes, or a word at the start of
/// the line or behind a brace or a comma. In `see here: $1$...` and in
/// `a ? b : "$1$..."` there is none.
fn member_name(before: &str, braces: Option<usize>) -> Option<&str> {
    for quote in ['"', '\''] {
        if let Some(inside) = before.trim_end().strip_suffix(quote) {
            return inside.rsplit_once(quote).map(|(_, name)| name);
        }
    }
    let ends = |c: char| !(c.is_alphanumeric() || matches!(c, '_' | '.' | '-' | '@'));
    let start = before
        .char_indices()
        .rfind(|(_, c)| ends(*c))
        .map_or(0, |(at, c)| at + c.len_utf8());
    let (before, name) = before.split_at_checked(start)?;
    let before = before.trim_end();
    let first = before.is_empty()
        || (before.ends_with(['{', ',']) && braces.is_some_and(|open| open < start));
    (first && !name.is_empty()).then_some(name)
}

/// The scheme of a stored hash. In a file of passwords also that of a hash
/// on DES, which has no mark; there and in a directory, a hash of a scheme
/// that is not known is said to be one.
fn stored(field: &str, password_file: bool, directory: bool) -> Option<Scheme> {
    identify(field)
        .or_else(|| password_file.then(|| des_crypt(field)).flatten())
        .or_else(|| {
            ((password_file || directory) && has_the_form_of_a_hash(field))
                .then(not_recognised)
                .flatten()
        })
}

/// Whether a name is that of an attribute that holds a password hash.
fn is_directory(name: &str) -> bool {
    DIRECTORY
        .iter()
        .any(|known| name.eq_ignore_ascii_case(known))
}

#[derive(Default)]
struct Count {
    label: String,
    spec: Option<AlgorithmSpec>,
    count: u64,
    lowest_cost: Option<u64>,
    /// The costs of several numbers, each once, the lowest first
    several: BTreeSet<(u128, String)>,
    /// Whether higher ones were left out of them
    more: bool,
    /// How many hashes have a cost that could not be read
    not_read: u64,
    /// How many state a cost that their scheme does not allow
    not_valid: u64,
    short_salts: u64,
    /// The hashes whose place these took: the line and the scheme
    not_in_effect: BTreeSet<(u32, String)>,
    first_line: u32,
    /// A digest over the hashes seen, to tell two files apart: never the
    /// hashes themselves
    seen: Sha256,
}

/// How many different costs of several numbers are listed.
const MAX_COSTS: usize = 8;

/// The password hashes of one file, counted by their scheme and the algorithm
/// under it: PBKDF2 over SHA-1 is not PBKDF2 over SHA-512. The readers of
/// other formats count theirs here too.
#[derive(Default)]
pub(super) struct Hashes(BTreeMap<(&'static str, String), Count>);

impl Hashes {
    fn count(&mut self, found: Scheme, line: u32, hash: &str) {
        let entry = self.0.entry((found.id, found.spec.name())).or_default();
        if entry.count == 0 {
            entry.label = found.label;
            entry.spec = Some(found.spec);
            entry.first_line = line;
        }
        entry.first_line = entry.first_line.min(line);
        entry.count += 1;
        match found.cost {
            Cost::None => {}
            Cost::Count(cost) => {
                entry.lowest_cost = Some(entry.lowest_cost.map_or(cost, |have| have.min(cost)));
            }
            Cost::Several(work, text) => {
                entry.several.insert((work, text));
                if entry.several.len() > MAX_COSTS {
                    entry.several.pop_last();
                    entry.more = true;
                }
            }
            Cost::NotRead => entry.not_read += 1,
            Cost::NotValid => entry.not_valid += 1,
        }
        entry.short_salts += u64::from(found.short_salt);
        entry.seen.update(hash.as_bytes());
        entry.seen.update([0]);
    }

    /// Count a hash that names its scheme (`$1$...`, `{SSHA}...`). Returns
    /// whether it does.
    pub(super) fn stored(&mut self, line: u32, field: &str) -> bool {
        let field = field.trim_start_matches('!');
        let found = identify(field);
        let known = found.is_some();
        if let Some(found) = found {
            self.count(found, line, field);
        }
        known
    }

    /// Count a hash whose place says what it is: its short name, the words
    /// for it, and the algorithm of which it is one pass.
    pub(super) fn one_pass(
        &mut self,
        line: u32,
        id: &'static str,
        label: &'static str,
        spec: AlgorithmSpec,
        hash: &str,
    ) {
        if let Some(found) = scheme(id, label, spec, Cost::Count(1)) {
            self.count(found, line, hash);
        }
    }

    /// Add one entry for each scheme: how many hashes, and never a hash.
    pub(super) fn emit(self, rel: &str, out: &mut Found) {
        let name = rel.rsplit(['/', '!']).next().unwrap_or(rel);
        for ((id, _), count) in self.0 {
            let Some(spec) = count.spec else {
                continue;
            };
            let occurrence = Occurrence::at(rel).line(count.first_line);
            // The LM hash encrypts with DES. That makes no hash function of
            // DES, which other files use to encrypt.
            let functions: &[Function] = if spec.primitive() == Primitive::BlockCipher {
                &[]
            } else {
                &[Function::Digest]
            };
            let algorithm = keys::emit_algorithm(
                out,
                &spec,
                if spec.family == Family::Unknown {
                    Basis::Assumed
                } else {
                    Basis::Read
                },
                &occurrence,
                functions,
                None,
            );
            let mut material = MaterialAsset::new(MaterialType::Digest);
            material.format = Some("password hash".to_string());
            material.algorithm = Some(algorithm.clone());
            material.related.push(Related::new("algorithm", &algorithm));
            // The identifier comes from the place of the hashes, not from
            // the hashes: a hash of a password without salt, with the name of
            // its user, could be tested against guesses through a digest of it.
            let (bom_ref, mark) =
                keys::secret_ref(out, "password-hashes", &occurrence, &count.seen.finalize());
            let mut asset = Asset::new(
                bom_ref.clone(),
                format!("Password hashes ({}): {name}", count.label),
                AssetKind::Material(Box::new(material)),
                Basis::Read,
                occurrence,
            )
            .holding_secret(mark)
            .with("kind", "password-hashes")
            .with("passwordHash.scheme", id)
            .with("passwordHash.count", count.count.to_string());
            if let Some(cost) = count.lowest_cost {
                asset = asset.with("passwordHash.lowestCost", cost.to_string());
            }
            if !count.several.is_empty() {
                let mut costs: Vec<&str> = count.several.iter().map(|(_, c)| c.as_str()).collect();
                if count.more {
                    costs.push("and higher ones");
                }
                asset = asset.with("passwordHash.costParameters", costs.join("; "));
            }
            if count.not_read > 0 {
                asset = asset.with("passwordHash.costNotRead", count.not_read.to_string());
            }
            if count.not_valid > 0 {
                asset = asset.with("passwordHash.costNotValid", count.not_valid.to_string());
            }
            if count.short_salts > 0 {
                asset = asset.with("passwordHash.shortSalt", count.short_salts.to_string());
            }
            let replaced = count.not_in_effect.into_iter();
            if let Some(lines) =
                in_words(replaced.map(|(line, label)| format!("{label} in line {line}")))
            {
                asset = asset.with("passwordHash.notInEffect", lines);
            }
            out.add(asset);
            out.uses(&bom_ref, &algorithm);
        }
    }
}

/// The first four of a list, and how many more there are.
fn in_words(list: impl ExactSizeIterator<Item = String>) -> Option<String> {
    let more = list.len().saturating_sub(4);
    let mut text = list.take(4).collect::<Vec<_>>().join("; ");
    if more > 0 {
        text.push_str(&format!("; and {more} more"));
    }
    (!text.is_empty()).then_some(text)
}

/// The passwords of which a file has one each, by what sets them: of two
/// lines for the same, the last one counts.
#[derive(Default)]
struct Single(BTreeMap<String, Last>);

/// The line that counts, and those that it replaced.
struct Last {
    line: u32,
    hash: Option<(Scheme, Zeroizing<String>)>,
    replaced: Vec<(u32, String)>,
}

impl Single {
    fn set(&mut self, name: String, line: u32, value: &str, found: Option<Scheme>) {
        let mut replaced = Vec::new();
        if let Some(before) = self.0.remove(&name) {
            replaced = before.replaced;
            replaced.extend(before.hash.map(|(scheme, _)| (before.line, scheme.label)));
        }
        let hash = found.map(|found| (found, Zeroizing::new(value.to_string())));
        self.0.insert(
            name,
            Last {
                line,
                hash,
                replaced,
            },
        );
    }

    fn count(self, counts: &mut Hashes) {
        for last in self.0.into_values() {
            let Some((found, hash)) = last.hash else {
                continue;
            };
            let key = (found.id, found.spec.name());
            counts.count(found, last.line, &hash);
            if let Some(count) = counts.0.get_mut(&key) {
                count.not_in_effect.extend(last.replaced);
            }
        }
    }
}

/// Whether a line of GRUB or of a script goes on in the next one behind a
/// backslash. Kickstart has no such lines.
fn goes_on(line: &str) -> bool {
    let first = line.split_ascii_whitespace().next().unwrap_or("");
    line.ends_with('\\')
        && !first.starts_with('#')
        && !matches!(first, "rootpw" | "sshpw" | "user" | "bootloader")
        && sets_a_password(line)
}

/// Read one file.
pub fn read(view: &mut FileView, cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    if !looks_like_text(view.head()) {
        return Ok(());
    }
    let rel = view.rel().to_string();
    let name = view.written_name().to_string();
    let lower = name.to_ascii_lowercase();
    // The schemes on DES have no prefix: they are recognised only in files
    // whose name says they hold password hashes.
    let password_file = matches!(
        lower.as_str(),
        "shadow" | "shadow-" | "master.passwd" | "gshadow"
    ) || lower.contains("htpasswd");
    let Some(data) = view.full(cx.limits.max_file_bytes)? else {
        return Ok(());
    };
    let text = crate::parse::text(data);
    // A document shows an example, and program code compares or tests.
    let blank =
        !super::unread::is_a_document_or_code(&rel, &name) && may_stand_behind_a_blank(&text);
    if !password_file && !blank && !may_hold_a_hash(&text) {
        return Ok(());
    }
    // The answers for the installer of Debian: there a comment goes on behind
    // a backslash as well.
    let answers = blank
        && (lower.contains("preseed")
            || text
                .lines()
                .any(|line| line.split_ascii_whitespace().next() == Some("d-i")));
    let mut counts = Hashes::default();
    let mut single = Single::default();
    let mut blocks = Blocks::default();
    let mut lines = text.lines().enumerate().peekable();
    while let Some((index, line)) = lines.next() {
        let mut joined = Zeroizing::new(String::new());
        let line = if blank && (goes_on(line) || (answers && line.ends_with('\\'))) {
            joined.push_str(line);
            while joined.ends_with('\\') {
                let Some((_, more)) = lines.next() else {
                    break;
                };
                joined.pop();
                joined.push_str(more);
            }
            joined.as_str()
        } else {
            line
        };
        let line = line.trim_start_matches('\u{feff}').trim();
        if blank {
            blocks.line(line);
        }
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let number = u32::try_from(index + 1).unwrap_or(u32::MAX);
        if blank && sets_a_password(line) {
            if let Some(place) = place(line) {
                let value = place.value.trim_start_matches('!');
                let found = in_place(value, place.holds);
                if let Some(name) = place.sets.filter(|_| blocks.always()) {
                    single.set(name, number, value, found);
                    continue;
                }
                if let Some(found) = found {
                    counts.count(found, number, value);
                    continue;
                }
            }
            let found = behind_a_blank(line);
            if !found.is_empty() {
                for (hash, found) in found {
                    counts.count(found, number, hash);
                }
                continue;
            }
        }
        // `user:hash[:more]`, a setting of a YAML or JSON file, or an
        // attribute of a directory.
        let line = line.strip_prefix("- ").unwrap_or(line);
        let Some((before, after)) = line.split_once(':') else {
            continue;
        };
        let directory = is_directory(before.split(';').next().unwrap_or(before));
        let value = if directory {
            // A line that starts with a space goes on with the one before it.
            let mut value = Zeroizing::new(after.to_string());
            while let Some((_, more)) = lines.next_if(|(_, more)| more.starts_with(' ')) {
                value.push_str(more.trim());
            }
            directory_value(&value)
        } else if before.is_empty() || before.contains(char::is_whitespace) {
            Zeroizing::new(String::new())
        } else {
            let field = after.trim().trim_end_matches(',');
            let quoted = ['"', '\''].iter().find_map(|quote| {
                field
                    .strip_prefix(*quote)
                    .and_then(|field| field.strip_suffix(*quote))
            });
            let field = quoted.unwrap_or_else(|| first_field(field).trim());
            Zeroizing::new(field.to_string())
        };
        let mut count = |found: Scheme, hash: &str| counts.count(found, number, hash);
        // A locked account keeps its hash behind an exclamation mark
        // (`usermod -L`) or two (`passwd -l`).
        let field = value.trim_start_matches('!');
        if let Some(found) = stored(field, password_file, directory) {
            count(found, field);
            continue;
        }
        // No line for one hash: one of JSON or YAML with several members.
        for (name, value) in members(line) {
            let field = value.trim_start_matches('!');
            if let Some(found) = stored(field, false, is_directory(name)) {
                count(found, field);
            }
        }
    }
    single.count(&mut counts);
    counts.emit(&rel, out);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::Limits;

    fn scan(name: &str, text: &str) -> Found {
        let limits = Limits::default();
        let mut view = FileView::from_bytes(name, text.as_bytes().to_vec(), &limits);
        let cx = Ctx {
            limits: &limits,
            now_unix: 1_700_000_000,
        };
        let mut out = Found::new();
        read(&mut view, &cx, &mut out).unwrap();
        out
    }

    fn sets(found: &Found) -> Vec<&Asset> {
        found
            .assets
            .iter()
            .filter(|a| {
                a.properties
                    .get("kind")
                    .is_some_and(|k| k == "password-hashes")
            })
            .collect()
    }

    // The hashes below are made of filler characters: they are hashes of
    // nothing.
    const SHADOW: &str = "root:$6$rounds=656000$saltsaltsaltsalt$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:19000:0:99999:7:::\n\
        alice:$6$saltsaltsaltsalt$BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB:19000:0:99999:7:::\n\
        bob:$1$saltsalt$CCCCCCCCCCCCCCCCCCCCCC:19000:0:99999:7:::\n\
        carol:$y$j9T$saltsaltsalt$DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD:19000::::::\n\
        daemon:*:19000:0:99999:7:::\nlocked:!:19000::::::\nold:abJnggxhB/yWI:19000::::::\n";

    #[test]
    fn a_shadow_file_is_counted_by_scheme_without_users_or_hashes() {
        let found = scan("shadow", SHADOW);
        let all = sets(&found);
        let by_scheme: BTreeMap<&str, &Asset> = all
            .iter()
            .map(|a| (a.properties["passwordHash.scheme"].as_str(), *a))
            .collect();
        assert_eq!(by_scheme.len(), 4);
        assert_eq!(
            by_scheme["sha512crypt"].properties["passwordHash.count"],
            "2"
        );
        // The default of 5000 rounds is the lowest of the two.
        assert_eq!(
            by_scheme["sha512crypt"].properties["passwordHash.lowestCost"],
            "5000"
        );
        assert_eq!(
            by_scheme["md5crypt"].name,
            "Password hashes (MD5 crypt): shadow"
        );
        assert_eq!(by_scheme["md5crypt"].occurrences[0].line, Some(3));
        assert_eq!(by_scheme["descrypt"].properties["passwordHash.count"], "1");
        let dump = format!("{:?}", found.assets);
        for secret in ["alice", "carol", "saltsalt", "AAAAAAAA", "abJnggxhB"] {
            assert!(!dump.contains(secret), "{secret} is in the result");
        }
    }

    #[test]
    fn passwords_of_a_boot_loader_an_installer_and_a_script_are_counted() {
        let grub = format!(
            "grub.pbkdf2.sha512.10000.{}.{}",
            "AB".repeat(32),
            "CD".repeat(64)
        );
        let one = format!("$1$saltsalt${}", "K".repeat(22));
        let six = format!("$6$saltsaltsaltsalt${}", "J".repeat(86));
        let blowfish = format!("$2b$05${}", "L".repeat(53));
        for (name, text, line, scheme, cost) in [
            (
                "boot/grub2/grub.cfg",
                format!("set superusers=\"root\"\npassword_pbkdf2 root {grub}\n"),
                2,
                "grub-pbkdf2",
                Some("10000"),
            ),
            (
                "boot/grub2/user.cfg",
                format!("GRUB2_PASSWORD={grub}\n"),
                1,
                "grub-pbkdf2",
                Some("10000"),
            ),
            (
                "etc/grub.d/01_users",
                format!("#!/bin/sh -e\ncat << EOF\npassword_pbkdf2 root {grub}\nEOF\n"),
                3,
                "grub-pbkdf2",
                Some("10000"),
            ),
            (
                "boot/grub/menu.lst",
                format!("default=0\npassword --md5 {one}\ntitle a\n"),
                2,
                "md5crypt",
                None,
            ),
            (
                "boot/grub/grub.conf",
                format!("password --encrypted {six}\n"),
                1,
                "sha512crypt",
                Some("5000"),
            ),
            (
                "anaconda-ks.cfg",
                format!("lang en_US\nrootpw --iscrypted {six}\n"),
                2,
                "sha512crypt",
                Some("5000"),
            ),
            (
                "ks.cfg",
                format!("bootloader --location=mbr --iscrypted --password={grub}\n"),
                1,
                "grub-pbkdf2",
                Some("10000"),
            ),
            (
                "preseed.cfg",
                format!("d-i passwd/root-password-crypted password {one}\n"),
                1,
                "md5crypt",
                None,
            ),
            (
                "setup.sh",
                format!("#!/bin/sh\nusermod -p '{one}' alice\n"),
                2,
                "md5crypt",
                None,
            ),
            (
                "setup.sh",
                format!("useradd --password=\"{blowfish}\" alice\n"),
                1,
                "bcrypt",
                Some("5"),
            ),
        ] {
            let found = scan(name, &text);
            let all = sets(&found);
            assert_eq!(all.len(), 1, "{name}");
            let of = |key: &str| all[0].properties.get(key).map(String::as_str);
            assert_eq!(of("passwordHash.scheme"), Some(scheme), "{name}");
            assert_eq!(of("passwordHash.count"), Some("1"), "{name}");
            assert_eq!(of("passwordHash.lowestCost"), cost, "{name}");
            assert_eq!(all[0].occurrences[0].line, Some(line), "{name}");
            let dump = format!("{:?}", found.assets);
            assert!(
                !["saltsalt", "JJJJ", "KKKK", "LLLL", "ABAB", "CDCD", "alice"]
                    .iter()
                    .any(|part| dump.contains(part))
            );
        }
        // A comment, a document, program code, an argument of a script, and
        // values that are not as long as a hash.
        for (name, text) in [
            ("menu.lst", format!("#password --md5 {one}\n")),
            ("README.md", format!("password --md5 {one}\n")),
            ("test.c", format!("check(\"{one}\");\n")),
            ("a.sh", "echo $1$sep$2 \"$1$sep$abcdefgh\"\n".to_string()),
            ("a.sh", format!("other = \"{one}\"\n")),
            ("a.cfg", "password $1$saltsalt$short\n".to_string()),
            (
                "ks.cfg",
                "rootpw --iscrypted *\nrootpw --lock\n".to_string(),
            ),
            ("ks.cfg", "rootpw --iscrypted $ROOTPW\n".to_string()),
            ("ks.cfg", "rootpw --plaintext abJnggxhB/yWI\n".to_string()),
            ("a.sh", "useradd -p \"$(mkpw)\" -m alice\n".to_string()),
        ] {
            assert!(scan(name, &text).assets.is_empty(), "{name}: {text}");
        }
    }

    #[test]
    fn every_member_of_a_json_or_yaml_line_is_read() {
        let six = format!("$6$saltsaltsaltsalt${}", "J".repeat(86));
        let one = format!("$1$saltsalt${}", "K".repeat(22));
        let ssha = format!("{{SSHA}}{}", "L".repeat(32));
        for text in [
            format!("{{\"users\":[{{\"name\":\"a\",\"passwd\":\"{six}\"}},{{\"name\":\"b\",\"passwd\":\"{one}\"}}],\"bind\":\"{ssha}\"}}"),
            format!("{{ \"a\": \"{six}\", \"b\" : \"{one}\", \"userPassword\": \"{ssha}\" }}\n"),
            format!("\"a\": \"{six}\", \"b\": \"{one}\",\n\"c\": \"{ssha}\" }}\n"),
            format!("users: {{a: \"{six}\", b: {one}, 'c': '{ssha}'}}\n"),
            format!("a: \"{six}\" # the first\nb: {one} # the second\n- c: '{ssha}'\n"),
            format!("{{\"a\":\"!{six}\",\"b\":\"!!{one}\",\"c\":\"{ssha}\"}}"),
        ] {
            for name in ["users.json", "deploy.yaml", "notes"] {
                let found = scan(name, &text);
                let all: Vec<(&str, &str)> = sets(&found)
                    .iter()
                    .map(|a| {
                        let of = |key: &str| a.properties[key].as_str();
                        (of("passwordHash.scheme"), of("passwordHash.count"))
                    })
                    .collect();
                assert_eq!(all, [("ldap-ssha", "1"), ("md5crypt", "1"), ("sha512crypt", "1")], "{text}");
                let dump = format!("{:?}", found.assets);
                assert!(!["saltsalt", "JJJJ", "KKKK", "LLLL"].iter().any(|part| dump.contains(part)));
            }
        }
        // Two of one scheme on one line, a slash as JSON may write it, and an
        // attribute of a directory with a scheme that is not known.
        let slash = format!("$5$saltsaltsaltsalt$ab\\/{}", "M".repeat(40));
        let found = scan(
            "a.json",
            &format!("{{\"a\":\"{slash}\",\"b\":\"{slash}\"}}"),
        );
        assert_eq!(sets(&found)[0].properties["passwordHash.count"], "2");
        let found = scan(
            "a.json",
            "{\"userPassword\":\"{NEW-ONE}abcdefghijkl\",\"cn\":\"{NEW-ONE}abcdefghijkl\"}",
        );
        assert_eq!(
            sets(&found)[0].properties["passwordHash.scheme"],
            "not-recognised"
        );
        assert_eq!(sets(&found)[0].properties["passwordHash.count"], "1");
    }

    #[test]
    fn a_member_that_holds_no_hash_and_a_hash_that_is_no_member_give_nothing() {
        let hash = format!("$6$saltsaltsaltsalt${}", "N".repeat(86));
        for text in [
            "{\"path\": \"$HOME$/usr/local/bin\", \"note\": \"{MD5} is the name of a scheme\"}"
                .to_string(),
            "{\"pattern\": \"$1$\\\\w+$\\\\d+\", \"form\": \"{SSHA}\", \"price\": \"$5$\"}"
                .to_string(),
            format!("{{\"text\": \"{hash} is a hash\"}}"),
            format!("The field is written so: \"{hash}\"\n"),
            format!("x = found ? kept : \"{hash}\";\n"),
            format!("[\"a\", \"{hash}\"]\n"),
            format!("{{\"cut\": \"{hash}\n"),
        ] {
            assert!(scan("a.json", &text).is_empty(), "{text}");
        }
        // Many marks and no end: the time grows with the text only.
        for piece in [
            ":\"$",
            ":$",
            ":'$:\"$",
            "{a:\"\\\"$",
            "\"a\":\"!",
            ":pbkdf2:",
            ":\"md5$",
            "a:scrypt:$",
        ] {
            assert!(scan("a.json", &piece.repeat(200_000)).is_empty(), "{piece}");
        }
    }

    #[test]
    fn htpasswd_and_ldap_forms() {
        let found = scan(
            ".htpasswd",
            "admin:$apr1$saltsalt$EEEEEEEEEEEEEEEEEEEEEE\nuser:$2y$05$FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF\nold:{SHA}GGGGGGGGGGGGGGGGGGGGGGGGGGG=\n",
        );
        let all = sets(&found);
        assert_eq!(all.len(), 3);
        let bcrypt = all
            .iter()
            .find(|a| a.properties["passwordHash.scheme"] == "bcrypt")
            .unwrap();
        assert_eq!(bcrypt.properties["passwordHash.lowestCost"], "5");
        let ldif = scan(
            "users.ldif",
            "dn: uid=x,dc=example,dc=test\nuserPassword: {SSHA}HHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHH\nuserPassword: {CRYPT}$6$saltsaltsaltsalt$IIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIIII\n",
        );
        let schemes: Vec<&str> = sets(&ldif)
            .iter()
            .map(|a| a.properties["passwordHash.scheme"].as_str())
            .collect();
        assert_eq!(schemes, vec!["ldap-ssha", "sha512crypt"]);
    }

    #[test]
    fn weak_schemes_are_findings() {
        let mut inv = crate::model::Inventory::new(100);
        inv.absorb(scan("shadow", SHADOW));
        inv.finish();
        crate::assess::assess(&mut inv);
        let weak: Vec<&str> = inv
            .findings
            .iter()
            .filter(|f| f.rule == "weak/password-hash")
            .map(|f| f.asset_name.as_str())
            .collect();
        assert!(
            weak.contains(&"Password hashes (MD5 crypt): shadow"),
            "{weak:?}"
        );
        assert!(
            weak.contains(&"Password hashes (DES crypt): shadow"),
            "{weak:?}"
        );
        assert!(!weak.iter().any(|n| n.contains("SHA-512 crypt")));
    }

    #[test]
    fn text_that_only_looks_alike_gives_nothing() {
        // Thirteen characters in a file that is not a password file.
        assert!(scan("notes.txt", "old:abJnggxhB/yWI:1\n").is_empty());
        assert!(scan("prices.txt", "item:$5 each\nother:$1$\n").is_empty());
        assert!(scan("a.yaml", "key: value\nurl: http://x\n").is_empty());
        assert!(scan("shadow", "root:*:1::::::\n").is_empty());
    }

    #[test]
    fn dollar_signs_in_other_text_are_no_password_hash() {
        for text in [
            // From the font data of a PostScript file.
            "%r!?bT=kN%j<^Hg$45u>l_!`0-r&t9.:$1$=N06U]2_pqp=jtM>WRrO!B-t1Alq,\n",
            "price:$1$ and more words\n",
            "a:$1$onlyasaltnohash\n",
            "a:$6$saltsalt$half of it is prose\n",
            "hash: {MD5} is the name of a scheme\nuserPassword: {MD5} is a scheme\n",
        ] {
            assert!(scan("a.txt", text).is_empty(), "{text}");
        }
        for text in [
            "a:$1$saltsalt$CCCCCCCCCCCCCCCCCCCCCC:1::::::\n",
            "a:$5$rounds=9000$saltsalt$CCCCCCCCCCCCCCCCCCCCCC\n",
            "a:$argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHQ$CCCCCCCCCCCCCCCCCCCCCC\n",
            "a:$y$j9T$saltsalt$CCCCCCCCCCCCCCCCCCCCCC\n",
            "a:$2b$12$CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC\n",
            "userPassword: {SSHA}CCCCCCCCCCCCCCCCCCCCCC==\n",
        ] {
            assert!(!scan("a.txt", text).is_empty(), "{text}");
        }
    }

    #[test]
    fn the_hash_of_a_locked_account_is_still_a_stored_hash() {
        for mark in ["!", "!!"] {
            let found = scan(
                "shadow",
                &format!("a:{mark}$1$saltsalt$CCCCCCCCCCCCCCCCCCCCCC:19000:0:99999:7:::\n"),
            );
            assert_eq!(sets(&found).len(), 1, "{mark}");
        }
        // An account that never had a password holds none.
        for field in ["!", "!!", "*", "!*", "x", ""] {
            assert!(scan("shadow", &format!("a:{field}:19000:0:99999:7:::\n")).is_empty());
        }
    }

    fn schemes(found: &Found) -> Vec<(String, String, Option<String>)> {
        let of = |asset: &Asset, name: &str| asset.properties.get(name).cloned();
        sets(found)
            .into_iter()
            .map(|asset| {
                (
                    of(asset, "passwordHash.scheme").unwrap(),
                    of(asset, "passwordHash.count").unwrap(),
                    of(asset, "passwordHash.lowestCost"),
                )
            })
            .collect()
    }

    /// The prefixes of the manual page crypt(5), each with a hash of filler
    /// characters in the form that the page gives.
    #[test]
    fn every_scheme_of_the_manual_page_of_crypt_is_counted() {
        let c = |n: usize| "C".repeat(n);
        for (field, id, cost) in [
            (format!("$y$j9T$saltsalt${}", c(43)), "yescrypt", None),
            (format!("$gy$j9T$saltsalt${}", c(43)), "gost-yescrypt", None),
            (
                format!("$sm3y$j9T$saltsalt${}", c(43)),
                "sm3-yescrypt",
                None,
            ),
            (format!("$7$CU..../....saltsalt${}", c(43)), "scrypt", None),
            (format!("$2b$12${}", c(53)), "bcrypt", Some("12")),
            (
                format!("$6$saltsalt${}", c(86)),
                "sha512crypt",
                Some("5000"),
            ),
            (
                format!("$5$rounds=9000$saltsalt${}", c(43)),
                "sha256crypt",
                Some("9000"),
            ),
            (
                format!("$sm3$rounds=7000$saltsalt${}", c(43)),
                "sm3crypt",
                Some("7000"),
            ),
            (
                format!("$sha1$40000$saltsalt${}", c(28)),
                "sha1crypt",
                Some("40000"),
            ),
            (
                format!("$md5,rounds=4096$saltsalt${}", c(22)),
                "sunmd5",
                // The scheme adds the stated rounds to its own 4096.
                Some("8192"),
            ),
            (format!("$md5$saltsalt$${}", c(22)), "sunmd5", Some("4096")),
            (format!("$1$saltsalt${}", c(22)), "md5crypt", None),
            (format!("_J9..{}", c(15)), "bsdicrypt", None),
            (c(13), "descrypt", None),
            (format!("$3$${}", "c".repeat(32)), "nt", Some("1")),
        ] {
            let found = scan("shadow", &format!("a:{field}:19000:0:99999:7:::\n"));
            assert_eq!(
                schemes(&found),
                [(id.to_string(), "1".to_string(), cost.map(str::to_string))],
                "{field}"
            );
            let dump = format!("{:?}", found.assets);
            assert!(!dump.contains("saltsalt") && !dump.contains(&c(13)), "{id}");
        }
    }

    /// Where a hash belongs, one of a scheme that is not known is said. A
    /// mark, a word and the same text in another file are none.
    #[test]
    fn a_hash_of_a_scheme_that_is_not_known_is_counted_as_one() {
        for (name, text) in [
            ("shadow", "a:$zz$saltsalt$CCCCCCCCCCCC:1::::::\n"),
            (".htpasswd", "a:$1$onlyasaltnohash\n"),
            (".htpasswd", "a:{WHIRLPOOL}CCCCCCCCCCCCCCCC\n"),
            ("x.ldif", "userPassword: {FOO}CCCCCCCCCCCCCCCC\n"),
        ] {
            let found = scan(name, text);
            assert_eq!(schemes(&found).len(), 1, "{text}");
            assert_eq!(schemes(&found)[0].0, "not-recognised", "{text}");
            let mut inv = crate::model::Inventory::new(100);
            inv.absorb(found);
            inv.finish();
            crate::assess::assess(&mut inv);
            assert!(inv
                .findings
                .iter()
                .any(|f| f.rule == "review/not-identified"));
        }
        for (name, text) in [
            (
                "shadow",
                "a:*LK*:1::::::\nb:NP:1::::::\nc:********:1::::::\nd:x:1::::::\n",
            ),
            (
                "shadow",
                "a:*************:1::::::\nb:$5:1::::::\nc:$a$b:1::::::\n",
            ),
            (".htpasswd", "a:secret\n"),
            ("a.txt", "a:$zz$saltsalt$CCCCCCCCCCCC:1\n"),
            ("x.ldif", "userPassword: secret\nuserPassword:: c2VjcmV0\n"),
            (
                "x.ldif",
                "userPassword:: ====\nuserPassword::\nuserPassword:\n",
            ),
        ] {
            assert!(scan(name, text).is_empty(), "{text}");
        }
    }

    /// OpenLDAP writes `userPassword` in base64 and wraps long lines.
    #[test]
    fn a_password_of_a_directory_is_read_in_base64_and_over_several_lines() {
        let c = |n: usize| "C".repeat(n);
        let encoded =
            |text: &str| base64::engine::general_purpose::STANDARD.encode(text.as_bytes());
        let wrapped = |line: String| -> String {
            let (first, rest) = line.split_at(40);
            format!("{first}\n {rest}\n")
        };
        for (value, id, cost) in [
            (format!("{{SSHA}}{}", c(32)), "ldap-ssha", Some("1")),
            (format!("{{SSHA384}}{}", c(72)), "ldap-sha384", Some("1")),
            (
                format!("{{SSHA256.b64}}{}", c(56)),
                "ldap-sha256",
                Some("1"),
            ),
            (format!("{{crypt}}{}", c(13)), "descrypt", None),
            (
                format!("{{CRYPT}}$6$saltsalt${}", c(86)),
                "sha512crypt",
                Some("5000"),
            ),
            (
                format!(
                    "{{ARGON2}}$argon2id$v=19$m=65536,t=3,p=4$saltsalt${}",
                    c(43)
                ),
                "argon2",
                None,
            ),
            (
                format!("{{BLF-CRYPT}}$2y$05${}", c(53)),
                "bcrypt",
                Some("5"),
            ),
            (
                format!("{{PBKDF2-SHA512}}10000$saltsalt${}", c(86)),
                "pbkdf2",
                Some("10000"),
            ),
            (
                format!("{{PBKDF2}}$1$saltsalt$5000${}", c(40)),
                "pbkdf2",
                Some("5000"),
            ),
            (format!("{{PBKDF2_SHA256}}{}", c(80)), "pbkdf2", None),
        ] {
            let want = [(id.to_string(), "1".to_string(), cost.map(str::to_string))];
            for text in [
                format!("dn: cn=a\nuserPassword: {value}\ncn: a\n"),
                wrapped(format!("userPassword: {value}{}", " ".repeat(30))),
                format!("userPassword:: {}\nsn: b\n", encoded(&value)),
                wrapped(format!("userPassword:: {}", encoded(&value))),
                format!("olcRootPW:: {}\n", encoded(&value)),
                format!("userPassword;x-a:: {}\r\ncn: a\r\n", encoded(&value)),
            ] {
                let found = scan("export.ldif", &text);
                assert_eq!(schemes(&found), want, "{text}");
            }
        }
        // Two entries, one after the other: the second is not swallowed.
        let one = encoded(&format!("{{SSHA}}{}", c(32)));
        let found = scan(
            "b.ldif",
            &format!("userPassword:: {one}\nuserPassword:: {one}\n"),
        );
        assert_eq!(schemes(&found)[0].1, "2");
    }

    #[test]
    fn the_password_of_a_yaml_or_json_file_is_counted_like_that_of_any_text() {
        let hash = format!("$6$saltsalt${}", "C".repeat(86));
        for text in [
            format!("users:\n  - name: a\n    passwd: {hash}\n"),
            format!("- passwd: \"{hash}\"\n"),
            format!("password: '{hash}'\n"),
            format!("{{\n  \"password\": \"{hash}\",\n  \"b\": 1\n}}\n"),
        ] {
            assert_eq!(schemes(&scan("cloud.cfg", &text)).len(), 1, "{text}");
        }
        for text in [
            "price: $1$ and more words\n",
            "text: \"$HOME$/bin\"\n",
            "a: '{MD5} is the name of a scheme'\n",
        ] {
            assert!(scan("a.yaml", text).is_empty(), "{text}");
        }
    }

    /// All that is said about the hashes of a file: the scheme, the line, and
    /// the other properties.
    fn said(name: &str, text: &str) -> Vec<String> {
        let found = scan(name, text);
        sets(&found)
            .iter()
            .map(|asset| {
                let mut all = format!(
                    "{}@{}",
                    asset.properties["passwordHash.scheme"],
                    asset.occurrences[0].line.unwrap()
                );
                for (key, value) in &asset.properties {
                    if let Some(key) = key.strip_prefix("passwordHash.") {
                        if key != "scheme" && !(key == "count" && value == "1") {
                            all.push_str(&format!(" {key}={value}"));
                        }
                    }
                }
                all
            })
            .collect()
    }

    fn judged(name: &str, text: &str) -> Vec<(&'static str, crate::model::Severity)> {
        let mut inv = crate::model::Inventory::new(100);
        inv.absorb(scan(name, text));
        inv.finish();
        crate::assess::assess(&mut inv);
        inv.findings
            .iter()
            .filter(|f| {
                matches!(
                    f.rule,
                    "weak/password-hash" | "protection/low-iteration-count"
                ) && f.asset_name.starts_with("Password hashes")
            })
            .map(|f| (f.rule, f.severity))
            .collect()
    }

    fn of_grub(rounds: u32, salt: usize, hash: usize) -> String {
        format!(
            "grub.pbkdf2.sha512.{rounds}.{}.{}",
            "AB".repeat(salt),
            "CD".repeat(hash)
        )
    }

    #[test]
    fn few_iterations_of_a_stored_password_are_a_finding() {
        use crate::model::Severity::{High, Low, Medium};
        let few = "protection/low-iteration-count";
        for (rounds, want) in [
            (1, vec![("weak/password-hash", High)]),
            (2, vec![(few, Medium)]),
            (999, vec![(few, Medium)]),
            (1000, vec![(few, Low)]),
            (9999, vec![(few, Low)]),
            (10_000, vec![]),
        ] {
            let grub = format!("GRUB2_PASSWORD={}\n", of_grub(rounds, 64, 64));
            assert_eq!(judged("user.cfg", &grub), want, "{rounds}");
            let ldif = format!(
                "userPassword: {{PBKDF2-SHA256}}{rounds}$saltsaltsaltsalt${}\n",
                "C".repeat(43)
            );
            assert_eq!(judged("a.ldif", &ldif), want, "{rounds}");
        }
        // The rounds of SHA-512 crypt are judged by the manual of the scheme.
        let six = |rounds: u32| format!("a:$6$rounds={rounds}$saltsalt${}\n", "C".repeat(86));
        assert_eq!(judged("shadow", &six(1000)), [(few, Low)]);
        assert_eq!(judged("shadow", &six(9999)), []);
    }

    #[test]
    fn a_hash_of_grub_with_any_length_of_salt_and_hash_is_read() {
        for (value, want) in [
            (of_grub(10_000, 16, 64), "grub-pbkdf2@1 lowestCost=10000"),
            (
                of_grub(10_000, 15, 64),
                "grub-pbkdf2@1 lowestCost=10000 shortSalt=1",
            ),
            (
                of_grub(10_000, 4, 6),
                "grub-pbkdf2@1 lowestCost=10000 shortSalt=1",
            ),
            (of_grub(0, 64, 64), "grub-pbkdf2@1 costNotValid=1"),
            // Cut off, and an odd number of digits.
            ("grub.pbkdf2.sha512.10000.ABAB".into(), "not-recognised@1"),
            ("grub.pbkdf2.sha".into(), "not-recognised@1"),
            (
                "grub.pbkdf2.sha512.10000.ABAB.CDC".into(),
                "not-recognised@1",
            ),
        ] {
            for (name, text) in [
                ("grub.cfg", format!("password_pbkdf2 admin {value}\n")),
                ("user.cfg", format!("GRUB2_PASSWORD={value}\n")),
                (
                    "ks.cfg",
                    format!("bootloader --iscrypted --password={value}\n"),
                ),
                (
                    "ks.cfg",
                    format!("bootloader --password \"{value}\" --iscrypted\n"),
                ),
            ] {
                assert_eq!(said(name, &text), [want], "{text}");
            }
        }
    }

    #[test]
    fn every_hash_that_an_installer_takes_is_listed() {
        let c = |n: usize| "C".repeat(n);
        for (hash, want) in [
            (
                format!("$7$CU..../....saltsalt${}", c(43)),
                "scrypt@1 costParameters=N=16384,r=32,p=1",
            ),
            (
                format!("$gy$j9T$saltsalt${}", c(43)),
                "gost-yescrypt@1 costParameters=N=4096,r=32",
            ),
            (
                format!("$sm3$saltsalt${}", c(43)),
                "sm3crypt@1 lowestCost=5000",
            ),
            (
                format!("$sha1$40000$saltsalt${}", c(28)),
                "sha1crypt@1 lowestCost=40000",
            ),
            (
                format!("$md5$saltsalt$${}", c(22)),
                "sunmd5@1 lowestCost=4096",
            ),
            (
                format!("$md5,rounds=4096$saltsalt${}", c(22)),
                "sunmd5@1 lowestCost=8192",
            ),
            (c(13), "descrypt@1"),
            (format!("_J9..{}", c(15)), "bsdicrypt@1"),
            (format!("!!{}", c(13)), "descrypt@1"),
            // crypt(5) has no such scheme, or not in this form.
            (
                format!("$argon2id$v=19$m=65536,t=3,p=4$saltsalt${}", c(43)),
                "not-recognised@1",
            ),
            (format!("$y$j9T$saltsalt${}", c(22)), "not-recognised@1"),
            ("$1$saltsalt$short".into(), "not-recognised@1"),
            ("$6$salt".into(), "not-recognised@1"),
            (c(12), "not-recognised@1"),
        ] {
            for (name, text) in [
                ("ks.cfg", format!("rootpw --iscrypted {hash}\n")),
                ("ks.cfg", format!("\trootpw\t'{hash}'  --iscrypted\r\n")),
                (
                    "ks.cfg",
                    format!("user --name=a --iscrypted --password={hash}\n"),
                ),
                ("ks.cfg", format!("sshpw --username=a --iscrypted {hash}\n")),
                (
                    "preseed.cfg",
                    format!("d-i passwd/user-password-crypted password {hash}\n"),
                ),
                ("menu.lst", format!("password --encrypted {hash}\n")),
            ] {
                assert_eq!(said(name, &text), [want], "{text}");
            }
            let comment = format!("#rootpw --iscrypted {hash}\n");
            assert!(said("ks.cfg", &comment).is_empty());
        }
        // A script gives other words behind the option as well.
        assert_eq!(
            said("a.sh", &format!("usermod -p {} alice\n", c(13))),
            ["descrypt@1"]
        );
        assert!(said("a.sh", "usermod -p secret alice\n").is_empty());
    }

    #[test]
    fn an_answer_for_the_installer_goes_on_behind_a_backslash() {
        let one = format!("$1$saltsalt${}", "K".repeat(22));
        let question = "passwd/root-password-crypted";
        for text in [
            format!("d-i {question} password \\\n  {one}\n"),
            format!("d-i {question} \\\n password {one}\n"),
            format!("d-i \\\r\n {question} \\\r\n password {one}\r\n"),
        ] {
            assert_eq!(said("preseed.cfg", &text), ["md5crypt@1"], "{text}");
            assert_eq!(said("a.txt", &text).len(), 1, "{text}");
        }
        // The comment goes on, and the backslash at the end goes nowhere.
        let comment = format!("# d-i \\\nd-i {question} password {one}\n");
        assert!(said("preseed.cfg", &comment).is_empty());
        let end = format!("d-i {question} password {one}\nd-i a/b string c \\");
        assert_eq!(said("preseed.cfg", &end), ["md5crypt@1"]);
        let grub = format!("password_pbkdf2 root \\\n{}\n", of_grub(10_000, 64, 64));
        assert_eq!(said("grub.cfg", &grub), ["grub-pbkdf2@1 lowestCost=10000"]);
        let script = format!("usermod \\\n  -p '{one}' \\\n  alice\necho done\n");
        assert_eq!(said("a.sh", &script), ["md5crypt@1"]);
    }

    #[test]
    fn of_two_lines_for_one_password_the_last_counts() {
        let one = format!("$1$saltsalt${}", "K".repeat(22));
        let six = format!("$6$saltsaltsaltsalt${}", "J".repeat(86));
        let last = "sha512crypt@2 lowestCost=5000 notInEffect=MD5 crypt in line 1";
        let root = "passwd/root-password-crypted password";
        let two = format!("d-i {root} {one}\nd-i {root} {six}\n");
        assert_eq!(said("preseed.cfg", &two), [last]);
        let few = (
            "protection/low-iteration-count",
            crate::model::Severity::Low,
        );
        assert_eq!(judged("preseed.cfg", &two), [few]);
        let kickstart = format!("rootpw --iscrypted {one}\nrootpw --iscrypted {six}\n");
        assert_eq!(said("ks.cfg", &kickstart), [last]);
        let (few, many) = (of_grub(1, 64, 64), of_grub(20_000, 64, 64));
        let grub = format!("password_pbkdf2 \"admin\" {few}\npassword_pbkdf2 admin {many}\n");
        assert_eq!(
            said("grub.cfg", &grub),
            ["grub-pbkdf2@2 lowestCost=20000 notInEffect=GRUB 2, PBKDF2-SHA-512 in line 1"]
        );
        assert_eq!(judged("grub.cfg", &grub), []);
        // The last one is empty, or the password itself.
        for (name, text) in [
            ("preseed.cfg", format!("d-i {root} {one}\nd-i {root}\n")),
            ("ks.cfg", format!("rootpw --iscrypted {one}\nrootpw abc\n")),
            (
                "grub.cfg",
                format!("password_pbkdf2 a {few}\npassword a abc\n"),
            ),
        ] {
            assert!(said(name, &text).is_empty(), "{text}");
        }
        // Other questions, other users, a flag, a commented line, a lock
        // without a password, and lines that do not run in any case.
        for (name, text, count) in [
            (
                "preseed.cfg",
                format!("d-i {root} {one}\nd-i passwd/user-password-crypted password {one}\n"),
                2,
            ),
            (
                "preseed.cfg",
                format!("d-i {root} {one}\nd-i passwd/root-password-crypted seen false\n#d-i {root} {six}\n"),
                1,
            ),
            ("ks.cfg", format!("rootpw --iscrypted {one}\nrootpw --lock\n"), 1),
            (
                "ks.cfg",
                format!("user --name=a --iscrypted --password={one}\nuser --name=b --iscrypted --password={one}\n"),
                2,
            ),
            (
                "ks.cfg",
                format!("rootpw --iscrypted {one}\n%pre\ncat > /tmp/a << EOF\nrootpw --iscrypted {one}\nEOF\n%end\n"),
                2,
            ),
            (
                "ks.cfg",
                format!("{{% if a %}}\nrootpw --iscrypted {one}\n{{% else %}}\nrootpw --iscrypted {one}\n{{% endif %}}\n"),
                2,
            ),
            (
                "menu.sh",
                format!("if a; then\npassword_pbkdf2 a {few}\nelse\npassword_pbkdf2 a {few}\nfi\npassword_pbkdf2 b {few}\n"),
                3,
            ),
        ] {
            let found = scan(name, &text);
            assert_eq!(schemes(&found).len(), 1, "{text}");
            assert_eq!(schemes(&found)[0].1, count.to_string(), "{text}");
            assert!(!sets(&found)[0]
                .properties
                .contains_key("passwordHash.notInEffect"));
        }
    }

    #[test]
    fn a_cost_that_a_scheme_does_not_allow_is_no_cost() {
        let c = |n: usize| "C".repeat(n);
        for (field, want) in [
            ("$6$rounds=0$", "sha512crypt@1 costNotValid=1"),
            ("$6$rounds=1$", "sha512crypt@1 costNotValid=1"),
            ("$6$rounds=999$", "sha512crypt@1 costNotValid=1"),
            ("$6$rounds=05000$", "sha512crypt@1 costNotValid=1"),
            ("$6$rounds=1000000000$", "sha512crypt@1 costNotValid=1"),
            ("$6$rounds=x$", "sha512crypt@1 costNotValid=1"),
            ("$6$rounds=abc$", "sha512crypt@1 costNotValid=1"),
            ("$pbkdf2-sha256$0$", "pbkdf2@1 costNotValid=1"),
            ("$pbkdf2-sha256$i=0,l=32$", "pbkdf2@1 costNotValid=1"),
            ("$6$rounds=1000$", "sha512crypt@1 lowestCost=1000"),
            ("$5$rounds=999999999$", "sha256crypt@1 lowestCost=999999999"),
            ("$2b$03$", "bcrypt@1 costNotValid=1"),
            ("$2b$99$", "bcrypt@1 costNotValid=1"),
            ("$2b$04$", "bcrypt@1 lowestCost=4"),
            ("$2y$31$", "bcrypt@1 lowestCost=31"),
        ] {
            let text = format!("a:{field}saltsalt${}:1::::::\n", c(43));
            assert_eq!(said("shadow", &text), [want]);
            // Only the lowest count that is allowed is a finding.
            let few = usize::from(field == "$6$rounds=1000$");
            assert_eq!(judged("shadow", &text).len(), few, "{field}");
        }
        // Solaris adds the number to 4096 rounds of its own.
        let sun = format!("a:$md5,rounds=1$saltsalt${}:1::::::\n", c(22));
        assert_eq!(said("shadow", &sun), ["sunmd5@1 lowestCost=4097"]);
        assert!(!judged("shadow", &sun)
            .iter()
            .any(|(rule, _)| *rule == "weak/password-hash"));
    }

    #[test]
    fn a_cost_of_several_numbers_is_shown_with_the_lowest_first() {
        let argon = |numbers: &str| format!("a:$argon2id$v=19${numbers}$saltsalt$CCCCCCCCCC\n");
        assert_eq!(
            said(
                ".htpasswd",
                &(argon("m=65536,t=3,p=4") + &argon("m=8,t=1,p=1") + &argon("m=8,t=1,p=1"))
            ),
            ["argon2@1 costParameters=m=8,t=1,p=1; m=65536,t=3,p=4 count=3"]
        );
        for (text, want) in [
            (argon("m=8,t=1"), "argon2@1 costNotRead=1"),
            (argon("m=8x,t=1,p=1"), "argon2@1 costNotRead=1"),
            (
                format!("a:$y$jFT$saltsalt${}:1::::::\n", "C".repeat(43)),
                "yescrypt@1 costParameters=N=262144,r=32",
            ),
            (
                format!("a:$y$j9T9$saltsalt${}:1::::::\n", "C".repeat(43)),
                "yescrypt@1 costNotRead=1",
            ),
            (
                format!("a:$7$C$saltsalt${}:1::::::\n", "C".repeat(43)),
                "scrypt@1 costNotRead=1",
            ),
        ] {
            assert_eq!(said("shadow", &text), [want], "{text}");
        }
    }

    #[test]
    fn the_names_of_dovecot_for_unsalted_hashes_are_known() {
        for (value, want) in [
            (
                format!("{{SHA1}}{}=", "C".repeat(27)),
                "ldap-sha@1 lowestCost=1",
            ),
            (
                format!("{{SHA1.hex}}{}", "c".repeat(40)),
                "ldap-sha@1 lowestCost=1",
            ),
            (
                format!("{{PLAIN-MD5}}{}", "c".repeat(32)),
                "ldap-md5@1 lowestCost=1",
            ),
            (
                format!("{{ldap-md5}}{}==", "C".repeat(22)),
                "ldap-md5@1 lowestCost=1",
            ),
            (format!("{{SHA2}}{}", "C".repeat(27)), "not-recognised@1"),
        ] {
            assert_eq!(said("a.ldif", &format!("userPassword: {value}\n")), [want]);
        }
    }

    #[test]
    fn a_file_that_ends_in_the_middle_of_a_hash_names_no_scheme_for_it() {
        let one = format!("$1$saltsalt${}", "K".repeat(22));
        for start in [
            "rootpw --iscrypted ",
            "d-i passwd/root-password-crypted password ",
        ] {
            let whole = format!("{start}{one}");
            assert_eq!(said("a.cfg", &format!("\u{feff}{whole}")), ["md5crypt@1"]);
            for end in 0..whole.len() {
                let read = said("a.cfg", &whole[..end]);
                // `$1` alone is what a script calls its first argument.
                let cut_hash = end >= start.len() + 3;
                let want: &[&str] = if cut_hash { &["not-recognised@1"] } else { &[] };
                assert_eq!(read, want, "{}", &whole[..end]);
            }
        }
    }

    fn property(found: &Found, name: &str) -> Vec<Option<String>> {
        sets(found)
            .iter()
            .map(|asset| asset.properties.get(name).cloned())
            .collect()
    }

    fn rules_of(found: Found) -> Vec<(&'static str, String, String)> {
        let mut inv = crate::model::Inventory::new(100);
        inv.absorb(found);
        inv.finish();
        crate::assess::assess(&mut inv);
        inv.findings
            .iter()
            .filter(|f| f.rule != "lifecycle/hash-function-ends")
            .map(|f| (f.rule, format!("{:?}", f.severity), f.message.clone()))
            .collect()
    }

    /// The hashes of Django and Werkzeug, made of filler characters.
    fn unmarked() -> Vec<(String, &'static str, &'static str, Option<&'static str>)> {
        let c = |n: usize| "C".repeat(n);
        let hex = |n: usize| "c".repeat(n);
        let pbkdf2 = "Password hashes (PBKDF2-SHA-256): ";
        vec![
            (
                format!("pbkdf2_sha256$1000$saltsalt${}=", c(43)),
                "pbkdf2",
                pbkdf2,
                Some("1000"),
            ),
            (
                format!("pbkdf2_sha1$600000$saltsalt${}=", c(27)),
                "pbkdf2",
                "Password hashes (PBKDF2-SHA-1): ",
                Some("600000"),
            ),
            (
                format!("pbkdf2:sha256:1000$saltsalt${}", hex(64)),
                "pbkdf2",
                pbkdf2,
                Some("1000"),
            ),
            (
                format!("pbkdf2:sha512:50000$saltsalt${}", hex(128)),
                "pbkdf2",
                "Password hashes (PBKDF2-SHA-512): ",
                Some("50000"),
            ),
            (
                format!("bcrypt_sha256$$2b$12${}", c(53)),
                "bcrypt",
                "Password hashes (bcrypt): ",
                Some("12"),
            ),
            (
                format!("bcrypt$$2b$04${}", c(53)),
                "bcrypt",
                "Password hashes (bcrypt): ",
                Some("4"),
            ),
            (
                format!("argon2$argon2id$v=19$m=102400,t=2,p=8$saltsalt${}", c(43)),
                "argon2",
                "Password hashes (Argon2id): ",
                None,
            ),
            (
                format!("scrypt$16384$saltsalt$8$5${}==", c(86)),
                "scrypt",
                "Password hashes (scrypt): ",
                None,
            ),
            (
                format!("scrypt:32768:8:1$saltsalt${}", hex(128)),
                "scrypt",
                "Password hashes (scrypt): ",
                None,
            ),
            (
                format!("md5$saltsalt${}", hex(32)),
                "md5-one-pass",
                "Password hashes (MD5, one pass (md5$)): ",
                Some("1"),
            ),
            (
                format!("sha1$${}", hex(40)),
                "sha1-one-pass",
                "Password hashes (SHA-1, one pass (sha1$)): ",
                Some("1"),
            ),
        ]
    }

    #[test]
    fn the_hashes_of_django_and_werkzeug_are_counted() {
        for (hash, id, name, cost) in unmarked() {
            for (file, text, line) in [
                ("shadow", format!("# c\na:{hash}:19000:0:99999:7:::\n"), 2),
                ("shadow", format!("a:!{hash}:19000::::::\n"), 1),
                ("users.yaml", format!("users:\n  - pw: \"{hash}\"\n"), 2),
                ("users.yaml", format!("a: '{hash}'\n"), 1),
                ("users.yaml", format!("\n\npassword: {hash}\n"), 3),
                (
                    "users.json",
                    format!("[{{\"pk\":1,\"password\":\"{hash}\",\"b\":1}}]"),
                    1,
                ),
                (
                    "users.json",
                    format!("{{\n  \"password\" : \"{hash}\",\n}}"),
                    2,
                ),
            ] {
                let found = scan(file, &text);
                let want = (id.to_string(), "1".to_string(), cost.map(str::to_string));
                assert_eq!(schemes(&found), [want], "{text}");
                assert_eq!(sets(&found)[0].name, format!("{name}{file}"));
                assert_eq!(sets(&found)[0].occurrences[0].line, Some(line), "{text}");
                assert_eq!(property(&found, "passwordHash.costNotRead"), [None]);
                let dump = format!("{:?}", found.assets).to_lowercase();
                assert!(
                    !dump.contains("saltsalt") && !dump.contains("cccccccc"),
                    "{text}"
                );
            }
            // Commented out, in the middle of words, and cut off.
            assert!(scan("a.yaml", &format!("# password: {hash}\n")).is_empty());
            assert!(scan("a.yaml", &format!("text: see {hash} here\n")).is_empty());
            if id != "argon2" {
                let cut = hash.get(..hash.len() - 3).unwrap();
                assert!(
                    scan("a.yaml", &format!("password: \"{cut}\"\n")).is_empty(),
                    "{cut}"
                );
                // Where a hash belongs, one that is cut off is said.
                let found = scan("shadow", &format!("a:{cut}:1::::::\n"));
                assert_eq!(schemes(&found)[0].0, "not-recognised", "{cut}");
            }
        }
        // Two of them in the short form of YAML.
        let hex = "c".repeat(64);
        let text = format!(
            "u: {{a: pbkdf2:sha256:900$saltsalt${hex}, b: pbkdf2:sha256:800$saltsalt${hex}}}\n"
        );
        let want = (
            "pbkdf2".to_string(),
            "2".to_string(),
            Some("800".to_string()),
        );
        assert_eq!(schemes(&scan("a.yaml", &text)), [want]);
    }

    #[test]
    fn text_with_the_name_of_a_scheme_is_no_password_hash() {
        let (c, hex) = ("C".repeat(43), "c".repeat(64));
        for text in [
            "hash: md5$\nmethod: pbkdf2:sha256:600000\nkdf: scrypt:32768:8:1\n".to_string(),
            "cache: \"md5$abc$def\"\nname: \"sha256$x$y\"\n".to_string(),
            "a: \"scrypt$ and more\"\nb: \"pbkdf2_sha256$%d$%s$%s\"\n".to_string(),
            // No salt, a count that is no number, another function, another length.
            format!("a: \"pbkdf2_sha256$1000$${c}=\"\n"),
            format!("a: \"pbkdf2_sha256$many$saltsalt${c}=\"\n"),
            format!("a: \"pbkdf2_sha256$+1000$saltsalt${c}=\"\n"),
            format!("a: \"pbkdf2_sha999$1000$saltsalt${c}=\"\n"),
            format!("a: \"pbkdf2:sha999:1000$saltsalt${hex}\"\n"),
            format!("a: \"pbkdf2:sha512:1000$saltsalt${hex}\"\n"),
            format!("a: \"pbkdf2:sha256:1000$salt salt${hex}\"\n"),
            format!("a: \"scrypt:32768:8$saltsalt${hex}{hex}\"\n"),
            format!("a: \"md5$saltsalt${hex}\"\n"),
        ] {
            assert!(scan("a.yaml", &text).is_empty(), "{text}");
        }
    }

    /// `@phc/pbkdf2` for Node.js writes `pbkdf2-sha1`, passlib `pbkdf2`.
    #[test]
    fn both_names_of_pbkdf2_over_sha_1_are_one() {
        let c = "C".repeat(27);
        for name in ["pbkdf2-sha1$i=100", "pbkdf2$100"] {
            let found = scan("a.yaml", &format!("a: \"${name}$saltsalt${c}\"\n"));
            let entry = found
                .assets
                .iter()
                .find(|a| a.name == "Password hashes (PBKDF2-SHA-1): a.yaml")
                .unwrap();
            assert_eq!(entry.properties["passwordHash.lowestCost"], "100", "{name}");
        }
        let text = format!("#a: \"$pbkdf2-sha1$i=100$saltsalt${c}\"\n");
        assert!(scan("a.yaml", &text).is_empty());
    }

    #[test]
    fn a_cost_is_read_in_every_form_and_said_when_it_is_not() {
        let c = |n: usize| "C".repeat(n);
        let argon2 = |setting: &str| format!("$argon2id${setting}$saltsalt${}", c(43));
        let pbkdf2 = |setting: &str| format!("$pbkdf2-sha256${setting}$saltsalt${}", c(43));
        // The count, the cost of several numbers, and how many were not read.
        for (hash, count, several, not_read) in [
            (pbkdf2("100"), Some("100"), None, None),
            (pbkdf2("i=100"), Some("100"), None, None),
            (pbkdf2("i=100,l=32"), Some("100"), None, None),
            (pbkdf2("l=32,i=100"), Some("100"), None, None),
            (pbkdf2("v=1$i=100"), Some("100"), None, None),
            (pbkdf2("l=32"), None, None, Some("1")),
            (pbkdf2("i=1,i=100"), None, None, Some("1")),
            (pbkdf2("i=abc"), None, None, Some("1")),
            (pbkdf2("99999999999999999999999"), None, None, Some("1")),
            (
                argon2("v=19$m=1024,t=1,p=1"),
                None,
                Some("m=1024,t=1,p=1"),
                None,
            ),
            (argon2("m=1024,t=1,p=1"), None, Some("m=1024,t=1,p=1"), None),
            (
                argon2("v=19$p=4,t=3,m=65536"),
                None,
                Some("m=65536,t=3,p=4"),
                None,
            ),
            (
                argon2("v=19$m=64,t=3,p=4,keyid=ab"),
                None,
                Some("m=64,t=3,p=4"),
                None,
            ),
            (argon2("v=19$m=65536,t=3"), None, None, Some("1")),
            (argon2("v=19"), None, None, Some("1")),
            (
                format!("$scrypt$ln=10,r=8,p=1$saltsalt${}", c(43)),
                None,
                Some("N=1024,r=8,p=1"),
                None,
            ),
            (
                format!("$scrypt$ln=64,r=8,p=1$saltsalt${}", c(43)),
                None,
                None,
                Some("1"),
            ),
            (format!("$scrypt$saltsalt${}", c(43)), None, None, Some("1")),
            // From crypt(5): `$7$` has N = 2^14 here, and `j9T` is the default.
            (
                format!("$7$CU..../....saltsalt${}", c(43)),
                None,
                Some("N=16384,r=32,p=1"),
                None,
            ),
            (
                format!("$7$C!U..../....saltsalt${}", c(43)),
                None,
                None,
                None,
            ),
            (
                format!("$y$j9T$saltsalt${}", c(43)),
                None,
                Some("N=4096,r=32"),
                None,
            ),
            (
                format!("$gy$jFT$saltsalt${}", c(43)),
                None,
                Some("N=262144,r=32"),
                None,
            ),
            // The bits of p and t, then p = 2 + 1 and t = 1 + 3.
            (
                format!("$y$j9T0/1$saltsalt${}", c(43)),
                None,
                Some("N=4096,r=32,p=3,t=4"),
                None,
            ),
            (format!("$y$j9$saltsalt${}", c(43)), None, None, Some("1")),
            (format!("$2b$04${}", c(53)), Some("4"), None, None),
            (
                format!("$6$rounds=1000$saltsalt${}", c(86)),
                Some("1000"),
                None,
                None,
            ),
            (
                format!("$md5,rounds=904$saltsalt$${}", c(22)),
                Some("5000"),
                None,
                None,
            ),
            (
                format!("$md5$rounds=904$saltsalt$${}", c(22)),
                Some("5000"),
                None,
                None,
            ),
            (
                format!("$md5,rounds=x$saltsalt$${}", c(22)),
                None,
                None,
                Some("1"),
            ),
        ] {
            let found = scan("shadow", &format!("a:{hash}:1::::::\n"));
            let own = |text: Option<&str>| [text.map(str::to_string)];
            assert_eq!(
                property(&found, "passwordHash.lowestCost"),
                own(count),
                "{hash}"
            );
            assert_eq!(
                property(&found, "passwordHash.costParameters"),
                own(several),
                "{hash}"
            );
            assert_eq!(
                property(&found, "passwordHash.costNotRead"),
                own(not_read),
                "{hash}"
            );
            let dump = format!("{:?}", found.assets);
            assert!(
                !dump.contains("saltsalt") && !dump.contains("CCCC"),
                "{hash}"
            );
        }
        // Several costs in one file: each once, the lowest first, and no more
        // than eight of them.
        let line = |setting: &str| format!("a:{}:1::::::\n", argon2(setting));
        let text = line("m=65536,t=3,p=4") + &line("m=1024,t=1,p=1") + &line("m=65536,t=3,p=4");
        let found = scan("shadow", &text);
        assert_eq!(
            property(&found, "passwordHash.costParameters"),
            [Some("m=1024,t=1,p=1; m=65536,t=3,p=4".to_string())]
        );
        let text: String = (1..=20)
            .rev()
            .map(|t| line(&format!("m=64,t={t},p=1")))
            .collect();
        let costs = property(&scan("shadow", &text), "passwordHash.costParameters");
        let costs = costs[0].as_deref().unwrap();
        assert!(costs.starts_with("m=64,t=1,p=1; m=64,t=2,p=1; "), "{costs}");
        assert!(
            costs.ends_with("; m=64,t=8,p=1; and higher ones"),
            "{costs}"
        );
    }

    #[test]
    fn two_functions_under_one_scheme_are_kept_apart_in_any_order() {
        let c = "C".repeat(43);
        let of = |id: &str, setting: &str| format!("a:${id}${setting}$saltsalt${c}:1::::::\n");
        let many = of("pbkdf2-sha512", "600000");
        let few = of("pbkdf2", "100");
        let id = of("argon2id", "v=19$m=65536,t=3,p=4");
        let d = of("argon2d", "v=19$m=8,t=1,p=1");
        for text in [
            [&many, &few, &id, &d].map(String::as_str).concat(),
            [&d, &id, &few, &many].map(String::as_str).concat(),
        ] {
            let found = scan("shadow", &text);
            let all: Vec<(&str, &str, Option<&str>)> = sets(&found)
                .iter()
                .map(|a| {
                    let of = |key: &str| a.properties.get(key).map(String::as_str);
                    (
                        a.name.as_str(),
                        of("passwordHash.count").unwrap(),
                        of("passwordHash.lowestCost").or(of("passwordHash.costParameters")),
                    )
                })
                .collect();
            assert_eq!(
                all,
                [
                    (
                        "Password hashes (Argon2d): shadow",
                        "1",
                        Some("m=8,t=1,p=1")
                    ),
                    (
                        "Password hashes (Argon2id): shadow",
                        "1",
                        Some("m=65536,t=3,p=4")
                    ),
                    ("Password hashes (PBKDF2-SHA-1): shadow", "1", Some("100")),
                    (
                        "Password hashes (PBKDF2-SHA-512): shadow",
                        "1",
                        Some("600000")
                    ),
                ]
            );
            let found = rules_of(found);
            assert_eq!(found.len(), 1, "{found:?}");
            assert_eq!(found[0].0, "protection/low-iteration-count");
            assert!(found[0].2.contains("PBKDF2-SHA-1 and 100 "), "{found:?}");
        }
    }

    #[test]
    fn few_rounds_of_stored_passwords_are_one_finding() {
        let c = |n: usize| "C".repeat(n);
        let low = "protection/low-iteration-count";
        for (name, hash, want) in [
            (
                "shadow",
                format!("$pbkdf2-sha256$100$saltsalt${}", c(43)),
                Some((low, "Medium")),
            ),
            (
                "shadow",
                format!("$pbkdf2-sha256$i=999,l=32$saltsalt${}", c(43)),
                Some((low, "Medium")),
            ),
            (
                "shadow",
                format!("$pbkdf2-sha256$1000$saltsalt${}", c(43)),
                Some((low, "Low")),
            ),
            (
                "shadow",
                format!("$pbkdf2-sha256$9999$saltsalt${}", c(43)),
                Some((low, "Low")),
            ),
            (
                "shadow",
                format!("$pbkdf2-sha256$10000$saltsalt${}", c(43)),
                None,
            ),
            (
                "a.yaml",
                format!("pbkdf2_sha256$10$saltsalt${}=", c(43)),
                Some((low, "Medium")),
            ),
            (
                "a.ldif",
                format!("{{PBKDF2-SHA256}}100$saltsalt${}", c(43)),
                Some((low, "Medium")),
            ),
            // One round is one pass, and said once.
            (
                "shadow",
                format!("$pbkdf2-sha256$1$saltsalt${}", c(43)),
                Some(("weak/password-hash", "High")),
            ),
            (
                "shadow",
                format!("$5$rounds=1000$saltsalt${}", c(43)),
                Some((low, "Low")),
            ),
            (
                "shadow",
                format!("$6$saltsalt${}", c(86)),
                Some((low, "Low")),
            ),
            (
                "shadow",
                format!("!$6$saltsalt${}", c(86)),
                Some((low, "Low")),
            ),
            (
                "shadow",
                format!("$sm3$saltsalt${}", c(43)),
                Some((low, "Low")),
            ),
            ("shadow", format!("$6$rounds=5001$saltsalt${}", c(86)), None),
            (
                "shadow",
                format!("$6$rounds=656000$saltsalt${}", c(86)),
                None,
            ),
            // Shown and not judged.
            ("shadow", format!("$2b$04${}", c(53)), None),
            (
                "shadow",
                format!("$argon2id$v=19$m=8,t=1,p=1$saltsalt${}", c(43)),
                None,
            ),
            ("shadow", format!("$7$/6..../....saltsalt${}", c(43)), None),
        ] {
            let user = if name == "a.ldif" {
                "userPassword"
            } else {
                "a"
            };
            let found = rules_of(scan(name, &format!("{user}: {hash}\n")));
            let all: Vec<(&str, &str)> = found.iter().map(|f| (f.0, f.1.as_str())).collect();
            assert_eq!(all, want.into_iter().collect::<Vec<_>>(), "{hash}");
        }
        // The rounds of GRUB.
        let grub = format!(
            "grub.pbkdf2.sha512.500.{}.{}",
            "AB".repeat(32),
            "CD".repeat(64)
        );
        let found = rules_of(scan("grub.cfg", &format!("password_pbkdf2 root {grub}\n")));
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].0, low);
        assert!(found[0].2.contains("PBKDF2-SHA-512 and 500 "), "{found:?}");
    }
}
