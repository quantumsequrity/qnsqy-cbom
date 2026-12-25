//! The policy files of Sequoia PGP (`sequoia.config`, `rpm-sequoia.config`):
//! which hashes, ciphers, kinds of keys and sizes its programs accept, and
//! until when. The second one is the policy of the package manager.
//!
//! What a policy rejects is not in use: it is named as rejected, and gives no
//! algorithm. What it accepts until a day is judged on the day of the scan.
//!
//! Source: the documentation of the crate `sequoia-policy-config`, version
//! 0.8.2 (the sections, the names of the algorithms, `always`, `never` and a
//! date, and `default_disposition`), read on 22 December 2026; its source
//! (`parse_time`, `check_sections`, `parse_bytes`) and `signature` in
//! `policy.rs` of `sequoia-openpgp` 2.0.0, read on 24 December 2026. The
//! library refuses the whole file for one name or value that it does not take.
//! What can be read of such a file is reported, and that something was not
//! recognised.

use super::{lines, Setting};
use crate::knowledge::names;
use crate::model::{AlgorithmSpec, Family, Found, ProtocolType};
use crate::readers::packages::walk::{self, Seen, Step};
use std::collections::{BTreeMap, BTreeSet};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

const HASHES: &str = "hash_algorithms";
const CIPHERS: &str = "symmetric_algorithms";
const KEYS: &str = "asymmetric_algorithms";
const AEAD: &str = "aead_algorithms";
/// The property that says that signatures over SHA-1 are accepted.
pub(crate) const SHA1_SIGNATURES: &str = "openpgp.policy.sha1Signatures";
/// The sections, and what each one is about.
const SECTIONS: &[(&str, &str)] = &[
    (HASHES, "hash functions"),
    (CIPHERS, "ciphers"),
    (KEYS, "kinds of keys"),
    (AEAD, "modes of encryption"),
];
/// The words that show that a file is such a policy.
pub(super) const WORDS: &[&str] = &["_algorithms"];

/// The name of the policy, and the name this tool knows the algorithm by.
const NAMES: &[(&str, &str, &str)] = &[
    (HASHES, "md5", "MD5"),
    (HASHES, "sha1", "SHA-1"),
    (HASHES, "ripemd160", "RIPEMD-160"),
    (HASHES, "sha224", "SHA-224"),
    (HASHES, "sha256", "SHA-256"),
    (HASHES, "sha384", "SHA-384"),
    (HASHES, "sha512", "SHA-512"),
    (HASHES, "sha3-256", "SHA3-256"),
    (HASHES, "sha3-512", "SHA3-512"),
    (CIPHERS, "idea", "IDEA"),
    (CIPHERS, "tripledes", "3DES"),
    (CIPHERS, "cast5", "CAST5"),
    (CIPHERS, "blowfish", "Blowfish"),
    (CIPHERS, "aes128", "AES-128"),
    (CIPHERS, "aes192", "AES-192"),
    (CIPHERS, "aes256", "AES-256"),
    (CIPHERS, "twofish", "Twofish"),
    (CIPHERS, "camellia128", "Camellia-128"),
    (CIPHERS, "camellia192", "Camellia-192"),
    (CIPHERS, "camellia256", "Camellia-256"),
    (KEYS, "cv25519", "X25519"),
    (KEYS, "x25519", "X25519"),
    (KEYS, "ed25519", "Ed25519"),
    (KEYS, "x448", "X448"),
    (KEYS, "ed448", "Ed448"),
    (KEYS, "eddsa", "EdDSA"),
];
/// The curves that a kind of key stands for: it signs, or it encrypts.
const CURVES: &[(&str, &str)] = &[
    ("nistp256", "P-256"),
    ("nistp384", "P-384"),
    ("nistp521", "P-521"),
    ("brainpoolp256", "brainpoolP256r1"),
    ("brainpoolp384", "brainpoolP384r1"),
    ("brainpoolp512", "brainpoolP512r1"),
];
/// What a quantum computer does not break. Two algorithms in one name are
/// used together, and are no choice between them.
const POST_QUANTUM: &[(&str, &str)] = &[
    ("mldsa65-ed25519", "ML-DSA-65+Ed25519"),
    ("mldsa87-ed448", "ML-DSA-87+Ed448"),
    ("slhdsa128s", "SLH-DSA-SHAKE-128s"),
    ("slhdsa128f", "SLH-DSA-SHAKE-128f"),
    ("slhdsa256s", "SLH-DSA-SHAKE-256s"),
    ("mlkem768-x25519", "ML-KEM-768+X25519"),
    ("mlkem1024-x448", "ML-KEM-1024+X448"),
];
const MODES: &[(&str, &str)] = &[("eax", "EAX"), ("ocb", "OCB"), ("gcm", "GCM")];

/// How long something is accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Until {
    Always,
    Never,
    /// Until this second since 1970
    Day(i64),
}

impl Until {
    fn accepted(&self, now: i64) -> bool {
        match self {
            Self::Always => true,
            Self::Never => false,
            Self::Day(end) => now < *end,
        }
    }
}

/// `always`, `never`, or a date in quotes.
fn until(value: &str) -> Option<Until> {
    match value {
        "always" => Some(Until::Always),
        "never" => Some(Until::Never),
        date => time_of(date),
    }
}

/// A time with its offset (RFC 3339), or a date, which is midnight in UTC. A
/// time without an offset is refused by the library (`parse_time`).
fn time_of(value: &str) -> Option<Until> {
    let (day, time) = (value.get(..10)?, value.get(10..)?);
    let whole = match time.as_bytes().first() {
        None => format!("{day}T00:00:00Z"),
        Some(b'T' | b't' | b' ') => format!("{day}T{}", time.get(1..)?.to_ascii_uppercase()),
        Some(_) => return None,
    };
    let at = OffsetDateTime::parse(&whole, &Rfc3339).ok()?;
    Some(Until::Day(at.unix_timestamp()))
}

/// The end of a time of acceptance in UTC: the day alone where it is midnight.
fn shown_time(end: i64) -> String {
    let Ok(at) = OffsetDateTime::from_unix_timestamp(end) else {
        return "a time that is not shown".to_string();
    };
    if at.time() == time::Time::MIDNIGHT {
        return at.date().to_string();
    }
    format!(
        "{} {:02}:{:02}:{:02} UTC",
        at.date(),
        at.hour(),
        at.minute(),
        at.second()
    )
}

/// An algorithm of the policy.
enum Named {
    One(Box<AlgorithmSpec>, String),
    /// Its name, where it stands in no list of algorithms of a setting
    PostQuantum(&'static str),
    Mode(&'static str),
}

fn named(section: &str, name: &str) -> Option<Named> {
    let find = |table: &[(&str, &'static str)]| {
        table
            .iter()
            .find(|(word, _)| *word == name)
            .map(|(_, known)| *known)
    };
    if section == AEAD {
        return find(MODES).map(Named::Mode);
    }
    let one = |spec: AlgorithmSpec| {
        let shown = spec.name();
        Some(Named::One(Box::new(spec), shown))
    };
    if section == KEYS {
        if let Some(known) = find(POST_QUANTUM) {
            return Some(Named::PostQuantum(known));
        }
        if let Some(curve) = find(CURVES).and_then(names::curve) {
            return one(AlgorithmSpec::new(Family::Ec).on(curve));
        }
        for (word, family) in [
            ("rsa", Family::Rsa),
            ("elgamal", Family::ElGamal),
            ("dsa", Family::Dsa),
        ] {
            if let Some(bits) = name.strip_prefix(word) {
                let bits = bits.parse::<u32>().ok()?;
                return matches!(bits, 1024 | 2048 | 3072 | 4096)
                    .then(|| AlgorithmSpec::new(family).bits(bits))
                    .and_then(one);
            }
        }
    }
    let (_, _, known) = NAMES
        .iter()
        .find(|(at, word, _)| *at == section && *word == name)?;
    names::parse(known).and_then(one)
}

/// What the policy says of one algorithm: for all of it, and for a hash also
/// the two properties that a signature can need.
#[derive(Default)]
struct Rule {
    line: u32,
    whole: Option<Until>,
    /// The rule is one value, and no table with properties
    is_one_value: bool,
    collisions: Option<Until>,
    images: Option<Until>,
}

/// The most rules and names that are kept of one file.
const MOST: usize = 1_000;

/// The policy as it is written: for each section and name the rule, in the
/// order of the names, and the sections that reject what they do not name.
#[derive(Default)]
struct Policy {
    first: Option<u32>,
    rules: BTreeMap<(&'static str, String), Rule>,
    rejects_the_rest: BTreeSet<&'static str>,
    unknown: bool,
    /// The names that the file says to pass over where they are not known
    /// (`ignore_invalid`), each with the table it stands in.
    ignored: BTreeSet<(String, String)>,
    /// The names of sections, with the root as their table, that are not known
    strange: BTreeSet<(String, String)>,
    /// The tables that have ended
    ended: BTreeSet<String>,
}

impl Policy {
    /// A name that this tool does not know, unless the file says that it may
    /// be unknown.
    fn is_strange(&mut self, table: &str, name: &str) {
        if self.strange.len() < MOST {
            self.strange.insert((table.to_string(), name.to_string()));
        } else {
            self.unknown = true;
        }
    }

    fn is_ignored(&self, table: &str, name: &str) -> bool {
        self.ignored
            .contains(&(table.to_string(), name.to_string()))
    }

    /// One value of the file, with the names that lead to it.
    fn value(&mut self, path: &[Step<'_>], seen: &Seen<'_>, line: u32) {
        let names: Vec<&str> = (0..path.len())
            .map_while(|at| walk::name(path, at))
            .collect();
        if let Some(at) = names.iter().position(|name| *name == "ignore_invalid") {
            if let Seen::Text(name) = seen {
                if self.ignored.len() < MOST {
                    let table = names.get(..at).unwrap_or(&[]).join(".");
                    self.ignored.insert((table, name.to_string()));
                }
            }
            return;
        }
        let Some(top) = names.first() else {
            return;
        };
        let Some((section, _)) = SECTIONS.iter().find(|(known, _)| known == top) else {
            if *top != "packets" {
                self.is_strange("", top);
            }
            return;
        };
        if matches!(seen, Seen::End) {
            // Each table is written once.
            if self.ended.len() < MOST {
                self.unknown |= !self.ended.insert(names.join("."));
            }
            if names.len() == 1 {
                self.first.get_or_insert(line);
            }
            return;
        }
        // A table that has ended takes no more names, one in braces neither.
        let table = names.split_last().map(|(_, table)| table.join("."));
        self.unknown |= table.is_some_and(|table| self.ended.contains(&table));
        if names.len() != path.len() || names.len() == 1 {
            // A list, or a section that is no table
            self.unknown = true;
            return;
        }
        self.first.get_or_insert(line);
        let value = match seen {
            Seen::Text(text) => until(text),
            Seen::Bare(word) => time_of(word),
            Seen::Begin | Seen::End => None,
        };
        let Some(value) = value else {
            self.unknown = true;
            return;
        };
        if let [_, "default_disposition"] = names.as_slice() {
            // It "expected never", and refuses the file for anything else.
            self.unknown |= value != Until::Never || !self.rejects_the_rest.insert(section);
            return;
        }
        let (name, property) = match names.as_slice() {
            [_, name] => (*name, None),
            [_, name, property] => (*name, Some(*property)),
            _ => {
                self.unknown = true;
                return;
            }
        };
        if self.rules.len() >= MOST {
            self.unknown = true;
            return;
        }
        let rule = self.rules.entry((*section, name.to_string())).or_default();
        // One value and a table under one name are not TOML.
        self.unknown |= rule.line != 0 && (rule.is_one_value || property.is_none());
        rule.line = line;
        rule.is_one_value |= property.is_none();
        let place = match property {
            None | Some("default_disposition") => &mut rule.whole,
            Some("collision_resistance") if *section == HASHES => &mut rule.collisions,
            Some("second_preimage_resistance") if *section == HASHES => &mut rule.images,
            Some(property) => {
                let table = format!("{section}.{name}");
                self.is_strange(&table, property);
                return;
            }
        };
        // A name that is set twice
        self.unknown |= place.replace(value).is_some();
    }
}

/// The policy of a text, and whether the text was read to its end.
fn policy(text: &str) -> (Policy, bool) {
    let mut out = Policy::default();
    let whole = walk::toml(text, |path, seen, line| out.value(path, &seen, line));
    // The entry stands at the first section.
    let is_section = |raw: &str| {
        raw.strip_prefix('[')
            .map(|rest| rest.trim_start_matches([' ', '\t', '"', '\'']))
            .is_some_and(|rest| SECTIONS.iter().any(|(name, _)| rest.starts_with(name)))
    };
    if let Some(first) = out.first {
        let header = lines(text).find(|(_, raw)| is_section(raw));
        out.first = header.map(|(line, _)| line.min(first)).or(Some(first));
    }
    let ignored = &out.ignored;
    out.unknown |= out.strange.iter().any(|name| !ignored.contains(name));
    (out, whole)
}

/// Read a policy. `now` is the time of the scan.
pub(super) fn read(text: &str, rel: &str, now: i64, out: &mut Found) {
    let (policy, whole) = policy(text);
    let Some(first) = policy.first else {
        return;
    };
    out.partly_read |= !whole;
    let label = if rel.rsplit('/').next().is_some_and(|n| n.starts_with("rpm")) {
        "Sequoia policy for packages (OpenPGP)"
    } else {
        "Sequoia policy (OpenPGP)"
    };
    let mut setting = Setting::new(label, ProtocolType::Other, first);
    let mut lists: BTreeMap<&'static str, Vec<String>> = BTreeMap::new();
    let mut unknown = policy.unknown;
    for ((section, name), rule) in &policy.rules {
        let Some(known) = named(section, name) else {
            unknown |= !policy.is_ignored(section, name);
            continue;
        };
        // What the section says of all names holds first, then the rule for
        // the whole algorithm, then the one for a property of it, in whatever
        // order they stand.
        let rest = policy.rejects_the_rest.get(section).map(|_| &Until::Never);
        let general = rule.whole.as_ref().or(rest);
        let images = rule.images.as_ref().or(general);
        let collisions = rule.collisions.as_ref().or(general);
        let rejects = |until: Option<&Until>| until.is_some_and(|until| !until.accepted(now));
        let shown = match &known {
            Named::One(_, shown) => shown.clone(),
            Named::PostQuantum(name) | Named::Mode(name) => (*name).to_string(),
        };
        let mut add = |list: &'static str, words: String| {
            let list = lists.entry(list).or_default();
            if !list.contains(&words) {
                list.push(words);
            }
        };
        // "collision resistance requires 2nd pre-image resistance": without
        // the second one a hash is accepted for nothing.
        if rejects(images) {
            add("openpgp.policy.rejected", shown);
            continue;
        }
        if images.is_none() && rejects(collisions) {
            // The rest is left to the program.
            add("openpgp.policy.rejected", format!("{shown} for documents"));
            continue;
        }
        if images.or(collisions).is_none() {
            continue;
        }
        let end = |until: Option<&Until>| match until {
            Some(Until::Day(end)) => Some(*end),
            _ => None,
        };
        let (for_all, for_documents) = (end(images), end(collisions));
        if let Some(end) = for_all {
            let words = format!("{shown} until {}", shown_time(end));
            add("openpgp.policy.acceptedUntil", words);
        }
        if let Some(end) = for_documents.filter(|end| *end > now) {
            if for_all.is_none_or(|all| end < all) {
                let words = format!("{shown} for documents until {}", shown_time(end));
                add("openpgp.policy.acceptedUntil", words);
            }
        }
        // Accepted only where nobody else can choose what is signed.
        if *section == HASHES && rejects(collisions) {
            add("openpgp.policy.notForDocuments", shown.clone());
        }
        if name == "sha1" && collisions.is_some_and(|until| until.accepted(now)) {
            add(SHA1_SIGNATURES, "accepted".to_string());
        }
        match known {
            Named::One(spec, _) => {
                let role = match *section {
                    HASHES => "signatureDigest",
                    CIPHERS => "encryption",
                    _ => "algorithm",
                };
                setting.algorithm(rule.line, role, *spec);
            }
            Named::PostQuantum(_) => add("openpgp.policy.postQuantumAccepted", shown),
            Named::Mode(_) => add("openpgp.policy.modesAccepted", shown),
        }
    }
    for (name, list) in lists {
        setting.note(name, list.join(", "));
    }
    let rest: Vec<String> = SECTIONS
        .iter()
        .map(|(section, what)| {
            let words = if policy.rejects_the_rest.contains(section) {
                "rejected"
            } else {
                "left to the program"
            };
            format!("{what}: {words}")
        })
        .collect();
    setting.note("openpgp.policy.notNamed", rest.join(", "));
    if unknown {
        setting.unknown("openpgp.policy.notRecognised");
    }
    setting.emit(rel, out);
}

#[cfg(test)]
mod table_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::readers::network::{at, scan};

    const STRICT: &str = "[hash_algorithms]\n\
        md5.collision_resistance = \"never\"\n\
        md5.second_preimage_resistance = \"never\"\n\
        sha1.collision_resistance = \"never\"\n\
        sha1.second_preimage_resistance = \"never\"\n\
        sha256.collision_resistance = \"always\"\n\
        sha256.second_preimage_resistance = \"always\"\n\
        ignore_invalid = [ \"sha3-512\" ]\n\
        default_disposition = \"never\"\n\n\
        [symmetric_algorithms]\n\
        idea = \"never\"\n\
        aes256 = \"always\"\n\
        default_disposition = \"never\"\n\n\
        [asymmetric_algorithms]\n\
        rsa1024 = \"never\"\n\
        rsa2048 = \"always\"\n\
        nistp256 = \"always\"\n\
        mldsa65-ed25519 = \"always\"\n\n\
        [aead_algorithms]\n\
        ocb = \"always\"\n\
        default_disposition = \"never\"\n";

    fn names(found: &Found) -> Vec<String> {
        found
            .assets
            .iter()
            .filter(|a| a.spec().is_some())
            .map(|a| a.name.clone())
            .collect()
    }

    #[test]
    fn every_name_of_the_tables_is_an_algorithm() {
        for (section, name, _) in NAMES {
            let Some(Named::One(spec, _)) = named(section, name) else {
                panic!("{name}");
            };
            assert_ne!(spec.family, Family::Unknown, "{name}");
        }
        for (name, _) in CURVES {
            assert!(matches!(named(KEYS, name), Some(Named::One(..))), "{name}");
        }
        for name in ["rsa1024", "dsa4096", "elgamal3072"] {
            assert!(matches!(named(KEYS, name), Some(Named::One(..))), "{name}");
        }
        for name in ["rsa", "rsa512", "sha1", "dsa99999999999", "new"] {
            assert!(named(KEYS, name).is_none(), "{name}");
        }
    }

    #[test]
    fn what_a_policy_rejects_is_not_in_use() {
        let found = scan("back-ends/sequoia.config", STRICT);
        let names = names(&found);
        assert_eq!(
            names,
            ["EC-P-256", "RSA-2048", "SHA-256", "AES-256"],
            "{names:?}"
        );
        assert!(at(&found, 7, Family::Sha2));
        let policy = &found.assets[found.assets.len() - 1];
        assert_eq!(policy.name, "Sequoia policy (OpenPGP)");
        assert_eq!(
            policy.properties["openpgp.policy.rejected"],
            "RSA-1024, MD5, SHA-1, IDEA"
        );
        assert_eq!(
            policy.properties["openpgp.policy.postQuantumAccepted"],
            "ML-DSA-65+Ed25519"
        );
        assert_eq!(policy.properties["openpgp.policy.modesAccepted"], "OCB");
        assert_eq!(
            policy.properties["openpgp.policy.notNamed"],
            "hash functions: rejected, ciphers: rejected, kinds of keys: left to the program, \
             modes of encryption: rejected"
        );
        assert!(!policy
            .properties
            .contains_key("openpgp.policy.notRecognised"));
        assert!(found.not_understood.is_none());
    }

    #[test]
    fn what_the_package_manager_still_accepts_is_named() {
        let text = "[hash_algorithms]\nsha1 = \"always\"\nmd5 = 2024-01-01\n\
            ripemd160.collision_resistance = \"never\"\n\
            ripemd160.second_preimage_resistance = 2031-05-06T00:00:00Z # for old keys\n\
            [asymmetric_algorithms]\ndsa1024 = \"always\"\nnewkind = \"always\"\n\
            [hash_algorithms.sha224]\ncollision_resistance = \"always\"\n[packets]\nsed = \"never\"\n";
        let found = scan("rpm-sequoia.config", text);
        assert!(at(&found, 2, Family::Sha1) && at(&found, 7, Family::Dsa));
        let names = names(&found);
        for name in ["SHA-1", "RIPEMD-160", "DSA-1024", "SHA-224"] {
            assert!(names.iter().any(|n| n == name), "{name}: {names:?}");
        }
        assert!(!names.iter().any(|n| n == "MD5"));
        let policy = &found.assets[found.assets.len() - 1];
        assert_eq!(policy.name, "Sequoia policy for packages (OpenPGP)");
        assert_eq!(policy.properties["openpgp.policy.rejected"], "MD5");
        assert_eq!(
            policy.properties["openpgp.policy.acceptedUntil"],
            "RIPEMD-160 until 2031-05-06"
        );
        assert_eq!(
            policy.properties["openpgp.policy.notForDocuments"],
            "RIPEMD-160"
        );
        assert!(policy
            .properties
            .contains_key("openpgp.policy.notRecognised"));
        let mut inventory = crate::model::Inventory::new(100);
        inventory.absorb(found);
        inventory.finish();
        crate::assess::assess(&mut inventory);
        let rules: Vec<&str> = inventory.findings.iter().map(|f| f.rule).collect();
        assert!(rules.contains(&"weak/sha1-signature"), "{rules:?}");
        assert!(rules.contains(&"weak/dsa"), "{rules:?}");
        assert!(rules.contains(&"review/not-identified"), "{rules:?}");
    }

    #[test]
    fn other_files_and_damaged_ones_give_no_algorithm() {
        for text in [
            "hash_algorithms = 1\nsha1 = \"always\"\n",
            "[other]\nsha1 = \"always\"\n",
            "",
        ] {
            assert!(scan("sequoia.config", text).assets.is_empty(), "{text}");
        }
        for value in [
            "sometimes",
            "2030-01-01T10:00:00",
            "2030-01-01x",
            "2030-01-01T25:00:00Z",
            "Always",
            "2024-13-01",
            "2024-02-31",
            "20-1-1",
            "",
            "é2024-01-01",
        ] {
            assert_eq!(until(value), None, "{value}");
        }
        assert_eq!(until("never"), Some(Until::Never));
        // Without quotes it is no TOML.
        assert_eq!(time_of("never"), None);
        for cut in 0..STRICT.len() {
            let mut out = Found::new();
            read(&STRICT[..cut], "sequoia.config", 0, &mut out);
        }
    }

    /// 24 December 2026, 12:00 UTC
    const NOON: i64 = 1_798_113_600;

    fn at_noon(text: &str) -> Found {
        let mut out = Found::new();
        read(text, "sequoia.config", NOON, &mut out);
        out
    }

    fn says(found: &Found, name: &str) -> String {
        let policy = found.assets.last().unwrap();
        policy.properties.get(name).cloned().unwrap_or_default()
    }

    #[test]
    fn a_time_counts_to_the_second_and_with_its_offset() {
        assert_eq!(time_of("2026-12-24T12:00:00Z"), Some(Until::Day(NOON)));
        for (value, wanted) in [
            (
                "2026-12-24T12:00:01Z",
                "SHA-256 until 2026-12-24 12:00:01 UTC",
            ),
            (
                "2026-12-24 23:59:59Z",
                "SHA-256 until 2026-12-24 23:59:59 UTC",
            ),
            (
                "2026-12-24t12:30:00.5z",
                "SHA-256 until 2026-12-24 12:30:00 UTC",
            ),
            (
                "2026-12-24T01:30:00-11:00",
                "SHA-256 until 2026-12-24 12:30:00 UTC",
            ),
            (
                "\"2026-12-24T12:30:00Z\"",
                "SHA-256 until 2026-12-24 12:30:00 UTC",
            ),
            ("2026-12-25", "SHA-256 until 2026-12-25"),
            ("'2026-12-25'", "SHA-256 until 2026-12-25"),
        ] {
            let found = at_noon(&format!("[hash_algorithms]\nsha256 = {value} # x\n"));
            assert!(at(&found, 2, Family::Sha2), "{value}");
            assert_eq!(
                says(&found, "openpgp.policy.acceptedUntil"),
                wanted,
                "{value}"
            );
            assert!(!found.partly_read, "{value}");
        }
        for value in [
            "2026-12-24T12:00:00Z",
            "2026-12-24",
            "2026-12-25T01:00:00+14:00",
            "\"never\"",
        ] {
            let found = at_noon(&format!("[hash_algorithms]\nsha256 = {value}\n"));
            assert!(names(&found).is_empty(), "{value}");
            assert_eq!(
                says(&found, "openpgp.policy.rejected"),
                "SHA-256",
                "{value}"
            );
        }
        // The library refuses a time without an offset.
        let found = at_noon("[hash_algorithms]\nsha256 = 2027-01-01T00:00:00\n");
        assert!(names(&found).is_empty());
        assert!(!says(&found, "openpgp.policy.notRecognised").is_empty());
    }

    #[test]
    fn every_way_to_write_a_table_gives_the_same_policy() {
        for (text, line) in [
            ("[hash_algorithms]\nsha1 = \"always\"\nmd5 = \"never\"\n", 1),
            ("[hash_algorithms]\nsha1 = { default_disposition = \"always\" }\nmd5 = { collision_resistance = \"never\", second_preimage_resistance = \"never\" }\n", 1),
            ("\nhash_algorithms = { sha1 = \"always\", md5 = \"never\" }\n", 2),
            ("hash_algorithms.sha1 = 'always'\nhash_algorithms.\"md5\" = 'never'\n", 1),
            ("# x\n[ hash_algorithms . sha1 ]\ndefault_disposition = \"always\"\n[hash_algorithms.md5]\ndefault_disposition = \"never\"\n", 2),
        ] {
            let found = at_noon(text);
            assert_eq!(names(&found), ["SHA-1"], "{text}");
            assert_eq!(says(&found, "openpgp.policy.rejected"), "MD5", "{text}");
            assert_eq!(says(&found, "openpgp.policy.sha1Signatures"), "accepted", "{text}");
            assert_eq!(says(&found, "openpgp.policy.notRecognised"), "", "{text}");
            assert_eq!(found.assets.last().unwrap().occurrences[0].line, Some(line), "{text}");
            assert!(!found.partly_read, "{text}");
        }
        let found = at_noon("[hash_algorithms]\n#sha1 = \"always\"\nmd5 = \"never\"\n");
        assert!(names(&found).is_empty());
    }

    #[test]
    fn a_property_counts_beside_the_whole_in_any_order() {
        let whole = "sha1.default_disposition = \"always\"\n";
        let part = "sha1.collision_resistance = \"never\"\n";
        for text in [format!("{whole}{part}"), format!("{part}{whole}")] {
            let found = at_noon(&format!("[hash_algorithms]\n{text}"));
            assert_eq!(names(&found), ["SHA-1"], "{text}");
            assert_eq!(says(&found, "openpgp.policy.notForDocuments"), "SHA-1");
            assert_eq!(says(&found, "openpgp.policy.sha1Signatures"), "");
        }
        for (text, rejected, accepted) in [
            // Without the second property a hash is accepted for nothing.
            ("sha1.collision_resistance = \"always\"\nsha1.second_preimage_resistance = \"never\"", "SHA-1", ""),
            ("sha1.collision_resistance = \"always\"\ndefault_disposition = \"never\"", "SHA-1", ""),
            // The other property is left to the program.
            ("sha1.collision_resistance = \"never\"", "SHA-1 for documents", ""),
            ("sha1 = {}", "", ""),
            ("sha1.collision_resistance = 2027-01-01\nsha1.second_preimage_resistance = 2028-01-01", "", "SHA-1 until 2028-01-01, SHA-1 for documents until 2027-01-01"),
            ("sha1.collision_resistance = 2029-01-01\nsha1.second_preimage_resistance = 2028-01-01", "", "SHA-1 until 2028-01-01"),
        ] {
            let found = at_noon(&format!("[hash_algorithms]\n{text}\n"));
            assert_eq!(says(&found, "openpgp.policy.rejected"), rejected, "{text}");
            assert_eq!(says(&found, "openpgp.policy.acceptedUntil"), accepted, "{text}");
            assert_eq!(names(&found).is_empty(), accepted.is_empty(), "{text}");
            assert_eq!(says(&found, "openpgp.policy.notRecognised"), "", "{text}");
        }
    }

    #[test]
    fn what_the_library_refuses_is_said() {
        for text in [
            "sha256 = \"always\"\nsha256 = \"never\"",
            "sha256 = \"always\"\nsha256.collision_resistance = \"never\"",
            "sha256 = \"always\"\n[aead_algorithms]\n[hash_algorithms]\nmd5 = \"never\"",
            "SHA256 = \"always\"",
            "default_disposition = \"always\"",
            "sha256 = true",
            "sha256 = [\"always\"]",
            "sha256.other = \"always\"",
            "sha256 = \"always\"\n[other]\na = 1",
            "ignore_invalid = \"sha9\"\nsha8 = \"always\"",
        ] {
            let found = at_noon(&format!("[hash_algorithms]\n{text}\n"));
            assert!(
                !says(&found, "openpgp.policy.notRecognised").is_empty(),
                "{text}"
            );
        }
        let found = at_noon("[hash_algorithms]\ndefault_disposition = \"always\"\n");
        assert!(says(&found, "openpgp.policy.notNamed").starts_with("hash functions: left"));
        // What the file says to pass over is no riddle.
        for text in [
            "ignore_invalid = \"sha9\"\nsha9 = \"always\"",
            "sha9 = \"always\"\nignore_invalid = [ \"sha8\",\n \"sha9\" ]",
            "sha256 = \"never\"\n[packets]\nsed = \"never\"\nsignature.v3 = \"never\"",
        ] {
            let found = at_noon(&format!("[hash_algorithms]\n{text}\n"));
            assert_eq!(says(&found, "openpgp.policy.notRecognised"), "", "{text}");
        }
        // A file that breaks off is read in part.
        let found = at_noon("[hash_algorithms]\nsha256 = \"always\"\nsha1 = { collision_res");
        assert_eq!(names(&found), ["SHA-256"]);
        assert!(found.partly_read);
    }
}
