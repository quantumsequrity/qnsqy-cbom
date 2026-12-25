//! Modules of the Linux kernel (`des_generic.ko`): the algorithms that a
//! module states to provide.
//!
//! `MODULE_ALIAS_CRYPTO("des")` (Linux, `include/crypto/algapi.h`) writes the
//! texts `alias=des` and `alias=crypto-des` into the section `.modinfo`, so
//! that the kernel loads the module when the algorithm of this name is asked
//! for. Only the one with `crypto-` in front says that it is cryptography.
//! Beside the names of algorithms (`des3_ede`) a module states the names of
//! its own drivers for them (`des3_ede-generic`), and some state only those.

use std::collections::{BTreeMap, BTreeSet};

use super::part::name_in;
use super::Tables;
use crate::knowledge::names;
use crate::model::AlgorithmSpec;
use crate::readers::code::native;

/// The section with what a module says about itself.
pub(super) const SECTION: &str = ".modinfo";

/// The most names of algorithms of one module. `crypto/sha3.c` of
/// Linux states 8, and a name that is not known takes long to judge.
const MOST_ALIASES: usize = 512;

/// The longest name of an algorithm: `CRYPTO_MAX_ALG_NAME` is 128 with the
/// zero byte at the end (Linux, `include/linux/crypto.h`).
const LONGEST: usize = 127;

/// The templates of the kernel that add no algorithm of their own: they put
/// two others together, make the initial vector, spread the work, or write a
/// signature in another form.
const NO_ALGORITHM: &[&str] = &[
    "authenc",
    "authencesn",
    "cryptd",
    "echainiv",
    "krb5enc",
    "p1363",
    "pcrypt",
    "seqiv",
    "x962",
];

/// The templates of the kernel by the algorithm that they are with whatever
/// is put into them, as this tool names it.
const TEMPLATES: &[(&str, &str)] = &[
    ("cmac", "CMAC"),
    ("hmac", "HMAC"),
    ("pkcs1", "RSASSA-PKCS1-v1_5"),
    ("pkcs1pad", "RSA"),
    // `crypto/chacha20poly1305.c`: "ChaCha20-Poly1305 AEAD, RFC7539".
    ("rfc7539", "ChaCha20-Poly1305"),
    ("rfc7539esp", "ChaCha20-Poly1305"),
];

/// The templates that are a form of another one: the mode of RFC 4106 is GCM.
const FORMS: &[(&str, &str)] = &[
    ("ccm_base", "ccm"),
    ("gcm_base", "gcm"),
    ("rfc3686", "ctr"),
    ("rfc4106", "gcm"),
    ("rfc4309", "ccm"),
    ("rfc4543", "gcm"),
];

/// Read the section `.modinfo`, texts that each end with a zero byte.
pub(super) fn read(section: &[u8], out: &mut Tables) {
    if section.last().is_some_and(|last| *last != 0) {
        // The end of a name is missing: `des` can be the start of `des3_ede`.
        out.damaged("its last text does not end");
    }
    let mut aliases = BTreeSet::new();
    let whole = section
        .iter()
        .rposition(|byte| *byte == 0)
        .and_then(|end| section.get(..=end))
        .unwrap_or(&[]);
    for text in whole.split_inclusive(|byte| *byte == 0) {
        let Some(equals) = text.iter().position(|byte| *byte == b'=') else {
            continue;
        };
        // What is part of the kernel itself has the name of its module in
        // front: `des_generic.alias=crypto-des`.
        let key = text.get(..equals).unwrap_or(&[]);
        if key != b"alias" && !key.ends_with(b".alias") {
            continue;
        }
        let Some(alias) = text
            .get(equals.saturating_add(1)..)
            .and_then(|value| value.strip_prefix(b"crypto-"))
        else {
            continue;
        };
        match name_in(alias, 0, LONGEST) {
            Some(name) if is_name(name) => {
                if aliases.len() >= MOST_ALIASES {
                    out.too_long();
                    break;
                }
                aliases.insert(name.to_string());
            }
            _ => out.damaged("the name of an algorithm is not as the kernel writes it"),
        }
    }
    for (name, spec) in provided(&aliases) {
        out.stated(&spec, name);
    }
}

/// Whether a text is written as the kernel writes names of algorithms.
fn is_name(name: &str) -> bool {
    name.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"(),_-.".contains(&b))
}

/// The algorithms that the names of one module stand for, each with the name
/// that says so. A name that this tool does not know is an algorithm that is
/// not identified, and is not passed over.
fn provided(aliases: &BTreeSet<String>) -> Vec<(&str, AlgorithmSpec)> {
    let mut all = Vec::new();
    let beside = Beside::new(aliases);
    for name in aliases {
        if NO_ALGORITHM.contains(&name.as_str()) || beside.has_the_algorithm_of(name) {
            continue;
        }
        let known = known(name).or_else(|| of_driver(name));
        let read = known.and_then(|algorithms| {
            algorithms
                .iter()
                .map(|algorithm| names::parse(algorithm))
                .collect::<Option<Vec<AlgorithmSpec>>>()
        });
        match read {
            Some(specs) => all.extend(specs.into_iter().map(|spec| (name.as_str(), spec))),
            None => {
                let form = FORMS.iter().find(|(form, _)| form == name);
                let label = form.map_or(name.as_str(), |(_, of)| *of);
                all.push((name.as_str(), AlgorithmSpec::unknown(label)));
            }
        }
    }
    all
}

/// The algorithms of a name that this tool knows; an empty list for what is
/// no cryptography.
fn known(name: &str) -> Option<Vec<String>> {
    let template = TEMPLATES.iter().find(|(template, _)| *template == name);
    match template {
        Some((_, algorithm)) => Some(vec![(*algorithm).to_string()]),
        None => native::of_kernel(name, 0),
    }
}

/// What stands in front of the hyphens of a name, the longest first:
/// `sha3-224-lib` gives `sha3-224` and `sha3`.
fn in_front(name: &str) -> impl Iterator<Item = &str> {
    name.rmatch_indices('-')
        .filter_map(|(at, _)| name.get(..at))
}

/// The first two words of a name.
fn words(name: &str) -> (Option<&str>, Option<&str>) {
    let mut words = name.split(['-', '(', ',']);
    (words.next(), words.next())
}

/// The names that a module states, put in order once, so that a module with
/// very many of them does not take long.
struct Beside<'a> {
    names: &'a BTreeSet<String>,
    /// Each name as the names of drivers have it.
    flat: BTreeSet<String>,
    /// The second words of the names that this tool knows, by the first word.
    known: BTreeMap<Option<&'a str>, BTreeSet<Option<&'a str>>>,
}

impl<'a> Beside<'a> {
    fn new(names: &'a BTreeSet<String>) -> Self {
        let mut known: BTreeMap<_, BTreeSet<_>> = BTreeMap::new();
        for name in names {
            if native::of_kernel(name, 0).is_some() {
                let (first, second) = words(name);
                known.entry(first).or_default().insert(second);
            }
        }
        Self {
            names,
            flat: names.iter().map(|name| flat(name)).collect(),
            known,
        }
    }

    /// Whether a name is that of a driver for an algorithm that the module
    /// states too: `des-generic` beside `des`, `hmac-md5-lib` beside
    /// `hmac(md5)`, `ecdsa-generic` beside `ecdsa-nist-p256`, and
    /// `adiantum(xchacha12-lib,aes-lib)` beside `adiantum(xchacha12,aes)`.
    fn has_the_algorithm_of(&self, name: &str) -> bool {
        if !name.contains('-') || known(name).is_some() {
            return false;
        }
        if name.contains('(') {
            return self.names.contains(&without_drivers(name));
        }
        if in_front(name).any(|front| self.flat.contains(front)) {
            return true;
        }
        // The first word alone. Not where a size follows or the second word
        // is the same too: `blake2b-224` beside `blake2b-256` and
        // `ecdsa-nist-p224` beside `ecdsa-nist-p256` are other algorithms.
        let (first, second) = words(name);
        let a_size = second.is_some_and(|word| word.starts_with(|c: char| c.is_ascii_digit()));
        !a_size
            && self
                .known
                .get(&first)
                .is_some_and(|others| !others.contains(&second))
    }
}

/// The algorithm of a driver that is stated without it: `sha256-padlock` in
/// `padlock-sha.ko`, `aes-all` in `aes_s390.ko`.
fn of_driver(name: &str) -> Option<Vec<String>> {
    if name.contains('(') {
        return None;
    }
    in_front(name).find_map(|front| native::of_kernel(front, 0))
}

/// `hmac(md5)` as the names of drivers have it: `hmac-md5`.
fn flat(name: &str) -> String {
    name.trim_end_matches(')').replace(['(', ','], "-")
}

/// A name with brackets, without what stands behind a hyphen in each part.
fn without_drivers(name: &str) -> String {
    let mut out = String::new();
    let mut left_out = false;
    for c in name.chars() {
        match c {
            '(' | ')' | ',' => left_out = false,
            '-' => left_out = true,
            _ => {}
        }
        if !left_out {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
#[path = "module_tests.rs"]
pub(super) mod module_tests;
