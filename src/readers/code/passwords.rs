//! What a call of a password function in JavaScript says about its work: the
//! rounds of PBKDF2, the cost of bcrypt, scrypt and Argon2. And whether the
//! hash of HMAC, HKDF and PBKDF2 is one that the file does not say.
//!
//! Where the numbers stand is from the documentation of each library:
//! Node.js, <https://nodejs.org/api/crypto.html>; crypto-js, its guide;
//! node-forge, @noble/hashes, bcrypt, bcryptjs and scrypt-js, the README;
//! argon2, `argon2.cjs`.

use std::ops::Range;

use super::split::Kind;
use super::Code;
use crate::model::Family;

/// Where a call has a number.
enum Place {
    /// An argument of its own
    Argument(usize),
    /// A member of an object, by one of these names
    Member(&'static [&'static str]),
}

use Place::{Argument, Member};

const ROUNDS: &[(&str, Place)] = &[
    ("crypto.pbkdf2", Argument(2)),
    ("crypto.pbkdf2Sync", Argument(2)),
    ("CryptoJS.PBKDF2", Member(&["iterations"])),
    ("node-forge.pkcs5.pbkdf2", Argument(2)),
    ("noble-hashes.pbkdf2", Member(&["c"])),
    ("noble-hashes.pbkdf2Async", Member(&["c"])),
];

/// The numbers of a call, each with its word in the report.
type Costs = &'static [(Place, &'static str)];

const OF_NODE: Costs = &[
    (Member(&["N", "cost"]), "n"),
    (Member(&["r", "blockSize"]), "r"),
    (Member(&["p", "parallelization"]), "p"),
];
const OF_NOBLE: Costs = &[
    (Member(&["t"]), "passes"),
    (Member(&["m"]), "KiB"),
    (Member(&["p"]), "lanes"),
];
const OF_ARGON2: Costs = &[
    (Member(&["timeCost"]), "passes"),
    (Member(&["memoryCost"]), "KiB"),
    (Member(&["parallelism"]), "lanes"),
];
const OF_SCRYPT_JS: Costs = &[(Argument(2), "n"), (Argument(3), "r"), (Argument(4), "p")];

const COSTS: &[(&str, Costs)] = &[
    ("crypto.scrypt", OF_NODE),
    ("crypto.scryptSync", OF_NODE),
    ("noble-hashes.scrypt", OF_NODE),
    ("noble-hashes.scryptAsync", OF_NODE),
    ("noble-hashes.argon2d", OF_NOBLE),
    ("noble-hashes.argon2dAsync", OF_NOBLE),
    ("noble-hashes.argon2i", OF_NOBLE),
    ("noble-hashes.argon2iAsync", OF_NOBLE),
    ("noble-hashes.argon2id", OF_NOBLE),
    ("noble-hashes.argon2idAsync", OF_NOBLE),
    ("scrypt-js.scrypt", OF_SCRYPT_JS),
    ("scrypt-js.syncScrypt", OF_SCRYPT_JS),
    ("argon2.hash", OF_ARGON2),
    ("bcrypt.hash", &[(Argument(1), "cost")]),
    ("bcrypt.hashSync", &[(Argument(1), "cost")]),
    ("bcrypt.genSalt", &[(Argument(0), "cost")]),
    ("bcrypt.genSaltSync", &[(Argument(0), "cost")]),
];

/// Where a call that works with a key or a password is given its hash.
const HASHES: &[(&str, Place)] = &[
    ("crypto.createHmac", Argument(0)),
    ("crypto.hkdf", Argument(0)),
    ("crypto.hkdfSync", Argument(0)),
    ("crypto.pbkdf2", Argument(4)),
    ("crypto.pbkdf2Sync", Argument(4)),
    ("CryptoJS.PBKDF2", Member(&["hasher"])),
    ("CryptoJS.algo.HMAC.create", Argument(0)),
    ("node-forge.pkcs5.pbkdf2", Argument(4)),
    ("noble-hashes.hmac", Argument(0)),
    ("noble-hashes.hmac.create", Argument(0)),
    ("noble-hashes.hkdf", Argument(0)),
    ("noble-hashes.extract", Argument(0)),
    ("noble-hashes.expand", Argument(0)),
    ("noble-hashes.pbkdf2", Argument(0)),
    ("noble-hashes.pbkdf2Async", Argument(0)),
];

impl Code<'_> {
    /// Keep with the last find what its call says about its work, and that it
    /// is given a hash which the file does not say.
    pub(super) fn keep_its_work(&mut self, path: &[String], arguments: &[Range<usize>]) {
        let path = path.join(".");
        self.keep_its_numbers(&path, arguments);
        let hash = HASHES
            .iter()
            .find(|(name, _)| *name == path)
            .and_then(|(_, place)| self.part_at(place, arguments));
        if hash.is_some_and(|part| self.text_value(part).is_none()) {
            self.say_that_the_hash_is_open();
        }
    }

    /// Say with the last find that its hash is chosen at run time, where it is
    /// a function with a hash and has none.
    pub(super) fn say_that_the_hash_is_open(&mut self) {
        let has_none = self.finds.last().is_some_and(|find| {
            let family = find.spec.family;
            matches!(family, Family::Hmac | Family::Hkdf | Family::Pbkdf2)
                && find.spec.digest.is_none()
        });
        if has_none {
            self.hash_is_open();
        }
    }

    /// The rounds and the costs. A number that stands in no place of the call
    /// is not said: the releases of a library do not agree on what they take
    /// then.
    fn keep_its_numbers(&mut self, path: &str, arguments: &[Range<usize>]) {
        if let Some((_, place)) = ROUNDS.iter().find(|(name, _)| *name == path) {
            if let Some(rounds) = self.number_at(place, arguments) {
                self.keep_rounds(rounds);
            }
            return;
        }
        let Some((_, costs)) = COSTS.iter().find(|(name, _)| *name == path) else {
            return;
        };
        let said: Vec<String> = costs
            .iter()
            .filter_map(|(place, word)| {
                let number = self.number_at(place, arguments)?;
                Some(format!("{word} {number}"))
            })
            .collect();
        if let Some(find) = self.finds.last_mut().filter(|_| !said.is_empty()) {
            find.note = Some(said.join(", "));
        }
    }

    pub(super) fn keep_rounds(&mut self, rounds: u32) {
        let word = if rounds == 1 {
            "iteration"
        } else {
            "iterations"
        };
        if let Some(find) = self.finds.last_mut() {
            find.rounds = Some(rounds);
            find.note = Some(format!("{rounds} {word}"));
        }
    }

    fn number_at(&mut self, place: &Place, arguments: &[Range<usize>]) -> Option<u32> {
        let part = self.part_at(place, arguments)?;
        self.sum(part)
    }

    fn part_at(&self, place: &Place, arguments: &[Range<usize>]) -> Option<Range<usize>> {
        match place {
            Argument(place) => arguments.get(*place).cloned(),
            Member(names) => names
                .iter()
                .find_map(|name| self.member_of(arguments, name)),
        }
    }

    /// A number, also as `6e5`, `2 ** 14`, `1 << 16` or `64 * 1024`.
    pub(super) fn sum(&mut self, part: Range<usize>) -> Option<u32> {
        if let Some(number) = self.number_value(part.clone()) {
            return Some(number);
        }
        // What a constant of the file stands for.
        let part = self.followed(part.clone(), 0).unwrap_or(part);
        if part.len() == 1 && self.kind(part.start) == Some(Kind::Number) {
            let (digits, zeros) = self.text(part.start).split_once(['e', 'E'])?;
            let times = 10u32.checked_pow(zeros.parse().ok()?)?;
            return digits.parse::<u32>().ok()?.checked_mul(times);
        }
        if !(3..=4).contains(&part.len()) {
            return None;
        }
        let first = self.number_value(part.start..part.start + 1)?;
        let last = self.number_value(part.end - 1..part.end)?;
        let sign: String = (part.start + 1..part.end - 1)
            .map(|at| self.text(at))
            .collect();
        match sign.as_str() {
            "**" => first.checked_pow(last),
            "<<" => u32::try_from(u64::from(first).checked_shl(last.min(63))?).ok(),
            "*" => first.checked_mul(last),
            _ => None,
        }
    }
}

/// The calls of the tables, for the test that each of them is one that is
/// read.
#[cfg(test)]
pub(super) fn calls() -> impl Iterator<Item = &'static str> {
    let rounds = ROUNDS.iter().map(|(name, _)| *name);
    let hashes = HASHES.iter().map(|(name, _)| *name);
    rounds
        .chain(COSTS.iter().map(|(name, _)| *name))
        .chain(hashes)
}
