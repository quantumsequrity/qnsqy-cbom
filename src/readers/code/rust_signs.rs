//! The signatures that a program in Rust makes and checks with the crate
//! `openssl` (0.10.83; `boring` has the same names): the call takes the hash
//! function, and the kind of the key is in the key.

use super::rust::Stands;
use super::rust_calls::Worth;
use super::{rust_tables as tables, Code, Outcome};
use crate::knowledge::{functions, names};
use crate::model::Function;
use std::ops::Range;

/// The objects whose method `sign` takes the key and the hash function.
const SIGNED: &[&str] = &["X509Builder", "X509ReqBuilder", "X509CrlBuilder"];

/// The types whose function `builder` makes one of them.
const BUILT: &[&str] = &["X509", "X509Req"];

/// So many tokens of a value are looked through for the hashes in it.
const MOST_OF_A_CHOICE: usize = 200;

impl Code<'_> {
    /// Whether an entry of the tables is a call that signs or checks, in a
    /// file with a key for an HMAC: the same object makes that too.
    pub(super) fn may_make_a_mac(&self, entry: &str) -> bool {
        entry.starts_with("sign::") && self.has_an_hmac_key_of_openssl()
    }

    /// `PKey::hmac(key)`, `Id::HMAC`
    fn has_an_hmac_key_of_openssl(&self) -> bool {
        ["hmac", "HMAC"].iter().any(|word| {
            let places = self.places_of_word(word).iter();
            let mut places = places.filter_map(|at| usize::try_from(*at).ok());
            places.any(|at| {
                let kind = at.checked_sub(3).map_or("", |of| self.text(of));
                matches!(kind, "PKey" | "Id" | "KeyType")
                    && at.checked_sub(2).is_some_and(|at| self.is_double_colon(at))
            })
        })
    }

    /// `builder.sign(&key, MessageDigest::sha256())` of a certificate, a
    /// request or a list of what is taken back, and the methods of `MdCtx`
    /// and `PkeyCtx`. Whether it was one.
    pub(super) fn signs_with_openssl(&mut self, at: usize) -> bool {
        let word = self.text(at);
        let (place, function) = match word {
            "sign" => (1, Function::Sign),
            "digest_sign_init" | "set_signature_md" => (0, Function::Sign),
            "digest_verify_init" => (0, Function::Verify),
            _ => return false,
        };
        let known = if word == "sign" {
            self.is_signed_by_openssl(at)
        } else {
            self.uses_openssl() && !self.has_an_hmac_key_of_openssl()
        };
        if !known {
            return false;
        }
        let close = self.closes(at + 1).unwrap_or(at + 2);
        let Some(mut part) = self.parts(at + 2, close).get(place).cloned() else {
            return false;
        };
        if self.is_word(part.start, "Some") && self.is_sign(part.start + 1, "(") {
            part = part.start + 2..self.closes(part.start + 1).unwrap_or(part.end);
        } else if self.is_word(part.start, "None") {
            return false;
        }
        self.hash_that_signs_in_rust(at, &part, function, word);
        true
    }

    /// The hash function that a call which signs or checks takes.
    pub(super) fn hash_that_signs_in_rust(
        &mut self,
        at: usize,
        part: &Range<usize>,
        function: Function,
        symbol: &str,
    ) {
        if self.is_no_hash(part) {
            return;
        }
        match self.given_in_rust(part, 0) {
            Worth::Known(name, _) => {
                if let Some(spec) = names::parse(&name) {
                    self.add(at, spec, Some(function), symbol.to_string(), false);
                }
            }
            Worth::Open => {
                self.settle(at, Outcome::AtRunTime, Some(function), symbol.to_string());
            }
            Worth::Other => self.each_hash_that_signs(at, part, function, symbol),
        }
    }

    /// `if old { MessageDigest::sha1() } else { MessageDigest::sha256() }`:
    /// each of them may sign.
    fn each_hash_that_signs(
        &mut self,
        at: usize,
        part: &Range<usize>,
        function: Function,
        symbol: &str,
    ) {
        let mut part = part.clone();
        if part.len() == 1 {
            let path = self.path_of_rust(part.start, false);
            if let Stands::Value(range) = self.stands_for_in_rust(&path, false) {
                part = range;
            }
        }
        let mut here = part.start;
        while here < part.end.min(part.start + MOST_OF_A_CHOICE) {
            if self.word(here).is_none() || !self.begins_a_path(here) {
                here += 1;
                continue;
            }
            let path = self.path_of_rust(here, false);
            here = path.end.max(here + 1);
            let Stands::Library(names) = self.stands_for_in_rust(&path, path.parts.len() > 1)
            else {
                continue;
            };
            let name = tables::function_of_openssl(&tables::at_its_source(&names));
            if let Some(row) = name.and_then(|name| functions::function(&name)) {
                self.used.insert(path.first());
                self.add(at, row.spec(), Some(function), symbol.to_string(), false);
            }
        }
    }

    /// The name that stands in the call of `MessageDigest::from_name("md5")`,
    /// `Md::fetch(None, "MD5", None)` and `MessageDigest::from_nid(Nid::MD5)`,
    /// where `open` is the bracket.
    pub(super) fn named_in_openssl(&self, path: &[String], open: usize) -> Option<String> {
        let [library, _, of, how] = path else {
            return None;
        };
        if library != "openssl" || !matches!(of.as_str(), "MessageDigest" | "Md" | "Cipher") {
            return None;
        }
        let parts = self.parts(open + 1, self.closes(open)?);
        let part = parts.get(usize::from(how == "fetch"))?;
        // `from_name(alg())`
        let given = self.written_elsewhere(part.start, part.end);
        let part = given.as_ref().unwrap_or(part);
        let name = match how.as_str() {
            "from_name" | "fetch" => self
                .plain_text(part.start)
                .filter(|_| part.len() == 1)?
                .to_string(),
            "from_nid" => {
                let last = part.end.checked_sub(1)?;
                let nid = part.start.checked_add(3).is_some_and(|end| end <= part.end)
                    && self.is_word(last.checked_sub(3)?, "Nid");
                self.word(last).filter(|_| nid)?.replace('_', "-")
            }
            _ => return None,
        };
        names::parse(&name).map(|_| name)
    }

    /// `MessageDigest::null()`: the hash is made elsewhere.
    fn is_no_hash(&self, part: &Range<usize>) -> bool {
        part.end.checked_sub(3).is_some_and(|at| {
            at > part.start && self.is_word(at, "null") && self.is_sign(at + 1, "(")
        })
    }

    fn uses_openssl(&self) -> bool {
        self.names_crate("openssl") || self.names_crate("boring")
    }

    /// Whether `x.sign(` is the method of a certificate that is made.
    fn is_signed_by_openssl(&mut self, at: usize) -> bool {
        let names = |name: &str| !self.places_of_word(name).is_empty();
        let names_one = SIGNED.iter().any(|name| names(name))
            || names("builder") && BUILT.iter().any(|name| names(name));
        let Some(object) = at.checked_sub(2).filter(|_| names_one) else {
            return false;
        };
        if !self.uses_openssl() || self.is_word(object, "self") {
            return false;
        }
        let alone = !object
            .checked_sub(1)
            .is_some_and(|before| self.is_sign(before, "."));
        if alone && self.word(object).is_some() {
            let path = self.path_of_rust(object, false);
            if let Stands::Value(range) = self.stands_for_in_rust(&path, false) {
                if self.word(range.start).is_some() {
                    let made = self.path_of_rust(range.start, false);
                    match self.stands_for_in_rust(&made, made.parts.len() > 1) {
                        Stands::Library(names) => {
                            return names.iter().any(|name| SIGNED.contains(&name.as_str()))
                                || matches!(names.as_slice(), [.., of, how]
                                    if how == "builder" && BUILT.contains(&of.as_str()));
                        }
                        Stands::Own => return false,
                        _ => {}
                    }
                }
            }
        }
        // A method of the program with this name may take anything.
        !self.places_of_word("sign").iter().any(|place| {
            usize::try_from(*place)
                .ok()
                .and_then(|place| place.checked_sub(1))
                .is_some_and(|before| self.is_word(before, "fn"))
        })
    }
}
