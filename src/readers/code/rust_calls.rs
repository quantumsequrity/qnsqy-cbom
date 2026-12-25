//! What a program in Rust does with the crates of the tables.
//!
//! Every path of the code is looked up with what the file says about its
//! names (see [`super::rust`]), and then in the tables of the crates (see
//! [`super::rust_tables`]). A type counts where one of its functions is
//! called, a constant where it is given to a call or stands by itself. One
//! that is only compared, or asked for its length, is not used by that.
//!
//! A call that takes its algorithm from a parameter says so: "chosen at run
//! time". A hash that is a parameter of the program's own type or function is
//! said to be open.

use std::ops::Range;

use super::facts::{Fact, What};
use super::rust::{Path, Stands};
use super::rust_tables::{self as tables, Entry, Is};
use super::split::Kind;
use super::{functions_of, Code, Outcome};
use crate::knowledge::{functions, names};
use crate::model::{AlgorithmSpec, Function, ProtocolType};

/// The most steps from a name to what it stands for.
const MOST_STEPS: u32 = 6;

/// The most tokens of a value that are looked at for a constant.
const MOST_OF_A_VALUE: usize = 300;

/// The most tokens back to the bracket around a place.
const MOST_BACK: usize = 300;

/// What a type, a constant or an argument stands for.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum Worth {
    /// An algorithm by its name, and whether the hash in it is open
    Known(String, bool),
    /// An algorithm that the file does not say: a parameter
    Open,
    /// None that this tool knows, or several
    Other,
}

/// Functions that make something out of a type which stands elsewhere:
/// `let mac: Hmac<Sha256> = Mac::new_from_slice(key)?;`
const MADE_BY_A_TRAIT: &[&str] = &[
    "default",
    "digest",
    "generate",
    "new",
    "new_from_slice",
    "new_from_slices",
    "new_with_prefix",
];

/// Macros that only compare what stands in them.
const COMPARE: &[&str] = &[
    "assert_eq",
    "assert_ne",
    "debug_assert_eq",
    "debug_assert_ne",
    "matches",
    "assert_matches",
];

/// Words that say which versions of TLS a program allows: then `tls` says
/// them, and nothing is left to the library.
const SETS_VERSIONS: &[&str] = &[
    "builder_with_protocol_versions",
    "max_protocol_version",
    "min_protocol_version",
    "set_max_proto_version",
    "set_min_proto_version",
    "with_protocol_versions",
];

/// The crates whose objects have the methods that switch off a check.
const OF_TLS: &[&str] = &[
    "reqwest",
    "native_tls",
    "openssl",
    "boring",
    "tokio_native_tls",
];

/// What a file uses, found out once.
#[derive(Clone, Copy)]
struct Uses {
    /// The crate `snow`, whose algorithms stand in a text
    snow: bool,
    /// The crate `secp256k1`, whose objects have methods of their own
    secp256k1: bool,
    /// One of [`OF_TLS`]
    tls: bool,
    /// Whether it sets versions of TLS
    versions: bool,
    /// Whether it only makes connections with OpenSSL, and accepts none
    only_connects: bool,
}

impl<'a> Code<'a> {
    fn uses_of_rust(&self) -> Uses {
        let has = |word: &str| !self.places_of_word(word).is_empty();
        Uses {
            snow: self.names_crate("snow"),
            secp256k1: self.names_crate("secp256k1"),
            tls: OF_TLS.iter().any(|library| self.names_crate(library)),
            versions: SETS_VERSIONS.iter().any(|word| has(word)),
            only_connects: has("SslConnector") && !has("SslAcceptor"),
        }
    }

    /// The calls of the crates, and then the constants that no call has
    /// taken.
    pub(super) fn calls_of_rust(&mut self) {
        // What is found here comes from a crate, and the file names it.
        let names_one = (0..self.tokens.len())
            .filter_map(|at| self.word(at))
            .any(tables::is_crate);
        if !names_one {
            return;
        }
        self.prepare();
        let uses = self.uses_of_rust();
        for constants in [false, true] {
            let mut at = 0;
            let mut compared = 0;
            while at < self.tokens.len() && !self.stopped {
                if let Some(end) = self.skipped_in_rust(at) {
                    at = end;
                    continue;
                }
                let here = at;
                at += 1;
                match self.kind(here) {
                    Some(Kind::Sign) if !constants && self.is_sign(here, "<") => {
                        self.call_between_signs(here);
                    }
                    Some(Kind::Word) if self.begins_a_path(here) => {
                        if self.is_sign(here + 1, "!") && COMPARE.contains(&self.text(here)) {
                            compared = self.closes(here + 2).unwrap_or(here).max(compared);
                            continue;
                        }
                        let path = self.path_of_rust(here, false);
                        at = path.end.max(at);
                        if constants {
                            if here >= compared {
                                self.value_in_rust(&path);
                            }
                        } else {
                            self.call_in_rust(&path, uses);
                        }
                    }
                    Some(Kind::Word) if !constants => self.method_in_rust(here, uses),
                    Some(Kind::Text) if !constants && uses.snow => self.noise_pattern(here),
                    _ => {}
                }
            }
        }
        self.stopped |= self.rust.gave_up();
    }

    /// Whether the code names a crate: `use snow::Builder;`, `snow::Builder`,
    /// and no module of the program: `mod snow;`, `use crate::snow::Builder;`.
    pub(super) fn names_crate(&self, name: &str) -> bool {
        let places = self.places_of_word(name).iter();
        let mut places = places.filter_map(|at| usize::try_from(*at).ok());
        places.any(|at| {
            self.begins_a_path(at)
                && (self.is_double_colon(at + 1)
                    || at.checked_sub(1).is_some_and(|before| {
                        self.is_word(before, "use") || self.is_word(before, "crate")
                    }))
                && self.stands_for_in_rust(&self.path_of_rust(at, false), true) != Stands::Own
        })
    }

    // ---- calls

    fn call_in_rust(&mut self, path: &Path, uses: Uses) {
        let called = self.is_sign(path.end, "(");
        let last = path.last();
        let method = self.text(last);
        // `.map(Sha256::digest)`
        let handed_on = !called
            && path.parts.len() > 1
            && matches!(method, "digest" | "new" | "new_from_slice" | "default")
            && (self.is_sign(path.end, ")") || self.is_sign(path.end, ","));
        if !called && !handed_on {
            return;
        }
        match self.stands_for_in_rust(path, path.parts.len() > 1) {
            Stands::Library(names) => {
                let names = tables::at_its_source(&names);
                match tables::entry(&names) {
                    Some((entry, behind)) => {
                        self.call_of_an_entry(path, &names, &entry, behind, called);
                    }
                    None if called && !self.connection_in_rust(path, &names, uses) => {
                        self.made_by_a_trait(path);
                    }
                    None => {}
                }
            }
            // `HmacSha256::new_from_slice(key)`, another name of a type
            Stands::Type(range, 1) if !tables::only_asks(method) => {
                let types = path.types(1);
                if let Worth::Known(name, open) = self.type_in_rust(&range, types.as_ref(), 0) {
                    let (is_type, function) = self.function_of_type(&range, 0);
                    if is_type {
                        let symbol = format!("{}::{method}", self.name_of_type(&range));
                        self.add_in_rust(last, &name, function, method, symbol, open);
                    }
                }
            }
            // `checksum::<Sha256>(data)`: a type given to a function of the
            // program.
            Stands::Own if called => {
                let types = path.types(0);
                let types = types.map_or_else(Vec::new, |types| self.list_of_types(&types));
                for part in types {
                    if let Worth::Known(name, open) = self.type_in_rust(&part, None, 0) {
                        let symbol = self.name_of_type(&part);
                        self.add_in_rust(last, &name, None, "", symbol, open);
                    }
                }
            }
            Stands::Unknown | Stands::Given if called => self.made_by_a_trait(path),
            _ => {}
        }
    }

    fn call_of_an_entry(
        &mut self,
        path: &Path,
        names: &[String],
        entry: &Entry,
        behind: usize,
        called: bool,
    ) {
        let last = path.last();
        let method = self.text(last);
        let arguments = if called {
            self.parts(path.end + 1, self.closes(path.end).unwrap_or(path.end + 1))
        } else {
            Vec::new()
        };
        let mut symbol = entry.name.to_string();
        let worth = match (entry.is, behind) {
            (Is::Call, 0) if called => {
                let types = path.types(0).or_else(|| path.types(1));
                self.filled(entry, types, &arguments, None, 0)
            }
            (Is::Type, 1) if !tables::only_asks(method) => {
                symbol = format!("{symbol}::{method}");
                let types = path.types(1).or_else(|| path.types(0));
                self.filled(entry, types, &arguments, None, 0)
            }
            (Is::Takes(place), 0) if called => {
                let Some(part) = arguments.get(place).cloned() else {
                    return;
                };
                if let Some(function) = tables::signs_with_a_hash(entry) {
                    if !self.may_make_a_mac(entry.name) {
                        self.hash_that_signs_in_rust(last, &part, function, &symbol);
                    }
                    return;
                }
                let given = self.given_in_rust(&part, 0);
                if given == Worth::Other {
                    return;
                }
                self.with_the_given(entry, &given)
            }
            (Is::Module, 1 | 2) if called => {
                // `secretbox::seal(...)`, `generichash::State::new(...)`
                let kind = names.len().checked_sub(2).and_then(|at| names.get(at));
                let works = behind == 1
                    || kind.is_some_and(|kind| matches!(kind.as_str(), "State" | "Stream"));
                if !works || !method.starts_with(|c: char| c.is_ascii_lowercase()) {
                    return;
                }
                let module = entry.name.rsplit("::").next().unwrap_or(entry.name);
                symbol = if behind == 1 {
                    format!("{module}::{method}")
                } else {
                    format!("{module}::{}::{method}", kind.map_or("", String::as_str))
                };
                Worth::Known(entry.algorithm.to_string(), false)
            }
            _ => return,
        };
        let function = if entry.is == Is::Module {
            tables::done_by_its_name(method).or(entry.function)
        } else {
            entry.function
        };
        let made = if entry.is == Is::Type { method } else { "" };
        match worth {
            Worth::Known(name, open) => {
                self.add_in_rust(last, &name, function, made, symbol, open);
                self.work_in_rust(names, &arguments);
            }
            Worth::Open => {
                self.settle(last, Outcome::AtRunTime, function, symbol);
            }
            Worth::Other => {}
        }
    }

    /// `let mac: Hmac<Sha256> = Mac::new_from_slice(key)?;`: the algorithm
    /// stands in the type of the variable.
    fn made_by_a_trait(&mut self, path: &Path) {
        let Some(range) = self.rust.typed.get(&path.first()).cloned() else {
            return;
        };
        let method = self.text(path.last());
        if !MADE_BY_A_TRAIT.contains(&method) {
            return;
        }
        if let Worth::Known(name, open) = self.type_in_rust(&range, None, 0) {
            let (is_type, function) = self.function_of_type(&range, 0);
            if is_type {
                let symbol = format!("{}::{method}", self.name_of_type(&range));
                self.add_in_rust(path.last(), &name, function, method, symbol, open);
            }
        }
    }

    /// `<Hmac<Sha256> as Mac>::new_from_slice(key)`, `<Sha256>::digest(data)`
    fn call_between_signs(&mut self, open: usize) {
        // `a < b` stands behind a value, `a::<T>` behind a joint.
        let before = open.checked_sub(1);
        let behind_a_value = before.is_some_and(|at| {
            self.kind(at) == Some(Kind::Text)
                || [")", "]", ":"].iter().any(|sign| self.is_sign(at, sign))
                || self
                    .word(at)
                    .is_some_and(|word| !matches!(word, "return" | "in" | "match" | "else"))
        });
        if behind_a_value {
            return;
        }
        let Some(close) = self.closes_types(open) else {
            return;
        };
        let last = close + 3;
        if !self.is_double_colon(close + 1) || !self.is_sign(last + 1, "(") {
            return;
        }
        let Some(method) = self.word(last).filter(|word| !tables::only_asks(word)) else {
            return;
        };
        let path = self.path_of_rust(open + 1, true);
        if !self.is_word(path.end, "as") && path.end != close {
            return;
        }
        let range = open + 1..path.end;
        if let Worth::Known(name, is_open) = self.type_in_rust(&range, None, 0) {
            let (is_type, function) = self.function_of_type(&range, 0);
            if is_type {
                let symbol = format!("{}::{method}", self.name_of_type(&range));
                self.add_in_rust(last, &name, function, method, symbol, is_open);
            }
        }
    }

    /// A call of an object whose name says all: `secp.sign_ecdsa(...)`.
    fn method_in_rust(&mut self, at: usize, uses: Uses) {
        if !self.is_sign(at + 1, "(") || !at.checked_sub(1).is_some_and(|at| self.is_sign(at, "."))
        {
            return;
        }
        let word = self.text(at);
        if let Some((_, algorithm, function)) = tables::METHODS_OF_SECP256K1
            .iter()
            .find(|(method, _, _)| *method == word)
        {
            if uses.secp256k1 {
                self.add_in_rust(at, algorithm, *function, "", word.to_string(), false);
            }
            return;
        }
        if !uses.tls || self.signs_with_openssl(at) {
            return;
        }
        let why = match word {
            // reqwest 0.13.5 and native-tls 0.2.18
            "danger_accept_invalid_certs" | "tls_danger_accept_invalid_certs"
                if self.is_word(at + 2, "true") =>
            {
                "every certificate of a server is accepted"
            }
            "danger_accept_invalid_hostnames" | "tls_danger_accept_invalid_hostnames"
                if self.is_word(at + 2, "true") =>
            {
                "the name in the certificate of a server is not checked"
            }
            // openssl 0.10.83. A server that asks for no certificate says
            // the same.
            "set_verify" if uses.only_connects && self.is_no_check(at + 2) => {
                "every certificate of a server is accepted"
            }
            _ => return,
        };
        self.fact_of_rust(
            at,
            word.to_string(),
            What::PeerNotChecked(ProtocolType::Tls, why),
        );
    }

    /// `SslVerifyMode::NONE`
    fn is_no_check(&self, at: usize) -> bool {
        if self.word(at).is_none() {
            return false;
        }
        let path = self.path_of_rust(at, false);
        match self.stands_for_in_rust(&path, true) {
            Stands::Library(names) => {
                tables::at_its_source(&names).join("::") == "openssl::ssl::SslVerifyMode::NONE"
            }
            _ => false,
        }
    }

    /// The start of a connection or of a server that leaves the version to
    /// the library: rustls 0.23.49, native-tls 0.2.18, openssl 0.10.83.
    fn connection_in_rust(&mut self, path: &Path, names: &[String], uses: Uses) -> bool {
        let Some([of, method]) = names.last_chunk::<2>() else {
            return false;
        };
        let library = names.first().map_or("", String::as_str);
        let starts = match (library, of.as_str(), method.as_str()) {
            ("rustls", "ClientConfig" | "ServerConfig", "builder" | "builder_with_provider") => {
                true
            }
            ("native_tls", "TlsConnector" | "TlsAcceptor", "builder" | "new") => true,
            ("openssl", "SslConnector", "builder") => true,
            ("openssl", "SslAcceptor", method) => method.starts_with("mozilla_"),
            ("openssl", "SslContext", "builder") => true,
            _ => false,
        };
        if starts && !uses.versions {
            self.fact_of_rust(
                path.last(),
                format!("{of}::{method}"),
                What::Connects(ProtocolType::Tls),
            );
        }
        starts
    }

    fn fact_of_rust(&mut self, at: usize, symbol: String, what: What) {
        let line = self.line(at);
        if self.facts.len() < super::MOST_FINDS {
            self.facts.push(Fact { line, symbol, what });
        }
    }

    // ---- constants

    /// A constant that no call of the tables has taken.
    fn value_in_rust(&mut self, path: &Path) {
        let first = path.first();
        if self.used.contains(&first) || path.parts.len() > 9 {
            return;
        }
        let Stands::Library(names) = self.stands_for_in_rust(path, path.parts.len() > 1) else {
            return;
        };
        let names = tables::at_its_source(&names);
        let last = path.last();
        let called = self.is_sign(path.end, "(");
        if let Some(name) = tables::function_of_openssl(&names).filter(|_| called) {
            let end = self.closes(path.end).unwrap_or(path.end) + 1;
            if let Some(row) = functions::function(&name) {
                if !self.is_only_compared(first, end) {
                    let done = row.function.or_else(|| self.done_around(first));
                    let method = names.last().map_or("", String::as_str);
                    let of = names.get(2).map_or("", String::as_str);
                    let symbol = format!("{of}::{method}");
                    self.add(last, row.spec(), done, symbol, false);
                }
            }
            return;
        }
        if called {
            return;
        }
        if self.is_only_compared(first, path.end) {
            return;
        }
        // `EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)`
        if names.starts_with(&["openssl".to_string(), "nid".to_string()]) {
            let by_curve = self
                .open_around(first)
                .and_then(|open| open.checked_sub(1))
                .is_some_and(|at| self.is_word(at, "from_curve_name"));
            let name = names.last().map_or("", String::as_str);
            let spec = functions::constant(&format!("NID_{name}"));
            if let Some(spec) = spec.filter(|_| by_curve) {
                self.add(last, spec, None, format!("Nid::{name}"), false);
            }
            return;
        }
        if let Some((name, function)) = tables::constant(&names) {
            let symbol = names.last().cloned().unwrap_or_default();
            self.add_in_rust(last, &name, function, "", symbol, false);
            return;
        }
        if let Some((entry, 0)) = tables::entry(&names) {
            if entry.is == Is::Value {
                let function = entry.function.or_else(|| self.done_around(first));
                let symbol = entry.name.to_string();
                self.add_in_rust(last, entry.algorithm, function, "", symbol, false);
            }
        }
    }

    /// Whether a value is only compared, stands in a pattern or is asked for
    /// something about it.
    fn is_only_compared(&self, first: usize, end: usize) -> bool {
        let mut before = first.checked_sub(1);
        while let Some(at) = before.filter(|at| {
            self.is_sign(*at, "&") || self.is_sign(*at, "*") || self.is_double_colon(*at)
        }) {
            before = at.checked_sub(1);
        }
        if let Some(at) = before {
            let compares = self.is_sign(at, "=")
                && at.checked_sub(1).is_some_and(|sign| {
                    (self.is_sign(sign, "=") || self.is_sign(sign, "!")) && self.follows_closely(at)
                });
            if compares || self.is_sign(at, "|") {
                return true;
            }
        }
        // `X =>`, `X | Y`, `X if ready =>`, `X == y`
        let equal = |at: usize| {
            (self.is_sign(at, "=") || self.is_sign(at, "!"))
                && self.is_sign(at + 1, "=")
                && self.follows_closely(at + 1)
        };
        let arrow = |at: usize| self.is_sign(at, "=") && self.is_sign(at + 1, ">");
        if equal(end) || arrow(end) || self.is_sign(end, "|") || self.is_word(end, "if") {
            return true;
        }
        if self.is_sign(end, ".")
            && self.is_sign(end + 2, "(")
            && self.word(end + 1).is_some_and(tables::is_asked)
        {
            return true;
        }
        // `Some(X) =>`
        self.open_around(first)
            .filter(|open| self.is_sign(*open, "("))
            .and_then(|open| self.closes(open))
            .is_some_and(|close| arrow(close + 1) || equal(close + 1))
    }

    /// The bracket that is open around a place.
    fn open_around(&self, at: usize) -> Option<usize> {
        let mut at = at;
        for _ in 0..MOST_BACK {
            at = at.checked_sub(1)?;
            if self.kind(at) == Some(Kind::Sign) {
                match self.bytes(at) {
                    b"(" | b"[" | b"{" => return Some(at),
                    b")" | b"]" | b"}" => at = self.opens(at)?,
                    b";" => return None,
                    _ => {}
                }
            }
        }
        None
    }

    /// What the call around a value does with it, where its name says so.
    fn done_around(&self, at: usize) -> Option<Function> {
        let open = self.open_around(at)?;
        let name = self.word(open.checked_sub(1)?)?;
        let does = |word: &str| {
            name.strip_prefix(word)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('_'))
        };
        if does("encrypt") {
            Some(Function::Encrypt)
        } else if does("decrypt") {
            Some(Function::Decrypt)
        } else if does("sign") {
            Some(Function::Sign)
        } else if does("verify") {
            Some(Function::Verify)
        } else {
            None
        }
    }

    // ---- what a type or an argument stands for

    /// The place behind `&`, `*`, `mut` and a lifetime.
    fn behind_references(&self, part: &Range<usize>) -> usize {
        let mut at = part.start;
        while at < part.end {
            let passes = self.is_sign(at, "&")
                || self.is_sign(at, "*")
                || self.is_word(at, "mut")
                || self.is_word(at, "dyn")
                || self.is_sign(at, "'")
                || (self.word(at).is_some()
                    && self
                        .tokens
                        .get(at)
                        .and_then(|token| token.start().checked_sub(1))
                        .and_then(|before| self.data.get(before))
                        == Some(&b'\''));
            if !passes {
                break;
            }
            at += 1;
        }
        at
    }

    /// The algorithm of a type. `given` are the types with which another name
    /// of the program is used: `Mac<Sha256>` for `type Mac<D> = Hmac<D>;`.
    fn type_in_rust(
        &mut self,
        part: &Range<usize>,
        given: Option<&Range<usize>>,
        steps: u32,
    ) -> Worth {
        if steps > MOST_STEPS {
            return Worth::Open;
        }
        let at = self.behind_references(part);
        if at >= part.end || self.word(at).is_none() {
            return Worth::Other;
        }
        let path = self.path_of_rust(at, true);
        match self.stands_for_in_rust(&path, true) {
            Stands::Library(names) => match tables::entry(&names) {
                Some((entry, 0)) if entry.is == Is::Type => {
                    self.filled(&entry, path.types(0), &[], given, steps)
                }
                _ => Worth::Other,
            },
            Stands::Type(range, 0) => {
                let types = path.types(0);
                self.type_in_rust(&range, types.as_ref().or(given), steps + 1)
            }
            Stands::Given => match given {
                Some(types) => {
                    let first = self.list_of_types(types).first().cloned();
                    first.map_or(Worth::Open, |first| {
                        self.type_in_rust(&first, None, steps + 1)
                    })
                }
                None => Worth::Open,
            },
            _ => Worth::Other,
        }
    }

    /// The entry of the tables that a type is, behind the other names that the
    /// file gives it.
    fn entry_of_type(&self, part: &Range<usize>, steps: u32) -> Option<Entry> {
        let at = self.behind_references(part);
        if steps > MOST_STEPS || at >= part.end || self.word(at).is_none() {
            return None;
        }
        let path = self.path_of_rust(at, true);
        match self.stands_for_in_rust(&path, true) {
            Stands::Library(names) => match tables::entry(&names) {
                Some((entry, 0)) => Some(entry),
                _ => None,
            },
            Stands::Type(range, 0) => self.entry_of_type(&range, steps + 1),
            _ => None,
        }
    }

    /// Whether a type is one of the tables whose functions count, and what
    /// they do.
    fn function_of_type(&self, part: &Range<usize>, steps: u32) -> (bool, Option<Function>) {
        self.entry_of_type(part, steps)
            .map_or((false, None), |entry| {
                (entry.is == Is::Type, entry.function)
            })
    }

    /// The name of a type as its crate has it.
    fn name_of_type(&self, part: &Range<usize>) -> String {
        self.entry_of_type(part, 0)
            .map_or_else(String::new, |entry| entry.name.to_string())
    }

    /// The algorithm of an entry with the parts that the code gives.
    fn filled(
        &mut self,
        entry: &Entry,
        types: Option<Range<usize>>,
        arguments: &[Range<usize>],
        given: Option<&Range<usize>>,
        steps: u32,
    ) -> Worth {
        let (whole, without) = match entry.algorithm.split_once('|') {
            Some((whole, without)) => (whole, Some(without)),
            None => (entry.algorithm, None),
        };
        let whole = whole.replace("{curve}", entry.curve.unwrap_or_default());
        let Some((start, rest)) = whole.split_once('{') else {
            return Worth::Known(whole, false);
        };
        let Some((what, end)) = rest.split_once('}') else {
            return Worth::Other;
        };
        let first = types.and_then(|types| self.list_of_types(&types).first().cloned());
        let without_it = |open: bool| match without {
            Some(name) => Worth::Known(name.to_string(), open),
            None if open => Worth::Open,
            None => Worth::Other,
        };
        if what.is_empty() {
            let Some(first) = first else {
                return without_it(false);
            };
            return match self.type_in_rust(&first, given, steps + 1) {
                Worth::Known(name, open) => Worth::Known(format!("{start}{name}{end}"), open),
                Worth::Open => without_it(true),
                Worth::Other => without_it(false),
            };
        }
        let number = if what == "8" {
            first.and_then(|first| self.bytes_of_a_type(&first))
        } else {
            let (unit, place) = what.split_once('#').unwrap_or((what, ""));
            let unit = unit.parse::<u32>().unwrap_or(1);
            place
                .parse::<usize>()
                .ok()
                .and_then(|place| arguments.get(place).cloned())
                .and_then(|part| self.worked_out(part, 0))
                .and_then(|number| number.checked_mul(unit))
        };
        match number.filter(|number| (8..=65_536).contains(number)) {
            Some(number) => Worth::Known(format!("{start}{number}{end}"), false),
            None => without_it(false),
        }
    }

    /// The bits of a number of bytes that is written as a type: `U32`,
    /// `consts::U32`.
    fn bytes_of_a_type(&self, part: &Range<usize>) -> Option<u32> {
        let path = self.path_of_rust(part.start, true);
        let number: u32 = self.text(path.last()).strip_prefix('U')?.parse().ok()?;
        number
            .checked_mul(8)
            .filter(|bits| path.end == part.end && (8..=512).contains(bits))
    }

    /// The algorithm of an argument: a constant of a library, or a name of
    /// the file that holds one.
    pub(super) fn given_in_rust(&mut self, part: &Range<usize>, steps: u32) -> Worth {
        if steps > MOST_STEPS {
            return Worth::Open;
        }
        let at = self.behind_references(part);
        if at >= part.end || self.word(at).is_none() || self.begins_other_value(at) {
            return self.one_of_several(part);
        }
        let path = self.path_of_rust(at, false);
        let mut end = path.end;
        let called = self.is_sign(end, "(");
        if called {
            end = self.closes(end).unwrap_or(end) + 1;
        }
        // `.clone()` and `?` change nothing.
        loop {
            if end < part.end && self.is_sign(end, "?") {
                end += 1;
            } else if self.is_sign(end, ".")
                && matches!(
                    self.text(end + 1),
                    "clone" | "into" | "unwrap" | "expect" | "ok_or" | "ok_or_else" | "to_owned"
                )
                && self.is_sign(end + 2, "(")
            {
                end = self.closes(end + 2).unwrap_or(end + 2) + 1;
            } else {
                break;
            }
        }
        if end < part.end {
            return self.one_of_several(part);
        }
        match self.stands_for_in_rust(&path, path.parts.len() > 1) {
            Stands::Library(names) => {
                let names = tables::at_its_source(&names);
                if let Some(name) = tables::function_of_openssl(&names).filter(|_| called) {
                    let Some(row) = functions::function(&name) else {
                        return Worth::Open;
                    };
                    self.used.insert(path.first());
                    return Worth::Known(row.algorithm.to_string(), false);
                }
                if called {
                    let Some(name) = self.named_in_openssl(&names, path.end) else {
                        return Worth::Open;
                    };
                    self.used.insert(path.first());
                    return Worth::Known(name, false);
                }
                let known = tables::constant(&names).map(|(name, _)| name).or_else(|| {
                    tables::entry(&names)
                        .filter(|(entry, behind)| entry.is == Is::Value && *behind == 0)
                        .map(|(entry, _)| entry.algorithm.to_string())
                });
                // A constant that the tables do not have is said by its name.
                let known = known.or_else(|| {
                    let last = names.last()?;
                    let constant = last.len() > 2
                        && last
                            .bytes()
                            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_');
                    let known = tables::is_crate(names.first()?);
                    (constant && known).then(|| last.replace('_', "-"))
                });
                match known {
                    Some(name) => {
                        self.used.insert(path.first());
                        Worth::Known(name, false)
                    }
                    None => Worth::Open,
                }
            }
            Stands::Value(range) if !called => self.given_in_rust(&range, steps + 1),
            _ => Worth::Open,
        }
    }

    /// Whether a value begins with a word that is no name.
    fn begins_other_value(&self, at: usize) -> bool {
        matches!(
            self.text(at),
            "match" | "if" | "loop" | "unsafe" | "move" | "async" | "while" | "for"
        )
    }

    /// A value that is no single name: where constants of a library stand in
    /// it, each of them counts by itself.
    fn one_of_several(&self, part: &Range<usize>) -> Worth {
        let end = part.end.min(part.start + MOST_OF_A_VALUE);
        let mut at = part.start;
        while at < end {
            if self.word(at).is_none() || !self.begins_a_path(at) {
                at += 1;
                continue;
            }
            let path = self.path_of_rust(at, false);
            if let Stands::Library(names) = self.stands_for_in_rust(&path, path.parts.len() > 1) {
                let names = tables::at_its_source(&names);
                let known = tables::constant(&names).is_some()
                    || tables::function_of_openssl(&names).is_some()
                    || tables::entry(&names)
                        .is_some_and(|(entry, behind)| entry.is == Is::Value && behind == 0);
                if known {
                    return Worth::Other;
                }
            }
            at = path.end.max(at + 1);
        }
        Worth::Open
    }

    /// The algorithm of a call that is given one.
    fn with_the_given(&self, entry: &Entry, given: &Worth) -> Worth {
        let (whole, without) = match entry.algorithm.split_once('|') {
            Some((whole, without)) => (whole, Some(without)),
            None => (entry.algorithm, None),
        };
        // `PKey::cmac(&Cipher::aes_128_cbc(), key)`
        if whole == "CMAC" {
            return match given {
                Worth::Known(name, _) => {
                    Worth::Known(format!("{}-CMAC", name.trim_end_matches("-CBC")), false)
                }
                _ => Worth::Known(whole.to_string(), false),
            };
        }
        match (given, without) {
            (Worth::Known(name, open), _) => Worth::Known(whole.replace("{}", name), *open),
            (Worth::Open, Some(without)) => Worth::Known(without.to_string(), true),
            _ => Worth::Open,
        }
    }

    // ---- finds

    /// Adds the algorithms of a name of the tables; `+` stands between two
    /// that are used together.
    fn add_in_rust(
        &mut self,
        at: usize,
        name: &str,
        function: Option<Function>,
        method: &str,
        symbol: String,
        open: bool,
    ) {
        for name in name.split('+') {
            let spec = names::parse(name).unwrap_or_else(|| AlgorithmSpec::unknown(name));
            let done = if tables::makes_a_key(method) {
                Some(Function::Keygen)
            } else {
                function.or_else(|| functions_of(&spec))
            };
            let takes_a_hash = !matches!(spec.name().as_str(), "Argon2" | "ECDSA");
            self.add(at, spec, done, symbol.clone(), false);
            if open && takes_a_hash {
                self.hash_is_open();
            }
        }
    }

    /// The rounds and other numbers of the last find, from the call.
    fn work_in_rust(&mut self, names: &[String], arguments: &[Range<usize>]) {
        if let Some(place) = tables::rounds(names) {
            let rounds = arguments
                .get(place)
                .cloned()
                .and_then(|part| self.worked_out(part, 0));
            if let Some(rounds) = rounds {
                self.state_rounds(rounds);
            }
            return;
        }
        let mut said = Vec::new();
        for (place, word) in tables::costs(names) {
            let Some(part) = arguments.get(*place).cloned() else {
                continue;
            };
            let number = if self.is_default_cost(&part) {
                Some(12)
            } else {
                self.worked_out(part, 0)
            };
            said.extend(number.map(|number| format!("{word} {number}")));
        }
        let whole = names.join("::");
        // `Argon2::new(Algorithm::Argon2id, Version::V0x13, Params::new(...)?)`
        let words: &[(usize, &str)] = match whole.as_str() {
            "argon2::Argon2::new" => &[(0, "memory in KiB"), (1, "passes"), (2, "lanes")],
            "scrypt::scrypt" => &[(0, "log2 N"), (1, "r"), (2, "p")],
            _ => &[],
        };
        if let (Some(part), false) = (arguments.get(2).cloned(), words.is_empty()) {
            if let Some(numbers) = self.parameters_of_rust(&part, 0) {
                for (place, word) in words {
                    let number = numbers
                        .get(*place)
                        .cloned()
                        .and_then(|part| self.worked_out(part, 0));
                    said.extend(number.map(|number| format!("{word} {number}")));
                }
            }
        }
        if let (Some(find), false) = (self.finds.last_mut(), said.is_empty()) {
            find.note = Some(said.join(", "));
        }
    }

    /// `bcrypt::DEFAULT_COST`, which is 12 in the source of version 0.19.3.
    fn is_default_cost(&self, part: &Range<usize>) -> bool {
        let at = self.behind_references(part);
        if at >= part.end || self.word(at).is_none() {
            return false;
        }
        let path = self.path_of_rust(at, false);
        path.end == part.end
            && match self.stands_for_in_rust(&path, path.parts.len() > 1) {
                Stands::Library(names) => names.join("::") == "bcrypt::DEFAULT_COST",
                _ => false,
            }
    }

    /// The numbers of `Params::new(...)` of `argon2` or `scrypt`, also where a
    /// variable holds them.
    fn parameters_of_rust(&self, part: &Range<usize>, steps: u32) -> Option<Vec<Range<usize>>> {
        let at = self.behind_references(part);
        if steps > MOST_STEPS || at >= part.end {
            return None;
        }
        self.word(at)?;
        let path = self.path_of_rust(at, false);
        match self.stands_for_in_rust(&path, path.parts.len() > 1) {
            Stands::Library(names) => {
                let known = matches!(
                    names.join("::").as_str(),
                    "argon2::Params::new" | "scrypt::Params::new"
                );
                let close = self.closes(path.end)?;
                known.then(|| self.parts(path.end + 1, close))
            }
            Stands::Value(range) => self.parameters_of_rust(&range, steps + 1),
            _ => None,
        }
    }

    // ---- snow

    /// `"Noise_XX_25519_ChaChaPoly_BLAKE2s"`: the name of a Noise protocol
    /// says its exchange, its cipher and its hash (the Noise Protocol
    /// Framework, revision 34, sections 8 and 12; the cipher AESGCM has keys
    /// of 256 bits). Read in a program that uses snow 0.10.3.
    fn noise_pattern(&mut self, at: usize) {
        let Some(text) = self.plain_text(at).filter(|text| text.len() <= 80) else {
            return;
        };
        let parts: Vec<&str> = text.split('_').collect();
        let ["Noise", pattern, exchange, cipher, hash] = parts.as_slice() else {
            return;
        };
        let plain = pattern.starts_with(|c: char| c.is_ascii_uppercase())
            && pattern
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '+');
        let (exchange, kem) = exchange
            .split_once('+')
            .map_or((*exchange, None), |(exchange, kem)| (exchange, Some(kem)));
        let exchange = match exchange {
            "25519" => "X25519",
            "448" => "X448",
            "P256" => "ECDH-P-256",
            _ => return,
        };
        let kem = match kem {
            None => None,
            Some("Kyber1024") => Some("Kyber1024"),
            Some(_) => return,
        };
        let cipher = match *cipher {
            "ChaChaPoly" => "ChaCha20-Poly1305",
            "XChaChaPoly" => "XChaCha20-Poly1305",
            "AESGCM" => "AES-256-GCM",
            _ => return,
        };
        let hash = match *hash {
            "SHA256" => "SHA-256",
            "SHA512" => "SHA-512",
            "BLAKE2s" => "BLAKE2s-256",
            "BLAKE2b" => "BLAKE2b-512",
            "BLAKE3" => "BLAKE3",
            _ => return,
        };
        if !plain {
            return;
        }
        for (name, function) in [
            (Some(exchange), Some(Function::Keyderive)),
            (kem, Some(Function::Encapsulate)),
            (Some(cipher), None),
            (Some(hash), Some(Function::Digest)),
        ] {
            if let Some(name) = name {
                self.add_in_rust(at, name, function, "", text.to_string(), false);
            }
        }
    }
}
