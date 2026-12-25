//! What the names of a program in JavaScript or TypeScript stand for.
//!
//! `import { createHash as h } from "node:crypto"`, `const { sign } =
//! require("jsonwebtoken")`: the name that a call goes by is given by the
//! file. This module follows such names through imports, `require`,
//! destructuring and constants, each inside the block that it is known in. A
//! name of a function, of a parameter or of another module is never taken for
//! one of a library.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ops::Range;
use std::sync::Arc;

use super::split::Kind;
use super::{Code, Value};

/// The most meanings of names that are kept for one file. Behind them no name
/// says anything.
const MOST_MEANINGS: usize = 1_000_000;

/// The most meanings of one name that are gone over for one place. Shortened
/// code gives one letter to thousands of things, but few of them stand
/// between a place and the block that counts for it.
const MOST_BESIDE: usize = 1_000;

/// The same for all places of a file.
const MOST_WALKED: usize = 100_000_000;

/// The most tokens gone over in search of the ends of expressions.
const MOST_LOOKED: usize = 30_000_000;

/// The most tokens that one expression goes over, a part in brackets counted
/// as one.
const MOST_EXPRESSION: usize = 2_000;

/// The most steps from a name to what it stands for.
const MOST_STEPS: u32 = 6;

/// The most members and entries that are gone over for one file. Constants
/// that take each other in, each many times, would ask for more without an
/// end.
const MOST_ASKED: usize = 5_000_000;

/// The most members of one object, and the most entries of one list, that are
/// kept with those that they take in.
const MOST_MEMBERS: usize = 10_000;

/// The most members of all objects that are kept for the next question.
const MOST_KEPT: usize = 200_000;

/// The most values of members that are followed to their object. Behind them
/// any object can have members that the code does not show.
const MOST_WRITES: usize = 100_000;

/// Stands among the members of an object that can have others than the code
/// shows: `{ ...options }`, or `options.padding = value` further down.
pub(super) const OTHERS: &str = "...";

/// Stands behind a module in the path of a function that gives it back:
/// `const getCrypto = () => require("crypto")`.
const GIVES: &str = "=>";

/// The most tokens of a value with `||`, `&&` or `?` that are gone over, each
/// bracket with what is in it as one.
const MOST_CHOICES: usize = 200;

/// The members of an object with the places of their values.
type Members = Vec<(String, Range<usize>)>;

/// The names of a file with what they stand for.
#[derive(Default)]
pub(super) struct Names {
    /// The meanings of each name, by the beginning of the block where it has
    /// them and a number for those of one beginning
    known: HashMap<String, BTreeMap<(usize, usize), Named>>,
    meanings: usize,
    /// The meanings gone over so far
    walked: Cell<usize>,
    /// Names that take another value later
    changed: HashSet<String>,
    /// The packages that the file takes in
    pub(super) packages: BTreeSet<&'static str>,
    /// The signs `=` of declarations
    declared: HashSet<usize>,
    /// Members that get a value behind their object, with the tokens of the
    /// object. No name for one that is not known.
    writes: Vec<(Range<usize>, String)>,
    /// The same by the place where the object begins
    written: HashMap<usize, HashSet<String>>,
    too_many_writes: bool,
    /// The modules of a bundle that only hand on another one, by their number
    /// or name. `None` for a name that stands for two.
    handed_on: HashMap<String, Option<String>>,
    /// Whether the module of Node.js is loaded somewhere in the file
    has_node: bool,
    /// The members of the objects that calls stand on, by the place of the
    /// object, and how many of them are kept
    objects: RefCell<HashMap<usize, Option<Arc<Members>>>>,
    kept: Cell<usize>,
    /// Whether a value is none of a library, by the place of the value
    own: RefCell<HashMap<usize, bool>>,
    /// The members and entries gone over so far
    asked: Cell<usize>,
    looked: usize,
}

struct Named {
    /// The tokens between which the name is known
    scope: Range<usize>,
    what: What,
    /// Whether it can take no other value
    constant: bool,
}

/// Stands for the meanings of a name that are too many to find the right one.
static NOT_FOUND_OUT: Named = Named {
    scope: 0..0,
    what: What::Given,
    constant: true,
};

#[derive(Debug, Clone, PartialEq)]
enum What {
    /// A part of a library, the package first
    Library(Vec<String>),
    /// The tokens of its value
    Value(Range<usize>),
    /// A key of the pair that a call gives back, by the tokens of the call:
    /// `const { privateKey } = generateKeyPairSync("ec", ...)`
    Part(Range<usize>),
    /// A function or a class of the file
    Own,
    /// Something of another module
    Other,
    /// A parameter, and another name whose value the file does not say
    Given,
}

/// What a name in a call stands for.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum Origin {
    /// A part of a library, the package first. `()` stands for what a call
    /// gives back.
    Library(Vec<String>),
    /// The file says that it is none of a library: a function, a class or an
    /// object of its own, or something of a module with another name
    Other,
    /// A name of the file, which does not say what it stands for: a parameter,
    /// or what an unknown function gives back
    Given,
    /// The file does not say it
    Unknown,
}

/// The package of a module and the part of it that the module is.
/// `None` for a module that the tables do not know.
fn package(module: &str) -> Option<(&'static str, Option<&'static str>)> {
    // `npm:jose@5` of Deno.
    let module = module.strip_prefix("npm:").unwrap_or(module);
    let module = match module.get(1..).and_then(|rest| rest.find('@')) {
        Some(at) => module.get(..at + 1).unwrap_or(module),
        None => module,
    };
    // `crypto-js/hmac-sha256`, by the list of modules in its README.
    if let Some(part) = module.strip_prefix("crypto-js/") {
        return Some((
            "CryptoJS",
            Some(match part.trim_end_matches(".js") {
                "crypto-js" | "index" => return Some(("CryptoJS", None)),
                "md5" => "MD5",
                "sha1" => "SHA1",
                "sha224" => "SHA224",
                "sha256" => "SHA256",
                "sha384" => "SHA384",
                "sha512" => "SHA512",
                "sha3" => "SHA3",
                "ripemd160" => "RIPEMD160",
                "hmac-md5" => "HmacMD5",
                "hmac-sha1" => "HmacSHA1",
                "hmac-sha224" => "HmacSHA224",
                "hmac-sha256" => "HmacSHA256",
                "hmac-sha384" => "HmacSHA384",
                "hmac-sha512" => "HmacSHA512",
                "hmac-sha3" => "HmacSHA3",
                "hmac-ripemd160" => "HmacRIPEMD160",
                "pbkdf2" => "PBKDF2",
                "evpkdf" => "EvpKDF",
                "aes" => "AES",
                "tripledes" => "TripleDES",
                "rc4" => "RC4",
                "rabbit" => "Rabbit",
                "rabbit-legacy" => "RabbitLegacy",
                "mode-cfb" | "mode-ctr" | "mode-ctr-gladman" | "mode-ofb" | "mode-ecb" => "mode",
                _ => return None,
            }),
        ));
    }
    for (start, name) in [
        ("@noble/hashes", "noble-hashes"),
        ("@noble/ciphers", "noble-ciphers"),
        ("@noble/curves", "noble-curves"),
        ("@noble/post-quantum", "noble-post-quantum"),
        ("tweetnacl", "tweetnacl"),
        ("jose", "jose"),
        ("node-rsa", "node-rsa"),
    ] {
        if module
            .strip_prefix(start)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        {
            return Some((name, None));
        }
    }
    Some(match module {
        // The builds for browsers and for React Native have its functions.
        "crypto" | "node:crypto" | "crypto-browserify" | "react-native-quick-crypto" => {
            ("crypto", None)
        }
        // The interface of browsers for other places, by the README of each.
        "@peculiar/webcrypto" | "isomorphic-webcrypto" | "uncrypto" => ("crypto", None),
        "create-hash" | "create-hash/browser" => ("crypto", Some("createHash")),
        "create-hmac" | "create-hmac/browser" => ("crypto", Some("createHmac")),
        "crypto-js" => ("CryptoJS", None),
        "node-forge" => ("node-forge", None),
        "@noble/secp256k1" => ("noble-secp256k1", None),
        "@noble/ed25519" => ("noble-ed25519", None),
        // The later ones have its functions too, by the README of each.
        "libsodium-wrappers"
        | "libsodium-wrappers-sumo"
        | "libsodium"
        | "libsodium-sumo"
        | "react-native-libsodium"
        | "sodium-native"
        | "sodium-universal"
        | "sodium-javascript" => ("libsodium", None),
        "bcrypt" | "bcryptjs" => ("bcrypt", None),
        "argon2" => ("argon2", None),
        "elliptic" => ("elliptic", None),
        "md5" | "js-md5" => ("md5", None),
        "js-sha1" => ("js-sha1", None),
        "js-sha256" => ("js-sha256", None),
        "js-sha512" => ("js-sha512", None),
        "js-sha3" => ("js-sha3", None),
        "sha.js" => ("sha.js", None),
        "hash.js" => ("hash.js", None),
        "scrypt-js" => ("scrypt-js", None),
        "jsrsasign" => ("jsrsasign", None),
        "openpgp" | "openpgp/lightweight" => ("openpgp", None),
        "selfsigned" => ("selfsigned", None),
        "ssh2" => ("ssh2", None),
        "jsonwebtoken" => ("jsonwebtoken", None),
        "node-jose" => ("node-jose", None),
        "jws" => ("jws", None),
        "jwa" => ("jwa", None),
        "jwt-simple" => ("jwt-simple", None),
        "fast-jwt" => ("fast-jwt", None),
        "express-jwt" => ("express-jwt", None),
        "passport-jwt" => ("passport-jwt", None),
        _ => return None,
    })
}

/// The packages whose own documentation has them as a name of the page that
/// loads them.
fn of_the_page(name: &str) -> Option<&'static str> {
    Some(match name {
        "crypto" | "msCrypto" => "crypto",
        "CryptoJS" => "CryptoJS",
        "forge" => "node-forge",
        "nacl" => "tweetnacl",
        "sodium" => "libsodium",
        "elliptic" => "elliptic",
        "KJUR" | "KEYUTIL" => "jsrsasign",
        _ => return None,
    })
}

impl<'a> Code<'a> {
    // ---- what the file says about its names

    /// Go over the file for the names that it gives.
    pub(super) fn names_of_javascript(&mut self) {
        self.modules_handed_on();
        let whole = self.tokens.len();
        let file = 0..whole;
        let mut blocks = vec![file];
        for at in 0..whole {
            if self.names.looked > MOST_LOOKED {
                self.stopped = true;
                return;
            }
            while blocks.len() > 1 && blocks.last().is_some_and(|block| block.end <= at) {
                blocks.pop();
            }
            let block = blocks.last().cloned().unwrap_or(0..whole);
            match self.kind(at) {
                Some(Kind::Sign) => match self.bytes(at) {
                    b"{" => {
                        if let Some(close) = self.closes(at) {
                            blocks.push(at..close);
                        }
                    }
                    b"=" if self.is_sign(at + 1, ">") && self.follows_closely(at + 1) => {
                        self.arrow(at);
                    }
                    b"=" => self.later_value(at),
                    b"+" | b"-"
                        if self.text(at) == self.text(at + 1) && self.follows_closely(at + 1) =>
                    {
                        self.stepped(at);
                    }
                    _ => {}
                },
                Some(Kind::Word) => match self.text(at) {
                    "import" => self.import_of_javascript(at, whole),
                    "const" | "let" | "var" => self.declaration(at, &block),
                    "class" => {
                        if let Some(name) = self.word(at + 1) {
                            self.know(name.to_string(), block, What::Own, true);
                        }
                    }
                    "function" => {
                        let mut name = at + 1;
                        if self.is_sign(name, "*") {
                            name += 1;
                        }
                        if let Some(word) = self.word(name) {
                            let body = self.closes(name + 1).map(|close| self.body_of(close));
                            let what = body.and_then(|body| self.module_given_back(body, body));
                            let what = what.unwrap_or(What::Own);
                            self.know(word.to_string(), block, what, true);
                            self.function_at(name + 1);
                        } else {
                            self.function_at(name);
                        }
                    }
                    "if" | "for" | "while" | "switch" | "with" => {}
                    "define" | "require" | "requirejs" if self.is_sign(at + 1, "(") => {
                        self.given_by_a_loader(at + 1);
                    }
                    // `Object.assign(options, others)`, `delete options.md`
                    "assign" | "extend" | "merge" | "defaults" | "defineProperty"
                    | "defineProperties"
                        if self.is_sign(at + 1, "(") && self.joined(at).is_some() =>
                    {
                        if let Some(object) = self.arguments(at).into_iter().next() {
                            self.write(object, String::new());
                        }
                    }
                    "delete" if !self.is_sign(at + 1, "(") => {
                        let end = self.end_of_expression(at + 1);
                        if let Some((object, name)) = end
                            .checked_sub(1)
                            .and_then(|last| self.member_written(last))
                        {
                            self.write(object, name);
                        }
                    }
                    // `catch (e) {`, `seal(key, data) {` in a class
                    _ if self.is_sign(at + 1, "(") => self.function_at(at + 1),
                    _ => {}
                },
                _ => {}
            }
        }
        for (object, name) in std::mem::take(&mut self.names.writes) {
            if let Some(object) = self.followed(object, 0) {
                let members = self.names.written.entry(object.start).or_default();
                members.insert(name);
            }
        }
    }

    fn write(&mut self, object: Range<usize>, member: String) {
        if self.names.writes.len() >= MOST_WRITES {
            self.names.too_many_writes = true;
            return;
        }
        self.names.writes.push((object, member));
    }

    /// `options.padding`, `options["padding"]` in front of a `=`: the object
    /// and the name of the member.
    fn member_written(&self, last: usize) -> Option<(Range<usize>, String)> {
        if self.is_sign(last, "]") {
            let open = self.opens(last)?;
            let owner = open.checked_sub(1).filter(|at| self.word(*at).is_some())?;
            let (_, start) = self.path(owner);
            let name = self.plain_text(open + 1).filter(|_| open + 2 == last);
            return Some((start..open, name.unwrap_or_default().to_string()));
        }
        let name = self.word(last)?;
        let joint = self.joined(last)?;
        let (_, start) = self.path(last);
        Some((start..joint, name.to_string()))
    }

    fn know(&mut self, name: String, scope: Range<usize>, what: What, constant: bool) {
        self.names.meanings += 1;
        if self.names.meanings > MOST_MEANINGS {
            return;
        }
        let meanings = self.names.known.entry(name).or_default();
        let named = Named {
            scope,
            what,
            constant,
        };
        meanings.insert((named.scope.start, meanings.len()), named);
    }

    /// Go over a bundle for the modules in it that only hand on another one:
    /// `6982: e => { e.exports = require("crypto") }`.
    fn modules_handed_on(&mut self) {
        for at in 0..self.tokens.len() {
            if matches!(self.plain_text(at), Some("crypto" | "node:crypto")) {
                let before = at.wrapping_sub(1);
                self.names.has_node |= self.is_sign(before, "(") || self.is_word(before, "from");
            }
            if !self.is_word(at, "require") {
                continue;
            }
            let Some(key) = self.key_of_a_module(at) else {
                continue;
            };
            let key = self.text(key).to_string();
            let module = Some(self.text(at + 2).to_string());
            self.names
                .handed_on
                .entry(key)
                .and_modify(|known| {
                    if *known != module {
                        *known = None;
                    }
                })
                .or_insert(module);
        }
    }

    /// The number or the name of a module in a bundle, by the word `require`
    /// in it, where nothing else stands in the module.
    fn key_of_a_module(&self, at: usize) -> Option<usize> {
        let exports = at.checked_sub(2)?;
        if !self.is_sign(at - 1, "=")
            || !self.is_word(exports, "exports")
            || !self.is_sign(at + 1, "(")
            || self.kind(at + 2) != Some(Kind::Text)
        {
            return None;
        }
        let close = self.closes(at + 1).filter(|close| *close == at + 3)?;
        let end = close + 1 + usize::from(self.is_sign(close + 1, ";"));
        let (parts, mut from) = self.path(exports);
        if parts.len() != 2 || !self.is_sign(end, "}") {
            return None;
        }
        // "use strict";
        if from >= 2 && self.is_sign(from - 1, ";") && self.kind(from - 2) == Some(Kind::Text) {
            from -= 2;
        }
        let open = from
            .checked_sub(1)
            .filter(|open| self.is_sign(*open, "{"))?;
        // What the function takes: `(e) =>`, `e =>`, `function (e, t)`
        let mut before = open.checked_sub(1)?;
        if self.is_sign(before, ">") {
            before = before.checked_sub(2)?;
        }
        before = if self.is_sign(before, ")") {
            self.opens(before)?.checked_sub(1)?
        } else if self.word(before).is_some() {
            before.checked_sub(1)?
        } else {
            return None;
        };
        // `(function (module) { ... })`, `((module) => { ... })`
        for _ in 0..2 {
            if self.is_word(before, "function") || self.is_sign(before, "(") {
                before = before.checked_sub(1)?;
            }
        }
        if self.is_sign(before, ":") {
            let key = before.checked_sub(1)?;
            let is_key = matches!(self.kind(key), Some(Kind::Number | Kind::Text | Kind::Word));
            return is_key.then_some(key);
        }
        // `6982(e) { ... }`
        matches!(self.kind(before), Some(Kind::Number | Kind::Text)).then_some(before)
    }

    /// The module that a call loads, by the last word in front of its bracket:
    /// `require("m")`, `import("m")`, and in a bundle
    /// `__webpack_require__(6982)` and `h("crypto")`. `None` where the call
    /// loads none, or where the file does not say which one.
    fn module_loaded(&self, function: usize) -> Option<String> {
        let open = function + 1;
        if !self.is_sign(open, "(") {
            return None;
        }
        let is_text = self.kind(open + 1) == Some(Kind::Text);
        let alone =
            self.is_sign(open + 2, ")") && (is_text || self.kind(open + 1) == Some(Kind::Number));
        let key = self.text(open + 1);
        if let Some(module) = self.names.handed_on.get(key).filter(|_| alone) {
            return module.clone();
        }
        let word = self.text(function);
        let loads = matches!(word, "import" | "getBuiltinModule") || is_loader(word);
        // The name for `require` in shortened code.
        let short = alone && word.len() <= 3 && matches!(key, "crypto" | "node:crypto");
        (is_text && (loads || short)).then(|| key.to_string())
    }

    /// What the body of a function says of what it gives back, where that is a
    /// module: `() => require("crypto")`, `{ return require("crypto") }`, and
    /// the form that loads a module at its first use, `{ const data =
    /// require("crypto"); a = function () { return data }; return data }`.
    fn module_given_back(&mut self, body: usize, end: usize) -> Option<What> {
        let (mut from, mut end) = (body, end);
        if self.is_sign(body, "{") {
            let close = self.closes(body)?;
            from = body + 1;
            if self.is_word(from, "return") {
                from += 1;
            } else {
                let name = self.word(from + 1)?;
                let mut last = close.checked_sub(1)?;
                if self.is_sign(last, ";") {
                    last -= 1;
                }
                if !matches!(self.text(from), "const" | "let" | "var")
                    || !self.is_sign(from + 2, "=")
                    || !self.is_word(last, name)
                    || !self.is_word(last.saturating_sub(1), "return")
                {
                    return None;
                }
                from += 3;
            }
            end = self.end_of_expression(from).min(close);
        }
        if from >= end {
            return None;
        }
        match self.library_in(from..end, 0)? {
            What::Library(mut path) if path.len() == 1 => {
                path.push(GIVES.to_string());
                Some(What::Library(path))
            }
            _ => None,
        }
    }

    /// [`Self::module_given_back`] for a function that is a value.
    fn module_of_a_function(&mut self, value: &Range<usize>) -> Option<What> {
        let mut at = value.start;
        if self.is_word(at, "async") {
            at += 1;
        }
        if self.is_word(at, "function") {
            let open = at + 1 + usize::from(self.word(at + 1).is_some());
            let body = self.body_of(self.closes(open)?);
            return self.module_given_back(body, body);
        }
        // Behind the type of what it gives back, where one is written.
        let arrow = (at..value.end.min(at + 60))
            .find(|at| self.is_sign(*at, "=") && self.is_sign(*at + 1, ">"))?;
        self.module_given_back(arrow + 2, value.end)
    }

    /// The place of the body of a function, behind what it takes and the type
    /// of what it gives back.
    fn body_of(&self, close: usize) -> usize {
        let mut at = close + 1;
        if !self.is_sign(at, ":") {
            return at;
        }
        for _ in 0..40 {
            at += 1;
            if self.is_sign(at, "(") || self.is_sign(at, "[") {
                at = self.closes(at).unwrap_or(at);
            } else if ["{", ";", ",", ")"].iter().any(|end| self.is_sign(at, end)) {
                return at;
            }
        }
        close + 1
    }

    /// Whether a function only puts a module into an object, as the helpers do
    /// that compilers write: `_interopRequireDefault(require("m"))`, also under
    /// a short name (`var i = this && this.__importDefault || ...`).
    fn only_wraps(&self, function: usize) -> bool {
        let helps = |name: &str| {
            matches!(name, "__importDefault" | "__importStar" | "__toESM")
                || name.to_ascii_lowercase().contains("interop")
        };
        let name = self.text(function);
        helps(name)
            || matches!(
                self.meaning(name, function),
                Some(What::Value(value)) if value.clone().take(12).any(|at| self.word(at).is_some_and(helps))
            )
    }

    /// What a module is, or that it is one of which nothing is known here.
    fn module(&mut self, name: &str) -> What {
        match package(name) {
            Some((package, part)) => {
                self.names.packages.insert(package);
                let mut path = vec![package.to_string()];
                path.extend(part.map(str::to_string));
                What::Library(path)
            }
            None => What::Other,
        }
    }

    /// `import a, { b as c } from "m"`, `import * as d from "m"`.
    fn import_of_javascript(&mut self, at: usize, whole: usize) {
        let mut place = at + 1;
        if self.is_sign(place, "(") || self.is_sign(place, ".") {
            return;
        }
        // `import type { X } from "m"`
        if self.is_word(place, "type") && !self.is_word(place + 1, "from") {
            place += 1;
        }
        let mut found: Vec<(String, Option<String>)> = Vec::new();
        for _ in 0..12 {
            if self.is_sign(place, "{") {
                let Some(close) = self.closes(place) else {
                    return;
                };
                for part in self.parts(place + 1, close) {
                    let mut name = part.start;
                    if self.is_word(name, "type") && part.end - name > 1 {
                        name += 1;
                    }
                    let Some(word) = self.word(name).or_else(|| self.plain_text(name)) else {
                        continue;
                    };
                    let known_as = if self.is_word(name + 1, "as") {
                        self.word(name + 2)
                    } else {
                        self.word(name)
                    };
                    if let Some(known_as) = known_as {
                        let part = (word != "default").then(|| word.to_string());
                        found.push((known_as.to_string(), part));
                    }
                }
                place = close + 1;
            } else if self.is_sign(place, "*") && self.is_word(place + 1, "as") {
                if let Some(word) = self.word(place + 2) {
                    found.push((word.to_string(), None));
                }
                place += 3;
            } else if self.is_sign(place, ",") {
                place += 1;
            } else if self.is_word(place, "from") && self.kind(place + 1) == Some(Kind::Text) {
                let module = self.module(self.text(place + 1));
                for (name, part) in found {
                    let what = match (&module, part) {
                        (What::Library(path), Some(part)) => {
                            let mut path = path.clone();
                            path.push(part);
                            What::Library(path)
                        }
                        (module, _) => module.clone(),
                    };
                    self.know(name, 0..whole, what, true);
                }
                return;
            } else if let Some(word) = self.word(place) {
                // `import a = require("m")` of TypeScript
                if self.is_sign(place + 1, "=") {
                    self.names.declared.insert(place + 1);
                    let end = self.end_of_expression(place + 2);
                    self.name_takes(place..place + 1, place + 2..end, &(0..whole), true);
                    return;
                }
                found.push((word.to_string(), None));
                place += 1;
            } else {
                return;
            }
        }
    }

    /// `const a = ..., { b, c: d } = ...;`
    fn declaration(&mut self, at: usize, block: &Range<usize>) {
        let constant = self.is_word(at, "const");
        let mut place = at + 1;
        for _ in 0..100_000 {
            let name = if self.is_sign(place, "{") || self.is_sign(place, "[") {
                match self.closes(place) {
                    Some(close) => place..close + 1,
                    None => return,
                }
            } else if self.word(place).is_some() {
                place..place + 1
            } else {
                return;
            };
            let mut behind = name.end;
            if self.is_sign(behind, "!") {
                behind += 1;
            }
            if self.is_sign(behind, ":") {
                behind = self.end_of_type(behind + 1);
            }
            if self.is_sign(behind, "=") {
                self.names.declared.insert(behind);
                let end = self.end_of_expression(behind + 1);
                self.name_takes(name, behind + 1..end, block, constant);
                behind = end;
            } else if self.is_word(behind, "of") || self.is_word(behind, "in") {
                // `for (const name of names) { ... }`
                let around =
                    self.before(at)
                        .and_then(|open| self.closes(open))
                        .map_or(block.end, |close| {
                            self.closes(close + 1)
                                .unwrap_or_else(|| self.end_of_expression(close + 1))
                        });
                for word in self.names_in(name) {
                    self.know(word, at..around.max(at + 1), What::Given, true);
                }
            }
            if !self.is_sign(behind, ",") {
                return;
            }
            place = behind + 1;
        }
    }

    /// Names that take a value: one alone, or those of a pattern.
    fn name_takes(
        &mut self,
        name: Range<usize>,
        value: Range<usize>,
        block: &Range<usize>,
        constant: bool,
    ) {
        let library = self.library_in(value.clone(), 0);
        if let Some(word) = self.word(name.start) {
            let what = match library {
                Some(what) => what,
                None if self.is_function(&value) => {
                    self.module_of_a_function(&value).unwrap_or(What::Own)
                }
                None => What::Value(value),
            };
            self.know(word.to_string(), block.clone(), what, constant);
            return;
        }
        let call = self
            .followed(value, 0)
            .filter(|value| self.is_sign(value.end.saturating_sub(1), ")"))
            .map(What::Part);
        let mut left = vec![(name, library.or(call).unwrap_or(What::Given), 0u32)];
        while let Some((pattern, of, depth)) = left.pop() {
            let in_brackets = self.is_sign(pattern.start, "[");
            if depth > 4 || pattern.end <= pattern.start + 1 {
                continue;
            }
            for part in self.parts(pattern.start + 1, pattern.end - 1) {
                let key = part.start;
                let Some(word) = self.word(key) else {
                    // `...rest`
                    if let (true, Some(rest)) = (self.is_sign(key, "."), self.word(key + 3)) {
                        self.know(rest.to_string(), block.clone(), of.clone(), constant);
                    }
                    continue;
                };
                let what = match &of {
                    What::Library(path) if !in_brackets => {
                        let mut path = path.clone();
                        if word != "default" {
                            path.push(word.to_string());
                        }
                        What::Library(path)
                    }
                    What::Part(_)
                        if !in_brackets
                            && depth == 0
                            && matches!(word, "privateKey" | "publicKey") =>
                    {
                        of.clone()
                    }
                    What::Other => What::Other,
                    // `const { createHash } = { createHash: a => a };`
                    _ => What::Given,
                };
                if !self.is_sign(key + 1, ":") {
                    self.know(word.to_string(), block.clone(), what, constant);
                } else if let Some(known_as) = self.word(key + 2) {
                    self.know(known_as.to_string(), block.clone(), what, constant);
                } else if let Some(close) = self.closes(key + 2) {
                    left.push((key + 2..close + 1, what, depth + 1));
                }
            }
        }
    }

    /// The names of a pattern or of a parameter: `{ a, b: c }`, `...rest`.
    fn names_in(&mut self, pattern: Range<usize>) -> Vec<String> {
        let mut found = Vec::new();
        let mut left = vec![(pattern, 0u32)];
        while let Some((part, depth)) = left.pop() {
            let mut at = part.start;
            while at < part.end && self.is_sign(at, ".") {
                at += 1;
            }
            // `private readonly key: string` of a constructor
            while self.word(at).is_some() && self.word(at + 1).is_some() && at + 1 < part.end {
                at += 1;
            }
            if let Some(word) = self.word(at) {
                found.push(word.to_string());
                continue;
            }
            let open = self.is_sign(at, "{") || self.is_sign(at, "[");
            if let (true, Some(close)) = (open && depth < 4, self.closes(at)) {
                for inner in self.parts(at + 1, close) {
                    let value = if self.is_sign(inner.start + 1, ":") {
                        inner.start + 2
                    } else {
                        inner.start
                    };
                    left.push((value..inner.end, depth + 1));
                }
            }
        }
        found
    }

    /// The names that a function takes, where a body stands behind the
    /// brackets at a place.
    fn function_at(&mut self, open: usize) {
        let Some(close) = self.is_sign(open, "(").then(|| self.closes(open)).flatten() else {
            return;
        };
        let body = self.body_of(close);
        let Some(end) = self.is_sign(body, "{").then(|| self.closes(body)).flatten() else {
            return;
        };
        self.takes(open + 1..close, open..end);
    }

    fn takes(&mut self, parameters: Range<usize>, scope: Range<usize>) {
        self.names.looked += parameters.len();
        for part in self.parts(parameters.start, parameters.end) {
            for name in self.names_in(part) {
                // The function around a module is given the library, under
                // its own name.
                if name != "CryptoJS" {
                    self.know(name, scope.clone(), What::Given, true);
                }
            }
        }
    }

    /// `define(["m", "n"], function (a, b) { ... })`: the modules that a
    /// loader gives to a function, one after the other.
    fn given_by_a_loader(&mut self, open: usize) {
        let Some(close) = self.closes(open) else {
            return;
        };
        let arguments = self.parts(open + 1, close);
        let mut parts = arguments.iter();
        let Some(list) = parts.find(|part| self.is_sign(part.start, "[")) else {
            return;
        };
        let (Some(function), Some(end)) = (parts.next(), self.closes(list.start)) else {
            return;
        };
        let mut open = function.start;
        while open < function.end.min(function.start + 4) && !self.is_sign(open, "(") {
            open += 1;
        }
        let Some(close) = self.is_sign(open, "(").then(|| self.closes(open)).flatten() else {
            return;
        };
        let modules = self.parts(list.start + 1, end);
        let names = self.parts(open + 1, close);
        // Less than where the same names are parameters: this is what they
        // stand for.
        let scope = open + 1..function.end.saturating_sub(1);
        for (module, name) in modules.into_iter().zip(names).take(200) {
            let (Some(module), Some(name)) = (self.plain_text(module.start), self.word(name.start))
            else {
                continue;
            };
            let what = self.module(module);
            if matches!(what, What::Library(_)) {
                self.know(name.to_string(), scope.clone(), what, true);
            }
        }
    }

    /// `(a, b) => ...`, `a => ...`: the names that such a function takes.
    fn arrow(&mut self, at: usize) {
        let Some(mut last) = at.checked_sub(1) else {
            return;
        };
        // `(a: string): Promise<string> => ...`
        if !self.is_sign(last, ")") {
            let typed = (last.saturating_sub(24)..last)
                .rev()
                .find(|at| self.is_sign(*at, ")") && self.is_sign(*at + 1, ":"));
            match typed {
                Some(close) if self.word(last.wrapping_sub(1)).is_none() => last = close,
                _ => {}
            }
        }
        let body = at + 2;
        let end = match self.closes(body) {
            Some(close) if self.is_sign(body, "{") => close,
            _ => self.end_of_expression(body),
        };
        if self.is_sign(last, ")") {
            if let Some(open) = self.opens(last) {
                self.takes(open + 1..last, open..end);
            }
        } else if let Some(word) = self.word(last) {
            self.know(word.to_string(), last..end, What::Given, true);
        }
    }

    /// `size++`, `--size`: the name has another value then. Signs that stand
    /// close behind something belong to that, and not to the name in the next
    /// line, which can follow without a semicolon.
    fn stepped(&mut self, sign: usize) {
        let before = sign.wrapping_sub(1);
        let is_behind = self.follows_closely(sign)
            && (self.word(before).is_some()
                || self.is_sign(before, ")")
                || self.is_sign(before, "]"));
        let name = if is_behind { before } else { sign + 2 };
        let name = self.word(name).map(str::to_string);
        self.names.changed.extend(name);
    }

    /// `[name] = value`, `({ name } = value)`: the names have another value
    /// then. Not `function f({ name } = {})`.
    fn values_by_pattern(&mut self, pattern: Range<usize>) {
        let around = self.open_at(pattern.start);
        let behind = around
            .filter(|around| self.is_sign(*around, "("))
            .and_then(|around| self.closes(around))
            .map(|close| close + 1);
        let of_a_function =
            behind.is_some_and(|at| ["{", ":", "="].iter().any(|sign| self.is_sign(at, sign)));
        if !of_a_function {
            let names = self.names_in(pattern);
            self.names.changed.extend(names);
        }
    }

    /// `name = value` with no word of a declaration in front of it.
    fn later_value(&mut self, at: usize) {
        if self.names.declared.contains(&at) || self.is_sign(at + 1, "=") {
            return;
        }
        // `mode ??= value`, `name += value`
        let sign = |back: usize| {
            at.checked_sub(back)
                .filter(|at| self.kind(*at) == Some(Kind::Sign))
                .map(|at| self.text(at))
        };
        let back = match (sign(1), sign(2)) {
            (Some("<" | ">" | "?" | "|" | "&" | "*"), Some("<" | ">" | "?" | "|" | "&" | "*")) => 3,
            (Some("|" | "&" | "+" | "-" | "*" | "/" | "%" | "^"), _) => 2,
            _ => 1,
        };
        let Some(name) = at.checked_sub(back) else {
            return;
        };
        if let Some((object, member)) = self.member_written(name) {
            // `this.crypto = require("crypto")`
            if object.len() == 1 && self.is_word(object.start, "this") {
                let value = at + 1..self.end_of_expression(at + 1);
                let what = match self.library_in(value.clone(), 0) {
                    Some(what) => what,
                    None if self.is_function(&value) => What::Own,
                    None => What::Value(value),
                };
                let whole = self.tokens.len();
                self.know(format!("this.{member}"), 0..whole, what, true);
            }
            self.write(object, member);
            return;
        }
        if let Some(open) = self.opens(name).filter(|_| back == 1) {
            self.values_by_pattern(open..name + 1);
            return;
        }
        let Some(word) = self.word(name).filter(|_| self.joined(name).is_none()) else {
            return;
        };
        let end = self.end_of_expression(at + 1);
        match self.library_in(at + 1..end, 0) {
            Some(what @ What::Library(_)) => {
                // Where the name is declared: `let c = {}; c = require("m");`
                let scope = match self.innermost(word, at).as_slice() {
                    [named, ..] => named.scope.clone(),
                    [] => 0..self.tokens.len(),
                };
                self.know(word.to_string(), scope, what, false);
            }
            _ => {
                let nothing = matches!(self.text(at + 1), "null" | "undefined" | "void")
                    || (self.is_sign(at + 1, "{") && self.is_sign(at + 2, "}"));
                if !nothing {
                    self.names.changed.insert(word.to_string());
                }
            }
        }
    }

    /// Whether a value is a function that the file defines.
    fn is_function(&self, value: &Range<usize>) -> bool {
        let mut at = value.start;
        if self.is_word(at, "async") {
            at += 1;
        }
        if self.is_word(at, "function") || self.is_word(at, "class") {
            return true;
        }
        let behind = match self.closes(at) {
            Some(close) if self.is_sign(at, "(") => close + 1,
            _ if self.word(at).is_some() => at + 1,
            _ => return false,
        };
        let arrow = |at: usize| self.is_sign(at, "=") && self.is_sign(at + 1, ">");
        arrow(behind)
            || (self.is_sign(behind, ":") && (behind + 1..value.end.min(behind + 24)).any(arrow))
    }

    // ---- where things end

    /// The place behind an expression.
    pub(super) fn end_of_expression(&mut self, from: usize) -> usize {
        let mut at = from;
        let limit = self.tokens.len();
        for step in 0..MOST_EXPRESSION {
            self.names.looked += 1;
            match self.kind(at) {
                None => return limit,
                Some(Kind::Sign) => match self.bytes(at) {
                    b"(" | b"[" | b"{" => {
                        at = self.closes(at).unwrap_or(at);
                    }
                    b")" | b"]" | b"}" | b"," | b";" => return at,
                    _ => {}
                },
                // A word on a new line begins a statement, where the line
                // before is one by itself.
                Some(Kind::Word)
                    if step > 0
                        && self.line(at) != self.line(at - 1)
                        && !matches!(
                            self.text(at),
                            "in" | "of" | "instanceof" | "as" | "satisfies"
                        )
                        && (self.kind(at - 1) != Some(Kind::Sign)
                            || matches!(self.bytes(at - 1), b")" | b"]" | b"}")) =>
                {
                    return at;
                }
                _ => {}
            }
            at += 1;
        }
        at.min(limit)
    }

    /// The place behind a type: its `=`, or what ends the declaration.
    fn end_of_type(&mut self, from: usize) -> usize {
        let mut at = from;
        let mut depth = 0usize;
        for _ in 0..400 {
            self.names.looked += 1;
            match self.kind(at) {
                None => break,
                Some(Kind::Sign) => match self.bytes(at) {
                    b"(" | b"[" | b"{" => at = self.closes(at).unwrap_or(at),
                    b"<" => depth += 1,
                    b">" if self.is_sign(at.wrapping_sub(1), "=") => {}
                    b">" => depth = depth.saturating_sub(1),
                    b"=" if !self.is_sign(at + 1, ">") && depth == 0 => return at,
                    b"," if depth == 0 => return at,
                    b")" | b"]" | b"}" | b";" => return at,
                    _ => {}
                },
                Some(Kind::Word) if self.is_word(at, "of") || self.is_word(at, "in") => return at,
                _ => {}
            }
            at += 1;
        }
        at
    }

    // ---- what a value is

    /// The part of a library that a value is: `require("m").a`,
    /// `await import("m")`, `crypto.createHash`, `promisify(crypto.scrypt)`.
    /// `Some(Other)` for a part of another module.
    fn library_in(&mut self, value: Range<usize>, depth: u32) -> Option<What> {
        if depth > MOST_STEPS || self.is_function(&value) {
            return None;
        }
        let Range { mut start, mut end } = value;
        while self.is_word(start, "await") {
            start += 1;
        }
        // `x as unknown as Y`
        if let Some(cast) = (start..end.min(start + 60))
            .find(|at| *at > start && (self.is_word(*at, "as") || self.is_word(*at, "satisfies")))
        {
            end = cast;
        }
        if start >= end {
            return None;
        }
        if let Some(module) = self.asked_for_its_default(start) {
            return self.library_in(module, depth + 1);
        }
        let choices = self.choices(start..end);
        if choices.len() > 1 || choices.first().is_some_and(|only| *only != (start..end)) {
            let mut only_others = true;
            for choice in choices {
                match self.library_in(choice, depth + 1) {
                    Some(library @ What::Library(_)) => return Some(library),
                    what => only_others &= what.is_some(),
                }
            }
            return only_others.then_some(What::Other);
        }
        // What is in brackets, with a name behind it.
        if self.is_sign(start, "(") {
            let close = self.closes(start)?;
            let inner = self.library_in(start + 1..close, depth + 1)?;
            return self.with_parts(inner, close + 1..end);
        }
        self.word(start)?;
        if self.is_sign(start + 1, "(") {
            let close = self.closes(start + 1)?;
            if let Some(module) = self.module_loaded(start) {
                let module = self.module(&module);
                return self.with_parts(module, close + 1..end);
            }
        }
        // The path of names up to its end or to a bracket.
        let mut last = start;
        while self.is_joint(last + 1) || (self.is_sign(last + 1, "?") && self.is_joint(last + 2)) {
            last += if self.is_sign(last + 1, "?") { 3 } else { 2 };
            if last >= end {
                return None;
            }
        }
        if self.is_sign(last + 1, "(") && last + 1 < end {
            let close = self.closes(last + 1)?;
            // `module.require("crypto")`
            if let Some(module) = self.module_loaded(last).filter(|_| last > start) {
                let module = self.module(&module);
                return self.with_parts(module, close + 1..end);
            }
            // `getCrypto()`, a function that gives the module back
            let (parts, from) = self.path(last);
            if let Origin::Library(mut path) = self.origin(&parts, from, last) {
                if path.last().is_some_and(|last| last == GIVES) {
                    path.pop();
                    return self.with_parts(What::Library(path), close + 1..end);
                }
            }
            let given = self.parts(last + 2, close).into_iter().next()?;
            // The helper of webpack that gives back a function for the module.
            if last > start && self.is_word(last, "n") {
                return match self.library_in(given, depth + 1)? {
                    What::Library(mut path) if path.len() == 1 && close + 1 == end => {
                        path.push(GIVES.to_string());
                        Some(What::Library(path))
                    }
                    _ => None,
                };
            }
            // `X(h("crypto"))`: one of the helpers in shortened code. The one
            // of Node.js makes a function give back a promise.
            let is_short = last == start
                && self.text(last).len() <= 3
                && self.is_sign(given.end.wrapping_sub(1), ")")
                && self.closes(given.start + 1) == given.end.checked_sub(1)
                && self.module_loaded(given.start).is_some();
            if !is_short && !self.only_wraps(last) && !self.is_word(last, "promisify") {
                return None;
            }
            let inner = self.library_in(given, depth + 1)?;
            return self.with_parts(inner, close + 1..end);
        }
        if last + 1 < end {
            return None;
        }
        let (parts, from) = self.path(last);
        match self.origin(&parts, from, last) {
            Origin::Library(path) => Some(What::Library(path)),
            _ => None,
        }
    }

    /// `(n = require("m")) && n.__esModule ? n : { default: n }`, which a
    /// compiler writes around a module: where the module stands in it.
    fn asked_for_its_default(&self, start: usize) -> Option<Range<usize>> {
        let close = self
            .is_sign(start, "(")
            .then(|| self.closes(start))
            .flatten()?;
        let name = self.word(start + 1)?;
        let is_one = self.is_sign(start + 2, "=")
            && self.is_sign(close + 1, "&")
            && self.is_sign(close + 2, "&")
            && self.is_word(close + 3, name)
            && self.is_word(close + 5, "__esModule");
        is_one.then_some(start + 3..close)
    }

    /// The values that one with `||`, `??`, `&&` or `a ? b : c` can have:
    /// `window.crypto || require("crypto")`. A condition is none of them.
    fn choices(&self, value: Range<usize>) -> Vec<Range<usize>> {
        let mut found = Vec::new();
        let mut from = value.start;
        let mut at = value.start;
        let mut asks = false;
        for _ in 0..MOST_CHOICES {
            if at >= value.end {
                break;
            }
            let twice = |sign| self.is_sign(at, sign) && self.is_sign(at + 1, sign);
            if twice("|") || twice("?") {
                found.push(from..at);
                at += 1;
                from = at + 1;
            } else if twice("&") {
                at += 1;
                from = at + 1;
            } else if self.is_sign(at, "?") && !self.is_sign(at + 1, ".") {
                // All of it so far is the condition, but not in the second
                // half of `a ? b : c ? d : e`.
                if !asks {
                    found.clear();
                }
                from = at + 1;
                asks = true;
            } else if self.is_sign(at, ":") && asks {
                found.push(from..at);
                from = at + 1;
            } else if ["(", "[", "{"].iter().any(|open| self.is_sign(at, open)) {
                at = self.closes(at).unwrap_or(at);
            }
            at += 1;
        }
        found.push(from..value.end);
        found.retain(|part| part.start < part.end);
        found
    }

    /// A part of a library with the names behind it (`.webcrypto.subtle`).
    fn with_parts(&self, what: What, names: Range<usize>) -> Option<What> {
        let mut path = match what {
            What::Library(path) => path,
            other => return Some(other),
        };
        let mut at = names.start;
        while at < names.end {
            if let (true, Some(name)) = (self.is_sign(at, "["), self.plain_text(at + 1)) {
                if !self.is_sign(at + 2, "]") {
                    return None;
                }
                path.push(name.to_string());
                at += 3;
                continue;
            }
            if !self.is_joint(at) {
                return None;
            }
            path.push(self.text(at + 1).to_string());
            at += 2;
        }
        Some(What::Library(straight(path)))
    }

    /// The meanings of a name in the innermost block around a place that gives
    /// it one.
    fn innermost(&self, name: &str, at: usize) -> Vec<&Named> {
        let mut found: Vec<&Named> = Vec::new();
        let Some(meanings) = self.names.known.get(name) else {
            return found;
        };
        // Blocks stand in each other or beside each other. The one that begins
        // last is the innermost.
        let before = meanings.range(..=(at, usize::MAX)).rev();
        for (step, (_, named)) in before.enumerate() {
            let outside = found
                .first()
                .is_some_and(|found| named.scope.start < found.scope.start);
            if outside {
                break;
            }
            let walked = self.names.walked.get() + 1;
            self.names.walked.set(walked);
            if step >= MOST_BESIDE || walked > MOST_WALKED {
                return vec![&NOT_FOUND_OUT];
            }
            if named.scope.end <= at {
                continue;
            }
            match found.first().map(|found| found.scope.end) {
                Some(end) if end < named.scope.end => {}
                Some(end) if end == named.scope.end => found.push(named),
                _ => found = vec![named],
            }
        }
        found
    }

    /// The last word of the part of a library that a name stands for:
    /// `RSA_NO_PADDING` for `const padding = crypto.constants.RSA_NO_PADDING`.
    pub(super) fn part_of_a_library(&self, part: &Range<usize>) -> Option<String> {
        let word = self.word(part.start).filter(|_| part.len() == 1)?;
        match self.meaning(word, part.start)? {
            What::Library(path) => path.last().map(|word| word.to_string()),
            _ => None,
        }
    }

    /// What a name is known for at a place.
    fn meaning(&self, name: &str, at: usize) -> Option<&What> {
        let known = self.innermost(name, at);
        let (first, others) = known.split_first()?;
        let mut best = *first;
        for named in others.iter().filter(|named| named.what != first.what) {
            // Two meanings in one block. `let c = {}; try { c =
            // require("crypto") } ...`: the module is one of them.
            let is_library = |named: &Named| matches!(named.what, What::Library(_));
            match (is_library(best), is_library(named)) {
                (true, false) => {}
                (false, true) => best = named,
                _ if best.what == named.what => {}
                _ => return Some(&What::Given),
            }
        }
        let changed = !best.constant
            && matches!(best.what, What::Value(_) | What::Part(_))
            && self.names.changed.contains(name);
        Some(if changed { &What::Given } else { &best.what })
    }

    /// What the file sets a member of `this` to, where that is one thing.
    fn member_of_this(&self, name: &str) -> Option<&What> {
        // `this.crypto = null; ... this.crypto = require("crypto");`: known in
        // the whole file, as in one block.
        self.meaning(&format!("this.{name}"), 0)
    }

    /// The origin of a part of what stands behind a name. `names` are those
    /// behind it, from the last one to the first.
    fn origin_of(&self, what: &What, mut names: Vec<&'a str>, depth: u32) -> Origin {
        let value = match what {
            What::Library(path) => return with_names(path.clone(), names),
            What::Own | What::Other => return Origin::Other,
            What::Given | What::Part(_) => return Origin::Given,
            What::Value(value) => value,
        };
        let members = names
            .last()
            .and_then(|name| Some((*name, self.members_kept(value)?)));
        let Some((name, members)) = members else {
            return if self.is_its_own(value, depth + 1) {
                Origin::Other
            } else {
                Origin::Given
            };
        };
        let part = members.iter().rev().find(|(member, _)| member == name);
        let Some((_, part)) = part else {
            // `{ ...crypto }` can have it.
            return if members.iter().any(|(member, _)| member == OTHERS) {
                Origin::Given
            } else {
                Origin::Other
            };
        };
        names.pop();
        // `const parts = { crypto: require("crypto") };`
        let what = self.library_at(part.clone(), depth + 1);
        if let Some(What::Library(path)) = what {
            return with_names(path, names);
        }
        if what.is_some() || names.is_empty() || self.is_its_own(part, depth + 1) {
            Origin::Other
        } else {
            Origin::Given
        }
    }

    /// [`Self::members`], kept for the next call on the same object.
    fn members_kept(&self, object: &Range<usize>) -> Option<Arc<Members>> {
        let object = self.followed(object.clone(), 0)?;
        if !self.is_sign(object.start, "{") {
            return None;
        }
        if let Some(known) = self.names.objects.borrow().get(&object.start) {
            return known.clone();
        }
        let start = object.start;
        let found = self.members(object, 0).map(Arc::new);
        let kept = self.names.kept.get() + found.as_ref().map_or(1, |found| found.len() + 1);
        if kept <= MOST_KEPT {
            self.names.kept.set(kept);
            self.names.objects.borrow_mut().insert(start, found.clone());
        }
        found
    }

    /// Whether the file says that a value is none of a library: an object that
    /// stands in the code, or what a class or a function of its own or of a
    /// module with another name makes.
    fn is_its_own(&self, value: &Range<usize>, depth: u32) -> bool {
        // Behind more than one step the most steps can end the search early:
        // such an answer is not kept.
        let known = self.names.own.borrow().get(&value.start).copied();
        known.unwrap_or_else(|| {
            let own = self.finds_out_its_own(value, depth);
            if depth <= 1 {
                self.names.own.borrow_mut().insert(value.start, own);
            }
            own
        })
    }

    fn finds_out_its_own(&self, value: &Range<usize>, depth: u32) -> bool {
        if depth > MOST_STEPS || !self.may_ask(8) {
            return false;
        }
        let value = self
            .followed(value.clone(), 0)
            .unwrap_or_else(|| value.clone());
        let mut start = value.start;
        if matches!(self.kind(start), Some(Kind::Text | Kind::Number))
            || self.is_sign(start, "{")
            || self.is_sign(start, "[")
        {
            return true;
        }
        let new = self.is_word(start, "new");
        start += usize::from(new);
        // `new Signer(a)`, `makeSigner()`, and a name alone
        let last = value.end.checked_sub(1);
        let call = last
            .filter(|last| self.is_sign(*last, ")"))
            .and_then(|last| self.opens(last));
        let name = match call {
            Some(open) => open.checked_sub(1),
            None => last,
        };
        let Some(name) = name.filter(|name| self.word(*name).is_some()) else {
            return false;
        };
        if let (Some(open), false) = (call, new) {
            if self.can_give_a_module(name, open..value.end) {
                return false;
            }
        }
        let (parts, from) = self.path(name);
        from == start
            && matches!(
                self.origin_within(&parts, from, name, depth + 1),
                Origin::Other
            )
    }

    /// Whether a function can be one that gives back the module of Node.js,
    /// though the file does not say so: the loader of a bundle, one that is
    /// given a library, and one of the file where the file loads the module.
    fn can_give_a_module(&self, function: usize, brackets: Range<usize>) -> bool {
        let name = self.text(function);
        let first = brackets.start + 1;
        let alone = self.is_sign(first + 1, ")");
        let by_number = alone && self.kind(first) == Some(Kind::Number);
        let short = alone && self.kind(first) == Some(Kind::Text) && name.len() <= 3;
        let is_given_one = || {
            let most = brackets.len().min(200);
            self.may_ask(most)
                && brackets.clone().take(most).any(|at| {
                    self.module_loaded(at)
                        .is_some_and(|module| package(&module).is_some())
                        || self.word(at).is_some_and(|word| {
                            matches!(self.meaning(word, at), Some(What::Library(_)))
                        })
                })
        };
        let of_the_file =
            || self.own.contains(name) || matches!(self.meaning(name, function), Some(What::Own));
        name.to_ascii_lowercase().contains("require")
            || by_number
            || short
            || is_given_one()
            || (self.names.has_node && self.joined(function).is_none() && of_the_file())
    }

    /// What a name in the code stands for, the package first.
    pub(super) fn origin(&self, parts: &[&'a str], start: usize, at: usize) -> Origin {
        self.origin_within(parts, start, at, 0)
    }

    fn origin_within(&self, parts: &[&'a str], start: usize, at: usize, depth: u32) -> Origin {
        if depth > MOST_STEPS {
            return Origin::Unknown;
        }
        // The names from the last one to the first.
        let mut names: Vec<&'a str> = parts.iter().rev().copied().collect();
        let mut start = start;
        let with = with_names;
        for _ in 0..16 {
            let Some(first) = names.pop() else {
                return Origin::Unknown;
            };
            if first == "this" {
                return match names.last().and_then(|name| self.member_of_this(name)) {
                    Some(what) => {
                        names.pop();
                        self.origin_of(what, names, depth + 1)
                    }
                    None => Origin::Unknown,
                };
            }
            if !first.is_empty() {
                return match self.meaning(first, at) {
                    Some(what) => self.origin_of(what, names, depth + 1),
                    // A function that this pass did not see
                    None if names.is_empty() && self.own.contains(first) => Origin::Other,
                    None => {
                        // `window.crypto.subtle`
                        let mut first = first;
                        if matches!(first, "window" | "globalThis" | "self" | "global") {
                            first = names.pop().unwrap_or(first);
                        }
                        match of_the_page(first) {
                            // `KJUR.crypto...` keeps its name, which the
                            // package exports.
                            Some(package @ "jsrsasign") => {
                                with(vec![package.to_string(), first.to_string()], names)
                            }
                            Some(package) => with(vec![package.to_string()], names),
                            None => Origin::Unknown,
                        }
                    }
                };
            }
            // `crypto__default["default"].createHash`
            if self.is_sign(start, "[") {
                let name = self
                    .plain_text(start + 1)
                    .filter(|_| self.is_sign(start + 2, "]"));
                let owner = self.before(start).filter(|at| self.word(*at).is_some());
                let (Some(name), Some(owner)) = (name, owner) else {
                    return Origin::Unknown;
                };
                names.push(name);
                let (owner, from) = self.path(owner);
                names.extend(owner.into_iter().rev());
                start = from;
                continue;
            }
            // Behind brackets: `require("m").a`, `new A(b).c(d).e`.
            let Some(close) = self
                .is_sign(start, "(")
                .then(|| self.closes(start))
                .flatten()
            else {
                return Origin::Unknown;
            };
            let function = self.before(start).filter(|at| self.word(*at).is_some());
            let Some(function) = function.filter(|at| !is_keyword(self.text(*at))) else {
                // `(await import("m")).a`, `(0, m.a)`
                return match self.library_at(start + 1..close, depth + 1) {
                    Some(What::Library(path)) => with(path, names),
                    Some(_) => Origin::Other,
                    None => Origin::Unknown,
                };
            };
            if let Some(module) = self.module_loaded(function) {
                return match package(&module) {
                    Some((package, part)) => {
                        let mut path = vec![package.to_string()];
                        path.extend(part.map(str::to_string));
                        with(path, names)
                    }
                    None => Origin::Other,
                };
            }
            names.push("()");
            if names.len() > 40 {
                return Origin::Unknown;
            }
            let (owner, from) = self.path(function);
            names.extend(owner.into_iter().rev());
            start = from;
        }
        Origin::Unknown
    }

    /// [`Self::library_in`] for a place that is only looked at. `Some(Other)`
    /// for another module.
    fn library_at(&self, value: Range<usize>, depth: u32) -> Option<What> {
        if depth > MOST_STEPS {
            return None;
        }
        let mut start = value.start;
        while self.is_word(start, "await") {
            start += 1;
        }
        if self.is_sign(start, "(") && self.closes(start) == value.end.checked_sub(1) {
            return self.library_at(start + 1..value.end - 1, depth + 1);
        }
        if let Some(module) = self.module_loaded(start) {
            let close = self.closes(start + 1)?;
            let Some((package, part)) = package(&module) else {
                return Some(What::Other);
            };
            let mut path = vec![package.to_string()];
            path.extend(part.map(str::to_string));
            return self.with_parts(What::Library(path), close + 1..value.end);
        }
        let last = value.end.checked_sub(1).filter(|last| *last >= start)?;
        self.word(last)?;
        let (parts, from) = self.path(last);
        if from != start || parts.first().is_some_and(|first| first.is_empty()) {
            return None;
        }
        match self.origin_within(&parts, from, last, depth + 1) {
            Origin::Library(path) => Some(What::Library(path)),
            _ => None,
        }
    }

    // ---- values

    /// The value that a part of the code is, behind the names of constants:
    /// `OPTIONS`, `ALGORITHMS.sign`, `{ ... } as const`. The same part where
    /// it is one itself, `None` where the file does not settle it.
    pub(super) fn followed(&self, part: Range<usize>, depth: u32) -> Option<Range<usize>> {
        if depth > MOST_STEPS {
            return None;
        }
        let Range { mut start, mut end } = part;
        while self.is_word(start, "await") {
            start += 1;
        }
        if let Some(cast) = (start..end.min(start + 60)).find(|at| {
            *at > start
                && (self.is_word(*at, "as") || self.is_word(*at, "satisfies"))
                && !self.is_sign(*at + 1, ":")
        }) {
            // Not one inside brackets.
            let outside =
                !(start..cast).any(|open| self.closes(open).is_some_and(|close| close > cast));
            if outside {
                end = cast;
            }
        }
        while self.is_sign(start, "(") && self.closes(start) == end.checked_sub(1) {
            start += 1;
            end -= 1;
        }
        if start >= end {
            return None;
        }
        // `Object.freeze({ ... })`
        if self.is_word(start, "Object")
            && self.is_word(start + 2, "freeze")
            && self.closes(start + 3) == end.checked_sub(1)
        {
            return self.followed(start + 4..end - 1, depth + 1);
        }
        let Some(word) = self.word(start) else {
            return Some(start..end);
        };
        if !(start + 1..end)
            .all(|at| (self.is_sign(at, ".") || self.is_sign(at, "?")) || self.word(at).is_some())
        {
            return Some(start..end);
        }
        match self.meaning(word, start) {
            Some(What::Value(value)) => {
                let mut value = self.followed(value.clone(), depth + 1)?;
                for at in start + 1..end {
                    if let Some(name) = self.word(at) {
                        value = self.member(value, name, depth + 1)?;
                    }
                }
                Some(value)
            }
            Some(_) => None,
            // One that this file says nothing of, or a word such as `true`.
            None => Some(start..end),
        }
    }

    /// The value of a member of an object that stands in the code.
    pub(super) fn member(
        &self,
        object: Range<usize>,
        name: &str,
        depth: u32,
    ) -> Option<Range<usize>> {
        self.members(object, depth)?
            .into_iter()
            .rev()
            .find(|(member, _)| member == name)
            .map(|(_, value)| value)
    }

    /// Whether a name stands at a place for the value with a call in it.
    pub(super) fn is_value_of(&self, name: &str, at: usize, call: usize) -> bool {
        matches!(self.meaning(name, at), Some(What::Value(value)) if value.contains(&call))
    }

    /// Whether an object is there and has no member of a name, and can have
    /// none that the code does not show.
    pub(super) fn leaves_out(&self, object: Range<usize>, name: &str) -> bool {
        self.members(object, 0).is_some_and(|members| {
            !members
                .iter()
                .any(|(member, _)| member == name || member == OTHERS)
        })
    }

    /// The arguments of the call of `generateKeyPairSync` that a key is from:
    /// `privateKey` of `const { privateKey } = ...`, `pair.publicKey`, and
    /// the same as the member `key` of an object.
    pub(super) fn made_with(&self, key: Range<usize>) -> Option<Vec<Range<usize>>> {
        let mut key = self.member(key.clone(), "key", 0).unwrap_or(key);
        for _ in 0..MOST_STEPS {
            let call = match self.meaning(self.word(key.start)?, key.start)? {
                What::Part(call) if key.len() == 1 => call.clone(),
                // `const key = pair.privateKey;`
                What::Value(value) if key.len() == 1 => {
                    key = value.clone();
                    continue;
                }
                What::Value(value)
                    if key.len() == 3
                        && matches!(self.word(key.start + 2), Some("privateKey" | "publicKey")) =>
                {
                    self.followed(value.clone(), 0)?
                }
                _ => return None,
            };
            let name = self.opens(call.end.checked_sub(1)?)?.checked_sub(1)?;
            let (parts, start) = self.path(name);
            // `old || generateKeyPairSync(...)` can be another key, and so
            // can one of a pair that the file changes.
            if start != call.start || self.names.written.contains_key(&call.start) {
                return None;
            }
            return match self.origin(&parts, start, name) {
                Origin::Library(path)
                    if path.len() == 2
                        && path.first().is_some_and(|package| package == "crypto")
                        && path.last().is_some_and(|name| {
                            matches!(name.as_str(), "generateKeyPairSync" | "generateKeyPair")
                        }) =>
                {
                    Some(self.arguments(name))
                }
                _ => None,
            };
        }
        None
    }

    /// Counts what is gone over. Past the most, nothing more is known of any
    /// object or list.
    fn may_ask(&self, more: usize) -> bool {
        let asked = self.names.asked.get().saturating_add(more + 1);
        self.names.asked.set(asked);
        asked <= MOST_ASKED
    }

    /// The members of an object that stands in the code, or in a constant:
    /// `{ name: "HMAC", hash, ...others }`. A later one counts before an
    /// earlier one of its name. [`OTHERS`] is among them where it can have
    /// more, or where the file changes it behind that place.
    pub(super) fn members(
        &self,
        object: Range<usize>,
        depth: u32,
    ) -> Option<Vec<(String, Range<usize>)>> {
        let object = self.followed(object, depth)?;
        if !self.is_sign(object.start, "{")
            || self.closes(object.start) != object.end.checked_sub(1)
        {
            return None;
        }
        let mut found = Vec::new();
        let others = |at: usize| (OTHERS.to_string(), at..at);
        let parts = self.parts(object.start + 1, object.end - 1);
        if !self.may_ask(parts.len()) {
            return None;
        }
        if parts.len() > 400 {
            found.push(others(object.start));
        }
        for part in parts.into_iter().take(400) {
            // `...others`, `[name]: value`
            if self.is_sign(part.start, ".") {
                match self.members(part.start + 3..part.end, depth + 1) {
                    Some(more) if found.len() + more.len() <= MOST_MEMBERS => found.extend(more),
                    _ => found.push(others(part.start)),
                }
                continue;
            }
            if self.is_sign(part.start, "[") {
                found.push(others(part.start));
                continue;
            }
            let quoted = self.plain_text(part.start);
            let Some(name) = self.word(part.start).or(quoted) else {
                continue;
            };
            if self.is_sign(part.start + 1, ":") {
                found.push((name.to_string(), part.start + 2..part.end));
            } else if part.end == part.start + 1 && quoted.is_none() {
                found.push((name.to_string(), part));
            }
        }
        if self.names.too_many_writes {
            found.push(others(object.start));
        }
        if let Some(written) = self.names.written.get(&object.start) {
            let all = written.contains("");
            found.retain(|(name, _)| !all && !written.contains(name));
            found.push(others(object.start));
        }
        Some(found)
    }

    /// The parts of a list in the code or in a constant: `["RS256", other]`.
    /// One value alone is a list of one.
    pub(super) fn list(&self, part: Range<usize>, depth: u32) -> Option<Vec<Range<usize>>> {
        let part = self.followed(part, depth)?;
        if self.is_sign(part.start, "[") && self.closes(part.start) == part.end.checked_sub(1) {
            let mut found = Vec::new();
            let entries = self.parts(part.start + 1, part.end - 1);
            if !self.may_ask(entries.len()) {
                return None;
            }
            for entry in entries.into_iter().take(400) {
                if found.len() > MOST_MEMBERS {
                    return None;
                }
                if self.is_sign(entry.start, ".") && depth < MOST_STEPS {
                    found.extend(self.list(entry.start + 3..entry.end, depth + 1)?);
                } else {
                    found.push(entry);
                }
            }
            return Some(found);
        }
        Some(vec![part])
    }

    /// The text that a part of the code is, where the file settles it.
    pub(super) fn text_value(&mut self, part: Range<usize>) -> Option<String> {
        match self.value(part, 0) {
            Value::Name(name) => Some(name),
            _ => None,
        }
    }

    /// The number that a part of the code is.
    pub(super) fn number_value(&mut self, part: Range<usize>) -> Option<u32> {
        match self.value(part, 0) {
            Value::Number(number) => Some(number),
            _ => None,
        }
    }

    /// What an argument says by the names of the file, where they say it.
    pub(super) fn value_of_javascript(
        &mut self,
        from: usize,
        to: usize,
        depth: u32,
    ) -> Option<Value> {
        let end = to.checked_sub(1)?;
        // `sha256`, `CryptoJS.algo.SHA256`, `forge.md.sha256.create()`
        let last = if self.is_sign(end, ")") {
            self.opens(end)?.checked_sub(1)?
        } else {
            end
        };
        if self.word(last).is_some() && last >= from {
            let (parts, start) = self.path(last);
            if start == from {
                if let Origin::Library(path) = self.origin(&parts, start, last) {
                    let name = super::packages::algorithm_of_name(&path)?;
                    self.used.insert(last);
                    return Some(Value::Name(name.to_string()));
                }
            }
        }
        self.word(from)?;
        match self.followed(from..to, depth) {
            None => Some(Value::Open),
            Some(value) if value != (from..to) => Some(self.value(value, depth.saturating_add(1))),
            Some(_) => None,
        }
    }
}

/// A path without the parts that say nothing: the default export of a module,
/// and the way through `webcrypto` of Node.js.
fn straight(path: Vec<String>) -> Vec<String> {
    let mut path = path;
    // `getCrypto().createHash`: the function gives the module back.
    let is = |place: usize, text: &str| path.get(place).is_some_and(|part| part == text);
    if is(1, GIVES) && is(2, "()") {
        path.drain(1..3);
    }
    if path.get(1).is_some_and(|part| part == "default") {
        path.remove(1);
    }
    if path.first().is_some_and(|package| package == "crypto") {
        while path
            .get(1)
            .is_some_and(|part| matches!(part.as_str(), "webcrypto" | "crypto"))
        {
            path.remove(1);
        }
    }
    path
}

/// The names of functions that load a module: `require`, `__require2`,
/// `__webpack_require__`, `nodeRequire`.
fn is_loader(name: &str) -> bool {
    name.trim_end_matches(|c: char| c == '_' || c.is_ascii_digit())
        .to_ascii_lowercase()
        .ends_with("require")
}

/// A part of a library by the names behind it, from the last one to the first.
fn with_names(mut path: Vec<String>, names: Vec<&str>) -> Origin {
    path.extend(names.into_iter().rev().map(str::to_string));
    Origin::Library(straight(path))
}

/// Words behind which a bracket is none of a call.
fn is_keyword(word: &str) -> bool {
    matches!(
        word,
        "return"
            | "await"
            | "new"
            | "typeof"
            | "void"
            | "throw"
            | "case"
            | "if"
            | "while"
            | "for"
            | "switch"
            | "yield"
            | "delete"
            | "in"
            | "of"
            | "default"
            | "else"
            | "do"
    )
}
