//! Calls of the cryptographic libraries of Python, by the names under which a
//! file imports them.
//!
//! These libraries build a call out of objects: the cipher, its mode, the hash
//! and the padding are made first and given to the call that uses them, often
//! by a variable. So an expression is read into what it stands for
//! ([`Thing`]), and a variable is followed where the file gives it one value
//! only. Nothing is followed into another function or another file: where the
//! value comes from there, it is not known.
//!
//! The libraries themselves are in files of their own: `cryptography` in
//! [`super::python_cryptography`], PyCryptodome in
//! [`super::python_pycryptodome`], TLS in [`super::python_tls`], and the others
//! in [`super::python_more`].

use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap};
use std::ops::Range;
use std::rc::Rc;

use super::split::Kind;
use super::{
    number, AlgorithmSpec, Arguments, Code, Family, Function, AT_RUN_TIME, MOST_ARGUMENT_TOKENS,
};
use crate::knowledge::names;

/// The words of which one stands in every file that calls one of the
/// libraries: the names of their packages.
pub(super) const QUICK: &str = concat!(
    r"hashlib|hmac|\bmd5\b|\bsha\b|\bCrypto(?:dome)?\b|\bcrypt\b",
    r"|\bcryptography\b|\bnacl\b|\bbcrypt\b|\bargon2\b|\bpasslib\b|\bparamiko\b",
    r"|\bOpenSSL\b|\bssl\b|\brsa\b",
);

/// How deep one expression is read inside another, variables included.
const MOST_DEPTH: u32 = 8;

/// The most tokens gone over to read the expressions of one file.
const MOST_GONE_OVER: usize = 20_000_000;

/// The most functions and classes inside one another.
const MOST_SCOPES: usize = 60;

/// The most classes above or below one another, and of one name.
const MOST_OF_A_FAMILY: usize = 60;

/// The most tokens of a name that a variable stands for: `a.b.c`.
const MOST_OF_A_NAME: usize = 30;

/// The most `from module import *` of a file that are followed.
const MOST_STARS: usize = 50;

/// The names of `cryptography.hazmat.primitives.` modules begin with this.
macro_rules! primitives {
    ($name:literal) => {
        concat!("cryptography.hazmat.primitives.", $name)
    };
}

/// What `from module import *` gives a file, as far as this tool reads it: for
/// `hashlib` and `cryptography` what these libraries give when they are asked,
/// in the versions that stand in the files on them. For the packages of
/// `Crypto` also the lists `__all__` of PyCrypto 2.6.1,
/// <https://github.com/pycrypto/pycrypto>: the present PyCryptodome gives less.
const STARS: &[(&str, &[&str])] = &[
    (
        "hashlib",
        &[
            "blake2b",
            "blake2s",
            "file_digest",
            "md5",
            "new",
            "pbkdf2_hmac",
            "sha1",
            "sha224",
            "sha256",
            "sha384",
            "sha512",
            "sha3_224",
            "sha3_256",
            "sha3_384",
            "sha3_512",
            "shake_128",
            "shake_256",
        ],
    ),
    (
        "Crypto.Cipher",
        &[
            "AES",
            "ARC2",
            "ARC4",
            "Blowfish",
            "CAST",
            "DES",
            "DES3",
            "PKCS1_OAEP",
            "PKCS1_v1_5",
        ],
    ),
    (
        "Crypto.Hash",
        &[
            "CMAC",
            "HMAC",
            "KMAC128",
            "KMAC256",
            "MD2",
            "MD4",
            "MD5",
            "Poly1305",
            "RIPEMD",
            "RIPEMD160",
            "SHA",
            "SHA1",
            "SHA224",
            "SHA256",
            "SHA384",
            "SHA512",
            "SHA3_224",
            "SHA3_256",
            "SHA3_384",
            "SHA3_512",
        ],
    ),
    ("Crypto.PublicKey", &["DSA", "ElGamal", "RSA"]),
    (
        "Crypto.Signature",
        &["DSS", "PKCS1_PSS", "PKCS1_v1_5", "eddsa", "pkcs1_15", "pss"],
    ),
    ("Crypto.Protocol", &["DH", "KDF"]),
    (
        "Crypto.Protocol.KDF",
        &["HKDF", "PBKDF1", "PBKDF2", "bcrypt", "scrypt"],
    ),
    ("cryptography.fernet", &["Fernet", "MultiFernet"]),
    (
        primitives!("hashes"),
        &[
            "BLAKE2b",
            "BLAKE2s",
            "Hash",
            "MD5",
            "SHA1",
            "SHA224",
            "SHA256",
            "SHA384",
            "SHA512",
            "SHA512_224",
            "SHA512_256",
            "SHA3_224",
            "SHA3_256",
            "SHA3_384",
            "SHA3_512",
            "SHAKE128",
            "SHAKE256",
            "SM3",
        ],
    ),
    (primitives!("ciphers"), &["Cipher"]),
    (
        primitives!("ciphers.aead"),
        &[
            "AESCCM",
            "AESGCM",
            "AESGCMSIV",
            "AESOCB3",
            "AESSIV",
            "ChaCha20Poly1305",
        ],
    ),
    (
        primitives!("asymmetric.rsa"),
        &[
            "RSAPrivateNumbers",
            "RSAPublicNumbers",
            "generate_private_key",
        ],
    ),
    (
        primitives!("asymmetric.dsa"),
        &[
            "DSAParameterNumbers",
            "DSAPrivateNumbers",
            "DSAPublicNumbers",
            "generate_parameters",
            "generate_private_key",
        ],
    ),
    (
        primitives!("asymmetric.dh"),
        &[
            "DHParameterNumbers",
            "DHPrivateNumbers",
            "DHPublicNumbers",
            "generate_parameters",
        ],
    ),
    (
        primitives!("asymmetric.ec"),
        &[
            "BrainpoolP256R1",
            "BrainpoolP384R1",
            "BrainpoolP512R1",
            "ECDH",
            "ECDSA",
            "EllipticCurvePublicKey",
            "EllipticCurvePublicNumbers",
            "SECP192R1",
            "SECP224R1",
            "SECP256K1",
            "SECP256R1",
            "SECP384R1",
            "SECP521R1",
            "derive_private_key",
            "generate_private_key",
        ],
    ),
    (
        primitives!("asymmetric.ed25519"),
        &["Ed25519PrivateKey", "Ed25519PublicKey"],
    ),
    (
        primitives!("asymmetric.ed448"),
        &["Ed448PrivateKey", "Ed448PublicKey"],
    ),
    (
        primitives!("asymmetric.x25519"),
        &["X25519PrivateKey", "X25519PublicKey"],
    ),
    (
        primitives!("asymmetric.x448"),
        &["X448PrivateKey", "X448PublicKey"],
    ),
    (
        primitives!("asymmetric.padding"),
        &["MGF1", "OAEP", "PKCS1v15", "PSS"],
    ),
    (primitives!("kdf.pbkdf2"), &["PBKDF2HMAC"]),
    (primitives!("kdf.hkdf"), &["HKDF", "HKDFExpand"]),
    (primitives!("kdf.scrypt"), &["Scrypt"]),
];

/// The libraries that this tool reads. Where a file takes a name from one of
/// them or from another module, whichever is there, it counts for this one.
const LIBRARIES: &[&str] = &[
    "Crypto",
    "Cryptodome",
    "OpenSSL",
    "argon2",
    "bcrypt",
    "cryptography",
    "hashlib",
    "hmac",
    "nacl",
    "paramiko",
    "passlib",
    "secrets",
    "ssl",
];

/// Modules that programs often take whole, and that have none of the names of
/// [`STARS`]. Behind any other one the names before it may be others.
const OTHER_STARS: &[&str] = &[
    "Crypto.Util.Padding",
    "Crypto.Util.number",
    "base64",
    "binascii",
    "collections",
    "ctypes",
    "datetime",
    "itertools",
    "math",
    "os",
    "random",
    "socket",
    "string",
    "struct",
    "sys",
    "threading",
    "time",
    "tkinter",
    "typing",
];

/// What a file of Python says about its own names.
#[derive(Debug, Default)]
pub(super) struct Python {
    scopes: Vec<Scope>,
    /// For each line of the program its first token and its scope
    lines: Vec<(usize, usize)>,
    /// The expression that is the only value of a name, by the scope of the
    /// name. `None` for a name that has several, or one from outside: an
    /// argument, or what a loop goes over. A field stands with a dot in front
    /// under the scope of its class, and under that of the file where nothing
    /// says of which class the object is.
    names: HashMap<(usize, String), Option<Range<usize>>>,
    /// The classes, by their scopes
    classes: HashMap<usize, Class>,
    /// The scopes of the classes of a name
    classes_of_name: HashMap<String, Vec<usize>>,
    /// The scopes of the classes that build on one of a name
    classes_below: HashMap<String, Vec<usize>>,
    /// The classes that share their fields with one, once asked for: for an
    /// object of it, and for the class itself
    families: RefCell<HashMap<(usize, bool), Classes>>,
    /// Objects that are made for another call, see [`Made`]
    made: Vec<Made>,
    /// The tokens gone over to read expressions
    gone_over: usize,
    /// Whether the file imports the package `cryptography`
    cryptography: bool,
    /// The same for the two modules for TLS: `ssl` and `OpenSSL`
    pub(super) ssl: bool,
    pub(super) open_ssl: bool,
    /// Each import: its place, the name, and what the name stands for
    given: Vec<(usize, String, String)>,
    /// What a name stands for by an import, by the scope of the import
    imports: HashMap<(usize, String), String>,
    /// The modules of `from module import *`, in the order of the file
    pub(super) stars: Vec<String>,
    /// Whether a call is read whose whole name is a variable
    by_a_variable: bool,
}

/// The file itself, a function or a class.
#[derive(Debug, Clone, Copy)]
struct Scope {
    /// The one around it; the file is its own
    around: usize,
    /// The names of a class are not those of its functions
    class: bool,
}

/// The scopes of the classes that share their fields. `None` where they are
/// too many.
type Classes = Option<Rc<[usize]>>;

/// A class of the file.
#[derive(Debug)]
struct Class {
    name: String,
    /// The last words of the names of the classes that it builds on
    above: Vec<String>,
}

/// An object that is made for another call: a hash, a cipher, a padding, a
/// curve. The call that takes it says more, so it is reported by itself only
/// where no such call was seen.
#[derive(Debug)]
struct Made {
    at: usize,
    spec: AlgorithmSpec,
    function: Option<Function>,
    symbol: String,
}

/// What a name that begins with a variable stands for.
struct Through {
    /// Its full name in the library
    full: Vec<String>,
    /// Whether the variable stands for all of it
    whole: bool,
    /// The last token of the value that the variable has
    value: usize,
}

/// A name that a library gives an algorithm, and its place.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Part {
    /// As [`names::parse`] reads it
    pub(super) name: String,
    /// Its token
    pub(super) at: usize,
}

/// A padding of RSA.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Padding {
    pub(super) at: usize,
    pub(super) scheme: Scheme,
    /// The hash that the padding itself names
    pub(super) hash: Option<Part>,
    /// The hash of its mask function
    pub(super) mask: Option<Part>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Scheme {
    Oaep,
    Pss,
    /// Of version 1.5, for signatures and for encryption
    Old,
}

/// What an expression stands for.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum Thing {
    /// The file does not say it
    Open,
    /// `None`
    Nothing,
    Number(u32),
    /// A text that stands in the file, by its token
    Text(usize),
    /// Bytes, with their number where the file gives it
    Bytes(Option<u32>),
    Hash(Part),
    /// A cipher, with the length of its key in bytes where the file gives it
    Cipher(Part, Option<u32>),
    /// The mode of a cipher
    Mode(Part),
    /// A curve, or another set of parameters
    Curve(Part),
    Padding(Padding),
    /// The mask function of a padding, with its hash
    Mask(Option<Part>),
    /// Something that makes keys of so many bytes
    Derives(Option<u32>),
    /// Something that gives as many random bytes as it is asked for
    Random,
    /// A key pair, by the name of its algorithm
    Key(String),
    /// A version of TLS, or whatever both ends have, and whose connections it
    /// is for
    Version(Option<&'static str>, Side),
    /// Whether the certificate of the other end is checked
    Checks(bool),
    /// The settings of TLS connections
    Context(Side),
}

/// Whose connections something is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Side {
    Client,
    Server,
    Either,
}

impl Thing {
    pub(super) fn number(&self) -> Option<u32> {
        match self {
            Self::Number(number) => Some(*number),
            _ => None,
        }
    }

    pub(super) fn hash(self) -> Option<Part> {
        match self {
            Self::Hash(part) => Some(part),
            _ => None,
        }
    }
}

impl<'a> Code<'a> {
    // ---- the names of the file

    /// Read which names have one value only, function by function.
    pub(super) fn names_of_python(&mut self) {
        self.python.scopes.push(Scope {
            around: 0,
            class: false,
        });
        // The functions and classes around the line, with the column in which
        // each begins.
        let mut open: Vec<(usize, usize)> = Vec::new();
        let mut at = 0;
        while at < self.tokens.len() {
            if self.kind(at) == Some(Kind::LineEnd) || self.is_sign(at, ";") {
                at += 1;
                continue;
            }
            let end = self.end_of_line(at);
            let column = self.indent(at);
            while open.last().is_some_and(|(_, begins)| *begins >= column) {
                open.pop();
            }
            let around = open.last().map_or(0, |(scope, _)| *scope);
            let head = if self.is_word(at, "async") {
                at + 1
            } else {
                at
            };
            let class = self.is_word(head, "class");
            let mut scope = around;
            if (class || self.is_word(head, "def")) && open.len() < MOST_SCOPES {
                scope = self.python.scopes.len();
                self.python.scopes.push(Scope { around, class });
                open.push((scope, column));
                if let Some(name) = self.word(head + 1) {
                    self.value_of_python(around, name, None);
                    if class {
                        self.class_of_python(name, head + 2, scope);
                    }
                }
                self.parameters_of_python(head + 2, scope);
            }
            self.python.lines.push((at, scope));
            let colon = self.end_of_head(head, end);
            self.names_of_line(at, colon.unwrap_or(end), scope);
            // `try: import hashlib`: what stands behind the colon is a
            // statement of its own.
            if let Some(body) = colon.map(|colon| colon + 1).filter(|body| *body < end) {
                self.python.lines.push((body, scope));
                self.names_of_line(body, end, scope);
            }
            at = end + 1;
        }
        self.names_of_stars();
        self.python.cryptography = self.takes_from("cryptography");
        self.python.ssl = self.takes_from("ssl");
        self.python.open_ssl = self.takes_from("OpenSSL");
    }

    /// An import. What its name means is settled with the scope of the line.
    pub(super) fn imported_in_python(&mut self, at: usize, name: String, full: String) {
        self.python.given.push((at, name.clone(), full.clone()));
        self.imports.insert(name, full);
    }

    /// Whether the file imports a library or a part of it, wherever.
    fn takes_from(&self, library: &str) -> bool {
        let given = self.python.given.iter().map(|(_, _, full)| full);
        given
            .chain(self.imports.values())
            .any(|full| full.split('.').next() == Some(library))
    }

    /// Of two imports of one name the later one counts. In a block, as in `try:
    /// import a as c` and `except ImportError: import b as c`, it may be
    /// either: there the one of a library that is read.
    fn imports_of_line(&mut self, line: Range<usize>, scope: usize, block: bool) {
        let read = |full: &str| LIBRARIES.contains(&full.split('.').next().unwrap_or(""));
        let Python { given, imports, .. } = &mut self.python;
        let first = given.partition_point(|(at, ..)| *at < line.start);
        for (at, name, full) in given.iter().skip(first) {
            if !line.contains(at) {
                break;
            }
            let name = (scope, name.clone());
            let stays = block && !read(full) && imports.get(&name).is_some_and(|old| read(old));
            if !stays {
                imports.insert(name, full.clone());
            }
        }
    }

    /// `from hashlib import *`: each name of the module that the file does not
    /// give another meaning. Of two modules the later one counts.
    fn names_of_stars(&mut self) {
        for module in std::mem::take(&mut self.python.stars).iter().rev() {
            let old = module.replacen("Cryptodome", "Crypto", 1);
            let Some((_, names)) = STARS.iter().find(|(known, _)| *known == old) else {
                if OTHER_STARS.contains(&old.as_str()) {
                    continue;
                }
                return;
            };
            for name in *names {
                let known = (0, (*name).to_string());
                if !self.own.contains(*name) && !self.python.names.contains_key(&known) {
                    let full = format!("{module}.{name}");
                    self.imports
                        .entry((*name).to_string())
                        .or_insert_with(|| full.clone());
                    self.python.imports.entry(known).or_insert(full);
                }
            }
        }
    }

    pub(super) fn star_of_python(&mut self, module: &str) {
        if self.python.stars.len() < MOST_STARS {
            self.python.stars.push(module.to_string());
        }
    }

    /// The end of a statement: what stands in brackets goes over lines.
    pub(super) fn end_of_line(&self, from: usize) -> usize {
        self.end_of_line_within(from, usize::MAX)
    }

    /// The same, or a place further on than `most` tokens where the statement
    /// is longer than that.
    pub(super) fn end_of_line_within(&self, from: usize, most: usize) -> usize {
        let mut at = from;
        while at < self.tokens.len() {
            if at - from > most {
                return at;
            }
            match self.kind(at) {
                Some(Kind::LineEnd) if at == from || !self.is_sign(at - 1, "\\") => return at,
                Some(Kind::Sign) => match self.bytes(at) {
                    b";" => return at,
                    b"(" | b"[" | b"{" => at = self.closes(at).unwrap_or(at),
                    _ => {}
                },
                _ => {}
            }
            at += 1;
        }
        self.tokens.len()
    }

    /// The colon that ends the head of a compound statement. Its body "can be
    /// one or more semicolon-separated simple statements on the same line as the
    /// header, following the header's colon" (Python reference, "Compound
    /// statements").
    fn end_of_head(&self, head: usize, end: usize) -> Option<usize> {
        const HEADS: &[&str] = &[
            "if", "elif", "else", "for", "while", "try", "except", "finally", "with", "def",
            "class", "case",
        ];
        let word = self.word(head).filter(|word| HEADS.contains(word))?;
        if word == "case" && !self.begins_a_pattern(head) {
            return None;
        }
        // Each `lambda` has a colon of its own.
        let mut lambdas = 0_usize;
        let mut at = head + 1;
        while at < end {
            if self.is_a_bracket(at) {
                at = self.closes(at)?;
            } else if self.is_word(at, "lambda") {
                lambdas += 1;
            } else if self.is_sign(at, ":") && !self.is_sign(at + 1, "=") {
                if lambdas == 0 {
                    return Some(at);
                }
                lambdas -= 1;
            }
            at += 1;
        }
        None
    }

    /// Whether the word `case` has a pattern of `match` behind it: it "can
    /// syntactically act as" a keyword "in certain contexts" (Python reference,
    /// "Soft Keywords"), and a variable can have this name too. A sign at the
    /// start of a pattern is a bracket, the minus of a number or the star of a
    /// sequence ("Patterns").
    fn begins_a_pattern(&self, at: usize) -> bool {
        match self.kind(at + 1) {
            Some(Kind::Sign) => {
                let of_a_pattern = matches!(self.bytes(at + 1), b"-" | b"*");
                self.is_a_bracket(at + 1) || (of_a_pattern && !self.is_sign(at + 2, "="))
            }
            Some(Kind::LineEnd) | None => false,
            Some(_) => true,
        }
    }

    /// Whether a bracket opens here.
    fn is_a_bracket(&self, at: usize) -> bool {
        self.kind(at) == Some(Kind::Sign) && matches!(self.bytes(at), b"(" | b"[" | b"{")
    }

    /// How far the first word of a line is from its start. One that is not the
    /// first on its line is as far as can be.
    fn indent(&self, at: usize) -> usize {
        let first = at
            .checked_sub(1)
            .is_none_or(|before| self.kind(before) == Some(Kind::LineEnd));
        let Some(start) = self
            .tokens
            .get(at)
            .map(super::Token::start)
            .filter(|_| first)
        else {
            return usize::MAX;
        };
        // From the start of the line: a text begins behind its sign and the
        // letters in front of that.
        let before = self.data.get(..start).unwrap_or_default();
        let line = before
            .iter()
            .rposition(|byte| matches!(byte, b'\n' | b'\r'))
            .map_or(0, |end| end + 1);
        let blanks = before
            .get(line..)
            .unwrap_or_default()
            .iter()
            .take_while(|byte| matches!(byte, b' ' | b'\t' | b'\x0c'));
        // A tab goes on to the next eighth column.
        blanks.fold(0, |column, byte| match byte {
            b'\t' => (column / 8 + 1) * 8,
            _ => column + 1,
        })
    }

    /// Say what a name of a scope stands for. With a second value it stands
    /// for nothing. A name in the body of a class is a field as well.
    fn value_of_python(&mut self, scope: usize, name: &str, value: Option<Range<usize>>) {
        let around = self.python.scopes.get(scope);
        if !name.starts_with('.') && around.is_some_and(|scope| scope.class) {
            self.value_of_python(scope, &format!(".{name}"), value.clone());
        }
        let key = (scope, name.to_string());
        let settled = match self.python.names.get(&key) {
            None => value,
            Some(Some(have)) => value
                .filter(|new| self.is_written_alike(have, new))
                .map(|_| have.clone()),
            Some(None) => None,
        };
        self.python.names.insert(key, settled);
    }

    /// Whether two expressions are the same letters.
    fn is_written_alike(&self, one: &Range<usize>, other: &Range<usize>) -> bool {
        let text = |range: &Range<usize>| {
            let from = self.tokens.get(range.start).map(super::Token::start)?;
            let to = self.tokens.get(range.end.checked_sub(1)?)?.end();
            self.data.get(from..to)
        };
        text(one) == text(other)
    }

    // ---- fields and classes

    /// `class Name(Above, other.Above):`, by the bracket behind the name.
    fn class_of_python(&mut self, name: &str, open: usize, scope: usize) {
        let close = self.closes(open).filter(|_| self.is_sign(open, "("));
        let parts = close.map_or_else(Vec::new, |close| self.parts(open + 1, close));
        let above: Vec<String> = parts
            .into_iter()
            .filter_map(|part| self.word(self.end_of_name(self.next(part.start))))
            .map(str::to_string)
            .collect();
        let python = &mut self.python;
        for above in &above {
            let below = python.classes_below.entry(above.clone()).or_default();
            below.push(scope);
        }
        let same = python.classes_of_name.entry(name.to_string()).or_default();
        same.push(scope);
        let name = name.to_string();
        python.classes.insert(scope, Class { name, above });
    }

    /// The innermost class around a scope, or 0.
    fn class_around(&self, scope: usize) -> usize {
        let mut scope = scope;
        for _ in 0..=MOST_SCOPES {
            match self.python.scopes.get(scope) {
                Some(here) if scope != 0 && !here.class => scope = here.around,
                _ => break,
            }
        }
        scope
    }

    /// The field that ends at a word gets a value: `self.name` for the class
    /// around it, `Class.name` for that class. Any other object may be one of
    /// each class, so that the field is not settled in any of them.
    fn field_gets(&mut self, last: usize, value: Option<&Range<usize>>, scope: usize) {
        let field = format!(".{}", self.text(last));
        let of_a_path = last
            .checked_sub(3)
            .is_some_and(|dot| self.is_sign(dot, "."));
        let owner = last.checked_sub(2).and_then(|owner| self.word(owner));
        let classes = match owner.filter(|_| !of_a_path) {
            Some("self" | "cls") => vec![self.class_around(scope)],
            Some(name) => self.classes_named(name).to_vec(),
            None => Vec::new(),
        };
        if classes.is_empty() || classes.contains(&0) {
            self.value_of_python(0, &field, None);
            return;
        }
        for class in classes {
            self.value_of_python(class, &field, value.cloned());
        }
    }

    /// The classes of a name, and none where they are too many.
    fn classes_named(&self, name: &str) -> &[usize] {
        let classes = self.python.classes_of_name.get(name);
        classes
            .filter(|classes| classes.len() <= MOST_OF_A_FAMILY)
            .map_or(&[], Vec::as_slice)
    }

    /// The one value of `self.field` or `Class.field`: what the class gives
    /// it, with those that it builds on and, for an object, with those that
    /// build on it.
    fn field_of_python(&self, owner: &str, field: &str, at: usize) -> Option<Range<usize>> {
        let mut name = (0, format!(".{field}"));
        if self.python.names.contains_key(&name) {
            return None;
        }
        let of_an_object = matches!(owner, "self" | "cls");
        let class = if of_an_object {
            self.class_around(self.scopes_at(at).next()?)
        } else {
            *self.classes_named(owner).first()?
        };
        let mut one: Option<&Range<usize>> = None;
        for class in self.family_of_class(class, of_an_object)?.iter() {
            name.0 = *class;
            match (self.python.names.get(&name), one) {
                (None, _) => {}
                (Some(Some(value)), None) => one = Some(value),
                (Some(Some(value)), Some(have)) if self.is_written_alike(value, have) => {}
                _ => return None,
            }
        }
        one.cloned()
    }

    /// A class with those above it and, for an object, with those below it.
    fn family_of_class(&self, class: usize, of_an_object: bool) -> Classes {
        let key = (class, of_an_object);
        if let Some(family) = self.python.families.borrow().get(&key) {
            return family.clone();
        }
        let family = self.gathered_family(class, of_an_object);
        self.python
            .families
            .borrow_mut()
            .insert(key, family.clone());
        family
    }

    fn gathered_family(&self, class: usize, of_an_object: bool) -> Classes {
        let python = &self.python;
        // `Class.field` of two classes of one name may be either.
        let mut family = match python.classes.get(&class) {
            Some(known) if !of_an_object => self.classes_named(&known.name).to_vec(),
            _ => vec![class],
        };
        // First those below, and then what stands above each of them.
        for up in [false, true] {
            if !up && !of_an_object {
                continue;
            }
            let mut seen = BTreeSet::new();
            let mut left = family;
            while let Some(class) = left.pop() {
                if !seen.insert(class) {
                    continue;
                }
                let Some(known) = python.classes.get(&class) else {
                    continue;
                };
                let related: Vec<&Vec<usize>> = if up {
                    let named = known
                        .above
                        .iter()
                        .take(MOST_OF_A_FAMILY)
                        .filter_map(|name| python.classes_of_name.get(name));
                    named.collect()
                } else {
                    Vec::from_iter(python.classes_below.get(&known.name))
                };
                for classes in related {
                    if classes.len() + seen.len() > MOST_OF_A_FAMILY {
                        return None;
                    }
                    left.extend(classes);
                }
            }
            family = seen.into_iter().collect();
        }
        Some(family.into())
    }

    /// What a function is given is not settled in the file.
    fn parameters_of_python(&mut self, open: usize, scope: usize) {
        if !self.is_sign(open, "(") {
            return;
        }
        let Some(close) = self.closes(open) else {
            return;
        };
        for part in self.parts(open + 1, close) {
            let name = (part.start..part.end.min(part.start + 4)).find_map(|at| self.word(at));
            if let Some(name) = name {
                self.value_of_python(scope, name, None);
            }
        }
    }

    /// The names that a statement gives a value.
    fn names_of_line(&mut self, from: usize, end: usize, scope: usize) {
        let first = self.word(from).unwrap_or("");
        match first {
            "import" | "from" => {
                let block = scope != 0 || self.indent(from) > 0;
                self.imports_of_line(from..end, scope, block);
                return;
            }
            // The name is that of the file or of the function around.
            "global" | "nonlocal" => {
                for at in from + 1..end {
                    if let Some(name) = self.word(at) {
                        let mut around = scope;
                        while around != 0 {
                            self.value_of_python(around, name, None);
                            around = self.scope_around(around);
                        }
                        self.value_of_python(0, name, None);
                    }
                }
                return;
            }
            _ => {}
        }
        let binds = matches!(first, "with" | "except" | "async");
        let matches_a_pattern = first == "case" && self.begins_a_pattern(from);
        for at in from..end {
            match self.kind(at) {
                Some(Kind::Word) => match self.text(at) {
                    "for" => {
                        for place in at + 1..end.min(at + 40) {
                            if self.is_word(place, "in") {
                                break;
                            }
                            self.no_values(place..place + 1, scope);
                        }
                    }
                    "lambda" => {
                        for place in at + 1..end.min(at + 60) {
                            if self.is_sign(place, ":") {
                                break;
                            }
                            if let Some(name) = self.word(place) {
                                self.value_of_python(scope, name, None);
                            }
                        }
                    }
                    "as" if binds => {
                        let first = at + 1;
                        let last = if self.is_sign(first, "(") {
                            self.closes(first).unwrap_or(first)
                        } else {
                            self.end_of_name(first)
                        };
                        for place in first..=last {
                            self.no_values(place..place + 1, scope);
                        }
                    }
                    // `setattr(thing, "name", value)`
                    "setattr" => {
                        let name = self.arguments(at).get(1).cloned();
                        let name = name.and_then(|part| self.plain_text(self.next(part.start)));
                        if let Some(name) = name {
                            self.value_of_python(0, &format!(".{name}"), None);
                        }
                    }
                    name if matches_a_pattern => self.value_of_python(scope, name, None),
                    _ => {}
                },
                // `name := value`
                Some(Kind::Sign) if self.bytes(at) == b":" && self.is_sign(at + 1, "=") => {
                    if let Some(name) = at.checked_sub(1).and_then(|name| self.word(name)) {
                        self.value_of_python(scope, name, None);
                    }
                }
                _ => {}
            }
        }
        self.assignment_of_python(from, end, scope);
    }

    /// `name = value`, `a = b = value`, `a, b = one, other`, `name: T = value`.
    fn assignment_of_python(&mut self, from: usize, end: usize, scope: usize) {
        let mut targets: Vec<Range<usize>> = Vec::new();
        let mut start = from;
        let mut typed = None;
        let mut at = from;
        while at < end {
            if self.is_word(at, "lambda") {
                break;
            }
            if self.kind(at) != Some(Kind::Sign) {
                at += 1;
                continue;
            }
            let before = at
                .checked_sub(1)
                .filter(|sign| self.kind(*sign) == Some(Kind::Sign) && self.follows_closely(at));
            match self.bytes(at) {
                b"(" | b"[" | b"{" => at = self.closes(at).unwrap_or(at),
                b":" if typed.is_none() && targets.is_empty() => typed = Some(at),
                b"=" => {
                    let sign = before.map_or("", |sign| self.text(sign));
                    if self.is_sign(at + 1, "=") {
                        at += 2;
                        continue;
                    }
                    match sign {
                        "=" | "!" | "<" | ">" | ":" => {}
                        "+" | "-" | "*" | "/" | "%" | "&" | "|" | "^" | "@" => {
                            // It adds to a value.
                            self.no_values(start..at, scope);
                            return;
                        }
                        _ => {
                            targets.push(start..at);
                            start = at + 1;
                        }
                    }
                }
                _ => {}
            }
            at += 1;
        }
        let value = start..end;
        for (n, target) in targets.into_iter().enumerate() {
            let mut target = target;
            if let Some(colon) = typed.filter(|colon| n == 0 && target.contains(colon)) {
                // `name: type = value`, and `if this: name = value`.
                let last = self.end_of_name(target.start);
                target = if last + 1 == colon && !self.is_word(target.start, "else") {
                    target.start..colon
                } else {
                    colon + 1..target.end
                };
            }
            let names = self.parts(target.start, target.end);
            let values = if names.len() > 1 {
                self.parts(value.start, value.end)
            } else {
                vec![value.clone()]
            };
            if names.len() == values.len() {
                for (name, value) in names.into_iter().zip(values) {
                    self.name_gets(name, value, scope);
                }
            } else {
                self.no_values(target, scope);
            }
        }
    }

    /// The last word of the name that starts at a word.
    pub(super) fn end_of_name(&self, from: usize) -> usize {
        let mut last = from;
        while self.is_sign(last + 1, ".") && self.word(last + 2).is_some() {
            last += 2;
        }
        last
    }

    /// One name gets one value.
    fn name_gets(&mut self, name: Range<usize>, value: Range<usize>, scope: usize) {
        let from = self.next(name.start);
        let Some(first) = self.word(from) else {
            self.no_values(name, scope);
            return;
        };
        let last = self.end_of_name(from);
        if self.next(last + 1) < name.end {
            // `all[0].name = value`, `make().name = value`
            let field = name.end.checked_sub(1).filter(|at| {
                at.checked_sub(1)
                    .is_some_and(|dot| dot > last && self.is_sign(dot, "."))
            });
            if let Some(field) = field.and_then(|at| self.word(at)) {
                self.value_of_python(0, &format!(".{field}"), None);
                return;
            }
            // `name[0] = value` changes a part of it.
            self.no_values(from..last + 1, scope);
            return;
        }
        if last > from {
            self.field_gets(last, Some(&value), scope);
            return;
        }
        self.value_of_python(scope, first, Some(value));
    }

    /// The names of a part of a statement get values that are not known.
    fn no_values(&mut self, names: Range<usize>, scope: usize) {
        for at in names.start..names.end.min(names.start + 200) {
            let Some(name) = self.word(at) else {
                continue;
            };
            if at.checked_sub(1).is_some_and(|dot| self.is_sign(dot, ".")) {
                self.field_gets(at, None, scope);
            } else {
                self.value_of_python(scope, name, None);
            }
        }
    }

    /// The scope around another; the names of a class are passed over.
    fn scope_around(&self, scope: usize) -> usize {
        let mut scope = scope;
        for _ in 0..=MOST_SCOPES {
            scope = self
                .python
                .scopes
                .get(scope)
                .map_or(0, |scope| scope.around);
            if scope == 0
                || self
                    .python
                    .scopes
                    .get(scope)
                    .is_some_and(|scope| !scope.class)
            {
                break;
            }
        }
        scope
    }

    /// The only value of the variable that a name begins with, and how many
    /// words of the name are the variable.
    pub(super) fn variable(&self, words: &[&str], at: usize) -> Option<(Range<usize>, usize)> {
        let first = *words.first()?;
        if matches!(first, "self" | "cls") || (words.len() > 1 && self.own.contains(first)) {
            let value = self.field_of_python(first, words.get(1)?, at)?;
            return Some((value, 2));
        }
        let mut name = (0, first.to_string());
        for scope in self.scopes_at(at) {
            name.0 = scope;
            if let Some(value) = self.python.names.get(&name) {
                return value.clone().map(|value| (value, 1));
            }
        }
        None
    }

    /// The scopes around a place, from the inside out. The last one is the
    /// file. A function does not see the names of the class around it.
    fn scopes_at(&self, at: usize) -> impl Iterator<Item = usize> + '_ {
        let line = self
            .python
            .lines
            .partition_point(|(first, _)| *first <= at)
            .checked_sub(1)
            .and_then(|line| self.python.lines.get(line));
        std::iter::successors(line.map(|(_, scope)| *scope), |scope| {
            (*scope != 0).then(|| self.scope_around(*scope))
        })
        .take(MOST_SCOPES + 1)
        .enumerate()
        .filter(|(place, scope)| {
            let around = self.python.scopes.get(*scope);
            *place == 0 || !around.is_some_and(|scope| scope.class)
        })
        .map(|(_, scope)| scope)
    }

    /// Whether a function around a place has an argument or a variable of a
    /// name, so that the name does not mean there what it means in the file.
    pub(super) fn is_hidden(&self, name: &str, at: usize) -> bool {
        let mut name = (0, name.to_string());
        self.scopes_at(at)
            .take_while(|scope| *scope != 0)
            .any(|scope| {
                name.0 = scope;
                self.python.names.contains_key(&name)
            })
    }

    /// Whether something gives a name a value at a place, a known one or not.
    pub(super) fn is_a_variable(&self, name: &str, at: usize) -> bool {
        let mut name = (0, name.to_string());
        self.scopes_at(at).any(|scope| {
            name.0 = scope;
            self.python.names.contains_key(&name)
        })
    }

    /// What a name stands for at a place, where that is an import: the one of
    /// the innermost scope that has one. An argument or a variable of a
    /// function hides those around it.
    pub(super) fn import_at(&self, name: &str, at: usize) -> Option<&String> {
        if !self.imports.contains_key(name) {
            return None;
        }
        let mut name = (0, name.to_string());
        for scope in self.scopes_at(at) {
            name.0 = scope;
            let import = self.python.imports.get(&name);
            if import.is_some() || (scope != 0 && self.python.names.contains_key(&name)) {
                return import;
            }
        }
        None
    }

    /// Whether a name means at a place what the file imports under it.
    pub(super) fn is_imported(&self, name: &str, at: usize) -> bool {
        self.import_at(name, at).is_some()
    }

    /// A name with the library that its first word stands for at a place.
    pub(super) fn full_name_at(&self, words: &[&str], at: usize) -> Vec<String> {
        let mut full = Vec::with_capacity(words.len() + 2);
        let mut words = words.iter();
        if let Some(first) = words.next() {
            match self.import_at(first, at) {
                Some(import) => full.extend(import.split('.').map(str::to_string)),
                None => full.push((*first).to_string()),
            }
        }
        full.extend(words.map(|word| (*word).to_string()));
        full
    }

    /// The full name of something whose name begins with a variable that
    /// stands for a part of a library: `self.module.new` behind `self.module =
    /// AES`.
    fn through_a_variable(&self, words: &[&str], at: usize) -> Option<Through> {
        let mut words = words.to_vec();
        let mut at = at;
        let mut whole = None;
        for _ in 0..MOST_DEPTH {
            let (value, used) = self.variable(&words, at)?;
            whole.get_or_insert(words.len() == used);
            let from = self.next(value.start);
            if value.len() > MOST_OF_A_NAME || self.word(from).is_none() {
                return None;
            }
            let last = self.end_of_name(from);
            if self.next(last + 1) < value.end {
                return None;
            }
            let mut name: Vec<&str> = (from..=last).filter_map(|at| self.word(at)).collect();
            name.extend(words.get(used..).unwrap_or_default());
            if self.is_imported(name.first()?, from) {
                return Some(Through {
                    full: self.full_name_at(&name, from),
                    whole: whole?,
                    value: last,
                });
            }
            words = name;
            at = from;
        }
        None
    }

    // ---- what an expression stands for

    /// Count what is gone over, and stop where a file is made to take long.
    pub(super) fn goes_over(&mut self, tokens: usize) -> bool {
        self.python.gone_over = self.python.gone_over.saturating_add(tokens + 1);
        self.stopped |= self.python.gone_over > MOST_GONE_OVER;
        !self.stopped
    }

    /// What an expression stands for.
    pub(super) fn thing(&mut self, part: Range<usize>, depth: u32) -> Thing {
        let length = part.len();
        if depth > MOST_DEPTH || length > MOST_ARGUMENT_TOKENS || !self.goes_over(length) {
            return Thing::Open;
        }
        let mut from = self.next(part.start);
        let mut to = part.end;
        while to > from && self.kind(to - 1) == Some(Kind::LineEnd) {
            to -= 1;
        }
        // Brackets of its own, which are no list.
        while self.is_sign(from, "(")
            && self.closes(from) == to.checked_sub(1)
            && self.parts(from + 1, to - 1).len() == 1
        {
            from = self.next(from + 1);
            to -= 1;
        }
        if from >= to {
            return Thing::Open;
        }
        if let Some(thing) = self.calculated(from, to, depth) {
            return thing;
        }
        match self.kind(from) {
            Some(Kind::Number) if to - from == 1 => {
                number(self.text(from)).map_or(Thing::Open, Thing::Number)
            }
            Some(Kind::Text) if to - from == 1 => Thing::Text(from),
            Some(Kind::Text) => self.behind(Thing::Text(from), from + 1, to, depth),
            Some(Kind::Word) => self.thing_of_name(from, to, depth),
            _ => Thing::Open,
        }
    }

    /// `256 // 8`, `4 * BLOCK`, `b"\0" * 16`, `first + second`. Several signs
    /// only where they are the same and their order does not matter.
    fn calculated(&mut self, from: usize, to: usize, depth: u32) -> Option<Thing> {
        let mut sign: Option<&str> = None;
        let mut values: Vec<Range<usize>> = Vec::new();
        let mut start = from;
        let mut at = from;
        while at < to {
            match self.kind(at) {
                Some(Kind::Sign) => match self.text(at) {
                    "(" | "[" | "{" => at = self.closes(at).unwrap_or(at),
                    one @ ("+" | "-" | "*" | "/" | "<" | ">" | "%" | "|" | "&" | "^" | "="
                    | "!" | "@" | "~" | ",") => {
                        let twice = self.is_sign(at + 1, one);
                        let found = match (one, twice) {
                            ("+", false) => "+",
                            ("-", false) => "-",
                            ("*", false) => "*",
                            ("*", true) => "**",
                            ("/", true) => "//",
                            ("<", true) => "<<",
                            _ => return Some(Thing::Open),
                        };
                        let again = sign.is_some();
                        let differs = sign.is_some_and(|sign| sign != found);
                        if at == start || differs || (again && !matches!(found, "+" | "*")) {
                            return Some(Thing::Open);
                        }
                        sign = Some(found);
                        values.push(start..at);
                        at += found.len();
                        start = at;
                        continue;
                    }
                    _ => {}
                },
                Some(Kind::Word)
                    if matches!(
                        self.text(at),
                        "if" | "or"
                            | "and"
                            | "not"
                            | "in"
                            | "is"
                            | "for"
                            | "lambda"
                            | "await"
                            | "yield"
                    ) =>
                {
                    return Some(Thing::Open);
                }
                _ => {}
            }
            at += 1;
        }
        let sign = sign?;
        values.push(start..to);
        let mut whole: Option<Thing> = None;
        for value in values {
            let next = self.thing(value, depth + 1);
            whole = Some(match whole {
                None => next,
                Some(first) => self.put_together(first, sign, next),
            });
            if whole == Some(Thing::Open) {
                break;
            }
        }
        whole
    }

    fn put_together(&self, first: Thing, sign: &str, second: Thing) -> Thing {
        if let (Thing::Number(a), Thing::Number(b)) = (&first, &second) {
            let (a, b) = (u64::from(*a), u64::from(*b));
            let result = match sign {
                "+" => a.checked_add(b),
                "-" => a.checked_sub(b),
                "*" => a.checked_mul(b),
                "//" => a.checked_div(b),
                "**" => u32::try_from(b).ok().and_then(|b| a.checked_pow(b)),
                "<<" if b < 32 => a.checked_shl(u32::try_from(b).unwrap_or(0)),
                _ => None,
            };
            return result
                .and_then(|result| u32::try_from(result).ok())
                .map_or(Thing::Open, Thing::Number);
        }
        let length = match (sign, self.length(&first), self.length(&second)) {
            ("+", Some(a), Some(b)) => a.checked_add(b),
            ("*", Some(size), None) => second.number().and_then(|n| size.checked_mul(n)),
            ("*", None, Some(size)) => first.number().and_then(|n| size.checked_mul(n)),
            _ => None,
        };
        length.map_or(Thing::Open, |length| Thing::Bytes(Some(length)))
    }

    /// The number of bytes that a thing is, where the file gives it.
    pub(super) fn length(&self, thing: &Thing) -> Option<u32> {
        match thing {
            Thing::Bytes(length) => *length,
            Thing::Text(at) => self.length_of_text(*at),
            _ => None,
        }
    }

    /// How many bytes a text of the file stands for. Only its length is taken
    /// from it: what it says may be a key.
    fn length_of_text(&self, at: usize) -> Option<u32> {
        let text = self.bytes(at);
        if text.len() > 4096 || !text.is_ascii() || self.kind(at) != Some(Kind::Text) {
            return None;
        }
        let start = self.tokens.get(at)?.start();
        let letters: Vec<u8> = self
            .data
            .get(..start)?
            .iter()
            .rev()
            .skip_while(|byte| matches!(byte, b'"' | b'\''))
            .take_while(|byte| byte.is_ascii_alphabetic())
            .take(3)
            .map(u8::to_ascii_lowercase)
            .collect();
        if letters.contains(&b'f') || letters.contains(&b't') {
            return None;
        }
        if letters.contains(&b'r') || !text.contains(&b'\\') {
            return u32::try_from(text.len()).ok();
        }
        let mut length = 0u32;
        let mut bytes = text.iter().copied().peekable();
        while let Some(byte) = bytes.next() {
            if byte == b'\\' {
                match bytes.next()? {
                    b'x' => {
                        bytes.next().filter(u8::is_ascii_hexdigit)?;
                        bytes.next().filter(u8::is_ascii_hexdigit)?;
                    }
                    b'0'..=b'7' => {
                        for _ in 0..2 {
                            if bytes
                                .peek()
                                .is_some_and(|byte| (b'0'..=b'7').contains(byte))
                            {
                                bytes.next();
                            }
                        }
                    }
                    b'\\' | b'\'' | b'"' | b'a' | b'b' | b'f' | b'n' | b'r' | b't' | b'v' => {}
                    // The end of a line, or the name of a letter.
                    _ => return None,
                }
            }
            length += 1;
        }
        Some(length)
    }

    /// A name, a call, and what is done with its result.
    fn thing_of_name(&mut self, from: usize, to: usize, depth: u32) -> Thing {
        let mut last = from;
        let mut words = vec![self.text(from)];
        while words.len() < 9 {
            let dot = self.next(last + 1);
            let name = self.next(dot + 1);
            if !self.is_sign(dot, ".") || name >= to {
                break;
            }
            let Some(word) = self.word(name) else {
                break;
            };
            words.push(word);
            last = name;
        }
        let first = self.text(from);
        if first == "None" && words.len() == 1 {
            return Thing::Nothing;
        }
        let behind = last + 1;
        let arguments = (behind < to && self.is_sign(behind, "(")).then(|| self.arguments(last));
        let rest = match (&arguments, self.closes(behind)) {
            (Some(_), Some(close)) => close + 1,
            (Some(_), None) => return Thing::Open,
            (None, _) => behind,
        };
        if self.is_imported(first, from) {
            let full = self.full_name_at(&words, from);
            let thing = self.thing_of_library(last, &full, arguments.as_deref(), depth);
            return self.behind(thing, rest, to, depth);
        }
        if let Some((value, used)) = self.variable(&words, from) {
            let mut thing = self.thing(value, depth + 1);
            let fields = words.get(used..).unwrap_or_default();
            for (n, field) in fields.iter().enumerate() {
                let called = if n + 1 == fields.len() {
                    arguments.as_deref()
                } else {
                    None
                };
                thing = self.field(thing, field, called, depth);
            }
            if fields.is_empty() {
                thing = match (thing, arguments.as_deref()) {
                    // `kind = algorithms.AES`, `kind(key)`
                    (Thing::Cipher(part, None), Some(arguments)) => {
                        let key = self.given(arguments, 0, "key");
                        let length = key.and_then(|key| self.length_of_key(key, depth + 1));
                        Thing::Cipher(part, length)
                    }
                    (thing @ (Thing::Hash(_) | Thing::Curve(_) | Thing::Mode(_)), Some(_)) => thing,
                    (thing, None) => thing,
                    _ => Thing::Open,
                };
            }
            if thing == Thing::Open {
                // `library = hashes`, `library.SHA256()`
                if let Some(Through { full, .. }) = self.through_a_variable(&words, from) {
                    thing = self.thing_of_library(last, &full, arguments.as_deref(), depth);
                }
            }
            return self.behind(thing, rest, to, depth);
        }
        // What Python has without an import, where the file has no other
        // thing of that name.
        let thing = match (words.as_slice(), arguments.as_deref()) {
            (["bytes" | "bytearray"], Some([part])) if !self.own.contains(first) => {
                match self.thing(part.clone(), depth + 1) {
                    Thing::Number(length) => Thing::Bytes(Some(length)),
                    Thing::Bytes(length) => Thing::Bytes(length),
                    thing @ Thing::Text(_) => Thing::Bytes(self.length(&thing)),
                    _ => Thing::Open,
                }
            }
            // `getattr(hashlib, "sha256")`
            (["getattr"], Some([library, name, ..])) if !self.own.contains(first) => {
                match (
                    self.whole_import(library),
                    self.thing(name.clone(), depth + 1),
                ) {
                    (Some((mut full, _)), Thing::Text(text)) => {
                        full.push(self.text(text).to_string());
                        self.thing_of_library(last, &full, None, depth + 1)
                    }
                    _ => Thing::Open,
                }
            }
            (["bytes" | "bytearray", "fromhex"], Some([part])) => {
                match self.thing(part.clone(), depth + 1) {
                    Thing::Text(at) => {
                        let digits = self.bytes(at);
                        let length = (digits.len().is_multiple_of(2)
                            && digits.iter().all(u8::is_ascii_hexdigit))
                        .then(|| u32::try_from(digits.len() / 2).ok())
                        .flatten();
                        Thing::Bytes(length)
                    }
                    _ => Thing::Open,
                }
            }
            _ => Thing::Open,
        };
        self.behind(thing, rest, to, depth)
    }

    /// What is done with a thing behind its name: `.derive(...)`, `[:32]`.
    fn behind(&mut self, thing: Thing, from: usize, to: usize, depth: u32) -> Thing {
        let mut thing = thing;
        let mut at = self.next(from);
        while at < to {
            if self.is_sign(at, ".") {
                let name = self.next(at + 1);
                let Some(field) = self.word(name).filter(|_| name < to) else {
                    return Thing::Open;
                };
                let open = name + 1;
                let called = open < to && self.is_sign(open, "(");
                let arguments = called.then(|| self.arguments(name));
                thing = self.field(thing, field, arguments.as_deref(), depth);
                at = if called {
                    let Some(close) = self.closes(open) else {
                        return Thing::Open;
                    };
                    close + 1
                } else {
                    open
                };
            } else if self.is_sign(at, "[") {
                let Some(close) = self.closes(at) else {
                    return Thing::Open;
                };
                thing = self.slice(&thing, at + 1, close, depth);
                at = close + 1;
            } else {
                return Thing::Open;
            }
            if thing == Thing::Open {
                return thing;
            }
            at = self.next(at);
        }
        thing
    }

    /// `[:16]`, `[16:48]`: a part of bytes whose number is known.
    fn slice(&mut self, thing: &Thing, from: usize, to: usize, depth: u32) -> Thing {
        let Some(length) = self.length(thing) else {
            return Thing::Open;
        };
        let colon = (from..to).find(|at| self.is_sign(*at, ":"));
        let Some(colon) = colon else {
            return Thing::Open;
        };
        let mut end = |range: Range<usize>, without: u32| {
            if range.is_empty() {
                Some(without)
            } else {
                self.thing(range, depth + 1).number()
            }
        };
        match (end(from..colon, 0), end(colon + 1..to, length)) {
            (Some(first), Some(last)) if first <= last && last <= length => {
                Thing::Bytes(Some(last - first))
            }
            _ => Thing::Open,
        }
    }

    /// A field or a method of a thing.
    fn field(
        &mut self,
        thing: Thing,
        name: &str,
        arguments: Option<&[Range<usize>]>,
        depth: u32,
    ) -> Thing {
        match (thing, name, arguments) {
            (Thing::Derives(length), "derive", Some(_)) => Thing::Bytes(length),
            (Thing::Hash(part), "digest", Some(_)) => Thing::Bytes(bytes_of_hash(&part.name)),
            (Thing::Random, "read", Some(arguments)) => {
                let length = self.given(arguments, 0, "n");
                Thing::Bytes(length.and_then(|part| self.thing(part, depth + 1).number()))
            }
            (thing @ Thing::Text(_), "encode", Some(_)) => Thing::Bytes(self.length(&thing)),
            (Thing::Bytes(length), "encode" | "copy", Some(_)) => Thing::Bytes(length),
            (
                Thing::Key(name),
                "public_key" | "publickey" | "generate_private_key" | "parameters",
                Some(_),
            ) => Thing::Key(name),
            _ => Thing::Open,
        }
    }

    // ---- the arguments of a call

    /// The argument with a name, or the one at its place.
    pub(super) fn given(
        &self,
        arguments: &[Range<usize>],
        place: usize,
        name: &str,
    ) -> Option<Range<usize>> {
        for part in arguments {
            if self.name_of_argument(part) == Some(name) {
                return Some(self.next(part.start) + 2..part.end);
            }
        }
        let before = arguments.get(..=place)?;
        // Behind a list that is put in, no place is known.
        let certain = before.iter().all(|part| {
            !self.is_sign(self.next(part.start), "*") && self.name_of_argument(part).is_none()
        });
        before.last().filter(|_| certain).cloned()
    }

    /// `name=value`: the name.
    fn name_of_argument(&self, part: &Range<usize>) -> Option<&'a str> {
        let at = self.next(part.start);
        (self.is_sign(at + 1, "=") && !self.is_sign(at + 2, "="))
            .then(|| self.word(at))
            .flatten()
    }

    /// An argument without its name.
    pub(super) fn without_name(&self, part: &Range<usize>) -> Range<usize> {
        match self.name_of_argument(part) {
            Some(_) => self.next(part.start) + 2..part.end,
            None => part.clone(),
        }
    }

    /// Whether a call shows all that it gives: no `*list` and no `**names`.
    pub(super) fn all_given(&self, arguments: &[Range<usize>]) -> bool {
        arguments
            .iter()
            .all(|part| !self.is_sign(self.next(part.start), "*"))
    }

    /// The number of bytes of an argument.
    pub(super) fn bytes_given(&mut self, part: Range<usize>, depth: u32) -> Option<u32> {
        let thing = self.thing(part, depth);
        self.length(&thing)
    }

    /// The number that an argument is.
    pub(super) fn number_given(
        &mut self,
        arguments: &[Range<usize>],
        place: usize,
        name: &str,
        depth: u32,
    ) -> Option<u32> {
        let part = self.given(arguments, place, name)?;
        self.thing(part, depth + 1).number()
    }

    /// What an argument stands for. Nothing for one that is not there.
    pub(super) fn thing_given(
        &mut self,
        arguments: &[Range<usize>],
        place: usize,
        name: &str,
        depth: u32,
    ) -> Thing {
        match self.given(arguments, place, name) {
            Some(part) => self.thing(part, depth + 1),
            None if self.all_given(arguments) => Thing::Nothing,
            None => Thing::Open,
        }
    }

    // ---- libraries

    /// What a name of a library stands for, called or not.
    fn thing_of_library(
        &mut self,
        at: usize,
        full: &[String],
        arguments: Option<&[Range<usize>]>,
        depth: u32,
    ) -> Thing {
        let names: Vec<&str> = full.iter().map(String::as_str).collect();
        match (names.as_slice(), arguments) {
            // https://docs.python.org/3/library/os.html#os.urandom,
            // https://docs.python.org/3/library/secrets.html
            (["os", "urandom"], Some(arguments)) => {
                Thing::Bytes(self.number_given(arguments, 0, "size", depth))
            }
            // https://docs.python.org/3/library/random.html#random.randbytes
            (["random", "randbytes"], Some(arguments)) => {
                Thing::Bytes(self.number_given(arguments, 0, "n", depth))
            }
            (["secrets", "token_bytes"], Some(arguments)) => {
                Thing::Bytes(self.number_given(arguments, 0, "nbytes", depth))
            }
            (["cryptography", rest @ ..], arguments) => {
                self.thing_of_cryptography(at, rest, arguments, depth)
            }
            (["Crypto" | "Cryptodome", rest @ ..], arguments) => {
                self.thing_of_pycryptodome(at, rest, arguments, depth)
            }
            (["ssl", ..] | ["OpenSSL", "SSL", ..], arguments) => {
                self.thing_of_tls(&names, arguments, depth)
            }
            (names, arguments) => self.thing_of_others(at, names, arguments, depth),
        }
    }

    /// A call or a name of a library. `true` where nothing more is to be read
    /// from it.
    pub(super) fn call_of_python(
        &mut self,
        at: usize,
        start: usize,
        parts: &[&str],
        full: &[String],
        called: bool,
    ) -> bool {
        let mut imported = parts
            .first()
            .is_some_and(|first| self.is_imported(first, start));
        let through = if called && !imported {
            self.through_a_variable(parts, start)
        } else {
            None
        };
        self.python.by_a_variable = through.as_ref().is_some_and(|through| through.whole);
        imported |= through.is_some();
        // `module = AES`, `module.new(key)`: the call says more.
        if let Some(through) = through.as_ref().filter(|through| !through.whole) {
            self.used.insert(through.value);
        }
        let full = through
            .as_ref()
            .map_or(full, |through| through.full.as_slice());
        let names: Vec<&str> = full.iter().map(String::as_str).collect();
        match names.as_slice() {
            ["cryptography", rest @ ..] if imported => {
                self.call_of_cryptography(at, start, rest, called);
                true
            }
            ["Crypto" | "Cryptodome", rest @ ..] if imported => {
                self.call_of_pycryptodome(at, start, rest, called);
                true
            }
            ["getattr"] if called && !self.is_hidden("getattr", start) => {
                self.by_getattr(at, start)
            }
            ["functools", "partial"] if imported && called => self.partly_given(at),
            // The function takes the algorithm from the text it is given.
            ["crypt", "crypt"] if imported && called => {
                let unknown = AlgorithmSpec::unknown(AT_RUN_TIME);
                let digest = Some(Function::Digest);
                self.add(at, unknown, digest, "crypt.crypt".to_string(), false);
                true
            }
            names if imported => {
                self.call_of_tls(at, start, names, called)
                    || self.call_of_others(at, start, names, called)
            }
            [.., name] if parts.len() > 1 => {
                called
                    && (self.method_with_a_padding(at, name)
                        || self.method_of_pyopenssl(at, name)
                        || self.key_from_parameters(at, start, name))
                    || self.setting_of_tls(at, start, parts, called)
            }
            _ => false,
        }
    }

    /// `parameters.generate_private_key()`: a key pair of Diffie-Hellman or
    /// DSA, as large as its parameters.
    fn key_from_parameters(&mut self, at: usize, start: usize, name: &str) -> bool {
        if name != "generate_private_key" || !self.python.cryptography {
            return false;
        }
        let Thing::Key(key) = self.thing(start..at.saturating_sub(1), 0) else {
            return false;
        };
        self.add(
            at,
            known(&key),
            Some(Function::Keygen),
            name.to_string(),
            false,
        );
        true
    }

    pub(super) fn uses_cryptography(&self) -> bool {
        self.python.cryptography
    }

    /// An object that is made for another call.
    pub(super) fn made(
        &mut self,
        at: usize,
        spec: AlgorithmSpec,
        function: Option<Function>,
        symbol: String,
    ) {
        // `kind = algorithms.AES`, `Cipher(kind(key), mode)`: the first of the
        // two says what it is.
        if self.python.by_a_variable {
            return;
        }
        if self.python.made.len() >= super::MOST_FINDS {
            self.stopped = true;
            return;
        }
        self.python.made.push(Made {
            at,
            spec,
            function,
            symbol,
        });
    }

    /// Report what was made and never seen in a call that takes it, and bring
    /// the finds in the order of the file.
    pub(super) fn settle_python(&mut self) {
        for made in std::mem::take(&mut self.python.made) {
            if !self.used.contains(&made.at) {
                self.add(made.at, made.spec, made.function, made.symbol, false);
            }
        }
        self.finds.sort_by_key(|find| find.line);
    }

    /// The name of the call in whose brackets a token stands.
    pub(super) fn given_to(&mut self, at: usize) -> Option<&'a str> {
        let open = self.bracket_around(at)?;
        self.is_sign(open, "(")
            .then(|| self.word(open.checked_sub(1)?))
            .flatten()
    }

    /// The bracket that is open at a token.
    pub(super) fn bracket_around(&mut self, at: usize) -> Option<usize> {
        let mut place = at.checked_sub(1)?;
        for steps in 0..MOST_ARGUMENT_TOKENS {
            if self.kind(place) == Some(Kind::Sign) {
                match self.bytes(place) {
                    b"(" | b"[" | b"{" => {
                        return self.goes_over(steps).then_some(place);
                    }
                    b")" | b"]" | b"}" => place = self.opens(place)?,
                    _ => {}
                }
            }
            place = place.checked_sub(1)?;
        }
        self.goes_over(MOST_ARGUMENT_TOKENS);
        None
    }

    /// Whether a class or a constant that is not called stands where a value
    /// is given: as an argument, as the value of a name, in a list. Not one
    /// that names a type or is only compared with something.
    pub(super) fn is_given(&mut self, start: usize, at: usize) -> bool {
        let ends = match self.kind(at + 1) {
            None | Some(Kind::LineEnd) => true,
            Some(Kind::Sign) => matches!(self.text(at + 1), "," | ")" | "]" | "}" | ";"),
            Some(Kind::Word) => matches!(self.text(at + 1), "if" | "else" | "or" | "for"),
            _ => false,
        };
        let Some(before) = self.before(start).filter(|_| ends) else {
            return false;
        };
        let sign = self.text(before);
        match sign {
            "=" => !before.checked_sub(1).is_some_and(|sign| {
                self.kind(sign) == Some(Kind::Sign)
                    && matches!(self.text(sign), "=" | "!" | "<" | ">")
            }),
            // `kind = kind or SHA1`
            "return" | "else" | "yield" | "or" => true,
            "(" | "[" | "{" | "," | ":" => {
                let Some(open) = self.bracket_around(start) else {
                    return false;
                };
                let owner = open.checked_sub(1);
                if self.only_names(open) {
                    return false;
                }
                match self.text(open) {
                    "{" => true,
                    // `Union[one, other]` names types.
                    "[" => {
                        sign != ":"
                            && !owner.is_some_and(|owner| {
                                self.kind(owner) == Some(Kind::Word) && !self.is_keyword(owner)
                                    || self.is_sign(owner, "]")
                                    || self.is_sign(owner, ")")
                            })
                    }
                    _ => sign != ":",
                }
            }
            _ => false,
        }
    }

    /// Whether the names in a bracket are no values, by the word in front of
    /// it or of the brackets around it: `from library import (a, b)`, `class
    /// A(b):`, `isinstance(a, (b, c))`, `if a in (b, c)`.
    fn only_names(&mut self, open: usize) -> bool {
        let mut open = open;
        for _ in 0..4 {
            let Some(owner) = open.checked_sub(1) else {
                return false;
            };
            if let Some(name) = self.word(owner) {
                match name {
                    "import" | "isinstance" | "issubclass" | "cast" | "TypeVar" | "NewType" => {
                        return true;
                    }
                    "in" => return !self.goes_through(owner),
                    _ if !self.is_keyword(owner) => {
                        return owner
                            .checked_sub(1)
                            .is_some_and(|before| self.is_word(before, "class"));
                    }
                    _ => {}
                }
            }
            match self.bracket_around(open) {
                Some(around) => open = around,
                None => return false,
            }
        }
        false
    }

    /// Whether `in` is one of `for a, b in all`, and not one of `if a in all`.
    fn goes_through(&self, at: usize) -> bool {
        let mut place = at;
        for _ in 0..40 {
            let Some(before) = place.checked_sub(1) else {
                return false;
            };
            place = before;
            let goes_on = match self.kind(place) {
                Some(Kind::Word) if self.text(place) == "for" => return true,
                Some(Kind::Word) => !self.is_keyword(place),
                Some(Kind::Sign) => {
                    matches!(self.text(place), "," | "(" | ")" | "[" | "]" | "." | "*")
                }
                _ => false,
            };
            if !goes_on {
                return false;
            }
        }
        false
    }

    /// `return [a, b]`, `in (a, b)`: a word in front of a bracket that is no
    /// name.
    fn is_keyword(&self, at: usize) -> bool {
        matches!(
            self.text(at),
            "return" | "in" | "and" | "or" | "not" | "yield" | "else" | "if" | "is" | "for"
        )
    }
}

/// The number of bytes that a hash gives.
pub(super) fn bytes_of_hash(name: &str) -> Option<u32> {
    let spec = names::parse(name)?;
    match spec.family {
        Family::Md5 => Some(16),
        Family::Sha1 => Some(20),
        Family::Sha2 | Family::Sha3 | Family::Blake2 => spec.key_bits.map(|bits| bits / 8),
        _ => None,
    }
}

/// A cipher with what is known of it: the length of its key in bytes, and its
/// mode.
pub(super) fn cipher(name: &str, key: Option<u32>, mode: Option<&str>) -> AlgorithmSpec {
    let bits = key.and_then(|key| bits_of_key(name, key, mode));
    if mode == Some("GCM-SIV") {
        // The model has no mode of this name: it stays a name of its own.
        let label = bits.map_or_else(
            || format!("{name}-GCM-SIV"),
            |bits| format!("{name}-{bits}-GCM-SIV"),
        );
        return AlgorithmSpec::unknown(label);
    }
    let mut spec = names::parse(name).unwrap_or_else(|| AlgorithmSpec::unknown(name.to_string()));
    if spec.key_bits.is_none() {
        spec = spec.maybe_bits(bits);
    }
    spec.maybe_mode(mode.and_then(names::mode))
}

/// The size of a key by its length, for the ciphers that have several. None
/// for a length that the cipher does not take, and for Triple DES, where the
/// length does not say how many of its keys differ.
fn bits_of_key(name: &str, bytes: u32, mode: Option<&str>) -> Option<u32> {
    let bits = bytes.checked_mul(8)?;
    let fits = match (name, mode) {
        // XTS takes two keys.
        ("AES", Some("XTS")) => return matches!(bits, 256 | 512).then_some(bits / 2),
        // SIV takes two keys, and the names of its sizes count both.
        ("AES", Some("SIV")) => false,
        ("AES" | "Camellia", _) => matches!(bits, 128 | 192 | 256),
        ("RC4", _) => (40..=2048).contains(&bits),
        ("Blowfish", _) => (32..=448).contains(&bits),
        ("CAST5", _) => (40..=128).contains(&bits),
        ("RC2", _) => (40..=1024).contains(&bits),
        _ => false,
    };
    fits.then_some(bits)
}

/// Read a name, or keep it as one that is not known.
pub(super) fn known(name: &str) -> AlgorithmSpec {
    names::parse(name).unwrap_or_else(|| AlgorithmSpec::unknown(name.to_string()))
}

/// The arguments of a call that is one, and none for a name that is not
/// called.
pub(super) fn or_none(arguments: Option<&[Range<usize>]>) -> Arguments {
    arguments.map(<[Range<usize>]>::to_vec).unwrap_or_default()
}
