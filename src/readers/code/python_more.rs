//! Other libraries of Python: `bcrypt`, `argon2-cffi`, `passlib`, PyNaCl,
//! `paramiko` and the module `crypto` of pyOpenSSL, and what `hashlib` and
//! `random` of Python itself say beyond the tables of [`super::calls`].
//!
//! The source of each table stands beside it.

use std::ops::Range;

use super::facts::{Fact, What};
use super::python::{known, Part, Thing};
use super::split::Kind;
use super::{functions_of, Code, Function, Outcome, AT_RUN_TIME};
use crate::knowledge::names;
use crate::model::{AlgorithmSpec, Class, ProtocolType};

const DIGEST: Option<Function> = Some(Function::Digest);
const DERIVE: Option<Function> = Some(Function::Keyderive);
const KEYGEN: Option<Function> = Some(Function::Keygen);
const TAG: Option<Function> = Some(Function::Tag);

/// Classes and functions that stand for algorithms whatever they are given.
const NAMES: &[(&str, &[&str], Option<Function>)] = &[
    // PyNaCl 1.6.2, https://github.com/pyca/pynacl: `docs/secret.rst`,
    // `public.rst`, `signing.rst`, `hashing.rst`, `password_hashing.rst`
    ("nacl.secret.SecretBox", &["XSalsa20", "Poly1305"], None),
    ("nacl.secret.Aead", &["XChaCha20-Poly1305"], None),
    ("nacl.public.Box", &["X25519", "XSalsa20", "Poly1305"], None),
    (
        "nacl.public.SealedBox",
        &["X25519", "XSalsa20", "Poly1305"],
        None,
    ),
    ("nacl.public.PrivateKey", &["X25519"], None),
    ("nacl.public.PrivateKey.from_seed", &["X25519"], None),
    ("nacl.public.PrivateKey.generate", &["X25519"], KEYGEN),
    ("nacl.public.PublicKey", &["X25519"], None),
    ("nacl.signing.SigningKey", &["Ed25519"], None),
    ("nacl.signing.SigningKey.generate", &["Ed25519"], KEYGEN),
    ("nacl.signing.VerifyKey", &["Ed25519"], None),
    ("nacl.hash.sha256", &["SHA-256"], DIGEST),
    ("nacl.hash.sha512", &["SHA-512"], DIGEST),
    ("nacl.hash.siphash24", &["SipHash-2-4"], TAG),
    ("nacl.hash.siphashx24", &["SipHash-2-4"], TAG),
    ("nacl.hashlib.scrypt", &["scrypt"], DERIVE),
    ("nacl.pwhash.argon2id.kdf", &["Argon2id"], DERIVE),
    ("nacl.pwhash.argon2id.str", &["Argon2id"], DIGEST),
    ("nacl.pwhash.argon2id.verify", &["Argon2id"], DIGEST),
    ("nacl.pwhash.argon2i.kdf", &["Argon2i"], DERIVE),
    ("nacl.pwhash.argon2i.str", &["Argon2i"], DIGEST),
    ("nacl.pwhash.argon2i.verify", &["Argon2i"], DIGEST),
    ("nacl.pwhash.scrypt.kdf", &["scrypt"], DERIVE),
    ("nacl.pwhash.scrypt.str", &["scrypt"], DIGEST),
    ("nacl.pwhash.scrypt.verify", &["scrypt"], DIGEST),
    ("nacl.pwhash.kdf_scryptsalsa208sha256", &["scrypt"], DERIVE),
    ("nacl.pwhash.scryptsalsa208sha256_str", &["scrypt"], DIGEST),
    (
        "nacl.pwhash.verify_scryptsalsa208sha256",
        &["scrypt"],
        DIGEST,
    ),
    // bcrypt 5.1.0, https://github.com/pyca/bcrypt: `README.rst`
    ("bcrypt.hashpw", &["bcrypt"], DIGEST),
    ("bcrypt.checkpw", &["bcrypt"], DIGEST),
    ("bcrypt.kdf", &["bcrypt-pbkdf"], DERIVE),
];

/// The numbers that these functions are given: the name of the argument, its
/// place, and the word for the report. PyNaCl hands `opslimit` and `memlimit`
/// to libsodium, which counts the memory in bytes; the names that it has for
/// them (`OPSLIMIT_SENSITIVE`) are not turned into numbers.
/// Source: `src/nacl/pwhash/argon2id.py`, `argon2i.py`, `scrypt.py` and
/// `src/nacl/hashlib.py` of PyNaCl, `README.rst` of bcrypt.
fn costs_of(name: &str) -> &'static [(&'static str, usize, &'static str)] {
    match name {
        "nacl.pwhash.argon2id.kdf"
        | "nacl.pwhash.argon2i.kdf"
        | "nacl.pwhash.scrypt.kdf"
        | "nacl.pwhash.kdf_scryptsalsa208sha256" => &[
            ("opslimit", 3, "operations"),
            ("memlimit", 4, "memory in bytes"),
        ],
        "nacl.pwhash.argon2id.str"
        | "nacl.pwhash.argon2i.str"
        | "nacl.pwhash.scrypt.str"
        | "nacl.pwhash.scryptsalsa208sha256_str" => &[
            ("opslimit", 1, "operations"),
            ("memlimit", 2, "memory in bytes"),
        ],
        "nacl.hashlib.scrypt" => &[("n", 2, "n"), ("r", 3, "r"), ("p", 4, "p")],
        "bcrypt.kdf" => &[("rounds", 3, "rounds")],
        _ => &[],
    }
}

/// The schemes of passlib, `passlib/registry.py` of release 1.9.6 and the
/// pages `docs/api/passlib.hash.*.md`, by what each rests on. The schemes that
/// store the password as it is, and those that let nobody in, are left out:
/// there is no cryptography in them.
const SCHEMES: &[(&str, &[&str])] = &[
    ("apr_md5_crypt", &["md5crypt"]),
    ("argon2", &["Argon2"]),
    ("atlassian_pbkdf2_sha1", &["PBKDF2-HMAC-SHA-1"]),
    ("bcrypt", &["bcrypt"]),
    ("bcrypt_sha256", &["bcrypt", "HMAC-SHA-256"]),
    ("bigcrypt", &["DES"]),
    ("bsd_nthash", &["MD4"]),
    ("bsdi_crypt", &["DES"]),
    ("cisco_asa", &["MD5"]),
    ("cisco_pix", &["MD5"]),
    ("cisco_type7", &["Cisco type 7"]),
    ("crypt16", &["DES"]),
    ("cta_pbkdf2_sha1", &["PBKDF2-HMAC-SHA-1"]),
    ("des_crypt", &["descrypt"]),
    ("django_argon2", &["Argon2"]),
    ("django_bcrypt", &["bcrypt"]),
    ("django_bcrypt_sha256", &["bcrypt", "SHA-256"]),
    ("django_des_crypt", &["descrypt"]),
    ("django_pbkdf2_sha1", &["PBKDF2-HMAC-SHA-1"]),
    ("django_pbkdf2_sha256", &["PBKDF2-HMAC-SHA-256"]),
    ("django_salted_md5", &["MD5"]),
    ("django_salted_sha1", &["SHA-1"]),
    ("dlitz_pbkdf2_sha1", &["PBKDF2-HMAC-SHA-1"]),
    ("fshp", &["PBKDF1"]),
    ("grub_pbkdf2_sha512", &["PBKDF2-HMAC-SHA-512"]),
    ("hex_md4", &["MD4"]),
    ("hex_md5", &["MD5"]),
    ("hex_sha1", &["SHA-1"]),
    ("hex_sha256", &["SHA-256"]),
    ("hex_sha512", &["SHA-512"]),
    ("htdigest", &["MD5"]),
    ("ldap_bcrypt", &["bcrypt"]),
    ("ldap_bsdi_crypt", &["DES"]),
    ("ldap_des_crypt", &["descrypt"]),
    ("ldap_hex_md5", &["MD5"]),
    ("ldap_hex_sha1", &["SHA-1"]),
    ("ldap_md5", &["MD5"]),
    ("ldap_md5_crypt", &["md5crypt"]),
    ("ldap_pbkdf2_sha1", &["PBKDF2-HMAC-SHA-1"]),
    ("ldap_pbkdf2_sha256", &["PBKDF2-HMAC-SHA-256"]),
    ("ldap_pbkdf2_sha512", &["PBKDF2-HMAC-SHA-512"]),
    ("ldap_salted_md5", &["MD5"]),
    ("ldap_salted_sha1", &["SHA-1"]),
    ("ldap_salted_sha256", &["SHA-256"]),
    ("ldap_salted_sha512", &["SHA-512"]),
    ("ldap_sha1", &["SHA-1"]),
    ("ldap_sha1_crypt", &["HMAC-SHA-1"]),
    ("ldap_sha256_crypt", &["sha256crypt"]),
    ("ldap_sha512_crypt", &["sha512crypt"]),
    ("lmhash", &["DES"]),
    ("md5_crypt", &["md5crypt"]),
    ("msdcc", &["MD4"]),
    ("msdcc2", &["PBKDF2-HMAC-SHA-1", "MD4"]),
    ("mssql2000", &["SHA-1"]),
    ("mssql2005", &["SHA-1"]),
    ("mysql323", &["MySQL 3.2.3 hash"]),
    ("mysql41", &["SHA-1"]),
    ("nthash", &["MD4"]),
    ("oracle10", &["DES-CBC"]),
    ("oracle11", &["SHA-1"]),
    ("pbkdf2_sha1", &["PBKDF2-HMAC-SHA-1"]),
    ("pbkdf2_sha256", &["PBKDF2-HMAC-SHA-256"]),
    ("pbkdf2_sha512", &["PBKDF2-HMAC-SHA-512"]),
    ("phpass", &["MD5"]),
    ("postgres_md5", &["MD5"]),
    ("scram", &["PBKDF2"]),
    ("scrypt", &["scrypt"]),
    ("sha1_crypt", &["HMAC-SHA-1"]),
    ("sha256_crypt", &["sha256crypt"]),
    ("sha512_crypt", &["sha512crypt"]),
    ("sun_md5_crypt", &["MD5"]),
];

/// The classes for keys of `paramiko` 5.1.0, https://github.com/paramiko/paramiko:
/// `paramiko/rsakey.py`, `ecdsakey.py`, `ed25519key.py`; `DSSKey` up to
/// release 3.
const SSH_KEYS: &[(&str, &str)] = &[
    ("RSAKey", "RSA"),
    ("DSSKey", "DSA"),
    ("ECDSAKey", "EC"),
    ("Ed25519Key", "Ed25519"),
];

/// The functions of the module `random` that give numbers of its generator,
/// the Mersenne Twister (<https://docs.python.org/3/library/random.html>:
/// "completely unsuitable for cryptographic purposes").
const OF_RANDOM: &[&str] = &[
    "betavariate",
    "choice",
    "choices",
    "getrandbits",
    "randbytes",
    "randint",
    "random",
    "randrange",
    "sample",
    "shuffle",
    "uniform",
];

/// What may be called around such a number so that the result is made of
/// nothing else.
const AROUND_RANDOM: &[&str] = &[
    "bytes",
    "bytearray",
    "chr",
    "encode",
    "int",
    "join",
    "len",
    "map",
    "range",
    "str",
    "to_bytes",
];

impl Code<'_> {
    /// What a name of these libraries stands for.
    pub(super) fn thing_of_others(
        &mut self,
        at: usize,
        names: &[&str],
        arguments: Option<&[Range<usize>]>,
        depth: u32,
    ) -> Thing {
        let part = |name: &str| Part {
            name: name.to_string(),
            at,
        };
        match (names, arguments) {
            (["hashlib", "new"], Some(given)) => match self.thing_given(given, 0, "name", depth) {
                Thing::Text(text) if blake2_without_a_size(self.text(text)).is_some() => {
                    let size = self.thing_given(given, 99, "digest_size", depth);
                    Thing::Hash(part(&blake2(self.text(text), &size, 8, true).name()))
                }
                Thing::Text(text) if is_hash(self.text(text)) => Thing::Hash(part(self.text(text))),
                _ => Thing::Open,
            },
            // By itself, it is called without a size by what takes it.
            (["hashlib", kind @ ("blake2b" | "blake2s")], given) => {
                let size = given.map_or(Thing::Nothing, |given| {
                    self.thing_given(given, 99, "digest_size", depth)
                });
                Thing::Hash(part(&blake2(kind, &size, 8, true).name()))
            }
            (["hashlib", "pbkdf2_hmac"], Some(given)) => {
                match self.thing_given(given, 4, "dklen", depth) {
                    Thing::Number(length) => Thing::Bytes(Some(length)),
                    // As many bytes as its hash gives.
                    Thing::Nothing => match self.thing_given(given, 0, "hash_name", depth) {
                        Thing::Text(text) => {
                            let name = self.text(text).to_string();
                            Thing::Bytes(super::python::bytes_of_hash(&name))
                        }
                        _ => Thing::Bytes(None),
                    },
                    _ => Thing::Bytes(None),
                }
            }
            (["hashlib", "scrypt"], Some(given)) => {
                match self.thing_given(given, 99, "dklen", depth) {
                    Thing::Number(length) => Thing::Bytes(Some(length)),
                    Thing::Nothing => Thing::Bytes(Some(64)),
                    _ => Thing::Bytes(None),
                }
            }
            (["hashlib", name], _) if is_hash(name) => Thing::Hash(part(name)),
            (["nacl", "utils", "random"], Some(given)) => {
                Thing::Bytes(self.number_given(given, 0, "size", depth))
            }
            (["bcrypt", "kdf"], Some(given)) => {
                Thing::Bytes(self.number_given(given, 2, "desired_key_bytes", depth))
            }
            (["OpenSSL", "crypto", "TYPE_RSA"], None) => Thing::Key("RSA".to_string()),
            (["OpenSSL", "crypto", "TYPE_DSA"], None) => Thing::Key("DSA".to_string()),
            (["argon2", .., "Type", name @ ("I" | "D" | "ID")], None) => {
                Thing::Curve(part(&format!("Argon2{}", name.to_ascii_lowercase())))
            }
            _ => Thing::Open,
        }
    }

    /// A call of one of these libraries. `true` where it was read.
    pub(super) fn call_of_others(
        &mut self,
        at: usize,
        start: usize,
        names: &[&str],
        called: bool,
    ) -> bool {
        let whole = names.join(".");
        if let Some((_, algorithms, function)) = NAMES.iter().find(|(name, ..)| *name == whole) {
            // `HASHER = nacl.hash.sha256` chooses the function.
            if called || (*function == DIGEST && self.is_given(start, at)) {
                for name in *algorithms {
                    self.add(at, known(name), *function, whole.clone(), false);
                }
                let costs = costs_of(&whole);
                if called && !costs.is_empty() {
                    let given = self.arguments(at);
                    self.with_costs(&given, costs);
                }
            }
            return true;
        }
        match names {
            // The documentation of the module: "digest_size: size of output
            // digest in bytes", 64 for `blake2b` and 32 for `blake2s` where
            // the call does not say it.
            ["hashlib", kind @ ("blake2b" | "blake2s")] => {
                if called {
                    let given = self.arguments(at);
                    let size = self.thing_given(&given, 99, "digest_size", 0);
                    self.blake2(at, kind, &size, 8, true, whole);
                } else if self.is_given(start, at) {
                    self.add(at, one_blake2(kind), DIGEST, whole, false);
                }
                true
            }
            // `hashlib.new("blake2b", digest_size=32)`
            ["hashlib", "new"] if called => {
                let given = self.arguments(at);
                let Thing::Text(text) = self.thing_given(&given, 0, "name", 0) else {
                    return false;
                };
                let kind = self.text(text);
                if blake2_without_a_size(kind).is_none() {
                    return false;
                }
                let size = self.thing_given(&given, 99, "digest_size", 0);
                self.blake2(at, kind, &size, 8, true, whole);
                true
            }
            // PyNaCl gives 32 bytes where the call does not say a size.
            ["nacl", "hash", "blake2b" | "generichash"] | ["nacl", "hashlib", "blake2b"] => {
                if called {
                    let given = self.arguments(at);
                    let size = self.size_of_nacl(&given, 1);
                    self.blake2(at, "BLAKE2b", &size, 8, true, whole);
                } else if self.is_given(start, at) {
                    self.add(at, one_blake2("BLAKE2b"), DIGEST, whole, false);
                }
                true
            }
            ["nacl", "bindings", name]
                if called && name.starts_with("crypto_generichash_blake2b_") =>
            {
                let place = match *name {
                    "crypto_generichash_blake2b_salt_personal" => 1,
                    "crypto_generichash_blake2b_init" => 3,
                    // They go on with what one of these began.
                    _ => {
                        self.add(at, one_blake2("BLAKE2b"), DIGEST, whole, false);
                        return true;
                    }
                };
                let given = self.arguments(at);
                let size = self.size_of_nacl(&given, place);
                self.blake2(at, "BLAKE2b", &size, 8, true, whole);
                true
            }
            // The package `rsa`, https://github.com/sybrenstuvel/python-rsa:
            // `rsa/key.py` and `rsa/pkcs1.py`, "Functions for PKCS#1 version
            // 1.5 encryption and signing".
            ["rsa", "newkeys"] if called => {
                let given = self.arguments(at);
                let bits = self
                    .number_given(&given, 0, "nbits", 0)
                    .filter(|bits| (16..=16_384).contains(bits));
                self.add(at, known("RSA").maybe_bits(bits), KEYGEN, whole, false);
                true
            }
            ["rsa", "sign" | "sign_hash"] if called => {
                let given = self.arguments(at);
                let hash = match self.thing_given(&given, 2, "hash_method", 0) {
                    Thing::Text(text) => names::digest(self.text(text)),
                    _ => None,
                };
                let spec = hash.and_then(|hash| names::parse(&format!("RSA-{}", hash.name())));
                match spec {
                    Some(spec) => self.add(at, spec, Some(Function::Sign), whole, false),
                    None if self.uses_package_rsa() => {
                        let open = AlgorithmSpec::unknown(AT_RUN_TIME);
                        self.add(at, open, Some(Function::Sign), whole, false);
                    }
                    None => return false,
                }
                true
            }
            ["rsa", name @ ("verify" | "encrypt" | "decrypt")]
                if called && self.uses_package_rsa() =>
            {
                let (algorithm, function) = match *name {
                    "verify" => ("RSASSA-PKCS1-v1_5", Function::Verify),
                    "encrypt" => ("RSAES-PKCS1-v1_5", Function::Encrypt),
                    _ => ("RSAES-PKCS1-v1_5", Function::Decrypt),
                };
                self.add(at, known(algorithm), Some(function), whole, false);
                true
            }
            ["hmac", function @ ("new" | "HMAC" | "digest")] if called => {
                let given = self.arguments(at);
                self.keyed_with(at, of_hmac(function), &given, TAG, whole);
                true
            }
            ["hashlib", "pbkdf2_hmac"] if called => {
                let given = self.arguments(at);
                self.keyed_with(at, OF_PBKDF2, &given, DERIVE, whole);
                let rounds = self.number_given(&given, 3, "iterations", 0);
                self.with_iterations(rounds);
                true
            }
            ["hashlib", "scrypt"] if called => {
                let given = self.arguments(at);
                self.add(at, known("scrypt"), DERIVE, whole, false);
                self.with_costs(&given, &[("n", 99, "n"), ("r", 99, "r"), ("p", 99, "p")]);
                true
            }
            ["bcrypt", "gensalt"] if called => {
                let given = self.arguments(at);
                self.add(at, known("bcrypt"), DIGEST, whole, false);
                self.with_costs(&given, &[("rounds", 0, "cost")]);
                true
            }
            ["argon2", ..] => {
                if called {
                    self.argon2(at, names, whole);
                }
                true
            }
            ["passlib", "hash", scheme, method @ ..] => {
                self.scheme_of_passlib(at, start, scheme, method, called);
                true
            }
            ["passlib", "context", "CryptContext"] if called => {
                self.context_of_passlib(at);
                true
            }
            ["passlib", "crypto", "digest", "pbkdf2_hmac"] if called => {
                let given = self.arguments(at);
                self.keyed_with(at, "PBKDF2-HMAC-{0|digest}", &given, DERIVE, whole);
                let rounds = self.number_given(&given, 3, "rounds", 0);
                self.with_iterations(rounds);
                true
            }
            ["nacl", "bindings", name] if called => {
                if let Some(row) = crate::knowledge::functions::function(name) {
                    self.add(at, row.spec(), row.function, whole, false);
                }
                true
            }
            ["paramiko", rest @ ..] => {
                self.call_of_paramiko(at, rest, called);
                true
            }
            ["OpenSSL", "crypto", name] => {
                if called {
                    self.call_of_pyopenssl(at, name, whole);
                }
                true
            }
            _ => false,
        }
    }

    /// The Argon2 of `argon2-cffi` 25.1.0,
    /// <https://github.com/hynek/argon2-cffi>: `src/argon2/_password_hasher.py`,
    /// `low_level.py` and `_legacy.py`. Which kind `PasswordHasher` takes by
    /// itself was changed with release 18.2.0: without a word about it in the
    /// call the kind is not known.
    fn argon2(&mut self, at: usize, names: &[&str], symbol: String) {
        let given = self.arguments(at);
        let (kind, costs, without) = match names.last() {
            Some(&"PasswordHasher") => (6, Some([0, 1, 2]), "Argon2"),
            Some(&("hash_secret" | "hash_secret_raw")) => (6, Some([2, 3, 4]), "Argon2"),
            Some(&"verify_secret") => (2, None, "Argon2"),
            Some(&("hash_password" | "hash_password_raw" | "verify_password")) => {
                (99, Some([99, 99, 99]), "Argon2i")
            }
            _ => return,
        };
        let name = match self.thing_given(&given, kind, "type", 0) {
            Thing::Curve(part) => part.name,
            Thing::Nothing => without.to_string(),
            _ => "Argon2".to_string(),
        };
        let function = if names.last().is_some_and(|name| name.ends_with("_raw")) {
            DERIVE
        } else {
            DIGEST
        };
        self.add(at, known(&name), function, symbol, false);
        if let Some([time, memory, lanes]) = costs {
            self.with_costs(
                &given,
                &[
                    ("time_cost", time, "passes"),
                    ("memory_cost", memory, "KiB"),
                    ("parallelism", lanes, "lanes"),
                ],
            );
        }
    }

    /// `sha256_crypt.hash(password)`, `pbkdf2_sha256.using(rounds=8000)`.
    fn scheme_of_passlib(
        &mut self,
        at: usize,
        start: usize,
        scheme: &str,
        method: &[&str],
        called: bool,
    ) {
        let used = match method {
            [] => !called && self.is_given(start, at),
            ["hash" | "encrypt" | "verify" | "using" | "genhash" | "genconfig"] => called,
            _ => false,
        };
        if !used {
            return;
        }
        let given = if called {
            self.arguments(at)
        } else {
            Vec::new()
        };
        let rounds = self.number_given(&given, 99, "rounds", 0);
        self.scheme(at, scheme, rounds, format!("passlib.hash.{scheme}"));
    }

    fn scheme(&mut self, at: usize, scheme: &str, rounds: Option<u32>, symbol: String) {
        let Some((_, algorithms)) = SCHEMES.iter().find(|(name, _)| *name == scheme) else {
            return;
        };
        for name in *algorithms {
            self.add(at, known(name), DIGEST, symbol.clone(), false);
            if name.starts_with("PBKDF") {
                self.with_iterations(rounds);
            } else if let Some(rounds) = rounds {
                self.with_note(format!("rounds {rounds}"));
            }
        }
    }

    /// `CryptContext(schemes=["bcrypt", "md5_crypt"])`: the context makes
    /// hashes with one of them and accepts those of all.
    fn context_of_passlib(&mut self, at: usize) {
        let given = self.arguments(at);
        let Some(list) = self.given(&given, 0, "schemes") else {
            return;
        };
        for text in self.texts_of(list, 0) {
            // By its name as a text, or as the class that was imported.
            let scheme = self.text(text);
            let scheme = self
                .import_at(scheme, text)
                .and_then(|name| name.strip_prefix("passlib.hash."))
                .unwrap_or(scheme)
                .to_string();
            let rounds = [
                format!("{scheme}__rounds"),
                format!("{scheme}__default_rounds"),
            ]
            .iter()
            .find_map(|name| self.number_given(&given, 99, name, 0));
            self.scheme(text, &scheme, rounds, format!("CryptContext with {scheme}"));
        }
    }

    /// The texts of a list, and the names that the file imports, by the
    /// brackets of the list or by a variable.
    pub(super) fn texts_of(&mut self, list: Range<usize>, depth: u32) -> Vec<usize> {
        let from = self.next(list.start);
        if self.plain_text(from).is_some() {
            return vec![from];
        }
        if let Some(close) = ["[", "(", "{"]
            .iter()
            .any(|sign| self.is_sign(from, sign))
            .then(|| self.closes(from))
            .flatten()
        {
            return self
                .parts(from + 1, close)
                .into_iter()
                .take(200)
                .map(|part| self.next(part.start))
                .filter(|at| {
                    self.plain_text(*at).is_some() || self.is_imported(self.text(*at), *at)
                })
                .collect();
        }
        match self.value_of_variable(from) {
            Some(value) if depth < 4 => self.texts_of(value, depth + 1),
            _ => Vec::new(),
        }
    }

    /// Keys for SSH, connections, and whether the key of the host is checked.
    fn call_of_paramiko(&mut self, at: usize, rest: &[&str], called: bool) {
        if !called {
            return;
        }
        let symbol = format!("paramiko.{}", rest.join("."));
        let class = rest
            .iter()
            .position(|name| SSH_KEYS.iter().any(|(class, _)| class == name));
        if let Some(place) = class {
            let method = rest.get(place + 1).copied();
            let name = rest
                .get(place)
                .and_then(|name| SSH_KEYS.iter().find(|(class, _)| class == name))
                .map_or("", |(_, name)| *name);
            if method != Some("generate") {
                self.add(at, known(name), None, symbol, false);
                return;
            }
            let given = self.arguments(at);
            let spec = if name == "EC" {
                let curve = self.thing_given(&given, 0, "curve", 0);
                let bits = self.thing_given(&given, 2, "bits", 0);
                match (curve, bits) {
                    (Thing::Curve(part), Thing::Nothing) => {
                        self.used.insert(part.at);
                        known(&format!("EC-{}", part.name))
                    }
                    (Thing::Nothing, Thing::Nothing) | (_, Thing::Number(256)) => known("EC-P-256"),
                    (_, Thing::Number(384)) => known("EC-P-384"),
                    (_, Thing::Number(521)) => known("EC-P-521"),
                    _ => known("EC"),
                }
            } else if name == "Ed25519" {
                known(name)
            } else {
                let bits = self
                    .number_given(&given, 0, "bits", 0)
                    .filter(|bits| (40..=16_384).contains(bits));
                known(name).maybe_bits(bits)
            };
            self.add(at, spec, KEYGEN, symbol, false);
            return;
        }
        match rest.last() {
            Some(&("SSHClient" | "Transport")) => {
                self.fact(at, symbol, What::Connects(ProtocolType::Ssh));
            }
            Some(&"AutoAddPolicy") => {
                let why = "takes the key of a host that is not known (AutoAddPolicy)";
                self.fact(at, symbol, What::PeerNotChecked(ProtocolType::Ssh, why));
            }
            Some(&"WarningPolicy") => {
                let why = "goes on with a host that is not known (WarningPolicy)";
                self.fact(at, symbol, What::PeerNotChecked(ProtocolType::Ssh, why));
            }
            _ => {}
        }
    }

    /// The module `crypto` of pyOpenSSL,
    /// <https://github.com/pyca/pyopenssl>: `src/OpenSSL/crypto.py`.
    /// `sign` and `verify` were in it up to release 23.
    fn call_of_pyopenssl(&mut self, at: usize, name: &str, symbol: String) {
        let given = self.arguments(at);
        let (place, argument, function) = match name {
            "sign" => (2, "digest", Some(Function::Sign)),
            "verify" => (3, "digest", Some(Function::Verify)),
            "get_elliptic_curve" => (0, "name", None),
            "dump_privatekey" => (2, "cipher", Some(Function::Encrypt)),
            _ => return,
        };
        let Thing::Text(text) = self.thing_given(&given, place, argument, 0) else {
            return;
        };
        let read = names::parse(self.text(text));
        if let Some(spec) = read {
            self.add(at, spec, function, symbol, false);
        }
    }

    /// Methods of the objects of pyOpenSSL: `key.generate_key(TYPE_RSA, 2048)`,
    /// `certificate.sign(key, "sha256")`, `certificate.digest("sha1")`.
    pub(super) fn method_of_pyopenssl(&mut self, at: usize, name: &str) -> bool {
        let given = self.arguments(at);
        match name {
            "generate_key" => {
                let Thing::Key(kind) = self.thing_given(&given, 0, "type", 0) else {
                    return false;
                };
                let bits = self
                    .number_given(&given, 1, "bits", 0)
                    .filter(|bits| (40..=16_384).contains(bits));
                let spec = known(&kind).maybe_bits(bits);
                self.add(at, spec, KEYGEN, "PKey.generate_key".to_string(), false);
                true
            }
            "sign" | "digest" => {
                let (place, argument, function) = if name == "sign" {
                    (1, "digest", Function::Sign)
                } else {
                    (0, "digest_name", Function::Digest)
                };
                let Thing::Text(text) = self.thing_given(&given, place, argument, 0) else {
                    return false;
                };
                let hash = names::parse(self.text(text)).filter(|spec| spec.class() == Class::Hash);
                let Some(spec) = hash else {
                    return false;
                };
                let symbol = format!("{name} with {}", spec.name());
                self.add(at, spec, Some(function), symbol, false);
                true
            }
            _ => false,
        }
    }

    // ---- a key

    /// The length of a key in bytes, and whether it is made with a generator
    /// that is not for keys.
    pub(super) fn length_of_key(&mut self, part: Range<usize>, depth: u32) -> Option<u32> {
        self.key_by_random(part.clone(), 0);
        self.bytes_given(part, depth)
    }

    /// `random.randbytes(16)`, `bytes(random.getrandbits(8) for _ in
    /// range(16))` as a key, directly or by a variable.
    fn key_by_random(&mut self, part: Range<usize>, depth: u32) {
        let mut found = None;
        for at in part.start..part.end.min(part.start + 100) {
            let Some(word) = self.word(at) else {
                continue;
            };
            let field = at
                .checked_sub(1)
                .is_some_and(|sign| self.is_sign(sign, "."));
            let import = self.import_at(word, at).filter(|_| !field);
            let function = match import.map(String::as_str) {
                Some("random") => self
                    .is_sign(at + 1, ".")
                    .then(|| self.word(at + 2))
                    .flatten()
                    .unwrap_or(""),
                Some(import) => import.strip_prefix("random.").unwrap_or(""),
                None => "",
            };
            if OF_RANDOM.contains(&function) {
                found = found.or(Some((at, function.to_string())));
                continue;
            }
            // Another function: what it makes of the number is not known.
            let called = self.is_sign(at + 1, "(") && !AROUND_RANDOM.contains(&word);
            let chosen = self.is_sign(at + 1, "[");
            if (called && !(field && OF_RANDOM.contains(&word))) || chosen {
                return;
            }
        }
        if let Some((at, function)) = found {
            if self.used.insert(at) {
                let symbol = format!("random.{function}");
                self.fact(at, symbol, What::KeyByRandom("Mersenne Twister"));
            }
            return;
        }
        let from = self.next(part.start);
        if let Some(value) = self.value_of_variable(from).filter(|_| depth < 4) {
            self.key_by_random(value, depth + 1);
        }
    }

    // ---- what a call says about its work

    /// The rounds of the last find.
    pub(super) fn with_iterations(&mut self, rounds: Option<u32>) {
        let Some(rounds) = rounds else {
            return;
        };
        if let Some(find) = self.finds.last_mut().filter(|_| !self.stopped) {
            find.rounds = Some(rounds);
        }
        let word = if rounds == 1 {
            "iteration"
        } else {
            "iterations"
        };
        self.with_note(format!("{rounds} {word}"));
    }

    /// The numbers that a call gives beside its algorithm, each with its word:
    /// `n 16384, r 8, p 1`.
    pub(super) fn with_costs(
        &mut self,
        given: &[Range<usize>],
        costs: &[(&str, usize, &'static str)],
    ) {
        let mut said: Vec<String> = Vec::new();
        for (name, place, word) in costs {
            if let Some(number) = self.number_given(given, *place, name, 0) {
                said.push(format!("{word} {number}"));
            }
        }
        if !said.is_empty() {
            self.with_note(said.join(", "));
        }
    }

    pub(super) fn with_note(&mut self, note: String) {
        if let Some(find) = self.finds.last_mut().filter(|_| !self.stopped) {
            find.note = Some(match find.note.take() {
                Some(before) => format!("{before}, {note}"),
                None => note,
            });
        }
    }

    // ---- BLAKE2, and functions that take a hash

    /// BLAKE2 with the size that a call gives it.
    pub(super) fn blake2(
        &mut self,
        at: usize,
        kind: &str,
        size: &Thing,
        unit: u32,
        whole: bool,
        symbol: String,
    ) {
        self.add(at, blake2(kind, size, unit, whole), DIGEST, symbol, false);
        if !matches!(size, Thing::Number(_) | Thing::Nothing) {
            self.with_note("the size is chosen at run time".to_string());
        }
    }

    /// The size of a digest of PyNaCl: 32 bytes without one.
    fn size_of_nacl(&mut self, given: &[Range<usize>], place: usize) -> Thing {
        match self.thing_given(given, place, "digest_size", 0) {
            Thing::Nothing => Thing::Number(32),
            size => size,
        }
    }

    /// A call that takes a hash function (`HMAC-{2|digestmod}`), and the word
    /// that a variable holds it where the file does not say which one it is.
    fn keyed_with(
        &mut self,
        at: usize,
        algorithm: &str,
        given: &[Range<usize>],
        function: Option<Function>,
        symbol: String,
    ) {
        let place = algorithm
            .split_once('{')
            .and_then(|(base, rest)| Some((base, rest.strip_suffix('}')?.split_once('|')?)));
        let hash = place.map(|(base, (place, name))| {
            let place = place.parse().unwrap_or(usize::MAX);
            (base, self.thing_given(given, place, name, 0))
        });
        // `getattr(hashlib, "sha256")` is one that only the evaluator reads.
        let read = match &hash {
            Some((base, Thing::Hash(part))) => names::parse(&format!("{base}{}", part.name))
                .filter(|spec| spec.digest.is_some())
                .map(|spec| (spec, part.at)),
            _ => None,
        };
        let outcome = match read {
            Some((spec, part)) => {
                self.used.insert(part);
                Outcome::Known(spec)
            }
            None => self.fill(algorithm, given, 0),
        };
        let named = !matches!(&outcome, Outcome::Known(spec) if spec.digest.is_none());
        self.settle(at, outcome, function, symbol);
        if !named && hash.is_some_and(|(_, hash)| hash == Thing::Open) {
            self.hash_is_open();
        }
    }

    /// `getattr(hashlib, "md5")`: a function of `hashlib` by its name in a
    /// text, or by a name that a variable holds.
    pub(super) fn by_getattr(&mut self, at: usize, start: usize) -> bool {
        let given = self.arguments(at);
        let (Some(library), Some(name)) = (given.first(), given.get(1)) else {
            return false;
        };
        let Some(end) = self.closes(at + 1).filter(|_| self.is_hashlib(library)) else {
            return false;
        };
        let called = self.is_sign(end + 1, "(");
        if !called && !self.is_given(start, end) {
            return true;
        }
        let Thing::Text(text) = self.thing(name.clone(), 0) else {
            let unknown = AlgorithmSpec::unknown(AT_RUN_TIME);
            self.add(at, unknown, DIGEST, "getattr(hashlib)".to_string(), false);
            return true;
        };
        let name = self.text(text);
        if self.call_of_others(end, start, &["hashlib", name], called) {
            return true;
        }
        let full = ["hashlib".to_string(), name.to_string()];
        let Some((rule, _)) = self.rule(&full) else {
            return true;
        };
        // `getattr(hashlib, "new")` by itself names no algorithm.
        if called || !rule.algorithm.contains('{') {
            let given = if called {
                self.arguments(end)
            } else {
                Vec::new()
            };
            let outcome = self.fill(rule.algorithm, &given, 0);
            self.settle(at, outcome, rule.function, full.join("."));
        }
        true
    }

    /// Whether an argument is the module `hashlib`.
    fn is_hashlib(&self, part: &Range<usize>) -> bool {
        self.whole_import(part)
            .is_some_and(|(names, _)| names == ["hashlib"])
    }

    /// The full name of an argument that is a name of a library and nothing
    /// else, and its last token.
    pub(super) fn whole_import(&self, part: &Range<usize>) -> Option<(Vec<String>, usize)> {
        let from = self.next(part.start);
        let last = self.end_of_name(from);
        if self.next(last + 1) < part.end {
            return None;
        }
        let (words, start) = self.path(last);
        self.import_at(words.first()?, start)?;
        Some((self.full_name_at(&words, start), last))
    }

    /// `functools.partial(hashlib.new, "md5")`: a function with a part of its
    /// arguments. The others are given later.
    pub(super) fn partly_given(&mut self, at: usize) -> bool {
        let mut given = self.arguments(at);
        if given.is_empty() {
            return false;
        }
        let Some((names, last)) = self.whole_import(&given.remove(0)) else {
            return false;
        };
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let symbol = format!("functools.partial({})", names.join("."));
        match names.as_slice() {
            ["hashlib", "new"] if !given.is_empty() => {
                let outcome = self.fill("{0|name}", &given, 0);
                self.settle(at, outcome, DIGEST, symbol);
            }
            ["hashlib", kind @ ("blake2b" | "blake2s")] => {
                let size = self.thing_given(&given, 99, "digest_size", 0);
                self.blake2(at, kind, &size, 8, false, symbol);
            }
            ["hashlib", "pbkdf2_hmac"] => {
                self.keyed_with(at, OF_PBKDF2, &given, DERIVE, symbol);
                let rounds = self.number_given(&given, 3, "iterations", 0);
                self.with_iterations(rounds);
            }
            ["hmac", function @ ("new" | "HMAC" | "digest")] => {
                self.keyed_with(at, of_hmac(function), &given, TAG, symbol);
            }
            _ => return false,
        }
        self.used.insert(last);
        true
    }

    pub(super) fn fact(&mut self, at: usize, symbol: String, what: What) {
        if self.facts.len() >= super::MOST_FINDS {
            self.stopped = true;
            return;
        }
        let line = self.line(at);
        self.facts.push(Fact { line, symbol, what });
    }

    /// The only value of the variable that starts at a word.
    pub(super) fn value_of_variable(&self, from: usize) -> Option<Range<usize>> {
        let mut words = vec![self.word(from)?];
        let mut last = from;
        while words.len() < 9 && self.is_sign(last + 1, ".") {
            words.push(self.word(last + 2)?);
            last += 2;
        }
        if self.kind(last + 1) == Some(Kind::Sign) && self.is_sign(last + 1, "(") {
            return None;
        }
        self.variable(&words, from)
            .filter(|(_, used)| *used == words.len())
            .map(|(value, _)| value)
    }
}

/// The name of `hmac` with the place of its hash.
fn of_hmac(function: &str) -> &'static str {
    match function {
        "digest" => "HMAC-{2|digest}",
        _ => "HMAC-{2|digestmod}",
    }
}

const OF_PBKDF2: &str = "PBKDF2-HMAC-{0|hash_name}";

/// The names of `hashlib` for BLAKE2 say no size: it is the largest one.
pub(super) fn blake2_without_a_size(name: &str) -> Option<&'static str> {
    match name {
        "blake2b" => Some("BLAKE2b-512"),
        "blake2s" => Some("BLAKE2s-256"),
        _ => None,
    }
}

/// BLAKE2 by its kind alone.
fn one_blake2(kind: &str) -> AlgorithmSpec {
    names::blake2(kind, None).unwrap_or_else(|| known("BLAKE2"))
}

/// BLAKE2 with a size, counted in so many bits. Without one it is the largest
/// of its kind, where the call shows `whole` what it gives.
pub(super) fn blake2(kind: &str, size: &Thing, unit: u32, whole: bool) -> AlgorithmSpec {
    let spec = match size {
        Thing::Number(size) => names::blake2(kind, Some(size.saturating_mul(unit))),
        Thing::Nothing if whole => {
            blake2_without_a_size(&kind.to_ascii_lowercase()).and_then(names::parse)
        }
        _ => None,
    };
    spec.unwrap_or_else(|| one_blake2(kind))
}

fn is_hash(name: &str) -> bool {
    names::parse(name).is_some_and(|spec| functions_of(&spec) == DIGEST)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_algorithm_of_the_tables_is_read_or_kept_as_a_name() {
        let of_schemes = SCHEMES.iter().flat_map(|(_, names)| names.iter());
        let of_names = NAMES.iter().flat_map(|(_, names, _)| names.iter());
        for name in of_schemes.chain(of_names) {
            let kept = ["Cisco type 7", "MySQL 3.2.3 hash", "XSalsa20"];
            assert_eq!(names::parse(name).is_none(), kept.contains(name), "{name}");
        }
        for pair in SCHEMES.windows(2) {
            assert!(pair[0].0 < pair[1].0, "{}", pair[1].0);
        }
    }
}
