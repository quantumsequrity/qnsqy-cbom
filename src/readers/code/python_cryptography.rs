//! The package `cryptography` of Python.
//!
//! Its names, the order of its arguments and what `Fernet`, `Cobblestone` and
//! `PBES` are made of are those of release 51.0.1: the files `docs/fernet.rst`,
//! `docs/cobblestone.rst` and `docs/hazmat/primitives`, and the stubs in
//! `src/cryptography/hazmat/bindings/_rust/openssl`,
//! <https://github.com/pyca/cryptography>. The curves `SECT...` were in it up
//! to release 46.

use std::ops::Range;

use super::python::{cipher, known, or_none, Padding, Part, Scheme, Thing};
use super::{functions_of, AlgorithmSpec, Code, Function, AT_RUN_TIME};
use crate::knowledge::names;

/// The packages and modules: what stands behind them is a class, a function
/// or a constant.
const MODULES: &[&str] = &[
    "hazmat",
    "primitives",
    "decrepit",
    "asymmetric",
    "serialization",
    "twofactor",
    "ciphers",
    "base",
    "algorithms",
    "modes",
    "aead",
    "hashes",
    "hmac",
    "cmac",
    "poly1305",
    "keywrap",
    "kdf",
    "pbkdf2",
    "scrypt",
    "argon2",
    "hkdf",
    "x963kdf",
    "concatkdf",
    "kbkdf",
    "hotp",
    "totp",
    "rsa",
    "dsa",
    "dh",
    "ec",
    "padding",
    "utils",
    "x25519",
    "x448",
    "ed25519",
    "ed448",
    "mlkem",
    "mldsa",
    "hpke",
    "pkcs7",
    "pkcs12",
    "fernet",
    "cobblestone",
    "x509",
    "ocsp",
];

/// The hashes of the module `hashes`.
const HASHES: &[(&str, &str)] = &[
    ("SHA1", "SHA-1"),
    ("SHA224", "SHA-224"),
    ("SHA256", "SHA-256"),
    ("SHA384", "SHA-384"),
    ("SHA512", "SHA-512"),
    ("SHA512_224", "SHA-512/224"),
    ("SHA512_256", "SHA-512/256"),
    ("SHA3_224", "SHA3-224"),
    ("SHA3_256", "SHA3-256"),
    ("SHA3_384", "SHA3-384"),
    ("SHA3_512", "SHA3-512"),
    ("SHAKE128", "SHAKE128"),
    ("SHAKE256", "SHAKE256"),
    ("MD5", "MD5"),
    // "Only 64 is supported", and for BLAKE2s only 32.
    ("BLAKE2b", "BLAKE2b-512"),
    ("BLAKE2s", "BLAKE2s-256"),
    ("SM3", "SM3"),
];

/// The ciphers of the two modules `algorithms`.
const CIPHERS: &[(&str, &str)] = &[
    ("AES", "AES"),
    ("AES128", "AES-128"),
    ("AES256", "AES-256"),
    ("Camellia", "Camellia"),
    ("ChaCha20", "ChaCha20"),
    ("SM4", "SM4"),
    ("ARC4", "RC4"),
    ("TripleDES", "3DES"),
    ("Blowfish", "Blowfish"),
    ("CAST5", "CAST5"),
    ("SEED", "SEED"),
    ("IDEA", "IDEA"),
    ("RC2", "RC2"),
];

/// The modes of the two modules `modes`.
const MODES: &[(&str, &str)] = &[
    ("CBC", "CBC"),
    ("CTR", "CTR"),
    ("GCM", "GCM"),
    ("XTS", "XTS"),
    ("ECB", "ECB"),
    ("OFB", "OFB"),
    ("CFB", "CFB"),
    ("CFB8", "CFB8"),
];

/// The classes of the module `aead` that are AES with a mode.
const AEADS: &[(&str, &str)] = &[
    ("AESGCM", "GCM"),
    ("AESCCM", "CCM"),
    ("AESSIV", "SIV"),
    ("AESOCB3", "OCB"),
    ("AESGCMSIV", "GCM-SIV"),
];

/// The curves of the module `ec`.
const CURVES: &[&str] = &[
    "SECP192R1",
    "SECP224R1",
    "SECP256R1",
    "SECP384R1",
    "SECP521R1",
    "SECP256K1",
    "BrainpoolP224R1",
    "BrainpoolP256R1",
    "BrainpoolP320R1",
    "BrainpoolP384R1",
    "BrainpoolP512R1",
    "SECT163K1",
    "SECT163R2",
    "SECT233K1",
    "SECT233R1",
    "SECT283K1",
    "SECT283R1",
    "SECT409K1",
    "SECT409R1",
    "SECT571K1",
    "SECT571R1",
];

/// The functions that make a key out of a password or a secret: how the
/// algorithm is named with its hash, and the places of the hash and of the
/// length. An argument that is given by its name only has the place 99.
const DERIVES: &[(&str, &str, usize, usize)] = &[
    ("PBKDF2HMAC", "PBKDF2-HMAC", 0, 1),
    ("Scrypt", "scrypt", 99, 1),
    ("Argon2id", "Argon2id", 99, 99),
    ("Argon2i", "Argon2i", 99, 99),
    ("Argon2d", "Argon2d", 99, 99),
    ("HKDF", "HKDF", 0, 1),
    ("HKDFExpand", "HKDF", 0, 1),
    // No names of these are known to the model. What they rest on is named.
    ("X963KDF", "", 0, 1),
    ("ConcatKDFHash", "", 0, 1),
    ("ConcatKDFHMAC", "HMAC", 0, 1),
    ("KBKDFHMAC", "HMAC", 0, 2),
    ("KBKDFCMAC", "CMAC", 0, 2),
];

/// The key pairs that are of one kind, by the first part of the names of
/// their classes: `X25519PrivateKey`, `MLKEM768PublicKey`.
const KEYS: &[(&str, &str)] = &[
    ("X25519", "X25519"),
    ("X448", "X448"),
    ("Ed25519", "Ed25519"),
    ("Ed448", "Ed448"),
    ("MLKEM768", "ML-KEM-768"),
    ("MLKEM1024", "ML-KEM-1024"),
    ("MLDSA44", "ML-DSA-44"),
    ("MLDSA65", "ML-DSA-65"),
    ("MLDSA87", "ML-DSA-87"),
    ("MLKEM768X25519", "MLKEM768-X25519"),
    ("MLKEM1024P384", "MLKEM1024-P384"),
];

/// The constants that name algorithms by themselves: the parts of a suite of
/// HPKE (RFC 9180) and the two ways to encrypt a PKCS #12 file.
const CONSTANTS: &[(&str, &str, &[&str])] = &[
    ("KEM", "X25519", &["X25519"]),
    ("KEM", "P256", &["ECDH-P-256"]),
    ("KEM", "P384", &["ECDH-P-384"]),
    ("KEM", "P521", &["ECDH-P-521"]),
    ("KEM", "MLKEM768", &["ML-KEM-768"]),
    ("KEM", "MLKEM1024", &["ML-KEM-1024"]),
    ("KEM", "MLKEM768_X25519", &["MLKEM768-X25519"]),
    ("KEM", "MLKEM1024_P384", &["MLKEM1024-P384"]),
    ("KDF", "HKDF_SHA256", &["HKDF-SHA-256"]),
    ("KDF", "HKDF_SHA384", &["HKDF-SHA-384"]),
    ("KDF", "HKDF_SHA512", &["HKDF-SHA-512"]),
    ("KDF", "SHAKE128", &["SHAKE128"]),
    ("KDF", "SHAKE256", &["SHAKE256"]),
    ("AEAD", "AES_128_GCM", &["AES-128-GCM"]),
    ("AEAD", "AES_256_GCM", &["AES-256-GCM"]),
    ("AEAD", "CHACHA20_POLY1305", &["ChaCha20-Poly1305"]),
    (
        "PBES",
        "PBESv1SHA1And3KeyTripleDESCBC",
        &["3DES-CBC", "SHA-1"],
    ),
    (
        "PBES",
        "PBESv2SHA256AndAES256CBC",
        &["AES-256-CBC", "PBKDF2-HMAC-SHA-256"],
    ),
];

fn row(table: &[(&'static str, &'static str)], name: &str) -> Option<&'static str> {
    table
        .iter()
        .find(|(known, _)| *known == name)
        .map(|(_, read)| *read)
}

/// The module, the class or function in it, and a method of the class.
fn place<'n>(names: &[&'n str]) -> Option<(&'n str, &'n str, Option<&'n str>)> {
    let behind = names.iter().position(|name| !MODULES.contains(name))?;
    let module = names.get(behind.checked_sub(1)?)?;
    Some((module, names.get(behind)?, names.get(behind + 1).copied()))
}

impl Code<'_> {
    /// What a name of the package stands for.
    pub(super) fn thing_of_cryptography(
        &mut self,
        at: usize,
        rest: &[&str],
        arguments: Option<&[Range<usize>]>,
        depth: u32,
    ) -> Thing {
        let Some((module, item, method)) = place(rest) else {
            return Thing::Open;
        };
        let part = |name: &str| Part {
            name: name.to_string(),
            at,
        };
        let given = or_none(arguments);
        match (module, item, method) {
            ("hashes", name, None) => {
                row(HASHES, name).map_or(Thing::Open, |name| Thing::Hash(part(name)))
            }
            ("algorithms", name, None) => {
                let Some(name) = row(CIPHERS, name) else {
                    return Thing::Open;
                };
                let key = self.given(&given, 0, "key");
                let length = key.and_then(|key| self.length_of_key(key, depth + 1));
                Thing::Cipher(part(name), length)
            }
            ("modes", name, None) => {
                row(MODES, name).map_or(Thing::Open, |name| Thing::Mode(part(name)))
            }
            ("ec", name, None) if CURVES.contains(&name) => Thing::Curve(part(name)),
            // A hash that was already made of the data.
            ("utils", "Prehashed", None) => self.thing_given(&given, 0, "algorithm", depth),
            ("padding", "MGF1", None) => {
                Thing::Mask(self.thing_given(&given, 0, "algorithm", depth).hash())
            }
            ("padding", name @ ("PSS" | "OAEP" | "PKCS1v15"), None) if arguments.is_some() => {
                let mask = match self.thing_given(&given, 0, "mgf", depth) {
                    Thing::Mask(hash) => hash,
                    _ => None,
                };
                let (scheme, hash) = match name {
                    "PSS" => (Scheme::Pss, None),
                    "OAEP" => {
                        let hash = self.thing_given(&given, 1, "algorithm", depth);
                        (Scheme::Oaep, hash.hash())
                    }
                    _ => (Scheme::Old, None),
                };
                Thing::Padding(Padding {
                    at,
                    scheme,
                    hash,
                    mask,
                })
            }
            ("dsa" | "dh", "generate_parameters", None) if arguments.is_some() => {
                let (name, place) = if module == "dsa" {
                    ("DSA", 0)
                } else {
                    ("DH", 1)
                };
                let bits = self
                    .number_given(&given, place, "key_size", depth)
                    .filter(|bits| (40..=16_384).contains(bits));
                Thing::Key(bits.map_or_else(|| name.to_string(), |bits| format!("{name}-{bits}")))
            }
            ("aead", "ChaCha20Poly1305", Some("generate_key")) => Thing::Bytes(Some(32)),
            ("aead", _, Some("generate_key")) => {
                let bits = self.number_given(&given, 0, "bit_length", depth);
                Thing::Bytes(bits.map(|bits| bits / 8))
            }
            (_, name, None) if arguments.is_some() => {
                match DERIVES.iter().find(|(known, ..)| *known == name) {
                    Some((_, _, _, length)) => {
                        Thing::Derives(self.number_given(&given, *length, "length", depth))
                    }
                    None => Thing::Open,
                }
            }
            _ => Thing::Open,
        }
    }

    /// A call or a constant of the package.
    pub(super) fn call_of_cryptography(
        &mut self,
        at: usize,
        start: usize,
        rest: &[&str],
        called: bool,
    ) {
        let Some((module, item, method)) = place(rest) else {
            return;
        };
        let symbol = method.map_or_else(
            || format!("{module}.{item}"),
            |method| format!("{item}.{method}"),
        );
        if !called {
            self.constant_of_cryptography(at, start, rest, symbol);
            return;
        }
        // `utils.Prehashed(hash)` only hands the hash on.
        if module == "utils" {
            return;
        }
        let given = self.arguments(at);
        let thing = self.thing_of_cryptography(at, rest, Some(&given), 0);
        if let Thing::Padding(padding) = &thing {
            self.padding_made(padding, symbol);
            return;
        }
        if let Some(spec) = spec_of(&thing) {
            let function = functions_of(&spec);
            self.made(at, spec, function, symbol);
            return;
        }
        match (module, item, method) {
            ("ciphers" | "base", "Cipher", None) => {
                let algorithm = self.thing_given(&given, 0, "algorithm", 0);
                let mode = match self.thing_given(&given, 1, "mode", 0) {
                    Thing::Mode(part) => Some(part.name),
                    _ => None,
                };
                let spec = if let Thing::Cipher(part, key) = algorithm {
                    self.used.insert(part.at);
                    cipher(&part.name, key, mode.as_deref())
                } else {
                    AlgorithmSpec::unknown(AT_RUN_TIME)
                };
                self.add(at, spec, None, symbol, false);
            }
            ("aead", name, None | Some("generate_key")) => {
                let length = if method.is_some() {
                    let bits = self.number_given(&given, 0, "bit_length", 0);
                    bits.map(|bits| bits / 8)
                } else {
                    self.given(&given, 0, "key")
                        .and_then(|key| self.length_of_key(key, 0))
                };
                let spec = match row(AEADS, name) {
                    Some(mode) => cipher("AES", length, Some(mode)),
                    None if name == "ChaCha20Poly1305" => known("ChaCha20-Poly1305"),
                    None => return,
                };
                self.add(at, spec, method.map(|_| Function::Keygen), symbol, false);
            }
            // Both are made of other algorithms, which is what is reported.
            ("fernet", "Fernet" | "MultiFernet", None | Some("generate_key")) => {
                let makes = method.map(|_| Function::Keygen);
                self.add(at, known("AES-128-CBC"), makes, symbol.clone(), false);
                let tags = makes.or(Some(Function::Tag));
                self.add(at, known("HMAC-SHA-256"), tags, symbol, false);
            }
            ("cobblestone", name, None | Some("generate_key")) => {
                let cipher = match name {
                    "Cobblestone128Encryptor" | "Cobblestone128Decryptor" => "AES-128-GCM",
                    "Cobblestone256Encryptor" | "Cobblestone256Decryptor" => "AES-256-GCM",
                    _ => return,
                };
                let makes = method.map(|_| Function::Keygen);
                self.add(at, known(cipher), makes, symbol.clone(), false);
                let derives = Some(Function::Keyderive);
                self.add(at, known("SHA-512"), derives, symbol, false);
            }
            ("hashes", "Hash" | "XOFHash", None) => {
                let hash = self.thing_given(&given, 0, "algorithm", 0);
                self.with_hash(at, "", hash, Function::Digest, symbol);
            }
            ("hmac", "HMAC", None) => {
                let hash = self.thing_given(&given, 1, "algorithm", 0);
                self.with_hash(at, "HMAC", hash, Function::Tag, symbol);
            }
            // HMAC with a counter (RFC 4226) or the time (RFC 6238).
            ("hotp", "HOTP", None) | ("totp", "TOTP", None) => {
                let hash = self.thing_given(&given, 2, "algorithm", 0);
                self.with_hash(at, "HMAC", hash, Function::Tag, symbol);
            }
            ("cmac", "CMAC", None) => {
                let block = self.thing_given(&given, 0, "algorithm", 0);
                self.with_cipher(at, block, Function::Tag, symbol);
            }
            ("poly1305", "Poly1305", None | Some("generate_tag" | "verify_tag")) => {
                self.add(at, known("Poly1305"), Some(Function::Tag), symbol, false);
            }
            ("keywrap", name, None) => {
                let (mode, function) = match name {
                    "aes_key_wrap" => ("KW", Function::Encrypt),
                    "aes_key_unwrap" => ("KW", Function::Decrypt),
                    "aes_key_wrap_with_padding" => ("KWP", Function::Encrypt),
                    "aes_key_unwrap_with_padding" => ("KWP", Function::Decrypt),
                    _ => return,
                };
                let key = self.given(&given, 0, "wrapping_key");
                let length = key.and_then(|key| self.length_of_key(key, 0));
                let spec = cipher("AES", length, Some(mode));
                self.add(at, spec, Some(function), symbol, false);
            }
            ("hkdf", "HKDF", Some("extract")) => {
                let hash = self.thing_given(&given, 0, "algorithm", 0);
                self.with_hash(at, "HKDF", hash, Function::Keyderive, symbol);
            }
            (_, name, None) if DERIVES.iter().any(|(known, ..)| *known == name) => {
                self.derived_with(at, name, &given, symbol);
            }
            ("rsa" | "dsa" | "dh", ..) => {
                self.old_key_pair(at, (module, item, method), &given, symbol)
            }
            ("ec", ..) => self.curve_in_use(at, (item, method), &given, symbol),
            (module, class, Some(method)) => {
                let function = match method {
                    "generate" => Some(Function::Keygen),
                    "from_private_bytes" | "from_public_bytes" | "from_seed_bytes" => None,
                    _ => return,
                };
                if let Some(name) = of_keys(module, class) {
                    self.add(at, known(name), function, symbol, false);
                }
            }
            _ => {}
        }
    }

    /// A class or a constant that is not called.
    fn constant_of_cryptography(&mut self, at: usize, start: usize, rest: &[&str], symbol: String) {
        let constant = place(rest).and_then(|(_, class, name)| {
            CONSTANTS
                .iter()
                .find(|(known, constant, _)| *known == class && Some(*constant) == name)
        });
        if let Some((_, _, algorithms)) = constant {
            if self.is_given(start, at) {
                for name in *algorithms {
                    let spec = known(name);
                    let function = match spec.class() {
                        crate::model::Class::Hash => Some(Function::Keyderive),
                        _ => functions_of(&spec),
                    };
                    self.add(at, spec, function, symbol.clone(), false);
                }
            }
            return;
        }
        // `ec.SECP256R1` without brackets, `{"sha1": hashes.SHA1}`, and a class
        // for keys that is called later: `{"x25519": x25519.X25519PrivateKey}`
        let thing = self.thing_of_cryptography(at, rest, None, 0);
        let of_keys = || match place(rest) {
            Some((module, class, None)) => of_keys(module, class).map(known),
            _ => None,
        };
        let spec = spec_of(&thing).or_else(of_keys);
        if let Some(spec) = spec.filter(|_| self.is_given(start, at)) {
            let function = functions_of(&spec);
            self.made(at, spec, function, symbol);
        }
    }

    /// A padding of RSA, which another call takes. Its own hashes are part of
    /// it: they are not reported beside it.
    fn padding_made(&mut self, padding: &Padding, symbol: String) {
        let (name, _) = name_of_padding(padding, None, None);
        if let Some(hash) = &padding.hash {
            self.used.insert(hash.at);
            self.take_mask(padding, &hash.name);
        }
        self.made(padding.at, known(&name), None, symbol);
    }

    /// The hash of the mask function is said with the padding where it is the
    /// same as that of the padding. Another one stays an entry of its own.
    fn take_mask(&mut self, padding: &Padding, hash: &str) {
        if let Some(mask) = padding.mask.as_ref().filter(|mask| mask.name == hash) {
            self.used.insert(mask.at);
        }
    }

    /// `key.sign(data, padding.PSS(...), hashes.SHA256())` and its like: what
    /// key it is does not matter, the arguments name the scheme. And
    /// `builder.sign(key, hashes.SHA256())`, which names the hash alone.
    pub(super) fn method_with_a_padding(&mut self, at: usize, name: &str) -> bool {
        let function = match name {
            "sign" | "add_signer" => Function::Sign,
            "verify" | "recover_data_from_signature" => Function::Verify,
            "encrypt" => Function::Encrypt,
            "decrypt" => Function::Decrypt,
            "fingerprint" => Function::Digest,
            _ => return false,
        };
        if !self.uses_cryptography() {
            return false;
        }
        let arguments = self.arguments(at);
        let mut padding = None;
        let mut hash = None;
        for part in arguments.iter().take(8) {
            match self.thing(self.without_name(part), 1) {
                Thing::Padding(found) => padding = padding.or(Some(found)),
                Thing::Hash(found) => hash = hash.or(Some(found)),
                _ => {}
            }
        }
        let spec = match (&padding, &hash) {
            (Some(padding), hash) => {
                let (name, with_hash) = name_of_padding(padding, hash.as_ref(), Some(function));
                self.used.insert(padding.at);
                if let Some(own) = &padding.hash {
                    self.used.insert(own.at);
                    self.take_mask(padding, &own.name);
                } else if let Some(hash) = hash.as_ref().filter(|_| with_hash) {
                    self.used.insert(hash.at);
                    self.take_mask(padding, &hash.name);
                }
                known(&name)
            }
            (None, Some(hash)) => {
                self.used.insert(hash.at);
                known(&hash.name)
            }
            (None, None) => return false,
        };
        let symbol = format!("{name} with {}", spec.name());
        self.add(at, spec, Some(function), symbol, false);
        true
    }

    /// A call that takes a hash: `HMAC-SHA-256`, or the hash alone.
    fn with_hash(
        &mut self,
        at: usize,
        base: &str,
        hash: Thing,
        function: Function,
        symbol: String,
    ) {
        let open = !base.is_empty() && hash == Thing::Open;
        let spec = match (base, hash) {
            ("", Thing::Hash(part)) => {
                self.used.insert(part.at);
                known(&part.name)
            }
            ("", _) => AlgorithmSpec::unknown(AT_RUN_TIME),
            (base, Thing::Hash(part)) => match names::parse(&format!("{base}-{}", part.name)) {
                Some(spec) => {
                    self.used.insert(part.at);
                    spec
                }
                // The hash stays an entry of its own.
                None => known(base),
            },
            (base, _) => known(base.trim_end_matches("-HMAC")),
        };
        self.add(at, spec, Some(function), symbol, false);
        if open {
            self.hash_is_open();
        }
    }

    /// CMAC with a block cipher.
    fn with_cipher(&mut self, at: usize, block: Thing, function: Function, symbol: String) {
        let spec = match block {
            Thing::Cipher(part, key) => {
                let name = cipher(&part.name, key, None).name();
                match names::parse(&format!("{name}-CMAC")) {
                    Some(spec) => {
                        self.used.insert(part.at);
                        spec
                    }
                    None => known("CMAC"),
                }
            }
            _ => known("CMAC"),
        };
        self.add(at, spec, Some(function), symbol, false);
    }

    /// A function that makes a key out of a password or a secret.
    fn derived_with(&mut self, at: usize, name: &str, given: &[Range<usize>], symbol: String) {
        let Some((_, base, hash, _)) = DERIVES.iter().find(|(known, ..)| *known == name) else {
            return;
        };
        let function = Function::Keyderive;
        // The page "Key derivation functions": `PBKDF2HMAC(algorithm, length,
        // salt, iterations)`, `Scrypt(salt, length, n, r, p)`, `Argon2id(*,
        // salt, length, iterations, lanes, memory_cost, ...)`, the memory "in
        // kibibytes".
        match *base {
            "scrypt" => {
                self.add(at, known(base), Some(function), symbol, false);
                self.with_costs(given, &[("n", 2, "n"), ("r", 3, "r"), ("p", 4, "p")]);
            }
            "Argon2id" | "Argon2i" | "Argon2d" => {
                self.add(at, known(base), Some(function), symbol, false);
                self.with_costs(
                    given,
                    &[
                        ("iterations", 99, "passes"),
                        ("memory_cost", 99, "KiB"),
                        ("lanes", 99, "lanes"),
                    ],
                );
            }
            "CMAC" => {
                let block = self.thing_given(given, *hash, "algorithm", 0);
                self.with_cipher(at, block, function, symbol);
            }
            base => {
                let hash = self.thing_given(given, *hash, "algorithm", 0);
                self.with_hash(at, base, hash, function, symbol);
                if name == "PBKDF2HMAC" {
                    let rounds = self.number_given(given, 3, "iterations", 0);
                    self.with_iterations(rounds);
                }
            }
        }
    }

    /// RSA, DSA and Diffie-Hellman.
    fn old_key_pair(
        &mut self,
        at: usize,
        (module, item, method): (&str, &str, Option<&str>),
        given: &[Range<usize>],
        symbol: String,
    ) {
        if method.is_some() {
            return;
        }
        let (name, size) = match (module, item) {
            ("rsa", "generate_private_key") => ("RSA", Some(1)),
            ("rsa", "RSAPublicNumbers" | "RSAPrivateNumbers") => ("RSA", None),
            ("dsa", "generate_private_key" | "generate_parameters") => ("DSA", Some(0)),
            ("dsa", "DSAPublicNumbers" | "DSAPrivateNumbers" | "DSAParameterNumbers") => {
                ("DSA", None)
            }
            ("dh", "generate_parameters") => ("DH", Some(1)),
            ("dh", "DHPublicNumbers" | "DHPrivateNumbers" | "DHParameterNumbers") => ("DH", None),
            _ => return,
        };
        let bits = size
            .and_then(|place| self.number_given(given, place, "key_size", 0))
            .filter(|bits| (40..=16_384).contains(bits));
        let function = size.map(|_| Function::Keygen);
        self.add(at, known(name).maybe_bits(bits), function, symbol, false);
    }

    /// The module `ec`: a key on a curve, a signature, an agreement.
    fn curve_in_use(
        &mut self,
        at: usize,
        (item, method): (&str, Option<&str>),
        given: &[Range<usize>],
        symbol: String,
    ) {
        let (place, function) = match (item, method) {
            ("generate_private_key", None) => (0, Some(Function::Keygen)),
            ("derive_private_key", None) => (1, None),
            ("EllipticCurvePublicNumbers", None) => (2, None),
            (
                "EllipticCurvePublicKey" | "EllipticCurvePublicNumbers",
                Some("from_encoded_point"),
            ) => (0, None),
            ("ECDSA", None) => {
                let function = match self.given_to(at) {
                    Some("sign") => Function::Sign,
                    Some("verify") => Function::Verify,
                    _ => Function::Other,
                };
                let hash = self.thing_given(given, 0, "algorithm", 0);
                let spec = match hash {
                    Thing::Hash(part) => match names::parse(&format!("ECDSA-{}", part.name)) {
                        Some(spec) => {
                            self.used.insert(part.at);
                            spec
                        }
                        None => known("ECDSA"),
                    },
                    _ => known("ECDSA"),
                };
                let function = Some(function).filter(|function| *function != Function::Other);
                self.add(at, spec, function, symbol, false);
                return;
            }
            ("ECDH", None) => {
                self.add(at, known("ECDH"), None, symbol, false);
                return;
            }
            _ => return,
        };
        let spec = match self.thing_given(given, place, "curve", 0) {
            Thing::Curve(part) => {
                self.used.insert(part.at);
                known(&format!("EC-{}", part.name))
            }
            _ => known("EC"),
        };
        self.add(at, spec, function, symbol, false);
    }
}

/// What an object that is made for another call says by itself. A mode says
/// nothing without its cipher.
/// The algorithm of a class for keys, `Ed25519PrivateKey` in `ed25519`.
fn of_keys(module: &str, class: &str) -> Option<&'static str> {
    let modules = [
        "x25519", "x448", "ed25519", "ed448", "mlkem", "mldsa", "hpke",
    ];
    let name = class
        .strip_suffix("PrivateKey")
        .or_else(|| class.strip_suffix("PublicKey"))
        .filter(|_| modules.contains(&module))?;
    row(KEYS, name)
}

fn spec_of(thing: &Thing) -> Option<AlgorithmSpec> {
    match thing {
        Thing::Hash(part) => Some(known(&part.name)),
        Thing::Cipher(part, key) => Some(cipher(&part.name, *key, None)),
        Thing::Curve(part) => Some(known(&format!("EC-{}", part.name))),
        _ => None,
    }
}

/// The name of a padding, and whether the hash that was given beside it is in
/// the name.
fn name_of_padding(
    padding: &Padding,
    hash: Option<&Part>,
    function: Option<Function>,
) -> (String, bool) {
    let (base, hash, taken) = match (padding.scheme, function) {
        (Scheme::Oaep, _) => ("RSA-OAEP", padding.hash.as_ref(), false),
        (Scheme::Pss, _) => ("RSA-PSS", hash, true),
        (Scheme::Old, Some(Function::Encrypt | Function::Decrypt)) => {
            ("RSAES-PKCS1-v1_5", None, false)
        }
        (Scheme::Old, Some(_)) => ("RSASSA-PKCS1-v1_5", hash, true),
        (Scheme::Old, None) => ("RSA-PKCS1-v1_5", None, false),
    };
    match hash {
        Some(hash) if names::parse(&format!("{base}-{}", hash.name)).is_some() => {
            (format!("{base}-{}", hash.name), taken)
        }
        // `RSA-OAEP` alone is the name that JOSE gives to OAEP with SHA-1.
        _ if base == "RSA-OAEP" => ("RSAES-OAEP".to_string(), false),
        _ => (base.to_string(), false),
    }
}
