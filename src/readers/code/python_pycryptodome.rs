//! PyCryptodome, the packages `Crypto` and `Cryptodome` of Python, and the
//! older PyCrypto, which had the first of these names.
//!
//! The names, the order of arguments and what a call does without an argument
//! are those of release 4.8.0: the files in `lib/Crypto`,
//! <https://github.com/Legrandin/pycryptodome>.

use std::ops::Range;

use super::python::{cipher, known, or_none, Part, Thing};
use super::python_more::blake2;
use super::split::Kind;
use super::{AlgorithmSpec, Code, Function, AT_RUN_TIME};
use crate::knowledge::names;
use crate::model::{Family, Mode};

/// The modules of `Crypto.Hash` that are hash functions, and those of its
/// functions that are made of one.
const HASHES: &[(&str, &str)] = &[
    ("MD2", "MD2"),
    ("MD4", "MD4"),
    ("MD5", "MD5"),
    ("SHA", "SHA-1"),
    ("SHA1", "SHA-1"),
    ("SHA224", "SHA-224"),
    ("SHA256", "SHA-256"),
    ("SHA384", "SHA-384"),
    ("SHA512", "SHA-512"),
    ("SHA3_224", "SHA3-224"),
    ("SHA3_256", "SHA3-256"),
    ("SHA3_384", "SHA3-384"),
    ("SHA3_512", "SHA3-512"),
    ("SHAKE128", "SHAKE128"),
    ("SHAKE256", "SHAKE256"),
    ("RIPEMD", "RIPEMD-160"),
    ("RIPEMD160", "RIPEMD-160"),
    // 64 and 32 bytes where nothing else is given.
    ("BLAKE2b", "BLAKE2b-512"),
    ("BLAKE2s", "BLAKE2s-256"),
    ("keccak", "Keccak"),
    ("KangarooTwelve", "KangarooTwelve"),
    ("TurboSHAKE128", "TurboSHAKE128"),
    ("TurboSHAKE256", "TurboSHAKE256"),
    ("cSHAKE128", "cSHAKE128"),
    ("cSHAKE256", "cSHAKE256"),
    ("TupleHash128", "TupleHash128"),
    ("TupleHash256", "TupleHash256"),
    ("AsconHash256", "Ascon-Hash256"),
    ("AsconXOF128", "Ascon-XOF128"),
    ("AsconCXOF128", "Ascon-CXOF128"),
];

/// The modules of `Crypto.Cipher` that are ciphers.
const CIPHERS: &[(&str, &str)] = &[
    ("AES", "AES"),
    ("DES", "DES"),
    ("DES3", "3DES"),
    ("ARC2", "RC2"),
    ("ARC4", "RC4"),
    ("Blowfish", "Blowfish"),
    ("_EKSBlowfish", "Blowfish"),
    ("CAST", "CAST5"),
    ("ChaCha20", "ChaCha20"),
    ("ChaCha20_Poly1305", "ChaCha20-Poly1305"),
    ("Salsa20", "Salsa20"),
    ("AEGIS", "AEGIS"),
    ("Ascon", "Ascon-AEAD128"),
];

/// The modes, by their constants and by their numbers (`AES.py`). The mode of
/// OpenPGP is a form of CFB of its own: the model has no name for it.
const MODES: &[(&str, u32, &str)] = &[
    ("MODE_ECB", 1, "ECB"),
    ("MODE_CBC", 2, "CBC"),
    ("MODE_CFB", 3, "CFB"),
    ("MODE_OFB", 5, "OFB"),
    ("MODE_CTR", 6, "CTR"),
    ("MODE_CCM", 8, "CCM"),
    ("MODE_EAX", 9, "EAX"),
    ("MODE_SIV", 10, "SIV"),
    ("MODE_GCM", 11, "GCM"),
    ("MODE_OCB", 12, "OCB"),
    ("MODE_KW", 13, "KW"),
    ("MODE_KWP", 14, "KWP"),
    ("MODE_GCM_SIV", 15, "GCM-SIV"),
    ("MODE_XTS", 16, "XTS"),
];

/// The names of the curves (`_point.py`).
const CURVES: &[(&str, &[&str])] = &[
    (
        "P-192",
        &[
            "p192",
            "NIST P-192",
            "P-192",
            "prime192v1",
            "secp192r1",
            "nistp192",
        ],
    ),
    (
        "P-224",
        &[
            "p224",
            "NIST P-224",
            "P-224",
            "prime224v1",
            "secp224r1",
            "nistp224",
        ],
    ),
    (
        "P-256",
        &[
            "p256",
            "NIST P-256",
            "P-256",
            "prime256v1",
            "secp256r1",
            "nistp256",
        ],
    ),
    (
        "P-384",
        &[
            "p384",
            "NIST P-384",
            "P-384",
            "prime384v1",
            "secp384r1",
            "nistp384",
        ],
    ),
    (
        "P-521",
        &[
            "p521",
            "NIST P-521",
            "P-521",
            "prime521v1",
            "secp521r1",
            "nistp521",
        ],
    ),
    ("secp256k1", &["secp256k1", "k256", "K-256", "bitcoin"]),
    ("Ed25519", &["ed25519", "Ed25519"]),
    ("Ed448", &["ed448", "Ed448"]),
    ("Curve25519", &["curve25519", "Curve25519", "X25519"]),
    ("Curve448", &["curve448", "Curve448", "X448"]),
];

fn row(table: &[(&'static str, &'static str)], name: &str) -> Option<&'static str> {
    table
        .iter()
        .find(|(known, _)| *known == name)
        .map(|(_, read)| *read)
}

/// The algorithm of a set of parameters by its constant: `ML_KEM_768`,
/// `SLH_DSA_SHA2_128s`, `MLKEM768_X25519`.
fn set_of_parameters(module: &str, name: &str) -> Option<String> {
    if !matches!(module, "MLKEM" | "MLDSA" | "SLHDSA" | "Hybrid") {
        return None;
    }
    let name = name.trim_end_matches("_DRAFT").replace('_', "-");
    names::parse(&name).map(|_| name)
}

impl Code<'_> {
    /// What a name of these packages stands for.
    pub(super) fn thing_of_pycryptodome(
        &mut self,
        at: usize,
        rest: &[&str],
        arguments: Option<&[Range<usize>]>,
        depth: u32,
    ) -> Thing {
        let part = |name: &str| Part {
            name: name.to_string(),
            at,
        };
        let given = or_none(arguments);
        match (rest, arguments.is_some()) {
            // A module stands for its algorithm: `digestmod=SHA256`.
            (["Hash", module], false) => {
                row(HASHES, module).map_or(Thing::Open, |name| Thing::Hash(part(name)))
            }
            (["Hash", kind @ ("BLAKE2b" | "BLAKE2s"), "new"], true) => {
                let (size, unit) = self.size_of_blake2(&given, depth);
                let spec = blake2(kind, &size, unit, true);
                Thing::Hash(part(&spec.name()))
            }
            (["Hash", module, "new"], true) => {
                let name = self.hash_of_module(module, &given, depth);
                name.map_or(Thing::Open, |name| Thing::Hash(part(name)))
            }
            (["Cipher", module], false) => {
                row(CIPHERS, module).map_or(Thing::Open, |name| Thing::Cipher(part(name), None))
            }
            (["Cipher", _, mode], false) => MODES
                .iter()
                .find(|(known, ..)| known == mode)
                .map_or(Thing::Open, |(.., name)| Thing::Mode(part(name))),
            (["PublicKey", module, name], false)
            | (["PublicKey", module, "ParamSet", name], false) => set_of_parameters(module, name)
                .map_or(Thing::Open, |name| Thing::Curve(part(&name))),
            (["PublicKey", module, function], true) => {
                match self.key_of_pycryptodome(module, function, &given, depth) {
                    Some((name, _)) => Thing::Key(name),
                    None => Thing::Open,
                }
            }
            (["Protocol", "DH", function], true) => {
                key_by_import(function).map_or(Thing::Open, |name| Thing::Key(name.to_string()))
            }
            (["Random", "get_random_bytes"], true) => {
                Thing::Bytes(self.number_given(&given, 0, "n", depth))
            }
            (["Random", "new"], true) => Thing::Random,
            (["Protocol", "KDF", "PBKDF1"], true) => {
                Thing::Bytes(self.number_given(&given, 2, "dkLen", depth))
            }
            (["Protocol", "KDF", "PBKDF2"], true) => {
                match self.thing_given(&given, 2, "dkLen", depth) {
                    Thing::Number(length) => Thing::Bytes(Some(length)),
                    Thing::Nothing => Thing::Bytes(Some(16)),
                    _ => Thing::Bytes(None),
                }
            }
            // With one key asked for, it is bytes and no list of them.
            (["Protocol", "KDF", name @ ("HKDF" | "scrypt")], true) => {
                let (place, count) = if *name == "HKDF" {
                    (1, self.thing_given(&given, 4, "num_keys", depth))
                } else {
                    (2, self.thing_given(&given, 6, "num_keys", depth))
                };
                match count {
                    Thing::Nothing | Thing::Number(1) => {
                        Thing::Bytes(self.number_given(&given, place, "key_len", depth))
                    }
                    _ => Thing::Open,
                }
            }
            _ => Thing::Open,
        }
    }

    /// The name of a hash by its module: SHA-512 can be cut to 224 or 256
    /// bits.
    fn hash_of_module(
        &mut self,
        module: &str,
        given: &[Range<usize>],
        depth: u32,
    ) -> Option<&'static str> {
        let name = row(HASHES, module)?;
        if module == "SHA512" {
            if let Thing::Text(at) = self.thing_given(given, 1, "truncate", depth) {
                return match self.text(at) {
                    "224" => Some("SHA-512/224"),
                    "256" => Some("SHA-512/256"),
                    _ => Some(name),
                };
            }
        }
        Some(name)
    }

    /// The key pair that a function of `Crypto.PublicKey` gives, and whether
    /// it makes a new one.
    fn key_of_pycryptodome(
        &mut self,
        module: &str,
        function: &str,
        given: &[Range<usize>],
        depth: u32,
    ) -> Option<(String, bool)> {
        let makes = match function {
            "generate" => true,
            "import_key" | "importKey" | "construct" => false,
            _ => return None,
        };
        let name = match module {
            "RSA" | "DSA" | "ElGamal" => {
                let bits = if makes {
                    self.number_given(given, 0, "bits", depth)
                        .filter(|bits| (40..=16_384).contains(bits))
                } else {
                    None
                };
                bits.map_or_else(|| module.to_string(), |bits| format!("{module}-{bits}"))
            }
            "ECC" => match self.thing_given(given, 99, "curve", depth) {
                Thing::Text(at) if function != "import_key" => {
                    let text = self.text(at);
                    CURVES
                        .iter()
                        .find(|(_, names)| names.contains(&text))
                        .map_or_else(|| "EC".to_string(), |(name, _)| format!("EC-{name}"))
                }
                _ => "EC".to_string(),
            },
            "MLKEM" | "MLDSA" | "SLHDSA" | "Hybrid" => {
                match (self.thing_given(given, 99, "param_set", depth), module) {
                    (Thing::Curve(part), _) => part.name,
                    (_, "MLKEM") => "ML-KEM".to_string(),
                    (_, "MLDSA") => "ML-DSA".to_string(),
                    (_, "SLHDSA") => "SLH-DSA".to_string(),
                    _ => return None,
                }
            }
            _ => return None,
        };
        Some((name, makes))
    }

    /// A call of these packages, or a constant of them.
    pub(super) fn call_of_pycryptodome(
        &mut self,
        at: usize,
        start: usize,
        rest: &[&str],
        called: bool,
    ) {
        let symbol = rest.join(".");
        if !called {
            if let ["Protocol", "HPKE", "AEAD", name] = rest {
                let name = match *name {
                    "AES128_GCM" => "AES-128-GCM",
                    "AES256_GCM" => "AES-256-GCM",
                    "CHACHA20_POLY1305" => "ChaCha20-Poly1305",
                    _ => return,
                };
                if self.is_given(start, at) {
                    self.add(at, known(name), None, symbol, false);
                }
                return;
            }
            // `digest = SHA1`: the module stands for its algorithm.
            let row = match rest {
                ["Hash", module] => row(HASHES, module).map(|name| (name, Some(Function::Digest))),
                ["Cipher", module] => row(CIPHERS, module).map(|name| (name, None)),
                _ => None,
            };
            if let Some((name, function)) = row.filter(|_| self.is_given(start, at)) {
                self.made(at, known(name), function, symbol);
            }
            return;
        }
        let given = self.arguments(at);
        match rest {
            ["Cipher", module, "new"] => self.cipher_of_pycryptodome(at, module, &given, symbol),
            ["Hash", module, "new"] => self.hash_of_pycryptodome(at, module, &given, symbol),
            ["PublicKey", module, function] => {
                if let Some((name, makes)) = self.key_of_pycryptodome(module, function, &given, 0) {
                    let makes = makes.then_some(Function::Keygen);
                    self.add(at, known(&name), makes, symbol, false);
                }
            }
            ["Protocol", "KDF", name] => self.kdf_of_pycryptodome(at, name, &given, symbol),
            ["Protocol", "DH", "key_agreement"] => {
                let mut name = "ECDH".to_string();
                for key in ["static_priv", "eph_priv", "static_pub", "eph_pub"] {
                    if let Thing::Key(key) = self.thing_given(&given, 99, key, 0) {
                        if let Some(agrees) = agreement(&key) {
                            name = agrees;
                            break;
                        }
                    }
                }
                self.add(at, known(&name), None, symbol, false);
            }
            ["Protocol", "DH", function] => {
                if let Some(name) = key_by_import(function) {
                    self.add(at, known(name), None, symbol, false);
                }
            }
            ["Protocol", "HPKE", "new"] => {
                let key = self.thing_given(&given, 99, "receiver_key", 0);
                if let Thing::Key(key) = key {
                    let name = agreement(&key).or_else(|| {
                        (key.starts_with("ML-KEM") || key.starts_with("MLKEM")).then_some(key)
                    });
                    if let Some(name) = name {
                        self.add(at, known(&name), None, symbol, false);
                    }
                }
            }
            ["Signature", module, "new"] => {
                self.signature_of_pycryptodome(at, start, module, &given, symbol);
            }
            _ => {}
        }
    }

    /// A module that a call takes is a part of what the call makes. An object
    /// of it, `SHA256.new()`, is a call of its own.
    fn takes_part(&mut self, part: &Part) {
        if !self.is_sign(part.at + 1, "(") {
            self.used.insert(part.at);
        }
    }

    fn cipher_of_pycryptodome(
        &mut self,
        at: usize,
        module: &str,
        given: &[Range<usize>],
        symbol: String,
    ) {
        let spec = match module {
            // The older module takes SHA-1 where no hash is given, the newer
            // one takes none without it.
            "PKCS1_OAEP" | "oaep" => {
                let hash = if module == "oaep" {
                    self.thing_given(given, 99, "hashmod", 0)
                } else {
                    self.thing_given(given, 1, "hashAlgo", 0)
                };
                let name = match hash {
                    Thing::Hash(part) => {
                        self.takes_part(&part);
                        format!("RSA-OAEP-{}", part.name)
                    }
                    Thing::Nothing if module == "PKCS1_OAEP" => "RSA-OAEP-SHA-1".to_string(),
                    _ => "RSAES-OAEP".to_string(),
                };
                names::parse(&name).unwrap_or_else(|| known("RSAES-OAEP"))
            }
            "PKCS1_v1_5" => known("RSAES-PKCS1-v1_5"),
            module => {
                let Some(name) = row(CIPHERS, module) else {
                    return;
                };
                let key = self.given(given, 0, "key");
                let length = key.and_then(|key| self.length_of_key(key, 0));
                let mode = match self.thing_given(given, 1, "mode", 0) {
                    Thing::Mode(part) => Some(part.name),
                    Thing::Number(number) => MODES
                        .iter()
                        .find(|(_, known, _)| *known == number)
                        .map(|(.., name)| (*name).to_string()),
                    _ => None,
                };
                let mut spec = cipher(name, length, mode.as_deref());
                if spec.mode == Some(Mode::Cfb) {
                    // `_mode_cfb.py`: "The number of bit the plaintext and
                    // ciphertext are segmented in. If not present, the default
                    // is 8." A segment that is not known here leaves the mode
                    // open.
                    let block = if spec.family == Family::Aes { 128 } else { 64 };
                    spec.mode = match self.thing_given(given, 99, "segment_size", 0) {
                        Thing::Nothing => Some(Mode::Cfb8),
                        Thing::Number(bits) => Mode::cfb_with(bits, block),
                        _ => None,
                    };
                }
                spec
            }
        };
        self.add(at, spec, None, symbol, false);
    }

    fn hash_of_pycryptodome(
        &mut self,
        at: usize,
        module: &str,
        given: &[Range<usize>],
        symbol: String,
    ) {
        let tag = Some(Function::Tag);
        let mut open = false;
        let (spec, function) = match module {
            "BLAKE2b" | "BLAKE2s" => {
                let (size, unit) = self.size_of_blake2(given, 0);
                self.blake2(at, module, &size, unit, true, symbol);
                return;
            }
            "HMAC" => {
                let hash = self.thing_given(given, 2, "digestmod", 0);
                open = hash == Thing::Open;
                let name = match hash {
                    Thing::Hash(part) => {
                        self.takes_part(&part);
                        format!("HMAC-{}", part.name)
                    }
                    Thing::Nothing => "HMAC-MD5".to_string(),
                    _ => "HMAC".to_string(),
                };
                (names::parse(&name).unwrap_or_else(|| known("HMAC")), tag)
            }
            "CMAC" => {
                let key = self.given(given, 0, "key");
                let length = key.and_then(|key| self.length_of_key(key, 0));
                let name = match self.thing_given(given, 2, "ciphermod", 0) {
                    Thing::Cipher(part, _) => {
                        self.takes_part(&part);
                        format!("{}-CMAC", cipher(&part.name, length, None).name())
                    }
                    _ => "CMAC".to_string(),
                };
                (names::parse(&name).unwrap_or_else(|| known("CMAC")), tag)
            }
            "Poly1305" | "KMAC128" | "KMAC256" => (known(module), tag),
            module => {
                let Some(name) = self.hash_of_module(module, given, 0) else {
                    return;
                };
                (known(name), Some(Function::Digest))
            }
        };
        self.add(at, spec, function, symbol, false);
        if open {
            self.hash_is_open();
        }
    }

    /// The size that `BLAKE2b.new` is given, and how many bits its number
    /// counts.
    fn size_of_blake2(&mut self, given: &[Range<usize>], depth: u32) -> (Thing, u32) {
        match self.thing_given(given, 99, "digest_bits", depth) {
            Thing::Nothing => (self.thing_given(given, 99, "digest_bytes", depth), 8),
            bits => (bits, 1),
        }
    }

    fn kdf_of_pycryptodome(
        &mut self,
        at: usize,
        name: &str,
        given: &[Range<usize>],
        symbol: String,
    ) {
        let mut own = false;
        let mut missing = false;
        let (base, hash) = match name {
            "PBKDF1" => ("PBKDF1", self.thing_given(given, 4, "hashAlgo", 0)),
            "PBKDF2" => {
                let hash = self.thing_given(given, 5, "hmac_hash_module", 0);
                let other = self.thing_given(given, 4, "prf", 0);
                // With a function of the program's own, the hash is in there.
                let hash = if hash == Thing::Nothing && other != Thing::Nothing {
                    own = true;
                    Thing::Open
                } else {
                    hash
                };
                ("PBKDF2-HMAC", hash)
            }
            "HKDF" => match self.thing_given(given, 3, "hashmod", 0) {
                Thing::Nothing => {
                    missing = true;
                    ("HKDF", Thing::Open)
                }
                hash => ("HKDF", hash),
            },
            "scrypt" | "bcrypt" | "bcrypt_check" => {
                let checks = name == "bcrypt_check";
                let name = name.trim_end_matches("_check");
                self.add(at, known(name), Some(Function::Keyderive), symbol, false);
                match (name, checks) {
                    ("scrypt", _) => {
                        self.with_costs(given, &[("N", 3, "n"), ("r", 4, "r"), ("p", 5, "p")]);
                    }
                    ("bcrypt", false) => self.with_costs(given, &[("cost", 1, "cost")]),
                    // The cost stands in the hash that is checked.
                    _ => {}
                }
                return;
            }
            // The function of NIST SP 800-108 with a counter. What it rests on
            // is a function that the program gives it.
            "SP800_108_Counter" => {
                let spec = AlgorithmSpec::unknown("SP 800-108 KDF");
                self.add(at, spec, Some(Function::Keyderive), symbol, false);
                return;
            }
            _ => return,
        };
        // `PBKDF1(password, salt, dkLen, count=1000, hashAlgo=None)`,
        // `PBKDF2(password, salt, dkLen=16, count=None, ...)`: "If omitted,
        // 1000 iterations are used".
        let rounds = match (name, self.thing_given(given, 3, "count", 0)) {
            ("PBKDF1" | "PBKDF2", Thing::Number(rounds)) => Some(rounds),
            ("PBKDF1" | "PBKDF2", Thing::Nothing) => Some(1000),
            _ => None,
        };
        let open = hash == Thing::Open && !own && !missing;
        let name = match hash {
            Thing::Hash(part) => {
                self.takes_part(&part);
                format!("{base}-{}", part.name)
            }
            // Both take SHA-1 where nothing is given.
            Thing::Nothing => format!("{base}-SHA-1"),
            _ => base.trim_end_matches("-HMAC").to_string(),
        };
        let spec = names::parse(&name).unwrap_or_else(|| known(base.trim_end_matches("-HMAC")));
        self.add(at, spec, Some(Function::Keyderive), symbol, false);
        self.with_iterations(rounds);
        if open {
            self.hash_is_open();
        }
        if own {
            self.with_note("with a function of the program's own".to_string());
        }
    }

    fn signature_of_pycryptodome(
        &mut self,
        at: usize,
        start: usize,
        module: &str,
        given: &[Range<usize>],
        symbol: String,
    ) {
        let key = match self.thing_given(given, 0, "key", 0) {
            Thing::Key(name) => Some(name),
            _ => None,
        };
        let base = match (module, key.as_deref()) {
            ("pkcs1_15" | "PKCS1_v1_5", _) => "RSASSA-PKCS1-v1_5".to_string(),
            ("pss" | "PKCS1_PSS", _) => "RSA-PSS".to_string(),
            // One module for DSA and for ECDSA: the key decides.
            ("DSS", Some(key)) if key.starts_with("DSA") => "DSA".to_string(),
            ("DSS", Some(key)) if key.starts_with("EC") => key.replacen("EC", "ECDSA", 1),
            ("DSS", _) => "DSA or ECDSA".to_string(),
            ("eddsa", Some(key)) if key.starts_with("EC-Ed") => key.replacen("EC-", "", 1),
            ("eddsa", _) => "EdDSA".to_string(),
            ("mldsa", Some(key)) if key.starts_with("ML-DSA") => key.to_string(),
            ("mldsa", _) => "ML-DSA".to_string(),
            ("slhdsa", Some(key)) if key.starts_with("SLH-DSA") => key.to_string(),
            ("slhdsa", _) => "SLH-DSA".to_string(),
            ("composite", Some(key)) if key.starts_with("MLDSA") => key.to_string(),
            ("composite", _) => AT_RUN_TIME.to_string(),
            _ => return,
        };
        let (hash, function) = self.what_is_signed(at, start);
        let takes_hash = matches!(
            module,
            "pkcs1_15" | "PKCS1_v1_5" | "pss" | "PKCS1_PSS" | "DSS"
        );
        let spec = hash
            .filter(|_| takes_hash)
            .and_then(|hash| names::parse(&format!("{base}-{}", hash.name)))
            .unwrap_or_else(|| known(&base));
        self.add(at, spec, function, symbol, false);
    }

    /// The hash that an object for signatures is given, and whether it signs:
    /// `pkcs1_15.new(key).sign(hash)`, or by the name that the object gets.
    fn what_is_signed(&mut self, at: usize, start: usize) -> (Option<Part>, Option<Function>) {
        let does = |word: &str| match word {
            "sign" => Some(Function::Sign),
            "verify" => Some(Function::Verify),
            _ => None,
        };
        let Some(close) = self.closes(at + 1) else {
            return (None, None);
        };
        let dot = self.next(close + 1);
        let mut call = self.next(dot + 1);
        let mut function = None;
        if self.is_sign(dot, ".") {
            function = self.word(call).and_then(does);
        } else if let Some(name) = self
            .before(start)
            .filter(|sign| self.is_sign(*sign, "="))
            .and_then(|sign| self.before(sign))
            .and_then(|name| self.word(name))
        {
            // The first use of the name, in the same function.
            for place in close + 1..self.tokens.len().min(close + 1_000) {
                if self.is_word(place, "def") || self.is_word(place, "class") {
                    break;
                }
                let used = self.kind(place) == Some(Kind::Word)
                    && self.text(place) == name
                    && self.is_sign(place + 1, ".");
                if used {
                    function = self.word(place + 2).and_then(does);
                    call = place + 2;
                    if function.is_some() {
                        break;
                    }
                }
            }
        }
        if function.is_none() || !self.is_sign(call + 1, "(") {
            return (None, None);
        }
        let given = self.arguments(call);
        let hash = given.first().cloned().map(|part| {
            let part = self.without_name(&part);
            self.thing(part, 1)
        });
        (hash.and_then(Thing::hash), function)
    }
}

/// The key that a function of `Crypto.Protocol.DH` reads.
fn key_by_import(function: &str) -> Option<&'static str> {
    match function {
        "import_x25519_public_key" | "import_x25519_private_key" => Some("X25519"),
        "import_x448_public_key" | "import_x448_private_key" => Some("X448"),
        _ => None,
    }
}

/// The agreement that a key pair is for: `EC-P-256`, `X25519`.
fn agreement(key: &str) -> Option<String> {
    match key {
        "EC" => Some("ECDH".to_string()),
        "EC-Curve25519" | "X25519" => Some("X25519".to_string()),
        "EC-Curve448" | "X448" => Some("X448".to_string()),
        key => key
            .strip_prefix("EC-")
            .filter(|curve| !curve.starts_with("Ed"))
            .map(|curve| format!("ECDH-{curve}")),
    }
}

#[cfg(test)]
mod tests {
    use super::super::functions_of;
    use super::*;

    #[test]
    fn every_name_of_the_tables_is_read_or_kept_as_a_name() {
        for (_, name) in HASHES.iter().chain(CIPHERS) {
            let spec = known(name);
            assert!(
                spec.label.is_some() || functions_of(&spec).is_some() || !spec.name().is_empty()
            );
        }
        for (curve, _) in CURVES {
            assert!(names::parse(&format!("EC-{curve}")).is_some(), "{curve}");
        }
        for (_, _, mode) in MODES {
            assert!(
                names::mode(mode).is_some() || *mode == "GCM-SIV",
                "{mode} is no mode"
            );
        }
    }
}
