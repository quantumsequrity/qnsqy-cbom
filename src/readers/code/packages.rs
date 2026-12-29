//! The calls of cryptographic functions in JavaScript and TypeScript: the
//! module `crypto` of Node.js, the Web Cryptography interface, and the
//! packages that programs take in for it.
//!
//! A name such as `sign`, `hash` or `gcm` says nothing by itself. It counts
//! where the file says that it is one of the package
//! ([`super::javascript`]).
//!
//! Where the names are from:
//!
//! - Node.js: <https://nodejs.org/api/crypto.html> and `webcrypto.html`;
//! - Web Cryptography: <https://www.w3.org/TR/webcrypto-2/> and
//!   <https://wicg.github.io/webcrypto-modern-algos/>;
//! - the README of each package: crypto-js, node-forge, tweetnacl,
//!   libsodium-wrappers, bcrypt, bcryptjs, argon2, elliptic, md5, js-md5,
//!   js-sha1, js-sha256, js-sha512, js-sha3, sha.js, hash.js, scrypt-js,
//!   node-rsa, jsrsasign, `@noble/hashes`, `@noble/ciphers`, `@noble/curves`,
//!   `@noble/secp256k1` and `@noble/ed25519`.

use std::collections::HashMap;
use std::ops::Range;
use std::sync::LazyLock;

use super::calls::Row;
use super::javascript::{Origin, OTHERS};
use super::split::Kind;
use super::{postquantum, said, tokens, Code, Outcome};
use crate::knowledge::{functions, names};
use crate::model::{AlgorithmSpec, Curve, Family, Function, HashAlg, Pieces, RsaScheme};

/// How far behind `createSign` the object is looked for, in tokens.
const MOST_BEFORE_THE_KEY: usize = 1_000;

const ANY: Option<Function> = None;
const HASH: Option<Function> = Some(Function::Digest);
const TAG: Option<Function> = Some(Function::Tag);
const KEYGEN: Option<Function> = Some(Function::Keygen);
const DERIVE: Option<Function> = Some(Function::Keyderive);
const SIGN: Option<Function> = Some(Function::Sign);
const VERIFY: Option<Function> = Some(Function::Verify);
const ENCRYPT: Option<Function> = Some(Function::Encrypt);
const DECRYPT: Option<Function> = Some(Function::Decrypt);
const ENCAPSULATE: Option<Function> = Some(Function::Encapsulate);
const DECAPSULATE: Option<Function> = Some(Function::Decapsulate);

/// What NaCl and its followers seal with one key.
const NACL_BOX: &str = "XSalsa20-Poly1305";

/// The package in front, as [`super::javascript`] calls it, then the name of
/// the function. An algorithm that begins with `!` is read by a function of
/// its own ([`Code::by_the_arguments`]).
pub(super) const ROWS: &[Row] = &[
    ("crypto.createHash", "{0}", HASH),
    ("crypto.hash", "{0}", HASH),
    ("crypto.createHmac", "HMAC-{0}", TAG),
    ("crypto.createMac", "!mac", TAG),
    ("crypto.createCipheriv", "{0}", ENCRYPT),
    ("crypto.createDecipheriv", "{0}", DECRYPT),
    ("crypto.createCipher", "{0}", ENCRYPT),
    ("crypto.createDecipher", "{0}", DECRYPT),
    ("crypto.createSign", "!signer", SIGN),
    ("crypto.createVerify", "!signer", VERIFY),
    ("crypto.sign", "!sign", SIGN),
    ("crypto.verify", "!sign", VERIFY),
    ("crypto.createECDH", "ECDH-{0}", DERIVE),
    ("crypto.createDiffieHellman", "DH{#0}", DERIVE),
    ("crypto.getDiffieHellman", "!group", DERIVE),
    ("crypto.createDiffieHellmanGroup", "!group", DERIVE),
    ("crypto.diffieHellman", "!open", DERIVE),
    ("crypto.encapsulate", "!open", ENCAPSULATE),
    ("crypto.decapsulate", "!open", DECAPSULATE),
    ("crypto.generateKeyPair", "!pair", KEYGEN),
    ("crypto.generateKeyPairSync", "!pair", KEYGEN),
    ("crypto.generateKey", "!key", KEYGEN),
    ("crypto.generateKeySync", "!key", KEYGEN),
    ("crypto.publicEncrypt", "!rsa oaep", ENCRYPT),
    ("crypto.privateDecrypt", "!rsa oaep", DECRYPT),
    ("crypto.privateEncrypt", "!rsa pkcs1", ANY),
    ("crypto.publicDecrypt", "!rsa pkcs1", ANY),
    ("crypto.pbkdf2", "PBKDF2-HMAC-{4}", DERIVE),
    ("crypto.pbkdf2Sync", "PBKDF2-HMAC-{4}", DERIVE),
    ("crypto.hkdf", "HKDF-{0}", DERIVE),
    ("crypto.hkdfSync", "HKDF-{0}", DERIVE),
    ("crypto.scrypt", "scrypt", DERIVE),
    ("crypto.scryptSync", "scrypt", DERIVE),
    ("crypto.argon2", "{0}", DERIVE),
    ("crypto.argon2Sync", "{0}", DERIVE),
    // CryptoJS: "CBC (the default)". What it calls SHA3 is Keccak as it was
    // before the standard.
    ("CryptoJS.MD5", "MD5", HASH),
    ("CryptoJS.HmacMD5", "HMAC-MD5", TAG),
    ("CryptoJS.SHA1", "SHA-1", HASH),
    ("CryptoJS.HmacSHA1", "HMAC-SHA-1", TAG),
    ("CryptoJS.SHA224", "SHA-224", HASH),
    ("CryptoJS.HmacSHA224", "HMAC-SHA-224", TAG),
    ("CryptoJS.SHA256", "SHA-256", HASH),
    ("CryptoJS.HmacSHA256", "HMAC-SHA-256", TAG),
    ("CryptoJS.SHA384", "SHA-384", HASH),
    ("CryptoJS.HmacSHA384", "HMAC-SHA-384", TAG),
    ("CryptoJS.SHA512", "SHA-512", HASH),
    ("CryptoJS.HmacSHA512", "HMAC-SHA-512", TAG),
    ("CryptoJS.RIPEMD160", "RIPEMD-160", HASH),
    ("CryptoJS.HmacRIPEMD160", "HMAC-RIPEMD-160", TAG),
    ("CryptoJS.SHA3", "Keccak", HASH),
    ("CryptoJS.HmacSHA3", "HMAC", TAG),
    ("CryptoJS.PBKDF2", "!hasher PBKDF2", DERIVE),
    ("CryptoJS.AES.encrypt", "AES{%mode=cbc}", ENCRYPT),
    ("CryptoJS.AES.decrypt", "AES{%mode=cbc}", DECRYPT),
    ("CryptoJS.DES.encrypt", "DES{%mode=cbc}", ENCRYPT),
    ("CryptoJS.DES.decrypt", "DES{%mode=cbc}", DECRYPT),
    ("CryptoJS.TripleDES.encrypt", "3DES{%mode=cbc}", ENCRYPT),
    ("CryptoJS.TripleDES.decrypt", "3DES{%mode=cbc}", DECRYPT),
    ("CryptoJS.RC4.encrypt", "RC4", ENCRYPT),
    ("CryptoJS.RC4.decrypt", "RC4", DECRYPT),
    ("CryptoJS.RC4Drop.encrypt", "RC4", ENCRYPT),
    ("CryptoJS.RC4Drop.decrypt", "RC4", DECRYPT),
    ("CryptoJS.Rabbit.encrypt", "Rabbit", ENCRYPT),
    ("CryptoJS.Rabbit.decrypt", "Rabbit", DECRYPT),
    ("CryptoJS.RabbitLegacy.encrypt", "Rabbit", ENCRYPT),
    ("CryptoJS.RabbitLegacy.decrypt", "Rabbit", DECRYPT),
    ("CryptoJS.algo.HMAC.create", "HMAC-{0}", TAG),
    // node-forge.
    ("node-forge.md.md5.create", "MD5", HASH),
    ("node-forge.md.sha1.create", "SHA-1", HASH),
    ("node-forge.md.sha256.create", "SHA-256", HASH),
    ("node-forge.md.sha384.create", "SHA-384", HASH),
    ("node-forge.md.sha512.create", "SHA-512", HASH),
    ("node-forge.md.sha512.sha224.create", "SHA-512/224", HASH),
    ("node-forge.md.sha512.sha256.create", "SHA-512/256", HASH),
    ("node-forge.hmac.create", "!start HMAC", TAG),
    ("node-forge.cipher.createCipher", "{0}", ENCRYPT),
    ("node-forge.cipher.createDecipher", "{0}", DECRYPT),
    ("node-forge.rc2.createEncryptionCipher", "RC2", ENCRYPT),
    ("node-forge.rc2.createDecryptionCipher", "RC2", DECRYPT),
    ("node-forge.pkcs5.pbkdf2", "PBKDF2-HMAC-{4}", DERIVE),
    ("node-forge.pki.rsa.generateKeyPair", "RSA{#bits|0}", KEYGEN),
    ("node-forge.rsa.generateKeyPair", "RSA{#bits|0}", KEYGEN),
    (
        "node-forge.pki.rsa.createKeyPairGenerationState",
        "RSA{#0}",
        KEYGEN,
    ),
    ("node-forge.pki.ed25519.generateKeyPair", "Ed25519", KEYGEN),
    ("node-forge.pki.ed25519.sign", "Ed25519", SIGN),
    ("node-forge.pki.ed25519.verify", "Ed25519", VERIFY),
    ("node-forge.pss.create", "RSA-PSS-{md}", ANY),
    ("node-forge.pkcs12.toPkcs12Asn1", "!p12", ENCRYPT),
    // tweetnacl: "XSalsa20-Poly1305, as used in nacl.secretbox and nacl.box".
    // The key of a box comes from X25519.
    ("tweetnacl.box", "X25519", ENCRYPT),
    ("tweetnacl.box.open", "X25519", DECRYPT),
    ("tweetnacl.box.before", "X25519", DERIVE),
    ("tweetnacl.box.after", "XSalsa20-Poly1305", ENCRYPT),
    ("tweetnacl.box.open.after", "XSalsa20-Poly1305", DECRYPT),
    ("tweetnacl.box.keyPair", "X25519", KEYGEN),
    ("tweetnacl.box.keyPair.fromSecretKey", "X25519", KEYGEN),
    ("tweetnacl.secretbox", NACL_BOX, ENCRYPT),
    ("tweetnacl.secretbox.open", NACL_BOX, DECRYPT),
    ("tweetnacl.scalarMult", "X25519", DERIVE),
    ("tweetnacl.scalarMult.base", "X25519", KEYGEN),
    ("tweetnacl.sign", "Ed25519", SIGN),
    ("tweetnacl.sign.open", "Ed25519", VERIFY),
    ("tweetnacl.sign.detached", "Ed25519", SIGN),
    ("tweetnacl.sign.detached.verify", "Ed25519", VERIFY),
    ("tweetnacl.sign.keyPair", "Ed25519", KEYGEN),
    ("tweetnacl.sign.keyPair.fromSecretKey", "Ed25519", KEYGEN),
    ("tweetnacl.sign.keyPair.fromSeed", "Ed25519", KEYGEN),
    ("tweetnacl.hash", "SHA-512", HASH),
    ("bcrypt.hash", "bcrypt", DERIVE),
    ("bcrypt.hashSync", "bcrypt", DERIVE),
    ("bcrypt.compare", "bcrypt", DERIVE),
    ("bcrypt.compareSync", "bcrypt", DERIVE),
    ("bcrypt.genSalt", "bcrypt", DERIVE),
    ("bcrypt.genSaltSync", "bcrypt", DERIVE),
    ("argon2.hash", "!argon2", DERIVE),
    ("argon2.verify", "Argon2", DERIVE),
    ("elliptic.ec", "EC-{0}", ANY),
    ("elliptic.eddsa", "{0}", ANY),
    ("md5", "MD5", HASH),
    ("md5.md5", "MD5", HASH),
    ("md5.create", "MD5", HASH),
    ("md5.hex", "MD5", HASH),
    ("md5.hmac", "HMAC-MD5", TAG),
    ("js-sha1", "SHA-1", HASH),
    ("js-sha1.sha1", "SHA-1", HASH),
    ("js-sha256.sha256", "SHA-256", HASH),
    ("js-sha256.sha224", "SHA-224", HASH),
    ("js-sha512", "SHA-512", HASH),
    ("js-sha512.sha512", "SHA-512", HASH),
    ("js-sha512.sha384", "SHA-384", HASH),
    ("js-sha512.sha512_256", "SHA-512/256", HASH),
    ("js-sha512.sha512_224", "SHA-512/224", HASH),
    ("js-sha3.sha3_512", "SHA3-512", HASH),
    ("js-sha3.sha3_384", "SHA3-384", HASH),
    ("js-sha3.sha3_256", "SHA3-256", HASH),
    ("js-sha3.sha3_224", "SHA3-224", HASH),
    ("js-sha3.keccak512", "Keccak", HASH),
    ("js-sha3.keccak384", "Keccak", HASH),
    ("js-sha3.keccak256", "Keccak", HASH),
    ("js-sha3.keccak224", "Keccak", HASH),
    ("js-sha3.shake128", "SHAKE128", HASH),
    ("js-sha3.shake256", "SHAKE256", HASH),
    ("sha.js", "{0}", HASH),
    ("hash.js.sha256", "SHA-256", HASH),
    ("scrypt-js.scrypt", "scrypt", DERIVE),
    ("scrypt-js.syncScrypt", "scrypt", DERIVE),
    ("node-rsa", "!node-rsa", KEYGEN),
    ("jsrsasign.KJUR.crypto.Signature", "{alg}", SIGN),
    // jsrsasign, src/keyutil-1.0.js
    ("jsrsasign.KEYUTIL.generateKeypair", "!keyutil", KEYGEN),
    // The README of openpgp and of selfsigned
    ("openpgp.generateKey", "!openpgp", KEYGEN),
    ("selfsigned.generate", "!selfsigned", KEYGEN),
    // The README of ssh2
    ("ssh2.utils.generateKeyPair", "!ssh2", KEYGEN),
    ("ssh2.utils.generateKeyPairSync", "!ssh2", KEYGEN),
];

/// Words of which one stands in every file that calls something of the
/// tables: the names of the packages, and those that count on any object.
pub(super) const QUICK_WORDS: &str = "crypto|subtle|createHash|createHmac|createCipher|createDecipher|createSign|createVerify|createECDH|DiffieHellman|generateKeyPair|(?:public|private)(?:Encrypt|Decrypt)|pbkdf2|hkdfSync|scryptSync|forge|@noble/|nacl|sodium|bcrypt|argon2|elliptic|md5|js-sha[0-9]|sha\\.js|hash\\.js|scrypt-js|node-rsa|jsrsasign|KJUR|KEYUTIL|openpgp|selfsigned";

/// The names of packages that JavaScript also has by themselves, with the
/// methods that work on data at once or in steps.
const METHODS_OF_A_HASH: [&str; 7] = [
    "create",
    "update",
    "hex",
    "digest",
    "array",
    "arrayBuffer",
    "init",
];

static BY_PATH: LazyLock<HashMap<&'static str, &'static Row>> =
    LazyLock::new(|| ROWS.iter().map(|row| (row.0, row)).collect());

/// The calls that only the module of Node.js and the copies of it have by
/// these names. They count on any object.
const OF_NODE: &[&str] = &[
    "createHash",
    "createHmac",
    "createCipheriv",
    "createDecipheriv",
    "createCipher",
    "createDecipher",
    "createSign",
    "createVerify",
    "createECDH",
    "createDiffieHellman",
    "getDiffieHellman",
    "createDiffieHellmanGroup",
    "generateKeyPairSync",
    "publicEncrypt",
    "privateDecrypt",
    "privateEncrypt",
    "publicDecrypt",
    "pbkdf2Sync",
    "hkdfSync",
    "scryptSync",
];

/// The hash functions of `@noble/hashes`.
fn of_noble_hashes(name: &str) -> Option<&'static str> {
    Some(match name {
        "sha224" => "SHA-224",
        "sha256" => "SHA-256",
        "sha384" => "SHA-384",
        "sha512" => "SHA-512",
        "sha512_224" => "SHA-512/224",
        "sha512_256" => "SHA-512/256",
        "sha3_224" => "SHA3-224",
        "sha3_256" => "SHA3-256",
        "sha3_384" => "SHA3-384",
        "sha3_512" => "SHA3-512",
        "keccak_224" | "keccak_256" | "keccak_384" | "keccak_512" => "Keccak",
        "shake128" => "SHAKE128",
        "shake256" => "SHAKE256",
        "cshake128" => "cSHAKE128",
        "cshake256" => "cSHAKE256",
        "kt128" => "KangarooTwelve",
        "turboshake128" => "TurboSHAKE128",
        "turboshake256" => "TurboSHAKE256",
        "blake2b" => "BLAKE2b",
        "blake2s" => "BLAKE2s",
        "blake3" => "BLAKE3",
        "md5" => "MD5",
        "ripemd160" => "RIPEMD-160",
        "sha1" => "SHA-1",
        _ => return None,
    })
}

/// The ciphers of `@noble/ciphers`.
fn of_noble_ciphers(name: &str) -> Option<&'static str> {
    Some(match name {
        "gcm" => "AES-GCM",
        "gcmsiv" => "AES-GCM-SIV",
        "aessiv" => "AES-SIV",
        "ctr" => "AES-CTR",
        "cfb" => "AES-CFB",
        "cbc" => "AES-CBC",
        "ecb" => "AES-ECB",
        "aeskw" => "AES-KW",
        "aeskwp" => "AES-KWP",
        "chacha20poly1305" => "ChaCha20-Poly1305",
        "xchacha20poly1305" => "XChaCha20-Poly1305",
        "chacha20" => "ChaCha20",
        "xchacha20" => "XChaCha20",
        "chacha8" => "ChaCha8",
        "chacha12" => "ChaCha12",
        "salsa20" => "Salsa20",
        "xsalsa20" => "XSalsa20",
        "xsalsa20poly1305" | "secretbox" => NACL_BOX,
        _ => return None,
    })
}

/// What a signature on a curve is that this tool holds no family for. The
/// curve keeps what is to be said of it.
fn on_a_curve(label: &str, curve: Option<Curve>) -> AlgorithmSpec {
    let mut spec = AlgorithmSpec::unknown(label);
    spec.pieces = Some(Box::new(Pieces {
        named: vec![AlgorithmSpec::new(Family::Ec).maybe_on(curve)],
        ..Pieces::default()
    }));
    spec
}

/// The algorithm of a method of one of the curves of the noble packages.
fn of_noble_curves(curve: &str, method: &str) -> Option<(AlgorithmSpec, Option<Function>)> {
    let method = method.strip_suffix("Async").unwrap_or(method);
    let function = match method {
        "keygen" | "getPublicKey" | "randomSecretKey" | "randomPrivateKey" => KEYGEN,
        "sign" => SIGN,
        "verify" | "recoverPublicKey" => VERIFY,
        "getSharedSecret" | "scalarMult" => DERIVE,
        "scalarMultBase" => KEYGEN,
        _ => return None,
    };
    let on = match curve {
        "secp256k1" | "schnorr" => Curve::Secp256k1,
        "p256" | "secp256r1" => Curve::P256,
        "p384" | "secp384r1" => Curve::P384,
        "p521" | "secp521r1" => Curve::P521,
        "brainpoolP256r1" | "brainpoolP384r1" | "brainpoolP512r1" => names::curve(curve)?,
        "ed25519" => Curve::Ed25519,
        "ed448" => Curve::Ed448,
        "x25519" => Curve::Curve25519,
        "x448" => Curve::Curve448,
        "bls12_381" => return Some((on_a_curve("BLS signature on BLS12-381", None), function)),
        _ => return None,
    };
    let spec = match (curve, function) {
        ("schnorr", _) => on_a_curve("Schnorr signature on secp256k1", Some(on)),
        ("ed25519" | "ed448", _) => AlgorithmSpec::new(Family::EdDsa).on(on),
        ("x25519" | "x448", _) => AlgorithmSpec::new(Family::Xdh).on(on),
        (_, KEYGEN) => AlgorithmSpec::new(Family::Ec).on(on),
        (_, DERIVE) => AlgorithmSpec::new(Family::Ecdh).on(on),
        _ => AlgorithmSpec::new(Family::Ecdsa).on(on),
    };
    Some((spec, function))
}

/// The algorithm that a part of a package stands for where it is an
/// argument: `hmac(sha256, key, text)`, `{ hasher: CryptoJS.algo.SHA256 }`,
/// `{ md: forge.md.sha256.create() }`.
pub(super) fn algorithm_of_name(path: &[String]) -> Option<&'static str> {
    let names: Vec<&str> = path.iter().map(String::as_str).collect();
    match names.as_slice() {
        ["noble-hashes", name] => of_noble_hashes(name),
        ["noble-ciphers", name] => of_noble_ciphers(name),
        ["CryptoJS", "algo", name] => match *name {
            "MD5" | "SHA1" | "SHA224" | "SHA256" | "SHA384" | "SHA512" | "RIPEMD160" => {
                let row = BY_PATH.get(format!("CryptoJS.{name}").as_str())?;
                Some(row.1)
            }
            "SHA3" => Some("Keccak"),
            _ => None,
        },
        ["node-forge", "md", ..] => BY_PATH
            .get(path.join(".").as_str())
            .or_else(|| BY_PATH.get(format!("{}.create", path.join(".")).as_str()))
            .map(|row| row.1),
        ["argon2", "argon2d"] => Some("Argon2d"),
        ["argon2", "argon2i"] => Some("Argon2i"),
        ["argon2", "argon2id"] => Some("Argon2id"),
        _ => None,
    }
}

/// The algorithm of a call, with the part of the tables that gave it.
struct Called {
    outcome: Outcome,
    function: Option<Function>,
    symbol: String,
}

impl Called {
    fn known(spec: AlgorithmSpec, function: Option<Function>, symbol: String) -> Self {
        Self {
            outcome: Outcome::Known(spec),
            function,
            symbol,
        }
    }
}

/// The algorithm object of Web Cryptography.
#[derive(Default)]
struct WebAlgorithm {
    name: Option<String>,
    /// `Some(None)`: one is given, and the file does not settle which
    hash: Option<Option<String>>,
    curve: Option<String>,
    length: Option<u32>,
    modulus: Option<u32>,
    rounds: Option<u32>,
}

impl<'a> Code<'a> {
    /// A word in JavaScript, with the names in front of it.
    pub(super) fn word_of_javascript(&mut self, at: usize, parts: &[&'a str], start: usize) {
        let Some(last) = parts.last().copied() else {
            return;
        };
        // `(0, crypto_1.createHash)("md5")`: how compilers write a call of a
        // function that was taken in.
        let called = if self.is_sign(at + 1, "(") {
            at
        } else if self.is_sign(at + 1, ")") && self.is_sign(at + 2, "(") {
            match self.opens(at + 1) {
                Some(open) if self.text(open + 1) == "0" && self.is_sign(open + 2, ",") => at + 1,
                Some(open) if self.is_word(open.wrapping_sub(1), "new") => at + 1,
                _ => return,
            }
        } else {
            return;
        };
        if self.is_declared(start, at, 0) {
            return;
        }
        let name = parts.join(".");
        if self.custom.candidate(last) && parts.iter().all(|part| part.len() <= 128) {
            if let Some(spec) = self.custom.get(&name).cloned() {
                self.add(at, spec, None, name, false);
                return;
            }
        }
        let origin = self.origin(parts, start, at);
        let of_a_library = matches!(origin, Origin::Library(_));
        let (cut, known) = (self.cut.get(), self.finds.len());
        let arguments = self.arguments(called);
        self.call_of_javascript(at, parts, origin, &arguments);
        // `describe('all', () => { ... })`: each call inside the brackets of
        // something else is looked at by itself, however long they are.
        if !of_a_library && self.finds.len() == known {
            self.cut.set(cut);
        }
    }

    fn call_of_javascript(
        &mut self,
        at: usize,
        parts: &[&'a str],
        origin: Origin,
        arguments: &[Range<usize>],
    ) {
        let Some(last) = parts.last().copied() else {
            return;
        };
        let owner = parts
            .len()
            .checked_sub(2)
            .and_then(|n| parts.get(n))
            .copied();
        if owner == Some("subtle")
            || matches!(&origin, Origin::Library(path) if path.get(1).is_some_and(|part| part == "subtle") && path.len() == 3)
        {
            // Where the object is one of another kind, only the name of an
            // algorithm makes it a call of this interface.
            if matches!(origin, Origin::Other) {
                return;
            }
            let certain = matches!(&origin, Origin::Library(_))
                || parts
                    .iter()
                    .any(|part| part.to_ascii_lowercase().contains("crypto"))
                || parts.len() == 2;
            self.call_of_the_web(at, last, arguments, certain);
            return;
        }
        match origin {
            Origin::Library(path) if path.first().is_some_and(|name| tokens::is_package(name)) => {
                self.token_call_of_javascript(at, &path, arguments);
            }
            Origin::Library(path) => {
                if let Some(called) = self.call_of_a_package(at, &path, arguments) {
                    self.take_with_its_work(at, called, &path, arguments);
                }
            }
            // A function or an object that the file defines, or one of a
            // module with another name, whatever it is called.
            Origin::Other => {}
            Origin::Given if parts.len() == 1 => {}
            _ if parts.first() == Some(&"this") && self.own.contains(last) => {}
            Origin::Given => self.by_its_name(at, parts, arguments, true),
            Origin::Unknown => self.by_its_name(at, parts, arguments, false),
        }
    }

    fn take(&mut self, at: usize, called: Called) {
        self.settle(at, called.outcome, called.function, called.symbol);
    }

    fn take_with_its_work(
        &mut self,
        at: usize,
        called: Called,
        path: &[String],
        arguments: &[Range<usize>],
    ) {
        let before = self.finds.len();
        self.take(at, called);
        if self.finds.len() > before {
            self.keep_its_work(path, arguments);
        }
    }

    /// A call on an object of which the file does not say what it is, such as
    /// one that a function is given: the names that only Node.js has, and
    /// those of libsodium.
    fn by_its_name(
        &mut self,
        at: usize,
        parts: &[&str],
        arguments: &[Range<usize>],
        is_given: bool,
    ) {
        let Some(last) = parts.last().copied() else {
            return;
        };
        if last == "setProtectedHeader" && self.names.packages.contains("jose") {
            self.header_of_jose(at, arguments);
            return;
        }
        if last.starts_with("crypto_") {
            // Imported aliases are resolved above. An unrelated object
            // or a local definition does not establish a sodium binding.
            if !is_given && (parts.len() == 1 || matches!(parts, ["sodium" | "libsodium", _])) {
                if let Some(called) = of_libsodium(last) {
                    self.take(at, called);
                }
            }
            return;
        }
        if self.names.packages.contains("node-forge") {
            if let Some(called) = self.key_of_forge(last, arguments) {
                self.take(at, called);
                return;
            }
        }
        // `promisify`'s `pbkdf2` and the like: names that other packages have
        // too count where the object is called after the module.
        let of_module = parts
            .len()
            .checked_sub(2)
            .and_then(|owner| parts.get(owner))
            .is_some_and(|owner| owner.to_ascii_lowercase().contains("crypto"));
        let shared = matches!(last, "generateKeyPair" | "pbkdf2");
        if !(OF_NODE.contains(&last) || shared || of_module) {
            return;
        }
        let path = ["crypto".to_string(), last.to_string()];
        let Some(called) = self.call_of_a_package(at, &path, arguments) else {
            return;
        };
        match &called.outcome {
            Outcome::Nothing => return,
            // `host.createHash(data)`, `jws.createSign({ header: ... })`: a
            // method of another object, which only has the name. With the name
            // of an algorithm in it, it is the call. So is `crypto.verify(a,
            // key, b)` where a function is given `crypto`.
            Outcome::AtRunTime => {
                let of_an_object = arguments
                    .first()
                    .is_some_and(|part| self.is_sign(self.next(part.start), "{"));
                let only_a_name = is_given && !OF_NODE.contains(&last);
                if !self.is_crypto_of_node(parts) || of_an_object || shared || only_a_name {
                    return;
                }
            }
            Outcome::Known(spec) if spec.family == Family::Unknown => {
                if shared || !OF_NODE.contains(&last) {
                    return;
                }
            }
            Outcome::Known(_) => {}
        }
        self.take_with_its_work(at, called, &path, arguments);
    }

    /// The keys of node-forge, which are all for RSA:
    /// `publicKey.encrypt(data, "RSA-OAEP", { md })`, `privateKey.sign(md)`,
    /// `cert.sign(privateKey, md)`. Only where an argument says that it is
    /// this package.
    fn key_of_forge(&mut self, call: &str, arguments: &[Range<usize>]) -> Option<Called> {
        let rsa = AlgorithmSpec::new(Family::Rsa);
        let first = arguments.first()?.clone();
        let second = arguments.get(1).cloned();
        match call {
            "encrypt" | "decrypt" => {
                let scheme = match self.text_value(second?)?.as_str() {
                    "RSA-OAEP" => RsaScheme::Oaep,
                    "RSAES-PKCS1-V1_5" => RsaScheme::Pkcs1v15Encryption,
                    _ => return None,
                };
                let hash = arguments
                    .get(2)
                    .and_then(|part| self.member(part.clone(), "md", 0))
                    .and_then(|part| self.digest_of_forge(part));
                let function = if call == "encrypt" { ENCRYPT } else { DECRYPT };
                let spec = rsa.scheme(scheme).maybe_digest(hash);
                Some(Called::known(spec, function, format!("key.{call}")))
            }
            "sign" => {
                let (hash, scheme) = match self.digest_of_forge(first) {
                    Some(hash) if second.is_some() => (hash, RsaScheme::Pss),
                    Some(hash) => (hash, RsaScheme::Pkcs1v15Signature),
                    None => (self.digest_of_forge(second?)?, RsaScheme::Pkcs1v15Signature),
                };
                let spec = rsa.scheme(scheme).with_digest(hash);
                Some(Called::known(spec, SIGN, "key.sign".to_string()))
            }
            _ => None,
        }
    }

    /// The hash of `forge.md.sha256.create()`, also behind a name.
    fn digest_of_forge(&mut self, part: Range<usize>) -> Option<HashAlg> {
        let value = self.followed(part, 0)?;
        let last = self.opens(value.end.checked_sub(1)?)?.checked_sub(1)?;
        let (parts, start) = self.path(last);
        match self.origin(&parts, start, last) {
            Origin::Library(path) if path.first().is_some_and(|name| name == "node-forge") => {
                self.used.insert(last);
                names::digest(algorithm_of_name(&path)?)
            }
            _ => None,
        }
    }

    /// Whether the object of a call can be the module `crypto` of Node.js:
    /// by its name, or by one of a letter or two in shortened code.
    fn is_crypto_of_node(&self, parts: &[&str]) -> bool {
        let object = parts
            .len()
            .checked_sub(2)
            .and_then(|before| parts.get(before));
        object.is_none_or(|object| {
            object.len() <= 2 || object.to_ascii_lowercase().contains("crypto")
        })
    }

    /// A call of a function of a package that the tables know.
    fn call_of_a_package(
        &mut self,
        at: usize,
        path: &[String],
        arguments: &[Range<usize>],
    ) -> Option<Called> {
        let names: Vec<&str> = path.iter().map(String::as_str).collect();
        let symbol = |name: &str| name.strip_prefix("crypto.").unwrap_or(name).to_string();
        match names.as_slice() {
            ["libsodium", name] => {
                // crypto_kem.h: `crypto_kem_PRIMITIVE "xwing"`
                let of_xwing = match *name {
                    "crypto_kem_keypair" => "crypto_kem_xwing_keypair",
                    "crypto_kem_seed_keypair" => "crypto_kem_xwing_seed_keypair",
                    "crypto_kem_enc" => "crypto_kem_xwing_enc",
                    "crypto_kem_dec" => "crypto_kem_xwing_dec",
                    name => name,
                };
                return of_libsodium(of_xwing).map(|called| Called {
                    symbol: (*name).to_string(),
                    ..called
                });
            }
            ["noble-hashes", ..] => return self.call_of_noble_hashes(&names, arguments),
            ["noble-ciphers", "managedNonce"] => {
                let given = self.text_value(arguments.first()?.clone())?;
                let spec = names::parse(&given).unwrap_or_else(|| AlgorithmSpec::unknown(given));
                return Some(Called::known(spec, ANY, "managedNonce".to_string()));
            }
            ["noble-ciphers", name] => {
                let algorithm = of_noble_ciphers(name)?;
                let spec =
                    names::parse(algorithm).unwrap_or_else(|| AlgorithmSpec::unknown(algorithm));
                return Some(Called::known(spec, ANY, (*name).to_string()));
            }
            // `ml_kem768.keygen()`, and `ml_dsa65.prehash(sha512)`, the form
            // that signs a hash
            ["noble-post-quantum", name, "prehash"] => {
                let form = format!("Hash{}-WITH-{{0}}", postquantum::of_noble(name)?.name());
                return Some(Called {
                    outcome: self.fill(&form, arguments, 0),
                    function: SIGN,
                    symbol: format!("{name}.prehash"),
                });
            }
            ["noble-post-quantum", name, method] => {
                let function = postquantum::method_of_noble(method)?;
                let spec = postquantum::of_noble(name)?;
                return Some(Called::known(spec, function, format!("{name}.{method}")));
            }
            ["noble-curves", curve, method] | ["noble-curves", curve, "utils", method] => {
                let (spec, function) = of_noble_curves(curve, method)?;
                return Some(Called::known(spec, function, format!("{curve}.{method}")));
            }
            ["noble-curves", "bls12_381", "longSignatures" | "shortSignatures", method] => {
                let (spec, function) = of_noble_curves("bls12_381", method)?;
                return Some(Called::known(spec, function, format!("bls12_381.{method}")));
            }
            [package @ ("noble-secp256k1" | "noble-ed25519"), names @ ..] => {
                let (curve, method) = match names {
                    ["schnorr", method] => ("schnorr", method),
                    [method] | ["utils", method] => (package.trim_start_matches("noble-"), method),
                    _ => return None,
                };
                let (spec, function) = of_noble_curves(curve, method)?;
                return Some(Called::known(spec, function, format!("{curve}.{method}")));
            }
            // `sha256.create()`, `sha256.hmac(key, text)` of js-sha256 and
            // its sisters
            [package @ ("js-sha1" | "js-sha256" | "js-sha512" | "js-sha3" | "md5"), names @ ..]
                if names.len() > 1 || matches!(names, ["create" | "hmac" | "update"]) =>
            {
                let method = names
                    .iter()
                    .find(|name| **name == "hmac" || METHODS_OF_A_HASH.contains(name))?;
                let hash = names.first().filter(|name| *name != method);
                let key = hash.map_or_else(
                    || (*package).to_string(),
                    |hash| format!("{package}.{hash}"),
                );
                let row = BY_PATH.get(key.as_str())?;
                let (algorithm, function) = if *method == "hmac" {
                    (format!("HMAC-{}", row.1), TAG)
                } else {
                    (row.1.to_string(), HASH)
                };
                let spec = names::parse(&algorithm)?;
                return Some(Called::known(spec, function, format!("{key}.{method}")));
            }
            _ => {}
        }
        let key = path.join(".");
        let row = *BY_PATH.get(key.as_str())?;
        let symbol = symbol(row.0);
        let outcome = match row.1.strip_prefix('!') {
            Some(how) => return self.by_the_arguments(at, how, arguments, row.2, symbol),
            None => self.fill(row.1, arguments, 0),
        };
        Some(Called {
            outcome,
            function: row.2,
            symbol,
        })
    }

    /// `sha256(data)`, `sha256.create()`, `hmac(sha256, key, data)`,
    /// `pbkdf2(sha256, password, salt, { c, dkLen })`.
    fn call_of_noble_hashes(
        &mut self,
        names: &[&str],
        arguments: &[Range<usize>],
    ) -> Option<Called> {
        let name = names.get(1).copied()?;
        let method = names.get(2).copied();
        if names.len() > 3 || method.is_some_and(|method| method != "create") {
            return None;
        }
        if let Some(algorithm) = of_noble_hashes(name) {
            let spec = names::parse(algorithm).unwrap_or_else(|| AlgorithmSpec::unknown(algorithm));
            return Some(Called::known(spec, HASH, name.to_string()));
        }
        let (algorithm, function) = match name {
            "hmac" => ("HMAC-{0}", TAG),
            "hkdf" | "extract" | "expand" => ("HKDF-{0}", DERIVE),
            "pbkdf2" | "pbkdf2Async" => ("PBKDF2-HMAC-{0}", DERIVE),
            "scrypt" | "scryptAsync" => ("scrypt", DERIVE),
            "argon2d" | "argon2dAsync" => ("Argon2d", DERIVE),
            "argon2i" | "argon2iAsync" => ("Argon2i", DERIVE),
            "argon2id" | "argon2idAsync" => ("Argon2id", DERIVE),
            _ => return None,
        };
        Some(Called {
            outcome: self.fill(algorithm, arguments, 0),
            function,
            symbol: name.to_string(),
        })
    }

    /// The calls that say more than one name in their arguments.
    fn by_the_arguments(
        &mut self,
        at: usize,
        how: &str,
        arguments: &[Range<usize>],
        function: Option<Function>,
        symbol: String,
    ) -> Option<Called> {
        let (how, what) = how.split_once(' ').unwrap_or((how, ""));
        let first = arguments.first().cloned();
        let outcome = match how {
            // The key says which algorithm it is.
            "open" => self.by_its_key(first?),
            // createSign("sha256").update(data).sign(key)
            "signer" => {
                let key = self.key_of_signer(at);
                self.signature_of_node(first?, key)
            }
            // createMac(name, key, { digest, cipher })
            "mac" => match self.text_value(first?) {
                Some(name) if name.eq_ignore_ascii_case("hmac") => {
                    self.fill("HMAC-{2|digest}", arguments, 0)
                }
                Some(name) => known(&name),
                None => Outcome::AtRunTime,
            },
            // generateKey("aes", { length: 256 })
            "key" => match self.text_value(first?) {
                Some(name) if name.eq_ignore_ascii_case("aes") => {
                    self.fill("AES{#length}", arguments, 0)
                }
                Some(name) if name.eq_ignore_ascii_case("hmac") => known("HMAC"),
                Some(name) => known(&name),
                None => Outcome::AtRunTime,
            },
            "pair" => self.key_pair(arguments),
            "group" => match self.text_value(first?) {
                Some(group) => group_of_node(&group),
                None => Outcome::AtRunTime,
            },
            // sign("sha256", data, { key, padding })
            "sign" => self.signature_of_node(first?, arguments.get(2).cloned()),
            "rsa" => self.rsa_of_node(first?, what == "oaep"),
            "hasher" => match self.member_of(arguments, "hasher") {
                Some(part) => match self.text_value(part) {
                    Some(hash) => known(&format!("{what}-HMAC-{hash}")),
                    None => known(what),
                },
                None => known(what),
            },
            // const mac = forge.hmac.create(); mac.start("sha1", key);
            "start" => {
                let hash = self.hash_at_start(at);
                known(&hash.map_or_else(|| what.to_string(), |hash| format!("{what}-{hash}")))
            }
            "argon2" => {
                // The release says which one it is where the call does not.
                let kind = self.member_of(arguments, "type");
                match kind.and_then(|part| self.text_value(part)) {
                    Some(kind) => known(&kind),
                    None => known("Argon2"),
                }
            }
            // toPkcs12Asn1(key, chain, password, { algorithm: "3des" })
            "p12" => {
                let part = self.member_of(arguments, "algorithm")?;
                match self.text_value(part) {
                    Some(name) => known(&name),
                    None => Outcome::AtRunTime,
                }
            }
            // KEYUTIL.generateKeypair("RSA", 2048), ("EC", "secp256r1")
            "keyutil" => match self.text_value(first?).as_deref() {
                Some("RSA") => self.fill("RSA{#1}", arguments, 0),
                Some("EC") => self.fill("EC-{1}", arguments, 0),
                Some(_) => return None,
                None => Outcome::AtRunTime,
            },
            "openpgp" => self.key_of_openpgp(at, first?),
            "selfsigned" => self.key_of_selfsigned(at, arguments.get(1).cloned()),
            // generateKeyPairSync("rsa", { bits: 2048 }) of ssh2. "For ECDSA,
            // this is restricted to `256`, `384`, or `521`."
            "ssh2" => {
                let bits = self
                    .member_of(arguments, "bits")
                    .and_then(|part| self.number_value(part));
                match (self.text_value(first?).as_deref(), bits) {
                    (Some("rsa"), bits) => Outcome::Known(
                        AlgorithmSpec::new(Family::Rsa).maybe_bits(bits.filter(is_modulus)),
                    ),
                    (Some("ecdsa"), Some(bits @ (256 | 384 | 521))) => {
                        known(&format!("ECDSA-P-{bits}"))
                    }
                    (Some(kind), _) => known(kind),
                    (None, _) => Outcome::AtRunTime,
                }
            }
            // new NodeRSA({ b: 2048 })
            "node-rsa" => {
                let mut spec = AlgorithmSpec::new(Family::Rsa);
                let size = first
                    .and_then(|part| self.member(part, "b", 0))
                    .and_then(|part| self.number_value(part));
                spec = spec.maybe_bits(size.filter(is_modulus));
                return Some(Called::known(spec, function, symbol));
            }
            _ => return None,
        };
        Some(Called {
            outcome,
            function,
            symbol,
        })
    }

    /// `generateKey({ type: "ecc", curve, userIDs })`, `{ type: "rsa", rsaBits
    /// }` of openpgp: the key for signatures, and the one below it.
    fn key_of_openpgp(&mut self, at: usize, options: Range<usize>) -> Outcome {
        let Some(members) = self.members(options.clone(), 0) else {
            return Outcome::AtRunTime;
        };
        let has = |name: &str| members.iter().any(|(member, _)| member == name);
        let text = |code: &mut Self, name: &str| {
            let part = code.member(options.clone(), name, 0)?;
            Some(code.text_value(part))
        };
        let kind = match text(self, "type") {
            Some(Some(kind)) => kind,
            Some(None) => return Outcome::AtRunTime,
            // It can stand in what the file does not show.
            None if has(OTHERS) => return Outcome::AtRunTime,
            // "Type of the key, defaults to ECC". Before release 5, which
            // writes `userIDs`, it did not.
            None if has("curve") || has("userIDs") => "ecc".to_string(),
            None => return Outcome::AtRunTime,
        };
        if kind == "rsa" {
            let size = self
                .member(options, "rsaBits", 0)
                .and_then(|part| self.number_value(part))
                .filter(is_modulus);
            return Outcome::Known(AlgorithmSpec::new(Family::Rsa).maybe_bits(size));
        }
        if kind != "ecc" {
            return known(&kind);
        }
        match text(self, "curve") {
            // "ECC curve name, defaults to curve25519". "Both the
            // `curve25519` and `ed25519` options generate a primary key for
            // signing using Ed25519 and a subkey for encryption using
            // Curve25519."
            None if has(OTHERS) => return known("EC"),
            None => {}
            Some(Some(curve)) if matches!(curve.as_str(), "curve25519" | "ed25519") => {}
            Some(Some(curve)) => return known(&format!("EC-{curve}")),
            Some(None) => return known("EC"),
        }
        let below = known("X25519");
        self.settle(at, below, KEYGEN, "openpgp.generateKey".to_string());
        known("Ed25519")
    }

    /// `selfsigned.generate(attributes, { keyType, keySize, curve, algorithm
    /// })`: the key, and the signature that the certificate gets.
    fn key_of_selfsigned(&mut self, at: usize, options: Option<Range<usize>>) -> Outcome {
        let members = match options {
            Some(part) => match self.members(part, 0) {
                Some(members) => members,
                None => return Outcome::AtRunTime,
            },
            None => Vec::new(),
        };
        let option = |name: &str| {
            let found = members.iter().rev().find(|(member, _)| member == name);
            found.map(|(_, part)| part.clone())
        };
        // What is left out has a value of its own, unless the settings can
        // have more than the file shows.
        let open = option(OTHERS).is_some();
        // "key type: 'rsa' or 'ec' (default: 'rsa')"
        let kind = match option("keyType") {
            Some(part) => match self.text_value(part) {
                Some(kind) => kind,
                None => return Outcome::AtRunTime,
            },
            None if open => return Outcome::AtRunTime,
            None => "rsa".to_string(),
        };
        // "sign the certificate with specified algorithm (default: 'sha1')"
        let hash = match option("algorithm") {
            Some(part) => self.text_value(part).and_then(|hash| names::digest(&hash)),
            None if open => None,
            None => Some(HashAlg::Sha1),
        };
        let (key, signature) = if kind == "ec" {
            // "elliptic curve (default: 'P-256', EC only)"
            let curve = match option("curve") {
                Some(part) => self.text_value(part),
                None if open => None,
                None => Some("P-256".to_string()),
            };
            let key = curve.map_or_else(|| known("EC"), |curve| known(&format!("EC-{curve}")));
            (key, AlgorithmSpec::new(Family::Ecdsa))
        } else {
            let size = option("keySize").and_then(|part| self.number_value(part));
            let rsa = AlgorithmSpec::new(Family::Rsa);
            let key = rsa.clone().maybe_bits(size.filter(is_modulus));
            let signature = rsa.scheme(RsaScheme::Pkcs1v15Signature);
            (Outcome::Known(key), signature)
        };
        let signature = Outcome::Known(signature.maybe_digest(hash));
        self.settle(at, signature, SIGN, "selfsigned.generate".to_string());
        key
    }

    /// A member of the first object among the arguments that has it.
    pub(super) fn member_of(&self, arguments: &[Range<usize>], name: &str) -> Option<Range<usize>> {
        arguments
            .iter()
            .find_map(|part| self.member(part.clone(), name, 0))
    }

    /// The hash that a MAC of node-forge is started with behind the call.
    fn hash_at_start(&mut self, at: usize) -> Option<String> {
        let sign = (at.saturating_sub(12)..at)
            .rev()
            .find(|at| self.is_sign(*at, "="))?;
        let variable = self.word(sign.checked_sub(1)?)?;
        let start = (at..self.tokens.len().min(at + 400)).find(|place| {
            self.is_word(*place, variable)
                && self.is_sign(place + 1, ".")
                && self.is_word(place + 2, "start")
                && self.is_sign(place + 3, "(")
        })?;
        let first = self.arguments(start + 2).into_iter().next()?;
        self.text_value(first)
    }

    /// `generateKeyPairSync("ec", { namedCurve: "P-256" })`.
    fn key_pair(&mut self, arguments: &[Range<usize>]) -> Outcome {
        let Some(first) = arguments.first() else {
            return Outcome::Nothing;
        };
        let Some(name) = self.text_value(first.clone()) else {
            return Outcome::AtRunTime;
        };
        let options = arguments
            .get(1)
            .and_then(|part| self.members(part.clone(), 0))
            .unwrap_or_default();
        let option = |name: &str| {
            options
                .iter()
                .rev()
                .find(|(member, _)| member == name)
                .map(|(_, part)| part.clone())
        };
        let kind = name.to_ascii_lowercase();
        let size = option(if kind == "dh" {
            "primeLength"
        } else {
            "modulusLength"
        })
        .and_then(|part| self.number_value(part))
        .filter(is_modulus);
        let spec = match kind.as_str() {
            "rsa" => AlgorithmSpec::new(Family::Rsa).maybe_bits(size),
            "rsa-pss" => {
                let hash = option("hashAlgorithm").and_then(|part| self.text_value(part));
                AlgorithmSpec::new(Family::Rsa)
                    .scheme(RsaScheme::Pss)
                    .maybe_bits(size)
                    .maybe_digest(hash.and_then(|hash| names::digest(&hash)))
            }
            "dsa" => AlgorithmSpec::new(Family::Dsa).maybe_bits(size),
            "ec" => {
                let curve = option("namedCurve").and_then(|part| self.text_value(part));
                return match curve {
                    Some(curve) => known(&format!("EC-{curve}")),
                    None => known("EC"),
                };
            }
            "dh" => {
                let group = option("groupName").and_then(|part| self.text_value(part));
                return match group {
                    Some(group) => group_of_node(&group),
                    None => Outcome::Known(AlgorithmSpec::new(Family::Dh).maybe_bits(size)),
                };
            }
            _ => return known(&name),
        };
        Outcome::Known(spec)
    }

    /// `sign("sha256", data, { key, padding: constants.RSA_PKCS1_PSS_PADDING })`,
    /// `createSign("RSA-SHA256")` with the key that it gets later. Without a
    /// name (`null`) the key says which algorithm it is. The kind of a key
    /// that the file makes itself goes before the name of the hash: with a
    /// key of an elliptic curve "RSA-SHA256" is ECDSA with SHA-256.
    fn signature_of_node(&mut self, hash: Range<usize>, key: Option<Range<usize>>) -> Outcome {
        let name = self.text_value(hash);
        let digest = name.as_deref().and_then(names::digest);
        let members = key.clone().and_then(|key| self.members(key, 0));
        let member = |name: &str| {
            let members = members.iter().flatten().rev();
            let mut found = members.filter(|(member, _)| member == name);
            found.next().map(|(_, part)| part.clone())
        };
        // `None`: a padding that the file does not say.
        let padding = match member("padding") {
            Some(part) => self.padding(&part),
            None if member(OTHERS).is_some() => None,
            None => Some("RSA_PKCS1_PADDING"),
        };
        let made = key.and_then(|key| self.made_with(key));
        if let Some(Outcome::Known(key)) = made.map(|arguments| self.key_pair(&arguments)) {
            let scheme = match (key.family, key.rsa_scheme) {
                (Family::Rsa, Some(scheme)) => Some(scheme),
                (Family::Rsa, None) => match padding {
                    Some("RSA_PKCS1_PSS_PADDING") => Some(RsaScheme::Pss),
                    Some("RSA_PKCS1_PADDING") => Some(RsaScheme::Pkcs1v15Signature),
                    // Which one, the file does not say.
                    _ => None,
                },
                _ => None,
            };
            let mut spec = AlgorithmSpec {
                rsa_scheme: scheme,
                ..key
            };
            if spec.family == Family::Ec {
                spec.family = Family::Ecdsa;
            }
            // Those with a hash of their own take none from the call.
            if matches!(spec.family, Family::Rsa | Family::Dsa | Family::Ecdsa) {
                spec.digest = digest.or(spec.digest);
            }
            return Outcome::Known(spec);
        }
        let Some(name) = name else {
            return Outcome::AtRunTime;
        };
        let rsa = AlgorithmSpec::new(Family::Rsa);
        match (member("padding").and(padding), digest) {
            (Some("RSA_PKCS1_PSS_PADDING"), Some(digest)) => {
                Outcome::Known(rsa.scheme(RsaScheme::Pss).with_digest(digest))
            }
            (Some("RSA_PKCS1_PADDING"), Some(digest)) => {
                Outcome::Known(rsa.scheme(RsaScheme::Pkcs1v15Signature).with_digest(digest))
            }
            // "RSA-SHA256" with a padding that the file does not say
            (_, Some(digest)) if padding.is_none() => {
                Outcome::Known(if name.to_ascii_uppercase().starts_with("RSA") {
                    rsa.with_digest(digest)
                } else {
                    digest.spec()
                })
            }
            _ => known(&name),
        }
    }

    /// The key for an object of `createSign` or `createVerify`: behind the
    /// call itself, or where the object is used by its name.
    fn key_of_signer(&self, at: usize) -> Option<Range<usize>> {
        let ends = |place: usize| {
            self.is_joint(place)
                && matches!(self.word(place + 1), Some("sign" | "verify"))
                && self.is_sign(place + 2, "(")
        };
        let key = |method: usize| self.arguments(method).into_iter().next();
        let mut close = self.closes(at + 1)?;
        for _ in 0..20 {
            if ends(close + 1) {
                return key(close + 2);
            }
            // `.update(data)`
            if !self.is_joint(close + 1) || !self.is_sign(close + 3, "(") {
                break;
            }
            close = self.closes(close + 3)?;
        }
        // `const signer = createSign("sha256");`
        let (_, start) = self.path(at);
        let sign = start
            .checked_sub(1)
            .filter(|sign| self.is_sign(*sign, "="))?;
        let named = self.word(sign.checked_sub(1)?)?;
        let used = (close..close + MOST_BEFORE_THE_KEY)
            .find(|place| self.is_word(*place, named) && ends(place + 1))?;
        self.is_value_of(named, used, at).then(|| key(used + 2))?
    }

    /// `diffieHellman({ privateKey, publicKey })`, `encapsulate(publicKey)`:
    /// the algorithm of a key that the file makes itself.
    fn by_its_key(&mut self, key: Range<usize>) -> Outcome {
        let key = self.member(key.clone(), "privateKey", 0).unwrap_or(key);
        let made = self.made_with(key);
        match made.map(|arguments| self.key_pair(&arguments)) {
            Some(Outcome::Known(mut spec)) => {
                if spec.family == Family::Ec {
                    spec.family = Family::Ecdh;
                }
                Outcome::Known(spec)
            }
            _ => Outcome::AtRunTime,
        }
    }

    /// The constant of a padding that an argument names, also by its number
    /// in `crypto.constants` of Node.js.
    fn padding(&self, part: &Range<usize>) -> Option<&'static str> {
        // `constants.RSA_PKCS1_PADDING`: its name is what it is.
        let value = match self.word(part.end.checked_sub(1)?) {
            Some(word) if word.starts_with("RSA_") => part.clone(),
            _ => self.followed(part.clone(), 0).unwrap_or(part.clone()),
        };
        let behind = self.part_of_a_library(&value);
        let last = value.end.checked_sub(1)?;
        let number = value.len() == 1 && self.kind(last) == Some(Kind::Number);
        [
            ("RSA_PKCS1_PADDING", "1"),
            ("RSA_NO_PADDING", "3"),
            ("RSA_PKCS1_OAEP_PADDING", "4"),
            ("RSA_PKCS1_PSS_PADDING", "6"),
        ]
        .into_iter()
        .find(|(name, value)| {
            self.is_word(last, name)
                || behind.as_deref() == Some(*name)
                || (number && self.text(last) == *value)
        })
        .map(|(name, _)| name)
    }

    /// `publicEncrypt(key, data)`, `privateDecrypt({ key, padding, oaepHash },
    /// data)`. An object without a padding, a key that the file makes there
    /// and a text get the padding of the documentation: OAEP with SHA-1 to
    /// encrypt, PKCS #1 v1.5 with the private key. A name may be either one.
    fn rsa_of_node(&mut self, key: Range<usize>, oaep: bool) -> Outcome {
        // A key that the file makes itself has a size.
        let made = self.made_with(key.clone());
        let made = match made.map(|arguments| self.key_pair(&arguments)) {
            Some(Outcome::Known(spec)) if spec.family == Family::Rsa => Some(spec),
            _ => None,
        };
        let is_made = made.is_some();
        let rsa = made.unwrap_or_else(|| AlgorithmSpec::new(Family::Rsa));
        let default = if oaep {
            "RSA_PKCS1_OAEP_PADDING"
        } else {
            "RSA_PKCS1_PADDING"
        };
        let members = self.members(key.clone(), 0);
        let (padding, hash) = match &members {
            Some(members) => {
                let member = |name: &str| {
                    members
                        .iter()
                        .rev()
                        .find(|(member, _)| member == name)
                        .map(|(_, part)| part.clone())
                };
                // Settings can have members that the file does not show.
                let open = member(OTHERS).is_some();
                let padding = match member("padding") {
                    Some(part) => self.padding(&part),
                    None => (!open).then_some(default),
                };
                let hash = match member("oaepHash") {
                    Some(part) => self.text_value(part),
                    None => (!open).then_some("sha1".to_string()),
                };
                (padding, hash)
            }
            None => {
                let value = self.followed(key, 0);
                let is_key = is_made || value.is_some_and(|value| self.is_a_key(&value));
                (is_key.then_some(default), Some("sha1".to_string()))
            }
        };
        Outcome::Known(match padding {
            Some("RSA_PKCS1_OAEP_PADDING") => rsa
                .scheme(RsaScheme::Oaep)
                .maybe_digest(hash.and_then(|hash| names::digest(&hash))),
            Some("RSA_PKCS1_PADDING") if oaep => rsa.scheme(RsaScheme::Pkcs1v15Encryption),
            Some("RSA_PKCS1_PADDING") => rsa.scheme(RsaScheme::Pkcs1v15),
            Some("RSA_NO_PADDING") => rsa.scheme(RsaScheme::NoPadding),
            _ => rsa,
        })
    }

    /// Whether a value is a key and no object with settings: a text,
    /// `readFileSync("key.pem")`, `createPublicKey(text)`. What another
    /// function gives back can be either one.
    fn is_a_key(&self, value: &Range<usize>) -> bool {
        let of_a_call = value
            .end
            .checked_sub(1)
            .filter(|last| self.is_sign(*last, ")"))
            .and_then(|last| self.opens(last)?.checked_sub(1))
            .and_then(|name| self.word(name));
        let of_the_environment =
            self.is_word(value.start, "process") && self.is_word(value.start + 2, "env");
        self.kind(value.start) == Some(Kind::Text)
            || of_the_environment
            || matches!(
                of_a_call,
                Some(
                    "createPublicKey"
                        | "createPrivateKey"
                        | "readFileSync"
                        | "readFile"
                        | "export"
                        | "from"
                        | "toString"
                        | "join"
                        | "replace"
                        | "trim"
                )
            )
    }

    // ---- Web Cryptography

    /// The algorithms that a call of `subtle` names.
    fn call_of_the_web(
        &mut self,
        at: usize,
        call: &str,
        arguments: &[Range<usize>],
        certain: bool,
    ) {
        // Where the algorithm stands, and a second one behind it.
        let (first, second, function) = match call {
            "digest" => (0, None, HASH),
            "encrypt" => (0, None, ENCRYPT),
            "decrypt" => (0, None, DECRYPT),
            "sign" => (0, None, SIGN),
            "verify" => (0, None, VERIFY),
            "generateKey" => (0, None, KEYGEN),
            "importKey" => (2, None, ANY),
            "deriveKey" => (0, Some(2), DERIVE),
            "deriveBits" => (0, None, DERIVE),
            "wrapKey" => (3, None, ENCRYPT),
            "unwrapKey" => (3, Some(4), DECRYPT),
            "encapsulateKey" => (0, Some(2), ENCAPSULATE),
            "encapsulateBits" => (0, None, ENCAPSULATE),
            "decapsulateKey" => (0, Some(3), DECAPSULATE),
            "decapsulateBits" => (0, None, DECAPSULATE),
            _ => return,
        };
        let symbol = format!("subtle.{call}");
        let take = |code: &mut Self, place: usize, function, is_size: bool| {
            let Some(part) = arguments.get(place).cloned() else {
                return;
            };
            let algorithm = code.web_algorithm(part);
            let rounds = algorithm.rounds;
            let open_hash = matches!(algorithm.hash, Some(None));
            let outcome = web_outcome(algorithm, is_size, function);
            let rounds = rounds.filter(
                |_| matches!(&outcome, Outcome::Known(spec) if spec.family == Family::Pbkdf2),
            );
            let function = match &outcome {
                Outcome::Known(spec) if spec.family == Family::Hmac && function == SIGN => TAG,
                _ => function,
            };
            if certain || matches!(&outcome, Outcome::Known(spec) if spec.family != Family::Unknown)
            {
                let before = code.finds.len();
                code.settle(at, outcome, function, symbol.clone());
                if let Some(rounds) = rounds {
                    code.keep_rounds(rounds);
                }
                if open_hash && code.finds.len() > before {
                    code.say_that_the_hash_is_open();
                }
            }
        };
        take(self, first, function, call == "generateKey");
        if let Some(second) = second {
            // The key that comes out of it.
            take(self, second, ANY, call != "unwrapKey");
        }
    }

    /// An algorithm of Web Cryptography: its name, or an object with it.
    fn web_algorithm(&mut self, part: Range<usize>) -> WebAlgorithm {
        let mut algorithm = WebAlgorithm::default();
        let Some(members) = self.members(part.clone(), 0) else {
            algorithm.name = self.text_value(part);
            return algorithm;
        };
        for (member, value) in members {
            match member.as_str() {
                "name" => algorithm.name = self.text_value(value),
                "hash" => {
                    // `hash: "SHA-256"`, `hash: { name: "SHA-256" }`
                    let name = self.member(value.clone(), "name", 0).unwrap_or(value);
                    algorithm.hash = Some(self.text_value(name));
                }
                "namedCurve" => algorithm.curve = self.text_value(value),
                "length" => algorithm.length = self.number_value(value),
                "modulusLength" => algorithm.modulus = self.number_value(value),
                "iterations" => algorithm.rounds = self.sum(value),
                _ => {}
            }
        }
        algorithm
    }
}

/// The spec of an algorithm of Web Cryptography. Its names are the same in
/// small and capital letters. `is_size`: whether `length` is that of the key,
/// and not of a counter.
fn web_outcome(algorithm: WebAlgorithm, is_size: bool, function: Option<Function>) -> Outcome {
    let Some(name) = algorithm.name else {
        return Outcome::AtRunTime;
    };
    let hash = algorithm.hash.flatten();
    let digest = hash.as_deref().and_then(names::digest);
    let modulus = algorithm.modulus.filter(is_modulus);
    let rsa = |scheme| {
        Outcome::Known(
            AlgorithmSpec::new(Family::Rsa)
                .scheme(scheme)
                .maybe_digest(digest)
                .maybe_bits(modulus),
        )
    };
    let curve = algorithm.curve.as_deref().and_then(names::curve);
    match name.to_ascii_uppercase().as_str() {
        "RSASSA-PKCS1-V1_5" => rsa(RsaScheme::Pkcs1v15Signature),
        "RSA-PSS" => rsa(RsaScheme::Pss),
        // The hash is the one that the object names. The name alone, unlike
        // the same one of JOSE, says none.
        "RSA-OAEP" => rsa(RsaScheme::Oaep),
        "ECDSA" => Outcome::Known(
            AlgorithmSpec::new(Family::Ecdsa)
                .maybe_on(curve)
                .maybe_digest(digest),
        ),
        "ECDH" => Outcome::Known(AlgorithmSpec::new(Family::Ecdh).maybe_on(curve)),
        "HMAC" => Outcome::Known(AlgorithmSpec::new(Family::Hmac).maybe_digest(digest)),
        "HKDF" => Outcome::Known(AlgorithmSpec::new(Family::Hkdf).maybe_digest(digest)),
        "PBKDF2" => Outcome::Known(AlgorithmSpec::new(Family::Pbkdf2).maybe_digest(digest)),
        _ => {
            let mut outcome = known(&name);
            if let (Outcome::Known(spec), true) = (&mut outcome, is_size || function == KEYGEN) {
                let size = algorithm.length.filter(|size| (40..=512).contains(size));
                if spec.family == Family::Aes && spec.key_bits.is_none() {
                    spec.key_bits = size;
                }
            }
            outcome
        }
    }
}

/// A group of `getDiffieHellman()`, with the sizes that the documentation of
/// Node.js states for them.
fn group_of_node(name: &str) -> Outcome {
    let bits = match name {
        "modp1" => 768,
        "modp2" => 1024,
        "modp5" => 1536,
        "modp14" => 2048,
        "modp15" => 3072,
        "modp16" => 4096,
        "modp17" => 6144,
        "modp18" => 8192,
        _ => return known(&format!("DH-{name}")),
    };
    Outcome::Known(AlgorithmSpec::new(Family::Dh).bits(bits))
}

fn is_modulus(size: &u32) -> bool {
    (256..=16_384).contains(size)
}

/// The algorithm of a name, or the name itself as one that is not known.
fn known(name: &str) -> Outcome {
    match names::parse(name) {
        Some(spec) => Outcome::Known(spec),
        None => said(name).map_or(Outcome::AtRunTime, |label| {
            Outcome::Known(AlgorithmSpec::unknown(label))
        }),
    }
}

/// A function of libsodium, which has the names of the library for C.
fn of_libsodium(name: &str) -> Option<Called> {
    let row = functions::function(name)?;
    Some(Called::known(row.spec(), row.function, name.to_string()))
}
