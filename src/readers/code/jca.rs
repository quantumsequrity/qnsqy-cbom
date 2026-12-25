//! What programs for the Java runtime say beside the calls of the tables: the
//! specifications of keys and passwords, object identifiers as names, and the
//! libraries that hide the names of their algorithms: Tink, Spring Security
//! and Jasypt.
//!
//! Sources, read on 22 December 2026:
//!
//! * the Java platform 21, the packages `java.security.spec` and
//!   `javax.crypto.spec`, and the Java Security Standard Algorithm Names
//! * RFC 8018, sections 6.1 and 6.2, for the key derivation of PBES1 and PBES2
//! * Tink, the classes `*KeyTemplates`, `Predefined*Parameters` and
//!   `*KeyManager` of tink-java, where each of the names stands
//! * Spring Security 7, the package `org.springframework.security.crypto`
//! * Jasypt 1.9, the packages `org.jasypt.util` and `org.jasypt.encryption.pbe`

mod android;
mod defaults;

use std::ops::Range;

use super::calls::Row;
use super::split::Kind;
use super::{Code, Language, Outcome, Value};
use crate::knowledge::{names, oids};
use crate::model::{AlgorithmSpec, Family, Function};

/// What stands for the algorithm of `new PBEParameterSpec(salt, 20)` where
/// the file does not say which derivation takes it.
pub const UNNAMED_DERIVATION: &str = "password-based key derivation";

const DERIVE: Option<Function> = Some(Function::Keyderive);
const KEYGEN: Option<Function> = Some(Function::Keygen);
const HASH: Option<Function> = Some(Function::Digest);
const ANY: Option<Function> = None;

/// More calls, in the form of the tables of [`super::calls`].
pub(super) const MORE: &[Row] = &[
    ("new RSAKeyGenParameterSpec", "RSA{#0}", KEYGEN),
    ("new DHGenParameterSpec", "DH{#0}", KEYGEN),
    ("new DSAGenParameterSpec", "DSA{#0}", KEYGEN),
    ("new NamedParameterSpec", "{0?}", ANY),
    ("new OAEPParameterSpec", "RSAES-OAEP-{0}", ANY),
    ("new PSSParameterSpec", "RSA-PSS-{0}", ANY),
    ("SecureRandom.getInstance", "{0?}", Some(Function::Generate)),
    // Spring Security
    ("new BCryptPasswordEncoder", "bcrypt", HASH),
    ("new SCryptPasswordEncoder", "scrypt", HASH),
    // "Argon2Parameters.ARGON2_id"
    ("new Argon2PasswordEncoder", "Argon2id", HASH),
    (
        "Argon2PasswordEncoder.defaultsForSpringSecurity_v5_2",
        "Argon2id",
        HASH,
    ),
    (
        "Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8",
        "Argon2id",
        HASH,
    ),
    (
        "SCryptPasswordEncoder.defaultsForSpringSecurity_v4_1",
        "scrypt",
        HASH,
    ),
    (
        "SCryptPasswordEncoder.defaultsForSpringSecurity_v5_8",
        "scrypt",
        HASH,
    ),
    // New passwords get bcrypt; the others only check what is stored.
    (
        "PasswordEncoderFactories.createDelegatingPasswordEncoder",
        "bcrypt",
        HASH,
    ),
    ("new MessageDigestPasswordEncoder", "{0}", HASH),
    ("new StandardPasswordEncoder", "SHA-256", HASH),
    ("new Md4PasswordEncoder", "MD4", HASH),
    ("new LdapShaPasswordEncoder", "SHA-1", HASH),
    ("BCrypt.gensalt", "bcrypt", HASH),
    ("BCrypt.hashpw", "bcrypt", HASH),
    ("BCrypt.checkpw", "bcrypt", Some(Function::Verify)),
];

/// The templates of Tink: the name without its ending for the format of the
/// output, and the algorithms that it stands for.
const TEMPLATES: &[(&str, &[&str])] = &[
    ("AES128_GCM", &["AES-128-GCM"]),
    ("AES256_GCM", &["AES-256-GCM"]),
    ("AES128_EAX", &["AES-128-EAX"]),
    ("AES256_EAX", &["AES-256-EAX"]),
    ("AES128_CTR_HMAC_SHA256", &["AES-128-CTR", "HMAC-SHA-256"]),
    ("AES256_CTR_HMAC_SHA256", &["AES-256-CTR", "HMAC-SHA-256"]),
    ("CHACHA20_POLY1305", &["ChaCha20-Poly1305"]),
    ("XCHACHA20_POLY1305", &["XChaCha20-Poly1305"]),
    ("AES256_SIV", &["AES-256-SIV"]),
    ("AES_CMAC", &["AES-CMAC"]),
    ("AES256_CMAC", &["AES-CMAC"]),
    ("HMAC_SHA256_128BITTAG", &["HMAC-SHA-256"]),
    ("HMAC_SHA256_256BITTAG", &["HMAC-SHA-256"]),
    ("HMAC_SHA512_128BITTAG", &["HMAC-SHA-512"]),
    ("HMAC_SHA512_256BITTAG", &["HMAC-SHA-512"]),
    ("HMAC_SHA512_512BITTAG", &["HMAC-SHA-512"]),
    ("ECDSA_P256", &["ECDSA-P-256"]),
    ("ECDSA_P384", &["ECDSA-P-384"]),
    ("ECDSA_P384_SHA384", &["ECDSA-P-384-SHA-384"]),
    ("ECDSA_P384_SHA512", &["ECDSA-P-384-SHA-512"]),
    ("ECDSA_P521", &["ECDSA-P-521"]),
    ("ED25519", &["Ed25519"]),
    (
        "RSA_SSA_PKCS1_3072_SHA256",
        &["RSASSA-PKCS1-v1_5-SHA-256 3072"],
    ),
    (
        "RSA_SSA_PKCS1_4096_SHA512",
        &["RSASSA-PKCS1-v1_5-SHA-512 4096"],
    ),
    ("RSA_SSA_PSS_3072_SHA256", &["RSA-PSS-SHA-256 3072"]),
    (
        "RSA_SSA_PSS_3072_SHA256_SHA256_32",
        &["RSA-PSS-SHA-256 3072"],
    ),
    ("RSA_SSA_PSS_4096_SHA512", &["RSA-PSS-SHA-512 4096"]),
    (
        "RSA_SSA_PSS_4096_SHA512_SHA512_64",
        &["RSA-PSS-SHA-512 4096"],
    ),
    (
        "ECIES_P256_HKDF_HMAC_SHA256_AES128_GCM",
        &["ECIES-P-256", "HKDF-SHA-256", "AES-128-GCM"],
    ),
    (
        "ECIES_P256_HKDF_HMAC_SHA256_AES128_CTR_HMAC_SHA256",
        &["ECIES-P-256", "HKDF-SHA-256", "AES-128-CTR", "HMAC-SHA-256"],
    ),
    (
        "HPKE_P256_HKDF_SHA256_AES_128_GCM",
        &["ECDH-P-256", "HKDF-SHA-256", "AES-128-GCM"],
    ),
    (
        "HPKE_X25519_HKDF_SHA256_AES_128_GCM",
        &["X25519", "HKDF-SHA-256", "AES-128-GCM"],
    ),
    (
        "HPKE_XWING_HKDF_SHA256_CHACHA20_POLY1305",
        &["X-Wing", "HKDF-SHA-256", "ChaCha20-Poly1305"],
    ),
    (
        "DHKEM_P256_HKDF_SHA256_HKDF_SHA256_AES_128_GCM",
        &["ECDH-P-256", "HKDF-SHA-256", "AES-128-GCM"],
    ),
    (
        "DHKEM_P256_HKDF_SHA256_HKDF_SHA256_AES_256_GCM",
        &["ECDH-P-256", "HKDF-SHA-256", "AES-256-GCM"],
    ),
    (
        "DHKEM_P384_HKDF_SHA384_HKDF_SHA384_AES_128_GCM",
        &["ECDH-P-384", "HKDF-SHA-384", "AES-128-GCM"],
    ),
    (
        "DHKEM_P384_HKDF_SHA384_HKDF_SHA384_AES_256_GCM",
        &["ECDH-P-384", "HKDF-SHA-384", "AES-256-GCM"],
    ),
    (
        "DHKEM_P521_HKDF_SHA512_HKDF_SHA512_AES_128_GCM",
        &["ECDH-P-521", "HKDF-SHA-512", "AES-128-GCM"],
    ),
    (
        "DHKEM_P521_HKDF_SHA512_HKDF_SHA512_AES_256_GCM",
        &["ECDH-P-521", "HKDF-SHA-512", "AES-256-GCM"],
    ),
    (
        "DHKEM_X25519_HKDF_SHA256_HKDF_SHA256_AES_128_GCM",
        &["X25519", "HKDF-SHA-256", "AES-128-GCM"],
    ),
    (
        "DHKEM_X25519_HKDF_SHA256_HKDF_SHA256_AES_256_GCM",
        &["X25519", "HKDF-SHA-256", "AES-256-GCM"],
    ),
    (
        "DHKEM_X25519_HKDF_SHA256_HKDF_SHA256_CHACHA20_POLY1305",
        &["X25519", "HKDF-SHA-256", "ChaCha20-Poly1305"],
    ),
    ("AES128_GCM_HKDF", &["AES-128-GCM", "HKDF-SHA-256"]),
    ("AES256_GCM_HKDF", &["AES-256-GCM", "HKDF-SHA-256"]),
    ("HKDF_SHA256", &["HKDF-SHA-256"]),
    ("HMAC_SHA256_PRF", &["HMAC-SHA-256"]),
    ("HMAC_SHA512_PRF", &["HMAC-SHA-512"]),
    ("AES_CMAC_PRF", &["AES-CMAC"]),
    ("AES256_CMAC_PRF", &["AES-CMAC"]),
];

/// The endings of the names of templates that change no algorithm: how the
/// output is written, and the size of a segment of a stream.
const ENDINGS: &[&str] = &[
    "_RAW",
    "_NO_PREFIX",
    "_WITHOUT_PREFIX",
    "_COMPRESSED",
    "_IEEE_P1363",
    "_F4",
    "_1MB",
    "_4KB",
];

fn template(name: &str) -> Option<&'static [&'static str]> {
    let mut name = name.replace("_COMPRESSED_HKDF_", "_HKDF_");
    for _ in 0..4 {
        if let Some((_, algorithms)) = TEMPLATES.iter().find(|(known, _)| *known == name) {
            return Some(algorithms);
        }
        let ending = ENDINGS.iter().find(|ending| name.ends_with(*ending))?;
        name.truncate(name.len() - ending.len());
    }
    None
}

/// Whether a constant is a template of Tink that this tool knows.
pub(super) fn is_template(class: &str, constant: &str) -> bool {
    let is_class = class.ends_with("KeyTemplates")
        || (class.starts_with("Predefined") && class.ends_with("Parameters"));
    is_class && template(constant).is_some()
}

/// The encryptors of Jasypt with an algorithm of their own: the cipher as
/// Java names it.
const JASYPT: &[(&str, &str)] = &[
    ("BasicTextEncryptor", "PBEWithMD5AndDES"),
    ("BasicBinaryEncryptor", "PBEWithMD5AndDES"),
    ("BasicIntegerNumberEncryptor", "PBEWithMD5AndDES"),
    ("BasicDecimalNumberEncryptor", "PBEWithMD5AndDES"),
    ("StrongTextEncryptor", "PBEWithMD5AndTripleDES"),
    ("StrongBinaryEncryptor", "PBEWithMD5AndTripleDES"),
    ("StrongIntegerNumberEncryptor", "PBEWithMD5AndTripleDES"),
    ("StrongDecimalNumberEncryptor", "PBEWithMD5AndTripleDES"),
    ("AES256TextEncryptor", "PBEWithHMACSHA512AndAES_256"),
    ("AES256BinaryEncryptor", "PBEWithHMACSHA512AndAES_256"),
    (
        "AES256IntegerNumberEncryptor",
        "PBEWithHMACSHA512AndAES_256",
    ),
    (
        "AES256DecimalNumberEncryptor",
        "PBEWithHMACSHA512AndAES_256",
    ),
];

/// Those that a program tells the algorithm, with the one that they take
/// without: "The default algorithm to be used if none specified".
const JASYPT_TOLD: &[&str] = &[
    "StandardPBEStringEncryptor",
    "StandardPBEByteEncryptor",
    "StandardPBEBigIntegerEncryptor",
    "StandardPBEBigDecimalEncryptor",
    "PooledPBEStringEncryptor",
    "PooledPBEByteEncryptor",
];

/// The digesters of Jasypt: the class, the hash and how often it is taken.
const JASYPT_HASHES: &[(&str, &str, u32)] = &[
    ("BasicPasswordEncryptor", "MD5", 1_000),
    ("StrongPasswordEncryptor", "SHA-256", 100_000),
];

/// What an object identifier in the place of a name stands for, under a name
/// that this tool reads. `before`: what the table has in front of it.
pub(super) fn of_identifier(before: &str, text: &str) -> Option<String> {
    let bare = text
        .get(..4)
        .filter(|start| start.eq_ignore_ascii_case("OID."))
        .and_then(|start| text.get(start.len()..))
        .unwrap_or(text);
    let digits = bare.bytes().filter(u8::is_ascii_digit).count();
    let is_one = bare.len() <= 64
        && bare.matches('.').count() >= 2
        && digits > 2
        && bare
            .split('.')
            .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()));
    if !is_one {
        return None;
    }
    if before == "EC-" {
        return oids::curve(bare)
            .map(|(_, name)| name.to_string())
            .filter(|name| names::parse(&format!("EC-{name}")).is_some());
    }
    // Where a table has something in front, it is a hash that belongs there.
    let spec = oids::algorithm(bare)?;
    let name = spec.name();
    (names::parse(&name).as_ref() == Some(&spec)).then_some(name)
}

/// How the key of a password-based cipher is made, by the name of the cipher
/// in Java: PBES1 with PBKDF1, PBES2 and the name of a derivation with
/// PBKDF2, the ciphers of PKCS #12 with its own function. `None` for a cipher
/// of which the documents do not say it.
fn derivation(name: &str) -> Option<AlgorithmSpec> {
    let lower = name.to_ascii_lowercase();
    if let Some(hash) = lower.strip_prefix("pbkdf2withhmac") {
        let hash = hash.split("and").next().unwrap_or(hash);
        return names::parse(&format!("PBKDF2-HMAC-{hash}"));
    }
    let (function, cipher) = defaults::parts_of(name)?;
    let (function, cipher) = (function.as_str(), cipher.as_str());
    if let Some(hash) = function.strip_prefix("hmac") {
        return names::parse(&format!("PBKDF2-HMAC-{hash}"));
    }
    // RFC 7292, appendix C: "pbeWithSHAAnd3-KeyTripleDES-CBC", which Java
    // calls "PBEWithSHA1AndDESede".
    let of_pkcs12 = matches!(
        cipher,
        "desede"
            | "rc2_40"
            | "rc2_128"
            | "rc4_40"
            | "rc4_128"
            | "3-keytripledes-cbc"
            | "2-keytripledes-cbc"
            | "128bitrc2-cbc"
            | "40bitrc2-cbc"
            | "128bitrc4"
            | "40bitrc4"
    );
    if of_pkcs12 && matches!(function, "sha" | "sha1") {
        return names::parse("PKCS12-KDF-SHA-1");
    }
    // No standard has this one. Java hashes the password and each half of the
    // salt with MD5 (`deriveCipherKey` in `PBES1Core.java` of OpenJDK), so the
    // hash itself is named.
    if function == "md5" && cipher == "tripledes" {
        return names::parse("MD5");
    }
    // RFC 8018, appendix A.3: MD2, MD5 or SHA-1 with DES or RC2.
    let of_pbes1 = matches!(function, "md2" | "md5" | "sha1") && matches!(cipher, "des" | "rc2");
    of_pbes1
        .then(|| names::parse(&format!("PBKDF1-{function}")))
        .flatten()
}

/// The most names of a file that its other calls are compared with.
const MOST_NAMES: usize = 1_000;

/// What the calls of a file are compared with.
#[derive(Default)]
struct File {
    /// The functions
    bodies: Vec<(Range<usize>, Option<usize>)>,
    /// The derivations that the names in `getInstance` stand for
    derivations: Vec<(usize, AlgorithmSpec)>,
    /// The names that `getInstance` is given
    named: Vec<(usize, String)>,
    /// Whether the file has settings that can be those of RSA-OAEP
    oaep_is_set: bool,
    /// The names that `setAlgorithm` is given; `None` for one that is not
    /// known
    told: Vec<Option<String>>,
    /// Whether the file handles the private keys of a store
    handles_keys: bool,
    android: bool,
    /// Whether the file uses Jasypt
    jasypt: bool,
    /// Whether the file uses Tink
    tink: bool,
}

impl File {
    fn derivations_in(&self, part: &Range<usize>) -> Vec<AlgorithmSpec> {
        let mut found: Vec<AlgorithmSpec> = Vec::new();
        for (at, spec) in &self.derivations {
            if part.contains(at) && !found.contains(spec) {
                found.push(spec.clone());
            }
        }
        found
    }
}

/// The classes of Java itself (`java.security`, `javax.crypto`,
/// `javax.net.ssl`) whose calls this tool reads.
pub(super) const OF_JAVA: &[&str] = &[
    "AlgorithmParameterGenerator",
    "AlgorithmParameters",
    "Cipher",
    "KDF",
    "KEM",
    "KeyAgreement",
    "KeyFactory",
    "KeyGenerator",
    "KeyPairGenerator",
    "KeyStore",
    "Mac",
    "MessageDigest",
    "NamedParameterSpec",
    "PBEKeySpec",
    "PBEParameterSpec",
    "SSLContext",
    "SSLParameters",
    "SecretKeyFactory",
    "SecretKeySpec",
    "SecureRandom",
    "Signature",
];

impl Code<'_> {
    /// What no table of calls can hold.
    pub(super) fn look_further(&mut self) {
        match self.language {
            Language::Java => self.more_of_java(),
            Language::C => self.more_of_c(),
            Language::Go => self.more_of_go(),
            _ => {}
        }
        self.lists_of_ssh();
        self.unchecked_partners();
    }

    /// `import com.example.MessageDigest;`: a class of another package under
    /// the name of one of Java itself is not the one of Java.
    pub(super) fn class_of_another_package(&mut self, import: usize) {
        let mut first = import + 1;
        // `import _root_.java.security.MessageDigest` of Scala
        if self.is_word(first, "_root_") {
            first += 2;
        }
        // `static_imports` looks at the package of a static import.
        if self.is_word(first, "static") || self.is_package_of_java(first) {
            return;
        }
        let line = self.line(import);
        for at in first..first + 60 {
            if self.is_sign(at, ";") || self.line(at) != line {
                break;
            }
            let Some(word) = self.word(at).filter(|word| OF_JAVA.contains(word)) else {
                continue;
            };
            if self.is_sign(at + 1, ".") {
                continue;
            }
            // `MessageDigest as Digest`, `{MessageDigest => Digest}`
            let other = if self.is_word(at + 1, "as") {
                self.word(at + 2)
            } else if self.is_sign(at + 1, "=") && self.is_sign(at + 2, ">") {
                self.word(at + 3)
            } else {
                None
            };
            self.own.insert(other.unwrap_or(word).to_string());
        }
    }

    /// Whether a package is one of Java itself. `com.sun.net.ssl` is where the
    /// classes for TLS stood at first, and `javacard` has them for smart cards.
    pub(super) fn is_package_of_java(&self, first: usize) -> bool {
        let first = first + 2 * usize::from(self.is_word(first, "_root_"));
        matches!(
            self.text(first),
            "java" | "javax" | "javacard" | "javacardx"
        ) || (self.is_word(first, "com") && self.is_word(first + 2, "sun"))
    }

    /// Whether a name begins with a class that the program has itself, under
    /// the name of one of a library.
    pub(super) fn is_class_of_its_own(&self, parts: &[&str]) -> bool {
        self.language == Language::Java
            && parts.first().is_some_and(|first| {
                first.starts_with(|c: char| c.is_ascii_uppercase()) && self.own.contains(*first)
            })
    }

    /// What the tables of calls cannot say of a program for Java.
    fn more_of_java(&mut self) {
        let words: Vec<usize> = (0..self.tokens.len())
            .filter(|at| {
                self.word(*at).is_some_and(|word| {
                    word.ends_with("KeyTemplates")
                        || word.ends_with("Encryptor")
                        || (word.starts_with("Predefined") && word.ends_with("Parameters"))
                        || matches!(
                            word,
                            "PBEKeySpec"
                                | "Builder"
                                | "PBEParameterSpec"
                                | "NamedParameterSpec"
                                | "Encryptors"
                                | "Pbkdf2PasswordEncoder"
                                | "KeyStore"
                                | "buildHash"
                                | "buildHMAC"
                                | "buildCTR"
                        )
                })
            })
            .take(super::MOST_FINDS)
            .collect();
        if words.is_empty() && !self.names_a_cipher_of_java() {
            return;
        }
        if self.other_bracket.is_empty() {
            self.match_brackets();
            self.collect();
        }
        let file = self.of_the_whole_file();
        let mut covered = Vec::new();
        for at in words {
            if self.stopped {
                break;
            }
            if self.is_class_of_its_own(&[self.text(at)]) {
                continue;
            }
            match self.text(at) {
                "Builder" if file.android => self.android_key(at),
                "PBEKeySpec" => covered.extend(self.password_spec(at, 2, &file)),
                "PBEParameterSpec" => covered.extend(self.password_spec(at, 1, &file)),
                "NamedParameterSpec" => self.named_parameters(at),
                "Encryptors" => self.encryptor_of_spring(at),
                "Pbkdf2PasswordEncoder" => self.pbkdf2_of_spring(at),
                "KeyStore" => self.key_store(at, &file),
                "buildHash" => self.generator_of_bouncy_castle(at, "Hash_DRBG"),
                "buildHMAC" => self.generator_of_bouncy_castle(at, "HMAC_DRBG"),
                "buildCTR" => self.generator_of_bouncy_castle(at, "CTR_DRBG"),
                word if word.ends_with("Encryptor") => self.encryptor_of_jasypt(at, &file),
                _ if file.tink => self.template_of_tink(at),
                _ => {}
            }
        }
        self.say_the_defaults_of_java(&file, &covered);
        self.settle_steps();
    }

    /// `new SP800SecureRandomBuilder().buildCTR(...)`: the mechanisms of
    /// SP 800-90A, each with its own call:
    /// <https://github.com/bcgit/bc-java/blob/main/core/src/main/java/org/bouncycastle/crypto/prng/SP800SecureRandomBuilder.java>
    fn generator_of_bouncy_castle(&mut self, at: usize, mechanism: &str) {
        let called = self.is_sign(at + 1, "(")
            && at
                .checked_sub(1)
                .is_some_and(|point| self.is_sign(point, "."));
        if !called || crate::parse::pem::find(self.data, b"SP800SecureRandomBuilder").is_none() {
            return;
        }
        if let Some(spec) = names::parse(mechanism) {
            let symbol = format!("SP800SecureRandomBuilder.{}", self.text(at));
            self.add(at, spec, Some(Function::Generate), symbol, false);
        }
    }

    /// Whether the word is the class of a new object, also in the languages
    /// that write no `new`: not its import, its definition or its type.
    fn is_made_in_java(&self, at: usize) -> bool {
        if !self.is_sign(at + 1, "(") || self.own.contains(&self.folded(self.text(at))) {
            return false;
        }
        let (_, start) = self.path(at);
        let Some(before) = self.before(start) else {
            return false;
        };
        self.is_word(before, "new")
            || (self.kind(before) == Some(Kind::Sign)
                && matches!(self.text(before), "=" | "(" | "," | ":" | "{" | "." | ">"))
            || self.is_word(before, "return")
    }

    /// `new PBEKeySpec(password, salt, 1000, 256)`: the rounds of the
    /// derivation that the same function names. The part of the file whose
    /// only derivation it is.
    fn password_spec(
        &mut self,
        at: usize,
        place: usize,
        file: &File,
    ) -> Option<(Range<usize>, AlgorithmSpec)> {
        if !self.is_made_in_java(at) {
            return None;
        }
        let arguments = self.arguments(at);
        let part = arguments.get(place).cloned()?;
        let rounds = self.worked_out(part, 0)?;
        // The outermost function around it, else the file.
        let mut body = file
            .bodies
            .iter()
            .find(|(body, _)| body.contains(&at))
            .map_or(0..self.tokens.len(), |(body, _)| body.clone());
        let mut found = file.derivations_in(&body);
        if found.is_empty() {
            body = 0..self.tokens.len();
            found = file.derivations_in(&body);
        }
        let spec = match found.as_slice() {
            [only] => only.clone(),
            _ => AlgorithmSpec::unknown(UNNAMED_DERIVATION),
        };
        let symbol = format!("new {}", self.text(at));
        self.add(at, spec.clone(), DERIVE, symbol, false);
        self.state_rounds(rounds);
        self.say_what_a_hash_is_for(&spec);
        Some((body, spec))
    }

    /// What the calls of a file are compared with, gathered once.
    fn of_the_whole_file(&mut self) -> File {
        let mut file = File {
            bodies: self.bodies(),
            jasypt: crate::parse::pem::find(self.data, b"jasypt").is_some(),
            tink: crate::parse::pem::find(self.data, b"crypto.tink").is_some(),
            ..File::default()
        };
        for at in 0..self.tokens.len() {
            let Some(word) = self.word(at) else {
                continue;
            };
            match word {
                "android"
                    if self.is_sign(at + 1, ".")
                        && self.is_word(at + 2, "security")
                        && self.is_sign(at + 3, ".")
                        && self.is_word(at + 4, "keystore") =>
                {
                    file.android = true
                }
                "OAEPParameterSpec" | "AlgorithmParameterSpec" | "AlgorithmParameters" => {
                    file.oaep_is_set = true;
                }
                "getKey" | "setKeyEntry" | "getEntry" | "setEntry" | "PrivateKeyEntry"
                | "KeyManagerFactory" => file.handles_keys = true,
                "getInstance" | "setAlgorithm" if self.is_sign(at + 1, "(") => {
                    let told = word == "setAlgorithm";
                    let full = file.named.len() >= MOST_NAMES || file.told.len() >= MOST_NAMES;
                    let Some(first) = self.arguments(at).first().cloned().filter(|_| !full) else {
                        continue;
                    };
                    let name = match self.value(first, 0) {
                        Value::Name(name) => Some(name),
                        _ => None,
                    };
                    if told {
                        file.told.push(name);
                    } else if let Some(name) = name {
                        if let Some(spec) = derivation(&name) {
                            file.derivations.push((at, spec));
                        }
                        file.named.push((at, name));
                    }
                }
                _ => {}
            }
        }
        file.told.dedup();
        file
    }

    /// `NamedParameterSpec.X25519`, `NamedParameterSpec.ML_KEM_768`.
    fn named_parameters(&mut self, at: usize) {
        if !self.is_sign(at + 1, ".") || self.is_sign(at + 3, "(") {
            return;
        }
        let Some(name) = self.word(at + 2) else {
            return;
        };
        if let Some(spec) = names::parse(&name.replace('_', "-")) {
            let symbol = format!("NamedParameterSpec.{name}");
            self.add(at + 2, spec, None, symbol, false);
        }
    }

    /// `AeadKeyTemplates.AES256_GCM`, `KeyTemplates.get("AES256_GCM")`,
    /// `PredefinedAeadParameters.AES256_GCM`.
    fn template_of_tink(&mut self, at: usize) {
        if !self.is_sign(at + 1, ".") {
            return;
        }
        let class = self.text(at);
        let Some(member) = self.word(at + 2) else {
            return;
        };
        let name = if member == "get" && class == "KeyTemplates" {
            match self.arguments(at + 2).first().cloned() {
                Some(part) => match self.value(part, 0) {
                    Value::Name(name) => name,
                    _ => {
                        let symbol = "KeyTemplates.get".to_string();
                        self.settle(at + 2, Outcome::AtRunTime, None, symbol);
                        return;
                    }
                },
                None => return,
            }
        } else {
            member.to_string()
        };
        // Post-quantum names are their own.
        let algorithms: Vec<String> = match template(&name) {
            Some(algorithms) => algorithms.iter().map(|name| (*name).to_string()).collect(),
            None if name.starts_with("ML_DSA_") || name.starts_with("SLH_DSA_") => {
                vec![name.trim_end_matches("_NO_PREFIX").replace('_', "-")]
            }
            // A template that this tool does not know is said, not left out.
            None if name.len() > 4
                && name
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_') =>
            {
                let symbol = format!("{class}.{member}");
                self.add(at + 2, AlgorithmSpec::unknown(name), None, symbol, false);
                return;
            }
            None => return,
        };
        for algorithm in algorithms {
            let (name, bits) = match algorithm.split_once(' ') {
                Some((name, bits)) => (name, bits.parse::<u32>().ok()),
                None => (algorithm.as_str(), None),
            };
            if let Some(spec) = names::parse(name) {
                let spec = if spec.key_bits.is_none() {
                    spec.maybe_bits(bits)
                } else {
                    spec
                };
                let symbol = format!("{class}.{member}");
                self.add(at + 2, spec, None, symbol, false);
            }
        }
    }

    /// `Encryptors.stronger(password, salt)`: "256 bit AES encryption with
    /// Galois Counter Mode (GCM). Derives the secret key using PKCS #5's
    /// PBKDF2". The others use CBC.
    fn encryptor_of_spring(&mut self, at: usize) {
        if !self.is_sign(at + 1, ".") || !self.is_sign(at + 3, "(") {
            return;
        }
        let Some(call) = self.word(at + 2) else {
            return;
        };
        let cipher = match call {
            "stronger" | "delux" => "AES-256-GCM",
            "standard" | "text" | "queryableText" => "AES-256-CBC",
            _ => return,
        };
        let symbol = format!("Encryptors.{call}");
        for (algorithm, function) in [(cipher, Function::Encrypt), ("PBKDF2", Function::Keyderive)]
        {
            if let Some(spec) = names::parse(algorithm) {
                self.add(at + 2, spec, Some(function), symbol.clone(), false);
            }
        }
    }

    /// `new Pbkdf2PasswordEncoder(secret, saltLength, iterations, algorithm)`
    /// and the two ways to take the defaults.
    fn pbkdf2_of_spring(&mut self, at: usize) {
        let defaults = self
            .is_sign(at + 1, ".")
            .then(|| self.word(at + 2))
            .flatten()
            .and_then(|call| match call {
                "defaultsForSpringSecurity_v5_5" => Some(("PBKDF2-HMAC-SHA-1", 185_000)),
                "defaultsForSpringSecurity_v5_8" => Some(("PBKDF2-HMAC-SHA-256", 310_000)),
                _ => None,
            });
        if let Some((algorithm, rounds)) = defaults {
            if let Some(spec) = names::parse(algorithm) {
                let symbol = format!("Pbkdf2PasswordEncoder.{}", self.text(at + 2));
                self.add(at + 2, spec, DERIVE, symbol, false);
                self.state_rounds(rounds);
            }
            return;
        }
        if !self.is_made_in_java(at) {
            return;
        }
        let arguments = self.arguments(at);
        let algorithm = arguments
            .get(3)
            .cloned()
            .and_then(|part| (part.start..part.end).find_map(|at| derivation(self.word(at)?)));
        let Some(spec) = algorithm.or_else(|| names::parse("PBKDF2")) else {
            return;
        };
        let symbol = "new Pbkdf2PasswordEncoder".to_string();
        self.add(at, spec, DERIVE, symbol, false);
        if let Some(rounds) = arguments
            .get(2)
            .cloned()
            .and_then(|part| self.worked_out(part, 0))
        {
            self.state_rounds(rounds);
        }
    }

    /// The encryptors of Jasypt.
    fn encryptor_of_jasypt(&mut self, at: usize, file: &File) {
        if !file.jasypt || !self.is_made_in_java(at) {
            return;
        }
        let class = self.text(at);
        let symbol = format!("new {class}");
        if let Some((_, hash, rounds)) = JASYPT_HASHES.iter().find(|(name, ..)| *name == class) {
            if let Some(spec) = names::parse(hash) {
                self.add(at, spec, HASH, symbol, false);
                if let Some(find) = self.finds.last_mut() {
                    find.note = Some(format!("{rounds} times"));
                }
            }
            return;
        }
        let known = JASYPT.iter().find(|(name, _)| *name == class);
        let name = if let Some((_, name)) = known {
            Some((*name).to_string())
        } else if JASYPT_TOLD.contains(&class) {
            // `encryptor.setAlgorithm("PBEWithMD5AndTripleDES")`
            match file.told.as_slice() {
                [] => Some("PBEWithMD5AndDES".to_string()),
                [only] => only.clone(),
                _ => None,
            }
        } else {
            return;
        };
        let Some(name) = name else {
            self.settle(at, Outcome::AtRunTime, None, symbol);
            return;
        };
        if let Some(spec) = names::parse(&name) {
            let spec = defaults::cipher_of(&name, spec);
            self.add(at, spec, None, symbol.clone(), false);
        }
        if let Some(spec) = derivation(&name) {
            self.add_derivation(at, spec, symbol);
        } else if let Some(note) = defaults::note_of_hash(&name) {
            if let Some(find) = self.finds.last_mut() {
                find.note = Some(note);
            }
        }
    }

    /// `KeyStore.getInstance("JKS")` in a program that also handles the
    /// private keys of a store: they are protected in one way only. A store of
    /// certificates alone has none, and the other types do not name theirs.
    fn key_store(&mut self, at: usize, file: &File) {
        if !self.is_sign(at + 1, ".")
            || self.word(at + 2) != Some("getInstance")
            || !self.is_sign(at + 3, "(")
        {
            return;
        }
        let first = self.arguments(at + 2).first().cloned();
        let Some(Value::Name(name)) = first.map(|part| self.value(part, 0)) else {
            return;
        };
        if name.eq_ignore_ascii_case("jks") && file.handles_keys {
            let spec = AlgorithmSpec::new(Family::JksKeyProtector);
            let symbol = "KeyStore.getInstance".to_string();
            self.add(at + 2, spec, None, symbol, false);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{found, scanned, NOW};
    use super::*;
    use crate::scan::ScanOptions;

    fn java(body: &str) -> Vec<String> {
        let import = "import com.google.crypto.tink.*;";
        found(
            "A.java",
            &format!("{import} class A {{ void f() {{\n{body}\n}} }}\n"),
        )
    }

    #[test]
    fn templates_name_what_the_tool_reads() {
        for (name, algorithms) in TEMPLATES {
            for algorithm in *algorithms {
                let name_only = algorithm.split(' ').next().unwrap();
                assert!(names::parse(name_only).is_some(), "{name}: {algorithm}");
            }
            assert_eq!(template(name), Some(*algorithms), "{name}");
        }
        assert_eq!(template("AES128_GCM_RAW"), Some(&["AES-128-GCM"][..]));
        assert_eq!(
            template("RSA_SSA_PKCS1_3072_SHA256_F4_WITHOUT_PREFIX"),
            Some(&["RSASSA-PKCS1-v1_5-SHA-256 3072"][..])
        );
        assert!(template("AES128").is_none());
        for (_, name) in JASYPT {
            assert!(names::parse(name).is_some(), "{name}");
            assert!(derivation(name).is_some(), "{name}");
        }
    }

    /// The mechanisms of SP 800-90A have a call each. The same calls of
    /// another builder make no generator.
    #[test]
    fn generators_of_bouncy_castle() {
        let of = |body: &str| {
            found(
                "G.java",
                &format!("import org.bouncycastle.crypto.prng.*;\nclass G {{ void f() {{\n{body}\n}} }}\n"),
            )
        };
        assert_eq!(
            of("r = new SP800SecureRandomBuilder(e, true).buildHash(d, nonce, false);\nr = new SP800SecureRandomBuilder().buildHMAC(m, nonce, false);\nr = new SP800SecureRandomBuilder().buildCTR(c, 256, nonce, false);"),
            ["CTR_DRBG@5", "HMAC_DRBG@4", "Hash_DRBG@3"]
        );
        assert!(of("index = table.buildHash(rows);").is_empty());
    }

    #[test]
    fn specifications_of_keys() {
        let mut wrong = Vec::new();
        for (text, want) in [
            (
                "g.initialize(new RSAKeyGenParameterSpec(1024, RSAKeyGenParameterSpec.F4));",
                "RSA-1024@2",
            ),
            ("g.init(new DHGenParameterSpec(512, 128));", "FFDH-512@2"),
            ("g.init(new DSAGenParameterSpec(2048, 256));", "DSA-2048@2"),
            ("g.initialize(new NamedParameterSpec(\"X448\"));", "x448@2"),
            ("g.initialize(NamedParameterSpec.X25519);", "x25519@2"),
            (
                "g.initialize(new ECGenParameterSpec(\"secp256k1\"));",
                "EC-secp256k1@2",
            ),
            (
                "Signature.getInstance(\"1.2.840.113549.1.1.11\");",
                "RSA-PKCS1-1.5-SHA-256@2",
            ),
            (
                "MessageDigest.getInstance(\"OID.1.3.14.3.2.26\");",
                "SHA-1@2",
            ),
            ("SecureRandom.getInstance(\"SHA1PRNG\");", "SHA1PRNG@2"),
            ("KeyTemplates.get(\"AES256_GCM\");", "AES-256-GCM@2"),
            (
                "KeysetHandle.generateNew(AeadKeyTemplates.AES128_EAX);",
                "AES-128-EAX@2",
            ),
            (
                "KeysetHandle.generateNew(SignatureKeyTemplates.ECDSA_P384);",
                "ECDSA-P-384@2",
            ),
        ] {
            let all = java(text);
            if !all.iter().any(|one| one == want) {
                wrong.push((text, want, all));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
        // A template of tomorrow is said, and a class of the same name in
        // another program is no template.
        let new = java("KeysetHandle.generateNew(AeadKeyTemplates.NEW_CIPHER_2);");
        assert_eq!(new, ["Unknown (NEW_CIPHER_2)@2"]);
        let other = "class A { Object f() { return MyKeyTemplates.AES256_GCM; } }\n";
        assert!(found("A.java", other).is_empty());
        // The generator of the system.
        for text in [
            "SecureRandom.getInstance(\"NativePRNGNonBlocking\");",
            "SecureRandom.getInstanceStrong();",
            "KeyStore.getInstance(\"PKCS12\").load(in, p);",
        ] {
            assert!(java(text).is_empty(), "{text}: {:?}", java(text));
        }
        assert_eq!(of_identifier("", "10.0.0.1"), None);
        assert_eq!(of_identifier("", "1.2.3.4.5.6"), None);
        assert_eq!(of_identifier("HMAC-", "SHA-256"), None);
    }

    fn rounds(body: &str) -> Vec<String> {
        let text = format!("class A {{\n static final int ROUNDS = 500;\n{body}\n}}\n");
        let inv = scanned(&[("A.java", &text)], &ScanOptions::at(NOW));
        inv.assets()
            .filter_map(|asset| {
                let rounds = asset.properties.get(super::super::ITERATIONS)?;
                Some(format!("{} {rounds}", asset.name))
            })
            .collect()
    }

    #[test]
    fn rounds_of_password_specifications() {
        let mut wrong = Vec::new();
        for (body, want) in [
            (
                "Object f() { KeySpec s = new PBEKeySpec(p, salt, ROUNDS, 256);\n return SecretKeyFactory.getInstance(\"PBKDF2WithHmacSHA1\").generateSecret(s); }",
                "PBKDF2-SHA-1 500",
            ),
            (
                "void f() { SecretKeyFactory k = SecretKeyFactory.getInstance(\"PBEWithMD5AndDES\");\n c.init(1, key, new PBEParameterSpec(salt, 20)); }",
                "PBKDF1-MD5 20",
            ),
            (
                "void f() { SecretKeyFactory k = SecretKeyFactory.getInstance(\"PBEWithMD5AndTripleDES\");\n c.init(1, key, new PBEParameterSpec(salt, 20)); }",
                "MD5 20",
            ),
        ] {
            let all = rounds(body);
            if !all.iter().any(|one| one == want) {
                wrong.push((body, want, all));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
        // Rounds that the program gets from elsewhere, and none at all.
        for body in [
            "void f(int n) { new PBEKeySpec(p, salt, n, 256); }",
            "void f() { new PBEKeySpec(p); }",
        ] {
            assert!(rounds(body).is_empty(), "{body}: {:?}", rounds(body));
        }
    }

    #[test]
    fn libraries_that_hide_the_names() {
        let spring = "import org.springframework.security.crypto.encrypt.Encryptors;\nclass A { Object f() {\n PasswordEncoder e = new MessageDigestPasswordEncoder(\"MD5\");\n return Encryptors.stronger(p, s);\n} }\n";
        let all = found("A.java", spring);
        assert!(all.contains(&"MD5@3".to_string()), "{all:?}");
        assert!(all.contains(&"AES-256-GCM@4".to_string()), "{all:?}");
        assert!(all.contains(&"PBKDF2@4".to_string()), "{all:?}");
        let jasypt = "import org.jasypt.util.text.BasicTextEncryptor;\nclass A { void f() {\n BasicTextEncryptor e = new BasicTextEncryptor();\n StandardPBEStringEncryptor s = new StandardPBEStringEncryptor();\n s.setAlgorithm(\"PBEWithMD5AndTripleDES\");\n} }\n";
        let all = found("A.java", jasypt);
        assert!(
            all.iter()
                .any(|one| one.contains("DES") && one.ends_with("@3")),
            "{all:?}"
        );
        assert!(
            all.iter()
                .any(|one| one.contains("3DES") && one.ends_with("@4")),
            "{all:?}"
        );
        // The same names in a program of its own.
        let own =
            "class StrongTextEncryptor { Object f() { return new StrongTextEncryptor(); } }\n";
        assert!(found("A.java", own).is_empty());
    }

    #[test]
    fn a_store_of_java_with_private_keys() {
        let with_keys = "KeyStore k = KeyStore.getInstance(\"JKS\");\nk.setKeyEntry(a, b, c, d);";
        assert!(
            java(with_keys).iter().any(|one| one.starts_with("JKS")),
            "{:?}",
            java(with_keys)
        );
        let certificates = "KeyStore k = KeyStore.getInstance(\"JKS\");\nk.getCertificate(a);";
        assert!(java(certificates).is_empty(), "{:?}", java(certificates));
    }

    #[test]
    fn a_class_of_the_program_under_the_name_of_one_of_java() {
        let own = "class A { Object f() { return MessageDigest.getInstance(\"MD5\"); } }\n";
        for (first, wants) in [
            // The class of Java.
            ("", true),
            ("import java.security.MessageDigest;\n", true),
            ("import java.security.*;\n", true),
            ("import com.example.Digests;\n", true),
            ("import com.example.MessageDigest.Kind;\n", true),
            ("import javacard.security.MessageDigest;\n", true),
            // A class of the program, here or in another package.
            (
                "class MessageDigest { static Object getInstance(String s) { return s; } }\n",
                false,
            ),
            ("import com.example.own.MessageDigest;\n", false),
            ("package x;\nimport org.other.MessageDigest;\n", false),
        ] {
            let all = found("A.java", &format!("{first}{own}"));
            assert_eq!(!all.is_empty(), wants, "{first}: {all:?}");
        }
        // Its full name says which one it is.
        let text = "import com.example.MessageDigest;\nclass A { Object f() { return java.security.MessageDigest.getInstance(\"MD5\"); } }\n";
        assert_eq!(found("A.java", text), ["MD5@2"]);
        // A method or a variable of this name in small letters is no class.
        let text = "class A { void digest() { } void f() { MessageDigest digest = MessageDigest.getInstance(\"SHA-1\"); } }\n";
        assert_eq!(found("A.java", text), ["SHA-1@1"]);
        // Kotlin and Scala.
        for (name, text) in [
            (
                "a.kt",
                "import com.example.Cipher as Box\nval a = Box.getInstance(\"DES\")\n",
            ),
            (
                "a.kt",
                "object Cipher { fun getInstance(n: String) = n }\nval a = Cipher.getInstance(\"DES\")\n",
            ),
            (
                "a.scala",
                "import com.example.{Cipher, Mac => Tag}\nval a = Cipher.getInstance(\"DES\")\nval b = Tag.getInstance(\"HmacMD5\")\n",
            ),
            (
                "A.java",
                "import com.example.SSLContext;\nclass A { void f() { SSLContext.getInstance(\"TLSv1\"); } }\n",
            ),
            (
                "A.java",
                "import com.example.PBEKeySpec;\nclass A { void f() { new PBEKeySpec(p, s, 10, 128); } }\n",
            ),
            (
                "A.java",
                "import org.bouncycastle.crypto.*;\nclass MD5Digest { }\nclass A { void f() { new MD5Digest(); } }\n",
            ),
        ] {
            let inv = scanned(&[(name, text)], &ScanOptions::at(NOW));
            assert_eq!(inv.assets().count(), 0, "{text}");
        }
        let text = "import _root_.java.security.MessageDigest\nimport javax.crypto.{Cipher => Box}\nval a = MessageDigest.getInstance(\"MD5\")\nval b = Box.getInstance(\"DES\")\n";
        assert_eq!(found("a.scala", text), ["DES@4", "MD5@3"]);
    }

    #[test]
    fn defaults_of_the_encoders_of_spring() {
        for (call, want) in [
            (
                "Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8()",
                "Argon2id@3",
            ),
            (
                "SCryptPasswordEncoder.defaultsForSpringSecurity_v4_1()",
                "scrypt@3",
            ),
            (
                "PasswordEncoderFactories.createDelegatingPasswordEncoder()",
                "bcrypt@3",
            ),
            (
                "new Argon2PasswordEncoder(16, 32, 1, 65536, 3)",
                "Argon2id@3",
            ),
        ] {
            let text = format!(
                "import org.springframework.security.crypto.password.PasswordEncoder;\nclass A {{ Object f() {{\n return {call};\n}} }}\n"
            );
            assert_eq!(found("A.java", &text), [want], "{call}");
        }
    }
}
