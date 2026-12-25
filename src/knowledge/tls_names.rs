//! TLS names: what a cipher suite, a group and a signature scheme are made
//! of.
//!
//! The suites, groups and schemes are those of the IANA TLS registries
//! (`iana_table.rs`). A standard suite name spells out its parts
//! (`TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384`), and this file reads the parts
//! from the name. OpenSSL's own names are mapped to the standard names with
//! a table taken from OpenSSL; names that OpenSSL has since dropped (export
//! suites, single DES) are read part by part.

use super::iana;
use super::openssl_cipher_table::TABLE as OPENSSL_NAMES;
use crate::model::{AlgorithmSpec, Curve, Family, HashAlg, Mode, Pieces, RsaScheme};

/// The parts of a cipher suite.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SuiteParts {
    /// How the session keys are agreed. `None` for a pre-shared key,
    /// Kerberos, and TLS 1.3 suites (where the group decides).
    pub key_exchange: Option<AlgorithmSpec>,
    /// How the server proves who it is. `None` for anonymous suites,
    /// pre-shared keys, and TLS 1.3 suites (where the signature scheme
    /// decides).
    pub authentication: Option<AlgorithmSpec>,
    /// The cipher that protects the data. `None` for NULL suites.
    pub cipher: Option<AlgorithmSpec>,
    /// The MAC, for suites that are not authenticated encryption.
    pub mac: Option<AlgorithmSpec>,
    /// The suite does not encrypt
    pub null_cipher: bool,
    /// The server is not authenticated
    pub anonymous: bool,
    /// An export suite: keys weakened on purpose
    pub export: bool,
    /// A TLS 1.3 suite
    pub tls13: bool,
}

impl SuiteParts {
    /// Every algorithm of the suite.
    #[must_use]
    pub fn algorithms(&self) -> Vec<&AlgorithmSpec> {
        [
            self.key_exchange.as_ref(),
            self.authentication.as_ref(),
            self.cipher.as_ref(),
            self.mac.as_ref(),
        ]
        .into_iter()
        .flatten()
        .collect()
    }
}

fn hash_token(token: &str) -> Option<HashAlg> {
    match token {
        "MD5" => Some(HashAlg::Md5),
        "SHA" | "SHA1" => Some(HashAlg::Sha1),
        "SHA256" => Some(HashAlg::Sha256),
        "SHA384" => Some(HashAlg::Sha384),
        "SHA512" => Some(HashAlg::Sha512),
        "SM3" => Some(HashAlg::Sm3),
        _ => None,
    }
}

fn mode_token(tokens: &[&str]) -> Option<Mode> {
    match tokens.first().copied() {
        Some("CBC") => Some(Mode::Cbc),
        Some("GCM") => Some(Mode::Gcm),
        Some("CCM") => Some(Mode::Ccm),
        Some("CTR") => Some(Mode::Ctr),
        _ => None,
    }
}

/// The cipher named by the tokens of a standard suite name, after the hash
/// was taken off.
fn cipher_tokens(tokens: &[&str], parts: &mut SuiteParts) -> bool {
    // A block cipher is its size and at most a mode: a word more
    // (`AES_128_CBC_RMD-draft`) is a part that is not read, and the name is
    // then not read.
    let block = |family: Family, rest: &[&str]| -> Option<AlgorithmSpec> {
        if rest.len() > 2 {
            return None;
        }
        let bits: u32 = rest.first()?.parse().ok()?;
        Some(
            AlgorithmSpec::new(family)
                .bits(bits)
                .maybe_mode(mode_token(rest.get(1..).unwrap_or(&[]))),
        )
    };
    let cipher = match tokens {
        ["NULL"] => {
            parts.null_cipher = true;
            return true;
        }
        ["RC4", bits] => {
            let bits: u32 = bits.parse().unwrap_or(0);
            parts.export |= bits == 40;
            AlgorithmSpec::new(Family::Rc4).bits(bits)
        }
        ["RC2", "CBC", "40"] => {
            parts.export = true;
            AlgorithmSpec::new(Family::Rc2).bits(40).mode(Mode::Cbc)
        }
        ["IDEA", "CBC"] => AlgorithmSpec::new(Family::Idea).mode(Mode::Cbc),
        ["DES40", "CBC"] | ["DES", "CBC", "40"] => {
            parts.export = true;
            AlgorithmSpec::new(Family::Des).bits(40).mode(Mode::Cbc)
        }
        ["DES", "CBC"] => AlgorithmSpec::new(Family::Des).mode(Mode::Cbc),
        ["3DES", "EDE", "CBC"] => AlgorithmSpec::new(Family::TripleDes)
            .bits(168)
            .mode(Mode::Cbc),
        ["AES", rest @ ..] => match block(Family::Aes, rest) {
            Some(spec) => spec,
            None => return false,
        },
        ["CAMELLIA", rest @ ..] => match block(Family::Camellia, rest) {
            Some(spec) => spec,
            None => return false,
        },
        ["ARIA", rest @ ..] => match block(Family::Aria, rest) {
            Some(spec) => spec,
            None => return false,
        },
        ["SEED", "CBC"] => AlgorithmSpec::new(Family::Seed).bits(128).mode(Mode::Cbc),
        ["CHACHA20", "POLY1305"] => AlgorithmSpec::new(Family::ChaCha20).set("ChaCha20-Poly1305"),
        ["SM4", mode] => AlgorithmSpec::new(Family::Sm4)
            .bits(128)
            .maybe_mode(mode_token(&[*mode])),
        ["28147", ..] => AlgorithmSpec::new(Family::Gost28147),
        // RFC 9189 (`KUZNYECHIK_CTR_OMAC`), RFC 9367 (`KUZNYECHIK_MGM_L`).
        ["KUZNYECHIK", mode, ..] => {
            AlgorithmSpec::new(Family::Kuznyechik).maybe_mode(mode_token(&[*mode]))
        }
        ["MAGMA", mode, ..] => AlgorithmSpec::new(Family::Magma).maybe_mode(mode_token(&[*mode])),
        // Integrity-only TLS 1.3 suites: the "cipher" is an HMAC. The OpenSSL
        // manual, lines 869 to 877: `TLS_SHA256_SHA256` and
        // `TLS_SHA384_SHA384` "are purely HMAC based and do not provide any
        // confidentiality".
        [hash] if hash_token(hash).is_some() => {
            parts.null_cipher = true;
            parts.mac = hash_token(hash).map(|h| AlgorithmSpec::new(Family::Hmac).with_digest(h));
            return true;
        }
        other => AlgorithmSpec::unknown(format!("TLS cipher {}", other.join("_"))),
    };
    parts.cipher = Some(cipher);
    true
}

fn rsa_signature() -> AlgorithmSpec {
    AlgorithmSpec::new(Family::Rsa).scheme(RsaScheme::Pkcs1v15Signature)
}

/// The key exchange and authentication named before `_WITH_`.
fn key_exchange_tokens(prefix: &str, parts: &mut SuiteParts) -> bool {
    let (base, export) = match prefix.strip_suffix("_EXPORT") {
        Some(b) => (b, true),
        None => (prefix, false),
    };
    parts.export |= export;
    let rsa_transport = || AlgorithmSpec::new(Family::Rsa).scheme(RsaScheme::Pkcs1v15Encryption);
    let dh = |ephemeral: bool| {
        let spec = AlgorithmSpec::new(Family::Dh);
        if ephemeral {
            spec.ephemeral()
        } else {
            spec
        }
    };
    let ecdh = |ephemeral: bool| {
        let spec = AlgorithmSpec::new(Family::Ecdh);
        if ephemeral {
            spec.ephemeral()
        } else {
            spec
        }
    };
    let (kx, auth, anonymous) = match base {
        "RSA" => (
            Some(rsa_transport()),
            Some(AlgorithmSpec::new(Family::Rsa)),
            false,
        ),
        "DH_RSA" => (Some(dh(false)), Some(rsa_signature()), false),
        "DH_DSS" => (
            Some(dh(false)),
            Some(AlgorithmSpec::new(Family::Dsa)),
            false,
        ),
        "DHE_RSA" => (Some(dh(true)), Some(rsa_signature()), false),
        "DHE_DSS" => (Some(dh(true)), Some(AlgorithmSpec::new(Family::Dsa)), false),
        "DH_anon" => (Some(dh(true)), None, true),
        "ECDH_RSA" => (Some(ecdh(false)), Some(rsa_signature()), false),
        "ECDH_ECDSA" => (
            Some(ecdh(false)),
            Some(AlgorithmSpec::new(Family::Ecdsa)),
            false,
        ),
        "ECDHE_RSA" => (Some(ecdh(true)), Some(rsa_signature()), false),
        "ECDHE_ECDSA" => (
            Some(ecdh(true)),
            Some(AlgorithmSpec::new(Family::Ecdsa)),
            false,
        ),
        "ECDH_anon" => (Some(ecdh(true)), None, true),
        // Pre-shared keys and Kerberos: no public-key algorithm.
        "PSK" | "KRB5" => (None, None, false),
        "DHE_PSK" | "PSK_DHE" => (Some(dh(true)), None, false),
        "ECDHE_PSK" => (Some(ecdh(true)), None, false),
        "RSA_PSK" => (
            Some(rsa_transport()),
            Some(AlgorithmSpec::new(Family::Rsa)),
            false,
        ),
        // Password-authenticated exchanges over a finite field or a curve.
        "SRP_SHA" => (Some(AlgorithmSpec::new(Family::Dh).set("SRP")), None, false),
        "SRP_SHA_RSA" => (
            Some(AlgorithmSpec::new(Family::Dh).set("SRP")),
            Some(rsa_signature()),
            false,
        ),
        "SRP_SHA_DSS" => (
            Some(AlgorithmSpec::new(Family::Dh).set("SRP")),
            Some(AlgorithmSpec::new(Family::Dsa)),
            false,
        ),
        "ECCPWD" => (
            Some(AlgorithmSpec::new(Family::Ecdh).set("ECCPWD")),
            None,
            false,
        ),
        "GOSTR341112_256" => (
            Some(AlgorithmSpec::new(Family::Gost3410)),
            Some(AlgorithmSpec::new(Family::Gost3410)),
            false,
        ),
        "NULL" => (None, None, true),
        _ => return false,
    };
    parts.key_exchange = kx;
    parts.authentication = auth;
    parts.anonymous = anonymous;
    true
}

/// The parts of a cipher suite from its standard name. `None` for a name
/// that is not a cipher suite (the two signalling values of the registry)
/// or that this file cannot read.
#[must_use]
pub fn suite_parts(name: &str) -> Option<SuiteParts> {
    let body = name.strip_prefix("TLS_")?;
    if body.ends_with("_SCSV") {
        return None;
    }
    let mut parts = SuiteParts::default();
    let cipher_part = match body.split_once("_WITH_") {
        Some((kx, cipher)) => {
            if !key_exchange_tokens(kx, &mut parts) {
                return None;
            }
            cipher
        }
        None => {
            parts.tls13 = true;
            body
        }
    };
    let mut tokens: Vec<&str> = cipher_part.split('_').collect();
    // The last token is the hash, except for CCM suites of TLS 1.2, whose
    // names end with the mode ("AES_128_CCM", "AES_128_CCM_8").
    let mut hash = None;
    if tokens.len() > 1 {
        if let Some(last) = tokens.last().copied() {
            if let Some(h) = hash_token(last) {
                hash = Some(h);
                tokens.pop();
            } else if matches!(last, "NULL" | "IMIT" | "OMAC" | "S" | "L") && tokens.len() > 1 {
                // TLS_NULL_WITH_NULL_NULL, and the GOST suites' own MACs.
                if last == "NULL" || tokens.first() != Some(&"NULL") {
                    tokens.pop();
                }
            } else if parts.tls13 {
                // The last word of a TLS 1.3 suite is the hash of its key
                // derivation, also one this file does not know
                // (`TLS_AES_128_GCM_ASCONHASH256`): RFC 8446, section B.4,
                // lines 7417 to 7426, `TLS_AEAD_HASH`. It is no part that is
                // judged (see below).
                tokens.pop();
            }
        }
    }
    // A CCM suite with a tag of 8 bytes, where the others have 16: RFC 6655,
    // section 3.
    let short = tokens.last() == Some(&"8");
    if short {
        tokens.pop();
    }
    if !cipher_tokens(&tokens, &mut parts) {
        return None;
    }
    if short {
        // No other mode has such a suite: the name is then not read.
        parts
            .cipher
            .as_ref()
            .filter(|c| c.mode == Some(Mode::Ccm))?;
        parts.cipher = parts.cipher.map(|c| c.tag(64));
    }
    // A hash after a cipher that is not authenticated encryption is the HMAC
    // of the record layer: RFC 5246, Appendix C, lines 4601 to 4608 (the
    // column "Mac" of `TLS_RSA_WITH_RC4_128_MD5` is MD5) and lines 4665 to
    // 4670 ("MD5 HMAC-MD5", "SHA HMAC-SHA1", "SHA256 HMAC-SHA256"). In TLS 1.3
    // the hash is that of the key derivation: RFC 8446, section B.4, lines
    // 7412 to 7426, "the pair of the AEAD algorithm and hash algorithm to be
    // used with HKDF".
    let authenticated = parts.cipher.as_ref().is_some_and(|c| {
        c.mode.is_some_and(Mode::is_authenticated) || c.family == Family::ChaCha20
    });
    if let Some(h) = hash {
        if !authenticated && parts.mac.is_none() && !parts.tls13 {
            parts.mac = Some(AlgorithmSpec::new(Family::Hmac).with_digest(h));
        }
    }
    Some(parts)
}

/// The standard name of a cipher suite written the OpenSSL way.
#[must_use]
pub fn openssl_to_standard(name: &str) -> Option<&'static str> {
    OPENSSL_NAMES
        .binary_search_by(|entry| entry.0.cmp(name))
        .ok()
        .and_then(|i| OPENSSL_NAMES.get(i))
        .map(|entry| entry.1)
}

/// The suites of OpenSSL, each with its own name there and the standard one.
pub(crate) fn openssl_suites() -> impl Iterator<Item = (&'static str, &'static str)> {
    OPENSSL_NAMES.iter().copied()
}

/// The parts of a cipher suite written the OpenSSL way that OpenSSL's own
/// table no longer holds: read token by token.
#[must_use]
pub fn openssl_legacy_parts(name: &str) -> Option<SuiteParts> {
    legacy_parts(name).map(|(parts, _)| parts)
}

/// The parts of a name written the OpenSSL way, read token by token, and
/// whether every token of it was read.
fn legacy_parts(name: &str) -> Option<(SuiteParts, bool)> {
    let mut parts = SuiteParts::default();
    let mut tokens: Vec<&str> = name.split('-').collect();
    if tokens.len() < 2 {
        return None;
    }
    // The number behind `EXP` is the size of the RSA or Diffie-Hellman key.
    // The ciphers of these suites have 56 bits, and those of the older export
    // suites 40 (`SSL_EXP56` and `SSL_EXP40` in `s3_lib.c` of OpenSSL 0.9.8;
    // draft-ietf-tls-56-bit-ciphersuites-01).
    let export_bits = match tokens.first().copied() {
        Some("EXP") => Some(40),
        Some("EXP1024") => Some(56),
        _ => None,
    };
    if export_bits.is_some() {
        parts.export = true;
        tokens.remove(0);
    }
    let mut kx: Option<AlgorithmSpec> = None;
    let mut explicit_kx = false;
    let mut auth: Option<AlgorithmSpec> = None;
    let mut family: Option<Family> = None;
    let mut bits: Option<u32> = None;
    let mut mode: Option<Mode> = None;
    let mut tag: Option<u32> = None;
    let mut hash: Option<HashAlg> = None;
    let mut psk = false;
    let mut known = 0usize;
    let mut index = 0usize;
    while let Some(token) = tokens.get(index).copied() {
        index += 1;
        known += 1;
        match token {
            "ECDHE" | "EECDH" => {
                kx = Some(AlgorithmSpec::new(Family::Ecdh).ephemeral());
                explicit_kx = true;
            }
            "DHE" | "EDH" => {
                kx = Some(AlgorithmSpec::new(Family::Dh).ephemeral());
                explicit_kx = true;
            }
            "ADH" => {
                kx = Some(AlgorithmSpec::new(Family::Dh).ephemeral());
                explicit_kx = true;
                parts.anonymous = true;
            }
            "AECDH" => {
                kx = Some(AlgorithmSpec::new(Family::Ecdh).ephemeral());
                explicit_kx = true;
                parts.anonymous = true;
            }
            "ECDH" => {
                kx = Some(AlgorithmSpec::new(Family::Ecdh));
                explicit_kx = true;
            }
            "DH" => {
                kx = Some(AlgorithmSpec::new(Family::Dh));
                explicit_kx = true;
            }
            "PSK" | "KRB5" | "SRP" => {
                psk = true;
                explicit_kx = true;
            }
            "RSA" => auth = Some(rsa_signature()),
            "DSS" => auth = Some(AlgorithmSpec::new(Family::Dsa)),
            "ECDSA" => auth = Some(AlgorithmSpec::new(Family::Ecdsa)),
            "AES128" => (family, bits) = (Some(Family::Aes), Some(128)),
            "AES256" => (family, bits) = (Some(Family::Aes), Some(256)),
            "CAMELLIA128" => (family, bits) = (Some(Family::Camellia), Some(128)),
            "CAMELLIA256" => (family, bits) = (Some(Family::Camellia), Some(256)),
            "ARIA128" => (family, bits) = (Some(Family::Aria), Some(128)),
            "ARIA256" => (family, bits) = (Some(Family::Aria), Some(256)),
            "DES" => family = Some(Family::Des),
            "CBC3" | "3DES" => {
                (family, bits, mode) = (Some(Family::TripleDes), Some(168), Some(Mode::Cbc))
            }
            "RC4" => family = Some(Family::Rc4),
            "RC2" => family = Some(Family::Rc2),
            "IDEA" => family = Some(Family::Idea),
            "SEED" => (family, bits) = (Some(Family::Seed), Some(128)),
            "CHACHA20" => family = Some(Family::ChaCha20),
            "POLY1305" => {}
            "NULL" => parts.null_cipher = true,
            "GCM" => mode = Some(Mode::Gcm),
            "CCM" => mode = Some(Mode::Ccm),
            "CCM8" => (mode, tag) = (Some(Mode::Ccm), Some(64)),
            "CBC" => mode = Some(Mode::Cbc),
            "40" | "56" | "128" | "256" => bits = token.parse().ok(),
            other => match hash_token(other) {
                Some(h) => hash = Some(h),
                None => known -= 1,
            },
        }
    }
    // A name of which no part is known is not a cipher suite.
    if known == 0 || (family.is_none() && !parts.null_cipher) {
        return None;
    }
    let every = known == tokens.len();
    if bits.is_none() {
        // DES always has 56 bits: with them it is no weakened DES, and it is
        // named like that of any other suite.
        bits = export_bits.filter(|bits| *bits < 56 || family != Some(Family::Des));
    }
    parts.cipher = family.map(|f| {
        let mut spec = AlgorithmSpec::new(f).maybe_bits(bits);
        spec.tag_bits = tag;
        if f == Family::ChaCha20 {
            spec.set("ChaCha20-Poly1305")
        } else if matches!(f, Family::Rc4) {
            spec
        } else {
            spec.maybe_mode(mode.or(Some(Mode::Cbc)))
        }
    });
    if !explicit_kx && !psk {
        // No key exchange named: RSA key transport.
        kx = Some(AlgorithmSpec::new(Family::Rsa).scheme(RsaScheme::Pkcs1v15Encryption));
        if auth.is_none() {
            auth = Some(AlgorithmSpec::new(Family::Rsa));
        }
    }
    parts.key_exchange = kx;
    parts.authentication = if parts.anonymous { None } else { auth };
    let authenticated = parts.cipher.as_ref().is_some_and(|c| {
        c.mode.is_some_and(Mode::is_authenticated) || c.family == Family::ChaCha20
    });
    if !authenticated {
        parts.mac = hash.map(|h| AlgorithmSpec::new(Family::Hmac).with_digest(h));
    }
    Some((parts, every))
}

/// Whether a name is that of a TLS cipher suite: a name of the registry,
/// the name OpenSSL gives a registered suite, or a name in the standard
/// shape (`TLS_..._WITH_...`). A suite is several algorithms, so its name is
/// not the name of an algorithm.
#[must_use]
pub fn is_suite_name(name: &str) -> bool {
    let trimmed = name.trim();
    iana::tls_suite_by_name(trimmed).is_some()
        || openssl_to_standard(trimmed).is_some()
        || manual_to_standard(trimmed).is_some()
        || library_to_standard(trimmed).is_some()
        || trimmed.starts_with("TLS_")
        || trimmed.starts_with("SSL_")
}

/// A cipher suite named in a configuration file, in either spelling: its
/// standard name (when it has one) and its parts. It is what [`suite_name`]
/// reads in full and nothing else, so that a configuration file, a protocol
/// entry and an algorithm entry ask one reader and get one answer.
#[must_use]
pub fn suite(name: &str) -> Option<(Option<&'static str>, SuiteParts)> {
    match suite_name(name) {
        Some(SuiteName::Read(standard, parts)) => Some((standard, parts)),
        _ => None,
    }
}

/// Of a cipher suite that does not encrypt: whether it is one of TLS 1.3, which
/// RFC 9150 defines for integrity alone. `None` for every other name.
#[must_use]
pub fn null_suite(name: &str) -> Option<bool> {
    let (_, parts) = suite(name)?;
    parts.null_cipher.then_some(parts.tls13)
}

/// How a property says that settings permit something by one cipher suite.
pub const NAMES_THE_SUITE: &str = "names the suite ";

/// Whether what such a property says is about a suite of RFC 9150.
#[must_use]
pub fn names_an_integrity_suite(said: &str) -> bool {
    let name = said.strip_prefix(NAMES_THE_SUITE);
    name.and_then(null_suite) == Some(true)
}

/// What a name gives where a cipher suite stands: as a suite of a protocol
/// entry that lists suites by name, or as an algorithm entry of a document.
/// The two places read it the same way.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SuiteName {
    /// A suite read in full: its standard name, when it has one, and its
    /// parts, each of a family this tool knows.
    Read(Option<&'static str>, SuiteParts),
    /// A name that is not read in full as a suite: why, and what the words
    /// of the name still say (`null_cipher`, `anonymous`, `export`; no
    /// algorithm).
    NotRead(String, SuiteParts),
}

/// The reading of a name where a cipher suite stands. A suite that
/// [`suite`] reads with every part of a family this tool knows is read; a
/// name written the OpenSSL way that OpenSSL's table does not hold is read
/// only when every word of it is read. A name in the shape of a suite
/// ([`is_suite_name`]) that is not read, and a suite with a part this tool
/// does not know, are not read, and why is said. `None` for any other name.
#[must_use]
pub fn suite_name(name: &str) -> Option<SuiteName> {
    let trimmed = name.trim();
    // A name that a table holds (the registry, OpenSSL's table, the names of
    // the OpenSSL manual) is read by the table.
    let by_table = iana::tls_suite_by_name(trimmed)
        .map(|found| found.name)
        .or_else(|| openssl_to_standard(trimmed))
        .or_else(|| manual_to_standard(trimmed))
        .or_else(|| java_to_standard(trimmed))
        .or_else(|| library_to_standard(trimmed));
    let read = if let Some(standard) = by_table {
        suite_parts(standard).map(|parts| (Some(standard), parts))
    } else if trimmed.starts_with("TLS_") {
        // A name in the registry's form or the TLS 1.3 form that no table
        // holds: read by its parts only where it is complete and every word
        // of it has its place.
        complete_standard_name(trimmed)
            .then(|| suite_parts(trimmed))
            .flatten()
            .map(|parts| (None, parts))
    } else {
        // Any other name written the OpenSSL way is a suite only where every
        // word of it is read and has its place, it names its key exchange or
        // is an export suite (`openssl_words_placed`), and it has a MAC unless
        // its cipher is authenticated encryption (every suite of RFC 5246 but
        // `TLS_NULL_WITH_NULL_NULL` has one: RFC 5246, Appendix C, lines 4601
        // to 4635). A name that leaves the key exchange out and is no name of
        // OpenSSL (`DES-MD5`), and one with no MAC (`ECDH-RC4`), are not taken
        // for a suite.
        legacy_parts(trimmed)
            .filter(|(parts, every)| {
                let aead = parts.cipher.as_ref().is_some_and(|c| {
                    c.mode.is_some_and(Mode::is_authenticated) || c.family == Family::ChaCha20
                });
                *every && openssl_words_placed(trimmed) && (parts.mac.is_some() || aead)
            })
            .map(|(parts, _)| (None, parts))
    };
    let Some((standard, parts)) = read else {
        if !is_suite_name(trimmed) {
            return None;
        }
        // `suite_parts`: the two signalling values of the registry are no
        // cipher suite.
        let why = if trimmed.ends_with("_SCSV") && iana::tls_suite_by_name(trimmed).is_some() {
            "a signalling value of the registry of TLS cipher suites, not a cipher suite"
        } else {
            "a name in the shape of a TLS cipher suite that this tool does not read"
        };
        return Some(SuiteName::NotRead(why.to_string(), marked_words(trimmed)));
    };
    let unknown: Vec<String> = parts
        .algorithms()
        .into_iter()
        .filter(|spec| spec.family == Family::Unknown)
        .map(|spec| spec.label.clone().unwrap_or_else(|| spec.name()))
        .collect();
    if unknown.is_empty() {
        return Some(SuiteName::Read(standard, parts));
    }
    let flags = SuiteParts {
        null_cipher: parts.null_cipher,
        anonymous: parts.anonymous,
        export: parts.export,
        ..SuiteParts::default()
    };
    Some(SuiteName::NotRead(
        format!(
            "a TLS cipher suite with a part this tool does not know: {}",
            unknown.join(", ")
        ),
        flags,
    ))
}

/// The standard name of a suite that a library writes its own way:
///
/// - Mbed TLS puts its label in front (`MBEDTLS_TLS_RSA_WITH_AES_128_CCM`,
///   `MBEDTLS_TLS1_3_AES_128_GCM_SHA256`), and so does s2n
///   (`s2n_ecdhe_rsa_with_aes_128_gcm_sha256`);
/// - rustls and wolfSSL mark the suites of TLS 1.3
///   (`TLS13_AES_128_GCM_SHA256`, `TLS13-AES128-GCM-SHA256`);
/// - GnuTLS has names of its own (`from_gnutls`), with its label in its
///   header (`GNUTLS_RSA_NULL_MD5`) and with `TLS_` in what it prints.
///
/// Only the spelling is changed: a name is a suite only where the registry
/// holds the result.
fn library_to_standard(name: &str) -> Option<&'static str> {
    const STARTS: [&str; 5] = ["TLS_", "GNUTLS_", "MBEDTLS_TLS", "S2N_", "TLS13"];
    let starts = |label: &&str| {
        name.get(..label.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(label))
    };
    if !STARTS.iter().any(starts) {
        return None;
    }
    let upper = name.to_ascii_uppercase().replace('-', "_");
    let behind = |labels: &[&str]| labels.iter().find_map(|label| upper.strip_prefix(label));
    let written = if let Some(rest) = behind(&["MBEDTLS_TLS1_3_", "S2N_TLS13_", "TLS13_"]) {
        let rest = rest
            .replace("AES128", "AES_128")
            .replace("AES256", "AES_256");
        format!("TLS_{rest}")
    } else if let Some(rest) = behind(&["MBEDTLS_TLS_", "S2N_"]) {
        format!("TLS_{rest}")
    } else {
        from_gnutls(behind(&["GNUTLS_", "TLS_"])?)
    };
    iana::tls_suite_by_name(&written).map(|found| found.name)
}

/// A suite of GnuTLS, without its label, as the registry writes it. GnuTLS
/// leaves out the word WITH behind the key exchange, writes SHA-1 as `SHA1`
/// and RC4 as `ARCFOUR`, and names no hash behind ChaCha20-Poly1305. The
/// registry turns the key exchange of two suites round
/// (`TLS_PSK_DHE_WITH_AES_128_CCM_8`). Checked against the two bytes that
/// `gnutls_cipher_suite_info` of GnuTLS 3.8.14 gives for each of its suites:
/// 178 of 179 are found, and the registry does not hold the other one
/// (`TLS_DHE_DSS_ARCFOUR_128_SHA1`).
fn from_gnutls(name: &str) -> String {
    const EXCHANGES: &[&str] = &[
        "SRP_SHA_RSA",
        "SRP_SHA_DSS",
        "SRP_SHA",
        "ECDHE_ECDSA",
        "ECDHE_RSA",
        "ECDHE_PSK",
        "ECDH_ANON",
        "DHE_RSA",
        "DHE_DSS",
        "DHE_PSK",
        "DH_ANON",
        "RSA_PSK",
        "RSA_EXPORT",
        "RSA",
        "PSK",
        "GOSTR341112_256",
    ];
    let cut = EXCHANGES.iter().find_map(|exchange| {
        let cipher = name.strip_prefix(exchange)?.strip_prefix('_')?;
        Some((*exchange, cipher))
    });
    let mut cipher = cut
        .map_or(name, |(_, cipher)| cipher)
        .replace("ARCFOUR_", "RC4_");
    if let Some(start) = cipher.strip_suffix("_SHA1") {
        cipher = format!("{start}_SHA");
    }
    if cipher.ends_with("POLY1305") {
        cipher.push_str("_SHA256");
    }
    match cut {
        Some(("DHE_PSK", _)) if cipher.ends_with("_CCM_8") => format!("TLS_PSK_DHE_WITH_{cipher}"),
        Some((exchange, _)) => format!("TLS_{exchange}_WITH_{cipher}"),
        None => format!("TLS_{cipher}"),
    }
}

/// The names of the OpenSSL manual that leave the key exchange out and that
/// OpenSSL's table does not hold, with their standard names: the manual, lines
/// 599, 602, 610, 665, 667 and 847 to 852. Where such a name leaves the
/// authentication out, "RSA authentication is used" (lines 455 to 457).
/// `DES-CBC-SHA` stands in the manual of OpenSSL 1.0.2, the last that made
/// single DES part of a suite (`doc/apps/ciphers.pod`, lines 376 and 410).
///
/// Behind them the suites with RC4 and triple DES whose names do not say all:
/// those with a key that both sides share stand in the manual of 1.1.1
/// (`doc/man1/ciphers.pod`, lines 623 to 661), those with SRP in `tls1.h` of
/// 1.0.2 and later, and `EDH` is the older word for `DHE` (the manual, lines
/// 838 and 839; that of 1.0.2, lines 421 and 424).
const MANUAL_NAMES: [(&str, &str); 27] = [
    ("ARIA128-CBC-SHA256", "TLS_RSA_WITH_ARIA_128_CBC_SHA256"),
    ("ARIA256-CBC-SHA384", "TLS_RSA_WITH_ARIA_256_CBC_SHA384"),
    (
        "CAMELLIA128-GCM-SHA256",
        "TLS_RSA_WITH_CAMELLIA_128_GCM_SHA256",
    ),
    (
        "CAMELLIA256-GCM-SHA384",
        "TLS_RSA_WITH_CAMELLIA_256_GCM_SHA384",
    ),
    ("DES-CBC-SHA", "TLS_RSA_WITH_DES_CBC_SHA"),
    ("DES-CBC3-SHA", "TLS_RSA_WITH_3DES_EDE_CBC_SHA"),
    ("IDEA-CBC-SHA", "TLS_RSA_WITH_IDEA_CBC_SHA"),
    ("RC4-MD5", "TLS_RSA_WITH_RC4_128_MD5"),
    ("RC4-SHA", "TLS_RSA_WITH_RC4_128_SHA"),
    ("SEED-SHA", "TLS_RSA_WITH_SEED_CBC_SHA"),
    ("SM4-CCM-SM3", "TLS_RSA_WITH_SM4_CCM_SM3"),
    ("SM4-GCM-SM3", "TLS_RSA_WITH_SM4_GCM_SM3"),
    ("PSK-RC4-SHA", "TLS_PSK_WITH_RC4_128_SHA"),
    ("PSK-3DES-EDE-CBC-SHA", "TLS_PSK_WITH_3DES_EDE_CBC_SHA"),
    ("DHE-PSK-RC4-SHA", "TLS_DHE_PSK_WITH_RC4_128_SHA"),
    (
        "DHE-PSK-3DES-EDE-CBC-SHA",
        "TLS_DHE_PSK_WITH_3DES_EDE_CBC_SHA",
    ),
    ("RSA-PSK-RC4-SHA", "TLS_RSA_PSK_WITH_RC4_128_SHA"),
    (
        "RSA-PSK-3DES-EDE-CBC-SHA",
        "TLS_RSA_PSK_WITH_3DES_EDE_CBC_SHA",
    ),
    ("ECDHE-PSK-RC4-SHA", "TLS_ECDHE_PSK_WITH_RC4_128_SHA"),
    (
        "ECDHE-PSK-3DES-EDE-CBC-SHA",
        "TLS_ECDHE_PSK_WITH_3DES_EDE_CBC_SHA",
    ),
    ("SRP-3DES-EDE-CBC-SHA", "TLS_SRP_SHA_WITH_3DES_EDE_CBC_SHA"),
    (
        "SRP-RSA-3DES-EDE-CBC-SHA",
        "TLS_SRP_SHA_RSA_WITH_3DES_EDE_CBC_SHA",
    ),
    (
        "SRP-DSS-3DES-EDE-CBC-SHA",
        "TLS_SRP_SHA_DSS_WITH_3DES_EDE_CBC_SHA",
    ),
    ("DHE-RSA-DES-CBC3-SHA", "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA"),
    ("EDH-RSA-DES-CBC3-SHA", "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA"),
    ("DHE-DSS-DES-CBC3-SHA", "TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA"),
    ("EDH-DSS-DES-CBC3-SHA", "TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA"),
];

/// The standard name of a name of the OpenSSL manual that OpenSSL's table
/// does not hold (`MANUAL_NAMES`).
fn manual_to_standard(name: &str) -> Option<&'static str> {
    MANUAL_NAMES
        .iter()
        .find(|(written, _)| *written == name)
        .map(|(_, standard)| *standard)
}

/// The registered suite that a name with the prefix `SSL_` stands for. Java
/// writes the older suites so, and Oracle's list of its names ("JSSE Cipher
/// Suite Names") says that the names of the RFCs with the prefix `TLS_` "are
/// functionally equivalent to the JSSE cipher suites prefixed with `SSL_`".
/// Only a name that the registry holds is read this way.
fn java_to_standard(name: &str) -> Option<&'static str> {
    let rest = name.strip_prefix("SSL_")?;
    iana::tls_suite_by_name(&format!("TLS_{rest}")).map(|found| found.name)
}

/// Whether a key size that a suite name gives is one that its cipher has,
/// by the code's own table of ciphers (`names::cipher_key_size`).
fn has_key_size(family: Family, bits: &str) -> bool {
    bits.parse::<u32>()
        .is_ok_and(|bits| super::names::cipher_key_size(family, bits))
}

/// Whether a name in the registry's form (`TLS_<exchange>_WITH_<cipher>`) or
/// the TLS 1.3 form (`TLS_<cipher>_<hash>`) that no table holds is complete
/// and every word of it has its place. In the registry's form: a key exchange
/// this file knows (`key_exchange_tokens`, checked by `suite_parts`), a cipher
/// of its table with a key size that the cipher has where the name gives one
/// (`has_key_size`), its mode where the cipher has modes, and a hash for the
/// MAC unless the cipher is authenticated encryption, which needs none after
/// it. In the TLS 1.3 form: a cipher that is authenticated encryption and, as
/// the last word, a hash this file knows (RFC 8446, section B.4, lines 7413 to
/// 7426: `TLS_AEAD_HASH`). A word missing is never taken for NULL. The GOST
/// ciphers are read as before.
fn complete_standard_name(name: &str) -> bool {
    let Some(body) = name.strip_prefix("TLS_") else {
        return false;
    };
    let (registry, cipher_part) = match body.split_once("_WITH_") {
        Some((_, cipher)) => (true, cipher),
        None => (false, body),
    };
    let words: Vec<&str> = cipher_part.split('_').collect();
    let (cipher_words, hashed) = match words.split_last() {
        Some((last, rest)) if !rest.is_empty() && hash_token(last).is_some() => (rest, true),
        _ => (words.as_slice(), false),
    };
    // Whether the cipher is authenticated encryption; `None` where a word
    // has no place.
    let mode = |rest: &[&str]| match rest {
        ["CBC"] | ["CTR"] => Some(false),
        ["GCM"] | ["CCM"] | ["CCM", "8"] => Some(true),
        _ => None,
    };
    let aead = match cipher_words {
        ["NULL"]
        | ["IDEA" | "DES" | "SEED", "CBC"]
        | ["3DES", "EDE", "CBC"]
        | ["DES40", "CBC"]
        | ["DES" | "RC2", "CBC", "40"] => Some(false),
        ["RC4", bits] if has_key_size(Family::Rc4, bits) => Some(false),
        ["AES", bits, rest @ ..] if has_key_size(Family::Aes, bits) => mode(rest),
        ["CAMELLIA", bits, rest @ ..] if has_key_size(Family::Camellia, bits) => mode(rest),
        ["ARIA", bits, rest @ ..] if has_key_size(Family::Aria, bits) => mode(rest),
        ["SM4", rest @ ..] => mode(rest),
        ["CHACHA20", "POLY1305"] => Some(true),
        ["28147" | "KUZNYECHIK" | "MAGMA", ..] => return true,
        _ => None,
    };
    match aead {
        Some(true) => registry || hashed,
        Some(false) => registry && hashed,
        None => false,
    }
}

/// Whether every word of a name written the OpenSSL way has its place, in the
/// order of the form and none twice: an export mark, the key exchange, a
/// pre-shared key, the authentication, the cipher, its key size (one that the
/// cipher has: `has_key_size`), its mode (after a cipher that has modes;
/// `CBC3` after `DES`, `POLY1305` after `CHACHA20`), the hash. The word RSA in
/// the place of the key exchange names RSA key exchange and RSA authentication
/// (the OpenSSL manual, lines 285 to 288: "RSA" is "both of them"); an
/// anonymous key exchange has no authentication. The name names its key
/// exchange or is an export suite (`legacy_parts`).
fn openssl_words_placed(name: &str) -> bool {
    const EXPORT: u8 = 0;
    const EXCHANGE: u8 = 1;
    const PRE_SHARED: u8 = 2;
    const AUTHENTICATION: u8 = 3;
    const CIPHER: u8 = 4;
    const SIZE: u8 = 5;
    const MODE: u8 = 6;
    const HASH: u8 = 7;
    let mut last: Option<u8> = None;
    let mut cipher: Option<&str> = None;
    let mut anonymous = false;
    let mut named_exchange = false;
    for word in name.split('-') {
        let place = match word {
            "EXP" | "EXP1024" => EXPORT,
            "ADH" | "AECDH" => {
                anonymous = true;
                EXCHANGE
            }
            "ECDHE" | "EECDH" | "DHE" | "EDH" | "ECDH" | "DH" | "KRB5" | "SRP" => EXCHANGE,
            "RSA" if matches!(last, None | Some(EXPORT)) => EXCHANGE,
            "PSK" => PRE_SHARED,
            "RSA" | "DSS" | "ECDSA" if !anonymous => AUTHENTICATION,
            "AES128" | "AES256" | "CAMELLIA128" | "CAMELLIA256" | "ARIA128" | "ARIA256" | "DES"
            | "3DES" | "RC4" | "RC2" | "IDEA" | "SEED" | "CHACHA20" | "NULL" => {
                cipher = Some(word);
                CIPHER
            }
            "40" | "56" | "128" | "256" => {
                let family = match cipher {
                    Some("RC4") => Family::Rc4,
                    Some("RC2") => Family::Rc2,
                    Some("SEED") => Family::Seed,
                    _ => return false,
                };
                if !has_key_size(family, word) {
                    return false;
                }
                SIZE
            }
            "CBC3" if cipher == Some("DES") => MODE,
            "POLY1305" if cipher == Some("CHACHA20") => MODE,
            "GCM" | "CCM" | "CCM8" | "CBC"
                if cipher.is_some_and(|c| !matches!(c, "RC4" | "CHACHA20" | "NULL")) =>
            {
                MODE
            }
            other if hash_token(other).is_some() => HASH,
            _ => return false,
        };
        if last.is_some_and(|held| place <= held) {
            return false;
        }
        named_exchange |= place <= PRE_SHARED;
        last = Some(place);
    }
    named_exchange && cipher.is_some()
}

/// What the words of a name in the shape of a suite still say where the
/// name is not read in full (`SSL_RSA_WITH_NULL_MD5`), each read in its
/// place as in a standard name: the cipher NULL does not encrypt
/// (`cipher_tokens`); a key exchange with the word `anon` does not
/// authenticate the server (`key_exchange_tokens`: `DH_anon`, `ECDH_anon`);
/// one that ends in `EXPORT` is weakened for export (`key_exchange_tokens`),
/// and so is one that ends in `EXPORT1024`, as the OpenSSL way `EXP1024` is
/// (`legacy_parts`). No algorithm is taken from them.
fn marked_words(name: &str) -> SuiteParts {
    let mut parts = SuiteParts::default();
    let body = name
        .strip_prefix("TLS_")
        .or_else(|| name.strip_prefix("SSL_"))
        .unwrap_or(name);
    let Some((exchange, cipher)) = body.split_once("_WITH_") else {
        return parts;
    };
    let words: Vec<&str> = exchange.split('_').collect();
    parts.anonymous = words.contains(&"anon");
    parts.export = matches!(words.last().copied(), Some("EXPORT" | "EXPORT1024"));
    let mut tokens: Vec<&str> = cipher.split('_').collect();
    if tokens.len() > 1 && tokens.last().is_some_and(|last| hash_token(last).is_some()) {
        tokens.pop();
    }
    parts.null_cipher = tokens == ["NULL"] || body == "NULL_WITH_NULL_NULL";
    parts
}

/// A suite that stands as one algorithm entry of a document: an entry that
/// is no one algorithm (`Family::Unknown`), whose pieces are the parts of
/// the suite. Its status is then the strictest negative status of the
/// parts, else "not determined", and its class "vulnerable" where a part
/// is, else not known (`assess::fips`, `assess::classify::standing`).
#[must_use]
pub fn as_one_entry(key: &str, parts: &SuiteParts) -> AlgorithmSpec {
    let mut spec = AlgorithmSpec::unknown(format!("the TLS cipher suite {key}"));
    spec.pieces = Some(Box::new(Pieces {
        named: parts.algorithms().into_iter().cloned().collect(),
        ..Pieces::default()
    }));
    spec
}

fn hybrid(label: &str) -> AlgorithmSpec {
    let mut spec = AlgorithmSpec::new(Family::Hybrid);
    spec.label = Some(label.to_string());
    spec
}

/// Whether a group name, in lower case and without `_` and `-`, is exactly
/// one classical group and one post-quantum mechanism, in either order,
/// with nothing else but the draft mark of the Kyber groups.
fn combines_two_known_parts(lower: &str) -> bool {
    const CLASSICAL: &[&str] = &[
        "x25519",
        "x448",
        "secp256r1",
        "secp384r1",
        "secp521r1",
        "prime256v1",
        "p256",
        "p384",
        "p521",
        "curvesm2",
    ];
    const POST_QUANTUM: &[&str] = &[
        "mlkem512",
        "mlkem768",
        "mlkem1024",
        "kyber512",
        "kyber768",
        "kyber1024",
    ];
    let body = lower.strip_suffix("draft00").unwrap_or(lower);
    CLASSICAL.iter().any(|classical| {
        POST_QUANTUM.iter().any(|post_quantum| {
            body.strip_prefix(classical) == Some(*post_quantum)
                || body.strip_prefix(post_quantum) == Some(*classical)
        })
    })
}

/// The key exchange a TLS group name stands for, in any of the spellings
/// that configuration files use.
#[must_use]
pub fn group(name: &str) -> Option<AlgorithmSpec> {
    let trimmed = name.trim();
    let lower = trimmed.to_ascii_lowercase().replace(['_', '-'], "");
    let curve = |c: Curve| AlgorithmSpec::new(Family::Ecdh).on(c).ephemeral();
    let simple = match lower.as_str() {
        "x25519" | "curve25519" => Some(AlgorithmSpec::new(Family::Xdh).on(Curve::Curve25519)),
        "x448" | "curve448" => Some(AlgorithmSpec::new(Family::Xdh).on(Curve::Curve448)),
        "secp256r1" | "prime256v1" | "p256" => Some(curve(Curve::P256)),
        "secp384r1" | "p384" => Some(curve(Curve::P384)),
        "secp521r1" | "p521" => Some(curve(Curve::P521)),
        "secp224r1" | "p224" => Some(curve(Curve::P224)),
        "secp192r1" | "prime192v1" | "p192" => Some(curve(Curve::P192)),
        "secp256k1" => Some(curve(Curve::Secp256k1)),
        "brainpoolp256r1" | "brainpoolp256r1tls13" => Some(curve(Curve::BrainpoolP256r1)),
        "brainpoolp384r1" | "brainpoolp384r1tls13" => Some(curve(Curve::BrainpoolP384r1)),
        "brainpoolp512r1" | "brainpoolp512r1tls13" => Some(curve(Curve::BrainpoolP512r1)),
        "curvesm2" | "sm2" => Some(curve(Curve::Sm2)),
        "mlkem512" => Some(AlgorithmSpec::new(Family::MlKem).set("ML-KEM-512")),
        "mlkem768" => Some(AlgorithmSpec::new(Family::MlKem).set("ML-KEM-768")),
        "mlkem1024" => Some(AlgorithmSpec::new(Family::MlKem).set("ML-KEM-1024")),
        "kyber512" | "kyber768" | "kyber1024" => {
            Some(AlgorithmSpec::new(Family::Kyber).set(trimmed.to_string()))
        }
        _ => None,
    };
    if simple.is_some() {
        return simple;
    }
    // A number below 128 is no size of a group (`ffdhe19`): it is not read
    // here.
    if let Some(bits) = lower
        .strip_prefix("ffdhe")
        .and_then(|b| b.parse::<u32>().ok())
        .filter(|bits| *bits >= super::names::MIN_KEY_BITS)
    {
        return Some(
            AlgorithmSpec::new(Family::Dh)
                .set(format!("ffdhe{bits}"))
                .bits(bits)
                .ephemeral(),
        );
    }
    // A post-quantum key encapsulation combined with a classical exchange:
    // a group of the registry with such a name, or exactly one classical
    // group and one post-quantum mechanism written together, as OpenSSL
    // providers name them (`x25519_mlkem768`, `p256_kyber768`). A name that
    // merely contains "mlkem" is not one: what is not identified is never
    // called post-quantum.
    if lower.contains("mlkem") || lower.contains("kyber") {
        if let Some(registered) = iana::tls_group(trimmed) {
            // The registry marks retired entries in the name itself.
            let label = registered.1.split(" (").next().unwrap_or(registered.1);
            return Some(hybrid(label));
        }
        return combines_two_known_parts(&lower).then(|| hybrid(trimmed));
    }
    // Any other registered group is a curve known by name.
    iana::tls_group(trimmed).map(|(_, registered, _)| {
        AlgorithmSpec::new(Family::Ecdh)
            .set(registered.to_string())
            .ephemeral()
    })
}

/// The groups of a list in a setting, where every word of the list is the
/// name of a group. `None` for every other list: a word that leaves the
/// choice to the library (`auto`, `DEFAULT`), one that takes a group out of
/// the list so far (`-X25519`), a name that is not known and the mark of a
/// text that was cut leave it open what else is in use.
#[must_use]
pub fn group_list(list: &str) -> Option<Vec<AlgorithmSpec>> {
    let between = |c: char| matches!(c, ':' | ',' | '/' | '|') || c.is_whitespace();
    let words = list
        .split(between)
        .map(|word| word.trim_start_matches(['?', '*']))
        .filter(|word| !word.is_empty());
    let groups: Option<Vec<AlgorithmSpec>> = words
        .map(|word| {
            if word.starts_with(['-', '+']) {
                return None;
            }
            // Go writes `CurveP256`.
            group(word).or_else(|| group(word.strip_prefix("Curve")?))
        })
        .collect();
    groups.filter(|groups| !groups.is_empty())
}

/// The signature algorithm a TLS signature scheme name stands for, in the
/// TLS 1.3 spelling (`rsa_pss_rsae_sha256`) or OpenSSL's (`RSA+SHA256`).
#[must_use]
pub fn signature_scheme(name: &str) -> Option<AlgorithmSpec> {
    let lower = name.trim().to_ascii_lowercase();
    let digest = |text: &str| -> Option<HashAlg> {
        match text {
            "md5" => Some(HashAlg::Md5),
            "sha1" => Some(HashAlg::Sha1),
            "sha224" => Some(HashAlg::Sha224),
            "sha256" => Some(HashAlg::Sha256),
            "sha384" => Some(HashAlg::Sha384),
            "sha512" => Some(HashAlg::Sha512),
            "sm3" => Some(HashAlg::Sm3),
            _ => None,
        }
    };
    match lower.as_str() {
        "ed25519" => return Some(AlgorithmSpec::new(Family::EdDsa).on(Curve::Ed25519)),
        "ed448" => return Some(AlgorithmSpec::new(Family::EdDsa).on(Curve::Ed448)),
        "mldsa44" => return Some(AlgorithmSpec::new(Family::MlDsa).set("ML-DSA-44")),
        "mldsa65" => return Some(AlgorithmSpec::new(Family::MlDsa).set("ML-DSA-65")),
        "mldsa87" => return Some(AlgorithmSpec::new(Family::MlDsa).set("ML-DSA-87")),
        _ => {}
    }
    // OpenSSL's "KEY+HASH".
    if let Some((key, hash)) = lower.split_once('+') {
        let d = digest(hash)?;
        return match key {
            "rsa" => Some(rsa_signature().with_digest(d)),
            "rsa-pss" | "rsapss" | "pss" => Some(
                AlgorithmSpec::new(Family::Rsa)
                    .scheme(RsaScheme::Pss)
                    .with_digest(d),
            ),
            "ecdsa" => Some(AlgorithmSpec::new(Family::Ecdsa).with_digest(d)),
            "dsa" => Some(AlgorithmSpec::new(Family::Dsa).with_digest(d)),
            _ => None,
        };
    }
    let tokens: Vec<&str> = lower.split('_').collect();
    match tokens.as_slice() {
        ["rsa", "pkcs1", hash, "legacy"] if iana::tls_signature_scheme(&lower).is_some() => {
            Some(rsa_signature().with_digest(digest(hash)?))
        }
        ["rsa", "pkcs1", hash] => Some(rsa_signature().with_digest(digest(hash)?)),
        ["rsa", "pss", "rsae" | "pss", hash] => Some(
            AlgorithmSpec::new(Family::Rsa)
                .scheme(RsaScheme::Pss)
                .with_digest(digest(hash)?),
        ),
        ["ecdsa", curve, hash] => {
            let c = match *curve {
                "secp256r1" => Some(Curve::P256),
                "secp384r1" => Some(Curve::P384),
                "secp521r1" => Some(Curve::P521),
                "brainpoolp256r1tls13" => Some(Curve::BrainpoolP256r1),
                "brainpoolp384r1tls13" => Some(Curve::BrainpoolP384r1),
                "brainpoolp512r1tls13" => Some(Curve::BrainpoolP512r1),
                _ => return None,
            };
            Some(
                AlgorithmSpec::new(Family::Ecdsa)
                    .maybe_on(c)
                    .with_digest(digest(hash)?),
            )
        }
        ["ecdsa", hash] => Some(AlgorithmSpec::new(Family::Ecdsa).with_digest(digest(hash)?)),
        ["dsa", hash] => Some(AlgorithmSpec::new(Family::Dsa).with_digest(digest(hash)?)),
        ["sm2sig", "sm3"] => Some(AlgorithmSpec::new(Family::Sm2).with_digest(HashAlg::Sm3)),
        // The parameter sets of FIPS 205, by the names of the registry
        // (`slhdsa_sha2_128s` is SLH-DSA-SHA2-128s).
        ["slhdsa", hash, size] if iana::tls_signature_scheme(&lower).is_some() => Some(
            AlgorithmSpec::new(Family::SlhDsa)
                .set(format!("SLH-DSA-{}-{size}", hash.to_ascii_uppercase())),
        ),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Class;

    #[test]
    fn every_registered_cipher_suite_is_read() {
        let mut read = 0;
        for suite in iana::tls_suites() {
            if suite.name.ends_with("_SCSV") {
                assert!(suite_parts(suite.name).is_none());
                continue;
            }
            let parts = suite_parts(suite.name);
            assert!(parts.is_some(), "{} was not read", suite.name);
            read += 1;
        }
        assert!(read > 340);
    }

    #[test]
    fn every_name_of_the_manual_has_its_standard_name() {
        for (name, standard) in MANUAL_NAMES {
            // The registry has SM4 with TLS 1.3 only.
            let registered = iana::tls_suite_by_name(standard).is_some();
            assert_eq!(registered, !name.starts_with("SM4"), "{name}");
            assert!(openssl_to_standard(name).is_none(), "{name}");
            assert_eq!(suite(name).and_then(|(s, _)| s), Some(standard), "{name}");
        }
        // RSA carries the secret here, and nothing signs.
        let (_, shared) = suite("RSA-PSK-3DES-EDE-CBC-SHA").unwrap();
        let (_, plain) = suite("DES-CBC3-SHA").unwrap();
        assert_eq!(shared.key_exchange, plain.key_exchange);
        assert_eq!(shared.cipher, plain.cipher);
    }

    #[test]
    fn every_openssl_name_maps_to_a_registered_suite_that_is_read() {
        for (openssl_name, standard) in OPENSSL_NAMES {
            assert_eq!(openssl_to_standard(openssl_name), Some(*standard));
            assert!(suite_parts(standard).is_some(), "{standard}");
            assert!(
                iana::tls_suite_by_name(standard).is_some(),
                "{standard} not registered"
            );
        }
        for pair in OPENSSL_NAMES.windows(2) {
            assert!(pair[0].0 < pair[1].0);
        }
    }

    #[test]
    fn a_modern_suite() {
        let p = suite_parts("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384").unwrap();
        assert_eq!(p.key_exchange.unwrap().name(), "ECDHE");
        assert_eq!(p.authentication.unwrap().name(), "RSA-PKCS1-1.5");
        assert_eq!(p.cipher.unwrap().name(), "AES-256-GCM");
        assert!(p.mac.is_none());
        assert!(!p.export && !p.anonymous && !p.null_cipher && !p.tls13);
    }

    #[test]
    fn static_rsa_key_exchange_is_rsa_key_transport() {
        let p = suite_parts("TLS_RSA_WITH_AES_128_CBC_SHA").unwrap();
        let kx = p.key_exchange.unwrap();
        assert_eq!(kx.rsa_scheme, Some(RsaScheme::Pkcs1v15Encryption));
        assert_eq!(p.cipher.unwrap().name(), "AES-128-CBC");
        assert_eq!(p.mac.unwrap().name(), "HMAC-SHA-1");
    }

    #[test]
    fn weak_suites_are_marked() {
        let export = suite_parts("TLS_RSA_EXPORT_WITH_RC4_40_MD5").unwrap();
        assert!(export.export);
        assert_eq!(export.cipher.unwrap().name(), "RC4-40");
        let null = suite_parts("TLS_RSA_WITH_NULL_SHA").unwrap();
        assert!(null.null_cipher && null.cipher.is_none());
        let anon = suite_parts("TLS_DH_anon_WITH_AES_128_CBC_SHA").unwrap();
        assert!(anon.anonymous && anon.authentication.is_none());
        let des = suite_parts("TLS_RSA_WITH_3DES_EDE_CBC_SHA").unwrap();
        assert_eq!(des.cipher.unwrap().name(), "3DES-168-CBC");
        let nothing = suite_parts("TLS_NULL_WITH_NULL_NULL").unwrap();
        assert!(nothing.null_cipher && nothing.anonymous);
    }

    #[test]
    fn tls13_and_ccm_suites() {
        let p = suite_parts("TLS_AES_128_GCM_SHA256").unwrap();
        assert!(p.tls13 && p.key_exchange.is_none() && p.authentication.is_none());
        assert_eq!(p.cipher.unwrap().name(), "AES-128-GCM");
        let p = suite_parts("TLS_CHACHA20_POLY1305_SHA256").unwrap();
        assert_eq!(p.cipher.unwrap().name(), "ChaCha20-Poly1305");
        // The 8 is a tag of 8 bytes: RFC 6655, section 3.
        for (name, cipher) in [
            ("TLS_AES_128_CCM_8_SHA256", "AES-128-CCM-64"),
            ("TLS_AES_128_CCM_SHA256", "AES-128-CCM"),
            ("TLS_RSA_WITH_AES_256_CCM_8", "AES-256-CCM-64"),
            ("TLS_RSA_WITH_AES_256_CCM", "AES-256-CCM"),
            ("ECDHE-ECDSA-AES128-CCM8", "AES-128-CCM-64"),
            ("ECDHE-ECDSA-AES128-CCM", "AES-128-CCM"),
        ] {
            let (_, parts) = suite(name).unwrap();
            assert_eq!(parts.cipher.unwrap().name(), cipher, "{name}");
        }
        let old = openssl_legacy_parts("AECDH-AES128-CCM8").unwrap();
        assert_eq!(old.cipher.unwrap().name(), "AES-128-CCM-64");
        assert_eq!(suite_parts("TLS_RSA_WITH_AES_128_GCM_8"), None);
        let p = suite_parts("TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8").unwrap();
        assert_eq!(p.cipher.unwrap().name(), "AES-128-CCM-64");
        assert_eq!(p.authentication.unwrap().name(), "ECDSA");
        // An integrity-only suite does not encrypt.
        let p = suite_parts("TLS_SHA256_SHA256").unwrap();
        assert!(p.null_cipher);
        assert_eq!(p.mac.unwrap().name(), "HMAC-SHA-256");
    }

    /// RFC 9189 and RFC 9367: Kuznyechik and Magma are ciphers of their own.
    #[test]
    fn the_suites_of_the_gost_ciphers_name_the_cipher() {
        for (suite, cipher) in [
            (
                "TLS_GOSTR341112_256_WITH_KUZNYECHIK_CTR_OMAC",
                "Kuznyechik-CTR",
            ),
            ("TLS_GOSTR341112_256_WITH_MAGMA_CTR_OMAC", "Magma-CTR"),
            ("TLS_GOSTR341112_256_WITH_28147_CNT_IMIT", "GOST28147"),
            ("TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_L", "Kuznyechik"),
            ("TLS_GOSTR341112_256_WITH_MAGMA_MGM_S", "Magma"),
        ] {
            let parts = suite_parts(suite).unwrap();
            assert_eq!(parts.cipher.unwrap().name(), cipher, "{suite}");
        }
    }

    #[test]
    fn openssl_spellings() {
        let (standard, p) = suite("ECDHE-RSA-AES256-GCM-SHA384").unwrap();
        assert_eq!(standard, Some("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"));
        assert_eq!(p.cipher.unwrap().name(), "AES-256-GCM");
        let (standard, _) = suite("TLS_AES_256_GCM_SHA384").unwrap();
        assert_eq!(standard, Some("TLS_AES_256_GCM_SHA384"));
        // Names OpenSSL has dropped are read part by part.
        let (standard, p) = suite("EXP-RC4-MD5").unwrap();
        assert_eq!(standard, None);
        assert!(p.export);
        assert_eq!(p.cipher.unwrap().name(), "RC4-40");
        assert_eq!(
            p.key_exchange.unwrap().rsa_scheme,
            Some(RsaScheme::Pkcs1v15Encryption)
        );
        let (_, p) = suite("DES-CBC3-SHA").unwrap();
        assert_eq!(p.cipher.unwrap().name(), "3DES-168-CBC");
        let (_, p) = suite("ADH-DES-CBC-SHA").unwrap();
        assert!(p.anonymous);
        assert_eq!(p.cipher.unwrap().name(), "DES-CBC");
        assert!(suite("HIGH").is_none());
        assert!(suite("!aNULL").is_none());
        assert!(suite("not-a-suite").is_none());
    }

    /// `s3_lib.c` of OpenSSL 0.9.8 gives each of these suites its size.
    #[test]
    fn the_ciphers_of_export_suites_have_40_or_56_bits() {
        for (name, cipher, mac) in [
            ("EXP1024-RC4-MD5", "RC4-56", "HMAC-MD5"),
            ("EXP1024-RC2-CBC-MD5", "RC2-56-CBC", "HMAC-MD5"),
            ("EXP1024-DES-CBC-SHA", "DES-CBC", "HMAC-SHA-1"),
            ("EXP1024-DHE-DSS-DES-CBC-SHA", "DES-CBC", "HMAC-SHA-1"),
            ("EXP1024-RC4-SHA", "RC4-56", "HMAC-SHA-1"),
            ("EXP1024-DHE-DSS-RC4-SHA", "RC4-56", "HMAC-SHA-1"),
            // The older ones, and a size that the name itself gives.
            ("EXP-RC4-MD5", "RC4-40", "HMAC-MD5"),
            ("EXP-RC2-CBC-MD5", "RC2-40-CBC", "HMAC-MD5"),
            ("EXP-DES-CBC-SHA", "DES-40-CBC", "HMAC-SHA-1"),
            ("EXP-EDH-RSA-DES-CBC-SHA", "DES-40-CBC", "HMAC-SHA-1"),
            ("EXP-ADH-RC4-MD5", "RC4-40", "HMAC-MD5"),
            ("EXP-RC4-56-SHA", "RC4-56", "HMAC-SHA-1"),
        ] {
            let (standard, parts) = suite(name).unwrap_or_else(|| panic!("{name}"));
            assert_eq!(standard, None, "{name}");
            assert!(parts.export, "{name}");
            assert_eq!(parts.cipher.unwrap().name(), cipher, "{name}");
            assert_eq!(parts.mac.unwrap().name(), mac, "{name}");
        }
        // Without the mark no size is made up.
        let (_, parts) = suite("DHE-DSS-RC4-SHA").unwrap();
        assert_eq!(parts.cipher.unwrap().name(), "RC4");
        assert!(!parts.export);
    }

    #[test]
    fn groups_in_every_spelling() {
        assert_eq!(group("X25519").unwrap().name(), "x25519");
        assert_eq!(group("prime256v1").unwrap().name(), "ECDHE-P-256");
        assert_eq!(group("secp384r1").unwrap().name(), "ECDHE-P-384");
        assert_eq!(group("P-521").unwrap().name(), "ECDHE-P-521");
        assert_eq!(group("ffdhe2048").unwrap().name(), "FFDHE-ffdhe2048");
        let pq = group("X25519MLKEM768").unwrap();
        assert_eq!(pq.class(), Class::Hybrid);
        assert_eq!(pq.name(), "X25519MLKEM768");
        assert_eq!(group("x25519mlkem768").unwrap().name(), "X25519MLKEM768");
        assert_eq!(group("SecP384r1MLKEM1024").unwrap().class(), Class::Hybrid);
        assert_eq!(group("MLKEM768").unwrap().name(), "ML-KEM-768");
        // Pre-standard names are kept apart from the standard ones.
        assert_eq!(
            group("X25519Kyber768Draft00").unwrap().name(),
            "X25519Kyber768Draft00"
        );
        assert_eq!(group("x25519_kyber768").unwrap().class(), Class::Hybrid);
        assert_eq!(group("kyber768").unwrap().class(), Class::PostQuantumOther);
        assert_eq!(group("sect283k1").unwrap().name(), "ECDHE-sect283k1");
        assert!(group("not-a-group").is_none());
        // The spellings of OpenSSL providers: one classical group and one
        // post-quantum mechanism.
        for written in [
            "p256_mlkem768",
            "p384_mlkem1024",
            "x448_mlkem768",
            "mlkem768_x25519",
            "p256_kyber768",
        ] {
            assert_eq!(group(written).unwrap().class(), Class::Hybrid, "{written}");
        }
        // A name that only contains the word is not a combination, and is
        // not called post-quantum.
        for written in [
            "custom ML-KEM-768 X25519 thing",
            "rsa2048-no-mlkem",
            "md5mlkem768",
            "x25519mlkem768extra",
            "notx25519mlkem768",
            "mlkem",
            "kyber",
        ] {
            assert!(
                group(written).is_none(),
                "{written}: {:?}",
                group(written).map(|spec| spec.name())
            );
        }
    }

    #[test]
    fn a_list_of_groups_counts_only_in_full() {
        let names = |list: &str| -> Option<Vec<String>> {
            let groups = group_list(list)?;
            Some(groups.iter().map(AlgorithmSpec::name).collect())
        };
        for (list, want) in [
            ("secp384r1", &["ECDHE-P-384"][..]),
            ("prime256v1:secp384r1", &["ECDHE-P-256", "ECDHE-P-384"]),
            ("P-384, X25519", &["ECDHE-P-384", "x25519"]),
            ("CurveP384 | CurveP521", &["ECDHE-P-384", "ECDHE-P-521"]),
            (
                "?*X25519:?secp384r1 / ?ffdhe3072",
                &["x25519", "ECDHE-P-384", "FFDHE-ffdhe3072"],
            ),
        ] {
            let want: Vec<String> = want.iter().map(ToString::to_string).collect();
            assert_eq!(names(list), Some(want), "{list}");
        }
        for open in [
            "",
            " : ",
            "auto",
            "DEFAULT:secp384r1",
            "X25519:secp384r1:-X25519",
            "secp384r1:+X25519",
            "secp384r1:no-such-group",
            "secp384r1:secp38 ... (900 characters in all)",
        ] {
            assert_eq!(names(open), None, "{open}");
        }
    }

    #[test]
    fn every_registered_group_is_classified() {
        for (_, name, _) in iana::tls_groups() {
            let base = name.split(" (").next().unwrap();
            if base.starts_with("arbitrary_explicit")
                || base.starts_with("GC")
                || base == "curveSM2"
            {
                continue;
            }
            assert!(group(base).is_some(), "group {base} is not classified");
        }
    }

    #[test]
    fn registered_legacy_signatures_retain_their_digest() {
        for hash in ["sha256", "sha384", "sha512"] {
            let name = format!("rsa_pkcs1_{hash}_legacy");
            assert!(iana::tls_signature_scheme(&name).is_some());
            assert_eq!(
                signature_scheme(&name),
                signature_scheme(&format!("rsa_pkcs1_{hash}"))
            );
        }
        assert!(signature_scheme("rsa_pkcs1_md5_legacy").is_none());
        assert!(signature_scheme("ecdsa_unknown_sha256").is_none());
    }

    #[test]
    fn signature_schemes() {
        assert_eq!(
            signature_scheme("rsa_pss_rsae_sha256").unwrap().name(),
            "RSA-PSS-SHA-256"
        );
        assert_eq!(
            signature_scheme("rsa_pkcs1_sha1").unwrap().name(),
            "RSA-PKCS1-1.5-SHA-1"
        );
        assert_eq!(
            signature_scheme("ecdsa_secp256r1_sha256").unwrap().name(),
            "ECDSA-P-256-SHA-256"
        );
        assert_eq!(signature_scheme("ed25519").unwrap().name(), "Ed25519");
        assert_eq!(signature_scheme("mldsa65").unwrap().name(), "ML-DSA-65");
        assert_eq!(
            signature_scheme("slhdsa_sha2_128s").unwrap().name(),
            "SLH-DSA-SHA2-128s"
        );
        assert_eq!(
            signature_scheme("slhdsa_shake_256f").unwrap().name(),
            "SLH-DSA-SHAKE-256f"
        );
        assert!(signature_scheme("slhdsa_sha2_128x").is_none());
        assert_eq!(
            signature_scheme("RSA+SHA256").unwrap().name(),
            "RSA-PKCS1-1.5-SHA-256"
        );
        assert_eq!(
            signature_scheme("ECDSA+SHA384").unwrap().name(),
            "ECDSA-SHA-384"
        );
        assert_eq!(
            signature_scheme("RSA-PSS+SHA512").unwrap().name(),
            "RSA-PSS-SHA-512"
        );
        assert!(signature_scheme("nonsense").is_none());
    }

    #[test]
    fn a_name_where_a_suite_stands_is_read_in_full_or_said_with_what_is_not_read() {
        let read = |name: &str| match suite_name(name) {
            Some(SuiteName::Read(standard, parts)) => Some((standard, parts)),
            _ => None,
        };
        let not_read = |name: &str| match suite_name(name) {
            Some(SuiteName::NotRead(why, words)) => Some((why, words)),
            _ => None,
        };
        // Read in full: the registry (in any letters, with white space), the
        // table of OpenSSL, the names of its manual that leave the key
        // exchange out, and an export name written the OpenSSL way.
        for (name, standard) in [
            ("TLS_RSA_WITH_RC4_128_MD5", Some("TLS_RSA_WITH_RC4_128_MD5")),
            (
                " tls_rsa_with_rc4_128_md5 ",
                Some("TLS_RSA_WITH_RC4_128_MD5"),
            ),
            ("NULL-MD5", Some("TLS_RSA_WITH_NULL_MD5")),
            // The names of Java for suites of the registry.
            ("SSL_RSA_WITH_NULL_MD5", Some("TLS_RSA_WITH_NULL_MD5")),
            ("SSL_NULL_WITH_NULL_NULL", Some("TLS_NULL_WITH_NULL_NULL")),
            (
                "SSL_DH_anon_EXPORT_WITH_RC4_40_MD5",
                Some("TLS_DH_anon_EXPORT_WITH_RC4_40_MD5"),
            ),
            ("RC4-MD5", Some("TLS_RSA_WITH_RC4_128_MD5")),
            ("DES-CBC3-SHA", Some("TLS_RSA_WITH_3DES_EDE_CBC_SHA")),
            ("EXP-RC4-MD5", None),
            ("TLS_SHA256_SHA256", Some("TLS_SHA256_SHA256")),
        ] {
            assert_eq!(read(name).map(|(s, _)| s), Some(standard), "{name}");
        }
        let (_, rc4) = read("RC4-MD5").unwrap();
        assert_eq!(rc4.cipher.map(|c| c.name()).as_deref(), Some("RC4-128"));
        assert_eq!(rc4.mac.map(|m| m.name()).as_deref(), Some("HMAC-MD5"));
        assert!(read("EXP-RC4-MD5").unwrap().1.export);
        assert!(read("TLS_SHA256_SHA256").unwrap().1.null_cipher);
        // Not read, and said with why: a signalling value, a name in the
        // shape of a suite, a part of no known family, a word more after a
        // block cipher. The words of the registry in their place still say
        // NULL, anon and EXPORT (and EXPORT1024).
        for (name, null, anonymous, export) in [
            ("TLS_FALLBACK_SCSV", false, false, false),
            ("SSL_RSA_FIPS_WITH_DES_CBC_SHA", false, false, false),
            ("TLS_AEGIS_128L_SHA256", false, false, false),
            (
                "TLS_DHE_RSA_WITH_AES_128_CBC_RMD-draft",
                false,
                false,
                false,
            ),
            ("SSL_RSA_FIPS_WITH_NULL_MD5", true, false, false),
            ("SSL_KEA_WITH_NULL_SHA", true, false, false),
            ("SSL_DH_anon_EXPORT_WITH_RC4_40_CBC_MD5", false, true, true),
            ("TLS_RSA_EXPORT1024_WITH_DES_CBC_SHA", false, false, true),
            // Hostile: a hash where the cipher stands is no NULL cipher, and
            // EXPORT40 is no word of the registry.
            ("SSL_CK_RC4_128_EXPORT40_WITH_MD5", false, false, false),
        ] {
            let (why, words) = not_read(name).unwrap_or_else(|| panic!("{name}"));
            assert!(!why.is_empty(), "{name}");
            assert_eq!(
                (words.null_cipher, words.anonymous, words.export),
                (null, anonymous, export),
                "{name}"
            );
            assert!(words.algorithms().is_empty(), "{name}");
        }
        assert!(not_read("TLS_AEGIS_128L_SHA256")
            .unwrap()
            .0
            .contains("AEGIS_128L"));
        // No suite: a name written the OpenSSL way that leaves the key
        // exchange out and that OpenSSL does not write, one with no MAC, a
        // cipher name, and a name of no suite at all.
        for name in [
            "DES-MD5",
            "3DES-MD5",
            "ECDH-RC4",
            "RC4-128",
            "AES-256-GCM",
            "FOO",
            "",
        ] {
            assert_eq!(suite_name(name), None, "{name}");
        }
        // One entry for a suite read in full: no algorithm by itself, its
        // pieces are the parts.
        let (standard, parts) = read("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384").unwrap();
        let entry = as_one_entry(standard.unwrap(), &parts);
        assert_eq!(entry.family, Family::Unknown);
        assert_eq!(
            entry.pieces.map(|pieces| pieces.named.len()),
            Some(parts.algorithms().len())
        );
    }

    #[test]
    fn a_name_no_table_holds_is_read_only_when_it_is_complete_and_every_word_has_its_place() {
        let read = |name: &str| matches!(suite_name(name), Some(SuiteName::Read(..)));
        // Not read, and said: a last word that is no hash in the TLS 1.3
        // form, a cipher with no mode, no MAC or no cipher at all, a key size
        // the cipher does not have, a word that is no mode, a suffix after a
        // registered name.
        for name in [
            "TLS_AES_128_GCM_SHA256 (P-256)",
            "TLS_AES_128_GCM_SHA256:@SECLEVEL=2",
            "TLS_AES_128_GCM",
            "TLS_AES_128_SHA256",
            "TLS_SHA256_FOO",
            "TLS_RSA_WITH_AES_129_CBC_SHA",
            "TLS_RSA_WITH_AES_128_CBX_SHA",
            "TLS_RSA_WITH_AES_128_CBC",
            "TLS_RSA_WITH_RC4_128",
            "TLS_RSA_WITH_AES_128_SHA",
            "TLS_RSA_WITH_MD5",
            "TLS_ECDH_anon_WITH_SHA",
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256_P256",
            // Hostile: a size word that is no number, the 8 of CCM after
            // another mode, a TLS 1.3 name with a cipher that is not
            // authenticated encryption or with a hash this reader does not
            // know, an integrity-only name that no table holds.
            "TLS_RSA_WITH_RC4_FOO_MD5",
            "TLS_RSA_WITH_AES_128_CBC_8_SHA",
            "TLS_AES_128_CBC_SHA256",
            "TLS_AES_256_GCM_ASCONHASH256",
            "TLS_SHA512_SHA512",
        ] {
            assert!(
                matches!(suite_name(name), Some(SuiteName::NotRead(..))),
                "{name}"
            );
        }
        // Written the OpenSSL way: a doubled word, words out of their order,
        // a mode after a cipher that has none, a key size the cipher does not
        // have, a server that is both anonymous and authenticated, two key
        // exchanges.
        for name in [
            "ECDHE-RSA-AES128-SHA-SHA",
            "SHA-AES128-ECDHE-RSA",
            "ECDHE-RSA-RC4-GCM-SHA",
            "ECDHE-RSA-DES-256-SHA",
            "ADH-RSA-AES128-SHA",
            "ECDHE-DHE-RSA-AES128-SHA",
        ] {
            assert!(!read(name), "{name}");
        }
        // NULL is said only where the name says NULL; anon where it says anon.
        for (name, anonymous) in [
            ("TLS_RSA_WITH_MD5", false),
            ("TLS_ECDH_anon_WITH_SHA", true),
        ] {
            let Some(SuiteName::NotRead(_, words)) = suite_name(name) else {
                panic!("{name}")
            };
            assert!(!words.null_cipher, "{name}");
            assert_eq!(words.anonymous, anonymous, "{name}");
        }
        // Read: names of the three tables; complete names that no table holds,
        // with or without a hash after an authenticated cipher, with a key
        // size the cipher has; and the word RSA in the place of the key
        // exchange (RSA key exchange and RSA authentication).
        for name in [
            "TLS_RSA_WITH_RC4_128_MD5",
            "TLS_SHA256_SHA256",
            "TLS_AES_128_CCM_8_SHA256",
            "TLS_AES_128_GCM_ASCONHASH256",
            "ECDHE-RSA-AES256-GCM-SHA384",
            "DES-CBC3-SHA",
            "EDH-RSA-DES-CBC3-SHA",
            "TLS_DHE_DSS_WITH_RC4_128_SHA",
            "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305",
            "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305",
            "DHE-RSA-AES256-CBC-SHA",
            "EDH-RSA-AES128-SHA",
            "AECDH-AES128-GCM-SHA256",
            "TLS_ECDHE_RSA_WITH_AES_256_GCM",
            "TLS_PSK_WITH_AES_128_GCM",
            "TLS_DHE_RSA_WITH_CAMELLIA_192_CBC_SHA",
            "EXP-RC4-MD5",
            "RSA-AES128-SHA",
        ] {
            assert!(read(name), "{name}");
        }
        let Some(SuiteName::Read(None, rsa)) = suite_name("RSA-AES128-SHA") else {
            panic!("RSA-AES128-SHA")
        };
        assert_eq!(
            rsa.key_exchange.map(|k| k.name()).as_deref(),
            Some("RSA-PKCS1-1.5")
        );
        assert_eq!(rsa.cipher.map(|c| c.name()).as_deref(), Some("AES-128-CBC"));
        assert_eq!(rsa.mac.map(|m| m.name()).as_deref(), Some("HMAC-SHA-1"));
    }

    #[test]
    fn every_signature_scheme_of_the_registry_is_read_or_known_as_not_read() {
        // Schemes of the vendored table whose algorithms this tool has no
        // model for: they are said as not recognised where they stand.
        let mut unread: Vec<&str> = include_str!("../../data/iana/tls-signature-schemes.csv")
            .lines()
            .skip(1)
            .filter_map(|line| line.split(',').nth(1))
            .filter(|name| {
                !name.is_empty()
                    && !name.contains(' ')
                    && *name != "Unassigned"
                    && signature_scheme(name).is_none()
            })
            .collect();
        unread.sort_unstable();
        assert_eq!(
            unread,
            [
                "bign-with-bash384",
                "bign-with-bash512",
                "bign-with-hbelt",
                "eccsi_sha256",
                "gostr34102012_256a",
                "gostr34102012_256b",
                "gostr34102012_256c",
                "gostr34102012_256d",
                "gostr34102012_512a",
                "gostr34102012_512b",
                "gostr34102012_512c",
                "iso_chinese_ibs",
                "iso_ibs1",
                "iso_ibs2",
            ]
        );
    }

    /// The spelling of a library changes nothing about a suite, and no suite
    /// is made up: each name here stands beside the two bytes that the
    /// library gives it.
    #[test]
    fn a_suite_in_the_spelling_of_a_library_is_the_suite_of_the_registry() {
        for (name, hi, lo) in [
            ("MBEDTLS_TLS_RSA_WITH_NULL_MD5", 0x00, 0x01),
            ("MBEDTLS_TLS_DHE_PSK_WITH_ARIA_128_GCM_SHA256", 0xC0, 0x6C),
            ("MBEDTLS_TLS1_3_AES_128_GCM_SHA256", 0x13, 0x01),
            ("GNUTLS_RSA_NULL_MD5", 0x00, 0x01),
            ("GNUTLS_RSA_ARCFOUR_128_SHA1", 0x00, 0x05),
            ("GNUTLS_DHE_RSA_AES_128_CBC_SHA1", 0x00, 0x33),
            ("TLS_DHE_RSA_AES_128_CBC_SHA1", 0x00, 0x33),
            ("TLS_DH_ANON_ARCFOUR_128_MD5", 0x00, 0x18),
            ("TLS_ECDHE_RSA_CHACHA20_POLY1305", 0xCC, 0xA8),
            ("TLS_SRP_SHA_RSA_AES_128_CBC_SHA1", 0xC0, 0x1E),
            ("GNUTLS_DHE_PSK_AES_128_CCM_8", 0xC0, 0xAA),
            ("GNUTLS_AES_256_GCM_SHA384", 0x13, 0x02),
            ("s2n_ecdhe_rsa_with_aes_128_gcm_sha256", 0xC0, 0x2F),
            ("s2n_tls13_chacha20_poly1305_sha256", 0x13, 0x03),
            ("TLS13_AES_256_GCM_SHA384", 0x13, 0x02),
            ("TLS13-AES128-GCM-SHA256", 0x13, 0x01),
        ] {
            let standard = iana::tls_suite_by_id(hi, lo).expect("in the registry").name;
            match suite_name(name) {
                Some(SuiteName::Read(read, parts)) => {
                    assert_eq!(read, Some(standard), "{name}");
                    assert_eq!(Some(parts), suite_parts(standard), "{name}");
                }
                other => panic!("{name}: {other:?}"),
            }
            assert!(is_suite_name(name), "{name}");
            assert_eq!(crate::knowledge::names::parse(name), None, "{name}");
        }
        for name in [
            "TLS_DHE_DSS_ARCFOUR_128_SHA1",
            "TLS_RSA_AES_128_CBC_SHA1_X",
            "TLS_RSA_AES_128_FOO_SHA1",
            "TLS_AES_128_CBC_SHA1",
            "MBEDTLS_TLS_RSA_WITH_AES_128_FOO",
        ] {
            assert!(
                !matches!(suite_name(name), Some(SuiteName::Read(..))),
                "{name}"
            );
        }
        for name in ["GNUTLS_FOO", "s2n_aes128_gcm", "TLS13_FOO", "TLS13"] {
            assert_eq!(library_to_standard(name), None, "{name}");
            assert!(!is_suite_name(name), "{name}");
        }
    }
}
