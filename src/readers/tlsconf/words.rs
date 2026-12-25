//! What the words of an OpenSSL cipher list stand for, and which suites are in
//! use at the end of a list: openssl-ciphers(1), with `cipher_aliases`,
//! `ssl_cipher_process_rulestr` and `ssl_cipher_apply_rule` in `ssl_ciph.c` and
//! the tables in `s3_lib.c` of OpenSSL 1.0.2, 1.1.1, 3.0 and 3.5.
//!
//! The versions differ in some words: 3DES is among HIGH in old ones only.
//! Such a word can bring a suite in, and it takes none out for sure. The words
//! that stand for suites with GOST alone are not known here.
use super::needs_tls12;
use crate::knowledge::tls_names::{self, SuiteParts};
use crate::model::{Family, HashAlg, Mode};
use std::sync::OnceLock;

/// What a word asks of a suite. Words that ask for the same in every version
/// share one.
#[derive(Debug, Clone, Copy)]
enum Word {
    All,
    Null,
    NotDefault,
    Rsa,
    DheOrAnonymous,
    Dhe,
    AnonymousDhe,
    AnyDh,
    FixedDh,
    FixedDhRsa,
    FixedDhDss,
    EcdheOrAnonymous,
    Ecdhe,
    AnonymousEcdhe,
    AnyEcdh,
    FixedEcdh,
    FixedEcdhRsa,
    FixedEcdhEcdsa,
    AnyPsk,
    Psk,
    RsaPsk,
    DhePsk,
    EcdhePsk,
    Srp,
    Krb5,
    ByRsa,
    ByDss,
    ByEcdsa,
    ByPsk,
    BySrp,
    ByNobody,
    TripleDes,
    Des,
    Rc4,
    Rc2,
    Idea,
    Seed,
    Aes,
    Aes128,
    Aes256,
    AesGcm,
    AesCcm,
    AesCcm8,
    Camellia,
    Camellia128,
    Camellia256,
    ChaCha20,
    Aria,
    AriaGcm,
    Aria128,
    Aria256,
    Cbc,
    Md5,
    Sha1,
    Sha256,
    Sha384,
    Ssl2,
    Ssl3,
    Tls10,
    Tls12,
    Export,
    Export40,
    Export56,
    Low,
    Medium,
    High,
    Fips,
}

/// The words as a list writes them, sorted.
const WORDS: &[(&str, Word)] = &[
    ("3DES", Word::TripleDes),
    ("ADH", Word::AnonymousDhe),
    ("AECDH", Word::AnonymousEcdhe),
    ("AES", Word::Aes),
    ("AES128", Word::Aes128),
    ("AES256", Word::Aes256),
    ("AESCCM", Word::AesCcm),
    ("AESCCM8", Word::AesCcm8),
    ("AESGCM", Word::AesGcm),
    ("ALL", Word::All),
    ("ARIA", Word::Aria),
    ("ARIA128", Word::Aria128),
    ("ARIA256", Word::Aria256),
    ("ARIAGCM", Word::AriaGcm),
    ("CAMELLIA", Word::Camellia),
    ("CAMELLIA128", Word::Camellia128),
    ("CAMELLIA256", Word::Camellia256),
    ("CBC", Word::Cbc),
    ("CHACHA20", Word::ChaCha20),
    ("COMPLEMENTOFALL", Word::Null),
    ("COMPLEMENTOFDEFAULT", Word::NotDefault),
    ("DES", Word::Des),
    ("DH", Word::AnyDh),
    ("DHE", Word::Dhe),
    ("DSS", Word::ByDss),
    ("ECDH", Word::AnyEcdh),
    ("ECDHE", Word::Ecdhe),
    ("ECDSA", Word::ByEcdsa),
    ("EDH", Word::Dhe),
    ("EECDH", Word::Ecdhe),
    ("EXP", Word::Export),
    ("EXPORT", Word::Export),
    ("EXPORT40", Word::Export40),
    ("EXPORT56", Word::Export56),
    ("FIPS", Word::Fips),
    ("HIGH", Word::High),
    ("IDEA", Word::Idea),
    ("KRB5", Word::Krb5),
    ("LOW", Word::Low),
    ("MD5", Word::Md5),
    ("MEDIUM", Word::Medium),
    ("NULL", Word::Null),
    ("PSK", Word::AnyPsk),
    ("RC2", Word::Rc2),
    ("RC4", Word::Rc4),
    ("RSA", Word::Rsa),
    ("SEED", Word::Seed),
    ("SHA", Word::Sha1),
    ("SHA1", Word::Sha1),
    ("SHA256", Word::Sha256),
    ("SHA384", Word::Sha384),
    ("SRP", Word::Srp),
    ("SSLv2", Word::Ssl2),
    ("SSLv3", Word::Ssl3),
    ("TLSv1", Word::Tls10),
    ("TLSv1.0", Word::Tls10),
    ("TLSv1.2", Word::Tls12),
    ("aDH", Word::FixedDh),
    ("aDSS", Word::ByDss),
    ("aECDH", Word::FixedEcdh),
    ("aECDSA", Word::ByEcdsa),
    ("aKRB5", Word::Krb5),
    ("aNULL", Word::ByNobody),
    ("aPSK", Word::ByPsk),
    ("aRSA", Word::ByRsa),
    ("aSRP", Word::BySrp),
    ("eNULL", Word::Null),
    ("kDH", Word::FixedDh),
    ("kDHE", Word::DheOrAnonymous),
    ("kDHEPSK", Word::DhePsk),
    ("kDHd", Word::FixedDhDss),
    ("kDHr", Word::FixedDhRsa),
    ("kECDH", Word::FixedEcdh),
    ("kECDHE", Word::EcdheOrAnonymous),
    ("kECDHEPSK", Word::EcdhePsk),
    ("kECDHe", Word::FixedEcdhEcdsa),
    ("kECDHr", Word::FixedEcdhRsa),
    ("kEDH", Word::DheOrAnonymous),
    ("kEECDH", Word::EcdheOrAnonymous),
    ("kKRB5", Word::Krb5),
    ("kPSK", Word::Psk),
    ("kRSA", Word::Rsa),
    ("kRSAPSK", Word::RsaPsk),
    ("kSRP", Word::Srp),
];

/// The suites of OpenSSL 1.0.2 that later ones do not build any more.
const OLD_SUITES: &[&str] = &[
    "EXP-RC4-MD5",
    "RC4-MD5",
    "RC4-SHA",
    "EXP-RC2-CBC-MD5",
    "IDEA-CBC-SHA",
    "EXP-DES-CBC-SHA",
    "DES-CBC-SHA",
    "DES-CBC3-SHA",
    "EXP-DH-DSS-DES-CBC-SHA",
    "DH-DSS-DES-CBC-SHA",
    "DH-DSS-DES-CBC3-SHA",
    "EXP-DH-RSA-DES-CBC-SHA",
    "DH-RSA-DES-CBC-SHA",
    "DH-RSA-DES-CBC3-SHA",
    "EXP-EDH-DSS-DES-CBC-SHA",
    "EDH-DSS-DES-CBC-SHA",
    "EDH-DSS-DES-CBC3-SHA",
    "EXP-EDH-RSA-DES-CBC-SHA",
    "EDH-RSA-DES-CBC-SHA",
    "EDH-RSA-DES-CBC3-SHA",
    "EXP-ADH-RC4-MD5",
    "ADH-RC4-MD5",
    "EXP-ADH-DES-CBC-SHA",
    "ADH-DES-CBC-SHA",
    "ADH-DES-CBC3-SHA",
    "KRB5-DES-CBC-SHA",
    "KRB5-DES-CBC3-SHA",
    "KRB5-RC4-SHA",
    "KRB5-IDEA-CBC-SHA",
    "KRB5-DES-CBC-MD5",
    "KRB5-DES-CBC3-MD5",
    "KRB5-RC4-MD5",
    "KRB5-IDEA-CBC-MD5",
    "EXP-KRB5-DES-CBC-SHA",
    "EXP-KRB5-RC2-CBC-SHA",
    "EXP-KRB5-RC4-SHA",
    "EXP-KRB5-DES-CBC-MD5",
    "EXP-KRB5-RC2-CBC-MD5",
    "EXP-KRB5-RC4-MD5",
    "DH-DSS-AES128-SHA",
    "DH-RSA-AES128-SHA",
    "DH-DSS-AES256-SHA",
    "DH-RSA-AES256-SHA",
    "DH-DSS-AES128-SHA256",
    "DH-RSA-AES128-SHA256",
    "DH-DSS-CAMELLIA128-SHA",
    "DH-RSA-CAMELLIA128-SHA",
    "EXP1024-RC4-MD5",
    "EXP1024-RC2-CBC-MD5",
    "EXP1024-DES-CBC-SHA",
    "EXP1024-DHE-DSS-DES-CBC-SHA",
    "EXP1024-RC4-SHA",
    "EXP1024-DHE-DSS-RC4-SHA",
    "DHE-DSS-RC4-SHA",
    "DH-DSS-AES256-SHA256",
    "DH-RSA-AES256-SHA256",
    "DH-DSS-CAMELLIA256-SHA",
    "DH-RSA-CAMELLIA256-SHA",
    "PSK-RC4-SHA",
    "PSK-3DES-EDE-CBC-SHA",
    "SEED-SHA",
    "DH-DSS-SEED-SHA",
    "DH-RSA-SEED-SHA",
    "DHE-DSS-SEED-SHA",
    "DHE-RSA-SEED-SHA",
    "ADH-SEED-SHA",
    "DH-RSA-AES128-GCM-SHA256",
    "DH-RSA-AES256-GCM-SHA384",
    "DH-DSS-AES128-GCM-SHA256",
    "DH-DSS-AES256-GCM-SHA384",
    "ECDH-ECDSA-NULL-SHA",
    "ECDH-ECDSA-RC4-SHA",
    "ECDH-ECDSA-DES-CBC3-SHA",
    "ECDH-ECDSA-AES128-SHA",
    "ECDH-ECDSA-AES256-SHA",
    "ECDHE-ECDSA-RC4-SHA",
    "ECDHE-ECDSA-DES-CBC3-SHA",
    "ECDH-RSA-NULL-SHA",
    "ECDH-RSA-RC4-SHA",
    "ECDH-RSA-DES-CBC3-SHA",
    "ECDH-RSA-AES128-SHA",
    "ECDH-RSA-AES256-SHA",
    "ECDHE-RSA-RC4-SHA",
    "ECDHE-RSA-DES-CBC3-SHA",
    "AECDH-RC4-SHA",
    "AECDH-DES-CBC3-SHA",
    "SRP-3DES-EDE-CBC-SHA",
    "SRP-RSA-3DES-EDE-CBC-SHA",
    "SRP-DSS-3DES-EDE-CBC-SHA",
    "ECDH-ECDSA-AES128-SHA256",
    "ECDH-ECDSA-AES256-SHA384",
    "ECDH-RSA-AES128-SHA256",
    "ECDH-RSA-AES256-SHA384",
    "ECDH-ECDSA-AES128-GCM-SHA256",
    "ECDH-ECDSA-AES256-GCM-SHA384",
    "ECDH-RSA-AES128-GCM-SHA256",
    "ECDH-RSA-AES256-GCM-SHA384",
];

/// Suites that 1.0.2 does not have, and later versions only when they are built
/// with `enable-weak-ssl-ciphers`.
const WEAK_BUILDS: &[&str] = &[
    "DHE-PSK-3DES-EDE-CBC-SHA",
    "DHE-PSK-RC4-SHA",
    "ECDHE-PSK-3DES-EDE-CBC-SHA",
    "ECDHE-PSK-RC4-SHA",
    "RSA-PSK-3DES-EDE-CBC-SHA",
    "RSA-PSK-RC4-SHA",
];

const fn bit(word: Word) -> u128 {
    1 << word as u32
}

/// Which words hold for a suite, one bit for each.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Marks {
    /// In every version of OpenSSL that has the suite
    always: u128,
    /// In one of them at least
    sometimes: u128,
}

impl Marks {
    fn always(&mut self, words: &[(Word, bool)]) {
        for (word, holds) in words {
            if *holds {
                self.always |= bit(*word);
                self.sometimes |= bit(*word);
            }
        }
    }

    fn sometimes(&mut self, words: &[(Word, bool)]) {
        for (word, holds) in words {
            if *holds {
                self.sometimes |= bit(*word);
            }
        }
    }

    /// The marks of a suite. One of TLS 1.3 has none: a list is one of "TLSv1.2
    /// and below ciphersuites" (openssl-ciphers), and its words pass it by.
    pub(super) fn of(name: &str, parts: &SuiteParts) -> Self {
        let mut marks = Self::default();
        if parts.tls13 {
            return marks;
        }
        let says = |word: &str| name.split(['-', '_']).any(|part| part == word);
        let (psk, srp, krb5) = (says("PSK"), says("SRP"), says("KRB5"));
        let exchange = parts.key_exchange.as_ref();
        let family = exchange.map(|spec| spec.family);
        let ephemeral = exchange.is_some_and(|spec| spec.ephemeral);
        let alone = !(psk || srp || krb5);
        let dh = alone && family == Some(Family::Dh);
        let ecdh = alone && family == Some(Family::Ecdh);
        // The certificate of these has a key for Diffie-Hellman. Who signed it
        // stands in the name of the suite.
        let fixed = (dh || ecdh) && !ephemeral;
        let proof = parts.authentication.as_ref().map(|spec| spec.family);
        let anonymous = parts.anonymous;
        marks.always(&[
            (Word::Rsa, alone && family == Some(Family::Rsa)),
            (Word::DheOrAnonymous, dh && ephemeral),
            (Word::Dhe, dh && ephemeral && !anonymous),
            (Word::AnonymousDhe, dh && ephemeral && anonymous),
            (Word::AnyDh, dh),
            (Word::FixedDh, dh && fixed),
            (Word::FixedDhRsa, dh && fixed && proof == Some(Family::Rsa)),
            (Word::FixedDhDss, dh && fixed && proof == Some(Family::Dsa)),
            (Word::EcdheOrAnonymous, ecdh && ephemeral),
            (Word::Ecdhe, ecdh && ephemeral && !anonymous),
            (Word::AnonymousEcdhe, ecdh && ephemeral && anonymous),
            (Word::AnyEcdh, ecdh),
            (Word::FixedEcdh, ecdh && fixed),
            (
                Word::FixedEcdhRsa,
                ecdh && fixed && proof == Some(Family::Rsa),
            ),
            (
                Word::FixedEcdhEcdsa,
                ecdh && fixed && proof == Some(Family::Ecdsa),
            ),
            (Word::AnyPsk, psk),
            (Word::Psk, psk && family.is_none()),
            (Word::RsaPsk, psk && family == Some(Family::Rsa)),
            (Word::DhePsk, psk && family == Some(Family::Dh)),
            (Word::EcdhePsk, psk && family == Some(Family::Ecdh)),
            (Word::Srp, srp),
            (Word::Krb5, krb5),
            (Word::ByRsa, !fixed && proof == Some(Family::Rsa)),
            (Word::ByDss, !fixed && proof == Some(Family::Dsa)),
            (Word::ByEcdsa, !fixed && proof == Some(Family::Ecdsa)),
            (Word::ByPsk, psk && family != Some(Family::Rsa)),
            (Word::BySrp, srp && proof.is_none()),
            (Word::ByNobody, anonymous),
        ]);
        marks.of_the_cipher(name, parts);
        marks
    }

    fn of_the_cipher(&mut self, name: &str, parts: &SuiteParts) {
        let cipher = parts.cipher.as_ref();
        let is = |family: Family| cipher.is_some_and(|spec| spec.family == family);
        let bits = |bits: u32| cipher.is_some_and(|spec| spec.key_bits == Some(bits));
        let mode = |mode: Mode| cipher.is_some_and(|spec| spec.mode == Some(mode));
        let mac = parts.mac.as_ref().and_then(|spec| spec.digest);
        let (aes, camellia, aria) = (is(Family::Aes), is(Family::Camellia), is(Family::Aria));
        let (des, triple) = (is(Family::Des), is(Family::TripleDes));
        let old = [Family::Rc4, Family::Rc2, Family::Idea, Family::Seed]
            .into_iter()
            .any(is);
        let short = aes && mode(Mode::Ccm) && cipher.is_some_and(|spec| spec.tag_bits == Some(64));
        let (null, export) = (parts.null_cipher, parts.export);
        let of_1024 = name.contains("EXP1024") || name.contains("EXPORT1024");
        let strong = aes || camellia || aria || is(Family::ChaCha20);
        let tls12 = needs_tls12(name);
        self.always(&[
            (Word::All, !null),
            (Word::Null, null),
            // Up to 1.0.2 it is this alone. Later ones mark more suites so.
            (Word::NotDefault, !null && parts.anonymous),
            (Word::TripleDes, triple),
            (Word::Des, des),
            (Word::Rc4, is(Family::Rc4)),
            (Word::Rc2, is(Family::Rc2)),
            (Word::Idea, is(Family::Idea)),
            (Word::Seed, is(Family::Seed)),
            (Word::Aes, aes),
            (Word::Aes128, aes && bits(128)),
            (Word::Aes256, aes && bits(256)),
            (Word::AesGcm, aes && mode(Mode::Gcm)),
            (Word::AesCcm, aes && mode(Mode::Ccm)),
            (Word::AesCcm8, short),
            (Word::Camellia, camellia),
            (Word::Camellia128, camellia && bits(128)),
            (Word::Camellia256, camellia && bits(256)),
            (Word::ChaCha20, is(Family::ChaCha20)),
            (Word::Aria, aria),
            (Word::AriaGcm, aria && mode(Mode::Gcm)),
            (Word::Aria128, aria && bits(128)),
            (Word::Aria256, aria && bits(256)),
            (Word::Md5, mac == Some(HashAlg::Md5)),
            (Word::Sha1, mac == Some(HashAlg::Sha1)),
            (Word::Sha256, mac == Some(HashAlg::Sha256)),
            (Word::Sha384, mac == Some(HashAlg::Sha384)),
            (Word::Tls12, tls12),
            (Word::Export, export),
            (Word::Export40, export && !of_1024),
            (Word::Export56, export && of_1024),
            (Word::Low, des && !export),
            (Word::Medium, old && !export),
            (Word::High, strong && !short),
        ]);
        self.sometimes(&[
            (Word::NotDefault, !null),
            // Known since 3.0 only
            (Word::Cbc, mode(Mode::Cbc) && !aria),
            (Word::Ssl3, !tls12),
            (Word::Tls10, !tls12),
            (Word::Medium, triple || short),
            (Word::High, triple || short),
            (Word::Fips, (aes || triple) && !export),
        ]);
    }
}

/// One entry of a list without its sign: words that a plus joins, which must
/// all hold for one suite, and the name of a suite.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Entry {
    words: u128,
    suite: Option<String>,
}

impl Entry {
    /// `None` where a word is not known. OpenSSL then passes over the whole
    /// entry ("ignore this entry").
    pub(super) fn read(text: &str) -> Option<Self> {
        let mut entry = Self {
            words: 0,
            suite: None,
        };
        for word in text.split('+') {
            let known = WORDS.binary_search_by(|(name, _)| (*name).cmp(word)).ok();
            if let Some((_, word)) = known.and_then(|at| WORDS.get(at)) {
                entry.words |= bit(*word);
                continue;
            }
            let name = match tls_names::suite(word) {
                Some((standard, _)) => standard.unwrap_or(word),
                // The name of a suite that is not read
                None if word.contains(['-', '_']) => word,
                None => return None,
            };
            if entry
                .suite
                .replace(name.to_string())
                .is_some_and(|held| held != name)
            {
                return None;
            }
        }
        Some(entry)
    }

    /// The suites that the entry can bring in: those for which it holds in one
    /// version at least. `None` for those of SSL 2.0, which are not known here.
    pub(super) fn brings_in(&self) -> Option<Suites> {
        (self.words & bit(Word::Ssl2) == 0)
            .then(|| Suites::of(|name, marks| self.is_for(name, marks.sometimes)))
    }

    /// The suites that the entry takes out in every version.
    pub(super) fn takes_out(&self) -> Suites {
        Suites::of(|name, marks| self.always(name, marks))
    }

    fn is_for(&self, name: &str, marks: u128) -> bool {
        self.words & !marks == 0 && self.suite.as_ref().is_none_or(|suite| suite == name)
    }

    /// Whether every suite of the entry is one of another entry too, whatever
    /// the version: it asks for all that the other one asks for.
    pub(super) fn is_within(&self, other: &Self) -> bool {
        other.words & !self.words == 0 && (other.suite.is_none() || other.suite == self.suite)
    }

    /// Whether it has the name of a suite.
    pub(super) fn names_a_suite(&self) -> bool {
        self.suite.is_some()
    }

    /// Whether the entry holds for a suite in every version. The name is the
    /// standard one where there is one.
    pub(super) fn always(&self, name: &str, marks: &Marks) -> bool {
        self.is_for(name, marks.always)
    }
}

/// Every suite that a word can stand for, by its standard name where it has
/// one.
fn suites() -> &'static [(&'static str, Marks)] {
    static SUITES: OnceLock<Vec<(&'static str, Marks)>> = OnceLock::new();
    SUITES.get_or_init(|| {
        let now = tls_names::openssl_suites().map(|(name, _)| name);
        now.chain(OLD_SUITES.iter().chain(WEAK_BUILDS).copied())
            .filter_map(|name| {
                let (standard, parts) = tls_names::suite(name)?;
                let marks = Marks::of(name, &parts);
                (!parts.tls13).then(|| (standard.unwrap_or(name), marks))
            })
            .collect()
    })
}

/// Some of these suites, one bit for each.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Suites([u64; 5]);

impl Suites {
    fn of(holds: impl Fn(&str, &Marks) -> bool) -> Self {
        let mut all = suites().iter();
        Self(std::array::from_fn(|_| {
            (0..64)
                .filter(|_| all.next().is_some_and(|(name, marks)| holds(name, marks)))
                .fold(0, |part, at| part | 1 << at)
        }))
    }

    pub(super) fn with(self, other: Self) -> Self {
        self.each(other, |own, other| own | other)
    }

    pub(super) fn without(self, other: Self) -> Self {
        self.each(other, |own, other| own & !other)
    }

    pub(super) fn both(self, other: Self) -> Self {
        self.each(other, |own, other| own & other)
    }

    fn each(mut self, other: Self, of: impl Fn(u64, u64) -> u64) -> Self {
        for (own, other) in self.0.iter_mut().zip(other.0) {
            *own = of(*own, other);
        }
        self
    }

    pub(super) fn is_empty(self) -> bool {
        self == Self::default()
    }
}

#[cfg(test)]
mod tests {
    use super::super::Ciphers;
    use super::*;
    use crate::model::{AssetKind, Severity};
    use crate::readers::{tests::scan, told_tests::judged};

    /// Each word with the number of its suites in OpenSSL 3.5.9, as `openssl
    /// ciphers WORD@SECLEVEL=0` prints them without those of TLS 1.3, and among
    /// those that only 1.0.2 has, by the flags in its `s3_lib.c`. `None` where
    /// this version does not know the word.
    #[rustfmt::skip]
    const COUNTS: &[(&str, Option<usize>, Option<usize>)] = &[
        ("3DES", Some(0), Some(17)),
        ("ADH", Some(10), Some(6)),
        ("AECDH", Some(3), Some(2)),
        ("AES", Some(86), Some(24)),
        ("AES128", Some(43), Some(12)),
        ("AES256", Some(43), Some(12)),
        ("AESCCM", Some(20), None),
        ("AESCCM8", Some(10), None),
        ("AESGCM", Some(18), Some(8)),
        ("ALL", Some(137), Some(95)),
        ("ARIA", Some(16), None),
        ("ARIA128", Some(8), None),
        ("ARIA256", Some(8), None),
        ("ARIAGCM", Some(16), None),
        ("CAMELLIA", Some(28), Some(4)),
        ("CAMELLIA128", Some(14), Some(2)),
        ("CAMELLIA256", Some(14), Some(2)),
        ("CBC", Some(76), None),
        ("CHACHA20", Some(7), None),
        ("COMPLEMENTOFALL", Some(18), Some(2)),
        ("COMPLEMENTOFDEFAULT", Some(80), Some(34)),
        ("DES", None, Some(18)),
        ("DH", Some(39), Some(41)),
        ("DHE", Some(29), Some(11)),
        ("DSS", Some(14), Some(8)),
        ("ECDH", Some(31), Some(24)),
        ("ECDHE", Some(28), Some(4)),
        ("ECDSA", Some(16), Some(2)),
        ("EDH", Some(29), Some(11)),
        ("EECDH", Some(28), Some(4)),
        ("EXP", None, Some(21)),
        ("EXPORT", None, Some(21)),
        ("EXPORT40", None, Some(15)),
        ("EXPORT56", None, Some(6)),
        ("FIPS", Some(60), Some(37)),
        ("HIGH", Some(127), Some(28)),
        ("IDEA", Some(0), Some(3)),
        ("KRB5", None, Some(14)),
        ("LOW", Some(0), Some(8)),
        ("MD5", Some(1), Some(14)),
        ("MEDIUM", Some(10), Some(38)),
        ("NULL", Some(18), Some(2)),
        ("PSK", Some(60), Some(2)),
        ("RC2", Some(0), Some(4)),
        ("RC4", Some(0), Some(19)),
        ("RSA", Some(19), Some(13)),
        ("SEED", Some(0), Some(6)),
        ("SHA", Some(44), Some(67)),
        ("SHA1", Some(44), Some(67)),
        ("SHA256", Some(33), Some(6)),
        ("SHA384", Some(16), Some(2)),
        ("SRP", Some(6), Some(3)),
        ("SSLv2", None, Some(0)),
        ("SSLv3", Some(33), Some(39)),
        ("TLSv1", Some(36), Some(42)),
        ("TLSv1.0", Some(36), None),
        ("TLSv1.2", Some(86), Some(16)),
        ("aDH", None, Some(24)),
        ("aDSS", Some(14), Some(8)),
        ("aECDH", None, Some(18)),
        ("aECDSA", Some(16), Some(2)),
        ("aKRB5", None, Some(14)),
        ("aNULL", Some(13), Some(8)),
        ("aPSK", Some(46), Some(2)),
        ("aRSA", Some(64), Some(20)),
        ("aSRP", Some(2), Some(1)),
        ("eNULL", Some(18), Some(2)),
        ("kDH", None, Some(24)),
        ("kDHE", Some(39), Some(17)),
        ("kDHEPSK", Some(18), None),
        ("kDHd", None, Some(12)),
        ("kDHr", None, Some(12)),
        ("kECDH", None, Some(18)),
        ("kECDHE", Some(31), Some(6)),
        ("kECDHEPSK", Some(10), None),
        ("kECDHe", None, Some(9)),
        ("kECDHr", None, Some(9)),
        ("kEDH", Some(39), Some(17)),
        ("kEECDH", Some(31), Some(6)),
        ("kKRB5", None, Some(14)),
        ("kPSK", Some(18), Some(2)),
        ("kRSA", Some(19), Some(13)),
        ("kRSAPSK", Some(14), None),
        ("kSRP", Some(6), Some(3)),
    ];
    /// What these stand for is not the same in every version.
    const DIFFERENT: &[&str] = &[
        "CBC",
        "COMPLEMENTOFDEFAULT",
        "FIPS",
        "HIGH",
        "MEDIUM",
        "SSLv3",
        "TLSv1",
        "TLSv1.0",
    ];

    #[test]
    fn a_word_stands_for_as_many_suites_as_in_openssl() {
        assert!(WORDS.is_sorted_by(|a, b| a.0 < b.0));
        assert!(suites().len() <= Suites::default().0.len() * 64);
        for name in OLD_SUITES.iter().chain(WEAK_BUILDS) {
            assert!(tls_names::suite(name).is_some(), "{name}");
        }
        let (all, weak) = suites().split_at(suites().len() - WEAK_BUILDS.len());
        let (now, old) = all.split_at(all.len() - OLD_SUITES.len());
        assert_eq!((now.len(), old.len(), weak.len()), (155, 97, 6));
        for (words, of_1_0_2) in [("PSK+RC4", 1), ("PSK+3DES", 1), ("SRP+3DES", 3)] {
            let entry = Entry::read(words).unwrap();
            let held = |suites: &[(&str, Marks)]| {
                let held = suites
                    .iter()
                    .filter(|(name, marks)| entry.always(name, marks));
                held.count()
            };
            let of_weak = if words.starts_with("PSK") { 3 } else { 0 };
            assert_eq!((held(now), held(old), held(weak)), (0, of_1_0_2, of_weak));
        }
        for words in ["kDHEPSK+RC4", "kRSAPSK+3DES+aRSA", "kECDHEPSK+3DES+aPSK"] {
            assert!(
                !Entry::read(words).unwrap().takes_out().is_empty(),
                "{words}"
            );
        }
        let names: Vec<&str> = COUNTS.iter().map(|(word, ..)| *word).collect();
        let words: Vec<&str> = WORDS.iter().map(|(word, _)| *word).collect();
        assert_eq!(names, words);
        for (word, in_new, in_old) in COUNTS {
            let entry = Entry::read(word).unwrap();
            for (suites, count) in [(now, in_new), (old, in_old)] {
                let Some(count) = count else {
                    continue;
                };
                let of = |sure: bool| {
                    let marks = |marks: &Marks| if sure { marks.always } else { marks.sometimes };
                    let held = suites
                        .iter()
                        .filter(|(name, m)| entry.is_for(name, marks(m)));
                    held.count()
                };
                if DIFFERENT.contains(word) {
                    assert!((of(true)..=of(false)).contains(count), "{word}: {count}");
                } else {
                    assert_eq!((of(true), of(false)), (*count, *count), "{word}");
                }
            }
        }
    }

    /// Each answer is the one of `openssl ciphers` 3.5.9 at level 0. A list that
    /// has no suite at the end is refused there.
    #[test]
    fn a_suite_that_a_list_names_is_gone_when_a_word_takes_it_out() {
        const TWO: &str = "ECDHE-ECDSA-AES128-SHA:ECDHE-RSA-AES128-SHA";
        const DH: &str = "DHE-RSA-AES128-SHA:ECDHE-RSA-AES128-SHA";
        const PSK: &str = "PSK-AES128-CBC-SHA:RSA-PSK-AES128-CBC-SHA:DHE-PSK-AES128-CBC-SHA";
        for (list, expected) in [
            (
                "ECDHE-RSA-AES128-GCM-SHA256:AES128-SHA:!kRSA".to_string(),
                "ECDHE-RSA-AES128-GCM-SHA256",
            ),
            (
                "AES128-SHA:AES256-SHA:DHE-RSA-AES128-SHA:!AES128+kRSA".into(),
                "AES256-SHA:DHE-RSA-AES128-SHA",
            ),
            (
                "AES128-SHA:AES128-SHA256:AES128-GCM-SHA256:!SHA256".into(),
                "AES128-SHA:AES128-GCM-SHA256",
            ),
            ("AES128-SHA:AES128-SHA256:!TLSv1.2".into(), "AES128-SHA"),
            (format!("{TWO}:!aECDSA"), "ECDHE-RSA-AES128-SHA"),
            (format!("{TWO}:-aRSA"), "ECDHE-ECDSA-AES128-SHA"),
            (
                "DHE-RSA-AES128-SHA:DHE-DSS-AES128-SHA:-DSS".into(),
                "DHE-RSA-AES128-SHA",
            ),
            (format!("{DH}:!DHE"), "ECDHE-RSA-AES128-SHA"),
            (format!("{DH}:!ECDH"), "DHE-RSA-AES128-SHA"),
            (
                format!("{PSK}:!kPSK"),
                "RSA-PSK-AES128-CBC-SHA:DHE-PSK-AES128-CBC-SHA",
            ),
            (format!("{PSK}:!PSK:AES128-SHA"), "AES128-SHA"),
            (
                format!("{PSK}:!aRSA"),
                "PSK-AES128-CBC-SHA:DHE-PSK-AES128-CBC-SHA",
            ),
            (
                "AES128-SHA:RSA-PSK-AES128-CBC-SHA:!RSA".into(),
                "RSA-PSK-AES128-CBC-SHA",
            ),
            ("AES128-SHA:!HIGH:AES256-SHA".into(), ""),
            ("AES128-SHA:!ALL".into(), ""),
            (
                "AES128-SHA:-HIGH:DHE-RSA-AES128-SHA".into(),
                "DHE-RSA-AES128-SHA",
            ),
            ("AES128-SHA:!COMPLEMENTOFALL".into(), "AES128-SHA"),
            // All the words must hold, and one that is not known makes the
            // entry void.
            (
                "AES128-SHA:CAMELLIA128-SHA:!CAMELLIA+kRSA+SHA1".into(),
                "AES128-SHA",
            ),
            ("AES128-SHA:!kRSA+kDHE".into(), "AES128-SHA"),
            ("AES128-SHA:!AES128+FILLER".into(), "AES128-SHA"),
            // A plus in front moves what the list has.
            ("AES128-SHA:+AES256-SHA".into(), "AES128-SHA"),
            (
                "AES256-SHA:AES128-SHA:+AES256-SHA".into(),
                "AES256-SHA:AES128-SHA",
            ),
            (
                "ECDHE+AES:+ECDHE-RSA-AES128-SHA".into(),
                "ECDHE-RSA-AES128-SHA",
            ),
            // The other name of a suite.
            (
                "AES128-SHA:AES256-SHA:!TLS_RSA_WITH_AES_128_CBC_SHA".into(),
                "AES256-SHA",
            ),
            (
                "AES128-SHA;AES256-SHA,DHE-RSA-AES128-SHA DHE-RSA-AES256-SHA:!AES256".into(),
                "AES128-SHA:DHE-RSA-AES128-SHA",
            ),
            (
                "AES128-SHA:DHE-RSA-AES128-SHA:!kRSA@SECLEVEL=1".into(),
                "DHE-RSA-AES128-SHA",
            ),
            ("DEFAULT:NULL-SHA:AES128-SHA".into(), "AES128-SHA"),
            // A list says nothing of TLS 1.3.
            (
                "TLS_AES_128_GCM_SHA256:AES128-SHA:!AES".into(),
                "TLS_AES_128_GCM_SHA256",
            ),
            // Two names of one suite
            (
                "EDH-RSA-DES-CBC3-SHA:AES128-SHA:!DHE-RSA-DES-CBC3-SHA".into(),
                "AES128-SHA",
            ),
            ("PSK-3DES-EDE-CBC-SHA:AES128-SHA:!PSK".into(), "AES128-SHA"),
            // Whether HIGH has it depends on the version.
            ("DES-CBC3-SHA:!HIGH".into(), "DES-CBC3-SHA"),
        ] {
            let mut ciphers = Ciphers::default();
            ciphers.read_string(1, &list);
            ciphers.settle();
            let left: Vec<&str> = ciphers.suites.iter().map(|s| s.written.as_str()).collect();
            assert_eq!(left.join(":"), expected, "{list}");
            assert!(ciphers.not_read.is_empty(), "{list}");
        }
    }

    /// What is said of the keywords of a list: those that have no suite left,
    /// and what the list permits.
    #[test]
    fn a_keyword_counts_when_one_of_its_suites_is_left() {
        const OLD: &str = "anonymous.oldSoftware";
        for (list, nothing, permits) in [
            ("ECDHE+AESGCM:+3DES", "3DES", vec![]),
            ("ALL:+3DES:!aNULL", "", vec!["weak"]),
            ("HIGH:!aNULL:!3DES:+3DES", "3DES", vec![]),
            ("kRSA+3DES:ECDHE+AES:!kRSA", "kRSA+3DES", vec![]),
            ("RC4:!kRSA", "", vec!["anonymous.oldSoftware", "weak"]),
            // In every version HIGH is what HIGH takes out.
            ("HIGH:!HIGH@SECLEVEL=0", "HIGH", vec![]),
            ("HIGH+kECDHE:AES128-SHA:-HIGH", "HIGH+kECDHE", vec![]),
            // "Be careful when building cipherlists out of lower-level
            // primitives such as kRSA": they have suites of both classes.
            ("kRSA@SECLEVEL=0", "", vec!["null"]),
            ("kRSA", "", vec!["null.oldSoftware"]),
            ("kRSA@SECLEVEL=1", "", vec![]),
            ("kRSA:!eNULL@SECLEVEL=0", "", vec![]),
            ("kRSA+AES@SECLEVEL=0", "", vec![]),
            ("AES@SECLEVEL=0", "", vec!["anonymous"]),
            ("AES", "", vec![OLD]),
            ("AES:!aNULL@SECLEVEL=0", "", vec![]),
            ("SHA1:!kRSA@SECLEVEL=0", "", vec!["anonymous", "null"]),
            ("PSK@SECLEVEL=0", "", vec!["null"]),
            ("eNULL@SECLEVEL=1", "", vec![]),
            ("NULL-SHA:AES128-SHA@SECLEVEL=2", "", vec![]),
            ("ECDHE+RSA", "ECDHE+RSA", vec![]),
            // Added again behind what took it out. AECDH-NULL-SHA is one of them,
            // and ALL has it not.
            (
                "ALL:-aNULL:aNULL",
                "",
                vec!["anonymous", "null.oldSoftware"],
            ),
            ("ALL:!aNULL:ADH", "ADH", vec![]),
            // The first word is undone, and what HIGH has comes in again.
            ("aNULL:-aNULL:HIGH:@STRENGTH", "aNULL", vec![OLD]),
            ("HIGH", "", vec![OLD]),
            ("HIGH@SECLEVEL=0", "", vec!["anonymous"]),
            ("HIGH@SECLEVEL=1", "", vec![]),
            ("HIGH:!ADH", "", vec![OLD]),
            ("HIGH:!ADH:!AECDH", "", vec![]),
            ("HIGH+ECDHE", "", vec![]),
            ("HIGH:!kDHE:!kECDHE", "", vec![]),
            ("ECDHE+aNULL", "ECDHE+aNULL", vec![]),
            // The default kills these for good.
            ("DEFAULT:eNULL:aNULL", "eNULL aNULL", vec![]),
            // These it does not kill in every version.
            ("DEFAULT:EXP", "", vec!["export"]),
            ("DEFAULT:LOW", "", vec!["weak"]),
            // The default of Apache httpd 2.0 and 2.2, and one of PostgreSQL.
            // The suites of SSL 2.0 are not known here.
            (
                "ALL:!ADH:!EXPORT56:RC4+RSA:+HIGH:+MEDIUM:+LOW:+SSLv2:+EXP:+eNULL",
                "eNULL",
                vec![OLD, "export", "weak"],
            ),
            ("ALL:!ADH:!LOW:!EXP:!MD5:@STRENGTH", "", vec![OLD]),
            ("ALL:!aNULL:eNULL", "", vec!["null"]),
            ("eNULL:!MD5:!SHA1:!SHA256:!SHA384", "eNULL", vec![]),
            ("EXP:!kRSA:!aNULL", "", vec!["export"]),
            // A word that is not known: the entry is passed over.
            ("ECDHE+AES:eNULL+FILLER", "", vec![]),
        ] {
            let text = format!("ssl_protocols TLSv1.2;\nssl_ciphers {list};\n");
            let found = scan("nginx.conf", text.into_bytes());
            let mut entries = found.assets.into_iter().map(|asset| asset.properties);
            let properties = entries
                .find(|of| of.contains_key("tls.cipherList"))
                .unwrap();
            let said = properties.get("tls.cipherList.selectNothing");
            assert_eq!(said.map_or("", String::as_str), nothing, "{list}");
            let names = properties.keys();
            let have: Vec<&str> = names
                .filter_map(|name| name.strip_prefix("tls.permits."))
                .collect();
            assert_eq!(have, permits, "{list}");
        }
    }

    #[test]
    fn only_the_keywords_that_are_left_name_algorithms() {
        let names = |list: &str| {
            let text = format!("ssl_protocols TLSv1.2;\nssl_ciphers {list};\n");
            let found = scan("nginx.conf", text.into_bytes());
            let mut names: Vec<String> = found
                .assets
                .into_iter()
                .filter(|asset| matches!(asset.kind, AssetKind::Algorithm(_)))
                .map(|asset| asset.name)
                .collect();
            names.sort();
            names
        };
        assert_eq!(
            names("kRSA+AES128:ECDHE+AES256:!kRSA"),
            ["AES-256", "ECDHE"]
        );
        assert_eq!(
            names("kRSA+AES:-kRSA:kRSA+AES256"),
            ["AES-256", "RSA-PKCS1-1.5"]
        );
        assert_eq!(
            names("ECDHE+AESGCM:+kRSA:+AES128-SHA"),
            ["AES-GCM", "ECDHE"]
        );
        assert_eq!(names("ECDHE+FILLER"), Vec::<String>::new());
    }

    /// Two lists of one block: `!` holds for both, and `-` for its own.
    #[test]
    fn a_list_does_not_delete_from_another_one() {
        let left = |second: &str| {
            let mut ciphers = Ciphers::default();
            ciphers.read_string(1, "AES128-SHA:ECDHE+AES");
            ciphers.read_string(2, second);
            ciphers.settle();
            let names: Vec<&str> = ciphers.suites.iter().map(|s| s.written.as_str()).collect();
            (names.join(":"), ciphers.selecting().count())
        };
        assert_eq!(left("AES256-SHA:-AES"), ("AES128-SHA".to_string(), 1));
        assert_eq!(left("AES256-SHA:!AES"), (String::new(), 0));
    }

    /// A list without encryption is critical, and one that the default undoes
    /// has no finding.
    #[test]
    fn a_finding_is_made_of_what_is_left_at_the_end() {
        let rules = |list: &str| -> Vec<(&str, Severity)> {
            let text = format!("ssl_protocols TLSv1.2;\nssl_ciphers {list};\n");
            judged(scan("nginx.conf", text.into_bytes()))
                .into_iter()
                .flat_map(|(_, findings)| findings)
                .filter(|finding| finding.rule.starts_with("weak/"))
                .map(|finding| (finding.rule, finding.severity))
                .collect()
        };
        assert_eq!(
            rules("ALL:!aNULL:eNULL"),
            [("weak/no-encryption", Severity::Critical)]
        );
        assert_eq!(rules("DEFAULT:eNULL"), []);
        let triple = [("weak/triple-des", Severity::High)];
        assert_eq!(rules("PSK-3DES-EDE-CBC-SHA:AES128-SHA"), triple);
        assert_eq!(rules("PSK-3DES-EDE-CBC-SHA:AES128-SHA:!kPSK"), []);
    }

    /// BIG-IP has a DEFAULT of its own, and words that are not known here.
    #[test]
    fn a_list_of_another_program_is_not_followed_by_its_own_words() {
        let permits = |list: &str| {
            let text = format!("ltm profile client-ssl /Common/a {{\n    ciphers {list}\n}}\n");
            let found = scan("bigip.conf", text.into_bytes());
            let names = found.assets.into_iter().flat_map(|asset| asset.properties);
            let names =
                names.filter_map(|(name, _)| Some(name.strip_prefix("tls.permits.")?.to_string()));
            names.collect::<Vec<String>>()
        };
        assert_eq!(permits("DEFAULT:NULL-SHA"), ["null"]);
        assert_eq!(permits("NATIVE:+RC4"), ["weak"]);
        assert_eq!(
            permits("DEFAULT:RC4-SHA:NULL-SHA:!NULL"),
            Vec::<String>::new()
        );
    }
}
