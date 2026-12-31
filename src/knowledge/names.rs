//! Names of algorithms as tools and libraries write them.
//!
//! A CBOM that another tool wrote names its algorithms in that tool's way:
//! the names of the Java Cryptography Architecture (`SHA256withRSA`,
//! `AES/GCM/NoPadding`), of OpenSSL (`aes-256-gcm`, `prime256v1`), of the
//! CycloneDX registry (`RSASSA-PKCS1`, `ML-KEM-768`), or this tool's own.
//! This module reads such a name into an [`AlgorithmSpec`].
//!
//! A name that an official list gives an algorithm is read as a whole first
//! ([`super::registered`]). The words behind the other names are not
//! generated from a registry: no one registry holds the names of every
//! library. The Java names in the tests are those of the
//! Java Security Standard Algorithm Names (Java SE 21), and the names of
//! the CycloneDX registry and this tool's own names are checked by tests
//! against the tables this tool writes from.
//!
//! A name is cut into words at every character that is not a letter or a
//! digit, and each piece is cut again into the longest words this module
//! knows. A word is a family, a digest, a mode, a curve, a number, or a
//! word that says nothing here. What the words do not say stays unset. A
//! name with no family, no digest and no curve in it is not guessed at:
//! the caller records it as not identified.

use super::{registered, ssh_names, tls_names};
use crate::model::{AlgorithmSpec, Class, Curve, Family, HashAlg, Mode, Pieces, RsaScheme};
use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::LazyLock;

/// The start of a hash name whose size follows as a number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stem {
    Sha,
    Sha2,
    Sha3,
    Shake,
    Ripemd,
    Blake2b,
    Blake2s,
}

/// One word of a name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Word {
    Family(Family),
    /// A family named in its form with a fresh key per exchange: DHE, ECDHE
    Ephemeral(Family),
    Digest(HashAlg),
    Stem(Stem),
    Mode(Mode),
    Curve(Curve),
    /// "P", as in P-256: the size follows
    CurveP,
    Number(u32),
    Oaep,
    Pss,
    Pkcs1,
    Mgf1,
    /// "RSASSA": RSA used to sign
    Signing,
    /// "RSAES": RSA used to encrypt
    Encrypting,
    /// "PBE": encryption under a password; the cipher is what is named
    PasswordBased,
    /// A variant written in full
    Variant(&'static str),
    /// A curve this module holds only by its name (`secp112r1`); the name
    /// is set by [`parse`]
    NamedCurve,
    /// "XCBC": AES-XCBC-MAC (RFC 3566), which this tool keeps beside CMAC
    Xcbc,
    /// A word that says nothing about the algorithm
    Noise,
    /// A piece this module has no word for
    Unknown,
}

use Family as F;
use HashAlg as H;
use Word as W;

/// The words, in upper case. Where several fit, the longest is taken.
const WORDS: &[(&str, Word)] = &[
    // Public-key families
    ("RSASSA", W::Signing),
    ("RSAES", W::Encrypting),
    ("RSA", W::Family(F::Rsa)),
    ("DSA", W::Family(F::Dsa)),
    ("DSS", W::Family(F::Dsa)),
    ("DIFFIEHELLMAN", W::Family(F::Dh)),
    ("ECDIFFIEHELLMAN", W::Family(F::Ecdh)),
    // The KEM of HPKE (RFC 9180): every registered one runs on an elliptic
    // curve, so the DH in its name is not finite-field DH.
    ("DHKEM", W::Ephemeral(F::Ecdh)),
    ("FFDHE", W::Ephemeral(F::Dh)),
    ("FFDH", W::Family(F::Dh)),
    ("DHE", W::Ephemeral(F::Dh)),
    ("EDH", W::Ephemeral(F::Dh)),
    ("DH", W::Family(F::Dh)),
    ("ELGAMAL", W::Family(F::ElGamal)),
    ("ECDSA", W::Family(F::Ecdsa)),
    ("ECDHE", W::Ephemeral(F::Ecdh)),
    ("EECDH", W::Ephemeral(F::Ecdh)),
    ("ECDH", W::Family(F::Ecdh)),
    ("ECIES", W::Family(F::Ecies)),
    ("ECC", W::Family(F::Ec)),
    ("EC", W::Family(F::Ec)),
    ("EDDSA", W::Family(F::EdDsa)),
    ("XDH", W::Family(F::Xdh)),
    ("SM2", W::Family(F::Sm2)),
    ("GOSTR3410", W::Family(F::Gost3410)),
    // Post-quantum families
    ("MLKEM", W::Family(F::MlKem)),
    ("MLDSA", W::Family(F::MlDsa)),
    ("SLHDSA", W::Family(F::SlhDsa)),
    ("KYBER", W::Family(F::Kyber)),
    ("DILITHIUM", W::Family(F::Dilithium)),
    ("SPHINCS", W::Family(F::SphincsPlus)),
    ("FALCON", W::Family(F::Falcon)),
    ("FNDSA", W::Family(F::Falcon)),
    ("HQC", W::Family(F::Hqc)),
    ("BIKE", W::Family(F::Bike)),
    ("FRODOKEM", W::Family(F::FrodoKem)),
    ("FRODO", W::Family(F::FrodoKem)),
    ("MCELIECE", W::Family(F::ClassicMcEliece)),
    ("NTRUPRIME", W::Family(F::NtruPrime)),
    ("SNTRUP", W::Family(F::NtruPrime)),
    ("NTRU", W::Family(F::Ntru)),
    ("LMS", W::Family(F::Lms)),
    ("HSS", W::Family(F::Lms)),
    ("XMSSMT", W::Family(F::Xmss)),
    ("XMSS", W::Family(F::Xmss)),
    // Symmetric ciphers
    ("AES", W::Family(F::Aes)),
    ("RIJNDAEL", W::Family(F::Aes)),
    ("XCHACHA20", W::Variant("XChaCha20")),
    ("CHACHA20", W::Family(F::ChaCha20)),
    ("CHACHA", W::Family(F::ChaCha20)),
    ("SALSA20", W::Family(F::Salsa20)),
    ("3DES", W::Family(F::TripleDes)),
    // Triple DES with two keys, the number of its keys before it, as
    // `3DES` writes three (`PBE-SHA1-2DES`).
    ("2DES", W::Family(F::TripleDes)),
    ("DESEDE3", W::Family(F::TripleDes)),
    ("DESEDE", W::Family(F::TripleDes)),
    ("TRIPLEDES", W::Family(F::TripleDes)),
    ("TDEA", W::Family(F::TripleDes)),
    ("TDES", W::Family(F::TripleDes)),
    ("EDE3", W::Family(F::TripleDes)),
    ("EDE", W::Family(F::TripleDes)),
    ("DES", W::Family(F::Des)),
    // CDMF is DES with a key of 40 bits (PKCS #11: "Commercial Data Masking
    // Facility").
    ("CDMF", W::Number(40)),
    ("RC2", W::Family(F::Rc2)),
    ("RC4", W::Family(F::Rc4)),
    ("ARCFOUR", W::Family(F::Rc4)),
    ("ARC4", W::Family(F::Rc4)),
    ("ZIPCRYPTO", W::Family(F::ZipCrypto)),
    ("BLOWFISH", W::Family(F::Blowfish)),
    ("BF", W::Family(F::Blowfish)),
    ("TWOFISH", W::Family(F::Twofish)),
    ("CAMELLIA", W::Family(F::Camellia)),
    ("CAST5", W::Family(F::Cast5)),
    ("CAST", W::Family(F::Cast5)),
    ("IDEA", W::Family(F::Idea)),
    ("ARIA", W::Family(F::Aria)),
    ("SEED", W::Family(F::Seed)),
    ("SM4", W::Family(F::Sm4)),
    ("SERPENT", W::Family(F::Serpent)),
    ("GOST28147", W::Family(F::Gost28147)),
    // The name of the OpenSSL table (`gost89`, `gost89-cbc`).
    ("GOST89", W::Family(F::Gost28147)),
    ("MAGMA", W::Family(F::Magma)),
    ("KUZNYECHIK", W::Family(F::Kuznyechik)),
    ("RC5", W::Family(F::Rc5)),
    ("RC6", W::Family(F::Rc6)),
    // CAST-256 is CAST6: RFC 2612, "The CAST-256 Encryption Algorithm", is
    // the standard that the registry of CycloneDX names for CAST6.
    ("CAST6", W::Family(F::Cast6)),
    ("CAST256", W::Family(F::Cast6)),
    ("DESX", W::Family(F::DesX)),
    ("SKIPJACK", W::Family(F::Skipjack)),
    ("CMEA", W::Family(F::Cmea)),
    // Hash functions
    ("MD2", W::Digest(H::Md2)),
    ("MD4", W::Digest(H::Md4)),
    ("MD5", W::Digest(H::Md5)),
    ("SHA1", W::Digest(H::Sha1)),
    ("SHA224", W::Digest(H::Sha224)),
    ("SHA256", W::Digest(H::Sha256)),
    ("SHA384", W::Digest(H::Sha384)),
    ("SHA512", W::Digest(H::Sha512)),
    // SHA-512 with a shorter output, written with a slash (see `normalise`).
    ("SHA512T224", W::Digest(H::Sha512_224)),
    ("SHA512T256", W::Digest(H::Sha512_256)),
    ("SHA2", W::Stem(Stem::Sha2)),
    ("SHA3", W::Stem(Stem::Sha3)),
    ("SHA", W::Stem(Stem::Sha)),
    ("SHAKE", W::Stem(Stem::Shake)),
    ("RIPEMD", W::Stem(Stem::Ripemd)),
    ("RMD", W::Stem(Stem::Ripemd)),
    ("BLAKE2B", W::Stem(Stem::Blake2b)),
    ("BLAKE2S", W::Stem(Stem::Blake2s)),
    ("BLAKE2", W::Family(F::Blake2)),
    ("BLAKE3", W::Family(F::Blake3)),
    ("SM3", W::Digest(H::Sm3)),
    ("WHIRLPOOL", W::Digest(H::Whirlpool)),
    ("GOSTR3411", W::Digest(H::Gost3411)),
    // Message authentication, key derivation, password hashing
    ("HMAC", W::Family(F::Hmac)),
    ("CMAC", W::Family(F::Cmac)),
    ("XCBC", W::Xcbc),
    ("GMAC", W::Family(F::Gmac)),
    ("POLY1305", W::Family(F::Poly1305)),
    ("UMAC", W::Family(F::Umac)),
    ("SIPHASH", W::Family(F::SipHash)),
    ("PBKDF1", W::Family(F::Pbkdf1)),
    ("PBKDF2", W::Family(F::Pbkdf2)),
    ("SCRYPT", W::Family(F::Scrypt)),
    ("ARGON2ID", W::Variant("Argon2id")),
    ("ARGON2I", W::Variant("Argon2i")),
    ("ARGON2D", W::Variant("Argon2d")),
    ("ARGON2", W::Family(F::Argon2)),
    ("BCRYPTPBKDF", W::Family(F::BcryptPbkdf)),
    ("BCRYPT", W::Family(F::Bcrypt)),
    ("HKDF", W::Family(F::Hkdf)),
    ("PKCS12", W::Family(F::Pkcs12Kdf)),
    ("BYTESTOKEY", W::Family(F::EvpBytesToKey)),
    ("S2K", W::Family(F::OpenPgpS2k)),
    ("MD5CRYPT", W::Family(F::Md5Crypt)),
    ("SHA256CRYPT", W::Family(F::Sha256Crypt)),
    ("SHA512CRYPT", W::Family(F::Sha512Crypt)),
    ("YESCRYPT", W::Family(F::Yescrypt)),
    ("DESCRYPT", W::Family(F::DesCrypt)),
    ("KEYPROTECTOR", W::Family(F::JksKeyProtector)),
    // Modes
    ("GCM", W::Mode(Mode::Gcm)),
    ("CBC", W::Mode(Mode::Cbc)),
    // The propagating CBC of Kerberos 4 is another mode than CBC, and no mode
    // that this tool knows: the cipher is read, and no mode.
    ("PCBC", W::Noise),
    ("ECB", W::Mode(Mode::Ecb)),
    ("CCM", W::Mode(Mode::Ccm)),
    ("CFB", W::Mode(Mode::Cfb)),
    // Not where more digits follow (see `longest`).
    ("CFB1", W::Mode(Mode::Cfb1)),
    ("CFB8", W::Mode(Mode::Cfb8)),
    // A whole block at a time is the mode itself, and the number is no size
    // of a key: `EVP_bf_cfb64`, `AES-256-CFB128` (see `assemble`).
    ("CFB64", W::Mode(Mode::Cfb)),
    ("CFB128", W::Mode(Mode::Cfb)),
    ("OFB64", W::Mode(Mode::Ofb)),
    ("OFB128", W::Mode(Mode::Ofb)),
    // CBC with ciphertext stealing, also behind CBC (see `mode_of`).
    ("CTS", W::Mode(Mode::Cts)),
    // The modes of the Linux kernel for disks and names of files.
    ("XCTR", W::Mode(Mode::Xctr)),
    // Of Bouncy Castle, for GOST 28147 alone (see `assemble`).
    ("GCTR", W::Mode(Mode::Ctr)),
    ("FF1", W::Mode(Mode::Ff1)),
    ("HCTR2", W::Mode(Mode::Hctr2)),
    ("OFB", W::Mode(Mode::Ofb)),
    ("CTR", W::Mode(Mode::Ctr)),
    // RFC 5830, section 4: "the counter (CNT) mode" of GOST 28147-89.
    ("CNT", W::Mode(Mode::Ctr)),
    // RFC 8645, section 6.2.2: CTR-ACPKM is the mode CTR "extended by the
    // ACPKM re-keying mechanism".
    ("ACPKM", W::Noise),
    ("XTS", W::Mode(Mode::Xts)),
    ("KWP", W::Mode(Mode::Kwp)),
    ("WRAPPAD", W::Mode(Mode::Kwp)),
    ("KW", W::Mode(Mode::Kw)),
    ("WRAP", W::Mode(Mode::Kw)),
    ("EAX", W::Mode(Mode::Eax)),
    ("OCB", W::Mode(Mode::Ocb)),
    ("SIV", W::Mode(Mode::Siv)),
    // Curves
    ("SECP192R1", W::Curve(Curve::P192)),
    ("PRIME192V1", W::Curve(Curve::P192)),
    ("SECP224R1", W::Curve(Curve::P224)),
    ("SECP256R1", W::Curve(Curve::P256)),
    ("PRIME256V1", W::Curve(Curve::P256)),
    ("SECP384R1", W::Curve(Curve::P384)),
    ("SECP521R1", W::Curve(Curve::P521)),
    ("SECP256K1", W::Curve(Curve::Secp256k1)),
    ("BRAINPOOLP256R1", W::Curve(Curve::BrainpoolP256r1)),
    ("BRAINPOOLP384R1", W::Curve(Curve::BrainpoolP384r1)),
    ("BRAINPOOLP512R1", W::Curve(Curve::BrainpoolP512r1)),
    ("BRAINPOOLP256T1", W::Curve(Curve::BrainpoolP256t1)),
    ("BRAINPOOLP384T1", W::Curve(Curve::BrainpoolP384t1)),
    ("BRAINPOOLP512T1", W::Curve(Curve::BrainpoolP512t1)),
    ("CURVE25519", W::Curve(Curve::Curve25519)),
    ("X25519", W::Curve(Curve::Curve25519)),
    ("CURVE448", W::Curve(Curve::Curve448)),
    ("X448", W::Curve(Curve::Curve448)),
    ("ED25519", W::Curve(Curve::Ed25519)),
    ("ED448", W::Curve(Curve::Ed448)),
    ("FRP256V1", W::Curve(Curve::Frp256v1)),
    ("SM2P256V1", W::Curve(Curve::Sm2)),
    ("P", W::CurveP),
    // How RSA is used
    ("OAEP", W::Oaep),
    ("PSS", W::Pss),
    ("PKCS1", W::Pkcs1),
    ("MGF1", W::Mgf1),
    // Encryption under a password
    ("PBES1", W::PasswordBased),
    ("PBES2", W::PasswordBased),
    ("PBE", W::PasswordBased),
    // Words that say nothing here
    ("WITH", W::Noise),
    ("AND", W::Noise),
    ("NOPADDING", W::Noise),
    ("PADDING", W::Noise),
    ("PKCS5", W::Noise),
    ("PKCS7", W::Noise),
    ("NONE", W::Noise),
    ("ID", W::Noise),
    ("NIST", W::Noise),
    ("CRYSTALS", W::Noise),
    ("ENCRYPTION", W::Noise),
    ("SIGNATURE", W::Noise),
    ("HASH", W::Noise),
    ("PURE", W::Noise),
    ("PH", W::Noise),
    ("CTX", W::Noise),
    ("KDF", W::Noise),
    ("KEM", W::Noise),
    ("EVP", W::Noise),
    ("JKS", W::Noise),
    ("OPENPGP", W::Noise),
    ("ITERATED", W::Noise),
    ("SALTED", W::Noise),
    ("SIMPLE", W::Noise),
    ("CLASSIC", W::Noise),
    ("PRIME", W::Noise),
];

/// The words of names, for [`super::vocabulary`].
pub(super) fn every_word() -> impl Iterator<Item = &'static str> {
    WORDS.iter().map(|(word, _)| *word)
}

/// Names written with a separator inside, which are one word here.
const JOINED: &[(&str, &str)] = &[
    ("ML-KEM", "MLKEM"),
    ("ML_KEM", "MLKEM"),
    ("ML-DSA", "MLDSA"),
    ("ML_DSA", "MLDSA"),
    ("SLH-DSA", "SLHDSA"),
    ("SLH_DSA", "SLHDSA"),
    ("FN-DSA", "FNDSA"),
    ("NTRU PRIME", "NTRUPRIME"),
    ("NTRU-PRIME", "NTRUPRIME"),
    ("TRIPLE-DES", "TRIPLEDES"),
    ("TRIPLE DES", "TRIPLEDES"),
    ("DIFFIE-HELLMAN", "DIFFIEHELLMAN"),
    ("DIFFIE HELLMAN", "DIFFIEHELLMAN"),
    ("BCRYPT-PBKDF", "BCRYPTPBKDF"),
    ("BCRYPT_PBKDF", "BCRYPTPBKDF"),
    ("XMSS^MT", "XMSSMT"),
    ("ELLIPTIC CURVE DIFFIEHELLMAN", "ECDIFFIEHELLMAN"),
    ("ELLIPTIC-CURVE DIFFIEHELLMAN", "ECDIFFIEHELLMAN"),
    ("EC DIFFIEHELLMAN", "ECDIFFIEHELLMAN"),
    ("EC-DIFFIEHELLMAN", "ECDIFFIEHELLMAN"),
];

/// A name with the dashes and spaces of typography written as a hyphen and
/// a space, and without the label `szOID_RSA_` of Windows: it names the
/// branch of the identifier (RSA Data Security), not an algorithm
/// (`szOID_RSA_RC4` is RC4).
fn plain(name: &str) -> String {
    const LABEL: &str = "szOID_RSA_";
    let name = name.trim();
    let name = match name.split_at_checked(LABEL.len()) {
        Some((label, rest))
            if label.eq_ignore_ascii_case(LABEL)
                && !rest.is_empty()
                && !rest.to_ascii_uppercase().starts_with("SSA") =>
        {
            rest
        }
        _ => name,
    };
    name.chars()
        .map(|c| match c {
            '\u{2010}'..='\u{2015}' | '\u{2212}' | '\u{FE58}' | '\u{FE63}' | '\u{FF0D}' => '-',
            '\u{A0}' | '\u{2007}' | '\u{2009}' | '\u{202F}' => ' ',
            c => c,
        })
        .collect()
}

/// The first character of a name that this module has no reading for: a
/// letter of another alphabet, a sign, a mark such as `?`, `*` or `!`. It
/// could change what the name says, so the name is not read as a whole.
fn unread_character(written: &str) -> Option<char> {
    // CCM* is a mode of its own (IEEE 802.15.4): CCM that may leave the
    // authentication out.
    let name = written.strip_suffix('*').filter(|rest| {
        rest.len() >= 3
            && rest
                .get(rest.len().saturating_sub(3)..)
                .is_some_and(|end| end.eq_ignore_ascii_case("CCM"))
    });
    let name = name.unwrap_or(written);
    name.chars().find(|c| {
        !(c.is_ascii_alphanumeric()
            || c.is_whitespace()
            || "-_./:()[]{}<>#@+,;\"'^&=|\\".contains(*c))
    })
}

/// The longest name read. A longer text is not the name of an algorithm.
const MAX_NAME: usize = 200;

fn normalise(name: &str) -> String {
    let mut upper = plain(name).to_ascii_uppercase();
    for (written, joined) in JOINED {
        if upper.contains(written) {
            upper = upper.replace(written, joined);
        }
    }
    // "SHA-512/256" and "SHA-512/224" are hash functions of their own. The
    // slash says so wherever it stands, also after HMAC (`HmacSHA512/256`),
    // where a bare number after the hash would be the size of the key.
    for (written, joined) in [
        ("SHA-512/256", "SHA512T256"),
        ("SHA512/256", "SHA512T256"),
        ("SHA-512/224", "SHA512T224"),
        ("SHA512/224", "SHA512T224"),
    ] {
        if upper.contains(written) {
            upper = upper.replace(written, joined);
        }
    }
    // The word for the pre-hash form of FIPS 204 and FIPS 205, as others
    // write it. Behind any other name it stays a word that is not known.
    if upper.contains("MLDSA") || upper.contains("SLHDSA") {
        for written in ["PRE-HASH", "PRE_HASH", "PRE HASH", "PREHASH"] {
            if upper.contains(written) {
                upper = upper.replace(written, "HASH");
            }
        }
    }
    with_version_of_pkcs1(upper)
}

/// The version behind PKCS #1 as RFC 8017 writes it in the names of its
/// schemes (`RSASSA-PKCS1-v1_5`, `RSAES-PKCS1-v1_5`) and as programs do
/// (`PKCS1v1.5`, `PKCS1v15`), in the spelling of this tool's own names
/// (`PKCS1-1.5`). Another version (`PKCS1-v2_1`) stays a piece that this
/// module has no word for, and so does `V1` behind any other word.
fn with_version_of_pkcs1(upper: String) -> String {
    const SCHEME: &str = "PKCS1";
    let between = |c: char| matches!(c, '-' | '_' | '.' | ' ');
    let behind = |text: &str| {
        let (head, tail) = text.split_at_checked(text.find(SCHEME)?.checked_add(SCHEME.len())?)?;
        let minor = tail.trim_start_matches(between).strip_prefix("V1")?;
        let rest = minor.trim_start_matches(between).strip_prefix('5')?;
        (!rest.starts_with(|c: char| c.is_ascii_digit())).then(|| format!("{head}-1.5{rest}"))
    };
    behind(&upper).unwrap_or(upper)
}

/// Whether a name, in upper case, is the pre-hash form of a signature
/// scheme (`HashML-DSA-87`, `HashSLH-DSA-...`, `ML-DSA-87-PH`): another
/// scheme than the pure form, with identifiers of its own (FIPS 204, FIPS
/// 205). CNSA 2.0 allows the pure form, so a word that says the other one
/// counts wherever it stands in the name.
fn is_prehash(upper: &str, scheme: &str) -> bool {
    let squeezed: String = upper.chars().filter(char::is_ascii_alphanumeric).collect();
    squeezed.contains(&format!("HASH{scheme}"))
        || words_as_written(upper)
            .iter()
            .any(|(word, _)| matches!(*word, "HASH" | "PH"))
}

/// Whether a piece of a name stands in it twice (`ML-DSA-87-87`,
/// `AES-AES-256`, `SHA-256-SHA-256`): the second one has no place. The same
/// word has a place of its own in the names that real software writes:
/// the hash of a signature behind MGF1; the named group of RFC 7919 behind
/// FFDHE (`FFDHE-ffdhe2048`, as this tool writes it); the size of a cipher
/// or of a tag behind a stroke (`AES 256/256` of Windows, `HMAC 256/256` of
/// COSE); the block of 128 bits behind a mode (`aes-128-cfb128`); and the
/// key type `EC_EC` of Java, an EC key in a certificate signed by one. A
/// number inside a hash or a curve is no piece of its own
/// (`ECDSA-P-256-SHA-256`).
fn says_a_piece_twice(upper: &str, cut: &[(&str, Word)], resolved: &[Word]) -> bool {
    if upper == "EC_EC" {
        return false;
    }
    let mask = resolved.contains(&W::Mgf1);
    let twice = |at: usize, text: &str| cut.iter().take(at).any(|(before, _)| *before == text);
    let number_follows =
        |at: usize| matches!(cut.get(at.saturating_add(1)), Some((_, W::Number(_))));
    let word_twice = cut.iter().enumerate().any(|(at, (text, word))| match word {
        W::Noise | W::Number(_) => false,
        W::Stem(_) | W::Digest(_) => !mask && twice(at, text),
        W::Ephemeral(F::Dh) if *text == "FFDHE" && number_follows(at) => cut
            .iter()
            .take(at)
            .enumerate()
            .any(|(before, (written, _))| written == text && number_follows(before)),
        _ => twice(at, text),
    });
    word_twice
        || resolved.iter().enumerate().any(|(at, word)| {
            let W::Number(number) = word else {
                return false;
            };
            let behind_a_mode = *number == 128
                && at
                    .checked_sub(1)
                    .is_some_and(|before| matches!(resolved.get(before), Some(W::Mode(_))));
            resolved.iter().take(at).any(|before| before == word)
                && !behind_a_mode
                && !upper.contains(&format!("{number}/{number}"))
        })
}

/// The entries of [`WORDS`] by their first letter, in the order of the table.
static WORDS_BY_LETTER: LazyLock<HashMap<u8, Vec<(&str, Word)>>> = LazyLock::new(|| {
    let mut by_letter: HashMap<u8, Vec<(&str, Word)>> = HashMap::new();
    for (word, meaning) in WORDS {
        if let Some(letter) = word.as_bytes().first() {
            by_letter
                .entry(*letter)
                .or_default()
                .push((*word, *meaning));
        }
    }
    by_letter
});

/// The longest word that `text` starts with.
fn longest(text: &str) -> Option<(usize, Word)> {
    WORDS_BY_LETTER
        .get(text.as_bytes().first()?)?
        .iter()
        .filter(|(word, _)| {
            text.strip_prefix(word).is_some_and(|rest| {
                let segment = matches!(
                    *word,
                    "CFB1" | "CFB8" | "CFB64" | "CFB128" | "OFB64" | "OFB128"
                );
                !(segment && rest.starts_with(|c: char| c.is_ascii_digit()))
            })
        })
        .max_by_key(|(word, _)| word.len())
        .map(|(word, meaning)| (word.len(), *meaning))
}

/// Cut a name, already in upper case, into words, each with the text it
/// was read from.
fn words_as_written(upper: &str) -> Vec<(&str, Word)> {
    let mut out = Vec::new();
    for piece in upper.split(|c: char| !c.is_ascii_alphanumeric()) {
        if piece.is_empty() {
            continue;
        }
        let mut found = Vec::new();
        let mut rest = piece;
        let mut whole = true;
        while !rest.is_empty() {
            if let Some((len, word)) = longest(rest) {
                // DSA glued after a word that ends in a digit is one word
                // with it, and names no DSA: `SM2DSA` is SM2. After a number
                // (`1024DSA`) or a hash (`sha1DSA`, as Windows writes a
                // signature over SHA-1) DSA stays a word of its own.
                let at = piece.len().saturating_sub(rest.len());
                let glued = word == W::Family(F::Dsa)
                    && found.last().is_some_and(|(before, prior): &(&str, Word)| {
                        before.ends_with(|c: char| c.is_ascii_digit())
                            && !matches!(prior, W::Number(_) | W::Digest(_) | W::Stem(_))
                            && !matches!(prior, W::Family(family) if is_hash(*family))
                    });
                match found.last_mut() {
                    Some((before, _)) if glued => {
                        let from = at.saturating_sub(before.len());
                        if let Some(joined) = piece.get(from..at.saturating_add(len)) {
                            *before = joined;
                        }
                    }
                    _ => found.push((rest.get(..len).unwrap_or(""), word)),
                }
                rest = rest.get(len..).unwrap_or("");
                continue;
            }
            let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
            let number = rest.get(..digits).and_then(|d| d.parse::<u32>().ok());
            match number {
                Some(n) if digits > 0 => {
                    found.push((rest.get(..digits).unwrap_or(""), W::Number(n)));
                    rest = rest.get(digits..).unwrap_or("");
                }
                _ => {
                    whole = false;
                    break;
                }
            }
        }
        // A piece that is only partly made of known words is not trusted:
        // "DESCRIPTION" does not name DES. A curve held only by its name
        // (`secp112r1`, as this tool writes it) is a word of its own.
        // The curve P-256 of SM2 and the one of the BN family (`SM2_P256`,
        // `BN_P256`, as the Trusted Computing Group writes them) are not the
        // curve P-256 of NIST.
        let other_p256 = matches!(found.as_slice(), [(_, W::CurveP), (_, W::Number(_))])
            && matches!(out.last(), Some(("SM2" | "BN", _)));
        if other_p256 {
            out.push((piece, W::Unknown));
        } else if whole {
            out.extend(found);
        } else if named_curve(piece).is_some() {
            out.push((piece, W::NamedCurve));
        } else {
            out.push((piece, W::Unknown));
        }
    }
    // A word is read as a family only where it is that family. "CAST" with a
    // number names the algorithm by that number. CAST5 is CAST-128: RFC 9580,
    // line 4922, "CAST5 with 128-bit key [RFC2144]", and line 7184, RFC 2144,
    // "The CAST-128 Encryption Algorithm". CAST-256 is CAST6 (RFC 2612), a
    // family of its own. With any other number the word is neither: it is a
    // piece this module has no word for. "CAST" and "5" written apart
    // (`CAST-5`, `CAST 5`) are the word CAST5: a separator inside a known name
    // changes nothing. So with "6" and "256" for CAST6.
    let mut joined: Vec<(&str, Word)> = Vec::with_capacity(out.len());
    let mut written = out.into_iter().peekable();
    while let Some((text, word)) = written.next() {
        if text == "CAST" && written.peek().is_some_and(|(next, _)| *next == "5") {
            written.next();
            joined.push(("CAST5", W::Family(F::Cast5)));
        } else if text == "CAST"
            && written
                .peek()
                .is_some_and(|(next, _)| matches!(*next, "6" | "256"))
        {
            written.next();
            joined.push(("CAST6", W::Family(F::Cast6)));
        } else {
            joined.push((text, word));
        }
    }
    let mut out = joined;
    let next: Vec<Option<Word>> = out
        .iter()
        .skip(1)
        .map(|(_, word)| Some(*word))
        .chain(std::iter::once(None))
        .collect();
    for ((text, word), after) in out.iter_mut().zip(next) {
        if *text == "CAST" && matches!(after, Some(W::Number(n)) if n != 128) {
            *word = W::Unknown;
        }
        // PKCS #11 writes PSS and OAEP of PKCS #1 as `RSA_PKCS_PSS` and
        // `RSA_PKCS_OAEP`: the header (`vocab/pkcs11/pkcs11t.h` of the run
        // folder, lines 1413 to 1433) gives "CK_RSA_PKCS_OAEP_PARAMS ...
        // the CKM_RSA_PKCS_OAEP mechanism" a hash, an MGF and a source, and
        // "CK_RSA_PKCS_PSS_PARAMS ... the CKM_RSA_PKCS_PSS mechanism(s)" a
        // hash, an MGF and a salt length. The word PKCS right before PSS or
        // OAEP is PKCS #1, and the scheme is that one, never PKCS #1 v1.5.
        if *text == "PKCS" && matches!(after, Some(W::Pss | W::Oaep)) {
            *word = W::Pkcs1;
        }
    }
    out
}

/// A curve held only by its name, in the spelling of the table of curves
/// (`secp112r1`, `brainpoolP160r1`): a known start, the size, then a letter
/// and a digit (`r1`, `k1`, `t1`, `v1`), a size that
/// `strength::named_curve_bits` reads, and a name that a table holds: the
/// table of identifiers of this tool or the registry of CycloneDX. A name
/// of that shape that no table holds (`secp112r3`, `brainpoolP161r1`) is no
/// curve. `None` for anything else.
fn named_curve(piece: &str) -> Option<String> {
    let lower = piece.to_ascii_lowercase();
    let rest = [
        "brainpoolp",
        "secp",
        "sect",
        "prime",
        "c2pnb",
        "c2tnb",
        "c2onb",
    ]
    .iter()
    .find_map(|start| lower.strip_prefix(start))?;
    let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
    let tail = rest.get(digits..)?.as_bytes();
    let shaped = digits > 0
        && matches!(tail, [letter, digit] if letter.is_ascii_lowercase() && digit.is_ascii_digit());
    super::strength::named_curve_bits(&lower)?;
    let held = super::oid_table::TABLE.iter().any(|(_, written, meaning)| {
        matches!(
            meaning,
            super::oids::Meaning::Curve(_) | super::oids::Meaning::CurveNamed(_)
        ) && written.eq_ignore_ascii_case(&lower)
    }) || registry_curves().contains(&lower);
    (shaped && held).then(|| match lower.strip_prefix("brainpoolp") {
        Some(rest) => format!("brainpoolP{rest}"),
        None => lower.clone(),
    })
}

/// The vendored copy of the registry of CycloneDX (both copies list the
/// same curves; a test checks the other one).
const REGISTRY: &str = include_str!("../../schemas/cryptography-defs.schema.json");

/// The curves of the registry of CycloneDX (`ellipticCurvesEnum`), each by
/// its name after the last slash, in lower case (`secg/secp112r1`:
/// `secp112r1`). Empty if the vendored copy could not be read, so that no
/// name is taken for a curve on a guess.
fn registry_curves() -> &'static [String] {
    static CURVES: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    CURVES.get_or_init(|| {
        let schema: Option<serde_json::Value> = serde_json::from_str(REGISTRY).ok();
        schema
            .as_ref()
            .and_then(|schema| schema.pointer("/definitions/ellipticCurvesEnum/enum"))
            .and_then(serde_json::Value::as_array)
            .map(|names| {
                names
                    .iter()
                    .filter_map(serde_json::Value::as_str)
                    .filter_map(|name| name.rsplit('/').next())
                    .map(str::to_ascii_lowercase)
                    .collect()
            })
            .unwrap_or_default()
    })
}

/// The vendored copy of the registry of CycloneDX itself. It gives each
/// curve its other names (`aliases`): `nist/K-163` is `secg/sect163k1`.
const REGISTRY_DEFINITIONS: &str = include_str!("../../schemas/cryptography-defs.json");

/// A curve of the registry: the body that names it and its name (`nist`,
/// `K-163`), and its other names in the registry, each with its body
/// (`secg/sect163k1`).
struct RegistryCurve {
    body: String,
    name: String,
    aliases: Vec<String>,
}

/// The curves of the registry with their other names. Empty if the vendored
/// copy could not be read, so that no name is taken for a curve on a guess.
fn registry_curve_names() -> &'static [RegistryCurve] {
    static CURVES: std::sync::OnceLock<Vec<RegistryCurve>> = std::sync::OnceLock::new();
    CURVES.get_or_init(|| {
        let text = |value: &serde_json::Value, key: &str| {
            value
                .get(key)
                .and_then(serde_json::Value::as_str)
                .map(str::to_string)
        };
        let list = |value: &serde_json::Value, key: &str| {
            value
                .get(key)
                .and_then(serde_json::Value::as_array)
                .cloned()
                .unwrap_or_default()
        };
        let registry: Option<serde_json::Value> = serde_json::from_str(REGISTRY_DEFINITIONS).ok();
        let mut out = Vec::new();
        for body in registry
            .as_ref()
            .map(|registry| list(registry, "ellipticCurves"))
            .unwrap_or_default()
        {
            let Some(body_name) = text(&body, "name") else {
                continue;
            };
            for curve in list(&body, "curves") {
                let Some(name) = text(&curve, "name") else {
                    continue;
                };
                let aliases = list(&curve, "aliases")
                    .iter()
                    .filter_map(|alias| {
                        Some(format!(
                            "{}/{}",
                            text(alias, "category")?,
                            text(alias, "name")?
                        ))
                    })
                    .collect();
                out.push(RegistryCurve {
                    body: body_name.clone(),
                    name,
                    aliases,
                });
            }
        }
        out
    })
}

/// A curve of the registry of CycloneDX by the name the registry gives it
/// (`nist/K-163`, in any case), or by its name alone where only one curve
/// of the registry has that name (`K-163`): the curve that its other names
/// in the registry give this tool ([`curve`], [`named_curve_of`]).
/// `CurveText::Unread` where none of them does, or where they do not all
/// give the same curve (`bls/BLS12-377`, `mnt/mnt2/1`). `None` for a name
/// the registry does not hold.
fn registry_curve(text: &str) -> Option<CurveText> {
    let curves = registry_curve_names();
    let entry = curves
        .iter()
        .find(|curve| format!("{}/{}", curve.body, curve.name).eq_ignore_ascii_case(text))
        .or_else(|| {
            let mut alone = curves
                .iter()
                .filter(|curve| curve.name.eq_ignore_ascii_case(text));
            match (alone.next(), alone.next()) {
                (Some(one), None) => Some(one),
                _ => None,
            }
        })?;
    // A curve that a reader of keys knows by this name.
    if entry.name == "BLS12-381" {
        return Some(CurveText::Held(entry.name.clone()));
    }
    let mut read: Vec<CurveText> = entry
        .aliases
        .iter()
        .filter_map(|alias| {
            curve(alias)
                .map(CurveText::Named)
                .or_else(|| named_curve_of(alias).map(CurveText::Held))
        })
        .collect();
    read.dedup();
    // The groups of IKE over a prime have no other name there. The registry of
    // IKEv2 has the same names (RFC 5114 and RFC 5903).
    if read.is_empty() {
        let same = registered::same_as(&entry.name).and_then(curve);
        read.extend(same.map(CurveText::Named));
    }
    Some(match read.as_slice() {
        [one] => one.clone(),
        // The curves 1, 8 and 9 of WTLS and the groups 3 and 4 of IKE have no
        // other name.
        [] if super::strength::named_curve_bits(&entry.name).is_some() => {
            CurveText::Held(entry.name.clone())
        }
        _ => CurveText::Unread,
    })
}

/// Cut a name, already in upper case, into words.
fn words(upper: &str) -> Vec<Word> {
    words_as_written(upper)
        .into_iter()
        .map(|(_, word)| word)
        .collect()
}

fn stem_digest(stem: Stem, size: u32) -> Option<HashAlg> {
    Some(match (stem, size) {
        (Stem::Sha, 1) => H::Sha1,
        (Stem::Sha | Stem::Sha2, 224) => H::Sha224,
        (Stem::Sha | Stem::Sha2, 256) => H::Sha256,
        (Stem::Sha | Stem::Sha2, 384) => H::Sha384,
        (Stem::Sha | Stem::Sha2, 512) => H::Sha512,
        (Stem::Sha3, 224) => H::Sha3_224,
        (Stem::Sha3, 256) => H::Sha3_256,
        (Stem::Sha3, 384) => H::Sha3_384,
        (Stem::Sha3, 512) => H::Sha3_512,
        (Stem::Shake, 128) => H::Shake128,
        (Stem::Shake, 256) => H::Shake256,
        (Stem::Ripemd, 128) => H::Ripemd128,
        (Stem::Ripemd, 160) => H::Ripemd160,
        (Stem::Ripemd, 256) => H::Ripemd256,
        (Stem::Ripemd, 320) => H::Ripemd320,
        (Stem::Blake2b, 512) => H::Blake2b512,
        (Stem::Blake2s, 256) => H::Blake2s256,
        _ => return None,
    })
}

/// SHA-512 with a shorter output, written "SHA-512/256" or "SHA-512/224":
/// the number that follows belongs to the digest.
fn shorter_output(
    digest: HashAlg,
    iter: &mut std::iter::Peekable<std::vec::IntoIter<Word>>,
    keyed: bool,
) -> HashAlg {
    if digest != H::Sha512 || keyed {
        return digest;
    }
    let shorter = match iter.peek() {
        Some(W::Number(224)) => H::Sha512_224,
        Some(W::Number(256)) => H::Sha512_256,
        _ => return digest,
    };
    iter.next();
    shorter
}

/// Join the words that belong together: the start of a hash name with its
/// size, SHA-512 with a shorter output, and "P" with the size of its curve.
fn resolve(words: Vec<Word>) -> Vec<Word> {
    // After HMAC, a number that follows the digest is the length of the tag.
    let keyed = words.contains(&W::Family(F::Hmac));
    let mut out = Vec::with_capacity(words.len());
    let mut iter = words.into_iter().peekable();
    while let Some(word) = iter.next() {
        match word {
            // GOST R 34.11 with its year: two functions under one number.
            W::Digest(H::Gost3411) => {
                let dated = match iter.peek() {
                    Some(W::Number(94 | 1994)) => Some(H::Gost3411_94),
                    Some(W::Number(2012)) => Some(H::Gost3411_2012),
                    _ => None,
                };
                if dated.is_some() {
                    iter.next();
                }
                out.push(W::Digest(dated.unwrap_or(H::Gost3411)));
            }
            W::Stem(mut stem) => {
                // "SHA-2-256" and "SHA-3-256": the generation, then the size.
                if stem == Stem::Sha {
                    match iter.peek() {
                        Some(W::Number(2)) => {
                            iter.next();
                            stem = Stem::Sha2;
                        }
                        Some(W::Number(3)) => {
                            iter.next();
                            stem = Stem::Sha3;
                        }
                        _ => {}
                    }
                }
                let size = match iter.peek() {
                    Some(W::Number(n)) => Some(*n),
                    _ => None,
                };
                if let Some(digest) = size.and_then(|n| stem_digest(stem, n)) {
                    iter.next();
                    out.push(W::Digest(shorter_output(digest, &mut iter, keyed)));
                } else {
                    out.push(match stem {
                        // "SHA" with no size does not say which hash is meant.
                        Stem::Sha => W::Unknown,
                        Stem::Sha2 => W::Family(F::Sha2),
                        Stem::Sha3 => W::Family(F::Sha3),
                        Stem::Shake => W::Family(F::Shake),
                        Stem::Ripemd => W::Family(F::Ripemd),
                        Stem::Blake2b | Stem::Blake2s => W::Family(F::Blake2),
                    });
                }
            }
            W::Digest(digest) => out.push(W::Digest(shorter_output(digest, &mut iter, keyed))),
            // RC5 and RC6 are written with the bits of a word, the rounds and
            // the bytes of the key (R. Rivest, "The RC5 Encryption Algorithm":
            // `RC5-32/12/16`; `EVP_rc5_32_12_16_cbc` in OpenSSL).
            W::Family(F::Rc5 | F::Rc6) => {
                out.push(word);
                let mut ahead = iter.clone();
                let parts = (ahead.next(), ahead.next(), ahead.next());
                if let (
                    Some(W::Number(16 | 32 | 64)),
                    Some(W::Number(0..=255)),
                    Some(W::Number(bytes @ 5..=255)),
                ) = parts
                {
                    iter = ahead;
                    out.push(W::Number(bytes.saturating_mul(8)));
                }
            }
            // "PKCS1-1.5": the version of PKCS #1 belongs to the word, as in
            // this tool's own names (`RSA-PKCS1-1.5-SHA-256`).
            W::Pkcs1 => {
                out.push(W::Pkcs1);
                let mut ahead = iter.clone();
                let first = ahead.next();
                if first == Some(W::Number(1)) && ahead.next() == Some(W::Number(5)) {
                    iter.next();
                    iter.next();
                } else if first == Some(W::Number(5)) {
                    // `PKCS15`, as the composite signatures write it
                    // (`id-MLDSA44-RSA2048-PKCS15-SHA256`).
                    iter.next();
                }
            }
            W::CurveP => {
                let curve = match iter.peek() {
                    Some(W::Number(192)) => Some(Curve::P192),
                    Some(W::Number(224)) => Some(Curve::P224),
                    Some(W::Number(256)) => Some(Curve::P256),
                    Some(W::Number(384)) => Some(Curve::P384),
                    Some(W::Number(521)) => Some(Curve::P521),
                    _ => None,
                };
                if let Some(curve) = curve {
                    iter.next();
                    out.push(W::Curve(curve));
                } else {
                    out.push(W::Noise);
                }
            }
            other => out.push(other),
        }
    }
    out
}

fn is_cipher(family: Family) -> bool {
    matches!(
        family,
        F::Aes
            | F::ChaCha20
            | F::Salsa20
            | F::TripleDes
            | F::Des
            | F::Rc2
            | F::Rc4
            | F::ZipCrypto
            | F::Blowfish
            | F::Twofish
            | F::Camellia
            | F::Cast5
            | F::Idea
            | F::Aria
            | F::Seed
            | F::Sm4
            | F::Serpent
            | F::Gost28147
            | F::Magma
            | F::Kuznyechik
            | F::Rc5
            | F::Rc6
            | F::Cast6
            | F::DesX
            | F::Skipjack
            | F::A51
            | F::A52
            | F::Cmea
    )
}

/// Whether a cipher of this family has a key of this size: the sizes that
/// the reader takes from a name for each cipher (`parse`), and the suite
/// reader for a key size that a suite name gives (`tls_names`). `false` for
/// a cipher whose name carries no key size here (DES, IDEA, SM4, ChaCha20).
#[must_use]
pub fn cipher_key_size(family: Family, bits: u32) -> bool {
    match family {
        F::Aes | F::Camellia | F::Aria | F::Twofish | F::Serpent => {
            matches!(bits, 128 | 192 | 256)
        }
        F::TripleDes => matches!(bits, 112 | 168),
        F::Rc2 | F::Rc4 | F::Blowfish | F::Cast5 | F::Seed => (40..=448).contains(&bits),
        // RFC 2612: 128, 160, 192, 224 or 256 bits.
        F::Cast6 => matches!(bits, 128 | 160 | 192 | 224 | 256),
        // RFC 2040: up to 255 bytes. In `RC5-64` the number is the size of a
        // word as well as it may be that of the key.
        F::Rc5 | F::Rc6 => (40..=2040).contains(&bits) && bits.is_multiple_of(8) && bits != 64,
        // D. J. Bernstein, "The Salsa20 family of stream ciphers", section
        // 4.1: a key of 32 bytes, and as an option one of 16 or 10 bytes.
        F::Salsa20 => matches!(bits, 80 | 128 | 256),
        _ => false,
    }
}

/// Whether a tag of an authenticated mode may have this length and is shorter
/// than the usual one of 128 bits. GCM: NIST SP 800-38D, section 5.2.1.2
/// (120, 112, 104 and 96 bits, for certain applications 64 and 32). CCM: NIST
/// SP 800-38C, appendix A.1 (4, 6, 8, 10, 12, 14 or 16 octets).
fn short_tag(mode: Option<Mode>, bits: u32) -> bool {
    match mode {
        Some(Mode::Gcm) => matches!(bits, 32 | 64 | 96 | 104 | 112 | 120),
        Some(Mode::Ccm) => matches!(bits, 32 | 48 | 64 | 80 | 96 | 112),
        _ => false,
    }
}

/// Whether [`cipher_key_size`] knows the key sizes of this cipher.
#[must_use]
pub fn has_key_sizes(family: Family) -> bool {
    cipher_key_size(family, 128) || family == F::TripleDes
}

fn is_hash(family: Family) -> bool {
    matches!(
        family,
        F::Sha2 | F::Sha3 | F::Shake | F::Ripemd | F::Blake2 | F::Blake3
    )
}

fn is_post_quantum(family: Family) -> bool {
    matches!(
        family,
        F::MlKem
            | F::MlDsa
            | F::SlhDsa
            | F::Kyber
            | F::Dilithium
            | F::SphincsPlus
            | F::Falcon
            | F::Hqc
            | F::NtruPrime
            | F::Ntru
            | F::FrodoKem
            | F::ClassicMcEliece
            | F::Bike
    )
}

fn is_classical_public_key(family: Family) -> bool {
    matches!(
        family,
        F::Rsa | F::Dsa | F::Dh | F::Ec | F::Ecdsa | F::Ecdh | F::EdDsa | F::Xdh
    )
}

/// Whether a hash is one of the SHA-2 or SHA-3 functions or a SHAKE.
fn of_sha2_or_sha3(hash: HashAlg) -> bool {
    matches!(hash.spec().family, F::Sha2 | F::Sha3 | F::Shake)
}

/// SLH-DSA and SPHINCS+: the parameter set is the hash, the security level
/// and "s" or "f", which do not cut into words. The rest of the name is cut
/// into words as any name is: a piece that is not a word, or a word of an
/// algorithm that is no part of the scheme, and the name is not read
/// (`None`). The caller sends only names that hold "SLHDSA" or "SPHINCS".
fn stateless_hash_signature(upper: &str) -> Option<AlgorithmSpec> {
    let (family, prefix) = if upper.contains("SLHDSA") {
        (F::SlhDsa, "SLH-DSA")
    } else {
        (F::SphincsPlus, "SPHINCS+")
    };
    // SPHINCS+ of the competition had a "robust" variant and the hash
    // Haraka. FIPS 205 (Appendix A) "approves the use of only 12 of the 36
    // parameter sets" of SPHINCS+: "only the 'simple' instances of the SHA2
    // and SHAKE parameter sets". Such a name is SPHINCS+, never a set of
    // SLH-DSA, and the word stays in its set: it is not the simple variant
    // on SHAKE or SHA2. In a name of SLH-DSA the words have no place.
    let sphincs = family == F::SphincsPlus;
    let robust = sphincs && upper.contains("ROBUST");
    let haraka = sphincs && upper.contains("HARAKA");
    let cleaned;
    let upper = if robust || haraka {
        cleaned = upper.replace("ROBUST", " ").replace("HARAKA", " ");
        cleaned.as_str()
    } else {
        upper
    };
    let level = ["128S", "128F", "192S", "192F", "256S", "256F"]
        .into_iter()
        .find(|level| upper.contains(level));
    // The pre-hash form: "HashSLH-DSA-...", or the name of the registry of
    // identifiers, "SLH-DSA-...-WITH-SHA256". It is another scheme than the
    // pure form and keeps its own name and its hash.
    let prehash = family == F::SlhDsa && (is_prehash(upper, "SLHDSA") || upper.contains("-WITH-"));
    let (before, after) = level
        .and_then(|level| upper.split_once(level))
        .unwrap_or((upper, ""));
    // The hash of the parameter set stands before the level. A hash after
    // it is the pre-hash, which never replaces the hash of the set:
    // `HashSLH-DSA-SHA2-128s-SHAKE256` is the set SHA2-128s.
    let shake = before.contains("SHAKE");
    let sha2 = before.contains("SHA2") || before.contains("SHA-2");
    let hash = if haraka {
        // Haraka and another hash of the set: the name says two.
        if shake || sha2 {
            return None;
        }
        Some("Haraka")
    } else if shake {
        Some("SHAKE")
    } else if sha2 {
        Some("SHA2")
    } else {
        None
    };
    // The pre-hash is the hash after "-WITH-", else the one after the
    // level ("HashSLH-DSA-SHA2-128s-SHA256"). A hash before the level is
    // the hash of the parameter set.
    let pre_hash = if prehash {
        upper
            .rsplit_once("-WITH-")
            .and_then(|(_, hash)| digest(hash))
            .or_else(|| digest(after))
            .or_else(|| level.is_none().then(|| digest(upper)).flatten())
    } else {
        None
    };
    // Every piece has its place. Before the level: the family, and at most
    // one hash of the set, written as FIPS 205 writes it (SHA2, SHAKE), or
    // with its size in a name of SPHINCS+ (`SPHINCS+-SHAKE256-128f`). After
    // the level: only the pre-hash, and only in the pre-hash form. Any other
    // word, number or hash means the name says more than was read.
    let of_the_set = |word: &Word| match word {
        W::Family(F::Sha2) => hash == Some("SHA2"),
        W::Family(F::Shake) => hash == Some("SHAKE"),
        W::Digest(digest) => {
            family == F::SphincsPlus
                && match hash {
                    Some("SHAKE") => digest.spec().family == F::Shake,
                    Some("SHA2") => digest.spec().family == F::Sha2,
                    _ => false,
                }
        }
        _ => false,
    };
    let the_pre_hash = |word: &Word| matches!(word, W::Digest(digest) if Some(*digest) == pre_hash);
    let before_words = resolve(words(before));
    let before_fits = before_words.iter().filter(|word| of_the_set(word)).count() <= 1
        && before_words.iter().all(|word| {
            matches!(word, W::Family(F::SlhDsa | F::SphincsPlus) | W::Noise)
                || of_the_set(word)
                || (level.is_none() && the_pre_hash(word))
        });
    // One name of the scheme: SPHINCS+ is not SLH-DSA, and neither stands
    // twice.
    let schemes = before_words
        .iter()
        .filter(|word| matches!(word, W::Family(F::SlhDsa | F::SphincsPlus)))
        .count();
    if schemes > 1 {
        return None;
    }
    let after_fits = resolve(words(after))
        .iter()
        .all(|word| *word == W::Noise || the_pre_hash(word));
    if !(before_fits && after_fits) {
        return None;
    }
    let prefix = if prehash { "HashSLH-DSA" } else { prefix };
    let mut spec = AlgorithmSpec::new(family);
    if let (Some(hash), Some(level)) = (hash, level) {
        let variant = if level.ends_with('S') { "s" } else { "f" };
        let bits = level.trim_end_matches(['S', 'F']);
        let robust = if robust { "-robust" } else { "" };
        spec.parameter_set = Some(format!("{prefix}-{hash}-{bits}{variant}{robust}"));
    } else if prehash {
        spec.parameter_set = Some(prefix.to_string());
    }
    spec.digest = pre_hash;
    Some(spec)
}

/// The registered name of a parameter set of XMSS or XMSS^MT, as RFC 8391
/// and SP 800-208 define them (the vendored table of IANA's registry), in
/// whatever case and with `-`, `_` or a space between its parts: RFC 8391
/// itself writes `XMSS_SHA2_20_256` once. `None` for any other name: no
/// set is made up.
fn xmss_set(original: &str) -> Option<&'static str> {
    // Every name of the tables begins with these letters. All names that are
    // read come by here, and nearly none is one of them.
    let begins = original.trim().as_bytes().get(..4)?;
    if !begins.eq_ignore_ascii_case(b"XMSS") {
        return None;
    }
    let key = |name: &str| -> String {
        name.trim()
            .to_ascii_uppercase()
            .replace("XMSS^MT", "XMSSMT")
            .chars()
            .map(|c| if matches!(c, '_' | ' ') { '-' } else { c })
            .collect()
    };
    let wanted = key(original);
    super::iana_table::XMSS
        .iter()
        .chain(super::iana_table::XMSSMT)
        .map(|(_, name)| *name)
        .find(|name| key(name) == wanted)
}

/// A named group of RFC 7919 in a name, such as `ffdhe2048`.
fn ffdhe_group(upper: &str) -> Option<String> {
    let at = upper.rfind("FFDHE")?;
    let digits: String = upper
        .get(at + 5..)?
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    matches!(digits.as_str(), "2048" | "3072" | "4096" | "6144" | "8192")
        .then(|| format!("ffdhe{digits}"))
}

fn hybrid(name: &str) -> AlgorithmSpec {
    let mut spec = AlgorithmSpec::new(F::Hybrid);
    spec.label = Some(name.to_string());
    spec
}

/// The numbers that name the parameter sets of a post-quantum family.
fn sets_of(family: Family) -> &'static [u32] {
    match family {
        F::MlKem | F::Kyber => &[512, 768, 1024],
        F::MlDsa => &[44, 65, 87],
        F::Dilithium => &[2, 3, 5],
        F::Falcon => &[512, 1024],
        F::Hqc => &[128, 192, 256],
        F::NtruPrime => &[653, 761, 857, 953, 1013, 1277],
        F::FrodoKem => &[640, 976, 1344],
        F::ClassicMcEliece => &[348_864, 460_896, 6_688_128, 6_960_119, 8_192_128],
        _ => &[],
    }
}

/// Whether a cipher works on blocks of 128 bits, as GCM and its
/// authentication mode GMAC ask for (NIST SP 800-38D, section 5.1).
pub fn blocks_of_128_bits(family: Family) -> bool {
    matches!(
        family,
        F::Aes
            | F::Camellia
            | F::Aria
            | F::Seed
            | F::Sm4
            | F::Twofish
            | F::Serpent
            | F::Cast6
            | F::Rc6
            | F::Kuznyechik
    )
}

/// Whether a cipher is a stream cipher: it has no blocks, so it has no mode
/// of operation of a block cipher and no CMAC.
fn is_stream(family: Family) -> bool {
    matches!(
        family,
        F::Rc4 | F::ChaCha20 | F::Salsa20 | F::ZipCrypto | F::A51 | F::A52
    )
}

/// The mode that the words of a name state: the first one. CBC with
/// ciphertext stealing has its word beside CBC (`AES-128-CBC-CTS` of OpenSSL).
fn mode_of(words: &[Word]) -> Option<Mode> {
    if words.contains(&W::Mode(Mode::Cts)) {
        return Some(Mode::Cts);
    }
    words.iter().find_map(|word| match word {
        W::Mode(mode) => Some(*mode),
        _ => None,
    })
}

/// Put the words of a name together.
fn assemble(words: &[Word], upper: &str, original: &str) -> Option<AlgorithmSpec> {
    let has = |word: Word| words.contains(&word);
    // Every piece of the name has to be a word this module knows. A name
    // with a piece it has no word for is not put together from the rest:
    // "diffie-hellman-group1-sha1" is not "Diffie-Hellman of a size that
    // was not read", it is the 1024-bit group that the table of SSH names
    // holds. Such a name is left to the tables of whole protocol names, and
    // is otherwise not identified.
    if has(W::Unknown) {
        return None;
    }
    let families: Vec<(Family, bool)> = words
        .iter()
        .filter_map(|word| match word {
            W::Family(family) => Some((*family, false)),
            W::Ephemeral(family) => Some((*family, true)),
            W::Signing | W::Encrypting => Some((F::Rsa, false)),
            _ => None,
        })
        .collect();
    let named = |family: Family| families.iter().any(|(have, _)| *have == family);
    let digest = words.iter().find_map(|word| match word {
        W::Digest(digest) => Some(*digest),
        _ => None,
    });
    let mode = mode_of(words);
    // The words that are lengths of a whole tag or of an IV
    let mut lengths = [None; 2];
    // Whether the word for the mode stands for one that has no name here
    let mut mode_is_open = false;
    let curve = words.iter().find_map(|word| match word {
        W::Curve(curve) => Some(*curve),
        _ => None,
    });
    let numbers: Vec<u32> = words
        .iter()
        .filter_map(|word| match word {
            W::Number(n) => Some(*n),
            _ => None,
        })
        .collect();
    let number_in = |allowed: &[u32]| numbers.iter().copied().find(|n| allowed.contains(n));
    let modulus = numbers.iter().copied().find(|n| *n >= 512);
    // A number below 128 is no key size of a public-key algorithm (`0-RSA`,
    // `DH1`, `DH19`): it has no place, and the name is not read.
    let key_number = numbers.iter().copied().find(|n| *n >= MIN_KEY_BITS);

    // A post-quantum algorithm and a classical one in one name: a hybrid.
    let post_quantum = families.iter().any(|(family, _)| is_post_quantum(*family));
    let classical = curve.is_some()
        || families
            .iter()
            .any(|(family, _)| is_classical_public_key(*family));
    if post_quantum && classical {
        if let Some(group) = tls_names::group(original) {
            return Some(group);
        }
        // A combination names its post-quantum and classical parts, the
        // way RSA is used, curves, sizes, and the SHA-2 and SHA-3 hashes of
        // its signatures or of its key derivation. Any other algorithm in
        // the name is no part of it ("MD5-ML-KEM-768-P-256"), and the name
        // is not read.
        let further = words.iter().any(|word| match word {
            W::Family(other) | W::Ephemeral(other) => {
                !(is_post_quantum(*other)
                    || is_classical_public_key(*other)
                    || matches!(other, F::Sha2 | F::Sha3 | F::Shake))
            }
            W::Digest(hash) => !of_sha2_or_sha3(*hash),
            W::Mode(_) | W::Variant(_) | W::PasswordBased => true,
            // A way to use RSA, in a name that does not name RSA.
            W::Oaep | W::Pss | W::Pkcs1 | W::Mgf1 => !named(F::Rsa),
            _ => false,
        });
        // A number of the name is a set of its post-quantum part, or the size
        // of a classical key. Any other (`X25519-ML-KEM-999`) is no set, and
        // the name is not read.
        let sized = [F::Rsa, F::Dsa, F::Dh, F::ElGamal].into_iter().any(named);
        let placed = numbers.iter().all(|number| {
            families
                .iter()
                .any(|(family, _)| sets_of(*family).contains(number))
                || (sized && *number >= 1024 && *number % 8 == 0)
        });
        if further || !placed {
            return None;
        }
        return Some(hybrid(original));
    }

    // A variant written in full.
    let variant = words.iter().find_map(|word| match word {
        W::Variant(name) => Some(*name),
        _ => None,
    });
    // Its only other word is Poly1305 after XChaCha20: any other word has no
    // place in it, and the name is not read.
    if let Some(name) = variant {
        let alone = words.iter().all(|word| {
            *word == W::Variant(name)
                || *word == W::Noise
                || (name == "XChaCha20" && *word == W::Family(F::Poly1305))
        });
        if !alone {
            return None;
        }
    }
    match variant {
        Some("XChaCha20") => {
            let name = if named(F::Poly1305) {
                "XChaCha20-Poly1305"
            } else {
                "XChaCha20"
            };
            return Some(AlgorithmSpec::new(F::ChaCha20).set(name));
        }
        Some(argon) => return Some(AlgorithmSpec::new(F::Argon2).set(argon)),
        None => {}
    }

    // The family the name is about: the first one that is not a hash.
    let first = families
        .iter()
        .map(|(family, _)| *family)
        .find(|family| !is_hash(*family))
        .or_else(|| families.first().map(|(family, _)| *family));
    let Some(first) = first else {
        // No family: a hash on its own, or a curve on its own, with no other
        // word. A curve together with a hash is neither: "curve25519-sha256"
        // is a key exchange of SSH and not SHA-256. Such a name is left to
        // the tables of whole protocol names. A word that says how an
        // algorithm is used (PSS, OAEP, PKCS1, MGF1, PBE, a mode) has no
        // place where no algorithm is named: "PSS-SHA-256" is not SHA-256,
        // and the family is not guessed from the word.
        let only = |kept: Word| words.iter().all(|word| *word == kept || *word == W::Noise);
        return match (digest, curve) {
            (Some(digest), None) if only(W::Digest(digest)) => Some(digest.spec()),
            (None, Some(curve)) if only(W::Curve(curve)) => Some(match curve {
                Curve::Ed25519 | Curve::Ed448 => AlgorithmSpec::new(F::EdDsa).on(curve),
                Curve::Curve25519 | Curve::Curve448 => AlgorithmSpec::new(F::Xdh).on(curve),
                _ => AlgorithmSpec::new(F::Ec).on(curve),
            }),
            // A curve held only by its name: its name is set by `parse`.
            (None, None) if has(W::NamedCurve) && only(W::NamedCurve) => {
                Some(AlgorithmSpec::new(F::Ec))
            }
            _ => None,
        };
    };
    let cipher = families
        .iter()
        .map(|(family, _)| *family)
        .rfind(|family| is_cipher(*family));
    let ephemeral = families.iter().any(|(_, ephemeral)| *ephemeral);
    // DES with a mark of triple DES beside it is triple DES, also after PBE:
    // EDE, or a number of `TRIPLE_DES_NUMBERS` (`des3-cbc`, `CKK_DES2`,
    // `DES-168`, `DES_192_EDE3`). Single DES is never read in such a name.
    let triple = |family: Family| {
        family == F::Des
            && (named(F::TripleDes)
                || numbers
                    .iter()
                    .any(|number| TRIPLE_DES_NUMBERS.contains(number)))
    };
    let main = if named(F::Cmac) {
        F::Cmac
    } else if named(F::Gmac) {
        F::Gmac
    } else if named(F::Poly1305) && cipher == Some(F::Aes) {
        F::Poly1305
    } else if has(W::PasswordBased) {
        cipher.map_or(
            first,
            |cipher| if triple(cipher) { F::TripleDes } else { cipher },
        )
    } else if triple(first) {
        F::TripleDes
    } else {
        first
    };

    // GMAC on a cipher that is not one of 128-bit blocks (`GMAC-RC4`), CMAC
    // on a stream cipher, and a stream cipher in an authenticated mode of
    // block ciphers (`RC4-GCM`) are no algorithms: the name is not read, and
    // its words are kept.
    let no_such_code = match main {
        F::Gmac => cipher.is_some_and(|family| !blocks_of_128_bits(family)),
        F::Cmac => cipher.is_some_and(is_stream),
        family => is_stream(family) && mode.is_some_and(Mode::is_authenticated),
    };
    if no_such_code {
        return None;
    }

    let mut spec = AlgorithmSpec::new(main);
    match main {
        F::Rsa => {
            // RSA and a hash with no padding word is PKCS #1 version 1.5 by
            // custom (`SHA256withRSA`). No standard has that padding over
            // SHAKE (FIPS 186-5, section 5.4, takes an XOF in PSS only):
            // there the padding stays open.
            let only_pss = matches!(digest, Some(H::Shake128 | H::Shake256));
            let scheme = if has(W::Oaep) {
                Some(RsaScheme::Oaep)
            } else if has(W::Pss) || has(W::Mgf1) {
                Some(RsaScheme::Pss)
            } else if digest.is_none() && !has(W::Pkcs1) && upper.starts_with("NONEWITHRSA") {
                // "does not use any digesting algorithm" (Java)
                Some(RsaScheme::NoHash)
            } else if has(W::Encrypting) {
                Some(RsaScheme::Pkcs1v15Encryption)
            } else if has(W::Signing) || (digest.is_some() && (has(W::Pkcs1) || !only_pss)) {
                Some(RsaScheme::Pkcs1v15Signature)
            } else if has(W::Pkcs1) {
                Some(pkcs1_scheme(original, upper, words))
            } else if upper.contains("NOPADDING") {
                // `RSA/ECB/NoPadding` of Java, and the name of this tool.
                Some(RsaScheme::NoPadding)
            } else {
                None
            };
            spec.rsa_scheme = scheme;
            let no_digest = matches!(
                scheme,
                Some(RsaScheme::Pkcs1v15Encryption | RsaScheme::Pkcs1v15 | RsaScheme::NoPadding)
            );
            if !no_digest {
                spec.digest = digest;
            }
            // The words before the first word of OAEP, PSS or MGF1, and the
            // words from it on.
            let (before, behind) = words
                .iter()
                .position(|word| matches!(word, W::Oaep | W::Pss | W::Mgf1))
                .map_or((words, &[][..]), |at| words.split_at(at));
            let small = |part: &[Word]| {
                part.iter().find_map(|word| match word {
                    W::Number(n) if *n < 512 => Some(*n),
                    _ => None,
                })
            };
            // A size below 512 bits is the size where nothing else can be
            // meant, as this tool writes small keys: after a named digest,
            // with no scheme, beside PKCS #1 v1.5 encryption, or right after
            // RSA and before OAEP or PSS (`RSA-384-PSS`). Behind OAEP or PSS
            // with no digest it could be the size of a hash (`RSA-OAEP-256`,
            // `RSA-384-PSS-384`): it has no place, and the name is not read.
            if digest.is_none() && small(behind).is_some() {
                return None;
            }
            spec.key_bits = modulus.or_else(|| {
                key_number.filter(|_| {
                    digest.is_some() || scheme.is_none() || no_digest || small(before).is_some()
                })
            });
        }
        F::Dsa => {
            spec.key_bits = modulus.or(key_number);
            spec.digest = digest;
        }
        F::Dh => {
            spec.ephemeral = ephemeral;
            spec.key_bits = modulus.or(key_number);
            spec.parameter_set = ffdhe_group(upper);
        }
        F::ElGamal => spec.key_bits = modulus.or(key_number),
        // Beside an algorithm on curves that names no other curve, the word
        // SM2 is the curve SM2, as this tool writes it (`EC-SM2`,
        // `ECDSA-SM2-SM3`): the name of the curve stands where the name of
        // any curve stands.
        F::Ec | F::Ecdsa | F::Ecdh | F::Ecies => {
            match curve.or_else(|| named(F::Sm2).then_some(Curve::Sm2)) {
                // Key agreement on Curve25519 or Curve448 is X25519 or X448.
                Some(native @ (Curve::Curve25519 | Curve::Curve448)) if main != F::Ecdsa => {
                    spec = AlgorithmSpec::new(F::Xdh).on(native);
                }
                Some(edwards @ (Curve::Ed25519 | Curve::Ed448)) if main != F::Ecdh => {
                    spec = AlgorithmSpec::new(F::EdDsa).on(edwards);
                }
                other => {
                    spec.curve = other;
                    if main == F::Ecdsa {
                        spec.digest = digest;
                    }
                    if main == F::Ecdh {
                        spec.ephemeral = ephemeral;
                    }
                }
            }
        }
        F::EdDsa => spec.curve = curve.filter(|c| matches!(c, Curve::Ed25519 | Curve::Ed448)),
        F::Xdh => spec.curve = curve.filter(|c| matches!(c, Curve::Curve25519 | Curve::Curve448)),
        F::MlKem => {
            spec.parameter_set = number_in(&[512, 768, 1024]).map(|n| format!("ML-KEM-{n}"))
        }
        F::MlDsa => {
            // HashML-DSA is not ML-DSA: it keeps its own name and its hash.
            let prehash = is_prehash(upper, "MLDSA");
            let prefix = if prehash { "HashML-DSA" } else { "ML-DSA" };
            spec.parameter_set = number_in(&[44, 65, 87]).map(|n| format!("{prefix}-{n}"));
            if prehash {
                spec.digest = digest;
                if spec.parameter_set.is_none() {
                    spec.parameter_set = Some(prefix.to_string());
                }
            }
        }
        F::Kyber => spec.parameter_set = number_in(&[512, 768, 1024]).map(|n| format!("Kyber{n}")),
        F::Dilithium => spec.parameter_set = number_in(&[2, 3, 5]).map(|n| format!("Dilithium{n}")),
        F::Falcon => {
            let prefix = if upper.contains("FNDSA") {
                "FN-DSA"
            } else {
                "Falcon"
            };
            spec.parameter_set = number_in(&[512, 1024]).map(|n| format!("{prefix}-{n}"));
        }
        F::Hqc => spec.parameter_set = number_in(&[128, 192, 256]).map(|n| format!("HQC-{n}")),
        F::Xmss => {
            // A registered set is read before the words (`xmss_set`). Sizes
            // here belong to a set that RFC 8391 and SP 800-208 do not
            // define: the name is not read, and no set is made up.
            if !numbers.is_empty() {
                return None;
            }
            // The multi-tree variant keeps its mark without a set.
            if upper.contains("XMSSMT") {
                spec.parameter_set = Some("XMSSMT".to_string());
            }
        }
        F::NtruPrime => {
            if upper.contains("SNTRUP") {
                spec.parameter_set =
                    number_in(&[653, 761, 857, 953, 1013, 1277]).map(|n| format!("sntrup{n}"));
            }
        }
        cipher_family if is_cipher(cipher_family) => {
            spec.mode = mode;
            spec.key_bits = numbers
                .iter()
                .copied()
                .find(|bits| cipher_key_size(cipher_family, *bits));
            // Elsewhere GCTR is a part of GCM (SP 800-38D, section 6.5), and
            // FF1 is on AES alone (SP 800-38G, section 4.1).
            let of_another = upper.contains("GCTR") && cipher_family != F::Gost28147
                || mode == Some(Mode::Ff1) && cipher_family != F::Aes;
            if of_another {
                return None;
            }
            // The bits of a block that is not the one of this cipher: a mode
            // that this tool has no name for.
            let no_block = if blocks_of_128_bits(cipher_family) {
                &["OFB64"][..]
            } else {
                &["CFB128", "OFB128"]
            };
            if no_block.iter().any(|segment| upper.contains(segment)) {
                return None;
            }
            // CFB may take 64 bits of a larger block at a time (NIST SP
            // 800-38A, section 6.3), and the registry of CycloneDX has
            // `AES-256-CFB64`. The mode stays open: there is no name for it
            // here, and it is not the CFB of the whole block.
            mode_is_open = blocks_of_128_bits(cipher_family) && upper.contains("CFB64");
            if mode_is_open {
                spec.mode = None;
            }
            // The numbers behind the mode, as the registry of CycloneDX has
            // them: the length of the tag of GCM or CCM (`AES-128-CCM-64`),
            // and last the one of the IV (`AES-256-GCM-128-96`).
            if blocks_of_128_bits(cipher_family) {
                let behind = Behind::read(words, cipher_family, mode, spec.key_bits);
                spec.tag_bits = behind.tag;
                lengths = behind.lengths;
                if behind.no_key {
                    spec.key_bits = None;
                }
            }
            if cipher_family == F::ChaCha20 && named(F::Poly1305) {
                spec.parameter_set = Some("ChaCha20-Poly1305".to_string());
            }
            // SEED has one size of key, which the registry of CycloneDX puts
            // into its name (`SEED-128-CBC`). RFC 4269, section 2: "The
            // input/output block size of SEED is 128 bits, and the key length
            // is also 128 bits."
            if cipher_family == F::Seed && numbers.is_empty() {
                spec.key_bits = Some(128);
            }
            // DES weakened for export has a key of 40 bits. The key of DES
            // itself has 56 bits, or 64 with its parity bits (FIPS 46-3).
            if cipher_family == F::Des {
                spec.key_bits =
                    number_in(&[40]).or_else(|| number_in(&[56, DES_WITH_PARITY]).map(|_| 56));
            }
            // DES in CBC mode over the text and its hash: the encryption types
            // of Kerberos (`des-cbc-md5`: RFC 3961, sections 6.2.1 and 6.2.2)
            // and a cipher suite of SSL 2.0.
            if matches!(cipher_family, F::Des | F::TripleDes)
                && mode == Some(Mode::Cbc)
                && !has(W::PasswordBased)
            {
                spec.digest = digest.filter(|digest| matches!(digest, H::Md4 | H::Md5));
            }
        }
        F::Hmac => {
            spec.digest = digest;
            // RFC 2104, section 5: "a realization of HMAC that uses a hash
            // function H with t bits of output as HMAC-H-t. For example,
            // HMAC-SHA1-80". The number is the length of the tag and says
            // nothing about the key. A tag is never longer than the hash
            // that it is cut from: a larger number can only be the size of
            // the key. Behind GOST R 34.11 a number is the length of the
            // hash (256 or 512).
            if !matches!(
                digest,
                Some(H::Gost3411 | H::Gost3411_94 | H::Gost3411_2012)
            ) {
                let longest = digest.map_or(512, HashAlg::output_bits);
                match numbers.first().copied() {
                    Some(bits) if bits > longest => spec.key_bits = Some(bits),
                    tag => spec.tag_bits = tag,
                }
            }
        }
        // Bernstein, "The Poly1305-AES message-authentication code": AES
        // encrypts the nonce of each message. The algorithm has one size of
        // key, so a number or a mode beside it leaves the name unread.
        F::Poly1305 if cipher == Some(F::Aes) => {
            spec.parameter_set = Some("Poly1305-AES".to_string());
        }
        F::Cmac | F::Gmac => {
            // The cipher under the code. GMAC with no cipher in its name is
            // on AES, the only cipher SP 800-131A Rev. 2 (section 10) names
            // for it; another cipher is kept, so that the name does not say
            // AES.
            // AES-XCBC-MAC (RFC 3566) is kept beside CMAC with the set
            // `AES-XCBC`, as the reader of IPsec makes it: XCBC on AES and
            // beside CMAC only.
            let xcbc = main == F::Cmac && has(W::Xcbc) && cipher == Some(F::Aes);
            if xcbc {
                spec.parameter_set = Some("AES-XCBC".to_string());
            } else if main == F::Cmac {
                spec.parameter_set = cipher.map(|family| AlgorithmSpec::new(family).name());
            } else if cipher.is_some_and(|family| family != F::Aes) {
                spec.parameter_set = cipher.map(|family| AlgorithmSpec::new(family).name());
            }
            // The key of the block cipher under the code decides its
            // strength: AES-128-CMAC is not AES-256-CMAC. GMAC is always on
            // AES. A number beside a code that names no cipher may be the
            // length of the tag, so it is not taken for a key size.
            spec.key_bits = match (main, cipher) {
                // RFC 3566, section 4.1: "Key lengths other than 128-bits
                // MUST NOT be supported".
                _ if xcbc => number_in(&[128]),
                (_, Some(F::TripleDes)) => number_in(&[112, 168]),
                (_, Some(F::Aes | F::Camellia | F::Aria)) | (F::Gmac, None) => {
                    number_in(&[128, 192, 256])
                }
                _ => None,
            };
        }
        // SM2 signs over SM3, as the reader of DNSSEC writes it (`SM2-SM3`).
        F::Sm2 => spec.digest = digest.filter(|digest| *digest == H::Sm3),
        // RFC 4418, section 1: UMAC-32, UMAC-64, UMAC-96 and UMAC-128 are
        // named by the length of their tags.
        F::Umac => spec.tag_bits = number_in(&[32, 64, 96, 128]),
        F::Pbkdf1 | F::Pbkdf2 | F::Hkdf | F::Pkcs12Kdf | F::EvpBytesToKey => spec.digest = digest,
        F::OpenPgpS2k => {
            spec.digest = digest;
            let kind = if upper.contains("ITERATED") {
                Some("iterated-salted")
            } else if upper.contains("SALTED") {
                Some("salted")
            } else if upper.contains("SIMPLE") {
                Some("simple")
            } else {
                None
            };
            spec.parameter_set = kind.map(str::to_string);
        }
        _ => {}
    }
    // Every word of the name has its place in what was put together. A word
    // read without a place (a way to use RSA beside another family, a mode
    // beside no cipher, a hash or a curve the algorithm does not take, a
    // second one, a number that is no size and no set of the family) means
    // that the name says more than was read: it is not read.
    let password_based = has(W::PasswordBased);
    if !words.iter().enumerate().all(|(at, word)| {
        lengths.contains(&Some(at))
            || mode_is_open && matches!(word, W::Mode(Mode::Cfb))
            || placed(*word, &spec, main, cipher, password_based)
    }) {
        return None;
    }
    Some(spec)
}

/// The numbers behind the mode of a cipher with blocks of 128 bits.
#[derive(Default)]
struct Behind {
    /// The length of a tag that is shorter than the usual one
    tag: Option<u32>,
    /// The places of the words that say no more than what is usual (a tag of
    /// 128 bits) or that no entry holds (the length of the IV)
    lengths: [Option<usize>; 2],
    /// Whether these numbers leave none for the size of the key
    no_key: bool,
}

impl Behind {
    fn read(words: &[Word], family: Family, mode: Option<Mode>, key: Option<u32>) -> Self {
        let with_tag = matches!(mode, Some(Mode::Gcm | Mode::Ccm));
        let numbers = |word: &Word| match word {
            W::Number(n) => Some(*n),
            _ => None,
        };
        let is_mode = |word: &Word| matches!(word, W::Mode(_));
        let Some(place) = words.iter().position(is_mode) else {
            return Self::default();
        };
        let sized = words
            .iter()
            .take(place)
            .filter_map(numbers)
            .any(|bits| cipher_key_size(family, bits));
        let mut behind = words
            .iter()
            .enumerate()
            .skip(place + 1)
            .filter_map(|(at, word)| Some((at, numbers(word)?)));
        let (first, second) = (behind.next(), behind.next());
        // SP 800-38D, section 8.2, recommends an IV of 96 bits. SP 800-38C,
        // appendix A.1: 7 to 13 octets for CCM. For the other modes the IV
        // has the size of a block (SP 800-38A, section 5.3).
        let is_iv = |bits: u32| match mode {
            Some(Mode::Gcm) => bits.is_multiple_of(8) && (64..=128).contains(&bits),
            Some(Mode::Ccm) => bits.is_multiple_of(8) && (56..=104).contains(&bits),
            _ => bits == 128,
        };
        let iv = |number: Option<(usize, u32)>| number.filter(|(_, bits)| is_iv(*bits));
        // The octets of the tag, as IANA names them for IKE and ESP
        // (`ENCR_AES_GCM_16`): RFC 4106, section 6, and RFC 4309, section 6.
        // No tag has so few bits.
        if let (Some((at, octets @ (8 | 12 | 16))), None, true) = (first, second, with_tag) {
            return Self {
                tag: Some(octets * 8).filter(|bits| *bits < 128),
                lengths: [Some(at), None],
                ..Self::default()
            };
        }
        let place_of = |number: Option<(usize, u32)>| number.map(|(at, _)| at);
        match (first, second) {
            (first, None) if sized && !with_tag => Self {
                lengths: [place_of(iv(first)), None],
                ..Self::default()
            },
            _ if !with_tag => Self::default(),
            (Some((at, 128)), second) if sized => Self {
                lengths: [Some(at), place_of(iv(second))],
                ..Self::default()
            },
            (Some((_, bits)), second) if sized && short_tag(mode, bits) => Self {
                tag: Some(bits),
                lengths: [None, place_of(iv(second))],
                ..Self::default()
            },
            // Two numbers and no size of a key: `AES-GCM-128-96`.
            (Some((tag, 128)), Some((nonce, 96))) if mode == Some(Mode::Gcm) => Self {
                lengths: [Some(tag), Some(nonce)],
                no_key: true,
                ..Self::default()
            },
            (first, second) => Self {
                tag: [first, second]
                    .into_iter()
                    .flatten()
                    .map(|(_, bits)| bits)
                    .find(|bits| short_tag(mode, *bits) && key != Some(*bits)),
                ..Self::default()
            },
        }
    }
}

/// Whether a parameter set holds a number as one of its parts
/// (`ML-KEM-768` holds 768, `sntrup761` holds 761).
fn set_holds(spec: &AlgorithmSpec, number: u32) -> bool {
    spec.parameter_set.as_deref().is_some_and(|set| {
        set.split(|c: char| !c.is_ascii_digit())
            .any(|run| !run.is_empty() && run.parse::<u32>().ok() == Some(number))
    })
}

/// Whether a word of a name has its place in the algorithm put together
/// from the whole name (`spec`, read as the family `main`).
fn placed(
    word: Word,
    spec: &AlgorithmSpec,
    main: Family,
    cipher: Option<Family>,
    password_based: bool,
) -> bool {
    let rsa = main == F::Rsa;
    match word {
        W::Noise => true,
        W::Family(family) | W::Ephemeral(family) => {
            family == main
                || family == spec.family
                // DES with EDE in the name is Triple DES.
                || (main == F::TripleDes && family == F::Des)
                // The cipher under a code, or the cipher named after PBE.
                || ((matches!(main, F::Cmac | F::Gmac) || password_based)
                    && Some(family) == cipher)
                || (family == F::Poly1305
                    && spec.parameter_set.as_deref() == Some("ChaCha20-Poly1305"))
                || (family == F::Aes
                    && spec.parameter_set.as_deref() == Some("Poly1305-AES"))
                // The HMAC of a derivation of keys, or of PBE.
                || (family == F::Hmac && (password_based || matches!(main, F::Pbkdf2 | F::Hkdf)))
                // SHA-2, SHA-3 or SHAKE without a size, beside a public-key
                // algorithm that takes a hash: the hash stays "not read"
                // (`ecdsa-sha2-nistp256`). Another hash family would be
                // dropped, and is not.
                || (matches!(family, F::Sha2 | F::Sha3 | F::Shake)
                    && spec.digest.is_none()
                    && matches!(main, F::Rsa | F::Dsa | F::Ec | F::Ecdsa | F::Ecdh))
                // SM2 as the curve of an algorithm on curves.
                || (family == F::Sm2
                    && spec.curve == Some(Curve::Sm2)
                    && matches!(main, F::Ec | F::Ecdsa | F::Ecdh | F::Ecies))
        }
        W::Signing => {
            rsa && matches!(
                spec.rsa_scheme,
                Some(RsaScheme::Pss | RsaScheme::Pkcs1v15Signature)
            )
        }
        W::Encrypting => {
            rsa && matches!(
                spec.rsa_scheme,
                Some(RsaScheme::Oaep | RsaScheme::Pkcs1v15Encryption)
            )
        }
        W::Oaep => rsa && spec.rsa_scheme == Some(RsaScheme::Oaep),
        W::Pss => rsa && spec.rsa_scheme == Some(RsaScheme::Pss),
        W::Mgf1 => rsa && matches!(spec.rsa_scheme, Some(RsaScheme::Oaep | RsaScheme::Pss)),
        W::Pkcs1 => rsa,
        // The hash of PBE belongs to the derivation of its key. The key
        // protector of JKS is always on SHA-1, and its name says so.
        W::Digest(hash) => {
            spec.digest == Some(hash)
                || (password_based && is_cipher(main))
                || (main == F::JksKeyProtector && hash == H::Sha1)
        }
        // The mode ECB of an RSA name is the way Java writes RSA
        // (`RSA/ECB/PKCS1Padding`).
        W::Mode(mode) => {
            spec.mode == Some(mode)
                || (rsa && mode == Mode::Ecb)
                || (mode == Mode::Cbc && spec.mode == Some(Mode::Cts))
        }
        W::Curve(curve) => spec.curve == Some(curve),
        // A curve held only by its name, beside an algorithm on curves that
        // names no other curve.
        W::NamedCurve => {
            matches!(main, F::Ec | F::Ecdsa | F::Ecdh | F::Ecies) && spec.curve.is_none()
        }
        W::Xcbc => main == F::Cmac && spec.parameter_set.as_deref() == Some("AES-XCBC"),
        W::PasswordBased => password_based && is_cipher(main),
        W::Number(n) => {
            spec.key_bits == Some(n)
                || spec.tag_bits == Some(n)
                || set_holds(spec, n)
                || (main == F::TripleDes && TRIPLE_DES_NUMBERS.contains(&n))
                || (main == F::Des && n == DES_WITH_PARITY && spec.key_bits == Some(56))
                // The size of a word of RC5 (`RC5-32`, `RC5-64`).
                || (main == F::Rc5 && matches!(n, 32 | 64))
        }
        W::Variant(_) | W::Stem(_) | W::CurveP | W::Unknown => false,
    }
}

/// A value of the tables of RFC 7518 that names no one algorithm.
enum JoseValue {
    /// One algorithm, as the table says
    One(AlgorithmSpec),
    /// No algorithm, or two in one value: why
    NotOne(&'static str),
}

/// The `alg` and `enc` values of the tables of RFC 7518: section 3.1, lines
/// 302 to 321; section 4.1, lines 635 to 700; section 5.1, lines 1193 to 1207;
/// and two rows of the IANA JOSE registry, `RSA-OAEP-384` and `RSA-OAEP-512`.
/// Each is read as a whole name, to what its table says, before its words are
/// looked at: `RSA-OAEP-256` is no RSA key of 256 bits. The values are
/// case-sensitive, as the tables write them: RFC 7515, lines 541 and 542, "The
/// "alg" value is a case-sensitive ASCII string". `None` for any other text.
fn jose_value(name: &str) -> Option<JoseValue> {
    use JoseValue::{NotOne, One};
    let rsa = |scheme, digest: Option<HashAlg>| {
        let mut spec = AlgorithmSpec::new(F::Rsa).scheme(scheme);
        spec.digest = digest;
        One(spec)
    };
    let hmac = |digest| One(AlgorithmSpec::new(F::Hmac).with_digest(digest));
    let ecdsa = |curve, digest| One(AlgorithmSpec::new(F::Ecdsa).on(curve).with_digest(digest));
    let aes = |bits, mode| One(AlgorithmSpec::new(F::Aes).bits(bits).mode(mode));
    let pbes2 = |digest| One(AlgorithmSpec::new(F::Pbkdf2).with_digest(digest));
    // The reasons do not use the word "key": a reason with it is taken for
    // that of a key that was not read.
    Some(match name {
        // Lines 302 to 304: "HMAC using SHA-256" (SHA-384, SHA-512).
        "HS256" => hmac(H::Sha256),
        "HS384" => hmac(H::Sha384),
        "HS512" => hmac(H::Sha512),
        // Lines 305 to 310: "RSASSA-PKCS1-v1_5 using SHA-256" (SHA-384,
        // SHA-512).
        "RS256" => rsa(RsaScheme::Pkcs1v15Signature, Some(H::Sha256)),
        "RS384" => rsa(RsaScheme::Pkcs1v15Signature, Some(H::Sha384)),
        "RS512" => rsa(RsaScheme::Pkcs1v15Signature, Some(H::Sha512)),
        // Lines 311 to 313: "ECDSA using P-256 and SHA-256", "P-384 and
        // SHA-384", "P-521 and SHA-512".
        "ES256" => ecdsa(Curve::P256, H::Sha256),
        "ES384" => ecdsa(Curve::P384, H::Sha384),
        "ES512" => ecdsa(Curve::P521, H::Sha512),
        // Lines 314 to 319: "RSASSA-PSS using SHA-256 and MGF1 with SHA-256"
        // (SHA-384, SHA-512).
        "PS256" => rsa(RsaScheme::Pss, Some(H::Sha256)),
        "PS384" => rsa(RsaScheme::Pss, Some(H::Sha384)),
        "PS512" => rsa(RsaScheme::Pss, Some(H::Sha512)),
        // Lines 320 and 321: "No digital signature or MAC performed".
        "none" => NotOne(
            "RFC 7518, section 3.1, lines 320 and 321: no digital signature or MAC is performed",
        ),
        // Line 635: "RSAES-PKCS1-v1_5".
        "RSA1_5" => rsa(RsaScheme::Pkcs1v15Encryption, None),
        // Lines 636 and 637: "RSAES OAEP using default parameters"; lines
        // 740 to 743: "the default parameters specified in Appendix A.2.1 of
        // RFC 3447 are used. (Those default parameters are the SHA-1 hash
        // function and the MGF1 with SHA-1 mask generation function.)"
        "RSA-OAEP" => rsa(RsaScheme::Oaep, Some(H::Sha1)),
        // Lines 638 to 640: "RSAES OAEP using SHA-256 and MGF1 with SHA-256".
        "RSA-OAEP-256" => rsa(RsaScheme::Oaep, Some(H::Sha256)),
        // Not in RFC 7518: two rows of the IANA JOSE registry
        // (`data/iana/jose-algorithms.csv`): "RSA-OAEP using SHA-384 and MGF1
        // with SHA-384", "RSA-OAEP using SHA-512 and MGF1 with SHA-512". The
        // number is the hash; no key size is said.
        "RSA-OAEP-384" => rsa(RsaScheme::Oaep, Some(H::Sha384)),
        "RSA-OAEP-512" => rsa(RsaScheme::Oaep, Some(H::Sha512)),
        // Lines 641 to 652: "AES Key Wrap with default initial value using
        // 128-bit key" (192-bit, 256-bit).
        "A128KW" => aes(128, Mode::Kw),
        "A192KW" => aes(192, Mode::Kw),
        "A256KW" => aes(256, Mode::Kw),
        // Lines 653 to 655: "Direct use of a shared symmetric key as the CEK".
        "dir" => NotOne(
            "RFC 7518, section 4.1, lines 653 to 655: the content is encrypted directly under a \
             shared secret; no algorithm is named",
        ),
        // Lines 656 to 660: "Elliptic Curve Diffie-Hellman Ephemeral Static
        // key agreement using Concat KDF". The curve is that of the key in
        // the header, which a name does not carry.
        "ECDH-ES" => One(AlgorithmSpec::new(F::Ecdh).ephemeral()),
        // Lines 661 to 668 and 679 to 682: "ECDH-ES using Concat KDF and CEK
        // wrapped with "A128KW"" (A192KW, A256KW). The key management it
        // names first decides what it is: ECDH-ES (section 4.6, lines 825
        // to 827, "key agreement with Elliptic Curve Diffie-Hellman
        // Ephemeral Static"), whose result wraps the content key (lines 833
        // to 835, "in the Key Agreement with Key Wrapping mode"). The wrap
        // is kept by `jose_key_wrap`.
        "ECDH-ES+A128KW" | "ECDH-ES+A192KW" | "ECDH-ES+A256KW" => {
            One(AlgorithmSpec::new(F::Ecdh).ephemeral())
        }
        // Lines 683 to 691: "Key wrapping with AES GCM using 128-bit key"
        // (192-bit, 256-bit).
        "A128GCMKW" => aes(128, Mode::Gcm),
        "A192GCMKW" => aes(192, Mode::Gcm),
        "A256GCMKW" => aes(256, Mode::Gcm),
        // Lines 692 to 700: "PBES2 with HMAC SHA-256 and "A128KW" wrapping"
        // (SHA-384 and A192KW, SHA-512 and A256KW). Password-based, as its
        // key management names first: section 4.8, lines 1073 to 1076, "by
        // first deriving a key encryption key from a user-supplied password
        // using PBES2 schemes"; lines 1079 to 1081, "HMAC SHA-2 algorithms as
        // the Pseudorandom Function (PRF) for the PBKDF2 key derivation";
        // lines 1088 to 1090, "HMAC SHA-256, HMAC SHA-384, and HMAC SHA-512
        // as the PRF". The wrap is kept by `jose_key_wrap`.
        "PBES2-HS256+A128KW" => pbes2(H::Sha256),
        "PBES2-HS384+A192KW" => pbes2(H::Sha384),
        "PBES2-HS512+A256KW" => pbes2(H::Sha512),
        // Lines 1193 to 1204: "AES_128_CBC_HMAC_SHA_256 authenticated
        // encryption algorithm" (192 with SHA-384, 256 with SHA-512).
        "A128CBC-HS256" => One(AlgorithmSpec::new(F::Aes)
            .bits(128)
            .mode(Mode::CbcHmac)
            .with_digest(H::Sha256)),
        "A192CBC-HS384" => One(AlgorithmSpec::new(F::Aes)
            .bits(192)
            .mode(Mode::CbcHmac)
            .with_digest(H::Sha384)),
        "A256CBC-HS512" => One(AlgorithmSpec::new(F::Aes)
            .bits(256)
            .mode(Mode::CbcHmac)
            .with_digest(H::Sha512)),
        // Lines 1205 to 1207: "AES GCM using 128-bit key" (192-bit, 256-bit).
        "A128GCM" => aes(128, Mode::Gcm),
        "A192GCM" => aes(192, Mode::Gcm),
        "A256GCM" => aes(256, Mode::Gcm),
        _ => return None,
    })
}

/// The AES key wrap that a value of RFC 7518 names after its key management
/// (`ECDH-ES+A128KW`, `PBES2-HS256+A128KW`: `A128KW`), as the table of its
/// section 4.1 writes it (lines 661 to 668, 679 to 682 and 692 to 700), and
/// that the registry of COSE names after its key agreement (`ECDH-ES +
/// A128KW`, "ECDH ES w/ Concat KDF and AES Key Wrap w/ 128-bit key").
/// [`parse`] reads such a value as its key management; the wrap is kept beside
/// it. `None` for any other text.
#[must_use]
pub fn jose_key_wrap(name: &str) -> Option<&'static str> {
    match name.trim() {
        "ECDH-ES+A128KW" | "PBES2-HS256+A128KW" | "ECDH-ES + A128KW" | "ECDH-SS + A128KW" => {
            Some("A128KW")
        }
        "ECDH-ES+A192KW" | "PBES2-HS384+A192KW" | "ECDH-ES + A192KW" | "ECDH-SS + A192KW" => {
            Some("A192KW")
        }
        "ECDH-ES+A256KW" | "PBES2-HS512+A256KW" | "ECDH-ES + A256KW" | "ECDH-SS + A256KW" => {
            Some("A256KW")
        }
        _ => None,
    }
}

/// The RSA signature made over the MD5 hash and the SHA-1 hash together
/// (`MD5_AND_SHA1`), read as a whole: the name the Java runtime gives it,
/// `MD5andSHA1withRSA`, the same with a plus or nothing between the hashes
/// (`MD5+SHA1withRSA`, `MD5SHA1withRSA`), and the name this tool writes,
/// `RSA-PKCS1-1.5-MD5+SHA-1`. Letter case and separators between its words
/// do not count. It is RSA over MD5, as `RSA-MD5` is, with SHA-1 signed as
/// well. `None` for any other name.
fn md5_and_sha1_signature(original: &str) -> Option<AlgorithmSpec> {
    let compact: String = original
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_uppercase())
        .collect();
    matches!(
        compact.as_str(),
        "MD5ANDSHA1WITHRSA" | "MD5SHA1WITHRSA" | "RSAPKCS115MD5SHA1"
    )
    .then(|| {
        let mut spec = AlgorithmSpec::new(F::Rsa);
        spec.rsa_scheme = Some(RsaScheme::Pkcs1v15Signature);
        spec.digest = Some(H::Md5);
        spec.parameter_set = Some(crate::model::MD5_AND_SHA1.to_string());
        spec
    })
}

/// The most names that [`parse`] keeps with what they mean.
const MOST_KEPT: usize = 4096;

thread_local! {
    /// The names that were read lately. A file can hold the same name a
    /// million times, and reading one goes through many tables. A word that is
    /// the name of nothing can be anything, a password too, and is not kept.
    static KEPT: RefCell<HashMap<String, AlgorithmSpec>> = RefCell::new(HashMap::new());
}

/// Read the name of an algorithm. `None` for a name in which no family, no
/// digest and no curve is known.
#[must_use]
pub fn parse(name: &str) -> Option<AlgorithmSpec> {
    let name = short(name)?;
    if let Some(known) = KEPT.with_borrow(|kept| kept.get(name).cloned()) {
        return Some(known);
    }
    let read = read_name(name)?;
    KEPT.with_borrow_mut(|kept| {
        if kept.len() >= MOST_KEPT {
            kept.clear();
        }
        kept.insert(name.to_string(), read.clone());
    });
    Some(read)
}

/// [`parse`] for a name that was not read lately.
fn read_name(name: &str) -> Option<AlgorithmSpec> {
    blake2_with_a_size(name)
        .or_else(|| curve_by_its_number(name))
        .or_else(|| with_a_segment(name))
        .or_else(|| read_whole(name))
        .or_else(|| read_whole(behind_a_label(name)?))
        .or_else(|| read_whole(before_a_standard(name)?))
        .or_else(|| read_whole(&with_the_names_of_sec_2(name)?))
        .or_else(|| on_a_curve_of_several_words(name))
        .or_else(|| super::generators::parse(name))
}

/// How the names of the curves of WTLS (WAP-261-WTLS) and of the groups 3 and
/// 4 of IKE (RFC 2409) begin: in small letters, and as this tool writes them.
const CURVES_OF_SEVERAL_WORDS: [(&str, &str); 2] = [
    ("wap-wsg-idm-ecid-wtls", "wap-wsg-idm-ecid-wtls"),
    ("oakley group ", "Oakley Group "),
];

/// A name with a curve of WTLS or a group of IKE, as this tool writes it
/// (`EC-wap-wsg-idm-ecid-wtls1`, `ECDSA-wap-wsg-idm-ecid-wtls8-SHA-1`,
/// `ECDH-Oakley Group 3`). The name of such a curve holds dashes or spaces
/// itself, so the rest is read with a curve of SEC 2 in its place. `None` for
/// a number that no curve has.
fn on_a_curve_of_several_words(name: &str) -> Option<AlgorithmSpec> {
    const IN_ITS_PLACE: &str = "secp112r1";
    let lower = name.to_ascii_lowercase();
    let (written, (before, behind)) = CURVES_OF_SEVERAL_WORDS
        .iter()
        .find_map(|(start, written)| Some((written, lower.split_once(start)?)))?;
    let digits = behind.bytes().take_while(u8::is_ascii_digit).count();
    let (number, after) = behind.split_at_checked(digits)?;
    let curve = format!("{written}{number}");
    super::strength::named_curve_bits(&curve)?;
    // Lower case of ASCII changes no length.
    let before = name.get(..before.len())?;
    let after = name.get(name.len().checked_sub(after.len())?..)?;
    let apart = |c: Option<char>| c.is_none_or(|c| !c.is_alphanumeric());
    if !apart(before.chars().next_back()) || !apart(after.chars().next()) {
        return None;
    }
    let mut spec = read_whole(&format!("{before}{IN_ITS_PLACE}{after}"))?;
    (spec.parameter_set.as_deref() == Some(IN_ITS_PLACE)).then(|| {
        spec.parameter_set = Some(curve);
        spec
    })
}

/// A name in which a curve over a binary field has the name of NIST
/// (`ECDSA-K-233`, `ECDH_B-571`), with the name of SEC 2 in its place. The
/// two are one curve: FIPS 186-5 and the registry of CycloneDX (`aliases`).
/// `None` for a name without such a curve.
fn with_the_names_of_sec_2(name: &str) -> Option<String> {
    let upper = name.to_ascii_uppercase();
    let (at, text, curve) = registry_curve_names()
        .iter()
        .filter(|curve| curve.name.starts_with(['K', 'B']) && curve.body == "nist")
        .find_map(|curve| {
            let at = upper.find(&curve.name)?;
            let alias = curve
                .aliases
                .iter()
                .find_map(|one| one.strip_prefix("secg/"))?;
            Some((at, curve.name.as_str(), alias))
        })?;
    let (before, after) = (name.get(..at)?, name.get(at.checked_add(text.len())?..)?);
    let apart = |c: Option<char>| c.is_none_or(|c| !c.is_alphanumeric());
    (apart(before.chars().next_back()) && apart(after.chars().next()))
        .then(|| format!("{before}{curve}{after}"))
}

/// BLAKE2 by its kind, `BLAKE2b` or `BLAKE2s`, and by the bits of its digest
/// where they are stated (RFC 7693, section 2.1: up to 64 bytes with BLAKE2b,
/// up to 32 bytes with BLAKE2s). `None` for a size that it does not have.
#[must_use]
pub fn blake2(kind: &str, bits: Option<u32>) -> Option<AlgorithmSpec> {
    let (kind, most) = [("BLAKE2b", 512), ("BLAKE2s", 256)]
        .into_iter()
        .find(|(known, _)| known.eq_ignore_ascii_case(kind))?;
    let mut spec = AlgorithmSpec::new(F::Blake2);
    spec.parameter_set = Some(kind.to_string());
    if let Some(bits) = bits {
        if !(8..=most).contains(&bits) || !bits.is_multiple_of(8) {
            return None;
        }
        spec.key_bits = Some(bits);
        spec.parameter_set = Some(format!("{kind}-{bits}"));
    }
    Some(spec)
}

/// A cipher as Java and Dart ask for it, with the bits that its mode takes at
/// a time: `AES/CFB8/NoPadding`, `AES/CFB-128`. The "Java Security Standard
/// Algorithm Names" say of CFB and OFB that "you may optionally specify the
/// number of bits to be processed at a time by appending this number to the
/// mode name". So it is no size of a key. A segment that has no name here
/// leaves the mode open.
fn with_a_segment(name: &str) -> Option<AlgorithmSpec> {
    let mut parts = name.split('/').map(str::trim);
    let (cipher, mode) = (parts.next()?, parts.next()?.to_ascii_uppercase());
    let mode = ["CFB", "OFB"]
        .into_iter()
        .find_map(|word| Some((word, mode.strip_prefix(word)?)));
    let (mode, segment) = mode?;
    let segment = segment.strip_prefix('-').unwrap_or(segment);
    if segment.is_empty() || !segment.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let segment: u32 = segment.parse().ok()?;
    let alone = read_whole(cipher)?;
    let block = if blocks_of_128_bits(alone.family) {
        128
    } else {
        64
    };
    let mode = match mode {
        "CFB" => Mode::cfb_with(segment, block),
        _ => (segment == block).then_some(Mode::Ofb),
    };
    let Some(mode) = mode else {
        return Some(alone);
    };
    let mut whole = format!("{cipher}/{}", mode.name());
    if let Some(padding) = parts.next() {
        whole.push('/');
        whole.push_str(padding);
    }
    read_whole(&whole)
}

/// A key on a curve that is known by its number only, as this tool writes it
/// (`EC-curve OID 1.2.3.4.5`), so that a stored CBOM is read as it was made.
fn curve_by_its_number(name: &str) -> Option<AlgorithmSpec> {
    let (family, number) = name.split_once("-curve OID ")?;
    let family = match family {
        "EC" => F::Ec,
        "ECDSA" => F::Ecdsa,
        "ECDH" => F::Ecdh,
        _ => return None,
    };
    let arc = |arc: &str| !arc.is_empty() && arc.bytes().all(|byte| byte.is_ascii_digit());
    if !number.contains('.') || !number.split('.').all(arc) {
        return None;
    }
    let mut spec = AlgorithmSpec::new(family);
    spec.parameter_set = Some(format!("curve OID {number}"));
    Some(spec)
}

/// `BLAKE2b-256`, `blake2s_128`: also with a digest that has no entry of its
/// own in [`HashAlg`].
fn blake2_with_a_size(name: &str) -> Option<AlgorithmSpec> {
    let (kind, size) = name.trim().split_at_checked("BLAKE2b".len())?;
    let size = size.strip_prefix(['-', '_']).unwrap_or(size);
    let digits = !size.is_empty() && size.bytes().all(|byte| byte.is_ascii_digit());
    blake2(kind, Some(digits.then(|| size.parse().ok())??))
}

/// The name before the standard that defines it, in brackets (`ML-KEM-768
/// (FIPS 203)`). Only the standard of the algorithm itself is a note about
/// it: any other text in brackets may change what the name means
/// (`ML-KEM-768 (broken)`, `ML-KEM-768 (FIPS 204)`), and the name is not
/// read.
fn before_a_standard(name: &str) -> Option<&str> {
    let (before, note) = name.trim().strip_suffix(')')?.rsplit_once('(')?;
    let before = before.trim_end();
    says_the_same(note, &read_whole(before)?).then_some(before)
}

/// Whether a note names the standard that defines an algorithm, or the field
/// that Diffie-Hellman over a prime works in.
fn says_the_same(note: &str, spec: &AlgorithmSpec) -> bool {
    let note = note.trim().to_ascii_uppercase();
    let note = note.strip_prefix("NIST ").unwrap_or(&note);
    if spec.family == F::Dh && matches!(note, "FINITE FIELD" | "FINITE-FIELD") {
        return true;
    }
    let Some((series, number)) = ["FIPS", "SP", "RFC"]
        .iter()
        .find_map(|series| Some((*series, note.strip_prefix(series)?)))
    else {
        return false;
    };
    let number = number.trim_start_matches([' ', '-']);
    let number = match series {
        "FIPS" => number.strip_prefix("PUB ").unwrap_or(number),
        _ => number,
    };
    // The revision of a publication (`SP 800-56A Rev. 3`).
    let (number, revision) = number.trim().split_once(' ').unwrap_or((number.trim(), ""));
    let revision = revision
        .trim_start_matches("REVISION")
        .trim_start_matches("REV")
        .trim_start_matches(['.', ' ']);
    if !revision.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let modes: &[Mode] = match (series, number) {
        ("SP", "800-38A") => &[
            Mode::Ecb,
            Mode::Cbc,
            Mode::Cts,
            Mode::Cfb,
            Mode::Cfb1,
            Mode::Cfb8,
            Mode::Ofb,
            Mode::Ctr,
        ],
        ("SP", "800-38C") | ("RFC", "3610") => &[Mode::Ccm],
        ("SP", "800-38D") => &[Mode::Gcm],
        ("SP", "800-38E") => &[Mode::Xts],
        ("SP", "800-38F") => &[Mode::Kw, Mode::Kwp],
        ("RFC", "3394") => &[Mode::Kw],
        ("RFC", "5649") => &[Mode::Kwp],
        _ => &[],
    };
    if spec.mode.is_some_and(|mode| modes.contains(&mode)) {
        return true;
    }
    let families: &[F] = match (series, number) {
        ("FIPS", "46-3") => &[F::Des, F::TripleDes],
        ("FIPS", "180-2" | "180-3" | "180-4") => &[F::Sha1, F::Sha2],
        ("FIPS", "186-2" | "186-3" | "186-4") => &[F::Rsa, F::Dsa, F::Ecdsa],
        ("FIPS", "186-5") => &[F::Rsa, F::Ecdsa, F::EdDsa],
        ("FIPS", "197") => &[F::Aes],
        ("FIPS", "198" | "198-1") | ("RFC", "2104") => &[F::Hmac],
        ("FIPS", "202") => &[F::Sha3, F::Shake],
        ("FIPS", "203") => &[F::MlKem],
        ("FIPS", "204") => &[F::MlDsa],
        ("FIPS", "205") => &[F::SlhDsa],
        ("SP", "800-38B") | ("RFC", "4493") => &[F::Cmac],
        ("SP", "800-38D") => &[F::Gmac],
        ("SP", "800-56A") => &[F::Dh, F::Ecdh],
        ("SP", "800-56B") | ("RFC", "2437" | "3447" | "8017") => &[F::Rsa],
        ("SP", "800-67") => &[F::TripleDes],
        ("SP", "800-132") | ("RFC", "2898" | "8018") => &[F::Pbkdf2],
        ("SP", "800-208") => &[F::Lms, F::Xmss],
        ("RFC", "1321") => &[F::Md5],
        ("RFC", "2144") => &[F::Cast5],
        ("RFC", "2612") => &[F::Cast6],
        ("RFC", "2040") => &[F::Rc5],
        ("RFC", "5830") => &[F::Gost28147],
        ("RFC", "7801") => &[F::Kuznyechik],
        ("RFC", "8891") => &[F::Magma],
        ("FIPS", "185") => &[F::Skipjack],
        ("RFC", "2268") => &[F::Rc2],
        ("RFC", "3713") => &[F::Camellia],
        ("RFC", "4269") => &[F::Seed],
        ("RFC", "5794") => &[F::Aria],
        ("RFC", "5869") => &[F::Hkdf],
        ("RFC", "7539" | "8439") => &[F::ChaCha20, F::Poly1305],
        ("RFC", "7693") => &[F::Blake2],
        ("RFC", "7748") => &[F::Xdh],
        ("RFC", "7914") => &[F::Scrypt],
        ("RFC", "8032") => &[F::EdDsa],
        ("RFC", "8391") => &[F::Xmss],
        ("RFC", "8554") => &[F::Lms],
        ("RFC", "9106") => &[F::Argon2],
        _ => &[],
    };
    families.contains(&spec.family)
}

/// [`parse`] for a name as it stands: by the official list that holds it,
/// else as a group of IKE by its number, else by its words.
fn read_whole(name: &str) -> Option<AlgorithmSpec> {
    if let Some(same) = registered::same_as(&plain(name)) {
        return parse_words(same);
    }
    numbered_group(&normalise(name)).or_else(|| parse_words(name))
}

/// Whether a name states the propagating CBC of Kerberos 4, a mode that this
/// tool does not hold.
pub(crate) fn says_pcbc(name: &str) -> bool {
    name.to_ascii_uppercase().contains("PCBC")
}

/// What stands behind the label of a library, or the name for a mechanism of
/// PKCS #11 that stands without its label. It is asked
/// for only where the name is not read as it stands.
fn behind_a_label(name: &str) -> Option<&str> {
    // `AES-CFB64` names a mode that has no name here, and is not read as `AES`.
    let is_whole = |listed: &&str| *listed != "AES" || !name.to_ascii_uppercase().contains("CFB64");
    registered::without_label(name).or_else(|| registered::mechanism(name).filter(is_whole))
}

/// The text by whose words [`parse`] reads a name: the name that stands
/// beside an official one, what stands behind a label, else the name.
fn said_by(name: &str) -> &str {
    if let Some(same) = registered::same_as(name) {
        return same;
    }
    match behind_a_label(name) {
        Some(behind) if read_whole(name).is_none() => registered::same_as(behind).unwrap_or(behind),
        _ if read_whole(name).is_none() => before_a_standard(name).unwrap_or(name),
        _ => name,
    }
}

/// [`parse`] for a name and for a run of words of a longer name, where a
/// number behind DH alone says nothing (`DH-2-1024`).
fn parse_words(name: &str) -> Option<AlgorithmSpec> {
    let original = short(name)?;
    let plain = plain(original);
    let original = plain.as_str();
    if let Some(spec) = name_read_as_a_whole(original) {
        return Some(spec);
    }
    // A pattern that stands for every name with this beginning
    // (`ecdsa-sha2-*`): read only where all of them are broken by a quantum
    // computer.
    if let Some(all) = original.strip_suffix("-*") {
        return whole_protocol_name(original)
            .or_else(|| parse_words(all).filter(|spec| spec.class() == Class::ClassicalPublicKey));
    }
    // RSA-OAEP means SHA-1 in a field of JOSE alone (RFC 7518, section 4.3),
    // and its reader has the table (`readers::jose`). Anywhere else, in a
    // document or beside the `hash` of Web Crypto, the same letters name the
    // padding and no hash.
    if original == "RSA-OAEP" {
        return Some(AlgorithmSpec::new(F::Rsa).scheme(RsaScheme::Oaep));
    }
    // A value of the tables of RFC 7518 is read as a whole, or not at all.
    match jose_value(original) {
        Some(JoseValue::One(spec)) => return Some(spec),
        Some(JoseValue::NotOne(_)) => return None,
        None => {}
    }
    // The name of a TLS cipher suite is several algorithms, not one: it is
    // taken apart where a protocol lists it, and is no algorithm by itself.
    if tls_names::is_suite_name(original) {
        return None;
    }
    if let Some(spec) = md5_and_sha1_signature(original) {
        return Some(spec);
    }
    // A parameter set of XMSS or XMSS^MT, by its registered name.
    if let Some(set) = xmss_set(original) {
        return Some(AlgorithmSpec::new(F::Xmss).set(set));
    }
    // A parameter set of LMS, by its registered name (`LMS_SHA256_M24_H10`),
    // as this tool writes it.
    if let Some(set) = super::iana::lms_name(original) {
        return Some(AlgorithmSpec::new(F::Lms).set(set));
    }
    // CBC-MAC with 3DES, by the name that this tool writes and by the class of
    // .NET. It encrypts nothing.
    if ["3DES-CBC-MAC", "MACTripleDES"]
        .iter()
        .any(|name| name.eq_ignore_ascii_case(original))
    {
        return Some(AlgorithmSpec::new(F::TripleDes).mode(Mode::CbcMac));
    }
    if let Some(spec) = dhkem(original) {
        return Some(spec);
    }
    // A post-quantum scheme with the numbers of its set (`FrodoKEM-976-AES`,
    // `mceliece460896f`).
    if let Some(spec) = super::pq_names::with_a_set(original) {
        return Some(spec);
    }
    let upper = normalise(original);
    let odd = unread_character(original).is_some();
    if odd || rijndael_of_a_size(&upper) {
        return whole_protocol_name(original).filter(|_| odd);
    }
    if let Some(spec) = numbered_group(&upper).filter(|_| upper.contains("GROUP")) {
        return Some(spec);
    }
    // A name of SLH-DSA or SPHINCS+ is read by its own way, or not at all:
    // the rest of it is not put together into another algorithm.
    if upper.contains("SLHDSA") || upper.contains("SPHINCS") {
        return stateless_hash_signature(&upper);
    }
    let cut = words_as_written(&upper);
    let words = resolve(cut.iter().map(|(_, word)| *word).collect());
    if says_a_piece_twice(&upper, &cut, &words) {
        return whole_protocol_name(original);
    }
    // A curve held only by its name (`EC-secp112r1`, `ECDSA-secp160r1-SHA-1`,
    // as this tool writes them) is the parameter set of the algorithm on
    // curves. Two such curves in one name: the name is not read.
    match words.iter().filter(|word| **word == W::NamedCurve).count() {
        0 => {}
        1 => {
            let curve = upper
                .split(|c: char| !c.is_ascii_alphanumeric())
                .find_map(named_curve);
            return assemble(&words, &upper, original).and_then(|mut spec| {
                let on_curves = matches!(spec.family, F::Ec | F::Ecdsa | F::Ecdh | F::Ecies);
                (on_curves && spec.curve.is_none() && spec.parameter_set.is_none()).then(|| {
                    spec.parameter_set = curve;
                    spec
                })
            });
        }
        _ => return None,
    }
    assemble(&words, &upper, original).or_else(|| whole_protocol_name(original))
}

/// A name that is an identifier of a protocol, which the tables of TLS and
/// SSH hold in full.
fn whole_protocol_name(name: &str) -> Option<AlgorithmSpec> {
    tls_names::group(name)
        .or_else(|| tls_names::signature_scheme(name))
        .or_else(|| ssh_names::key_algorithm(name))
        .or_else(|| ssh_names::kex(name))
        .or_else(|| ssh_names::cipher(name))
        .or_else(|| ssh_names::mac(name))
}

/// Names that are read as they stand, never by their words.
///
/// - The names this tool writes for a key agreement without a group or curve
///   of its own (the group exchange of SSH, where the two sides agree on a
///   group, SRP, ECCPWD and ECMQV), for a key agreement on a group that only
///   the registry of TLS names (`ECDHE-GC256A`), for a key on the curve BLS12-381 and for the content
///   encryption of JOSE, so that its own documents read back.
/// - The two key exchange methods of SSH that encrypt with RSA. RFC 4432,
///   section 5, line 187: "The "rsa1024-sha1" method specifies RSA key
///   exchange as described above"; section 6, line 196, says the same of
///   "rsa2048-sha256"; line 130: "The encryption is performed according to the
///   RSAES-OAEP scheme". By their words they would be signatures. Only the
///   registered spelling counts.
/// - The key types of SSH with a certificate (RFC 6187), whose letters behind
///   `x509v3-` are those of a key type, and once those of a key exchange.
fn name_read_as_a_whole(name: &str) -> Option<AlgorithmSpec> {
    let group_exchange = AlgorithmSpec::new(F::Dh).set("group-exchange");
    if let Some(group) = super::modp::in_a_name(name) {
        return Some(group);
    }
    // The group alone, as `ffdhe3072`: `modp3072` (RFC 3526).
    if let Some(group) = super::modp::group(&name.to_ascii_lowercase()) {
        return Some(group);
    }
    // "Three Variants of Ciphertext Stealing for CBC Mode" are the addendum to
    // NIST SP 800-38A. The entry has one name for them, as OpenSSL.
    let stealing = name.rsplit_once(['-', '_']).filter(|(_, form)| {
        ["CS1", "CS2", "CS3"]
            .iter()
            .any(|known| known.eq_ignore_ascii_case(form))
    });
    if let Some((cipher, _)) = stealing {
        let upper = cipher.to_ascii_uppercase();
        let ends_so = upper.ends_with("-CBC") || upper.ends_with("_CBC");
        return parse(cipher)
            .filter(|spec| ends_so && spec.mode == Some(Mode::Cbc))
            .map(|spec| spec.mode(Mode::Cts));
    }
    // The letters `ffdhe` belong to the name of the group: parameters in a
    // file (`FFDH-ffdhe3072`) say nothing of a key for each connection.
    if let Some(size) = name.strip_prefix("FFDH-ffdhe") {
        let set = ffdhe_group(&format!("FFDHE{size}"))?;
        let bits = size.parse().ok()?;
        return Some(AlgorithmSpec::new(F::Dh).bits(bits).set(set));
    }
    Some(match name {
        "FFDHE-group-exchange" => group_exchange.ephemeral(),
        "FFDH-group-exchange" => group_exchange,
        "FFDH-SRP" => AlgorithmSpec::new(F::Dh).set("SRP"),
        "ECDH-ECMQV" => AlgorithmSpec::new(F::Ecdh).set("ECMQV"),
        "ECDH-ECCPWD" => AlgorithmSpec::new(F::Ecdh).set("ECCPWD"),
        "EC-BLS12-381" => AlgorithmSpec::new(F::Ec).set("BLS12-381"),
        // The ciphers of GSM: a slash cuts every other name.
        "A5/1" | "a5/1" => AlgorithmSpec::new(F::A51),
        "A5/2" | "a5/2" => AlgorithmSpec::new(F::A52),
        // With the rounds for each word and those at the end.
        "SipHash-2-4" | "siphash-2-4" | "siphash24" | "SipHash24" => {
            AlgorithmSpec::new(F::SipHash).set("SipHash-2-4")
        }
        "SipHash-1-3" | "siphash-1-3" | "siphash13" | "SipHash13" => {
            AlgorithmSpec::new(F::SipHash).set("SipHash-1-3")
        }
        "SipHash-4-8" | "siphash-4-8" | "siphash48" | "SipHash48" => {
            AlgorithmSpec::new(F::SipHash).set("SipHash-4-8")
        }
        // The content encryption of RFC 7518, section 5.2 (`A128CBC-HS256`),
        // as this tool writes it.
        "AES-128-CBC-HMAC" | "AES-192-CBC-HMAC" | "AES-256-CBC-HMAC" => {
            let bits = name.get(4..7)?.parse().ok()?;
            AlgorithmSpec::new(F::Aes).bits(bits).mode(Mode::CbcHmac)
        }
        // With the hash of its HMAC, and the ciphers of Kerberos.
        _ if name.starts_with("AES-") && name.contains("-HMAC-") => return aes_with_an_hmac(name),
        _ if name.starts_with("ECDHE-") => {
            let group = name.strip_prefix("ECDHE-")?;
            if !super::iana::tls_groups().any(|(_, registered, _)| registered == group) {
                return None;
            }
            super::tls_names::group(group).filter(|spec| spec.name() == name)?
        }
        "rsa1024-sha1" | "rsa2048-sha256" => return ssh_names::kex(name),
        _ if name.starts_with("x509v3-") && !name.contains('@') => {
            return ssh_names::key_algorithm(name)
        }
        _ => return key_on_an_unnamed_curve(name),
    })
}

/// AES in CBC with an HMAC, as this tool writes it: `AES-256-CBC-HMAC-SHA-512`
/// (RFC 7518, section 5.2), and `AES-256-CTS-HMAC-SHA-1` with ciphertext
/// stealing (RFC 3962, RFC 8009). The hash is all that may stand behind it.
fn aes_with_an_hmac(name: &str) -> Option<AlgorithmSpec> {
    let (cipher, code) = name.split_once("-HMAC-")?;
    let bare = |text: &str| text.to_ascii_uppercase().replace('-', "");
    let hash = digest(code).filter(|hash| bare(hash.name()) == bare(code))?;
    let (aes, mode) = match cipher.rsplit_once('-')? {
        (aes, "CBC") => (aes, Mode::CbcHmac),
        (aes, "CTS") => (aes, Mode::Cts),
        _ => return None,
    };
    let mut spec = AlgorithmSpec::new(F::Aes).mode(mode).with_digest(hash);
    spec.key_bits = match aes {
        "AES" => None,
        "AES-128" => Some(128),
        "AES-192" => Some(192),
        "AES-256" => Some(256),
        _ => return None,
    };
    Some(spec)
}

/// A key on a curve without a name, as this tool writes it: with the object
/// identifier of the curve (`EC-curve OID 1.2.3`), or with a note that the
/// parameters of the curve stand in the key.
fn key_on_an_unnamed_curve(name: &str) -> Option<AlgorithmSpec> {
    let (family, curve) = name.split_once('-')?;
    let family = match family {
        "EC" => F::Ec,
        "ECDSA" => F::Ecdsa,
        "ECDH" => F::Ecdh,
        _ => return None,
    };
    let digits = |arc: &str| !arc.is_empty() && arc.bytes().all(|b| b.is_ascii_digit());
    let known = match curve.strip_prefix("curve OID ") {
        Some(oid) => oid.contains('.') && oid.split('.').all(digits),
        None => curve == "explicit curve parameters",
    };
    known.then(|| AlgorithmSpec::new(family).set(curve.to_string()))
}

/// Why `RIJNDAEL-256` is not read.
const RIJNDAEL_BLOCK: &str = "the number beside Rijndael may be the size of its block, and only \
                              Rijndael with a block of 128 bits is AES";

/// How the entries of Rijndael with another block than that of AES begin,
/// where a program says so itself.
pub(crate) const RIJNDAEL_WITH_A_BLOCK: &str = "Rijndael with a block";

/// Why it is not AES.
const NOT_THE_BLOCK_OF_AES: &str = "only Rijndael with a block of 128 bits is AES (FIPS 197)";

/// Whether a name writes Rijndael with a size other than 128. FIPS 197
/// (section 1): "The block size ... is 128 bits in each case. Rijndael
/// supports additional block sizes and key lengths that are not adopted in
/// this Standard." Some libraries write the size of the block there
/// (`rijndael-256` of mcrypt), others the size of the key.
fn rijndael_of_a_size(upper: &str) -> bool {
    upper.contains("RIJNDAEL")
        && words(upper)
            .iter()
            .any(|word| matches!(word, W::Number(n) if *n != 128))
}

/// The KEM of HPKE by its five registered names, such as
/// `DHKEM(P-256, HKDF-SHA256)`: key agreement on the curve that the name
/// gives. Separators between its words do not count.
fn dhkem(name: &str) -> Option<AlgorithmSpec> {
    let compact: String = name
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_uppercase())
        .collect();
    let on = |curve| AlgorithmSpec::new(F::Ecdh).on(curve).ephemeral();
    Some(match compact.as_str() {
        "DHKEMP256HKDFSHA256" => on(Curve::P256),
        "DHKEMP384HKDFSHA384" => on(Curve::P384),
        "DHKEMP521HKDFSHA512" => on(Curve::P521),
        "DHKEMX25519HKDFSHA256" => AlgorithmSpec::new(F::Xdh).on(Curve::Curve25519),
        "DHKEMX448HKDFSHA512" => AlgorithmSpec::new(F::Xdh).on(Curve::Curve448),
        _ => return None,
    })
}

/// A key exchange group of IKE named by its number, and nothing else in the
/// name: `DH14`, `DH-19`, `DH Group 14`, `dh_group_31`. The registry of
/// IKEv2 (`data/iana/ikev2-ke.csv`, "Transform Type 4") says what a number
/// stands for: 2 is the "1024-bit MODP Group", 19 the "256-bit random ECP
/// group", 31 is Curve25519. Only its classical groups are read. Group 1 is
/// not: it has 768 bits in IKE and 1024 bits in SSH (RFC 4253, section 8.1).
/// In a longer name a number behind DH is read only where the word GROUP
/// stands with it (`parse_words`).
fn numbered_group(upper: &str) -> Option<AlgorithmSpec> {
    let separators = |c: char| matches!(c, ' ' | '-' | '_');
    let rest = upper.strip_prefix("DH")?;
    let (fresh, rest) = match rest.strip_prefix('E') {
        Some(rest) => (true, rest),
        None => (false, rest),
    };
    let rest = rest.trim_start_matches(separators);
    let digits = rest
        .strip_prefix("GROUP")
        .unwrap_or(rest)
        .trim_start_matches(separators);
    let plain = !digits.is_empty() && digits.len() <= 2 && !digits.starts_with('0');
    let number = digits
        .parse::<u32>()
        .ok()
        .filter(|number| plain && *number != 1)?;
    let mut spec = crate::readers::ipsec::numbered_group(number)?;
    if !matches!(spec.class(), Class::ClassicalPublicKey) {
        return None;
    }
    spec.ephemeral = fresh;
    Some(spec)
}

/// Why a name is not read, where its words say so: a word that says how an
/// algorithm is used (PSS, OAEP, PKCS1 and MGF1 of RSA; a mode or PBE of a
/// cipher) in a name that names no algorithm it belongs to; else the words
/// that have no place beside the algorithm the name is about (`X25519-RC4`:
/// the word RC4). `None` for a name that is read, and for a name with a
/// piece that is no word, outside what is read of it.
#[must_use]
pub fn why_not_read(name: &str) -> Option<String> {
    let name = short(name)?;
    if let Some(JoseValue::NotOne(why)) = jose_value(name) {
        return Some(why.to_string());
    }
    if parse(name).is_some() {
        return None;
    }
    // A name where a TLS cipher suite stands that the suite reader does not
    // read in full: why (`tls_names::suite_name`).
    if let Some(tls_names::SuiteName::NotRead(why, _)) = tls_names::suite_name(name) {
        return Some(why);
    }
    if let Some(c) = unread_character(&plain(name)) {
        let shown = if c.is_ascii_graphic() || c.is_alphabetic() {
            c.to_string()
        } else {
            format!("U+{:04X}", u32::from(c))
        };
        return Some(format!("the character {shown} could not be placed"));
    }
    if name.starts_with(RIJNDAEL_WITH_A_BLOCK) {
        return Some(NOT_THE_BLOCK_OF_AES.to_string());
    }
    let upper = normalise(name);
    if rijndael_of_a_size(&upper) {
        return Some(RIJNDAEL_BLOCK.to_string());
    }
    let cut = words_as_written(&upper);
    if cut.iter().any(|(_, word)| *word == W::Unknown) {
        return not_placed(&upper);
    }
    let rsa = cut
        .iter()
        .any(|(_, word)| matches!(word, W::Family(F::Rsa) | W::Signing | W::Encrypting));
    let cipher = cut.iter().any(|(_, word)| match word {
        W::Family(family) | W::Ephemeral(family) => is_cipher(*family),
        W::Variant(_) => true,
        _ => false,
    });
    let mut unplaced: Vec<&str> = Vec::new();
    for (text, word) in &cut {
        let has_no_place = match word {
            W::Oaep | W::Pss | W::Pkcs1 | W::Mgf1 => !rsa,
            W::Mode(_) | W::PasswordBased => !cipher && !rsa,
            _ => false,
        };
        if has_no_place && !unplaced.contains(text) {
            unplaced.push(text);
        }
    }
    match unplaced.as_slice() {
        [] => not_placed(&upper),
        [one] => Some(format!(
            "the word {one} could not be placed: the name names no algorithm it belongs to"
        )),
        [rest @ .., last] => Some(format!(
            "the words {} and {last} could not be placed: the name names no algorithm they \
             belong to",
            rest.join(", ")
        )),
    }
}

/// The most words one run of a name that is not read is made of.
const MAX_RUN: usize = 8;

/// The numbers that mark DES as triple DES: the number of its keys (two or
/// three: PKCS #11 writes `CKK_DES2` beside `CKK_DES3` and
/// `CKM_PBE_SHA1_DES2_EDE_CBC` beside `CKM_PBE_SHA1_DES3_EDE_CBC`), the size
/// of its key with two keys or three (112, 168), and its key material in bits:
/// RFC 2246, line 3446, gives `3DES_EDE_CBC` 24 bytes of key material and 168
/// effective key bits, and line 3707 writes `TLS_DES_192_EDE3_CBC_WITH_MD5`.
/// Single DES has 8 bytes (line 3445, `TLS_DES_64_CBC_WITH_MD5`), so 64 marks
/// nothing. Two-key and three-key triple DES have one status today: SP
/// 800-131A Rev. 2, Table 1, lines 592 to 603, "Two-key TDEA Encryption
/// Disallowed", "Two-key TDEA Decryption Legacy use", "Three-key TDEA
/// Encryption ... Disallowed after 2023", "Three-key TDEA Decryption Legacy
/// use".
const TRIPLE_DES_NUMBERS: [u32; 5] = [2, 3, 112, 168, 192];

/// Whether a name is one that a table reads as a whole and whose scheme of
/// RSA the table states: a value of RFC 7518 (`RS256`), a TLS signature
/// scheme, an SSH key algorithm (`ssh-rsa`), or the signature over MD5 and
/// SHA-1 together.
fn scheme_of_a_table(name: &str) -> bool {
    jose_value(name).is_some()
        || md5_and_sha1_signature(name).is_some()
        || tls_names::signature_scheme(name).is_some()
        || ssh_names::key_algorithm(name).is_some()
}

/// Whether a name, in capitals, writes PKCS #1 or the word PKCS of PKCS #11
/// (`RSA-PKCS1-1.5`, `PKCS#1`, `CKM_SHA256_RSA_PKCS`). PKCS #11 or PKCS #12
/// written as one word (`PKCS11`, `PKCS12`) is not PKCS #1.
fn writes_pkcs(upper: &str) -> bool {
    upper
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter_map(|piece| piece.strip_prefix("PKCS"))
        .any(|rest| {
            rest.is_empty()
                || rest
                    .strip_prefix('1')
                    .is_some_and(|after| !after.starts_with(|c: char| c.is_ascii_digit()))
        })
}

/// Whether a name, in capitals and cut into words, marks triple DES
/// anywhere, also away from the word DES: the word TRIPLE, alone or inside
/// another word (`TRIPLE_DES`, `KeyTripleDES`); two keys or three, with or
/// without a separator before KEY (`3KEY`, `2_KEY`, `THREE_KEY`, `TWOKEY`);
/// a word of triple DES (`3DES`, `EDE`, `TDEA`); a number of
/// `TRIPLE_DES_NUMBERS` right after the word DES (`DES3`, `DES-168`); or
/// two or three right before it, written apart (`3_DES`). A number that
/// ends another word is none (`P-192-DES`, `SSL2_DES`), nor is the size of a
/// hash or a curve written apart from its stem (`SHA-3-DES`).
fn marks_triple_des(upper: &str, cut: &[(&str, Word)]) -> bool {
    let pieces: Vec<&str> = upper
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|piece| !piece.is_empty())
        .collect();
    let count = |text: &str| matches!(text, "2" | "3" | "TWO" | "THREE");
    let key = |text: &str| matches!(text, "KEY" | "KEYS");
    let keys = pieces.iter().any(|piece| {
        ["2", "3", "TWO", "THREE"]
            .iter()
            .any(|written| piece.strip_prefix(written).is_some_and(key))
    }) || pieces
        .windows(2)
        .any(|pair| matches!(pair, [written, next] if count(written) && key(next)));
    let spans = spans(upper, cut);
    // A word that starts a piece of the name: nothing but a separator, or
    // nothing at all, stands before it.
    let apart = |at: usize| {
        spans.get(at).copied().flatten().is_some_and(|(from, _)| {
            from.checked_sub(1)
                .and_then(|before| upper.as_bytes().get(before))
                .is_none_or(|before| !before.is_ascii_alphanumeric())
        })
    };
    upper.contains("TRIPLE")
        || keys
        || cut.iter().enumerate().any(|(at, (_, word))| match word {
            W::Family(F::TripleDes) => true,
            W::Family(F::Des) => {
                let after = matches!(
                    cut.get(at.saturating_add(1)),
                    Some((_, W::Number(n))) if TRIPLE_DES_NUMBERS.contains(n)
                );
                let before = at.checked_sub(1).is_some_and(|number| {
                    matches!(cut.get(number), Some((_, W::Number(2 | 3))))
                        && apart(number)
                        && !number.checked_sub(1).is_some_and(|stem| {
                            matches!(cut.get(stem), Some((_, W::Stem(_) | W::CurveP)))
                        })
                });
                after || before
            }
            _ => false,
        })
}

/// The smallest number that is read as the key size of RSA, DSA, DH or
/// ElGamal, in a name or in a field. A smaller one is a group number, a
/// version or a count, never a modulus (`dh19`, `DH-19`, `RSA-7`,
/// `0-RSA-512`, `512DH1`): it says nothing of a key.
pub const MIN_KEY_BITS: u32 = 128;
/// The key of DES as it is stored: 56 bits and 8 parity bits (FIPS 46-3).
const DES_WITH_PARITY: u32 = 64;

/// One run of words of a name that is read on its own: the first word, the
/// word after the last, and the algorithm.
type Run = (usize, usize, AlgorithmSpec);

/// A name that is not read as a whole, cut into runs of words that are read
/// on their own (`Falcon-512-MD5`: `Falcon-512` and `MD5`), from the left,
/// each run as long as it can be. A word that starts no such run belongs to
/// no run. The words as cut, and the runs.
///
/// With `about` the runs end at the first word outside of them that this
/// module does not know: such a name is about no run (`run_about`), whatever
/// comes behind. `read` reads one run: [`read_run`].
fn runs(
    upper: &str,
    about: bool,
    read: impl Fn(&str) -> Option<AlgorithmSpec>,
) -> (Vec<(&str, Word)>, Vec<Run>) {
    let cut = words_as_written(upper);
    // Where a character is not read, all the words together are not yet the
    // whole name.
    let odd = unread_character(upper).is_some();
    let mut found = Vec::new();
    let mut start = 0;
    while start < cut.len() {
        let last = cut.len().min(start.saturating_add(MAX_RUN));
        let longest = (start.saturating_add(1)..=last)
            .rev()
            // The whole name is the name that is not read.
            .filter(|end| odd || !(start == 0 && *end == cut.len()))
            // A word that its neighbour makes no word in the whole name is
            // none in a run either (`CAST6`: the word CAST is not CAST5).
            .filter(|end| {
                cut.get(start..*end)
                    .is_some_and(|run| !run.iter().any(unknown_by_its_neighbour))
            })
            .find_map(|end| {
                let text: Vec<&str> = cut.get(start..end)?.iter().map(|(text, _)| *text).collect();
                read(&text.join("-")).map(|spec| (end, spec))
            });
        match longest {
            Some((end, spec)) => {
                found.push((start, end, spec));
                start = end;
            }
            None if about && matches!(cut.get(start), Some((_, W::Unknown))) => break,
            None => start = start.saturating_add(1),
        }
    }
    (cut, found)
}

/// How many runs are remembered.
const MOST_RUNS: usize = 4096;

/// [`parse_words`] for a run of words of a name that is not read. A name is
/// asked about several times, and the names of one file have words in common,
/// so the answers are kept.
fn read_run(text: &str) -> Option<AlgorithmSpec> {
    thread_local! {
        static KNOWN: RefCell<HashMap<String, Option<AlgorithmSpec>>> =
            RefCell::new(HashMap::new());
    }
    if let Some(known) = KNOWN.with_borrow(|known| known.get(text).cloned()) {
        return known;
    }
    let read = parse_words(text);
    KNOWN.with_borrow_mut(|known| {
        if known.len() >= MOST_RUNS {
            known.clear();
        }
        known.insert(text.to_string(), read.clone());
    });
    read
}

/// Whether a word is no word in the whole name although its text alone is
/// one (`CAST` before a number other than 128, `P256` behind SM2). A piece that is no word on
/// its own (`128s` of SLH-DSA, which its own reader reads) is not such a
/// word.
fn unknown_by_its_neighbour((text, word): &(&str, Word)) -> bool {
    *word == W::Unknown
        && (*text == "P256" || longest(text).is_some_and(|(len, _)| len == text.len()))
}

/// The run a name is about: the first whose algorithm is not a hash, else
/// the first. `None` where a word outside the runs is one this module does
/// not know: it could change what the name is about.
fn run_about<'a>(cut: &[(&str, Word)], found: &'a [Run]) -> Option<&'a Run> {
    let outside_unknown = cut.iter().enumerate().any(|(at, (_, word))| {
        *word == W::Unknown
            && !found
                .iter()
                .any(|(start, end, _)| (*start..*end).contains(&at))
    });
    if outside_unknown {
        return None;
    }
    found
        .iter()
        .find(|(_, _, spec)| spec.class() != Class::Hash)
        .or_else(|| found.first())
}

/// What a name that is not read as a whole still says for certain: each
/// run of its words that stand next to each other, that this module reads
/// and that lies inside no longer such run (`parts`). Empty for a name that
/// is read. The assessment keeps what each says against the name, and
/// nothing better: its weaknesses, a status of not approved or legacy use
/// only, and the class "vulnerable".
#[must_use]
pub fn pieces(name: &str) -> Pieces {
    let Some(name) = short(name) else {
        return Pieces::default();
    };
    // A name that is read, or a value of RFC 7518 that is read as a whole.
    if parse(name).is_some() || jose_value(name).is_some() {
        return Pieces::default();
    }
    let upper = normalise(name);
    let cut = words_as_written(&upper);
    // A CAST cipher that is neither CAST5 nor CAST6 (`CAST-40`) is a block
    // cipher this module does not know. A mode beside it keeps its place, so
    // that the weakness of the mode stays.
    let unknown_block_cipher = cut
        .iter()
        .any(|(text, word)| *text == "CAST" && *word == W::Unknown);
    let modes = if unknown_block_cipher {
        let (_, found) = runs(&upper, false, read_run);
        cut.iter()
            .enumerate()
            .filter(|(at, _)| {
                !found
                    .iter()
                    .any(|(start, end, _)| (*start..*end).contains(at))
            })
            .filter_map(|(_, (_, word))| match word {
                W::Mode(mode) => Some(*mode),
                _ => None,
            })
            .collect()
    } else {
        Vec::new()
    };
    // Where a mark of triple DES stands anywhere in the name, no run is
    // single DES: a run of DES is triple DES (`TRIPLE_DES`,
    // `..._AND_3KEY_TRIPLE_DES_CBC`). A size of single DES has no place in
    // it.
    let triple = marks_triple_des(&upper, &cut);
    let mut named: Vec<AlgorithmSpec> = Vec::new();
    for mut spec in parts(name, &upper, &cut, read_run) {
        if triple && spec.family == F::Des {
            spec.family = F::TripleDes;
            spec.key_bits = None;
        }
        if !named.contains(&spec) {
            named.push(spec);
        }
    }
    // The generator on a curve is no key on that curve.
    if let Some(generator) = super::generators::dual_ec_in(name) {
        named.retain(|spec| spec.family != F::Ec);
        named.push(generator);
    }
    // A word that is not read in full but starts with the name of a
    // post-quantum family (`FALCONPADDED512`) is kept as that family, only
    // to tell that the name may combine a post-quantum and a classical
    // algorithm; it is no reading.
    let mut post_quantum: Vec<Family> = Vec::new();
    for (text, word) in &cut {
        if *word != W::Unknown {
            continue;
        }
        if let Some((_, W::Family(family))) = longest(text) {
            let safe = matches!(
                AlgorithmSpec::new(family).class(),
                Class::PostQuantum | Class::PostQuantumOther | Class::StatefulHashSignature
            );
            if safe && !post_quantum.contains(&family) {
                post_quantum.push(family);
            }
        }
    }
    Pieces {
        named,
        contradicted: None,
        fields: Vec::new(),
        modes,
        post_quantum,
    }
}

/// The runs of neighbours of a name that is not read: each run of words
/// that stand next to each other in the name as written, that this module
/// reads as a name and that lies inside no longer such run, each read as a
/// whole name is. `RSA-CBC-MD5` gives RSA and MD5, never RSA-MD5: no word
/// is read together with a word across another one. `DES-EDE3-CFB1` gives
/// DES-EDE3-CFB1, and not DES, which lies inside it. Longer runs come first;
/// a reading is given once. A run is at most `MAX_RUN` words long and never
/// the whole name. A run starts at a number only where the number is the
/// first word of the name and its family follows it (`run_starts`). A run
/// is read as it is written, so that a name
/// of a protocol table stays one (`ssh-rsa` in `x509v3-ssh-rsa`), unless
/// two words of the name were joined into one (`ML-KEM`): then its words
/// are read with `-` between them.
/// `read_one` reads one run: [`read_run`].
fn parts(
    name: &str,
    upper: &str,
    cut: &[(&str, Word)],
    read_one: impl Fn(&str) -> Option<AlgorithmSpec>,
) -> Vec<AlgorithmSpec> {
    let count = cut.len();
    let spans = spans(upper, cut);
    let starts = run_starts(cut);
    let pkcs = writes_pkcs(upper);
    let odd = unread_character(upper).is_some();
    // The name as written, where each word stands at the same place as in
    // the name in capitals.
    let written = (name.to_ascii_uppercase() == upper).then_some(name);
    let mut read: Vec<(usize, usize, AlgorithmSpec)> = Vec::new();
    for start in 0..count {
        if starts.get(start) != Some(&true) {
            continue;
        }
        for end in start.saturating_add(1)..=count.min(start.saturating_add(MAX_RUN)) {
            // The whole name is the name that is not read. A word that its
            // neighbour makes no word in the whole name is none in a run
            // either (`CAST-40`: the word CAST is not CAST5).
            let Some(run) = cut
                .get(start..end)
                .filter(|_| odd || !(start == 0 && end == count))
            else {
                continue;
            };
            if run.iter().any(unknown_by_its_neighbour) {
                continue;
            }
            let text = run_text(written, run, &spans, start, end);
            if let Some(mut spec) = read_one(&text) {
                // A digest beside RSA is read as PKCS #1 v1.5 by the
                // convention of a name read as a whole (`SHA256withRSA`). In
                // a name that is not, a run keeps that scheme only where the
                // name writes PKCS or a table of protocol names states it
                // (`ssh-rsa`); else it is RSA with its hash and no scheme
                // (`SHA256withRSA/X9.31`, `CKM_SHA1_RSA_X9_31`).
                let assumed = spec.family == F::Rsa
                    && spec.rsa_scheme == Some(RsaScheme::Pkcs1v15Signature)
                    && spec.digest.is_some();
                if assumed && !pkcs && !scheme_of_a_table(&text) {
                    spec.rsa_scheme = None;
                }
                read.push((start, end, spec));
            }
        }
    }
    // Of two runs where one lies inside the other, only the longer counts.
    let mut longest: Vec<&(usize, usize, AlgorithmSpec)> = read
        .iter()
        .filter(|(start, end, _)| {
            !read.iter().any(|(other_start, other_end, _)| {
                (other_start, other_end) != (start, end) && other_start <= start && end <= other_end
            })
        })
        .collect();
    longest.sort_by_key(|(start, end, _)| (std::cmp::Reverse(end.saturating_sub(*start)), *start));
    let mut named: Vec<AlgorithmSpec> = Vec::new();
    for (_, _, spec) in longest {
        if !named.contains(spec) {
            named.push(spec.clone());
        }
    }
    named
}

/// Whether a run of neighbours may start at each word of a name. A number
/// is the key size of a family only where the name writes it right behind
/// the family (`RSA-512`, `DH512`), or as the first word of the name with
/// the family right after it (`512-RSA`, `512DH1`). So a run starts at a
/// number only there. A number further on belongs to the word before it,
/// or to nothing: in `AES-128-RSA` the 128 is the key of AES, in `P-192` and
/// `SHA-256` the size of a curve and of a hash, and in `X9_42_DH` and
/// `X9.42 DH` the 42 is part of the name of the standard X9.42.
fn run_starts(cut: &[(&str, Word)]) -> Vec<bool> {
    (0..cut.len())
        .map(|at| {
            let family_after = matches!(
                cut.get(at.saturating_add(1)),
                Some((
                    _,
                    W::Family(_) | W::Ephemeral(_) | W::Signing | W::Encrypting
                ))
            );
            !matches!(cut.get(at), Some((_, W::Number(_)))) || (at == 0 && family_after)
        })
        .collect()
}

/// Where each word of a name in capitals stands: its first byte and the
/// byte after it. `None` for a word made of two (`CAST-5` is the word
/// CAST5).
fn spans(upper: &str, cut: &[(&str, Word)]) -> Vec<Option<(usize, usize)>> {
    let mut spans = Vec::with_capacity(cut.len());
    let mut from = 0;
    for (text, _) in cut {
        let span = upper
            .get(from..)
            .and_then(|rest| rest.find(*text))
            .map(|found| {
                let start = from.saturating_add(found);
                (start, start.saturating_add(text.len()))
            });
        if let Some((_, end)) = span {
            from = end;
        }
        spans.push(span);
    }
    spans
}

/// The text of the run of words `start..end` as it is read: as written in
/// `written` where its words stand there, else its words in capitals with
/// `-` between them.
fn run_text(
    written: Option<&str>,
    run: &[(&str, Word)],
    spans: &[Option<(usize, usize)>],
    start: usize,
    end: usize,
) -> String {
    let first = spans.get(start).copied().flatten();
    let last = end
        .checked_sub(1)
        .and_then(|last| spans.get(last).copied().flatten());
    match (written, first, last) {
        (Some(written), Some((from, _)), Some((_, to))) => {
            written.get(from..to).map(str::to_string)
        }
        _ => None,
    }
    .unwrap_or_else(|| {
        run.iter()
            .map(|(text, _)| *text)
            .collect::<Vec<_>>()
            .join("-")
    })
}

/// For each word of a name as this module cuts it: whether a run of
/// neighbours may start at it (`run_starts`), and the text of each run
/// that starts there, as `parts` reads it, the longer ones last. For the
/// tests of the modules that assess a name.
#[cfg(test)]
pub(crate) fn words_for_runs(name: &str) -> Vec<(bool, Vec<String>)> {
    let name = name.trim();
    let upper = normalise(name);
    let cut = words_as_written(&upper);
    let spans = spans(&upper, &cut);
    let starts = run_starts(&cut);
    let written = (name.to_ascii_uppercase() == upper).then_some(name);
    (0..cut.len())
        .map(|start| {
            let texts = (start + 1..=cut.len())
                .map(|end| run_text(written, &cut[start..end], &spans, start, end))
                .collect();
            (starts[start], texts)
        })
        .collect()
}

/// The words of a name that is not read that have no place beside the run
/// the name is about: each other run as written, and each word outside the
/// runs that says something. `None` where the name is about no run.
fn not_placed(upper: &str) -> Option<String> {
    let (cut, found) = runs(upper, true, read_run);
    not_placed_in(&cut, &found)
}

fn not_placed_in(cut: &[(&str, Word)], found: &[Run]) -> Option<String> {
    let (about_start, _, _) = run_about(cut, found)?;
    let mut words: Vec<String> = Vec::new();
    let mut at = 0;
    while at < cut.len() {
        if let Some((start, end, _)) = found.iter().find(|(start, _, _)| *start == at) {
            if start != about_start {
                let text: Vec<&str> = cut
                    .get(*start..*end)
                    .unwrap_or_default()
                    .iter()
                    .map(|(text, _)| *text)
                    .collect();
                words.push(text.join("-"));
            }
            at = *end;
            continue;
        }
        if let Some((text, word)) = cut.get(at) {
            if *word != W::Noise {
                words.push((*text).to_string());
            }
        }
        at = at.saturating_add(1);
    }
    match words.as_slice() {
        [] => None,
        [one] => Some(format!("the word {one} could not be placed")),
        [rest @ .., last] => Some(format!(
            "the words {} and {last} could not be placed",
            rest.join(", ")
        )),
    }
}

/// A name that is short enough to be one: longer text is not looked at.
fn short(name: &str) -> Option<&str> {
    let name = name.trim();
    (!name.is_empty() && name.len() <= MAX_NAME).then_some(name)
}

/// What a name with the padding of PKCS #1 version 1.5 and no hash says of
/// its use. It encrypts where the name says so (`RSAEncryptionPadding.Pkcs1`
/// of .NET), or has a mode of a block cipher, or is written as a
/// transformation of Java: the algorithm, the mode and the padding between
/// slashes (`RSA/None/PKCS1Padding`) ask for a cipher, never for a signature.
/// It signs where the name says that (`SIGNATURE_PADDING_RSA_PKCS1` of
/// Android). Else the name leaves it open (`CKM_RSA_PKCS`).
fn pkcs1_scheme(name: &str, upper: &str, words: &[Word]) -> RsaScheme {
    let parts: Vec<&str> = name.split('/').collect();
    let transformation = matches!(parts.as_slice(), [_, _, padding]
        if padding.to_ascii_lowercase().ends_with("padding"));
    let mode = words.iter().any(|word| matches!(word, W::Mode(_)));
    if transformation || mode || upper.contains("ENCRYPTION") {
        RsaScheme::Pkcs1v15Encryption
    } else if upper.contains("SIGNATURE") {
        RsaScheme::Pkcs1v15Signature
    } else {
        RsaScheme::Pkcs1v15
    }
}

/// Whether the name of an RSA algorithm says what the key is used for:
/// signing (`RSASSA-PKCS1-v1_5`, `SHA256withRSA`, `RSA-PSS`) or encrypting
/// (`RSAES-PKCS1-v1_5`, `RSA-OAEP`, `RSA/ECB/PKCS1Padding`).
///
/// `RSA-PKCS1-1.5` does not. The registry of CycloneDX writes signing and
/// encrypting with the padding of PKCS #1 version 1.5 the same way and tells
/// them apart by the family and the primitive that stand beside the name.
/// [`parse`] reads such a name as [`RsaScheme::Pkcs1v15`], which is neither;
/// a reader that has the fields beside the name decides by them.
#[must_use]
pub fn rsa_use_stated(name: &str) -> bool {
    let Some(name) = short(name).map(said_by) else {
        return false;
    };
    // The RSA values of RFC 7518 (`RS256`, `RSA1_5`) say it by their table.
    if let Some(JoseValue::One(spec)) = jose_value(name) {
        return spec.family == F::Rsa && spec.rsa_scheme.is_some();
    }
    let upper = normalise(name);
    let words = resolve(words(&upper));
    let by_a_word = words.iter().any(|word| {
        matches!(
            word,
            W::Signing | W::Encrypting | W::Oaep | W::Pss | W::Mgf1 | W::Digest(_) | W::Mode(_)
        )
    });
    by_a_word
        || (words.contains(&W::Pkcs1) && pkcs1_scheme(name, &upper, &words) != RsaScheme::Pkcs1v15)
}

/// The curve a name stands for: `secp256r1`, `prime256v1`, `P-256`,
/// `nist/P-256`, `Ed25519`.
#[must_use]
pub fn curve(name: &str) -> Option<Curve> {
    let name = short(name)?;
    let last = name.rsplit('/').next().unwrap_or(name);
    resolve(words(&normalise(last)))
        .into_iter()
        .find_map(|word| match word {
            W::Curve(curve) => Some(curve),
            W::Family(F::Sm2) => Some(Curve::Sm2),
            _ => None,
        })
}

/// A curve held only by its name (`secp112r1`, `brainpoolP160r1`), in the
/// spelling of the table of curves; the registry of CycloneDX writes it
/// with its family in front (`secg/secp112r1`). `None` for a curve this
/// module has a word for (`secp256r1` is P-256: see [`curve`]) and for
/// anything else.
#[must_use]
pub fn named_curve_of(text: &str) -> Option<String> {
    let text = short(text)?;
    let last = text.rsplit('/').next().unwrap_or(text);
    if curve(last).is_some() {
        return None;
    }
    named_curve(last)
}

/// A curve as a field or a key states it, read with the tables that read a
/// curve in a name ([`curve_text`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CurveText {
    /// A curve this tool names (`P-256`, `secp384r1`, `nist/P-256`).
    Named(Curve),
    /// A curve this tool holds only by its name, in the spelling of the
    /// table of curves (`secp112r1`, `secg/secp112r1`).
    Held(String),
    /// A name in the shape of a curve held by name that no table holds
    /// (`secp112r3`), or a curve of the registry of CycloneDX that no table
    /// of this tool reads by any of its names (`bls/BLS12-381`). It is never
    /// taken for a curve.
    Unread,
}

/// The curve a field or a key states, read with the tables that read a
/// curve in a name: a curve this tool names ([`curve`]), else a curve it
/// holds only by its name ([`named_curve_of`]), else a curve of the
/// registry of CycloneDX by the curve its other names in the registry give
/// (`x963/ansip384r1` is `secg/secp384r1`, P-384), else a name in the shape
/// of a curve held by name that no table holds. White space around the
/// text is taken off. `None` for an empty text and for a text that names no
/// curve.
#[must_use]
pub fn curve_text(text: &str) -> Option<CurveText> {
    let text = short(text)?;
    if let Some(known) = curve(text) {
        return Some(CurveText::Named(known));
    }
    if let Some(named) = named_curve_of(text) {
        return Some(CurveText::Held(named));
    }
    if let Some(read) = registry_curve(text) {
        return Some(read);
    }
    let last = text.rsplit('/').next().unwrap_or(text);
    super::strength::named_curve_bits(last).map(|_| CurveText::Unread)
}

/// Whether a combination of algorithms has a part of one of these families:
/// its post-quantum parts by their words, its classical ones by their words
/// and curves.
#[must_use]
pub fn combines_one_of(name: &str, families: &[Family]) -> bool {
    resolve(words(&normalise(said_by(name))))
        .iter()
        .any(|word| match word {
            // A word that is not read (`curveSM2MLKEM768`): it may be one.
            W::Unknown => true,
            W::Family(family) | W::Ephemeral(family) => families.contains(family),
            W::Curve(_) | W::NamedCurve => families.iter().any(|family| {
                matches!(
                    family,
                    F::Ec | F::Ecdh | F::Ecdsa | F::EdDsa | F::Xdh | F::Ecies
                )
            }),
            W::Digest(digest) => families.contains(&digest.spec().family),
            W::Signing | W::Encrypting => families.contains(&F::Rsa),
            _ => false,
        })
}

/// The parameter sets that a combination of algorithms states for its
/// post-quantum parts, as this tool writes them: `ML-KEM-768` for
/// `X25519MLKEM768` and for `ML-KEM-768+X25519`. They are read from the
/// words of the name, the way [`parse`] reads a set of ML-KEM or ML-DSA.
/// Empty for a name that is no such combination.
#[must_use]
pub fn combination_sets(name: &str) -> Vec<String> {
    let Some(name) = short(name).filter(|name| parse(name).is_some_and(|s| s.family == F::Hybrid))
    else {
        return Vec::new();
    };
    let words = resolve(words(&normalise(said_by(name))));
    let numbers: Vec<u32> = words
        .iter()
        .filter_map(|word| match word {
            W::Number(n) => Some(*n),
            _ => None,
        })
        .collect();
    let mut sets = Vec::new();
    for (family, prefix, allowed) in [
        (F::MlKem, "ML-KEM", &[512, 768, 1024][..]),
        (F::MlDsa, "ML-DSA", &[44, 65, 87][..]),
    ] {
        if words.contains(&W::Family(family)) {
            sets.extend(
                numbers
                    .iter()
                    .filter(|n| allowed.contains(n))
                    .map(|n| format!("{prefix}-{n}")),
            );
        }
    }
    sets
}

/// The hash function a name stands for: `SHA-256`, `sha256`, `SHA3-384`.
#[must_use]
pub fn digest(name: &str) -> Option<HashAlg> {
    resolve(words(&normalise(short(name)?)))
        .into_iter()
        .find_map(|word| match word {
            W::Digest(digest) => Some(digest),
            _ => None,
        })
}

/// The mode a field states, as exactly one word of the table of modes
/// (`cbc`, `ECB`, `xts`). `None` for any other text: `other`, `unknown`,
/// and two modes in one value (`gcm-siv`), which is never taken for the
/// first of them.
#[must_use]
pub fn mode_word(text: &str) -> Option<Mode> {
    match words(&normalise(short(text)?)).as_slice() {
        [W::Mode(mode)] => Some(*mode),
        _ => None,
    }
}

/// Whether the name reader gives the algorithms of a family a mode: the
/// ciphers ([`parse`] reads `AES-128-ECB` with the mode ECB).
#[must_use]
pub fn has_modes(family: Family) -> bool {
    is_cipher(family)
}

/// The mode of a block cipher a name stands for: `gcm`, `CBC`.
#[must_use]
pub fn mode(name: &str) -> Option<Mode> {
    mode_of(&words(&normalise(short(name)?)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Names of the tables, some thousand that are put together from them and
    /// from words that nobody has, and names of many words.
    fn names_of_all_kinds() -> Vec<String> {
        let mut known: Vec<String> = WORDS.iter().map(|(word, _)| word.to_string()).collect();
        known.extend(super::super::iana::tls_groups().map(|group| group.1.to_string()));
        known.extend(super::super::iana::tls_signature_schemes().map(|s| s.1.to_string()));
        known.extend(JOINED.iter().map(|(written, _)| written.to_string()));
        for name in [
            "aes128-gcm@openssh.com",
            "ssh-rsa",
            "x509v3-ssh-rsa",
            "hmac-sha2-256-etm@openssh.com",
            "diffie-hellman-group14-sha256",
            "sntrup761x25519-sha512",
            "CAST",
            "CAST-40",
            "40",
            "EDE3",
            "DHKEM(P-256, HKDF-SHA256)",
            "SLH-DSA-SHA2-128s",
            "XMSS-SHA2_10_256",
            "LMS_SHA256_M24_H10",
            "FrodoKEM-976-AES",
            "mceliece460896f",
            "3DES-CBC-MAC",
            "ecdsa-sha2-*",
            "RS1",
            "PBES2-HS1",
            "RSA-OAEP",
            "SHA512withRSA/X9.31",
            "secp112r1",
            "256",
            "\u{e4}bc",
            "TLS_FOO_WITH_BAR",
        ] {
            known.push(name.to_string());
        }
        let mut n = 11u32;
        let mut next = |most: usize| {
            n = n.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            (n >> 16) as usize % most
        };
        let mut all = known.clone();
        for count in 0..6_000 {
            let mut name = String::new();
            let words = if count % 40 == 0 { 25 } else { 1 + next(5) };
            for index in 0..words {
                if index > 0 {
                    name.push_str(["-", "-", "_", "/", " ", "", "."][next(7)]);
                }
                if next(4) == 0 {
                    name.extend((0..2 + next(4)).map(|_| char::from(b'A' + next(26) as u8)));
                } else {
                    let word = &known[next(known.len())];
                    name.push_str(&if next(3) == 0 {
                        word.to_lowercase()
                    } else {
                        word.clone()
                    });
                }
            }
            all.push(name);
        }
        all
    }

    #[test]
    fn a_binary_curve_by_its_name_at_nist_is_the_one_of_sec_2() {
        for (name, curve) in [
            ("ECDSA-K-233", "ECDSA-sect233k1"),
            ("ECDH-B-571", "ECDH-sect571r1"),
            ("ecdsa with k-409", "ECDSA-sect409k1"),
            ("ECDSA_B-283_SHA-256", "ECDSA-sect283r1-SHA-256"),
            ("ECDSA-B-163", "ECDSA-sect163r2"),
        ] {
            let read = parse(name).unwrap_or_else(|| panic!("{name}"));
            assert_eq!(read.name(), curve, "{name}");
        }
        for name in ["ECDSA-K-234", "ECDSA-K-2333", "ECDSA-XK-233"] {
            assert_eq!(parse(name), None, "{name}");
        }
        assert_eq!(parse("AES-128-K-233"), None);
    }

    /// The short way gives the answers of the long one, in which every run of
    /// a name is read, and none is remembered.
    #[test]
    fn a_name_that_is_not_read_is_told_of_as_when_every_run_is_read() {
        let (mut told, mut with_parts) = (0, 0);
        for name in names_of_all_kinds() {
            let Some(name) = short(&name) else { continue };
            let upper = normalise(name);
            let (cut, found) = runs(&upper, false, parse_words);
            assert_eq!(cut, words_as_written(&upper), "{name}");
            let want = not_placed_in(&cut, &found);
            told += usize::from(want.is_some());
            assert_eq!(not_placed(&upper), want, "{name}");
            let all = runs(&upper, false, read_run).1;
            assert_eq!(all, found, "{name}");
            let want = parts(name, &upper, &cut, parse_words);
            with_parts += usize::from(!want.is_empty());
            assert_eq!(parts(name, &upper, &cut, read_run), want, "{name}");
            for (text, _) in &cut {
                let slow = WORDS
                    .iter()
                    .filter(|(word, _)| text.starts_with(word))
                    .max_by_key(|(word, _)| word.len())
                    .map(|(word, meaning)| (word.len(), *meaning));
                assert_eq!(longest(text), slow, "{text}");
            }
        }
        assert!(told > 300 && with_parts > 2_000, "{told} {with_parts}");
    }

    #[test]
    fn a_name_of_many_words_is_not_dear() {
        let start = crate::worktime::used();
        for n in 0..500 {
            let words: Vec<String> = (0..36)
                .map(|at| format!("Q{}K", char::from(b'A' + (n + at * 7) as u8 % 26)))
                .collect();
            let name = words.join("-");
            assert_eq!(why_not_read(&name), None);
            assert!(pieces(&name).named.is_empty());
        }
        let used = crate::worktime::used() - start;
        assert!(used.as_secs() < 20, "{used:?}");
    }

    #[test]
    fn pcbc_is_not_read_as_cbc() {
        let aes = AlgorithmSpec::new(F::Aes).bits(256);
        for name in ["AES-256-PCBC", "aes-256-pcbc", "AES256_PCBC"] {
            assert_eq!(parse(name), Some(aes.clone()), "{name}");
        }
        assert_eq!(parse("DES-PCBC"), Some(AlgorithmSpec::new(F::Des)));
        assert_eq!(parse("AES-256-CBC"), Some(aes.mode(Mode::Cbc)));
    }

    #[test]
    fn the_hash_of_the_code_beside_cbc_is_kept() {
        for (name, bits, hash) in [
            ("AES-256-CBC-HMAC-SHA1", 256, H::Sha1),
            ("AES_256_CBC_HMAC_SHA256", 256, H::Sha256),
            ("AES-256-CBC-HMAC-SHA-1", 256, H::Sha1),
            ("AES-256-CBC-HMAC-SHA-256", 256, H::Sha256),
            ("AES-192-CBC-HMAC-SHA512", 192, H::Sha512),
            ("aes256_cts_hmac_sha1_96", 256, H::Sha1),
            ("aes-128-cbc-hmac-sha256", 128, H::Sha256),
            ("aes256-cts-hmac-sha1-96", 256, H::Sha1),
            ("aes256-cts-hmac-sha384-192", 256, H::Sha384),
            ("aes128-cts-hmac-sha256-128", 128, H::Sha256),
        ] {
            // The names of Kerberos are CBC with ciphertext stealing.
            let mode = if name.contains("cts") {
                Mode::Cts
            } else {
                Mode::CbcHmac
            };
            let want = AlgorithmSpec::new(F::Aes)
                .bits(bits)
                .mode(mode)
                .with_digest(hash);
            assert_eq!(parse(name), Some(want.clone()), "{name}");
            // The name that this tool writes says all of it too.
            assert_eq!(parse(&want.name()), Some(want), "{name}");
        }
        assert_eq!(parse("AES-256-CBC-HMAC").unwrap().digest, None);
        assert_eq!(parse("AES-256-CBC").unwrap().digest, None);
        // Something behind the hash, two of them, or a size that AES has not.
        for name in [
            "AES-256-CBC-HMAC-SHA-1-96",
            "AES-256-CBC-HMAC-SHA-1-SHA-256",
            "AES-256-CBC-HMAC-FOO",
            "AES-512-CBC-HMAC-SHA-1",
            "AES-1024-CBC-HMAC-SHA-1",
        ] {
            assert_eq!(parse(name), None, "{name}");
        }
    }

    #[test]
    fn a_curve_by_its_number_is_read_as_it_was_written() {
        for name in [
            "EC-curve OID 1.2.3.4.5",
            "ECDSA-curve OID 1.2.840.34359738247",
            "ECDH-curve OID 2.1393400.10045.3.1.7",
        ] {
            let spec = parse(name).unwrap();
            assert_eq!(spec.name(), name);
            assert_eq!(spec.curve, None);
        }
        for name in [
            "EC-curve OID ",
            "EC-curve OID 1",
            "EC-curve OID 1..2",
            "EC-curve OID 1.2.x",
            "EC-curve OID 1.2.3 and more",
            "RSA-curve OID 1.2.3",
        ] {
            let set = parse(name).and_then(|spec| spec.parameter_set);
            assert!(!set.is_some_and(|set| set.contains("OID")), "{name}");
        }
    }

    #[test]
    fn blake2_has_a_kind_and_a_size() {
        for (name, bits, says) in [
            ("BLAKE2b-512", 512, "BLAKE2b-512"),
            ("BLAKE2b-256", 256, "BLAKE2b-256"),
            ("blake2b256", 256, "BLAKE2b-256"),
            ("BLAKE2B_160", 160, "BLAKE2b-160"),
            ("BLAKE2s-256", 256, "BLAKE2s-256"),
            ("blake2s-128", 128, "BLAKE2s-128"),
        ] {
            let spec = parse(name).unwrap();
            assert_eq!(spec.family, Family::Blake2, "{name}");
            assert_eq!(spec.key_bits, Some(bits), "{name}");
            assert_eq!(spec.name(), says);
            // It reads back.
            assert_eq!(parse(&spec.name()), Some(spec));
        }
        assert_eq!(parse("BLAKE2b-512"), Some(HashAlg::Blake2b512.spec()));
        assert_eq!(parse("BLAKE2s-256"), Some(HashAlg::Blake2s256.spec()));
        // Sizes that it does not have, and other words.
        for name in [
            "BLAKE2b-520",
            "BLAKE2s-512",
            "BLAKE2b-0",
            "BLAKE2b-100",
            "BLAKE2b-+256",
            "BLAKE2b-99999999999",
            "BLAKE2b--256",
            "BLAKE2x-256",
        ] {
            assert!(
                parse(name).is_none_or(
                    |spec| spec.family != Family::Blake2 || spec.parameter_set.is_none()
                ),
                "{name}: {:?}",
                parse(name)
            );
        }
    }

    #[test]
    fn the_word_for_a_pre_hash_counts_wherever_it_stands() {
        for (name, want) in [
            ("ML-DSA-87-PH", "HashML-DSA-87"),
            ("ML-DSA-87-Hash", "HashML-DSA-87"),
            ("ML-DSA-HASH-87", "HashML-DSA-87"),
            ("PH-ML-DSA-87", "HashML-DSA-87"),
            ("MLDSA87-PH", "HashML-DSA-87"),
            ("ML-DSA-87-PREHASH", "HashML-DSA-87"),
            ("ML-DSA-87 (pre-hash)", "HashML-DSA-87"),
            ("Pre-Hash ML-DSA-65", "HashML-DSA-65"),
            ("ml_dsa_44_pre_hash", "HashML-DSA-44"),
            ("SLH-DSA-SHA2-256s-PH", "HashSLH-DSA-SHA2-256s"),
            ("SLH-DSA-SHAKE-128f-prehash", "HashSLH-DSA-SHAKE-128f"),
            ("ML-DSA-87", "ML-DSA-87"),
            ("SLH-DSA-SHA2-256s", "SLH-DSA-SHA2-256s"),
        ] {
            let read = parse(name).map(|spec| spec.name());
            assert_eq!(read.as_deref(), Some(want), "{name}");
        }
        // No other name says that it is one: LMS has no such form.
        for name in ["LMS-PREHASH", "XMSS-PREHASH", "ML-KEM-768-PREHASH"] {
            assert_eq!(parse(name), None, "{name}");
        }
    }

    #[test]
    fn a_standard_in_brackets_is_a_note_only_beside_its_own_algorithm() {
        for (name, plain) in [
            ("ML-KEM (FIPS 203)", "ML-KEM"),
            ("ML-KEM-768 (FIPS 203)", "ML-KEM-768"),
            ("ML-DSA-87 (NIST FIPS 204)", "ML-DSA-87"),
            ("SLH-DSA-SHA2-128s (FIPS-205)", "SLH-DSA-SHA2-128s"),
            ("SHA-256 (FIPS 180-4)", "SHA-256"),
            ("SHA3-256 (FIPS PUB 202)", "SHA3-256"),
            ("SHAKE256 (FIPS 202)", "SHAKE256"),
            ("AES-256-GCM (FIPS 197)", "AES-256-GCM"),
            ("HMAC-SHA256 (FIPS 198-1)", "HMAC-SHA256"),
            ("ECDSA P-256 (FIPS 186-5)", "ECDSA P-256"),
            ("AES-256-GCM (NIST SP 800-38D)", "AES-256-GCM"),
            ("AES-128-CBC (SP 800-38A)", "AES-128-CBC"),
            ("ECDH P-256 (SP 800-56A Rev. 3)", "ECDH P-256"),
            ("ChaCha20-Poly1305 (RFC 8439)", "ChaCha20-Poly1305"),
            ("X25519 (RFC 7748)", "X25519"),
            ("Ed25519 (rfc 8032)", "Ed25519"),
            ("PBKDF2-HMAC-SHA256 (RFC 8018)", "PBKDF2-HMAC-SHA256"),
            ("Diffie-Hellman (finite field)", "Diffie-Hellman"),
        ] {
            assert!(parse(plain).is_some(), "{plain}");
            assert_eq!(parse(name), parse(plain), "{name}");
        }
        for name in [
            "ML-KEM-768 (FIPS 204)",
            "ML-KEM-768 (broken)",
            "ML-KEM-768 (FIPS 203 draft)",
            "ML-KEM-768 (not FIPS 203)",
            "SHA-256 (FIPS 202)",
            "Kyber768 (FIPS 203)",
            "ML-DSA-87 (FIPS 203)",
            "(FIPS 203)",
            "AES-128-CBC (SP 800-38D)",
            "AES-256-GCM (SP 800-38A)",
            "ECDH P-256 (SP 800-56A or RSA)",
            "Ed25519 (RFC 7748)",
            "RSA-2048 (finite field)",
            "AES-256-GCM (RFC)",
            "AES-256-GCM (SP)",
        ] {
            assert_eq!(parse(name), None, "{name}");
        }
    }
    use crate::knowledge::registry;

    fn name_of(text: &str) -> String {
        parse(text).map_or_else(|| "not known".to_string(), |spec| spec.name())
    }

    #[test]
    fn names_of_the_java_cryptography_architecture() {
        for (written, expected) in [
            ("SHA256withRSA", "RSA-PKCS1-1.5-SHA-256"),
            ("SHA512withRSA", "RSA-PKCS1-1.5-SHA-512"),
            ("SHA256withRSAandMGF1", "RSA-PSS-SHA-256"),
            ("RSASSA-PSS", "RSA-PSS"),
            ("MD5withRSA", "RSA-PKCS1-1.5-MD5"),
            ("SHA1withDSA", "DSA-SHA-1"),
            ("SHA256withECDSA", "ECDSA-SHA-256"),
            ("NONEwithECDSA", "ECDSA"),
            ("RSA/ECB/PKCS1Padding", "RSA-PKCS1-1.5"),
            ("RSA/ECB/OAEPWithSHA-256AndMGF1Padding", "RSA-OAEP-SHA-256"),
            ("RSA/ECB/OAEPWithSHA-1AndMGF1Padding", "RSA-OAEP-SHA-1"),
            ("RSA", "RSA"),
            ("AES/GCM/NoPadding", "AES-GCM"),
            ("AES_256/GCM/NoPadding", "AES-256-GCM"),
            ("AES/CBC/PKCS5Padding", "AES-CBC"),
            ("AESWrap_128", "AES-128-KW"),
            ("AESWrapPad_256", "AES-256-KWP"),
            ("DESede/CBC/PKCS5Padding", "3DES-CBC"),
            ("DES/ECB/NoPadding", "DES-ECB"),
            ("PBEWithMD5AndDES", "DES"),
            ("PBEWithHmacSHA256AndAES_128", "AES-128"),
            ("PBKDF2WithHmacSHA256", "PBKDF2-SHA-256"),
            ("HmacSHA256", "HMAC-SHA-256"),
            ("HmacSHA3-384", "HMAC-SHA3-384"),
            ("DiffieHellman", "FFDH"),
            ("ECDH", "ECDH"),
            ("EC", "EC"),
            ("Ed25519", "Ed25519"),
            ("X25519", "x25519"),
            ("XDH", "XDH"),
            ("ChaCha20-Poly1305", "ChaCha20-Poly1305"),
            ("ARCFOUR", "RC4"),
            ("Blowfish", "Blowfish"),
            ("SHA-1", "SHA-1"),
            ("SHA-256", "SHA-256"),
            ("SHA-512/256", "SHA-512/256"),
            ("SHA3-256", "SHA3-256"),
            ("MD5", "MD5"),
        ] {
            assert_eq!(name_of(written), expected, "{written}");
        }
    }

    #[test]
    fn names_of_openssl_of_the_registry_and_of_other_tools() {
        for (written, expected) in [
            ("aes-256-gcm", "AES-256-GCM"),
            // As Bouncy Castle names the signature with a mask generation.
            ("SHA256withRSA/PSS", "RSA-PSS-SHA-256"),
            ("id-aes256-GCM", "AES-256-GCM"),
            ("AES128", "AES-128"),
            ("AES-128-CBC", "AES-128-CBC"),
            ("des-ede3-cbc", "3DES-CBC"),
            ("3DES", "3DES"),
            ("TripleDES", "3DES"),
            ("rc4-40", "RC4-40"),
            ("camellia-128-cbc", "CAMELLIA-128-CBC"),
            ("prime256v1", "EC-P-256"),
            ("secp384r1", "EC-P-384"),
            ("P-521", "EC-P-521"),
            ("ECDSA-P-256-SHA-384", "ECDSA-P-256-SHA-384"),
            ("ecdsa-with-SHA256", "ECDSA-SHA-256"),
            ("sha256WithRSAEncryption", "RSA-PKCS1-1.5-SHA-256"),
            ("RSA-2048", "RSA-2048"),
            ("RSA2048", "RSA-2048"),
            ("RSASSA-PKCS1", "RSA-PKCS1-1.5"),
            ("RSAES-OAEP", "RSA-OAEP"),
            ("DH-2048", "FFDH-2048"),
            ("ECDHE", "ECDHE"),
            ("ML-KEM-768", "ML-KEM-768"),
            ("MLKEM1024", "ML-KEM-1024"),
            ("ML-DSA-65", "ML-DSA-65"),
            ("SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128s"),
            ("SLH-DSA-SHAKE-256f", "SLH-DSA-SHAKE-256f"),
            ("SPHINCS+", "SPHINCS+"),
            ("Kyber768", "Kyber768"),
            ("CRYSTALS-Dilithium", "Dilithium"),
            ("Falcon-512", "Falcon-512"),
            ("LMS", "LMS"),
            ("XMSS^MT", "XMSSMT"),
            ("HMAC-SHA256", "HMAC-SHA-256"),
            ("HMAC", "HMAC"),
            ("AES-CMAC", "CMAC-AES"),
            ("AES-GMAC", "AES-GMAC"),
            ("Poly1305", "Poly1305"),
            ("Poly1305-AES", "Poly1305-AES"),
            ("PBKDF2", "PBKDF2"),
            ("HKDF-SHA256", "HKDF-SHA-256"),
            ("scrypt", "scrypt"),
            ("Argon2id", "Argon2id"),
            ("bcrypt", "bcrypt"),
            ("SHA-2", "SHA-2"),
            ("SHA512", "SHA-512"),
            ("SHAKE128", "SHAKE128"),
            ("RIPEMD-160", "RIPEMD-160"),
            ("SM3", "SM3"),
            ("SM4", "SM4"),
            ("BLAKE3", "BLAKE3"),
        ] {
            assert_eq!(name_of(written), expected, "{written}");
        }
    }

    #[test]
    fn a_post_quantum_and_a_classical_algorithm_in_one_name_is_a_hybrid() {
        for written in [
            "X25519MLKEM768",
            "SecP256r1MLKEM768",
            "MLDSA65-RSA3072-PSS-SHA512",
            "ECDH-P256-Kyber768",
        ] {
            let spec = parse(written).unwrap();
            assert_eq!(spec.family, F::Hybrid, "{written}");
        }
        // A name with a piece that is not a word of an algorithm is not a
        // combination: it is not identified, so it is never post-quantum.
        for written in [
            "custom ML-KEM-768 X25519 thing",
            "RSA-2048 instead of ML-KEM-768 frobnicated",
        ] {
            assert!(
                parse(written).is_none_or(|spec| spec.family != F::Hybrid),
                "{written}: {:?}",
                parse(written).map(|spec| spec.name())
            );
        }
    }

    #[test]
    fn a_word_that_is_not_known_or_a_further_algorithm_stops_the_short_ways_too() {
        // The names of SLH-DSA and of a combination are read by short ways:
        // they too are not put together from a name with a piece that is
        // not a word, or with an algorithm that is no part of them.
        for written in [
            "never SLH-DSA",
            "never SLH-DSA-SHA2-128s",
            "SLH-DSA-SHA2-128s frobnicated",
            "MD5 + SLH-DSA-SHA2-128s",
            "SLH-DSA-SHA2-128s-AES-256",
            "SLH-DSA-SHA2-128s-P-256",
            "SPHINCS+ thing",
            "MD5-ML-KEM-768-P-256",
            "ML-KEM-768-X25519-AES-256-GCM",
            "SHA1-ML-DSA-65-RSA-3072",
            "ML-KEM-768 ECDH-P-256 HMAC",
        ] {
            assert!(
                parse(written).is_none(),
                "{written}: {:?}",
                parse(written).map(|spec| spec.name())
            );
        }
        // What the short ways read still reads, packed or not.
        for (written, set) in [
            ("SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128s"),
            ("slh-dsa-shake-256f", "SLH-DSA-SHAKE-256f"),
            ("SLHDSASHA2128S", "SLH-DSA-SHA2-128s"),
            ("SPHINCS+-SHAKE256-128f-simple", "SPHINCS+-SHAKE-128f"),
            ("sphincssha2128fsimple", "SPHINCS+-SHA2-128f"),
            ("HashSLH-DSA-SHA2-128s", "HashSLH-DSA-SHA2-128s"),
        ] {
            let spec = parse(written);
            assert_eq!(
                spec.as_ref().and_then(|s| s.parameter_set.as_deref()),
                Some(set),
                "{written}: {:?}",
                spec.as_ref().map(AlgorithmSpec::name)
            );
        }
        for written in [
            "MLDSA65-RSA3072-PSS-SHA512",
            "MLDSA44-ECDSA-P256-SHA256",
            "ECDH-P256-Kyber768",
            "MLKEM768-X25519-SHA3-256",
        ] {
            assert_eq!(
                parse(written).map(|spec| spec.family),
                Some(F::Hybrid),
                "{written}"
            );
        }
    }

    #[test]
    fn xmss_names_keep_their_registered_parameter_set_and_the_multi_tree_mark() {
        for (written, set) in [
            ("XMSS-SHA2_10_256", Some("XMSS-SHA2_10_256")),
            ("xmss-shake256_20_192", Some("XMSS-SHAKE256_20_192")),
            // The spelling of RFC 8391, section 5, in one place.
            ("XMSS_SHA2_20_256", Some("XMSS-SHA2_20_256")),
            ("XMSSMT-SHA2_20/2_512", Some("XMSSMT-SHA2_20/2_512")),
            ("XMSS^MT-SHA2_60/3_256", Some("XMSSMT-SHA2_60/3_256")),
            ("XMSS^MT", Some("XMSSMT")),
            ("XMSSMT", Some("XMSSMT")),
            ("XMSS", None),
        ] {
            let spec = parse(written).unwrap();
            assert_eq!(spec.family, F::Xmss, "{written}");
            assert_eq!(spec.parameter_set.as_deref(), set, "{written}");
        }
        // A set that RFC 8391 and SP 800-208 do not define is not invented,
        // and is not passed over either.
        for written in [
            "XMSS-SHA2_10_999",
            "XMSSMT-SHA2_20/2_999",
            "XMSS-SHA2_10_256 frobnicated",
            "XMSS-SHA2_10_256-AES",
        ] {
            assert!(
                parse(written).is_none(),
                "{written}: {:?}",
                parse(written).map(|spec| spec.name())
            );
        }
        // Every registered name reads back as itself.
        for (_, name) in super::super::iana_table::XMSS
            .iter()
            .chain(super::super::iana_table::XMSSMT)
        {
            let spec = parse(name).unwrap();
            assert_eq!(spec.parameter_set.as_deref(), Some(*name), "{name}");
            assert_eq!(parse(&spec.name()).as_ref(), Some(&spec), "{name}");
            let written = format!(" {} ", name.to_ascii_lowercase().replace('-', "_"));
            assert_eq!(xmss_set(&written), Some(*name), "{written}");
        }
        for other in ["", " ", "XMS", "A-1", "SHA2_10_256", "LMS_SHA256_M24_H10"] {
            assert_eq!(xmss_set(other), None, "{other}");
        }
    }

    /// Every name comes by the table of XMSS, and a file can have many thousand
    /// names (the lists of suites of many servers).
    #[test]
    fn a_name_that_is_not_of_xmss_costs_no_search_for_a_set() {
        let start = crate::worktime::used();
        for n in 0..300_000 {
            assert_eq!(xmss_set(&format!("A-{}-{}", n / 500, n % 500)), None);
        }
        let used = crate::worktime::used() - start;
        assert!(used.as_secs() < 5, "{used:?}");
    }

    #[test]
    fn gmac_on_another_cipher_than_aes_keeps_its_cipher_and_is_not_named_aes() {
        for (written, cipher) in [("CAMELLIA-128-GMAC", "CAMELLIA"), ("aria-256-gmac", "ARIA")] {
            let spec = parse(written).unwrap();
            assert_eq!(spec.family, F::Gmac, "{written}");
            assert_eq!(spec.parameter_set.as_deref(), Some(cipher), "{written}");
            assert!(
                !spec.name().starts_with("AES"),
                "{written}: {}",
                spec.name()
            );
            // The name this tool writes reads back as the same algorithm.
            assert_eq!(parse(&spec.name()).as_ref(), Some(&spec), "{}", spec.name());
        }
        // GMAC with no cipher in its name, or on AES, is on AES.
        for written in ["AES-256-GMAC", "GMAC", "AES-GMAC"] {
            let spec = parse(written).unwrap();
            assert_eq!(spec.parameter_set, None, "{written}");
            assert!(spec.name().starts_with("AES"), "{written}");
        }
    }

    #[test]
    fn the_pre_hash_of_hash_slh_dsa_is_kept_without_the_word_with() {
        for (written, hash) in [
            ("HashSLH-DSA-SHA2-128s-SHA256", H::Sha256),
            ("HashSLH-DSA-SHA2-128s-MD5", H::Md5),
            ("hashslhdsa-shake-256f-shake256", H::Shake256),
            ("SLH-DSA-SHA2-128s-WITH-SHA512", H::Sha512),
        ] {
            let spec = parse(written).unwrap();
            assert_eq!(spec.family, F::SlhDsa, "{written}");
            assert_eq!(spec.digest, Some(hash), "{written}");
            assert!(
                spec.parameter_set
                    .as_deref()
                    .is_some_and(|set| set.starts_with("HashSLH-DSA-")),
                "{written}"
            );
        }
        // The hash of the parameter set is not a pre-hash.
        assert_eq!(parse("HashSLH-DSA-SHA2-128s").unwrap().digest, None);
        assert_eq!(parse("SLH-DSA-SHA2-128s").unwrap().digest, None);
    }

    #[test]
    fn names_of_protocols_are_read_whole_and_not_put_together_from_their_pieces() {
        // The key exchanges of SSH on Curve25519 and Curve448 are not the
        // hash in their name.
        for (written, family) in [("curve25519-sha256", F::Xdh), ("curve448-sha512", F::Xdh)] {
            let spec = parse(written).unwrap();
            assert_eq!(spec.family, family, "{written}: {}", spec.name());
        }
        // The first Diffie-Hellman group of SSH has 1024 bits.
        let group1 = parse("diffie-hellman-group1-sha1").unwrap();
        assert_eq!(group1.family, F::Dh);
        assert_eq!(group1.key_bits, Some(1024));
        // A cipher suite is not one algorithm.
        for written in [
            "TLS_RSA_WITH_RC4_128_MD5",
            "TLS_AES_256_GCM_SHA384",
            "ECDHE-RSA-AES256-GCM-SHA384",
        ] {
            assert!(
                parse(written).is_none(),
                "{written}: {:?}",
                parse(written).map(|spec| spec.name())
            );
        }
        // A name with a piece that is no word of an algorithm is not
        // guessed at from the rest.
        for written in [
            "AES-256-GCM (vendor build)",
            "DESCRIPTION OF AES",
            "RSA-2048 frobnicated",
        ] {
            assert!(
                parse(written).is_none(),
                "{written}: {:?}",
                parse(written).map(|spec| spec.name())
            );
        }
    }

    #[test]
    fn the_pre_hash_form_of_a_signature_is_not_the_pure_form() {
        // FIPS 204 and FIPS 205 give the pre-hash forms identifiers of
        // their own. CNSA 2.0 allows ML-DSA-87 and not HashML-DSA-87.
        let pure = parse("ML-DSA-87").unwrap();
        assert_eq!(pure.parameter_set.as_deref(), Some("ML-DSA-87"));
        assert_eq!(pure.digest, None);
        for written in [
            "HashML-DSA-87-SHA512",
            "HASH-ML-DSA-87-WITH-SHA512",
            "hashmldsa87-sha512",
        ] {
            let spec = parse(written).unwrap();
            assert_eq!(spec.family, F::MlDsa, "{written}");
            assert_eq!(
                spec.parameter_set.as_deref(),
                Some("HashML-DSA-87"),
                "{written}"
            );
            assert_eq!(spec.digest, Some(H::Sha512), "{written}");
            assert_ne!(spec, pure, "{written}");
        }
        assert_eq!(
            parse("HashML-DSA").unwrap().parameter_set.as_deref(),
            Some("HashML-DSA")
        );
        let slh = parse("SLH-DSA-SHA2-128s-WITH-SHA256").unwrap();
        assert_eq!(slh.parameter_set.as_deref(), Some("HashSLH-DSA-SHA2-128s"));
        assert_eq!(slh.digest, Some(H::Sha256));
        assert_eq!(
            parse("HashSLH-DSA-SHA2-128s")
                .unwrap()
                .parameter_set
                .as_deref(),
            Some("HashSLH-DSA-SHA2-128s")
        );
        assert_eq!(
            parse("SLH-DSA-SHA2-128s").unwrap().parameter_set.as_deref(),
            Some("SLH-DSA-SHA2-128s")
        );
    }

    #[test]
    fn sha_512_with_a_shorter_output_is_its_own_hash_also_under_hmac() {
        for (written, hash) in [
            ("HmacSHA512/256", H::Sha512_256),
            ("HmacSHA512/224", H::Sha512_224),
            ("HMAC-SHA-512/256", H::Sha512_256),
            ("HMAC-SHA512", H::Sha512),
        ] {
            let spec = parse(written).unwrap();
            assert_eq!(spec.family, F::Hmac, "{written}");
            assert_eq!(spec.digest, Some(hash), "{written}");
        }
        // A number after the hash of an HMAC, without the slash, is the
        // length of the tag (RFC 2104, section 5).
        let cut = parse("HMAC-SHA512-256").unwrap();
        assert_eq!(cut.digest, Some(H::Sha512));
        assert_eq!((cut.tag_bits, cut.key_bits), (Some(256), None));
        assert_eq!(digest("SHA-512/256"), Some(H::Sha512_256));
    }

    #[test]
    fn a_short_tag_of_gcm_or_ccm_is_read_and_reads_back() {
        for (written, name, key, tag) in [
            ("ENCR_AES_CCM_8", "AES-CCM-64", None, Some(64)),
            ("ENCR_AES_CCM_12", "AES-CCM-96", None, Some(96)),
            ("ENCR_AES_CCM_16", "AES-CCM", None, None),
            ("ENCR_AES_CCM_8_IIV", "AES-CCM-64", None, Some(64)),
            ("ENCR_AES_GCM_8", "AES-GCM-64", None, Some(64)),
            ("ENCR_AES_GCM_12", "AES-GCM-96", None, Some(96)),
            ("ENCR_AES_GCM_16", "AES-GCM", None, None),
            ("ENCR_CAMELLIA_CCM_8", "CAMELLIA-CCM-64", None, Some(64)),
            ("AES-CCM-16-64-128", "AES-128-CCM-64", Some(128), Some(64)),
            ("AES-CCM-64-128-256", "AES-256-CCM", Some(256), None),
            ("AES-128-CCM-64", "AES-128-CCM-64", Some(128), Some(64)),
            ("AES-256-GCM-96", "AES-256-GCM-96", Some(256), Some(96)),
            // The size of a key behind the mode stays one.
            ("AES-GCM-256", "AES-256-GCM", Some(256), None),
            ("AES-GCM-128", "AES-128-GCM", Some(128), None),
            // The length of the IV stands last in the registry of CycloneDX,
            // and a tag of 128 bits is the usual one.
            ("AES-256-GCM-128", "AES-256-GCM", Some(256), None),
            ("AES-256-GCM-128-96", "AES-256-GCM", Some(256), None),
            ("AES-128-GCM-128-96", "AES-128-GCM", Some(128), None),
            (
                "AES-128-GCM-104-96",
                "AES-128-GCM-104",
                Some(128),
                Some(104),
            ),
            ("AES-GCM-128-96", "AES-GCM", None, None),
            ("AES-256-CCM-64-104", "AES-256-CCM-64", Some(256), Some(64)),
            ("CAMELLIA-256-GCM-128", "CAMELLIA-256-GCM", Some(256), None),
            ("AES-256-CBC-PKCS7-128", "AES-256-CBC", Some(256), None),
            ("AES-256-CTR-128", "AES-256-CTR", Some(256), None),
        ] {
            let read = parse(written).expect(written);
            assert_eq!(read.name(), name, "{written}");
            assert_eq!((read.key_bits, read.tag_bits), (key, tag), "{written}");
            assert_eq!(parse(name), Some(read), "{written}");
        }
        assert_eq!(parse("HMAC 256/64").unwrap().name(), "HMAC-SHA-256-64");
        // No length of a tag, and a mode without a tag.
        for name in [
            "AES-128-GCM-48",
            "AES-128-CCM-72",
            "AES-128-CBC-64",
            "AES-256-GCM-128-90",
            "AES-256-GCM-128-96-64",
            "AES-256-CCM-128-112",
            "AES-256-128-GCM",
            "AES-256-CBC-96",
        ] {
            assert_eq!(parse(name), None, "{name}");
        }
    }

    /// NIST SP 800-38A, section 6.3: CFB takes 1, 8, 64 or 128 bits at a time.
    /// Of a whole block it is the mode itself, and never the size of a key.
    #[test]
    fn the_bits_that_a_mode_takes_at_a_time_are_no_size_of_a_key() {
        for (written, name, key) in [
            ("AES-CFB128", "AES-CFB", None),
            ("aes-256-cfb128", "AES-256-CFB", Some(256)),
            ("AES-256-OFB128", "AES-256-OFB", Some(256)),
            ("CAMELLIA-256-CFB128", "CAMELLIA-256-CFB", Some(256)),
            ("bf-cfb64", "Blowfish-CFB", None),
            ("Blowfish-128-CFB64", "Blowfish-128-CFB", Some(128)),
            ("RC2-CFB64", "RC2-CFB", None),
            ("CAST5-OFB64", "CAST5-OFB", None),
            ("des-ede3-cfb64", "3DES-CFB", None),
            ("AES-128-CFB8", "AES-128-CFB8", Some(128)),
            // PKCS #11 has a mechanism for each: the mode is left open where
            // it has no name here.
            ("CKM_AES_CFB128", "AES-CFB", None),
            ("CKM_AES_CFB64", "AES", None),
            // A part of the block that has no name here leaves the mode open.
            ("AES-256-CFB64", "AES-256", Some(256)),
            ("AES-CFB64", "AES", None),
            ("AES-256-CFB64-PKCS7", "AES-256", Some(256)),
            ("CAMELLIA-128-CFB64", "CAMELLIA-128", Some(128)),
        ] {
            let read = parse(written).expect(written);
            assert_eq!(
                (read.name().as_str(), read.key_bits),
                (name, key),
                "{written}"
            );
        }
        for name in [
            "AES-256-OFB64",
            "AES-256-CFB32",
            "AES-256-CFB-64",
            "Blowfish-CFB128",
            "RC2-OFB128",
        ] {
            assert_eq!(parse(name), None, "{name}");
        }
    }

    #[test]
    fn the_number_behind_the_hash_of_an_hmac_is_the_length_of_the_tag() {
        // RFC 2104, section 5: HMAC-SHA1-80 is "output truncated to 80 bits".
        for (written, name, tag) in [
            ("HMAC-SHA1-80", "HMAC-SHA-1-80", 80),
            ("HMAC-SHA1-96", "HMAC-SHA-1-96", 96),
            ("HMACSHA1-96", "HMAC-SHA-1-96", 96),
            ("HMAC-MD5-96", "HMAC-MD5-96", 96),
            ("HMAC-SHA-256-64", "HMAC-SHA-256-64", 64),
            ("HMAC-SHA-256-96", "HMAC-SHA-256-96", 96),
            ("HMAC_SHA2_256_128", "HMAC-SHA-256-128", 128),
            ("HMAC-SHA2-512-256", "HMAC-SHA-512-256", 256),
            ("hmac-sha1-96-etm@openssh.com", "HMAC-SHA-1-96", 96),
            ("UMAC-64", "UMAC-64", 64),
        ] {
            let read = parse(written).unwrap();
            assert_eq!(read.name(), name, "{written}");
            assert_eq!(
                (read.tag_bits, read.key_bits),
                (Some(tag), None),
                "{written}"
            );
        }
        // No tag is longer than the hash it is cut from: the number can only
        // be the size of the key, and it does not stand in the name.
        let long = parse("HMAC-SHA1-256").unwrap();
        assert_eq!((long.tag_bits, long.key_bits), (None, Some(256)));
        assert_eq!(long.name(), "HMAC-SHA-1");
    }

    #[test]
    fn des_is_read_with_the_size_of_its_key() {
        for (written, name, bits) in [
            ("DES", "DES", None),
            ("DES-CBC", "DES-CBC", None),
            // FIPS 46-3: 56 bits, or 64 with the parity bits.
            ("DES-56", "DES", Some(56)),
            ("DES56", "DES", Some(56)),
            ("DES-64-CBC", "DES-CBC", Some(56)),
            ("DES40", "DES-40", Some(40)),
            ("DES-40-CBC", "DES-40-CBC", Some(40)),
            ("DES40-CBC", "DES-40-CBC", Some(40)),
        ] {
            let read = parse(written).unwrap();
            assert_eq!(read.name(), name, "{written}");
            assert_eq!(read.key_bits, bits, "{written}");
        }
        // Sizes DES does not have.
        for written in ["DES-128", "DES-41", "DES-CBC-57"] {
            assert_eq!(parse(written), None, "{written}");
        }
    }

    /// RFC 3526; the addendum to NIST SP 800-38A; RFC 4106, section 6, and
    /// RFC 4309, section 6; NIST SP 800-38G; Bouncy Castle.
    #[test]
    fn groups_alone_ciphertext_stealing_octets_of_a_tag_ff1_and_gctr() {
        for (written, name, bits, tag) in [
            ("modp3072", "FFDH-modp3072", Some(3072), None),
            ("MODP2048", "FFDH-modp2048", Some(2048), None),
            ("AES-256-CBC-CS1", "AES-256-CTS", Some(256), None),
            ("AES-128-CBC-CS2", "AES-128-CTS", Some(128), None),
            ("AES-256-CBC-CS3", "AES-256-CTS", Some(256), None),
            ("aes-128-cbc-cs3", "AES-128-CTS", Some(128), None),
            ("camellia-128-cbc-cs1", "CAMELLIA-128-CTS", Some(128), None),
            ("AES-256-GCM-16", "AES-256-GCM", Some(256), None),
            ("AES-256-GCM-12", "AES-256-GCM-96", Some(256), Some(96)),
            ("AES-256-GCM-8", "AES-256-GCM-64", Some(256), Some(64)),
            ("AES-128-CCM-16", "AES-128-CCM", Some(128), None),
            ("AES-256-CCM-12", "AES-256-CCM-96", Some(256), Some(96)),
            ("AES-256-CCM-8", "AES-256-CCM-64", Some(256), Some(64)),
            // A number of bits stays one.
            ("AES-256-GCM-96", "AES-256-GCM-96", Some(256), Some(96)),
            ("AES-256-FF1", "AES-256-FF1", Some(256), None),
            ("GOST28147/GCTR/NoPadding", "GOST28147-CTR", None, None),
        ] {
            let spec = parse(written).unwrap_or_else(|| panic!("{written}"));
            assert_eq!(spec.name(), name, "{written}");
            assert_eq!((spec.key_bits, spec.tag_bits), (bits, tag), "{written}");
        }
        for written in [
            "modp3000",
            "AES-256-CBC-CS4",
            "AES-256-GCM-CS1",
            "AES-256-CS1",
            "AES-256-GCM-10",
            "AES-256-GCM-16-8",
            "AES-256-CBC-16",
            "AES-256-FF3-1",
            "3DES-FF1",
            "AES-256-GCTR",
        ] {
            assert_eq!(parse(written), None, "{written}");
        }
    }

    /// The name of Salsa20 has no place for the size of its key. The size
    /// stands beside it, and it decides what the cipher is worth.
    #[test]
    fn salsa20_keeps_the_size_of_its_key_beside_its_name() {
        for (written, bits, slug) in [
            ("Salsa20", None, "salsa20"),
            ("Salsa20-256", Some(256), "salsa20-key-256"),
            ("SALSA20_128", Some(128), "salsa20-key-128"),
            ("Salsa20-80", Some(80), "salsa20-key-80"),
        ] {
            let spec = parse(written).unwrap();
            assert_eq!(
                (spec.family, spec.key_bits, spec.name(), spec.slug()),
                (F::Salsa20, bits, "Salsa20".to_string(), slug.to_string()),
                "{written}"
            );
        }
        // A form with fewer rounds is another cipher, and it has no key of
        // 192 or of 512 bits.
        for written in ["Salsa20/8", "Salsa20/12", "Salsa20-192", "Salsa20-512"] {
            assert_eq!(parse(written), None, "{written}");
        }
    }

    #[test]
    fn a_code_on_a_block_cipher_carries_the_key_size_of_the_cipher() {
        for (written, family, bits, name) in [
            ("AES-256-CMAC", F::Cmac, Some(256), "CMAC-AES-256"),
            ("CMAC-AES-128", F::Cmac, Some(128), "CMAC-AES-128"),
            ("AES-CMAC", F::Cmac, None, "CMAC-AES"),
            ("AES-256-GMAC", F::Gmac, Some(256), "AES-256-GMAC"),
            ("AES-128-GMAC", F::Gmac, Some(128), "AES-128-GMAC"),
            ("AES-GMAC", F::Gmac, None, "AES-GMAC"),
        ] {
            let spec = parse(written).unwrap();
            assert_eq!(spec.family, family, "{written}");
            assert_eq!(spec.key_bits, bits, "{written}");
            assert_eq!(spec.name(), name, "{written}");
            // The name this tool writes reads back as the same algorithm.
            assert_eq!(parse(&spec.name()).unwrap(), spec, "{written}");
        }
    }

    #[test]
    fn names_that_are_not_known_are_not_guessed_at() {
        for written in [
            "",
            // No size: which hash is meant is not said.
            "SHA",
            "Keccak-256",
            "DESCRIPTION",
            "ECMQV",
            "custom-cipher",
            "SipHash-2-5",
            "SipHash-128",
            "RC5-32/12",
            "A5",
            "SHA5/1",
            // No value of the tables of RFC 7518 (`A256GCM` is one, and is
            // read whole).
            "A512GCM",
            "the quick brown fox",
        ] {
            assert_eq!(parse(written), None, "{written}");
        }
        assert_eq!(parse(&"AES".repeat(100)), None);
    }

    #[test]
    fn a_word_of_a_scheme_or_a_mode_beside_a_hash_and_no_family_is_never_the_bare_hash() {
        // PSS, OAEP, PKCS1, MGF1, PBE and a mode say how an algorithm is
        // used. With no family in the name they have no place: the name is
        // not read, the family is not guessed from the word, and the reason
        // names the word.
        for (written, word) in [
            ("PSS-SHA-256", "PSS"),
            ("OAEP-SHA-256", "OAEP"),
            ("PKCS1-SHA-256", "PKCS1"),
            ("MGF1-SHA-256", "MGF1"),
            ("MGF1withSHA-256", "MGF1"),
            ("GCM-SHA-256", "GCM"),
            ("CBC-SHA-256", "CBC"),
            ("MGF1-SHA-1", "MGF1"),
            ("MGF1-MD5", "MGF1"),
            // Packed, in another case, the word last, a slash.
            ("pss_sha256", "PSS"),
            ("SHA256withMGF1", "MGF1"),
            ("SHA-256/OAEP", "OAEP"),
            ("sha3-256-gcm", "GCM"),
            ("PBEWithSHA256", "PBE"),
            ("PSS-SHA2", "PSS"),
            ("PSS-SHA2-256", "PSS"),
            ("PSS", "PSS"),
        ] {
            assert_eq!(
                parse(written),
                None,
                "{written}: {:?}",
                parse(written).map(|spec| spec.name())
            );
            let why = why_not_read(written).unwrap_or_default();
            assert!(
                why.contains(&format!("the word {word} ")),
                "{written}: {why}"
            );
        }
        // Two such words are both named.
        let why = why_not_read("OAEP-MGF1-SHA-1").unwrap_or_default();
        assert!(why.contains("OAEP") && why.contains("MGF1"), "{why}");
        // The hashes on their own are still the hash, in every spelling.
        for hash in [
            H::Md2,
            H::Md4,
            H::Md5,
            H::Sha1,
            H::Sha224,
            H::Sha256,
            H::Sha384,
            H::Sha512,
            H::Sha512_224,
            H::Sha512_256,
            H::Sha3_224,
            H::Sha3_256,
            H::Sha3_384,
            H::Sha3_512,
            H::Shake128,
            H::Shake256,
            H::Ripemd160,
            H::Sm3,
            H::Whirlpool,
            H::Blake2b512,
            H::Blake2s256,
            H::Gost3411,
            H::Gost3411_94,
            H::Gost3411_2012,
        ] {
            assert_eq!(parse(hash.name()), Some(hash.spec()), "{}", hash.name());
            assert_eq!(why_not_read(hash.name()), None, "{}", hash.name());
        }
        for (written, hash) in [
            ("SHA2-256", H::Sha256),
            ("sha256", H::Sha256),
            ("SHA-512/256", H::Sha512_256),
            ("SHA3-256", H::Sha3_256),
        ] {
            assert_eq!(parse(written), Some(hash.spec()), "{written}");
        }
        // With RSA in the name, the scheme has its place and stays RSA.
        for written in ["RSA-PSS-SHA-256", "RSASSA-PSS-SHA-256", "SHA256withRSA/PSS"] {
            let spec = parse(written).unwrap();
            assert_eq!(spec.family, F::Rsa, "{written}");
            assert_eq!(spec.rsa_scheme, Some(RsaScheme::Pss), "{written}");
            assert_eq!(spec.digest, Some(H::Sha256), "{written}");
        }
        // The names of protocols that the tables hold whole read as before.
        assert_eq!(name_of("curve25519-sha256"), "x25519");
        assert_eq!(name_of("ecdh-sha2-nistp256"), "ECDH-P-256");
        assert_eq!(name_of("hmac-sha2-256"), "HMAC-SHA-256");
        assert_eq!(name_of("ecdsa-sha2-nistp256"), "ECDSA-P-256");
    }

    #[test]
    fn sphincs_plus_with_robust_or_haraka_is_sphincs_plus_and_never_a_set_of_fips_205() {
        // The variant "robust" and the hash Haraka of SPHINCS+ are no part
        // of FIPS 205. Such a name is SPHINCS+, and the word stays in the
        // set, so that it is not the simple variant on SHAKE or SHA2.
        for (written, set) in [
            (
                "SPHINCS+-SHAKE256-128f-robust",
                "SPHINCS+-SHAKE-128f-robust",
            ),
            ("SPHINCS+-Haraka-128f-simple", "SPHINCS+-Haraka-128f"),
            ("SPHINCS+-Haraka-256s-robust", "SPHINCS+-Haraka-256s-robust"),
            ("sphincs+-sha2-192f-robust", "SPHINCS+-SHA2-192f-robust"),
            ("sphincsshake256128frobust", "SPHINCS+-SHAKE-128f-robust"),
            ("SPHINCSHARAKA128FSIMPLE", "SPHINCS+-Haraka-128f"),
        ] {
            let spec = parse(written);
            assert_eq!(
                spec.as_ref()
                    .map(|s| (s.family, s.parameter_set.as_deref())),
                Some((F::SphincsPlus, Some(set))),
                "{written}: {:?}",
                spec.as_ref().map(AlgorithmSpec::name)
            );
            let spec = spec.unwrap();
            // The name this tool writes reads back as the same.
            assert_eq!(parse(&spec.name()), Some(spec.clone()), "{written}");
        }
        // Not a name of SLH-DSA, not two hashes, not a further word.
        for written in [
            "SLH-DSA-SHAKE-128f-robust",
            "SLH-DSA-Haraka-128f",
            "SPHINCS+-Haraka-SHA2-128f",
            "SPHINCS+-SHAKE-128f-robust-MD5",
            "SPHINCS+-SHAKE-128f-robustly",
            "HashSLH-DSA-SHA2-128s-robust",
        ] {
            assert_eq!(
                parse(written),
                None,
                "{written}: {:?}",
                parse(written).map(|spec| spec.name())
            );
        }
    }

    #[test]
    fn a_post_quantum_name_is_put_together_only_when_every_piece_has_its_place() {
        // A number that is no parameter set, a further algorithm, a hash the
        // pure form does not take, a hash behind the set of SLH-DSA: the name
        // is not read, and the algorithm in front is not taken for it.
        for written in [
            "ML-DSA-99",
            "ML-KEM-999",
            "ML-DSA-87-AES-256",
            "ML-KEM-768-MD5",
            "ML-DSA-87-WITH-MD5",
            "ML-DSA-87-SHA512",
            // The table of identifiers names this form HASH-ML-DSA-87-WITH-SHA512.
            "ML-DSA-87-WITH-SHA512",
            "ML-KEM-768-512",
            "ML-DSA-44-65",
            "SLH-DSA-SHA2-128s-SHA512",
            "SLH-DSA-SHA2-128s-SHA256",
            "SLH-DSA-SHAKE-128s-SHAKE256",
            "slh-dsa-sha2-128s-sha512",
            "SLHDSASHA2128SSHA512",
            "SLH-DSA-SHA3-128s",
            "SLH-DSA-SHA2-128s-128f",
            "SLH-DSA-SHA512-SHA2-128s",
            "HashSLH-DSA-SHA2-128s-SHA256-MD5",
            "SLH-DSA-SHA2-128s-WITH-SHA256-SHA512",
            "Kyber768-1024",
        ] {
            assert_eq!(
                parse(written),
                None,
                "{written}: {:?}",
                parse(written).map(|spec| spec.name())
            );
        }
        // The pre-hash never replaces the hash of the set.
        for (written, set, hash) in [
            (
                "HashSLH-DSA-SHA2-128s-SHAKE256",
                "HashSLH-DSA-SHA2-128s",
                H::Shake256,
            ),
            (
                "HashSLH-DSA-SHA2-128s-WITH-SHAKE128",
                "HashSLH-DSA-SHA2-128s",
                H::Shake128,
            ),
            (
                "HashSLH-DSA-SHAKE-128s-SHA256",
                "HashSLH-DSA-SHAKE-128s",
                H::Sha256,
            ),
            (
                "SLH-DSA-SHAKE-256f-WITH-SHAKE256",
                "HashSLH-DSA-SHAKE-256f",
                H::Shake256,
            ),
        ] {
            let spec = parse(written);
            assert_eq!(
                spec.as_ref().and_then(|s| s.parameter_set.as_deref()),
                Some(set),
                "{written}: {:?}",
                spec.as_ref().map(AlgorithmSpec::name)
            );
            assert_eq!(spec.and_then(|s| s.digest), Some(hash), "{written}");
        }
        // Every name of ML-DSA, ML-KEM and SLH-DSA in the vendored table of
        // identifiers reads as its own set and pre-hash.
        let mut wrong = Vec::new();
        for (oid, written, meaning) in crate::knowledge::oid_table::TABLE {
            let (family, set, hash) = match meaning {
                crate::knowledge::oids::Meaning::Pq(family, set) => (*family, *set, None),
                crate::knowledge::oids::Meaning::HashPq(family, set, hash) => {
                    (*family, *set, Some(*hash))
                }
                _ => continue,
            };
            if !matches!(family, F::MlDsa | F::MlKem | F::SlhDsa) {
                continue;
            }
            let read = parse(written);
            let got = read
                .as_ref()
                .map(|s| (s.family, s.parameter_set.as_deref(), s.digest));
            if got != Some((family, Some(set), hash)) {
                wrong.push(format!("{oid} {written}: {got:?}"));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    #[test]
    fn a_word_read_in_a_name_with_a_family_has_its_place_or_the_name_is_not_read() {
        // A way to use RSA beside another family, a mode beside no cipher,
        // PBE beside no cipher, two ways that contradict each other: the
        // word has no place in what the rest makes.
        for written in [
            "ECDSA-PSS-SHA-256",
            "DSA-OAEP",
            "HMAC-MGF1-SHA-256",
            "HMAC-SHA-256-GCM",
            "ML-KEM-768-CBC",
            "PBE-HMAC-SHA256",
            "RSA-OAEP-PSS-SHA-256",
            "RSASSA-OAEP",
            "RSAES-PSS",
            "AES-GCM-CBC",
            "ECDH-P-256-P-384",
            "RSA-P-256",
            "EdDSA-P-256",
            "ML-KEM-768-X25519-PSS",
            "XChaCha20-SHA256",
            "Argon2id-GCM",
            // A number below 512 after OAEP with no digest could be the size
            // of a hash: it is not taken for the size of the key. (The value
            // `RSA-OAEP-256` of RFC 7518 is read whole, as its table says,
            // and so are `RSA-OAEP-384` and `RSA-OAEP-512` of the registry.)
            "RSA-OAEP-224",
            "RSA-PSS-384",
            "RSA-2048-128",
        ] {
            assert_eq!(
                parse(written),
                None,
                "{written}: {:?}",
                parse(written).map(|spec| spec.name())
            );
        }
        // Where the word has its place, the name reads as before.
        for (written, expected) in [
            ("RSA/ECB/OAEPWithSHA-256AndMGF1Padding", "RSA-OAEP-SHA-256"),
            ("RSA/ECB/PKCS1Padding", "RSA-PKCS1-1.5"),
            ("SHA256withRSAandMGF1", "RSA-PSS-SHA-256"),
            ("PBEWithHmacSHA256AndAES_128", "AES-128"),
            ("PBEWithMD5AndDES", "DES"),
            ("AES_256/GCM/NoPadding", "AES-256-GCM"),
            ("XChaCha20-Poly1305", "XChaCha20-Poly1305"),
            ("MLDSA65-RSA3072-PSS-SHA512", "MLDSA65-RSA3072-PSS-SHA512"),
            // The sizes this tool writes for small keys are read back.
            ("RSA-PKCS1-1.5-SHA-256-128", "RSA-PKCS1-1.5-SHA-256-128"),
            ("RSA-128", "RSA-128"),
            ("DSA-384-SHA-1", "DSA-384-SHA-1"),
            ("FFDH-384", "FFDH-384"),
        ] {
            assert_eq!(name_of(written), expected, "{written}");
        }
    }

    #[test]
    fn a_name_this_tool_writes_reads_back_to_the_same_algorithm_with_no_second_meaning() {
        let rsa = |scheme, bits| AlgorithmSpec::new(F::Rsa).scheme(scheme).bits(bits);
        let xcbc = AlgorithmSpec::new(F::Cmac).set("AES-XCBC");
        let sm2 = |family| AlgorithmSpec::new(family).on(Curve::Sm2);
        for (spec, written) in [
            // The size of an OAEP or PSS key with no digest stands right
            // after RSA, where no digest can be meant.
            (rsa(RsaScheme::Oaep, 384), "RSA-384-OAEP"),
            (rsa(RsaScheme::Pss, 384), "RSA-384-PSS"),
            (rsa(RsaScheme::Oaep, 256), "RSA-256-OAEP"),
            (rsa(RsaScheme::Pss, 512), "RSA-512-PSS"),
            (rsa(RsaScheme::Oaep, 2048), "RSA-2048-OAEP"),
            // After a named digest the size stays where it was.
            (
                rsa(RsaScheme::Pss, 384).with_digest(H::Sha384),
                "RSA-PSS-SHA-384-384",
            ),
            (
                rsa(RsaScheme::Oaep, 2048).with_digest(H::Sha1),
                "RSA-OAEP-SHA-1-2048",
            ),
            // The curve SM2 beside an algorithm on curves.
            (sm2(F::Ec), "EC-SM2"),
            (sm2(F::Ecdsa), "ECDSA-SM2"),
            (sm2(F::Ecdsa).with_digest(H::Sha256), "ECDSA-SM2-SHA-256"),
            (sm2(F::Ecdsa).with_digest(H::Sm3), "ECDSA-SM2-SM3"),
            (sm2(F::Ecdh), "ECDH-SM2"),
            (sm2(F::Ecdh).ephemeral(), "ECDHE-SM2"),
            (sm2(F::Ecies), "ECIES-SM2"),
            // AES-XCBC-MAC (RFC 3566), which this tool keeps beside CMAC.
            (xcbc.clone(), "CMAC-AES-XCBC"),
            // The code, not the cipher.
            (
                AlgorithmSpec::new(F::TripleDes).mode(Mode::CbcMac),
                "3DES-CBC-MAC",
            ),
            (xcbc.clone().bits(128), "CMAC-AES-XCBC-128"),
        ] {
            assert_eq!(spec.name(), written);
            assert_eq!(parse(written), Some(spec), "{written}");
        }
        // SM2 alone is the family SM2, as before.
        assert_eq!(parse("SM2"), Some(AlgorithmSpec::new(F::Sm2)));
        for written in [
            // A bare number behind OAEP or PSS with no other clue: not settled
            // (`RSA-OAEP-384` is a value of the JOSE registry, read whole).
            "RSA-OAEP-224",
            "RSA-PSS-384",
            "RSA-PSS-160",
            "RSASSA-PSS-256",
            "RSA-OAEP-MGF1-384",
            // A size before the scheme and another number behind it.
            "RSA-384-OAEP-256",
            "RSA-384-PSS-384",
            "RSA-2048-PSS-256",
            // SM2 beside another curve, or beside no algorithm on curves.
            "EC-SM2-P-256",
            "ECDSA-P-256-SM2",
            "EC-SM2-secp160r1",
            "RSA-SM2",
            "SM2-EC",
            "ML-KEM-768-SM2",
            // RFC 3566 (section 4.1): "Key lengths other than 128-bits MUST
            // NOT be supported". XCBC is on AES and beside CMAC only.
            "CMAC-AES-XCBC-256",
            "CMAC-AES-XCBC-192",
            "CMAC-XCBC",
            "CMAC-3DES-XCBC",
            "GMAC-AES-XCBC",
            "HMAC-SHA-256-XCBC",
            "AES-XCBC",
            "XCBC",
        ] {
            assert_eq!(
                parse(written),
                None,
                "{written}: {:?}",
                parse(written).map(|spec| spec.name())
            );
        }
    }

    #[test]
    fn the_jose_names_of_rfc_7518_are_read_whole_as_its_tables_say() {
        let rsa = |scheme, digest: Option<HashAlg>| {
            let mut spec = AlgorithmSpec::new(F::Rsa).scheme(scheme);
            spec.digest = digest;
            spec
        };
        let hmac = |digest| AlgorithmSpec::new(F::Hmac).with_digest(digest);
        let ecdsa = |curve, digest| AlgorithmSpec::new(F::Ecdsa).on(curve).with_digest(digest);
        let aes = |bits, mode| AlgorithmSpec::new(F::Aes).bits(bits).mode(mode);
        let table = [
            ("HS256", hmac(H::Sha256)),
            ("HS384", hmac(H::Sha384)),
            ("HS512", hmac(H::Sha512)),
            ("RS256", rsa(RsaScheme::Pkcs1v15Signature, Some(H::Sha256))),
            ("RS384", rsa(RsaScheme::Pkcs1v15Signature, Some(H::Sha384))),
            ("RS512", rsa(RsaScheme::Pkcs1v15Signature, Some(H::Sha512))),
            ("ES256", ecdsa(Curve::P256, H::Sha256)),
            ("ES384", ecdsa(Curve::P384, H::Sha384)),
            ("ES512", ecdsa(Curve::P521, H::Sha512)),
            ("PS256", rsa(RsaScheme::Pss, Some(H::Sha256))),
            ("PS384", rsa(RsaScheme::Pss, Some(H::Sha384))),
            ("PS512", rsa(RsaScheme::Pss, Some(H::Sha512))),
            ("RSA1_5", rsa(RsaScheme::Pkcs1v15Encryption, None)),
            // Only in a field of JOSE does it mean SHA-1: in a name it states
            // no hash.
            ("RSA-OAEP", rsa(RsaScheme::Oaep, None)),
            ("RSA-OAEP-256", rsa(RsaScheme::Oaep, Some(H::Sha256))),
            ("A128KW", aes(128, Mode::Kw)),
            ("A192KW", aes(192, Mode::Kw)),
            ("A256KW", aes(256, Mode::Kw)),
            ("ECDH-ES", AlgorithmSpec::new(F::Ecdh).ephemeral()),
            ("A128GCMKW", aes(128, Mode::Gcm)),
            ("A192GCMKW", aes(192, Mode::Gcm)),
            ("A256GCMKW", aes(256, Mode::Gcm)),
            (
                "A128CBC-HS256",
                aes(128, Mode::CbcHmac).with_digest(H::Sha256),
            ),
            (
                "A192CBC-HS384",
                aes(192, Mode::CbcHmac).with_digest(H::Sha384),
            ),
            (
                "A256CBC-HS512",
                aes(256, Mode::CbcHmac).with_digest(H::Sha512),
            ),
            ("A128GCM", aes(128, Mode::Gcm)),
            ("A192GCM", aes(192, Mode::Gcm)),
            ("A256GCM", aes(256, Mode::Gcm)),
        ];
        for (name, want) in &table {
            assert_eq!(parse(name).as_ref(), Some(want), "{name}");
            assert_eq!(pieces(name), Pieces::default(), "{name}");
        }
        // The values that name no algorithm: not identified, and the reason
        // says what the table says.
        for name in ["none", "dir"] {
            assert_eq!(parse(name), None, "{name}");
            assert_eq!(pieces(name), Pieces::default(), "{name}");
            let why = why_not_read(name).unwrap_or_default();
            assert!(why.contains("RFC 7518"), "{name}: {why}");
        }
        // The values are case-sensitive; space around one is taken off; a
        // value with more behind it is no value of the tables.
        assert_eq!(parse("rsa-oaep-256"), None);
        assert_eq!(parse("Rs256"), None);
        assert_eq!(
            parse(" RSA-OAEP-256 ").and_then(|s| s.digest),
            Some(H::Sha256)
        );
        assert_ne!(
            parse("RSA-OAEP-256-MD5").and_then(|s| s.digest),
            Some(H::Sha256)
        );
        assert_eq!(parse("HS257"), None);
        // The RSA values state what the key is used for.
        for name in ["RS256", "PS512", "RSA1_5", "RSA-OAEP-256"] {
            assert!(rsa_use_stated(name), "{name}");
        }
    }

    #[test]
    fn a_jose_value_that_names_two_algorithms_is_its_key_management_with_the_wrap_kept() {
        let ecdh = AlgorithmSpec::new(F::Ecdh).ephemeral();
        let pbes2 = |digest| AlgorithmSpec::new(F::Pbkdf2).with_digest(digest);
        for (name, want, wrap) in [
            ("ECDH-ES+A128KW", ecdh.clone(), "A128KW"),
            ("ECDH-ES+A192KW", ecdh.clone(), "A192KW"),
            ("ECDH-ES+A256KW", ecdh.clone(), "A256KW"),
            ("PBES2-HS256+A128KW", pbes2(H::Sha256), "A128KW"),
            ("PBES2-HS384+A192KW", pbes2(H::Sha384), "A192KW"),
            ("PBES2-HS512+A256KW", pbes2(H::Sha512), "A256KW"),
        ] {
            assert_eq!(parse(name).as_ref(), Some(&want), "{name}");
            assert_eq!(jose_key_wrap(name), Some(wrap), "{name}");
            assert_eq!(jose_key_wrap(&format!(" {name}\n")), Some(wrap), "{name}");
            assert_eq!(why_not_read(name), None, "{name}");
            assert_eq!(pieces(name), Pieces::default(), "{name}");
            assert!(!rsa_use_stated(name), "{name}");
        }
        // Other letters, another wrap, a second wrap, a value with no wrap:
        // no value of the tables with a wrap, and none is read as one.
        for name in [
            "ecdh-es+a128kw",
            "Ecdh-Es+A128KW",
            "ECDH-ES+A512KW",
            "ECDH-ES+A128KW+A128KW",
            "ECDH-ES+A128GCMKW",
            "PBES2-HS256+A256KW",
            "PBES2-HS256",
            "PBES2+A128KW",
        ] {
            assert_eq!(jose_key_wrap(name), None, "{name}");
            assert_eq!(
                parse(name),
                None,
                "{name}: {:?}",
                parse(name).map(|s| s.name())
            );
        }
        for name in ["ECDH-ES", "A128KW", "dir", "RSA-OAEP"] {
            assert_eq!(jose_key_wrap(name), None, "{name}");
        }
    }

    #[test]
    fn a_curve_name_is_a_curve_only_when_a_table_holds_it() {
        // Shaped like the curves of SEC 2, ANSI X9.62 and Brainpool, held by
        // no table: no curve, and a name with one is not read.
        for name in [
            "brainpoolP161r1",
            "secp112r3",
            "sect163k2",
            "secp600r1",
            "secp100r1",
            "brainpoolP512r9",
            "secp521x9",
            "prime256v2",
            "secp384z1",
            "secp224r2",
            "c2pnb163v9",
            "SECP112R3",
        ] {
            assert_eq!(named_curve_of(name), None, "{name}");
            assert_eq!(parse(name), None, "{name}");
            for whole in [
                format!("EC-{name}"),
                format!("ECDSA-{name}-SHA-256"),
                format!("ECDH {name}"),
            ] {
                assert_eq!(parse(&whole), None, "{whole}");
            }
        }
        assert_eq!(parse("EC-secp256r2"), None);
        // Every curve of the code's table of identifiers and of both copies
        // of the vendored registry that has the shape such a name has is
        // still read: by its name, or by the word for it.
        let registry = |schema: &str| -> Vec<String> {
            let value: serde_json::Value = serde_json::from_str(schema).unwrap();
            value["definitions"]["ellipticCurvesEnum"]["enum"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap().rsplit('/').next().unwrap().to_string())
                .collect()
        };
        let mut held: Vec<String> = crate::knowledge::oid_table::TABLE
            .iter()
            .filter(|(_, _, meaning)| {
                matches!(
                    meaning,
                    crate::knowledge::oids::Meaning::Curve(_)
                        | crate::knowledge::oids::Meaning::CurveNamed(_)
                )
            })
            .map(|(_, written, _)| (*written).to_string())
            .collect();
        held.extend(registry(include_str!(
            "../../schemas/cryptography-defs.schema.json"
        )));
        held.extend(registry(include_str!(
            "../../schemas/cryptography-defs.tag-1.7.schema.json"
        )));
        let shaped = |name: &str| {
            let lower = name.to_ascii_lowercase();
            [
                "brainpoolp",
                "secp",
                "sect",
                "prime",
                "c2pnb",
                "c2tnb",
                "c2onb",
            ]
            .iter()
            .find_map(|start| lower.strip_prefix(start))
            .is_some_and(|rest| {
                let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
                digits > 0 && rest.len() == digits + 2
            })
        };
        let mut read = 0;
        for name in held.iter().filter(|name| shaped(name)) {
            assert!(
                named_curve_of(name).is_some() || curve(name).is_some(),
                "{name}"
            );
            let whole = format!("EC-{name}");
            assert!(parse(&whole).is_some(), "{whole}");
            read += 1;
        }
        assert!(read >= 140, "{read}");
        // The X9.62 spelling of the registry is read too.
        assert_eq!(named_curve_of("c2pnb176w1").as_deref(), Some("c2pnb176w1"));
        assert_eq!(named_curve_of("c2pnb176v1").as_deref(), Some("c2pnb176v1"));
    }

    #[test]
    fn cast_and_five_written_apart_are_the_word_cast5() {
        // A separator inside a known name changes nothing: CAST5 is CAST-128
        // (RFC 9580, lines 4922 and 7184), however the two are written.
        for (name, bits, mode) in [
            ("CAST-5", None, None),
            ("CAST 5", None, None),
            ("CAST_5", None, None),
            ("CAST.5", None, None),
            ("CAST/5", None, None),
            ("CAST\t5", None, None),
            ("cast-5", None, None),
            (" CAST/5\t", None, None),
            ("CAST-5-CBC", None, Some(Mode::Cbc)),
            ("CAST 5 40", Some(40), None),
        ] {
            let spec = parse(name);
            assert_eq!(
                spec.as_ref().map(|s| (s.family, s.key_bits, s.mode)),
                Some((F::Cast5, bits, mode)),
                "{name:?}"
            );
            assert_eq!(why_not_read(name), None, "{name:?}");
        }
        // Another number, or more digits, is not CAST5.
        for name in ["CAST0", "CAST-40", "CAST-05", "CAST-55", "CAST-2560"] {
            assert_eq!(parse(name), None, "{name:?}");
            assert!(
                !pieces(name).named.iter().any(|s| s.family == F::Cast5),
                "{name:?}"
            );
        }
    }

    #[test]
    fn old_ciphers_and_hashes_are_read_by_the_names_of_the_lists_that_hold_them() {
        for (written, name) in [
            // OpenSSL, `openssl list -cipher-algorithms`
            ("RC5-CBC", "RC5-CBC"),
            ("RC5-ECB", "RC5-ECB"),
            ("DESX-CBC", "DESX-CBC"),
            ("desx", "DESX"),
            ("gost89", "GOST28147"),
            ("gost89-cnt", "GOST28147-CTR"),
            ("gost89-cbc", "GOST28147-CBC"),
            ("magma-ctr", "Magma-CTR"),
            ("magma-ctr-acpkm", "Magma-CTR"),
            ("kuznyechik-ecb", "Kuznyechik-ECB"),
            ("kuznyechik-ctr-acpkm", "Kuznyechik-CTR"),
            ("SipHash", "SipHash"),
            // PKCS #11
            ("CKM_RC5_CBC_PAD", "RC5-CBC"),
            ("CKK_RC5", "RC5"),
            ("CKM_SKIPJACK_CBC64", "Skipjack-CBC"),
            ("CKM_SKIPJACK_CFB8", "Skipjack-CFB8"),
            ("CKM_RIPEMD128", "RIPEMD-128"),
            ("CKM_RIPEMD128_HMAC", "HMAC-RIPEMD-128"),
            // Windows, the registry of IKEv2, Java
            ("CALG_RC5", "RC5"),
            ("CALG_DESX", "DESX"),
            ("CALG_SKIPJACK", "Skipjack"),
            ("ENCR_RC5", "RC5-CBC"),
            ("RC6/CBC/PKCS5Padding", "RC6-CBC"),
            ("RC5-64", "RC5"),
            ("RIPEMD128withRSA", "RSA-PKCS1-1.5-RIPEMD-128"),
            // With the bits of a word, the rounds and the bytes of the key
            ("RC5-32/12/16", "RC5-128"),
            ("RC5-32/12/16-CBC", "RC5-128-CBC"),
            ("RC5-128", "RC5-128"),
            ("RC6-32/20/32", "RC6-256"),
            // The registry of CycloneDX
            ("Skipjack", "Skipjack"),
            ("CAST6", "CAST6"),
            ("SipHash-2-4", "SipHash-2-4"),
            ("siphash13", "SipHash-1-3"),
            ("RIPEMD-256", "RIPEMD-256"),
            ("RIPEMD-320", "RIPEMD-320"),
            ("A5/1", "A5/1"),
            ("a5/2", "A5/2"),
            ("CMEA", "CMEA"),
            // Kerberos: the cipher and the hash inside
            ("des-cbc-md4", "DES-CBC-MD4"),
            ("des-cbc-md5", "DES-CBC-MD5"),
            ("des3-cbc-md5", "3DES-CBC-MD5"),
            ("des-cbc-raw", "DES-CBC"),
            ("arcfour-hmac", "RC4-128"),
        ] {
            let spec = parse(written);
            assert_eq!(
                spec.as_ref().map(AlgorithmSpec::name).as_deref(),
                Some(name),
                "{written}"
            );
            // The name that is written reads back to the same algorithm.
            assert_eq!(parse(name), spec, "{name}");
        }
    }

    #[test]
    fn a_word_is_read_as_a_family_only_when_it_is_that_family() {
        // CAST5 is CAST-128 (RFC 9580, lines 4922 and 7184).
        for (name, bits) in [
            ("CAST5", None),
            ("CAST", None),
            ("CAST-128", Some(128)),
            ("CAST128", Some(128)),
            ("CAST5-128", Some(128)),
            ("CAST5-40", Some(40)),
        ] {
            let spec = parse(name);
            assert_eq!(
                spec.as_ref().map(|s| (s.family, s.key_bits)),
                Some((F::Cast5, bits)),
                "{name}"
            );
        }
        // CAST-256 is CAST6 (RFC 2612), a family of its own. The number is
        // its name and no size of a key.
        for (name, bits, mode) in [
            ("CAST6", None, None),
            ("CAST-6", None, None),
            ("CAST 6", None, None),
            ("CAST-256", None, None),
            ("CAST256", None, None),
            ("CAST6-CBC", None, Some(Mode::Cbc)),
            ("CAST-256-ECB", None, Some(Mode::Ecb)),
            ("CAST6-192-CBC", Some(192), Some(Mode::Cbc)),
        ] {
            let spec = parse(name);
            assert_eq!(
                spec.as_ref().map(|s| (s.family, s.key_bits, s.mode)),
                Some((F::Cast6, bits, mode)),
                "{name}"
            );
        }
        // "CAST" with any other number is neither: not read, not cut into a
        // piece of CAST5, its name kept.
        for name in ["CAST-40", "CAST-55", "CAST-40-CBC", "CAST-40-MD5"] {
            assert_eq!(
                parse(name),
                None,
                "{name}: {:?}",
                parse(name).map(|s| s.name())
            );
            assert!(
                !pieces(name).named.iter().any(|s| s.family == F::Cast5),
                "{name}: {:?}",
                pieces(name)
            );
            // No reading of its words is another algorithm than MD5.
            assert!(
                pieces(name).named.iter().all(|s| s.family == F::Md5),
                "{name}"
            );
        }
        // A word of another algorithm beside it is still that algorithm.
        assert_eq!(
            pieces("CAST-40-MD5")
                .named
                .iter()
                .map(|s| s.family)
                .collect::<Vec<_>>(),
            vec![F::Md5]
        );
        // A CAST cipher is a block cipher: the mode beside it is kept, so
        // that a weak mode keeps its finding.
        assert_eq!(pieces("CAST-40-ECB").modes, vec![Mode::Ecb]);
        assert_eq!(pieces("CAST-40-CBC").modes, vec![Mode::Cbc]);
        // A piece that is no word on its own still stands in a run that its
        // own reader reads: names of SLH-DSA and SPHINCS+ keep their runs.
        assert!(
            why_not_read("SLH-DSA-SHA2-128s-SHA512").is_some_and(|why| why.contains("SHA512")),
            "{:?}",
            why_not_read("SLH-DSA-SHA2-128s-SHA512")
        );
        assert!(pieces("SPHINCS+-SHAKE256-128f-simple-MD5")
            .named
            .iter()
            .any(|s| s.family == F::SphincsPlus));
        // No other name that is not read keeps a mode on its own.
        assert!(pieces("FOO-ECB").modes.is_empty());
        assert!(pieces("ML-KEM-768-ECB").modes.is_empty());
        assert!(pieces("AES-ECB-FOO").modes.is_empty());
    }

    #[test]
    fn a_key_size_is_kept_where_a_reading_of_the_words_places_it() {
        let sizes = |name: &str| -> Vec<(Family, u32)> {
            pieces(name)
                .named
                .iter()
                .filter_map(|spec| Some((spec.family, spec.key_bits?)))
                .collect()
        };
        // Right at a family whose size decides a finding, in a run of
        // neighbours beside a piece that has no place.
        for (name, family, bits) in [
            ("RSA-512-FOO", F::Rsa, 512),
            ("RSA512-FOO", F::Rsa, 512),
            ("RSA-1024-FOO", F::Rsa, 1024),
            ("RSA-2048-FOO", F::Rsa, 2048),
            ("RSASSA-512-FOO", F::Rsa, 512),
            ("RSA-384-PSS-FOO", F::Rsa, 384),
            ("DSA-512-FOO", F::Dsa, 512),
            ("FFDHE-512-FOO", F::Dh, 512),
            ("FFDH-768-FOO", F::Dh, 768),
            ("ElGamal-768-FOO", F::ElGamal, 768),
            ("FOO-RSA-512", F::Rsa, 512),
            ("RSA-PSS-512-FOO", F::Rsa, 512),
            ("0-RSA-512", F::Rsa, 512),
            ("512DH1", F::Dh, 512),
            ("DH-RSA-1024", F::Rsa, 1024),
        ] {
            assert!(
                sizes(name).contains(&(family, bits)),
                "{name}: {:?}",
                sizes(name)
            );
        }
        // A number is never the size of a family it does not stand right at:
        // across another word (`RSA-FOO-512`, the size of AES beside RSA),
        // written together with another word, behind the P of a curve or a
        // stem, or behind a dot between two digits (`X9.42`).
        for (name, family, bits) in [
            ("RSA-FOO-512", F::Rsa, 512),
            ("RSA-CBC-512", F::Rsa, 512),
            ("DH-RSA-1024", F::Dh, 1024),
            ("TLS_RSA_WITH_AES_128_CCM", F::Rsa, 128),
            ("SRP-RSA-AES-128-CBC-SHA", F::Rsa, 128),
            ("X9.42 DH", F::Dh, 42),
            ("X9.42-DH", F::Dh, 42),
            ("x9.42dh", F::Dh, 42),
            ("RSA-OAEP-384", F::Rsa, 384),
            ("RSA-PSS-384", F::Rsa, 384),
            ("RSA-2048-SHA-256-FOO", F::Rsa, 256),
            ("RSA-2048-AES-128-FOO", F::Rsa, 128),
            ("ECDHE-RSA-AES256-GCM-SHA384", F::Rsa, 256),
            ("P-192-DH", F::Dh, 192),
            ("P192DH", F::Dh, 192),
            ("DH-SHA-256-FOO", F::Dh, 256),
        ] {
            assert!(
                !sizes(name).contains(&(family, bits)),
                "{name}: {:?}",
                sizes(name)
            );
        }
        assert_eq!(sizes("FOO-512"), vec![]);
    }

    #[test]
    fn a_name_that_is_not_read_keeps_the_algorithms_its_words_name() {
        use std::collections::BTreeSet;
        let families = |name: &str| -> BTreeSet<Family> {
            pieces(name).named.iter().map(|spec| spec.family).collect()
        };
        let set = |families: &[Family]| families.iter().copied().collect::<BTreeSet<_>>();
        let has = |name: &str, want: &AlgorithmSpec| pieces(name).named.contains(want);
        // The rows that were not approved, or weak, before every piece of a
        // name had to have its place.
        assert!(has("MGF1-MD5", &H::Md5.spec()));
        assert_eq!(families("MGF1-MD5"), set(&[F::Md5]));
        // Sets that do not exist: 640 and 348864 are read.
        assert_eq!(families("FrodoKEM-641"), set(&[F::FrodoKem]));
        assert_eq!(
            families("Classic-McEliece-348865"),
            set(&[F::ClassicMcEliece])
        );
        assert_eq!(families("Falcon-512-MD5"), set(&[F::Falcon, F::Md5]));
        assert_eq!(families("X25519-RC4"), set(&[F::Xdh, F::Rc4]));
        assert!(pieces("HMAC-GOSTR3411-2012-256")
            .named
            .iter()
            .any(|s| s.family == F::Hmac && s.digest == Some(H::Gost3411_2012)));
        assert_eq!(families("ML-KEM-768-MD5"), set(&[F::MlKem, F::Md5]));
        // Each run is read as a whole name is. A number below 16 is no key
        // size: `RSA-1-RC4` gives RSA with no size. In `RSA-RC4-1` the
        // number stands at RC4, not at RSA.
        assert!(has("RSA-1-RC4", &AlgorithmSpec::new(F::Rsa)));
        assert!(!has("RSA-1-RC4", &AlgorithmSpec::new(F::Rsa).bits(1)));
        assert!(!has("RSA-RC4-1", &AlgorithmSpec::new(F::Rsa).bits(1)));
        assert!(has("RSA-RC4-1", &AlgorithmSpec::new(F::Rsa)));
        // CAST-40 is not CAST5: no reading of its words is an algorithm.
        assert_eq!(families("CAST-40"), set(&[]));
        assert!(pieces("RSA-MD5-AES")
            .named
            .iter()
            .any(|s| (s.family, s.digest) == (F::Rsa, Some(H::Md5))));
        assert_eq!(families("MD5-FrodoKEM-640"), set(&[F::Md5, F::FrodoKem]));
        // Packed, in another case, with spaces: the same.
        assert_eq!(families("x25519rc4"), set(&[F::Xdh, F::Rc4]));
        assert_eq!(families(" falcon-512 md5 "), set(&[F::Falcon, F::Md5]));
        // A word this tool does not know is left out of every reading.
        assert_eq!(families("FOO-MD5"), set(&[F::Md5]));
        assert_eq!(families("FrodoKEM-640-FOO"), set(&[F::FrodoKem]));
        assert_eq!(families("DESCRIPTION-X"), set(&[]));
        // A name that is read has no pieces: it is the algorithm.
        assert_eq!(pieces("ML-KEM-768"), Pieces::default());
        assert_eq!(pieces("SHA-256"), Pieces::default());
        // A long name of pieces that are no words ends, with nothing.
        let long = vec!["Q"; 99].join("-");
        assert_eq!(pieces(&long), Pieces::default());
        // What could not be placed is said.
        let why = |name: &str| why_not_read(name).unwrap_or_default();
        assert!(why("FrodoKEM-641").contains("the word 641 could not be placed"));
        assert!(why("X25519-RC4").contains("the word RC4 could not be placed"));
        // A number after the hash of HMAC is read as the size of its key, so
        // the run is `HMAC-GOSTR3411-2012`.
        assert!(why("HMAC-GOSTR3411-2012-256").contains("the word 256 could not be placed"));
        assert!(why("HMAC-MD5-SHA-1").contains("the word SHA-1 could not be placed"));
        assert!(why("Falcon-512-SHA-256").contains("the word SHA-256 could not be placed"));
        assert!(why("ML-DSA-87-WITH-MD5").contains("the word MD5 could not be placed"));
        assert!(why("MGF1-MD5").contains("the word MGF1 could not be placed"));
        assert_eq!(why_not_read("FOO-MD5"), None);
    }

    #[test]
    fn this_tools_own_names_are_read_back() {
        let specs = [
            AlgorithmSpec::new(F::Rsa).bits(2048),
            AlgorithmSpec::new(F::Rsa)
                .bits(3072)
                .scheme(RsaScheme::Pkcs1v15Signature)
                .with_digest(H::Sha256),
            // The registry has one name for signing and for encrypting with
            // this padding: the name alone reads as neither.
            AlgorithmSpec::new(F::Rsa)
                .bits(2048)
                .scheme(RsaScheme::Pkcs1v15),
            AlgorithmSpec::new(F::Rsa)
                .bits(4096)
                .scheme(RsaScheme::Pss)
                .with_digest(H::Sha384),
            AlgorithmSpec::new(F::Rsa)
                .bits(2048)
                .scheme(RsaScheme::Oaep)
                .with_digest(H::Sha1),
            AlgorithmSpec::new(F::Dsa).bits(2048).with_digest(H::Sha256),
            AlgorithmSpec::new(F::Dh).bits(2048),
            AlgorithmSpec::new(F::Dh)
                .bits(3072)
                .set("ffdhe3072")
                .ephemeral(),
            AlgorithmSpec::new(F::ElGamal).bits(2048),
            AlgorithmSpec::new(F::Ec).on(Curve::P256),
            AlgorithmSpec::new(F::Ecdsa)
                .on(Curve::P384)
                .with_digest(H::Sha384),
            AlgorithmSpec::new(F::Ecdsa).on(Curve::BrainpoolP256r1),
            AlgorithmSpec::new(F::Ecdh).on(Curve::P256),
            AlgorithmSpec::new(F::Ecdh).on(Curve::P521).ephemeral(),
            AlgorithmSpec::new(F::Ecies).on(Curve::Secp256k1),
            AlgorithmSpec::new(F::EdDsa).on(Curve::Ed25519),
            AlgorithmSpec::new(F::EdDsa).on(Curve::Ed448),
            AlgorithmSpec::new(F::Xdh).on(Curve::Curve25519),
            AlgorithmSpec::new(F::Xdh).on(Curve::Curve448),
            AlgorithmSpec::new(F::MlKem).set("ML-KEM-768"),
            AlgorithmSpec::new(F::MlDsa).set("ML-DSA-87"),
            AlgorithmSpec::new(F::SlhDsa).set("SLH-DSA-SHA2-192f"),
            AlgorithmSpec::new(F::Kyber).set("Kyber1024"),
            AlgorithmSpec::new(F::Falcon).set("Falcon-1024"),
            AlgorithmSpec::new(F::Lms),
            AlgorithmSpec::new(F::Aes).bits(256).mode(Mode::Gcm),
            AlgorithmSpec::new(F::Aes).bits(128).mode(Mode::Cbc),
            AlgorithmSpec::new(F::Aes).bits(256).mode(Mode::Kw),
            AlgorithmSpec::new(F::Aes).bits(128).mode(Mode::Ocb),
            AlgorithmSpec::new(F::Aes),
            AlgorithmSpec::new(F::TripleDes).mode(Mode::Cbc),
            AlgorithmSpec::new(F::Des).mode(Mode::Cbc),
            AlgorithmSpec::new(F::Rc4).bits(40),
            AlgorithmSpec::new(F::Rc2).bits(40).mode(Mode::Cbc),
            AlgorithmSpec::new(F::Camellia).bits(256).mode(Mode::Cbc),
            AlgorithmSpec::new(F::ChaCha20).set("ChaCha20-Poly1305"),
            AlgorithmSpec::new(F::ChaCha20),
            H::Md5.spec(),
            H::Sha1.spec(),
            H::Sha256.spec(),
            H::Sha512.spec(),
            H::Sha512_256.spec(),
            H::Sha3_384.spec(),
            H::Shake256.spec(),
            H::Ripemd160.spec(),
            H::Sm3.spec(),
            AlgorithmSpec::new(F::Hmac).with_digest(H::Sha256),
            AlgorithmSpec::new(F::Hmac).with_digest(H::Sha512).tag(256),
            AlgorithmSpec::new(F::Umac).tag(64),
            AlgorithmSpec::new(F::Gmac),
            AlgorithmSpec::new(F::Poly1305),
            AlgorithmSpec::new(F::Poly1305).set("Poly1305-AES"),
            AlgorithmSpec::new(F::Pbkdf2).with_digest(H::Sha256),
            AlgorithmSpec::new(F::Pbkdf1).with_digest(H::Md5),
            AlgorithmSpec::new(F::Scrypt),
            AlgorithmSpec::new(F::Argon2).set("Argon2id"),
            AlgorithmSpec::new(F::Bcrypt),
            AlgorithmSpec::new(F::BcryptPbkdf),
            AlgorithmSpec::new(F::Hkdf).with_digest(H::Sha256),
            AlgorithmSpec::new(F::Pkcs12Kdf).with_digest(H::Sha1),
            AlgorithmSpec::new(F::EvpBytesToKey).with_digest(H::Md5),
            AlgorithmSpec::new(F::OpenPgpS2k)
                .set("iterated-salted")
                .with_digest(H::Sha1),
            AlgorithmSpec::new(F::Md5Crypt),
            AlgorithmSpec::new(F::Sha512Crypt),
            AlgorithmSpec::new(F::Yescrypt),
            AlgorithmSpec::new(F::JksKeyProtector),
        ];
        let mut wrong = Vec::new();
        for spec in specs {
            let name = spec.name();
            let back = parse(&name);
            if back.as_ref() != Some(&spec) {
                wrong.push(format!("{name}: {back:?}"));
            }
        }
        assert!(wrong.is_empty(), "not read back:\n{}", wrong.join("\n"));
    }

    /// The names of WTLS hold dashes and a number that is no size, and a curve
    /// of X9.62 has two spellings: a key on any curve of the table is judged
    /// from a list as it was from its file.
    #[test]
    fn a_key_on_every_curve_of_the_table_reads_back() {
        use crate::knowledge::{oid_table::TABLE, oids::Meaning};
        use crate::model::{Asset, Basis, Occurrence};
        let mut specs: Vec<AlgorithmSpec> = Vec::new();
        for (_, _, meaning) in TABLE {
            for family in [F::Ec, F::Ecdsa, F::Ecdh] {
                let spec = match meaning {
                    Meaning::Curve(curve) => AlgorithmSpec::new(family).on(*curve),
                    // The kind of a field, and no curve.
                    Meaning::CurveNamed("prime-field") => continue,
                    Meaning::CurveNamed(name) => AlgorithmSpec::new(family).set(*name),
                    _ => continue,
                };
                if family == F::Ecdsa {
                    specs.push(spec.clone().with_digest(H::Sha1));
                    specs.push(spec.clone().with_digest(H::Sha256));
                }
                specs.push(spec);
            }
        }
        assert!(specs.len() > 300, "{}", specs.len());
        let different: Vec<String> = specs
            .iter()
            .filter(|spec| parse(&spec.name()).as_ref() != Some(spec))
            .map(|spec| format!("{}: {:?}", spec.name(), parse(&spec.name())))
            .collect();
        assert!(different.is_empty(), "{}", different.join("\n"));
        for spec in specs {
            let asset = Asset::algorithm(spec, Basis::Read, Occurrence::at("a"));
            crate::ingest::must_read_back(&asset);
        }
    }

    #[test]
    fn a_curve_of_wtls_is_read_only_as_a_whole_name() {
        let on = |family, curve: &str| Some(AlgorithmSpec::new(family).set(curve));
        // In any case, alone, and with the hash of the signature.
        for (name, read) in [
            (
                "EC-WAP-WSG-IDM-ECID-WTLS9",
                on(F::Ec, "wap-wsg-idm-ecid-wtls9"),
            ),
            (
                "wap-wsg-idm-ecid-wtls12",
                on(F::Ec, "wap-wsg-idm-ecid-wtls12"),
            ),
            (
                "ECDSA_wap-wsg-idm-ecid-wtls1_SHA1",
                on(F::Ecdsa, "wap-wsg-idm-ecid-wtls1").map(|spec| spec.with_digest(H::Sha1)),
            ),
        ] {
            assert_eq!(parse(name), read, "{name}");
        }
        // A number that no curve has, letters beside the name, two curves, and
        // an algorithm that has none.
        for name in [
            "EC-wap-wsg-idm-ecid-wtls",
            "EC-wap-wsg-idm-ecid-wtls2",
            "EC-wap-wsg-idm-ecid-wtls13",
            "EC-wap-wsg-idm-ecid-wtls99999999999999999999",
            "EC-wap-wsg-idm-ecid-wtls1x",
            "ECxwap-wsg-idm-ecid-wtls1",
            "ECDSA-wap-wsg-idm-ecid-wtls1-wap-wsg-idm-ecid-wtls8",
            "ECDSA-wap-wsg-idm-ecid-wtls1-secp112r1",
            "ECDSA-P-256-wap-wsg-idm-ecid-wtls1",
            "AES-256-wap-wsg-idm-ecid-wtls1",
            "\u{212a}-wap-wsg-idm-ecid-wtls1-\u{0130}",
        ] {
            assert_eq!(parse(name), None, "{name}");
        }
        for (text, read) in [
            (
                "wtls/wap-wsg-idm-ecid-wtls1",
                CurveText::Held("wap-wsg-idm-ecid-wtls1".to_string()),
            ),
            (
                "wap-wsg-idm-ecid-wtls8",
                CurveText::Held("wap-wsg-idm-ecid-wtls8".to_string()),
            ),
            (
                "wtls/wap-wsg-idm-ecid-wtls3",
                CurveText::Held("sect163k1".to_string()),
            ),
            ("bls/BLS12-377", CurveText::Unread),
        ] {
            assert_eq!(curve_text(text), Some(read), "{text}");
        }
    }

    /// The groups of IKE on curves, as the registry of CycloneDX lists them:
    /// each with its body, alone, and in other letters.
    #[test]
    fn every_curve_of_the_oakley_groups_is_read() {
        let named = |bits: u32, curve| (format!("{bits}-bit Random ECP Group"), curve);
        let held = |number: u32| {
            let name = format!("Oakley Group {number}");
            (name.clone(), CurveText::Held(name))
        };
        let groups = [
            named(192, CurveText::Named(Curve::P192)),
            named(224, CurveText::Named(Curve::P224)),
            named(256, CurveText::Named(Curve::P256)),
            named(384, CurveText::Named(Curve::P384)),
            named(521, CurveText::Named(Curve::P521)),
            held(3),
            held(4),
        ];
        let of_the_registry: Vec<&RegistryCurve> = registry_curve_names()
            .iter()
            .filter(|curve| curve.body == "oakley")
            .collect();
        assert_eq!(of_the_registry.len(), groups.len());
        for (name, read) in &groups {
            assert!(of_the_registry.iter().any(|curve| curve.name == *name));
            for text in [
                format!("oakley/{name}"),
                format!("OAKLEY/{}", name.to_uppercase()),
                name.clone(),
            ] {
                assert_eq!(curve_text(&text).as_ref(), Some(read), "{text}");
            }
        }
        // Groups that are no curves, and numbers that no group has.
        for name in [
            "oakley/Oakley Group 14",
            "Oakley Group 2",
            "oakley/255-bit Random ECP Group",
        ] {
            assert_eq!(curve_text(name), None, "{name}");
        }
        // A key on one of the two that have no other name reads back.
        for number in [3, 4] {
            let curve = format!("Oakley Group {number}");
            for family in [F::Ec, F::Ecdsa, F::Ecdh, F::Ecies] {
                let spec = AlgorithmSpec::new(family).set(curve.as_str());
                assert_eq!(parse(&spec.name()).as_ref(), Some(&spec), "{}", spec.name());
                let asset = crate::model::Asset::algorithm(
                    spec,
                    crate::model::Basis::Read,
                    crate::model::Occurrence::at("a"),
                );
                crate::ingest::must_read_back(&asset);
            }
        }
        for name in [
            "ECDH-Oakley Group 2",
            "ECDH-Oakley Group 33",
            "Oakley Group 14",
        ] {
            assert_eq!(parse(name), None, "{name}");
        }
    }

    #[test]
    fn whether_an_rsa_name_says_what_the_key_is_used_for() {
        for stated in [
            "RSASSA-PKCS1-v1_5",
            "RSAES-PKCS1-v1_5",
            "SHA256withRSA",
            "RSA-PSS",
            "RSA-OAEP",
            "RSA/ECB/PKCS1Padding",
            "RSA-PKCS1-1.5-SHA-256-2048",
        ] {
            assert!(rsa_use_stated(stated), "{stated}");
        }
        // The name the registry gives to signing and to encrypting alike.
        for open in ["RSA-PKCS1-1.5", "RSA-PKCS1-1.5-2048", "RSA", "RSA-2048", ""] {
            assert!(!rsa_use_stated(open), "{open}");
        }
        // The scheme that is read says the same.
        for (name, scheme) in [
            ("RSA-NoPadding", RsaScheme::NoPadding),
            ("RSA-2048-NoPadding", RsaScheme::NoPadding),
            ("RSA-PKCS1-1.5", RsaScheme::Pkcs1v15),
            ("RSA-PKCS1-1.5-2048", RsaScheme::Pkcs1v15),
            ("RSA-PKCS1", RsaScheme::Pkcs1v15),
            ("CKM_RSA_PKCS", RsaScheme::Pkcs1v15),
            ("RSA_PKCS1_PADDING", RsaScheme::Pkcs1v15),
            ("RSAES-PKCS1-v1_5", RsaScheme::Pkcs1v15Encryption),
            ("RSA/ECB/PKCS1Padding", RsaScheme::Pkcs1v15Encryption),
            ("RSA/None/PKCS1Padding", RsaScheme::Pkcs1v15Encryption),
            ("RSA//PKCS1Padding", RsaScheme::Pkcs1v15Encryption),
            ("RSAEncryptionPadding.Pkcs1", RsaScheme::Pkcs1v15Encryption),
            (
                "ENCRYPTION_PADDING_RSA_PKCS1",
                RsaScheme::Pkcs1v15Encryption,
            ),
            ("RSASignaturePadding.Pkcs1", RsaScheme::Pkcs1v15Signature),
            ("SIGNATURE_PADDING_RSA_PKCS1", RsaScheme::Pkcs1v15Signature),
            ("RSA1_5", RsaScheme::Pkcs1v15Encryption),
            ("RSASSA-PKCS1-v1_5", RsaScheme::Pkcs1v15Signature),
            ("SHA256withRSA", RsaScheme::Pkcs1v15Signature),
            ("CKM_SHA256_RSA_PKCS", RsaScheme::Pkcs1v15Signature),
        ] {
            assert_eq!(
                parse(name).and_then(|spec| spec.rsa_scheme),
                Some(scheme),
                "{name}"
            );
            assert_eq!(
                rsa_use_stated(name),
                !matches!(scheme, RsaScheme::Pkcs1v15 | RsaScheme::NoPadding),
                "{name}"
            );
        }
        for name in [
            "RSA/ECB/NoPadding",
            "RSA/None/NoPadding",
            "RSA-NoPadding-2048",
        ] {
            let scheme = parse(name).and_then(|spec| spec.rsa_scheme);
            assert_eq!(scheme, Some(RsaScheme::NoPadding), "{name}");
        }
        for (name, scheme) in [
            ("NONEwithRSA", RsaScheme::NoHash),
            ("NONEWITHRSA-2048", RsaScheme::NoHash),
            ("NONEwithRSASSA-PSS", RsaScheme::Pss),
            ("NONEwithRSAandMGF1", RsaScheme::Pss),
        ] {
            let read = parse(name).and_then(|spec| spec.rsa_scheme);
            assert_eq!(read, Some(scheme), "{name}");
        }
        assert!(!rsa_use_stated("RSA-NoPadding-2048"));
        // A transformation of Java, and names with a padding of a cipher.
        let raw = |name: &str| parse(name).and_then(|spec| spec.rsa_scheme);
        assert_eq!(raw("RSA/ECB/NoPadding"), Some(RsaScheme::NoPadding));
        assert_eq!(raw("RSA/None/NoPadding"), Some(RsaScheme::NoPadding));
        assert_eq!(raw("RSA"), None);
        assert_eq!(raw("AES/GCM/NoPadding"), None);
        assert!(!rsa_use_stated(&"RSASSA".repeat(100)));
    }

    #[test]
    fn text_that_is_too_long_for_a_name_is_not_looked_at() {
        let long = "SHA-256 ".repeat(100);
        assert_eq!(digest(&long), None);
        assert_eq!(curve(&"P-256 ".repeat(100)), None);
        assert_eq!(mode(&"GCM ".repeat(100)), None);
        assert_eq!(digest(" sha256 "), Some(H::Sha256));
    }

    #[test]
    fn every_family_name_of_the_registry_is_read_as_its_family() {
        let mut wrong = Vec::new();
        for family in Family::ALL {
            let spec = AlgorithmSpec::new(*family);
            let Some(written) = registry::family(&spec) else {
                continue;
            };
            // Several families of this tool share one name of the registry.
            let expected = match family {
                F::Xdh => F::Ecdh,
                F::Gmac => F::Aes,
                F::Shake => F::Sha3,
                F::Gost3410 | F::Gost28147 | F::Gost3411 => continue,
                other => *other,
            };
            let read = parse(written).map(|spec| spec.family);
            // SHA-1 and the MD hashes are read as the hash itself.
            let read = match (read, expected) {
                (Some(F::Sha1), F::Sha1)
                | (Some(F::Md2), F::Md2)
                | (Some(F::Md4), F::Md4)
                | (Some(F::Md5), F::Md5) => continue,
                (read, _) => read,
            };
            if read != Some(expected) {
                wrong.push(format!("{written}: {read:?}, expected {expected:?}"));
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }

    #[test]
    fn curves_digests_and_modes_by_name() {
        for known in Curve::ALL {
            assert_eq!(curve(known.name()), Some(*known), "{}", known.name());
            assert_eq!(
                curve(known.registry_name()),
                Some(*known),
                "{}",
                known.registry_name()
            );
        }
        assert_eq!(curve("prime256v1"), Some(Curve::P256));
        assert_eq!(curve("nistp384"), Some(Curve::P384));
        assert_eq!(curve("not a curve"), None);
        assert_eq!(digest("sha256"), Some(H::Sha256));
        assert_eq!(digest("SHA-512/224"), Some(H::Sha512_224));
        assert_eq!(digest("SHA3-512"), Some(H::Sha3_512));
        assert_eq!(digest("AES"), None);
        assert_eq!(mode("gcm"), Some(Mode::Gcm));
        assert_eq!(mode("other"), None);
    }

    #[test]
    fn the_parts_of_a_name_are_its_runs_of_neighbours() {
        assert_eq!(parse("rsa_pkcs1_sha256_legacy"), parse("rsa_pkcs1_sha256"));
        assert!(pieces("rsa_pkcs1_sha256_legacy").named.is_empty());
        use std::collections::BTreeSet;
        // A name that is not read as a whole, and the runs of words that
        // stand next to each other in it, are read alone and lie inside no
        // longer such run. No word is read with a word across another one.
        for (name, runs) in [
            (
                "TLS_RSA_WITH_AES_128_CCM",
                vec!["RSA_WITH", "WITH_AES_128_CCM"],
            ),
            ("SRP-RSA-AES-128-CBC-SHA", vec!["RSA", "AES-128-CBC"]),
            ("X9.42 DH FOO", vec!["DH"]),
            ("X9.42-DHX-DH", vec!["DH"]),
            ("x9.42dh", vec!["DH"]),
            ("des3-cbc-md5-foo", vec!["des3-cbc-md5"]),
            ("DES-EDE3-CFB1-FOO", vec!["DES-EDE3-CFB1"]),
            ("DES-EDE3-CFB8-FOO", vec!["DES-EDE3-CFB8"]),
            ("rsa_pkcs1_sha256_unlisted", vec!["rsa_pkcs1_sha256"]),
            ("PRF_HMAC_MD5_FOO", vec!["HMAC_MD5"]),
            ("DSA-NSEC4-SHA1", vec!["DSA", "SHA1"]),
            // A name of the table of SSH, as it is written.
            ("x509-ssh-rsa", vec!["ssh-rsa"]),
            ("x509-ssh-dss", vec!["ssh-dss"]),
            ("RSA-CBC-MD5", vec!["RSA", "MD5"]),
            ("RSACBCMD5", vec!["RSA", "MD5"]),
            ("rsa.cbc.md5", vec!["RSA", "MD5"]),
            ("DSA-CBC-SHA1", vec!["DSA", "SHA1"]),
            ("RSA-FOO-512", vec!["RSA"]),
            ("AES-FOO-128-ECB", vec!["AES"]),
            ("AES1ECB", vec!["AES"]),
            // A number below 16 is no key size: `0-RSA` and `DH1` are not
            // read.
            ("0-RSA-512", vec!["RSA-512"]),
            ("512DH1", vec!["512DH"]),
            // A number in the middle starts no run.
            ("X9_42_DH", vec!["DH"]),
            ("AES-128-RSA", vec!["AES-128", "RSA"]),
            ("P-192-DES", vec!["P-192", "DES"]),
            ("P-192-DH", vec!["P-192", "DH"]),
            ("RSA-OAEP-224", vec!["RSA-OAEP"]),
            ("RSA-1024-OAEP-384", vec!["RSA-1024-OAEP"]),
            (
                "FOO-BAR-BAZ-QUX-ZAP-ZIP-RSA-CBC-MD5-QAZ",
                vec!["RSA", "MD5"],
            ),
        ] {
            let want: BTreeSet<AlgorithmSpec> = runs
                .iter()
                .map(|run| parse(run).unwrap_or_else(|| panic!("{run} is not read")))
                .collect();
            let found: BTreeSet<AlgorithmSpec> = pieces(name).named.into_iter().collect();
            assert_eq!(
                found.iter().map(AlgorithmSpec::name).collect::<Vec<_>>(),
                want.iter().map(AlgorithmSpec::name).collect::<Vec<_>>(),
                "{name}"
            );
            assert_eq!(found, want, "{name}");
        }
    }

    #[test]
    fn a_key_size_is_said_only_where_the_name_writes_it_at_its_family() {
        // Every size the reading of a name gives: of the name read as a
        // whole, else of each run of its neighbours.
        let sizes = |name: &str| -> Vec<(Family, u32)> {
            parse(name)
                .map_or_else(|| pieces(name).named, |spec| vec![spec])
                .iter()
                .filter_map(|spec| Some((spec.family, spec.key_bits?)))
                .collect()
        };
        // The sizes of the public-key algorithms whose size is a modulus.
        let moduli = |name: &str| -> Vec<(Family, u32)> {
            sizes(name)
                .into_iter()
                .filter(|(family, _)| matches!(family, F::Rsa | F::Dh | F::Dsa | F::ElGamal))
                .collect()
        };
        let families = |name: &str| -> Vec<Family> {
            parse(name)
                .map_or_else(|| pieces(name).named, |spec| vec![spec])
                .iter()
                .map(|spec| spec.family)
                .collect()
        };
        // X9.42 is the name of a standard, with any separator: its 42 is no
        // size of DH, and the name keeps what DH gives, whether a list holds
        // it as a whole (PKCS #11, OpenSSL) or not.
        for name in [
            "X9_42_DH",
            "x9-42-dh",
            "CKK_X9_42_DH",
            "CKM_X9_42_DH_DERIVE",
            "CKM_X9_42_DH_KEY_PAIR_GEN",
            "CKM_X9_42_DH_HYBRID_DERIVE",
            "CKM_X9_42_DH_PARAMETER_GEN",
            "ckm_x9_42_dh_derive",
            "X9 42 DH",
            "X9.42_DH",
        ] {
            assert_eq!(sizes(name), vec![], "{name}");
            assert_eq!(families(name), vec![F::Dh], "{name}");
        }
        // A word belongs to one run only: the 128 of AES-128 is no key of
        // RSA, the 768 of ML-KEM-768 no key of ElGamal. A number in the
        // middle of a name starts no run.
        for (name, family) in [
            ("AES-128-RSA", F::Rsa),
            ("aes_128_rsa", F::Rsa),
            ("AES 128 RSA", F::Rsa),
            ("AES-256-DH", F::Dh),
            ("AES-128-ElGamal", F::ElGamal),
            ("3DES-168-RSA", F::Rsa),
            ("ML-KEM-768-ElGamal", F::ElGamal),
            ("FOO-512-RSA", F::Rsa),
        ] {
            assert!(
                !sizes(name).iter().any(|(found, _)| *found == family),
                "{name}: {:?}",
                sizes(name)
            );
            assert!(families(name).contains(&family), "{name}");
        }
        assert!(sizes("AES-128-RSA").contains(&(F::Aes, 128)));
        // A size right behind its family, or a first word with its family
        // right after it, and no other.
        for (name, want) in [
            ("512-RSA", vec![(F::Rsa, 512)]),
            ("512DH", vec![(F::Dh, 512)]),
            ("DH512", vec![(F::Dh, 512)]),
            ("RSA-512-FOO", vec![(F::Rsa, 512)]),
            ("FOO-RSA-512", vec![(F::Rsa, 512)]),
            ("RSA-PSS-512-FOO", vec![(F::Rsa, 512)]),
            ("0-RSA-512", vec![(F::Rsa, 512)]),
            ("512DH1", vec![(F::Dh, 512)]),
            ("0DH512", vec![(F::Dh, 512)]),
            ("1DH512", vec![(F::Dh, 512)]),
            ("0-DSA-1024", vec![(F::Dsa, 1024)]),
            ("512-FOO-RSA", vec![]),
            ("RSA-7-1024", vec![]),
            ("7-DH", vec![]),
            ("SHA-256-7-RSA", vec![]),
        ] {
            assert_eq!(moduli(name), want, "{name}");
        }
        // A number below 16 is no key size, wherever it stands.
        for family in ["RSA", "DH", "FFDH", "DSA", "ElGamal"] {
            for bits in 0..16 {
                for name in [
                    format!("{family}-{bits}"),
                    format!("{bits}-{family}"),
                    format!("{family}{bits}"),
                    format!("{bits}{family}"),
                    format!("{bits}-{family}-2048"),
                ] {
                    assert!(
                        !moduli(&name).iter().any(|(_, found)| *found < 16),
                        "{name}: {:?}",
                        moduli(&name)
                    );
                }
            }
        }
    }

    #[test]
    fn a_number_below_128_at_a_public_key_family_is_no_key_size() {
        // The readings of a name: the name read as a whole, else each run of
        // its neighbours.
        let readings = |name: &str| -> Vec<AlgorithmSpec> {
            parse(name).map_or_else(|| pieces(name).named, |spec| vec![spec])
        };
        // The sizes of the public-key algorithms whose size is a modulus.
        let moduli = |name: &str| -> Vec<(Family, u32)> {
            readings(name)
                .iter()
                .filter(|spec| matches!(spec.family, F::Rsa | F::Dh | F::Dsa | F::ElGamal))
                .filter_map(|spec| Some((spec.family, spec.key_bits?)))
                .collect()
        };
        let families =
            |name: &str| -> Vec<Family> { readings(name).iter().map(|spec| spec.family).collect() };
        // A group number, a version or a count (rows of another tool's
        // document), and the same with other separators and letter case:
        // the family, and no size. In `DH-2-1024` the 1024 does not stand
        // at DH.
        // A whole name is the group of that number in the registry of IKEv2
        // (`numbered_group`).
        for (name, size) in [("dh2", 1024), ("dh5", 1536), ("dh14", 2048), ("dh16", 4096)] {
            assert_eq!(moduli(name), [(F::Dh, size)], "{name}");
        }
        for name in [
            "dh19", "DH19", "DH 19", "DH-19", "DH_19", "DHE19", "dh 19", "Dh19",
        ] {
            let read = parse(name).unwrap();
            assert_eq!((read.family, read.curve), (F::Ecdh, Some(Curve::P256)));
        }
        assert_eq!(parse("dh31").unwrap().family, F::Xdh);
        for (name, family) in [
            ("dh1", F::Dh),
            ("dh99", F::Dh),
            ("DH19-FOO", F::Dh),
            ("ECP256 (DH19)", F::Dh),
            ("aes256-sha2_512;dh19", F::Dh),
            ("RSA-7", F::Rsa),
            ("RSA-3-PSS", F::Rsa),
            ("RSA-7-SHA-256", F::Rsa),
            ("DH-2-1024", F::Dh),
            ("FFDH-19", F::Dh),
            ("ffdhe19", F::Dh),
            ("DH.127", F::Dh),
            ("DSA-19", F::Dsa),
            ("ElGamal-64", F::ElGamal),
            ("RSA-127", F::Rsa),
            ("127-RSA", F::Rsa),
        ] {
            assert_eq!(moduli(name), vec![], "{name}");
            assert!(
                families(name).contains(&family),
                "{name}: {:?}",
                families(name)
            );
        }
        // Every number below 128, behind, before and glued to each family,
        // also before a size: no size below 128.
        for family in ["RSA", "DH", "DHE", "FFDH", "FFDHE", "DSA", "ElGamal"] {
            for bits in 0..128 {
                for name in [
                    format!("{family}-{bits}"),
                    format!("{family}_{bits}"),
                    format!("{family} {bits}"),
                    format!("{family}{bits}"),
                    format!("{bits}-{family}"),
                    format!("{bits}{family}"),
                    format!("{bits}-{family}-2048"),
                    format!("{family}-{bits}-2048"),
                ] {
                    assert!(
                        !moduli(&name).iter().any(|(_, found)| *found < 128),
                        "{name}: {:?}",
                        moduli(&name)
                    );
                }
            }
        }
        // From 128 bits up a size right at its family is read, as before.
        for (name, want) in [
            ("RSA-512", vec![(F::Rsa, 512)]),
            ("RSA-256", vec![(F::Rsa, 256)]),
            ("RSA-128", vec![(F::Rsa, 128)]),
            ("DH-768", vec![(F::Dh, 768)]),
            ("DH-512", vec![(F::Dh, 512)]),
            ("DH-128", vec![(F::Dh, 128)]),
            ("DSA-1024", vec![(F::Dsa, 1024)]),
            ("512DH", vec![(F::Dh, 512)]),
            ("0-RSA-512", vec![(F::Rsa, 512)]),
            ("512DH1", vec![(F::Dh, 512)]),
        ] {
            assert_eq!(moduli(name), want, "{name}");
        }
    }

    #[test]
    fn single_des_is_never_read_in_a_name_of_triple_des() {
        // The families of the reading of a name: of the name read as a
        // whole, else of each run of its neighbours.
        let families = |name: &str| -> Vec<Family> {
            parse(name)
                .map_or_else(|| pieces(name).named, |spec| vec![spec])
                .iter()
                .map(|spec| spec.family)
                .collect()
        };
        // Triple DES with two keys or three: the number of keys, the key
        // size, the key material of RFC 2246, EDE. Names of PKCS #11, SSL 2,
        // OpenSSL, and the marks alone; hostile: letter case, separators,
        // glued to a word that is not known.
        for name in [
            "CKK_DES2",
            "CKM_DES2_KEY_GEN",
            "CKM_PBE_SHA1_DES2_EDE_CBC",
            "SSL2_DES_192_EDE3_CBC_WITH_MD5",
            "SSL_CK_DES_192_EDE3_CBC_WITH_MD5",
            "SSL_CK_DES_192_EDE3_CBC_WITH_SHA",
            "TLS_DES_192_EDE3_CBC_WITH_MD5",
            "PBE-SHA1-2DES",
            "DES2",
            "DES3",
            "2DES",
            "3DES",
            "DES_EDE",
            "DES_EDE2",
            "DES_EDE3",
            "DES_192_EDE3",
            "DES-168",
            "DES-112",
            "DESede",
            "des2",
            "des_ede2_cbc",
            "des-192-ede3-cbc",
            "FOO-2DES",
            "FOO_DES2_BAR",
            "2DES-FOO",
            "DES 168",
        ] {
            let found = families(name);
            assert!(found.contains(&F::TripleDes), "{name}: {found:?}");
            assert!(!found.contains(&F::Des), "{name}: {found:?}");
        }
        // Single DES stays single DES, also with a number that is no mark of
        // triple DES: 8 bytes of key material (RFC 2246), 40 bits for export.
        for name in [
            "DES",
            "DES-CBC",
            "ENCR_DES",
            "des-cbc-md5",
            "CKM_DES_CBC",
            "CKM_PBE_MD2_DES_CBC",
            "TLS_DES_64_CBC_WITH_MD5",
            "DES40-FOO",
        ] {
            let found = families(name);
            assert!(found.contains(&F::Des), "{name}: {found:?}");
            assert!(!found.contains(&F::TripleDes), "{name}: {found:?}");
        }
    }

    #[test]
    fn single_des_is_never_read_where_a_mark_of_triple_des_stands_anywhere_in_the_name() {
        let families = |name: &str| -> Vec<Family> {
            parse(name)
                .map_or_else(|| pieces(name).named, |spec| vec![spec])
                .iter()
                .map(|spec| spec.family)
                .collect()
        };
        // A mark of triple DES away from the word DES: TRIPLE, two keys or
        // three (with or without a separator before KEY), EDE, a number of
        // keys or bits right beside DES. Names of NSS and PKCS #12; hostile:
        // letter case, separators, the mark before DES or after its mode.
        for name in [
            "TRIPLE_DES",
            "TRIPLE_DES_3KEY",
            "SEC_OID_PKCS12_PBE_WITH_SHA1_AND_TRIPLE_DES_CBC",
            "SEC_OID_PKCS12_V2_PBE_WITH_SHA1_AND_3KEY_TRIPLE_DES_CBC",
            "SEC_OID_PKCS12_V2_PBE_WITH_SHA1_AND_2KEY_TRIPLE_DES_CBC",
            "PBE_SHA1_DES3",
            "triple_des",
            "Triple_Des_Cbc",
            "DES_THREE_KEY",
            "des-two-key",
            "DES 2KEY",
            "DES_3_KEY",
            "DES_CBC_TWOKEY",
            "DES_CBC_ThreeKey",
            "DES_CBC_3KEYS",
            "3_KEY_DES_CBC",
            "TWO-KEY-DES",
            "FOO_EDE_DES_CBC",
            "FOO_3_DES_CBC",
            "FOO_DES_CBC_TDEA",
        ] {
            let found = families(name);
            assert!(found.contains(&F::TripleDes), "{name}: {found:?}");
            assert!(!found.contains(&F::Des), "{name}: {found:?}");
        }
        // Names that this module does not read: never single DES.
        for name in [
            "pbeWithSHAAnd3-KeyTripleDES-CBC",
            "pbeWithSHAAnd2-KeyTripleDES-CBC",
        ] {
            assert!(!families(name).contains(&F::Des), "{name}");
        }
        // Single DES stays where nothing marks triple DES: a key with no
        // count, one key, four, a number glued to another word, the size of
        // a hash or a curve before DES.
        for name in [
            "DES",
            "DES-CBC",
            "ENCR_DES",
            "CKM_DES_CBC",
            "des-cbc-md5",
            "TLS_RSA_WITH_DES_CBC_SHA",
            "DES_KEY",
            "DES_CBC_1KEY",
            "DES_CBC_4_KEY",
            "CKM_PBE_MD2_DES_CBC",
            "SSL2_DES_64_CBC_WITH_MD5",
            "SHA-3-DES",
            "P-192-DES",
        ] {
            let found = families(name);
            assert!(found.contains(&F::Des), "{name}: {found:?}");
            assert!(!found.contains(&F::TripleDes), "{name}: {found:?}");
        }
        for name in ["3DES", "DES-EDE3-CBC"] {
            assert_eq!(families(name), vec![F::TripleDes], "{name}");
        }
    }

    #[test]
    fn dsa_glued_after_a_word_that_ends_in_a_digit_is_part_of_that_word() {
        let families = |name: &str| -> Vec<Family> {
            parse(name)
                .map_or_else(|| pieces(name).named, |spec| vec![spec])
                .iter()
                .map(|spec| spec.family)
                .collect()
        };
        // SM2 and DSA with no separator are the word SM2: what SM2 gives,
        // and nothing of DSA. Hostile: letter case, DSS, a curve before it.
        for name in ["SM2DSA", "sm2dsa", "Sm2Dsa", "SM2DSS"] {
            assert_eq!(parse(name), Some(AlgorithmSpec::new(F::Sm2)), "{name}");
        }
        for name in ["SM2DSA-SM3", "FOO_SM2DSA", "ED25519DSA"] {
            let found = families(name);
            assert!(!found.contains(&F::Dsa), "{name}: {found:?}");
        }
        assert!(families("SM2DSA-SM3").contains(&F::Sm2));
        // DSA stays where it stands apart, after a hash (the names of Java
        // and of Windows), after noise, or after a number.
        for name in [
            "SM2-DSA",
            "SM2_DSA",
            "SHA256withDSA",
            "SHA1withDSA",
            "NONEwithDSA",
            "dsaWithSHA1",
            "sha1DSA",
            "SHA256DSA",
            "1024DSA",
        ] {
            let found = families(name);
            assert!(found.contains(&F::Dsa), "{name}: {found:?}");
        }
        // Other words glued after a word that ends in a digit are read as
        // before.
        assert_eq!(families("MD5withRSA"), vec![F::Rsa]);
        assert_eq!(families("SHA1withRSA"), vec![F::Rsa]);
        assert_eq!(families("sha256RSA"), vec![F::Rsa]);
        assert_eq!(families("X25519MLKEM768"), vec![F::Hybrid]);
        assert_eq!(families("p256_mlkem768"), vec![F::Hybrid]);
        assert_eq!(families("512DH1"), vec![F::Dh]);
        assert_eq!(families("0DH512"), vec![F::Dh]);
        assert!(parse("ChaCha20-Poly1305").is_some());
        assert_eq!(parse("ChaCha20Poly1305"), parse("ChaCha20-Poly1305"));
    }

    #[test]
    fn a_scheme_that_was_only_assumed_is_not_named_in_a_name_not_read_as_a_whole() {
        // The RSA readings of a name, with their scheme and digest: of the
        // name read as a whole, else of each run of its neighbours.
        let rsa = |name: &str| -> Vec<(Option<RsaScheme>, Option<HashAlg>)> {
            parse(name)
                .map_or_else(|| pieces(name).named, |spec| vec![spec])
                .iter()
                .filter(|spec| spec.family == F::Rsa)
                .map(|spec| (spec.rsa_scheme, spec.digest))
                .collect()
        };
        // A digest beside RSA is read as PKCS #1 v1.5 by the convention of a
        // name read as a whole. In a name that is not, where nothing in it
        // writes PKCS, the run is RSA with its hash and no scheme. Hostile:
        // letter case, another hash, the word RSASSA, PKCS #11 written in
        // the name, which is not PKCS #1.
        for (name, digest) in [
            ("SHA1withRSA/X9.31", H::Sha1),
            ("SHA256withRSA/X9.31", H::Sha256),
            ("RIPEMD160withRSA/X9.31", H::Ripemd160),
            ("SHA1withRSA/ISO9796-2", H::Sha1),
            ("SHA256withRSA/ISO9796-2", H::Sha256),
            ("CKM_SHA1_RSA_X9_31", H::Sha1),
            ("CKM_SHA256_RSA_X9_31", H::Sha256),
            ("sha1withrsa/x9.31", H::Sha1),
            ("MD5withRSA/ISO9796-2", H::Md5),
            ("RSASSA_SHA256_FOO", H::Sha256),
            ("SHA256withRSA/PKCS11", H::Sha256),
        ] {
            assert_eq!(rsa(name), vec![(None, Some(digest))], "{name}");
        }
        // The scheme stays where the name writes it, or where the name is
        // read as a whole.
        let v1_5 = Some(RsaScheme::Pkcs1v15Signature);
        for (name, want) in [
            ("SHA256withRSA", vec![(v1_5, Some(H::Sha256))]),
            ("SHA1withRSA", vec![(v1_5, Some(H::Sha1))]),
            ("CKM_SHA256_RSA_PKCS", vec![(v1_5, Some(H::Sha256))]),
            ("CKM_SHA1_RSA_PKCS", vec![(v1_5, Some(H::Sha1))]),
            ("RSA-PKCS1-1.5-SHA-256", vec![(v1_5, Some(H::Sha256))]),
            ("FOO_RSA_PKCS1_SHA256", vec![(v1_5, Some(H::Sha256))]),
            (
                "CKM_SHA256_RSA_PKCS_PSS",
                vec![(Some(RsaScheme::Pss), Some(H::Sha256))],
            ),
        ] {
            assert_eq!(rsa(name), want, "{name}");
        }
    }

    #[test]
    fn pkcs_before_pss_or_oaep_is_that_scheme_and_never_pkcs_1_v1_5() {
        // The RSA readings of a name, with their scheme and digest.
        let rsa = |name: &str| -> Vec<(Option<RsaScheme>, Option<HashAlg>)> {
            parse(name)
                .map_or_else(|| pieces(name).named, |spec| vec![spec])
                .iter()
                .filter(|spec| spec.family == F::Rsa)
                .map(|spec| (spec.rsa_scheme, spec.digest))
                .collect()
        };
        let pss = Some(RsaScheme::Pss);
        let oaep = Some(RsaScheme::Oaep);
        let v1_5 = Some(RsaScheme::Pkcs1v15Signature);
        for (name, want) in [
            ("CKM_RSA_PKCS_PSS", vec![(pss, None)]),
            ("CKM_SHA1_RSA_PKCS_PSS", vec![(pss, Some(H::Sha1))]),
            ("CKM_SHA256_RSA_PKCS_PSS", vec![(pss, Some(H::Sha256))]),
            ("CKM_SHA384_RSA_PKCS_PSS", vec![(pss, Some(H::Sha384))]),
            ("CKM_SHA512_RSA_PKCS_PSS", vec![(pss, Some(H::Sha512))]),
            ("CKM_SHA3_256_RSA_PKCS_PSS", vec![(pss, Some(H::Sha3_256))]),
            ("CKM_RSA_PKCS_OAEP", vec![(oaep, None)]),
            // Hostile: letter case, other separators, a longer name.
            ("ckm_sha256_rsa_pkcs_pss", vec![(pss, Some(H::Sha256))]),
            ("CKM-SHA256-RSA-PKCS-PSS", vec![(pss, Some(H::Sha256))]),
            ("RSA PKCS OAEP", vec![(oaep, None)]),
            ("CKM_RSA_PKCS_OAEP_TPM_1_1", vec![(oaep, None)]),
            // As before: PKCS alone, and PSS written by this tool and by
            // the registry.
            ("FOO_RSA_PKCS", vec![(None, None)]),
            // PKCS #11 (section 2.1.6) says of this one: "The PKCS #1 v1.5 RSA
            // mechanism, denoted CKM_RSA_PKCS". Its use is not stated, as in
            // `RSA-PKCS1-1.5`.
            ("CKM_RSA_PKCS", vec![(Some(RsaScheme::Pkcs1v15), None)]),
            ("CKM_SHA256_RSA_PKCS", vec![(v1_5, Some(H::Sha256))]),
            ("RSA-PSS-SHA-256", vec![(pss, Some(H::Sha256))]),
            ("RSASSA-PSS", vec![(pss, None)]),
        ] {
            assert_eq!(rsa(name), want, "{name}");
        }
    }

    #[test]
    fn the_rsa_signature_over_md5_and_sha1_together_is_read_as_a_whole() {
        let mut pair = AlgorithmSpec::new(F::Rsa);
        pair.rsa_scheme = Some(RsaScheme::Pkcs1v15Signature);
        pair.digest = Some(H::Md5);
        pair.parameter_set = Some(crate::model::MD5_AND_SHA1.to_string());
        // The Java name in any letter case, with separators between its
        // words or none, and the name this tool writes.
        for name in [
            "MD5andSHA1withRSA",
            "md5andsha1withrsa",
            "MD5ANDSHA1WITHRSA",
            "MD5-and-SHA1-with-RSA",
            "MD5_and_SHA1_with_RSA",
            " MD5 and SHA1 with RSA ",
            "RSA-PKCS1-1.5-MD5+SHA-1",
        ] {
            assert_eq!(parse(name), Some(pair.clone()), "{name}");
            assert!(pieces(name).named.is_empty(), "{name}");
            assert_eq!(why_not_read(name), None, "{name}");
        }
        assert_eq!(pair.name(), "RSA-PKCS1-1.5-MD5+SHA-1");
        assert_eq!(parse(&pair.name()), Some(pair.clone()));
        // Other hashes or another order are not this signature.
        for name in [
            "MD5andSHA256withRSA",
            "SHA1andMD5withRSA",
            "MD5andSHA1withDSA",
        ] {
            assert_ne!(parse(name), Some(pair.clone()), "{name}");
        }
    }

    #[test]
    fn the_rsa_signature_over_md5_and_sha1_is_read_in_its_other_spellings() {
        let pair = parse("MD5andSHA1withRSA").unwrap();
        // Written with a plus between the hashes, or with nothing between
        // them; any letter case, separators between the other words.
        for name in [
            "MD5+SHA1withRSA",
            "MD5SHA1withRSA",
            "md5+sha1withrsa",
            "MD5SHA1WITHRSA",
            "MD5+SHA1-with-RSA",
            "MD5_SHA1_with_RSA",
        ] {
            assert_eq!(parse(name), Some(pair.clone()), "{name}");
            assert!(pieces(name).named.is_empty(), "{name}");
            assert_eq!(why_not_read(name), None, "{name}");
        }
        // Other hashes, another order or another family are not this
        // signature.
        for name in [
            "MD5+SHA256withRSA",
            "SHA1+MD5withRSA",
            "SHA1MD5withRSA",
            "MD5SHA1withDSA",
        ] {
            assert_ne!(parse(name), Some(pair.clone()), "{name}");
        }
    }

    #[test]
    fn the_rsa_oaep_values_of_the_jose_registry_with_sha_384_and_sha_512_are_read_whole() {
        let written = |name: &str| parse(name).map(|spec| spec.name());
        // Unchanged: the values of RFC 7518, names that are no row of the
        // registry, and a value in other letters (the values are matched
        // with their exact letters: in lower case the number after OAEP is
        // the size of the key, as before).
        for (name, read) in [
            ("RSA-OAEP", "RSA-OAEP"),
            ("RSA-OAEP-256", "RSA-OAEP-SHA-256"),
            ("RSA1_5", "RSA-PKCS1-1.5"),
            ("RSA-512", "RSA-512"),
            ("RSA-PSS-512", "RSA-512-PSS"),
            ("RSA-OAEP-1024", "RSA-1024-OAEP"),
            ("rsa-oaep-512", "RSA-512-OAEP"),
        ] {
            assert_eq!(written(name).as_deref(), Some(read), "{name}");
        }
        // What this tool writes for RSA-OAEP with a 512-bit key reads back to
        // it (the size stands right after RSA).
        let small = AlgorithmSpec::new(F::Rsa).scheme(RsaScheme::Oaep).bits(512);
        assert_eq!(small.name(), "RSA-512-OAEP");
        assert_eq!(parse(&small.name()), Some(small));
        // The IANA JOSE registry (`data/iana/jose-algorithms.csv`): "RSA-OAEP
        // using SHA-384 and MGF1 with SHA-384", "RSA-OAEP using SHA-512 and
        // MGF1 with SHA-512". The number is the hash, as in `RSA-OAEP-256`; no
        // key size is said.
        let oaep = |digest| {
            AlgorithmSpec::new(F::Rsa)
                .scheme(RsaScheme::Oaep)
                .with_digest(digest)
        };
        assert_eq!(parse("RSA-OAEP-384"), Some(oaep(H::Sha384)));
        assert_eq!(parse("RSA-OAEP-512"), Some(oaep(H::Sha512)));
        assert_eq!(parse(" RSA-OAEP-512 "), Some(oaep(H::Sha512)));
        for name in ["RSA-OAEP-384", "RSA-OAEP-512"] {
            assert!(rsa_use_stated(name), "{name}");
            assert_eq!(why_not_read(name), None, "{name}");
        }
        // Hostile: another separator, more behind the value, a digit more:
        // no value of the registry.
        for name in [
            "RSA_OAEP_512",
            "RSA-OAEP-512-FOO",
            "RSA-OAEP-5120",
            "RSA-OAEP-384-512",
        ] {
            assert_ne!(parse(name), Some(oaep(H::Sha512)), "{name}");
            assert_ne!(parse(name), Some(oaep(H::Sha384)), "{name}");
        }
    }

    #[test]
    fn a_piece_that_stands_twice_has_no_place() {
        for name in [
            "ML-DSA-87-87",
            "ML-KEM-768-768",
            "ML-DSA-ML-DSA-87",
            "AES-AES-256",
            "AES-256-256-GCM",
            "AES-256-GCM-GCM",
            "SHA-256-SHA-256",
            "HMAC-HMAC-SHA-256",
            "RSA-RSA-2048",
            "RSA-2048-2048",
            "ECDH-P-256-P-256",
            "ECDSA-P-256-P-256-SHA-256",
            "SPHINCS+-SLH-DSA-SHA2-128s",
            "SLH-DSA-SPHINCS+-SHA2-128s",
            "SLH-DSA-SLH-DSA-SHA2-128s",
        ] {
            assert!(parse(name).is_none(), "{name}");
            assert!(!pieces(name).named.is_empty(), "{name}");
        }
        // The same words, each with its place.
        for (name, read) in [
            ("RSASSA-PSS-SHA-256-MGF1-SHA-256", "RSA-PSS-SHA-256"),
            ("ECDSA-P-256-SHA-256", "ECDSA-P-256-SHA-256"),
            ("3DES-EDE-CBC", "3DES-CBC"),
            ("HSS/LMS", "LMS"),
            ("AES-256-CBC", "AES-256-CBC"),
            // Real names: Windows, COSE, OpenSSL, Java, this tool.
            ("AES 256/256", "AES-256"),
            ("RC4 128/128", "RC4-128"),
            ("Triple DES 168/168", "3DES-168"),
            // "HMAC w/ SHA-256" in the registry of COSE.
            ("HMAC 256/256", "HMAC-SHA-256"),
            ("aes-128-cfb128", "AES-128-CFB"),
            ("AES-192-CFB", "AES-192-CFB"),
            ("aes-128-cfb1", "AES-128-CFB1"),
            ("aes-128-cfb8", "AES-128-CFB8"),
            ("AES_256/CFB8/NoPadding", "AES-256-CFB8"),
            // The bits behind the mode are its segment, and no size of a key.
            ("AES/CFB128/NoPadding", "AES-CFB"),
            ("aes/cfb128/nopadding", "AES-CFB"),
            ("AES_256/CFB128/NoPadding", "AES-256-CFB"),
            ("AES/CFB1/NoPadding", "AES-CFB1"),
            ("AES/CFB-8", "AES-CFB8"),
            ("AES/CFB-128", "AES-CFB"),
            ("AES/OFB128/NoPadding", "AES-OFB"),
            ("DESede/CFB64/NoPadding", "3DES-CFB"),
            ("DES/OFB64/PKCS5Padding", "DES-OFB"),
            ("Camellia/CFB128/NoPadding", "CAMELLIA-CFB"),
            // A segment that has no name here leaves the mode open.
            ("AES/CFB64/NoPadding", "AES"),
            ("AES/CFB256/NoPadding", "AES"),
            ("AES/OFB8/NoPadding", "AES"),
            ("DESede/CFB8/NoPadding", "3DES-CFB8"),
            ("AES-128-CTS", "AES-128-CTS"),
            ("AES-128-CBC-CTS", "AES-128-CTS"),
            ("AES-256-CTS-CBC", "AES-256-CTS"),
            ("AES/CTS/NoPadding", "AES-CTS"),
            ("AES/CBC/CTSPadding", "AES-CTS"),
            ("camellia-256-cbc-cts", "CAMELLIA-256-CTS"),
            ("AES-128-XTS", "AES-128-XTS"),
            ("AES-256-HCTR2", "AES-256-HCTR2"),
            ("AES-XCTR", "AES-XCTR"),
            ("aes128gcm128", "AES-128-GCM"),
            ("EC_EC", "EC"),
            ("FFDHE-ffdhe2048", "FFDHE-ffdhe2048"),
            ("FFDH-ffdhe2048", "FFDH-ffdhe2048"),
            ("FFDH-ffdhe8192", "FFDH-ffdhe8192"),
        ] {
            assert_eq!(parse(name).unwrap().name(), read, "{name}");
        }
    }

    #[test]
    fn a_character_that_is_not_read_is_said_and_a_typographic_dash_is_a_hyphen() {
        for (name, shown) in [
            ("AES-256?", "?"),
            ("AES-256*", "*"),
            ("!AES-256", "!"),
            ("ML-KEM-768\u{416}", "\u{416}"),
            ("ML-KEM-768\u{2122}", "U+2122"),
            ("AES-256\u{200B}", "U+200B"),
        ] {
            assert!(parse(name).is_none(), "{name}");
            assert_eq!(
                why_not_read(name).unwrap(),
                format!("the character {shown} could not be placed")
            );
        }
        // What the words say against the name is kept.
        assert_eq!(pieces("MD5?").named, [H::Md5.spec()]);
        assert_eq!(pieces("RSA-1024!").named.len(), 1);
        // CCM* is a mode, and a pattern of names that a quantum computer all
        // breaks is read as what they have in common; no other pattern is.
        assert_eq!(parse("AES-128-CCM*").unwrap().name(), "AES-128-CCM");
        assert_eq!(parse("ecdsa-sha2-*").unwrap().family, F::Ecdsa);
        for name in ["ML-KEM-*", "AES-256-*", "SHA-*", "CCM**", "*", "-*"] {
            assert!(parse(name).is_none(), "{name}");
        }
        for (name, read) in [
            ("AES\u{2013}256", "AES-256"),
            ("ML\u{2011}KEM\u{2011}768", "ML-KEM-768"),
            ("ML-DSA\u{2212}65", "ML-DSA-65"),
            ("SHA\u{A0}256", "SHA-256"),
        ] {
            assert_eq!(parse(name).unwrap().name(), read, "{name}");
        }
    }

    #[test]
    fn a_combination_with_a_set_that_no_standard_has_is_not_read() {
        for name in [
            "X25519-ML-KEM-999",
            "X25519-sntrup999",
            "P-256-ML-DSA-43",
            "RSA-2047-ML-KEM-768",
            "X25519-Kyber-1000",
        ] {
            assert!(parse(name).is_none(), "{name}");
        }
        for name in [
            "X25519MLKEM768",
            "X25519-sntrup761",
            "P-256-ML-KEM-512",
            "RSA-3072-ML-DSA-65",
            "Ed25519-ML-DSA-44",
            "id-MLDSA44-RSA2048-PKCS15-SHA256",
            "MLDSA65-RSA4096-PKCS15-SHA512",
        ] {
            assert_eq!(parse(name).unwrap().family, F::Hybrid, "{name}");
        }
    }

    #[test]
    fn a_code_on_a_cipher_that_cannot_carry_it_is_not_read() {
        for name in [
            "GMAC-RC4",
            "GMAC-3DES",
            "CMAC-RC4",
            "RC4-GCM",
            "ChaCha20-GCM",
        ] {
            assert!(parse(name).is_none(), "{name}");
        }
        // Java writes RC4 with ECB, which says nothing more of it; what the
        // word gives is kept.
        assert_eq!(parse("RC4/ECB/NoPadding").unwrap().mode, Some(Mode::Ecb));
        assert!(pieces("AES-GMAC-RC4")
            .named
            .iter()
            .any(|part| part.family == F::Rc4));
        for name in [
            "GMAC",
            "AES-GMAC",
            "GMAC-CAMELLIA",
            "CMAC-3DES",
            "AES-128-CMAC",
        ] {
            assert!(parse(name).is_some(), "{name}");
        }
    }

    #[test]
    fn rijndael_with_another_size_is_not_taken_for_aes() {
        for name in ["RIJNDAEL-256", "rijndael-192", "Rijndael-256-CBC"] {
            assert!(parse(name).is_none(), "{name}");
            assert_eq!(why_not_read(name).as_deref(), Some(RIJNDAEL_BLOCK));
        }
        assert_eq!(parse("RIJNDAEL-128").unwrap().name(), "AES-128");
        assert_eq!(parse("Rijndael").unwrap().name(), "AES");
        assert_eq!(
            parse("rijndael-cbc@lysator.liu.se").unwrap().name(),
            "AES-256-CBC"
        );
    }

    #[test]
    fn numbered_groups_and_names_around_a_curve_are_read_by_their_tables() {
        for (name, read) in [
            // A group keeps the name that its number stands for.
            ("DH14", "FFDH-modp2048"),
            ("dh2", "FFDH-modp1024"),
            ("DH Group 14", "FFDH-modp2048"),
            ("DH-Group5", "FFDH-modp1536"),
            ("dh_group_19", "ECDH-P-256"),
            ("DH-31", "x25519"),
            ("DHE19", "ECDHE-P-256"),
            ("DHKEM(P-256, HKDF-SHA256)", "ECDHE-P-256"),
            ("DHKEM_X25519_HKDF_SHA256", "x25519"),
            ("DHKEM", "ECDHE"),
            ("ECDiffieHellman", "ECDH"),
            ("ECDiffieHellmanP256", "ECDH-P-256"),
            ("Elliptic Curve Diffie-Hellman", "ECDH"),
            ("szOID_RSA_RC4", "RC4"),
            ("szOID_RSA_MD5RSA", "RSA-PKCS1-1.5-MD5"),
        ] {
            assert_eq!(parse(name).unwrap().name(), read, "{name}");
        }
        // No group, a group that is not classical, and a longer name.
        // Group 1 is not the same in IKE and in SSH.
        for name in [
            "DH-0",
            "DH1",
            "DH Group 1",
            "DH14x",
            "DH-36",
            "DH-99",
            "DH-2-1024",
        ] {
            let read = parse(name);
            assert!(read.is_none(), "{name}: {read:?}");
        }
        // In a longer name the number says nothing without the word GROUP.
        assert_eq!(pieces("DH-2-FOO").named, [AlgorithmSpec::new(F::Dh)]);
        assert_eq!(pieces("DH Group 14, FOO").named[0].key_bits, Some(2048));
        for name in ["TPM2_ECC_SM2_P256", "TPM_ECC_BN_P256", "DHKEM(FOO)"] {
            let wrong =
                |part: &AlgorithmSpec| part.curve == Some(Curve::P256) || part.family == F::Dh;
            assert!(!pieces(name).named.iter().any(wrong), "{name}");
        }
        assert_eq!(parse("DES-CDMF").unwrap().key_bits, Some(40));
        assert_eq!(parse("DES40-CBC").unwrap().key_bits, Some(40));
        let gost = parse("HMAC-GOSTR3411-2012").unwrap();
        assert_eq!((gost.digest, gost.key_bits), (Some(H::Gost3411_2012), None));
        let old = parse("HMAC-GOSTR3411-94").unwrap();
        assert_eq!((old.digest, old.tag_bits), (Some(H::Gost3411_94), None));
        assert!(parse("HMAC-GOSTR3411-2012-256").is_none());
    }

    #[test]
    fn names_read_as_a_whole_are_what_their_table_says() {
        // RFC 4432: the two methods of SSH encrypt with RSA, they sign
        // nothing. Another spelling is read by its words.
        let method = parse("rsa1024-sha1").unwrap();
        assert_eq!(method.rsa_scheme, Some(RsaScheme::Oaep));
        assert_eq!(method.key_bits, Some(1024));
        assert_eq!(method.digest, Some(H::Sha1));
        assert_eq!(
            parse("rsa2048-sha256").unwrap().rsa_scheme,
            Some(RsaScheme::Oaep)
        );
        for written in ["RSA1024-SHA1", "rsa-1024-sha1", "rsa3072-sha256"] {
            assert_eq!(
                parse(written).unwrap().rsa_scheme,
                Some(RsaScheme::Pkcs1v15Signature),
                "{written}"
            );
        }
        // RFC 6187: the same letters behind `x509v3-` are the type of a key
        // that signs.
        for (written, read) in [
            ("x509v3-rsa2048-sha256", "RSA-PKCS1-1.5-SHA-256-2048"),
            ("x509v3-ssh-rsa", "RSA-PKCS1-1.5-SHA-1"),
            ("x509v3-ssh-dss", "DSA-SHA-1"),
            ("x509v3-ecdsa-sha2-nistp384", "ECDSA-P-384-SHA-384"),
            ("x509v3-ecdsa-sha2-*", "ECDSA"),
            ("x509v3-ecmqv-sha2-*", "ECDH-ECMQV"),
        ] {
            assert_eq!(
                parse(written).map(|spec| spec.name()).as_deref(),
                Some(read),
                "{written}"
            );
        }
        // What this tool writes for these reads back as the same algorithm.
        for spec in [
            AlgorithmSpec::new(F::Dh).set("group-exchange").ephemeral(),
            AlgorithmSpec::new(F::Dh).set("group-exchange"),
            AlgorithmSpec::new(F::Ecdh).set("ECMQV"),
            AlgorithmSpec::new(F::Ec).set("BLS12-381"),
            AlgorithmSpec::new(F::Aes).bits(128).mode(Mode::CbcHmac),
            AlgorithmSpec::new(F::Aes).bits(192).mode(Mode::CbcHmac),
            AlgorithmSpec::new(F::Aes).bits(256).mode(Mode::CbcHmac),
        ] {
            assert_eq!(parse(&spec.name()), Some(spec.clone()), "{}", spec.name());
        }
        // Their neighbours are not taken along.
        for written in [
            "ECDH-ECMQV-2",
            "EC-BLS12-377",
            "AES-512-CBC-HMAC",
            "ECDHE-GC256E",
            "ECDHE-GC256A-2",
        ] {
            assert_eq!(parse(written), None, "{written}");
        }
        // A registered group whose name is written differently here is read
        // by its words, as before.
        assert_eq!(
            parse("ECDHE-secp256r1").unwrap().curve,
            Some(crate::model::Curve::P256)
        );
    }

    #[test]
    fn rsa_over_shake_leaves_its_padding_open_unless_the_name_says_it() {
        for (written, scheme) in [
            ("RSA-SHAKE256", None),
            ("SHAKE128withRSA", None),
            ("RSASSA-PSS-SHAKE256", Some(RsaScheme::Pss)),
            ("RSA-PKCS1-1.5-SHAKE256", Some(RsaScheme::Pkcs1v15Signature)),
            ("SHA256withRSA", Some(RsaScheme::Pkcs1v15Signature)),
        ] {
            let spec = parse(written).unwrap();
            assert_eq!(spec.rsa_scheme, scheme, "{written}");
            assert!(spec.digest.is_some(), "{written}");
        }
    }
}
