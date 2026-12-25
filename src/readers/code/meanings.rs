//! What a name stands for by the call that takes it.
//!
//! `RSA-SHA256` is a signature in `createSign` and only the hash in
//! `createHash`; `openssl_sign` names the hash and not the kind of the key;
//! `crypto_pwhash` is Argon2i or Argon2id by its last argument;
//! `mbedtls_sha256` is SHA-224 where its last argument is 1; Rijndael is AES
//! with a block of 128 bits only; and a CRC is no cryptography at all.
//!
//! Sources, read on 22 December 2026:
//!
//! * OpenSSL 3.5, `evp.h`, `x509.h`, `ocsp.h`, `cms.h` and `pkcs7.h` for the
//!   places of the hash; the names of digests as `openssl list
//!   -digest-algorithms` of 3.5 gives them (`RSA-SHA1 => SHA1`)
//! * PHP manual, `openssl_sign`, `openssl_verify`, `openssl_pkey_new`,
//!   `openssl_csr_new` and `password_hash`; `ext/hash/hash.c` of PHP 8.4 for
//!   the names of `hash()`, `ext/standard/password.c` for those of passwords
//! * PHP manual, `openssl_public_encrypt` and the three functions beside it,
//!   with `ext/openssl/openssl.c` and `openssl.stub.php` of PHP 8.5, read on
//!   24 December 2026
//! * Mbed TLS 2.28.9 and 3.6.2, `sha256.h`, `sha512.h`, `sha3.h`
//! * libsodium, `crypto_pwhash.h`, `crypto_pwhash_argon2i.h` (`ALG_ARGON2I13`
//!   is 1), `crypto_pwhash_argon2id.h` (`ALG_ARGON2ID13` is 2) and the page
//!   "The pwhash* API"
//! * Android, `android.security.keystore.KeyProperties`
//! * the JDK, `SunEntries.java`: "SHA is the message digest scheme described
//!   in FIPS 180-1. Aliases for SHA are SHA-1 and SHA1"
//! * Microsoft, `RijndaelManaged`: "In .NET Framework, this algorithm supports
//!   block sizes of 128, 192, or 256 bits; defaulting to 128 bits
//!   (Aes-compatible)", and `HashAlgorithm.Create(String)` for `SHA`
//! * Bouncy Castle, `RijndaelEngine`: "blockBits the blocksize in bits, must
//!   be 128, 192, or 256"

use std::cell::OnceCell;
use std::collections::BTreeSet;
use std::ops::Range;

use super::scopes::Held;
use super::split::Kind;
use super::{
    number, Arguments, Code, Find, Language, Outcome, Value, IN_A_SIGNATURE, MOST_ARGUMENT_TOKENS,
};
use crate::knowledge::{functions, names};
use crate::model::{AlgorithmSpec, Class, Family, Function, HashAlg, Mode, Pieces, RsaScheme};

/// What the whole file is searched for, once for all calls of it.
#[derive(Default)]
pub(super) struct Asked {
    key_for_a_mac: OnceCell<bool>,
    package_rsa: OnceCell<bool>,
    /// Whether a program in C pads for RSA by itself
    pub(super) own_padding: OnceCell<bool>,
}

/// The functions of OpenSSL that make or check a signature, and which of
/// their arguments is the hash function, counted from 0.
const SIGNS: &[(&str, usize, Function)] = &[
    ("EVP_DigestSignInit", 2, Function::Sign),
    ("EVP_DigestVerifyInit", 2, Function::Verify),
    ("EVP_SignInit", 1, Function::Sign),
    ("EVP_SignInit_ex", 1, Function::Sign),
    ("EVP_VerifyInit", 1, Function::Verify),
    ("EVP_VerifyInit_ex", 1, Function::Verify),
    ("EVP_PKEY_CTX_set_signature_md", 1, Function::Sign),
    ("X509_sign", 2, Function::Sign),
    ("X509_REQ_sign", 2, Function::Sign),
    ("X509_CRL_sign", 2, Function::Sign),
    ("NETSCAPE_SPKI_sign", 2, Function::Sign),
    ("ASN1_item_sign", 6, Function::Sign),
    ("OCSP_basic_sign", 3, Function::Sign),
    ("OCSP_request_sign", 3, Function::Sign),
    ("CMS_add1_signer", 3, Function::Sign),
    ("PKCS7_add_signature", 3, Function::Sign),
    ("PKCS7_sign_add_signer", 3, Function::Sign),
];

/// The hash functions of Mbed TLS that are two in one: the last argument of
/// the call at once, and of the one that begins, says which. "This
/// determines which function to use. This must be either 0 for SHA-256, or 1
/// for SHA-224."
const TWO_IN_ONE: &[(&str, &str, &str)] = &[
    ("mbedtls_sha256", "SHA-256", "SHA-224"),
    ("mbedtls_sha512", "SHA-512", "SHA-384"),
];

/// The hash functions of Mbed TLS of one kind. The tables have their names
/// without the ending `_ret`, which 2.7 to 2.28 give them.
const ONE_KIND: &[(&str, &str)] = &[
    ("mbedtls_md2", "MD2"),
    ("mbedtls_md4", "MD4"),
    ("mbedtls_md5", "MD5"),
    ("mbedtls_ripemd160", "RIPEMD-160"),
    ("mbedtls_sha1", "SHA-1"),
];

/// SHA-3 of Mbed TLS where the call does not show its size.
const SHA3_OPEN: &str = "SHA-3, the size chosen in another place";

/// What the functions of a hash of Mbed TLS end in: all that begin, go on
/// and end.
const STEPS: &[&str] = &["", "_starts", "_update", "_finish"];

/// The constants of `KeyProperties` of Android that are part of the name of
/// an algorithm.
const OF_ANDROID: &[(&str, &str)] = &[
    ("KEY_ALGORITHM_RSA", "RSA"),
    ("KEY_ALGORITHM_EC", "EC"),
    ("KEY_ALGORITHM_XDH", "XDH"),
    ("KEY_ALGORITHM_AES", "AES"),
    ("KEY_ALGORITHM_3DES", "DESede"),
    ("KEY_ALGORITHM_HMAC_SHA1", "HmacSHA1"),
    ("KEY_ALGORITHM_HMAC_SHA224", "HmacSHA224"),
    ("KEY_ALGORITHM_HMAC_SHA256", "HmacSHA256"),
    ("KEY_ALGORITHM_HMAC_SHA384", "HmacSHA384"),
    ("KEY_ALGORITHM_HMAC_SHA512", "HmacSHA512"),
    ("BLOCK_MODE_ECB", "ECB"),
    ("BLOCK_MODE_CBC", "CBC"),
    ("BLOCK_MODE_CTR", "CTR"),
    ("BLOCK_MODE_GCM", "GCM"),
    ("ENCRYPTION_PADDING_NONE", "NoPadding"),
    ("ENCRYPTION_PADDING_PKCS7", "PKCS7Padding"),
    ("ENCRYPTION_PADDING_RSA_PKCS1", "PKCS1Padding"),
    ("ENCRYPTION_PADDING_RSA_OAEP", "OAEPPadding"),
    ("SIGNATURE_PADDING_RSA_PKCS1", "PKCS1"),
    ("SIGNATURE_PADDING_RSA_PSS", "PSS"),
    ("DIGEST_NONE", "NONE"),
    ("DIGEST_MD5", "MD5"),
    ("DIGEST_SHA1", "SHA-1"),
    ("DIGEST_SHA224", "SHA-224"),
    ("DIGEST_SHA256", "SHA-256"),
    ("DIGEST_SHA384", "SHA-384"),
    ("DIGEST_SHA512", "SHA-512"),
];

/// Tokens of one expression that are looked at.
const MOST_OF_A_VALUE: usize = 64;

/// The functions of PHP that use a key of RSA as it is. What the private key
/// encrypts is a signature.
const RSA_OF_PHP: &[(&str, Function)] = &[
    ("openssl_public_encrypt", Function::Encrypt),
    ("openssl_private_decrypt", Function::Decrypt),
    ("openssl_private_encrypt", Function::Sign),
    ("openssl_public_decrypt", Function::Verify),
];

/// The paddings of these functions with their numbers, those of `rsa.h` of
/// OpenSSL.
const PADDINGS_OF_PHP: &[(&str, &str)] = &[
    ("OPENSSL_PKCS1_PADDING", "1"),
    ("OPENSSL_SSLV23_PADDING", "2"),
    ("OPENSSL_NO_PADDING", "3"),
    ("OPENSSL_PKCS1_OAEP_PADDING", "4"),
    ("OPENSSL_PKCS1_PSS_PADDING", "6"),
];

/// Whether a word is a constant of PHP for a padding of RSA.
pub(super) fn is_padding_of_php(word: &str) -> bool {
    PADDINGS_OF_PHP.iter().any(|(name, _)| *name == word)
}

/// What is said of RSA whose padding the file does not settle.
const PADDING_IS_OPEN: &str = "the padding is chosen at run time";

/// Tokens in front of a call that are searched for the value of a variable.
const MOST_IN_FRONT: usize = 2_000;

/// Tokens around a call that are looked at for the name of its class.
const MOST_AROUND: usize = 12;

/// The names that [`Code::call_by_its_arguments`] looks at.
pub(super) fn names_of_calls() -> impl Iterator<Item = String> {
    let of_mbedtls = TWO_IN_ONE
        .iter()
        .map(|(name, ..)| *name)
        .chain(ONE_KIND.iter().map(|(name, _)| *name))
        .chain(["mbedtls_sha3"])
        .flat_map(|name| {
            STEPS
                .iter()
                .flat_map(move |step| [format!("{name}{step}"), format!("{name}{step}_ret")])
        });
    SIGNS
        .iter()
        .map(|(name, ..)| (*name).to_string())
        .chain(of_mbedtls)
}

/// Whether a name is that of a checksum or of a hash for tables, which are
/// made against accidents and not against people: CRC, Adler, FNV, xxHash,
/// Murmur and "Jenkins one at a time".
pub(super) fn is_checksum(name: &str) -> bool {
    let plain: String = name
        .chars()
        .filter(|c| !matches!(c, '-' | '_' | ' '))
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let ends_or_counts =
        |rest: &str| rest.is_empty() || rest.starts_with(|c: char| c.is_ascii_digit());
    plain == "joaat"
        || plain.starts_with("murmur")
        || plain.starts_with("xxhash")
        || ["crc", "adler", "fnv", "xxh"]
            .iter()
            .any(|start| plain.strip_prefix(start).is_some_and(ends_or_counts))
}

/// How Rijndael with a block that is not the one of AES is named. `None`: the
/// block is chosen at run time.
pub(super) fn name_of_rijndael(block: Option<u32>) -> String {
    let start = names::RIJNDAEL_WITH_A_BLOCK;
    block.map_or_else(
        || format!("{start} chosen at run time"),
        |bits| format!("{start} of {bits} bits"),
    )
}

/// The same by its name, with the mode that a class around it put behind it.
pub(super) fn rijndael_named(name: &str) -> Option<AlgorithmSpec> {
    let rest = name.strip_prefix(names::RIJNDAEL_WITH_A_BLOCK)?;
    let (block, mode) = rest.split_once('-').unwrap_or((rest, ""));
    let bits = block
        .strip_prefix(" of ")
        .and_then(|bits| bits.strip_suffix(" bits"))
        .and_then(number);
    Some(rijndael(bits, names::mode(mode)))
}

/// Rijndael with a block that is not the one of AES. FIPS 197, section 1:
/// "The block size [...] is 128 bits in each case. Rijndael supports
/// additional block sizes".
pub(super) fn rijndael(block: Option<u32>, mode: Option<Mode>) -> AlgorithmSpec {
    let mut label = name_of_rijndael(block);
    if let Some(mode) = mode {
        label.push_str(", ");
        label.push_str(mode.name());
    }
    let mut spec = AlgorithmSpec::unknown(label).maybe_mode(mode);
    if let Some(mode) = mode {
        // The mode keeps its weakness beside a cipher that is not known.
        spec.pieces = Some(Box::new(Pieces {
            modes: vec![mode],
            ..Pieces::default()
        }));
    }
    spec
}

/// The hash function of a name that a call takes as the name of a digest:
/// OpenSSL has `RSA-SHA256` and `sha256WithRSAEncryption` in its list of
/// digests, and all it takes from them is the hash.
pub(super) fn digest_named(text: &str) -> Option<AlgorithmSpec> {
    names::digest(text).map(HashAlg::spec)
}

/// `HMAC-` and a digest by its name with RSA in it: `createHmac('RSA-MD5')`.
pub(super) fn with_digest_named(before: &str, text: &str) -> Option<String> {
    let takes_a_digest = ["HMAC-", "HKDF-", "PBKDF1-", "PBKDF2-"]
        .iter()
        .any(|base| before.starts_with(base));
    if !takes_a_digest || !before.ends_with('-') {
        return None;
    }
    let hash = digest_named(text)?.name();
    names::parse(&format!("{before}{hash}")).map(|_| hash)
}

/// What stands behind the last sign in a name for SHA-1 without its number,
/// as Java and .NET have it.
pub(super) fn sha_without_a_number(language: Language, text: &str) -> Option<&'static str> {
    if !matches!(
        language,
        Language::Java | Language::CSharp | Language::Basic | Language::PowerShell
    ) {
        return None;
    }
    match text.to_ascii_uppercase().as_str() {
        "SHA" => Some("SHA-1"),
        "SHA/DSA" | "SHAWITHDSA" if language == Language::Java => Some("SHA1withDSA"),
        _ => None,
    }
}

/// Whether one of the algorithms that a step may go on with was begun in the
/// file: `mbedtls_sha256_update` goes on with SHA-256 or with SHA-224.
pub(super) fn has_begun(step: &AlgorithmSpec, begun: &BTreeSet<String>) -> bool {
    let Some(label) = step.label.as_deref() else {
        return false;
    };
    if label == SHA3_OPEN {
        return [224, 256, 384, 512]
            .iter()
            .filter_map(|bits| names::parse(&format!("SHA3-{bits}")))
            .any(|spec| begun.contains(&spec.slug()));
    }
    TWO_IN_ONE
        .iter()
        .filter(|(_, long, short)| label == either(long, short))
        .flat_map(|(_, long, short)| [*long, *short])
        .filter_map(names::parse)
        .any(|spec| begun.contains(&spec.slug()))
}

fn either(long: &str, short: &str) -> String {
    format!("{long} or {short}")
}

/// Whether a constant of a library stands for a checksum: `GCRY_MD_CRC32` and
/// `GCRY_MD_CRC24_RFC2440` of libgcrypt.
pub(super) fn is_constant_of_a_checksum(constant: &str) -> bool {
    constant.strip_prefix("GCRY_MD_").is_some_and(is_checksum)
}

/// What the note of a find says of a hash function that signs.
pub(super) fn note_of_a_signature(find: &Find) -> Option<&'static str> {
    let signs = matches!(find.function, Some(Function::Sign | Function::Verify));
    (signs && find.spec.class() == Class::Hash).then_some(IN_A_SIGNATURE)
}

impl Code<'_> {
    /// What an algorithm is in the call that names it. `None` for a checksum.
    pub(super) fn meant(
        &mut self,
        at: usize,
        spec: AlgorithmSpec,
        function: Option<Function>,
    ) -> Option<AlgorithmSpec> {
        if spec.family == Family::Unknown {
            let checksum = spec.label.as_deref().is_some_and(is_checksum);
            return (!checksum).then_some(spec);
        }
        // A function that hashes makes no signature, whatever the name of its
        // digest says.
        if function == Some(Function::Digest) && spec.class() == Class::ClassicalPublicKey {
            if let Some(hash) = spec.digest {
                return Some(hash.spec());
            }
        }
        if spec.family == Family::Argon2 && spec.parameter_set.as_deref() == Some("Argon2id") {
            return Some(self.argon2_of_libsodium(at).unwrap_or(spec));
        }
        Some(spec)
    }

    /// The kind of Argon2 that the last argument of `crypto_pwhash` says:
    /// `crypto_pwhash_ALG_ARGON2I13` is 1, `crypto_pwhash_ALG_ARGON2ID13` 2
    /// and the default. `None` for any other call.
    fn argon2_of_libsodium(&mut self, at: usize) -> Option<AlgorithmSpec> {
        let name = self.text(at);
        let most = match name.strip_prefix("sodium_").unwrap_or(name) {
            // In C with the lengths of what it is given.
            "crypto_pwhash" | "crypto_pwhash_async" if self.language.calls_c() => 8,
            "crypto_pwhash" | "crypto_pwhash_async" => 6,
            "crypto_pwhash_str_alg" => 6,
            _ => return None,
        };
        let arguments = self.arguments(at);
        let named = arguments.iter().find_map(|part| {
            part.clone()
                .take(MOST_OF_A_VALUE)
                .filter_map(|at| self.word(at))
                .find(|word| word.to_ascii_uppercase().contains("_ALG_"))
        });
        let kind = match named.map(str::to_ascii_uppercase) {
            Some(named) if named.ends_with("_ALG_ARGON2I13") => "Argon2i",
            Some(_) => return None,
            None => {
                let last = arguments.get(most - 1).cloned()?;
                let from = self.behind_casts(&last);
                let from = self.stands_for(from);
                if self.is_joint(from + 1) || self.is_sign(from + 1, "(") {
                    "Argon2"
                } else if self.kind(from) == Some(Kind::Number) {
                    match number(self.text(from)) {
                        Some(1) => "Argon2i",
                        _ => return None,
                    }
                } else {
                    let word = self.word(from)?.to_ascii_uppercase();
                    if word.ends_with("_ALG_ARGON2I13") {
                        "Argon2i"
                    } else if word.contains("_ALG_") {
                        return None;
                    } else {
                        "Argon2"
                    }
                }
            }
        };
        names::parse(kind)
    }

    /// A call of a library for C that says more by its arguments than the
    /// tables hold. Whether it was one.
    pub(super) fn call_by_its_arguments(&mut self, at: usize) -> bool {
        let name = self.text(at);
        if let Some((_, place, function)) = SIGNS.iter().find(|(known, ..)| *known == name) {
            let part = self.arguments(at).get(*place).cloned();
            return part.is_some_and(|part| self.hash_that_signs(at, name, part, *function));
        }
        name.starts_with("mbedtls_") && self.hash_of_mbedtls(at, name)
    }

    /// `X509_sign(x, key, EVP_md5())`: the hash function of a signature. What
    /// kind of key signs is in the key.
    fn hash_that_signs(
        &mut self,
        at: usize,
        name: &str,
        part: Range<usize>,
        function: Function,
    ) -> bool {
        // `EVP_DigestSignInit` makes an HMAC where the key is one for it.
        if name.starts_with("EVP_") && self.has_a_key_for_a_mac() {
            return false;
        }
        // `old ? EVP_sha1() : EVP_sha256()`: each of the two may sign.
        if let Some(both) = self.either_of_two(&part) {
            for hash in both {
                self.settle(at, Outcome::Known(hash), Some(function), name.to_string());
            }
            return true;
        }
        let mut open = false;
        let mut hash = self.hash_in(part.clone());
        if hash.is_none() {
            (hash, open) = self.hash_held_by(part);
        }
        let outcome = match hash.and_then(|hash| names::parse(&hash)) {
            Some(spec) => Outcome::Known(spec),
            None if open => Outcome::AtRunTime,
            None => return false,
        };
        self.settle(at, outcome, Some(function), name.to_string());
        true
    }

    /// The two hash functions of `choice ? one : other`, where both are known.
    fn either_of_two(&mut self, part: &Range<usize>) -> Option<[AlgorithmSpec; 2]> {
        let end = part.end.min(part.start + MOST_OF_A_VALUE);
        let asks = (part.start..end).find(|at| self.is_sign(*at, "?"))?;
        let other = (asks + 1..end).find(|at| self.is_sign(*at, ":"))?;
        let first = self.hash_in(asks + 1..other)?;
        let second = self.hash_in(other + 1..part.end)?;
        Some([names::parse(&first)?, names::parse(&second)?])
    }

    /// What was found in a call of `EVP_DigestSignInit_ex` and its like, since
    /// so many finds were held, is the hash function of a signature.
    pub(super) fn signs_since(&mut self, held: usize, signs: bool) {
        if self.has_a_key_for_a_mac() {
            return;
        }
        let function = if signs {
            Function::Sign
        } else {
            Function::Verify
        };
        for find in self.finds.iter_mut().skip(held) {
            find.function = Some(function);
        }
    }

    /// What a constant is by the other arguments of its call: `gcry_md_open(&h,
    /// GCRY_MD_SHA1, GCRY_MD_FLAG_HMAC)` makes an HMAC, and the functions of
    /// GnuTLS with `sign` in the name take the hash function of a signature
    /// (`gnutls.h`, `x509.h`, `abstract.h` and `pkcs7.h` of 3.8.9), but for
    /// the one that makes a name of a signature from two others.
    pub(super) fn with_a_flag(
        &self,
        name: &str,
        arguments: &[Range<usize>],
        spec: AlgorithmSpec,
    ) -> (AlgorithmSpec, Option<Function>) {
        let hash = spec.class() == Class::Hash;
        if hash && name.starts_with("gcry_md_") {
            let keyed = arguments.iter().any(|part| {
                part.clone()
                    .take(MOST_OF_A_VALUE)
                    .any(|at| self.word(at) == Some("GCRY_MD_FLAG_HMAC"))
            });
            if let (true, Some(with)) = (keyed, names::parse(&format!("HMAC-{}", spec.name()))) {
                return (with, Some(Function::Tag));
            }
        }
        let signs = name.starts_with("gnutls_") && name.contains("sign");
        if hash && signs && name != "gnutls_pk_to_sign" {
            return (spec, Some(Function::Sign));
        }
        (spec, None)
    }

    /// Whether a file of Python uses the package `rsa` and not one of its own
    /// with that name.
    pub(super) fn uses_package_rsa(&self) -> bool {
        *self.asked.package_rsa.get_or_init(|| {
            self.has_one_of(&[
                b"rsa.newkeys",
                b"rsa.PublicKey",
                b"rsa.PrivateKey",
                b"rsa.pkcs1",
            ])
        })
    }

    fn has_one_of(&self, names: &[&[u8]]) -> bool {
        names
            .iter()
            .any(|name| crate::parse::pem::find(self.data, name).is_some())
    }

    /// Whether a file of C makes a key for HMAC, CMAC or another code for
    /// messages, which the functions for signatures take as well.
    fn has_a_key_for_a_mac(&self) -> bool {
        *self.asked.key_for_a_mac.get_or_init(|| {
            self.has_one_of(&[
                b"EVP_PKEY_HMAC",
                b"EVP_PKEY_CMAC",
                b"EVP_PKEY_SIPHASH",
                b"EVP_PKEY_POLY1305",
                b"EVP_PKEY_new_mac_key",
                b"EVP_PKEY_new_CMAC_key",
                b"\"HMAC\"",
            ])
        })
    }

    /// The hash functions of Mbed TLS that the tables do not have, since the
    /// name of the function does not say which one it is.
    fn hash_of_mbedtls(&mut self, at: usize, name: &str) -> bool {
        let digest = Some(Function::Digest);
        let bare = name.strip_suffix("_ret").unwrap_or(name);
        let goes_on = ["_update", "_finish"]
            .iter()
            .find_map(|step| bare.strip_suffix(step));
        let begins = bare.strip_suffix("_starts");
        let base = goes_on.or(begins).unwrap_or(bare);
        let step = goes_on.is_some();
        if let Some((_, algorithm)) = ONE_KIND.iter().find(|(known, _)| *known == base) {
            // The tables have the others.
            if functions::function(name).is_some() {
                return false;
            }
            if let Some(spec) = names::parse(algorithm) {
                self.add(at, spec, digest, name.to_string(), step);
            }
            return true;
        }
        let arguments = self.arguments(at);
        if base == "mbedtls_sha3" {
            let place = usize::from(begins.is_some());
            let bits = arguments
                .get(place)
                .filter(|_| !step)
                .cloned()
                .and_then(|part| {
                    let from = self.behind_casts(&part);
                    let from = self.stands_for(from);
                    self.word(from)?.strip_prefix("MBEDTLS_SHA3_")
                });
            let spec = bits
                .and_then(|bits| names::parse(&format!("SHA3-{bits}")))
                .unwrap_or_else(|| AlgorithmSpec::unknown(SHA3_OPEN));
            self.add(at, spec, digest, name.to_string(), step);
            return true;
        }
        let Some((_, long, short)) = TWO_IN_ONE.iter().find(|(known, ..)| *known == base) else {
            return false;
        };
        let place = if begins.is_some() { 1 } else { 3 };
        let mark = arguments.get(place).filter(|_| !step).cloned();
        let which = mark.and_then(|part| match self.value(part.clone(), 0) {
            Value::Number(0) => Some(*long),
            Value::Number(_) => Some(*short),
            _ if self.is_word(self.next(part.start), "false") => Some(*long),
            _ if self.is_word(self.next(part.start), "true") => Some(*short),
            _ => None,
        });
        let spec = which
            .and_then(names::parse)
            .unwrap_or_else(|| AlgorithmSpec::unknown(either(long, short)));
        self.add(at, spec, digest, name.to_string(), step);
        true
    }

    // ---- PHP

    /// The calls of PHP whose algorithm is not in one argument alone.
    /// Whether it was one.
    pub(super) fn call_of_php(&mut self, at: usize) -> bool {
        let name = self.text(at).to_ascii_lowercase();
        let of_rsa = RSA_OF_PHP.iter().find(|(known, _)| *known == name);
        if of_rsa.is_none()
            && !["openssl_sign", "openssl_verify", "password_hash"].contains(&name.as_str())
        {
            return false;
        }
        // `$box->openssl_sign(...)`, `Box::openssl_sign(...)`: a method that only
        // has the name of the function.
        if self.is_joint_before(at) {
            return true;
        }
        let arguments = self.arguments(at);
        if let Some((_, function)) = of_rsa {
            // A call that is cut off, or too long to be read to its end, does
            // not show whether it names a padding.
            let whole = self
                .closes(at + 1)
                .is_some_and(|close| close - at <= MOST_ARGUMENT_TOKENS);
            if arguments.len() < 3 || !whole {
                return false;
            }
            self.rsa_of_php(at, name, *function, &arguments);
            return true;
        }
        match name.as_str() {
            "openssl_sign" | "openssl_verify" if arguments.len() > 2 => {
                self.signature_of_php(at, name, &arguments);
            }
            "password_hash" if arguments.len() > 1 => {
                let given = self.argument_of_php(&arguments, 1, "algo");
                let outcome = given.map_or(Outcome::Nothing, |part| self.password_of_php(at, part));
                self.settle(at, outcome, Some(Function::Digest), name);
            }
            _ => return false,
        }
        true
    }

    /// `openssl_public_encrypt($data, $encrypted, $key, $padding, $digest_algo)`
    /// and the three functions beside it: "int $padding =
    /// OPENSSL_PKCS1_PADDING, ?string $digest_algo = null". The hash counts
    /// for OAEP alone (`php_openssl_set_rsa_padding_and_digest` in
    /// `ext/openssl/openssl.c`), and is SHA-1 where none is named.
    fn rsa_of_php(&mut self, at: usize, name: String, function: Function, arguments: &Arguments) {
        let encrypts = matches!(function, Function::Encrypt | Function::Decrypt);
        let rsa = AlgorithmSpec::new(Family::Rsa);
        let mut hash_is_open = false;
        let padding = match self.option_of_php(arguments, 3, "padding") {
            Some(part) => self.padding_of_php(part, 0),
            None if has_spread(self, arguments, arguments.len()) => None,
            None => Some("OPENSSL_PKCS1_PADDING"),
        };
        let spec = match padding {
            Some("OPENSSL_PKCS1_PADDING") if !encrypts => rsa.scheme(RsaScheme::Pkcs1v15Signature),
            // RSA_public_encrypt(3): "PKCS #1 v1.5 padding with an
            // SSL-specific modification".
            Some("OPENSSL_PKCS1_PADDING" | "OPENSSL_SSLV23_PADDING") if encrypts => {
                rsa.scheme(RsaScheme::Pkcs1v15Encryption)
            }
            Some("OPENSSL_PKCS1_OAEP_PADDING") if encrypts => {
                let hash = match self.option_of_php(arguments, 4, "digest_algo") {
                    None if has_spread(self, arguments, arguments.len()) => {
                        hash_is_open = true;
                        None
                    }
                    None => Some(HashAlg::Sha1),
                    Some(part) => {
                        let first = self.word(self.next(part.start));
                        if first.is_some_and(|word| word.eq_ignore_ascii_case("null")) {
                            Some(HashAlg::Sha1)
                        } else if let Value::Name(name) = self.value(part, 0) {
                            names::digest(&name)
                        } else {
                            hash_is_open = true;
                            None
                        }
                    }
                };
                rsa.scheme(RsaScheme::Oaep).maybe_digest(hash)
            }
            Some("OPENSSL_NO_PADDING") => rsa.scheme(RsaScheme::NoPadding),
            // A padding that the function refuses.
            _ => rsa,
        };
        let before = self.finds.len();
        self.settle(at, Outcome::Known(spec), Some(function), name);
        if let Some(find) = self.finds.get_mut(before) {
            find.hash_is_open = hash_is_open;
            if padding.is_none() {
                find.note = Some(PADDING_IS_OPEN.to_string());
            }
        }
    }

    /// An argument that may be left out, by its name or by its place. Behind
    /// `...$more` no place is known.
    fn option_of_php(
        &self,
        arguments: &[Range<usize>],
        place: usize,
        name: &str,
    ) -> Option<Range<usize>> {
        self.argument_of_php(arguments, place, name)
            .filter(|part| self.next(part.start) < part.end)
            .filter(|_| {
                let by_name = arguments.iter().any(|part| {
                    self.is_named_in_php(part) && self.word(self.next(part.start)) == Some(name)
                });
                by_name || !has_spread(self, arguments, place + 1)
            })
    }

    /// The constant of a padding that an argument names, by itself, by its
    /// number or by a name with one value.
    fn padding_of_php(&self, part: Range<usize>, depth: u32) -> Option<&'static str> {
        let mut from = self.next(part.start);
        let mut to = part.end;
        while to > from && self.kind(to - 1) == Some(Kind::LineEnd) {
            to -= 1;
        }
        while self.is_sign(from, "(") && to > from && self.closes(from) == Some(to - 1) {
            from += 1;
            to -= 1;
        }
        let last = to.checked_sub(1).filter(|last| *last >= from)?;
        let alone = last == from || (last == from + 1 && self.is_sign(from, "\\"));
        let number = last == from && self.kind(last) == Some(Kind::Number);
        let known = PADDINGS_OF_PHP.iter().find(|(name, value)| {
            (alone && self.is_word(last, name)) || (number && self.text(last) == *value)
        });
        if let Some((name, _)) = known {
            return Some(name);
        }
        // `$padding`, `self::PADDING`, `$this->padding`, and no expression.
        let of_a_name = (from..to).all(|at| {
            self.word(at).is_some()
                || [":", "-", ">", "\\"]
                    .iter()
                    .any(|sign| self.is_sign(at, sign))
        });
        if !of_a_name || self.word(last).is_none() || depth > 3 {
            return None;
        }
        match self.held(last) {
            Held::One(place) => self.padding_of_php(place..place + 1, depth + 1),
            _ => None,
        }
    }

    /// `password_hash($password, PASSWORD_DEFAULT)`: "Use the bcrypt algorithm
    /// (default as of PHP 5.5.0)", also for `null`. The numbers 0 to 3 are
    /// taken as well (`php_password_algo_find_zval` in
    /// `ext/standard/password.c`).
    fn password_of_php(&mut self, at: usize, part: Range<usize>) -> Outcome {
        let part = self.settled_in_php(at, part);
        let from = self.next(part.start);
        let of_php = |word: &str| {
            word.eq_ignore_ascii_case("null") || word.eq_ignore_ascii_case("PASSWORD_DEFAULT")
        };
        let name = match self.value(part, 0) {
            Value::Number(0 | 1) => "bcrypt".to_string(),
            Value::Number(2) => "Argon2i".to_string(),
            Value::Number(3) => "Argon2id".to_string(),
            Value::Name(name) if name == "2y" => "bcrypt".to_string(),
            Value::Name(name) => name,
            _ if self.word(from).is_some_and(of_php) => "bcrypt".to_string(),
            _ => return Outcome::AtRunTime,
        };
        names::parse(&name).map_or(Outcome::AtRunTime, Outcome::Known)
    }

    /// `openssl_sign($data, $signature, $key, $algorithm)`: the hash is that of
    /// the last argument, SHA-1 where there is none, and none for the number 0
    /// ("for signature algorithms that do not accept a digest algorithm").
    /// The kind of the key is only known where the file makes the key.
    fn signature_of_php(&mut self, at: usize, name: String, arguments: &Arguments) {
        let function = if name == "openssl_sign" {
            Function::Sign
        } else {
            Function::Verify
        };
        let algorithm = self
            .argument_of_php(arguments, 3, "algorithm")
            .map(|part| self.settled_in_php(at, part));
        let said = match algorithm.map(|part| self.value(part, 0)) {
            None | Some(Value::Missing) => "SHA-1".to_string(),
            Some(Value::Name(name)) => name,
            Some(_) => {
                self.settle(at, Outcome::AtRunTime, Some(function), name);
                return;
            }
        };
        // A name with RSA in it says the kind of the key.
        let spec = names::parse(&said).filter(|spec| {
            spec.class() == Class::Hash || (spec.family == Family::Rsa && spec.digest.is_some())
        });
        let Some(mut spec) = spec else {
            self.settle(at, Outcome::AtRunTime, Some(function), name);
            return;
        };
        if let Some(hash) = names::digest(&said).filter(|_| spec.class() == Class::Hash) {
            let hash = hash.name();
            // PHP 8.5: "RSA-PSS padding to use".
            let padding = self
                .argument_of_php(arguments, 4, "padding")
                .and_then(|part| self.word(self.next(part.start)))
                .and_then(|word| match word {
                    "OPENSSL_PKCS1_PSS_PADDING" => Some("RSA-PSS"),
                    "OPENSSL_PKCS1_PADDING" => Some("RSA"),
                    _ => None,
                });
            let with = match padding {
                Some(scheme) => names::parse(&format!("{scheme}-{hash}")),
                None => arguments
                    .get(2)
                    .cloned()
                    .filter(|part| !self.is_named_in_php(part))
                    .and_then(|key| self.key_of_php(at, &key))
                    .and_then(|key| signature_with(&key, hash)),
            };
            spec = with.unwrap_or(spec);
        }
        self.settle(at, Outcome::Known(spec), Some(function), name);
    }

    /// The kind of a key that the file makes with `openssl_pkey_new`, for the
    /// variable that holds it. "The default value is OPENSSL_KEYTYPE_RSA."
    fn key_of_php(&mut self, at: usize, part: &Range<usize>) -> Option<AlgorithmSpec> {
        let made = self.one_value_of_php(at, part)?;
        if !self.is_word(made, "openssl_pkey_new") || !self.is_sign(made + 1, "(") {
            return None;
        }
        let Some(options) = self.arguments(made).first().cloned() else {
            return names::parse("RSA");
        };
        let mut from = self.next(options.start);
        if self.word(from).is_some_and(|word| word.starts_with('$')) {
            from = self.one_value_of_php(made, &options)?;
        }
        // What stands in the brackets of `[...]` or `array(...)`. Of what a
        // function gives, nothing is known.
        let open = from + usize::from(self.is_word(from, "array"));
        let inside = open + 1..self.closes(open)?;
        let more = inside
            .clone()
            .any(|at| self.is_sign(at, ".") && self.is_sign(at + 1, "."));
        let list = [inside];
        let kind = self.named(&list, "private_key_type");
        let kind = kind.map(|part| self.text(self.next(part.start)));
        let curve = self.named(&list, "curve_name");
        match (kind, curve) {
            (Some("OPENSSL_KEYTYPE_EC"), Some(curve)) => {
                let Value::Name(curve) = self.value(curve, 0) else {
                    return names::parse("EC");
                };
                names::parse(&curve)
                    .filter(|key| key.family == Family::Ec)
                    .or_else(|| names::parse("EC"))
            }
            (Some("OPENSSL_KEYTYPE_EC"), None) => names::parse("EC"),
            (Some("OPENSSL_KEYTYPE_DSA"), _) => names::parse("DSA"),
            (Some("OPENSSL_KEYTYPE_RSA"), _) => names::parse("RSA"),
            // Without a type, and with none of the lists `rsa`, `dsa`, `dh`,
            // `ec` and the like that give the numbers of a key, and nothing
            // put in from another place (`...$more`).
            (None, None) => {
                let other = ["dsa", "dh", "ec", "x25519", "ed25519", "x448", "ed448"]
                    .iter()
                    .any(|name| self.named(&list, name).is_some());
                names::parse("RSA").filter(|_| !other && !more)
            }
            _ => None,
        }
    }

    /// Whether an argument is given by its name: `padding: $x`.
    fn is_named_in_php(&self, part: &Range<usize>) -> bool {
        let from = self.next(part.start);
        self.word(from).is_some() && self.is_sign(from + 1, ":") && !self.is_sign(from + 2, ":")
    }

    /// An argument by its place, or by its name as PHP 8 allows it.
    fn argument_of_php(
        &self,
        arguments: &[Range<usize>],
        place: usize,
        name: &str,
    ) -> Option<Range<usize>> {
        let named = arguments.iter().find(|part| {
            self.is_named_in_php(part) && self.word(self.next(part.start)) == Some(name)
        });
        match named {
            Some(part) => Some(self.next(part.start) + 2..part.end),
            None => arguments
                .get(place)
                .filter(|part| !self.is_named_in_php(part))
                .cloned(),
        }
    }

    /// A variable as an argument: the one word that it is given in front of
    /// the call, or the argument as it stands.
    fn settled_in_php(&self, at: usize, part: Range<usize>) -> Range<usize> {
        match self.one_value_of_php(at, &part) {
            Some(value) if self.ends_expression(value + 1) => value..value + 1,
            _ => part,
        }
    }

    /// Where the one value of a variable begins, which the function around a
    /// place gives it in front of that place.
    fn one_value_of_php(&self, at: usize, part: &Range<usize>) -> Option<usize> {
        let first = self.next(part.start);
        let name = self.word(first).filter(|name| name.starts_with('$'))?;
        // The variable alone, not a part of it.
        if first + 1 < part.end {
            return None;
        }
        let mut only = None;
        for place in (at.saturating_sub(MOST_IN_FRONT)..at).rev() {
            if self.is_word(place, "function") || self.is_word(place, "fn") {
                // What the caller gives has a value that is not seen here.
                let open = (place + 1..place + 4).find(|at| self.is_sign(*at, "("));
                let taken = open.and_then(|open| Some(open..self.closes(open)?));
                if taken.is_some_and(|mut taken| taken.any(|at| self.word(at) == Some(name))) {
                    return None;
                }
                if self.is_word(place, "function") {
                    break;
                }
            }
            if self.word(place) != Some(name) {
                continue;
            }
            let sign = place + 1;
            // `$k[0] = `, `$k .= `: more than the one value.
            let changes = self.is_sign(sign, "[")
                || (self.is_sign(sign, ".") && self.is_sign(sign + 1, "="))
                || place
                    .checked_sub(1)
                    .is_some_and(|before| self.is_sign(before, "&"));
            if changes {
                return None;
            }
            let given = self.is_sign(sign, "=")
                && !self.is_sign(sign + 1, "=")
                && !self.is_sign(sign + 1, ">");
            if given {
                if only.is_some() {
                    return None;
                }
                only = Some(self.next(sign + 1));
            }
        }
        only
    }

    // ---- Java and .NET

    /// A name that Android's `KeyProperties` gives, alone or put together
    /// with others and with texts: `KeyProperties.KEY_ALGORITHM_AES + "/" +
    /// KeyProperties.BLOCK_MODE_GCM + "/NoPadding"`.
    pub(super) fn text_of_android(&self, from: usize, to: usize) -> Option<String> {
        if self.language != Language::Java {
            return None;
        }
        let end = to.min(from + MOST_OF_A_VALUE);
        let mut whole = String::new();
        let mut constants = 0;
        let mut at = from;
        while at < end {
            if self.kind(at) == Some(Kind::LineEnd) || self.is_sign(at, "+") {
                at += 1;
                continue;
            }
            if let Some(text) = self.plain_text(at) {
                whole.push_str(text);
                at += 1;
                continue;
            }
            self.word(at)?;
            let mut last = at;
            while last + 2 < end && self.is_sign(last + 1, ".") && self.word(last + 2).is_some() {
                last += 2;
            }
            let word = self.word(last)?;
            let (_, value) = OF_ANDROID.iter().find(|(name, _)| *name == word)?;
            whole.push_str(value);
            constants += 1;
            at = last + 1;
        }
        (constants > 0 && end == to).then_some(whole)
    }

    /// Whether the class that a call makes an object of is Rijndael, and not
    /// AES: only that one takes blocks of other sizes.
    pub(super) fn makes_rijndael(&self, at: usize) -> bool {
        let ends = |at: usize| {
            matches!(self.kind(at), None | Some(Kind::LineEnd))
                || [";", "{", "}", "="]
                    .iter()
                    .any(|sign| self.is_sign(at, sign))
        };
        let named = |at: usize| self.text(at).to_ascii_lowercase().contains("rijndael");
        (at.saturating_sub(MOST_AROUND)..at)
            .rev()
            .take_while(|at| !ends(*at))
            .any(named)
            || (at..at + MOST_AROUND)
                .take_while(|at| !ends(*at))
                .any(named)
    }
}

/// Whether one of the first arguments of a call of PHP puts in others from
/// elsewhere: `...$more`.
fn has_spread(code: &Code, arguments: &[Range<usize>], first: usize) -> bool {
    arguments.iter().take(first).any(|part| {
        let from = code.next(part.start);
        code.is_sign(from, ".") && code.is_sign(from + 1, ".")
    })
}

/// A signature by a kind of key with a hash function.
fn signature_with(key: &AlgorithmSpec, hash: &str) -> Option<AlgorithmSpec> {
    match key.family {
        Family::Rsa => names::parse(&format!("RSA-{hash}")),
        Family::Dsa => names::parse(&format!("DSA-{hash}")),
        Family::Ec => {
            let mut spec = names::parse(&format!("ECDSA-{hash}"))?;
            spec.curve = key.curve;
            spec.parameter_set.clone_from(&key.parameter_set);
            Some(spec)
        }
        _ => None,
    }
}
