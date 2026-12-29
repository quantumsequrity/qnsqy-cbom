//! Names of functions and constants of cryptographic libraries, each with the
//! algorithm it stands for and what it does with it.
//!
//! Nothing here knows whether a name was seen in the text of a program or in
//! the list of names of a compiled one: a name is looked up as a whole. The
//! names come from the libraries and headers themselves (see
//! [`super::functions_table`]). A library of which no header, library or
//! document was at hand is not here: a name that is not known gives nothing,
//! never a guess.

use std::collections::HashMap;
use std::sync::LazyLock;

use super::functions_more::{CONSTANTS_BY_NAME, MORE};
use super::functions_native::{CONSTANTS_OF_GENERATORS, NATIVE};
use super::functions_sodium::{SODIUM, UNCLASSIFIED};
use super::functions_table::FUNCTIONS;
use super::names;
use crate::model::{AlgorithmSpec, Function, Mode};

/// The library that a name belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Library {
    /// OpenSSL, and the libraries that keep its functions
    OpenSsl,
    /// The hash functions of the BSD systems
    Libmd,
    /// nettle, with its public key part
    Nettle,
    /// GnuTLS
    GnuTls,
    /// libsodium
    Libsodium,
    /// Mbed TLS
    MbedTls,
    /// Apple's CommonCrypto
    CommonCrypto,
    /// wolfCrypt, the library below wolfSSL
    WolfCrypt,
    /// NSS
    Nss,
    /// The hash functions of Windows without a provider
    Windows,
}

impl Row {
    /// The algorithm. One that this tool does not know keeps its name and is
    /// said to be not identified.
    #[must_use]
    pub fn spec(&self) -> AlgorithmSpec {
        // The subkey length varies. Keep the variant even without a fixed output size.
        if self.algorithm == "BLAKE2b" && self.names.starts_with("crypto_kdf_") {
            return AlgorithmSpec::new(crate::model::Family::Blake2).set("BLAKE2b");
        }
        if self.library == Library::Libsodium && UNCLASSIFIED.contains(&self.algorithm) {
            return AlgorithmSpec::unknown(self.algorithm);
        }
        named(self.algorithm).unwrap_or_else(|| AlgorithmSpec::unknown(self.algorithm))
    }
}

impl Library {
    /// The name of the library.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OpenSsl => "OpenSSL",
            Self::Libmd => "libmd",
            Self::Nettle => "nettle",
            Self::GnuTls => "GnuTLS",
            Self::Libsodium => "libsodium",
            Self::MbedTls => "Mbed TLS",
            Self::CommonCrypto => "CommonCrypto",
            Self::WolfCrypt => "wolfCrypt",
            Self::Nss => "NSS",
            Self::Windows => "Windows",
        }
    }
}

/// The functions of a library for one algorithm and one use.
#[derive(Debug)]
pub struct Row {
    /// The library
    pub library: Library,
    /// The algorithm, under a name that [`names::parse`] reads
    pub algorithm: &'static str,
    /// What the functions do, where their names say it
    pub function: Option<Function>,
    /// The names, one space between them
    pub names: &'static str,
}

/// Every row of the tables.
fn rows() -> impl Iterator<Item = &'static Row> {
    FUNCTIONS.iter().chain(MORE).chain(NATIVE).chain(SODIUM)
}

static BY_NAME: LazyLock<HashMap<&'static str, &'static Row>> = LazyLock::new(|| {
    rows()
        .flat_map(|row| {
            row.names
                .split_ascii_whitespace()
                .map(move |name| (name, row))
        })
        .collect()
});

/// What a function stands for. `None` for a name that is not known as a
/// whole.
#[must_use]
pub fn function(name: &str) -> Option<&'static Row> {
    BY_NAME.get(name).copied()
}

/// Every name with its row.
pub fn all() -> impl Iterator<Item = (&'static str, &'static Row)> {
    BY_NAME.iter().map(|(name, row)| (*name, *row))
}

/// Whether a function only goes on with, or ends, what another one began
/// (`MD5_Update` after `MD5_Init`): the same use, not one more.
#[must_use]
pub fn goes_on(name: &str) -> bool {
    [
        "_Update",
        "_Final",
        "_Transform",
        "_update",
        "_final",
        "_finish",
        "_digest",
        "_squeeze",
        "_pull",
        "_rekey",
        "_End",
        "_EndRaw",
    ]
    .iter()
    .any(|end| name.ends_with(end))
        || (name.starts_with(|c: char| c.is_ascii_uppercase())
            && !name.contains('_')
            && ["Update", "Final", "Pad", "Transform", "End"]
                .iter()
                .any(|end| name.ends_with(end)))
        || matches!(name, "A_SHAUpdate" | "A_SHAFinal")
        || (name.starts_with("wc_") && (name.ends_with("Update") || name.ends_with("Final")))
}

/// The second algorithm of a name that stands for two: the hash that TLS
/// signs up to version 1.1 is MD5 and SHA-1, one behind the other, and
/// `EVP_rc4_hmac_md5` of OpenSSL (`evp.h`) is a cipher and a code for its
/// messages.
#[must_use]
pub fn second(name: &str) -> Option<AlgorithmSpec> {
    names::parse(match name {
        "EVP_md5_sha1" | "NID_md5_sha1" | "WC_HASH_TYPE_MD5_SHA" | "GNUTLS_DIG_MD5_SHA1" => "SHA-1",
        "EVP_rc4_hmac_md5" => "HMAC-MD5",
        _ => return None,
    })
}

/// The functions that make a key or parameters of a size which one of their
/// arguments gives in bits, or take a key of such a size, with the place of
/// that argument, counted from 0.
const SIZES: &[(&str, usize)] = &[
    // OpenSSL: rsa.h, dsa.h, dh.h, evp.h, aes.h, camellia.h
    ("RSA_generate_key", 0),
    ("RSA_generate_key_ex", 1),
    ("RSA_generate_multi_prime_key", 1),
    ("RSA_generate_key_fips", 1),
    ("EVP_PKEY_CTX_set_rsa_keygen_bits", 1),
    ("DSA_generate_parameters", 0),
    ("DSA_generate_parameters_ex", 1),
    ("EVP_PKEY_CTX_set_dsa_paramgen_bits", 1),
    ("DH_generate_parameters", 0),
    ("DH_generate_parameters_ex", 1),
    ("EVP_PKEY_CTX_set_dh_paramgen_prime_len", 1),
    ("AES_set_encrypt_key", 1),
    ("AES_set_decrypt_key", 1),
    ("Camellia_set_key", 1),
    // Mbed TLS: rsa.h, aes.h, aria.h, camellia.h
    ("mbedtls_rsa_gen_key", 3),
    ("mbedtls_aes_setkey_enc", 2),
    ("mbedtls_aes_setkey_dec", 2),
    ("mbedtls_aria_setkey_enc", 2),
    ("mbedtls_aria_setkey_dec", 2),
    ("mbedtls_camellia_setkey_enc", 2),
    ("mbedtls_camellia_setkey_dec", 2),
    // wolfCrypt: rsa.h, dsa.h, dh.h
    ("wc_MakeRsaKey", 1),
    ("wc_MakeDsaParameters", 1),
    ("wc_DhGenerateParams", 1),
    // NSS: blapi.h, keyhi.h
    ("RSA_NewKey", 0),
    ("SECKEY_CreateRSAPrivateKey", 0),
    // GnuTLS: gnutls.h, x509.h, abstract.h
    ("gnutls_dh_params_generate2", 1),
    ("gnutls_x509_privkey_generate", 2),
    ("gnutls_x509_privkey_generate2", 2),
    ("gnutls_privkey_generate", 2),
    ("gnutls_privkey_generate2", 2),
];

/// The same for a size in bytes.
const SIZES_IN_BYTES: &[(&str, usize)] = &[
    // wolfCrypt: aes.h, arc4.h
    ("wc_AesSetKey", 2),
    ("wc_AesSetKeyDirect", 2),
    ("wc_AesGcmSetKey", 2),
    ("wc_AesCcmSetKey", 2),
    ("wc_AesCtrSetKey", 2),
    ("wc_Arc4SetKey", 2),
    // NSS: blapi.h
    ("AES_CreateContext", 4),
    ("Camellia_CreateContext", 4),
    ("RC4_CreateContext", 1),
];

/// Which argument of a function is the size of the key, and how many bits one
/// of its units has.
#[must_use]
pub fn size_at(name: &str) -> Option<(usize, u32)> {
    let find = |list: &[(&str, usize)]| {
        list.iter()
            .find(|(known, _)| *known == name)
            .map(|(_, at)| *at)
    };
    find(SIZES)
        .map(|at| (at, 1))
        .or_else(|| find(SIZES_IN_BYTES).map(|at| (at, 8)))
}

/// The functions that take the name of an algorithm as a text, with the place
/// of that argument, counted from 0.
const BY_TEXT: &[(&str, usize)] = &[
    // OpenSSL: evp.h
    ("EVP_get_cipherbyname", 0),
    ("EVP_get_digestbyname", 0),
    ("EVP_CIPHER_fetch", 1),
    ("EVP_MD_fetch", 1),
    ("EVP_MAC_fetch", 1),
    ("EVP_KDF_fetch", 1),
    ("EVP_KEM_fetch", 1),
    ("EVP_KEYEXCH_fetch", 1),
    ("EVP_KEYMGMT_fetch", 1),
    ("EVP_SIGNATURE_fetch", 1),
    ("EVP_PKEY_CTX_new_from_name", 1),
    // OpenSSL 3.5.4 EVP_PKEY_new(3). Only the second argument names the key type.
    ("EVP_PKEY_new_raw_private_key_ex", 1),
    ("EVP_PKEY_new_raw_public_key_ex", 1),
    ("EVP_PKEY_Q_keygen", 2),
    ("EVP_Q_digest", 1),
    ("EVP_Q_mac", 1),
    // libgcrypt: gcrypt.h
    ("gcry_cipher_map_name", 0),
    ("gcry_md_map_name", 0),
    ("gcry_mac_map_name", 0),
    ("gcry_pk_map_name", 0),
    // Mbed TLS: cipher.h, md.h
    ("mbedtls_cipher_info_from_string", 0),
    ("mbedtls_md_info_from_string", 0),
    // Windows: bcrypt.h, ncrypt.h
    ("BCryptOpenAlgorithmProvider", 1),
    ("NCryptCreatePersistedKey", 2),
];

/// The name of every function that this module knows something about.
pub fn known() -> impl Iterator<Item = &'static str> {
    let others = [SIZES, SIZES_IN_BYTES, BY_TEXT, BY_CONSTANT];
    all().map(|(name, _)| name).chain(
        others
            .into_iter()
            .flat_map(|list| list.iter().map(|(name, _)| *name)),
    )
}

/// The constants that stand in a table with their algorithm, for tests.
#[cfg(test)]
pub fn named_constants() -> impl Iterator<Item = &'static str> {
    KEY_KINDS
        .iter()
        .chain(CONSTANTS_BY_NAME)
        .chain(CONSTANTS_OF_GENERATORS)
        .map(|(name, _)| *name)
}

/// Which argument of a function is the name of an algorithm as a text.
#[must_use]
pub fn text_at(name: &str) -> Option<usize> {
    BY_TEXT
        .iter()
        .find(|(known, _)| *known == name)
        .map(|(_, at)| *at)
}

/// The functions that take an algorithm as a constant, with the place of that
/// argument, counted from 0. Where the argument is no constant, the algorithm
/// is chosen at run time.
const BY_CONSTANT: &[(&str, usize)] = &[
    // GLib 2.84.0 gchecksum.h and ghmac.h
    ("g_checksum_new", 0),
    ("g_compute_checksum_for_data", 0),
    ("g_compute_checksum_for_string", 0),
    ("g_compute_checksum_for_bytes", 0),
    ("g_hmac_new", 0),
    ("g_compute_hmac_for_data", 0),
    ("g_compute_hmac_for_string", 0),
    ("g_compute_hmac_for_bytes", 0),
    // OpenSSL 3.5.4 evp.h and ec.h. The _ex curve calls take a context
    // and a property query before the curve identifier.
    ("EVP_PKEY_new_raw_private_key", 0),
    ("EVP_PKEY_new_raw_public_key", 0),
    ("EVP_PKEY_new_mac_key", 0),
    ("EC_KEY_new_by_curve_name_ex", 2),
    ("EC_GROUP_new_by_curve_name", 0),
    ("EC_GROUP_new_by_curve_name_ex", 2),
    // Windows: wincrypt.h. Source code: `code/windows.rs`.
    ("CryptCreateHash", 1),
    ("CryptDeriveKey", 1),
    ("CryptGenKey", 1),
    ("CryptHashCertificate", 1),
    ("CryptHashPublicKeyInfo", 1),
    // libgcrypt: gcrypt.h
    ("gcry_cipher_open", 1),
    ("gcry_md_open", 1),
    ("gcry_mac_open", 1),
    ("gcry_md_hash_buffer", 0),
    // Mbed TLS: md.h, cipher.h
    ("mbedtls_cipher_info_from_type", 0),
    ("mbedtls_md_info_from_type", 0),
    // GnuTLS: crypto.h
    ("gnutls_hash_init", 1),
    ("gnutls_hash_fast", 0),
    ("gnutls_hmac_init", 1),
    ("gnutls_hmac_fast", 0),
    ("gnutls_cipher_init", 1),
    ("gnutls_aead_cipher_init", 1),
    // NSS: pk11pub.h
    ("PK11_HashBuf", 0),
    ("PK11_CreateDigestContext", 0),
    // NSS: sechash.h, cryptohi.h
    ("HASH_HashBuf", 0),
    ("HASH_Create", 0),
    ("HASH_GetHashObject", 0),
    ("HASH_GetRawHashObject", 0),
    ("SGN_NewContext", 0),
    ("SGN_Digest", 1),
    ("SEC_SignData", 4),
    ("SEC_DerSignData", 5),
    ("VFY_CreateContext", 2),
    ("VFY_VerifyData", 4),
    ("VFY_VerifyDigest", 3),
    // NSS: blapi.h
    ("DES_CreateContext", 2),
    ("RC2_CreateContext", 3),
    ("RC5_CreateContext", 4),
    ("AES_CreateContext", 2),
    ("Camellia_CreateContext", 2),
    ("SEED_CreateContext", 2),
    // wolfCrypt: hash.h
    ("wc_Hash", 0),
    ("wc_Hash_ex", 0),
    ("wc_HashInit", 1),
    ("wc_HashInit_ex", 1),
    // libgcrypt: gcrypt.h
    ("gcry_md_enable", 1),
    ("gcry_md_hash_buffers", 0),
    ("gcry_md_hash_buffers_ext", 0),
    ("gcry_kem_genkey", 0),
    ("gcry_kem_keypair", 0),
    ("gcry_kem_encap", 0),
    ("gcry_kem_decap", 0),
    // GnuTLS: x509.h, abstract.h
    ("gnutls_x509_privkey_generate", 1),
    ("gnutls_x509_privkey_generate2", 1),
    ("gnutls_privkey_generate", 1),
    ("gnutls_privkey_generate2", 1),
    ("gnutls_privkey_sign_data", 1),
    ("gnutls_privkey_sign_data2", 1),
    ("gnutls_privkey_sign_hash2", 1),
    ("gnutls_pubkey_verify_data2", 1),
    ("gnutls_pubkey_verify_hash2", 1),
    ("gnutls_x509_privkey_sign_data", 1),
    ("gnutls_x509_crt_sign2", 3),
    ("gnutls_x509_crl_sign2", 3),
    ("gnutls_x509_crq_sign2", 2),
    ("gnutls_x509_crt_privkey_sign", 3),
    ("gnutls_x509_crl_privkey_sign", 3),
    ("gnutls_x509_crq_privkey_sign", 2),
    ("gnutls_x509_crt_verify_data2", 1),
];

/// Which argument of a function is an algorithm, given as a constant.
#[must_use]
pub fn constant_at(name: &str) -> Option<usize> {
    BY_CONSTANT
        .iter()
        .find(|(known, _)| *known == name)
        .map(|(_, at)| *at)
}

/// The beginnings of the constants that name an algorithm, and what stands in
/// front of the name in them.
const CONSTANTS: &[&str] = &[
    // Windows: wincrypt.h, bcrypt.h, ncrypt.h
    "CALG_",
    "szOID_",
    "BCRYPT_",
    "NCRYPT_",
    // libgcrypt: gcrypt.h
    "GCRY_CIPHER_",
    "GCRY_KDF_",
    "GCRY_KEM_",
    "GCRY_MAC_",
    "GCRY_MD_",
    "GCRY_PK_",
    // Mbed TLS: cipher.h, md.h, crypto_values.h
    "MBEDTLS_CIPHER_",
    "MBEDTLS_MD_",
    "PSA_ALG_",
    // GnuTLS: gnutls.h
    "GNUTLS_CIPHER_",
    "GNUTLS_DIG_",
    "GNUTLS_MAC_",
    "GNUTLS_SIGN_",
    // NSS: secoidt.h; PKCS #11: pkcs11t.h
    "SEC_OID_",
    "CKM_",
    // OpenSSL: nid.h
    "NID_",
];

/// The kinds of key of OpenSSL (`evp.h`), which its functions take as a
/// constant.
const KEY_KINDS: &[(&str, &str)] = &[
    ("EVP_PKEY_DH", "DH"),
    ("EVP_PKEY_DSA", "DSA"),
    ("EVP_PKEY_EC", "EC"),
    ("EVP_PKEY_ED25519", "Ed25519"),
    ("EVP_PKEY_ED448", "Ed448"),
    ("EVP_PKEY_X448", "X448"),
    ("EVP_PKEY_HMAC", "HMAC"),
    ("EVP_PKEY_CMAC", "CMAC"),
    ("EVP_PKEY_POLY1305", "Poly1305"),
    ("EVP_PKEY_SIPHASH", "SipHash"),
    ("EVP_PKEY_RSA", "RSA"),
    ("EVP_PKEY_RSA_PSS", "RSA-PSS"),
    ("EVP_PKEY_X25519", "X25519"),
];

/// Endings of constants that belong to an algorithm and are not one: sizes
/// and options.
const NOT_AN_ALGORITHM: &[&str] = &[
    "_LEN", "_LENGTH", "_SIZE", "_BITS", "_BYTES", "_NONE", "_MASK", "_FLAG", "_BASE", "_MAX",
];

/// The algorithm that a constant of a library stands for (`CALG_MD5`,
/// `GCRY_CIPHER_3DES`, `BCRYPT_AES_CBC_ALG_HANDLE`). `None` for a name that
/// is no constant of a known library, and for one that stands for a mode, a
/// size or an option.
#[must_use]
pub fn constant(name: &str) -> Option<AlgorithmSpec> {
    let by_name = KEY_KINDS
        .iter()
        .chain(CONSTANTS_BY_NAME)
        .chain(CONSTANTS_OF_GENERATORS);
    if let Some((_, algorithm)) = by_name.into_iter().find(|(known, _)| *known == name) {
        return named(algorithm).or_else(|| Some(AlgorithmSpec::unknown(*algorithm)));
    }
    let label = CONSTANTS.iter().find(|label| name.starts_with(**label))?;
    if mode(name).is_some() || NOT_AN_ALGORITHM.iter().any(|end| name.ends_with(end)) {
        return None;
    }
    let behind = name.strip_prefix(label)?;
    match *label {
        "BCRYPT_" | "NCRYPT_" => {
            if let Some(algorithm) = behind.strip_suffix("_ALG_HANDLE") {
                return names::parse(algorithm);
            }
            name.ends_with("_ALGORITHM").then(|| names::parse(name))?
        }
        "GNUTLS_CIPHER_" | "GNUTLS_DIG_" | "GNUTLS_SIGN_" => names::parse(behind),
        "GNUTLS_MAC_" => names::parse(&format!("HMAC-{behind}")),
        "NID_" => names::parse(behind.strip_prefix("X9_62_").unwrap_or(behind)),
        // The arc of the company RSA.
        "szOID_" if behind == "RSA" => None,
        _ => names::parse(name),
    }
}

/// The algorithm of a name in the tables. A function with OAEP in its name
/// says nothing of the hash, and the name `RSA-OAEP` alone is also the one of
/// RFC 7518, which stands for SHA-1.
fn named(algorithm: &str) -> Option<AlgorithmSpec> {
    names::parse(if algorithm == "RSA-OAEP" {
        "RSAES-OAEP"
    } else {
        algorithm
    })
}

/// The values of the type `ALG_ID` of the Windows CryptoAPI by the names that
/// the documentation gives them ("ALG_ID (Wincrypt.h)", learn.microsoft.com).
/// Not here are those for the inner work of Schannel, and those that name no
/// algorithm.
const ALG_ID: &[(u32, &str)] = &[
    (0x2200, "CALG_DSS_SIGN"),
    (0x2203, "CALG_ECDSA"),
    (0x2400, "CALG_RSA_SIGN"),
    (0x6601, "CALG_DES"),
    (0x6602, "CALG_RC2"),
    (0x6603, "CALG_3DES"),
    (0x6604, "CALG_DESX"),
    (0x6609, "CALG_3DES_112"),
    (0x660a, "CALG_SKIPJACK"),
    (0x660c, "CALG_CYLINK_MEK"),
    (0x660d, "CALG_RC5"),
    (0x660e, "CALG_AES_128"),
    (0x660f, "CALG_AES_192"),
    (0x6610, "CALG_AES_256"),
    (0x6611, "CALG_AES"),
    (0x6801, "CALG_RC4"),
    (0x6802, "CALG_SEAL"),
    (0x8001, "CALG_MD2"),
    (0x8002, "CALG_MD4"),
    (0x8003, "CALG_MD5"),
    (0x8004, "CALG_SHA1"),
    (0x8005, "CALG_MAC"),
    (0x8008, "CALG_SSL3_SHAMD5"),
    (0x8009, "CALG_HMAC"),
    (0x800c, "CALG_SHA_256"),
    (0x800d, "CALG_SHA_384"),
    (0x800e, "CALG_SHA_512"),
    (0xa001, "CALG_ECMQV"),
    (0xa400, "CALG_RSA_KEYX"),
    (0xaa01, "CALG_DH_SF"),
    (0xaa02, "CALG_DH_EPHEM"),
    (0xaa04, "CALG_KEA_KEYX"),
    (0xaa05, "CALG_ECDH"),
    (0xae06, "CALG_ECDH_EPHEM"),
];

/// The name of an algorithm of the Windows CryptoAPI by its number.
#[must_use]
pub fn algorithm_of_windows(number: u32) -> Option<&'static str> {
    ALG_ID
        .iter()
        .find(|(value, _)| *value == number)
        .map(|(_, name)| *name)
}

/// The mode of a block cipher that a constant of a library stands for
/// (`GCRY_CIPHER_MODE_ECB`, `BCRYPT_CHAIN_MODE_CBC`).
#[must_use]
pub fn mode(name: &str) -> Option<Mode> {
    let behind = [
        "GCRY_CIPHER_MODE_",
        "BCRYPT_CHAIN_MODE_",
        "CRYPT_MODE_",
        "kCCMode",
    ]
    .iter()
    .find_map(|label| name.strip_prefix(label))?;
    names::mode(behind)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Family, HashAlg};
    use std::collections::BTreeSet;

    #[test]
    fn the_numbers_of_windows_name_algorithms() {
        for (number, name) in ALG_ID {
            assert_eq!(algorithm_of_windows(*number), Some(*name));
            assert!(constant(name).is_some(), "{name}");
        }
        assert_eq!(algorithm_of_windows(0x8008), Some("CALG_SSL3_SHAMD5"));
        // For the inner work of Schannel, "any", none, and a zero.
        for number in [0, 0x2000, 0x4c01, 0xaa03, 0xffff_ffff] {
            assert_eq!(algorithm_of_windows(number), None, "{number:#x}");
        }
        for (name, want) in [
            ("CALG_SHA", "SHA-1"),
            ("CALG_RSA_KEYX", "RSA"),
            ("CALG_DSS_SIGN", "DSA"),
            ("szOID_RSA_MD5RSA", "RSA-PKCS1-1.5-MD5"),
            ("szOID_RSA_DES_EDE3_CBC", "3DES-CBC"),
            ("szOID_OIWSEC_sha1RSASign", "RSA-PKCS1-1.5-SHA-1"),
        ] {
            assert_eq!(
                constant(name).map(|spec| spec.name()).as_deref(),
                Some(want)
            );
        }
        // The arc of a company, a name in a certificate, a use of a key.
        for name in [
            "szOID_RSA",
            "szOID_COMMON_NAME",
            "szOID_KEY_USAGE",
            "szOID_RSA_data",
        ] {
            assert!(constant(name).is_none(), "{name}");
        }
    }

    #[test]
    fn every_algorithm_of_the_table_is_read_or_said_to_be_unknown() {
        let unknown: BTreeSet<&str> = rows()
            .filter(|row| row.spec().family == Family::Unknown)
            .map(|row| row.algorithm)
            .collect();
        // Algorithms that this tool has no judgement on.
        let expected = [
            "AES-128-GCM-SIV",
            "AES-256-GCM-SIV",
            "Balloon",
            "HMAC-Streebog-256",
            "HMAC-Streebog-512",
            "Streebog-256",
            "Streebog-512",
            "XSalsa20",
            "XSalsa20-Poly1305",
        ];
        assert_eq!(
            unknown,
            expected
                .into_iter()
                .chain(super::UNCLASSIFIED.iter().copied())
                .collect()
        );
    }

    #[test]
    fn every_function_stands_in_the_table_once() {
        let mut seen = BTreeSet::new();
        for name in rows().flat_map(|row| row.names.split_ascii_whitespace()) {
            assert!(seen.insert(name), "{name} stands in the table twice");
            assert!(
                name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'),
                "{name}"
            );
        }
        assert_eq!(seen.len(), all().count());
        for (name, _) in SIZES.iter().chain(SIZES_IN_BYTES) {
            assert!(
                function(name).is_some() || constant_at(name).is_some(),
                "{name} is not in the table"
            );
        }
        for (name, _) in BY_CONSTANT {
            assert!(function(name).is_none(), "{name} has two readings");
        }
    }

    /// A key is derived with a context, and the settings of the context name
    /// the function. The kind that it was made for may be a number.
    #[test]
    fn a_setting_of_a_context_names_the_function_that_derives_a_key() {
        for (names, algorithm) in [
            (
                "EVP_PKEY_CTX_set_hkdf_md EVP_PKEY_CTX_set1_hkdf_key EVP_PKEY_CTX_set1_hkdf_salt \
                 EVP_PKEY_CTX_add1_hkdf_info EVP_PKEY_CTX_set_hkdf_mode",
                "HKDF",
            ),
            (
                "EVP_PKEY_CTX_set1_scrypt_salt EVP_PKEY_CTX_set_scrypt_N \
                 EVP_PKEY_CTX_set_scrypt_r EVP_PKEY_CTX_set_scrypt_p",
                "scrypt",
            ),
        ] {
            for name in names.split_ascii_whitespace() {
                let row = function(name).expect(name);
                assert_eq!(row.algorithm, algorithm, "{name}");
                assert_eq!(row.function, Some(Function::Keyderive), "{name}");
            }
        }
    }

    #[test]
    fn functions_of_old_and_new_libraries_are_known() {
        for (name, algorithm, function_of) in [
            ("MD5_Init", "MD5", Some(Function::Digest)),
            ("MD5Init", "MD5", Some(Function::Digest)),
            ("SHA1_Update", "SHA-1", Some(Function::Digest)),
            ("DES_ecb_encrypt", "DES-ECB", None),
            ("DES_ede3_cbc_encrypt", "DES-EDE3-CBC", None),
            ("EVP_des_ede3_cbc", "DES-EDE3-CBC", None),
            ("EVP_aes_256_gcm", "AES-256-GCM", None),
            ("RC4_set_key", "RC4", None),
            ("RSA_generate_key", "RSA", Some(Function::Keygen)),
            ("ECDSA_do_sign", "ECDSA", Some(Function::Sign)),
            ("nettle_arcfour_crypt", "RC4", None),
            ("mbedtls_des3_crypt_ecb", "DES-EDE3-ECB", None),
            ("crypto_box_easy", "X25519", None),
            (
                "crypto_kem_mlkem768_enc",
                "ML-KEM-768",
                Some(Function::Encapsulate),
            ),
        ] {
            let row = function(name).unwrap();
            assert_eq!(
                (row.algorithm, row.function),
                (algorithm, function_of),
                "{name}"
            );
        }
        for name in [
            "MD5",
            "main",
            "aes_table",
            "description",
            "MD5_InitX",
            "md5_Init",
            "",
        ] {
            assert_eq!(function(name).is_some(), name == "MD5", "{name}");
        }
    }

    /// Salsa20 takes keys of two sizes, and two hashes have the number GOST R
    /// 34.11. A function that has its size or its year in its name says which.
    #[test]
    fn a_function_says_the_size_of_its_key_and_the_year_of_its_hash() {
        for (name, bits) in [
            ("nettle_salsa20_128_set_key", Some(128)),
            ("nettle_salsa20_256_set_key", Some(256)),
            ("crypto_core_salsa20", Some(256)),
            ("crypto_stream_salsa20_keygen", Some(256)),
            ("crypto_stream_salsa20_xor", Some(256)),
            // The length of the key is handed to it while the program runs.
            ("nettle_salsa20_set_key", None),
            ("nettle_salsa20_crypt", None),
        ] {
            let spec = function(name).unwrap().spec();
            assert_eq!(
                (spec.family, spec.key_bits),
                (Family::Salsa20, bits),
                "{name}"
            );
        }
        // The form of CryptoPro has other boxes and is the same function.
        for name in ["nettle_gosthash94_init", "nettle_gosthash94cp_update"] {
            let spec = function(name).unwrap().spec();
            assert_eq!(spec, HashAlg::Gost3411_94.spec(), "{name}");
        }
        for (name, family) in [
            ("nettle_hmac_gosthash94_set_key", Family::Hmac),
            ("nettle_hmac_gosthash94cp_digest", Family::Hmac),
            ("nettle_pbkdf2_hmac_gosthash94cp", Family::Pbkdf2),
        ] {
            let spec = function(name).unwrap().spec();
            assert_eq!(
                (spec.family, spec.digest),
                (family, Some(HashAlg::Gost3411_94)),
                "{name}"
            );
        }
    }

    #[test]
    fn constants_are_read_with_their_modes() {
        let name = |text: &str| constant(text).map(|spec| spec.name());
        for (text, algorithm) in [
            ("CALG_MD5", Some("MD5")),
            ("CALG_RC4", Some("RC4")),
            ("CALG_SHA1", Some("SHA-1")),
            ("BCRYPT_MD5_ALGORITHM", Some("MD5")),
            ("BCRYPT_DES_ECB_ALG_HANDLE", Some("DES-ECB")),
            ("GCRY_MD_SHA1", Some("SHA-1")),
            ("MBEDTLS_MD_MD5", Some("MD5")),
            ("GNUTLS_DIG_MD5", Some("MD5")),
            ("GNUTLS_MAC_SHA1", Some("HMAC-SHA-1")),
            ("NID_sha1", Some("SHA-1")),
            ("SEC_OID_MD5", Some("MD5")),
            ("GCRY_CIPHER_MODE_ECB", None),
            ("GCRY_KEM_MLKEM768_CIPHER_LEN", None),
            ("BCRYPT_CHAIN_MODE_CBC", None),
            ("BCRYPT_ALGORITHM", None),
            ("CALGARY", None),
            ("MD5", None),
        ] {
            assert_eq!(name(text).as_deref(), algorithm, "{text}");
        }
        assert_eq!(mode("GCRY_CIPHER_MODE_ECB"), Some(Mode::Ecb));
        assert_eq!(mode("BCRYPT_CHAIN_MODE_CBC"), Some(Mode::Cbc));
        assert_eq!(mode("GCRY_CIPHER_MODE_CFB"), Some(Mode::Cfb));
        assert_eq!(mode("GCRY_CIPHER_MODE_CFB8"), Some(Mode::Cfb8));
        assert_eq!(mode("kCCModeCFB8"), Some(Mode::Cfb8));
        assert_eq!(mode("GCRY_CIPHER_MODE_NONE"), None);
        assert_eq!(
            constant("NID_X9_62_prime256v1")
                .and_then(|spec| spec.curve)
                .map(|c| c.name()),
            Some("P-256")
        );
        assert_eq!(
            constant("GCRY_MAC_HMAC_MD5").and_then(|spec| spec.digest),
            Some(HashAlg::Md5)
        );
    }

    #[test]
    fn a_step_of_a_use_is_not_one_more_use() {
        for name in [
            "MD5_Update",
            "MD5_Final",
            "mbedtls_md5_finish",
            "nettle_md5_digest",
            "MD5Final",
            "SHA1Pad",
        ] {
            assert!(goes_on(name), "{name}");
        }
        for name in [
            "MD5_Init",
            "MD5",
            "EVP_md5",
            "mbedtls_md5",
            "RSA_sign",
            "MD5Init",
            "MD5File",
        ] {
            assert!(!goes_on(name), "{name}");
        }
    }
}
