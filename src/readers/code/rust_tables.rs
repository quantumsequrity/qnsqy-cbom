//! The names of crates for Rust that stand for an algorithm.
//!
//! Every name was read on 22 December 2026 in the source of the crate itself,
//! as crates.io has it and docs.rs shows it (`https://docs.rs/ring/0.17.14`,
//! and so on). The version stands beside each table. Where an older version
//! that is still in wide use has other names, those are there too.
//!
//! A crate that is not here gives nothing.

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use crate::model::Function;

/// What a name of a crate is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Is {
    /// A constant, or a type that is used as a value
    Value,
    /// A type: each of its functions works with the algorithm
    Type,
    /// A function
    Call,
    /// A function that is given the algorithm as this argument, counted from 0
    Takes(usize),
    /// A module: each of its functions works with the algorithm
    Module,
}

/// A name behind that of its crate, what it is, the algorithm and what is
/// done with it.
///
/// In the algorithm `{}` is that of the type between `<` and `>`, or of the
/// argument. `{8}` is a size in bytes given as a type (`U32`), `{#1}` a size
/// in bits and `{8#0}` one in bytes given as an argument. Behind `|` stands
/// what is known where the code does not say the part in the brackets.
pub(super) type Row = (&'static str, Is, &'static str, Option<Function>);

use Is::{Call, Module, Takes, Type, Value};

const ANY: Option<Function> = None;
const HASH: Option<Function> = Some(Function::Digest);
const TAG: Option<Function> = Some(Function::Tag);
const DERIVE: Option<Function> = Some(Function::Keyderive);
const KEYGEN: Option<Function> = Some(Function::Keygen);
const SIGN: Option<Function> = Some(Function::Sign);
const VERIFY: Option<Function> = Some(Function::Verify);
const ENCRYPT: Option<Function> = Some(Function::Encrypt);
const DECRYPT: Option<Function> = Some(Function::Decrypt);

/// ring 0.17.14. The constants are read by their words, see
/// [`constant_by_its_words`].
const RING: &[Row] = &[
    ("digest::digest", Takes(0), "{}", HASH),
    ("digest::Context::new", Takes(0), "{}", HASH),
    ("hmac::Key::new", Takes(0), "{}|HMAC", TAG),
    ("hmac::Key::generate", Takes(0), "{}|HMAC", KEYGEN),
    ("hkdf::Salt::new", Takes(0), "{}|HKDF", DERIVE),
    ("hkdf::Prk::new_less_safe", Takes(0), "{}|HKDF", DERIVE),
    ("pbkdf2::derive", Takes(0), "{}|PBKDF2", DERIVE),
    ("pbkdf2::verify", Takes(0), "{}|PBKDF2", DERIVE),
    ("aead::UnboundKey::new", Takes(0), "{}", ANY),
    ("aead::quic::AES_128", Value, "AES-128", ANY),
    ("aead::quic::AES_256", Value, "AES-256", ANY),
    ("aead::quic::CHACHA20", Value, "ChaCha20", ANY),
    (
        "aead::quic::HeaderProtectionKey::new",
        Takes(0),
        "{}",
        ENCRYPT,
    ),
    (
        "aead::chacha20_poly1305_openssh::SealingKey",
        Type,
        "ChaCha20-Poly1305",
        ENCRYPT,
    ),
    (
        "aead::chacha20_poly1305_openssh::OpeningKey",
        Type,
        "ChaCha20-Poly1305",
        DECRYPT,
    ),
    ("agreement::X25519", Value, "X25519", ANY),
    ("agreement::ECDH_P256", Value, "ECDH-P-256", ANY),
    ("agreement::ECDH_P384", Value, "ECDH-P-384", ANY),
    (
        "agreement::EphemeralPrivateKey::generate",
        Takes(0),
        "{}",
        KEYGEN,
    ),
    ("agreement::UnparsedPublicKey::new", Takes(0), "{}", DERIVE),
    ("signature::Ed25519KeyPair", Type, "Ed25519", SIGN),
    ("signature::ED25519", Value, "Ed25519", VERIFY),
    (
        "signature::EcdsaKeyPair::generate_pkcs8",
        Takes(0),
        "{}|ECDSA",
        KEYGEN,
    ),
    (
        "signature::EcdsaKeyPair::from_pkcs8",
        Takes(0),
        "{}|ECDSA",
        SIGN,
    ),
    (
        "signature::EcdsaKeyPair::from_private_key_and_public_key",
        Takes(0),
        "{}|ECDSA",
        SIGN,
    ),
    ("signature::RsaKeyPair", Type, "RSA", SIGN),
    ("signature::UnparsedPublicKey::new", Takes(0), "{}", VERIFY),
];

/// aws-lc-rs 1.20.0: what it has beside the names of ring. ML-KEM and ML-DSA
/// are in `postquantum`.
const AWS_LC: &[Row] = &[
    ("agreement::ECDH_P521", Value, "ECDH-P-521", ANY),
    ("agreement::PrivateKey::generate", Takes(0), "{}", KEYGEN),
    (
        "agreement::PrivateKey::from_private_key",
        Takes(0),
        "{}",
        DERIVE,
    ),
    (
        "agreement::PrivateKey::from_private_key_der",
        Takes(0),
        "{}",
        DERIVE,
    ),
    ("aead::AES_128_GCM_SIV", Value, "AES-128-GCM-SIV", ANY),
    ("aead::AES_256_GCM_SIV", Value, "AES-256-GCM-SIV", ANY),
    ("aead::RandomizedNonceKey::new", Takes(0), "{}", ANY),
    (
        "signature::EcdsaKeyPair::generate",
        Takes(0),
        "{}|ECDSA",
        KEYGEN,
    ),
    (
        "signature::EcdsaKeyPair::from_private_key_der",
        Takes(0),
        "{}|ECDSA",
        SIGN,
    ),
    (
        "signature::RsaKeyPair::generate",
        Takes(0),
        "{}|RSA",
        KEYGEN,
    ),
    ("aead::TlsRecordSealingKey::new", Takes(0), "{}", ENCRYPT),
    ("aead::TlsRecordOpeningKey::new", Takes(0), "{}", DECRYPT),
    ("cipher::AES_128", Value, "AES-128", ANY),
    ("cipher::AES_192", Value, "AES-192", ANY),
    ("cipher::AES_256", Value, "AES-256", ANY),
    ("cipher::DES_FOR_LEGACY_USE_ONLY", Value, "DES", ANY),
    (
        "cipher::DES_EDE_FOR_LEGACY_USE_ONLY",
        Value,
        "3DES-112",
        ANY,
    ),
    ("cipher::DES_EDE3_FOR_LEGACY_USE_ONLY", Value, "3DES", ANY),
    ("cipher::UnboundCipherKey::new", Takes(0), "{}", ANY),
    ("cmac::AES_128", Value, "AES-128-CMAC", TAG),
    ("cmac::AES_192", Value, "AES-192-CMAC", TAG),
    ("cmac::AES_256", Value, "AES-256-CMAC", TAG),
    ("cmac::Key::new", Takes(0), "{}|CMAC", TAG),
    ("cmac::Key::generate", Takes(0), "{}|CMAC", KEYGEN),
    ("key_wrap::AES_128", Value, "AES-128-KW", ANY),
    ("key_wrap::AES_256", Value, "AES-256-KW", ANY),
    ("key_wrap::AesKek::new", Takes(0), "{}", ANY),
    ("rsa::OAEP_SHA1_MGF1SHA1", Value, "RSA-OAEP-SHA-1", ANY),
    (
        "rsa::OAEP_SHA256_MGF1SHA256",
        Value,
        "RSA-OAEP-SHA-256",
        ANY,
    ),
    (
        "rsa::OAEP_SHA384_MGF1SHA384",
        Value,
        "RSA-OAEP-SHA-384",
        ANY,
    ),
    (
        "rsa::OAEP_SHA512_MGF1SHA512",
        Value,
        "RSA-OAEP-SHA-512",
        ANY,
    ),
    ("rsa::OaepPublicEncryptingKey", Type, "RSAES-OAEP", ENCRYPT),
    ("rsa::OaepPrivateDecryptingKey", Type, "RSAES-OAEP", DECRYPT),
    (
        "rsa::Pkcs1PublicEncryptingKey",
        Type,
        "RSAES-PKCS1-v1_5",
        ENCRYPT,
    ),
    (
        "rsa::Pkcs1PrivateDecryptingKey",
        Type,
        "RSAES-PKCS1-v1_5",
        DECRYPT,
    ),
    ("rsa::KeySize::Rsa2048", Value, "RSA-2048", ANY),
    ("rsa::KeySize::Rsa3072", Value, "RSA-3072", ANY),
    ("rsa::KeySize::Rsa4096", Value, "RSA-4096", ANY),
    ("rsa::KeySize::Rsa8192", Value, "RSA-8192", ANY),
    ("rsa::KeyPair::generate", Takes(0), "{}|RSA", KEYGEN),
    ("rsa::KeyPair", Type, "RSA", SIGN),
    (
        "rsa::PrivateDecryptingKey::generate",
        Takes(0),
        "{}|RSA",
        KEYGEN,
    ),
    ("rsa::PrivateDecryptingKey", Type, "RSA", DECRYPT),
    ("rsa::PublicEncryptingKey", Type, "RSA", ENCRYPT),
    ("rsa::PublicKey", Type, "RSA", ANY),
];

/// The hash functions of the RustCrypto project: `sha1` 0.11.0, `sha2`
/// 0.11.3 (and 0.9.9 with `Sha512Trunc256`), `sha3` 0.12.0 and 0.10.8,
/// `sha1-checked` 0.10.0, `md-5` and `md4` and `md2` 0.11.0, `ripemd` 0.2.0
/// and `ripemd160` 0.9.1, `whirlpool` and `streebog` and `groestl` 0.11.0,
/// `sm3` 0.5.0, `tiger` 0.3.0, `skein` 0.2.0, `belt-hash` 0.2.1, `k12` 0.5.1.
const SHA1: &[Row] = &[("Sha1", Type, "SHA-1", HASH)];
/// The first number of a name is the size of the state, not of the hash.
const SKEIN: &[Row] = &[
    ("Skein256", Type, "Skein", HASH),
    ("Skein512", Type, "Skein", HASH),
    ("Skein1024", Type, "Skein", HASH),
    ("Skein256_256", Type, "Skein", HASH),
    ("Skein256_512", Type, "Skein", HASH),
    ("Skein512_256", Type, "Skein", HASH),
    ("Skein512_512", Type, "Skein", HASH),
    ("Skein1024_256", Type, "Skein", HASH),
    ("Skein1024_512", Type, "Skein", HASH),
    ("Skein1024_1024", Type, "Skein", HASH),
];
const SHA2: &[Row] = &[
    ("Sha224", Type, "SHA-224", HASH),
    ("Sha256", Type, "SHA-256", HASH),
    ("Sha384", Type, "SHA-384", HASH),
    ("Sha512", Type, "SHA-512", HASH),
    ("Sha512_224", Type, "SHA-512/224", HASH),
    ("Sha512_256", Type, "SHA-512/256", HASH),
    ("Sha512Trunc224", Type, "SHA-512/224", HASH),
    ("Sha512Trunc256", Type, "SHA-512/256", HASH),
];
const SHA3: &[Row] = &[
    ("Sha3_224", Type, "SHA3-224", HASH),
    ("Sha3_256", Type, "SHA3-256", HASH),
    ("Sha3_384", Type, "SHA3-384", HASH),
    ("Sha3_512", Type, "SHA3-512", HASH),
    ("Shake128", Type, "SHAKE128", HASH),
    ("Shake256", Type, "SHAKE256", HASH),
    ("CShake128", Type, "cSHAKE128", HASH),
    ("CShake256", Type, "cSHAKE256", HASH),
    ("Keccak224", Type, "Keccak-224", HASH),
    ("Keccak256", Type, "Keccak-256", HASH),
    ("Keccak384", Type, "Keccak-384", HASH),
    ("Keccak512", Type, "Keccak-512", HASH),
    ("Keccak256Full", Type, "Keccak-256", HASH),
];
const MD5: &[Row] = &[
    ("Md5", Type, "MD5", HASH),
    // The crate `md5` 0.8.1 has the same name in a program.
    ("compute", Call, "MD5", HASH),
    ("Context", Type, "MD5", HASH),
];
const RIPEMD: &[Row] = &[
    ("Ripemd128", Type, "RIPEMD-128", HASH),
    ("Ripemd160", Type, "RIPEMD-160", HASH),
    ("Ripemd256", Type, "RIPEMD-256", HASH),
    ("Ripemd320", Type, "RIPEMD-320", HASH),
];
const STREEBOG: &[Row] = &[
    ("Streebog256", Type, "Streebog-256", HASH),
    ("Streebog512", Type, "Streebog-512", HASH),
];
const GROESTL: &[Row] = &[
    ("Groestl224", Type, "Groestl-224", HASH),
    ("Groestl256", Type, "Groestl-256", HASH),
    ("Groestl384", Type, "Groestl-384", HASH),
    ("Groestl512", Type, "Groestl-512", HASH),
];
const TIGER: &[Row] = &[
    ("Tiger", Type, "Tiger", HASH),
    ("Tiger2", Type, "Tiger2", HASH),
];
const K12: &[Row] = &[
    ("Kt128", Type, "KT128", HASH),
    ("Kt256", Type, "KT256", HASH),
    ("KangarooTwelve", Type, "KangarooTwelve", HASH),
];

/// `blake2` 0.11.0 and 0.10.6.
const BLAKE2: &[Row] = &[
    ("Blake2b", Type, "BLAKE2b-{8}|BLAKE2b", HASH),
    ("Blake2s", Type, "BLAKE2s-{8}|BLAKE2s", HASH),
    ("Blake2b128", Type, "BLAKE2b-128", HASH),
    ("Blake2b256", Type, "BLAKE2b-256", HASH),
    ("Blake2b512", Type, "BLAKE2b-512", HASH),
    ("Blake2s128", Type, "BLAKE2s-128", HASH),
    ("Blake2s256", Type, "BLAKE2s-256", HASH),
    ("Blake2bVar", Type, "BLAKE2b-{8#0}|BLAKE2b", HASH),
    ("Blake2sVar", Type, "BLAKE2s-{8#0}|BLAKE2s", HASH),
    ("Blake2bMac", Type, "BLAKE2b-{8}|BLAKE2b", TAG),
    ("Blake2sMac", Type, "BLAKE2s-{8}|BLAKE2s", TAG),
    ("Blake2bMac512", Type, "BLAKE2b-512", TAG),
    ("Blake2sMac256", Type, "BLAKE2s-256", TAG),
];

/// `blake3` 1.8.9.
const BLAKE3: &[Row] = &[
    ("hash", Call, "BLAKE3", HASH),
    ("keyed_hash", Call, "BLAKE3", TAG),
    ("derive_key", Call, "BLAKE3", DERIVE),
    ("Hasher::new_keyed", Call, "BLAKE3", TAG),
    ("Hasher::new_derive_key", Call, "BLAKE3", DERIVE),
    ("Hasher", Type, "BLAKE3", HASH),
];

/// `sha1_smol` 1.0.1.
const SHA1_SMOL: &[Row] = &[("Sha1", Type, "SHA-1", HASH)];

/// `tiny-keccak` 2.0.2.
const TINY_KECCAK: &[Row] = &[
    ("Keccak::v224", Call, "Keccak-224", HASH),
    ("Keccak::v256", Call, "Keccak-256", HASH),
    ("Keccak::v384", Call, "Keccak-384", HASH),
    ("Keccak::v512", Call, "Keccak-512", HASH),
    ("Sha3::v224", Call, "SHA3-224", HASH),
    ("Sha3::v256", Call, "SHA3-256", HASH),
    ("Sha3::v384", Call, "SHA3-384", HASH),
    ("Sha3::v512", Call, "SHA3-512", HASH),
    ("Shake::v128", Call, "SHAKE128", HASH),
    ("Shake::v256", Call, "SHAKE256", HASH),
    ("Kmac::v128", Call, "KMAC128", TAG),
    ("Kmac::v256", Call, "KMAC256", TAG),
];

/// The block ciphers of the RustCrypto project: `aes` 0.9.4, `des` 0.9.0,
/// `blowfish` 0.10.0, `cast5` 0.12.0, `cast6` 0.2.0, `idea` 0.6.0, `rc2`
/// 0.9.0, `camellia` 0.2.1, `twofish` 0.8.0, `serpent` 0.6.0, `sm4` 0.6.0,
/// `aria` 0.2.0, `kuznyechik` 0.9.0, `magma` 0.10.0.
const AES: &[Row] = &[
    ("Aes128", Type, "AES-128", ANY),
    ("Aes192", Type, "AES-192", ANY),
    ("Aes256", Type, "AES-256", ANY),
    ("Aes128Enc", Type, "AES-128", ENCRYPT),
    ("Aes192Enc", Type, "AES-192", ENCRYPT),
    ("Aes256Enc", Type, "AES-256", ENCRYPT),
    ("Aes128Dec", Type, "AES-128", DECRYPT),
    ("Aes192Dec", Type, "AES-192", DECRYPT),
    ("Aes256Dec", Type, "AES-256", DECRYPT),
];
const DES: &[Row] = &[
    ("Des", Type, "DES", ANY),
    ("TdesEde2", Type, "3DES", ANY),
    ("TdesEde3", Type, "3DES", ANY),
    ("TdesEee2", Type, "3DES", ANY),
    ("TdesEee3", Type, "3DES", ANY),
];
const BLOWFISH: &[Row] = &[
    ("Blowfish", Type, "Blowfish", ANY),
    ("BlowfishLE", Type, "Blowfish", ANY),
];
const CAMELLIA: &[Row] = &[
    ("Camellia128", Type, "Camellia-128", ANY),
    ("Camellia192", Type, "Camellia-192", ANY),
    ("Camellia256", Type, "Camellia-256", ANY),
];
const ARIA: &[Row] = &[
    ("Aria128", Type, "ARIA-128", ANY),
    ("Aria192", Type, "ARIA-192", ANY),
    ("Aria256", Type, "ARIA-256", ANY),
];

/// The modes of the RustCrypto project: `cbc` and `ecb` 0.2.1, `cfb-mode` and
/// `cfb8` 0.9.1, `ctr` 0.10.1, `ofb` 0.7.1, and `block-modes` 0.8.1, the crate
/// before them.
const CBC: &[Row] = &[
    ("Encryptor", Type, "{}-CBC", ENCRYPT),
    ("Decryptor", Type, "{}-CBC", DECRYPT),
];
const ECB: &[Row] = &[
    ("Encryptor", Type, "{}-ECB", ENCRYPT),
    ("Decryptor", Type, "{}-ECB", DECRYPT),
];
const CFB: &[Row] = &[
    ("Encryptor", Type, "{}-CFB", ENCRYPT),
    ("Decryptor", Type, "{}-CFB", DECRYPT),
    ("BufEncryptor", Type, "{}-CFB", ENCRYPT),
    ("BufDecryptor", Type, "{}-CFB", DECRYPT),
];
const CFB8: &[Row] = &[
    ("Encryptor", Type, "{}-CFB8", ENCRYPT),
    ("Decryptor", Type, "{}-CFB8", DECRYPT),
];
const CTR: &[Row] = &[
    ("Ctr32BE", Type, "{}-CTR", ANY),
    ("Ctr32LE", Type, "{}-CTR", ANY),
    ("Ctr64BE", Type, "{}-CTR", ANY),
    ("Ctr64LE", Type, "{}-CTR", ANY),
    ("Ctr128BE", Type, "{}-CTR", ANY),
    ("Ctr128LE", Type, "{}-CTR", ANY),
];
const OFB: &[Row] = &[("Ofb", Type, "{}-OFB", ANY)];
const BLOCK_MODES: &[Row] = &[
    ("Cbc", Type, "{}-CBC", ANY),
    ("Cfb", Type, "{}-CFB", ANY),
    ("Cfb8", Type, "{}-CFB8", ANY),
    ("Ecb", Type, "{}-ECB", ANY),
    ("Ofb", Type, "{}-OFB", ANY),
];

/// Encryption with a tag: `aes-gcm` 0.11.1, `aes-gcm-siv` 0.12.1, `aes-siv`
/// 0.8.0, `ccm` 0.6.1, `eax` 0.6.1, `ocb3` 0.2.0, `chacha20poly1305` 0.11.0,
/// `xsalsa20poly1305` 0.9.1, `crypto_secretbox` 0.1.1, `crypto_box` 0.9.1;
/// `aes-kw` 0.3.1 and 0.2.1.
const AES_GCM: &[Row] = &[
    ("Aes128Gcm", Type, "AES-128-GCM", ANY),
    ("Aes256Gcm", Type, "AES-256-GCM", ANY),
    ("AesGcm", Type, "{}-GCM", ANY),
];
const AES_GCM_SIV: &[Row] = &[
    ("Aes128GcmSiv", Type, "AES-128-GCM-SIV", ANY),
    ("Aes256GcmSiv", Type, "AES-256-GCM-SIV", ANY),
    ("AesGcmSiv", Type, "{}-GCM-SIV", ANY),
];
/// The names count one half of the key: `Aes128SivAead` takes one of 256 bits.
const AES_SIV: &[Row] = &[
    ("Aes128SivAead", Type, "AES-128-SIV", ANY),
    ("Aes256SivAead", Type, "AES-256-SIV", ANY),
    ("siv::Aes128Siv", Type, "AES-128-SIV", ANY),
    ("siv::Aes256Siv", Type, "AES-256-SIV", ANY),
];
const AES_KW: &[Row] = &[
    ("AesKw", Type, "{}-KW", ANY),
    ("AesKwp", Type, "{}-KWP", ANY),
    ("KwAes128", Type, "AES-128-KW", ANY),
    ("KwAes192", Type, "AES-192-KW", ANY),
    ("KwAes256", Type, "AES-256-KW", ANY),
    ("KwpAes128", Type, "AES-128-KWP", ANY),
    ("KwpAes192", Type, "AES-192-KWP", ANY),
    ("KwpAes256", Type, "AES-256-KWP", ANY),
    ("Kek", Type, "{}-KW", ANY),
    ("KekAes128", Type, "AES-128-KW", ANY),
    ("KekAes192", Type, "AES-192-KW", ANY),
    ("KekAes256", Type, "AES-256-KW", ANY),
];
const CCM: &[Row] = &[
    ("Ccm", Type, "{}-CCM", ANY),
    ("Aes256Ccm", Type, "AES-256-CCM", ANY),
];
const EAX: &[Row] = &[
    ("Eax", Type, "{}-EAX", ANY),
    ("Aes256Eax", Type, "AES-256-EAX", ANY),
];
const OCB: &[Row] = &[("Ocb3", Type, "{}-OCB", ANY)];
const CHACHA20: &[Row] = &[
    ("ChaCha20", Type, "ChaCha20", ANY),
    ("ChaCha20Legacy", Type, "ChaCha20", ANY),
    ("XChaCha20", Type, "XChaCha20", ANY),
    ("ChaCha8", Type, "ChaCha8", ANY),
    ("ChaCha12", Type, "ChaCha12", ANY),
];
const CHACHA20_POLY1305: &[Row] = &[
    ("ChaCha20Poly1305", Type, "ChaCha20-Poly1305", ANY),
    ("XChaCha20Poly1305", Type, "XChaCha20-Poly1305", ANY),
    ("ChaCha8Poly1305", Type, "ChaCha8-Poly1305", ANY),
    ("ChaCha12Poly1305", Type, "ChaCha12-Poly1305", ANY),
];
const SALSA20: &[Row] = &[
    // Its `Key` is an array of 32 bytes.
    ("Salsa20", Type, "Salsa20-256", ANY),
    ("XSalsa20", Type, "XSalsa20", ANY),
    ("Salsa8", Type, "Salsa20/8", ANY),
    ("Salsa12", Type, "Salsa20/12", ANY),
];
const XSALSA20_POLY1305: &[Row] = &[
    ("XSalsa20Poly1305", Type, "XSalsa20-Poly1305", ANY),
    ("XChaCha20Poly1305", Type, "XChaCha20-Poly1305", ANY),
];
const CRYPTO_BOX: &[Row] = &[
    ("SalsaBox", Type, "X25519+XSalsa20-Poly1305", ANY),
    ("ChaChaBox", Type, "X25519+XChaCha20-Poly1305", ANY),
    ("SecretKey", Type, "X25519", ANY),
    ("PublicKey", Type, "X25519", ANY),
];

/// Codes that prove who wrote a message: `hmac` 0.13.0 and 0.12.1, `cmac`
/// 0.8.0, `poly1305` 0.9.1.
const HMAC: &[Row] = &[
    ("Hmac", Type, "HMAC-{}|HMAC", TAG),
    ("HmacReset", Type, "HMAC-{}|HMAC", TAG),
    ("SimpleHmac", Type, "HMAC-{}|HMAC", TAG),
    ("SimpleHmacReset", Type, "HMAC-{}|HMAC", TAG),
];
const CMAC: &[Row] = &[("Cmac", Type, "{}-CMAC", TAG)];
const POLY1305: &[Row] = &[("Poly1305", Type, "Poly1305", TAG)];

/// Keys out of keys and out of passwords: `hkdf` 0.13.0 and 0.12.4, `pbkdf2`
/// 0.13.0 and 0.12.2, `scrypt` 0.12.0, `argon2` 0.6.0 and 0.5.3,
/// `rust-argon2` 2.1.0 (which programs also call `argon2`), `bcrypt` 0.19.3,
/// `bcrypt-pbkdf` 0.11.0, `sha-crypt` 0.6.0 and 0.5.0, `yescrypt` 0.1.0, `md5crypt`
/// 1.0.0.
const HKDF: &[Row] = &[
    ("Hkdf", Type, "HKDF-{}|HKDF", DERIVE),
    ("HkdfExtract", Type, "HKDF-{}|HKDF", DERIVE),
    ("SimpleHkdf", Type, "HKDF-{}|HKDF", DERIVE),
    ("SimpleHkdfExtract", Type, "HKDF-{}|HKDF", DERIVE),
];
const PBKDF2: &[Row] = &[
    ("pbkdf2_hmac", Call, "PBKDF2-HMAC-{}|PBKDF2", DERIVE),
    ("pbkdf2_hmac_array", Call, "PBKDF2-HMAC-{}|PBKDF2", DERIVE),
    ("pbkdf2", Call, "PBKDF2-{}|PBKDF2", DERIVE),
    ("pbkdf2_array", Call, "PBKDF2-{}|PBKDF2", DERIVE),
    ("Pbkdf2", Value, "PBKDF2", DERIVE),
    ("Pbkdf2::SHA256", Value, "PBKDF2-HMAC-SHA-256", DERIVE),
    ("Pbkdf2::SHA512", Value, "PBKDF2-HMAC-SHA-512", DERIVE),
];
const SCRYPT: &[Row] = &[
    ("scrypt", Call, "scrypt", DERIVE),
    ("Scrypt", Value, "scrypt", DERIVE),
];
const ARGON2: &[Row] = &[
    ("Argon2::default", Call, "Argon2id", DERIVE),
    ("Argon2::from", Call, "Argon2id", DERIVE),
    ("Argon2::new", Takes(0), "{}|Argon2", DERIVE),
    ("Argon2::new_with_secret", Takes(1), "{}|Argon2", DERIVE),
    ("Algorithm::Argon2d", Value, "Argon2d", DERIVE),
    ("Algorithm::Argon2i", Value, "Argon2i", DERIVE),
    ("Algorithm::Argon2id", Value, "Argon2id", DERIVE),
    ("Variant::Argon2d", Value, "Argon2d", DERIVE),
    ("Variant::Argon2i", Value, "Argon2i", DERIVE),
    ("Variant::Argon2id", Value, "Argon2id", DERIVE),
    ("hash_encoded", Call, "Argon2", DERIVE),
    ("hash_raw", Call, "Argon2", DERIVE),
    ("verify_encoded", Call, "Argon2", DERIVE),
    ("verify_raw", Call, "Argon2", DERIVE),
];
const BCRYPT: &[Row] = &[
    ("hash", Call, "bcrypt", HASH),
    ("hash_bytes", Call, "bcrypt", HASH),
    ("hash_with_result", Call, "bcrypt", HASH),
    ("hash_with_salt", Call, "bcrypt", HASH),
    ("hash_with_salt_bytes", Call, "bcrypt", HASH),
    ("non_truncating_hash", Call, "bcrypt", HASH),
    ("non_truncating_hash_bytes", Call, "bcrypt", HASH),
    ("non_truncating_hash_with_result", Call, "bcrypt", HASH),
    ("non_truncating_hash_with_salt", Call, "bcrypt", HASH),
    ("non_truncating_hash_with_salt_bytes", Call, "bcrypt", HASH),
    ("verify", Call, "bcrypt", HASH),
    ("non_truncating_verify", Call, "bcrypt", HASH),
    ("bcrypt", Call, "bcrypt", HASH),
];
const BCRYPT_PBKDF: &[Row] = &[("bcrypt_pbkdf", Call, "bcrypt-pbkdf", DERIVE)];
const SHA_CRYPT: &[Row] = &[
    ("sha256_crypt", Call, "sha256crypt", HASH),
    ("sha512_crypt", Call, "sha512crypt", HASH),
    ("sha256_simple", Call, "sha256crypt", HASH),
    ("sha512_simple", Call, "sha512crypt", HASH),
];
const YESCRYPT: &[Row] = &[("yescrypt", Call, "yescrypt", HASH)];
const MD5CRYPT: &[Row] = &[("md5crypt", Call, "md5crypt", HASH)];

/// `rsa` 0.10.0 (whose keys are `PrivateKey` and `PublicKey`, of 3072 bits
/// where nothing is said) and 0.9.10, `dsa` 0.7.0.
const RSA: &[Row] = &[
    ("PrivateKey::new", Call, "RSA-{#1}|RSA", KEYGEN),
    ("PrivateKey::new_with_exp", Call, "RSA-{#1}|RSA", KEYGEN),
    (
        "PrivateKey::new_with_exp_unchecked",
        Call,
        "RSA-{#1}|RSA",
        KEYGEN,
    ),
    ("PrivateKey::generate", Call, "RSA-3072", KEYGEN),
    ("PrivateKey", Type, "RSA", ANY),
    ("PublicKey", Type, "RSA", ANY),
    ("RsaPrivateKey::generate", Call, "RSA-3072", KEYGEN),
    ("RsaPrivateKey::new", Call, "RSA-{#1}|RSA", KEYGEN),
    ("RsaPrivateKey::new_with_exp", Call, "RSA-{#1}|RSA", KEYGEN),
    ("RsaPrivateKey", Type, "RSA", ANY),
    ("RsaPublicKey", Type, "RSA", ANY),
    ("Pkcs1v15Encrypt", Value, "RSAES-PKCS1-v1_5", ANY),
    (
        "Pkcs1v15Sign",
        Type,
        "RSASSA-PKCS1-v1_5-{}|RSASSA-PKCS1-v1_5",
        ANY,
    ),
    ("Pss", Type, "RSA-PSS-{}|RSA-PSS", ANY),
    ("Oaep", Type, "RSA-OAEP-{}|RSAES-OAEP", ANY),
    (
        "pkcs1v15::SigningKey",
        Type,
        "RSASSA-PKCS1-v1_5-{}|RSASSA-PKCS1-v1_5",
        SIGN,
    ),
    (
        "pkcs1v15::VerifyingKey",
        Type,
        "RSASSA-PKCS1-v1_5-{}|RSASSA-PKCS1-v1_5",
        VERIFY,
    ),
    ("pkcs1v15::EncryptingKey", Type, "RSAES-PKCS1-v1_5", ENCRYPT),
    ("pkcs1v15::DecryptingKey", Type, "RSAES-PKCS1-v1_5", DECRYPT),
    ("pss::SigningKey", Type, "RSA-PSS-{}|RSA-PSS", SIGN),
    ("pss::BlindedSigningKey", Type, "RSA-PSS-{}|RSA-PSS", SIGN),
    ("pss::VerifyingKey", Type, "RSA-PSS-{}|RSA-PSS", VERIFY),
    (
        "oaep::EncryptingKey",
        Type,
        "RSA-OAEP-{}|RSAES-OAEP",
        ENCRYPT,
    ),
    (
        "oaep::DecryptingKey",
        Type,
        "RSA-OAEP-{}|RSAES-OAEP",
        DECRYPT,
    ),
];
const DSA: &[Row] = &[
    ("SigningKey", Type, "DSA", SIGN),
    ("VerifyingKey", Type, "DSA", VERIFY),
    ("KeySize::DSA_1024_160", Value, "DSA-1024", ANY),
    ("KeySize::DSA_2048_224", Value, "DSA-2048", ANY),
    ("KeySize::DSA_2048_256", Value, "DSA-2048", ANY),
    ("KeySize::DSA_3072_256", Value, "DSA-3072", ANY),
    ("Components::generate", Takes(1), "{}|DSA", KEYGEN),
];

/// `p256`, `p384`, `k256` 0.14.0, `p521` 0.14.1, `p224` 0.13.2, `p192`
/// 0.13.0, `ecdsa` 0.17.1, `elliptic-curve` 0.14.3: the names are the same
/// for each curve. `{curve}` is that of the crate.
const OF_A_CURVE: &[Row] = &[
    ("ecdsa::SigningKey", Type, "ECDSA-{curve}", SIGN),
    ("ecdsa::VerifyingKey", Type, "ECDSA-{curve}", VERIFY),
    ("SecretKey", Type, "EC-{curve}", ANY),
    ("PublicKey", Type, "EC-{curve}", ANY),
    ("ecdh::EphemeralSecret", Type, "ECDH-{curve}", KEYGEN),
    ("ecdh::diffie_hellman", Call, "ECDH-{curve}", DERIVE),
    ("schnorr::SigningKey", Type, "Schnorr-{curve}", SIGN),
    ("schnorr::VerifyingKey", Type, "Schnorr-{curve}", VERIFY),
];
/// The types that stand for a curve between `<` and `>`.
const CURVES: &[(&str, &str, &str)] = &[
    ("p192", "NistP192", "P-192"),
    ("p224", "NistP224", "P-224"),
    ("p256", "NistP256", "P-256"),
    ("p384", "NistP384", "P-384"),
    ("p521", "NistP521", "P-521"),
    ("k256", "Secp256k1", "secp256k1"),
];
const ECDSA: &[Row] = &[
    ("SigningKey", Type, "ECDSA-{}|ECDSA", SIGN),
    ("VerifyingKey", Type, "ECDSA-{}|ECDSA", VERIFY),
];
const ELLIPTIC_CURVE: &[Row] = &[
    ("SecretKey", Type, "EC-{}|EC", ANY),
    ("PublicKey", Type, "EC-{}|EC", ANY),
    ("ecdh::EphemeralSecret", Type, "ECDH-{}|ECDH", KEYGEN),
    ("ecdh::diffie_hellman", Call, "ECDH-{}|ECDH", DERIVE),
];

/// `ed25519-dalek` 3.0.0, 2.2.0 and 1.0.1 (`Keypair`), `x25519-dalek` 3.0.0
/// and 1.1.1, `ed25519-zebra` 5.0.1, `ed25519-compact` 2.6.1, `x448` 0.6.0,
/// `ed448-goldilocks` 0.9.0.
const ED25519: &[Row] = &[
    ("SigningKey", Type, "Ed25519", SIGN),
    ("VerifyingKey", Type, "Ed25519", VERIFY),
    ("Keypair", Type, "Ed25519", SIGN),
    ("PublicKey", Type, "Ed25519", VERIFY),
    ("verify_batch", Call, "Ed25519", VERIFY),
];
const ED25519_ZEBRA: &[Row] = &[
    ("SigningKey", Type, "Ed25519", SIGN),
    ("VerificationKey", Type, "Ed25519", VERIFY),
];
const ED25519_COMPACT: &[Row] = &[
    ("KeyPair", Type, "Ed25519", SIGN),
    ("PublicKey", Type, "Ed25519", VERIFY),
    ("SecretKey", Type, "Ed25519", SIGN),
    ("x25519::KeyPair", Type, "X25519", KEYGEN),
    ("x25519::PublicKey", Type, "X25519", ANY),
    ("x25519::SecretKey", Type, "X25519", ANY),
];
const X25519: &[Row] = &[
    ("EphemeralSecret", Type, "X25519", KEYGEN),
    ("ReusableSecret", Type, "X25519", KEYGEN),
    ("StaticSecret", Type, "X25519", ANY),
    ("PublicKey", Type, "X25519", ANY),
    ("x25519", Call, "X25519", DERIVE),
];
const X448: &[Row] = &[
    ("Secret", Type, "X448", ANY),
    ("PublicKey", Type, "X448", ANY),
    ("x448", Call, "X448", DERIVE),
];

/// `secp256k1` 0.33.1 and 0.29.1. What is done with a key is said by the
/// call: see [`METHODS_OF_SECP256K1`].
const SECP256K1: &[Row] = &[
    ("ecdsa::sign", Call, "ECDSA-secp256k1", SIGN),
    ("ecdsa::sign_low_r", Call, "ECDSA-secp256k1", SIGN),
    ("ecdsa::sign_grind_r", Call, "ECDSA-secp256k1", SIGN),
    ("ecdsa::verify", Call, "ECDSA-secp256k1", VERIFY),
    ("schnorr::sign", Call, "Schnorr-secp256k1", SIGN),
    ("schnorr::sign_with_rng", Call, "Schnorr-secp256k1", SIGN),
    (
        "schnorr::sign_with_aux_rand",
        Call,
        "Schnorr-secp256k1",
        SIGN,
    ),
    ("schnorr::sign_no_aux_rand", Call, "Schnorr-secp256k1", SIGN),
    ("schnorr::verify", Call, "Schnorr-secp256k1", VERIFY),
    ("ecdh::SharedSecret::new", Call, "ECDH-secp256k1", DERIVE),
    ("ecdh::shared_secret_point", Call, "ECDH-secp256k1", DERIVE),
];

/// The calls of an object of `secp256k1` 0.33.1 and 0.29.1 whose names say
/// all.
pub(super) const METHODS_OF_SECP256K1: &[(&str, &str, Option<Function>)] = &[
    ("sign_ecdsa", "ECDSA-secp256k1", SIGN),
    ("sign_ecdsa_low_r", "ECDSA-secp256k1", SIGN),
    ("sign_ecdsa_grind_r", "ECDSA-secp256k1", SIGN),
    ("verify_ecdsa", "ECDSA-secp256k1", VERIFY),
    ("sign_schnorr", "Schnorr-secp256k1", SIGN),
    ("sign_schnorr_with_rng", "Schnorr-secp256k1", SIGN),
    ("sign_schnorr_with_aux_rand", "Schnorr-secp256k1", SIGN),
    ("sign_schnorr_no_aux_rand", "Schnorr-secp256k1", SIGN),
    ("verify_schnorr", "Schnorr-secp256k1", VERIFY),
];

/// `sodiumoxide` 0.2.7. A module that names no algorithm takes the one that
/// its documentation names; `kdf` is BLAKE2b, `kx` X25519 with BLAKE2b.
const SODIUM: &[Row] = &[
    ("crypto::secretbox", Module, "XSalsa20-Poly1305", ANY),
    (
        "crypto::secretbox::xsalsa20poly1305",
        Module,
        "XSalsa20-Poly1305",
        ANY,
    ),
    ("crypto::box_", Module, "X25519+XSalsa20-Poly1305", ANY),
    (
        "crypto::box_::curve25519xsalsa20poly1305",
        Module,
        "X25519+XSalsa20-Poly1305",
        ANY,
    ),
    ("crypto::sealedbox", Module, "X25519+XSalsa20-Poly1305", ANY),
    ("crypto::sign", Module, "Ed25519", ANY),
    ("crypto::sign::ed25519", Module, "Ed25519", ANY),
    ("crypto::hash", Module, "SHA-512", HASH),
    ("crypto::hash::sha256", Module, "SHA-256", HASH),
    ("crypto::hash::sha512", Module, "SHA-512", HASH),
    ("crypto::generichash", Module, "BLAKE2b", HASH),
    ("crypto::pwhash", Module, "scrypt", DERIVE),
    (
        "crypto::pwhash::scryptsalsa208sha256",
        Module,
        "scrypt",
        DERIVE,
    ),
    ("crypto::pwhash::argon2id13", Module, "Argon2id", DERIVE),
    ("crypto::pwhash::argon2i13", Module, "Argon2i", DERIVE),
    ("crypto::auth", Module, "HMAC-SHA-512/256", TAG),
    ("crypto::auth::hmacsha256", Module, "HMAC-SHA-256", TAG),
    ("crypto::auth::hmacsha512", Module, "HMAC-SHA-512", TAG),
    (
        "crypto::auth::hmacsha512256",
        Module,
        "HMAC-SHA-512/256",
        TAG,
    ),
    ("crypto::onetimeauth", Module, "Poly1305", TAG),
    ("crypto::onetimeauth::poly1305", Module, "Poly1305", TAG),
    ("crypto::aead", Module, "XChaCha20-Poly1305", ANY),
    (
        "crypto::aead::xchacha20poly1305_ietf",
        Module,
        "XChaCha20-Poly1305",
        ANY,
    ),
    (
        "crypto::aead::chacha20poly1305_ietf",
        Module,
        "ChaCha20-Poly1305",
        ANY,
    ),
    (
        "crypto::aead::chacha20poly1305",
        Module,
        "ChaCha20-Poly1305",
        ANY,
    ),
    ("crypto::aead::aes256gcm", Module, "AES-256-GCM", ANY),
    ("crypto::secretstream", Module, "XChaCha20-Poly1305", ANY),
    ("crypto::stream", Module, "XSalsa20", ANY),
    ("crypto::stream::xsalsa20", Module, "XSalsa20", ANY),
    ("crypto::stream::salsa20", Module, "Salsa20-256", ANY),
    ("crypto::stream::chacha20", Module, "ChaCha20", ANY),
    ("crypto::stream::xchacha20", Module, "XChaCha20", ANY),
    ("crypto::scalarmult", Module, "X25519", DERIVE),
    ("crypto::scalarmult::curve25519", Module, "X25519", DERIVE),
    ("crypto::kx", Module, "X25519", DERIVE),
    ("crypto::kdf", Module, "BLAKE2b", DERIVE),
];

/// `rcgen` 0.14.12. The algorithm of `KeyPair::generate()` is ECDSA, on P-256
/// or P-384 by the version of the crate.
const RCGEN: &[Row] = &[
    ("PKCS_RSA_SHA256", Value, "RSASSA-PKCS1-v1_5-SHA-256", SIGN),
    ("PKCS_RSA_SHA384", Value, "RSASSA-PKCS1-v1_5-SHA-384", SIGN),
    ("PKCS_RSA_SHA512", Value, "RSASSA-PKCS1-v1_5-SHA-512", SIGN),
    ("PKCS_ECDSA_P256_SHA256", Value, "ECDSA-P-256-SHA-256", SIGN),
    ("PKCS_ECDSA_P384_SHA384", Value, "ECDSA-P-384-SHA-384", SIGN),
    ("PKCS_ECDSA_P521_SHA256", Value, "ECDSA-P-521-SHA-256", SIGN),
    ("PKCS_ECDSA_P521_SHA384", Value, "ECDSA-P-521-SHA-384", SIGN),
    ("PKCS_ECDSA_P521_SHA512", Value, "ECDSA-P-521-SHA-512", SIGN),
    ("PKCS_ED25519", Value, "Ed25519", SIGN),
    ("PKCS_ML_DSA_44", Value, "ML-DSA-44", SIGN),
    ("PKCS_ML_DSA_65", Value, "ML-DSA-65", SIGN),
    ("PKCS_ML_DSA_87", Value, "ML-DSA-87", SIGN),
    ("KeyPair::generate_for", Takes(0), "{}", KEYGEN),
    ("KeyPair::generate", Call, "ECDSA", KEYGEN),
    ("generate_simple_self_signed", Call, "ECDSA", KEYGEN),
];

/// `josekit` 0.11.1: the names of RFC 7518 as constants.
const JOSEKIT: &[Row] = &[
    ("jws::HS256", Value, "HMAC-SHA-256", TAG),
    ("jws::HS384", Value, "HMAC-SHA-384", TAG),
    ("jws::HS512", Value, "HMAC-SHA-512", TAG),
    ("jws::RS256", Value, "RSASSA-PKCS1-v1_5-SHA-256", ANY),
    ("jws::RS384", Value, "RSASSA-PKCS1-v1_5-SHA-384", ANY),
    ("jws::RS512", Value, "RSASSA-PKCS1-v1_5-SHA-512", ANY),
    ("jws::PS256", Value, "RSA-PSS-SHA-256", ANY),
    ("jws::PS384", Value, "RSA-PSS-SHA-384", ANY),
    ("jws::PS512", Value, "RSA-PSS-SHA-512", ANY),
    ("jws::ES256", Value, "ECDSA-P-256-SHA-256", ANY),
    ("jws::ES256K", Value, "ECDSA-secp256k1-SHA-256", ANY),
    ("jws::ES384", Value, "ECDSA-P-384-SHA-384", ANY),
    ("jws::ES512", Value, "ECDSA-P-521-SHA-512", ANY),
    ("jws::EdDSA", Value, "EdDSA", ANY),
    ("jwe::RSA1_5", Value, "RSAES-PKCS1-v1_5", ANY),
    ("jwe::RSA_OAEP", Value, "RSA-OAEP-SHA-1", ANY),
    ("jwe::RSA_OAEP_256", Value, "RSA-OAEP-SHA-256", ANY),
    ("jwe::RSA_OAEP_384", Value, "RSA-OAEP-SHA-384", ANY),
    ("jwe::RSA_OAEP_512", Value, "RSA-OAEP-SHA-512", ANY),
    ("jwe::ECDH_ES", Value, "ECDH", ANY),
    ("jwe::ECDH_ES_A128KW", Value, "ECDH+AES-128-KW", ANY),
    ("jwe::ECDH_ES_A192KW", Value, "ECDH+AES-192-KW", ANY),
    ("jwe::ECDH_ES_A256KW", Value, "ECDH+AES-256-KW", ANY),
    ("jwe::A128KW", Value, "AES-128-KW", ANY),
    ("jwe::A192KW", Value, "AES-192-KW", ANY),
    ("jwe::A256KW", Value, "AES-256-KW", ANY),
    ("jwe::A128GCMKW", Value, "AES-128-GCM", ANY),
    ("jwe::A192GCMKW", Value, "AES-192-GCM", ANY),
    ("jwe::A256GCMKW", Value, "AES-256-GCM", ANY),
    (
        "jwe::PBES2_HS256_A128KW",
        Value,
        "PBKDF2-HMAC-SHA-256+AES-128-KW",
        ANY,
    ),
    (
        "jwe::PBES2_HS384_A192KW",
        Value,
        "PBKDF2-HMAC-SHA-384+AES-192-KW",
        ANY,
    ),
    (
        "jwe::PBES2_HS512_A256KW",
        Value,
        "PBKDF2-HMAC-SHA-512+AES-256-KW",
        ANY,
    ),
];

/// openssl 0.10.83; `boring` 5.7.2 has the same names. The functions of
/// `Cipher`, `MessageDigest` and `Md` are read by the names of OpenSSL, see
/// [`function_of_openssl`].
const OPENSSL: &[Row] = &[
    ("hash::hash", Takes(0), "{}", HASH),
    ("hash::hash_xof", Takes(0), "{}", HASH),
    ("hash::Hasher::new", Takes(0), "{}", HASH),
    ("sign::Signer::new", Takes(0), "{}", SIGN),
    ("sign::Verifier::new", Takes(0), "{}", VERIFY),
    ("x509::X509Builder::sign", Takes(2), "{}", SIGN),
    ("x509::X509ReqBuilder::sign", Takes(2), "{}", SIGN),
    ("x509::X509CrlBuilder::sign", Takes(2), "{}", SIGN),
    ("symm::encrypt", Takes(0), "{}", ENCRYPT),
    ("symm::decrypt", Takes(0), "{}", DECRYPT),
    ("symm::encrypt_aead", Takes(0), "{}", ENCRYPT),
    ("symm::decrypt_aead", Takes(0), "{}", DECRYPT),
    ("symm::Crypter::new", Takes(0), "{}", ANY),
    ("sha::sha1", Call, "SHA-1", HASH),
    ("sha::sha224", Call, "SHA-224", HASH),
    ("sha::sha256", Call, "SHA-256", HASH),
    ("sha::sha384", Call, "SHA-384", HASH),
    ("sha::sha512", Call, "SHA-512", HASH),
    ("sha::Sha1", Type, "SHA-1", HASH),
    ("sha::Sha224", Type, "SHA-224", HASH),
    ("sha::Sha256", Type, "SHA-256", HASH),
    ("sha::Sha384", Type, "SHA-384", HASH),
    ("sha::Sha512", Type, "SHA-512", HASH),
    (
        "pkcs5::pbkdf2_hmac",
        Takes(3),
        "PBKDF2-HMAC-{}|PBKDF2",
        DERIVE,
    ),
    ("pkcs5::scrypt", Call, "scrypt", DERIVE),
    ("kdf::hkdf", Takes(0), "HKDF-{}|HKDF", DERIVE),
    ("kdf::argon2d", Call, "Argon2d", DERIVE),
    ("kdf::argon2i", Call, "Argon2i", DERIVE),
    ("kdf::argon2id", Call, "Argon2id", DERIVE),
    // The key gives the size.
    ("aes::AesKey", Type, "AES", ANY),
    ("aes::aes_ige", Call, "AES", ANY),
    ("aes::wrap_key", Call, "AES-KW", ENCRYPT),
    ("aes::unwrap_key", Call, "AES-KW", DECRYPT),
    ("rsa::Rsa::generate", Call, "RSA-{#0}|RSA", KEYGEN),
    ("rsa::Rsa::generate_with_e", Call, "RSA-{#0}|RSA", KEYGEN),
    ("rsa::Rsa", Type, "RSA", ANY),
    ("rsa::Padding::PKCS1_OAEP", Value, "RSAES-OAEP", ANY),
    ("rsa::Padding::PKCS1_PSS", Value, "RSA-PSS", ANY),
    ("dsa::Dsa::generate", Call, "DSA-{#0}|DSA", KEYGEN),
    ("dsa::Dsa", Type, "DSA", ANY),
    ("dh::Dh", Type, "DH", ANY),
    ("ecdsa::EcdsaSig::sign", Call, "ECDSA", SIGN),
    ("pkey::PKey::generate_ed25519", Call, "Ed25519", KEYGEN),
    ("pkey::PKey::generate_ed448", Call, "Ed448", KEYGEN),
    ("pkey::PKey::generate_x25519", Call, "X25519", KEYGEN),
    ("pkey::PKey::generate_x448", Call, "X448", KEYGEN),
    ("pkey::PKey::hmac", Call, "HMAC", TAG),
    ("pkey::PKey::cmac", Takes(0), "CMAC", TAG),
    ("pkey::Id::RSA", Value, "RSA", ANY),
    ("pkey::Id::RSA_PSS", Value, "RSA-PSS", ANY),
    ("pkey::Id::DSA", Value, "DSA", ANY),
    ("pkey::Id::DH", Value, "DH", ANY),
    ("pkey::Id::ED25519", Value, "Ed25519", ANY),
    ("pkey::Id::ED448", Value, "Ed448", ANY),
    ("pkey::Id::X25519", Value, "X25519", ANY),
    ("pkey::Id::X448", Value, "X448", ANY),
    ("pkey::Id::HKDF", Value, "HKDF", DERIVE),
    ("pkey::Id::POLY1305", Value, "Poly1305", TAG),
];

/// `hmac-sha256` 1.1.17 and `hmac-sha1` 0.2.2.
const HMAC_SHA256: &[Row] = &[
    ("HMAC", Type, "HMAC-SHA-256", TAG),
    ("HKDF", Type, "HKDF-SHA-256", DERIVE),
    ("Hash", Type, "SHA-256", HASH),
];
const HMAC_SHA1: &[Row] = &[("hmac_sha1", Call, "HMAC-SHA-1", TAG)];

/// `ansi-x963-kdf` and `concat-kdf` 0.1.0.
const X963: &[Row] = &[("derive_key_into", Call, "ANSI X9.63 KDF", DERIVE)];
const CONCAT: &[Row] = &[
    ("derive_key", Call, "Concat KDF", DERIVE),
    ("derive_key_into", Call, "Concat KDF", DERIVE),
];

/// Every crate by the name that a program knows it by.
const CRATES: &[(&str, &[Row])] = &[
    ("ring", RING),
    ("aws_lc_rs", RING),
    ("aws_lc_rs", AWS_LC),
    ("sha1", SHA1),
    ("sha1_checked", SHA1),
    ("sha1_smol", SHA1_SMOL),
    ("sha2", SHA2),
    ("skein", SKEIN),
    ("sha3", SHA3),
    ("md5", MD5),
    ("md4", &[("Md4", Type, "MD4", HASH)]),
    ("md2", &[("Md2", Type, "MD2", HASH)]),
    ("ripemd", RIPEMD),
    ("ripemd160", &[("Ripemd160", Type, "RIPEMD-160", HASH)]),
    ("whirlpool", &[("Whirlpool", Type, "Whirlpool", HASH)]),
    ("streebog", STREEBOG),
    ("groestl", GROESTL),
    ("tiger", TIGER),
    ("sm3", &[("Sm3", Type, "SM3", HASH)]),
    ("belt_hash", &[("BeltHash", Type, "BelT hash", HASH)]),
    ("k12", K12),
    ("blake2", BLAKE2),
    ("blake3", BLAKE3),
    ("tiny_keccak", TINY_KECCAK),
    ("aes", AES),
    ("des", DES),
    ("blowfish", BLOWFISH),
    ("cast5", &[("Cast5", Type, "CAST5", ANY)]),
    ("cast6", &[("Cast6", Type, "CAST6", ANY)]),
    ("idea", &[("Idea", Type, "IDEA", ANY)]),
    ("rc2", &[("Rc2", Type, "RC2", ANY)]),
    ("rc4", &[("Rc4", Type, "RC4", ANY)]),
    ("camellia", CAMELLIA),
    ("twofish", &[("Twofish", Type, "Twofish", ANY)]),
    ("serpent", &[("Serpent", Type, "Serpent", ANY)]),
    ("sm4", &[("Sm4", Type, "SM4", ANY)]),
    ("aria", ARIA),
    ("kuznyechik", &[("Kuznyechik", Type, "Kuznyechik", ANY)]),
    ("magma", &[("Magma", Type, "Magma", ANY)]),
    ("cbc", CBC),
    ("ecb", ECB),
    ("cfb_mode", CFB),
    ("cfb8", CFB8),
    ("ctr", CTR),
    ("ofb", OFB),
    ("block_modes", BLOCK_MODES),
    ("aes_gcm", AES_GCM),
    ("aes_gcm_siv", AES_GCM_SIV),
    ("aes_siv", AES_SIV),
    ("aes_kw", AES_KW),
    ("ccm", CCM),
    ("eax", EAX),
    ("ocb3", OCB),
    ("chacha20", CHACHA20),
    ("chacha20poly1305", CHACHA20_POLY1305),
    ("salsa20", SALSA20),
    ("xsalsa20poly1305", XSALSA20_POLY1305),
    ("crypto_secretbox", XSALSA20_POLY1305),
    ("crypto_box", CRYPTO_BOX),
    ("hmac", HMAC),
    ("cmac", CMAC),
    ("poly1305", POLY1305),
    ("hkdf", HKDF),
    ("pbkdf2", PBKDF2),
    ("scrypt", SCRYPT),
    ("argon2", ARGON2),
    ("bcrypt", BCRYPT),
    ("bcrypt_pbkdf", BCRYPT_PBKDF),
    ("sha_crypt", SHA_CRYPT),
    ("yescrypt", YESCRYPT),
    ("md5crypt", MD5CRYPT),
    ("rsa", RSA),
    ("dsa", DSA),
    (
        "p192",
        &[("ecdsa::VerifyingKey", Type, "ECDSA-{curve}", VERIFY)],
    ),
    ("p224", OF_A_CURVE),
    ("p256", OF_A_CURVE),
    ("p384", OF_A_CURVE),
    ("p521", OF_A_CURVE),
    ("k256", OF_A_CURVE),
    ("ecdsa", ECDSA),
    ("elliptic_curve", ELLIPTIC_CURVE),
    ("ed25519_dalek", ED25519),
    ("ed25519_zebra", ED25519_ZEBRA),
    ("ed25519_compact", ED25519_COMPACT),
    ("x25519_dalek", X25519),
    ("x448", X448),
    ("secp256k1", SECP256K1),
    ("sodiumoxide", SODIUM),
    ("rcgen", RCGEN),
    ("josekit", JOSEKIT),
    ("openssl", OPENSSL),
    ("hmac_sha256", HMAC_SHA256),
    ("hmac_sha1", HMAC_SHA1),
    ("ansi_x963_kdf", X963),
    ("concat_kdf", CONCAT),
];

/// Crates that are used, but whose names stand for no algorithm by
/// themselves: `rustls` 0.23.49, `native-tls` 0.2.18, `tokio-native-tls`
/// 0.3.1, `reqwest` 0.13.5, `snow` 0.10.3.
const MORE_CRATES: &[&str] = &[
    "rustls",
    "native_tls",
    "tokio_native_tls",
    "tokio_rustls",
    "hyper_rustls",
    "quinn",
    "reqwest",
    "snow",
    "boring",
];

/// What a crate hands on from another one, by its own source.
const SAME: &[(&str, &str)] = &[
    ("aes_gcm::aes", "aes"),
    ("aes_gcm_siv::aes", "aes"),
    ("aes_kw::aes", "aes"),
    ("ed25519_dalek::Sha512", "sha2::Sha512"),
    ("hkdf::hmac", "hmac"),
    ("k256::sha2", "sha2"),
    ("pbkdf2::hmac", "hmac"),
    ("pbkdf2::sha2", "sha2"),
    ("rsa::sha2", "sha2"),
    ("quinn::rustls", "rustls"),
    ("tokio_rustls::rustls", "rustls"),
    ("tokio_native_tls::native_tls", "native_tls"),
    ("boring", "openssl"),
    // `rsa` 0.10.0 and 0.9.10
    ("rsa::pkcs1v15::Pkcs1v15Sign", "rsa::Pkcs1v15Sign"),
    ("rsa::pkcs1v15::Pkcs1v15Encrypt", "rsa::Pkcs1v15Encrypt"),
    ("rsa::pss::Pss", "rsa::Pss"),
    ("rsa::oaep::Oaep", "rsa::Oaep"),
];

/// The place of the rounds in a call.
const ROUNDS: &[(&str, usize)] = &[
    ("ring::pbkdf2::derive", 1),
    ("ring::pbkdf2::verify", 1),
    ("aws_lc_rs::pbkdf2::derive", 1),
    ("aws_lc_rs::pbkdf2::verify", 1),
    ("pbkdf2::pbkdf2_hmac", 2),
    ("pbkdf2::pbkdf2_hmac_array", 2),
    ("pbkdf2::pbkdf2", 2),
    ("pbkdf2::pbkdf2_array", 2),
    ("openssl::pkcs5::pbkdf2_hmac", 2),
];

/// Other numbers that say how much work a call is, with their words.
const COSTS: &[(&str, &[(usize, &str)])] = &[
    ("bcrypt::hash", &[(1, "cost")]),
    ("bcrypt::hash_bytes", &[(1, "cost")]),
    ("bcrypt::hash_with_result", &[(1, "cost")]),
    ("bcrypt::hash_with_salt", &[(1, "cost")]),
    ("bcrypt::hash_with_salt_bytes", &[(1, "cost")]),
    ("bcrypt::non_truncating_hash", &[(1, "cost")]),
    ("bcrypt::non_truncating_hash_bytes", &[(1, "cost")]),
    ("bcrypt::non_truncating_hash_with_result", &[(1, "cost")]),
    ("bcrypt::non_truncating_hash_with_salt", &[(1, "cost")]),
    (
        "bcrypt::non_truncating_hash_with_salt_bytes",
        &[(1, "cost")],
    ),
    ("openssl::pkcs5::scrypt", &[(2, "N"), (3, "r"), (4, "p")]),
];

/// The names of functions of a type that only ask something, read bytes or
/// make a number that is no key.
const QUESTIONS: &[&str] = &[
    "algorithm",
    "block_size",
    "fmt",
    "generate_iv",
    "generate_nonce",
    "iv_size",
    "key_size",
    "nonce_size",
    "output_size",
    "tag_size",
    "write_alg_name",
];

/// What is asked of a constant, and is no use of it.
const ASKED: &[&str] = &[
    "as_ref",
    "as_str",
    "block_len",
    "block_size",
    "digest_algorithm",
    "digest_len",
    "iv_len",
    "key_len",
    "len",
    "name",
    "nonce_len",
    "output_len",
    "size",
    "tag_len",
    "to_string",
];

/// Whether a function of a type is no use of its algorithm.
pub(super) fn only_asks(name: &str) -> bool {
    QUESTIONS.contains(&name)
}

/// Whether what stands behind `CONSTANT.` is no use of it.
pub(super) fn is_asked(name: &str) -> bool {
    ASKED.contains(&name)
}

/// Whether a function makes a new key, by its name.
pub(super) fn makes_a_key(name: &str) -> bool {
    name.starts_with("generate")
        || name.starts_with("gen_")
        || name.starts_with("random")
        || name.starts_with("try_generate")
        || matches!(name, "keypair" | "keygen")
}

/// What a function of a module of sodiumoxide does, by its name.
pub(super) fn done_by_its_name(name: &str) -> Option<Function> {
    if makes_a_key(name) || name.starts_with("keypair") {
        return Some(Function::Keygen);
    }
    if name.starts_with("seal") || name.starts_with("init_push") {
        return Some(Function::Encrypt);
    }
    if name.starts_with("open") || name.starts_with("init_pull") {
        return Some(Function::Decrypt);
    }
    match name {
        "sign" | "sign_detached" => Some(Function::Sign),
        "verify" | "verify_detached" => Some(Function::Verify),
        _ => None,
    }
}

/// One name of the tables.
#[derive(Debug, Clone, Copy)]
pub(super) struct Entry {
    pub(super) is: Is,
    pub(super) algorithm: &'static str,
    pub(super) function: Option<Function>,
    /// The curve of the crate
    pub(super) curve: Option<&'static str>,
    /// The name behind that of the crate
    pub(super) name: &'static str,
}

static BY_PATH: LazyLock<HashMap<String, Entry>> = LazyLock::new(|| {
    let mut all = HashMap::new();
    for (library, rows) in CRATES {
        let curve = CURVES
            .iter()
            .find(|(name, _, _)| name == library)
            .map(|(_, _, curve)| *curve);
        for (name, is, algorithm, function) in *rows {
            // Only k256 signs with Schnorr's scheme.
            if name.starts_with("schnorr::") && *library != "k256" && curve.is_some() {
                continue;
            }
            all.insert(
                format!("{library}::{name}"),
                Entry {
                    is: *is,
                    algorithm,
                    function: *function,
                    curve,
                    name,
                },
            );
        }
    }
    for (library, name, curve) in CURVES {
        all.insert(
            format!("{library}::{name}"),
            Entry {
                is: Type,
                algorithm: curve,
                function: None,
                curve: None,
                name,
            },
        );
    }
    all
});

/// The modules of the tables, as paths.
static MODULES: LazyLock<HashSet<String>> = LazyLock::new(|| {
    let mut all = HashSet::new();
    for path in BY_PATH.keys() {
        let mut path = path.as_str();
        while let Some((before, _)) = path.rsplit_once("::") {
            all.insert(before.to_string());
            path = before;
        }
    }
    all.extend(MORE_CRATES.iter().map(|name| (*name).to_string()));
    all.extend(SAME.iter().map(|(name, _)| (*name).to_string()));
    for name in [
        "openssl::symm::Cipher",
        "openssl::cipher::Cipher",
        "openssl::hash::MessageDigest",
        "openssl::md::Md",
        "openssl::nid::Nid",
        "openssl::ssl",
        "openssl::ssl::SslVerifyMode",
        "openssl::ssl::SslConnector",
        "openssl::ssl::SslAcceptor",
        "openssl::ssl::SslContext",
        "openssl::ssl::SslMethod",
        "openssl::ec::EcGroup",
        "openssl::ec::EcKey",
        "openssl::sign",
        "openssl::sign::Signer",
        "openssl::sign::Verifier",
        "bcrypt::DEFAULT_COST",
        "rustls::ClientConfig",
        "rustls::ServerConfig",
        "rustls::client::ClientConfig",
        "rustls::server::ServerConfig",
        "native_tls::TlsConnector",
        "native_tls::TlsAcceptor",
        "scrypt::Params",
        "argon2::Params",
        "argon2::ParamsBuilder",
        "argon2::Config",
    ] {
        all.insert(name.to_string());
    }
    all
});

static NAMES_OF_CRATES: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    CRATES
        .iter()
        .map(|(name, _)| *name)
        .chain(MORE_CRATES.iter().copied())
        .collect()
});

/// The names of the crates.
#[cfg(test)]
pub(super) fn crates() -> impl Iterator<Item = &'static str> {
    NAMES_OF_CRATES.iter().copied()
}

/// The crate of the tables that a program knows by this name and that is for
/// cryptography itself. `reqwest` and `quinn` only have it inside.
pub(super) fn for_cryptography(name: &str) -> Option<&'static str> {
    NAMES_OF_CRATES
        .get(name)
        .copied()
        .filter(|found| !matches!(*found, "reqwest" | "quinn"))
}

/// Whether a name is that of a crate of the tables.
pub(super) fn is_crate(name: &str) -> bool {
    NAMES_OF_CRATES.contains(name)
}

/// The words of which one stands in every file that uses a crate of the
/// tables.
pub(super) fn quick_words() -> String {
    let mut names: Vec<&str> = NAMES_OF_CRATES.iter().copied().collect();
    names.sort_unstable();
    format!("\\b(?:{})\\b", names.join("|"))
}

/// A path as the crate has it that defines the name.
pub(super) fn at_its_source(path: &[String]) -> Vec<String> {
    let mut path = path.to_vec();
    for _ in 0..4 {
        let found = SAME.iter().find_map(|(from, to)| {
            let count = from.split("::").count();
            let same = path.len() >= count && from.split("::").eq(path.iter().take(count));
            same.then_some((count, *to))
        });
        let Some((count, to)) = found else {
            break;
        };
        let rest = path.split_off(count);
        path = to.split("::").map(str::to_string).collect();
        path.extend(rest);
    }
    path
}

/// The name of the tables that a path begins with, and how many names of the
/// path stand behind it.
pub(super) fn entry(path: &[String]) -> Option<(Entry, usize)> {
    let path = at_its_source(path);
    for count in (2..=path.len().min(6)).rev() {
        let whole = path.get(..count)?.join("::");
        if let Some(entry) = BY_PATH.get(&whole) {
            return Some((*entry, path.len() - count));
        }
    }
    None
}

/// What the calls of `openssl` do that take the hash function of a signature.
pub(super) fn signs_with_a_hash(entry: &Entry) -> Option<Function> {
    let signs = matches!(entry.is, Takes(_))
        && (entry.name.starts_with("sign::") || entry.name.starts_with("x509::"));
    entry.function.filter(|_| signs)
}

/// Whether a path is one of the tables, or begins one.
pub(super) fn knows(path: &[String]) -> bool {
    let path = at_its_source(path);
    entry(&path).is_some_and(|(entry, behind)| behind == 0 || entry.is != Value)
        || MODULES.contains(&path.join("::"))
        || constant(&path).is_some()
        || function_of_openssl(&path).is_some()
        || curve_of_openssl(&path).is_some()
}

/// A constant of ring or aws-lc-rs that is read by its words, with what it is
/// used for.
pub(super) fn constant(path: &[String]) -> Option<(String, Option<Function>)> {
    let [library, .., module, name] = path else {
        return None;
    };
    if !matches!(library.as_str(), "ring" | "aws_lc_rs") {
        return None;
    }
    let function = match module.as_str() {
        "digest" => HASH,
        "hmac" => TAG,
        "hkdf" | "pbkdf2" => DERIVE,
        "aead" => ANY,
        // `RSA_PSS_SHA256` signs, `RSA_PSS_2048_8192_SHA256` checks.
        "signature" if name.ends_with("_SIGNING") || is_encoding_of_ring(name) => SIGN,
        "signature" => VERIFY,
        _ => return None,
    };
    constant_by_its_words(name).map(|algorithm| (algorithm, function))
}

/// The constants of ring with which RSA signs: they have no key sizes.
fn is_encoding_of_ring(name: &str) -> bool {
    ["RSA_PKCS1_SHA", "RSA_PSS_SHA"]
        .iter()
        .any(|start| name.starts_with(start))
}

/// `SHA1_FOR_LEGACY_USE_ONLY`, `RSA_PKCS1_2048_8192_SHA256`,
/// `ECDSA_P256_SHA256_ASN1_SIGNING`: the names of ring and aws-lc-rs are
/// built from the same words.
fn constant_by_its_words(name: &str) -> Option<String> {
    let plain = name
        .bytes()
        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_');
    // `SHA256_OUTPUT_LEN` is a number.
    let is_size = ["_LEN", "_BYTES", "_SIZE", "_BITS"]
        .iter()
        .any(|end| name.ends_with(end));
    if !plain || is_size || !name.bytes().any(|c| c.is_ascii_digit()) {
        return None;
    }
    let name = name.trim_end_matches("_FOR_LEGACY_USE_ONLY");
    let read = if let Some(rest) = name.strip_prefix("RSA_PKCS1_") {
        format!("RSASSA-PKCS1-v1_5-{}", rest.rsplit('_').next()?)
    } else if let Some(rest) = name.strip_prefix("RSA_PSS_") {
        format!("RSA-PSS-{}", rest.rsplit('_').next()?)
    } else {
        name.trim_end_matches("_SIGNING")
            .trim_end_matches("_ASN1")
            .trim_end_matches("_FIXED")
            .replace("_P256K1_", "_secp256k1_")
            .replace("_P256_", "_P-256_")
            .replace("_P384_", "_P-384_")
            .replace("_P521_", "_P-521_")
            .replace("SHA3_", "SHA3-")
            .replace('_', "-")
    };
    crate::knowledge::names::parse(&read).map(|_| read)
}

/// `Cipher::aes_128_cbc()` of the crate `openssl` is `EVP_aes_128_cbc()`.
pub(super) fn function_of_openssl(path: &[String]) -> Option<String> {
    let [library, module, of, name] = path else {
        return None;
    };
    let known = library == "openssl"
        && matches!(
            (module.as_str(), of.as_str()),
            ("symm" | "cipher", "Cipher") | ("hash", "MessageDigest") | ("md", "Md")
        );
    if !known {
        return None;
    }
    let name = format!("EVP_{name}")
        .replace("EVP_shake_", "EVP_shake")
        .replace("EVP_camellia1", "EVP_camellia_1")
        .replace("EVP_camellia2", "EVP_camellia_2");
    crate::knowledge::functions::function(&name).map(|_| name)
}

/// `Nid::X9_62_PRIME256V1` is `NID_X9_62_prime256v1`.
pub(super) fn curve_of_openssl(path: &[String]) -> Option<crate::model::Curve> {
    let [library, module, of, name] = path else {
        return None;
    };
    if library != "openssl" || module != "nid" || of != "Nid" {
        return None;
    }
    let name = name
        .trim_start_matches("X9_62_")
        .to_ascii_lowercase()
        .replace('_', "");
    crate::knowledge::names::curve(&name)
}

/// The place of the rounds in the call of a path.
pub(super) fn rounds(path: &[String]) -> Option<usize> {
    let whole = at_its_source(path).join("::");
    ROUNDS
        .iter()
        .find(|(name, _)| *name == whole)
        .map(|(_, place)| *place)
}

/// The other numbers of the call of a path.
pub(super) fn costs(path: &[String]) -> &'static [(usize, &'static str)] {
    let whole = at_its_source(path).join("::");
    COSTS
        .iter()
        .find(|(name, _)| *name == whole)
        .map_or(&[], |(_, costs)| *costs)
}

/// Every algorithm of the tables with the path of its name.
#[cfg(test)]
pub(super) fn all() -> Vec<(String, Entry)> {
    let mut all: Vec<_> = BY_PATH
        .iter()
        .map(|(path, entry)| (path.clone(), *entry))
        .collect();
    all.sort_by(|a, b| a.0.cmp(&b.0));
    all
}
