//! The calls of cryptographic functions in Lua, Tcl, Dart, Erlang, Elixir, R,
//! Julia, Haskell, Ada and ABAP.
//!
//! A name such as `md5` says little by itself. Here it counts only where the
//! file says which library it is from: `require "resty.md5"`, `library(openssl)`,
//! `using SHA`, `use GNAT.MD5`, or the library in front of it
//! (`crypto:hash(md5, Data)`). A row of the tables begins with that library.
//!
//! Where the names are from:
//!
//! - Lua: the documentation of ngx_lua, lua-resty-string and lua-resty-openssl,
//!   of LuaCrypto, luaossl, MD5 (lunarmodules), `sha1` and `pure_lua_SHA`, of the
//!   module `openssl` of nmap, and the source of lua-openssl;
//!   the sizes of BLAKE2 and BLAKE3 are those of the README of `pure_lua_SHA`;
//! - Tcl: the pages of Tcllib for `md5`, `md4`, `sha1`, `sha256`, `des`, `aes`,
//!   `rc4`, `blowfish`, `ripemd160`, `md5crypt`, and the page of TclTLS;
//! - Erlang and Elixir: `crypto.erl` of R15B03, OTP 21, OTP 26 and OTP 28.1,
//!   `erlang.erl`, `public_key.erl` and `ssl.erl`;
//! - R: the pages of the packages digest, openssl (with its manual at CRAN, and
//!   its source for what a call does by itself) and tools;
//! - Julia: SHA.jl, MD5.jl and Nettle.jl;
//! - Haskell: the packages crypton (once cryptonite), cryptohash, SHA and pureMD5;
//! - Ada: `g-md5.ads`, `g-sha1.ads`, `g-sha256.ads` and `g-sechas.ads` of GNAT;
//! - ABAP: abapGit, abap-to-json of SAP and open-abap, which call or rebuild the
//!   classes and function modules;
//! - Dart: the packages crypto and pointycastle.

use std::collections::HashMap;
use std::ops::Range;

use super::calls::Row;
use super::split::Kind;
use super::{said, Code, Language, Outcome, Rule, Value, CALL, FOUND_BY};
use crate::knowledge::{functions, names};
use crate::model::{
    AlgorithmSpec, Asset, AssetKind, Basis, Function, Mode, Occurrence, ProtocolAsset, ProtocolType,
};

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

pub(super) const LUA: &[Row] = &[
    ("ngx.md5", "MD5", HASH),
    ("ngx.md5_bin", "MD5", HASH),
    ("ngx.sha1_bin", "SHA-1", HASH),
    ("ngx.hmac_sha1", "HMAC-SHA-1", TAG),
    ("resty.md5.new", "MD5", HASH),
    ("resty.sha1.new", "SHA-1", HASH),
    ("resty.sha224.new", "SHA-224", HASH),
    ("resty.sha256.new", "SHA-256", HASH),
    ("resty.sha384.new", "SHA-384", HASH),
    ("resty.sha512.new", "SHA-512", HASH),
    ("resty.aes.new", "!resty", ANY),
    ("resty.aes.cipher", "AES-{#!0}-{1?}", ANY),
    ("resty.openssl.digest.new", "{0}", HASH),
    ("resty.openssl.cipher.new", "{0}", ANY),
    ("resty.openssl.hmac.new", "HMAC-{1}", TAG),
    ("openssl.digest", "{0}", HASH),
    ("openssl.digest.new", "{0}", HASH),
    ("openssl.digest.get", "{0}", HASH),
    ("openssl.digest.digest", "{0}", HASH),
    ("openssl.cipher", "{0}", ANY),
    ("openssl.cipher.new", "{0}", ANY),
    ("openssl.cipher.get", "{0}", ANY),
    ("openssl.cipher.cipher", "{0}", ANY),
    ("openssl.cipher.encrypt", "{0}", ENCRYPT),
    ("openssl.cipher.decrypt", "{0}", DECRYPT),
    ("openssl.cipher.encrypt_new", "{0}", ENCRYPT),
    ("openssl.cipher.decrypt_new", "{0}", DECRYPT),
    // The module `openssl` of nmap.
    ("openssl.md4", "MD4", HASH),
    ("openssl.md5", "MD5", HASH),
    ("openssl.sha1", "SHA-1", HASH),
    ("openssl.ripemd160", "RIPEMD-160", HASH),
    ("openssl.encrypt", "{0}", ENCRYPT),
    ("openssl.decrypt", "{0}", DECRYPT),
    // luaossl takes the key first, lua-openssl and nmap the hash.
    ("openssl.hmac", "HMAC-{named}", TAG),
    ("openssl.hmac.new", "HMAC-{named}", TAG),
    ("openssl.hmac.hmac", "HMAC-{named}", TAG),
    ("crypto.digest", "{0}", HASH),
    ("crypto.digest.new", "{0}", HASH),
    ("crypto.hmac.digest", "HMAC-{0}", TAG),
    ("crypto.hmac.new", "HMAC-{0}", TAG),
    ("crypto.encrypt", "{0}", ENCRYPT),
    ("crypto.encrypt.new", "{0}", ENCRYPT),
    ("crypto.decrypt", "{0}", DECRYPT),
    ("crypto.decrypt.new", "{0}", DECRYPT),
    ("crypto.sign", "{0}", HASH),
    ("crypto.sign.new", "{0}", HASH),
    ("crypto.verify", "{0}", HASH),
    ("crypto.verify.new", "{0}", HASH),
    ("crypto.pkey.generate", "{0}{#1}", KEYGEN),
    ("md5.sum", "MD5", HASH),
    ("md5.sumhexa", "MD5", HASH),
    // "Encrypts a string, using MD5 in CFB (Cipher-feedback mode)."
    ("md5.crypt", "MD5", ENCRYPT),
    ("md5.decrypt", "MD5", DECRYPT),
    ("des56.crypt", "DES", ENCRYPT),
    ("des56.decrypt", "DES", DECRYPT),
    ("sha1", "SHA-1", HASH),
    ("sha1.sha1", "SHA-1", HASH),
    ("sha1.binary", "SHA-1", HASH),
    ("sha1.hmac", "HMAC-SHA-1", TAG),
    ("sha1.hmac_binary", "HMAC-SHA-1", TAG),
    ("sha2.md5", "MD5", HASH),
    ("sha2.sha1", "SHA-1", HASH),
    ("sha2.sha224", "SHA-224", HASH),
    ("sha2.sha256", "SHA-256", HASH),
    ("sha2.sha384", "SHA-384", HASH),
    ("sha2.sha512", "SHA-512", HASH),
    ("sha2.sha512_224", "SHA-512/224", HASH),
    ("sha2.sha512_256", "SHA-512/256", HASH),
    ("sha2.sha3_224", "SHA3-224", HASH),
    ("sha2.sha3_256", "SHA3-256", HASH),
    ("sha2.sha3_384", "SHA3-384", HASH),
    ("sha2.sha3_512", "SHA3-512", HASH),
    ("sha2.shake128", "SHAKE128", HASH),
    ("sha2.shake256", "SHAKE256", HASH),
    ("sha2.hmac", "HMAC-{0}", TAG),
    ("sha2.blake2b", "!bytes BLAKE2b 512", HASH),
    ("sha2.blake2s", "!bytes BLAKE2s 256", HASH),
    ("sha2.blake2b_160", "BLAKE2b-160", HASH),
    ("sha2.blake2b_256", "BLAKE2b-256", HASH),
    ("sha2.blake2b_384", "BLAKE2b-384", HASH),
    ("sha2.blake2b_512", "BLAKE2b-512", HASH),
    ("sha2.blake2s_128", "BLAKE2s-128", HASH),
    ("sha2.blake2s_160", "BLAKE2s-160", HASH),
    ("sha2.blake2s_224", "BLAKE2s-224", HASH),
    ("sha2.blake2s_256", "BLAKE2s-256", HASH),
    ("sha2.blake3", "BLAKE3", HASH),
    ("sha2.blake3_derive_key", "BLAKE3", DERIVE),
];

/// Erlang writes these with a colon, Elixir with one more in front of them.
pub(super) const ERLANG: &[Row] = &[
    ("crypto.hash", "{0}", HASH),
    ("crypto.hash_init", "{0}", HASH),
    ("crypto.mac", "!mac", TAG),
    ("crypto.macN", "!mac", TAG),
    ("crypto.mac_init", "!mac", TAG),
    ("crypto.pbkdf2_hmac", "PBKDF2-HMAC-{0}", DERIVE),
    ("crypto.crypto_one_time", "{0}", ANY),
    ("crypto.crypto_one_time_aead", "{0}", ANY),
    ("crypto.crypto_init", "{0}", ANY),
    ("crypto.crypto_dyn_iv_init", "{0}", ANY),
    ("crypto.sign", "!sign", SIGN),
    ("crypto.verify", "!sign", VERIFY),
    ("crypto.public_encrypt", "!padded 3", ENCRYPT),
    ("crypto.private_decrypt", "!padded 3", DECRYPT),
    ("crypto.private_encrypt", "!padded 3", ANY),
    ("crypto.public_decrypt", "!padded 3", ANY),
    ("crypto.generate_key", "!key", KEYGEN),
    ("crypto.compute_key", "!key", DERIVE),
    // Since OTP 26.0 and OTP 28.1.
    ("crypto.hash_xof", "{0}", HASH),
    ("crypto.encapsulate_key", "{0}", ENCAPSULATE),
    ("crypto.decapsulate_key", "{0}", DECAPSULATE),
    // Up to OTP 23.
    ("crypto.hmac", "HMAC-{0}", TAG),
    ("crypto.hmac_init", "HMAC-{0}", TAG),
    ("crypto.cmac", "!cmac", TAG),
    ("crypto.poly1305", "Poly1305", TAG),
    ("crypto.block_encrypt", "{0}", ENCRYPT),
    ("crypto.block_decrypt", "{0}", DECRYPT),
    ("crypto.stream_init", "{0}", ANY),
    // Up to OTP 19.
    ("crypto.md4", "MD4", HASH),
    ("crypto.md4_init", "MD4", HASH),
    ("crypto.md5", "MD5", HASH),
    ("crypto.md5_init", "MD5", HASH),
    ("crypto.md5_mac", "HMAC-MD5", TAG),
    ("crypto.md5_mac_96", "HMAC-MD5", TAG),
    ("crypto.sha", "SHA-1", HASH),
    ("crypto.sha_init", "SHA-1", HASH),
    ("crypto.sha_mac", "HMAC-SHA-1", TAG),
    ("crypto.sha_mac_96", "HMAC-SHA-1", TAG),
    ("crypto.sha224", "SHA-224", HASH),
    ("crypto.sha224_init", "SHA-224", HASH),
    ("crypto.sha224_mac", "HMAC-SHA-224", TAG),
    ("crypto.sha256", "SHA-256", HASH),
    ("crypto.sha256_init", "SHA-256", HASH),
    ("crypto.sha256_mac", "HMAC-SHA-256", TAG),
    ("crypto.sha384", "SHA-384", HASH),
    ("crypto.sha384_init", "SHA-384", HASH),
    ("crypto.sha384_mac", "HMAC-SHA-384", TAG),
    ("crypto.sha512", "SHA-512", HASH),
    ("crypto.sha512_init", "SHA-512", HASH),
    ("crypto.sha512_mac", "HMAC-SHA-512", TAG),
    ("crypto.des_cbc_encrypt", "DES-CBC", ENCRYPT),
    ("crypto.des_cbc_decrypt", "DES-CBC", DECRYPT),
    ("crypto.des_ecb_encrypt", "DES-ECB", ENCRYPT),
    ("crypto.des_ecb_decrypt", "DES-ECB", DECRYPT),
    ("crypto.des_cfb_encrypt", "DES-CFB", ENCRYPT),
    ("crypto.des_cfb_decrypt", "DES-CFB", DECRYPT),
    ("crypto.des3_cbc_encrypt", "3DES-CBC", ENCRYPT),
    ("crypto.des3_cbc_decrypt", "3DES-CBC", DECRYPT),
    ("crypto.des3_cfb_encrypt", "3DES-CFB", ENCRYPT),
    ("crypto.des3_cfb_decrypt", "3DES-CFB", DECRYPT),
    ("crypto.des_ede3_cbc_encrypt", "3DES-CBC", ENCRYPT),
    ("crypto.des_ede3_cbc_decrypt", "3DES-CBC", DECRYPT),
    ("crypto.blowfish_ecb_encrypt", "Blowfish-ECB", ENCRYPT),
    ("crypto.blowfish_ecb_decrypt", "Blowfish-ECB", DECRYPT),
    ("crypto.blowfish_cbc_encrypt", "Blowfish-CBC", ENCRYPT),
    ("crypto.blowfish_cbc_decrypt", "Blowfish-CBC", DECRYPT),
    ("crypto.blowfish_cfb64_encrypt", "Blowfish-CFB", ENCRYPT),
    ("crypto.blowfish_cfb64_decrypt", "Blowfish-CFB", DECRYPT),
    ("crypto.blowfish_ofb64_encrypt", "Blowfish-OFB", ENCRYPT),
    ("crypto.aes_cfb_128_encrypt", "AES-128-CFB", ENCRYPT),
    ("crypto.aes_cfb_128_decrypt", "AES-128-CFB", DECRYPT),
    ("crypto.aes_cbc_128_encrypt", "AES-128-CBC", ENCRYPT),
    ("crypto.aes_cbc_128_decrypt", "AES-128-CBC", DECRYPT),
    ("crypto.aes_cbc_256_encrypt", "AES-256-CBC", ENCRYPT),
    ("crypto.aes_cbc_256_decrypt", "AES-256-CBC", DECRYPT),
    ("crypto.aes_ctr_encrypt", "AES-CTR", ENCRYPT),
    ("crypto.aes_ctr_decrypt", "AES-CTR", DECRYPT),
    ("crypto.aes_ctr_stream_init", "AES-CTR", ANY),
    ("crypto.idea_cbc_encrypt", "IDEA-CBC", ENCRYPT),
    ("crypto.idea_cbc_decrypt", "IDEA-CBC", DECRYPT),
    ("crypto.rc2_cbc_encrypt", "RC2-CBC", ENCRYPT),
    ("crypto.rc2_cbc_decrypt", "RC2-CBC", DECRYPT),
    ("crypto.rc2_40_cbc_encrypt", "RC2-CBC", ENCRYPT),
    ("crypto.rc2_40_cbc_decrypt", "RC2-CBC", DECRYPT),
    ("crypto.rc4_encrypt", "RC4", ENCRYPT),
    ("crypto.rc4_set_key", "RC4", ANY),
    ("crypto.dss_sign", "DSA", SIGN),
    ("crypto.dss_verify", "DSA", VERIFY),
    ("crypto.rsa_sign", "RSA", SIGN),
    ("crypto.rsa_verify", "RSA", VERIFY),
    ("crypto.rsa_public_encrypt", "!padded", ENCRYPT),
    ("crypto.rsa_private_decrypt", "!padded", DECRYPT),
    ("crypto.dh_generate_key", "DH", KEYGEN),
    ("crypto.dh_generate_parameters", "DH", KEYGEN),
    ("crypto.dh_compute_key", "DH", DERIVE),
    ("erlang.md5", "MD5", HASH),
    ("erlang.md5_init", "MD5", HASH),
    ("public_key.sign", "{1}", HASH),
    ("public_key.verify", "{1}", HASH),
    ("public_key.generate_key", "!pair", KEYGEN),
    ("public_key.encrypt_public", "!padded", ENCRYPT),
    ("public_key.decrypt_private", "!padded", DECRYPT),
    ("public_key.encrypt_private", "!padded", ANY),
    ("public_key.decrypt_public", "!padded", ANY),
];

pub(super) const R: &[Row] = &[
    ("digest.digest", "!digest", HASH),
    ("digest.sha1", "SHA-1", HASH),
    ("digest.hmac", "!hmac", TAG),
    ("digest.AES", "AES{%mode|1=ecb}", ANY),
    ("tools.md5sum", "MD5", HASH),
    ("tools.sha256sum", "SHA-256", HASH),
    ("openssl.md4", "!keyed MD4", HASH),
    ("openssl.md5", "!keyed MD5", HASH),
    ("openssl.sha1", "!keyed SHA-1", HASH),
    ("openssl.sha224", "!keyed SHA-224", HASH),
    ("openssl.sha256", "!keyed SHA-256", HASH),
    ("openssl.sha384", "!keyed SHA-384", HASH),
    ("openssl.sha512", "!keyed SHA-512", HASH),
    ("openssl.ripemd160", "!keyed RIPEMD-160", HASH),
    ("openssl.blake2b", "!keyed BLAKE2b-512", HASH),
    ("openssl.blake2s", "!keyed BLAKE2s-256", HASH),
    ("openssl.sha2", "!sized SHA-", HASH),
    ("openssl.sha3", "!sized SHA3-", HASH),
    ("openssl.aes_cbc_encrypt", "AES-CBC", ENCRYPT),
    ("openssl.aes_cbc_decrypt", "AES-CBC", DECRYPT),
    ("openssl.aes_ctr_encrypt", "AES-CTR", ENCRYPT),
    ("openssl.aes_ctr_decrypt", "AES-CTR", DECRYPT),
    ("openssl.aes_gcm_encrypt", "AES-GCM", ENCRYPT),
    ("openssl.aes_gcm_decrypt", "AES-GCM", DECRYPT),
    ("openssl.rsa_keygen", "RSA{#bits|0}", KEYGEN),
    ("openssl.dsa_keygen", "DSA{#bits|0}", KEYGEN),
    ("openssl.x25519_keygen", "X25519", KEYGEN),
    ("openssl.ed25519_keygen", "Ed25519", KEYGEN),
    ("openssl.ed25519_sign", "Ed25519", SIGN),
    ("openssl.ed25519_verify", "Ed25519", VERIFY),
    ("openssl.signature_create", "!r sign", HASH),
    ("openssl.signature_verify", "!r check", HASH),
    ("openssl.rsa_encrypt", "!oaep data pubkey oaep", ENCRYPT),
    (
        "openssl.rsa_decrypt",
        "!oaep data key password oaep",
        DECRYPT,
    ),
    ("openssl.rsa_sign", "RSA", SIGN),
    ("openssl.ec_keygen", "!r ec", KEYGEN),
    ("openssl.ec_dh", "ECDH", DERIVE),
    ("openssl.x25519_diffie_hellman", "X25519", DERIVE),
    ("openssl.mldsa_keygen", "!r mldsa", KEYGEN),
    ("openssl.mlkem_keygen", "!r mlkem", KEYGEN),
    // "Currently only post-quantum ML-KEM (FIPS 203) keys are supported".
    ("openssl.kem_encapsulate", "ML-KEM", ENCAPSULATE),
    ("openssl.kem_decapsulate", "ML-KEM", DECAPSULATE),
    ("openssl.encrypt_envelope", "!r seal", ENCRYPT),
    ("openssl.decrypt_envelope", "!r open", DECRYPT),
    ("openssl.bcrypt_pbkdf", "bcrypt", DERIVE),
];

/// Functions of the package openssl for R that are given their algorithm, or
/// take one by themselves.
struct ChoiceOfR {
    /// The word of the row above
    row: &'static str,
    /// The names of the arguments, in their order
    takes: &'static [&'static str],
    /// The argument that counts
    counts: &'static str,
    /// What stands in front of its value in the name of the algorithm
    before: &'static str,
    /// The value where the call gives none
    without: &'static str,
}

const CHOICES_OF_R: &[ChoiceOfR] = &[
    ChoiceOfR {
        row: "sign",
        takes: &["data", "hash", "key", "password"],
        counts: "hash",
        before: "",
        without: "SHA-1",
    },
    ChoiceOfR {
        row: "check",
        takes: &["data", "sig", "hash", "pubkey"],
        counts: "hash",
        before: "",
        without: "SHA-1",
    },
    ChoiceOfR {
        row: "ec",
        takes: &["curve"],
        counts: "curve",
        before: "EC-",
        without: "P-256",
    },
    ChoiceOfR {
        row: "mldsa",
        takes: &["variant"],
        counts: "variant",
        before: "",
        without: "ML-DSA-65",
    },
    ChoiceOfR {
        row: "mlkem",
        takes: &["variant"],
        counts: "variant",
        before: "",
        without: "ML-KEM-768",
    },
    ChoiceOfR {
        row: "seal",
        takes: &["data", "pubkey", "cipher"],
        counts: "cipher",
        before: "AES-256-",
        without: "GCM",
    },
    ChoiceOfR {
        row: "open",
        takes: &["data", "iv", "session", "key", "password", "cipher"],
        counts: "cipher",
        before: "AES-256-",
        without: "GCM",
    },
];

pub(super) const JULIA: &[Row] = &[
    ("SHA.sha1", "SHA-1", HASH),
    ("SHA.sha224", "SHA-224", HASH),
    ("SHA.sha256", "SHA-256", HASH),
    ("SHA.sha384", "SHA-384", HASH),
    ("SHA.sha512", "SHA-512", HASH),
    ("SHA.sha2_224", "SHA-224", HASH),
    ("SHA.sha2_256", "SHA-256", HASH),
    ("SHA.sha2_384", "SHA-384", HASH),
    ("SHA.sha2_512", "SHA-512", HASH),
    ("SHA.sha2_512_224", "SHA-512/224", HASH),
    ("SHA.sha2_512_256", "SHA-512/256", HASH),
    ("SHA.sha3_224", "SHA3-224", HASH),
    ("SHA.sha3_256", "SHA3-256", HASH),
    ("SHA.sha3_384", "SHA3-384", HASH),
    ("SHA.sha3_512", "SHA3-512", HASH),
    ("SHA.shake128", "SHAKE128", HASH),
    ("SHA.shake256", "SHAKE256", HASH),
    ("SHA.hmac_sha1", "HMAC-SHA-1", TAG),
    ("SHA.hmac_sha224", "HMAC-SHA-224", TAG),
    ("SHA.hmac_sha256", "HMAC-SHA-256", TAG),
    ("SHA.hmac_sha384", "HMAC-SHA-384", TAG),
    ("SHA.hmac_sha512", "HMAC-SHA-512", TAG),
    ("SHA.hmac_sha2_224", "HMAC-SHA-224", TAG),
    ("SHA.hmac_sha2_256", "HMAC-SHA-256", TAG),
    ("SHA.hmac_sha2_384", "HMAC-SHA-384", TAG),
    ("SHA.hmac_sha2_512", "HMAC-SHA-512", TAG),
    ("SHA.hmac_sha3_224", "HMAC-SHA3-224", TAG),
    ("SHA.hmac_sha3_256", "HMAC-SHA3-256", TAG),
    ("SHA.hmac_sha3_384", "HMAC-SHA3-384", TAG),
    ("SHA.hmac_sha3_512", "HMAC-SHA3-512", TAG),
    // The state of a hash that `update!` goes on with.
    ("SHA.SHA1_CTX", "SHA-1", HASH),
    ("SHA.SHA224_CTX", "SHA-224", HASH),
    ("SHA.SHA256_CTX", "SHA-256", HASH),
    ("SHA.SHA384_CTX", "SHA-384", HASH),
    ("SHA.SHA512_CTX", "SHA-512", HASH),
    ("SHA.SHA2_224_CTX", "SHA-224", HASH),
    ("SHA.SHA2_256_CTX", "SHA-256", HASH),
    ("SHA.SHA2_384_CTX", "SHA-384", HASH),
    ("SHA.SHA2_512_CTX", "SHA-512", HASH),
    ("SHA.SHA2_512_224_CTX", "SHA-512/224", HASH),
    ("SHA.SHA2_512_256_CTX", "SHA-512/256", HASH),
    ("SHA.SHA3_224_CTX", "SHA3-224", HASH),
    ("SHA.SHA3_256_CTX", "SHA3-256", HASH),
    ("SHA.SHA3_384_CTX", "SHA3-384", HASH),
    ("SHA.SHA3_512_CTX", "SHA3-512", HASH),
    ("SHA.SHAKE_128_CTX", "SHAKE128", HASH),
    ("SHA.SHAKE_256_CTX", "SHAKE256", HASH),
    ("SHA.HMAC_CTX", "HMAC-{0}", TAG),
    ("MD5.md5", "MD5", HASH),
    ("Nettle.Hasher", "{0}", HASH),
    ("Nettle.HMACState", "HMAC-{0}", TAG),
    // With three arguments the second one is the key of an HMAC.
    ("Nettle.digest", "!nettle", HASH),
    ("Nettle.hexdigest", "!nettle", HASH),
    ("Nettle.Encryptor", "{0}", ENCRYPT),
    ("Nettle.Decryptor", "{0}", DECRYPT),
    ("Nettle.encrypt", "{0}", ENCRYPT),
    ("Nettle.decrypt", "{0}", DECRYPT),
];

pub(super) const DART: &[Row] = &[
    ("crypto.md5.convert", "MD5", HASH),
    ("crypto.md5.bind", "MD5", HASH),
    ("crypto.md5.startChunkedConversion", "MD5", HASH),
    ("crypto.sha1.convert", "SHA-1", HASH),
    ("crypto.sha1.bind", "SHA-1", HASH),
    ("crypto.sha1.startChunkedConversion", "SHA-1", HASH),
    ("crypto.sha224.convert", "SHA-224", HASH),
    ("crypto.sha224.bind", "SHA-224", HASH),
    ("crypto.sha256.convert", "SHA-256", HASH),
    ("crypto.sha256.bind", "SHA-256", HASH),
    ("crypto.sha256.startChunkedConversion", "SHA-256", HASH),
    ("crypto.sha384.convert", "SHA-384", HASH),
    ("crypto.sha384.bind", "SHA-384", HASH),
    ("crypto.sha512.convert", "SHA-512", HASH),
    ("crypto.sha512.bind", "SHA-512", HASH),
    ("crypto.sha512224.convert", "SHA-512/224", HASH),
    ("crypto.sha512256.convert", "SHA-512/256", HASH),
    // What `Hmac` is given.
    ("crypto.md5", "MD5", HASH),
    ("crypto.sha1", "SHA-1", HASH),
    ("crypto.sha224", "SHA-224", HASH),
    ("crypto.sha256", "SHA-256", HASH),
    ("crypto.sha384", "SHA-384", HASH),
    ("crypto.sha512", "SHA-512", HASH),
    ("crypto.Hmac", "HMAC-{0}", TAG),
    ("pointycastle.Digest", "{0}", HASH),
    ("pointycastle.Mac", "{0}", TAG),
    ("pointycastle.BlockCipher", "{0}", ANY),
    ("pointycastle.PaddedBlockCipher", "{0}", ANY),
    ("pointycastle.StreamCipher", "{0}", ANY),
    ("pointycastle.AEADCipher", "{0}", ANY),
    ("pointycastle.AsymmetricBlockCipher", "{0}", ANY),
    ("pointycastle.Signer", "!signer", SIGN),
    ("pointycastle.KeyGenerator", "{0}", KEYGEN),
    ("pointycastle.KeyDerivator", "!derivator", DERIVE),
    ("pointycastle.MD2Digest", "MD2", HASH),
    ("pointycastle.MD4Digest", "MD4", HASH),
    ("pointycastle.MD5Digest", "MD5", HASH),
    ("pointycastle.RIPEMD160Digest", "RIPEMD-160", HASH),
    ("pointycastle.SHA1Digest", "SHA-1", HASH),
    ("pointycastle.SHA224Digest", "SHA-224", HASH),
    ("pointycastle.SHA256Digest", "SHA-256", HASH),
    ("pointycastle.SHA384Digest", "SHA-384", HASH),
    ("pointycastle.SHA512Digest", "SHA-512", HASH),
    ("pointycastle.SHA3Digest", "SHA3-{#!0}", HASH),
    ("pointycastle.KeccakDigest", "Keccak-{#!0}", HASH),
    ("pointycastle.SM3Digest", "SM3", HASH),
    ("pointycastle.TigerDigest", "Tiger", HASH),
    ("pointycastle.WhirlpoolDigest", "Whirlpool", HASH),
    ("pointycastle.AESEngine", "AES", ANY),
    ("pointycastle.AESFastEngine", "AES", ANY),
    ("pointycastle.BlowfishEngine", "Blowfish", ANY),
    ("pointycastle.CamelliaEngine", "Camellia", ANY),
    ("pointycastle.DESedeEngine", "3DES", ANY),
    ("pointycastle.RC2Engine", "RC2", ANY),
    ("pointycastle.RC4Engine", "RC4", ANY),
    ("pointycastle.TwofishEngine", "Twofish", ANY),
    ("pointycastle.Salsa20Engine", "Salsa20", ANY),
    ("pointycastle.ChaCha20Engine", "ChaCha20", ANY),
    ("pointycastle.ChaCha7539Engine", "ChaCha20", ANY),
    ("pointycastle.ChaCha20Poly1305", "ChaCha20-Poly1305", ANY),
    ("pointycastle.CBCBlockCipher", "{0}-CBC", ANY),
    ("pointycastle.ECBBlockCipher", "{0}-ECB", ANY),
    ("pointycastle.CFBBlockCipher", "!cfb", ANY),
    ("pointycastle.OFBBlockCipher", "{0}-OFB", ANY),
    ("pointycastle.CTRBlockCipher", "{1}", ANY),
    ("pointycastle.CTRStreamCipher", "{0}-CTR", ANY),
    ("pointycastle.GCMBlockCipher", "{0}-GCM", ANY),
    ("pointycastle.CCMBlockCipher", "{0}-CCM", ANY),
    ("pointycastle.CMac", "{0}-CMAC", TAG),
    ("pointycastle.HMac", "HMAC-{0}", TAG),
    ("pointycastle.HMac.withDigest", "HMAC-{0}", TAG),
    ("pointycastle.PBKDF2KeyDerivator", "PBKDF2-{0}", DERIVE),
    ("pointycastle.HKDFKeyDerivator", "HKDF-{0}", DERIVE),
    ("pointycastle.Scrypt", "scrypt", DERIVE),
    ("pointycastle.RSAEngine", "RSA", ANY),
    ("pointycastle.PKCS1Encoding", "{0}-PKCS1", ANY),
    // `OAEPEncoding(engine)` is `OAEPEncoding.withSHA1(engine)`.
    ("pointycastle.OAEPEncoding", "{0}-OAEP-SHA-1", ANY),
    ("pointycastle.OAEPEncoding.withSHA1", "{0}-OAEP-SHA-1", ANY),
    (
        "pointycastle.OAEPEncoding.withSHA256",
        "{0}-OAEP-SHA-256",
        ANY,
    ),
    (
        "pointycastle.OAEPEncoding.withSHA512",
        "{0}-OAEP-SHA-512",
        ANY,
    ),
    (
        "pointycastle.OAEPEncoding.withCustomDigest",
        "{1}-OAEP",
        ANY,
    ),
    ("pointycastle.RSAKeyGenerator", "RSA", KEYGEN),
    ("pointycastle.RSAKeyGeneratorParameters", "RSA{#1}", KEYGEN),
    ("pointycastle.ECKeyGenerator", "EC", KEYGEN),
    ("pointycastle.RSASigner", "RSA-{0}", SIGN),
    ("pointycastle.ECDSASigner", "ECDSA-{0}", SIGN),
    ("pointycastle.PSSSigner", "RSA-PSS-{1}", SIGN),
    ("pointycastle.RIPEMD128Digest", "RIPEMD-128", HASH),
    ("pointycastle.RIPEMD256Digest", "RIPEMD-256", HASH),
    ("pointycastle.RIPEMD320Digest", "RIPEMD-320", HASH),
    ("pointycastle.Blake2bDigest", "!bytes BLAKE2b 512", HASH),
    ("pointycastle.SHA512tDigest", "!bytes SHA-512/", HASH),
    ("pointycastle.SHAKEDigest", "!bits SHAKE", HASH),
    ("pointycastle.CSHAKEDigest", "!bits cSHAKE", HASH),
    ("pointycastle.Poly1305", "Poly1305", TAG),
    ("pointycastle.EAX", "{0}-EAX", ANY),
    ("pointycastle.SICStreamCipher", "{0}-CTR", ANY),
    ("pointycastle.Argon2BytesGenerator", "Argon2", DERIVE),
    (
        "pointycastle.PKCS5S1ParameterGenerator",
        "PBKDF1-{0}",
        DERIVE,
    ),
    ("pointycastle.ECDomainParameters", "EC-{0}", ANY),
];

pub(super) const ADA: &[Row] = &[
    ("GNAT.MD5.Digest", "MD5", HASH),
    ("GNAT.MD5.Wide_Digest", "MD5", HASH),
    ("GNAT.MD5.Update", "MD5", HASH),
    ("GNAT.MD5.Wide_Update", "MD5", HASH),
    ("GNAT.MD5.HMAC_Initial_Context", "HMAC-MD5", TAG),
    ("GNAT.SHA1.Digest", "SHA-1", HASH),
    ("GNAT.SHA1.Wide_Digest", "SHA-1", HASH),
    ("GNAT.SHA1.Update", "SHA-1", HASH),
    ("GNAT.SHA1.Wide_Update", "SHA-1", HASH),
    ("GNAT.SHA1.HMAC_Initial_Context", "HMAC-SHA-1", TAG),
    ("GNAT.SHA224.Digest", "SHA-224", HASH),
    ("GNAT.SHA224.Wide_Digest", "SHA-224", HASH),
    ("GNAT.SHA224.Update", "SHA-224", HASH),
    ("GNAT.SHA224.Wide_Update", "SHA-224", HASH),
    ("GNAT.SHA224.HMAC_Initial_Context", "HMAC-SHA-224", TAG),
    ("GNAT.SHA256.Digest", "SHA-256", HASH),
    ("GNAT.SHA256.Wide_Digest", "SHA-256", HASH),
    ("GNAT.SHA256.Update", "SHA-256", HASH),
    ("GNAT.SHA256.Wide_Update", "SHA-256", HASH),
    ("GNAT.SHA256.HMAC_Initial_Context", "HMAC-SHA-256", TAG),
    ("GNAT.SHA384.Digest", "SHA-384", HASH),
    ("GNAT.SHA384.Wide_Digest", "SHA-384", HASH),
    ("GNAT.SHA384.Update", "SHA-384", HASH),
    ("GNAT.SHA384.Wide_Update", "SHA-384", HASH),
    ("GNAT.SHA384.HMAC_Initial_Context", "HMAC-SHA-384", TAG),
    ("GNAT.SHA512.Digest", "SHA-512", HASH),
    ("GNAT.SHA512.Wide_Digest", "SHA-512", HASH),
    ("GNAT.SHA512.Update", "SHA-512", HASH),
    ("GNAT.SHA512.Wide_Update", "SHA-512", HASH),
    ("GNAT.SHA512.HMAC_Initial_Context", "HMAC-SHA-512", TAG),
    // Several of these packages in use: the type of the result decides.
    ("GNAT.several.Digest", "{crypt}", HASH),
    ("GNAT.several.Wide_Digest", "{crypt}", HASH),
    ("GNAT.several.HMAC_Initial_Context", "{crypt}", TAG),
];

/// The functions of a package of Ada that work on data.
const OF_ADA: [&str; 5] = [
    "digest",
    "wide_digest",
    "update",
    "wide_update",
    "hmac_initial_context",
];

/// The commands of Tcl: the name space and the command, the algorithm, and
/// what it does. `mode`: the cipher takes `-mode`, and CBC without it; `init`:
/// the first word behind the command is the mode.
pub(super) const TCL: &[Row] = &[
    ("md5::md5", "MD5", HASH),
    ("md5::hmac", "HMAC-MD5", TAG),
    ("md5::MD5Init", "MD5", HASH),
    ("md5::HMACInit", "HMAC-MD5", TAG),
    ("md4::md4", "MD4", HASH),
    ("md4::hmac", "HMAC-MD4", TAG),
    ("md4::MD4Init", "MD4", HASH),
    ("md4::HMACInit", "HMAC-MD4", TAG),
    ("sha1::sha1", "SHA-1", HASH),
    ("sha1::hmac", "HMAC-SHA-1", TAG),
    ("sha1::SHA1Init", "SHA-1", HASH),
    ("sha1::HMACInit", "HMAC-SHA-1", TAG),
    ("sha2::sha256", "SHA-256", HASH),
    ("sha2::sha224", "SHA-224", HASH),
    ("sha2::hmac", "HMAC-SHA-256", TAG),
    ("sha2::SHA256Init", "SHA-256", HASH),
    ("sha2::SHA224Init", "SHA-224", HASH),
    ("sha2::HMACInit", "HMAC-SHA-256", TAG),
    ("ripemd::ripemd160", "RIPEMD-160", HASH),
    ("ripemd::hmac160", "HMAC-RIPEMD-160", TAG),
    ("ripemd::RIPEMD160Init", "RIPEMD-160", HASH),
    ("ripemd::RIPEHMAC160Init", "HMAC-RIPEMD-160", TAG),
    ("rc4::rc4", "RC4", ANY),
    ("rc4::RC4Init", "RC4", ANY),
    ("aes::aes", "AES mode", ANY),
    ("aes::Init", "AES init", ANY),
    ("blowfish::blowfish", "Blowfish mode", ANY),
    ("blowfish::Init", "Blowfish init", ANY),
    ("DES::des", DES_OF_TCL, ANY),
    ("DES::Init", DES_OF_TCL, ANY),
    ("md5crypt::md5crypt", "md5crypt", HASH),
    ("md5crypt::aprcrypt", "md5crypt", HASH),
];

/// The package `des` of Tcl does both, by the length of the key.
const DES_OF_TCL: &str = "DES or 3DES (the length of the key decides)";

/// The options of TclTLS for versions, on for `1`, `true`, `yes` and `on`.
const VERSIONS_OF_TCL: &[(&str, &str)] = &[
    ("ssl2", "2.0"),
    ("ssl3", "3.0"),
    ("tls1", "1.0"),
    ("tls1.1", "1.1"),
    ("tls1.2", "1.2"),
    ("tls1.3", "1.3"),
];

/// The names of versions in the options of the application `ssl` of Erlang.
const VERSIONS_OF_ERLANG: &[(&str, &str)] = &[
    ("sslv3", "3.0"),
    ("tlsv1", "1.0"),
    ("tlsv1.1", "1.1"),
    ("tlsv1.2", "1.2"),
    ("tlsv1.3", "1.3"),
];

/// Types of `Crypto.Hash.Algorithms` and of the modules for ciphers that stand
/// for an algorithm (Haskell), with the start of the module they are from.
const TYPES_OF_HASKELL: &[(&str, &str, &str)] = &[
    ("Crypto.Hash", "MD2", "MD2"),
    ("Crypto.Hash", "MD4", "MD4"),
    ("Crypto.Hash", "MD5", "MD5"),
    ("Crypto.Hash", "SHA1", "SHA-1"),
    ("Crypto.Hash", "SHA224", "SHA-224"),
    ("Crypto.Hash", "SHA256", "SHA-256"),
    ("Crypto.Hash", "SHA384", "SHA-384"),
    ("Crypto.Hash", "SHA512", "SHA-512"),
    ("Crypto.Hash", "SHA512t_224", "SHA-512/224"),
    ("Crypto.Hash", "SHA512t_256", "SHA-512/256"),
    ("Crypto.Hash", "RIPEMD160", "RIPEMD-160"),
    ("Crypto.Hash", "Tiger", "Tiger"),
    ("Crypto.Hash", "Whirlpool", "Whirlpool"),
    ("Crypto.Hash", "Keccak_224", "Keccak-224"),
    ("Crypto.Hash", "Keccak_256", "Keccak-256"),
    ("Crypto.Hash", "Keccak_384", "Keccak-384"),
    ("Crypto.Hash", "Keccak_512", "Keccak-512"),
    ("Crypto.Hash", "SHA3_224", "SHA3-224"),
    ("Crypto.Hash", "SHA3_256", "SHA3-256"),
    ("Crypto.Hash", "SHA3_384", "SHA3-384"),
    ("Crypto.Hash", "SHA3_512", "SHA3-512"),
    ("Crypto.Hash", "SHAKE128", "SHAKE128"),
    ("Crypto.Hash", "SHAKE256", "SHAKE256"),
    ("Crypto.Hash", "Blake2b_160", "BLAKE2b-160"),
    ("Crypto.Hash", "Blake2b_224", "BLAKE2b-224"),
    ("Crypto.Hash", "Blake2b_256", "BLAKE2b-256"),
    ("Crypto.Hash", "Blake2b_384", "BLAKE2b-384"),
    ("Crypto.Hash", "Blake2b_512", "BLAKE2b-512"),
    ("Crypto.Hash", "Blake2s_160", "BLAKE2s-160"),
    ("Crypto.Hash", "Blake2s_224", "BLAKE2s-224"),
    ("Crypto.Hash", "Blake2s_256", "BLAKE2s-256"),
    ("Crypto.Cipher.AES", "AES128", "AES-128"),
    ("Crypto.Cipher.AES", "AES192", "AES-192"),
    ("Crypto.Cipher.AES", "AES256", "AES-256"),
    ("Crypto.Cipher.DES", "DES", "DES"),
    ("Crypto.Cipher.TripleDES", "DES_EDE3", "3DES"),
    ("Crypto.Cipher.TripleDES", "DES_EEE3", "3DES"),
    ("Crypto.Cipher.TripleDES", "DES_EDE2", "3DES"),
    ("Crypto.Cipher.TripleDES", "DES_EEE2", "3DES"),
    ("Crypto.Cipher.Blowfish", "Blowfish", "Blowfish"),
    ("Crypto.Cipher.Blowfish", "Blowfish64", "Blowfish-64"),
    ("Crypto.Cipher.Blowfish", "Blowfish128", "Blowfish-128"),
    ("Crypto.Cipher.Blowfish", "Blowfish256", "Blowfish-256"),
    ("Crypto.Cipher.Blowfish", "Blowfish448", "Blowfish-448"),
    ("Crypto.Cipher.CAST5", "CAST5", "CAST5"),
    ("Crypto.Cipher.Camellia", "Camellia128", "Camellia-128"),
];

/// Functions of Haskell that stand for an algorithm: module, name, algorithm.
const FUNCTIONS_OF_HASKELL: &[(&str, &str, &str, Option<Function>)] = &[
    ("Data.Digest.Pure.SHA", "sha1", "SHA-1", HASH),
    ("Data.Digest.Pure.SHA", "sha224", "SHA-224", HASH),
    ("Data.Digest.Pure.SHA", "sha256", "SHA-256", HASH),
    ("Data.Digest.Pure.SHA", "sha384", "SHA-384", HASH),
    ("Data.Digest.Pure.SHA", "sha512", "SHA-512", HASH),
    ("Data.Digest.Pure.SHA", "hmacSha1", "HMAC-SHA-1", TAG),
    ("Data.Digest.Pure.SHA", "hmacSha224", "HMAC-SHA-224", TAG),
    ("Data.Digest.Pure.SHA", "hmacSha256", "HMAC-SHA-256", TAG),
    ("Data.Digest.Pure.SHA", "hmacSha384", "HMAC-SHA-384", TAG),
    ("Data.Digest.Pure.SHA", "hmacSha512", "HMAC-SHA-512", TAG),
    ("Data.Digest.Pure.MD5", "md5", "MD5", HASH),
    ("Data.Digest.Pure.MD5", "md5InitialContext", "MD5", HASH),
    (
        "Crypto.KDF.PBKDF2",
        "fastPBKDF2_SHA1",
        "PBKDF2-HMAC-SHA-1",
        DERIVE,
    ),
    (
        "Crypto.KDF.PBKDF2",
        "fastPBKDF2_SHA256",
        "PBKDF2-HMAC-SHA-256",
        DERIVE,
    ),
    (
        "Crypto.KDF.PBKDF2",
        "fastPBKDF2_SHA512",
        "PBKDF2-HMAC-SHA-512",
        DERIVE,
    ),
    (
        "Crypto.KDF.PBKDF2",
        "tryFastPBKDF2_SHA1",
        "PBKDF2-HMAC-SHA-1",
        DERIVE,
    ),
    (
        "Crypto.KDF.PBKDF2",
        "tryFastPBKDF2_SHA256",
        "PBKDF2-HMAC-SHA-256",
        DERIVE,
    ),
    (
        "Crypto.KDF.PBKDF2",
        "tryFastPBKDF2_SHA512",
        "PBKDF2-HMAC-SHA-512",
        DERIVE,
    ),
    ("Crypto.Cipher.RC4", "initialize", "RC4", ANY),
    ("Crypto.KDF.BCrypt", "hashPassword", "bcrypt", DERIVE),
    ("Crypto.KDF.BCrypt", "tryHashPassword", "bcrypt", DERIVE),
    ("Crypto.KDF.BCrypt", "validatePassword", "bcrypt", DERIVE),
    (
        "Crypto.KDF.BCrypt",
        "validatePasswordEither",
        "bcrypt",
        DERIVE,
    ),
    ("Crypto.KDF.BCrypt", "bcrypt", "bcrypt", DERIVE),
    ("Crypto.KDF.BCrypt", "tryBcrypt", "bcrypt", DERIVE),
    ("Crypto.KDF.Scrypt", "generate", "scrypt", DERIVE),
    ("Crypto.KDF.Scrypt", "tryGenerate", "scrypt", DERIVE),
    ("Crypto.KDF.Argon2", "hash", "Argon2", DERIVE),
    ("Crypto.KDF.HKDF", "extract", "HKDF", DERIVE),
    ("Crypto.KDF.HKDF", "extractSkip", "HKDF", DERIVE),
    ("Crypto.KDF.HKDF", "expand", "HKDF", DERIVE),
    ("Crypto.KDF.HKDF", "tryExpand", "HKDF", DERIVE),
];

/// The function modules of ABAP that hash, with the parameter for the
/// algorithm. `*  ALG = 'SHA1'` is what they do without it.
const MODULES_OF_ABAP: &[(&str, &str, &str)] = &[
    ("CALCULATE_HASH_FOR_CHAR", "alg", "SHA-1"),
    ("CALCULATE_HASH_FOR_RAW", "alg", "SHA-1"),
    ("MD5_CALCULATE_HASH_FOR_CHAR", "", "MD5"),
    ("MD5_CALCULATE_HASH_FOR_RAW", "", "MD5"),
    ("SSF_KRN_SIGN", "str_hashalg", ""),
];

/// The names of hash functions and ciphers in Erlang that are not read by
/// their words: `sha` alone is SHA-1 there.
const NAMES_OF_ERLANG: &[(&str, &str)] = &[
    ("sha", "SHA-1"),
    ("aes_cbc128", "AES-128-CBC"),
    ("aes_cbc256", "AES-256-CBC"),
    ("aes_cfb128", "AES-CFB"),
    ("aes_cfb8", "AES-CFB8"),
    ("aes_ige256", "AES-256-IGE"),
    ("des3_cbc", "3DES-CBC"),
    ("des3_cbf", "3DES-CFB"),
    ("des3_cfb", "3DES-CFB"),
    ("des_ede3", "3DES-CBC"),
    ("des_ede3_cbc", "3DES-CBC"),
    ("des_ede3_cbf", "3DES-CFB"),
    ("des_ede3_cfb", "3DES-CFB"),
    ("blowfish_cfb64", "Blowfish-CFB"),
    ("blowfish_ofb64", "Blowfish-OFB"),
    ("dss", "DSA"),
];

/// The rows of a language that is read here.
pub(super) fn rows(language: Language) -> &'static [Row] {
    match language {
        Language::Lua => LUA,
        Language::Erlang | Language::Elixir => ERLANG,
        Language::R => R,
        Language::Julia => JULIA,
        Language::Dart => DART,
        Language::Ada => ADA,
        Language::Tcl => TCL,
        _ => &[],
    }
}

/// Whether the names of a language count only with their library.
pub(super) fn is_one(language: Language) -> bool {
    matches!(
        language,
        Language::Lua
            | Language::Erlang
            | Language::Elixir
            | Language::R
            | Language::Julia
            | Language::Dart
            | Language::Ada
            | Language::Tcl
            | Language::Haskell
            | Language::Abap
    )
}

/// The words of which one stands in every call of a language.
pub(super) fn quick_words(language: Language) -> &'static str {
    match language {
        Language::Lua => r"ngx\.|resty\.|crypto|openssl|md5|sha[12]|des56",
        Language::Tcl => r"md[45]|sha[12]::|DES::|aes::|rc4::|blowfish::|ripemd::|tls::",
        Language::Dart => r"crypto|pointycastle",
        Language::Erlang | Language::Elixir => r"crypto|erlang.md5|public_key|\bversions\b",
        Language::R => r"digest|openssl|\btools\b",
        Language::Julia => r"\bSHA\b|\bMD5\b|\bNettle\b",
        Language::Haskell => r"\bCrypto\.|Data\.Digest",
        Language::Ada => r"GNAT\.(?:MD5|SHA|several)|\bImport\b|External_Name",
        Language::Abap => r"cl_abap_message_digest|cl_abap_hmac|CALCULATE_HASH_FOR_|SSF_KRN_SIGN",
        _ => "",
    }
}

/// A version of TLS that a program allows.
pub(super) struct Allowed {
    pub(super) line: u32,
    pub(super) version: &'static str,
    pub(super) symbol: String,
}

/// The entry for such a version.
pub(super) fn version_allowed(rel: &str, allowed: Allowed) -> Asset {
    let version = allowed.version;
    let label = if matches!(version, "2.0" | "3.0") {
        "SSL"
    } else {
        "TLS"
    };
    let place = Occurrence::at(rel)
        .line(allowed.line)
        .symbol(allowed.symbol)
        .context(format!(
            "allows {label} {version}: call in source code; whether it ever runs is not known"
        ));
    let asset = Asset::new(
        format!("crypto/code/{}-{version}", label.to_ascii_lowercase()),
        format!("{label} {version}"),
        AssetKind::Protocol(Box::new(ProtocolAsset::new(
            ProtocolType::Tls,
            Some(version),
        ))),
        Basis::Mentioned,
        place,
    )
    .with(FOUND_BY, CALL);
    if matches!(version, "1.2" | "1.3") {
        asset
    } else {
        asset.with(
            "protocol.weakVersion",
            format!("The program allows {label} {version}"),
        )
    }
}

/// A name of Erlang as [`names::parse`] reads it.
fn of_erlang(name: &str) -> String {
    NAMES_OF_ERLANG
        .iter()
        .find(|(known, _)| *known == name)
        .map_or_else(|| name.replace('_', "-"), |(_, read)| (*read).to_string())
}

/// CFB by its segment in bits. One that is not read, or that has no name here,
/// leaves the mode open. Other modes stay as they are.
fn with_segment(mut outcome: Outcome, segment: Option<u32>) -> Outcome {
    if let Outcome::Known(spec) = &mut outcome {
        if spec.mode == Some(Mode::Cfb) {
            let block = if names::blocks_of_128_bits(spec.family) {
                128
            } else {
                64
            };
            spec.mode = segment.and_then(|bits| Mode::cfb_with(bits, block));
        }
    }
    outcome
}

/// A CMAC over the cipher of a mode (`AES-128-CBC`).
fn cmac_over(cipher: Option<&str>) -> Outcome {
    match cipher.and_then(|cipher| cipher.rsplit_once('-')) {
        Some((cipher, _)) => known(&format!("{cipher}-CMAC")),
        None => known("CMAC"),
    }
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

impl<'a> Code<'a> {
    // ---- libraries

    /// Take in what a word says about the libraries of the file.
    pub(super) fn library(&mut self, at: usize, outside_call: bool) {
        let word = self.text(at);
        match self.language {
            Language::Lua if matches!(word, "require" | "silent_require") => self.required(at),
            Language::Erlang if word == "import" && self.is_sign(at + 1, "(") => {
                let Some(module) = self.word(at + 2) else {
                    return;
                };
                let end = self.closes(at + 1).unwrap_or(at).min(at + 400);
                for place in at + 3..end {
                    if let (Some(name), true) = (self.word(place), self.is_sign(place + 1, "/")) {
                        self.imports
                            .insert(name.to_string(), format!("{module}.{name}"));
                    }
                }
            }
            Language::Erlang if word == "define" && self.is_sign(at + 1, "(") => {
                if let Some(name) = self.word(at + 2) {
                    let alone = self.closes(at + 1) == Some(at + 5);
                    let name = format!("?{name}");
                    self.record_value(name, alone.then_some(at + 4));
                }
            }
            Language::Elixir
                if at
                    .checked_sub(1)
                    .is_some_and(|sign| self.is_sign(sign, "@"))
                    && (self.is_sign(at + 1, ":") || self.sets_an_attribute(at)) =>
            {
                let name = format!("@{word}");
                // `@hash :sha256`, `@rounds 100_000`
                let value = if self.is_sign(at + 1, ":") {
                    Some(at + 2)
                } else {
                    Some(at + 1).filter(|value| {
                        let ends = matches!(self.kind(at + 2), None | Some(Kind::LineEnd))
                            || self.is_sign(at + 2, ";");
                        self.kind(*value) == Some(Kind::Number) && ends
                    })
                };
                let settled = value.filter(|_| !self.values.contains_key(&name));
                self.values.insert(name, settled);
            }
            Language::R if matches!(word, "library" | "require") => {
                let named = self.word(at + 2).or_else(|| self.plain_text(at + 2));
                if let (Some(package), true) = (named, self.is_sign(at + 1, "(")) {
                    self.all_of(package);
                }
            }
            // The equals sign inside a call names an argument.
            Language::R => {
                let rhs = if outside_call && self.is_sign(at + 1, "=") {
                    at + 2
                } else if self.is_sign(at + 1, "<") {
                    let minus = at + 2 + usize::from(self.is_sign(at + 2, "<"));
                    if !self.is_sign(minus, "-") {
                        return;
                    }
                    minus + 1
                } else {
                    return;
                };
                let rhs = self.next(rhs);
                if (self.is_word(rhs, "function") || self.is_sign(rhs, "\\"))
                    && self.is_sign(rhs + 1, "(")
                {
                    self.own.insert(word.to_string());
                }
            }
            Language::Julia if matches!(word, "using" | "import") => self.used_in_julia(at),
            // `md5(x) = ...`
            Language::Julia if self.is_sign(at + 1, "(") => {
                let behind = self.closes(at + 1).map_or(0, |close| close + 1);
                if self.is_sign(behind, "=") && !self.is_sign(behind + 1, "=") {
                    self.own.insert(word.to_string());
                }
            }
            Language::Dart if word == "import" => {
                let library = match self.plain_text(at + 1).unwrap_or("") {
                    path if path.starts_with("package:crypto/") => "crypto",
                    path if path.starts_with("package:pointycastle/") => "pointycastle",
                    _ => return,
                };
                match self.word(at + 3) {
                    Some(alias) if self.is_word(at + 2, "as") => {
                        self.imports.insert(alias.to_string(), library.to_string());
                    }
                    _ => self.all_of(library),
                }
            }
            Language::Ada => self.library_of_ada(at),
            _ => {}
        }
    }

    /// `@name value` of Elixir, a statement of its own that gives the
    /// attribute a value. `@name * 2` and `@name,` at the start of a line use
    /// it.
    fn sets_an_attribute(&self, name: usize) -> bool {
        let begins = name.checked_sub(2).is_none_or(|before| {
            self.kind(before) == Some(Kind::LineEnd)
                || self.is_sign(before, ";")
                || self.is_word(before, "do")
        });
        let value = name + 1;
        begins
            && match self.kind(value) {
                Some(Kind::Number | Kind::Text) => true,
                Some(Kind::Word) => !matches!(
                    self.text(value),
                    "do" | "and" | "or" | "in" | "not" | "when" | "end" | "else"
                ),
                Some(Kind::Sign) => {
                    !self.follows_closely(value)
                        && ["@", "[", "%", "{", "("]
                            .iter()
                            .any(|sign| self.is_sign(value, sign))
                }
                _ => false,
            }
    }

    /// Every name of a library is known by itself.
    fn all_of(&mut self, library: &str) {
        if library == "pointycastle" {
            for (name, _) in super::derivations::PARAMETERS_OF_DART {
                self.imports
                    .insert(name.to_string(), format!("{library}.{name}"));
            }
        }
        for (call, _, _) in rows(self.language) {
            let name = call
                .strip_prefix(library)
                .and_then(|rest| rest.strip_prefix('.'));
            if let Some(name) = name {
                let first = name.split('.').next().unwrap_or(name);
                self.imports
                    .insert(first.to_string(), format!("{library}.{first}"));
            }
        }
    }

    /// `require "resty.sha1"`: the module, with the names behind it, and the
    /// place behind them.
    fn module_of_lua(&self, at: usize) -> Option<(String, usize)> {
        let (text, mut behind) = if self.is_sign(at + 1, "(") {
            (at + 2, self.closes(at + 1)? + 1)
        } else {
            (at + 1, at + 2)
        };
        let mut module = self.plain_text(text)?.to_string();
        for _ in 0..4 {
            match self.word(behind + 1) {
                Some(name) if self.is_sign(behind, ".") && !self.is_sign(behind + 2, "(") => {
                    module.push('.');
                    module.push_str(name);
                    behind += 2;
                }
                _ => break,
            }
        }
        Some((module, behind))
    }

    /// `local sha1 = require "resty.sha1"`, `require "crypto"`.
    fn required(&mut self, at: usize) {
        // `local ok, openssl = pcall(require, "openssl")`
        let back = |n: usize| at.checked_sub(n);
        if back(2).is_some_and(|word| self.is_word(word, "pcall")) && self.is_sign(at + 1, ",") {
            let name = back(3)
                .filter(|sign| self.is_sign(*sign, "="))
                .and_then(|_| self.word(back(4)?));
            if let (Some(name), Some(module)) = (name, self.plain_text(at + 2)) {
                self.imports.insert(name.to_string(), module.to_string());
            }
            return;
        }
        let Some((module, behind)) = self.module_of_lua(at) else {
            return;
        };
        // `stdnse.silent_require "openssl"`
        let (_, start) = self.path(at);
        let before = start.checked_sub(1);
        let name = if before.is_some_and(|sign| self.is_sign(sign, "=")) {
            start
                .checked_sub(2)
                .filter(|_| !self.is_joint(behind))
                .and_then(|name| self.word(name))
                .map(str::to_string)
        } else if before
            .is_none_or(|before| self.kind(before) != Some(Kind::Sign) || self.is_sign(before, ")"))
        {
            // The module defines its own name.
            Some(module.clone()).filter(|module| !module.contains('.'))
        } else {
            None
        };
        if let Some(name) = name {
            self.imports.insert(name, module);
        }
    }

    /// `local md5 = ngx.md5`: another name for a function or a part of a
    /// library.
    pub(super) fn other_name_in_lua(&mut self, at: usize) {
        let Some(name) = at.checked_sub(1).and_then(|name| self.word(name)) else {
            return;
        };
        let mut last = at + 1;
        let Some(first) = self.word(last) else {
            return;
        };
        let mut whole = match self.imports.get(first) {
            Some(library) => library.clone(),
            None if first == "ngx" => first.to_string(),
            None => return,
        };
        while let (true, Some(part)) = (self.is_sign(last + 1, "."), self.word(last + 2)) {
            whole.push('.');
            whole.push_str(part);
            last += 2;
            if whole.len() > 200 {
                return;
            }
        }
        let called = self.kind(last + 1) == Some(Kind::Text)
            || ["(", "{", "[", ":", "."]
                .iter()
                .any(|sign| self.is_sign(last + 1, sign));
        if !called && name != first {
            self.imports.insert(name.to_string(), whole);
        }
    }

    /// `using SHA, MD5`, `import SHA`, `using SHA: sha256`.
    fn used_in_julia(&mut self, at: usize) {
        let all = self.is_word(at, "using");
        let mut place = at + 1;
        while let Some(module) = self.word(place) {
            if self.is_sign(place + 1, ":") {
                let mut name = place + 2;
                while let Some(word) = self.word(name) {
                    let local = if self.is_word(name + 1, "as") {
                        name += 2;
                        let Some(alias) = self.word(name) else { return };
                        alias
                    } else {
                        word
                    };
                    self.imports
                        .insert(local.to_string(), format!("{module}.{word}"));
                    if !self.is_sign(name + 1, ",") {
                        return;
                    }
                    name = self.next(name + 2);
                }
                return;
            }
            let local = if self.is_word(place + 1, "as") {
                place += 2;
                let Some(alias) = self.word(place) else {
                    return;
                };
                alias
            } else {
                module
            };
            self.imports.insert(local.to_string(), module.to_string());
            if all {
                self.all_of(module);
            }
            if !self.is_sign(place + 1, ",") {
                return;
            }
            place = self.next(place + 2);
        }
    }

    /// `use GNAT.MD5;`, `package Hash renames GNAT.MD5;`, `pragma Import (C,
    /// Start, "MD5_Init");`.
    fn library_of_ada(&mut self, at: usize) {
        let package = |code: &Self, from: usize| -> Option<String> {
            (code.is_word(from, "GNAT") && code.is_sign(from + 1, "."))
                .then(|| code.word(from + 2))
                .flatten()
                .map(str::to_ascii_lowercase)
                .filter(|name| {
                    ADA.iter().any(|(call, _, _)| {
                        call.to_ascii_lowercase()
                            .starts_with(&format!("gnat.{name}."))
                    })
                })
        };
        if self.is_word(at, "use") {
            for place in (at + 1..).take(60) {
                if let Some(name) = package(self, place) {
                    for function in OF_ADA {
                        let whole = format!("gnat.{name}.{function}");
                        let entry = self
                            .imports
                            .entry(function.to_string())
                            .or_insert_with(|| whole.clone());
                        if *entry != whole {
                            *entry = format!("gnat.several.{function}");
                        }
                    }
                }
                if self.is_sign(place, ";") || self.kind(place).is_none() {
                    return;
                }
            }
        } else if self.is_word(at, "renames") {
            let name = at.checked_sub(1).and_then(|name| self.word(name));
            if let (Some(name), Some(package)) = (name, package(self, at + 1)) {
                self.imports
                    .insert(name.to_ascii_lowercase(), format!("gnat.{package}"));
            }
        } else if self.is_word(at, "Import") && self.is_sign(at + 1, "(") {
            let arguments = self.arguments(at);
            let last_word = |part: &Range<usize>| part.clone().rev().find_map(|at| self.word(at));
            let name = arguments.get(1).and_then(last_word);
            let function = arguments
                .get(2)
                .and_then(|part| part.clone().find_map(|at| self.plain_text(at)));
            if let (Some(name), Some(function)) = (name, function) {
                let name = name.to_ascii_lowercase();
                self.own.remove(&name);
                self.imports.insert(name, format!("c.{function}"));
            }
        } else if self.is_word(at, "External_Name") && self.is_sign(at + 1, "=") {
            // `function Start (...) return int with Import, External_Name => "MD5_Init"`
            let name = (at.saturating_sub(120)..at).rev().find_map(|place| {
                (self.is_word(place, "function") || self.is_word(place, "procedure"))
                    .then(|| self.word(place + 1))
                    .flatten()
            });
            if let (Some(name), Some(function)) = (name, self.plain_text(at + 3)) {
                let name = name.to_ascii_lowercase();
                self.own.remove(&name);
                self.imports.insert(name, format!("c.{function}"));
            }
        }
    }

    // ---- calls

    /// Whether the word in front of a name with brackets says that it is
    /// defined there.
    pub(super) fn declares(&self, previous: usize) -> bool {
        let Some(word) = self.word(previous) else {
            return false;
        };
        if self.language == Language::Dart {
            // `String sha1(...)`: a type in front of the name.
            return !matches!(
                word,
                "return" | "await" | "yield" | "new" | "const" | "case" | "else" | "in" | "throw"
            );
        }
        matches!(
            word.to_ascii_lowercase().as_str(),
            "function" | "def" | "defp" | "defmacro" | "procedure" | "package" | "struct" | "macro"
        )
    }

    /// Look at a word that may be the last name of a call.
    pub(super) fn word_of_more(&mut self, at: usize, parts: &[&str], start: usize, called: bool) {
        let without = match self.language {
            Language::Lua => self.kind(at + 1) == Some(Kind::Text),
            // A function passed to another function, as in open(sha1, path).
            Language::Julia => {
                self.before(start)
                    .is_some_and(|p| self.is_sign(p, "(") || self.is_sign(p, ","))
                    && matches!(self.text(self.next(at + 1)), "," | ")")
            }
            // `:crypto.hash :md5, data`
            Language::Elixir => self.is_sign(at + 1, ":") && parts.len() == 2,
            _ => false,
        };
        if !(called || without) || self.is_declared(start, at, 0) {
            return;
        }
        let word = self.text(at);
        if called && self.custom.candidate(word) && parts.iter().all(|part| part.len() <= 128) {
            let name = parts.join(".");
            if let Some(spec) = self.custom.get(&name).cloned() {
                self.add(at, spec, None, name, false);
                return;
            }
        }
        self.call_of_more(at, parts, start);
    }

    /// Read a call of a library whose name ends at `at`.
    fn call_of_more(&mut self, at: usize, parts: &[&str], start: usize) {
        let Some(full) = self.with_library(at, parts, start) else {
            return;
        };
        if let [first, function] = full.as_slice() {
            // A function of a library for C that Ada takes by its name.
            if self.language == Language::Ada && first == "c" {
                self.function_of_c(at, function);
                return;
            }
        }
        let Some((rule, _)) = self
            .rule(&full)
            .filter(|(_, matched)| *matched == full.len())
        else {
            return;
        };
        let mut arguments = self.arguments(at);
        if let Some(piped) = self.piped(start) {
            arguments.insert(0, piped);
        }
        let outcome = match rule.algorithm.strip_prefix('!') {
            Some(how) => self.by_its_arguments(how, &arguments),
            None => self.fill(rule.algorithm, &arguments, 0),
        };
        let symbol = self.as_written(rule);
        if let (Outcome::Known(spec), true) = (&outcome, rule.name.ends_with("Update")) {
            self.add(at, spec.clone(), rule.function, symbol, true);
            return;
        }
        self.settle(at, outcome, rule.function, symbol);
    }

    /// The call as a program of the language writes it.
    fn as_written(&self, rule: &Rule) -> String {
        let name = rule.name;
        match self.language {
            Language::Erlang => name.replacen('.', ":", 1),
            Language::Elixir => format!(":{name}"),
            Language::R => name.replacen('.', "::", 1),
            Language::Dart => name
                .split_once('.')
                .map_or(name, |(_, behind)| behind)
                .to_string(),
            _ => name.to_string(),
        }
    }

    /// The name of a call with its library in front, where the file says which
    /// one it is.
    pub(super) fn with_library(
        &self,
        at: usize,
        parts: &[&str],
        start: usize,
    ) -> Option<Vec<String>> {
        let (first, rest) = parts.split_first()?;
        let own = || self.own.contains(&self.folded(first));
        let library = match self.language {
            Language::Lua if first.is_empty() => {
                // `require("resty.openssl.digest").new("sha256")`
                let word = self.before(start)?;
                (self.is_word(word, "require"))
                    .then(|| self.module_of_lua(word))??
                    .0
            }
            Language::Lua if *first == "ngx" => "ngx".to_string(),
            Language::Erlang | Language::Elixir
                if matches!(*first, "crypto" | "erlang" | "public_key") =>
            {
                // `:crypto`, and not `do: crypto`.
                let atom = self.follows_closely(start)
                    && start
                        .checked_sub(1)
                        .is_some_and(|sign| self.is_sign(sign, ":"));
                if (self.language == Language::Elixir) != atom || rest.len() != 1 {
                    return None;
                }
                (*first).to_string()
            }
            Language::R if !rest.is_empty() => (*first).to_string(),
            Language::Ada if first.eq_ignore_ascii_case("GNAT") => "gnat".to_string(),
            _ if own() => return None,
            _ => match self.imports.get(&self.folded(first)) {
                Some(library) => library.clone(),
                // `digest(x, algo = "md5")` says by itself what it is.
                None if self.language == Language::R && *first == "digest" => {
                    let arguments = self.arguments(at);
                    let algorithm = self.named(&arguments, "algo")?;
                    let algorithm = self.behind_a_binding(algorithm)?;
                    names::parse(self.plain_text(algorithm.start)?)?;
                    "digest.digest".to_string()
                }
                None => return None,
            },
        };
        let mut full: Vec<String> = library.split('.').map(str::to_string).collect();
        full.extend(rest.iter().map(|part| self.folded(part)));
        Some(full)
    }

    /// A function of a library for C, by its name there.
    fn function_of_c(&mut self, at: usize, name: &str) {
        if let Some(row) = functions::function(name) {
            let step = functions::goes_on(name);
            self.add(at, row.spec(), row.function, name.to_string(), step);
        } else if functions::text_at(name).is_some() || functions::constant_at(name).is_some() {
            self.settle(at, Outcome::AtRunTime, None, name.to_string());
        }
    }

    /// `:sha256 |> :crypto.hash(data)` of Elixir, `x |> digest("sha1")` of R: what
    /// stands in front is the first argument.
    pub(super) fn piped(&self, start: usize) -> Option<Range<usize>> {
        if self.language == Language::R {
            // `x |> digest("sha1")`, `x %>% digest("sha1")`
            let last = self.before(start)?;
            let new = self.is_sign(last, ">") && self.is_sign(last.checked_sub(1)?, "|");
            let old = self.is_sign(last, "%") && self.is_sign(last.checked_sub(1)?, ">");
            return (new || old).then_some(start..start);
        }
        if self.language != Language::Elixir {
            return None;
        }
        let sign = self.before(start.checked_sub(1)?)?;
        let bar = sign.checked_sub(1)?;
        if !self.is_sign(sign, ">") || !self.is_sign(bar, "|") {
            return None;
        }
        let value = self.before(bar)?;
        let from = value
            .checked_sub(1)
            .filter(|colon| self.is_sign(*colon, ":"))
            .unwrap_or(value);
        Some(from..value + 1)
    }

    /// A value as these languages write it: an atom (`md5`, `:md5`,
    /// `'aes_256_cbc'`), a macro (`?HASH`), an attribute (`@hash`).
    pub(super) fn value_of_more(&mut self, from: usize, to: usize) -> Option<Value> {
        let settled = |code: &Self, name: String| -> Value {
            let place = code.values.get(&name).copied().flatten();
            if let Some(at) = place.filter(|at| code.kind(*at) == Some(Kind::Number)) {
                return super::number(code.text(at)).map_or(Value::Open, Value::Number);
            }
            let text = place.and_then(|at| code.word(at).or_else(|| code.plain_text(at)));
            text.map_or(Value::Open, |text| Value::Name(of_erlang(text)))
        };
        match (self.language, to.checked_sub(from)?) {
            (Language::Erlang, 1) => {
                if let Some(text) = self.plain_text(from) {
                    return Some(Value::Name(of_erlang(text)));
                }
                let word = self.word(from)?;
                // A variable begins with a capital letter or a low line.
                Some(if word.starts_with(|c: char| c.is_ascii_lowercase()) {
                    Value::Name(of_erlang(word))
                } else {
                    Value::Open
                })
            }
            (Language::Erlang, 2) if self.is_sign(from, "?") => {
                Some(settled(self, format!("?{}", self.word(from + 1)?)))
            }
            (Language::Elixir, 2) if self.is_sign(from, "@") => {
                Some(settled(self, format!("@{}", self.word(from + 1)?)))
            }
            (Language::Elixir | Language::Julia, 2) if self.is_sign(from, ":") => {
                let name = self.word(from + 1).or_else(|| self.plain_text(from + 1))?;
                Some(Value::Name(of_erlang(name)))
            }
            _ => None,
        }
    }

    /// The name that an argument gives.
    fn name_in(&mut self, arguments: &[Range<usize>], n: usize) -> Option<String> {
        match self.value(arguments.get(n)?.clone(), 0) {
            Value::Name(name) => Some(name),
            _ => None,
        }
    }

    /// The first number inside an argument (`{2048, 65537}`).
    fn number_in(&self, arguments: &[Range<usize>], n: usize) -> Option<u32> {
        // `{Bits, 65537}`: the number that the first variable stands for.
        let number = |at: usize| match self.kind(at) {
            Some(Kind::Number) => Some(Some(at)),
            Some(Kind::Word) => self.held_by_binding(at).map(|value| {
                let part = self.behind_a_binding(value?)?;
                Some(part.start).filter(|at| self.kind(*at) == Some(Kind::Number))
            }),
            _ => None,
        };
        arguments
            .get(n)?
            .clone()
            .take(8)
            .find_map(number)?
            .and_then(|at| super::number(self.text(at)))
            .filter(|size| (256..=16_384).contains(size))
    }

    /// The argument that a function of R takes under a name: the one that is
    /// given with it, or else the one whose turn it is among those without a
    /// name. `None` where the call writes a name that the function does not
    /// have: R lets a name be cut short.
    fn argument_of_r(
        &self,
        arguments: &[Range<usize>],
        takes: &[&str],
        name: &str,
    ) -> Option<Option<Range<usize>>> {
        let given = |part: &Range<usize>| {
            let at = self.next(part.start);
            let named = self.is_sign(at + 1, "=") && !self.is_sign(at + 2, "=");
            (named && at < part.end).then(|| self.text(at))
        };
        let names: Vec<&str> = arguments.iter().filter_map(given).collect();
        if names.iter().any(|given| !takes.contains(given)) {
            return None;
        }
        if names.contains(&name) {
            return Some(self.named(arguments, name));
        }
        let turn = takes
            .iter()
            .take_while(|other| **other != name)
            .filter(|other| !names.contains(other))
            .count();
        let mut others = arguments.iter().filter(|part| given(part).is_none());
        Some(others.nth(turn).cloned())
    }

    /// The algorithm of a function of R that is given one or takes one itself.
    fn choice_of_r(&mut self, row: &str, arguments: &[Range<usize>]) -> Outcome {
        let Some(choice) = CHOICES_OF_R.iter().find(|choice| choice.row == row) else {
            return Outcome::Nothing;
        };
        let before = choice.before;
        let part = match self.argument_of_r(arguments, choice.takes, choice.counts) {
            None => return Outcome::AtRunTime,
            Some(None) => return known(&format!("{before}{}", choice.without)),
            Some(Some(part)) => part,
        };
        let name = if choice.counts == "hash" {
            // The hash is a function: `sha256`, `openssl::sha256`. With `NULL`
            // the key decides, or whoever made the hash before.
            let part = self.behind_a_binding(part);
            let word = part.and_then(|part| part.rev().find_map(|at| self.word(at)));
            word.filter(|word| *word != "NULL").map(str::to_string)
        } else {
            match self.value(part, 0) {
                Value::Name(name) => Some(name),
                _ => None,
            }
        };
        name.and_then(|name| names::parse(&format!("{before}{name}")))
            .map_or(Outcome::AtRunTime, Outcome::Known)
    }

    /// The calls whose arguments say more than one name.
    fn by_its_arguments(&mut self, how: &str, arguments: &[Range<usize>]) -> Outcome {
        let (how, algorithm) = how.split_once(' ').unwrap_or((how, ""));
        match how {
            // The default cipher is AES 128 CBC, and another one is a call of
            // its own (`aes.cipher(256, "cbc")`).
            "resty" => match arguments.len() {
                0 => Outcome::Nothing,
                1 | 2 => known("AES-128-CBC"),
                _ => {
                    let inner = arguments.get(2).cloned().unwrap_or(0..0);
                    let named = inner.clone().any(|at| self.is_word(at, "cipher"));
                    if named {
                        Outcome::Nothing
                    } else if self.is_word(inner.start, "nil") {
                        known("AES-128-CBC")
                    } else {
                        Outcome::AtRunTime
                    }
                }
            },
            // `mac(hmac, sha256, Key, Data)`, `mac(cmac, aes_128_cbc, ...)`
            "mac" => {
                let kind = self.name_in(arguments, 0);
                let part = self.name_in(arguments, 1);
                match (kind.as_deref(), part) {
                    (Some("hmac"), Some(hash)) => known(&format!("HMAC-{hash}")),
                    (Some("hmac"), None) => known("HMAC"),
                    (Some("cmac"), cipher) => cmac_over(cipher.as_deref()),
                    (Some("poly1305"), _) => known("Poly1305"),
                    _ => Outcome::AtRunTime,
                }
            }
            // `cmac(aes_cbc128, Key, Data)`
            "cmac" => cmac_over(self.name_in(arguments, 0).as_deref()),
            // `encrypt_public(Text, Key, Options)`: the padding is that of
            // PKCS #1 v1.5 where the options name none. The functions of
            // `crypto` have the kind of the key in front
            // (`public_encrypt(rsa, Text, Key, Options)`), and an older form
            // with the padding itself in the place of the options.
            "padded" => {
                if !algorithm.is_empty() {
                    match self.name_in(arguments, 0).as_deref() {
                        Some("rsa") => {}
                        Some(other) => return known(other),
                        None => return Outcome::AtRunTime,
                    }
                }
                let options = arguments.get(algorithm.parse().unwrap_or(2)).cloned();
                let has = |word: &str| {
                    options
                        .clone()
                        .is_some_and(|mut part| part.any(|at| self.is_word(at, word)))
                };
                let named: Vec<&str> = [
                    ("rsa_pkcs1_padding", "RSA-PKCS1"),
                    ("rsa_pkcs1_oaep_padding", "RSA-OAEP"),
                    ("rsa_no_padding", "RSA-NoPadding"),
                    ("rsa_x931_padding", "RSA"),
                ]
                .into_iter()
                .filter(|(word, _)| has(word))
                .map(|(_, name)| name)
                .collect();
                let list = options
                    .as_ref()
                    .is_none_or(|part| self.is_sign(part.start, "["));
                let open = has("rsa_padding")
                    || has("rsa_pad")
                    || options
                        .clone()
                        .is_some_and(|mut part| part.any(|at| self.is_sign(at, "|")));
                known(match named.as_slice() {
                    [one] => one,
                    [] if list && !open => "RSA-PKCS1",
                    // Chosen at run time, or one of several
                    _ => "RSA",
                })
            }
            "r" => self.choice_of_r(algorithm, arguments),
            // `rsa_encrypt(data, pubkey, oaep = FALSE)`: `TRUE` stands for
            // OAEP with SHA-1, and a text for OAEP with that hash.
            "oaep" => {
                let takes: Vec<&str> = algorithm.split(' ').collect();
                let Some(part) = self.argument_of_r(arguments, &takes, "oaep") else {
                    return Outcome::AtRunTime;
                };
                let first = part
                    .clone()
                    .and_then(|part| self.behind_a_binding(part))
                    .map(|part| self.next(part.start));
                match first.and_then(|at| self.word(at)) {
                    Some("TRUE" | "T") => return known("RSA-OAEP-SHA-1"),
                    Some("FALSE" | "F") => return known("RSA-PKCS1"),
                    _ => {}
                }
                match part.map(|part| self.value(part, 0)) {
                    None => known("RSA-PKCS1"),
                    Some(Value::Name(hash)) => known(&format!("RSA-OAEP-{hash}")),
                    Some(_) => Outcome::AtRunTime,
                }
            }
            // `blake2b(message, key, salt, size)`, `Blake2bDigest(digestSize: 32)`,
            // `SHA512tDigest(28)`: the size of the digest in bytes.
            "bytes" => {
                let (name, bits) = algorithm.split_once(' ').unwrap_or((algorithm, ""));
                let place = if bits.is_empty() { 0 } else { 3 };
                let part = self
                    .named(arguments, "digestSize")
                    .or_else(|| arguments.get(place).cloned());
                match part.map(|part| self.value(part, 0)) {
                    None if bits.is_empty() => Outcome::AtRunTime,
                    None => known(&format!("{name}-{bits}")),
                    Some(Value::Number(size)) => match size.checked_mul(8) {
                        Some(size) if bits.is_empty() => known(&format!("{name}{size}")),
                        Some(size) => known(&format!("{name}-{size}")),
                        None => Outcome::AtRunTime,
                    },
                    Some(_) => Outcome::AtRunTime,
                }
            }
            // `CFBBlockCipher(AESEngine(), 16)`: a segment in bytes
            // (`cfb.dart`: "blockSizeInBits ~/ 8"). One that is not read, or
            // has no name here, leaves the mode open.
            "cfb" => {
                let outcome = self.fill("{0}-CFB", arguments, 0);
                let segment = match arguments.get(1).map(|part| self.value(part.clone(), 0)) {
                    Some(Value::Number(bytes)) => Some(bytes.saturating_mul(8)),
                    _ => None,
                };
                with_segment(outcome, segment)
            }
            // `SHAKEDigest([int bitLength = 256])`
            "bits" => match arguments.first().map(|part| self.value(part.clone(), 0)) {
                None => known(&format!("{algorithm}256")),
                Some(Value::Number(size)) => known(&format!("{algorithm}{size}")),
                Some(_) => Outcome::AtRunTime,
            },
            // `sign(rsa, sha256, Msg, Key)`
            "sign" => {
                let key = self.name_in(arguments, 0);
                let hash = self
                    .name_in(arguments, 1)
                    .filter(|hash| names::parse(hash).is_some());
                // The padding stands in a list behind the key, and is that of
                // PKCS #1 v1.5 where none is named.
                let options = arguments
                    .get(if arguments.len() > 5 { 5 } else { 4 })
                    .cloned();
                let says = |code: &Self, word: &str| {
                    options
                        .clone()
                        .is_some_and(|mut part| part.any(|at| code.is_word(at, word)))
                };
                let of_rsa = match key.as_deref() {
                    Some("rsa") if says(self, "rsa_pkcs1_pss_padding") => "RSA-PSS",
                    Some("rsa")
                        if options
                            .as_ref()
                            .is_some_and(|part| !self.is_sign(part.start, "["))
                            && !says(self, "rsa_pkcs1_padding") =>
                    {
                        return known("RSA");
                    }
                    Some(key) => key,
                    None => return Outcome::AtRunTime,
                };
                match hash {
                    Some(hash) => known(&format!("{of_rsa}-{hash}")),
                    None => known(of_rsa),
                }
            }
            // `generate_key(ecdh, secp256r1)`, `generate_key(rsa, {2048, 65537})`
            "key" => {
                let Some(kind) = self.name_in(arguments, 0) else {
                    return Outcome::AtRunTime;
                };
                let last = arguments.len().saturating_sub(1);
                let curve = self.name_in(arguments, if last == 3 { 3 } else { 1 });
                match (kind.as_str(), curve) {
                    ("srp", _) => Outcome::Nothing,
                    ("eddh" | "eddsa", Some(curve)) => known(&curve),
                    ("ecdh", Some(curve)) => known(&format!("ECDH-{curve}")),
                    ("rsa", _) => {
                        let spec = AlgorithmSpec::new(crate::model::Family::Rsa);
                        Outcome::Known(match self.number_in(arguments, 1) {
                            Some(size) => spec.bits(size),
                            None => spec,
                        })
                    }
                    (kind, _) => known(kind),
                }
            }
            // `public_key:generate_key({rsa, 2048, 65537})`
            "pair" => {
                let words: Vec<&str> = arguments
                    .first()
                    .cloned()
                    .unwrap_or(0..0)
                    .take(8)
                    .filter_map(|at| self.word(at))
                    .collect();
                match words.as_slice() {
                    ["rsa", ..] => {
                        let spec = AlgorithmSpec::new(crate::model::Family::Rsa);
                        Outcome::Known(match self.number_in(arguments, 0) {
                            Some(size) => spec.bits(size),
                            None => spec,
                        })
                    }
                    ["namedCurve", curve, ..] => known(&format!("EC-{curve}")),
                    _ => Outcome::AtRunTime,
                }
            }
            // `digest(x, algo = "sha1")` of R: MD5 without a name.
            "digest" | "hmac" => {
                let (place, prefix) = if how == "hmac" { (2, "HMAC-") } else { (1, "") };
                let part = self.named(arguments, "algo").or_else(|| {
                    arguments
                        .get(place)
                        .filter(|part| !self.is_sign(part.start + 1, "="))
                        .cloned()
                });
                let Some(part) = part else {
                    return known(&format!("{prefix}MD5"));
                };
                match self.value(part, 0) {
                    // `crc32` and `xxhash64` are no cryptography.
                    Value::Name(name) => names::parse(&format!("{prefix}{name}"))
                        .filter(|_| names::parse(&name).is_some())
                        .map_or(Outcome::Nothing, Outcome::Known),
                    _ => Outcome::AtRunTime,
                }
            }
            // `sha256(x, key = k)` of the package openssl is an HMAC.
            "keyed" => {
                let key = self.named(arguments, "key").or_else(|| {
                    arguments
                        .get(1)
                        .filter(|part| !self.is_sign(part.start + 1, "="))
                        .cloned()
                });
                let is_null = |part: &Range<usize>| {
                    self.behind_a_binding(part.clone())
                        .is_some_and(|part| self.is_word(part.start, "NULL"))
                };
                match key.filter(|part| !is_null(part)) {
                    Some(_) => known(&format!("HMAC-{algorithm}")),
                    None => known(algorithm),
                }
            }
            "sized" => {
                let part = self.named(arguments, "size").or_else(|| {
                    arguments
                        .get(1)
                        .filter(|part| !self.is_sign(part.start + 1, "="))
                        .cloned()
                });
                match part.map(|part| self.value(part, 0)) {
                    None => known(&format!("{algorithm}256")),
                    Some(Value::Number(size)) => known(&format!("{algorithm}{size}")),
                    Some(_) => Outcome::AtRunTime,
                }
            }
            "nettle" => {
                let prefix = if arguments.len() == 3 { "HMAC-" } else { "" };
                match self.name_in(arguments, 0) {
                    Some(name) => known(&format!("{prefix}{name}")),
                    // `digest(state)` goes on with a hash begun before.
                    None if arguments.len() < 2 => Outcome::Nothing,
                    None => Outcome::AtRunTime,
                }
            }
            // `KeyDerivator('SHA-1/HMAC/PBKDF2')`, `KeyDerivator('scrypt')`
            "derivator" => match self.name_in(arguments, 0) {
                Some(name) => {
                    let parts: Vec<&str> = name.rsplit('/').collect();
                    known(&parts.join("-"))
                }
                None => Outcome::AtRunTime,
            },
            // `Signer('SHA-256/RSA')`
            "signer" => match self.name_in(arguments, 0) {
                Some(name) => match name.rsplit_once('/') {
                    Some((hash, key)) => {
                        let key = key.trim_start_matches("DET-");
                        known(&format!("{key}-{hash}"))
                    }
                    None => known(&name),
                },
                None => Outcome::AtRunTime,
            },
            _ => Outcome::Nothing,
        }
    }

    // ---- versions of TLS

    /// `{versions, ['tlsv1.2', tlsv1]}` of Erlang, `versions: [:"tlsv1.2"]` of
    /// Elixir.
    pub(super) fn versions_of_erlang(&mut self) {
        if self.other_bracket.is_empty() {
            self.match_brackets();
        }
        for at in 0..self.tokens.len() {
            if !self.is_word(at, "versions") {
                continue;
            }
            let open = at + 2;
            let written = match self.language {
                Language::Erlang => {
                    self.is_sign(at + 1, ",")
                        && at
                            .checked_sub(1)
                            .is_some_and(|sign| self.is_sign(sign, "{"))
                }
                _ => self.is_sign(at + 1, ":"),
            };
            if !written || !self.is_sign(open, "[") {
                continue;
            }
            let end = self.closes(open).unwrap_or(open).min(open + 40);
            for place in open + 1..end {
                let name = self.word(place).or_else(|| self.plain_text(place));
                let version = VERSIONS_OF_ERLANG
                    .iter()
                    .find(|(known, _)| Some(*known) == name)
                    .map(|(_, version)| *version);
                if let Some(version) = version {
                    if self.finds.len() + self.allowed.len() >= super::MOST_FINDS {
                        self.stopped = true;
                        return;
                    }
                    self.allowed.push(Allowed {
                        line: self.line(place),
                        version,
                        symbol: "versions".to_string(),
                    });
                }
            }
        }
    }

    // ---- Tcl

    pub(super) fn calls_of_tcl(&mut self) {
        self.match_brackets();
        let mut cut = false;
        let mut literal = false;
        let mut parents = Vec::new();
        let mut skip_to = 0;
        for at in 0..self.tokens.len() {
            if self.stopped {
                return;
            }
            if at < skip_to {
                continue;
            }
            // A brace argument to a data command is opaque, even over
            // several lines. A bracket command can itself take a script.
            if self.kind(at) == Some(Kind::LineEnd) || self.is_sign(at, ";") {
                literal = false;
            } else if self.is_sign(at, "[") {
                parents.push(literal);
                literal = false;
            } else if self.is_sign(at, "]") {
                literal = parents.pop().unwrap_or_default();
            } else if literal && self.is_sign(at, "{") {
                let Some(close) = self.closes(at) else {
                    self.stopped = true;
                    return;
                };
                skip_to = close + 1;
                continue;
            }
            let Some(space) = self.word(at) else {
                continue;
            };
            if self.starts_command(at) {
                literal = matches!(
                    space,
                    "puts"
                        | "set"
                        | "append"
                        | "lappend"
                        | "error"
                        | "return"
                        | "list"
                        | "string"
                        | "format"
                );
            }
            if !self.is_sign(at + 1, ":") || !self.is_sign(at + 2, ":") {
                continue;
            }
            let Some(command) = self.word(at + 3) else {
                continue;
            };
            let known_space = space == "tls"
                || TCL
                    .iter()
                    .any(|(call, _, _)| call.split("::").next() == Some(space));
            if !known_space || !self.starts_command(at) || self.is_sign(at + 4, ":") {
                continue;
            }
            let end = self.end_of_command(at + 4, &mut cut);
            if space == "tls" {
                if matches!(command, "init" | "socket" | "import") {
                    self.versions_of_tcl(at, command, end);
                }
                continue;
            }
            let name = format!("{space}::{command}");
            let Some((call, algorithm, function)) = TCL.iter().find(|(call, _, _)| *call == name)
            else {
                continue;
            };
            let (cipher, how) = algorithm.rsplit_once(' ').unwrap_or((algorithm, ""));
            let outcome = match how {
                "mode" | "init" => {
                    let mode = if how == "init" {
                        self.argument_of_tcl(at + 4, end, 0).map(|word| word.start)
                    } else {
                        self.option_of_tcl(at + 4..end, "mode")
                    };
                    let word = mode
                        .and_then(|mode| self.value_of_option_of_tcl(at + 4, end, mode))
                        .map(|at| self.text(at));
                    match (word.and_then(names::mode), mode) {
                        (Some(mode), _) => match names::parse(cipher) {
                            Some(spec) => Outcome::Known(spec.mode(mode)),
                            None => Outcome::Nothing,
                        },
                        // "default to CBC mode"
                        (None, None) => known(&format!("{cipher}-CBC")),
                        (None, Some(_)) => known(cipher),
                    }
                }
                _ if *algorithm == DES_OF_TCL => Outcome::Known(AlgorithmSpec::unknown(DES_OF_TCL)),
                _ => known(algorithm),
            };
            self.settle(at, outcome, *function, (*call).to_string());
        }
        self.stopped |= cut;
    }

    /// Whether the word at a place begins a command, with `::` in front or not.
    pub(super) fn starts_command(&self, at: usize) -> bool {
        let mut start = at;
        if at >= 2 && self.is_sign(at - 1, ":") && self.is_sign(at - 2, ":") {
            start = at - 2;
        }
        let Some(previous) = start.checked_sub(1) else {
            return true;
        };
        match self.kind(previous) {
            Some(Kind::LineEnd) => true,
            Some(Kind::Sign) => matches!(self.text(previous), "[" | "{" | ";"),
            // Code inside a text stands behind it.
            Some(Kind::Text) => {
                let inside = |at: usize| {
                    self.tokens
                        .get(at)
                        .map(|token| (token.start(), token.end()))
                };
                matches!((inside(previous), inside(start)), (Some((_, end)), Some((begin, _))) if begin < end)
            }
            _ => false,
        }
    }

    /// The end of a command of Tcl that has begun.
    pub(super) fn end_of_command(&self, from: usize, cut: &mut bool) -> usize {
        let mut at = from;
        while at < self.tokens.len() && at < from + 400 {
            match self.kind(at) {
                Some(Kind::LineEnd) => break,
                Some(Kind::Sign) => match self.text(at) {
                    ";" | "]" | "}" => break,
                    "[" | "{" | "(" => at = self.closes(at).unwrap_or(at),
                    _ => {}
                },
                _ => {}
            }
            at += 1;
        }
        *cut |= at >= from + 400 && at < self.tokens.len();
        at.min(from + 400)
    }

    /// The place of the value of an option (`-mode ecb`).
    fn option_of_tcl(&self, range: Range<usize>, name: &str) -> Option<usize> {
        let mut at = range.start;
        while at + 2 < range.end {
            if self.is_sign(at, "-") && self.is_word(at + 1, name) {
                return Some(at + 2);
            }
            at = self.closes(at).unwrap_or(at) + 1;
        }
        None
    }

    /// `tls::init -ssl3 1 -tls1.2 1`: the versions that are switched on.
    fn versions_of_tcl(&mut self, at: usize, command: &str, end: usize) {
        let mut place = at + 4;
        while place + 1 < end {
            if let Some(close) = self.closes(place) {
                place = close + 1;
                continue;
            }
            // The name of an option goes over several tokens (`-tls1.1`).
            let start = self.tokens.get(place + 1).map(super::Token::start);
            if !self.is_sign(place, "-") || start.is_none() {
                place += 1;
                continue;
            }
            let mut last = place + 1;
            while last + 1 < end && self.follows_closely(last + 1) {
                last += 1;
            }
            let name = start
                .zip(self.tokens.get(last).map(super::Token::end))
                .and_then(|(start, end)| self.data.get(start..end));
            let on = self
                .value_of_option_of_tcl(at + 4, end, last + 1)
                .is_some_and(|value| {
                    matches!(
                        self.text(value).to_ascii_lowercase().as_str(),
                        "1" | "true" | "yes" | "on"
                    )
                });
            let version = VERSIONS_OF_TCL
                .iter()
                .find(|(known, _)| Some(known.as_bytes()) == name)
                .map(|(_, version)| *version);
            if let (Some(version), true) = (version, on) {
                if self.finds.len() + self.allowed.len() >= super::MOST_FINDS {
                    self.stopped = true;
                    return;
                }
                self.allowed.push(Allowed {
                    line: self.line(place),
                    version,
                    symbol: format!("tls::{command}"),
                });
            }
            place = last + 1;
        }
    }

    // ---- Haskell

    pub(super) fn calls_of_haskell(&mut self) {
        // Index the exposed names once. An empty qualifier means a bare name.
        let mut visible: HashMap<String, HashMap<&str, &HaskellName>> = HashMap::new();
        self.match_brackets();
        let mut skip: Vec<Range<usize>> = Vec::new();
        for at in 0..self.tokens.len() {
            if skip.last().is_some_and(|range| range.contains(&at)) {
                continue;
            }
            let first = at
                .checked_sub(1)
                .is_none_or(|before| self.kind(before) == Some(Kind::LineEnd));
            if !first || !self.is_word(at, "import") {
                continue;
            }
            let mut place = at + 1;
            let mut qualified = false;
            if self.is_word(place, "qualified") {
                qualified = true;
                place += 1;
            }
            // `import "crypton" Crypto.Hash`
            if self.kind(place) == Some(Kind::Text) {
                place += 1;
            }
            let Some(first) = self.word(place) else {
                continue;
            };
            let mut module = first.to_string();
            while let (true, Some(part)) = (self.is_sign(place + 1, "."), self.word(place + 2)) {
                module.push('.');
                module.push_str(part);
                place += 2;
                if module.len() > 200 {
                    break;
                }
            }
            place += 1;
            if self.is_word(place, "qualified") {
                qualified = true;
                place += 1;
            }
            let mut name = module.clone();
            if self.is_word(place, "as") {
                name = self.word(place + 1).unwrap_or("").to_string();
                place += 2;
            }
            let place = self.next(place);
            let hiding = self.is_word(place, "hiding");
            let list = self.next(place + usize::from(hiding));
            let has_list = self.is_sign(list, "(");
            let end = if has_list {
                let Some(end) = self.closes(list) else {
                    self.stopped = true;
                    return;
                };
                end + 1
            } else {
                place
            };
            skip.push(at..end);
            let Some(exports) = HASKELL.get(&module) else {
                continue;
            };
            let listed: std::collections::HashSet<_> =
                (list + 1..end).filter_map(|at| self.word(at)).collect();
            for qualifier in [Some(name.as_str()), (!qualified).then_some("")]
                .into_iter()
                .flatten()
            {
                let scope = visible.entry(qualifier.to_owned()).or_default();
                for (&word, entry) in exports {
                    if !has_list || listed.contains(word) != hiding {
                        scope.entry(word).or_insert(entry);
                    }
                }
            }
        }
        if visible.is_empty() {
            return;
        }
        let mut skip = skip.into_iter().peekable();
        for at in 0..self.tokens.len() {
            while skip.peek().is_some_and(|range| range.end <= at) {
                skip.next();
            }
            if self.stopped {
                return;
            }
            if skip.peek().is_some_and(|range| range.contains(&at)) || self.word(at).is_none() {
                continue;
            }
            if self.is_joint(at + 1) && self.follows_closely(at + 1) && self.word(at + 2).is_some()
            {
                // The first part of a longer name.
                let capital = self.text(at).starts_with(|c: char| c.is_ascii_uppercase());
                if capital && self.follows_closely(at + 2) {
                    continue;
                }
            }
            let (parts, start) = self.path(at);
            let Some((word, owner)) = parts.split_last() else {
                continue;
            };
            let near = start + 2 * owner.len() == at
                && (start + 1..=at).all(|at| self.follows_closely(at));
            let qualifier = if near { owner.join(".") } else { String::new() };
            if let Some(entry) = visible.get(&qualifier).and_then(|scope| scope.get(word)) {
                if let Some(spec) = names::parse(&entry.algorithm) {
                    self.add(at, spec, entry.function, entry.symbol.clone(), false);
                }
            }
        }
    }

    // ---- ABAP

    pub(super) fn calls_of_abap(&mut self) {
        self.match_brackets();
        // `CONSTANTS alg TYPE string VALUE 'SHA256'.`
        for at in 0..self.tokens.len() {
            if self.is_word(at, "value") && self.plain_text(at + 1).is_some() {
                let kind = (at.saturating_sub(8)..at)
                    .rev()
                    .find(|at| self.is_word(*at, "type") || self.is_word(*at, "like"));
                let name = kind.and_then(|at| self.word(at.checked_sub(1)?));
                if let Some(name) = name {
                    self.record_value(name.to_ascii_lowercase(), Some(at + 1));
                }
            } else if self.is_sign(at + 1, "=")
                && !self.is_sign(at + 2, ">")
                && (at == 0
                    || self.is_sign(at - 1, ".")
                    || self.kind(at - 1) == Some(Kind::LineEnd))
            {
                if let Some(name) = self.word(at) {
                    let literal = self.plain_text(at + 2).is_some() && self.is_sign(at + 3, ".");
                    self.record_value(name.to_ascii_lowercase(), literal.then_some(at + 2));
                }
            }
        }
        for at in 0..self.tokens.len() {
            if self.stopped {
                return;
            }
            let Some(word) = self.word(at) else {
                continue;
            };
            let class = word.to_ascii_lowercase();
            if self.is_sign(at + 1, "=") && self.is_sign(at + 2, ">") {
                let method = self.word(at + 3).unwrap_or("").to_ascii_lowercase();
                let (prefix, function) = match (class.as_str(), method.as_str()) {
                    (
                        "cl_abap_message_digest",
                        "calculate_hash_for_char" | "calculate_hash_for_raw" | "get_instance",
                    ) => ("", HASH),
                    (
                        "cl_abap_hmac",
                        "calculate_hmac_for_char" | "calculate_hmac_for_raw" | "get_instance",
                    ) => ("HMAC-", TAG),
                    _ => continue,
                };
                let range = self.statement_of_abap(at + 4);
                let outcome = self.parameter_of_abap(range, "if_algorithm", prefix, "SHA-1");
                self.settle(at, outcome, function, format!("{class}=>{method}"));
            } else if class == "function"
                && at
                    .checked_sub(1)
                    .is_some_and(|call| self.is_word(call, "call"))
            {
                let Some(module) = self.plain_text(at + 1) else {
                    continue;
                };
                let Some((name, parameter, without)) = MODULES_OF_ABAP
                    .iter()
                    .find(|(name, _, _)| name.eq_ignore_ascii_case(module))
                else {
                    continue;
                };
                let outcome = if parameter.is_empty() {
                    known(without)
                } else {
                    let range = self.statement_of_abap(at + 2);
                    self.parameter_of_abap(range, parameter, "", without)
                };
                self.settle(at, outcome, HASH, (*name).to_string());
            }
        }
    }

    /// The rest of a statement of ABAP, or what stands in its brackets.
    fn statement_of_abap(&self, from: usize) -> Range<usize> {
        if self.is_sign(from, "(") {
            return from + 1..self.closes(from).unwrap_or(from + 1);
        }
        let last = self.tokens.len().min(from + 400);
        let end = (from..last)
            .find(|at| self.is_sign(*at, ".") && !self.follows_closely(at + 1))
            .unwrap_or(last);
        from..end
    }

    /// The algorithm that a parameter gives: `if_algorithm = 'SHA256'`.
    fn parameter_of_abap(
        &self,
        range: Range<usize>,
        parameter: &str,
        prefix: &str,
        without: &str,
    ) -> Outcome {
        let value = range
            .clone()
            .find(|at| self.is_word(*at, parameter) && self.is_sign(at + 1, "="))
            .map(|at| at + 2)
            // `get_instance( 'SHA256' )`
            .or_else(|| (range.len() == 1).then_some(range.start));
        let Some(value) = value else {
            return if without.is_empty() {
                Outcome::AtRunTime
            } else {
                known(&format!("{prefix}{without}"))
            };
        };
        let text = self.plain_text(value).or_else(|| {
            let name = self.word(value)?.to_ascii_lowercase();
            self.plain_text(self.values.get(&name).copied().flatten()?)
        });
        text.map_or(Outcome::AtRunTime, |text| known(&format!("{prefix}{text}")))
    }
}

struct HaskellName {
    algorithm: String,
    function: Option<Function>,
    symbol: String,
}

type HaskellModules = HashMap<String, HashMap<&'static str, HaskellName>>;

static HASKELL: std::sync::LazyLock<HaskellModules> = std::sync::LazyLock::new(|| {
    let mut modules = HaskellModules::new();
    let mut add = |module: &str, word: &'static str, algorithm: &str, function| {
        modules.entry(module.to_owned()).or_default().insert(
            word,
            HaskellName {
                algorithm: algorithm.to_owned(),
                function,
                symbol: format!("{module}.{word}"),
            },
        );
    };
    for &(module, word, algorithm) in TYPES_OF_HASKELL {
        let function = if module == "Crypto.Hash" { HASH } else { ANY };
        add(module, word, algorithm, function);
        add(&format!("{module}.Algorithms"), word, algorithm, function);
        if module == "Crypto.Hash" {
            let legacy = format!("{module}.{word}");
            for name in ["hash", "hashlazy", "init", "start", "startlazy"] {
                add(&legacy, name, algorithm, HASH);
            }
            for name in ["hmac", "hmaclazy"] {
                add(&legacy, name, &format!("HMAC-{algorithm}"), TAG);
            }
        }
    }
    for &(module, word, algorithm, function) in FUNCTIONS_OF_HASKELL {
        add(module, word, algorithm, function);
    }
    for (module, algorithm) in [
        ("Crypto.PubKey.RSA", "RSA"),
        ("Crypto.PubKey.RSA.PKCS15", "RSA"),
        ("Crypto.PubKey.RSA.PSS", "RSA-PSS"),
        ("Crypto.PubKey.RSA.OAEP", "RSA-OAEP"),
        ("Crypto.PubKey.DSA", "DSA"),
        ("Crypto.PubKey.DH", "DH"),
        ("Crypto.PubKey.ECC.ECDSA", "ECDSA"),
        ("Crypto.PubKey.Curve25519", "X25519"),
        ("Crypto.PubKey.Ed25519", "Ed25519"),
    ] {
        for (word, function) in [
            ("generate", KEYGEN),
            ("sign", SIGN),
            ("signSafer", SIGN),
            ("verify", VERIFY),
            ("encrypt", ENCRYPT),
            ("decrypt", DECRYPT),
            ("decryptSafer", DECRYPT),
        ] {
            add(module, word, algorithm, function);
        }
    }
    modules
});

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    /// Every algorithm that a table gives by its name is read, but for those
    /// that this tool has no family for or whose name leaves it open.
    #[test]
    fn every_algorithm_of_the_tables_is_read_or_said_to_be_unknown() {
        let calls = [LUA, ERLANG, R, JULIA, DART, ADA, TCL];
        let given = calls
            .into_iter()
            .flatten()
            .map(|row| row.1)
            .chain(TYPES_OF_HASKELL.iter().map(|row| row.2))
            .chain(FUNCTIONS_OF_HASKELL.iter().map(|row| row.2))
            .chain(MODULES_OF_ABAP.iter().map(|row| row.2))
            .chain(NAMES_OF_ERLANG.iter().map(|row| row.1));
        let mut unread = BTreeSet::new();
        for written in given {
            // What the call itself says, or what is worked out for a library,
            // is no name.
            let name = written.strip_prefix("!keyed ").unwrap_or(written);
            let open = name.is_empty()
                || name.contains(['{', '!'])
                || name.ends_with(" mode")
                || name.ends_with(" init");
            if !open && names::parse(name).is_none() {
                unread.insert(name);
            }
        }
        // Keccak before it became SHA-3 is another function than SHA-3.
        let known = [
            "AES-256-IGE",
            DES_OF_TCL,
            "Keccak-224",
            "Keccak-256",
            "Keccak-384",
            "Keccak-512",
            "Tiger",
        ];
        assert_eq!(unread, BTreeSet::from(known));
    }

    /// The constructor of pointycastle without a hash takes SHA-1, the others
    /// say theirs.
    #[test]
    fn oaep_of_dart_has_the_hash_of_its_constructor() {
        for (call, name) in [
            ("OAEPEncoding(RSAEngine())", "RSA-OAEP-SHA-1"),
            ("OAEPEncoding.withSHA1(RSAEngine())", "RSA-OAEP-SHA-1"),
            ("OAEPEncoding.withSHA256(RSAEngine())", "RSA-OAEP-SHA-256"),
            ("OAEPEncoding.withSHA512(RSAEngine())", "RSA-OAEP-SHA-512"),
            (
                "OAEPEncoding.withCustomDigest(() => chosen, RSAEngine())",
                "RSA-OAEP",
            ),
        ] {
            let text =
                format!("import 'package:pointycastle/export.dart';\nfinal wrap = {call};\n");
            let found = super::super::tests::finds(Language::Dart, &text);
            assert!(found.contains(&format!("{name}@2")), "{call}: {found:?}");
        }
    }
}
