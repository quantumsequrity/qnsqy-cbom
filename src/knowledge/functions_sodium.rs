//! Additional operations from the public headers in libsodium 1.0.22
//! (src/libsodium/include/sodium.h and its includes). No size queries,
//! version tests, comparison helpers or parameter getters.
//! crypto_auth uses HMAC-SHA-512 truncated to 32 bytes, as in
//! crypto_auth/hmacsha512256/auth_hmacsha512256.c.
use super::functions::{Library, Row};
use crate::model::Function;

// Keep the exact primitive where the model has no matching family.
// For instance, group arithmetic alone says nothing about signatures.
pub(super) const UNCLASSIFIED: &[&str] = &[
    "AEGIS-128L",
    "AEGIS-256",
    "Edwards25519",
    "HChaCha20",
    "HSalsa20",
    "IPCrypt",
    "IPCrypt-ND",
    "IPCrypt-NDX",
    "IPCrypt-PFX",
    "Keccak-p[1600]",
    "Ristretto255",
    "Salsa20/12",
    "Salsa20/8",
    "SipHash-x-2-4",
    "TurboSHAKE128",
    "TurboSHAKE256",
];

pub(super) const SODIUM: &[Row] = &[
    Row {
        library: Library::Libsodium,
        algorithm: "AEGIS-128L",
        function: Some(Function::Decrypt),
        names: "crypto_aead_aegis128l_decrypt crypto_aead_aegis128l_decrypt_detached",
    },
    Row {
        library: Library::Libsodium,
        algorithm: "AEGIS-128L",
        function: Some(Function::Encrypt),
        names: "crypto_aead_aegis128l_encrypt crypto_aead_aegis128l_encrypt_detached",
    },
    Row {
        library: Library::Libsodium,
        algorithm: "AEGIS-128L",
        function: Some(Function::Keygen),
        names: "crypto_aead_aegis128l_keygen",
    },
    Row {
        library: Library::Libsodium,
        algorithm: "AEGIS-256",
        function: Some(Function::Decrypt),
        names: "crypto_aead_aegis256_decrypt crypto_aead_aegis256_decrypt_detached",
    },
    Row {
        library: Library::Libsodium,
        algorithm: "AEGIS-256",
        function: Some(Function::Encrypt),
        names: "crypto_aead_aegis256_encrypt crypto_aead_aegis256_encrypt_detached",
    },
    Row {
        library: Library::Libsodium,
        algorithm: "AEGIS-256",
        function: Some(Function::Keygen),
        names: "crypto_aead_aegis256_keygen",
    },
    Row {
        library: Library::Libsodium,
        algorithm: "HMAC-SHA512-256",
        function: Some(Function::Tag),
        names: "crypto_auth",
    },
    Row {
        library: Library::Libsodium,
        algorithm: "HMAC-SHA512-256",
        function: Some(Function::Keygen),
        names: "crypto_auth_keygen",
    },
    Row {
        library: Library::Libsodium,
        algorithm: "HMAC-SHA512-256",
        function: Some(Function::Verify),
        names: "crypto_auth_verify",
    },
    Row {
        library: Library::Libsodium,
        algorithm: "Edwards25519",
        function: None,
        names: "crypto_core_ed25519_add crypto_core_ed25519_from_hash \
         crypto_core_ed25519_from_uniform crypto_core_ed25519_is_valid_point \
         crypto_core_ed25519_random crypto_core_ed25519_scalar_add \
         crypto_core_ed25519_scalar_complement crypto_core_ed25519_scalar_invert \
         crypto_core_ed25519_scalar_mul crypto_core_ed25519_scalar_negate \
         crypto_core_ed25519_scalar_random crypto_core_ed25519_scalar_reduce \
         crypto_core_ed25519_scalar_sub crypto_core_ed25519_sub crypto_scalarmult_ed25519 \
         crypto_scalarmult_ed25519_base crypto_scalarmult_ed25519_base_noclamp \
         crypto_scalarmult_ed25519_noclamp",
    },
    Row {
        library: Library::Libsodium,
        algorithm: "HChaCha20",
        function: None,
        names: "crypto_core_hchacha20",
    },
    Row {
        library: Library::Libsodium,
        algorithm: "HSalsa20",
        function: None,
        names: "crypto_core_hsalsa20",
    },
    Row {
        library: Library::Libsodium,
        algorithm: "Keccak-p[1600]",
        function: None,
        names: "crypto_core_keccak1600_extract_bytes crypto_core_keccak1600_init \
         crypto_core_keccak1600_permute_12 crypto_core_keccak1600_permute_24 \
         crypto_core_keccak1600_xor_bytes",
    },
    Row {
        library: Library::Libsodium,
        algorithm: "Ristretto255",
        function: None,
        names: "crypto_core_ristretto255_add crypto_core_ristretto255_from_hash \
         crypto_core_ristretto255_is_valid_point crypto_core_ristretto255_random \
         crypto_core_ristretto255_scalar_add crypto_core_ristretto255_scalar_complement \
         crypto_core_ristretto255_scalar_invert crypto_core_ristretto255_scalar_mul \
         crypto_core_ristretto255_scalar_negate crypto_core_ristretto255_scalar_random \
         crypto_core_ristretto255_scalar_reduce crypto_core_ristretto255_scalar_sub \
         crypto_core_ristretto255_sub crypto_scalarmult_ristretto255 \
         crypto_scalarmult_ristretto255_base",
    },
    Row {
        library: Library::Libsodium,
        algorithm: "Salsa20-256",
        function: None,
        names: "crypto_core_salsa20",
    },
    Row {
        library: Library::Libsodium,
        algorithm: "Salsa20/12",
        function: None,
        names: "crypto_core_salsa2012 crypto_stream_salsa2012 crypto_stream_salsa2012_xor",
    },
    Row {
        library: Library::Libsodium,
        algorithm: "Salsa20/8",
        function: None,
        names: "crypto_core_salsa208 crypto_stream_salsa208 crypto_stream_salsa208_xor",
    },
    Row {
        library: Library::Libsodium,
        algorithm: "IPCrypt",
        function: Some(Function::Decrypt),
        names: "crypto_ipcrypt_decrypt",
    },
    Row {
        library: Library::Libsodium,
        algorithm: "IPCrypt",
        function: Some(Function::Encrypt),
        names: "crypto_ipcrypt_encrypt",
    },
    Row {
        library: Library::Libsodium,
        algorithm: "IPCrypt",
        function: Some(Function::Keygen),
        names: "crypto_ipcrypt_keygen",
    },
    Row {
        library: Library::Libsodium,
        algorithm: "IPCrypt-ND",
        function: Some(Function::Decrypt),
        names: "crypto_ipcrypt_nd_decrypt",
    },
    Row {
        library: Library::Libsodium,
        algorithm: "IPCrypt-ND",
        function: Some(Function::Encrypt),
        names: "crypto_ipcrypt_nd_encrypt",
    },
    Row {
        library: Library::Libsodium,
        algorithm: "IPCrypt-ND",
        function: Some(Function::Keygen),
        names: "crypto_ipcrypt_nd_keygen",
    },
    Row {
        library: Library::Libsodium,
        algorithm: "IPCrypt-NDX",
        function: Some(Function::Decrypt),
        names: "crypto_ipcrypt_ndx_decrypt",
    },
    Row {
        library: Library::Libsodium,
        algorithm: "IPCrypt-NDX",
        function: Some(Function::Encrypt),
        names: "crypto_ipcrypt_ndx_encrypt",
    },
    Row {
        library: Library::Libsodium,
        algorithm: "IPCrypt-NDX",
        function: Some(Function::Keygen),
        names: "crypto_ipcrypt_ndx_keygen",
    },
    Row {
        library: Library::Libsodium,
        algorithm: "IPCrypt-PFX",
        function: Some(Function::Decrypt),
        names: "crypto_ipcrypt_pfx_decrypt",
    },
    Row {
        library: Library::Libsodium,
        algorithm: "IPCrypt-PFX",
        function: Some(Function::Encrypt),
        names: "crypto_ipcrypt_pfx_encrypt",
    },
    Row {
        library: Library::Libsodium,
        algorithm: "IPCrypt-PFX",
        function: Some(Function::Keygen),
        names: "crypto_ipcrypt_pfx_keygen",
    },
    Row {
        library: Library::Libsodium,
        algorithm: "BLAKE2b",
        function: Some(Function::Keyderive),
        names: "crypto_kdf_blake2b_derive_from_key crypto_kdf_derive_from_key",
    },
    Row {
        library: Library::Libsodium,
        algorithm: "BLAKE2b",
        function: Some(Function::Keygen),
        names: "crypto_kdf_keygen",
    },
    Row {
        library: Library::Libsodium,
        algorithm: "SipHash-2-4",
        function: Some(Function::Tag),
        names: "crypto_shorthash crypto_shorthash_siphash24",
    },
    Row {
        library: Library::Libsodium,
        algorithm: "SipHash-2-4",
        function: Some(Function::Keygen),
        names: "crypto_shorthash_keygen",
    },
    Row {
        library: Library::Libsodium,
        algorithm: "SipHash-x-2-4",
        function: Some(Function::Tag),
        names: "crypto_shorthash_siphashx24",
    },
    Row {
        library: Library::Libsodium,
        algorithm: "Ed25519",
        function: None,
        names: "crypto_sign_ed25519_pk_to_curve25519 crypto_sign_ed25519_sk_to_curve25519 \
         crypto_sign_ed25519_sk_to_pk crypto_sign_ed25519_sk_to_seed",
    },
    Row {
        library: Library::Libsodium,
        algorithm: "Salsa20/12",
        function: Some(Function::Keygen),
        names: "crypto_stream_salsa2012_keygen",
    },
    Row {
        library: Library::Libsodium,
        algorithm: "Salsa20/8",
        function: Some(Function::Keygen),
        names: "crypto_stream_salsa208_keygen",
    },
    Row {
        library: Library::Libsodium,
        algorithm: "TurboSHAKE128",
        function: Some(Function::Digest),
        names: "crypto_xof_turboshake128 crypto_xof_turboshake128_init \
         crypto_xof_turboshake128_init_with_domain crypto_xof_turboshake128_squeeze \
         crypto_xof_turboshake128_update",
    },
    Row {
        library: Library::Libsodium,
        algorithm: "TurboSHAKE256",
        function: Some(Function::Digest),
        names: "crypto_xof_turboshake256 crypto_xof_turboshake256_init \
         crypto_xof_turboshake256_init_with_domain crypto_xof_turboshake256_squeeze \
         crypto_xof_turboshake256_update",
    },
];
