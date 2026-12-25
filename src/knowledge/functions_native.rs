//! More rows of [`super::functions`]: names that OpenSSL has only as another
//! spelling, and the generators of random numbers that have a name of their
//! own.
//!
//! - OpenSSL: `evp.h` of 3.5 and of 1.1.1. "# define EVP_aes_128_cfb
//!   EVP_aes_128_cfb128": the name without a number is the one with the size
//!   of the block. <https://github.com/openssl/openssl/tree/openssl-3.5>
//! - Mbed TLS 3.6: `ctr_drbg.h`, `hmac_drbg.h`
//! - Nettle: the manual, "Randomness"; the headers of 3.10.1 and 4.0 for the
//!   functions that no shared library of a distribution had when the first
//!   table was made, or that were passed over there; `ml-kem.h` and `sntrup.h`
//!   of its repository, <https://git.lysator.liu.se/nettle/nettle>, read on
//!   24 December 2026. Not here are the functions that are given their cipher
//!   or hash function as a value: in a program of C their short names
//!   (`balloon`, `hmac_update`) can be those of anything else.
//! - Windows: "CNG Algorithm Identifiers", learn.microsoft.com: "Beginning
//!   with Windows Vista with SP1 and Windows Server 2008, the random number
//!   generator is based on the AES counter mode specified in the NIST SP
//!   800-90 standard."

use super::functions::{Library, Row};
use crate::model::Function;

const fn row(
    library: Library,
    algorithm: &'static str,
    function: Option<Function>,
    names: &'static str,
) -> Row {
    Row {
        library,
        algorithm,
        function,
        names,
    }
}

const SSL: Library = Library::OpenSsl;
const NETTLE: Library = Library::Nettle;
const GENERATE: Option<Function> = Some(Function::Generate);
const KEYGEN: Option<Function> = Some(Function::Keygen);
const ENCRYPT: Option<Function> = Some(Function::Encrypt);
const DECRYPT: Option<Function> = Some(Function::Decrypt);
const DIGEST: Option<Function> = Some(Function::Digest);
const TAG: Option<Function> = Some(Function::Tag);
const KEYDERIVE: Option<Function> = Some(Function::Keyderive);
const SIGN: Option<Function> = Some(Function::Sign);
const VERIFY: Option<Function> = Some(Function::Verify);
const ENCAPSULATE: Option<Function> = Some(Function::Encapsulate);
const DECAPSULATE: Option<Function> = Some(Function::Decapsulate);

/// The functions, one row for each algorithm and use.
pub(super) const NATIVE: &[Row] = &[
    row(SSL, "ARIA-128-CFB", None, "EVP_aria_128_cfb"),
    row(SSL, "ARIA-192-CFB", None, "EVP_aria_192_cfb"),
    row(SSL, "ARIA-256-CFB", None, "EVP_aria_256_cfb"),
    row(SSL, "Camellia-128-CFB", None, "EVP_camellia_128_cfb"),
    row(SSL, "Camellia-192-CFB", None, "EVP_camellia_192_cfb"),
    row(SSL, "Camellia-256-CFB", None, "EVP_camellia_256_cfb"),
    row(SSL, "CAST5-CFB", None, "EVP_cast5_cfb"),
    row(SSL, "DES-CFB", None, "EVP_des_cfb"),
    row(SSL, "DES-EDE-CFB", None, "EVP_des_ede_cfb"),
    row(SSL, "DES-EDE3-CFB", None, "EVP_des_ede3_cfb"),
    row(SSL, "IDEA-CFB", None, "EVP_idea_cfb"),
    row(SSL, "RC2-CFB", None, "EVP_rc2_cfb"),
    row(SSL, "RC5-CFB", None, "EVP_rc5_32_12_16_cfb"),
    row(SSL, "SEED-CFB", None, "EVP_seed_cfb"),
    row(SSL, "SM4-ECB", None, "EVP_sm4_ecb"),
    row(SSL, "SM4-CBC", None, "EVP_sm4_cbc"),
    row(SSL, "SM4-CFB", None, "EVP_sm4_cfb EVP_sm4_cfb128"),
    row(SSL, "SM4-OFB", None, "EVP_sm4_ofb"),
    row(SSL, "SM4-CTR", None, "EVP_sm4_ctr"),
    row(
        Library::MbedTls,
        "CTR_DRBG",
        GENERATE,
        "mbedtls_ctr_drbg_init mbedtls_ctr_drbg_seed mbedtls_ctr_drbg_random \
         mbedtls_ctr_drbg_random_with_add mbedtls_ctr_drbg_reseed",
    ),
    row(
        Library::MbedTls,
        "HMAC_DRBG",
        GENERATE,
        "mbedtls_hmac_drbg_init mbedtls_hmac_drbg_seed mbedtls_hmac_drbg_seed_buf \
         mbedtls_hmac_drbg_random mbedtls_hmac_drbg_random_with_add mbedtls_hmac_drbg_reseed",
    ),
    row(
        Library::Nettle,
        "Yarrow",
        GENERATE,
        "nettle_yarrow256_init nettle_yarrow256_seed nettle_yarrow256_random",
    ),
    row(
        Library::Nettle,
        "CTR_DRBG-AES-256",
        GENERATE,
        "nettle_drbg_ctr_aes256_init nettle_drbg_ctr_aes256_random",
    ),
    row(
        NETTLE,
        "CMAC-3DES",
        TAG,
        "nettle_cmac_des3_set_key nettle_cmac_des3_update nettle_cmac_des3_digest",
    ),
    row(
        NETTLE,
        "AES-128-SIV",
        None,
        "nettle_siv_cmac_aes128_set_key",
    ),
    row(
        NETTLE,
        "AES-128-SIV",
        ENCRYPT,
        "nettle_siv_cmac_aes128_encrypt_message",
    ),
    row(
        NETTLE,
        "AES-128-SIV",
        DECRYPT,
        "nettle_siv_cmac_aes128_decrypt_message",
    ),
    row(
        NETTLE,
        "AES-256-SIV",
        None,
        "nettle_siv_cmac_aes256_set_key",
    ),
    row(
        NETTLE,
        "AES-256-SIV",
        ENCRYPT,
        "nettle_siv_cmac_aes256_encrypt_message",
    ),
    row(
        NETTLE,
        "AES-256-SIV",
        DECRYPT,
        "nettle_siv_cmac_aes256_decrypt_message",
    ),
    row(
        NETTLE,
        "AES-128-GCM-SIV",
        ENCRYPT,
        "nettle_siv_gcm_aes128_encrypt_message",
    ),
    row(
        NETTLE,
        "AES-128-GCM-SIV",
        DECRYPT,
        "nettle_siv_gcm_aes128_decrypt_message",
    ),
    row(
        NETTLE,
        "AES-256-GCM-SIV",
        ENCRYPT,
        "nettle_siv_gcm_aes256_encrypt_message",
    ),
    row(
        NETTLE,
        "AES-256-GCM-SIV",
        DECRYPT,
        "nettle_siv_gcm_aes256_decrypt_message",
    ),
    row(
        NETTLE,
        "AES-128-XTS",
        None,
        "nettle_xts_aes128_set_encrypt_key nettle_xts_aes128_set_decrypt_key",
    ),
    row(
        NETTLE,
        "AES-128-XTS",
        ENCRYPT,
        "nettle_xts_aes128_encrypt_message",
    ),
    row(
        NETTLE,
        "AES-128-XTS",
        DECRYPT,
        "nettle_xts_aes128_decrypt_message",
    ),
    row(
        NETTLE,
        "AES-256-XTS",
        None,
        "nettle_xts_aes256_set_encrypt_key nettle_xts_aes256_set_decrypt_key",
    ),
    row(
        NETTLE,
        "AES-256-XTS",
        ENCRYPT,
        "nettle_xts_aes256_encrypt_message",
    ),
    row(
        NETTLE,
        "AES-256-XTS",
        DECRYPT,
        "nettle_xts_aes256_decrypt_message",
    ),
    row(
        NETTLE,
        "AES-128-OCB",
        None,
        "nettle_ocb_aes128_set_encrypt_key nettle_ocb_aes128_set_decrypt_key",
    ),
    row(
        NETTLE,
        "AES-128-OCB",
        ENCRYPT,
        "nettle_ocb_aes128_encrypt nettle_ocb_aes128_encrypt_message",
    ),
    row(
        NETTLE,
        "AES-128-OCB",
        DECRYPT,
        "nettle_ocb_aes128_decrypt nettle_ocb_aes128_decrypt_message",
    ),
    row(
        NETTLE,
        "UMAC-32",
        TAG,
        "nettle_umac32_set_key nettle_umac32_update nettle_umac32_digest",
    ),
    row(
        NETTLE,
        "UMAC-64",
        TAG,
        "nettle_umac64_set_key nettle_umac64_update nettle_umac64_digest",
    ),
    row(
        NETTLE,
        "UMAC-96",
        TAG,
        "nettle_umac96_set_key nettle_umac96_update nettle_umac96_digest",
    ),
    row(
        NETTLE,
        "UMAC-128",
        TAG,
        "nettle_umac128_set_key nettle_umac128_update nettle_umac128_digest",
    ),
    row(
        NETTLE,
        "Poly1305",
        TAG,
        "nettle_poly1305_mac_set_key nettle_poly1305_mac_update nettle_poly1305_mac_digest",
    ),
    row(
        NETTLE,
        "Poly1305-AES",
        TAG,
        "nettle_poly1305_aes_set_key nettle_poly1305_aes_update nettle_poly1305_aes_digest",
    ),
    row(
        NETTLE,
        "Balloon",
        KEYDERIVE,
        "nettle_balloon_sha1 nettle_balloon_sha256 nettle_balloon_sha384 nettle_balloon_sha512",
    ),
    row(
        NETTLE,
        "SHAKE128",
        DIGEST,
        "nettle_sha3_128_init nettle_sha3_128_update nettle_sha3_128_shake \
         nettle_sha3_128_shake_output",
    ),
    row(
        NETTLE,
        "SHAKE256",
        DIGEST,
        "nettle_sha3_256_shake nettle_sha3_256_shake_output",
    ),
    row(
        NETTLE,
        "MD5",
        DIGEST,
        "nettle_MD5Init nettle_MD5Update nettle_MD5Final",
    ),
    row(
        NETTLE,
        "SM3",
        DIGEST,
        "nettle_sm3_init nettle_sm3_update nettle_sm3_digest",
    ),
    row(
        NETTLE,
        "HMAC-SM3",
        TAG,
        "nettle_hmac_sm3_set_key nettle_hmac_sm3_update nettle_hmac_sm3_digest",
    ),
    row(
        NETTLE,
        "SM4",
        None,
        "nettle_sm4_set_encrypt_key nettle_sm4_set_decrypt_key nettle_sm4_crypt",
    ),
    row(NETTLE, "SM4-GCM", None, "nettle_gcm_sm4_set_key"),
    row(NETTLE, "SM4-GCM", ENCRYPT, "nettle_gcm_sm4_encrypt"),
    row(NETTLE, "SM4-GCM", DECRYPT, "nettle_gcm_sm4_decrypt"),
    row(
        NETTLE,
        "GOSTR3410",
        SIGN,
        "nettle_gostdsa_sign nettle_ecc_gostdsa_sign",
    ),
    row(
        NETTLE,
        "GOSTR3410",
        VERIFY,
        "nettle_gostdsa_verify nettle_ecc_gostdsa_verify",
    ),
    row(NETTLE, "GOSTR3410", KEYDERIVE, "nettle_gostdsa_vko"),
    row(NETTLE, "ECDSA", SIGN, "nettle_ecc_ecdsa_sign"),
    row(NETTLE, "ECDSA", VERIFY, "nettle_ecc_ecdsa_verify"),
    row(
        NETTLE,
        "RSA",
        None,
        "nettle_rsa_compute_root nettle_rsa_compute_root_tr",
    ),
    row(
        NETTLE,
        "RSA-SHA1",
        SIGN,
        "nettle_pgp_put_rsa_sha1_signature",
    ),
    row(
        NETTLE,
        "SLH-DSA-SHAKE-128s",
        KEYGEN,
        "nettle_slh_dsa_shake_128s_root nettle_slh_dsa_shake_128s_generate_keypair",
    ),
    row(
        NETTLE,
        "SLH-DSA-SHAKE-128s",
        SIGN,
        "nettle_slh_dsa_shake_128s_sign",
    ),
    row(
        NETTLE,
        "SLH-DSA-SHAKE-128s",
        VERIFY,
        "nettle_slh_dsa_shake_128s_verify",
    ),
    row(
        NETTLE,
        "SLH-DSA-SHAKE-128f",
        KEYGEN,
        "nettle_slh_dsa_shake_128f_root nettle_slh_dsa_shake_128f_generate_keypair",
    ),
    row(
        NETTLE,
        "SLH-DSA-SHAKE-128f",
        SIGN,
        "nettle_slh_dsa_shake_128f_sign",
    ),
    row(
        NETTLE,
        "SLH-DSA-SHAKE-128f",
        VERIFY,
        "nettle_slh_dsa_shake_128f_verify",
    ),
    row(
        NETTLE,
        "SLH-DSA-SHA2-128s",
        KEYGEN,
        "nettle_slh_dsa_sha2_128s_root nettle_slh_dsa_sha2_128s_generate_keypair",
    ),
    row(
        NETTLE,
        "SLH-DSA-SHA2-128s",
        SIGN,
        "nettle_slh_dsa_sha2_128s_sign",
    ),
    row(
        NETTLE,
        "SLH-DSA-SHA2-128s",
        VERIFY,
        "nettle_slh_dsa_sha2_128s_verify",
    ),
    row(
        NETTLE,
        "SLH-DSA-SHA2-128f",
        KEYGEN,
        "nettle_slh_dsa_sha2_128f_root nettle_slh_dsa_sha2_128f_generate_keypair",
    ),
    row(
        NETTLE,
        "SLH-DSA-SHA2-128f",
        SIGN,
        "nettle_slh_dsa_sha2_128f_sign",
    ),
    row(
        NETTLE,
        "SLH-DSA-SHA2-128f",
        VERIFY,
        "nettle_slh_dsa_sha2_128f_verify",
    ),
    row(
        NETTLE,
        "ML-KEM-768",
        KEYGEN,
        "nettle_ml_kem_768_generate_keypair",
    ),
    row(NETTLE, "ML-KEM-768", ENCAPSULATE, "nettle_ml_kem_768_encap"),
    row(NETTLE, "ML-KEM-768", DECAPSULATE, "nettle_ml_kem_768_decap"),
    row(
        NETTLE,
        "ML-KEM-1024",
        KEYGEN,
        "nettle_ml_kem_1024_generate_keypair",
    ),
    row(
        NETTLE,
        "ML-KEM-1024",
        ENCAPSULATE,
        "nettle_ml_kem_1024_encap",
    ),
    row(
        NETTLE,
        "ML-KEM-1024",
        DECAPSULATE,
        "nettle_ml_kem_1024_decap",
    ),
    row(
        NETTLE,
        "sntrup761",
        KEYGEN,
        "nettle_sntrup761_generate_keypair",
    ),
    row(NETTLE, "sntrup761", ENCAPSULATE, "nettle_sntrup761_encap"),
    row(NETTLE, "sntrup761", DECAPSULATE, "nettle_sntrup761_decap"),
];

/// Constants whose own words do not say the algorithm.
pub(super) const CONSTANTS_OF_GENERATORS: &[(&str, &str)] = &[
    ("BCRYPT_RNG_ALGORITHM", "CTR_DRBG"),
    ("BCRYPT_RNG_DUAL_EC_ALGORITHM", "Dual_EC_DRBG"),
];
