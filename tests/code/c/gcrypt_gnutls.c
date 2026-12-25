#include <gcrypt.h>
#include <gnutls/gnutls.h>
#include <gnutls/x509.h>
#include <gnutls/abstract.h>
/* gcry_md_enable(hd, GCRY_MD_MD2) in a comment */
int work(gcry_md_hd_t hd, gcry_sexp_t *key, void *out, const void *in, size_t size, int kind)
{
    gcry_sexp_t want;
    gnutls_x509_privkey_t x;
    gnutls_dh_params_t dh;
    gcry_md_enable(hd, GCRY_MD_RMD160); /* expect: RIPEMD-160 */
    gcry_kdf_derive(in, size, GCRY_KDF_PBKDF2, GCRY_MD_SHA1, "salt", 4, 1000, 32, out); /* expect: PBKDF2-SHA-1 */
    gcry_kdf_derive(in, size, GCRY_KDF_SCRYPT, 16384, "salt", 4, 1, 32, out); /* expect: scrypt */
    gcry_md_hash_buffers(kind, 0, out, 0, 0); /* expect: Unknown (chosen at run time) */
    gcry_sexp_build(&want, NULL, "(genkey (rsa (nbits 4:1024)))"); /* expect: RSA-1024 */
    gcry_pk_genkey(key, want);
    gcry_sexp_build(&want, NULL, "(genkey (ecc (curve Ed25519)(flags eddsa)))"); /* expect: Ed25519 */
    gnutls_x509_privkey_generate(x, GNUTLS_PK_RSA, 1024, 0); /* expect: RSA-1024 */
    gnutls_x509_privkey_generate(x, GNUTLS_PK_DSA, gnutls_sec_param_to_pk_bits(GNUTLS_PK_DSA, GNUTLS_SEC_PARAM_LOW), 0); /* expect: DSA */
    gnutls_x509_crt_sign2(0, 0, x, GNUTLS_DIG_SHA1, 0); /* expect: SHA-1 */
    gnutls_dh_params_generate2(dh, 1024); /* expect: FFDH-1024 */
    gnutls_pbkdf2(GNUTLS_MAC_SHA256, in, in, 1000, out, 32); /* expect: PBKDF2-SHA-256 */
    return gnutls_privkey_sign_data2(0, GNUTLS_SIGN_RSA_SHA512, 0, in, out); /* expect: RSA-PKCS1-1.5-SHA-512 */
}
