/* libgcrypt, Mbed TLS, nettle, GnuTLS and libsodium. */
#include <gcrypt.h>
#include <mbedtls/des.h>
#include <mbedtls/md.h>
#include <nettle/md5.h>
#include <gnutls/crypto.h>
#include <sodium.h>

void with_gcrypt(const void *key)
{
    gcry_md_hd_t md;
    gcry_cipher_hd_t hd;
    gcry_md_open(&md, GCRY_MD_MD5, 0); // expect: MD5
    gcry_cipher_open(&hd, GCRY_CIPHER_3DES, GCRY_CIPHER_MODE_ECB, 0); // expect: 3DES-ECB
    gcry_cipher_open(&hd, GCRY_CIPHER_AES256, GCRY_CIPHER_MODE_GCM, 0); // expect: AES-256-GCM
    gcry_cipher_setkey(hd, key, 24);
}

void with_mbedtls(const unsigned char *in, unsigned char *out, int type)
{
    mbedtls_des_context des;
    mbedtls_des_init(&des);
    mbedtls_des_crypt_ecb(&des, in, out); // expect: DES-ECB
    mbedtls_md_info_from_type(MBEDTLS_MD_SHA1); // expect: SHA-1
    mbedtls_md_info_from_type(type); // expect: Unknown (chosen at run time)
}

void with_nettle(struct md5_ctx *ctx, const uint8_t *in)
{
    md5_init(ctx); // expect: MD5
    md5_update(ctx, 4, in);
}

void with_gnutls(gnutls_hash_hd_t *hash, const void *in, size_t n, void *out)
{
    gnutls_hash_init(hash, GNUTLS_DIG_MD5); // expect: MD5
    gnutls_hash_fast(GNUTLS_DIG_SHA256, in, n, out); // expect: SHA-256
}

int with_sodium(unsigned char *c, const unsigned char *m, unsigned long long n, const unsigned char *nonce, const unsigned char *k)
{
    return crypto_aead_chacha20poly1305_ietf_encrypt(c, 0, m, n, 0, 0, 0, nonce, k); // expect: ChaCha20-Poly1305
}
