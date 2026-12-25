/* An old server module in the style of OpenSSL 0.9.8. */
#include <stdio.h>
#include <string.h>
#include <openssl/md5.h>
#include <openssl/des.h>
#include <openssl/rc4.h>
#include <openssl/rsa.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>

#define DIGEST_LEN 16
#define MD5_HEX(out, in) hex_of((out), (in), MD5_Final)

/* MD5_Init(&ctx) in a comment is no call. */
// SHA1(data, len, out) in this one neither.

static const unsigned char aes_table[4] = { 1, 2, 3, 4 };
static const char *description = "DES_ecb_encrypt(in, out, key) is what this used to call";

int session_id(const unsigned char *in, size_t len, unsigned char *out)
{
    MD5_CTX ctx;
    MD5_Init(&ctx); // expect: MD5
    MD5_Update(&ctx, in, len);
    MD5_Final(out, &ctx);
    return 0;
}

void one_shot(const unsigned char *in, size_t len)
{
    unsigned char out[20];
    SHA1(in, len, out); // expect: SHA-1
    MD4(in, len, out); // expect: MD4
    RIPEMD160(in, len, out); // expect: RIPEMD-160
}

void block(const_DES_cblock *in, DES_cblock *out, DES_key_schedule *ks, DES_cblock *iv)
{
    DES_ecb_encrypt(in, out, ks, DES_ENCRYPT); // expect: DES-ECB
    DES_ncbc_encrypt(in, out, 64, ks, iv, DES_ENCRYPT); // expect: DES-CBC
    DES_ede3_cbc_encrypt(in, out, 64, ks, ks, ks, iv, DES_ENCRYPT); // expect: 3DES-CBC
}

int stream(RC4_KEY *key, const unsigned char *in, unsigned char *out, size_t n)
{
    RC4(key, n, in, out); // expect: RC4
    return 1;
}

RSA *make_key(void)
{
    BIGNUM *e = BN_new();
    RSA *rsa = RSA_new();
    int bits = 1024;
    if (!RSA_generate_key_ex(rsa, bits, e, NULL)) // expect: RSA-1024
        return NULL;
    return RSA_generate_key(512, 3, NULL, NULL); // expect: RSA-512
}

int envelope(EVP_CIPHER_CTX *ctx, const unsigned char *key, const unsigned char *iv, int strong)
{
    const EVP_CIPHER *cipher = EVP_des_ede3_cbc(); // expect: 3DES-CBC
    if (strong)
        cipher = EVP_aes_256_gcm(); // expect: AES-256-GCM
    EVP_EncryptInit_ex(ctx, cipher, NULL, key, iv);
    return EVP_CIPHER_CTX_block_size(ctx);
}

unsigned char *tag(const void *key, int key_len, const unsigned char *in, int n, unsigned char *out)
{
    return HMAC(EVP_md5(), key, key_len, in, n, out, NULL); // expect: HMAC-MD5
}

int stretch(const char *pass, unsigned char *salt, unsigned char *out)
{
    return PKCS5_PBKDF2_HMAC(pass, -1, salt, 8, 1000, EVP_sha1(), 20, out); // expect: PBKDF2-SHA-1
}

const EVP_MD *by_name(const char *wanted)
{
    const EVP_MD *md = EVP_get_digestbyname("md5"); // expect: MD5
    if (wanted)
        md = EVP_get_digestbyname(wanted); // expect: Unknown (chosen at run time)
    return md;
}

const EVP_CIPHER *old_cipher(void)
{
    return EVP_get_cipherbyname("rc2-40-cbc"); // expect: RC2-40-CBC
}

void macro_user(char *out, const char *in)
{
    MD5_HEX(out, in); // not-seen: MD5
}
