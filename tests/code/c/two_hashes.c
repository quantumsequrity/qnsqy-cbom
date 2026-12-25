#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <wolfssl/wolfcrypt/hash.h>
/* The hash that TLS up to version 1.1 signs is two: MD5 and SHA-1. */
int work(EVP_MD_CTX *ctx, const unsigned char *in, unsigned int size, unsigned char *out)
{
    const EVP_MD *both = EVP_md5_sha1(); /* expect: MD5, SHA-1 */
    if (!EVP_DigestInit_ex(ctx, both, NULL))
        return 0;
    return wc_Hash(WC_HASH_TYPE_MD5_SHA, in, size, out, 36); /* expect: MD5, SHA-1 */
}
