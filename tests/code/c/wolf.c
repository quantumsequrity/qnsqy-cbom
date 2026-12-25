#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/hash.h>
/* wc_Md4Final(&md4, out) in a comment */
int work(byte *key, byte *iv, byte *in, byte *out, word32 size, WC_RNG *rng, int kind)
{
    wc_Md5 md5;
    Hmac hmac;
    Des3 des3;
    Aes aes;
    RsaKey rsa;
    ecc_key ecc;
    Arc4 arc4;
    wc_InitMd5(&md5); /* expect: MD5 */
    wc_Md5Update(&md5, in, size);
    wc_Md5Final(&md5, out);
    wc_ShaHash(in, size, out); /* expect: SHA-1 */
    wc_Hash(WC_HASH_TYPE_SHA384, in, size, out, 48); /* expect: SHA-384 */
    wc_Hash((enum wc_HashType)kind, in, size, out, 48); /* expect: Unknown (chosen at run time) */
    wc_HmacSetKey(&hmac, WC_SHA, key, 20); /* expect: HMAC-SHA-1 */
    wc_Des3_CbcEncrypt(&des3, out, in, size); /* expect: 3DES-CBC */
    wc_Des_EcbEncrypt((Des *)&des3, out, in, size); /* expect: DES-ECB */
    wc_AesCbcDecrypt(&aes, out, in, size); /* expect: AES-CBC */
    wc_AesGcmEncrypt(&aes, out, in, size, iv, 12, out, 16, NULL, 0); /* expect: AES-GCM */
    wc_Arc4SetKey(&arc4, key, 16); /* expect: RC4-128 */
    wc_MakeRsaKey(&rsa, 1024, WC_RSA_EXPONENT, rng); /* expect: RSA-1024 */
    wc_RsaSSL_Sign(in, size, out, 256, &rsa, rng); /* expect: RSA-PKCS1-1.5 */
    wc_RsaPSS_Sign(in, size, out, 256, WC_HASH_TYPE_SHA256, WC_MGF1SHA256, &rsa, rng); /* expect: RSA-PSS-SHA-256 */
    wc_ecc_make_key(rng, 32, &ecc); /* expect: EC */
    wc_ecc_sign_hash(in, size, out, &size, rng, &ecc); /* expect: ECDSA */
    wc_ecc_shared_secret(&ecc, &ecc, out, &size); /* expect: ECDH */
    wc_PBKDF2(out, in, 8, iv, 8, 1000, 32, WC_SHA256); /* expect: PBKDF2-SHA-256 */
    wc_PBKDF1(out, in, 8, iv, 8, 1000, 16, WC_MD5); /* expect: PBKDF1-MD5 */
    return wc_ChaCha20Poly1305_Encrypt(key, iv, NULL, 0, in, size, out, out + size); /* expect: ChaCha20-Poly1305 */
}
