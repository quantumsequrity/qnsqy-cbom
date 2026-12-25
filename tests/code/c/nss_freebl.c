#include "blapi.h"
#include "pk11pub.h"
#include "sechash.h"
#include "keyhi.h"
#include "cryptohi.h"
/* MD2_HashBuf in a comment */
int work(unsigned char *key, unsigned char *iv, unsigned char *in, unsigned char *out, int size, PK11SymKey *sym, SECItem *param, HASH_HashType kind)
{
    HASHContext *context = HASH_Create(HASH_AlgSHA1); /* expect: SHA-1 */
    SECKEYPublicKey *public_key = 0;
    SECKEYPrivateKey *private_key;
    SGNContext *sign;
    HASH_HashBuf(HASH_AlgMD5, out, in, size); /* expect: MD5 */
    HASH_HashBuf(kind, out, in, size); /* expect: Unknown (chosen at run time) */
    SHA256_HashBuf(out, in, size); /* expect: SHA-256 */
    PK11_CreateContextBySymKey(CKM_DES3_CBC_PAD, CKA_ENCRYPT, sym, param); /* expect: 3DES-CBC */
    DES_CreateContext(key, iv, NSS_DES_EDE3_CBC, PR_TRUE); /* expect: 3DES-CBC */
    DES_CreateContext(key, iv, NSS_DES, PR_FALSE); /* expect: DES-ECB */
    AES_CreateContext(key, iv, NSS_AES_CBC, PR_TRUE, 32, 16); /* expect: AES-256-CBC */
    RC4_CreateContext(key, 16, 0, 0, 0, 0); /* expect: RC4-128 */
    private_key = SECKEY_CreateRSAPrivateKey(1024, &public_key, 0); /* expect: RSA-1024 */
    sign = SGN_NewContext(SEC_OID_PKCS1_SHA1_WITH_RSA_ENCRYPTION, private_key); /* expect: RSA-PKCS1-1.5-SHA-1 */
    return context != 0 && sign != 0;
}
