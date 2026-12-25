/* The cryptographic services of IBM i. Qc3EncryptData in a comment. */
#include <qc3ctx.h>
#include <qc3dtaen.h>
#include <qc3hash.h>

int store(char *text, int length, char *key, char *token)
{
    Qc3_Format_ALGD0200_T algD;
    Qc3_Format_ALGD0500_T hashD;
    int keyType, keySize, returned, error = 0;
    char out[256], hash[32];

    algD.Block_Cipher_Alg = Qc3_AES;
    algD.Block_Length = 16;
    algD.Mode = Qc3_CBC;
    algD.Pad_Option = Qc3_No_Pad;
    Qc3CreateAlgorithmContext((unsigned char *)&algD, "ALGD0200", token, &error); /* expect: AES-CBC */
    Qc3EncryptData(text, &length, "DATA0100", token, "ALGD0100",
                   key, "KEYD0100", "0", " ", out, &returned, &returned, &error);
    hashD.Hash_Alg = 1;
    Qc3CalculateHash(text, &length, "DATA0100", (char *)&hashD, "ALGD0500", /* expect: MD5 */
                     "0", " ", hash, &error);
    keyType = 50;
    keySize = 1024;
    Qc3GenPKAKeyPair(&keyType, &keySize, &returned, "1", "0", key, token, /* expect: RSA-1024 */
                     "0", " ", out, &length, &returned, out, &length, &returned, &error);
    return error;
}
