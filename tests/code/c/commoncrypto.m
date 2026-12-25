#import <Foundation/Foundation.h>
#import <CommonCrypto/CommonCrypto.h>

// CC_MD2(data, length, out) in a comment
@implementation Sealer

- (NSData *)mark:(NSData *)data key:(NSData *)key {
    unsigned char out[CC_SHA256_DIGEST_LENGTH];
    CC_MD5(data.bytes, (CC_LONG)data.length, out); // expect: MD5
    CC_SHA1_CTX context;
    CC_SHA1_Init(&context); // expect: SHA-1
    CC_SHA1_Update(&context, data.bytes, (CC_LONG)data.length);
    CC_SHA1_Final(out, &context);
    CCHmac(kCCHmacAlgSHA256, key.bytes, key.length, data.bytes, data.length, out); // expect: HMAC-SHA-256
    return [NSData dataWithBytes:out length:sizeof(out)];
}

- (int)seal:(NSData *)data key:(const void *)key iv:(const void *)iv out:(void *)out size:(size_t)size {
    size_t moved = 0;
    CCCryptorStatus status = CCCrypt(kCCEncrypt, kCCAlgorithmDES, // expect: DES-ECB
        kCCOptionPKCS7Padding | kCCOptionECBMode, key, kCCKeySizeDES, NULL,
        data.bytes, data.length, out, size, &moved);
    status = CCCrypt(kCCDecrypt, kCCAlgorithmAES128, kCCOptionPKCS7Padding, key, kCCKeySizeAES256, iv, data.bytes, data.length, out, size, &moved); // expect: AES-256-CBC
    CCCryptorRef cryptor;
    CCCryptorCreate(kCCEncrypt, kCCAlgorithm3DES, 0, key, kCCKeySize3DES, iv, &cryptor); // expect: 3DES-CBC
    CCCryptorCreateWithMode(kCCEncrypt, kCCModeCTR, kCCAlgorithmAES, ccNoPadding, iv, key, kCCKeySizeAES128, NULL, 0, 0, kCCModeOptionCTR_BE, &cryptor); // expect: AES-128-CTR
    CCCryptorCreate(kCCEncrypt, kCCAlgorithmRC4, 0, key, 16, NULL, &cryptor); // expect: RC4-128
    return status;
}

- (int)any:(CCAlgorithm)algorithm key:(const void *)key out:(void *)out {
    CCCryptorRef cryptor;
    CCKeyDerivationPBKDF(kCCPBKDF2, "made up", 7, key, 8, kCCPRFHmacAlgSHA1, 1000, out, 32); // expect: PBKDF2-SHA-1
    return CCCryptorCreate(kCCEncrypt, algorithm, 0, key, 24, NULL, &cryptor); // expect: Unknown (chosen at run time)
}
@end
