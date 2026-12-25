import CommonCrypto
import CryptoKit
import Foundation

// Insecure.MD5.hash(data: text) in a comment
/* and /* SHA1 */ Insecure.SHA1.hash(data: text) in a nested one */
struct Old {
    let description = "Insecure.MD5.hash(data: text)"

    func sums(_ text: Data, key: SymmetricKey) throws {
        print("the sum is \(Insecure.MD5.hash(data: text))") // expect: MD5
        var old = Insecure.SHA1() // expect: SHA-1
        old.update(data: text)
        _ = SHA256.hash(data: text) // expect: SHA-256
        _ = HMAC<Insecure.SHA1>.authenticationCode(for: text, using: key) // expect: HMAC-SHA-1
        var mac = HMAC<SHA512>(key: key) // expect: HMAC-SHA-512
        mac.update(data: text)
        _ = HKDF<SHA256>.deriveKey(inputKeyMaterial: key, outputByteCount: 32) // expect: HKDF-SHA-256
        let box = try AES.GCM.seal(text, using: key) // expect: AES-GCM
        _ = try ChaChaPoly.seal(text, using: key) // expect: ChaCha20-Poly1305
        _ = box
    }

    func keys() throws {
        _ = P256.Signing.PrivateKey() // expect: ECDSA-P-256
        _ = Curve25519.KeyAgreement.PrivateKey() // expect: x25519
        _ = Curve25519.Signing.PrivateKey() // expect: Ed25519
        _ = try MLKEM768.PrivateKey() // expect: ML-KEM-768
    }

    func c(_ bytes: UnsafeRawPointer, _ size: Int, _ key: UnsafeRawPointer, kind: CCAlgorithm) {
        var digest = [UInt8](repeating: 0, count: Int(CC_MD5_DIGEST_LENGTH))
        CC_MD5(bytes, CC_LONG(size), &digest) // expect: MD5
        var done = 0
        CCCrypt(CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithm3DES), // expect: 3DES-ECB
                CCOptions(kCCOptionPKCS7Padding | kCCOptionECBMode),
                key, kCCKeySize3DES, nil, bytes, size, &digest, 16, &done)
        CCCrypt(CCOperation(kCCEncrypt), kind, CCOptions(0), key, 16, nil, bytes, size, &digest, 16, &done) // expect: Unknown (chosen at run time)
        CCHmac(CCHmacAlgorithm(kCCHmacAlgMD5), key, 16, bytes, size, &digest) // expect: HMAC-MD5
        CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2), "made up", 7, nil, 0, // expect: PBKDF2-SHA-1
                             CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA1), 1000, &digest, 16)
    }
}
