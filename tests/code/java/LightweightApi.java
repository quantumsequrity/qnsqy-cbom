package sample;

import java.math.BigInteger;
import java.security.SecureRandom;
import org.bouncycastle.crypto.*;
import org.bouncycastle.crypto.agreement.*;
import org.bouncycastle.crypto.digests.*;
import org.bouncycastle.crypto.encodings.*;
import org.bouncycastle.crypto.engines.*;
import org.bouncycastle.crypto.generators.*;
import org.bouncycastle.crypto.macs.*;
import org.bouncycastle.crypto.modes.*;
import org.bouncycastle.crypto.paddings.*;
import org.bouncycastle.crypto.params.*;
import org.bouncycastle.crypto.signers.*;

/** new MD4Digest() in a comment */
class LightweightApi {
    private static final String NOTE = "new MD2Digest()";

    byte[] digests(byte[] data) {
        Digest old = new MD5Digest(); // expect: MD5
        old.update(data, 0, data.length);
        Digest long512 = new SHA3Digest(512); // expect: SHA3-512
        ExtendedDigest ripe = new org.bouncycastle.crypto.digests.RIPEMD160Digest(); // expect: RIPEMD-160
        HMac mac = new HMac(new SHA1Digest()); // expect: HMAC-SHA-1
        return new byte[mac.getMacSize() + ripe.getDigestSize() + long512.getDigestSize()];
    }

    byte[] ciphers(byte[] key, byte[] iv, byte[] data) throws Exception {
        BufferedBlockCipher one = new PaddedBufferedBlockCipher(new CBCBlockCipher(new DESedeEngine())); // expect: 3DES-CBC
        one.init(true, new ParametersWithIV(new DESedeParameters(key), iv));
        BufferedBlockCipher plain = new PaddedBufferedBlockCipher(new BlowfishEngine(), new PKCS7Padding()); // expect: Blowfish-ECB
        AEADBlockCipher sealed = new GCMBlockCipher(new AESEngine()); // expect: AES-GCM
        BlockCipher counter = new SICBlockCipher(new TwofishEngine()); // expect: Twofish-CTR
        StreamCipher stream = new RC4Engine(); // expect: RC4
        BlockCipher feedback = CFBBlockCipher.newInstance(AESEngine.newInstance(), 128); // expect: AES-CFB
        BlockCipher engine = new CAST5Engine(); // expect: CAST5
        BufferedBlockCipher other = new BufferedBlockCipher(new OFBBlockCipher(engine, 64)); // expect: CAST5-OFB
        Mac tag = new CMac(new AESEngine()); // expect: CMAC-AES
        return new byte[plain.getOutputSize(data.length) + other.getOutputSize(1)];
    }

    BufferedBlockCipher given(BlockCipher cipher) {
        return new PaddedBufferedBlockCipher(new CBCBlockCipher(cipher)); // expect: Unknown (chosen at run time)
    }

    void keys(char[] password, byte[] salt, SecureRandom random) {
        RSAKeyPairGenerator pairs = new RSAKeyPairGenerator(); // expect: RSA
        pairs.init(new RSAKeyGenerationParameters(BigInteger.valueOf(65537), random, 1024, 80)); // expect: RSA-1024
        PBEParametersGenerator kdf = new PKCS5S2ParametersGenerator(new SHA256Digest()); // expect: PBKDF2-SHA-256
        PBEParametersGenerator older = new PKCS5S2ParametersGenerator(); // expect: PBKDF2-SHA-1
        AsymmetricBlockCipher wrap = new OAEPEncoding(new RSAEngine()); // expect: RSA-OAEP-SHA-1
        AsymmetricBlockCipher newer = new OAEPEncoding(new RSAEngine(), new SHA256Digest()); // expect: RSA-OAEP-SHA-256
        AsymmetricBlockCipher other = new OAEPEncoding(new RSAEngine(), chosen()); // expect: RSA-OAEP
        AsymmetricBlockCipher pkcs = new PKCS1Encoding(new RSAEngine()); // expect: RSA-PKCS1-1.5
        byte[] made = SCrypt.generate(new byte[8], salt, 16384, 8, 1, 32); // expect: scrypt
        BasicAgreement shared = new ECDHBasicAgreement(); // expect: ECDH
        BasicAgreement finite = new DHBasicAgreement(); // expect: FFDH
    }

    void signers() {
        Signer rsa = new RSADigestSigner(new SHA1Digest()); // expect: RSA-PKCS1-1.5-SHA-1
        Signer pss = new PSSSigner(new RSAEngine(), new SHA256Digest(), 32); // expect: RSA-PSS-SHA-256
        Signer dsa = new DSADigestSigner(new DSASigner(), new SHA1Digest()); // expect: DSA-SHA-1
        DSA curve = new ECDSASigner(); // expect: ECDSA
        Signer edwards = new Ed25519Signer(); // expect: Ed25519
    }
}
