using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Macs;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Paddings;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;

// new MD2Digest() in a comment
public class BouncyClasses
{
    public byte[] Work(byte[] key, byte[] data, string chosen)
    {
        IDigest digest = new Sha1Digest(); // expect: SHA-1
        var mac = new HMac(new MD5Digest()); // expect: HMAC-MD5
        var cipher = new PaddedBufferedBlockCipher(new CbcBlockCipher(new DesEngine()), new Pkcs7Padding()); // expect: DES-CBC
        var engine = new DesEdeEngine(); // expect: 3DES
        var second = new BufferedBlockCipher(new CfbBlockCipher(engine, 8)); // expect: 3DES-CFB8
        var sealer = new GcmBlockCipher(new AesEngine()); // expect: AES-GCM
        var generator = new Pkcs5S2ParametersGenerator(new Sha512Digest()); // expect: PBKDF2-SHA-512
        var signer = new RsaDigestSigner(new Sha256Digest()); // expect: RSA-PKCS1-1.5-SHA-256
        var pairs = new RsaKeyPairGenerator(); // expect: RSA
        pairs.Init(new KeyGenerationParameters(new SecureRandom(), 1024));
        IDigest named = DigestUtilities.GetDigest("MD4"); // expect: MD4
        var text = CipherUtilities.GetCipher("RC2/CBC/PKCS7Padding"); // expect: RC2-CBC
        var other = CipherUtilities.GetCipher(chosen); // expect: Unknown (chosen at run time)
        var tag = MacUtilities.GetMac("HMAC-SHA256"); // expect: HMAC-SHA-256
        ISigner sign = SignerUtilities.GetSigner("SHA1withRSA"); // expect: RSA-PKCS1-1.5-SHA-1
        var keys = GeneratorUtilities.GetKeyPairGenerator("ECDSA"); // expect: ECDSA
        return data;
    }
}
