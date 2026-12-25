using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using static System.Security.Cryptography.SHA384;

namespace Store;

/// <summary>Uses <see cref="HashAlgorithmName.MD5"/> nowhere.</summary>
public sealed class Vault(ECDsa signer)
{
    private const int KeyBytes = 256 / 8;
    private const int Rounds = 600_000;
    private static readonly HashAlgorithmName Digest = HashAlgorithmName.SHA512;

    public byte[] Seal(byte[] data, byte[] nonce, byte[] tag)
    {
        byte[] key = RandomNumberGenerator.GetBytes(KeyBytes);
        using var gcm = new AesGcm(key, tag.Length); // expect: AES-256-GCM
        gcm.Encrypt(nonce, data, data, tag);
        ChaCha20Poly1305 other = new(key); // expect: ChaCha20-Poly1305
        return SHA3_256.HashData(data); // expect: SHA3-256
    }

    public byte[] Open(byte[] key, byte[] data)
    {
        using var ccm = new AesCcm(key); // expect: AES-CCM
        using Aes aes = Aes.Create(); // expect: AES-128-CBC
        aes.KeySize = 128;
        aes.Mode = CipherMode.CBC;
        return aes.CreateDecryptor().TransformFinalBlock(data, 0, data.Length);
    }

    public byte[] FromPassword(string password, byte[] salt) =>
        Rfc2898DeriveBytes.Pbkdf2(password, salt, Rounds, Digest, KeyBytes); // expect: PBKDF2-SHA-512

    public byte[] Derived(byte[] secret) => HKDF.DeriveKey(HashAlgorithmName.SHA256, secret, 32); // expect: HKDF-SHA-256

    public byte[] Sign(RSA rsa, X509Certificate2 certificate, byte[] data)
    {
        rsa.Encrypt(data, RSAEncryptionPadding.OaepSHA256); // expect: RSA-OAEP-SHA-256
        rsa.SignData(data, HashAlgorithmName.SHA384, RSASignaturePadding.Pss); // expect: RSA-PSS-SHA-384
        signer.SignData(data, HashAlgorithmName.SHA256); // expect: ECDSA-SHA-256
        certificate.GetCertHash(); // expect: SHA-1
        return HashData(data); // expect: SHA-384
    }

    public void Keys()
    {
        using var rsa = RSA.Create(3072); // expect: RSA-3072
        using var curve = ECDsa.Create(ECCurve.NamedCurves.nistP384); // expect: ECDSA-P-384
        using var agreement = ECDiffieHellman.Create(ECCurve.CreateFromFriendlyName("secp256k1")); // expect: ECDH-secp256k1
        using var kem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768); // expect: ML-KEM-768
        using var signature = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87); // expect: ML-DSA-87
        using var hashes = SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaSha2_128s); // expect: SLH-DSA-SHA2-128s
    }

    public static HashAlgorithmName Named(string name) => name switch
    {
        "sha1" => HashAlgorithmName.SHA1,
        _ => throw new CryptographicException("no RSA.Create(1024) here"),
    };

    public bool Traps(HashAlgorithmName name, Stream link, SslProtocols version)
    {
        // new AesGcm(key) in a comment
        var known = new[] { HashAlgorithmName.MD5, HashAlgorithmName.SHA1 };
        var plan = new Plan { Mode = CipherMode.ECB };
        return name == HashAlgorithmName.SHA1 || (version & SslProtocols.Tls) != 0 || known.Contains(name);
    }
}

class Plan { public CipherMode Mode; }
