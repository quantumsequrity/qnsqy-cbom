namespace Field;

using System.Security.Cryptography;
using Hash = System.Security.Cryptography.MD5;

public static class Extensions
{
    public static string ToMd5(this string value) =>
        Convert.ToHexString(MD5.HashData(Encoding.UTF8.GetBytes(value))); // expect: MD5

    public static byte[] Sign(this RSA rsa, byte[] data)
        => rsa.SignData(data, HashAlgorithmName.SHA1, RSASignaturePadding.Pkcs1); // expect: RSA-PKCS1-1.5-SHA-1

    public static ICryptoTransform Open(byte[] key, string name)
    {
        SymmetricAlgorithm algorithm = SymmetricAlgorithm.Create("TripleDES"); // expect: 3DES
        using var other = System.Security.Cryptography.RC2.Create(); // expect: RC2
        var config = (HashAlgorithm)CryptoConfig.CreateFromName(name); // expect: Unknown (chosen at run time)
        return new TripleDESCryptoServiceProvider { Mode = CipherMode.ECB }.CreateEncryptor(key, null); // expect: 3DES-ECB
    }

    public static string Hashed(string password)
        => FormsAuthentication.HashPasswordForStoringInConfigFile(password, "SHA1"); // expect: SHA-1

    /* new MD5CryptoServiceProvider() */
    public static readonly string Text = """
        MD5.Create()
        """;
}
