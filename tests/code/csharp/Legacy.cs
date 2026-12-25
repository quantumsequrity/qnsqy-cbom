using System;
using System.IO;
using System.Security.Cryptography;

/// <summary>MD5.Create() in a comment.</summary>
public class Legacy
{
    private const string Name = "SHA1";
    private const string Path = @"C:\MD5.Create()\";

    public byte[] Hash(byte[] data)
    {
        using (var md5 = MD5.Create()) // expect: MD5
        {
            return md5.ComputeHash(data);
        }
    }

    public byte[] Others(byte[] data, string wanted)
    {
        var sha = new SHA1Managed(); // expect: SHA-1
        var named = HashAlgorithm.Create(Name); // expect: SHA-1
        var des = new DESCryptoServiceProvider(); // expect: DES-ECB
        des.Mode = CipherMode.ECB;
        TripleDES triple = TripleDES.Create(); // expect: 3DES
        var aes = new RijndaelManaged { KeySize = 256 }; // expect: AES-256
        var hmac = new HMACMD5(data); // expect: HMAC-MD5
        var rsa = new RSACryptoServiceProvider(1024); // expect: RSA-1024
        var pbkdf = new Rfc2898DeriveBytes("password", data, 1000); // expect: PBKDF2-SHA-1
        return SHA256.HashData(data); // expect: SHA-256
    }

    [DllImport("advapi32.dll")]
    static extern bool CryptCreateHash(IntPtr provider, uint algorithm, IntPtr key, uint flags, out IntPtr hash);

    public void Traps(Registry registry)
    {
        Console.WriteLine($"MD5.Create() of {registry} and \"DES\"");
        registry.Create("MD5");
        var description = "SHA1";
        var table = new AesTable();
    }
}

class AesTable { }
