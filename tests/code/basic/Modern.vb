Imports System.Security.Cryptography

Public Class Modern
    Private Const Rounds As Integer = 250000

    Public Function Seal(secret As Byte()) As Byte()
        Dim key As Byte() = New Byte(31) {}
        RandomNumberGenerator.Fill(key)
        Dim gcm As New AesGcm(key) ' expect: AES-256-GCM
        Dim cipher As Aes = Aes.Create() ' expect: AES-ECB
        cipher.Mode = CipherMode.ECB
        Dim kdf As New Rfc2898DeriveBytes("text", secret, Rounds, HashAlgorithmName.SHA256) ' expect: PBKDF2-SHA-256
        Return sha256.HashData(secret) ' expect: SHA-256
    End Function

    Public Function Sign(rsa As RSA, data As Byte()) As Byte()
        rsa.Encrypt(data, RSAEncryptionPadding.Pkcs1) ' expect: RSA-PKCS1-1.5
        Return rsa.SignData(data, HashAlgorithmName.SHA512, RSASignaturePadding.Pkcs1) ' expect: RSA-PKCS1-1.5-SHA-512
    End Function

    Public Function Traps(name As HashAlgorithmName) As Boolean
        ' New AesGcm(key) in a comment
        Return name = HashAlgorithmName.MD5
    End Function
End Class
