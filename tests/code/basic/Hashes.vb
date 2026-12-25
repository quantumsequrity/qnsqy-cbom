Imports System.Security.Cryptography

Public Class Hashes
    ' MD5.Create() in a comment
    Private Const Name As String = "MD5"

    Public Function Hash(data As Byte()) As Byte()
        Dim provider As New MD5CryptoServiceProvider() ' expect: MD5
        Dim other As SHA1 = SHA1.Create() ' expect: SHA-1
        Dim cipher = New TripleDESCryptoServiceProvider() ' expect: 3DES
        Return provider.ComputeHash(data)
    End Function

    Public Function Named() As HashAlgorithm
        Return HashAlgorithm.Create(Name) ' expect: MD5
    End Function

    Public Sub Traps()
        Dim description As String = "DES.Create()"
        Console.WriteLine("RC2 and " & description)
    End Sub
End Class
