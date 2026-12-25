Attribute VB_Name = "Module1"
Option Explicit
Private Declare Function CryptCreateHash Lib "advapi32.dll" (ByVal hProv As Long, ByVal Algid As Long, ByVal hKey As Long, ByVal dwFlags As Long, phHash As Long) As Long
Private Const CALG_MD5 = &H8003&
Private Const Description = "MD5 of the file"

' CryptCreateHash hProv, CALG_MD5, 0, 0, hHash
Public Function HashOf(ByVal hProv As Long, sText As String) As String
    Dim hHash As Long
    If CryptCreateHash(hProv, CALG_MD5, 0, 0, hHash) = 0 Then Exit Function ' expect: MD5
    REM CryptDeriveKey(hProv, CALG_RC4, hHash, 0, hKey)
    Dim oMd5 As Object
    Set oMd5 = CreateObject("System.Security.Cryptography.MD5CryptoServiceProvider") ' expect: MD5
    MsgBox "It ""says"" CALG_DES"
End Function
