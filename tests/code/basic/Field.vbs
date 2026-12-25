Option Explicit
' Set o = CreateObject("System.Security.Cryptography.SHA1Managed")
Dim crypt, bytes
Set crypt = CreateObject("System.Security.Cryptography.SHA1Managed") ' expect: SHA-1
Set bytes = WScript.CreateObject("System.Security.Cryptography.HMACMD5") ' expect: HMAC-MD5
WScript.Echo "CreateObject(""System.Security.Cryptography.DES"")"

Function Md5(text)
    Md5 = Len(text)
End Function

WScript.Echo Md5("x")
