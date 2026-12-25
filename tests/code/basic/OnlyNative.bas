Attribute VB_Name = "OnlyNative"
' A module of Visual Basic 6 that calls Windows, and nothing else.
Private Declare Function CryptDeriveKey Lib "advapi32.dll" (ByVal hProv As Long, ByVal Algid As Long, ByVal hBaseData As Long, ByVal dwFlags As Long, phKey As Long) As Long

Public Function MakeKey(ByVal hProv As Long, ByVal kind As Long, ByVal hash As Long) As Long
    Dim key As Long
    If CryptDeriveKey(hProv, kind, hash, 0, key) = 0 Then Exit Function ' expect: Unknown (chosen at run time)
    MakeKey = key
End Function
