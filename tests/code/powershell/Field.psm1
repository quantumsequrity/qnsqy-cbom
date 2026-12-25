using namespace System.Security.Cryptography
param([string]$Algorithm = 'MD5')

Get-FileHash -Path a.iso -Algorithm $Algorithm | Format-List # expect: Unknown (chosen at run time)
get-filehash a.iso -algorithm sha512 # expect: SHA-512
$hasher = [Security.Cryptography.SHA1]::Create() # expect: SHA-1
$crypt = [MD5CryptoServiceProvider]::new() # expect: MD5
$aes = New-Object "System.Security.Cryptography.AesManaged" # expect: AES
$text = @'
New-Object System.Security.Cryptography.MD5CryptoServiceProvider
'@
$rsa = New-Object System.Security.Cryptography.RSACryptoServiceProvider(1024) # expect: RSA-1024
Write-Output "$($hasher.ComputeHash($bytes))"
