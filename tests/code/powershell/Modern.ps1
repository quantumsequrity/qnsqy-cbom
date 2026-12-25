using namespace System.Security.Cryptography

$key = [RandomNumberGenerator]::GetBytes(16)
$gcm = [System.Security.Cryptography.AesGcm]::new($key) # expect: AES-128-GCM
$hash = [SHA512]::HashData($bytes) # expect: SHA-512
$aes = [Aes]::Create() # expect: AES-256-CBC
$aes.KeySize = 256
$aes.Mode = [CipherMode]::CBC
$kdf = New-Object System.Security.Cryptography.Rfc2898DeriveBytes($password, $salt, 1000) # expect: PBKDF2-SHA-1
$curve = [ECDsa]::Create([ECCurve+NamedCurves]::nistP256) # expect: ECDSA-P-256
$signed = $rsa.SignData($bytes, [HashAlgorithmName]::SHA256, [RSASignaturePadding]::Pss) # expect: RSA-PSS-SHA-256
<# [SHA1]::HashData($bytes) #>
if ($name -eq [HashAlgorithmName]::MD5) { throw 'MD5 is not taken' }
