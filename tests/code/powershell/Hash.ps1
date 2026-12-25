# [System.Security.Cryptography.MD5]::Create()
<#
 Get-FileHash x -Algorithm MD5
#>
$description = "Get-FileHash x -Algorithm MD5"
$name = 'SHA1'

function Get-Hash($path) {
    $a = Get-FileHash $path -Algorithm MD5 # expect: MD5
    $b = Get-FileHash -Algorithm SHA1 -Path $path # expect: SHA-1
    $md5 = [System.Security.Cryptography.MD5]::Create() # expect: MD5
    $des = New-Object System.Security.Cryptography.DESCryptoServiceProvider # expect: DES
    $sha = New-Object -TypeName System.Security.Cryptography.SHA256Managed # expect: SHA-256
    $any = [System.Security.Cryptography.HashAlgorithm]::Create($name) # expect: SHA-1
    return $a, $b
}

Write-Host "New-Object System.Security.Cryptography.RC2CryptoServiceProvider"
$aesTable = @{ MD5 = 1; SHA1 = 2 }
Get-Hash 'x'
