<html>
<body>md5('x') outside of the program, it's only text</body>
<?php
// md5($password)
# sha1($password)
/* mcrypt_encrypt(MCRYPT_DES, $key, $data, MCRYPT_MODE_ECB) */

define('CIPHER', 'des-ede3-cbc');
$algorithm = 'sha1';
$description = "md5('x') in a text";
$aes_table = array('MD5' => 1, 'des' => 2);

function store($password, $salt, $method)
{
    $a = md5($password . $salt); // expect: MD5
    $b = sha1($password); // expect: SHA-1
    $c = hash('sha256', $password); // expect: SHA-256
    $d = hash($algorithm, $password); // expect: Unknown (chosen at run time)
    $e = hash($method, $password); // expect: Unknown (chosen at run time)
    $f = hash_hmac('md5', $password, $salt); // expect: HMAC-MD5
    return crypt($password, $salt); // expect: Unknown (chosen at run time)
}

function digest($data)
{
    global $algorithm;
    return hash($algorithm, $data); // expect: SHA-1
}

function ciphers($data, $key, $iv)
{
    $a = openssl_encrypt($data, CIPHER, $key, 0, $iv); // expect: 3DES-CBC
    $b = openssl_encrypt($data, 'bf-ecb', $key); // expect: Blowfish-ECB
    $c = mcrypt_encrypt(MCRYPT_DES, $key, $data, MCRYPT_MODE_ECB); // expect: DES-ECB
    $d = mcrypt_encrypt(MCRYPT_RIJNDAEL_128, $key, $data, MCRYPT_MODE_CBC, $iv); // expect: AES-CBC
    $e = mcrypt_encrypt(MCRYPT_RIJNDAEL_256, $key, $data, MCRYPT_MODE_CBC, $iv); // expect: Unknown (RIJNDAEL-256)
    $f = mcrypt_module_open('rijndael-128', '', 'ecb', ''); // expect: AES-ECB
    return hash_pbkdf2('sha1', $key, $iv, 1000); // expect: PBKDF2-SHA-1
}

class Hasher
{
    public function md5($text)
    {
        return $text;
    }
}

$hasher = new Hasher();
echo $hasher->md5('x');
echo <<<EOT
sha1('x') in a long text
EOT;
?>
<p>sha1('x')</p>
