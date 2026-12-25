<?php

namespace App\Security;

use App\Hash;

final class Field
{
    private const METHOD = 'AES-128-ECB';
    private $algo = 'sha512';

    public function seal(string $data, string $key): string
    {
        return \base64_encode(\openssl_encrypt($data, self::METHOD, $key)); // expect: AES-128-ECB
    }

    public function etag(array $parts): string
    {
        return '"' . \md5(serialize($parts)) . '"'; // expect: MD5
    }

    public function mac(string $data, string $key): string
    {
        return hash_hmac($this->algo, $data, $key, true); // expect: HMAC-SHA-512
    }

    public function sign(string $data, $key): string
    {
        openssl_sign($data, $signature, $key, OPENSSL_ALGO_MD5); // expect: MD5
        openssl_sign($data, $signature, $key); // expect: SHA-1
        return $signature;
    }

    public function own(): string
    {
        Hash::md5('x');
        return $this->md5('x') . "md5('{$this->algo}')";
    }

    public function store(string $password): string
    {
        return password_hash($password, PASSWORD_BCRYPT); // expect: bcrypt
    }
}
