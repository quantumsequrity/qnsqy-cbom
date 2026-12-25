from __future__ import annotations

import binascii, hashlib, hmac
import Crypto.Cipher.DES as des
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

DIGESTS = {
    "old": hashlib.md5,  # expect: MD5
    "new": hashlib.sha512,  # expect: SHA-512
}


class Store:
    digest_name: str = "sha1"

    def one(self, value: str) -> str:
        h = hashlib.new(self.digest_name)  # expect: SHA-1
        h.update(value.encode())
        return h.hexdigest()

    def two(self, *names):
        return [hashlib.new(n) for n in names]  # expect: Unknown (chosen at run time)

    def three(self, key, message):
        return hmac.new(  # expect: HMAC-SHA-256
            key, message, "SHA256").hexdigest()

    def four(self, name):
        return getattr(hashlib, name)()  # expect: Unknown (chosen at run time)


def other(key, iv):
    cipher = Cipher(algorithms.TripleDES(key), modes.CBC(iv))  # expect: 3DES-CBC
    digest = hashes.Hash(hashes.SHA1())  # expect: SHA-1
    private = rsa.generate_private_key(public_exponent=65537, key_size=1024)  # expect: RSA-1024
    plain = des.new(key, des.MODE_CBC, iv)  # expect: DES-CBC
    return cipher, digest, private, plain
