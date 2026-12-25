#!/usr/bin/env python3
"""hashlib.md5(b"") in a text at the start is no call."""
import hashlib
import hmac
import hashlib as h
from hashlib import sha1, new as new_hash
from Crypto.Cipher import DES, AES as Rijndael, ARC4
from Crypto.PublicKey import RSA
from Crypto.Hash import MD4, HMAC

ALGORITHM = "sha1"
description = "md5 of the file"
aes_table = {"DES": 1, "RC4": 2}


def md5_of(data):
    # hashlib.sha1(data) in a comment
    return hashlib.md5(data).hexdigest()  # expect: MD5


def several(data, name, key):
    first = h.sha256(data)  # expect: SHA-256
    second = sha1(data)  # expect: SHA-1
    third = hashlib.new("ripemd160", data)  # expect: RIPEMD-160
    fourth = hashlib.new(name)  # expect: Unknown (chosen at run time)
    fifth = new_hash(ALGORITHM)  # expect: SHA-1
    return first, second, third, fourth, fifth


def tags(key, data):
    one = hmac.new(key, data, hashlib.sha1)  # expect: HMAC-SHA-1
    two = hmac.new(key, data, digestmod="md5")  # expect: HMAC-MD5
    three = hmac.new(key, data, sha1).digest()  # expect: HMAC-SHA-1
    return one, two, three


def stretch(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password, salt, 1000)  # expect: PBKDF2-SHA-256


def ciphers(key, iv, data):
    old = DES.new(key, DES.MODE_ECB)  # expect: DES-ECB
    new = Rijndael.new(key, Rijndael.MODE_CBC, iv)  # expect: AES-CBC
    stream = ARC4.new(key)  # expect: RC4
    return old, new, stream


def key():
    MD4.new(b"x")  # expect: MD4
    return RSA.generate(1024)  # expect: RSA-1024


def check(data, digest=hashlib.md5):  # expect: MD5
    return digest(data)


def traps(self, conf):
    print("hashlib.md5() is old", f"{conf} sha1")
    self.md5(conf)
    conf.new("des")
    md5 = conf["MD5"]
    return md5
