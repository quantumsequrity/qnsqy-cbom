"""The hash of RSA-OAEP: stated, left to the package, and known at run time."""
from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256, SHA512


def wrap(key, chosen, session):
    first = PKCS1_OAEP.new(key)  # expect: RSA-OAEP-SHA-1
    second = PKCS1_OAEP.new(key, SHA256)  # expect: RSA-OAEP-SHA-256
    third = PKCS1_OAEP.new(key, hashAlgo=SHA512)  # expect: RSA-OAEP-SHA-512
    fourth = PKCS1_OAEP.new(key, hashAlgo=chosen)  # expect: RSA-OAEP
    fifth = PKCS1_OAEP.new(key, label=b"a")  # expect: RSA-OAEP-SHA-1
    return [cipher.encrypt(session) for cipher in (first, second, third, fourth, fifth)]
