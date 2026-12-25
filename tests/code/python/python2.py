import md5
import sha
from Crypto.Cipher import DES3, Blowfish


def old(data, key, iv):
    print "md5.new() in a text"
    a = md5.new(data)  # expect: MD5
    b = sha.new(data)  # expect: SHA-1
    c = DES3.new(key, DES3.MODE_CBC, iv)  # expect: 3DES-CBC
    d = Blowfish.new(key)  # expect: Blowfish
    return a.digest() + b.digest()
