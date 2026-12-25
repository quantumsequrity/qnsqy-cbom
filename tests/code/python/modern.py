import os
import hashlib
import bcrypt
import nacl.secret
from argon2 import PasswordHasher
from cryptography import x509
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, hmac, keywrap, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa, x25519
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
from cryptography.hazmat.primitives.ciphers import Cipher, aead, algorithms as alg, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC as Slow

KEY_SIZE = 3072
CURVE = ec.SECP384R1()


def seal(data, nonce):
    """aead.AESGCM(key) and hashes.MD5() in a documentation."""
    key = os.urandom(32)
    box = aead.AESGCM(key)  # expect: AES-256-GCM
    other = aead.ChaCha20Poly1305(key)  # expect: ChaCha20-Poly1305
    stream = Cipher(alg.AES(os.urandom(16)), modes.CTR(nonce))  # expect: AES-128-CTR
    token = Fernet(Fernet.generate_key())  # expect: AES-128-CBC, HMAC-SHA-256
    return box, other, stream, token


def keys():
    private = rsa.generate_private_key(public_exponent=65537, key_size=KEY_SIZE)  # expect: RSA-3072
    curve = ec.generate_private_key(CURVE)  # expect: EC-P-384
    edwards = ed25519.Ed25519PrivateKey.generate()  # expect: Ed25519
    agreement = x25519.X25519PrivateKey.generate()  # expect: x25519
    quantum = MLKEM768PrivateKey.generate()  # expect: ML-KEM-768
    return private, curve, edwards, agreement, quantum


def work(private, public, data, password, salt):
    private.sign(  # expect: RSA-PSS-SHA-256
        data,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256(),
    )
    public.encrypt(  # expect: RSA-OAEP-SHA-512
        data,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA512()), algorithm=hashes.SHA512(), label=None),
    )
    HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"")  # expect: HKDF-SHA-256
    Slow(algorithm=hashes.SHA512(), length=32, salt=salt, iterations=210_000)  # expect: PBKDF2-SHA-512
    hashlib.pbkdf2_hmac("sha256", password, salt, 600_000)  # expect: PBKDF2-SHA-256
    bcrypt.hashpw(password, bcrypt.gensalt(12))  # expect: bcrypt
    PasswordHasher().hash(password)  # expect: Argon2
    nacl.secret.SecretBox(salt)  # expect: Unknown (XSalsa20), Poly1305
    hmac.HMAC(salt, hashes.SHA384())  # expect: HMAC-SHA-384


def traps(hashes, name):
    hashes.MD5()
    # hashlib.md5(b"")
    text = "from cryptography.hazmat.primitives.ciphers import algorithms.ARC4"
    supported = name in ("sha1", "md5")
    return text, supported
