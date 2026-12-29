use super::tests::{finds, scanned, NOW};
use super::Language;
use crate::scan::ScanOptions;

fn found(text: &str) -> Vec<String> {
    finds(Language::Python, text)
}

#[test]
fn a_file_that_uses_only_the_package_cryptography_is_read() {
    let inv = scanned(
        &[(
            "seal.py",
            "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n\
             seal = AESGCM(key)\n",
        )],
        &ScanOptions::at(NOW),
    );
    let names: Vec<&str> = inv.assets().map(|asset| asset.name.as_str()).collect();
    assert_eq!(names, ["AES-GCM"]);
}

#[test]
fn ciphers_of_cryptography_have_their_mode_and_the_size_of_their_key() {
    let text = r#"import os
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import (
    AESGCM, AESCCM, AESSIV, AESOCB3, AESGCMSIV, ChaCha20Poly1305)
from cryptography.hazmat.decrepit.ciphers import algorithms as old
from cryptography.hazmat.decrepit.ciphers.modes import CFB, OFB

KEY_SIZE = 256 // 8

def one(data):
    key = os.urandom(KEY_SIZE)
    return Cipher(algorithms.AES(key), modes.CBC(os.urandom(16)))

def two(key):
    return Cipher(algorithms.AES(key), mode=modes.CTR(b"0" * 16), backend=None)

def three():
    key = b"\x00" * 16
    algorithm = algorithms.AES(key)
    mode = modes.GCM(os.urandom(12))
    return Cipher(algorithm, mode)

def four(key, iv):
    Cipher(old.TripleDES(key), OFB(iv))
    Cipher(old.ARC4(os.urandom(16)), mode=None)
    Cipher(algorithms.AES(os.urandom(64)), modes.XTS(iv))
    Cipher(old.Blowfish(key), CFB(iv))
    Cipher(algorithms.AES256(key), modes.ECB())
    return Cipher(self.kind(key), modes.CBC(iv))

def five(key):
    AESGCM(key)
    AESGCM(AESGCM.generate_key(bit_length=192))
    AESCCM(os.urandom(32), tag_length=8)
    AESSIV(AESSIV.generate_key(512))
    AESOCB3(key[:16])
    AESGCMSIV(os.urandom(16))
    ChaCha20Poly1305(key)
"#;
    assert_eq!(
        found(text),
        [
            "AES-256-CBC@12",
            "AES-CTR@15",
            "AES-128-GCM@21",
            "3DES-OFB@24",
            "RC4-128@25",
            "AES-256-XTS@26",
            "Blowfish-CFB@27",
            "AES-256-ECB@28",
            "Unknown (chosen at run time)@29",
            "AES-GCM@32",
            "AES-192-GCM@33",
            "AES-256-CCM@34",
            "AES-SIV@35",
            "AES-OCB@36",
            "Unknown (AES-128-GCM-SIV)@37",
            "ChaCha20-Poly1305@38",
        ]
    );
}

#[test]
fn hashes_and_tags_of_cryptography() {
    let text = r#"from cryptography.hazmat.primitives import hashes, hmac, cmac, poly1305, keywrap
from cryptography.hazmat.primitives.ciphers import algorithms
from cryptography.hazmat.primitives.twofactor.totp import TOTP
import os
digest = hashes.Hash(hashes.SHA3_256())
other = hashes.Hash(algorithm=kind)
tag = hmac.HMAC(key, hashes.SHA512_256())
tag = cmac.CMAC(algorithms.AES(os.urandom(16)))
tag = cmac.CMAC(algorithms.TripleDES(key))
tag = poly1305.Poly1305.generate_tag(key, data)
totp = TOTP(key, 8, hashes.SHA1(), 30)
keywrap.aes_key_wrap(os.urandom(32), other)
keywrap.aes_key_unwrap_with_padding(wrapping, wrapped)
KINDS = {"old": hashes.MD5, "new": hashes.SHA256()}
"#;
    assert_eq!(
        found(text),
        [
            "SHA3-256@5",
            "Unknown (chosen at run time)@6",
            "HMAC-SHA-512/256@7",
            "CMAC-AES-128@8",
            "CMAC-3DES@9",
            "Poly1305@10",
            "HMAC-SHA-1@11",
            "AES-256-KW@12",
            "AES-KWP@13",
            "MD5@14",
            "SHA-256@14",
        ]
    );
}

#[test]
fn keys_out_of_a_password_or_a_secret_have_their_hash() {
    let text = r#"from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import algorithms
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDF, HKDFExpand
from cryptography.hazmat.primitives.kdf.x963kdf import X963KDF
from cryptography.hazmat.primitives.kdf.concatkdf import ConcatKDFHash, ConcatKDFHMAC
from cryptography.hazmat.primitives.kdf.kbkdf import KBKDFHMAC, KBKDFCMAC, Mode

def of_a_password(password, salt):
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=600_000,
    )
    key = kdf.derive(password)
    return AESGCM(key)

Scrypt(salt=salt, length=32, n=2**14, r=8, p=1)
Argon2id(salt=salt, length=32, iterations=1, lanes=4, memory_cost=64 * 1024)
HKDF(hashes.SHA512(), 16, None, None)
HKDFExpand(algorithm=self.hash, length=16, info=None)
HKDF.extract(hashes.SHA384(), None, secret)
X963KDF(algorithm=hashes.SHA224(), length=32, sharedinfo=b"")
ConcatKDFHash(hashes.SHA256(), 32, None)
ConcatKDFHMAC(hashes.SHA1(), 32, None, None)
KBKDFHMAC(algorithm=hashes.SHA256(), mode=Mode.CounterMode, length=32)
KBKDFCMAC(algorithm=algorithms.AES, mode=Mode.CounterMode, length=32)
"#;
    assert_eq!(
        found(text),
        [
            "PBKDF2-SHA-256@13",
            "AES-256-GCM@20",
            "scrypt@22",
            "Argon2id@23",
            "HKDF-SHA-512@24",
            "HKDF@25",
            "HKDF-SHA-384@26",
            "SHA-224@27",
            "SHA-256@28",
            "HMAC-SHA-1@29",
            "HMAC-SHA-256@30",
            "CMAC-AES@31",
        ]
    );
}

#[test]
fn a_padding_is_named_with_its_own_hash() {
    let text = r#"from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils
key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
sealed = public.encrypt(
    message,
    padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
public.encrypt(message, padding.OAEP(padding.MGF1(hashes.SHA1()), hashes.SHA512(), None))
private.decrypt(sealed, padding.PKCS1v15())
private.sign(data, padding.PSS(mgf=padding.MGF1(hashes.SHA384()), salt_length=padding.PSS.MAX_LENGTH), hashes.SHA384())
public.verify(mark, data, padding.PKCS1v15(), hashes.SHA1())
private.sign(digest, padding.PKCS1v15(), utils.Prehashed(hashes.SHA256()))
private.sign(data, pad, hashes.SHA224())
old = padding.PSS(mgf=padding.MGF1(hashes.MD5()), salt_length=20)
private.sign(data, old, hashes.MD5())
wrapped(message, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
wrapped(message, padding.OAEP(mgf=mask, algorithm=kind, label=None))
"#;
    assert_eq!(
        found(text),
        [
            "RSA-3072@3",
            "RSA-OAEP-SHA-256@4",
            "RSA-OAEP-SHA-512@7",
            "SHA-1@7",
            "RSA-PKCS1-1.5@8",
            "RSA-PSS-SHA-384@9",
            "RSA-PKCS1-1.5-SHA-1@10",
            "RSA-PKCS1-1.5-SHA-256@11",
            "SHA-224@12",
            "RSA-PSS-MD5@14",
            "RSA-OAEP-SHA-256@15",
            "RSA-OAEP@16",
        ]
    );
}

#[test]
fn key_pairs_of_cryptography_have_their_curve_or_size() {
    let text = r#"from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dh, dsa, ec, ed25519, ed448, mldsa, mlkem, x25519
from cryptography.hazmat.primitives.asymmetric.x448 import X448PublicKey
CURVE = ec.SECP384R1()
ec.generate_private_key(CURVE)
ec.generate_private_key(ec.SECP256R1, default_backend())
ec.generate_private_key(curves[name])
ec.derive_private_key(number, ec.SECP256K1())
ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP521R1(), data)
make_private_key(ec.BrainpoolP256R1())
key.sign(data, ec.ECDSA(hashes.SHA256()))
key.verify(mark, data, ec.ECDSA(kind))
key.exchange(ec.ECDH(), peer)
dsa.generate_private_key(key_size=1024)
dsa.generate_parameters(2048)
dh.generate_parameters(generator=2, key_size=1024)
x25519.X25519PrivateKey.generate()
X448PublicKey.from_public_bytes(data)
ed25519.Ed25519PrivateKey.from_private_bytes(data)
ed448.Ed448PrivateKey.generate()
mlkem.MLKEM768PrivateKey.generate()
mldsa.MLDSA65PublicKey.from_public_bytes(data)
def typed(key: ed25519.Ed25519PublicKey, curve: ec.SECP192R1) -> ec.SECP192R1:
    if isinstance(curve, ec.SECP224R1) or curve == ec.SECP224R1:
        return None
"#;
    assert_eq!(
        found(text),
        [
            "EC-P-384@5",
            "EC-P-256@6",
            "EC@7",
            "EC-secp256k1@8",
            "EC-P-521@9",
            "EC-brainpoolP256r1@10",
            "ECDSA-SHA-256@11",
            "ECDSA@12",
            "ECDH@13",
            "DSA-1024@14",
            "DSA-2048@15",
            "FFDH-1024@16",
            "x25519@17",
            "x448@18",
            "Ed25519@19",
            "Ed448@20",
            "ML-KEM-768@21",
            "ML-DSA-65@22",
        ]
    );
}

/// A class for keys that stands in a list is called later, by a name that is
/// chosen when the program runs.
#[test]
fn a_class_for_keys_that_is_a_value_names_its_algorithm() {
    let text = r#"from cryptography.hazmat.primitives.asymmetric import ed25519, mlkem, x25519
from cryptography.hazmat.primitives.asymmetric.ed448 import Ed448PrivateKey
KINDS = {
    "curve25519": ed25519.Ed25519PrivateKey,
    "x25519": x25519.X25519PrivateKey,
}
private = KINDS[name].generate()
make(Ed448PrivateKey)
kind = mlkem.MLKEM768PublicKey if new else None
def typed(key: ed25519.Ed25519PrivateKey) -> ed25519.Ed25519PublicKey:
    if isinstance(key, (ed25519.Ed25519PrivateKey, x25519.X25519PrivateKey)):
        return key
"#;
    assert_eq!(
        found(text),
        ["Ed25519@4", "x25519@5", "Ed448@8", "ML-KEM-768@9"]
    );
}

#[test]
fn recipes_of_cryptography_are_named_by_what_they_are_made_of() {
    let text = r#"from cryptography.fernet import Fernet, MultiFernet
from cryptography.cobblestone import Cobblestone256Encryptor
from cryptography import x509
from cryptography.hazmat.primitives import hashes, hpke
from cryptography.hazmat.primitives.serialization import BestAvailableEncryption, pkcs12, pkcs7
from cryptography.hazmat.primitives.serialization import PrivateFormat
key = Fernet.generate_key()
Fernet(key).encrypt(data)
Cobblestone256Encryptor(key, context=b"")
cert = x509.CertificateBuilder().subject_name(name).sign(key, hashes.SHA256())
cert.fingerprint(hashes.SHA1())
how = (PrivateFormat.PKCS12.encryption_builder()
    .kdf_rounds(50000)
    .key_cert_algorithm(pkcs12.PBES.PBESv1SHA1And3KeyTripleDESCBC)
    .hmac_hash(hashes.SHA1()).build(password))
pkcs7.PKCS7SignatureBuilder().set_data(data).add_signer(cert, key, hashes.SHA512()).sign(form, [])
hpke.Suite(hpke.KEM.MLKEM768_X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_128_GCM)
key.private_bytes(encryption_algorithm=BestAvailableEncryption(password))
"#;
    assert_eq!(
        found(text),
        [
            "AES-128-CBC@7",
            "HMAC-SHA-256@7",
            "AES-128-CBC@8",
            "HMAC-SHA-256@8",
            "AES-256-GCM@9",
            "SHA-512@9",
            "SHA-256@10",
            "SHA-1@11",
            "3DES-CBC@14",
            "SHA-1@14",
            "SHA-1@15",
            "SHA-512@16",
            "MLKEM768-X25519@17",
            "HKDF-SHA-256@17",
            "AES-128-GCM@17",
        ]
    );
}

#[test]
fn pycryptodome_says_the_mode_the_size_and_the_hash() {
    let text = r#"from Crypto.Cipher import AES, DES3, ARC4, PKCS1_OAEP, PKCS1_v1_5, oaep, ChaCha20_Poly1305
from Cryptodome.Hash import SHA256, SHA512, HMAC, CMAC, KMAC128, SHA as OldHash
from Crypto.Random import get_random_bytes
from Crypto import Random
from Crypto.Protocol.KDF import PBKDF1, PBKDF2, HKDF, scrypt, SP800_108_Counter

key = get_random_bytes(16)
AES.new(key, AES.MODE_GCM, nonce=nonce)
AES.new(Random.new().read(32), AES.MODE_CBC, iv)
AES.new(get_random_bytes(32), 6)
AES.new(get_random_bytes(64), AES.MODE_XTS)
AES.new(b"0123456789abcdef", mode=AES.MODE_GCM_SIV)
AES.new(other, chosen)
DES3.new(key, DES3.MODE_CFB)
ARC4.new(key)
ChaCha20_Poly1305.new(key=key)
PKCS1_OAEP.new(rsa_key)
PKCS1_OAEP.new(rsa_key, hashAlgo=SHA256)
PKCS1_OAEP.new(rsa_key, SHA512.new())
PKCS1_OAEP.new(rsa_key, hashAlgo=self.hash)
PKCS1_OAEP.new(rsa_key, **settings)
oaep.new(rsa_key, hashmod=SHA256)
PKCS1_v1_5.new(rsa_key)
HMAC.new(secret, message, SHA256)
HMAC.new(secret)
HMAC.new(secret, digestmod=kind)
CMAC.new(key, ciphermod=AES)
KMAC128.new(key=key, mac_len=16)
SHA512.new(truncate="256")
OldHash.new(data)
key = PBKDF2(password, salt, 32, count=1000000, hmac_hash_module=SHA512)
PBKDF2(password, salt)
PBKDF2(password, salt, prf=lambda p, s: HMAC.new(p, s, SHA256).digest())
PBKDF1(password, salt, 16)
AES.new(HKDF(secret, 24, salt, SHA256), AES.MODE_CTR)
AES.new(scrypt(password, salt, 32, N=2**14, r=8, p=1), AES.MODE_ECB)
SP800_108_Counter(secret, 32, prf)
"#;
    assert_eq!(
        found(text),
        [
            "AES-GCM@8",
            "AES-256-CBC@9",
            "AES-256-CTR@10",
            "AES-256-XTS@11",
            "Unknown (AES-128-GCM-SIV)@12",
            "AES@13",
            "3DES-CFB8@14",
            "RC4@15",
            "ChaCha20-Poly1305@16",
            "RSA-OAEP-SHA-1@17",
            "RSA-OAEP-SHA-256@18",
            "RSA-OAEP-SHA-512@19",
            "SHA-512@19",
            "RSA-OAEP@20",
            "RSA-OAEP@21",
            "RSA-OAEP-SHA-256@22",
            "RSA-PKCS1-1.5@23",
            "HMAC-SHA-256@24",
            "HMAC-MD5@25",
            "HMAC@26",
            "CMAC-AES@27",
            "Unknown (KMAC128)@28",
            "SHA-512/256@29",
            "SHA-1@30",
            "PBKDF2-SHA-512@31",
            "PBKDF2-SHA-1@32",
            "PBKDF2@33",
            "HMAC-SHA-256@33",
            "PBKDF1-SHA-1@34",
            "AES-192-CTR@35",
            "HKDF-SHA-256@35",
            "AES-256-ECB@36",
            "scrypt@36",
            "Unknown (SP 800-108 KDF)@37",
        ]
    );
}

#[test]
fn keys_and_signatures_of_pycryptodome() {
    let text = r#"from Crypto.PublicKey import RSA, DSA, ECC, ElGamal, MLKEM, MLDSA
from Crypto.Signature import pkcs1_15, pss, DSS, eddsa, mldsa
from Crypto.Hash import SHA256, SHA1
from Crypto.Protocol.DH import key_agreement, import_x25519_public_key
from Crypto.Protocol import HPKE

def one(message):
    key = RSA.generate(3072)
    h = SHA256.new(message)
    pkcs1_15.new(key).sign(h)
    verifier = pss.new(key)
    verifier.verify(SHA1.new(message), mark)

def two(message):
    key = ECC.generate(curve="nistp384")
    signer = DSS.new(key, "fips-186-3")
    return signer.sign(SHA256.new(message))

def three(key, mark, h):
    DSS.new(key, "fips-186-3").verify(h, mark)
    DSS.new(DSA.generate(1024), "deterministic-rfc6979")
    eddsa.new(ECC.generate(curve="Ed25519"), "rfc8032")
    eddsa.new(key, "rfc8032")
    mldsa.new(MLDSA.generate(param_set=MLDSA.ML_DSA_65))

def four(data):
    RSA.import_key(data)
    ECC.construct(curve="P-256", d=1)
    ECC.generate(curve=name)
    ElGamal.generate(2048, Random.new().read)
    MLKEM.generate(param_set=MLKEM.ML_KEM_1024)
    peer = import_x25519_public_key(data)
    own = ECC.generate(curve="Curve25519")
    key_agreement(eph_priv=own, eph_pub=peer, kdf=kdf)
    key_agreement(static_priv=ECC.generate(curve="p256"), static_pub=other, kdf=kdf)
    HPKE.new(receiver_key=own, aead_id=HPKE.AEAD.AES256_GCM)
"#;
    assert_eq!(
        found(text),
        [
            "RSA-3072@8",
            "SHA-256@9",
            "RSA-PKCS1-1.5-SHA-256@10",
            "RSA-PSS-SHA-1@11",
            "SHA-1@12",
            "EC-P-384@15",
            "ECDSA-P-384-SHA-256@16",
            "SHA-256@17",
            "Unknown (DSA or ECDSA)@20",
            "DSA@21",
            "DSA-1024@21",
            "Ed25519@22",
            "EdDSA@23",
            "ML-DSA-65@24",
            "RSA@27",
            "EC-P-256@28",
            "EC@29",
            "ElGamal-2048@30",
            "ML-KEM-1024@31",
            "x25519@32",
            "x25519@33",
            "x25519@34",
            "ECDH-P-256@35",
            "EC-P-256@35",
            "x25519@36",
            "AES-256-GCM@36",
        ]
    );
}

#[test]
fn what_only_looks_like_a_call_of_cryptography_gives_nothing() {
    let text = r#"from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature
from mine.hashes import SHA1
from mine import algorithms, ec, padding, hashes
import mine.cryptography as other
"""AESGCM(key) in a text; hashes.SHA1() too"""
# AESGCM(key)
print("AESGCM(key)", f"{name} SHA1()")
SHA1()
algorithms.TripleDES(key)
ec.generate_private_key(ec.SECP256R1())
other.hashes.MD5()
key.sign(data, padding.PSS(), hashes.SHA1())
def seal(kind: AESGCM) -> AESGCM:
    assert isinstance(kind, AESGCM)
serialization.load_pem_private_key(data, password=None)
class AESCCM:
    pass
AESCCM(key)
"#;
    assert_eq!(found(text), Vec::<String>::new());
}

#[test]
fn a_variable_with_several_values_or_from_outside_is_not_followed() {
    let text = r#"import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY = os.urandom(32)

def one(KEY):
    return AESGCM(KEY)

def two():
    key = os.urandom(16)
    if strong:
        key = os.urandom(32)
    return AESGCM(key)

def three(rows):
    for key in rows:
        AESGCM(key)
    key, iv = os.urandom(16), os.urandom(12)

def four():
    key, iv = os.urandom(16), os.urandom(12)
    AESGCM(key)
    AESGCM(KEY)

def five():
    global SET
    SET = os.urandom(16)

SET = os.urandom(32)

def six():
    AESGCM(SET)
    with open(name) as key:
        AESGCM(key)

def seven():
    key = os.urandom(16)
    key += b"0" * 8
    AESGCM(key)

class A:
    size = 16
    def __init__(self):
        self.key = os.urandom(self.size)
    def seal(self):
        size = 99
        return AESGCM(self.key)

class B:
    def __init__(self, secret):
        self.secret = secret
    def seal(self):
        return AESGCM(self.secret)
"#;
    assert_eq!(
        found(text),
        [
            "AES-GCM@7",
            "AES-GCM@13",
            "AES-GCM@17",
            "AES-128-GCM@22",
            "AES-256-GCM@23",
            "AES-GCM@32",
            "AES-GCM@34",
            "AES-GCM@39",
            "AES-128-GCM@47",
            "AES-GCM@53",
        ]
    );
}

#[test]
fn cut_and_hostile_files_end() {
    let whole = "from cryptography.hazmat.primitives.asymmetric import padding, ec\n\
                 from cryptography.hazmat.primitives import hashes\n\
                 key = b'\\x00' * 32\nkey.sign(data, padding.PSS(mgf=padding.MGF1(hashes.SHA256())), \
                 hashes.SHA256())\nec.generate_private_key(ec.SECP256R1())\n";
    for end in 0..whole.len() {
        found(&whole[..end]);
    }
    // A name that stands for itself, twice over.
    let mut text = String::from(
        "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\nx = x + x + x + x\n",
    );
    for _ in 0..2_000 {
        text.push_str("AESGCM(x)\n");
    }
    let start = crate::worktime::used();
    assert!(!found(&text).is_empty());
    // Values inside values, brackets inside brackets, and no end of either.
    let deep = format!(
        "from cryptography.hazmat.primitives import hashes\nhashes.Hash({}{}",
        "(".repeat(20_000),
        "a.b(".repeat(20_000)
    );
    found(&deep);
    let wide = format!(
        "from cryptography.hazmat.primitives import hashes\n{}",
        "a = [hashes.SHA1, ".repeat(40_000)
    );
    found(&wide);
    assert!((crate::worktime::used() - start).as_secs() < 20);
}

/// The entries of one file with what their places say, and the rules of the
/// findings about each.
pub(super) fn report_of(file: &str, text: &str) -> Vec<String> {
    let inv = scanned(&[(file, text)], &ScanOptions::at(NOW));
    let mut said = Vec::new();
    for asset in inv.assets() {
        for place in &asset.occurrences {
            let context = place.context.as_deref().unwrap_or("");
            let context = context
                .trim_end_matches("call in source code; whether it ever runs is not known")
                .trim_end_matches(": ");
            let line = place.line.unwrap_or(0);
            said.push((line, format!("{}@{line} {context}", asset.name)));
        }
    }
    said.sort();
    let mut said: Vec<String> = said
        .into_iter()
        .map(|(_, text)| text.trim_end().to_string())
        .collect();
    let mut rules: Vec<String> = inv
        .findings
        .iter()
        .filter(|finding| !finding.rule.starts_with("quantum/"))
        .map(|finding| format!("{}: {}", finding.asset_name, finding.rule))
        .collect();
    rules.sort();
    said.extend(rules);
    said
}

fn report(text: &str) -> Vec<String> {
    report_of("program.py", text)
}

#[test]
fn password_functions_are_read_with_their_rounds() {
    let text = r#"import hashlib, bcrypt, argon2, os
from argon2 import PasswordHasher, Type
from argon2.low_level import hash_secret_raw
from passlib.hash import sha256_crypt, pbkdf2_sha256, des_crypt as old
from passlib.context import CryptContext

ROUNDS = 600_000
hashlib.pbkdf2_hmac("sha256", password, salt, ROUNDS)
hashlib.pbkdf2_hmac("sha1", password, salt, iterations=100, dklen=32)
hashlib.pbkdf2_hmac(name, password, salt, count)
hashlib.scrypt(password, salt=salt, n=2**14, r=8, p=1)
bcrypt.hashpw(password, bcrypt.gensalt(rounds=6))
bcrypt.checkpw(password, stored)
bcrypt.kdf(password, salt, 32, 100)
PasswordHasher()
PasswordHasher(time_cost=2, memory_cost=19456, parallelism=1, type=Type.I)
hash_secret_raw(password, salt, 3, 65536, 4, 32, Type.ID)
sha256_crypt.using(rounds=5000).hash(password)
pbkdf2_sha256.verify(password, stored)
old.hash(password)
CryptContext(schemes=["bcrypt", "md5_crypt", "plaintext"], bcrypt__rounds=12)
SCHEMES = ("ldap_salted_sha1", pbkdf2_sha256)
CryptContext(SCHEMES)
"#;
    assert_eq!(
        report(text),
        [
            "PBKDF2-SHA-256@8 600000 iterations",
            "PBKDF2-SHA-1@9 100 iterations",
            "PBKDF2@10 the hash is chosen at run time",
            "scrypt@11 n 16384, r 8, p 1",
            "bcrypt@12 cost 6",
            "bcrypt@13",
            "bcrypt-pbkdf@14 rounds 100",
            "Argon2@15",
            "Argon2i@16 passes 2, KiB 19456, lanes 1",
            "Argon2id@17 passes 3, KiB 65536, lanes 4",
            "sha256crypt@18 rounds 5000",
            "PBKDF2-SHA-256@19",
            "descrypt@20",
            "bcrypt@21 rounds 12",
            "md5crypt@21",
            "PBKDF2-SHA-256@22",
            "SHA-1@22",
            "PBKDF2-SHA-1: lifecycle/hash-function-ends",
            "PBKDF2-SHA-1: protection/low-iteration-count",
            "PBKDF2: review/not-identified",
            "SHA-1: lifecycle/hash-function-ends",
            "SHA-1: weak/sha1-call",
            "descrypt: weak/password-hash",
            "md5crypt: weak/password-hash",
        ]
    );
}

#[test]
fn of_several_calls_the_one_with_the_fewest_rounds_is_judged() {
    let call = |rounds: u32| {
        format!("import hashlib\nhashlib.pbkdf2_hmac('sha256', password, salt, {rounds})\n")
    };
    for (first, second) in [(600_000, 500), (500, 600_000)] {
        let inv = scanned(
            &[("a.py", &call(first)), ("b.py", &call(second))],
            &ScanOptions::at(NOW),
        );
        let found: Vec<&str> = inv
            .findings
            .iter()
            .filter(|finding| finding.rule == "protection/low-iteration-count")
            .map(|finding| finding.message.as_str())
            .collect();
        assert_eq!(found.len(), 1);
        assert!(found[0].contains("with 500 iterations"), "{}", found[0]);
        assert!(found[0].contains("whether the call ever runs is not known"));
    }
}

#[test]
fn nacl_ssh_and_pyopenssl_are_read() {
    let text = r#"import nacl.secret, nacl.utils
from nacl.public import PrivateKey, Box
from nacl import signing, pwhash
import paramiko
from OpenSSL import crypto

nacl.secret.SecretBox(key)
PrivateKey.generate()
Box(mine, theirs)
signing.SigningKey.generate()
pwhash.argon2id.kdf(32, password, salt)
paramiko.RSAKey.generate(1024)
paramiko.ECDSAKey.generate(bits=384)
paramiko.Ed25519Key.from_private_key_file(name)
client = paramiko.SSHClient()
client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
pair = crypto.PKey()
pair.generate_key(crypto.TYPE_RSA, 2048)
certificate.sign(pair, "sha1")
certificate.digest("sha256")
"#;
    assert_eq!(
        report(text),
        [
            "Poly1305@7",
            "Unknown (XSalsa20)@7",
            "x25519@8",
            "Poly1305@9",
            "Unknown (XSalsa20)@9",
            "x25519@9",
            "Ed25519@10",
            "Argon2id@11",
            "RSA-1024@12",
            "EC-P-384@13",
            "Ed25519@14",
            "SSH@15 makes connections, the version is left to the library",
            "SSH, the check of the other end switched off@16 takes the key of a host that is not known \
             (AutoAddPolicy)",
            "RSA-2048@18",
            "SHA-1@19 in a signature, the kind of its key not in the call",
            "SHA-256@20",
            "RSA-1024: weak/key-size",
            "SHA-1: review/not-identified",
            "SHA-1: weak/sha1-signature",
            "SSH, the check of the other end switched off: weak/peer-not-checked",
            "Unknown (XSalsa20): review/not-identified",
        ]
    );
}

#[test]
fn tls_has_its_versions_its_ciphers_and_whether_the_server_is_checked() {
    let text = r#"import ssl
context = ssl.SSLContext(ssl.PROTOCOL_TLSv1)
context.minimum_version = ssl.TLSVersion.TLSv1_2
context.options |= ssl.OP_NO_TLSv1
context.options &= ~ssl.OP_NO_SSLv3
context.set_ecdh_curve("prime256v1")

def client():
    other = ssl.create_default_context()
    other.check_hostname = False
    other.verify_mode = ssl.CERT_NONE
    return other

def server():
    mine = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    mine.verify_mode = ssl.CERT_NONE
    mine.load_cert_chain("a.pem")

ssl._create_default_https_context = ssl._create_unverified_context
ssl.wrap_socket(s, ssl_version=ssl.PROTOCOL_SSLv3, cert_reqs=ssl.CERT_REQUIRED)
if context.verify_mode == ssl.CERT_NONE:
    pass
"#;
    let name =
        "the library does not check the name in the certificate of the server (check_hostname)";
    assert_eq!(
        report(text),
        [
            "TLS 1.0@2 allows TLS 1.0".to_string(),
            "TLS 1.2@3 allows TLS 1.2".to_string(),
            "SSL 3.0@5 allows SSL 3.0".to_string(),
            "ECDH-P-256@6".to_string(),
            "TLS@9 makes connections, the version is left to the library".to_string(),
            format!("TLS, the check of the other end switched off@10 {name}"),
            "TLS, the check of the other end switched off@11 the library does not check the certificate of the server \
             (CERT_NONE)"
                .to_string(),
            "TLS@15 makes connections, the version is left to the library".to_string(),
            "TLS, the check of the other end switched off@19 the library does not check the certificate of the server"
                .to_string(),
            "SSL 3.0@20 allows SSL 3.0".to_string(),
            "SSL 3.0: weak/protocol-version".to_string(),
            "TLS 1.0: weak/protocol-version".to_string(),
            "TLS, the check of the other end switched off: weak/peer-not-checked".to_string(),
        ]
    );
    let text = r#"from OpenSSL import SSL
context = SSL.Context(SSL.TLSv1_1_METHOD)
context.set_verify(SSL.VERIFY_NONE, check)
context.set_cipher_list(b"RC4-SHA:AES128-SHA")
"#;
    let said = report(text);
    for line in [
        "TLS 1.1@2 allows TLS 1.1",
        "TLS, the check of the other end switched off@3 the library does not check the certificate of the server \
         (VERIFY_NONE)",
        "RC4-128@4",
        "AES-128-CBC@4",
        "TLS settings: pyOpenSSL, program.py: weak/rc4",
    ] {
        assert!(
            said.iter().any(|said| said.starts_with(line)),
            "{line}: {said:?}"
        );
    }
}

#[test]
fn a_key_from_the_generator_for_games_is_said() {
    let text = r#"import random, secrets, string
from Crypto.Cipher import AES
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
key = bytes(random.getrandbits(8) for _ in range(16))
AES.new(key, AES.MODE_GCM)
AESGCM(random.randbytes(32))
AESGCM(secrets.token_bytes(32))
AESGCM(random.SystemRandom().randbytes(16))
AESGCM(KEYS[random.randrange(4)])
AESGCM(derive(random.random()))
wait = random.random()
"#;
    assert_eq!(
        report(text),
        [
            "Unknown (Mersenne Twister)@5 a key is made with it",
            "AES-GCM@6",
            "AES-256-GCM@7",
            "Unknown (Mersenne Twister)@7 a key is made with it",
            "AES-256-GCM@8",
            "AES-GCM@9",
            "AES-GCM@10",
            "AES-GCM@11",
            "Unknown (Mersenne Twister): weak/random-key",
        ]
    );
}

#[test]
fn what_only_looks_like_these_libraries_is_not_reported() {
    for text in [
        // Functions of the same name from another package.
        "from mypackage import bcrypt, ssl, hashlib\nbcrypt.hashpw(a, b)\nssl.wrap_socket(s)\n",
        "import ssl_tools as ssl\nssl.SSLContext(ssl.PROTOCOL_SSLv3)\nssl.CERT_NONE\n",
        // Names in texts and comments.
        "import ssl\n# ssl.wrap_socket(s)\nx = 'ssl.PROTOCOL_SSLv3'\n\"\"\"ssl.wrap_socket(s)\"\"\"\n",
        // Tables and comparisons of versions are no connections.
        "import ssl\nif version == ssl.PROTOCOL_SSLv3 or v in (ssl.TLSVersion.TLSv1,):\n    pass\n",
        "import ssl\ndef f(verify_mode=ssl.CERT_NONE, check_hostname=False):\n    pass\n",
        // A server that asks its clients for no certificate.
        "import ssl\nc.load_cert_chain(a)\nc.verify_mode = ssl.CERT_NONE\n",
        // Fields of a class of the file.
        "import ssl\nclass A:\n    def f(self):\n        self.check_hostname = False\n",
        "from passlib.hash import plaintext\nplaintext.hash(a)\n",
        "import random\nrandom.randbytes(16)\n",
        "import paramiko\nx = paramiko.RSAKey\n",
    ] {
        assert_eq!(report(text), Vec::<String>::new(), "{text}");
    }
}

#[test]
fn a_name_of_a_function_is_not_the_import_of_the_file() {
    let text = r#"from cryptography.hazmat.primitives import hashes
from Crypto.Cipher import AES
import hashlib, random
def f(hashes):
    hashes.MD5()
def g(AES, key):
    return AES.new(key, AES.MODE_ECB)
def h():
    hashlib = other()
    hashlib.md5(b"")
    for hashes in all:
        hashes.SHA1()
def i():
    hashes.SHA224()
    def j():
        return hashes.SHA256()
class A:
    AES = None
    def k(self, key):
        return AES.new(key, AES.MODE_CBC)
def l(random):
    AES.new(random.randbytes(16), AES.MODE_CTR)
def m():
    AES.new(random.randbytes(16), AES.MODE_CTR)
"#;
    // The size of a key is not known where `random` is an argument.
    assert_eq!(
        report(text),
        [
            "SHA-224@14",
            "SHA-256@16",
            "AES-CBC@20",
            "AES-CTR@22",
            "AES-128-CTR@24",
            "Unknown (Mersenne Twister)@24 a key is made with it",
            "SHA-224: lifecycle/hash-function-ends",
            "Unknown (Mersenne Twister): weak/random-key",
        ]
    );
    // Also where the names of a library may come from anywhere.
    let text = "from other import *\ndef f(hashlib):\n    hashlib.md5(b'')\n";
    assert_eq!(report(text), Vec::<String>::new());
}

#[test]
fn what_a_star_import_gives_is_known_for_some_modules() {
    for (text, found) in [
        (
            "from hashlib import *\nmd5(b'')\nnew('sha1')\nfrom socket import *\nsha256(b'')\n",
            vec!["MD5@2", "SHA-1@3", "SHA-256@5"],
        ),
        (
            "from Crypto.Cipher import *\nAES.new(key, AES.MODE_ECB)\n",
            vec!["AES-ECB@2"],
        ),
        (
            "from cryptography.hazmat.primitives.asymmetric.rsa import *\nRSAPublicNumbers(e, n)\n",
            vec!["RSA@2"],
        ),
        (
            "from hashlib import *\nfrom Crypto.Hash import *\nMD4.new()\nmd5(b'')\n",
            vec!["MD4@3", "MD5@4"],
        ),
        (
            "from mine import *\nfrom hashlib import *\nmd5(b'')\n",
            vec!["MD5@3"],
        ),
        // Behind these the name may be another one.
        (
            "from hashlib import *\nfrom mine import *\nmd5(b'')\n",
            vec![],
        ),
        (
            "from hashlib import *\nfrom .mine import *\nmd5(b'')\n",
            vec![],
        ),
        (
            "from hashlib import *\ndef md5(a): pass\nmd5(b'')\n",
            vec![],
        ),
        ("from hashlib import *\nmd5 = None\nmd5(b'')\n", vec![]),
        ("from hashlib import *\ndef f(md5): md5(b'')\n", vec![]),
        ("from os import *\nmd5(b'')\n", vec![]),
    ] {
        let said: Vec<String> = report(text)
            .into_iter()
            .filter(|said| !said.contains(": weak/") && !said.contains(": lifecycle/"))
            .collect();
        assert_eq!(said, found, "{text}");
    }
}

#[test]
fn a_variable_that_holds_a_part_of_a_library_is_followed() {
    let text = r#"import hashlib
from Crypto.Cipher import AES, DES
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dh, dsa, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
class A:
    cipher = AES
    digest = hashlib.sha512
    library = hashes
    other = AES
    third = AES
    kind = algorithms.AES
    def one(self, key):
        self.cipher.new(key, AES.MODE_CBC)
        self.digest(b"")
        self.library.SHA384()
        self.other.new(key, AES.MODE_CBC)
        self.third.new(key, AES.MODE_CBC)
        Cipher(self.kind(key), modes.CTR(n))
        hashes.Hash(self.library.SHA3_256())
    def two(self):
        self.keys = rsa
        return self.keys.generate_private_key(public_exponent=3, key_size=4096)
    def three(self, cipher):
        return cipher.new(key, AES.MODE_CBC)
A().other = DES
setattr(A, "third", DES)
parameters = dh.generate_parameters(generator=2, key_size=3072)
parameters.generate_private_key()
small = dsa.generate_parameters(2048).generate_private_key()
unknown.generate_private_key()
"#;
    // What `self.digest` is stands in line 8. Which cipher `other` and
    // `third` are is not settled: both that the program names are listed.
    assert_eq!(
        report(text),
        [
            "SHA-512@8",
            "AES@10",
            "AES@11",
            "AES-CBC@14",
            "SHA-384@16",
            "AES-CTR@19",
            "SHA3-256@20",
            "RSA-4096@23",
            "DES@26",
            "DES@27",
            "FFDH-3072@28",
            "FFDH-3072@29",
            "DSA-2048@30",
            "DES: weak/des",
            "DSA-2048: weak/dsa",
        ]
    );
}

#[test]
fn a_text_at_the_start_of_a_function_does_not_end_it() {
    let text = r#"from Crypto.Hash import SHA1
from Crypto.Cipher import AES
import os
def f(password, kind=None):
    """What it does: 'kind' is SHA1.

At the start of a line."""
    if not kind:
        kind = SHA1
    return kind.new(password)
def g():
    r'''Text
'''
    key = os.urandom(16)
    return AES.new(key, AES.MODE_CBC)
class A:
	"""A tab."""
	def h(self):
		u"Text"
		key = os.urandom(32)
		return AES.new(key, AES.MODE_CBC)
"#;
    // The hash of `f` may come from a caller: line 10 names none.
    assert_eq!(
        report(text)[..3],
        ["SHA-1@9", "AES-128-CBC@15", "AES-256-CBC@21"]
    );
}

#[test]
fn a_module_or_a_class_is_named_where_it_is_a_value() {
    let text = r#"from Crypto.Hash import (
    MD5, SHA1,
    SHA256)
from hashlib import sha384, sha512; import hashlib
from cryptography.hazmat.primitives.hashes import SHA224
from cryptography.hazmat.primitives import hashes
def f(password, kind=None):
    kind = kind or MD5
    if kind in (MD5, SHA1, hashes.MD5) or kind not in [SHA1]: raise kind
    if kind == SHA1 or isinstance(kind, (SHA1, (SHA224, hashes.MD5))): return None
    return g(password, SHA256)
class Own(SHA224): pass
class Other(hashes.SHA3_256): pass
KINDS = {"a": sha384, sha512: "b"}; hashlib.sha1 or kind; kind == hashlib.md5
for kind in (sha512, SHA224): print(kind.name)
def g(password, kind=SHA1): return g(password)
def h(password, SHA1): return g(password, SHA1)
"#;
    assert_eq!(
        report(text),
        [
            "MD5@8",
            "SHA-256@11",
            "SHA-384@14",
            "SHA-224@15",
            "SHA-512@15",
            "SHA-1@16",
            "MD5: weak/broken-hash",
            "SHA-1: lifecycle/hash-function-ends",
            "SHA-1: weak/sha1-call",
            "SHA-224: lifecycle/hash-function-ends",
        ]
    );
}

#[test]
fn an_import_means_something_where_it_stands() {
    // Two functions with an import of their own.
    let text = r#"from hashlib import md5
def f(x):
    from mylib import md5, AES
    return md5(x), AES.new(x)
def g(x):
    from Crypto.Cipher import AES
    return md5(x), AES.new(x, AES.MODE_CBC)
def h():
    try:
        from cryptography.hazmat.decrepit.ciphers import (
            algorithms as old,
        )
    except ImportError:
        old = algorithms
    return Cipher(old.ARC4(bytes(16)), None)
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
"#;
    assert_eq!(
        report(text)[..3],
        ["AES-CBC@7", "MD5@7", "RC4-128@15"],
        "{:?}",
        report(text)
    );
    // One of two modules, whichever is there. Without a choice the later one.
    for (text, found) in [
        (
            "try:\n    from Crypto.Cipher import AES\nexcept ImportError:\n    from .pure import AES\nAES.new(k, AES.MODE_CBC)\n",
            "AES-CBC@5",
        ),
        (
            "try:\n    import mylib.fast as hashlib\nexcept ImportError:\n    import hashlib\nhashlib.sha256(k)\n",
            "SHA-256@5",
        ),
        ("from hashlib import sha256\nfrom mylib import sha256\nsha256(k)\n", ""),
        ("from mylib import sha256\nfrom hashlib import sha256\nsha256(k)\n", "SHA-256@3"),
    ] {
        assert_eq!(report(text).join(" "), found, "{text}");
    }
}

/// Python reference, "Compound statements": the body "can be one or more
/// semicolon-separated simple statements on the same line as the header,
/// following the header's colon".
#[test]
fn a_statement_behind_the_colon_of_its_head_is_read() {
    for (text, found) in [
        (
            "try: import hashlib as h\nexcept ImportError: h = None\nh.md5(a)\n",
            "MD5@3",
        ),
        (
            "try: import hashlib\nexcept ImportError: pass\nhashlib.md5(a)\n",
            "MD5@3",
        ),
        ("if x: from hashlib import md5\nmd5(a)\n", "MD5@2"),
        ("if x[1:2]: from hashlib import md5\nmd5(a)\n", "MD5@2"),
        (
            "if (y := f(lambda: 1)): from hashlib import md5\nmd5(a)\n",
            "MD5@2",
        ),
        ("if lambda: 1: from hashlib import md5\nmd5(a)\n", "MD5@2"),
        (
            "if x: pass\nelse: import os; import hashlib as k\nk.md5(a)\n",
            "MD5@3",
        ),
        (
            "def f(a: int = 3) -> str: import hashlib as z; return z.md5(a)\n",
            "MD5@1",
        ),
        ("class A: import hashlib as z\nA.z\n", ""),
        (
            "if x: h = 'md5'\nimport hashlib\nhashlib.new(h, a)\n",
            "MD5@3",
        ),
        // Not one value, and the name of another function.
        (
            "import hashlib\nif x: h = 'md5'\nelse: h = 'sha1'\nhashlib.new(h, a)\n",
            "?@4",
        ),
        (
            "def f(): import hashlib as z\ndef g(): return z.md5(a)\n",
            "",
        ),
        // A name with its type, and one that is `case`.
        (
            "import hashlib\nh: str = 'md5'\nhashlib.new(h, a)\n",
            "MD5@3",
        ),
        (
            "import hashlib\ncase: str = 'md5'\nhashlib.new(case, a)\n",
            "MD5@3",
        ),
        (
            "import hashlib\ncase = 'md5'\nhashlib.new(case, a)\n",
            "MD5@3",
        ),
        (
            "import hashlib\ncase = 'md5'\ncase *= 2\nhashlib.new(case, a)\n",
            "?@4",
        ),
        // Each pattern gives the names in it another value.
        (
            "import hashlib\nh = 'md5'\nmatch x:\n    case 1: h = 'sha1'\nhashlib.new(h, a)\n",
            "?@5",
        ),
        (
            "import hashlib\nh = 'md5'\nmatch x:\n    case [1, h]: pass\nhashlib.new(h, a)\n",
            "?@5",
        ),
        (
            "import hashlib\nh = 'md5'\nmatch x:\n    case *h, 1: pass\nhashlib.new(h, a)\n",
            "?@5",
        ),
        (
            "import hashlib\nmatch x:\n    case -1: hashlib.md5(a)\n    case y: hashlib.sha1(y)\n",
            "MD5@3 SHA-1@4",
        ),
    ] {
        let said = report(text).into_iter().filter(|said| said.contains('@'));
        let said: Vec<String> = said
            .map(|said| said.replace("Unknown (chosen at run time)", "?"))
            .collect();
        assert_eq!(said.join(" "), found, "{text}");
    }
}

#[test]
fn a_function_does_not_see_the_names_of_its_class() {
    let text = r#"import os
from Crypto.Cipher import AES
SIZE = 16
class A:
    SIZE = 32
    AES = "a name"
    KEY = os.urandom(SIZE)
    def f(self):
        return AES.new(os.urandom(SIZE), AES.MODE_GCM)
    def g(self):
        return AES.new(self.KEY, AES.MODE_GCM)
"#;
    assert_eq!(report(text), ["AES-128-GCM@9", "AES-256-GCM@11"]);
}

/// The entries of a file with what stands beside each call.
fn beside(text: &str) -> Vec<String> {
    let mut said = report(text);
    said.retain(|text| text.contains('@'));
    said
}

#[test]
fn blake2_has_its_kind_and_its_size() {
    let text = r#"import hashlib
from hashlib import blake2b, blake2s
hashlib.blake2b(b"x")
hashlib.blake2s(b"x")
hashlib.blake2b(b"x", digest_size=32)
SIZE = 20
blake2b(data, digest_size=SIZE)
blake2s(data, digest_size=16, key=k)
blake2b(data, digest_size=size)
blake2b(data, **options)
hashlib.new("blake2b")
hashlib.new("blake2b", digest_size=48)
hashlib.new("blake2b512")
hashlib.new("blake2s256")
blake2b(data, digest_size=65)
blake2s(data, digest_size=0)
make = hashlib.blake2b
blake2b(data, digest_size=4294967295)
"#;
    assert_eq!(
        beside(text),
        [
            "BLAKE2b-512@3",
            "BLAKE2s-256@4",
            "BLAKE2b-256@5",
            "BLAKE2b-160@7",
            "BLAKE2s-128@8",
            "BLAKE2b@9 the size is chosen at run time",
            "BLAKE2b@10 the size is chosen at run time",
            "BLAKE2b-512@11",
            "BLAKE2b-384@12",
            "BLAKE2b-512@13",
            "BLAKE2s-256@14",
            // Sizes that it does not have: such a call fails.
            "BLAKE2b@15",
            "BLAKE2s@16",
            // The size stands where it is called.
            "BLAKE2b@17",
            "BLAKE2b@18",
        ]
    );
}

#[test]
fn blake2_of_other_libraries_has_their_sizes() {
    let text = r#"from cryptography.hazmat.primitives import hashes, hmac
from Crypto.Hash import BLAKE2b, BLAKE2s, HMAC
import nacl.hash
import nacl.hashlib
import nacl.bindings
hashes.Hash(hashes.BLAKE2b(64))
hashes.Hash(hashes.BLAKE2s(digest_size=32))
hmac.HMAC(key, hashes.BLAKE2b(64))
BLAKE2b.new(digest_bits=512)
BLAKE2b.new(digest_bytes=32)
BLAKE2s.new(data=b"x")
BLAKE2s.new(digest_bits=bits)
HMAC.new(key, digestmod=BLAKE2b)
nacl.hash.blake2b(data)
nacl.hash.generichash(data, 64)
nacl.hashlib.blake2b(data, digest_size=size)
nacl.bindings.crypto_generichash_blake2b_init(digest_size=16)
nacl.bindings.crypto_generichash_blake2b_final(state)
"#;
    assert_eq!(
        beside(text),
        [
            "BLAKE2b-512@6",
            "BLAKE2s-256@7",
            "HMAC-BLAKE2b-512@8",
            "BLAKE2b-512@9",
            "BLAKE2b-256@10",
            "BLAKE2s-256@11",
            "BLAKE2s@12 the size is chosen at run time",
            "HMAC-BLAKE2b-512@13",
            "BLAKE2b-256@14",
            "BLAKE2b-512@15",
            "BLAKE2b@16 the size is chosen at run time",
            "BLAKE2b-128@17",
            "BLAKE2b@18",
        ]
    );
}

#[test]
fn blake2_stands_for_a_hash_and_for_a_key_with_its_size() {
    let text = r#"import hashlib
import hmac
from Crypto.Cipher import AES
hmac.new(key, data, hashlib.blake2b)
hmac.new(key, data, "blake2s")
hashlib.pbkdf2_hmac("blake2b", password, salt, 600000)
AES.new(hashlib.blake2b(password, digest_size=16).digest(), AES.MODE_GCM)
"#;
    assert_eq!(
        beside(text),
        [
            "HMAC-BLAKE2b-512@4",
            "HMAC-BLAKE2s-256@5",
            "PBKDF2-BLAKE2b-512@6 600000 iterations",
            "AES-128-GCM@7",
            "BLAKE2b-128@7",
        ]
    );
}

#[test]
fn a_hash_from_a_variable_is_said() {
    let text = r#"import hashlib
import hmac
hmac.new(key, data, name)
hmac.new(key, data, f"sha{size}")
hmac.digest(key, data, name)
hashlib.pbkdf2_hmac(name, password, salt, 600000)
hmac.new(key, data, **options)
hmac.new(key, data, "sha256")
hmac.new(key, data, getattr(hashlib, "sha1"))
hmac.new(key, data)
hmac.new(key, data, None)
"#;
    assert_eq!(
        beside(text),
        [
            "HMAC@3 the hash is chosen at run time",
            "HMAC@4 the hash is chosen at run time",
            "HMAC@5 the hash is chosen at run time",
            "PBKDF2@6 600000 iterations, the hash is chosen at run time",
            "HMAC@7 the hash is chosen at run time",
            "HMAC-SHA-256@8",
            "HMAC-SHA-1@9",
            // No hash is given at all.
            "HMAC@10",
            "HMAC@11",
        ]
    );
}

#[test]
fn a_hash_from_a_variable_is_said_for_other_libraries() {
    let text = r#"from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from Crypto.Hash import HMAC, SHA256
from Crypto.Protocol.KDF import PBKDF2, HKDF as OtherHKDF
def seal(algorithm, module, own):
    hmac.HMAC(key, algorithm)
    HKDF(algorithm=algorithm, length=32, salt=None, info=b"")
    PBKDF2HMAC(algorithm=algorithm, length=32, salt=salt, iterations=480000)
    HMAC.new(key, digestmod=module)
    OtherHKDF(master, 32, salt, module)
    PBKDF2(password, salt, 32, count=1000, hmac_hash_module=module)
    PBKDF2(password, salt, 32, count=1000, prf=own)
    hmac.HMAC(key, hashes.SHA256())
    HMAC.new(key, digestmod=SHA256)
"#;
    let open = "the hash is chosen at run time";
    let said = beside(text);
    let at = |line: u32| -> Vec<&String> {
        let place = format!("@{line}");
        said.iter()
            .filter(|text| text.split(' ').next().is_some_and(|t| t.ends_with(&place)))
            .collect()
    };
    for (line, name) in [
        (7, "HMAC"),
        (8, "HKDF"),
        (9, "PBKDF2"),
        (10, "HMAC"),
        (11, "HKDF"),
        (12, "PBKDF2"),
    ] {
        let found = at(line);
        assert_eq!(found.len(), 1, "{line}: {found:?}");
        assert!(
            found[0].starts_with(&format!("{name}@{line} ")),
            "{found:?}"
        );
        assert!(found[0].ends_with(open), "{found:?}");
    }
    assert!(
        at(13)[0].ends_with("with a function of the program's own"),
        "{said:?}"
    );
    assert_eq!(at(14), ["HMAC-SHA-256@14"]);
    assert_eq!(at(15), ["HMAC-SHA-256@15"]);
}

#[test]
fn a_hash_from_a_variable_is_a_finding() {
    let text = "import hmac\n\
                hmac.new(key, data)\n\
                hmac.new(key, data, name)\n\
                hmac.new(key, data, \"sha256\")\n";
    let inv = scanned(&[("a.py", text)], &ScanOptions::at(NOW));
    let open: Vec<_> = inv
        .findings
        .iter()
        .filter(|found| found.rule == "review/not-identified")
        .collect();
    assert_eq!(open.len(), 1, "{:?}", inv.findings);
    assert_eq!(open[0].asset_name, "HMAC");
    assert_eq!(open[0].location.as_ref().and_then(|at| at.line), Some(3));
    let message = &open[0].message;
    assert!(
        message.contains("the hash function of HMAC. The hash is chosen at run time"),
        "{message}"
    );
    assert!(message.ends_with("whether the call ever runs is not known."));
    // Nothing is said where the file names the hash.
    let inv = scanned(
        &[("a.py", "import hmac\nhmac.new(key, data, \"sha256\")\n")],
        &ScanOptions::at(NOW),
    );
    assert!(inv.findings.is_empty(), "{:?}", inv.findings);
}

#[test]
fn a_function_of_hashlib_is_found_by_its_name_in_a_text() {
    let text = r#"import hashlib
KIND = "sha1"
getattr(hashlib, "md5")(b"x")
getattr(hashlib, name)(data)
getattr(hashlib, f"sha{size}")(data)
digest = getattr(hashlib, KIND)
kind = getattr(hashlib, name, None)
getattr(hashlib, "blake2b")(data, digest_size=32)
getattr(hashlib, "pbkdf2_hmac")("sha512", password, salt, 210000)
getattr(hashlib, "new")("md5")
"#;
    assert_eq!(
        found(text),
        [
            "MD5@3",
            "Unknown (chosen at run time)@4",
            "Unknown (chosen at run time)@5",
            "SHA-1@6",
            "Unknown (chosen at run time)@7",
            "BLAKE2b-256@8",
            "PBKDF2-SHA-512@9",
            "MD5@10",
        ]
    );
    for text in [
        // A question whether there is one.
        "import hashlib\nif getattr(hashlib, \"scrypt\", None):\n    pass\n",
        "import hashlib\nif hasattr(hashlib, \"md5\"):\n    pass\n",
        // No function of the library.
        "import hashlib\nnames = getattr(hashlib, \"algorithms_available\")\n",
        // Something else.
        "import hashlib\nvalue = getattr(settings, \"md5\")\n",
        "import hashlib\nvalue = getattr(hashlib.other, \"md5\")\n",
        "import hashlib\ndef getattr(a, b):\n    pass\ngetattr(hashlib, \"md5\")\n",
        // Cut off.
        "import hashlib\ngetattr(hashlib,",
        "import hashlib\ngetattr(hashlib, \"md5\"",
        "import hashlib\ngetattr(",
        "import hashlib\ngetattr()\n",
    ] {
        assert!(found(text).is_empty(), "{text}: {:?}", found(text));
    }
}

#[test]
fn a_function_with_a_part_of_its_arguments_is_read() {
    let text = r#"import functools, hashlib, hmac
from functools import partial
make = functools.partial(hashlib.new, "md5")
sign = partial(hmac.new, key, digestmod=hashlib.sha256)
short = partial(hashlib.blake2b, digest_size=16)
later = partial(hashlib.blake2b, key=key)
derive = partial(hashlib.pbkdf2_hmac, "sha256", iterations=600000)
other = partial(hashlib.new, name)
"#;
    assert_eq!(
        beside(text),
        [
            "MD5@3",
            "HMAC-SHA-256@4",
            "BLAKE2b-128@5",
            // The size may be given later.
            "BLAKE2b@6",
            "PBKDF2-SHA-256@7 600000 iterations",
            "Unknown (chosen at run time)@8",
        ]
    );
    for text in [
        "import functools\nshow = functools.partial(print, \"md5\")\n",
        "import functools, hashlib\nshow = functools.partial(library.new, \"md5\")\n",
        "import functools, hashlib\nshow = functools.partial(hashlib.new)\n",
        "import hashlib\nfrom mine import partial\nmake = partial(own, \"md5\")\n",
        "import functools, hashlib\nfunctools.partial(",
        "import functools, hashlib\nfunctools.partial()\n",
    ] {
        assert!(found(text).is_empty(), "{text}: {:?}", found(text));
    }
}

#[test]
fn functions_asked_for_inside_one_another_end() {
    for call in [
        "getattr(hashlib, ",
        "getattr(hashlib, \"md5\")(",
        "functools.partial(hashlib.new, ",
        "hashlib.blake2b(digest_size=",
        "hmac.new(key, data, ",
        "hmac.new(key, data, getattr(hashlib, ",
    ] {
        let text = format!("import functools, hashlib, hmac\n{}", call.repeat(40_000));
        found(&text);
        let text = format!(
            "import functools, hashlib, hmac\n{}",
            format!("{call}x)\n").repeat(4_000)
        );
        found(&text);
    }
}

/// What is said of one call behind the imports of the three classes, whose
/// line is the fourth.
fn of_cryptography(call: &str) -> Vec<String> {
    report(&format!(
        "from cryptography.hazmat.primitives import hashes\n\
         from cryptography.hazmat.primitives.kdf import pbkdf2, scrypt, argon2\n\
         from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC as K, PBKDF2HMAC\n{call}\n"
    ))
}

#[test]
fn the_rounds_of_cryptography_are_read_and_judged() {
    const LOW: &str = "PBKDF2-SHA-256: protection/low-iteration-count";
    for (call, rounds, low) in [
        ("PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=s, iterations=500)", 500, true),
        ("PBKDF2HMAC(hashes.SHA256(), 32, s, 900)", 900, true),
        ("PBKDF2HMAC(hashes.SHA256(), 32, s, 999)", 999, true),
        ("PBKDF2HMAC(hashes.SHA256(), 32, s, 1000)", 1000, true),
        ("PBKDF2HMAC(hashes.SHA256(), 32, s, iterations=1_200_000)", 1_200_000, false),
        ("PBKDF2HMAC(iterations=10 * 100, salt=s, length=32, algorithm=hashes.SHA256())", 1000, true),
        ("PBKDF2HMAC(hashes.SHA256(), 32, s, 2**9)", 512, true),
        ("pbkdf2.PBKDF2HMAC(hashes.SHA256(), 32, s, 700).derive(p)", 700, true),
        ("K(\n    algorithm=hashes.SHA256(),\n    length=32,  # iterations=5\n    salt=s,\n    iterations=800,\n)", 800, true),
        ("K(hashes.SHA256(), 32, s, ROUNDS)\nROUNDS = 800", 800, true),
        ("PBKDF2HMAC(hashes.SHA256(), 32, iterations=300, **options)", 300, true),
    ] {
        let mut want = vec![format!("PBKDF2-SHA-256@4 {rounds} iterations")];
        if low {
            want.push(LOW.to_string());
        }
        assert_eq!(of_cryptography(call), want, "{call}");
    }
    // The hash and the rounds are read apart from each other.
    assert_eq!(
        of_cryptography("PBKDF2HMAC(kind, 32, s, 10)"),
        [
            "PBKDF2@4 10 iterations, the hash is chosen at run time",
            "PBKDF2: protection/low-iteration-count",
            "PBKDF2: review/not-identified",
        ]
    );
}

#[test]
fn rounds_that_the_file_does_not_settle_are_not_claimed() {
    for (call, line) in [
        ("K(hashes.SHA256(), 32, s, **options)", 4),
        ("K(hashes.SHA256(), 32, *rest)", 4),
        ("K(hashes.SHA256(), 32, s)", 4),
        ("K(hashes.SHA256(), 32, s, 10 * factor)", 4),
        ("K(hashes.SHA256(), 32, s, 10 if quick else 600000)", 4),
        (
            "rounds = 10\nrounds = 600000\nK(hashes.SHA256(), 32, s, rounds)",
            6,
        ),
        (
            "rounds = 10\nif slow:\n    rounds = 600000\nK(hashes.SHA256(), 32, s, rounds)",
            7,
        ),
        ("def f(rounds):\n    K(hashes.SHA256(), 32, s, rounds)", 5),
        (
            "rounds = 10\ndef f(rounds):\n    K(hashes.SHA256(), 32, s, rounds)",
            6,
        ),
        (
            "def f(rounds=10):\n    K(hashes.SHA256(), 32, s, rounds)",
            5,
        ),
    ] {
        assert_eq!(
            of_cryptography(call),
            [format!("PBKDF2-SHA-256@{line}")],
            "{call}"
        );
    }
    for call in [
        "# K(hashes.SHA256(), 32, s, 10)",
        "text = 'K(hashes.SHA256(), 32, s, 10)'",
        "\"\"\"\nK(hashes.SHA256(), 32, s, 10)\n\"\"\"",
    ] {
        assert!(
            of_cryptography(call).is_empty(),
            "{call}: {:?}",
            of_cryptography(call)
        );
    }
    // Cut off half way: no number, and no finding about it.
    let cut = of_cryptography("K(hashes.SHA256(), 32, s, 10");
    assert!(!cut.iter().any(|one| one.contains("iteration")), "{cut:?}");
    // Classes of the program itself.
    let own = "class PBKDF2HMAC:\n    pass\nclass Scrypt:\n    pass\n\
               PBKDF2HMAC(hash, 32, salt, 10)\nScrypt(salt, 32, 1024, 8, 1)\n";
    assert!(report(own).is_empty(), "{:?}", report(own));
}

#[test]
fn the_costs_of_scrypt_and_argon2_of_cryptography_are_said() {
    for (call, want) in [
        ("scrypt.Scrypt(salt=s, length=32, n=2**10, r=8, p=1)", "scrypt@4 n 1024, r 8, p 1"),
        ("scrypt.Scrypt(s, 32, 1 << 14, 8, 2)", "scrypt@4 n 16384, r 8, p 2"),
        ("scrypt.Scrypt(s, 32, n, r=8, p=1)", "scrypt@4 r 8, p 1"),
        ("scrypt.Scrypt(s, 32, **options)", "scrypt@4"),
        ("# n=5\nscrypt.Scrypt(\n    s, 32,\n    n=N,\n    r=8, p=1)\nN = 4096", "scrypt@5 n 4096, r 8, p 1"),
        (
            "argon2.Argon2id(salt=s, length=32, iterations=1, lanes=1, memory_cost=64)",
            "Argon2id@4 passes 1, KiB 64, lanes 1",
        ),
        (
            "argon2.Argon2i(memory_cost=64 * 1024, lanes=4, iterations=3, length=32, salt=s)",
            "Argon2i@4 passes 3, KiB 65536, lanes 4",
        ),
        ("argon2.Argon2d(salt=s, length=32, iterations=t, lanes=4, memory_cost=m)", "Argon2d@4 lanes 4"),
        ("argon2.Argon2id(**options)", "Argon2id@4"),
        ("m = 8\nm = 65536\nargon2.Argon2id(salt=s, length=32, iterations=2, lanes=1, memory_cost=m)", "Argon2id@6 passes 2, lanes 1"),
    ] {
        assert_eq!(of_cryptography(call), [want], "{call}");
    }
}

#[test]
fn rounds_and_costs_of_pycryptodome_are_read() {
    let of = |call: &str| {
        report(&format!(
            "from Crypto.Protocol.KDF import PBKDF1, PBKDF2, PBKDF2 as P, scrypt, bcrypt, bcrypt_check, HKDF\n\
             from Crypto.Hash import SHA256\n{call}\n"
        ))
    };
    let low = "PBKDF2-SHA-256: protection/low-iteration-count";
    for (call, want) in [
        (
            "PBKDF2(p, s, 32, count=500, hmac_hash_module=SHA256)",
            vec!["PBKDF2-SHA-256@3 500 iterations", low],
        ),
        (
            "P(p, s, 32, 999, None, SHA256)",
            vec!["PBKDF2-SHA-256@3 999 iterations", low],
        ),
        (
            "P(p, s, 32, 1000, hmac_hash_module=SHA256)",
            vec!["PBKDF2-SHA-256@3 1000 iterations", low],
        ),
        // Without a number, or with `None`, the library takes 1000.
        (
            "PBKDF2(p, s, 32, hmac_hash_module=SHA256)",
            vec!["PBKDF2-SHA-256@3 1000 iterations", low],
        ),
        (
            "PBKDF2(p, s, 32, None, None, SHA256)",
            vec!["PBKDF2-SHA-256@3 1000 iterations", low],
        ),
        (
            "PBKDF2(p, s, 32, hmac_hash_module=SHA256, **options)",
            vec!["PBKDF2-SHA-256@3"],
        ),
        (
            "def f(count=None):\n    PBKDF2(p, s, 32, count, hmac_hash_module=SHA256)",
            vec!["PBKDF2-SHA-256@4"],
        ),
        (
            "c = 5\nc = 9999\nPBKDF2(p, s, 32, c, hmac_hash_module=SHA256)",
            vec!["PBKDF2-SHA-256@5"],
        ),
        ("# PBKDF2(p, s, 32, 5, hmac_hash_module=SHA256)", vec![]),
        (
            "PBKDF2(p, s, 32, 10, prf=own)",
            vec![
                "PBKDF2@3 10 iterations, with a function of the program's own",
                "PBKDF2: protection/low-iteration-count",
            ],
        ),
        (
            "PBKDF1(p, s, 16, 100, SHA256)",
            vec![
                "PBKDF1-SHA-256@3 100 iterations",
                "PBKDF1-SHA-256: protection/low-iteration-count",
                "PBKDF1-SHA-256: weak/key-derivation",
            ],
        ),
        (
            "PBKDF1(p, s, 16, hashAlgo=SHA256)",
            vec![
                "PBKDF1-SHA-256@3 1000 iterations",
                "PBKDF1-SHA-256: protection/low-iteration-count",
                "PBKDF1-SHA-256: weak/key-derivation",
            ],
        ),
        ("HKDF(p, 32, s, SHA256)", vec!["HKDF-SHA-256@3"]),
        (
            "scrypt(p, s, 32, N=2**10, r=8, p=1)",
            vec!["scrypt@3 n 1024, r 8, p 1"],
        ),
        (
            "scrypt(p, s, 32, 16384, 8, 1)",
            vec!["scrypt@3 n 16384, r 8, p 1"],
        ),
        ("scrypt(p, s, 32, *costs)", vec!["scrypt@3"]),
        ("bcrypt(p, 4)", vec!["bcrypt@3 cost 4"]),
        (
            "bcrypt(p, cost=COST, salt=s)\nCOST = 12",
            vec!["bcrypt@3 cost 12"],
        ),
        ("bcrypt(p, cost)", vec!["bcrypt@3"]),
        ("bcrypt_check(p, 4)", vec!["bcrypt@3"]),
    ] {
        assert_eq!(of(call), want, "{call}");
    }
}

#[test]
fn costs_of_pynacl_are_said() {
    let of = |call: &str| {
        report(&format!(
            "from nacl import pwhash, hashlib\nimport bcrypt\n{call}\n"
        ))
    };
    for (call, want) in [
        ("pwhash.argon2id.kdf(32, p, s, opslimit=1, memlimit=8192)", "Argon2id@3 operations 1, memory in bytes 8192"),
        ("pwhash.argon2i.kdf(32, p, s, 3, 32 * 1024)", "Argon2i@3 operations 3, memory in bytes 32768"),
        ("pwhash.argon2id.str(p, 2, 65536)", "Argon2id@3 operations 2, memory in bytes 65536"),
        ("pwhash.kdf_scryptsalsa208sha256(32, p, s, opslimit=32768, memlimit=2**24)", "scrypt@3 operations 32768, memory in bytes 16777216"),
        // The names of the library, and what it takes without a number.
        ("pwhash.argon2id.kdf(32, p, s, pwhash.argon2id.OPSLIMIT_INTERACTIVE, pwhash.argon2id.MEMLIMIT_INTERACTIVE)", "Argon2id@3"),
        ("pwhash.argon2id.kdf(32, p, s)", "Argon2id@3"),
        ("pwhash.argon2id.kdf(32, p, s, **options)", "Argon2id@3"),
        ("pwhash.argon2id.verify(1, 2, 3)", "Argon2id@3"),
        ("hashlib.scrypt(p, s, 1024, 8, 1)", "scrypt@3 n 1024, r 8, p 1"),
        ("bcrypt.kdf(p, s, 32, rounds=50)", "bcrypt-pbkdf@3 rounds 50"),
    ] {
        assert_eq!(of(call), [want], "{call}");
    }
}

#[test]
fn how_few_rounds_are_judged_is_the_same_for_each_library() {
    use crate::model::Severity;
    for (rounds, want) in [
        (999, Some(Severity::Medium)),
        (1000, Some(Severity::Low)),
        (9_999, Some(Severity::Low)),
        (10_000, None),
    ] {
        for text in [
            format!("import hashlib\nhashlib.pbkdf2_hmac('sha256', p, s, {rounds})\n"),
            format!(
                "from cryptography.hazmat.primitives import hashes\n\
                 from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC\n\
                 PBKDF2HMAC(hashes.SHA256(), 32, s, {rounds})\n"
            ),
            format!(
                "from Crypto.Protocol.KDF import PBKDF2\nfrom Crypto.Hash import SHA256\n\
                 PBKDF2(p, s, 32, count={rounds}, hmac_hash_module=SHA256)\n"
            ),
        ] {
            let inv = scanned(&[("a.py", &text)], &ScanOptions::at(NOW));
            let found = inv
                .findings
                .iter()
                .find(|finding| finding.rule == "protection/low-iteration-count")
                .map(|finding| finding.severity);
            assert_eq!(found, want, "{text}");
        }
    }
}

/// One statement takes in from one package: another `import` behind it, on a
/// line that never ends, begins one of its own, and each is read once.
#[test]
fn an_import_ends_with_its_statement() {
    let one = found("import hashlib; from hashlib import md5\nmd5(a)\nhashlib.sha1(b)\n");
    assert_eq!(one.len(), 2, "{one:?}");
    let start = crate::worktime::used();
    found(&"from hashlib import md5 ".repeat(20_000));
    found(&"import ".repeat(60_000));
    let used = crate::worktime::used() - start;
    assert!(used.as_secs() < 30, "{used:?}");
}

#[test]
fn an_import_ends_where_its_names_end() {
    for (text, expected) in [
        ("import os, hashlib as h, sys\nh.md5(a)\n", "MD5"),
        ("import os; import hashlib; hashlib.md5(a)\n", "MD5"),
        (
            "from hashlib import (sha256 as a,\n  md5 as b,\n)\nb(x)\n",
            "MD5",
        ),
        ("from hashlib import (\n  # one\n  md5)\nmd5(x)\n", "MD5"),
    ] {
        let all = found(text);
        assert!(
            all.iter().any(|one| one.contains(expected)),
            "{text}: {all:?}"
        );
    }
    // More names than one line has by hand.
    let many: String = (0..500).map(|n| format!("n{n}, ")).collect();
    let all = found(&format!("import {many}hashlib\nhashlib.md5(a)\n"));
    assert!(all.iter().any(|one| one.contains("MD5")), "{all:?}");
}

#[test]
fn a_file_of_imports_without_an_end_of_a_line_takes_no_time() {
    let started = std::time::Instant::now();
    for unit in [
        "import oqs with oqs.KeyEncapsulation(\"FrodoKEM-976-AES\") as c: pass ",
        "import ",
        "from a import b, ",
        "a.import.",
        "import (a, ",
        "from . import (",
    ] {
        found(&format!(
            "import hashlib\n{}",
            unit.repeat(200_000 / unit.len())
        ));
    }
    // Seconds, and not the minutes that it takes when each import is read to
    // the end of the file.
    assert!(started.elapsed().as_secs() < 60, "{:?}", started.elapsed());
}

/// `CFB8` of cryptography, and the segment of 8 bits that PyCryptodome takes
/// where none is given.
#[test]
fn cfb_with_a_segment_of_eight_bits_is_a_mode_of_its_own() {
    let text = r#"from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from Crypto.Cipher import AES, DES3
Cipher(algorithms.AES256(key), modes.CFB8(iv))
Cipher(algorithms.AES256(key), modes.CFB(iv))
AES.new(key, AES.MODE_CFB, iv)
AES.new(key, AES.MODE_CFB, iv, segment_size=8)
AES.new(key, AES.MODE_CFB, iv, segment_size=128)
AES.new(key, AES.MODE_CFB, iv, segment_size=size)
DES3.new(key, DES3.MODE_CFB, iv, segment_size=64)
# AES.new(key, AES.MODE_CFB, iv)
"#;
    assert_eq!(
        found(text),
        [
            "AES-256-CFB8@3",
            "AES-256-CFB@4",
            "AES-CFB8@5",
            "AES-CFB8@6",
            "AES-CFB@7",
            "AES@8",
            "3DES-CFB@9",
        ]
    );
}
