#!/usr/bin/env python3
"""Generate src/knowledge/oid_table.rs.

The object identifiers are taken from the table of the OpenSSL installed on
the machine that runs this script (`openssl list -objects`), so that no
identifier is typed by hand. This script only says what each OpenSSL name
means for the inventory. The few identifiers OpenSSL does not list are given
at the end with the document that assigns them.

Usage: python3 scripts/gen-oids.py            (writes the table)
       python3 scripts/gen-oids.py --check    (exit 1 if the table would change)
"""
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "src" / "knowledge" / "oid_table.rs"

H = {
    "md2": "Md2", "md4": "Md4", "md5": "Md5", "sha1": "Sha1", "sha224": "Sha224",
    "sha256": "Sha256", "sha384": "Sha384", "sha512": "Sha512",
    "sha512-224": "Sha512_224", "sha512-256": "Sha512_256",
    "sha3-224": "Sha3_224", "sha3-256": "Sha3_256", "sha3-384": "Sha3_384",
    "sha3-512": "Sha3_512", "shake128": "Shake128", "shake256": "Shake256",
    "ripemd160": "Ripemd160", "ripemd128": "Ripemd128", "ripemd256": "Ripemd256",
    "sm3": "Sm3", "whirlpool": "Whirlpool",
    "blake2b512": "Blake2b512", "blake2s256": "Blake2s256",
}


def sig(family, scheme, digest):
    s = f"Some(S::{scheme})" if scheme else "None"
    d = f"Some(H::{digest})" if digest else "None"
    return f"M::Sig {{ family: F::{family}, scheme: {s}, digest: {d} }}"


def cipher(family, bits, mode):
    b = f"Some({bits})" if bits else "None"
    m = f"Some(Mo::{mode})" if mode else "None"
    return f"M::Cipher {{ family: F::{family}, bits: {b}, mode: {m} }}"


def pbe(kdf, digest, family, bits, mode):
    b = f"Some({bits})" if bits else "None"
    m = f"Some(Mo::{mode})" if mode else "None"
    return (f"M::Pbe {{ kdf: F::{kdf}, digest: H::{digest}, cipher: F::{family}, "
            f"bits: {b}, mode: {m} }}")


# OpenSSL name (short or long) -> meaning.
MEANING = {
    # Public keys
    "rsaEncryption": "M::Rsa",
    "rsassaPss": "M::RsaPss",
    "rsaesOaep": "M::RsaOaep",
    "dsaEncryption": "M::Dsa",
    "dsaEncryption-old": "M::Dsa",
    "dhKeyAgreement": "M::Dh",
    "X9.42 DH": "M::DhX942",
    "id-ecPublicKey": "M::EcPublicKey",
    "ED25519": "M::Ed25519",
    "ED448": "M::Ed448",
    "X25519": "M::X25519",
    "X448": "M::X448",
    "gost2001": "M::Gost",
    "gost2012_256": "M::Gost",
    "gost2012_512": "M::Gost",
    # Post-quantum (FIPS 203, 204, 205)
    "ML-KEM-512": 'M::Pq(F::MlKem, "ML-KEM-512")',
    "ML-KEM-768": 'M::Pq(F::MlKem, "ML-KEM-768")',
    "ML-KEM-1024": 'M::Pq(F::MlKem, "ML-KEM-1024")',
    "ML-DSA-44": 'M::Pq(F::MlDsa, "ML-DSA-44")',
    "ML-DSA-65": 'M::Pq(F::MlDsa, "ML-DSA-65")',
    "ML-DSA-87": 'M::Pq(F::MlDsa, "ML-DSA-87")',
    "HASH-ML-DSA-44-WITH-SHA512": 'M::HashPq(F::MlDsa, "HashML-DSA-44", H::Sha512)',
    "HASH-ML-DSA-65-WITH-SHA512": 'M::HashPq(F::MlDsa, "HashML-DSA-65", H::Sha512)',
    "HASH-ML-DSA-87-WITH-SHA512": 'M::HashPq(F::MlDsa, "HashML-DSA-87", H::Sha512)',
    # Signature algorithms
    "md2WithRSAEncryption": sig("Rsa", "Pkcs1v15Signature", "Md2"),
    "md4WithRSAEncryption": sig("Rsa", "Pkcs1v15Signature", "Md4"),
    "md5WithRSAEncryption": sig("Rsa", "Pkcs1v15Signature", "Md5"),
    "md5WithRSA": sig("Rsa", "Pkcs1v15Signature", "Md5"),
    "shaWithRSAEncryption": sig("Rsa", "Pkcs1v15Signature", "Sha1"),
    "sha1WithRSAEncryption": sig("Rsa", "Pkcs1v15Signature", "Sha1"),
    "sha1WithRSA": sig("Rsa", "Pkcs1v15Signature", "Sha1"),
    "sha224WithRSAEncryption": sig("Rsa", "Pkcs1v15Signature", "Sha224"),
    "sha256WithRSAEncryption": sig("Rsa", "Pkcs1v15Signature", "Sha256"),
    "sha384WithRSAEncryption": sig("Rsa", "Pkcs1v15Signature", "Sha384"),
    "sha512WithRSAEncryption": sig("Rsa", "Pkcs1v15Signature", "Sha512"),
    "sha512-224WithRSAEncryption": sig("Rsa", "Pkcs1v15Signature", "Sha512_224"),
    "sha512-256WithRSAEncryption": sig("Rsa", "Pkcs1v15Signature", "Sha512_256"),
    "ripemd160WithRSA": sig("Rsa", "Pkcs1v15Signature", "Ripemd160"),
    "sm3WithRSAEncryption": sig("Rsa", "Pkcs1v15Signature", "Sm3"),
    "RSA-SHA3-224": sig("Rsa", "Pkcs1v15Signature", "Sha3_224"),
    "RSA-SHA3-256": sig("Rsa", "Pkcs1v15Signature", "Sha3_256"),
    "RSA-SHA3-384": sig("Rsa", "Pkcs1v15Signature", "Sha3_384"),
    "RSA-SHA3-512": sig("Rsa", "Pkcs1v15Signature", "Sha3_512"),
    "dsaWithSHA": sig("Dsa", None, "Sha1"),
    "dsaWithSHA1": sig("Dsa", None, "Sha1"),
    "dsaWithSHA1-old": sig("Dsa", None, "Sha1"),
    "dsa_with_SHA224": sig("Dsa", None, "Sha224"),
    "dsa_with_SHA256": sig("Dsa", None, "Sha256"),
    "dsa_with_SHA384": sig("Dsa", None, "Sha384"),
    "dsa_with_SHA512": sig("Dsa", None, "Sha512"),
    "dsa_with_SHA3-224": sig("Dsa", None, "Sha3_224"),
    "dsa_with_SHA3-256": sig("Dsa", None, "Sha3_256"),
    "dsa_with_SHA3-384": sig("Dsa", None, "Sha3_384"),
    "dsa_with_SHA3-512": sig("Dsa", None, "Sha3_512"),
    "ecdsa-with-SHA1": sig("Ecdsa", None, "Sha1"),
    "ecdsa-with-Recommended": sig("Ecdsa", None, None),
    "ecdsa-with-Specified": sig("Ecdsa", None, None),
    "ecdsa-with-SHA224": sig("Ecdsa", None, "Sha224"),
    "ecdsa-with-SHA256": sig("Ecdsa", None, "Sha256"),
    "ecdsa-with-SHA384": sig("Ecdsa", None, "Sha384"),
    "ecdsa-with-SHA512": sig("Ecdsa", None, "Sha512"),
    "ecdsa_with_SHA3-224": sig("Ecdsa", None, "Sha3_224"),
    "ecdsa_with_SHA3-256": sig("Ecdsa", None, "Sha3_256"),
    "ecdsa_with_SHA3-384": sig("Ecdsa", None, "Sha3_384"),
    "ecdsa_with_SHA3-512": sig("Ecdsa", None, "Sha3_512"),
    "SM2-with-SM3": sig("Sm2", None, "Sm3"),
    # Hash functions
    "md2": "M::Hash(H::Md2)", "md4": "M::Hash(H::Md4)", "md5": "M::Hash(H::Md5)",
    "sha1": "M::Hash(H::Sha1)", "sha224": "M::Hash(H::Sha224)",
    "sha256": "M::Hash(H::Sha256)", "sha384": "M::Hash(H::Sha384)",
    "sha512": "M::Hash(H::Sha512)", "sha512-224": "M::Hash(H::Sha512_224)",
    "sha512-256": "M::Hash(H::Sha512_256)", "sha3-224": "M::Hash(H::Sha3_224)",
    "sha3-256": "M::Hash(H::Sha3_256)", "sha3-384": "M::Hash(H::Sha3_384)",
    "sha3-512": "M::Hash(H::Sha3_512)", "shake128": "M::Hash(H::Shake128)",
    "shake256": "M::Hash(H::Shake256)", "ripemd160": "M::Hash(H::Ripemd160)",
    "sm3": "M::Hash(H::Sm3)", "whirlpool": "M::Hash(H::Whirlpool)",
    "blake2b512": "M::Hash(H::Blake2b512)", "blake2s256": "M::Hash(H::Blake2s256)",
    "md_gost94": "M::Hash(H::Gost3411)", "md_gost12_256": "M::Hash(H::Gost3411)",
    "md_gost12_512": "M::Hash(H::Gost3411)",
    # HMAC
    "hmacWithMD5": "M::Hmac(H::Md5)", "hmacWithSHA1": "M::Hmac(H::Sha1)",
    "hmac-sha1": "M::Hmac(H::Sha1)",
    "hmacWithSHA224": "M::Hmac(H::Sha224)", "hmacWithSHA256": "M::Hmac(H::Sha256)",
    "hmacWithSHA384": "M::Hmac(H::Sha384)", "hmacWithSHA512": "M::Hmac(H::Sha512)",
    "hmacWithSHA512-224": "M::Hmac(H::Sha512_224)",
    "hmacWithSHA512-256": "M::Hmac(H::Sha512_256)",
    "hmac-sha3-224": "M::Hmac(H::Sha3_224)", "hmac-sha3-256": "M::Hmac(H::Sha3_256)",
    "hmac-sha3-384": "M::Hmac(H::Sha3_384)", "hmac-sha3-512": "M::Hmac(H::Sha3_512)",
    "hmacWithSM3": "M::Hmac(H::Sm3)",
    # Ciphers
    "rc4": cipher("Rc4", None, None),
    "des-ecb": cipher("Des", None, "Ecb"), "des-cbc": cipher("Des", None, "Cbc"),
    "des-cfb": cipher("Des", None, "Cfb"), "des-ofb": cipher("Des", None, "Ofb"),
    "des-ede": cipher("TripleDes", 112, "Ecb"),
    "des-ede3-cbc": cipher("TripleDes", 168, "Cbc"),
    "idea-cbc": cipher("Idea", None, "Cbc"),
    "rc2-cbc": cipher("Rc2", None, "Cbc"),
    "bf-cbc": cipher("Blowfish", None, "Cbc"),
    "cast5-cbc": cipher("Cast5", None, "Cbc"),
    "id-smime-alg-CMS3DESwrap": cipher("TripleDes", 168, "Kw"),
    "id-smime-alg-CMSRC2wrap": cipher("Rc2", None, "Kw"),
    "id-aes128-wrap": cipher("Aes", 128, "Kw"), "id-aes192-wrap": cipher("Aes", 192, "Kw"),
    "id-aes256-wrap": cipher("Aes", 256, "Kw"),
    "id-aes128-wrap-pad": cipher("Aes", 128, "Kwp"),
    "id-aes192-wrap-pad": cipher("Aes", 192, "Kwp"),
    "id-aes256-wrap-pad": cipher("Aes", 256, "Kwp"),
    "gost89": cipher("Gost28147", None, None),
    "id-tc26-cipher-gostr3412-2015-magma": cipher("Magma", None, None),
    "id-tc26-cipher-gostr3412-2015-kuznyechik": cipher("Kuznyechik", None, None),
    "rc5-cbc": cipher("Rc5", None, "Cbc"),
    # Password-based schemes
    "PBES2": "M::Pbes2", "PBKDF2": "M::Pbkdf2", "PBMAC1": "M::Pbmac1", "scrypt": "M::Scrypt",
    "id-alg-PWRI-KEK": "M::PwriKek",
    "pbeWithMD2AndDES-CBC": pbe("Pbkdf1", "Md2", "Des", None, "Cbc"),
    "pbeWithMD5AndDES-CBC": pbe("Pbkdf1", "Md5", "Des", None, "Cbc"),
    "pbeWithSHA1AndDES-CBC": pbe("Pbkdf1", "Sha1", "Des", None, "Cbc"),
    "pbeWithMD2AndRC2-CBC": pbe("Pbkdf1", "Md2", "Rc2", 64, "Cbc"),
    "pbeWithMD5AndRC2-CBC": pbe("Pbkdf1", "Md5", "Rc2", 64, "Cbc"),
    "pbeWithSHA1AndRC2-CBC": pbe("Pbkdf1", "Sha1", "Rc2", 64, "Cbc"),
    "pbeWithSHA1And128BitRC4": pbe("Pkcs12Kdf", "Sha1", "Rc4", 128, None),
    "pbeWithSHA1And40BitRC4": pbe("Pkcs12Kdf", "Sha1", "Rc4", 40, None),
    "pbeWithSHA1And3-KeyTripleDES-CBC": pbe("Pkcs12Kdf", "Sha1", "TripleDes", 168, "Cbc"),
    "pbeWithSHA1And2-KeyTripleDES-CBC": pbe("Pkcs12Kdf", "Sha1", "TripleDes", 112, "Cbc"),
    "pbeWithSHA1And128BitRC2-CBC": pbe("Pkcs12Kdf", "Sha1", "Rc2", 128, "Cbc"),
    "pbeWithSHA1And40BitRC2-CBC": pbe("Pkcs12Kdf", "Sha1", "Rc2", 40, "Cbc"),
    # CMS key agreement schemes (RFC 5753)
    "dhSinglePass-stdDH-sha1kdf-scheme": "M::EcdhKdf { cofactor: false, digest: H::Sha1 }",
    "dhSinglePass-stdDH-sha224kdf-scheme": "M::EcdhKdf { cofactor: false, digest: H::Sha224 }",
    "dhSinglePass-stdDH-sha256kdf-scheme": "M::EcdhKdf { cofactor: false, digest: H::Sha256 }",
    "dhSinglePass-stdDH-sha384kdf-scheme": "M::EcdhKdf { cofactor: false, digest: H::Sha384 }",
    "dhSinglePass-stdDH-sha512kdf-scheme": "M::EcdhKdf { cofactor: false, digest: H::Sha512 }",
    "dhSinglePass-cofactorDH-sha1kdf-scheme": "M::EcdhKdf { cofactor: true, digest: H::Sha1 }",
    "dhSinglePass-cofactorDH-sha224kdf-scheme": "M::EcdhKdf { cofactor: true, digest: H::Sha224 }",
    "dhSinglePass-cofactorDH-sha256kdf-scheme": "M::EcdhKdf { cofactor: true, digest: H::Sha256 }",
    "dhSinglePass-cofactorDH-sha384kdf-scheme": "M::EcdhKdf { cofactor: true, digest: H::Sha384 }",
    "dhSinglePass-cofactorDH-sha512kdf-scheme": "M::EcdhKdf { cofactor: true, digest: H::Sha512 }",
    "id-smime-alg-ESDH": "M::Dh",
    # Curves this tool names
    "prime192v1": "M::Curve(C::P192)", "secp224r1": "M::Curve(C::P224)",
    "prime256v1": "M::Curve(C::P256)", "secp384r1": "M::Curve(C::P384)",
    "secp521r1": "M::Curve(C::P521)", "secp256k1": "M::Curve(C::Secp256k1)",
    "brainpoolP256r1": "M::Curve(C::BrainpoolP256r1)",
    "brainpoolP384r1": "M::Curve(C::BrainpoolP384r1)",
    "brainpoolP512r1": "M::Curve(C::BrainpoolP512r1)",
    "brainpoolP256t1": "M::Curve(C::BrainpoolP256t1)",
    "brainpoolP384t1": "M::Curve(C::BrainpoolP384t1)",
    "brainpoolP512t1": "M::Curve(C::BrainpoolP512t1)",
    "sm2": "M::Curve(C::Sm2)",
}

# Block ciphers whose OpenSSL long names follow "<name>-<bits>-<mode>".
REGULAR = re.compile(r"^(aes|camellia|aria)-(128|192|256)-(ecb|cbc|ofb|cfb|ctr|gcm|ccm|xts)$")
REGULAR_FAMILY = {"aes": "Aes", "camellia": "Camellia", "aria": "Aria"}
MODES = {"ecb": "Ecb", "cbc": "Cbc", "ofb": "Ofb", "cfb": "Cfb", "ctr": "Ctr", "gcm": "Gcm",
         "ccm": "Ccm", "xts": "Xts"}
SIMPLE = re.compile(r"^(seed|sm4)-(ecb|cbc|ofb|cfb|ctr|gcm|ccm|xts)$")
SIMPLE_FAMILY = {"seed": "Seed", "sm4": "Sm4"}

# SLH-DSA: twelve parameter sets and their pre-hash variants.
SLH = re.compile(r"^SLH-DSA-(SHA2|SHAKE)-(128|192|256)(s|f)$")
SLH_HASH = re.compile(r"^SLH-DSA-(SHA2|SHAKE)-(128|192|256)(s|f)-WITH-(SHA256|SHA512|SHAKE128|SHAKE256)$")
SLH_DIGEST = {"SHA256": "Sha256", "SHA512": "Sha512", "SHAKE128": "Shake128",
              "SHAKE256": "Shake256"}

# Other curves OpenSSL lists: kept by name.
CURVE_NAME = re.compile(r"^(secp|sect|prime|c2pnb|c2tnb|c2onb|brainpoolP|wap-wsg-idm-ecid-wtls|"
                        r"Oakley-EC2N)")

# Identifiers OpenSSL's table does not hold, with the document that assigns
# each one.
MANUAL = [
    # RFC 5480, section 2.1.2
    ("1.3.132.1.12", "id-ecDH", "M::EcDh"),
    ("1.3.132.1.13", "id-ecMQV", "M::EcMqv"),
    # RFC 9708, section 3 (HSS/LMS in CMS; also used in X.509 by RFC 9802)
    ("1.2.840.113549.1.9.16.3.17", "id-alg-hss-lms-hashsig", "M::HssLms"),
    # RFC 9802, section 4 (XMSS and XMSS^MT in X.509)
    ("1.3.6.1.5.5.7.6.34", "id-alg-xmss-hashsig", "M::Xmss"),
    ("1.3.6.1.5.5.7.6.35", "id-alg-xmssmt-hashsig", "M::XmssMt"),
    # RFC 2876, Appendix A (SKIPJACK in CBC mode)
    ("2.16.840.1.101.2.1.1.4", "id-fortezzaConfidentialityAlgorithm",
     cipher("Skipjack", None, "Cbc")),
    # The page of the authors of RIPEMD-160, "Object identifiers" (arc of
    # TeleTrusT): homes.esat.kuleuven.be/~bosselae/ripemd160.html
    ("1.3.36.3.2.2", "ripemd128", "M::Hash(H::Ripemd128)"),
    ("1.3.36.3.2.3", "ripemd256", "M::Hash(H::Ripemd256)"),
    ("1.3.36.3.3.1.3", "rsaSignatureWithripemd128",
     sig("Rsa", "Pkcs1v15Signature", "Ripemd128")),
    ("1.3.36.3.3.1.4", "rsaSignatureWithripemd256",
     sig("Rsa", "Pkcs1v15Signature", "Ripemd256")),
]

# A post-quantum and a classical algorithm in one: composite ML-DSA (RFC 10073)
# and composite ML-KEM (draft-ietf-lamps-pq-composite-kem-23, approved and in
# the queue of the RFC Editor), with the numbers that IANA lists for both in
# "SMI Security for PKIX Algorithms" (1.3.6.1.5.5.7.6).
COMPOSITES = [
    (37, "id-MLDSA44-RSA2048-PSS-SHA256"),
    (38, "id-MLDSA44-RSA2048-PKCS15-SHA256"),
    (39, "id-MLDSA44-Ed25519-SHA512"),
    (40, "id-MLDSA44-ECDSA-P256-SHA256"),
    (41, "id-MLDSA65-RSA3072-PSS-SHA512"),
    (42, "id-MLDSA65-RSA3072-PKCS15-SHA512"),
    (43, "id-MLDSA65-RSA4096-PSS-SHA512"),
    (44, "id-MLDSA65-RSA4096-PKCS15-SHA512"),
    (45, "id-MLDSA65-ECDSA-P256-SHA512"),
    (46, "id-MLDSA65-ECDSA-P384-SHA512"),
    (47, "id-MLDSA65-ECDSA-brainpoolP256r1-SHA512"),
    (48, "id-MLDSA65-Ed25519-SHA512"),
    (49, "id-MLDSA87-ECDSA-P384-SHA512"),
    (50, "id-MLDSA87-ECDSA-brainpoolP384r1-SHA512"),
    (51, "id-MLDSA87-Ed448-SHAKE256"),
    (52, "id-MLDSA87-RSA3072-PSS-SHA512"),
    (53, "id-MLDSA87-RSA4096-PSS-SHA512"),
    (54, "id-MLDSA87-ECDSA-P521-SHA512"),
    (55, "id-MLKEM768-RSA2048-SHA3-256"),
    (56, "id-MLKEM768-RSA3072-SHA3-256"),
    (57, "id-MLKEM768-RSA4096-SHA3-256"),
    (58, "id-MLKEM768-X25519-SHA3-256"),
    (59, "id-MLKEM768-ECDH-P256-SHA3-256"),
    (60, "id-MLKEM768-ECDH-P384-SHA3-256"),
    (61, "id-MLKEM768-ECDH-brainpoolP256r1-SHA3-256"),
    (62, "id-MLKEM1024-RSA3072-SHA3-256"),
    (63, "id-MLKEM1024-ECDH-P384-SHA3-256"),
    (64, "id-MLKEM1024-ECDH-brainpoolP384r1-SHA3-256"),
    (65, "id-MLKEM1024-X448-SHA3-256"),
    (66, "id-MLKEM1024-ECDH-P521-SHA3-256"),
]
MANUAL += [
    (f"1.3.6.1.5.5.7.6.{number}", name, f'M::Composite("{name[3:]}")')
    for number, name in COMPOSITES
]


def meaning_for(names):
    for name in names:
        if name in MEANING:
            return MEANING[name]
    for name in names:
        m = REGULAR.match(name)
        if m:
            return cipher(REGULAR_FAMILY[m.group(1)], int(m.group(2)), MODES[m.group(3)])
        m = SIMPLE.match(name)
        if m:
            return cipher(SIMPLE_FAMILY[m.group(1)], 128, MODES[m.group(2)])
        m = SLH.match(name)
        if m:
            return f'M::Pq(F::SlhDsa, "{name}")'
        m = SLH_HASH.match(name)
        if m:
            base = f"HashSLH-DSA-{m.group(1)}-{m.group(2)}{m.group(3)}"
            return f'M::HashPq(F::SlhDsa, "{base}", H::{SLH_DIGEST[m.group(4)]})'
    for name in names:
        if CURVE_NAME.match(name):
            return f'M::CurveNamed("{name}")'
    return None


def openssl_objects():
    version = subprocess.run(["openssl", "version"], capture_output=True, text=True,
                             check=True).stdout.strip()
    text = subprocess.run(["openssl", "list", "-objects"], capture_output=True, text=True,
                          check=True).stdout
    rows = []
    for line in text.splitlines():
        if line.startswith("#") or " = " not in line:
            continue
        left, right = line.split(" = ", 1)
        parts = [p.strip() for p in right.split(", ")]
        oid = parts[-1]
        if not re.fullmatch(r"[0-9]+(\.[0-9]+)+", oid):
            continue
        names = [left.strip()] + parts[:-1]
        rows.append((oid, names))
    return version, rows


def build():
    version, rows = openssl_objects()
    table = {}
    used = set()
    for oid, names in rows:
        meaning = meaning_for(names)
        if meaning is None:
            continue
        for n in names:
            if n in MEANING:
                used.add(n)
        # The long name is the more readable one.
        table[oid] = (names[-1], meaning)
    missing = sorted(set(MEANING) - used)
    for oid, name, meaning in MANUAL:
        if oid in table:
            raise SystemExit(f"manual entry {oid} is now in OpenSSL's table: remove it")
        table[oid] = (name, meaning)
    lines = [
        "//! Object identifiers and what each one means for the inventory.",
        "//!",
        "//! GENERATED by scripts/gen-oids.py. Do not edit by hand.",
        f"//! Identifiers taken from the object table of: {version}.",
        "//! Entries that OpenSSL does not list are in the script, each with the",
        "//! document that assigns it.",
        "",
        "use super::oids::Meaning as M;",
        "use crate::model::{Curve as C, Family as F, HashAlg as H, Mode as Mo, RsaScheme as S};",
        "",
        "/// `(dotted identifier, name, meaning)`, sorted by identifier.",
        "#[rustfmt::skip]",
        "pub(super) static TABLE: &[(&str, &str, M)] = &[",
    ]
    for oid in sorted(table):
        name, meaning = table[oid]
        lines.append(f'    ("{oid}", "{name}", {meaning}),')
    lines.append("];")
    lines.append("")
    return "\n".join(lines), missing, len(table)


def main():
    text, missing, count = build()
    if missing:
        print("names in the script that this OpenSSL does not list (no entry made):")
        for n in missing:
            print("  " + n)
    if "--check" in sys.argv[1:]:
        current = OUT.read_text(encoding="utf-8") if OUT.exists() else ""
        if current != text:
            print(f"{OUT} is out of date: run scripts/gen-oids.py")
            raise SystemExit(1)
        print(f"{OUT.name} is current ({count} entries)")
        return
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(text, encoding="utf-8")
    print(f"wrote {OUT} ({count} entries)")


if __name__ == "__main__":
    main()
