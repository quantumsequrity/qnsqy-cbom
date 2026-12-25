//! Programs written in Go: with which version, from which modules, and which
//! functions for cryptography are in them.
//!
//! Such a program is linked with no library. All of it is in one file, and
//! the file says what it is made of, also when its symbols were taken out:
//! a record of the build has the version of Go and the modules (the format is
//! that of the package `debug/buildinfo`), and the table with which a program
//! names its functions when it fails has each of them by the path of its
//! package. The linker leaves out what nothing in the program can reach, so a
//! function that is there can be called. Whether it ever is, is not known. A
//! cipher can also be there because another algorithm is made of it: the
//! methods of DES for Triple DES, and Blowfish for bcrypt. Which cipher a mode
//! is given is told only where one alone comes into question.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use regex::bytes::Regex;

use super::part::Part;
use super::{pieces, How, Tables, Text};
use crate::error::Result;
use crate::knowledge::names;
use crate::model::AlgorithmSpec;
use crate::parse::{pem::find, shown};

/// How the record of the build begins.
pub(super) const MAGIC: &[u8] = b"\xFF Go buildinf:";
/// The size of its first part.
const HEAD: u64 = 32;
/// The most bytes of the record that are read. The list of a large program
/// has some hundred modules, each in a line of about 100 bytes.
const MOST_RECORD: u64 = 1024 * 1024;
/// The mark in front of the list of modules, which is all that leads to it
/// in a program of Go before 1.18.
const LIST: &[u8] = b"\x30\x77\xAF\x0C\x92\x74\x08\x02\x41\xE1\xC1\x07\xE6\xD6\x18\xE6";
/// The most bytes of a name of a function in front of and behind the word by
/// which it is found.
const MOST_PATH: usize = 300;

/// The name of the packages that come with Go.
pub(super) const STANDARD: &str = "Go standard library";
/// The part of them that is made for FIPS 140, in a version of its own.
const MODULE: &str = "Go Cryptographic Module";
/// The version that is written for a program of Go before 1.18.
const OLD: &str = "1.17 or older";

/// The modules for cryptography that are named with their version.
const MODULES: &[&str] = &[
    "golang.org/x/crypto",
    "github.com/cloudflare/circl",
    "github.com/ProtonMail/go-crypto",
    "github.com/golang-jwt/jwt",
    "github.com/dgrijalva/jwt-go",
    "github.com/go-jose/go-jose",
    "github.com/square/go-jose",
    "gopkg.in/square/go-jose.v2",
    "gopkg.in/go-jose/go-jose.v2",
    "github.com/lestrrat-go/jwx",
    "github.com/miekg/pkcs11",
    "github.com/ThalesGroup/crypto11",
    "github.com/tink-crypto/tink-go",
    "github.com/google/tink/go",
    "github.com/emmansun/gmsm",
    "github.com/tjfoc/gmsm",
    "github.com/decred/dcrd/dcrec/secp256k1",
    "github.com/btcsuite/btcd/btcec",
    "github.com/open-quantum-safe/liboqs-go",
    "github.com/golang-fips/openssl",
    "github.com/microsoft/go-crypto-openssl",
    "github.com/minio/sha256-simd",
    "github.com/zeebo/blake3",
    "github.com/pion/dtls",
    "github.com/quic-go/quic-go",
    "github.com/smallstep/crypto",
    "go.step.sm/crypto",
    "filippo.io/age",
    "filippo.io/edwards25519",
    "filippo.io/hpke",
    "filippo.io/mlkem768",
    "filippo.io/nistec",
    "lukechampine.com/blake3",
];

/// The package, how the name of a function in it begins, and the algorithm.
/// Of several rows for one package the first that fits counts.
///
/// A row without a function has the family. Where its package has other rows
/// too, it is the last resort: with one of them in the program it says
/// nothing, since the helpers of every function of the package fit it.
const FUNCTIONS: &[(&str, &str, &str)] = &[
    ("crypto/aes", "NewCipher", "AES"),
    // The type of Triple DES holds three of DES, so the linker keeps the
    // methods of `desCipher` for it. Single DES starts with `NewCipher`
    // alone. A function that the compiler built into another one has its name
    // in the table as well.
    ("crypto/des", "NewTripleDESCipher", "3DES"),
    ("crypto/des", "(*tripleDESCipher)", "3DES"),
    ("crypto/des", "NewCipher", "DES"),
    ("crypto/rc4", "NewCipher", "RC4"),
    ("crypto/rc4", "(*Cipher)", "RC4"),
    ("crypto/md5", "New", "MD5"),
    ("crypto/md5", "Sum", "MD5"),
    ("crypto/md5", "(*digest)", "MD5"),
    ("crypto/sha1", "New", "SHA-1"),
    ("crypto/sha1", "Sum", "SHA-1"),
    ("crypto/sha1", "(*digest)", "SHA-1"),
    ("crypto/sha256", "New224", "SHA-224"),
    ("crypto/sha256", "Sum224", "SHA-224"),
    ("crypto/sha256", "New", "SHA-256"),
    ("crypto/sha256", "Sum256", "SHA-256"),
    ("crypto/sha256", "(*digest)", "SHA-256"),
    ("crypto/sha512", "New384", "SHA-384"),
    ("crypto/sha512", "Sum384", "SHA-384"),
    ("crypto/sha512", "New512_224", "SHA-512/224"),
    ("crypto/sha512", "Sum512_224", "SHA-512/224"),
    ("crypto/sha512", "New512_256", "SHA-512/256"),
    ("crypto/sha512", "Sum512_256", "SHA-512/256"),
    ("crypto/sha512", "New", "SHA-512"),
    ("crypto/sha512", "Sum512", "SHA-512"),
    ("crypto/sha512", "(*digest)", "SHA-512"),
    ("crypto/sha3", "New224", "SHA3-224"),
    ("crypto/sha3", "Sum224", "SHA3-224"),
    ("crypto/sha3", "New256", "SHA3-256"),
    ("crypto/sha3", "Sum256", "SHA3-256"),
    ("crypto/sha3", "New384", "SHA3-384"),
    ("crypto/sha3", "Sum384", "SHA3-384"),
    ("crypto/sha3", "New512", "SHA3-512"),
    ("crypto/sha3", "Sum512", "SHA3-512"),
    ("crypto/sha3", "NewSHAKE128", "SHAKE128"),
    ("crypto/sha3", "SumSHAKE128", "SHAKE128"),
    ("crypto/sha3", "NewSHAKE256", "SHAKE256"),
    ("crypto/sha3", "SumSHAKE256", "SHAKE256"),
    // A function of its own, for which there is no exact name here.
    ("crypto/sha3", "NewCSHAKE", "SHA-3"),
    ("crypto/sha3", "", "SHA-3"),
    ("crypto/hmac", "New", "HMAC"),
    ("crypto/hkdf", "", "HKDF"),
    ("crypto/pbkdf2", "", "PBKDF2"),
    ("crypto/dsa", "", "DSA"),
    ("crypto/rsa", "SignPKCS1v15", "RSASSA-PKCS1-v1_5"),
    ("crypto/rsa", "VerifyPKCS1v15", "RSASSA-PKCS1-v1_5"),
    ("crypto/rsa", "SignPSS", "RSA-PSS"),
    ("crypto/rsa", "VerifyPSS", "RSA-PSS"),
    ("crypto/rsa", "EncryptOAEP", "RSA-OAEP"),
    ("crypto/rsa", "DecryptOAEP", "RSA-OAEP"),
    ("crypto/rsa", "EncryptPKCS1v15", "RSAES-PKCS1-v1_5"),
    ("crypto/rsa", "DecryptPKCS1v15", "RSAES-PKCS1-v1_5"),
    // It makes a key, and what for is not known, whatever stands beside it.
    ("crypto/rsa", "GenerateKey", "RSA"),
    ("crypto/rsa", "GenerateMultiPrimeKey", "RSA"),
    ("crypto/rsa", "", "RSA"),
    ("crypto/ecdsa", "", "ECDSA"),
    ("crypto/ecdh", "(*x25519Curve)", "X25519"),
    ("crypto/ecdh", "(*nistCurve)", "ECDH"),
    ("crypto/ed25519", "", "Ed25519"),
    // It makes the cipher from the inner package of the standard library,
    // which every program with random numbers has: `crypto/aes` is not there.
    ("crypto/hpke", "AES128GCM", "AES-128-GCM"),
    ("crypto/hpke", "AES256GCM", "AES-256-GCM"),
    ("crypto/hpke", "ChaCha20Poly1305", "ChaCha20-Poly1305"),
    ("crypto/mldsa", "", "ML-DSA"),
    ("golang.org/x/crypto/argon2", "IDKey", "Argon2id"),
    ("golang.org/x/crypto/argon2", "Key", "Argon2i"),
    ("golang.org/x/crypto/bcrypt", "", "bcrypt"),
    ("golang.org/x/crypto/blake2b", "New256", "BLAKE2b-256"),
    ("golang.org/x/crypto/blake2b", "Sum256", "BLAKE2b-256"),
    ("golang.org/x/crypto/blake2b", "New384", "BLAKE2b-384"),
    ("golang.org/x/crypto/blake2b", "Sum384", "BLAKE2b-384"),
    ("golang.org/x/crypto/blake2b", "New512", "BLAKE2b-512"),
    ("golang.org/x/crypto/blake2b", "Sum512", "BLAKE2b-512"),
    // `New` is given the size as a value, and there is `NewXOF`.
    ("golang.org/x/crypto/blake2b", "New", "BLAKE2b"),
    ("golang.org/x/crypto/blake2b", "", "BLAKE2b"),
    ("golang.org/x/crypto/blake2s", "New128", "BLAKE2s-128"),
    ("golang.org/x/crypto/blake2s", "New256", "BLAKE2s-256"),
    ("golang.org/x/crypto/blake2s", "Sum256", "BLAKE2s-256"),
    ("golang.org/x/crypto/blake2s", "New", "BLAKE2s"),
    ("golang.org/x/crypto/blake2s", "", "BLAKE2s"),
    // Every mode of a cipher asks for the first of these two, and bcrypt
    // calls none of them. The others are in `INSIDE`.
    (
        "golang.org/x/crypto/blowfish",
        "(*Cipher).BlockSize",
        "Blowfish",
    ),
    (
        "golang.org/x/crypto/blowfish",
        "(*Cipher).Decrypt",
        "Blowfish",
    ),
    ("golang.org/x/crypto/cast5", "", "CAST5"),
    (
        "golang.org/x/crypto/chacha20",
        "NewUnauthenticatedCipher",
        "ChaCha20",
    ),
    ("golang.org/x/crypto/chacha20", "(*Cipher)", "ChaCha20"),
    (
        "golang.org/x/crypto/chacha20poly1305",
        "NewX",
        "XChaCha20-Poly1305",
    ),
    (
        "golang.org/x/crypto/chacha20poly1305",
        "(*xchacha20poly1305)",
        "XChaCha20-Poly1305",
    ),
    (
        "golang.org/x/crypto/chacha20poly1305",
        "New",
        "ChaCha20-Poly1305",
    ),
    (
        "golang.org/x/crypto/chacha20poly1305",
        "",
        "ChaCha20-Poly1305",
    ),
    ("golang.org/x/crypto/curve25519", "", "X25519"),
    ("golang.org/x/crypto/ed25519", "", "Ed25519"),
    ("golang.org/x/crypto/hkdf", "", "HKDF"),
    ("golang.org/x/crypto/md4", "", "MD4"),
    // "essentially a wrapper for HMAC-SHA-512 [...] truncated to 32 bytes"
    ("golang.org/x/crypto/nacl/auth", "", "HMAC-SHA-512"),
    // The X25519 of `nacl/box` is a function of `curve25519`.
    (
        "golang.org/x/crypto/nacl/secretbox",
        "",
        "XSalsa20-Poly1305",
    ),
    ("golang.org/x/crypto/nacl/sign", "", "Ed25519"),
    ("golang.org/x/crypto/bn256", "", "bn256"),
    ("golang.org/x/crypto/openpgp/ecdh", "", "ECDH"),
    ("golang.org/x/crypto/openpgp/elgamal", "", "ElGamal"),
    ("golang.org/x/crypto/pbkdf2", "", "PBKDF2"),
    ("golang.org/x/crypto/pkcs12/internal/rc2", "New", "RC2"),
    // Other packages use a copy of their own (`internal/poly1305`).
    ("golang.org/x/crypto/poly1305", "", "Poly1305"),
    ("golang.org/x/crypto/ripemd160", "", "RIPEMD-160"),
    // Its key is a `*[32]byte`.
    ("golang.org/x/crypto/salsa20", "", "Salsa20-256"),
    ("golang.org/x/crypto/salsa20/salsa", "Core208", "Salsa20/8"),
    ("golang.org/x/crypto/scrypt", "", "scrypt"),
    ("golang.org/x/crypto/sha3", "New224", "SHA3-224"),
    ("golang.org/x/crypto/sha3", "Sum224", "SHA3-224"),
    ("golang.org/x/crypto/sha3", "New256", "SHA3-256"),
    ("golang.org/x/crypto/sha3", "Sum256", "SHA3-256"),
    ("golang.org/x/crypto/sha3", "New384", "SHA3-384"),
    ("golang.org/x/crypto/sha3", "Sum384", "SHA3-384"),
    ("golang.org/x/crypto/sha3", "New512", "SHA3-512"),
    ("golang.org/x/crypto/sha3", "Sum512", "SHA3-512"),
    ("golang.org/x/crypto/sha3", "NewShake128", "SHAKE128"),
    ("golang.org/x/crypto/sha3", "ShakeSum128", "SHAKE128"),
    ("golang.org/x/crypto/sha3", "NewShake256", "SHAKE256"),
    ("golang.org/x/crypto/sha3", "ShakeSum256", "SHAKE256"),
    ("golang.org/x/crypto/sha3", "NewCShake", "SHA-3"),
    ("golang.org/x/crypto/sha3", "NewLegacyKeccak", "SHA-3"),
    ("golang.org/x/crypto/sha3", "", "SHA-3"),
    (
        "golang.org/x/crypto/ssh/internal/bcrypt_pbkdf",
        "",
        "bcrypt-pbkdf",
    ),
    ("golang.org/x/crypto/tea", "", "TEA"),
    ("golang.org/x/crypto/twofish", "", "Twofish"),
    ("golang.org/x/crypto/xtea", "", "XTEA"),
    ("github.com/ProtonMail/go-crypto/openpgp/ecdh", "", "ECDH"),
    (
        "github.com/ProtonMail/go-crypto/openpgp/elgamal",
        "",
        "ElGamal",
    ),
    ("github.com/ProtonMail/go-crypto/openpgp/ed448", "", "Ed448"),
    ("github.com/ProtonMail/go-crypto/openpgp/x448", "", "X448"),
    ("github.com/cloudflare/circl/dh/x25519", "", "X25519"),
    ("github.com/cloudflare/circl/dh/x448", "", "X448"),
    ("github.com/cloudflare/circl/sign/ed25519", "", "Ed25519"),
    ("github.com/cloudflare/circl/sign/ed448", "", "Ed448"),
    ("github.com/cloudflare/circl/sign/slhdsa", "", "SLH-DSA"),
    (
        "github.com/cloudflare/circl/kem/mlkem/mlkem512",
        "",
        "ML-KEM-512",
    ),
    (
        "github.com/cloudflare/circl/kem/mlkem/mlkem768",
        "",
        "ML-KEM-768",
    ),
    (
        "github.com/cloudflare/circl/kem/mlkem/mlkem1024",
        "",
        "ML-KEM-1024",
    ),
    (
        "github.com/cloudflare/circl/kem/kyber/kyber512",
        "",
        "Kyber512",
    ),
    (
        "github.com/cloudflare/circl/kem/kyber/kyber768",
        "",
        "Kyber768",
    ),
    (
        "github.com/cloudflare/circl/kem/kyber/kyber1024",
        "",
        "Kyber1024",
    ),
    (
        "github.com/cloudflare/circl/sign/mldsa/mldsa44",
        "",
        "ML-DSA-44",
    ),
    (
        "github.com/cloudflare/circl/sign/mldsa/mldsa65",
        "",
        "ML-DSA-65",
    ),
    (
        "github.com/cloudflare/circl/sign/mldsa/mldsa87",
        "",
        "ML-DSA-87",
    ),
    ("filippo.io/edwards25519", "", "Ed25519"),
    ("filippo.io/mlkem768", "", "ML-KEM-768"),
];

/// An algorithm that others are made of: its package, how the name of a
/// function in it begins, the algorithm, and the functions that are there for
/// the others. With one of those in the program, it is not said of its own.
const INSIDE: &[Inside] = &[
    // bcrypt, and the key derivation of SSH that is made of bcrypt
    (
        "golang.org/x/crypto/blowfish",
        "",
        "Blowfish",
        &[("golang.org/x/crypto/blowfish", "NewSaltedCipher")],
    ),
    // It makes a key and encrypts nothing. The cipher calls it for a nonce of
    // 24 bytes (draft-irtf-cfrg-xchacha-03, section 2.2).
    (
        "golang.org/x/crypto/chacha20",
        "HChaCha20",
        "HChaCha20",
        &[
            ("golang.org/x/crypto/chacha20", "NewUnauthenticatedCipher"),
            ("golang.org/x/crypto/chacha20", "(*Cipher)"),
        ],
    ),
    (
        "golang.org/x/crypto/salsa20/salsa",
        "HSalsa20",
        "HSalsa20",
        &[
            ("golang.org/x/crypto/nacl/", ""),
            ("golang.org/x/crypto/salsa20", ""),
        ],
    ),
    // Its key is a `*[32]byte` too.
    (
        "golang.org/x/crypto/salsa20/salsa",
        "XORKeyStream",
        "Salsa20-256",
        &[("golang.org/x/crypto/nacl/", "")],
    ),
    // The curves by themselves, which say what for only with another package
    ("crypto/elliptic", "P224", "EC-P-224", ON_CURVES),
    ("crypto/elliptic", "P256", "EC-P-256", ON_CURVES),
    ("crypto/elliptic", "P384", "EC-P-384", ON_CURVES),
    ("crypto/elliptic", "P521", "EC-P-521", ON_CURVES),
];
type Inside = (
    &'static str,
    &'static str,
    &'static str,
    &'static [(&'static str, &'static str)],
);
const ON_CURVES: &[(&str, &str)] = &[
    ("crypto/ecdsa", ""),
    ("crypto/ecdh", ""),
    ("github.com/ProtonMail/go-crypto/openpgp/ecdh", ""),
    ("golang.org/x/crypto/openpgp/ecdh", ""),
];

/// The block ciphers of [`FUNCTIONS`], with the bytes of a block.
const BLOCKS: &[(&str, usize)] = &[
    ("AES", 16),
    ("Twofish", 16),
    ("3DES", 8),
    ("DES", 8),
    ("Blowfish", 8),
    ("CAST5", 8),
    ("RC2", 8),
    ("TEA", 8),
    ("XTEA", 8),
];

/// The modes, each made by a function that is given a block cipher: the
/// package, how the function begins, the mode, and the bytes that a block
/// must have where the function refuses any other cipher.
const MODES: &[(&str, &str, &str, Option<usize>)] = &[
    ("crypto/cipher", "NewCBC", "CBC", None),
    ("crypto/cipher", "NewCFB", "CFB", None),
    ("crypto/cipher", "NewCTR", "CTR", None),
    ("crypto/cipher", "NewGCM", "GCM", Some(16)),
    ("crypto/cipher", "NewOFB", "OFB", None),
    ("golang.org/x/crypto/xts", "NewCipher", "XTS", Some(16)),
    ("golang.org/x/crypto/xts", "(*Cipher)", "XTS", Some(16)),
    ("github.com/ProtonMail/go-crypto/eax", "NewEAX", "EAX", None),
    (
        "github.com/ProtonMail/go-crypto/ocb",
        "NewOCB",
        "OCB",
        Some(16),
    ),
];

/// The functions of packages that everybody uses that put a cipher and a mode
/// together in their own code.
const PAIRS: &[(&str, &str, &str, &str)] = &[
    ("crypto/tls", "aeadAESGCM", "AES", "GCM"),
    ("crypto/tls", "cipherAES", "AES", "CBC"),
    ("crypto/tls", "cipher3DES", "3DES", "CBC"),
    // The five ciphers of encrypted PEM (`rfc1423Algos`)
    ("crypto/x509", "DecryptPEMBlock", "AES", "CBC"),
    ("crypto/x509", "DecryptPEMBlock", "3DES", "CBC"),
    ("crypto/x509", "DecryptPEMBlock", "DES", "CBC"),
    ("crypto/x509", "EncryptPEMBlock", "AES", "CBC"),
    ("crypto/x509", "EncryptPEMBlock", "3DES", "CBC"),
    ("crypto/x509", "EncryptPEMBlock", "DES", "CBC"),
    (PKCS12, "shaWithTripleDESCBC", "3DES", "CBC"),
    (PKCS12, "(*shaWithTripleDESCBC)", "3DES", "CBC"),
    (PKCS12, "shaWith40BitRC2CBC", "RC2", "CBC"),
    (PKCS12, "(*shaWith40BitRC2CBC)", "RC2", "CBC"),
    (SSH, "newAESCBCCipher", "AES", "CBC"),
    (SSH, "newAESCTR", "AES", "CTR"),
    (SSH, "newGCMCipher", "AES", "GCM"),
    (SSH, "newTripleDESCBCCipher", "3DES", "CBC"),
];
const PKCS12: &str = "golang.org/x/crypto/pkcs12";
const SSH: &str = "golang.org/x/crypto/ssh";

/// Where the types stand that do the work of `crypto/aes` and `crypto/des` in
/// the Go of Red Hat and of Microsoft.
const BEHIND_THE_STANDARD: &[&str] = &[
    "github.com/golang-fips/openssl",
    "github.com/microsoft/go-crypto-openssl",
];
/// The most types of a program that are kept for [`Names::other_cipher`].
const MOST_TYPES: usize = 10_000;

/// A package with which a program speaks a protocol: the function that is
/// there when it does, and the name of the protocol.
const PROTOCOLS: &[(&str, &str, &str)] = &[
    ("crypto/tls", "(*Conn).", "TLS"),
    (SSH, "NewClientConn", "SSH"),
    (SSH, "NewServerConn", "SSH"),
];

/// The words by which the names of these functions are found, and the methods
/// that every block cipher has, in whatever package.
static HINTS: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?-u)crypto/|/circl/|filippo\.io/|\.(?:BlockSize|Encrypt|Decrypt)").ok()
});

/// The best name for each find: that of a function that a program calls,
/// before that of a method. The third part is where the package is from.
type Best<What = &'static str> = BTreeMap<What, Name>;
type Name = (bool, String, Option<&'static str>);

/// Read a program in which the record of a build stands at `at`.
pub(super) fn read(
    part: &mut Part<'_>,
    ranges: &[(u64, u64)],
    at: u64,
    out: &mut Tables,
) -> Result<()> {
    let head = part.up_to(at, HEAD)?;
    // The size of an address, then the form of the record.
    let (Some(4 | 8 | 0), Some(form @ 0..=3)) = (head.get(14), head.get(15)) else {
        return Ok(());
    };
    let record = part.up_to(at.saturating_add(HEAD), MOST_RECORD)?;
    let (version, list) = if form & 2 == 0 {
        (Some((OLD.to_string(), "Go buildinf".to_string())), None)
    } else {
        let mut rest = record.as_slice();
        let version = string(&mut rest).and_then(go_version);
        let list = string(&mut rest);
        if version.is_none() {
            return Ok(());
        }
        (version, list.map(|list| list.to_vec()))
    };
    let mut seen = Names::default();
    let mut older: Option<u64> = None;
    let whole = pieces(part, ranges, 2 * MOST_PATH as u64, &mut |start, data| {
        seen.look(data);
        if list.is_none() && older.is_none() {
            older = find(data, LIST).map(|list| start.saturating_add(list as u64));
        }
    })?;
    if !whole {
        out.too_long();
    }
    let (list, listed_at) = match (list, older) {
        (Some(list), _) => (list, at),
        (None, Some(older)) => (part.up_to(older, MOST_RECORD)?, older),
        (None, None) => (Vec::new(), at),
    };
    let mut library = |name: &'static str, version: String, text: String, at: u64| {
        out.built_in.entry((name, version)).or_insert(Text {
            at,
            text,
            itself: true,
        });
    };
    for (name, version) in modules(&list) {
        let text = format!("{name} {version}");
        library(name, version, text, listed_at);
    }
    // Without a function for cryptography the version of Go says nothing here.
    if seen.standard {
        if let Some((version, text)) = version {
            library(STANDARD, version, text, at);
        }
    }
    seen.settle();
    for (algorithm, (_, name, from)) in seen.algorithms {
        let spec = names::parse(algorithm).unwrap_or_else(|| AlgorithmSpec::unknown(algorithm));
        out.find(How::Own, (&spec, &spec.slug()), None, &name, from);
    }
    for ((cipher, mode), (_, name, from)) in seen.pairs {
        let spec = in_mode(cipher, mode);
        out.find(How::Own, (&spec, &spec.slug()), None, &name, from);
    }
    for (mode, (_, name, from)) in seen.modes {
        let spec = AlgorithmSpec::unknown(format!("{mode}, block cipher not known"));
        out.find(How::Own, (&spec, &spec.slug()), None, &name, from);
    }
    for (protocol, (_, name, _)) in seen.protocols {
        out.speaks.entry(protocol).or_insert(name);
    }
    Ok(())
}

/// A block cipher in a mode.
fn in_mode(cipher: &str, mode: &str) -> AlgorithmSpec {
    let name = names::parse(cipher).map_or_else(|| cipher.to_string(), |spec| spec.name());
    let name = format!("{name}-{mode}");
    names::parse(&name).unwrap_or_else(|| AlgorithmSpec::unknown(name))
}

/// A text with its length in front, in groups of 7 bits, the lowest first.
fn string<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
    let mut length = 0usize;
    for shift in (0..28).step_by(7) {
        let (byte, behind) = rest.split_first()?;
        *rest = behind;
        length |= usize::from(byte & 0x7F) << shift;
        if byte & 0x80 == 0 {
            let text = rest.get(..length)?;
            *rest = rest.get(length..)?;
            return Some(text);
        }
    }
    None
}

/// The version of Go in its numbers, and as it is written.
fn go_version(text: &[u8]) -> Option<(String, String)> {
    let text = std::str::from_utf8(text).ok()?;
    let start = text.find("go1.")?;
    let numbers: String = text
        .get(start + 2..)?
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    let numbers = numbers.trim_end_matches('.').to_string();
    (numbers.len() > 2).then(|| (numbers, shown(text, 100)))
}

/// The modules for cryptography in the list of a program, with their
/// versions. A module that was replaced by another has the version of that
/// one.
fn modules(list: &[u8]) -> BTreeMap<&'static str, String> {
    let mut found = BTreeMap::new();
    let mut last = None;
    // A list of an older program has a mark in front, and ends at another.
    let text = String::from_utf8_lossy(list);
    for line in text.split('\n').take(20_000) {
        let mut fields = line.split('\t');
        let kind = fields.next().unwrap_or_default();
        // The mark of 16 bytes stands in front of the first word.
        let kind = if kind.ends_with("path") { "path" } else { kind };
        match kind {
            "path" | "mod" | "dep" => {
                last = None;
                let (Some(path), Some(version)) = (fields.next(), fields.next()) else {
                    continue;
                };
                last = MODULES
                    .iter()
                    .copied()
                    .find(|module| is_module(path, module));
                if let (Some(module), Some(version)) = (last, version_of(version)) {
                    found.insert(module, version);
                }
            }
            "=>" => {
                let Some(module) = last else {
                    continue;
                };
                match fields.nth(1).and_then(version_of) {
                    Some(version) => found.insert(module, version),
                    // By a folder of the one who built it: its version is not
                    // stated.
                    None => found.remove(module),
                };
            }
            "build" => {
                let setting = fields.next().unwrap_or_default();
                let version = setting.strip_prefix("GOFIPS140=").and_then(version_of);
                if let Some(version) = version.filter(|version| version.starts_with('v')) {
                    found.insert(MODULE, version);
                }
            }
            // Behind the end of the list of an older program.
            _ => break,
        }
    }
    found
}

/// The version of a module as it is written, when one is.
fn version_of(version: &str) -> Option<String> {
    let version = shown(version.trim(), 60);
    (!version.is_empty() && version != "(devel)").then_some(version)
}

/// Whether a path is that of a module, also in a later main version
/// (`/v2`).
fn is_module(path: &str, module: &str) -> bool {
    path.strip_prefix(module).is_some_and(|rest| {
        rest.is_empty()
            || rest
                .strip_prefix("/v")
                .is_some_and(|number| number.bytes().all(|byte| byte.is_ascii_digit()))
    })
}

/// What the names of the functions say.
#[derive(Default)]
struct Names {
    algorithms: Best,
    protocols: Best,
    /// What was found by the rows without a function, for each package
    families: BTreeMap<&'static str, Best>,
    /// The packages of which a row with a function was found
    exact: BTreeSet<&'static str>,
    /// What was found of [`INSIDE`]
    inside: Best,
    /// Those of them that are there for another algorithm
    explained: BTreeSet<&'static str>,
    /// The modes that are given a block cipher; at the end, those of which it
    /// is not known which cipher that is
    modes: Best,
    /// The ciphers of which the mode is known
    pairs: Best<(&'static str, &'static str)>,
    /// The types with a method that says the size of a block
    sized: BTreeSet<String>,
    /// The types with a method that encrypts or decrypts a block
    crypting: BTreeSet<String>,
    /// Whether one of them is from the packages that come with Go
    standard: bool,
}

impl Names {
    /// When all names were read: take over the families of the packages of
    /// which no exact function was found, and the ciphers that no other
    /// algorithm explains. Then put the modes and the ciphers together.
    fn settle(&mut self) {
        for (package, found) in std::mem::take(&mut self.families) {
            if !self.exact.contains(package) {
                for (algorithm, name) in found {
                    better(&mut self.algorithms, algorithm, name);
                }
            }
        }
        for (algorithm, name) in std::mem::take(&mut self.inside) {
            if !self.explained.contains(algorithm) {
                better(&mut self.algorithms, algorithm, name);
            }
        }
        self.settle_modes();
    }

    /// A mode belongs to the one block cipher of the program that it can be
    /// given. Of several, only the packages of [`PAIRS`] say which one it is,
    /// and where they brought all of the ciphers along, the mode is theirs.
    fn settle_modes(&mut self) {
        let other = self.other_cipher();
        let known: Vec<(&str, &str)> = self.pairs.keys().copied().collect();
        let brought: BTreeSet<&str> = known.iter().map(|(_, mode)| *mode).collect();
        let has_mode = |cipher: &&str| known.iter().any(|(of, _)| of == cipher);
        for (mode, name) in std::mem::take(&mut self.modes) {
            let block = MODES
                .iter()
                .find(|row| row.2 == mode)
                .and_then(|(_, _, _, block)| *block);
            let ciphers: Vec<&'static str> = BLOCKS
                .iter()
                .filter(|(cipher, size)| {
                    self.algorithms.contains_key(cipher) && block.is_none_or(|block| block == *size)
                })
                .map(|(cipher, _)| *cipher)
                .collect();
            match ciphers.as_slice() {
                [cipher] if !other => better(&mut self.pairs, (*cipher, mode), name),
                [_, ..] if !other && brought.contains(mode) && ciphers.iter().all(has_mode) => {}
                _ => {
                    self.modes.insert(mode, name);
                }
            }
        }
        // The cipher without its mode says nothing more.
        for (cipher, _) in self.pairs.keys() {
            self.algorithms.remove(cipher);
        }
    }

    /// Whether the program has a block cipher that has no name here. Whatever
    /// is given to a mode has these methods (`cipher.Block`), and the linker
    /// keeps them.
    fn other_cipher(&self) -> bool {
        if self.sized.len() >= MOST_TYPES || self.crypting.len() >= MOST_TYPES {
            return true;
        }
        self.sized.intersection(&self.crypting).any(|of| {
            let package = without_vendor(of.rsplit_once('.').map_or("", |(package, _)| package));
            let known = package.starts_with("crypto/")
                || FUNCTIONS.iter().any(|(of, _, algorithm)| {
                    *of == package && BLOCKS.iter().any(|(cipher, _)| cipher == algorithm)
                })
                || BEHIND_THE_STANDARD
                    .iter()
                    .any(|module| is_module(package, module));
            !known
        })
    }

    /// Note a method of a block cipher: `main.(*own).BlockSize`.
    fn method(&mut self, name: &str) {
        let Some((of, method)) = name.rsplit_once('.') else {
            return;
        };
        let types = match method {
            "BlockSize" => &mut self.sized,
            "Encrypt" | "Decrypt" => &mut self.crypting,
            _ => return,
        };
        if types.len() < MOST_TYPES {
            types.insert(of.replace("(*", "").replace(')', ""));
        }
    }

    /// Look for names in a piece of the file. Each ends with a zero byte, and
    /// so does the one in front of it.
    fn look(&mut self, data: &[u8]) {
        let Some(hints) = HINTS.as_ref() else {
            return;
        };
        let mut done = 0;
        for seen in hints.find_iter(data) {
            if seen.start() < done {
                continue;
            }
            let from = seen.start().saturating_sub(MOST_PATH).max(done);
            let before = data.get(from..seen.start()).unwrap_or_default();
            let behind = data.get(seen.end()..).unwrap_or_default();
            let behind = behind.get(..behind.len().min(MOST_PATH)).unwrap_or(behind);
            let Some(start) = before.iter().rposition(|byte| *byte == 0) else {
                continue;
            };
            let length = behind.iter().position(|byte| *byte == 0);
            if length.is_none() && behind.len() < MOST_PATH {
                // Cut off at the end of the piece: the next one has all of it.
                break;
            }
            let end = seen.end() + length.unwrap_or(behind.len());
            done = end;
            let name = data.get(from + start + 1..end).unwrap_or_default();
            if let Ok(name) = std::str::from_utf8(name) {
                self.name(name);
            }
        }
    }

    /// One name: the path of the package, a dot, and the function.
    fn name(&mut self, name: &str) {
        self.method(name);
        // The types behind a function can have paths of their own.
        let path = name.split(['(', '[']).next().unwrap_or_default();
        let Some(dot) = path
            .rfind('/')
            .and_then(|slash| Some(slash + path.get(slash..)?.find('.')?))
        else {
            return;
        };
        let (Some(package), Some(function)) = (name.get(..dot), name.get(dot + 1..)) else {
            return;
        };
        // A copy that a program or the standard library brings along.
        let package = without_vendor(package);
        let fits = |row: &&(&'static str, &str, &'static str)| {
            package == row.0 && function.starts_with(row.1)
        };
        if let Some((_, _, protocol)) = PROTOCOLS.iter().find(fits) {
            keep(&mut self.protocols, protocol, package, function);
            self.standard |= package.starts_with("crypto/");
        }
        // What only tells of an error, or sets up a package, is no use.
        if function.ends_with(".Error") || function.starts_with("init") {
            return;
        }
        let row = match package {
            "crypto/mlkem" if function.contains("1024") => {
                Some(("crypto/mlkem", "1024", "ML-KEM-1024"))
            }
            "crypto/mlkem" if function.contains("768") => {
                Some(("crypto/mlkem", "768", "ML-KEM-768"))
            }
            _ => FUNCTIONS.iter().find(fits).copied(),
        };
        if let Some((of, begins, algorithm)) = row {
            let best = if begins.is_empty() {
                self.families.entry(of).or_default()
            } else {
                self.exact.insert(of);
                &mut self.algorithms
            };
            keep(best, algorithm, package, function);
            self.standard |= package.starts_with("crypto/");
        }
        for (_, _, algorithm, others) in INSIDE {
            let is = |of: &str| of == package || (of.ends_with('/') && package.starts_with(of));
            if others
                .iter()
                .any(|(of, begins)| is(of) && function.starts_with(begins))
            {
                self.explained.insert(algorithm);
            }
        }
        for (of, begins, algorithm, _) in INSIDE {
            if *of == package && function.starts_with(begins) {
                keep(&mut self.inside, algorithm, package, function);
                self.standard |= package.starts_with("crypto/");
            }
        }
        if let Some(row) = MODES
            .iter()
            .find(|row| row.0 == package && function.starts_with(row.1))
        {
            keep(&mut self.modes, row.2, package, function);
            self.standard |= package.starts_with("crypto/");
        }
        for (of, begins, cipher, mode) in PAIRS {
            if *of == package && function.starts_with(begins) {
                keep(&mut self.pairs, (*cipher, *mode), package, function);
            }
        }
    }
}

/// The path of a package without that of the program or of the standard
/// library that brings a copy of it along.
fn without_vendor(package: &str) -> &str {
    let package = package
        .rsplit_once("/vendor/")
        .map_or(package, |(_, package)| package);
    package.strip_prefix("vendor/").unwrap_or(package)
}

/// Keep the better one of two names for one find.
fn keep<What: Ord>(best: &mut Best<What>, what: What, package: &str, function: &str) {
    // Of a function with types behind it, only its own name.
    let function = function.split('[').next().unwrap_or(function);
    let from = if package.starts_with("crypto/") {
        Some(STANDARD)
    } else {
        MODULES.iter().copied().find(|module| {
            package
                .strip_prefix(module)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        })
    };
    let new = (
        function.contains('(') || !function.starts_with(|c: char| c.is_ascii_uppercase()),
        shown(&format!("{package}.{function}"), 160),
        from,
    );
    better(best, what, new);
}

fn better<What: Ord>(best: &mut Best<What>, what: What, new: Name) {
    match best.get(&what) {
        Some(old) if *old <= new => {}
        _ => {
            best.insert(what, new);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::readers::program::tests::{holding, read_as, said};

    /// A record of a build as Go writes it since 1.18.
    fn record(version: &str, list: &str) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        out.extend([8, 2]);
        out.resize(32, 0);
        let mut text = |bytes: &[u8]| {
            let mut length = bytes.len();
            while length >= 0x80 {
                out.push(u8::try_from(length & 0x7F).unwrap() | 0x80);
                length >>= 7;
            }
            out.push(u8::try_from(length).unwrap());
            out.extend(bytes);
        };
        text(version.as_bytes());
        // The marks in front of the list and behind it.
        let mut marked = LIST.to_vec();
        marked.extend(list.as_bytes());
        marked.extend([0xF9; 16]);
        text(&marked);
        out
    }

    /// A program with this record, and with these names of functions.
    fn program(record: &[u8], functions: &[&str]) -> Vec<u8> {
        let mut text = record.to_vec();
        text.push(0);
        for name in functions {
            text.extend(name.as_bytes());
            text.push(0);
        }
        holding(&text)
    }

    /// The same with the names in a section of their own, where the linker of
    /// Go puts them.
    fn program_with_sections(record: &[u8], functions: &[&str]) -> Vec<u8> {
        let mut out = holding(record);
        let names: Vec<u8> = functions
            .iter()
            .flat_map(|name| name.bytes().chain([0]))
            .collect();
        let titles = b"\0.gopclntab\0.shstrtab\0";
        // Two sections more at the end of the table, and behind it what they
        // hold.
        let count = u64::from(out[60]);
        let mut at = out.len() as u64 + 2 * 64;
        for (title, kind, size) in [(1u32, 1u32, names.len()), (12, 3, titles.len())] {
            out.extend(title.to_le_bytes());
            out.extend(kind.to_le_bytes());
            for number in [2, 0, at, size as u64, 0, 1, 0] {
                out.extend(number.to_le_bytes());
            }
            at += size as u64;
        }
        out.extend(&names);
        out.extend(titles);
        // The number of sections, and which of them holds their names.
        out[60] = u8::try_from(count + 2).unwrap();
        out[62] = u8::try_from(count + 1).unwrap();
        out
    }

    fn read(data: Vec<u8>) -> Vec<String> {
        said(&read_as(
            "bin/tool",
            data,
            &crate::limits::Limits::default(),
        ))
    }

    #[test]
    fn a_go_program_says_its_version_its_modules_and_its_functions() {
        let list = "path\texample.com/tool\n\
             mod\texample.com/tool\t(devel)\t\n\
             dep\tgithub.com/cloudflare/circl\tv1.6.1\th1:x=\n\
             dep\tgolang.org/x/crypto\tv0.40.0\th1:y=\n\
             =>\tgolang.org/x/crypto\tv0.41.0\th1:z=\n\
             dep\tgolang.org/x/text\tv0.3.0\th1:t=\n\
             build\t-compiler=gc\n\
             build\tGOFIPS140=v1.0.0-c2097c7c\n";
        let functions = [
            "crypto/aes.NewCipher",
            "crypto/des.NewTripleDESCipher",
            "crypto/des.(*tripleDESCipher).Encrypt",
            "crypto/mlkem.(*DecapsulationKey768).Decapsulate",
            "crypto/hkdf.Expand[go.shape.interface { Size() int }]",
            "crypto/sha256.New224",
            "crypto/tls.(*Conn).Handshake",
            "example.com/tool/vendor/golang.org/x/crypto/blake2b.New512",
            "github.com/cloudflare/circl/sign/mldsa/mldsa65.Verify",
            // Nothing of these is a use.
            "crypto/rc4.KeySizeError.Error",
            "crypto/md5.init",
            "slices.Clone[go.shape.[]crypto/dsa.PublicKey]",
            "type:.eq.crypto/ecdsa.PublicKey",
            "example.com/crypto/rsa.SignPSS",
            "mycrypto/rsa.SignPSS",
        ];
        let found = read(program(&record("go1.26.10-X:nodwarf5", list), &functions));
        assert_eq!(
            found,
            [
                concat!(
                    "crypto/library/github.com",
                    "-cloudflare-circl-v1.6.1: is built in, by the text ",
                    "\"github.com/cloudflare/circl v1.6.1\"",
                ),
                "crypto/library/go-cryptographic-module-v1.0.0-c2097c7c: is built in, by the text \
                 \"Go Cryptographic Module v1.0.0-c2097c7c\"",
                "crypto/library/go-standard-library-1.26.10: is built in, by the text \
                 \"go1.26.10-X:nodwarf5\"",
                "crypto/library/golang.org-x-crypto-v0.41.0: is built in, by the text \
                 \"golang.org/x/crypto v0.41.0\"",
                "crypto/program/3des: is built in: holds crypto/des.NewTripleDESCipher",
                "crypto/program/aes: is built in: holds crypto/aes.NewCipher",
                "crypto/program/blake2b-512: is built in: holds golang.org/x/crypto/blake2b.New512",
                "crypto/program/hkdf: is built in: holds crypto/hkdf.Expand",
                "crypto/program/ml-dsa-65: is built in: holds \
                 github.com/cloudflare/circl/sign/mldsa/mldsa65.Verify",
                "crypto/program/ml-kem-768: is built in: holds \
                 crypto/mlkem.(*DecapsulationKey768).Decapsulate",
                "crypto/program/sha-224: is built in: holds crypto/sha256.New224",
                "crypto/program/tls: can speak TLS, in a version set while it runs: holds \
                 crypto/tls.(*Conn).Handshake",
            ]
        );
    }

    /// The names are those of real programs, built for this by Go 1.26: Triple
    /// DES alone, single DES, bcrypt, and the key derivation of SSH.
    #[test]
    fn a_part_of_another_algorithm_is_no_algorithm_of_the_program() {
        let found = |functions: &[&str]| -> Vec<String> {
            read(program(&record("go1.26.12", "path\ta/b\n"), functions))
                .iter()
                .filter_map(|line| line.strip_prefix("crypto/program/"))
                .map(|line| line.replace(": is built in: holds ", " by "))
                .collect()
        };
        let triple = [
            "crypto/des.(*desCipher).Encrypt",
            "crypto/des.(*desCipher).generateSubkeys",
            "crypto/des.(*tripleDESCipher).Encrypt",
            "crypto/des.NewTripleDESCipher",
        ];
        let by_name = "3des by crypto/des.NewTripleDESCipher";
        assert_eq!(found(&triple), [by_name]);
        let mut turned = triple;
        turned.reverse();
        assert_eq!(found(&turned), [by_name]);
        // The function for single DES says it, whatever stands beside it.
        let mut both = triple.to_vec();
        both.push("crypto/des.NewCipher");
        assert_eq!(found(&both), [by_name, "des by crypto/des.NewCipher"]);
        let single = [
            "crypto/des.(*desCipher).Decrypt",
            "crypto/des.(*desCipher).generateSubkeys",
            "crypto/des.NewCipher",
        ];
        assert_eq!(found(&single), ["des by crypto/des.NewCipher"]);

        // Blowfish inside bcrypt and inside the key derivation of SSH.
        let blowfish = [
            "golang.org/x/crypto/blowfish.(*Cipher).Encrypt",
            "golang.org/x/crypto/blowfish.ExpandKey",
            "golang.org/x/crypto/blowfish.NewCipher",
            "golang.org/x/crypto/blowfish.encryptBlock",
        ];
        assert_eq!(
            found(&blowfish),
            ["blowfish by golang.org/x/crypto/blowfish.ExpandKey"]
        );
        for (function, says) in [
            (
                "golang.org/x/crypto/bcrypt.CompareHashAndPassword",
                "bcrypt by golang.org/x/crypto/bcrypt.CompareHashAndPassword",
            ),
            (
                "golang.org/x/crypto/ssh/internal/bcrypt_pbkdf.Key",
                "bcrypt-pbkdf by golang.org/x/crypto/ssh/internal/bcrypt_pbkdf.Key",
            ),
        ] {
            let mut inside = blowfish.to_vec();
            inside.extend(["golang.org/x/crypto/blowfish.NewSaltedCipher", function]);
            assert_eq!(found(&inside), [says]);
            // A mode of a cipher is no part of them.
            for method in ["BlockSize", "Decrypt"] {
                let method = format!("golang.org/x/crypto/blowfish.(*Cipher).{method}");
                let mut beside = inside.clone();
                beside.push(&method);
                let by_method = format!("blowfish by {method}");
                let mut both = found(&beside);
                both.sort();
                let mut expected = [says.to_owned(), by_method];
                expected.sort();
                assert_eq!(both, expected);
            }
        }
    }

    /// The names are those of real programs, built for this by Go 1.27, each
    /// with one call of `crypto/rsa` or `crypto/sha3`.
    #[test]
    fn the_exact_function_says_it_and_its_helpers_say_no_family_beside_it() {
        let found = |functions: &[&str]| -> Vec<String> {
            let record = record("go1.27.5", "path\ta/b\n");
            let said = read(program(&record, functions));
            // The order in which the names stand says nothing.
            let turned: Vec<&str> = functions.iter().rev().copied().collect();
            assert_eq!(said, read(program(&record, &turned)));
            // In a file the head of the table stands in front of the names.
            let behind = [&["main.main"], functions].concat();
            assert_eq!(said, read(program_with_sections(&record, &behind)));
            let mut said: Vec<String> = said
                .iter()
                .filter_map(|line| line.strip_prefix("crypto/program/"))
                .map(|line| line.replace(": is built in: holds ", " by "))
                .collect();
            said.sort();
            said
        };
        let helpers = [
            "crypto/rsa.(*PSSOptions).saltLength",
            "crypto/rsa.(*PrivateKey).precompute",
            "crypto/rsa.(*PublicKey).Size",
            // The table of symbols has the names of variables too.
            "crypto/rsa.ErrVerification",
            "crypto/rsa.bigOne",
            "crypto/rsa.checkFIPS140OnlyPublicKey",
            "crypto/rsa.fipsError2[go.shape.[]uint8]",
        ];
        let beside = |more: &[&'static str]| found(&[&helpers[..], more].concat());
        for (function, name) in [
            ("SignPKCS1v15", "rsa-pkcs1-1.5-sig"),
            ("VerifyPKCS1v15", "rsa-pkcs1-1.5-sig"),
            ("SignPSS", "rsa-pss-sig"),
            ("VerifyPSS", "rsa-pss-sig"),
            ("EncryptPKCS1v15", "rsa-pkcs1-1.5-enc"),
            ("DecryptPKCS1v15SessionKey", "rsa-pkcs1-1.5-enc"),
            ("EncryptOAEP", "rsa-oaep-enc"),
            ("DecryptOAEP", "rsa-oaep-enc"),
        ] {
            let function = format!("crypto/rsa.{function}");
            let mut names = helpers.to_vec();
            names.push(&function);
            assert_eq!(found(&names), [format!("{name} by {function}")]);
        }
        // Several together are all there.
        assert_eq!(
            beside(&["crypto/rsa.VerifyPKCS1v15", "crypto/rsa.EncryptPKCS1v15"]),
            [
                "rsa-pkcs1-1.5-enc by crypto/rsa.EncryptPKCS1v15",
                "rsa-pkcs1-1.5-sig by crypto/rsa.VerifyPKCS1v15",
            ]
        );
        // A key that is made can be for anything.
        assert_eq!(
            beside(&["crypto/rsa.GenerateKey", "crypto/rsa.SignPSS"]),
            [
                "rsa by crypto/rsa.GenerateKey",
                "rsa-pss-sig by crypto/rsa.SignPSS",
            ]
        );
        // Where only helpers are left, the family is all that is known.
        assert_eq!(beside(&[]), ["rsa by crypto/rsa.ErrVerification"]);

        for package in ["crypto/sha3", "golang.org/x/crypto/sha3"] {
            let method = format!("{package}.(*SHA3).BlockSize");
            let exact = format!("{package}.New256");
            assert_eq!(found(&[&method]), [format!("sha3 by {method}")]);
            assert_eq!(found(&[&method, &exact]), [format!("sha3-256 by {exact}")]);
            // The exact function of another package explains nothing here.
            assert_eq!(
                found(&[&method, "crypto/rsa.SignPSS"]),
                [
                    "rsa-pss-sig by crypto/rsa.SignPSS".to_owned(),
                    format!("sha3 by {method}"),
                ]
            );
        }
        // Functions of their own that have no exact name stay beside others.
        for (package, other, family, exact, name) in [
            ("crypto/sha3", "NewCSHAKE128", "sha3", "New256", "sha3-256"),
            (
                "golang.org/x/crypto/sha3",
                "NewCShake128",
                "sha3",
                "New256",
                "sha3-256",
            ),
            (
                "golang.org/x/crypto/sha3",
                "NewLegacyKeccak256",
                "sha3",
                "New256",
                "sha3-256",
            ),
            (
                "golang.org/x/crypto/blake2b",
                "New",
                "blake2",
                "New256",
                "blake2b-256",
            ),
            (
                "golang.org/x/crypto/blake2b",
                "NewXOF",
                "blake2",
                "Sum512",
                "blake2b-512",
            ),
            (
                "golang.org/x/crypto/blake2s",
                "NewXOF",
                "blake2",
                "New128",
                "blake2s-128",
            ),
        ] {
            let other = format!("{package}.{other}");
            let exact = format!("{package}.{exact}");
            let helper = format!("{package}.(*digest).Write");
            let by_exact = format!("{name} by {exact}");
            assert_eq!(
                found(&[&helper, &other, &exact]),
                [format!("{family} by {other}"), by_exact.clone()]
            );
            assert_eq!(found(&[&helper, &exact]), [by_exact]);
        }
    }

    /// What a program with these functions is said to hold, whatever the
    /// order of their names.
    fn holds(functions: &[&str]) -> Vec<String> {
        let record = record("go1.27.5", "path\ta/b\n");
        let said = read(program(&record, functions));
        let turned: Vec<&str> = functions.iter().rev().copied().collect();
        assert_eq!(said, read(program(&record, &turned)));
        let behind = [&["main.main"], functions].concat();
        assert_eq!(said, read(program_with_sections(&record, &behind)));
        let mut said: Vec<String> = said
            .iter()
            .filter_map(|line| line.strip_prefix("crypto/program/"))
            .map(|line| line.replace(": is built in: holds ", " by "))
            .collect();
        said.sort();
        said
    }

    /// What every program with random numbers holds: the generator is made of
    /// AES, and the package tests itself. It says nothing of the program.
    const OF_THE_GENERATOR: &[&str] = &[
        "crypto/internal/fips140/aes.(*Block).BlockSize",
        "crypto/internal/fips140/aes.(*Block).Encrypt",
        "crypto/internal/fips140/aes.New",
        "crypto/internal/fips140/aes.NewCBCDecrypter",
        "crypto/internal/fips140/aes.NewCBCEncrypter",
        "crypto/internal/fips140/aes.NewCTR",
        "crypto/internal/fips140/aes/gcm.NewCMAC",
        "crypto/internal/fips140/drbg.Read",
    ];

    /// The names here and below are those of real programs, built for this by
    /// Go 1.27 with `golang.org/x/crypto` v0.62.0.
    #[test]
    fn a_mode_belongs_to_the_one_cipher_that_it_can_be_given() {
        let with = |more: &[&'static str]| holds(&[OF_THE_GENERATOR, more].concat());
        assert_eq!(with(&[]), [""; 0]);
        let aes = "crypto/aes.NewCipher";
        let triple = "crypto/des.NewTripleDESCipher";
        let cbc = "crypto/cipher.NewCBCEncrypter";
        assert_eq!(with(&[aes]), ["aes by crypto/aes.NewCipher"]);
        for (function, name) in [
            ("crypto/cipher.NewCBCDecrypter", "aes-cbc"),
            ("crypto/cipher.NewCFBEncrypter", "aes-cfb"),
            ("crypto/cipher.NewCTR", "aes-ctr"),
            ("crypto/cipher.NewGCM", "aes-gcm"),
            ("crypto/cipher.NewGCMWithRandomNonce", "aes-gcm"),
            ("crypto/cipher.NewOFB", "aes-ofb"),
            ("golang.org/x/crypto/xts.NewCipher", "aes-xts"),
            ("github.com/ProtonMail/go-crypto/ocb.NewOCB", "aes-ocb"),
        ] {
            assert_eq!(with(&[aes, function]), [format!("{name} by {function}")]);
        }
        assert_eq!(
            with(&[
                aes,
                cbc,
                "crypto/cipher.NewCBCDecrypter",
                "crypto/cipher.NewGCM"
            ]),
            [
                "aes-cbc by crypto/cipher.NewCBCDecrypter",
                "aes-gcm by crypto/cipher.NewGCM",
            ]
        );
        assert_eq!(with(&[triple, cbc]), [format!("3des-cbc by {cbc}")]);
        assert_eq!(
            with(&[
                cbc,
                "golang.org/x/crypto/blowfish.(*Cipher).BlockSize",
                "golang.org/x/crypto/blowfish.(*Cipher).Encrypt",
                "golang.org/x/crypto/blowfish.NewCipher",
            ]),
            [format!("blowfish-cbc by {cbc}")]
        );
        // GCM refuses a cipher with blocks of 64 bits. CBC takes both, and
        // which of them it is given is not guessed.
        assert_eq!(
            with(&[aes, triple, cbc, "crypto/cipher.NewGCM"]),
            [
                format!("3des by {triple}"),
                "aes-gcm by crypto/cipher.NewGCM".to_owned(),
                format!("unknown-cbc-block-cipher-not-known by {cbc}"),
            ]
        );
        // What only helps a mode, or tells of an error, is none.
        assert_eq!(
            with(&[
                aes,
                "crypto/cipher.newCBC",
                "crypto/cipher.(*cbcEncrypter).BlockSize"
            ]),
            [format!("aes by {aes}")]
        );
    }

    #[test]
    fn a_block_cipher_without_a_name_here_leaves_the_mode_open() {
        let gcm = "crypto/cipher.NewGCM";
        let open = format!("unknown-gcm-block-cipher-not-known by {gcm}");
        assert_eq!(holds(&[gcm]), std::slice::from_ref(&open));
        let own = |of: &str| {
            let size = format!("{of}.BlockSize");
            let encrypt = format!("{of}.Encrypt");
            holds(&["crypto/aes.NewCipher", gcm, &size, &encrypt])
        };
        for of in [
            "main.(*own)",
            "main.own",
            "github.com/tjfoc/gmsm/sm4.(*Sm4Cipher)",
        ] {
            assert_eq!(
                own(of),
                ["aes by crypto/aes.NewCipher".to_owned(), open.clone()],
                "{of}"
            );
        }
        // These do the work of `crypto/aes`.
        for of in [
            "crypto/internal/boring.(*aesCipher)",
            "vendor/github.com/golang-fips/openssl/v2.(*evpCipher)",
        ] {
            assert_eq!(own(of), [format!("aes-gcm by {gcm}")], "{of}");
        }
        // A hash function has blocks too, and it encrypts nothing.
        assert_eq!(
            holds(&["crypto/aes.NewCipher", gcm, "main.(*sum).BlockSize"]),
            [format!("aes-gcm by {gcm}")]
        );
    }

    #[test]
    fn packages_that_put_cipher_and_mode_together_say_which_they_are() {
        let tls = [
            "crypto/aes.NewCipher",
            "crypto/cipher.NewCBCDecrypter",
            "crypto/cipher.NewCBCEncrypter",
            "crypto/des.NewTripleDESCipher",
            "crypto/tls.aeadAESGCM",
            "crypto/tls.aeadAESGCMTLS13",
            "crypto/tls.cipher3DES",
            "crypto/tls.cipherAES",
        ];
        let of_tls = [
            "3des-cbc by crypto/tls.cipher3DES",
            "aes-cbc by crypto/tls.cipherAES",
            "aes-gcm by crypto/tls.aeadAESGCM",
        ];
        assert_eq!(holds(&tls), of_tls);
        // A mode that TLS does not have is of the program itself.
        let ctr = [&tls[..], &["crypto/cipher.NewCTR"]].concat();
        let open = "unknown-ctr-block-cipher-not-known by crypto/cipher.NewCTR";
        assert_eq!(holds(&ctr), [&of_tls[..], &[open]].concat());
        // So is a cipher that TLS does not have.
        let cast = [&tls[..], &["golang.org/x/crypto/cast5.NewCipher"]].concat();
        assert_eq!(
            holds(&cast),
            [
                of_tls[0],
                of_tls[1],
                of_tls[2],
                "cast5 by golang.org/x/crypto/cast5.NewCipher",
                "unknown-cbc-block-cipher-not-known by crypto/cipher.NewCBCDecrypter",
            ]
        );
        assert_eq!(
            holds(&[
                "crypto/aes.NewCipher",
                "crypto/cipher.NewCBCDecrypter",
                "crypto/cipher.NewCBCEncrypter",
                "crypto/cipher.NewCTR",
                "crypto/cipher.NewGCM",
                "crypto/des.NewTripleDESCipher",
                "golang.org/x/crypto/ssh.newAESCBCCipher",
                "golang.org/x/crypto/ssh.newAESCTR",
                "golang.org/x/crypto/ssh.newGCMCipher",
                "golang.org/x/crypto/ssh.newTripleDESCBCCipher",
            ]),
            [
                "3des-cbc by golang.org/x/crypto/ssh.newTripleDESCBCCipher",
                "aes-cbc by golang.org/x/crypto/ssh.newAESCBCCipher",
                "aes-ctr by golang.org/x/crypto/ssh.newAESCTR",
                "aes-gcm by crypto/cipher.NewGCM",
            ]
        );
        assert_eq!(
            holds(&[
                "crypto/aes.NewCipher",
                "crypto/cipher.NewCBCDecrypter",
                "crypto/des.NewCipher",
                "crypto/des.NewTripleDESCipher",
                "crypto/x509.DecryptPEMBlock",
            ]),
            [
                "3des-cbc by crypto/x509.DecryptPEMBlock",
                "aes-cbc by crypto/x509.DecryptPEMBlock",
                "des-cbc by crypto/x509.DecryptPEMBlock",
            ]
        );
    }

    #[test]
    fn hchacha20_is_no_cipher_and_part_of_one() {
        let x = |function: &str| format!("golang.org/x/crypto/{function}");
        let alone = [
            x("chacha20.HChaCha20"),
            x("chacha20.hChaCha20"),
            x("chacha20.quarterRound"),
        ];
        let mut names: Vec<&str> = alone.iter().map(String::as_str).collect();
        assert_eq!(
            holds(&names),
            ["unknown-hchacha20 by golang.org/x/crypto/chacha20.HChaCha20"]
        );
        let cipher = [
            x("chacha20.(*Cipher).XORKeyStream"),
            x("chacha20.NewUnauthenticatedCipher"),
        ];
        names.extend(cipher.iter().map(String::as_str));
        let by_cipher = format!("chacha20 by {}", cipher[1]);
        assert_eq!(holds(&names), std::slice::from_ref(&by_cipher));
        // Both of these seal with the method of the type without the X.
        let method = x("chacha20poly1305.(*chacha20poly1305).seal");
        names.push(&method);
        for (function, name) in [
            ("chacha20poly1305.New", "chacha20-poly1305"),
            ("chacha20poly1305.NewX", "xchacha20-poly1305"),
        ] {
            let function = x(function);
            let mut names = names.clone();
            names.push(&function);
            assert_eq!(
                holds(&names),
                [by_cipher.clone(), format!("{name} by {function}")]
            );
        }
    }

    #[test]
    fn hpke_nacl_and_the_other_packages_are_named() {
        for (function, name) in [
            ("crypto/hpke.AES128GCM", "aes-128-gcm"),
            ("crypto/hpke.AES256GCM", "aes-256-gcm"),
            ("crypto/hpke.ChaCha20Poly1305", "chacha20-poly1305"),
            ("crypto/elliptic.P256", "ec-p-256"),
            ("crypto/elliptic.P521", "ec-p-521"),
            ("golang.org/x/crypto/bn256.Pair", "unknown-bn256"),
            ("golang.org/x/crypto/nacl/auth.Sum", "hmac-sha-512"),
            (
                "golang.org/x/crypto/nacl/secretbox.Seal",
                "unknown-xsalsa20-poly1305",
            ),
            ("golang.org/x/crypto/nacl/sign.Open", "ed25519"),
            ("golang.org/x/crypto/openpgp/ecdh.Encrypt", "ecdh"),
            ("golang.org/x/crypto/pkcs12/internal/rc2.New", "rc2"),
            ("golang.org/x/crypto/poly1305.Sum", "poly1305"),
            (
                "golang.org/x/crypto/salsa20/salsa.Core208",
                "unknown-salsa20-8",
            ),
            (
                "golang.org/x/crypto/salsa20/salsa.HSalsa20",
                "unknown-hsalsa20",
            ),
            (
                "golang.org/x/crypto/salsa20/salsa.XORKeyStream",
                "salsa20-key-256",
            ),
        ] {
            let names = [OF_THE_GENERATOR, &[function]].concat();
            assert_eq!(holds(&names), [format!("{name} by {function}")]);
        }
        // The parts of a box, and the curve of a signature, are not said of
        // their own.
        let parts = [
            "golang.org/x/crypto/internal/poly1305.Sum",
            "golang.org/x/crypto/nacl/secretbox.Open",
            "golang.org/x/crypto/salsa20/salsa.HSalsa20",
            "golang.org/x/crypto/salsa20/salsa.XORKeyStream",
        ];
        assert_eq!(
            holds(&parts),
            ["unknown-xsalsa20-poly1305 by golang.org/x/crypto/nacl/secretbox.Open"]
        );
        assert_eq!(
            holds(&["crypto/ecdsa.SignASN1", "crypto/elliptic.P256"]),
            ["ecdsa by crypto/ecdsa.SignASN1"]
        );
        // Only the way without a cipher (`ExportOnly`) is built in.
        assert_eq!(
            holds(&["crypto/hpke.NewSender", "crypto/hpke.HKDFSHA256"]),
            [""; 0]
        );
    }

    #[test]
    fn the_names_are_found_in_the_section_of_their_own() {
        let record = record("go1.27.5", "path\ta/b\n");
        let functions = ["main.main", "crypto/rc4.NewCipher", "crypto/sha256.New"];
        let found = read(program_with_sections(&record, &functions));
        assert_eq!(found, read(program(&record, &functions)));
        assert_eq!(found.len(), 3, "{found:?}");
        // Nothing else is looked for there: these are no names of functions.
        let text = "OpenSSL 1.0.2u  20 Dec 2019";
        assert_eq!(read(program_with_sections(&record, &[text])), [""; 0]);
    }

    #[test]
    fn a_program_of_an_older_go_has_no_version_and_still_its_modules() {
        let mut old = MAGIC.to_vec();
        old.extend([8, 0]);
        old.resize(48, 0);
        old.extend(LIST);
        old.extend(
            b"path\ta/b\ndep\tgolang.org/x/crypto\tv0.0.0-20190308221718-c2843e01d9a2\th1:\n",
        );
        old.extend([0xF9, 0x32]);
        let found = read(program(&old, &["crypto/rc4.NewCipher"]));
        assert_eq!(
            found,
            [
                "crypto/library/go-standard-library-1.17-or-older: is built in, by the text \
                 \"Go buildinf\"",
                "crypto/library/golang.org-x-crypto-v0.0.0-20190308221718-c2843e01d9a2: is built \
                 in, by the text \"golang.org/x/crypto v0.0.0-20190308221718-c2843e01d9a2\"",
                "crypto/program/rc4: is built in: holds crypto/rc4.NewCipher",
            ]
        );
    }

    #[test]
    fn a_go_program_without_cryptography_gives_nothing_and_a_broken_record_neither() {
        let list = "path\ta/b\ndep\tgolang.org/x/text\tv0.3.0\th1:t=\n";
        let empty = program(&record("go1.26.1", list), &["main.main", "fmt.Println"]);
        assert_eq!(read(empty), [""; 0]);
        // The words of the format in a program that reads such records.
        let mut other = MAGIC.to_vec();
        other.extend(b" not a record of a build at all, crypto/des.NewCipher");
        assert_eq!(read(program(&other, &["crypto/des.NewCipher"])), [""; 0]);
        let mut cut = record("go1.26.1", list);
        cut.truncate(36);
        assert_eq!(read(program(&cut, &["crypto/des.NewCipher"])), [""; 0]);
        for length in [0xFFu8, 0x7F] {
            let mut large = MAGIC.to_vec();
            large.extend([8, 2]);
            large.resize(32, 0);
            large.extend([length; 12]);
            assert_eq!(read(program(&large, &["crypto/des.NewCipher"])), [""; 0]);
        }
    }

    #[test]
    fn versions_and_replaced_modules_are_read_as_go_writes_them() {
        for (text, numbers) in [
            ("go1.26.10-X:nodwarf5", Some("1.26.10")),
            ("go1.27rc1", Some("1.27")),
            ("devel go1.28-3c1a7f3", Some("1.28")),
            ("go1.25.8 (Red Hat 1.25.8-1.el9)", Some("1.25.8")),
            ("gccgo", None),
            ("go1.", None),
        ] {
            let read = go_version(text.as_bytes());
            assert_eq!(
                read.map(|(numbers, _)| numbers).as_deref(),
                numbers,
                "{text}"
            );
        }
        let found = modules(
            b"dep\tgithub.com/golang-jwt/jwt/v5\tv5.2.1\th1:\n\
              dep\tgithub.com/golang-jwt/jwtother\tv9.0.0\th1:\n\
              dep\tgithub.com/miekg/pkcs11\tv1.1.1\th1:\n\
              =>\t./own/copy\t(devel)\t\n",
        );
        assert_eq!(found.len(), 1);
        assert_eq!(found["github.com/golang-jwt/jwt"], "v5.2.1");
    }

    #[test]
    fn a_name_across_two_pieces_is_read_once_and_whole() {
        let mut data = vec![b'x'; 40];
        data.push(0);
        data.extend(b"crypto/sha256.New224");
        // The end of a piece cuts the name: it is left for the next piece.
        let mut names = Names::default();
        names.look(&data[..data.len() - 3]);
        assert!(names.algorithms.is_empty());
        data.push(0);
        names.look(&data);
        assert_eq!(
            names.algorithms.keys().copied().collect::<Vec<_>>(),
            ["SHA-224"]
        );
    }

    #[test]
    fn every_algorithm_of_the_table_is_one_that_this_tool_reads() {
        let unknown: Vec<&str> = FUNCTIONS
            .iter()
            .map(|(_, _, algorithm)| *algorithm)
            .chain(INSIDE.iter().map(|(_, _, algorithm, _)| *algorithm))
            .filter(|algorithm| names::parse(algorithm).is_none())
            .collect();
        // These are reported by their name alone.
        assert_eq!(
            unknown,
            [
                "XSalsa20-Poly1305",
                "bn256",
                "Salsa20/8",
                "TEA",
                "XTEA",
                "HChaCha20",
                "HSalsa20"
            ]
        );
        // Each cipher that takes a mode is in the table.
        for (cipher, _) in BLOCKS {
            assert!(FUNCTIONS.iter().any(|row| row.2 == *cipher), "{cipher}");
        }
        for (_, _, cipher, mode) in PAIRS {
            assert!(names::parse(&format!("{cipher}-{mode}")).is_some());
        }
    }
}
