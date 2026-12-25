//! The calls of each language that name an algorithm.
//!
//! A row holds the call, the algorithm and what the call does. The algorithm
//! is a text that `names::parse` reads, with places for what the call itself
//! gives:
//!
//! - `{0}`: the name in the first argument, `{last}`: in the last one,
//!   `{2|digestmod}`: in the third one or in the one with that name. Where it
//!   is no name but a variable, the algorithm is chosen at run time, and that
//!   is said. With `?` at the end nothing is said then.
//! - `{#1}`: the size of a key in bits, left out where it is no number.
//! - `{#!1}`: a size that belongs to the name (`SHA2(x, 256)`).
//! - `{%1}`: the mode of a block cipher, left out where it is not given.
//!   `{%mode=cbc}`: the argument `mode`, and CBC where there is none.
//!
//! `*.` in front of a call stands for any object it is called on. Otherwise
//! the call stands as it is written, or behind the package it belongs to.
//!
//! `{named}`: the argument that names an algorithm by its own words, wherever
//! it stands, for functions of which only the names are known.
//!
//! Where the names are from: the standard libraries on the machine this was
//! written on (Go, Python, Ruby, Perl), the documentation of Node.js, the
//! interfaces of web browsers as TypeScript describes them, the Java Security
//! Standard Algorithm Names, the class names in the .NET libraries of Mono,
//! the list of PHP functions of Visual Studio Code and of Vim, the help tables
//! of MariaDB, the packages PyCryptodome, `cryptography` and
//! golang.org/x/crypto and the crates of the RustCrypto project. The rows of
//! Bouncy Castle, Commons Codec, Guava and CryptoJS are from their public
//! documentation, named beside them. What none of them has is not here.

use super::{more, Language};
use crate::model::Function;

/// One call: how it is written, the algorithm, and what it does with it.
pub(super) type Row = (&'static str, &'static str, Option<Function>);

const ANY: Option<Function> = None;
const HASH: Option<Function> = Some(Function::Digest);
const TAG: Option<Function> = Some(Function::Tag);
const KEYGEN: Option<Function> = Some(Function::Keygen);
const DERIVE: Option<Function> = Some(Function::Keyderive);
const SIGN: Option<Function> = Some(Function::Sign);
const VERIFY: Option<Function> = Some(Function::Verify);
const ENCRYPT: Option<Function> = Some(Function::Encrypt);
const DECRYPT: Option<Function> = Some(Function::Decrypt);

/// The Java Cryptography Architecture, for every language of the Java
/// runtime.
const JAVA: &[Row] = &[
    ("MessageDigest.getInstance", "{0}", HASH),
    ("Cipher.getInstance", "{0}", ANY),
    ("Signature.getInstance", "{0}", ANY),
    ("Mac.getInstance", "{0}", TAG),
    ("KeyGenerator.getInstance", "{0}", KEYGEN),
    ("KeyPairGenerator.getInstance", "{0}", KEYGEN),
    ("KeyFactory.getInstance", "{0}", ANY),
    ("SecretKeyFactory.getInstance", "{0}", DERIVE),
    ("KeyAgreement.getInstance", "{0}", DERIVE),
    ("AlgorithmParameterGenerator.getInstance", "{0}", ANY),
    ("AlgorithmParameters.getInstance", "{0?}", ANY),
    ("KEM.getInstance", "{0}", ANY),
    ("KDF.getInstance", "{0}", DERIVE),
    ("new SecretKeySpec", "{last?}", ANY),
    ("new DESKeySpec", "DES", ANY),
    ("new DESedeKeySpec", "3DES", ANY),
    ("new RC2ParameterSpec", "RC2", ANY),
    ("new RC5ParameterSpec", "RC5", ANY),
    ("new ECGenParameterSpec", "EC-{0?}", ANY),
    // Bouncy Castle, the part for certificates:
    // https://downloads.bouncycastle.org/java/docs/bcpkix-jdk18on-javadoc/
    ("new JcaContentSignerBuilder", "{0}", SIGN),
    // Apache Commons Codec, the package `org.apache.commons.codec.digest`:
    // https://commons.apache.org/proper/commons-codec/apidocs/. "sha" is SHA-1
    // there. `Crypt.crypt` takes the algorithm from the stored hash.
    ("DigestUtils.md2", "MD2", HASH),
    ("DigestUtils.md2Hex", "MD2", HASH),
    ("DigestUtils.getMd2Digest", "MD2", HASH),
    ("DigestUtils.md5", "MD5", HASH),
    ("DigestUtils.md5Hex", "MD5", HASH),
    ("DigestUtils.getMd5Digest", "MD5", HASH),
    ("DigestUtils.sha", "SHA-1", HASH),
    ("DigestUtils.shaHex", "SHA-1", HASH),
    ("DigestUtils.getShaDigest", "SHA-1", HASH),
    ("DigestUtils.sha1", "SHA-1", HASH),
    ("DigestUtils.sha1Hex", "SHA-1", HASH),
    ("DigestUtils.getSha1Digest", "SHA-1", HASH),
    ("DigestUtils.sha256", "SHA-256", HASH),
    ("DigestUtils.sha256Hex", "SHA-256", HASH),
    ("DigestUtils.getSha256Digest", "SHA-256", HASH),
    ("DigestUtils.sha384", "SHA-384", HASH),
    ("DigestUtils.sha384Hex", "SHA-384", HASH),
    ("DigestUtils.getSha384Digest", "SHA-384", HASH),
    ("DigestUtils.sha512", "SHA-512", HASH),
    ("DigestUtils.sha512Hex", "SHA-512", HASH),
    ("DigestUtils.getSha512Digest", "SHA-512", HASH),
    ("DigestUtils.sha3_224", "SHA3-224", HASH),
    ("DigestUtils.sha3_224Hex", "SHA3-224", HASH),
    ("DigestUtils.getSha3_224Digest", "SHA3-224", HASH),
    ("DigestUtils.sha3_256", "SHA3-256", HASH),
    ("DigestUtils.sha3_256Hex", "SHA3-256", HASH),
    ("DigestUtils.getSha3_256Digest", "SHA3-256", HASH),
    ("DigestUtils.sha3_384", "SHA3-384", HASH),
    ("DigestUtils.sha3_384Hex", "SHA3-384", HASH),
    ("DigestUtils.getSha3_384Digest", "SHA3-384", HASH),
    ("DigestUtils.sha3_512", "SHA3-512", HASH),
    ("DigestUtils.sha3_512Hex", "SHA3-512", HASH),
    ("DigestUtils.getSha3_512Digest", "SHA3-512", HASH),
    ("DigestUtils.sha512_224", "SHA-512/224", HASH),
    ("DigestUtils.sha512_224Hex", "SHA-512/224", HASH),
    ("DigestUtils.getSha512_224Digest", "SHA-512/224", HASH),
    ("DigestUtils.sha512_256", "SHA-512/256", HASH),
    ("DigestUtils.sha512_256Hex", "SHA-512/256", HASH),
    ("DigestUtils.getSha512_256Digest", "SHA-512/256", HASH),
    ("DigestUtils.getDigest", "{0}", HASH),
    ("new DigestUtils", "{0?}", HASH),
    ("HmacUtils.hmacMd5", "HMAC-MD5", TAG),
    ("HmacUtils.hmacMd5Hex", "HMAC-MD5", TAG),
    ("HmacUtils.getHmacMd5", "HMAC-MD5", TAG),
    ("HmacUtils.hmacSha1", "HMAC-SHA-1", TAG),
    ("HmacUtils.hmacSha1Hex", "HMAC-SHA-1", TAG),
    ("HmacUtils.getHmacSha1", "HMAC-SHA-1", TAG),
    ("HmacUtils.hmacSha256", "HMAC-SHA-256", TAG),
    ("HmacUtils.hmacSha256Hex", "HMAC-SHA-256", TAG),
    ("HmacUtils.getHmacSha256", "HMAC-SHA-256", TAG),
    ("HmacUtils.hmacSha384", "HMAC-SHA-384", TAG),
    ("HmacUtils.hmacSha384Hex", "HMAC-SHA-384", TAG),
    ("HmacUtils.getHmacSha384", "HMAC-SHA-384", TAG),
    ("HmacUtils.hmacSha512", "HMAC-SHA-512", TAG),
    ("HmacUtils.hmacSha512Hex", "HMAC-SHA-512", TAG),
    ("HmacUtils.getHmacSha512", "HMAC-SHA-512", TAG),
    ("HmacUtils.getInitializedMac", "{0}", TAG),
    ("new HmacUtils", "{0?}", TAG),
    ("Md5Crypt.md5Crypt", "md5crypt", HASH),
    ("Md5Crypt.apr1Crypt", "md5crypt", HASH),
    ("Sha2Crypt.sha256Crypt", "sha256crypt", HASH),
    ("Sha2Crypt.sha512Crypt", "sha512crypt", HASH),
    ("UnixCrypt.crypt", "descrypt", HASH),
    ("Crypt.crypt", "{crypt}", HASH),
    // Guava: https://guava.dev/releases/snapshot-jre/api/docs/com/google/common/hash/Hashing.html
    ("Hashing.md5", "MD5", HASH),
    ("Hashing.sha1", "SHA-1", HASH),
    ("Hashing.sha256", "SHA-256", HASH),
    ("Hashing.sha384", "SHA-384", HASH),
    ("Hashing.sha512", "SHA-512", HASH),
    ("Hashing.hmacMd5", "HMAC-MD5", TAG),
    ("Hashing.hmacSha1", "HMAC-SHA-1", TAG),
    ("Hashing.hmacSha256", "HMAC-SHA-256", TAG),
    ("Hashing.hmacSha512", "HMAC-SHA-512", TAG),
];

/// The standard library of Python, also modules it had in version 2. Its
/// packages are read by `super::python`.
const PYTHON: &[Row] = &[
    ("hashlib.md5", "MD5", HASH),
    ("hashlib.sha1", "SHA-1", HASH),
    ("hashlib.sha224", "SHA-224", HASH),
    ("hashlib.sha256", "SHA-256", HASH),
    ("hashlib.sha384", "SHA-384", HASH),
    ("hashlib.sha512", "SHA-512", HASH),
    ("hashlib.sha3_224", "SHA3-224", HASH),
    ("hashlib.sha3_256", "SHA3-256", HASH),
    ("hashlib.sha3_384", "SHA3-384", HASH),
    ("hashlib.sha3_512", "SHA3-512", HASH),
    ("hashlib.shake_128", "SHAKE128", HASH),
    ("hashlib.shake_256", "SHAKE256", HASH),
    ("hashlib.blake2b", "BLAKE2b-512", HASH),
    ("hashlib.blake2s", "BLAKE2s-256", HASH),
    ("hashlib.new", "{0|name}", HASH),
    ("hashlib.file_digest", "{1|digest}", HASH),
    ("hashlib.pbkdf2_hmac", "PBKDF2-HMAC-{0|hash_name}", DERIVE),
    ("hashlib.scrypt", "scrypt", DERIVE),
    ("hmac.new", "HMAC-{2|digestmod}", TAG),
    ("hmac.HMAC", "HMAC-{2|digestmod}", TAG),
    ("hmac.digest", "HMAC-{2|digest}", TAG),
    ("md5.new", "MD5", HASH),
    ("md5.md5", "MD5", HASH),
    ("sha.new", "SHA-1", HASH),
    ("sha.sha", "SHA-1", HASH),
];

/// Go: the standard library and `golang.org/x/crypto`, by the path of the
/// package.
const GO: &[Row] = &[
    ("crypto/md5.New", "MD5", HASH),
    ("crypto/md5.Sum", "MD5", HASH),
    ("crypto/sha1.New", "SHA-1", HASH),
    ("crypto/sha1.Sum", "SHA-1", HASH),
    ("crypto/sha256.New", "SHA-256", HASH),
    ("crypto/sha256.New224", "SHA-224", HASH),
    ("crypto/sha256.Sum256", "SHA-256", HASH),
    ("crypto/sha256.Sum224", "SHA-224", HASH),
    ("crypto/sha512.New", "SHA-512", HASH),
    ("crypto/sha512.New384", "SHA-384", HASH),
    ("crypto/sha512.New512_224", "SHA-512/224", HASH),
    ("crypto/sha512.New512_256", "SHA-512/256", HASH),
    ("crypto/sha512.Sum512", "SHA-512", HASH),
    ("crypto/sha512.Sum384", "SHA-384", HASH),
    ("crypto/sha512.Sum512_224", "SHA-512/224", HASH),
    ("crypto/sha512.Sum512_256", "SHA-512/256", HASH),
    ("crypto/sha3.New224", "SHA3-224", HASH),
    ("crypto/sha3.New256", "SHA3-256", HASH),
    ("crypto/sha3.New384", "SHA3-384", HASH),
    ("crypto/sha3.New512", "SHA3-512", HASH),
    ("crypto/sha3.Sum224", "SHA3-224", HASH),
    ("crypto/sha3.Sum256", "SHA3-256", HASH),
    ("crypto/sha3.Sum384", "SHA3-384", HASH),
    ("crypto/sha3.Sum512", "SHA3-512", HASH),
    ("crypto/sha3.NewSHAKE128", "SHAKE128", HASH),
    ("crypto/sha3.NewSHAKE256", "SHAKE256", HASH),
    ("crypto/sha3.SumSHAKE128", "SHAKE128", HASH),
    ("crypto/sha3.SumSHAKE256", "SHAKE256", HASH),
    ("crypto/des.NewCipher", "DES", ANY),
    ("crypto/des.NewTripleDESCipher", "3DES", ANY),
    ("crypto/rc4.NewCipher", "RC4", ANY),
    ("crypto/aes.NewCipher", "AES", ANY),
    ("crypto/hmac.New", "HMAC-{0}", TAG),
    ("crypto/pbkdf2.Key", "PBKDF2-HMAC-{0}", DERIVE),
    ("crypto/hkdf.Key", "HKDF-{0}", DERIVE),
    ("crypto/hkdf.Extract", "HKDF-{0}", DERIVE),
    ("crypto/hkdf.Expand", "HKDF-{0}", DERIVE),
    ("crypto/rsa.GenerateKey", "RSA{#1}", KEYGEN),
    ("crypto/rsa.GenerateMultiPrimeKey", "RSA{#2}", KEYGEN),
    ("crypto/rsa.EncryptPKCS1v15", "RSAES-PKCS1-v1_5", ENCRYPT),
    ("crypto/rsa.DecryptPKCS1v15", "RSAES-PKCS1-v1_5", DECRYPT),
    (
        "crypto/rsa.DecryptPKCS1v15SessionKey",
        "RSAES-PKCS1-v1_5",
        DECRYPT,
    ),
    ("crypto/rsa.EncryptOAEP", "RSAES-OAEP-{0}", ENCRYPT),
    ("crypto/rsa.DecryptOAEP", "RSAES-OAEP-{0}", DECRYPT),
    ("crypto/rsa.SignPKCS1v15", "RSASSA-PKCS1-v1_5-{2}", SIGN),
    ("crypto/rsa.VerifyPKCS1v15", "RSASSA-PKCS1-v1_5-{1}", VERIFY),
    ("crypto/rsa.SignPSS", "RSA-PSS-{2}", SIGN),
    ("crypto/rsa.VerifyPSS", "RSA-PSS-{1}", VERIFY),
    ("crypto/dsa.GenerateParameters", "DSA", KEYGEN),
    ("crypto/dsa.GenerateKey", "DSA", KEYGEN),
    ("crypto/dsa.Sign", "DSA", SIGN),
    ("crypto/dsa.Verify", "DSA", VERIFY),
    ("crypto/ecdsa.GenerateKey", "ECDSA-{0}", KEYGEN),
    ("crypto/ecdsa.Sign", "ECDSA", SIGN),
    ("crypto/ecdsa.SignASN1", "ECDSA", SIGN),
    ("crypto/ecdsa.Verify", "ECDSA", VERIFY),
    ("crypto/ecdsa.VerifyASN1", "ECDSA", VERIFY),
    ("crypto/ed25519.GenerateKey", "Ed25519", KEYGEN),
    ("crypto/ed25519.NewKeyFromSeed", "Ed25519", KEYGEN),
    ("crypto/ed25519.Sign", "Ed25519", SIGN),
    ("crypto/ed25519.Verify", "Ed25519", VERIFY),
    ("crypto/ed25519.VerifyWithOptions", "Ed25519", VERIFY),
    ("crypto/ecdh.P256", "ECDH-P-256", DERIVE),
    ("crypto/ecdh.P384", "ECDH-P-384", DERIVE),
    ("crypto/ecdh.P521", "ECDH-P-521", DERIVE),
    ("crypto/ecdh.X25519", "X25519", DERIVE),
    ("crypto/mlkem.GenerateKey768", "ML-KEM-768", KEYGEN),
    ("crypto/mlkem.GenerateKey1024", "ML-KEM-1024", KEYGEN),
    ("crypto/mlkem.NewDecapsulationKey768", "ML-KEM-768", ANY),
    ("crypto/mlkem.NewDecapsulationKey1024", "ML-KEM-1024", ANY),
    ("crypto/mlkem.NewEncapsulationKey768", "ML-KEM-768", ANY),
    ("crypto/mlkem.NewEncapsulationKey1024", "ML-KEM-1024", ANY),
    ("golang.org/x/crypto/md4.New", "MD4", HASH),
    ("golang.org/x/crypto/ripemd160.New", "RIPEMD-160", HASH),
    ("golang.org/x/crypto/blowfish.NewCipher", "Blowfish", ANY),
    (
        "golang.org/x/crypto/blowfish.NewSaltedCipher",
        "Blowfish",
        ANY,
    ),
    ("golang.org/x/crypto/cast5.NewCipher", "CAST5", ANY),
    ("golang.org/x/crypto/twofish.NewCipher", "Twofish", ANY),
    ("golang.org/x/crypto/tea.NewCipher", "TEA", ANY),
    ("golang.org/x/crypto/xtea.NewCipher", "XTEA", ANY),
    (
        "golang.org/x/crypto/bcrypt.GenerateFromPassword",
        "bcrypt",
        HASH,
    ),
    (
        "golang.org/x/crypto/bcrypt.CompareHashAndPassword",
        "bcrypt",
        VERIFY,
    ),
    ("golang.org/x/crypto/scrypt.Key", "scrypt", DERIVE),
    ("golang.org/x/crypto/argon2.Key", "Argon2i", DERIVE),
    ("golang.org/x/crypto/argon2.IDKey", "Argon2id", DERIVE),
    ("golang.org/x/crypto/pbkdf2.Key", "PBKDF2-HMAC-{4}", DERIVE),
    ("golang.org/x/crypto/hkdf.New", "HKDF-{0}", DERIVE),
    ("golang.org/x/crypto/hkdf.Extract", "HKDF-{0}", DERIVE),
    ("golang.org/x/crypto/hkdf.Expand", "HKDF-{0}", DERIVE),
    (
        "golang.org/x/crypto/chacha20poly1305.New",
        "ChaCha20-Poly1305",
        ANY,
    ),
    (
        "golang.org/x/crypto/chacha20poly1305.NewX",
        "XChaCha20-Poly1305",
        ANY,
    ),
    ("golang.org/x/crypto/sha3.New224", "SHA3-224", HASH),
    ("golang.org/x/crypto/sha3.New256", "SHA3-256", HASH),
    ("golang.org/x/crypto/sha3.New384", "SHA3-384", HASH),
    ("golang.org/x/crypto/sha3.New512", "SHA3-512", HASH),
    ("golang.org/x/crypto/sha3.Sum256", "SHA3-256", HASH),
    ("golang.org/x/crypto/sha3.Sum512", "SHA3-512", HASH),
    ("golang.org/x/crypto/blake2b.New256", "BLAKE2b-256", HASH),
    ("golang.org/x/crypto/blake2b.New384", "BLAKE2b-384", HASH),
    ("golang.org/x/crypto/blake2b.New512", "BLAKE2b-512", HASH),
    ("golang.org/x/crypto/blake2b.Sum256", "BLAKE2b-256", HASH),
    ("golang.org/x/crypto/blake2b.Sum384", "BLAKE2b-384", HASH),
    ("golang.org/x/crypto/blake2b.Sum512", "BLAKE2b-512", HASH),
    ("golang.org/x/crypto/blake2s.New256", "BLAKE2s-256", HASH),
    ("golang.org/x/crypto/blake2s.Sum256", "BLAKE2s-256", HASH),
    ("golang.org/x/crypto/curve25519.X25519", "X25519", DERIVE),
    (
        "golang.org/x/crypto/curve25519.ScalarMult",
        "X25519",
        DERIVE,
    ),
    (
        "golang.org/x/crypto/curve25519.ScalarBaseMult",
        "X25519",
        KEYGEN,
    ),
    ("golang.org/x/crypto/nacl/box.GenerateKey", "X25519", KEYGEN),
    ("golang.org/x/crypto/nacl/box.Seal", "X25519", ENCRYPT),
    ("golang.org/x/crypto/nacl/box.Open", "X25519", DECRYPT),
    (
        "golang.org/x/crypto/nacl/secretbox.Seal",
        "XSalsa20-Poly1305",
        ENCRYPT,
    ),
    (
        "golang.org/x/crypto/nacl/secretbox.Open",
        "XSalsa20-Poly1305",
        DECRYPT,
    ),
    (
        "golang.org/x/crypto/openpgp/elgamal.Encrypt",
        "ElGamal",
        ENCRYPT,
    ),
    (
        "golang.org/x/crypto/openpgp/elgamal.Decrypt",
        "ElGamal",
        DECRYPT,
    ),
];

/// The classes of `System.Security.Cryptography`, for C#, Visual Basic and
/// PowerShell.
const DOTNET: &[Row] = &[
    ("HashAlgorithm.Create", "{0~}", HASH),
    ("KeyedHashAlgorithm.Create", "{0~}", TAG),
    ("SymmetricAlgorithm.Create", "{0~}", ANY),
    ("AsymmetricAlgorithm.Create", "{0~}", ANY),
    ("CryptoConfig.CreateFromName", "{0}", ANY),
    ("new Rfc2898DeriveBytes", "PBKDF2", DERIVE),
    ("new PasswordDeriveBytes", "PBKDF1", DERIVE),
    ("new RSACryptoServiceProvider", "RSA{#0}", ANY),
    ("RSA.Create", "RSA{#0}", ANY),
    ("new RSACng", "RSA{#0}", ANY),
    ("new DSACryptoServiceProvider", "DSA{#0}", ANY),
    ("DSA.Create", "DSA{#0}", ANY),
    ("new DSACng", "DSA{#0}", ANY),
    ("ECDsa.Create", "ECDSA-{0?}", ANY),
    ("new ECDsaCng", "ECDSA", ANY),
    ("ECDiffieHellman.Create", "ECDH-{0?}", ANY),
    ("new ECDiffieHellmanCng", "ECDH", ANY),
    // Bouncy Castle for C#: the calls that take the name of an algorithm,
    // https://github.com/bcgit/bc-csharp/tree/master/crypto/src/security, and
    // `Asn1Signature.cs` in the folder crypto/src/crypto/operators
    ("DigestUtilities.GetDigest", "{0}", HASH),
    ("DigestUtilities.CalculateDigest", "{0}", HASH),
    ("MacUtilities.GetMac", "{0}", TAG),
    ("MacUtilities.CalculateMac", "{0}", TAG),
    ("CipherUtilities.GetCipher", "{0}", ANY),
    ("WrapperUtilities.GetWrapper", "{0}", ANY),
    ("SignerUtilities.GetSigner", "{0}", ANY),
    ("SignerUtilities.InitSigner", "{0}", ANY),
    ("GeneratorUtilities.GetKeyGenerator", "{0}", KEYGEN),
    ("GeneratorUtilities.GetKeyPairGenerator", "{0}", KEYGEN),
    ("AgreementUtilities.GetBasicAgreement", "{0}", DERIVE),
    ("new Asn1SignatureFactory", "{0}", SIGN),
    (
        "FormsAuthentication.HashPasswordForStoringInConfigFile",
        "{1}",
        HASH,
    ),
];

/// The classes of .NET that stand for one algorithm. `X.Create()`,
/// `X.HashData()` and `new X...()` are calls of it.
pub(super) const DOTNET_CLASSES: &[(&str, &str)] = &[
    ("MD5", "MD5"),
    ("MD5CryptoServiceProvider", "MD5"),
    ("MD5Cng", "MD5"),
    ("SHA1", "SHA-1"),
    ("SHA1CryptoServiceProvider", "SHA-1"),
    ("SHA1Managed", "SHA-1"),
    ("SHA1Cng", "SHA-1"),
    ("SHA256", "SHA-256"),
    ("SHA256CryptoServiceProvider", "SHA-256"),
    ("SHA256Managed", "SHA-256"),
    ("SHA256Cng", "SHA-256"),
    ("SHA384", "SHA-384"),
    ("SHA384CryptoServiceProvider", "SHA-384"),
    ("SHA384Managed", "SHA-384"),
    ("SHA384Cng", "SHA-384"),
    ("SHA512", "SHA-512"),
    ("SHA512CryptoServiceProvider", "SHA-512"),
    ("SHA512Managed", "SHA-512"),
    ("SHA512Cng", "SHA-512"),
    ("RIPEMD160", "RIPEMD-160"),
    ("RIPEMD160Managed", "RIPEMD-160"),
    ("DES", "DES"),
    ("DESCryptoServiceProvider", "DES"),
    ("TripleDES", "3DES"),
    ("TripleDESCryptoServiceProvider", "3DES"),
    ("TripleDESCng", "3DES"),
    ("TripleDESOpenSsl", "3DES"),
    ("RC2", "RC2"),
    ("RC2CryptoServiceProvider", "RC2"),
    ("Rijndael", "AES"),
    ("RijndaelManaged", "AES"),
    ("Aes", "AES"),
    ("AesManaged", "AES"),
    ("AesCryptoServiceProvider", "AES"),
    ("AesCng", "AES"),
    ("AesOpenSsl", "AES"),
    ("HMACMD5", "HMAC-MD5"),
    ("HMACSHA1", "HMAC-SHA1"),
    ("HMACSHA256", "HMAC-SHA256"),
    ("HMACSHA384", "HMAC-SHA384"),
    ("HMACSHA512", "HMAC-SHA512"),
    ("HMACRIPEMD160", "HMAC-RIPEMD160"),
    ("SHA3_256", "SHA3-256"),
    ("SHA3_384", "SHA3-384"),
    ("SHA3_512", "SHA3-512"),
    ("Shake128", "SHAKE128"),
    ("Shake256", "SHAKE256"),
    ("HMACSHA3_256", "HMAC-SHA3-256"),
    ("HMACSHA3_384", "HMAC-SHA3-384"),
    ("HMACSHA3_512", "HMAC-SHA3-512"),
];

/// PHP: the functions of its extensions hash, openssl, mcrypt and mhash. Of
/// the last two no description was at hand: a constant or text in the call
/// that names a cipher or a hash by its own words is taken, wherever it
/// stands.
const PHP: &[Row] = &[
    ("md5", "MD5", HASH),
    ("md5_file", "MD5", HASH),
    ("sha1", "SHA-1", HASH),
    ("sha1_file", "SHA-1", HASH),
    ("crypt", "{crypt}", HASH),
    ("hash", "{0}", HASH),
    ("hash_file", "{0}", HASH),
    ("hash_init", "{0}", HASH),
    ("hash_hmac", "HMAC-{0}", TAG),
    ("hash_hmac_file", "HMAC-{0}", TAG),
    ("hash_pbkdf2", "PBKDF2-HMAC-{0}", DERIVE),
    ("hash_hkdf", "HKDF-{0}", DERIVE),
    ("mhash", "{named}", HASH),
    ("password_hash", "{1?}", HASH),
    ("openssl_encrypt", "{1}", ENCRYPT),
    ("openssl_decrypt", "{1}", DECRYPT),
    ("openssl_digest", "{1}", HASH),
    ("openssl_sign", "{3}", SIGN),
    ("openssl_verify", "{3}", VERIFY),
    ("openssl_seal", "{4?}", ENCRYPT),
    ("openssl_open", "{4?}", DECRYPT),
    ("openssl_pbkdf2", "PBKDF2-HMAC-{4}", DERIVE),
    ("openssl_public_encrypt", "RSA", ENCRYPT),
    ("openssl_private_decrypt", "RSA", DECRYPT),
    ("openssl_private_encrypt", "RSA", SIGN),
    ("openssl_public_decrypt", "RSA", VERIFY),
    ("mcrypt_encrypt", "{named}{%named}", ENCRYPT),
    ("mcrypt_decrypt", "{named}{%named}", DECRYPT),
    ("mcrypt_module_open", "{named}{%named}", ANY),
    ("mcrypt_cbc", "{named}-CBC", ANY),
    ("mcrypt_ecb", "{named}-ECB", ANY),
    ("mcrypt_cfb", "{named}-CFB", ANY),
    ("mcrypt_ofb", "{named}-OFB", ANY),
];

/// Perl: `Digest::MD5`, `Digest::SHA`, `Digest::HMAC` and the function
/// `crypt`. A hash with a short name counts only in a program that names the
/// module (see `super::Code::perl_hash`).
const PERL: &[Row] = &[
    ("Digest.MD5.new", "MD5", HASH),
    ("Digest.SHA.new", "SHA-{0?}", HASH),
    ("Digest.new", "{0}", HASH),
    ("md5", "MD5", HASH),
    ("md5_hex", "MD5", HASH),
    ("md5_base64", "MD5", HASH),
    ("sha1", "SHA-1", HASH),
    ("sha1_hex", "SHA-1", HASH),
    ("sha1_base64", "SHA-1", HASH),
    ("sha224", "SHA-224", HASH),
    ("sha224_hex", "SHA-224", HASH),
    ("sha224_base64", "SHA-224", HASH),
    ("sha256", "SHA-256", HASH),
    ("sha256_hex", "SHA-256", HASH),
    ("sha256_base64", "SHA-256", HASH),
    ("sha384", "SHA-384", HASH),
    ("sha384_hex", "SHA-384", HASH),
    ("sha384_base64", "SHA-384", HASH),
    ("sha512", "SHA-512", HASH),
    ("sha512_hex", "SHA-512", HASH),
    ("sha512_base64", "SHA-512", HASH),
    ("hmac_md5", "HMAC-MD5", TAG),
    ("hmac_md5_hex", "HMAC-MD5", TAG),
    ("hmac_sha1", "HMAC-SHA1", TAG),
    ("hmac_sha1_hex", "HMAC-SHA1", TAG),
    ("hmac_sha1_base64", "HMAC-SHA1", TAG),
    ("hmac_sha256", "HMAC-SHA256", TAG),
    ("hmac_sha256_hex", "HMAC-SHA256", TAG),
    ("hmac_sha256_base64", "HMAC-SHA256", TAG),
    ("hmac_sha512", "HMAC-SHA512", TAG),
    ("hmac_sha512_hex", "HMAC-SHA512", TAG),
    ("hmac_sha512_base64", "HMAC-SHA512", TAG),
    ("Digest.HMAC.new", "HMAC-{1}", TAG),
    ("Digest.HMAC_MD5.new", "HMAC-MD5", TAG),
    ("Digest.HMAC_SHA1.new", "HMAC-SHA1", TAG),
    ("crypt", "{crypt}", HASH),
];

/// Ruby: the libraries `digest` and `openssl`.
const RUBY: &[Row] = &[
    ("OpenSSL.Cipher.new", "{0}", ANY),
    ("OpenSSL.Cipher.Cipher.new", "{0}", ANY),
    ("OpenSSL.Cipher.AES.new", "AES{#0}{%1}", ANY),
    ("OpenSSL.Cipher.DES.new", "DES{%0}", ANY),
    ("OpenSSL.Cipher.BF.new", "Blowfish{%0}", ANY),
    ("OpenSSL.Cipher.CAST5.new", "CAST5{%0}", ANY),
    ("OpenSSL.Cipher.IDEA.new", "IDEA{%0}", ANY),
    ("OpenSSL.Cipher.RC2.new", "RC2{%0}", ANY),
    ("OpenSSL.Cipher.RC4.new", "RC4", ANY),
    ("OpenSSL.Digest.new", "{0}", HASH),
    ("OpenSSL.Digest", "{0?}", HASH),
    ("OpenSSL.Digest.digest", "{0}", HASH),
    ("OpenSSL.Digest.hexdigest", "{0}", HASH),
    ("OpenSSL.HMAC.new", "HMAC-{1}", TAG),
    ("OpenSSL.HMAC.digest", "HMAC-{0}", TAG),
    ("OpenSSL.HMAC.hexdigest", "HMAC-{0}", TAG),
    ("OpenSSL.HMAC.base64digest", "HMAC-{0}", TAG),
    ("OpenSSL.PKey.RSA.new", "RSA{#0}", ANY),
    ("OpenSSL.PKey.RSA.generate", "RSA{#0}", KEYGEN),
    ("OpenSSL.PKey.DSA.new", "DSA{#0}", ANY),
    ("OpenSSL.PKey.DSA.generate", "DSA{#0}", KEYGEN),
    ("OpenSSL.PKey.DH.new", "DH{#0}", ANY),
    ("OpenSSL.PKey.DH.generate", "DH{#0}", KEYGEN),
    ("OpenSSL.PKey.EC.new", "EC-{0?}", ANY),
    ("OpenSSL.PKey.EC.generate", "EC-{0?}", KEYGEN),
    ("OpenSSL.PKCS5.pbkdf2_hmac_sha1", "PBKDF2-HMAC-SHA1", DERIVE),
    ("OpenSSL.PKCS5.pbkdf2_hmac", "PBKDF2-HMAC-{4}", DERIVE),
    ("OpenSSL.KDF.pbkdf2_hmac", "PBKDF2-HMAC-{hash}", DERIVE),
    ("OpenSSL.KDF.scrypt", "scrypt", DERIVE),
];

/// The hash classes of Ruby. Each is called with `new`, `digest`,
/// `hexdigest`, `base64digest` or `file`.
pub(super) const RUBY_HASHES: &[(&str, &str)] = &[
    ("Digest.MD5", "MD5"),
    ("Digest.SHA1", "SHA-1"),
    ("Digest.RMD160", "RIPEMD-160"),
    ("Digest.SHA256", "SHA-256"),
    ("Digest.SHA384", "SHA-384"),
    ("Digest.SHA512", "SHA-512"),
    ("OpenSSL.Digest.MD4", "MD4"),
    ("OpenSSL.Digest.MD5", "MD5"),
    ("OpenSSL.Digest.RIPEMD160", "RIPEMD-160"),
    ("OpenSSL.Digest.SHA1", "SHA-1"),
    ("OpenSSL.Digest.SHA224", "SHA-224"),
    ("OpenSSL.Digest.SHA256", "SHA-256"),
    ("OpenSSL.Digest.SHA384", "SHA-384"),
    ("OpenSSL.Digest.SHA512", "SHA-512"),
];

/// The commands that a shell script calls for cryptography.
pub(super) const COMMANDS: &[&str] = &[
    "md5sum",
    "md5",
    "sha1sum",
    "sha224sum",
    "sha256sum",
    "sha384sum",
    "sha512sum",
    "openssl",
    "ssh-keygen",
    "keytool",
    "gpg",
    "gpg2",
];

/// SQL: the functions of MySQL and MariaDB.
/// CryptoKit of Apple, and swift-crypto (see `swift.rs` for the source).
const SWIFT: &[Row] = &[
    ("Insecure.MD5", "MD5", HASH),
    ("Insecure.MD5.hash", "MD5", HASH),
    ("Insecure.SHA1", "SHA-1", HASH),
    ("Insecure.SHA1.hash", "SHA-1", HASH),
    ("SHA256", "SHA-256", HASH),
    ("SHA256.hash", "SHA-256", HASH),
    ("SHA384", "SHA-384", HASH),
    ("SHA384.hash", "SHA-384", HASH),
    ("SHA512", "SHA-512", HASH),
    ("SHA512.hash", "SHA-512", HASH),
    ("SHA3_256", "SHA3-256", HASH),
    ("SHA3_256.hash", "SHA3-256", HASH),
    ("SHA3_384", "SHA3-384", HASH),
    ("SHA3_384.hash", "SHA3-384", HASH),
    ("SHA3_512", "SHA3-512", HASH),
    ("SHA3_512.hash", "SHA3-512", HASH),
    ("AES.GCM.seal", "AES-GCM", ENCRYPT),
    ("AES.GCM.open", "AES-GCM", DECRYPT),
    ("AES.KeyWrap.wrap", "AES-KW", ENCRYPT),
    ("AES.KeyWrap.unwrap", "AES-KW", DECRYPT),
    ("ChaChaPoly.seal", "ChaCha20-Poly1305", ENCRYPT),
    ("ChaChaPoly.open", "ChaCha20-Poly1305", DECRYPT),
    ("P256.Signing.PrivateKey", "ECDSA-P-256", ANY),
    ("P256.Signing.PublicKey", "ECDSA-P-256", VERIFY),
    ("P256.KeyAgreement.PrivateKey", "ECDH-P-256", ANY),
    ("P256.KeyAgreement.PublicKey", "ECDH-P-256", ANY),
    ("P384.Signing.PrivateKey", "ECDSA-P-384", ANY),
    ("P384.Signing.PublicKey", "ECDSA-P-384", VERIFY),
    ("P384.KeyAgreement.PrivateKey", "ECDH-P-384", ANY),
    ("P384.KeyAgreement.PublicKey", "ECDH-P-384", ANY),
    ("P521.Signing.PrivateKey", "ECDSA-P-521", ANY),
    ("P521.Signing.PublicKey", "ECDSA-P-521", VERIFY),
    ("P521.KeyAgreement.PrivateKey", "ECDH-P-521", ANY),
    ("P521.KeyAgreement.PublicKey", "ECDH-P-521", ANY),
    ("Curve25519.Signing.PrivateKey", "Ed25519", ANY),
    ("Curve25519.Signing.PublicKey", "Ed25519", VERIFY),
    ("Curve25519.KeyAgreement.PrivateKey", "X25519", ANY),
    ("Curve25519.KeyAgreement.PublicKey", "X25519", ANY),
    ("MLKEM768.PrivateKey", "ML-KEM-768", ANY),
    ("MLKEM768.PublicKey", "ML-KEM-768", ANY),
    ("MLKEM768.PrivateKey.generate", "ML-KEM-768", KEYGEN),
    ("MLKEM1024.PrivateKey", "ML-KEM-1024", ANY),
    ("MLKEM1024.PublicKey", "ML-KEM-1024", ANY),
    ("MLKEM1024.PrivateKey.generate", "ML-KEM-1024", KEYGEN),
    ("MLDSA65.PrivateKey", "ML-DSA-65", ANY),
    ("MLDSA65.PublicKey", "ML-DSA-65", VERIFY),
    ("MLDSA87.PrivateKey", "ML-DSA-87", ANY),
    ("MLDSA87.PublicKey", "ML-DSA-87", VERIFY),
];

const SQL: &[Row] = &[
    ("md5", "MD5", HASH),
    ("sha1", "SHA-1", HASH),
    ("sha", "SHA-1", HASH),
    ("sha2", "SHA-{#!1}", HASH),
    ("des_encrypt", "DES", ENCRYPT),
    ("des_decrypt", "DES", DECRYPT),
    // The mode, and `password`, `encrypt` and `encode`, are in `super::sql`.
    ("aes_encrypt", "AES", ENCRYPT),
    ("aes_decrypt", "AES", DECRYPT),
    ("old_password", "OLD_PASSWORD (MySQL)", HASH),
    // SQL Server (sources in `super::sql`). The certificates and asymmetric
    // keys of a database are RSA keys.
    ("hashbytes", "{0}", HASH),
    ("encryptbycert", "RSA", ENCRYPT),
    ("decryptbycert", "RSA", DECRYPT),
    ("encryptbyasymkey", "RSA", ENCRYPT),
    ("decryptbyasymkey", "RSA", DECRYPT),
    ("signbycert", "RSA", SIGN),
    ("signbyasymkey", "RSA", SIGN),
    ("encryptbykey", KEY_OF_DATABASE, ENCRYPT),
    ("decryptbykey", KEY_OF_DATABASE, DECRYPT),
    // "using the TRIPLE DES algorithm with a 128 key bit length. SQL Server
    // 2017 and later versions encrypts data with a passphrase using an AES256
    // key."
    ("encryptbypassphrase", BY_VERSION, ENCRYPT),
    ("decryptbypassphrase", BY_VERSION, DECRYPT),
    // Oracle, the package before DBMS_CRYPTO: Triple DES "in outer
    // cipher-block-chaining (CBC) mode".
    ("dbms_obfuscation_toolkit.desencrypt", "DES", ENCRYPT),
    ("dbms_obfuscation_toolkit.desdecrypt", "DES", DECRYPT),
    ("dbms_obfuscation_toolkit.desgetkey", "DES", KEYGEN),
    ("dbms_obfuscation_toolkit.des3encrypt", "3DES-CBC", ENCRYPT),
    ("dbms_obfuscation_toolkit.des3decrypt", "3DES-CBC", DECRYPT),
    ("dbms_obfuscation_toolkit.des3getkey", "3DES", KEYGEN),
    ("dbms_obfuscation_toolkit.md5", "MD5", HASH),
    // PostgreSQL: pgcrypto. Without a name nothing is said, since a table
    // may have a column or a function of this name.
    ("digest", "{1?}", HASH),
    ("hmac", "HMAC-{2?}", TAG),
];

const KEY_OF_DATABASE: &str = "the algorithm of a symmetric key of the database";
const BY_VERSION: &str = "3DES or AES-256 by the version of the server";

/// The rows of a language.
pub(super) fn of(language: Language) -> &'static [&'static [Row]] {
    match language {
        Language::Java => &[JAVA, super::jca::MORE],
        Language::Python => &[PYTHON],
        Language::Go => &[GO, super::go::MORE],
        Language::JavaScript => &[super::packages::ROWS],
        Language::CSharp | Language::Basic | Language::PowerShell => &[DOTNET],
        Language::Php => &[PHP],
        Language::Perl => &[PERL],
        Language::Ruby => &[RUBY, super::costs::CALLS_OF_RUBY],
        Language::Sql => &[SQL],
        Language::Swift => &[SWIFT],
        Language::Lua => &[more::LUA],
        Language::Tcl => &[more::TCL],
        Language::Dart => &[more::DART],
        Language::Erlang | Language::Elixir => &[more::ERLANG],
        Language::R => &[more::R],
        Language::Julia => &[more::JULIA],
        Language::Ada => &[more::ADA],
        Language::Haskell | Language::Abap => &[],
        // The crates are in `rust_tables`.
        Language::Rust
        | Language::C
        | Language::Cobol
        | Language::Pascal
        | Language::Shell
        | Language::Rpg
        | Language::Pli
        | Language::Rexx
        | Language::Assembler => &[],
    }
}

/// The last names of all calls of a language, as the tables hold them.
pub(super) fn last_names(language: Language) -> Vec<String> {
    let mut last: Vec<String> = of(language)
        .iter()
        .flat_map(|rows| rows.iter())
        .filter_map(|(call, _, _)| call.rsplit(['.', ' ']).next())
        .map(str::to_string)
        .collect();
    let mut more = |names: &[&str]| last.extend(names.iter().map(|name| (*name).to_string()));
    match language {
        Language::Java => {
            more(&super::classes::last_names().collect::<Vec<_>>());
        }
        Language::CSharp | Language::Basic | Language::PowerShell => {
            more(&super::classes::last_names().collect::<Vec<_>>());
            more(
                &DOTNET_CLASSES
                    .iter()
                    .map(|(name, _)| *name)
                    .collect::<Vec<_>>(),
            );
            more(&super::dotnet_tables::last_names().collect::<Vec<_>>());
            more(&["Create", "HashData", "TryHashData", "new", "CreateObject"]);
            more(&["New-Object", "Get-FileHash", "SignData", "SignHash"]);
            more(&["New-SelfSignedCertificate"]);
            more(&["TrySignData", "TrySignHash", "VerifyData", "VerifyHash"]);
        }
        Language::Ruby => {
            more(&[
                "Digest",
                "new",
                "digest",
                "hexdigest",
                "base64digest",
                "file",
            ]);
            last.extend(
                RUBY_HASHES
                    .iter()
                    .filter_map(|(name, _)| name.rsplit('.').next())
                    .map(str::to_string),
            );
        }
        Language::Rust => more(&["stringify"]),
        Language::Pascal => last.extend(super::pascal::names_of_calls()),
        Language::Perl => more(&["CBC"]),
        Language::Swift => more(&["HMAC", "HKDF"]),
        Language::Sql => {
            more(super::sql::WORDS);
            last.extend(super::sql::constants().map(str::to_string));
        }
        _ => {}
    }
    last
}

/// Words of which at least one stands in every program that calls something
/// of the language's tables: a quick look before a file is read in full.
/// Small and capital letters are the same, but not in [`CALLS_OF_C`]. A test
/// holds every call of the tables against them.
pub(super) fn quick_words(language: Language) -> String {
    let own = match language {
        Language::C | Language::Cobol | Language::Pascal | Language::Rpg | Language::Pli => {
            LIBRARIES
        }
        Language::Rexx | Language::Assembler => "CS(?:N[BDEF]|F)[A-Z]|QC3[A-Z]",
        Language::Swift => "Insecure|MD[245]|SHA[0-9]|HMAC|HKDF|AES|ChaChaPoly|\\bP(?:256|384|521)\\b|Curve25519|MLKEM|MLDSA|XWing",
        Language::Java => "getInstance|KeySpec|ParameterSpec|bouncycastle|spongycastle|ContentSignerBuilder|DigestUtils|HmacUtils|Hashing|Md5Crypt|Sha2Crypt|UnixCrypt|Crypt\\.crypt|digest\\s*\\.\\s*Crypt\\b|KeyTemplate|Predefined[A-Z]|PasswordEncoder|jasypt|\\bEncryptors\\b|\\bBCrypt\\b|jcraft",
        Language::Python => super::python::QUICK,
        Language::Go => "\"crypto[/\"]|golang\\.org/x/crypto/|\\bC\\.|md[45]\\.|sha(?:1|256|512)\\.|\\bdes\\.|rc4\\.|aes\\.|rsa\\.|dsa\\.|hmac\\.",
        Language::Rust => "",
        Language::JavaScript => super::packages::QUICK_WORDS,
        Language::CSharp | Language::Basic | Language::PowerShell => "MD5|SHA|RIPEMD|DES|RC2|Rijndael|Aes|HMAC|DeriveBytes|RSA|DSA|DiffieHellman|HashAlgorithm|SymmetricAlgorithm|CryptoConfig|HashPassword|FileHash|BouncyCastle|(?:Digest|Mac|Cipher|Wrapper|Signer|Generator|Agreement)Utilities|Asn1SignatureFactory",
        Language::Php => "md5|sha1|crypt|hash|openssl_|mcrypt_|sodium_",
        Language::Perl => "Digest|md5|sha[0-9]|hmac_|crypt|SSLeay",
        Language::Ruby => "Digest|OpenSSL|BCrypt",
        Language::Sql => "md5|sha|encrypt|decrypt|crypt\\(|old_password|password\\s*\\(|by\\s+password|mysql_native_password|mysql_old_password|ed25519|(?:en|de)code\\s*\\(|hashbytes|bycert|byasymkey|bykey|symmetric|certificate|encryption|digest|hmac|gen_salt|dbms_crypto|dbms_obfuscation",
        Language::Shell => "openssl|md5|sha[0-9]+sum|sha1|ssh-keygen|keytool|gpg|key-type:|htpasswd|\\b(?:ssh|scp|sftp)\\s[^\\n]*-[cmo]",
        _ => more::quick_words(language),
    };
    let words = match language {
        Language::Pascal => format!("{own}|{LIBRARIES_OF_DELPHI}"),
        Language::CSharp | Language::Basic => {
            let of_classes = super::dotnet_tables::QUICK;
            format!("{own}|{of_classes}|(?-i:{CALLS_OF_C})")
        }
        Language::PowerShell => {
            format!(
                "{own}|SelfSignedCertificate|{}",
                super::dotnet_tables::QUICK
            )
        }
        Language::Rust => {
            let crates = super::rust_tables::quick_words();
            format!("(?-i:{crates}|{CALLS_OF_C}|\\b(?:MD5|SHA[1-5]))")
        }
        Language::Swift => format!("{own}|(?-i:{CALLS_OF_C})"),
        _ => own.to_string(),
    };
    if language == Language::C {
        return format!("{words}|(?-i:{SIGNERS_OF_C})|{FIELDS_OF_C}");
    }
    if language.calls_c() || language == Language::Cobol {
        return format!("{words}|(?-i:{SIGNERS_OF_C})");
    }
    words
}

/// The functions of OpenSSL that sign and name a hash function, where no
/// other word of its names need stand in the file.
const SIGNERS_OF_C: &str = "\\b(?:X509_(?:REQ_|CRL_)?sign|NETSCAPE_SPKI_sign|ASN1_item_sign|OCSP_(?:basic|request)_sign|CMS_add1_signer|PKCS7_(?:add_signature|sign_add_signer))\\b";

/// A field of a structure that is given the name of an algorithm: `.cipher =
/// "des-ede3"` (see `given.rs`).
const FIELDS_OF_C: &str = "\\.\\w*(?:alg|cipher|cra_|digest|enc|hash|mac|md)\\w*\\s*=\\s*\"";

/// The beginnings of the names of the libraries for C.
const LIBRARIES: &str = "MD[245]|SHA|RIPEMD|RMD160|WHIRLPOOL|EVP_|DES|AES|RC[245]|BF_|CAST|IDEA|Camellia|SEED|RSA|DSA|DH_|ECDSA|ECDH|EC_KEY|EC_NewKey|ED25519|X25519|HMAC|CMAC|PBKDF2|HKDF|chacha|arcfour|arctwo|blowfish|serpent|twofish|salsa20|streebog|gosthash|sm[34]|umac|ml_kem|sntrup|curve|crypto_|mbedtls_|salg_name|botan|cryptopp|cryptlib\\.h|yarrow|ssh_(?:bind_)?options_set|libssh2_session_method|gnutls_|g_(?:checksum_new|hmac_new|compute_(?:hmac|checksum)_for_)|gcry_|CALG_|szOID_|[BN]CRYPT_|BCryptOpen|Crypt(?:Create|Derive|Gen|Hash)|\\bcrypt(?:_r[an]?)?\\b|NCrypt|CKM_|NID_|PSA_ALG_|PK11_|POLY1305|CS(?:N[BDEF]|F)[A-Z]|QC3[A-Z]|CC(?:Crypt|Hmac|KeyDeriv|_MD|_SHA)|kCC|wc_|HASH_(?:Alg|Create|Get|HashBuf)|SECKEY_Create|SGN_(?:Digest|New)|SEC_(?:Der)?SignData|SEC_OID_|VFY_(?:Create|Verify)|SHAKE|BLAKE2";

/// The same for the libraries of Delphi.
const LIBRARIES_OF_DELPHI: &str = "TIdH|TDCP_|TLb|_ProgId|native\\.|(?:Cipher|Hash)Id\\b|EncryptString|EncryptFile|EncryptStream|Encrypt(?:BF|RDL|L[BQS]C)|LMD";

/// The calls of libraries for C in programs of other languages, which write
/// them as C does. Without regard to small and capital letters, words such as
/// `spec_` and `description` would let almost every file through.
const CALLS_OF_C: &str = "\\b(?:AES|AESKeyWrap|BF|BLAKE2B|CAST|CC|CMAC|CRYPTO|Camellia|DES|DH|DSA|EC|ECDH|ECDSA|ED25519|EVP|HASH|HKDF|IDEA|MLDSA|PK11|PKCS5|RC[245]|RSA|SECKEY|SEC|SEED|SGN|VFY|crypto|gcry|gnutls|mbedtls|nettle|wc|CKM|NID|CALG|szOID|[BN]CRYPT|GCRY|GNUTLS|MBEDTLS|PSA_ALG|WC|NSS)_|\\bg_(?:hmac_new|checksum_new|compute_(?:hmac|checksum)_for)|\\b(?:MD[24]|RC4|HMAC|HKDF|MLKEM|Poly1305|ChaCha20|RIPEMD160|RMD160|SHAKE|WHIRLPOOL|X25519|CC(?:Crypt|Hmac|KeyDeriv)|kCC|CS(?:N[BDEF]|F)[A-Z]{3}|QC3|Qc3|BCryptOpen|BCryptDerive|NCrypt|Crypt(?:Create|Derive|Gen|Hash)|A_SHA|crypt(?:_r[an]?)?\\b)";
