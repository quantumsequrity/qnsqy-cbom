//! Algorithms as the inventory names them.
//!
//! An [`AlgorithmSpec`] is the identity of an algorithm: its family, and the
//! parameters that the file stated (key size, curve, parameter set, mode,
//! digest). Two findings with the same spec are one algorithm asset with two
//! occurrences.
//!
//! Names follow the naming patterns of the CycloneDX cryptography registry
//! where the registry has a pattern for the family (for example
//! `RSA-PKCS1-1.5-SHA-256-2048`, `ECDSA-P-256-SHA-256`, `AES-256-GCM`,
//! `ML-KEM-768`).

use super::asset::Function;
use std::fmt;

/// The CycloneDX `primitive` of an algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Primitive {
    /// Deterministic random bit generator
    Drbg,
    /// Message authentication code
    Mac,
    /// Block cipher
    BlockCipher,
    /// Stream cipher
    StreamCipher,
    /// Digital signature
    Signature,
    /// Hash function
    Hash,
    /// Public-key encryption
    Pke,
    /// Extendable-output function
    Xof,
    /// Key derivation function (password hashing included)
    Kdf,
    /// Key agreement
    KeyAgree,
    /// Key encapsulation mechanism
    Kem,
    /// Authenticated encryption
    Ae,
    /// Combination of several algorithms
    Combiner,
    /// Key wrapping
    KeyWrap,
    /// Another primitive
    Other,
    /// The file names the family but not how it is used
    Unknown,
}

impl Primitive {
    /// The value CycloneDX uses for this primitive.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Drbg => "drbg",
            Self::Mac => "mac",
            Self::BlockCipher => "block-cipher",
            Self::StreamCipher => "stream-cipher",
            Self::Signature => "signature",
            Self::Hash => "hash",
            Self::Pke => "pke",
            Self::Xof => "xof",
            Self::Kdf => "kdf",
            Self::KeyAgree => "key-agree",
            Self::Kem => "kem",
            Self::Ae => "ae",
            Self::Combiner => "combiner",
            Self::KeyWrap => "key-wrap",
            Self::Other => "other",
            Self::Unknown => "unknown",
        }
    }

    /// The functions that an algorithm of this primitive implements, for the
    /// field `cryptoFunctions` of CycloneDX ("the cryptographic functions
    /// implemented by the cryptographic algorithm"). They follow from the
    /// primitive and say nothing about use. Empty where the primitive is not
    /// known, and for a combination, whose parts decide
    /// ([`AlgorithmSpec::functions`]).
    #[must_use]
    pub fn functions(self) -> &'static [Function] {
        match self {
            Self::BlockCipher | Self::StreamCipher | Self::Pke | Self::KeyWrap => {
                &[Function::Encrypt, Function::Decrypt]
            }
            Self::Ae => &[Function::Encrypt, Function::Decrypt, Function::Tag],
            Self::Hash | Self::Xof => &[Function::Digest],
            Self::Mac => &[Function::Tag],
            Self::Signature => &[Function::Sign, Function::Verify],
            Self::Kem => &[Function::Encapsulate, Function::Decapsulate],
            Self::KeyAgree | Self::Kdf => &[Function::Keyderive],
            Self::Drbg => &[Function::Generate],
            Self::Combiner | Self::Other | Self::Unknown => &[],
        }
    }

    /// The primitive for a CycloneDX value; `Unknown` for a value this tool
    /// does not know.
    #[must_use]
    pub fn from_cdx(value: &str) -> Self {
        match value {
            "drbg" => Self::Drbg,
            "mac" => Self::Mac,
            "block-cipher" => Self::BlockCipher,
            "stream-cipher" => Self::StreamCipher,
            "signature" => Self::Signature,
            "hash" => Self::Hash,
            "pke" => Self::Pke,
            "xof" => Self::Xof,
            "kdf" => Self::Kdf,
            "key-agree" => Self::KeyAgree,
            "kem" => Self::Kem,
            "ae" => Self::Ae,
            "combiner" => Self::Combiner,
            "key-wrap" => Self::KeyWrap,
            "other" => Self::Other,
            _ => Self::Unknown,
        }
    }
}

/// What kind of algorithm a family is, for the assessment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Class {
    /// Classical public-key cryptography (integer factoring or discrete
    /// logarithm): broken by Shor's algorithm on a large quantum computer.
    ClassicalPublicKey,
    /// A post-quantum algorithm standardised by NIST (FIPS 203, 204, 205).
    PostQuantum,
    /// A post-quantum algorithm that is not a NIST standard today: a
    /// pre-standard name (Kyber, Dilithium, SPHINCS+), a scheme standardised
    /// elsewhere, or a candidate.
    PostQuantumOther,
    /// A stateful hash-based signature scheme (LMS, HSS, XMSS).
    StatefulHashSignature,
    /// A combination of a classical and a post-quantum algorithm.
    Hybrid,
    /// A symmetric cipher.
    Symmetric,
    /// A hash function or an extendable-output function.
    Hash,
    /// A message authentication code.
    Mac,
    /// A key derivation function.
    Kdf,
    /// A password-hashing scheme.
    PasswordHash,
    /// A generator of random numbers.
    Generator,
    /// Something else.
    Other,
    /// Not identified.
    Unknown,
}

/// An algorithm family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[allow(missing_docs)]
pub enum Family {
    // Classical public key
    Rsa,
    Dsa,
    Dh,
    ElGamal,
    /// An elliptic-curve key whose use (signature or key agreement) the file
    /// does not state
    Ec,
    Ecdsa,
    Ecdh,
    EdDsa,
    /// X25519 and X448
    Xdh,
    Ecies,
    Sm2,
    Gost3410,
    // Post-quantum, NIST standards
    MlKem,
    MlDsa,
    SlhDsa,
    // Stateful hash-based signatures
    Lms,
    Xmss,
    // Post-quantum, pre-standard or not a NIST standard
    Kyber,
    Dilithium,
    SphincsPlus,
    Falcon,
    Hqc,
    NtruPrime,
    Ntru,
    FrodoKem,
    ClassicMcEliece,
    Bike,
    /// A named combination of a classical and a post-quantum algorithm
    Hybrid,
    // Symmetric ciphers
    Aes,
    ChaCha20,
    Salsa20,
    TripleDes,
    Des,
    Rc2,
    Rc4,
    /// The stream cipher of the first encryption of the ZIP format (PKWARE
    /// "traditional encryption"): 96 bits of state, broken by a
    /// known-plaintext attack
    ZipCrypto,
    Blowfish,
    Twofish,
    Camellia,
    Cast5,
    Idea,
    Aria,
    Seed,
    Sm4,
    Serpent,
    Gost28147,
    /// GOST 28147-89 with fixed tables, as GOST R 34.12-2015 has it (RFC
    /// 8891): blocks of 64 bits
    Magma,
    /// The cipher of GOST R 34.12-2015 with blocks of 128 bits (RFC 7801)
    Kuznyechik,
    /// RC5 (RFC 2040)
    Rc5,
    /// RC6, a candidate for AES
    Rc6,
    /// CAST-256 (RFC 2612)
    Cast6,
    /// DES with two more keys, mixed in before and after it (DES-X)
    DesX,
    /// The cipher of the Escrowed Encryption Standard (FIPS 185)
    Skipjack,
    /// A5/1, a stream cipher of GSM
    A51,
    /// A5/2, the weaker stream cipher of GSM
    A52,
    /// The Cellular Message Encryption Algorithm of American telephones
    Cmea,
    // Hash functions
    Md2,
    Md4,
    Md5,
    Sha1,
    Sha2,
    Sha3,
    Shake,
    Ripemd,
    Blake2,
    Blake3,
    Sm3,
    Whirlpool,
    Gost3411,
    // Message authentication
    Hmac,
    Cmac,
    Gmac,
    Poly1305,
    Umac,
    /// SipHash, a code with a key of 128 bits for short inputs
    SipHash,
    // Key derivation and password hashing
    Pbkdf1,
    Pbkdf2,
    Scrypt,
    Argon2,
    Bcrypt,
    BcryptPbkdf,
    Hkdf,
    Pkcs12Kdf,
    /// OpenSSL's `EVP_BytesToKey` (one hash pass over password and salt)
    EvpBytesToKey,
    /// OpenPGP string-to-key
    OpenPgpS2k,
    Md5Crypt,
    Sha256Crypt,
    Sha512Crypt,
    Yescrypt,
    DesCrypt,
    /// The proprietary protection of keys in a Java keystore (JKS)
    JksKeyProtector,
    /// A generator of random numbers from a seed; the spec's `parameter_set`
    /// is its name
    Drbg,
    /// Not identified: the spec's `label` holds what the file said
    Unknown,
}

impl Family {
    /// Every family.
    pub const ALL: &'static [Family] = &[
        Self::Rsa,
        Self::Dsa,
        Self::Dh,
        Self::ElGamal,
        Self::Ec,
        Self::Ecdsa,
        Self::Ecdh,
        Self::EdDsa,
        Self::Xdh,
        Self::Ecies,
        Self::Sm2,
        Self::Gost3410,
        Self::MlKem,
        Self::MlDsa,
        Self::SlhDsa,
        Self::Lms,
        Self::Xmss,
        Self::Kyber,
        Self::Dilithium,
        Self::SphincsPlus,
        Self::Falcon,
        Self::Hqc,
        Self::NtruPrime,
        Self::Ntru,
        Self::FrodoKem,
        Self::ClassicMcEliece,
        Self::Bike,
        Self::Hybrid,
        Self::Aes,
        Self::ChaCha20,
        Self::Salsa20,
        Self::TripleDes,
        Self::Des,
        Self::Rc2,
        Self::Rc4,
        Self::ZipCrypto,
        Self::Blowfish,
        Self::Twofish,
        Self::Camellia,
        Self::Cast5,
        Self::Idea,
        Self::Aria,
        Self::Seed,
        Self::Sm4,
        Self::Serpent,
        Self::Gost28147,
        Self::Magma,
        Self::Kuznyechik,
        Self::Rc5,
        Self::Rc6,
        Self::Cast6,
        Self::DesX,
        Self::Skipjack,
        Self::A51,
        Self::A52,
        Self::Cmea,
        Self::Md2,
        Self::Md4,
        Self::Md5,
        Self::Sha1,
        Self::Sha2,
        Self::Sha3,
        Self::Shake,
        Self::Ripemd,
        Self::Blake2,
        Self::Blake3,
        Self::Sm3,
        Self::Whirlpool,
        Self::Gost3411,
        Self::Hmac,
        Self::Cmac,
        Self::Gmac,
        Self::Poly1305,
        Self::Umac,
        Self::SipHash,
        Self::Pbkdf1,
        Self::Pbkdf2,
        Self::Scrypt,
        Self::Argon2,
        Self::Bcrypt,
        Self::BcryptPbkdf,
        Self::Hkdf,
        Self::Pkcs12Kdf,
        Self::EvpBytesToKey,
        Self::OpenPgpS2k,
        Self::Md5Crypt,
        Self::Sha256Crypt,
        Self::Sha512Crypt,
        Self::Yescrypt,
        Self::DesCrypt,
        Self::JksKeyProtector,
        Self::Drbg,
        Self::Unknown,
    ];

    /// A short stable identifier, used in asset identifiers.
    #[must_use]
    pub fn id(self) -> &'static str {
        match self {
            Self::Rsa => "rsa",
            Self::Dsa => "dsa",
            Self::Dh => "ffdh",
            Self::ElGamal => "elgamal",
            Self::Ec => "ec",
            Self::Ecdsa => "ecdsa",
            Self::Ecdh => "ecdh",
            Self::EdDsa => "eddsa",
            Self::Xdh => "xdh",
            Self::Ecies => "ecies",
            Self::Sm2 => "sm2",
            Self::Gost3410 => "gost3410",
            Self::MlKem => "ml-kem",
            Self::MlDsa => "ml-dsa",
            Self::SlhDsa => "slh-dsa",
            Self::Lms => "lms",
            Self::Xmss => "xmss",
            Self::Kyber => "kyber",
            Self::Dilithium => "dilithium",
            Self::SphincsPlus => "sphincsplus",
            Self::Falcon => "falcon",
            Self::Hqc => "hqc",
            Self::NtruPrime => "ntruprime",
            Self::Ntru => "ntru",
            Self::FrodoKem => "frodokem",
            Self::ClassicMcEliece => "classic-mceliece",
            Self::Bike => "bike",
            Self::Hybrid => "hybrid",
            Self::Aes => "aes",
            Self::ChaCha20 => "chacha20",
            Self::Salsa20 => "salsa20",
            Self::TripleDes => "3des",
            Self::Des => "des",
            Self::Rc2 => "rc2",
            Self::Rc4 => "rc4",
            Self::ZipCrypto => "zipcrypto",
            Self::Blowfish => "blowfish",
            Self::Twofish => "twofish",
            Self::Camellia => "camellia",
            Self::Cast5 => "cast5",
            Self::Idea => "idea",
            Self::Aria => "aria",
            Self::Seed => "seed",
            Self::Sm4 => "sm4",
            Self::Serpent => "serpent",
            Self::Gost28147 => "gost28147",
            Self::Magma => "magma",
            Self::Kuznyechik => "kuznyechik",
            Self::Rc5 => "rc5",
            Self::Rc6 => "rc6",
            Self::Cast6 => "cast6",
            Self::DesX => "desx",
            Self::Skipjack => "skipjack",
            Self::A51 => "a5-1",
            Self::A52 => "a5-2",
            Self::Cmea => "cmea",
            Self::Md2 => "md2",
            Self::Md4 => "md4",
            Self::Md5 => "md5",
            Self::Sha1 => "sha1",
            Self::Sha2 => "sha2",
            Self::Sha3 => "sha3",
            Self::Shake => "shake",
            Self::Ripemd => "ripemd",
            Self::Blake2 => "blake2",
            Self::Blake3 => "blake3",
            Self::Sm3 => "sm3",
            Self::Whirlpool => "whirlpool",
            Self::Gost3411 => "gost3411",
            Self::Hmac => "hmac",
            Self::Cmac => "cmac",
            Self::Gmac => "gmac",
            Self::Poly1305 => "poly1305",
            Self::Umac => "umac",
            Self::SipHash => "siphash",
            Self::Pbkdf1 => "pbkdf1",
            Self::Pbkdf2 => "pbkdf2",
            Self::Scrypt => "scrypt",
            Self::Argon2 => "argon2",
            Self::Bcrypt => "bcrypt",
            Self::BcryptPbkdf => "bcrypt-pbkdf",
            Self::Hkdf => "hkdf",
            Self::Pkcs12Kdf => "pkcs12-kdf",
            Self::EvpBytesToKey => "evp-bytestokey",
            Self::OpenPgpS2k => "openpgp-s2k",
            Self::Md5Crypt => "md5crypt",
            Self::Sha256Crypt => "sha256crypt",
            Self::Sha512Crypt => "sha512crypt",
            Self::Yescrypt => "yescrypt",
            Self::DesCrypt => "descrypt",
            Self::JksKeyProtector => "jks-keyprotector",
            Self::Drbg => "drbg",
            Self::Unknown => "unknown",
        }
    }

    /// The kind of algorithm, for the assessment.
    #[must_use]
    pub fn class(self) -> Class {
        match self {
            Self::Rsa
            | Self::Dsa
            | Self::Dh
            | Self::ElGamal
            | Self::Ec
            | Self::Ecdsa
            | Self::Ecdh
            | Self::EdDsa
            | Self::Xdh
            | Self::Ecies
            | Self::Sm2
            | Self::Gost3410 => Class::ClassicalPublicKey,
            Self::MlKem | Self::MlDsa | Self::SlhDsa => Class::PostQuantum,
            Self::Lms | Self::Xmss => Class::StatefulHashSignature,
            Self::Kyber
            | Self::Dilithium
            | Self::SphincsPlus
            | Self::Falcon
            | Self::Hqc
            | Self::NtruPrime
            | Self::Ntru
            | Self::FrodoKem
            | Self::ClassicMcEliece
            | Self::Bike => Class::PostQuantumOther,
            Self::Hybrid => Class::Hybrid,
            Self::Aes
            | Self::ChaCha20
            | Self::Salsa20
            | Self::TripleDes
            | Self::Des
            | Self::Rc2
            | Self::Rc4
            | Self::ZipCrypto
            | Self::Blowfish
            | Self::Twofish
            | Self::Camellia
            | Self::Cast5
            | Self::Idea
            | Self::Aria
            | Self::Seed
            | Self::Sm4
            | Self::Serpent
            | Self::Gost28147
            | Self::Magma
            | Self::Kuznyechik
            | Self::Rc5
            | Self::Rc6
            | Self::Cast6
            | Self::DesX
            | Self::Skipjack
            | Self::A51
            | Self::A52
            | Self::Cmea => Class::Symmetric,
            Self::Md2
            | Self::Md4
            | Self::Md5
            | Self::Sha1
            | Self::Sha2
            | Self::Sha3
            | Self::Shake
            | Self::Ripemd
            | Self::Blake2
            | Self::Blake3
            | Self::Sm3
            | Self::Whirlpool
            | Self::Gost3411 => Class::Hash,
            Self::Hmac | Self::Cmac | Self::Gmac | Self::Poly1305 | Self::Umac | Self::SipHash => {
                Class::Mac
            }
            Self::Pbkdf1
            | Self::Pbkdf2
            | Self::Scrypt
            | Self::Argon2
            | Self::BcryptPbkdf
            | Self::Hkdf
            | Self::Pkcs12Kdf
            | Self::EvpBytesToKey
            | Self::OpenPgpS2k
            | Self::JksKeyProtector => Class::Kdf,
            Self::Bcrypt
            | Self::Md5Crypt
            | Self::Sha256Crypt
            | Self::Sha512Crypt
            | Self::Yescrypt
            | Self::DesCrypt => Class::PasswordHash,
            Self::Drbg => Class::Generator,
            Self::Unknown => Class::Unknown,
        }
    }
}

/// How an RSA key is used, when the file states it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum RsaScheme {
    /// RSASSA-PKCS1-v1_5 signatures
    Pkcs1v15Signature,
    /// RSASSA-PSS signatures
    Pss,
    /// Signatures over bytes that the call does not hash (`NONEwithRSA`).
    /// Whether a padding goes around them is not stated.
    NoHash,
    /// RSAES-PKCS1-v1_5 encryption or key transport
    Pkcs1v15Encryption,
    /// RSAES-OAEP encryption or key transport
    Oaep,
    /// The padding of PKCS #1 version 1.5, where nothing says whether it
    /// signs or encrypts (`RSA-PKCS1-1.5`, `CKM_RSA_PKCS`)
    Pkcs1v15,
    /// No padding: the bare operation RSAEP or RSASP1 of RFC 8017, where the
    /// file says so (`RSA/ECB/NoPadding`, `RSA_NO_PADDING`). A padding that
    /// was not read is `None`.
    NoPadding,
}

/// A block-cipher mode of operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[allow(missing_docs)]
pub enum Mode {
    Cbc,
    Ecb,
    Ccm,
    Gcm,
    Cfb,
    Ofb,
    Ctr,
    Xts,
    /// AES key wrap (RFC 3394)
    Kw,
    /// AES key wrap with padding (RFC 5649)
    Kwp,
    Eax,
    Ocb,
    Siv,
    /// CBC with an HMAC beside it (`A128CBC-HS256` of JOSE,
    /// `aes256-cts-hmac-sha1-96` of Kerberos)
    CbcHmac,
    /// CBC of which only the last block is kept, as a code over the message:
    /// CBC-MAC (ISO/IEC 9797-1). It encrypts nothing.
    CbcMac,
    /// CBC with ciphertext stealing (NIST SP 800-38A, Addendum)
    Cts,
    /// CFB that takes one bit at a time
    Cfb1,
    /// CFB that takes eight bits at a time
    Cfb8,
    /// The counter mode of HCTR2, which adds the counter by XOR
    Xctr,
    /// HCTR2, for disks and names of files
    Hctr2,
    /// Format-preserving encryption (NIST SP 800-38G), which is no mode for
    /// data of any kind
    Ff1,
}

impl Mode {
    /// Every mode this tool names.
    pub const ALL: &'static [Mode] = &[
        Self::Cbc,
        Self::Ecb,
        Self::Ccm,
        Self::Gcm,
        Self::Cfb,
        Self::Ofb,
        Self::Ctr,
        Self::Xts,
        Self::Kw,
        Self::Kwp,
        Self::Eax,
        Self::Ocb,
        Self::Siv,
        Self::CbcHmac,
        Self::CbcMac,
    ];

    /// The mode as it appears in an algorithm name.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Cbc => "CBC",
            Self::Ecb => "ECB",
            Self::Ccm => "CCM",
            Self::Gcm => "GCM",
            Self::Cfb => "CFB",
            Self::Ofb => "OFB",
            Self::Ctr => "CTR",
            Self::Xts => "XTS",
            Self::Kw => "KW",
            Self::Kwp => "KWP",
            Self::Eax => "EAX",
            Self::Ocb => "OCB",
            Self::Siv => "SIV",
            Self::CbcHmac => "CBC-HMAC",
            Self::CbcMac => "CBC-MAC",
            Self::Cts => "CTS",
            Self::Cfb1 => "CFB1",
            Self::Cfb8 => "CFB8",
            Self::Xctr => "XCTR",
            Self::Hctr2 => "HCTR2",
            Self::Ff1 => "FF1",
        }
    }

    /// The CycloneDX `mode` value: one of the schema's nine values.
    #[must_use]
    pub fn cdx(self) -> &'static str {
        match self {
            Self::Cbc | Self::CbcHmac | Self::CbcMac | Self::Cts => "cbc",
            Self::Ecb => "ecb",
            Self::Ccm => "ccm",
            Self::Gcm => "gcm",
            Self::Cfb | Self::Cfb1 | Self::Cfb8 => "cfb",
            Self::Ofb => "ofb",
            Self::Ctr => "ctr",
            Self::Xts
            | Self::Kw
            | Self::Kwp
            | Self::Eax
            | Self::Ocb
            | Self::Siv
            | Self::Xctr
            | Self::Hctr2
            | Self::Ff1 => "other",
        }
    }

    /// The mode that this one is a form of: "Three Variants of Ciphertext
    /// Stealing for CBC Mode" (the Addendum to NIST SP 800-38A), and CFB with
    /// a segment of 1 or 8 bits (SP 800-38A, section 6.3).
    #[must_use]
    pub fn form_of(self) -> Option<Self> {
        match self {
            Self::Cts => Some(Self::Cbc),
            Self::Cfb1 | Self::Cfb8 => Some(Self::Cfb),
            _ => None,
        }
    }

    /// The mode CFB with a segment of so many bits, on a cipher with blocks
    /// of `block` bits. `None` for a segment that has no name here.
    #[must_use]
    pub fn cfb_with(segment: u32, block: u32) -> Option<Self> {
        match segment {
            1 => Some(Self::Cfb1),
            8 => Some(Self::Cfb8),
            _ if segment == block => Some(Self::Cfb),
            _ => None,
        }
    }

    /// Whether the mode authenticates the data as well as encrypting it.
    #[must_use]
    pub fn is_authenticated(self) -> bool {
        matches!(
            self,
            Self::Ccm | Self::Gcm | Self::Eax | Self::Ocb | Self::Siv | Self::CbcHmac
        )
    }
}

/// A hash function, as a parameter of another algorithm (the digest of a
/// signature, the function inside an HMAC or a key derivation).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[allow(missing_docs)]
pub enum HashAlg {
    Md2,
    Md4,
    Md5,
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
    Sha512_224,
    Sha512_256,
    Sha3_224,
    Sha3_256,
    Sha3_384,
    Sha3_512,
    Shake128,
    Shake256,
    Ripemd128,
    Ripemd160,
    Ripemd256,
    Ripemd320,
    Sm3,
    Whirlpool,
    Blake2b512,
    Blake2s256,
    /// GOST R 34.11 where the year is not stated
    Gost3411,
    /// GOST R 34.11-94 (RFC 5831)
    Gost3411_94,
    /// GOST R 34.11-2012, another function under the same number (RFC 6986)
    Gost3411_2012,
}

impl HashAlg {
    /// Every hash this tool names.
    pub const ALL: &'static [HashAlg] = &[
        Self::Md2,
        Self::Md4,
        Self::Md5,
        Self::Sha1,
        Self::Sha224,
        Self::Sha256,
        Self::Sha384,
        Self::Sha512,
        Self::Sha512_224,
        Self::Sha512_256,
        Self::Sha3_224,
        Self::Sha3_256,
        Self::Sha3_384,
        Self::Sha3_512,
        Self::Shake128,
        Self::Shake256,
        Self::Ripemd128,
        Self::Ripemd160,
        Self::Ripemd256,
        Self::Ripemd320,
        Self::Sm3,
        Self::Whirlpool,
        Self::Blake2b512,
        Self::Blake2s256,
        Self::Gost3411,
        Self::Gost3411_94,
        Self::Gost3411_2012,
    ];

    /// The name of the hash, in the registry's spelling.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Md2 => "MD2",
            Self::Md4 => "MD4",
            Self::Md5 => "MD5",
            Self::Sha1 => "SHA-1",
            Self::Sha224 => "SHA-224",
            Self::Sha256 => "SHA-256",
            Self::Sha384 => "SHA-384",
            Self::Sha512 => "SHA-512",
            Self::Sha512_224 => "SHA-512/224",
            Self::Sha512_256 => "SHA-512/256",
            Self::Sha3_224 => "SHA3-224",
            Self::Sha3_256 => "SHA3-256",
            Self::Sha3_384 => "SHA3-384",
            Self::Sha3_512 => "SHA3-512",
            Self::Shake128 => "SHAKE128",
            Self::Shake256 => "SHAKE256",
            Self::Ripemd128 => "RIPEMD-128",
            Self::Ripemd160 => "RIPEMD-160",
            Self::Ripemd256 => "RIPEMD-256",
            Self::Ripemd320 => "RIPEMD-320",
            Self::Sm3 => "SM3",
            Self::Whirlpool => "Whirlpool",
            Self::Blake2b512 => "BLAKE2b-512",
            Self::Blake2s256 => "BLAKE2s-256",
            Self::Gost3411 => "GOSTR3411",
            Self::Gost3411_94 => "GOSTR3411-94",
            Self::Gost3411_2012 => "GOSTR3411-2012",
        }
    }

    /// The output length in bits.
    #[must_use]
    pub fn output_bits(self) -> u32 {
        match self {
            Self::Md2 | Self::Md4 | Self::Md5 | Self::Ripemd128 => 128,
            Self::Sha1 | Self::Ripemd160 => 160,
            Self::Sha224 | Self::Sha512_224 | Self::Sha3_224 => 224,
            Self::Sha256
            | Self::Sha512_256
            | Self::Sha3_256
            | Self::Sm3
            | Self::Ripemd256
            | Self::Blake2s256
            | Self::Shake128
            | Self::Gost3411
            | Self::Gost3411_94
            | Self::Gost3411_2012 => 256,
            Self::Ripemd320 => 320,
            Self::Sha384 | Self::Sha3_384 => 384,
            Self::Sha512 | Self::Sha3_512 | Self::Whirlpool | Self::Blake2b512 | Self::Shake256 => {
                512
            }
        }
    }

    /// The hash as an algorithm of its own.
    #[must_use]
    pub fn spec(self) -> AlgorithmSpec {
        let (family, bits, set) = match self {
            Self::Md2 => (Family::Md2, None, None),
            Self::Md4 => (Family::Md4, None, None),
            Self::Md5 => (Family::Md5, None, None),
            Self::Sha1 => (Family::Sha1, None, None),
            Self::Sha224 => (Family::Sha2, Some(224), None),
            Self::Sha256 => (Family::Sha2, Some(256), None),
            Self::Sha384 => (Family::Sha2, Some(384), None),
            Self::Sha512 => (Family::Sha2, Some(512), None),
            Self::Sha512_224 => (Family::Sha2, Some(224), Some("SHA-512/224")),
            Self::Sha512_256 => (Family::Sha2, Some(256), Some("SHA-512/256")),
            Self::Sha3_224 => (Family::Sha3, Some(224), None),
            Self::Sha3_256 => (Family::Sha3, Some(256), None),
            Self::Sha3_384 => (Family::Sha3, Some(384), None),
            Self::Sha3_512 => (Family::Sha3, Some(512), None),
            Self::Shake128 => (Family::Shake, Some(128), None),
            Self::Shake256 => (Family::Shake, Some(256), None),
            Self::Ripemd128 => (Family::Ripemd, Some(128), None),
            Self::Ripemd160 => (Family::Ripemd, Some(160), None),
            Self::Ripemd256 => (Family::Ripemd, Some(256), None),
            Self::Ripemd320 => (Family::Ripemd, Some(320), None),
            Self::Sm3 => (Family::Sm3, None, None),
            Self::Whirlpool => (Family::Whirlpool, None, None),
            Self::Blake2b512 => (Family::Blake2, Some(512), Some("BLAKE2b-512")),
            Self::Blake2s256 => (Family::Blake2, Some(256), Some("BLAKE2s-256")),
            Self::Gost3411 => (Family::Gost3411, None, None),
            Self::Gost3411_94 => (Family::Gost3411, None, Some("GOSTR3411-94")),
            Self::Gost3411_2012 => (Family::Gost3411, None, Some("GOSTR3411-2012")),
        };
        let mut spec = AlgorithmSpec::new(family);
        spec.key_bits = bits;
        spec.parameter_set = set.map(str::to_string);
        spec
    }
}

/// An elliptic curve.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[allow(missing_docs)]
pub enum Curve {
    P192,
    P224,
    P256,
    P384,
    P521,
    Secp256k1,
    BrainpoolP256r1,
    BrainpoolP384r1,
    BrainpoolP512r1,
    BrainpoolP256t1,
    BrainpoolP384t1,
    BrainpoolP512t1,
    Curve25519,
    Curve448,
    Ed25519,
    Ed448,
    Sm2,
    Frp256v1,
}

impl Curve {
    /// The usual name of the curve.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::P192 => "P-192",
            Self::P224 => "P-224",
            Self::P256 => "P-256",
            Self::P384 => "P-384",
            Self::P521 => "P-521",
            Self::Secp256k1 => "secp256k1",
            Self::BrainpoolP256r1 => "brainpoolP256r1",
            Self::BrainpoolP384r1 => "brainpoolP384r1",
            Self::BrainpoolP512r1 => "brainpoolP512r1",
            Self::BrainpoolP256t1 => "brainpoolP256t1",
            Self::BrainpoolP384t1 => "brainpoolP384t1",
            Self::BrainpoolP512t1 => "brainpoolP512t1",
            Self::Curve25519 => "Curve25519",
            Self::Curve448 => "Curve448",
            Self::Ed25519 => "Ed25519",
            Self::Ed448 => "Ed448",
            Self::Sm2 => "SM2",
            Self::Frp256v1 => "FRP256v1",
        }
    }

    /// The curve's name in the CycloneDX registry (`ellipticCurve`).
    #[must_use]
    pub fn registry_name(self) -> &'static str {
        match self {
            Self::P192 => "nist/P-192",
            Self::P224 => "nist/P-224",
            Self::P256 => "nist/P-256",
            Self::P384 => "nist/P-384",
            Self::P521 => "nist/P-521",
            Self::Secp256k1 => "secg/secp256k1",
            Self::BrainpoolP256r1 => "brainpool/brainpoolP256r1",
            Self::BrainpoolP384r1 => "brainpool/brainpoolP384r1",
            Self::BrainpoolP512r1 => "brainpool/brainpoolP512r1",
            Self::BrainpoolP256t1 => "brainpool/brainpoolP256t1",
            Self::BrainpoolP384t1 => "brainpool/brainpoolP384t1",
            Self::BrainpoolP512t1 => "brainpool/brainpoolP512t1",
            Self::Curve25519 => "other/Curve25519",
            Self::Curve448 => "other/Curve448",
            Self::Ed25519 => "other/Ed25519",
            Self::Ed448 => "other/Ed448",
            Self::Sm2 => "oscaa/SM2",
            Self::Frp256v1 => "anssi/FRP256v1",
        }
    }

    /// The size of the curve's field in bits.
    #[must_use]
    pub fn field_bits(self) -> u32 {
        match self {
            Self::P192 => 192,
            Self::P224 => 224,
            Self::P256
            | Self::Secp256k1
            | Self::BrainpoolP256r1
            | Self::BrainpoolP256t1
            | Self::Sm2
            | Self::Frp256v1 => 256,
            Self::Curve25519 | Self::Ed25519 => 255,
            Self::P384 | Self::BrainpoolP384r1 | Self::BrainpoolP384t1 => 384,
            Self::Curve448 | Self::Ed448 => 448,
            Self::BrainpoolP512r1 | Self::BrainpoolP512t1 => 512,
            Self::P521 => 521,
        }
    }

    /// Every curve this tool names.
    pub const ALL: &'static [Curve] = &[
        Self::P192,
        Self::P224,
        Self::P256,
        Self::P384,
        Self::P521,
        Self::Secp256k1,
        Self::BrainpoolP256r1,
        Self::BrainpoolP384r1,
        Self::BrainpoolP512r1,
        Self::BrainpoolP256t1,
        Self::BrainpoolP384t1,
        Self::BrainpoolP512t1,
        Self::Curve25519,
        Self::Curve448,
        Self::Ed25519,
        Self::Ed448,
        Self::Sm2,
        Self::Frp256v1,
    ];
}

/// What a name that is not read as a whole still says for certain: the
/// algorithms that its runs of neighbouring words name (`RSA-CBC-MD5`: RSA
/// and MD5). Empty for every other algorithm.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Pieces {
    /// Every run of words that stand next to each other in the name, that
    /// this tool reads and that lies inside no longer such run, each read as
    /// a whole name is, the longer runs first. Each keeps what is negative in
    /// it against the name: its weaknesses, a status of not approved or
    /// legacy use only, and the class "vulnerable"; nothing better.
    pub named: Vec<AlgorithmSpec>,
    /// For a component that contradicts itself: the reading it is
    /// identified by (its name, else the family of the registry in its
    /// field, else its object identifier). It keeps its weaknesses, a status
    /// of not approved or legacy use only, and the class "vulnerable", and
    /// nothing better. `None` for every other algorithm.
    pub contradicted: Option<Box<AlgorithmSpec>>,
    /// For a component that contradicts itself: the readings of the fields
    /// that name an algorithm (the identifier, the family of the registry)
    /// other than the reading it is identified by (`ECDSA-SHA-1` beside the
    /// identifier of MD5: MD5), and that reading on another curve that a
    /// field states (`ECDSA-P-256` beside the curve `nist/K-163`:
    /// ECDSA on sect163k1). Each keeps its weaknesses and a status of
    /// not approved or legacy use only; its class and its quantum finding
    /// are never taken. Empty for every other algorithm.
    pub fields: Vec<AlgorithmSpec>,
    /// The modes beside a block cipher this tool does not know
    /// (`CAST-256-ECB`: ECB), which keep the weakness of the mode. Empty for
    /// every other name.
    pub modes: Vec<Mode>,
    /// The post-quantum families whose name starts a word of the name that
    /// is not read in full (`FALCONPADDED512`: Falcon). Never a reading: such
    /// a word only shows that the name may combine a post-quantum and a
    /// classical algorithm. Empty for every other name.
    pub post_quantum: Vec<Family>,
}

/// The parameter set of an RSA signature made over the MD5 hash and the SHA-1
/// hash together, the signature of TLS 1.0: RFC 2246, section 7.4.3, lines
/// 2262 to 2283, "case rsa: digitally-signed struct { opaque md5_hash[16];
/// opaque sha_hash[20]; }". Its digest is MD5, the weaker of the two, and
/// SHA-1 is signed as well.
pub const MD5_AND_SHA1: &str = "MD5+SHA-1";

/// The identity of an algorithm.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AlgorithmSpec {
    /// The family
    pub family: Family,
    /// For RSA: how the key is used, when the file states it
    pub rsa_scheme: Option<RsaScheme>,
    /// Key, modulus or output size in bits, when the file states it
    pub key_bits: Option<u32>,
    /// The length of the tag in bits, of a code whose name states it: the 96
    /// of `hmac-sha1-96` (RFC 2104, section 5, and RFC 4253, section 6.4) and
    /// the 64 of `umac-64` (RFC 4418). Of a cipher in GCM or CCM: only a tag
    /// shorter than the usual 128 bits (`ENCR_AES_GCM_8`, `TLS_..._CCM_8`).
    /// It says nothing about the key.
    pub tag_bits: Option<u32>,
    /// The curve, when it is one this tool names
    pub curve: Option<Curve>,
    /// A named parameter set (`ML-KEM-768`, `SLH-DSA-SHA2-128s`,
    /// `LMS_SHA256_M32_H10`, `ffdhe2048`), a named variant
    /// (`ChaCha20-Poly1305`, `Argon2id`), or a curve this tool has no entry
    /// for
    pub parameter_set: Option<String>,
    /// The mode of a block cipher
    pub mode: Option<Mode>,
    /// The digest of a signature, an HMAC or a key derivation
    pub digest: Option<HashAlg>,
    /// Key agreement with a fresh key per exchange (ECDHE, DHE)
    pub ephemeral: bool,
    /// For [`Family::Unknown`] and [`Family::Hybrid`]: what the file said
    pub label: Option<String>,
    /// For [`Family::Unknown`] from a name that is not read as a whole: what
    /// its words still say
    pub pieces: Option<Box<Pieces>>,
}

fn one_beside<T: PartialEq>(first: &Option<T>, second: &Option<T>) -> Beside {
    match (first, second) {
        (Some(first), Some(second)) if first != second => Beside::Other,
        (None, Some(_)) => Beside::More,
        _ => Beside::Same,
    }
}

/// How a second description of one key or of one signature stands to the
/// first one ([`AlgorithmSpec::beside`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Beside {
    /// It says nothing that the first one does not say.
    Same,
    /// It says more, and nothing against the first one.
    More,
    /// It says something else.
    Other,
}

impl AlgorithmSpec {
    /// How another description of the same key, or of the same signature,
    /// stands to this one. A key has a family, a size, a curve and a
    /// parameter set. Its padding and its hash belong to a use of it
    /// (`RSA-2048` in one file, `RSASHA256` in another), so there only an
    /// encryption that this description does not state says more.
    #[must_use]
    pub fn beside(&self, other: &Self, of_a_key: bool) -> Beside {
        // Keys of ECDSA, ECDH and ECIES are the same points on a curve.
        let family = |spec: &Self| match spec.family {
            Family::Ecdsa | Family::Ecdh | Family::Ecies if of_a_key => Family::Ec,
            family => family,
        };
        if family(self) != family(other) || self.label != other.label {
            return Beside::Other;
        }
        let encrypts = |spec: &Self| {
            matches!(
                spec.rsa_scheme,
                Some(RsaScheme::Oaep | RsaScheme::Pkcs1v15Encryption)
            )
        };
        let mut beside = vec![
            one_beside(&self.key_bits, &other.key_bits),
            one_beside(&self.curve, &other.curve),
            one_beside(&self.parameter_set, &other.parameter_set),
        ];
        if of_a_key {
            beside.push(if encrypts(other) && !encrypts(self) {
                Beside::More
            } else {
                Beside::Same
            });
        } else {
            beside.push(one_beside(&self.tag_bits, &other.tag_bits));
            beside.push(one_beside(&self.rsa_scheme, &other.rsa_scheme));
            beside.push(one_beside(&self.digest, &other.digest));
            beside.push(one_beside(&self.mode, &other.mode));
        }
        if beside.contains(&Beside::Other)
            || (self.curve.is_some() && other.curve.is_none() && other.parameter_set.is_some())
            || (other.curve.is_some() && self.curve.is_none() && self.parameter_set.is_some())
        {
            Beside::Other
        } else if beside.contains(&Beside::More) {
            Beside::More
        } else {
            Beside::Same
        }
    }

    /// Take what another description says and this one does not.
    pub fn complete_with(&mut self, other: &Self) {
        self.rsa_scheme = self.rsa_scheme.or(other.rsa_scheme);
        self.key_bits = self.key_bits.or(other.key_bits);
        self.tag_bits = self.tag_bits.or(other.tag_bits);
        self.curve = self.curve.or(other.curve);
        self.parameter_set = self
            .parameter_set
            .take()
            .or_else(|| other.parameter_set.clone());
        self.mode = self.mode.or(other.mode);
        self.digest = self.digest.or(other.digest);
    }

    /// A spec with only the family set.
    #[must_use]
    pub fn new(family: Family) -> Self {
        Self {
            family,
            rsa_scheme: None,
            key_bits: None,
            tag_bits: None,
            curve: None,
            parameter_set: None,
            mode: None,
            digest: None,
            ephemeral: false,
            label: None,
            pieces: None,
        }
    }

    /// An algorithm this tool did not identify, with what the file said (an
    /// object identifier, a name, or a reason).
    #[must_use]
    pub fn unknown(label: impl Into<String>) -> Self {
        let mut spec = Self::new(Family::Unknown);
        spec.label = Some(label.into());
        spec
    }

    /// With a key size in bits.
    #[must_use]
    pub fn bits(mut self, bits: u32) -> Self {
        self.key_bits = Some(bits);
        self
    }

    /// With the length of the tag in bits.
    #[must_use]
    pub fn tag(mut self, bits: u32) -> Self {
        self.tag_bits = Some(bits);
        self
    }

    /// With a key size in bits when one is known.
    #[must_use]
    pub fn maybe_bits(mut self, bits: Option<u32>) -> Self {
        self.key_bits = bits;
        self
    }

    /// With a curve.
    #[must_use]
    pub fn on(mut self, curve: Curve) -> Self {
        self.curve = Some(curve);
        self
    }

    /// With a curve when one is known.
    #[must_use]
    pub fn maybe_on(mut self, curve: Option<Curve>) -> Self {
        self.curve = curve;
        self
    }

    /// With a named parameter set.
    #[must_use]
    pub fn set(mut self, name: impl Into<String>) -> Self {
        self.parameter_set = Some(name.into());
        self
    }

    /// With a mode of operation.
    #[must_use]
    pub fn mode(mut self, mode: Mode) -> Self {
        self.mode = Some(mode);
        self
    }

    /// With a mode of operation when one is known.
    #[must_use]
    pub fn maybe_mode(mut self, mode: Option<Mode>) -> Self {
        self.mode = mode;
        self
    }

    /// With a digest.
    #[must_use]
    pub fn with_digest(mut self, digest: HashAlg) -> Self {
        self.digest = Some(digest);
        self
    }

    /// With a digest when one is known.
    #[must_use]
    pub fn maybe_digest(mut self, digest: Option<HashAlg>) -> Self {
        self.digest = digest;
        self
    }

    /// With an RSA scheme.
    #[must_use]
    pub fn scheme(mut self, scheme: RsaScheme) -> Self {
        self.rsa_scheme = Some(scheme);
        self
    }

    /// With the use that functions beside it state, where its padding leaves
    /// that open (`RSA-PKCS1-1.5` in a call that signs). Where they state
    /// both uses, the encryption is the stricter one.
    #[must_use]
    pub fn used_for(mut self, functions: &[Function]) -> Self {
        if self.rsa_scheme == Some(RsaScheme::Pkcs1v15) {
            for function in functions {
                match function {
                    Function::Encrypt
                    | Function::Decrypt
                    | Function::Encapsulate
                    | Function::Decapsulate => {
                        return self.scheme(RsaScheme::Pkcs1v15Encryption);
                    }
                    Function::Sign | Function::Verify => {
                        self.rsa_scheme = Some(RsaScheme::Pkcs1v15Signature);
                    }
                    _ => {}
                }
            }
        }
        self
    }

    /// Marked as ephemeral key agreement.
    #[must_use]
    pub fn ephemeral(mut self) -> Self {
        self.ephemeral = true;
        self
    }

    /// The kind of algorithm.
    #[must_use]
    pub fn class(&self) -> Class {
        self.family.class()
    }

    /// The name of the algorithm.
    #[must_use]
    pub fn name(&self) -> String {
        let bits = self.key_bits;
        let set = self.parameter_set.as_deref();
        let digest = self.digest.map(HashAlg::name);
        let curve_name: Option<&str> = self.curve.map(Curve::name).or(set);
        let mut out = String::new();
        match self.family {
            Family::Rsa => match self.rsa_scheme {
                // A signature whose padding is not stated: RSA and its hash,
                // then the size (`RSA-SHA-256`). With no hash, RSA and its
                // size.
                None => {
                    out.push_str("RSA");
                    if set == Some(MD5_AND_SHA1) {
                        push_part(&mut out, set);
                    } else {
                        push_part(&mut out, digest);
                    }
                    push_num(&mut out, bits);
                }
                Some(RsaScheme::NoHash) => {
                    out.push_str("NONEwithRSA");
                    push_num(&mut out, bits);
                }
                Some(RsaScheme::Pkcs1v15Signature) => {
                    out.push_str("RSA-PKCS1-1.5");
                    // Signed over MD5 and SHA-1 together: both are named.
                    if set == Some(MD5_AND_SHA1) {
                        push_part(&mut out, set);
                    } else {
                        push_part(&mut out, digest);
                    }
                    push_num(&mut out, bits);
                }
                Some(RsaScheme::Pkcs1v15Encryption | RsaScheme::Pkcs1v15) => {
                    out.push_str("RSA-PKCS1-1.5");
                    push_num(&mut out, bits);
                }
                Some(RsaScheme::NoPadding) => {
                    out.push_str("RSA-NoPadding");
                    push_num(&mut out, bits);
                }

                // A digest is written by its name, the size after it. With
                // no digest, the size stands right after RSA, where no
                // digest can be meant: `RSA-384-PSS`, never `RSA-PSS-384`,
                // which would also read as PSS with SHA-384.
                Some(scheme @ (RsaScheme::Pss | RsaScheme::Oaep)) => {
                    out.push_str("RSA");
                    if digest.is_none() {
                        push_num(&mut out, bits);
                    }
                    out.push_str(if scheme == RsaScheme::Pss {
                        "-PSS"
                    } else {
                        "-OAEP"
                    });
                    if digest.is_some() {
                        push_part(&mut out, digest);
                        push_num(&mut out, bits);
                    }
                }
            },
            Family::Dsa => {
                out.push_str("DSA");
                push_num(&mut out, bits);
                push_part(&mut out, digest);
            }
            Family::Dh => {
                out.push_str(if self.ephemeral { "FFDHE" } else { "FFDH" });
                if let Some(group) = set {
                    push_part(&mut out, Some(group));
                } else {
                    push_num(&mut out, bits);
                }
            }
            Family::ElGamal => {
                out.push_str("ElGamal");
                push_num(&mut out, bits);
            }
            Family::Ec => {
                out.push_str("EC");
                push_part(&mut out, curve_name);
            }
            Family::Ecdsa => {
                out.push_str("ECDSA");
                push_part(&mut out, curve_name);
                push_part(&mut out, digest);
            }
            Family::Ecdh => {
                out.push_str(if self.ephemeral { "ECDHE" } else { "ECDH" });
                push_part(&mut out, curve_name);
            }
            Family::Ecies => {
                out.push_str("ECIES");
                push_part(&mut out, curve_name);
            }
            Family::EdDsa => match self.curve {
                Some(Curve::Ed448) => out.push_str("Ed448"),
                Some(_) => out.push_str("Ed25519"),
                None => out.push_str(set.unwrap_or("EdDSA")),
            },
            Family::Xdh => match self.curve {
                Some(Curve::Curve448) => out.push_str("x448"),
                Some(_) => out.push_str("x25519"),
                None => out.push_str(set.unwrap_or("XDH")),
            },
            Family::Sm2 => out.push_str("SM2"),
            Family::Gost3410 => out.push_str("GOSTR3410"),
            Family::MlKem => out.push_str(set.unwrap_or("ML-KEM")),
            Family::MlDsa | Family::SlhDsa => {
                let bare = if self.family == Family::MlDsa {
                    "ML-DSA"
                } else {
                    "SLH-DSA"
                };
                out.push_str(set.unwrap_or(bare));
                // The pre-hash of HashML-DSA and HashSLH-DSA is part of the
                // name, so that the name reads back to the same algorithm.
                if let (Some(set), Some(digest)) = (set, digest) {
                    if set.starts_with("Hash") {
                        out.push_str("-WITH-");
                        out.push_str(digest);
                    }
                }
            }
            Family::Lms => out.push_str(set.unwrap_or("LMS")),
            Family::Xmss => out.push_str(set.unwrap_or("XMSS")),
            Family::Kyber => out.push_str(set.unwrap_or("Kyber")),
            Family::Dilithium => out.push_str(set.unwrap_or("Dilithium")),
            Family::SphincsPlus => out.push_str(set.unwrap_or("SPHINCS+")),
            Family::Falcon => out.push_str(set.unwrap_or("Falcon")),
            Family::Hqc => out.push_str(set.unwrap_or("HQC")),
            Family::NtruPrime => out.push_str(set.unwrap_or("NTRU Prime")),
            Family::Ntru => out.push_str(set.unwrap_or("NTRU")),
            Family::FrodoKem => out.push_str(set.unwrap_or("FrodoKEM")),
            Family::ClassicMcEliece => out.push_str(set.unwrap_or("Classic McEliece")),
            Family::Bike => out.push_str(set.unwrap_or("BIKE")),
            Family::Hybrid => out.push_str(self.label.as_deref().or(set).unwrap_or("hybrid")),
            Family::Aes => self.cipher_name(&mut out, "AES", true),
            Family::ChaCha20 => out.push_str(set.unwrap_or("ChaCha20")),
            Family::Salsa20 => out.push_str(set.unwrap_or("Salsa20")),
            Family::TripleDes => self.cipher_name(&mut out, "3DES", true),
            // The key of DES has 56 bits (FIPS 46-3). A size is written only
            // where it is another one: the 40 bits of the export versions.
            Family::Des => self.cipher_name(&mut out, "DES", bits != Some(56)),
            Family::Rc2 => self.cipher_name(&mut out, "RC2", true),
            Family::Rc4 => self.cipher_name(&mut out, "RC4", true),
            Family::ZipCrypto => out.push_str("ZipCrypto"),
            Family::Blowfish => self.cipher_name(&mut out, "Blowfish", true),
            Family::Twofish => self.cipher_name(&mut out, "Twofish", true),
            Family::Camellia => self.cipher_name(&mut out, "CAMELLIA", true),
            Family::Cast5 => self.cipher_name(&mut out, "CAST5", true),
            Family::Idea => self.cipher_name(&mut out, "IDEA", false),
            Family::Aria => self.cipher_name(&mut out, "ARIA", true),
            Family::Seed => self.cipher_name(&mut out, "SEED", true),
            Family::Sm4 => self.cipher_name(&mut out, "SM4", false),
            Family::Serpent => self.cipher_name(&mut out, "Serpent", true),
            Family::Gost28147 => self.cipher_name(&mut out, "GOST28147", false),
            Family::Magma => self.cipher_name(&mut out, "Magma", false),
            Family::Kuznyechik => self.cipher_name(&mut out, "Kuznyechik", false),
            Family::Rc5 => self.cipher_name(&mut out, "RC5", true),
            Family::Rc6 => self.cipher_name(&mut out, "RC6", true),
            Family::Cast6 => self.cipher_name(&mut out, "CAST6", true),
            Family::DesX => self.cipher_name(&mut out, "DESX", false),
            Family::Skipjack => self.cipher_name(&mut out, "Skipjack", false),
            Family::A51 => out.push_str("A5/1"),
            Family::A52 => out.push_str("A5/2"),
            Family::Cmea => self.cipher_name(&mut out, "CMEA", false),
            Family::Md2 => out.push_str("MD2"),
            Family::Md4 => out.push_str("MD4"),
            Family::Md5 => out.push_str("MD5"),
            Family::Sha1 => out.push_str("SHA-1"),
            Family::Sha2 => match set {
                Some(name) => out.push_str(name),
                None => {
                    out.push_str("SHA");
                    push_num(&mut out, bits);
                    if bits.is_none() {
                        out.push_str("-2");
                    }
                }
            },
            Family::Sha3 => {
                out.push_str("SHA3");
                push_num(&mut out, bits);
            }
            Family::Shake => {
                out.push_str("SHAKE");
                if let Some(b) = bits {
                    out.push_str(&b.to_string());
                }
            }
            Family::Ripemd => {
                out.push_str("RIPEMD");
                push_num(&mut out, bits);
            }
            Family::Blake2 => out.push_str(set.unwrap_or("BLAKE2")),
            Family::Blake3 => out.push_str("BLAKE3"),
            Family::Sm3 => out.push_str("SM3"),
            Family::Whirlpool => out.push_str("Whirlpool"),
            Family::Gost3411 => out.push_str(set.unwrap_or("GOSTR3411")),
            // The number behind the hash is the length of the tag, in the
            // registry (`HMAC[-{hashAlgorithm}][-{tagLength}]`) and in
            // RFC 2104. The size of a key has no place in the name.
            Family::Hmac => {
                out.push_str("HMAC");
                push_part(&mut out, digest);
                push_num(&mut out, self.tag_bits);
            }
            // With the key size of the cipher under the code, when it is
            // known: AES-128-CMAC and AES-256-CMAC are two algorithms.
            Family::Cmac => {
                out.push_str("CMAC");
                push_part(&mut out, set);
                push_num(&mut out, bits);
            }
            // GMAC is on AES unless the name of another cipher was kept.
            Family::Gmac => {
                out.push_str(set.unwrap_or("AES"));
                push_num(&mut out, bits);
                out.push_str("-GMAC");
            }
            // Poly1305 on its own takes a key for one message. Poly1305-AES
            // makes that key for each message with AES.
            Family::Poly1305 => out.push_str(set.unwrap_or("Poly1305")),
            Family::Umac => {
                out.push_str("UMAC");
                push_num(&mut out, self.tag_bits);
            }
            Family::SipHash => out.push_str(set.unwrap_or("SipHash")),
            Family::Pbkdf1 => {
                out.push_str("PBKDF1");
                push_part(&mut out, digest);
            }
            Family::Pbkdf2 => {
                out.push_str("PBKDF2");
                push_part(&mut out, digest);
            }
            Family::Scrypt => out.push_str("scrypt"),
            Family::Argon2 => out.push_str(set.unwrap_or("Argon2")),
            Family::Bcrypt => out.push_str("bcrypt"),
            Family::BcryptPbkdf => out.push_str("bcrypt-pbkdf"),
            Family::Hkdf => {
                out.push_str("HKDF");
                push_part(&mut out, digest);
            }
            Family::Pkcs12Kdf => {
                out.push_str("PKCS12-KDF");
                push_part(&mut out, digest);
            }
            Family::EvpBytesToKey => {
                out.push_str("EVP_BytesToKey");
                push_part(&mut out, digest);
            }
            Family::OpenPgpS2k => {
                out.push_str("OpenPGP-S2K");
                push_part(&mut out, set);
                push_part(&mut out, digest);
            }
            Family::Md5Crypt => out.push_str("md5crypt"),
            Family::Sha256Crypt => out.push_str("sha256crypt"),
            Family::Sha512Crypt => out.push_str("sha512crypt"),
            Family::Yescrypt => out.push_str("yescrypt"),
            Family::DesCrypt => out.push_str("descrypt"),
            Family::JksKeyProtector => out.push_str("JKS-KeyProtector-SHA-1"),
            Family::Drbg => {
                out.push_str(set.unwrap_or("DRBG"));
                push_part(&mut out, self.curve.map(Curve::name));
                push_part(&mut out, digest);
                if let Some(bits) = self.key_bits {
                    out.push_str("-AES-");
                    out.push_str(&bits.to_string());
                }
            }
            Family::Unknown => {
                out.push_str("Unknown");
                if let Some(label) = self.label.as_deref() {
                    out.push_str(" (");
                    out.push_str(label);
                    out.push(')');
                }
            }
        }
        out
    }

    fn cipher_name(&self, out: &mut String, base: &str, with_bits: bool) {
        out.push_str(base);
        if with_bits {
            push_num(out, self.key_bits);
        }
        if let Some(mode) = self.mode {
            out.push('-');
            out.push_str(mode.name());
            // `AES[-(128|192|256)][-(GCM|CCM)][-{tagLength}]` in the registry
            // of CycloneDX.
            if mode.is_authenticated() {
                push_num(out, self.tag_bits);
            }
        }
        // Two entries with one name are taken for one algorithm, so the hash
        // stands in the name: that of DES over a text and its hash
        // (`DES-CBC-MD5`), that of AES in CBC with an HMAC (RFC 7518, section
        // 5.2), and that of the ciphers of Kerberos (RFC 3962, RFC 8009).
        match (self.family, self.mode) {
            (Family::Des | Family::TripleDes, _) | (Family::Aes, Some(Mode::CbcHmac)) => {
                push_part(out, self.digest.map(HashAlg::name));
            }
            (Family::Aes, Some(Mode::Cts)) if self.digest.is_some() => {
                out.push_str("-HMAC");
                push_part(out, self.digest.map(HashAlg::name));
            }
            _ => {}
        }
    }

    /// The size of the key, where one is stated and the name has no place for
    /// it: that of an HMAC (the number in its name is the length of the tag),
    /// or that of a key on a curve which is not stated (`EC`, 256 bits). It is
    /// written beside the name, and it is part of the identifier.
    #[must_use]
    pub fn size_beside_the_name(&self) -> Option<u32> {
        let bits = self.key_bits?;
        let said = match self.family {
            // The curve gives the size.
            Family::Ec
            | Family::Ecdsa
            | Family::Ecdh
            | Family::Ecies
            | Family::EdDsa
            | Family::Xdh
            | Family::Sm2
            | Family::Gost3410 => self.curve.is_some() || self.parameter_set.is_some(),
            // Ciphers with keys of one size: FIPS 46-3 (DES), X. Lai (IDEA),
            // RFC 8998 (SM4), RFC 5830 (GOST 28147-89), RFC 8891 (Magma),
            // RFC 7801 (Kuznyechik), RFC 8439 (ChaCha20), NIST SP 800-131A
            // Rev. 2, section 2 (SKIPJACK, 80 bits).
            Family::Idea | Family::Sm4 => bits == 128,
            Family::Gost28147 | Family::Magma | Family::Kuznyechik | Family::ChaCha20 => {
                bits == 256
            }
            Family::Skipjack => bits == 80,
            // The size stands in the name, or the group gives it.
            Family::Rsa
            | Family::Dsa
            | Family::Dh
            | Family::ElGamal
            | Family::Aes
            | Family::Des
            | Family::TripleDes
            | Family::Rc2
            | Family::Rc4
            | Family::Rc5
            | Family::Rc6
            | Family::Blowfish
            | Family::Twofish
            | Family::Camellia
            | Family::Cast5
            | Family::Cast6
            | Family::Aria
            | Family::Seed
            | Family::Serpent
            | Family::Cmac
            | Family::Gmac => true,
            // The length of a hash is no key size.
            family => family.class() == Class::Hash,
        };
        (!said).then_some(bits)
    }

    /// A stable identifier of the algorithm, safe to use in a `bom-ref`.
    /// Unlike the name it always tells an RSA signature scheme from an RSA
    /// encryption scheme.
    #[must_use]
    pub fn slug(&self) -> String {
        let mut text = self.name();
        match self.rsa_scheme {
            Some(RsaScheme::Pkcs1v15Signature | RsaScheme::Pss | RsaScheme::NoHash) => {
                text.push_str("-sig")
            }
            Some(RsaScheme::Pkcs1v15Encryption) | Some(RsaScheme::Oaep) => text.push_str("-enc"),
            // RSA with a hash and no stated padding signs.
            None if self.family == Family::Rsa && self.digest.is_some() => text.push_str("-sig"),
            Some(RsaScheme::Pkcs1v15 | RsaScheme::NoPadding) | None => {}
        }
        // A size that the name has no place for: an HMAC with a key of 64
        // bits is not the HMAC of a place that states no size.
        if let Some(bits) = self.size_beside_the_name() {
            text.push_str(&format!("-key-{bits}"));
        }
        let mut out = String::with_capacity(text.len());
        let mut last_dash = true;
        for c in text.chars() {
            let c = c.to_ascii_lowercase();
            if c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '+' {
                out.push(c);
                last_dash = false;
            } else if !last_dash {
                out.push('-');
                last_dash = true;
            }
        }
        while out.ends_with('-') {
            out.pop();
        }
        if out.is_empty() {
            out.push_str("unnamed");
        }
        out
    }

    /// The functions this algorithm implements, by its primitive
    /// ([`Primitive::functions`]). A combination of a classical and a
    /// post-quantum algorithm is "a new candidate for the same primitive"
    /// (the schema of CycloneDX on `combiner`): the post-quantum part in its
    /// name tells which one that is.
    #[must_use]
    pub fn functions(&self) -> &'static [Function] {
        const KEMS: &[&str] = &[
            "mlkem", "kyber", "frodo", "mceliece", "hqc", "bike", "ntru", "xwing",
        ];
        const SIGNATURES: &[&str] = &["mldsa", "dilithium", "slhdsa", "sphincs", "falcon", "fndsa"];
        let primitive = self.primitive();
        if primitive != Primitive::Combiner {
            return primitive.functions();
        }
        let label = self.label.as_deref().or(self.parameter_set.as_deref());
        let label = label
            .unwrap_or_default()
            .to_ascii_lowercase()
            .replace(['-', '_', ' '], "");
        let names = |words: &[&str]| words.iter().any(|word| label.contains(word));
        match (names(KEMS), names(SIGNATURES)) {
            (true, false) => Primitive::Kem.functions(),
            (false, true) => Primitive::Signature.functions(),
            _ => &[],
        }
    }

    /// The primitive, as far as the spec states it.
    #[must_use]
    pub fn primitive(&self) -> Primitive {
        match self.family {
            Family::Rsa => match self.rsa_scheme {
                Some(RsaScheme::Pkcs1v15Signature | RsaScheme::Pss | RsaScheme::NoHash) => {
                    Primitive::Signature
                }
                Some(RsaScheme::Pkcs1v15Encryption) | Some(RsaScheme::Oaep) => Primitive::Pke,
                // RSA with a hash and no stated padding signs.
                None if self.digest.is_some() => Primitive::Signature,
                Some(RsaScheme::Pkcs1v15 | RsaScheme::NoPadding) | None => Primitive::Unknown,
            },
            Family::Ec => Primitive::Unknown,
            Family::Dsa
            | Family::Ecdsa
            | Family::EdDsa
            | Family::Gost3410
            | Family::MlDsa
            | Family::SlhDsa
            | Family::Lms
            | Family::Xmss
            | Family::Dilithium
            | Family::SphincsPlus
            | Family::Falcon => Primitive::Signature,
            Family::Dh | Family::Ecdh | Family::Xdh => Primitive::KeyAgree,
            Family::ElGamal | Family::Ecies => Primitive::Pke,
            Family::Sm2 => Primitive::Unknown,
            Family::MlKem
            | Family::Kyber
            | Family::Hqc
            | Family::NtruPrime
            | Family::Ntru
            | Family::FrodoKem
            | Family::ClassicMcEliece
            | Family::Bike => Primitive::Kem,
            Family::Hybrid => Primitive::Combiner,
            Family::Aes
            | Family::TripleDes
            | Family::Des
            | Family::Rc2
            | Family::Blowfish
            | Family::Twofish
            | Family::Camellia
            | Family::Cast5
            | Family::Idea
            | Family::Aria
            | Family::Seed
            | Family::Sm4
            | Family::Serpent
            | Family::Gost28147
            | Family::Magma
            | Family::Kuznyechik
            | Family::Rc5
            | Family::Rc6
            | Family::Cast6
            | Family::DesX
            | Family::Skipjack
            | Family::Cmea => match self.mode {
                Some(Mode::Kw) | Some(Mode::Kwp) => Primitive::KeyWrap,
                Some(Mode::CbcMac) => Primitive::Mac,
                Some(mode) if mode.is_authenticated() => Primitive::Ae,
                _ => Primitive::BlockCipher,
            },
            Family::ChaCha20 | Family::Salsa20 => {
                if self
                    .parameter_set
                    .as_deref()
                    .is_some_and(|s| s.contains("Poly1305"))
                {
                    Primitive::Ae
                } else {
                    Primitive::StreamCipher
                }
            }
            Family::Rc4 | Family::ZipCrypto | Family::A51 | Family::A52 => Primitive::StreamCipher,
            Family::Md2
            | Family::Md4
            | Family::Md5
            | Family::Sha1
            | Family::Sha2
            | Family::Sha3
            | Family::Ripemd
            | Family::Blake2
            | Family::Blake3
            | Family::Sm3
            | Family::Whirlpool
            | Family::Gost3411 => Primitive::Hash,
            Family::Shake => Primitive::Xof,
            Family::Hmac
            | Family::Cmac
            | Family::Gmac
            | Family::Poly1305
            | Family::Umac
            | Family::SipHash => Primitive::Mac,
            Family::Pbkdf1
            | Family::Pbkdf2
            | Family::Scrypt
            | Family::Argon2
            | Family::Bcrypt
            | Family::BcryptPbkdf
            | Family::Hkdf
            | Family::Pkcs12Kdf
            | Family::EvpBytesToKey
            | Family::OpenPgpS2k
            | Family::Md5Crypt
            | Family::Sha256Crypt
            | Family::Sha512Crypt
            | Family::Yescrypt
            | Family::DesCrypt
            | Family::JksKeyProtector => Primitive::Kdf,
            Family::Drbg => Primitive::Drbg,
            Family::Unknown => Primitive::Unknown,
        }
    }
}

impl fmt::Display for AlgorithmSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.name())
    }
}

fn push_part(out: &mut String, part: Option<&str>) {
    if let Some(p) = part {
        out.push('-');
        out.push_str(p);
    }
}

fn push_num(out: &mut String, n: Option<u32>) {
    if let Some(n) = n {
        out.push('-');
        out.push_str(&n.to_string());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every primitive, with the functions that the schema of CycloneDX has
    /// words for.
    #[test]
    fn the_lists_of_modes_hashes_and_curves_are_whole_and_in_order() {
        let whole = |places: Vec<usize>, last: usize| {
            assert_eq!(places, (0..=last).collect::<Vec<usize>>());
        };
        let modes = Mode::ALL.iter().map(|m| *m as usize).collect();
        whole(modes, Mode::CbcMac as usize);
        let hashes = HashAlg::ALL.iter().map(|h| *h as usize).collect();
        whole(hashes, HashAlg::Gost3411_2012 as usize);
        let curves = Curve::ALL.iter().map(|c| *c as usize).collect();
        whole(curves, Curve::Frp256v1 as usize);
    }

    #[test]
    fn the_hash_beside_a_cipher_stands_in_its_name() {
        let of = |family, mode, digest| {
            AlgorithmSpec::new(family)
                .mode(mode)
                .with_digest(digest)
                .name()
        };
        assert_eq!(of(Family::Des, Mode::Cbc, HashAlg::Md5), "DES-CBC-MD5");
        assert_eq!(
            of(Family::TripleDes, Mode::Cbc, HashAlg::Md5),
            "3DES-CBC-MD5"
        );
        assert_eq!(
            of(Family::Aes, Mode::CbcHmac, HashAlg::Sha256),
            "AES-CBC-HMAC-SHA-256"
        );
    }

    /// Two entries with one name are taken for one algorithm, and a name
    /// without the hash says that it was not read.
    #[test]
    fn cbc_with_an_hmac_of_another_hash_is_an_algorithm_of_its_own() {
        for (bits, mode, digest, name) in [
            (
                128,
                Mode::CbcHmac,
                Some(HashAlg::Sha256),
                "AES-128-CBC-HMAC-SHA-256",
            ),
            (
                192,
                Mode::CbcHmac,
                Some(HashAlg::Sha384),
                "AES-192-CBC-HMAC-SHA-384",
            ),
            (
                256,
                Mode::CbcHmac,
                Some(HashAlg::Sha512),
                "AES-256-CBC-HMAC-SHA-512",
            ),
            (
                128,
                Mode::CbcHmac,
                Some(HashAlg::Sha1),
                "AES-128-CBC-HMAC-SHA-1",
            ),
            (
                256,
                Mode::CbcHmac,
                Some(HashAlg::Sha256),
                "AES-256-CBC-HMAC-SHA-256",
            ),
            (256, Mode::CbcHmac, None, "AES-256-CBC-HMAC"),
            (
                256,
                Mode::Cts,
                Some(HashAlg::Sha1),
                "AES-256-CTS-HMAC-SHA-1",
            ),
            (256, Mode::Cts, None, "AES-256-CTS"),
        ] {
            let mut spec = AlgorithmSpec::new(Family::Aes).bits(bits).mode(mode);
            spec.digest = digest;
            assert_eq!(spec.name(), name);
            assert_eq!(spec.slug(), name.to_ascii_lowercase());
        }
    }

    #[test]
    fn each_primitive_names_its_functions() {
        let functions = |list: &[Function]| {
            let words: Vec<&str> = list.iter().map(|function| function.as_str()).collect();
            words.join(" ")
        };
        for (primitive, want) in [
            (Primitive::Drbg, "generate"),
            (Primitive::Mac, "tag"),
            (Primitive::BlockCipher, "encrypt decrypt"),
            (Primitive::StreamCipher, "encrypt decrypt"),
            (Primitive::Signature, "sign verify"),
            (Primitive::Hash, "digest"),
            (Primitive::Pke, "encrypt decrypt"),
            (Primitive::Xof, "digest"),
            (Primitive::Kdf, "keyderive"),
            (Primitive::KeyAgree, "keyderive"),
            (Primitive::Kem, "encapsulate decapsulate"),
            (Primitive::Ae, "encrypt decrypt tag"),
            (Primitive::Combiner, ""),
            (Primitive::KeyWrap, "encrypt decrypt"),
            (Primitive::Other, ""),
            (Primitive::Unknown, ""),
        ] {
            assert_eq!(functions(primitive.functions()), want, "{primitive:?}");
        }
        // A family with a known primitive has them, whatever it is.
        for family in Family::ALL {
            let spec = AlgorithmSpec::new(*family);
            let known = !matches!(
                spec.primitive(),
                Primitive::Unknown | Primitive::Other | Primitive::Combiner
            );
            assert_eq!(!spec.functions().is_empty(), known, "{family:?}");
        }
        // A combination does what its post-quantum part does.
        for (label, want) in [
            ("X25519MLKEM768", "encapsulate decapsulate"),
            ("sntrup761x25519-sha512", "encapsulate decapsulate"),
            ("X25519Kyber768Draft00", "encapsulate decapsulate"),
            ("ML-DSA-65+Ed25519", "sign verify"),
            ("id-MLDSA44-RSA2048-PSS-SHA256", "sign verify"),
            ("ML-KEM-768+ML-DSA-65", ""),
            ("a combination", ""),
        ] {
            let mut spec = AlgorithmSpec::new(Family::Hybrid);
            spec.label = Some(label.to_string());
            assert_eq!(functions(spec.functions()), want, "{label}");
        }
    }

    #[test]
    fn an_rsa_signature_whose_padding_is_not_stated_is_named_by_rsa_and_its_hash() {
        let unstated = |digest| {
            let mut spec = AlgorithmSpec::new(Family::Rsa);
            spec.digest = Some(digest);
            spec
        };
        assert_eq!(unstated(HashAlg::Sha256).name(), "RSA-SHA-256");
        assert_eq!(unstated(HashAlg::Sha1).bits(2048).name(), "RSA-SHA-1-2048");
        let mut pair = unstated(HashAlg::Md5);
        pair.parameter_set = Some(MD5_AND_SHA1.to_string());
        assert_eq!(pair.name(), "RSA-MD5+SHA-1");
        // It signs, and says no padding.
        assert_eq!(unstated(HashAlg::Sha256).primitive(), Primitive::Signature);
        assert_eq!(unstated(HashAlg::Sha256).slug(), "rsa-sha-256-sig");
        assert!(!unstated(HashAlg::Sha256).name().contains("PKCS1"));
        // With no hash it is RSA of unstated use, as before.
        let bare = AlgorithmSpec::new(Family::Rsa).bits(2048);
        assert_eq!(bare.name(), "RSA-2048");
        assert_eq!(bare.primitive(), Primitive::Unknown);
        assert_eq!(bare.slug(), "rsa-2048");
    }

    #[test]
    fn names_follow_the_registry_patterns() {
        let cases: Vec<(AlgorithmSpec, &str)> = vec![
            (AlgorithmSpec::new(Family::Rsa).bits(2048), "RSA-2048"),
            (
                AlgorithmSpec::new(Family::Rsa)
                    .bits(2048)
                    .scheme(RsaScheme::Pkcs1v15Signature)
                    .with_digest(HashAlg::Sha256),
                "RSA-PKCS1-1.5-SHA-256-2048",
            ),
            (
                AlgorithmSpec::new(Family::Rsa)
                    .scheme(RsaScheme::Pss)
                    .with_digest(HashAlg::Sha384),
                "RSA-PSS-SHA-384",
            ),
            (
                AlgorithmSpec::new(Family::Rsa)
                    .bits(4096)
                    .scheme(RsaScheme::Oaep)
                    .with_digest(HashAlg::Sha1),
                "RSA-OAEP-SHA-1-4096",
            ),
            (
                AlgorithmSpec::new(Family::Ecdsa)
                    .on(Curve::P256)
                    .with_digest(HashAlg::Sha256),
                "ECDSA-P-256-SHA-256",
            ),
            (
                AlgorithmSpec::new(Family::Ecdh).on(Curve::P384),
                "ECDH-P-384",
            ),
            (
                AlgorithmSpec::new(Family::Ecdh).on(Curve::P256).ephemeral(),
                "ECDHE-P-256",
            ),
            (
                AlgorithmSpec::new(Family::EdDsa).on(Curve::Ed25519),
                "Ed25519",
            ),
            (AlgorithmSpec::new(Family::EdDsa).on(Curve::Ed448), "Ed448"),
            (
                AlgorithmSpec::new(Family::Xdh).on(Curve::Curve25519),
                "x25519",
            ),
            (AlgorithmSpec::new(Family::Xdh).on(Curve::Curve448), "x448"),
            (AlgorithmSpec::new(Family::Dh).bits(2048), "FFDH-2048"),
            (
                AlgorithmSpec::new(Family::Dh).set("ffdhe3072").ephemeral(),
                "FFDHE-ffdhe3072",
            ),
            (
                AlgorithmSpec::new(Family::Dsa)
                    .bits(1024)
                    .with_digest(HashAlg::Sha1),
                "DSA-1024-SHA-1",
            ),
            (
                AlgorithmSpec::new(Family::Aes).bits(256).mode(Mode::Gcm),
                "AES-256-GCM",
            ),
            (AlgorithmSpec::new(Family::Aes).bits(128), "AES-128"),
            (
                AlgorithmSpec::new(Family::Aes).bits(256).mode(Mode::Kw),
                "AES-256-KW",
            ),
            (
                AlgorithmSpec::new(Family::TripleDes).mode(Mode::Cbc),
                "3DES-CBC",
            ),
            (AlgorithmSpec::new(Family::Des).mode(Mode::Cbc), "DES-CBC"),
            (
                AlgorithmSpec::new(Family::Rc2).bits(40).mode(Mode::Cbc),
                "RC2-40-CBC",
            ),
            (AlgorithmSpec::new(Family::Rc4).bits(128), "RC4-128"),
            (
                AlgorithmSpec::new(Family::ChaCha20).set("ChaCha20-Poly1305"),
                "ChaCha20-Poly1305",
            ),
            (
                AlgorithmSpec::new(Family::MlKem).set("ML-KEM-768"),
                "ML-KEM-768",
            ),
            (
                AlgorithmSpec::new(Family::MlDsa).set("ML-DSA-65"),
                "ML-DSA-65",
            ),
            (
                AlgorithmSpec::new(Family::SlhDsa).set("SLH-DSA-SHA2-128s"),
                "SLH-DSA-SHA2-128s",
            ),
            (HashAlg::Sha256.spec(), "SHA-256"),
            (HashAlg::Sha1.spec(), "SHA-1"),
            (HashAlg::Sha3_384.spec(), "SHA3-384"),
            (HashAlg::Shake256.spec(), "SHAKE256"),
            (HashAlg::Sha512_256.spec(), "SHA-512/256"),
            (HashAlg::Md5.spec(), "MD5"),
            (
                AlgorithmSpec::new(Family::Hmac).with_digest(HashAlg::Sha256),
                "HMAC-SHA-256",
            ),
            (
                AlgorithmSpec::new(Family::Pbkdf2).with_digest(HashAlg::Sha256),
                "PBKDF2-SHA-256",
            ),
            (AlgorithmSpec::new(Family::Scrypt), "scrypt"),
            (
                AlgorithmSpec::new(Family::Argon2).set("Argon2id"),
                "Argon2id",
            ),
            (AlgorithmSpec::unknown("1.2.3.4"), "Unknown (1.2.3.4)"),
        ];
        for (spec, want) in cases {
            assert_eq!(spec.name(), want);
        }
    }

    #[test]
    fn two_sizes_of_one_algorithm_are_two_entries() {
        // A size that is stated is in the name, beside the name, or it is the
        // only one that the cipher has: no entry gives the size of one place
        // to another.
        let only = |family: Family| match family {
            Family::Des => Some(56),
            Family::Idea | Family::Sm4 => Some(128),
            Family::Skipjack => Some(80),
            Family::Gost28147 | Family::Magma | Family::Kuznyechik | Family::ChaCha20 => Some(256),
            _ => None,
        };
        for family in Family::ALL {
            // A hash has a length of its own, and no key.
            if family.class() == Class::Hash {
                continue;
            }
            let open = AlgorithmSpec::new(*family);
            let mut seen = std::collections::BTreeMap::new();
            seen.insert(open.slug(), None);
            for bits in [40, 56, 64, 80, 96, 104, 128, 168, 192, 256, 512, 1024, 2048] {
                let sized = open.clone().bits(bits);
                if only(*family) == Some(bits) {
                    assert_eq!(sized.slug(), open.slug(), "{family:?} {bits}");
                    continue;
                }
                let before = seen.insert(sized.slug(), Some(bits));
                assert_eq!(before, None, "{family:?} {bits}: {}", sized.slug());
            }
        }
        // The size of the key of an HMAC is not written like a tag.
        let hmac = AlgorithmSpec::new(Family::Hmac).with_digest(HashAlg::Sha256);
        assert_eq!(hmac.clone().tag(64).slug(), "hmac-sha-256-64");
        assert_eq!(hmac.clone().bits(64).slug(), "hmac-sha-256-key-64");
        assert_eq!(hmac.clone().bits(64).name(), "HMAC-SHA-256");
        assert_eq!(hmac.bits(256).slug(), "hmac-sha-256-key-256");
        // DES keeps its identifier; only the versions for export have one of
        // their own.
        let des = AlgorithmSpec::new(Family::Des).mode(Mode::Cbc);
        assert_eq!(des.slug(), "des-cbc");
        assert_eq!(des.clone().bits(56).slug(), "des-cbc");
        assert_eq!(des.bits(40).name(), "DES-40-CBC");
        // On a curve the size says nothing more.
        let on_a_curve = AlgorithmSpec::new(Family::Ec).on(Curve::P256);
        assert_eq!(on_a_curve.clone().bits(256).slug(), on_a_curve.slug());
    }

    #[test]
    fn a_short_tag_of_a_cipher_is_part_of_its_name_and_identifier() {
        let full = AlgorithmSpec::new(Family::Aes).bits(256).mode(Mode::Gcm);
        let short = full.clone().tag(96);
        assert_eq!(
            (full.name(), full.slug()),
            ("AES-256-GCM".into(), "aes-256-gcm".into())
        );
        assert_eq!(
            (short.name(), short.slug()),
            ("AES-256-GCM-96".into(), "aes-256-gcm-96".into())
        );
    }

    #[test]
    fn slug_separates_rsa_signature_from_rsa_encryption() {
        let sig = AlgorithmSpec::new(Family::Rsa)
            .bits(2048)
            .scheme(RsaScheme::Pkcs1v15Signature);
        let enc = AlgorithmSpec::new(Family::Rsa)
            .bits(2048)
            .scheme(RsaScheme::Pkcs1v15Encryption);
        assert_eq!(sig.name(), enc.name());
        assert_ne!(sig.slug(), enc.slug());
        assert_eq!(sig.slug(), "rsa-pkcs1-1.5-2048-sig");
        assert_eq!(enc.slug(), "rsa-pkcs1-1.5-2048-enc");
        // Neither is said where neither is stated.
        let open = AlgorithmSpec::new(Family::Rsa)
            .bits(2048)
            .scheme(RsaScheme::Pkcs1v15);
        assert_eq!(open.name(), sig.name());
        assert_eq!(open.slug(), "rsa-pkcs1-1.5-2048");
        assert_eq!(open.primitive(), Primitive::Unknown);
        // The functions beside it state it, and only where it is open.
        for (functions, scheme) in [
            (vec![], RsaScheme::Pkcs1v15),
            (vec![Function::Keygen, Function::Other], RsaScheme::Pkcs1v15),
            (vec![Function::Verify], RsaScheme::Pkcs1v15Signature),
            (vec![Function::Decrypt], RsaScheme::Pkcs1v15Encryption),
            (
                vec![Function::Sign, Function::Encapsulate],
                RsaScheme::Pkcs1v15Encryption,
            ),
            (
                vec![Function::Encrypt, Function::Sign],
                RsaScheme::Pkcs1v15Encryption,
            ),
        ] {
            assert_eq!(
                open.clone().used_for(&functions).rsa_scheme,
                Some(scheme),
                "{functions:?}"
            );
            assert_eq!(sig.clone().used_for(&functions), sig);
        }
    }

    #[test]
    fn slug_has_only_safe_characters() {
        let spec = AlgorithmSpec::unknown("weird / name: (x) \u{e9}");
        let slug = spec.slug();
        assert!(slug
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_' | '+')));
        assert!(!slug.starts_with('-') && !slug.ends_with('-'));
    }

    #[test]
    fn primitive_is_unknown_for_a_key_whose_use_is_not_stated() {
        assert_eq!(
            AlgorithmSpec::new(Family::Rsa).bits(2048).primitive(),
            Primitive::Unknown
        );
        assert_eq!(
            AlgorithmSpec::new(Family::Ec).on(Curve::P256).primitive(),
            Primitive::Unknown
        );
        assert_eq!(
            AlgorithmSpec::new(Family::Aes)
                .bits(256)
                .mode(Mode::Gcm)
                .primitive(),
            Primitive::Ae
        );
        assert_eq!(
            AlgorithmSpec::new(Family::Aes)
                .bits(256)
                .mode(Mode::Kw)
                .primitive(),
            Primitive::KeyWrap
        );
        assert_eq!(
            AlgorithmSpec::new(Family::Aes)
                .bits(256)
                .mode(Mode::Cbc)
                .primitive(),
            Primitive::BlockCipher
        );
    }

    #[test]
    fn two_descriptions_of_one_key_agree_unless_they_say_different_things() {
        let rsa = |bits: u32| AlgorithmSpec::new(Family::Rsa).bits(bits);
        let signs = rsa(2048)
            .scheme(RsaScheme::Pkcs1v15Signature)
            .with_digest(HashAlg::Sha256);
        let on = |family| AlgorithmSpec::new(family).on(Curve::P256);
        let bare = AlgorithmSpec::new(Family::Rsa);
        for (first, second, of_a_key, of_a_signature) in [
            (rsa(2048), rsa(2048), Beside::Same, Beside::Same),
            // A use of the key says nothing new about the key.
            (rsa(2048), signs.clone(), Beside::Same, Beside::More),
            (signs.clone(), rsa(2048), Beside::Same, Beside::Same),
            // Except that it encrypts.
            (
                rsa(2048),
                rsa(2048).scheme(RsaScheme::Oaep),
                Beside::More,
                Beside::More,
            ),
            (bare.clone(), rsa(1024), Beside::More, Beside::More),
            (rsa(1024), bare, Beside::Same, Beside::Same),
            (rsa(1024), rsa(2048), Beside::Other, Beside::Other),
            (
                signs.clone(),
                signs.clone().with_digest(HashAlg::Sha1),
                Beside::Same,
                Beside::Other,
            ),
            (
                on(Family::Ec),
                on(Family::Ecdsa),
                Beside::Same,
                Beside::Other,
            ),
            (
                on(Family::Ecdh),
                on(Family::Ecdsa),
                Beside::Same,
                Beside::Other,
            ),
            (
                on(Family::Ec),
                AlgorithmSpec::new(Family::Ec).on(Curve::P384),
                Beside::Other,
                Beside::Other,
            ),
            // A curve by its entry, and another one by its name.
            (
                on(Family::Ec),
                AlgorithmSpec::new(Family::Ec).set("GC256A"),
                Beside::Other,
                Beside::Other,
            ),
            (
                AlgorithmSpec::unknown("one"),
                AlgorithmSpec::unknown("two"),
                Beside::Other,
                Beside::Other,
            ),
            (
                AlgorithmSpec::new(Family::MlDsa).set("ML-DSA-65"),
                rsa(2048),
                Beside::Other,
                Beside::Other,
            ),
        ] {
            let names = (first.name(), second.name());
            assert_eq!(first.beside(&second, true), of_a_key, "key: {names:?}");
            assert_eq!(
                first.beside(&second, false),
                of_a_signature,
                "signature: {names:?}"
            );
        }
        let mut held = AlgorithmSpec::new(Family::Rsa);
        held.complete_with(&signs);
        assert_eq!(held, signs);
        held.complete_with(&rsa(1024));
        assert_eq!(held, signs);
    }
}
