//! What programs in C and C++ say beside the functions of the tables: sizes
//! and curves behind the name of a key, the padding of RSA, the algorithms of
//! the Linux kernel by their names, and the libraries that take a name as a
//! text or as a type: Botan and Crypto++.
//!
//! Sources, read on 22 December 2026:
//!
//! * OpenSSL 3.5, `EVP_PKEY_keygen(3)`, `RSA_generate_key(3)`,
//!   `EVP_PKEY_CTX_ctrl(3)`, `EVP_RAND(3)`
//! * Linux, "User Space Interface" (docs.kernel.org/crypto), the headers
//!   `crypto/*.h` of the kernel and `linux/crypto.h` of 4.19 for the calls;
//!   for the names `crypto/testmgr.c` of 6.6 and of the newest state, which
//!   has a test for each, `crypto/drbg.c` of 6.6, `crypto/wp512.c`,
//!   `crypto/mldsa.c` and `crypto/krb5enc.c`, and what a kernel 7.3 lists in
//!   `/proc/crypto` and in the aliases of its modules
//! * Botan 3, the handbook (`doc/api_ref`), "Algorithm specification name" of
//!   each algorithm, and the headers of the classes
//! * Crypto++, `modes.h`, `gcm.h`, `ccm.h`, `eax.h`, `xts.h`, `hmac.h`,
//!   `cmac.h`, `hkdf.h`, `pwdbased.h`, `des.h`, `sha.h`, `sha3.h`, `rsa.h`
//!   and `eccrypto.h`

use std::ops::Range;

use super::split::Kind;
use super::{number, said, Code, Outcome, Value};
use crate::knowledge::names;
use crate::model::{AlgorithmSpec, Class, Family, Function, HashAlg, Mode, RsaScheme};

/// The functions that this module reads itself.
pub(super) const NAMES: &[&str] = &[
    "EVP_PKEY_Q_keygen",
    "EVP_RSA_gen",
    "EVP_EC_gen",
    "EVP_RAND_fetch",
    "BCryptDeriveKeyPBKDF2",
    "EVP_PKEY_CTX_set_rsa_padding",
    "EVP_PKEY_CTX_set_rsa_oaep_md_name",
    "EVP_PKEY_CTX_set_group_name",
    "EVP_ASYM_CIPHER_fetch",
    "EVP_DigestSignInit_ex",
    "EVP_DigestVerifyInit_ex",
    "EVP_Q_mac",
    "RSA_public_encrypt",
    "RSA_private_decrypt",
    "RSA_private_encrypt",
    "RSA_public_decrypt",
    "crypto_alloc_ablkcipher",
    "crypto_alloc_aead",
    "crypto_alloc_ahash",
    "crypto_alloc_akcipher",
    "crypto_alloc_blkcipher",
    "crypto_alloc_cipher",
    "crypto_alloc_hash",
    "crypto_alloc_kpp",
    "crypto_alloc_lskcipher",
    "crypto_alloc_rng",
    "crypto_alloc_shash",
    "crypto_alloc_sig",
    "crypto_alloc_skcipher",
    "crypto_alloc_sync_aead",
    "crypto_alloc_sync_skcipher",
];

/// The templates of the kernel that are a mode of a block cipher.
const MODES: &[&str] = &[
    "ecb", "cbc", "ctr", "cfb", "ofb", "xts", "lrw", "gcm", "ccm", "pcbc", "kw", "xctr", "hctr2",
];

/// The templates that go around another algorithm and add none.
const AROUND: &[&str] = &[
    "cryptd", "echainiv", "p1363", "pcrypt", "rfc3686", "rfc4106", "rfc4309", "seqiv", "x962",
];

/// The names of the kernel for what is no cryptography, or does nothing, and
/// for its own choice of a generator.
const NOTHING: &[&str] = &[
    "842",
    "cipher_null",
    "compress_null",
    "crc32",
    "crc32c",
    "crc64-rocksoft",
    "crct10dif",
    "deflate",
    "digest_null",
    "jitterentropy_rng",
    "lz4",
    "lz4hc",
    "lzo",
    "lzo-rle",
    "stdrng",
    "xxhash64",
    "zlib-deflate",
    "zstd",
];

/// The algorithms of the kernel that go without a template.
const PLAIN: &[(&str, &str)] = &[
    ("aes", "AES"),
    ("arc4", "RC4"),
    ("aria", "ARIA"),
    ("blowfish", "Blowfish"),
    ("camellia", "Camellia"),
    ("cast5", "CAST5"),
    ("cast6", "CAST6"),
    ("chacha20", "ChaCha20"),
    ("curve25519", "X25519"),
    ("des", "DES"),
    ("des3_ede", "3DES"),
    ("dh", "DH"),
    ("ecdh", "ECDH"),
    ("ecdh-nist-p192", "ECDH-P-192"),
    ("ecdh-nist-p256", "ECDH-P-256"),
    ("ecdh-nist-p384", "ECDH-P-384"),
    ("ecdsa-nist-p192", "ECDSA-P-192"),
    ("ecdsa-nist-p256", "ECDSA-P-256"),
    ("ecdsa-nist-p384", "ECDSA-P-384"),
    ("ecdsa-nist-p521", "ECDSA-P-521"),
    // `crypto/ecrdsa.c`: "Elliptic Curve (Russian) Digital Signature
    // Algorithm", GOST R 34.10-2012.
    ("ecrdsa", "GOSTR3410"),
    ("md4", "MD4"),
    ("md5", "MD5"),
    ("mldsa44", "ML-DSA-44"),
    ("mldsa65", "ML-DSA-65"),
    ("mldsa87", "ML-DSA-87"),
    // AES with a key that only the crypto processor of an IBM Z can open
    // (`arch/s390/crypto/paes_s390.c`: "with protected keys").
    ("paes", "AES"),
    ("poly1305", "Poly1305"),
    ("rmd160", "RIPEMD-160"),
    ("rsa", "RSA"),
    ("seed", "SEED"),
    ("serpent", "Serpent"),
    ("sha1", "SHA-1"),
    ("sha224", "SHA-224"),
    ("sha256", "SHA-256"),
    ("sha384", "SHA-384"),
    ("sha512", "SHA-512"),
    ("sha3-224", "SHA3-224"),
    ("sha3-256", "SHA3-256"),
    ("sha3-384", "SHA3-384"),
    ("sha3-512", "SHA3-512"),
    ("sm2", "SM2"),
    ("sm3", "SM3"),
    ("sm4", "SM4"),
    // `crypto/streebog_generic.c`: "as specified by GOST R 34.11-2012". This tool has
    // one name for both of its sizes.
    ("streebog256", "GOSTR3411-2012"),
    ("streebog512", "GOSTR3411-2012"),
    ("twofish", "Twofish"),
    // The two shorter ones, `wp256` and `wp384`, have no name here.
    ("wp512", "Whirlpool"),
    ("xchacha20", "XChaCha20"),
];

/// A generator of the kernel: `drbg_nopr_ctr_aes256`, `drbg_pr_hmac_sha512`,
/// `drbg_nopr_sha256`. `pr`: with new seed before each use.
fn generator_of_kernel(name: &str) -> Option<String> {
    let rest = name.strip_prefix("drbg_")?;
    let rest = rest
        .strip_prefix("nopr_")
        .or_else(|| rest.strip_prefix("pr_"))?;
    if let Some(bits) = rest.strip_prefix("ctr_aes") {
        return matches!(bits, "128" | "192" | "256").then(|| format!("CTR_DRBG-AES-{bits}"));
    }
    let (kind, hash) = match rest.strip_prefix("hmac_") {
        Some(hash) => ("HMAC_DRBG", hash),
        None => ("Hash_DRBG", rest),
    };
    let bits = hash.strip_prefix("sha")?;
    matches!(bits, "1" | "256" | "384" | "512").then(|| format!("{kind}-SHA-{bits}"))
}

/// `blake2b-512`: the kernel has it with 160, 256, 384 and 512 bits. A size
/// that has no name here is not passed off as another one.
fn digest_with_size(name: &str) -> Option<String> {
    let name = format!("BLAKE2b-{}", name.strip_prefix("blake2b-")?);
    names::parse(&name).map(|_| name)
}

/// The parts of a list between the commas that stand in no brackets.
fn parts_of(inside: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut open = 0usize;
    let mut start = 0;
    for (at, byte) in inside.bytes().enumerate() {
        match byte {
            b'(' => open += 1,
            b')' => open = open.saturating_sub(1),
            b',' if open == 0 => {
                parts.extend(inside.get(start..at));
                start = at + 1;
            }
            _ => {}
        }
    }
    parts.extend(inside.get(start..));
    parts
}

/// The algorithms that a name of the kernel stands for: `cbc(aes)`,
/// `authenc(hmac(sha256),cbc(aes))`. None for a name that this tool does not
/// know, or not all of it; an empty list for what is no cryptography.
/// `depth`: how many brackets are around it, 0 from outside.
pub(crate) fn of_kernel(name: &str, depth: u32) -> Option<Vec<String>> {
    let name = name.trim();
    if depth > 4 || name.len() > 128 {
        return None;
    }
    let Some((template, inside)) = name
        .split_once('(')
        .and_then(|(template, rest)| Some((template, rest.strip_suffix(')')?)))
    else {
        if NOTHING.contains(&name) {
            return Some(Vec::new());
        }
        return PLAIN
            .iter()
            .find(|(known, _)| *known == name)
            .map(|(_, plain)| (*plain).to_string())
            .or_else(|| generator_of_kernel(name))
            .or_else(|| digest_with_size(name))
            .map(|name| vec![name]);
    };
    let parts = parts_of(inside);
    let first = parts.first().copied().unwrap_or("");
    // One algorithm inside, written into a name around it.
    let around = |form: &dyn Fn(&str) -> String| {
        let inside = of_kernel(first, depth + 1)?;
        match inside.as_slice() {
            [] => Some(Vec::new()),
            [only] => Some(vec![form(only)]),
            _ => None,
        }
    };
    let upper = template.to_ascii_uppercase();
    match template {
        // RC4 is no block cipher: `ecb(arc4)` is RC4 itself.
        "ecb" if first == "arc4" => Some(vec!["RC4".to_string()]),
        _ if MODES.contains(&template) => around(&|cipher| format!("{cipher}-{upper}")),
        // `phmac` is HMAC with a key that only the crypto processor of an
        // IBM Z can open (Linux, `arch/s390/crypto/phmac_s390.c`).
        "hmac" | "phmac" => around(&|hash| format!("HMAC-{hash}")),
        "cmac" => around(&|cipher| format!("{cipher}-CMAC")),
        // The code inside of CCM, alone (`crypto/ccm.c`). With 3DES it has a
        // name here. With another cipher it is said by the name of the
        // kernel, as this tool has no judgement on it.
        "cbcmac" => around(&|cipher| match cipher {
            "3DES" => "3DES-CBC-MAC".to_string(),
            _ => name.to_string(),
        }),
        // `crypto/cts.c`, "Cipher Text Stealing mode": around CBC only.
        "cts" => {
            let inside = of_kernel(first, depth + 1)?;
            match inside.as_slice() {
                [] => Some(Vec::new()),
                [only] => Some(vec![format!("{}-CTS", only.strip_suffix("-CBC")?)]),
                _ => None,
            }
        }
        // `crypto/essiv.c`: the initial vector is encrypted "using the hash of
        // the skcipher key as encryption key". The hash is the second part.
        "essiv" => {
            let mut all = of_kernel(first, depth + 1)?;
            for hash in of_kernel(parts.get(1)?, depth + 1)? {
                if !all.contains(&hash) {
                    all.push(hash);
                }
            }
            Some(all)
        }
        // `crypto/adiantum.c`: XChaCha12 or XChaCha20 with one block of a
        // cipher, NH and Poly1305. This tool has no judgement on it, so it is
        // said by the name of the kernel.
        "adiantum" if matches!(first, "xchacha12" | "xchacha20") => {
            match of_kernel(parts.get(1)?, depth + 1)?.as_slice() {
                [_] => Some(vec![name.to_string()]),
                _ => None,
            }
        }
        "xcbc" => around(&|cipher| format!("CMAC-{cipher}-XCBC")),
        // RFC 4543, "The Use of Galois Message Authentication Code (GMAC) in
        // IPsec ESP and AH": it encrypts nothing.
        "rfc4543" => {
            let inside = of_kernel(first, depth + 1)?;
            let cipher = inside.first()?.strip_suffix("-GCM")?;
            Some(vec![format!("{cipher}-GMAC")])
        }
        // `ffdhe2048(dh)`: a group of RFC 7919.
        _ if template.starts_with("ffdhe") && first == "dh" => Some(vec![template.to_string()]),
        "authenc" | "authencesn" | "krb5enc" => {
            let mut all = of_kernel(first, depth + 1)?;
            all.extend(of_kernel(parts.get(1)?, depth + 1)?);
            Some(all)
        }
        "rfc7539" | "rfc7539esp" if inside == "chacha20,poly1305" => {
            Some(vec!["ChaCha20-Poly1305".to_string()])
        }
        "pkcs1pad" | "pkcs1" if first == "rsa" => match parts.get(1) {
            Some(&"none") => Some(vec!["RSASSA-PKCS1-v1_5".to_string()]),
            Some(hash) => match of_kernel(hash, depth + 1)?.as_slice() {
                [hash] => Some(vec![format!("RSASSA-PKCS1-v1_5-{hash}")]),
                _ => None,
            },
            // Without a hash it also stands for encryption.
            None => Some(vec!["RSA".to_string()]),
        },
        _ if AROUND.contains(&template) => of_kernel(first, depth + 1),
        _ => None,
    }
}

/// The same as entries: a name that is not known is said, not passed over.
pub(crate) fn entries_of_kernel(name: &str) -> Vec<AlgorithmSpec> {
    let read = of_kernel(name, 0).and_then(|algorithms| {
        algorithms
            .iter()
            .map(|algorithm| names::parse(algorithm))
            .collect::<Option<Vec<AlgorithmSpec>>>()
    });
    read.unwrap_or_else(|| {
        let is_a_name = !name.is_empty()
            && name.len() <= 64
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"(),_-".contains(&b));
        is_a_name
            .then(|| AlgorithmSpec::unknown(name))
            .into_iter()
            .collect()
    })
}

/// Whether a name of the kernel says that the initial vector is made with
/// ESSIV. The cipher and the hash are entries of their own, and neither says
/// what they are for.
pub(crate) fn has_essiv(name: &str) -> bool {
    name.starts_with("essiv(") && of_kernel(name, 0).is_some()
}

/// What a report says of a call that is given a name of the kernel: the call,
/// and the name where it says more than the entries do.
fn symbol_of_kernel(call: &str, name: &str) -> String {
    if has_essiv(name) {
        format!("{call} {name}")
    } else {
        call.to_string()
    }
}

/// The modes of Botan, written behind a cipher (`AES-128/GCM(12)`) or around
/// it (`GCM(AES-128,12)`), and as this tool writes them.
const MODES_OF_BOTAN: &[(&str, &str)] = &[
    ("CBC", "CBC"),
    ("CCM", "CCM"),
    ("CFB", "CFB"),
    ("CTR", "CTR"),
    ("CTR-BE", "CTR"),
    ("EAX", "EAX"),
    ("GCM", "GCM"),
    ("GCM-SIV", "GCM-SIV"),
    ("OCB", "OCB"),
    ("OFB", "OFB"),
    ("SIV", "SIV"),
    ("XTS", "XTS"),
];

/// Names of Botan that say something else elsewhere, or that stand for a size
/// of their own: "Plain SHA-3 selects default 512 bit output", "Optional
/// rounds defaults to 20".
const PLAIN_OF_BOTAN: &[(&str, &str)] = &[
    ("SHA-3", "SHA3-512"),
    ("SHA-512-256", "SHA-512/256"),
    ("BLAKE2b", "BLAKE2b-512"),
    ("Blake2b", "BLAKE2b-512"),
    ("BLAKE2s", "BLAKE2s-256"),
    ("Blake2s", "BLAKE2s-256"),
    ("ChaCha", "ChaCha20"),
    ("CAST-128", "CAST5"),
    ("TripleDES", "3DES"),
    ("DES-EDE", "3DES"),
    ("GOST-34.11", "GOST R 34.11-94"),
    ("GOST-R-34.11-94", "GOST R 34.11-94"),
    ("GOST-28147-89", "GOST 28147-89"),
    ("SHAKE-128-XOF", "SHAKE128"),
    ("SHAKE-256-XOF", "SHAKE256"),
];

/// A name of Botan as this tool writes it: `AES-128/CBC/PKCS7`,
/// `CBC(AES-128,PKCS7)`, `HMAC(SHA-256)`, `SHA-3(256)`. `None` for one that it
/// does not know, or not all of it.
fn of_botan(name: &str, depth: u32) -> Option<String> {
    let name = name.trim();
    if depth > 3 || name.len() > 64 {
        return None;
    }
    let with_mode = |cipher: &str, mode: &str, more: Option<&str>| {
        let cipher = of_botan(cipher, depth + 1)?;
        let (_, mode) = MODES_OF_BOTAN.iter().find(|(known, _)| *known == mode)?;
        let mode = match (*mode, more.map(str::trim)) {
            ("CBC", Some("CTS")) => "CTS",
            // "Feedback bits defaults to the size of the underlying block
            // cipher." A segment that has no name here leaves the mode open.
            ("CFB", Some(bits)) if !bits.is_empty() => {
                let family = names::parse(&cipher)?.family;
                let block = if names::blocks_of_128_bits(family) {
                    128
                } else {
                    64
                };
                match Mode::cfb_with(bits.parse().ok()?, block) {
                    Some(mode) => mode.name(),
                    None => return Some(cipher),
                }
            }
            (mode, _) => mode,
        };
        Some(format!("{cipher}-{mode}"))
    };
    let open = name.find('(');
    let slash = name
        .find('/')
        .filter(|slash| open.is_none_or(|open| *slash < open));
    if let Some(slash) = slash {
        // What stands behind the mode is a padding or a size of its own.
        let behind = name.get(slash + 1..)?;
        let mode = behind.split(['/', '(']).next()?;
        let more = behind.get(mode.len()..)?.trim_matches(['/', '(', ')']);
        return with_mode(name.get(..slash)?, mode, Some(more));
    }
    let Some(open) = open else {
        let plain = PLAIN_OF_BOTAN.iter().find(|(known, _)| *known == name);
        return Some(plain.map_or(name, |(_, plain)| *plain).to_string());
    };
    let inside = name.get(open + 1..)?.strip_suffix(')')?;
    let first = parts_of(inside).first()?.trim();
    let size = first.bytes().all(|b| b.is_ascii_digit()) && !first.is_empty();
    // "If a HashFunction is provided as an argument, it will create
    // HMAC(HashFunction)."
    let hash = || {
        let bare = first
            .strip_prefix("HMAC(")
            .and_then(|hash| hash.strip_suffix(')'));
        of_botan(bare.unwrap_or(first), depth + 1)
    };
    match name.get(..open)? {
        "HMAC" => Some(format!("HMAC-{}", of_botan(first, depth + 1)?)),
        "CMAC" | "OMAC" => Some(format!("{}-CMAC", of_botan(first, depth + 1)?)),
        "GMAC" => Some(format!("{}-GMAC", of_botan(first, depth + 1)?)),
        "PBKDF2" => Some(format!("PBKDF2-HMAC-{}", hash()?)),
        "HKDF" | "HKDF-Extract" | "HKDF-Expand" => Some(format!("HKDF-{}", hash()?)),
        "SHA-3" if size => Some(format!("SHA3-{first}")),
        "BLAKE2b" | "Blake2b" if size => Some(format!("BLAKE2b-{first}")),
        "BLAKE2s" | "Blake2s" if size => Some(format!("BLAKE2s-{first}")),
        "Keccak-1600" if size => Some(format!("Keccak-{first}")),
        "SHAKE-128" if size => Some("SHAKE128".to_string()),
        "SHAKE-256" if size => Some("SHAKE256".to_string()),
        "ChaCha" if first == "20" => Some("ChaCha20".to_string()),
        mode => with_mode(first, mode, parts_of(inside).get(1).copied()),
    }
}

/// The hash functions of Crypto++ (`sha.h`, `sha3.h`, `md5.h`).
fn hash_of_cryptopp(class: &str) -> Option<&'static str> {
    Some(match class {
        "MD2" => "MD2",
        "MD4" => "MD4",
        "MD5" => "MD5",
        "RIPEMD128" => "RIPEMD-128",
        "RIPEMD160" => "RIPEMD-160",
        "RIPEMD256" => "RIPEMD-256",
        "RIPEMD320" => "RIPEMD-320",
        "SHA1" => "SHA-1",
        "SHA224" => "SHA-224",
        "SHA256" => "SHA-256",
        "SHA384" => "SHA-384",
        "SHA512" => "SHA-512",
        "SHA3_224" => "SHA3-224",
        "SHA3_256" => "SHA3-256",
        "SHA3_384" => "SHA3-384",
        "SHA3_512" => "SHA3-512",
        _ => return None,
    })
}

/// The ciphers of Crypto++. Each is a structure with the classes `Encryption`
/// and `Decryption` (`arc4.h`, `des.h`, `aes.h`, `salsa.h`, `chacha.h` and the
/// others with the name of the cipher).
const CIPHERS_OF_CRYPTOPP: &[(&str, &str)] = &[
    ("AES", "AES"),
    ("ARC4", "RC4"),
    ("ARIA", "ARIA"),
    ("Blowfish", "Blowfish"),
    ("CAST128", "CAST5"),
    ("Camellia", "Camellia"),
    ("ChaCha20Poly1305", "ChaCha20-Poly1305"),
    ("ChaChaTLS", "ChaCha20"),
    ("DES", "DES"),
    ("DES_EDE2", "DES-EDE"),
    ("DES_EDE3", "3DES"),
    ("DES_XEX3", "DESX"),
    ("IDEA", "IDEA"),
    // RC4 whose first bytes are thrown away
    ("MARC4", "RC4"),
    ("RC2", "RC2"),
    ("RC5", "RC5"),
    ("RC6", "RC6"),
    ("Rijndael", "AES"),
    ("SEED", "SEED"),
    ("SKIPJACK", "Skipjack"),
    ("SM4", "SM4"),
    ("Salsa20", "Salsa20"),
    ("Serpent", "Serpent"),
    ("Twofish", "Twofish"),
    ("XChaCha20", "XChaCha20"),
    ("XChaCha20Poly1305", "XChaCha20-Poly1305"),
    ("XSalsa20", "XSalsa20"),
];

/// Classes for ciphers that make an object by themselves: `ARC4 cipher;`, and
/// the short names at the end of `des.h`.
const OBJECTS_OF_CRYPTOPP: &[(&str, &str)] = &[
    ("ARC4", "RC4"),
    ("MARC4", "RC4"),
    ("DESEncryption", "DES"),
    ("DESDecryption", "DES"),
    ("DES_EDE2_Encryption", "DES-EDE"),
    ("DES_EDE2_Decryption", "DES-EDE"),
    ("DES_EDE3_Encryption", "3DES"),
    ("DES_EDE3_Decryption", "3DES"),
    ("DES_XEX3_Encryption", "DESX"),
    ("DES_XEX3_Decryption", "DESX"),
];

/// How many places of a name are looked at for the line that declares it.
const MOST_DECLARATIONS: usize = 300;

/// The schemes of RSA with one name for all, at the end of `rsa.h`.
const OF_CRYPTOPP_ALONE: &[(&str, &str)] = &[
    ("RSAES_PKCS1v15_Decryptor", "RSAES-PKCS1-v1_5"),
    ("RSAES_PKCS1v15_Encryptor", "RSAES-PKCS1-v1_5"),
    ("RSAES_OAEP_SHA_Decryptor", "RSAES-OAEP-SHA-1"),
    ("RSAES_OAEP_SHA_Encryptor", "RSAES-OAEP-SHA-1"),
    ("RSAES_OAEP_SHA256_Decryptor", "RSAES-OAEP-SHA-256"),
    ("RSAES_OAEP_SHA256_Encryptor", "RSAES-OAEP-SHA-256"),
    ("RSASSA_PKCS1v15_MD2_Signer", "RSASSA-PKCS1-v1_5-MD2"),
    ("RSASSA_PKCS1v15_MD2_Verifier", "RSASSA-PKCS1-v1_5-MD2"),
    ("RSASSA_PKCS1v15_MD5_Signer", "RSASSA-PKCS1-v1_5-MD5"),
    ("RSASSA_PKCS1v15_MD5_Verifier", "RSASSA-PKCS1-v1_5-MD5"),
    ("RSASSA_PKCS1v15_SHA_Signer", "RSASSA-PKCS1-v1_5-SHA-1"),
    ("RSASSA_PKCS1v15_SHA_Verifier", "RSASSA-PKCS1-v1_5-SHA-1"),
    ("RSASSA_PKCS1v15_SHA256_Signer", "RSASSA-PKCS1-v1_5-SHA-256"),
    (
        "RSASSA_PKCS1v15_SHA256_Verifier",
        "RSASSA-PKCS1-v1_5-SHA-256",
    ),
];

/// The classes of Botan that make an object from a name.
const OF_BOTAN: &[&str] = &[
    "AEAD_Mode",
    "BlockCipher",
    "Cipher_Mode",
    "HashFunction",
    "KDF",
    "MessageAuthenticationCode",
    "PBKDF",
    "PasswordHashFamily",
    "StreamCipher",
];

/// The templates of Crypto++ with what they make of the type inside.
const OF_CRYPTOPP: &[(&str, &str)] = &[
    ("ECB_Mode", "{}-ECB"),
    ("CBC_Mode", "{}-CBC"),
    ("CBC_CTS_Mode", "{}-CTS"),
    ("CFB_Mode", "{}-CFB"),
    ("CFB_FIPS_Mode", "{}-CFB"),
    ("OFB_Mode", "{}-OFB"),
    ("CTR_Mode", "{}-CTR"),
    ("GCM", "{}-GCM"),
    ("CCM", "{}-CCM"),
    ("EAX", "{}-EAX"),
    ("XTS", "{}-XTS"),
    ("XTS_Mode", "{}-XTS"),
    ("CMAC", "{}-CMAC"),
    ("HMAC", "HMAC-{}"),
    ("HKDF", "HKDF-{}"),
    ("PKCS5_PBKDF1", "PBKDF1-{}"),
    ("PKCS5_PBKDF2_HMAC", "PBKDF2-HMAC-{}"),
    ("PKCS12_PBKDF", "PKCS12-KDF-{}"),
];

impl Code<'_> {
    /// A call of a function that this module reads. Whether it was one.
    pub(super) fn call_of_native(&mut self, at: usize, arguments: &[Range<usize>]) -> bool {
        let name = self.text(at);
        if !NAMES.contains(&name) {
            return false;
        }
        let symbol = name.to_string();
        if name.starts_with("crypto_alloc_") {
            match self.text_of(arguments.first()) {
                // `"hmac(%s)"` is a form that is filled in at run time.
                Some(text) if !text.contains('%') => {
                    let symbol = symbol_of_kernel(&symbol, &text);
                    for spec in entries_of_kernel(&text) {
                        self.add(at, spec, None, symbol.clone(), false);
                    }
                }
                _ => self.settle(at, Outcome::AtRunTime, None, symbol),
            }
            return true;
        }
        match name {
            // Only a generator with a name: `SEED-SRC` is the one of the
            // system.
            "EVP_RAND_fetch" => {
                let spec = self
                    .text_of(arguments.get(1))
                    .and_then(|text| names::parse(&text))
                    .filter(|spec| spec.class() == Class::Generator);
                if let Some(spec) = spec {
                    self.add(at, spec, Some(Function::Generate), symbol, false);
                }
            }
            // The hash is in the handle.
            "BCryptDeriveKeyPBKDF2" => {
                let spec = AlgorithmSpec::new(Family::Pbkdf2);
                self.add(at, spec, Some(Function::Keyderive), symbol, false);
            }
            "EVP_DigestSignInit_ex" | "EVP_DigestVerifyInit_ex" => {
                let held = self.finds.len();
                self.named_in_a_text(at, symbol, arguments.get(2));
                self.signs_since(held, name == "EVP_DigestSignInit_ex");
            }
            "EVP_PKEY_CTX_set_group_name" | "EVP_ASYM_CIPHER_fetch" => {
                self.named_in_a_text(at, symbol, arguments.get(1));
            }
            // `EVP_Q_mac(libctx, "HMAC", propq, "SHA256", ...)`: "subalg [...]
            // the digest or cipher".
            "EVP_Q_mac" => {
                let kind = self.text_of(arguments.get(1));
                let inside = self.text_of(arguments.get(3));
                let with = match (kind.as_deref(), inside) {
                    (Some(kind), Some(inside)) if kind.eq_ignore_ascii_case("HMAC") => {
                        names::parse(&format!("HMAC-{inside}"))
                    }
                    (Some(kind), Some(inside)) if kind.eq_ignore_ascii_case("CMAC") => {
                        // The mode CBC is part of how CMAC works.
                        let cipher = inside.trim_end_matches("-CBC").to_string();
                        names::parse(&format!("CMAC-{cipher}"))
                    }
                    _ => None,
                };
                match with {
                    Some(spec) => self.add(at, spec, Some(Function::Tag), symbol, false),
                    None => {
                        self.named_in_a_text(at, symbol, arguments.get(1));
                        // A variable or a parameter holds the hash.
                        if kind.is_some_and(|kind| kind.eq_ignore_ascii_case("HMAC")) {
                            self.hash_is_open();
                        }
                    }
                }
            }
            "EVP_PKEY_Q_keygen" => {
                let kind = self.text_of(arguments.get(2));
                self.key_with_next(at, symbol, kind.as_deref(), arguments.get(3).cloned());
            }
            "EVP_RSA_gen" => {
                self.key_with_next(at, symbol, Some("RSA"), arguments.first().cloned());
            }
            "EVP_EC_gen" => {
                self.key_with_next(at, symbol, Some("EC"), arguments.first().cloned());
            }
            // "RSA_PKCS1_OAEP_PADDING: EME-OAEP as defined in PKCS #1 v2.0
            // with SHA-1, MGF1 and an empty encoding parameter."
            "RSA_public_encrypt" | "RSA_private_decrypt" => {
                let function = if name == "RSA_public_encrypt" {
                    Function::Encrypt
                } else {
                    Function::Decrypt
                };
                let bare = self.bare_rsa();
                let rsa = AlgorithmSpec::new(Family::Rsa);
                let spec = match self.padding_at(arguments.get(4)) {
                    Some("RSA_PKCS1_OAEP_PADDING") => {
                        rsa.scheme(RsaScheme::Oaep).with_digest(HashAlg::Sha1)
                    }
                    Some("RSA_PKCS1_PADDING") => rsa.scheme(RsaScheme::Pkcs1v15Encryption),
                    Some("RSA_NO_PADDING") => bare,
                    _ => rsa,
                };
                self.add(at, spec, Some(function), symbol, false);
            }
            // "RSA_NO_PADDING: Raw RSA signature."
            "RSA_private_encrypt" | "RSA_public_decrypt" => {
                let function = if name == "RSA_private_encrypt" {
                    Function::Sign
                } else {
                    Function::Verify
                };
                let bare = self.bare_rsa();
                let spec = match self.padding_at(arguments.get(4)) {
                    Some("RSA_NO_PADDING") => bare,
                    _ => AlgorithmSpec::new(Family::Rsa),
                };
                self.add(at, spec, Some(function), symbol, false);
            }
            // The hash of OAEP is set by another call.
            "EVP_PKEY_CTX_set_rsa_padding" => {
                let bare = self.bare_rsa();
                let rsa = AlgorithmSpec::new(Family::Rsa);
                let spec = match self.padding_at(arguments.get(1)) {
                    Some("RSA_PKCS1_OAEP_PADDING") => rsa.scheme(RsaScheme::Oaep),
                    Some("RSA_PKCS1_PSS_PADDING") => rsa.scheme(RsaScheme::Pss),
                    Some("RSA_PKCS1_PADDING") => rsa.scheme(RsaScheme::Pkcs1v15),
                    Some("RSA_NO_PADDING") => bare,
                    // Another padding (`RSA_X931_PADDING`), or one that a
                    // variable holds: the key is one of RSA all the same.
                    _ => rsa,
                };
                self.add(at, spec, None, symbol, false);
            }
            "EVP_PKEY_CTX_set_rsa_oaep_md_name" => {
                let hash = self
                    .text_of(arguments.get(1))
                    .and_then(|text| names::digest(&text));
                let mut spec = AlgorithmSpec::new(Family::Rsa).scheme(RsaScheme::Oaep);
                if let Some(hash) = hash {
                    spec = spec.with_digest(hash);
                }
                self.add(at, spec, None, symbol, false);
            }
            _ => return false,
        }
        true
    }

    fn text_of(&mut self, part: Option<&Range<usize>>) -> Option<String> {
        let part = part?.clone();
        // What the name of a constant of a library stands for is no text.
        match self.value(part, 0) {
            Value::Name(text) => Some(text),
            _ => None,
        }
    }

    /// RSA with `RSA_NO_PADDING`. "This mode should only be used to implement
    /// cryptographically sound padding modes in the application code": a
    /// program that calls the functions of OpenSSL for a padding does that,
    /// and those calls name the scheme.
    fn bare_rsa(&self) -> AlgorithmSpec {
        let pads = |word: &str| {
            ["RSA_padding_add_", "RSA_padding_check_"]
                .iter()
                .filter_map(|start| word.strip_prefix(start))
                .any(|which| which != "none")
                || word.starts_with("RSA_verify_PKCS1_PSS")
        };
        let pads_itself = self
            .asked
            .own_padding
            .get_or_init(|| (0..self.tokens.len()).any(|at| self.word(at).is_some_and(pads)));
        let rsa = AlgorithmSpec::new(Family::Rsa);
        if *pads_itself {
            rsa
        } else {
            rsa.scheme(RsaScheme::NoPadding)
        }
    }

    /// The name of the padding that an argument is, also by its number in
    /// `openssl/rsa.h`.
    fn padding_at(&mut self, part: Option<&Range<usize>>) -> Option<&str> {
        let whole = self.without_types(part?);
        if let Value::Number(number) = self.value(whole, 0) {
            return match number {
                1 => Some("RSA_PKCS1_PADDING"),
                3 => Some("RSA_NO_PADDING"),
                4 => Some("RSA_PKCS1_OAEP_PADDING"),
                6 => Some("RSA_PKCS1_PSS_PADDING"),
                _ => None,
            };
        }
        self.constant_at(part)
    }

    /// The name of a constant that an argument is, also behind a macro or a
    /// variable that the file gives one value.
    pub(super) fn constant_at(&mut self, part: Option<&Range<usize>>) -> Option<&str> {
        let part = self.without_types(part?);
        let at = self.behind_casts(&part);
        if at + 1 < part.end {
            return None;
        }
        let named = self.stands_for(at);
        self.word(named)
    }

    /// `EVP_PKEY_Q_keygen(ctx, propq, "RSA", (size_t)2048)` and
    /// `EVP_PKEY_Q_keygen(ctx, propq, "EC", "P-256")`: the size or the curve
    /// stands behind the kind of the key.
    fn key_with_next(
        &mut self,
        at: usize,
        symbol: String,
        kind: Option<&str>,
        next: Option<Range<usize>>,
    ) {
        let keygen = Some(Function::Keygen);
        let Some(mut spec) = kind.and_then(names::parse) else {
            self.settle(at, Outcome::AtRunTime, keygen, symbol);
            return;
        };
        let inside = next.map(|part| self.behind_casts(&part)..part.end);
        match inside.map(|part| self.value(part, 0)) {
            Some(Value::Number(size))
                if spec.key_bits.is_none() && (40..=16_384).contains(&size) =>
            {
                spec = spec.bits(size);
            }
            Some(Value::Name(curve)) => {
                if let Some(with) = names::parse(&format!("EC-{curve}")) {
                    spec = with;
                }
            }
            _ => {}
        }
        self.add(at, spec, keygen, symbol, false);
    }

    /// An argument that is the name of an algorithm. `NULL` leaves the choice
    /// to the library, or the key has no hash of its own.
    fn named_in_a_text(&mut self, at: usize, symbol: String, part: Option<&Range<usize>>) {
        let Some(part) = part.cloned() else { return };
        if self
            .word(self.next(part.start))
            .is_some_and(|word| matches!(word, "NULL" | "nullptr"))
        {
            return;
        }
        let outcome = match self.value(part, 0) {
            Value::Name(text) => match names::parse(&text) {
                Some(spec) => Outcome::Known(spec),
                None => said(&text).map_or(Outcome::AtRunTime, |label| {
                    Outcome::Known(AlgorithmSpec::unknown(label))
                }),
            },
            _ => Outcome::AtRunTime,
        };
        self.settle(at, outcome, None, symbol);
    }

    /// The names that stand in no call of the tables: the algorithm of a
    /// socket of the kernel, and the types of the libraries for C++.
    pub(super) fn more_of_c(&mut self) {
        let has = |name: &[u8]| crate::parse::pem::find(self.data, name).is_some();
        let sockets = has(b"salg_name");
        let botan = has(b"botan") || has(b"Botan");
        let cryptopp = has(b"cryptopp") || has(b"CryptoPP") || has(b"cryptlib.h");
        if !sockets && !botan && !cryptopp {
            return;
        }
        if self.other_bracket.is_empty() {
            self.match_brackets();
            self.collect();
        }
        for at in 0..self.tokens.len() {
            if self.stopped {
                break;
            }
            let Some(word) = self.word(at) else {
                continue;
            };
            if sockets && word == "salg_name" {
                self.name_of_socket(at);
            } else if botan && self.is_sign(at + 1, "(") {
                self.object_of_botan(at);
            } else if cryptopp && self.is_sign(at + 1, "<") {
                self.type_of_cryptopp(at);
                self.scheme_of_cryptopp(at);
            } else if cryptopp {
                self.class_of_cryptopp(at);
                self.cipher_of_cryptopp(at);
                self.key_of_cryptopp(at);
            }
        }
        self.settle_steps();
    }

    /// `.salg_name = "cbc(aes)"`, `strcpy((char *)sa.salg_name, "sha1")`.
    fn name_of_socket(&mut self, at: usize) {
        let joint = at + 1;
        if !(self.is_sign(joint, "=") || self.is_sign(joint, ",")) || self.is_sign(joint + 1, "=") {
            return;
        }
        let Some(name) = self.plain_text(joint + 1) else {
            return;
        };
        let symbol = symbol_of_kernel("AF_ALG", name);
        for spec in entries_of_kernel(name) {
            self.add(joint + 1, spec, None, symbol.clone(), false);
        }
    }

    /// `Botan::HashFunction::create_or_throw("SHA-1")`,
    /// `Botan::get_cipher_mode("AES-128/CBC/PKCS7")`.
    fn object_of_botan(&mut self, at: usize) {
        let (parts, _) = self.path(at);
        let class = match parts.as_slice() {
            [.., class, "create" | "create_or_throw"] if OF_BOTAN.contains(class) => *class,
            [.., "Botan", call @ ("get_cipher_mode" | "get_aead")] => *call,
            _ => return,
        };
        let symbol = if class.starts_with("get_") {
            format!("Botan::{class}")
        } else {
            format!("Botan::{class}::{}", self.text(at))
        };
        let first = self.arguments(at).first().cloned();
        match first.map(|part| self.value(part, 0)) {
            Some(Value::Name(name)) => {
                let known = of_botan(&name, 0).and_then(|name| names::parse(&name));
                if let Some(spec) = known {
                    self.add(at, spec, None, symbol, false);
                } else if said(&name.replace(['(', ')', ',', ' '], "")).is_some() {
                    // `Parallel(MD5,SHA-1)`
                    let spec = AlgorithmSpec::unknown(name);
                    self.add(at, spec, None, symbol, false);
                }
            }
            Some(Value::Open) => self.settle(at, Outcome::AtRunTime, None, symbol),
            _ => {}
        }
    }

    /// `RSASS<PSS, SHA256>::Signer`, `RSAES<OAEP<SHA1> >::Encryptor`,
    /// `ECDSA<ECP, SHA256>::PrivateKey` of Crypto++.
    fn scheme_of_cryptopp(&mut self, at: usize) {
        let template = self.text(at);
        if !matches!(template, "RSASS" | "RSAES" | "ECDSA") || self.own.contains(template) {
            return;
        }
        let mut inside = Vec::new();
        let mut open = 0usize;
        let mut end = at;
        for place in at + 1..at + 20 {
            end = place;
            match self.kind(place) {
                Some(Kind::Word) => inside.push(self.text(place)),
                Some(Kind::Sign) => match self.text(place) {
                    "<" => open += 1,
                    ">" => {
                        open = open.saturating_sub(1);
                        if open == 0 {
                            break;
                        }
                    }
                    "," | ":" => {}
                    _ => return,
                },
                _ => return,
            }
        }
        if open != 0 {
            return;
        }
        inside.retain(|word| !matches!(*word, "CryptoPP" | "Weak" | "Weak1"));
        let hash = |name: &str| hash_of_cryptopp(name).unwrap_or(name).to_string();
        let name = match (template, inside.as_slice()) {
            ("RSASS", ["PSS", name]) => format!("RSASSA-PSS-{}", hash(name)),
            ("RSASS", ["PKCS1v15", name]) => format!("RSASSA-PKCS1-v1_5-{}", hash(name)),
            ("RSAES", ["OAEP", name]) => format!("RSAES-OAEP-{}", hash(name)),
            ("RSAES", ["PKCS1v15"]) => "RSAES-PKCS1-v1_5".to_string(),
            ("ECDSA", ["ECP" | "EC2N", name]) => format!("ECDSA-{}", hash(name)),
            _ => return,
        };
        if let Some(mut spec) = names::parse(&name) {
            let symbol = format!("{template}<{}>", inside.join(", "));
            // `>::Signer signer(rng, 1024)`
            let makes_a_key = self.is_sign(end + 1, ":")
                && matches!(self.text(end + 3), "Signer" | "Decryptor")
                && template != "ECDSA";
            if let Some(bits) = makes_a_key.then(|| self.bits_of_a_key(end + 4)).flatten() {
                spec = spec.bits(bits);
            }
            self.add(at, spec, None, symbol, false);
        }
    }

    /// `(rng, 1024)`: a key is made with this size. With `(n, e, d)` one is
    /// put together from its numbers.
    fn bits_of_a_key(&mut self, name: usize) -> Option<u32> {
        if !self.is_sign(name + 1, "(") && !self.is_sign(name + 1, "{") {
            return None;
        }
        let close = self.closes(name + 1)?;
        let arguments = self.parts(name + 2, close);
        let size = arguments.get(1).filter(|_| arguments.len() == 2)?.clone();
        match self.value(size, 0) {
            Value::Number(bits) if (256..=16_384).contains(&bits) => Some(bits),
            _ => None,
        }
    }

    /// Whether what stands in front of a class is Crypto++ and nothing else:
    /// `CryptoPP::Weak::ARC4`, `C::DES` behind `namespace C = CryptoPP;`.
    fn is_of_cryptopp(&self, at: usize) -> bool {
        let (parts, start) = self.path(at);
        let owners = parts.split_last().map_or(&[][..], |(_, owners)| owners);
        let another_name = |owner: &str| {
            let places = self.places_of_word(owner).iter().take(MOST_DECLARATIONS);
            places
                .filter_map(|place| usize::try_from(*place).ok())
                .any(|place| {
                    place > 0
                        && self.is_word(place - 1, "namespace")
                        && self.is_sign(place + 1, "=")
                        && (place + 2..place + 6).any(|at| self.is_word(at, "CryptoPP"))
                })
        };
        let known = owners
            .iter()
            .all(|owner| matches!(*owner, "CryptoPP" | "Weak" | "Weak1") || another_name(owner));
        let first = parts.first().copied().unwrap_or("");
        let own = owners.is_empty() && self.own.contains(first);
        // `x.DES`, `x->DES`
        let of_an_object = (start..=at)
            .filter_map(|at| at.checked_sub(1))
            .any(|before| {
                self.is_sign(before, ".")
                    || self.is_sign(before, ">") && before > 0 && self.is_sign(before - 1, "-")
            });
        known && !own && !of_an_object
    }

    /// `DES::Encryption cipher(key, 8);`, `new Weak::ARC4::Encryption(key)`,
    /// `Weak::ARC4 cipher;` of Crypto++.
    fn cipher_of_cryptopp(&mut self, at: usize) {
        let class = self.text(at);
        let find = |all: &[(&str, &'static str)]| {
            all.iter()
                .find(|(name, _)| *name == class)
                .map(|(_, algorithm)| *algorithm)
        };
        let direction = matches!(self.text(at + 3), "Encryption" | "Decryption")
            && self.is_sign(at + 1, ":")
            && self.is_sign(at + 2, ":");
        let (algorithm, last) = if direction {
            (find(CIPHERS_OF_CRYPTOPP), at + 3)
        } else {
            (find(OBJECTS_OF_CRYPTOPP), at)
        };
        let Some(algorithm) = algorithm else { return };
        let made_here = |at: usize| ["(", "{"].iter().any(|sign| self.is_sign(at, sign));
        let ends =
            |at: usize| made_here(at) || [";", ",", "="].iter().any(|sign| self.is_sign(at, sign));
        let spec = names::parse(algorithm).unwrap_or_else(|| AlgorithmSpec::unknown(algorithm));
        let is_new = self
            .before(self.path(at).1)
            .is_some_and(|before| self.is_word(before, "new"));
        let is_object = (self.word(last + 1).is_some() && ends(last + 2))
            || ((direction || is_new) && made_here(last + 1))
            || (is_new && self.is_sign(last + 1, ";"))
            || self.is_made_by_a_pointer(self.path(at).1, last);
        if !is_object || !self.is_of_cryptopp(at) {
            return;
        }
        let symbol = if direction {
            format!("{class}::{} (Crypto++)", self.text(last))
        } else {
            format!("{class} (Crypto++)")
        };
        self.add(at, spec, None, symbol, false);
    }

    /// `std::make_unique<DES::Encryption>(key, 8)`, `std::make_shared<...>()`:
    /// the type between the signs is made.
    fn is_made_by_a_pointer(&self, first: usize, last: usize) -> bool {
        // `<::CryptoPP::DES::Encryption>`
        let of_the_root =
            first >= 2 && self.is_sign(first - 1, ":") && self.is_sign(first - 2, ":");
        let first = if of_the_root { first - 2 } else { first };
        first >= 2
            && self.is_sign(first - 1, "<")
            && matches!(self.text(first - 2), "make_unique" | "make_shared")
            && self.is_sign(last + 1, ">")
            && self.is_sign(last + 2, "(")
    }

    /// `key.GenerateRandomWithKeySize(rng, 1024)` and `key.Initialize(rng,
    /// 1024)` of Crypto++, where the file declares `key` as a private key of
    /// RSA or DSA.
    fn key_of_cryptopp(&mut self, at: usize) {
        let call = self.text(at);
        if !matches!(call, "GenerateRandomWithKeySize" | "Initialize") || !self.is_sign(at + 1, "(")
        {
            return;
        }
        let owner = match at.checked_sub(2) {
            Some(owner) if self.is_sign(owner + 1, ".") => owner,
            Some(sign) if self.is_sign(sign, "-") && self.is_sign(sign + 1, ">") => {
                match sign.checked_sub(1) {
                    Some(owner) => owner,
                    None => return,
                }
            }
            _ => return,
        };
        if self.word(owner).is_none() || self.is_joint_before(owner) {
            return;
        }
        let Some(algorithm) = self.type_of_key(owner) else {
            return;
        };
        let bits = self.bits_of_a_key(at);
        // `Initialize(n, e, d)` takes a key that is there.
        if call == "Initialize" && bits.is_none() {
            return;
        }
        if let Some(spec) = names::parse(algorithm) {
            let spec = match bits {
                Some(bits) => spec.bits(bits),
                None => spec,
            };
            let symbol = format!("{call} (Crypto++)");
            self.add(at, spec, Some(Function::Keygen), symbol, false);
        }
    }

    /// What kind of private key the last declaration of a name that counts at
    /// this place makes it.
    fn type_of_key(&self, name: usize) -> Option<&'static str> {
        let word = self.word(name)?;
        let places = self.places_of_word(word);
        let before = places.partition_point(|place| usize::try_from(*place).unwrap_or(name) < name);
        for place in places.get(..before)?.iter().rev().take(MOST_DECLARATIONS) {
            let place = usize::try_from(*place).ok()?;
            let mut last = place.checked_sub(1)?;
            while ["&", "*"].iter().any(|sign| self.is_sign(last, sign)) {
                last = last.checked_sub(1)?;
            }
            let ends = [";", ",", "(", "{", ")", "="]
                .iter()
                .any(|sign| self.is_sign(place + 1, sign));
            let is_type = self.word(last).is_some_and(|word| {
                !matches!(
                    word,
                    "return" | "delete" | "else" | "case" | "goto" | "throw"
                )
            });
            if !ends || !is_type || !self.counts_at(place, name) {
                continue;
            }
            let (parts, _) = self.path(last);
            let first = match parts.as_slice() {
                [.., scheme @ ("RSA" | "DSA"), "PrivateKey"] => last_place(self, last, scheme),
                _ => Some(last),
            }?;
            if !self.is_of_cryptopp(first) {
                return None;
            }
            return match parts.as_slice() {
                [.., "InvertibleRSAFunction" | "InvertibleRSAFunction_ISO"]
                | [.., "RSA", "PrivateKey"] => Some("RSA"),
                [.., "DSA", "PrivateKey"] => Some("DSA"),
                _ => None,
            };
        }
        None
    }

    /// Whether what is declared at one place counts at a later one: in its
    /// block, or in the body of the function that takes it.
    fn counts_at(&self, declared: usize, at: usize) -> bool {
        let Some(open) = self.open_at(declared) else {
            return true;
        };
        let Some(close) = self.closes(open) else {
            return false;
        };
        if at < close {
            return true;
        }
        let body = (close + 1..close + 8).find(|at| self.is_sign(*at, "{"));
        self.is_sign(open, "(")
            && body.is_some_and(|body| {
                (close + 1..body).all(|at| !self.is_sign(at, ";"))
                    && self
                        .closes(body)
                        .is_some_and(|end| (body..end).contains(&at))
            })
    }

    /// `SHA256 hash;`, `Weak::MD5 hash;`, `RSASSA_PKCS1v15_SHA_Signer s(key);`
    /// of Crypto++: an object of a class.
    fn class_of_cryptopp(&mut self, at: usize) {
        let class = self.text(at);
        let known = OF_CRYPTOPP_ALONE
            .iter()
            .find(|(name, _)| *name == class)
            .map(|(_, algorithm)| *algorithm)
            .or_else(|| hash_of_cryptopp(class));
        let Some(algorithm) = known else { return };
        let makes_a_key = class.ends_with("_Decryptor") || class.ends_with("_Signer");
        // A name behind the class, and the end of it, a value or an argument.
        let is_object = self.word(at + 1).is_some()
            && [";", "(", "{", ",", "="]
                .iter()
                .any(|sign| self.is_sign(at + 2, sign));
        let before = at.checked_sub(1);
        let of_another = before.is_some_and(|before| {
            self.is_sign(before, ".")
                || self.is_sign(before, ">")
                || self.is_word(before, "class")
                || self.is_word(before, "struct")
        });
        if !is_object || of_another || self.own.contains(class) {
            return;
        }
        if let Some(mut spec) = names::parse(algorithm) {
            if let Some(bits) = makes_a_key.then(|| self.bits_of_a_key(at + 1)).flatten() {
                spec = spec.bits(bits);
            }
            self.add(at, spec, None, format!("{class} (Crypto++)"), false);
        }
    }

    /// `CBC_Mode<AES>::Encryption`, `HMAC<SHA256>`,
    /// `PKCS5_PBKDF2_HMAC<CryptoPP::SHA1>`.
    fn type_of_cryptopp(&mut self, at: usize) {
        let template = self.text(at);
        let Some((_, form)) = OF_CRYPTOPP.iter().find(|(name, _)| *name == template) else {
            return;
        };
        // A template that the program defines itself under this name.
        if self.own.contains(template) {
            return;
        }
        // One type between the signs, with the names of its spaces.
        let mut last = None;
        let mut end = at + 2;
        while end < at + 12 && !self.is_sign(end, ">") {
            match self.kind(end) {
                Some(Kind::Word) => last = Some(end),
                Some(Kind::Sign) if self.is_sign(end, ":") => {}
                // `GCM<AES, GCM_64K_Tables>`
                Some(Kind::Sign) if self.is_sign(end, ",") && last.is_some() => break,
                _ => return,
            }
            end += 1;
        }
        let closed = self.is_sign(end, ">") || self.is_sign(end, ",");
        let (Some(last), true) = (last, closed) else {
            return;
        };
        let inside = match self.text(last) {
            "DES_EDE2" => "DES-EDE",
            "DES_EDE3" => "3DES",
            "DES_XEX3" => "DESX",
            // A parameter of a template of the program.
            "T" => return,
            other => hash_of_cryptopp(other).unwrap_or(other),
        };
        if number(inside).is_some() {
            return;
        }
        if let Some(spec) = names::parse(&form.replace("{}", inside)) {
            let symbol = format!("{template}<{}>", self.text(last));
            self.add(at, spec, None, symbol, false);
        }
    }
}

/// The place of the word in front of `::PrivateKey`.
fn last_place(code: &Code<'_>, last: usize, scheme: &str) -> Option<usize> {
    let place = last.checked_sub(3)?;
    code.is_word(place, scheme).then_some(place)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::knowledge::names;
    use crate::readers::code::tests::found;

    #[test]
    fn the_padding_that_a_context_of_openssl_gets() {
        const SET: &str = "EVP_PKEY_CTX_set_rsa_padding";
        for (before, body, want) in [
            ("", format!("{SET}(ctx, RSA_NO_PADDING);"), vec!["RSA-NoPadding@3"]),
            ("", format!("{SET}(ctx,\n  RSA_NO_PADDING);"), vec!["RSA-NoPadding@3"]),
            ("", format!("{SET}(ctx, RSA_PKCS1_PADDING);"), vec!["RSA-PKCS1-1.5@3"]),
            // Paddings that have no name of their own here, and one that is
            // chosen at run time: RSA it is all the same.
            ("", format!("{SET}(ctx, RSA_X931_PADDING);"), vec!["RSA@3"]),
            ("", format!("{SET}(ctx, pad);"), vec!["RSA@3"]),
            ("", format!("{SET}(ctx, old ? RSA_NO_PADDING : pad);"), vec!["RSA@3"]),
            // Each of two calls is told.
            (
                "",
                format!("{SET}(ctx, RSA_NO_PADDING);\n{SET}(ctx, RSA_PKCS1_OAEP_PADDING);"),
                vec!["RSA-NoPadding@3", "RSA-OAEP@4"],
            ),
            // Behind a name.
            ("", format!("int pad = RSA_NO_PADDING; {SET}(ctx, pad);"), vec!["RSA-NoPadding@3"]),
            (
                "",
                format!("int pad = RSA_NO_PADDING; if (x) pad = RSA_PKCS1_OAEP_PADDING; {SET}(ctx, pad);"),
                vec!["RSA@3"],
            ),
            ("#define PAD (RSA_NO_PADDING)", format!("{SET}(ctx, PAD);"), vec!["RSA-NoPadding@3"]),
            // By the number that `openssl/rsa.h` gives it.
            ("", format!("{SET}(ctx, 3);"), vec!["RSA-NoPadding@3"]),
            ("", format!("{SET}(ctx, 1);"), vec!["RSA-PKCS1-1.5@3"]),
            ("", format!("{SET}(ctx, 4);"), vec!["RSA-OAEP@3"]),
            ("", format!("{SET}(ctx, 6);"), vec!["RSA-PSS@3"]),
            ("", format!("{SET}(ctx, 5);"), vec!["RSA@3"]),
            ("#define PAD 3", format!("{SET}(ctx, (int)PAD);"), vec!["RSA-NoPadding@3"]),
            ("", "RSA_public_encrypt(n, in, out, rsa, 3);".to_string(), vec!["RSA-NoPadding@3"]),
            ("", "RSA_private_encrypt(n, in, out, rsa, 1);".to_string(), vec!["RSA@3"]),
            // No call at all.
            ("", format!("/* {SET}(ctx, RSA_NO_PADDING); */"), vec![]),
            ("", format!("// {SET}(ctx, RSA_NO_PADDING);"), vec![]),
            ("", format!("puts(\"{SET}(ctx, RSA_NO_PADDING);\");"), vec![]),
        ] {
            let text = format!("{before}\nvoid f(EVP_PKEY_CTX *ctx, int pad0) {{\n{body}\n}}\n");
            assert_eq!(found("a.c", &text), want, "{text}");
        }
    }

    /// "This mode should only be used to implement cryptographically sound
    /// padding modes in the application code."
    #[test]
    fn a_program_that_pads_for_itself_has_no_bare_rsa() {
        for (pads, want) in [
            ("", vec!["RSA-NoPadding@3"]),
            (
                "RSA_padding_add_none(to, n, from, m);",
                vec!["RSA-NoPadding@3"],
            ),
            (
                "// RSA_padding_add_PKCS1_PSS(rsa, to, from, md, -1);",
                vec!["RSA-NoPadding@3"],
            ),
            (
                "RSA_padding_add_PKCS1_PSS(rsa, to, from, md, -1);",
                vec!["RSA-PSS@2", "RSA@3"],
            ),
            (
                "RSA_padding_add_PKCS1_OAEP(to, n, from, m, NULL, 0);",
                vec!["RSA-OAEP@2", "RSA@3"],
            ),
            (
                "RSA_padding_check_PKCS1_type_1(to, n, from, m, k);",
                vec!["RSA@3"],
            ),
        ] {
            let call = "RSA_private_encrypt(n, to, out, rsa, RSA_NO_PADDING);";
            let text = format!("void f(RSA *rsa) {{\n{pads}\n{call}\n}}\n");
            assert_eq!(found("a.c", &text), want, "{text}");
        }
    }

    #[test]
    fn names_of_the_kernel() {
        for (name, want) in [
            ("cbc(aes)", "AES-CBC"),
            ("ecb(des)", "DES-ECB"),
            ("ecb(arc4)", "RC4"),
            ("cbc(des3_ede)", "3DES-CBC"),
            ("rfc4106(gcm(aes))", "AES-GCM"),
            // It authenticates and does not encrypt.
            ("rfc4543(gcm(aes))", "AES-GMAC"),
            ("cts(cbc(aes))", "AES-CTS"),
            ("cts(cbc(camellia))", "Camellia-CTS"),
            ("xctr(aes)", "AES-XCTR"),
            ("hctr2(aes)", "AES-HCTR2"),
            ("hmac(sha256)", "HMAC-SHA-256"),
            ("cmac(aes)", "AES-CMAC"),
            ("xcbc(aes)", "CMAC-AES-XCBC"),
            ("mldsa65", "ML-DSA-65"),
            ("x962(ecdsa-nist-p256)", "ECDSA-P-256"),
            ("pkcs1(rsa,sha3-256)", "RSASSA-PKCS1-v1_5-SHA3-256"),
            ("pkcs1(rsa,none)", "RSASSA-PKCS1-v1_5"),
            ("ffdhe2048(dh)", "ffdhe2048"),
            ("rfc7539(chacha20,poly1305)", "ChaCha20-Poly1305"),
            ("sha3-256", "SHA3-256"),
            ("blake2b-512", "BLAKE2b-512"),
            ("ecdsa-nist-p256", "ECDSA-P-256"),
            ("drbg_nopr_ctr_aes256", "CTR_DRBG-AES-256"),
            ("streebog512", "GOSTR3411-2012"),
            ("hmac(streebog256)", "HMAC-GOSTR3411-2012"),
        ] {
            let found = of_kernel(name, 0);
            assert_eq!(found, Some(vec![want.to_string()]), "{name}");
            let spec = names::parse(want).unwrap();
            assert_ne!(spec.family, crate::model::Family::Unknown, "{want}");
        }
        assert_eq!(
            of_kernel("authenc(hmac(sha1),cbc(aes))", 0),
            Some(vec!["HMAC-SHA-1".to_string(), "AES-CBC".to_string()])
        );
        let listed = |names: &[&str]| Some(names.iter().map(ToString::to_string).collect());
        assert_eq!(
            of_kernel("essiv(cbc(aes),sha256)", 0),
            listed(&["AES-CBC", "SHA-256"])
        );
        assert_eq!(
            of_kernel("essiv(authenc(hmac(sha256),cbc(aes)),sha256)", 0),
            listed(&["HMAC-SHA-256", "AES-CBC", "SHA-256"])
        );
        assert_eq!(
            of_kernel("authenc(hmac(sha256),cts(cbc(aes)))", 0),
            listed(&["HMAC-SHA-256", "AES-CTS"])
        );
        // Known, and without a judgement of this tool.
        assert_eq!(of_kernel("cbcmac(aes)", 0), listed(&["cbcmac(aes)"]));
        assert_eq!(of_kernel("cbcmac(des3_ede)", 0), listed(&["3DES-CBC-MAC"]));

        assert_eq!(
            entries_of_kernel("cbcmac(aes)"),
            [AlgorithmSpec::unknown("cbcmac(aes)")]
        );
        assert_eq!(
            of_kernel("adiantum(xchacha12,aes)", 0),
            listed(&["adiantum(xchacha12,aes)"])
        );
        assert_eq!(of_kernel("cts(cbc(cipher_null))", 0), Some(Vec::new()));
        let not_read: Vec<_> = PLAIN
            .iter()
            .filter(|(_, plain)| names::parse(plain).is_none())
            .collect();
        assert!(not_read.is_empty(), "{not_read:?}");
        for name in ["crc32c", "stdrng", "deflate", "ecb(cipher_null)"] {
            assert_eq!(of_kernel(name, 0), Some(Vec::new()), "{name}");
        }
        // What this tool does not know is said by its whole name.
        for name in [
            "adiantum(xchacha12,aes)",
            "cbc(khazad)",
            "ghash",
            "xcbc(sm4)",
            "rfc4543(ccm(aes))",
        ] {
            let entries = entries_of_kernel(name);
            assert_eq!(entries, [AlgorithmSpec::unknown(name)], "{name}");
        }
        for other in [
            "cbc(aes",
            "f(g(h(i(j(k(aes))))))",
            "",
            "drbg_nopr_ctr_aes512",
            // Ciphertext stealing goes around CBC, and a hash belongs to
            // ESSIV.
            "cts(ecb(aes))",
            "cts(cbc(aes)",
            "cts()",
            "essiv(cbc(aes))",
            "essiv(cbc(aes),foo)",
            "adiantum(aes)",
            "adiantum(xchacha12,foo)",
            "hctr2()",
        ] {
            assert_eq!(of_kernel(other, 0), None, "{other}");
        }
    }

    #[test]
    fn ciphertext_stealing_and_short_segments_are_modes_of_their_own() {
        for (call, want) in [
            ("EVP_CIPHER_fetch(NULL, \"AES-256-CBC-CTS\", NULL);", "AES-256-CTS@2"),
            ("EVP_CIPHER_fetch(NULL, \"AES-256-CBC\", NULL);", "AES-256-CBC@2"),
            ("c = EVP_aes_128_cfb8();", "AES-128-CFB8@2"),
            ("c = EVP_aes_128_cfb1();", "AES-128-CFB1@2"),
            ("c = EVP_aes_128_cfb128();", "AES-128-CFB@2"),
            ("c = EVP_des_ede3_cfb8();", "3DES-CFB8@2"),
            (
                "gcry_cipher_open(&h, GCRY_CIPHER_AES256, GCRY_CIPHER_MODE_CBC, GCRY_CIPHER_SECURE | GCRY_CIPHER_CBC_CTS);",
                "AES-256-CTS@2",
            ),
            (
                "gcry_cipher_open(&h, GCRY_CIPHER_AES256, GCRY_CIPHER_MODE_CBC, 0);",
                "AES-256-CBC@2",
            ),
            (
                "gcry_cipher_open(&h, GCRY_CIPHER_AES256, GCRY_CIPHER_MODE_CFB8, 0);",
                "AES-256-CFB8@2",
            ),
        ] {
            let text = format!("void f(void) {{\n{call} }}\n");
            assert_eq!(found("a.c", &text), [want], "{call}");
        }
        // No identifier of plain CBC or of CFB stands for them.
        for name in [
            "AES-256-CTS",
            "AES-128-CFB1",
            "AES-128-CFB8",
            "CAMELLIA-128-CTS",
            "DES-CFB8",
        ] {
            let spec = names::parse(name).unwrap();
            assert_eq!(spec.name(), name);
            assert_eq!(crate::knowledge::oids::of(&spec), None, "{name}");
        }
        for name in ["AES-256-CBC", "AES-128-CFB"] {
            let spec = names::parse(name).unwrap();
            assert!(crate::knowledge::oids::of(&spec).is_some(), "{name}");
        }
    }

    #[test]
    fn a_name_with_essiv_stands_beside_its_parts() {
        assert_eq!(
            symbol_of_kernel("AF_ALG", "essiv(cbc(aes),sha256)"),
            "AF_ALG essiv(cbc(aes),sha256)"
        );
        for other in [
            "cbc(aes)",
            "essiv(cbc(aes))",
            "essiv(cbc(aes),sha256",
            "essiv(",
            "",
        ] {
            assert_eq!(symbol_of_kernel("AF_ALG", other), "AF_ALG", "{other}");
        }
        let text = "void f(void) {\ncrypto_alloc_skcipher(\"essiv(cbc(aes),sha256)\", 0, 0); }\n";
        assert_eq!(found("a.c", text), ["AES-CBC@2", "SHA-256@2"]);
    }

    #[test]
    fn names_of_botan() {
        // The examples of the handbook.
        for (name, want) in [
            ("AES-128/CBC/PKCS7", "AES-128-CBC"),
            ("AES-256/CBC", "AES-256-CBC"),
            ("CBC(AES-128,PKCS7)", "AES-128-CBC"),
            ("AES-128/CBC/CTS", "AES-128-CTS"),
            ("CBC(AES-128,CTS)", "AES-128-CTS"),
            ("AES-192/CFB", "AES-192-CFB"),
            ("AES-128/CFB(8)", "AES-128-CFB8"),
            ("CFB(AES-128,8)", "AES-128-CFB8"),
            ("AES-128/CFB(128)", "AES-128-CFB"),
            ("AES-128/CFB(64)", "AES-128"),
            ("TripleDES/CFB(64)", "3DES-CFB"),
            ("AES-256/GCM", "AES-256-GCM"),
            ("AES-128/GCM(12)", "AES-128-GCM"),
            ("AES-128/CCM(8,2)", "AES-128-CCM"),
            ("AES-256/XTS", "AES-256-XTS"),
            ("Serpent/EAX", "Serpent-EAX"),
            ("CTR(AES-256,8)", "AES-256-CTR"),
            ("CTR-BE(AES-128)", "AES-128-CTR"),
            ("OFB(AES-256)", "AES-256-OFB"),
            ("TripleDES/CBC", "3DES-CBC"),
            ("ChaCha20Poly1305", "ChaCha20-Poly1305"),
            ("ChaCha(20)", "ChaCha20"),
            ("CMAC(AES-256)", "CMAC-AES-256"),
            ("GMAC(AES-256)", "AES-256-GMAC"),
            ("HMAC(SHA-256)", "HMAC-SHA-256"),
            ("SHA-3(256)", "SHA3-256"),
            ("SHA-3", "SHA3-512"),
            ("SHA-1", "SHA-1"),
            ("SHA-512-256", "SHA-512/256"),
            ("BLAKE2b(512)", "BLAKE2b-512"),
            ("Blake2b", "BLAKE2b-512"),
            ("SHAKE-128(128)", "SHAKE128"),
            ("PBKDF2(SHA-256)", "PBKDF2-SHA-256"),
            ("PBKDF2(HMAC(SHA-256))", "PBKDF2-SHA-256"),
            ("HKDF(HMAC(SHA-256))", "HKDF-SHA-256"),
            ("Argon2id", "Argon2id"),
        ] {
            let read = of_botan(name, 0).and_then(|name| names::parse(&name));
            assert_eq!(
                read.map(|spec| spec.name()).as_deref(),
                Some(want),
                "{name}"
            );
        }
        // Not known, or not the algorithm that the first word names.
        for name in [
            "ChaCha(12)",
            "Parallel(MD5,SHA-1)",
            "Truncated(SHAKE-128(256),42)",
            "AES-128/ABC",
            "HMAC(",
            "/",
            "",
            "a(b(c(d(e(f)))))",
        ] {
            let read = of_botan(name, 0).and_then(|name| names::parse(&name));
            assert_eq!(read, None, "{name}");
        }
    }

    fn c(body: &str) -> Vec<String> {
        found("a.c", &format!("void f(void) {{\n{body}\n}}\n"))
    }

    #[test]
    fn sizes_curves_and_paddings_of_openssl() {
        let mut wrong = Vec::new();
        for (text, want) in [
            (
                "k = EVP_PKEY_Q_keygen(NULL, NULL, \"RSA\", (size_t)1024);",
                "RSA-1024@2",
            ),
            (
                "k = EVP_PKEY_Q_keygen(NULL, NULL, \"EC\", \"P-256\");",
                "EC-P-256@2",
            ),
            ("k = EVP_RSA_gen(2048);", "RSA-2048@2"),
            ("k = EVP_EC_gen(\"P-384\");", "EC-P-384@2"),
            (
                "RSA_public_encrypt(n, in, out, rsa, RSA_PKCS1_OAEP_PADDING);",
                "RSA-OAEP-SHA-1@2",
            ),
            (
                "EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING);",
                "RSA-OAEP@2",
            ),
            (
                "EVP_PKEY_CTX_set_rsa_oaep_md(ctx, EVP_sha256());",
                "RSA-OAEP-SHA-256@2",
            ),
            (
                "EVP_PKEY_CTX_set_rsa_oaep_md_name(ctx, \"SHA2-384\", NULL);",
                "RSA-OAEP-SHA-384@2",
            ),
            ("EVP_PKEY_CTX_set_rsa_oaep_md(ctx, md);", "RSA-OAEP@2"),
            (
                "RSA_public_encrypt(n, in, out, rsa, (int)(RSA_NO_PADDING));",
                "RSA-NoPadding@2",
            ),
            (
                "RSA_private_encrypt(n, in, out, rsa, RSA_NO_PADDING);",
                "RSA-NoPadding@2",
            ),
            (
                "RSA_public_encrypt(n,\n in, out,\n rsa,\n RSA_NO_PADDING);",
                "RSA-NoPadding@2",
            ),
            (
                "RSA_public_encrypt(n, in, out, rsa, RSA_NO_PADDING",
                "RSA@2",
            ),
            ("RSA_public_encrypt(n, in, out, rsa, pad);", "RSA@2"),
            ("RSA_public_decrypt(n, in, out, rsa, pad);", "RSA@2"),
            (
                "r = EVP_RAND_fetch(NULL, \"CTR-DRBG\", NULL);",
                "CTR_DRBG@2",
            ),
            (
                "BCryptOpenAlgorithmProvider(&h, BCRYPT_RNG_ALGORITHM, NULL, 0);",
                "CTR_DRBG@2",
            ),
            (
                "mbedtls_ctr_drbg_seed(&d, mbedtls_entropy_func, &e, p, n);",
                "CTR_DRBG@2",
            ),
            ("e = EVP_des_ede3_cfb();", "3DES-CFB@2"),
            ("e = EVP_camellia_256_cfb();", "CAMELLIA-256-CFB@2"),
            ("t = crypto_alloc_shash(\"sha1\", 0, 0);", "SHA-1@2"),
            (
                "t = crypto_alloc_skcipher(\"ecb(des)\", 0, 0);",
                "DES-ECB@2",
            ),
        ] {
            let found = c(text);
            if !found.iter().any(|have| have == want) {
                wrong.push((text, want, found));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
        // The generator of the system, a checksum, a name of the program.
        for text in [
            "r = EVP_RAND_fetch(NULL, \"SEED-SRC\", NULL);",
            "t = crypto_alloc_shash(\"crc32c\", 0, 0);",
        ] {
            assert!(c(text).is_empty(), "{text}: {:?}", c(text));
        }
    }

    #[test]
    fn sockets_of_the_kernel_and_libraries_for_c_plus_plus() {
        let text = "struct sockaddr_alg sa = {\n .salg_family = AF_ALG,\n .salg_type = \"skcipher\",\n .salg_name = \"cbc(aes)\",\n};\nvoid f(void) {\n strcpy((char *)sa.salg_name, \"md5\");\n}\n";
        assert_eq!(found("a.c", text), ["AES-CBC@4", "MD5@7"]);
        let text = "#include <botan/hash.h>\nvoid f() {\n auto h = Botan::HashFunction::create_or_throw(\"SHA-1\");\n auto c = Botan::Cipher_Mode::create(\"AES-128/CBC/PKCS7\", d);\n auto o = Other::create(\"MD5\");\n auto p = Botan::HashFunction::create(\"Parallel(MD5,SHA-1)\");\n}\n";
        assert_eq!(
            found("a.cpp", text),
            [
                "AES-128-CBC@4",
                "SHA-1@3",
                "Unknown (Parallel(MD5,SHA-1))@6"
            ]
        );
        let text = "#include <cryptopp/modes.h>\nvoid f() {\n CBC_Mode<AES>::Encryption e;\n ECB_Mode<CryptoPP::DES>::Encryption d;\n HMAC<SHA256> m(k, n);\n std::vector<int> v;\n if (GCM < 3 && x > 2) {}\n}\n";
        assert_eq!(
            found("a.cpp", text),
            ["AES-CBC@3", "DES-ECB@4", "HMAC-SHA-256@5"]
        );
        // Without the library the same words are something else.
        assert!(found("a.cpp", "void f() {\n HMAC<SHA256> m(k, n);\n}\n").is_empty());
        // A name of the kernel that the program puts together.
        let text = "void f(void) {\n t = crypto_alloc_shash(name, 0, 0);\n}\n";
        assert_eq!(found("a.c", text), ["Unknown (chosen at run time)@2"]);
    }

    #[test]
    fn hostile_programs_end_soon() {
        let many = 20_000;
        for (name, text) in [
            (
                "a.java",
                "void f() { new PBEKeySpec(p, s, 1, 2); KeyStore.getInstance(\"JKS\"); } "
                    .repeat(many),
            ),
            (
                "a.java",
                format!(
                    "import org.jasypt.A; {}",
                    "x = new StandardPBEStringEncryptor(); x.setAlgorithm(y); ".repeat(many)
                ),
            ),
            (
                "a.java",
                format!("PBEKeySpec {}", "getInstance(".repeat(many)),
            ),
            (
                "a.cpp",
                format!(
                    "// botan cryptopp\nvoid f() {{ {}",
                    "a::b::create(HMAC<".repeat(many)
                ),
            ),
            (
                "a.c",
                format!(
                    "void f(void) {{ {} }}",
                    "sa.salg_name = \"cbc(aes)\"; crypto_alloc_shash(\"((((((\", 0); ".repeat(many)
                ),
            ),
            (
                "a.c",
                format!(
                    "void f(void) {{ crypto_alloc_shash(\"{}\"); }}",
                    "hmac(".repeat(many)
                ),
            ),
            (
                "a.rs",
                format!(
                    "use pbkdf2::pbkdf2_hmac; fn f() {{ {}",
                    "pbkdf2_hmac::<A<B<".repeat(many)
                ),
            ),
            (
                "a.go",
                format!(
                    "import \"golang.org/x/crypto/ssh\"\n{}",
                    "Ciphers: []string{\"a,b\", ".repeat(many)
                ),
            ),
            ("a.sh", "ssh -o -c ".repeat(many)),
            ("a.sh", format!("ssh -c {} h", "a,".repeat(many))),
        ] {
            let start = crate::worktime::used();
            let _ = found(name, &text);
            let took = crate::worktime::used().saturating_sub(start);
            assert!(
                took < std::time::Duration::from_secs(20),
                "{name} {}: {took:?}",
                text.get(..40).unwrap_or("")
            );
        }
    }

    #[test]
    fn names_that_calls_of_openssl_3_take_as_a_text() {
        for (body, want) in [
            (
                "EVP_DigestSignInit_ex(m, NULL, \"SHA256\", NULL, NULL, k, NULL);",
                "SHA-256@2",
            ),
            (
                "EVP_DigestVerifyInit_ex(m, NULL, kind, NULL, NULL, k, NULL);",
                "Unknown (chosen at run time)@2",
            ),
            (
                "EVP_PKEY_CTX_set_group_name(x, \"prime256v1\");",
                "EC-P-256@2",
            ),
            (
                "EVP_Q_mac(NULL, \"HMAC\", NULL, \"SHA256\", NULL, k, 1, d, 1, o, 1, 0);",
                "HMAC-SHA-256@2",
            ),
            (
                "EVP_Q_mac(NULL, \"CMAC\", NULL, \"AES-256-CBC\", NULL, k, 1, d, 1, o, 1, 0);",
                "CMAC-AES-256@2",
            ),
            (
                "EVP_Q_mac(NULL, \"POLY1305\", NULL, NULL, NULL, k, 1, d, 1, o, 1, 0);",
                "Poly1305@2",
            ),
        ] {
            assert_eq!(c(body), [want], "{body}");
        }
        // Ed25519 has no hash to choose.
        let none = c("EVP_DigestSignInit_ex(m, NULL, NULL, NULL, NULL, k, NULL);");
        assert!(none.is_empty(), "{none:?}");
    }

    #[test]
    fn classes_and_schemes_of_cryptopp() {
        let cpp = |body: &str| {
            found(
                "a.cpp",
                &format!("#include <cryptopp/rsa.h>\nvoid f() {{\n{body}\n}}\n"),
            )
        };
        for (body, want) in [
            ("SHA256 hash;", "SHA-256@3"),
            ("CryptoPP::Weak::MD5 hash;", "MD5@3"),
            ("RSASSA_PKCS1v15_SHA_Signer s(k);", "RSA-PKCS1-1.5-SHA-1@3"),
            ("RSASS<PSS, SHA256>::Signer s(k);", "RSA-PSS-SHA-256@3"),
            (
                "RSASS<PKCS1v15, Weak::MD5>::Verifier s(k);",
                "RSA-PKCS1-1.5-MD5@3",
            ),
            ("RSAES<OAEP<SHA1> >::Encryptor e(k);", "RSA-OAEP-SHA-1@3"),
            (
                "RSAES<OAEP<CryptoPP::SHA256>>::Encryptor e(k);",
                "RSA-OAEP-SHA-256@3",
            ),
            ("RSAES<PKCS1v15>::Decryptor d(k);", "RSA-PKCS1-1.5@3"),
            ("ECDSA<ECP, SHA384>::PrivateKey k;", "ECDSA-SHA-384@3"),
        ] {
            assert_eq!(cpp(body), [want], "{body}");
        }
        for body in [
            "RSASS<S, H>::Signer s(k);",
            "x.SHA256 = 1;",
            "class SHA256; class SHA256 x;",
            "return SHA256;",
        ] {
            let all = cpp(body);
            assert!(all.is_empty(), "{body}: {all:?}");
        }
        // Without the library, and with a class of the program.
        let text = "#include <own.h>\nvoid f() { SHA256 hash; }\n";
        assert!(found("a.cpp", text).is_empty());
        let text = "#include <cryptopp/aes.h>\nclass SHA256 { };\nvoid f() { SHA256 hash; }\n";
        assert!(found("a.cpp", text).is_empty());
        for (_, algorithm) in OF_CRYPTOPP_ALONE {
            assert!(names::parse(algorithm).is_some(), "{algorithm}");
        }
    }

    #[test]
    fn ciphers_and_keys_of_cryptopp() {
        let cpp = |body: &str| {
            found(
                "a.cpp",
                &format!("#include <cryptopp/des.h>\nvoid f() {{\n{body}\n}}\n"),
            )
        };
        for (body, want) in [
            ("CryptoPP::Weak::ARC4 r;", "RC4@3"),
            ("Weak1::MARC4 r(key, 16);", "RC4@3"),
            ("Weak::ARC4::Encryption b(key, 16);", "RC4@3"),
            ("DES::Encryption c(key, 8);", "DES@3"),
            ("auto *c = new CryptoPP::DES::Decryption(key);", "DES@3"),
            ("DESEncryption c(key);", "DES@3"),
            (
                "auto c = std::make_unique<CryptoPP::DES::Encryption>(key, 8);",
                "DES@3",
            ),
            ("auto c = std::make_shared<Weak::ARC4>();", "RC4@3"),
            ("DES_EDE3::Encryption\n d(key, 24);", "3DES@3"),
            ("Salsa20::Encryption h;", "Salsa20@3"),
            ("Weak::MD4 h;", "MD4@3"),
            (
                "InvertibleRSAFunction g; g.GenerateRandomWithKeySize(rng, 1024);",
                "RSA-1024@3",
            ),
            (
                "CryptoPP::RSA::PrivateKey k;\nk.Initialize(rng, 1024);",
                "RSA-1024@4",
            ),
            (
                "const int bits = 1024; RSA::PrivateKey k;\nk.GenerateRandomWithKeySize(rng, bits);",
                "RSA-1024@4",
            ),
            (
                "RSA::PrivateKey k;\nk.GenerateRandomWithKeySize(rng, n);",
                "RSA@4",
            ),
            (
                "DSA::PrivateKey k;\nk.GenerateRandomWithKeySize(rng, 1024);",
                "DSA-1024@4",
            ),
            (
                "RSASSA_PKCS1v15_SHA_Signer s(rng, 1024);",
                "RSA-PKCS1-1.5-SHA-1-1024@3",
            ),
            (
                "RSAES<OAEP<SHA1> >::Decryptor d(rng, 1024);",
                "RSA-OAEP-SHA-1-1024@3",
            ),
        ] {
            assert_eq!(cpp(body), [want], "{body}");
        }
        for body in [
            "// DES::Encryption c(key, 8);",
            "const char *t = \"DES::Encryption c(key, 8);\";",
            "int n = DES::DEFAULT_KEYLENGTH + ARC4::BLOCKSIZE;",
            "g(sizeof(DES::Encryption));",
            "std::unique_ptr<DES::Encryption> c;",
            "auto c = std::make_unique<mine::DES::Encryption>(key, 8);",
            "mine::DES::Encryption c(key, 8);",
            "x.DES::Encryption c;",
            "key.GenerateRandomWithKeySize(rng, 1024);",
            "Mine key; key.GenerateRandomWithKeySize(rng, 1024);",
            "{ RSA::PrivateKey key; } key.GenerateRandomWithKeySize(rng, 1024);",
            "RSA::PublicKey key; key.Initialize(n, 1024);",
            "RSA::PrivateKey key; key.Initialize(n, 1024, d);",
            "DES::Encryption",
        ] {
            let all = cpp(body);
            assert!(all.is_empty(), "{body}: {all:?}");
        }
        // Classes of the program, a parameter, and another name for the space.
        let head = "#include <cryptopp/aes.h>\n";
        for (text, want) in [
            (
                "struct DES { class Encryption; };\nvoid f() { DES::Encryption c(k); }\n",
                &[][..],
            ),
            ("class ARC4 { };\nvoid f() { ARC4 c; }\n", &[][..]),
            (
                "namespace C = CryptoPP;\nvoid f() { C::DES::Encryption c(k); }\n",
                &["DES@3"][..],
            ),
            (
                "void f(RSA::PrivateKey &k) {\n k.GenerateRandomWithKeySize(r, 1024); }\n",
                &["RSA-1024@3"][..],
            ),
        ] {
            assert_eq!(found("a.cpp", &format!("{head}{text}")), want, "{text}");
        }
        assert!(found(
            "a.cpp",
            "#include <own.h>\nvoid f() { DES::Encryption c(k); }\n"
        )
        .is_empty());
        for (_, algorithm) in CIPHERS_OF_CRYPTOPP.iter().chain(OBJECTS_OF_CRYPTOPP) {
            let known = names::parse(algorithm).is_some() || *algorithm == "XSalsa20";
            assert!(known, "{algorithm}");
        }
    }
}
