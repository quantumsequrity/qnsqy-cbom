//! The names that the libraries of .NET give to algorithms.
//!
//! They are from the library itself, <https://github.com/dotnet/runtime>
//! (`src/libraries/*/ref/*.cs` and
//! `src/libraries/Common/src/System/Security/Cryptography`), and from its
//! documentation, <https://github.com/dotnet/dotnet-api-docs>. The file that a
//! table is from stands above it.

use super::calls::DOTNET_CLASSES;
use super::classes::ByName;
use crate::model::Function;

/// The classes that stand for one algorithm in one use, whatever they are
/// given.
const WITH_ONE_USE: &[(&str, &str, Function)] = &[
    ("Kmac128", "KMAC128", Function::Tag),
    ("KmacXof128", "KMAC128", Function::Tag),
    ("Kmac256", "KMAC256", Function::Tag),
    ("KmacXof256", "KMAC256", Function::Tag),
    // `mactripledes.cs`: the last block of 3DES in the mode CBC from an IV of
    // zeros. That is CBC-MAC, not CMAC.
    ("MACTripleDES", "3DES-CBC-MAC", Function::Tag),
    // Its method `SetHashAlgorithm` takes SHA-1 only.
    ("DSASignatureFormatter", "DSA-SHA-1", Function::Sign),
    ("DSASignatureDeformatter", "DSA-SHA-1", Function::Verify),
    (
        "RSAPKCS1SignatureFormatter",
        "RSASSA-PKCS1-v1_5",
        Function::Sign,
    ),
    (
        "RSAPKCS1SignatureDeformatter",
        "RSASSA-PKCS1-v1_5",
        Function::Verify,
    ),
    // They call `Encrypt` and `Decrypt` with `OaepSHA1`.
    (
        "RSAOAEPKeyExchangeFormatter",
        "RSA-OAEP-SHA-1",
        Function::Encrypt,
    ),
    (
        "RSAOAEPKeyExchangeDeformatter",
        "RSA-OAEP-SHA-1",
        Function::Decrypt,
    ),
    (
        "RSAPKCS1KeyExchangeFormatter",
        "RSAES-PKCS1-v1_5",
        Function::Encrypt,
    ),
    (
        "RSAPKCS1KeyExchangeDeformatter",
        "RSAES-PKCS1-v1_5",
        Function::Decrypt,
    ),
];

/// The algorithm and the use of a class that has one of each.
pub(super) fn with_one_use(class: &str) -> Option<(&'static str, Function)> {
    WITH_ONE_USE
        .iter()
        .find(|(known, ..)| *known == class)
        .map(|(_, algorithm, function)| (*algorithm, *function))
}

/// What a class of `System.Security.Cryptography` says by its name alone, for
/// a compiled program that names it.
pub(crate) fn by_name(class: &str) -> Option<ByName> {
    if let Some((algorithm, function)) = with_one_use(class) {
        return Some(ByName::Used(algorithm, function));
    }
    DOTNET_CLASSES
        .iter()
        .chain(SIGNERS)
        .find(|(known, _)| *known == class)
        .map(|(_, algorithm)| ByName::One(algorithm))
}

/// The names that `HashAlgorithmName` has for hash functions.
pub(super) const HASHES: &[(&str, &str)] = &[
    ("MD5", "MD5"),
    ("SHA1", "SHA-1"),
    ("SHA256", "SHA-256"),
    ("SHA384", "SHA-384"),
    ("SHA512", "SHA-512"),
    ("SHA3_256", "SHA3-256"),
    ("SHA3_384", "SHA3-384"),
    ("SHA3_512", "SHA3-512"),
];

/// `CngAlgorithm.cs`
pub(super) const CNG: &[(&str, &str)] = &[
    ("Rsa", "RSA"),
    ("ECDiffieHellman", "ECDH"),
    ("ECDiffieHellmanP256", "ECDH-P-256"),
    ("ECDiffieHellmanP384", "ECDH-P-384"),
    ("ECDiffieHellmanP521", "ECDH-P-521"),
    ("ECDsa", "ECDSA"),
    ("ECDsaP256", "ECDSA-P-256"),
    ("ECDsaP384", "ECDSA-P-384"),
    ("ECDsaP521", "ECDSA-P-521"),
    ("MD5", "MD5"),
    ("Sha1", "SHA-1"),
    ("Sha256", "SHA-256"),
    ("Sha384", "SHA-384"),
    ("Sha512", "SHA-512"),
    ("MLDsa", "ML-DSA"),
    ("MLKem", "ML-KEM"),
    ("SlhDsa", "SLH-DSA"),
];

/// `ECCurve.NamedCurves.cs`
pub(super) const CURVES: &[&str] = &[
    "brainpoolP160r1",
    "brainpoolP160t1",
    "brainpoolP192r1",
    "brainpoolP192t1",
    "brainpoolP224r1",
    "brainpoolP224t1",
    "brainpoolP256r1",
    "brainpoolP256t1",
    "brainpoolP320r1",
    "brainpoolP320t1",
    "brainpoolP384r1",
    "brainpoolP384t1",
    "brainpoolP512r1",
    "brainpoolP512t1",
    "nistP256",
    "nistP384",
    "nistP521",
];

/// `MLKemAlgorithm.cs`, `MLDsaAlgorithm.cs`, `SlhDsaAlgorithm.cs`: the class
/// and its parameter sets.
pub(super) const PARAMETER_SETS: &[(&str, &str, &str)] = &[
    ("MLKemAlgorithm", "MLKem512", "ML-KEM-512"),
    ("MLKemAlgorithm", "MLKem768", "ML-KEM-768"),
    ("MLKemAlgorithm", "MLKem1024", "ML-KEM-1024"),
    ("MLDsaAlgorithm", "MLDsa44", "ML-DSA-44"),
    ("MLDsaAlgorithm", "MLDsa65", "ML-DSA-65"),
    ("MLDsaAlgorithm", "MLDsa87", "ML-DSA-87"),
    ("SlhDsaAlgorithm", "SlhDsaSha2_128s", "SLH-DSA-SHA2-128s"),
    ("SlhDsaAlgorithm", "SlhDsaSha2_128f", "SLH-DSA-SHA2-128f"),
    ("SlhDsaAlgorithm", "SlhDsaSha2_192s", "SLH-DSA-SHA2-192s"),
    ("SlhDsaAlgorithm", "SlhDsaSha2_192f", "SLH-DSA-SHA2-192f"),
    ("SlhDsaAlgorithm", "SlhDsaSha2_256s", "SLH-DSA-SHA2-256s"),
    ("SlhDsaAlgorithm", "SlhDsaSha2_256f", "SLH-DSA-SHA2-256f"),
    ("SlhDsaAlgorithm", "SlhDsaShake128s", "SLH-DSA-SHAKE-128s"),
    ("SlhDsaAlgorithm", "SlhDsaShake128f", "SLH-DSA-SHAKE-128f"),
    ("SlhDsaAlgorithm", "SlhDsaShake192s", "SLH-DSA-SHAKE-192s"),
    ("SlhDsaAlgorithm", "SlhDsaShake192f", "SLH-DSA-SHAKE-192f"),
    ("SlhDsaAlgorithm", "SlhDsaShake256s", "SLH-DSA-SHAKE-256s"),
    ("SlhDsaAlgorithm", "SlhDsaShake256f", "SLH-DSA-SHAKE-256f"),
];

/// `CompositeMLDsaAlgorithm.cs`: each with the name that the library gives it.
pub(super) const COMPOSITES: &[(&str, &str)] = &[
    ("MLDsa44WithRSA2048Pss", "MLDSA44-RSA2048-PSS-SHA256"),
    ("MLDsa44WithRSA2048Pkcs15", "MLDSA44-RSA2048-PKCS15-SHA256"),
    ("MLDsa44WithEd25519", "MLDSA44-Ed25519-SHA512"),
    ("MLDsa44WithECDsaP256", "MLDSA44-ECDSA-P256-SHA256"),
    ("MLDsa65WithRSA3072Pss", "MLDSA65-RSA3072-PSS-SHA512"),
    ("MLDsa65WithRSA3072Pkcs15", "MLDSA65-RSA3072-PKCS15-SHA512"),
    ("MLDsa65WithRSA4096Pss", "MLDSA65-RSA4096-PSS-SHA512"),
    ("MLDsa65WithRSA4096Pkcs15", "MLDSA65-RSA4096-PKCS15-SHA512"),
    ("MLDsa65WithECDsaP256", "MLDSA65-ECDSA-P256-SHA512"),
    ("MLDsa65WithECDsaP384", "MLDSA65-ECDSA-P384-SHA512"),
    (
        "MLDsa65WithECDsaBrainpoolP256r1",
        "MLDSA65-ECDSA-brainpoolP256r1-SHA512",
    ),
    ("MLDsa65WithEd25519", "MLDSA65-Ed25519-SHA512"),
    ("MLDsa87WithECDsaP384", "MLDSA87-ECDSA-P384-SHA512"),
    (
        "MLDsa87WithECDsaBrainpoolP384r1",
        "MLDSA87-ECDSA-brainpoolP384r1-SHA512",
    ),
    ("MLDsa87WithEd448", "MLDSA87-Ed448-SHAKE256"),
    ("MLDsa87WithRSA3072Pss", "MLDSA87-RSA3072-PSS-SHA512"),
    ("MLDsa87WithRSA4096Pss", "MLDSA87-RSA4096-PSS-SHA512"),
    ("MLDsa87WithECDsaP521", "MLDSA87-ECDSA-P521-SHA512"),
];

/// `CompositeMLKemAlgorithm.cs`: each with the name that the library gives it.
pub(super) const COMPOSITE_KEMS: &[(&str, &str)] = &[
    ("MLKem768WithRsaOaep2048", "MLKEM768-RSA2048-SHA3-256"),
    ("MLKem768WithRsaOaep3072", "MLKEM768-RSA3072-SHA3-256"),
    ("MLKem768WithRsaOaep4096", "MLKEM768-RSA4096-SHA3-256"),
    ("MLKem768WithX25519", "MLKEM768-X25519-SHA3-256"),
    (
        "MLKem768WithECDiffieHellmanP256",
        "MLKEM768-ECDH-P256-SHA3-256",
    ),
    (
        "MLKem768WithECDiffieHellmanP384",
        "MLKEM768-ECDH-P384-SHA3-256",
    ),
    (
        "MLKem768WithECDiffieHellmanBrainpoolP256r1",
        "MLKEM768-ECDH-brainpoolP256r1-SHA3-256",
    ),
    ("MLKem1024WithRsaOaep3072", "MLKEM1024-RSA3072-SHA3-256"),
    (
        "MLKem1024WithECDiffieHellmanP384",
        "MLKEM1024-ECDH-P384-SHA3-256",
    ),
    (
        "MLKem1024WithECDiffieHellmanBrainpoolP384r1",
        "MLKEM1024-ECDH-brainpoolP384r1-SHA3-256",
    ),
    ("MLKem1024WithX448", "MLKEM1024-X448-SHA3-256"),
    (
        "MLKem1024WithECDiffieHellmanP521",
        "MLKEM1024-ECDH-P521-SHA3-256",
    ),
];

/// `RSAEncryptionPadding.cs`
pub(super) const FOR_ENCRYPTION: &[(&str, &str)] = &[
    ("Pkcs1", "RSAES-PKCS1-v1_5"),
    ("OaepSHA1", "RSA-OAEP-SHA-1"),
    ("OaepSHA256", "RSA-OAEP-SHA-256"),
    ("OaepSHA384", "RSA-OAEP-SHA-384"),
    ("OaepSHA512", "RSA-OAEP-SHA-512"),
    ("OaepSHA3_256", "RSA-OAEP-SHA3-256"),
    ("OaepSHA3_384", "RSA-OAEP-SHA3-384"),
    ("OaepSHA3_512", "RSA-OAEP-SHA3-512"),
];

/// `RSASignaturePadding.cs`
pub(super) const FOR_SIGNATURES: &[(&str, &str)] =
    &[("Pkcs1", "RSASSA-PKCS1-v1_5"), ("Pss", "RSA-PSS")];

/// The documentation of `PbeEncryptionAlgorithm`: the cipher, and the function
/// that makes its key where it is not PBKDF2.
pub(super) const OF_PASSWORDS: &[(&str, &str, &str)] = &[
    ("Aes128Cbc", "AES-128-CBC", "PBKDF2-HMAC"),
    ("Aes192Cbc", "AES-192-CBC", "PBKDF2-HMAC"),
    ("Aes256Cbc", "AES-256-CBC", "PBKDF2-HMAC"),
    ("TripleDes3KeyPkcs12", "3DES-CBC", "PKCS12-KDF"),
];

/// The documentation of `Pkcs12ExportPbeParameters`.
pub(super) const OF_KEY_STORES: &[(&str, &[&str])] = &[
    ("Pkcs12TripleDesSha1", &["3DES-CBC", "PKCS12-KDF-SHA-1"]),
    ("Pbes2Aes256Sha256", &["AES-256-CBC", "PBKDF2-HMAC-SHA-256"]),
];

/// The name of RSA with the padding of PKCS #1 v1.5 in encryption of XML.
pub(super) const RSA15_OF_XML: &str = "http://www.w3.org/2001/04/xmlenc#rsa-1_5";

/// The constants of `SignedXml.cs` and `EncryptedXml.cs` for algorithms, with
/// the name that each stands for.
pub(super) const OF_XML: &[(&str, &str)] = &[
    ("XmlDsigSHA1Url", "http://www.w3.org/2000/09/xmldsig#sha1"),
    (
        "XmlDsigDSAUrl",
        "http://www.w3.org/2000/09/xmldsig#dsa-sha1",
    ),
    (
        "XmlDsigRSASHA1Url",
        "http://www.w3.org/2000/09/xmldsig#rsa-sha1",
    ),
    (
        "XmlDsigHMACSHA1Url",
        "http://www.w3.org/2000/09/xmldsig#hmac-sha1",
    ),
    (
        "XmlDsigSHA256Url",
        "http://www.w3.org/2001/04/xmlenc#sha256",
    ),
    (
        "XmlDsigRSASHA256Url",
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
    ),
    (
        "XmlDsigSHA384Url",
        "http://www.w3.org/2001/04/xmldsig-more#sha384",
    ),
    (
        "XmlDsigRSASHA384Url",
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384",
    ),
    (
        "XmlDsigSHA512Url",
        "http://www.w3.org/2001/04/xmlenc#sha512",
    ),
    (
        "XmlDsigRSASHA512Url",
        "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512",
    ),
    ("XmlEncDESUrl", "http://www.w3.org/2001/04/xmlenc#des-cbc"),
    (
        "XmlEncTripleDESUrl",
        "http://www.w3.org/2001/04/xmlenc#tripledes-cbc",
    ),
    (
        "XmlEncAES128Url",
        "http://www.w3.org/2001/04/xmlenc#aes128-cbc",
    ),
    (
        "XmlEncAES192Url",
        "http://www.w3.org/2001/04/xmlenc#aes192-cbc",
    ),
    (
        "XmlEncAES256Url",
        "http://www.w3.org/2001/04/xmlenc#aes256-cbc",
    ),
    ("XmlEncRSA15Url", RSA15_OF_XML),
    (
        "XmlEncRSAOAEPUrl",
        "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p",
    ),
    (
        "XmlEncTripleDESKeyWrapUrl",
        "http://www.w3.org/2001/04/xmlenc#kw-tripledes",
    ),
    (
        "XmlEncAES128KeyWrapUrl",
        "http://www.w3.org/2001/04/xmlenc#kw-aes128",
    ),
    (
        "XmlEncAES192KeyWrapUrl",
        "http://www.w3.org/2001/04/xmlenc#kw-aes192",
    ),
    (
        "XmlEncAES256KeyWrapUrl",
        "http://www.w3.org/2001/04/xmlenc#kw-aes256",
    ),
    ("XmlEncSHA256Url", "http://www.w3.org/2001/04/xmlenc#sha256"),
    ("XmlEncSHA512Url", "http://www.w3.org/2001/04/xmlenc#sha512"),
];

/// The versions of `SslProtocols` and `SecurityProtocolType`, with their
/// numbers. `SslProtocols.Default` is SSL 3.0 and TLS 1.0.
pub(super) const VERSIONS: &[(&str, u32, &[&str])] = &[
    ("Ssl2", 12, &["2.0"]),
    ("Ssl3", 48, &["3.0"]),
    ("Tls", 192, &["1.0"]),
    ("Default", 240, &["3.0", "1.0"]),
    ("Tls11", 768, &["1.1"]),
    ("Tls12", 3072, &["1.2"]),
    ("Tls13", 12288, &["1.3"]),
];

/// The methods that encrypt in one call: `aes.EncryptCbc(data, iv)`.
pub(super) const IN_ONE_CALL: &[(&str, &str)] = &[
    ("EncryptCbc", "CBC"),
    ("DecryptCbc", "CBC"),
    ("TryEncryptCbc", "CBC"),
    ("TryDecryptCbc", "CBC"),
    ("EncryptEcb", "ECB"),
    ("DecryptEcb", "ECB"),
    ("TryEncryptEcb", "ECB"),
    ("TryDecryptEcb", "ECB"),
    ("EncryptCfb", "CFB"),
    ("DecryptCfb", "CFB"),
    ("TryEncryptCfb", "CFB"),
    ("TryDecryptCfb", "CFB"),
];

/// The last names of calls and properties that are read.
pub(super) const WORDS: &[&str] = &[
    "Create",
    "CreateDecryptor",
    "CreateEncryptor",
    "CreateForECDsa",
    "CreateForRSA",
    "CreateFromData",
    "CreateFromHash",
    "CreateFromSignerInfo",
    "CreateHMAC",
    "CreateHash",
    "DangerousAcceptAnyServerCertificateValidator",
    "Decrypt",
    "DeriveBytes",
    "DeriveKey",
    "DigestMethod",
    "Encrypt",
    "Expand",
    "Extract",
    "GenerateKey",
    "GetBytes",
    "GetCertHash",
    "GetCertHashString",
    "HashData",
    "HashDataAsync",
    "HmacData",
    "HmacDataAsync",
    "KeyAlgorithm",
    "Mode",
    "Pbkdf2",
    "RemoteCertificateValidationCallback",
    "SealWithMac",
    "SecurityProtocol",
    "SecurityProtocolType",
    "ServerCertificateCustomValidationCallback",
    "ServerCertificateValidationCallback",
    "SignData",
    "SignHash",
    "SignatureMethod",
    "SslProtocols",
    "TryDecrypt",
    "TryEncrypt",
    "TryGetCertHash",
    "TryHashData",
    "TryHmacData",
    "TrySignData",
    "TrySignHash",
    "VerifyData",
    "VerifyHash",
    "VerifyHmac",
    "VerifyHmacAsync",
];

/// The classes whose objects or methods are read by themselves, beyond those
/// that stand for one algorithm ([`super::calls::DOTNET_CLASSES`]).
pub(super) const CLASSES: &[&str] = &[
    "AesCcm",
    "AesGcm",
    "CertificateRequest",
    "ChaCha20Poly1305",
    "CipherSuitesPolicy",
    "CngKey",
    "CompositeMLDsa",
    "CompositeMLKem",
    "CoseSigner",
    "CryptographicOperations",
    "DSA",
    "DSACng",
    "DSACryptoServiceProvider",
    "DSAOpenSsl",
    "DSASignatureDeformatter",
    "DSASignatureFormatter",
    "ECDiffieHellman",
    "ECDiffieHellmanCng",
    "ECDsa",
    "ECDsaCng",
    "EncryptionMethod",
    "HKDF",
    "IncrementalHash",
    "KeyDerivation",
    "Kmac128",
    "Kmac256",
    "KmacXof128",
    "KmacXof256",
    "MACTripleDES",
    "MLDsa",
    "MLKem",
    "PbeParameters",
    "RSA",
    "RSACng",
    "RSACryptoServiceProvider",
    "RSAOAEPKeyExchangeDeformatter",
    "RSAOAEPKeyExchangeFormatter",
    "RSAOpenSsl",
    "RSAPKCS1KeyExchangeDeformatter",
    "RSAPKCS1KeyExchangeFormatter",
    "RSAPKCS1SignatureDeformatter",
    "RSAPKCS1SignatureFormatter",
    "Rfc2898DeriveBytes",
    "Rfc3161TimestampRequest",
    "SP800108HmacCounterKdf",
    "SlhDsa",
    "SslStream",
    "X25519DiffieHellman",
    "X509SignatureGenerator",
];

/// Classes whose objects sign, by what they sign with.
pub(super) const SIGNERS: &[(&str, &str)] = &[
    ("ECDsa", "ECDSA"),
    ("ECDsaCng", "ECDSA"),
    ("ECDsaOpenSsl", "ECDSA"),
    ("DSA", "DSA"),
    ("DSACng", "DSA"),
    ("DSACryptoServiceProvider", "DSA"),
    ("DSAOpenSsl", "DSA"),
    ("RSA", "RSA"),
    ("RSACng", "RSA"),
    ("RSACryptoServiceProvider", "RSA"),
    ("RSAOpenSsl", "RSA"),
];

/// Whether a word can be a parameter set of Bouncy Castle for C#
/// (`ml_kem_768`, `MLDSA44_RSA2048_PSS_SHA256`): the folder
/// crypto/src/crypto/parameters of <https://github.com/bcgit/bc-csharp>.
pub(super) fn is_parameter_set(word: &[u8]) -> bool {
    [&b"ml_kem_"[..], b"ml_dsa_", b"slh_dsa_", b"MLDSA"]
        .iter()
        .any(|start| word.starts_with(start))
}

/// The words of which one stands in every file that uses something of this
/// module, beyond those of the tables.
pub(super) const QUICK: &str = concat!(
    r"Shake|Kmac|HKDF|Pbkdf2|ChaCha20|MLKem|MLDsa|SlhDsa|\bCng|NamedCurves|X25519|CertHash|",
    r"SslProtocols|SecurityProtocol|SslStream|slh_dsa_|MLDSA[468]|CertificateValidation|CertificateCustomValidation|",
    r"AnyServerCertificate|www\.w3\.org/200|SignedXml|EncryptedXml|ml_kem_|ml_dsa_|CipherSuitesPolicy|",
    r"CounterKdf|Aes(?:Gcm|Ccm)|CryptographicOperations|Pkcs12|CertificateRequest|CoseSigner|",
    r"EncryptionMethod|IncrementalHash|KeyDerivation|PbeParameters|TimestampRequest|",
    r"X509SignatureGenerator",
);

/// The last names that are looked at.
pub(super) fn last_names() -> impl Iterator<Item = &'static str> {
    let of_tables = [
        HASHES,
        CNG,
        COMPOSITES,
        COMPOSITE_KEMS,
        FOR_ENCRYPTION,
        FOR_SIGNATURES,
        IN_ONE_CALL,
        OF_XML,
    ];
    WORDS
        .iter()
        .chain(CLASSES)
        .copied()
        .chain(CURVES.iter().copied())
        .chain(PARAMETER_SETS.iter().map(|(_, name, _)| *name))
        .chain(OF_KEY_STORES.iter().map(|(name, _)| *name))
        .chain(VERSIONS.iter().map(|(name, _, _)| *name))
        .chain(
            of_tables
                .into_iter()
                .flat_map(|table| table.iter().map(|(name, _)| *name)),
        )
}

/// The names of the tables as they stand in a file, with their classes.
#[cfg(test)]
pub(super) fn written() -> Vec<String> {
    let mut all: Vec<String> = CLASSES.iter().map(|class| (*class).to_string()).collect();
    for (class, table) in [
        ("HashAlgorithmName", HASHES),
        ("CngAlgorithm", CNG),
        ("CompositeMLDsaAlgorithm", COMPOSITES),
        ("CompositeMLKemAlgorithm", COMPOSITE_KEMS),
        ("RSAEncryptionPadding", FOR_ENCRYPTION),
        ("RSASignaturePadding", FOR_SIGNATURES),
        ("SignedXml", OF_XML),
        ("EncryptedXml", OF_XML),
    ] {
        all.extend(table.iter().map(|(name, _)| format!("{class}.{name}")));
    }
    all.extend(CURVES.iter().map(|curve| format!("NamedCurves.{curve}")));
    all.extend(
        PARAMETER_SETS
            .iter()
            .map(|(class, name, _)| format!("{class}.{name}")),
    );
    all.extend(
        OF_KEY_STORES
            .iter()
            .map(|(name, _)| format!("Pkcs12ExportPbeParameters.{name}")),
    );
    all.extend(
        VERSIONS
            .iter()
            .map(|(name, _, _)| format!("SslProtocols.{name}")),
    );
    for call in [
        "certificate.GetCertHash()",
        "certificate.TryGetCertHash(",
        "builder.SealWithMac(password, HashAlgorithmName",
        "SecurityProtocol = 3072",
        "handler.ServerCertificateCustomValidationCallback =",
        "ServicePointManager.ServerCertificateValidationCallback =",
        "options.RemoteCertificateValidationCallback =",
        "HttpClientHandler.DangerousAcceptAnyServerCertificateValidator",
        "DigestMethod = \"http://www.w3.org/2001/04/xmlenc#sha256\"",
        "MLKemParameters.ml_kem_768",
        "MLDsaParameters.ml_dsa_44",
        "SlhDsaParameters.slh_dsa_sha2_128s",
        "CompositeMLDsaParameters.MLDSA44_RSA2048_PSS_SHA256",
    ] {
        all.push(call.to_string());
    }
    all
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::knowledge::names;

    #[test]
    fn every_name_of_the_tables_is_read() {
        let of_tables = [
            HASHES,
            CNG,
            COMPOSITES,
            FOR_ENCRYPTION,
            FOR_SIGNATURES,
            OF_XML,
        ];
        let mut all: Vec<String> = of_tables
            .iter()
            .flat_map(|table| table.iter().map(|(_, name)| (*name).to_string()))
            .collect();
        all.extend(CURVES.iter().map(|curve| format!("EC-{curve}")));
        all.extend(
            PARAMETER_SETS
                .iter()
                .map(|(_, _, name)| (*name).to_string()),
        );
        for (_, cipher, derives) in OF_PASSWORDS {
            all.push((*cipher).to_string());
            all.push(format!("{derives}-SHA-256"));
        }
        for (_, names) in OF_KEY_STORES {
            all.extend(names.iter().map(|name| (*name).to_string()));
        }
        for name in all {
            assert!(
                name == RSA15_OF_XML || names::parse(&name).is_some(),
                "{name}"
            );
        }
    }
}
