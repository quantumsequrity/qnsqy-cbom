//! Post-quantum algorithms in programs, by the calls, constants and types of
//! the libraries that have them.
//!
//! The names themselves are read by [`crate::knowledge::pq_names`]. What is
//! older than the standards keeps its own name: Kyber is not ML-KEM.
//!
//! The calls are from the headers, the source or the documentation of each
//! library, which is named beside its table.

use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::sync::LazyLock;

use regex::bytes::Regex;

use super::rust_names::Others;
use super::split::Kind;
use super::{said, Code, Language, Outcome, Value};
use crate::knowledge::{candidates, names, pq_names, tls_names};
use crate::model::{AlgorithmSpec, Family, Function};

/// Words of which one stands in every file that uses one of the libraries.
pub(super) const QUICK_WORDS: &str = r"(?i:oqs|openquantumsafe|ml[-_]?kem|ml[-_]?dsa|slh[-_]?dsa|mlk_|mld_|kyber|dilithium|sphincs|falcon|frodo|mceliece|cmce|hqc|bike|ntru|x[-_]?wing|crypto_kem|cloudflare/circl|filippo\.io)";

static QUICK: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(QUICK_WORDS).ok());

/// `#include <mlkem_native/mlkem_native.h>`, `#include "sodium.h"`: the
/// header that says whose a function with a common name is.
static HEADER: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r#"(?m)^[ \t]*#[ \t]*include[ \t]*[<"](?:[^>"\n]*/)?(mlkem_native|mldsa_native|sodium)(?:_all)?\.h[>"]"#,
    )
    .ok()
});

/// The languages that this part reads. JavaScript asks [`of_noble`].
pub(super) fn reads(language: Language) -> bool {
    matches!(
        language,
        Language::C
            | Language::Go
            | Language::Java
            | Language::Python
            | Language::Rust
            | Language::CSharp
    )
}

/// What a function does, by the words of its name.
fn does(name: &str) -> Option<Function> {
    let name = name.to_ascii_lowercase();
    let has = |parts: &[&str]| parts.iter().any(|part| name.contains(part));
    if has(&[
        "keypair", "key_pair", "keygen", "generate", "make_key", "makekey",
    ]) {
        Some(Function::Keygen)
    } else if has(&["encap"]) || name.ends_with("enc") || name.contains("enc_derand") {
        Some(Function::Encapsulate)
    } else if has(&["decap"]) || name.ends_with("dec") {
        Some(Function::Decapsulate)
    } else if has(&["verify", "open"]) {
        Some(Function::Verify)
    } else if has(&["sign"]) {
        Some(Function::Sign)
    } else {
        None
    }
}

/// The algorithm of a name that a program gives to a library as a text.
fn by_text(name: &str) -> Option<AlgorithmSpec> {
    names::parse(name)
        .or_else(|| pq_names::identifier(name))
        .or_else(|| said(name).map(AlgorithmSpec::unknown))
}

/// A hybrid by a name that says both of its parts.
fn both(name: &str) -> Option<AlgorithmSpec> {
    names::parse(name).filter(|spec| spec.family == Family::Hybrid)
}

/// A name of the package @noble/post-quantum (README): `ml_kem768`,
/// `slh_dsa_sha2_128f`, `QSF_ml_kem768_p256`.
pub(super) fn of_noble(name: &str) -> Option<AlgorithmSpec> {
    match name {
        // "X-Wing (ML-KEM-768 + X25519)"
        "ml_kem768_x25519" => both("X-Wing"),
        "ml_kem768_p256" => both("MLKEM768-P256"),
        "ml_kem1024_p384" => both("MLKEM1024-P384"),
        "KitchenSink_ml_kem768_x25519" => both("ML-KEM-768-X25519"),
        "QSF_ml_kem768_p256" => both("ML-KEM-768-P-256"),
        "QSF_ml_kem1024_p384" => both("ML-KEM-1024-P-384"),
        name => pq_names::identifier(name),
    }
}

/// A method of the package @noble/post-quantum.
pub(super) fn method_of_noble(name: &str) -> Option<Option<Function>> {
    matches!(
        name,
        "keygen" | "encapsulate" | "decapsulate" | "sign" | "verify" | "getPublicKey"
    )
    .then(|| does(name))
}

// ---- C and C++

/// The functions of a library whose names say the algorithm.
fn function_of_c(word: &str) -> Option<(AlgorithmSpec, Option<Function>)> {
    // liboqs, src/kem/kem.h and src/sig/sig.h: `OQS_KEM_ml_kem_768_keypair`
    if let Some(rest) = word
        .strip_prefix("OQS_KEM_")
        .or_else(|| word.strip_prefix("OQS_SIG_"))
    {
        let (name, call) = [
            "_keypair_derand",
            "_keypair",
            "_encaps_derand",
            "_encaps",
            "_decaps",
            "_sign_with_ctx_str",
            "_sign",
            "_verify_with_ctx_str",
            "_verify",
            "_new",
        ]
        .iter()
        .find_map(|end| rest.strip_suffix(end).map(|name| (name, *end)))?;
        // A scheme that is no standard has functions of the same form.
        let spec = pq_names::identifier(name).or_else(|| {
            candidates::scheme(name)?;
            said(name).map(AlgorithmSpec::unknown)
        })?;
        return Some((spec, does(call)));
    }
    // BoringSSL and AWS-LC, include/openssl/mlkem.h, mldsa.h, slhdsa.h:
    // `MLKEM768_encap`, `SLHDSA_SHA2_128S_sign`
    for start in [
        "MLKEM768",
        "MLKEM1024",
        "MLDSA44",
        "MLDSA65",
        "MLDSA87",
        "SLHDSA_SHA2_128S",
        "SLHDSA_SHAKE_256F",
    ] {
        let Some(call) = word
            .strip_prefix(start)
            .and_then(|rest| rest.strip_prefix('_'))
        else {
            continue;
        };
        if !call.bytes().all(|c| c.is_ascii_lowercase() || c == b'_') {
            return None;
        }
        let spec = if start.starts_with("SLHDSA") && call.contains("prehash") {
            pq_names::identifier(&format!("slhdsa_x_prehash_{}", start.get(7..)?))?
        } else {
            pq_names::identifier(start)?
        };
        return Some((spec, does(call)));
    }
    // PQClean, README: "All exported symbols are namespaced with
    // PQCLEAN_SCHEMENAME_": `PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair`
    if let Some(rest) = word.strip_prefix("PQCLEAN_") {
        let (scheme, rest) = rest.split_once('_')?;
        let (_, call) = rest.split_once("_crypto_")?;
        let call = call
            .strip_prefix("kem_")
            .or_else(|| call.strip_prefix("sign_"))
            .unwrap_or("sign");
        return Some((pq_names::identifier(scheme)?, does(call)));
    }
    // mlkem-native and mldsa-native, examples: `mlkem768_enc`,
    // `mldsa65_signature`; without a number the build says the set.
    for (start, family, calls) in [
        (
            "mlkem",
            Family::MlKem,
            &["keypair", "keypair_derand", "enc", "enc_derand", "dec"][..],
        ),
        (
            "mldsa",
            Family::MlDsa,
            &[
                "keypair",
                "keypair_internal",
                "signature",
                "sign",
                "verify",
                "open",
            ][..],
        ),
    ] {
        let Some((set, call)) = word
            .strip_prefix(start)
            .and_then(|rest| rest.split_once('_'))
        else {
            continue;
        };
        if !calls.contains(&call) {
            return None;
        }
        let spec = if set.is_empty() {
            AlgorithmSpec::new(family)
        } else {
            pq_names::identifier(&format!("{start}{set}"))?
        };
        return Some((spec, does(call)));
    }
    None
}

/// A constant that names the algorithm, and the beginnings of the calls that
/// take it.
fn constant_of_c(word: &str) -> Option<Constant> {
    // liboqs, src/kem/kem.h, src/sig/sig.h, src/sig_stfl/sig_stfl.h
    const NEW: &[&str] = &["OQS_KEM_new", "OQS_SIG_new", "OQS_SIG_STFL_new"];
    // AWS-LC, include/openssl/evp.h and nid.h
    const OF_AWS_LC: &[&str] = &[
        "EVP_PKEY_CTX_kem_set_params",
        "EVP_PKEY_CTX_pqdsa_set_params",
        "EVP_PKEY_kem_new_raw_",
        "EVP_PKEY_pqdsa_new_raw_",
    ];
    // wolfSSL, wolfssl/wolfcrypt/mlkem.h and dilithium.h
    const OF_WOLFSSL: &[&str] = &[
        "wc_MlKemKey_",
        "wc_KyberKey_",
        "wc_dilithium_",
        "wc_MlDsaKey_",
    ];
    if let Some(name) = word.strip_prefix("OQS_SIG_STFL_alg_") {
        return Some((stateful(name)?, NEW));
    }
    if let Some(name) = word
        .strip_prefix("OQS_KEM_alg_")
        .or_else(|| word.strip_prefix("OQS_SIG_alg_"))
    {
        let spec = pq_names::identifier(name).or_else(|| said(name).map(AlgorithmSpec::unknown))?;
        return Some((spec, NEW));
    }
    if let Some(name) = word.strip_prefix("NID_ML") {
        return Some((pq_names::identifier(&format!("ML{name}"))?, OF_AWS_LC));
    }
    if let Some(name) = word.strip_prefix("WC_ML_") {
        let name = name.strip_suffix("_DRAFT").unwrap_or(name);
        return Some((pq_names::identifier(&format!("ML_{name}"))?, OF_WOLFSSL));
    }
    if let "KYBER512" | "KYBER768" | "KYBER1024" = word {
        return Some((pq_names::identifier(word)?, OF_WOLFSSL));
    }
    None
}

/// What a constant stands for, and how the calls begin that take it.
type Constant = (AlgorithmSpec, &'static [&'static str]);

/// The constants of a file. Each name is read once, since a table of a program
/// can hold the same one many thousand times.
#[derive(Default)]
struct Constants<'a>(HashMap<&'a str, Constant>);

impl<'a> Constants<'a> {
    fn get(&mut self, word: &'a str) -> Option<&Constant> {
        if !self.0.contains_key(word) {
            self.0.insert(word, constant_of_c(word)?);
        }
        self.0.get(word)
    }
}

/// `xmss_sha256_h10`, `xmssmt_shake128_h20_2`, `lms_sha256_h5_w1`: the names
/// of src/sig_stfl/sig_stfl.h, each beside the registered one.
fn stateful(name: &str) -> Option<AlgorithmSpec> {
    let mut parts = name.split('_');
    let scheme = parts.next()?;
    let hash = parts.next()?;
    let height = parts.next()?.strip_prefix('h')?;
    let next = parts.next();
    let registered = match scheme {
        "xmss" => {
            let (hash, size) = match (hash, next) {
                ("sha256", None) => ("SHA2", "256"),
                ("sha512", None) => ("SHA2", "512"),
                ("shake128", None) => ("SHAKE", "256"),
                ("shake256", None) => ("SHAKE", "512"),
                ("sha256", Some("192")) => ("SHA2", "192"),
                ("shake256", Some("192")) => ("SHAKE256", "192"),
                ("shake256", Some("256")) => ("SHAKE256", "256"),
                _ => return None,
            };
            format!("XMSS-{hash}_{height}_{size}")
        }
        "xmssmt" => {
            let hash = match hash {
                "sha256" => "SHA2",
                "shake128" => "SHAKE",
                _ => return None,
            };
            format!("XMSSMT-{hash}_{height}/{}_256", next?)
        }
        // More than one level is HSS, whose set is that of each level.
        "lms" if parts.next().is_some() => return Some(AlgorithmSpec::new(Family::Lms)),
        "lms" => format!("LMS_SHA256_M32_H{height}"),
        _ => return None,
    };
    names::parse(&registered)
}

/// The level that a call of wolfSSL sets by its number
/// (wolfssl/wolfcrypt/falcon.h, sphincs.h, dilithium.h).
fn level_of_wolfssl(call: &str, level: u32, form: Option<&str>) -> Option<AlgorithmSpec> {
    match (call, level) {
        ("wc_falcon_set_level", 1) => pq_names::identifier("falcon512"),
        ("wc_falcon_set_level", 5) => pq_names::identifier("falcon1024"),
        // The same functions were those of Dilithium before the standard.
        ("wc_dilithium_set_level", 2) => Some(AlgorithmSpec::unknown("Dilithium2 or ML-DSA-44")),
        ("wc_dilithium_set_level", 3) => Some(AlgorithmSpec::unknown("Dilithium3 or ML-DSA-65")),
        ("wc_dilithium_set_level", 5) => Some(AlgorithmSpec::unknown("Dilithium5 or ML-DSA-87")),
        ("wc_sphincs_set_level_and_optim", 1 | 3 | 5) => {
            let size = match level {
                1 => "128",
                3 => "192",
                _ => "256",
            };
            let form = match form? {
                "FAST_VARIANT" => "f",
                "SMALL_VARIANT" => "s",
                _ => return None,
            };
            pq_names::identifier(&format!("sphincs_shake_{size}{form}_simple"))
        }
        _ => None,
    }
}

// ---- Go

/// What a function of a package of Go stands for, by the path of the package
/// and the name of the function.
fn function_of_go(path: &str, name: &str) -> Option<(AlgorithmSpec, Option<Function>)> {
    // https://go.dev/src/crypto/mldsa, https://go.dev/src/crypto/hpke/pq.go,
    // and the packages that they come from
    match path {
        "crypto/mldsa" | "filippo.io/mldsa" => {
            return matches!(name, "MLDSA44" | "MLDSA65" | "MLDSA87")
                .then(|| pq_names::identifier(name))
                .flatten()
                .map(|spec| (spec, None));
        }
        "crypto/hpke" | "filippo.io/hpke" => {
            let spec = match name {
                // "MLKEM768-X25519 (a.k.a. X-Wing)"
                "MLKEM768X25519" => pq_names::identifier("xwing"),
                "MLKEM768P256" => both("MLKEM768-P256"),
                "MLKEM1024P384" => both("MLKEM1024-P384"),
                "MLKEM768" | "MLKEM1024" => pq_names::identifier(name),
                // The other two parts of a suite, kdf.go and aead.go. The
                // curve of DHKEM stands in the call of crypto/ecdh in it.
                "HKDFSHA256" => names::parse("HKDF-SHA-256"),
                "HKDFSHA384" => names::parse("HKDF-SHA-384"),
                "HKDFSHA512" => names::parse("HKDF-SHA-512"),
                "SHAKE128" | "SHAKE256" => names::parse(name),
                "AES128GCM" => names::parse("AES-128-GCM"),
                "AES256GCM" => names::parse("AES-256-GCM"),
                "ChaCha20Poly1305" => names::parse("ChaCha20-Poly1305"),
                _ => None,
            };
            return spec.map(|spec| (spec, None));
        }
        // https://github.com/FiloSottile/mlkem768
        "filippo.io/mlkem768" => {
            return does(name)
                .and_then(|function| Some((pq_names::identifier("mlkem768")?, Some(function))));
        }
        _ => {}
    }
    // https://github.com/cloudflare/circl
    let package = path.strip_prefix("github.com/cloudflare/circl/")?;
    let spec = match package {
        "kem/hybrid" => match name {
            "Kyber512X25519" => both("Kyber512-X25519"),
            "Kyber768X25519" => both("Kyber768-X25519"),
            "Kyber768X448" => both("Kyber768-X448"),
            "Kyber1024X448" => both("Kyber1024-X448"),
            "P256Kyber768Draft00" => both("P256Kyber768Draft00"),
            "X25519MLKEM768" => both("X25519MLKEM768"),
            _ => None,
        },
        "sign/eddilithium2" => both("Ed25519-Dilithium2"),
        "sign/eddilithium3" => both("Ed448-Dilithium3"),
        "sign/dilithium/mode2" => pq_names::identifier("dilithium2"),
        "sign/dilithium/mode3" => pq_names::identifier("dilithium3"),
        "sign/dilithium/mode5" => pq_names::identifier("dilithium5"),
        "sign/ed25519" => names::parse("Ed25519"),
        "sign/ed448" => names::parse("Ed448"),
        "dh/x25519" => names::parse("X25519"),
        "dh/x448" => names::parse("X448"),
        "kem/xwing" => pq_names::identifier("xwing"),
        package => ["kem/mlkem/", "kem/kyber/", "kem/frodo/", "sign/mldsa/"]
            .iter()
            .find_map(|start| package.strip_prefix(start))
            .and_then(pq_names::identifier),
    }?;
    Some((spec, does(name)))
}

/// A constant of a package of Go.
fn constant_of_go(path: &str, name: &str) -> Option<AlgorithmSpec> {
    match path {
        // sign/slhdsa/params.go
        "github.com/cloudflare/circl/sign/slhdsa" => {
            pq_names::identifier(&format!("slhdsa_{name}"))
        }
        // hpke/algs.go
        "github.com/cloudflare/circl/hpke" => match name {
            "KEM_XWING" => pq_names::identifier("xwing"),
            "KEM_X25519_KYBER768_DRAFT00" => both("X25519Kyber768Draft00"),
            "KEM_P256_HKDF_SHA256" => names::parse("DHKEM(P-256, HKDF-SHA256)"),
            "KEM_P384_HKDF_SHA384" => names::parse("DHKEM(P-384, HKDF-SHA384)"),
            "KEM_P521_HKDF_SHA512" => names::parse("DHKEM(P-521, HKDF-SHA512)"),
            "KEM_X25519_HKDF_SHA256" => names::parse("DHKEM(X25519, HKDF-SHA256)"),
            "KEM_X448_HKDF_SHA512" => names::parse("DHKEM(X448, HKDF-SHA512)"),
            "KDF_HKDF_SHA256" => names::parse("HKDF-SHA-256"),
            "KDF_HKDF_SHA384" => names::parse("HKDF-SHA-384"),
            "KDF_HKDF_SHA512" => names::parse("HKDF-SHA-512"),
            "AEAD_AES128GCM" => names::parse("AES-128-GCM"),
            "AEAD_AES256GCM" => names::parse("AES-256-GCM"),
            "AEAD_ChaCha20Poly1305" => names::parse("ChaCha20-Poly1305"),
            _ => None,
        },
        _ => None,
    }
}

// ---- Java

/// The classes that hold the parameter sets as constants, and what stands in
/// front of a set whose constant does not say the scheme.
/// JDK: java.security.spec.NamedParameterSpec. Bouncy Castle:
/// org.bouncycastle.jcajce.spec, org.bouncycastle.pqc.jcajce.spec and the
/// low-level packages org.bouncycastle.crypto.params and
/// org.bouncycastle.pqc.crypto.
const SETS_OF_JAVA: &[(&str, &str)] = &[
    ("NamedParameterSpec", ""),
    ("MLKEMParameterSpec", ""),
    ("MLKEMParameters", ""),
    ("MLDSAParameterSpec", ""),
    ("MLDSAParameters", ""),
    ("SLHDSAParameterSpec", ""),
    ("SLHDSAParameters", "slhdsa_"),
    ("KyberParameterSpec", ""),
    ("KyberParameters", ""),
    ("DilithiumParameterSpec", ""),
    ("DilithiumParameters", ""),
    ("SPHINCSPlusParameterSpec", "sphincs_"),
    ("SPHINCSPlusParameters", "sphincs_"),
    ("FalconParameterSpec", ""),
    ("FalconParameters", ""),
    ("FrodoParameterSpec", ""),
    ("FrodoParameters", ""),
    ("FrodoKEMParameterSpec", ""),
    ("FrodoKEMParameters", ""),
    ("CMCEParameterSpec", ""),
    ("CMCEParameters", ""),
    ("HQCParameterSpec", ""),
    ("HQCParameters", ""),
    ("BIKEParameterSpec", ""),
    ("BIKEParameters", ""),
    ("NTRUParameterSpec", ""),
    ("NTRUParameters", ""),
    ("SNTRUPrimeParameterSpec", ""),
    ("SNTRUPrimeParameters", ""),
];

/// The low-level classes of Bouncy Castle: `new XWingKEMGenerator(random)`.
fn class_of_java(word: &str) -> Option<(AlgorithmSpec, Option<Function>)> {
    let (scheme, function) = [
        ("KeyPairGenerator", Some(Function::Keygen)),
        ("KEMGenerator", Some(Function::Encapsulate)),
        ("KEMExtractor", Some(Function::Decapsulate)),
        ("Signer", None),
    ]
    .iter()
    .find_map(|(end, function)| word.strip_suffix(end).map(|scheme| (scheme, *function)))?;
    let family = match scheme {
        "XWing" => return pq_names::identifier("xwing").map(|spec| (spec, function)),
        "Kyber" => Family::Kyber,
        "Dilithium" => Family::Dilithium,
        "SPHINCSPlus" => Family::SphincsPlus,
        "Falcon" => Family::Falcon,
        "Frodo" | "FrodoKEM" => Family::FrodoKem,
        "CMCE" => Family::ClassicMcEliece,
        "HQC" => Family::Hqc,
        "BIKE" => Family::Bike,
        "NTRU" => Family::Ntru,
        "SNTRUPrime" | "NTRULPRime" => Family::NtruPrime,
        _ => return None,
    };
    Some((AlgorithmSpec::new(family), function))
}

/// The schemes of [`class_of_java`], each with a name of it.
const SCHEMES: &[(&str, &str)] = &[
    ("XWing", "X-Wing"),
    ("Kyber", "Kyber"),
    ("Dilithium", "Dilithium"),
    ("SPHINCSPlus", "SPHINCS+"),
    ("Falcon", "Falcon"),
    ("Frodo", "FrodoKEM"),
    ("FrodoKEM", "FrodoKEM"),
    ("CMCE", "Classic McEliece"),
    ("HQC", "HQC"),
    ("BIKE", "BIKE"),
    ("NTRU", "NTRU"),
    ("SNTRUPrime", "NTRU Prime"),
    ("NTRULPRime", "NTRU Prime"),
];

/// The same classes by the last part of their name, for a compiled program.
/// Java and C# differ in capital letters only. `FrodoKEMGenerator` is the
/// scheme `Frodo` with the end `KEMGenerator`.
pub(super) fn class_by_name(name: &str) -> Option<(&'static str, Option<Function>)> {
    let name = name.to_ascii_lowercase();
    let (scheme, function) = [
        ("keypairgenerator", Some(Function::Keygen)),
        ("kemgenerator", Some(Function::Encapsulate)),
        ("kemextractor", Some(Function::Decapsulate)),
        ("signer", None),
    ]
    .iter()
    .find_map(|(end, function)| name.strip_suffix(end).map(|scheme| (scheme, *function)))?;
    SCHEMES
        .iter()
        .find(|(known, _)| known.eq_ignore_ascii_case(scheme))
        .map(|(_, algorithm)| (*algorithm, function))
}

// ---- Rust

/// The crates whose types and constants name the algorithm, with what stands
/// in front of a name that does not say the scheme.
/// RustCrypto: ml-kem, ml-dsa, slh-dsa, x-wing, frodo-kem. aws-lc-rs:
/// `kem` (`ML_KEM_768`), `signature` (`ML_DSA_65_SIGNING`),
/// `unstable::signature` (`MLDSA_65`). liboqs-rust: `kem::Algorithm`,
/// `sig::Algorithm`.
const CRATES: &[(&str, &str)] = &[
    ("ml_kem", "MlKem"),
    ("ml_dsa", "MlDsa"),
    ("slh_dsa", ""),
    ("x_wing", "XWing"),
    ("frodo_kem", ""),
    ("aws_lc_rs", "ML"),
    ("oqs", ""),
];

/// What a word stands for in a file that uses one of [`CRATES`].
fn word_of_rust(library: &str, word: &str) -> Option<AlgorithmSpec> {
    match library {
        "ml_kem" if word.starts_with("MlKem") => pq_names::identifier(word),
        "ml_dsa" if word.starts_with("MlDsa") => pq_names::identifier(word),
        "slh_dsa" if word.starts_with("Sha2_") || word.starts_with("Shake") => {
            pq_names::identifier(&format!("slhdsa_{word}"))
        }
        "x_wing" if word == "XWingKem" => pq_names::identifier("xwing"),
        "frodo_kem" if word.contains("FrodoKem") => pq_names::identifier(word),
        "aws_lc_rs" if word.starts_with("ML_") || word.starts_with("MLDSA_") => {
            pq_names::identifier(word.strip_suffix("_SIGNING").unwrap_or(word))
        }
        _ => None,
    }
}

/// The groups of TLS that rustls takes from aws-lc-rs
/// (<https://docs.rs/rustls/latest/rustls/crypto/aws_lc_rs/kx_group/>):
/// `kx_group::X25519MLKEM768`.
const GROUPS_OF_RUSTLS: &[&str] = &[
    "MLKEM768",
    "MLKEM1024",
    "SECP256R1MLKEM768",
    "SECP384R1MLKEM1024",
    "X25519MLKEM768",
];

impl<'a> Code<'a> {
    /// The post-quantum libraries of a file.
    pub(super) fn post_quantum_in_code(&mut self) {
        let named = QUICK
            .as_ref()
            .is_some_and(|words| words.is_match(self.data));
        if !reads(self.language) || !named {
            return;
        }
        self.prepare();
        match self.language {
            Language::C => self.post_quantum_of_c(),
            Language::Go => self.post_quantum_of_go(),
            Language::Java => self.post_quantum_of_java(),
            Language::Rust => self.post_quantum_of_rust(),
            _ => self.wrappers_of_liboqs(),
        }
    }

    /// An algorithm whose name is an argument of a call.
    fn name_for_post_quantum(&mut self, at: usize, part: Option<Range<usize>>, symbol: &str) {
        let Some(part) = part else {
            return;
        };
        let outcome = match self.value(part, 0) {
            Value::Name(name) => match by_text(&name) {
                Some(spec) => Outcome::Known(spec),
                None => Outcome::AtRunTime,
            },
            _ => Outcome::AtRunTime,
        };
        self.settle(at, outcome, None, symbol.to_string());
    }

    /// The name of the call that a place stands in.
    fn call_that_takes(&self, at: usize) -> Option<&'a str> {
        let open = self.call_around(at)?;
        self.before(open).and_then(|name| self.word(name))
    }

    fn post_quantum_of_c(&mut self) {
        let header = HEADER
            .as_ref()
            .and_then(|header| header.captures(self.data))
            .and_then(|found| found.get(1))
            .map(|found| found.as_bytes().to_vec());
        let mut constants = Constants::default();
        let given = self.names_for_constants(&mut constants);
        let mut depth = 0u32;
        let mut directive = false;
        for at in 0..self.tokens.len() {
            if self.stopped {
                return;
            }
            match self.kind(at) {
                Some(Kind::Sign) => match self.bytes(at) {
                    b"{" => depth = depth.saturating_add(1),
                    b"}" => depth = depth.saturating_sub(1),
                    b"#" => directive = true,
                    _ => {}
                },
                Some(Kind::LineEnd) => directive = false,
                _ => {}
            }
            // What a macro would do is not done where it stands.
            if directive || self.kind(at) != Some(Kind::Word) {
                continue;
            }
            let word = self.text(at);
            if !self.is_sign(at + 1, "(") {
                let constant = given.get(word).copied().flatten().unwrap_or(word);
                if let Some((spec, calls)) = constants.get(constant) {
                    let call = self
                        .call_that_takes(at)
                        .filter(|call| calls.iter().any(|start| call.starts_with(start)));
                    if let Some(call) = call {
                        self.settle(at, Outcome::Known(spec.clone()), None, call.to_string());
                    }
                } else if matches!(word, "KeyEncapsulation" | "Signature" | "StatefulSignature") {
                    self.object_of_liboqs_cpp(at);
                }
                continue;
            }
            if self.is_declared(at, at, depth) || self.own.contains(&self.folded(word)) {
                continue;
            }
            if let Some((spec, function)) = function_of_c(word) {
                self.settle(at, Outcome::Known(spec), function, word.to_string());
                continue;
            }
            // `crypto_kem_keypair` is the name of more than one library.
            if let Some(call) = word.strip_prefix("crypto_kem_") {
                let spec = match header.as_deref() {
                    Some(b"mlkem_native") => Some(AlgorithmSpec::new(Family::MlKem)),
                    // crypto_kem.h: `crypto_kem_PRIMITIVE "xwing"`
                    Some(b"sodium") => pq_names::identifier("xwing"),
                    _ => None,
                };
                let plain = matches!(call, "keypair" | "seed_keypair" | "enc" | "dec");
                if let Some(spec) = spec.filter(|_| plain) {
                    self.settle(at, Outcome::Known(spec), does(call), word.to_string());
                }
                continue;
            }
            self.named_in_c(at, word, &given, &mut constants);
        }
    }

    /// The names that a file gives to constants of the libraries: `#define
    /// KEM OQS_KEM_alg_ml_kem_768`, `alg = OQS_KEM_alg_ml_kem_768;`. `None`
    /// for a name that gets another value too.
    fn names_for_constants(
        &self,
        constants: &mut Constants<'a>,
    ) -> HashMap<&'a str, Option<&'a str>> {
        let mut given: HashMap<&'a str, Option<&'a str>> = HashMap::new();
        for at in 0..self.tokens.len() {
            let Some(name) = self.word(at) else {
                continue;
            };
            let defined = at
                .checked_sub(1)
                .is_some_and(|before| self.is_word(before, "define"));
            let place = if defined {
                at + 1
            } else if self.is_sign(at + 1, "=") && !self.is_sign(at + 2, "=") {
                at + 2
            } else {
                continue;
            };
            let value = self
                .word(place)
                .filter(|word| !self.is_sign(place + 1, "(") && constants.get(word).is_some());
            given
                .entry(name)
                .and_modify(|before| *before = before.filter(|before| Some(*before) == value))
                .or_insert(value);
        }
        given
    }

    /// The calls of C that take the name as a text, or a level as a number.
    fn named_in_c(
        &mut self,
        at: usize,
        word: &str,
        given: &HashMap<&'a str, Option<&'a str>>,
        constants: &mut Constants<'a>,
    ) {
        match word {
            // liboqs: `OQS_KEM_new("ML-KEM-768")`
            "OQS_KEM_new" | "OQS_SIG_new" | "OQS_SIG_STFL_new" => {
                let part = self.arguments(at).first().cloned();
                // A constant is taken where it stands. A call such as
                // `OQS_KEM_alg_identifier(i)` is none.
                let constant = part
                    .iter()
                    .flat_map(|part| part.clone().take(20))
                    .any(|at| {
                        let word = self.word(at).unwrap_or("");
                        let word = given.get(word).copied().flatten().unwrap_or(word);
                        constants.get(word).is_some() && !self.is_sign(at + 1, "(")
                    });
                if !constant {
                    self.name_for_post_quantum(at, part, word);
                }
            }
            "wc_falcon_set_level" | "wc_dilithium_set_level" | "wc_sphincs_set_level_and_optim" => {
                let arguments = self.arguments(at);
                let Some(part) = arguments.get(1).cloned() else {
                    return;
                };
                let form = arguments.get(2).and_then(|part| self.word(part.start));
                if let Value::Number(level) = self.value(part, 0) {
                    if let Some(spec) = level_of_wolfssl(word, level, form) {
                        self.settle(at, Outcome::Known(spec), None, word.to_string());
                    }
                }
            }
            _ => {}
        }
    }

    /// `oqs::KeyEncapsulation client{name};`, `oqs::Signature signer(name);`
    /// (liboqs-cpp, examples).
    fn object_of_liboqs_cpp(&mut self, at: usize) {
        let of_oqs = self
            .joined(at)
            .and_then(|joint| self.before(joint))
            .is_some_and(|owner| self.is_word(owner, "oqs"));
        let open = if self.word(at + 1).is_some() {
            at + 2
        } else {
            at + 1
        };
        if !of_oqs || !(self.is_sign(open, "{") || self.is_sign(open, "(")) {
            return;
        }
        let Some(close) = self.closes(open) else {
            return;
        };
        let part = self.parts(open + 1, close).into_iter().next();
        let symbol = format!("oqs::{}", self.text(at));
        self.name_for_post_quantum(at, part, &symbol);
    }

    fn post_quantum_of_go(&mut self) {
        let objects = self.objects_of_liboqs_go();
        for at in 0..self.tokens.len() {
            if self.stopped {
                return;
            }
            if self.kind(at) != Some(Kind::Word) || self.joined(at).is_none() {
                continue;
            }
            let (parts, _) = self.path(at);
            let [owner, name] = parts.as_slice() else {
                continue;
            };
            let called = self.is_sign(at + 1, "(");
            let symbol = format!("{owner}.{name}");
            // `client.Init("ML-KEM-512", nil)`
            if called && *name == "Init" && objects.contains(*owner) {
                let part = self.arguments(at).first().cloned();
                self.name_for_post_quantum(at, part, "oqs.Init");
                continue;
            }
            let Some(path) = self.imports.get(*owner).cloned() else {
                continue;
            };
            if called {
                // `schemes.ByName("ML-KEM-768")` of circl
                if matches!(
                    path.as_str(),
                    "github.com/cloudflare/circl/kem/schemes"
                        | "github.com/cloudflare/circl/sign/schemes"
                ) && *name == "ByName"
                {
                    let part = self.arguments(at).first().cloned();
                    self.name_for_post_quantum(at, part, &symbol);
                } else if let Some((spec, function)) = function_of_go(&path, name) {
                    self.settle(at, Outcome::Known(spec), function, symbol);
                }
            } else if let Some(spec) = constant_of_go(&path, name) {
                self.settle(at, Outcome::Known(spec), None, symbol);
            }
        }
    }

    /// The names of a file for objects of liboqs-go: `client :=
    /// oqs.KeyEncapsulation{}`, `var signer oqs.Signature`.
    fn objects_of_liboqs_go(&self) -> HashSet<&'a str> {
        let mut found = HashSet::new();
        let taken_in = self
            .imports
            .values()
            .any(|path| path.starts_with("github.com/open-quantum-safe/liboqs-go"));
        if !taken_in {
            return found;
        }
        for at in 0..self.tokens.len() {
            if !matches!(
                self.word(at),
                Some("KeyEncapsulation" | "Signature" | "StatefulSignature")
            ) || self.joined(at).is_none()
            {
                continue;
            }
            // Over `oqs.`, `&`, `*`, `:=` and `=` to the name.
            let (_, start) = self.path(at);
            let mut before = start.checked_sub(1);
            while let Some(sign) = before {
                if !["&", "*", ":", "="]
                    .iter()
                    .any(|text| self.is_sign(sign, text))
                {
                    break;
                }
                before = sign.checked_sub(1);
            }
            if let Some(name) = before.and_then(|name| self.word(name)) {
                found.insert(name);
            }
        }
        found
    }

    fn post_quantum_of_java(&mut self) {
        let liboqs = (0..self.tokens.len()).any(|at| self.is_word(at, "openquantumsafe"));
        let taken_in = self.constants_taken_in();
        for at in 0..self.tokens.len() {
            if self.stopped {
                return;
            }
            if self.kind(at) != Some(Kind::Word) {
                continue;
            }
            let word = self.text(at);
            if self.is_sign(at + 1, "(") {
                let (_, start) = self.path(at);
                let new = self
                    .before(start)
                    .is_some_and(|before| self.is_word(before, "new"));
                if !new || self.own.contains(word) {
                    continue;
                }
                if liboqs && matches!(word, "KeyEncapsulation" | "Signature" | "StatefulSignature")
                {
                    let part = self.arguments(at).first().cloned();
                    self.name_for_post_quantum(at, part, word);
                } else if let Some((spec, function)) =
                    class_of_java(word).filter(|_| self.uses_bouncy_castle())
                {
                    self.settle(at, Outcome::Known(spec), function, word.to_string());
                }
                continue;
            }
            // `MLDSAParameterSpec.ml_dsa_65`, and `ml_dsa_65` alone where the
            // file takes it in with `import static`
            let (parts, start) = self.path(at);
            let owner = if self.joined(at).is_none() {
                taken_in.class_of(word, SETS_OF_JAVA.iter().map(|(class, _)| *class))
            } else {
                parts
                    .len()
                    .checked_sub(2)
                    .and_then(|n| parts.get(n))
                    .copied()
            };
            if owner.is_none() || taken_in.lines.contains(&start) {
                continue;
            }
            let set = SETS_OF_JAVA
                .iter()
                .find(|(class, _)| owner == Some(*class))
                .and_then(|(_, scheme)| {
                    // The low-level names of round 3 end in `r3`.
                    let set = word.strip_suffix("r3").unwrap_or(word);
                    pq_names::identifier(&format!("{scheme}{set}"))
                });
            if let (Some(spec), Some(owner)) = (set, owner) {
                self.settle(at, Outcome::Known(spec), None, format!("{owner}.{word}"));
            }
        }
    }

    /// liboqs-python: `oqs.KeyEncapsulation("ML-KEM-512")`. liboqs-dotnet:
    /// `new KEM("ML-KEM-512")` of the namespace OpenQuantumSafe.
    fn wrappers_of_liboqs(&mut self) {
        let dotnet = self.language == Language::CSharp;
        if dotnet && !(0..self.tokens.len()).any(|at| self.is_word(at, "OpenQuantumSafe")) {
            return;
        }
        for at in 0..self.tokens.len() {
            if self.stopped {
                return;
            }
            if self.kind(at) != Some(Kind::Word) || !self.is_sign(at + 1, "(") {
                continue;
            }
            let (parts, start) = self.path(at);
            let fits = if dotnet {
                matches!(self.text(at), "KEM" | "Sig")
                    && self
                        .before(start)
                        .is_some_and(|before| self.is_word(before, "new"))
            } else {
                matches!(
                    self.full_name(&parts).join(".").as_str(),
                    "oqs.KeyEncapsulation" | "oqs.Signature" | "oqs.StatefulSignature"
                ) && parts
                    .first()
                    .is_some_and(|first| self.imports.contains_key(*first))
                    && !self.is_declared(start, at, 0)
            };
            if !fits {
                continue;
            }
            let arguments = self.arguments(at);
            let place = if dotnet { "0" } else { "0|alg_name" };
            let part = self.argument(&arguments, place);
            let symbol = self.text(at).to_string();
            self.name_for_post_quantum(at, part, &symbol);
        }
    }

    fn post_quantum_of_rust(&mut self) {
        let others = self.names_of_others(|word| {
            CRATES.iter().any(|(library, _)| word == *library) || word.starts_with("pqcrypto")
        });
        let used: Vec<&'static str> = CRATES
            .iter()
            .map(|(library, _)| *library)
            .filter(|library| {
                (0..self.tokens.len())
                    .any(|at| self.is_word(at, library) && !self.is_a_module(at, &others))
            })
            .collect();
        // `let kem = Algorithm::MlKem512;`
        let given: HashSet<&'a str> = if used.contains(&"oqs") {
            (0..self.tokens.len())
                .filter(|at| self.is_sign(at + 1, "=") && self.names_algorithm_of_oqs(at + 2))
                .filter_map(|at| self.word(at))
                .collect()
        } else {
            HashSet::new()
        };
        let mut next_end = 0;
        // `use pqcrypto_mlkem::mlkem768::*;`: the functions of the module
        // stand without its name.
        let mut open_modules: Vec<AlgorithmSpec> = Vec::new();
        let mut at = 0;
        while at < self.tokens.len() {
            let here = at;
            at += 1;
            if self.stopped {
                return;
            }
            if self.kind(here) != Some(Kind::Word) {
                continue;
            }
            let word = self.text(here);
            // Not `impl Sized + use<'a>`.
            if word == "use" && !self.is_sign(here + 1, "<") {
                // What a file only takes in is not used by that.
                if next_end <= here {
                    next_end = (here..self.tokens.len())
                        .find(|at| self.is_sign(*at, ";"))
                        .unwrap_or(self.tokens.len());
                }
                let end = if next_end < here + 2_000 {
                    next_end
                } else {
                    here
                };
                open_modules.extend(self.open_module_of_pqcrypto(here, end));
                at = end.max(here) + 1;
                continue;
            }
            let known = used
                .iter()
                .find_map(|library| word_of_rust(library, word))
                .or_else(|| self.group_of_rustls(here, &others));
            if let Some(spec) = known {
                if !self.is_of_others(here, &others) {
                    let (function, symbol) = self.what_is_done_in_rust(here, word);
                    self.settle(here, Outcome::Known(spec), function, symbol);
                }
                continue;
            }
            if used.contains(&"oqs") && self.is_algorithm_of_liboqs(here) {
                if self.is_of_others(here, &others) {
                    continue;
                }
                let spec =
                    pq_names::identifier(word).or_else(|| said(word).map(AlgorithmSpec::unknown));
                if let Some(spec) = spec {
                    self.settle(
                        here,
                        Outcome::Known(spec),
                        None,
                        format!("Algorithm::{word}"),
                    );
                }
                continue;
            }
            if self.is_sign(here + 1, "(") && !self.is_of_others(here, &others) {
                if word == "new" && used.contains(&"oqs") {
                    self.object_of_oqs(here, &given);
                }
                self.function_of_a_crate(here, word, &open_modules);
            }
        }
    }

    /// `kx_group::X25519MLKEM768`, or the same taken in by its name.
    fn group_of_rustls(&self, at: usize, others: &Others) -> Option<AlgorithmSpec> {
        let word = self.text(at);
        if !GROUPS_OF_RUSTLS.contains(&word) {
            return None;
        }
        let is_one = match self.joined(at).and_then(|joint| self.before(joint)) {
            Some(owner) => self.is_word(owner, "kx_group"),
            None => others.groups.contains(word),
        };
        is_one.then(|| tls_names::group(word)).flatten()
    }

    /// `Kem::new(algorithm)`, `Sig::new(algorithm)` of the crate oqs. The
    /// constant counts where it stands; another value is not known.
    fn object_of_oqs(&mut self, at: usize, given: &HashSet<&'a str>) {
        let (parts, _) = self.path(at);
        let class = parts.len().checked_sub(2).and_then(|n| parts.get(n));
        let Some(class @ ("Kem" | "Sig")) = class.copied() else {
            return;
        };
        let named = self.names_algorithm_of_oqs(at + 2)
            || self.word(at + 2).is_some_and(|word| given.contains(word));
        if !named {
            let symbol = format!("{class}::new");
            self.settle(at, Outcome::AtRunTime, None, symbol);
        }
    }

    /// Whether a value names a constant: `kem::Algorithm::MlKem512`.
    fn names_algorithm_of_oqs(&self, from: usize) -> bool {
        (from..from + 16)
            .take_while(|at| ![";", ")", ","].iter().any(|sign| self.is_sign(*at, sign)))
            .any(|at| self.is_word(at, "Algorithm"))
    }

    /// `Algorithm::MlKem512`, a constant of `oqs::kem` and `oqs::sig`.
    fn is_algorithm_of_liboqs(&self, at: usize) -> bool {
        !self.is_sign(at + 1, "(")
            && self.text(at).starts_with(|c: char| c.is_ascii_uppercase())
            && self
                .joined(at)
                .and_then(|joint| self.before(joint))
                .is_some_and(|owner| self.is_word(owner, "Algorithm"))
    }

    /// `MlKem768::generate_keypair()`, `SigningKey::<MlDsa65>::generate()`:
    /// the function behind a type.
    fn what_is_done_in_rust(&self, at: usize, word: &str) -> (Option<Function>, String) {
        let call = (at + 1..at + 6)
            .take_while(|at| {
                self.is_sign(*at, ":") || self.is_sign(*at, ">") || self.word(*at).is_some()
            })
            .find(|at| self.word(*at).is_some())
            .filter(|at| self.is_sign(at + 1, "("))
            .map(|at| self.text(at));
        match call {
            Some(call) => (does(call), format!("{word}::{call}")),
            None => (None, word.to_string()),
        }
    }

    /// The module that a line takes in with all of its functions.
    fn open_module_of_pqcrypto(&self, from: usize, to: usize) -> Option<AlgorithmSpec> {
        let of_pqcrypto = self
            .word(from + 1)
            .is_some_and(|word| word.starts_with("pqcrypto"));
        let star = to.checked_sub(1).filter(|star| self.is_sign(*star, "*"))?;
        let module = (from + 1..star).rev().find_map(|at| self.word(at))?;
        of_pqcrypto.then(|| pq_names::identifier(module)).flatten()
    }

    /// `mlkem768::keypair()` of the crates pqcrypto-*
    /// (<https://docs.rs/pqcrypto-mlkem>), `x_wing::generate_key_pair(..)`.
    fn function_of_a_crate(&mut self, at: usize, word: &str, open_modules: &[AlgorithmSpec]) {
        let known = matches!(
            word,
            "keypair"
                | "encapsulate"
                | "decapsulate"
                | "sign"
                | "detached_sign"
                | "open"
                | "verify_detached_signature"
        );
        // Not `key.sign(message)`, a call on an object.
        let joint = self.joined(at);
        if joint.is_some_and(|joint| self.is_sign(joint, ".")) {
            return;
        }
        let module = joint
            .and_then(|joint| self.before(joint))
            .and_then(|module| self.word(module));
        if word == "generate_key_pair" && module == Some("x_wing") {
            if let Some(spec) = pq_names::identifier("xwing") {
                let symbol = "x_wing::generate_key_pair".to_string();
                self.settle(at, Outcome::Known(spec), Some(Function::Keygen), symbol);
            }
            return;
        }
        if !known {
            return;
        }
        let spec = match module {
            Some(module) => {
                let taken_in = *self.names_pqcrypto.get_or_init(|| {
                    (0..self.tokens.len()).any(|at| {
                        self.word(at)
                            .is_some_and(|word| word.starts_with("pqcrypto"))
                    })
                });
                pq_names::identifier(module).filter(|_| taken_in)
            }
            // Of two modules with the same functions the file cannot take in
            // both that way.
            None if self.joined(at).is_none() && !self.is_declared(at, at, 0) => match open_modules
            {
                [only] => Some(only.clone()),
                _ => None,
            },
            None => None,
        };
        if let Some(spec) = spec {
            self.settle(at, Outcome::Known(spec), does(word), word.to_string());
        }
    }
}

/// Every name that the tables give to the reader of names is one it knows.
#[cfg(test)]
pub(super) fn check_tables() {
    for name in [
        "ml_kem768_x25519",
        "ml_kem768_p256",
        "ml_kem1024_p384",
        "KitchenSink_ml_kem768_x25519",
        "QSF_ml_kem768_p256",
        "QSF_ml_kem1024_p384",
    ] {
        assert_eq!(of_noble(name).unwrap().family, Family::Hybrid, "{name}");
    }
    let circl = |package: &str| format!("github.com/cloudflare/circl/{package}");
    for (path, name) in [
        ("crypto/mldsa".to_string(), "MLDSA44"),
        ("crypto/hpke".to_string(), "MLKEM768X25519"),
        ("crypto/hpke".to_string(), "MLKEM768P256"),
        ("filippo.io/hpke".to_string(), "MLKEM1024P384"),
        ("filippo.io/hpke".to_string(), "MLKEM768"),
        ("crypto/hpke".to_string(), "HKDFSHA256"),
        ("crypto/hpke".to_string(), "HKDFSHA384"),
        ("crypto/hpke".to_string(), "HKDFSHA512"),
        ("crypto/hpke".to_string(), "SHAKE128"),
        ("crypto/hpke".to_string(), "SHAKE256"),
        ("crypto/hpke".to_string(), "AES128GCM"),
        ("crypto/hpke".to_string(), "AES256GCM"),
        ("crypto/hpke".to_string(), "ChaCha20Poly1305"),
        ("filippo.io/mlkem768".to_string(), "Decapsulate"),
        (circl("kem/hybrid"), "Kyber512X25519"),
        (circl("kem/hybrid"), "Kyber768X25519"),
        (circl("kem/hybrid"), "Kyber768X448"),
        (circl("kem/hybrid"), "Kyber1024X448"),
        (circl("kem/hybrid"), "P256Kyber768Draft00"),
        (circl("kem/hybrid"), "X25519MLKEM768"),
        (circl("kem/mlkem/mlkem512"), "NewKeyFromSeed"),
        (circl("kem/kyber/kyber1024"), "GenerateKeyPair"),
        (circl("kem/frodo/frodo640shake"), "Scheme"),
        (circl("kem/xwing"), "Encapsulate"),
        (circl("sign/mldsa/mldsa87"), "Verify"),
        (circl("sign/dilithium/mode2"), "GenerateKey"),
        (circl("sign/dilithium/mode5"), "GenerateKey"),
        (circl("sign/eddilithium2"), "GenerateKey"),
        (circl("sign/eddilithium3"), "GenerateKey"),
        (circl("sign/ed25519"), "GenerateKey"),
        (circl("sign/ed448"), "GenerateKey"),
        (circl("dh/x25519"), "Shared"),
        (circl("dh/x448"), "Shared"),
    ] {
        assert!(function_of_go(&path, name).is_some(), "{path}.{name}");
    }
    for (path, name) in [
        (circl("sign/slhdsa"), "SHAKE_192f"),
        (circl("hpke"), "KEM_XWING"),
        (circl("hpke"), "KEM_X25519_KYBER768_DRAFT00"),
        (circl("hpke"), "KEM_P256_HKDF_SHA256"),
        (circl("hpke"), "KEM_P384_HKDF_SHA384"),
        (circl("hpke"), "KEM_P521_HKDF_SHA512"),
        (circl("hpke"), "KEM_X25519_HKDF_SHA256"),
        (circl("hpke"), "KEM_X448_HKDF_SHA512"),
        (circl("hpke"), "KDF_HKDF_SHA256"),
        (circl("hpke"), "KDF_HKDF_SHA384"),
        (circl("hpke"), "KDF_HKDF_SHA512"),
        (circl("hpke"), "AEAD_AES128GCM"),
        (circl("hpke"), "AEAD_AES256GCM"),
        (circl("hpke"), "AEAD_ChaCha20Poly1305"),
    ] {
        assert!(constant_of_go(&path, name).is_some(), "{path}.{name}");
    }
    for name in [
        "xmss_sha256_h10",
        "xmss_shake256_h20_256",
        "xmssmt_sha256_h20_2",
        "xmssmt_shake128_h60_12",
        "lms_sha256_h5_w1",
        "lms_sha256_h5_w8_h5_w8",
    ] {
        assert!(stateful(name).is_some(), "{name}");
    }
    for (call, level) in [("wc_falcon_set_level", 5), ("wc_dilithium_set_level", 2)] {
        assert!(level_of_wolfssl(call, level, None).is_some(), "{call}");
    }
    for scheme in [
        "Kyber",
        "SPHINCSPlus",
        "Frodo",
        "CMCE",
        "HQC",
        "BIKE",
        "NTRU",
        "NTRULPRime",
    ] {
        assert!(class_of_java(&format!("{scheme}KeyPairGenerator")).is_some());
    }
    for (scheme, algorithm) in SCHEMES {
        let class = format!("{scheme}KeyPairGenerator");
        assert_eq!(
            names::parse(algorithm),
            class_of_java(&class).map(|(spec, _)| spec),
            "{scheme}"
        );
        assert_eq!(
            class_by_name(&class),
            Some((*algorithm, Some(Function::Keygen)))
        );
    }
}
