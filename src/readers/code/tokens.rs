//! The algorithms of tokens (JOSE and JWT) in programs, in every language
//! that has a library for them.
//!
//! `RS256`, `dir` and `none` are short names that can stand for anything. They
//! count where a library for tokens gets them: in one of its calls, or as one
//! of its constants. What they stand for is said by the reader of the tokens
//! themselves ([`crate::readers::jose`]).
//!
//! The calls and constants are from the documentation or the source of each
//! library, which is named beside its table.

use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::sync::LazyLock;

use regex::bytes::{Regex, RegexBuilder};
use serde_json::Map;

use super::javascript::OTHERS;
use super::rust_names::Others;
use super::split::Kind;
use super::{Code, Language, Outcome, Value, CALL, FOUND_BY};
use crate::knowledge::names;
use crate::model::{
    AlgorithmSpec, Asset, AssetKind, Basis, Family, Function, Occurrence, ProtocolAsset,
    ProtocolType, RsaScheme,
};
use crate::readers::jose;

const ANY: Option<Function> = None;
const SIGN: Option<Function> = Some(Function::Sign);
const VERIFY: Option<Function> = Some(Function::Verify);
const ENCRYPT: Option<Function> = Some(Function::Encrypt);
const DECRYPT: Option<Function> = Some(Function::Decrypt);
const KEYGEN: Option<Function> = Some(Function::Keygen);

/// What is said of a name that no document registers.
const NOT_REGISTERED: &str = "a JOSE algorithm that is not registered";

/// The most tokens of an argument that are looked at.
const MOST_IN_ARGUMENT: usize = 600;

/// The most tokens of arguments that are gone over for one file, those of
/// lists with a name counted each time.
const MOST_GONE_OVER: usize = 5_000_000;

/// The calls that make a list of what they get.
const LISTS: &[&str] = &[
    "Array",
    "List",
    "Seq",
    "Set",
    "array",
    "arrayOf",
    "asList",
    "frozenset",
    "list",
    "listOf",
    "set",
    "setOf",
    "singleton",
    "singletonList",
    "tuple",
];

/// What a bracket in an argument holds.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Holds {
    /// `["RS256"]`, `Set.of("RS256")`, `new[] { "RS256" }`
    List,
    /// `options["alg"]`: the name of a setting
    Index,
    /// `getenv("JWT_ALG", "RS256")`: a text counts only where it is the name
    /// of an algorithm.
    Call,
}

/// The most tokens of a line that takes names in, or of a list of names.
const MOST_IN_A_LINE: usize = 400;

/// The names of RFC 7518, RFC 8037, RFC 8812 and RFC 9864, those for ML-DSA
/// (RFC 9964), and two groups that libraries have beside them: ChaCha20 for
/// the content, and the one-pass key agreement.
const REGISTERED: [&str; 52] = [
    "HS256",
    "HS384",
    "HS512",
    "RS256",
    "RS384",
    "RS512",
    "PS256",
    "PS384",
    "PS512",
    "ES256",
    "ES384",
    "ES512",
    "ES256K",
    "EdDSA",
    "Ed25519",
    "Ed448",
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87",
    "none",
    "RSA1_5",
    "RSA-OAEP",
    "RSA-OAEP-256",
    "RSA-OAEP-384",
    "RSA-OAEP-512",
    "A128KW",
    "A192KW",
    "A256KW",
    "dir",
    "ECDH-ES",
    "ECDH-ES+A128KW",
    "ECDH-ES+A192KW",
    "ECDH-ES+A256KW",
    "A128GCMKW",
    "A192GCMKW",
    "A256GCMKW",
    "PBES2-HS256+A128KW",
    "PBES2-HS384+A192KW",
    "PBES2-HS512+A256KW",
    "A128CBC-HS256",
    "A192CBC-HS384",
    "A256CBC-HS512",
    "A128GCM",
    "A192GCM",
    "A256GCM",
    "C20P",
    "XC20P",
    "RS1",
    "ECDH-1PU",
    "ECDH-1PU+A128KW",
    "ECDH-1PU+A192KW",
    "ECDH-1PU+A256KW",
];

/// What a constant of a library stands for.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Meaning {
    /// A registered name of JOSE
    Jose(&'static str),
    /// An algorithm by another name
    Named(&'static str),
    /// Tokens without a signature are accepted
    Unsecured,
}

/// How a file says that it uses a library.
enum Gate {
    /// The names of its package, one after the other
    Names(&'static [&'static str]),
    /// The beginning of the text that takes it in
    Text(&'static str),
}

/// A call: its name (`*.` in front for one of any object), the places of the
/// algorithms, and what it does. A place is a number or a name of an
/// argument, or several with `|`; behind `=` stands what the library takes
/// where nothing is given. With `?` only a registered name counts: another
/// thing can stand there too.
type Call = (&'static str, &'static str, Option<Function>);

/// A library for tokens.
struct Library {
    language: Language,
    gates: &'static [Gate],
    /// The names in front of its constants; `*` for any or none
    owners: &'static [&'static str],
    constant: fn(&str) -> Option<Meaning>,
    calls: &'static [Call],
}

/// A name without the signs between its parts: `RSA-OAEP-256`,
/// `RSA_OAEP_256` and `RSAOAEP256` are one name.
fn squeezed(name: &str) -> impl Iterator<Item = u8> + '_ {
    name.bytes().filter(|c| !matches!(c, b'-' | b'+' | b'_'))
}

/// The registered name that an identifier stands for.
fn by_identifier(word: &str) -> Option<Meaning> {
    let known = REGISTERED
        .iter()
        .copied()
        .find(|name| squeezed(name).eq(squeezed(word)));
    known
        .or(match word {
            "DIRECT" | "DIR" | "Dir" => Some("dir"),
            "NONE" | "None" | "NoSignature" => Some("none"),
            "ED25519" => Some("Ed25519"),
            "ED448" => Some("Ed448"),
            _ => None,
        })
        .map(Meaning::Jose)
}

fn nothing(_: &str) -> Option<Meaning> {
    None
}

/// `Algorithm.RSA256(...)`, `Algorithm.none()`:
/// com/auth0/jwt/algorithms/Algorithm.java.
fn of_java_jwt(word: &str) -> Option<Meaning> {
    Some(Meaning::Jose(match word {
        "HMAC256" => "HS256",
        "HMAC384" => "HS384",
        "HMAC512" => "HS512",
        "RSA256" => "RS256",
        "RSA384" => "RS384",
        "RSA512" => "RS512",
        "RSA256PSS" => "PS256",
        "RSA384PSS" => "PS384",
        "RSA512PSS" => "PS512",
        "ECDSA256" => "ES256",
        "ECDSA384" => "ES384",
        "ECDSA512" => "ES512",
        "none" => "none",
        _ => return None,
    }))
}

/// org/jose4j/jws/AlgorithmIdentifiers.java,
/// org/jose4j/jwe/KeyManagementAlgorithmIdentifiers.java and
/// ContentEncryptionAlgorithmIdentifiers.java. The names of the second are
/// the registered ones.
fn of_jose4j(word: &str) -> Option<Meaning> {
    Some(Meaning::Jose(match word {
        "HMAC_SHA256" => "HS256",
        "HMAC_SHA384" => "HS384",
        "HMAC_SHA512" => "HS512",
        "RSA_USING_SHA256" => "RS256",
        "RSA_USING_SHA384" => "RS384",
        "RSA_USING_SHA512" => "RS512",
        "ECDSA_USING_P256_CURVE_AND_SHA256" => "ES256",
        "ECDSA_USING_P384_CURVE_AND_SHA384" => "ES384",
        "ECDSA_USING_P521_CURVE_AND_SHA512" => "ES512",
        "ECDSA_USING_SECP256K1_CURVE_AND_SHA256" => "ES256K",
        "EDDSA" => "EdDSA",
        "RSA_PSS_USING_SHA256" => "PS256",
        "RSA_PSS_USING_SHA384" => "PS384",
        "RSA_PSS_USING_SHA512" => "PS512",
        "AES_128_CBC_HMAC_SHA_256" => "A128CBC-HS256",
        "AES_192_CBC_HMAC_SHA_384" => "A192CBC-HS384",
        "AES_256_CBC_HMAC_SHA_512" => "A256CBC-HS512",
        "AES_128_GCM" => "A128GCM",
        "AES_192_GCM" => "A192GCM",
        "AES_256_GCM" => "A256GCM",
        "ALLOW_ONLY_NONE" => return Some(Meaning::Unsecured),
        _ => return by_identifier(word),
    }))
}

/// `jwt.SigningMethodRS256`, and the types that a program compares the
/// method of a token with: `token.Method.(*jwt.SigningMethodHMAC)`
/// (golang-jwt: hmac.go, rsa.go, rsa_pss.go, ecdsa.go, ed25519.go, none.go).
fn of_golang_jwt(word: &str) -> Option<Meaning> {
    if word == "UnsafeAllowNoneSignatureType" {
        return Some(Meaning::Unsecured);
    }
    match word.strip_prefix("SigningMethod")? {
        "HMAC" => Some(Meaning::Named("HMAC")),
        "RSA" => Some(Meaning::Named("RSASSA-PKCS1-v1_5")),
        "RSAPSS" => Some(Meaning::Named("RSA-PSS")),
        "ECDSA" => Some(Meaning::Named("ECDSA")),
        "Ed25519" => Some(Meaning::Named("Ed25519")),
        name => by_identifier(name),
    }
}

/// `SecurityAlgorithms` of Microsoft.IdentityModel.Tokens. Those that are
/// addresses of XML signatures leave the curve of ECDSA and the hash of OAEP
/// open.
fn of_identity_model(word: &str) -> Option<Meaning> {
    let jose = match word {
        "HmacSha256" | "HmacSha256Signature" => "HS256",
        "HmacSha384" | "HmacSha384Signature" => "HS384",
        "HmacSha512" | "HmacSha512Signature" => "HS512",
        "RsaSha256" | "RsaSha256Signature" => "RS256",
        "RsaSha384" | "RsaSha384Signature" => "RS384",
        "RsaSha512" | "RsaSha512Signature" => "RS512",
        "RsaSsaPssSha256" | "RsaSsaPssSha256Signature" => "PS256",
        "RsaSsaPssSha384" | "RsaSsaPssSha384Signature" => "PS384",
        "RsaSsaPssSha512" | "RsaSsaPssSha512Signature" => "PS512",
        "EcdsaSha256" => "ES256",
        "EcdsaSha384" => "ES384",
        "EcdsaSha512" => "ES512",
        "MlDsa44" => "ML-DSA-44",
        "MlDsa65" => "ML-DSA-65",
        "MlDsa87" => "ML-DSA-87",
        "None" => "none",
        "Aes128KW" | "Aes128KeyWrap" => "A128KW",
        "Aes192KW" | "Aes192KeyWrap" => "A192KW",
        "Aes256KW" | "Aes256KeyWrap" => "A256KW",
        "RsaPKCS1" | "RsaV15KeyWrap" => "RSA1_5",
        "RsaOAEP" => "RSA-OAEP",
        "Aes128CbcHmacSha256" => "A128CBC-HS256",
        "Aes192CbcHmacSha384" => "A192CBC-HS384",
        "Aes256CbcHmacSha512" => "A256CBC-HS512",
        "Aes128Gcm" => "A128GCM",
        "Aes192Gcm" => "A192GCM",
        "Aes256Gcm" => "A256GCM",
        "EcdhEs" => "ECDH-ES",
        "EcdhEsA128kw" => "ECDH-ES+A128KW",
        "EcdhEsA192kw" => "ECDH-ES+A192KW",
        "EcdhEsA256kw" => "ECDH-ES+A256KW",
        _ => {
            return Some(Meaning::Named(match word {
                "EcdsaSha256Signature" => "ECDSA-SHA-256",
                "EcdsaSha384Signature" => "ECDSA-SHA-384",
                "EcdsaSha512Signature" => "ECDSA-SHA-512",
                "RsaOaepKeyWrap" => "!oaep",
                "Aes128Encryption" => "AES-128-CBC",
                "Aes192Encryption" => "AES-192-CBC",
                "Aes256Encryption" => "AES-256-CBC",
                "DesEncryption" => "DES-CBC",
                "Ripemd160Digest" => "RIPEMD-160",
                "Sha256" | "Sha256Digest" => "SHA-256",
                "Sha384" | "Sha384Digest" => "SHA-384",
                "Sha512" | "Sha512Digest" => "SHA-512",
                _ => return None,
            }))
        }
    };
    Some(Meaning::Jose(jose))
}

/// `new HMACSHA256Algorithm()`, `new RS256Algorithm(certificate)`: the
/// classes in src/JWT/Algorithms of JWT.NET.
fn of_jwt_dotnet(word: &str) -> Option<Meaning> {
    let name = word.strip_suffix("Algorithm")?;
    Some(Meaning::Jose(match name {
        "HMACSHA256" => "HS256",
        "HMACSHA384" => "HS384",
        "HMACSHA512" => "HS512",
        "RS256" => "RS256",
        "RS384" => "RS384",
        "RS512" => "RS512",
        "ES256" => "ES256",
        "ES384" => "ES384",
        "ES512" => "ES512",
        "None" => return Some(Meaning::Unsecured),
        _ => return None,
    }))
}

/// `HS256Key::generate()`, `ES256KeyPair::from_pem(...)`: the types of the
/// crate jwt-simple.
fn of_jwt_simple(word: &str) -> Option<Meaning> {
    let name = [
        "KeyPair",
        "PublicKey",
        "DecryptionKey",
        "EncryptionKey",
        "Key",
    ]
    .iter()
    .find_map(|end| word.strip_suffix(end))?;
    Some(match name {
        "FNDSA512" => Meaning::Named("FN-DSA-512"),
        "UOVIs" => Meaning::Named("UOV-Is"),
        "RsaOaep" => Meaning::Jose("RSA-OAEP"),
        "EcdhEsA256KW" => Meaning::Jose("ECDH-ES+A256KW"),
        "EcdhEsA128KW" => Meaning::Jose("ECDH-ES+A128KW"),
        name => match by_identifier(name)? {
            Meaning::Jose("none" | "dir") => return None,
            meaning => meaning,
        },
    })
}

/// The classes of PHP, by their full names. lcobucci/jwt:
/// docs/supported-algorithms.md. web-token: src/Library/Signature/Algorithm
/// and src/Library/Encryption/Algorithm.
fn of_php_class(path: &str) -> Option<Meaning> {
    if let Some(name) = path.strip_prefix("Lcobucci\\JWT\\Signer\\") {
        let name = match name.split_once('\\') {
            None if name == "Eddsa" => "EdDSA",
            None if name == "Blake2b" => return Some(Meaning::Named("BLAKE2b")),
            Some(("Hmac", "Sha256")) => "HS256",
            Some(("Hmac", "Sha384")) => "HS384",
            Some(("Hmac", "Sha512")) => "HS512",
            Some(("Ecdsa", "Sha256")) => "ES256",
            Some(("Ecdsa", "Sha384")) => "ES384",
            Some(("Ecdsa", "Sha512")) => "ES512",
            Some(("Rsa", "Sha256")) => "RS256",
            Some(("Rsa", "Sha384")) => "RS384",
            Some(("Rsa", "Sha512")) => "RS512",
            Some(("RsaPss", "Sha256")) => "PS256",
            Some(("RsaPss", "Sha384")) => "PS384",
            Some(("RsaPss", "Sha512")) => "PS512",
            _ => return None,
        };
        return Some(Meaning::Jose(name));
    }
    let name = path
        .strip_prefix("Jose\\Component\\Signature\\Algorithm\\")
        .or_else(|| path.strip_prefix("Jose\\Component\\Encryption\\Algorithm\\"))?;
    by_identifier(name.rsplit('\\').next().unwrap_or(name))
}

/// The libraries, but those for JavaScript ([`JAVASCRIPT`]).
const LIBRARIES: &[Library] = &[
    // https://github.com/jwtk/jjwt: README, Jwts.java, SignatureAlgorithm.java,
    // JwtParserBuilder.java
    Library {
        language: Language::Java,
        gates: &[Gate::Names(&["io", "jsonwebtoken"])],
        owners: &["SIG", "KEY", "ENC", "SignatureAlgorithm"],
        constant: by_identifier,
        // "all": where no argument is a constant, the key decides.
        calls: &[
            ("SignatureAlgorithm.forName", "0", ANY),
            ("*.signWith", "all", SIGN),
            ("*.encryptWith", "all", ENCRYPT),
        ],
    },
    // https://github.com/auth0/java-jwt
    Library {
        language: Language::Java,
        gates: &[Gate::Names(&["com", "auth0", "jwt"])],
        owners: &["Algorithm"],
        constant: of_java_jwt,
        calls: &[],
    },
    // https://bitbucket.org/connect2id/nimbus-jose-jwt: JWSAlgorithm.java,
    // JWEAlgorithm.java, EncryptionMethod.java
    Library {
        language: Language::Java,
        gates: &[Gate::Names(&["com", "nimbusds"])],
        owners: &["JWSAlgorithm", "JWEAlgorithm", "EncryptionMethod"],
        constant: by_identifier,
        calls: &[
            ("JWSAlgorithm.parse", "0", ANY),
            ("JWEAlgorithm.parse", "0", ANY),
            ("EncryptionMethod.parse", "0", ANY),
            // "Unsecured (plain) JSON Web Token (JWT)"
            ("PlainJWT", "9=none", SIGN),
            ("PlainObject", "9=none", SIGN),
        ],
    },
    // https://github.com/spring-projects/spring-security:
    // oauth2/jose/jws/JwsAlgorithms.java, MacAlgorithm.java,
    // SignatureAlgorithm.java
    Library {
        language: Language::Java,
        gates: &[Gate::Names(&[
            "org",
            "springframework",
            "security",
            "oauth2",
            "jose",
        ])],
        owners: &["SignatureAlgorithm", "MacAlgorithm", "JwsAlgorithms"],
        constant: by_identifier,
        calls: &[
            ("SignatureAlgorithm.from", "0", ANY),
            ("MacAlgorithm.from", "0", ANY),
        ],
    },
    // https://bitbucket.org/b_c/jose4j
    Library {
        language: Language::Java,
        gates: &[Gate::Names(&["org", "jose4j"])],
        owners: &[
            "AlgorithmIdentifiers",
            "KeyManagementAlgorithmIdentifiers",
            "ContentEncryptionAlgorithmIdentifiers",
            "AlgorithmConstraints",
        ],
        constant: of_jose4j,
        calls: &[
            ("*.setAlgorithmHeaderValue", "0", ANY),
            ("*.setEncryptionMethodHeaderParameter", "0", ENCRYPT),
        ],
    },
    // https://github.com/golang-jwt/jwt, and the one that it goes on from
    Library {
        language: Language::Go,
        gates: &[
            Gate::Text("github.com/golang-jwt/jwt"),
            Gate::Text("github.com/dgrijalva/jwt-go"),
        ],
        owners: &[],
        constant: of_golang_jwt,
        calls: &[
            ("jwt.WithValidMethods", "0", VERIFY),
            ("jwt.GetSigningMethod", "0", ANY),
            ("jwt.New", "0", SIGN),
            ("jwt.NewWithClaims", "0", SIGN),
        ],
    },
    // https://github.com/go-jose/go-jose: shared.go
    Library {
        language: Language::Go,
        gates: &[
            Gate::Text("github.com/go-jose/go-jose"),
            Gate::Text("gopkg.in/go-jose/go-jose"),
            Gate::Text("github.com/square/go-jose"),
            Gate::Text("gopkg.in/square/go-jose"),
        ],
        owners: &[],
        constant: by_identifier,
        calls: &[
            ("jose.SignatureAlgorithm", "0", ANY),
            ("jose.KeyAlgorithm", "0", ANY),
            ("jose.ContentEncryption", "0", ANY),
        ],
    },
    // https://github.com/lestrrat-go/jwx: jwa/
    Library {
        language: Language::Go,
        gates: &[Gate::Text("github.com/lestrrat-go/jwx")],
        owners: &[],
        constant: by_identifier,
        calls: &[
            ("jwa.SignatureAlgorithm", "0", ANY),
            ("jwa.KeyEncryptionAlgorithm", "0", ANY),
            ("jwa.ContentEncryptionAlgorithm", "0", ANY),
        ],
    },
    // https://pyjwt.readthedocs.io, jwt/api_jwt.py and api_jws.py
    Library {
        language: Language::Python,
        gates: &[Gate::Names(&["jwt"])],
        owners: &[],
        constant: nothing,
        calls: &[
            ("jwt.encode", "2|algorithm=HS256", SIGN),
            ("jwt.decode", "2|algorithms", VERIFY),
            ("jwt.decode_complete", "2|algorithms", VERIFY),
            ("jwt.get_algorithm_by_name", "0", ANY),
        ],
    },
    // https://github.com/mpdavis/python-jose: jose/jwt.py, jws.py, jwe.py,
    // jwk.py, constants.py
    Library {
        language: Language::Python,
        gates: &[Gate::Names(&["jose"])],
        owners: &["ALGORITHMS"],
        constant: by_identifier,
        calls: &[
            ("jose.jwt.encode", "2|algorithm=HS256", SIGN),
            ("jose.jwt.decode", "2|algorithms", VERIFY),
            ("jose.jws.sign", "3|algorithm=HS256", SIGN),
            ("jose.jws.verify", "2|algorithms", VERIFY),
            (
                "jose.jwe.encrypt",
                "3|algorithm=dir;2|encryption=A256GCM",
                ENCRYPT,
            ),
            ("jose.jwk.construct", "1|algorithm", ANY),
        ],
    },
    // https://docs.authlib.org: jose/jws, jose/jwe, jose/jwt
    Library {
        language: Language::Python,
        gates: &[Gate::Names(&["authlib"])],
        owners: &[],
        constant: nothing,
        calls: &[
            ("authlib.jose.jwt.encode", "alg;enc", SIGN),
            ("authlib.jose.JsonWebToken", "0|algorithms", ANY),
            ("authlib.jose.JsonWebSignature", "0|algorithms", ANY),
            ("*.serialize_compact", "alg;enc", ANY),
            ("*.serialize_json", "alg;enc", ANY),
        ],
    },
    // https://github.com/authlib/joserfc: jws.py, jwe.py, jwt.py
    Library {
        language: Language::Python,
        gates: &[Gate::Names(&["joserfc"])],
        owners: &[],
        constant: nothing,
        calls: &[
            ("joserfc.jwt.encode", "alg;enc", SIGN),
            ("joserfc.jwt.decode", "algorithms", VERIFY),
            ("joserfc.jws.serialize_compact", "alg", SIGN),
            ("joserfc.jws.serialize_json", "alg", SIGN),
            ("joserfc.jws.deserialize_compact", "algorithms", VERIFY),
            ("joserfc.jws.deserialize_json", "algorithms", VERIFY),
            ("joserfc.jwe.encrypt_compact", "alg;enc", ENCRYPT),
            ("joserfc.jwe.encrypt_json", "alg;enc", ENCRYPT),
            ("joserfc.jwe.decrypt_compact", "algorithms", DECRYPT),
            ("joserfc.jwe.decrypt_json", "algorithms", DECRYPT),
        ],
    },
    // https://jwcrypto.readthedocs.io: jwt, jws, jwe
    Library {
        language: Language::Python,
        gates: &[Gate::Names(&["jwcrypto"])],
        owners: &[],
        constant: nothing,
        calls: &[
            ("jwcrypto.jwt.JWT", "alg;enc;algs", ANY),
            ("jwcrypto.jwe.JWE", "alg;enc;algs", ANY),
            ("*.add_signature", "alg", SIGN),
            ("*.add_recipient", "alg;enc", ENCRYPT),
        ],
    },
    // https://github.com/AzureAD/azure-activedirectory-identitymodel-extensions-for-dotnet
    Library {
        language: Language::CSharp,
        gates: &[
            Gate::Names(&["IdentityModel"]),
            Gate::Names(&["SecurityAlgorithms"]),
        ],
        owners: &["SecurityAlgorithms"],
        constant: of_identity_model,
        calls: &[
            ("SigningCredentials", "1;2", SIGN),
            ("EncryptingCredentials", "1;2", ENCRYPT),
        ],
    },
    // https://github.com/dvsekhvalnov/jose-jwt
    Library {
        language: Language::CSharp,
        gates: &[
            Gate::Names(&["Jose"]),
            Gate::Names(&["JwsAlgorithm"]),
            Gate::Names(&["JweAlgorithm"]),
        ],
        owners: &["JwsAlgorithm", "JweAlgorithm", "JweEncryption"],
        constant: by_identifier,
        // Behind a signature stand headers, behind a key algorithm that
        // of the content.
        calls: &[("JWT.Encode", "2;3?", ANY)],
    },
    // https://github.com/jwt-dotnet/jwt
    Library {
        language: Language::CSharp,
        gates: &[Gate::Names(&["JWT"])],
        owners: &["*"],
        constant: of_jwt_dotnet,
        calls: &[],
    },
    // https://github.com/firebase/php-jwt
    Library {
        language: Language::Php,
        gates: &[Gate::Names(&["Firebase", "JWT"])],
        owners: &[],
        constant: nothing,
        calls: &[
            ("JWT.encode", "2", SIGN),
            // Before `Key` came: a list of names.
            ("JWT.decode", "2?", VERIFY),
            ("Key", "1", VERIFY),
        ],
    },
    // https://github.com/web-token/jwt-library. Its algorithms are classes
    // ([`of_php_class`]).
    Library {
        language: Language::Php,
        gates: &[Gate::Names(&["Jose", "Component"])],
        owners: &[],
        constant: nothing,
        calls: &[
            ("*.addSignature", "alg", SIGN),
            ("*.withSharedProtectedHeader", "alg;enc", ENCRYPT),
        ],
    },
    // https://github.com/jwt/ruby-jwt: README, lib/jwt.rb. The name of its
    // module is known without a line that takes it in.
    Library {
        language: Language::Ruby,
        gates: &[Gate::Names(&["JWT"]), Gate::Text("jwt")],
        owners: &[],
        constant: nothing,
        calls: &[
            ("JWT.encode", "2=HS256", SIGN),
            ("JWT.decode", "algorithm|algorithms", VERIFY),
            ("*.sign!", "algorithm", SIGN),
            ("*.verify_signature!", "algorithm", VERIFY),
            ("*.verify!", "algorithm", VERIFY),
        ],
    },
    // https://github.com/nov/json-jwt: lib/json/jwt.rb
    Library {
        language: Language::Ruby,
        gates: &[Gate::Names(&["JSON", "JWT"]), Gate::Text("json/jwt")],
        owners: &[],
        constant: nothing,
        calls: &[("*.sign", "1?", SIGN), ("*.encrypt", "1?;2?", ENCRYPT)],
    },
    // https://github.com/Keats/jsonwebtoken: src/algorithms.rs, README
    Library {
        language: Language::Rust,
        gates: &[Gate::Names(&["jsonwebtoken"])],
        owners: &["Algorithm"],
        constant: by_identifier,
        // "HS256" is the default of both.
        calls: &[
            ("Header.default", "9=HS256", SIGN),
            ("Validation.default", "9=HS256", VERIFY),
            ("Header.new", "0", SIGN),
            ("Validation.new", "0", VERIFY),
            ("Algorithm.from_str", "0", ANY),
        ],
    },
    // https://github.com/jedisct1/rust-jwt-simple: README
    Library {
        language: Language::Rust,
        gates: &[Gate::Names(&["jwt_simple"])],
        owners: &["*"],
        constant: of_jwt_simple,
        calls: &[],
    },
];

/// The packages of JavaScript. A place is the number of the argument with the
/// members to go through; `?` behind it: say nothing where it is missing.
const JAVASCRIPT: &[Call] = &[
    // https://github.com/auth0/node-jsonwebtoken: "algorithm (default: HS256)"
    ("jsonwebtoken.sign", "2.algorithm=HS256", SIGN),
    ("jsonwebtoken.verify", "2.algorithms", VERIFY),
    // https://github.com/panva/jose: docs/
    ("jose.jwtVerify", "2.algorithms", VERIFY),
    ("jose.compactVerify", "2.algorithms", VERIFY),
    ("jose.flattenedVerify", "2.algorithms", VERIFY),
    ("jose.generalVerify", "2.algorithms", VERIFY),
    (
        "jose.jwtDecrypt",
        "2.keyManagementAlgorithms;2.contentEncryptionAlgorithms?",
        DECRYPT,
    ),
    (
        "jose.compactDecrypt",
        "2.keyManagementAlgorithms;2.contentEncryptionAlgorithms?",
        DECRYPT,
    ),
    (
        "jose.flattenedDecrypt",
        "2.keyManagementAlgorithms;2.contentEncryptionAlgorithms?",
        DECRYPT,
    ),
    (
        "jose.generalDecrypt",
        "2.keyManagementAlgorithms;2.contentEncryptionAlgorithms?",
        DECRYPT,
    ),
    ("jose.importSPKI", "1", ANY),
    ("jose.importPKCS8", "1", ANY),
    ("jose.importX509", "1", ANY),
    ("jose.importJWK", "1?", ANY),
    ("jose.generateKeyPair", "0", KEYGEN),
    ("jose.generateSecret", "0", KEYGEN),
    ("jose.setProtectedHeader", "0.alg;0.enc?", ANY),
    // https://github.com/auth0/node-jws, https://github.com/auth0/node-jwa
    ("jws.sign", "0.header.alg", SIGN),
    ("jws.createSign", "0.header.alg", SIGN),
    ("jws.verify", "1", VERIFY),
    ("jws.createVerify", "0.algorithm", VERIFY),
    ("jwa", "0", ANY),
    // https://github.com/hokaccha/node-jwt-simple
    ("jwt-simple.encode", "2=HS256", SIGN),
    ("jwt-simple.decode", "3", VERIFY),
    // https://github.com/nearform/fast-jwt
    ("fast-jwt.createSigner", "0.algorithm", SIGN),
    ("fast-jwt.createVerifier", "0.algorithms", VERIFY),
    // https://github.com/auth0/express-jwt
    ("express-jwt", "0.algorithms", VERIFY),
    ("express-jwt.expressjwt", "0.algorithms", VERIFY),
    // https://github.com/mikenicholson/passport-jwt
    ("passport-jwt.Strategy", "0.algorithms", VERIFY),
    // https://github.com/cisco/node-jose
    ("node-jose.JWS.createSign", "0.fields.alg?", SIGN),
    ("node-jose.JWS.createVerify", "1.algorithms?", VERIFY),
    (
        "node-jose.JWE.createEncrypt",
        "0.fields.alg?;0.contentAlg?",
        ENCRYPT,
    ),
    ("node-jose.JWE.createDecrypt", "1.algorithms?", DECRYPT),
    ("node-jose.JWK.createKey", "2.alg?", KEYGEN),
];

/// The names of the packages of [`JAVASCRIPT`].
pub(super) fn is_package(name: &str) -> bool {
    matches!(
        name,
        "jsonwebtoken"
            | "jose"
            | "jws"
            | "jwa"
            | "jwt-simple"
            | "fast-jwt"
            | "express-jwt"
            | "passport-jwt"
            | "node-jose"
    )
}

/// Words of which one stands in every file that uses one of the libraries.
pub(super) fn quick_words(language: Language) -> &'static str {
    match language {
        Language::Java => r"jsonwebtoken|auth0|nimbusds|jose4j|security\.oauth2\.jose",
        Language::Go => "/jwt|jose|/jwx",
        Language::Python => r"\bjwt\b|\bjose\b|authlib|joserfc|jwcrypto",
        Language::CSharp => r"IdentityModel|SecurityAlgorithms|\bJose\b|\bJWT\b|Jw[se]Algorithm",
        // The names of classes and methods have no fixed case there (PHP
        // manual, "Name resolution rules" and "The Basics" of functions).
        Language::Php => r"(?i)\bJWT\b|\bJose\\",
        Language::Ruby => "jwt",
        Language::Rust => "jsonwebtoken|jwt_simple",
        Language::JavaScript => {
            r#"jsonwebtoken|["'](?:npm:)?jose\b|["']jw[as]["']|jwt-simple|fast-jwt|express-jwt|passport-jwt|node-jose"#
        }
        _ => "",
    }
}

static QUICK: LazyLock<HashMap<Language, Regex>> = LazyLock::new(|| {
    Language::ALL
        .iter()
        .filter(|language| !quick_words(**language).is_empty())
        .filter_map(|language| {
            RegexBuilder::new(quick_words(*language))
                .unicode(false)
                .case_insensitive(!matches!(language, Language::Go))
                .build()
                .ok()
                .map(|words| (*language, words))
        })
        .collect()
});

fn starts_with_digit(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_digit())
}

/// What a file says about its tokens.
#[derive(Default)]
pub(super) struct Jose {
    /// Tokens without a signature that the program makes or accepts
    pub(super) unsecured: Vec<Unsecured>,
    /// The names that stand for a list or a map. `None`: for more than one
    /// thing.
    values: HashMap<String, Option<Range<usize>>>,
    /// Whether a key of PyJWT can bring its own algorithm
    own_key: bool,
    taken_in: TakenIn,
    /// The names that stand for a constant of a library, which counts where
    /// it stands. `false`: for another value too.
    given: HashMap<String, bool>,
    /// The tokens of arguments gone over so far
    gone_over: usize,
    /// The names of a program in Rust that are none of a library
    others: Others,
}

/// The constants that a file takes in to use them without their class.
#[derive(Default)]
pub(super) struct TakenIn {
    /// `import static a.b.JWSAlgorithm.ES256;`: the class of each name
    names: HashMap<String, String>,
    /// `import static a.b.JWSAlgorithm.*;`
    classes: HashSet<String>,
    /// Names that the file gives a meaning itself
    own: HashSet<String>,
    /// The places in such lines, where nothing is used
    pub(super) lines: HashSet<usize>,
}

impl TakenIn {
    /// The class of a constant that stands alone, out of those that count.
    pub(super) fn class_of(
        &self,
        name: &str,
        classes: impl IntoIterator<Item = &'static str>,
    ) -> Option<&'static str> {
        if self.own.contains(name) || (self.names.is_empty() && self.classes.is_empty()) {
            return None;
        }
        let of = self.names.get(name);
        classes
            .into_iter()
            .find(|class| of.is_some_and(|of| of == class) || self.classes.contains(*class))
    }
}

/// A token without a signature that a program makes or accepts.
pub(super) struct Unsecured {
    line: u32,
    symbol: String,
}

/// The entry for it.
pub(super) fn without_signature(rel: &str, unsecured: Unsecured) -> Asset {
    let place = Occurrence::at(rel)
        .line(unsecured.line)
        .symbol(unsecured.symbol)
        .context("the algorithm \"none\": call in source code; whether it ever runs is not known");
    Asset::new(
        "crypto/code/jwt-none".to_string(),
        "JWT without a signature".to_string(),
        AssetKind::Protocol(Box::new(ProtocolAsset::new(ProtocolType::Other, None))),
        Basis::Mentioned,
        place,
    )
    .with(FOUND_BY, CALL)
    .with("jose.unsecured", "true")
}

/// The algorithms of a registered name, each with what it does where the
/// name says that. `dir` names none: the key is used as it is.
fn algorithms_of(name: &str) -> Vec<(Option<Function>, AlgorithmSpec)> {
    if let Some(spec) = jose::signature_alg(name) {
        return vec![(None, spec)];
    }
    let content = matches!(name, "C20P" | "XC20P" | "A128GCM" | "A192GCM" | "A256GCM")
        || name.contains("CBC-HS");
    if content {
        return vec![(ENCRYPT, jose::content_encryption(name))];
    }
    jose::key_management(name, &Map::new(), None)
        .into_iter()
        .map(|(_, function, spec)| (Some(function), spec))
        .collect()
}

impl<'a> Code<'a> {
    /// The algorithms of tokens in a file of any language but JavaScript.
    pub(super) fn tokens_in_code(&mut self) {
        if self.language == Language::JavaScript {
            // Read with the other calls ([`Self::word_of_javascript`]).
            return;
        }
        if !QUICK
            .get(&self.language)
            .is_some_and(|words| words.is_match(self.data))
        {
            return;
        }
        self.prepare();
        let used: Vec<&'static Library> = LIBRARIES
            .iter()
            .filter(|library| {
                library.language == self.language
                    && library.gates.iter().any(|gate| self.takes_in(gate))
            })
            .collect();
        if self.language == Language::Php {
            self.classes_of_php();
        }
        if used.is_empty() {
            return;
        }
        self.jose.values = self.values_in_brackets();
        self.jose.own_key = self.language == Language::Python
            && (0..self.tokens.len()).any(|at| self.is_word(at, "PyJWK"));
        self.jose.taken_in = self.constants_taken_in();
        if self.language == Language::Rust {
            self.jose.others =
                self.names_of_others(|word| matches!(word, "jsonwebtoken" | "jwt_simple"));
        }
        self.jose.given = self.names_for_token_constants(&used);
        for at in 0..self.tokens.len() {
            if self.stopped {
                return;
            }
            if self.kind(at) != Some(Kind::Word) {
                continue;
            }
            for library in &used {
                self.constant_for_tokens(at, library);
                self.call_for_tokens(at, library);
            }
            if self.language == Language::CSharp {
                self.validation_of_identity_model(at);
            }
        }
    }

    /// The names that a file gives to constants of its libraries: `ALG =
    /// JWSAlgorithm.RS256`, `method := jwt.SigningMethodES256`.
    fn names_for_token_constants(&self, used: &[&'static Library]) -> HashMap<String, bool> {
        let mut given: HashMap<String, bool> = HashMap::new();
        for at in 1..self.tokens.len() {
            if !self.is_sign(at, "=")
                || self.is_sign(at + 1, "=")
                || self.is_sign(at + 1, ">")
                || self.is_sign(at - 1, "=")
            {
                continue;
            }
            // `:=` of Go, `val alg: JWSAlgorithm = ...` of Kotlin
            let back = match (self.is_sign(at - 1, ":"), at.checked_sub(2)) {
                (true, _) => 2,
                (false, Some(before)) if self.is_sign(before, ":") => 3,
                _ => 1,
            };
            let Some(word) = at.checked_sub(back).and_then(|name| self.word(name)) else {
                continue;
            };
            let constant = (at + 1..at + 12)
                .take_while(|at| {
                    self.kind(*at) != Some(Kind::LineEnd)
                        && ![";", ",", "("].iter().any(|sign| self.is_sign(*at, sign))
                })
                .filter(|at| self.joined(*at).is_some())
                .filter_map(|at| self.word(at))
                .any(|word| {
                    used.iter()
                        .any(|library| (library.constant)(word).is_some())
                });
            given
                .entry(self.folded(word))
                .and_modify(|all| *all &= constant)
                .or_insert(constant);
        }
        given
    }

    /// The constants that stand alone in a file, by the lines that take them
    /// in: `import static a.b.JWSAlgorithm.ES256;` of Java, the same without
    /// `static` in Kotlin, `use jsonwebtoken::Algorithm::*;` of Rust,
    /// `using static a.b.SecurityAlgorithms;` of C#.
    pub(super) fn constants_taken_in(&self) -> TakenIn {
        let mut found = TakenIn::default();
        for at in 0..self.tokens.len() {
            let is_static = self.is_word(at + 1, "static");
            let first = at + 1 + usize::from(is_static);
            match (self.language, self.word(at)) {
                (Language::Java, Some("import")) => {
                    let last = self.end_of_path(first);
                    if self.is_sign(last + 1, ".") && self.is_sign(last + 2, "*") {
                        found.classes.insert(self.text(last).to_string());
                    } else if last > first {
                        let class = self.text(last - 2).to_string();
                        found.names.insert(self.text(last).to_string(), class);
                    }
                    found.lines.insert(first);
                }
                (Language::CSharp, Some("using")) if is_static => {
                    let last = self.end_of_path(first);
                    found.classes.insert(self.text(last).to_string());
                    found.lines.insert(first);
                }
                (Language::Rust, Some("use")) if !found.lines.contains(&at) => {
                    self.taken_in_by_rust(first, &mut found);
                }
                _ => {}
            }
        }
        if found.names.is_empty() && found.classes.is_empty() {
            return found;
        }
        for at in 0..self.tokens.len() {
            match self.word(at) {
                // `enum Algorithm { ES256, RS256 }`
                Some("enum") => {
                    let open = (at + 1..at + 20).find(|at| self.is_sign(*at, "{"));
                    for at in open
                        .into_iter()
                        .flat_map(|open| open + 1..open + MOST_IN_A_LINE)
                    {
                        if self.is_sign(at, "}") || self.is_sign(at, ";") {
                            break;
                        }
                        found.own.extend(self.word(at).map(str::to_string));
                    }
                }
                // `const RS256: &str = "RS256";`
                Some("const" | "static" | "let" | "val" | "var") => {
                    found.own.extend(self.word(at + 1).map(str::to_string));
                }
                // `JWSAlgorithm ES256 = JWSAlgorithm.RS256;`
                Some(word)
                    if self.is_sign(at + 1, "=")
                        && !self.is_sign(at + 2, "=")
                        && !self.is_sign(at + 2, ">")
                        && self.joined(at).is_none() =>
                {
                    found.own.insert(word.to_string());
                }
                _ => {}
            }
        }
        found
    }

    /// The last name of `a.b.C`.
    pub(super) fn end_of_path(&self, first: usize) -> usize {
        let mut last = first;
        while self.is_sign(last + 1, ".") && self.word(last + 2).is_some() {
            last += 2;
        }
        last
    }

    /// `use jsonwebtoken::{Algorithm::{self, RS256}, Header};`
    fn taken_in_by_rust(&self, first: usize, found: &mut TakenIn) {
        // What stands before the last `::`, and the same in front of each
        // brace that is open.
        let mut owner: Option<&str> = None;
        let mut above: Vec<Option<&str>> = Vec::new();
        let mut last: Option<&str> = None;
        for at in first..self.tokens.len().min(first + MOST_IN_A_LINE) {
            found.lines.insert(at);
            if let Some(word) = self.word(at) {
                last = Some(word);
                if let Some(owner) = owner {
                    found.names.insert(word.to_string(), owner.to_string());
                }
                continue;
            }
            match self.text(at) {
                ":" => owner = last,
                "{" => above.push(owner),
                "," => owner = above.last().copied().flatten(),
                "}" => {
                    above.pop();
                }
                "*" => found.classes.extend(owner.map(str::to_string)),
                _ => break,
            }
        }
    }

    /// Whether a word is a name of these tables. In PHP a class and a method
    /// can be written in any case.
    fn is_named(&self, word: &str, name: &str) -> bool {
        word == name || (self.language == Language::Php && word.eq_ignore_ascii_case(name))
    }

    /// Whether a file names a library.
    fn takes_in(&self, gate: &Gate) -> bool {
        match gate {
            Gate::Names(names) if self.language == Language::Python => {
                self.imports.values().any(|path| {
                    names
                        .iter()
                        .any(|name| path.split('.').next() == Some(*name))
                })
            }
            Gate::Names(names) if self.takes_in_class_of_php(names) => true,
            Gate::Names(names) => (0..self.tokens.len()).any(|at| {
                let mut place = at;
                names.iter().enumerate().all(|(n, name)| {
                    if n > 0 {
                        // `::`, `.` and `\` between two names
                        let Some(next) = (place + 1..place + 4).find(|at| self.word(*at).is_some())
                        else {
                            return false;
                        };
                        if self.joined(next).is_none() {
                            return false;
                        }
                        place = next;
                    }
                    self.word(place)
                        .is_some_and(|word| self.is_named(word, name))
                })
            }),
            Gate::Text(start) if self.language == Language::Go => {
                self.imports.values().any(|path| path.starts_with(start))
            }
            Gate::Text(text) => (0..self.tokens.len()).any(|at| {
                // `require 'jwt'`, `require('jwt')`
                let word = |back: usize| {
                    at.checked_sub(back)
                        .is_some_and(|at| self.is_word(at, "require"))
                };
                self.kind(at) == Some(Kind::Text)
                    && self.text(at) == *text
                    && (word(1) || (word(2) && self.is_sign(at - 1, "(")))
            }),
        }
    }

    /// The names of a Go file for the packages of a library.
    fn is_package_of_go(&self, owner: &str, library: &Library) -> bool {
        self.imports.iter().any(|(name, path)| {
            let known = library.gates.iter().any(|gate| match gate {
                Gate::Text(start) => path.starts_with(start),
                Gate::Names(_) => false,
            });
            // A name with a sign in it is that of the folder; the package
            // is called after the thing itself.
            let name = match name.as_str() {
                folder if folder.contains(['-', '.']) && folder.contains("jose") => "jose",
                folder if folder.contains(['-', '.']) => "jwt",
                name => name,
            };
            known && name == owner
        })
    }

    /// `new Sha256()` behind `use Lcobucci\JWT\Signer\Rsa\Sha256;`.
    fn classes_of_php(&mut self) {
        // What a name stands for, by the `use` lines: `use A\B;`,
        // `use A\B as C;`, `use A\{B, C as D};`
        let mut names: HashMap<&'a str, String> = HashMap::new();
        let mut at = 0;
        while at < self.tokens.len() {
            let begins = self.is_word(at, "use") && !self.is_sign(at + 1, "(");
            at += 1;
            if !begins {
                continue;
            }
            let mut group = String::new();
            let mut path = String::new();
            let mut last = None;
            let mut renamed = false;
            let from = at;
            for place in from..self.tokens.len().min(from + 400) {
                at = place;
                match self.kind(place) {
                    Some(Kind::Word) if self.text(place) == "as" => renamed = true,
                    Some(Kind::Word) => {
                        let word = self.text(place);
                        last = Some(word);
                        if !renamed {
                            path.push_str(word);
                        }
                    }
                    Some(Kind::Sign) => match self.text(place) {
                        "\\" if !path.is_empty() => path.push('\\'),
                        "{" => group = std::mem::take(&mut path),
                        sign @ ("," | ";" | "}") => {
                            if let Some(name) = last.take().filter(|_| !path.is_empty()) {
                                names.insert(name, format!("{group}{path}"));
                            }
                            path.clear();
                            renamed = false;
                            if sign == ";" {
                                break;
                            }
                        }
                        _ => {}
                    },
                    _ => {}
                }
            }
        }
        for at in 0..self.tokens.len() {
            if self.kind(at) != Some(Kind::Word) || self.stopped {
                continue;
            }
            // `new Sha256()`, `Sha256::create()`
            let created = self.is_sign(at + 1, ":")
                && self.is_sign(at + 2, ":")
                && self.is_word(at + 3, "create");
            let (parts, start) = self.path(at);
            let new = self
                .before(start)
                .is_some_and(|before| self.is_word(before, "new"))
                // `new \Lcobucci\JWT\Signer\Rsa\Sha256()`
                || (start.checked_sub(1).is_some_and(|sign| self.is_sign(sign, "\\"))
                    && start.checked_sub(2).is_some_and(|word| self.is_word(word, "new")));
            if !(created || new) || self.is_sign(at + 1, "\\") {
                continue;
            }
            let written = parts.join("\\");
            let full = match parts.first().and_then(|first| names.get(first)) {
                Some(path) => {
                    let rest = parts.get(1..).unwrap_or_default().join("\\");
                    if rest.is_empty() {
                        path.clone()
                    } else {
                        format!("{path}\\{rest}")
                    }
                }
                None => written,
            };
            match of_php_class(&full) {
                Some(Meaning::Jose("none")) => self.is_unsecured(at, "None".to_string()),
                Some(meaning) => {
                    let last = full.rsplit('\\').take(2).collect::<Vec<_>>();
                    let symbol = last.into_iter().rev().collect::<Vec<_>>().join("\\");
                    self.take_meaning(at, start, meaning, None, symbol);
                }
                None => {}
            }
        }
    }

    /// `JWSAlgorithm.RS256`, `jwt.SigningMethodRS256`, `Algorithm::ES256`.
    fn constant_for_tokens(&mut self, at: usize, library: &'static Library) {
        let word = self.text(at);
        let Some(meaning) = (library.constant)(word) else {
            return;
        };
        if self.is_of_the_program(at) {
            return;
        }
        let (parts, start) = self.path(at);
        let alone = parts.len() == 1 && self.joined(at).is_none() && !self.is_sign(at + 1, "(");
        let owner = match parts.len().checked_sub(2).and_then(|n| parts.get(n)) {
            Some(owner) => Some(*owner),
            None if alone => (self.jose.taken_in).class_of(word, library.owners.iter().copied()),
            None => None,
        };
        if self.jose.taken_in.lines.contains(&start) {
            return;
        }
        let any = library.owners.contains(&"*");
        let fits = match owner {
            _ if any => self.creates_or_goes_on(at, start),
            Some(owner) if self.language == Language::Go => self.is_package_of_go(owner, library),
            Some(owner) => library.owners.contains(&owner),
            None => false,
        };
        // A list of what is not allowed says nothing of what is used.
        if !fits || self.is_forbidden(start) {
            return;
        }
        let symbol = match owner {
            Some(owner) if !any => format!("{owner}.{word}"),
            _ => word.to_string(),
        };
        self.take_meaning(at, start, meaning, None, symbol);
    }

    /// Whether a name stands behind a type that the program defines:
    /// `Algorithm::RS256` with an `enum Algorithm` in the file.
    fn is_of_the_program(&self, at: usize) -> bool {
        if self.language == Language::Rust {
            return self.is_of_others(at, &self.jose.others);
        }
        let (parts, start) = self.path(at);
        if self.language == Language::Php {
            if let Some(of_library) = self.is_class_of_firebase(start) {
                return !of_library;
            }
            // `\Mine\JWT::encode()`: a class `JWT` of another namespace.
            if let [.., space, class, _] = parts.as_slice() {
                if class.eq_ignore_ascii_case("jwt") && !self.is_space_of_firebase(space) {
                    return true;
                }
            }
        }
        parts.len() > 1
            && parts
                .first()
                .is_some_and(|first| self.own.contains(&self.folded(first)))
    }

    /// Whether a class or a type is used here: `new HS256()`,
    /// `HS256Key::generate()`, and not where it is only taken in.
    fn creates_or_goes_on(&self, at: usize, start: usize) -> bool {
        let new = self
            .before(start)
            .is_some_and(|before| self.is_word(before, "new"));
        new || (self.language == Language::Rust
            && self.is_sign(at + 1, ":")
            && self.is_sign(at + 2, ":")
            && self.word(at + 3).is_some()
            && self.is_sign(at + 4, "("))
    }

    /// Whether a name stands in a list of what a program refuses:
    /// `new AlgorithmConstraints(ConstraintType.BLOCK, ...)`.
    fn is_forbidden(&self, start: usize) -> bool {
        self.call_around(start).is_some_and(|open| {
            let end = self.closes(open).unwrap_or(open);
            (open..end.min(open + MOST_IN_ARGUMENT)).any(|at| {
                matches!(
                    self.word(at),
                    Some("BLOCK" | "BLACKLIST" | "DISALLOW_NONE" | "DISALLOW")
                )
            })
        })
    }

    /// The bracket of the call that a place stands in.
    pub(super) fn call_around(&self, start: usize) -> Option<usize> {
        let mut at = start;
        for _ in 0..MOST_IN_ARGUMENT {
            at = at.checked_sub(1)?;
            if self.kind(at) != Some(Kind::Sign) {
                continue;
            }
            match self.bytes(at) {
                b")" | b"]" | b"}" => at = self.opens(at).filter(|open| *open < at)?,
                b"(" => return Some(at),
                b";" => return None,
                _ => {}
            }
        }
        None
    }

    /// Whether `none` is given to a call that signs with it or accepts it,
    /// and is not only compared with: `NewWithClaims(jwt.SigningMethodNone,
    /// claims)`, `signWith(SignatureAlgorithm.NONE, key)`.
    fn is_given_to_a_token(&self, start: usize) -> bool {
        let name = self
            .call_around(start)
            .and_then(|open| self.before(open))
            .and_then(|name| self.word(name));
        matches!(
            name,
            Some(
                "NewWithClaims"
                    | "New"
                    | "signWith"
                    | "setAlgorithmHeaderValue"
                    | "AlgorithmConstraints"
                    | "SigningCredentials"
                    | "Encode"
                    | "WithKey"
                    | "sign"
                    | "require"
            )
        )
    }

    /// Add what a name of a library stands for.
    fn take_meaning(
        &mut self,
        at: usize,
        start: usize,
        meaning: Meaning,
        function: Option<Function>,
        symbol: String,
    ) {
        match meaning {
            Meaning::Unsecured => self.is_unsecured(at, symbol),
            // `Algorithm.none()` makes one; a constant counts where a call
            // gets it.
            Meaning::Jose("none") => {
                if self.is_sign(at + 1, "(") || self.is_given_to_a_token(start) {
                    self.is_unsecured(at, symbol);
                }
            }
            Meaning::Jose(name) => self.take_registered(at, name, function, &symbol),
            Meaning::Named("!oaep") => {
                let spec = AlgorithmSpec::new(Family::Rsa).scheme(RsaScheme::Oaep);
                self.settle(at, Outcome::Known(spec), ENCRYPT, symbol);
            }
            Meaning::Named(name) => {
                let spec = names::parse(name).unwrap_or_else(|| AlgorithmSpec::unknown(name));
                self.settle(at, Outcome::Known(spec), function, symbol);
            }
        }
    }

    fn is_unsecured(&mut self, at: usize, symbol: String) {
        let line = self.line(at);
        if self.jose.unsecured.len() < 1_000
            && !self.jose.unsecured.iter().any(|token| token.line == line)
        {
            self.jose.unsecured.push(Unsecured { line, symbol });
        }
    }

    fn take_registered(&mut self, at: usize, name: &str, function: Option<Function>, symbol: &str) {
        for (own, spec) in algorithms_of(name) {
            // The key of a signature is made or used by the call; what wraps
            // or encrypts says it by its name.
            let function = match (own, function) {
                (_, KEYGEN) => KEYGEN,
                (Some(Function::Encrypt), DECRYPT) => DECRYPT,
                (Some(own), _) => Some(own),
                (None, SIGN) if spec.family == Family::Hmac => Some(Function::Tag),
                (None, SIGN | VERIFY) => function,
                (None, _) => super::functions_of(&spec),
            };
            self.settle(at, Outcome::Known(spec), function, symbol.to_string());
        }
    }

    /// The names of the file that stand for a list or a map, and nothing
    /// else: `ALGORITHMS = ["RS256"]`, `$header = ['alg' => 'HS256'];`.
    fn values_in_brackets(&self) -> HashMap<String, Option<Range<usize>>> {
        let mut found: HashMap<String, Option<Range<usize>>> = HashMap::new();
        for at in 1..self.tokens.len() {
            if !self.is_sign(at, "=")
                || self.is_sign(at + 1, "=")
                || self.is_sign(at + 1, ">")
                || self.is_sign(at - 1, "=")
            {
                continue;
            }
            let name = if self.is_sign(at - 1, ":") {
                at.checked_sub(2)
            } else {
                Some(at - 1)
            };
            let Some(word) = name.and_then(|name| self.word(name)) else {
                continue;
            };
            // `[]string{"RS256"}`, `new[] { "RS256" }`, `List.of("RS256")`
            let open = (at + 1..at + 9).find(|at| {
                self.is_sign(*at, "{")
                    || self.is_sign(*at, "(")
                    || (self.is_sign(*at, "[") && !self.is_sign(at + 1, "]"))
                    || self.is_sign(*at, ";")
                    || self.kind(*at) == Some(Kind::LineEnd)
            });
            let value = open
                .filter(|open| !self.is_sign(*open, ";"))
                .and_then(|open| self.closes(open).map(|close| open..close + 1));
            found
                .entry(self.folded(word))
                .and_modify(|entry| *entry = None)
                .or_insert(value);
        }
        found
    }

    /// `jwt.encode(payload, key, algorithm="RS256")`.
    fn call_for_tokens(&mut self, at: usize, library: &'static Library) {
        let word = self.text(at);
        // `token.sign!(...)` of Ruby
        let loud = self.language == Language::Ruby && self.is_sign(at + 1, "!");
        let last = if loud { at + 1 } else { at };
        let without = self.language == Language::Ruby && !self.is_sign(last + 1, "(");
        if !self.is_sign(last + 1, "(") && !without {
            return;
        }
        let by_last_name = |name: &str| {
            let name = name.rsplit('.').next().unwrap_or(name);
            match name.strip_suffix('!') {
                Some(name) => loud && self.is_named(word, name),
                None => !loud && self.is_named(word, name),
            }
        };
        // `from jwt import decode as check`: any name can be one of them.
        let python = self.language == Language::Python;
        if !python && !library.calls.iter().any(|(name, _, _)| by_last_name(name)) {
            return;
        }
        let (parts, start) = self.path(at);
        let full = self.full_name(&parts).join(".");
        let by_name = |name: &str| {
            if python {
                full == name
            } else {
                by_last_name(name)
            }
        };
        if !library
            .calls
            .iter()
            .any(|(name, _, _)| by_name(name) || (name.starts_with("*.") && by_last_name(name)))
            // `builder().signWith(key)` declares nothing.
            || (parts.first() != Some(&"") && self.is_declared(start, at, 0))
            || self.is_of_the_program(at)
        {
            return;
        }
        let owner = parts
            .len()
            .checked_sub(2)
            .and_then(|n| parts.get(n))
            .copied();
        for (name, places, function) in library.calls {
            let of_an_object = name.starts_with("*.") && by_last_name(name);
            if !by_name(name) && !of_an_object {
                continue;
            }
            let fits = match (name.strip_prefix("*."), self.language) {
                (Some(_), _) => owner.is_some(),
                (None, Language::Python) => full == *name,
                (None, Language::Go) => {
                    owner.is_some_and(|owner| self.is_package_of_go(owner, library))
                }
                (None, _) => match name.split_once('.') {
                    Some((object, _)) => owner.is_some_and(|owner| self.is_named(owner, object)),
                    // A class: `new Key($key, 'HS256')`
                    None => self
                        .before(start)
                        .is_some_and(|before| self.is_word(before, "new")),
                },
            };
            if !fits {
                continue;
            }
            let arguments = self.arguments(last);
            let symbol = name.trim_start_matches("*.").to_string();
            if python && *name == "jwt.encode" && self.encode_of_pyjwt(at, &arguments, &symbol) {
                return;
            }
            for place in places.split(';') {
                self.place_for_tokens(at, place, &arguments, *function, &symbol, library);
            }
            return;
        }
    }

    /// What `jwt.encode` of PyJWT takes besides its argument `algorithm`
    /// (jwt/api_jws.py): the `alg` of the headers goes before it, `None`
    /// stands for no signature, and a key of the class `PyJWK` can bring its
    /// own. Whether that settles the call.
    fn encode_of_pyjwt(&mut self, at: usize, arguments: &[Range<usize>], symbol: &str) -> bool {
        if let Some(part) = self.named(arguments, "alg") {
            if let Value::Name(name) = self.value(part, 0) {
                return self.text_for_tokens(at, &name, true, SIGN, symbol);
            }
        }
        let own_key = self.jose.own_key;
        let given = self.argument(arguments, "2|algorithm");
        match given {
            Some(part) if self.is_word(part.start, "None") && part.len() == 1 => {
                if own_key {
                    self.settle(at, Outcome::AtRunTime, SIGN, symbol.to_string());
                } else {
                    self.is_unsecured(at, symbol.to_string());
                }
                true
            }
            Some(_) => false,
            None => {
                let open = own_key || self.argument(arguments, "3|headers").is_some();
                if open {
                    self.settle(at, Outcome::AtRunTime, SIGN, symbol.to_string());
                }
                open
            }
        }
    }

    /// The algorithms at one place of a call.
    fn place_for_tokens(
        &mut self,
        at: usize,
        place: &str,
        arguments: &[Range<usize>],
        function: Option<Function>,
        symbol: &str,
        library: &'static Library,
    ) {
        let (which, default) = match place.split_once('=') {
            Some((which, default)) => (which, Some(default)),
            None => (place, None),
        };
        // `alg` stands in a map, which can have a name of its own.
        let names = || {
            which
                .split('|')
                .filter(|name| !starts_with_digit(name) && *name != "all")
        };
        let mut part = None;
        if which == "all" {
            part = arguments
                .first()
                .zip(arguments.last())
                .map(|(first, last)| first.start..last.end);
        } else if starts_with_digit(which) {
            // `**options` stands in no place of its own.
            part = self
                .argument(arguments, which.trim_end_matches('?'))
                .filter(|part| !self.is_spread(part));
        }
        let part = part
            .or_else(|| names().find_map(|name| self.named(arguments, name)))
            .or_else(|| {
                let maps: Vec<Range<usize>> = arguments
                    .iter()
                    .filter_map(|part| self.word(part.end.checked_sub(1)?))
                    .filter_map(|name| self.jose.values.get(&self.folded(name))?.clone())
                    .collect();
                names().find_map(|name| self.named(&maps, name))
            });
        let only_registered = which.ends_with('?');
        let Some(part) = part else {
            // `jwt.encode(claims, key, **options)`, the last argument of
            // `JWT.decode(token, key, true, options)` and the first one of
            // `jwt.encode(header, claims, key)` can give any.
            let is_name = |part: &Range<usize>| part.len() == 1 && self.word(part.start).is_some();
            let rest = arguments.iter().any(|part| self.is_spread(part))
                || (self.language == Language::Ruby && arguments.get(3).is_some_and(is_name))
                || (which == "alg" && arguments.iter().any(is_name));
            match default {
                _ if rest && !only_registered => {
                    self.settle(at, Outcome::AtRunTime, function, symbol.to_string());
                }
                Some("none") => self.is_unsecured(at, symbol.to_string()),
                Some(name) => self.take_registered(at, name, function, symbol),
                None => {}
            }
            return;
        };
        // `self::ALG`, `$this->alg`: a constant of a class
        let is_path = part.len() > 1
            && part.clone().all(|at| {
                self.word(at).is_some()
                    || [".", ":", "-", ">"]
                        .iter()
                        .any(|sign| self.is_sign(at, sign))
            });
        if is_path {
            if let Value::Name(name) = self.value(part.clone(), 0) {
                if self.text_for_tokens(at, &name, false, function, symbol) {
                    return;
                }
            }
        }
        let mut found = false;
        let mut open = false;
        let mut other = false;
        let mut seen: HashSet<usize> = HashSet::new();
        // `true`: behind a call, where a text can be anything.
        let mut left = vec![(part, 0u32, only_registered)];
        while let Some((part, depth, quiet)) = left.pop() {
            let is_one = |at: &usize| self.kind(*at) != Some(Kind::LineEnd);
            let whole = part.clone().filter(is_one).take(2).count() == 1;
            // What each open bracket holds, the innermost one last
            let mut inside: Vec<Holds> = Vec::new();
            for place in part.clone().take(MOST_IN_ARGUMENT) {
                self.jose.gone_over += 1;
                if self.jose.gone_over > MOST_GONE_OVER {
                    open = true;
                    left.clear();
                    break;
                }
                let holds = inside.last().copied();
                // A name belongs here: the argument is this alone, or it is
                // an entry of a list.
                let fits = !quiet
                    && match holds {
                        None => whole,
                        Some(Holds::List) => self.stands_in_a_list(place),
                        Some(_) => false,
                    };
                match self.kind(place) {
                    Some(Kind::Sign) => match self.bytes(place) {
                        b"(" | b"[" | b"{" => inside.push(self.what_holds(place)),
                        b")" | b"]" | b"}" => {
                            inside.pop();
                        }
                        _ => {}
                    },
                    Some(Kind::Text | Kind::Word) if holds == Some(Holds::Index) => open = true,
                    Some(Kind::Text) => {
                        if self.is_name_of_a_member(place) {
                            continue;
                        }
                        // `%w[RS256 RS384]`
                        let ruby = self.language == Language::Ruby;
                        let texts = self
                            .text(place)
                            .split(move |c: char| ruby && c.is_ascii_whitespace());
                        for text in texts.filter(|text| !text.is_empty()) {
                            if self.text_for_tokens(place, text, fits, function, symbol) {
                                found = true;
                            } else {
                                open = true;
                            }
                        }
                    }
                    Some(Kind::Word) => {
                        let word = self.text(place);
                        let is_constant = (library.constant)(word).is_some();
                        if is_constant
                            && (self.joined(place).is_some()
                                || (self.jose.taken_in)
                                    .class_of(word, library.owners.iter().copied())
                                    .is_some())
                        {
                            // Taken where it stands ([`Self::constant_for_tokens`]).
                            found = true;
                            continue;
                        }
                        if self.jose.given.get(&self.folded(word)) == Some(&true) {
                            found = true;
                            continue;
                        }
                        if self.is_symbol(place)
                            && self.text_for_tokens(place, word, fits, function, symbol)
                        {
                            found = true;
                            continue;
                        }
                        let value = self.jose.values.get(&self.folded(word)).cloned().flatten();
                        if let Some(value) = value.filter(|_| depth < 3) {
                            let part = match self.member_taken(place) {
                                // `OPTIONS["alg"]`
                                Some(name) => name.and_then(|name| self.named(&[value], name)),
                                None => Some(value),
                            };
                            match part {
                                Some(part) if seen.insert(part.start) => {
                                    let quiet = quiet || holds == Some(Holds::Call);
                                    left.push((part, depth + 1, quiet));
                                }
                                Some(_) => {}
                                None => open = true,
                            }
                            continue;
                        }
                        match self.value(place..place + 1, 0) {
                            Value::Name(name)
                                if self.text_for_tokens(at, &name, fits, function, symbol) =>
                            {
                                found = true;
                            }
                            _ => {
                                let is_nothing = matches!(
                                    word,
                                    "None" | "null" | "nil" | "NULL" | "true" | "false"
                                );
                                open |= !is_nothing;
                                // `["RS256", other]`
                                other |= !is_nothing && fits;
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        if other || (!found && open && !only_registered) {
            self.settle(at, Outcome::AtRunTime, function, symbol.to_string());
        }
    }

    /// `*options`, `**options`, `...$options`
    fn is_spread(&self, part: &Range<usize>) -> bool {
        self.is_sign(part.start, "*") || self.is_sign(part.start, ".")
    }

    /// What a bracket in the argument of a call holds.
    fn what_holds(&self, open: usize) -> Holds {
        let Some(before) = self.before(open) else {
            return Holds::List;
        };
        let name = self.word(before);
        let closed = self.is_sign(before, ")") || self.is_sign(before, "]");
        match self.bytes(open) {
            // `options["alg"]`, `config()["alg"]`
            b"[" if (name.is_some() || closed) && self.follows_closely(open) => Holds::Index,
            // `ENV.fetch("ALG") { "RS256" }`
            b"{" if self.language == Language::Ruby && (name.is_some() || closed) => Holds::Call,
            b"(" => match name {
                Some("of") => {
                    // `Map.of("alg", "RS256")`
                    let (parts, _) = self.path(before);
                    if parts.contains(&"Map") {
                        Holds::Call
                    } else {
                        Holds::List
                    }
                }
                Some(name) if !LISTS.contains(&name) => Holds::Call,
                _ => Holds::List,
            },
            _ => Holds::List,
        }
    }

    /// Whether a text is the name of what stands behind it: `"alg": value`,
    /// `'alg' => value`. The first one of `x ? "RS256" : "HS256"` is not.
    fn is_name_of_a_member(&self, at: usize) -> bool {
        let begins = self
            .before(at)
            .is_some_and(|before| self.is_sign(before, "{") || self.is_sign(before, ","));
        (self.is_sign(at + 1, "=") && self.is_sign(at + 2, ">"))
            || (self.is_sign(at + 1, ":") && begins)
    }

    /// Whether a word is a symbol of Ruby: `:RS256`, and not the value in
    /// `algorithm: name`.
    fn is_symbol(&self, at: usize) -> bool {
        let Some(colon) = at.checked_sub(1) else {
            return false;
        };
        let named = colon
            .checked_sub(1)
            .is_some_and(|before| self.word(before).is_some() && self.follows_closely(colon));
        self.language == Language::Ruby
            && self.is_sign(colon, ":")
            && self.follows_closely(at)
            && !named
    }

    /// The member that is taken out of a value: `OPTIONS["alg"]`,
    /// `OPTIONS[:alg]`, `options.get("alg")`. `Some(None)`: one that the file
    /// does not name.
    fn member_taken(&self, at: usize) -> Option<Option<&'a str>> {
        let open = if self.is_sign(at + 1, "[") {
            at + 1
        } else {
            let method = (at + 2..at + 4)
                .find(|place| self.word(*place).is_some())
                .filter(|place| self.joined(*place).is_some())?;
            if !matches!(self.text(method), "get" | "fetch") || !self.is_sign(method + 1, "(") {
                return None;
            }
            method + 1
        };
        let symbol = self.is_sign(open + 1, ":");
        let name = open + 1 + usize::from(symbol);
        Some(if symbol {
            self.word(name)
        } else {
            self.plain_text(name)
        })
    }

    /// Whether a text is an entry of a list by itself.
    fn stands_in_a_list(&self, at: usize) -> bool {
        let before = at.checked_sub(1);
        before.is_some_and(|before| {
            ["[", "{", "(", ","]
                .iter()
                .any(|sign| self.is_sign(before, sign))
        }) && ["]", "}", ")", ","]
            .iter()
            .any(|sign| self.is_sign(at + 1, sign))
    }

    /// Add the algorithm of a text. `alone`: it stands where a name belongs,
    /// so that one which is not registered is said too, without the text: it
    /// can be a key that was given in the wrong place. Whether it is one.
    fn text_for_tokens(
        &mut self,
        at: usize,
        text: &str,
        alone: bool,
        function: Option<Function>,
        symbol: &str,
    ) -> bool {
        let known = REGISTERED
            .iter()
            .copied()
            // `DIR` of a library that reads any case
            .find(|name| *name == text || (*name == "dir" && text == "DIR"));
        match known {
            // firebase/php-jwt knows no "none": `sign` and `decode` throw.
            Some("none")
                if self.language == Language::Php
                    && matches!(symbol, "JWT.encode" | "JWT.decode" | "Key") => {}
            Some("none") => self.is_unsecured(at, symbol.to_string()),
            Some(name) => self.take_registered(at, name, function, symbol),
            None if alone && !text.is_empty() => {
                let spec = AlgorithmSpec::unknown(NOT_REGISTERED);
                self.settle(at, Outcome::Known(spec), function, symbol.to_string());
            }
            None => return false,
        }
        true
    }

    /// `ValidAlgorithms = new[] { "RS256" }`, `RequireSignedTokens = false`
    /// of `TokenValidationParameters`.
    fn validation_of_identity_model(&mut self, at: usize) {
        if !self.is_sign(at + 1, "=") || self.is_sign(at + 2, "=") {
            return;
        }
        match self.text(at) {
            "RequireSignedTokens" if self.is_word(at + 2, "false") => {
                self.is_unsecured(at, "RequireSignedTokens".to_string());
            }
            "ValidAlgorithms" => {
                let Some(library) = LIBRARIES
                    .iter()
                    .find(|library| library.owners.contains(&"SecurityAlgorithms"))
                else {
                    return;
                };
                let mut end = at + 2;
                while end < self.tokens.len().min(at + 200) {
                    if [",", ";", "}"].iter().any(|sign| self.is_sign(end, sign)) {
                        break;
                    }
                    end = self.closes(end).filter(|close| *close > end).unwrap_or(end) + 1;
                }
                let value = at + 2..end;
                self.place_for_tokens(
                    at,
                    "0",
                    &[value],
                    VERIFY,
                    "TokenValidationParameters.ValidAlgorithms",
                    library,
                );
            }
            _ => {}
        }
    }

    // ---- JavaScript

    /// A call of one of the packages for tokens.
    pub(super) fn token_call_of_javascript(
        &mut self,
        at: usize,
        path: &[String],
        arguments: &[Range<usize>],
    ) {
        let names: Vec<&str> = path.iter().map(String::as_str).collect();
        // `new UnsecuredJWT(claims)` makes a token without a signature, and
        // `UnsecuredJWT.decode(token)` accepts one.
        if let ["jose", "UnsecuredJWT"] | ["jose", "UnsecuredJWT", "decode"] = names.as_slice() {
            self.is_unsecured(at, names.get(1..).unwrap_or_default().join("."));
            return;
        }
        let mut key = names.join(".");
        let mut does = ANY;
        // `new SignJWT(claims).setProtectedHeader({ alg })`
        if let ["jose", builder, .., "setProtectedHeader"] = names.as_slice() {
            does = if builder.contains("Sign") {
                SIGN
            } else {
                ENCRYPT
            };
            key = "jose.setProtectedHeader".to_string();
        }
        let Some((name, places, function)) = JAVASCRIPT.iter().find(|(name, _, _)| *name == key)
        else {
            return;
        };
        let symbol = name.split_once('.').map_or(*name, |(_, call)| call);
        // `jws.verify(token, key)`, as it was before the algorithm came.
        if *name == "jws.verify" && arguments.len() < 3 {
            self.settle(at, Outcome::AtRunTime, *function, symbol.to_string());
            return;
        }
        self.places_of_javascript(at, places, arguments, does.or(*function), symbol);
    }

    /// `token.setProtectedHeader({ alg })` of an object that a file with the
    /// package `jose` made before.
    pub(super) fn header_of_jose(&mut self, at: usize, arguments: &[Range<usize>]) {
        self.places_of_javascript(at, "0.alg;0.enc?", arguments, ANY, "setProtectedHeader");
    }

    fn places_of_javascript(
        &mut self,
        at: usize,
        places: &str,
        arguments: &[Range<usize>],
        function: Option<Function>,
        symbol: &str,
    ) {
        for place in places.split(';') {
            let (place, default) = match place.split_once('=') {
                Some((place, default)) => (place, Some(default)),
                None => (place, None),
            };
            let quiet = place.ends_with('?');
            let mut members = place.trim_end_matches('?').split('.');
            let argument = members
                .next()
                .and_then(|number| number.parse::<usize>().ok())
                .and_then(|number| arguments.get(number))
                .cloned();
            // An object that the file does not show can have any member.
            let mut hidden = arguments.iter().any(|part| self.is_sign(part.start, "."));
            let part = members.fold(argument, |part, member| {
                let part = part?;
                let Some(of) = self.members(part.clone(), 0) else {
                    hidden |= !self.is_a_function(&part);
                    return None;
                };
                hidden |= of.iter().any(|(name, _)| name == OTHERS);
                of.into_iter()
                    .rev()
                    .find(|(name, _)| name == member)
                    .map(|(_, value)| value)
            });
            let Some(part) = part else {
                match default {
                    Some(name) if !hidden => self.take_registered(at, name, function, symbol),
                    _ if !quiet => {
                        self.settle(at, Outcome::AtRunTime, function, symbol.to_string());
                    }
                    _ => {}
                }
                continue;
            };
            let entries = self.list(part.clone(), 0).unwrap_or_else(|| vec![part]);
            for entry in entries {
                let text = self.text_value(entry);
                let known = text
                    .is_some_and(|text| self.text_for_tokens(at, &text, true, function, symbol));
                if !known {
                    self.settle(at, Outcome::AtRunTime, function, symbol.to_string());
                }
            }
        }
    }

    /// Whether an argument is a function: `jwt.sign(claims, key, (e, t) =>
    /// ...)`.
    fn is_a_function(&self, part: &Range<usize>) -> bool {
        self.is_word(part.start, "function")
            || (part.start..part.end.min(part.start + 40))
                .any(|at| self.is_sign(at, "=") && self.is_sign(at + 1, ">"))
    }
}

/// Whether each library is found by the quick look and by its gate, and
/// whether each registered name says something.
#[cfg(test)]
pub(super) fn check_tables() {
    for library in LIBRARIES {
        let quick = QUICK.get(&library.language).unwrap();
        for gate in library.gates {
            let text = match gate {
                Gate::Names(names) if library.language == Language::Php => names.join("\\"),
                Gate::Names(names) if library.language == Language::Rust => names.join("::"),
                Gate::Names(names) => names.join("."),
                Gate::Text(text) => format!("\"{text}\""),
            };
            assert!(quick.is_match(text.as_bytes()), "{text}");
        }
        for (name, places, _) in library.calls {
            assert!(!places.is_empty() && !name.is_empty(), "{name}");
        }
    }
    let quick = QUICK.get(&Language::JavaScript).unwrap();
    for (name, _, _) in JAVASCRIPT {
        let package = name.split('.').next().unwrap();
        assert!(is_package(package), "{name}");
        assert!(quick.is_match(format!("'{package}'").as_bytes()), "{name}");
    }
    for name in REGISTERED {
        let known = algorithms_of(name);
        assert_eq!(known.is_empty(), name == "dir", "{name}");
        let unknown = matches!(name, "none") || name.starts_with("ECDH-1PU");
        assert_eq!(
            known.iter().any(|(_, spec)| spec.family == Family::Unknown),
            unknown,
            "{name}"
        );
    }
}
