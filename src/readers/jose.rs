//! JSON Object Signing and Encryption (JOSE): keys (JWK, JWKS), encrypted
//! data (JWE) and signed tokens (JWS, JWT).
//!
//! A JSON Web Key holds the public parts of a key in the clear, and often
//! the private parts as well. This reader rebuilds the public key the way a
//! certificate carries it, so a key in a JWK file and the same key in a PEM
//! file or a certificate are one asset.
//!
//! JWE names how its content key is wrapped (`alg`) and how the content is
//! encrypted (`enc`). With `RSA-OAEP`, `RSA1_5` or `ECDH-ES` the wrapping is
//! classical public-key cryptography: a copy of the data made today can be
//! decrypted once a large quantum computer exists.
//!
//! Sources: RFC 7515 (JWS), RFC 7516 (JWE), RFC 7517 (JWK), RFC 7518 (the
//! algorithms), RFC 8037 (Ed25519, Ed448, X25519, X448), RFC 8812
//! (secp256k1), RFC 9864 (fully specified algorithm names), and the IANA
//! JOSE registries for the ML-DSA names.

use super::keys::{self, KeyFacts, KeyProtection};
use super::times::{self, Times};
use super::{cose, x509, Ctx};
use crate::error::Result;
use crate::fsio::FileView;
use crate::knowledge::names::{self, CurveText};
use crate::model::inventory::STATE_REASON;
use crate::model::{
    AlgorithmSpec, Asset, AssetKind, Basis, Curve, Family, Found, Function, HashAlg, MaterialAsset,
    MaterialType, Mode, Occurrence, Protection, Related, RsaScheme,
};
use crate::parse::looks_like_text;
use crate::parse::pem::{decode_base64, find};
use serde_json::{Map, Value};
use zeroize::{Zeroize, Zeroizing};

/// What this reader looks for.
pub const ABOUT: &str = "JSON Web Keys and key sets (JWK, JWKS), JSON Web Encryption (JWE) and \
     signed JSON Web Tokens (JWS, JWT); messages of COSE, the same for CBOR, that begin with \
     their tag";

/// The largest JSON document that is taken apart: its values stand in memory
/// beside the text. The compact form is searched for in a larger file too.
const MAX_JSON: usize = 8 * 1024 * 1024;
/// How deep a JSON document is searched for keys.
const MAX_DEPTH: u32 = 48;
/// The most JSON values visited in one document.
const MAX_NODES: usize = 200_000;
/// The most keys, tokens or recipients taken from one file.
const MAX_ITEMS: usize = 500;
/// The longest value kept as a fact.
const MAX_FACT: usize = 200;
/// The format of a certificate that a JOSE header holds.
const IN_HEADER: &str = "X.509 (in a JOSE header)";
/// The property that says that a symmetric key cannot be in use with the
/// algorithm that its `alg` member names, and why.
pub(crate) const ALG_CONTRADICTS_KEY: &str = "jwk.alg.contradictsKey";

fn clip(text: &str) -> String {
    text.chars().take(MAX_FACT).collect()
}

fn text<'a>(obj: &'a Map<String, Value>, name: &str) -> Option<&'a str> {
    obj.get(name).and_then(Value::as_str)
}

fn bytes(obj: &Map<String, Value>, name: &str) -> Option<Zeroizing<Vec<u8>>> {
    text(obj, name).and_then(decode_base64)
}

/// The number of bytes a base64 text stands for, without decoding it.
fn decoded_len(text: &str) -> usize {
    let chars = text.trim_end_matches('=').len();
    chars / 4 * 3 + (chars % 4) * 3 / 4
}

/// The signature or MAC algorithm of a JWS `alg` value. `None` for `none`
/// and for names this tool does not know.
pub(crate) fn signature_alg(name: &str) -> Option<AlgorithmSpec> {
    let rsa = |scheme, digest| {
        AlgorithmSpec::new(Family::Rsa)
            .scheme(scheme)
            .with_digest(digest)
    };
    let ecdsa = |curve, digest| {
        AlgorithmSpec::new(Family::Ecdsa)
            .on(curve)
            .with_digest(digest)
    };
    let hmac = |digest| AlgorithmSpec::new(Family::Hmac).with_digest(digest);
    Some(match name {
        "RS1" => rsa(RsaScheme::Pkcs1v15Signature, HashAlg::Sha1),
        "RS256" => rsa(RsaScheme::Pkcs1v15Signature, HashAlg::Sha256),
        "RS384" => rsa(RsaScheme::Pkcs1v15Signature, HashAlg::Sha384),
        "RS512" => rsa(RsaScheme::Pkcs1v15Signature, HashAlg::Sha512),
        "PS256" => rsa(RsaScheme::Pss, HashAlg::Sha256),
        "PS384" => rsa(RsaScheme::Pss, HashAlg::Sha384),
        "PS512" => rsa(RsaScheme::Pss, HashAlg::Sha512),
        "ES256" => ecdsa(Curve::P256, HashAlg::Sha256),
        "ES384" => ecdsa(Curve::P384, HashAlg::Sha384),
        "ES512" => ecdsa(Curve::P521, HashAlg::Sha512),
        "ES256K" => ecdsa(Curve::Secp256k1, HashAlg::Sha256),
        "EdDSA" => AlgorithmSpec::new(Family::EdDsa),
        "Ed25519" => AlgorithmSpec::new(Family::EdDsa).on(Curve::Ed25519),
        "Ed448" => AlgorithmSpec::new(Family::EdDsa).on(Curve::Ed448),
        "HS1" => hmac(HashAlg::Sha1),
        "HS256" => hmac(HashAlg::Sha256),
        "HS384" => hmac(HashAlg::Sha384),
        "HS512" => hmac(HashAlg::Sha512),
        "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87" => AlgorithmSpec::new(Family::MlDsa).set(name),
        _ => return None,
    })
}

fn aes(bits: u32, mode: Mode) -> AlgorithmSpec {
    AlgorithmSpec::new(Family::Aes).bits(bits).mode(mode)
}

/// The key agreement of `ECDH-ES`, on the curve of the ephemeral key in the
/// header.
fn ecdh(header: &Map<String, Value>) -> AlgorithmSpec {
    let curve = header
        .get("epk")
        .and_then(Value::as_object)
        .and_then(|epk| text(epk, "crv"));
    let on_curves = AlgorithmSpec::new(Family::Ecdh).ephemeral();
    match curve {
        Some("X25519") => AlgorithmSpec::new(Family::Xdh).on(Curve::Curve25519),
        Some("X448") => AlgorithmSpec::new(Family::Xdh).on(Curve::Curve448),
        Some(name) => match ec_curve(name) {
            Some(CurveText::Named(c))
                if !matches!(
                    c,
                    Curve::Ed25519 | Curve::Ed448 | Curve::Curve25519 | Curve::Curve448
                ) =>
            {
                on_curves.on(c)
            }
            Some(CurveText::Held(named)) => on_curves.set(named),
            // A curve this tool does not know, or one that is not for this
            // key agreement (`Ed25519` is for signatures): the agreement is
            // not identified, and it stays one that a quantum computer
            // breaks.
            _ => {
                let mut unknown =
                    AlgorithmSpec::unknown(format!("ECDH-ES with a key on {}", clip(name)));
                unknown.pieces = Some(Box::new(crate::model::Pieces {
                    named: vec![on_curves],
                    ..crate::model::Pieces::default()
                }));
                unknown
            }
        },
        None => on_curves,
    }
}

/// How a JWE `alg` value wraps the content key: each algorithm with the
/// role it plays.
pub(crate) fn key_management(
    name: &str,
    header: &Map<String, Value>,
    encrypted_key_len: Option<usize>,
) -> Vec<(&'static str, Function, AlgorithmSpec)> {
    // An RSA ciphertext is as long as the modulus of the key.
    let rsa_bits = encrypted_key_len
        .and_then(|len| len.checked_mul(8))
        .and_then(|bits| u32::try_from(bits).ok())
        .filter(|bits| (1024..=16384).contains(bits));
    let rsa = |scheme, digest: Option<HashAlg>| {
        (
            "keyEncryptionAlgorithm",
            Function::Encrypt,
            AlgorithmSpec::new(Family::Rsa)
                .scheme(scheme)
                .maybe_digest(digest)
                .maybe_bits(rsa_bits),
        )
    };
    let wrap = |bits| ("keyWrapAlgorithm", Function::Encrypt, aes(bits, Mode::Kw));
    let pbkdf2 = |digest| {
        (
            "keyDerivation",
            Function::Keyderive,
            AlgorithmSpec::new(Family::Pbkdf2).with_digest(digest),
        )
    };
    let agreement = || ("keyEncryptionAlgorithm", Function::Encrypt, ecdh(header));
    match name {
        "RSA1_5" => vec![rsa(RsaScheme::Pkcs1v15Encryption, None)],
        "RSA-OAEP" => vec![rsa(RsaScheme::Oaep, Some(HashAlg::Sha1))],
        "RSA-OAEP-256" => vec![rsa(RsaScheme::Oaep, Some(HashAlg::Sha256))],
        "RSA-OAEP-384" => vec![rsa(RsaScheme::Oaep, Some(HashAlg::Sha384))],
        "RSA-OAEP-512" => vec![rsa(RsaScheme::Oaep, Some(HashAlg::Sha512))],
        "A128KW" => vec![(
            "keyEncryptionAlgorithm",
            Function::Encrypt,
            aes(128, Mode::Kw),
        )],
        "A192KW" => vec![(
            "keyEncryptionAlgorithm",
            Function::Encrypt,
            aes(192, Mode::Kw),
        )],
        "A256KW" => vec![(
            "keyEncryptionAlgorithm",
            Function::Encrypt,
            aes(256, Mode::Kw),
        )],
        "A128GCMKW" => vec![(
            "keyEncryptionAlgorithm",
            Function::Encrypt,
            aes(128, Mode::Gcm),
        )],
        "A192GCMKW" => vec![(
            "keyEncryptionAlgorithm",
            Function::Encrypt,
            aes(192, Mode::Gcm),
        )],
        "A256GCMKW" => vec![(
            "keyEncryptionAlgorithm",
            Function::Encrypt,
            aes(256, Mode::Gcm),
        )],
        // The shared key encrypts the content directly: no wrapping.
        "dir" => Vec::new(),
        "ECDH-ES" => vec![agreement()],
        "ECDH-ES+A128KW" => vec![agreement(), wrap(128)],
        "ECDH-ES+A192KW" => vec![agreement(), wrap(192)],
        "ECDH-ES+A256KW" => vec![agreement(), wrap(256)],
        "PBES2-HS256+A128KW" => vec![pbkdf2(HashAlg::Sha256), wrap(128)],
        "PBES2-HS384+A192KW" => vec![pbkdf2(HashAlg::Sha384), wrap(192)],
        "PBES2-HS512+A256KW" => vec![pbkdf2(HashAlg::Sha512), wrap(256)],
        other => vec![(
            "keyEncryptionAlgorithm",
            Function::Other,
            AlgorithmSpec::unknown(format!("JOSE algorithm {}", clip(other))),
        )],
    }
}

/// The content encryption of a JWE `enc` value.
pub(crate) fn content_encryption(name: &str) -> AlgorithmSpec {
    match name {
        // AES-CBC with an HMAC over the ciphertext (RFC 7518 section 5.2).
        "A128CBC-HS256" => aes(128, Mode::CbcHmac).with_digest(HashAlg::Sha256),
        "A192CBC-HS384" => aes(192, Mode::CbcHmac).with_digest(HashAlg::Sha384),
        "A256CBC-HS512" => aes(256, Mode::CbcHmac).with_digest(HashAlg::Sha512),
        "A128GCM" => aes(128, Mode::Gcm),
        "A192GCM" => aes(192, Mode::Gcm),
        "A256GCM" => aes(256, Mode::Gcm),
        "C20P" => AlgorithmSpec::new(Family::ChaCha20).set("ChaCha20-Poly1305"),
        "XC20P" => AlgorithmSpec::new(Family::ChaCha20).set("XChaCha20-Poly1305"),
        other => AlgorithmSpec::unknown(format!("JOSE content encryption {}", clip(other))),
    }
}

/// The curve of an elliptic-curve JWK (`crv`), read with the tables that
/// read a curve in a name (`names::curve_text`): a curve this tool names,
/// or one it holds only by its name (`P-192`, `secp112r1`, the registry's
/// `nist/K-163`). `None` for a value that names no curve this tool reads,
/// and for the Edwards and Montgomery curves: the JOSE registry lists them
/// from RFC 8037, the document of the key type OKP, not of EC
/// (`data/iana/jose-curves.csv`, `data/iana/jose-key-types.csv`). Such a
/// value is said beside an EC key whose curve was not read, never passed
/// through as a curve.
fn ec_curve(name: &str) -> Option<CurveText> {
    match names::curve_text(name)? {
        CurveText::Named(Curve::Ed25519 | Curve::Ed448 | Curve::Curve25519 | Curve::Curve448)
        | CurveText::Unread => None,
        read => Some(read),
    }
}

/// Whether a key's own description says it protects confidentiality.
fn confidentiality(usage: Option<&str>, ops: &[&str], alg: Option<&str>) -> Option<bool> {
    match usage {
        Some("enc") => return Some(true),
        Some("sig") => return Some(false),
        _ => {}
    }
    if !ops.is_empty() {
        let secrecy = [
            "encrypt",
            "decrypt",
            "wrapKey",
            "unwrapKey",
            "deriveKey",
            "deriveBits",
        ];
        if ops.iter().any(|op| secrecy.contains(op)) {
            return Some(true);
        }
        if ops.iter().all(|op| *op == "sign" || *op == "verify") {
            return Some(false);
        }
    }
    let alg = alg?;
    if alg.starts_with("RSA-OAEP") || alg == "RSA1_5" || alg.starts_with("ECDH-ES") {
        Some(true)
    } else if signature_alg(alg).is_some() {
        Some(false)
    } else {
        None
    }
}

/// A coordinate padded on the left to the size of the curve's field.
fn padded(coordinate: &[u8], size: usize) -> Option<Vec<u8>> {
    let trimmed: &[u8] = match coordinate.iter().position(|b| *b != 0) {
        Some(first) => coordinate.get(first..)?,
        None => &[],
    };
    if trimmed.len() > size {
        return None;
    }
    let mut out = vec![0u8; size - trimmed.len()];
    out.extend_from_slice(trimmed);
    Some(out)
}

/// How much of a key a JWK holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyMembers {
    /// Every member the type of the key requires, and each decodes
    All,
    /// Not all of them, or one that does not decode
    Some,
    /// None: the object describes a key and holds none
    None,
}

/// Look at the members that hold the key. RFC 7518 names the ones that MUST
/// be present: `crv`, `x` and `y` for an elliptic curve key (6.2.1; `y` for
/// its three curves), `n` and `e` for an RSA key (6.3.1), `k` for a symmetric
/// key (6.4.1). RFC 8037, section 2: `crv` and `x` for the type OKP.
fn key_members(obj: &Map<String, Value>) -> KeyMembers {
    let (required, private): (&[&str], &str) = match text(obj, "kty").unwrap_or("") {
        "RSA" => (&["n", "e"], "d"),
        "EC" => (&["x", "y"], "d"),
        "OKP" => (&["x"], "d"),
        "AKP" => (&["pub"], "priv"),
        "oct" => (&["k"], "k"),
        // A type this tool does not know: its members are not known either.
        _ => return KeyMembers::All,
    };
    if !obj.contains_key(private) && !required.iter().any(|m| obj.contains_key(*m)) {
        return KeyMembers::None;
    }
    if required
        .iter()
        .all(|m| bytes(obj, m).is_some_and(|value| !value.is_empty()))
    {
        KeyMembers::All
    } else {
        KeyMembers::Some
    }
}

/// What a JWK says about its key, and the name of the member that holds the
/// private part.
fn jwk_facts(obj: &Map<String, Value>) -> (KeyFacts, &'static str) {
    let kty = text(obj, "kty").unwrap_or("");
    match kty {
        "RSA" => {
            let facts = match (bytes(obj, "n"), bytes(obj, "e")) {
                (Some(n), Some(e)) => keys::rsa_from_magnitudes(&n, &e),
                _ => None,
            };
            (
                facts.unwrap_or_else(|| {
                    keys::bare_facts(AlgorithmSpec::new(Family::Rsa), Basis::FamilyOnly)
                }),
                "d",
            )
        }
        "EC" => {
            let name = text(obj, "crv").unwrap_or("");
            let facts = match ec_curve(name) {
                Some(CurveText::Named(curve)) => {
                    let size = (curve.field_bits() as usize).div_ceil(8);
                    let point = match (bytes(obj, "x"), bytes(obj, "y")) {
                        (Some(x), Some(y)) => match (padded(&x, size), padded(&y, size)) {
                            (Some(x), Some(y)) => {
                                let mut point = vec![4u8];
                                point.extend_from_slice(&x);
                                point.extend_from_slice(&y);
                                point
                            }
                            _ => Vec::new(),
                        },
                        _ => Vec::new(),
                    };
                    keys::ec_from_point(Family::Ec, curve, &point)
                }
                Some(CurveText::Held(named)) => {
                    keys::bare_facts(AlgorithmSpec::new(Family::Ec).set(named), Basis::Read)
                }
                _ if name.trim().is_empty() => {
                    keys::bare_facts(AlgorithmSpec::new(Family::Ec), Basis::FamilyOnly)
                }
                // The key type states the family. RFC 7518, section 6.2 (lines
                // 1540 and 1541): "JWKs can represent Elliptic Curve [DSS]
                // keys. In this case, the "kty" member value is "EC"." So the
                // key is an EC key whose curve was not read, and the curve it
                // names is said by a property; it is never taken for a curve.
                _ => {
                    let mut facts =
                        keys::bare_facts(AlgorithmSpec::new(Family::Ec), Basis::FamilyOnly);
                    facts.notes.push((
                        "jwk.crv.notRecognised".to_string(),
                        format!("the curve {} of an EC key", clip(name)),
                    ));
                    facts
                }
            };
            (facts, "d")
        }
        "OKP" => {
            let public = bytes(obj, "x").unwrap_or_default();
            let facts = match text(obj, "crv").unwrap_or("") {
                "Ed25519" => keys::raw_public_key(
                    AlgorithmSpec::new(Family::EdDsa).on(Curve::Ed25519),
                    "1.3.101.112",
                    &public,
                ),
                "Ed448" => keys::raw_public_key(
                    AlgorithmSpec::new(Family::EdDsa).on(Curve::Ed448),
                    "1.3.101.113",
                    &public,
                ),
                "X25519" => keys::raw_public_key(
                    AlgorithmSpec::new(Family::Xdh).on(Curve::Curve25519),
                    "1.3.101.110",
                    &public,
                ),
                "X448" => keys::raw_public_key(
                    AlgorithmSpec::new(Family::Xdh).on(Curve::Curve448),
                    "1.3.101.111",
                    &public,
                ),
                other => keys::bare_facts(
                    AlgorithmSpec::unknown(format!("JWK OKP curve {}", clip(other))),
                    Basis::Assumed,
                ),
            };
            (facts, "d")
        }
        // Algorithm Key Pair: the `alg` member names the algorithm.
        "AKP" => {
            let public = bytes(obj, "pub").unwrap_or_default();
            let facts = match text(obj, "alg").unwrap_or("") {
                name @ ("ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87") => {
                    let oid = match name {
                        "ML-DSA-44" => "2.16.840.1.101.3.4.3.17",
                        "ML-DSA-65" => "2.16.840.1.101.3.4.3.18",
                        _ => "2.16.840.1.101.3.4.3.19",
                    };
                    keys::raw_public_key(AlgorithmSpec::new(Family::MlDsa).set(name), oid, &public)
                }
                other => keys::bare_facts(
                    AlgorithmSpec::unknown(format!("JWK AKP algorithm {}", clip(other))),
                    Basis::Assumed,
                ),
            };
            (facts, "priv")
        }
        other => (
            keys::bare_facts(
                AlgorithmSpec::unknown(format!("JWK key type {}", clip(other))),
                Basis::Assumed,
            ),
            "d",
        ),
    }
}

/// What the `alg` member of a symmetric key names.
enum Stated {
    /// An algorithm that runs with the key, and the size of the key that it
    /// takes where it takes only one
    Runs(AlgorithmSpec, Option<u32>),
    /// The key is a password (RFC 7518, section 4.8): what is made from it
    /// and what that wraps, each with its role
    Password(Vec<(&'static str, Function, AlgorithmSpec)>),
    /// `dir` and `none`: no algorithm is named
    Nothing,
    /// An algorithm that does not take a symmetric key
    PublicKey,
    /// A name this tool does not know
    Unknown,
}

/// Read the `alg` member of a symmetric key. The names for AES-CBC, AES-CTR
/// and HMAC with SHA-1 are those that a browser writes when it exports a key
/// (Web Cryptography API; `data/iana/jose-algorithms.csv`, usage JWK).
fn stated_alg(name: &str) -> Stated {
    let one_size = |bits, mode| Stated::Runs(aes(bits, mode), Some(bits));
    match name {
        "dir" | "none" => Stated::Nothing,
        "A128KW" => one_size(128, Mode::Kw),
        "A192KW" => one_size(192, Mode::Kw),
        "A256KW" => one_size(256, Mode::Kw),
        "A128GCMKW" | "A128GCM" => one_size(128, Mode::Gcm),
        "A192GCMKW" | "A192GCM" => one_size(192, Mode::Gcm),
        "A256GCMKW" | "A256GCM" => one_size(256, Mode::Gcm),
        "A128CBC" => one_size(128, Mode::Cbc),
        "A192CBC" => one_size(192, Mode::Cbc),
        "A256CBC" => one_size(256, Mode::Cbc),
        "A128CTR" => one_size(128, Mode::Ctr),
        "A192CTR" => one_size(192, Mode::Ctr),
        "A256CTR" => one_size(256, Mode::Ctr),
        // One half of the key is for HMAC and the other one for AES
        // (RFC 7518, sections 5.2.3 to 5.2.5: 32, 48 and 64 octets).
        "A128CBC-HS256" => Stated::Runs(content_encryption(name), Some(256)),
        "A192CBC-HS384" => Stated::Runs(content_encryption(name), Some(384)),
        "A256CBC-HS512" => Stated::Runs(content_encryption(name), Some(512)),
        "C20P" | "XC20P" => Stated::Runs(content_encryption(name), Some(256)),
        _ => match signature_alg(name) {
            Some(spec) if spec.family == Family::Hmac => Stated::Runs(spec, None),
            Some(_) => Stated::PublicKey,
            None => {
                let parts = key_management(name, &Map::new(), None);
                if parts.iter().any(|(_, _, s)| s.family == Family::Pbkdf2) {
                    Stated::Password(parts)
                } else if parts.iter().any(|(_, _, s)| s.family == Family::Unknown) {
                    Stated::Unknown
                } else {
                    Stated::PublicKey
                }
            }
        },
    }
}

/// The size of the hash of an HMAC of RFC 7518, whose section 3.2 asks for a
/// key of at least that size.
fn hash_size(name: &str) -> Option<u64> {
    match name {
        "HS256" => Some(256),
        "HS384" => Some(384),
        "HS512" => Some(512),
        _ => None,
    }
}

struct Walk<'a, 'b> {
    rel: &'a str,
    cx: &'a Ctx<'b>,
    out: &'a mut Found,
    nodes: usize,
    items: usize,
}

impl Walk<'_, '_> {
    fn occurrence(&mut self, what: &str) -> Occurrence {
        self.items += 1;
        Occurrence::at(self.rel).symbol(format!("{what} {}", self.items))
    }
}

/// Add one JWK.
fn jwk(obj: &Map<String, Value>, walk: &mut Walk<'_, '_>) {
    if walk.items >= MAX_ITEMS {
        walk.out.partly_read = true;
        return;
    }
    let members = key_members(obj);
    if members == KeyMembers::None && !obj.contains_key("x5c") {
        // A rule, a schema or a request for a key: there is no key here.
        return;
    }
    let occurrence = walk.occurrence("JWK");
    one_key(obj, members, &occurrence, walk.cx, walk.out);
}

/// The key that a JOSE header carries in its `jwk` member (RFC 7515, 4.1.3):
/// the public key that checks the signature.
fn header_key(header: &Map<String, Value>, place: &Occurrence, cx: &Ctx<'_>, out: &mut Found) {
    let Some(key) = header.get("jwk").and_then(Value::as_object) else {
        return;
    };
    if key.get("kty").is_some_and(Value::is_string) {
        let members = key_members(key);
        if members != KeyMembers::None {
            one_key(key, members, place, cx, out);
        }
    }
}

/// The padding that the `alg` of a public or private key states, or why the
/// key cannot be in use with that algorithm: `RSA1_5` beside a key that is
/// marked for signatures, or beside a key that is not RSA. Only `RSA1_5`
/// comes back as an algorithm of its own.
fn stated_padding(
    obj: &Map<String, Value>,
    ops: &[&str],
    bits: Option<u32>,
) -> std::result::Result<Option<AlgorithmSpec>, String> {
    let Some(alg) = text(obj, "alg") else {
        return Ok(None);
    };
    let encrypts = alg == "RSA1_5" || alg.starts_with("RSA-OAEP");
    let signs = signature_alg(alg).is_some();
    let kty = text(obj, "kty").unwrap_or_default();
    if encrypts && kty != "RSA" {
        return Err(format!(
            "{} is an algorithm with an RSA key, and this key has the type {}",
            clip(alg),
            clip(kty)
        ));
    }
    // A list that has both kinds of operations contradicts neither.
    let both = ops.iter().any(|op| matches!(*op, "sign" | "verify"));
    match confidentiality(text(obj, "use"), ops, None) {
        Some(false) if encrypts => Err(format!(
            "{} is an algorithm for encryption, and this key is marked for signatures",
            clip(alg)
        )),
        Some(true) if signs && (text(obj, "use") == Some("enc") || !both) => Err(format!(
            "{} is an algorithm for signatures, and this key is marked for encryption",
            clip(alg)
        )),
        _ if alg == "RSA1_5" => Ok(Some(
            AlgorithmSpec::new(Family::Rsa)
                .scheme(RsaScheme::Pkcs1v15Encryption)
                .maybe_bits(bits),
        )),
        _ => Ok(None),
    }
}

fn one_key(
    obj: &Map<String, Value>,
    members: KeyMembers,
    occurrence: &Occurrence,
    cx: &Ctx<'_>,
    out: &mut Found,
) {
    certificates(obj, "X.509 (in a JWK)", occurrence, cx, out);
    if members == KeyMembers::None {
        return;
    }
    let mut notes: Vec<(String, String)> = Vec::new();
    for (member, name) in [("kid", "jwk.kid"), ("use", "jwk.use"), ("alg", "jwk.alg")] {
        if let Some(value) = text(obj, member) {
            notes.push((name.to_string(), clip(value)));
        }
    }
    let ops: Vec<&str> = obj
        .get("key_ops")
        .and_then(Value::as_array)
        .map(|list| list.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    if !ops.is_empty() {
        notes.push(("jwk.keyOps".to_string(), clip(&ops.join(","))));
    }
    if let Some(secrecy) = confidentiality(text(obj, "use"), &ops, text(obj, "alg")) {
        notes.push((
            "key.usedForConfidentiality".to_string(),
            secrecy.to_string(),
        ));
    }
    if text(obj, "kty") == Some("oct") {
        secret_key(obj, notes, occurrence, out);
        return;
    }
    let (mut facts, private_member) = jwk_facts(obj);
    facts.notes.extend(notes);
    // A curve this tool holds by name only has no encoding that can be put
    // together, and a type it does not know has members it does not know.
    let unread = members == KeyMembers::Some || (facts.basis == Basis::Read && !has_key(&facts));
    if unread {
        facts.basis = facts.basis.min(Basis::FamilyOnly);
        facts.spki = None;
        facts.notes.push(("read".to_string(), "false".to_string()));
        facts.notes.push((
            "read.reason".to_string(),
            "a member that holds the key is missing or cannot be decoded".to_string(),
        ));
    }
    let padding = match stated_padding(obj, &ops, facts.spec.key_bits) {
        Ok(padding) => padding,
        Err(why) => {
            facts.notes.push((ALG_CONTRADICTS_KEY.to_string(), why));
            None
        }
    };
    let private = obj.contains_key(private_member);
    let key = if private {
        // The private part is used only to tell two keys apart when the
        // public part is missing. It is never written anywhere.
        let stored = bytes(obj, private_member).unwrap_or_default();
        let protection = if unread {
            KeyProtection::NotRead
        } else {
            KeyProtection::Clear
        };
        keys::emit_private_key(out, &facts, "JWK", protection, &stored, occurrence)
    } else {
        keys::emit_public_key(out, &facts, "JWK", occurrence)
    };
    // The padding stands beside the key: the key is the same one in a file
    // that does not state it.
    if let Some(spec) = padding {
        let function = if private {
            Function::Decrypt
        } else {
            Function::Encrypt
        };
        let reference =
            keys::emit_algorithm(out, &spec, Basis::Read, occurrence, &[function], None);
        if let Some(AssetKind::Material(material)) = out
            .assets
            .iter_mut()
            .rev()
            .find(|asset| asset.bom_ref == key)
            .map(|asset| &mut asset.kind)
        {
            material
                .related
                .push(Related::new("keyEncryptionAlgorithm", &reference));
        }
        out.uses(&key, &reference);
    }
}

/// Whether the public key was put together. A curve that is held by its name
/// only (`P-192`) has none, and its name is all there is to say.
fn has_key(facts: &KeyFacts) -> bool {
    facts.spki.is_some() || facts.spec.parameter_set.is_some()
}

/// The certificates of a key or of a JOSE header (`x5c`), which hold them in
/// the same way. `format` says in which of the two they are.
fn certificates(
    obj: &Map<String, Value>,
    format: &str,
    place: &Occurrence,
    cx: &Ctx<'_>,
    out: &mut Found,
) {
    let Some(value) = obj.get("x5c") else { return };
    let Some(chain) = value.as_array() else {
        out.partly_read = true;
        return;
    };
    out.partly_read |= chain.len() > 16;
    for entry in chain.iter().take(16) {
        let read = entry.as_str().and_then(decode_base64).and_then(|der| {
            let (_, trailing) = crate::parse::ber::parse(&der, cx.limits.der_max_depth)?;
            if !trailing.is_empty() {
                return None;
            }
            x509::certificate(
                &der,
                format,
                "",
                cx.now_unix,
                cx.limits.der_max_depth,
                place,
                out,
            )
        });
        out.partly_read |= read.is_none();
    }
}

/// Add a symmetric key held in a JWK. One whose value is empty or does not
/// decode is said to be there and not read.
fn secret_key(
    obj: &Map<String, Value>,
    mut notes: Vec<(String, String)>,
    occurrence: &Occurrence,
    out: &mut Found,
) {
    let key = bytes(obj, "k").filter(|key| !key.is_empty());
    let bits = key
        .as_ref()
        .and_then(|key| u64::try_from(key.len()).ok())
        .map(|len| len.saturating_mul(8));
    let mut material = MaterialAsset::new(MaterialType::SecretKey);
    material.format = Some("JWK".to_string());
    material.size_bits = bits;
    let mut references = Vec::new();
    let mut note = |name: &str, value: String| notes.push((name.to_string(), value));
    let name = text(obj, "alg").unwrap_or("none");
    match stated_alg(name) {
        // The key cannot be in use with this algorithm, so the algorithm is
        // not listed.
        Stated::Runs(_, Some(takes)) if bits.is_some_and(|bits| bits != u64::from(takes)) => {
            note(
                ALG_CONTRADICTS_KEY,
                format!(
                    "{} takes a key of {takes} bits, and this key has {}",
                    clip(name),
                    bits.unwrap_or(0)
                ),
            );
        }
        Stated::Runs(mut spec, _) => {
            if let Some(bits) = bits.filter(|_| spec.family == Family::Hmac) {
                // A key that is too short is part of what is judged.
                spec.key_bits = u32::try_from(bits).ok().filter(|bits| *bits < 112);
                if let Some(least) = hash_size(name).filter(|least| (112..*least).contains(&bits)) {
                    note(
                        "jwk.k.belowHashSize",
                        format!(
                            "{name} asks for a key of at least {least} bits, and this key has {bits}"
                        ),
                    );
                }
            }
            let reference = keys::emit_algorithm(out, &spec, Basis::Read, occurrence, &[], None);
            material.algorithm = Some(reference.clone());
            material.related.push(Related::new("algorithm", &reference));
            references.push(reference);
        }
        Stated::Password(parts) => {
            for (role, function, spec) in parts {
                let reference =
                    keys::emit_algorithm(out, &spec, Basis::Read, occurrence, &[function], None);
                material.related.push(Related::new(role, &reference));
                references.push(reference);
            }
        }
        Stated::PublicKey => note(
            ALG_CONTRADICTS_KEY,
            format!(
                "{} is an algorithm with a public key, and this key is a symmetric one",
                clip(name)
            ),
        ),
        Stated::Unknown => note(
            "jwk.alg.notRecognised",
            format!("the algorithm {} of a symmetric key", clip(name)),
        ),
        Stated::Nothing => {}
    }
    // The identifier comes from the place of the key, never from the key:
    // a key of this kind is often a password that a person chose.
    let stored: &[u8] = key.as_ref().map_or(&[], |key| key.as_slice());
    let (bom_ref, mark) = keys::secret_ref(out, "secret-key", occurrence, stored);
    let title = bits.map_or_else(
        || "secret key (not read)".to_string(),
        |bits| format!("{bits}-bit secret key"),
    );
    if key.is_some() {
        material.secured_by = Some(Protection {
            mechanism: "None".to_string(),
            algorithm: None,
        });
    }
    let mut asset = Asset::new(
        bom_ref.clone(),
        title,
        AssetKind::Material(Box::new(material)),
        Basis::Read,
        occurrence.clone(),
    )
    .with("kind", "secret-key");
    asset = if key.is_some() {
        asset.holding_secret(mark).with("protection", "none")
    } else {
        asset
            .with("protection", "not read")
            .with("read", "false")
            .with("read.reason", "the key is empty or cannot be decoded")
    };
    for (name, value) in notes {
        asset.properties.insert(name, value);
    }
    out.add(asset);
    for reference in references {
        out.uses(&bom_ref, &reference);
    }
}

/// A JOSE header: the JSON object behind a base64url text.
fn header_of(encoded: &str) -> Option<Map<String, Value>> {
    let decoded = decode_base64(encoded)?;
    match serde_json::from_slice::<Value>(&decoded).ok()? {
        Value::Object(map) => Some(map),
        _ => None,
    }
}

/// Add one piece of JWE encrypted data. Each recipient is its header and
/// the length of its encrypted key.
fn emit_jwe(
    recipients: &[(Map<String, Value>, Option<usize>)],
    format: &str,
    size_bytes: Option<u64>,
    occurrence: &Occurrence,
    out: &mut Found,
) {
    let Some((first, _)) = recipients.first() else {
        return;
    };
    let mut material = MaterialAsset::new(MaterialType::Ciphertext);
    material.format = Some(format.to_string());
    material.size_bits = size_bytes.and_then(|s| s.checked_mul(8));
    let mut references: Vec<String> = Vec::new();
    let mut algs: Vec<String> = Vec::new();
    let mut rounds = keys::Rounds::default();
    let mut basis = Basis::Read;
    for (header, key_len) in recipients.iter().take(MAX_ITEMS) {
        let Some(alg) = text(header, "alg") else {
            continue;
        };
        if !algs.iter().any(|a| a == alg) {
            algs.push(clip(alg));
        }
        // The count of PBES2 (RFC 7518, section 4.8.1.2). Beside another
        // algorithm it has no meaning.
        let count = header
            .get("p2c")
            .and_then(Value::as_u64)
            .filter(|_| alg.starts_with("PBES2-"));
        for (index, (role, function, spec)) in key_management(alg, header, *key_len)
            .into_iter()
            .enumerate()
        {
            // The derivation, or in its place the name that is not known.
            if role == "keyDerivation" || (index == 0 && count.is_some()) {
                rounds.add(&spec, count);
            }
            let spec_basis = if spec.family == Family::Unknown {
                Basis::Assumed
            } else {
                Basis::Read
            };
            basis = basis.min(spec_basis);
            let reference =
                keys::emit_algorithm(out, &spec, spec_basis, occurrence, &[function], None);
            let related = Related::new(role, &reference);
            if !material.related.contains(&related) {
                material.related.push(related);
            }
            references.push(reference);
        }
    }
    let enc = recipients
        .iter()
        .find_map(|(header, _)| text(header, "enc"));
    if let Some(enc) = enc {
        let spec = content_encryption(enc);
        let reference = keys::emit_algorithm(
            out,
            &spec,
            Basis::Read,
            occurrence,
            &[Function::Encrypt],
            None,
        );
        material
            .related
            .push(Related::new("contentEncryptionAlgorithm", &reference));
        material.algorithm = Some(reference.clone());
        references.push(reference);
    }
    let id = keys::public_id(
        format!(
            "jwe at {} {} {}",
            occurrence.location,
            occurrence.line.map_or(String::new(), |l| l.to_string()),
            occurrence.symbol.as_deref().unwrap_or("")
        )
        .as_bytes(),
    );
    let bom_ref = format!("crypto/ciphertext/{id}");
    let file = occurrence
        .location
        .rsplit('/')
        .next()
        .unwrap_or(&occurrence.location);
    let mut asset = Asset::new(
        bom_ref.clone(),
        format!("JWE encrypted data: {file}"),
        AssetKind::Material(Box::new(material)),
        basis,
        occurrence.clone(),
    )
    .with("kind", "encrypted-data")
    .with("jose.recipients", recipients.len().to_string())
    .described(
        "Data encrypted as JSON Web Encryption. The content key is wrapped for each recipient; \
         the wrapping algorithm decides whether a copy made today can be decrypted later.",
    );
    if !algs.is_empty() {
        asset = asset.with("jose.alg", algs.join(","));
    }
    if let Some(enc) = enc {
        asset = asset.with("jose.enc", clip(enc));
    }
    if let Some(kid) = text(first, "kid") {
        asset = asset.with("jose.kid", clip(kid));
    }
    asset = rounds.written_on(asset);
    out.add(asset);
    references.sort();
    references.dedup();
    for reference in references {
        out.uses(&bom_ref, &reference);
    }
}

/// A `NumericDate`: "the number of seconds from 1970-01-01T00:00:00Z", which
/// may have a fraction (RFC 7519, section 2). "The expiration time on or after
/// which the JWT MUST NOT be accepted" is `exp` (section 4.1.4), and the time
/// before which it must not be is `nbf` (section 4.1.5).
fn numeric_date(value: &Value) -> Option<i64> {
    let number = Some(value).filter(|value| value.is_number());
    value.as_i64().or_else(|| times::of_value(number))
}

/// Add one JWS signature. `payload` is the encoded payload, read only for
/// the registered claims that say what the token is and from when to when it
/// is accepted.
fn emit_jws(
    header: &Map<String, Value>,
    format: &str,
    payload: Option<&str>,
    now: i64,
    occurrence: &Occurrence,
    out: &mut Found,
) {
    let Some(alg) = text(header, "alg") else {
        return;
    };
    let unsecured = alg == "none";
    let mut material = MaterialAsset::new(MaterialType::Signature);
    material.format = Some(format.to_string());
    let mut references = Vec::new();
    let mut basis = Basis::Read;
    if !unsecured {
        let (spec, spec_basis) = match signature_alg(alg) {
            Some(spec) => (spec, Basis::Read),
            None => (
                AlgorithmSpec::unknown(format!("JOSE algorithm {}", clip(alg))),
                Basis::Assumed,
            ),
        };
        basis = spec_basis;
        let function = if spec.family == Family::Hmac {
            Function::Tag
        } else {
            Function::Sign
        };
        let reference = keys::emit_algorithm(out, &spec, spec_basis, occurrence, &[function], None);
        material.algorithm = Some(reference.clone());
        material.related.push(Related::new("algorithm", &reference));
        references.push(reference);
    }
    // The claims of a JWT (RFC 7519): only its times are kept.
    let mut is_jwt = text(header, "typ").is_some_and(|t| t.eq_ignore_ascii_case("JWT"));
    let mut times = Times::default();
    if let Some(claims) = payload.and_then(header_of) {
        is_jwt |= ["iss", "sub", "aud", "exp", "iat", "nbf", "jti"]
            .iter()
            .any(|claim| claims.contains_key(*claim));
        times.expires = claims.get("exp").and_then(numeric_date);
        times.activated = claims.get("nbf").and_then(numeric_date);
    }
    material.expires = times.expires.and_then(x509::rfc3339);
    material.activated = times.activated.and_then(x509::rfc3339);
    let (state, why) = times.state(None, now);
    material.state = state;
    let id = keys::public_id(
        format!(
            "jws at {} {} {}",
            occurrence.location,
            occurrence.line.map_or(String::new(), |l| l.to_string()),
            occurrence.symbol.as_deref().unwrap_or("")
        )
        .as_bytes(),
    );
    let bom_ref = format!("crypto/signature/{id}");
    let file = occurrence
        .location
        .rsplit('/')
        .next()
        .unwrap_or(&occurrence.location);
    let what = if is_jwt { "JWT" } else { "JWS" };
    let mut asset = Asset::new(
        bom_ref.clone(),
        format!("{what} signature: {file}"),
        AssetKind::Material(Box::new(material)),
        basis,
        occurrence.clone(),
    )
    .with("kind", "signature")
    .with("jose.alg", clip(alg));
    if let Some(typ) = text(header, "typ") {
        asset = asset.with("jose.typ", clip(typ));
    }
    if let Some(kid) = text(header, "kid") {
        asset = asset.with("jose.kid", clip(kid));
    }
    if unsecured {
        asset = asset.with("jose.unsecured", "true");
    }
    if let Some(why) = why {
        asset = asset.with(STATE_REASON, why);
    }
    out.add(asset);
    for reference in references {
        out.uses(&bom_ref, &reference);
    }
}

/// The headers of a JWE in the JSON serialization (RFC 7516 section 7.2).
fn jwe_json(obj: &Map<String, Value>, walk: &mut Walk<'_, '_>) {
    let mut shared = text(obj, "protected")
        .and_then(header_of)
        .unwrap_or_default();
    if let Some(Value::Object(open)) = obj.get("unprotected") {
        shared.extend(open.clone());
    }
    let key_len = |holder: &Map<String, Value>| text(holder, "encrypted_key").map(decoded_len);
    let mut recipients: Vec<(Map<String, Value>, Option<usize>)> = Vec::new();
    match obj.get("recipients").and_then(Value::as_array) {
        Some(list) => {
            walk.out.partly_read |= list.len() > MAX_ITEMS || list.iter().any(|v| !v.is_object());
            for entry in list.iter().filter_map(Value::as_object).take(MAX_ITEMS) {
                let mut header = shared.clone();
                if let Some(Value::Object(own)) = entry.get("header") {
                    header.extend(own.clone());
                }
                recipients.push((header, key_len(entry)));
            }
        }
        None => {
            let mut header = shared.clone();
            if let Some(Value::Object(own)) = obj.get("header") {
                header.extend(own.clone());
            }
            recipients.push((header, key_len(obj)));
        }
    }
    let size = text(obj, "ciphertext").map(|c| decoded_len(c) as u64);
    let occurrence = walk.occurrence("JWE");
    certificates(&shared, IN_HEADER, &occurrence, walk.cx, walk.out);
    for (h, _) in &recipients {
        if h.get("x5c") != shared.get("x5c") {
            certificates(h, IN_HEADER, &occurrence, walk.cx, walk.out);
        }
    }
    // The search goes through the open members itself. What is in the
    // protected header is behind base64, so it is looked at here.
    if let Some(header) = text(obj, "protected").and_then(header_of) {
        header_key(&header, &occurrence, walk.cx, walk.out);
    }
    emit_jwe(
        &recipients,
        "JWE (JSON serialization)",
        size,
        &occurrence,
        walk.out,
    );
}

/// The signatures of a JWS in the JSON serialization (RFC 7515 section 7.2).
fn jws_json(obj: &Map<String, Value>, walk: &mut Walk<'_, '_>) {
    let payload = text(obj, "payload");
    let header_for = |holder: &Map<String, Value>| {
        let mut header = text(holder, "protected")
            .and_then(header_of)
            .unwrap_or_default();
        if let Some(Value::Object(own)) = holder.get("header") {
            header.extend(own.clone());
        }
        header
    };
    match obj.get("signatures").and_then(Value::as_array) {
        Some(list) => {
            walk.out.partly_read |= list.len() > MAX_ITEMS || list.iter().any(|v| !v.is_object());
            for entry in list.iter().filter_map(Value::as_object).take(MAX_ITEMS) {
                let occurrence = walk.occurrence("JWS");
                let header = header_for(entry);
                certificates(&header, IN_HEADER, &occurrence, walk.cx, walk.out);
                if let Some(protected) = text(entry, "protected").and_then(header_of) {
                    header_key(&protected, &occurrence, walk.cx, walk.out);
                }
                emit_jws(
                    &header,
                    "JWS (JSON serialization)",
                    payload,
                    walk.cx.now_unix,
                    &occurrence,
                    walk.out,
                );
            }
        }
        None => {
            let occurrence = walk.occurrence("JWS");
            let header = header_for(obj);
            certificates(&header, IN_HEADER, &occurrence, walk.cx, walk.out);
            if let Some(protected) = text(obj, "protected").and_then(header_of) {
                header_key(&protected, &occurrence, walk.cx, walk.out);
            }
            emit_jws(
                &header,
                "JWS (JSON serialization)",
                payload,
                walk.cx.now_unix,
                &occurrence,
                walk.out,
            );
        }
    }
}

fn is_jwe_json(obj: &Map<String, Value>) -> bool {
    obj.get("ciphertext").is_some_and(Value::is_string)
        && [
            "protected",
            "recipients",
            "unprotected",
            "header",
            "encrypted_key",
        ]
        .iter()
        .any(|member| obj.contains_key(*member))
}

fn is_jws_json(obj: &Map<String, Value>) -> bool {
    obj.get("payload").is_some_and(Value::is_string)
        && (obj.get("signatures").is_some_and(Value::is_array)
            || (obj.get("signature").is_some_and(Value::is_string)
                && (obj.contains_key("protected") || obj.contains_key("header"))))
}

/// Search a JSON document for keys, encrypted data and signatures.
fn search(value: &Value, depth: u32, walk: &mut Walk<'_, '_>) {
    walk.nodes += 1;
    if depth > MAX_DEPTH || walk.nodes > MAX_NODES || walk.items >= MAX_ITEMS {
        walk.out.partly_read = true;
        return;
    }
    match value {
        Value::Object(obj) => {
            // The service reader handles the envelope without exposing its
            // resource URL as a JWK identifier.
            if super::keylists::azure_record(value) {
                return;
            }
            if obj.get("kty").is_some_and(Value::is_string) {
                jwk(obj, walk);
            }
            if is_jwe_json(obj) && walk.items < MAX_ITEMS {
                jwe_json(obj, walk);
            }
            if is_jws_json(obj) && walk.items < MAX_ITEMS {
                jws_json(obj, walk);
            }
            if walk.items >= MAX_ITEMS && (is_jwe_json(obj) || is_jws_json(obj)) {
                walk.out.partly_read = true;
            }
            for (name, child) in obj {
                if walk.nodes >= MAX_NODES {
                    walk.out.partly_read = true;
                    break;
                }
                // The ephemeral key of one message is not a stored key.
                if name != "epk" {
                    search(child, depth + 1, walk);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                search(item, depth + 1, walk);
            }
        }
        _ => {}
    }
}

/// Overwrite every string of a parsed document: it may hold private keys.
pub(super) fn wipe(value: &mut Value) {
    match value {
        Value::String(s) => s.zeroize(),
        Value::Array(items) => items.iter_mut().for_each(wipe),
        Value::Object(obj) => obj.iter_mut().for_each(|(_, v)| wipe(v)),
        _ => {}
    }
}

fn is_base64url(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'
}

/// Find JWS and JWE in the compact serialization: base64url parts joined by
/// dots, the first of which is a JSON header with an `alg` member.
fn compact(data: &[u8], rel: &str, cx: &Ctx<'_>, out: &mut Found) {
    let mut offset = 0usize;
    let mut found = 0usize;
    while let Some(position) = data.get(offset..).and_then(|rest| find(rest, b"eyJ")) {
        let start = offset + position;
        let length = data.get(start..).map_or(0, |rest| {
            rest.iter()
                .take_while(|b| is_base64url(**b) || **b == b'.')
                .count()
        });
        offset = start + length.max(3);
        // A token starts where no base64url character stands before it.
        if start > 0
            && data
                .get(start - 1)
                .is_some_and(|b| is_base64url(*b) || *b == b'.')
        {
            continue;
        }
        let Some(token) = data
            .get(start..start + length)
            .and_then(|t| std::str::from_utf8(t).ok())
        else {
            continue;
        };
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() != 3 && parts.len() != 5 {
            continue;
        }
        let Some(header) = parts.first().and_then(|p| header_of(p)) else {
            continue;
        };
        if text(&header, "alg").is_none() {
            continue;
        }
        if found >= MAX_ITEMS {
            out.partly_read = true;
            return;
        }
        found += 1;
        let line = data.get(..start).map_or(1, |before| {
            before.iter().filter(|b| **b == b'\n').count() + 1
        });
        let occurrence = Occurrence::at(rel)
            .line(u32::try_from(line).unwrap_or(u32::MAX))
            .symbol(format!("token {found}"));
        certificates(&header, IN_HEADER, &occurrence, cx, out);
        header_key(&header, &occurrence, cx, out);
        if parts.len() == 5 {
            let key_len = parts.get(1).map(|p| decoded_len(p)).filter(|len| *len > 0);
            let size = parts.get(3).map(|p| decoded_len(p) as u64);
            emit_jwe(
                &[(header, key_len)],
                "JWE (compact serialization)",
                size,
                &occurrence,
                out,
            );
        } else {
            emit_jws(
                &header,
                "JWS (compact serialization)",
                parts.get(1).copied().filter(|p| !p.is_empty()),
                cx.now_unix,
                &occurrence,
                out,
            );
        }
    }
}

/// Read one file.
pub fn read(view: &mut FileView, cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    if cose::read(view, cx, out)? || !looks_like_text(view.head()) {
        return Ok(());
    }
    let rel = view.rel().to_string();
    let Some(data) = view.full(cx.limits.max_file_bytes)? else {
        return Ok(());
    };
    let json_like = data
        .iter()
        .find(|b| !b.is_ascii_whitespace())
        .is_some_and(|b| *b == b'{' || *b == b'[');
    let has = |needle: &[u8]| find(data, needle).is_some();
    let of_jose = json_like && (has(b"\"kty\"") || has(b"\"ciphertext\"") || has(b"\"payload\""));
    if of_jose && data.len() > MAX_JSON {
        out.partly_read = true;
    } else if of_jose {
        let mut walk = Walk {
            rel: &rel,
            cx,
            out: &mut *out,
            nodes: 0,
            items: 0,
        };
        // One document, or several one after another (JSON Lines).
        for document in serde_json::Deserializer::from_slice(data).into_iter::<Value>() {
            let Ok(mut document) = document else {
                // Not JSON as a whole. Only the name of the key type member
                // says that a key may be in the rest.
                walk.out.partly_read |= has(b"\"kty\"");
                break;
            };
            search(&document, 0, &mut walk);
            wipe(&mut document);
        }
    }
    if has(b"eyJ") {
        compact(data, &rel, cx, out);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::Limits;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;

    fn scan(name: &str, text: &str) -> Found {
        let limits = Limits::default();
        let mut view = FileView::from_bytes(name, text.as_bytes().to_vec(), &limits);
        let cx = Ctx {
            limits: &limits,
            now_unix: 1_700_000_000,
        };
        let mut out = Found::new();
        read(&mut view, &cx, &mut out).unwrap();
        out
    }

    fn b64(data: &[u8]) -> String {
        URL_SAFE_NO_PAD.encode(data)
    }

    fn names(found: &Found) -> Vec<&str> {
        found.assets.iter().map(|a| a.name.as_str()).collect()
    }

    fn asset<'a>(found: &'a Found, name: &str) -> &'a Asset {
        found
            .assets
            .iter()
            .find(|a| a.name == name)
            .unwrap_or_else(|| panic!("no asset named {name}: {:?}", names(found)))
    }

    /// A modulus of the given size, built from filler bytes: not a real key.
    fn modulus(bytes: usize) -> Vec<u8> {
        let mut n = vec![0xA5u8; bytes];
        n[0] = 0xC3;
        n[bytes - 1] = 0x01;
        n
    }

    #[test]
    fn an_object_without_a_key_is_no_key_and_half_a_key_is_not_read() {
        let x = b64(&[0x11; 32]);
        for text in [
            r#"{"kty":"EC","crv":"P-256"}"#.to_string(),
            r#"[{"id":"rule-1","match":{"kty":"RSA","alg":"RS256"}}]"#.to_string(),
            r#"{"kty":"OKP","crv":"Ed25519","use":"sig"}"#.to_string(),
            r#"{"kty":"oct","alg":"HS256"}"#.to_string(),
            r#"{"kty":"AKP","alg":"ML-DSA-65"}"#.to_string(),
        ] {
            let found = scan("rules.json", &text);
            assert!(found.is_empty(), "{text}: {:?}", names(&found));
            assert!(!found.partly_read, "{text}");
        }
        for text in [
            format!(r#"{{"kty":"EC","crv":"P-256","x":"{x}"}}"#),
            format!(r#"{{"kty":"EC","crv":"P-256","x":"{x}","y":"!"}}"#),
            r#"{"kty":"RSA","e":"AQAB"}"#.to_string(),
            r#"{"kty":"OKP","crv":"Ed25519","x":""}"#.to_string(),
        ] {
            let found = scan("key.jwk", &text);
            let key = found
                .assets
                .iter()
                .find(|a| matches!(a.kind, AssetKind::Material(_)))
                .unwrap_or_else(|| panic!("nothing for {text}"));
            assert_eq!(key.properties["read"], "false", "{text}");
            assert_ne!(key.basis, Basis::Read, "{text}");
        }
    }

    #[test]
    fn the_key_in_a_jose_header_is_reported_once() {
        let key = serde_json::json!({"kty":"OKP","crv":"Ed25519","x":b64(&[0x22; 32])});
        let header = b64(
            serde_json::json!({"alg":"EdDSA","typ":"dpop+jwt","jwk":key})
                .to_string()
                .as_bytes(),
        );
        let is_key = |a: &&Asset| a.name == "Ed25519 public key";
        let token = scan("t.txt", &format!("proof: {header}.e30.{}\n", b64(&[1; 64])));
        assert_eq!(token.assets.iter().filter(is_key).count(), 1);
        let signed = scan(
            "t.json",
            &serde_json::json!({"payload":"e30","protected":header,"signature":b64(&[1; 64])})
                .to_string(),
        );
        assert_eq!(signed.assets.iter().filter(is_key).count(), 1);
        // The ephemeral key of a message is not a stored key.
        let epk = b64(
            serde_json::json!({"alg":"ECDH-ES","enc":"A128GCM","epk":key})
                .to_string()
                .as_bytes(),
        );
        let message = scan("t.txt", &format!("{epk}..{}.AAAA.AAAA\n", b64(&[1; 12])));
        assert_eq!(message.assets.iter().filter(is_key).count(), 0);
    }

    #[test]
    fn json_lines_and_broken_json_with_a_key_are_not_silent() {
        let line = |fill: u8| {
            serde_json::json!({"kty":"OKP","crv":"Ed25519","x":b64(&[fill; 32])}).to_string()
        };
        let found = scan("keys.jsonl", &format!("{}\n{}\n", line(1), line(2)));
        let keys = found
            .assets
            .iter()
            .filter(|a| a.name == "Ed25519 public key")
            .count();
        assert_eq!(keys, 2);
        assert!(!found.partly_read);
        let found = scan("keys.json", &format!("{}\n{{ // {}", line(1), line(2)));
        assert_eq!(names(&found).len(), 2);
        assert!(found.partly_read);
        // A log that only starts like JSON is not called read in part.
        assert!(!scan("app.log", "[2026-01-01] {\"payload\": 1}\n").partly_read);
    }

    #[test]
    fn an_empty_certificate_list_leaves_nothing_unread() {
        let key = serde_json::json!({"kty":"OKP","crv":"Ed25519","x":b64(&[1; 32]),"x5c":[]});
        assert!(!scan("k.json", &key.to_string()).partly_read);
    }

    #[test]
    fn a_jwk_curve_is_read_with_the_tables_that_read_a_curve_in_a_name() {
        use crate::assess::classify::weaknesses;
        use crate::knowledge::{iana, names};
        // A public key of filler bytes, of a key type and a curve.
        let key = |kty: &str, crv: &str| {
            use crate::parse::ecpoint::sample;
            let point = match names::curve(crv) {
                Some(curve @ (Curve::P192 | Curve::P256 | Curve::P384)) => {
                    sample::point(curve, 0x24)
                }
                Some(curve @ (Curve::P521 | Curve::Secp256k1)) => sample::point(curve, 0x24),
                _ => vec![0x24; 49],
            };
            let half = point.len() / 2 + 1;
            scan(
                "key.jwk",
                &format!(
                    "{{\"kty\":\"{kty}\",\"crv\":\"{crv}\",\"x\":\"{}\",\"y\":\"{}\"}}",
                    b64(&point[1..half]),
                    b64(&point[half..])
                ),
            )
        };
        // The algorithm of the one key of a JWK.
        let algorithm = |found: &Found| -> AlgorithmSpec {
            found
                .assets
                .iter()
                .find_map(|asset| match &asset.kind {
                    AssetKind::Algorithm(algorithm) => Some(algorithm.spec.clone()),
                    _ => None,
                })
                .unwrap()
        };
        let weak = |spec: &AlgorithmSpec| weaknesses(spec).iter().any(|w| w.rule == "weak/curve");
        // P-192, as the reader of a document reads it: below 224 bits.
        let found = key("EC", "P-192");
        let spec = algorithm(&found);
        assert_eq!((spec.family, spec.curve), (Family::Ec, Some(Curve::P192)));
        assert!(weak(&spec), "{spec:?}");
        assert!(
            names(&found).contains(&"EC-P-192 public key"),
            "{:?}",
            names(&found)
        );
        // A curve held only by its name, and the registry's name of one.
        for (crv, held) in [
            ("secp112r1", "secp112r1"),
            ("brainpoolP160r1", "brainpoolP160r1"),
            ("nist/K-163", "sect163k1"),
        ] {
            let spec = algorithm(&key("EC", crv));
            assert_eq!(
                (spec.family, spec.parameter_set.as_deref()),
                (Family::Ec, Some(held)),
                "{crv}"
            );
            assert!(weak(&spec), "{crv}: {spec:?}");
        }
        // The curve a key of type EC names when no table reads it for that
        // key type: said by a property of the key.
        let crv_said = |found: &Found| -> Option<String> {
            found
                .assets
                .iter()
                .find_map(|asset| asset.properties.get("jwk.crv.notRecognised").cloned())
        };
        // Every curve of the JOSE registry: read for its key type, and said
        // for the other (the registry lists the Edwards and Montgomery curves
        // from RFC 8037, the document of the key type OKP); never passed
        // through as a curve.
        let curves: Vec<&str> = include_str!("../../data/iana/jose-curves.csv")
            .lines()
            .skip(1)
            .filter_map(|line| line.split(',').next())
            .filter(|name| !name.is_empty())
            .collect();
        assert_eq!(curves.len(), 8, "{curves:?}");
        for crv in &curves {
            assert!(iana::jose_curve(crv), "{crv}");
            let okp = matches!(*crv, "Ed25519" | "Ed448" | "X25519" | "X448");
            for kty in ["EC", "OKP"] {
                let found = key(kty, crv);
                let spec = algorithm(&found);
                if okp == (kty == "OKP") {
                    assert_eq!(spec.curve, names::curve(crv), "{kty} {crv}: {spec:?}");
                    assert!(spec.curve.is_some(), "{kty} {crv}");
                    assert_eq!(crv_said(&found), None, "{kty} {crv}");
                } else if kty == "EC" {
                    // The key type states the family: an EC key whose curve
                    // was not read, and the curve is said.
                    assert_eq!(
                        (spec.family, spec.curve, spec.parameter_set.as_deref()),
                        (Family::Ec, None, None),
                        "{kty} {crv}: {spec:?}"
                    );
                    assert!(
                        crv_said(&found).is_some_and(|said| said.contains(crv)),
                        "{kty} {crv}"
                    );
                } else {
                    // The OKP reader, as before.
                    assert_eq!(spec.family, Family::Unknown, "{kty} {crv}: {spec:?}");
                    assert!(
                        spec.label
                            .as_deref()
                            .is_some_and(|label| label.contains(crv)),
                        "{kty} {crv}: {spec:?}"
                    );
                }
            }
        }
        // Hostile: a name in the shape of a curve that no table holds, a
        // size that no curve has, a curve of the registry that no table of
        // this tool reads, a word: an EC key whose curve was not read, and
        // the curve is said; never passed through as a curve.
        for crv in ["secp112r3", "P-193", "bls/BLS12-377", "x"] {
            let found = key("EC", crv);
            let spec = algorithm(&found);
            assert_eq!(
                (spec.family, spec.curve, spec.parameter_set.as_deref()),
                (Family::Ec, None, None),
                "{crv}: {spec:?}"
            );
            assert!(
                crv_said(&found).is_some_and(|said| said.contains(crv)),
                "{crv}"
            );
        }
        // No curve at all: an EC key whose curve was not read, as before.
        let spec = algorithm(&scan(
            "key.jwk",
            &format!(
                "{{\"kty\":\"EC\",\"x\":\"{x}\",\"y\":\"{x}\"}}",
                x = b64(&[0x24u8; 24])
            ),
        ));
        assert_eq!(
            (spec.family, spec.curve, spec.parameter_set),
            (Family::Ec, None, None)
        );
        // The ephemeral key of a JWE header is a JWK too.
        let header = b64(
            br#"{"alg":"ECDH-ES","enc":"A128GCM","epk":{"kty":"EC","crv":"P-192","x":"AA","y":"AA"}}"#,
        );
        let found = scan(
            "t.txt",
            &format!("{header}.{x}.{x}.{x}.{x}", x = b64(&[1u8; 16])),
        );
        assert!(
            found.assets.iter().any(|asset| matches!(&asset.kind,
                AssetKind::Algorithm(algorithm) if algorithm.spec.family == Family::Ecdh
                    && algorithm.spec.curve == Some(Curve::P192))),
            "{:?}",
            names(&found)
        );
    }

    #[test]
    fn an_ec_key_on_a_curve_this_tool_does_not_read_is_still_an_ec_key() {
        use crate::assess::classify::{quantum, Quantum};
        // The key type EC states the family (RFC 7518, section 6.2): the
        // key keeps the class and the quantum finding of an EC key, and a
        // review names the curve. Hostile: a word, a size no curve has, a
        // name in the shape of a curve that no table holds, a curve of the
        // key type OKP.
        for crv in ["x", "P-193", "secp112r3", "Ed25519"] {
            let found = scan(
                "key.jwk",
                &format!(
                    "{{\"kty\":\"EC\",\"crv\":\"{crv}\",\"x\":\"{x}\",\"y\":\"{x}\"}}",
                    x = b64(&[0x24u8; 24])
                ),
            );
            let limits = Limits::default();
            let mut inventory = crate::model::Inventory::new(limits.max_occurrences);
            inventory.absorb(found);
            inventory.finish();
            crate::assess::assess(&mut inventory);
            let spec = inventory
                .assets()
                .find(|asset| matches!(asset.kind, AssetKind::Algorithm(_)))
                .and_then(Asset::spec)
                .unwrap();
            assert_eq!(
                (spec.family, spec.curve, spec.parameter_set.as_deref()),
                (Family::Ec, None, None),
                "{crv}"
            );
            assert!(matches!(quantum(spec), Quantum::Vulnerable), "{crv}");
            let key = inventory
                .assets()
                .find(|asset| matches!(asset.kind, AssetKind::Material(_)))
                .unwrap();
            let findings: Vec<(&str, &str)> = inventory
                .findings
                .iter()
                .filter(|f| f.asset == key.bom_ref)
                .map(|f| (f.rule, f.message.as_str()))
                .collect();
            assert!(
                findings
                    .iter()
                    .any(|(rule, _)| *rule == "quantum/public-key"),
                "{crv}: {findings:?}"
            );
            assert!(
                findings
                    .iter()
                    .any(|(rule, text)| *rule == "review/not-identified" && text.contains(crv)),
                "{crv}: {findings:?}"
            );
            assert!(
                !findings.iter().any(|(rule, _)| *rule == "weak/curve"),
                "{crv}: {findings:?}"
            );
        }
    }

    #[test]
    fn an_rsa_public_jwk_is_read_with_its_size_and_use() {
        let text = format!(
            "{{\"kty\":\"RSA\",\"kid\":\"key-1\",\"use\":\"enc\",\"alg\":\"RSA-OAEP-256\",\"n\":\"{}\",\"e\":\"AQAB\"}}",
            b64(&modulus(256))
        );
        let found = scan("key.jwk", &text);
        let key = asset(&found, "RSA-2048 public key");
        assert_eq!(key.properties["jwk.kid"], "key-1");
        assert_eq!(key.properties["key.usedForConfidentiality"], "true");
        assert_eq!(key.basis, Basis::Read);
        assert!(key.bom_ref.starts_with("crypto/public-key/"));
        assert!(!names(&found).iter().any(|n| n.contains("private")));
    }

    /// An RSA key of filler bytes with more members.
    fn rsa_key(size: usize, more: &str) -> String {
        format!(
            "{{\"kty\":\"RSA\",\"n\":\"{}\",\"e\":\"AQAB\"{more}}}",
            b64(&modulus(size))
        )
    }

    /// The findings of files read together: rule and entry.
    fn judged(files: &[(&str, &str)]) -> Vec<String> {
        let mut inv = crate::model::Inventory::new(100);
        for (name, text) in files {
            inv.absorb(scan(name, text));
        }
        inv.finish();
        crate::assess::assess(&mut inv);
        inv.findings
            .iter()
            .map(|f| format!("{} {}", f.rule, f.asset_name))
            .collect()
    }

    const PADDING: &str = "weak/rsa-encryption-padding";
    const HARVEST: &str = "quantum/harvest-now-decrypt-later";

    #[test]
    fn the_old_padding_of_a_jwk_is_said_once_and_the_key_stays_the_same() {
        let plain = scan("a.jwk", &rsa_key(256, ""));
        let plain = asset(&plain, "RSA-2048 public key");
        let old = rsa_key(256, ",\"use\":\"enc\",\"alg\":\"RSA1_5\"");
        let found = scan("b.jwk", &old);
        let key = asset(&found, "RSA-2048 public key");
        assert_eq!(key.bom_ref, plain.bom_ref);
        let (AssetKind::Material(before), AssetKind::Material(after)) = (&plain.kind, &key.kind)
        else {
            panic!("not material")
        };
        assert_eq!(before.algorithm, after.algorithm);
        assert_eq!(
            names(&found),
            ["RSA-2048", "RSA-2048 public key", "RSA-PKCS1-1.5-2048"]
        );
        let public = "RSA-2048 public key";
        let both = vec![format!("{PADDING} {public}"), format!("{HARVEST} {public}")];
        assert_eq!(judged(&[("b.jwk", &old)]), both);
        // Of an `alg` that stands twice the last one counts (RFC 7517,
        // section 4).
        let last = rsa_key(256, ",\"alg\":\"RSA-OAEP\",\"alg\":\"RSA1_5\"");
        assert_eq!(judged(&[("b.jwk", &last)]), both);
        let first = rsa_key(256, ",\"alg\":\"RSA1_5\",\"alg\":\"RSA-OAEP\"");
        assert_eq!(judged(&[("b.jwk", &first)]), both[1..]);
        // The size and the padding of a short key are one finding each.
        let short = rsa_key(128, ",\"alg\":\"RSA1_5\"");
        let public = "RSA-1024 public key";
        assert_eq!(
            judged(&[("b.jwk", &short)]),
            [
                format!("weak/key-size {public}"),
                format!("{PADDING} {public}"),
                format!("{HARVEST} {public}"),
            ]
        );
        // A private key says it, and its public half does not repeat it.
        let private = rsa_key(256, ",\"alg\":\"RSA1_5\",\"d\":\"WlpaWlpa\"");
        let of_the_padding: Vec<String> = judged(&[("b.jwk", &private)])
            .into_iter()
            .filter(|said| said.starts_with(PADDING))
            .collect();
        assert_eq!(of_the_padding, [format!("{PADDING} RSA-2048 private key")]);
        // Cut off half way: no key and no padding is claimed.
        let cut = judged(&[("b.jwk", &old[..old.len() - 9])]);
        assert!(!cut.iter().any(|said| said.starts_with(PADDING)), "{cut:?}");
    }

    #[test]
    fn the_finding_is_only_for_the_place_that_states_the_padding() {
        let plain = rsa_key(256, "");
        let old = rsa_key(256, ",\"alg\":\"RSA1_5\"");
        let set = format!("{{\"keys\":[{plain},{old}]}}");
        let mut inv = crate::model::Inventory::new(100);
        inv.absorb(scan("a.jwk", &plain));
        inv.absorb(scan("set.json", &set));
        inv.finish();
        crate::assess::assess(&mut inv);
        let said: Vec<_> = inv.findings.iter().filter(|f| f.rule == PADDING).collect();
        assert_eq!(said.len(), 1);
        let place = said[0].location.as_ref().unwrap();
        assert_eq!(place.location, "set.json");
        assert_eq!(place.symbol.as_deref(), Some("JWK 2"));
    }

    #[test]
    fn other_paddings_signatures_and_contradictions_of_a_jwk_are_not_the_old_padding() {
        let public = "RSA-2048 public key";
        for (more, wanted) in [
            (",\"alg\":\"RSA-OAEP\"", vec![HARVEST]),
            (",\"use\":\"enc\",\"alg\":\"RSA-OAEP-256\"", vec![HARVEST]),
            (",\"use\":\"enc\"", vec![HARVEST]),
            (
                ",\"use\":\"sig\",\"alg\":\"RS256\"",
                vec!["quantum/signature"],
            ),
            (
                ",\"key_ops\":[\"verify\",\"encrypt\"],\"alg\":\"RS256\"",
                vec![HARVEST],
            ),
            (
                ",\"use\":\"sig\",\"alg\":\"RSA1_5\"",
                vec!["quantum/signature", "review/not-identified"],
            ),
            (
                ",\"key_ops\":[\"verify\"],\"alg\":\"RSA1_5\"",
                vec!["quantum/signature", "review/not-identified"],
            ),
            (
                ",\"use\":\"enc\",\"alg\":\"RS256\"",
                vec![HARVEST, "review/not-identified"],
            ),
        ] {
            let mut wanted: Vec<String> = wanted
                .iter()
                .map(|rule| format!("{rule} {public}"))
                .collect();
            let mut said = judged(&[("k.jwk", &rsa_key(256, more))]);
            wanted.sort();
            said.sort();
            assert_eq!(said, wanted, "{more}");
        }
        let text = rsa_key(256, ",\"use\":\"sig\",\"alg\":\"RSA1_5\"");
        let found = scan("k.jwk", &text);
        assert_eq!(names(&found), ["RSA-2048", public]);
        assert_eq!(
            asset(&found, public).properties[ALG_CONTRADICTS_KEY],
            "RSA1_5 is an algorithm for encryption, and this key is marked for signatures"
        );
    }

    #[test]
    fn a_jwe_with_the_old_padding_has_the_finding_once() {
        for (alg, len, wanted) in [
            ("RSA1_5", 256, vec![PADDING, HARVEST]),
            ("RSA1_5", 128, vec!["weak/key-size", PADDING, HARVEST]),
            ("RSA-OAEP-256", 256, vec![HARVEST]),
        ] {
            let header = b64(format!("{{\"alg\":\"{alg}\",\"enc\":\"A256GCM\"}}").as_bytes());
            let token = format!(
                "{header}.{}.{}.{}.{}",
                b64(&vec![1u8; len]),
                b64(&[2u8; 12]),
                b64(&[3u8; 40]),
                b64(&[4u8; 16])
            );
            let wanted: Vec<String> = wanted
                .iter()
                .map(|rule| format!("{rule} JWE encrypted data: m.jwe"))
                .collect();
            assert_eq!(judged(&[("m.jwe", &token)]), wanted, "{alg} {len}");
        }
    }

    #[test]
    fn a_private_jwk_is_a_private_key_in_the_clear_and_nothing_secret_is_kept() {
        let secret = [0x5Au8; 32];
        let point = crate::parse::ecpoint::sample::point(Curve::P256, 0x11);
        let text = format!(
            "{{\"keys\":[{{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"{}\",\"y\":\"{}\",\"d\":\"{}\",\"use\":\"sig\"}}]}}",
            b64(&point[1..33]),
            b64(&point[33..]),
            b64(&secret)
        );
        let found = scan("jwks.json", &text);
        let key = asset(&found, "EC-P-256 private key");
        assert_eq!(key.properties["protection"], "none");
        assert_eq!(key.properties["key.usedForConfidentiality"], "false");
        assert!(names(&found).contains(&"EC-P-256 public key"));
        let dump = format!("{:?}", found.assets);
        assert!(!dump.contains(&b64(&secret)));
        assert!(!dump.contains(&crate::parse::hex(&secret)));
    }

    #[test]
    fn the_same_key_as_jwk_and_as_spki_is_one_asset() {
        let x = [0x33u8; 32];
        let text = format!(
            "{{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"{}\"}}",
            b64(&x)
        );
        let found = scan("ed.jwk", &text);
        let key = asset(&found, "Ed25519 public key");
        let spki = keys::raw_public_key(
            AlgorithmSpec::new(Family::EdDsa).on(Curve::Ed25519),
            "1.3.101.112",
            &x,
        );
        let mut other = Found::new();
        let reference = keys::emit_public_key(&mut other, &spki, "SPKI", &Occurrence::at("k.pem"));
        assert_eq!(key.bom_ref, reference);
    }

    #[test]
    fn other_key_types() {
        let point = crate::parse::ecpoint::sample::point(Curve::Secp256k1, 0x44);
        let found = scan(
            "set.json",
            &format!(
                "{{\"keys\":[{{\"kty\":\"OKP\",\"crv\":\"X25519\",\"x\":\"{x}\"}},\
                 {{\"kty\":\"AKP\",\"alg\":\"ML-DSA-65\",\"pub\":\"{p}\",\"priv\":\"{x}\"}},\
                 {{\"kty\":\"oct\",\"alg\":\"HS256\",\"k\":\"{x}\"}},\
                 {{\"kty\":\"EC\",\"crv\":\"secp256k1\",\"x\":\"{kx}\",\"y\":\"{ky}\"}},\
                 {{\"kty\":\"XYZ\"}}]}}",
                x = b64(&[0x44u8; 32]),
                p = b64(&[0x55u8; 64]),
                kx = b64(&point[1..33]),
                ky = b64(&point[33..]),
            ),
        );
        let all = names(&found);
        assert!(all.contains(&"x25519 public key"));
        assert!(all.contains(&"ML-DSA-65 private key"));
        assert!(all.contains(&"256-bit secret key"));
        assert!(all.contains(&"HMAC-SHA-256"));
        assert!(all.contains(&"EC-secp256k1 public key"));
        assert!(all.contains(&"public key (JWK key type XYZ)"));
        let secret = asset(&found, "256-bit secret key");
        assert_eq!(secret.properties["protection"], "none");
        assert!(secret.bom_ref.starts_with("crypto/secret-key/"));
    }

    /// Each secret key of a JWK file: its name, the algorithm it runs with,
    /// what is said beside it, and its findings but the one on its storage.
    fn told_of_secret_keys(json: &str) -> Vec<String> {
        let found = scan("key.jwk", json);
        assert!(!found.partly_read, "{json}");
        let mut inv = crate::model::Inventory::new(100);
        inv.absorb(found);
        inv.finish();
        crate::assess::assess(&mut inv);
        let mut said = Vec::new();
        for a in inv.assets() {
            let AssetKind::Material(m) = &a.kind else {
                continue;
            };
            assert_eq!(m.kind, MaterialType::SecretKey, "{json}");
            let runs = m.algorithm.as_deref().and_then(|r| inv.get(r));
            let beside: Vec<&str> = a
                .properties
                .iter()
                .filter(|(n, _)| n.contains("jwk.alg.") || n.contains("jwk.k."))
                .map(|(_, v)| v.as_str())
                .collect();
            let mut rules: Vec<&str> = inv
                .findings
                .iter()
                .filter(|f| f.rule != "protection/unencrypted-secret-key")
                .map(|f| f.rule)
                .collect();
            rules.sort_unstable();
            said.push(format!(
                "{} | {} | {} | {}",
                a.name,
                runs.map_or("-", |r| r.name.as_str()),
                beside.join("; "),
                rules.join(" ")
            ));
        }
        said
    }

    fn oct(alg: &str, len: usize) -> String {
        format!(
            r#"{{"kty":"oct","alg":"{alg}","k":"{}"}}"#,
            b64(&vec![0x07; len])
        )
    }

    #[test]
    fn the_size_of_a_symmetric_key_is_judged_once() {
        for (alg, len, want) in [
            ("HS256", 8, "64-bit secret key | HMAC-SHA-256 |  | weak/key-size"),
            ("HS256", 13, "104-bit secret key | HMAC-SHA-256 |  | weak/key-size"),
            ("HS256", 14, "112-bit secret key | HMAC-SHA-256 | HS256 asks for a key of at least 256 bits, and this key has 112 | "),
            ("HS512", 32, "256-bit secret key | HMAC-SHA-512 | HS512 asks for a key of at least 512 bits, and this key has 256 | "),
            ("HS256", 32, "256-bit secret key | HMAC-SHA-256 |  | "),
            ("HS1", 5, "40-bit secret key | HMAC-SHA-1 |  | lifecycle/hash-function-ends weak/key-size"),
            ("dir", 8, "64-bit secret key | - |  | weak/key-size"),
            ("dir", 32, "256-bit secret key | - |  | "),
            ("FOO", 8, "64-bit secret key | - | the algorithm FOO of a symmetric key | review/not-identified weak/key-size"),
        ] {
            assert_eq!(told_of_secret_keys(&oct(alg, len)), [want], "{alg} {len}");
        }
        let bare = format!(r#"{{"kty":"oct","k":"{}"}}"#, b64(&[7; 8]));
        assert_eq!(
            told_of_secret_keys(&bare),
            ["64-bit secret key | - |  | weak/key-size"]
        );
    }

    #[test]
    fn a_key_that_its_algorithm_cannot_take_is_said_and_the_algorithm_is_not_listed() {
        for (alg, len, why) in [
            (
                "A256GCM",
                16,
                "A256GCM takes a key of 256 bits, and this key has 128",
            ),
            (
                "A128CBC-HS256",
                16,
                "A128CBC-HS256 takes a key of 256 bits, and this key has 128",
            ),
            (
                "A128CTR",
                32,
                "A128CTR takes a key of 128 bits, and this key has 256",
            ),
            (
                "RS256",
                32,
                "RS256 is an algorithm with a public key, and this key is a symmetric one",
            ),
            (
                "ECDH-ES+A128KW",
                16,
                "ECDH-ES+A128KW is an algorithm with a public key, and this key is a symmetric one",
            ),
        ] {
            let json = oct(alg, len);
            assert_eq!(
                told_of_secret_keys(&json),
                [format!(
                    "{}-bit secret key | - | {why} | review/not-identified",
                    len * 8
                )]
            );
            assert_eq!(scan("key.jwk", &json).assets.len(), 1, "{alg}");
        }
    }

    #[test]
    fn the_names_a_browser_writes_and_the_passwords_are_read() {
        for (alg, len, name) in [
            ("A128CBC", 16, "AES-128-CBC"),
            ("A192CBC", 24, "AES-192-CBC"),
            ("A256CBC", 32, "AES-256-CBC"),
            ("A128CTR", 16, "AES-128-CTR"),
            ("A192CTR", 24, "AES-192-CTR"),
            ("A256CTR", 32, "AES-256-CTR"),
            ("A256GCM", 32, "AES-256-GCM"),
            ("A128KW", 16, "AES-128-KW"),
        ] {
            assert_eq!(
                told_of_secret_keys(&oct(alg, len)),
                [format!("{}-bit secret key | {name} |  | ", len * 8)]
            );
        }
        let found = scan("key.jwk", &oct("PBES2-HS256+A128KW", 20));
        let all = names(&found);
        assert!(
            all.contains(&"PBKDF2-HMAC-SHA-256") || all.contains(&"PBKDF2-SHA-256"),
            "{all:?}"
        );
        assert!(all.contains(&"AES-128-KW"), "{all:?}");
    }

    #[test]
    fn unusual_symmetric_keys() {
        // RFC 7517, section 4: of a member that stands twice, the last counts.
        let twice = format!(
            r#"{{"kty":"oct","alg":"A256GCM","k":"{}","alg":"HS256","k":"{}"}}"#,
            b64(&[7; 32]),
            b64(&[9; 8])
        );
        assert_eq!(
            told_of_secret_keys(&twice),
            ["64-bit secret key | HMAC-SHA-256 |  | weak/key-size"]
        );
        // Empty, or not to be decoded: a secret key that was not read.
        for value in [r#""""#, r#""!not base64!""#, "5"] {
            let json = format!(r#"{{"kty":"oct","alg":"HS256","k":{value}}}"#);
            assert_eq!(
                told_of_secret_keys(&json),
                ["secret key (not read) | HMAC-SHA-256 |  | review/not-identified"]
            );
            let found = scan("key.jwk", &json);
            assert!(!format!("{:?}", found.assets).contains("not base64"));
        }
        // Cut off: no key is claimed, and the file is said to be read in part.
        let whole = oct("HS256", 8);
        let cut = scan("key.jwk", &whole[..whole.len() - 4]);
        assert!(cut.is_empty() && cut.partly_read);
    }

    #[test]
    fn each_symmetric_key_of_a_set_is_judged_by_its_own_size() {
        let json = format!(
            r#"{{"keys":[{},{},{}]}}"#,
            oct("HS256", 8),
            oct("HS256", 32),
            oct("A256GCM", 16)
        );
        let found = scan("jwks.json", &json);
        let of = |name: &str| {
            let key = asset(&found, name);
            let AssetKind::Material(m) = &key.kind else {
                panic!("{name}");
            };
            let bits = m.algorithm.as_ref().map(|r| {
                let used = found.assets.iter().find(|a| a.bom_ref == *r);
                used.and_then(Asset::spec).and_then(|s| s.key_bits)
            });
            (bits, key.properties.contains_key(ALG_CONTRADICTS_KEY))
        };
        assert_eq!(of("64-bit secret key"), (Some(Some(64)), false));
        assert_eq!(of("256-bit secret key"), (Some(None), false));
        assert_eq!(of("128-bit secret key"), (None, true));
    }

    #[test]
    fn a_compact_jwe_gives_the_key_wrap_and_the_content_encryption() {
        let header = b64(br#"{"alg":"RSA-OAEP-256","enc":"A256GCM","kid":"k1"}"#);
        let token = format!(
            "{header}.{}.{}.{}.{}",
            b64(&[1u8; 256]),
            b64(&[2u8; 12]),
            b64(&[3u8; 40]),
            b64(&[4u8; 16])
        );
        let found = scan("message.jwe", &format!("line one\n{token}\n"));
        let data = asset(&found, "JWE encrypted data: message.jwe");
        assert_eq!(data.properties["jose.alg"], "RSA-OAEP-256");
        assert_eq!(data.properties["jose.enc"], "A256GCM");
        assert_eq!(data.occurrences[0].line, Some(2));
        let all = names(&found);
        // The encrypted key is 256 bytes: the RSA key has 2048 bits.
        assert!(all.contains(&"RSA-OAEP-SHA-256-2048"), "{all:?}");
        assert!(all.contains(&"AES-256-GCM"));
        match &data.kind {
            AssetKind::Material(m) => {
                assert_eq!(m.kind, MaterialType::Ciphertext);
                assert_eq!(m.size_bits, Some(320));
                assert!(m.related.iter().any(|r| r.role == "keyEncryptionAlgorithm"));
                assert!(m
                    .related
                    .iter()
                    .any(|r| r.role == "contentEncryptionAlgorithm"));
            }
            _ => panic!("not material"),
        }
    }

    #[test]
    fn jwe_with_key_agreement_password_and_direct_key() {
        let ecdh = b64(br#"{"alg":"ECDH-ES+A256KW","enc":"A128CBC-HS256","epk":{"kty":"EC","crv":"P-384","x":"AA","y":"AA"}}"#);
        let found = scan("a.txt", &format!("{ecdh}.AAAA.AAAA.AAAA.AAAA"));
        let all = names(&found);
        assert!(all.contains(&"ECDHE-P-384"), "{all:?}");
        assert!(all.contains(&"AES-256-KW"));
        assert!(all.contains(&"AES-128-CBC-HMAC-SHA-256"));
        // The ephemeral key of the message is not reported as a stored key.
        assert!(!all.iter().any(|n| n.ends_with("public key")));
        let password =
            b64(br#"{"alg":"PBES2-HS256+A128KW","enc":"A128GCM","p2c":4096,"p2s":"AAAA"}"#);
        let found = scan("b.txt", &format!("{password}.AAAA.AAAA.AAAA.AAAA"));
        let data = asset(&found, "JWE encrypted data: b.txt");
        assert_eq!(data.properties["protection.kdf.iterations"], "4096");
        assert!(names(&found).contains(&"PBKDF2-SHA-256"));
        let direct = b64(br#"{"alg":"dir","enc":"A256GCM"}"#);
        let found = scan("c.txt", &format!("{direct}..AAAA.AAAA.AAAA"));
        assert_eq!(found.assets.len(), 2);
    }

    #[test]
    fn a_jwt_gives_its_signature_algorithm_and_expiry() {
        let header = b64(br#"{"alg":"ES256","typ":"JWT"}"#);
        let claims = b64(br#"{"sub":"someone","exp":1900000000}"#);
        let token = format!("{header}.{claims}.{}", b64(&[7u8; 64]));
        let found = scan("app.env", &format!("TOKEN={token}\n"));
        let signature = asset(&found, "JWT signature: app.env");
        assert_eq!(signature.properties["jose.alg"], "ES256");
        assert!(names(&found).contains(&"ECDSA-P-256-SHA-256"));
        match &signature.kind {
            AssetKind::Material(m) => {
                assert_eq!(m.kind, MaterialType::Signature);
                assert_eq!(m.expires.as_deref(), Some("2030-03-17T17:46:40Z"));
            }
            _ => panic!("not material"),
        }
        // Neither the token nor a claim is in the result.
        let dump = format!("{:?}", found.assets);
        assert!(!dump.contains("someone"));
        assert!(!dump.contains(&claims));
    }

    /// The tests scan at 1700000000.
    #[test]
    fn a_token_outside_its_time_says_so() {
        let over = Some("expired at the time of the scan");
        let early = Some("not yet valid at the time of the scan");
        for (claims, expires, why) in [
            (r#"{"exp":1609459200}"#, Some("2021-01-01T00:00:00Z"), over),
            // "On or after which the JWT MUST NOT be accepted".
            (r#"{"exp":1700000000}"#, Some("2023-11-14T22:13:20Z"), over),
            (r#"{"exp":1700000001}"#, Some("2023-11-14T22:13:21Z"), None),
            (
                r#"{"exp":1609459200.5}"#,
                Some("2021-01-01T00:00:00Z"),
                over,
            ),
            (r#"{"exp":0}"#, Some("1970-01-01T00:00:00Z"), over),
            (r#"{"sub":"x"}"#, None, None),
            // No numbers of seconds, or none that is a date.
            (r#"{"exp":"2021-01-01T00:00:00Z"}"#, None, None),
            (r#"{"exp":1e300}"#, None, None),
            (r#"{"exp":18446744073709551615}"#, None, None),
            (r#"{"nbf":1700000001}"#, None, early),
            (r#"{"nbf":1700000000}"#, None, None),
            (
                r#"{"nbf":1800000000,"exp":1609459200}"#,
                Some("2021-01-01T00:00:00Z"),
                over,
            ),
        ] {
            let header = b64(br#"{"alg":"ES256"}"#);
            let token = format!("{header}.{}.{}", b64(claims.as_bytes()), b64(&[7u8; 64]));
            let found = scan("t.jwt", &token);
            let token = asset(&found, "JWT signature: t.jwt");
            let AssetKind::Material(material) = &token.kind else {
                panic!("not material");
            };
            assert_eq!(material.expires.as_deref(), expires, "{claims}");
            assert_eq!(material.state.is_some(), why.is_some(), "{claims}");
            let reason = token.properties.get("key.state.reason");
            assert_eq!(reason.map(String::as_str), why, "{claims}");
        }
    }

    #[test]
    fn an_unsecured_token_is_marked() {
        let header = b64(br#"{"alg":"none"}"#);
        let claims = b64(br#"{"iss":"x"}"#);
        let found = scan("t.txt", &format!("{header}.{claims}."));
        let signature = asset(&found, "JWT signature: t.txt");
        assert_eq!(signature.properties["jose.unsecured"], "true");
        assert_eq!(found.assets.len(), 1);
    }

    #[test]
    fn json_serializations() {
        let protected = b64(br#"{"enc":"A256GCM"}"#);
        let jwe = format!(
            "{{\"protected\":\"{protected}\",\"recipients\":[{{\"header\":{{\"alg\":\"RSA1_5\"}},\"encrypted_key\":\"{}\"}},\
             {{\"header\":{{\"alg\":\"A256KW\"}},\"encrypted_key\":\"AAAA\"}}],\"iv\":\"AAAA\",\"ciphertext\":\"AAAA\",\"tag\":\"AAAA\"}}",
            b64(&[9u8; 384])
        );
        let found = scan("m.json", &jwe);
        let data = asset(&found, "JWE encrypted data: m.json");
        assert_eq!(data.properties["jose.recipients"], "2");
        assert_eq!(data.properties["jose.alg"], "RSA1_5,A256KW");
        let all = names(&found);
        assert!(all.contains(&"RSA-PKCS1-1.5-3072"), "{all:?}");
        assert!(all.contains(&"AES-256-KW"));
        let jws_header = b64(br#"{"alg":"PS256"}"#);
        let jws = format!(
            "{{\"payload\":\"AAAA\",\"signatures\":[{{\"protected\":\"{jws_header}\",\"signature\":\"AAAA\"}},\
             {{\"header\":{{\"alg\":\"EdDSA\"}},\"signature\":\"AAAA\"}}]}}"
        );
        let found = scan("s.json", &jws);
        let all = names(&found);
        assert!(all.contains(&"RSA-PSS-SHA-256"));
        assert!(all.contains(&"EdDSA"));
        assert_eq!(
            all.iter()
                .filter(|n| n.starts_with("JWS signature"))
                .count(),
            2
        );
    }

    #[test]
    fn the_names_this_reader_knows_are_registered() {
        use crate::knowledge::iana;
        for kty in ["RSA", "EC", "OKP", "oct", "AKP"] {
            assert!(iana::jose_key_type(kty), "{kty}");
        }
        for crv in [
            "P-256",
            "P-384",
            "P-521",
            "secp256k1",
            "Ed25519",
            "Ed448",
            "X25519",
            "X448",
        ] {
            assert!(iana::jose_curve(crv), "{crv}");
        }
        for alg in [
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
            "HS256",
            "HS384",
            "HS512",
            "ML-DSA-44",
            "ML-DSA-65",
            "ML-DSA-87",
        ] {
            assert!(
                iana::jose_algorithm(alg).is_some(),
                "{alg} is not registered"
            );
            assert!(signature_alg(alg).is_some(), "{alg}");
        }
        for alg in [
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
        ] {
            assert!(
                iana::jose_algorithm(alg).is_some(),
                "{alg} is not registered"
            );
        }
    }

    #[test]
    fn text_that_only_looks_like_a_token_is_left_alone() {
        // Base64 of JSON without an "alg" member, and too few parts.
        let not_header = b64(br#"{"name":"value"}"#);
        assert!(scan("a.txt", &format!("{not_header}.AAAA.AAAA")).is_empty());
        let header = b64(br#"{"alg":"HS256"}"#);
        assert!(scan("a.txt", &format!("{header}.AAAA")).is_empty());
        assert!(scan(
            "a.json",
            "{\"kty\": 5, \"other\": [1, 2, {\"deep\": true}]}"
        )
        .is_empty());
        assert!(scan("a.json", "{ not json").is_empty());
    }

    #[test]
    fn a_mixed_object_keeps_nested_keys_and_marks_unread_certificates() {
        let data = serde_json::json!({"kty":"RSA","n": b64(&modulus(128)), "e":"AQAB",
           "keys":[{"kty":"OKP","crv":"Ed25519","x":b64(&[1;32])}],
           "x5c":[false,"AAAA"]});
        let found = scan("t.json", &data.to_string());
        assert!(found.partly_read);
        assert!(names(&found).iter().any(|n| n.contains("Ed25519")));
        let header = b64(serde_json::json!({"alg":"RS256","x5c":[X5C]})
            .to_string()
            .as_bytes());
        let token = scan("t.txt", &format!("{header}.e30.AAAA"));
        assert!(names(&token).contains(&"CN=x5c.test"));
    }

    #[test]
    fn a_certificate_chain_in_a_jwk_does_not_break_the_key() {
        let text = format!(
            "{{\"kty\":\"RSA\",\"n\":\"{}\",\"e\":\"AQAB\",\"x5c\":[\"AAAA\"]}}",
            b64(&modulus(384))
        );
        let found = scan("k.json", &text);
        assert!(names(&found).contains(&"RSA-3072 public key"));
    }

    /// A certificate made for this test (CN=x5c.test, an Ed25519 key that
    /// was thrown away): public data.
    const X5C: &str = "MIIBPDCB76ADAgECAhQyTmc72fQLQiD0Azoph1uVqYckzDAFBgMrZXAwEzERMA8GA1UEAwwIeDVjLnRlc3QwIBcNMjYxMTI5\
        MTQ1ODUyWhgPMjEyNjExMDUxNDU4NTJaMBMxETAPBgNVBAMMCHg1Yy50ZXN0MCowBQYDK2VwAyEASd5NtHHzGhTd8QLRMkxz\
        dFmYQXPZpHQaTTDK0WAKY1ejUzBRMB0GA1UdDgQWBBTv5eo0hD9Ds5Cn2FhGL5nreD0WfzAfBgNVHSMEGDAWgBTv5eo0hD9D\
        s5Cn2FhGL5nreD0WfzAPBgNVHRMBAf8EBTADAQH/MAUGAytlcANBABoZKdZNzDLJaDuvp1hYoHo9c9uQwILuh/zc5eV0TMuJ\
        98BvEDBMvPA2Ns4T3keC1e4HfzPy5DDrA26zbZvMMAQ=";

    #[test]
    fn the_certificates_of_a_jwk_are_read() {
        let text = format!(
            "{{\"kty\":\"RSA\",\"n\":\"{}\",\"e\":\"AQAB\",\"x5c\":[\"{X5C}\"]}}",
            b64(&modulus(384))
        );
        let found = scan("k.json", &text);
        let certificates: Vec<&Asset> = found
            .assets
            .iter()
            .filter(|asset| matches!(asset.kind, AssetKind::Certificate(_)))
            .collect();
        assert_eq!(certificates.len(), 1, "{:?}", names(&found));
        assert_eq!(certificates[0].name, "CN=x5c.test");
        assert!(
            names(&found).contains(&"Ed25519 public key"),
            "{:?}",
            names(&found)
        );
    }

    #[test]
    fn each_recipient_with_a_password_keeps_its_own_rounds() {
        let message = |first: &str, second: &str| {
            let shared = b64(br#"{"enc":"A256GCM"}"#);
            let text = format!(
                r#"{{"protected":"{shared}","recipients":[{{"header":{first},"encrypted_key":"AAAA"}},{{"header":{second},"encrypted_key":"AAAA"}}],"iv":"AAAA","ciphertext":"AAAA","tag":"AAAA"}}"#
            );
            let mut inventory = crate::model::Inventory::new(100);
            inventory.absorb(scan("message.json", &text));
            inventory.finish();
            crate::assess::assess(&mut inventory);
            let said: Vec<String> = inventory
                .findings
                .iter()
                .filter(|found| found.rule == "protection/low-iteration-count")
                .map(|found| found.message.clone())
                .collect();
            let rounds = inventory
                .assets()
                .find_map(|asset| asset.properties.get("protection.kdf.iterations").cloned());
            (said, rounds)
        };
        let strong = r#"{"alg":"PBES2-HS256+A128KW","p2c":200000,"p2s":"AAAA"}"#;
        let weak = r#"{"alg":"PBES2-HS512+A256KW","p2c":100,"p2s":"AAAA"}"#;
        let expected = "The password-based protection uses PBKDF2-SHA-512 with 100 iterations, \
                        below the recommended minimum of 1000.";
        for (first, second) in [(strong, weak), (weak, strong)] {
            let (said, rounds) = message(first, second);
            assert_eq!(said, [expected]);
            assert_eq!(rounds.as_deref(), Some("100"));
        }
        // A count beside an algorithm that has none says nothing, and one
        // beside a name that is not known is not that of another function.
        for other in [
            r#"{"alg":"A256KW","p2c":5}"#,
            r#"{"alg":"PBES2-HS1+A128KW","p2c":5}"#,
        ] {
            assert!(message(strong, other).0.is_empty(), "{other}");
            assert!(message(other, strong).0.is_empty(), "{other}");
        }
    }
}
