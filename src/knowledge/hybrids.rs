//! The parts of a combination of a post-quantum algorithm with a classical
//! one, by its name.
//!
//! The names are those of the groups for TLS (IANA, "TLS Supported Groups"),
//! of the key exchange methods and keys of SSH (IANA, "SSH Protocol
//! Parameters"), of the public-key algorithms of OpenPGP (IANA, "OpenPGP"),
//! and of the composite signatures and keys for X.509
//! (draft-ietf-lamps-pq-composite-sigs and -kem), with the spellings of
//! programs beside them (`x25519_mlkem768`, `p256_mlkem768`). A name gives its
//! parts only when it is made of exactly one of each and nothing else than the
//! hash that joins them. Otherwise nothing is said about its parts.

use super::{iana, names, ssh_names};
use crate::model::{AlgorithmSpec, Curve, Family, Primitive, RsaScheme};

/// The two parts of a combination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parts {
    /// The part that a quantum computer does not break
    pub post_quantum: AlgorithmSpec,
    /// The part that is in use since before
    pub classical: AlgorithmSpec,
}

/// The post-quantum words of such names in small letters and without signs,
/// and the name under which [`names::parse`] knows each.
const POST_QUANTUM: &[(&str, &str)] = &[
    ("mlkem512", "ML-KEM-512"),
    ("mlkem768", "ML-KEM-768"),
    ("mlkem1024", "ML-KEM-1024"),
    ("kyber512", "Kyber512"),
    ("kyber768", "Kyber768"),
    ("kyber1024", "Kyber1024"),
    ("sntrup761", "sntrup761"),
    ("mldsa44", "ML-DSA-44"),
    ("mldsa65", "ML-DSA-65"),
    ("mldsa87", "ML-DSA-87"),
    ("dilithium2", "Dilithium2"),
    ("dilithium3", "Dilithium3"),
    ("dilithium5", "Dilithium5"),
    ("falcon512", "Falcon-512"),
    ("falcon1024", "Falcon-1024"),
];

/// The hashes behind the parts: the one that joins two secrets, or the one of
/// the message that both sign.
const HASHES: &[&str] = &[
    "sha256", "sha384", "sha512", "sha3256", "sha3384", "sha3512", "shake128", "shake256",
];

/// The longest name that is taken apart.
const LONGEST: usize = 100;

/// The parts of a combination; `None` for any other algorithm, and where the
/// name does not say them.
#[must_use]
pub fn parts(spec: &AlgorithmSpec) -> Option<Parts> {
    if spec.family != Family::Hybrid {
        return None;
    }
    let label = spec.label.as_deref().or(spec.parameter_set.as_deref())?;
    if label.len() > LONGEST {
        return None;
    }
    // In TLS and SSH both sides make a new key for each session.
    let negotiated = iana::tls_group(label).is_some() || ssh_names::kex(label).is_some();
    let word = label.split('@').next()?.trim().to_ascii_lowercase();
    let word = ["id-", "ssh-"]
        .iter()
        .find_map(|start| word.strip_prefix(start))
        .unwrap_or(&word);
    if !word
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'+' | b' ' | b'.'))
    {
        return None;
    }
    let word = word.replace(['-', '_', '+', ' ', '.'], "");
    let word = word.strip_suffix("draft00").unwrap_or(&word);
    std::iter::once(word)
        .chain(HASHES.iter().filter_map(|hash| word.strip_suffix(hash)))
        .find_map(|word| two(word, negotiated))
}

/// Exactly one word of each kind, in either order.
fn two(word: &str, negotiated: bool) -> Option<Parts> {
    POST_QUANTUM.iter().find_map(|(name, known)| {
        let rest = word
            .strip_prefix(name)
            .or_else(|| word.strip_suffix(name))?;
        let post_quantum = names::parse(known)?;
        let classical = match post_quantum.primitive() {
            Primitive::Kem => exchange(rest, negotiated)?,
            Primitive::Signature => signature(rest)?,
            _ => return None,
        };
        Some(Parts {
            post_quantum,
            classical,
        })
    })
}

/// A curve by the names that stand in combinations.
fn curve(word: &str) -> Option<Curve> {
    Some(match word {
        "secp256r1" | "prime256v1" | "nistp256" | "p256" => Curve::P256,
        "secp384r1" | "nistp384" | "p384" => Curve::P384,
        "secp521r1" | "nistp521" | "p521" => Curve::P521,
        "secp256k1" => Curve::Secp256k1,
        "brainpoolp256r1" => Curve::BrainpoolP256r1,
        "brainpoolp384r1" => Curve::BrainpoolP384r1,
        "brainpoolp512r1" => Curve::BrainpoolP512r1,
        "curvesm2" => Curve::Sm2,
        _ => return None,
    })
}

/// The classical part of a key encapsulation.
fn exchange(word: &str, negotiated: bool) -> Option<AlgorithmSpec> {
    match word {
        "x25519" | "curve25519" => {
            return Some(AlgorithmSpec::new(Family::Xdh).on(Curve::Curve25519));
        }
        "x448" | "curve448" => return Some(AlgorithmSpec::new(Family::Xdh).on(Curve::Curve448)),
        _ => {}
    }
    if let Some(size) = word.strip_prefix("rsa") {
        let (size, oaep) = match size.strip_suffix("oaep") {
            Some(size) => (size, true),
            None => (size, false),
        };
        let spec = AlgorithmSpec::new(Family::Rsa).bits(modulus(size)?);
        return Some(if oaep {
            spec.scheme(RsaScheme::Oaep)
        } else {
            spec
        });
    }
    let (word, ephemeral) = match word.strip_prefix("ecdhe") {
        Some(word) => (word, true),
        None => (word.strip_prefix("ecdh").unwrap_or(word), negotiated),
    };
    let spec = AlgorithmSpec::new(Family::Ecdh).on(curve(word)?);
    Some(if ephemeral { spec.ephemeral() } else { spec })
}

/// The classical part of a signature.
fn signature(word: &str) -> Option<AlgorithmSpec> {
    match word {
        "ed25519" => return Some(AlgorithmSpec::new(Family::EdDsa).on(Curve::Ed25519)),
        "ed448" => return Some(AlgorithmSpec::new(Family::EdDsa).on(Curve::Ed448)),
        _ => {}
    }
    if let Some(size) = word.strip_prefix("rsa") {
        let (size, scheme) = if let Some(size) = size.strip_suffix("pss") {
            (size, Some(RsaScheme::Pss))
        } else if let Some(size) = size.strip_suffix("pkcs15") {
            (size, Some(RsaScheme::Pkcs1v15Signature))
        } else {
            (size, None)
        };
        let spec = AlgorithmSpec::new(Family::Rsa).bits(modulus(size)?);
        return Some(match scheme {
            Some(scheme) => spec.scheme(scheme),
            None => spec,
        });
    }
    let word = word.strip_prefix("ecdsa").unwrap_or(word);
    Some(AlgorithmSpec::new(Family::Ecdsa).on(curve(word)?))
}

/// The size of an RSA key in such a name.
fn modulus(word: &str) -> Option<u32> {
    matches!(word, "2048" | "3072" | "4096")
        .then(|| word.parse().ok())
        .flatten()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::knowledge::tls_names;
    use crate::model::Class;

    fn said(name: &str) -> Option<(String, String)> {
        let mut spec = AlgorithmSpec::new(Family::Hybrid);
        spec.label = Some(name.to_string());
        parts(&spec).map(|parts| (parts.post_quantum.slug(), parts.classical.slug()))
    }

    #[test]
    fn a_combination_says_its_two_parts() {
        let mut wrong = Vec::new();
        for (name, post_quantum, classical) in [
            ("X25519MLKEM768", "ml-kem-768", "x25519"),
            ("SecP256r1MLKEM768", "ml-kem-768", "ecdhe-p-256"),
            ("SecP384r1MLKEM1024", "ml-kem-1024", "ecdhe-p-384"),
            ("curveSM2MLKEM768", "ml-kem-768", "ecdhe-sm2"),
            ("MLKEM1024X448", "ml-kem-1024", "x448"),
            ("X25519Kyber768Draft00", "kyber768", "x25519"),
            ("x25519_mlkem768", "ml-kem-768", "x25519"),
            ("mlkem768x25519-sha256", "ml-kem-768", "x25519"),
            ("mlkem768nistp256-sha256", "ml-kem-768", "ecdhe-p-256"),
            ("mlkem1024nistp384-sha384", "ml-kem-1024", "ecdhe-p-384"),
            ("sntrup761x25519-sha512", "sntrup761", "x25519"),
            ("sntrup761x25519-sha512@openssh.com", "sntrup761", "x25519"),
            // The recipient of age, and the algorithms of OpenPGP.
            ("mlkem768x25519", "ml-kem-768", "x25519"),
            ("ML-KEM-768+X25519", "ml-kem-768", "x25519"),
            ("ML-KEM-1024+X448", "ml-kem-1024", "x448"),
            ("ML-DSA-65+Ed25519", "ml-dsa-65", "ed25519"),
            ("ML-DSA-87+Ed448", "ml-dsa-87", "ed448"),
            ("ssh-mldsa44-ed25519", "ml-dsa-44", "ed25519"),
            ("ssh-mldsa87-p384", "ml-dsa-87", "ecdsa-p-384"),
            // Composite signatures and keys of X.509.
            (
                "id-MLDSA44-RSA2048-PSS-SHA256",
                "ml-dsa-44",
                "rsa-2048-pss-sig",
            ),
            (
                "id-MLDSA44-RSA2048-PKCS15-SHA256",
                "ml-dsa-44",
                "rsa-pkcs1-1.5-2048-sig",
            ),
            ("id-MLDSA65-ECDSA-P256-SHA512", "ml-dsa-65", "ecdsa-p-256"),
            ("MLKEM768-X25519-SHA3-256", "ml-kem-768", "x25519"),
            ("ECDH-P256-Kyber768", "kyber768", "ecdh-p-256"),
            // As this tool joins the two halves of a file.
            ("ML-KEM-768+x25519", "ml-kem-768", "x25519"),
        ] {
            if said(name) != Some((post_quantum.to_string(), classical.to_string())) {
                wrong.push((name, said(name)));
            }
        }
        assert!(wrong.is_empty(), "{wrong:?}");
    }

    #[test]
    fn a_name_with_more_or_less_than_two_parts_says_none() {
        for name in [
            "",
            "hybrid",
            "ML-KEM-768",
            "x25519",
            "X25519MLKEM999",
            "X25519-MLKEM768-P256",
            "MLKEM768-MLDSA65",
            "MLKEM768-MLKEM1024",
            // A signature is no part of a key exchange, and the other way
            // round.
            "MLKEM768-Ed25519",
            "MLDSA65-X25519",
            "MLDSA65-ECDH-P256",
            "MLKEM768-ECDSA-P256",
            "RSA1024-MLKEM768",
            "MLKEM768-X25519-MD5",
            "MLKEM768-X25519-AES256",
            "curve25519+mlkem768+ecp384 (IKEv2, RFC 9370)",
            "\u{202e}X25519MLKEM768",
            "X25519/MLKEM768\0",
        ] {
            assert_eq!(said(name), None, "{name:?}");
        }
        assert_eq!(said(&"x25519mlkem768".repeat(1000)), None);
        // Only a combination has parts.
        let mut spec = AlgorithmSpec::unknown("X25519MLKEM768");
        assert_eq!(parts(&spec), None);
        spec.family = Family::MlKem;
        assert_eq!(parts(&spec), None);
    }

    #[test]
    fn every_registered_combination_says_its_parts() {
        let mut seen = 0;
        for (_, name, _) in iana::tls_groups() {
            let Some(spec) = tls_names::group(name) else {
                continue;
            };
            if spec.family != Family::Hybrid {
                continue;
            }
            let found = parts(&spec).unwrap_or_else(|| panic!("{name}"));
            assert_eq!(found.post_quantum.primitive(), Primitive::Kem, "{name}");
            assert_eq!(found.classical.class(), Class::ClassicalPublicKey, "{name}");
            // The parts are what the same names mean when they stand alone.
            seen += 1;
        }
        assert!(seen >= 9, "{seen}");
        for name in [
            "sntrup761x25519-sha512",
            "mlkem768x25519-sha256",
            "mlkem768nistp256-sha256",
            "mlkem1024nistp384-sha384",
        ] {
            let spec = ssh_names::kex(name).unwrap();
            let found = parts(&spec).unwrap();
            assert_eq!(found.classical.class(), Class::ClassicalPublicKey, "{name}");
        }
        assert_eq!(
            said("SecP256r1MLKEM768").unwrap().1,
            tls_names::group("secp256r1").unwrap().slug()
        );
        assert_eq!(
            said("mlkem768nistp256-sha256").unwrap().1,
            ssh_names::kex("ecdh-sha2-nistp256").unwrap().slug()
        );
        for id in 0..=u8::MAX {
            let Some(name) = iana::openpgp_public_key(id).filter(|name| name.contains('+')) else {
                continue;
            };
            assert!(said(name).is_some(), "{name}");
        }
    }
}
