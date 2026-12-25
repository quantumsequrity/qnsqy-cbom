//! Object identifiers: what each one means for the inventory.
//!
//! The table itself is generated (`oid_table.rs`, from OpenSSL's object
//! table). This file gives the meanings a name and turns them into
//! algorithms.

use super::oid_table::TABLE;
use crate::model::{AlgorithmSpec, Curve, Family, HashAlg, Mode, RsaScheme};
use std::collections::HashMap;
use std::sync::LazyLock;

/// What an object identifier stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Meaning {
    /// `rsaEncryption`: an RSA key. As a key-encryption algorithm it means
    /// RSA key transport with PKCS #1 v1.5 padding.
    Rsa,
    /// RSASSA-PSS, as a key type or a signature algorithm
    RsaPss,
    /// RSAES-OAEP, as a key type or a key-encryption algorithm
    RsaOaep,
    /// A DSA key
    Dsa,
    /// A Diffie-Hellman key (PKCS #3)
    Dh,
    /// A Diffie-Hellman key (X9.42)
    DhX942,
    /// `id-ecPublicKey`: an elliptic-curve key, usable for signatures and key
    /// agreement; the curve is in the parameters
    EcPublicKey,
    /// `id-ecDH`: an elliptic-curve key restricted to key agreement
    EcDh,
    /// `id-ecMQV`: an elliptic-curve key restricted to MQV key agreement
    EcMqv,
    /// An Ed25519 key or signature
    Ed25519,
    /// An Ed448 key or signature
    Ed448,
    /// An X25519 key
    X25519,
    /// An X448 key
    X448,
    /// A GOST R 34.10 key
    Gost,
    /// A post-quantum key or signature, with its parameter set
    Pq(Family, &'static str),
    /// A pre-hash post-quantum signature, with its parameter set and digest
    HashPq(Family, &'static str, HashAlg),
    /// A post-quantum and a classical algorithm in one, by the name of the
    /// pair without its `id-` (composite ML-DSA and composite ML-KEM)
    Composite(&'static str),
    /// An HSS/LMS key or signature; the parameter sets are inside the key
    HssLms,
    /// An XMSS key or signature; the parameter set is inside the key
    Xmss,
    /// An XMSS^MT key or signature; the parameter set is inside the key
    XmssMt,
    /// A signature algorithm
    Sig {
        /// The family of the signing key
        family: Family,
        /// For RSA, the scheme
        scheme: Option<RsaScheme>,
        /// The digest, when the identifier fixes one
        digest: Option<HashAlg>,
    },
    /// A hash function
    Hash(HashAlg),
    /// HMAC with a hash function
    Hmac(HashAlg),
    /// A symmetric cipher
    Cipher {
        /// The family
        family: Family,
        /// The key size in bits, when the identifier fixes one
        bits: Option<u32>,
        /// The mode, when the identifier fixes one
        mode: Option<Mode>,
    },
    /// PBES2: the key derivation and the cipher are in the parameters
    Pbes2,
    /// PBKDF2: the pseudorandom function is in the parameters
    Pbkdf2,
    /// scrypt
    Scrypt,
    /// PBMAC1
    Pbmac1,
    /// A password-based encryption scheme that fixes its key derivation and
    /// its cipher (PKCS #5 PBES1 and the PKCS #12 schemes)
    Pbe {
        /// The key derivation
        kdf: Family,
        /// Its digest
        digest: HashAlg,
        /// The cipher
        cipher: Family,
        /// The cipher's key size in bits
        bits: Option<u32>,
        /// The cipher's mode
        mode: Option<Mode>,
    },
    /// A curve this tool names
    Curve(Curve),
    /// A curve known only by name
    CurveNamed(&'static str),
    /// Elliptic-curve Diffie-Hellman with a key derivation over a digest, as
    /// used for CMS key agreement
    EcdhKdf {
        /// Whether the cofactor variant is used
        cofactor: bool,
        /// The digest of the key derivation
        digest: HashAlg,
    },
    /// Password-based key wrapping in CMS; the wrapping cipher is in the
    /// parameters
    PwriKek,
}

/// The name and meaning of a dotted object identifier.
#[must_use]
pub fn lookup(oid: &str) -> Option<(&'static str, Meaning)> {
    TABLE
        .binary_search_by(|entry| entry.0.cmp(oid))
        .ok()
        .and_then(|i| TABLE.get(i))
        .map(|entry| (entry.1, entry.2))
}

/// Every identifier of the table, with its meaning.
#[cfg(test)]
pub(crate) fn every() -> impl Iterator<Item = (&'static str, Meaning)> {
    TABLE.iter().map(|entry| (entry.0, entry.2))
}

/// The names of the table, for [`super::vocabulary`].
pub(super) fn every_name() -> impl Iterator<Item = &'static str> {
    TABLE.iter().map(|entry| entry.1)
}

/// The meaning of a dotted object identifier.
#[must_use]
pub fn meaning(oid: &str) -> Option<Meaning> {
    lookup(oid).map(|(_, m)| m)
}

/// The name of a dotted object identifier, when the table has it.
#[must_use]
pub fn name(oid: &str) -> Option<&'static str> {
    lookup(oid).map(|(n, _)| n)
}

/// The hash function an identifier stands for.
#[must_use]
pub fn hash(oid: &str) -> Option<HashAlg> {
    match meaning(oid)? {
        Meaning::Hash(h) => Some(h),
        _ => None,
    }
}

/// The curve an identifier stands for: one this tool names, or a name.
#[must_use]
pub fn curve(oid: &str) -> Option<(Option<Curve>, &'static str)> {
    match lookup(oid)? {
        (name, Meaning::Curve(c)) => Some((Some(c), name)),
        (_, Meaning::CurveNamed(name)) => Some((None, name)),
        _ => None,
    }
}

/// The dotted identifier of a curve this tool names.
#[must_use]
pub fn curve_oid(curve: Curve) -> Option<&'static str> {
    TABLE
        .iter()
        .find(|entry| entry.2 == Meaning::Curve(curve))
        .map(|entry| entry.0)
}

/// The signature algorithm an identifier stands for, without the key's size
/// or curve (those come from the key). `None` for an identifier that is not
/// a signature algorithm.
#[must_use]
pub fn signature(oid: &str) -> Option<AlgorithmSpec> {
    Some(match meaning(oid)? {
        Meaning::Sig {
            family,
            scheme,
            digest,
        } => {
            let mut spec = AlgorithmSpec::new(family).maybe_digest(digest);
            spec.rsa_scheme = scheme;
            spec
        }
        Meaning::RsaPss => AlgorithmSpec::new(Family::Rsa).scheme(RsaScheme::Pss),
        Meaning::Ed25519 => AlgorithmSpec::new(Family::EdDsa).on(Curve::Ed25519),
        Meaning::Ed448 => AlgorithmSpec::new(Family::EdDsa).on(Curve::Ed448),
        Meaning::Pq(family, set) if family != Family::MlKem => AlgorithmSpec::new(family).set(set),
        Meaning::HashPq(family, set, digest) => {
            AlgorithmSpec::new(family).set(set).with_digest(digest)
        }
        Meaning::Composite(name) if name.starts_with("MLDSA") => composite(name),
        Meaning::HssLms => AlgorithmSpec::new(Family::Lms),
        Meaning::Xmss => AlgorithmSpec::new(Family::Xmss),
        // The multi-tree variant is another scheme under the same family:
        // its identifier alone says so, before any parameter set is read.
        // (CNSA 2.0 allows XMSS and not XMSS^MT.)
        Meaning::XmssMt => AlgorithmSpec::new(Family::Xmss).set("XMSSMT"),
        Meaning::Gost => AlgorithmSpec::new(Family::Gost3410),
        _ => return None,
    })
}

/// The algorithm of a pair, a post-quantum and a classical algorithm in one:
/// the name says both.
#[must_use]
pub fn composite(name: &str) -> AlgorithmSpec {
    let mut spec = AlgorithmSpec::new(Family::Hybrid);
    spec.label = Some(name.to_string());
    spec
}

/// The name of a pair as the table has it, where a text is one, with its
/// `id-` or without.
#[must_use]
pub fn composite_name(text: &str) -> Option<&'static str> {
    let text = text.strip_prefix("id-").unwrap_or(text);
    TABLE.iter().find_map(|(_, _, meaning)| match meaning {
        Meaning::Composite(name) if *name == text => Some(*name),
        _ => None,
    })
}

/// The symmetric cipher an identifier stands for.
#[must_use]
pub fn cipher(oid: &str) -> Option<AlgorithmSpec> {
    match meaning(oid)? {
        Meaning::Cipher { family, bits, mode } => {
            Some(AlgorithmSpec::new(family).maybe_bits(bits).maybe_mode(mode))
        }
        _ => None,
    }
}

/// The algorithm an object identifier names: a signature, a cipher, a hash,
/// a key (read as the readers of keys read it), a KEM, an HMAC, or the key
/// derivations PBKDF2 and scrypt. `None` for an identifier the table does
/// not hold, for a curve, and for a scheme of several parts (PBES2, PBMAC1,
/// a PBE scheme, ECDH with a key derivation, a password key wrap), which
/// names no one algorithm to compare a name with.
#[must_use]
pub fn algorithm(oid: &str) -> Option<AlgorithmSpec> {
    signature(oid)
        .or_else(|| cipher(oid))
        .or_else(|| hash(oid).map(HashAlg::spec))
        .or_else(|| {
            Some(match meaning(oid)? {
                Meaning::Rsa => AlgorithmSpec::new(Family::Rsa),
                Meaning::RsaOaep => AlgorithmSpec::new(Family::Rsa).scheme(RsaScheme::Oaep),
                Meaning::Dsa => AlgorithmSpec::new(Family::Dsa),
                Meaning::Dh | Meaning::DhX942 => AlgorithmSpec::new(Family::Dh),
                Meaning::EcPublicKey => AlgorithmSpec::new(Family::Ec),
                Meaning::EcDh | Meaning::EcMqv => AlgorithmSpec::new(Family::Ecdh),
                Meaning::X25519 => AlgorithmSpec::new(Family::Xdh).on(Curve::Curve25519),
                Meaning::X448 => AlgorithmSpec::new(Family::Xdh).on(Curve::Curve448),
                Meaning::Pq(Family::MlKem, set) => AlgorithmSpec::new(Family::MlKem).set(set),
                Meaning::Composite(name) => composite(name),
                Meaning::Hmac(digest) => AlgorithmSpec::new(Family::Hmac).with_digest(digest),
                Meaning::Pbkdf2 => AlgorithmSpec::new(Family::Pbkdf2),
                Meaning::Scrypt => AlgorithmSpec::new(Family::Scrypt),
                // ECDH with a key derivation over a hash, as the reader of
                // CMS makes it: the hash is the derivation's, not ECDH's.
                Meaning::EcdhKdf { .. } => AlgorithmSpec::new(Family::Ecdh).ephemeral(),
                // A scheme under a password that fixes its cipher: the
                // cipher, as a name of PBE is read (`PBEWithMD5AndDES`).
                Meaning::Pbe {
                    cipher, bits, mode, ..
                } => AlgorithmSpec::new(cipher).maybe_bits(bits).maybe_mode(mode),
                // A curve: the algorithm on it, as the name of a curve on its
                // own is read. A curve held only by its name counts only
                // where it is one (the field type of X9.62 is not).
                Meaning::Curve(curve @ (Curve::Ed25519 | Curve::Ed448)) => {
                    AlgorithmSpec::new(Family::EdDsa).on(curve)
                }
                Meaning::Curve(curve @ (Curve::Curve25519 | Curve::Curve448)) => {
                    AlgorithmSpec::new(Family::Xdh).on(curve)
                }
                Meaning::Curve(curve) => AlgorithmSpec::new(Family::Ec).on(curve),
                Meaning::CurveNamed(name) => {
                    AlgorithmSpec::new(Family::Ec).set(super::names::named_curve_of(name)?)
                }
                // PBES2, PBMAC1 and the key wrap of PWRI carry their
                // algorithms in parameters, which a component does not hold.
                Meaning::Pbes2 | Meaning::Pbmac1 | Meaning::PwriKek => return None,
                _ => return None,
            })
        })
}

/// The identifiers by the algorithm that each one names in full.
static BY_ALGORITHM: LazyLock<HashMap<AlgorithmSpec, Vec<&'static str>>> = LazyLock::new(|| {
    let mut table: HashMap<AlgorithmSpec, Vec<&'static str>> = HashMap::new();
    for (oid, _, meaning) in TABLE {
        // The identifier of a kind of key or of a scheme of several parts
        // names no algorithm in full. That of a curve names an entry that is
        // the curve and nothing more, but no key or signature on it.
        let whole = matches!(
            meaning,
            Meaning::RsaPss
                | Meaning::RsaOaep
                | Meaning::Ed25519
                | Meaning::Ed448
                | Meaning::X25519
                | Meaning::X448
                | Meaning::Pq(..)
                | Meaning::HashPq(..)
                | Meaning::Composite(_)
                | Meaning::HssLms
                | Meaning::Sig { .. }
                | Meaning::Cipher { .. }
                | Meaning::Hash(_)
                | Meaning::Hmac(_)
                | Meaning::Pbkdf2
                | Meaning::Scrypt
        );
        let named = algorithm(oid).filter(|spec| {
            let curve = matches!(meaning, Meaning::Curve(_) | Meaning::CurveNamed(_));
            whole || (curve && spec.family == Family::Ec)
        });
        if let Some(named) = named {
            table.entry(named).or_default().push(oid);
        }
    }
    table
});

/// The identifier that names exactly this algorithm, no less and no more:
/// `1.3.101.110` for X25519. `None` where no identifier does (ECDSA over
/// P-256 with SHA-256 has one for ECDSA with SHA-256, which leaves the curve
/// open), and where several do. The identifiers of the implementors' workshop
/// (arc 1.3.14) count only where no other body gave one: SHA-1 has only
/// that one, RSA with SHA-1 has the one of PKCS #1.
#[must_use]
pub fn of(spec: &AlgorithmSpec) -> Option<&'static str> {
    // A fresh key for each exchange changes no identifier.
    let mut asked = spec.clone();
    asked.ephemeral = false;
    let all = BY_ALGORITHM.get(&asked)?;
    let one = |list: &[&'static str]| match list {
        [only] => Some(*only),
        _ => None,
    };
    one(all).or_else(|| {
        let others: Vec<&'static str> = all
            .iter()
            .copied()
            .filter(|oid| !oid.starts_with("1.3.14."))
            .collect();
        one(&others)
    })
}

/// The identifier of an algorithm that a key was found with, where the file
/// gave `stated`. The identifier of a kind of key (`rsaEncryption`) names the
/// key. An algorithm that signs with it over a hash is another one, with an
/// identifier of its own: RFC 8017, appendix A.2.4 (sha256WithRSAEncryption),
/// RFC 5758, section 3.2 (ecdsa-with-SHA256), RFC 3279, section 2.2.2
/// (id-dsa-with-sha1). It leaves the size and the curve to the key. PSS and
/// OAEP have one that leaves the hash to its parameters (RFC 8017, appendix
/// A.2.1 and A.2.3). `None` where no identifier fits.
#[must_use]
pub fn for_use(spec: &AlgorithmSpec, stated: &str) -> Option<String> {
    let of_a_key = matches!(
        meaning(stated),
        Some(Meaning::Rsa | Meaning::Dsa | Meaning::EcPublicKey)
    );
    let padded = matches!(spec.rsa_scheme, Some(RsaScheme::Pss | RsaScheme::Oaep));
    if !of_a_key || (spec.digest.is_none() && !padded) {
        return Some(stated.to_string());
    }
    let mut open = AlgorithmSpec::new(spec.family);
    open.rsa_scheme = spec.rsa_scheme;
    if !padded {
        open.digest = spec.digest;
    }
    of(&open).map(str::to_string)
}

/// The parts of a dotted identifier's text for an identifier the table does
/// not hold: a spec that keeps the identifier, so the finding says what the
/// file said.
#[must_use]
pub fn unknown(oid: &str) -> AlgorithmSpec {
    AlgorithmSpec::unknown(format!("OID {oid}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_identifier_is_given_only_for_the_algorithm_that_it_names_in_full() {
        let of_name = |name: &str| of(&super::super::names::parse(name).unwrap());
        for (name, oid) in [
            ("X25519", Some("1.3.101.110")),
            ("Ed25519", Some("1.3.101.112")),
            ("ML-KEM-768", Some("2.16.840.1.101.3.4.4.2")),
            ("ML-DSA-87", Some("2.16.840.1.101.3.4.3.19")),
            ("SHA-256", Some("2.16.840.1.101.3.4.2.1")),
            ("AES-256-GCM", Some("2.16.840.1.101.3.4.1.46")),
            ("HMAC-SHA-256", Some("1.2.840.113549.2.9")),
            // The identifier leaves the curve, the size or the hash open.
            ("ECDSA-P-256-SHA-256", None),
            ("ECDSA", None),
            ("RSA", None),
            ("RSA-2048", None),
            ("ML-KEM", None),
            ("ECDHE", None),
            // A curve alone is what its identifier names.
            ("EC-P-256", Some("1.2.840.10045.3.1.7")),
            ("EC-brainpoolP256r1", Some("1.3.36.3.3.2.8.1.1.7")),
            ("EC-brainpoolP384r1", Some("1.3.36.3.3.2.8.1.1.11")),
            ("EC-brainpoolP512r1", Some("1.3.36.3.3.2.8.1.1.13")),
            ("EC-brainpoolP320r1", Some("1.3.36.3.3.2.8.1.1.9")),
            ("EC-secp192k1", Some("1.3.132.0.31")),
            ("EC", None),
            ("ECDSA-P-256", None),
            ("ECDSA-brainpoolP256r1", None),
            ("ECDH-brainpoolP256r1", None),
            ("ECDHE-P-256", None),
        ] {
            assert_eq!(of_name(name), oid, "{name}");
        }
        // Read back, it names the same algorithm.
        for (oid, ..) in TABLE {
            if let Some(given) = algorithm(oid).as_ref().and_then(of) {
                assert_eq!(algorithm(given), algorithm(oid), "{oid} {given}");
            }
        }
    }

    #[test]
    fn a_pair_of_algorithms_is_known_by_its_identifier_and_its_name() {
        use crate::assess::classify::{quantum, Quantum};
        let pairs: Vec<(&str, &str)> = every()
            .filter_map(|(oid, meaning)| match meaning {
                Meaning::Composite(name) => Some((oid, name)),
                _ => None,
            })
            .collect();
        // RFC 10073 has 18 of them, the draft for ML-KEM 12.
        assert_eq!(pairs.len(), 30);
        for (oid, name) in pairs {
            let spec = algorithm(oid).unwrap();
            assert_eq!(spec.name(), name);
            assert_eq!(quantum(&spec), Quantum::Hybrid, "{name}");
            assert_eq!(of(&spec), Some(oid), "{name}");
            assert_eq!(composite_name(&format!("id-{name}")), Some(name));
            // Composite ML-DSA signs, composite ML-KEM does not.
            assert_eq!(signature(oid).is_some(), name.starts_with("MLDSA"));
        }
        assert_eq!(
            algorithm("1.3.6.1.5.5.7.6.46").unwrap().name(),
            "MLDSA65-ECDSA-P384-SHA512"
        );
        for other in [
            "",
            "id-",
            "MLDSA65",
            "MLDSA65-ECDSA-P384",
            "id-id-MLDSA65-ECDSA-P384-SHA512",
        ] {
            assert_eq!(composite_name(other), None, "{other}");
        }
    }

    #[test]
    fn a_signature_does_not_carry_the_identifier_of_its_key() {
        const RSA: &str = "1.2.840.113549.1.1.1";
        const EC: &str = "1.2.840.10045.2.1";
        const DSA: &str = "1.2.840.10040.4.1";
        let read = |name: &str| super::super::names::parse(name).unwrap();
        for (name, stated, given) in [
            // RFC 8017, appendix A.2.4: { pkcs-1 11 }, { pkcs-1 13 }, { pkcs-1 5 }.
            ("RSASHA256", RSA, Some("1.2.840.113549.1.1.11")),
            ("SHA512withRSA", RSA, Some("1.2.840.113549.1.1.13")),
            ("SHA1withRSA", RSA, Some("1.2.840.113549.1.1.5")),
            ("RSA-PSS-SHA-256", RSA, Some("1.2.840.113549.1.1.10")),
            ("RSA-OAEP-SHA-256", RSA, Some("1.2.840.113549.1.1.7")),
            // RFC 5758, section 3.2: { ecdsa-with-SHA2 2 } and 3.
            ("ECDSA-P-256-SHA-256", EC, Some("1.2.840.10045.4.3.2")),
            ("ECDSA-P-384-SHA-384", EC, Some("1.2.840.10045.4.3.3")),
            // RFC 3279, section 2.2.2.
            ("SHA1withDSA", DSA, Some("1.2.840.10040.4.3")),
            // The key alone keeps its own.
            ("RSA-2048", RSA, Some(RSA)),
            ("EC-P-256", EC, Some(EC)),
            ("ECDSA-P-256", EC, Some(EC)),
            // No identifier is known for it: none is given.
            ("ECDSA-P-256-RIPEMD-160", EC, None),
        ] {
            assert_eq!(
                for_use(&read(name).maybe_bits(None), stated).as_deref(),
                given,
                "{name}"
            );
        }
        let sized = read("SHA256withRSA").bits(2048);
        assert_eq!(
            for_use(&sized, RSA).as_deref(),
            Some("1.2.840.113549.1.1.11")
        );
        // Any other identifier stays as the file gave it.
        let signature = read("SHA256withRSA");
        assert_eq!(for_use(&signature, "1.2.3.4").as_deref(), Some("1.2.3.4"));
    }

    #[test]
    fn the_table_is_sorted_and_has_no_duplicate() {
        for pair in TABLE.windows(2) {
            assert!(pair[0].0 < pair[1].0, "{} then {}", pair[0].0, pair[1].0);
        }
    }

    #[test]
    fn every_identifier_is_well_formed() {
        for (oid, name, _) in TABLE {
            assert!(!name.is_empty());
            let arcs: Vec<&str> = oid.split('.').collect();
            assert!(arcs.len() >= 3, "{oid}");
            assert!(arcs
                .iter()
                .all(|a| !a.is_empty() && a.bytes().all(|b| b.is_ascii_digit())));
        }
    }

    #[test]
    fn well_known_identifiers_have_their_meaning() {
        assert_eq!(meaning("1.2.840.113549.1.1.1"), Some(Meaning::Rsa));
        assert_eq!(meaning("1.2.840.10045.2.1"), Some(Meaning::EcPublicKey));
        assert_eq!(meaning("1.3.101.112"), Some(Meaning::Ed25519));
        assert_eq!(meaning("1.3.101.110"), Some(Meaning::X25519));
        assert_eq!(
            meaning("2.16.840.1.101.3.4.4.2"),
            Some(Meaning::Pq(Family::MlKem, "ML-KEM-768"))
        );
        assert_eq!(
            meaning("2.16.840.1.101.3.4.3.18"),
            Some(Meaning::Pq(Family::MlDsa, "ML-DSA-65"))
        );
        assert_eq!(
            meaning("2.16.840.1.101.3.4.3.20"),
            Some(Meaning::Pq(Family::SlhDsa, "SLH-DSA-SHA2-128s"))
        );
        assert_eq!(meaning("1.2.840.113549.1.9.16.3.17"), Some(Meaning::HssLms));
        assert_eq!(hash("2.16.840.1.101.3.4.2.1"), Some(HashAlg::Sha256));
        assert_eq!(curve("1.2.840.10045.3.1.7").unwrap().0, Some(Curve::P256));
        assert_eq!(curve("1.3.132.0.10").unwrap().0, Some(Curve::Secp256k1));
        assert_eq!(meaning("9.9.9.9"), None);
    }

    #[test]
    fn all_twelve_slh_dsa_sets_and_their_prehash_forms_are_present() {
        let mut plain = 0;
        let mut prehash = 0;
        for (_, _, m) in TABLE {
            match m {
                Meaning::Pq(Family::SlhDsa, _) => plain += 1,
                Meaning::HashPq(Family::SlhDsa, _, _) => prehash += 1,
                _ => {}
            }
        }
        assert_eq!(plain, 12);
        assert_eq!(prehash, 12);
    }

    #[test]
    fn signature_identifiers_give_scheme_and_digest() {
        let s = signature("1.2.840.113549.1.1.11").unwrap();
        assert_eq!(s.name(), "RSA-PKCS1-1.5-SHA-256");
        let s = signature("1.2.840.113549.1.1.5").unwrap();
        assert_eq!(s.digest, Some(HashAlg::Sha1));
        let s = signature("1.2.840.10045.4.3.3").unwrap();
        assert_eq!(s.name(), "ECDSA-SHA-384");
        let s = signature("1.3.101.112").unwrap();
        assert_eq!(s.name(), "Ed25519");
        let s = signature("2.16.840.1.101.3.4.3.19").unwrap();
        assert_eq!(s.name(), "ML-DSA-87");
        // A key-encapsulation identifier is not a signature algorithm.
        assert!(signature("2.16.840.1.101.3.4.4.2").is_none());
        assert!(signature("2.16.840.1.101.3.4.2.1").is_none());
    }

    #[test]
    fn cipher_identifiers_give_size_and_mode() {
        assert_eq!(
            cipher("2.16.840.1.101.3.4.1.46").unwrap().name(),
            "AES-256-GCM"
        );
        assert_eq!(
            cipher("2.16.840.1.101.3.4.1.2").unwrap().name(),
            "AES-128-CBC"
        );
        assert_eq!(cipher("1.2.840.113549.3.7").unwrap().name(), "3DES-168-CBC");
        assert_eq!(
            cipher("2.16.840.1.101.3.4.1.45").unwrap().name(),
            "AES-256-KW"
        );
    }

    /// RFC 8018 (RC5), RFC 2876 (Skipjack), RFC 9337 (Magma, Kuznyechik).
    #[test]
    fn identifiers_of_old_ciphers_and_hashes_are_read() {
        for (oid, name) in [
            ("1.2.840.113549.3.8", "RC5-CBC"),
            ("2.16.840.1.101.2.1.1.4", "Skipjack-CBC"),
        ] {
            assert_eq!(cipher(oid).unwrap().name(), name, "{oid}");
        }
        for (oid, family) in [
            ("1.2.643.7.1.1.5.1", Family::Magma),
            ("1.2.643.7.1.1.5.2", Family::Kuznyechik),
        ] {
            assert_eq!(cipher(oid).unwrap().family, family, "{oid}");
        }
    }
}
