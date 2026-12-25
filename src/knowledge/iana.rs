//! Lookups in the IANA registries (`iana_table.rs`, generated).

use super::iana_table as t;
use std::collections::HashMap;
use std::sync::LazyLock;

fn by_number<N: Copy + Ord>(
    table: &'static [(N, &'static str)],
    number: N,
) -> Option<&'static str> {
    table
        .binary_search_by(|entry| entry.0.cmp(&number))
        .ok()
        .and_then(|i| table.get(i))
        .map(|entry| entry.1)
}

/// The name of an LMS typecode (`LMS_SHA256_M32_H10`).
#[must_use]
pub fn lms(typecode: u32) -> Option<&'static str> {
    by_number(t::LMS, typecode)
}

/// An LMS parameter set by its registered name (`LMS_SHA256_M24_H10`), as
/// the table writes it.
#[must_use]
pub fn lms_name(name: &str) -> Option<&'static str> {
    t::LMS
        .iter()
        .find(|(_, registered)| *registered == name)
        .map(|(_, registered)| *registered)
}

/// The name of an LM-OTS typecode (`LMOTS_SHA256_N32_W8`).
#[must_use]
pub fn lmots(typecode: u32) -> Option<&'static str> {
    by_number(t::LMOTS, typecode)
}

/// The name of an XMSS identifier (`XMSS-SHA2_10_256`).
#[must_use]
pub fn xmss(identifier: u32) -> Option<&'static str> {
    by_number(t::XMSS, identifier)
}

/// The name of an XMSS^MT identifier (`XMSSMT-SHA2_20/2_256`).
#[must_use]
pub fn xmssmt(identifier: u32) -> Option<&'static str> {
    by_number(t::XMSSMT, identifier)
}

/// A TLS cipher suite of the registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsSuite {
    /// The two identifier bytes
    pub id: (u8, u8),
    /// The registered name
    pub name: &'static str,
    /// The registry's "Recommended" column: `Y`, `N`, or `D` (discouraged)
    pub recommended: char,
}

/// The TLS cipher suite with a registered name.
#[must_use]
pub fn tls_suite_by_name(name: &str) -> Option<TlsSuite> {
    static BY_NAME: LazyLock<HashMap<String, usize>> =
        LazyLock::new(|| places_of(t::TLS_SUITES.iter().map(|s| [s.2, s.2])));
    t::TLS_SUITES
        .get(*BY_NAME.get(&name.to_ascii_lowercase())?)
        .map(|s| TlsSuite {
            id: (s.0, s.1),
            name: s.2,
            recommended: s.3,
        })
}

/// The TLS cipher suite with the two identifier bytes.
#[must_use]
pub fn tls_suite_by_id(hi: u8, lo: u8) -> Option<TlsSuite> {
    t::TLS_SUITES
        .binary_search_by(|s| (s.0, s.1).cmp(&(hi, lo)))
        .ok()
        .and_then(|i| t::TLS_SUITES.get(i))
        .map(|s| TlsSuite {
            id: (s.0, s.1),
            name: s.2,
            recommended: s.3,
        })
}

/// Every TLS cipher suite of the registry.
pub fn tls_suites() -> impl Iterator<Item = TlsSuite> {
    t::TLS_SUITES.iter().map(|s| TlsSuite {
        id: (s.0, s.1),
        name: s.2,
        recommended: s.3,
    })
}

/// The registered TLS group with a name (matched without case), as its
/// number, registered name and "Recommended" column.
#[must_use]
pub fn tls_group(name: &str) -> Option<(u16, &'static str, char)> {
    static BY_NAME: LazyLock<HashMap<String, usize>> =
        LazyLock::new(|| places_of(t::TLS_GROUPS.iter().map(|g| [g.1, group_base_name(g.1)])));
    let place = BY_NAME.get(&name.to_ascii_lowercase())?;
    t::TLS_GROUPS.get(*place).copied()
}

/// Where each name of a table stands first, in small letters. An entry has two
/// names, which can be the same.
fn places_of(names: impl Iterator<Item = [&'static str; 2]>) -> HashMap<String, usize> {
    let mut places = HashMap::new();
    for (place, both) in names.enumerate() {
        for name in both {
            places.entry(name.to_ascii_lowercase()).or_insert(place);
        }
    }
    places
}

/// A group name without a trailing note such as ` (OBSOLETE)`.
fn group_base_name(name: &str) -> &str {
    name.split(" (").next().unwrap_or(name)
}

/// Every TLS group of the registry.
pub fn tls_groups() -> impl Iterator<Item = (u16, &'static str, char)> {
    t::TLS_GROUPS.iter().copied()
}

/// The registered TLS signature scheme with a name.
#[must_use]
pub fn tls_signature_scheme(name: &str) -> Option<(u16, &'static str)> {
    t::TLS_SIGNATURE_SCHEMES
        .iter()
        .find(|s| s.1.eq_ignore_ascii_case(name))
        .copied()
}

/// Every TLS signature scheme of the registry: its number and its name.
pub fn tls_signature_schemes() -> impl Iterator<Item = (u16, &'static str)> {
    t::TLS_SIGNATURE_SCHEMES.iter().copied()
}

/// A JOSE algorithm of the registry: where it is used (`alg`, `enc`) and its
/// description.
#[must_use]
pub fn jose_algorithm(name: &str) -> Option<(&'static str, &'static str)> {
    t::JOSE_ALGORITHMS
        .iter()
        .find(|a| a.0 == name)
        .map(|a| (a.1, a.2))
}

/// Whether a name is a registered JOSE key type (`kty`).
#[must_use]
pub fn jose_key_type(name: &str) -> bool {
    t::JOSE_KEY_TYPES.contains(&name)
}

/// Whether a name is a registered JOSE elliptic curve (`crv`).
#[must_use]
pub fn jose_curve(name: &str) -> bool {
    t::JOSE_CURVES.contains(&name)
}

/// Every JOSE algorithm name of the registry.
pub fn jose_algorithms() -> impl Iterator<Item = &'static str> {
    t::JOSE_ALGORITHMS.iter().map(|a| a.0)
}

/// Whether a name is a registered SSH key exchange method, and the
/// registry's "OK to Implement" column for it.
#[must_use]
pub fn ssh_kex(name: &str) -> Option<&'static str> {
    t::SSH_KEX.iter().find(|k| k.0 == name).map(|k| k.1)
}

/// Every SSH key exchange method of the registry.
pub fn ssh_kex_names() -> impl Iterator<Item = &'static str> {
    t::SSH_KEX.iter().map(|k| k.0)
}

/// Every SSH encryption algorithm of the registry.
pub fn ssh_encryption_names() -> impl Iterator<Item = &'static str> {
    t::SSH_ENCRYPTION.iter().copied()
}

/// Every SSH MAC algorithm of the registry.
pub fn ssh_mac_names() -> impl Iterator<Item = &'static str> {
    t::SSH_MAC.iter().copied()
}

/// Every SSH public key algorithm of the registry.
pub fn ssh_public_key_names() -> impl Iterator<Item = &'static str> {
    t::SSH_PUBLIC_KEY.iter().copied()
}

/// The four IKEv2 transform types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IkeTransformType {
    /// Encryption (ENCR)
    Encr,
    /// Pseudorandom function (PRF)
    Prf,
    /// Integrity (INTEG)
    Integ,
    /// Key exchange (KE)
    Ke,
}

/// The name and status of an IKEv2 transform number.
#[must_use]
pub fn ikev2(kind: IkeTransformType, number: u16) -> Option<(&'static str, &'static str)> {
    let table = match kind {
        IkeTransformType::Encr => t::IKEV2_ENCR,
        IkeTransformType::Prf => t::IKEV2_PRF,
        IkeTransformType::Integ => t::IKEV2_INTEG,
        IkeTransformType::Ke => t::IKEV2_KE,
    };
    table
        .binary_search_by(|e| e.0.cmp(&number))
        .ok()
        .and_then(|i| table.get(i))
        .map(|e| (e.1, e.2))
}

/// The registered name of an OpenPGP public-key algorithm.
#[must_use]
pub fn openpgp_public_key(id: u8) -> Option<&'static str> {
    by_number(t::OPENPGP_PUBLIC_KEY, id)
}

/// The registered name of an OpenPGP symmetric-key algorithm.
#[must_use]
pub fn openpgp_symmetric(id: u8) -> Option<&'static str> {
    by_number(t::OPENPGP_SYMMETRIC, id)
}

/// The registered name of an OpenPGP hash algorithm.
#[must_use]
pub fn openpgp_hash(id: u8) -> Option<&'static str> {
    by_number(t::OPENPGP_HASH, id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_gives_the_first_entry_that_has_it() {
        for group in t::TLS_GROUPS {
            for name in [group.1, group_base_name(group.1)] {
                let first = t::TLS_GROUPS.iter().find(|g| {
                    g.1.eq_ignore_ascii_case(name)
                        || group_base_name(g.1).eq_ignore_ascii_case(name)
                });
                assert_eq!(tls_group(&name.to_ascii_uppercase()), first.copied());
            }
        }
        for suite in t::TLS_SUITES {
            let first = t::TLS_SUITES
                .iter()
                .find(|s| s.2.eq_ignore_ascii_case(suite.2));
            let found = tls_suite_by_name(&suite.2.to_ascii_lowercase()).map(|s| s.id);
            assert_eq!(found, first.map(|s| (s.0, s.1)));
        }
        assert!(tls_group("").is_none() && tls_suite_by_name("x").is_none());
    }

    #[test]
    fn numbered_tables_are_sorted_for_binary_search() {
        fn sorted<N: Copy + Ord + std::fmt::Debug>(table: &[(N, &str)]) {
            for pair in table.windows(2) {
                assert!(
                    pair[0].0 < pair[1].0,
                    "{:?} then {:?}",
                    pair[0].0,
                    pair[1].0
                );
            }
        }
        sorted(t::LMS);
        sorted(t::LMOTS);
        sorted(t::XMSS);
        sorted(t::XMSSMT);
        sorted(t::TLS_SIGNATURE_SCHEMES);
        sorted(t::OPENPGP_PUBLIC_KEY);
        sorted(t::OPENPGP_SYMMETRIC);
        sorted(t::OPENPGP_HASH);
        for pair in t::TLS_SUITES.windows(2) {
            assert!((pair[0].0, pair[0].1) < (pair[1].0, pair[1].1));
        }
        for table in [t::IKEV2_ENCR, t::IKEV2_PRF, t::IKEV2_INTEG, t::IKEV2_KE] {
            for pair in table.windows(2) {
                assert!(pair[0].0 < pair[1].0);
            }
        }
    }

    #[test]
    fn hash_based_signature_typecodes() {
        assert_eq!(lms(0x05), Some("LMS_SHA256_M32_H5"));
        assert_eq!(lms(0x06), Some("LMS_SHA256_M32_H10"));
        assert_eq!(lms(0x0a), Some("LMS_SHA256_M24_H5"));
        assert_eq!(lms(0x0f), Some("LMS_SHAKE_M32_H5"));
        assert_eq!(lms(0x18), Some("LMS_SHAKE_M24_H25"));
        assert_eq!(lms(0x04), None);
        assert_eq!(lms(0x19), None);
        assert_eq!(lmots(0x04), Some("LMOTS_SHA256_N32_W8"));
        assert_eq!(lmots(0x08), Some("LMOTS_SHA256_N24_W8"));
        assert_eq!(lmots(0x10), Some("LMOTS_SHAKE_N24_W8"));
        assert_eq!(lmots(0), None);
        assert_eq!(xmss(1), Some("XMSS-SHA2_10_256"));
        assert!(xmssmt(1).is_some_and(|n| n.starts_with("XMSSMT-")));
    }

    #[test]
    fn tls_registry_lookups() {
        let s = tls_suite_by_name("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384").unwrap();
        assert_eq!(s.id, (0xC0, 0x30));
        assert_eq!(s.recommended, 'Y');
        assert_eq!(
            tls_suite_by_id(0x13, 0x01).unwrap().name,
            "TLS_AES_128_GCM_SHA256"
        );
        assert_eq!(
            tls_suite_by_id(0x00, 0x05).unwrap().name,
            "TLS_RSA_WITH_RC4_128_SHA"
        );
        assert!(tls_suite_by_name("TLS_NOT_A_SUITE").is_none());
        assert_eq!(tls_group("x25519").unwrap().0, 29);
        assert_eq!(tls_group("secp256r1").unwrap().0, 23);
        assert_eq!(tls_group("X25519MLKEM768").unwrap().0, 4588);
        assert_eq!(tls_group("x25519mlkem768").unwrap().1, "X25519MLKEM768");
        assert_eq!(tls_group("X25519Kyber768Draft00").unwrap().0, 25497);
        assert!(tls_signature_scheme("rsa_pkcs1_sha1").is_some());
        assert!(tls_signature_scheme("ecdsa_secp256r1_sha256").is_some());
    }

    #[test]
    fn other_registries() {
        assert_eq!(jose_algorithm("RS256").unwrap().0, "alg");
        assert_eq!(jose_algorithm("A256GCM").unwrap().0, "enc");
        assert!(jose_algorithm("RSA-OAEP").is_some());
        assert!(jose_algorithm("ECDH-ES").is_some());
        assert!(jose_algorithm("rs256").is_none());
        assert_eq!(ssh_kex("diffie-hellman-group1-sha1"), Some("SHOULD NOT"));
        assert!(ssh_kex("mlkem768x25519-sha256").is_some());
        assert!(ssh_kex("sntrup761x25519-sha512").is_some());
        assert_eq!(
            ikev2(IkeTransformType::Ke, 14).unwrap().0,
            "2048-bit MODP Group"
        );
        assert!(ikev2(IkeTransformType::Encr, 12)
            .unwrap()
            .0
            .contains("AES_CBC"));
        assert_eq!(openpgp_public_key(1), Some("RSA (Encrypt or Sign)"));
        assert_eq!(openpgp_public_key(18), Some("ECDH public key algorithm"));
        assert_eq!(openpgp_public_key(27), Some("Ed25519"));
        assert_eq!(openpgp_public_key(35), Some("ML-KEM-768+X25519"));
        assert_eq!(openpgp_symmetric(9), Some("AES with 256-bit key"));
        assert_eq!(openpgp_hash(2), Some("SHA-1"));
        assert_eq!(openpgp_public_key(99), None);
    }
}
