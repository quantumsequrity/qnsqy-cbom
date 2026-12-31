//! Security levels of algorithms.
//!
//! Two numbers go into a CBOM for an algorithm:
//!
//! - `classicalSecurityLevel`: the security strength in bits against a
//!   classical attacker.
//! - `nistQuantumSecurityLevel`: the NIST post-quantum security category,
//!   where 0 means that no category is met.
//!
//! Both come from published tables. Where no table gives a value, this file
//! returns `None` and the field is left out of the CBOM. It never estimates.
//!
//! Sources:
//!
//! - NIST SP 800-57 Part 1 Rev. 5, Table 2 (comparable security strengths of
//!   symmetric, finite-field, integer-factoring and elliptic-curve
//!   algorithms) and Table 3 (hash functions, collision resistance).
//! - RFC 7693, section 4, the column "Collision Security": BLAKE2b with 512
//!   bits 2**256, BLAKE2s with 256 bits 2**128.
//! - V. Rijmen and P. Barreto, "The Whirlpool Hash Function": a collision of
//!   n bits of its output takes "of the order of 2^(n/2) executions", of all
//!   512 bits 2**256.
//! - NIST SP 800-131A Rev. 2, section 2: SKIPJACK 80 bits.
//! - FIPS 186-5 on EdDSA (Ed25519 about 128 bits, Ed448 about 224 bits).
//! - FIPS 203, 204 and 205 (the security category of each parameter set).
//! - NIST, Post-Quantum Cryptography call for proposals, section 4.A.5: the
//!   five categories are defined by key search on AES-128, AES-192 and
//!   AES-256 (1, 3, 5) and collision search on SHA-256 and SHA-384 (2, 4).
//! - NIST IR 8547 (October 2026), Table 6 (AES) and Table 8, the column
//!   "Collision Security Category" (hash functions; its "<1" is 0 here).
//!
//! SHAKE128 and SHAKE256 get no figure: by FIPS 202, Table 4, a collision of
//! an output of d bits takes min(d/2, 128) and min(d/2, 256) bits of work, and
//! the length of the output is not a part of the algorithm that is read.
//!
//! Stateful hash-based signatures (LMS, HSS, XMSS) get no figure: NIST
//! SP 800-208 assigns them no category. NIST IR 8547 (October 2026), Table 3,
//! gives them 3 with SHA-256/192 and SHAKE256/192 and 5 with SHA-256 and
//! SHAKE256. This file does not take that over yet.

use super::modp;
use crate::model::{AlgorithmSpec, Curve, Family, HashAlg};

/// The classical strength, in bits, of a modulus of `bits` for RSA, DSA and
/// finite-field Diffie-Hellman (SP 800-57 Part 1, Table 2). A size between
/// two rows of the table gets the strength of the row below it. `None` below
/// 1024 bits: the table has no row.
#[must_use]
pub fn modulus_strength(bits: u32) -> Option<u32> {
    match bits {
        0..=1023 => None,
        1024..=2047 => Some(80),
        2048..=3071 => Some(112),
        3072..=7679 => Some(128),
        7680..=15359 => Some(192),
        _ => Some(256),
    }
}

/// The classical strength, in bits, of an elliptic curve.
#[must_use]
pub fn curve_strength(curve: Curve) -> Option<u32> {
    match curve {
        // FIPS 186-5: about 128 and about 224 bits.
        Curve::Curve25519 | Curve::Ed25519 => Some(128),
        Curve::Curve448 | Curve::Ed448 => Some(224),
        // SP 800-57 Part 1, Table 2, by the size of the curve's order.
        other => order_strength(other.field_bits()),
    }
}

/// The classical strength of a curve by the size of its order (SP 800-57
/// Part 1, Table 2). `None` below 160 bits: the table has no row.
fn order_strength(bits: u32) -> Option<u32> {
    match bits {
        0..=159 => None,
        160..=223 => Some(80),
        224..=255 => Some(112),
        256..=383 => Some(128),
        384..=511 => Some(192),
        _ => Some(256),
    }
}

/// The size in bits of a curve that this tool holds only by its name: the
/// number in the names of SEC 2, ANSI X9.62 and Brainpool is the size of
/// the field (`secp160r1`, `sect163k1`, `prime192v2`, `c2pnb163v1`,
/// `brainpoolP192r1`). The names of WTLS and of the two groups of IKE over
/// binary fields hold a number of their own and no size: those curves have it
/// from a table. `None` for any other name.
#[must_use]
pub fn named_curve_bits(name: &str) -> Option<u32> {
    let lower = name.trim().to_ascii_lowercase();
    if let Some(number) = lower.strip_prefix("wap-wsg-idm-ecid-wtls") {
        return wtls_curve_bits(number);
    }
    // RFC 2409, sections 6.3 and 6.4.
    match lower.as_str() {
        "oakley group 3" => return Some(155),
        "oakley group 4" => return Some(185),
        _ => {}
    }
    let rest = [
        "secp",
        "sect",
        "prime",
        "brainpoolp",
        "c2pnb",
        "c2tnb",
        "c2onb",
    ]
    .iter()
    .find_map(|prefix| lower.strip_prefix(prefix))?;
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    digits
        .parse::<u32>()
        .ok()
        .filter(|bits| (100..=600).contains(bits))
}

/// The size of the field of a curve of WTLS by its number (WAP-261-WTLS, as
/// the curves of OpenSSL, `crypto/ec/ec_curve.c`, and the list of curves that
/// CycloneDX recommends, `std-curves`, both give it). There is no curve 2.
fn wtls_curve_bits(number: &str) -> Option<u32> {
    match number {
        "1" | "4" => Some(113),
        "3" | "5" => Some(163),
        "6" | "8" => Some(112),
        "7" | "9" => Some(160),
        "10" | "11" => Some(233),
        "12" => Some(224),
        _ => None,
    }
}

/// The size in bits of a key of an algorithm: the one that was read, else
/// that of its curve, whether this tool knows the curve or holds it only by
/// its name. `None` where neither was read, or the size of the curve is not
/// known (a curve by its object identifier alone).
#[must_use]
pub fn key_size(spec: &AlgorithmSpec) -> Option<u32> {
    spec.key_bits
        .or_else(|| spec.curve.map(Curve::field_bits))
        .or_else(|| match spec.family {
            Family::Ec | Family::Ecdsa | Family::Ecdh | Family::Ecies => {
                named_curve_bits(spec.parameter_set.as_deref()?)
            }
            _ => None,
        })
}

/// The collision-resistance strength of a hash function in bits (half its
/// output length), for the functions SP 800-57 lists and for those whose own
/// document states it (BLAKE2, Whirlpool). `None` for MD2, MD4, MD5, SHA-1
/// and GOST R 34.11-94, whose collision resistance is broken, and for
/// functions that no source read here gives a number for (RIPEMD, SM3, GOST R
/// 34.11-2012). `None` for SHAKE128 and SHAKE256 too: their strength goes by
/// the length of the output, which is not known here.
#[must_use]
pub fn hash_strength(hash: HashAlg) -> Option<u32> {
    match hash {
        HashAlg::Sha224 | HashAlg::Sha512_224 | HashAlg::Sha3_224 => Some(112),
        HashAlg::Sha256 | HashAlg::Sha512_256 | HashAlg::Sha3_256 => Some(128),
        HashAlg::Sha384 | HashAlg::Sha3_384 => Some(192),
        HashAlg::Sha512 | HashAlg::Sha3_512 => Some(256),
        HashAlg::Blake2s256 => Some(128),
        HashAlg::Blake2b512 | HashAlg::Whirlpool => Some(256),
        HashAlg::Shake128
        | HashAlg::Shake256
        | HashAlg::Md2
        | HashAlg::Md4
        | HashAlg::Md5
        | HashAlg::Sha1
        | HashAlg::Ripemd128
        | HashAlg::Ripemd160
        | HashAlg::Ripemd256
        | HashAlg::Ripemd320
        | HashAlg::Sm3
        | HashAlg::Gost3411
        | HashAlg::Gost3411_94
        | HashAlg::Gost3411_2012 => None,
    }
}

fn pq_strength(set: &str) -> Option<u32> {
    match set.trim_start_matches("Hash") {
        "ML-KEM-512" | "ML-DSA-44" => Some(128),
        "ML-KEM-768" | "ML-DSA-65" => Some(192),
        "ML-KEM-1024" | "ML-DSA-87" => Some(256),
        other => {
            let rest = other
                .strip_prefix("SLH-DSA-SHA2-")
                .or_else(|| other.strip_prefix("SLH-DSA-SHAKE-"))?;
            match rest.get(..3)? {
                "128" => Some(128),
                "192" => Some(192),
                "256" => Some(256),
                _ => None,
            }
        }
    }
}

fn pq_category(set: &str) -> Option<u8> {
    match set.trim_start_matches("Hash") {
        "ML-KEM-512" => Some(1),
        "ML-DSA-44" => Some(2),
        "ML-KEM-768" | "ML-DSA-65" => Some(3),
        "ML-KEM-1024" | "ML-DSA-87" => Some(5),
        other => {
            let rest = other
                .strip_prefix("SLH-DSA-SHA2-")
                .or_else(|| other.strip_prefix("SLH-DSA-SHAKE-"))?;
            match rest.get(..3)? {
                "128" => Some(1),
                "192" => Some(3),
                "256" => Some(5),
                _ => None,
            }
        }
    }
}

/// The property with the size of q, the order of the subgroup, for parameters
/// of a finite field that state it.
pub const SUBGROUP_BITS: &str = "subgroup.sizeBits";

/// The classical strength of an algorithm over a finite field whose two sizes
/// were read: the modulus p and the order q of the subgroup. The weaker of
/// the two decides (SP 800-57 Part 1 Rev. 5, section 5.6.1.1, Table 2: L and
/// N of the column for finite fields). The groups of RFC 5114 have none, as in
/// [`classical_bits`].
#[must_use]
pub fn in_a_subgroup(spec: &AlgorithmSpec, order_bits: u32) -> Option<u32> {
    let set = spec.parameter_set.as_deref();
    if set.is_some_and(modp::has_a_small_subgroup) {
        return None;
    }
    let modulus = modulus_strength(spec.key_bits?)?;
    Some(modulus.min(order_strength(order_bits)?))
}

/// The classical security strength of an algorithm in bits, when a published
/// table gives one for what the file stated.
#[must_use]
pub fn classical_bits(spec: &AlgorithmSpec) -> Option<u32> {
    match spec.family {
        Family::Rsa => modulus_strength(spec.key_bits?),
        // For the finite-field algorithms the strength rests on two sizes:
        // the modulus and the subgroup (SP 800-57 Part 1 Rev. 5, section
        // 5.6.1.1, Table 2, whose rows for the modulus are those of RSA).
        // The modulus alone decides for a named safe-prime group, whose
        // subgroup is as large as it can be.
        Family::Dh
            if spec
                .parameter_set
                .as_deref()
                .is_some_and(|set| set.starts_with("ffdhe") || modp::is_safe(set)) =>
        {
            modulus_strength(spec.key_bits?)
        }
        Family::Dh
            if spec
                .parameter_set
                .as_deref()
                .is_some_and(modp::has_a_small_subgroup) =>
        {
            None
        }
        // Of any other modulus the subgroup was not read. The table is one of
        // "estimated, comparable, maximum-security strengths": the row of the
        // modulus holds with the subgroup that the table puts beside it, 160
        // bits for 1024, 224 for 2048 and 256 for 3072. A larger modulus
        // gets no more than the 128 bits of a subgroup of 256 bits. ElGamal
        // rests on the same problem as Diffie-Hellman.
        Family::Dsa | Family::Dh | Family::ElGamal => {
            modulus_strength(spec.key_bits?).map(|bits| bits.min(128))
        }
        Family::Ec
        | Family::Ecdsa
        | Family::Ecdh
        | Family::EdDsa
        | Family::Xdh
        | Family::Ecies
        | Family::Sm2 => match spec.curve {
            Some(curve) => curve_strength(curve),
            // A curve held only by its name, or the size alone (`EC 256
            // bits`): column 5 of the table goes by the size of the order.
            None => match spec.parameter_set.as_deref() {
                Some(name) => order_strength(named_curve_bits(name)?),
                None => order_strength(spec.key_bits?),
            },
        },
        Family::MlKem | Family::MlDsa | Family::SlhDsa => {
            pq_strength(spec.parameter_set.as_deref()?)
        }
        Family::Aes | Family::Camellia | Family::Aria | Family::Twofish | Family::Serpent => {
            match spec.key_bits? {
                128 => Some(128),
                192 => Some(192),
                256 => Some(256),
                _ => None,
            }
        }
        Family::ChaCha20 => Some(256),
        Family::Skipjack => Some(80),
        // SP 800-57 Part 1, Table 2: three-key Triple DES 112 bits, two-key
        // Triple DES 80 bits.
        Family::TripleDes => match spec.key_bits? {
            168 => Some(112),
            112 => Some(80),
            _ => None,
        },
        Family::Sha2 | Family::Sha3 | Family::Shake | Family::Blake2 | Family::Whirlpool => {
            hash_of(spec).and_then(hash_strength)
        }
        _ => None,
    }
}

/// The NIST post-quantum security category of an algorithm: 1 to 5, or 0
/// when no category is met. `None` when NIST defines no category for it.
#[must_use]
pub fn nist_quantum_level(spec: &AlgorithmSpec) -> Option<u8> {
    use crate::model::Class;
    match spec.family {
        Family::MlKem | Family::MlDsa | Family::SlhDsa => {
            pq_category(spec.parameter_set.as_deref()?)
        }
        Family::Aes => match spec.key_bits? {
            128 => Some(1),
            192 => Some(3),
            256 => Some(5),
            _ => None,
        },
        Family::Sha1 | Family::Sha2 | Family::Sha3 | Family::Shake => hash_category(hash_of(spec)?),
        Family::Hybrid => {
            let label = spec
                .label
                .as_deref()?
                .to_ascii_lowercase()
                .replace(['-', '_'], "");
            if label.contains("mlkem1024") {
                Some(5)
            } else if label.contains("mlkem768") {
                Some(3)
            } else if label.contains("mlkem512") {
                Some(1)
            } else {
                None
            }
        }
        // Broken by Shor's algorithm: no category is met.
        _ if spec.family.class() == Class::ClassicalPublicKey => Some(0),
        // Below the first category even against a classical attacker.
        Family::Des
        | Family::TripleDes
        | Family::Rc2
        | Family::Rc4
        | Family::ZipCrypto
        | Family::Skipjack
        | Family::Md2
        | Family::Md4
        | Family::Md5 => Some(0),
        _ => None,
    }
}

/// The category of a hash function by the work that a collision takes: NIST
/// IR 8547, Table 8. Its rows for the two SHAKE functions hold only where the
/// output is long enough, which is not known here: they get none.
fn hash_category(hash: HashAlg) -> Option<u8> {
    match hash {
        HashAlg::Sha1 | HashAlg::Sha224 | HashAlg::Sha512_224 | HashAlg::Sha3_224 => Some(0),
        HashAlg::Sha256 | HashAlg::Sha512_256 | HashAlg::Sha3_256 => Some(2),
        HashAlg::Sha384 | HashAlg::Sha3_384 => Some(4),
        HashAlg::Sha512 | HashAlg::Sha3_512 => Some(5),
        _ => None,
    }
}

/// The hash function a hash-family spec stands for.
#[must_use]
pub fn hash_of(spec: &AlgorithmSpec) -> Option<HashAlg> {
    // Their one size stands in no field.
    match spec.family {
        Family::Whirlpool => return Some(HashAlg::Whirlpool),
        Family::Sha1 => return Some(HashAlg::Sha1),
        // The year tells the two functions of GOST R 34.11 apart.
        Family::Gost3411 => {
            let set = spec.parameter_set.as_deref()?;
            return [HashAlg::Gost3411_94, HashAlg::Gost3411_2012]
                .into_iter()
                .find(|hash| hash.name() == set);
        }
        _ => {}
    }
    let bits = spec.key_bits?;
    match (spec.family, bits, spec.parameter_set.as_deref()) {
        (Family::Sha2, 224, Some("SHA-512/224")) => Some(HashAlg::Sha512_224),
        (Family::Sha2, 256, Some("SHA-512/256")) => Some(HashAlg::Sha512_256),
        (Family::Sha2, 224, _) => Some(HashAlg::Sha224),
        (Family::Sha2, 256, _) => Some(HashAlg::Sha256),
        (Family::Sha2, 384, _) => Some(HashAlg::Sha384),
        (Family::Sha2, 512, _) => Some(HashAlg::Sha512),
        (Family::Sha3, 224, _) => Some(HashAlg::Sha3_224),
        (Family::Sha3, 256, _) => Some(HashAlg::Sha3_256),
        (Family::Sha3, 384, _) => Some(HashAlg::Sha3_384),
        (Family::Sha3, 512, _) => Some(HashAlg::Sha3_512),
        (Family::Shake, 128, _) => Some(HashAlg::Shake128),
        (Family::Shake, 256, _) => Some(HashAlg::Shake256),
        (Family::Blake2, 512, Some("BLAKE2b-512")) => Some(HashAlg::Blake2b512),
        (Family::Blake2, 256, Some("BLAKE2s-256")) => Some(HashAlg::Blake2s256),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Mode;

    fn rsa(bits: u32) -> AlgorithmSpec {
        AlgorithmSpec::new(Family::Rsa).bits(bits)
    }

    #[test]
    fn modulus_rows_of_sp_800_57() {
        assert_eq!(classical_bits(&rsa(512)), None);
        assert_eq!(classical_bits(&rsa(1024)), Some(80));
        assert_eq!(classical_bits(&rsa(2048)), Some(112));
        assert_eq!(classical_bits(&rsa(3072)), Some(128));
        assert_eq!(classical_bits(&rsa(4096)), Some(128));
        assert_eq!(classical_bits(&rsa(7680)), Some(192));
        assert_eq!(classical_bits(&rsa(15360)), Some(256));
        assert_eq!(classical_bits(&AlgorithmSpec::new(Family::Rsa)), None);
        // The other algorithms on a modulus have the rows of RSA, and no
        // more than 128 bits where the subgroup was not read. The table
        // starts at 1024 bits.
        let named = AlgorithmSpec::new(Family::Dh).set("ffdhe8192").bits(8192);
        assert_eq!(classical_bits(&named), Some(192));
        // Both sizes read: the weaker of the two decides.
        for (modulus, order, bits) in [
            (1024, 160, Some(80)),
            (2048, 160, Some(80)),
            (2048, 224, Some(112)),
            (2048, 256, Some(112)),
            (3072, 256, Some(128)),
            (15360, 256, Some(128)),
            (2048, 128, None),
            (512, 160, None),
        ] {
            let spec = AlgorithmSpec::new(Family::Dsa).bits(modulus);
            assert_eq!(in_a_subgroup(&spec, order), bits, "{modulus}, {order}");
        }
        for family in [Family::Dh, Family::Dsa, Family::ElGamal] {
            for (bits, strength) in [
                (512, None),
                (1023, None),
                (1024, Some(80)),
                (1536, Some(80)),
                (2048, Some(112)),
                (3072, Some(128)),
                (4096, Some(128)),
                (8192, Some(128)),
                (15360, Some(128)),
            ] {
                let spec = AlgorithmSpec::new(family).bits(bits);
                assert_eq!(classical_bits(&spec), strength, "{}", spec.name());
            }
            assert_eq!(classical_bits(&AlgorithmSpec::new(family)), None);
        }
    }

    /// SP 800-131A Rev. 2 gives Skipjack 80 bits. For the others no source
    /// was found, or they are broken: the strength stays empty.
    #[test]
    fn an_old_cipher_has_a_strength_only_where_a_source_gives_it() {
        let skipjack = AlgorithmSpec::new(Family::Skipjack);
        assert_eq!(classical_bits(&skipjack), Some(80));
        for family in [
            Family::Rc5,
            Family::Rc6,
            Family::Cast6,
            Family::DesX,
            Family::A51,
            Family::A52,
            Family::Cmea,
            Family::Magma,
            Family::Kuznyechik,
            Family::SipHash,
        ] {
            let spec = AlgorithmSpec::new(family);
            assert_eq!(classical_bits(&spec), None, "{}", spec.name());
        }
    }

    #[test]
    fn curves_held_only_by_name_have_the_size_in_their_name() {
        for (name, bits) in [
            ("secp160r1", 160),
            ("sect163k1", 163),
            ("prime192v2", 192),
            ("brainpoolP160r1", 160),
            ("brainpoolP192t1", 192),
            ("c2pnb163v1", 163),
            ("secp112r1", 112),
            ("secp224k1", 224),
            ("sect571r1", 571),
            ("wap-wsg-idm-ecid-wtls1", 113),
            ("wap-wsg-idm-ecid-wtls7", 160),
            ("wap-wsg-idm-ecid-wtls12", 224),
            ("Oakley Group 3", 155),
            ("Oakley Group 4", 185),
        ] {
            assert_eq!(named_curve_bits(name), Some(bits), "{name}");
        }
        for name in [
            "FRP256v1",
            "wap-wsg-idm-ecid-wtls2",
            "wap-wsg-idm-ecid-wtls13",
            "wap-wsg-idm-ecid-wtls",
            "Oakley Group 14",
            "Oakley Group",
            "prime-field",
            "x25519",
            "ffdhe2048",
            "secp",
            "",
        ] {
            assert_eq!(named_curve_bits(name), None, "{name}");
        }
        let named = |name: &str| AlgorithmSpec::new(Family::Ecdsa).set(name.to_string());
        assert_eq!(classical_bits(&named("secp160r1")), Some(80));
        assert_eq!(classical_bits(&named("secp112r1")), None);
        assert_eq!(classical_bits(&named("secp224k1")), Some(112));
        assert_eq!(classical_bits(&named("FRP256v1")), None);
    }

    /// Every curve of the table of identifiers has a size, and the size of its
    /// field never puts it into a better row than the size of its order. The
    /// orders are the ones that `openssl ecparam -text` prints.
    #[test]
    fn every_curve_of_the_table_has_a_size_and_no_better_strength_than_its_order() {
        use crate::knowledge::oids::{every, Meaning};
        let mut seen = 0;
        for (oid, meaning) in every() {
            let Meaning::CurveNamed(name) = meaning else {
                continue;
            };
            let spec = AlgorithmSpec::new(Family::Ec).set(name);
            // The type of a field, which is no curve.
            assert_eq!(key_size(&spec).is_none(), name == "prime-field", "{oid}");
            seen += 1;
        }
        assert!(seen > 60, "{seen}");
        for (name, field, order) in [
            ("secp112r2", 112, 110),
            ("secp160k1", 160, 161),
            ("secp224k1", 224, 225),
            ("sect233k1", 233, 232),
            ("sect239k1", 239, 238),
            ("sect283k1", 283, 281),
            ("sect409k1", 409, 407),
            ("sect571k1", 571, 570),
            ("c2pnb176v1", 176, 161),
            ("c2pnb208w1", 208, 193),
            ("c2tnb239v3", 239, 236),
            ("c2pnb272w1", 272, 257),
            ("c2pnb304w1", 304, 289),
            ("c2tnb359v1", 359, 353),
            ("c2pnb368w1", 368, 353),
            ("c2tnb431r1", 431, 418),
            ("wap-wsg-idm-ecid-wtls1", 113, 112),
            ("wap-wsg-idm-ecid-wtls8", 112, 113),
            ("wap-wsg-idm-ecid-wtls9", 160, 161),
            ("wap-wsg-idm-ecid-wtls10", 233, 232),
            ("brainpoolP320t1", 320, 320),
        ] {
            assert_eq!(named_curve_bits(name), Some(field), "{name}");
            assert_eq!(order_strength(field), order_strength(order), "{name}");
        }
    }

    #[test]
    fn the_size_of_a_key_is_the_one_read_or_that_of_its_curve() {
        let ec = |set: &str| AlgorithmSpec::new(Family::Ec).set(set);
        assert_eq!(key_size(&ec("brainpoolP320r1")), Some(320));
        assert_eq!(
            key_size(&AlgorithmSpec::new(Family::Ec).on(Curve::P521)),
            Some(521)
        );
        assert_eq!(
            key_size(&AlgorithmSpec::new(Family::Rsa).bits(2048)),
            Some(2048)
        );
        for none in [
            AlgorithmSpec::new(Family::Ec),
            ec("curve OID 1.2.3.4.5"),
            ec("explicit curve parameters"),
            ec("secp"),
            AlgorithmSpec::new(Family::Dh).set("secp160r1"),
            AlgorithmSpec::new(Family::MlKem).set("ML-KEM-768"),
        ] {
            assert_eq!(key_size(&none), None, "{}", none.name());
        }
    }

    #[test]
    fn curve_rows() {
        let ec = |c| AlgorithmSpec::new(Family::Ecdsa).on(c);
        assert_eq!(classical_bits(&ec(Curve::P192)), Some(80));
        assert_eq!(classical_bits(&ec(Curve::P224)), Some(112));
        assert_eq!(classical_bits(&ec(Curve::P256)), Some(128));
        assert_eq!(classical_bits(&ec(Curve::Secp256k1)), Some(128));
        assert_eq!(classical_bits(&ec(Curve::P384)), Some(192));
        assert_eq!(classical_bits(&ec(Curve::P521)), Some(256));
        assert_eq!(classical_bits(&ec(Curve::BrainpoolP512r1)), Some(256));
        assert_eq!(
            classical_bits(&AlgorithmSpec::new(Family::EdDsa).on(Curve::Ed25519)),
            Some(128)
        );
        assert_eq!(
            classical_bits(&AlgorithmSpec::new(Family::Xdh).on(Curve::Curve448)),
            Some(224)
        );
        assert_eq!(classical_bits(&AlgorithmSpec::new(Family::Ecdsa)), None);
    }

    #[test]
    fn every_classical_public_key_algorithm_meets_no_quantum_category() {
        for spec in [
            rsa(4096),
            AlgorithmSpec::new(Family::Ecdsa).on(Curve::P521),
            AlgorithmSpec::new(Family::EdDsa).on(Curve::Ed448),
            AlgorithmSpec::new(Family::Xdh).on(Curve::Curve25519),
            AlgorithmSpec::new(Family::Dh).bits(8192),
            AlgorithmSpec::new(Family::Dsa),
            AlgorithmSpec::new(Family::ElGamal),
            AlgorithmSpec::new(Family::Ec),
        ] {
            assert_eq!(nist_quantum_level(&spec), Some(0), "{}", spec.name());
        }
    }

    #[test]
    fn post_quantum_categories_from_the_fips_documents() {
        let cases = [
            (Family::MlKem, "ML-KEM-512", 1, 128),
            (Family::MlKem, "ML-KEM-768", 3, 192),
            (Family::MlKem, "ML-KEM-1024", 5, 256),
            (Family::MlDsa, "ML-DSA-44", 2, 128),
            (Family::MlDsa, "ML-DSA-65", 3, 192),
            (Family::MlDsa, "ML-DSA-87", 5, 256),
            (Family::MlDsa, "HashML-DSA-65", 3, 192),
            (Family::SlhDsa, "SLH-DSA-SHA2-128s", 1, 128),
            (Family::SlhDsa, "SLH-DSA-SHAKE-192f", 3, 192),
            (Family::SlhDsa, "SLH-DSA-SHA2-256s", 5, 256),
            (Family::SlhDsa, "HashSLH-DSA-SHAKE-256f", 5, 256),
        ];
        for (family, set, category, bits) in cases {
            let spec = AlgorithmSpec::new(family).set(set);
            assert_eq!(nist_quantum_level(&spec), Some(category), "{set}");
            assert_eq!(classical_bits(&spec), Some(bits), "{set}");
        }
        // A parameter set that is not named gives nothing.
        assert_eq!(nist_quantum_level(&AlgorithmSpec::new(Family::MlKem)), None);
        assert_eq!(
            nist_quantum_level(&AlgorithmSpec::new(Family::SlhDsa).set("SLH-DSA-SHA2-999x")),
            None
        );
    }

    #[test]
    fn stateful_hash_signatures_get_no_figure() {
        for family in [Family::Lms, Family::Xmss] {
            let spec = AlgorithmSpec::new(family).set("LMS_SHA256_M32_H10");
            assert_eq!(nist_quantum_level(&spec), None);
            assert_eq!(classical_bits(&spec), None);
        }
    }

    #[test]
    fn symmetric_and_hash_categories() {
        let aes = |b| AlgorithmSpec::new(Family::Aes).bits(b).mode(Mode::Gcm);
        assert_eq!(nist_quantum_level(&aes(128)), Some(1));
        assert_eq!(nist_quantum_level(&aes(192)), Some(3));
        assert_eq!(nist_quantum_level(&aes(256)), Some(5));
        assert_eq!(classical_bits(&aes(256)), Some(256));
        // NIST IR 8547, Table 8, row by row: the column of collisions.
        for (hash, category) in [
            (HashAlg::Sha1, 0),
            (HashAlg::Sha224, 0),
            (HashAlg::Sha512_224, 0),
            (HashAlg::Sha256, 2),
            (HashAlg::Sha512_256, 2),
            (HashAlg::Sha384, 4),
            (HashAlg::Sha512, 5),
            (HashAlg::Sha3_224, 0),
            (HashAlg::Sha3_256, 2),
            (HashAlg::Sha3_384, 4),
            (HashAlg::Sha3_512, 5),
        ] {
            assert_eq!(
                nist_quantum_level(&hash.spec()),
                Some(category),
                "{}",
                hash.name()
            );
        }
        assert_eq!(nist_quantum_level(&HashAlg::Md5.spec()), Some(0));
        assert_eq!(classical_bits(&HashAlg::Sha1.spec()), None);
        assert_eq!(classical_bits(&HashAlg::Sha256.spec()), Some(128));
        assert_eq!(classical_bits(&HashAlg::Sha512_256.spec()), Some(128));
        // FIPS 202, Table 4: 16 bytes of either function have 64 bits of
        // collision resistance, and the length of the output is not known.
        for hash in [HashAlg::Shake128, HashAlg::Shake256] {
            assert_eq!(classical_bits(&hash.spec()), None, "{}", hash.name());
            assert_eq!(nist_quantum_level(&hash.spec()), None, "{}", hash.name());
        }
        // RFC 7693, section 4, and the page of Whirlpool. No category of NIST.
        for (hash, bits) in [
            (HashAlg::Blake2b512, 256),
            (HashAlg::Blake2s256, 128),
            (HashAlg::Whirlpool, 256),
        ] {
            assert_eq!(classical_bits(&hash.spec()), Some(bits), "{}", hash.name());
            assert_eq!(nist_quantum_level(&hash.spec()), None, "{}", hash.name());
        }
        // No source read here gives a number, or the function is broken.
        for hash in [
            HashAlg::Ripemd160,
            HashAlg::Sm3,
            HashAlg::Gost3411,
            HashAlg::Gost3411_94,
            HashAlg::Gost3411_2012,
            HashAlg::Md5,
        ] {
            assert_eq!(classical_bits(&hash.spec()), None, "{}", hash.name());
        }
        assert_eq!(
            classical_bits(&AlgorithmSpec::new(Family::TripleDes).bits(168)),
            Some(112)
        );
        assert_eq!(
            nist_quantum_level(&AlgorithmSpec::new(Family::TripleDes).bits(168)),
            Some(0)
        );
        // Camellia-256 has a classical strength but NIST defines no category.
        let camellia = AlgorithmSpec::new(Family::Camellia).bits(256);
        assert_eq!(classical_bits(&camellia), Some(256));
        assert_eq!(nist_quantum_level(&camellia), None);
    }

    #[test]
    fn a_hybrid_takes_the_category_of_its_post_quantum_part() {
        let mut spec = AlgorithmSpec::new(Family::Hybrid);
        spec.label = Some("X25519MLKEM768".to_string());
        assert_eq!(nist_quantum_level(&spec), Some(3));
        spec.label = Some("SecP384r1MLKEM1024".to_string());
        assert_eq!(nist_quantum_level(&spec), Some(5));
        spec.label = Some("mlkem768x25519-sha256".to_string());
        assert_eq!(nist_quantum_level(&spec), Some(3));
        spec.label = Some("sntrup761x25519-sha512".to_string());
        assert_eq!(nist_quantum_level(&spec), None);
    }
}
