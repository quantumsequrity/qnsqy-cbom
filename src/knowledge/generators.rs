//! The generators of random numbers that have a name of their own.
//!
//! Sources, read on 22 December 2026: NIST SP 800-90A Rev. 1 (Hash_DRBG,
//! HMAC_DRBG, CTR_DRBG) and the CycloneDX registry in
//! `schemas/cryptography-defs.json` (also Fortuna and Yarrow, with the
//! patterns `CTR_DRBG[-{cipherAlgorithm}][-{keyLength}]` and
//! `Hash_DRBG[-{hashAlgorithm}]`); OpenSSL 3.5, `EVP_RAND(3)`, which writes
//! `CTR-DRBG`; Java Security Standard Algorithm Names (`SHA1PRNG`, `DRBG`);
//! Microsoft, "CNG Algorithm Identifiers" (`DUALECRNG`). `Dual_EC_DRBG` runs
//! on a curve of NIST and with a hash: OpenSSL FIPS 2.0, `fips_drbg_selftest.c`,
//! has it on P-256, P-384 and P-521, each with its hashes.

use super::names;
use crate::model::{AlgorithmSpec, Curve, Family};

/// The generator on a curve, which NIST took out of its standard.
const DUAL_EC: &str = "Dual_EC_DRBG";

/// What sets the parts of the name of a generator apart.
const SEPARATORS: [char; 9] = ['-', '_', ' ', '(', '[', '/', ':', ',', '.'];

/// Every name with the one that this tool writes.
const NAMES: &[(&str, &str)] = &[
    ("CTR_DRBG", "CTR_DRBG"),
    ("CTRDRBG", "CTR_DRBG"),
    ("HASH_DRBG", "Hash_DRBG"),
    ("HASHDRBG", "Hash_DRBG"),
    ("HMAC_DRBG", "HMAC_DRBG"),
    ("HMACDRBG", "HMAC_DRBG"),
    ("DUAL_EC_DRBG", "Dual_EC_DRBG"),
    ("DUALECDRBG", "Dual_EC_DRBG"),
    ("DUALECRNG", "Dual_EC_DRBG"),
    ("FORTUNA", "Fortuna"),
    ("YARROW", "Yarrow"),
    ("SHA1PRNG", "SHA1PRNG"),
    // Which of the three mechanisms the provider takes is a setting.
    ("DRBG", "DRBG"),
];

/// Whether a generator runs on this curve: only `Dual_EC_DRBG` has one, and
/// its standard gave it three.
pub(crate) fn runs_on(spec: &AlgorithmSpec, curve: Curve) -> bool {
    spec.family == Family::Drbg
        && spec.parameter_set.as_deref() == Some(DUAL_EC)
        && matches!(curve, Curve::P256 | Curve::P384 | Curve::P521)
}

/// Reads the name of a generator, also with the hash, the cipher or the curve
/// behind it (`Hash_DRBG-SHA-256`, `CTR_DRBG-AES-256`, `Dual_EC_DRBG-P-256`),
/// set apart by a line, a space, a bracket, a slash, a colon, a comma or a dot.
pub(super) fn parse(name: &str) -> Option<AlgorithmSpec> {
    let written = name.trim().replace(SEPARATORS, "_").to_ascii_uppercase();
    let (known, canonical) = NAMES
        .iter()
        .filter(|(known, _)| {
            written
                .strip_prefix(known)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('_'))
        })
        .max_by_key(|(known, _)| known.len())?;
    let mut spec = AlgorithmSpec::new(Family::Drbg).set(*canonical);
    let rest = name
        .trim()
        .get(known.len()..)?
        .trim_start_matches(SEPARATORS)
        .trim_end_matches([')', ']']);
    if rest.is_empty() {
        return Some(spec);
    }
    // What stands behind the name must say what it is built on.
    spec.curve = names::curve(rest).filter(|curve| runs_on(&spec, *curve));
    match (names::digest(rest), names::parse(rest)) {
        // A curve that the generator does not run on is said, and is not
        // passed over for the hash beside it (`Dual_EC_DRBG-P-224-SHA-256`).
        (Some(_), _) if spec.curve.is_none() && names::curve_text(rest).is_some() => return None,
        (Some(hash), _) => spec.digest = Some(hash),
        (None, _) if spec.curve.is_some() => {}
        (None, Some(on)) if on.family == Family::Aes => spec.key_bits = on.key_bits,
        _ => return None,
    }
    Some(spec)
}

/// `Dual_EC_DRBG` in a name that is not read as a whole
/// (`Dual_EC_DRBG-P-224`, `My Dual_EC_DRBG`): its weakness is kept against
/// the name, whatever stands beside it.
pub(super) fn dual_ec_in(name: &str) -> Option<AlgorithmSpec> {
    let words: Vec<String> = name
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|word| !word.is_empty())
        .map(str::to_ascii_uppercase)
        .collect();
    let whole = words
        .iter()
        .any(|word| matches!(word.as_str(), "DUALECDRBG" | "DUALECRNG"));
    let apart = words
        .windows(3)
        .any(|three| three.iter().eq(["DUAL", "EC", "DRBG"]));
    (whole || apart).then(|| AlgorithmSpec::new(Family::Drbg).set(DUAL_EC))
}

#[cfg(test)]
mod tests {
    use crate::knowledge::names::parse;
    use crate::model::{Family, HashAlg, Primitive};

    #[test]
    fn generators_are_read_by_their_names() {
        for (written, name) in [
            ("CTR-DRBG", "CTR_DRBG"),
            ("CTR_DRBG", "CTR_DRBG"),
            ("HASH-DRBG", "Hash_DRBG"),
            ("HMAC-DRBG", "HMAC_DRBG"),
            ("SHA1PRNG", "SHA1PRNG"),
            ("DRBG", "DRBG"),
            ("DUALECRNG", "Dual_EC_DRBG"),
            ("Fortuna", "Fortuna"),
            ("Yarrow", "Yarrow"),
        ] {
            let spec = parse(written).unwrap();
            assert_eq!(spec.family, Family::Drbg, "{written}");
            assert_eq!(spec.primitive(), Primitive::Drbg, "{written}");
            assert_eq!(spec.name(), name, "{written}");
            assert_eq!(parse(name).unwrap(), spec, "{written}");
        }
        let with_hash = parse("Hash_DRBG-SHA-256").unwrap();
        assert_eq!(with_hash.digest, Some(HashAlg::Sha256));
        assert_eq!(parse(&with_hash.name()).unwrap(), with_hash);
        // The curve of Dual_EC_DRBG, alone and beside the hash.
        for (written, name) in [
            ("Dual_EC_DRBG-P-256", "Dual_EC_DRBG-P-256"),
            ("Dual_EC_DRBG P-256", "Dual_EC_DRBG-P-256"),
            ("dual-ec-drbg-p384", "Dual_EC_DRBG-P-384"),
            ("Dual_EC_DRBG (P-521)", "Dual_EC_DRBG-P-521"),
            ("Dual_EC_DRBG-prime256v1", "Dual_EC_DRBG-P-256"),
            ("Dual_EC_DRBG-P-521-SHA-512", "Dual_EC_DRBG-P-521-SHA-512"),
            ("Dual_EC_DRBG_SHA256_P256", "Dual_EC_DRBG-P-256-SHA-256"),
            ("Dual EC DRBG", "Dual_EC_DRBG"),
            ("Dual_EC_DRBG[P-256]", "Dual_EC_DRBG-P-256"),
            ("Dual_EC_DRBG:P-384", "Dual_EC_DRBG-P-384"),
            ("Dual_EC_DRBG.P-521", "Dual_EC_DRBG-P-521"),
            ("Dual_EC_DRBG, P-256, SHA-256", "Dual_EC_DRBG-P-256-SHA-256"),
            ("Dual_EC_DRBG-SHA-256", "Dual_EC_DRBG-SHA-256"),
            ("CTR_DRBG AES-256", "CTR_DRBG-AES-256"),
            ("HMAC DRBG (SHA-256)", "HMAC_DRBG-SHA-256"),
        ] {
            let spec = parse(written).unwrap();
            assert_eq!(spec.family, Family::Drbg, "{written}");
            assert_eq!(spec.name(), name, "{written}");
            assert_eq!(parse(name).unwrap(), spec, "{written}");
        }
        // No other generator has a curve, and this one has no other curve.
        for other in ["CTR_DRBG-P-256", "Dual_EC_DRBG-Ed25519", "Dual_EC_DRBG-"] {
            assert!(
                parse(other).is_none_or(|spec| spec.curve.is_none()),
                "{other}"
            );
        }
        assert!(parse("CTR_DRBG-P-256").is_none_or(|spec| spec.family != Family::Drbg));
        // A curve that it does not run on is not passed over for the hash.
        assert_eq!(parse("Dual_EC_DRBG-P-224-SHA-256"), None);
        // Only a name, and nothing that has one in it.
        for other in ["CTR", "DRBG_test", "Yarrowmere", "fortunate", "SHA1PRNGX"] {
            assert!(
                parse(other).is_none_or(|spec| spec.family != Family::Drbg),
                "{other}"
            );
        }
    }

    #[test]
    fn dual_ec_is_kept_from_a_name_that_is_not_read() {
        use crate::knowledge::names::pieces;
        for name in [
            "Dual_EC_DRBG-P-224",
            "Dual_EC_DRBG-P-224-SHA-256",
            "Dual_EC_DRBG-foo",
            "My dual-ec-drbg",
            "BCRYPT DUALECRNG x",
        ] {
            assert_eq!(parse(name), None, "{name}");
            let named: Vec<String> = pieces(name).named.iter().map(|spec| spec.name()).collect();
            assert!(named.contains(&"Dual_EC_DRBG".to_string()), "{name}");
            // Its curve is no key on a curve.
            assert!(
                !named.iter().any(|name| name.starts_with("EC")),
                "{named:?}"
            );
        }
        for name in ["EC-DRBG", "Dual EC", "DualEC_DRBGX foo", "CTR_DRBG-P-256"] {
            let named = pieces(name).named;
            assert!(
                named.iter().all(|spec| spec.family != Family::Drbg),
                "{name}"
            );
        }
    }
}
