//! Names of post-quantum algorithms that are not made of words, but of a
//! scheme and the numbers of its parameter set, and the same names as
//! programs write them (`ml_kem_768`, `MlDsa65`, `SLHDSA_SHA2_128S`).
//!
//! Sources of the sets:
//!
//! - FrodoKEM: <https://frodokem.org>. FrodoKEM-976 and FrodoKEM-1344 are
//!   recommended by BSI TR-02102-1 (version 2026-01), table 2.5.
//! - Classic McEliece: <https://classic.mceliece.org/impl.html>. The sets
//!   460896, 6688128 and 8192128 with their f forms are recommended by BSI
//!   TR-02102-1, table 2.6. `pc` marks the form with plaintext confirmation.
//! - BIKE, NTRU, HQC and the padded form of Falcon: the headers `kem.h` and
//!   `sig.h` of liboqs.

use super::names;
use crate::model::{AlgorithmSpec, Family};

/// The longest name that is looked at, without the signs between its parts.
const LONGEST: usize = 64;

const FRODO: [&str; 3] = ["640", "976", "1344"];
const MCELIECE: [&str; 5] = ["348864", "460896", "6688128", "6960119", "8192128"];
const BIKE: [&str; 6] = ["l1", "l3", "l5", "128", "192", "256"];
const NTRU: [(&str, &str); 6] = [
    ("hps2048509", "NTRU-HPS-2048-509"),
    ("hps2048677", "NTRU-HPS-2048-677"),
    ("hps4096821", "NTRU-HPS-4096-821"),
    ("hps40961229", "NTRU-HPS-4096-1229"),
    ("hrss701", "NTRU-HRSS-701"),
    ("hrss1373", "NTRU-HRSS-1373"),
];

/// A name in small letters, without the signs between its parts. `None` for
/// one that holds anything but letters and digits besides them.
fn squeezed(name: &str) -> Option<String> {
    if name.len() > 2 * LONGEST {
        return None;
    }
    let short: String = name
        .chars()
        .filter(|c| !matches!(c, '-' | '_' | ' ' | '+'))
        .map(|c| c.to_ascii_lowercase())
        .collect();
    (short.len() <= LONGEST && short.bytes().all(|c| c.is_ascii_alphanumeric())).then_some(short)
}

/// A scheme with a parameter set that the words of a name do not hold:
/// `FrodoKEM-976-AES`, `mceliece460896f`, `NTRU-HPS-2048-509`, `BIKE-L1`.
pub(super) fn with_a_set(name: &str) -> Option<AlgorithmSpec> {
    set_of(&squeezed(name)?)
}

fn set_of(short: &str) -> Option<AlgorithmSpec> {
    let named = |family: Family, set: String| Some(AlgorithmSpec::new(family).set(set));
    // Behind the scheme one of its sets, and what is left.
    let split = |rest: &'_ str, sets: &[&'static str]| -> Option<(&'static str, usize)> {
        sets.iter()
            .find(|set| rest.starts_with(**set))
            .map(|set| (*set, set.len()))
    };
    // The forms for one use of a key are called eFrodoKEM.
    let once = ["efrodokem", "ephemeralfrodokem"]
        .iter()
        .find_map(|start| short.strip_prefix(start));
    let frodo = once.or_else(|| {
        ["frodokem", "frodo"]
            .iter()
            .find_map(|start| short.strip_prefix(start))
    });
    if let Some(rest) = frodo {
        let (set, length) = split(rest, &FRODO)?;
        let generator = match rest.get(length..)? {
            "" => "",
            "aes" => "-AES",
            "shake" => "-SHAKE",
            _ => return None,
        };
        let mark = if once.is_some() { "e" } else { "" };
        return named(Family::FrodoKem, format!("{mark}FrodoKEM-{set}{generator}"));
    }
    let mceliece = short
        .strip_prefix("classic")
        .unwrap_or(short)
        .strip_prefix("mceliece");
    if let Some(rest) = mceliece {
        let (set, length) = split(rest, &MCELIECE)?;
        let form = match rest.get(length..)? {
            form @ ("" | "f" | "pc" | "pcf") => form,
            _ => return None,
        };
        return named(
            Family::ClassicMcEliece,
            format!("Classic-McEliece-{set}{form}"),
        );
    }
    if let Some(rest) = short.strip_prefix("bike") {
        let set = BIKE.iter().find(|set| **set == rest)?;
        return named(Family::Bike, format!("BIKE-{}", set.to_ascii_uppercase()));
    }
    if let Some(rest) = short.strip_prefix("ntru") {
        let (_, set) = NTRU.iter().find(|(set, _)| *set == rest)?;
        return named(Family::Ntru, (*set).to_string());
    }
    match short {
        "hqc1" | "hqc3" | "hqc5" => named(
            Family::Hqc,
            short.to_ascii_uppercase().replace("HQC", "HQC-"),
        ),
        "falconpadded512" | "falcon512padded" => {
            named(Family::Falcon, "Falcon-padded-512".to_string())
        }
        "falconpadded1024" | "falcon1024padded" => {
            named(Family::Falcon, "Falcon-padded-1024".to_string())
        }
        _ => None,
    }
}

/// A hash-based set (`sha2128s`, `shake256f`) as FIPS 205 writes it.
fn hash_based(set: &str) -> Option<(String, &str)> {
    let (hash, rest) = [("sha2", "SHA2"), ("shake", "SHAKE"), ("haraka", "HARAKA")]
        .iter()
        .find_map(|(word, name)| set.strip_prefix(word).map(|rest| (*name, rest)))?;
    let size = ["128", "192", "256"]
        .iter()
        .find(|size| rest.starts_with(**size))?;
    let rest = rest.get(size.len()..)?;
    let form = rest.chars().next().filter(|c| matches!(c, 's' | 'f'))?;
    Some((format!("{hash}-{size}{form}"), rest.get(1..)?))
}

/// What the name of a constant, a type, a module or a function of a library
/// stands for. The older schemes keep their own names: they are not the
/// standards that came of them.
#[must_use]
pub fn identifier(name: &str) -> Option<AlgorithmSpec> {
    let short = squeezed(name)?;
    let short = short.as_str();
    if let Some(spec) = set_of(short) {
        return Some(spec);
    }
    if short == "xwing" {
        return names::parse("X-Wing");
    }
    let numbered = |start: &str, sets: &[&str], written: &str| -> Option<String> {
        let rest = short.strip_prefix(start)?;
        let rest = rest.strip_suffix("extmu").unwrap_or(rest);
        sets.contains(&rest).then(|| format!("{written}{rest}"))
    };
    let written = numbered("mlkem", &["512", "768", "1024"], "ML-KEM-")
        .or_else(|| numbered("mldsa", &["44", "65", "87"], "ML-DSA-"))
        .or_else(|| numbered("fndsa", &["512", "1024"], "FN-DSA-"))
        .or_else(|| numbered("kyber", &["512", "768", "1024"], "Kyber"))
        .or_else(|| numbered("dilithium", &["2", "3", "5"], "Dilithium"))
        .or_else(|| numbered("falcon", &["512", "1024"], "Falcon-"))
        .or_else(|| numbered("hqc", &["128", "192", "256"], "HQC-"))
        .or_else(|| {
            let start = short.strip_prefix("ntruprime").unwrap_or(short);
            (start == "sntrup761").then(|| start.to_string())
        });
    if let Some(written) = written {
        return names::parse(&written);
    }
    // `ml_dsa_44_with_sha512`: the form that signs a hash.
    if let Some(set) = short
        .strip_prefix("mldsa")
        .and_then(|rest| rest.strip_suffix("withsha512"))
        .filter(|set| matches!(*set, "44" | "65" | "87"))
    {
        return names::parse(&format!("HashML-DSA-{set}-WITH-SHA512"));
    }
    if let Some(rest) = short.strip_prefix("slhdsa") {
        // liboqs: `slh_dsa_pure_sha2_128s`, `slh_dsa_sha2_224_prehash_sha2_128s`
        if let Some((_, set)) = rest.split_once("prehash") {
            let (set, rest) = hash_based(set)?;
            return rest
                .is_empty()
                .then(|| AlgorithmSpec::new(Family::SlhDsa).set(format!("HashSLH-DSA-{set}")));
        }
        let (set, rest) = hash_based(rest.strip_prefix("pure").unwrap_or(rest))?;
        // Bouncy Castle: `slh_dsa_sha2_128f_with_sha256`
        return match rest {
            "" => names::parse(&format!("SLH-DSA-{set}")),
            "withsha256" | "withsha512" | "withshake128" | "withshake256" => {
                let hash = rest.get(4..)?.to_ascii_uppercase();
                names::parse(&format!("SLH-DSA-{set}-WITH-{hash}"))
            }
            _ => None,
        };
    }
    if let Some(rest) = short.strip_prefix("sphincs") {
        let (set, rest) = hash_based(rest.strip_prefix("plus").unwrap_or(rest))?;
        let form = match rest {
            "" => "",
            "simple" => "-simple",
            "robust" => "-robust",
            _ => return None,
        };
        return names::parse(&format!("SPHINCS+-{set}{form}"));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(of: &str) -> String {
        identifier(of).map_or_else(|| "-".to_string(), |spec| spec.name())
    }

    #[test]
    fn the_sets_that_a_public_body_recommends_are_read() {
        // BSI TR-02102-1, tables 2.5 and 2.6
        for (written, family) in [
            ("FrodoKEM-976", Family::FrodoKem),
            ("FrodoKEM-1344", Family::FrodoKem),
            ("mceliece460896", Family::ClassicMcEliece),
            ("mceliece6688128", Family::ClassicMcEliece),
            ("mceliece8192128", Family::ClassicMcEliece),
            ("mceliece460896f", Family::ClassicMcEliece),
            ("mceliece6688128f", Family::ClassicMcEliece),
            ("mceliece8192128f", Family::ClassicMcEliece),
        ] {
            let spec = names::parse(written).unwrap();
            assert_eq!(spec.family, family, "{written}");
            // What is written into a report is read again as the same.
            assert_eq!(names::parse(&spec.name()), Some(spec), "{written}");
        }
        for (written, read) in [
            ("FrodoKEM-640-SHAKE", "FrodoKEM-640-SHAKE"),
            ("frodokem-976-aes", "FrodoKEM-976-AES"),
            ("eFrodoKEM-1344-AES", "eFrodoKEM-1344-AES"),
            ("Classic-McEliece-348864f", "Classic-McEliece-348864f"),
            ("Classic McEliece 6960119", "Classic-McEliece-6960119"),
            ("mceliece8192128pcf", "Classic-McEliece-8192128pcf"),
            ("BIKE-L3", "BIKE-L3"),
            ("NTRU-HPS-2048-509", "NTRU-HPS-2048-509"),
            ("HQC-1", "HQC-1"),
            ("Falcon-padded-512", "Falcon-padded-512"),
        ] {
            let spec = names::parse(written).unwrap();
            assert_eq!(spec.name(), read);
            assert_eq!(names::parse(read), Some(spec), "{written}");
        }
    }

    #[test]
    fn sets_that_do_not_exist_are_not_made_up() {
        for written in [
            "FrodoKEM-641",
            "FrodoKEM-976-DES",
            "FrodoKEM-97",
            "mceliece348865",
            "mceliece460896x",
            "BIKE-L2",
            "BIKE-1",
            "NTRU-HPS-2048-510",
            "HQC-2",
            "Falcon-padded-256",
            "ML-KEM-700",
            "Dilithium4",
        ] {
            assert_eq!(names::parse(written), None, "{written}");
            assert_eq!(identifier(written), None, "{written}");
        }
    }

    #[test]
    fn names_as_libraries_write_them() {
        for (written, read) in [
            ("ml_kem_768", "ML-KEM-768"),
            ("MlKem1024", "ML-KEM-1024"),
            ("MLKEM512", "ML-KEM-512"),
            ("ML_DSA_65", "ML-DSA-65"),
            ("ml_dsa_44_extmu", "ML-DSA-44"),
            ("ml_dsa_87_with_sha512", "HashML-DSA-87-WITH-SHA-512"),
            ("SLHDSA_SHA2_128S", "SLH-DSA-SHA2-128s"),
            ("slh_dsa_pure_shake_256f", "SLH-DSA-SHAKE-256f"),
            (
                "slh_dsa_sha2_224_prehash_sha2_128s",
                "HashSLH-DSA-SHA2-128s",
            ),
            (
                "slh_dsa_shake_192s_with_shake256",
                "HashSLH-DSA-SHAKE-192s-WITH-SHAKE256",
            ),
            ("kyber768", "Kyber768"),
            ("Dilithium3", "Dilithium3"),
            ("falcon_1024", "Falcon-1024"),
            ("falconpadded512", "Falcon-padded-512"),
            // The form "simple" is the usual one, "robust" is said.
            ("SphincsSha2128fSimple", "SPHINCS+-SHA2-128f"),
            ("sphincs_shake_256s_robust", "SPHINCS+-SHAKE-256s-robust"),
            ("sphincs_haraka_128f", "SPHINCS+-Haraka-128f"),
            ("XWing", "ML-KEM-768-X25519"),
            ("FNDSA512", "FN-DSA-512"),
            ("hqc_128", "HQC-128"),
            ("Hqc5", "HQC-5"),
            ("BikeL1", "BIKE-L1"),
            ("ClassicMcEliece348864f", "Classic-McEliece-348864f"),
            ("FrodoKem640Aes", "FrodoKEM-640-AES"),
            ("EphemeralFrodoKem976Shake", "eFrodoKEM-976-SHAKE"),
            ("frodo640shake", "FrodoKEM-640-SHAKE"),
            ("ntruprime_sntrup761", "sntrup761"),
            ("ntruhrss701", "NTRU-HRSS-701"),
            // Words of a program.
            ("falcon", "-"),
            ("falcon_api", "-"),
            ("kyber", "-"),
            ("bike", "-"),
            ("frodo", "-"),
            ("mlkem", "-"),
            ("sphincs", "-"),
            ("ml_kem_768_test", "-"),
            ("mlkem768x25519", "-"),
        ] {
            assert_eq!(name(written), read, "{written}");
            // One algorithm has one name, however it is written.
            assert_eq!(
                identifier(written),
                names::parse(read).filter(|_| read != "-"),
                "{written}"
            );
        }
        assert_eq!(identifier(&"mlkem768".repeat(4_000)), None);
        assert_eq!(identifier("mlkem768\u{e9}"), None);
    }
}
