//! The CycloneDX cryptography registry.
//!
//! CycloneDX 1.7 added two fields that take their values from a registry:
//! `algorithmFamily` and `ellipticCurve`. Both are closed lists in the
//! schema, so one value outside the list makes the whole document invalid.
//!
//! The registry is a living file. The copy in the CycloneDX 1.7 release tag
//! lists 77 families; the copy served at cyclonedx.org on the day the schemas
//! were vendored lists 93, and the two are not subsets of each other. This
//! tool therefore writes a family only when BOTH vendored copies accept it,
//! so a reader with either copy can validate the result. A family that only
//! one copy knows is left out of the output. A test checks every value this
//! file can return against both vendored schemas.

use crate::model::{AlgorithmSpec, Family, RsaScheme};

/// The registry family of an algorithm, when both vendored registry copies
/// have one for it.
#[must_use]
pub fn family(spec: &AlgorithmSpec) -> Option<&'static str> {
    Some(match spec.family {
        Family::Rsa => match spec.rsa_scheme? {
            RsaScheme::Pkcs1v15Signature => "RSASSA-PKCS1",
            RsaScheme::Pss => "RSASSA-PSS",
            RsaScheme::Pkcs1v15Encryption => "RSAES-PKCS1",
            RsaScheme::Oaep => "RSAES-OAEP",
            // Which of the two families of signatures it is depends on the
            // provider.
            RsaScheme::NoHash => return None,
            // The registry has a family for signing and one for encrypting.
            // It has none for RSA without a padding.
            RsaScheme::Pkcs1v15 | RsaScheme::NoPadding => return None,
        },
        Family::Dsa => "DSA",
        Family::Dh => "FFDH",
        Family::ElGamal => "ElGamal",
        Family::Ecdsa => "ECDSA",
        Family::Ecdh | Family::Xdh => "ECDH",
        Family::EdDsa => "EdDSA",
        Family::Ecies => "ECIES",
        Family::Gost3410 | Family::Gost28147 | Family::Gost3411 => "GOST",
        Family::MlKem => "ML-KEM",
        Family::MlDsa => "ML-DSA",
        Family::SlhDsa => "SLH-DSA",
        Family::Lms => "LMS",
        Family::Xmss => "XMSS",
        Family::Aes => "AES",
        // Of another cipher it is no member of that family.
        Family::Gmac => match spec.parameter_set.as_deref() {
            None | Some("AES") => "AES",
            Some(_) => return None,
        },
        Family::ChaCha20 => "ChaCha20",
        Family::Salsa20 => "Salsa20",
        Family::TripleDes => "3DES",
        Family::Des => "DES",
        Family::Rc2 => "RC2",
        Family::Rc4 => "RC4",
        Family::Blowfish => "Blowfish",
        Family::Twofish => "Twofish",
        Family::Camellia => "CAMELLIA",
        Family::Cast5 => "CAST5",
        Family::Idea => "IDEA",
        Family::Aria => "ARIA",
        Family::Seed => "SEED",
        Family::Serpent => "Serpent",
        Family::Rc5 => "RC5",
        Family::Rc6 => "RC6",
        Family::Cast6 => "CAST6",
        Family::Skipjack => "Skipjack",
        Family::A51 => "A5/1",
        Family::A52 => "A5/2",
        Family::Cmea => "CMEA",
        Family::SipHash => "SipHash",
        Family::Md2 => "MD2",
        Family::Md4 => "MD4",
        Family::Md5 => "MD5",
        Family::Sha1 => "SHA-1",
        Family::Sha2 => "SHA-2",
        Family::Sha3 | Family::Shake => "SHA-3",
        Family::Ripemd => "RIPEMD",
        Family::Blake2 => "BLAKE2",
        Family::Blake3 => "BLAKE3",
        Family::Whirlpool => "Whirlpool",
        Family::Hmac => "HMAC",
        Family::Cmac => "CMAC",
        Family::Poly1305 => "Poly1305",
        Family::Pbkdf1 => "PBKDF1",
        Family::Pbkdf2 => "PBKDF2",
        Family::Bcrypt => "bcrypt",
        Family::Hkdf => "HKDF",
        // CTR_DRBG and the two others of NIST stand only in the newer copy.
        Family::Drbg => match spec.parameter_set.as_deref() {
            Some("Fortuna") => "Fortuna",
            Some("Yarrow") => "Yarrow",
            _ => return None,
        },
        // No registry family in both copies: an elliptic-curve key of
        // unstated use, SM2, SM3, SM4, UMAC, scrypt, Argon2 and yescrypt
        // (only in the newer copy), pre-standard post-quantum names,
        // hybrids, formats' own key derivations, DESX and the two ciphers of
        // GOST R 34.12-2015 (the family GOST holds the older three).
        Family::Ec
        | Family::Sm2
        | Family::Sm3
        | Family::Sm4
        | Family::Umac
        | Family::Scrypt
        | Family::Argon2
        | Family::Yescrypt
        | Family::Kyber
        | Family::Dilithium
        | Family::SphincsPlus
        | Family::Falcon
        | Family::Hqc
        | Family::NtruPrime
        | Family::Ntru
        | Family::FrodoKem
        | Family::ClassicMcEliece
        | Family::Bike
        | Family::Hybrid
        | Family::BcryptPbkdf
        | Family::Pkcs12Kdf
        | Family::EvpBytesToKey
        | Family::OpenPgpS2k
        | Family::Md5Crypt
        | Family::Sha256Crypt
        | Family::Sha512Crypt
        | Family::DesCrypt
        | Family::JksKeyProtector
        | Family::ZipCrypto
        | Family::DesX
        | Family::Magma
        | Family::Kuznyechik
        | Family::Unknown => return None,
    })
}

/// The registry name of an algorithm's curve: its group and its name there
/// (`nist/P-256`, `secg/secp160r1`). A curve that is held by its name alone
/// has the name of SEC 2, ANSI X9.62, RFC 5639, WTLS or IKE, which are groups
/// of the registry.
#[must_use]
pub fn elliptic_curve(spec: &AlgorithmSpec) -> Option<String> {
    if let Some(curve) = spec.curve {
        return Some(curve.registry_name().to_string());
    }
    if !matches!(
        spec.family,
        Family::Ec | Family::Ecdsa | Family::Ecdh | Family::Ecies
    ) {
        return None;
    }
    let set = spec.parameter_set.as_deref()?;
    if let Some(number) = set.strip_prefix("wap-wsg-idm-ecid-wtls") {
        let numbers = ["1", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12"];
        return numbers.contains(&number).then(|| format!("wtls/{set}"));
    }
    if set == "BLS12-381" {
        return Some("bls/BLS12-381".to_string());
    }
    if matches!(set, "Oakley Group 3" | "Oakley Group 4") {
        return Some(format!("oakley/{set}"));
    }
    let name = super::names::named_curve_of(set)?;
    let group = [
        ("secp", "secg"),
        ("sect", "secg"),
        ("c2", "x962"),
        ("prime", "x962"),
        ("brainpoolP", "brainpool"),
    ]
    .iter()
    .find(|(start, _)| name.starts_with(start))?
    .1;
    // The registry has the `w` of X9.62, the table of identifiers a `v`.
    let name = if name == "c2pnb176v1" {
        "c2pnb176w1"
    } else {
        name.as_str()
    };
    Some(format!("{group}/{name}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Curve;
    use std::collections::{BTreeMap, BTreeSet};

    fn schema_enum(file: &str, definition: &str) -> BTreeSet<String> {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("schemas")
            .join(file);
        let text = std::fs::read_to_string(&path).unwrap();
        let json: serde_json::Value = serde_json::from_str(&text).unwrap();
        json["definitions"][definition]["enum"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect()
    }

    /// The names of families in the registry that go to the output as they
    /// stand in the file, asked of the reader itself.
    #[test]
    fn the_families_whose_names_are_kept_as_they_stand_are_these() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("schemas")
            .join("cryptography-defs.json");
        let text = std::fs::read_to_string(path).unwrap();
        let registry: serde_json::Value = serde_json::from_str(&text).unwrap();
        let families: Vec<&str> = registry["algorithms"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["family"].as_str().unwrap())
            .collect();
        assert_eq!(families.len(), 98);
        // "GOST" is three algorithms, each read by its own name.
        let kept: Vec<&str> = families
            .into_iter()
            .filter(|family| *family != "GOST" && super::super::names::parse(family).is_none())
            .collect();
        assert_eq!(
            kept.join(" "),
            "RSA-X931 HPKE MQV SRP J-PAKE IKE-PRF ANSI-KDF SSH-KDF TLS-PRF SM9 SP800-108 \
             SP800-56C X3DH BLS OPAQUE MILENAGE SPAKE2 SPAKE2PLUS TUAK ZUC SNOW3G 3GPP-XOR HC \
             RABBIT Ascon PBES1 PBES2 PBMAC1"
        );
    }

    /// Every curve that has only a name here is in the list of the registry,
    /// in both copies of it.
    #[test]
    fn a_curve_held_by_its_name_is_in_the_registry() {
        let lists = [
            schema_enum("cryptography-defs.schema.json", "ellipticCurvesEnum"),
            schema_enum(
                "cryptography-defs.tag-1.7.schema.json",
                "ellipticCurvesEnum",
            ),
        ];
        let mut seen = 0;
        for (oid, meaning) in super::super::oids::every() {
            // The type of a field is no curve.
            let super::super::oids::Meaning::CurveNamed(name) = meaning else {
                continue;
            };
            let written = elliptic_curve(&AlgorithmSpec::new(Family::Ecdsa).set(name));
            if name == "prime-field" {
                assert_eq!(written, None);
                continue;
            }
            let written = written.unwrap_or_else(|| panic!("{oid} {name}"));
            assert!(
                lists.iter().all(|list| list.contains(&written)),
                "{written}"
            );
            seen += 1;
        }
        assert_eq!(seen, 71);
        for (family, set, written) in [
            (Family::Ec, "secp160r1", Some("secg/secp160r1")),
            (Family::Ecdsa, "sect163k1", Some("secg/sect163k1")),
            (Family::Ecdh, "c2pnb176v1", Some("x962/c2pnb176w1")),
            (Family::Ec, "wap-wsg-idm-ecid-wtls2", None),
            (Family::Ec, "BLS12-381", Some("bls/BLS12-381")),
            (
                Family::Ecdh,
                "Oakley Group 3",
                Some("oakley/Oakley Group 3"),
            ),
            (
                Family::Ecdh,
                "Oakley Group 4",
                Some("oakley/Oakley Group 4"),
            ),
            (Family::Ecdh, "Oakley Group 14", None),
            (Family::Ecdh, "ECMQV", None),
            (Family::Ec, "explicit curve parameters", None),
            (Family::Ec, "secp999r1", None),
            (Family::Dh, "secp160r1", None),
        ] {
            let spec = AlgorithmSpec::new(family).set(set);
            assert_eq!(elliptic_curve(&spec).as_deref(), written, "{set}");
            let known = written.is_none_or(|name| lists.iter().all(|list| list.contains(name)));
            assert!(known, "{set}");
        }
    }

    /// The patterns of a family in the registry as regular expressions, each
    /// with its primitive: `[x]` can be left out, `(a|b)` is a choice, and
    /// `{x}` stands for a word.
    fn patterns() -> BTreeMap<String, Vec<(regex::Regex, String)>> {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("schemas")
            .join("cryptography-defs.json");
        let text = std::fs::read_to_string(path).unwrap();
        let registry: serde_json::Value = serde_json::from_str(&text).unwrap();
        let as_expression = |pattern: &str| {
            let mut out = String::new();
            let mut in_word = false;
            for c in pattern.chars() {
                match c {
                    '{' => in_word = true,
                    '}' => {
                        in_word = false;
                        out.push_str("[A-Za-z0-9./_+-]+");
                    }
                    _ if in_word => {}
                    '[' | '(' => out.push_str("(?:"),
                    ']' => out.push_str(")?"),
                    ')' | '|' => out.push(c),
                    _ => out.push_str(&regex::escape(&c.to_string())),
                }
            }
            // `FFDH(E)` is written with the E and without it.
            let out = out.replace("(?:E)", "(?:E)?");
            regex::Regex::new(&format!("^(?:{out})$")).unwrap()
        };
        let text_of = |value: &serde_json::Value| value.as_str().unwrap().to_string();
        registry["algorithms"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| {
                let variants = entry["variant"].as_array().unwrap().iter();
                let read = variants.map(|variant| {
                    let pattern = as_expression(variant["pattern"].as_str().unwrap());
                    (pattern, text_of(&variant["primitive"]))
                });
                (text_of(&entry["family"]), read.collect())
            })
            .collect()
    }

    /// Every algorithm that the tables of identifiers, of functions and of the
    /// names in TLS, SSH and JOSE give has a name after a pattern of its
    /// family in the registry, and the primitive that stands beside it.
    #[test]
    fn a_name_follows_the_pattern_of_the_registry() {
        use super::super::{functions, iana, names, oids, ssh_names, tls_names};
        let mut specs: Vec<AlgorithmSpec> = Vec::new();
        for (oid, _) in oids::every() {
            specs.extend(oids::algorithm(oid));
            specs.extend(oids::signature(oid));
        }
        specs.extend(functions::all().map(|(_, row)| row.spec()));
        for suite in iana::tls_suites() {
            if let Some((_, parts)) = tls_names::suite(suite.name) {
                specs.extend(parts.algorithms().into_iter().cloned());
            }
        }
        specs.extend(iana::tls_groups().filter_map(|(_, name, _)| tls_names::group(name)));
        specs.extend(
            iana::tls_signature_schemes().filter_map(|(_, name)| tls_names::signature_scheme(name)),
        );
        specs.extend(iana::ssh_kex_names().filter_map(ssh_names::kex));
        specs.extend(iana::ssh_encryption_names().filter_map(ssh_names::cipher));
        specs.extend(iana::ssh_mac_names().filter_map(ssh_names::mac));
        specs.extend(iana::ssh_public_key_names().filter_map(ssh_names::key_algorithm));
        specs.extend(iana::jose_algorithms().filter_map(names::parse));
        let patterns = patterns();
        let (mut seen, mut odd) = (BTreeSet::new(), BTreeSet::new());
        for spec in specs {
            let (Some(family), name) = (family(&spec), spec.name()) else {
                continue;
            };
            let fits: Vec<&str> = patterns[family]
                .iter()
                .filter(|(pattern, _)| pattern.is_match(&name))
                .map(|(_, primitive)| primitive.as_str())
                .collect();
            let primitive = spec.primitive().as_str();
            if fits.is_empty() {
                let meant = match spec.family {
                    // The registry puts the size of an RSA key last, and
                    // `RSA-PSS-384` would also be PSS with SHA-384.
                    Family::Rsa => spec.digest.is_none() && spec.key_bits.is_some(),
                    // The registry asks for a size or a set that is not known.
                    _ => spec.key_bits.is_none() && spec.parameter_set.is_none(),
                };
                if !meant {
                    odd.insert(format!("{name} follows no pattern of {family}"));
                }
            } else if !fits.contains(&primitive) {
                odd.insert(format!("{name}: {primitive}, not {fits:?}"));
            }
            seen.insert(name);
        }
        let known = [
            // The registry has a pattern for key wrap with AES alone. These
            // two are in RFC 3217, and they wrap keys as well.
            "3DES-168-KW: key-wrap, not [\"block-cipher\"]",
            "RC2-KW: key-wrap, not [\"block-cipher\"]",
            // It has XChaCha20 with Poly1305 alone.
            "XChaCha20 follows no pattern of ChaCha20",
            // `crypto_kdf` of libsodium makes keys of any size with it, and
            // the size is not in the name of the call.
            "BLAKE2b follows no pattern of BLAKE2",
            // The identifier of XMSS^MT does not say the parameter set.
            "XMSSMT follows no pattern of XMSS",
            // Its one word for a hash of GOST is `GOSTR3411`, after RFC 4357,
            // which is about the one of 1994. That number has a second
            // function, so the year has to be said.
            "GOSTR3411-94 follows no pattern of GOST",
            "GOSTR3411-2012 follows no pattern of GOST",
            // It has Poly1305 alone. The one that makes its key with AES is a
            // code of its own, with a longer key.
            "Poly1305-AES follows no pattern of Poly1305",
        ];
        assert_eq!(
            odd,
            known.map(str::to_string).into(),
            "{} names",
            seen.len()
        );
        assert!(seen.len() > 300, "{}", seen.len());
    }

    fn every_family_this_tool_can_write() -> BTreeSet<&'static str> {
        let mut out = BTreeSet::new();
        for f in Family::ALL {
            let base = AlgorithmSpec::new(*f);
            out.extend(family(&base));
            for scheme in [
                RsaScheme::Pkcs1v15Signature,
                RsaScheme::Pss,
                RsaScheme::Pkcs1v15Encryption,
                RsaScheme::Oaep,
            ] {
                out.extend(family(&base.clone().scheme(scheme)));
            }
        }
        out
    }

    #[test]
    fn every_family_written_is_valid_in_both_registry_copies() {
        let live = schema_enum("cryptography-defs.schema.json", "algorithmFamiliesEnum");
        let tag = schema_enum(
            "cryptography-defs.tag-1.7.schema.json",
            "algorithmFamiliesEnum",
        );
        assert!(live.len() >= 90 && tag.len() >= 70);
        let ours = every_family_this_tool_can_write();
        assert!(ours.len() > 40);
        for name in ours {
            assert!(
                live.contains(name),
                "{name} is not in the live registry copy"
            );
            assert!(
                tag.contains(name),
                "{name} is not in the 1.7 tag registry copy"
            );
        }
    }

    #[test]
    fn every_curve_written_is_valid_in_both_registry_copies() {
        let live = schema_enum("cryptography-defs.schema.json", "ellipticCurvesEnum");
        let tag = schema_enum(
            "cryptography-defs.tag-1.7.schema.json",
            "ellipticCurvesEnum",
        );
        for curve in Curve::ALL {
            let name = curve.registry_name();
            assert!(
                live.contains(name),
                "{name} is not in the live registry copy"
            );
            assert!(
                tag.contains(name),
                "{name} is not in the 1.7 tag registry copy"
            );
        }
    }

    #[test]
    fn a_bare_rsa_key_has_no_family_because_the_registry_has_none() {
        assert_eq!(family(&AlgorithmSpec::new(Family::Rsa).bits(2048)), None);
        assert_eq!(
            family(&AlgorithmSpec::new(Family::Rsa).scheme(RsaScheme::Oaep)),
            Some("RSAES-OAEP")
        );
    }

    #[test]
    fn families_known_to_only_one_copy_are_left_out() {
        for f in [
            Family::Scrypt,
            Family::Argon2,
            Family::Sm2,
            Family::Sm3,
            Family::Sm4,
        ] {
            assert_eq!(family(&AlgorithmSpec::new(f)), None);
        }
    }
}
