//! What this tool says of each algorithm, against the table of NIST itself
//! (`tests/data/nist/crypto-status.json`; its `README.md` says where it comes
//! from).

use super::classify::deadline;
use super::fips::{self, Approval};
use super::{assess, HASH_FUNCTION_ENDS};
use crate::knowledge::names;
use crate::model::{
    AlgorithmSpec, Asset, Basis, Category, Deadline, Family, Found, HashAlg, Inventory, Occurrence,
    RsaScheme,
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

const TABLE: &str = include_str!("../../tests/data/nist/crypto-status.json");

/// The day for which the tool is made: the table of this day is "today".
const TODAY: &str = "2026-12-31";

/// The records of the table that this tool has no entry for, with the reason.
const LEFT_OUT: &[(&str, &str)] = &[
    (
        "aes-key-wrap-encrypt-and-authenticate",
        "a combination of two algorithms for one key; the tool does not tell that data is a key",
    ),
    ("ascon-aead128", "a name that the tool does not identify"),
    ("ascon-cxof128", "a name that the tool does not identify"),
    ("ascon-hash256", "a name that the tool does not identify"),
    ("ascon-xof128", "a name that the tool does not identify"),
    ("cshake128", "a name that the tool does not identify"),
    ("cshake256", "a name that the tool does not identify"),
    ("ecmqv", "the entry ECMQV of the tool holds no curve"),
    ("entropy-source", "a validated module, not an algorithm"),
    ("ff3", "a name that the tool does not identify"),
    ("ffmqv", "a name that the tool does not identify"),
    ("kbkdf", "a name that the tool does not identify"),
    ("kda-onestep", "a name that the tool does not identify"),
    (
        "key-encryption",
        "the tool does not tell that the data under a mode is a key",
    ),
    ("kmac", "a name that the tool does not identify"),
    ("parallelhash128", "a name that the tool does not identify"),
    ("parallelhash256", "a name that the tool does not identify"),
    (
        "rbg-construction",
        "a way to build a generator, not an algorithm",
    ),
    ("rsa-kas", "a name that the tool does not identify"),
    (
        "rsa-x9-31",
        "a name of which the tool reads the part RSA only",
    ),
    ("tuplehash128", "a name that the tool does not identify"),
    ("tuplehash256", "a name that the tool does not identify"),
];

/// The records for which the tool gives no verdict on the approval ("the
/// standing of this function was not checked by this tool"). Their dates are
/// compared.
const NO_VERDICT: &[&str] = &[
    "ctr-drbg",
    "hash-drbg",
    "hmac-drbg",
    "kda-twostep",
    "pbkdf",
    "shake128",
    "shake256",
];

fn read(name: &str) -> AlgorithmSpec {
    names::parse(name).unwrap_or_else(|| panic!("{name} is not read"))
}

/// The values of a parameter of a row: the names of a list, or numbers on
/// both sides of each bound.
fn names_of<'a>(row: &'a Value, parameter: &str) -> Vec<&'a str> {
    row["parameters"][parameter]
        .as_array()
        .map(|list| list.iter().map(|one| one.as_str().unwrap()).collect())
        .unwrap_or_default()
}

fn sizes_of(row: &Value, parameter: &str, all: &[u32]) -> Vec<u32> {
    let bounds = &row["parameters"][parameter];
    let known = ["gte", "lt"];
    for bound in bounds.as_object().into_iter().flat_map(|map| map.keys()) {
        assert!(known.contains(&bound.as_str()), "a bound {bound}");
    }
    let limit = |name: &str| bounds[name].as_u64();
    all.iter()
        .copied()
        .filter(|size| limit("gte").is_none_or(|least| u64::from(*size) >= least))
        .filter(|size| limit("lt").is_none_or(|end| u64::from(*size) < end))
        .collect()
}

/// The curve of the table by the name that this tool gives it.
fn curve(name: &str) -> String {
    let table: Value = serde_json::from_str(TABLE).unwrap();
    let curves = table["parameters"][0]["values"].as_array().unwrap().clone();
    let of = curves.iter().find(|one| one["value"] == name).unwrap();
    if name.starts_with("P-") {
        name.to_string()
    } else {
        of["aliases"][0].as_str().unwrap().to_string()
    }
}

/// The entries of this tool that a row is about. `None` for a part of a row
/// that no entry can express: the reason is with it.
fn entries(id: &str, row: &Value, uses: &[&str]) -> Result<Vec<AlgorithmSpec>, &'static str> {
    const NOT_ASCON: &str = "a function over Ascon-Hash256, which the tool does not identify";
    let modulus = [1024, 1536, 2047, 2048, 3072, 4096];
    let strengths = [80, 111, 112, 127, 128, 256];
    let of_rsa = |scheme: RsaScheme| {
        let sizes = sizes_of(row, "modulus_bits", &modulus);
        let of = |bits| AlgorithmSpec::new(Family::Rsa).bits(bits).scheme(scheme);
        Ok(sizes.into_iter().map(of).collect())
    };
    let over = |family: Family| {
        let hashes = names_of(row, "hash");
        if hashes == ["Ascon-Hash256"] {
            return Err(NOT_ASCON);
        }
        let of = |hash: &&str| AlgorithmSpec::new(family).with_digest(names::digest(hash).unwrap());
        Ok(hashes.iter().map(of).collect())
    };
    let ciphers = |mode: &str| {
        let of = |cipher: &str| read(&format!("{cipher}-{mode}"));
        let named = names_of(row, "block_cipher");
        if named.is_empty() {
            return vec![of("AES-128"), of("AES-256")];
        }
        named
            .iter()
            .flat_map(|name| match *name {
                "AES" => vec![of("AES-128"), of("AES-192"), of("AES-256")],
                "TDEA" => vec![of("3DES")],
                other => panic!("a cipher {other}"),
            })
            .collect()
    };
    Ok(match id {
        "sha-1" | "sha-224" | "sha-512-224" | "sha3-224" | "sha-256" | "sha-384" | "sha-512"
        | "sha-512-256" | "sha3-256" | "sha3-384" | "sha3-512" => {
            let name = match id {
                "sha-512-224" => "SHA-512/224".to_string(),
                "sha-512-256" => "SHA-512/256".to_string(),
                _ => id.to_ascii_uppercase(),
            };
            let hash = names::digest(&name).unwrap();
            let mut out = Vec::new();
            if uses.iter().any(|one| ["sign", "verify"].contains(one)) {
                out.push(read("ECDSA-P-384").with_digest(hash));
                out.push(read("RSA-2048").with_digest(hash));
            }
            if uses.iter().any(|one| ["apply", "process"].contains(one)) {
                out.push(read(&name));
            }
            out
        }
        "shake128" | "shake256" => vec![read(&id.to_ascii_uppercase())],
        "hmac" => {
            let all: Vec<AlgorithmSpec> = over(Family::Hmac)?;
            let sizes = sizes_of(row, "key_strength", &strengths);
            all.iter()
                .flat_map(|spec| sizes.iter().map(|bits| spec.clone().bits(*bits)))
                .collect()
        }
        "cmac" => names_of(row, "block_cipher")
            .iter()
            .map(|cipher| {
                let cipher = if *cipher == "TDEA" { "3DES" } else { *cipher };
                AlgorithmSpec::new(Family::Cmac).set(cipher)
            })
            .collect(),
        "gmac" => vec![AlgorithmSpec::new(Family::Gmac)],
        "kda-twostep" if names_of(row, "mac") == ["CMAC"] => {
            return Err("a key derivation over CMAC, which the tool does not identify")
        }
        // "Covers HKDF (RFC 5869)".
        "kda-twostep" => over(Family::Hkdf)?,
        "pbkdf" => over(Family::Pbkdf2)?,
        "ffdh" => match names_of(row, "domain_parameters").as_slice() {
            ["safe-prime"] => sizes_of(row, "p_bits", &[2048, 3072, 4096, 6144, 8192])
                .iter()
                .flat_map(|bits| {
                    [
                        read(&format!("FFDH-modp{bits}")),
                        read(&format!("FFDHE-ffdhe{bits}")),
                    ]
                })
                .collect(),
            ["FIPS 186-type"] => vec![read("FFDH-modp2048s224"), read("FFDHE-modp2048s256")],
            [] => vec![
                read("FFDH-modp768"),
                read("FFDH-modp1024"),
                read("FFDH-modp1536"),
                read("FFDHE-modp1024s160"),
                read("FFDH-1024"),
            ],
            other => panic!("domain parameters {other:?}"),
        },
        "ffc-ka-nonconforming" => vec![AlgorithmSpec::new(Family::Dh).set("SRP")],
        "ecc-ka-nonconforming" => vec![
            read("X25519"),
            read("X448"),
            AlgorithmSpec::new(Family::Ecdh).set("ECCPWD"),
        ],
        "ecdh" | "ecdsa" => names_of(row, "curve")
            .iter()
            .map(|name| read(&format!("{}-{}", id.to_ascii_uppercase(), curve(name))))
            .collect(),
        "eddsa" => names_of(row, "curve")
            .iter()
            .map(|name| read(&name.replace("edwards", "Ed")))
            .collect(),
        "rsa-oaep" => return of_rsa(RsaScheme::Oaep),
        "rsassa-pkcs1-v1_5" => return of_rsa(RsaScheme::Pkcs1v15Signature),
        "rsassa-pss" => return of_rsa(RsaScheme::Pss),
        "rsa-ke-nonconforming" => vec![AlgorithmSpec::new(Family::Rsa)
            .bits(2048)
            .scheme(RsaScheme::Pkcs1v15Encryption)],
        "ml-kem" => vec![read("ML-KEM-512"), read("ML-KEM-768"), read("ML-KEM-1024")],
        "ml-dsa" => vec![read("ML-DSA-44"), read("ML-DSA-65"), read("ML-DSA-87")],
        "slh-dsa" => vec![read("SLH-DSA-SHA2-128s"), read("SLH-DSA-SHAKE-256f")],
        "lms" | "hss" => vec![read(&id.to_ascii_uppercase())],
        "xmss" => vec![read("XMSS-SHA2_10_256")],
        "xmss-mt" => vec![read("XMSSMT-SHA2_20/2_256")],
        "dsa" => vec![read("DSA-1024"), read("DSA-2048"), read("DSA-3072")],
        "aes" => vec![read("AES-128"), read("AES-192"), read("AES-256")],
        "tdea" => vec![read("3DES")],
        "aes-kw" => vec![read("AES-128-KW"), read("AES-256-KW")],
        "aes-kwp" => vec![read("AES-128-KWP"), read("AES-256-KWP")],
        "tdea-tkw" => vec![read("3DES-KW")],
        "ecb" | "cbc" | "cfb" | "ofb" | "ctr" | "ccm" | "gcm" => ciphers(&id.to_ascii_uppercase()),
        "cbc-cs1" | "cbc-cs2" | "cbc-cs3" => ciphers("CTS"),
        "xts-aes" => ciphers("XTS"),
        "ff1" if !row["parameters"]["domain_size"]["lt"].is_null() => {
            return Err("FF1 with a domain below a million values: the tool does not read the size of the domain, and its verdict says so")
        }
        "ff1" => vec![AlgorithmSpec::new(Family::Aes)
            .bits(256)
            .mode(crate::model::Mode::Ff1)],
        "hash-drbg" | "hmac-drbg" => {
            let start = if id == "hash-drbg" {
                "Hash_DRBG"
            } else {
                "HMAC_DRBG"
            };
            names_of(row, "hash")
                .iter()
                .filter_map(|hash| names::parse(&format!("{start}-{hash}")))
                .collect()
        }
        "ctr-drbg" if names_of(row, "block_cipher") == ["TDEA"] => {
            return Err("CTR_DRBG over Triple DES, of which the tool reads the part 3DES only")
        }
        "ctr-drbg" => vec![read("CTR_DRBG-AES-256")],
        other => {
            panic!("the record {other} is compared by nothing and is not on the list LEFT_OUT")
        }
    })
}

/// The years of a timeline: after which the algorithm is deprecated, and
/// after which it is disallowed. What is deprecated on the day of the table
/// has the year of the table. `None` where nothing is to come: it is
/// acceptable, or disallowed today.
fn years(timeline: &[Value]) -> Option<Deadline> {
    let year = |step: &Value| -> u16 { step["until"].as_str().unwrap()[..4].parse().unwrap() };
    let words: Vec<&str> = timeline
        .iter()
        .map(|step| step["status"].as_str().unwrap())
        .collect();
    let (deprecated_after, disallowed_after) = match words.as_slice() {
        ["acceptable" | "disallowed" | "legacy-use"] => return None,
        ["deprecated", "disallowed" | "legacy-use"] => (Some(2026), year(&timeline[0])),
        ["acceptable", "disallowed" | "legacy-use"] => (None, year(&timeline[0])),
        ["acceptable", "deprecated", "disallowed" | "legacy-use"] => {
            (Some(year(&timeline[0])), year(&timeline[1]))
        }
        other => panic!("a timeline {other:?}"),
    };
    Some(Deadline {
        deprecated_after,
        disallowed_after: Some(disallowed_after),
    })
}

/// The status on the day for which the tool is made.
fn status_today(timeline: &[Value]) -> &str {
    let step = timeline.iter().find(|step| {
        step["from"].as_str().is_none_or(|from| from <= TODAY)
            && step["until"].as_str().is_none_or(|until| until >= TODAY)
    });
    step.unwrap()["status"].as_str().unwrap()
}

/// The findings of an entry that stands alone.
fn findings(spec: &AlgorithmSpec) -> Vec<super::Finding> {
    let mut found = Found::new();
    let at = Occurrence::at("f");
    found.add(Asset::algorithm(spec.clone(), Basis::Read, at));
    let mut inv = Inventory::new(10);
    inv.absorb(found);
    inv.finish();
    assess(&mut inv);
    inv.findings
}

/// Whether the verdict fits the status of today for one use. A verdict of
/// this tool is about new protection: for the set-up of keys, what may only
/// be recomputed for old data is "not approved".
fn fits(approval: Approval, status: &str, new_protection: bool, sets_up_keys: bool) -> bool {
    use Approval::{Approved, Conditional, LegacyUseOnly, NotApproved, NotDetermined};
    match (new_protection, status) {
        (_, "acceptable" | "deprecated") if new_protection => {
            matches!(approval, Approved | Conditional)
        }
        (true, _) => matches!(approval, LegacyUseOnly | NotApproved | Conditional),
        // The other half: checking, decrypting, recomputing.
        (false, "acceptable" | "deprecated") => {
            matches!(approval, Approved | Conditional | LegacyUseOnly)
        }
        (false, "legacy-use") => {
            matches!(approval, LegacyUseOnly | Conditional)
                || (sets_up_keys && approval == NotApproved)
        }
        (false, _) => !matches!(approval, Approved | NotDetermined),
    }
}

#[test]
// What was compared and what was left out is for the one who runs the test.
#[allow(clippy::print_stdout)]
fn every_row_of_the_table_of_nist_is_what_the_tool_says() {
    let table: Value = serde_json::from_str(TABLE).unwrap();
    let records = table["records"].as_array().unwrap();
    let left_out: BTreeMap<&str, &str> = LEFT_OUT.iter().copied().collect();
    let ids: BTreeSet<&str> = records
        .iter()
        .map(|one| one["id"].as_str().unwrap())
        .collect();
    for id in left_out.keys().chain(NO_VERDICT) {
        assert!(ids.contains(id), "the table has no record {id}");
    }
    let (mut rows, mut compared, mut entries_compared) = (0, 0, 0);
    let mut parts_left_out: BTreeSet<String> = BTreeSet::new();
    let mut wrong: Vec<String> = Vec::new();
    for record in records {
        let id = record["id"].as_str().unwrap();
        for row in record["status"].as_array().unwrap() {
            rows += 1;
            if left_out.contains_key(id) {
                continue;
            }
            let uses: Vec<&str> = row["uses"]
                .as_array()
                .unwrap()
                .iter()
                .map(|one| one.as_str().unwrap())
                .collect();
            let specs = match entries(id, row, &uses) {
                Ok(specs) => specs,
                Err(why) => {
                    parts_left_out.insert(format!("{id}: {why}"));
                    continue;
                }
            };
            assert!(!specs.is_empty(), "{id}: {row}");
            compared += 1;
            let timeline = row["timeline"].as_array().unwrap();
            let expected = years(timeline);
            let today = status_today(timeline);
            let new_protection = uses.iter().any(|one| {
                [
                    "sign",
                    "apply",
                    "encrypt",
                    "ke-initiate",
                    "key-establish",
                    "mac-generate",
                    "derive",
                    "wrap",
                    "generate",
                    "use",
                ]
                .contains(one)
            });
            let sets_up_keys = uses.iter().any(|one| one.starts_with("ke"));
            // Of ECB in another mode there is no entry of its own.
            let other_use = uses == ["other-use"];
            for spec in &specs {
                entries_compared += 1;
                let said = findings(spec);
                let mut say = |what: String| {
                    wrong.push(format!("{id} {uses:?} {}: {what}", spec.name()));
                };
                let of_a_hash = matches!(
                    record["function"].as_str().unwrap(),
                    "hash" | "mac" | "kdf" | "rbg" | "xof"
                );
                if new_protection {
                    if of_a_hash {
                        let ends = said.iter().find(|one| one.rule == HASH_FUNCTION_ENDS);
                        let have = ends.and_then(|one| one.deadline);
                        if have != expected {
                            say(format!("{have:?} and not {expected:?}"));
                        }
                        // What a hash may not sign has no year of the key.
                        if uses.contains(&"sign") && today == "disallowed" {
                            if let Some(dates) = deadline(spec) {
                                say(format!("{dates:?} for a signature"));
                            }
                        }
                    } else {
                        let have = deadline(spec);
                        if have != expected {
                            say(format!("{have:?} and not {expected:?}"));
                        }
                        let of_quantum = said
                            .iter()
                            .find(|one| one.rule.starts_with("quantum/"))
                            .and_then(|one| one.deadline);
                        if of_quantum != expected {
                            say(format!(
                                "a finding with {of_quantum:?} and not {expected:?}"
                            ));
                        }
                    }
                }
                let verdict = fips::status(spec, Basis::Read).approval;
                if NO_VERDICT.contains(&id) {
                    if verdict != Approval::NotDetermined {
                        say(format!("{verdict:?}: take it off the list NO_VERDICT"));
                    }
                } else if !other_use && !fits(verdict, today, new_protection, sets_up_keys) {
                    say(format!("{verdict:?} where NIST says {today}"));
                }
                // What is disallowed for new protection has a finding or is
                // not approved.
                if new_protection && today == "disallowed" {
                    let weak = said.iter().any(|one| one.category == Category::WeakToday);
                    if !weak && verdict != Approval::NotApproved {
                        say("disallowed, and nothing says so".to_string());
                    }
                }
            }
        }
    }
    println!("rows of the table: {rows}; compared: {compared}, with {entries_compared} entries");
    println!("records left out: {} of {}", left_out.len(), records.len());
    for (id, why) in &left_out {
        println!("  {id}: {why}");
    }
    for part in &parts_left_out {
        println!("  a part of {part}");
    }
    println!(
        "records without a verdict on the approval: {}",
        NO_VERDICT.join(", ")
    );
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The record that is taken off the list of the test makes it fail: a record
/// of tomorrow does not pass without a word.
#[test]
#[should_panic(expected = "is compared by nothing")]
fn a_record_that_nobody_knows_is_not_passed_over() {
    let _ = entries("a-new-record", &Value::Null, &["sign"]);
}

/// The hash functions named here are those of the table.
#[test]
fn a_short_key_of_an_hmac_ends_with_2030() {
    let ends = |digest: HashAlg, bits: u32| {
        let spec = AlgorithmSpec::new(Family::Hmac)
            .with_digest(digest)
            .bits(bits);
        let said = findings(&spec);
        let ends: Vec<_> = said
            .iter()
            .filter(|one| one.rule == HASH_FUNCTION_ENDS)
            .collect();
        assert!(ends.len() < 2, "{ends:?}");
        ends.first().map(|one| one.deadline.unwrap())
    };
    let of = |deprecated_after| {
        Some(Deadline {
            deprecated_after,
            disallowed_after: Some(2030),
        })
    };
    assert_eq!(ends(HashAlg::Sha256, 112), of(None));
    assert_eq!(ends(HashAlg::Sha256, 127), of(None));
    assert_eq!(ends(HashAlg::Sha256, 128), None);
    assert_eq!(ends(HashAlg::Sha256, 111), None);
    assert_eq!(ends(HashAlg::Sha1, 120), of(Some(2026)));
    assert_eq!(ends(HashAlg::Md5, 120), None);
}
