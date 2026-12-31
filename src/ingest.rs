//! Reading a CBOM that exists: one this tool wrote, or one of another tool.
//!
//! `assess` takes a CycloneDX 1.6 or 1.7 document, reads its cryptographic
//! assets into this tool's model, and applies the same rules and policies
//! as a scan. A tool that reads source code writes such a document, and so
//! does this tool; either way the assets are judged in one way.
//!
//! The document is not the result of a scan by this tool, and the reading
//! says so. An asset that another tool wrote has the basis "reported": this
//! tool did not see the file. An algorithm whose name this tool does not
//! know is kept and marked as not identified. Nothing is guessed.
//!
//! The CycloneDX result of an assessment is the document itself with the
//! findings added to each asset as properties, so nothing that the other
//! tool wrote is lost. Reports in the other formats are written from the
//! model.

use crate::error::{Error, Result};
use crate::knowledge::names::CurveText;
use crate::knowledge::{generators, names, oids, registry, ssh_names, tls_names};
use crate::model::{
    AlgorithmAsset, AlgorithmSpec, Asset, AssetKind, Basis, Beside, CertExtension, CertState,
    CertificateAsset, CipherSuite, Class, Curve, Family, Finding, Fingerprint, Found, Function,
    HashAlg, IkeTransform, Ikev2, Inventory, KeyState, LibraryAsset, MaterialAsset, MaterialType,
    Mode, Occurrence, Protection, ProtocolAsset, ProtocolType, Related, RsaScheme,
};
use crate::output::cyclonedx::{self, SpecVersion, PROPERTY_PREFIX};
use crate::output::parts::{self, is_asset, is_own_library};
use crate::readers::x509::rfc3339;
use crate::readers::{ipsec, tlsconf};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

/// Stop before building the JSON tree. IgnoredAny has zero size, so the
/// temporary arrays count targets without keeping a string for each one.
const MAX_LINKS: usize = 250_000;
const MAX_LINK_TEXT: usize = 32 << 20;

pub(crate) fn check_links(bytes: &[u8], name: &str) -> Result<()> {
    use serde::de::{Error as _, IgnoredAny, SeqAccess, Visitor};
    use serde::{Deserialize, Deserializer};

    #[derive(Deserialize)]
    struct Counts {
        #[serde(default, rename = "dependencies", deserialize_with = "check")]
        _dependencies: (),
    }

    #[derive(Deserialize)]
    struct Row {
        #[serde(default, rename = "ref")]
        source: String,
        #[serde(default, rename = "dependsOn")]
        uses: Vec<IgnoredAny>,
        #[serde(default)]
        provides: Vec<IgnoredAny>,
    }

    struct Rows;

    impl<'de> Visitor<'de> for Rows {
        type Value = ();

        fn expecting(&self, fmt: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            fmt.write_str("dependency list")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut entries: A) -> std::result::Result<(), A::Error> {
            let mut rows = 0;
            let mut links = 0;
            let mut text = 0usize;
            while let Some(row) = entries.next_element::<Row>()? {
                let count = row.uses.len() + row.provides.len();
                rows += 1;
                links += count;
                text = text.saturating_add(count.saturating_mul(row.source.len()));
                if rows > MAX_LINKS || links > MAX_LINKS || text > MAX_LINK_TEXT {
                    return Err(A::Error::custom("dependency limit exceeded"));
                }
            }
            Ok(())
        }
    }

    fn check<'de, D: Deserializer<'de>>(de: D) -> std::result::Result<(), D::Error> {
        de.deserialize_seq(Rows)
    }

    if bytes.len() >= MAX_LINKS && bytes.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'{') {
        serde_json::from_slice::<Counts>(bytes).map_err(|_| Error::invalid(name,
            "invalid JSON or dependencies exceed 250000 rows, 250000 links or 32 MiB of repeated references"))?;
    }
    Ok(())
}

/// The most cryptographic assets of one document that are read.
const MAX_ASSETS: usize = 500_000;
/// How deep components may lie in components.
const MAX_NESTING: usize = 32;
/// The most different cipher suites of one document that are taken apart
/// into their algorithms. The registry of TLS holds a few hundred.
const MAX_SUITES: usize = 2_000;
/// The most algorithms added for the cipher suites of one document. Past
/// it a suite still gives its algorithms, without a new place for them.
const MAX_DERIVED: usize = 20_000;
/// The most names that were not recognised which the document lists itself.
/// How many more there are stands behind them.
const MAX_NAMES: usize = 100;
/// The start of the identifier given to an asset that has none.
const GIVEN_REF: &str = "qnsqy-cbom/listed/";
/// The option that says the inventory was read from a document.
pub const SOURCE_OPTION: &str = "source";
/// The value of that option.
pub const SOURCE_DOCUMENT: &str = "document";
/// The option that counts the different cipher suites, groups and signature
/// schemes that were not taken apart into their algorithms, when there are any.
pub const SUITES_LEFT_WHOLE: &str = "document.cipherSuitesNotTakenApart";

/// The start of the names of the rules that ask for a look.
const REVIEW_RULES: &str = "review/";

/// The start of the names of the rules of a policy.
const POLICY_RULES: &str = "policy/";

/// Properties that the writer derives from the asset itself. They are not
/// kept as properties of the asset when a document of this tool is read
/// back: the writer makes them again.
const DERIVED: &[&str] = &[
    "managed",
    "basis",
    "evidence",
    "quantum",
    "fips",
    "fips.basis",
    cyclonedx::NIST_DATES,
    cyclonedx::NIST_DATES_UP_TO_1_2_0,
    "finding",
    cyclonedx::PARTS,
    cyclonedx::KEY_BITS,
    cyclonedx::TAG_BITS,
    cyclonedx::LIBRARY,
    "occurrences.total",
    "x509.serialNumber",
    cyclonedx::WHOLE_SHA256,
    "x509.state",
    "sha256",
];

/// A document that was read.
#[derive(Debug)]
pub struct Document {
    /// The document, with an identifier on every cryptographic asset
    pub json: Value,
    /// Its CycloneDX version
    pub spec: SpecVersion,
    /// Its cryptographic assets in this tool's model
    pub inventory: Inventory,
    /// How many cryptographic assets it lists
    pub assets: usize,
    /// How many of them another tool wrote
    pub of_other_tools: usize,
    /// Names of algorithms that this tool does not know
    pub not_recognised: Vec<String>,
    /// How many secrets stood in it. They are left out of `json`
    pub secrets_left_out: usize,
}

impl Document {
    /// The original fields alongside the inventory, including nested assets.
    pub(crate) fn listed_assets(&self) -> BTreeMap<&str, &Value> {
        let mut components = Vec::new();
        gather(self.json.get("components"), 0, &mut components);
        components
            .into_iter()
            .filter_map(|c| Some((parts::bom_ref(c)?, c)))
            .collect()
    }
}

fn text<'a>(value: Option<&'a Value>, key: &str) -> Option<&'a str> {
    value?.get(key)?.as_str()
}

fn owned(value: Option<&Value>, key: &str) -> Option<String> {
    text(value, key).map(str::to_string)
}

fn strings(value: Option<&Value>, key: &str) -> Vec<String> {
    value
        .and_then(|v| v.get(key))
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// A property this tool wrote on a component, by its name without the prefix.
fn own_property<'a>(component: &'a Value, name: &str) -> Option<&'a str> {
    parts::property(component, &format!("{PROPERTY_PREFIX}{name}"))
}

fn own_properties<'a>(component: &'a Value, name: &str) -> Vec<&'a str> {
    parts::properties(component, &format!("{PROPERTY_PREFIX}{name}"))
}

/// Every identifier in use in a list of components and the lists inside.
fn collect_refs(list: Option<&Value>, depth: usize, taken: &mut BTreeSet<String>) {
    if depth > MAX_NESTING {
        return;
    }
    for component in list.and_then(Value::as_array).into_iter().flatten() {
        if let Some(reference) = parts::bom_ref(component) {
            taken.insert(reference.to_string());
        }
        collect_refs(component.get("components"), depth + 1, taken);
    }
}

/// Whether components stand inside one another deeper than this tool reads.
fn too_deep(list: Option<&Value>, depth: usize) -> bool {
    list.and_then(Value::as_array).is_some_and(|list| {
        !list.is_empty()
            && (depth > MAX_NESTING
                || list
                    .iter()
                    .any(|component| too_deep(component.get("components"), depth + 1)))
    })
}

/// How many cryptographic assets a list of components and the lists inside
/// it hold. Nothing is stored: a document with more assets than this tool
/// reads is refused before anything is built from it.
fn count_assets(list: Option<&Value>, depth: usize) -> usize {
    if depth > MAX_NESTING {
        return 0;
    }
    let mut count = 0usize;
    for component in list.and_then(Value::as_array).into_iter().flatten() {
        if is_asset(component) {
            count = count.saturating_add(1);
        }
        count = count.saturating_add(count_assets(component.get("components"), depth + 1));
    }
    count
}

/// Give every cryptographic asset an identifier, so that a finding can
/// point at it.
fn give_refs(
    list: Option<&mut Value>,
    depth: usize,
    taken: &mut BTreeSet<String>,
    next: &mut usize,
) {
    if depth > MAX_NESTING {
        return;
    }
    for component in list.and_then(Value::as_array_mut).into_iter().flatten() {
        if is_asset(component) {
            let missing = parts::bom_ref(component).is_none_or(str::is_empty);
            if missing {
                let given = loop {
                    *next += 1;
                    let candidate = format!("{GIVEN_REF}{next}");
                    if taken.insert(candidate.clone()) {
                        break candidate;
                    }
                };
                if let Some(object) = component.as_object_mut() {
                    object.insert("bom-ref".to_string(), Value::from(given));
                }
            }
        }
        give_refs(component.get_mut("components"), depth + 1, taken, next);
    }
}

/// Every cryptographic asset in a list of components and the lists inside.
fn gather<'a>(list: Option<&'a Value>, depth: usize, out: &mut Vec<&'a Value>) {
    if depth > MAX_NESTING {
        return;
    }
    for component in list.and_then(Value::as_array).into_iter().flatten() {
        if is_asset(component) && out.len() < MAX_ASSETS {
            out.push(component);
        }
        gather(component.get("components"), depth + 1, out);
    }
}

/// The tools that the document says made it.
fn tools(json: &Value) -> impl Iterator<Item = &Value> {
    let tools = json.pointer("/metadata/tools");
    // The list of 1.4, and the object with components of 1.5 and later.
    let list = tools.and_then(Value::as_array).or_else(|| {
        tools
            .and_then(|t| t.get("components"))
            .and_then(Value::as_array)
    });
    list.into_iter().flatten()
}

/// The names of the tools that the document says made it.
fn tool_names(json: &Value) -> Vec<String> {
    let mut names: Vec<String> = tools(json)
        .filter_map(|tool| tool.get("name").and_then(Value::as_str))
        .filter(|name| !name.is_empty() && name.len() <= 100)
        .map(str::to_string)
        .collect();
    names.dedup();
    names.truncate(8);
    names
}

/// The seconds since 1970 of a time as CycloneDX writes it.
pub(crate) fn seconds_of(time: &str) -> Option<i64> {
    OffsetDateTime::parse(time.trim(), &Rfc3339)
        .ok()
        .map(OffsetDateTime::unix_timestamp)
}

fn fingerprint(value: Option<&Value>) -> Option<Fingerprint> {
    let hex = text(value, "content")?;
    // The model names the algorithm of a fingerprint with a fixed word.
    let alg = match text(value, "alg")? {
        "SHA-256" => "SHA-256",
        "SHA-1" => "SHA-1",
        "SHA-384" => "SHA-384",
        "SHA-512" => "SHA-512",
        _ => return None,
    };
    Some(Fingerprint {
        alg,
        hex: hex.to_string(),
    })
}

/// The links of an asset to other assets: the field of 1.7, or the
/// properties this tool writes in 1.6, which has no such field.
fn related(properties: Option<&Value>, component: &Value) -> Vec<Related> {
    let listed: Vec<Related> = properties
        .and_then(|p| p.get("relatedCryptographicAssets"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|entry| {
            Some(Related::new(
                text(Some(entry), "type")?,
                text(Some(entry), "ref")?,
            ))
        })
        .collect();
    if !listed.is_empty() {
        return listed;
    }
    let prefix = format!("{PROPERTY_PREFIX}related.");
    component
        .get("properties")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|p| {
            let role = text(Some(p), "name")?.strip_prefix(&prefix)?;
            Some(Related::new(role, text(Some(p), "value")?))
        })
        .collect()
}

fn certificate_state(word: &str) -> Option<CertState> {
    Some(match word {
        "pre-activation" => CertState::PreActivation,
        "active" => CertState::Active,
        "suspended" => CertState::Suspended,
        "deactivated" => CertState::Deactivated,
        "revoked" => CertState::Revoked,
        "destroyed" => CertState::Destroyed,
        _ => return None,
    })
}

fn key_state(word: &str) -> Option<KeyState> {
    Some(match word {
        "pre-activation" => KeyState::PreActivation,
        "active" => KeyState::Active,
        "suspended" => KeyState::Suspended,
        "deactivated" => KeyState::Deactivated,
        "compromised" => KeyState::Compromised,
        "destroyed" => KeyState::Destroyed,
        _ => return None,
    })
}

/// What a field said that the name contradicts: the reason a component is
/// not identified.
type Contradiction = std::result::Result<(), String>;

/// Take a value of a field: filled in where the name left it open, and a
/// contradiction (`Err(())`) where the name states another one.
fn take<T: PartialEq>(held: &mut Option<T>, said: Option<T>) -> std::result::Result<(), ()> {
    match (held.as_ref(), said) {
        (None, Some(value)) => {
            *held = Some(value);
            Ok(())
        }
        (Some(have), Some(value)) if *have != value => Err(()),
        _ => Ok(()),
    }
}

/// The value of `parameterSetIdentifier`, read the way this tool writes it
/// for the family: a size, or the name of the set without the family in
/// front (`768` for ML-KEM-768, `87` for HashML-DSA-87, `SHA2-128s` for
/// SLH-DSA-SHA2-128s), or the name of the set with its family
/// (`ML-KEM-768`). A value read this way fills in what the name left open,
/// and one that differs from what the name states is a contradiction. For
/// the families read here, a value that cannot be read this way (`999`
/// beside ML-KEM, `512 bits`, `512` beside AES) is a contradiction too: the
/// document says something that the name does not explain. White space
/// around the value is taken off, and an empty value says nothing.
fn refine_parameter_set(spec: &mut AlgorithmSpec, set: &str) -> Contradiction {
    let set = set.trim();
    if set.is_empty()
        || spec
            .parameter_set
            .as_deref()
            .is_some_and(|held| held.eq_ignore_ascii_case(set))
    {
        return Ok(());
    }
    let number = set.parse::<u32>().ok();
    // The number at the end of a set (`HashML-DSA-87`), when it has one.
    let ending = |held: Option<&str>| {
        held.and_then(|s| s.rsplit('-').next())
            .and_then(|n| n.parse::<u32>().ok())
    };
    // The set of SLH-DSA without its prefix (`SHA2-128s`).
    let tail = |held: &str| {
        held.strip_prefix("HashSLH-DSA-")
            .or_else(|| held.strip_prefix("SLH-DSA-"))
            .map(str::to_string)
    };
    // A size in a range, taken; any other value is not read.
    let size =
        |held: &mut Option<u32>, fits: &dyn Fn(u32) -> bool| match number.filter(|n| fits(*n)) {
            Some(n) => take(held, Some(n)),
            None => Err(()),
        };
    let taken = match spec.family {
        // A key that is far too small is the very thing to report, so
        // every size from 128 bits up is taken. A smaller number is a group
        // number, a version or a count (`19` beside `DH`), and is not read.
        // The hash the name states agrees (`RSA-PSS-SHA-256` beside
        // `SHA-256`); another hash is a contradiction.
        Family::Rsa | Family::Dsa | Family::Dh | Family::ElGamal => match names::digest(set) {
            Some(said) if spec.digest == Some(said) => Ok(()),
            Some(_) => Err(()),
            // The size that the entry was read with, however small
            // (`own_name_with_a_size`).
            None if number.is_some() && number == spec.key_bits => Ok(()),
            None => size(&mut spec.key_bits, &|n| {
                (names::MIN_KEY_BITS..=65_536).contains(&n)
            }),
        },
        Family::Aes | Family::Camellia | Family::Aria | Family::Twofish | Family::Serpent => {
            size(&mut spec.key_bits, &|n| matches!(n, 128 | 192 | 256))
        }
        Family::Rc2 | Family::Rc4 | Family::Blowfish | Family::Cast5 => {
            size(&mut spec.key_bits, &|n| (40..=448).contains(&n))
        }
        // The key of DES has 56 bits, 64 with its parity bits (FIPS 46-3),
        // and 40 in the versions for export.
        Family::Des => match number {
            Some(56 | 64) => take(&mut spec.key_bits, Some(56)),
            _ => size(&mut spec.key_bits, &|n| n == 40),
        },
        family @ (Family::Rc5 | Family::Rc6 | Family::Cast6 | Family::Salsa20) => {
            size(&mut spec.key_bits, &|n| names::cipher_key_size(family, n))
        }
        Family::MlKem | Family::MlDsa => {
            let (allowed, prefix): (&[u32], &str) = if spec.family == Family::MlKem {
                (&[512, 768, 1024], "ML-KEM")
            } else {
                (&[44, 65, 87], "ML-DSA")
            };
            // A size alone, or the name of a set of the same family. The
            // name says the pre-hash form or not; a size does not.
            let said: Option<(u32, Option<bool>)> = match number {
                Some(n) => allowed.contains(&n).then_some((n, None)),
                None => names::parse(set)
                    .filter(|read| read.family == spec.family)
                    .and_then(|read| read.parameter_set)
                    .and_then(|read| {
                        ending(Some(&read))
                            .filter(|n| allowed.contains(n))
                            .map(|n| (n, Some(read.starts_with("Hash"))))
                    }),
            };
            let held_prehash = spec
                .parameter_set
                .as_deref()
                .is_some_and(|held| held.starts_with("Hash"));
            match said {
                None => Err(()),
                Some((_, Some(prehash))) if prehash != held_prehash => Err(()),
                // The hash of a pre-hash form that the set names: another one
                // than the name's is a contradiction.
                Some(_)
                    if number.is_none()
                        && take(
                            &mut spec.digest,
                            names::parse(set).and_then(|read| read.digest),
                        )
                        .is_err() =>
                {
                    Err(())
                }
                Some((n, _)) => match (
                    spec.parameter_set.as_deref(),
                    ending(spec.parameter_set.as_deref()),
                ) {
                    (None, _) => {
                        spec.parameter_set = Some(format!("{prefix}-{n}"));
                        Ok(())
                    }
                    // `HashML-DSA` with no set: the set is filled in.
                    (Some(held), None) => {
                        spec.parameter_set = Some(format!("{held}-{n}"));
                        Ok(())
                    }
                    (Some(_), Some(have)) if have != n => Err(()),
                    _ => Ok(()),
                },
            }
        }
        // The set the name states, written without its hash (`128s` beside
        // `SLH-DSA-SHA2-128s`), agrees; another size or letter is a
        // contradiction, below.
        Family::SlhDsa
            if spec
                .parameter_set
                .as_deref()
                .and_then(tail)
                .and_then(|held| held.rsplit('-').next().map(str::to_string))
                .is_some_and(|end| end.eq_ignore_ascii_case(set)) =>
        {
            Ok(())
        }
        Family::SlhDsa => {
            // The name of a set with its family says the pre-hash form or
            // not, and its hash; the set alone (`SHA2-128s`) does not.
            let by_name = names::parse(set).filter(|read| read.family == Family::SlhDsa);
            let prehash = |held: &str| held.starts_with("Hash");
            let other_form = by_name.as_ref().is_some_and(|read| {
                let forms = (spec.parameter_set.as_deref(), read.parameter_set.as_deref());
                matches!(forms, (Some(held), Some(said)) if prehash(held) != prehash(said))
                    || take(&mut spec.digest, read.digest).is_err()
            });
            let said = names::parse(&format!("SLH-DSA-{set}"))
                .or(by_name)
                .and_then(|read| read.parameter_set);
            let said_tail = said.as_deref().and_then(tail);
            match (spec.parameter_set.clone(), said_tail) {
                _ if other_form => Err(()),
                (_, None) => Err(()),
                (None, Some(_)) => {
                    spec.parameter_set = said;
                    Ok(())
                }
                (Some(held), Some(said_tail)) => match tail(&held) {
                    Some(held_tail) if held_tail != said_tail => Err(()),
                    Some(_) => Ok(()),
                    // `HashSLH-DSA` with no set: the set is filled in.
                    None => {
                        spec.parameter_set = Some(format!("{held}-{said_tail}"));
                        Ok(())
                    }
                },
            }
        }
        // A digest length: the name of the hash where the name left it
        // open (as before), compared where the name states one.
        Family::Sha2 | Family::Sha3 => {
            let written = if spec.family == Family::Sha2 {
                format!("SHA-{set}")
            } else {
                format!("SHA3-{set}")
            };
            let said = names::digest(set)
                .or_else(|| names::digest(&written))
                .map(HashAlg::spec)
                .filter(|read| read.family == spec.family);
            if spec.key_bits.is_none() && spec.parameter_set.is_none() {
                match said {
                    Some(read) => {
                        *spec = read;
                        Ok(())
                    }
                    None => Err(()),
                }
            } else {
                match (number, said) {
                    (Some(n), _) if spec.key_bits == Some(n) => Ok(()),
                    (None, Some(read)) if read == *spec => Ok(()),
                    _ => Err(()),
                }
            }
        }
        // A curve beside an algorithm on curves (`secp112r1`, as this tool
        // writes a curve it holds only by name, or `P-256`), read as a curve
        // in a name is (`take_curve`): it fills in the curve the name left
        // open, and another curve is a contradiction. Shaped like a curve
        // held only by name, but no table holds it (`secp160r3`): it is
        // said, never taken for a curve. Any other value is left unused, as
        // before.
        Family::Ec | Family::Ecdsa | Family::Ecdh | Family::Ecies => {
            names::curve_text(set).map_or(Ok(()), |read| take_curve(spec, read))
        }
        // The curve of `Dual_EC_DRBG`, in the same way.
        Family::Drbg => match names::curve(set) {
            Some(curve) if generators::runs_on(spec, curve) => take(&mut spec.curve, Some(curve)),
            _ => Ok(()),
        },
        _ => Ok(()),
    };
    taken.map_err(|()| format!("its field parameterSetIdentifier says {set}"))
}

/// Take the curve that a field states into an algorithm on curves, read as
/// a curve in a name is (`names::curve_text`): it fills in the curve the
/// name left open, and the same curve agrees. `Err` for another curve, for
/// a curve held only by its name beside one this tool names (it is never
/// one of them), and for a name in the shape of a curve that no table
/// holds.
fn take_curve(spec: &mut AlgorithmSpec, read: CurveText) -> std::result::Result<(), ()> {
    match (read, spec.curve, spec.parameter_set.as_deref()) {
        (CurveText::Named(curve), None, None) => spec.curve = Some(curve),
        (CurveText::Named(curve), Some(have), _) if have == curve => {}
        (CurveText::Held(named), None, None) => spec.parameter_set = Some(named),
        (CurveText::Held(named), None, Some(held)) if held.eq_ignore_ascii_case(&named) => {}
        _ => return Err(()),
    }
    Ok(())
}

/// The same curve in its other form: edwards25519 and Curve25519,
/// edwards448 and Curve448.
fn twin(curve: Curve) -> Option<Curve> {
    match curve {
        Curve::Ed25519 => Some(Curve::Curve25519),
        Curve::Curve25519 => Some(Curve::Ed25519),
        Curve::Ed448 => Some(Curve::Curve448),
        Curve::Curve448 => Some(Curve::Ed448),
        _ => None,
    }
}

/// The curve in a field beside the name ("ellipticCurve" in 1.7, "curve" in
/// 1.6), read with the tables that read a curve in a name
/// (`names::curve_text`): filled in where the name left it open, and a
/// contradiction where the name, or the other field, states another curve.
/// A curve that this tool holds only by its name (`secp160r1`) is never one
/// of the curves it names, so beside a named curve it is a contradiction
/// too. A name in the shape of a curve that no table holds (`secp112r3`) is
/// said, never passed over and never taken for a curve.
fn refine_curve(spec: &mut AlgorithmSpec, key: &str, value: &str) -> Contradiction {
    let said = || Err(format!("its field {key} says {}", value.trim()));
    if value.trim().is_empty() {
        return Ok(());
    }
    // The curve that the name states, as this tool writes it into the field: a
    // curve that is held by one of its names can have another one there
    // (`c2pnb176v1`, `wap-wsg-idm-ecid-wtls3`).
    let own = registry::elliptic_curve(spec);
    let written = value.trim();
    if own.as_deref().is_some_and(|own| {
        let alone = own.split_once('/').map_or(own, |(_, curve)| curve);
        own.eq_ignore_ascii_case(written) || alone.eq_ignore_ascii_case(written)
    }) {
        return Ok(());
    }
    let read = names::curve_text(value);
    match spec.family {
        Family::Ec | Family::Ecdsa | Family::Ecdh | Family::Ecies => {
            if let Some(read) = read {
                if take_curve(spec, read).is_err() {
                    return said();
                }
            }
        }
        // The Edwards and Montgomery curves, for the families that have no
        // others.
        Family::EdDsa | Family::Xdh => {
            let edwards = spec.family == Family::EdDsa;
            let own = |curve: Curve| {
                if edwards {
                    matches!(curve, Curve::Ed25519 | Curve::Ed448)
                } else {
                    matches!(curve, Curve::Curve25519 | Curve::Curve448)
                }
            };
            match read {
                Some(CurveText::Named(curve)) if own(curve) => {
                    if take(&mut spec.curve, Some(curve)).is_err() {
                        return said();
                    }
                }
                // The same curve in its other form is no contradiction, and
                // it is not taken either.
                Some(CurveText::Named(curve)) if twin(curve).is_some_and(own) => {
                    if spec.curve.is_some_and(|have| Some(have) != twin(curve)) {
                        return said();
                    }
                }
                // Another curve, one held only by its name, or a name of a
                // curve that no table holds.
                Some(_) => return said(),
                None => {}
            }
        }
        // Dual_EC_DRBG is the one generator that runs on a curve.
        Family::Drbg => match read {
            Some(CurveText::Named(curve)) if generators::runs_on(spec, curve) => {
                if take(&mut spec.curve, Some(curve)).is_err() {
                    return said();
                }
            }
            _ => return said(),
        },
        // Families whose own curve this tool does not compare.
        Family::Sm2 | Family::Gost3410 | Family::Hybrid | Family::Unknown => {}
        // A family that has no curve (RSA, ML-KEM, a cipher, a hash): a
        // curve beside it is something the name does not explain.
        _ => return said(),
    }
    Ok(())
}

/// The mode in the field beside the name, read with the table of modes as
/// exactly one word (`names::mode_word`). Beside a cipher it fills in the
/// mode the name left open; the mode the name states agrees, also as this
/// tool writes it (`cbc` for CBC with an HMAC, `other` for a mode the
/// schema does not list); another mode is a contradiction. Beside a family
/// that has no mode, a mode is something the name does not explain, except
/// ECB beside RSA, the way Java writes RSA (`RSA/ECB/PKCS1Padding`). A value
/// the table does not hold is said by a property (`mode_not_recognised`);
/// a value that says nothing (`unknown`, `says_nothing`) is an absent field.
fn refine_mode(spec: &mut AlgorithmSpec, value: &str) -> Contradiction {
    let value = value.trim();
    let said = || Err(format!("its field mode says {value}"));
    if says_nothing(value) || spec.family == Family::Unknown {
        return Ok(());
    }
    let other = value.eq_ignore_ascii_case("other");
    let read = names::mode_word(value);
    if names::has_modes(spec.family) {
        match (read, spec.mode) {
            (Some(mode), None) => spec.mode = Some(mode),
            (Some(mode), Some(held)) if held == mode || held.cdx().eq_ignore_ascii_case(value) => {}
            (None, Some(held)) if other && held.cdx() == "other" => {}
            (Some(_), Some(_)) => return said(),
            (None, Some(_)) if other => return said(),
            (None, _) => {}
        }
    } else if (read.is_some() || other) && !(spec.family == Family::Rsa && read == Some(Mode::Ecb))
    {
        return said();
    }
    Ok(())
}

/// The fields beside the name of a combination of algorithms. The set of
/// one of its parts (`768` or `ML-KEM-768` beside `X25519MLKEM768`), and a
/// curve of one of its parts in any field that can hold a curve, agree with
/// it. A curve or a parameter set that the name does not name contradicts
/// it (`ML-KEM-768+X25519` with the curve P-256 or the set 512).
fn combination_fields(name: &str, properties: Option<&Value>) -> Contradiction {
    let pieces: Vec<String> = name
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|piece| !piece.is_empty())
        .map(str::to_ascii_uppercase)
        .collect();
    let curves: Vec<CurveText> = name
        .split('+')
        .chain([name])
        .filter_map(|part| {
            names::curve(part)
                .map(CurveText::Named)
                .or_else(|| names::curve_text(part))
        })
        .collect();
    let sets = names::combination_sets(name);
    for key in ["parameterSetIdentifier", "ellipticCurve", "curve"] {
        let Some(value) = text(properties, key)
            .map(str::trim)
            .filter(|value| !value.is_empty())
        else {
            continue;
        };
        // The curve in any spelling of the tables (`x963/ansip384r1`).
        let curve_of_a_part = names::curve_text(value).is_some_and(|read| match read {
            CurveText::Named(curve) => {
                curves.contains(&CurveText::Named(curve))
                    || twin(curve).is_some_and(|other| curves.contains(&CurveText::Named(other)))
            }
            CurveText::Held(_) => curves.contains(&read),
            CurveText::Unread => false,
        });
        // The value is read as it would be beside that part alone.
        let set_of_a_part = key == "parameterSetIdentifier"
            && sets.iter().any(|set| {
                names::parse(set).is_some_and(|part| {
                    let mut read = AlgorithmSpec::new(part.family);
                    refine_parameter_set(&mut read, value).is_ok()
                        && read.parameter_set == part.parameter_set
                })
            });
        let named =
            pieces.contains(&value.to_ascii_uppercase()) || curve_of_a_part || set_of_a_part;
        if !named {
            return Err(format!("its field {key} says {value}"));
        }
    }
    // The family of one of its parts agrees; a family of none of them (AES
    // beside X25519MLKEM768) is a contradiction. One this tool does not know
    // is said by a property (`family_not_recognised`).
    if let Some(family) = text(properties, "algorithmFamily").map(str::trim) {
        let families = families_of(family);
        if !families.is_empty() && !names::combines_one_of(name, &families) {
            return Err(format!("its field algorithmFamily says {family}"));
        }
    }
    Ok(())
}

/// Whether a text is an object identifier in dotted form: two or more
/// numbers joined by dots, with no empty part and no leading zero.
fn dotted_number(text: &str) -> bool {
    let mut parts = 0_usize;
    for arc in text.split('.') {
        let digits = !arc.is_empty() && arc.bytes().all(|b| b.is_ascii_digit());
        if !digits || (arc.len() > 1 && arc.starts_with('0')) {
            return false;
        }
        parts = parts.saturating_add(1);
    }
    parts >= 2
}

/// Why an entry is not identified whose object identifier is no dotted
/// number.
fn not_a_dotted_number(name: &str, oid: &str) -> String {
    format!(
        "{name} (its object identifier {} is not a dotted number)",
        oid.escape_debug()
    )
}

/// Fill in what the name of an algorithm left open from the fields beside
/// it. A field never overrides what the name says: a field that is read
/// and states another value than the name, or than another field, is a
/// contradiction, and its reason is returned.
fn refine(spec: &mut AlgorithmSpec, name: &str, properties: Option<&Value>) -> Contradiction {
    if spec.family == Family::Hybrid {
        return combination_fields(name, properties);
    }
    let field = |key: &str| text(properties, key);
    let primitive = field("primitive");
    if let Some(set) = field("parameterSetIdentifier") {
        refine_parameter_set(spec, set)?;
    }
    for key in ["ellipticCurve", "curve"] {
        if let Some(value) = field(key) {
            refine_curve(spec, key, value)?;
        }
    }
    if let Some(mode) = field("mode") {
        // PCBC is a mode, and none that this tool holds: a field that names
        // one of the others does not agree with it.
        if names::says_pcbc(name) && names::mode_word(mode).is_some() {
            return Err(format!("its field mode says {}", mode.trim()));
        }
        refine_mode(spec, mode)?;
    }
    let family = field("algorithmFamily")
        .map(str::trim)
        .filter(|family| !family.is_empty());
    let another_family = || {
        Err(format!(
            "its field algorithmFamily says {}",
            family.unwrap_or("")
        ))
    };
    if spec.family == Family::Rsa {
        // What the fields say RSA is used for: the family of the registry
        // (1.7), else the padding with the primitive.
        let by_family = match family {
            Some("RSASSA-PKCS1") => Some(RsaScheme::Pkcs1v15Signature),
            Some("RSAES-PKCS1") => Some(RsaScheme::Pkcs1v15Encryption),
            Some("RSASSA-PSS") => Some(RsaScheme::Pss),
            Some("RSAES-OAEP") => Some(RsaScheme::Oaep),
            _ => None,
        };
        let padding = field("padding")
            .map(str::trim)
            .filter(|padding| !says_nothing(padding));
        let lower = padding.map(str::to_ascii_lowercase);
        let beside = by_family.or(match (lower.as_deref(), primitive) {
            (Some("oaep"), _) => Some(RsaScheme::Oaep),
            (Some("raw"), _) if spec.digest.is_none() => Some(RsaScheme::NoPadding),
            (Some("pkcs1v15"), Some("signature")) => Some(RsaScheme::Pkcs1v15Signature),
            (Some("pkcs1v15"), Some("pke")) => Some(RsaScheme::Pkcs1v15Encryption),
            _ => None,
        });
        // The registry gives signing and encrypting with the padding of
        // PKCS #1 version 1.5 one name, `RSA-PKCS1-1.5`, and tells them
        // apart by these fields. So they decide when the name leaves the
        // use open, and only then. A family of the registry that says
        // another use than the name: the component contradicts itself.
        // A name that writes PKCS #1 version 1.5 leaves open only which of its
        // two uses is meant, never OAEP or PSS.
        if let Some(scheme) = beside {
            let v15 = |scheme: RsaScheme| {
                matches!(
                    scheme,
                    RsaScheme::Pkcs1v15Signature
                        | RsaScheme::Pkcs1v15Encryption
                        | RsaScheme::Pkcs1v15
                )
            };
            let open = spec.rsa_scheme.is_none_or(|held| {
                !names::rsa_use_stated(name) && (held == scheme || (v15(held) && v15(scheme)))
            });
            if open {
                spec.rsa_scheme = Some(scheme);
            } else if by_family.is_some() && spec.rsa_scheme != Some(scheme) {
                return another_family();
            }
        }
        // The name writes this padding, and neither it nor a family beside it
        // says whether it signs or encrypts: the primitive or the functions
        // state it.
        if spec.rsa_scheme == Some(RsaScheme::Pkcs1v15) {
            let of_primitive = match primitive {
                Some("pke" | "kem" | "key-wrap") => Some(Function::Encrypt),
                Some("signature") => Some(Function::Sign),
                _ => None,
            };
            let functions: Vec<Function> = strings(properties, "cryptoFunctions")
                .iter()
                .filter_map(|word| Function::from_cdx(word))
                .chain(of_primitive)
                .collect();
            *spec = spec.clone().used_for(&functions);
        }
        // A padding of PKCS #1 that the scheme does not have (`oaep` beside
        // RSA-PSS; this tool writes `other` for PSS): the component
        // contradicts itself. Any other padding is said by a property
        // (`padding_not_recognised`).
        if let (Some(padding), Some(lower), Some(scheme)) = (padding, lower, spec.rsa_scheme) {
            let of_scheme = match scheme {
                RsaScheme::Pkcs1v15Signature
                | RsaScheme::Pkcs1v15Encryption
                | RsaScheme::Pkcs1v15 => "pkcs1v15",
                RsaScheme::Oaep => "oaep",
                // The name says nothing of a padding.
                RsaScheme::NoHash => lower.as_str(),
                RsaScheme::Pss => "other",
                RsaScheme::NoPadding => "raw",
            };
            if matches!(lower.as_str(), "pkcs1v15" | "oaep" | "other") && lower != of_scheme {
                return Err(format!("its field padding says {padding}"));
            }
        }
    }
    // An elliptic-curve algorithm of unstated use: the primitive says which.
    if spec.family == Family::Ec {
        match primitive {
            Some("signature") => spec.family = Family::Ecdsa,
            Some("key-agree") => spec.family = Family::Ecdh,
            _ => {}
        }
    }
    // The family of the registry beside the name: another family than the
    // name's is a contradiction. A family this tool does not know is said
    // by a property (`family_not_recognised`), not taken for one.
    if family.is_some_and(|family| family_says_another(spec, family)) {
        return another_family();
    }
    Ok(())
}

/// The families of this tool that a value of the field `algorithmFamily`
/// stands for: the families this tool writes under that family of the
/// registry (`ECDH`: ECDH and X25519 or X448; `SHA-3`: SHA-3 and SHAKE;
/// `AES`: AES and GMAC), else the family of the value read as a name
/// (`X25519`, `AES-256`). Empty for a value this tool does not know.
fn families_of(value: &str) -> Vec<Family> {
    let schemes = [
        None,
        Some(RsaScheme::Pkcs1v15Signature),
        Some(RsaScheme::Pss),
        Some(RsaScheme::Pkcs1v15Encryption),
        Some(RsaScheme::Oaep),
    ];
    let of_registry: Vec<Family> = Family::ALL
        .iter()
        .copied()
        .filter(|family| {
            schemes.iter().any(|scheme| {
                let mut probe = AlgorithmSpec::new(*family);
                probe.rsa_scheme = *scheme;
                registry::family(&probe).is_some_and(|name| name.eq_ignore_ascii_case(value))
            })
        })
        .collect();
    if !of_registry.is_empty() {
        return of_registry;
    }
    names::parse(value)
        .map(|spec| vec![spec.family])
        .unwrap_or_default()
}

/// Whether the field `algorithmFamily` names another family than the algorithm
/// read from the name. The registry of CycloneDX puts AES-CMAC, AES-GMAC and
/// AES-XCBC_MAC under the family AES (`AES[-(128|192|256)][-(GMAC|CMAC)]`,
/// `AES[-(128|192|256)][-(XCBC_MAC[_96])]`); an elliptic-curve key of unstated
/// use is any of ECDSA and ECDH, as for an identifier (`complete_from`); a key
/// on the curve SM2 is of the family SM2. A value this tool does not know is
/// no contradiction.
fn family_says_another(spec: &AlgorithmSpec, value: &str) -> bool {
    let named = families_of(value);
    if named.is_empty() {
        return false;
    }
    let elliptic = |family: Family| matches!(family, Family::Ec | Family::Ecdsa | Family::Ecdh);
    let agrees = |family: Family| {
        family == spec.family
            || (elliptic(family)
                && elliptic(spec.family)
                && (family == Family::Ec || spec.family == Family::Ec))
            || (family == Family::Aes
                && spec.family == Family::Cmac
                && spec
                    .parameter_set
                    .as_deref()
                    .is_some_and(|set| set == "AES" || set == "AES-XCBC"))
            || (family == Family::Sm2 && elliptic(spec.family) && spec.curve == Some(Curve::Sm2))
    };
    !named.into_iter().any(agrees)
}

/// A value of the field `algorithmFamily` that this tool does not know, as
/// it is said: "the family Ascon". `None` for a value it knows, and for no
/// value.
fn family_not_recognised(properties: Option<&Value>) -> Option<String> {
    text(properties, "algorithmFamily")
        .map(str::trim)
        .filter(|family| !family.is_empty() && families_of(family).is_empty())
        .map(|family| format!("the family {family}"))
}

/// A value of the field `mode` or `padding` that says nothing, like an
/// absent field: an empty one, and `unknown`, the document's own word for
/// "not known" in the schema's lists of modes and of paddings.
fn says_nothing(value: &str) -> bool {
    let value = value.trim();
    value.is_empty() || value.eq_ignore_ascii_case("unknown")
}

/// A mode in the field that the table of modes does not hold (`gcm-siv`),
/// and the schema's `other` beside a cipher whose name states no mode:
/// said, never guessed (`refine_mode` reads every other value). `None`
/// where the entry is not identified (its review says why), and for a value
/// that says nothing (`says_nothing`).
fn mode_not_recognised(spec: &AlgorithmSpec, properties: Option<&Value>) -> Option<String> {
    let value = text(properties, "mode")
        .map(str::trim)
        .filter(|value| !says_nothing(value))?;
    let other = value.eq_ignore_ascii_case("other");
    let said = spec.family != Family::Unknown
        && names::mode_word(value).is_none()
        && (!other || (names::has_modes(spec.family) && spec.mode.is_none()));
    said.then(|| format!("the mode {value}"))
}

/// A value of a curve field that no table reads as a curve (`foo`), and a
/// curve beside a family whose curves this tool does not compare that no
/// table of this tool holds: said, never passed over. `None` where the entry
/// is not identified (its review says why), and for a value that says
/// nothing (`says_nothing`).
fn curve_not_recognised(spec: &AlgorithmSpec, properties: Option<&Value>) -> Option<String> {
    if spec.family == Family::Unknown {
        return None;
    }
    ["ellipticCurve", "curve"]
        .into_iter()
        .filter_map(|key| text(properties, key).map(str::trim))
        .filter(|value| !says_nothing(value))
        .find(|value| matches!(names::curve_text(value), None | Some(CurveText::Unread)))
        .map(|value| format!("the curve {value}"))
}

/// A padding in the field that this tool does not use: said, never guessed
/// into a scheme. It uses `oaep` and `pkcs1v15` beside RSA (`refine`: they
/// decide a use the name leaves open, and one that the scheme of the name
/// does not have is a contradiction), `other` beside RSA-PSS (this tool
/// writes PSS so), `raw` beside RSA without a padding, and `pkcs5` and
/// `pkcs7` beside a cipher, words that say nothing in a cipher's name
/// (`AES/CBC/PKCS5Padding`). `None` where the entry is not identified (its
/// review says why), and for a value that says nothing (`says_nothing`).
fn padding_not_recognised(spec: &AlgorithmSpec, properties: Option<&Value>) -> Option<String> {
    let value = text(properties, "padding")
        .map(str::trim)
        .filter(|value| !says_nothing(value))?;
    let lower = value.to_ascii_lowercase();
    let used = match spec.family {
        Family::Unknown => true,
        Family::Rsa => match lower.as_str() {
            "oaep" | "pkcs1v15" => true,
            "other" => spec.rsa_scheme == Some(RsaScheme::Pss),
            "raw" => spec.rsa_scheme == Some(RsaScheme::NoPadding),
            _ => false,
        },
        family if names::has_modes(family) => matches!(lower.as_str(), "pkcs5" | "pkcs7"),
        _ => false,
    };
    (!used).then(|| format!("the padding {value}"))
}

/// The version of SSL or TLS that a document states: `1.2`, `TLSv1.2`,
/// `SSL 3.0`. Older documents of this tool have the number alone for SSL too,
/// and no TLS has the numbers 2.0 and 3.0.
fn tls_version(written: &str) -> Option<tlsconf::Version> {
    let short: String = written.split_whitespace().collect();
    match short.as_str() {
        "2.0" => Some(tlsconf::Version::Ssl2),
        "3.0" => Some(tlsconf::Version::Ssl3),
        _ => tlsconf::Version::parse(&short)
            .or_else(|| tlsconf::Version::parse(&format!("TLS{short}"))),
    }
}

/// What this tool writes after the names of the key exchanges that one IKE
/// proposal combines.
const IKE_COMBINED: &str = " (IKEv2, RFC 9370)";

/// Whether a name states a post-quantum algorithm combined with a classical
/// one, in a spelling this tool writes: the name of a TLS group, of an SSH
/// key exchange method or of an age recipient type, or names joined with
/// `+` of which one is post-quantum and one is a classical public-key
/// algorithm ("ML-KEM-768+X25519", "x25519+mlkem768 (IKEv2, RFC 9370)").
///
/// The name alone decides. A document can call anything a "combiner", and a
/// document can say that this tool wrote it: neither makes MD5 a
/// post-quantum algorithm.
fn names_a_combination(name: &str) -> bool {
    let name = name.trim();
    if name == "mlkem768x25519"
        || oids::composite_name(name).is_some()
        || tls_names::group(name).is_some_and(|spec| spec.family == Family::Hybrid)
        || ssh_names::kex(name).is_some_and(|spec| spec.family == Family::Hybrid)
    {
        return true;
    }
    // The `+` of SPHINCS+ is part of its name, not a joint of two names:
    // `SPHINCS+-secp112r1` is no combination, and is read by its parts.
    if name.to_ascii_uppercase().contains("SPHINCS+") {
        return false;
    }
    let words = name.strip_suffix(IKE_COMBINED).unwrap_or(name);
    let (mut post_quantum, mut classical, mut parts) = (false, false, 0_usize);
    for part in words.split('+') {
        let part = part.trim();
        parts = parts.saturating_add(1);
        let spec = names::parse(part)
            .or_else(|| tls_names::group(part))
            .or_else(|| ipsec::key_exchange(part));
        match spec.map(|spec| spec.class()) {
            Some(Class::PostQuantum | Class::PostQuantumOther) => post_quantum = true,
            Some(Class::ClassicalPublicKey) => classical = true,
            _ => return false,
        }
    }
    parts >= 2 && post_quantum && classical
}

/// The algorithm a component names, or one that is not identified: by what
/// the file said, or by the reason when the component contradicts itself.
#[cfg(test)]
fn algorithm_spec(
    name: &str,
    properties: Option<&Value>,
    oid: Option<&str>,
    managed: bool,
) -> AlgorithmSpec {
    read_algorithm(name, properties, oid, managed).unwrap_or_else(AlgorithmSpec::unknown)
}

/// The algorithm a component names: by its name, else by the family of the
/// registry, else by its object identifier. `Err` with the reason when the
/// component contradicts itself: its name, its identifier or its fields
/// name another algorithm or state another value. Such a component is not
/// identified, and never taken as the more favourable of the two.
fn read_algorithm(
    name: &str,
    properties: Option<&Value>,
    oid: Option<&str>,
    managed: bool,
) -> std::result::Result<AlgorithmSpec, String> {
    if managed {
        // This tool writes "Unknown (what the file said)".
        if name == "Unknown" {
            return Ok(AlgorithmSpec::new(Family::Unknown));
        }
        if let Some(label) = name
            .strip_prefix("Unknown (")
            .and_then(|rest| rest.strip_suffix(')'))
        {
            return Ok(AlgorithmSpec::unknown(label));
        }
    }
    // White space around an identifier is taken off before it is compared.
    // An identifier that is not a dotted number is said, not skipped.
    let oid = oid.map(str::trim).filter(|oid| !oid.is_empty());
    if let Some(written) = oid {
        if !dotted_number(written) {
            return Err(not_a_dotted_number(name, written));
        }
    }
    let contradicted = |by_identifier: &AlgorithmSpec| {
        format!(
            "{name} (its object identifier names {})",
            by_identifier.name()
        )
    };
    // A combination of a post-quantum and a classical algorithm is known by
    // its name, which no table of names may shorten, in a document of this
    // tool and in any other. The primitive "combiner" does not make one, and
    // neither does the marker of this tool: a document can state both of any
    // algorithm. A known identifier beside its name is that of the pair, or
    // it names another algorithm.
    if names_a_combination(name) {
        let spec = oids::composite(oids::composite_name(name).unwrap_or(name));
        if let Some(by_identifier) = oid.and_then(oids::algorithm) {
            if by_identifier != spec {
                return Err(contradicted(&by_identifier));
            }
        }
        combination_fields(name, properties).map_err(|reason| format!("{name} ({reason})"))?;
        return Ok(spec);
    }
    let read_by_name = names::parse(name);
    let by_identifier = oid.and_then(oids::algorithm);
    let read = read_by_name
        .clone()
        .or_else(|| text(properties, "algorithmFamily").and_then(names::parse))
        .or_else(|| by_identifier.clone());
    let Some(mut spec) = read else {
        // Not identified as a whole. What its words still say is kept: an
        // algorithm the name is about that is not approved in any of its
        // forms, and a weak one among them, are never lost.
        return Ok(not_identified(name, names::pieces(name), properties, None));
    };
    if read_by_name.is_none() {
        // A name that is not read as a whole, whose words name only other
        // algorithms than the family field or the identifier the component
        // is then identified by: the component contradicts itself.
        if let Some(reason) = words_say_another(name, &spec, properties) {
            return Err(format!("{name} ({reason})"));
        }
        // A field or an identifier never stands in for a name that is not
        // read as a whole and whose words name an algorithm.
        let pieces = names::pieces(name);
        if !pieces.named.is_empty() {
            return Ok(not_identified(
                name,
                pieces,
                properties,
                by_identifier.as_ref(),
            ));
        }
    }
    // A field that states another value than the name: the component
    // contradicts itself.
    refine(&mut spec, name, properties).map_err(|reason| format!("{name} ({reason})"))?;
    // An object identifier beside the name can say more than the name: "RSA"
    // with the identifier of MD5 with RSA is a signature over MD5. What the
    // identifier adds is taken. Where it names another algorithm than the
    // name does, the component contradicts itself.
    if let Some(by_identifier) = oid.and_then(oids::algorithm) {
        if !complete_from(&mut spec, &by_identifier, name) {
            return Err(contradicted(&by_identifier));
        }
    }
    Ok(spec)
}

/// Why a name that is not read as a whole contradicts the family field or
/// the object identifier its component is then identified by: its words
/// name algorithms, and none of them is of that family (`RSA-1024-FOO`
/// beside the family ML-KEM, or beside the identifier of AES-256-GCM).
/// `None` where a word names that family, and where no word names an
/// algorithm.
fn words_say_another(
    name: &str,
    read: &AlgorithmSpec,
    properties: Option<&Value>,
) -> Option<String> {
    let words: Vec<AlgorithmSpec> = names::pieces(name)
        .named
        .into_iter()
        .filter(|word| word.family != Family::Unknown)
        .collect();
    // The family field identifies the component where it is read.
    let family = text(properties, "algorithmFamily")
        .filter(|family| names::parse(family).is_some())
        .map(str::trim);
    let elliptic = |family: Family| matches!(family, Family::Ec | Family::Ecdsa | Family::Ecdh);
    let agrees = |word: &AlgorithmSpec| match family {
        Some(family) => !family_says_another(word, family),
        None => {
            word.family == read.family
                || (elliptic(word.family)
                    && elliptic(read.family)
                    && (word.family == Family::Ec || read.family == Family::Ec))
        }
    };
    if words.is_empty() || words.iter().any(agrees) {
        return None;
    }
    Some(match family {
        Some(family) => format!("its field algorithmFamily says {family}"),
        None => format!("its object identifier names {}", read.name()),
    })
}

/// What a component that contradicts itself keeps: the reading it is
/// identified by, as `read_algorithm` reads it (its name, else the family
/// of the registry in its field, else its object identifier), what the
/// words of a name that is not read as a whole say, and the readings of the
/// fields that name another algorithm than the reading it is identified by
/// (`ECDSA-secp112r1-SHA-1` beside the identifier of MD5 keeps the
/// weakness of MD5) or another curve for it (`ECDSA-P-256` beside the
/// curve `nist/K-163` keeps the weakness of that curve). A field adds to
/// what these give, made stricter; it
/// never takes away (`classify::standing`, `classify::weaknesses`,
/// `fips::of_algorithm`). The quantum finding and the class are those of
/// the reading it is identified by and of the words. `None` where nothing
/// is read.
fn contradicted_pieces(
    name: &str,
    properties: Option<&Value>,
    oid: Option<&str>,
) -> Option<Box<crate::model::Pieces>> {
    let by_name = names::parse(name);
    let mut pieces = if by_name.is_some() {
        crate::model::Pieces::default()
    } else {
        names::pieces(name)
    };
    let by_family = text(properties, "algorithmFamily").and_then(names::parse);
    let by_identifier = oid
        .map(str::trim)
        .filter(|oid| dotted_number(oid))
        .and_then(oids::algorithm);
    // A parameter set that is itself the name of an algorithm
    // (`ML-KEM-768` beside the set `MD5`) states that algorithm.
    let by_set = text(properties, "parameterSetIdentifier").and_then(names::parse);
    pieces.contradicted = by_name
        .or_else(|| by_family.clone())
        .or_else(|| by_identifier.clone())
        .map(Box::new);
    for read in [by_family, by_identifier, by_set].into_iter().flatten() {
        if pieces.contradicted.as_deref() != Some(&read) && !pieces.fields.contains(&read) {
            pieces.fields.push(read);
        }
    }
    // What a field states for the reading the component is identified by is
    // read as well: that reading on the curve of a curve field, and with the
    // mode of the mode field (`ECDSA-P-256` beside `nist/K-163` keeps what
    // `ECDSA-sect163k1` gives that is negative, `AES-128-CBC` beside the
    // mode `ecb` what `AES-128-ECB` gives).
    if let Some(identified) = pieces.contradicted.as_deref() {
        for read in stated_by_fields(identified, properties) {
            if read != *identified && !pieces.fields.contains(&read) {
                pieces.fields.push(read);
            }
        }
    }
    (pieces != crate::model::Pieces::default()).then(|| Box::new(pieces))
}

/// The readings that a curve field and the mode field state beside one
/// algorithm: that algorithm on the curve, a key on the curve where the
/// algorithm has none (`RSA-2048` beside `secp112r1` keeps what a key on
/// secp112r1 gives that is negative), and that algorithm with the mode.
fn stated_by_fields(identified: &AlgorithmSpec, properties: Option<&Value>) -> Vec<AlgorithmSpec> {
    let mut stated: Vec<AlgorithmSpec> = Vec::new();
    let on_curves = matches!(
        identified.family,
        Family::Ec | Family::Ecdsa | Family::Ecdh | Family::Ecies
    );
    for key in ["parameterSetIdentifier", "ellipticCurve", "curve"] {
        let Some(curve) = text(properties, key).and_then(names::curve_text) else {
            continue;
        };
        // An Edwards or Montgomery curve is no weak one, and a key on it is
        // of another family.
        let edwards = matches!(&curve, CurveText::Named(curve) if twin(*curve).is_some());
        if !on_curves && edwards {
            continue;
        }
        let mut read = if on_curves {
            identified.clone()
        } else {
            AlgorithmSpec::new(Family::Ec)
        };
        read.curve = None;
        read.parameter_set = None;
        if take_curve(&mut read, curve).is_ok() {
            stated.push(read);
        }
    }
    if names::has_modes(identified.family) {
        if let Some(mode) = text(properties, "mode").and_then(names::mode_word) {
            let mut read = identified.clone();
            read.mode = Some(mode);
            stated.push(read);
        }
    }
    stated
}

/// A component whose name is not read as a whole: not identified, with the
/// reason where a word of the name gives one, and with what the runs of the
/// name say (`names::pieces`). A field or an identifier beside it never
/// stands in for the name. What they state for a run is added beside that
/// run as it is, where they agree with it: a size or a curve of the
/// parameter set, a curve field, the use of an RSA key that the family of
/// the registry states (`refine`), and what the identifier states
/// (`complete_from`). `DH-MD5` beside the parameter set 512 keeps DH with a
/// modulus of 512 bits. The assessment keeps only what is negative in each
/// run, so a field can only make the answer stricter.
fn not_identified(
    name: &str,
    mut pieces: crate::model::Pieces,
    properties: Option<&Value>,
    by_identifier: Option<&AlgorithmSpec>,
) -> AlgorithmSpec {
    let mut added: Vec<AlgorithmSpec> = Vec::new();
    for part in &pieces.named {
        let written = part.name();
        let mut said = part.clone();
        let mut tried = said.clone();
        if refine(&mut tried, &written, properties).is_ok() {
            said = tried;
        }
        if let Some(by_identifier) = by_identifier {
            let mut tried = said.clone();
            if complete_from(&mut tried, by_identifier, &written) {
                said = tried;
            }
        }
        if !pieces.named.contains(&said) && !added.contains(&said) {
            added.push(said);
        }
    }
    pieces.named.extend(added);
    let mut unread = AlgorithmSpec::unknown(unread_label(name).unwrap_or_else(|| name.to_string()));
    unread.pieces = (pieces != crate::model::Pieces::default()).then(|| Box::new(pieces));
    unread
}

/// What a name gives where a cipher suite stands in a list of suites and the
/// suite reader does not read it in full: one entry that is no one
/// algorithm, with what its runs of neighbours give and the reason.
/// A protocol entry of a document and a configuration file both use it, so
/// that such a name gets one answer in both places.
#[must_use]
pub fn unread_suite(name: &str) -> AlgorithmSpec {
    not_identified(name, names::pieces(name), None, None)
}

/// A name that is not read, with the reason, where a word of the name says
/// why (`PSS-SHA-256`: the word PSS could not be placed), and where its
/// words may combine a post-quantum and a classical algorithm (`EC-LMS`).
/// `None` where the name gives no such reason.
fn unread_label(name: &str) -> Option<String> {
    let combine = crate::assess::classify::may_combine(&names::pieces(name))
        .then_some("the name may combine a post-quantum and a classical algorithm");
    let why = match (names::why_not_read(name), combine) {
        (Some(why), Some(combine)) => format!("{why}; {combine}"),
        (Some(why), None) => why,
        (None, Some(combine)) => combine.to_string(),
        (None, None) => return None,
    };
    Some(format!("{name} ({why})"))
}

/// The fields of an algorithm entry that name or refine one algorithm.
const ONE_ALGORITHM_FIELDS: [&str; 6] = [
    "algorithmFamily",
    "parameterSetIdentifier",
    "ellipticCurve",
    "curve",
    "mode",
    "padding",
];

/// The reading of an algorithm entry whose name is where a cipher suite
/// stands (`tls_names::suite_name`). `None` for a name that is read as one
/// algorithm.
fn suite_entry(name: &str) -> Option<tls_names::SuiteName> {
    if names::parse(name).is_some() {
        return None;
    }
    tls_names::suite_name(name)
}

/// Whether a value is written in a name: its runs of letters and of digits
/// stand there one behind the other (`AES-256` and `256` in
/// `TLS_AES_256_GCM_SHA384`, and `SHA-384`).
fn written_in(name: &str, value: &str) -> bool {
    let cut = |text: &str| -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        let mut kind = None;
        for c in text.chars() {
            let this = c.is_ascii_alphanumeric().then(|| c.is_ascii_digit());
            if this.is_some() {
                match out.last_mut() {
                    Some(last) if this == kind => last.push(c.to_ascii_uppercase()),
                    _ => out.push(c.to_ascii_uppercase().to_string()),
                }
            }
            kind = this;
        }
        out
    };
    let (name, value) = (cut(name), cut(value));
    !value.is_empty() && name.windows(value.len()).any(|run| run == value.as_slice())
}

/// Whether a part of a cipher suite can have a field: a mode only a cipher,
/// a curve only an algorithm on curves. A size is that of a public key only
/// from 512 bits up: a smaller one is the size of the cipher or of the hash,
/// and `TLS_RSA_WITH_AES_128_CBC_SHA` beside 256 names no RSA key of 256
/// bits.
fn part_has(part: &AlgorithmSpec, key: &str, value: &str) -> bool {
    // In a suite with RSA key exchange the server is known by the key that
    // the exchange encrypts to: what a field says of that key is taken there,
    // once.
    if part.family == Family::Rsa && part.rsa_scheme.is_none() && key != "algorithmFamily" {
        return false;
    }
    let on_curves = matches!(part.family, Family::Ec | Family::Ecdsa | Family::Ecdh)
        && names::curve_text(value).is_some();
    let number = value.parse::<u32>().ok();
    match key {
        "algorithmFamily" => true,
        "parameterSetIdentifier" => match part.family {
            Family::Rsa | Family::Dsa | Family::Dh => number.is_some_and(|bits| bits >= 512),
            Family::Aes | Family::Camellia | Family::Aria | Family::Rc2 | Family::Rc4 => {
                number.is_some()
            }
            _ => on_curves,
        },
        "ellipticCurve" | "curve" => on_curves,
        "mode" => names::has_modes(part.family) && names::mode_word(value).is_some(),
        "padding" => {
            let field = json!({ "padding": value });
            (part.family == Family::Rsa || names::has_modes(part.family))
                && padding_not_recognised(part, Some(&field)).is_none()
        }
        _ => false,
    }
}

/// A cipher suite that is read in full, beside the fields and the object
/// identifier of its entry. A suite is several algorithms, and it stays a
/// suite: a value that its name writes, or that one of its parts states,
/// agrees; one that a part left open (the curve of ECDHE, the size of the RSA
/// key) is taken into that part. A mode, a padding or a curve that no table
/// reads comes back with the property that says so. `Err` with the reason for
/// a value that no part has, and for an identifier: a suite has none, so the
/// entry names two things.
#[allow(clippy::type_complexity)]
fn suite_beside(
    name: &str,
    suite: &tls_names::SuiteParts,
    properties: Option<&Value>,
    oid: Option<&str>,
) -> std::result::Result<(tls_names::SuiteParts, Vec<(&'static str, String)>), String> {
    let name = name.trim();
    if let Some(oid) = oid.map(str::trim).filter(|oid| !oid.is_empty()) {
        if !dotted_number(oid) {
            return Err(not_a_dotted_number(name, oid));
        }
        if let Some(read) = oids::algorithm(oid) {
            return Err(format!(
                "{name} (its object identifier names {})",
                read.name()
            ));
        }
    }
    let mut suite = suite.clone();
    let mut unread = Vec::new();
    for key in ONE_ALGORITHM_FIELDS {
        let Some(value) = text(properties, key).map(str::trim) else {
            continue;
        };
        if says_nothing(value)
            || written_in(name, value)
            || (key == "algorithmFamily" && families_of(value).is_empty())
        {
            continue;
        }
        let field = json!({ key: value });
        let mut agrees = false;
        for part in [
            &mut suite.key_exchange,
            &mut suite.authentication,
            &mut suite.cipher,
            &mut suite.mac,
        ]
        .into_iter()
        .flatten()
        {
            if !part_has(part, key, value) {
                continue;
            }
            let mut read = part.clone();
            // A family never changes what the suite says of a part.
            if refine(&mut read, &part.name(), Some(&field)).is_ok()
                && (key != "algorithmFamily" || read == *part)
            {
                *part = read;
                agrees = true;
            }
        }
        if agrees {
            continue;
        }
        match key {
            "mode" if names::mode_word(value).is_none() => {
                unread.push(("mode.notRecognised", format!("the mode {value}")));
            }
            "padding" => unread.push(("padding.notRecognised", format!("the padding {value}"))),
            "ellipticCurve" | "curve" if names::curve_text(value).is_none() => {
                unread.push(("curve.notRecognised", format!("the curve {value}")));
            }
            _ => return Err(format!("{name} (its field {key} says {value})")),
        }
    }
    Ok((suite, unread))
}

/// What an entry named by a cipher suite keeps where a field or an identifier
/// says something else (`suite_beside`): every part of the suite, and what
/// the field or the identifier states by itself.
fn contradicted_suite(
    suite: &tls_names::SuiteParts,
    properties: Option<&Value>,
    oid: Option<&str>,
) -> Box<crate::model::Pieces> {
    let named: Vec<AlgorithmSpec> = suite.algorithms().into_iter().cloned().collect();
    let mut fields: Vec<AlgorithmSpec> = Vec::new();
    let stated = text(properties, "algorithmFamily")
        .and_then(names::parse)
        .into_iter()
        .chain(oid.map(str::trim).and_then(oids::algorithm))
        .chain(text(properties, "parameterSetIdentifier").and_then(names::parse))
        .chain(
            named
                .iter()
                .flat_map(|part| stated_by_fields(part, properties)),
        );
    for read in stated {
        if !named.contains(&read) && !fields.contains(&read) {
            fields.push(read);
        }
    }
    Box::new(crate::model::Pieces {
        named,
        fields,
        ..crate::model::Pieces::default()
    })
}

/// What a cipher suite permits beyond its algorithms: no encryption, no
/// authentication of the server, keys weakened for export
/// (`tls_names::SuiteParts`). Each is kept as the reader of TLS settings
/// keeps it (`readers::tlsconf`: `tls.permits.null`, `tls.permits.anonymous`,
/// `tls.permits.export`, "names the suite ..."), so that the same findings
/// follow wherever the suite stands. The first suite that permits one gives
/// it, and one for integrity alone (RFC 9150) only where no other one does not
/// encrypt.
fn suite_permits(
    name: &str,
    parts: &tls_names::SuiteParts,
    permits: &mut Vec<(&'static str, String)>,
) {
    for (key, permitted) in [
        ("tls.permits.null", parts.null_cipher),
        ("tls.permits.anonymous", parts.anonymous),
        ("tls.permits.export", parts.export),
    ] {
        if !permitted {
            continue;
        }
        let said = format!("{}{name}", tls_names::NAMES_THE_SUITE);
        match permits.iter_mut().find(|(held, _)| *held == key) {
            None => permits.push((key, said)),
            // One that was meant to encrypt says more than one of RFC 9150.
            Some((_, first)) if tls_names::names_an_integrity_suite(first) => {
                if !parts.tls13 {
                    *first = said;
                }
            }
            Some(_) => {}
        }
    }
}

/// Take from the algorithm that an object identifier names what the name of
/// a component left open: the hash of a signature, the use of an RSA key,
/// the curve, the key size, the mode, the parameter set. `false` when the
/// two name different algorithms, or state different values for one of
/// these.
fn complete_from(spec: &mut AlgorithmSpec, by_identifier: &AlgorithmSpec, name: &str) -> bool {
    // A key of SM2 is carried under the identifier of every key on an
    // elliptic curve, with the curve of SM2 beside it: the two agree, and the
    // name says more.
    if spec.family == Family::Sm2 && by_identifier.family == Family::Ec {
        return by_identifier.parameter_set.is_none()
            && by_identifier.curve.is_none_or(|curve| curve == Curve::Sm2);
    }
    let elliptic = |family: Family| matches!(family, Family::Ec | Family::Ecdsa | Family::Ecdh);
    let same_family = spec.family == by_identifier.family
        || (elliptic(spec.family)
            && elliptic(by_identifier.family)
            && (spec.family == Family::Ec || by_identifier.family == Family::Ec));
    if !same_family {
        return false;
    }
    // XMSS: the identifier of XMSS^MT says several trees (the mark
    // "XMSSMT"), the one of XMSS says one tree. A registered set in the name
    // says which as well, and says more: the two agree, or the component
    // contradicts itself.
    if spec.family == Family::Xmss {
        let several = by_identifier.parameter_set.as_deref() == Some("XMSSMT");
        return match spec.parameter_set.as_deref() {
            Some(set) => set.to_ascii_uppercase().starts_with("XMSSMT") == several,
            None => {
                if several {
                    spec.parameter_set = Some("XMSSMT".to_string());
                }
                true
            }
        };
    }
    fn agree<T: PartialEq + Clone>(held: &mut Option<T>, other: &Option<T>) -> bool {
        match (&*held, other) {
            (Some(a), Some(b)) => a == b,
            (None, Some(b)) => {
                *held = Some(b.clone());
                true
            }
            _ => true,
        }
    }
    // The name of the registry for the padding of PKCS #1 version 1.5 leaves
    // the use of the key open: there the identifier decides.
    if spec.family == Family::Rsa
        && by_identifier.rsa_scheme.is_some()
        && !names::rsa_use_stated(name)
    {
        spec.rsa_scheme = by_identifier.rsa_scheme;
    }
    if spec.family == Family::Ec {
        spec.family = by_identifier.family;
    }
    agree(&mut spec.digest, &by_identifier.digest)
        && agree(&mut spec.rsa_scheme, &by_identifier.rsa_scheme)
        && agree(&mut spec.curve, &by_identifier.curve)
        && agree(&mut spec.key_bits, &by_identifier.key_bits)
        && agree(&mut spec.tag_bits, &by_identifier.tag_bits)
        && agree(&mut spec.mode, &by_identifier.mode)
        && agree(&mut spec.parameter_set, &by_identifier.parameter_set)
}

/// The property that says which links of an asset point at nothing, or at an
/// asset of another kind than the link names.
pub const LINK_TO_NOTHING: &str = "link.toNothing";
/// The property of an algorithm whose object identifier no table holds.
const OID_NOT_RECOGNISED: &str = "oid.notRecognised";
/// The same, on the certificate, the key or the other material that points at
/// such an algorithm.
const ALGORITHM_OID_NOT_RECOGNISED: &str = "algorithm.oid.notRecognised";
/// The property that says which links of an asset disagree with one another.
pub const LINKS_DISAGREE: &str = "link.disagree";

/// Whether the type of a link in `relatedCryptographicAssets` is this role.
/// CycloneDX 1.7 leaves the text open and gives `publicKey`, `privateKey`
/// and `algorithm` as examples: case and separators do not count.
#[must_use]
pub fn is_role(written: &str, role: &str) -> bool {
    let letters = |text: &str| -> String {
        text.chars()
            .filter(char::is_ascii_alphanumeric)
            .map(|c| c.to_ascii_lowercase())
            .collect()
    };
    letters(written) == letters(role)
}

/// The algorithm of a name of this tool that states a key size which is read
/// in no other name (`RSA-104`), where the entry states that size beside its
/// name ([`cyclonedx::KEY_BITS`]). It is taken only when the reading gives
/// the same name again.
fn own_name_with_a_size(name: &str, stated: &str) -> Option<AlgorithmSpec> {
    let bits: u32 = stated.parse().ok()?;
    // A size that the name has no place for, such as that of an HMAC.
    let beside = names::parse(name)
        .filter(|spec| spec.key_bits.is_none())
        .map(|spec| spec.bits(bits))
        .filter(|spec| spec.size_beside_the_name().is_some() && spec.name() == name);
    if beside.is_some() {
        return beside;
    }
    let words: Vec<&str> = name.split('-').collect();
    words.iter().enumerate().find_map(|(at, word)| {
        if *word != stated {
            return None;
        }
        let rest: Vec<&str> = words
            .iter()
            .enumerate()
            .filter(|(other, _)| *other != at)
            .map(|(_, word)| *word)
            .collect();
        let mut spec = names::parse(&rest.join("-"))?;
        let sized = matches!(
            spec.family,
            Family::Rsa | Family::Dsa | Family::Dh | Family::ElGamal
        );
        if !sized || spec.key_bits.is_some() {
            return None;
        }
        spec.key_bits = Some(bits);
        if spec.name() != name {
            // A default that the name does not write.
            spec.digest = None;
        }
        (spec.name() == name).then_some(spec)
    })
}

/// The algorithms that an entry of this tool names beside its own name
/// ([`cyclonedx::PARTS`]). A name that does not read back as it is written
/// is left out: it is never guessed at.
fn parts_of_an_entry(text: &str) -> Option<Box<crate::model::Pieces>> {
    let named: Vec<AlgorithmSpec> = text
        .split(cyclonedx::PARTS_SEPARATOR)
        .take(cyclonedx::MAX_PARTS)
        .filter_map(|written| {
            let (name, scheme) = [
                (cyclonedx::PART_SIGNS, RsaScheme::Pkcs1v15Signature),
                (cyclonedx::PART_ENCRYPTS, RsaScheme::Pkcs1v15Encryption),
            ]
            .into_iter()
            .find_map(|(how, scheme)| Some((written.strip_suffix(how)?, Some(scheme))))
            .unwrap_or((written, None));
            let mut spec = names::parse(name)?;
            if scheme.is_some() && spec.family == Family::Rsa {
                spec.rsa_scheme = scheme;
            }
            if spec.name() != name {
                // By itself `RSA-SHA-384` is a signature of PKCS #1. As a
                // part it states the hash and no use, and is written so.
                let scheme = spec.rsa_scheme.take();
                if spec.name() == name {
                    return Some(spec);
                }
                spec.rsa_scheme = scheme;
                // A default that the name does not write (SHA-1 for
                // `RSA-OAEP`) is no part of what was written.
                spec.digest = None;
            }
            (spec.name() == name).then_some(spec)
        })
        .collect();
    (!named.is_empty()).then(|| {
        Box::new(crate::model::Pieces {
            named,
            ..crate::model::Pieces::default()
        })
    })
}

/// What an asset of a document is, for a link that points at it.
#[derive(Debug, Clone, PartialEq)]
enum Target {
    /// With what its entry says of an identifier that no table holds
    Algorithm(AlgorithmSpec, Option<String>),
    /// With what the entry of its algorithm says of such an identifier
    Key(Option<String>),
    Other,
}

/// Follow the links of a key, of other material and of a certificate: the
/// older fields (`algorithmRef`, `signatureAlgorithmRef`,
/// `subjectPublicKeyRef`) and the list that CycloneDX 1.7 puts in their
/// place (`relatedCryptographicAssets`). A link that points at nothing or at
/// an asset of another kind is said with its target. Where two links name
/// two assets for one role, the asset is judged by each of them. Its finding
/// says that they disagree where both cannot hold: two keys of one
/// certificate, or an algorithm of another family, size or hash
/// ([`AlgorithmSpec::beside`]).
fn follow_links(asset: &mut Asset, listed: &BTreeMap<String, Target>) {
    let mut nothing: Vec<String> = Vec::new();
    let mut disagree: Vec<String> = Vec::new();
    let mut not_known: Vec<String> = Vec::new();
    let shown = |text: &str| -> String { text.chars().take(120).collect() };
    let mut follow = |what: &str,
                      field: &mut Option<String>,
                      related: &[Related],
                      role: &str,
                      wants_key: bool| {
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        // The first target that fits, and what all that fit say of the
        // algorithm; the first one that says something else.
        let mut first: Option<(&str, Option<AlgorithmSpec>)> = None;
        let mut second: Option<&str> = None;
        // The older field comes first: the asset is judged by it.
        for target in field.as_deref().into_iter().chain(
            related
                .iter()
                .filter(|link| is_role(&link.role, role))
                .map(|link| link.reference.as_str()),
        ) {
            if !seen.insert(target) {
                continue;
            }
            let said = match listed.get(target) {
                Some(Target::Key(unknown)) if wants_key => {
                    if let Some(unknown) = unknown {
                        not_known.push(format!("{unknown} of the algorithm of {what}"));
                    }
                    None
                }
                Some(Target::Algorithm(spec, unknown)) if !wants_key => {
                    if let Some(unknown) = unknown {
                        not_known.push(format!("{unknown} of {what}"));
                    }
                    Some(spec)
                }
                other => {
                    let why = match other {
                        None => "which is no cryptographic asset of the document",
                        Some(_) if wants_key => "which is no key of the document",
                        Some(_) => "which is no algorithm of the document",
                    };
                    nothing.push(format!("{what} is given as {:?}, {why}", shown(target)));
                    continue;
                }
            };
            let of_a_key = what == "its algorithm";
            match (&mut first, said) {
                (None, _) => first = Some((target, said.cloned())),
                (Some((_, Some(held))), Some(said))
                    if held.beside(said, of_a_key) != Beside::Other =>
                {
                    held.complete_with(said);
                }
                _ => second = second.or(Some(target)),
            }
        }
        if let (Some((first, _)), Some(second)) = (&first, second) {
            disagree.push(format!(
                "{what} is given as {:?} and as {:?}",
                shown(first),
                shown(second)
            ));
        }
        if let Some(first) = first.map(|(target, _)| target.to_string()) {
            *field = Some(first);
        }
    };
    match &mut asset.kind {
        AssetKind::Material(m) => {
            let m = m.as_mut();
            follow(
                "its algorithm",
                &mut m.algorithm,
                &m.related,
                "algorithm",
                false,
            );
        }
        AssetKind::Certificate(c) => {
            let c = c.as_mut();
            follow(
                "its key",
                &mut c.subject_public_key,
                &c.related,
                "publicKey",
                true,
            );
            follow(
                "its issuer's signature",
                &mut c.signature_algorithm,
                &c.related,
                "algorithm",
                false,
            );
        }
        _ => return,
    }
    // An algorithm whose entry carries an identifier that no table holds is
    // known by its name only: what rests on it says so too, and is not
    // called post-quantum.
    not_known.dedup();
    for (key, said) in [
        (LINK_TO_NOTHING, nothing),
        (LINKS_DISAGREE, disagree),
        (ALGORITHM_OID_NOT_RECOGNISED, not_known),
    ] {
        if !said.is_empty() {
            asset.properties.insert(key.to_string(), said.join(" and "));
        }
    }
}

/// Reads the components of one document.
struct Reader<'a> {
    document: &'a str,
    reported_by: Option<String>,
    now_unix: i64,
    not_recognised: Vec<String>,
    of_other_tools: usize,
    /// The cipher suites taken apart so far, with their algorithms
    suites: BTreeMap<String, Vec<String>>,
    /// The groups and signature schemes read so far, with their algorithm
    tls_parameters: BTreeMap<String, String>,
    /// How many algorithms were added for cipher suites
    derived: usize,
    /// The cipher suites, groups and signature schemes that were not taken
    /// apart, each once: the document names more than this tool takes apart
    suites_left_whole: BTreeSet<String>,
    /// Algorithm identifiers used by earlier writers in fields now carrying names.
    algorithm_ids: BTreeMap<String, String>,
    found: Found,
}

impl Reader<'_> {
    /// Keep an entry and return its identifier. A document has a bound of its
    /// own (`MAX_ASSETS`) and is refused above it: the one of [`Found::add`] is
    /// for a file that is scanned.
    fn keep(&mut self, asset: Asset) -> String {
        let reference = asset.bom_ref.clone();
        self.found.assets.push(asset);
        reference
    }

    fn certificate(&self, component: &Value, crypto: Option<&Value>) -> CertificateAsset {
        let properties = crypto.and_then(|c| c.get("certificateProperties"));
        let field = |key: &str| owned(properties, key);
        let mut cert = CertificateAsset {
            serial: field("serialNumber")
                .or_else(|| own_property(component, "x509.serialNumber").map(str::to_string)),
            subject: field("subjectName"),
            issuer: field("issuerName"),
            not_before: field("notValidBefore"),
            not_after: field("notValidAfter"),
            signature_algorithm: field("signatureAlgorithmRef"),
            subject_public_key: field("subjectPublicKeyRef"),
            format: field("certificateFormat"),
            file_extension: field("certificateFileExtension")
                .or_else(|| field("certificateExtension")),
            // The hash of the whole certificate has a property. In the field
            // of the standard stands the hash without the signature, and in
            // the older documents of this tool the one of the whole.
            fingerprint: own_property(component, cyclonedx::WHOLE_SHA256)
                .map(|hex| Fingerprint {
                    alg: "SHA-256",
                    hex: hex.to_string(),
                })
                .or_else(|| fingerprint(properties.and_then(|p| p.get("fingerprint")))),
            related: related(properties, component),
            ..CertificateAsset::default()
        };
        cert.states = properties
            .and_then(|p| p.get("certificateState"))
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|entry| {
                Some((
                    certificate_state(text(Some(entry), "state")?)?,
                    owned(Some(entry), "reason"),
                ))
            })
            .collect();
        if cert.states.is_empty() {
            cert.states = own_properties(component, "x509.state")
                .into_iter()
                .filter_map(certificate_state)
                .map(|state| (state, None))
                .collect();
        }
        // A document that gives no state: the state at the time of the
        // assessment, from the two dates.
        if cert.states.is_empty() {
            let starts = cert.not_before.as_deref().and_then(seconds_of);
            let ends = cert.not_after.as_deref().and_then(seconds_of);
            if starts.is_some_and(|start| self.now_unix < start) {
                cert.states.push((
                    CertState::PreActivation,
                    Some("not yet valid at the time of the assessment".to_string()),
                ));
            } else if ends.is_some_and(|end| self.now_unix > end) {
                cert.states.push((
                    CertState::Deactivated,
                    Some("expired at the time of the assessment".to_string()),
                ));
            } else if ends.is_some() {
                cert.states.push((CertState::Active, None));
            }
        }
        cert.extensions = properties
            .and_then(|p| p.get("certificateExtensions"))
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|entry| {
                let common = text(Some(entry), "commonExtensionName");
                let name = common.or_else(|| text(Some(entry), "customExtensionName"))?;
                let value = owned(Some(entry), "commonExtensionValue")
                    .or_else(|| owned(Some(entry), "customExtensionValue"));
                Some(CertExtension {
                    name: name.to_string(),
                    value,
                    common: common.is_some(),
                    critical: false,
                })
            })
            .collect();
        cert
    }

    fn material(component: &Value, crypto: Option<&Value>) -> MaterialAsset {
        let properties = crypto.and_then(|c| c.get("relatedCryptoMaterialProperties"));
        let field = |key: &str| owned(properties, key);
        let mut material = MaterialAsset::new(MaterialType::from_cdx(
            text(properties, "type").unwrap_or("unknown"),
        ));
        material.id = field("id");
        material.state = text(properties, "state").and_then(key_state);
        material.algorithm = field("algorithmRef");
        material.created = field("creationDate");
        material.activated = field("activationDate");
        material.updated = field("updateDate");
        material.expires = field("expirationDate");
        material.size_bits = properties
            .and_then(|p| p.get("size"))
            .and_then(Value::as_u64);
        material.format = field("format");
        let secured = properties.and_then(|p| p.get("securedBy"));
        material.secured_by = text(secured, "mechanism").map(|mechanism| Protection {
            mechanism: mechanism.to_string(),
            algorithm: owned(secured, "algorithmRef"),
        });
        material.fingerprint =
            fingerprint(properties.and_then(|p| p.get("fingerprint"))).or_else(|| {
                own_property(component, "sha256").map(|hex| Fingerprint {
                    alg: "SHA-256",
                    hex: hex.to_string(),
                })
            });
        material.related = related(properties, component);
        material
    }

    /// The parts of a cipher suite that is named without a list of its
    /// algorithms: they are added as algorithms of their own, so that the
    /// protocol is judged by them. The table of suite names is the one the
    /// reader of TLS settings uses, so a document of this tool reads back
    /// as it was written.
    ///
    /// What a document can make this tool build is bounded. A suite is
    /// known by its standard name, or by the name as written when it has
    /// none. Past `MAX_DERIVED` algorithms a suite that was taken apart
    /// before gives the same algorithms without a new place for them, and
    /// past `MAX_SUITES` different suites a new one is left whole and
    /// counted, which the result says.
    fn suite_algorithms(&mut self, name: &str, occurrence: &Occurrence) -> Vec<String> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Vec::new();
        }
        let read = match tls_names::suite_name(trimmed) {
            Some(tls_names::SuiteName::Read(standard, parts)) => Some((standard, parts)),
            _ => None,
        };
        let key = read
            .as_ref()
            .and_then(|(standard, _)| *standard)
            .unwrap_or(trimmed);
        if let Some(known) = self.suites.get(key) {
            if self.derived >= MAX_DERIVED {
                return known.clone();
            }
        } else if self.suites.len() >= MAX_SUITES {
            self.suites_left_whole.insert(key.to_string());
            return Vec::new();
        }
        let specs: Vec<AlgorithmSpec> = match read {
            Some((_, suite)) => [
                suite.key_exchange,
                suite.authentication,
                suite.cipher,
                suite.mac,
            ]
            .into_iter()
            .flatten()
            .collect(),
            // A name that the suite reader does not read in full is judged
            // as the same name standing as an algorithm entry: what its runs
            // of neighbours give, with the reason. It is said, never
            // passed over.
            None => {
                self.not_recognised.push(trimmed.to_string());
                vec![unread_suite(trimmed)]
            }
        };
        let mut references = Vec::new();
        for spec in specs {
            let asset = Asset::algorithm(spec, Basis::Reported, occurrence.clone())
                .with("derived.from", format!("the cipher suite {key}"));
            references.push(self.keep(asset));
            self.derived = self.derived.saturating_add(1);
        }
        self.suites.insert(key.to_string(), references.clone());
        references
    }

    /// CycloneDX 1.7 cipher suites carry names here. Older documents from
    /// this tool used component references. Keep the name in the suite and
    /// the reference on the protocol, where every assessment can see it.
    fn tls_parameter(
        &mut self,
        name: &str,
        group: bool,
        occurrence: &Occurrence,
    ) -> Option<Related> {
        let role = if group { "keyExchange" } else { "signature" };
        let spec = if group {
            tls_names::group(name)
        } else {
            tls_names::signature_scheme(name)
        };
        if spec.is_none() && self.algorithm_ids.contains_key(name) {
            return Some(Related::new(role, name));
        }
        let key = format!("{role} {name}");
        if self.derived >= MAX_DERIVED {
            // One that was read before gives the same algorithm, without a
            // new place for it.
            if let Some(known) = self.tls_parameters.get(&key) {
                return Some(Related::new(role, known));
            }
            self.suites_left_whole.insert(key);
            return None;
        }
        let spec = spec.unwrap_or_else(|| {
            self.not_recognised.push(name.to_string());
            AlgorithmSpec::unknown(format!("TLS {role} {name}"))
        });
        let mut asset = Asset::algorithm(spec, Basis::Reported, occurrence.clone())
            .with("derived.from", format!("TLS {role} {name}"));
        // A scan already emits the algorithms that these names describe.
        // Reuse that entry without adding a second occurrence or provenance.
        if let Some(existing) = self.algorithm_ids.get(&asset.bom_ref) {
            if existing == &asset.name {
                return Some(Related::new(role, &asset.bom_ref));
            }
            // A different algorithm can use that identifier in an imported
            // document. Keep it separate from the one the suite names.
            while self.algorithm_ids.contains_key(&asset.bom_ref) {
                asset.bom_ref.push_str("-tls");
            }
        }
        self.derived += 1;
        let reference = self.keep(asset);
        self.tls_parameters.insert(key, reference.clone());
        Some(Related::new(role, &reference))
    }

    /// A protocol entry, and what the suites it names permit beyond their
    /// algorithms (`suite_permits`).
    fn protocol(
        &mut self,
        component: &Value,
        crypto: Option<&Value>,
        occurrence: &Occurrence,
    ) -> (ProtocolAsset, Vec<(&'static str, String)>) {
        let properties = crypto.and_then(|c| c.get("protocolProperties"));
        let kind = ProtocolType::from_cdx(text(properties, "type").unwrap_or("unknown"));
        let written = text(properties, "version");
        let old = written
            .filter(|_| kind == ProtocolType::Tls)
            .and_then(tls_version)
            .filter(|version| *version < tlsconf::Version::Tls10);
        let mut protocol = ProtocolAsset::new(kind, old.map_or(written, |old| Some(old.number())));
        let mut permits = Vec::new();
        for entry in properties
            .and_then(|p| p.get("cipherSuites"))
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let mut suite = CipherSuite {
                name: owned(Some(entry), "name"),
                algorithms: strings(Some(entry), "algorithms"),
                identifiers: strings(Some(entry), "identifiers"),
                groups: strings(Some(entry), "tlsGroups"),
                signature_schemes: strings(Some(entry), "tlsSignatureSchemes"),
            };
            if suite.algorithms.is_empty() {
                if let Some(name) = suite.name.clone() {
                    suite.algorithms = self.suite_algorithms(&name, occurrence);
                    match tls_names::suite_name(&name) {
                        Some(tls_names::SuiteName::Read(standard, parts)) => {
                            suite_permits(standard.unwrap_or(name.trim()), &parts, &mut permits);
                        }
                        Some(tls_names::SuiteName::NotRead(_, words)) => {
                            suite_permits(name.trim(), &words, &mut permits);
                        }
                        None => {}
                    }
                }
            }
            protocol.cipher_suites.push(suite);
        }
        if let Some(types) = properties.and_then(|p| p.get("ikev2TransformTypes")) {
            // 1.7 lists transforms with their names; 1.6 lists references.
            let list = |key: &str| -> Vec<IkeTransform> {
                types
                    .get(key)
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .map(|entry| match entry.as_str() {
                        Some(reference) => IkeTransform {
                            name: String::new(),
                            key_length: None,
                            group: None,
                            algorithm: Some(reference.to_string()),
                        },
                        None => IkeTransform {
                            name: owned(Some(entry), "name").unwrap_or_default(),
                            key_length: entry
                                .get("keyLength")
                                .and_then(Value::as_u64)
                                .and_then(|n| u32::try_from(n).ok()),
                            group: entry
                                .get("group")
                                .and_then(Value::as_u64)
                                .and_then(|n| u32::try_from(n).ok()),
                            algorithm: owned(Some(entry), "algorithm"),
                        },
                    })
                    .collect()
            };
            protocol.ikev2 = Some(Ikev2 {
                encr: list("encr"),
                prf: list("prf"),
                integ: list("integ"),
                ke: list("ke"),
                esn: types.get("esn").and_then(Value::as_bool),
                auth: list("auth"),
            });
        }
        protocol.related = related(properties, component);
        if protocol.related.is_empty() {
            protocol.related = strings(properties, "cryptoRefArray")
                .iter()
                .map(|reference| Related::new("algorithm", reference))
                .collect();
        }
        let mut links: BTreeSet<_> = protocol.related.iter().cloned().collect();
        for suite in &protocol.cipher_suites {
            for (names, group) in [(&suite.groups, true), (&suite.signature_schemes, false)] {
                let mut exceeded = false;
                for name in names {
                    if let Some(link) = self.tls_parameter(name, group, occurrence) {
                        if links.insert(link.clone()) {
                            protocol.related.push(link);
                        }
                    } else {
                        // The rest is looked at too, so that each is counted.
                        exceeded = true;
                    }
                }
                if exceeded {
                    permits.push((
                        "tls.parameters.notRecognised",
                        "TLS parameter limit exceeded".to_string(),
                    ));
                }
            }
        }
        (protocol, permits)
    }

    fn asset(&mut self, component: &Value) {
        let Some(bom_ref) = parts::bom_ref(component).map(str::to_string) else {
            return;
        };
        let name = text(Some(component), "name")
            .unwrap_or(&bom_ref)
            .to_string();
        let managed = parts::is_managed(component);
        let basis = if managed {
            own_property(component, "basis")
                .and_then(Basis::from_word)
                .unwrap_or(Basis::Read)
        } else {
            self.of_other_tools += 1;
            Basis::Reported
        };
        let mut occurrences: Vec<Occurrence> = component
            .pointer("/evidence/occurrences")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|entry| {
                let mut occurrence = Occurrence::at(text(Some(entry), "location")?);
                occurrence.line = entry
                    .get("line")
                    .and_then(Value::as_u64)
                    .and_then(|n| u32::try_from(n).ok());
                occurrence.offset = entry.get("offset").and_then(Value::as_u64);
                occurrence.symbol = owned(Some(entry), "symbol");
                occurrence.context = owned(Some(entry), "additionalContext");
                Some(occurrence)
            })
            .collect();
        // An asset with no place: the document itself is where it is listed.
        let first = if occurrences.is_empty() {
            Occurrence::at(self.document).context("listed in the document".to_string())
        } else {
            occurrences.remove(0)
        };
        let crypto = component.get("cryptoProperties");
        // Why a component that contradicts itself is not identified.
        let mut contradiction: Option<String> = None;
        let mut unrecognised_oid: Option<String> = None;
        let mut unrecognised_family: Option<String> = None;
        let mut unrecognised_mode: Option<String> = None;
        let mut unrecognised_padding: Option<String> = None;
        let mut unrecognised_curve: Option<String> = None;
        // Why a name that is not read is not read, where the name says it.
        let mut unread: Option<String> = None;
        // What a cipher suite that the entry names permits (`suite_permits`),
        // and a value of its fields that is not read (`suite_beside`).
        let mut permits: Vec<(&'static str, String)> = Vec::new();
        let kind = match text(crypto, "assetType") {
            _ if is_own_library(component) => AssetKind::Library(LibraryAsset {
                library: own_property(component, cyclonedx::LIBRARY)
                    .unwrap_or(&name)
                    .to_string(),
                version: owned(Some(component), "version"),
            }),
            Some("certificate") => {
                AssetKind::Certificate(Box::new(self.certificate(component, crypto)))
            }
            Some("related-crypto-material") => {
                AssetKind::Material(Box::new(Self::material(component, crypto)))
            }
            Some("protocol") => {
                let (protocol, said) = self.protocol(component, crypto, &first);
                permits = said;
                AssetKind::Protocol(Box::new(protocol))
            }
            _ => {
                let properties = crypto.and_then(|c| c.get("algorithmProperties"));
                let oid = text(crypto, "oid");
                // A well-formed identifier that no table holds is said, never
                // passed over and never guessed at: what the name says
                // stands, and a property says that the identifier was not
                // recognised.
                unrecognised_oid = oid
                    .map(str::trim)
                    .filter(|oid| dotted_number(oid) && oids::lookup(oid).is_none())
                    .map(|oid| format!("the object identifier {oid}"));
                // The same for a family of the registry this tool does not
                // know.
                unrecognised_family = family_not_recognised(properties);
                // A cipher suite that the suite reader reads in full is
                // several algorithms: it is judged by its parts, as the same
                // suite is in a protocol entry. What a suite permits is kept,
                // also where the name is not read in full and where a field
                // contradicts it.
                let suite = suite_entry(&name);
                let read = match &suite {
                    Some(tls_names::SuiteName::Read(standard, parts)) => {
                        let key = standard.unwrap_or(name.trim());
                        suite_permits(key, parts, &mut permits);
                        suite_beside(&name, parts, properties, oid).map(|(parts, unread)| {
                            permits.extend(unread);
                            tls_names::as_one_entry(key, &parts)
                        })
                    }
                    Some(tls_names::SuiteName::NotRead(_, words)) => {
                        suite_permits(name.trim(), words, &mut permits);
                        read_algorithm(&name, properties, oid, managed)
                    }
                    None => {
                        // The size of a small key stands beside the name of
                        // an entry of this tool.
                        let own = own_property(component, cyclonedx::KEY_BITS)
                            .filter(|_| managed)
                            .and_then(|bits| own_name_with_a_size(&name, bits));
                        match own {
                            Some(mut spec) => refine(&mut spec, &name, properties)
                                .map(|()| spec)
                                .map_err(|reason| format!("{name} ({reason})")),
                            None => read_algorithm(&name, properties, oid, managed),
                        }
                    }
                };
                let spec = match read {
                    Ok(mut spec) => {
                        // An entry of this tool that was not identified: the
                        // algorithms it still names stand beside its name.
                        if managed && spec.family == Family::Unknown && spec.pieces.is_none() {
                            spec.pieces = own_property(component, cyclonedx::PARTS)
                                .and_then(parts_of_an_entry);
                        }
                        spec
                    }
                    Err(reason) => {
                        contradiction = Some(reason.clone());
                        let mut contradicted = AlgorithmSpec::unknown(reason);
                        // A contradiction never makes the answer milder: what
                        // the reading the component is identified by gives
                        // stays, made stricter, and so does what the words of
                        // a name that is not read as a whole give, or the
                        // parts of a suite.
                        contradicted.pieces = match &suite {
                            Some(tls_names::SuiteName::Read(_, parts)) => {
                                Some(contradicted_suite(parts, properties, oid))
                            }
                            _ => contradicted_pieces(&name, properties, oid),
                        };
                        contradicted
                    }
                };
                // A mode, a padding or a curve that is not read is said.
                unrecognised_mode = mode_not_recognised(&spec, properties);
                unrecognised_padding = padding_not_recognised(&spec, properties);
                unrecognised_curve = curve_not_recognised(&spec, properties);
                let read_as_suite = matches!(suite, Some(tls_names::SuiteName::Read(..)));
                // A name that is known and contradicted is no name this
                // tool does not know: its finding gives the reason.
                if spec.family == Family::Unknown
                    && !managed
                    && contradiction.is_none()
                    && !read_as_suite
                {
                    self.not_recognised.push(name.clone());
                }
                // A name that is not read says why, where a word of it does.
                if spec.family == Family::Unknown && contradiction.is_none() && !read_as_suite {
                    unread = unread_label(&name);
                }
                AssetKind::Algorithm(AlgorithmAsset {
                    spec,
                    functions: strings(properties, "cryptoFunctions")
                        .iter()
                        .filter_map(|word| Function::from_cdx(word))
                        .collect(),
                    oid: oid.map(str::to_string),
                })
            }
        };
        let mut asset = Asset::new(bom_ref, name, kind, basis, first);
        asset.occurrences.extend(occurrences);
        let listed = u64::try_from(asset.occurrences.len()).unwrap_or(u64::MAX);
        asset.occurrence_total = own_property(component, "occurrences.total")
            .and_then(|n| n.parse::<u64>().ok())
            .unwrap_or(listed)
            .max(listed);
        asset.description = owned(Some(component), "description");
        if managed {
            // What this tool wrote about the asset, without what the writer
            // derives from the asset itself.
            for property in component
                .get("properties")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let Some(key) =
                    text(Some(property), "name").and_then(|n| n.strip_prefix(PROPERTY_PREFIX))
                else {
                    continue;
                };
                if DERIVED.contains(&key) || key.starts_with("related.") {
                    continue;
                }
                if let Some(value) = text(Some(property), "value") {
                    asset.properties.insert(key.to_string(), value.to_string());
                }
            }
        } else {
            self.other_tools_asset(&mut asset);
        }
        if let Some(said) = unrecognised_oid {
            asset
                .properties
                .insert(OID_NOT_RECOGNISED.to_string(), said);
        }
        if let Some(said) = unrecognised_family {
            asset
                .properties
                .insert("algorithmFamily.notRecognised".to_string(), said);
        }
        if let Some(said) = unrecognised_mode {
            asset
                .properties
                .insert("mode.notRecognised".to_string(), said);
        }
        if let Some(said) = unrecognised_padding {
            asset
                .properties
                .insert("padding.notRecognised".to_string(), said);
        }
        if let Some(said) = unrecognised_curve {
            asset
                .properties
                .insert("curve.notRecognised".to_string(), said);
        }
        // A value of RFC 7518 that names its key management and an AES key
        // wrap is read as its key management; the wrap is kept beside it.
        if matches!(asset.kind, AssetKind::Algorithm(_)) {
            if let Some(wrap) = names::jose_key_wrap(&asset.name) {
                asset
                    .properties
                    .insert("jose.keyWrap".to_string(), wrap.to_string());
            }
        }
        // What a cipher suite permits beyond its algorithms, in the words of
        // the reader of TLS settings.
        for (key, value) in permits {
            asset.properties.entry(key.to_string()).or_insert(value);
        }
        if let Some(reason) = contradiction.or(unread) {
            asset.properties.insert("read.reason".to_string(), reason);
        }
        self.keep(asset);
    }

    /// What this tool can say about an asset of another tool beyond its
    /// fields: who reported it, and what its fields imply for the rules.
    fn other_tools_asset(&self, asset: &mut Asset) {
        if let Some(by) = &self.reported_by {
            asset
                .properties
                .insert("reported.by".to_string(), by.clone());
        }
        match &asset.kind {
            AssetKind::Certificate(cert) => {
                // The rules read the end of validity as seconds.
                if let Some(end) = cert.not_after.as_deref().and_then(seconds_of) {
                    asset
                        .properties
                        .insert("x509.notAfterUnix".to_string(), end.to_string());
                }
            }
            AssetKind::Material(material) => {
                // A key that the document says nothing protects.
                let unprotected = material
                    .secured_by
                    .as_ref()
                    .is_some_and(|p| p.mechanism.eq_ignore_ascii_case("none"));
                if unprotected
                    && matches!(
                        material.kind,
                        MaterialType::PrivateKey | MaterialType::SecretKey
                    )
                {
                    asset
                        .properties
                        .insert("protection".to_string(), "none".to_string());
                }
            }
            AssetKind::Protocol(protocol) => {
                let tls = matches!(protocol.kind, ProtocolType::Tls | ProtocolType::Dtls);
                let weak = protocol
                    .version
                    .as_deref()
                    .filter(|_| tls)
                    .and_then(tls_version)
                    .and_then(tlsconf::Version::weak);
                if let Some(reason) = weak {
                    asset
                        .properties
                        .insert("protocol.weakVersion".to_string(), reason.to_string());
                }
            }
            AssetKind::Algorithm(_) | AssetKind::Library(_) => {}
        }
    }
}

/// In tests: what a reader makes of an algorithm, written by this tool and
/// read back, gets the same verdict. The tests of every reader go through
/// here (`readers::keys::emit_algorithm`), so an entry whose name leaves out
/// something that decides a verdict fails the test of the reader that made
/// it, whatever table or file it came from.
#[cfg(test)]
pub(crate) fn must_read_back(asset: &Asset) {
    let difference = read_back_difference(asset);
    assert!(difference.is_none(), "{}", difference.unwrap_or_default());
}

/// What differs between an algorithm as it was found and the same algorithm
/// read back from a document of this tool.
#[cfg(test)]
fn read_back_difference(asset: &Asset) -> Option<String> {
    use crate::assess::{classify, fips};
    let verdict = |asset: &Asset| {
        let spec = asset.spec()?;
        let mut weak: Vec<_> = classify::weaknesses(spec)
            .iter()
            .map(|weak| (weak.rule, weak.severity))
            .collect();
        weak.sort();
        let mut standing: Vec<_> = classify::standing(spec)
            .into_iter()
            .map(|part| (part.name(), format!("{:?}", classify::stated_use(part))))
            .collect();
        standing.sort();
        Some((
            fips::status(spec, asset.basis).approval,
            classify::quantum(spec),
            format!("{:?}", classify::stated_use(spec)),
            weak,
            standing,
        ))
    };
    for version in [SpecVersion::V1_6, SpecVersion::V1_7] {
        let document = json!({
            "bomFormat": "CycloneDX",
            "specVersion": version.as_str(),
            "components": [cyclonedx::component(asset, &[], version)],
        });
        let back = read(document, "own.cdx.json", 1_800_000_000, 8).unwrap();
        let (found, again) = (
            verdict(asset),
            back.inventory.get(&asset.bom_ref).and_then(verdict),
        );
        if found != again {
            return Some(format!(
                "{} ({}) {:?}\n  as found:  {found:?}\n  read back: {again:?}",
                asset.name,
                asset.bom_ref,
                asset.spec()
            ));
        }
    }
    None
}

/// An option of the scan that a CBOM of this tool states: `true` or a number.
fn option_of_the_scan(json: &Value, name: &str) -> Option<String> {
    let name = format!("{PROPERTY_PREFIX}scan.option.{name}");
    json.pointer("/metadata/properties")?
        .as_array()?
        .iter()
        .find(|property| text(Some(property), "name") == Some(name.as_str()))
        .and_then(|property| text(Some(property), "value"))
        .filter(|value| *value == "true" || value.parse::<u32>().is_ok())
        .map(str::to_string)
}

/// Read the cryptographic assets of a CycloneDX document.
///
/// `now_unix` is the time against which a certificate with no stated state
/// is judged valid or expired.
///
/// # Errors
///
/// When the document is not CycloneDX 1.6 or 1.7, or lists no
/// cryptographic asset.
pub fn read(mut json: Value, name: &str, now_unix: i64, occurrence_cap: usize) -> Result<Document> {
    let spec = json
        .get("specVersion")
        .and_then(Value::as_str)
        .and_then(SpecVersion::parse)
        .filter(|_| json.get("bomFormat").and_then(Value::as_str) == Some("CycloneDX"))
        .ok_or_else(|| {
            Error::invalid(
                name,
                "not a CycloneDX 1.6 or 1.7 document (cryptographic assets came with 1.6)",
            )
        })?;
    let secrets_left_out = crate::handed_on::clean(&mut json);
    // Counted first, with nothing built: a document with more assets than
    // this tool reads costs no more than its own size.
    if too_deep(json.get("components"), 0) {
        return Err(Error::invalid(
            name,
            "its components stand inside one another deeper than this tool reads",
        ));
    }
    let assets = count_assets(json.get("components"), 0);
    if assets == 0 {
        return Err(Error::invalid(name, "it lists no cryptographic asset"));
    }
    if assets > MAX_ASSETS {
        return Err(Error::invalid(
            name,
            format!("it lists {assets} cryptographic assets, more than this tool reads"),
        ));
    }
    let mut taken = BTreeSet::new();
    collect_refs(json.get("components"), 0, &mut taken);
    let mut next = 0usize;
    give_refs(json.get_mut("components"), 0, &mut taken, &mut next);
    let tools = tool_names(&json);
    let mut reader = Reader {
        document: name,
        reported_by: (!tools.is_empty()).then(|| tools.join(", ")),
        now_unix,
        not_recognised: Vec::new(),
        of_other_tools: 0,
        suites: BTreeMap::new(),
        derived: 0,
        tls_parameters: BTreeMap::new(),
        suites_left_whole: BTreeSet::new(),
        algorithm_ids: BTreeMap::new(),
        found: Found::new(),
    };
    let mut components = Vec::new();
    gather(json.get("components"), 0, &mut components);
    // One identifier names one thing (CycloneDX: every bom-ref is unique in
    // its document). Two assets under one identifier would be taken for one,
    // and the second would never be judged; a link to an asset that shares
    // its identifier with the document's own component or with a library
    // points at two things. The document is refused with the reason.
    let listed: BTreeSet<&str> = components
        .iter()
        .filter_map(|c| parts::bom_ref(c))
        .collect();
    if let Some(reference) = crate::validate::repeated_refs_of(&json, &listed) {
        let shown: String = reference.chars().take(120).collect();
        return Err(Error::invalid(
            name,
            format!(
                "a cryptographic asset and another component share the identifier {shown:?}. \
                 CycloneDX requires every bom-ref to be unique in a document; with one \
                 identifier on two components they cannot be told apart, so no asset is judged \
                 (`qnsqy-cbom validate` lists the repeated identifiers)"
            ),
        ));
    }
    reader.algorithm_ids = components
        .iter()
        .filter(|c| {
            c.pointer("/cryptoProperties/assetType")
                .and_then(Value::as_str)
                == Some("algorithm")
        })
        .filter_map(|c| {
            Some((
                parts::bom_ref(c)?.to_string(),
                text(Some(c), "name")?.to_string(),
            ))
        })
        .collect();
    for component in &components {
        reader.asset(component);
    }
    let mut targets: BTreeMap<String, Target> = reader
        .found
        .assets
        .iter()
        .map(|asset| {
            let what = match &asset.kind {
                AssetKind::Algorithm(a) => Target::Algorithm(
                    a.spec.clone(),
                    asset.properties.get(OID_NOT_RECOGNISED).cloned(),
                ),
                AssetKind::Material(m)
                    if matches!(
                        m.kind,
                        MaterialType::PublicKey
                            | MaterialType::PrivateKey
                            | MaterialType::Key
                            | MaterialType::Unknown
                            | MaterialType::Other
                    ) =>
                {
                    Target::Key(None)
                }
                _ => Target::Other,
            };
            (asset.bom_ref.clone(), what)
        })
        .collect();
    // A key whose algorithm carries an identifier that no table holds.
    for asset in &reader.found.assets {
        let AssetKind::Material(m) = &asset.kind else {
            continue;
        };
        let links = m.related.iter().filter(|r| is_role(&r.role, "algorithm"));
        let links = links.map(|r| r.reference.as_str());
        let unknown = m.algorithm.as_deref().into_iter().chain(links);
        let unknown = unknown
            .filter_map(|link| match targets.get(link) {
                Some(Target::Algorithm(_, unknown)) => unknown.clone(),
                _ => None,
            })
            .next();
        if let (Some(unknown), Some(Target::Key(held))) = (unknown, targets.get_mut(&asset.bom_ref))
        {
            *held = Some(unknown);
        }
    }
    for asset in &mut reader.found.assets {
        follow_links(asset, &targets);
    }
    // Callers that already hold a JSON tree also get bounded link storage.
    let mut links_left = MAX_LINKS;
    let mut text_left = MAX_LINK_TEXT;
    for entry in json
        .get("dependencies")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(from) = text(Some(entry), "ref").filter(|r| listed.contains(r)) else {
            continue;
        };
        for field in ["dependsOn", "provides"] {
            for to in entry
                .get(field)
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
            {
                if listed.contains(to) {
                    let bytes = from.len().saturating_add(to.len());
                    if links_left == 0 || bytes > text_left {
                        return Err(Error::invalid(
                            name,
                            "dependency link count or text limit exceeded",
                        ));
                    }
                    links_left -= 1;
                    text_left -= bytes;
                    if field == "dependsOn" {
                        reader.found.uses(from, to);
                    } else {
                        reader.found.implements(from, to);
                    }
                }
            }
        }
    }
    // What the document is about depends on these directly, also where a
    // library in the document points at them.
    let about = json.pointer("/metadata/component").and_then(parts::bom_ref);
    let needed: BTreeSet<String> = json
        .get("dependencies")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|entry| about.is_some() && text(Some(entry), "ref") == about)
        .flat_map(|entry| strings(Some(entry), "dependsOn"))
        .collect();
    for asset in &mut reader.found.assets {
        asset.used_directly = needed.contains(&asset.bom_ref);
    }
    let Reader {
        mut not_recognised,
        of_other_tools,
        suites_left_whole,
        found,
        ..
    } = reader;
    not_recognised.sort();
    not_recognised.dedup();
    let mut inventory = Inventory::new(occurrence_cap);
    inventory.absorb(found);
    inventory.finish();
    let time = rfc3339(now_unix).unwrap_or_default();
    inventory.scan.roots = vec![name.to_string()];
    inventory.scan.started.clone_from(&time);
    inventory.scan.finished = time;
    let options = &mut inventory.scan.options;
    options.insert(SOURCE_OPTION.to_string(), SOURCE_DOCUMENT.to_string());
    options.insert("document.assets".to_string(), assets.to_string());
    options.insert(
        "document.assetsOfOtherTools".to_string(),
        of_other_tools.to_string(),
    );
    options.insert(
        "document.namesNotRecognised".to_string(),
        not_recognised.len().to_string(),
    );
    // Whether the scan behind it looked at running programs: without that, a
    // library that none of them has loaded says nothing.
    for name in [crate::seen::RUNNING, crate::seen::RUNNING_UNREADABLE] {
        if let Some(value) = option_of_the_scan(&json, name) {
            options.insert(name.to_string(), value);
        }
    }
    if !suites_left_whole.is_empty() {
        // The protocols that name these suites are judged without the
        // algorithms of the suites.
        options.insert(
            SUITES_LEFT_WHOLE.to_string(),
            suites_left_whole.len().to_string(),
        );
        inventory
            .scan
            .limits_hit
            .insert(crate::limits::hit::CIPHER_SUITES.to_string());
    }
    Ok(Document {
        json,
        spec,
        inventory,
        assets,
        of_other_tools,
        not_recognised,
        secrets_left_out,
    })
}

/// Put this tool's properties on every asset in a list of components.
fn annotate_list(
    list: Option<&mut Value>,
    depth: usize,
    inventory: &Inventory,
    findings: &BTreeMap<&str, Vec<&Finding>>,
    spec: SpecVersion,
) {
    if depth > MAX_NESTING {
        return;
    }
    for component in list.and_then(Value::as_array_mut).into_iter().flatten() {
        let asset = parts::bom_ref(component)
            .filter(|_| is_asset(component))
            .and_then(|reference| inventory.get(reference));
        if let Some(asset) = asset {
            let none = Vec::new();
            let of_asset = findings.get(asset.bom_ref.as_str()).unwrap_or(&none);
            let written = cyclonedx::component(asset, of_asset, spec);
            let ours = written
                .get("properties")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let value_left_out = crate::handed_on::is_marked(component);
            if let Some(object) = component.as_object_mut() {
                // What this tool wrote before is replaced; what another
                // tool wrote stays.
                let mut properties: Vec<Value> = object
                    .get("properties")
                    .and_then(Value::as_array)
                    .map(|existing| {
                        existing
                            .iter()
                            .filter(|p| {
                                !text(Some(p), "name")
                                    .is_some_and(|n| n.starts_with(PROPERTY_PREFIX))
                            })
                            .cloned()
                            .collect()
                    })
                    .unwrap_or_default();
                properties.extend(ours);
                if value_left_out {
                    crate::handed_on::mark(&mut properties);
                }
                object.insert("properties".to_string(), Value::Array(properties));
                // It was made over the entry as it stood before.
                object.remove("signature");
            }
        }
        annotate_list(
            component.get_mut("components"),
            depth + 1,
            inventory,
            findings,
            spec,
        );
    }
}

/// Whether an entry of `vulnerabilities` is a finding of this tool.
fn is_own_vulnerability(entry: &Value) -> bool {
    entry.pointer("/source/name").and_then(Value::as_str) == Some(crate::TOOL_NAME)
}

/// The assets that an entry of `vulnerabilities` is about.
fn affected(entry: &Value) -> BTreeSet<&str> {
    let list = entry.get("affects").and_then(Value::as_array);
    let list = list.into_iter().flatten();
    list.filter_map(|one| text(Some(one), "ref")).collect()
}

/// Where a document lists findings of this tool as `vulnerabilities`, put
/// those of the assessment in their place. What somebody wrote of a finding
/// in its `analysis` stays with it, and so do the findings of a policy that
/// was not asked for this time.
fn annotate_vulnerabilities(json: &mut Value, inventory: &Inventory) {
    let Some(Value::Array(list)) = json.get_mut("vulnerabilities") else {
        return;
    };
    if !list.iter().any(is_own_vulnerability) {
        return;
    }
    let mut own = cyclonedx::vulnerabilities(inventory);
    list.retain(|entry| {
        let id = text(Some(entry), "id").unwrap_or_default();
        if !is_own_vulnerability(entry) {
            return true;
        }
        if id.starts_with(POLICY_RULES) {
            return !own.iter().any(|one| text(Some(one), "id") == Some(id));
        }
        // Nobody has looked at it: the state that this tool writes.
        if text(entry.get("analysis"), "state").is_none_or(|state| state == "in_triage") {
            return false;
        }
        let same = own
            .iter_mut()
            .find(|one| text(Some(one), "id") == Some(id) && affected(one) == affected(entry));
        match (same, entry.get("analysis")) {
            (Some(Value::Object(one)), Some(analysis)) => {
                one.insert("analysis".to_string(), analysis.clone());
                false
            }
            _ => true,
        }
    });
    list.extend(own);
}

/// The policy findings of a list of components and the lists inside, by the
/// identifier of the asset.
fn policy_findings(list: Option<&Value>) -> BTreeMap<String, Vec<Value>> {
    let mut components = Vec::new();
    gather(list, 0, &mut components);
    let mut out = BTreeMap::new();
    for component in components {
        let kept: Vec<Value> = component
            .get("properties")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|p| {
                text(Some(p), "name").and_then(|n| n.strip_prefix(PROPERTY_PREFIX))
                    == Some("finding")
                    && text(Some(p), "value").is_some_and(|v| v.starts_with(POLICY_RULES))
            })
            .cloned()
            .collect();
        if let (Some(reference), false) = (parts::bom_ref(component), kept.is_empty()) {
            out.insert(reference.to_string(), kept);
        }
    }
    out
}

/// Put the policy findings back on their assets.
fn put_back(list: Option<&mut Value>, depth: usize, held: &mut BTreeMap<String, Vec<Value>>) {
    if depth > MAX_NESTING || held.is_empty() {
        return;
    }
    for component in list.and_then(Value::as_array_mut).into_iter().flatten() {
        let kept = parts::bom_ref(component)
            .filter(|_| is_asset(component))
            .and_then(|reference| held.remove(reference));
        if let (Some(kept), Some(Value::Array(properties))) =
            (kept, component.get_mut("properties"))
        {
            properties.extend(kept);
        }
        put_back(component.get_mut("components"), depth + 1, held);
    }
}

/// The newest version of this tool that the document says made it, by the
/// numbers that its text begins with: `1.2` and `1.2.0-rc1` are 1.2.0.
fn own_version(json: &Value) -> Option<[u64; 3]> {
    let version = |tool: &Value| {
        let written = text(Some(tool), "version")?.trim();
        let written = written.strip_prefix('v').unwrap_or(written);
        let numbers = written
            .split(|c: char| c != '.' && !c.is_ascii_digit())
            .next()?;
        let mut version = [0; 3];
        for (place, number) in version.iter_mut().zip(numbers.split('.')) {
            *place = number.parse().ok()?;
        }
        Some(version)
    };
    tools(json)
        .filter(|tool| text(Some(tool), "name") == Some(crate::TOOL_NAME))
        .filter_map(version)
        .max()
}

/// Whether this tool judged a CBOM by what NIST said before 30 December 2026.
/// It has the dates of then, or it has no date at all, and does not say that
/// a version made it which knows those of today: 1.2.0 was the last one before.
fn is_judged_as_before(json: &Value) -> bool {
    let mut components = Vec::new();
    gather(json.get("components"), 0, &mut components);
    components.retain(|component| parts::is_managed(component));
    let now = |component: &&Value| own_property(component, cyclonedx::NIST_DATES).is_some();
    let ever = |component: &&Value| {
        now(component) || own_property(component, cyclonedx::NIST_DATES_UP_TO_1_2_0).is_some()
    };
    if components.iter().any(ever) {
        return components.iter().any(|one| ever(one) && !now(one));
    }
    !components.is_empty() && own_version(json).is_none_or(|version| version <= [1, 2, 0])
}

/// Judge one of two CBOMs again ([`judge_again`]) when it was judged by what
/// NIST said before 30 December 2026 and the other one was not, so that a
/// comparison shows what is new in the systems, and not what NIST changed. The
/// answers say for which of the two it was done. One that cannot be read stays
/// as it is.
pub fn judge_again_to_compare(old: &mut Value, new: &mut Value, timestamp: &str) -> (bool, bool) {
    if is_judged_as_before(old) == is_judged_as_before(new) {
        return (false, false);
    }
    let again = |json: &mut Value| judge_again(json, "the document", timestamp).unwrap_or(false);
    (again(old), again(new))
}

/// Judge a CBOM of this tool up to version 1.2.0 again, for a document that is
/// made from it or a comparison with it: its findings get the dates that NIST
/// gave on 30 December 2026. The answer is no when that changes nothing. What
/// it says of itself stays: its time, by which the certificates are judged,
/// its number and what was scanned. So do the findings of a policy.
///
/// # Errors
///
/// When the document cannot be read ([`read`]).
pub fn judge_again(json: &mut Value, name: &str, timestamp: &str) -> Result<bool> {
    if !is_judged_as_before(json) {
        return Ok(false);
    }
    let mut components = Vec::new();
    gather(json.get("components"), 0, &mut components);
    let time = text(json.get("metadata"), "timestamp").and_then(seconds_of);
    let time = time.or_else(|| seconds_of(timestamp)).unwrap_or_default();
    let mut of_policies = policy_findings(json.get("components"));
    // What the scan could read, it read in the file itself: a document that
    // says less of it is no reason to ask for a look.
    let unread_before: BTreeSet<String> = components
        .iter()
        .filter(|component| {
            let found = own_properties(component, "finding");
            found.iter().any(|value| value.starts_with(REVIEW_RULES))
        })
        .filter_map(|component| parts::bom_ref(component))
        .map(str::to_string)
        .collect();
    let most = crate::limits::Limits::default().max_occurrences;
    let mut document = read(json.clone(), name, time, most)?;
    crate::assess::assess(&mut document.inventory);
    document.inventory.findings.retain(|finding| {
        !finding.rule.starts_with(REVIEW_RULES) || unread_before.contains(&finding.asset)
    });
    let mut judged = annotate(&document, timestamp);
    put_back(judged.get_mut("components"), 0, &mut of_policies);
    let mut changed = false;
    for member in ["components", "vulnerabilities"] {
        if let (Some(old), Some(new)) = (json.get_mut(member), judged.get_mut(member)) {
            changed |= old != new;
            *old = new.take();
        }
    }
    Ok(changed)
}

/// The document with the findings of the assessment added: this tool's
/// properties on every cryptographic asset, this tool among the tools, and
/// the version of the document raised by one.
#[must_use]
pub fn annotate(document: &Document, timestamp: &str) -> Value {
    let mut json = document.json.clone();
    let inventory = &document.inventory;
    let mut findings: BTreeMap<&str, Vec<&Finding>> = BTreeMap::new();
    for finding in &inventory.findings {
        findings
            .entry(finding.asset.as_str())
            .or_default()
            .push(finding);
    }
    annotate_list(
        json.get_mut("components"),
        0,
        inventory,
        &findings,
        document.spec,
    );
    annotate_vulnerabilities(&mut json, inventory);
    let Some(root) = json.as_object_mut() else {
        return json;
    };
    // A signature over the document as it was does not hold for the one with
    // the findings.
    let signed = root.remove("signature").is_some();
    // A document that was changed gets the next version number.
    let version = root.get("version").and_then(Value::as_u64).unwrap_or(1);
    root.insert(
        "version".to_string(),
        Value::from(version.saturating_add(1)),
    );
    let metadata = root
        .entry("metadata".to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    let Some(metadata) = metadata.as_object_mut() else {
        return json;
    };
    // This tool among the tools: in the list of 1.4, or among the
    // components of the form of 1.5 and later.
    let own = |tool: &Value| text(Some(tool), "name") == Some(crate::TOOL_NAME);
    match metadata.get_mut("tools") {
        Some(Value::Array(list)) => {
            if !list.iter().any(own) {
                list.push(json!({ "name": crate::TOOL_NAME, "version": crate::TOOL_VERSION }));
            }
        }
        Some(Value::Object(tools)) => {
            let components = tools
                .entry("components".to_string())
                .or_insert_with(|| Value::Array(Vec::new()));
            if let Some(list) = components.as_array_mut() {
                if !list.iter().any(own) {
                    list.push(cyclonedx::tool_component(None));
                }
            }
        }
        _ => {
            metadata.insert(
                "tools".to_string(),
                json!({ "components": [cyclonedx::tool_component(None)] }),
            );
        }
    }
    // The time of a document is that of its last change. The one that it
    // stated before is noted, and stays noted when it is assessed again.
    let noted = |name: &str| {
        parts::property(
            &Value::Object(metadata.clone()),
            &format!("{PROPERTY_PREFIX}{name}"),
        )
        .map(str::to_string)
    };
    let (last, first) = (noted("assessed.at"), noted("assessed.timeBefore"));
    let stated = metadata
        .insert("timestamp".to_string(), json!(timestamp))
        .and_then(|time| time.as_str().map(str::to_string));
    let time_before = match (last, first) {
        (Some(last), Some(first)) if stated.as_ref() == Some(&last) => Some(first),
        _ => stated,
    };
    let mut properties: Vec<Value> = metadata
        .get("properties")
        .and_then(Value::as_array)
        .map(|existing| {
            existing
                .iter()
                .filter(|p| {
                    !text(Some(p), "name")
                        .is_some_and(|n| n.starts_with(&format!("{PROPERTY_PREFIX}assessed.")))
                })
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    let mut add = |name: &str, value: String| {
        #[cfg(test)]
        crate::output::names::check(name);
        properties.push(json!({ "name": format!("{PROPERTY_PREFIX}{name}"), "value": value }));
    };
    add("assessed.at", timestamp.to_string());
    if let Some(time) = time_before {
        add("assessed.timeBefore", time);
    }
    add("assessed.assets", document.assets.to_string());
    add(
        "assessed.assetsOfOtherTools",
        document.of_other_tools.to_string(),
    );
    add("assessed.findings", inventory.findings.len().to_string());
    if let Some(policy) = inventory.scan.options.get("policy") {
        add("assessed.policy", policy.clone());
    }
    for policy in &inventory.scan.judged_by {
        add(
            &format!("assessed.policy.{}", policy.id),
            crate::output::what_a_policy_is(policy),
        );
    }
    if let Some(left) = inventory.scan.options.get(SUITES_LEFT_WHOLE) {
        add("assessed.cipherSuitesNotTakenApart", left.clone());
    }
    if signed {
        add(
            "assessed.signatureRemoved",
            "the document was signed before the findings were added".to_string(),
        );
    }
    for name in document.not_recognised.iter().take(MAX_NAMES) {
        add("assessed.nameNotRecognised", name.clone());
    }
    let more = document.not_recognised.len().saturating_sub(MAX_NAMES);
    if more > 0 {
        add("assessed.nameNotRecognised.more", more.to_string());
    }
    metadata.insert("properties".to_string(), Value::Array(properties));
    json
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assess::assess;
    use crate::fsio::FileView;
    use crate::limits::Limits;
    use crate::output::cyclonedx::CdxOptions;
    use crate::readers::{self, Ctx};
    use crate::validate::{self, Schema};

    const NOW: i64 = 1_800_000_000;

    #[test]
    fn a_secret_of_another_tool_is_not_in_the_document_with_the_findings() {
        let mut document = of_another_tool();
        document["components"][1]["evidence"]["occurrences"][0]["location"] =
            json!("https://u:FILLER@example.org/a.java");
        document["components"][1]["properties"] =
            json!([{ "name": "vault.token", "value": "FILLER" }]);
        document["components"].as_array_mut().unwrap().push(json!({
            "type": "cryptographic-asset", "bom-ref": "word", "name": "db password",
            "cryptoProperties": { "assetType": "related-crypto-material",
                "relatedCryptoMaterialProperties": { "type": "password", "value": "FILLER" } }
        }));
        let mut read = read(document, "theirs", NOW, 100).unwrap();
        assert_eq!(read.secrets_left_out, 3);
        assess(&mut read.inventory);
        let annotated = annotate(&read, "2027-01-15T08:00:00Z");
        assert!(!annotated.to_string().contains("FILLER"), "{annotated}");
        validate::require_valid(&annotated, Schema::CycloneDx16, "annotated").unwrap();
        let word = annotated["components"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["bom-ref"] == "word")
            .unwrap();
        assert_eq!(
            parts::property(word, "qnsqy-cbom:value.leftOut"),
            Some("true")
        );
        assert_eq!(
            parts::property(&annotated["metadata"], "qnsqy-cbom:handedOn.secretsLeftOut"),
            Some("3")
        );
        // Without one the document says nothing of it.
        let clean = super::read(of_another_tool(), "theirs", NOW, 100).unwrap();
        assert_eq!(clean.secrets_left_out, 0);
        assert!(!annotate(&clean, "2027-01-15T08:00:00Z")
            .to_string()
            .contains("eftOut"));
    }

    /// A document as a tool that reads source code writes it: names of the
    /// Java Cryptography Architecture, no properties of this tool.
    fn of_another_tool() -> Value {
        json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "metadata": { "tools": [ { "vendor": "Example", "name": "source-scanner", "version": "1.0" } ] },
            "components": [
                { "type": "library", "name": "app", "bom-ref": "app", "version": "1.0" },
                { "type": "cryptographic-asset", "bom-ref": "alg-1", "name": "SHA256withRSA",
                  "cryptoProperties": { "assetType": "algorithm",
                    "algorithmProperties": { "primitive": "signature", "parameterSetIdentifier": "2048", "cryptoFunctions": ["sign"] },
                    "oid": "1.2.840.113549.1.1.11" },
                  "properties": [ { "name": "example:rule", "value": "java-signature" } ],
                  "evidence": { "occurrences": [ { "location": "src/main/java/App.java", "line": 42, "additionalContext": "java.security.Signature#getInstance" } ] } },
                { "type": "cryptographic-asset", "bom-ref": "alg-2", "name": "AES/CBC/PKCS5Padding",
                  "cryptoProperties": { "assetType": "algorithm",
                    "algorithmProperties": { "primitive": "block-cipher", "parameterSetIdentifier": "128", "mode": "cbc" } } },
                { "type": "cryptographic-asset", "bom-ref": "alg-3", "name": "MD5",
                  "cryptoProperties": { "assetType": "algorithm", "algorithmProperties": { "primitive": "hash" } } },
                { "type": "cryptographic-asset", "name": "Threefish-512",
                  "cryptoProperties": { "assetType": "algorithm", "algorithmProperties": { "primitive": "block-cipher" } } },
                { "type": "cryptographic-asset", "bom-ref": "alg-4", "name": "RSA",
                  "cryptoProperties": { "assetType": "algorithm",
                    "algorithmProperties": { "primitive": "pke", "parameterSetIdentifier": "2048" } } },
                { "type": "cryptographic-asset", "bom-ref": "key-1", "name": "signing key",
                  "cryptoProperties": { "assetType": "related-crypto-material",
                    "relatedCryptoMaterialProperties": { "type": "private-key", "algorithmRef": "alg-4", "size": 2048,
                      "securedBy": { "mechanism": "None" } } } },
                { "type": "cryptographic-asset", "bom-ref": "tls-1", "name": "TLSv1.0",
                  "cryptoProperties": { "assetType": "protocol",
                    "protocolProperties": { "type": "tls", "version": "1.0",
                      "cipherSuites": [ { "name": "TLS_RSA_WITH_3DES_EDE_CBC_SHA" } ] } } },
                { "type": "cryptographic-asset", "bom-ref": "cert-1", "name": "CN=old",
                  "cryptoProperties": { "assetType": "certificate",
                    "certificateProperties": { "subjectName": "CN=old", "issuerName": "CN=old",
                      "notValidBefore": "2015-01-01T00:00:00Z", "notValidAfter": "2020-01-01T00:00:00Z",
                      "signatureAlgorithmRef": "alg-1" } } }
            ],
            "dependencies": [
                { "ref": "app", "dependsOn": ["alg-1", "alg-2"] },
                { "ref": "key-1", "dependsOn": ["alg-4"] }
            ]
        })
    }

    /// The bound on what one scanned file gives is none for a list, which has
    /// its own (`MAX_ASSETS`) and is refused above it.
    #[test]
    fn a_list_with_more_entries_than_a_file_gives_is_read_to_its_end() {
        let count = crate::model::MOST_IN_A_FILE + 1;
        let components: Vec<Value> = (0..count)
            .map(|n| {
                json!({
                    "type": "cryptographic-asset",
                    "bom-ref": format!("a/{n}"),
                    "name": "SHA-256",
                    "cryptoProperties": { "assetType": "algorithm" }
                })
            })
            .collect();
        let list = json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": components
        });
        let document = read(list, "theirs.cdx.json", NOW, 100).unwrap();
        assert_eq!(document.assets, count);
        assert_eq!(document.inventory.assets().count(), count);
    }

    fn assessed(json: Value) -> Document {
        let mut document = read(json, "theirs.cdx.json", NOW, 100).unwrap();
        assess(&mut document.inventory);
        document
    }

    fn rules_of<'a>(document: &'a Document, asset: &str) -> Vec<&'a str> {
        document
            .inventory
            .findings
            .iter()
            .filter(|f| f.asset == asset)
            .map(|f| f.rule)
            .collect()
    }

    /// The status, the class and the findings (each with its severity, in
    /// order) of the one entry of a document of algorithm entries.
    fn verdict_of_one_entry(
        name: &str,
        fields: Value,
        version: &str,
        managed: bool,
    ) -> (crate::assess::fips::Approval, &'static str, Vec<String>) {
        let document = assessed(entries_with(&[(name, fields, None)], managed, version));
        let found = document.inventory.get("n0").unwrap();
        let spec = found.spec().unwrap();
        let mut findings: Vec<String> = document
            .inventory
            .findings
            .iter()
            .filter(|f| f.asset == "n0")
            .map(|f| format!("{} [{:?}]", f.rule, f.severity))
            .collect();
        findings.sort();
        (
            crate::assess::fips::status(spec, found.basis).approval,
            crate::assess::classify::quantum(spec).as_str(),
            findings,
        )
    }

    /// The field of a curve that has several names: the own one agrees, the
    /// one of another curve does not.
    #[test]
    fn a_curve_of_wtls_agrees_with_its_own_field_and_with_no_other() {
        let curve = |number: u32| format!("wap-wsg-idm-ecid-wtls{number}");
        for (key, body) in [("ellipticCurve", "wtls/"), ("curve", "")] {
            for number in [1, 3, 8, 9, 12] {
                let name = format!("ECDSA-{}", curve(number));
                let read = |field: String| {
                    let fields = json!({ (key): field });
                    read_algorithm(&name, Some(&fields), None, true)
                };
                let own = format!("{body}{}", curve(number));
                let spec = AlgorithmSpec::new(Family::Ecdsa).set(curve(number));
                assert_eq!(read(own.clone()).as_ref(), Ok(&spec), "{name}, {key}");
                assert_eq!(read(own.to_uppercase()).as_ref(), Ok(&spec), "{name}");
                for other in [curve(7), curve(4), "nist/P-256".into(), "secp160r1".into()] {
                    let why = read(other.clone()).unwrap_err();
                    let said = format!("its field {key} says {other}");
                    assert!(why.contains(&said), "{name}, {other}: {why}");
                }
            }
            // Beside a name that states no curve, the field gives it.
            let fields = json!({ (key): format!("{body}{}", curve(8)) });
            let read = read_algorithm("ECDSA", Some(&fields), None, false).unwrap();
            assert_eq!(read, AlgorithmSpec::new(Family::Ecdsa).set(curve(8)));
        }
    }

    /// PCBC is no mode that this tool holds, so no field may turn it into one
    /// that a policy allows.
    #[test]
    fn a_mode_beside_the_name_does_not_replace_pcbc() {
        for mode in ["cbc", "gcm", "ecb"] {
            let read = read_algorithm("AES-256-PCBC", Some(&json!({ "mode": mode })), None, false);
            let why = read.unwrap_err();
            assert_eq!(why, format!("AES-256-PCBC (its field mode says {mode})"));
        }
        for mode in ["other", "unknown", ""] {
            let read = read_algorithm("AES-256-PCBC", Some(&json!({ "mode": mode })), None, false);
            assert_eq!(read.unwrap().mode, None, "{mode}");
        }
        let cbc = read_algorithm("AES-256", Some(&json!({ "mode": "cbc" })), None, false);
        assert_eq!(cbc.unwrap().mode, Some(crate::model::Mode::Cbc));
    }

    /// The generator that NIST withdrew is judged by its name, whatever curve
    /// stands behind it or in a field. No other generator has a curve.
    #[test]
    fn dual_ec_drbg_is_judged_with_its_curve_and_only_another_curve_is_said() {
        use crate::assess::fips::Approval::{NotApproved, NotDetermined};
        let weak = "weak/random-generator [High]";
        let unread = "review/not-identified [Medium]";
        for managed in [false, true] {
            for (name, fields, status, findings) in [
                ("Dual_EC_DRBG", json!({}), NotApproved, vec![weak]),
                ("Dual_EC_DRBG-P-256", json!({}), NotApproved, vec![weak]),
                ("Dual_EC_DRBG P-256", json!({}), NotApproved, vec![weak]),
                (
                    "Dual_EC_DRBG-P-521-SHA-512",
                    json!({}),
                    NotApproved,
                    vec![weak],
                ),
                (
                    "Dual_EC_DRBG",
                    json!({ "ellipticCurve": "nist/P-256" }),
                    NotApproved,
                    vec![weak],
                ),
                (
                    "Dual_EC_DRBG-P-256",
                    json!({ "ellipticCurve": "secg/secp256r1" }),
                    NotApproved,
                    vec![weak],
                ),
                (
                    "Dual_EC_DRBG",
                    json!({ "parameterSetIdentifier": "P-384" }),
                    NotApproved,
                    vec![weak],
                ),
                // Two curves: said, and the generator stays weak.
                (
                    "Dual_EC_DRBG-P-256",
                    json!({ "ellipticCurve": "nist/P-384" }),
                    NotApproved,
                    vec![unread, weak],
                ),
                // A curve of another generator, or a word that is not read:
                // said, and the generator stays weak.
                (
                    "Dual_EC_DRBG-P-224-SHA-256",
                    json!({}),
                    NotApproved,
                    vec![unread, weak],
                ),
                (
                    "Dual_EC_DRBG-foo",
                    json!({}),
                    NotApproved,
                    vec![unread, weak],
                ),
                ("CTR_DRBG-AES-256", json!({}), NotDetermined, vec![]),
                ("HMAC_DRBG SHA-256", json!({}), NotDetermined, vec![]),
                (
                    "CTR_DRBG-AES-256",
                    json!({ "ellipticCurve": "nist/P-256" }),
                    NotDetermined,
                    vec![unread],
                ),
            ] {
                let read = verdict_of_one_entry(name, fields.clone(), "1.7", managed);
                assert_eq!(read.0, status, "{name} {fields}");
                assert_eq!(read.2, findings, "{name} {fields}");
            }
        }
    }

    #[test]
    fn a_curve_in_a_curve_field_is_read_with_the_tables_that_read_a_curve_in_a_name() {
        use crate::assess::fips::Approval;
        let has = |findings: &[String], rule: &str| findings.iter().any(|f| f.starts_with(rule));
        for managed in [false, true] {
            // A curve held only by its name, in the 1.6 field and in the 1.7
            // field as the registry writes it, beside a name that states no
            // curve: what the name with that curve gives.
            for version in ["1.6", "1.7"] {
                let named =
                    verdict_of_one_entry("ECDSA-secp112r1-SHA-256", json!({}), version, managed);
                assert_eq!(named.0, Approval::NotApproved, "{named:?}");
                assert!(has(&named.2, "weak/curve [High]"), "{named:?}");
                let mut fields = vec![
                    json!({ "curve": "secp112r1" }),
                    // Hostile: white space and capitals; the registry's
                    // spelling in the free 1.6 field.
                    json!({ "curve": " SECP112R1\t" }),
                    json!({ "curve": "secg/secp112r1" }),
                ];
                if version == "1.7" {
                    fields.push(json!({ "ellipticCurve": "secg/secp112r1" }));
                    fields.push(json!({ "ellipticCurve": "secg/secp112r1", "curve": "secp112r1" }));
                }
                for field in fields {
                    let place = format!("ECDSA-SHA-256 beside {field}, {version}, own {managed}");
                    let read =
                        read_algorithm("ECDSA-SHA-256", Some(&field), None, managed).unwrap();
                    assert_eq!(read.parameter_set.as_deref(), Some("secp112r1"), "{place}");
                    assert_eq!(
                        verdict_of_one_entry("ECDSA-SHA-256", field.clone(), version, managed),
                        named,
                        "{place}"
                    );
                    // The same curve beside the name that states it changes
                    // nothing.
                    assert_eq!(
                        verdict_of_one_entry("ECDSA-secp112r1-SHA-256", field, version, managed),
                        named,
                        "{place}"
                    );
                }
            }
            // A name in the shape of a curve held by name that no table
            // holds is said, never passed over and never taken for a curve.
            for (name, field) in [
                ("ECDSA-SHA-256", json!({ "curve": "secp112r3" })),
                ("ECDH", json!({ "ellipticCurve": "secg/secp112r3" })),
                ("ECDSA", json!({ "curve": " SECP160R3 " })),
                ("ECDSA-secp112r1-SHA-256", json!({ "curve": "secp112r3" })),
                ("ECDSA-P-256", json!({ "curve": "brainpoolP161r1" })),
            ] {
                let key = field
                    .as_object()
                    .and_then(|o| o.keys().next().cloned())
                    .unwrap();
                let read = read_algorithm(name, Some(&field), None, managed);
                assert!(
                    read.as_ref()
                        .is_err_and(|why| why.contains(&format!("its field {key} says"))),
                    "{name} beside {field}: {read:?}"
                );
                let (_, class, findings) =
                    verdict_of_one_entry(name, field.clone(), "1.7", managed);
                assert_eq!(class, "vulnerable", "{name} beside {field}");
                assert!(
                    has(&findings, "review/not-identified"),
                    "{name} beside {field}: {findings:?}"
                );
                if !name.contains("secp112r1") {
                    assert!(
                        !has(&findings, "weak/curve"),
                        "{name} beside {field}: {findings:?}"
                    );
                }
            }
            // A name that is not read as a whole keeps the curve the field
            // states for its run on curves (`ECDSA` in `ECDSA-FOO`).
            let (_, _, findings) =
                verdict_of_one_entry("ECDSA-FOO", json!({ "curve": "secp112r1" }), "1.6", managed);
            assert!(has(&findings, "weak/curve [High]"), "{findings:?}");
            assert!(has(&findings, "review/not-identified"), "{findings:?}");
        }
        // A curve beside a family that has no curve stays a contradiction.
        let read = read_algorithm(
            "RSA-2048",
            Some(&json!({ "curve": "secp112r1" })),
            None,
            false,
        );
        assert!(read.is_err_and(|why| why.contains("its field curve says secp112r1")));
    }

    #[test]
    fn the_registrys_spelling_of_a_curve_is_the_same_curve_and_another_curve_is_said() {
        use crate::assess::fips::Approval;
        let has = |findings: &[String], rule: &str| findings.iter().any(|f| f.starts_with(rule));
        let negative =
            |status: Approval| matches!(status, Approval::NotApproved | Approval::LegacyUseOnly);
        for managed in [false, true] {
            // `nist/K-163` is `secg/sect163k1` in the registry: a curve
            // below 224 bits.
            let k163 = verdict_of_one_entry("ECDSA-sect163k1", json!({}), "1.7", managed);
            assert!(has(&k163.2, "weak/curve [High]"), "{k163:?}");
            // Another curve beside an algorithm on a curve: a contradiction.
            // What the name gives stays, and what the curve of the field
            // gives is added where it is negative: its weakness, and its
            // status where that is not approved or legacy use only.
            for (version, field, on_the_field) in [
                (
                    "1.6",
                    json!({ "parameterSetIdentifier": "nist/K-163" }),
                    Some("ECDSA-sect163k1"),
                ),
                ("1.6", json!({ "curve": "x963/ansip384r1" }), None),
                (
                    "1.7",
                    json!({ "ellipticCurve": "nist/K-163" }),
                    Some("ECDSA-sect163k1"),
                ),
                // Hostile: capitals and white space; a name of the registry
                // that only one curve has, written alone; a curve of
                // another body whose other names include it; a curve held
                // only by its name; a curve of the registry that no table
                // of this tool reads, with a slash inside its name.
                (
                    "1.6",
                    json!({ "curve": " NIST/K-163 " }),
                    Some("ECDSA-sect163k1"),
                ),
                ("1.6", json!({ "curve": "K-163" }), Some("ECDSA-sect163k1")),
                (
                    "1.7",
                    json!({ "ellipticCurve": "wtls/wap-wsg-idm-ecid-wtls3" }),
                    Some("ECDSA-sect163k1"),
                ),
                (
                    "1.6",
                    json!({ "curve": "secp112r1" }),
                    Some("ECDSA-secp112r1"),
                ),
                ("1.7", json!({ "ellipticCurve": "mnt/mnt2/1" }), None),
            ] {
                // The curves MNT are made for pairings: the name alone says it.
                let for_pairings = field["ellipticCurve"] == "mnt/mnt2/1";
                let weak = on_the_field.is_some() || for_pairings;
                let place = format!("ECDSA-P-256 beside {field}, {version}, own {managed}");
                let key = field
                    .as_object()
                    .and_then(|o| o.keys().next().cloned())
                    .unwrap();
                let read = read_algorithm("ECDSA-P-256", Some(&field), None, managed);
                assert!(
                    read.as_ref()
                        .is_err_and(|why| why.contains(&format!("its field {key} says"))),
                    "{place}: {read:?}"
                );
                let (status, class, findings) =
                    verdict_of_one_entry("ECDSA-P-256", field.clone(), version, managed);
                assert_eq!(class, "vulnerable", "{place}");
                assert!(
                    has(&findings, "quantum/signature [High]"),
                    "{place}: {findings:?}"
                );
                assert!(
                    has(&findings, "review/not-identified"),
                    "{place}: {findings:?}"
                );
                assert_eq!(
                    has(&findings, "weak/curve [High]"),
                    weak,
                    "{place}: {findings:?}"
                );
                let own_status = on_the_field
                    .map(|alone| verdict_of_one_entry(alone, json!({}), version, managed).0)
                    .filter(|own| negative(*own));
                assert_eq!(
                    status,
                    own_status.unwrap_or(Approval::NotDetermined),
                    "{place}"
                );
            }
            // The registry's names of the same curve agree: nothing changes.
            for (name, field) in [
                ("ECDSA-P-384", json!({ "curve": "x963/ansip384r1" })),
                ("ECDSA-P-384", json!({ "ellipticCurve": "x963/ansip384r1" })),
                (
                    "ECDSA-P-384",
                    json!({ "parameterSetIdentifier": "x963/ansip384r1" }),
                ),
                ("ECDSA-sect163k1", json!({ "ellipticCurve": "nist/K-163" })),
                ("ECDSA-sect163k1", json!({ "curve": "x963/ansit163k1" })),
                (
                    "ECDSA-sect163k1",
                    json!({ "parameterSetIdentifier": "wtls/wap-wsg-idm-ecid-wtls3" }),
                ),
                (
                    "ECDH-secp112r1",
                    json!({ "ellipticCurve": "wtls/wap-wsg-idm-ecid-wtls6" }),
                ),
                (
                    "ECDSA-P-224",
                    json!({ "ellipticCurve": "wtls/wap-wsg-idm-ecid-wtls12" }),
                ),
            ] {
                for version in ["1.6", "1.7"] {
                    assert_eq!(
                        verdict_of_one_entry(name, field.clone(), version, managed),
                        verdict_of_one_entry(name, json!({}), version, managed),
                        "{name} beside {field}, {version}, own {managed}"
                    );
                }
            }
            // Beside a name that states no curve, the registry's name fills
            // it in.
            assert_eq!(
                verdict_of_one_entry(
                    "ECDSA",
                    json!({ "ellipticCurve": "nist/K-163" }),
                    "1.7",
                    managed
                ),
                k163
            );
        }
        // Every curve of the registry, by the name the registry gives it,
        // beside an algorithm on curves that states none: read as by each
        // other name of it that this tool reads, or said; never passed over.
        let definitions: Value =
            serde_json::from_str(include_str!("../schemas/cryptography-defs.json")).unwrap();
        let curve_of = |written: &str| {
            read_algorithm(
                "ECDSA",
                Some(&json!({ "ellipticCurve": written })),
                None,
                false,
            )
        };
        let (mut taken, mut said) = (0, 0);
        for body in definitions["ellipticCurves"].as_array().unwrap() {
            for curve in body["curves"].as_array().unwrap() {
                let written = format!(
                    "{}/{}",
                    body["name"].as_str().unwrap(),
                    curve["name"].as_str().unwrap()
                );
                match curve_of(&written) {
                    Ok(read) => {
                        taken += 1;
                        assert!(
                            read.curve.is_some() || read.parameter_set.is_some(),
                            "{written}: {read:?}"
                        );
                        for alias in curve["aliases"].as_array().into_iter().flatten() {
                            let other = format!(
                                "{}/{}",
                                alias["category"].as_str().unwrap(),
                                alias["name"].as_str().unwrap()
                            );
                            if let Ok(by_other) = curve_of(&other) {
                                assert_eq!(by_other, read, "{written} and {other}");
                            }
                        }
                    }
                    Err(why) => {
                        said += 1;
                        assert!(
                            why.contains(&format!("its field ellipticCurve says {written}")),
                            "{written}: {why}"
                        );
                    }
                }
            }
        }
        // Each name of the NIST and X9.63 bodies has another name this tool
        // reads.
        for body in ["nist/", "x963/"] {
            for curve in definitions["ellipticCurves"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|b| body.starts_with(b["name"].as_str().unwrap()))
                .flat_map(|b| b["curves"].as_array().unwrap())
            {
                let written = format!("{body}{}", curve["name"].as_str().unwrap());
                assert!(curve_of(&written).is_ok(), "{written}");
            }
        }
        assert!(taken > 100 && said > 50, "taken {taken}, said {said}");
    }

    #[test]
    fn the_mode_field_is_read_with_the_mode_table_and_a_padding_that_is_not_used_is_said() {
        use crate::assess::fips::Approval;
        use crate::model::Mode;
        let has = |findings: &[String], rule: &str| findings.iter().any(|f| f.starts_with(rule));
        // The texts of the review findings of the one entry.
        let reviews = |name: &str, fields: Value, managed: bool| -> Vec<String> {
            let document = assessed(entries_with(&[(name, fields, None)], managed, "1.6"));
            document
                .inventory
                .findings
                .iter()
                .filter(|f| f.asset == "n0" && f.rule == "review/not-identified")
                .map(|f| f.message.clone())
                .collect()
        };
        let schema: Value =
            serde_json::from_str(include_str!("../schemas/bom-1.6.schema.json")).unwrap();
        let modes: Vec<String> = schema
            .pointer(
                "/definitions/cryptoProperties/properties/algorithmProperties/properties/mode/enum",
            )
            .and_then(Value::as_array)
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect();
        assert_eq!(modes.len(), 9, "{modes:?}");
        for managed in [false, true] {
            for version in ["1.6", "1.7"] {
                let place = |what: &str| format!("{what}, {version}, own {managed}");
                // A name that states no mode: the field fills it in.
                let ecb = verdict_of_one_entry("AES-128-ECB", json!({}), version, managed);
                assert!(has(&ecb.2, "weak/ecb [Medium]"), "{ecb:?}");
                for field in [
                    json!({ "mode": "ecb" }),
                    // Hostile: white space and capitals; the old path.
                    json!({ "mode": " ECB\n" }),
                    json!({ "mode": "ecb", "primitive": "block-cipher" }),
                ] {
                    assert_eq!(
                        verdict_of_one_entry("AES-128", field.clone(), version, managed),
                        ecb,
                        "{}",
                        place(&format!("AES-128 beside {field}"))
                    );
                }
                // The mode the name states agrees.
                assert_eq!(
                    verdict_of_one_entry("AES-128-GCM", json!({ "mode": "gcm" }), version, managed),
                    verdict_of_one_entry("AES-128-GCM", json!({}), version, managed),
                    "{}",
                    place("AES-128-GCM beside gcm")
                );
                // Another mode: a contradiction. What the name gives stays,
                // and the weakness of the mode of the field is added.
                let read = read_algorithm(
                    "AES-128-CBC",
                    Some(&json!({ "mode": "ecb" })),
                    None,
                    managed,
                );
                assert!(
                    read.as_ref()
                        .is_err_and(|why| why.contains("its field mode says ecb")),
                    "{read:?}"
                );
                let (status, class, findings) =
                    verdict_of_one_entry("AES-128-CBC", json!({ "mode": "ecb" }), version, managed);
                let at = place("AES-128-CBC beside ecb");
                assert!(has(&findings, "weak/ecb [Medium]"), "{at}: {findings:?}");
                assert!(
                    has(&findings, "review/not-identified"),
                    "{at}: {findings:?}"
                );
                assert_eq!(class, "unknown", "{at}");
                assert!(
                    !matches!(status, Approval::Approved | Approval::Conditional),
                    "{at}: {status:?}"
                );
            }
            // Every value of the schema's list beside a name that states no
            // mode: read with the table of modes, or said.
            let alone = verdict_of_one_entry("AES-128", json!({}), "1.6", managed);
            for value in &modes {
                let field = json!({ "mode": value });
                let read = read_algorithm("AES-128", Some(&field), None, managed).unwrap();
                let said = reviews("AES-128", field.clone(), managed);
                if let Some(mode) = names::mode_word(value) {
                    assert_eq!(read.mode, Some(mode), "{value}");
                    assert!(said.is_empty(), "{value}: {said:?}");
                } else if value == "unknown" {
                    // The document's own word for "not known" says nothing.
                    assert_eq!(read.mode, None, "{value}");
                    assert!(said.is_empty(), "{value}: {said:?}");
                    assert_eq!(
                        verdict_of_one_entry("AES-128", field, "1.6", managed),
                        alone,
                        "{value}"
                    );
                } else {
                    assert_eq!(read.mode, None, "{value}");
                    assert!(
                        said.iter()
                            .any(|text| text.contains(&format!("the mode {value}"))),
                        "{value}: {said:?}"
                    );
                    let (status, class, findings) =
                        verdict_of_one_entry("AES-128", field, "1.6", managed);
                    assert_eq!((status, class), (alone.0, alone.1), "{value}");
                    let mut expected = alone.2.clone();
                    expected.push("review/not-identified [Medium]".to_string());
                    expected.sort();
                    assert_eq!(findings, expected, "{value}");
                }
            }
            assert_eq!(
                modes
                    .iter()
                    .filter(|value| names::mode_word(value).is_none())
                    .count(),
                2,
                "{modes:?}"
            );
            // Hostile: two modes in one value are no mode, never the first of
            // them.
            let field = json!({ "mode": "gcm-siv", "primitive": "ae" });
            let read = read_algorithm("AES-128", Some(&field), None, managed).unwrap();
            assert_eq!(read.mode, None);
            assert!(reviews("AES-128", field, managed)
                .iter()
                .any(|text| text.contains("the mode gcm-siv")));
            // This tool's own spelling of each mode agrees with the mode the
            // name states (`cbc` for CBC with an HMAC, `other` for KW).
            let mut compared = 0;
            for mode in [
                Mode::Cbc,
                Mode::CbcHmac,
                Mode::Ecb,
                Mode::Ccm,
                Mode::Gcm,
                Mode::Cfb,
                Mode::Ofb,
                Mode::Ctr,
                Mode::Xts,
                Mode::Kw,
                Mode::Kwp,
                Mode::Eax,
                Mode::Ocb,
                Mode::Siv,
                Mode::Cts,
                Mode::Cfb1,
                Mode::Cfb8,
                Mode::Xctr,
                Mode::Hctr2,
                Mode::Ff1,
            ] {
                let name = AlgorithmSpec::new(Family::Aes).bits(256).mode(mode).name();
                let alone = verdict_of_one_entry(&name, json!({}), "1.6", managed);
                if has(&alone.2, "review/") {
                    continue;
                }
                compared += 1;
                assert_eq!(
                    verdict_of_one_entry(&name, json!({ "mode": mode.cdx() }), "1.6", managed),
                    alone,
                    "{name} beside {}",
                    mode.cdx()
                );
            }
            assert!(compared >= 12, "{compared}");
            // A mode beside a family that has no mode: a contradiction,
            // except ECB beside RSA, the way Java writes RSA.
            for (name, value) in [
                ("SHA-256", "cbc"),
                ("RSA-2048", "gcm"),
                ("ECDSA-P-256", "other"),
                ("HMAC-SHA-256", "ecb"),
            ] {
                let read = read_algorithm(name, Some(&json!({ "mode": value })), None, managed);
                assert!(
                    read.as_ref()
                        .is_err_and(|why| why.contains(&format!("its field mode says {value}"))),
                    "{name} beside {value}: {read:?}"
                );
            }
            assert_eq!(
                verdict_of_one_entry("RSA-2048", json!({ "mode": "ecb" }), "1.6", managed),
                verdict_of_one_entry("RSA-2048", json!({}), "1.6", managed)
            );
            // A name that is not read as a whole keeps the mode of the field
            // for its cipher.
            let (_, _, findings) =
                verdict_of_one_entry("AES-FOO", json!({ "mode": "ecb" }), "1.6", managed);
            assert!(has(&findings, "weak/ecb"), "{findings:?}");
            // The padding: used where the name reader reads the same word in
            // a name of that family, else said; never guessed into a scheme.
            for (name, field) in [
                // The use stays open, as before.
                ("RSA-2048", json!({ "padding": "pkcs1v15" })),
                // This tool writes PSS so.
                ("RSA-PSS-SHA-256", json!({ "padding": "other" })),
                ("RSA-OAEP-SHA-256", json!({ "padding": "oaep" })),
                ("SHA256withRSA", json!({ "padding": "pkcs1v15" })),
                // Words that say nothing in a cipher's name
                // (`AES/CBC/PKCS5Padding`).
                ("AES-128-CBC", json!({ "padding": "pkcs5" })),
                ("AES-128-CBC", json!({ "padding": "PKCS7" })),
            ] {
                assert_eq!(
                    verdict_of_one_entry(name, field.clone(), "1.6", managed),
                    verdict_of_one_entry(name, json!({}), "1.6", managed),
                    "{name} beside {field}"
                );
            }
            assert_eq!(
                read_algorithm(
                    "RSA-2048",
                    Some(&json!({ "padding": "oaep" })),
                    None,
                    managed
                )
                .unwrap()
                .rsa_scheme,
                Some(RsaScheme::Oaep)
            );
            // A padding of PKCS #1 that the scheme of the name does not
            // have: a contradiction.
            for (name, value) in [
                ("RSA-PSS-SHA-256", "oaep"),
                ("RSA-OAEP-SHA-256", "pkcs1v15"),
                ("RSA-OAEP-SHA-256", "other"),
                ("SHA256withRSA", " OAEP "),
            ] {
                let read = read_algorithm(name, Some(&json!({ "padding": value })), None, managed);
                let why = format!("its field padding says {}", value.trim());
                assert!(
                    read.as_ref().is_err_and(|reason| reason.contains(&why)),
                    "{name} beside {value}: {read:?}"
                );
            }
            // Every other value is said, beside what the name gives (`unknown`
            // says nothing: its own test).
            for (name, value) in [
                ("RSA-2048", "pkcs5"),
                ("RSA", "other"),
                ("AES-128-CBC", "oaep"),
                ("AES-128-CBC", "raw"),
                ("ECDSA-P-256", "pkcs1v15"),
                ("SHA-256", "other"),
            ] {
                let field = json!({ "padding": value });
                let alone = verdict_of_one_entry(name, json!({}), "1.6", managed);
                let (status, class, findings) =
                    verdict_of_one_entry(name, field.clone(), "1.6", managed);
                assert_eq!((status, class), (alone.0, alone.1), "{name} beside {value}");
                assert!(
                    alone.2.iter().all(|f| findings.contains(f)),
                    "{name} beside {value}: {findings:?}"
                );
                assert!(
                    reviews(name, field, managed)
                        .iter()
                        .any(|text| text.contains(&format!("the padding {value}"))),
                    "{name} beside {value}"
                );
            }
            // `other` beside RSA whose use is open is not taken for PSS.
            assert_eq!(
                read_algorithm("RSA", Some(&json!({ "padding": "other" })), None, managed)
                    .unwrap()
                    .rsa_scheme,
                None
            );
        }
    }

    #[test]
    fn the_padding_raw_says_that_rsa_has_none() {
        for managed in [false, true] {
            let of = |name: &str, field: serde_json::Value| {
                verdict_of_one_entry(name, field, "1.6", managed)
            };
            let raw = |findings: &[String]| {
                findings
                    .iter()
                    .any(|finding| finding.contains("weak/rsa-without-padding"))
            };
            assert!(raw(&of("RSA-2048", json!({ "padding": "raw" })).2));
            assert!(raw(&of("RSA-2048-NoPadding", json!({})).2));
            assert!(!raw(&of("RSA-2048", json!({})).2));
            // The name says another padding.
            assert!(!raw(&of("RSA-OAEP-SHA-256", json!({ "padding": "raw" })).2));
        }
    }

    #[test]
    fn a_mode_or_a_padding_that_says_it_is_not_known_says_nothing() {
        // `unknown` is the document's own word for "not known", a value of
        // the schema's lists: it is an absent field, like an empty one. No
        // property and no review, beside any name.
        for managed in [false, true] {
            for version in ["1.6", "1.7"] {
                for (name, key) in [
                    ("AES-128-GCM", "mode"),
                    ("AES-128", "mode"),
                    ("SHA-256", "mode"),
                    ("RSA-2048", "padding"),
                    ("AES-128-CBC", "padding"),
                ] {
                    let alone = verdict_of_one_entry(name, json!({}), version, managed);
                    // Hostile: capitals, and white space around the value.
                    for value in ["unknown", "UNKNOWN", " Unknown\t"] {
                        let mut fields = Map::new();
                        fields.insert(key.to_string(), json!(value));
                        let fields = Value::Object(fields);
                        let place = format!("{name} beside {fields}, {version}, own {managed}");
                        assert_eq!(
                            verdict_of_one_entry(name, fields.clone(), version, managed),
                            alone,
                            "{place}"
                        );
                        let document =
                            assessed(entries_with(&[(name, fields, None)], managed, version));
                        let found = document.inventory.get("n0").unwrap();
                        assert!(
                            !found
                                .properties
                                .keys()
                                .any(|property| property.ends_with(".notRecognised")),
                            "{place}: {:?}",
                            found.properties
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn an_identifier_says_more_than_a_bare_name_and_a_contradiction_is_not_identified() {
        let read = |name: &str, oid: &str| algorithm_spec(name, None, Some(oid), false);
        // "RSA" with the identifier of MD5 with RSA: a signature over MD5.
        let weak = read("RSA", "1.2.840.113549.1.1.4");
        assert_eq!(weak.family, Family::Rsa);
        assert_eq!(weak.digest, Some(HashAlg::Md5));
        assert_eq!(weak.rsa_scheme, Some(RsaScheme::Pkcs1v15Signature));
        // The name of the registry leaves the use open: the identifier of a
        // signature decides it.
        let signed = read("RSA-PKCS1-1.5", "1.2.840.113549.1.1.11");
        assert_eq!(signed.rsa_scheme, Some(RsaScheme::Pkcs1v15Signature));
        assert_eq!(signed.digest, Some(HashAlg::Sha256));
        // The multi-tree variant of XMSS, told by its identifier.
        assert_eq!(
            read("XMSS", "1.3.6.1.5.5.7.6.35").parameter_set.as_deref(),
            Some("XMSSMT")
        );
        // Name and identifier that agree change nothing.
        assert_eq!(
            read("SHA-256", "2.16.840.1.101.3.4.2.1"),
            HashAlg::Sha256.spec()
        );
        // Name and identifier that disagree: not identified, and it says why.
        for (name, oid) in [
            ("SHA-256", "1.2.840.113549.1.1.4"),
            ("ML-DSA-87", "2.16.840.1.101.3.4.3.34"),
        ] {
            let spec = read(name, oid);
            assert_eq!(
                spec.family,
                Family::Unknown,
                "{name} {oid}: {}",
                spec.name()
            );
            assert!(spec
                .label
                .as_deref()
                .unwrap()
                .contains("its object identifier names"));
        }
        // An identifier this tool does not know leaves the name as it is.
        assert_eq!(read("SHA-256", "1.2.3.4.5"), HashAlg::Sha256.spec());
        // The curve of EdDSA and of X25519 from the field beside the name.
        let field = |name: &str, curve: &str| {
            let properties = json!({ "ellipticCurve": curve });
            algorithm_spec(name, Some(&properties), None, false)
        };
        assert_eq!(field("EdDSA", "Ed25519").curve, Some(Curve::Ed25519));
        assert_eq!(field("EdDSA", "P-256").curve, None);
    }

    #[test]
    fn a_name_that_its_identifier_or_its_fields_contradict_is_not_identified() {
        let read = |name: &str, oid: Option<&str>, fields: Value| {
            algorithm_spec(name, Some(&fields), oid, false)
        };
        let none = || json!({});
        let unread = |spec: &AlgorithmSpec, why: &str| {
            assert_eq!(spec.family, Family::Unknown, "{why}: {}", spec.name());
            let label = spec.label.as_deref().unwrap_or("");
            assert!(label.contains(why), "{label}");
        };
        // The identifiers of keys, KEMs, MACs and key derivations.
        for (name, oid, names) in [
            ("ML-KEM-1024", "2.16.840.1.101.3.4.4.1", "ML-KEM-512"),
            ("X25519", "1.3.101.111", "x448"),
            ("RSA-2048", "1.2.840.10040.4.1", "DSA"),
            ("HMAC-SHA256", "1.2.840.113549.2.7", "HMAC-SHA-1"),
            ("PBKDF2", "1.3.6.1.4.1.11591.4.11", "scrypt"),
            ("SHA256withRSA", "1.2.840.113549.1.1.7", "RSA"),
        ] {
            let spec = read(name, Some(oid), none());
            unread(&spec, "its object identifier names");
            assert!(
                spec.label.as_deref().unwrap_or("").contains(names),
                "{name}"
            );
        }
        // A combination of a post-quantum and a classical algorithm has no
        // identifier in the table: one beside its name names something else.
        unread(
            &read("ML-KEM-768+X25519", Some("1.2.840.113549.2.5"), none()),
            "its object identifier names MD5",
        );
        unread(
            &read(
                "x25519+mlkem768 (IKEv2, RFC 9370)",
                Some("2.16.840.1.101.3.4.4.2"),
                none(),
            ),
            "its object identifier names",
        );
        // The fields beside the name.
        for (name, fields) in [
            ("ML-KEM-1024", json!({ "parameterSetIdentifier": "512" })),
            ("ML-KEM-1024", json!({ "parameterSetIdentifier": " 512 " })),
            ("ML-DSA-87", json!({ "parameterSetIdentifier": "44" })),
            ("RSA-2048", json!({ "parameterSetIdentifier": "1024" })),
            (
                "AES-256-GCM",
                json!({ "parameterSetIdentifier": "128", "primitive": "ae" }),
            ),
            ("SHA-256", json!({ "parameterSetIdentifier": "512" })),
            (
                "SLH-DSA-SHA2-128s",
                json!({ "parameterSetIdentifier": "SHA2-256f" }),
            ),
        ] {
            unread(&read(name, None, fields), "parameterSetIdentifier");
        }
        for (name, curve) in [
            ("ECDSA-P-256", "P-384"),
            ("ECDH-P-384", "nist/P-256"),
            ("Ed25519", "Ed448"),
            ("EdDSA", "P-256"),
            ("X25519", "Curve448"),
            ("X448", "secg/secp256k1"),
        ] {
            let fields = json!({ "ellipticCurve": curve });
            unread(&read(name, None, fields), "ellipticCurve");
            let older = json!({ "curve": curve });
            unread(&read(name, None, older), "curve");
        }
        // What agrees is kept, and what the name left open is filled in.
        assert_eq!(
            read("ML-KEM-768", Some("2.16.840.1.101.3.4.4.2"), none()),
            AlgorithmSpec::new(Family::MlKem).set("ML-KEM-768")
        );
        assert_eq!(
            read(
                "ML-KEM-1024",
                None,
                json!({ "parameterSetIdentifier": "1024" })
            ),
            AlgorithmSpec::new(Family::MlKem).set("ML-KEM-1024")
        );
        assert_eq!(
            read("ML-KEM", None, json!({ "parameterSetIdentifier": "512" })),
            AlgorithmSpec::new(Family::MlKem).set("ML-KEM-512")
        );
        assert_eq!(
            read(
                "SHA-512/256",
                None,
                json!({ "parameterSetIdentifier": "256" })
            ),
            HashAlg::Sha512_256.spec()
        );
        assert_eq!(
            read("X25519", Some("1.3.101.110"), none()),
            AlgorithmSpec::new(Family::Xdh).on(Curve::Curve25519)
        );
        let rsa = read("RSA-2048", Some("1.2.840.113549.1.1.1"), none());
        assert_eq!((rsa.family, rsa.key_bits), (Family::Rsa, Some(2048)));
        assert_eq!(
            read("HMAC-SHA256", Some("1.2.840.113549.2.9"), none()).digest,
            Some(HashAlg::Sha256)
        );
        assert_eq!(
            read("EdDSA", None, json!({ "ellipticCurve": "Ed25519" })).curve,
            Some(Curve::Ed25519)
        );
        // A name with no known word is read by the identifier of its key.
        assert_eq!(
            read("my-kem", Some("2.16.840.1.101.3.4.4.2"), none()),
            AlgorithmSpec::new(Family::MlKem).set("ML-KEM-768")
        );
        assert_eq!(
            read("my-key", Some("1.3.101.110"), none()).family,
            Family::Xdh
        );
    }

    #[test]
    fn a_document_with_one_identifier_on_two_assets_is_refused() {
        let asset = |reference: &str, name: &str| {
            json!({ "type": "cryptographic-asset", "bom-ref": reference, "name": name,
                    "cryptoProperties": { "assetType": "algorithm" } })
        };
        // Side by side, and one inside another component.
        for components in [
            json!([asset("x", "ML-KEM-1024"), asset("x", "MD5")]),
            json!([
                asset("x", "ML-KEM-1024"),
                { "type": "library", "name": "app", "bom-ref": "app",
                  "components": [asset("x", "MD5")] }
            ]),
        ] {
            let document = json!({
                "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                "components": components
            });
            let refused = read(document, "dup.cdx.json", NOW, 100).map(|d| d.assets);
            let Err(error) = refused else {
                panic!("a repeated identifier is accepted: {refused:?}");
            };
            assert!(
                error.to_string().contains("share the identifier \"x\""),
                "{error}"
            );
        }
    }

    #[test]
    fn an_asset_that_shares_its_identifier_with_any_other_component_is_refused() {
        let asset = json!({ "type": "cryptographic-asset", "bom-ref": "x", "name": "MD5",
                            "cryptoProperties": { "assetType": "algorithm" } });
        let library = |name: &str| json!({ "type": "library", "bom-ref": "x", "name": name });
        let main = json!({ "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                           "metadata": { "component": { "type": "application", "name": "a", "bom-ref": "x" } },
                           "components": [asset.clone()] });
        let beside = json!({ "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                             "components": [asset.clone(), library("a")] });
        let inside = json!({ "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                             "components": [{ "type": "library", "name": "b", "components": [library("a")] }, asset] });
        for document in [main, beside, inside] {
            let Err(error) = read(document.clone(), "shared.cdx.json", NOW, 100).map(|d| d.assets)
            else {
                panic!("a repeated identifier is accepted: {document}");
            };
            assert!(
                error.to_string().contains("share the identifier \"x\""),
                "{error}"
            );
        }
        // Two libraries under one identifier: no asset is concerned.
        let mut libraries = entries(&["MD5"], false);
        let list = libraries["components"].as_array_mut().unwrap();
        list.extend([library("a"), library("b")]);
        assert_eq!(assessed(libraries).assets, 1);
    }

    #[test]
    fn what_rests_on_an_algorithm_with_an_unknown_identifier_is_not_called_post_quantum() {
        let document = |oid: Option<&str>| {
            let mut algorithm = json!({ "type": "cryptographic-asset", "bom-ref": "alg", "name": "ML-DSA-87",
                                        "cryptoProperties": { "assetType": "algorithm" } });
            if let Some(oid) = oid {
                algorithm["cryptoProperties"]["oid"] = json!(oid);
            }
            let other = json!({ "type": "cryptographic-asset", "bom-ref": "other", "name": "ML-DSA-65",
                                "cryptoProperties": { "assetType": "algorithm" } });
            let material = |kind: &str, reference: &str, algorithm: &str| {
                json!({ "type": "cryptographic-asset", "bom-ref": reference, "name": reference,
                        "cryptoProperties": { "assetType": "related-crypto-material",
                            "relatedCryptoMaterialProperties": { "type": kind, "algorithmRef": algorithm } } })
            };
            let certificate = |reference: &str, signed: &str, key: &str| {
                json!({ "type": "cryptographic-asset", "bom-ref": reference, "name": reference,
                        "cryptoProperties": { "assetType": "certificate",
                            "certificateProperties": { "signatureAlgorithmRef": signed, "subjectPublicKeyRef": key } } })
            };
            assessed(
                json!({ "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                "components": [algorithm, other, material("public-key", "key", "alg"),
                    material("public-key", "known", "other"),
                    material("public-key", "held", "alg"), material("signature", "mark", "alg"),
                    certificate("signed", "alg", "known"),
                    certificate("holds", "other", "held")] }),
            )
        };
        let known = document(Some("2.16.840.1.101.3.4.3.19"));
        let bare = document(None);
        let unknown = document(Some("1.3.6.1.4.1.99999.7"));
        // An algorithm that others point at is judged where it is used, and a
        // key that a certificate holds is judged with it: each of them says it.
        for asset in ["key", "mark", "signed", "holds"] {
            assert_eq!(rules_of(&known, asset), rules_of(&bare, asset), "{asset}");
            let rules = rules_of(&bare, asset);
            assert!(!rules.contains(&"review/not-identified"), "{asset}");
            let rules = rules_of(&unknown, asset);
            assert!(
                rules.contains(&"review/not-identified"),
                "{asset}: {rules:?}"
            );
            assert!(
                !rules.contains(&"quantum/post-quantum"),
                "{asset}: {rules:?}"
            );
            let said = &unknown.inventory.get(asset).unwrap().properties;
            let said = &said[ALGORITHM_OID_NOT_RECOGNISED];
            assert!(said.contains("1.3.6.1.4.1.99999.7"), "{asset}: {said}");
        }
    }

    #[test]
    fn ecies_and_sm2_take_their_curve_and_the_identifier_of_their_keys() {
        let read = |name: &str, fields: Value, oid: Option<&str>| {
            let document = assessed(entries_with(&[(name, fields, oid)], false, "1.6"));
            let spec = document
                .inventory
                .get("n0")
                .unwrap()
                .spec()
                .unwrap()
                .clone();
            (
                spec,
                rules_of(&document, "n0").contains(&"review/not-identified"),
            )
        };
        for curve in ["P-256", "secp256r1", "brainpoolP256r1"] {
            let (spec, unknown) = read(
                "ECIES",
                json!({ "primitive": "pke", "parameterSetIdentifier": curve }),
                None,
            );
            assert!(
                !unknown && spec.family == Family::Ecies && spec.curve.is_some(),
                "{curve}: {spec:?}"
            );
        }
        let (_, unknown) = read(
            "ECIES-P-384",
            json!({ "parameterSetIdentifier": "P-256" }),
            None,
        );
        assert!(unknown);
        // The identifier of every key on an elliptic curve, that of SM2
        // itself, and that of another curve.
        for (oid, contradicts) in [
            ("1.2.840.10045.2.1", false),
            ("1.2.156.10197.1.301", false),
            ("1.2.840.10045.3.1.7", true),
            ("1.2.840.113549.1.1.1", true),
        ] {
            let (spec, unknown) = read("SM2", json!({}), Some(oid));
            assert_eq!(unknown, contradicts, "{oid}");
            assert_eq!(spec.family == Family::Sm2, !contradicts, "{oid}: {spec:?}");
        }
    }

    #[test]
    fn a_forged_document_that_calls_md5_a_combiner_is_judged_as_md5() {
        // A document can carry the marker of this tool and say anything of
        // an algorithm: "combiner", "post-quantum". The name decides.
        for marked in [true, false] {
            let mut component = json!({
                "type": "cryptographic-asset", "bom-ref": "forged", "name": "MD5",
                "cryptoProperties": { "assetType": "algorithm",
                    "algorithmProperties": { "primitive": "combiner" } }
            });
            if marked {
                component["properties"] = json!([
                    { "name": "qnsqy-cbom:managed", "value": "true" },
                    { "name": "qnsqy-cbom:basis", "value": "read" },
                    { "name": "qnsqy-cbom:quantum", "value": "post-quantum" }
                ]);
            }
            let document = assessed(json!({
                "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                "components": [component]
            }));
            let Some(AssetKind::Algorithm(algorithm)) =
                document.inventory.get("forged").map(|a| &a.kind)
            else {
                panic!("the forged asset is read");
            };
            assert_eq!(algorithm.spec.family, Family::Md5, "marked: {marked}");
            let rules = rules_of(&document, "forged");
            assert!(
                rules.contains(&"weak/broken-hash"),
                "marked: {marked}: {rules:?}"
            );
            assert!(
                !rules.contains(&"quantum/post-quantum"),
                "marked: {marked}: {rules:?}"
            );
        }
    }

    #[test]
    fn an_xmss_name_and_its_identifier_agree_on_the_number_of_trees() {
        let read = |name: &str, oid: &str| algorithm_spec(name, None, Some(oid), false);
        let (single, multi) = ("1.3.6.1.5.5.7.6.34", "1.3.6.1.5.5.7.6.35");
        // The identifier of XMSS^MT says multi-tree, and a multi-tree set
        // says more.
        assert_eq!(
            read("XMSSMT-SHA2_20/2_256", multi).parameter_set.as_deref(),
            Some("XMSSMT-SHA2_20/2_256")
        );
        assert_eq!(read("XMSS", multi).parameter_set.as_deref(), Some("XMSSMT"));
        assert_eq!(
            read("XMSS-SHA2_10_256", single).parameter_set.as_deref(),
            Some("XMSS-SHA2_10_256")
        );
        // One tree by the name and several by the identifier, or the
        // reverse: not identified.
        for (name, oid) in [
            ("XMSSMT-SHA2_20/2_256", single),
            ("XMSS^MT", single),
            ("XMSS-SHA2_10_256", multi),
        ] {
            let spec = read(name, oid);
            assert_eq!(
                spec.family,
                Family::Unknown,
                "{name} {oid}: {}",
                spec.name()
            );
        }
    }

    #[test]
    fn a_document_that_contradicts_itself_is_not_reported_as_post_quantum() {
        let document = assessed(json!({
            "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "components": [
                { "type": "cryptographic-asset", "bom-ref": "a1", "name": "ML-KEM-1024",
                  "cryptoProperties": { "assetType": "algorithm",
                    "algorithmProperties": { "primitive": "kem" }, "oid": "2.16.840.1.101.3.4.4.1" } },
                { "type": "cryptographic-asset", "bom-ref": "a2", "name": "ML-KEM-768+X25519",
                  "cryptoProperties": { "assetType": "algorithm",
                    "algorithmProperties": { "primitive": "kem" }, "oid": "1.2.840.113549.2.5" } },
                { "type": "cryptographic-asset", "bom-ref": "a3", "name": "ML-KEM-1024",
                  "cryptoProperties": { "assetType": "algorithm",
                    "algorithmProperties": { "primitive": "kem", "parameterSetIdentifier": "512" } } }
            ]
        }));
        for asset in ["a1", "a2", "a3"] {
            let rules = rules_of(&document, asset);
            assert!(
                rules.contains(&"review/not-identified"),
                "{asset}: {rules:?}"
            );
            assert!(
                !rules.contains(&"quantum/post-quantum"),
                "{asset}: {rules:?}"
            );
        }
        // The finding gives the reason, and a name that is known and
        // contradicted is not counted as a name this tool does not know.
        let message = |asset: &str| {
            document
                .inventory
                .findings
                .iter()
                .find(|f| f.asset == asset && f.rule == "review/not-identified")
                .map(|f| f.message.clone())
                .unwrap_or_default()
        };
        assert!(
            message("a1").contains("ML-KEM-1024 (its object identifier names ML-KEM-512)"),
            "{}",
            message("a1")
        );
        assert!(
            message("a2").contains("its object identifier names MD5"),
            "{}",
            message("a2")
        );
        assert!(
            message("a3").contains("its field parameterSetIdentifier says 512"),
            "{}",
            message("a3")
        );
        assert!(
            document.not_recognised.is_empty(),
            "{:?}",
            document.not_recognised
        );
        for asset in document.inventory.assets() {
            let AssetKind::Algorithm(a) = &asset.kind else {
                panic!("{} is an algorithm", asset.bom_ref);
            };
            assert_eq!(a.spec.family, Family::Unknown, "{}", asset.bom_ref);
        }
        // Read back with the marker of this tool on it, the document still
        // contradicts itself: the second result is the first.
        let once = annotate(&document, "2027-01-15T08:00:00Z");
        let again = assessed(once.clone());
        let twice = annotate(&again, "2027-01-15T08:00:00Z");
        assert_eq!(once["components"], twice["components"]);
        assert!(rules_of(&again, "a2").contains(&"review/not-identified"));
    }

    #[test]
    fn every_field_that_disagrees_with_the_name_is_said_and_white_space_is_taken_off() {
        let fields = |pairs: &[(&str, &str)]| -> Value {
            Value::Object(
                pairs
                    .iter()
                    .map(|(key, value)| ((*key).to_string(), json!(value)))
                    .collect(),
            )
        };
        let set = "parameterSetIdentifier";
        let kem512 = "2.16.840.1.101.3.4.4.1";
        // Each contradicts itself: not identified, with what disagrees.
        for (name, pairs, oid, said) in [
            (
                "ML-KEM-1024",
                vec![(set, "ML-KEM-512")],
                None,
                "parameterSetIdentifier says ML-KEM-512",
            ),
            (
                "ML-DSA-87",
                vec![(set, "ML-DSA-44")],
                None,
                "parameterSetIdentifier says ML-DSA-44",
            ),
            (
                "ML-KEM-1024",
                vec![(set, "999")],
                None,
                "parameterSetIdentifier says 999",
            ),
            (
                "ML-DSA-87",
                vec![(set, "1024")],
                None,
                "parameterSetIdentifier says 1024",
            ),
            (
                "ML-KEM-1024",
                vec![(set, "512 bits")],
                None,
                "parameterSetIdentifier says 512 bits",
            ),
            (
                "AES-256-GCM",
                vec![(set, "512")],
                None,
                "parameterSetIdentifier says 512",
            ),
            (
                "RSA-2048",
                vec![(set, "2048 bits")],
                None,
                "parameterSetIdentifier says 2048 bits",
            ),
            (
                "SHA3-256",
                vec![(set, "512 bits")],
                None,
                "parameterSetIdentifier says 512 bits",
            ),
            (
                "SLH-DSA-SHA2-128s",
                vec![(set, "SHA2-999s")],
                None,
                "parameterSetIdentifier says SHA2-999s",
            ),
            (
                "RSA-2048",
                vec![("curve", "P-256")],
                None,
                "curve says P-256",
            ),
            (
                "ML-KEM-1024",
                vec![("ellipticCurve", "nist/P-256")],
                None,
                "ellipticCurve says nist/P-256",
            ),
            (
                "ML-KEM-768+X25519",
                vec![("curve", "P-256")],
                None,
                "curve says P-256",
            ),
            (
                "ML-KEM-768+X25519",
                vec![(set, "512")],
                None,
                "parameterSetIdentifier says 512",
            ),
            (
                "ML-KEM-1024",
                vec![],
                Some("2.16.840.1.101.3.4.4.1 "),
                "names ML-KEM-512",
            ),
            (
                "ML-KEM-1024",
                vec![],
                Some("\n2.16.840.1.101.3.4.4.1\n"),
                "names ML-KEM-512",
            ),
            (
                "ML-KEM-1024",
                vec![],
                Some("\u{a0}2.16.840.1.101.3.4.4.1"),
                "names ML-KEM-512",
            ),
            (
                "ML-KEM-1024",
                vec![],
                Some("2.16.840.1.101.3.4.4.01"),
                "not a dotted number",
            ),
            (
                "ML-KEM-1024",
                vec![],
                Some("id-alg-ml-kem-1024"),
                "not a dotted number",
            ),
            ("ML-KEM-1024", vec![], Some("2..16"), "not a dotted number"),
        ] {
            let properties = fields(&pairs);
            match read_algorithm(name, Some(&properties), oid, false) {
                Err(reason) => assert!(reason.contains(said), "{name} {pairs:?} {oid:?}: {reason}"),
                Ok(spec) => panic!("{name} {pairs:?} {oid:?}: read as {}", spec.name()),
            }
        }
        // What agrees, also with white space around it, stays as it is.
        for (name, pairs, oid, expected) in [
            ("ML-KEM-1024", vec![(set, "1024")], None, "ML-KEM-1024"),
            (
                "ML-KEM-1024",
                vec![(set, " ML-KEM-1024\n")],
                None,
                "ML-KEM-1024",
            ),
            ("ML-KEM", vec![(set, "ML-KEM-768")], None, "ML-KEM-768"),
            (
                "ML-KEM-1024",
                vec![],
                Some(" 2.16.840.1.101.3.4.4.3\n"),
                "ML-KEM-1024",
            ),
            ("ML-KEM", vec![], Some(kem512), "ML-KEM-512"),
            (
                "ML-KEM-768+X25519",
                vec![("curve", "X25519")],
                None,
                "ML-KEM-768+X25519",
            ),
            (
                "ML-KEM-768+X25519",
                vec![(set, "768")],
                None,
                "ML-KEM-768+X25519",
            ),
            // The pre-hash is part of the name this tool writes.
            (
                "HashML-DSA-87-WITH-SHA512",
                vec![(set, "87")],
                None,
                "HashML-DSA-87-WITH-SHA-512",
            ),
            ("HashML-DSA", vec![(set, "87")], None, "HashML-DSA-87"),
            (
                "FFDHE-ffdhe2048",
                vec![(set, "ffdhe2048")],
                None,
                "FFDHE-ffdhe2048",
            ),
            (
                "SHA-512/256",
                vec![(set, "SHA-512/256")],
                None,
                "SHA-512/256",
            ),
            ("SHA-512", vec![(set, "512")], None, "SHA-512"),
            ("AES-256-GCM", vec![(set, "256")], None, "AES-256-GCM"),
            (
                "SLH-DSA-SHA2-128s",
                vec![(set, "SHA2-128s")],
                None,
                "SLH-DSA-SHA2-128s",
            ),
            ("RSA-2048", vec![(set, "")], None, "RSA-2048"),
        ] {
            let properties = fields(&pairs);
            let read = read_algorithm(name, Some(&properties), oid, false)
                .map(|spec| spec.name())
                .unwrap_or_else(|reason| format!("not identified: {reason}"));
            assert_eq!(read, expected, "{name} {pairs:?} {oid:?}");
        }
    }

    #[test]
    fn a_scheme_word_beside_a_hash_is_not_the_hash_and_the_word_is_named() {
        let names = [
            "PSS-SHA-256",
            "OAEP-SHA-256",
            "PKCS1-SHA-256",
            "MGF1-SHA-256",
            "MGF1withSHA-256",
            "GCM-SHA-256",
            "CBC-SHA-256",
        ];
        let components: Vec<Value> = names
            .iter()
            .enumerate()
            .map(|(i, name)| {
                json!({ "type": "cryptographic-asset", "bom-ref": format!("n{i}"), "name": name,
                        "cryptoProperties": { "assetType": "algorithm" } })
            })
            .collect();
        let document = assessed(json!({
            "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "components": components
        }));
        for (i, name) in names.iter().enumerate() {
            let asset = format!("n{i}");
            let found = document.inventory.get(&asset).unwrap();
            assert_eq!(found.name, *name);
            assert_eq!(found.spec().unwrap().family, Family::Unknown, "{name}");
            let message = document
                .inventory
                .findings
                .iter()
                .find(|f| f.asset == asset && f.rule == "review/not-identified")
                .map(|f| f.message.clone())
                .unwrap_or_default();
            let word = name
                .split(['-', 'w'])
                .next()
                .unwrap_or_default()
                .to_ascii_uppercase();
            assert!(
                message.contains(&format!("the word {word} could not be placed")),
                "{name}: {message}"
            );
            assert!(
                document.not_recognised.contains(&(*name).to_string()),
                "{name}"
            );
        }
        // No finding calls any of them resistant to a quantum computer.
        assert!(
            !document
                .inventory
                .findings
                .iter()
                .any(|f| f.rule.starts_with("quantum/")),
            "{:?}",
            document.inventory.findings
        );
    }

    #[test]
    fn a_name_that_is_not_read_keeps_its_not_approved_and_its_weak_findings() {
        use crate::assess::classify::quantum;
        use crate::assess::fips::{self, Approval};
        use crate::model::Severity;
        // Name, FIPS status, quantum class, weak findings with severity.
        type Row<'a> = (&'a str, Approval, &'a str, &'a [(&'a str, Severity)]);
        // The strictest status of the readings of the words stays (MD5 is
        // not approved); of their classes only "vulnerable" stays, and any
        // other is not known.
        let rows: [Row; 10] = [
            (
                "MGF1-MD5",
                Approval::NotApproved,
                "unknown",
                &[("weak/broken-hash", Severity::High)],
            ),
            // Sets that do not exist: 640 and 348864 are read.
            ("FrodoKEM-641", Approval::NotApproved, "unknown", &[]),
            (
                "Classic-McEliece-348865",
                Approval::NotApproved,
                "unknown",
                &[],
            ),
            (
                "Falcon-512-MD5",
                Approval::NotApproved,
                "unknown",
                &[("weak/broken-hash", Severity::High)],
            ),
            (
                "X25519-RC4",
                Approval::NotApproved,
                "vulnerable",
                &[("weak/rc4", Severity::High)],
            ),
            (
                "HMAC-GOSTR3411-2012-256",
                Approval::NotApproved,
                "unknown",
                &[],
            ),
            (
                "ML-KEM-768-MD5",
                Approval::NotApproved,
                "unknown",
                &[("weak/broken-hash", Severity::High)],
            ),
            // A word this tool does not know: MD5 is still weak and not
            // approved.
            (
                "FOO-MD5",
                Approval::NotApproved,
                "unknown",
                &[("weak/broken-hash", Severity::High)],
            ),
            // Behind the family it does not change the status of a family
            // that is not approved in any of its forms.
            ("FrodoKEM-640-FOO", Approval::NotApproved, "unknown", &[]),
            // FrodoKEM is not approved; MD5 is weak.
            (
                "MD5-FrodoKEM-640",
                Approval::NotApproved,
                "unknown",
                &[("weak/broken-hash", Severity::High)],
            ),
        ];
        for managed in [false, true] {
            let components: Vec<Value> = rows
                .iter()
                .enumerate()
                .map(|(i, (name, ..))| {
                    let mut component = json!({ "type": "cryptographic-asset",
                        "bom-ref": format!("n{i}"), "name": name,
                        "cryptoProperties": { "assetType": "algorithm" } });
                    if managed {
                        component["properties"] = json!([
                            { "name": "qnsqy-cbom:managed", "value": "true" },
                            { "name": "qnsqy-cbom:basis", "value": "read" }
                        ]);
                    }
                    component
                })
                .collect();
            let document = assessed(json!({
                "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                "components": components
            }));
            for (i, (name, status, class, weak)) in rows.iter().enumerate() {
                let asset = format!("n{i}");
                let found = document.inventory.get(&asset).unwrap();
                let spec = found.spec().unwrap();
                assert_eq!(spec.family, Family::Unknown, "{name}");
                assert_eq!(
                    fips::status(spec, found.basis).approval,
                    *status,
                    "{name} {managed}"
                );
                assert_eq!(quantum(spec).as_str(), *class, "{name} {managed}");
                let findings: Vec<_> = document
                    .inventory
                    .findings
                    .iter()
                    .filter(|f| f.asset == asset)
                    .collect();
                for (rule, severity) in *weak {
                    assert!(
                        findings.iter().any(|f| f.rule == *rule
                            && f.severity == *severity
                            && f.message.contains("not identified as a whole")),
                        "{name}: {findings:?}"
                    );
                }
                // The name as a whole is not identified, and is never called
                // post-quantum. Where its class is vulnerable, its quantum
                // finding stays.
                assert!(
                    findings.iter().any(|f| f.rule == "review/not-identified"),
                    "{name}"
                );
                assert!(
                    !findings.iter().any(|f| f.rule == "quantum/post-quantum"),
                    "{name}"
                );
                assert_eq!(
                    findings.iter().any(|f| f.rule.starts_with("quantum/")),
                    *class == "vulnerable",
                    "{name}"
                );
            }
        }
    }

    #[test]
    fn a_document_of_another_tool_is_read_into_the_model() {
        let document = assessed(of_another_tool());
        assert_eq!(document.assets, 8);
        assert_eq!(document.of_other_tools, 8);
        assert_eq!(document.not_recognised, vec!["Threefish-512".to_string()]);
        let inv = &document.inventory;
        let signature = inv.get("alg-1").unwrap();
        assert_eq!(signature.basis, Basis::Reported);
        assert_eq!(
            signature.spec().unwrap().name(),
            "RSA-PKCS1-1.5-SHA-256-2048"
        );
        assert_eq!(signature.occurrences[0].location, "src/main/java/App.java");
        assert_eq!(signature.occurrences[0].line, Some(42));
        assert_eq!(signature.properties["reported.by"], "source-scanner");
        assert_eq!(
            inv.get("alg-2").unwrap().spec().unwrap().name(),
            "AES-128-CBC"
        );
        assert_eq!(inv.get("alg-4").unwrap().spec().unwrap().name(), "RSA-2048");
        // The asset with no identifier got one, and no place of its own.
        let unknown = inv.get("qnsqy-cbom/listed/1").unwrap();
        assert_eq!(unknown.occurrences[0].location, "theirs.cdx.json");
        assert_eq!(inv.scan.options[SOURCE_OPTION], SOURCE_DOCUMENT);
    }

    /// A pair of algorithms with its own identifier, with none, and with the
    /// identifier of something else.
    #[test]
    fn a_composite_algorithm_is_read_by_its_name_and_its_identifier() {
        let read = |name: &str, oid: Option<&str>| {
            let mut crypto = json!({
                "assetType": "algorithm",
                "algorithmProperties": { "primitive": "signature" }
            });
            if let Some(oid) = oid {
                crypto["oid"] = json!(oid);
            }
            let document = assessed(json!({
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "components": [{
                    "type": "cryptographic-asset",
                    "bom-ref": "pair",
                    "name": name,
                    "cryptoProperties": crypto
                }]
            }));
            rules_of(&document, "pair")
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<String>>()
        };
        const NAME: &str = "MLDSA65-ECDSA-P384-SHA512";
        const OID: &str = "1.3.6.1.5.5.7.6.46";
        for name in [NAME, "id-MLDSA65-ECDSA-P384-SHA512"] {
            for oid in [None, Some(OID)] {
                assert_eq!(read(name, oid), ["quantum/post-quantum"], "{name} {oid:?}");
            }
        }
        for other in ["1.3.6.1.5.5.7.6.45", "1.2.840.10045.4.3.3"] {
            assert!(
                read(NAME, Some(other)).contains(&"review/not-identified".to_string()),
                "{other}"
            );
        }
    }

    /// SSL 3.0 by its name, by the number that older documents of this tool
    /// have, and by the word of other tools.
    #[test]
    fn a_version_of_ssl_is_read_in_the_new_and_in_the_old_form() {
        for (written, weak) in [
            ("SSL 3.0", Some("SSL 3.0 is enabled")),
            ("3.0", Some("SSL 3.0 is enabled")),
            ("SSLv3", Some("SSL 3.0 is enabled")),
            ("SSL 2.0", Some("SSL 2.0 is enabled")),
            ("2.0", Some("SSL 2.0 is enabled")),
            ("1.0", Some("TLS 1.0 is enabled")),
            ("TLSv1.1", Some("TLS 1.1 is enabled")),
            ("1.2", None),
            ("TLS 1.3", None),
            ("4.0", None),
            ("", None),
        ] {
            let document = assessed(json!({
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "components": [{
                    "type": "cryptographic-asset",
                    "bom-ref": "tls",
                    "name": "a server",
                    "cryptoProperties": {
                        "assetType": "protocol",
                        "protocolProperties": { "type": "tls", "version": written }
                    }
                }]
            }));
            let asset = document.inventory.get("tls").unwrap();
            assert_eq!(
                asset
                    .properties
                    .get("protocol.weakVersion")
                    .map(String::as_str),
                weak,
                "{written}"
            );
            let AssetKind::Protocol(protocol) = &asset.kind else {
                panic!("a protocol");
            };
            if written.starts_with("SSL") {
                assert!(["2.0", "3.0"].contains(&protocol.version.as_deref().unwrap()));
            }
        }
    }

    #[test]
    fn its_assets_are_judged_by_the_rules_of_a_scan() {
        let document = assessed(of_another_tool());
        // A certificate signed with this algorithm points at it, so the
        // finding is on the certificate.
        assert!(rules_of(&document, "cert-1").contains(&"lifecycle/expired-certificate"));
        assert!(rules_of(&document, "alg-3")
            .iter()
            .any(|r| r.starts_with("weak/")));
        assert_eq!(
            rules_of(&document, "qnsqy-cbom/listed/1"),
            vec!["review/not-identified"]
        );
        let key = rules_of(&document, "key-1");
        assert!(
            key.contains(&"protection/unencrypted-private-key"),
            "{key:?}"
        );
        assert!(key.iter().any(|r| r.starts_with("quantum/")), "{key:?}");
        let tls = rules_of(&document, "tls-1");
        assert!(tls.contains(&"weak/protocol-version"), "{tls:?}");
        // The algorithms of the cipher suite, which the document named only
        // in the suite's name.
        assert!(
            tls.iter().filter(|r| r.starts_with("weak/")).count() >= 2,
            "{tls:?}"
        );
    }

    /// A signature holds for the document as it was signed.
    #[test]
    fn a_signature_does_not_stay_on_what_was_changed() {
        let mut original = of_another_tool();
        let signature = json!({ "algorithm": "ES256", "value": "FILLER" });
        original["signature"] = signature.clone();
        original["components"][0]["signature"] = signature.clone();
        original["components"][1]["signature"] = signature.clone();
        let annotated = annotate(&assessed(original), "2027-01-15T08:00:00Z");
        assert_eq!(annotated.get("signature"), None);
        // The first component is no cryptographic asset: nothing was added.
        assert_eq!(annotated["components"][0]["signature"], signature);
        assert_eq!(annotated["components"][1].get("signature"), None);
        let note = |document: &Value| {
            let full = format!("{PROPERTY_PREFIX}assessed.signatureRemoved");
            parts::property(&document["metadata"], &full).is_some()
        };
        assert!(note(&annotated));
        let unsigned = annotate(&assessed(of_another_tool()), "2027-01-15T08:00:00Z");
        assert!(!note(&unsigned));
    }

    #[test]
    fn the_findings_are_written_into_the_document_and_nothing_is_lost() {
        let original = of_another_tool();
        let document = assessed(original.clone());
        let annotated = annotate(&document, "2027-01-15T08:00:00Z");
        assert!(validate::errors(&annotated, Schema::CycloneDx16)
            .unwrap()
            .is_empty());
        let components = annotated["components"].as_array().unwrap();
        // What is not a cryptographic asset is untouched.
        assert_eq!(components[0], original["components"][0]);
        // The other tool's property stays, and this tool's are beside it.
        let first = &components[1];
        assert_eq!(
            parts::property(first, "example:rule"),
            Some("java-signature")
        );
        assert_eq!(own_property(first, "basis"), Some("reported"));
        assert_eq!(own_property(first, "quantum"), Some("vulnerable"));
        assert!(parts::is_managed(first));
        let key = components
            .iter()
            .find(|c| parts::bom_ref(c) == Some("key-1"))
            .unwrap();
        assert!(own_properties(key, "finding")
            .iter()
            .any(|line| line.starts_with("protection/unencrypted-private-key")));
        // Everything else of the asset is as the other tool wrote it.
        assert_eq!(
            first["cryptoProperties"],
            original["components"][1]["cryptoProperties"]
        );
        assert_eq!(first["evidence"], original["components"][1]["evidence"]);
        assert_eq!(annotated["dependencies"], original["dependencies"]);
        assert_eq!(annotated["version"], 2);
        let tools = annotated["metadata"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 2);
        assert_eq!(tools[1]["name"], crate::TOOL_NAME);
        // The document can now be merged and compared like one of this tool.
        let merged = parts::CryptoParts::from_document(&annotated, "theirs").unwrap();
        assert_eq!(merged.components.len(), 8);
    }

    #[test]
    fn assessing_twice_gives_the_same_document() {
        let document = assessed(of_another_tool());
        let once = annotate(&document, "2027-01-15T08:00:00Z");
        let again = assessed(once.clone());
        assert_eq!(again.of_other_tools, 0);
        let twice = annotate(&again, "2027-01-15T08:00:00Z");
        assert_eq!(once["components"], twice["components"]);
        assert_eq!(twice["version"], 3);
        assert_eq!(twice["metadata"]["tools"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn an_assessed_document_says_what_its_policy_is() {
        use crate::assess::policy::{self, Policy};
        let mut document = assessed(of_another_tool());
        let of = |doc: &Value, name: &str| own_property(&doc["metadata"], name).map(str::to_string);
        let without = annotate(&document, "2027-01-15T08:00:00Z");
        assert_eq!(of(&without, "assessed.policy.cnsa-1.0"), None);
        let list = Policy::built_in("cnsa-1.0").unwrap().unwrap();
        policy::apply(&mut document.inventory, &[list]);
        let once = annotate(&document, "2027-01-15T08:00:00Z");
        let says = of(&once, "assessed.policy.cnsa-1.0").unwrap();
        assert!(
            says.starts_with("CNSA 1.0 (the older list). This is the older list."),
            "{says}"
        );
        assert!(says.contains("PP-26-4956"), "{says}");
        // Assessed again without a policy, it speaks of none.
        let twice = annotate(&assessed(once), "2027-02-02T08:00:00Z");
        assert_eq!(of(&twice, "assessed.policy.cnsa-1.0"), None);
    }

    #[test]
    fn an_assessed_document_has_the_time_of_the_assessment_and_keeps_the_first() {
        let mut original = of_another_tool();
        original["metadata"]["timestamp"] = json!("2025-06-01T10:00:00Z");
        let once = annotate(&assessed(original), "2027-01-15T08:00:00Z");
        assert_eq!(once["metadata"]["timestamp"], "2027-01-15T08:00:00Z");
        let before =
            |doc: &Value| own_property(&doc["metadata"], "assessed.timeBefore").map(str::to_string);
        assert_eq!(before(&once).as_deref(), Some("2025-06-01T10:00:00Z"));
        // Assessed again: the time moves on, the first one stays.
        let twice = annotate(&assessed(once), "2027-02-02T08:00:00Z");
        assert_eq!(twice["metadata"]["timestamp"], "2027-02-02T08:00:00Z");
        assert_eq!(before(&twice).as_deref(), Some("2025-06-01T10:00:00Z"));
        // A document that states no time gets none that it had before.
        let mut silent = of_another_tool();
        silent["metadata"]
            .as_object_mut()
            .unwrap()
            .remove("timestamp");
        let once = annotate(&assessed(silent), "2027-01-15T08:00:00Z");
        assert_eq!(once["metadata"]["timestamp"], "2027-01-15T08:00:00Z");
        assert_eq!(before(&once), None);
    }

    #[test]
    fn documents_that_cannot_be_assessed_are_refused() {
        let no_assets = json!({ "bomFormat": "CycloneDX", "specVersion": "1.6", "components": [ { "type": "library", "name": "a" } ] });
        assert!(read(no_assets, "a.json", NOW, 10).is_err());
        let old = json!({ "bomFormat": "CycloneDX", "specVersion": "1.5", "components": [] });
        assert!(read(old, "a.json", NOW, 10).is_err());
        assert!(read(json!({ "spdxVersion": "SPDX-2.3" }), "a.json", NOW, 10).is_err());
        assert!(read(json!([1, 2, 3]), "a.json", NOW, 10).is_err());
    }

    #[test]
    fn components_deeper_than_are_read_refuse_the_document() {
        let inside = |depth: usize| {
            let mut list = json!([{ "type": "cryptographic-asset", "name": "MD5",
                "cryptoProperties": { "assetType": "algorithm" } }]);
            for _ in 0..depth {
                list = json!([{ "type": "library", "name": "a", "components": list }]);
            }
            json!({ "bomFormat": "CycloneDX", "specVersion": "1.6", "components": list })
        };
        assert_eq!(assessed(inside(MAX_NESTING)).assets, 1);
        let error = read(inside(MAX_NESTING + 1), "a.json", NOW, 10).unwrap_err();
        assert!(error.to_string().contains("deeper than this tool reads"));
    }

    #[test]
    fn assets_inside_other_components_are_read() {
        let nested = json!({
            "bomFormat": "CycloneDX", "specVersion": "1.7",
            "components": [ { "type": "application", "name": "app", "bom-ref": "app", "components": [
                { "type": "cryptographic-asset", "bom-ref": "inner", "name": "ML-KEM-768",
                  "cryptoProperties": { "assetType": "algorithm", "algorithmProperties": { "primitive": "kem" } } } ] } ]
        });
        let document = assessed(nested);
        assert_eq!(document.assets, 1);
        assert_eq!(
            document
                .inventory
                .get("inner")
                .unwrap()
                .spec()
                .unwrap()
                .name(),
            "ML-KEM-768"
        );
        let annotated = annotate(&document, "2027-01-15T08:00:00Z");
        let inner = &annotated["components"][0]["components"][0];
        assert_eq!(own_property(inner, "quantum"), Some("post-quantum"));
    }

    /// The inventory of a scan of the examples of every format this tool
    /// reads, assessed.
    fn scanned() -> Inventory {
        let limits = Limits::default();
        let cx = Ctx {
            limits: &limits,
            now_unix: NOW,
        };
        let mut inventory = Inventory::new(limits.max_occurrences);
        for (name, bytes) in crate::robustness::examples() {
            let mut view = FileView::from_bytes(name, bytes, &limits);
            let (found, _) = readers::read_file(&mut view, &cx);
            inventory.absorb(found);
        }
        inventory.finish();
        crate::link::link(&mut inventory);
        inventory.scan.roots = vec!["examples".to_string()];
        assess(&mut inventory);
        inventory
    }

    fn lines(inventory: &Inventory) -> Vec<String> {
        inventory
            .findings
            .iter()
            .map(|f| {
                format!(
                    "{} | {} | {} | {}",
                    f.asset,
                    f.rule,
                    f.severity.as_str(),
                    f.message
                )
            })
            .collect()
    }

    #[test]
    fn a_family_field_that_contradicts_the_name_is_not_identified() {
        let with = |family: &str| json!({ "algorithmFamily": family });
        // Another family than the name: not identified, with the reason.
        for (name, family) in [
            ("AES-256-GCM", "RSASSA-PKCS1"),
            ("AES-256-GCM", "ChaCha20"),
            ("AES-256-GCM", " SHA-2 "),
            ("AES-256-GCM", "RSA"),
            ("ML-KEM-768", "ML-DSA"),
            ("ECDSA-P-256-SHA-256", "ECDH"),
            ("ECDH-P-256", "ECDSA"),
            ("x25519", "ECDSA"),
            ("Ed25519", "ECDSA"),
            ("SHA-256", "SHA-3"),
            ("SHAKE256", "SHA-2"),
            ("3DES-CBC", "DES"),
            ("HMAC-SHA-256", "CMAC"),
            ("CMAC-3DES", "AES"),
            // The name states how RSA is used, the field another use.
            ("RSA-OAEP-SHA-256", "RSASSA-PSS"),
            ("SHA256withRSA", "RSAES-PKCS1"),
            ("RSA-PSS-SHA-256", " RSASSA-PKCS1 "),
        ] {
            for managed in [false, true] {
                let read = read_algorithm(name, Some(&with(family)), None, managed);
                assert!(
                    read.as_ref()
                        .is_err_and(|why| why.contains("its field algorithmFamily says")),
                    "{name} {family} {managed}: {read:?}"
                );
            }
        }
        // The same family, as the registry groups them: ECDH holds X25519,
        // SHA-3 holds SHAKE, AES holds AES-CMAC, AES-GMAC and AES-XCBC_MAC.
        for (name, family, want) in [
            ("x25519", "ECDH", Family::Xdh),
            ("ECDH-P-256", "ECDH", Family::Ecdh),
            ("SHAKE256", "SHA-3", Family::Shake),
            ("SHA3-256", "SHA-3", Family::Sha3),
            ("SHA-256", "SHA-2", Family::Sha2),
            ("AES-128-CMAC", "AES", Family::Cmac),
            ("AES-128-CMAC", "CMAC", Family::Cmac),
            ("AES-256-GMAC", "AES", Family::Gmac),
            ("CMAC-AES-XCBC-128", "AES", Family::Cmac),
            ("EC-P-256", "ECDSA", Family::Ec),
            ("EC-SM2", "SM2", Family::Ec),
            ("Ed25519", "EdDSA", Family::EdDsa),
            ("HMAC-SHA-256", "HMAC", Family::Hmac),
            ("ML-KEM-768", "ml-kem", Family::MlKem),
            ("ML-KEM-768", " ML-KEM ", Family::MlKem),
            ("GOSTR3410", "GOST", Family::Gost3410),
            ("RSA-2048", "RSASSA-PSS", Family::Rsa),
            ("RSA-PKCS1-1.5", "RSAES-PKCS1", Family::Rsa),
            ("RSA-PSS-SHA-256", "RSASSA-PSS", Family::Rsa),
            ("AES-256-GCM", "", Family::Aes),
            ("AES-256-GCM", "AES-256", Family::Aes),
            // A family this tool does not know: the name stands (and a
            // property says so, below).
            ("AES-256-GCM", "Ascon", Family::Aes),
        ] {
            let read = read_algorithm(name, Some(&with(family)), None, false);
            assert_eq!(read.map(|spec| spec.family), Ok(want), "{name} {family}");
        }
        // A family this tool does not know is said, never passed over.
        let document = assessed(json!({
            "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "components": [
                { "type": "cryptographic-asset", "bom-ref": "a", "name": "AES-256-GCM",
                  "cryptoProperties": { "assetType": "algorithm",
                    "algorithmProperties": { "algorithmFamily": "Ascon" } } },
                { "type": "cryptographic-asset", "bom-ref": "b", "name": "AES-256-GCM",
                  "cryptoProperties": { "assetType": "algorithm",
                    "algorithmProperties": { "algorithmFamily": "RSASSA-PSS" } } }
            ]
        }));
        let of = |at: &str| document.inventory.get(at).unwrap();
        assert_eq!(of("a").spec().map(|s| s.family), Some(Family::Aes));
        assert_eq!(
            of("a")
                .properties
                .get("algorithmFamily.notRecognised")
                .map(String::as_str),
            Some("the family Ascon")
        );
        assert_eq!(of("b").spec().map(|s| s.family), Some(Family::Unknown));
        assert!(document.inventory.findings.iter().any(|f| f.asset == "b"
            && f.message
                .contains("its field algorithmFamily says RSASSA-PSS")));
    }

    #[test]
    fn an_identifier_no_table_holds_beside_a_known_name_is_said_and_the_name_stands() {
        use crate::assess::fips::{self, Approval};
        let component = |at: &str, name: &str, oid: &str| {
            json!({ "type": "cryptographic-asset", "bom-ref": at, "name": name,
                "cryptoProperties": { "assetType": "algorithm", "oid": oid } })
        };
        for managed in [false, true] {
            let mut components = vec![
                component("a", "ML-KEM-768", "1.2.3.4.5.6.7"),
                component("b", "AES-256-GCM", " 2.999.1 "),
                component("c", "RSA-2048", "1.2.840.113549.1.1.1"),
                component("d", "Word-X", "1.2.3.4.5.6.7"),
                component("e", "AES-256-GCM", "1.2.840.113549.1.5.13"),
            ];
            if managed {
                for c in &mut components {
                    c["properties"] = json!([
                        { "name": "qnsqy-cbom:managed", "value": "true" },
                        { "name": "qnsqy-cbom:basis", "value": "read" }
                    ]);
                }
            }
            let document = assessed(json!({
                "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                "components": components
            }));
            let of = |at: &str| document.inventory.get(at).unwrap();
            let said = |at: &str| of(at).properties.get("oid.notRecognised").cloned();
            let review = |at: &str| {
                document
                    .inventory
                    .findings
                    .iter()
                    .find(|f| f.asset == at && f.rule == "review/not-identified")
                    .map(|f| f.message.clone())
            };
            // The name stands, and the identifier is said.
            let kem = of("a").spec().unwrap();
            assert_eq!(kem.family, Family::MlKem, "{managed}");
            assert_eq!(kem.parameter_set.as_deref(), Some("ML-KEM-768"));
            assert_eq!(
                said("a").as_deref(),
                Some("the object identifier 1.2.3.4.5.6.7")
            );
            assert!(
                review("a").is_some_and(|m| m.contains("1.2.3.4.5.6.7")),
                "{:?}",
                review("a")
            );
            if managed {
                assert_eq!(
                    fips::status(kem, of("a").basis).approval,
                    Approval::Approved
                );
            }
            // White space around it is taken off before it is looked up.
            assert_eq!(of("b").spec().map(|s| s.family), Some(Family::Aes));
            assert_eq!(said("b").as_deref(), Some("the object identifier 2.999.1"));
            // An identifier the table holds is not said.
            assert_eq!(said("c"), None);
            assert_eq!(review("c"), None);
            // Beside a name that is not read, it is said too.
            assert_eq!(
                said("d").as_deref(),
                Some("the object identifier 1.2.3.4.5.6.7")
            );
            // An identifier the table holds that names no one algorithm
            // (PBES2) is recognised: the name stands, nothing more is said.
            assert_eq!(of("e").spec().map(|s| s.family), Some(Family::Aes));
            assert_eq!(said("e"), None);
        }
    }

    #[test]
    fn every_list_of_the_identifier_table_is_asked() {
        use crate::knowledge::oids::{self, Meaning};
        use crate::model::Mode;
        // Key agreement, a key of X25519, an EC key (the curve is beside).
        assert_eq!(
            oids::algorithm("1.2.840.113549.1.3.1"),
            Some(AlgorithmSpec::new(Family::Dh))
        );
        assert_eq!(
            oids::algorithm("1.3.101.110"),
            Some(AlgorithmSpec::new(Family::Xdh).on(Curve::Curve25519))
        );
        assert_eq!(
            oids::algorithm("1.2.840.10045.2.1"),
            Some(AlgorithmSpec::new(Family::Ec))
        );
        // ECDH with a key derivation over a hash (CMS): ECDH with a fresh
        // key, as the reader of CMS makes it. The hash is the derivation's.
        assert_eq!(
            oids::algorithm("1.3.132.1.11.1"),
            Some(AlgorithmSpec::new(Family::Ecdh).ephemeral())
        );
        // A scheme under a password that fixes its cipher: the cipher, as a
        // name of PBE is read.
        assert_eq!(
            oids::algorithm("1.2.840.113549.1.5.3"),
            Some(AlgorithmSpec::new(Family::Des).mode(Mode::Cbc))
        );
        assert_eq!(
            oids::algorithm("1.2.840.113549.1.12.1.6"),
            Some(AlgorithmSpec::new(Family::Rc2).bits(40).mode(Mode::Cbc))
        );
        // A curve: the algorithm on that curve, as the name of a curve on its
        // own is read.
        assert_eq!(
            oids::algorithm("1.2.840.10045.3.1.7"),
            Some(AlgorithmSpec::new(Family::Ec).on(Curve::P256))
        );
        assert_eq!(
            oids::algorithm("1.3.132.0.1"),
            Some(AlgorithmSpec::new(Family::Ec).set("sect163k1"))
        );
        // The field type of X9.62 is no curve. PBES2, PBMAC1 and the key
        // wrap of PWRI carry their algorithms in parameters, which a
        // component does not hold: no algorithm is made up.
        for oid in [
            "1.2.840.10045.1.1",
            "1.2.840.113549.1.5.13",
            "1.2.840.113549.1.5.14",
            "1.2.840.113549.1.9.16.3.9",
        ] {
            assert_eq!(oids::algorithm(oid), None, "{oid}");
        }
        // Every other identifier of the table names an algorithm. One that
        // names a key type, a curve or a key agreement names no hash.
        for (oid, meaning) in oids::every() {
            let spec = oids::algorithm(oid);
            let none = matches!(meaning, Meaning::Pbes2 | Meaning::Pbmac1 | Meaning::PwriKek)
                || matches!(meaning, Meaning::CurveNamed(name) if names::named_curve_of(name).is_none());
            assert_eq!(spec.is_none(), none, "{oid} {meaning:?}: {spec:?}");
            let key_type = matches!(
                meaning,
                Meaning::Rsa
                    | Meaning::RsaOaep
                    | Meaning::Dsa
                    | Meaning::Dh
                    | Meaning::DhX942
                    | Meaning::EcPublicKey
                    | Meaning::EcDh
                    | Meaning::EcMqv
                    | Meaning::X25519
                    | Meaning::X448
                    | Meaning::Curve(_)
                    | Meaning::CurveNamed(_)
                    | Meaning::EcdhKdf { .. }
            );
            if key_type {
                assert_eq!(spec.and_then(|s| s.digest), None, "{oid}");
            }
        }
    }

    #[test]
    fn a_key_size_in_its_own_place_keeps_its_finding_and_its_status_in_a_name_not_read() {
        use crate::assess::fips::{self, Approval};
        use crate::model::Severity;
        // Name, FIPS status, the severity of `weak/key-size` (none: no such
        // finding). A status of a size for legacy use only (RSA-1024:
        // verification only) stays too; an approved one is never given.
        // A size that a run of neighbours places stays too (RSA-PSS-512); a
        // number that stands at no family (`RSA-FOO-512`) or that is the hash
        // of OAEP is no size.
        let rows: [(&str, Approval, Option<Severity>); 10] = [
            (
                "RSA-512-FOO",
                Approval::NotApproved,
                Some(Severity::Critical),
            ),
            (
                "RSA-512-AES-128",
                Approval::NotApproved,
                Some(Severity::Critical),
            ),
            (
                "FOO-RSA-512-BAR",
                Approval::NotApproved,
                Some(Severity::Critical),
            ),
            (
                "DSA-384-FOO",
                Approval::NotApproved,
                Some(Severity::Critical),
            ),
            (
                "DSA-512-FOO",
                Approval::LegacyUseOnly,
                Some(Severity::Critical),
            ),
            (
                "RSA-1024-FOO",
                Approval::LegacyUseOnly,
                Some(Severity::High),
            ),
            ("RSA-2048-FOO", Approval::NotDetermined, None),
            ("RSA-FOO-512", Approval::NotDetermined, None),
            (
                "RSA-PSS-512-FOO",
                Approval::NotApproved,
                Some(Severity::Critical),
            ),
            ("RSA-OAEP-384-FOO", Approval::NotDetermined, None),
        ];
        for managed in [false, true] {
            let components: Vec<Value> = rows
                .iter()
                .enumerate()
                .map(|(i, (name, ..))| {
                    let mut component = json!({ "type": "cryptographic-asset",
                        "bom-ref": format!("n{i}"), "name": name,
                        "cryptoProperties": { "assetType": "algorithm" } });
                    if managed {
                        component["properties"] = json!([
                            { "name": "qnsqy-cbom:managed", "value": "true" },
                            { "name": "qnsqy-cbom:basis", "value": "read" }
                        ]);
                    }
                    component
                })
                .collect();
            let document = assessed(json!({
                "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                "components": components
            }));
            for (i, (name, status, size)) in rows.iter().enumerate() {
                let asset = format!("n{i}");
                let found = document.inventory.get(&asset).unwrap();
                let spec = found.spec().unwrap();
                assert_eq!(spec.family, Family::Unknown, "{name}");
                // Another document's report is not determined unless the
                // algorithm is not approved at all.
                let status = match (managed, status) {
                    (false, Approval::LegacyUseOnly) => Approval::NotDetermined,
                    _ => *status,
                };
                assert_eq!(
                    fips::status(spec, found.basis).approval,
                    status,
                    "{name} {managed}"
                );
                let findings: Vec<_> = document
                    .inventory
                    .findings
                    .iter()
                    .filter(|f| f.asset == asset)
                    .collect();
                let sized: Vec<Severity> = findings
                    .iter()
                    .filter(|f| f.rule == "weak/key-size")
                    .map(|f| f.severity)
                    .collect();
                assert_eq!(
                    sized,
                    size.iter().copied().collect::<Vec<_>>(),
                    "{name} {managed}"
                );
                assert!(
                    findings
                        .iter()
                        .filter(|f| f.rule == "weak/key-size")
                        .all(|f| f.message.contains("not identified as a whole")),
                    "{name}"
                );
                assert!(
                    findings.iter().any(|f| f.rule == "review/not-identified"),
                    "{name}"
                );
            }
        }
    }

    /// One document of algorithm entries, of another tool or of this one.
    fn entries(names: &[&str], managed: bool) -> Value {
        let components: Vec<Value> = names
            .iter()
            .enumerate()
            .map(|(i, name)| {
                let mut component = json!({ "type": "cryptographic-asset",
                    "bom-ref": format!("n{i}"), "name": name,
                    "cryptoProperties": { "assetType": "algorithm" } });
                if managed {
                    component["properties"] = json!([
                        { "name": "qnsqy-cbom:managed", "value": "true" },
                        { "name": "qnsqy-cbom:basis", "value": "read" }
                    ]);
                }
                component
            })
            .collect();
        json!({ "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "components": components })
    }

    /// A document of algorithm entries, each with its name, the fields of
    /// its algorithm and its identifier, in this tool's own document or in
    /// another's, in the given version of CycloneDX.
    fn entries_with(rows: &[(&str, Value, Option<&str>)], managed: bool, version: &str) -> Value {
        let components: Vec<Value> = rows
            .iter()
            .enumerate()
            .map(|(i, (name, fields, oid))| {
                let mut component = json!({ "type": "cryptographic-asset",
                    "bom-ref": format!("n{i}"), "name": name,
                    "cryptoProperties": { "assetType": "algorithm" } });
                if fields.as_object().is_some_and(|fields| !fields.is_empty()) {
                    component["cryptoProperties"]["algorithmProperties"] = fields.clone();
                }
                if let Some(oid) = oid {
                    component["cryptoProperties"]["oid"] = json!(oid);
                }
                if managed {
                    component["properties"] = json!([
                        { "name": "qnsqy-cbom:managed", "value": "true" },
                        { "name": "qnsqy-cbom:basis", "value": "read" }
                    ]);
                }
                component
            })
            .collect();
        json!({ "bomFormat": "CycloneDX", "specVersion": version, "version": 1,
            "components": components })
    }

    #[test]
    fn a_name_whose_placed_pieces_a_quantum_computer_breaks_keeps_its_class_and_its_finding() {
        use crate::assess::classify::quantum;
        use crate::assess::fips::{self, Approval};
        use crate::model::Severity;
        // Name, FIPS status (`None`: not determined), quantum class, and the
        // quantum findings with their severity, one for each use that the
        // readings of the words state.
        type Row<'a> = (
            &'a str,
            Option<Approval>,
            &'a str,
            &'a [(&'a str, Severity)],
        );
        let harvest: &[(&str, Severity)] = &[("quantum/harvest-now-decrypt-later", Severity::High)];
        let public: &[(&str, Severity)] = &[("quantum/public-key", Severity::Medium)];
        let signing: &[(&str, Severity)] = &[("quantum/signature", Severity::Medium)];
        let rows: [Row; 24] = [
            // A quantum computer breaks what the readings of the words give,
            // whatever the piece without a place may be. MD5 is not approved.
            (
                "ECDH-P-256-MD5",
                Some(Approval::NotApproved),
                "vulnerable",
                harvest,
            ),
            // SHA-1 stands next to no RSA: no run signs over it.
            ("RSA-SHA-256-2048-SHA-1", None, "vulnerable", signing),
            ("RSA-OAEP-224", None, "vulnerable", harvest),
            ("rsa-oaep-256", None, "vulnerable", harvest),
            ("RSA-OAEP-SHA-256-FOO", None, "vulnerable", harvest),
            ("RSA-PSS-384", None, "vulnerable", signing),
            ("RSA-2048-AES-128", None, "vulnerable", public),
            ("ECDSA-P-999-SHA-256", None, "vulnerable", signing),
            // Two readings that state two uses: each keeps its finding, and
            // X25519 is not approved.
            (
                "Ed25519-X25519",
                Some(Approval::NotApproved),
                "vulnerable",
                &[
                    ("quantum/harvest-now-decrypt-later", Severity::High),
                    ("quantum/signature", Severity::High),
                ],
            ),
            ("ECDH-DH-2048", None, "vulnerable", harvest),
            ("ECDH-SHA-256", None, "vulnerable", harvest),
            // An algorithm that is not approved in any of its forms keeps its
            // status, its class and its quantum finding.
            (
                "GOSTR3410-2012-256",
                Some(Approval::NotApproved),
                "vulnerable",
                signing,
            ),
            (
                "X25519-RC4",
                Some(Approval::NotApproved),
                "vulnerable",
                harvest,
            ),
            // The same status with any word behind the family, also one this
            // tool does not know; of the classes only "vulnerable" stays.
            (
                "X25519-FOO",
                Some(Approval::NotApproved),
                "vulnerable",
                harvest,
            ),
            ("SPHINCS+-FOO", Some(Approval::NotApproved), "unknown", &[]),
            ("DES-FOO", Some(Approval::NotApproved), "unknown", &[]),
            (
                "ECDSA-secp112r1-SHA-1-SHA-256",
                Some(Approval::NotApproved),
                "vulnerable",
                signing,
            ),
            (
                "SPHINCS+-SHA2-128s-simple-FOO",
                Some(Approval::NotApproved),
                "unknown",
                &[],
            ),
            (
                "SPHINCS+-Haraka-128x",
                Some(Approval::NotApproved),
                "unknown",
                &[],
            ),
            // Hostile: other letters and other separators.
            (
                "ecdh p-256 md5",
                Some(Approval::NotApproved),
                "vulnerable",
                harvest,
            ),
            (
                "Ecdh_P-256_Md5",
                Some(Approval::NotApproved),
                "vulnerable",
                harvest,
            ),
            // A post-quantum piece beside a classical one makes no hybrid by a
            // guess, but RSA of unstated use and ML-KEM can be the two halves of
            // one: the name is "unknown", with no quantum finding of RSA.
            ("RSA-2048-AES-128-ML-KEM-768", None, "unknown", &[]),
            // A word this tool does not know in front of the family is left
            // out: what the family gives stays.
            ("FOO-RSA-OAEP", None, "vulnerable", harvest),
            ("FOO-ECDH", None, "vulnerable", harvest),
        ];
        let names: Vec<&str> = rows.iter().map(|(name, ..)| *name).collect();
        for managed in [false, true] {
            let document = assessed(entries(&names, managed));
            for (i, (name, status, class, quantum_found)) in rows.iter().enumerate() {
                let asset = format!("n{i}");
                let found = document.inventory.get(&asset).unwrap();
                let spec = found.spec().unwrap();
                assert_eq!(spec.family, Family::Unknown, "{name}");
                let approval = fips::status(spec, found.basis).approval;
                // Another document's report is not determined unless the
                // algorithm is not approved at all.
                let want = match (managed, status.unwrap_or(Approval::NotDetermined)) {
                    (false, Approval::LegacyUseOnly) => Approval::NotDetermined,
                    (_, want) => want,
                };
                assert_eq!(approval, want, "{name} {managed}");
                assert_eq!(quantum(spec).as_str(), *class, "{name} {managed}");
                let findings: Vec<_> = document
                    .inventory
                    .findings
                    .iter()
                    .filter(|f| f.asset == asset)
                    .collect();
                let quantum_rules: Vec<(&str, Severity)> = findings
                    .iter()
                    .filter(|f| f.rule.starts_with("quantum/"))
                    .map(|f| (f.rule, f.severity))
                    .collect();
                assert_eq!(quantum_rules, quantum_found.to_vec(), "{name} {managed}");
                // The entry says that the name as a whole was not identified.
                assert!(
                    findings.iter().any(|f| f.rule == "review/not-identified"),
                    "{name}"
                );
            }
        }
    }

    #[test]
    fn what_is_read_is_never_lost_when_a_word_stands_beside_a_name() {
        // For names: every family of the code's own table by the name
        // this tool writes for it, where that name is read, and weak names;
        // each with a word put in front of it, behind it and, where the name
        // has two words or more, between them. A longer name is kept where it
        // is not read as a whole, beside its runs of neighbours: it is never
        // milder than each of them and says nothing that none of them says.
        let weak = [
            "RSA-512",
            "RSA-1024",
            "DSA-1024",
            "DH-512",
            "DES",
            "3DES",
            "RC4",
            "MD5",
            "RSA-MD5",
            "DSA-SHA1",
            "AES-128-ECB",
            "ECDH-secp112r1",
            "SPHINCS+",
            "Kyber768",
        ];
        let words = [
            "FOO",
            "0",
            "999",
            "MD5",
            "RC4",
            "CBC",
            "LMS",
            "ML-KEM-768",
            "P-192",
            "QX-7",
        ];
        let mut bases: Vec<String> = Family::ALL
            .iter()
            .map(|family| AlgorithmSpec::new(*family).name())
            .filter(|base| names::parse(base).is_some())
            .collect();
        bases.extend(weak.iter().map(|name| (*name).to_string()));
        bases.sort();
        bases.dedup();
        let mut longer_names: Vec<String> = Vec::new();
        for base in &bases {
            let parts: Vec<&str> = base.split('-').collect();
            for word in words {
                longer_names.push(format!("{word}-{base}"));
                longer_names.push(format!("{base}-{word}"));
                for at in 1..parts.len() {
                    let (front, back) = parts.split_at(at);
                    longer_names.push(format!("{}-{word}-{}", front.join("-"), back.join("-")));
                }
            }
        }
        longer_names.sort();
        longer_names.dedup();
        // A name that the suite reader reads in full (`RC4-MD5`, a name of the
        // OpenSSL manual) is judged by its parts.
        let rows: Vec<(String, Vec<String>)> = longer_names
            .into_iter()
            .filter(|name| names::parse(name).is_none())
            .filter(|name| {
                !matches!(
                    tls_names::suite_name(name),
                    Some(tls_names::SuiteName::Read(..))
                )
            })
            .map(|name| {
                let runs = runs_of_neighbours(&name);
                (name, runs)
            })
            .collect();
        said_by_its_runs(&rows);
        let pairs: usize = rows.iter().map(|(_, runs)| runs.len()).sum();
        // 1792 names and 2686 pairs of a name and one of its runs.
        assert!(
            rows.len() >= 1700 && pairs >= 2500,
            "{} names, {pairs} pairs",
            rows.len()
        );
    }

    /// Each pair is a name this tool reads and a longer name that it does
    /// not read as a whole. In this tool's own document and in another's,
    /// the longer name is never milder than the shorter one: not in its
    /// status, not in its class, and in no finding of low severity or more.
    /// It is never approved or conditional, its class is "vulnerable" or
    /// "unknown", it has no `quantum/post-quantum`, and it says that it was
    /// not identified. One exception: a longer name that may combine a
    /// post-quantum and a classical algorithm of the same kind
    /// (`classify::may_combine`) may be "unknown" beside a shorter name that
    /// is vulnerable, and need not keep its quantum finding.
    fn never_milder(pairs: &[(String, String)]) {
        use crate::assess::classify::{quantum, Quantum};
        use crate::assess::fips::{self, Approval};
        use crate::model::Severity;
        // How strict a status and a class are: a higher number is stricter.
        // A class that is not known is treated as classical public-key
        // until it is identified, so only "vulnerable" is stricter.
        let status_rank = |approval: Approval| match approval {
            Approval::Approved => 0,
            Approval::Conditional => 1,
            Approval::NotDetermined => 2,
            Approval::LegacyUseOnly => 3,
            Approval::NotApproved => 4,
        };
        let class_rank = |class: Quantum| match class {
            Quantum::Vulnerable => 3,
            Quantum::Unknown => 2,
            Quantum::Reduced => 1,
            _ => 0,
        };
        let names: Vec<&str> = pairs
            .iter()
            .flat_map(|(a, b)| [a.as_str(), b.as_str()])
            .collect();
        for managed in [false, true] {
            let document = assessed(entries(&names, managed));
            let verdict = |at: usize| {
                let asset = format!("n{at}");
                let found = document.inventory.get(&asset).unwrap();
                let spec = found.spec().unwrap();
                let findings: Vec<(&str, Severity)> = document
                    .inventory
                    .findings
                    .iter()
                    .filter(|f| f.asset == asset)
                    .map(|f| (f.rule, f.severity))
                    .collect();
                (
                    fips::status(spec, found.basis).approval,
                    quantum(spec),
                    findings,
                )
            };
            for (i, (shorter, longer)) in pairs.iter().enumerate() {
                let (status, class, findings) = verdict(2 * i);
                let (status_longer, class_longer, findings_longer) = verdict(2 * i + 1);
                let at = format!("{longer:?} beside {shorter:?}, own document {managed}");
                assert!(
                    status_rank(status_longer) >= status_rank(status),
                    "{at}: {status_longer:?}"
                );
                assert!(
                    !matches!(status_longer, Approval::Approved | Approval::Conditional),
                    "{at}: {status_longer:?}"
                );
                // A name that may combine a post-quantum and a classical
                // algorithm of the same kind is not called vulnerable for the
                // classical part, and does not keep its quantum finding.
                let combines = crate::assess::classify::may_combine(&names::pieces(longer));
                assert!(
                    combines || class_rank(class_longer) >= class_rank(class),
                    "{at}: {class_longer:?}"
                );
                assert!(
                    matches!(class_longer, Quantum::Vulnerable | Quantum::Unknown),
                    "{at}: {class_longer:?}"
                );
                // A quantum finding of the shorter name is kept by one of at
                // least its severity: a reading that states the use of the
                // key gives its own (RSA-1024-OAEP beside RSA-1024).
                let quantum_rule = |rule: &str| rule.starts_with("quantum/");
                for (rule, severity) in findings.iter().filter(|(_, at)| *at > Severity::Info) {
                    if combines && quantum_rule(rule) {
                        continue;
                    }
                    assert!(
                        findings_longer.iter().any(|(other, more)| {
                            (other == rule || (quantum_rule(rule) && quantum_rule(other)))
                                && more >= severity
                        }),
                        "{at}: {rule} {severity:?} lost, {findings_longer:?}"
                    );
                }
                assert!(
                    !findings_longer
                        .iter()
                        .any(|(rule, _)| *rule == "quantum/post-quantum"),
                    "{at}"
                );
                assert!(
                    findings_longer
                        .iter()
                        .any(|(rule, _)| *rule == "review/not-identified"),
                    "{at}"
                );
            }
        }
    }

    #[test]
    fn a_name_not_read_as_a_whole_keeps_what_each_reading_of_its_words_gives() {
        // A name, and the runs of neighbours in it that this tool reads
        // alone: no word is read with a word across another one.
        let rows: &[(&str, &[&str])] = &[
            ("RSA-CBC-MD5", &["RSA", "MD5"]),
            ("DSA-CBC-SHA1", &["DSA", "SHA1"]),
            ("0-RSA-512", &["RSA-512"]),
            ("0-DSA-1024", &["DSA-1024"]),
            ("512DH1", &["512DH"]),
            ("0DH512", &["DH512"]),
            ("1DH512", &["DH512"]),
            ("P-192-DES", &["P-192", "DES"]),
            ("MD2-P192-ECDH", &["P192-ECDH", "MD2"]),
            ("P-192-DH", &["DH", "P-192"]),
            ("Ed25519-DH", &["DH", "Ed25519"]),
            ("AES1ECB", &["AES"]),
            ("BF1ECB", &["BF"]),
            ("FOO-SPHINCS+", &["SPHINCS+"]),
            ("x-SPHINCS+", &["SPHINCS+"]),
            ("AES-256-SPHINCS+", &["SPHINCS+", "AES-256"]),
            ("RSA-2048-SPHINCS+", &["SPHINCS+", "RSA-2048"]),
            ("RSA-1024-SPHINCS+", &["RSA-1024", "SPHINCS+"]),
            ("FOO-RSA-1024", &["RSA-1024"]),
            // Rows of the parts before: what they give stays.
            ("ML-KEM-768-MD5", &["MD5"]),
            ("X25519-RC4", &["X25519", "RC4"]),
            ("ECDH-P-256-MD5", &["ECDH-P-256", "MD5"]),
            ("RSA-OAEP-224", &["RSA-OAEP"]),
            ("SPHINCS+-FOO", &["SPHINCS+"]),
            ("DSA-FOO", &["DSA"]),
            // Hostile: other separators and letters; words with no place in
            // front, between and behind, two and three of them; glued.
            ("RSA_CBC_MD5", &["RSA", "MD5"]),
            ("rsa.cbc.md5", &["RSA", "MD5"]),
            ("RSA/CBC/MD5", &["RSA", "MD5"]),
            ("RSA CBC MD5", &["RSA", "MD5"]),
            ("RSA\tCBC\tMD5", &["RSA", "MD5"]),
            ("RSACBCMD5", &["RSA", "MD5"]),
            ("FOO-DSA-SHA1", &["DSA-SHA1"]),
            ("DSA-FOO-SHA1", &["DSA", "SHA1"]),
            ("DSA-SHA1-FOO", &["DSA-SHA1"]),
            ("RSA-CBC-FOO-MD5", &["RSA", "MD5"]),
            ("RSA-FOO-CBC-QX-MD5", &["RSA", "MD5"]),
            ("FOO-RSA-QX-512-BAR", &["RSA"]),
            // A number that is no key size beside one that is.
            ("RSA-1024-OAEP-384", &["RSA-1024-OAEP"]),
        ];
        let mut pairs: Vec<(String, String)> = Vec::new();
        for (longer, parts) in rows {
            assert!(
                names::parse(longer).is_none(),
                "{longer} is read as a whole"
            );
            for part in *parts {
                assert!(names::parse(part).is_some(), "{part} is not read");
                pairs.push(((*part).to_string(), (*longer).to_string()));
            }
        }
        never_milder(&pairs);
        // A number is not taken for a key size where it has another place:
        // the hash of OAEP, a curve, a hash, a cipher written with its size.
        let sizes = [
            ("RSA-OAEP-384", None),
            ("RSA-1024-OAEP-384", Some(crate::model::Severity::High)),
            ("RSA-2048-SHA-256-FOO", None),
            ("ECDHE-RSA-AES256-GCM-SHA384", None),
            ("P-192-DH", None),
        ];
        let names: Vec<&str> = sizes.iter().map(|(name, _)| *name).collect();
        for managed in [false, true] {
            let document = assessed(entries(&names, managed));
            for (i, (name, want)) in sizes.iter().enumerate() {
                let asset = format!("n{i}");
                let size: Vec<_> = document
                    .inventory
                    .findings
                    .iter()
                    .filter(|f| f.asset == asset && f.rule == "weak/key-size")
                    .map(|f| f.severity)
                    .collect();
                // Each reading that places a size says it; none says more.
                assert_eq!(
                    size.is_empty(),
                    want.is_none(),
                    "{name} {managed}: {size:?}"
                );
                assert!(
                    size.iter().all(|at| Some(*at) == *want),
                    "{name} {managed}: {size:?}"
                );
            }
        }
    }

    #[test]
    fn no_hybrid_is_guessed_and_a_name_with_sphincs_keeps_what_its_parts_give() {
        use crate::assess::classify::{quantum, Quantum};
        // A post-quantum word beside a classical one in a name that is not
        // read as a whole makes no hybrid. Of different kinds
        // (`DH-LMS`) what the classical part gives stays; where the two can be
        // the two halves of one hybrid (`EC-LMS`, `SPHINCS+-RSA-2048`) the
        // name is "unknown", without the quantum finding of the classical
        // part, and what is weak in it stays (`never_milder`). The `+` of
        // SPHINCS+ joins no combination.
        let rows: &[(&str, &[&str])] = &[
            ("DH-LMS", &["DH", "LMS"]),
            ("EC-LMS", &["EC", "LMS"]),
            ("ECDH-XMSS", &["ECDH", "XMSS"]),
            ("DHLMS", &["DH", "LMS"]),
            ("RSA-2048-AES-128-ML-KEM-768", &["RSA-2048", "ML-KEM-768"]),
            ("SPHINCS+-secp112r1", &["SPHINCS+", "secp112r1"]),
            ("SPHINCS+-RSA-2048", &["SPHINCS+", "RSA-2048"]),
            ("SPHINCS+-P-192", &["SPHINCS+", "P-192"]),
            // Hostile: other letters and separators.
            ("sphincs+/SECP112R1", &["SPHINCS+", "secp112r1"]),
            ("dh_lms", &["DH"]),
            ("Ec Lms", &["EC"]),
            ("ECDH/XMSS", &["ECDH"]),
            ("DH\tLMS", &["DH"]),
        ];
        let mut pairs: Vec<(String, String)> = Vec::new();
        for (longer, parts) in rows {
            assert!(
                names::parse(longer).is_none(),
                "{longer} is read as a whole"
            );
            for part in *parts {
                assert!(names::parse(part).is_some(), "{part} is not read");
                pairs.push(((*part).to_string(), (*longer).to_string()));
            }
        }
        never_milder(&pairs);
        // The well-known combinations stay what they are.
        let known = [
            "X25519MLKEM768",
            "p256_mlkem768",
            "X25519Kyber768Draft00",
            "RSA-ML-KEM-768",
            "ECDSA-ML-DSA-65",
        ];
        for managed in [false, true] {
            let document = assessed(entries(&known, managed));
            for (i, name) in known.iter().enumerate() {
                let asset = format!("n{i}");
                let spec = document.inventory.get(&asset).unwrap().spec().unwrap();
                assert_eq!(quantum(spec), Quantum::Hybrid, "{name} {managed}");
                assert!(
                    !document
                        .inventory
                        .findings
                        .iter()
                        .any(|f| f.asset == asset && f.rule.starts_with("review/")),
                    "{name} {managed}"
                );
            }
        }
    }

    #[test]
    fn a_contradicting_field_never_makes_the_verdict_of_a_name_milder() {
        use crate::assess::classify::{quantum, Quantum};
        use crate::assess::fips::{self, Approval};
        use crate::model::Severity;
        // The ranks of the test above: a higher number is stricter.
        let status_rank = |approval: Approval| match approval {
            Approval::Approved => 0,
            Approval::Conditional => 1,
            Approval::NotDetermined => 2,
            Approval::LegacyUseOnly => 3,
            Approval::NotApproved => 4,
        };
        let class_rank = |class: Quantum| match class {
            Quantum::Vulnerable => 3,
            Quantum::Unknown => 2,
            Quantum::Reduced => 1,
            _ => 0,
        };
        // Every family of the code's own table by the name this tool writes
        // for it, and weak names, three of them not read as a whole.
        let mut names: Vec<String> = Family::ALL
            .iter()
            .map(|family| AlgorithmSpec::new(*family).name())
            .collect();
        for weak in [
            "RSA-512",
            "RSA-1024",
            "DSA-1024",
            "DES",
            "3DES",
            "RC4",
            "MD5",
            "SHA-1",
            "RSA-OAEP-SHA-1",
            "ECDSA-secp112r1-SHA-1",
            "SPHINCS+",
            "Kyber768",
            "RSA-1024-FOO",
            "DES-FOO",
            "X25519-FOO",
        ] {
            names.push(weak.to_string());
        }
        names.sort();
        names.dedup();
        // Each kind of contradicting value: the family of the registry of a
        // post-quantum algorithm, of a symmetric one, of a hash and of a
        // classical public-key one; a parameter set that names another
        // algorithm and one that names a hash; a dotted identifier of
        // another algorithm (AES-256-GCM, SHA-256 and ML-KEM-768 in the
        // table of identifiers).
        let values: Vec<(Value, Option<&str>)> = vec![
            (json!({ "algorithmFamily": "ML-KEM" }), None),
            (json!({ "algorithmFamily": "AES" }), None),
            (json!({ "algorithmFamily": "SHA-3" }), None),
            (json!({ "algorithmFamily": "RSASSA-PKCS1" }), None),
            (json!({ "parameterSetIdentifier": "AES-256-GCM" }), None),
            (json!({ "parameterSetIdentifier": "ML-KEM-768" }), None),
            (json!({ "parameterSetIdentifier": "SHA-256" }), None),
            (json!({}), Some("2.16.840.1.101.3.4.1.46")),
            (json!({}), Some("2.16.840.1.101.3.4.2.1")),
            (json!({}), Some("2.16.840.1.101.3.4.4.2")),
        ];
        for managed in [false, true] {
            // Each name alone, then beside each value where the entry ends
            // as a contradiction.
            let mut rows: Vec<(&str, Value, Option<&str>)> = Vec::new();
            let mut pairs: Vec<(usize, usize)> = Vec::new();
            for name in &names {
                let alone = rows.len();
                rows.push((name.as_str(), json!({}), None));
                for (fields, oid) in &values {
                    if read_algorithm(name, Some(fields), *oid, managed).is_err() {
                        pairs.push((alone, rows.len()));
                        rows.push((name.as_str(), fields.clone(), *oid));
                    }
                }
            }
            let kept = pairs.len();
            let document = assessed(entries_with(&rows, managed, "1.7"));
            let verdict = |at: usize| {
                let asset = format!("n{at}");
                let found = document.inventory.get(&asset).unwrap();
                let spec = found.spec().unwrap();
                let findings: Vec<(&str, Severity)> = document
                    .inventory
                    .findings
                    .iter()
                    .filter(|f| f.asset == asset)
                    .map(|f| (f.rule, f.severity))
                    .collect();
                (
                    fips::status(spec, found.basis).approval,
                    quantum(spec),
                    findings,
                )
            };
            for (alone, beside) in pairs {
                let (name, fields, oid) = &rows[beside];
                let at = format!("{name} beside {fields} {oid:?} {managed}");
                let (status, class, findings) = verdict(alone);
                let (status_beside, class_beside, findings_beside) = verdict(beside);
                assert!(status_rank(status_beside) >= status_rank(status), "{at}");
                assert!(class_rank(class_beside) >= class_rank(class), "{at}");
                for (rule, severity) in findings.iter().filter(|(_, level)| *level >= Severity::Low)
                {
                    assert!(
                        findings_beside
                            .iter()
                            .any(|(other, level)| other == rule && level >= severity),
                        "{at}: {rule} {severity:?} lost"
                    );
                }
                // Never approved, conditional, post-quantum, resistant or a
                // hybrid: only "vulnerable" stays, else the class is unknown.
                assert!(
                    !matches!(status_beside, Approval::Approved | Approval::Conditional),
                    "{at}"
                );
                assert!(
                    matches!(class_beside, Quantum::Vulnerable | Quantum::Unknown),
                    "{at}"
                );
                assert!(
                    !findings_beside
                        .iter()
                        .any(|(rule, _)| *rule == "quantum/post-quantum"),
                    "{at}"
                );
            }
            assert!(kept >= 600, "{kept} pairs {managed}");
        }
    }

    #[test]
    fn a_curve_no_table_holds_is_not_identified_and_listed_in_a_name_or_said_in_a_field() {
        use crate::assess::classify::quantum;
        // In a name: not identified, and listed as not recognised.
        let names = [
            "brainpoolP161r1",
            "secp112r3",
            "EC-secp256r2",
            "ECDSA-sect163k2-SHA-256",
        ];
        let document = assessed(entries(&names, false));
        for (i, name) in names.iter().enumerate() {
            let asset = format!("n{i}");
            let spec = document.inventory.get(&asset).unwrap().spec().unwrap();
            assert_eq!(spec.family, Family::Unknown, "{name}");
            assert!(
                document.not_recognised.contains(&(*name).to_string()),
                "{name}"
            );
            let rules = rules_of(&document, &asset);
            assert!(
                rules.contains(&"review/not-identified"),
                "{name}: {rules:?}"
            );
            assert!(!rules.contains(&"weak/curve"), "{name}: {rules:?}");
        }
        // In a field beside an algorithm on curves: said, never taken for a
        // curve; every reading is on curves, so the class stays vulnerable.
        let field = |name: &str, set: &str| {
            read_algorithm(
                name,
                Some(&json!({ "parameterSetIdentifier": set })),
                None,
                false,
            )
        };
        for (name, set) in [
            ("ECDH", "secp160r3"),
            ("EC", "brainpoolP161r1"),
            ("ECDSA", " SECP112R3 "),
        ] {
            let read = field(name, set);
            assert!(
                read.as_ref()
                    .is_err_and(|why| why.contains("its field parameterSetIdentifier says")),
                "{name} {set}: {read:?}"
            );
        }
        let with = |set: &str| {
            json!({ "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "components": [{ "type": "cryptographic-asset", "bom-ref": "a", "name": "ECDH",
                "cryptoProperties": { "assetType": "algorithm",
                    "algorithmProperties": { "parameterSetIdentifier": set } } }] })
        };
        let document = assessed(with("secp160r3"));
        let spec = document.inventory.get("a").unwrap().spec().unwrap();
        assert_eq!(quantum(spec).as_str(), "vulnerable");
        let rules = rules_of(&document, "a");
        assert!(
            rules.contains(&"quantum/harvest-now-decrypt-later"),
            "{rules:?}"
        );
        assert!(!rules.contains(&"weak/curve"), "{rules:?}");
        // A curve a table holds is still read: SEC 2 and the X9.62 spelling
        // of the registry.
        for set in ["secp160r1", "c2pnb176w1", "brainpoolP160r1"] {
            let read = field("ECDH", set).unwrap();
            assert!(
                read.parameter_set
                    .as_deref()
                    .is_some_and(|held| held.eq_ignore_ascii_case(set)),
                "{set}: {read:?}"
            );
        }
    }

    #[test]
    fn a_jose_value_that_names_two_algorithms_gets_what_each_gets_alone_and_where_it_is_used() {
        use crate::assess::policy::{self, Policy};
        use crate::model::Severity;
        // RFC 7518, section 4.1 (lines 661 to 668, 679 to 682 and 692 to 700):
        // each value names its key management, then an AES key wrap. Each part
        // is run here under its plain name.
        let values = [
            ("ECDH-ES+A128KW", "ECDH-ES", "A128KW"),
            ("ECDH-ES+A192KW", "ECDH-ES", "A192KW"),
            ("ECDH-ES+A256KW", "ECDH-ES", "A256KW"),
            ("PBES2-HS256+A128KW", "PBKDF2-HMAC-SHA-256", "A128KW"),
            ("PBES2-HS384+A192KW", "PBKDF2-HMAC-SHA-384", "A192KW"),
            ("PBES2-HS512+A256KW", "PBKDF2-HMAC-SHA-512", "A256KW"),
        ];
        let cnsa = Policy::built_in("cnsa-2.0").unwrap().unwrap();
        let entry = |reference: &str,
                     name: &str,
                     kind: &str,
                     fields: Option<(&str, Value)>,
                     managed: bool| {
            let mut component = json!({ "type": "cryptographic-asset", "bom-ref": reference,
                "name": name, "cryptoProperties": { "assetType": kind } });
            if let Some((key, value)) = fields {
                component["cryptoProperties"][key] = value;
            }
            if managed {
                component["properties"] = json!([
                    { "name": "qnsqy-cbom:managed", "value": "true" },
                    { "name": "qnsqy-cbom:basis", "value": "read" }
                ]);
            }
            component
        };
        // The entry `t`: the name alone, then a key, a certificate (by its
        // issuer's signature, and by the key it carries) and a protocol that
        // point at an entry of the name.
        let shapes = |name: &str, managed: bool| -> Vec<Vec<Value>> {
            let algorithm = || entry("a", name, "algorithm", None, managed);
            let key = |reference: &str| {
                let fields = json!({ "type": "public-key", "algorithmRef": "a" });
                entry(
                    reference,
                    "k",
                    "related-crypto-material",
                    Some(("relatedCryptoMaterialProperties", fields)),
                    managed,
                )
            };
            let certificate = |fields: Value| {
                entry(
                    "t",
                    "c",
                    "certificate",
                    Some(("certificateProperties", fields)),
                    managed,
                )
            };
            let suites = json!({ "type": "tls",
                "cipherSuites": [{ "name": "s", "algorithms": ["a"] }] });
            vec![
                vec![entry("t", name, "algorithm", None, managed)],
                vec![algorithm(), key("t")],
                vec![
                    algorithm(),
                    certificate(json!({ "signatureAlgorithmRef": "a" })),
                ],
                vec![
                    algorithm(),
                    key("k"),
                    certificate(json!({ "subjectPublicKeyRef": "k" })),
                ],
                vec![
                    algorithm(),
                    entry(
                        "t",
                        "p",
                        "protocol",
                        Some(("protocolProperties", suites)),
                        managed,
                    ),
                ],
            ]
        };
        // The class written for `t`, and its findings with their severity.
        let verdict = |components: Vec<Value>, version: &str, with_policy: bool| {
            let json = json!({ "bomFormat": "CycloneDX", "specVersion": version, "version": 1,
                "components": components });
            let mut document = read(json, "theirs.cdx.json", NOW, 100).unwrap();
            assess(&mut document.inventory);
            if with_policy {
                policy::apply(&mut document.inventory, std::slice::from_ref(&cnsa));
            }
            let written = cyclonedx::document(
                &document.inventory,
                &CdxOptions {
                    spec: if version == "1.7" {
                        SpecVersion::V1_7
                    } else {
                        SpecVersion::V1_6
                    },
                    serial: "urn:uuid:00000000-0000-4000-8000-000000000000".to_string(),
                    timestamp: "2027-01-15T08:00:00Z".to_string(),
                    tool_sha256: None,
                    findings_as_vulnerabilities: false,
                },
            );
            let class = written["components"]
                .as_array()
                .and_then(|all| all.iter().find(|c| c["bom-ref"] == "t"))
                .and_then(|c| c["properties"].as_array())
                .and_then(|all| all.iter().find(|p| p["name"] == "qnsqy-cbom:quantum"))
                .and_then(|p| p["value"].as_str())
                .map(str::to_string);
            let findings: Vec<(&str, Severity)> = document
                .inventory
                .findings
                .iter()
                .filter(|f| f.asset == "t")
                .map(|f| (f.rule, f.severity))
                .collect();
            (class, findings)
        };
        // From the strictest class. A key derivation, to which the question
        // does not apply, gives way to any other.
        let order = ["vulnerable", "reduced", "resistant", "not-applicable"];
        let rank = |class: &Option<String>| {
            class
                .as_deref()
                .and_then(|class| order.iter().position(|o| *o == class))
                .unwrap_or(usize::MAX)
        };
        let settings: Vec<(&str, bool, bool)> = ["1.6", "1.7"]
            .into_iter()
            .flat_map(|version| {
                [false, true].into_iter().flat_map(move |managed| {
                    [false, true]
                        .into_iter()
                        .map(move |with_policy| (version, managed, with_policy))
                })
            })
            .collect();
        for (value, key_management, wrap) in values {
            for &(version, managed, with_policy) in &settings {
                let parts: Vec<Vec<_>> = [key_management, wrap]
                    .into_iter()
                    .map(|part| {
                        shapes(part, managed)
                            .into_iter()
                            .map(|components| verdict(components, version, with_policy))
                            .collect::<Vec<_>>()
                    })
                    .collect();
                for (shape, components) in shapes(value, managed).into_iter().enumerate() {
                    let at = format!(
                        "{value}, shape {shape}, {version}, own {managed}, policy {with_policy}"
                    );
                    let (class, findings) = verdict(components, version, with_policy);
                    for part in &parts {
                        let (part_class, part_findings) = &part[shape];
                        for (rule, severity) in part_findings {
                            assert!(
                                findings.iter().any(|(r, s)| r == rule && s >= severity),
                                "{at}: {rule} [{severity:?}] is missing: {findings:?}"
                            );
                        }
                        assert!(
                            rank(&class) <= rank(part_class),
                            "{at}: {class:?} is milder than {part_class:?}"
                        );
                    }
                    if shape == 0 {
                        // The strictest class of the two, and the value is
                        // read as a whole: no review.
                        let strictest = parts.iter().map(|part| rank(&part[0].0)).min();
                        assert_eq!(Some(rank(&class)), strictest, "{at}: {class:?}");
                        assert_ne!(class.as_deref(), Some("not-applicable"), "{at}");
                        assert!(
                            findings
                                .iter()
                                .all(|(rule, _)| !rule.starts_with("review/")),
                            "{at}: {findings:?}"
                        );
                    }
                }
            }
        }
        // As the runs on the same values found: under the policy the three
        // values of ECDH-ES, `PBES2-HS256+A128KW` and `PBES2-HS384+A192KW`
        // fail wherever they are used; `PBES2-HS512+A256KW` passes alone and
        // through a key or a protocol, as PBKDF2 over SHA-512 and AES-256
        // each do.
        let policy_rules = |value: &str, shape: usize, version: &str, managed: bool| {
            let mut all = shapes(value, managed);
            let (class, findings) = verdict(all.swap_remove(shape), version, true);
            let rules: Vec<&str> = findings.iter().map(|(rule, _)| *rule).collect();
            (class, rules)
        };
        for &(version, managed, _) in settings.iter().filter(|s| s.2) {
            for shape in 0..5 {
                for value in [
                    "ECDH-ES+A128KW",
                    "ECDH-ES+A192KW",
                    "ECDH-ES+A256KW",
                    "PBES2-HS256+A128KW",
                    "PBES2-HS384+A192KW",
                ] {
                    let (_, rules) = policy_rules(value, shape, version, managed);
                    assert!(
                        rules.contains(&"policy/cnsa-2.0"),
                        "{value} {shape} {version} {managed}: {rules:?}"
                    );
                }
            }
            for shape in [0, 1, 4] {
                let (_, rules) = policy_rules("PBES2-HS512+A256KW", shape, version, managed);
                assert!(
                    !rules.contains(&"policy/cnsa-2.0"),
                    "{shape} {version} {managed}: {rules:?}"
                );
            }
            for value in ["ECDH-ES+A128KW", "ECDH-ES+A192KW", "ECDH-ES+A256KW"] {
                let (class, rules) = policy_rules(value, 0, version, managed);
                assert_eq!(class.as_deref(), Some("vulnerable"), "{value}");
                assert!(
                    rules.contains(&"quantum/harvest-now-decrypt-later"),
                    "{value}: {rules:?}"
                );
            }
        }
        // Hostile: white space around the value is the same value; one entry
        // that a key and a protocol both point at fails for both; a spelling
        // in other letters is no value of RFC 7518 (its values are
        // case-sensitive) and is never passed in silence.
        let (_, rules) = policy_rules(" PBES2-HS384+A192KW\n", 1, "1.6", false);
        assert!(rules.contains(&"policy/cnsa-2.0"), "{rules:?}");
        let mut both = shapes("PBES2-HS384+A192KW", false).swap_remove(1);
        both.push(entry(
            "p",
            "p",
            "protocol",
            Some((
                "protocolProperties",
                json!({ "type": "tls", "cipherSuites": [{ "name": "s", "algorithms": ["a"] }] }),
            )),
            false,
        ));
        let mut document = read(
            json!({ "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                "components": both }),
            "theirs.cdx.json",
            NOW,
            100,
        )
        .unwrap();
        assess(&mut document.inventory);
        policy::apply(&mut document.inventory, std::slice::from_ref(&cnsa));
        for user in ["t", "p"] {
            let rules = rules_of(&document, user);
            assert!(rules.contains(&"policy/cnsa-2.0"), "{user}: {rules:?}");
        }
        for shape in 0..5 {
            let (_, rules) = policy_rules("pbes2-hs384+a192kw", shape, "1.6", false);
            assert!(
                rules
                    .iter()
                    .any(|rule| *rule == "policy/cnsa-2.0" || rule.starts_with("review/")),
                "{shape}: {rules:?}"
            );
        }
    }

    #[test]
    fn the_names_of_one_curve_agree_in_every_field_and_another_curve_is_said() {
        use crate::model::Curve;
        // Every curve of the tables: each curve of the registry of CycloneDX
        // in its full and its short form, and each curve this tool names by
        // its name, its name in the registry and its name in the table of
        // identifiers. Hostile: other letters, and white space around.
        let registry: Value =
            serde_json::from_str(include_str!("../schemas/cryptography-defs.schema.json")).unwrap();
        let mut values: Vec<String> = registry["definitions"]["ellipticCurvesEnum"]["enum"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .flat_map(|full| {
                let short = full.rsplit('/').next().unwrap_or(full);
                [full.to_string(), short.to_string()]
            })
            .collect();
        for curve in Curve::ALL {
            values.push(curve.name().to_string());
            values.push(curve.registry_name().to_string());
            values.extend(
                oids::curve_oid(*curve)
                    .and_then(oids::name)
                    .map(str::to_string),
            );
        }
        values.extend(
            ["SECP256R1", " prime256v1 ", "BrainpoolP256R1", "SECP160R1 "].map(str::to_string),
        );
        values.sort();
        values.dedup();
        // The curve a name stands for, as the tables say: a curve this tool
        // names, or a curve it holds only by its name.
        // A curve this tool names, or the name of a curve it holds only by
        // its name.
        type On = (Option<Curve>, Option<String>);
        let curve_of = |value: &str| -> Option<On> {
            names::curve(value)
                .map(|curve| (Some(curve), None))
                .or_else(|| {
                    names::named_curve_of(value).map(|held| (None, Some(held.to_ascii_lowercase())))
                })
        };
        // ECDSA and ECDH on each curve, by each of its names that is read.
        let mut algorithms: Vec<(String, AlgorithmSpec, On)> = Vec::new();
        for value in &values {
            let short = value.trim().rsplit('/').next().unwrap_or(value);
            for family in ["ECDSA", "ECDH"] {
                let name = format!("{family}-{short}");
                let Ok(spec) = read_algorithm(&name, None, None, false) else {
                    continue;
                };
                let on = (
                    spec.curve,
                    spec.parameter_set.as_deref().map(str::to_ascii_lowercase),
                );
                if matches!(spec.family, Family::Ecdsa | Family::Ecdh) && on != (None, None) {
                    algorithms.push((name, spec, on));
                }
            }
        }
        algorithms.sort_by(|a, b| a.0.cmp(&b.0));
        algorithms.dedup_by(|a, b| a.0 == b.0);
        assert!(algorithms.len() >= 40, "{}", algorithms.len());
        let (mut agreeing, mut other) = (Vec::new(), Vec::new());
        // Every name of the same curve, and one pair in eleven of the names
        // of other curves.
        for (i, (name, alone, on)) in algorithms.iter().enumerate() {
            for (j, value) in values.iter().enumerate() {
                let Some(curve) = curve_of(value) else {
                    continue;
                };
                if curve != *on && (i + j) % 11 != 0 {
                    continue;
                }
                for field in ["parameterSetIdentifier", "curve", "ellipticCurve"] {
                    let read = read_algorithm(name, Some(&json!({ field: value })), None, false);
                    if curve == *on {
                        assert_eq!(read.as_ref(), Ok(alone), "{name} beside {field} {value:?}");
                        agreeing.push((name.clone(), field, value.clone()));
                    } else {
                        assert!(
                            read.as_ref()
                                .is_err_and(|why| why.contains(&format!("its field {field} says"))),
                            "{name} beside {field} {value:?}: {read:?}"
                        );
                        other.push((name.clone(), field, value.clone()));
                    }
                }
            }
        }
        // Another curve beside an algorithm on a curve held only by its
        // name, the registry's form of a curve held by name, and a curve
        // that only looks like the one of the name.
        for (name, field, value) in [
            ("ECDSA-secp160r1", "curve", "P-256"),
            ("ECDSA-secp160r1", "curve", "secp112r1"),
            ("ECDH-secp160r1", "ellipticCurve", "nist/P-256"),
            ("ECDH-secp160r1", "ellipticCurve", "secg/secp112r1"),
            ("ECDSA-P-256", "parameterSetIdentifier", "secg/secp160r1"),
            ("ECDSA-P-256", "parameterSetIdentifier", "x962/prime192v2"),
            ("ECDSA-P-256", "parameterSetIdentifier", "secp384r1"),
            ("ECDSA-P-224", "parameterSetIdentifier", "brainpoolP224r1"),
            ("ECDSA-P-224", "curve", "brainpoolP224r1"),
        ] {
            let read = read_algorithm(name, Some(&json!({ field: value })), None, false);
            assert!(
                read.as_ref()
                    .is_err_and(|why| why.contains(&format!("its field {field} says"))),
                "{name} beside {field} {value}: {read:?}"
            );
        }
        // The registry's form of a curve held by name agrees with it.
        let alone = read_algorithm("ECDSA-secp160r1", None, None, false).unwrap();
        for (field, value) in [
            ("parameterSetIdentifier", "secg/secp160r1"),
            ("curve", "secg/secp160r1"),
            ("ellipticCurve", "secg/secp160r1"),
        ] {
            let read = read_algorithm(
                "ECDSA-secp160r1",
                Some(&json!({ field: value })),
                None,
                false,
            );
            assert_eq!(read.as_ref(), Ok(&alone), "{field} {value}");
        }
        // In a document: beside a name of the same curve, no review and the
        // verdict of the name alone; beside another curve, the review with
        // everything the name gives.
        let verdicts = |rows: &[(String, &str, String)], version: &str| {
            let components: Vec<Value> = rows
                .iter()
                .enumerate()
                .flat_map(|(i, (name, field, value))| {
                    [
                        json!({ "type": "cryptographic-asset", "bom-ref": format!("b{i}"),
                            "name": name, "cryptoProperties": { "assetType": "algorithm" } }),
                        json!({ "type": "cryptographic-asset", "bom-ref": format!("f{i}"),
                            "name": name, "cryptoProperties": { "assetType": "algorithm",
                                "algorithmProperties": { *field: value } } }),
                    ]
                })
                .collect();
            let document = assessed(json!({ "bomFormat": "CycloneDX", "specVersion": version,
                "version": 1, "components": components }));
            (0..rows.len())
                .map(|i| {
                    let verdict = |reference: &str| {
                        let asset = document.inventory.get(reference).unwrap();
                        let mut rules: Vec<(&str, crate::model::Severity)> = document
                            .inventory
                            .findings
                            .iter()
                            .filter(|f| f.asset == reference)
                            .map(|f| (f.rule, f.severity))
                            .collect();
                        rules.sort();
                        let spec = asset.spec().unwrap();
                        (
                            crate::assess::fips::status(spec, asset.basis).approval,
                            crate::assess::classify::quantum(spec),
                            rules,
                        )
                    };
                    (verdict(&format!("b{i}")), verdict(&format!("f{i}")))
                })
                .collect::<Vec<_>>()
        };
        for version in ["1.6", "1.7"] {
            let rows: Vec<_> = agreeing
                .iter()
                .filter(|(_, field, _)| (*field == "ellipticCurve") == (version == "1.7"))
                .cloned()
                .collect();
            for ((alone, beside), row) in verdicts(&rows, version).iter().zip(&rows) {
                assert_eq!(alone, beside, "{row:?}");
            }
        }
        let sample: Vec<_> = other.iter().step_by(97).cloned().collect();
        assert!(sample.len() >= 20, "{}", sample.len());
        for ((alone, beside), row) in verdicts(&sample, "1.6").iter().zip(&sample) {
            assert!(
                beside
                    .2
                    .iter()
                    .any(|(rule, _)| *rule == "review/not-identified"),
                "{row:?}: {beside:?}"
            );
            for (rule, severity) in &alone.2 {
                assert!(
                    beside.2.iter().any(|(r, s)| r == rule && s >= severity),
                    "{row:?}: {rule} is missing beside the field: {beside:?}"
                );
            }
        }
    }

    #[test]
    fn a_set_of_one_part_of_a_combination_agrees_and_another_size_is_said() {
        let field = |name: &str, value: &str| {
            read_algorithm(
                name,
                Some(&json!({ "parameterSetIdentifier": value })),
                None,
                false,
            )
        };
        // The set of one part, as a size or with its family, and the curve
        // of one part: read as the name alone. Hostile: other letters and
        // white space around the set.
        for (name, value) in [
            ("X25519MLKEM768", "768"),
            ("X25519MLKEM768", "ML-KEM-768"),
            ("ML-KEM-768+X25519", "ML-KEM-768"),
            ("ML-KEM-768+X25519", "768"),
            ("X25519MLKEM768", " ml-kem-768 "),
            ("SecP256r1MLKEM768", "ML-KEM-768"),
            ("SecP256r1MLKEM768", "secp256r1"),
            ("X25519MLKEM768", "X25519"),
        ] {
            let alone = read_algorithm(name, None, None, false).unwrap();
            assert_eq!(alone.family, Family::Hybrid, "{name}");
            assert_eq!(field(name, value), Ok(alone), "{name} beside {value:?}");
        }
        // Another size, a set of another family, another curve, or the
        // number of a curve: said.
        for (name, value) in [
            ("X25519MLKEM768", "512"),
            ("X25519MLKEM768", "ML-KEM-1024"),
            ("ML-KEM-768+X25519", "ML-KEM-512"),
            ("ML-KEM-768+X25519", "1024"),
            ("X25519MLKEM768", "ML-DSA-65"),
            ("X25519MLKEM768", "65"),
            ("SecP256r1MLKEM768", "secp384r1"),
            ("X25519MLKEM768", "25519"),
        ] {
            let read = field(name, value);
            assert!(
                read.as_ref()
                    .is_err_and(|why| why.contains("its field parameterSetIdentifier says")),
                "{name} beside {value:?}: {read:?}"
            );
        }
        // In a document: no review, and the verdict of the name alone.
        let document = assessed(entries_with(
            &[
                ("X25519MLKEM768", json!({}), None),
                (
                    "X25519MLKEM768",
                    json!({ "parameterSetIdentifier": "768" }),
                    None,
                ),
                (
                    "X25519MLKEM768",
                    json!({ "parameterSetIdentifier": "ML-KEM-768" }),
                    None,
                ),
                ("ML-KEM-768+X25519", json!({}), None),
                (
                    "ML-KEM-768+X25519",
                    json!({ "parameterSetIdentifier": "ML-KEM-768" }),
                    None,
                ),
                (
                    "X25519MLKEM768",
                    json!({ "parameterSetIdentifier": "512" }),
                    None,
                ),
            ],
            false,
            "1.6",
        ));
        let of = |asset: &str| {
            let mut rules = rules_of(&document, asset);
            rules.sort_unstable();
            rules
        };
        assert_eq!(of("n1"), of("n0"));
        assert_eq!(of("n2"), of("n0"));
        assert_eq!(of("n4"), of("n3"));
        assert!(
            !of("n0").contains(&"review/not-identified"),
            "{:?}",
            of("n0")
        );
        assert!(
            of("n5").contains(&"review/not-identified"),
            "{:?}",
            of("n5")
        );
    }

    #[test]
    fn a_negative_status_of_the_placed_pieces_stays_and_an_approved_one_is_never_given() {
        use crate::assess::fips::{self, Approval};
        let rows: [(&str, Approval); 14] = [
            // Not approved, or for legacy use only: the status stays.
            ("RSA-1024-FOO", Approval::LegacyUseOnly),
            ("DSA-512-FOO", Approval::LegacyUseOnly),
            ("DSA-RSA-2048", Approval::LegacyUseOnly),
            ("DSA-SHA-256-SHA-1", Approval::LegacyUseOnly),
            ("FOO-RSA-1024", Approval::LegacyUseOnly),
            ("RSA-512-FOO", Approval::NotApproved),
            ("X25519-FOO", Approval::NotApproved),
            // The placed piece keeps its curve: below 160 bits.
            ("ECDSA-secp112r1-SHA-1-SHA-256", Approval::NotApproved),
            // Hostile: other letters and separators.
            ("rsa 1024 foo", Approval::LegacyUseOnly),
            ("Dsa_Rsa_2048", Approval::LegacyUseOnly),
            // Approved pieces: the name is not identified, never approved.
            ("RSA-2048-FOO", Approval::NotDetermined),
            ("ECDSA-P-256-SHA-256-FOO", Approval::NotDetermined),
            ("AES-256-GCM-FOO", Approval::NotDetermined),
            ("ML-KEM-768-FOO", Approval::NotDetermined),
        ];
        let names: Vec<&str> = rows.iter().map(|(name, _)| *name).collect();
        for managed in [false, true] {
            let document = assessed(entries(&names, managed));
            for (i, (name, status)) in rows.iter().enumerate() {
                let asset = format!("n{i}");
                let found = document.inventory.get(&asset).unwrap();
                let spec = found.spec().unwrap();
                assert_eq!(spec.family, Family::Unknown, "{name}");
                // What another document reports is not determined unless it
                // is not approved at all, as for every name it reports.
                let status = match (managed, status) {
                    (false, Approval::LegacyUseOnly) => Approval::NotDetermined,
                    _ => *status,
                };
                assert_eq!(
                    fips::status(spec, found.basis).approval,
                    status,
                    "{name} {managed}"
                );
                assert!(
                    rules_of(&document, &asset).contains(&"review/not-identified"),
                    "{name}"
                );
            }
        }
    }

    #[test]
    fn a_contradiction_keeps_vulnerable_and_its_finding_when_the_reading_it_is_identified_by_is_broken(
    ) {
        use crate::assess::classify::quantum;
        use crate::assess::fips::{self, Approval};
        // Name, its fields, its identifier, the quantum class, and the quantum
        // finding (`None`: no quantum finding).
        type Row<'a> = (&'a str, Value, Option<&'a str>, &'a str, Option<&'a str>);
        let harvest = Some("quantum/harvest-now-decrypt-later");
        let rows: Vec<Row> = vec![
            // Every reading is broken by a quantum computer: RSA either way.
            (
                "RSA-OAEP-SHA-256",
                json!({ "algorithmFamily": "RSASSA-PSS" }),
                None,
                "vulnerable",
                harvest,
            ),
            (
                "RSA-2048",
                json!({ "parameterSetIdentifier": "3072" }),
                None,
                "vulnerable",
                Some("quantum/public-key"),
            ),
            (
                "ECDSA-P-256",
                json!({ "parameterSetIdentifier": "P-384" }),
                None,
                "vulnerable",
                Some("quantum/signature"),
            ),
            (
                "ECDH-P-256",
                json!({ "curve": "P-384" }),
                None,
                "vulnerable",
                harvest,
            ),
            (
                "x25519",
                json!({ "algorithmFamily": "ECDSA" }),
                None,
                "vulnerable",
                harvest,
            ),
            // RSA by its name, EC by its identifier (P-256): both broken.
            (
                "RSA-2048",
                json!({}),
                Some("1.2.840.10045.3.1.7"),
                "vulnerable",
                Some("quantum/public-key"),
            ),
            // Hostile: an identifier that is not a dotted number names no
            // other algorithm.
            (
                "ECDH-P-256",
                json!({}),
                Some("1.2.840.10045.3.1.7\u{0}"),
                "vulnerable",
                harvest,
            ),
            // The name's reading is broken, whatever the field says: a field
            // adds to what the name gives and never takes away.
            (
                "RSA-2048",
                json!({ "algorithmFamily": "ML-KEM" }),
                None,
                "vulnerable",
                Some("quantum/public-key"),
            ),
            (
                "RSA-2048",
                json!({ "parameterSetIdentifier": "ML-KEM-768" }),
                None,
                "vulnerable",
                Some("quantum/public-key"),
            ),
            // A reading that a quantum computer does not break: the class is
            // not said, and nothing is called post-quantum.
            (
                "ML-KEM-768",
                json!({ "algorithmFamily": "ML-DSA" }),
                None,
                "unknown",
                None,
            ),
            (
                "AES-256-GCM",
                json!({ "algorithmFamily": "RSASSA-PKCS1" }),
                None,
                "unknown",
                None,
            ),
        ];
        for managed in [false, true] {
            let components: Vec<Value> = rows
                .iter()
                .enumerate()
                .map(|(i, (name, fields, oid, ..))| {
                    let mut component = json!({ "type": "cryptographic-asset",
                        "bom-ref": format!("n{i}"), "name": name,
                        "cryptoProperties": { "assetType": "algorithm",
                            "algorithmProperties": fields } });
                    if let Some(oid) = oid {
                        component["cryptoProperties"]["oid"] = json!(oid);
                    }
                    if managed {
                        component["properties"] = json!([
                            { "name": "qnsqy-cbom:managed", "value": "true" },
                            { "name": "qnsqy-cbom:basis", "value": "read" }
                        ]);
                    }
                    component
                })
                .collect();
            let document = assessed(json!({
                "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                "components": components
            }));
            for (i, (name, fields, _, class, quantum_rule)) in rows.iter().enumerate() {
                let asset = format!("n{i}");
                let found = document.inventory.get(&asset).unwrap();
                let spec = found.spec().unwrap();
                assert_eq!(spec.family, Family::Unknown, "{name} {fields}");
                // The status of the reading stays where it is not approved
                // (X25519); a better status is not determined.
                let approval = fips::status(spec, found.basis).approval;
                let status = if *name == "x25519" {
                    Approval::NotApproved
                } else {
                    Approval::NotDetermined
                };
                assert_eq!(approval, status, "{name} {fields} {managed}");
                assert_eq!(quantum(spec).as_str(), *class, "{name} {fields} {managed}");
                let rules = rules_of(&document, &asset);
                let quantum_rules: Vec<&str> = rules
                    .iter()
                    .copied()
                    .filter(|rule| rule.starts_with("quantum/"))
                    .collect();
                assert_eq!(
                    quantum_rules,
                    quantum_rule.iter().copied().collect::<Vec<_>>(),
                    "{name} {fields} {managed}"
                );
                // Beside the review finding that names what disagrees.
                assert!(
                    rules.contains(&"review/not-identified"),
                    "{name} {fields}: {rules:?}"
                );
            }
        }
    }

    #[test]
    fn a_contradiction_takes_nothing_away_from_the_reading_the_entry_is_identified_by() {
        use crate::assess::classify::quantum;
        use crate::assess::fips::{self, Approval};
        use crate::model::Severity;
        use Approval::{LegacyUseOnly, NotApproved, NotDetermined};
        use Severity::{Critical, High, Low, Medium};
        // The entry: its name, its fields and its identifier. Then what the
        // same entry gives without what contradicts it, made stricter: the
        // status in another tool's document and in this tool's own, the
        // quantum class, every finding with its severity, and what the
        // review finding says of the field.
        type Row<'a> = (
            &'a str,
            Value,
            Option<&'a str>,
            [Approval; 2],
            &'a str,
            Vec<(&'a str, Severity)>,
            &'a str,
        );
        let review = ("review/not-identified", Medium);
        let family = "its field algorithmFamily says";
        let set = "its field parameterSetIdentifier says";
        let identifier = "its object identifier names AES-256-GCM";
        // AES-256-GCM in the table of identifiers.
        let aes_gcm = Some("2.16.840.1.101.3.4.1.46");
        let legacy = [NotDetermined, LegacyUseOnly];
        let rsa_1024 = vec![
            ("weak/key-size", High),
            ("quantum/public-key", Medium),
            review,
        ];
        let rows: Vec<Row> = vec![
            (
                "DES",
                json!({ "algorithmFamily": "AES" }),
                None,
                [NotApproved; 2],
                "unknown",
                vec![("weak/des", Critical), review],
                family,
            ),
            (
                "RSA-512",
                json!({ "parameterSetIdentifier": "SHA-256" }),
                None,
                [NotApproved; 2],
                "vulnerable",
                vec![
                    ("weak/key-size", Critical),
                    ("quantum/public-key", Medium),
                    review,
                ],
                set,
            ),
            (
                "MD5",
                json!({ "algorithmFamily": "SHA-3" }),
                None,
                [NotApproved; 2],
                "unknown",
                vec![("weak/broken-hash", High), review],
                family,
            ),
            (
                "RC4",
                json!({ "parameterSetIdentifier": "AES-256-GCM" }),
                None,
                [NotApproved; 2],
                "unknown",
                vec![("weak/rc4", High), review],
                set,
            ),
            (
                "3DES",
                json!({ "algorithmFamily": "AES" }),
                None,
                legacy,
                "unknown",
                vec![("weak/triple-des", High), review],
                family,
            ),
            (
                "RSA-1024",
                json!({ "parameterSetIdentifier": "ML-KEM-768" }),
                None,
                legacy,
                "vulnerable",
                rsa_1024.clone(),
                set,
            ),
            (
                "DSA-1024",
                json!({ "algorithmFamily": "ML-DSA" }),
                None,
                legacy,
                "vulnerable",
                vec![
                    ("weak/key-size", High),
                    ("weak/dsa", High),
                    ("quantum/signature", Medium),
                    review,
                ],
                family,
            ),
            // Conditional in this tool's own document without the field.
            (
                "RSA-OAEP-SHA-1",
                json!({ "algorithmFamily": "ML-KEM" }),
                None,
                [NotDetermined; 2],
                "vulnerable",
                vec![
                    ("quantum/harvest-now-decrypt-later", High),
                    (crate::assess::HASH_FUNCTION_ENDS, Low),
                    review,
                ],
                family,
            ),
            (
                "SPHINCS+",
                json!({ "algorithmFamily": "ML-DSA" }),
                None,
                [NotApproved; 2],
                "unknown",
                vec![("pq/pre-standard", Low), review],
                family,
            ),
            (
                "RSA-2048",
                json!({ "parameterSetIdentifier": "SHA-256" }),
                None,
                [NotDetermined; 2],
                "vulnerable",
                vec![("quantum/public-key", Medium), review],
                set,
            ),
            (
                "RSA-2048",
                json!({ "parameterSetIdentifier": "ML-KEM-768" }),
                None,
                [NotDetermined; 2],
                "vulnerable",
                vec![("quantum/public-key", Medium), review],
                set,
            ),
            (
                "RSA-2048",
                json!({ "algorithmFamily": "ML-KEM" }),
                None,
                [NotDetermined; 2],
                "vulnerable",
                vec![("quantum/public-key", Medium), review],
                family,
            ),
            (
                "ECDSA-secp112r1-SHA-1",
                json!({ "algorithmFamily": "ML-DSA" }),
                None,
                [NotApproved; 2],
                "vulnerable",
                vec![
                    ("weak/curve", High),
                    ("weak/sha1-signature", High),
                    ("quantum/signature", Medium),
                    review,
                ],
                family,
            ),
            // The stricter half stays: never resistant, post-quantum or
            // approved.
            (
                "AES-256-GCM",
                json!({ "algorithmFamily": "RSASSA-PKCS1" }),
                None,
                [NotDetermined; 2],
                "unknown",
                vec![review],
                family,
            ),
            (
                "ML-KEM-768",
                json!({ "algorithmFamily": "ML-DSA" }),
                None,
                [NotDetermined; 2],
                "unknown",
                vec![review],
                family,
            ),
            (
                "RSASSA-PSS-SHA-256",
                json!({ "algorithmFamily": "RSAES-OAEP" }),
                None,
                [NotDetermined; 2],
                "vulnerable",
                vec![("quantum/signature", Medium), review],
                family,
            ),
            (
                "RSA-OAEP-SHA-256",
                json!({ "algorithmFamily": "RSASSA-PSS" }),
                None,
                [NotDetermined; 2],
                "vulnerable",
                vec![("quantum/harvest-now-decrypt-later", High), review],
                family,
            ),
            // Hostile: the field in other letter case, with spaces around it.
            (
                "DES",
                json!({ "algorithmFamily": "  aes  " }),
                None,
                [NotApproved; 2],
                "unknown",
                vec![("weak/des", Critical), review],
                family,
            ),
            (
                "RSA-512",
                json!({ "parameterSetIdentifier": " sha-256 " }),
                None,
                [NotApproved; 2],
                "vulnerable",
                vec![
                    ("weak/key-size", Critical),
                    ("quantum/public-key", Medium),
                    review,
                ],
                set,
            ),
            // Two fields that both contradict.
            (
                "RSA-1024",
                json!({ "algorithmFamily": "ML-KEM", "parameterSetIdentifier": "AES-256-GCM" }),
                None,
                legacy,
                "vulnerable",
                rsa_1024.clone(),
                "its field",
            ),
            // A dotted identifier of another algorithm beside a weak name.
            (
                "DES",
                json!({}),
                aes_gcm,
                [NotApproved; 2],
                "unknown",
                vec![("weak/des", Critical), review],
                identifier,
            ),
            // No usable name: identified by its family field, while its
            // identifier names another algorithm.
            (
                "",
                json!({ "algorithmFamily": "DES" }),
                aes_gcm,
                [NotApproved; 2],
                "unknown",
                vec![("weak/des", Critical), review],
                identifier,
            ),
            // A name not read as a whole beside a field or an identifier of
            // another algorithm: nothing its words give is lost.
            (
                "RSA-1024-FOO",
                json!({ "algorithmFamily": "ML-KEM" }),
                None,
                legacy,
                "vulnerable",
                rsa_1024.clone(),
                family,
            ),
            (
                "RSA-1024-FOO",
                json!({ "algorithmFamily": "AES" }),
                None,
                legacy,
                "vulnerable",
                rsa_1024.clone(),
                family,
            ),
            (
                "RSA-1024-FOO",
                json!({}),
                aes_gcm,
                legacy,
                "vulnerable",
                rsa_1024,
                identifier,
            ),
        ];
        for version in ["1.7", "1.6"] {
            // The family of the registry is a field of 1.7.
            let kept: Vec<&Row> = rows
                .iter()
                .filter(|row| version == "1.7" || row.1.get("algorithmFamily").is_none())
                .collect();
            let entries: Vec<(&str, Value, Option<&str>)> = kept
                .iter()
                .map(|(name, fields, oid, ..)| (*name, fields.clone(), *oid))
                .collect();
            for managed in [false, true] {
                let document = assessed(entries_with(&entries, managed, version));
                for (i, (name, fields, _, status, class, findings, said)) in kept.iter().enumerate()
                {
                    let asset = format!("n{i}");
                    let at = format!("{name} {fields} {version} {managed}");
                    let found = document.inventory.get(&asset).unwrap();
                    let spec = found.spec().unwrap();
                    assert_eq!(spec.family, Family::Unknown, "{at}");
                    let approval = fips::status(spec, found.basis).approval;
                    assert_eq!(approval, status[usize::from(managed)], "{at}");
                    assert_eq!(quantum(spec).as_str(), *class, "{at}");
                    let mine: Vec<_> = document
                        .inventory
                        .findings
                        .iter()
                        .filter(|f| f.asset == asset)
                        .collect();
                    let mut have: Vec<(&str, Severity)> =
                        mine.iter().map(|f| (f.rule, f.severity)).collect();
                    have.sort();
                    let mut want = findings.clone();
                    want.sort();
                    assert_eq!(have, want, "{at}");
                    assert!(
                        mine.iter()
                            .any(|f| f.rule == "review/not-identified" && f.message.contains(said)),
                        "{at}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_key_a_certificate_and_a_signature_on_such_a_name_keep_their_quantum_finding() {
        let document = assessed(json!({
            "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "components": [
                { "type": "cryptographic-asset", "bom-ref": "alg-oaep", "name": "RSA-OAEP-224",
                  "cryptoProperties": { "assetType": "algorithm" } },
                { "type": "cryptographic-asset", "bom-ref": "alg-sig", "name": "ECDSA-P-999-SHA-256",
                  "cryptoProperties": { "assetType": "algorithm" } },
                { "type": "cryptographic-asset", "bom-ref": "alg-dh", "name": "ECDH-P-256-MD5",
                  "cryptoProperties": { "assetType": "algorithm" } },
                { "type": "cryptographic-asset", "bom-ref": "key-1", "name": "wrapping key",
                  "cryptoProperties": { "assetType": "related-crypto-material",
                    "relatedCryptoMaterialProperties": { "type": "public-key", "algorithmRef": "alg-oaep" } } },
                { "type": "cryptographic-asset", "bom-ref": "key-2", "name": "agreement key",
                  "cryptoProperties": { "assetType": "related-crypto-material",
                    "relatedCryptoMaterialProperties": { "type": "public-key", "algorithmRef": "alg-dh" } } },
                { "type": "cryptographic-asset", "bom-ref": "sig-1", "name": "a signature",
                  "cryptoProperties": { "assetType": "related-crypto-material",
                    "relatedCryptoMaterialProperties": { "type": "signature", "algorithmRef": "alg-sig" } } },
                { "type": "cryptographic-asset", "bom-ref": "cert-1", "name": "CN=piece",
                  "cryptoProperties": { "assetType": "certificate",
                    "certificateProperties": { "subjectName": "CN=piece", "issuerName": "CN=ca",
                      "notValidBefore": "2025-01-01T00:00:00Z", "notValidAfter": "2027-01-01T00:00:00Z",
                      "signatureAlgorithmRef": "alg-sig", "subjectPublicKeyRef": "key-2" } } }
            ]
        }));
        for (asset, rule) in [
            ("key-1", "quantum/harvest-now-decrypt-later"),
            ("sig-1", "quantum/signature"),
            ("cert-1", "quantum/harvest-now-decrypt-later"),
        ] {
            let rules = rules_of(&document, asset);
            assert!(rules.contains(&rule), "{asset}: {rules:?}");
            assert!(
                rules.contains(&"review/not-identified"),
                "{asset}: {rules:?}"
            );
            assert!(
                !rules.contains(&"quantum/post-quantum"),
                "{asset}: {rules:?}"
            );
        }
        // The finding names what was placed, with the years of NIST for both
        // cases: the size of the key does not stand in the name.
        let finding = document
            .inventory
            .findings
            .iter()
            .find(|f| f.asset == "key-1" && f.rule.starts_with("quantum/"))
            .unwrap();
        assert!(finding.message.contains("RSA"), "{}", finding.message);
        assert!(finding.message.contains("after 2032"), "{finding:?}");
        assert!(finding.deadline.is_none(), "{finding:?}");
    }

    #[test]
    fn a_jose_value_with_a_key_wrap_is_its_key_management_and_keeps_the_wrap() {
        let component = |at: &str, name: &str| {
            json!({ "type": "cryptographic-asset", "bom-ref": at, "name": name,
                "cryptoProperties": { "assetType": "algorithm" } })
        };
        let document = assessed(json!({
            "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "components": [
                component("a", "ECDH-ES+A128KW"),
                component("b", "PBES2-HS512+A256KW"),
                component("c", "ecdh-es+a128kw")
            ]
        }));
        let of = |at: &str| document.inventory.get(at).unwrap();
        let findings = |at: &str| -> Vec<String> {
            document
                .inventory
                .findings
                .iter()
                .filter(|f| f.asset == at)
                .map(|f| f.rule.to_string())
                .collect()
        };
        // ECDH key agreement, which a quantum computer breaks: its finding
        // is there, and the wrap is kept.
        let ecdh = of("a");
        assert_eq!(
            ecdh.spec().map(|s| (s.family, s.ephemeral)),
            Some((Family::Ecdh, true))
        );
        assert_eq!(
            ecdh.properties.get("jose.keyWrap").map(String::as_str),
            Some("A128KW")
        );
        assert!(
            findings("a")
                .iter()
                .any(|rule| rule.starts_with("quantum/")),
            "{:?}",
            findings("a")
        );
        assert!(!findings("a")
            .iter()
            .any(|rule| rule == "review/not-identified"));
        // Password-based: PBKDF2 with HMAC SHA-512, and the wrap kept.
        let pbes2 = of("b");
        assert_eq!(
            pbes2.spec().map(|s| (s.family, s.digest)),
            Some((Family::Pbkdf2, Some(crate::model::HashAlg::Sha512)))
        );
        assert_eq!(
            pbes2.properties.get("jose.keyWrap").map(String::as_str),
            Some("A256KW")
        );
        // Other letters are no value of the tables: not identified, no wrap.
        let other = of("c");
        assert_eq!(other.spec().map(|s| s.family), Some(Family::Unknown));
        assert!(!other.properties.contains_key("jose.keyWrap"));
    }

    #[test]
    fn a_curve_held_only_by_name_beside_the_name_is_kept_or_said() {
        let props = |set: &str| json!({ "parameterSetIdentifier": set });
        let ec_oid = Some("1.2.840.10045.2.1");
        // The name leaves the curve open: the field fills it in.
        for (name, oid) in [("EC", ec_oid), ("ECDSA", None), ("ecPublicKey", ec_oid)] {
            let spec = algorithm_spec(name, Some(&props("secp112r1")), oid, false);
            assert_eq!(spec.parameter_set.as_deref(), Some("secp112r1"), "{name}");
        }
        let spec = algorithm_spec("EC", Some(&props(" brainpoolP160r1 ")), ec_oid, false);
        assert_eq!(spec.parameter_set.as_deref(), Some("brainpoolP160r1"));
        // This tool's own form: the name and the field agree.
        let spec = algorithm_spec("EC-secp112r1", Some(&props("secp112r1")), ec_oid, true);
        assert_eq!(spec.parameter_set.as_deref(), Some("secp112r1"));
        // Another curve beside the name: not identified, and said.
        for (name, set) in [
            ("EC-secp112r1", "secp160r1"),
            ("ECDSA-P-256-SHA-256", "secp112r1"),
            ("EC-secp160r1", "P-256"),
        ] {
            let read = read_algorithm(name, Some(&props(set)), None, false);
            assert!(
                read.as_ref()
                    .is_err_and(|why| why.contains("parameterSetIdentifier")),
                "{name} {set}: {read:?}"
            );
        }
    }

    /// The algorithms the readers make: each family with the parameters it
    /// takes (curves, curves held only by name, sizes, schemes, hashes,
    /// modes, sets).
    fn every_scanned_spec() -> Vec<AlgorithmSpec> {
        use crate::model::{Curve, HashAlg as H, Mode, RsaScheme};
        let digests = [
            H::Md5,
            H::Sha1,
            H::Sha224,
            H::Sha256,
            H::Sha384,
            H::Sha512,
            H::Sha512_256,
            H::Sha3_256,
            H::Sha3_512,
            H::Shake128,
            H::Shake256,
            H::Ripemd160,
            H::Sm3,
        ];
        let named = [
            "secp112r1",
            "secp128r1",
            "secp160r1",
            "brainpoolP160r1",
            "sect163k1",
            "secp224k1",
            "secp192k1",
        ];
        let with = |spec: AlgorithmSpec, digest: Option<H>, bits: Option<u32>| {
            let mut spec = spec;
            spec.digest = digest;
            spec.key_bits = bits;
            spec
        };
        let mut out: Vec<AlgorithmSpec> = Family::ALL
            .iter()
            .filter(|family| !matches!(family, Family::Unknown | Family::Hybrid))
            .map(|family| AlgorithmSpec::new(*family))
            .collect();
        for scheme in [
            None,
            Some(RsaScheme::Pkcs1v15Signature),
            Some(RsaScheme::Pss),
            Some(RsaScheme::NoHash),
            Some(RsaScheme::Pkcs1v15Encryption),
            Some(RsaScheme::Oaep),
            Some(RsaScheme::Pkcs1v15),
            Some(RsaScheme::NoPadding),
        ] {
            for bits in [
                None,
                Some(384),
                Some(512),
                Some(1023),
                Some(1024),
                Some(2047),
                Some(2048),
                Some(4096),
            ] {
                let mut rsa = AlgorithmSpec::new(Family::Rsa);
                rsa.rsa_scheme = scheme;
                out.push(with(rsa.clone(), None, bits));
                if !matches!(
                    scheme,
                    Some(
                        RsaScheme::Pkcs1v15Encryption
                            | RsaScheme::Pkcs1v15
                            | RsaScheme::NoPadding
                            | RsaScheme::NoHash
                    )
                ) {
                    out.extend(digests.iter().map(|d| with(rsa.clone(), Some(*d), bits)));
                }
            }
        }
        for family in [Family::Ec, Family::Ecdsa, Family::Ecdh] {
            let mut on: Vec<AlgorithmSpec> = Curve::ALL
                .iter()
                .filter(|c| {
                    !matches!(
                        c,
                        Curve::Ed25519 | Curve::Ed448 | Curve::Curve25519 | Curve::Curve448
                    )
                })
                .map(|curve| AlgorithmSpec::new(family).on(*curve))
                .collect();
            on.extend(named.iter().map(|set| AlgorithmSpec::new(family).set(*set)));
            on.push(AlgorithmSpec::new(family));
            for spec in on {
                if family == Family::Ecdsa {
                    out.extend(digests.iter().map(|d| with(spec.clone(), Some(*d), None)));
                }
                out.push(spec);
            }
        }
        for bits in [
            None,
            Some(384),
            Some(511),
            Some(512),
            Some(1024),
            Some(2048),
            Some(3072),
        ] {
            out.push(with(AlgorithmSpec::new(Family::Dsa), None, bits));
            out.push(with(AlgorithmSpec::new(Family::Dsa), Some(H::Sha1), bits));
            out.push(with(AlgorithmSpec::new(Family::Dsa), Some(H::Sha256), bits));
            out.push(with(AlgorithmSpec::new(Family::Dh), None, bits));
        }
        for group in ["ffdhe2048", "ffdhe3072", "ffdhe8192"] {
            out.push(AlgorithmSpec::new(Family::Dh).set(group));
            out.push(AlgorithmSpec::new(Family::Dh).set(group).ephemeral());
        }
        // Key agreement with a fresh key per exchange, as the readers of
        // TLS, IPsec (groups by their size), JOSE and CMS make it.
        for bits in [
            None,
            Some(768),
            Some(1024),
            Some(1536),
            Some(2048),
            Some(3072),
            Some(4096),
            Some(8192),
        ] {
            out.push(with(AlgorithmSpec::new(Family::Dh).ephemeral(), None, bits));
        }
        out.push(AlgorithmSpec::new(Family::Ecdh).ephemeral());
        for curve in Curve::ALL.iter().filter(|c| {
            !matches!(
                c,
                Curve::Ed25519 | Curve::Ed448 | Curve::Curve25519 | Curve::Curve448
            )
        }) {
            out.push(AlgorithmSpec::new(Family::Ecdh).on(*curve).ephemeral());
        }
        for set in named {
            out.push(AlgorithmSpec::new(Family::Ecdh).set(set).ephemeral());
        }
        // As the tables of SSH make them.
        out.push(AlgorithmSpec::new(Family::Ecdh).set("ECMQV"));
        out.push(
            AlgorithmSpec::new(Family::Dh)
                .set("group-exchange")
                .ephemeral(),
        );
        for curve in [Curve::Ed25519, Curve::Ed448] {
            out.push(AlgorithmSpec::new(Family::EdDsa).on(curve));
        }
        for curve in [Curve::Curve25519, Curve::Curve448] {
            out.push(AlgorithmSpec::new(Family::Xdh).on(curve));
        }
        for bits in [None, Some(128), Some(192), Some(256)] {
            for mode in [
                None,
                Some(Mode::Gcm),
                Some(Mode::Cbc),
                Some(Mode::Ecb),
                Some(Mode::Kw),
                Some(Mode::Ctr),
            ] {
                let mut aes = with(AlgorithmSpec::new(Family::Aes), None, bits);
                aes.mode = mode;
                out.push(aes);
            }
        }
        for digest in digests {
            out.push(AlgorithmSpec::new(Family::Hmac).with_digest(digest));
            out.push(digest.spec());
        }
        for (family, set) in [
            (Family::Cmac, "AES"),
            (Family::Cmac, "3DES"),
            (Family::Cmac, "AES-XCBC"),
            (Family::Gmac, "AES"),
            (Family::Gmac, "CAMELLIA"),
        ] {
            out.push(AlgorithmSpec::new(family).set(set));
        }
        // The codes of IPsec, with the key size of RFC 3566 and RFC 4494.
        out.push(AlgorithmSpec::new(Family::Cmac).set("AES-XCBC").bits(128));
        out.push(AlgorithmSpec::new(Family::Cmac).set("AES").bits(128));
        for set in ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"] {
            out.push(AlgorithmSpec::new(Family::MlKem).set(set));
        }
        for level in ["44", "65", "87"] {
            out.push(AlgorithmSpec::new(Family::MlDsa).set(format!("ML-DSA-{level}")));
            for digest in digests {
                let pre = AlgorithmSpec::new(Family::MlDsa).set(format!("HashML-DSA-{level}"));
                out.push(pre.with_digest(digest));
            }
        }
        for set in ["SHA2-128s", "SHAKE-128f", "SHA2-192s", "SHAKE-256f"] {
            out.push(AlgorithmSpec::new(Family::SlhDsa).set(format!("SLH-DSA-{set}")));
            for digest in digests {
                let pre = AlgorithmSpec::new(Family::SlhDsa).set(format!("HashSLH-DSA-{set}"));
                out.push(pre.with_digest(digest));
            }
        }
        for set in [
            "LMS_SHA256_M32_H10",
            "LMS_SHA256_M24_H10",
            "LMS_SHAKE_M32_H10",
            "LMS_SHAKE_M24_H10",
        ] {
            out.push(AlgorithmSpec::new(Family::Lms).set(set));
        }
        for set in [
            "XMSS-SHA2_10_256",
            "XMSS-SHA2_10_512",
            "XMSSMT-SHA2_20/2_256",
            "XMSSMT",
        ] {
            out.push(AlgorithmSpec::new(Family::Xmss).set(set));
        }
        out.sort();
        out.dedup();
        out
    }

    #[test]
    fn every_algorithm_key_and_certificate_the_scan_makes_reads_back_to_the_same_verdict() {
        use crate::assess::classify::quantum;
        use crate::assess::fips;
        use crate::model::{
            Asset, AssetKind, Basis, CertificateAsset, Class, MaterialAsset, MaterialType,
            Occurrence,
        };
        // Every name is compared: no name is left out.
        let mut found = crate::model::Found::new();
        for (i, spec) in every_scanned_spec().into_iter().enumerate() {
            let class = spec.class();
            let signs = crate::assess::classify::stated_use(&spec)
                == crate::assess::classify::Use::Signature;
            let algorithm = found.add(Asset::algorithm(
                spec.clone(),
                Basis::Read,
                Occurrence::at("a"),
            ));
            if !matches!(
                class,
                Class::ClassicalPublicKey
                    | Class::PostQuantum
                    | Class::PostQuantumOther
                    | Class::StatefulHashSignature
            ) {
                continue;
            }
            let mut key = MaterialAsset::new(MaterialType::PublicKey);
            key.algorithm = Some(algorithm.clone());
            key.size_bits = spec.key_bits.map(u64::from);
            let key = found.add(Asset::new(
                format!("key-{i}"),
                format!("{} public key", spec.name()),
                AssetKind::Material(Box::new(key)),
                Basis::Read,
                Occurrence::at("k"),
            ));
            if signs {
                // Valid at any time this test runs, so that no date stands
                // between the scan and the read-back.
                let certificate = CertificateAsset {
                    subject: Some(format!("CN=t{i}")),
                    issuer: Some(format!("CN=t{i}")),
                    not_before: Some("2000-01-01T00:00:00Z".to_string()),
                    not_after: Some("2999-01-01T00:00:00Z".to_string()),
                    signature_algorithm: Some(algorithm),
                    subject_public_key: Some(key),
                    ..CertificateAsset::default()
                };
                found.add(Asset::new(
                    format!("cert-{i}"),
                    format!("CN=t{i}"),
                    AssetKind::Certificate(Box::new(certificate)),
                    Basis::Read,
                    Occurrence::at("c"),
                ));
            }
        }
        let limits = Limits::default();
        let mut inventory = Inventory::new(limits.max_occurrences);
        inventory.absorb(found);
        inventory.finish();
        assess(&mut inventory);
        let written = cyclonedx::document(
            &inventory,
            &CdxOptions {
                spec: SpecVersion::V1_6,
                serial: "urn:uuid:00000000-0000-4000-8000-000000000000".to_string(),
                timestamp: "2027-01-15T08:00:00Z".to_string(),
                tool_sha256: None,
                findings_as_vulnerabilities: false,
            },
        );
        let mut document = read(written, "own.cdx.json", NOW, limits.max_occurrences).unwrap();
        assess(&mut document.inventory);
        let verdict = |inventory: &Inventory, asset: &Asset| {
            let mut findings: Vec<String> = inventory
                .findings
                .iter()
                .filter(|f| f.asset == asset.bom_ref)
                .map(|f| format!("{} [{:?}]", f.rule, f.severity))
                .collect();
            findings.sort();
            let spec = asset
                .spec()
                .filter(|_| matches!(asset.kind, AssetKind::Algorithm(_)));
            (
                spec.map(|spec| fips::status(spec, asset.basis).approval),
                spec.map(quantum),
                findings,
            )
        };
        let mut different: Vec<String> = Vec::new();
        for asset in inventory.assets() {
            let scanned = verdict(&inventory, asset);
            let read_back = document
                .inventory
                .get(&asset.bom_ref)
                .map(|back| verdict(&document.inventory, back));
            if read_back.as_ref() != Some(&scanned) {
                different.push(format!(
                    "{} ({}):\n  scan:      {scanned:?}\n  read back: {read_back:?}",
                    asset.name, asset.bom_ref
                ));
            }
        }
        assert!(
            different.is_empty(),
            "{} of {} assets differ:\n{}",
            different.len(),
            inventory.len(),
            different.join("\n")
        );
    }

    #[test]
    fn dates_that_nist_replaced_do_not_go_into_what_is_made_from_an_old_document() {
        let time = "2027-01-15T08:00:00Z";
        let today = cyclonedx::document(
            &scanned(),
            &CdxOptions {
                spec: SpecVersion::V1_7,
                serial: "urn:uuid:00000000-0000-4000-8000-000000000000".to_string(),
                timestamp: time.to_string(),
                tool_sha256: None,
                findings_as_vulnerabilities: true,
            },
        );
        let again = |document: &mut Value| judge_again(document, "old", time).unwrap();
        assert!(!again(&mut today.clone()));
        // As version 1.2.0 wrote it.
        let mut old = today.clone();
        let before = "deprecated after 2030; disallowed after 2035";
        let mut dated = 0;
        for component in old["components"].as_array_mut().unwrap() {
            let list = component["properties"].as_array_mut().unwrap();
            list.retain(|p| p["name"] != "qnsqy-cbom:nist-transition");
            for p in list {
                if p["name"] == "qnsqy-cbom:nist-ir-8547" {
                    p["value"] = json!(before);
                    dated += 1;
                } else if p["name"] == "qnsqy-cbom:finding" {
                    let text = p["value"].as_str().unwrap();
                    p["value"] = json!(text.replace("NIST: ", "NIST IR 8547: 2030, 2035 "));
                }
            }
        }
        assert!(dated > 5, "{dated}");
        let policy =
            json!({ "name": "qnsqy-cbom:finding", "value": "policy/own [high] Not allowed." });
        let first = old["components"][0]["properties"].as_array_mut().unwrap();
        first.push(policy.clone());
        for entry in old["vulnerabilities"].as_array_mut().unwrap() {
            let text = entry["description"].as_str().unwrap();
            entry["description"] = json!(text.replace("NIST: ", "NIST IR 8547: 2030, 2035 "));
        }
        let looked_at = json!({ "state": "not_affected", "detail": "filler" });
        old["vulnerabilities"][0]["analysis"] = looked_at.clone();
        let theirs = json!({ "id": "CVE-0000-0000", "source": { "name": "another" },
            "description": "after 2035" });
        let list = old["vulnerabilities"].as_array_mut().unwrap();
        list.push(theirs.clone());
        list.push(json!({ "id": "policy/own", "source": { "name": "qnsqy-cbom" } }));

        let mut new = old.clone();
        assert!(again(&mut new));
        assert!(!again(&mut new));
        for member in ["metadata", "version", "serialNumber", "dependencies"] {
            assert_eq!(new[member], old[member], "{member}");
        }
        for (at, component) in new["components"].as_array().unwrap().iter().enumerate() {
            let mut want = today["components"][at]["properties"].clone();
            if at == 0 {
                want.as_array_mut().unwrap().push(policy.clone());
            }
            assert_eq!(component["properties"], want, "{}", component["bom-ref"]);
        }
        let mut want = today["vulnerabilities"].as_array().unwrap().clone();
        want[0]["analysis"] = looked_at;
        let (kept, made) = new["vulnerabilities"].as_array().unwrap().split_at(2);
        assert_eq!(kept[0], theirs);
        assert_eq!(kept[1]["id"], "policy/own");
        assert_eq!(made, want);
    }

    #[test]
    fn the_newest_version_that_a_document_names_made_it() {
        for (versions, newest) in [
            (&["1.2.0"][..], Some([1, 2, 0])),
            (&["1.2.1", "1.2.0"], Some([1, 2, 1])),
            (&["0.1.0", "1.10.0", "1.9.9", "next"], Some([1, 10, 0])),
            (&["1.2"], Some([1, 2, 0])),
            (&["1.2.0-rc1"], Some([1, 2, 0])),
            (&["1.2.0.9"], Some([1, 2, 0])),
            (&["v1.3.1+build.7"], Some([1, 3, 1])),
            (&["2"], Some([2, 0, 0])),
            (
                &["", "-1.2.0", "next", "1..2", ".1", "1.2.", "vv1.2.0"],
                None,
            ),
            (&["1.2.99999999999999999999999"], None),
            (&[], None),
        ] {
            let list: Vec<Value> = versions
                .iter()
                .map(|version| json!({ "name": "qnsqy-cbom", "version": version }))
                .collect();
            for tools in [json!(list), json!({ "components": list })] {
                let document = json!({ "metadata": { "tools": tools } });
                assert_eq!(own_version(&document), newest, "{versions:?}");
            }
        }
        for tools in [
            json!([{ "name": "another", "version": "1.2.0" }]),
            json!([{ "name": "qnsqy-cbom", "version": 1.2 }, "1.2.0", null]),
            json!("1.2.0"),
        ] {
            assert_eq!(
                own_version(&json!({ "metadata": { "tools": tools } })),
                None
            );
        }
    }

    /// Large and broken documents, read and judged again, merged and joined.
    #[test]
    fn large_and_broken_documents_with_old_dates_are_judged_in_bounded_time() {
        use crate::join::{union, Source};
        use crate::merge::{merge, MergeOptions};
        let time = "2027-01-15T08:00:00Z";
        let asset = |reference: &str, name: &str| {
            json!({ "type": "cryptographic-asset", "bom-ref": reference, "name": name,
                "cryptoProperties": { "assetType": "algorithm",
                    "algorithmProperties": { "primitive": "signature" } },
                "properties": [
                    { "name": "qnsqy-cbom:managed", "value": "true" },
                    { "name": "qnsqy-cbom:nist-ir-8547",
                      "value": "deprecated after 2030; disallowed after 2035" },
                    { "name": "qnsqy-cbom:finding", "value": "quantum/signature [medium] after 2035" }
                ] })
        };
        let document = |components: Vec<Value>, links: Value| {
            json!({ "bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1,
                "components": components, "dependencies": links })
        };
        let none = || json!([]);
        let long = "BLS12-381 bn-254 x931 K-233 ".repeat(5_000_000 / 28);
        let mut inside = asset("r0", "ECDSA-P-256");
        for depth in 1..40 {
            let mut outer = asset(&format!("r{depth}"), "ECDSA-P-256");
            outer["components"] = json!([inside]);
            inside = outer;
        }
        let documents = [
            (
                "one line of 5 MB",
                document(vec![asset("a", &long)], none()),
            ),
            (
                "20,000 entries",
                document(
                    (0..20_000)
                        .map(|n| asset(&format!("r{n}"), &format!("ECDSA-K-233-SHA-{n}")))
                        .collect(),
                    none(),
                ),
            ),
            ("one in another", document(vec![inside], none())),
            (
                "NUL and the like",
                document(
                    vec![
                        asset("a", "ECDSA\u{0}K-233\u{0}"),
                        asset("b", "\u{e9}K-233\u{e9}X9.31RSA"),
                        asset("c", "ECDSA-\u{df}-B-571"),
                    ],
                    none(),
                ),
            ),
            (
                "links to nothing and to itself",
                document(
                    vec![asset("a", "ECDSA-P-256"), asset("b", "RSA-2048")],
                    json!([{ "ref": "a", "dependsOn": ["a", "b", "lost"] },
                        { "ref": "b", "provides": ["a", "b"] }, { "ref": "lost", "dependsOn": ["a"] }]),
                ),
            ),
        ];
        for (what, old) in documents {
            let start = crate::worktime::used();
            let mut judged = old.clone();
            // Refused, or without the dates that were replaced.
            if judge_again(&mut judged, what, time).is_ok_and(|again| again) {
                let text = judged.to_string();
                assert!(!text.contains("after 2035"), "{what}");
                let sources = ["a.json", "b.json"].map(|name| {
                    let mut one = judged.clone();
                    one["serialNumber"] = json!(name);
                    Source::new(name.to_string(), one, name.to_string())
                });
                if what != "20,000 entries" {
                    let _ = union(&sources, time);
                }
                if let Ok(parts) = parts::CryptoParts::from_document(&judged, what) {
                    let sbom =
                        json!({ "bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1 });
                    let options = MergeOptions {
                        timestamp: time.to_string(),
                        drop_signature: false,
                    };
                    let _ = merge(sbom, &parts, &options, "sbom");
                }
            } else {
                assert_eq!(what, "one in another");
            }
            let spent = crate::worktime::used() - start;
            assert!(spent.as_secs() < 40, "{what}: {spent:?}");
        }
        // Cut off, in UTF-16, and brackets without end: no JSON, and refused.
        let whole = document(vec![asset("a", "ECDSA-P-256")], none()).to_string();
        for part in 0..40 {
            let end = whole.len() * part / 40;
            let cut = whole.as_bytes().get(..end).unwrap();
            assert!(serde_json::from_slice::<Value>(cut).is_err(), "{end}");
        }
        let wide: Vec<u8> = whole.encode_utf16().flat_map(u16::to_le_bytes).collect();
        assert!(serde_json::from_slice::<Value>(&wide).is_err());
        let brackets = "[".repeat(20_000) + &"]".repeat(20_000);
        assert!(serde_json::from_str::<Value>(&brackets).is_err());
    }

    #[test]
    fn a_document_of_this_tool_read_back_gives_the_same_findings_and_the_same_document() {
        let inventory = scanned();
        assert!(inventory.len() > 60, "{} assets", inventory.len());
        for (spec, schema) in [
            (SpecVersion::V1_7, Schema::CycloneDx17),
            (SpecVersion::V1_6, Schema::CycloneDx16),
        ] {
            let written = cyclonedx::document(
                &inventory,
                &CdxOptions {
                    spec,
                    serial: "urn:uuid:00000000-0000-4000-8000-000000000000".to_string(),
                    timestamp: "2027-01-15T08:00:00Z".to_string(),
                    tool_sha256: None,
                    findings_as_vulnerabilities: false,
                },
            );
            let mut document = read(
                written.clone(),
                "own.cdx.json",
                NOW,
                Limits::default().max_occurrences,
            )
            .unwrap();
            assert_eq!(document.of_other_tools, 0);
            assess(&mut document.inventory);
            // The same rules give the same findings.
            let before = lines(&inventory);
            let after = lines(&document.inventory);
            let lost: Vec<&String> = before
                .iter()
                .filter(|l| !after.contains(l))
                .take(8)
                .collect();
            let added: Vec<&String> = after
                .iter()
                .filter(|l| !before.contains(l))
                .take(8)
                .collect();
            assert!(
                lost.is_empty() && added.is_empty(),
                "{spec:?}\nlost: {lost:#?}\nadded: {added:#?}"
            );
            // And the document written back is the document that was read.
            let annotated = annotate(&document, "2027-01-15T08:00:00Z");
            assert!(validate::errors(&annotated, schema).unwrap().is_empty());
            let theirs = written["components"].as_array().unwrap();
            let ours = annotated["components"].as_array().unwrap();
            assert_eq!(theirs.len(), ours.len());
            let different: Vec<String> = theirs
                .iter()
                .zip(ours)
                .filter(|(a, b)| a != b)
                .take(3)
                .map(|(a, b)| format!("written: {a}\nread back: {b}"))
                .collect();
            assert!(different.is_empty(), "{spec:?}\n{}", different.join("\n\n"));
        }
    }

    /// The runs of neighbours of a name: each run of its words (as the
    /// reader of names cuts them) that stand next to each other, that is
    /// read alone and that lies inside no longer such run. The whole name is
    /// left out, and no run starts at a number that belongs to the word
    /// before it.
    fn runs_of_neighbours(name: &str) -> Vec<String> {
        let words = names::words_for_runs(name);
        let text = |start: usize, end: usize| words[start].1[end - start - 1].clone();
        let mut read: Vec<(usize, usize)> = Vec::new();
        for start in (0..words.len()).filter(|start| words[*start].0) {
            for end in start + 1..=words.len() {
                if (start, end) != (0, words.len()) && names::parse(&text(start, end)).is_some() {
                    read.push((start, end));
                }
            }
        }
        read.iter()
            .filter(|(start, end)| {
                !read
                    .iter()
                    .any(|other| other != &(*start, *end) && other.0 <= *start && *end <= other.1)
            })
            .map(|(start, end)| text(*start, *end))
            .collect()
    }

    /// Each row is a name this tool does not read as a whole and runs of
    /// neighbours of it that are read alone. In this tool's own document and
    /// in another's, the name is never milder than each run (`never_milder`)
    /// and says nothing that no run says: no finding of low severity or more
    /// that no run gives with at least its severity (a quantum finding by any
    /// quantum finding of at least its severity), no status of legacy use
    /// only or not approved that no run gives, and "vulnerable" only where a
    /// run is.
    fn said_by_its_runs(rows: &[(String, Vec<String>)]) {
        use crate::assess::classify::{quantum, Quantum};
        use crate::assess::fips::{self, Approval};
        use crate::model::Severity;
        for (longer, runs) in rows {
            assert!(
                names::parse(longer).is_none(),
                "{longer} is read as a whole"
            );
            for run in runs {
                assert!(names::parse(run).is_some(), "{run} is not read");
            }
        }
        let pairs: Vec<(String, String)> = rows
            .iter()
            .flat_map(|(longer, runs)| runs.iter().map(|run| (run.clone(), longer.clone())))
            .collect();
        never_milder(&pairs);
        let names: Vec<&str> = rows
            .iter()
            .flat_map(|(longer, runs)| {
                std::iter::once(longer.as_str()).chain(runs.iter().map(String::as_str))
            })
            .collect();
        let negative = |approval: Approval| match approval {
            Approval::LegacyUseOnly => 1,
            Approval::NotApproved => 2,
            _ => 0,
        };
        let quantum_rule = |rule: &str| rule.starts_with("quantum/");
        for managed in [false, true] {
            let document = assessed(entries(&names, managed));
            let verdict = |at: usize| {
                let asset = format!("n{at}");
                let found = document.inventory.get(&asset).unwrap();
                let spec = found.spec().unwrap();
                let findings: Vec<(&str, Severity)> = document
                    .inventory
                    .findings
                    .iter()
                    .filter(|f| {
                        f.asset == asset
                            && f.severity > Severity::Info
                            && !f.rule.starts_with("review/")
                    })
                    .map(|f| (f.rule, f.severity))
                    .collect();
                (
                    fips::status(spec, found.basis).approval,
                    quantum(spec),
                    findings,
                )
            };
            let mut at = 0;
            for (longer, runs) in rows {
                let (status, class, findings) = verdict(at);
                let said: Vec<_> = (1..=runs.len()).map(|i| verdict(at + i)).collect();
                at += 1 + runs.len();
                let place = format!("{longer:?} beside {runs:?}, own document {managed}");
                assert!(
                    negative(status) == 0
                        || said
                            .iter()
                            .any(|(run, _, _)| negative(*run) >= negative(status)),
                    "{place}: {status:?} is said by no run"
                );
                assert!(
                    !matches!(class, Quantum::Vulnerable)
                        || said
                            .iter()
                            .any(|(_, run, _)| matches!(run, Quantum::Vulnerable)),
                    "{place}: vulnerable is said by no run"
                );
                for (rule, severity) in &findings {
                    assert!(
                        said.iter()
                            .any(|(_, _, found)| found.iter().any(|(other, more)| {
                                (other == rule || (quantum_rule(rule) && quantum_rule(other)))
                                    && more >= severity
                            })),
                        "{place}: {rule} {severity:?} is said by no run, {findings:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn nothing_is_said_about_a_name_that_no_run_of_its_neighbours_says() {
        use crate::assess::fips::{self, Approval};
        use crate::model::Severity;
        // A name that is not read as a whole and runs of neighbours of it
        // that are read alone. Names that real software writes first (TLS,
        // OpenSSL, Kerberos, IKE, DNSSEC, Java), then made-up ones.
        let rows: &[(&str, &[&str])] = &[
            // (`TLS_RSA_WITH_AES_128_CCM` and `SRP-RSA-AES-128-CBC-SHA` are
            // suites that the suite reader reads: they are judged by their
            // parts. The same words in a name it does not read stand here.)
            ("SSL_RSA_FIPS_WITH_AES_128_CCM", &["RSA", "AES_128_CCM"]),
            ("srp-rsa-aes-128-cbc-sha", &["RSA", "AES-128-CBC"]),
            ("X9.42 DH FOO", &["DH"]),
            ("des3-cbc-md5-foo", &["des3-cbc-md5"]),
            ("DES-EDE3-CFB1-FOO", &["DES-EDE3-CFB1"]),
            ("DES-EDE3-CFB8-FOO", &["DES-EDE3-CFB8"]),
            ("rsa_pkcs1_sha256_unlisted", &["rsa_pkcs1_sha256"]),
            // (The suites `ECDHE-RSA-AES256-GCM-SHA384`, `DHE-DSS-AES128-SHA`
            // and `TLS_RSA_WITH_RC4_128_MD5` are read: their words stand
            // here in names that the suite reader does not read.)
            (
                "ecdhe-rsa-aes256-gcm-sha384",
                &["ECDHE", "RSA", "AES256-GCM", "SHA384"],
            ),
            ("dhe-dss-aes128-sha", &["DHE", "DSS", "AES128"]),
            ("SSL_RSA_FIPS_WITH_RC4_128_MD5", &["RSA", "RC4_128", "MD5"]),
            ("PRF_HMAC_MD5_FOO", &["HMAC_MD5"]),
            ("DSA-NSEC4-SHA1", &["DSA", "SHA1"]),
            ("x509-ssh-rsa", &["ssh-rsa"]),
            ("x509-ssh-dss", &["ssh-dss"]),
            // A word with no place between two words: each is read alone.
            ("RSA-CBC-MD5", &["RSA", "MD5"]),
            ("DSA-CBC-SHA1", &["DSA", "SHA1"]),
            ("RSA-FOO-512", &["RSA"]),
            ("AES-FOO-128-ECB", &["AES"]),
            // A number right at its family, a curve, a post-quantum word
            // beside a classical one: as before.
            ("0-RSA-512", &["RSA-512"]),
            ("0-DSA-1024", &["DSA-1024"]),
            ("512DH1", &["512DH"]),
            ("0DH512", &["DH512"]),
            ("X9_42_DH", &["DH"]),
            ("AES-128-RSA", &["AES-128", "RSA"]),
            ("P-192-DES", &["P-192", "DES"]),
            ("MD2-P192-ECDH", &["MD2", "P192-ECDH"]),
            ("P-192-DH", &["P-192", "DH"]),
            ("Ed25519-DH", &["Ed25519", "DH"]),
            ("FOO-SPHINCS+", &["SPHINCS+"]),
            ("RSA-1024-SPHINCS+", &["RSA-1024", "SPHINCS+"]),
            ("FOO-RSA-1024", &["RSA-1024"]),
            ("DH-LMS", &["DH", "LMS"]),
            ("EC-LMS", &["EC", "LMS"]),
            ("SPHINCS+-secp112r1", &["SPHINCS+", "secp112r1"]),
            ("ML-KEM-768-MD5", &["ML-KEM-768", "MD5"]),
            ("X25519-RC4", &["X25519", "RC4"]),
            ("ECDH-P-256-MD5", &["ECDH-P-256", "MD5"]),
            ("RSA-OAEP-224", &["RSA-OAEP"]),
            ("SPHINCS+-FOO", &["SPHINCS+"]),
            ("RSA-PSS-512-FOO", &["RSA-PSS-512"]),
            // Hostile: other separators, packed, a number behind a dot
            // between two digits, a long name.
            ("X9.42-DHX-DH", &["DH"]),
            ("x9.42dh", &["DH"]),
            ("RSA_CBC_MD5", &["RSA", "MD5"]),
            ("rsa.cbc.md5", &["RSA", "MD5"]),
            ("RSA CBC MD5", &["RSA", "MD5"]),
            ("RSA\tCBC\tMD5", &["RSA", "MD5"]),
            ("RSACBCMD5", &["RSA", "MD5"]),
            ("DES-EDE3-CBC-FOO", &["DES-EDE3-CBC"]),
            ("FOO-BAR-BAZ-QUX-ZAP-ZIP-RSA-CBC-MD5-QAZ", &["RSA", "MD5"]),
        ];
        let rows: Vec<(String, Vec<String>)> = rows
            .iter()
            .map(|(name, runs)| {
                (
                    (*name).to_string(),
                    runs.iter().map(|run| (*run).to_string()).collect(),
                )
            })
            .collect();
        said_by_its_runs(&rows);
        // What a reading across a word would say is never said: a size taken
        // from another algorithm or from a dotted number, single DES in a
        // name of triple DES, key agreement in a name of a signature.
        let never: &[(&str, &str)] = &[
            ("TLS_RSA_WITH_AES_128_CCM", "weak/key-size"),
            ("SRP-RSA-AES-128-CBC-SHA", "weak/key-size"),
            ("X9.42 DH", "weak/key-size"),
            ("X9.42-DH", "weak/key-size"),
            ("x9.42dh", "weak/key-size"),
            ("TLS_RSA_WITH_RC4_128_MD5", "weak/key-size"),
            ("RSA-FOO-512", "weak/key-size"),
            ("des3-cbc-md5", "weak/des"),
            ("DES-EDE3-CFB1", "weak/des"),
            ("DES-EDE3-CFB8", "weak/des"),
            (
                "rsa_pkcs1_sha256_legacy",
                "quantum/harvest-now-decrypt-later",
            ),
            ("rsa_pkcs1_sha256_legacy", "review/not-identified"),
            ("AES-FOO-128-ECB", "weak/ecb"),
        ];
        let want: &[(&str, &str, Severity)] = &[
            (
                "rsa_pkcs1_sha256_legacy",
                "quantum/signature",
                Severity::Medium,
            ),
            ("RSA-CBC-MD5", "weak/broken-hash", Severity::High),
            ("RSA-CBC-MD5", "quantum/public-key", Severity::Medium),
            ("des3-cbc-md5", "weak/triple-des", Severity::High),
            ("des3-cbc-md5", "weak/broken-hash", Severity::High),
            ("DES-EDE3-CFB1", "weak/triple-des", Severity::High),
        ];
        let names: Vec<&str> = never
            .iter()
            .map(|(name, _)| *name)
            .chain(want.iter().map(|(name, _, _)| *name))
            .collect();
        for managed in [false, true] {
            let document = assessed(entries(&names, managed));
            let findings = |at: usize| -> Vec<(&str, Severity)> {
                let asset = format!("n{at}");
                document
                    .inventory
                    .findings
                    .iter()
                    .filter(|f| f.asset == asset)
                    .map(|f| (f.rule, f.severity))
                    .collect()
            };
            for (at, (name, rule)) in never.iter().enumerate() {
                let found = findings(at);
                assert!(
                    !found.iter().any(|(other, _)| other == rule),
                    "{name} {managed}: {found:?}"
                );
            }
            for (i, (name, rule, severity)) in want.iter().enumerate() {
                let at = never.len() + i;
                let found = findings(at);
                // Said once, at its severity, and nothing critical.
                assert!(
                    found.contains(&(*rule, *severity)),
                    "{name} {managed}: {found:?}"
                );
                assert!(
                    !found.iter().any(|(_, more)| *more == Severity::Critical),
                    "{name} {managed}: {found:?}"
                );
                if name.starts_with("MD5and") || name.starts_with("RSA-CBC") {
                    let asset = format!("n{at}");
                    let entry = document.inventory.get(&asset).unwrap();
                    let status = fips::status(entry.spec().unwrap(), entry.basis).approval;
                    assert_eq!(status, Approval::NotApproved, "{name} {managed}");
                }
            }
        }
    }

    #[test]
    fn a_field_beside_a_name_that_is_not_read_never_stands_in_for_it() {
        use crate::assess::classify::{quantum, Quantum};
        use crate::assess::fips::{self, Approval};
        use crate::model::Severity;
        // A name that is not read as a whole, the fields and the identifier
        // beside it, the version of CycloneDX, whether the document is this
        // tool's own, and names this tool reads that say what the runs of
        // the name say with what the fields state for them. The entry is not
        // identified and says so, and it is never milder than each such
        // name: not in its status, its class or a finding of low or more.
        type Row<'a> = (
            &'a str,
            Value,
            Option<&'a str>,
            &'a str,
            bool,
            &'a [&'a str],
        );
        let rsa = Some("1.2.840.113549.1.1.1");
        let rows: Vec<Row> = vec![
            ("RSA-MD5-CBC", json!({}), rsa, "1.6", false, &["RSA-MD5"]),
            ("RSAMD5CBC", json!({}), rsa, "1.6", false, &["RSA-MD5"]),
            ("RSA-MD5-SHA1", json!({}), rsa, "1.6", false, &["RSA-MD5"]),
            ("RSA-512-256", json!({}), rsa, "1.6", false, &["RSA-512"]),
            (
                "DH-MD5",
                json!({ "parameterSetIdentifier": "512" }),
                None,
                "1.6",
                false,
                &["DH-512", "MD5"],
            ),
            (
                "DHMD5",
                json!({ "parameterSetIdentifier": "16" }),
                None,
                "1.6",
                false,
                &["DH-16", "MD5"],
            ),
            (
                "DH-MD5",
                json!({ "parameterSetIdentifier": "1024" }),
                None,
                "1.6",
                true,
                &["DH-1024", "MD5"],
            ),
            (
                "DSA-CBC",
                json!({ "parameterSetIdentifier": "512" }),
                None,
                "1.6",
                false,
                &["DSA-512"],
            ),
            (
                "DSA-CBC",
                json!({ "parameterSetIdentifier": "1024" }),
                None,
                "1.7",
                true,
                &["DSA-1024"],
            ),
            (
                "RSA-OAEP-224",
                json!({ "parameterSetIdentifier": "512" }),
                None,
                "1.6",
                false,
                &["RSA-512-OAEP"],
            ),
            (
                "RSA-1024-FOO",
                json!({ "algorithmFamily": "RSASSA-PKCS1" }),
                None,
                "1.7",
                true,
                &["RSA-1024"],
            ),
            (
                "ML-DSA-65-FOO",
                json!({ "algorithmFamily": "ML-DSA" }),
                None,
                "1.7",
                true,
                &["ML-DSA-65"],
            ),
            // Hostile: white space around a value, an identifier that says
            // more than the run, a curve in the field of either version.
            (
                "RSA-MD5-CBC",
                json!({}),
                Some(" 1.2.840.113549.1.1.1 "),
                "1.7",
                true,
                &["RSA-MD5"],
            ),
            (
                "DH-MD5",
                json!({ "parameterSetIdentifier": " 512 " }),
                None,
                "1.7",
                false,
                &["DH-512", "MD5"],
            ),
            (
                "RSA-FOO",
                json!({}),
                Some("1.2.840.113549.1.1.4"),
                "1.6",
                false,
                &["RSA-MD5"],
            ),
            (
                "ECDSA-FOO",
                json!({ "curve": "P-192" }),
                None,
                "1.6",
                false,
                &["ECDSA-P-192"],
            ),
            (
                "ECDSA-FOO",
                json!({ "ellipticCurve": "P-192" }),
                None,
                "1.7",
                true,
                &["ECDSA-P-192"],
            ),
        ];
        let status_rank = |approval: Approval| match approval {
            Approval::Approved => 0,
            Approval::Conditional => 1,
            Approval::NotDetermined => 2,
            Approval::LegacyUseOnly => 3,
            Approval::NotApproved => 4,
        };
        let class_rank = |class: Quantum| match class {
            Quantum::Vulnerable => 3,
            Quantum::Unknown => 2,
            Quantum::Reduced => 1,
            _ => 0,
        };
        for (name, fields, oid, version, managed, parts) in &rows {
            let mut document_rows: Vec<(&str, Value, Option<&str>)> =
                vec![(*name, fields.clone(), *oid)];
            document_rows.extend(parts.iter().map(|part| (*part, json!({}), None)));
            let document = assessed(entries_with(&document_rows, *managed, version));
            let verdict = |at: usize| {
                let asset = format!("n{at}");
                let found = document.inventory.get(&asset).unwrap();
                let spec = found.spec().unwrap();
                let findings: Vec<(&str, Severity)> = document
                    .inventory
                    .findings
                    .iter()
                    .filter(|f| f.asset == asset)
                    .map(|f| (f.rule, f.severity))
                    .collect();
                (
                    spec.family,
                    fips::status(spec, found.basis).approval,
                    quantum(spec),
                    findings,
                )
            };
            let (family, status, class, findings) = verdict(0);
            let place = format!("{name:?} beside {fields} {oid:?}, {version}, own {managed}");
            assert_eq!(family, Family::Unknown, "{place}: identified by a field");
            assert!(
                findings
                    .iter()
                    .any(|(rule, _)| *rule == "review/not-identified"),
                "{place}: {findings:?}"
            );
            assert!(
                !matches!(status, Approval::Approved | Approval::Conditional),
                "{place}: {status:?}"
            );
            assert!(
                matches!(class, Quantum::Vulnerable | Quantum::Unknown),
                "{place}: {class:?}"
            );
            assert!(
                !findings
                    .iter()
                    .any(|(rule, _)| *rule == "quantum/post-quantum"),
                "{place}"
            );
            // A quantum finding of a name is kept by one of at least its
            // severity: a field may state the use of the key.
            let quantum_rule = |rule: &str| rule.starts_with("quantum/");
            for at in 1..=parts.len() {
                let (_, part_status, part_class, part_findings) = verdict(at);
                let part = parts[at - 1];
                assert!(
                    status_rank(status) >= status_rank(part_status),
                    "{place}: {status:?} beside {part}"
                );
                assert!(
                    class_rank(class) >= class_rank(part_class),
                    "{place}: {class:?} beside {part}"
                );
                for (rule, severity) in part_findings.iter().filter(|(_, at)| *at > Severity::Info)
                {
                    assert!(
                        findings.iter().any(|(other, more)| {
                            (other == rule || (quantum_rule(rule) && quantum_rule(other)))
                                && more >= severity
                        }),
                        "{place}: {rule} {severity:?} of {part} lost, {findings:?}"
                    );
                }
            }
            // The family of the registry states the use of the key; a family
            // that agrees with one word never makes the name approved.
            if *name == "RSA-1024-FOO" {
                assert_eq!(status, Approval::LegacyUseOnly, "{place}");
                assert!(
                    findings.contains(&("quantum/signature", Severity::Medium)),
                    "{place}: {findings:?}"
                );
                assert!(
                    findings.contains(&("weak/key-size", Severity::High)),
                    "{place}: {findings:?}"
                );
            }
            if *name == "ML-DSA-65-FOO" {
                assert_eq!(
                    (status, class),
                    (Approval::NotDetermined, Quantum::Unknown),
                    "{place}"
                );
            }
        }
    }

    #[test]
    fn the_reading_of_a_field_that_contradicts_the_name_keeps_its_weak_findings() {
        use crate::assess::classify::{quantum, Quantum};
        use crate::assess::fips::{self, Approval};
        use crate::model::Severity;
        // A name, the fields and the identifier beside it, the version, this
        // tool's own document; the status, the findings that must be there
        // (each with its severity), the quantum findings (only these), and
        // whether the class is "vulnerable". The quantum finding is that of
        // the reading the entry is identified by; the weaknesses and the
        // status of the field's own reading are added to it.
        type Row<'a> = (
            &'a str,
            Value,
            Option<&'a str>,
            &'a str,
            bool,
            Approval,
            &'a [(&'a str, Severity)],
            &'a [&'a str],
            bool,
        );
        let md5 = Some("1.2.840.113549.2.5");
        let curve_and_sha1: &[(&str, Severity)] = &[
            ("weak/broken-hash", Severity::High),
            ("weak/curve", Severity::High),
            ("weak/sha1-signature", Severity::High),
        ];
        let signature: &[&str] = &["quantum/signature"];
        let rows: Vec<Row> = vec![
            (
                "ECDSA-secp112r1-SHA-1",
                json!({}),
                md5,
                "1.6",
                false,
                Approval::NotApproved,
                curve_and_sha1,
                signature,
                true,
            ),
            (
                "ECDSA-secp112r1-SHA-1",
                json!({}),
                md5,
                "1.7",
                true,
                Approval::NotApproved,
                curve_and_sha1,
                signature,
                true,
            ),
            // Hostile: white space around the identifier; a family of the
            // registry that names a broken hash beside a cipher; the
            // identifier of an RSA key beside a hash, whose class is never
            // taken.
            (
                "ECDSA-secp112r1-SHA-1",
                json!({}),
                Some(" 1.2.840.113549.2.5 "),
                "1.6",
                true,
                Approval::NotApproved,
                curve_and_sha1,
                signature,
                true,
            ),
            (
                "AES-256-GCM",
                json!({ "algorithmFamily": "MD5" }),
                None,
                "1.7",
                false,
                Approval::NotApproved,
                &[("weak/broken-hash", Severity::High)],
                &[],
                false,
            ),
            (
                "SHA-256",
                json!({}),
                Some("1.2.840.113549.1.1.1"),
                "1.6",
                false,
                Approval::NotDetermined,
                &[],
                &[],
                false,
            ),
            // A curve that no table holds beside a name that is read: what
            // the name gives stays (this tool's own document).
            (
                "ECDSA-SHA-1",
                json!({ "parameterSetIdentifier": "secp224r3" }),
                None,
                "1.6",
                true,
                Approval::LegacyUseOnly,
                &[("weak/sha1-signature", Severity::High)],
                signature,
                true,
            ),
        ];
        for (name, fields, oid, version, managed, status, want, quantum_rules, vulnerable) in &rows
        {
            let document = assessed(entries_with(
                &[(*name, fields.clone(), *oid)],
                *managed,
                version,
            ));
            let found = document.inventory.get("n0").unwrap();
            let spec = found.spec().unwrap();
            let findings: Vec<(&str, Severity)> = document
                .inventory
                .findings
                .iter()
                .filter(|f| f.asset == "n0")
                .map(|f| (f.rule, f.severity))
                .collect();
            let place = format!("{name:?} beside {fields} {oid:?}, {version}, own {managed}");
            assert_eq!(fips::status(spec, found.basis).approval, *status, "{place}");
            for wanted in *want {
                assert!(
                    findings.contains(wanted),
                    "{place}: {wanted:?} lost, {findings:?}"
                );
            }
            let quantum_found: Vec<&str> = findings
                .iter()
                .filter(|(rule, _)| rule.starts_with("quantum/"))
                .map(|(rule, _)| *rule)
                .collect();
            assert_eq!(quantum_found, *quantum_rules, "{place}");
            assert_eq!(
                matches!(quantum(spec), Quantum::Vulnerable),
                *vulnerable,
                "{place}"
            );
            assert!(
                findings
                    .iter()
                    .any(|(rule, _)| *rule == "review/not-identified"),
                "{place}: {findings:?}"
            );
        }
    }

    /// The bits a key-size finding names: the number before "-bit" in its
    /// text ("FFDH-512 has a 512-bit modulus").
    fn bits_named(message: &str) -> Option<u32> {
        let before = message.get(..message.find("-bit")?)?;
        let digits = before.bytes().rev().take_while(u8::is_ascii_digit).count();
        before.get(before.len() - digits..)?.parse().ok()
    }

    #[test]
    fn a_key_size_finding_is_given_only_where_the_name_writes_the_size_at_its_family() {
        use crate::assess::fips::{self, Approval};
        use crate::model::Severity;
        // Each name and the bits of its key-size findings, in order.
        let rows: &[(&str, &[u32])] = &[
            // X9.42 is the name of a standard: no size, and what DH gives.
            ("X9_42_DH", &[]),
            ("x9-42-dh", &[]),
            ("CKK_X9_42_DH", &[]),
            ("CKM_X9_42_DH_DERIVE", &[]),
            ("CKM_X9_42_DH_KEY_PAIR_GEN", &[]),
            ("CKM_X9_42_DH_HYBRID_DERIVE", &[]),
            ("CKM_X9_42_DH_PARAMETER_GEN", &[]),
            ("X9.42 DH", &[]),
            // The number is the key of another algorithm.
            ("AES-128-RSA", &[]),
            ("ML-KEM-768-ElGamal", &[]),
            // A number right at its family, and one below 16 that is none.
            ("0-RSA-512", &[512]),
            ("512DH1", &[512]),
            ("0DH512", &[512]),
            ("1DH512", &[512]),
            // As before.
            ("RSA-512-FOO", &[512]),
            ("FOO-RSA-512", &[512]),
            ("512-RSA", &[512]),
            ("512DH", &[512]),
            ("DH512", &[512]),
            ("RSA-PSS-512-FOO", &[512]),
            ("TLS_RSA_WITH_AES_128_CCM", &[]),
            // Hostile: other separators and letter case, a number below 16
            // before a size, a number in the middle.
            ("x9_42_dh", &[]),
            ("X9 42 DH", &[]),
            ("aes_128_rsa", &[]),
            ("RSA-7-1024", &[]),
            ("7-DH", &[]),
            ("FOO-512-RSA", &[]),
            ("DH", &[]),
        ];
        let names: Vec<&str> = rows.iter().map(|(name, _)| *name).collect();
        let dh = rows.len() - 1;
        for managed in [false, true] {
            let document = assessed(entries(&names, managed));
            let findings = |at: usize| -> Vec<(&str, Severity, String)> {
                let asset = format!("n{at}");
                document
                    .inventory
                    .findings
                    .iter()
                    .filter(|f| f.asset == asset)
                    .map(|f| (f.rule, f.severity, f.message.clone()))
                    .collect()
            };
            let status = |at: usize| -> Approval {
                let entry = document.inventory.get(&format!("n{at}")).unwrap();
                fips::status(entry.spec().unwrap(), entry.basis).approval
            };
            let not_review = |at: usize| -> Vec<(&str, Severity)> {
                findings(at)
                    .into_iter()
                    .filter(|(rule, _, _)| !rule.starts_with("review/"))
                    .map(|(rule, severity, _)| (rule, severity))
                    .collect()
            };
            for (at, (name, want)) in rows.iter().enumerate() {
                let found = findings(at);
                let sizes: Vec<u32> = found
                    .iter()
                    .filter(|(rule, _, _)| *rule == "weak/key-size")
                    .map(|(_, _, message)| {
                        bits_named(message).unwrap_or_else(|| panic!("{name}: {message}"))
                    })
                    .collect();
                assert_eq!(sizes, *want, "{name} {managed}: {found:?}");
                // What DH gives: its findings, and its status where an
                // official list holds the name (PKCS #11, OpenSSL). In a
                // name that is not read as a whole, no status better or
                // stricter than "not determined".
                if name.to_ascii_uppercase().contains("X9") {
                    let listed = names::parse(name).is_some();
                    let want = if listed {
                        status(dh)
                    } else {
                        Approval::NotDetermined
                    };
                    assert_eq!(not_review(at), not_review(dh), "{name} {managed}");
                    assert_eq!(status(at), want, "{name} {managed}");
                    assert!(listed || !name.starts_with("CK"), "{name}");
                }
            }
        }
    }

    #[test]
    fn a_name_of_triple_des_gets_what_triple_des_gets_and_never_single_des() {
        use crate::assess::fips::{self, Approval};
        use crate::model::Severity;
        // Triple DES with two keys or three (PKCS #11, SSL 2, OpenSSL, the
        // marks alone), and single DES. Hostile: letter case, separators.
        let triple = [
            "CKK_DES2",
            "CKM_DES2_KEY_GEN",
            "CKM_PBE_SHA1_DES2_EDE_CBC",
            "SSL2_DES_192_EDE3_CBC_WITH_MD5",
            "SSL_CK_DES_192_EDE3_CBC_WITH_MD5",
            "SSL_CK_DES_192_EDE3_CBC_WITH_SHA",
            "PBE-SHA1-2DES",
            "3DES",
            "DES-EDE3-CBC",
            "des3-cbc-sha1",
            "DES-168",
            "DES-112",
            "des_ede2_cbc",
            "ckk_des2",
        ];
        let single = [
            "DES",
            "DES-CBC",
            "ENCR_DES",
            "des-cbc-md5",
            "CKM_DES_CBC",
            "CKM_PBE_MD2_DES_CBC",
            "TLS_DES_64_CBC_WITH_MD5",
        ];
        let names: Vec<&str> = triple.iter().chain(single.iter()).copied().collect();
        for managed in [false, true] {
            let document = assessed(entries(&names, managed));
            let rules = |at: usize| -> Vec<(&str, Severity)> {
                let asset = format!("n{at}");
                document
                    .inventory
                    .findings
                    .iter()
                    .filter(|f| f.asset == asset)
                    .map(|f| (f.rule, f.severity))
                    .collect()
            };
            let status = |at: usize| -> Approval {
                let entry = document.inventory.get(&format!("n{at}")).unwrap();
                fips::status(entry.spec().unwrap(), entry.basis).approval
            };
            // What this tool says of triple DES itself (`3DES`).
            let of_triple = status(7);
            for (at, name) in names.iter().enumerate() {
                let found = rules(at);
                let place = format!("{name} {managed}: {found:?}");
                if at < triple.len() {
                    assert!(
                        !found.iter().any(|(rule, _)| *rule == "weak/des"),
                        "{place}"
                    );
                    assert!(
                        found.contains(&("weak/triple-des", Severity::High)),
                        "{place}"
                    );
                    // Never a better status than triple DES gets.
                    assert!(
                        status(at) == of_triple || status(at) == Approval::NotApproved,
                        "{place}: {:?} beside {of_triple:?}",
                        status(at)
                    );
                } else {
                    assert!(found.contains(&("weak/des", Severity::Critical)), "{place}");
                    assert!(
                        !found.iter().any(|(rule, _)| *rule == "weak/triple-des"),
                        "{place}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_mark_of_triple_des_anywhere_in_a_name_rules_single_des_out() {
        use crate::assess::fips::{self, Approval};
        use crate::model::Severity;
        // A mark of triple DES away from the word DES (NSS, PKCS #12, and
        // hostile spellings), names that are not read, and single DES.
        let triple = [
            "TRIPLE_DES",
            "TRIPLE_DES_3KEY",
            "SEC_OID_PKCS12_PBE_WITH_SHA1_AND_TRIPLE_DES_CBC",
            "SEC_OID_PKCS12_V2_PBE_WITH_SHA1_AND_3KEY_TRIPLE_DES_CBC",
            "SEC_OID_PKCS12_V2_PBE_WITH_SHA1_AND_2KEY_TRIPLE_DES_CBC",
            "PBE_SHA1_DES3",
            "triple_des",
            "DES_THREE_KEY",
            "des-two-key",
            "DES 2KEY",
            "DES_CBC_3KEYS",
            "FOO_3_DES_CBC",
        ];
        let unread = [
            "pbeWithSHAAnd3-KeyTripleDES-CBC",
            "pbeWithSHAAnd2-KeyTripleDES-CBC",
        ];
        let single = [
            "DES",
            "DES-CBC",
            "ENCR_DES",
            "CKM_DES_CBC",
            "des-cbc-md5",
            "TLS_RSA_WITH_DES_CBC_SHA",
            "DES_KEY",
            "DES_CBC_4_KEY",
            "3DES",
            "DES-EDE3-CBC",
        ];
        let names: Vec<&str> = triple
            .iter()
            .chain(unread.iter())
            .chain(single.iter())
            .copied()
            .collect();
        let of_3des = triple.len() + unread.len() + single.len() - 2;
        for managed in [false, true] {
            let document = assessed(entries(&names, managed));
            let rules = |at: usize| -> Vec<(&str, Severity)> {
                let asset = format!("n{at}");
                document
                    .inventory
                    .findings
                    .iter()
                    .filter(|f| f.asset == asset)
                    .map(|f| (f.rule, f.severity))
                    .collect()
            };
            let status = |at: usize| -> Approval {
                let entry = document.inventory.get(&format!("n{at}")).unwrap();
                fips::status(entry.spec().unwrap(), entry.basis).approval
            };
            for (at, name) in names.iter().enumerate() {
                let found = rules(at);
                let place = format!("{name} {managed}: {found:?}");
                let des = found.iter().any(|(rule, _)| *rule == "weak/des");
                let triple_des = found.contains(&("weak/triple-des", Severity::High));
                if at < triple.len() || at >= of_3des {
                    assert!(!des, "{place}");
                    assert!(triple_des, "{place}");
                    // Never a better status than triple DES gets.
                    assert!(
                        status(at) == status(of_3des) || status(at) == Approval::NotApproved,
                        "{place}: {:?} beside {:?}",
                        status(at),
                        status(of_3des)
                    );
                } else if at < triple.len() + unread.len() {
                    assert!(!des, "{place}");
                } else {
                    assert!(found.contains(&("weak/des", Severity::Critical)), "{place}");
                    assert!(!triple_des, "{place}");
                }
            }
        }
    }

    #[test]
    fn a_number_below_128_at_a_public_key_family_gives_no_key_size_in_any_text() {
        use crate::assess::fips::{self, Approval};
        use crate::model::Severity;
        // Each name, what it is beside (the family alone, or the group of IKE
        // that the whole name is the number of), and its number: a group
        // number, a version or a count, never a modulus. Hostile: other
        // separators, letter case, the number before the family, the last
        // number below 128. In `DH-2-1024` the 1024 does not stand at DH.
        let rows: &[(&str, &str, &[u32])] = &[
            ("dh19", "ECDH-P-256", &[19]),
            ("DH19", "ECDH-P-256", &[19]),
            ("DH 19", "ECDH-P-256", &[19]),
            ("DH-19", "ECDH-P-256", &[19]),
            ("DH_19", "ECDH-P-256", &[19]),
            ("DHE19", "ECDHE-P-256", &[19]),
            ("dh16", "FFDH-modp4096", &[16]),
            ("dh31", "X25519", &[31]),
            ("FFDH-19", "DH", &[19]),
            ("ffdhe19", "FFDHE", &[19]),
            ("RSA-7", "RSA", &[7]),
            ("RSA-3-PSS", "RSA", &[3]),
            ("DSA-19", "DSA", &[19]),
            ("ElGamal-64", "ElGamal", &[64]),
            ("RSA-127", "RSA", &[127]),
            ("127-RSA", "RSA", &[127]),
            ("DH-2-1024", "DH", &[2, 1024]),
        ];
        // Names with more parts: no size at the family either.
        let more: &[(&str, &[u32])] = &[
            ("ECP256 (DH19)", &[19]),
            ("aes256-sha2_512;dh19", &[19]),
            ("RSA-7-SHA-256", &[7]),
        ];
        let alone = [
            "DH",
            "DHE",
            "FFDHE",
            "RSA",
            "DSA",
            "ElGamal",
            "X25519",
            "DH-4096",
            "FFDH-modp4096",
            "ECDH-P-256",
            "ECDHE-P-256",
        ];
        let names: Vec<&str> = rows
            .iter()
            .map(|(name, _, _)| *name)
            .chain(more.iter().map(|(name, _)| *name))
            .chain(alone)
            .collect();
        let of_alone = |family: &str| {
            rows.len() + more.len() + alone.iter().position(|have| *have == family).unwrap()
        };
        for managed in [false, true] {
            let document = assessed(entries(&names, managed));
            let findings = |at: usize| -> Vec<(&str, Severity, String)> {
                let asset = format!("n{at}");
                document
                    .inventory
                    .findings
                    .iter()
                    .filter(|f| f.asset == asset)
                    .map(|f| (f.rule, f.severity, f.message.clone()))
                    .collect()
            };
            let status = |at: usize| -> Approval {
                let entry = document.inventory.get(&format!("n{at}")).unwrap();
                fips::status(entry.spec().unwrap(), entry.basis).approval
            };
            let not_review = |at: usize| -> Vec<(&str, Severity)> {
                findings(at)
                    .into_iter()
                    .filter(|(rule, _, _)| !rule.starts_with("review/"))
                    .map(|(rule, severity, _)| (rule, severity))
                    .collect()
            };
            let numbered: Vec<(usize, &str, &[u32])> = rows
                .iter()
                .enumerate()
                .map(|(at, (name, _, numbers))| (at, *name, *numbers))
                .chain(
                    more.iter()
                        .enumerate()
                        .map(|(at, (name, numbers))| (rows.len() + at, *name, *numbers)),
                )
                .collect();
            for (at, name, numbers) in numbered {
                let found = findings(at);
                let place = format!("{name} {managed}: {found:?}");
                assert!(
                    !found.iter().any(|(rule, _, _)| *rule == "weak/key-size"),
                    "{place}"
                );
                // No size in any text: no number of bits, and no number
                // written at a family. A review may quote the name.
                for (rule, _, message) in &found {
                    for n in numbers {
                        assert!(!message.contains(&format!("{n}-bit")), "{place}");
                        if rule.starts_with("review/") {
                            continue;
                        }
                        for family in ["RSA", "FFDH", "FFDHE", "DH", "DSA", "ElGamal"] {
                            let written = format!("{family}-{n}");
                            let after = message
                                .match_indices(&written)
                                .map(|(from, _)| message.get(from + written.len()..))
                                .any(|rest| {
                                    !rest.is_some_and(|rest| rest.starts_with(char::is_numeric))
                                });
                            assert!(!after, "{place}: {written}");
                        }
                    }
                }
            }
            // The size alone does not say which group it is, and what only
            // another tool says is not determined.
            assert_eq!(
                (
                    status(of_alone("DH-4096")),
                    status(of_alone("FFDH-modp4096"))
                ),
                if managed {
                    (Approval::Conditional, Approval::Approved)
                } else {
                    (Approval::NotDetermined, Approval::NotDetermined)
                }
            );
            // What the family gives: its findings, and its status, or "not
            // determined" where its status hangs on a size it does not have.
            for (at, (name, family, _)) in rows.iter().enumerate() {
                let alone_at = of_alone(family);
                let place = format!("{name} {managed}: {:?}", findings(at));
                assert_eq!(not_review(at), not_review(alone_at), "{place}");
                assert!(
                    status(at) == status(alone_at)
                        || (status(alone_at) == Approval::Conditional
                            && status(at) == Approval::NotDetermined),
                    "{place}: {:?} beside {:?}",
                    status(at),
                    status(alone_at)
                );
            }
        }
        // A size from a field: a value below 128 beside RSA, DSA, DH or
        // ElGamal is said as a field that was not read, never taken for a
        // key; from 128 bits up it is taken, as before.
        let field = |name: &str, set: &str| {
            read_algorithm(
                name,
                Some(&json!({ "parameterSetIdentifier": set })),
                None,
                false,
            )
        };
        for (name, set) in [
            ("DH", "19"),
            ("DH", "1"),
            ("DH", "127"),
            ("DHE", "19"),
            ("FFDHE", "19"),
            ("RSA", "7"),
            ("RSA", "64"),
            ("DSA", "64"),
            ("ElGamal", "100"),
            ("DH", " 19 "),
        ] {
            let read = field(name, set);
            assert!(
                read.as_ref()
                    .is_err_and(|why| why.contains("its field parameterSetIdentifier says")),
                "{name} {set}: {read:?}"
            );
        }
        for (name, set, bits) in [
            ("DH", "128", 128),
            ("DH", "1024", 1024),
            ("RSA", "512", 512),
            ("DSA", "2048", 2048),
        ] {
            let read = field(name, set);
            assert_eq!(
                read.as_ref().ok().and_then(|spec| spec.key_bits),
                Some(bits),
                "{name} {set}: {read:?}"
            );
        }
    }

    #[test]
    fn a_name_that_may_combine_a_post_quantum_and_a_classical_algorithm_of_one_kind_is_not_called_vulnerable(
    ) {
        use crate::assess::classify::{quantum, Quantum};
        use crate::assess::fips::{self, Approval};
        use crate::model::Severity;
        // Names that are not read as a whole, in which a post-quantum word
        // stands beside a classical public-key word of the same kind: a
        // signature beside a signature or a family of unstated use, a key
        // encapsulation beside key agreement or such a family. Names of the
        // oqs provider; hostile: letter case, a word this tool does not know
        // between the two, a key far too small.
        let maybe = [
            "P256-FALCONPADDED512",
            "RSA3072-FALCONPADDED512",
            "P521-FALCONPADDED1024",
            "P256-SPHINCSSHA2128FSIMPLE",
            "RSA3072-SPHINCSSHA2128SSIMPLE",
            "EC-LMS",
            "RSA-XMSS",
            "RSA-2048-AES-128-ML-KEM-768",
            "rsa1024-falconpadded512",
            "ec-lms",
            "X25519-FOO-FRODOKEM",
            "ECDSA-FOO-ML-DSA-65",
        ];
        // Of different kinds: a key agreement beside a signature, a
        // signature beside a key encapsulation. As before.
        let apart: &[(&str, &str)] = &[
            ("DH-LMS", "quantum/harvest-now-decrypt-later"),
            ("ECDH-XMSS", "quantum/harvest-now-decrypt-later"),
            ("ECDH-FOO-ML-DSA-65", "quantum/harvest-now-decrypt-later"),
            ("ECDSA-FOO-ML-KEM-768", "quantum/signature"),
        ];
        // Read as a whole: as before.
        let whole = [
            "X25519MLKEM768",
            "p256_mlkem768",
            "RSA-ML-KEM-768",
            "ECDSA-ML-DSA-65",
        ];
        let names: Vec<&str> = maybe
            .iter()
            .copied()
            .chain(apart.iter().map(|(name, _)| *name))
            .chain(whole)
            .collect();
        for managed in [false, true] {
            let document = assessed(entries(&names, managed));
            let findings = |at: usize| -> Vec<(&str, Severity, String)> {
                let asset = format!("n{at}");
                document
                    .inventory
                    .findings
                    .iter()
                    .filter(|f| f.asset == asset)
                    .map(|f| (f.rule, f.severity, f.message.clone()))
                    .collect()
            };
            let class = |at: usize| -> Quantum {
                quantum(
                    document
                        .inventory
                        .get(&format!("n{at}"))
                        .unwrap()
                        .spec()
                        .unwrap(),
                )
            };
            let status = |at: usize| -> Approval {
                let entry = document.inventory.get(&format!("n{at}")).unwrap();
                fips::status(entry.spec().unwrap(), entry.basis).approval
            };
            for (at, name) in maybe.iter().enumerate() {
                let found = findings(at);
                let place = format!("{name} {managed}: {found:?}");
                assert_eq!(class(at), Quantum::Unknown, "{place}");
                // No quantum finding: neither of the classical word nor the
                // line of a post-quantum algorithm.
                assert!(
                    !found
                        .iter()
                        .any(|(rule, _, _)| rule.starts_with("quantum/")),
                    "{place}"
                );
                assert!(
                    found
                        .iter()
                        .any(|(rule, _, message)| *rule == "review/not-identified"
                            && message
                                .contains("may combine a post-quantum and a classical algorithm")),
                    "{place}"
                );
                assert_ne!(status(at), Approval::Approved, "{place}");
            }
            // What is weak in a part stays.
            let small = maybe
                .iter()
                .position(|name| *name == "rsa1024-falconpadded512")
                .unwrap();
            assert!(
                findings(small)
                    .iter()
                    .any(|(rule, severity, _)| *rule == "weak/key-size"
                        && *severity == Severity::High),
                "{managed}: {:?}",
                findings(small)
            );
            for (offset, (name, rule)) in apart.iter().enumerate() {
                let at = maybe.len() + offset;
                let found = findings(at);
                let place = format!("{name} {managed}: {found:?}");
                assert_eq!(class(at), Quantum::Vulnerable, "{place}");
                assert!(found.iter().any(|(have, _, _)| have == rule), "{place}");
                assert!(
                    !found
                        .iter()
                        .any(|(_, _, message)| message.contains("may combine")),
                    "{place}"
                );
            }
            for (offset, name) in whole.iter().enumerate() {
                let at = maybe.len() + apart.len() + offset;
                assert_eq!(class(at), Quantum::Hybrid, "{name} {managed}");
            }
        }
    }

    #[test]
    fn dsa_inside_a_longer_word_gives_nothing_of_dsa() {
        use crate::assess::fips::{self, Approval};
        use crate::model::Severity;
        // Each name and the name whose findings and status it must give.
        let rows: &[(&str, &str)] = &[
            ("SM2DSA", "SM2"),
            ("sm2dsa", "SM2"),
            ("Sm2Dsa", "SM2"),
            ("SM2DSS", "SM2"),
            ("SM2DSA-SM3", "SM2-SM3"),
        ];
        // DSA standing apart, after a hash or after noise: DSA as before.
        let apart = [
            "SHA256withDSA",
            "NONEwithDSA",
            "dsaWithSHA1",
            "sha1DSA",
            "SM2-DSA",
        ];
        let names: Vec<&str> = rows
            .iter()
            .flat_map(|(name, like)| [*name, *like])
            .chain(apart)
            .collect();
        for managed in [false, true] {
            let document = assessed(entries(&names, managed));
            let findings = |at: usize| -> Vec<(&str, Severity, String)> {
                let asset = format!("n{at}");
                document
                    .inventory
                    .findings
                    .iter()
                    .filter(|f| f.asset == asset)
                    .map(|f| (f.rule, f.severity, f.message.clone()))
                    .collect()
            };
            let rules = |at: usize| -> Vec<(&str, Severity)> {
                findings(at)
                    .into_iter()
                    .map(|(rule, severity, _)| (rule, severity))
                    .collect()
            };
            let status = |at: usize| -> Approval {
                let entry = document.inventory.get(&format!("n{at}")).unwrap();
                fips::status(entry.spec().unwrap(), entry.basis).approval
            };
            for (row, (name, like)) in rows.iter().enumerate() {
                let (at, like_at) = (2 * row, 2 * row + 1);
                let place = format!("{name} {managed}: {:?}", findings(at));
                assert_eq!(rules(at), rules(like_at), "{place} beside {like}");
                assert_eq!(status(at), status(like_at), "{place} beside {like}");
                // Nothing of DSA in any text (a review may quote the name).
                assert!(
                    !findings(at).iter().any(|(rule, _, message)| {
                        !rule.starts_with("review/") && message.contains("DSA")
                    }),
                    "{place}"
                );
            }
            for (offset, name) in apart.iter().enumerate() {
                let at = 2 * rows.len() + offset;
                assert!(
                    rules(at).contains(&("weak/dsa", Severity::High)),
                    "{name} {managed}: {:?}",
                    findings(at)
                );
            }
        }
    }

    #[test]
    fn a_scheme_that_was_only_assumed_is_named_in_no_text_and_the_verdict_stays() {
        use crate::assess::fips::{self, Approval};
        use crate::model::Severity;
        // Each name that is not read as a whole, the same signature in
        // another such name that writes PKCS, and how its text names RSA
        // with its hash. Hostile: letter case, another hash, PKCS #11 written in
        // the name, which is not PKCS #1.
        let rows: &[(&str, &str, &str)] = &[
            ("SHA1withRSA/X9.31", "FOO_SHA1_RSA_PKCS", "RSA-SHA-1"),
            ("SHA256withRSA/X9.31", "FOO_SHA256_RSA_PKCS", "RSA-SHA-256"),
            (
                "RIPEMD160withRSA/X9.31",
                "FOO_RIPEMD160_RSA_PKCS",
                "RSA-RIPEMD-160",
            ),
            ("SHA1withRSA/ISO9796-2", "FOO_SHA1_RSA_PKCS", "RSA-SHA-1"),
            (
                "SHA256withRSA/ISO9796-2",
                "FOO_SHA256_RSA_PKCS",
                "RSA-SHA-256",
            ),
            ("CKM_SHA1_RSA_X9_31", "FOO_SHA1_RSA_PKCS", "RSA-SHA-1"),
            ("sha1withrsa/x9.31", "FOO_SHA1_RSA_PKCS", "RSA-SHA-1"),
            ("MD5withRSA/ISO9796-2", "FOO_MD5_RSA_PKCS", "RSA-MD5"),
            ("SHA256withRSA/PKCS11", "FOO_SHA256_RSA_PKCS", "RSA-SHA-256"),
        ];
        // Read as a whole, or with the word of its scheme: as before.
        let kept: &[(&str, &str)] = &[
            ("SHA256withRSA", "RSA-PKCS1-1.5-SHA-256"),
            ("RSA-PKCS1-1.5-SHA-256", "RSA-PKCS1-1.5-SHA-256"),
            ("CKM_SHA256_RSA_PKCS", "RSA-PKCS1-1.5-SHA-256"),
            ("CKM_SHA256_RSA_PKCS_PSS", "RSA-PSS-SHA-256"),
        ];
        let names: Vec<&str> = rows
            .iter()
            .flat_map(|(name, twin, _)| [*name, *twin])
            .chain(kept.iter().map(|(name, _)| *name))
            .collect();
        for managed in [false, true] {
            let document = assessed(entries(&names, managed));
            let findings = |at: usize| -> Vec<(&str, Severity, String)> {
                let asset = format!("n{at}");
                document
                    .inventory
                    .findings
                    .iter()
                    .filter(|f| f.asset == asset)
                    .map(|f| (f.rule, f.severity, f.message.clone()))
                    .collect()
            };
            let rules = |at: usize| -> Vec<(&str, Severity)> {
                findings(at)
                    .into_iter()
                    .map(|(rule, severity, _)| (rule, severity))
                    .collect()
            };
            let status = |at: usize| -> Approval {
                let entry = document.inventory.get(&format!("n{at}")).unwrap();
                fips::status(entry.spec().unwrap(), entry.basis).approval
            };
            for (row, (name, twin, written)) in rows.iter().enumerate() {
                let (at, twin_at) = (2 * row, 2 * row + 1);
                let place = format!("{name} {managed}: {:?}", findings(at));
                // The findings, their severities and the status of the same
                // signature where its scheme is written.
                assert_eq!(rules(at), rules(twin_at), "{place} beside {twin}");
                assert_eq!(status(at), status(twin_at), "{place} beside {twin}");
                assert!(
                    rules(at).contains(&("quantum/signature", Severity::Medium)),
                    "{place}"
                );
                // No scheme in any text (a review may quote the name), and
                // RSA with its hash.
                assert!(
                    !findings(at).iter().any(|(rule, _, message)| {
                        !rule.starts_with("review/") && message.contains("PKCS1")
                    }),
                    "{place}"
                );
                assert!(
                    findings(at)
                        .iter()
                        .any(|(rule, _, message)| *rule == "quantum/signature"
                            && message.contains(&format!("rest on {written},"))),
                    "{place}"
                );
                assert!(
                    findings(twin_at)
                        .iter()
                        .any(|(_, _, message)| message.contains("RSA-PKCS1-1.5-")),
                    "{twin} {managed}"
                );
            }
            for (offset, (name, written)) in kept.iter().enumerate() {
                let at = 2 * rows.len() + offset;
                assert!(
                    findings(at)
                        .iter()
                        .any(|(rule, _, message)| *rule == "quantum/signature"
                            && message.contains(&format!("rest on {written},"))),
                    "{name} {managed}: {:?}",
                    findings(at)
                );
            }
        }
    }

    #[test]
    fn the_text_of_a_finding_names_no_scheme_that_the_name_does_not_carry() {
        // Each name, the scheme its findings must name, and the quantum
        // finding it gets: PSS signs, OAEP keeps a secret.
        let rows: &[(&str, &str, &str)] = &[
            ("CKM_RSA_PKCS_PSS", "RSA-PSS", "quantum/signature"),
            (
                "CKM_SHA1_RSA_PKCS_PSS",
                "RSA-PSS-SHA-1",
                "quantum/signature",
            ),
            (
                "CKM_SHA256_RSA_PKCS_PSS",
                "RSA-PSS-SHA-256",
                "quantum/signature",
            ),
            (
                "CKM_SHA384_RSA_PKCS_PSS",
                "RSA-PSS-SHA-384",
                "quantum/signature",
            ),
            (
                "CKM_SHA512_RSA_PKCS_PSS",
                "RSA-PSS-SHA-512",
                "quantum/signature",
            ),
            (
                "CKM_SHA3_256_RSA_PKCS_PSS",
                "RSA-PSS-SHA3-256",
                "quantum/signature",
            ),
            (
                "CKM_RSA_PKCS_OAEP",
                "RSA-OAEP",
                "quantum/harvest-now-decrypt-later",
            ),
            (
                "ckm_sha256_rsa_pkcs_pss",
                "RSA-PSS-SHA-256",
                "quantum/signature",
            ),
            (
                "CKM_RSA_PKCS_OAEP_TPM_1_1",
                "RSA-OAEP",
                "quantum/harvest-now-decrypt-later",
            ),
            // As before.
            (
                "CKM_SHA256_RSA_PKCS",
                "RSA-PKCS1-1.5-SHA-256",
                "quantum/signature",
            ),
            ("RSA-PSS-SHA-256", "RSA-PSS-SHA-256", "quantum/signature"),
            ("RSASSA-PSS", "RSA-PSS", "quantum/signature"),
        ];
        let names: Vec<&str> = rows.iter().map(|(name, _, _)| *name).collect();
        for managed in [false, true] {
            let document = assessed(entries(&names, managed));
            for (at, (name, scheme, quantum_rule)) in rows.iter().enumerate() {
                let asset = format!("n{at}");
                let found: Vec<(&str, &str)> = document
                    .inventory
                    .findings
                    .iter()
                    .filter(|f| f.asset == asset)
                    .map(|f| (f.rule, f.message.as_str()))
                    .collect();
                let place = format!("{name} {managed}: {found:?}");
                let says_pss_or_oaep = name.to_ascii_uppercase().contains("PSS")
                    || name.to_ascii_uppercase().contains("OAEP");
                if says_pss_or_oaep {
                    assert!(
                        !found.iter().any(|(_, text)| text.contains("PKCS1-1.5")),
                        "{place}"
                    );
                }
                let quantum: Vec<&(&str, &str)> = found
                    .iter()
                    .filter(|(rule, _)| rule.starts_with("quantum/"))
                    .collect();
                assert_eq!(quantum.len(), 1, "{place}");
                assert_eq!(quantum[0].0, *quantum_rule, "{place}");
                assert!(
                    quantum[0].1.contains(&format!("on {scheme},"))
                        || quantum[0].1.contains(&format!("on {scheme} "))
                        || quantum[0].1.contains(&format!("Uses {scheme},")),
                    "{place}"
                );
            }
            // PSS over SHA-1 is a signature over SHA-1.
            let sha1 = format!("n{}", 1);
            assert!(
                document
                    .inventory
                    .findings
                    .iter()
                    .any(|f| f.asset == sha1 && f.rule == "weak/sha1-signature"),
                "{managed}"
            );
        }
    }

    /// Salsa20 has keys of two usual sizes. The one that another tool states
    /// beside the name is read, and one that it does not have is said.
    #[test]
    fn the_stated_size_of_the_key_of_salsa20_is_read() {
        use crate::assess::classify::{quantum, Quantum};
        let set = |bits: &str| json!({ "parameterSetIdentifier": bits });
        let rows = [
            ("Salsa20", json!({}), None),
            ("Salsa20", set("128"), None),
            ("Salsa20", set("256"), None),
            ("Salsa20", set("512"), None),
        ];
        let document = assessed(entries_with(&rows, false, "1.7"));
        let found: Vec<(Quantum, bool)> = (0..rows.len())
            .map(|at| {
                let asset = format!("n{at}");
                let spec = document.inventory.get(&asset).unwrap().spec().unwrap();
                let findings = &document.inventory.findings;
                (
                    quantum(spec),
                    findings
                        .iter()
                        .any(|f| f.asset == asset && f.rule.starts_with("review/")),
                )
            })
            .collect();
        assert_eq!(
            found,
            [
                (Quantum::Unknown, false),
                (Quantum::Reduced, false),
                (Quantum::Resistant, false),
                (Quantum::Unknown, true),
            ]
        );
    }

    #[test]
    fn a_parameter_set_that_holds_the_hash_or_the_set_of_the_name_agrees_and_another_is_said() {
        use crate::assess::classify::quantum;
        use crate::assess::fips;
        // The name and the value of `parameterSetIdentifier`: the hash the
        // name states, or its set without the family. Hostile: white space,
        // letter case, the hash written with no dash.
        let agree: &[(&str, &str)] = &[
            ("RSA-PSS-SHA-256", "SHA-256"),
            ("RSA-OAEP-SHA-256", "SHA-256"),
            ("RSA-PKCS1-1.5-SHA-256", "SHA-256"),
            ("RSA-PSS-SHA-384", "SHA-384"),
            ("RSA-PSS-SHA-512", "SHA-512"),
            ("RSA-PSS-SHA-512", "sha-512"),
            ("RSA-PKCS1-1.5-SHA-1", "SHA-1"),
            ("RSA-OAEP-SHA-1", "SHA-1"),
            ("SLH-DSA-SHA2-128s", "128s"),
            ("RSA-PSS-SHA-256", " sha256 "),
            ("SLH-DSA-SHAKE-256f", " 256f "),
        ];
        // A hash or a set that differs from the name's is a contradiction.
        let differ: &[(&str, &str)] = &[
            ("RSA-PSS-SHA-256", "SHA-384"),
            ("RSA-PKCS1-1.5-SHA-1", "SHA-256"),
            ("RSA-OAEP-SHA-256", "MD5"),
            ("SLH-DSA-SHA2-128s", "128f"),
            ("SLH-DSA-SHA2-128s", "192s"),
            ("SLH-DSA-SHA2-128s", "SHAKE-128s"),
        ];
        let rows: Vec<(&str, Value, Option<&str>)> = agree
            .iter()
            .chain(differ.iter())
            .flat_map(|(name, set)| {
                [
                    (*name, json!({}), None),
                    (*name, json!({ "parameterSetIdentifier": set }), None),
                ]
            })
            .collect();
        for version in ["1.6", "1.7"] {
            for managed in [false, true] {
                let document = assessed(entries_with(&rows, managed, version));
                let verdict = |at: usize| {
                    let asset = format!("n{at}");
                    let entry = document.inventory.get(&asset).unwrap();
                    let spec = entry.spec().unwrap();
                    let mut findings: Vec<(&str, crate::model::Severity)> = document
                        .inventory
                        .findings
                        .iter()
                        .filter(|f| f.asset == asset)
                        .map(|f| (f.rule, f.severity))
                        .collect();
                    findings.sort();
                    (
                        fips::status(spec, entry.basis).approval,
                        format!("{:?}", quantum(spec)),
                        findings,
                    )
                };
                for (i, (name, set)) in agree.iter().chain(differ.iter()).enumerate() {
                    let (alone, beside) = (verdict(2 * i), verdict(2 * i + 1));
                    let place = format!("{name:?} beside {set:?}, {version}, own {managed}");
                    let review = beside.2.iter().any(|(rule, _)| rule.starts_with("review/"));
                    if i < agree.len() {
                        assert_eq!(beside, alone, "{place}");
                        assert!(!review, "{place}");
                    } else {
                        assert!(review, "{place}: {beside:?}");
                    }
                }
            }
        }
    }

    #[test]
    fn one_finding_is_given_once_for_an_entry_with_the_more_exact_text() {
        use crate::model::Severity;
        // The name, its fields, and for a rule the words its one text must
        // hold: the more exact part, or both parts where neither holds the
        // other.
        let rows: &[(&str, Value, &str, &[&str])] = &[
            (
                "TripleDES (or DES-EDE) with 168-bit",
                json!({}),
                "weak/triple-des",
                &["3DES-168"],
            ),
            ("0-RSA-512", json!({}), "weak/key-size", &["RSA-512"]),
            (
                "DSA-CBC",
                json!({ "parameterSetIdentifier": "512" }),
                "weak/dsa",
                &["DSA-512"],
            ),
            ("0-DSA-1024", json!({}), "weak/dsa", &["DSA-1024"]),
            // Hostile: two hashes that neither holds, both named once.
            (
                "MD5-FOO-MD2",
                json!({}),
                "weak/broken-hash",
                &["MD5", "MD2"],
            ),
            ("MD5-FOO-MD5", json!({}), "weak/broken-hash", &["MD5"]),
        ];
        let family_row = (
            "RSA-1024-FOO",
            json!({ "algorithmFamily": "RSASSA-PKCS1" }),
            "weak/key-size",
            &["RSA-PKCS1-1.5-1024"][..],
        );
        for version in ["1.6", "1.7"] {
            for managed in [false, true] {
                let mut all: Vec<(&str, Value, &str, &[&str])> = rows.to_vec();
                if version == "1.7" {
                    all.push(family_row.clone());
                }
                let entries: Vec<(&str, Value, Option<&str>)> = all
                    .iter()
                    .map(|(name, fields, _, _)| (*name, fields.clone(), None))
                    .collect();
                let document = assessed(entries_with(&entries, managed, version));
                for (at, (name, _, rule, words)) in all.iter().enumerate() {
                    let asset = format!("n{at}");
                    let found: Vec<(&str, Severity, &str)> = document
                        .inventory
                        .findings
                        .iter()
                        .filter(|f| f.asset == asset && f.severity > Severity::Info)
                        .map(|f| (f.rule, f.severity, f.message.as_str()))
                        .collect();
                    let place = format!("{name:?}, {version}, own {managed}: {found:?}");
                    for (i, (one, severity, _)) in found.iter().enumerate() {
                        assert!(
                            !found
                                .iter()
                                .skip(i + 1)
                                .any(|(other, more, _)| other == one && more == severity),
                            "{place}"
                        );
                    }
                    let text = found
                        .iter()
                        .find(|(other, _, _)| other == rule)
                        .map(|(_, _, text)| *text)
                        .unwrap_or_else(|| panic!("{place}"));
                    for word in *words {
                        assert!(text.contains(word), "{place}: {word}");
                    }
                }
            }
        }
    }

    #[test]
    fn what_points_at_a_name_not_read_as_a_whole_states_its_own_use() {
        // A certificate whose key and signature both point at one name, a
        // key and a protocol on it, and certificates whose signature is a
        // name whose runs state no use: each signs, and nothing in them
        // states no use.
        let algorithm = |reference: &str, name: &str| {
            json!({ "type": "cryptographic-asset", "bom-ref": reference, "name": name,
                "cryptoProperties": { "assetType": "algorithm" } })
        };
        let certificate = |reference: &str, key: Option<&str>, signature: &str| {
            let mut properties = json!({ "signatureAlgorithmRef": signature });
            if let Some(key) = key {
                properties["subjectPublicKeyRef"] = json!(key);
            }
            json!({ "type": "cryptographic-asset", "bom-ref": reference, "name": "c",
                "cryptoProperties": { "assetType": "certificate",
                    "certificateProperties": properties } })
        };
        let components = vec![
            algorithm("a", "1-RSA-512-SHA-256"),
            json!({ "type": "cryptographic-asset", "bom-ref": "k", "name": "k",
                "cryptoProperties": { "assetType": "related-crypto-material",
                    "relatedCryptoMaterialProperties": { "type": "public-key",
                        "algorithmRef": "a" } } }),
            certificate("t", Some("k"), "a"),
            // A key that no certificate holds gives its own finding.
            json!({ "type": "cryptographic-asset", "bom-ref": "m", "name": "m",
                "cryptoProperties": { "assetType": "related-crypto-material",
                    "relatedCryptoMaterialProperties": { "type": "public-key",
                        "algorithmRef": "a" } } }),
            json!({ "type": "cryptographic-asset", "bom-ref": "p", "name": "p",
                "cryptoProperties": { "assetType": "protocol",
                    "protocolProperties": { "type": "tls",
                        "cipherSuites": [{ "name": "s", "algorithms": ["a"] }] } } }),
            algorithm("b", "RSA-FOO-512"),
            certificate("u", None, "b"),
            algorithm("c", "FOO-RSA-SHA-256"),
            certificate("v", None, "c"),
            algorithm("d", "rsa_foo_sha256"),
            certificate("w", None, "d"),
        ];
        for version in ["1.6", "1.7"] {
            for managed in [false, true] {
                let mut components = components.clone();
                if managed {
                    for component in &mut components {
                        component["properties"] = json!([
                            { "name": "qnsqy-cbom:managed", "value": "true" },
                            { "name": "qnsqy-cbom:basis", "value": "read" }
                        ]);
                    }
                }
                let document = assessed(json!({ "bomFormat": "CycloneDX",
                    "specVersion": version, "version": 1, "components": components }));
                for asset in ["t", "m", "p", "u", "v", "w"] {
                    let quantum: Vec<&str> = document
                        .inventory
                        .findings
                        .iter()
                        .filter(|f| f.asset == asset && f.rule.starts_with("quantum/"))
                        .map(|f| f.rule)
                        .collect();
                    assert_eq!(
                        quantum,
                        vec!["quantum/signature"],
                        "{asset}, {version}, own {managed}"
                    );
                }
            }
        }
    }

    #[test]
    fn the_rsa_signature_over_md5_and_sha1_gets_what_rsa_md5_gets_and_sha1_as_well() {
        use crate::assess::fips::{self, Approval};
        use crate::model::Severity;
        let names = [
            "RSA-MD5",
            "MD5andSHA1withRSA",
            "md5andsha1withrsa",
            "MD5-and-SHA1-with-RSA",
            "MD5_AND_SHA1_WITH_RSA",
            "RSA-PKCS1-1.5-MD5+SHA-1",
        ];
        for managed in [false, true] {
            let document = assessed(entries(&names, managed));
            let rules = |at: usize| -> Vec<(&str, Severity)> {
                let asset = format!("n{at}");
                document
                    .inventory
                    .findings
                    .iter()
                    .filter(|f| f.asset == asset)
                    .map(|f| (f.rule, f.severity))
                    .collect()
            };
            let status = |at: usize| -> Approval {
                let entry = document.inventory.get(&format!("n{at}")).unwrap();
                fips::status(entry.spec().unwrap(), entry.basis).approval
            };
            for (at, name) in names.iter().enumerate().skip(1) {
                let found = rules(at);
                let place = format!("{name} {managed}: {found:?}");
                // What `RSA-MD5` gets, read as a whole, and SHA-1 as well.
                assert_eq!(status(at), status(0), "{place}");
                assert_eq!(status(at), Approval::NotApproved, "{place}");
                for wanted in [
                    ("weak/broken-hash", Severity::Critical),
                    ("weak/sha1-signature", Severity::High),
                    ("quantum/signature", Severity::Medium),
                ] {
                    assert!(found.contains(&wanted), "{place}: {wanted:?}");
                }
                assert!(
                    !found.iter().any(|(rule, _)| rule.starts_with("review/")),
                    "{place}"
                );
                assert_eq!(
                    found
                        .iter()
                        .filter(|(rule, _)| rule.starts_with("quantum/"))
                        .count(),
                    1,
                    "{place}"
                );
            }
        }
    }

    #[test]
    fn the_rsa_signature_over_md5_and_sha1_in_its_other_spellings_gets_the_same() {
        use crate::assess::fips::{self, Approval};
        use crate::model::Severity;
        let names = [
            "MD5andSHA1withRSA",
            "MD5+SHA1withRSA",
            "MD5SHA1withRSA",
            "md5+sha1withrsa",
            "MD5_SHA1_WITH_RSA",
        ];
        for managed in [false, true] {
            let document = assessed(entries(&names, managed));
            let rules = |at: usize| -> Vec<(&str, Severity)> {
                let asset = format!("n{at}");
                document
                    .inventory
                    .findings
                    .iter()
                    .filter(|f| f.asset == asset)
                    .map(|f| (f.rule, f.severity))
                    .collect()
            };
            let status = |at: usize| -> Approval {
                let entry = document.inventory.get(&format!("n{at}")).unwrap();
                fips::status(entry.spec().unwrap(), entry.basis).approval
            };
            for (at, name) in names.iter().enumerate().skip(1) {
                let place = format!("{name} {managed}: {:?}", rules(at));
                // What `MD5andSHA1withRSA` gets: a signature over MD5,
                // critical, and over SHA-1, not approved, no review.
                assert_eq!(rules(at), rules(0), "{place}");
                assert_eq!(status(at), status(0), "{place}");
                assert!(
                    rules(at).contains(&("weak/broken-hash", Severity::Critical)),
                    "{place}"
                );
                assert_eq!(status(at), Approval::NotApproved, "{place}");
            }
        }
    }

    /// Each name as an algorithm entry (`a<i>`) and as the one suite of a
    /// protocol entry (`p<i>`) of a document of another tool, assessed.
    fn suites_in_both_places(names: &[&str]) -> Document {
        let mut components = Vec::new();
        for (i, name) in names.iter().enumerate() {
            components.push(
                json!({ "type": "cryptographic-asset", "bom-ref": format!("a{i}"),
                "name": name, "cryptoProperties": { "assetType": "algorithm" } }),
            );
            components.push(json!({ "type": "cryptographic-asset", "bom-ref": format!("p{i}"),
                "name": format!("suite {i}"), "cryptoProperties": { "assetType": "protocol",
                    "protocolProperties": { "type": "tls", "cipherSuites": [{ "name": name }] } } }));
        }
        assessed(
            json!({ "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "components": components }),
        )
    }

    /// More suites than are taken apart: that is said as a limit, so that the
    /// answer does not pass for a whole one.
    #[test]
    fn more_cipher_suites_than_are_taken_apart_are_a_limit_that_was_reached() {
        let limited = |count: usize| {
            let suites: Vec<Value> = (0..count)
                .map(|n| json!({ "name": format!("TLS_FILLER_{n}") }))
                .collect();
            let document = assessed(json!({ "bomFormat": "CycloneDX", "specVersion": "1.6",
                "version": 1, "components": [{ "type": "cryptographic-asset", "bom-ref": "p",
                    "name": "TLS", "cryptoProperties": { "assetType": "protocol",
                        "protocolProperties": { "type": "tls", "cipherSuites": suites } } }] }));
            let limits = &document.inventory.scan.limits_hit;
            limits.contains(crate::limits::hit::CIPHER_SUITES)
        };
        assert!(!limited(MAX_SUITES));
        assert!(limited(MAX_SUITES + 1));
    }

    /// Protocols that each name these suites and groups, assessed.
    fn protocols_with(protocols: usize, suites: &[Value]) -> Document {
        let components: Vec<Value> = (0..protocols)
            .map(|n| {
                json!({ "type": "cryptographic-asset", "bom-ref": format!("p{n}"),
                    "name": format!("TLS {n}"), "cryptoProperties": { "assetType": "protocol",
                        "protocolProperties": { "type": "tls", "cipherSuites": suites } } })
            })
            .collect();
        assessed(
            json!({ "bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1,
            "components": components }),
        )
    }

    /// The properties of the assessed document with this name.
    fn said_in(document: &Document, name: &str) -> Vec<String> {
        let written = annotate(document, "2026-12-23T00:00:00Z");
        let name = format!("{PROPERTY_PREFIX}{name}");
        written["metadata"]["properties"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|p| p["name"] == name)
            .map(|p| p["value"].as_str().unwrap().to_string())
            .collect()
    }

    #[test]
    fn a_suite_that_was_left_whole_counts_once_however_often_it_is_named() {
        let left = |protocols: usize, count: usize| {
            let suites: Vec<Value> = (0..count)
                .map(|n| json!({ "name": format!("ZZ{n:04}") }))
                .collect();
            let document = protocols_with(protocols, &suites);
            document
                .inventory
                .scan
                .options
                .get(SUITES_LEFT_WHOLE)
                .cloned()
        };
        assert_eq!(left(1, MAX_SUITES), None);
        assert_eq!(left(2, MAX_SUITES), None);
        assert_eq!(left(1, MAX_SUITES + 1).as_deref(), Some("1"));
        assert_eq!(left(3, MAX_SUITES + 5).as_deref(), Some("5"));
    }

    #[test]
    fn a_group_past_the_most_algorithms_is_counted_once() {
        // Ten protocols with 2,000 suites reach the most algorithms. The
        // two behind them name a group and a scheme that were read before,
        // and three names that were not.
        let suites: Vec<Value> = (0..MAX_SUITES)
            .map(|n| json!({ "name": format!("ZZ{n:04}") }))
            .collect();
        let with = |groups: &[&str], schemes: &[&str]| json!({ "name": "ZZ0000", "tlsGroups": groups, "tlsSignatureSchemes": schemes });
        let mut components = Vec::new();
        for n in 0..12 {
            let mut suites = suites.clone();
            suites.insert(0, with(&["x25519"], &["ecdsa_secp256r1_sha256"]));
            if n >= 10 {
                suites.push(with(&["secp384r1", "x448"], &["rsa_pss_rsae_sha256"]));
            }
            components.push(
                json!({ "type": "cryptographic-asset", "bom-ref": format!("p{n}"),
                    "name": format!("TLS {n}"), "cryptoProperties": { "assetType": "protocol",
                        "protocolProperties": { "type": "tls", "cipherSuites": suites } } }),
            );
        }
        let document = assessed(
            json!({ "bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1,
            "components": components }),
        );
        let scan = &document.inventory.scan;
        assert_eq!(scan.options.get(SUITES_LEFT_WHOLE).unwrap(), "3");
        let related = |name: &str| {
            let asset = document.inventory.assets().find(|a| a.name == name);
            match &asset.unwrap().kind {
                AssetKind::Protocol(p) => p.related.len(),
                _ => 0,
            }
        };
        assert_eq!((related("TLS 0"), related("TLS 11")), (2, 2));
    }

    #[test]
    fn the_names_that_the_document_does_not_list_are_counted() {
        let names = |count: usize| {
            let suites: Vec<Value> = (0..count)
                .map(|n| json!({ "name": format!("ZZ{n:04}") }))
                .collect();
            let listed = said_in(&protocols_with(1, &suites), "assessed.nameNotRecognised");
            let more = said_in(
                &protocols_with(1, &suites),
                "assessed.nameNotRecognised.more",
            );
            (listed.len(), more)
        };
        assert_eq!(names(3), (3, vec![]));
        assert_eq!(names(100), (100, vec![]));
        assert_eq!(names(101), (100, vec!["1".to_string()]));
        assert_eq!(names(105), (100, vec!["5".to_string()]));
    }

    /// The findings of one entry: rule, severity and text, in order.
    fn findings_of(
        document: &Document,
        asset: &str,
    ) -> Vec<(&'static str, crate::model::Severity, String)> {
        let mut out: Vec<_> = document
            .inventory
            .findings
            .iter()
            .filter(|f| f.asset == asset)
            .map(|f| (f.rule, f.severity, f.message.clone()))
            .collect();
        out.sort();
        out
    }

    #[test]
    fn a_cipher_suite_named_as_an_algorithm_entry_is_judged_as_the_same_suite_in_a_protocol_entry()
    {
        use crate::assess::classify::{quantum_of, Quantum};
        use crate::assess::fips::{self, Approval};
        use crate::model::Severity;
        let names = [
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            "TLS_AES_256_GCM_SHA384",
            "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
            "TLS_RSA_WITH_RC4_128_MD5",
            "ECDHE-RSA-AES256-GCM-SHA384",
            "RC4-MD5",
            "DES-CBC3-SHA",
            // Hostile: white space around the name.
            " TLS_RSA_WITH_RC4_128_MD5 ",
        ];
        let document = suites_in_both_places(&names);
        let entry = |i: usize| document.inventory.get(&format!("a{i}")).unwrap();
        let status = |i: usize| fips::status(entry(i).spec().unwrap(), entry(i).basis).approval;
        for (i, name) in names.iter().enumerate() {
            let (a, p) = (
                findings_of(&document, &format!("a{i}")),
                findings_of(&document, &format!("p{i}")),
            );
            // The same findings in both places, and no review finding: the
            // suite is read.
            assert_eq!(a, p, "{name}");
            assert!(
                a.iter().all(|(rule, ..)| *rule != "review/not-identified"),
                "{name}: {a:?}"
            );
            // A suite is several algorithms: never approved as a whole.
            assert!(
                !matches!(status(i), Approval::Approved | Approval::Conditional),
                "{name}: {:?}",
                status(i)
            );
            assert!(
                !document.not_recognised.contains(&name.to_string()),
                "{name}"
            );
        }
        // The key exchange of the suite protects confidentiality: the
        // harvest finding, not the one of an unstated use.
        for i in [0, 2, 3, 4, 5, 6] {
            let rules: Vec<(&str, Severity)> = findings_of(&document, &format!("a{i}"))
                .into_iter()
                .map(|(rule, severity, _)| (rule, severity))
                .collect();
            assert!(
                rules.contains(&("quantum/harvest-now-decrypt-later", Severity::High)),
                "{}: {rules:?}",
                names[i]
            );
            assert!(
                !rules.iter().any(|(rule, _)| *rule == "quantum/public-key"),
                "{}: {rules:?}",
                names[i]
            );
            assert_eq!(
                quantum_of(entry(i)),
                Some(Quantum::Vulnerable),
                "{}",
                names[i]
            );
        }
        // The trailing hash of a suite that is not authenticated encryption
        // is its MAC: the finding is that of HMAC-MD5, not of MD5.
        assert!(
            findings_of(&document, "a3")
                .iter()
                .any(|(rule, severity, text)| {
                    *rule == "weak/broken-hash"
                        && *severity == Severity::Medium
                        && text.starts_with("HMAC-MD5")
                }),
            "{:?}",
            findings_of(&document, "a3")
        );
        // The strictest negative status of the parts (RC4: not approved),
        // else not determined; the class of a suite with no part that a
        // quantum computer breaks is not known.
        assert_eq!(status(3), Approval::NotApproved);
        assert_eq!(status(5), Approval::NotApproved);
        assert_eq!(status(0), Approval::NotDetermined);
        assert_eq!(status(1), Approval::NotDetermined);
        assert_eq!(quantum_of(entry(1)), Some(Quantum::Unknown));
        // Hostile: an identifier beside the name. A suite has none: the
        // entry is not read as the suite and is not identified, as before.
        let with_oid = assessed(json!({ "bomFormat": "CycloneDX", "specVersion": "1.6",
            "version": 1, "components": [{ "type": "cryptographic-asset", "bom-ref": "o",
                "name": "TLS_RSA_WITH_RC4_128_MD5", "cryptoProperties": { "assetType": "algorithm",
                    "oid": "1.2.840.113549.1.1.1" } }] }));
        assert!(rules_of(&with_oid, "o").contains(&"review/not-identified"));
    }

    #[test]
    fn null_anonymous_and_export_suites_are_said_in_both_places_and_a_suite_not_read_is_said() {
        use crate::model::Severity;
        let null = |n: &str| {
            format!(
                "The settings permit cipher suites that do not encrypt: names the suite {n}. A \
                 TLS library that still has such suites may negotiate them."
            )
        };
        let integrity = |n: &str| {
            format!(
                "The settings permit cipher suites that do not encrypt: names the suite {n}, \
                 which is defined for integrity alone."
            )
        };
        let export = |n: &str| {
            format!(
                "The settings permit export cipher suites, which have 40 or 56 bits of security: \
                 names the suite {n}. A TLS library that still has such suites may negotiate them."
            )
        };
        let anonymous = |n: &str| {
            format!(
                "The settings permit cipher suites without server authentication: names the \
                 suite {n}. Anyone in the path can intercept such a session."
            )
        };
        // Name, then the finding and the text the settings reader gives,
        // then whether the name is read as a suite.
        let rows: [(&str, &str, String, bool); 14] = [
            (
                "TLS_RSA_WITH_NULL_MD5",
                "weak/no-encryption",
                null("TLS_RSA_WITH_NULL_MD5"),
                true,
            ),
            (
                "TLS_ECDHE_ECDSA_WITH_NULL_SHA",
                "weak/no-encryption",
                null("TLS_ECDHE_ECDSA_WITH_NULL_SHA"),
                true,
            ),
            (
                "NULL-MD5",
                "weak/no-encryption",
                null("TLS_RSA_WITH_NULL_MD5"),
                true,
            ),
            (
                "TLS_DH_anon_WITH_AES_128_CBC_SHA",
                "weak/no-authentication",
                anonymous("TLS_DH_anon_WITH_AES_128_CBC_SHA"),
                true,
            ),
            (
                "ADH-AES128-SHA",
                "weak/no-authentication",
                anonymous("TLS_DH_anon_WITH_AES_128_CBC_SHA"),
                true,
            ),
            (
                "TLS_RSA_EXPORT_WITH_RC4_40_MD5",
                "weak/export-cipher",
                export("TLS_RSA_EXPORT_WITH_RC4_40_MD5"),
                true,
            ),
            (
                "EXP-RC4-MD5",
                "weak/export-cipher",
                export("EXP-RC4-MD5"),
                true,
            ),
            // The suites of the registry that only protect integrity: the
            // reader takes their cipher for an HMAC (`tls_names::cipher_tokens`).
            (
                "TLS_SHA256_SHA256",
                "weak/no-encryption",
                integrity("TLS_SHA256_SHA256"),
                true,
            ),
            (
                "TLS_SHA384_SHA384",
                "weak/no-encryption",
                integrity("TLS_SHA384_SHA384"),
                true,
            ),
            // A name of Java for a suite of the registry is that suite.
            (
                "SSL_RSA_WITH_NULL_MD5",
                "weak/no-encryption",
                null("TLS_RSA_WITH_NULL_MD5"),
                true,
            ),
            (
                "SSL_DH_anon_WITH_DES_CBC_SHA",
                "weak/no-authentication",
                anonymous("TLS_DH_anon_WITH_DES_CBC_SHA"),
                true,
            ),
            // Not read as a whole: the words of the registry in their place
            // still say it.
            (
                "SSL_RSA_FIPS_WITH_NULL_MD5",
                "weak/no-encryption",
                null("SSL_RSA_FIPS_WITH_NULL_MD5"),
                false,
            ),
            (
                "TLS_RSA_EXPORT1024_WITH_DES_CBC_SHA",
                "weak/export-cipher",
                export("TLS_RSA_EXPORT1024_WITH_DES_CBC_SHA"),
                false,
            ),
            (
                "SSL_DH_anon_WITH_DES_FOO_SHA",
                "weak/no-authentication",
                anonymous("SSL_DH_anon_WITH_DES_FOO_SHA"),
                false,
            ),
        ];
        let names: Vec<&str> = rows.iter().map(|row| row.0).collect();
        let document = suites_in_both_places(&names);
        for (i, (name, rule, text, read)) in rows.iter().enumerate() {
            let (a, p) = (
                findings_of(&document, &format!("a{i}")),
                findings_of(&document, &format!("p{i}")),
            );
            // A suite read in full gives the same findings in both places. A
            // name not read keeps alone what its runs give, and in a list of
            // suites the finding of key exchange for its public-key words:
            // every other finding is the same.
            let besides_quantum = |found: &[(&'static str, Severity, String)]| {
                found
                    .iter()
                    .filter(|(rule, ..)| *read || !rule.starts_with("quantum/"))
                    .cloned()
                    .collect::<Vec<_>>()
            };
            assert_eq!(besides_quantum(&a), besides_quantum(&p), "{name}");
            assert!(
                *read
                    || p.iter()
                        .any(|(rule, ..)| *rule == "quantum/harvest-now-decrypt-later"),
                "{name}: {p:?}"
            );
            // What does not encrypt, and a suite with a key of 40 or 56 bits,
            // weigh as much as such a key alone, but where RFC 9150 defines a
            // suite for integrity alone.
            let severity = match *rule {
                "weak/export-cipher" => Severity::Critical,
                "weak/no-encryption" if !name.starts_with("TLS_SHA") => Severity::Critical,
                _ => Severity::High,
            };
            assert!(
                a.contains(&(*rule, severity, text.clone())),
                "{name}: {a:?}"
            );
            let reviewed = a.iter().find(|(rule, ..)| *rule == "review/not-identified");
            assert_eq!(reviewed.is_none(), *read, "{name}: {a:?}");
            if let Some((_, _, said)) = reviewed {
                assert!(said.contains(name), "{name}: {said}");
            }
        }
        // A name in the shape of a suite that the reader does not read, a
        // suite with a part of no known family, a signalling value: said
        // in both places, with a review finding that names it. As an
        // algorithm entry it keeps what its runs of neighbours give, and so
        // does the protocol entry.
        let unread = [
            "SSL_RSA_FIPS_WITH_DES_CBC_SHA",
            "TLS_AEGIS_128L_SHA256",
            "TLS_FOO_WITH_BAR_BAZ",
            "TLS_FALLBACK_SCSV",
            // Hostile: a word more after the block cipher, where the MAC
            // stands.
            "TLS_DHE_RSA_WITH_AES_128_CBC_RMD-draft",
        ];
        let document = suites_in_both_places(&unread);
        for (i, name) in unread.iter().enumerate() {
            let (a, p) = (
                findings_of(&document, &format!("a{i}")),
                findings_of(&document, &format!("p{i}")),
            );
            // The same in both places but the quantum finding: in a list of
            // suites a public-key word of a name not read keeps the finding
            // of key exchange.
            let besides_quantum = |found: &[(&'static str, Severity, String)]| {
                found
                    .iter()
                    .filter(|(rule, ..)| !rule.starts_with("quantum/"))
                    .cloned()
                    .collect::<Vec<_>>()
            };
            assert_eq!(besides_quantum(&a), besides_quantum(&p), "{name}");
            assert!(
                !p.iter().any(|(rule, ..)| *rule == "quantum/public-key"),
                "{name}: {p:?}"
            );
            assert!(
                a.iter()
                    .any(|(rule, _, said)| *rule == "review/not-identified" && said.contains(name)),
                "{name}: {a:?}"
            );
        }
        let rules: Vec<(&str, Severity)> = findings_of(&document, "p0")
            .into_iter()
            .map(|(rule, severity, _)| (rule, severity))
            .collect();
        assert!(
            rules.contains(&("quantum/harvest-now-decrypt-later", Severity::High)),
            "{rules:?}"
        );
        assert!(
            rules.contains(&("weak/des", Severity::Critical)),
            "{rules:?}"
        );
        // Hostile: one protocol entry with a NULL suite twice and an export
        // suite. Each finding is given once, for the first suite that has it.
        let mixed = assessed(json!({ "bomFormat": "CycloneDX", "specVersion": "1.6",
            "version": 1, "components": [{ "type": "cryptographic-asset", "bom-ref": "m",
                "name": "mixed", "cryptoProperties": { "assetType": "protocol",
                    "protocolProperties": { "type": "tls", "cipherSuites": [
                        { "name": "TLS_RSA_WITH_NULL_SHA" }, { "name": "NULL-MD5" },
                        { "name": "TLS_RSA_WITH_NULL_SHA" },
                        { "name": "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA" }] } } }] }));
        let said = findings_of(&mixed, "m");
        let count = |rule: &str| said.iter().filter(|(r, ..)| *r == rule).count();
        assert_eq!(count("weak/no-encryption"), 1, "{said:?}");
        assert_eq!(count("weak/export-cipher"), 1, "{said:?}");
        assert!(said.contains(&(
            "weak/no-encryption",
            Severity::Critical,
            null("TLS_RSA_WITH_NULL_SHA")
        )));
        // Where a suite of RFC 9150 stands first, the one that was meant to
        // encrypt is named all the same. Two entries say it as one does.
        let suites = |names: &[&str]| -> Vec<serde_json::Value> {
            names.iter().map(|name| json!({ "name": name })).collect()
        };
        let both = assessed(json!({ "bomFormat": "CycloneDX", "specVersion": "1.6",
            "version": 1, "components": [{ "type": "cryptographic-asset", "bom-ref": "m",
                "name": "both", "cryptoProperties": { "assetType": "protocol",
                    "protocolProperties": { "type": "tls", "cipherSuites": suites(&[
                        "TLS_SHA256_SHA256", "TLS_RSA_WITH_NULL_SHA", "TLS_SHA384_SHA384",
                    ]) } } }] }));
        let said = findings_of(&both, "m");
        let open: Vec<_> = said
            .iter()
            .filter(|(rule, ..)| *rule == "weak/no-encryption")
            .collect();
        assert_eq!(
            open,
            [&(
                "weak/no-encryption",
                Severity::Critical,
                null("TLS_RSA_WITH_NULL_SHA")
            )]
        );
        // Unchanged: a suite that carries the references of its algorithms
        // (as this tool writes it) is judged by them, its name is not read
        // again, and nothing is added.
        let referenced = assessed(json!({ "bomFormat": "CycloneDX", "specVersion": "1.6",
            "version": 1, "components": [
                { "type": "cryptographic-asset", "bom-ref": "x", "name": "AES-128-CBC",
                  "cryptoProperties": { "assetType": "algorithm" } },
                { "type": "cryptographic-asset", "bom-ref": "r", "name": "listed",
                  "cryptoProperties": { "assetType": "protocol", "protocolProperties": {
                      "type": "tls", "cipherSuites": [{ "name": "TLS_DH_anon_WITH_NULL_SHA",
                          "algorithms": ["x"] }] } } }] }));
        assert!(
            findings_of(&referenced, "r").is_empty(),
            "{:?}",
            findings_of(&referenced, "r")
        );
    }

    #[test]
    fn tls_group_and_signature_names_and_legacy_links_are_assessed() {
        for group in ["x25519", "old-id"] {
            let doc = assessed(
                json!({"bomFormat":"CycloneDX","specVersion":"1.7","version":1,"components":[
                    {"type":"cryptographic-asset","name":"TLS","bom-ref":"p","cryptoProperties":{
                        "assetType":"protocol","protocolProperties":{"type":"tls","version":"1.3",
                            "cipherSuites":[{"name":"TLS_AES_128_GCM_SHA256","tlsGroups":[group],
                            "tlsSignatureSchemes":["rsa_pss_rsae_sha256","future_sig"]}]}}},
                    {"type":"cryptographic-asset","name":"X25519","bom-ref":"old-id","cryptoProperties":{"assetType":"algorithm"}}
                ]}),
            );
            let asset = doc.inventory.get("p").unwrap();
            let algs: Vec<_> = asset
                .references()
                .iter()
                .filter_map(|id| doc.inventory.get(id).and_then(|a| a.spec()))
                .collect();
            assert!(algs.iter().any(|s| s.family == Family::Xdh), "{group}");
            assert!(algs.iter().any(|s| s.family == Family::Rsa));
            assert!(rules_of(&doc, "p").contains(&"review/not-identified"));
            assert!(rules_of(&doc, "p").contains(&"quantum/harvest-now-decrypt-later"));
        }
    }

    #[test]
    fn a_name_not_read_in_a_list_of_suites_keeps_the_finding_of_key_exchange() {
        use crate::model::Severity;
        // A suffix, a word more, no cipher (the word RSA beside MD5 reads as
        // a signature by itself), an OpenSSL name that is no suite at all.
        let names = [
            "TLS_RSA_WITH_AES_128_CBC_SHA_FOO",
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256_P256",
            "TLS_RSA_WITH_MD5",
            "RSA-AES128-SHA-FOO",
        ];
        let document = suites_in_both_places(&names);
        let has = |found: &[(&'static str, Severity, String)], rule: &str, severity: Severity| {
            found.iter().any(|(r, s, _)| *r == rule && *s == severity)
        };
        for (i, name) in names.iter().enumerate() {
            let listed = findings_of(&document, &format!("p{i}"));
            let alone = findings_of(&document, &format!("a{i}"));
            // In a list of suites: where the name stands states its use.
            assert!(
                has(&listed, "quantum/harvest-now-decrypt-later", Severity::High),
                "{name}: {listed:?}"
            );
            assert!(
                has(&listed, "review/not-identified", Severity::Medium),
                "{name}"
            );
            assert!(
                !listed
                    .iter()
                    .any(|(rule, _, _)| *rule == "quantum/public-key"),
                "{name}: {listed:?}"
            );
            // Standing alone, it keeps what its runs give, and is said.
            assert!(
                has(&alone, "review/not-identified", Severity::Medium),
                "{name}"
            );
        }
        let alone = findings_of(&document, "a0");
        assert!(
            has(&alone, "quantum/public-key", Severity::Medium),
            "{alone:?}"
        );
    }

    /// One algorithm entry of another tool with its fields, assessed.
    fn entry_with(name: &str, fields: Value, oid: Option<&str>) -> Document {
        let mut crypto = json!({ "assetType": "algorithm", "algorithmProperties": fields });
        if let Some(oid) = oid {
            crypto["oid"] = json!(oid);
        }
        assessed(
            json!({ "bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1,
            "components": [{ "type": "cryptographic-asset", "bom-ref": "e", "name": name,
                "cryptoProperties": crypto }] }),
        )
    }

    #[test]
    fn a_suite_beside_a_field_stays_a_suite_and_a_value_of_no_part_is_said() {
        let of = |name: &str, fields: Value, oid: Option<&str>| {
            findings_of(&entry_with(name, fields, oid), "e")
        };
        let suite = "TLS_RSA_WITH_AES_128_CBC_SHA";
        let alone = of(suite, json!({}), None);
        assert!(!alone.is_empty());
        // What the name writes, or one of the parts states, agrees.
        for fields in [
            json!({ "parameterSetIdentifier": "128" }),
            json!({ "parameterSetIdentifier": "AES-128" }),
            json!({ "mode": "cbc" }),
            json!({ "mode": "unknown", "padding": "" }),
            json!({ "algorithmFamily": "AES" }),
            json!({ "algorithmFamily": "RSAES-PKCS1" }),
            json!({ "padding": "pkcs7" }),
            json!({ "padding": "pkcs1v15" }),
        ] {
            assert_eq!(of(suite, fields.clone(), None), alone, "{fields}");
        }
        // Any other value is said with its reason, what it states by itself
        // that is negative is kept, and so is all that the suite gives. No
        // size of a cipher is a size of RSA.
        for (fields, said, kept) in [
            (
                json!({ "parameterSetIdentifier": "256" }),
                "its field parameterSetIdentifier says 256",
                None,
            ),
            (
                json!({ "mode": "ecb" }),
                "its field mode says ecb",
                Some("weak/ecb"),
            ),
            (
                json!({ "algorithmFamily": "DES" }),
                "its field algorithmFamily says DES",
                Some("weak/des"),
            ),
            (
                json!({ "ellipticCurve": "secg/secp112r1" }),
                "its field ellipticCurve says secg/secp112r1",
                Some("weak/curve"),
            ),
            (json!({ "mode": "gcm-siv" }), "the mode gcm-siv", None),
            (json!({ "padding": "oaep" }), "the padding oaep", None),
            (
                json!({ "algorithmFamily": "Ascon" }),
                "the family Ascon",
                None,
            ),
        ] {
            let found = of(suite, fields.clone(), None);
            assert!(
                found
                    .iter()
                    .any(|(rule, _, text)| *rule == "review/not-identified" && text.contains(said)),
                "{fields}: {found:?}"
            );
            for (rule, severity, _) in &alone {
                assert!(
                    found.iter().any(|(r, s, _)| r == rule && s == severity),
                    "{fields}: {rule} is lost: {found:?}"
                );
            }
            if let Some(kept) = kept {
                assert!(
                    found.iter().any(|(r, ..)| *r == kept),
                    "{fields}: {found:?}"
                );
            }
            assert!(
                !found
                    .iter()
                    .any(|(_, _, text)| text.contains("RSA-128") || text.contains("RSA-256")),
                "{fields}: {found:?}"
            );
        }
        // A value that a part left open is taken into that part.
        let small = of(suite, json!({ "parameterSetIdentifier": "1024" }), None);
        assert_eq!(
            small
                .iter()
                .filter(|(rule, ..)| *rule == "weak/key-size")
                .count(),
            1,
            "{small:?}"
        );
        assert!(!small.iter().any(|(rule, ..)| rule.starts_with("review/")));
        let ecdhe = "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256";
        let curve = of(ecdhe, json!({ "ellipticCurve": "nist/P-256" }), None);
        assert!(
            curve.iter().any(|(rule, _, text)| {
                *rule == "quantum/harvest-now-decrypt-later" && text.contains("ECDHE-P-256")
            }),
            "{curve:?}"
        );
        let weak = of(ecdhe, json!({ "ellipticCurve": "secg/secp112r1" }), None);
        assert!(weak.iter().any(|(rule, ..)| *rule == "weak/curve"));
        assert!(!weak.iter().any(|(rule, ..)| rule.starts_with("review/")));
        // What a suite permits is never lost behind a field or an identifier
        // that is no dotted number.
        let null = "TLS_RSA_WITH_NULL_SHA";
        for (fields, oid) in [
            (json!({ "parameterSetIdentifier": "2048" }), None),
            (json!({ "mode": "ecb" }), None),
            (json!({}), Some("1.2.x")),
            (json!({}), Some("1.2.840.113549.1.1.1")),
        ] {
            let found = of(null, fields.clone(), oid);
            assert!(
                found.iter().any(|(rule, ..)| *rule == "weak/no-encryption"),
                "{fields} {oid:?}: {found:?}"
            );
        }
    }

    #[test]
    fn a_protocol_that_points_at_an_entry_named_by_a_suite_is_judged_by_that_suite() {
        for name in [
            "TLS_RSA_WITH_NULL_SHA",
            "TLS_DH_anon_WITH_AES_128_CBC_SHA",
            "TLS_RSA_EXPORT_WITH_RC4_40_MD5",
            "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
            "TLS_AES_256_GCM_SHA384",
        ] {
            let protocol = |at: &str, properties: Value| {
                json!({ "type": "cryptographic-asset", "bom-ref": at, "name": at,
                    "cryptoProperties": { "assetType": "protocol",
                        "protocolProperties": properties } })
            };
            let document = assessed(json!({ "bomFormat": "CycloneDX", "specVersion": "1.6",
                "version": 1, "components": [
                    { "type": "cryptographic-asset", "bom-ref": "s", "name": name,
                      "cryptoProperties": { "assetType": "algorithm" } },
                    protocol("named", json!({ "type": "tls", "cipherSuites": [{ "name": name }] })),
                    protocol("listed", json!({ "type": "tls",
                        "cipherSuites": [{ "name": "the suite", "algorithms": ["s"] }] })),
                    protocol("related", json!({ "type": "tls", "cryptoRefArray": ["s"] })),
                ] }));
            let want = findings_of(&document, "named");
            assert_eq!(findings_of(&document, "listed"), want, "{name}");
            assert_eq!(findings_of(&document, "related"), want, "{name}");
            assert!(
                !want.iter().any(|(rule, ..)| rule.starts_with("review/")),
                "{name}: {want:?}"
            );
        }
    }

    #[test]
    fn each_part_of_a_suite_is_named_with_its_use() {
        let names = [
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            "TLS_DHE_DSS_WITH_AES_128_CBC_SHA",
            "TLS_RSA_WITH_AES_128_CBC_SHA",
            "TLS_ECDH_anon_WITH_AES_128_CBC_SHA",
        ];
        let document = suites_in_both_places(&names);
        for (i, (rests, signs)) in [
            ("ECDHE", Some("RSA-PKCS1-1.5")),
            ("FFDHE", Some("DSA")),
            ("RSA-PKCS1-1.5", None),
            ("ECDHE", None),
        ]
        .into_iter()
        .enumerate()
        {
            for place in ["a", "p"] {
                let found = findings_of(&document, &format!("{place}{i}"));
                let text = |rule: &str| {
                    let all: Vec<&String> = found
                        .iter()
                        .filter(|(r, ..)| *r == rule)
                        .map(|(_, _, text)| text)
                        .collect();
                    assert!(all.len() < 2, "{found:?}");
                    all.first().map(|text| (*text).clone())
                };
                let harvest = text("quantum/harvest-now-decrypt-later").unwrap();
                let sentence = format!("Confidentiality rests on {rests}, which a large");
                assert!(harvest.starts_with(&sentence), "{harvest}");
                match (signs, text("quantum/signature")) {
                    (Some(signs), Some(said)) => {
                        let sentence = format!("Signatures rest on {signs}, which a large");
                        assert!(said.starts_with(&sentence), "{said}");
                    }
                    (None, None) => {}
                    other => panic!("{}: {other:?}", names[i]),
                }
                assert_eq!(text("quantum/public-key"), None, "{found:?}");
            }
        }
    }

    #[test]
    fn a_key_type_of_ssh_with_a_certificate_signs_and_encrypts_nothing() {
        use crate::model::Severity;
        let of = |name: &str| findings_of(&entry_with(name, json!({}), None), "e");
        // RFC 6187 puts a certificate around a key that signs.
        for (name, key) in [
            ("x509v3-ssh-rsa", "ssh-rsa"),
            ("x509v3-ssh-dss", "ssh-dss"),
            ("x509v3-ecdsa-sha2-nistp256", "ecdsa-sha2-nistp256"),
            ("x509v3-ecdsa-sha2-nistp384", "ecdsa-sha2-nistp384"),
            ("x509v3-ecdsa-sha2-nistp521", "ecdsa-sha2-nistp521"),
            ("x509v3-ecdsa-sha2-*", "ECDSA"),
        ] {
            let found = of(name);
            // (The key type on a curve states the hash of its size as well.)
            let rules = |found: &[(&'static str, Severity, String)]| -> Vec<_> {
                found.iter().map(|(rule, how, _)| (*rule, *how)).collect()
            };
            assert_eq!(rules(&found), rules(&of(key)), "{name}");
            assert!(
                found.iter().any(|(rule, ..)| *rule == "quantum/signature"),
                "{name}: {found:?}"
            );
            // The hash is SHA-1 where the older two names say nothing else.
            let sha1 = found
                .iter()
                .any(|(_, severity, text)| *severity == Severity::High && text.contains("SHA-1"));
            assert_eq!(sha1, name.contains("-ssh-"), "{name}: {found:?}");
        }
        let found = of("x509v3-rsa2048-sha256");
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(
            (found[0].0, found[0].1),
            ("quantum/signature", Severity::Medium)
        );
        assert!(
            found[0]
                .2
                .starts_with("Signatures rest on RSA-PKCS1-1.5-SHA-256-2048, which a large"),
            "{found:?}"
        );
        // The key exchange of RFC 4432 has the same letters behind it, and
        // encrypts; so does the certificate for ECMQV.
        for (name, read) in [
            ("rsa2048-sha256", "RSA-OAEP-SHA-256-2048"),
            ("x509v3-ecmqv-sha2-nistp256", "ECDH-P-256"),
        ] {
            let found = of(name);
            assert_eq!(found.len(), 1, "{found:?}");
            assert_eq!(
                (found[0].0, found[0].1),
                ("quantum/harvest-now-decrypt-later", Severity::High)
            );
            assert!(found[0].2.contains(read), "{found:?}");
        }
    }

    /// The padding of PKCS #1 version 1.5 signs and encrypts.
    #[test]
    fn a_padding_that_leaves_the_use_open_is_said_in_words_that_are_true_of_both() {
        use crate::assess::fips::{self, Approval};
        use crate::model::Severity;
        let names = [
            "CKM_RSA_PKCS",
            "RSA-PKCS1-1.5",
            "RSA-PKCS1",
            "RSA-2048-PKCS1-1.5",
            "RSA_PKCS1_PADDING",
        ];
        let of = |name: &str, fields: Value| {
            let document = entry_with(name, fields, None);
            let asset = document.inventory.get("e").unwrap();
            let status = fips::status(asset.spec().unwrap(), asset.basis);
            let quantum: Vec<_> = findings_of(&document, "e")
                .into_iter()
                .filter(|(rule, ..)| rule.starts_with("quantum/"))
                .collect();
            assert_eq!(quantum.len(), 1, "{name}: {quantum:?}");
            assert!(!rules_of(&document, "e")
                .iter()
                .any(|rule| rule.starts_with("review/")));
            let (rule, severity, text) = quantum[0].clone();
            (rule, severity, text, status.approval, status.basis)
        };
        let harvest = "quantum/harvest-now-decrypt-later";
        for name in names {
            // Nothing says which of the two it does: the stricter case sets
            // the severity and the status, and both cases are said.
            for fields in [
                json!({}),
                json!({ "padding": "pkcs1v15" }),
                json!({ "primitive": "unknown", "padding": "pkcs1v15" }),
                json!({ "cryptoFunctions": ["keygen", "unknown"] }),
            ] {
                let (rule, severity, text, approval, basis) = of(name, fields.clone());
                assert_eq!((rule, severity), (harvest, Severity::High), "{name}");
                assert_eq!(approval, Approval::NotApproved, "{name}");
                for said in [text.as_str(), basis] {
                    assert!(
                        said.contains("does not say whether") && said.contains("signs or encrypts"),
                        "{name} {fields}: {said}"
                    );
                }
                assert!(!text.contains("rests on"), "{name} {fields}: {text}");
                assert!(!basis.starts_with("RSA key transport"), "{name}: {basis}");
            }
            // The document states that it signs.
            for fields in [
                json!({ "cryptoFunctions": ["sign"] }),
                json!({ "cryptoFunctions": ["verify", "keygen"] }),
                json!({ "primitive": "signature" }),
                json!({ "primitive": "signature", "padding": "pkcs1v15" }),
                json!({ "algorithmFamily": "RSASSA-PKCS1" }),
            ] {
                let (rule, severity, text, approval, basis) = of(name, fields.clone());
                assert_eq!(
                    (rule, severity),
                    ("quantum/signature", Severity::Medium),
                    "{name} {fields}"
                );
                assert!(text.starts_with("Signatures rest on RSA-PKCS1-1.5"));
                assert_eq!(approval, Approval::NotDetermined, "{name} {fields}");
                assert!(!basis.contains("transport"), "{name} {fields}: {basis}");
            }
            // The document states that it encrypts, or both.
            for fields in [
                json!({ "cryptoFunctions": ["encrypt"] }),
                json!({ "cryptoFunctions": ["decapsulate"] }),
                json!({ "cryptoFunctions": ["sign", "decrypt"] }),
                json!({ "primitive": "pke" }),
                json!({ "primitive": "pke", "cryptoFunctions": ["sign"] }),
                json!({ "primitive": "signature", "cryptoFunctions": ["encrypt"] }),
                json!({ "algorithmFamily": "RSAES-PKCS1" }),
            ] {
                let (rule, severity, text, approval, basis) = of(name, fields.clone());
                assert_eq!((rule, severity), (harvest, Severity::High), "{name}");
                assert!(
                    text.starts_with("Confidentiality rests on RSA-PKCS1-1.5"),
                    "{name} {fields}: {text}"
                );
                assert_eq!(approval, Approval::NotApproved, "{name} {fields}");
                assert!(basis.starts_with("RSA key transport"), "{name}: {basis}");
            }
        }
        // A name that states the use is not asked again.
        let (rule, ..) = of("RSAES-PKCS1-v1_5", json!({ "cryptoFunctions": ["sign"] }));
        assert_eq!(rule, harvest);
        let (rule, ..) = of(
            "RSASSA-PKCS1-v1_5",
            json!({ "cryptoFunctions": ["encrypt"] }),
        );
        assert_eq!(rule, "quantum/signature");
    }

    /// A call that signs, and the document that is written of it, say the
    /// same.
    #[test]
    fn a_call_that_states_the_use_reads_back_with_it() {
        let open = AlgorithmSpec::new(Family::Rsa).scheme(RsaScheme::Pkcs1v15);
        for functions in [
            vec![],
            vec![Function::Sign],
            vec![Function::Decrypt],
            vec![Function::Verify, Function::Encrypt],
        ] {
            let mut found = crate::model::Found::new();
            let id = crate::readers::keys::emit_algorithm(
                &mut found,
                &open,
                Basis::Read,
                &Occurrence::at("a"),
                &functions,
                None,
            );
            // (`emit_algorithm` compares the verdict of what is read back.)
            let end = match functions.last() {
                None => "rsa-pkcs1-1.5",
                Some(Function::Sign) => "rsa-pkcs1-1.5-sig",
                Some(_) => "rsa-pkcs1-1.5-enc",
            };
            assert!(id.ends_with(end), "{functions:?}: {id}");
        }
    }

    /// Beside a key exchange, an open use is said as well, and never as what
    /// the confidentiality rests on.
    #[test]
    fn an_open_use_beside_a_key_exchange_is_named_and_not_taken_for_it() {
        let entry = |id: &str, name: &str, crypto: Value| {
            json!({ "type": "cryptographic-asset", "bom-ref": id, "name": name,
                "cryptoProperties": crypto })
        };
        let algorithm = |id: &str, name: &str| entry(id, name, json!({ "assetType": "algorithm" }));
        let document = assessed(json!({ "bomFormat": "CycloneDX", "specVersion": "1.6",
            "components": [
                algorithm("k", "ECDH"),
                algorithm("r", "RSA-PKCS1-1.5"),
                entry("p", "a session", json!({ "assetType": "protocol",
                    "protocolProperties": { "type": "tls", "cryptoRefArray": ["k", "r"] } })),
            ] }));
        let found = findings_of(&document, "p");
        let harvest: Vec<&String> = found
            .iter()
            .filter(|(rule, ..)| *rule == "quantum/harvest-now-decrypt-later")
            .map(|(_, _, text)| text)
            .collect();
        assert_eq!(harvest.len(), 1, "{found:?}");
        assert!(
            harvest[0].starts_with("Confidentiality rests on ECDH, which a large"),
            "{found:?}"
        );
        assert!(harvest[0].contains("RSA-PKCS1-1.5"), "{found:?}");
    }

    #[test]
    fn a_field_that_no_reading_explains_is_never_passed_over() {
        let review = |name: &str, fields: Value| -> Option<String> {
            findings_of(&entry_with(name, fields, None), "e")
                .into_iter()
                .find(|(rule, ..)| *rule == "review/not-identified")
                .map(|(_, _, text)| text)
        };
        for (name, fields, said) in [
            // PKCS #1 version 1.5 never becomes OAEP or PSS.
            (
                "RSA-PKCS1-1.5",
                json!({ "padding": "oaep" }),
                "its field padding says oaep",
            ),
            (
                "RSA-PKCS1-1.5",
                json!({ "algorithmFamily": "RSASSA-PSS" }),
                "its field algorithmFamily says RSASSA-PSS",
            ),
            // A combination beside a family and a curve of none of its parts.
            (
                "X25519MLKEM768",
                json!({ "algorithmFamily": "AES" }),
                "its field algorithmFamily says AES",
            ),
            (
                "SecP384r1MLKEM1024",
                json!({ "ellipticCurve": "nist/P-256" }),
                "its field ellipticCurve says nist/P-256",
            ),
            // The hash and the form of a pre-hash set.
            (
                "HashML-DSA-65-SHA-512",
                json!({ "parameterSetIdentifier": "HashML-DSA-65-SHA-256" }),
                "its field parameterSetIdentifier says HashML-DSA-65-SHA-256",
            ),
            (
                "SLH-DSA-SHA2-128s",
                json!({ "parameterSetIdentifier": "HashSLH-DSA-SHA2-128s" }),
                "its field parameterSetIdentifier says HashSLH-DSA-SHA2-128s",
            ),
            // A value of a curve field that is no curve at all.
            ("ECDSA", json!({ "curve": "foo" }), "the curve foo"),
            ("ECDH-P-256", json!({ "curve": "foo" }), "the curve foo"),
        ] {
            let text = review(name, fields.clone());
            assert!(
                text.as_ref().is_some_and(|text| text.contains(said)),
                "{name} {fields}: {text:?}"
            );
        }
        // What agrees raises no review.
        for (name, fields) in [
            (
                "RSA-PKCS1-1.5",
                json!({ "padding": "pkcs1v15", "primitive": "signature" }),
            ),
            (
                "RSA-PKCS1-1.5",
                json!({ "algorithmFamily": "RSASSA-PKCS1" }),
            ),
            ("X25519MLKEM768", json!({ "algorithmFamily": "ML-KEM" })),
            ("X25519MLKEM768", json!({ "algorithmFamily": "ECDH" })),
            (
                "SecP384r1MLKEM1024",
                json!({ "ellipticCurve": "x963/ansip384r1" }),
            ),
            ("curveSM2MLKEM768", json!({ "algorithmFamily": "ML-KEM" })),
            (
                "HashML-DSA-65-SHA-512",
                json!({ "parameterSetIdentifier": "HashML-DSA-65-SHA-512" }),
            ),
            (
                "HashSLH-DSA-SHA2-128s",
                json!({ "parameterSetIdentifier": "SHA2-128s" }),
            ),
            ("ECDSA", json!({ "curve": "unknown" })),
        ] {
            assert_eq!(review(name, fields.clone()), None, "{name} {fields}");
        }
        // The curve in the field keeps what a key on it gives, also beside
        // an algorithm that has none.
        let beside = entry_with(
            "RSA-2048",
            json!({ "ellipticCurve": "secg/secp112r1" }),
            None,
        );
        assert!(rules_of(&beside, "e").contains(&"weak/curve"));
        assert!(rules_of(&beside, "e").contains(&"quantum/public-key"));
        // A set that is itself the name of a weak algorithm keeps that
        // weakness beside the contradiction.
        for (name, set, rule) in [
            ("ML-KEM-768", "MD5", "weak/broken-hash"),
            (
                "HashML-DSA-65-SHA-512",
                "HashML-DSA-65-MD5",
                "weak/broken-hash",
            ),
            ("AES-256", "DES", "weak/des"),
            ("TLS_RSA_WITH_AES_128_CBC_SHA", "RC4", "weak/rc4"),
        ] {
            let document = entry_with(name, json!({ "parameterSetIdentifier": set }), None);
            let rules = rules_of(&document, "e");
            assert!(rules.contains(&rule), "{name} {set}: {rules:?}");
            assert!(rules.contains(&"review/not-identified"), "{name} {set}");
        }
        // A digest that only the set states is taken.
        let hashed = entry_with(
            "HashML-DSA-65",
            json!({ "parameterSetIdentifier": "HashML-DSA-65-MD5" }),
            None,
        );
        assert!(
            rules_of(&hashed, "e")
                .iter()
                .any(|rule| rule.starts_with("weak/")),
            "{:?}",
            findings_of(&hashed, "e")
        );
    }

    #[test]
    fn a_key_on_a_curve_without_a_name_is_read_back() {
        let curves = [
            "curve OID 1.2.840.10045.10.1.7",
            "curve OID 2.34359738221.3.1.7",
            "explicit curve parameters",
        ];
        for family in [Family::Ec, Family::Ecdsa, Family::Ecdh] {
            for curve in curves {
                let spec = AlgorithmSpec::new(family).set(curve);
                assert_eq!(names::parse(&spec.name()), Some(spec.clone()));
                must_read_back(&Asset::algorithm(spec, Basis::Read, Occurrence::at("a")));
            }
        }
        for other in [
            "EC-curve OID ",
            "EC-curve OID 1..2",
            "EC-curve OID 1.2x",
            "EC-curve",
        ] {
            assert_eq!(names::parse(other), None, "{other}");
        }
    }

    #[test]
    fn an_entry_that_was_not_identified_keeps_its_parts_when_it_is_read_back() {
        let rsa = |scheme: RsaScheme| AlgorithmSpec::new(Family::Rsa).bits(1024).scheme(scheme);
        let parts = vec![
            rsa(RsaScheme::Oaep),
            rsa(RsaScheme::Pkcs1v15Encryption),
            rsa(RsaScheme::Pkcs1v15Signature),
            rsa(RsaScheme::Pkcs1v15),
            rsa(RsaScheme::Pss),
            // A hash and no use: the RSA of a suite.
            AlgorithmSpec::new(Family::Rsa).with_digest(HashAlg::Sha384),
            AlgorithmSpec::new(Family::Rsa)
                .bits(1024)
                .with_digest(HashAlg::Md5),
            AlgorithmSpec::new(Family::EdDsa).on(Curve::Ed25519),
            AlgorithmSpec::new(Family::Ecdh).ephemeral(),
            AlgorithmSpec::new(Family::Rc4),
            AlgorithmSpec::new(Family::Aes).mode(Mode::Ecb),
        ];
        let unknown = |named: Vec<AlgorithmSpec>| {
            let mut spec = AlgorithmSpec::unknown("hash OID 1.2.3");
            spec.pieces = Some(Box::new(crate::model::Pieces {
                named,
                ..Default::default()
            }));
            Asset::algorithm(spec, Basis::Read, Occurrence::at("a"))
        };
        for part in &parts {
            must_read_back(&unknown(vec![part.clone()]));
        }
        must_read_back(&unknown(parts));
        // The name of a suite that lost its cipher, as in a damaged file.
        for name in [
            "TLS-ECDHE-RSA-WITH-SHA384",
            "TLS-DHE-RSA-WITH-SHA",
            "TLS-RSA-WITH-MD5",
        ] {
            let suite = unread_suite(name);
            must_read_back(&Asset::algorithm(suite, Basis::Read, Occurrence::at("a")));
        }
        // A document can write anything there: what does not read is left out.
        for (written, count) in [
            ("RSA-1024-OAEP; nonsense; DES", Some(2)),
            ("nonsense", None),
            ("", None),
            ("RSA-PKCS1-1.5 (signature)", Some(1)),
            ("AES-256-GCM (encryption)", Some(1)),
        ] {
            let read = parts_of_an_entry(written).map(|pieces| pieces.named.len());
            assert_eq!(read, count, "{written}");
        }
        let long = vec!["DES"; 5000].join("; ");
        assert!(parts_of_an_entry(&long).unwrap().named.len() <= cyclonedx::MAX_PARTS);
    }

    #[test]
    fn the_length_of_a_tag_in_a_document_is_no_size_of_a_key() {
        // Names as other tools and older documents write them. The number is
        // the length of the tag (RFC 2104, section 5; RFC 4253, section 6.4).
        for name in [
            "HMAC-SHA1-96",
            "HMAC-SHA-1-96",
            "HMAC-SHA-256-96",
            "HMAC-SHA-256-64",
            "HMAC-SHA1-80",
            "HMACSHA1-96",
            "hmac-sha1-96-etm@openssh.com",
        ] {
            for managed in [false, true] {
                let properties = if managed {
                    json!([{ "name": "qnsqy-cbom:managed", "value": "true" }])
                } else {
                    json!([])
                };
                let document = assessed(json!({ "bomFormat": "CycloneDX", "specVersion": "1.6",
                    "components": [{ "type": "cryptographic-asset", "bom-ref": "a",
                        "name": name, "cryptoProperties": { "assetType": "algorithm",
                            "algorithmProperties": { "parameterSetIdentifier": "96" } },
                        "properties": properties }]}));
                // SHA-1 ends with the year 2030, whatever the length.
                let mut said = rules_of(&document, "a");
                said.retain(|rule| *rule != crate::assess::HASH_FUNCTION_ENDS);
                assert_eq!(said, Vec::<&str>::new(), "{name}");
            }
        }
    }

    #[test]
    fn a_name_of_oaep_without_a_hash_says_no_hash() {
        // Only a field of JOSE means SHA-1 by RSA-OAEP (RFC 7518, 4.3).
        let document = assessed(json!({ "bomFormat": "CycloneDX", "specVersion": "1.6",
            "components": [{ "type": "cryptographic-asset", "bom-ref": "a", "name": "RSA-OAEP",
                "cryptoProperties": { "assetType": "algorithm" } }]}));
        let asset = document.inventory.get("a").unwrap();
        let spec = asset.spec().unwrap();
        assert_eq!(
            (spec.rsa_scheme, spec.digest),
            (Some(RsaScheme::Oaep), None)
        );
        assert!(document
            .inventory
            .findings
            .iter()
            .all(|finding| !finding.message.contains("SHA-1")));
    }

    #[test]
    fn a_small_modulus_reads_back_only_in_a_document_of_this_tool() {
        for spec in [
            AlgorithmSpec::new(Family::Rsa).bits(104),
            AlgorithmSpec::new(Family::Rsa)
                .bits(10)
                .scheme(RsaScheme::Pss),
            AlgorithmSpec::new(Family::Rsa)
                .bits(102)
                .scheme(RsaScheme::Pkcs1v15Encryption),
            AlgorithmSpec::new(Family::Rsa)
                .bits(256)
                .scheme(RsaScheme::Pkcs1v15Signature)
                .with_digest(HashAlg::Sha256),
            AlgorithmSpec::new(Family::Dsa).bits(64),
            AlgorithmSpec::new(Family::Dh).bits(100),
        ] {
            must_read_back(&Asset::algorithm(spec, Basis::Read, Occurrence::at("a")));
        }
        // The size of the key of an HMAC stands beside its name, with and
        // without the length of a tag; so does that of a key on a curve
        // which nothing names.
        let hmac = AlgorithmSpec::new(Family::Hmac).with_digest(HashAlg::Sha256);
        for spec in [
            hmac.clone().bits(64),
            hmac.clone().bits(256),
            hmac.clone().tag(96).bits(64),
            hmac.tag(96),
            AlgorithmSpec::new(Family::Hmac).bits(160),
            AlgorithmSpec::new(Family::Ec).bits(256),
            AlgorithmSpec::new(Family::Des).bits(40).mode(Mode::Cbc),
            AlgorithmSpec::new(Family::Des).bits(56),
        ] {
            must_read_back(&Asset::algorithm(spec, Basis::Read, Occurrence::at("a")));
        }
        for (name, bits) in [
            ("RSA", "104"),
            ("RSA-104", "105"),
            ("RSA-x", "x"),
            ("AES-7", "7"),
            ("RSA-1-2", "2"),
            ("-", ""),
            ("7", "7"),
        ] {
            assert_eq!(own_name_with_a_size(name, bits), None, "{name}");
        }
        // Without the size beside it, or in a document of another tool, the
        // number may be anything.
        let sized = |managed: bool, beside: bool| {
            let mut properties = Vec::new();
            if managed {
                properties.push(json!({ "name": "qnsqy-cbom:managed", "value": "true" }));
            }
            if beside {
                properties.push(json!({ "name": "qnsqy-cbom:keyBits", "value": "104" }));
            }
            let document = assessed(json!({ "bomFormat": "CycloneDX", "specVersion": "1.6",
                "components": [{ "type": "cryptographic-asset", "bom-ref": "a",
                    "name": "RSA-104", "cryptoProperties": { "assetType": "algorithm" },
                    "properties": properties }]}));
            rules_of(&document, "a").contains(&"weak/key-size")
        };
        assert!(sized(true, true));
        assert!(!sized(true, false) && !sized(false, true) && !sized(false, false));
    }

    #[test]
    fn every_name_of_the_ssh_and_tls_tables_reads_back_to_the_same_verdict() {
        use crate::knowledge::iana;
        let mut specs: Vec<AlgorithmSpec> = Vec::new();
        specs.extend(iana::ssh_kex_names().filter_map(ssh_names::kex));
        specs.extend(iana::ssh_encryption_names().filter_map(ssh_names::cipher));
        specs.extend(iana::ssh_mac_names().filter_map(ssh_names::mac));
        specs.extend(iana::ssh_public_key_names().filter_map(ssh_names::key_algorithm));
        specs.extend(iana::tls_groups().filter_map(|(_, name, _)| tls_names::group(name)));
        specs.extend(
            iana::tls_suites()
                .filter_map(|suite| tls_names::suite_parts(suite.name))
                .flat_map(|parts| parts.algorithms().into_iter().cloned().collect::<Vec<_>>()),
        );
        specs.extend(
            (0..=u8::MAX)
                .filter_map(|number| ipsec::numbered_group(u32::from(number)))
                .chain(iana::jose_algorithms().filter_map(crate::readers::jose::signature_alg)),
        );
        specs.sort();
        specs.dedup();
        assert!(specs.len() > 100, "{}", specs.len());
        let different: Vec<String> = specs
            .into_iter()
            .filter_map(|spec| {
                read_back_difference(&Asset::algorithm(spec, Basis::Read, Occurrence::at("a")))
            })
            .collect();
        assert!(different.is_empty(), "{}", different.join("\n"));
    }

    #[test]
    fn the_links_of_cyclonedx_1_7_are_followed_like_the_older_fields() {
        let algorithm = |reference: &str, name: &str| {
            json!({ "type": "cryptographic-asset", "bom-ref": reference, "name": name,
                    "cryptoProperties": { "assetType": "algorithm" } })
        };
        // A key with its older field and its new links.
        let key = |old: Option<&str>, links: &[(&str, &str)]| {
            let mut properties = json!({ "type": "public-key" });
            if let Some(old) = old {
                properties["algorithmRef"] = json!(old);
            }
            if !links.is_empty() {
                properties["relatedCryptographicAssets"] = links
                    .iter()
                    .map(|(role, target)| json!({ "type": role, "ref": target }))
                    .collect();
            }
            let document = json!({ "bomFormat": "CycloneDX", "specVersion": "1.7", "components": [
                algorithm("rsa", "RSA-1024"),
                algorithm("kem", "ML-KEM-768"),
                { "type": "cryptographic-asset", "bom-ref": "key", "name": "server key",
                  "cryptoProperties": { "assetType": "related-crypto-material",
                      "relatedCryptoMaterialProperties": properties } },
            ]});
            let document = assessed(document);
            let findings: Vec<(String, String)> = document
                .inventory
                .findings
                .iter()
                .filter(|f| f.asset == "key")
                .map(|f| (f.rule.to_string(), f.message.clone()))
                .collect();
            findings
        };
        let rules = |findings: &[(String, String)]| -> Vec<String> {
            let mut rules: Vec<String> = findings.iter().map(|(rule, _)| rule.clone()).collect();
            rules.sort();
            rules
        };
        let by_field = rules(&key(Some("rsa"), &[]));
        assert_eq!(by_field, ["quantum/public-key", "weak/key-size"]);
        // The new link alone, in the spellings the text leaves open, and
        // both saying the same.
        for links in [
            &[("algorithm", "rsa")][..],
            &[("Algorithm", "rsa")][..],
            &[("algorithm", "rsa"), ("algorithm", "rsa")][..],
        ] {
            assert_eq!(rules(&key(None, links)), by_field, "{links:?}");
            assert_eq!(rules(&key(Some("rsa"), links)), by_field, "{links:?}");
        }
        // A link that names no algorithm: said with its target.
        for (target, why) in [
            (
                "nowhere",
                "\"nowhere\", which is no cryptographic asset of the document",
            ),
            ("key", "\"key\", which is no algorithm of the document"),
        ] {
            for findings in [key(None, &[("algorithm", target)]), key(Some(target), &[])] {
                assert_eq!(rules(&findings), ["review/not-identified"]);
                assert!(findings[0].1.contains(why), "{}", findings[0].1);
            }
        }
        // Two links that disagree: said, and each of them counts, in either
        // order. It is never called post-quantum.
        for findings in [
            key(Some("rsa"), &[("algorithm", "kem")]),
            key(Some("kem"), &[("algorithm", "rsa")]),
            key(None, &[("algorithm", "kem"), ("algorithm", "rsa")]),
        ] {
            assert_eq!(
                rules(&findings),
                [
                    "quantum/public-key",
                    "review/not-identified",
                    "weak/key-size"
                ]
            );
            let (_, said) = findings
                .iter()
                .find(|(r, _)| r.starts_with("review"))
                .unwrap();
            assert!(
                said.contains("\"rsa\"") && said.contains("\"kem\""),
                "{said}"
            );
        }
        // Links of another role say nothing about the algorithm.
        let other = key(Some("rsa"), &[("privateKey", "nowhere")]);
        assert_eq!(rules(&other), by_field);
    }

    #[test]
    fn a_certificate_is_judged_by_its_1_7_links_and_by_each_of_two_that_disagree() {
        let certificate = |properties: Value| {
            let component = |reference: &str, name: &str, crypto: Value| {
                json!({ "type": "cryptographic-asset", "bom-ref": reference, "name": name,
                        "cryptoProperties": crypto })
            };
            let public = |algorithm: &str| {
                json!({ "assetType": "related-crypto-material",
                        "relatedCryptoMaterialProperties":
                            { "type": "public-key", "algorithmRef": algorithm } })
            };
            let document = assessed(json!({ "bomFormat": "CycloneDX", "specVersion": "1.7",
            "components": [
                component("sig", "SHA1withRSA", json!({ "assetType": "algorithm" })),
                component("ml", "ML-DSA-65", json!({ "assetType": "algorithm" })),
                component("rsa", "RSA-1024", json!({ "assetType": "algorithm" })),
                component("weak", "a key", public("rsa")),
                component("good", "another key", public("ml")),
                component("cert", "CN=x", json!({ "assetType": "certificate",
                    "certificateProperties": properties })),
            ]}));
            let mut findings: Vec<String> = document
                .inventory
                .findings
                .iter()
                .filter(|f| f.asset == "cert")
                .map(|f| f.rule.to_string())
                .collect();
            findings.sort();
            findings.dedup();
            findings
        };
        let link = |role: &str, target: &str| json!({ "type": role, "ref": target });
        let old =
            certificate(json!({ "signatureAlgorithmRef": "sig", "subjectPublicKeyRef": "weak" }));
        assert!(old.contains(&"weak/sha1-signature".to_string()), "{old:?}");
        assert!(old.contains(&"weak/key-size".to_string()), "{old:?}");
        let new = certificate(json!({ "relatedCryptographicAssets":
            [link("algorithm", "sig"), link("publicKey", "weak")] }));
        assert_eq!(new, old);
        // The older fields say one thing and the links another.
        let both = certificate(json!({
            "signatureAlgorithmRef": "ml", "subjectPublicKeyRef": "good",
            "relatedCryptographicAssets": [link("algorithm", "sig"), link("public-key", "weak")] }));
        for rule in [
            "review/not-identified",
            "weak/sha1-signature",
            "weak/key-size",
        ] {
            assert!(both.contains(&rule.to_string()), "{rule}: {both:?}");
        }
        assert!(
            !both.contains(&"quantum/post-quantum".to_string()),
            "{both:?}"
        );
        // A key link that leads to an algorithm is a link of the wrong kind.
        let wrong = certificate(json!({ "relatedCryptographicAssets":
            [link("algorithm", "ml"), link("publicKey", "ml")] }));
        assert!(
            wrong.contains(&"review/not-identified".to_string()),
            "{wrong:?}"
        );
    }

    #[test]
    fn two_descriptions_of_one_key_are_no_contradiction_and_none_is_lost() {
        let judged = |links: &[&str]| {
            let algorithm = |reference: &str, name: &str| {
                json!({ "type": "cryptographic-asset", "bom-ref": reference, "name": name,
                        "cryptoProperties": { "assetType": "algorithm" } })
            };
            let links: Vec<Value> = links
                .iter()
                .map(|to| json!({ "type": "algorithm", "ref": to }))
                .collect();
            let document = assessed(json!({ "bomFormat": "CycloneDX", "specVersion": "1.7",
            "components": [
                algorithm("rsa", "RSA"),
                algorithm("1024", "RSA-1024"),
                algorithm("2048", "RSA-2048"),
                algorithm("signs", "RSA-PKCS1-1.5-SHA-256-2048"),
                algorithm("encrypts", "RSA-2048-OAEP"),
                { "type": "cryptographic-asset", "bom-ref": "key", "name": "a key",
                  "cryptoProperties": { "assetType": "related-crypto-material",
                    "relatedCryptoMaterialProperties":
                        { "type": "public-key", "relatedCryptographicAssets": links } } },
            ]}));
            let mut rules = rules_of(&document, "key")
                .into_iter()
                .map(str::to_string)
                .collect::<Vec<_>>();
            rules.sort();
            rules
        };
        let rules = |list: &[&str]| list.iter().map(|r| (*r).to_string()).collect::<Vec<_>>();
        for (links, expected) in [
            (&["2048", "signs"][..], &["quantum/public-key"][..]),
            (&["signs", "2048"][..], &["quantum/signature"][..]),
            // The size stands in one of them only, in either order.
            (
                &["rsa", "1024"][..],
                &["quantum/public-key", "weak/key-size"][..],
            ),
            (
                &["1024", "rsa"][..],
                &["quantum/public-key", "weak/key-size"][..],
            ),
            // One of them says that the key encrypts.
            (
                &["2048", "encrypts"][..],
                &["quantum/harvest-now-decrypt-later"][..],
            ),
            // These two cannot both hold, also behind one that says neither.
            (
                &["2048", "1024"][..],
                &[
                    "quantum/public-key",
                    "review/not-identified",
                    "weak/key-size",
                ][..],
            ),
            (
                &["rsa", "2048", "1024"][..],
                &[
                    "quantum/public-key",
                    "review/not-identified",
                    "weak/key-size",
                ][..],
            ),
        ] {
            assert_eq!(judged(links), rules(expected), "{links:?}");
        }
    }

    #[test]
    fn a_key_in_two_kinds_of_files_reads_back_with_the_findings_of_the_scan() {
        use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
        use base64::Engine as _;
        // The same RSA key as a JWK and in a zone file: two descriptions.
        let modulus = [vec![0xC3u8; 255], vec![1]].concat();
        let url = URL_SAFE_NO_PAD.encode(&modulus);
        let record = [vec![3u8, 1, 0, 1], modulus].concat();
        let zone = STANDARD.encode(record);
        let limits = Limits::default();
        let cx = Ctx {
            limits: &limits,
            now_unix: NOW,
        };
        let mut inventory = Inventory::new(limits.max_occurrences);
        for (name, text) in [
            (
                "k.jwk",
                format!(r#"{{"kty":"RSA","n":"{url}","e":"AQAB","alg":"RS512","kid":"a, b"}}"#),
            ),
            (
                "example.zone",
                format!("example. IN DNSKEY 256 3 8 {zone}\n"),
            ),
        ] {
            let mut view = FileView::from_bytes(name, text.into_bytes(), &limits);
            let (found, _) = readers::read_file(&mut view, &cx);
            inventory.absorb(found);
        }
        inventory.finish();
        crate::link::link(&mut inventory);
        assess(&mut inventory);
        let keys: Vec<&Asset> = inventory
            .assets()
            .filter(|a| a.name.ends_with("public key"))
            .collect();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].properties["jwk.kid"], "a, b");
        for version in [SpecVersion::V1_6, SpecVersion::V1_7] {
            let written = cyclonedx::document(
                &inventory,
                &CdxOptions {
                    spec: version,
                    serial: "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79".to_string(),
                    timestamp: "2026-12-21T00:00:00Z".to_string(),
                    tool_sha256: None,
                    findings_as_vulnerabilities: false,
                },
            );
            let again = assessed(written);
            assert_eq!(lines(&again.inventory), lines(&inventory), "{version:?}");
        }
    }
}
