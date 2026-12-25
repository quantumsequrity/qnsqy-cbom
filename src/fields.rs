//! Which fields of a CBOM are empty, by the type of the asset.
//!
//! The list names what a reader asks for: the elements of table 9 of the
//! technical guidelines of CERT-In (version 2.0 of 9 July 2025) and the
//! fields that CycloneDX has for the same assets. It is a list and no grade:
//! a field can be empty because the file that was read does not say it, and
//! then an empty field is the right answer.
//!
//! A field that cannot apply is not counted. A hash function has no mode of
//! operation, and no register gives identifiers (OID) to protocols, which
//! table 9 asks for.

use crate::knowledge::{names, oids};
use crate::model::Family;
use serde_json::Value;
use std::collections::BTreeMap;

/// How deep components may lie in components.
const DEEPEST: usize = 64;

/// Who asks for a field.
const BOTH: &str = "CERT-In 2.0, CycloneDX";
const CYCLONEDX: &str = "CycloneDX";

/// The types of assets, in the order of the list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    /// The document itself
    Document,
    /// An algorithm
    Algorithm,
    /// A certificate
    Certificate,
    /// A key
    Key,
    /// Other material: a signature, encrypted data, a password hash
    Material,
    /// A protocol
    Protocol,
}

impl Kind {
    /// The words for the type.
    #[must_use]
    pub fn words(self) -> &'static str {
        match self {
            Self::Document => "document",
            Self::Algorithm => "algorithms",
            Self::Certificate => "certificates",
            Self::Key => "keys",
            Self::Material => "other material",
            Self::Protocol => "protocols",
        }
    }
}

/// A field, and the places in an entry where it can stand: one is enough.
struct Field {
    kind: Kind,
    name: &'static str,
    asked_by: &'static str,
    at: &'static [&'static str],
    applies: fn(&Value) -> bool,
}

fn always(_: &Value) -> bool {
    true
}

const fn field(
    kind: Kind,
    name: &'static str,
    asked_by: &'static str,
    at: &'static [&'static str],
) -> Field {
    Field {
        kind,
        name,
        asked_by,
        at,
        applies: always,
    }
}

const fn only(field: Field, applies: fn(&Value) -> bool) -> Field {
    Field { applies, ..field }
}

const ALGORITHM: &str = "/cryptoProperties/algorithmProperties";

fn primitive(component: &Value) -> &str {
    component
        .pointer(ALGORITHM)
        .and_then(|a| a.get("primitive"))
        .and_then(Value::as_str)
        .unwrap_or("")
}

fn name(component: &Value) -> &str {
    component.get("name").and_then(Value::as_str).unwrap_or("")
}

/// Whether an algorithm has a mode of operation: block ciphers have.
fn has_a_mode(component: &Value) -> bool {
    let block = names::parse(name(component)).is_some_and(|spec| {
        matches!(
            spec.family,
            Family::Aes
                | Family::TripleDes
                | Family::Des
                | Family::Rc2
                | Family::Blowfish
                | Family::Twofish
                | Family::Camellia
                | Family::Cast5
                | Family::Idea
                | Family::Aria
                | Family::Seed
                | Family::Sm4
                | Family::Serpent
                | Family::Gost28147
        )
    });
    primitive(component) == "block-cipher" || (primitive(component) == "ae" && block)
}

/// Whether a strength in bits can be given: not for what only derives or
/// draws values, and not for what the document does not know itself.
fn has_a_strength(component: &Value) -> bool {
    !matches!(
        primitive(component),
        "kdf" | "drbg" | "other" | "unknown" | ""
    )
}

/// Whether an identifier can be given: not for a combination of two
/// algorithms, and not for one of which this tool knows that no register has
/// an identifier for it.
fn can_have_an_oid(component: &Value) -> bool {
    primitive(component) != "combiner"
        && names::parse(name(component))
            .is_none_or(|spec| spec.family == Family::Unknown || oids::of(&spec).is_some())
}

fn is_kept_secret(component: &Value) -> bool {
    matches!(material_type(component), "private-key" | "secret-key")
}

/// The type of a piece of cryptographic material.
fn material_type(component: &Value) -> &str {
    component
        .pointer("/cryptoProperties/relatedCryptoMaterialProperties/type")
        .and_then(Value::as_str)
        .unwrap_or("")
}

const PLACE: &[&str] = &["/evidence/occurrences"];

static FIELDS: &[Field] = &[
    field(
        Kind::Document,
        "time (metadata.timestamp)",
        CYCLONEDX,
        &["/metadata/timestamp"],
    ),
    field(
        Kind::Document,
        "author (metadata.authors, metadata.manufacturer)",
        CYCLONEDX,
        &["/metadata/authors", "/metadata/manufacturer"],
    ),
    field(
        Kind::Document,
        "name of the subject (metadata.component.name)",
        CYCLONEDX,
        &["/metadata/component/name"],
    ),
    field(
        Kind::Document,
        "version of the subject (metadata.component.version)",
        CYCLONEDX,
        &["/metadata/component/version"],
    ),
    field(
        Kind::Document,
        "producer of the subject (metadata.component.manufacturer, supplier)",
        CYCLONEDX,
        &[
            "/metadata/component/manufacturer",
            "/metadata/component/supplier",
            "/metadata/supplier",
        ],
    ),
    field(
        Kind::Document,
        "phase (metadata.lifecycles)",
        CYCLONEDX,
        &["/metadata/lifecycles"],
    ),
    field(
        Kind::Document,
        "links (dependencies)",
        CYCLONEDX,
        &["/dependencies"],
    ),
    field(
        Kind::Algorithm,
        "primitive",
        BOTH,
        &["/cryptoProperties/algorithmProperties/primitive"],
    ),
    only(
        field(
            Kind::Algorithm,
            "mode",
            BOTH,
            &["/cryptoProperties/algorithmProperties/mode"],
        ),
        has_a_mode,
    ),
    field(
        Kind::Algorithm,
        "functions (cryptoFunctions)",
        BOTH,
        &["/cryptoProperties/algorithmProperties/cryptoFunctions"],
    ),
    only(
        field(
            Kind::Algorithm,
            "classical strength (classicalSecurityLevel)",
            BOTH,
            &["/cryptoProperties/algorithmProperties/classicalSecurityLevel"],
        ),
        has_a_strength,
    ),
    only(
        field(
            Kind::Algorithm,
            "quantum category (nistQuantumSecurityLevel)",
            CYCLONEDX,
            &["/cryptoProperties/algorithmProperties/nistQuantumSecurityLevel"],
        ),
        has_a_strength,
    ),
    only(
        field(
            Kind::Algorithm,
            "identifier (oid)",
            BOTH,
            &["/cryptoProperties/oid"],
        ),
        can_have_an_oid,
    ),
    field(
        Kind::Algorithm,
        "place (evidence.occurrences)",
        CYCLONEDX,
        PLACE,
    ),
    field(
        Kind::Certificate,
        "subject (subjectName)",
        BOTH,
        &["/cryptoProperties/certificateProperties/subjectName"],
    ),
    field(
        Kind::Certificate,
        "issuer (issuerName)",
        BOTH,
        &["/cryptoProperties/certificateProperties/issuerName"],
    ),
    field(
        Kind::Certificate,
        "start (notValidBefore)",
        BOTH,
        &["/cryptoProperties/certificateProperties/notValidBefore"],
    ),
    field(
        Kind::Certificate,
        "end (notValidAfter)",
        BOTH,
        &["/cryptoProperties/certificateProperties/notValidAfter"],
    ),
    field(
        Kind::Certificate,
        "signature algorithm (signatureAlgorithmRef or a link)",
        BOTH,
        &[
            "/cryptoProperties/certificateProperties/signatureAlgorithmRef",
            "link:algorithm",
        ],
    ),
    field(
        Kind::Certificate,
        "public key (subjectPublicKeyRef or a link)",
        BOTH,
        &[
            "/cryptoProperties/certificateProperties/subjectPublicKeyRef",
            "link:publicKey",
        ],
    ),
    field(
        Kind::Certificate,
        "format (certificateFormat)",
        BOTH,
        &["/cryptoProperties/certificateProperties/certificateFormat"],
    ),
    field(
        Kind::Certificate,
        "ending of the file (certificateFileExtension, certificateExtension)",
        BOTH,
        &[
            "/cryptoProperties/certificateProperties/certificateFileExtension",
            "/cryptoProperties/certificateProperties/certificateExtension",
        ],
    ),
    field(
        Kind::Certificate,
        "place (evidence.occurrences)",
        CYCLONEDX,
        PLACE,
    ),
    field(
        Kind::Key,
        "identifier (id)",
        BOTH,
        &["/cryptoProperties/relatedCryptoMaterialProperties/id"],
    ),
    field(
        Kind::Key,
        "state",
        BOTH,
        &["/cryptoProperties/relatedCryptoMaterialProperties/state"],
    ),
    field(
        Kind::Key,
        "size",
        BOTH,
        &["/cryptoProperties/relatedCryptoMaterialProperties/size"],
    ),
    field(
        Kind::Key,
        "date of creation (creationDate)",
        BOTH,
        &["/cryptoProperties/relatedCryptoMaterialProperties/creationDate"],
    ),
    field(
        Kind::Key,
        "date of activation (activationDate)",
        BOTH,
        &["/cryptoProperties/relatedCryptoMaterialProperties/activationDate"],
    ),
    field(
        Kind::Key,
        "algorithm (algorithmRef or a link)",
        CYCLONEDX,
        &[
            "/cryptoProperties/relatedCryptoMaterialProperties/algorithmRef",
            "link:algorithm",
        ],
    ),
    only(
        field(
            Kind::Key,
            "protection of a private or secret key (securedBy)",
            CYCLONEDX,
            &["/cryptoProperties/relatedCryptoMaterialProperties/securedBy"],
        ),
        is_kept_secret,
    ),
    field(Kind::Key, "place (evidence.occurrences)", CYCLONEDX, PLACE),
    field(
        Kind::Material,
        "algorithm (algorithmRef or a link)",
        CYCLONEDX,
        &[
            "/cryptoProperties/relatedCryptoMaterialProperties/algorithmRef",
            "link:algorithm",
        ],
    ),
    field(
        Kind::Material,
        "place (evidence.occurrences)",
        CYCLONEDX,
        PLACE,
    ),
    field(
        Kind::Protocol,
        "version",
        BOTH,
        &["/cryptoProperties/protocolProperties/version"],
    ),
    field(
        Kind::Protocol,
        "algorithms (cipherSuites, ikev2TransformTypes or links)",
        BOTH,
        &[
            "/cryptoProperties/protocolProperties/cipherSuites",
            "/cryptoProperties/protocolProperties/ikev2TransformTypes",
            "/cryptoProperties/protocolProperties/cryptoRefArray",
            "/cryptoProperties/protocolProperties/relatedCryptographicAssets",
        ],
    ),
    field(
        Kind::Protocol,
        "place (evidence.occurrences)",
        CYCLONEDX,
        PLACE,
    ),
];

/// A field that is empty in some entries of a document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Empty {
    /// The type of the entries
    pub kind: Kind,
    /// The field
    pub field: &'static str,
    /// Who asks for it
    pub asked_by: &'static str,
    /// In how many entries it is empty
    pub count: usize,
    /// In how many entries it could be filled
    pub of: usize,
    /// The name of one entry in which it is empty
    pub example: String,
}

/// Whether something stands at one of the places: a text that is not blank,
/// a number, or a list or object with a member.
fn is_filled(entry: &Value, at: &[&str]) -> bool {
    let filled = |value: &Value| match value {
        Value::Null => false,
        Value::String(text) => !text.trim().is_empty(),
        Value::Array(list) => !list.is_empty(),
        Value::Object(members) => !members.is_empty(),
        Value::Bool(_) | Value::Number(_) => true,
    };
    at.iter().any(|place| match place.strip_prefix("link:") {
        // Version 1.7 has a list of links with the role of each.
        Some(role) => entry
            .get("cryptoProperties")
            .and_then(Value::as_object)
            .into_iter()
            .flat_map(|crypto| crypto.values())
            .filter_map(|properties| properties.get("relatedCryptographicAssets")?.as_array())
            .flatten()
            .any(|link| link.get("type").and_then(Value::as_str) == Some(role)),
        None => entry.pointer(place).is_some_and(filled),
    })
}

fn kind_of(component: &Value) -> Option<Kind> {
    let kind = component
        .pointer("/cryptoProperties/assetType")
        .and_then(Value::as_str)?;
    Some(match kind {
        "algorithm" => Kind::Algorithm,
        "certificate" => Kind::Certificate,
        "protocol" => Kind::Protocol,
        "related-crypto-material" => match material_type(component) {
            "private-key" | "public-key" | "secret-key" | "key" => Kind::Key,
            _ => Kind::Material,
        },
        _ => return None,
    })
}

/// The empty fields of a CycloneDX document, and how many entries of each
/// type it has.
#[must_use]
pub fn empty(doc: &Value) -> (Vec<Empty>, BTreeMap<Kind, usize>) {
    let mut entries: BTreeMap<Kind, Vec<&Value>> = BTreeMap::new();
    entries.insert(Kind::Document, vec![doc]);
    let mut lists = vec![(doc.get("components"), 0usize)];
    while let Some((list, depth)) = lists.pop() {
        for component in list.and_then(Value::as_array).into_iter().flatten() {
            if let Some(kind) = kind_of(component) {
                entries.entry(kind).or_default().push(component);
            }
            if depth < DEEPEST && component.get("components").is_some() {
                lists.push((component.get("components"), depth + 1));
            }
        }
    }
    let mut out = Vec::new();
    for field in FIELDS {
        let Some(list) = entries.get(&field.kind) else {
            continue;
        };
        let asked: Vec<&&Value> = list.iter().filter(|entry| (field.applies)(entry)).collect();
        let missing: Vec<&&&Value> = asked
            .iter()
            .filter(|entry| !is_filled(entry, field.at))
            .collect();
        if let Some(first) = missing.first() {
            out.push(Empty {
                kind: field.kind,
                field: field.name,
                asked_by: field.asked_by,
                count: missing.len(),
                of: asked.len(),
                example: if field.kind == Kind::Document {
                    String::new()
                } else {
                    name(first).to_string()
                },
            });
        }
    }
    let counts = entries
        .into_iter()
        .map(|(kind, list)| (kind, list.len()))
        .collect();
    (out, counts)
}

/// The list as text.
#[must_use]
pub fn text(doc: &Value) -> String {
    use std::fmt::Write as _;
    let (list, counts) = empty(doc);
    let mut out = String::from(
        "Empty fields, by type of asset. This is a list and no grade: a field can be empty because\n\
         the file that was read does not say it.\n",
    );
    for (kind, total) in &counts {
        let of_kind: Vec<&Empty> = list.iter().filter(|one| one.kind == *kind).collect();
        if *kind == Kind::Document {
            let _ = writeln!(out, "  {}", kind.words());
        } else {
            let _ = writeln!(out, "  {} ({total})", kind.words());
        }
        if of_kind.is_empty() {
            let _ = writeln!(out, "    none is empty");
        }
        for one in of_kind {
            if *kind == Kind::Document {
                let _ = writeln!(out, "    {}: empty [{}]", one.field, one.asked_by);
            } else {
                let example = crate::error::terminal(&one.example);
                let _ = writeln!(
                    out,
                    "    {}: empty in {} of {}, for example {example} [{}]",
                    one.field, one.count, one.of, one.asked_by
                );
            }
        }
    }
    if counts.len() == 1 {
        let _ = writeln!(out, "  The document lists no cryptographic asset.");
    }
    out.push_str(
        "Not counted: a mode where there is none, a strength of a key derivation, an identifier (OID)\n\
         where no register has one, as for every protocol.\n",
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn algorithm(name: &str, properties: Value) -> Value {
        json!({
            "type": "cryptographic-asset", "name": name,
            "cryptoProperties": { "assetType": "algorithm", "algorithmProperties": properties }
        })
    }

    fn said(components: Value) -> Vec<(Kind, &'static str, usize, usize)> {
        let doc = json!({ "bomFormat": "CycloneDX", "components": components });
        empty(&doc)
            .0
            .into_iter()
            .filter(|one| one.kind != Kind::Document)
            .map(|one| {
                (
                    one.kind,
                    one.field.split(' ').next().unwrap(),
                    one.count,
                    one.of,
                )
            })
            .collect()
    }

    #[test]
    fn an_empty_field_is_counted_with_an_example() {
        let full = json!({
            "primitive": "ae", "mode": "gcm", "cryptoFunctions": ["encrypt"],
            "classicalSecurityLevel": 128, "nistQuantumSecurityLevel": 1
        });
        let doc = json!({ "components": [
            algorithm("AES-128-GCM", full),
            algorithm("AES-256-GCM", json!({ "primitive": "ae" })),
        ]});
        let (list, counts) = empty(&doc);
        assert_eq!(counts[&Kind::Algorithm], 2);
        let mode = list.iter().find(|one| one.field == "mode").unwrap();
        assert_eq!((mode.count, mode.of), (1, 2));
        assert_eq!(mode.example, "AES-256-GCM");
        assert_eq!(mode.asked_by, BOTH);
        assert!(list.iter().all(|one| one.field != "primitive"));
        assert!(text(&doc).contains("mode: empty in 1 of 2, for example AES-256-GCM [CERT-In 2.0"));
    }

    #[test]
    fn a_field_that_cannot_apply_is_not_counted() {
        let fields = |name: &str, primitive: &str| -> Vec<&'static str> {
            said(json!([algorithm(name, json!({ "primitive": primitive }))]))
                .into_iter()
                .map(|(_, field, _, _)| field)
                .collect()
        };
        for (name, primitive) in [("SHA-256", "hash"), ("ChaCha20-Poly1305", "ae")] {
            assert!(!fields(name, primitive).contains(&"mode"), "{name}");
        }
        assert!(fields("AES-128", "block-cipher").contains(&"mode"));
        assert!(!fields("HKDF-SHA-256", "kdf").contains(&"classical"));
        assert!(!fields("X25519MLKEM768", "combiner").contains(&"identifier"));
        assert!(fields("SHA-256", "hash").contains(&"identifier"));
        // One that this tool does not know can have an identifier.
        assert!(fields("Something-9", "other").contains(&"identifier"));
        // A public key needs no protection.
        let key = |kind: &str| {
            json!([{
                "type": "cryptographic-asset", "name": "k",
                "cryptoProperties": {
                    "assetType": "related-crypto-material",
                    "relatedCryptoMaterialProperties": { "type": kind }
                }
            }])
        };
        let has = |kind: &str| {
            said(key(kind))
                .iter()
                .any(|(_, f, _, _)| *f == "protection")
        };
        assert!(has("private-key") && !has("public-key"));
        assert!(said(key("ciphertext"))
            .iter()
            .all(|(k, ..)| *k == Kind::Material));
    }

    #[test]
    fn links_of_either_version_fill_a_field_and_inner_components_count() {
        let certificate = |properties: Value| {
            json!({ "type": "cryptographic-asset", "name": "c", "cryptoProperties":
                { "assetType": "certificate", "certificateProperties": properties } })
        };
        let old = certificate(json!({ "signatureAlgorithmRef": "a", "subjectPublicKeyRef": "k" }));
        let new = certificate(json!({ "relatedCryptographicAssets": [
            { "type": "algorithm", "ref": "a" }, { "type": "publicKey", "ref": "k" }
        ]}));
        for one in [old, new] {
            let list = said(json!([{ "type": "library", "name": "l", "components": [one] }]));
            assert!(list.contains(&(Kind::Certificate, "subject", 1, 1)));
            assert!(!list
                .iter()
                .any(|(_, f, ..)| ["signature", "public"].contains(f)));
        }
    }

    #[test]
    fn a_document_of_any_shape_ends() {
        for doc in [
            json!(null),
            json!({ "components": 1 }),
            json!({ "components": [1, null, {}, { "components": {} }] }),
            json!({ "components": [{ "cryptoProperties": { "assetType": 7 } }] }),
        ] {
            assert!(text(&doc).contains("lists no cryptographic asset"));
        }
        let mut deep = json!({ "name": "x" });
        for _ in 0..100 {
            deep = json!({ "components": [deep] });
        }
        assert!(!text(&deep).is_empty());
    }
}
