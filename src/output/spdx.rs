//! SPDX 2.3: the cryptographic assets as packages. (SPDX 2.2.1 is the
//! version published as ISO/IEC 5962:2021.)
//!
//! SPDX has no model of its own for cryptographic assets. Each asset is
//! written as a package with the purpose `OTHER`; what CycloneDX keeps in
//! `cryptoProperties` is carried, whole, in an annotation of the package, so
//! nothing is lost and a tool can read it back. The findings of an asset are
//! annotations as well, and the links between assets are `DEPENDS_ON`
//! relationships. That a library implements an algorithm has no type of its
//! own in SPDX 2.3: it is `OTHER` with a comment, as the specification has it
//! for a relationship that it does not define.

use super::parts::{self, CryptoParts};
use crate::about::system::{cpe_form, Cpe};
use std::collections::BTreeMap;

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// The start of the identifier of every SPDX element this tool writes.
pub const ID_PREFIX: &str = "SPDXRef-qnsqy-cbom-";
/// The annotation that carries an asset's CycloneDX component.
pub const COMPONENT_ANNOTATION: &str = "qnsqy-cbom:component=";
/// The annotation that carries one finding.
pub const FINDING_ANNOTATION: &str = "qnsqy-cbom:finding=";

/// The kinds in the references of this tool.
const OWN_KINDS: &[&str] = &[
    "algorithm",
    "by-name",
    "certificate",
    "certificate-request",
    "ciphertext",
    "forbidden-certificates",
    "keystore",
    "library",
    "private-key",
    "program",
    "protocol",
    "public-key",
    "revocation-list",
    "secret-key",
    "signature",
    "ssh-certificate",
    "uefi-list",
    "windows-store",
];

/// The SPDX identifier of the package that stands for what was scanned.
#[must_use]
pub fn root_id() -> String {
    format!("{ID_PREFIX}scan")
}

/// The SPDX identifier for a CycloneDX `bom-ref`. SPDX allows letters,
/// digits, `.` and `-`: other characters become `-`, and a short hash of
/// the reference is added when that could make two references alike.
#[must_use]
pub fn spdx_id(bom_ref: &str) -> String {
    let mut lossy = false;
    let cleaned: String = bom_ref
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                c
            } else {
                lossy |= c != '/';
                '-'
            }
        })
        .collect();
    // The references of this tool have the shape `crypto/<kind>/<name>`:
    // only that shape is taken as it is. In any other reference a dash and a
    // slash would be alike.
    let own = bom_ref
        .strip_prefix("crypto/")
        .and_then(|rest| rest.split_once('/'))
        .is_some_and(|(kind, name)| OWN_KINDS.contains(&kind) && !name.contains('/'));
    if lossy || !own || bom_ref.contains("--") {
        let hash = crate::parse::hex(&Sha256::digest(bom_ref.as_bytes()));
        format!("{ID_PREFIX}{cleaned}-{}", hash.get(..12).unwrap_or(&hash))
    } else {
        format!("{ID_PREFIX}{cleaned}")
    }
}

/// A person or an organisation, in the words of SPDX 2.3, 6.8: "Person: name
/// (address)".
fn party(kind: &str, who: &crate::about::Author) -> String {
    match &who.email {
        Some(email) => format!("{kind}: {} ({email})", who.name),
        None => format!("{kind}: {}", who.name),
    }
}

/// How this tool names itself as the creator of SPDX data.
#[must_use]
pub fn creator() -> String {
    format!("Tool: {}-{}", crate::TOOL_NAME, crate::TOOL_VERSION)
}

fn annotation(timestamp: &str, comment: String) -> Value {
    json!({
        "annotationDate": timestamp,
        "annotationType": "OTHER",
        "annotator": creator(),
        "comment": comment
    })
}

/// What is known of an asset, as annotations of a package: its CycloneDX
/// description, and each finding.
pub(crate) fn notes(component: &Value, timestamp: &str) -> Vec<Value> {
    let mut out = vec![annotation(
        timestamp,
        format!("{COMPONENT_ANNOTATION}{component}"),
    )];
    for finding in parts::properties(component, "qnsqy-cbom:finding") {
        out.push(annotation(
            timestamp,
            format!("{FINDING_ANNOTATION}{finding}"),
        ));
    }
    out
}

/// One cryptographic asset as an SPDX package.
fn package(component: &Value, timestamp: &str) -> Option<Value> {
    let reference = parts::bom_ref(component)?;
    let name = component.get("name").and_then(Value::as_str)?;
    let kind = component
        .pointer("/cryptoProperties/assetType")
        .or_else(|| component.get("type"))
        .and_then(Value::as_str)
        .unwrap_or("cryptographic asset");
    let places: Vec<String> = component
        .pointer("/evidence/occurrences")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter_map(|o| {
                    let location = o.get("location").and_then(Value::as_str)?;
                    Some(match o.get("line").and_then(Value::as_u64) {
                        Some(line) => format!("{location}:{line}"),
                        None => location.to_string(),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let shown: Vec<&str> = places.iter().take(5).map(String::as_str).collect();
    let mut comment = format!("Cryptographic asset ({kind}) found by a scan of files.");
    if !shown.is_empty() {
        comment.push_str(" Found at: ");
        comment.push_str(&shown.join(", "));
        if places.len() > shown.len() {
            comment.push_str(&format!(", and {} more places", places.len() - shown.len()));
        }
        comment.push('.');
    }
    let mut out = json!({
        "SPDXID": spdx_id(reference),
        "name": name,
        "downloadLocation": "NOASSERTION",
        "filesAnalyzed": false,
        "primaryPackagePurpose": "OTHER",
        "summary": format!("Cryptographic asset: {kind}"),
        "comment": comment,
        "annotations": notes(component, timestamp)
    });
    if let (Some(text), Some(map)) = (
        component.get("description").and_then(Value::as_str),
        out.as_object_mut(),
    ) {
        map.insert("description".to_string(), json!(text));
    }
    // A library that a package file names (SPDX 2.3, annex F.3.5).
    if let (Some(purl), Some(map)) = (
        component.get("purl").and_then(Value::as_str),
        out.as_object_mut(),
    ) {
        map.insert(
            "externalRefs".to_string(),
            json!([{
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": purl
            }]),
        );
        if let Some(version) = component.get("version").and_then(Value::as_str) {
            map.insert("versionInfo".to_string(), json!(version));
        }
    }
    Some(out)
}

/// The archives that this tool counted and did not open, as a sentence.
fn not_opened(parts: &CryptoParts) -> String {
    let counts: Vec<String> = parts
        .properties
        .iter()
        .filter_map(|p| {
            let kind = p
                .get("name")
                .and_then(Value::as_str)?
                .strip_prefix("qnsqy-cbom:scan.notOpened.")?;
            Some(format!(
                "{kind}: {}",
                p.get("value").and_then(Value::as_str)?
            ))
        })
        .collect();
    if counts.is_empty() {
        String::new()
    } else {
        format!(
            " Archives of kinds this tool does not open ({}). What is inside them was not examined.",
            counts.join(", ")
        )
    }
}

/// What each policy is that the result was judged by, as sentences. A list
/// that is passed says less than it seems to.
fn policies(parts: &CryptoParts) -> String {
    let says = |property: &Value| {
        let name = property.get("name")?.as_str()?;
        name.strip_prefix("qnsqy-cbom:scan.policy.")?;
        let value = property.get("value")?.as_str()?;
        Some(format!(" Judged by the policy {value}."))
    };
    parts.properties.iter().filter_map(says).collect()
}

/// What an option left out, the links that were not followed, what was not opened, and the files that
/// are lists themselves, as sentences.
fn passed_over(parts: &CryptoParts) -> String {
    let value = |name: &str| {
        parts
            .properties
            .iter()
            .find(|p| p.get("name").and_then(Value::as_str) == Some(name))
            .and_then(|p| p.get("value").and_then(Value::as_str))
    };
    let counted = |name: &str| value(name).filter(|count| *count != "0");
    let left_out = super::left_out_where(|name| value(&format!("qnsqy-cbom:scan.option.{name}")))
        .map(|statement| format!(" {statement}"));
    let links = counted("qnsqy-cbom:scan.linksNotFollowed")
        .map(|count| format!(" {count} links were not followed."));
    let special = counted("qnsqy-cbom:scan.specialFilesSkipped")
        .map(|count| format!(" Pipes, sockets and devices that were not opened: {count}."));
    let binary = counted("qnsqy-cbom:scan.binaryNotSearched").map(|count| {
        let words = super::NOT_SEARCHED;
        format!(" Binary files of a form that no reader knows: {count}. {words}")
    });
    let lists = value("qnsqy-cbom:scan.listsReadBy").map(|statement| format!(" {statement}"));
    let left = value(&format!(
        "qnsqy-cbom:scan.option.{}",
        crate::ingest::SUITES_LEFT_WHOLE
    ))
    .and_then(|count| count.parse().ok());
    let limits: String = parts
        .properties
        .iter()
        .filter(|p| p.get("name").and_then(Value::as_str) == Some("qnsqy-cbom:scan.limitReached"))
        .filter_map(|p| p.get("value").and_then(Value::as_str))
        .map(|limit| {
            let words = crate::limits::hit::words_with(limit, left);
            format!(" Limit reached: {limit}{words}.")
        })
        .collect();
    [left_out, links, special, binary, lists, Some(limits)]
        .into_iter()
        .flatten()
        .collect()
}

/// What was read of compiled programs, as a sentence.
fn programs(parts: &CryptoParts) -> String {
    parts
        .properties
        .iter()
        .find(|p| p.get("name").and_then(Value::as_str) == Some("qnsqy-cbom:scan.programsReadBy"))
        .and_then(|p| p.get("value").and_then(Value::as_str))
        .map(|statement| format!(" {statement}"))
        .unwrap_or_default()
}

/// What was read of program code and of package files, and what was not, as
/// sentences.
fn code_read(parts: &CryptoParts) -> String {
    let statement = |name: &str| {
        parts
            .properties
            .iter()
            .find(|p| p.get("name").and_then(Value::as_str) == Some(name))
            .and_then(|p| p.get("value").and_then(Value::as_str))
            .map(|statement| format!(" {statement}"))
            .unwrap_or_default()
    };
    let read = statement("qnsqy-cbom:scan.codeReadBy");
    let packages = statement("qnsqy-cbom:scan.packagesReadBy");
    let languages: BTreeMap<String, u64> = parts
        .properties
        .iter()
        .filter_map(|p| {
            let language = p
                .get("name")
                .and_then(Value::as_str)?
                .strip_prefix("qnsqy-cbom:scan.codeNotRead.")?;
            let count = p.get("value").and_then(Value::as_str)?.parse().ok()?;
            Some((language.to_string(), count))
        })
        .collect();
    match crate::readers::code::not_read(&languages) {
        Some(languages) => format!("{read} Not covered: {languages}.{packages}"),
        None => format!("{read}{packages}"),
    }
}

/// The packages of the assets, in the order of the components.
#[must_use]
pub fn packages(parts: &CryptoParts, timestamp: &str) -> Vec<Value> {
    parts
        .components
        .iter()
        .filter_map(|c| package(c, timestamp))
        .collect()
}

fn relationship(from: &str, kind: &str, to: &str) -> Value {
    json!({ "spdxElementId": from, "relationshipType": kind, "relatedSpdxElement": to })
}

/// The relationships among the assets, and from `container` to the assets
/// no other asset points at. An asset that is a package of the document
/// already has the identifier that it is `held` under.
#[must_use]
pub fn relationships(
    parts: &CryptoParts,
    held: &BTreeMap<String, String>,
    container: &str,
    container_kind: &str,
) -> Vec<Value> {
    let id = |reference: &str| {
        let held = held.get(reference).cloned();
        held.unwrap_or_else(|| spdx_id(reference))
    };
    let mut out: Vec<Value> = parts
        .top_level
        .iter()
        .map(|reference| relationship(container, container_kind, &id(reference)))
        .collect();
    for entry in &parts.dependencies {
        let Some(from) = entry.get("ref").and_then(Value::as_str) else {
            continue;
        };
        for (member, kind) in [("dependsOn", "DEPENDS_ON"), ("provides", "OTHER")] {
            for to in entry
                .get(member)
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
            {
                let mut link = relationship(&id(from), kind, &id(to));
                if kind == "OTHER" {
                    if let Some(map) = link.as_object_mut() {
                        map.insert("comment".to_string(), json!("implements"));
                    }
                }
                out.push(link);
            }
        }
    }
    out
}

/// The settings files that name cryptography in a form that this tool does not
/// read, as one sentence for the package that stands for what was scanned.
fn not_understood(parts: &CryptoParts) -> String {
    let files: Vec<&str> = parts
        .properties
        .iter()
        .filter(|p| {
            p.get("name").and_then(Value::as_str) == Some("qnsqy-cbom:scan.notUnderstoodPath")
        })
        .filter_map(|p| p.get("value").and_then(Value::as_str))
        .collect();
    if files.is_empty() {
        String::new()
    } else {
        format!(" Not read: {}.", files.join("; "))
    }
}

/// An operating system as an SPDX package.
fn system_package(component: &Value) -> Option<Value> {
    let text = |name: &str| component.get(name).and_then(Value::as_str);
    let mut out = json!({
        "SPDXID": spdx_id(text("bom-ref")?),
        "name": text("name")?,
        "downloadLocation": "NOASSERTION",
        "filesAnalyzed": false,
        "primaryPackagePurpose": "OPERATING_SYSTEM",
        "comment": "The operating system of what was scanned, as its own file names it."
    });
    let map = out.as_object_mut()?;
    if let Some(version) = text("version") {
        map.insert("versionInfo".to_string(), json!(version));
    }
    let kind = text("cpe").and_then(|name| match cpe_form(name)? {
        Cpe::Uri => Some("cpe22Type"),
        Cpe::Formatted => Some("cpe23Type"),
    });
    if let (Some(kind), Some(name)) = (kind, text("cpe")) {
        map.insert(
            "externalRefs".to_string(),
            json!([{
                "referenceCategory": "SECURITY",
                "referenceType": kind,
                "referenceLocator": name
            }]),
        );
    }
    Some(out)
}

/// A CBOM as an SPDX 2.3 document of its own. `namespace` must be a URI
/// that no other document uses.
#[must_use]
pub fn document(parts: &CryptoParts, timestamp: &str, namespace: &str) -> Value {
    let root = root_id();
    let mut scanned = json!({
        "SPDXID": root,
        "name": parts.root_name,
        "downloadLocation": "NOASSERTION",
        "filesAnalyzed": false,
        "primaryPackagePurpose": "OTHER",
        "comment": format!(
            "What was scanned. The other packages of this document are the cryptographic assets found in it. {}{}",
            if parts.incomplete {
                "The scan is known to be incomplete."
            } else {
                "A scan of files does not prove that no other cryptography is present."
            },
            not_understood(parts)
                + &not_opened(parts)
                + &passed_over(parts)
                + &code_read(parts)
                + &programs(parts)
                + &policies(parts)
        )
    });
    let about = &parts.about;
    if let Some(map) = scanned.as_object_mut() {
        if let Some(version) = &about.version {
            map.insert("versionInfo".to_string(), json!(version));
        }
        // "From where or whom the package originally came" (7.6). Who
        // supplies it, which may be another, was not said.
        if let Some(producer) = &about.producer {
            map.insert(
                "originator".to_string(),
                json!(party("Organization", producer)),
            );
        }
        // The form of 7.7 for a place in a version control system.
        if let Some((url, commit)) = &parts.repository {
            map.insert(
                "downloadLocation".to_string(),
                json!(format!("git+{url}@{commit}")),
            );
        }
    }
    let mut package_list = vec![scanned];
    package_list.extend(packages(parts, timestamp));
    let mut relationship_list = vec![relationship("SPDXRef-DOCUMENT", "DESCRIBES", &root)];
    relationship_list.extend(relationships(parts, &BTreeMap::new(), &root, "CONTAINS"));
    for system in &parts.systems {
        if let Some(package) = system_package(system) {
            if let Some(id) = package.get("SPDXID").and_then(Value::as_str) {
                relationship_list.push(relationship(&root, "CONTAINS", id));
            }
            package_list.push(package);
        }
    }
    let mut creators = vec![creator()];
    creators.extend(about.authors.iter().map(|author| party("Person", author)));
    let organization = about.organization.iter();
    creators.extend(organization.map(|maker| party("Organization", maker)));
    json!({
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": format!("Cryptography inventory of {}", parts.root_name),
        "documentNamespace": namespace,
        "creationInfo": {
            "created": timestamp,
            "creators": creators,
            "comment": "Cryptography Bill of Materials. Each cryptographic asset is a package; its CycloneDX description is in an annotation of the package."
        },
        "packages": package_list,
        "relationships": relationship_list
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AlgorithmSpec, Basis, Family, Found, Inventory, Occurrence};
    use crate::output::cyclonedx::SpecVersion;
    use crate::readers::keys::{self, KeyProtection};
    use crate::validate::{self, Schema};

    fn sample() -> CryptoParts {
        let mut found = Found::new();
        let facts = keys::bare_facts(AlgorithmSpec::new(Family::Rsa).bits(1024), Basis::Read);
        keys::emit_private_key(
            &mut found,
            &facts,
            "PKCS#8",
            KeyProtection::Clear,
            b"filler",
            &Occurrence::at("keys/old.key").line(1),
        );
        let mut inv = Inventory::new(100);
        inv.absorb(found);
        inv.scan.roots.push("project".to_string());
        inv.finish();
        crate::assess::assess(&mut inv);
        CryptoParts::from_inventory(&inv, SpecVersion::V1_7, None, false)
    }

    #[test]
    fn the_document_meets_the_spdx_schema() {
        let doc = document(
            &sample(),
            "2026-01-01T00:00:00Z",
            "urn:uuid:00000000-0000-4000-8000-000000000000",
        );
        let errors = validate::errors(&doc, Schema::Spdx23).unwrap();
        assert!(errors.is_empty(), "{errors:?}");
        let packages = doc["packages"].as_array().unwrap();
        // The scan, the key and its algorithm.
        assert_eq!(packages.len(), 3);
        let key = packages
            .iter()
            .find(|p| p["name"] == "RSA-1024 private key")
            .unwrap();
        assert!(key["SPDXID"]
            .as_str()
            .unwrap()
            .starts_with("SPDXRef-qnsqy-cbom-crypto-private-key-"));
        assert_eq!(key["comment"], "Cryptographic asset (related-crypto-material) found by a scan of files. Found at: keys/old.key:1.");
        let notes: Vec<&str> = key["annotations"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a["comment"].as_str().unwrap())
            .collect();
        assert!(notes[0].starts_with("qnsqy-cbom:component={"));
        assert!(notes
            .iter()
            .any(|n| n.starts_with("qnsqy-cbom:finding=weak/key-size")));
        // The component in the annotation reads back as JSON.
        let carried: Value =
            serde_json::from_str(notes[0].strip_prefix(COMPONENT_ANNOTATION).unwrap()).unwrap();
        assert_eq!(carried["name"], "RSA-1024 private key");
    }

    #[test]
    fn relationships_follow_the_dependencies() {
        let doc = document(
            &sample(),
            "2026-01-01T00:00:00Z",
            "urn:uuid:00000000-0000-4000-8000-000000000000",
        );
        let list = doc["relationships"].as_array().unwrap();
        let kinds: Vec<&str> = list
            .iter()
            .map(|r| r["relationshipType"].as_str().unwrap())
            .collect();
        assert_eq!(kinds, vec!["DESCRIBES", "CONTAINS", "DEPENDS_ON"]);
        assert_eq!(list[0]["spdxElementId"], "SPDXRef-DOCUMENT");
        assert_eq!(list[1]["spdxElementId"], "SPDXRef-qnsqy-cbom-scan");
        assert_eq!(
            list[2]["relatedSpdxElement"],
            "SPDXRef-qnsqy-cbom-crypto-algorithm-rsa-1024"
        );
    }

    #[test]
    fn identifiers_use_only_what_spdx_allows_and_stay_distinct() {
        assert_eq!(
            spdx_id("crypto/algorithm/aes-256-gcm"),
            "SPDXRef-qnsqy-cbom-crypto-algorithm-aes-256-gcm"
        );
        let a = spdx_id("crypto/algorithm/a_b");
        let b = spdx_id("crypto/algorithm/a+b");
        assert_ne!(a, b);
        for id in [&a, &b, &spdx_id("x y/é")] {
            assert!(id
                .strip_prefix("SPDXRef-")
                .unwrap()
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-'));
        }
        assert_ne!(spdx_id("a/b"), spdx_id("a--b"));
        assert_ne!(spdx_id("a/b-c/d"), spdx_id("a/b/c-d"));
        assert_ne!(
            spdx_id("crypto/private-key/a"),
            spdx_id("crypto/private/key-a")
        );
    }
}
