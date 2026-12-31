//! The cryptographic content of a CBOM as CycloneDX parts.
//!
//! A scan gives these parts, and so does a CBOM this tool wrote earlier.
//! Merging into an SBOM, writing SPDX and comparing two scans all work on
//! the parts, so each of them works the same on a fresh scan and on a
//! stored CBOM.

use super::cyclonedx::{self, SpecVersion, MANAGED_PROPERTY, PROPERTY_PREFIX, ROOT_REF};
use crate::about::{About, Author};
use crate::error::{Error, Result};
use crate::model::Inventory;
use serde_json::{json, Value};
use std::collections::BTreeSet;

/// The property of a component that a merge of this tool added to an SBOM. A
/// component of the SBOM itself never has it, also when this tool assessed
/// it or wrote its properties.
pub const ADDED_PROPERTY: &str = "qnsqy-cbom:merge.added";
/// The start of the names of what is noted of a merge in the metadata.
const MERGE_NOTE: &str = "qnsqy-cbom:merge.";
/// How deep components may lie in components.
const MAX_NESTING: usize = 64;

/// The parts of a CBOM that this tool wrote.
#[derive(Debug, Clone)]
pub struct CryptoParts {
    /// The CycloneDX version the components are written in
    pub spec: SpecVersion,
    /// The cryptographic assets, as CycloneDX components
    pub components: Vec<Value>,
    /// The dependency entries among them
    pub dependencies: Vec<Value>,
    /// The assets that what was scanned depends on directly: those no other
    /// asset points at, and those also found in a place without an entry
    pub top_level: Vec<String>,
    /// The findings as CycloneDX vulnerabilities, when asked for
    pub vulnerabilities: Vec<Value>,
    /// What the scan covered, as properties
    pub properties: Vec<Value>,
    /// This tool, as a CycloneDX component
    pub tool: Value,
    /// Whether the scan is known to be incomplete
    pub incomplete: bool,
    /// A name for what was scanned
    pub root_name: String,
    /// What else is known of it: its version, the producer, and who made the
    /// document
    pub about: About,
    /// The operating systems of what was scanned, as CycloneDX components
    pub systems: Vec<Value>,
    /// The address and the commit of a scanned repository
    pub repository: Option<(String, String)>,
    /// The stages of a life cycle that the facts come from
    pub phases: Vec<String>,
}

/// The value of a property of a component.
#[must_use]
pub fn property<'a>(component: &'a Value, name: &str) -> Option<&'a str> {
    component
        .get("properties")?
        .as_array()?
        .iter()
        .find(|p| p.get("name").and_then(Value::as_str) == Some(name))
        .and_then(|p| p.get("value"))
        .and_then(Value::as_str)
}

/// Every value of a property that may be given several times.
#[must_use]
pub fn properties<'a>(component: &'a Value, name: &str) -> Vec<&'a str> {
    component
        .get("properties")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter(|p| p.get("name").and_then(Value::as_str) == Some(name))
                .filter_map(|p| p.get("value").and_then(Value::as_str))
                .collect()
        })
        .unwrap_or_default()
}

/// Whether a component was written by this tool.
#[must_use]
pub fn is_managed(component: &Value) -> bool {
    property(component, MANAGED_PROPERTY) == Some("true")
}

/// Whether a component is a cryptographic asset, or a library of
/// cryptography that this tool found in a compiled program.
#[must_use]
pub fn is_asset(component: &Value) -> bool {
    component.get("type").and_then(Value::as_str) == Some("cryptographic-asset")
        || is_own_library(component)
}

/// Whether a component is a library that this tool found in a compiled
/// program. The other libraries of a document are no cryptographic assets.
#[must_use]
pub fn is_own_library(component: &Value) -> bool {
    component.get("type").and_then(Value::as_str) == Some("library")
        && is_managed(component)
        && property(
            component,
            &format!("{PROPERTY_PREFIX}{}", cyclonedx::LIBRARY),
        )
        .is_some()
}

/// Whether a merge of this tool added the component to the SBOM it is in.
#[must_use]
pub fn is_added(component: &Value) -> bool {
    is_asset(component) && property(component, ADDED_PROPERTY) == Some("true")
}

/// The assets that this tool wrote or assessed, in a list of components and
/// in the lists inside. An asset that lies in another component is taken out
/// of it: the parts are one list.
fn gather(list: Option<&Value>, depth: usize, out: &mut Vec<Value>) {
    if depth > MAX_NESTING {
        return;
    }
    for component in list.and_then(Value::as_array).into_iter().flatten() {
        if is_asset(component) && is_managed(component) {
            let mut asset = component.clone();
            if let Some(members) = asset.as_object_mut() {
                members.remove("components");
                if let Some(Value::Array(properties)) = members.get_mut("properties") {
                    properties
                        .retain(|p| p.get("name").and_then(Value::as_str) != Some(ADDED_PROPERTY));
                }
            }
            out.push(asset);
        }
        gather(component.get("components"), depth.saturating_add(1), out);
    }
}

/// Whether a list of components or a list inside it has a cryptographic asset.
/// What lies too deep to be looked at counts as one.
fn has_an_asset(list: &[Value], depth: usize) -> bool {
    depth > MAX_NESTING
        || list.iter().any(|component| {
            let inside = component.get("components").and_then(Value::as_array);
            is_asset(component) || inside.is_some_and(|list| has_an_asset(list, depth + 1))
        })
}

/// This tool among those that a document names as its makers.
fn own_tool(doc: &Value) -> Option<&Value> {
    let tools = doc.pointer("/metadata/tools/components")?.as_array()?;
    let own = |tool: &&Value| tool.get("name").and_then(Value::as_str) == Some(crate::TOOL_NAME);
    tools.iter().find(own)
}

/// Whether a document is a list of this tool that holds no cryptographic
/// asset, as a scan writes it that found none.
fn is_empty_list(doc: &Value) -> bool {
    let components = doc.get("components").and_then(Value::as_array);
    own_tool(doc).is_some() && components.is_some_and(|list| !has_an_asset(list, 0))
}

/// The `bom-ref` of a component.
#[must_use]
pub fn bom_ref(component: &Value) -> Option<&str> {
    component.get("bom-ref").and_then(Value::as_str)
}

fn strings(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

impl CryptoParts {
    /// The parts of a scan.
    #[must_use]
    pub fn from_inventory(
        inv: &Inventory,
        spec: SpecVersion,
        tool_sha256: Option<&str>,
        with_vulnerabilities: bool,
    ) -> Self {
        let mut dependencies = Vec::new();
        let mut top_level = Vec::new();
        for entry in cyclonedx::dependencies(inv, Some(ROOT_REF)) {
            if entry.get("ref").and_then(Value::as_str) == Some(ROOT_REF) {
                top_level = strings(entry.get("dependsOn"));
            } else {
                dependencies.push(entry);
            }
        }
        let repository = match inv.scan.repositories.as_slice() {
            [one] => one
                .url()
                .zip(one.commit.as_deref())
                .map(|(url, commit)| (url.to_string(), commit.to_string())),
            _ => None,
        };
        Self {
            spec,
            components: cyclonedx::components(inv, spec),
            dependencies,
            top_level,
            vulnerabilities: if with_vulnerabilities {
                cyclonedx::vulnerabilities(inv)
            } else {
                Vec::new()
            },
            properties: cyclonedx::scan_properties(inv),
            tool: cyclonedx::tool_component(tool_sha256),
            incomplete: inv.scan.is_incomplete(),
            root_name: cyclonedx::root_name(inv),
            about: inv.scan.about.clone(),
            systems: cyclonedx::systems(inv),
            repository,
            phases: crate::about::phases(inv)
                .into_iter()
                .map(str::to_string)
                .collect(),
        }
    }

    /// The parts of a CycloneDX document that holds assets this tool wrote:
    /// a CBOM of its own, or an SBOM a CBOM was merged into.
    ///
    /// # Errors
    ///
    /// When the document is not CycloneDX 1.6 or 1.7, or holds no asset
    /// written by this tool and is no empty list of it.
    pub fn from_document(doc: &Value, what: &str) -> Result<Self> {
        let spec = doc
            .get("specVersion")
            .and_then(Value::as_str)
            .and_then(SpecVersion::parse)
            .filter(|_| doc.get("bomFormat").and_then(Value::as_str) == Some("CycloneDX"))
            .ok_or_else(|| Error::invalid(what, "not a CycloneDX 1.6 or 1.7 document"))?;
        if let Some(duplicate) = crate::validate::repeated_refs(doc).first() {
            return Err(Error::invalid(
                what,
                format!("repeated component or service identifier {duplicate:?}"),
            ));
        }
        let mut components: Vec<Value> = Vec::new();
        gather(doc.get("components"), 0, &mut components);
        if components.is_empty() && !is_empty_list(doc) {
            return Err(Error::invalid(
                what,
                "it holds no cryptographic asset written by this tool. A CBOM of another tool is read \
                 with the assess command, and its result can be merged and compared",
            ));
        }
        let own: BTreeSet<&str> = components.iter().filter_map(bom_ref).collect();
        let mut dependencies = Vec::new();
        let mut pointed_at: BTreeSet<String> = BTreeSet::new();
        for entry in doc
            .get("dependencies")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let Some(reference) = entry.get("ref").and_then(Value::as_str) else {
                continue;
            };
            if own.contains(reference) {
                // A link to a component that is no asset leads out of the
                // parts.
                let mut entry = entry.clone();
                for member in ["dependsOn", "provides"] {
                    if let Some(Value::Array(links)) = entry.get_mut(member) {
                        links.retain(|to| to.as_str().is_some_and(|to| own.contains(to)));
                        pointed_at
                            .extend(links.iter().filter_map(Value::as_str).map(str::to_string));
                    }
                }
                dependencies.push(entry);
            }
        }
        // What the document is about may depend on an asset that another one
        // points at as well.
        let about = doc
            .pointer("/metadata/component")
            .and_then(bom_ref)
            .unwrap_or(ROOT_REF);
        let needed: BTreeSet<&str> = doc
            .get("dependencies")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|entry| entry.get("ref").and_then(Value::as_str) == Some(about))
            .filter_map(|entry| entry.get("dependsOn").and_then(Value::as_array))
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        let top_level: Vec<String> = own
            .iter()
            .filter(|r| {
                let name: &str = r;
                needed.contains(name) || !pointed_at.contains(name)
            })
            .map(|r| (*r).to_string())
            .collect();
        let vulnerabilities: Vec<Value> = doc
            .get("vulnerabilities")
            .and_then(Value::as_array)
            .map(|list| {
                list.iter()
                    .filter(|v| {
                        v.pointer("/source/name").and_then(Value::as_str) == Some(crate::TOOL_NAME)
                    })
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        let properties: Vec<Value> = doc
            .pointer("/metadata/properties")
            .and_then(Value::as_array)
            .map(|list| {
                list.iter()
                    .filter(|p| {
                        p.get("name").and_then(Value::as_str).is_some_and(|n| {
                            n.starts_with(PROPERTY_PREFIX) && !n.starts_with(MERGE_NOTE)
                        })
                    })
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        let tool = own_tool(doc)
            .cloned()
            .unwrap_or_else(|| cyclonedx::tool_component(None));
        let scan_property = |name: &str| {
            let full = format!("{PROPERTY_PREFIX}{name}");
            properties
                .iter()
                .find(|p| p.get("name").and_then(Value::as_str) == Some(full.as_str()))
                .and_then(|p| p.get("value"))
                .and_then(Value::as_str)
                .map(str::to_string)
        };
        let incomplete = scan_property("scan.complete").as_deref() == Some("no");
        let root_name = scan_property("scan.root").unwrap_or_else(|| "scan".to_string());
        // In an SBOM that a CBOM was merged into, they are the SBOM's.
        let phases: Vec<String> = doc
            .pointer("/metadata/lifecycles")
            .and_then(Value::as_array)
            .filter(|_| about == ROOT_REF)
            .into_iter()
            .flatten()
            .filter_map(|one| one.get("phase").and_then(Value::as_str))
            .map(str::to_string)
            .collect();
        // Who made that document is not who makes one from it.
        let of_root = |path: &str| {
            doc.pointer(&format!("/metadata/component/{path}"))
                .and_then(Value::as_str)
                .map(str::to_string)
        };
        let about = About {
            version: of_root("version"),
            producer: of_root("manufacturer/name").map(|name| Author {
                name,
                email: of_root("manufacturer/contact/0/email"),
            }),
            ..About::default()
        };
        let systems: Vec<Value> = doc
            .get("components")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|c| bom_ref(c).is_some_and(|r| r.starts_with(cyclonedx::SYSTEM_REF)))
            .cloned()
            .collect();
        Ok(Self {
            spec,
            components,
            dependencies,
            top_level,
            vulnerabilities,
            properties,
            tool,
            incomplete,
            root_name,
            about,
            systems,
            repository: None,
            phases,
        })
    }

    /// The same parts, each component with the mark of a merge.
    #[must_use]
    pub fn as_added(&self) -> Self {
        let mut added = self.clone();
        for component in &mut added.components {
            let mark = json!({ "name": ADDED_PROPERTY, "value": "true" });
            let Some(members) = component.as_object_mut() else {
                continue;
            };
            match members.get_mut("properties") {
                Some(Value::Array(properties)) => properties.push(mark),
                _ => {
                    members.insert("properties".to_string(), Value::Array(vec![mark]));
                }
            }
        }
        added
    }

    /// The identifiers of the components.
    #[must_use]
    pub fn references(&self) -> BTreeSet<&str> {
        self.components.iter().filter_map(bom_ref).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AlgorithmSpec, Basis, Family, Found, Occurrence};
    use crate::output::cyclonedx::CdxOptions;
    use crate::readers::keys::{self, KeyProtection};

    fn sample() -> Inventory {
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
        inv
    }

    #[test]
    fn a_scan_and_its_own_cbom_give_the_same_parts() {
        let inv = sample();
        let fresh = CryptoParts::from_inventory(&inv, SpecVersion::V1_7, None, true);
        assert_eq!(fresh.components.len(), 2);
        assert_eq!(fresh.top_level.len(), 1);
        assert_eq!(fresh.dependencies.len(), 1);
        assert!(!fresh.vulnerabilities.is_empty());
        let doc = cyclonedx::document(
            &inv,
            &CdxOptions {
                spec: SpecVersion::V1_7,
                serial: "urn:uuid:00000000-0000-4000-8000-000000000000".to_string(),
                timestamp: "2026-01-01T00:00:00Z".to_string(),
                tool_sha256: None,
                findings_as_vulnerabilities: true,
            },
        );
        let stored = CryptoParts::from_document(&doc, "test").unwrap();
        assert_eq!(stored.components, fresh.components);
        assert_eq!(stored.dependencies, fresh.dependencies);
        assert_eq!(stored.top_level, fresh.top_level);
        assert_eq!(stored.vulnerabilities, fresh.vulnerabilities);
        assert_eq!(stored.properties, fresh.properties);
        assert_eq!(stored.root_name, "project");
        assert_eq!(stored.spec, SpecVersion::V1_7);
    }

    #[test]
    fn an_asset_inside_another_component_is_one_of_the_parts() {
        let own = |reference: &str, inside: Value| {
            json!({ "type": "cryptographic-asset", "bom-ref": reference, "name": reference,
                    "properties": [{ "name": MANAGED_PROPERTY, "value": "true" }],
                    "components": inside })
        };
        let doc = json!({
            "bomFormat": "CycloneDX", "specVersion": "1.6",
            "components": [
                { "type": "application", "bom-ref": "app", "name": "app", "components": [
                    own("a", json!([own("b", json!([]))])),
                    { "type": "library", "bom-ref": "lib", "name": "lib",
                      "properties": [{ "name": MANAGED_PROPERTY, "value": "true" }] }
                ] },
                own("c", json!([]))
            ],
            "dependencies": [
                { "ref": "a", "dependsOn": ["b", "lib"] },
                { "ref": "app", "dependsOn": ["c"] }
            ]
        });
        let parts = CryptoParts::from_document(&doc, "x").unwrap();
        let names: Vec<&str> = parts.components.iter().filter_map(bom_ref).collect();
        assert_eq!(names, ["a", "b", "c"]);
        assert!(parts
            .components
            .iter()
            .all(|c| c.get("components").is_none()));
        assert_eq!(
            parts.dependencies,
            [json!({ "ref": "a", "dependsOn": ["b"] })]
        );
        assert_eq!(parts.top_level, ["a", "c"]);
        // The mark of a merge is no part of an asset.
        let marked = parts.as_added();
        assert!(marked.components.iter().all(is_added));
        assert!(!parts.components.iter().any(is_added));
        let doc = json!({ "bomFormat": "CycloneDX", "specVersion": "1.6",
                          "components": marked.components });
        let again = CryptoParts::from_document(&doc, "x").unwrap();
        assert_eq!(again.components, parts.components);
    }

    #[test]
    fn a_document_without_assets_of_this_tool_is_refused() {
        let other = serde_json::json!({
            "bomFormat": "CycloneDX", "specVersion": "1.6",
            "components": [{"type": "library", "name": "left-pad", "version": "1.3.0"}]
        });
        assert!(CryptoParts::from_document(&other, "x").is_err());
        let old = serde_json::json!({"bomFormat": "CycloneDX", "specVersion": "1.4"});
        assert!(CryptoParts::from_document(&old, "x").is_err());
        let spdx = serde_json::json!({"spdxVersion": "SPDX-2.3"});
        assert!(CryptoParts::from_document(&spdx, "x").is_err());
    }

    /// A scan that found nothing wrote a list all the same.
    #[test]
    fn an_empty_list_of_this_tool_has_parts() {
        let nothing = Inventory::new(1);
        for version in [SpecVersion::V1_6, SpecVersion::V1_7] {
            let mut doc = cyclonedx::document(
                &nothing,
                &CdxOptions {
                    spec: version,
                    serial: "urn:uuid:00000000-0000-4000-8000-000000000000".to_string(),
                    timestamp: "2026-01-01T00:00:00Z".to_string(),
                    tool_sha256: None,
                    findings_as_vulnerabilities: true,
                },
            );
            let parts = CryptoParts::from_document(&doc, "x").unwrap();
            assert_eq!(parts.spec, version);
            assert!(parts.components.is_empty() && parts.top_level.is_empty());
            // An asset of somebody else in it: it is no list of this tool.
            let theirs = json!({ "type": "cryptographic-asset", "bom-ref": "a", "name": "a" });
            doc["components"] = json!([{ "type": "application", "name": "app",
                                         "components": [theirs] }]);
            assert!(CryptoParts::from_document(&doc, "x").is_err());
            // The name of the tool alone, without its list.
            doc["components"] = json!("none");
            assert!(CryptoParts::from_document(&doc, "x").is_err());
            doc["components"] = json!([]);
            doc["metadata"]["tools"]["components"][0]["name"] = json!("another");
            assert!(CryptoParts::from_document(&doc, "x").is_err());
        }
    }

    #[test]
    fn properties_are_read_by_name() {
        let c = serde_json::json!({"bom-ref": "a", "properties": [
            {"name": "qnsqy-cbom:managed", "value": "true"},
            {"name": "qnsqy-cbom:finding", "value": "one"},
            {"name": "qnsqy-cbom:finding", "value": "two"}
        ]});
        assert!(is_managed(&c));
        assert_eq!(properties(&c, "qnsqy-cbom:finding"), vec!["one", "two"]);
        assert_eq!(property(&c, "none"), None);
        assert_eq!(bom_ref(&c), Some("a"));
    }
}
