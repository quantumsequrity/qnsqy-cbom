//! Merging the cryptographic assets into an SBOM that already exists, so
//! that software and cryptography are in one file.
//!
//! The SBOM is somebody else's document. The merge adds to it and takes
//! nothing away: every component, dependency and field it had is kept, also
//! a cryptographic asset of its own that this tool assessed. The only things
//! removed are those an earlier merge by this tool added, which carry a mark
//! ([`parts::ADDED_PROPERTY`]). That makes a merge repeatable: merging twice
//! gives the same file as merging once.
//!
//! * The SBOM is checked against its own schema before the merge, and the
//!   result against its schema after it. A file that fails either check is
//!   not written.
//! * A signed SBOM is refused: adding to it would leave a signature that no
//!   longer matches. The user may ask for the signature to be dropped.
//! * CycloneDX describes cryptographic assets from version 1.6 on. An SBOM
//!   in an older version is raised to that of the CBOM, 1.6 or 1.7.
//! * A CBOM of this tool is no SBOM: one CBOM is not merged into another.
//!   Several are joined ([`crate::join`]).
//! * SPDX 2 has no model for cryptographic assets: each becomes a package
//!   that carries its CycloneDX description in an annotation.
//! * A library that the SBOM lists already is not listed a second time
//!   (`held`).

use crate::error::{Error, Result};
use crate::output::cyclonedx::{SpecVersion, PROPERTY_PREFIX, ROOT_REF};
use crate::output::parts::{self, CryptoParts};
use crate::output::spdx;
use crate::validate::{self, Schema};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};

mod held;
use held::Held;

/// What a merge needs besides the two documents.
#[derive(Debug, Clone)]
pub struct MergeOptions {
    /// The time of the merge, RFC 3339
    pub timestamp: String,
    /// Remove the signature of a signed SBOM instead of refusing it
    pub drop_signature: bool,
}

/// The format of an SBOM that a merge can add to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SbomFormat {
    /// CycloneDX JSON, with the schema of its version
    CycloneDx(Schema),
    /// SPDX 2.2 or 2.3 JSON
    Spdx2,
}

/// The format of an SBOM, from its own first fields.
///
/// # Errors
///
/// When the document is not one a merge can add to.
pub fn sbom_format(sbom: &Value, what: &str) -> Result<SbomFormat> {
    match validate::detect(sbom) {
        Some(
            schema @ (Schema::CycloneDx14
            | Schema::CycloneDx15
            | Schema::CycloneDx16
            | Schema::CycloneDx17),
        ) => Ok(SbomFormat::CycloneDx(schema)),
        Some(Schema::Spdx23) => Ok(SbomFormat::Spdx2),
        Some(Schema::Spdx301) => Err(Error::Refused(format!(
            "{what} is an SPDX 3 document. Merging or linking to an SPDX 3 SBOM is not supported. \
             Use a CycloneDX 1.4 to 1.7 or SPDX 2.2 or 2.3 JSON SBOM"
        ))),
        _ => Err(Error::invalid(
            what,
            "not a CycloneDX 1.4 to 1.7 or SPDX 2.2 or 2.3 document in JSON",
        )),
    }
}

/// The CycloneDX version in which the assets must be written to be merged
/// into an SBOM of a schema: the SBOM's own version from 1.6 on, else 1.6.
#[must_use]
pub fn version_for(schema: Schema) -> SpecVersion {
    if schema == Schema::CycloneDx17 {
        SpecVersion::V1_7
    } else {
        SpecVersion::V1_6
    }
}

fn array_of<'a>(map: &'a mut Map<String, Value>, key: &str) -> Option<&'a mut Vec<Value>> {
    let slot = map
        .entry(key.to_string())
        .or_insert_with(|| Value::Array(Vec::new()));
    slot.as_array_mut()
}

fn is_named(value: &Value, name: &str) -> bool {
    value.get("name").and_then(Value::as_str) == Some(name)
}

/// Every `bom-ref` in a document.
fn collect_references<'a>(value: &'a Value, depth: u32, out: &mut BTreeSet<&'a str>) {
    if depth > 64 {
        return;
    }
    match value {
        Value::Object(map) => {
            for (name, child) in map {
                if name == "bom-ref" {
                    if let Some(reference) = child.as_str() {
                        out.insert(reference);
                    }
                } else {
                    collect_references(child, depth + 1, out);
                }
            }
        }
        Value::Array(list) => {
            for child in list {
                collect_references(child, depth + 1, out);
            }
        }
        _ => {}
    }
}

/// The note that a merge raised the version of an SBOM. It stays true.
const RAISED: &str = "merge.raised";
/// The note with the time that the SBOM stated before the first merge.
const TIME_BEFORE: &str = "merge.timeOfSbom";
/// The note with the time of the merge.
const TIME: &str = "merge.time";
/// The note with the stages of a life cycle that the CBOM added.
const PHASES: &str = "merge.phases";
/// Between two stages in [`PHASES`].
const PHASES_SEPARATOR: &str = ", ";

/// What an earlier merge noted under a name.
fn noted(doc: &Map<String, Value>, name: &str) -> Option<String> {
    parts::property(doc.get("metadata")?, &format!("{PROPERTY_PREFIX}{name}")).map(str::to_string)
}

/// The time of the last change (`metadata.timestamp`) and the stages from
/// which the facts of a document come, after a merge. What stood there before
/// is noted: the time in [`TIME_BEFORE`], the added stages in [`PHASES`].
/// Returns the notes.
fn time_and_phases(
    metadata: &mut Map<String, Value>,
    parts: &CryptoParts,
    now: &str,
    earlier: (Option<String>, Option<String>),
) -> Vec<(&'static str, String)> {
    let mut notes = Vec::new();
    let stated = metadata
        .insert("timestamp".to_string(), json!(now))
        .and_then(|time| time.as_str().map(str::to_string));
    // Merged before and not changed since: the time from before the first
    // merge is the one of the SBOM. It can have named none.
    let before = match earlier {
        (Some(merged), before) if stated.as_ref() == Some(&merged) => before,
        _ => stated,
    };
    if let Some(before) = before {
        notes.push((TIME_BEFORE, before));
    }
    let has = |list: &[Value], phase: &str| {
        list.iter()
            .any(|one| one.get("phase").and_then(Value::as_str) == Some(phase))
    };
    if !parts.phases.is_empty() {
        if let Some(list) = array_of(metadata, "lifecycles") {
            let added: Vec<&str> = parts
                .phases
                .iter()
                .map(String::as_str)
                .filter(|phase| !has(list, phase))
                .collect();
            list.extend(added.iter().map(|phase| json!({ "phase": phase })));
            if !added.is_empty() {
                notes.push((PHASES, added.join(PHASES_SEPARATOR)));
            }
        }
    }
    notes
}

/// The `bom-ref` of the component that a CycloneDX document describes.
fn main_component(doc: &Map<String, Value>) -> Option<String> {
    let main = doc.get("metadata")?.pointer("/component/bom-ref")?;
    main.as_str().map(str::to_string)
}

/// The error for a CBOM of this tool in the place of an SBOM.
fn not_an_sbom(what: &str) -> Error {
    Error::Refused(format!(
        "{what} is a CBOM that a scan of this tool wrote, not an SBOM. To join several CBOMs into \
         one, use merge --join; to add this one to an SBOM, give the SBOM first"
    ))
}

/// Take out of a CycloneDX document what an earlier merge added: the assets
/// with the mark of a merge, the links among them and from the main component
/// to them, their findings and what was noted of the scan. A link that
/// somebody else drew to such an asset or from it stays when the asset is
/// added `again`. The components of the SBOM that were `extended` take part in
/// the links and findings of a merge like the assets.
fn remove_earlier_merge(
    doc: &mut Map<String, Value>,
    again: &BTreeSet<&str>,
    extended: &BTreeSet<String>,
) {
    let mut removed: BTreeSet<String> = BTreeSet::new();
    let mut own_assets = false;
    if let Some(Value::Array(list)) = doc.get_mut("components") {
        list.retain(|component| {
            let added = parts::is_added(component);
            if added {
                removed.extend(parts::bom_ref(component).map(str::to_string));
            }
            !added
        });
        own_assets = holds_a_managed_asset(list, 0);
    }
    let main = main_component(doc);
    if let Some(Value::Array(list)) = doc.get_mut("dependencies") {
        list.retain_mut(|entry| {
            let from = entry.get("ref").and_then(Value::as_str);
            let from = from.unwrap_or_default().to_string();
            let ours = removed.contains(&from);
            let by_the_merge = ours || extended.contains(&from) || main.as_ref() == Some(&from);
            let mut left = false;
            for member in ["dependsOn", "provides"] {
                let Some(Value::Array(links)) = entry.get_mut(member) else {
                    continue;
                };
                links.retain(|to| {
                    to.as_str().is_none_or(|to| {
                        let goes = removed.contains(to) || (ours && extended.contains(to));
                        !goes || (!by_the_merge && again.contains(to))
                    })
                });
                left |= !links.is_empty();
                if ours && links.is_empty() {
                    if let Some(entry) = entry.as_object_mut() {
                        entry.remove(member);
                    }
                }
            }
            !ours || (left && again.contains(from.as_str()))
        });
    }
    if let Some(Value::Array(list)) = doc.get_mut("vulnerabilities") {
        list.retain_mut(|v| {
            if v.pointer("/source/name").and_then(Value::as_str) != Some(crate::TOOL_NAME) {
                return true;
            }
            let Some(Value::Array(affects)) = v.get_mut("affects") else {
                return true;
            };
            let before = affects.len();
            affects.retain(|a| {
                let reference = a.get("ref").and_then(Value::as_str);
                reference.is_none_or(|reference| {
                    !removed.contains(reference) && !extended.contains(reference)
                })
            });
            affects.len() == before || !affects.is_empty()
        });
    }
    let added_phases = noted(doc, PHASES).unwrap_or_default();
    if let Some(Value::Object(metadata)) = doc.get_mut("metadata") {
        let mut none_left = false;
        if let Some(Value::Array(list)) = metadata.get_mut("lifecycles") {
            list.retain(|one| {
                let phase = one.get("phase").and_then(Value::as_str);
                phase.is_none_or(|phase| {
                    !added_phases
                        .split(PHASES_SEPARATOR)
                        .any(|added| added == phase)
                })
            });
            none_left = list.is_empty() && !added_phases.is_empty();
        }
        if none_left {
            metadata.remove("lifecycles");
        }
        if let Some(Value::Array(list)) = metadata.get_mut("properties") {
            list.retain(|p| {
                let name = p.get("name").and_then(Value::as_str).unwrap_or_default();
                name.strip_prefix(PROPERTY_PREFIX).is_none_or(|name| {
                    // What an assessment of the SBOM's own assets noted is
                    // the SBOM's, and so is what was left out of it.
                    name == RAISED
                        || name == crate::handed_on::LEFT_OUT
                        || (own_assets && name.starts_with("assessed."))
                })
            });
        }
        match metadata.get_mut("tools") {
            Some(Value::Object(tools)) => {
                if let Some(Value::Array(list)) = tools.get_mut("components") {
                    list.retain(|tool| !is_named(tool, crate::TOOL_NAME));
                }
            }
            Some(Value::Array(list)) => list.retain(|tool| !is_named(tool, crate::TOOL_NAME)),
            _ => {}
        }
    }
}

/// Whether a list of components, or one inside it, holds an asset that this
/// tool wrote or assessed.
fn holds_a_managed_asset(list: &[Value], depth: usize) -> bool {
    depth <= 64
        && list.iter().any(|component| {
            (parts::is_asset(component) && parts::is_managed(component))
                || component
                    .get("components")
                    .and_then(Value::as_array)
                    .is_some_and(|inside| holds_a_managed_asset(inside, depth + 1))
        })
}

/// Name this tool among the tools of a CycloneDX document, in the form the
/// document already uses.
fn add_tool(metadata: &mut Map<String, Value>, tool: &Value) {
    match metadata.get_mut("tools") {
        // The form of CycloneDX 1.4: a list of tools.
        Some(Value::Array(list)) => {
            let mut legacy = Map::new();
            for member in ["name", "version", "hashes"] {
                if let Some(value) = tool.get(member) {
                    legacy.insert(member.to_string(), value.clone());
                }
            }
            list.push(Value::Object(legacy));
        }
        Some(Value::Object(tools)) => {
            if let Some(list) = array_of(tools, "components") {
                list.push(tool.clone());
            }
        }
        _ => {
            metadata.insert("tools".to_string(), json!({ "components": [tool] }));
        }
    }
}

/// The dependency entries of a document, and where the entry of each `ref`
/// stands: a document has one for each.
struct Links<'a> {
    list: &'a mut Vec<Value>,
    at: BTreeMap<String, usize>,
}

impl<'a> Links<'a> {
    fn of(list: &'a mut Vec<Value>) -> Self {
        let mut at = BTreeMap::new();
        for (index, entry) in list.iter().enumerate() {
            if let Some(from) = entry.get("ref").and_then(Value::as_str) {
                at.entry(from.to_string()).or_insert(index);
            }
        }
        Self { list, at }
    }

    /// Add links to the entry of `from`, and the entry when there is none. A
    /// link that is there already is not added.
    fn add(&mut self, from: &str, member: &str, to: &[Value]) {
        let next = self.list.len();
        let index = *self.at.entry(from.to_string()).or_insert(next);
        if index == next {
            self.list.push(json!({ "ref": from }));
        }
        let entry = self.list.get_mut(index).and_then(Value::as_object_mut);
        let Some(links) = entry.and_then(|entry| array_of(entry, member)) else {
            return;
        };
        let mut have: BTreeSet<String> = links
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect();
        for link in to {
            if link
                .as_str()
                .is_some_and(|name| have.insert(name.to_string()))
            {
                links.push(link.clone());
            }
        }
    }
}

fn merge_cyclonedx(
    mut sbom: Value,
    schema: Schema,
    parts: &CryptoParts,
    options: &MergeOptions,
    what: &str,
) -> Result<Value> {
    validate::require_valid(&sbom, schema, what)?;
    let target = if schema == Schema::CycloneDx17 || parts.spec == SpecVersion::V1_7 {
        SpecVersion::V1_7
    } else {
        SpecVersion::V1_6
    };
    let repeated = validate::repeated_refs(&sbom);
    let Some(doc) = sbom.as_object_mut() else {
        return Err(Error::invalid(what, "not a JSON object"));
    };
    if main_component(doc).as_deref() == Some(ROOT_REF) {
        return Err(not_an_sbom(what));
    }
    if let Some(twice) = repeated.first() {
        return Err(Error::invalid(
            what,
            format!(
                "the identifier {twice:?} (bom-ref) is on more than one component or service, \
                 which CycloneDX does not allow: what is added could not be linked without doubt. \
                 To leave the SBOM as it is, use merge --link"
            ),
        ));
    }
    if doc.contains_key("signature") {
        if !options.drop_signature {
            return Err(Error::Refused(format!(
                "{what} is signed. Adding to it would leave a signature that no longer matches. \
                 To keep the SBOM as it is, use merge --link: the CBOM then points at it. To \
                 merge and remove the signature, give --drop-signature"
            )));
        }
        doc.remove("signature");
    }
    if doc.contains_key("$schema") {
        doc.insert(
            "$schema".to_string(),
            json!(format!(
                "http://cyclonedx.org/schema/bom-{}.schema.json",
                target.as_str()
            )),
        );
    }
    let written_in = doc
        .get("specVersion")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    doc.insert("specVersion".to_string(), json!(target.as_str()));
    let earlier = (noted(doc, TIME), noted(doc, TIME_BEFORE));
    let extended = held::take_back_cyclonedx(doc);
    let held = Held::by_cyclonedx(doc, parts);
    let mut parts = held.others(parts);
    remove_earlier_merge(doc, &parts.references(), &extended);
    held.turn(&mut parts);
    held.extend_cyclonedx(doc);

    // An identifier of ours that the SBOM already uses for something else
    // would join two different things.
    {
        let mut theirs: BTreeSet<&str> = BTreeSet::new();
        for (name, child) in doc.iter() {
            if name != "dependencies" {
                collect_references(child, 0, &mut theirs);
            }
        }
        if let Some(clash) = parts.references().into_iter().find(|r| theirs.contains(r)) {
            return Err(Error::Refused(format!(
                "{what} already has a component with the identifier {clash:?} that no merge of \
                 this tool added. An asset that the SBOM and the CBOM both hold cannot be added \
                 to it"
            )));
        }
    }

    if let Some(list) = array_of(doc, "components") {
        list.extend(parts.components.iter().cloned());
    }
    let root = main_component(doc);
    if let Some(list) = array_of(doc, "dependencies") {
        let mut links = Links::of(list);
        // The main component comes first: its entry stays when a later merge
        // takes the others out, and the order is the same each time.
        if let Some(root) = root.as_ref().filter(|_| !parts.top_level.is_empty()) {
            let top: Vec<Value> = parts.top_level.iter().map(|r| json!(r)).collect();
            links.add(root, "dependsOn", &top);
        }
        for entry in &parts.dependencies {
            let Some(from) = entry.get("ref").and_then(Value::as_str) else {
                continue;
            };
            for member in ["dependsOn", "provides"] {
                if let Some(Value::Array(to)) = entry.get(member) {
                    links.add(from, member, to);
                }
            }
        }
    }
    if !parts.vulnerabilities.is_empty() {
        if let Some(list) = array_of(doc, "vulnerabilities") {
            list.extend(parts.vulnerabilities.iter().cloned());
        }
    }
    let metadata = doc
        .entry("metadata".to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    if let Some(metadata) = metadata.as_object_mut() {
        add_tool(metadata, &parts.tool);
        let notes = time_and_phases(metadata, &parts, &options.timestamp, earlier);
        if let Some(list) = array_of(metadata, "properties") {
            let note = |name: &str, value: &str| {
                #[cfg(test)]
                crate::output::names::check(name);
                json!({ "name": format!("{PROPERTY_PREFIX}{name}"), "value": value })
            };
            if written_in != target.as_str() {
                let why = match schema {
                    Schema::CycloneDx14 | Schema::CycloneDx15 => {
                        "CycloneDX describes cryptographic assets from version 1.6 on"
                    }
                    _ => "the CBOM is written in that version",
                };
                list.push(note(
                    RAISED,
                    &format!(
                        "the SBOM was raised from CycloneDX {written_in} to {}: {why}",
                        target.as_str()
                    ),
                ));
            }
            for property in &parts.properties {
                if !list.contains(property) {
                    list.push(property.clone());
                }
            }
            list.push(note(TIME, &options.timestamp));
            for (name, value) in &notes {
                list.push(note(name, value));
            }
            list.push(note(
                "merge.link",
                if root.is_some() {
                    "the main component of the SBOM depends on the cryptographic assets"
                } else {
                    "the SBOM names no main component with an identifier: the cryptographic assets are not linked to one"
                },
            ));
        }
    }
    // A changed BOM keeps its serial number and gets the next version.
    let next = next_version(doc, what)?;
    doc.insert("version".to_string(), json!(next));

    let out_schema = if target == SpecVersion::V1_7 {
        Schema::CycloneDx17
    } else {
        Schema::CycloneDx16
    };
    crate::handed_on::clean(&mut sbom);
    validate::require_valid(&sbom, out_schema, "the merged SBOM")?;
    Ok(sbom)
}

/// How many components or packages that an SBOM had before are in a merged
/// document with what this tool knows of them, instead of a second entry.
#[must_use]
pub fn extended(merged: &Value) -> usize {
    held::count(merged)
}

/// The identifier of a package that an earlier merge added: the asset in its
/// annotation carries the mark of a merge.
fn added_package(package: &Value) -> Option<&str> {
    let id = package.get("SPDXID").and_then(Value::as_str)?;
    let added = id.starts_with(spdx::ID_PREFIX)
        && package
            .get("annotations")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(held::part_in)
            .any(|component| parts::is_added(&component));
    added.then_some(id)
}

/// The three members of an SPDX relationship.
fn relationship(r: &Value) -> (&str, &str, &str) {
    let member = |name: &str| r.get(name).and_then(Value::as_str).unwrap_or_default();
    (
        member("spdxElementId"),
        member("relationshipType"),
        member("relatedSpdxElement"),
    )
}

/// The document in an SPDX file, as an end of a relationship.
const DOCUMENT: &str = "SPDXRef-DOCUMENT";

fn merge_spdx(
    mut sbom: Value,
    parts: &CryptoParts,
    options: &MergeOptions,
    what: &str,
) -> Result<Value> {
    validate::require_valid(&sbom, Schema::Spdx23, what)?;
    if let Some(twice) = validate::repeated_spdx_ids(&sbom).first() {
        return Err(Error::invalid(
            what,
            format!(
                "the identifier {twice:?} (SPDXID) is on more than one element, which SPDX does \
                 not allow"
            ),
        ));
    }
    let Some(doc) = sbom.as_object_mut() else {
        return Err(Error::invalid(what, "not a JSON object"));
    };
    let ids = |doc: &Map<String, Value>| -> BTreeSet<String> {
        let packages = doc.get("packages").and_then(Value::as_array);
        packages
            .into_iter()
            .flatten()
            .filter_map(|p| p.get("SPDXID").and_then(Value::as_str))
            .map(str::to_string)
            .collect()
    };
    if ids(doc).contains(&spdx::root_id()) {
        return Err(not_an_sbom(what));
    }
    // The packages that an earlier merge added.
    let mut removed: BTreeSet<String> = BTreeSet::new();
    if let Some(Value::Array(list)) = doc.get_mut("packages") {
        list.retain(|package| {
            let added = added_package(package);
            removed.extend(added.map(str::to_string));
            added.is_none()
        });
    }
    let extended = held::take_back_spdx(doc);
    let held = Held::by_spdx(doc, parts);
    let parts = &held.others(parts);
    let again: BTreeSet<String> = parts
        .components
        .iter()
        .filter_map(parts::bom_ref)
        .map(spdx::spdx_id)
        .collect();
    if let Some(clash) = ids(doc).into_iter().find(|id| again.contains(id)) {
        return Err(Error::Refused(format!(
            "{what} already has a package with the identifier {clash:?} that no merge of this tool \
             added. An asset that the SBOM and the CBOM both hold cannot be added to it"
        )));
    }

    // What the document describes. When that is one package, the assets are
    // its contents; otherwise the document describes them directly.
    let mut described: BTreeSet<String> = doc
        .get("documentDescribes")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_string)
        .collect();
    let relationships = doc.get("relationships").and_then(Value::as_array);
    for r in relationships.into_iter().flatten() {
        if let (DOCUMENT, "DESCRIBES", id) = relationship(r) {
            if !removed.contains(id) {
                described.insert(id.to_string());
            }
        }
    }
    // The relationships of those packages. One that somebody else drew stays
    // when the asset is added again.
    if let Some(Value::Array(list)) = doc.get_mut("relationships") {
        list.retain(|r| {
            let (from, kind, to) = relationship(r);
            let comes_back = |id: &str| !removed.contains(id) || again.contains(id);
            let of_the_merge = match (removed.contains(from), removed.contains(to)) {
                (false, false) => false,
                (true, true) => true,
                (true, false) => extended.contains(to),
                (false, true) => {
                    (from == DOCUMENT && kind == "DESCRIBES")
                        || (described.contains(from) && kind == "CONTAINS")
                        || (extended.contains(from) && matches!(kind, "DEPENDS_ON" | "OTHER"))
                }
            };
            !of_the_merge && comes_back(from) && comes_back(to)
        });
    }
    let is_package = |id: &str| {
        doc.get("packages")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .any(|p| p.get("SPDXID").and_then(Value::as_str) == Some(id))
    };
    let single: Option<String> = if described.len() == 1 {
        described.iter().next().filter(|id| is_package(id)).cloned()
    } else {
        None
    };
    let (container, kind) = match single {
        Some(id) => (id, "CONTAINS"),
        None => (DOCUMENT.to_string(), "DESCRIBES"),
    };

    if let Some(list) = array_of(doc, "packages") {
        list.extend(spdx::packages(parts, &options.timestamp));
    }
    if let Some(list) = array_of(doc, "relationships") {
        list.extend(spdx::relationships(parts, &held.at, &container, kind));
    }
    held.extend_spdx(doc, &options.timestamp);
    let creator = spdx::creator();
    if let Some(Value::Object(info)) = doc.get_mut("creationInfo") {
        if let Some(list) = array_of(info, "creators") {
            if !list.iter().any(|c| c.as_str() == Some(creator.as_str())) {
                list.push(json!(creator));
            }
        }
    }
    crate::handed_on::clean(&mut sbom);
    validate::require_valid(&sbom, Schema::Spdx23, "the merged SBOM")?;
    Ok(sbom)
}

/// Add the cryptographic assets to an SBOM and return the merged document.
/// A secret that another tool wrote into one of the two is left out.
///
/// # Errors
///
/// When the SBOM is not a format a merge can add to, does not meet its
/// schema, is signed (and the signature may not be dropped), is itself a
/// CBOM of this tool, or already uses an identifier of one of the assets.
pub fn merge(
    sbom: Value,
    parts: &CryptoParts,
    options: &MergeOptions,
    what: &str,
) -> Result<Value> {
    let parts = parts.as_added();
    match sbom_format(&sbom, what)? {
        SbomFormat::CycloneDx(schema) => merge_cyclonedx(sbom, schema, &parts, options, what),
        SbomFormat::Spdx2 => merge_spdx(sbom, &parts, options, what),
    }
}

/// JSON Schema also accepts whole numbers written with a decimal point.
/// Above the exact integer range of f64 we need an integer representation.
fn document_version(value: Option<&Value>, what: &str) -> Result<u64> {
    let Some(value) = value else { return Ok(1) };
    value
        .as_u64()
        .or_else(|| {
            let version = value.as_f64()?;
            if version.fract() != 0.0 || version > 9_007_199_254_740_991.0 {
                return None;
            }
            format!("{version:.0}").parse().ok()
        })
        .filter(|v| *v > 0)
        .ok_or_else(|| {
            Error::invalid(
                what,
                "the document version must be an exact positive integer",
            )
        })
}

fn next_version(doc: &Map<String, Value>, what: &str) -> Result<u64> {
    document_version(doc.get("version"), what)?
        .checked_add(1)
        .ok_or_else(|| Error::invalid(what, "the next document version is too large"))
}

/// The address of an SBOM, by which another document can point at it, and
/// the part of it that stays the same in every version of the SBOM.
fn address(sbom: &Value, what: &str) -> Result<(String, Option<String>)> {
    let text = |name: &str| sbom.get(name).and_then(Value::as_str);
    let nameless = |name: &str| {
        Error::Refused(format!(
            "{what} has no {name}, so no other document can point at it. Merge without --link, \
             or have the program that makes the SBOM add one"
        ))
    };
    match sbom_format(sbom, what)? {
        SbomFormat::CycloneDx(schema) => {
            validate::require_valid(sbom, schema, what)?;
            let main = sbom.as_object().and_then(main_component);
            if main.as_deref() == Some(ROOT_REF) {
                return Err(not_an_sbom(what));
            }
            let serial = text("serialNumber")
                .and_then(|serial| serial.strip_prefix("urn:uuid:"))
                .ok_or_else(|| nameless("serial number"))?;
            let version = document_version(sbom.get("version"), what)?;
            let stem = format!("urn:cdx:{serial}/");
            Ok((format!("{stem}{version}"), Some(stem)))
        }
        SbomFormat::Spdx2 => {
            validate::require_valid(sbom, Schema::Spdx23, what)?;
            let name = text("documentNamespace")
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| nameless("document namespace"))?;
            Ok((name.to_string(), None))
        }
    }
}

/// Point from a CBOM at the SBOM it belongs to, and return the CBOM. The SBOM
/// stays as it is, so a signature on it stays valid.
///
/// # Errors
///
/// When a document does not meet its schema, when the SBOM is itself a CBOM
/// of this tool or has no name that a link can use, or when the CBOM is
/// signed (and the signature may not be dropped).
pub fn link(
    mut cbom: Value,
    cbom_name: &str,
    sbom: &Value,
    sbom_name: &str,
    sbom_sha256: &str,
    drop_signature: bool,
) -> Result<Value> {
    let schema = match validate::detect(&cbom) {
        Some(schema @ (Schema::CycloneDx16 | Schema::CycloneDx17)) => schema,
        _ => {
            return Err(Error::invalid(
                cbom_name,
                "not a CycloneDX 1.6 or 1.7 document",
            ))
        }
    };
    validate::require_valid(&cbom, schema, cbom_name)?;
    let (url, stem) = address(sbom, sbom_name)?;
    let Some(doc) = cbom.as_object_mut() else {
        return Err(Error::invalid(cbom_name, "not a JSON object"));
    };
    if doc.contains_key("signature") {
        if !drop_signature {
            return Err(Error::Refused(format!(
                "{cbom_name} is signed. A link in it would leave a signature that no longer \
                 matches. Link first and sign the result, or give --drop-signature"
            )));
        }
        doc.remove("signature");
    }
    // A changed document counts its version up.
    let version = next_version(doc, cbom_name)?;
    doc.insert("version".to_string(), json!(version));
    let links = doc
        .entry("externalReferences")
        .or_insert_with(|| json!([]))
        .as_array_mut();
    if let Some(links) = links {
        // A link to an earlier version of the same SBOM is replaced.
        links.retain(|link| {
            let to = link.get("url").and_then(Value::as_str).unwrap_or_default();
            let same = stem
                .as_deref()
                .map_or_else(|| to == url, |prefix| to.starts_with(prefix));
            link.get("type").and_then(Value::as_str) != Some("bom") || !same
        });
        links.push(json!({
            "type": "bom",
            "url": url,
            "comment": "The SBOM that this CBOM belongs to",
            "hashes": [{ "alg": "SHA-256", "content": sbom_sha256 }]
        }));
    }
    crate::handed_on::clean(&mut cbom);
    validate::require_valid(&cbom, schema, "the CBOM with the link")?;
    Ok(cbom)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AlgorithmSpec, Basis, Family, Found, Inventory, Occurrence};
    use crate::readers::keys::{self, KeyProtection};

    fn parts_in(spec: SpecVersion) -> CryptoParts {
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
        CryptoParts::from_inventory(&inv, spec, None, true)
    }

    fn options() -> MergeOptions {
        MergeOptions {
            timestamp: "2026-01-01T00:00:00Z".to_string(),
            drop_signature: false,
        }
    }

    /// An SBOM in the shape the common generators write: a main component,
    /// libraries with package URLs, and their dependencies.
    fn cyclonedx_sbom(version: &str) -> Value {
        json!({
            "bomFormat": "CycloneDX",
            "specVersion": version,
            "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
            "version": 1,
            "metadata": {
                "timestamp": "2025-06-01T10:00:00Z",
                "tools": { "components": [{ "type": "application", "name": "some-sbom-generator", "version": "1.0.0" }] },
                "component": { "type": "application", "bom-ref": "app@1.0.0", "name": "app", "version": "1.0.0" }
            },
            "components": [
                { "type": "library", "bom-ref": "pkg:npm/left-pad@1.3.0", "name": "left-pad", "version": "1.3.0", "purl": "pkg:npm/left-pad@1.3.0" },
                { "type": "library", "bom-ref": "pkg:npm/express@4.18.2", "name": "express", "version": "4.18.2", "purl": "pkg:npm/express@4.18.2" }
            ],
            "dependencies": [
                { "ref": "app@1.0.0", "dependsOn": ["pkg:npm/express@4.18.2", "pkg:npm/left-pad@1.3.0"] }
            ]
        })
    }

    #[test]
    fn the_assets_are_added_and_nothing_of_the_sbom_is_lost() {
        let sbom = cyclonedx_sbom("1.6");
        let merged = merge(
            sbom.clone(),
            &parts_in(SpecVersion::V1_6),
            &options(),
            "sbom.json",
        )
        .unwrap();
        assert_eq!(merged["specVersion"], "1.6");
        assert_eq!(merged["serialNumber"], sbom["serialNumber"]);
        assert_eq!(merged["version"], 2);
        let components = merged["components"].as_array().unwrap();
        assert_eq!(components.len(), 4);
        // What the SBOM had comes first, unchanged.
        assert_eq!(components[0], sbom["components"][0]);
        assert_eq!(components[1], sbom["components"][1]);
        assert_eq!(
            merged["metadata"]["component"],
            sbom["metadata"]["component"]
        );
        let tools = merged["metadata"]["tools"]["components"]
            .as_array()
            .unwrap();
        assert_eq!(tools.len(), 2);
        assert_eq!(tools[1]["name"], "qnsqy-cbom");
        // The application depends on its libraries and on the key that was found.
        let root = merged["dependencies"]
            .as_array()
            .unwrap()
            .iter()
            .find(|d| d["ref"] == "app@1.0.0")
            .unwrap();
        let depends: Vec<&str> = root["dependsOn"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(depends.len(), 3);
        assert!(depends[2].starts_with("crypto/private-key/"));
        assert!(!merged["vulnerabilities"].as_array().unwrap().is_empty());
        assert!(validate::errors(&merged, Schema::CycloneDx16)
            .unwrap()
            .is_empty());
    }

    /// A CBOM as another tool may write it.
    fn small_cbom() -> Value {
        json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "serialNumber": "urn:uuid:11111111-2222-4333-8444-555555555555",
            "version": 4,
            "externalReferences": [{ "type": "website", "url": "https://example.org/" }],
            "components": [{
                "type": "cryptographic-asset", "name": "RSA-2048", "bom-ref": "a",
                "cryptoProperties": { "assetType": "algorithm" }
            }]
        })
    }

    #[test]
    fn linking_keeps_distinct_namespaces_and_exact_whole_versions() {
        let point = |cbom: Value, sbom: &Value| link(cbom, "c", sbom, "s", &"ab".repeat(32), false);
        let mut spdx = json!({
            "spdxVersion":"SPDX-2.3","dataLicense":"CC0-1.0","SPDXID":"SPDXRef-DOCUMENT",
            "name":"app","documentNamespace":"https://example.org/app-10",
            "creationInfo":{"created":"2025-06-01T10:00:00Z","creators":["Tool: x"]}
        });
        let first = point(small_cbom(), &spdx).unwrap();
        spdx["documentNamespace"] = json!("https://example.org/app-1");
        let next = point(first, &spdx).unwrap();
        let again = point(next, &spdx).unwrap();
        assert_eq!(again["externalReferences"].as_array().unwrap().len(), 3);
        assert_eq!(
            again["externalReferences"][1]["url"],
            "https://example.org/app-10"
        );
        for bad in ["", "  "] {
            spdx["documentNamespace"] = json!(bad);
            assert!(point(small_cbom(), &spdx).is_err());
        }
        let mut sbom = cyclonedx_sbom("1.6");
        sbom["version"] = json!(2.0);
        let mut cbom = small_cbom();
        cbom["version"] = json!(4.0);
        let linked = point(cbom.clone(), &sbom).unwrap();
        assert_eq!(linked["version"], 5);
        assert!(linked["externalReferences"][1]["url"]
            .as_str()
            .unwrap()
            .ends_with("/2"));
        cbom["version"] = json!(u64::MAX);
        assert!(point(cbom, &sbom).is_err());
        for bad in [json!(2.3), json!(1e20)] {
            sbom["version"] = bad;
            assert!(point(small_cbom(), &sbom).is_err());
        }
    }

    #[test]
    fn a_link_leaves_the_sbom_and_its_signature_alone() {
        let sum = "ab".repeat(32);
        let point = |cbom: Value, sbom: &Value, drop: bool| {
            link(cbom, "cbom.json", sbom, "sbom.json", &sum, drop)
        };
        for version in ["1.4", "1.5", "1.6", "1.7"] {
            let mut sbom = cyclonedx_sbom(version);
            if version == "1.4" {
                sbom["metadata"]["tools"] = json!([]);
            }
            sbom["signature"] = json!({ "algorithm": "ES256", "value": "RklMTEVS" });
            // A merge names the way that keeps the signature.
            let refused = merge(
                sbom.clone(),
                &parts_in(SpecVersion::V1_7),
                &options(),
                "sbom.json",
            );
            assert!(refused.unwrap_err().to_string().contains("--link"));
            let linked = point(small_cbom(), &sbom, false).unwrap();
            assert_eq!(linked["version"], 5);
            assert_eq!(linked["components"], small_cbom()["components"]);
            let links = linked["externalReferences"].as_array().unwrap();
            assert_eq!(links.len(), 2);
            assert_eq!(links[1]["type"], "bom");
            assert_eq!(
                links[1]["url"],
                "urn:cdx:3e671687-395b-41f5-a30f-a58921a69b79/1"
            );
            assert_eq!(links[1]["hashes"][0]["content"], sum.as_str());
            // The next version of the SBOM takes the place of this one.
            sbom["version"] = json!(9);
            let again = point(linked, &sbom, false).unwrap();
            let links = again["externalReferences"].as_array().unwrap();
            assert_eq!(links.len(), 2);
            assert!(links[1]["url"].as_str().unwrap().ends_with("/9"));
        }
    }

    #[test]
    fn a_link_needs_a_name_to_point_at_and_a_cbom_that_may_change() {
        let sum = "ab".repeat(32);
        let point = |cbom: Value, sbom: &Value, drop: bool| {
            link(cbom, "cbom.json", sbom, "sbom.json", &sum, drop)
        };
        let mut nameless = cyclonedx_sbom("1.6");
        nameless.as_object_mut().unwrap().remove("serialNumber");
        let error = point(small_cbom(), &nameless, false).unwrap_err();
        assert!(error.to_string().contains("serial number"), "{error}");

        let mut signed = small_cbom();
        signed["signature"] = json!({ "algorithm": "ES256", "value": "RklMTEVS" });
        let sbom = cyclonedx_sbom("1.6");
        assert!(point(signed.clone(), &sbom, false).is_err());
        let linked = point(signed, &sbom, true).unwrap();
        assert!(linked.get("signature").is_none());

        // Neither a CBOM of this tool in the place of the SBOM, nor an SBOM
        // in a version without cryptographic assets in the place of the CBOM.
        let mut own = cyclonedx_sbom("1.6");
        own["metadata"]["component"]["bom-ref"] = json!(ROOT_REF);
        assert!(point(small_cbom(), &own, false).is_err());
        assert!(point(cyclonedx_sbom("1.5"), &sbom, false).is_err());

        let spdx = json!({
            "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
            "name": "app", "documentNamespace": "https://example.org/spdx/app-1",
            "creationInfo": { "created": "2025-06-01T10:00:00Z", "creators": ["Tool: x"] }
        });
        let linked = point(small_cbom(), &spdx, false).unwrap();
        let links = linked["externalReferences"].as_array().unwrap();
        assert_eq!(links[1]["url"], "https://example.org/spdx/app-1");
    }

    #[test]
    fn merging_twice_gives_the_same_document_as_merging_once() {
        let parts = parts_in(SpecVersion::V1_7);
        let once = merge(cyclonedx_sbom("1.7"), &parts, &options(), "sbom.json").unwrap();
        let mut twice = merge(once.clone(), &parts, &options(), "sbom.json").unwrap();
        // Only the document version counts on.
        assert_eq!(twice["version"], 3);
        twice["version"] = json!(2);
        assert_eq!(once, twice);
    }

    #[test]
    fn the_time_is_that_of_the_last_change_and_the_first_one_is_kept() {
        let mut parts = parts_in(SpecVersion::V1_7);
        parts.phases = vec!["build".to_string(), "operations".to_string()];
        let mut sbom = cyclonedx_sbom("1.7");
        sbom["metadata"]["lifecycles"] = json!([{ "phase": "build" }]);
        let noted = |doc: &Value, name: &str| {
            parts::property(&doc["metadata"], &format!("{PROPERTY_PREFIX}{name}"))
                .map(str::to_string)
        };
        let once = merge(sbom, &parts, &options(), "sbom.json").unwrap();
        assert_eq!(once["metadata"]["timestamp"], "2026-01-01T00:00:00Z");
        let first = Some("2025-06-01T10:00:00Z".to_string());
        assert_eq!(noted(&once, TIME_BEFORE), first);
        assert_eq!(
            once["metadata"]["lifecycles"],
            json!([{ "phase": "build" }, { "phase": "operations" }])
        );
        assert_eq!(noted(&once, PHASES).as_deref(), Some("operations"));
        // Merged again later, with other stages: the time moves on, the time
        // of the SBOM stays, and no stage of the earlier merge is left.
        parts.phases = vec!["pre-build".to_string()];
        let later = MergeOptions {
            timestamp: "2026-02-02T00:00:00Z".to_string(),
            ..options()
        };
        let twice = merge(once, &parts, &later, "sbom.json").unwrap();
        assert_eq!(twice["metadata"]["timestamp"], "2026-02-02T00:00:00Z");
        assert_eq!(noted(&twice, TIME_BEFORE), first);
        assert_eq!(
            twice["metadata"]["lifecycles"],
            json!([{ "phase": "build" }, { "phase": "pre-build" }])
        );
        // Somebody changed the document in between and said so in its time:
        // that is the time from before this merge.
        let mut edited = twice;
        edited["metadata"]["timestamp"] = json!("2026-03-03T00:00:00Z");
        let last = MergeOptions {
            timestamp: "2026-04-04T00:00:00Z".to_string(),
            ..options()
        };
        let again = merge(edited, &parts, &last, "sbom.json").unwrap();
        assert_eq!(
            noted(&again, TIME_BEFORE).as_deref(),
            Some("2026-03-03T00:00:00Z")
        );
    }

    #[test]
    fn an_older_sbom_is_raised_to_the_first_version_with_cryptographic_assets() {
        for version in ["1.4", "1.5"] {
            let mut sbom = cyclonedx_sbom(version);
            if version == "1.4" {
                // The list form of 1.4.
                sbom["metadata"]["tools"] =
                    json!([{ "vendor": "x", "name": "some-sbom-generator", "version": "1.0.0" }]);
            }
            let merged =
                merge(sbom, &parts_in(SpecVersion::V1_6), &options(), "sbom.json").unwrap();
            assert_eq!(merged["specVersion"], "1.6", "{version}");
            let raised = merged["metadata"]["properties"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["name"] == "qnsqy-cbom:merge.raised");
            assert!(raised, "{version}");
            if version == "1.4" {
                let tools = merged["metadata"]["tools"].as_array().unwrap();
                assert_eq!(tools.len(), 2);
                assert_eq!(tools[1]["name"], "qnsqy-cbom");
            }
        }
        // Assets written for 1.7 raise every older SBOM to 1.7, and the note
        // names both versions. A second merge keeps it.
        for version in ["1.4", "1.5", "1.6", "1.7"] {
            let mut sbom = cyclonedx_sbom(version);
            if version == "1.4" {
                sbom["metadata"]["tools"] = json!([{ "vendor": "x", "name": "y" }]);
            }
            let parts = parts_in(SpecVersion::V1_7);
            let merged = merge(sbom, &parts, &options(), "s").unwrap();
            assert_eq!(merged["specVersion"], "1.7");
            let notes = |doc: &Value| -> Vec<String> {
                let list = doc["metadata"]["properties"].as_array().unwrap();
                let list = list
                    .iter()
                    .filter(|p| p["name"] == "qnsqy-cbom:merge.raised");
                list.map(|p| p["value"].as_str().unwrap().to_string())
                    .collect()
            };
            if version == "1.7" {
                assert!(notes(&merged).is_empty());
                continue;
            }
            assert_eq!(notes(&merged).len(), 1);
            let from_to = format!("raised from CycloneDX {version} to 1.7:");
            assert!(notes(&merged)[0].contains(&from_to), "{:?}", notes(&merged));
            let mut again = merge(merged.clone(), &parts, &options(), "s").unwrap();
            again["version"] = merged["version"].clone();
            assert_eq!(again, merged);
        }
    }

    /// What an SBOM of this shape looks like after its own assets were
    /// assessed: they carry the properties of this tool.
    fn with_own_assets() -> Value {
        let asset = |name: &str| {
            json!({ "type": "cryptographic-asset", "bom-ref": format!("own-{name}"), "name": name,
                    "cryptoProperties": { "assetType": "algorithm" },
                    "properties": [{ "name": "qnsqy-cbom:managed", "value": "true" }] })
        };
        let mut sbom = cyclonedx_sbom("1.6");
        let list = sbom["components"].as_array_mut().unwrap();
        list[0]["properties"] = json!([{ "name": "qnsqy-cbom:managed", "value": "true" }]);
        list[1]["components"] = json!([asset("SHA-1")]);
        list.push(asset("MD5"));
        sbom["dependencies"].as_array_mut().unwrap().push(
            json!({ "ref": "pkg:npm/left-pad@1.3.0", "dependsOn": ["own-MD5", "own-SHA-1"] }),
        );
        sbom["vulnerabilities"] = json!([{ "id": "weak/md5", "source": { "name": "qnsqy-cbom" },
                                           "affects": [{ "ref": "own-MD5" }] }]);
        sbom["metadata"]["properties"] =
            json!([{ "name": "qnsqy-cbom:assessed.assets", "value": "2" }]);
        sbom
    }

    #[test]
    fn what_an_sbom_has_of_its_own_stays_whatever_mark_of_this_tool_it_carries() {
        let sbom = with_own_assets();
        let parts = parts_in(SpecVersion::V1_6);
        let mut merged = sbom.clone();
        for _ in 0..3 {
            merged = merge(merged, &parts, &options(), "sbom.json").unwrap();
            let components = merged["components"].as_array().unwrap();
            assert_eq!(components.len(), 3 + parts.components.len());
            for (at, own) in sbom["components"].as_array().unwrap().iter().enumerate() {
                assert_eq!(&components[at], own);
            }
            let links = merged["dependencies"].as_array().unwrap();
            assert!(links.contains(&sbom["dependencies"][1]));
            let vulnerabilities = merged["vulnerabilities"].as_array().unwrap();
            assert_eq!(vulnerabilities[0], sbom["vulnerabilities"][0]);
            assert_eq!(vulnerabilities.len(), 1 + parts.vulnerabilities.len());
            let notes = merged["metadata"]["properties"].as_array().unwrap();
            assert_eq!(notes[0], sbom["metadata"]["properties"][0]);
        }
        // An SBOM without a main component has nothing that links to them.
        let refs = |doc: &Value| -> Vec<String> {
            let list = doc["dependencies"].as_array().unwrap().iter();
            list.map(|d| d["ref"].as_str().unwrap().to_string())
                .collect()
        };
        let mut once = refs(&merged);
        once.sort_unstable();
        let entries = once.len();
        once.dedup();
        assert_eq!(once.len(), entries, "one entry for each component");
    }

    #[test]
    fn a_link_that_somebody_drew_to_an_added_asset_stays_while_the_asset_does() {
        let parts = parts_in(SpecVersion::V1_7);
        let mut merged = merge(cyclonedx_sbom("1.7"), &parts, &options(), "s").unwrap();
        let key = parts.top_level[0].clone();
        let lib = "pkg:npm/left-pad@1.3.0";
        // From a library to the key, and from the key to a library.
        let links = merged["dependencies"].as_array_mut().unwrap();
        links.push(json!({ "ref": lib, "dependsOn": [key.clone()] }));
        let entry = links.iter_mut().find(|d| d["ref"] == key.as_str()).unwrap();
        entry["dependsOn"].as_array_mut().unwrap().push(json!(lib));
        let of = |doc: &Value, from: &str| -> Vec<String> {
            let list = doc["dependencies"].as_array().unwrap().iter();
            let list: Vec<&Value> = list.filter(|d| d["ref"] == from).collect();
            assert!(list.len() <= 1, "one entry for {from}");
            let links = list.iter().flat_map(|d| d["dependsOn"].as_array().unwrap());
            links.map(|r| r.as_str().unwrap().to_string()).collect()
        };
        for _ in 0..3 {
            merged = merge(merged, &parts, &options(), "s").unwrap();
            assert_eq!(of(&merged, lib), std::slice::from_ref(&key));
            assert_eq!(of(&merged, &key).len(), 2);
            assert!(of(&merged, &key).contains(&lib.to_string()));
        }
        // Without the asset, the links to it and from it go too.
        let mut other = parts.clone();
        other
            .components
            .retain(|c| parts::bom_ref(c) != Some(key.as_str()));
        other.dependencies.clear();
        other.top_level = other.references().iter().map(|r| r.to_string()).collect();
        other.vulnerabilities.clear();
        let without = merge(merged, &other, &options(), "s").unwrap();
        assert!(of(&without, lib).is_empty() && of(&without, &key).is_empty());
        assert!(!without["dependencies"].to_string().contains(&key));
    }

    #[test]
    fn a_cbom_of_this_tool_is_no_sbom() {
        let parts = parts_in(SpecVersion::V1_7);
        let mut cbom = cyclonedx_sbom("1.7");
        cbom["metadata"]["component"]["bom-ref"] = json!(ROOT_REF);
        cbom["dependencies"][0]["ref"] = json!(ROOT_REF);
        let spdx = spdx::document(&parts, "2026-01-01T00:00:00Z", "https://example.test/a");
        for cbom in [cbom, spdx] {
            let error = merge(cbom, &parts, &options(), "one.json").unwrap_err();
            assert!(matches!(error, Error::Refused(_)));
            assert!(error.to_string().contains("not an SBOM"), "{error}");
        }
    }

    #[test]
    fn a_signed_sbom_is_refused_unless_the_signature_may_go() {
        let mut sbom = cyclonedx_sbom("1.6");
        sbom["signature"] = json!({ "algorithm": "ES256", "value": "AAAA" });
        let refused = merge(
            sbom.clone(),
            &parts_in(SpecVersion::V1_6),
            &options(),
            "sbom.json",
        );
        assert!(matches!(refused, Err(Error::Refused(_))));
        let allow = MergeOptions {
            drop_signature: true,
            ..options()
        };
        let merged = merge(sbom, &parts_in(SpecVersion::V1_6), &allow, "sbom.json").unwrap();
        assert!(merged.get("signature").is_none());
    }

    #[test]
    fn an_invalid_sbom_or_a_clash_of_identifiers_is_refused() {
        let mut bad = cyclonedx_sbom("1.6");
        bad["components"][0]["type"] = json!("not-a-type");
        assert!(matches!(
            merge(bad, &parts_in(SpecVersion::V1_6), &options(), "sbom.json"),
            Err(Error::Validation { .. })
        ));
        let parts = parts_in(SpecVersion::V1_6);
        // An identifier that stands twice names nothing without doubt.
        let mut twice = cyclonedx_sbom("1.6");
        let mut second = twice["components"][0].clone();
        second["name"] = json!("another");
        twice["components"].as_array_mut().unwrap().push(second);
        assert!(matches!(
            merge(twice, &parts, &options(), "sbom.json"),
            Err(Error::Invalid { .. })
        ));
        let mut twice = spdx_sbom();
        twice["packages"][1]["SPDXID"] = twice["packages"][0]["SPDXID"].clone();
        assert!(matches!(
            merge(twice, &parts, &options(), "sbom.spdx.json"),
            Err(Error::Invalid { .. })
        ));
        let taken = parts.references().into_iter().next().unwrap().to_string();
        let mut clash = cyclonedx_sbom("1.6");
        clash["components"][0]["bom-ref"] = json!(taken);
        assert!(matches!(
            merge(clash, &parts, &options(), "sbom.json"),
            Err(Error::Refused(_))
        ));
        assert!(merge(json!({"hello": 1}), &parts, &options(), "x").is_err());
        assert!(merge(
            json!({"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": []}),
            &parts,
            &options(),
            "x"
        )
        .is_err());
    }

    #[test]
    fn spdx3_merging_and_linking_say_the_format_is_not_supported() {
        use crate::output::{render, Format, RenderOptions};

        let mut inv = Inventory::new(10);
        inv.finish();
        let render_options = RenderOptions {
            timestamp: options().timestamp,
            serial: None,
            reproducible: true,
            tool_sha256: None,
            findings_as_vulnerabilities: false,
        };
        let bytes = render(&inv, Format::Spdx301, &render_options).unwrap();
        let sbom: Value = serde_json::from_slice(&bytes).unwrap();
        let parts = CryptoParts::from_inventory(&inv, SpecVersion::V1_7, None, false);
        for result in [
            merge(sbom.clone(), &parts, &options(), "app.jsonld"),
            link(
                small_cbom(),
                "cbom",
                &sbom,
                "app.jsonld",
                &"ab".repeat(32),
                false,
            ),
        ] {
            let Err(Error::Refused(message)) = result else {
                panic!("an SPDX 3 SBOM must be refused");
            };
            assert!(message.contains("SPDX 3") && message.contains("not supported"));
        }
    }

    #[test]
    fn spdx3_in_a_file_name_does_not_rule_out_a_supported_sbom() {
        assert!(matches!(
            sbom_format(&spdx_sbom(), "spdx3.jsonld"),
            Ok(SbomFormat::Spdx2)
        ));
    }

    /// Every place in which another tool can write a secret into an SBOM.
    fn put_secrets_into(sbom: &mut Value) {
        sbom["components"][0]["externalReferences"] = json!([
            { "type": "vcs", "url": "git+https://user:FILLER@example.org/a.git" },
            { "type": "distribution", "url": "https://example.org/a.tgz?token=FILLER&x=1" }
        ]);
        sbom["components"][0]["purl"] =
            json!("pkg:npm/left-pad@1.3.0?vcs_url=git%2Bhttps://u:FILLER%40example.org/a.git");
        sbom["components"][1]["properties"] = json!([
            { "name": "npm:_authToken", "value": "FILLER" },
            { "name": "npm:registry", "value": "https://registry.example.org/" }
        ]);
    }

    #[test]
    fn a_secret_that_another_tool_wrote_into_the_sbom_is_not_handed_on() {
        let noted = |doc: &Value| {
            let full = format!("{PROPERTY_PREFIX}{}", crate::handed_on::LEFT_OUT);
            parts::property(&doc["metadata"], &full).map(str::to_string)
        };
        let clean = cyclonedx_sbom("1.6");
        let mut sbom = clean.clone();
        put_secrets_into(&mut sbom);
        let parts = parts_in(SpecVersion::V1_6);
        let merged = merge(sbom, &parts, &options(), "sbom.json").unwrap();
        assert!(!merged.to_string().contains("FILLER"));
        assert_eq!(noted(&merged).as_deref(), Some("4"));
        let first = &merged["components"][0];
        assert_eq!(
            first["externalReferences"][0]["url"],
            "git+https://example.org/a.git"
        );
        assert_eq!(
            first["externalReferences"][1]["url"],
            "https://example.org/a.tgz?x=1"
        );
        let properties = &merged["components"][1]["properties"];
        assert_eq!(properties[0], json!({ "name": "npm:_authToken" }));
        assert_eq!(properties[1]["value"], "https://registry.example.org/");
        // Merged once more, the document still says it.
        let again = merge(merged, &parts, &options(), "sbom.json").unwrap();
        assert_eq!(noted(&again).as_deref(), Some("4"));
        // The opposite: without a secret nothing is changed or noted.
        let merged = merge(clean.clone(), &parts, &options(), "sbom.json").unwrap();
        assert_eq!(noted(&merged), None);
        assert_eq!(merged["components"][0], clean["components"][0]);
    }

    #[test]
    fn a_secret_in_the_sbom_or_the_cbom_reaches_neither_spdx_nor_a_link() {
        let mut sbom = spdx_sbom();
        sbom["packages"][0]["downloadLocation"] = json!("git+https://u:FILLER@example.org/a.git");
        let parts = parts_in(SpecVersion::V1_6);
        let merged = merge(sbom, &parts, &options(), "sbom.json").unwrap();
        assert!(!merged.to_string().contains("FILLER"));
        assert_eq!(
            merged["packages"][0]["downloadLocation"],
            "git+https://example.org/a.git"
        );
        assert!(merged["comment"].as_str().unwrap().ends_with("left out: 1"));

        let mut cbom = cyclonedx_sbom("1.6");
        put_secrets_into(&mut cbom);
        let sbom = cyclonedx_sbom("1.6");
        let linked = link(cbom, "c.json", &sbom, "s.json", &"ab".repeat(32), false).unwrap();
        assert!(!linked.to_string().contains("FILLER"));
    }

    #[test]
    fn an_sbom_without_a_main_component_gets_the_assets_unlinked() {
        let mut sbom = cyclonedx_sbom("1.6");
        sbom["metadata"]
            .as_object_mut()
            .unwrap()
            .remove("component");
        let merged = merge(sbom, &parts_in(SpecVersion::V1_6), &options(), "sbom.json").unwrap();
        let link = merged["metadata"]["properties"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["name"] == "qnsqy-cbom:merge.link")
            .unwrap();
        assert!(link["value"].as_str().unwrap().contains("not linked"));
        assert_eq!(merged["components"].as_array().unwrap().len(), 4);
    }

    fn spdx_sbom() -> Value {
        json!({
            "spdxVersion": "SPDX-2.3",
            "dataLicense": "CC0-1.0",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": "app",
            "documentNamespace": "https://example.test/spdxdocs/app-3e671687",
            "creationInfo": { "created": "2025-06-01T10:00:00Z", "creators": ["Tool: some-sbom-generator-1.0.0"] },
            "packages": [
                { "SPDXID": "SPDXRef-Package-app", "name": "app", "versionInfo": "1.0.0", "downloadLocation": "NOASSERTION", "filesAnalyzed": false },
                { "SPDXID": "SPDXRef-Package-left-pad", "name": "left-pad", "versionInfo": "1.3.0", "downloadLocation": "NOASSERTION", "filesAnalyzed": false }
            ],
            "relationships": [
                { "spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-Package-app" },
                { "spdxElementId": "SPDXRef-Package-app", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-Package-left-pad" }
            ]
        })
    }

    #[test]
    fn spdx_gets_the_assets_as_packages_of_the_described_package() {
        let sbom = spdx_sbom();
        let parts = parts_in(SpecVersion::V1_7);
        let merged = merge(sbom.clone(), &parts, &options(), "sbom.spdx.json").unwrap();
        let packages = merged["packages"].as_array().unwrap();
        assert_eq!(packages.len(), 4);
        assert_eq!(packages[0], sbom["packages"][0]);
        let relationships = merged["relationships"].as_array().unwrap();
        assert_eq!(relationships.len(), 4);
        assert_eq!(relationships[2]["spdxElementId"], "SPDXRef-Package-app");
        assert_eq!(relationships[2]["relationshipType"], "CONTAINS");
        assert_eq!(relationships[3]["relationshipType"], "DEPENDS_ON");
        let creators = merged["creationInfo"]["creators"].as_array().unwrap();
        assert_eq!(creators.len(), 2);
        assert!(validate::errors(&merged, Schema::Spdx23)
            .unwrap()
            .is_empty());
        // Repeatable.
        let again = merge(merged.clone(), &parts, &options(), "sbom.spdx.json").unwrap();
        assert_eq!(again, merged);
    }

    #[test]
    fn spdx_keeps_what_is_not_of_a_merge() {
        let parts = parts_in(SpecVersion::V1_7);
        let mut merged = merge(spdx_sbom(), &parts, &options(), "s").unwrap();
        let ours = merged["packages"][2]["SPDXID"].clone();
        // A package of the user with an identifier that starts like ours, a
        // link from a library to an asset, and one from the asset to it.
        let own = json!({ "SPDXID": "SPDXRef-qnsqy-cbom-notes", "name": "notes",
                          "downloadLocation": "NOASSERTION", "filesAnalyzed": false });
        let link = |from: &Value, to: &Value| json!({ "spdxElementId": from, "relationshipType": "DEPENDS_ON", "relatedSpdxElement": to });
        let lib = json!("SPDXRef-Package-left-pad");
        let theirs = [
            link(&lib, &ours),
            link(&ours, &lib),
            link(&lib, &own["SPDXID"]),
        ];
        merged["packages"].as_array_mut().unwrap().push(own.clone());
        merged["relationships"]
            .as_array_mut()
            .unwrap()
            .extend(theirs.clone());
        for _ in 0..3 {
            merged = merge(merged, &parts, &options(), "s").unwrap();
            let packages = merged["packages"].as_array().unwrap();
            assert_eq!(packages.len(), 5);
            assert!(packages.contains(&own));
            let links = merged["relationships"].as_array().unwrap();
            assert_eq!(links.len(), 7);
            assert!(theirs.iter().all(|link| links.contains(link)));
        }
        // The document describes one more package: the links that a merge
        // drew from the first one go.
        merged["relationships"].as_array_mut().unwrap().push(json!({
            "spdxElementId": DOCUMENT, "relationshipType": "DESCRIBES", "relatedSpdxElement": lib
        }));
        let merged = merge(merged, &parts, &options(), "s").unwrap();
        let links = merged["relationships"].as_array().unwrap();
        assert!(!links.iter().any(|l| l["relationshipType"] == "CONTAINS"));
        assert_eq!(links.len(), 8);
        // An asset that the SBOM holds and no merge added.
        let mut clash = spdx_sbom();
        clash["packages"][1]["SPDXID"] = ours;
        clash["relationships"][1]["relatedSpdxElement"] = clash["packages"][1]["SPDXID"].clone();
        let error = merge(clash, &parts, &options(), "s").unwrap_err();
        assert!(matches!(error, Error::Refused(_)), "{error}");
    }

    #[test]
    fn spdx_that_describes_several_things_gets_the_assets_at_the_document() {
        let mut sbom = spdx_sbom();
        sbom["relationships"].as_array_mut().unwrap().push(json!({
            "spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-Package-left-pad"
        }));
        let merged = merge(sbom, &parts_in(SpecVersion::V1_7), &options(), "s").unwrap();
        let added: Vec<&Value> = merged["relationships"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| {
                r["relatedSpdxElement"]
                    .as_str()
                    .unwrap()
                    .starts_with("SPDXRef-qnsqy-cbom-crypto-private-key")
            })
            .collect();
        assert_eq!(added.len(), 1);
        assert_eq!(added[0]["spdxElementId"], "SPDXRef-DOCUMENT");
        assert_eq!(added[0]["relationshipType"], "DESCRIBES");
    }
}
