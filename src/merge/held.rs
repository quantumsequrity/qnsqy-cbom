//! Libraries that an SBOM lists already. A merge lists none of them a second
//! time: what the scan knows of such a library goes to the component that the
//! SBOM has for it, as properties of this tool, and links and findings point
//! there. A later merge takes that out again first.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{json, Map, Value};

use super::array_of;
use crate::output::cyclonedx::PROPERTY_PREFIX;
use crate::output::parts::{self, CryptoParts, ADDED_PROPERTY};
use crate::output::spdx;

/// On a component of the SBOM: what a merge added to it.
const EXTENDED: &str = "qnsqy-cbom:merge.extended";
/// The values of that property.
const PROPERTIES: &str = "properties";
const WITH_EVIDENCE: &str = "properties, evidence";
const WITH_PLACES: &str = "properties, evidence.occurrences";
/// How deep components are looked at that lie in each other.
const MOST_NESTED: usize = 64;
/// Qualifiers of a package URL that say in which form a package comes. Any
/// other one, such as `repository_url` and `classifier`, can name another
/// package.
const OF_THE_FORM: [&str; 3] = ["goarch", "goos", "type"];
/// The types of a package URL whose names are alike in small and in large
/// letters.
const WITHOUT_CASE: [&str; 6] = ["composer", "golang", "hex", "nuget", "pub", "pypi"];

/// The parts of a CBOM that an SBOM has already: the identifier of each part,
/// and that of the component or package which the SBOM has for it.
#[derive(Default)]
pub(super) struct Held {
    pub(super) at: BTreeMap<String, String>,
    /// By the identifier in the SBOM.
    parts: BTreeMap<String, Value>,
}

/// A text with its escapes (`%40`) resolved.
fn unescaped(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while let Some(byte) = bytes.get(at) {
        let escaped = (*byte == b'%')
            .then(|| text.get(at + 1..at + 3))
            .flatten()
            .and_then(|digits| u8::from_str_radix(digits, 16).ok());
        out.push(escaped.unwrap_or(*byte));
        at += if escaped.is_some() { 3 } else { 1 };
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// What a package URL names, in one way of writing it: without the qualifiers
/// that only say in which form the package comes.
fn package_of(purl: &str) -> Option<String> {
    let rest = purl.strip_prefix("pkg:")?.trim_start_matches('/');
    let (rest, inside) = rest.split_once('#').unwrap_or((rest, ""));
    let (package, qualifiers) = rest.split_once('?').unwrap_or((rest, ""));
    let mut others: Vec<&str> = qualifiers
        .split('&')
        .filter(|one| {
            let name = one.split('=').next().unwrap_or_default();
            !name.is_empty() && !OF_THE_FORM.contains(&name)
        })
        .collect();
    others.sort_unstable();
    let mut package = unescaped(package);
    let kind = package.split('/').next().unwrap_or_default();
    let kind = kind.to_ascii_lowercase();
    if WITHOUT_CASE.contains(&kind.as_str()) {
        package = package.to_ascii_lowercase();
    }
    if kind == "pypi" {
        let (name, version) = package.split_once('@').unwrap_or((&package, ""));
        // PEP 503: one hyphen for every run of these three signs.
        let words: Vec<&str> = name.split(['-', '_', '.']).collect();
        let mut plain = String::new();
        for (place, word) in words.iter().enumerate() {
            let first_or_last = place == 0 || place + 1 == words.len();
            if !word.is_empty() || first_or_last {
                if place > 0 {
                    plain.push('-');
                }
                plain.push_str(word);
            }
        }
        package = format!("{plain}@{version}");
    }
    Some(format!("{package}?{}#{inside}", others.join("&")))
}

/// The packages that the parts name, each with its part.
fn wanted(parts: &CryptoParts) -> BTreeMap<String, &Value> {
    let mut out = BTreeMap::new();
    for part in &parts.components {
        let purl = part.get("purl").and_then(Value::as_str);
        if let (Some(package), Some(_)) = (purl.and_then(package_of), parts::bom_ref(part)) {
            out.entry(package).or_insert(part);
        }
    }
    out
}

impl Held {
    /// The parts that a CycloneDX document has among its components, at every
    /// depth. One that this tool wrote or assessed is an asset of its own,
    /// and one with a signature must stay as it is.
    pub(super) fn by_cyclonedx(doc: &Map<String, Value>, parts: &CryptoParts) -> Self {
        let mut held = Self::default();
        let mut wanted = wanted(parts);
        held.look_at(doc.get("components"), 0, &mut wanted);
        held
    }

    fn look_at(
        &mut self,
        list: Option<&Value>,
        depth: usize,
        wanted: &mut BTreeMap<String, &Value>,
    ) {
        if depth > MOST_NESTED || wanted.is_empty() {
            return;
        }
        for component in list.and_then(Value::as_array).into_iter().flatten() {
            let text = |name: &str| component.get(name).and_then(Value::as_str);
            if text("type") == Some("library")
                && !parts::is_managed(component)
                && component.get("signature").is_none()
            {
                if let (Some(id), Some(package)) = (text("bom-ref"), text("purl")) {
                    self.is(id, package, wanted);
                }
            }
            self.look_at(component.get("components"), depth + 1, wanted);
        }
    }

    /// The parts that an SPDX document has among its packages.
    pub(super) fn by_spdx(doc: &Map<String, Value>, parts: &CryptoParts) -> Self {
        let mut held = Self::default();
        let mut wanted = wanted(parts);
        let packages = doc.get("packages").and_then(Value::as_array);
        for package in packages.into_iter().flatten() {
            let Some(id) = package.get("SPDXID").and_then(Value::as_str) else {
                continue;
            };
            let references = package.get("externalRefs").and_then(Value::as_array);
            for one in references.into_iter().flatten() {
                let text = |name: &str| one.get(name).and_then(Value::as_str);
                if let (Some("purl"), Some(purl)) =
                    (text("referenceType"), text("referenceLocator"))
                {
                    self::Held::is(&mut held, id, purl, &mut wanted);
                }
            }
        }
        held
    }

    /// Note that the SBOM has a package under an identifier, when it is one of
    /// those wanted.
    fn is(&mut self, id: &str, purl: &str, wanted: &mut BTreeMap<String, &Value>) {
        if id.is_empty() || self.parts.contains_key(id) {
            return;
        }
        let part = package_of(purl).and_then(|package| wanted.remove(&package));
        if let Some((part, reference)) = part.and_then(|part| Some((part, parts::bom_ref(part)?))) {
            self.at.insert(reference.to_string(), id.to_string());
            self.parts.insert(id.to_string(), part.clone());
        }
    }

    /// The parts that the SBOM does not have. What the scan depends on
    /// directly holds for these alone: how a program depends on a library, the
    /// SBOM says itself.
    pub(super) fn others(&self, parts: &CryptoParts) -> CryptoParts {
        let mut others = parts.clone();
        let is_held = |reference: &str| self.at.contains_key(reference);
        others
            .components
            .retain(|part| !parts::bom_ref(part).is_some_and(is_held));
        others.top_level.retain(|reference| !is_held(reference));
        others
    }

    /// Let the links and the findings of the parts point at the components of
    /// the SBOM.
    pub(super) fn turn(&self, parts: &mut CryptoParts) {
        let turn = |reference: &mut Value| {
            if let Some(id) = reference.as_str().and_then(|own| self.at.get(own)) {
                *reference = json!(id);
            }
        };
        for entry in &mut parts.dependencies {
            if let Some(from) = entry.get_mut("ref") {
                turn(from);
            }
            for member in ["dependsOn", "provides"] {
                if let Some(Value::Array(to)) = entry.get_mut(member) {
                    to.iter_mut().for_each(turn);
                }
            }
        }
        for finding in &mut parts.vulnerabilities {
            if let Some(Value::Array(affects)) = finding.get_mut("affects") {
                affects
                    .iter_mut()
                    .filter_map(|one| one.get_mut("ref"))
                    .for_each(turn);
            }
        }
    }

    /// Add to the components of a CycloneDX document what is known of them.
    pub(super) fn extend_cyclonedx(mut self, doc: &mut Map<String, Value>) {
        if let Some(Value::Array(list)) = doc.get_mut("components") {
            self.extend(list, 0);
        }
    }

    fn extend(&mut self, list: &mut [Value], depth: usize) {
        if depth > MOST_NESTED || self.parts.is_empty() {
            return;
        }
        for component in list {
            let part = parts::bom_ref(component).and_then(|id| self.parts.remove(id));
            if let (Some(part), Some(members)) = (part, component.as_object_mut()) {
                add_to_component(members, &part);
            }
            if let Some(Value::Array(inside)) = component.get_mut("components") {
                self.extend(inside, depth + 1);
            }
        }
    }

    /// Add to the packages of an SPDX document what is known of them.
    pub(super) fn extend_spdx(mut self, doc: &mut Map<String, Value>, timestamp: &str) {
        let packages = doc.get_mut("packages").and_then(Value::as_array_mut);
        for package in packages.into_iter().flatten() {
            let id = package.get("SPDXID").and_then(Value::as_str);
            let Some(mut part) = id.and_then(|id| self.parts.remove(id)) else {
                continue;
            };
            if let Some(members) = part.as_object_mut() {
                mark(members, None, PROPERTIES);
            }
            if let Some(notes) = package
                .as_object_mut()
                .and_then(|package| array_of(package, "annotations"))
            {
                notes.extend(spdx::notes(&part, timestamp));
            }
        }
    }
}

fn name_of(property: &Value) -> &str {
    let name = property.get("name").and_then(Value::as_str);
    name.unwrap_or_default()
}

/// Add the properties of a part, and the mark of a merge which says `what` it
/// added. A part itself loses only the mark of what is added whole.
fn mark(members: &mut Map<String, Value>, part: Option<&Value>, what: &str) {
    #[cfg(test)]
    crate::output::names::check("merge.extended");
    let Some(properties) = array_of(members, "properties") else {
        return;
    };
    let own = part.and_then(|part| part.get("properties"));
    let own = own.and_then(Value::as_array).into_iter().flatten();
    properties.extend(own.cloned());
    properties.retain(|property| name_of(property) != ADDED_PROPERTY);
    properties.push(json!({ "name": EXTENDED, "value": what }));
}

/// Add what is known of a library to the component of the SBOM. The evidence
/// that the SBOM has stays; the places are added where it names none.
fn add_to_component(members: &mut Map<String, Value>, part: &Value) {
    let mut what = PROPERTIES;
    if let Some(evidence) = part.get("evidence") {
        match members.get_mut("evidence") {
            None => {
                members.insert("evidence".to_string(), evidence.clone());
                what = WITH_EVIDENCE;
            }
            Some(Value::Object(theirs)) if !theirs.contains_key("occurrences") => {
                if let Some(places) = evidence.get("occurrences") {
                    theirs.insert("occurrences".to_string(), places.clone());
                    what = WITH_PLACES;
                }
            }
            Some(_) => {}
        }
    }
    mark(members, Some(part), what);
}

/// Take out of the components of a CycloneDX document what an earlier merge
/// added to them. The answer has the identifiers of these components.
pub(super) fn take_back_cyclonedx(doc: &mut Map<String, Value>) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    if let Some(Value::Array(list)) = doc.get_mut("components") {
        take_back(list, 0, &mut out);
    }
    out
}

fn take_back(list: &mut [Value], depth: usize, out: &mut BTreeSet<String>) {
    if depth > MOST_NESTED {
        return;
    }
    for component in list {
        let what = parts::property(component, EXTENDED).map(str::to_string);
        if let (Some(what), Some(members)) = (what, component.as_object_mut()) {
            if let Some(Value::Array(properties)) = members.get_mut("properties") {
                properties.retain(|property| !name_of(property).starts_with(PROPERTY_PREFIX));
                if properties.is_empty() {
                    members.remove("properties");
                }
            }
            match (what.as_str(), members.get_mut("evidence")) {
                (WITH_EVIDENCE, _) => {
                    members.remove("evidence");
                }
                (WITH_PLACES, Some(Value::Object(evidence))) => {
                    evidence.remove("occurrences");
                }
                _ => {}
            }
            out.extend(parts::bom_ref(component).map(str::to_string));
        }
        if let Some(Value::Array(inside)) = component.get_mut("components") {
            take_back(inside, depth + 1, out);
        }
    }
}

/// The part of a CBOM that an annotation of an SPDX package holds.
pub(super) fn part_in(annotation: &Value) -> Option<Value> {
    let comment = annotation.get("comment")?.as_str()?;
    serde_json::from_str(comment.strip_prefix(spdx::COMPONENT_ANNOTATION)?).ok()
}

/// The same for the packages of an SPDX document.
pub(super) fn take_back_spdx(doc: &mut Map<String, Value>) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let packages = doc.get_mut("packages").and_then(Value::as_array_mut);
    for package in packages.into_iter().flatten() {
        let Some(members) = package.as_object_mut() else {
            continue;
        };
        let Some(Value::Array(notes)) = members.get_mut("annotations") else {
            continue;
        };
        let is_extended = notes
            .iter()
            .filter_map(part_in)
            .any(|part| parts::property(&part, EXTENDED).is_some());
        if !is_extended {
            continue;
        }
        notes.retain(|note| {
            let comment = note.get("comment").and_then(Value::as_str);
            !comment.is_some_and(|comment| {
                [spdx::COMPONENT_ANNOTATION, spdx::FINDING_ANNOTATION]
                    .iter()
                    .any(|begins| comment.starts_with(begins))
            })
        });
        if notes.is_empty() {
            members.remove("annotations");
        }
        let id = members.get("SPDXID").and_then(Value::as_str);
        out.extend(id.map(str::to_string));
    }
    out
}

/// How many components or packages of a merged SBOM got something added.
pub(super) fn count(merged: &Value) -> usize {
    fn among(list: Option<&Value>, depth: usize) -> usize {
        let list = list.and_then(Value::as_array).into_iter().flatten();
        list.filter(|_| depth <= MOST_NESTED)
            .map(|component| {
                usize::from(parts::property(component, EXTENDED).is_some())
                    + among(component.get("components"), depth + 1)
            })
            .sum()
    }
    let packages = merged.get("packages").and_then(Value::as_array);
    let packages = packages.into_iter().flatten().filter(|package| {
        let notes = package.get("annotations").and_then(Value::as_array);
        notes
            .into_iter()
            .flatten()
            .filter_map(part_in)
            .any(|part| parts::property(&part, EXTENDED).is_some())
    });
    among(merged.get("components"), 0) + packages.count()
}

#[cfg(test)]
#[path = "held_tests.rs"]
mod tests;
