//! Several CBOMs in one document: an overview that points at each of them,
//! or one CBOM with the assets of all.
//!
//! What two documents call by one identifier is not always one thing: the
//! settings in `etc/nginx.conf` of two computers have the same identifier in
//! both. So everything keeps to its own document, under an identifier that
//! begins with the name of that document. Only what is known by its own
//! content is one asset in the result: an algorithm with the same facts, a
//! certificate with the same hash, and a key with the same public part.
//!
//! * Each place says from which document it came.
//! * A relation is there when one of the documents has it, and only then.
//! * Where two documents say something different of one asset, both stay: the
//!   answer of the newest document in its field, the other in a property that
//!   says where it is from. What decides a finding follows the rules of a scan
//!   that sees the asset in two places: a key that lies in the clear in one
//!   document is a key in the clear.
//! * A secret that another tool wrote into its document is not repeated, and a
//!   signature over a part, which is changed here, is left out.
//! * What a scan said of itself (what it did not read, its options) stays with
//!   the thing that was scanned.

use crate::error::{Error, Result};
use crate::handed_on::list_in;
use crate::hybrids::PART_OF;
use crate::model::inventory::merge_properties;
use crate::model::Basis;
use crate::model::LOCKS_A_COPY;
use crate::output::cyclonedx::{self, NIST_DATES, NIST_DATES_UP_TO_1_2_0, PROPERTY_PREFIX};
use crate::output::parts;
use crate::validate::{self, Schema};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

/// The most documents of one result.
const MOST: usize = 1_000;
/// The longest name of a document in identifiers and places.
const LONGEST: usize = 64;
/// The longest value that a note on a difference repeats.
const LONGEST_VALUE: usize = 1_000;
/// The members of a document that a result carries over from the others. The
/// rest is named and stays in the documents.
const CARRIED: &[&str] = &[
    "$schema",
    "bomFormat",
    "specVersion",
    "serialNumber",
    "version",
    "metadata",
    "components",
    "services",
    "dependencies",
    "compositions",
    "vulnerabilities",
    "annotations",
    "externalReferences",
    "properties",
];

/// Members that hold one identifier of another entry (schemas of 1.6 and 1.7).
const ONE: &[&str] = &[
    "bom-ref",
    "ref",
    "algorithmRef",
    "signatureAlgorithmRef",
    "subjectPublicKeyRef",
    "asserter",
];
/// Members that hold a list of them.
const MANY: &[&str] = &[
    "dependsOn",
    "provides",
    "dependencies",
    "vulnerabilities",
    "assemblies",
    "subjects",
    "cryptoRefArray",
    "algorithms",
    "tools",
    "patentRefs",
    "encr",
    "prf",
    "integ",
    "ke",
    "auth",
];
/// The kinds of IKEv2 transforms, in which `algorithm` is an identifier.
const TRANSFORMS: &[&str] = &["encr", "prf", "integ", "ke", "auth"];
/// Members that hold an address or an identifier.
const EITHER: &[&str] = &["source", "destination"];
/// The properties of this tool with an identifier as their value: the links
/// for which version 1.6 has no member, and the secret that is the same.
const LINK_PROPERTIES: [&str; 2] = ["qnsqy-cbom:related.", "qnsqy-cbom:secret.sameAs"];

/// One of the documents.
#[derive(Debug, Clone)]
pub struct Source {
    file: String,
    document: Value,
    sha256: String,
    secrets_left_out: usize,
}

impl Source {
    /// A document, with the name of its file (for messages, and for its name
    /// in the result) and the SHA-256 of that file. The secrets that another
    /// tool wrote into it are taken out here, so that none of them can reach
    /// a result.
    #[must_use]
    pub fn new(file: String, mut document: Value, sha256: String) -> Self {
        let secrets_left_out = crate::handed_on::clean(&mut document);
        Self {
            file,
            document,
            sha256,
            secrets_left_out,
        }
    }

    /// The name of its file.
    #[must_use]
    pub fn file(&self) -> &str {
        &self.file
    }

    /// How many secrets stood in it.
    #[must_use]
    pub fn secrets_left_out(&self) -> usize {
        self.secrets_left_out
    }
}

/// The name of a document in identifiers and places: that of the thing it is
/// about, or of its file when that is a path or nothing.
fn label(source: &Source, taken: &mut BTreeSet<String>) -> String {
    let subject = source
        .document
        .pointer("/metadata/component/name")
        .and_then(Value::as_str)
        .unwrap_or("");
    let file = source.file.rsplit(['/', '\\']).next().unwrap_or("");
    let file = file.split(".cdx").next().unwrap_or(file);
    let file = file.strip_suffix(".json").unwrap_or(file);
    let is_path = subject.contains(['/', '\\']) || !subject.contains(char::is_alphanumeric);
    let plain: String = if is_path { file } else { subject }
        .chars()
        .take(LONGEST)
        .map(|c| match c {
            c if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') => c,
            _ => '-',
        })
        .collect();
    let stem = match plain.trim_matches(['-', '.']) {
        "" => "document".to_string(),
        some => some.to_string(),
    };
    let mut name = stem.clone();
    let mut number = 2;
    while !taken.insert(name.clone()) {
        name = format!("{stem}-{number}");
        number += 1;
    }
    name
}

/// The identifiers of one document in the result.
struct Names {
    /// The name of the document
    label: String,
    /// The assets that are known by their content, with their new names
    shared: BTreeMap<String, String>,
    /// Every identifier of the document
    given: BTreeSet<String>,
}

impl Names {
    fn new_name(&self, old: &str) -> String {
        if old.starts_with("urn:cdx:") {
            return old.to_string();
        }
        match self.shared.get(old) {
            Some(new) => new.clone(),
            None => format!("{}/{old}", self.label),
        }
    }

    /// Give every identifier in a value its new name. The nesting is bounded:
    /// the reader of JSON allows 128 levels.
    fn rename(&self, value: &mut Value, inside: &str) {
        match value {
            Value::Object(members) => {
                // A signature over a part does not hold for the changed part.
                members.retain(|name, member| !is_signature(name, member));
                let is_link = inside == "properties"
                    && members
                        .get("name")
                        .and_then(Value::as_str)
                        .is_some_and(|name| LINK_PROPERTIES.iter().any(|p| name.starts_with(p)));
                for (name, member) in members.iter_mut() {
                    let name = name.as_str();
                    match member {
                        Value::String(text) if is_link && name == "value" => {
                            *text = self.new_name(text);
                        }
                        Value::String(text)
                            if ONE.contains(&name)
                                || (name == "algorithm" && TRANSFORMS.contains(&inside))
                                || (EITHER.contains(&name) && self.given.contains(text)) =>
                        {
                            *text = self.new_name(text);
                        }
                        other => self.rename(other, name),
                    }
                }
            }
            Value::Array(items) => {
                for item in items {
                    match item {
                        Value::String(text)
                            if MANY.contains(&inside)
                                || (EITHER.contains(&inside) && self.given.contains(text)) =>
                        {
                            *text = self.new_name(text);
                        }
                        other => self.rename(other, inside),
                    }
                }
            }
            _ => {}
        }
    }
}

fn is_signature(name: &str, member: &Value) -> bool {
    name == "signature" && member.is_object()
}

/// Whether something in a value has a signature of its own.
fn is_signed(value: &Value) -> bool {
    match value {
        Value::Object(members) => members
            .iter()
            .any(|(name, member)| is_signature(name, member) || is_signed(member)),
        Value::Array(items) => items.iter().any(is_signed),
        _ => false,
    }
}

fn collect(value: &Value, out: &mut BTreeSet<String>) {
    match value {
        Value::Object(members) => {
            for (name, member) in members {
                match member.as_str() {
                    Some(text) if name == "bom-ref" => {
                        out.insert(text.to_string());
                    }
                    _ => collect(member, out),
                }
            }
        }
        Value::Array(items) => items.iter().for_each(|item| collect(item, out)),
        _ => {}
    }
}

fn list<'a>(value: &'a Value, name: &str) -> &'a [Value] {
    value
        .get(name)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

/// Whether the identifier of a key of this tool comes from its public part:
/// the public key says the hash that the identifier begins with.
fn of_public_part(component: &Value, end: &str) -> bool {
    component
        .pointer("/cryptoProperties/relatedCryptoMaterialProperties/id")
        .and_then(Value::as_str)
        .and_then(|id| id.strip_prefix("SHA256:"))
        .is_some_and(|hash| end.len() == 32 && hash.starts_with(end))
}

/// Whether the identifier of a certificate of this tool comes from its hash,
/// which stands in a property, and in older documents in the field.
fn of_whole_certificate(component: &Value, end: &str) -> bool {
    let field = "/cryptoProperties/certificateProperties/fingerprint/content";
    parts::property(component, "qnsqy-cbom:x509.sha256")
        .or_else(|| component.pointer(field).and_then(Value::as_str))
        .is_some_and(|hash| end.len() == 32 && hash.starts_with(end))
}

/// The assets of a document that are known by their content, with the name
/// that each has in every document.
fn shared(document: &Value) -> BTreeMap<String, String> {
    let components = list(document, "components");
    let public: BTreeSet<&str> = components
        .iter()
        .filter(|component| parts::is_managed(component))
        .filter_map(|component| {
            let end = parts::bom_ref(component)?.strip_prefix("crypto/public-key/")?;
            of_public_part(component, end).then_some(end)
        })
        .collect();
    let mut out = BTreeMap::new();
    for component in components {
        let Some(reference) = parts::bom_ref(component) else {
            continue;
        };
        let kind = component
            .pointer("/cryptoProperties/assetType")
            .and_then(Value::as_str);
        let own = parts::is_managed(component)
            && match reference
                .split_once('/')
                .and_then(|(top, rest)| (top == "crypto").then(|| rest.split_once('/')).flatten())
            {
                // By how it was found: stated, called in code, in a program.
                Some(("algorithm" | "code" | "program", _)) => kind == Some("algorithm"),
                Some(("certificate", end)) => of_whole_certificate(component, end),
                Some(("public-key" | "private-key", end)) => public.contains(end),
                _ => false,
            };
        if own {
            out.insert(reference.to_string(), reference.to_string());
        } else if kind == Some("algorithm") {
            // Of another tool: the same name and the same facts.
            let mut hasher = Sha256::new();
            for member in ["name", "cryptoProperties"] {
                let value = component.get(member).unwrap_or(&Value::Null);
                hasher.update(canonical(value).as_bytes());
                hasher.update([0]);
            }
            let hash = crate::parse::hex(&hasher.finalize());
            let hash = hash.get(..32).unwrap_or(&hash);
            out.insert(reference.to_string(), format!("joined/algorithm/{hash}"));
        }
    }
    out
}

/// A value as text, with the members of every object by name: two tools can
/// write the same thing in two orders.
fn canonical(value: &Value) -> String {
    fn sorted(value: &Value) -> Value {
        match value {
            Value::Object(members) => {
                let by_name: BTreeMap<&String, &Value> = members.iter().collect();
                let sorted = by_name.into_iter().map(|(n, m)| (n.clone(), sorted(m)));
                Value::Object(sorted.collect())
            }
            Value::Array(items) => Value::Array(items.iter().map(sorted).collect()),
            other => other.clone(),
        }
    }
    sorted(value).to_string()
}

/// Add what is not in the list yet. With a set, because the lists of a
/// hostile document can be long.
fn add_new(out: &mut Vec<Value>, items: Vec<Value>) {
    let mut seen: BTreeSet<String> = out.iter().map(canonical).collect();
    out.extend(
        items
            .into_iter()
            .filter(|item| seen.insert(canonical(item))),
    );
}

fn property(name: &str, value: &str) -> Value {
    #[cfg(test)]
    crate::output::names::check(&format!("join.{name}"));
    json!({ "name": format!("{PROPERTY_PREFIX}join.{name}"), "value": value })
}

/// Write the name of the document before every place of a component and of
/// those in it, and note it on the component.
fn mark_places(component: &mut Value, label: &str) {
    let Some(members) = component.as_object_mut() else {
        return;
    };
    let places = members
        .get_mut("evidence")
        .and_then(|evidence| evidence.get_mut("occurrences"))
        .and_then(Value::as_array_mut);
    for place in places.into_iter().flatten() {
        if let Some(Value::String(location)) = place.get_mut("location") {
            *location = format!("{label}:{location}");
        }
    }
    if let Some(inner) = members.get_mut("components").and_then(Value::as_array_mut) {
        for component in inner {
            mark_places(component, label);
        }
    }
    if let Some(properties) = list_in(members, "properties") {
        // An asset of a document that is a join itself says already where it
        // comes from.
        let mut known = false;
        for one in properties.iter_mut() {
            let name = name_of(one).to_string();
            let Some(Value::String(value)) = one.get_mut("value") else {
                continue;
            };
            if name == FROM {
                let all: Vec<String> = value
                    .split(", ")
                    .map(|from| format!("{label}:{from}"))
                    .collect();
                *value = all.join(", ");
                known = true;
            } else if name.starts_with(DIFFERS) {
                *value = format!("{label}: {value}");
            }
        }
        if !known {
            properties.push(property("from", label));
        }
    }
}

/// A value in a note.
fn short(value: &Value) -> String {
    let text = match value {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    };
    if text.chars().count() <= LONGEST_VALUE {
        return text;
    }
    let mut cut: String = text.chars().take(LONGEST_VALUE).collect();
    cut.push_str("...");
    cut
}

/// The lists of an asset that add up. Any other list is one answer as a whole.
const ADD_UP: &[&str] = &[
    "components",
    "cryptoFunctions",
    "externalReferences",
    "identity",
    "relatedCryptographicAssets",
    "tags",
];

/// Whether an object is a group of facts, each an answer of its own. Any other
/// object is one answer: the way a key is protected and the algorithm for it
/// do not come from two documents.
fn is_group(path: &str, name: &str) -> bool {
    match path {
        "" => matches!(name, "cryptoProperties" | "evidence"),
        "cryptoProperties." => name.ends_with("Properties"),
        _ => false,
    }
}

/// Add what another document says of the same asset. What both say in the
/// same way stands once. Where they differ, the answer that is there stays,
/// and the other one is noted.
fn unite(
    into: &mut Map<String, Value>,
    from: Map<String, Value>,
    path: &str,
    label: &str,
    notes: &mut Vec<String>,
) {
    for (name, value) in from {
        let Some(mine) = into.get_mut(&name) else {
            into.insert(name, value);
            continue;
        };
        if *mine == value {
            continue;
        }
        match (mine, value) {
            (Value::Object(mine), Value::Object(theirs)) if is_group(path, &name) => {
                unite(mine, theirs, &format!("{path}{name}."), label, notes);
            }
            (Value::Array(mine), Value::Array(theirs)) if ADD_UP.contains(&name.as_str()) => {
                add_new(mine, theirs);
            }
            (_, theirs) => notes.push(format!("{path}{name} in {label}: {}", short(&theirs))),
        }
    }
}

/// The values of the properties of a component, by name.
fn by_name(properties: &[Value]) -> BTreeMap<String, Vec<String>> {
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for one in properties {
        let text = |member: &str| one.get(member).and_then(Value::as_str);
        out.entry(text("name").unwrap_or_default().to_string())
            .or_default()
            .push(text("value").unwrap_or_default().to_string());
    }
    out
}

/// The property with the documents that an asset comes from. One property for
/// all, because the reader of a document keeps one value for each name.
const FROM: &str = "qnsqy-cbom:join.from";
/// The start of the names of the properties with the answers that do not
/// stand. They are numbered.
const DIFFERS: &str = "qnsqy-cbom:join.differs.";
/// The property with the number of all places, where not all are listed.
const TOTAL: &str = "qnsqy-cbom:occurrences.total";

/// How many places an asset has, listed or not.
fn places(component: &Map<String, Value>) -> u64 {
    let listed = component
        .get("evidence")
        .map_or(0, |evidence| list(evidence, "occurrences").len());
    component
        .get("properties")
        .and_then(Value::as_array)
        .and_then(|properties| by_name(properties).get(TOTAL)?.first()?.parse::<u64>().ok())
        .unwrap_or(0)
        .max(u64::try_from(listed).unwrap_or(u64::MAX))
}

/// The platform of the programs that an algorithm was found in.
fn platform(component: &Map<String, Value>) -> Option<&Value> {
    let crypto = component.get("cryptoProperties")?;
    crypto.pointer("/algorithmProperties/implementationPlatform")
}

/// The name of a property.
fn name_of(property: &Value) -> &str {
    property
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or_default()
}

/// Whether a property of this tool can stand several times on one asset, or
/// is one of a numbered list.
fn is_list(name: &str) -> bool {
    name.starts_with(DIFFERS)
        || name
            .strip_prefix(PROPERTY_PREFIX)
            .is_some_and(|name| name == "finding" || name.starts_with("related."))
}

/// The properties of an asset: those with one value by name, and the others.
fn answers(properties: Vec<Value>) -> (BTreeMap<String, String>, Vec<Value>) {
    let values = by_name(&properties);
    let (mut one, mut others) = (BTreeMap::new(), Vec::new());
    for property in properties {
        let name = name_of(&property);
        match values.get(name).map(Vec::as_slice) {
            Some([value]) if !is_list(name) && property.get("value").is_some() => {
                one.insert(name.to_string(), value.clone());
            }
            _ => others.push(property),
        }
    }
    (one, others)
}

/// The words for how an asset was seen, in the order in which the writer asks
/// for them ([`crate::plan::evidence`]).
const SEEN: &[&str] = &[
    "unresolved",
    "loaded",
    "offered",
    "linked",
    "declared",
    "referenced",
    "observed",
    "configured",
    "present",
    "reported",
    "assumed",
    "mentioned",
];

/// Unite what two copies say of the dates of NIST, `nist-transition` and the
/// name up to version 1.2.0. A document up to that version has only the old
/// name, with dates that NIST replaced: beside a copy with the new name, or
/// beside one without dates, they do not hold.
fn unite_dates(mine: &mut BTreeMap<String, String>, theirs: &mut BTreeMap<String, String>) {
    let old = mine
        .remove(NIST_DATES_UP_TO_1_2_0)
        .zip(theirs.remove(NIST_DATES_UP_TO_1_2_0));
    let new = mine
        .remove(NIST_DATES)
        .or_else(|| theirs.remove(NIST_DATES));
    theirs.remove(NIST_DATES);
    if let Some(dates) = new {
        mine.insert(NIST_DATES.to_string(), dates.clone());
        mine.insert(NIST_DATES_UP_TO_1_2_0.to_string(), dates);
    } else if let Some((dates, _)) = old {
        mine.insert(NIST_DATES_UP_TO_1_2_0.to_string(), dates);
    }
}

/// Unite the properties of one asset in two documents. Those of this tool
/// follow the rules of a scan that finds the asset in two places, so the order
/// of the documents hides no finding. Of others the first value stays.
fn unite_properties(held: &mut BTreeMap<String, String>, new: BTreeMap<String, String>) {
    let mut mine = BTreeMap::new();
    let mut theirs = BTreeMap::new();
    for (name, value) in std::mem::take(held) {
        match name.strip_prefix(PROPERTY_PREFIX) {
            Some(own) => mine.insert(own.to_string(), value),
            None => held.insert(name, value),
        };
    }
    for (name, value) in new {
        match name.strip_prefix(PROPERTY_PREFIX) {
            Some(own) => {
                theirs.insert(own.to_string(), value);
            }
            None => {
                held.entry(name).or_insert(value);
            }
        }
    }
    unite_dates(&mut mine, &mut theirs);
    // How the asset is known goes with the stronger proof.
    let basis = |of: &BTreeMap<String, String>| of.get("basis").and_then(|b| Basis::from_word(b));
    let seen = |of: &BTreeMap<String, String>| {
        let word = of.get("evidence");
        let place = word.and_then(|word| SEEN.iter().position(|one| one == word));
        place.unwrap_or(SEEN.len())
    };
    let stronger = basis(&theirs) > basis(&mine);
    // Known the same way, and with another verdict (the salts of RSA-PSS
    // signatures): the one that approves does not hide the other.
    let fips = |of: &BTreeMap<String, String>| match of.get("fips").map(String::as_str) {
        Some("approved") => 0,
        Some("conditional") => 1,
        _ => 2,
    };
    let stricter = stronger || (basis(&theirs) == basis(&mine) && fips(&theirs) > fips(&mine));
    let sooner = seen(&theirs) < seen(&mine);
    for (name, better) in [
        ("basis", stronger),
        ("fips", stricter),
        ("fips.basis", stricter),
        ("evidence", sooner),
    ] {
        if let Some(value) = theirs.remove(name) {
            if better || !mine.contains_key(name) {
                mine.insert(name.to_string(), value);
            }
        }
    }
    // What is only a part of a hybrid in one document, and stands by itself in
    // another, stands by itself.
    if let (Some(a), Some(b)) = (mine.remove(PART_OF), theirs.remove(PART_OF)) {
        let all: BTreeSet<&str> = a.split(", ").chain(b.split(", ")).collect();
        let all: Vec<&str> = all.into_iter().collect();
        mine.insert(PART_OF.to_string(), all.join(", "));
    }
    merge_properties(&mut mine, theirs);
    held.extend(
        mine.into_iter()
            .map(|(name, value)| (format!("{PROPERTY_PREFIX}{name}"), value)),
    );
}

/// What one document says of an asset.
struct Copy<'a> {
    /// The time of the document
    time: i64,
    /// Its name
    label: &'a str,
    component: Value,
}

/// Whether the entry is a key that lies there without protection.
fn is_in_the_clear(component: &Value) -> bool {
    component
        .pointer("/cryptoProperties/relatedCryptoMaterialProperties/securedBy/mechanism")
        .and_then(Value::as_str)
        .is_some_and(|mechanism| mechanism.eq_ignore_ascii_case("none"))
}

/// Whether the entry only stands for a part of hybrids.
fn is_part(component: &Value) -> bool {
    list(component, "properties")
        .iter()
        .any(|one| name_of(one).strip_prefix(PROPERTY_PREFIX) == Some(PART_OF))
}

/// Takes the places out of an entry that only stands for a part of hybrids:
/// they are those of the hybrids.
fn take_places(component: &mut Value) {
    if let Some(evidence) = component.get_mut("evidence").and_then(Value::as_object_mut) {
        evidence.remove("occurrences");
    }
    if let Some(properties) = component
        .get_mut("properties")
        .and_then(Value::as_array_mut)
    {
        properties.retain(|one| name_of(one) != TOTAL);
    }
}

/// The cipher that locks a key, as the entry of the key names it.
fn lock_of(component: &Value) -> Option<String> {
    component
        .pointer("/cryptoProperties/relatedCryptoMaterialProperties/securedBy/algorithmRef")
        .and_then(Value::as_str)
        .map(str::to_string)
}

/// Notes in the first entry the ciphers that lock the other copies of a key,
/// as a scan of all of them does. Version 1.6 has no member for it.
fn keep_locks(copies: &mut [Copy<'_>]) {
    let mut locks = copies.iter().map(|copy| lock_of(&copy.component));
    let decides = locks.next().flatten();
    let others: BTreeSet<String> = locks
        .flatten()
        .filter(|lock| Some(lock) != decides.as_ref())
        .collect();
    let first = copies.first_mut().and_then(|copy| {
        let path = "/cryptoProperties/relatedCryptoMaterialProperties";
        copy.component.pointer_mut(path)?.as_object_mut()
    });
    let Some(first) = first.filter(|_| !others.is_empty()) else {
        return;
    };
    if let Some(related) = list_in(first, "relatedCryptographicAssets") {
        let locks = others
            .into_iter()
            .map(|lock| json!({ "type": LOCKS_A_COPY, "ref": lock }));
        add_new(related, locks.collect());
    }
}

/// One entry of what the documents say of one asset.
fn united(mut copies: Vec<Copy<'_>>, schema: Schema) -> Value {
    // The answers of the first are those that stay. A copy in the clear
    // decides, as in a scan: the encryption of another copy does not protect
    // the key. Then the newest document knows best.
    copies.sort_by_key(|copy| (!is_in_the_clear(&copy.component), Reverse(copy.time)));
    let several = copies.len() > 1;
    if copies.iter().any(|copy| !is_part(&copy.component)) {
        for copy in copies.iter_mut().filter(|copy| is_part(&copy.component)) {
            take_places(&mut copy.component);
        }
    }
    if schema == Schema::CycloneDx17 {
        keep_locks(&mut copies);
    }
    let mut copies = copies.into_iter();
    let Some(first) = copies.next() else {
        return Value::Null;
    };
    let mut asset = first.component;
    let Some(into) = asset.as_object_mut().filter(|_| several) else {
        return asset;
    };
    let mut total = places(into);
    let before = list_in(into, "properties")
        .map(std::mem::take)
        .unwrap_or_default();
    let names = before.iter().filter_map(|one| one.get("name")?.as_str());
    let order: Vec<String> = names.map(str::to_string).collect();
    let (mut held, mut lists) = answers(before);
    held.remove(TOTAL);
    let mut from_all: Vec<String> = held.remove(FROM).into_iter().collect();
    let mut said = vec![(first.label, held.clone())];
    let mut notes = Vec::new();
    for copy in copies {
        let Value::Object(mut from) = copy.component else {
            continue;
        };
        total = total.saturating_add(places(&from));
        let (mut theirs, more) = match from.remove("properties") {
            Some(Value::Array(list)) => answers(list),
            _ => Default::default(),
        };
        theirs.remove(TOTAL);
        from_all.extend(theirs.remove(FROM).filter(|one| !from_all.contains(one)));
        lists.extend(more);
        said.push((copy.label, theirs.clone()));
        unite_properties(&mut held, theirs);
        // Every place is one of its own, so none is dropped as a repetition.
        let more = from
            .get_mut("evidence")
            .and_then(Value::as_object_mut)
            .and_then(|evidence| evidence.remove("occurrences"));
        // The platform is said only where it holds for every place.
        if platform(into) != platform(&from) {
            for one in [&mut *into, &mut from] {
                if let Some(facts) = one
                    .get_mut("cryptoProperties")
                    .and_then(|crypto| crypto.get_mut("algorithmProperties"))
                    .and_then(Value::as_object_mut)
                {
                    facts.remove("implementationPlatform");
                }
            }
        }
        unite(into, from, "", copy.label, &mut notes);
        if let Some(Value::Array(more)) = more {
            let evidence = into.entry("evidence").or_insert_with(|| json!({}));
            if let Some(have) = evidence
                .as_object_mut()
                .and_then(|evidence| list_in(evidence, "occurrences"))
            {
                have.extend(more);
            }
        }
    }
    // An answer that does not stand, and is not in the one that does.
    let words = |text: &str| -> BTreeSet<String> {
        let words = text.split([',', ';']).map(str::trim);
        words.map(str::to_string).collect()
    };
    for (label, said) in said {
        for (name, value) in said {
            // Dates that NIST replaced are no second answer, and the dates
            // of today have the other name as well.
            if name.strip_prefix(PROPERTY_PREFIX) == Some(NIST_DATES_UP_TO_1_2_0) {
                continue;
            }
            let stands = held.get(&name);
            if stands != Some(&value)
                && !stands.is_some_and(|text| words(&value).is_subset(&words(text)))
            {
                notes.push(format!("{name} in {label}: {}", short(&json!(value))));
            }
        }
    }
    let listed = into
        .get("evidence")
        .map_or(0, |evidence| list(evidence, "occurrences").len());
    if total > u64::try_from(listed).unwrap_or(u64::MAX) {
        held.insert(TOTAL.to_string(), total.to_string());
    }
    held.insert(FROM.to_string(), from_all.join(", "));
    let mut properties = Vec::new();
    for name in order {
        if let Some(value) = held.remove(&name) {
            properties.push(json!({ "name": name, "value": value }));
        }
    }
    properties.extend(
        held.into_iter()
            .map(|(name, value)| json!({ "name": name, "value": value })),
    );
    // What a join before this one noted comes first.
    let (noted, lists): (Vec<Value>, Vec<Value>) = lists
        .into_iter()
        .partition(|one| name_of(one).starts_with(DIFFERS));
    add_new(&mut properties, lists);
    let noted = noted.iter().filter_map(|one| one.get("value")?.as_str());
    let notes = noted.chain(notes.iter().map(String::as_str));
    properties.extend(
        notes
            .zip(1..)
            .map(|(note, n)| json!({ "name": format!("{DIFFERS}{n}"), "value": note })),
    );
    if let Some(slot) = list_in(into, "properties") {
        *slot = properties;
    }
    asset
}

/// The time that a document states, in seconds. One without a time counts as
/// the oldest.
fn time_of(document: &Value) -> i64 {
    document
        .pointer("/metadata/timestamp")
        .and_then(Value::as_str)
        .and_then(|time| OffsetDateTime::parse(time.trim(), &Rfc3339).ok())
        .map_or(i64::MIN, OffsetDateTime::unix_timestamp)
}

/// The address of a document for a link from another (BOM-Link).
fn address(document: &Value) -> Option<String> {
    let serial = document.get("serialNumber")?.as_str()?;
    let serial = serial.strip_prefix("urn:uuid:")?;
    let version = document.get("version").and_then(Value::as_u64).unwrap_or(1);
    Some(format!("urn:cdx:{serial}/{version}"))
}

/// The thing that a document is about, as a component, with the link to the
/// document.
fn subject(source: &Source, names: &Names) -> Value {
    let mut component = source
        .document
        .pointer("/metadata/component")
        .filter(|component| component.is_object())
        .cloned()
        .unwrap_or_else(|| {
            json!({
                "type": "file",
                "name": names.label,
                "description": "The document does not say what it is about."
            })
        });
    names.rename(&mut component, "");
    mark_places(&mut component, &names.label);
    let Some(members) = component.as_object_mut() else {
        return component;
    };
    members
        .entry("bom-ref")
        .or_insert_with(|| json!(format!("{}/document", names.label)));
    if let Some(url) = address(&source.document) {
        if let Some(links) = list_in(members, "externalReferences") {
            links.push(json!({
                "type": "bom",
                "url": url,
                "comment": format!("The CBOM {} as it was given", names.label),
                "hashes": [{ "alg": "SHA-256", "content": source.sha256 }]
            }));
        }
    }
    if let Some(properties) = list_in(members, "properties") {
        properties.push(property("sha256", &source.sha256));
        if let Some(time) = source
            .document
            .pointer("/metadata/timestamp")
            .and_then(Value::as_str)
        {
            properties.push(property("time", time));
        }
    }
    component
}

/// The documents, checked, with the names in them.
fn prepared(sources: &[Source]) -> Result<(Vec<Names>, Schema)> {
    if sources.len() < 2 || sources.len() > MOST {
        return Err(Error::Usage(format!(
            "a join takes 2 to {MOST} CBOMs, and {} were given",
            sources.len()
        )));
    }
    let mut taken = BTreeSet::new();
    let mut hashes = BTreeMap::new();
    let mut names = Vec::new();
    // The algorithm that each common name stands for.
    let mut algorithms: BTreeMap<String, String> = BTreeMap::new();
    let mut newest = Schema::CycloneDx16;
    for source in sources {
        let schema = match validate::detect(&source.document) {
            Some(schema @ (Schema::CycloneDx16 | Schema::CycloneDx17)) => schema,
            _ => {
                return Err(Error::invalid(
                    source.file.as_str(),
                    "not a CycloneDX 1.6 or 1.7 document",
                ))
            }
        };
        validate::require_valid(&source.document, schema, &source.file)?;
        if let Some(repeated) = validate::repeated_refs(&source.document).first() {
            return Err(Error::invalid(
                source.file.as_str(),
                format!("the identifier {repeated:?} is on more than one component"),
            ));
        }
        // Two systems that are alike can have one document to the byte.
        if let Some(first) = hashes.insert(&source.sha256, &source.file) {
            return Err(Error::Usage(format!(
                "{} is the same document as {first}, and its places would be counted twice. If \
                 they are of two systems, scan each with a --target-name of its own",
                source.file
            )));
        }
        if schema == Schema::CycloneDx17 {
            newest = schema;
        }
        let mut given = BTreeSet::new();
        collect(&source.document, &mut given);
        let mut shared = shared(&source.document);
        // One identifier for two algorithms in two documents: each keeps to
        // its own document.
        for component in list(&source.document, "components") {
            let (Some(old), Some(name)) = (
                parts::bom_ref(component),
                component.get("name").and_then(Value::as_str),
            ) else {
                continue;
            };
            let kind = component.pointer("/cryptoProperties/assetType");
            if kind.and_then(Value::as_str) != Some("algorithm")
                || shared.get(old).is_none_or(|new| new != old)
            {
                continue;
            }
            let first = algorithms
                .entry(old.to_string())
                .or_insert_with(|| name.to_string());
            if first != name {
                shared.remove(old);
            }
        }
        names.push(Names {
            label: label(source, &mut taken),
            shared,
            given,
        });
    }
    Ok((names, newest))
}

/// The start of a result: its version, its number, its time and its tool.
fn begin(sources: &[Source], schema: Schema, timestamp: &str) -> Map<String, Value> {
    let version = if schema == Schema::CycloneDx17 {
        "1.7"
    } else {
        "1.6"
    };
    let mut hasher = Sha256::new();
    hasher.update(b"qnsqy-cbom join v1\0");
    hasher.update(timestamp.as_bytes());
    for source in sources {
        hasher.update([0]);
        hasher.update(source.sha256.as_bytes());
    }
    let mut bytes = [0u8; 16];
    for (slot, byte) in bytes.iter_mut().zip(hasher.finalize()) {
        *slot = byte;
    }
    let mut out = Map::new();
    for (name, value) in [
        (
            "$schema",
            json!(format!(
                "http://cyclonedx.org/schema/bom-{version}.schema.json"
            )),
        ),
        ("bomFormat", json!("CycloneDX")),
        ("specVersion", json!(version)),
        (
            "serialNumber",
            json!(cyclonedx::serial_from_bytes(bytes, 8)),
        ),
        ("version", json!(1)),
        (
            "metadata",
            json!({
                "timestamp": timestamp,
                "tools": { "components": [cyclonedx::tool_component(None)] },
                "properties": [property("documents", &sources.len().to_string())]
            }),
        ),
    ] {
        out.insert(name.to_string(), value);
    }
    out
}

/// One document that points at each of the others by its address (BOM-Link)
/// and its SHA-256, and says nothing else of them.
///
/// # Errors
///
/// When a document is no valid CBOM or has no serial number to point at.
pub fn overview(sources: &[Source], timestamp: &str) -> Result<Value> {
    let (names, schema) = prepared(sources)?;
    let mut subjects = Vec::new();
    for (source, names) in sources.iter().zip(&names) {
        if address(&source.document).is_none() {
            return Err(Error::Refused(format!(
                "{} has no serial number, so no other document can point at it",
                source.file
            )));
        }
        let mut one = subject(source, names);
        // The parts of the thing are in its own document.
        if let Some(members) = one.as_object_mut() {
            members.remove("components");
        }
        subjects.push(one);
    }
    let mut out = begin(sources, schema, timestamp);
    out.insert("components".to_string(), Value::Array(subjects));
    let out = Value::Object(out);
    validate::require_valid(&out, schema, "the overview")?;
    Ok(out)
}

/// The tools of a document, as components. The oldest form of the list has
/// other members.
fn tools(document: &Value) -> Vec<Value> {
    match document.pointer("/metadata/tools") {
        Some(Value::Array(old)) => old
            .iter()
            .map(|tool| {
                let mut component = Map::new();
                component.insert("type".to_string(), json!("application"));
                for (from, to) in [
                    ("vendor", "publisher"),
                    ("name", "name"),
                    ("version", "version"),
                    ("hashes", "hashes"),
                ] {
                    if let Some(value) = tool.get(from) {
                        component.insert(to.to_string(), value.clone());
                    }
                }
                component
                    .entry("name")
                    .or_insert_with(|| json!("a tool without a name"));
                Value::Object(component)
            })
            .collect(),
        Some(form) => list(form, "components").to_vec(),
        None => Vec::new(),
    }
}

/// One CBOM with the assets of all the documents.
///
/// # Errors
///
/// When a document is no valid CBOM, or when the result is not one, which
/// would be a defect of this tool.
pub fn union(sources: &[Source], timestamp: &str) -> Result<Value> {
    let (names, schema) = prepared(sources)?;
    let mut out = begin(sources, schema, timestamp);
    let mut tool_list = vec![cyclonedx::tool_component(None)];
    let mut phases: Vec<Value> = Vec::new();
    let mut subjects: Vec<Value> = Vec::new();
    // Each entry with what every document says of it.
    let mut components: Vec<Vec<Copy<'_>>> = Vec::new();
    // Where an asset of several documents stands in the list.
    let mut at: BTreeMap<String, usize> = BTreeMap::new();
    let mut links: BTreeMap<String, BTreeMap<&str, BTreeSet<String>>> = BTreeMap::new();
    // The same finding of the same asset in two documents is one entry.
    let mut rest: BTreeMap<&str, (BTreeSet<String>, Vec<Value>)> = BTreeMap::new();
    for (source, names) in sources.iter().zip(&names) {
        let document = &source.document;
        let renamed = |items: &[Value], inside: &str| -> Vec<Value> {
            let mut items = Value::Array(items.to_vec());
            names.rename(&mut items, inside);
            match items {
                Value::Array(items) => items,
                _ => Vec::new(),
            }
        };
        let mut its_tools = tools(document);
        its_tools
            .iter_mut()
            .for_each(|tool| names.rename(tool, "components"));
        add_new(&mut tool_list, its_tools);
        if let Some(metadata) = document.get("metadata") {
            add_new(&mut phases, list(metadata, "lifecycles").to_vec());
        }
        let common: BTreeSet<&String> = names.shared.values().collect();
        for mut component in renamed(list(document, "components"), "components") {
            mark_places(&mut component, &names.label);
            let reference = parts::bom_ref(&component).unwrap_or_default().to_string();
            let is_shared = common.contains(&reference);
            let copy = Copy {
                time: time_of(document),
                label: &names.label,
                component,
            };
            let known = at.get(&reference).filter(|_| is_shared);
            match known.and_then(|index| components.get_mut(*index)) {
                Some(copies) => copies.push(copy),
                None => {
                    if is_shared {
                        at.insert(reference, components.len());
                    }
                    components.push(vec![copy]);
                }
            }
        }
        for entry in renamed(list(document, "dependencies"), "") {
            let Some(from) = entry.get("ref").and_then(Value::as_str) else {
                continue;
            };
            let targets = links.entry(from.to_string()).or_default();
            for member in ["dependsOn", "provides"] {
                if entry.get(member).is_some() {
                    targets.entry(member).or_default().extend(
                        list(&entry, member)
                            .iter()
                            .filter_map(Value::as_str)
                            .map(str::to_string),
                    );
                }
            }
        }
        for member in ["services", "compositions", "vulnerabilities", "annotations"] {
            for item in renamed(list(document, member), member) {
                let (seen, items) = rest.entry(member).or_default();
                if seen.insert(canonical(&item)) {
                    items.push(item);
                }
            }
        }
        subjects.push(whole_subject(source, names));
    }
    subjects.extend(components.into_iter().map(|copies| united(copies, schema)));
    let dependencies: Vec<Value> = links
        .into_iter()
        .map(|(from, targets)| {
            let mut entry = Map::new();
            entry.insert("ref".to_string(), json!(from));
            for (member, to) in targets {
                entry.insert(member.to_string(), json!(to));
            }
            Value::Object(entry)
        })
        .collect();
    if let Some(metadata) = out.get_mut("metadata").and_then(Value::as_object_mut) {
        metadata.insert("tools".to_string(), json!({ "components": tool_list }));
        if !phases.is_empty() {
            metadata.insert("lifecycles".to_string(), Value::Array(phases));
        }
    }
    out.insert("components".to_string(), Value::Array(subjects));
    out.insert("dependencies".to_string(), Value::Array(dependencies));
    for (member, (_, items)) in rest {
        out.insert(member.to_string(), Value::Array(items));
    }
    let out = Value::Object(out);
    validate::require_valid(&out, schema, "the joined CBOM")?;
    if let Some(repeated) = validate::repeated_refs(&out).first() {
        return Err(Error::Internal(format!(
            "the joined CBOM would have the identifier {repeated:?} on two components"
        )));
    }
    Ok(out)
}

/// The thing that a document is about, with all that the document says of
/// itself: what was not read, the options of the scan, who made it.
fn whole_subject(source: &Source, names: &Names) -> Value {
    let mut component = subject(source, names);
    let document = &source.document;
    let Some(members) = component.as_object_mut() else {
        return component;
    };
    let nothing = Value::Null;
    let metadata = document.get("metadata").unwrap_or(&nothing);
    if let Some(links) = list_in(members, "externalReferences") {
        links.extend(list(document, "externalReferences").iter().cloned());
        if links.is_empty() {
            members.remove("externalReferences");
        }
    }
    if let Some(properties) = list_in(members, "properties") {
        properties.extend(list(metadata, "properties").iter().cloned());
        properties.extend(list(document, "properties").iter().cloned());
        for phase in list(metadata, "lifecycles") {
            let word = |member: &str| phase.get(member).and_then(Value::as_str);
            if let Some(word) = word("phase").or_else(|| word("name")) {
                properties.push(property("phase", word));
            }
        }
        for author in list(metadata, "authors") {
            let word = |member: &str| author.get(member).and_then(Value::as_str);
            let line = match (word("name"), word("email")) {
                (Some(name), Some(email)) => format!("{name} <{email}>"),
                (one, other) => one.or(other).unwrap_or_default().to_string(),
            };
            if !line.is_empty() {
                properties.push(property("author", &line));
            }
        }
        for member in ["manufacturer", "manufacture", "supplier"] {
            if let Some(name) = metadata
                .get(member)
                .and_then(|organization| organization.get("name"))
                .and_then(Value::as_str)
            {
                properties.push(property(member, name));
            }
        }
        // What stays behind is named, so that nobody takes it for absent.
        let (mut left, mut signed) = (Vec::new(), false);
        for (name, member) in document.as_object().into_iter().flatten() {
            if CARRIED.contains(&name.as_str()) {
                signed |= is_signed(member);
            } else {
                left.push(name.as_str());
            }
        }
        if signed {
            left.push("the signatures of parts");
        }
        if !left.is_empty() {
            properties.push(property("notCarried", &left.join(", ")));
        }
    }
    component
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What `union` says of the dates of one algorithm in several documents,
    /// each with these properties.
    fn dates_of(copies: &[&[(&str, &str)]]) -> Vec<(String, String)> {
        let sources = copies.iter().enumerate().map(|(at, properties)| {
            let mut document = scanned(None, "cyclonedx", &[("id.pub", &key_line())]);
            let asset = list_in(document.as_object_mut().unwrap(), "components")
                .unwrap()
                .iter_mut()
                .find(|one| one["bom-ref"] == "crypto/algorithm/ed25519")
                .unwrap();
            let all = asset["properties"].as_array_mut().unwrap();
            all.retain(|one| !name_of(one).contains(":nist-"));
            for (name, value) in *properties {
                all.push(json!({ "name": format!("{PROPERTY_PREFIX}{name}"), "value": value }));
            }
            source(&format!("{at}.json"), document)
        });
        let joined = union(&sources.collect::<Vec<_>>(), TIME).unwrap();
        let asset = list(&joined, "components")
            .iter()
            .find(|one| one["bom-ref"] == "crypto/algorithm/ed25519")
            .unwrap();
        list(asset, "properties")
            .iter()
            .filter(|one| one.to_string().contains("nist-"))
            .map(|one| {
                let value = one["value"].as_str().unwrap().to_string();
                (name_of(one).replace(PROPERTY_PREFIX, ""), value)
            })
            .collect()
    }

    #[test]
    fn the_dates_of_today_count_for_both_names_and_replaced_ones_are_dropped() {
        let today = "deprecated after 2028; disallowed after 2032 (planned)";
        let before = "deprecated after 2030; disallowed after 2035";
        let old: &[(&str, &str)] = &[("nist-ir-8547", before)];
        let new: &[(&str, &str)] = &[("nist-transition", today), ("nist-ir-8547", today)];
        let without: &[(&str, &str)] = &[];
        let sorted = |copies: &[&[(&str, &str)]]| {
            let mut dates = dates_of(copies);
            dates.sort();
            dates
        };
        let both = [
            ("nist-ir-8547".to_string(), today.to_string()),
            ("nist-transition".to_string(), today.to_string()),
        ];
        for copies in [
            &[old, new] as &[&[(&str, &str)]],
            &[new, old],
            &[new, new],
            &[new, without],
            &[without, new],
            &[old, old, new],
            &[old, without, new],
            &[new, old, old],
            &[&[("nist-transition", today)], old],
        ] {
            assert_eq!(sorted(copies), both, "{copies:?}");
        }
        // Nothing of today is known: the old dates stay as they were said.
        assert_eq!(
            sorted(&[old, old]),
            [("nist-ir-8547".to_string(), before.to_string())]
        );
        // An algorithm that has no dates today, such as X25519.
        assert!(sorted(&[old, without]).is_empty());
        assert!(sorted(&[without, old, old]).is_empty());
    }

    use crate::output::{render, Format, RenderOptions};
    use crate::scan::{scan, ScanOptions};

    const TIME: &str = "2027-01-15T08:00:00Z";

    /// The CBOM of a folder with these files.
    fn scanned(name: Option<&str>, format: &str, files: &[(&str, &str)]) -> Value {
        let dir = tempfile::TempDir::new().unwrap();
        for (path, text) in files {
            let path = dir.path().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        let mut inv = scan(&[dir.path().to_path_buf()], &ScanOptions::at(1_800_000_000)).unwrap();
        inv.scan.about.name = name.map(str::to_string);
        let options = RenderOptions {
            timestamp: "2027-01-01T00:00:00Z".to_string(),
            serial: None,
            reproducible: true,
            tool_sha256: None,
            findings_as_vulnerabilities: true,
        };
        let bytes = render(&inv, Format::parse(format).unwrap(), &options).unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    fn source(file: &str, document: Value) -> Source {
        let sha256 = crate::parse::hex(&Sha256::digest(document.to_string().as_bytes()));
        Source::new(file.to_string(), document, sha256)
    }

    /// An SSH public key of filler bytes.
    fn key_line() -> String {
        use base64::Engine;
        let mut blob = Vec::new();
        for part in [&b"ssh-ed25519"[..], &[0x41u8; 32]] {
            blob.extend_from_slice(&u32::try_from(part.len()).unwrap().to_be_bytes());
            blob.extend_from_slice(part);
        }
        let text = base64::engine::general_purpose::STANDARD.encode(&blob);
        format!("ssh-ed25519 {text} filler\n")
    }

    fn two_computers(formats: [&str; 2]) -> [Source; 2] {
        let key = key_line();
        let first =
            "server {\n ssl_protocols TLSv1.2;\n ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256;\n}\n";
        let second = "server {\n ssl_protocols TLSv1.2;\n ssl_ciphers DHE-RSA-AES256-SHA;\n}\n";
        [
            source(
                "a.json",
                scanned(
                    Some("host a"),
                    formats[0],
                    &[("etc/nginx.conf", first), ("root/id.pub", &key)],
                ),
            ),
            source(
                "b.json",
                scanned(
                    Some("host b"),
                    formats[1],
                    &[("etc/nginx.conf", second), ("home/id.pub", &key)],
                ),
            ),
        ]
    }

    /// Every relation of a document, with new names.
    fn relations(document: &Value, new: &dyn Fn(&str) -> String) -> BTreeSet<[String; 3]> {
        let mut out = BTreeSet::new();
        for entry in list(document, "dependencies") {
            for member in ["dependsOn", "provides"] {
                for to in list(entry, member) {
                    out.insert([
                        new(entry["ref"].as_str().unwrap()),
                        member.to_string(),
                        new(to.as_str().unwrap()),
                    ]);
                }
            }
        }
        out
    }

    /// The answers that are noted because another one stands.
    fn differs(component: &Value) -> Vec<&str> {
        list(component, "properties")
            .iter()
            .filter(|one| name_of(one).starts_with(DIFFERS))
            .map(|one| one["value"].as_str().unwrap())
            .collect()
    }

    fn places_of(component: &Value) -> Vec<&str> {
        list(&component["evidence"], "occurrences")
            .iter()
            .map(|place| place["location"].as_str().unwrap())
            .collect()
    }

    #[test]
    fn two_computers_keep_their_own_settings_and_share_what_is_the_same() {
        for formats in [
            ["cyclonedx-1.7", "cyclonedx-1.7"],
            ["cyclonedx-1.6", "cyclonedx-1.6"],
            ["cyclonedx-1.6", "cyclonedx-1.7"],
        ] {
            let sources = two_computers(formats);
            let joined = union(&sources, TIME).unwrap();
            assert_eq!(
                joined["specVersion"],
                if formats[1].ends_with("1.6") {
                    "1.6"
                } else {
                    "1.7"
                }
            );
            assert_eq!(validate::missing_targets(&joined).1, 0);
            let components = list(&joined, "components");
            // The two things that were scanned, with what each scan said.
            for (at, name) in [(0, "host a"), (1, "host b")] {
                let reference = format!("{}/qnsqy-cbom/scan", name.replace(' ', "-"));
                assert_eq!(components[at]["name"], name);
                assert_eq!(components[at]["bom-ref"], reference.as_str());
                let said = "qnsqy-cbom:scan.filesExamined";
                assert_eq!(parts::property(&components[at], said), Some("2"));
            }
            // The settings lie at the same place and are two.
            let settings: Vec<&Value> = components
                .iter()
                .filter(|c| c["cryptoProperties"]["assetType"] == "protocol")
                .collect();
            assert_eq!(settings.len(), 2);
            assert_eq!(places_of(settings[0]), ["host-a:etc/nginx.conf"]);
            assert_eq!(places_of(settings[1]), ["host-b:etc/nginx.conf"]);
            let end = |c: &Value| {
                let name = parts::bom_ref(c).unwrap().to_string();
                name.split_once('/').unwrap().1.to_string()
            };
            assert_eq!(end(settings[0]), end(settings[1]));
            // The key is one, at two places.
            let keys: Vec<&Value> = components
                .iter()
                .filter(|c| c["name"] == "Ed25519 public key")
                .collect();
            assert_eq!(keys.len(), 1);
            assert_eq!(
                places_of(keys[0]),
                ["host-a:root/id.pub", "host-b:home/id.pub"]
            );
            assert_eq!(parts::property(keys[0], FROM), Some("host-a, host-b"));
            assert!(differs(keys[0]).is_empty());
            // Every relation of either document, and none besides.
            let (names, _) = prepared(&sources).unwrap();
            let mut wanted = BTreeSet::new();
            for (source, names) in sources.iter().zip(&names) {
                wanted.extend(relations(&source.document, &|old| names.new_name(old)));
            }
            assert!(!wanted.is_empty());
            assert_eq!(relations(&joined, &str::to_string), wanted);
            // No asset is lost.
            let count = |document: &Value| {
                list(document, "components")
                    .iter()
                    .filter(|c| parts::is_asset(c))
                    .filter_map(parts::bom_ref)
                    .map(str::to_string)
                    .collect::<BTreeSet<_>>()
            };
            let mut all = BTreeSet::new();
            for (source, names) in sources.iter().zip(&names) {
                all.extend(
                    count(&source.document)
                        .iter()
                        .map(|old| names.new_name(old)),
                );
            }
            assert_eq!(count(&joined), all);
            // The findings point at the assets under their new names, and so
            // do the links that version 1.6 has as properties.
            let known = count(&joined);
            for property in components.iter().flat_map(|c| list(c, "properties")) {
                let name = property["name"].as_str().unwrap();
                if LINK_PROPERTIES.iter().any(|p| name.starts_with(p)) {
                    assert!(known.contains(property["value"].as_str().unwrap()));
                }
            }
            let found = list(&joined, "vulnerabilities");
            assert!(!found.is_empty());
            for one in found {
                for to in list(one, "affects") {
                    assert!(known.contains(to["ref"].as_str().unwrap()));
                }
            }
            // The same documents give the same result.
            assert_eq!(union(&sources, TIME).unwrap(), joined);
        }
    }

    #[test]
    fn what_two_documents_say_differently_is_kept_and_marked() {
        let [first, _] = two_computers(["cyclonedx-1.7", "cyclonedx-1.7"]);
        let mut other = first.document.clone();
        other["metadata"]["component"]["name"] = json!("host b");
        let at = list(&other, "components")
            .iter()
            .position(|c| c["name"] == "Ed25519 public key")
            .unwrap();
        let key = &mut other["components"][at];
        key["cryptoProperties"]["relatedCryptoMaterialProperties"]["state"] = json!("compromised");
        key["cryptoProperties"]["relatedCryptoMaterialProperties"]["format"] = json!("another");
        let joined = union(&[first, source("b.json", other)], TIME).unwrap();
        let key = list(&joined, "components")
            .iter()
            .find(|c| c["name"] == "Ed25519 public key")
            .unwrap();
        // The first document said nothing of the state, so there is no
        // contradiction; of the format it did.
        let facts = "cryptoProperties.relatedCryptoMaterialProperties";
        let written = &key["cryptoProperties"]["relatedCryptoMaterialProperties"];
        assert_eq!(written["state"], "compromised");
        assert_ne!(written["format"], "another");
        let noted = differs(key);
        assert_eq!(noted, [format!("{facts}.format in host-b: another")]);
    }

    #[test]
    fn one_identifier_for_two_things_joins_nothing() {
        let [first, second] = two_computers(["cyclonedx-1.7", "cyclonedx-1.7"]);
        // The second document gives another algorithm the same identifier.
        let mut other = second.document;
        for component in other["components"].as_array_mut().unwrap() {
            if component["bom-ref"] == "crypto/algorithm/ed25519" {
                component["name"] = json!("Something else");
            }
        }
        let joined = union(&[first, source("b.json", other)], TIME).unwrap();
        let named = |name: &str| -> Vec<Value> {
            list(&joined, "components")
                .iter()
                .filter(|c| c["name"] == name)
                .map(|c| c["bom-ref"].clone())
                .collect()
        };
        assert_eq!(named("Ed25519"), [json!("crypto/algorithm/ed25519")]);
        assert_eq!(
            named("Something else"),
            [json!("host-b/crypto/algorithm/ed25519")]
        );
        // A certificate is one only with the hash that its name comes from.
        let certificate = |hash: &str| {
            json!({ "bom-ref": "crypto/certificate/00112233445566778899aabbccddeeff",
                "cryptoProperties": { "assetType": "certificate" },
                "properties": [
                    { "name": "qnsqy-cbom:managed", "value": "true" },
                    { "name": "qnsqy-cbom:x509.sha256", "value": hash }
                ] })
        };
        let of = |hash: &str| shared(&json!({ "components": [certificate(hash)] })).len();
        assert_eq!(of("00112233445566778899aabbccddeeff0011"), 1);
        assert_eq!(of("ff112233445566778899aabbccddeeff0011"), 0);
    }

    #[test]
    fn an_algorithm_in_programs_of_two_kinds_names_no_platform() {
        let document = |name: &str, platform: Option<&str>| {
            let mut facts = json!({ "primitive": "hash" });
            if let Some(platform) = platform {
                facts["implementationPlatform"] = json!(platform);
            }
            source(
                &format!("{name}.json"),
                json!({ "bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1,
                    "metadata": { "component": { "type": "file", "name": name } },
                    "components": [{ "type": "cryptographic-asset", "name": "MD5",
                        "bom-ref": "crypto/program/md5",
                        "evidence": { "occurrences": [{ "location": "bin/a" }] },
                        "cryptoProperties": { "assetType": "algorithm", "algorithmProperties": facts },
                        "properties": [{ "name": "qnsqy-cbom:managed", "value": "true" }] }] }),
            )
        };
        for (first, second, want) in [
            (Some("x86_64"), Some("x86_64"), Some("x86_64")),
            (Some("x86_64"), Some("s390x"), None),
            (Some("x86_64"), None, None),
            (None, Some("s390x"), None),
        ] {
            let joined = union(&[document("a", first), document("b", second)], TIME).unwrap();
            let md5 = list(&joined, "components")
                .iter()
                .find(|c| c["bom-ref"] == "crypto/program/md5")
                .unwrap();
            assert_eq!(places_of(md5), ["a:bin/a", "b:bin/a"]);
            let said = platform(md5.as_object().unwrap()).and_then(Value::as_str);
            assert_eq!(said, want);
            assert!(differs(md5).is_empty());
        }
    }

    /// A small CBOM as another tool may write it.
    fn foreign(level: u32, protocol: &str) -> Value {
        json!({
            "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 3,
            "serialNumber": "urn:uuid:11111111-2222-4333-8444-555555555555",
            "metadata": {
                "tools": [{ "vendor": "v", "name": "another", "version": "1" }],
                "component": { "type": "application", "name": "shop", "bom-ref": "1" }
            },
            "components": [
                { "type": "cryptographic-asset", "bom-ref": "2", "name": "AES-128-GCM",
                  "evidence": { "occurrences": [{ "location": "src/a.c", "line": level }] },
                  "cryptoProperties": { "assetType": "algorithm", "algorithmProperties":
                    { "primitive": "ae", "nistQuantumSecurityLevel": level } } },
                { "type": "cryptographic-asset", "bom-ref": "3", "name": protocol,
                  "cryptoProperties": { "assetType": "protocol", "protocolProperties":
                    { "type": "tls", "cipherSuites": [{ "name": "s", "algorithms": ["2"] }] } } }
            ],
            "dependencies": [
                { "ref": "1", "dependsOn": ["3"] }, { "ref": "3", "dependsOn": ["2", "gone"] }
            ],
            "definitions": { "standards": [] }
        })
    }

    #[test]
    fn documents_of_other_tools_are_joined_by_facts_and_not_by_identifiers() {
        let joined = union(
            &[
                source("x/one.cdx.json", foreign(1, "p")),
                source("x/two.cdx.json", foreign(1, "q")),
                source("x/three.cdx.json", foreign(3, "r")),
            ],
            TIME,
        )
        .unwrap();
        let components = list(&joined, "components");
        let named = |name: &str| -> Vec<&Value> {
            components.iter().filter(|c| c["name"] == name).collect()
        };
        // Two agree on the algorithm, the third says something else of it.
        let algorithms = named("AES-128-GCM");
        assert_eq!(algorithms.len(), 2);
        assert_eq!(places_of(algorithms[0]), ["shop:src/a.c", "shop-2:src/a.c"]);
        assert_eq!(places_of(algorithms[1]), ["shop-3:src/a.c"]);
        // One identifier in three documents stood for three protocols, and
        // each still points at its own algorithm.
        for (name, label, algorithm) in [("p", "shop", 0), ("q", "shop-2", 0), ("r", "shop-3", 1)] {
            let protocol = named(name)[0];
            assert_eq!(protocol["bom-ref"], format!("{label}/3"));
            assert_eq!(
                protocol["cryptoProperties"]["protocolProperties"]["cipherSuites"][0]["algorithms"]
                    [0],
                algorithms[algorithm]["bom-ref"]
            );
            // A link to nothing stays one, and never hits another entry.
            let entry = list(&joined, "dependencies")
                .iter()
                .find(|d| d["ref"] == protocol["bom-ref"])
                .unwrap();
            assert!(list(entry, "dependsOn").contains(&json!(format!("{label}/gone"))));
        }
        assert_eq!(validate::missing_targets(&joined).1, 3);
        // The tool that made them is named once, beside this one.
        assert_eq!(
            list(&joined["metadata"]["tools"], "components").len(),
            2,
            "{}",
            joined["metadata"]["tools"]
        );
        // What was left behind is said, and where it is.
        let shop = named("shop")[0];
        assert_eq!(
            parts::property(shop, "qnsqy-cbom:join.notCarried"),
            Some("definitions")
        );
        let link = &shop["externalReferences"][0];
        assert_eq!(
            link["url"],
            "urn:cdx:11111111-2222-4333-8444-555555555555/3"
        );
    }

    #[test]
    fn each_document_is_compared_with_the_first() {
        let with = |level: &str, function: &str, frame: &str| {
            let mut document = foreign(1, "p");
            let algorithm = &mut document["components"][0];
            algorithm["bom-ref"] = json!("crypto/algorithm/aes-128-gcm");
            algorithm["properties"] = json!([{ "name": "qnsqy-cbom:managed", "value": "true" }]);
            let facts = &mut algorithm["cryptoProperties"]["algorithmProperties"];
            facts["certificationLevel"] = json!([level]);
            facts["cryptoFunctions"] = json!([function]);
            algorithm["evidence"]["callstack"] = json!({ "frames": [{ "module": frame }] });
            document["components"][1]["cryptoProperties"]["protocolProperties"]["cipherSuites"] =
                json!([]);
            document["dependencies"] = json!([]);
            document
        };
        let joined = union(
            &[
                source("a.json", with("none", "encrypt", "m")),
                source("b.json", with("fips140-3-l1", "decrypt", "n")),
                // The same as the first, in another file.
                source("c.json", {
                    let mut same = with("none", "encrypt", "m");
                    same["version"] = json!(4);
                    same
                }),
            ],
            TIME,
        )
        .unwrap();
        let algorithm = list(&joined, "components")
            .iter()
            .find(|c| c["name"] == "AES-128-GCM")
            .unwrap();
        // The functions add up, as in a scan. Of the rest the first answer
        // stands, the other is noted, and no list and no chain of calls is
        // made up of two.
        let facts = &algorithm["cryptoProperties"]["algorithmProperties"];
        assert_eq!(facts["cryptoFunctions"], json!(["encrypt", "decrypt"]));
        assert_eq!(facts["certificationLevel"], json!(["none"]));
        let frames = &algorithm["evidence"]["callstack"]["frames"];
        assert_eq!(*frames, json!([{ "module": "m" }]));
        let mut noted = differs(algorithm);
        noted.sort_unstable();
        assert_eq!(
            noted,
            [
                "cryptoProperties.algorithmProperties.certificationLevel in shop-2: \
                 [\"fips140-3-l1\"]",
                "evidence.callstack in shop-2: {\"frames\":[{\"module\":\"n\"}]}",
            ]
        );
        assert_eq!(places_of(algorithm).len(), 3);
    }

    #[test]
    fn the_cipher_of_one_copy_of_a_key_stays_known() {
        let key = |secured: Value| {
            json!({
                "bom-ref": "crypto/private-key/a",
                "cryptoProperties": {
                    "relatedCryptoMaterialProperties": { "securedBy": secured }
                },
            })
        };
        let clear = json!({ "mechanism": "None" });
        let locked = |by: &str| json!({ "mechanism": "Software", "algorithmRef": by });
        let joined = |keys: Vec<Value>, schema: Schema| {
            let copies = keys.into_iter().map(|component| Copy {
                time: 0,
                label: "a",
                component,
            });
            let asset = united(copies.collect(), schema);
            asset["cryptoProperties"]["relatedCryptoMaterialProperties"].clone()
        };
        let keys = || vec![key(locked("des")), key(clear.clone()), key(locked("aes"))];
        let answer = joined(keys(), Schema::CycloneDx17);
        assert_eq!(answer["securedBy"], clear);
        assert_eq!(
            answer["relatedCryptographicAssets"],
            json!([
                { "type": LOCKS_A_COPY, "ref": "aes" },
                { "type": LOCKS_A_COPY, "ref": "des" },
            ])
        );
        // The same cipher twice, and a version without a member for it.
        let same = vec![key(locked("aes")), key(locked("aes"))];
        for answer in [
            joined(same, Schema::CycloneDx17),
            joined(keys(), Schema::CycloneDx16),
        ] {
            assert_eq!(answer.get("relatedCryptographicAssets"), None);
        }
    }

    #[test]
    fn a_join_says_of_an_asset_what_one_scan_of_both_places_says() {
        use base64::Engine;
        let n = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0xc5u8; 256]);
        let jwk = |usage: &str| {
            format!("{{\"kty\":\"RSA\",\"n\":\"{n}\",\"e\":\"AQAB\",\"use\":\"{usage}\"}}")
        };
        let conf = |line: &str| format!("server {{\n ssl_protocols TLSv1.3;\n {line}\n}}\n");
        let (sig, enc) = (jwk("sig"), jwk("enc"));
        // X25519 is only a part of a hybrid here, and stands by itself there.
        let hybrid = conf("ssl_ecdh_curve X25519MLKEM768;");
        let alone = conf("ssl_ecdh_curve X25519;");
        let code = "import hashlib\nhashlib.md5(b'x')\n";
        let first: &[(&str, &str)] = &[("nginx.conf", &hybrid), ("key.jwk", &sig), ("a.py", code)];
        let second: &[(&str, &str)] = &[("nginx.conf", &alone), ("key.jwk", &enc), ("b.py", code)];
        let both: Vec<(String, &str)> = [("one", first), ("two", second)]
            .iter()
            .flat_map(|(top, files)| files.iter().map(move |(p, t)| (format!("{top}/{p}"), *t)))
            .collect();
        let both: Vec<(&str, &str)> = both.iter().map(|(p, t)| (p.as_str(), *t)).collect();
        let judged = |document: Value| -> Value {
            let mut read = crate::ingest::read(document, "x", 1_800_000_000, 1_000).unwrap();
            crate::assess::assess(&mut read.inventory);
            crate::ingest::annotate(&read, TIME)
        };
        // All that is said of an asset, but for its places and for notes of
        // the join.
        let said = |document: &Value| -> BTreeMap<String, (Value, BTreeSet<(String, String)>)> {
            list(document, "components")
                .iter()
                .filter(|c| {
                    c["bom-ref"]
                        .as_str()
                        .is_some_and(|r| r.starts_with("crypto/"))
                })
                .map(|c| {
                    let properties = list(c, "properties").iter().map(|p| {
                        let text = |member: &str| p[member].as_str().unwrap().to_string();
                        (text("name"), text("value"))
                    });
                    let properties = properties.filter(|(name, _)| {
                        !name.contains(":join.") && !name.ends_with("occurrences.total")
                    });
                    let mut crypto = c["cryptoProperties"].clone();
                    // The order of the functions says nothing.
                    let functions = "/algorithmProperties/cryptoFunctions";
                    if let Some(Value::Array(list)) = crypto.pointer_mut(functions) {
                        list.sort_by_key(Value::to_string);
                    }
                    let name = c["bom-ref"].as_str().unwrap().to_string();
                    (name, (crypto, properties.collect()))
                })
                .collect()
        };
        let one_scan = said(&judged(scanned(Some("x"), "cyclonedx-1.7", &both)));
        for (a, b) in [(first, second), (second, first)] {
            let sources = [("a", a), ("b", b)]
                .map(|(name, files)| source(name, scanned(Some(name), "cyclonedx-1.7", files)));
            let joined = judged(union(&sources, TIME).unwrap());
            // Where an asset comes from outlasts the assessment.
            let md5 = list(&joined, "components")
                .iter()
                .find(|c| c["bom-ref"] == "crypto/code/md5")
                .unwrap();
            assert_eq!(parts::property(md5, FROM), Some("a, b"));
            let parts_of_all = list(&joined, "components").to_vec();
            let joined = said(&joined);
            assert!(joined.len() > 4);
            for (reference, answer) in &joined {
                assert_eq!(Some(answer), one_scan.get(reference), "{reference}");
            }
            // The hybrid names the place where the part stands only with it.
            let x25519 = parts_of_all
                .iter()
                .find(|c| c["bom-ref"] == "crypto/algorithm/x25519")
                .unwrap();
            assert_eq!(list(&x25519["evidence"], "occurrences").len(), 1);
            // The cases that this is about are among them.
            for wanted in ["crypto/algorithm/x25519", "crypto/code/md5"] {
                assert!(joined.contains_key(wanted), "{wanted}");
            }
            let has = |text: &str| {
                joined
                    .values()
                    .any(|(_, p)| p.iter().any(|(_, v)| v == text))
            };
            assert!(has("enc, sig"));
        }
    }

    #[test]
    fn a_key_in_the_clear_in_one_document_is_a_key_in_the_clear() {
        let key = |time: &str, protection: Value, word: &str| {
            json!({ "bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1,
                "metadata": { "timestamp": time,
                    "component": { "type": "file", "name": word } },
                "components": [
                    { "type": "cryptographic-asset", "name": "a key",
                      "bom-ref": "crypto/private-key/00112233445566778899aabbccddeeff",
                      "cryptoProperties": { "assetType": "related-crypto-material",
                        "relatedCryptoMaterialProperties":
                            { "type": "private-key", "securedBy": protection } },
                      "properties": [{ "name": "qnsqy-cbom:managed", "value": "true" },
                        { "name": "qnsqy-cbom:protection", "value": word }] },
                    { "type": "cryptographic-asset", "name": "its public part",
                      "bom-ref": "crypto/public-key/00112233445566778899aabbccddeeff",
                      "cryptoProperties": { "assetType": "related-crypto-material",
                        "relatedCryptoMaterialProperties": { "type": "public-key",
                            "id": "SHA256:00112233445566778899aabbccddeeff0011" } },
                      "properties": [{ "name": "qnsqy-cbom:managed", "value": "true" }] }
                ] })
        };
        let clear = source(
            "c.json",
            key(
                "2026-01-01T00:00:00Z",
                json!({ "mechanism": "None" }),
                "none",
            ),
        );
        let closed = json!({ "mechanism": "Software", "algorithmRef": "crypto/algorithm/x" });
        let closed = source("d.json", key("2026-06-01T00:00:00Z", closed, "password"));
        for sources in [
            [clear.clone(), closed.clone()],
            [closed.clone(), clear.clone()],
        ] {
            let joined = union(&sources, TIME).unwrap();
            let key = list(&joined, "components")
                .iter()
                .find(|c| c["name"] == "a key")
                .unwrap();
            // No "not protected, with this algorithm": the answer is whole.
            assert_eq!(
                key["cryptoProperties"]["relatedCryptoMaterialProperties"]["securedBy"],
                json!({ "mechanism": "None" })
            );
            assert_eq!(parts::properties(key, "qnsqy-cbom:protection"), ["none"]);
            let noted = differs(key).join("\n");
            assert!(noted.contains("securedBy in password: {"), "{noted}");
            assert!(
                noted.contains("qnsqy-cbom:protection in password: password"),
                "{noted}"
            );
        }
    }

    #[test]
    fn a_join_of_joins_still_says_where_an_asset_comes_from() {
        let with = |name: &str, state: &str| {
            let mut document = foreign(1, "p");
            document["metadata"]["component"]["name"] = json!(name);
            document["components"][0]["properties"] =
                json!([{ "name": "another:state", "value": state }]);
            source(name, document)
        };
        let first = union(&[with("a", "one"), with("b", "two")], TIME).unwrap();
        let second = union(&[with("c", "one"), with("d", "three")], TIME).unwrap();
        let all = union(
            &[source("east.json", first), source("west.json", second)],
            TIME,
        )
        .unwrap();
        let algorithm = list(&all, "components")
            .iter()
            .find(|c| c["name"] == "AES-128-GCM")
            .unwrap();
        assert_eq!(
            parts::property(algorithm, FROM),
            Some("east:a, east:b, west:c, west:d")
        );
        assert_eq!(
            places_of(algorithm),
            [
                "east:a:src/a.c",
                "east:b:src/a.c",
                "west:c:src/a.c",
                "west:d:src/a.c"
            ]
        );
        assert_eq!(
            differs(algorithm),
            [
                "east: another:state in b: two",
                "west: another:state in d: three"
            ]
        );
        // Every name of a note stands once.
        let names: Vec<&str> = list(algorithm, "properties").iter().map(name_of).collect();
        assert_eq!(names.len(), names.iter().collect::<BTreeSet<_>>().len());
    }

    #[test]
    fn the_newest_document_knows_best() {
        let with = |time: Option<&str>, name: &str, state: &str| {
            let mut document = foreign(1, "p");
            document["metadata"]["component"]["name"] = json!(name);
            if let Some(time) = time {
                document["metadata"]["timestamp"] = json!(time);
            }
            let algorithm = &mut document["components"][0];
            algorithm["properties"] = json!([{ "name": "another:state", "value": state }]);
            source(name, document)
        };
        let sources = [
            with(None, "silent", "never dated"),
            with(Some("2026-03-01T23:00:00-05:00"), "newest", "expired"),
            with(Some("2026-03-02T03:00:00Z"), "older", "active"),
        ];
        let joined = union(&sources, TIME).unwrap();
        let algorithm = list(&joined, "components")
            .iter()
            .find(|c| c["name"] == "AES-128-GCM")
            .unwrap();
        assert_eq!(parts::properties(algorithm, "another:state"), ["expired"]);
        assert_eq!(
            differs(algorithm),
            [
                "another:state in older: active",
                "another:state in silent: never dated"
            ]
        );
    }

    #[test]
    fn the_stricter_approval_stays_whatever_the_order() {
        let says = |basis: &str, fips: &str| {
            BTreeMap::from([
                (format!("{PROPERTY_PREFIX}basis"), basis.to_string()),
                (format!("{PROPERTY_PREFIX}fips"), fips.to_string()),
                (
                    format!("{PROPERTY_PREFIX}fips.basis"),
                    format!("why {fips}"),
                ),
            ])
        };
        let one = says("read", "approved");
        let other = says("read", "not-approved");
        for (first, second) in [(&one, &other), (&other, &one)] {
            let mut held = first.clone();
            unite_properties(&mut held, second.clone());
            assert_eq!(held, other);
        }
    }

    #[test]
    fn no_value_of_a_key_and_no_signature_over_a_part_is_repeated() {
        let mut document = foreign(1, "p");
        let secret = ["RklMTE", "VSLUZJ", "TExFUi", "1GSUxM", "RVI"].concat();
        let material = |kind: &str, name: &str| {
            json!({ "type": "cryptographic-asset", "bom-ref": name, "name": name,
                "cryptoProperties": { "assetType": "related-crypto-material",
                    "relatedCryptoMaterialProperties": { "type": kind, "value": secret } } })
        };
        // One lies in another component, where a reader looks less.
        let mut outer = material("public-key", "public");
        outer["components"] = json!([material("private-key", "inner")]);
        let all = document["components"].as_array_mut().unwrap();
        all.push(outer);
        all.push(material("password", "word"));
        all[0]["signature"] = json!({ "algorithm": "ES256", "value": "RklMTEVS" });
        let other = source("two.json", foreign(3, "q"));
        let joined = union(&[source("one.json", document), other], TIME).unwrap();
        assert_eq!(joined.to_string().matches(secret.as_str()).count(), 1);
        let public = list(&joined, "components")
            .iter()
            .find(|c| c["name"] == "public")
            .unwrap();
        let value =
            |c: &Value| c["cryptoProperties"]["relatedCryptoMaterialProperties"]["value"].clone();
        assert_eq!(value(public), secret);
        let inner = &public["components"][0];
        assert_eq!(inner["bom-ref"], "shop/inner");
        assert_eq!(value(inner), Value::Null);
        assert_eq!(
            parts::property(inner, "qnsqy-cbom:value.leftOut"),
            Some("true")
        );
        assert_eq!(parts::property(public, "qnsqy-cbom:value.leftOut"), None);
        assert_eq!(
            parts::property(
                &joined["components"][0],
                "qnsqy-cbom:handedOn.secretsLeftOut"
            ),
            Some("2")
        );
        let left = "qnsqy-cbom:join.notCarried";
        assert!(!is_signed(&joined));
        assert_eq!(
            parts::property(&joined["components"][0], left),
            Some("definitions, the signatures of parts")
        );
        assert_eq!(
            parts::property(&joined["components"][1], left),
            Some("definitions")
        );
    }

    #[test]
    fn the_same_thing_in_another_order_is_the_same() {
        // Every object of the second document has its members turned around.
        fn turned(value: &Value) -> Value {
            match value {
                Value::Object(members) => {
                    let turned = members.iter().rev().map(|(n, m)| (n.clone(), turned(m)));
                    Value::Object(turned.collect())
                }
                Value::Array(items) => Value::Array(items.iter().map(turned).collect()),
                other => other.clone(),
            }
        }
        let mut document = foreign(1, "p");
        document["compositions"] = json!([{ "aggregate": "unknown", "assemblies": [] }]);
        let other = turned(&document);
        assert_eq!(document, other);
        assert_ne!(document.to_string(), other.to_string());
        let joined = union(&[source("a.json", document), source("b.json", other)], TIME).unwrap();
        let algorithms = list(&joined, "components")
            .iter()
            .filter(|c| c["name"] == "AES-128-GCM");
        assert_eq!(algorithms.count(), 1);
        assert_eq!(list(&joined, "compositions").len(), 1);
        assert_eq!(list(&joined["metadata"]["tools"], "components").len(), 2);
    }

    #[test]
    fn long_lists_of_a_hostile_document_take_seconds() {
        let long = |name: &str| {
            let mut document = foreign(1, "p");
            document["metadata"]["component"]["name"] = json!(name);
            let algorithm = &mut document["components"][0];
            algorithm["bom-ref"] = json!("crypto/algorithm/aes-128-gcm");
            let mut properties = vec![json!({ "name": "qnsqy-cbom:managed", "value": "true" })];
            properties
                .extend((0..20_000).map(|n| json!({ "name": format!("{name}{n}"), "value": "x" })));
            algorithm["properties"] = json!(properties);
            let tools: Vec<Value> = (0..20_000)
                .map(|n| json!({ "name": format!("{name}{n}") }))
                .collect();
            document["metadata"]["tools"] = json!(tools);
            document["components"][1]["cryptoProperties"]["protocolProperties"]["cipherSuites"] =
                json!([]);
            document["dependencies"] = json!([]);
            source(name, document)
        };
        let sources = [long("a"), long("b")];
        let (names, _) = prepared(&sources).unwrap();
        let started = crate::worktime::used();
        let mut tools_of_both = Vec::new();
        for source in &sources {
            add_new(&mut tools_of_both, tools(&source.document));
        }
        assert_eq!(tools_of_both.len(), 40_000);
        let copies = sources.iter().zip(&names).map(|(source, names)| {
            let mut component = source.document["components"][0].clone();
            mark_places(&mut component, &names.label);
            Copy {
                time: 0,
                label: &names.label,
                component,
            }
        });
        let asset = united(copies.collect(), Schema::CycloneDx17);
        // Both lists, the mark of this tool, and where the asset is from.
        assert_eq!(list(&asset, "properties").len(), 40_002);
        let seconds = (crate::worktime::used() - started).as_secs();
        assert!(seconds < 20, "{seconds} s");
    }

    #[test]
    fn a_name_is_plain_and_stands_for_one_document() {
        let named = |file: &str, name: Value| {
            source(
                file,
                json!({ "metadata": { "component": { "name": name } } }),
            )
        };
        let mut taken = BTreeSet::new();
        for (source, want) in [
            (named("out/web-01.cdx.json", json!("/")), "web-01"),
            (named("web-01.json", json!(".")), "web-01-2"),
            (named("C:\\boms\\db.json", json!("/srv/db")), "db"),
            (named("x.json", json!("Shop 4.2")), "Shop-4.2"),
            (named("x.json", json!("a\nb: c")), "a-b--c"),
            (named("x.json", json!(null)), "x"),
            (named("-.json", json!("...")), "document"),
            (named("x.json", json!("é".repeat(500))), "document-2"),
        ] {
            assert_eq!(label(&source, &mut taken), want);
        }
        let long = label(&named("x", json!("a".repeat(5000))), &mut taken);
        assert_eq!(long.len(), LONGEST);
    }

    #[test]
    fn an_overview_points_at_each_document_and_says_nothing_else() {
        let sources = two_computers(["cyclonedx-1.6", "cyclonedx-1.7"]);
        let seen = overview(&sources, TIME).unwrap();
        assert_eq!(seen["metadata"]["timestamp"], TIME);
        let components = list(&seen, "components");
        assert_eq!(components.len(), 2);
        for (component, source) in components.iter().zip(&sources) {
            let link = &component["externalReferences"][0];
            assert_eq!(link["type"], "bom");
            assert_eq!(link["url"], address(&source.document).unwrap());
            assert_eq!(link["hashes"][0]["content"], source.sha256.as_str());
        }
        // Without a serial number nothing can point at a document.
        let [first, mut second] = sources;
        let members = second.document.as_object_mut().unwrap();
        members.remove("serialNumber");
        let error = overview(&[first.clone(), second.clone()], TIME).unwrap_err();
        assert!(error.to_string().contains("no serial number"), "{error}");
        // The union needs none.
        assert!(union(&[first, second], TIME).is_ok());
    }

    #[test]
    fn what_cannot_be_joined_is_refused() {
        let [first, second] = two_computers(["cyclonedx-1.7", "cyclonedx-1.7"]);
        let refused = |sources: &[Source]| union(sources, TIME).unwrap_err().to_string();
        assert!(refused(std::slice::from_ref(&first)).contains("2 to"));
        let mut copy = first.clone();
        copy.file = "copy.json".to_string();
        let said = refused(&[first.clone(), copy]);
        assert!(
            said.contains("copy.json is the same document as a.json"),
            "{said}"
        );
        let mut old = second.clone();
        old.document["specVersion"] = json!("1.5");
        assert!(refused(&[first.clone(), old]).contains("1.6 or 1.7"));
        let mut broken = second.clone();
        broken.document["components"] = json!([{ "name": 1 }]);
        assert!(union(&[first.clone(), broken], TIME).is_err());
        // One identifier on two components: no relation to it is certain.
        let mut repeated = second;
        let mut copy = repeated.document["components"][0].clone();
        copy["name"] = json!("another name");
        repeated.document["components"]
            .as_array_mut()
            .unwrap()
            .push(copy);
        assert!(refused(&[first, repeated]).contains("more than one component"));
    }
}
