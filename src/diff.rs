//! Comparing two CBOMs: what is new, what is gone, what changed.
//!
//! An asset keeps its identifier from one scan to the next, because the
//! identifier is derived from the asset itself (a key from its public key,
//! a certificate from its bytes) and not from where it lies. So two scans
//! can be compared asset by asset: a key that moved is the same key at
//! another place, not a key that was removed and a key that was added.
//!
//! A finding is the same finding when it is the same rule on the same
//! asset. The wording of a finding may change between versions of this
//! tool; its rule and its asset do not.

use crate::error::terminal;
use crate::model::Severity;
use crate::output::cyclonedx::{NIST_DATES, NIST_DATES_UP_TO_1_2_0, PROPERTY_PREFIX};
use crate::output::parts::{self, CryptoParts};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

/// The property that holds one finding of a component.
const FINDING: &str = "qnsqy-cbom:finding";
/// Properties that are compared apart from the rest, and the hash of a whole
/// certificate: the identifier of a certificate is made from it, and a
/// document of version 1.7 did not always have it as a property. The kinds of
/// places of an asset follow from its places, and an older version of this
/// tool did not write them.
const NOT_COMPARED: &[&str] = &[FINDING, "qnsqy-cbom:x509.sha256", "qnsqy-cbom:seenIn"];
/// The start of the identifiers that this tool gives certificates.
const CERTIFICATE: &str = "crypto/certificate/";
/// The most items listed under one heading of the text report.
const MAX_LISTED: usize = 100;

/// An asset, as much of it as a comparison shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetView {
    /// The identifier
    pub reference: String,
    /// The name
    pub name: String,
    /// The kind (`algorithm`, `certificate`, `related-crypto-material`,
    /// `protocol`)
    pub kind: String,
    /// The places it was found at
    pub places: Vec<String>,
}

/// A finding, as much of it as a comparison shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindingView {
    /// The rule
    pub rule: String,
    /// The severity
    pub severity: Severity,
    /// The message
    pub message: String,
    /// The asset it is about
    pub asset: AssetView,
}

/// An asset that is in both CBOMs and differs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    /// The asset, as it is in the newer CBOM
    pub asset: AssetView,
    /// What differs, one phrase each
    pub what: Vec<String>,
}

/// The result of comparing an older CBOM with a newer one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Comparison {
    /// Assets only in the newer CBOM
    pub added: Vec<AssetView>,
    /// Assets only in the older CBOM
    pub removed: Vec<AssetView>,
    /// Assets in both that differ
    pub changed: Vec<Change>,
    /// The number of assets in both that are the same
    pub unchanged: usize,
    /// Findings only in the newer CBOM
    pub new_findings: Vec<FindingView>,
    /// Findings only in the older CBOM
    pub fixed_findings: Vec<FindingView>,
    /// The number of findings in both
    pub kept_findings: usize,
    /// What only one of the two scans looked at because of its options
    pub options_differ: Vec<String>,
}

impl Comparison {
    /// The highest severity among the new findings.
    #[must_use]
    pub fn highest_new(&self) -> Option<Severity> {
        self.new_findings.iter().map(|f| f.severity).max()
    }
}

fn places(component: &Value) -> Vec<String> {
    let mut out: Vec<String> = component
        .pointer("/evidence/occurrences")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|o| {
            let location = o.get("location").and_then(Value::as_str)?;
            Some(match o.get("line").and_then(Value::as_u64) {
                Some(line) => format!("{location}:{line}"),
                None => location.to_string(),
            })
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

fn view(component: &Value) -> AssetView {
    AssetView {
        reference: parts::bom_ref(component).unwrap_or("").to_string(),
        name: component
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        kind: component
            .pointer("/cryptoProperties/assetType")
            .or_else(|| component.get("type"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        places: places(component),
    }
}

/// A finding line as the CycloneDX writer puts it in a property:
/// `rule [severity] message`.
fn parse_finding(line: &str) -> Option<(String, Severity, String)> {
    let (rule, rest) = line.split_once(" [")?;
    let (severity, message) = rest.split_once("] ")?;
    Some((
        rule.to_string(),
        Severity::from_word(severity)?,
        message.to_string(),
    ))
}

fn findings(component: &Value) -> BTreeMap<(String, String), FindingView> {
    let asset = view(component);
    let mut out = BTreeMap::new();
    for line in parts::properties(component, FINDING) {
        if let Some((rule, severity, message)) = parse_finding(line) {
            // Keep distinct messages under one rule, using the highest level
            // when the exact message occurs more than once.
            let entry = out
                .entry((rule.clone(), message.clone()))
                .or_insert_with(|| FindingView {
                    rule,
                    severity,
                    message: message.clone(),
                    asset: asset.clone(),
                });
            if severity > entry.severity {
                entry.severity = severity;
                entry.message = message;
            }
        }
    }
    out
}

/// Tell the findings of an asset that are new from those that were there.
///
/// Two findings of one rule are two, so the text counts. But a text may give a
/// number of days or a list that changed, and the wording may change with the
/// version of this tool: what is left of a rule on both sides is the same
/// finding, unless it is more severe now.
fn sort_out(
    mut old: BTreeMap<(String, String), FindingView>,
    new: BTreeMap<(String, String), FindingView>,
    out: &mut Comparison,
) {
    let mut left = Vec::new();
    for (key, finding) in new {
        match old.get(&key) {
            Some(before) if finding.severity <= before.severity => {
                old.remove(&key);
                out.kept_findings += 1;
            }
            _ => left.push(finding),
        }
    }
    // The most severe first, on both sides.
    left.sort_by_key(|f| std::cmp::Reverse(f.severity));
    let mut rest: Vec<FindingView> = old.into_values().collect();
    rest.sort_by_key(|f| std::cmp::Reverse(f.severity));
    for finding in left {
        let same = rest
            .iter()
            .position(|before| before.rule == finding.rule && finding.severity <= before.severity);
        match same {
            Some(index) => {
                rest.remove(index);
                out.kept_findings += 1;
            }
            None => out.new_findings.push(finding),
        }
    }
    out.fixed_findings.extend(rest);
}

/// The properties of a component that are compared, by name.
fn compared_properties(component: &Value) -> BTreeMap<&str, Vec<&str>> {
    let mut out: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    // The dates of NIST are one fact, under two names or under one of them.
    let mut under_the_old_name: Vec<&str> = Vec::new();
    for p in component
        .get("properties")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let (Some(name), Some(value)) = (
            p.get("name").and_then(Value::as_str),
            p.get("value").and_then(Value::as_str),
        ) else {
            continue;
        };
        match name.strip_prefix(PROPERTY_PREFIX) {
            Some(NIST_DATES_UP_TO_1_2_0) => under_the_old_name.push(value),
            Some(NIST_DATES) => out.entry(NIST_DATES).or_default().push(value),
            _ if NOT_COMPARED.contains(&name) => {}
            _ => out.entry(name).or_default().push(value),
        }
    }
    if !under_the_old_name.is_empty() {
        out.entry(NIST_DATES).or_insert(under_the_old_name);
    }
    out
}

/// The cryptographic properties of a component, without what differs only
/// because another version of this tool wrote the older document.
fn compared_facts(component: &Value, other: &Value) -> Option<Value> {
    const PLATFORM: &str = "/cryptoProperties/algorithmProperties/implementationPlatform";
    let mut facts = component.get("cryptoProperties")?.clone();
    // The same certificate: its identifier says so. Its field `fingerprint`
    // once held the hash of the whole certificate, and now the one without
    // the signature.
    if parts::bom_ref(component).is_some_and(|name| name.starts_with(CERTIFICATE)) {
        if let Some(certificate) = facts
            .get_mut("certificateProperties")
            .and_then(Value::as_object_mut)
        {
            certificate.remove("fingerprint");
        }
    }
    // An older document does not say the platform.
    if other.pointer(PLATFORM).is_none() {
        if let Some(algorithm) = facts
            .get_mut("algorithmProperties")
            .and_then(Value::as_object_mut)
        {
            algorithm.remove("implementationPlatform");
        }
    }
    Some(facts)
}

fn differences(old: &Value, new: &Value) -> Vec<String> {
    let mut what = Vec::new();
    if old.get("name") != new.get("name") {
        what.push(format!(
            "name was {:?}",
            old.get("name").and_then(Value::as_str).unwrap_or("")
        ));
    }
    if compared_facts(old, new) != compared_facts(new, old) {
        what.push("cryptographic properties".to_string());
    }
    let (before, after) = (places(old), places(new));
    let before_set: BTreeSet<&String> = before.iter().collect();
    let after_set: BTreeSet<&String> = after.iter().collect();
    let appeared: Vec<&str> = after_set
        .difference(&before_set)
        .map(|s| s.as_str())
        .collect();
    let gone: Vec<&str> = before_set
        .difference(&after_set)
        .map(|s| s.as_str())
        .collect();
    if !appeared.is_empty() {
        what.push(format!("now also at {}", shorten(&appeared)));
    }
    if !gone.is_empty() {
        what.push(format!("no longer at {}", shorten(&gone)));
    }
    let (old_props, new_props) = (compared_properties(old), compared_properties(new));
    let names: BTreeSet<&str> = old_props.keys().chain(new_props.keys()).copied().collect();
    let changed: Vec<&str> = names
        .into_iter()
        .filter(|name| old_props.get(name) != new_props.get(name))
        .map(|name| name.strip_prefix("qnsqy-cbom:").unwrap_or(name))
        .collect();
    if !changed.is_empty() {
        what.push(format!("facts changed: {}", shorten(&changed)));
    }
    what
}

/// A list of at most five items, with the number of the rest.
fn shorten(items: &[&str]) -> String {
    let shown: Vec<&str> = items.iter().take(5).copied().collect();
    let mut text = shown.join(", ");
    if items.len() > shown.len() {
        let _ = write!(text, " and {} more", items.len() - shown.len());
    }
    text
}

/// What only one of two scans looked at because of its options. A CBOM that
/// does not state an option says nothing about it, but for the two that a scan
/// writes only when they are off.
fn options_differ(old: &CryptoParts, new: &CryptoParts) -> Vec<String> {
    let option = |parts: &CryptoParts, name: &str| {
        let stated = |name: &str| {
            let name = format!("qnsqy-cbom:scan.option.{name}");
            let property = parts
                .properties
                .iter()
                .find(|p| p.get("name").and_then(Value::as_str) == Some(&name))?;
            Some(property.get("value")?.as_str()? == "true")
        };
        stated(name).or_else(|| {
            (matches!(name, "programs" | "code") && stated("recursive").is_some()).then_some(true)
        })
    };
    [
        ("recursive", "the folders inside a folder"),
        ("archives", "what is inside archives"),
        ("programs", "compiled programs"),
        ("code", "program code"),
        ("deep", "what lies inside binary files (--deep)"),
    ]
    .into_iter()
    .filter_map(
        |(name, what)| match (option(old, name)?, option(new, name)?) {
            (true, false) => Some(format!("{what}: only in the older scan")),
            (false, true) => Some(format!("{what}: only in the newer scan")),
            _ => None,
        },
    )
    .collect()
}

/// Compare an older CBOM with a newer one.
#[must_use]
pub fn compare(old: &CryptoParts, new: &CryptoParts) -> Comparison {
    let index = |parts: &'_ CryptoParts| -> BTreeMap<String, Value> {
        parts
            .components
            .iter()
            .filter_map(|c| Some((parts::bom_ref(c)?.to_string(), c.clone())))
            .collect()
    };
    let (before, after) = (index(old), index(new));
    let mut out = Comparison {
        options_differ: options_differ(old, new),
        ..Comparison::default()
    };
    for (reference, component) in &after {
        let new_findings = findings(component);
        match before.get(reference) {
            None => {
                out.added.push(view(component));
                out.new_findings.extend(new_findings.into_values());
            }
            Some(earlier) => {
                let what = differences(earlier, component);
                if what.is_empty() {
                    out.unchanged += 1;
                } else {
                    out.changed.push(Change {
                        asset: view(component),
                        what,
                    });
                }
                sort_out(findings(earlier), new_findings, &mut out);
            }
        }
    }
    for (reference, component) in &before {
        if !after.contains_key(reference) {
            out.removed.push(view(component));
            // The asset is gone, and its findings with it.
            out.fixed_findings.extend(findings(component).into_values());
        }
    }
    let order = |a: &FindingView, b: &FindingView| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.asset.name.cmp(&b.asset.name))
            .then_with(|| a.rule.cmp(&b.rule))
    };
    out.new_findings.sort_by(order);
    out.fixed_findings.sort_by(order);
    out
}

fn first_place(asset: &AssetView) -> String {
    match asset.places.as_slice() {
        [] => String::new(),
        [one] => one.clone(),
        [first, rest @ ..] => format!("{first} (and {} more)", rest.len()),
    }
}

fn finding_lines(out: &mut String, list: &[FindingView]) {
    for finding in list.iter().take(MAX_LISTED) {
        let _ = writeln!(
            out,
            "  [{}] {}",
            finding.severity.as_str(),
            terminal(&finding.asset.name)
        );
        let location = first_place(&finding.asset);
        let place = terminal(&location);
        if !place.is_empty() {
            let _ = writeln!(out, "      at {place}");
        }
        let _ = writeln!(
            out,
            "      {}: {}",
            terminal(&finding.rule),
            terminal(&finding.message)
        );
    }
    if list.len() > MAX_LISTED {
        let _ = writeln!(out, "  ... and {} more", list.len() - MAX_LISTED);
    }
}

fn asset_lines(out: &mut String, list: &[AssetView]) {
    for asset in list.iter().take(MAX_LISTED) {
        let location = first_place(asset);
        let place = terminal(&location);
        if place.is_empty() {
            let _ = writeln!(out, "  {}", terminal(&asset.name));
        } else {
            let _ = writeln!(out, "  {}  at {place}", terminal(&asset.name));
        }
    }
    if list.len() > MAX_LISTED {
        let _ = writeln!(out, "  ... and {} more", list.len() - MAX_LISTED);
    }
}

/// The comparison as text for a terminal.
#[must_use]
pub fn text(c: &Comparison) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Assets: {} new, {} gone, {} changed, {} unchanged",
        c.added.len(),
        c.removed.len(),
        c.changed.len(),
        c.unchanged
    );
    let _ = writeln!(
        out,
        "Findings: {} new, {} gone, {} still there",
        c.new_findings.len(),
        c.fixed_findings.len(),
        c.kept_findings
    );
    if !c.options_differ.is_empty() {
        let _ = writeln!(
            out,
            "The two scans had other options, so what is new or gone can come from that. This was \
             looked at in one of them only:"
        );
        for what in &c.options_differ {
            let _ = writeln!(out, "  {what}");
        }
    }
    if !c.new_findings.is_empty() {
        let _ = writeln!(out, "\nNew findings ({})", c.new_findings.len());
        finding_lines(&mut out, &c.new_findings);
    }
    if !c.fixed_findings.is_empty() {
        let _ = writeln!(out, "\nFindings that are gone ({})", c.fixed_findings.len());
        finding_lines(&mut out, &c.fixed_findings);
    }
    if !c.added.is_empty() {
        let _ = writeln!(out, "\nNew assets ({})", c.added.len());
        asset_lines(&mut out, &c.added);
    }
    if !c.removed.is_empty() {
        let _ = writeln!(out, "\nAssets no longer found ({})", c.removed.len());
        asset_lines(&mut out, &c.removed);
    }
    if !c.changed.is_empty() {
        let _ = writeln!(out, "\nChanged assets ({})", c.changed.len());
        for change in c.changed.iter().take(MAX_LISTED) {
            let _ = writeln!(
                out,
                "  {}: {}",
                terminal(&change.asset.name),
                terminal(&change.what.join("; "))
            );
        }
        if c.changed.len() > MAX_LISTED {
            let _ = writeln!(out, "  ... and {} more", c.changed.len() - MAX_LISTED);
        }
    }
    out
}

fn asset_json(asset: &AssetView) -> Value {
    json!({ "ref": asset.reference, "name": asset.name, "kind": asset.kind, "places": asset.places })
}

fn finding_json(finding: &FindingView) -> Value {
    json!({
        "rule": finding.rule,
        "severity": finding.severity.as_str(),
        "message": finding.message,
        "asset": asset_json(&finding.asset)
    })
}

/// The comparison as JSON, for other programs.
#[must_use]
pub fn json(c: &Comparison) -> Value {
    let document = json!({
        "format": "qnsqy-cbom-diff",
        "formatVersion": 1,
        "tool": { "name": crate::TOOL_NAME, "version": crate::TOOL_VERSION },
        "optionsDiffer": c.options_differ,
        "assets": {
            "new": c.added.iter().map(asset_json).collect::<Vec<_>>(),
            "gone": c.removed.iter().map(asset_json).collect::<Vec<_>>(),
            "changed": c.changed.iter().map(|change| json!({
                "asset": asset_json(&change.asset),
                "what": change.what
            })).collect::<Vec<_>>(),
            "unchanged": c.unchanged
        },
        "findings": {
            "new": c.new_findings.iter().map(finding_json).collect::<Vec<_>>(),
            "gone": c.fixed_findings.iter().map(finding_json).collect::<Vec<_>>(),
            "stillThere": c.kept_findings
        }
    });
    #[cfg(test)]
    crate::output::names::check_fields("diff", &document);
    document
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AlgorithmSpec, Basis, Family, Found, Inventory, Occurrence};
    use crate::output::cyclonedx::SpecVersion;
    use crate::readers::keys::{self, KeyProtection};

    fn key(
        found: &mut Found,
        bits: u32,
        stored: &[u8],
        place: &str,
        protection: KeyProtection<'_>,
    ) {
        let facts = keys::bare_facts(AlgorithmSpec::new(Family::Rsa).bits(bits), Basis::Read);
        keys::emit_private_key(
            found,
            &facts,
            "PKCS#8",
            protection,
            stored,
            &Occurrence::at(place),
        );
    }

    fn parts(found: Found) -> CryptoParts {
        let mut inv = Inventory::new(100);
        inv.absorb(found);
        inv.finish();
        crate::assess::assess(&mut inv);
        CryptoParts::from_inventory(&inv, SpecVersion::V1_7, None, false)
    }

    #[test]
    fn a_new_wording_is_the_same_finding_and_a_second_or_worse_one_is_new() {
        let component = |lines: &[&str]| {
            let properties: Vec<Value> = lines
                .iter()
                .map(|line| json!({"name": FINDING, "value": line}))
                .collect();
            findings(&json!({"bom-ref": "a", "properties": properties}))
        };
        let compared = |old: &[&str], new: &[&str]| {
            let mut out = Comparison::default();
            sort_out(component(old), component(new), &mut out);
            (
                out.kept_findings,
                out.new_findings.len(),
                out.fixed_findings.len(),
            )
        };
        let days = |n: u32| format!("cert/expiring [medium] expires in {n} days");
        assert_eq!(compared(&[&days(30)], &[&days(29)]), (1, 0, 0));
        assert_eq!(
            compared(&["r [high] one"], &["r [high] one", "r [high] two"]),
            (1, 1, 0)
        );
        assert_eq!(
            compared(&["r [high] one", "r [high] two"], &["r [high] two"]),
            (1, 0, 1)
        );
        // Worse than before: the old one is gone, and there is a new one.
        assert_eq!(compared(&["r [low] one"], &["r [high] two"]), (0, 1, 1));
        assert_eq!(compared(&["r [low] one"], &["r [high] one"]), (0, 1, 1));
        assert_eq!(compared(&["r [high] one"], &["r [low] two"]), (1, 0, 0));
        assert_eq!(compared(&["a [high] one"], &["b [high] one"]), (0, 1, 1));
    }

    #[test]
    fn separate_messages_and_changes_past_the_occurrence_cap_are_visible() {
        let make = |count| {
            json!({"bom-ref":"a","properties":[
            {"name":FINDING,"value":"weak/key-size [high] one"},
            {"name":FINDING,"value":"weak/key-size [high] two"},
            {"name":"qnsqy-cbom:occurrences.total","value":format!("{count}")}]})
        };
        assert_eq!(findings(&make(3)).len(), 2);
        assert!(!differences(&make(3), &make(4)).is_empty());
    }

    #[test]
    fn the_dates_of_nist_are_one_fact_under_both_names() {
        let with = |name: Option<&str>, value: &str| {
            let one = name.map(|name| json!({ "name": name, "value": value }));
            json!({ "bom-ref": "a", "properties": one.into_iter().collect::<Vec<Value>>() })
        };
        let old = with(
            Some("qnsqy-cbom:nist-ir-8547"),
            "deprecated after 2030; disallowed after 2035",
        );
        let dates = "deprecated after 2028; disallowed after 2032 (planned)";
        let one = with(Some("qnsqy-cbom:nist-transition"), dates);
        // As it is written: both names, in either order.
        let both = |first: &str, second: &str, dates: &str| {
            json!({ "bom-ref": "a", "properties": [
                { "name": first, "value": dates }, { "name": second, "value": dates }
            ]})
        };
        let (name, before) = ("qnsqy-cbom:nist-transition", "qnsqy-cbom:nist-ir-8547");
        let new = both(name, before, dates);
        let changed = ["facts changed: nist-transition"];
        assert_eq!(differences(&old, &new), changed);
        assert_eq!(differences(&new, &old), changed);
        assert_eq!(differences(&old, &with(None, "")), changed);
        assert_eq!(differences(&new, &with(None, "")), changed);
        let others = "deprecated since 2026-12-30; disallowed after 2027";
        assert_eq!(differences(&new, &both(name, before, others)), changed);
        assert!(differences(&old, &old).is_empty());
        assert!(differences(&new, &new).is_empty());
        assert!(differences(&new, &both(before, name, dates)).is_empty());
        assert!(differences(&new, &one).is_empty());
    }

    #[test]
    fn what_only_a_newer_version_of_this_tool_writes_is_no_change() {
        let certificate = |reference: &str, hash: &str, whole: Option<&str>| {
            let mut properties = vec![json!({"name": "qnsqy-cbom:x509.ca", "value": "false"})];
            properties
                .extend(whole.map(|hex| json!({"name": "qnsqy-cbom:x509.sha256", "value": hex})));
            json!({
                "bom-ref": reference, "name": "c", "properties": properties,
                "cryptoProperties": { "assetType": "certificate", "certificateProperties": {
                    "subjectName": "CN=c",
                    "fingerprint": { "alg": "SHA-256", "content": hash }
                }}
            })
        };
        let ours = "crypto/certificate/00112233445566778899aabbccddeeff";
        let old = certificate(ours, "aa", None);
        assert!(differences(&old, &certificate(ours, "bb", Some("aa"))).is_empty());
        // Another tool writes one hash in one way: another hash is a change.
        assert_eq!(
            differences(&certificate("x", "aa", None), &certificate("x", "bb", None)),
            ["cryptographic properties"]
        );
        // The rest of a certificate is compared as before.
        let mut other = certificate(ours, "aa", None);
        other["cryptoProperties"]["certificateProperties"]["subjectName"] = json!("CN=d");
        assert_eq!(differences(&old, &other), ["cryptographic properties"]);

        let algorithm = |platform: Option<&str>| {
            let mut properties = json!({ "primitive": "hash" });
            if let Some(name) = platform {
                properties["implementationPlatform"] = json!(name);
            }
            json!({ "bom-ref": "a", "name": "SHA-256", "cryptoProperties":
                { "assetType": "algorithm", "algorithmProperties": properties } })
        };
        assert!(differences(&algorithm(None), &algorithm(Some("x86_64"))).is_empty());
        assert_eq!(
            differences(&algorithm(Some("s390x")), &algorithm(Some("x86_64"))),
            ["cryptographic properties"]
        );
    }

    #[test]
    fn two_scans_of_the_same_files_are_the_same() {
        let make = || {
            let mut found = Found::new();
            key(&mut found, 2048, b"one", "a.key", KeyProtection::Clear);
            parts(found)
        };
        let c = compare(&make(), &make());
        assert!(c.added.is_empty() && c.removed.is_empty() && c.changed.is_empty());
        assert_eq!(c.unchanged, 2);
        assert!(c.new_findings.is_empty() && c.fixed_findings.is_empty());
        assert_eq!(c.kept_findings, 2);
        assert_eq!(c.highest_new(), None);
        assert!(text(&c).starts_with("Assets: 0 new, 0 gone, 0 changed, 2 unchanged\nFindings: 0 new, 0 gone, 2 still there\n"));
    }

    #[test]
    fn two_scans_with_other_options_are_said() {
        let with = |options: &[(&str, &str)]| {
            let mut found = Found::new();
            key(&mut found, 2048, b"one", "a.key", KeyProtection::Clear);
            let mut parts = parts(found);
            parts.properties = options
                .iter()
                .map(|(name, value)| {
                    json!({ "name": format!("qnsqy-cbom:scan.option.{name}"), "value": value })
                })
                .collect();
            parts
        };
        let all = [
            ("recursive", "true"),
            ("archives", "true"),
            ("deep", "false"),
        ];
        let less = [
            ("recursive", "true"),
            ("archives", "false"),
            ("deep", "true"),
            ("code", "false"),
        ];
        let c = compare(&with(&all), &with(&less));
        let differ = [
            "what is inside archives: only in the older scan",
            "program code: only in the older scan",
            "what lies inside binary files (--deep): only in the newer scan",
        ];
        assert_eq!(c.options_differ, differ);
        assert!(text(&c).ends_with(&format!(
            "The two scans had other options, so what is new or gone can come from that. This \
             was looked at in one of them only:\n  {}\n",
            differ.join("\n  ")
        )));
        assert_eq!(json(&c)["optionsDiffer"], json!(differ));
        let c = compare(&with(&less), &with(&all));
        assert_eq!(c.options_differ[1], "program code: only in the newer scan");
        // The same options, and a CBOM that states none.
        for (old, new) in [
            (&all[..], &all[..]),
            (&less, &less),
            (&[], &less),
            (&less, &[]),
        ] {
            let c = compare(&with(old), &with(new));
            assert!(c.options_differ.is_empty());
            assert!(!text(&c).contains("other options"));
        }
    }

    #[test]
    fn a_new_weak_key_is_a_new_asset_with_new_findings() {
        let mut before = Found::new();
        key(&mut before, 2048, b"one", "a.key", KeyProtection::Clear);
        let mut after = Found::new();
        key(&mut after, 2048, b"one", "a.key", KeyProtection::Clear);
        key(&mut after, 1024, b"two", "b.key", KeyProtection::Clear);
        let c = compare(&parts(before), &parts(after));
        let added: Vec<&str> = c.added.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(added, vec!["RSA-1024", "RSA-1024 private key"]);
        let rules: Vec<&str> = c.new_findings.iter().map(|f| f.rule.as_str()).collect();
        assert!(rules.contains(&"weak/key-size"));
        assert!(rules.contains(&"protection/unencrypted-private-key"));
        assert_eq!(c.highest_new(), Some(Severity::High));
        assert_eq!(c.kept_findings, 2);
        let report = text(&c);
        assert!(report.contains("New findings (3)"));
        assert!(report.contains("  [high] RSA-1024 private key\n      at b.key\n"));
        let doc = json(&c);
        assert_eq!(doc["findings"]["new"].as_array().unwrap().len(), 3);
        assert_eq!(doc["assets"]["new"][1]["places"][0], "b.key");
    }

    #[test]
    fn a_removed_key_takes_its_findings_with_it() {
        let mut before = Found::new();
        key(&mut before, 1024, b"two", "b.key", KeyProtection::Clear);
        let c = compare(&parts(before), &parts(Found::new()));
        assert_eq!(c.removed.len(), 2);
        assert_eq!(c.fixed_findings.len(), 3);
        assert!(c.new_findings.is_empty());
        assert!(text(&c).contains("Assets no longer found (2)"));
    }

    /// A private key whose public key is known, at a place.
    fn key_with_public_part(found: &mut Found, place: &str) {
        let facts = keys::rsa_from_magnitudes(&[0xC3; 256], &[1, 0, 1]).unwrap();
        keys::emit_private_key(
            found,
            &facts,
            "PKCS#8",
            KeyProtection::Clear,
            b"one",
            &Occurrence::at(place),
        );
    }

    #[test]
    fn secret_material_without_a_public_part_is_known_by_its_place() {
        // Its identifier comes from the place and holds nothing of the
        // secret, so at a new place it is a new asset: one removed, one
        // added.
        let mut before = Found::new();
        key(&mut before, 2048, b"one", "old/a.key", KeyProtection::Clear);
        let mut after = Found::new();
        key(&mut after, 2048, b"one", "new/a.key", KeyProtection::Clear);
        let c = compare(&parts(before), &parts(after));
        let names =
            |list: &[AssetView]| -> Vec<String> { list.iter().map(|a| a.name.clone()).collect() };
        assert_eq!(names(&c.removed), vec!["RSA-2048 private key".to_string()]);
        assert_eq!(names(&c.added), vec!["RSA-2048 private key".to_string()]);
    }

    #[test]
    fn a_key_that_moved_is_the_same_key_at_another_place() {
        let mut before = Found::new();
        key_with_public_part(&mut before, "old/a.key");
        let mut after = Found::new();
        key_with_public_part(&mut after, "new/a.key");
        let c = compare(&parts(before), &parts(after));
        assert!(c.added.is_empty() && c.removed.is_empty());
        // The algorithm, the private key and its public key.
        let change = c
            .changed
            .iter()
            .find(|ch| ch.asset.name == "RSA-2048 private key")
            .unwrap();
        assert_eq!(
            change.what,
            vec!["now also at new/a.key", "no longer at old/a.key"]
        );
        assert!(c.new_findings.is_empty() && c.fixed_findings.is_empty());
    }

    #[test]
    fn a_key_that_was_encrypted_loses_one_finding_and_keeps_the_other() {
        let mut before = Found::new();
        key(&mut before, 2048, b"one", "a.key", KeyProtection::Clear);
        let mut after = Found::new();
        let enc = keys::read_dek_info("AES-256-CBC,00");
        key(
            &mut after,
            2048,
            b"one",
            "a.key",
            KeyProtection::Password(&enc),
        );
        let c = compare(&parts(before), &parts(after));
        let gone: Vec<&str> = c.fixed_findings.iter().map(|f| f.rule.as_str()).collect();
        assert_eq!(gone, vec!["protection/unencrypted-private-key"]);
        assert!(c.kept_findings >= 1);
        let change = c
            .changed
            .iter()
            .find(|ch| ch.asset.name == "RSA-2048 private key")
            .unwrap();
        assert!(
            change.what.iter().any(|w| w.starts_with("facts changed: ")),
            "{:?}",
            change.what
        );
    }

    #[test]
    fn finding_lines_are_read_back() {
        assert_eq!(
            parse_finding("weak/key-size [high] RSA-1024 has a 1024-bit modulus."),
            Some((
                "weak/key-size".to_string(),
                Severity::High,
                "RSA-1024 has a 1024-bit modulus.".to_string()
            ))
        );
        assert_eq!(parse_finding("no brackets here"), None);
        assert_eq!(parse_finding("rule [loud] message"), None);
    }
}
