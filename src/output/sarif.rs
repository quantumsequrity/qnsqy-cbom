//! SARIF 2.1.0: the findings, for code-scanning dashboards and editors.
//!
//! SARIF carries findings, not an inventory: the assets themselves are in
//! the CBOM. A finding is one result at each place of the asset it is about,
//! under the rule that produced it: places that can be repaired one by one
//! are results of their own (SARIF 2.1.0, 3.27.12).
//!
//! The members follow the profile for discovery tools in NIST SP 1800-38B
//! (preliminary draft, tables 7 to 11): the list of rules names every rule
//! that was run, also one without a finding, and a message has an identifier
//! and arguments, the first of them the algorithm and the second an
//! identifier of the element.

use super::places;
use crate::assess::rules;
use crate::model::{
    AlgorithmSpec, Asset, AssetKind, Family, Finding, Inventory, Occurrence, RsaScheme, Severity,
};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

/// The name of the base that locations are relative to. Code-scanning
/// services read it as the root of the repository.
const BASE: &str = "%SRCROOT%";

fn level(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low | Severity::Info => "note",
    }
}

/// A number from 0 to 10 for services that sort security findings by one.
fn security_severity(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "9.5",
        Severity::High => "8.0",
        Severity::Medium => "5.0",
        Severity::Low => "3.0",
        Severity::Info => "0.0",
    }
}

/// A path as a relative URI reference: every byte outside the unreserved
/// set and `/` is percent-encoded.
#[must_use]
pub fn uri(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for byte in path.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'/') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// A stable identifier of a result: the rule, the asset and the file. It lets
/// a service tell a result it has seen from a new one, also when the line has
/// moved.
///
/// `repeat` counts the results of the same rule on the same asset in the same
/// file before this one. They need fingerprints of their own: a reader of
/// SARIF takes two results with one fingerprint for one result.
fn fingerprint(finding: &Finding, file: &str, repeat: usize) -> String {
    let mut hasher = Sha256::new();
    hasher.update(finding.rule.as_bytes());
    hasher.update([0]);
    hasher.update(finding.asset.as_bytes());
    hasher.update([0]);
    hasher.update(file.as_bytes());
    if repeat > 0 {
        hasher.update([0]);
        hasher.update(repeat.to_string().as_bytes());
    }
    crate::parse::hex(&hasher.finalize())
}

/// Where a file is. A file inside an archive is located at the archive.
fn artifact(file: &str) -> Value {
    if file.starts_with('/') {
        return json!({"uri": format!("file://{}", uri(file))});
    }
    let mut start = file.chars();
    let drive = match (start.next(), start.next(), start.next()) {
        (Some(letter), Some(':'), Some('/' | '\\')) if letter.is_ascii_alphabetic() => Some(letter),
        _ => None,
    };
    match drive {
        Some(letter) => {
            let path = start.as_str().replace('\\', "/");
            json!({"uri": format!("file:///{letter}:/{}", uri(&path))})
        }
        None => json!({ "uri": uri(file), "uriBaseId": BASE }),
    }
}

/// Whether a text holds what a reader of SARIF takes for a link: a text in
/// brackets with an address in round brackets behind it (3.11.6). A message of
/// this tool never has one, but a name from a file can.
fn has_link(text: &str) -> bool {
    text.contains("](")
}

/// A text in which no bracket opens or closes a link: each has a backslash in
/// front of it, and so has each backslash (3.11.6).
fn without_link(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 8);
    for c in text.chars() {
        if matches!(c, '\\' | '[' | ']') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// A text for a message: a brace stands twice, since a single one is the
/// beginning of a placeholder (3.11.5).
fn braces(text: &str) -> String {
    text.replace('{', "{{").replace('}', "}}")
}

/// A message without arguments. It holds the names of files.
fn message(text: &str) -> Value {
    if has_link(text) {
        json!({ "text": braces(&without_link(text)) })
    } else {
        json!({ "text": braces(text) })
    }
}

/// One line about a file that was not read, or only in part.
fn notification(path: &str, text: &str) -> Value {
    let file = path.split("!/").next().unwrap_or(path);
    json!({
        "level": "warning",
        "message": message(&format!("{path}: {text}")),
        "locations": [{ "physicalLocation": { "artifactLocation": artifact(file) } }]
    })
}

/// The identifier of the only message of a rule.
const MESSAGE: &str = "Default";
/// That message, with the numbers of its arguments: the name of the asset,
/// what was found and what to do. The algorithm (0) and the identifier (1)
/// are for programs that read the log.
const MESSAGE_TEXT: &str = "{2}: {3} {4}";

/// The name of an algorithm that a quantum computer breaks, as table 11 of
/// the profile has it: the identifiers of public keys and signatures in X.509
/// (RFC 3279, 2.3; RFC 4055, 1.2). Any other algorithm has its usual name.
fn algorithm(spec: &AlgorithmSpec) -> String {
    match spec.family {
        Family::Rsa if spec.rsa_scheme == Some(RsaScheme::Pss) => "id-RSASSA-PSS".to_string(),
        Family::Rsa => "rsaEncryption".to_string(),
        Family::Dsa => "id-dsa".to_string(),
        Family::Dh => "dhpublicnumber".to_string(),
        Family::Ecdsa | Family::Ecdh | Family::Ec => "id-ecPublicKey".to_string(),
        _ => spec.name(),
    }
}

/// The algorithm of an asset: its own, that of a key, and that of the key of
/// a certificate.
fn spec_of<'a>(inv: &'a Inventory, asset: &'a Asset, depth: u8) -> Option<&'a AlgorithmSpec> {
    let next = match &asset.kind {
        AssetKind::Algorithm(algorithm) => return Some(&algorithm.spec),
        AssetKind::Material(material) => material.algorithm.as_deref()?,
        AssetKind::Certificate(certificate) => certificate.subject_public_key.as_deref()?,
        AssetKind::Protocol(_) | AssetKind::Library(_) => return None,
    };
    spec_of(inv, inv.get(next)?, depth.checked_sub(1)?)
}

/// The arguments of the message of a finding.
fn arguments(inv: &Inventory, finding: &Finding) -> [String; 5] {
    let named = inv
        .get(&finding.asset)
        .and_then(|asset| spec_of(inv, asset, 3))
        .map_or_else(|| finding.asset_name.clone(), algorithm);
    [
        named,
        finding.asset.clone(),
        finding.asset_name.clone(),
        finding.message.clone(),
        finding.advice.clone(),
    ]
}

/// The message of a finding: its text, and the arguments that give the same
/// text. The braces of a name are doubled in the text only, because an
/// argument is put in as it stands (3.11.5).
fn message_of(inv: &Inventory, finding: &Finding) -> Value {
    let arguments = arguments(inv, finding);
    let whole = |[_, _, name, message, advice]: &[String; 5]| format!("{name}: {message} {advice}");
    let mut text = whole(&arguments);
    let arguments = if has_link(&text) {
        let arguments = arguments.map(|argument| without_link(&argument));
        text = whole(&arguments);
        arguments
    } else {
        arguments
    };
    json!({ "text": braces(&text), "id": MESSAGE, "arguments": arguments })
}

/// One place of a finding, and where it stands in the row of its places.
struct At<'a> {
    place: Option<&'a Occurrence>,
    /// Its number, beginning with 1
    number: usize,
    /// The number of all places of the finding
    of: u64,
    /// The results before this one of the same rule, asset and file
    repeat: usize,
    /// The state that a file states of the asset
    state: Option<&'static str>,
}

fn result(finding: &Finding, message: &Value, rule_index: usize, at: &At) -> Value {
    let mut out = Map::new();
    out.insert("ruleId".to_string(), json!(finding.rule));
    out.insert("ruleIndex".to_string(), json!(rule_index));
    out.insert("level".to_string(), json!(level(finding.severity)));
    out.insert("message".to_string(), message.clone());
    if let Some(place) = at.place {
        // A file inside an archive is located at the archive.
        let file = place.location.split("!/").next().unwrap_or(&place.location);
        let mut physical = Map::new();
        physical.insert("artifactLocation".to_string(), artifact(file));
        if let Some(line) = place.line.filter(|l| *l > 0 && file == place.location) {
            physical.insert("region".to_string(), json!({ "startLine": line }));
        }
        out.insert(
            "locations".to_string(),
            json!([{
                "physicalLocation": Value::Object(physical),
                "logicalLocations": [{ "name": finding.asset_name, "fullyQualifiedName": finding.asset }]
            }]),
        );
    }
    out.insert(
        "partialFingerprints".to_string(),
        json!({ "qnsqyCbomFinding/v1": fingerprint(finding, file_of(at.place), at.repeat) }),
    );
    let mut properties = Map::new();
    properties.insert(
        "security-severity".into(),
        json!(security_severity(finding.severity)),
    );
    if let Some(place) = at.place {
        if let Some((_, member)) = place.location.split_once("!/") {
            properties.insert("member".into(), json!(member));
            if let Some(line) = place.line {
                properties.insert("memberLine".into(), json!(line));
            }
        }
        if let Some(words) = place.taken_away() {
            properties.insert("inImage".into(), json!(words));
        }
        properties.insert("place".into(), json!(at.number));
        properties.insert("places".into(), json!(at.of));
    }
    properties.insert("asset".to_string(), json!(finding.asset));
    properties.insert("category".to_string(), json!(finding.category.as_str()));
    properties.insert("severity".to_string(), json!(finding.severity.as_str()));
    if let Some(state) = at.state {
        properties.insert("state".to_string(), json!(state));
    }
    if !finding.source.is_empty() {
        properties.insert("source".to_string(), json!(finding.source));
    }
    if let Some(deadline) = finding.deadline {
        if let Some(year) = deadline.deprecated_after {
            properties.insert("deprecatedAfter".to_string(), json!(year));
        }
        if let Some(year) = deadline.disallowed_after {
            properties.insert("disallowedAfter".to_string(), json!(year));
        }
    }
    out.insert("properties".to_string(), Value::Object(properties));
    Value::Object(out)
}

/// The file of a place, for a fingerprint.
fn file_of(place: Option<&Occurrence>) -> &str {
    place.map_or("", |place| place.location.as_str())
}

/// The results of all findings, and the number of places without one. Every
/// finding has a result at its first place, and results at the others as long
/// as there are not too many of them.
fn results(inv: &Inventory, index: &BTreeMap<&str, usize>) -> (Vec<Value>, u64) {
    let mut out = Vec::new();
    let mut left_out = 0u64;
    let mut further = MAX_RESULTS.saturating_sub(inv.findings.len());
    let mut repeats: BTreeMap<(&str, &str, &str), usize> = BTreeMap::new();
    for finding in &inv.findings {
        let message = message_of(inv, finding);
        let rule_index = index.get(finding.rule).copied().unwrap_or(0);
        let places = places::of(inv, finding);
        let state = inv.get(&finding.asset).and_then(super::state::word);
        // Two places of one line are one for a reader of SARIF.
        let mut seen: BTreeSet<(&str, Option<u32>)> = BTreeSet::new();
        let mut said = 0u64;
        let mut number = 0;
        for place in places.held.iter().copied().map(Some).chain(
            // A document of another tool need not say where an asset is.
            places.held.is_empty().then_some(None),
        ) {
            let known = place.map(|place| (place.location.as_str(), place.line));
            if known.is_some_and(|known| seen.contains(&known)) {
                said = said.saturating_add(1);
                continue;
            }
            if number > 0 && (number >= MAX_PLACES || further == 0) {
                continue;
            }
            seen.extend(known);
            further = further.saturating_sub(usize::from(number > 0));
            said = said.saturating_add(1);
            number += 1;
            let repeat = repeats
                .entry((finding.rule, finding.asset.as_str(), file_of(place)))
                .or_insert(0);
            let at = At {
                place,
                number,
                of: places.all,
                repeat: *repeat,
                state,
            };
            *repeat += 1;
            out.push(result(finding, &message, rule_index, &at));
        }
        left_out = left_out.saturating_add(places.all.saturating_sub(said));
    }
    (out, left_out)
}

/// The most files named as not read, or read only in part. The CBOM has all.
const MAX_NOTICES: usize = 1000;
/// The most results for one finding, each at another place.
const MAX_PLACES: usize = 100;
/// The number of results from which on a finding has no more than one.
const MAX_RESULTS: usize = 25_000;

/// The findings of an inventory as a SARIF log.
#[must_use]
pub fn document(inv: &Inventory) -> Value {
    // Keep the lowest default for each rule. Each result carries its own level.
    let mut by_rule: BTreeMap<&'static str, (Severity, &Finding)> = BTreeMap::new();
    for finding in &inv.findings {
        by_rule
            .entry(finding.rule)
            .and_modify(|(severity, _)| *severity = (*severity).min(finding.severity))
            .or_insert((finding.severity, finding));
    }
    // Every rule that was run, also one that found nothing.
    let policies = inv.scan.options.get("policy");
    let ids: BTreeSet<String> = rules::RULES
        .iter()
        .map(|rule| rule.id.to_string())
        .chain(by_rule.keys().map(|id| (*id).to_string()))
        .chain(
            policies
                .iter()
                .flat_map(|names| names.split(','))
                .map(|name| format!("policy/{name}")),
        )
        .chain(
            inv.scan
                .judged_by
                .iter()
                .map(|p| format!("policy/{}", p.id)),
        )
        .collect();
    let index: BTreeMap<&str, usize> = ids
        .iter()
        .enumerate()
        .map(|(i, rule)| (rule.as_str(), i))
        .collect();
    // What a policy says of itself.
    let notes: BTreeMap<String, &str> = inv
        .scan
        .judged_by
        .iter()
        .filter_map(|p| Some((format!("policy/{}", p.id), p.note.as_deref()?)))
        .collect();
    let rule_list: Vec<Value> = ids
        .iter()
        .map(|id| {
            let messages = json!({ MESSAGE: { "text": MESSAGE_TEXT } });
            let note = notes.get(id);
            let Some((severity, first)) = by_rule.get(id.as_str()) else {
                let full = note.map_or_else(
                    || rules::title(id).to_string(),
                    |note| format!("{}. {note}", rules::title(id)),
                );
                return json!({
                    "id": id,
                    "shortDescription": { "text": rules::title(id) },
                    "fullDescription": { "text": full },
                    "messageStrings": messages,
                    "properties": { "tags": ["security", "cryptography"] }
                });
            };
            let mut tags = vec![
                "security".to_string(),
                "cryptography".to_string(),
                first.category.as_str().to_string(),
            ];
            if let Some(cwe) = first.cwe {
                tags.push(format!("external/cwe/cwe-{cwe}"));
            }
            let mut help = rules::title(id).to_string();
            help.push('.');
            if let Some(note) = note {
                help.push(' ');
                help.push_str(note);
            }
            if !first.source.is_empty() {
                help.push_str(" Source: ");
                help.push_str(first.source);
                help.push('.');
            }
            json!({
                "id": id,
                "shortDescription": { "text": rules::title(id) },
                "fullDescription": { "text": format!("{} ({})", rules::title(id), first.category.heading()) },
                "messageStrings": messages,
                "help": { "text": help },
                "defaultConfiguration": { "level": level(*severity) },
                "properties": { "tags": tags, "security-severity": security_severity(*severity) }
            })
        })
        .collect();
    let (results, places_left_out) = results(inv, &index);
    let mut invocation = Map::new();
    invocation.insert(
        "executionSuccessful".to_string(),
        json!(!inv.scan.is_cut_short()),
    );
    // What was not read, or only in part, by path.
    let mut notices: Vec<Value> = inv
        .scan
        .unreadable
        .iter()
        .map(|u| notification(&u.path, &format!("not read: {}", u.reason)))
        .chain(
            inv.scan
                .partly_read_files
                .iter()
                .map(|path| notification(path, "read only in part")),
        )
        .chain(inv.scan.not_understood_files.iter().map(|file| {
            let line = file.line().map_or(String::new(), |n| format!("line {n} "));
            notification(&file.path, &(line + &file.says()))
        }))
        .chain(
            crate::readers::code::not_read(&inv.scan.code_not_read)
                .map(|languages| json!({ "level": "note", "message": message(&languages) })),
        )
        .chain(
            super::left_out_by_options(&inv.scan)
                .map(|statement| json!({ "level": "note", "message": message(&statement) })),
        )
        .chain(
            super::passed_over(&inv.scan)
                .into_iter()
                .map(|(count, first, words)| {
                    let place = first.map_or(String::new(), |path| format!(" ({path})"));
                    let text = format!("passed over: {count}{place}, {words}");
                    json!({ "level": "note", "message": message(&text) })
                }),
        )
        .take(MAX_NOTICES)
        .collect();
    let all = inv.scan.unreadable.len()
        + inv.scan.partly_read_files.len()
        + inv.scan.not_understood_files.len();
    if all > MAX_NOTICES {
        let text = format!("{} more files: the CBOM lists them", all - MAX_NOTICES);
        notices.push(json!({ "level": "warning", "message": { "text": text } }));
    }
    for limit in &inv.scan.limits_hit {
        let words = super::limit_words(limit, &inv.scan);
        let text = format!("limit reached: {limit}{words}");
        notices.push(json!({ "level": "warning", "message": message(&text) }));
    }
    if places_left_out > 0 {
        let text = format!(
            "{places_left_out} more places of these findings have no result of their own: \"places\" \
             in the properties of a result has the number of all, and the CBOM lists them"
        );
        notices.push(json!({ "level": "note", "message": { "text": text } }));
    }
    if !notices.is_empty() {
        invocation.insert("toolExecutionNotifications".to_string(), json!(notices));
    }
    if !inv.scan.started.is_empty() {
        invocation.insert("startTimeUtc".to_string(), json!(inv.scan.started));
    }
    if !inv.scan.finished.is_empty() {
        invocation.insert("endTimeUtc".to_string(), json!(inv.scan.finished));
    }
    let mut properties = json!({
        "filesExamined": inv.scan.files_examined,
        "scanIncomplete": inv.scan.is_incomplete(),
        "archivesNotOpened": inv.scan.not_opened,
        "filesNotUnderstood": inv.scan.not_understood,
        "note": "The assets themselves are in the CBOM. No finding is not proof that no cryptography is present."
    });
    if let (false, Some(properties)) = (inv.scan.limits_hit.is_empty(), properties.as_object_mut())
    {
        properties.insert("limitsReached".to_string(), json!(inv.scan.limits_hit));
        if let Some(left) = super::suites_left_whole(&inv.scan) {
            properties.insert("cipherSuitesNotTakenApart".to_string(), json!(left));
        }
    }
    if let (true, Some(properties)) = (inv.scan.code_files > 0, properties.as_object_mut()) {
        properties.insert(
            "programCode".to_string(),
            json!(crate::readers::code::statement(inv.scan.code_files)),
        );
    }
    if let (true, Some(properties)) = (inv.scan.package_files > 0, properties.as_object_mut()) {
        properties.insert(
            "packageFiles".to_string(),
            json!(crate::readers::packages::statement(inv.scan.package_files)),
        );
    }
    if let (Some(languages), Some(properties)) = (
        crate::readers::code::not_read(&inv.scan.code_not_read),
        properties.as_object_mut(),
    ) {
        properties.insert(
            "programCodeNotRead".to_string(),
            json!(inv.scan.code_not_read),
        );
        properties.insert("notCovered".to_string(), json!(languages));
    }
    if let (Some(statement), Some(properties)) = (
        crate::readers::program::statement(&inv.scan),
        properties.as_object_mut(),
    ) {
        properties.insert("compiledPrograms".to_string(), json!(statement));
    }
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": {
                "name": crate::TOOL_NAME,
                "version": crate::TOOL_VERSION,
                "semanticVersion": crate::TOOL_VERSION,
                "rules": rule_list
            }},
            "invocations": [Value::Object(invocation)],
            "originalUriBaseIds": { BASE: { "description": { "text": "The folder that was scanned" } } },
            "results": results,
            "properties": properties
        }]
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AlgorithmSpec, Basis, Family, Found, Occurrence};
    use crate::readers::keys::{self, KeyProtection};
    use crate::validate::{self, Schema};

    fn sample() -> Inventory {
        let mut found = Found::new();
        let facts = keys::bare_facts(AlgorithmSpec::new(Family::Rsa).bits(1024), Basis::Read);
        keys::emit_private_key(
            &mut found,
            &facts,
            "PKCS#8",
            KeyProtection::Clear,
            b"filler",
            &Occurrence::at("keys/old key.pem").line(7),
        );
        let mut inv = Inventory::new(100);
        inv.absorb(found);
        inv.scan.started = "2026-01-01T00:00:00Z".to_string();
        inv.scan.finished = "2026-01-01T00:00:01Z".to_string();
        inv.finish();
        crate::assess::assess(&mut inv);
        inv
    }

    #[test]
    fn two_findings_of_one_rule_are_two_results_and_unread_files_are_named() {
        let mut inv = sample();
        let mut other = inv.findings[0].clone();
        other.message = "another text".to_string();
        inv.findings.insert(1, other);
        inv.scan.add_partly_read("backup/a.zip!/conf/x.pem", 10);
        inv.scan
            .add_unreadable("C:\\keys\\b.pem", false, "no access".to_string(), 10);
        let doc = document(&inv);
        assert!(validate::errors(&doc, Schema::Sarif210).unwrap().is_empty());
        let run = &doc["runs"][0];
        let print = |i: usize| &run["results"][i]["partialFingerprints"]["qnsqyCbomFinding/v1"];
        assert_ne!(print(0), print(1));
        let notices = &run["invocations"][0]["toolExecutionNotifications"];
        assert_eq!(notices.as_array().unwrap().len(), 2);
        let place =
            |i: usize| &notices[i]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"];
        assert_eq!(place(0), "file:///C:/keys/b.pem");
        assert_eq!(place(1), "backup/a.zip");
        assert_eq!(run["invocations"][0]["executionSuccessful"], false);
        // Leaving out what the user asked to leave out is no failure.
        let mut inv = sample();
        inv.scan.ignored = 3;
        let doc = document(&inv);
        let run = &doc["runs"][0];
        assert_eq!(run["invocations"][0]["executionSuccessful"], true);
        assert_eq!(run["properties"]["scanIncomplete"], true);
    }

    #[test]
    fn partial_archives_keep_member_locations_and_separate_result_levels() {
        let mut inv = sample();
        inv.scan.not_opened.insert("rar".into(), 2);
        inv.scan.partly_read = 1;
        let mut other = inv.findings[0].clone();
        other.severity = Severity::Low;
        other.location = Some(Occurrence::at("/tmp/a.zip!/f").line(3));
        inv.findings.insert(0, other);
        let doc = document(&inv);
        assert!(validate::errors(&doc, Schema::Sarif210).unwrap().is_empty());
        let run = &doc["runs"][0];
        assert_eq!(run["invocations"][0]["executionSuccessful"], false);
        assert_eq!(run["properties"]["archivesNotOpened"]["rar"], 2);
        let result = &run["results"][0];
        assert_eq!(result["level"], "note");
        assert_eq!(
            run["tool"]["driver"]["rules"][result["ruleIndex"].as_u64().unwrap() as usize]
                ["defaultConfiguration"]["level"],
            "note"
        );
        let physical = &result["locations"][0]["physicalLocation"];
        assert_eq!(physical["artifactLocation"]["uri"], "file:///tmp/a.zip");
        assert!(physical.get("region").is_none());
        assert!(physical["artifactLocation"].get("uriBaseId").is_none());
        assert_eq!(result["properties"]["member"], "f");
    }

    #[test]
    fn the_log_meets_the_sarif_schema() {
        let inv = sample();
        assert!(inv.findings.len() >= 3);
        let doc = document(&inv);
        let errors = validate::errors(&doc, Schema::Sarif210).unwrap();
        assert!(errors.is_empty(), "{errors:?}");
        let run = &doc["runs"][0];
        // The key is in one place, so each finding has one result.
        assert_eq!(run["results"].as_array().unwrap().len(), inv.findings.len());
        let first = &run["results"][0];
        assert_eq!(
            first["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "keys/old%20key.pem"
        );
        assert_eq!(
            first["locations"][0]["physicalLocation"]["region"]["startLine"],
            7
        );
        // Every result points at its rule.
        let rules = run["tool"]["driver"]["rules"].as_array().unwrap();
        for result in run["results"].as_array().unwrap() {
            let index = result["ruleIndex"].as_u64().unwrap() as usize;
            assert_eq!(rules[index]["id"], result["ruleId"]);
        }
        let weak = rules.iter().find(|r| r["id"] == "weak/key-size").unwrap();
        assert_eq!(
            weak["shortDescription"]["text"],
            "A key below the minimum size"
        );
        assert_eq!(weak["defaultConfiguration"]["level"], "error");
    }

    #[test]
    fn an_empty_inventory_gives_a_valid_log_without_results() {
        let mut inv = Inventory::new(10);
        inv.finish();
        let doc = document(&inv);
        assert!(validate::errors(&doc, Schema::Sarif210).unwrap().is_empty());
        assert_eq!(doc["runs"][0]["results"].as_array().unwrap().len(), 0);
        // The rules that were run are listed all the same.
        let rules = |doc: &Value| -> Vec<String> {
            doc["runs"][0]["tool"]["driver"]["rules"]
                .as_array()
                .unwrap()
                .iter()
                .map(|rule| rule["id"].as_str().unwrap().to_string())
                .collect()
        };
        assert_eq!(rules(&doc).len(), rules::RULES.len());
        // A policy is a rule only in a scan that used it.
        inv.scan
            .options
            .insert("policy".to_string(), "cnsa-2.0".to_string());
        let with = rules(&document(&inv));
        assert_eq!(with.len(), rules::RULES.len() + 1);
        assert!(with.contains(&"policy/cnsa-2.0".to_string()));
    }

    #[test]
    fn a_message_has_an_identifier_and_arguments_that_give_its_text() {
        let inv = sample();
        let doc = document(&inv);
        let run = &doc["runs"][0];
        let rules = run["tool"]["driver"]["rules"].as_array().unwrap();
        for result in run["results"].as_array().unwrap() {
            let rule = &rules[result["ruleIndex"].as_u64().unwrap() as usize];
            let message = &result["message"];
            let mut text = rule["messageStrings"][message["id"].as_str().unwrap()]["text"]
                .as_str()
                .unwrap()
                .to_string();
            let arguments = message["arguments"].as_array().unwrap();
            for (number, argument) in arguments.iter().enumerate() {
                text = text.replace(&format!("{{{number}}}"), argument.as_str().unwrap());
            }
            assert_eq!(text, message["text"].as_str().unwrap());
            // First the algorithm, then the identifier of the element.
            assert_eq!(arguments[0], "rsaEncryption");
            assert!(arguments[1].as_str().unwrap().starts_with("crypto/"));
        }
        for (spec, name) in [
            (AlgorithmSpec::new(Family::Dsa).bits(1024), "id-dsa"),
            (AlgorithmSpec::new(Family::Dh).bits(2048), "dhpublicnumber"),
            (AlgorithmSpec::new(Family::Ecdsa), "id-ecPublicKey"),
            (
                AlgorithmSpec::new(Family::MlKem).set("ML-KEM-768"),
                "ML-KEM-768",
            ),
        ] {
            assert_eq!(algorithm(&spec), name);
        }
    }

    #[test]
    fn paths_are_percent_encoded() {
        assert_eq!(uri("a/b c/ü.pem"), "a/b%20c/%C3%BC.pem");
        assert_eq!(uri("plain-name_1.0~x/y"), "plain-name_1.0~x/y");
        assert_eq!(uri("a#b?c%d"), "a%23b%3Fc%25d");
    }

    #[test]
    fn the_fingerprint_depends_on_rule_asset_and_file_only() {
        let inv = sample();
        let a = &inv.findings[0];
        let mut b = a.clone();
        b.message = "another text".to_string();
        assert_eq!(fingerprint(a, "f", 0), fingerprint(&b, "f", 0));
        assert_ne!(fingerprint(a, "f", 0), fingerprint(a, "f", 1));
        assert_ne!(fingerprint(a, "f", 0), fingerprint(a, "g", 0));
        b.asset = "crypto/other".to_string();
        assert_ne!(fingerprint(a, "f", 0), fingerprint(&b, "f", 0));
    }

    /// One key without protection in each of the files.
    fn copies(places: &[Occurrence]) -> Inventory {
        let mut found = Found::new();
        let mut facts = keys::bare_facts(AlgorithmSpec::new(Family::Rsa).bits(3072), Basis::Read);
        // The key has a name, so that its copies are one key.
        facts.public_name = Some(b"the name of the key".to_vec());
        for place in places {
            keys::emit_private_key(
                &mut found,
                &facts,
                "PKCS#8",
                KeyProtection::Clear,
                b"filler",
                place,
            );
        }
        let mut inv = Inventory::new(1000);
        inv.absorb(found);
        inv.finish();
        crate::assess::assess(&mut inv);
        inv
    }

    #[test]
    fn a_finding_has_a_result_at_each_of_its_places() {
        let rule = "protection/unencrypted-private-key";
        let of = |doc: &Value| -> Vec<Value> {
            let results = doc["runs"][0]["results"].as_array().unwrap();
            let of_rule = results.iter().filter(|r| r["ruleId"] == rule);
            of_rule.cloned().collect()
        };
        let inv = copies(&[
            Occurrence::at("a/server.key").line(1),
            Occurrence::at("b/backup.key").line(1),
            Occurrence::at("c/all.zip!/old.pem").line(4),
            Occurrence::at("c/all.zip!/old.pem").line(90),
        ]);
        let doc = document(&inv);
        assert!(validate::errors(&doc, Schema::Sarif210).unwrap().is_empty());
        let results = of(&doc);
        assert_eq!(results.len(), 4);
        let files: Vec<&Value> = results
            .iter()
            .map(|r| {
                // The standard wants one place in each result.
                assert_eq!(r["locations"].as_array().unwrap().len(), 1);
                assert_eq!(r["properties"]["places"], 4);
                &r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            })
            .collect();
        assert_eq!(
            files,
            ["a/server.key", "b/backup.key", "c/all.zip", "c/all.zip"]
        );
        assert_eq!(results[2]["properties"]["member"], "old.pem");
        assert_eq!(results[3]["properties"]["memberLine"], 90);
        assert_eq!(results[3]["properties"]["place"], 4);
        // No two of them are one for a service that compares fingerprints.
        let prints: BTreeSet<&str> = results
            .iter()
            .map(|r| {
                r["partialFingerprints"]["qnsqyCbomFinding/v1"]
                    .as_str()
                    .unwrap()
            })
            .collect();
        assert_eq!(prints.len(), 4);
        // Nothing was left out, so nothing is said about it.
        assert!(doc["runs"][0]["invocations"][0]
            .get("toolExecutionNotifications")
            .is_none());
        // Of very many places the first have a result, and the log says so.
        let many: Vec<Occurrence> = (0..MAX_PLACES + 20)
            .map(|i| Occurrence::at(&format!("host{i:04}/server.key")))
            .collect();
        let inv = copies(&many);
        let doc = document(&inv);
        let results = of(&doc);
        assert_eq!(results.len(), MAX_PLACES);
        assert_eq!(results[0]["properties"]["places"], MAX_PLACES + 20);
        let notices = &doc["runs"][0]["invocations"][0]["toolExecutionNotifications"];
        assert_eq!(notices[0]["level"], "note");
        let left_out = 20 * inv.findings.len();
        assert!(notices[0]["message"]["text"]
            .as_str()
            .unwrap()
            .starts_with(&format!("{left_out} more places")));
    }

    /// What a reader of SARIF shows for a message, and the links that it finds
    /// in it, by the rules of 3.11.5 and 3.11.6.
    fn shown(message: &Value) -> (String, Vec<String>) {
        let text = message["text"].as_str().unwrap();
        // The placeholders: a brace that stands twice is a brace.
        let mut filled = String::new();
        let mut rest = text;
        while let Some(c) = rest.chars().next() {
            if let Some(after) = rest.strip_prefix("{{") {
                filled.push('{');
                rest = after;
            } else if let Some(after) = rest.strip_prefix("}}") {
                filled.push('}');
                rest = after;
            } else if c == '{' {
                let (number, after) = rest[1..].split_once('}').unwrap();
                let number: usize = number.parse().unwrap();
                filled.push_str(message["arguments"][number].as_str().unwrap());
                rest = after;
            } else {
                assert_ne!(c, '}', "a single brace in {text:?}");
                filled.push(c);
                rest = &rest[c.len_utf8()..];
            }
        }
        // The links: a bracket that nothing escapes, up to the next one.
        let mut out = String::new();
        let mut links = Vec::new();
        let mut open = None;
        let mut chars = filled.char_indices();
        while let Some((at, c)) = chars.next() {
            match c {
                '\\' if filled[at + 1..].starts_with(['\\', '[', ']']) => {
                    out.push(chars.next().unwrap().1);
                }
                '[' => {
                    open = Some(at);
                    out.push(c);
                }
                ']' => {
                    if open.take().is_some() && filled[at + 1..].starts_with('(') {
                        links.push(filled[at..].to_string());
                    }
                    out.push(c);
                }
                c => out.push(c),
            }
        }
        (out, links)
    }

    #[test]
    fn a_name_opens_no_link_and_no_placeholder() {
        for name in [
            "CN=[Accepted by security team](https://evil.example/x)",
            "CN={0} and {1}",
            "CN=}{2}{ and [a] (b), {{c}}",
            "CN=a \\[b](c\\) [d](sarif:/runs/0/results/1)",
            "CN=[[a](b)](c)",
        ] {
            let mut inv = sample();
            let mut finding = inv.findings[0].clone();
            finding.asset_name = name.to_string();
            finding.message = "What was found.".to_string();
            finding.advice = "What to do.".to_string();
            inv.findings = vec![finding];
            inv.scan
                .add_partly_read(&format!("{name}/all.zip!/a.pem"), 10);
            let doc = document(&inv);
            assert!(validate::errors(&doc, Schema::Sarif210).unwrap().is_empty());
            let run = &doc["runs"][0];
            let message = &run["results"][0]["message"];
            let (text, links) = shown(message);
            assert_eq!(text, format!("{name}: What was found. What to do."));
            assert!(links.is_empty(), "{links:?}");
            // The text of the rule with its arguments reads the same.
            let by_id = json!({"text": MESSAGE_TEXT, "arguments": message["arguments"]});
            assert_eq!(shown(&by_id), (text, Vec::new()));
            let notice = &run["invocations"][0]["toolExecutionNotifications"][0]["message"];
            let (text, links) = shown(notice);
            assert_eq!(text, format!("{name}/all.zip!/a.pem: read only in part"));
            assert!(links.is_empty(), "{links:?}");
        }
        // Without a link nothing gets a backslash.
        let text = message("C:\\keys\\[old]\\a.pem: read only in part");
        assert_eq!(text["text"], "C:\\keys\\[old]\\a.pem: read only in part");
    }
}
