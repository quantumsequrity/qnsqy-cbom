//! JSON Lines: one JSON object in each line, for log systems and scripts.
//!
//! The first line says what was scanned and whether anything was left out.
//! After it each asset, each finding and each thing that was not read has a
//! line of its own. The member `record` says which of these a line is.

use super::tables::asset_kind;
use crate::model::{Finding, Inventory, JudgedBy, Occurrence};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

/// The most places that the line of an asset names. The CBOM holds all of
/// them.
const MOST_PLACES: usize = 20;

/// The members that say where something is.
fn place(occurrence: &Occurrence) -> Map<String, Value> {
    let mut out = Map::new();
    out.insert("path".to_string(), json!(occurrence.location));
    if let Some(line) = occurrence.line {
        out.insert("line".to_string(), json!(line));
    }
    if let Some(layers) = occurrence.taken_away() {
        out.insert("inImage".to_string(), json!(layers));
    }
    out
}

/// An object as a line, with the members of a second one behind it.
fn line(out: &mut String, record: Value, more: Map<String, Value>) {
    if let Value::Object(mut record) = record {
        record.extend(more);
        let record = Value::Object(record);
        #[cfg(test)]
        super::names::check_fields("lines", &record);
        out.push_str(&super::escaped(record.to_string()));
        out.push('\n');
    }
}

/// A policy that the result was judged by, with what it says of itself.
fn policy(judged_by: &JudgedBy) -> Value {
    let mut record = Map::new();
    record.insert("id".to_string(), json!(judged_by.id));
    record.insert("title".to_string(), json!(judged_by.title));
    record.insert("source".to_string(), json!(judged_by.source));
    if let Some(note) = &judged_by.note {
        record.insert("note".to_string(), json!(note));
    }
    Value::Object(record)
}

/// One line for each thing that was not read, or only in part.
fn not_read(out: &mut String, inv: &Inventory) {
    let mut say = |path: &str, number: Option<u64>, why: &str| {
        let mut record = Map::new();
        if let Some(number) = number {
            record.insert("line".to_string(), json!(number));
        }
        record.insert("reason".to_string(), json!(why));
        line(out, json!({ "record": "not-read", "path": path }), record);
    };
    for file in &inv.scan.unreadable {
        say(&file.path, None, &file.reason);
    }
    for path in &inv.scan.partly_read_files {
        say(path, None, "read only in part");
    }
    for file in &inv.scan.not_understood_files {
        say(&file.path, file.line(), &file.says());
    }
    for (language, count) in &inv.scan.code_not_read {
        line(
            out,
            json!({
                "record": "not-read",
                "files": count,
                "reason": format!("program code in {language}, a language this tool does not read")
            }),
            Map::new(),
        );
    }
    if let Some(statement) = super::left_out_by_options(&inv.scan) {
        line(
            out,
            json!({ "record": "not-read", "reason": statement }),
            Map::new(),
        );
    }
    let named = &inv.scan.list_files;
    for (count, first, words) in super::passed_over(&inv.scan) {
        // Every file by its path, unless there are more than are kept.
        if first.is_some() && count == named.len() as u64 {
            for path in named {
                line(
                    out,
                    json!({ "record": "not-read", "path": path, "reason": words }),
                    Map::new(),
                );
            }
        } else {
            line(
                out,
                json!({ "record": "not-read", "files": count, "reason": words }),
                Map::new(),
            );
        }
    }
}

/// The inventory as JSON Lines.
#[must_use]
pub fn report(inv: &Inventory, timestamp: &str) -> String {
    let mut out = String::new();
    let scan = &inv.scan;
    let first = json!({
        "record": "scan",
        "formatVersion": 1,
        "tool": env!("CARGO_PKG_NAME"),
        "version": env!("CARGO_PKG_VERSION"),
        "time": timestamp,
        "scanned": scan.roots,
        "filesExamined": scan.files_examined,
        "assets": inv.len(),
        "findings": inv.findings.len(),
        // Whether something was left out, and what. No finding is not proof
        // that no cryptography is present.
        "incomplete": scan.is_incomplete(),
        "filesNotRead": scan.unreadable_total,
        "filesPartlyRead": scan.partly_read,
        "filesNotUnderstood": scan.not_understood,
        "limitsReached": scan.limits_hit,
        "archivesNotOpened": scan.not_opened,
        "programsNotRead": scan.programs_not_read,
    });
    let mut about = Map::new();
    if let Some(left) = super::suites_left_whole(scan) {
        about.insert("cipherSuitesNotTakenApart".to_string(), json!(left));
    }
    for (word, name) in [
        ("About", "about"),
        ("Operating system", "operatingSystems"),
        ("Repository", "repositories"),
    ] {
        let lines: Vec<String> = crate::about::lines(scan)
            .into_iter()
            .filter(|(is, _)| *is == word)
            .map(|(_, line)| line)
            .collect();
        if !lines.is_empty() {
            about.insert(name.to_string(), json!(lines));
        }
    }
    if !scan.judged_by.is_empty() {
        let policies: Vec<Value> = scan.judged_by.iter().map(policy).collect();
        about.insert("policies".to_string(), json!(policies));
    }
    line(&mut out, first, about);

    let mut by_asset: BTreeMap<&str, Vec<&Finding>> = BTreeMap::new();
    for finding in &inv.findings {
        by_asset.entry(&finding.asset).or_default().push(finding);
    }
    for asset in inv.assets() {
        let findings = by_asset
            .get(asset.bom_ref.as_str())
            .map_or(&[][..], Vec::as_slice);
        let mut more = Map::new();
        if let Some(severity) = findings.iter().map(|f| f.severity).max() {
            more.insert("severity".to_string(), json!(severity.as_str()));
            let rules: Vec<&str> = findings.iter().map(|f| f.rule).collect();
            more.insert("rules".to_string(), json!(rules));
        }
        let places: Vec<Value> = asset
            .occurrences
            .iter()
            .take(MOST_PLACES)
            .map(|o| Value::Object(place(o)))
            .collect();
        more.insert("places".to_string(), json!(asset.occurrence_total));
        more.insert("at".to_string(), json!(places));
        let seen: Vec<&str> = crate::seen::kinds(asset).iter().map(|k| k.id()).collect();
        if !seen.is_empty() {
            more.insert("seenIn".to_string(), json!(seen));
        }
        if let Some(state) = super::state::word(asset) {
            more.insert("state".to_string(), json!(state));
        }
        let record = json!({
            "record": "asset",
            "id": asset.bom_ref,
            "kind": asset_kind(asset),
            "name": asset.name,
            "basis": asset.basis.as_str(),
            "evidence": crate::plan::evidence(asset),
        });
        line(&mut out, record, more);
    }
    for finding in &inv.findings {
        let mut more = finding.location.as_ref().map(place).unwrap_or_default();
        // The others stand with the asset.
        let places = super::places::of(inv, finding);
        if places.all > 1 {
            more.insert("places".to_string(), json!(places.all));
        }
        if let Some(state) = inv.get(&finding.asset).and_then(super::state::word) {
            more.insert("state".to_string(), json!(state));
        }
        if let Some(cwe) = finding.cwe {
            more.insert("cwe".to_string(), json!(cwe));
        }
        if let Some(deadline) = &finding.deadline {
            for (name, year) in [
                ("deprecatedAfter", deadline.deprecated_after),
                ("disallowedAfter", deadline.disallowed_after),
            ] {
                if let Some(year) = year {
                    more.insert(name.to_string(), json!(year));
                }
            }
        }
        let record = json!({
            "record": "finding",
            "severity": finding.severity.as_str(),
            "category": finding.category.as_str(),
            "rule": finding.rule,
            "asset": finding.asset,
            "name": finding.asset_name,
            "message": finding.message,
            "advice": finding.advice,
            "source": finding.source,
        });
        line(&mut out, record, more);
    }
    not_read(&mut out, inv);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AlgorithmSpec, Basis, Family, Found, Unread};
    use crate::readers::keys::{self, KeyProtection};

    #[test]
    fn each_thing_has_a_line_of_its_own() {
        let mut found = Found::new();
        let facts = keys::bare_facts(AlgorithmSpec::new(Family::Rsa).bits(1024), Basis::Read);
        for name in ["keys/a\nb \"c\".key", "keys/other.key"] {
            keys::emit_private_key(
                &mut found,
                &facts,
                "PKCS#8",
                KeyProtection::Clear,
                name.as_bytes(),
                &Occurrence::at(name).line(3),
            );
        }
        // The scan notes what a later layer of an image did behind the rest.
        for key in &mut found.assets {
            for place in &mut key.occurrences {
                let kept = place.context.take().unwrap_or_default();
                place.context = Some(format!("{kept}, replaced by layer 2 of image 1"));
            }
        }
        let mut inv = Inventory::new(100);
        inv.absorb(found);
        inv.scan.roots.push("project".to_string());
        inv.scan.not_opened.insert("7z".to_string(), 2);
        inv.scan.add_not_understood(
            "conf/app.yml",
            Unread::Names {
                line: 7,
                what: "a cipher suite",
            },
            10,
        );
        inv.scan.add_partly_read("save.tar", 10);
        inv.scan.code_not_read.insert("Verilog".to_string(), 4);
        inv.finish();
        crate::assess::assess(&mut inv);

        let text = report(&inv, "2026-01-01T00:00:00Z");
        assert!(text.ends_with('\n'));
        // Every line is an object, whatever stands in the name of a file.
        let lines: Vec<Value> = text
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let of = |record: &str| -> Vec<&Value> {
            lines.iter().filter(|l| l["record"] == record).collect()
        };
        assert_eq!(lines[0]["record"], "scan");
        assert_eq!(lines[0]["incomplete"], true);
        assert_eq!(lines[0]["archivesNotOpened"]["7z"], 2);
        assert_eq!(lines[0]["assets"], of("asset").len());
        assert_eq!(lines[0]["findings"], of("finding").len());
        assert!(of("asset").iter().any(|a| a["kind"] == "algorithm"));
        let finding = of("finding")
            .into_iter()
            .find(|f| f["rule"] == "weak/key-size" && f["path"] == "keys/a\nb \"c\".key")
            .unwrap();
        assert_eq!(finding["line"], 3);
        assert_eq!(finding["severity"], "high");
        assert_eq!(finding["inImage"], "replaced by layer 2 of image 1");
        assert!(finding["cwe"].is_number());
        let asset = of("asset")
            .into_iter()
            .find(|a| a["id"] == finding["asset"])
            .unwrap();
        assert_eq!(asset["severity"], "high");
        assert_eq!(asset["evidence"], "present");
        assert_eq!(asset["at"][0]["path"], finding["path"]);
        let not_read = of("not-read");
        assert_eq!(not_read.len(), 3);
        assert_eq!(not_read[1]["line"], 7);
        assert_eq!(not_read[2]["files"], 4);
    }
}
