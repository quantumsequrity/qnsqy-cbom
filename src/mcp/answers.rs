//! What the answers are made of.
//!
//! An answer holds two kinds of text. The words of this tool stand in its
//! members as they are. Text that was taken from files stands only in members
//! named [`MARKED`], cleaned and cut: the name of a file or of a key can hold
//! a sentence that was written for the assistant.

use super::text::clean;
use crate::assess::rules;
use crate::model::{Asset, Finding, Inventory, ScanFacts, Severity};
use crate::output::tables::asset_kind;
use crate::output::text::{counts, quantum_counts};
use crate::plan::{evidence, Coverage};
use crate::readers::unread::lists_statement;
use crate::readers::{code, program};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

/// The name of the members that hold text from files.
pub(super) const MARKED: &str = "untrusted_data_from_files";

/// The longest name that is given, in bytes.
pub(super) const NAME: usize = 200;
/// The longest sentence about a file, and the longest place, in bytes.
pub(super) const SENTENCE: usize = 400;
/// The most places given for one asset.
const PLACES: usize = 5;

/// What stands beside every result.
pub(super) const STATEMENT: &str = "This tool finds what it recognises. No findings is no proof \
     that no cryptography is present, and no result of this tool is a certification.";
/// What stands beside a result that was read from a CBOM.
pub(super) const FROM_CBOM: &str = "The assets are those that the CBOM lists. This tool did not \
     read the files they were found in.";

/// Why a tool gives no result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Refusal {
    /// In the words of this tool
    pub says: String,
    /// More, which may hold text from a file
    pub detail: Option<String>,
}

impl Refusal {
    pub(super) fn new(says: impl Into<String>) -> Self {
        Self {
            says: says.into(),
            detail: None,
        }
    }

    pub(super) fn with(says: impl Into<String>, detail: &impl ToString) -> Self {
        Self {
            says: says.into(),
            detail: Some(detail.to_string()),
        }
    }

    pub(super) fn answer(&self) -> Map<String, Value> {
        let mut out = Map::new();
        put(&mut out, "error", &self.says);
        if let Some(detail) = &self.detail {
            put(
                &mut out,
                MARKED,
                json!({ "detail": clean(detail, SENTENCE) }),
            );
        }
        out
    }
}

pub(super) fn put(out: &mut Map<String, Value>, name: &str, value: impl serde::Serialize) {
    out.insert(name.to_string(), json!(value));
}

/// One part of a list, and where the next one starts.
pub(super) struct Page {
    pub offset: usize,
    pub limit: usize,
}

impl Page {
    /// The entries of the page, and the start of the next page if there is
    /// one.
    pub(super) fn of<T>(
        &self,
        list: impl ExactSizeIterator<Item = T>,
        show: impl FnMut(T) -> Value,
    ) -> (Vec<Value>, Option<usize>) {
        let end = self.offset.saturating_add(self.limit);
        let next = (end < list.len()).then_some(end);
        let shown = list.skip(self.offset).take(self.limit).map(show).collect();
        (shown, next)
    }
}

/// The findings, those of the highest severity first, and among them in the
/// order of work of the reports.
pub(super) fn in_order(findings: &[Finding], least: Severity) -> Vec<&Finding> {
    let mut list: Vec<&Finding> = findings.iter().filter(|f| f.severity >= least).collect();
    list.sort_by(|a, b| {
        let key = |f: &Finding| (std::cmp::Reverse(f.severity), f.category);
        key(a).cmp(&key(b))
    });
    list
}

pub(super) fn finding(f: &Finding) -> Value {
    let mut out = Map::new();
    put(&mut out, "rule", f.rule);
    put(&mut out, "title", rules::title(f.rule));
    put(&mut out, "severity", f.severity.as_str());
    put(&mut out, "category", f.category.as_str());
    put(&mut out, "advice", &f.advice);
    if !f.source.is_empty() {
        put(&mut out, "source", f.source);
    }
    if let Some(cwe) = f.cwe {
        put(&mut out, "cwe", cwe);
    }
    if let Some(deadline) = f.deadline {
        if let Some(year) = deadline.deprecated_after {
            put(&mut out, "deprecated_after", year);
        }
        if let Some(year) = deadline.disallowed_after {
            put(&mut out, "disallowed_after", year);
        }
    }
    let place = f.location.as_ref().map(|location| location.place());
    put(
        &mut out,
        MARKED,
        json!({
            "asset": clean(&f.asset_name, NAME),
            "message": clean(&f.message, SENTENCE),
            "place": clean(&place.unwrap_or_default(), SENTENCE)
        }),
    );
    Value::Object(out)
}

pub(super) fn asset(asset: &Asset) -> Value {
    let places: Vec<String> = asset
        .occurrences
        .iter()
        .take(PLACES)
        .map(|place| clean(&place.place(), SENTENCE))
        .collect();
    json!({
        "kind": asset_kind(asset),
        "evidence": evidence(asset),
        "places": asset.occurrence_total,
        MARKED: { "name": clean(&asset.name, NAME), "first_places": places }
    })
}

/// How many findings there are of each severity.
pub(super) fn by_severity(severities: impl Iterator<Item = Severity>) -> Value {
    let mut count: BTreeMap<Severity, usize> = BTreeMap::new();
    for severity in severities {
        *count.entry(severity).or_insert(0) += 1;
    }
    let of = |severity| count.get(&severity).copied().unwrap_or(0);
    json!({
        "total": count.values().sum::<usize>(),
        "critical": of(Severity::Critical),
        "high": of(Severity::High),
        "medium": of(Severity::Medium),
        "low": of(Severity::Low),
        "info": of(Severity::Info)
    })
}

/// How many assets there are of each kind, counted as the reports count them.
pub(super) fn asset_counts(inventory: &Inventory) -> Value {
    let c = counts(inventory);
    let quantum: Map<String, Value> = quantum_counts(inventory)
        .into_iter()
        .map(|(standing, count)| (standing.as_str().to_string(), json!(count)))
        .collect();
    json!({
        "listed": inventory.len(),
        "algorithms": c.algorithms,
        "certificates": c.certificates,
        "private_and_secret_keys": c.private_keys,
        "public_keys": c.public_keys,
        "encrypted_data": c.encrypted,
        "signatures": c.signatures,
        "protocol_settings": c.protocols,
        "libraries": c.libraries,
        "offered_by_a_device_or_kernel": c.offered,
        "other": c.other,
        "algorithms_by_quantum_standing": quantum
    })
}

/// A number and what it counts, as words.
fn some(count: u64, one: &str, many: &str) -> Option<String> {
    match count {
        0 => None,
        1 => Some(format!("1 {one}")),
        n => Some(format!("{n} {many}")),
    }
}

/// Whether a scan read everything it met. A report calls a scan complete that
/// met program code it does not read, links or devices, and names them beside
/// it: one word for all of it has to be the strict one.
fn read_everything(s: &ScanFacts) -> bool {
    !s.is_incomplete()
        && s.code_not_read.is_empty()
        && s.programs_not_read.is_empty()
        && s.links_skipped == 0
        && s.special_skipped == 0
}

/// What a scan did not read, in numbers and in words.
pub(super) fn not_read(s: &ScanFacts) -> Value {
    let mut says: Vec<String> = [
        some(
            s.unreadable_total,
            "path could not be read",
            "paths could not be read",
        ),
        some(
            s.partly_read,
            "file was read only in part",
            "files were read only in part",
        ),
        s.not_understood_words(),
        code::not_read(&s.code_not_read),
        some(
            s.not_opened.values().sum(),
            "archive is of a kind that this tool does not open: what is inside was not examined",
            "archives are of kinds that this tool does not open: what is inside was not examined",
        ),
        some(
            s.ignored,
            "path was left out by ignore patterns",
            "paths were left out by ignore patterns",
        ),
        some(
            s.other_filesystems_skipped,
            "folder on another file system was left out",
            "folders on other file systems were left out",
        ),
        some(
            s.links_skipped,
            "symbolic link was not followed",
            "links were not followed",
        ),
        some(
            s.special_skipped,
            "device, pipe or socket was not opened",
            "devices, pipes or sockets were not opened",
        ),
        some(
            s.internal_errors,
            "file hit an internal error of this tool",
            "files hit an internal error of this tool",
        ),
    ]
    .into_iter()
    .flatten()
    .collect();
    for limit in &s.limits_hit {
        use crate::limits::hit;
        says.push(match limit.as_str() {
            hit::TIME => {
                "The time for this scan was over before everything was read. What comes later in \
                 the folder was not examined"
                    .to_string()
            }
            hit::STOPPED => "The scan was stopped before everything was read".to_string(),
            other => format!("Limit reached: {other}"),
        });
    }
    says.extend(program::statement(s));
    if s.code_files > 0 {
        says.push(code::statement(s.code_files));
    }
    // Their paths are among the marked texts of `paths_not_read`.
    says.extend(lists_statement(s.lists, &[]));
    if s.package_files > 0 {
        says.push(crate::readers::packages::statement(s.package_files));
    }
    json!({
        "everything_was_read": read_everything(s),
        "says": says,
        "could_not_be_read": s.unreadable_total,
        "read_only_in_part": s.partly_read,
        "files_not_understood": s.not_understood,
        "program_code_not_read": s.code_not_read,
        "programs_not_taken_apart": s.programs_not_read,
        "archives_not_opened": s.not_opened,
        "left_out_by_ignore_patterns": s.ignored,
        "folders_on_other_file_systems": s.other_filesystems_skipped,
        "links_not_followed": s.links_skipped,
        "special_files_not_opened": s.special_skipped,
        "binary_files_not_searched": s.binary_not_searched,
        "lists_not_counted": s.lists,
        "internal_errors": s.internal_errors,
        "limits_reached": s.limits_hit
    })
}

/// The paths that a scan names among those that it did not read whole.
pub(super) fn paths_not_read(s: &ScanFacts) -> Vec<Value> {
    let entry = |why: &str, place: &str, detail: &str| {
        let mut marked = Map::new();
        put(&mut marked, "place", clean(place, SENTENCE));
        if !detail.is_empty() {
            put(&mut marked, "detail", clean(detail, SENTENCE));
        }
        json!({ "why": why, MARKED: marked })
    };
    let unreadable = s
        .unreadable
        .iter()
        .map(|u| entry("could not be read", &u.path, &u.reason));
    let partly = s
        .partly_read_files
        .iter()
        .map(|path| entry("read only in part", path, ""));
    let settings = s
        .not_understood_files
        .iter()
        .map(|file| entry("not understood", &file.place(), &file.says()));
    let lists = s
        .list_files
        .iter()
        .map(|path| entry("is itself a list, which is not counted", path, ""));
    unreadable
        .chain(partly)
        .chain(settings)
        .chain(lists)
        .collect()
}

/// What the scan behind a CBOM covered, as far as the CBOM says it.
pub(super) fn coverage(coverage: Option<&Coverage>) -> Value {
    let Some(c) = coverage else {
        return json!({
            "stated": false,
            "says": "The CBOM does not say how much was looked at. What it leaves out is not \
                     known here."
        });
    };
    json!({
        "stated": true,
        "says": if c.has_gaps() {
            "The CBOM says that the scan behind it left something out: the numbers say what."
        } else {
            "The CBOM names nothing that the scan behind it left out. That is no proof that \
             nothing was."
        },
        "files_examined": c.examined,
        "files_with_assets": c.with_assets,
        "could_not_be_read": c.unreadable,
        "read_only_in_part": c.partly_read,
        "files_not_understood": c.not_understood,
        "program_code_not_read": c.code_not_read,
        "programs_not_taken_apart": c.programs_not_taken_apart,
        "special_files_not_opened": c.special,
        "archives_not_opened": c.not_opened,
        "left_out_by_ignore_patterns": c.ignored,
        MARKED: {
            "limits_reached": c.limits.iter().take(20).map(|l| clean(l, NAME)).collect::<Vec<_>>()
        }
    })
}
