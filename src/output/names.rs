//! The names of the properties, held against the page that describes them.
//!
//! Other programs are written by `docs/OUTPUT.md`. So every property that a
//! test of this tool makes is looked up there, and so is every name that
//! stands in the code. A name that the page leaves out makes a test fail,
//! and so does a name on the page that the code does not write. The same
//! holds for the fields of our own JSON, by way of their schemas.

use jsonschema::Validator;
use regex::Regex;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::Path;
use std::sync::OnceLock;

const PAGE: &str = include_str!("../../docs/OUTPUT.md");

/// The words in capitals of the page, and what may stand in their place.
const WORDS: &[(&str, &str)] = &[
    ("NAME", ".*"),
    ("KIND", ".*"),
    ("LANGUAGE", ".*"),
    ("ROLE", ".*"),
    ("PART", "(?<part>.*)"),
    ("SETTING", "[A-Z][A-Za-z0-9]*"),
    ("LIMIT", "[a-z0-9]+(?:-[a-z0-9]+)+"),
    ("N", "[0-9]+"),
];

/// Names of files, of settings and of functions, and values, that look like
/// the name of a property. One that ends in a dot stands for all that begin
/// so.
const OTHERS: &[&str] = &[
    "ats",
    // A setting of rsyslog.
    "compatibility.defaults.secure",
    "configured",
    "cpe",
    "document.",
    "gnutls.config",
    "ipsec.conf",
    "iterated-salted",
    "java.exe",
    "java.security",
    "java.security.",
    "jdk.tls.namedgroups",
    // Settings of Spring Boot.
    "management.server.ssl",
    "server.ssl",
    "nss.config",
    "openssl.cnf",
    "openssl.conf",
    "pkcs11.txt",
    "postgresql.auto.conf",
    "postgresql.conf",
    "pre-shared",
    "server.key",
    "server.properties",
    "server.ssl.",
    "server.xml",
    "simple",
    "smb.conf",
    "snmp.conf",
    "ssh.com",
    "system.web",
    "tls.Config",
    "tls.Config{",
    "tls.conf",
    // Settings of rsyslog.
    "config.enabled",
    "tls.priorityString",
    "tls.tlscfgcmd",
    // Settings of Kibana, the Elastic Beats and Elasticsearch.
    "server.host",
    "ssl.enabled",
    "ssl.openssl.ssl-conf-cmd",
    "xpack.security.",
    // Files that package tools write.
    "package.json",
    "package.resolved",
    // An entry of an archive that a test makes.
    "part.gz",
];

/// The names in the first column of the tables whose first line begins so.
fn column(heading: &str) -> BTreeSet<&'static str> {
    column_of(PAGE, heading)
}

fn column_of<'t>(text: &'t str, heading: &str) -> BTreeSet<&'t str> {
    let mut names = BTreeSet::new();
    let mut inside = false;
    for line in text.lines() {
        let Some(row) = line.strip_prefix('|') else {
            inside = false;
            continue;
        };
        let row = row.trim_start();
        if row.starts_with(heading) {
            inside = true;
        } else if inside {
            let first = row.split(" | ").next().unwrap_or_default();
            names.extend(first.split('`').skip(1).step_by(2));
        }
    }
    names
}

/// The names of the page: those that stand there as they are, and those with
/// a word in capitals, as patterns.
fn page() -> &'static (HashSet<&'static str>, Vec<Regex>) {
    static NAMES: OnceLock<(HashSet<&'static str>, Vec<Regex>)> = OnceLock::new();
    NAMES.get_or_init(|| {
        let (mut exact, mut patterns) = (HashSet::new(), Vec::new());
        for name in column("Property | What") {
            if name.split('.').any(is_word) {
                let parts: Vec<String> = name.split('.').map(part).collect();
                patterns.push(Regex::new(&format!("(?s)^{}$", parts.join(r"\."))).unwrap());
            } else {
                exact.insert(name);
            }
        }
        (exact, patterns)
    })
}

/// Whether a part of a name on the page stands for something else.
fn is_word(part: &str) -> bool {
    part.ends_with("BITS") || WORDS.iter().any(|(word, _)| *word == part)
}

/// A part of a name between two dots, as a pattern.
fn part(text: &str) -> String {
    if let Some((_, pattern)) = WORDS.iter().find(|(word, _)| *word == text) {
        return (*pattern).to_string();
    }
    match text.strip_suffix("BITS") {
        Some(before) => format!("{}[0-9]+", regex::escape(before)),
        None => regex::escape(text),
    }
}

/// Whether the page names this property.
fn is_named(name: &str) -> bool {
    let (exact, patterns) = page();
    exact.contains(name)
        || patterns.iter().any(|pattern| {
            pattern.captures(name).is_some_and(|found| {
                found
                    .name("part")
                    .is_none_or(|part| is_named(&format!("protection.{}", part.as_str())))
            })
        })
}

/// A property that a test makes is one that the page names. The CPE name of
/// an operating system is kept like one, and has a field of its own in the
/// document. What is known of a document that was read is an option of the
/// scan, and `assess` gives it out under names of its own (`assessed.`).
/// The mark of the system in an image goes through the scan and ends there.
/// Four names come from a test on a document that pretends to be ours
/// (`src/output/spdx3.rs`): the program writes none of them as a property
/// of an asset.
pub fn check(name: &str) {
    assert!(
        is_named(name)
            || ["cpe", "scan.option.source", crate::about::system::ROOT].contains(&name)
            || [
                "bom-ref",
                "cryptoProperties",
                "component.evidence",
                "component.evidenceDetail",
            ]
            .contains(&name)
            || name.starts_with("scan.option.document."),
        "docs/OUTPUT.md does not name the property {name:?}"
    );
}

/// A schema of our own, from `schemas/own`.
fn schema(name: &str) -> Value {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("schemas/own/{name}.schema.json"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// Forbid every field that an object of a schema does not name.
fn close(schema: &mut Value) {
    match schema {
        Value::Object(members) => {
            if members.contains_key("properties") {
                members.insert("additionalProperties".to_string(), json!(false));
            }
            members.values_mut().for_each(close);
        }
        Value::Array(items) => items.iter_mut().for_each(close),
        _ => {}
    }
}

/// The schemas of our own, each closed. A result can have thousands of
/// lines, so they are made once.
fn closed(name: &str) -> &'static Validator {
    static ALL: OnceLock<BTreeMap<&'static str, Validator>> = OnceLock::new();
    let all = ALL.get_or_init(|| {
        ["diff", "doctor", "lines", "plan", "rules"]
            .into_iter()
            .map(|name| {
                let mut schema = schema(name);
                close(&mut schema);
                (name, jsonschema::validator_for(&schema).unwrap())
            })
            .collect()
    });
    &all[name]
}

/// A document of our own meets its schema and has no field besides. The
/// schema as it is given out allows more fields, so that a program that
/// checks with it goes on working with the next version of this tool.
pub fn check_fields(name: &str, document: &Value) {
    let errors: Vec<String> = closed(name)
        .iter_errors(document)
        .map(|error| error.to_string())
        .collect();
    assert!(
        errors.is_empty(),
        "schemas/own/{name}.schema.json does not describe this: {errors:#?}"
    );
}

/// The names of the fields in an object of a schema, those of an object
/// inside it, or in a list of it, behind a dot.
fn fields(object: &Value, before: &str, out: &mut BTreeSet<String>) {
    for (name, about) in object["properties"].as_object().into_iter().flatten() {
        assert!(about["description"].is_string(), "{before}{name}");
        out.insert(format!("{before}{name}"));
        for inside in [about, &about["items"]] {
            fields(inside, &format!("{before}{name}."), out);
        }
    }
}

#[test]
fn the_page_and_the_schemas_name_the_same_fields() {
    for (name, heading) in [
        ("lines", "## JSON Lines"),
        ("plan", "## The JSON of `plan`"),
        ("diff", "## The JSON of `diff`"),
        ("rules", "## The JSON of `rules`"),
        ("doctor", "## The JSON of `doctor`"),
    ] {
        let schema = schema(name);
        let mut of_schema = BTreeSet::new();
        fields(&schema, "", &mut of_schema);
        for object in schema["definitions"].as_object().into_iter().flatten() {
            fields(object.1, "", &mut of_schema);
        }
        let (_, behind) = PAGE.split_once(&format!("\n{heading}\n")).unwrap();
        let section = behind.split("\n## ").next().unwrap();
        let of_page: BTreeSet<String> = column_of(section, "Field | Type")
            .into_iter()
            .map(str::to_string)
            .collect();
        assert!(!of_page.is_empty(), "{heading}");
        assert_eq!(of_page, of_schema, "{heading}");
    }
}

/// The code of a source file, without its tests and its comments.
fn code(text: &str) -> String {
    let tests = Regex::new(r"#\[cfg\(test\)\]\s*(?:pub(?:\([a-z]+\))? )?mod \w+ \{").unwrap();
    let end = tests.find(text).map_or(text.len(), |found| found.start());
    text[..end]
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The source files with code of the program, by their path below `src`.
fn sources(folder: &Path, below: &str, out: &mut BTreeMap<String, String>) {
    for entry in std::fs::read_dir(folder).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().into_string().unwrap();
        let path = format!("{below}{name}");
        if entry.file_type().unwrap().is_dir() {
            if name != "tests" {
                sources(&entry.path(), &format!("{path}/"), out);
            }
        } else if name.ends_with(".rs")
            && !name.ends_with("tests.rs")
            && !["names.rs", "robustness.rs", "worktime.rs"].contains(&name.as_str())
        {
            out.insert(path, code(&std::fs::read_to_string(entry.path()).unwrap()));
        }
    }
}

/// Whether the page has a name of the code, where a part in braces stands
/// for something that is only known at run time.
fn is_on_the_page(name: &str) -> bool {
    let holes = Regex::new(r"\{[a-z_]*\}").unwrap();
    let mut forms = vec![name.to_string()];
    for _ in holes.find_iter(name) {
        forms = forms
            .iter()
            .flat_map(|form| {
                ["1", "AES", "a-limit", "note", "deep", "commit", "phase"]
                    .map(|filler| holes.replace(form, filler).into_owned())
            })
            .collect();
    }
    forms.iter().any(|form| {
        // Some names get their first word where they are written.
        ["", "protection.", "scan.option."]
            .iter()
            .any(|before| is_named(&format!("{before}{form}")))
    })
}

#[test]
fn the_page_names_every_property_that_stands_in_the_code() {
    let mut files = BTreeMap::new();
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    sources(&root, "", &mut files);
    assert!(files.len() > 100, "{}", files.len());
    // A name in a place that writes a property, behind a line number or not.
    let written = Regex::new(concat!(
        r"(?:\.with|\bproperty|\.unknown|\.note|\.fact",
        r"|(?:notes|properties)\s*\.(?:push\(|insert))",
        r#"\(\s*(?:[a-z_]+,\s*)?(?:&?format!\(\s*)?"([a-z][^"\\\s]*)""#,
    ))
    .unwrap();
    // A name with a dot that has a constant of its own.
    let constant =
        Regex::new(r#"\bconst [A-Z0-9_]+: &str =\s*"([a-z][A-Za-z0-9-]*(?:\.[A-Za-z0-9_-]+)+)""#)
            .unwrap();
    // A name with a dot, whatever is done with it.
    let literal = Regex::new(r#""((?:[a-z][A-Za-z0-9-]*)(?:\.[A-Za-z0-9_{}-]+)+)""#).unwrap();
    let first = |name: &str| name.split('.').next().unwrap_or_default().to_string();
    let namespaces: BTreeSet<String> = column("Property | What")
        .iter()
        .filter(|name| name.contains('.'))
        .map(|name| first(name))
        .collect();
    let of_sarif = column("Property in SARIF");
    let mut missing = BTreeSet::new();
    let mut seen = 0;
    for (path, text) in &files {
        // The tables of names of algorithms write no property.
        if path.starts_with("knowledge/") {
            continue;
        }
        let others = |name: &str| {
            OTHERS
                .iter()
                .any(|other| name == *other || (other.ends_with('.') && name.starts_with(other)))
        };
        for found in written.captures_iter(text) {
            let name = &found[1];
            let is_there = match (path.as_str(), name.strip_prefix("qnsqy-cbom:")) {
                (_, Some(whole)) => is_on_the_page(whole),
                ("output/sarif.rs", None) => of_sarif.contains(name),
                ("join.rs", None) if !name.starts_with("join.") => {
                    is_on_the_page(&format!("join.{name}"))
                }
                _ => is_on_the_page(name) || others(name),
            };
            seen += 1;
            if !is_there {
                missing.insert(format!("{name} ({path})"));
            }
        }
        for found in constant.captures_iter(text) {
            if !is_on_the_page(&found[1]) && !others(&found[1]) {
                missing.insert(format!("{} ({path})", &found[1]));
            }
        }
        // The readers of code name thousands of functions.
        if path.starts_with("readers/code/") {
            continue;
        }
        for found in literal.captures_iter(text) {
            let name = found[1].trim_start_matches("qnsqy-cbom:");
            if namespaces.contains(&first(name)) && !is_on_the_page(name) && !others(name) {
                missing.insert(format!("{name} ({path})"));
            }
        }
    }
    assert!(seen > 400, "{seen}");
    assert!(
        missing.is_empty(),
        "docs/OUTPUT.md does not name: {missing:#?}"
    );
}

#[test]
fn the_code_writes_every_property_that_the_page_names() {
    let mut files = BTreeMap::new();
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    sources(&root, "", &mut files);
    let text = files.into_values().collect::<Vec<_>>().join("\n");
    let left_over: Vec<&str> = column("Property | What")
        .into_iter()
        .filter(|name| {
            // Of a name with a word in capitals, what stands before it, or
            // behind it when it is the first.
            let parts: Vec<&str> = name.split('.').collect();
            let whole = parts
                .split(|part| is_word(part))
                .find(|run| !run.is_empty())
                .unwrap_or_default()
                .join(".");
            if parts.first().is_some_and(|first| is_word(first)) {
                return !text.contains(&format!(".{whole}\""));
            }
            // The first words are added where the property is written.
            let is_there = ["", "protection.", "scan.option.", "scan.source.", "join."]
                .iter()
                .filter_map(|before| whole.strip_prefix(before))
                .any(|name| is_literal(&text, name));
            !is_there
        })
        .collect();
    assert!(
        left_over.is_empty(),
        "only docs/OUTPUT.md names: {left_over:#?}"
    );
}

/// Whether a string of the code is this name, or begins with it and goes on
/// with a dot or a part that is filled in at run time.
fn is_literal(text: &str, name: &str) -> bool {
    [r#"""#, ".", "{"].iter().any(|end| {
        text.contains(&format!("\"{name}{end}")) || text.contains(&format!(":{name}{end}"))
    })
}

/// SPDX 3 has no field for what its extension holds, so the page is the only
/// place that says what these names mean.
#[test]
fn the_page_has_every_name_in_the_extension_of_spdx_3() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/output/spdx3.rs");
    let text = code(&std::fs::read_to_string(path).unwrap());
    let entry = Regex::new(r#"\bentry\(\s*"([^"]+)""#).unwrap();
    let mut written: BTreeSet<&str> = entry
        .captures_iter(&text)
        .map(|found| found.get(1).unwrap().as_str())
        .collect();
    // The properties of an asset are copied under their own names. A finding
    // is one of them, and the page explains it beside the others.
    written.insert("qnsqy-cbom:finding");
    assert_eq!(written, column("In the extension"));
}

#[test]
fn the_page_has_every_exit_code_and_every_column() {
    use crate::error::exit;
    let (_, behind) = PAGE.split_once("| Exit code | Meaning |").unwrap();
    let rows = behind
        .lines()
        .skip(2)
        .take_while(|line| line.starts_with('|'));
    let codes: Vec<u8> = rows
        .map(|row| row.split('|').nth(1).unwrap().trim().parse().unwrap())
        .collect();
    assert_eq!(
        codes,
        [
            exit::OK,
            exit::FINDINGS,
            exit::USAGE,
            exit::INCOMPLETE,
            exit::INVALID,
            exit::IO,
            exit::INTERNAL
        ]
    );
    let mut inventory = crate::model::Inventory::new(0);
    inventory.finish();
    let plan = crate::plan::build(&inventory, "x", None, None);
    for (command, csv) in [
        ("scan", super::tables::csv(&inventory)),
        ("plan", crate::plan::output::csv(&plan)),
    ] {
        let first = csv.lines().next().unwrap();
        let columns: BTreeSet<&str> = first
            .split(',')
            .map(|name| name.trim_matches('"'))
            .collect();
        assert_eq!(
            columns,
            column(&format!("Column of `{command}`")),
            "{command}"
        );
    }
}
