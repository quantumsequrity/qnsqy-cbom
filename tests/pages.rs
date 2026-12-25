//! What the pages say about the program, held against the program itself.
//!
//! The names of properties and fields are compared in `src/output/names.rs`.
//! The commands that the pages show are run by `scripts/check-pages.py`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use serde_json::Value;
use std::collections::BTreeSet;
use std::path::Path;
use std::process::{Command, Output};

const SERVER: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/docs/samples/server");

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_qnsqy-cbom"))
        .args(args)
        .output()
        .unwrap()
}

fn written(args: &[&str]) -> String {
    let output = run(args);
    let errors = String::from_utf8_lossy(&output.stderr).into_owned();
    assert_eq!(output.status.code(), Some(0), "{args:?}: {errors}");
    String::from_utf8(output.stdout).unwrap()
}

/// A document meets the schema of ours that is given out for it.
fn meets(schema: &str, document: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("schemas/own")
        .join(format!("{schema}.schema.json"));
    let schema: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let document: Value = serde_json::from_str(document).unwrap();
    let validator = jsonschema::validator_for(&schema).unwrap();
    let errors: Vec<String> = validator
        .iter_errors(&document)
        .map(|error| error.to_string())
        .collect();
    assert!(errors.is_empty(), "{errors:#?}");
    document
}

#[test]
fn the_page_of_features_names_every_kind_of_file() {
    let rules = meets("rules", &written(&["rules", "--format", "json"]));
    let of_program: BTreeSet<&str> = rules["readers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|reader| reader["id"].as_str().unwrap())
        .collect();
    let page = include_str!("../docs/FEATURES.md");
    let (_, section) = page.split_once("\n## What it reads\n").unwrap();
    let section = section.split("\n## ").next().unwrap();
    let mut of_page = BTreeSet::new();
    for row in section.lines().filter_map(|line| line.strip_prefix("| `")) {
        let name = row.split('`').next().unwrap();
        assert!(of_page.insert(name), "{name} stands there twice");
    }
    assert_eq!(of_page, of_program);
}

#[test]
fn each_json_of_our_own_meets_its_schema() {
    meets("doctor", &written(&["doctor", "--format", "json"]));
    let lines = written(&["scan", SERVER, "--quiet", "--format", "jsonl"]);
    let records: Vec<Value> = lines.lines().map(|line| meets("lines", line)).collect();
    assert_eq!(records[0]["record"], "scan");
    assert_eq!(records[0]["formatVersion"], 1);
    assert!(records.iter().any(|record| record["record"] == "asset"));
    assert!(records.iter().any(|record| record["record"] == "finding"));

    let folder = tempfile::tempdir().unwrap();
    let cbom = folder.path().join("a.cbom.json");
    let cbom = cbom.to_str().unwrap();
    written(&["scan", SERVER, "--quiet", "--output", cbom]);
    let plan = meets("plan", &written(&["plan", cbom, "--format", "json"]));
    assert!(!plan["steps"].as_array().unwrap().is_empty());
    let same = meets("diff", &written(&["diff", cbom, cbom, "--format", "json"]));
    assert_eq!(same["findings"]["new"], serde_json::json!([]));
}

#[test]
fn a_form_that_a_command_does_not_have_is_wrong_usage() {
    for command in [
        &["rules"][..],
        &["doctor"],
        &["diff", "a", "b"],
        &["plan", "a"],
    ] {
        let mut args = command.to_vec();
        args.extend(["--format", "yaml"]);
        assert_eq!(run(&args).status.code(), Some(2), "{args:?}");
    }
}
