//! What a scan passed over on purpose is said in every format.

use super::*;
use crate::model::ScanFacts;

fn written(facts: impl FnOnce(&mut ScanFacts)) -> Vec<(&'static str, String)> {
    let mut inv = Inventory::new(100);
    inv.scan.roots.push("project".to_string());
    facts(&mut inv.scan);
    inv.finish();
    let options = RenderOptions {
        timestamp: "2026-01-01T00:00:00Z".to_string(),
        serial: None,
        reproducible: true,
        tool_sha256: None,
        findings_as_vulnerabilities: false,
    };
    Format::NAMES
        .iter()
        .map(|name| {
            let bytes = render(&inv, Format::parse(name).unwrap(), &options).unwrap();
            (*name, String::from_utf8(bytes).unwrap())
        })
        .collect()
}

#[test]
fn links_and_lists_are_said_in_every_format() {
    for (name, text) in written(|scan| {
        scan.links_skipped = 2;
        scan.lists = 1;
        scan.list_files.push("sbom/a.json".to_string());
    }) {
        assert!(
            text.contains("links") || text.contains("linksNotFollowed"),
            "{name}: {text}"
        );
        assert!(text.contains("sbom/a.json"), "{name}: {text}");
    }
    for (name, text) in written(|_| {}) {
        assert!(!text.contains("links, which are not followed"), "{name}");
        assert!(!text.contains("themselves lists"), "{name}");
    }
}

#[test]
fn what_an_option_left_out_is_said_in_every_format() {
    for (option, words) in [
        ("recursive", "the folders inside a folder (--no-recursive)"),
        ("archives", "what is inside archives (--no-archives)"),
        ("programs", "compiled programs (--no-programs)"),
        ("code", "program code (--no-code)"),
    ] {
        for value in ["false", "true"] {
            for (name, text) in written(|scan| {
                scan.options.insert(option.to_string(), value.to_string());
            }) {
                let people = format!("Left out because an option says so: {words}.");
                let programs = format!("scan.option.{option}");
                if name.starts_with("cyclonedx") || name == "spdx-3.0.1" {
                    assert!(text.contains(&programs), "{name}: {text}");
                } else {
                    assert_eq!(text.contains(&people), value == "false", "{name}: {text}");
                }
            }
        }
    }
}

#[test]
fn pipes_and_devices_that_were_not_opened_are_said_in_every_format() {
    for (name, text) in written(|scan| scan.special_skipped = 3) {
        assert!(
            text.contains("Pipes, sockets and devices that were not opened")
                || text.contains("pipes, sockets and devices, which are not opened")
                || text.contains("specialFilesSkipped"),
            "{name}: {text}"
        );
    }
    for (name, text) in written(|_| {}) {
        assert!(!text.contains("Pipes, sockets and devices"), "{name}");
    }
}

#[test]
fn binary_files_that_were_not_searched_are_said_in_every_format() {
    for (name, text) in written(|scan| scan.binary_not_searched = 7) {
        assert!(
            text.contains("inary files of a form that no reader knows")
                || text.contains("binaryNotSearched"),
            "{name}: {text}"
        );
    }
    for (name, text) in written(|_| {}) {
        assert!(!text.contains("inary files of a form"), "{name}");
    }
}

/// The document of an assessment that left this many suites whole.
fn assessed(left: Option<&str>) -> Vec<(&'static str, String)> {
    written(|scan| {
        let mut option = |name: &str, value: &str| {
            scan.options.insert(name.to_string(), value.to_string());
        };
        option(crate::ingest::SOURCE_OPTION, crate::ingest::SOURCE_DOCUMENT);
        if let Some(left) = left {
            option(crate::ingest::SUITES_LEFT_WHOLE, left);
            let limit = crate::limits::hit::CIPHER_SUITES;
            scan.limits_hit.insert(limit.to_string());
        }
    })
}

#[test]
fn cipher_suites_that_were_left_whole_are_counted_in_every_format() {
    let five = "imit reached: cipher-suites (the most different cipher suites of one document: 5 \
                more suites, groups or signature schemes were not judged by their algorithms)";
    let one = "imit reached: cipher-suites (the most different cipher suites of one document: 1 \
               more suite, group or signature scheme was not judged by its algorithms)";
    for (count, words) in [("5", five), ("1", one)] {
        for (name, text) in assessed(Some(count)) {
            let own = match name {
                "jsonl" => format!("\"cipherSuitesNotTakenApart\":{count}}}"),
                "cyclonedx" | "cyclonedx-1.6" | "spdx-3.0.1" => {
                    assert!(text.contains("cipherSuitesNotTakenApart"), "{name}");
                    format!("\"{count}\"")
                }
                _ => words.to_string(),
            };
            assert!(text.contains(&own), "{name}: {text}");
        }
    }
    for (name, text) in assessed(None) {
        assert!(!text.contains("NotTakenApart"), "{name}");
        assert!(!text.contains("cipher-suites"), "{name}");
    }
}

#[test]
fn a_limit_of_a_scan_is_said_in_every_format() {
    for (name, text) in written(|scan| {
        scan.limits_hit.insert("max-files".to_string());
    }) {
        assert!(text.contains("max-files"), "{name}: {text}");
        assert!(!text.contains("NotTakenApart"), "{name}");
    }
    let csv = written(|scan| {
        scan.limits_hit.insert("max-files".to_string());
    });
    let (_, csv) = csv.into_iter().find(|(name, _)| *name == "csv").unwrap();
    assert_eq!(
        csv.lines().nth(1).unwrap(),
        "\"not read\",\"limit reached: max-files (the most files of one scan: the rest was not \
         examined)\",\"\",\"\",\"\",\"\",\"\",\"\",\"\",\"\",\"\""
    );
}

#[test]
fn each_list_has_a_line_of_its_own_until_there_are_too_many() {
    let lines = |lists: u64, named: usize| {
        let all = written(|scan| {
            scan.lists = lists;
            scan.list_files = (0..named).map(|n| format!("{n}.json")).collect();
        });
        let text = all
            .into_iter()
            .find(|(name, _)| *name == "jsonl")
            .unwrap()
            .1;
        text.lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .filter(|line| line["record"] == "not-read")
            .collect::<Vec<_>>()
    };
    let two = lines(2, 2);
    assert_eq!(two.len(), 2);
    assert_eq!(two[1]["path"], "1.json");
    let many = lines(9, 5);
    assert_eq!(many.len(), 1);
    assert_eq!(many[0]["files"], 9);
    assert!(many[0].get("path").is_none());
}
