//! The archive of an Electron application, `app.asar`: a list of its files
//! in JSON and behind it their bytes, not packed.
//!
//! The format is the one in the README of the `asar` package: the size of
//! the list as a number of its own, the list with its length before it (each
//! written with the Pickle class of Chromium, which puts the size of its
//! content in front), then the files, whose places count from the end of the
//! list. A file marked `unpacked` lies beside the archive.

use std::collections::BTreeSet;

use serde_json::{Map, Value};

use super::closed::is_text;
use super::{label, take, Budget, Take, Visitor};
use crate::error::Result;
use crate::fsio::FileView;
use crate::limits::{hit, Limits};
use crate::parse::le_u32;

/// The longest list that is read. Those of large programs have two
/// megabytes.
const LIST: u32 = 16 << 20;

/// The sizes in front of the list, when they fit into each other: where the
/// files start, and the length of the list.
fn sizes(head: &[u8]) -> Option<(u64, u32)> {
    let number = |at: usize| head.get(at..).and_then(le_u32);
    let (outer, inner, text) = (number(4)?, number(8)?, number(12)?);
    let fit = number(0) == Some(4)
        && inner.checked_add(4) == Some(outer)
        && text.checked_add(4).is_some_and(|text| text <= inner);
    fit.then_some((u64::from(outer) + 8, text))
}

/// Whether a file begins like such an archive: sizes that fit into each
/// other, and a list with the name `files` near its start, where the program
/// `asar` writes it.
pub(super) fn is(head: &[u8]) -> bool {
    let start = head.get(16..head.len().min(64)).unwrap_or(&[]);
    sizes(head).is_some()
        && start.starts_with(b"{")
        && String::from_utf8_lossy(start).contains("\"files\"")
}

/// Whether a file is such an archive by its whole list. The names in it have
/// no order, so others may stand in front of `files`.
pub(super) fn has_list(view: &mut FileView) -> Result<bool> {
    match sizes(view.head()) {
        Some((_, length)) if length <= LIST => {
            Ok(list(view, length)?.is_some_and(|list| list.contains_key("files")))
        }
        _ => Ok(false),
    }
}

/// Whether a file is such an archive by the ending of its name only. What is
/// damaged at its start has nothing else that tells it from other bytes. An
/// empty file holds nothing, and a text is read as one.
pub(super) fn is_by_name(view: &FileView) -> bool {
    view.ext().eq_ignore_ascii_case("asar") && !view.head().is_empty() && !is_text(view.head())
}

/// The list of the files. `None` when it is cut off or no object of JSON.
fn list(view: &mut FileView, length: u32) -> Result<Option<Map<String, Value>>> {
    let text = view.read_at(16, usize::try_from(length).unwrap_or(0))?;
    Ok(serde_json::from_slice(&text).ok())
}

/// Hand every file of the archive to the visitor. Returns whether all of it
/// was read.
pub(super) fn read(
    view: &mut FileView,
    limits: &Limits,
    budget: &mut Budget,
    hits: &mut BTreeSet<String>,
    visit: &mut dyn Visitor,
) -> Result<bool> {
    let Some((base, length)) = sizes(view.head()) else {
        return Ok(false);
    };
    if length > LIST {
        hits.insert(hit::ARCHIVE_BYTES.to_string());
        return Ok(false);
    }
    let Some(list) = list(view, length)? else {
        return Ok(false);
    };
    let mut complete = true;
    // Folders that are still to be read, with their names. The list was read
    // whole, so there are no more of them than it has bytes.
    let mut folders: Vec<(String, &Map<String, Value>)> = vec![(String::new(), &list)];
    while let Some((folder, entries)) = folders.pop() {
        let Some(Value::Object(files)) = entries.get("files") else {
            complete = false;
            continue;
        };
        for (name, entry) in files {
            let name = if folder.is_empty() {
                name.clone()
            } else {
                format!("{folder}/{name}")
            };
            let Value::Object(entry) = entry else {
                complete = false;
                continue;
            };
            if entry.contains_key("files") {
                folders.push((name, entry));
                continue;
            }
            // It leads to a file of the list.
            if entry.contains_key("link") {
                visit.passed_over(true);
                continue;
            }
            // A file beside the archive is found there.
            if entry.get("unpacked") == Some(&Value::Bool(true)) {
                continue;
            }
            let size = entry.get("size").and_then(Value::as_u64);
            let at = entry
                .get("offset")
                .and_then(Value::as_str)
                .and_then(|at| at.parse::<u64>().ok())
                .and_then(|at| at.checked_add(base));
            let (Some(size), Some(at)) = (size, at) else {
                complete = false;
                continue;
            };
            let allowed = match take(size, limits, budget, hits) {
                Take::Go(most) => most,
                Take::Skip => {
                    complete = false;
                    continue;
                }
                Take::Stop => return Ok(false),
            };
            if size > allowed {
                hits.insert(hit::ARCHIVE_BYTES.to_string());
                complete = false;
                continue;
            }
            let mut content = view.read_at(at, usize::try_from(size).unwrap_or(usize::MAX))?;
            complete &= content.len() as u64 == size;
            budget.bytes = budget.bytes.saturating_sub(content.len() as u64);
            visit.file(
                &label(name.as_bytes()),
                std::mem::take(&mut *content),
                budget,
            );
        }
    }
    Ok(complete)
}

/// An archive with these files, built by code.
#[cfg(test)]
pub(crate) fn example(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut list = Map::new();
    let mut bytes = Vec::new();
    for (name, content) in files {
        let mut entry = Map::new();
        entry.insert("size".into(), content.len().into());
        entry.insert("offset".into(), bytes.len().to_string().into());
        list.insert((*name).to_string(), Value::Object(entry));
        bytes.extend_from_slice(content);
    }
    let mut lib = Map::new();
    lib.insert("files".into(), Value::Object(list));
    let mut top = Map::new();
    top.insert("lib".into(), Value::Object(lib));
    let mut whole = Map::new();
    whole.insert("files".into(), Value::Object(top));
    let text = Value::Object(whole).to_string();
    let length = u32::try_from(text.len()).unwrap();
    let padded = length.div_ceil(4) * 4;
    let mut out = Vec::new();
    for number in [4, padded + 8, padded + 4, length] {
        out.extend(number.to_le_bytes());
    }
    out.extend(text.as_bytes());
    out.resize(16 + usize::try_from(padded).unwrap(), 0);
    out.extend(bytes);
    out
}

#[cfg(test)]
mod tests {
    use super::super::testing::zip_stored;
    use super::super::{closed, detect, Kind};
    use super::example;
    use crate::fsio::FileView;
    use crate::limits::Limits;
    use crate::model::Inventory;
    use crate::scan::{scan, ScanOptions};

    const SETTINGS: &[u8] = b"server {\n  listen 443 ssl;\n  ssl_protocols TLSv1;\n}\n";

    /// An archive with this text as its list, and with the settings behind it.
    fn with_list(text: &[u8]) -> Vec<u8> {
        let length = u32::try_from(text.len()).unwrap();
        let padded = length.div_ceil(4) * 4;
        let mut out = Vec::new();
        for number in [4, padded + 8, padded + 4, length] {
            out.extend(number.to_le_bytes());
        }
        out.extend(text);
        out.resize(16 + usize::try_from(padded).unwrap(), 0);
        out.extend(SETTINGS);
        out
    }

    /// The place of the settings in an archive, as its list writes it.
    fn place() -> String {
        format!(r#"{{"size":{},"offset":"0"}}"#, SETTINGS.len())
    }

    /// An archive with one of its numbers changed.
    fn number(at: usize, to: u32) -> Vec<u8> {
        let mut file = example(&[("nginx.conf", SETTINGS)]);
        file[at..at + 4].copy_from_slice(&to.to_le_bytes());
        file
    }

    fn scanned(name: &str, file: &[u8]) -> Inventory {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(name);
        std::fs::write(&path, file).unwrap();
        scan(&[path], &ScanOptions::at(1_800_000_000)).unwrap()
    }

    /// The places with the finding on TLS 1.0, and the files read in part.
    fn answer(name: &str, file: &[u8]) -> (Vec<String>, Vec<String>) {
        let found = scanned(name, file);
        assert_eq!(found.scan.unreadable_total, 0, "{name}");
        assert!(found.scan.not_opened.is_empty(), "{name}");
        assert_eq!(
            found.scan.is_incomplete(),
            !found.scan.partly_read_files.is_empty()
        );
        let places = found
            .findings
            .iter()
            .filter(|finding| finding.rule == "weak/protocol-version")
            .filter_map(|finding| finding.location.as_ref())
            .map(|place| format!("{}:{}", place.location, place.line.unwrap_or(0)))
            .collect();
        (places, found.scan.partly_read_files)
    }

    fn whole(place: &str) -> (Vec<String>, Vec<String>) {
        (vec![format!("{place}:3")], Vec::new())
    }

    fn in_part(name: &str) -> (Vec<String>, Vec<String>) {
        (Vec::new(), vec![name.to_string()])
    }

    #[test]
    fn a_proper_archive_is_read_whatever_its_name_and_the_order_of_its_list() {
        let plain = example(&[("nginx.conf", SETTINGS)]);
        let entry = place();
        let late = with_list(
            format!(
                r#"{{"integrity":{{"algorithm":"SHA256","hash":"{}"}},"files":{{"lib":{{"files":{{"nginx.conf":{entry}}}}}}}}}"#,
                "0".repeat(64)
            )
            .as_bytes(),
        );
        let spaced = with_list(
            format!("\n {{ \"files\" : {{\"lib\":{{\"files\":{{\"nginx.conf\":{entry}}}}}}}}}\n")
                .as_bytes(),
        );
        for name in ["app.asar", "APP.ASAR", "resources.bin", "no-ending"] {
            for file in [&plain, &late, &spaced] {
                let place = format!("{name}!/lib/nginx.conf");
                assert_eq!(answer(name, file), whole(&place));
            }
        }
        // Folders in folders, one of them with the name `files`.
        let deep = with_list(
            format!(
                r#"{{"files":{{"files":{{"files":{{"a":{{"files":{{"b":{{"files":{{"nginx.conf":{entry}}}}}}}}}}}}}}}}}"#
            )
            .as_bytes(),
        );
        assert_eq!(
            answer("app.asar", &deep),
            whole("app.asar!/files/a/b/nginx.conf")
        );
        // An archive that holds nothing is whole too.
        let empty = with_list(br#"{"files":{}}"#);
        assert_eq!(answer("app.asar", &empty), (Vec::new(), Vec::new()));
    }

    #[test]
    fn a_damaged_archive_is_read_in_part() {
        let good = example(&[("nginx.conf", SETTINGS)]);
        let length = u32::from_le_bytes(good[12..16].try_into().unwrap());
        let inner = u32::from_le_bytes(good[8..12].try_into().unwrap());
        let mut bytes = good.clone();
        bytes[16..20].copy_from_slice(&[0xFF, 0xFE, 0, 0]);
        let list_end = 16 + usize::try_from(length).unwrap();
        for (what, file) in [
            ("a first number that is not 4", number(0, 5)),
            ("a list that ends somewhere else", number(4, inner + 500)),
            ("a content of another size", number(8, inner + 500)),
            ("a list longer than its content", number(12, length + 500)),
            ("the longest list there is", number(12, u32::MAX)),
            ("a list that is too short", number(12, length - 1)),
            ("no JSON", with_list(b"{bad")),
            ("JSON that is no object", with_list(b"[1]")),
            ("no files", with_list(br#"{"a":1}"#)),
            ("files that are none", with_list(br#"{"files":[]}"#)),
            ("a damaged list", bytes),
            ("only zeros", vec![0; 400]),
            ("one byte", good[..1].to_vec()),
            ("a part of the numbers", good[..10].to_vec()),
            ("no list", good[..16].to_vec()),
            ("half a list", good[..list_end / 2].to_vec()),
            ("a list without its end", good[..list_end - 1].to_vec()),
            ("no content", good[..list_end].to_vec()),
        ] {
            assert_eq!(answer("app.asar", &file), in_part("app.asar"), "{what}");
        }
        // The content is cut off behind the setting: what is there is read.
        assert_eq!(
            answer("app.asar", &good[..good.len() - 2]),
            (
                vec!["app.asar!/lib/nginx.conf:3".to_string()],
                vec!["app.asar".to_string()]
            )
        );
        // In another archive.
        let packed = zip_stored(&[("app.asar", &number(12, length + 500))]);
        assert_eq!(answer("a.zip", &packed), in_part("a.zip!/app.asar"));
        // A damaged one that ends with a ZIP file is not that ZIP file.
        let zip = zip_stored(&[("nginx.conf", SETTINGS)]);
        let mut ends = example(&[("a.zip", &zip)]);
        assert_eq!(
            answer("app.asar", &ends),
            whole("app.asar!/lib/a.zip!/nginx.conf")
        );
        ends[16] = 0;
        assert_eq!(answer("app.asar", &ends), in_part("app.asar"));
    }

    #[test]
    fn a_file_that_is_no_such_archive_stays_what_it_is() {
        let kind = |name: &str, file: &[u8]| {
            let mut view = FileView::from_bytes(name, file.to_vec(), &Limits::default());
            (detect(&mut view).unwrap(), closed(&mut view))
        };
        let nothing = (None, None);
        // Nothing but the ending tells what a damaged one is.
        let good = example(&[("nginx.conf", SETTINGS)]);
        for file in [
            with_list(b"{bad"),
            with_list(br#"{"a":1}"#),
            number(12, 1 << 30),
            good[..10].to_vec(),
        ] {
            assert_eq!(kind("data.bin", &file), nothing);
            assert_eq!(kind("asar", &file), nothing);
            assert_eq!(kind("app.asar", &file), (Some(Kind::Electron), None));
        }
        assert_eq!(kind("app.asar", b""), nothing);
        assert_eq!(kind("app.asar", b"The place of app.asar\n"), nothing);
        // Another archive with this ending.
        let zip = zip_stored(&[("nginx.conf", SETTINGS)]);
        assert_eq!(kind("app.asar", &zip), (Some(Kind::Zip), None));
        let seven = [b'7', b'z', 0xBC, 0xAF, 0x27, 0x1C, 0, 4];
        assert_eq!(kind("app.asar", &seven), (None, Some("7z")));
        // A text with this ending is still read as one.
        assert_eq!(
            scanned("app.asar", b"a text\n").scan.partly_read_files,
            Vec::<String>::new()
        );
    }

    #[test]
    fn files_beside_the_archive_are_left_to_their_folder_and_links_are_counted() {
        let entry = place();
        let file = with_list(
            format!(
                r#"{{"files":{{"a.node":{{"size":9,"unpacked":true}},"lib":{{"unpacked":true,"files":{{"b.node":{{"size":9,"unpacked":true}}}}}},"l":{{"link":"nginx.conf"}},"nginx.conf":{entry}}}}}"#
            )
            .as_bytes(),
        );
        assert_eq!(answer("app.asar", &file), whole("app.asar!/nginx.conf"));
        assert_eq!(scanned("app.asar", &file).scan.links_skipped, 1);
        // A file without a place that is not beside the archive is missing.
        for wrong in [
            r#"{"size":9}"#,
            r#"{"size":9,"unpacked":false}"#,
            r#"{"size":9,"offset":0}"#,
            r#"{"size":-1,"offset":"0"}"#,
            "7",
        ] {
            let file = with_list(
                format!(r#"{{"files":{{"a.node":{wrong},"nginx.conf":{entry}}}}}"#).as_bytes(),
            );
            assert_eq!(
                answer("app.asar", &file),
                (
                    vec!["app.asar!/nginx.conf:3".to_string()],
                    vec!["app.asar".to_string()]
                ),
                "{wrong}"
            );
        }
    }

    #[test]
    fn a_list_above_the_limit_is_not_read_and_the_limit_is_said() {
        let text = 17 << 20;
        let mut long = number(12, text);
        long[8..12].copy_from_slice(&(text + 4).to_le_bytes());
        long[4..8].copy_from_slice(&(text + 8).to_le_bytes());
        let found = scanned("app.asar", &long).scan;
        assert_eq!(found.partly_read_files, ["app.asar"]);
        let hits: Vec<&str> = found.limits_hit.iter().map(String::as_str).collect();
        assert_eq!(hits, [super::hit::ARCHIVE_BYTES]);
    }
}
