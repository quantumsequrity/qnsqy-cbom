//! The calls of cryptographic functions that the tool finds in program code,
//! measured with the samples in `tests/code`.
//!
//! Each line of a sample says in a comment at its end what is to be found in
//! it. Precision (how many of the finds are right) and recall (how many of
//! the calls are found) are printed for each language on its own:
//! `cargo test --test code_calls -- --nocapture`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::print_stdout
)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use qnsqy_cbom::model::AssetKind;
use qnsqy_cbom::readers::code;
use qnsqy_cbom::scan::{scan, ScanOptions};

/// A find: file, line, algorithm.
type Place = (String, u32, String);

/// What the comments of one sample ask for, and what they say is not seen.
fn expected(path: &Path, label: &str) -> (BTreeSet<Place>, BTreeSet<Place>) {
    let text = std::fs::read_to_string(path).unwrap();
    let mut wanted = BTreeSet::new();
    let mut not_seen = BTreeSet::new();
    for (n, line) in text.lines().enumerate() {
        let line_number = u32::try_from(n + 1).unwrap();
        for (mark, list) in [("expect: ", &mut wanted), ("not-seen: ", &mut not_seen)] {
            let Some((_, names)) = line.split_once(mark) else {
                continue;
            };
            for name in names.trim_end_matches("*/").split(',') {
                list.insert((label.to_string(), line_number, name.trim().to_string()));
            }
        }
    }
    (wanted, not_seen)
}

fn files(folder: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(folder)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    files.sort();
    files
}

/// The calls that a scan of a folder finds.
fn found(folder: &Path) -> BTreeSet<Place> {
    let inventory = scan(&[folder.to_path_buf()], &ScanOptions::at(1_798_000_000)).unwrap();
    let mut places = BTreeSet::new();
    for asset in inventory.assets().filter(|asset| code::is_call(asset)) {
        let AssetKind::Algorithm(algorithm) = &asset.kind else {
            panic!("a call is an algorithm: {}", asset.bom_ref);
        };
        for occurrence in &asset.occurrences {
            let file = occurrence.location.rsplit('/').next().unwrap().to_string();
            places.insert((file, occurrence.line.unwrap(), algorithm.spec.name()));
        }
    }
    places
}

#[test]
fn the_calls_in_the_samples_are_found_and_nothing_else() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/code");
    let mut problems = Vec::new();
    let mut lines = BTreeMap::new();
    for folder in files(&root).into_iter().filter(|path| path.is_dir()) {
        let language = folder.file_name().unwrap().to_string_lossy().into_owned();
        let mut wanted = BTreeSet::new();
        let mut not_seen = BTreeSet::new();
        for file in files(&folder) {
            let label = file.file_name().unwrap().to_string_lossy().into_owned();
            let (here, missed) = expected(&file, &label);
            wanted.extend(here);
            not_seen.extend(missed);
        }
        let found = found(&folder);
        let calls: BTreeSet<Place> = wanted.union(&not_seen).cloned().collect();
        let right = found.intersection(&calls).count();
        #[allow(clippy::cast_precision_loss)]
        let share = |part: usize, whole: usize| 100.0 * part as f64 / whole.max(1) as f64;
        lines.insert(
            language.clone(),
            format!(
                "{language:<12} calls {:>3}  found {:>3}  right {:>3}  precision {:>5.1} %  recall {:>5.1} %",
                calls.len(),
                found.len(),
                right,
                share(right, found.len()),
                share(right, calls.len()),
            ),
        );
        for (file, line, name) in found.difference(&wanted) {
            problems.push(format!(
                "{language}/{file}:{line}: found {name}, not expected"
            ));
        }
        for (file, line, name) in wanted.difference(&found) {
            problems.push(format!("{language}/{file}:{line}: {name} not found"));
        }
    }
    for line in lines.values() {
        println!("{line}");
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
    // Every language that the reader names has samples.
    assert_eq!(lines.len(), 25);
}
