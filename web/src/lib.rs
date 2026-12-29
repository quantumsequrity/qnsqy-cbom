//! qnsqy-cbom for a page in a browser. The files that a visitor chooses are
//! read on their own computer, a piece at a time, and leave it at no moment:
//! this code opens no connection, and the policy of the page allows none.

mod blocks;

use blocks::Blocks;
use js_sys::{Array, Uint8Array};
use qnsqy_cbom::fsio::ReadAt;
use qnsqy_cbom::limits::{hit, Watch};
use qnsqy_cbom::model::{Asset, Inventory, Severity};
use qnsqy_cbom::output::{render, Format, RenderOptions};
use qnsqy_cbom::scan::{scan_given, Given, ScanOptions};
use qnsqy_cbom::walk::order;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::rc::Rc;
use wasm_bindgen::prelude::*;
use web_sys::{Blob, FileReaderSync};

/// How many entries a result may have. The program allows more of them: here
/// they have to fit into the 4 GB that a page can use at the most.
const MOST_ENTRIES: usize = 20_000;

/// Something of the visitor that the browser reads a piece at a time, when it is
/// asked for: so an image of several gigabytes is never in memory as a whole.
#[derive(Debug)]
struct Content {
    from: Blob,
    reader: Rc<FileReaderSync>,
    blocks: Blocks,
}

/// A file of the visitor.
#[derive(Debug)]
struct Chosen {
    size: u64,
    /// The row of small files in which it stands, and where
    row: Option<(Rc<Content>, u64)>,
    alone: Content,
}

/// What the browser says when it cannot read, as an error of a file.
fn failed(why: &JsValue) -> io::Error {
    let why = js_sys::Reflect::get(why, &"name".into())
        .ok()
        .and_then(|name| name.as_string())
        .unwrap_or_else(|| "the browser gave no reason".to_string());
    io::Error::other(why)
}

impl Content {
    fn of(from: Blob, reader: &Rc<FileReaderSync>) -> Self {
        Self {
            blocks: Blocks::of(from.size() as u64),
            reader: Rc::clone(reader),
            from,
        }
    }

    /// Ask the browser for a piece that lies in it.
    #[allow(clippy::cast_precision_loss)] // files have fewer than 2^53 bytes
    fn ask(&self, offset: u64, out: &mut [u8]) -> io::Result<usize> {
        let end = offset + out.len() as u64;
        let piece = self
            .from
            .slice_with_f64_and_f64(offset as f64, end as f64)
            .map_err(|why| failed(&why))?;
        let bytes = self
            .reader
            .read_as_array_buffer(&piece)
            .map_err(|why| failed(&why))?;
        let bytes = Uint8Array::new(&bytes);
        let to = out.get_mut(..bytes.length() as usize).unwrap_or_default();
        bytes.subarray(0, to.len() as u32).copy_to(to);
        Ok(to.len())
    }
}

impl ReadAt for Chosen {
    fn size(&self) -> u64 {
        self.size
    }

    fn read_at(&self, offset: u64, out: &mut [u8]) -> io::Result<usize> {
        if offset >= self.size {
            return Ok(0);
        }
        if let Some((row, start)) = &self.row {
            let there = (self.size - offset).min(out.len() as u64);
            let mine = out.get_mut(..there as usize).unwrap_or_default();
            let read = row.blocks.read_at(start + offset, mine, |at, piece| {
                let read = row.ask(at, piece)?;
                // One that has become shorter would move those behind it.
                let whole = read == piece.len();
                whole.then_some(read).ok_or_else(|| io::Error::other("cut"))
            });
            // A file that the browser cannot read stops those beside it, too.
            // Then each is asked for by itself.
            if read.is_ok() {
                return read;
            }
        }
        let alone = &self.alone;
        let ask = |at, piece: &mut [u8]| alone.ask(at, piece);
        alone.blocks.read_at(offset, out, ask)
    }
}

// What worker.js does with the news of a scan that runs.
#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = self, js_name = filesRead)]
    fn files_read(count: f64);
    #[wasm_bindgen(js_namespace = self, js_name = fileHolds)]
    fn file_holds(number: f64, path: &str);
    #[wasm_bindgen(js_namespace = console, js_name = error)]
    fn console_error(text: &str);
}

/// A file in which something was found.
#[derive(Debug, Serialize)]
struct Square<'a> {
    /// Its place in the order in which the files were read
    number: u64,
    path: &'a str,
    /// Whether something in it has to change
    change: bool,
    /// The names of what was found
    names: Vec<&'a str>,
}

/// The files in which something was found, in the order in which they were read.
#[derive(Debug, Default)]
struct Holding {
    /// The number of each, its path, and the identifiers of what is in it
    files: Vec<(u64, String, BTreeSet<Rc<str>>)>,
    /// Each identifier once: one thing can be in many files
    known: BTreeSet<Rc<str>>,
}

impl Holding {
    fn add(&mut self, number: u64, path: &str, found: &[Asset]) {
        let known = &mut self.known;
        let ids = found.iter().map(|asset| {
            let id = known.get(asset.bom_ref.as_str()).cloned();
            let id = id.unwrap_or_else(|| Rc::from(asset.bom_ref.as_str()));
            known.insert(Rc::clone(&id));
            id
        });
        self.files.push((number, path.to_string(), ids.collect()));
    }
}

/// What a scan found.
#[wasm_bindgen]
#[derive(Debug)]
pub struct Found {
    inventory: Inventory,
    options: RenderOptions,
    holding: Holding,
}

impl Found {
    fn of(inventory: Inventory, holding: Holding) -> Self {
        let options = RenderOptions {
            timestamp: inventory.scan.started.clone(),
            serial: None,
            reproducible: false,
            tool_sha256: None,
            findings_as_vulnerabilities: false,
        };
        Self {
            inventory,
            options,
            holding,
        }
    }
}

#[wasm_bindgen]
impl Found {
    /// The result in a format of the program, by its name: `html`,
    /// `cyclonedx`, `text` and so on.
    ///
    /// # Errors
    ///
    /// When there is no such format, or the document cannot be made.
    pub fn write(&self, format: &str) -> Result<Vec<u8>, JsError> {
        let format = Format::parse(format)?;
        Ok(render(&self.inventory, format, &self.options)?)
    }

    /// How many findings there are.
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn findings(&self) -> usize {
        self.inventory.findings.len()
    }

    /// Whether everything was read.
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn whole(&self) -> bool {
        !self.inventory.scan.is_incomplete()
    }

    /// Whether the scan ended at a limit, before the last file.
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn ended(&self) -> bool {
        let limits = &self.inventory.scan.limits_hit;
        limits.contains(hit::ENTRIES) || limits.contains(hit::FILES)
    }

    /// The files in which something was found, as JSON.
    ///
    /// # Errors
    ///
    /// When it cannot be written, which is a defect of this code.
    pub fn squares(&self) -> Result<String, JsError> {
        let mut weak: BTreeMap<&str, Vec<_>> = BTreeMap::new();
        for finding in &self.inventory.findings {
            if finding.severity >= Severity::Medium {
                weak.entry(finding.asset.as_str())
                    .or_default()
                    .push(finding);
            }
        }
        let mut at: BTreeMap<&str, (BTreeSet<&str>, bool)> = BTreeMap::new();
        for asset in self.inventory.assets() {
            let weak = weak.get(asset.bom_ref.as_str());
            for place in &asset.occurrences {
                let (names, change) = at.entry(place.location.as_str()).or_default();
                names.insert(asset.name.as_str());
                *change |= weak.is_some_and(|all| all.iter().any(|one| one.is_about(place)));
            }
        }
        let squares = self.holding.files.iter().map(|(number, path, found)| {
            // An archive can hold two files of one name.
            let (mut names, mut change) = at.get(path.as_str()).cloned().unwrap_or_default();
            // An entry lists only so many of its places: this may be another.
            for asset in found.iter().filter_map(|id| self.inventory.get(id)) {
                let mut weak = weak.get(asset.bom_ref.as_str()).into_iter().flatten();
                names.insert(asset.name.as_str());
                change |= weak.any(|one| one.only_at.is_none());
            }
            Square {
                number: *number,
                path,
                change,
                names: names.into_iter().collect(),
            }
        });
        Ok(serde_json::to_string(&squares.collect::<Vec<_>>())?)
    }

    /// How many files there were, with those that could not be read.
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn files(&self) -> f64 {
        self.inventory.scan.files_examined as f64
    }

    /// How many of them could not be read, or not to their end.
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn closed(&self) -> f64 {
        let scan = &self.inventory.scan;
        scan.unreadable_total
            .saturating_sub(scan.unreadable_folders) as f64
    }

    /// How many folders could not be opened. They are none of the files.
    #[wasm_bindgen(getter)]
    #[must_use]
    pub fn folders(&self) -> f64 {
        self.inventory.scan.unreadable_folders as f64
    }
}

/// The files that a visitor chose, for the scan. The small ones that are read one
/// after the other stand in a row: a browser needs as long for one as for many.
fn given(names: Vec<String>, files: Vec<JsValue>) -> Result<Vec<Given>, JsValue> {
    let files = files.into_iter().map(JsValue::dyn_into::<Blob>);
    let mut files: Vec<_> = names.into_iter().zip(files).collect();
    // The order in which they are read.
    files.sort_by(|(one, _), (other, _)| order(one, other));
    let sizes = files
        .iter()
        .map(|(_, file)| file.as_ref().map_or(0, |file| file.size() as u64));
    let places = blocks::rows(sizes);
    let mut rows: Vec<Array> = Vec::new();
    for ((_, file), place) in files.iter().zip(&places) {
        if let (Ok(file), Some((row, _))) = (file, place) {
            rows.resize_with(rows.len().max(row + 1), Array::new);
            if let Some(row) = rows.last() {
                row.push(file);
            }
        }
    }
    let reader = Rc::new(FileReaderSync::new()?);
    let mut in_rows = Vec::new();
    for row in &rows {
        let all = Blob::new_with_blob_sequence(row)?;
        in_rows.push(Rc::new(Content::of(all, &reader)));
    }
    let mut given = Vec::new();
    for ((name, file), place) in files.into_iter().zip(places) {
        let row = place.and_then(|(row, start)| Some((Rc::clone(in_rows.get(row)?), start)));
        let content = match file {
            Ok(file) => Ok(Rc::new(Chosen {
                size: file.size() as u64,
                row,
                alone: Content::of(file, &reader),
            }) as Rc<dyn ReadAt>),
            Err(why) => Err(why.as_string().unwrap_or_default()),
        };
        given.push(Given { name, content });
    }
    Ok(given)
}

/// Scan the files that a visitor chose. `names` are their paths, and `files` in
/// the same order their contents, or as text the reason why one could not be
/// opened: the name of a folder then ends with `/`. `now` is the time in seconds
/// since 1970.
///
/// # Errors
///
/// When the browser gives no way to read a file.
#[wasm_bindgen]
pub fn scan(
    label: &str,
    names: Vec<String>,
    files: Vec<JsValue>,
    now: f64,
) -> Result<Found, JsValue> {
    let given = given(names, files)?;
    let mut options = ScanOptions::at(now as i64);
    options.limits.max_entries = MOST_ENTRIES;
    options.limits.watch = Watch::new(|files| {
        if let Some(files) = files {
            files_read(files as f64);
        }
        None
    });
    let mut holding = Holding::default();
    let inventory = scan_given(label, given, &options, &mut |number, path, found| {
        file_holds(number as f64, path);
        holding.add(number, path, found);
    });
    Ok(Found::of(inventory, holding))
}

/// A defect in this code ends the scan: the reason goes to the console.
#[wasm_bindgen(start)]
pub fn start() {
    std::panic::set_hook(Box::new(|defect| console_error(&defect.to_string())));
}

/// The version of the program that this is.
#[wasm_bindgen]
#[must_use]
pub fn version() -> String {
    qnsqy_cbom::TOOL_VERSION.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What is found in files that are held in memory.
    fn found(files: Vec<Given>, options: &ScanOptions) -> Found {
        let mut holding = Holding::default();
        let mut holds = |number, path: &str, found: &[Asset]| holding.add(number, path, found);
        let inventory = scan_given("some", files, options, &mut holds);
        Found::of(inventory, holding)
    }

    /// The squares of files that are held in memory.
    fn squares(files: &[(&str, &str)], options: &ScanOptions) -> Vec<serde_json::Value> {
        let files = files.iter();
        let files = files.map(|(name, text)| Given::held(name, text.as_bytes().to_vec()));
        let squares = found(files.collect(), options).squares();
        serde_json::from_str(&squares.unwrap_or_default()).unwrap()
    }

    /// A closed folder is none of the files: what the page says of them would be
    /// wrong if it counted there.
    #[test]
    #[allow(clippy::float_cmp)] // whole numbers
    fn closed_files_and_closed_folders_are_counted_apart() {
        let closed = |name: &str| Given {
            name: name.to_string(),
            content: Err("no permission".to_string()),
        };
        let files = vec![
            Given::held("nginx.conf", b"ssl_protocols TLSv1;\n".to_vec()),
            closed("private/"),
            closed("key"),
            closed("ssl/secret/"),
        ];
        let mut options = ScanOptions::at(1_800_000_000);
        for listed in [10, 1] {
            options.limits.max_unreadable_listed = listed;
            let found = found(files.clone(), &options);
            let counts = [found.files(), found.closed(), found.folders()];
            assert_eq!(counts, [2.0, 1.0, 2.0]);
        }
    }

    /// An archive can hold two files of one name. Each of them has a square.
    #[test]
    fn two_files_of_one_name_both_say_what_is_in_them() {
        let file = ("a.conf", "ssl_protocols TLSv1;\n");
        let squares = squares(&[file; 2], &ScanOptions::at(1_800_000_000));
        assert_eq!(squares.len(), 2);
        for (square, number) in squares.iter().zip(1..) {
            assert_eq!(square["number"], number);
            assert_eq!(square["path"], "a.conf");
            assert_eq!(square["change"], true);
            assert!(!square["names"].as_array().unwrap().is_empty());
        }
    }

    /// An entry lists only so many of its places. The files beyond them say
    /// all the same what is in them, and that it has to change.
    #[test]
    fn a_file_beyond_the_listed_places_says_what_is_in_it() {
        let call = "import hashlib\nhashlib.md5(b'x')\n";
        let mut options = ScanOptions::at(1_800_000_000);
        options.limits.max_occurrences = 1;
        for square in squares(&[("a.py", call), ("b.py", call), ("c.py", call)], &options) {
            assert_eq!(square["names"], serde_json::json!(["MD5"]), "{square}");
            assert_eq!(square["change"], true, "{square}");
        }
    }
}
