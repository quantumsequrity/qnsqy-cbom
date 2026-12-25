//! Any JSON document, through what reads a document: the check against a
//! schema, the reading of a CBOM of this tool or of another, the rules, and
//! every report that is written from the result.
#![no_main]

use libfuzzer_sys::fuzz_target;
use qnsqy_cbom::output::parts::CryptoParts;
use qnsqy_cbom::{assess, ingest, output, validate};

fuzz_target!(|data: &[u8]| {
    let Ok(json) = serde_json::from_slice::<serde_json::Value>(data) else {
        return;
    };
    if let Some(schema) = validate::detect(&json) {
        let _ = validate::errors(&json, schema);
    }
    let _ = CryptoParts::from_document(&json, "fuzz.json");
    let Ok(mut document) = ingest::read(json, "fuzz.json", 1_800_000_000, 100) else {
        return;
    };
    assess::assess(&mut document.inventory);
    let annotated = ingest::annotate(&document, "2027-01-15T08:00:00Z");
    let _ = serde_json::to_vec(&annotated);
    let _ = output::html::report(&document.inventory, "2027-01-15T08:00:00Z");
    let _ = output::text::report(&document.inventory);
    let _ = output::tables::markdown(&document.inventory);
    let _ = output::tables::csv(&document.inventory);
});
