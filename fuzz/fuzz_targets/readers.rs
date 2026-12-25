//! Any bytes under any file name, through every reader and the archive code.
//!
//! The input is a file name, a line break, and the content of the file. The
//! name matters: several readers go by it. The deep scan is on, so the
//! reader that searches binary files sees every input too.
#![no_main]

use libfuzzer_sys::fuzz_target;
use qnsqy_cbom::archive::{self, Budget};
use qnsqy_cbom::fsio::FileView;
use qnsqy_cbom::limits::Limits;
use qnsqy_cbom::readers::{self, Ctx};
use std::collections::BTreeSet;

fuzz_target!(|data: &[u8]| {
    let split = data.iter().position(|b| *b == b'\n').unwrap_or(data.len());
    let (name, content) = data.split_at(split);
    let content = content.get(1..).unwrap_or(&[]);
    // A file name as a file system gives it: printable, no separator.
    let name: String = name
        .iter()
        .take(64)
        .map(|b| char::from(*b))
        .filter(|c| c.is_ascii_graphic() && *c != '/' && *c != '\\')
        .collect();
    let name = if name.is_empty() {
        "file".to_string()
    } else {
        name
    };
    let limits = Limits {
        deep: true,
        // Small bounds, so that a crafted archive cannot ask for much.
        archive_max_entry_bytes: 256 * 1024,
        archive_max_total_bytes: 1024 * 1024,
        ..Limits::default()
    };
    let cx = Ctx {
        limits: &limits,
        now_unix: 1_800_000_000,
    };
    let mut view = FileView::from_bytes(&name, content.to_vec(), &limits);
    let _ = readers::read_file(&mut view, &cx);
    if let Some(kind) = archive::kind(view.head()) {
        let mut budget = Budget::new(&limits);
        let mut hits = BTreeSet::new();
        let _ = archive::entries(
            &mut view,
            kind,
            &limits,
            &mut budget,
            &mut hits,
            &mut |inner: &str, bytes: Vec<u8>| {
                let mut inner_view =
                    FileView::from_bytes(&format!("{name}!/{inner}"), bytes, &limits);
                let _ = readers::read_file(&mut inner_view, &cx);
            },
        );
    }
});
