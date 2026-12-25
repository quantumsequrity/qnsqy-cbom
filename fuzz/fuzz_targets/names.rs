//! Any text, read as the name of an algorithm, of a curve, of a hash and of
//! a mode.
#![no_main]

use libfuzzer_sys::fuzz_target;
use qnsqy_cbom::knowledge::names;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        if let Some(spec) = names::parse(text) {
            // A name that was read has a name of its own that can be written.
            let _ = spec.name();
        }
        let _ = names::curve(text);
        let _ = names::digest(text);
        let _ = names::mode(text);
    }
});
