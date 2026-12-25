# Adding a reader

A reader teaches the tool one kind of file. It is a function that gets a file, says at once when it is not its kind, and otherwise adds what it finds. This page shows one from the first line to the last. Its code is compiled and run by our tests.

Say in an issue what you plan before you write much: somebody may be at it already.

## An example

The program "shelf" is made up. Its settings file `shelf.conf` names a cipher, and a password that has to stay out of every result:

```text
password = filler
cipher = aes-256-cbc
```

The reader:

```rust
use qnsqy_cbom::error::Result;
use qnsqy_cbom::fsio::FileView;
use qnsqy_cbom::knowledge::names;
use qnsqy_cbom::limits::Limits;
use qnsqy_cbom::model::{AlgorithmSpec, Asset, Basis, Found, Occurrence};
use qnsqy_cbom::readers::Ctx;

/// The cipher in the settings of "shelf".
pub fn read(view: &mut FileView, cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    // Is it ours? Nearly every file is not, so this has to be quick.
    if view.name() != "shelf.conf" {
        return Ok(());
    }
    let rel = view.rel().to_string();
    // The whole file, when it is within the limit.
    let Some(bytes) = view.full(cx.limits.max_file_bytes)? else {
        out.partly_read = true;
        return Ok(());
    };
    let text = String::from_utf8_lossy(bytes);
    for (index, line) in text.lines().enumerate() {
        if index >= cx.limits.text_max_lines {
            out.partly_read = true;
            break;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        if key.trim() != "cipher" {
            continue;
        }
        let place = Occurrence::at(&rel)
            .line(u32::try_from(index + 1).unwrap_or(u32::MAX))
            .context("cipher");
        // A name that we know is read. One that we do not know is not guessed,
        // and is not repeated: somebody may have put a password there.
        let (spec, basis) = match names::parse(value.trim()) {
            Some(spec) => (spec, Basis::Read),
            None => (AlgorithmSpec::unknown("the name of the cipher is not known"), Basis::Assumed),
        };
        out.add(Asset::algorithm(spec, basis, place));
    }
    Ok(())
}

// What the tests say about it.
fn found(text: &str) -> Found {
    let limits = Limits::default();
    let cx = Ctx { limits: &limits, now_unix: 1_800_000_000 };
    let mut view = FileView::from_bytes("etc/shelf.conf", text.as_bytes().to_vec(), &limits);
    let mut found = Found::new();
    read(&mut view, &cx, &mut found).unwrap();
    found
}

let good = found("password = filler\ncipher = aes-256-cbc\n");
assert_eq!(good.assets.len(), 1);
assert_eq!(good.assets[0].name, "AES-256-CBC");
assert_eq!(good.assets[0].occurrences[0].line, Some(2));
assert!(!format!("{good:?}").contains("filler"));

let strange = found("cipher = filler\n");
assert_eq!(strange.assets[0].basis, Basis::Assumed);
assert!(!format!("{strange:?}").contains("filler"));
```

## Where it goes

| Step | Where |
|---|---|
| 1. The reader, in a file of its own | `src/readers/`. For settings of a service `src/readers/services/`. There, names begin with `crate::` in place of `qnsqy_cbom::` |
| 2. Its name and one sentence on what it reads | The list `READERS` in `src/readers/mod.rs`. The order counts: a reader for one program stands before a general one |
| 3. The same name, for people | The tables "What it reads" in [FEATURES.md](FEATURES.md#what-it-reads). A test compares the two |
| 4. Every new property that it writes, with `Asset::with` | [OUTPUT.md](OUTPUT.md#the-properties). A test fails when it is not there |
| 5. The document that the format is described in | [STANDARDS.md](STANDARDS.md) |
| 6. A file that the real program writes | `scripts/interop-check.sh`, when the program can be had |

A file in UTF-16, UTF-32 or EBCDIC reaches the reader as UTF-8, and a file from inside an archive or an image looks like any other. The reader has to do nothing for it.

## The rules

**A file can be made by an enemy.** The tool is run by administrators on files of others.

* Read through `FileView` and within `cx.limits`. Never open another file, also not one that the file names.
* Never trust a length, a count or an offset from the file. Take bytes with `get`, and add with `checked_add`. The build refuses `unwrap`, `expect`, `panic` and indexing outside tests.
* Bound everything that can grow: lines, entries, depth, and the length of a name that is shown. When a bound is reached, set `out.partly_read`, so that the report says so.
* Work in one pass. A loop in a loop over the same file lets a small file stop the tool for hours.
* A broken file is no error. Take from it what is certain, and return `Ok`.

**No secret leaves the tool.**

* No key, no password, no token and no hash of a password is put into an asset, an error or a log, in any form: not shortened, not hashed, not as an identifier.
* Take the place of a secret for its identity, never the secret. `readers::keys` does it for private keys.
* Do not repeat a value that you did not understand.
* Write a test that puts filler in the place of the secret and looks for it in the whole result, as above. Never put a real key into a test, also not an old one.

**Nothing is guessed.**

* `Basis::Read` is for what the file says. `FamilyOnly` is for "RSA" without a size, `Assumed` for what the program does by default. Say in a property where a default comes from.
* A number or a name comes from a standard or from the manual of the program, with its version. Not from memory, and not from the code or the tables of another tool.
* When you cannot tell whether a file is of your kind, it is not. A wrong entry costs more trust than a lacking one.

## The tests it needs

1. A good file, with the name, the size, the line and the way it is known.
2. The same file damaged: cut off, with bytes changed, with parts repeated. Nothing may fail, and nothing may take long. `src/robustness.rs` does this for every reader: add a file of your kind to `common_examples` there.
3. A file that only looks alike, in which nothing is found.
4. The secret that is in no output.

Then run the reader through the fuzzer for a while. [CONTRIBUTING.md](../CONTRIBUTING.md#before-sending-a-change) shows how, and what else to run before you send it.
