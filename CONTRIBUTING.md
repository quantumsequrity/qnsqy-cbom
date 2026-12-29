# Contributing

## Telling us what is wrong

A wrong answer, a thing that was missed, a sentence that nobody understands: open an issue in the repository.

* Say what you expected, what came out, and what `qnsqy-cbom --version` prints.
* Never send a real key, a real password or a settings file of a real system. Make a small file that shows the same, with filler in the place of everything secret.
* A weakness that somebody could use against the people who run the tool does not go into an issue. [SECURITY.md](SECURITY.md) says how to report it.

## Rules a change must keep

* **No secret in any output.** A reader that touches private keys, passwords, tokens or password hashes has a test that checks the result does not hold them.
* **Nothing is assumed.** A size, a curve or an algorithm that the file does not state is reported as not read. A reader records how it knows what it says (`read`, `family-only`, `assumed`, `mentioned`, `reported`).
* **Facts come from a source.** A table of names or numbers is made by a script from a registry file in `data/`, is compared with one by a test, or names the document that it was taken from, with its version. A rule names the document it rests on. Do not add a number from memory.
* **Outputs meet their schema.** Every machine-readable output is checked against the official schema before it is written.
* **Bounded reading.** A reader takes no more from a file than the limits allow, and marks the result as partly read when it stops early.
* **No `unsafe`, and no `unwrap`, `expect`, `panic` or unchecked indexing outside tests.** The build denies them.
* **Test files are not real keys.** Fixtures are built by code from filler bytes. Real keys are made only by the scripts that run other programs (`interop-check.sh`, `legacy-check.sh`, `benchmark.py`), for the test alone. None is kept in the repository.

## Before sending a change

```sh
cargo fmt --check
cargo test
cargo clippy --all-targets -- -D warnings
cargo build && scripts/interop-check.sh target/debug/qnsqy-cbom
scripts/legacy-check.sh target/debug/qnsqy-cbom
cargo deny check
```

After a change of a page, or of what a page shows, `scripts/check-pages.py target/debug/qnsqy-cbom` runs the commands on the pages and compares what comes out.

`scripts/legacy-check.sh` makes a set of old files and settings, scans each and compares with `scripts/legacy-expected.tsv`. It fails when something is found less well than before. When your change finds more, run it with `--update` and send the new table along. [docs/BENCHMARK.md](docs/BENCHMARK.md) shows how to try any CBOM tool on 118 of these things.

`cargo deny check` (cargo-deny) refuses libraries with a known hole, a licence that is not on the list, or another source than crates.io. After a change of a library also run `scripts/gen-licenses.py`: it collects the licence texts again.

The oldest Rust that builds the tool is stated in `Cargo.toml`. The automatic tests build with it. They run clippy in the one version that stands in `.github/workflows/tests.yml`: a newer one can find more.

A change to a reader is also run through the fuzz target for a while (a nightly Rust and cargo-fuzz):

```sh
QNSQY_CBOM_SEED_DIR=fuzz/corpus/readers cargo test --lib write_fuzz_seeds -- --ignored
cargo +nightly fuzz run readers -- -max_total_time=300
```

## Making a release

`scripts/build-release.sh` builds the committed state for every system in `scripts/release-targets.txt`, two times, and stops when the two differ. The programs for macOS come from the workflow `macos.yml`, and the script takes them only when GitHub states that this workflow made them on `main` from the same commit. It signs and publishes nothing. `scripts/sign-release.sh` is for a maintainer, by hand.

## Adding a reader

[docs/ADDING-A-READER.md](docs/ADDING-A-READER.md) shows it with an example, and has the rules on hostile files and on secrets.

## Adding a rule

Give the rule a stable identifier and add it to `src/assess/rules.rs`. A test fails when the table and the rules in use differ.
