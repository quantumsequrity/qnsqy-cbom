## What changes, and why

## How it was checked

- [ ] `cargo test --locked`, `cargo clippy --locked --all-targets -- -D warnings` and `cargo fmt --check` pass
- [ ] there is a test that fails without this change
- [ ] a new kind of file was tried with files that real programs made (`scripts/interop-check.sh`)
- [ ] the pages that speak of it are changed too (README, `docs/`), and a new kind of file stands in the tables of `docs/FEATURES.md`

## By sending this I confirm

- [ ] there is no real key, password, token or name of a person in the files or in the tests
- [ ] the change is mine to give under the Apache License 2.0, and no code or table was copied from a project with another licence
