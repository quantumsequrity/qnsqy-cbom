#!/usr/bin/env bash
# build.sh: make the page that scans in a browser. The result is the folder
# web/site, which any web server can hand out as it is.
#
# Needs rustup with the target wasm32-unknown-unknown, wasm-bindgen of the
# version that Cargo.toml names, and Python 3.
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")"
want="$(sed -n 's/^wasm-bindgen = "=\(.*\)"$/\1/p' Cargo.toml)"
have="$(wasm-bindgen --version | cut -d' ' -f2)"
[ "$want" = "$have" ] || { echo "wasm-bindgen $want is needed, $have is here" >&2; exit 1; }
cargo build --release --locked
wasm-bindgen --target no-modules --no-typescript --remove-name-section --remove-producers-section --out-dir site/pkg \
  "${CARGO_TARGET_DIR:-target}/wasm32-unknown-unknown/release/qnsqy_cbom_web.wasm"
ls -l site/pkg | awk 'NR>1{print $5, $NF}'
python3 mark.py
