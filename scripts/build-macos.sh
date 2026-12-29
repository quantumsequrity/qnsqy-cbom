#!/usr/bin/env bash
# build-macos.sh: build the programs for macOS that a release hands out.
#
# For the workflow .github/workflows/macos.yml, or a Mac with the tools of Xcode
# and rustup. It builds the committed state for Apple's processors and for
# Intel. It stops when a program names a folder of this computer, needs a
# library that is not a part of macOS, has a signature that does not fit, or
# does not run. The workflow does this on two computers and stops when one byte
# differs. Nothing is published here: scripts/build-release.sh packs the
# programs.
#
# Usage: scripts/build-macos.sh <new folder>
# It works with the old bash that macOS brings.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd -P)"
out="${1:?usage: build-macos.sh <new folder>}"
cd "$root"
fail() { echo "STOPPED: $*" >&2; exit 1; }
[ "$(uname -s)" = Darwin ] || fail "this is not macOS"
[ ! -e "$out" ] || fail "$out exists: name another folder, or remove it"
rustc --version | grep -Eq 'nightly|beta|dev' && fail "a release is built with a stable Rust"
[ -z "$(git status --porcelain --untracked-files=no)" ] || fail "this folder holds changes that are not committed"

commit="$(git rev-parse HEAD)"
version="$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -1)"
sysroot="$(rustc --print sysroot)"
# The oldest macOS that the programs are for.
export MACOSX_DEPLOYMENT_TARGET=11.0
SOURCE_DATE_EPOCH="$(git log -1 --format=%ct HEAD)"
export SOURCE_DATE_EPOCH TZ=UTC LC_ALL=C ZERO_AR_DATE=1
work="$(mktemp -d)"
work="$(cd "$work" && pwd -P)"
trap 'rm -rf -- "${work:?}"' EXIT

cargo fetch --locked
mkdir "$work/source"
git archive "$commit" | tar -x -C "$work/source"
# A path that a program would carry is replaced by a short name.
list="--remap-path-prefix=$HOME=/home"$'\x1f'"--remap-path-prefix=$sysroot=/rust"
for index in "${CARGO_HOME:-$HOME/.cargo}"/registry/src/*; do
  list="$list"$'\x1f'"--remap-path-prefix=$index=/crates"
done
list="$list"$'\x1f'"--remap-path-prefix=$work/source=/source"$'\x1f'"--remap-path-prefix=$work/target=/build"
(cd "$work/source" && unset RUSTFLAGS &&
  CARGO_ENCODED_RUSTFLAGS="$list" CARGO_TARGET_DIR="$work/target" cargo build --quiet --release --locked \
    --target aarch64-apple-darwin --target x86_64-apple-darwin)

targets="aarch64-apple-darwin x86_64-apple-darwin"
for target in $targets; do
  program="$work/target/$target/release/qnsqy-cbom"
  for word in "$HOME/" "$root/" "$work" "/$(id -un)/"; do
    if grep -aqF -- "$word" "$program"; then fail "the program for $target names the folder $word"; fi
  done
  if otool -L "$program" | tail -n +2 | grep -Ev '^[[:space:]]+(/usr/lib/|/System/Library/)'; then
    fail "the program for $target needs a library that is not a part of macOS"
  fi
  # Apple's processors start only a program with a signature, of any maker.
  if [ "$target" = aarch64-apple-darwin ]; then
    codesign --verify --strict "$program" || fail "the signature of the program for $target does not fit"
  fi
  case "$target:$(uname -m)" in
    x86_64-*:* | aarch64-*:arm64)
      [ "$("$program" --version)" = "qnsqy-cbom $version" ] || fail "the program for $target does not run"
      echo "$target: needs only libraries of macOS, runs" ;;
    *) echo "$target: needs only libraries of macOS, not run here" ;;
  esac
done

mkdir -p "$out"
for target in $targets; do cp "$work/target/$target/release/qnsqy-cbom" "$out/$target"; done
{
  echo "commit $commit"
  rustc --version
  echo "linker for macOS: $(xcodebuild -version | tr '\n' ' ' | sed 's/ $//'), SDK $(xcrun --show-sdk-version), for macOS $MACOSX_DEPLOYMENT_TARGET and newer"
  (cd "$out" && shasum -a 256 $targets)
} > "$work/BUILD-INFO.txt"
mv "$work/BUILD-INFO.txt" "$out/BUILD-INFO.txt"
cat "$out/BUILD-INFO.txt"
