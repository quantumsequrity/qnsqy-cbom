#!/usr/bin/env bash
# build-release.sh: build the programs that a release hands out.
#
# Builds the committed state (never changes that are not committed) for every
# system in scripts/release-targets.txt: programs for Linux that need no other
# file and no particular C library, and one for Windows when the list names it.
# Everything is built two times in two different folders, and the script stops
# when one byte differs. It also stops when a program names a folder of this
# computer or needs a library that is not part of the system it is for.
#
# The programs for macOS need the tools of Apple. The workflow macos.yml builds
# them the same way, on two computers, and RELEASE_MACOS names the folder with
# its result. They have to come from the same commit and the same Rust, and are
# packed here with the others. For a project on GitHub (RELEASE_HOMEPAGE) that
# workflow states where it made them, and this script checks the statement with
# gh. Without such a project nobody can be asked, and the script stops, unless
# RELEASE_MACOS_ORIGIN=unknown says that the programs are to be taken all the
# same. That folder may come while the others are built: before it packs them,
# this script waits for it, for two hours at most.
#
# The result is a folder with one archive per system, a package for Debian and
# one for Red Hat for each kind of Linux, the list of the parts of each program
# (SBOM, in CycloneDX; also in the archive), SHA256SUMS and BUILD-INFO.txt.
# Nothing is signed, uploaded or published here. Signing is a step of its own,
# by hand: scripts/sign-release.sh.
#
# RELEASE_HOMEPAGE and RELEASE_DOWNLOADS are the address of the project and the
# folder that this release will be fetched from (https). With both, the
# packages name the project, and a formula for Homebrew and a manifest for Scoop
# are made with the sums of this release, which then needs the programs for all
# systems. Without them neither is made: no file points to an address that is
# not known.
#
# Needs rustup with the targets installed, python3, readelf, tar and gzip, and
# for Windows also x86_64-w64-mingw32-gcc and zip.
#
# Usage: scripts/build-release.sh [--once] [output folder]
#   --once   build one time only, for a quick look; no release
set -euo pipefail

root="$(dirname "$(dirname "$(readlink -f "$0")")")"
homepage="${RELEASE_HOMEPAGE:-}"
downloads="${RELEASE_DOWNLOADS:-}"
macos="${RELEASE_MACOS:+$(readlink -m "$RELEASE_MACOS")}"
passes=2
if [ "${1:-}" = "--once" ]; then passes=1; shift; fi
out="$(readlink -m "${1:-$root/out/release}")"
work="$root/out/build"
cd "$root"

fail() { echo "STOPPED: $*" >&2; exit 1; }

# What the BUILD-INFO.txt of the programs for macOS says, anyone can write.
stated() {
  [ -z "$macos" ] || [ -n "$project" ] || [ "${RELEASE_MACOS_ORIGIN:-}" = unknown ] \
    || fail "nobody can be asked where the programs for macOS were made: name the project on GitHub in RELEASE_HOMEPAGE, or set RELEASE_MACOS_ORIGIN=unknown to take them all the same"
}

name_of() {
  case "$1" in
    x86_64-unknown-linux-musl) echo linux-x86_64 ;;
    i686-unknown-linux-musl) echo linux-i686 ;;
    aarch64-unknown-linux-musl) echo linux-aarch64 ;;
    x86_64-pc-windows-gnu) echo windows-x86_64 ;;
    aarch64-apple-darwin) echo macos-aarch64 ;;
    x86_64-apple-darwin) echo macos-x86_64 ;;
    *) fail "no name for the target $1" ;;
  esac
}

rustc --version | grep -Eq 'nightly|beta|dev' && fail "a release is built with a stable Rust: set RUSTUP_TOOLCHAIN=stable"
mapfile -t targets < scripts/release-targets.txt
command -v rustup > /dev/null || fail "rustup is not in the PATH"
sysroot="$(rustc --print sysroot)"
case "$sysroot" in */toolchains/*) ;; *) fail "$(command -v rustc) is not the Rust of rustup: put its folder first in the PATH" ;; esac
windows=
for target in "${targets[@]}"; do
  name_of "$target" > /dev/null
  [ -d "$sysroot/lib/rustlib/$target/lib" ] || fail "run first: rustup target add $target"
  case "$target" in *windows*) windows=yes ;; esac
done
notices="$sysroot/share/doc/rust/COPYRIGHT-library.html"
[ -f "$notices" ] || fail "this Rust comes without COPYRIGHT-library.html: take a newer one"
tools=(python3 readelf tar gzip)
if [ -n "$windows" ]; then tools+=(x86_64-w64-mingw32-gcc x86_64-w64-mingw32-objdump zip); fi
for tool in "${tools[@]}"; do
  command -v "$tool" > /dev/null || fail "$tool is not installed"
done
[ -e "$out" ] && fail "$out exists: name another folder, or remove it"
for address in "$homepage" "$downloads"; do
  [[ -z "$address" || "$address" =~ ^https://[a-z0-9.-]+/[A-Za-z0-9._/-]+$ ]] || fail "not an address with https: $address"
done
if [ "${homepage:+1}" != "${downloads:+1}" ]; then fail "give both addresses, or none"; fi
if [ -n "$homepage" ] && [ -z "$macos" ]; then fail "set RELEASE_MACOS to the folder with the result of the workflow macos.yml"; fi
project="${homepage#https://github.com/}"
if [ "$project" = "$homepage" ]; then project=; fi
stated
if [ -n "$project" ]; then command -v gh > /dev/null || fail "gh is not installed: it checks where the programs for macOS were made"; fi
python3 scripts/gen-licenses.py --check || fail "the licence file is old"

commit="$(git rev-parse HEAD)"
version="$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -1)"
SOURCE_DATE_EPOCH="$(git log -1 --format=%ct HEAD)"
export SOURCE_DATE_EPOCH TZ=UTC LC_ALL=C
if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
  echo "note: this folder holds changes that are not committed. They are not in this build."
fi
echo "qnsqy-cbom $version, commit $commit, $(rustc --version)"

# What goes into archives: what is built here, and the programs for macOS.
packed=("${targets[@]}")
if [ -n "$macos" ]; then packed+=(aarch64-apple-darwin x86_64-apple-darwin); fi

take_macos() { # <folder of a pass>...
  local line target folder made turns=720
  [ -n "$macos" ] || return 0
  stated
  if [ ! -e "$macos" ]; then echo "waiting for the programs for macOS in $macos"; fi
  while [ ! -e "$macos" ]; do
    [ $((turns -= 1)) -gt 0 ] || fail "there is no folder $macos"
    sleep 10
  done
  for line in "commit $commit" "$(rustc --version)" "built two times, same bytes"; do
    grep -qxF "$line" "$macos/BUILD-INFO.txt" || fail "the programs for macOS do not say: $line"
  done
  for target in aarch64-apple-darwin x86_64-apple-darwin; do
    sed -n "s/^\([0-9a-f]\{64\}  $target\)\$/\1/p" "$macos/BUILD-INFO.txt" | (cd "$macos" && sha256sum --check --quiet --strict) \
      || fail "the program for $target does not have the sum in its BUILD-INFO.txt"
    [ "$(head -c 4 "$macos/$target" | od -An -tx1 | tr -d ' ')" = cffaedfe ] || fail "$target is no program for macOS"
    if [ -n "$project" ]; then
      made="$(gh attestation verify "$macos/$target" --repo "$project" --deny-self-hosted-runners \
        --signer-workflow "$project/.github/workflows/macos.yml" --format json \
        --jq '.[].verificationResult.signature.certificate | "\(.sourceRepositoryDigest) \(.sourceRepositoryRef)"')" || made=
      grep -qxF "$commit refs/heads/main" <<< "$made" \
        || fail "$project does not state that it made the program for $target from this commit on main"
    else
      echo "note: nobody states where the program for $target was made"
    fi
    for folder in "$@"; do cp "$macos/$target" "$folder/programs/"; done
  done
}

# The flags for one build. A path that a program would carry is replaced by a
# short name; of several that fit, the compiler takes the last.
flags() { # <source folder> <target folder> <linux or windows>
  local list=("--remap-path-prefix=$HOME=/home") index
  list+=("--remap-path-prefix=$sysroot=/rust")
  for index in "${CARGO_HOME:-$HOME/.cargo}"/registry/src/*; do
    list+=("--remap-path-prefix=$index=/crates")
  done
  list+=("--remap-path-prefix=$1=/source" "--remap-path-prefix=$2=/build")
  # The linker for Windows would write the time of the build into the program.
  if [ "$3" = windows ]; then
    list+=("-Clink-arg=-Wl,--no-insert-timestamp")
  fi
  local IFS=$'\x1f'
  echo "${list[*]}"
}

build() { # <folder of this pass>
  local folder="$1" target system chosen
  rm -rf "$folder"
  mkdir -p "$folder/source" "$folder/programs"
  git archive "$commit" | tar -x -C "$folder/source"
  # One call for every kind of Linux: they are built at the same time.
  for system in linux windows; do
    chosen=()
    for target in "${targets[@]}"; do
      case "$target" in *"-$system-"*) chosen+=(--target "$target") ;; esac
    done
    [ "${#chosen[@]}" != 0 ] || continue
    echo "building for $system in $(basename "$folder")"
    (
      cd "$folder/source"
      unset RUSTFLAGS
      CARGO_ENCODED_RUSTFLAGS="$(flags "$folder/source" "$folder/target" "$system")"
      export CARGO_ENCODED_RUSTFLAGS
      export CARGO_TARGET_DIR="$folder/target"
      export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld
      export CARGO_TARGET_I686_UNKNOWN_LINUX_MUSL_LINKER=rust-lld
      export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=rust-lld
      cargo build --quiet --release --locked "${chosen[@]}"
    )
  done
  for target in "${targets[@]}"; do
    case "$target" in
      *windows*) cp "$folder/target/$target/release/qnsqy-cbom.exe" "$folder/programs/$target" ;;
      *) cp "$folder/target/$target/release/qnsqy-cbom" "$folder/programs/$target" ;;
    esac
  done
}

check_program() { # <program> <target>
  local program="$1" target="$2" word needed
  for word in "$HOME/" "$root/" "/$(id -un)/"; do
    if grep -aqF -- "$word" "$program"; then fail "the program for $target names a folder of this computer"; fi
  done
  case "$target" in
    *windows*)
      needed="$(x86_64-w64-mingw32-objdump -p "$program" | sed -n 's/^\tDLL Name: //p')"
      if grep -qi '^lib' <<< "$needed"; then fail "the program for $target needs $needed"; fi
      echo "$target: needs only libraries of Windows, not run here" ;;
    *)
      if readelf -d "$program" | grep -q NEEDED; then fail "the program for $target needs shared libraries"; fi
      case "$target:$(uname -m)" in
        x86_64-*:x86_64 | i686-*:x86_64 | aarch64-*:aarch64)
          [ "$("$program" --version)" = "qnsqy-cbom $version" ] || fail "the program for $target does not run"
          echo "$target: needs no other file, runs" ;;
        *) echo "$target: needs no other file, not run here" ;;
      esac ;;
  esac
}

pack() { # <folder of this pass>
  local folder="$1" target name tree file
  mkdir -p "$folder/archives"
  for target in "${packed[@]}"; do
    name="qnsqy-cbom-$version-$(name_of "$target")"
    tree="$folder/trees/$name"
    mkdir -p "$tree/docs" "$tree/completions"
    for file in LICENSE NOTICE THIRD-PARTY-LICENSES.txt README.md SECURITY.md CHANGELOG.md \
      docs/FEATURES.md docs/GUIDE.md docs/AI-AGENTS.md docs/COMPARISON.md docs/OUTPUT.md \
      docs/PIPELINES.md docs/STANDARDS.md docs/FUNCTIONS.md; do
      install -m 0644 "$folder/source/$file" "$tree/$file"
    done
    if [ -n "$homepage" ]; then
      (cd "$folder/source" && python3 scripts/archive-links.py "$tree" . "$homepage" "v$version") > /dev/null \
        || fail "a link in the documents for $target leads to nothing"
    fi
    case "$target" in
      *windows*)
        install -m 0644 "$folder/source/packaging/completions/qnsqy-cbom.ps1" "$tree/completions/" ;;
      *apple*)
        install -m 0644 "$folder/source/packaging/qnsqy-cbom.1" "$tree/"
        install -m 0644 "$folder/source/packaging/completions/"* "$tree/completions/" ;;
      *)
        install -m 0644 "$folder/source/packaging/qnsqy-cbom.1" "$folder/source/packaging/Containerfile" "$tree/"
        install -m 0644 "$folder/source/packaging/completions/"* "$tree/completions/" ;;
    esac
    install -m 0644 "$notices" "$tree/COPYRIGHT-library.html"
    file="$folder/archives/$name.sbom.cdx.json"
    (cd "$folder/source" && python3 scripts/gen-sbom.py "$target" "$folder/programs/$target" "$commit") > "$file" \
      || fail "the SBOM for $target was not made"
    install -m 0644 "$file" "$tree/sbom.cdx.json"
    case "$target" in
      *windows*) install -m 0755 "$folder/programs/$target" "$tree/qnsqy-cbom.exe" ;;
      *) install -m 0755 "$folder/programs/$target" "$tree/qnsqy-cbom" ;;
    esac
    find "$tree" -exec touch --no-dereference --date="@$SOURCE_DATE_EPOCH" {} +
    case "$target" in
      *windows*)
        (cd "$folder/trees" && find "$name" | sort | zip -q -X -9 -@ "$folder/archives/$name.zip") ;;
      *)
        tar --sort=name --owner=0 --group=0 --numeric-owner --mode=u=rwX,go=rX --format=ustar \
          -C "$folder/trees" -cf - "$name" | gzip -n -9 > "$folder/archives/$name.tar.gz"
        case "$target" in *apple*) continue ;; esac
        (cd "$folder/source" && python3 scripts/gen-packages.py "$tree" "$target" "$SOURCE_DATE_EPOCH" \
          "$folder/archives" ${homepage:+"$homepage"}) > /dev/null || fail "the packages for $target were not made" ;;
    esac
  done
}

first="$work/one"
second="$work/the-second-build"
passed=("$first")
build "$first"
for target in "${targets[@]}"; do check_program "$first/programs/$target" "$target"; done
if [ "$passes" = 2 ]; then
  passed+=("$second")
  build "$second"
  for target in "${targets[@]}"; do
    cmp "$first/programs/$target" "$second/programs/$target" || fail "two builds for $target differ"
  done
fi
take_macos "${passed[@]}"
pack "$first"
own="$(uname -m)-unknown-linux-musl"
if [ -f "$first/programs/$own" ]; then
  for file in "$first"/archives/*.sbom.cdx.json; do
    "$first/programs/$own" validate "$file" > /dev/null || fail "$(basename "$file") does not meet its schema"
  done
  echo "the SBOM of each program meets its schema"
  python3 "$first/source/scripts/gen-cli-pages.py" --check "$first/programs/$own"
fi
if [ "$passes" = 2 ]; then
  pack "$second"
  for file in "$first"/archives/*; do
    cmp "$file" "$second/archives/$(basename "$file")" || fail "two archives differ"
  done
  echo "two builds in two folders gave the same bytes"
fi

mkdir -p "$out"
cp "$first"/archives/* "$out/"
{
  echo "qnsqy-cbom $version"
  echo "commit $commit"
  rustc --version
  echo "linker for Linux: $(rustc -vV | sed -n 's/^LLVM version: /LLD of LLVM /p')"
  if [ -n "$windows" ]; then echo "linker for Windows: $(x86_64-w64-mingw32-gcc --version | head -1)"; fi
  if [ -n "$macos" ]; then grep '^linker for macOS: ' "$macos/BUILD-INFO.txt"; fi
  if [ "$passes" = 2 ]; then echo "built two times, same bytes"; else echo "built one time: not for a release"; fi
  echo
  echo "SHA-256 of the programs in the archives:"
  for target in "${packed[@]}"; do
    echo "$(sha256sum < "$first/programs/$target" | cut -d' ' -f1)  $(name_of "$target"), $(stat -c %s "$first/programs/$target") bytes"
  done
} > "$out/BUILD-INFO.txt"
if [ -n "$homepage" ]; then
  sum_of() { sha256sum < "$out/qnsqy-cbom-$version-$1" | cut -d' ' -f1; }
  pairs=(homebrew.rb.in:qnsqy-cbom.rb)
  sums=(-e "s|%SHA256_LINUX_X86_64%|$(sum_of linux-x86_64.tar.gz)|"
    -e "s|%SHA256_LINUX_AARCH64%|$(sum_of linux-aarch64.tar.gz)|"
    -e "s|%SHA256_MACOS_X86_64%|$(sum_of macos-x86_64.tar.gz)|"
    -e "s|%SHA256_MACOS_AARCH64%|$(sum_of macos-aarch64.tar.gz)|")
  if [ -n "$windows" ]; then
    pairs+=(scoop.json.in:qnsqy-cbom.json)
    sums+=(-e "s|%SHA256_WINDOWS_X86_64%|$(sum_of windows-x86_64.zip)|")
  fi
  for pair in "${pairs[@]}"; do
    sed -e "s|%VERSION%|$version|g" -e "s|%HOMEPAGE%|$homepage|g" -e "s|%DOWNLOADS%|$downloads|g" \
      "${sums[@]}" "$first/source/packaging/${pair%%:*}" > "$out/${pair##*:}"
    # Four signs at least: %C3%BC in an address is no word of ours.
    if grep -nE '%[A-Z0-9_]{4,}%' "$out/${pair##*:}"; then fail "a word was not filled in: ${pair##*:}"; fi
  done
  if [ -n "$windows" ]; then
    python3 -m json.tool "$out/qnsqy-cbom.json" > /dev/null || fail "the manifest for Scoop is no JSON"
  fi
else
  echo "no addresses were given: no formula for Homebrew${windows:+ and no manifest for Scoop}"
fi
(cd "$out" && sha256sum -- BUILD-INFO.txt qnsqy-cbom* > SHA256SUMS && sha256sum --quiet --check SHA256SUMS)
rm -rf "$work"
cat "$out/BUILD-INFO.txt"
echo
cat "$out/SHA256SUMS"
echo
echo "in $out. Not signed: that is a step of its own, scripts/sign-release.sh"
