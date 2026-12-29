#!/usr/bin/env bash
# pipeline-check.sh: try scripts/pipeline.sh and the completion for bash.
#
# Makes an archive of the given program in a temporary folder and runs the
# script the way a pipeline does: with the right sum and with a wrong one,
# by the version alone, with an earlier list, with paths that have a space. The
# signature of a release is tried with a key that is made here and thrown away.
# No network is used.
#
# Usage: scripts/pipeline-check.sh <program>
set -uo pipefail

program="$(readlink -f "${1:?usage: pipeline-check.sh <program>}")"
root="$(dirname "$(dirname "$(readlink -f "$0")")")"
work="$(mktemp -d)"
trap 'rm -rf -- "${work:?}"' EXIT
passed=0 failed=0
ok() { # <what> <0 when it is right>
  if [ "$2" = 0 ]; then passed=$((passed + 1)); else failed=$((failed + 1)); echo "FAIL: $1"; fi
}
is() { [ "$1" = "$2" ]; echo $?; }

mkdir -p "$work/qnsqy-cbom-x" "$work/a repo/more files"
cp "$program" "$work/qnsqy-cbom-x/qnsqy-cbom"
tar -czf "$work/archive.tar.gz" -C "$work" qnsqy-cbom-x
sum="$(sha256sum < "$work/archive.tar.gz" | cut -d' ' -f1)"
cd "$work/a repo" || exit 1
printf 'Ciphers aes256-ctr\nMACs hmac-md5\n' > "more files/sshd_config"
printf 'import hashlib\nx = hashlib.md5(b"a")\n' > a.py
run() { env -u CBOM_PROGRAM "$@" bash "$root/scripts/pipeline.sh" > "$work/said" 2>&1; echo $?; }
says() { grep -qF -- "$1" "$work/said"; echo $?; }

ok "a scan with the archive and its sum" "$(is "$(run CBOM_ARCHIVE="$work/archive.tar.gz" CBOM_SHA256="$sum" \
  CBOM_SARIF=found.sarif CBOM_HTML=found.html)" 0)"
"$program" validate cbom.cdx.json > /dev/null 2>&1; ok "the CBOM meets its schema" $?
"$program" validate found.sarif > /dev/null 2>&1; ok "the SARIF file meets its schema" $?
[ -s found.html ]; ok "the report for people is there" $?
rm -f cbom.cdx.json
ok "an archive with another sum is refused" "$(is "$(run CBOM_ARCHIVE="$work/archive.tar.gz" \
  CBOM_SHA256="$(printf '0%.0s' {1..64})")" 5)"
[ ! -e cbom.cdx.json ]; ok "nothing of a refused archive has run" $?
ok "no sum, no run" "$(is "$(run CBOM_ARCHIVE="$work/archive.tar.gz")" 2)"
ok "an address without https is refused" "$(is "$(run CBOM_ARCHIVE=http://example.invalid/x.tar.gz CBOM_SHA256="$sum")" 2)"
# On Windows the archive is a zip, and Git Bash has no unzip. The tar of Windows
# reads it: here a small script stands in its place.
mkdir -p "$work/windows/System32" "$work/without-unzip"
cp "$program" "$work/qnsqy-cbom-x/qnsqy-cbom.exe"
(cd "$work" && python3 -m zipfile -c archive.zip qnsqy-cbom-x)
printf '%s\n' '#!/bin/sh' '[ "$1 $3" = "-xf -C" ] && python3 -m zipfile -e "$2" "$4" && chmod +x "$4"/*/*.exe' > "$work/windows/System32/tar.exe"
chmod +x "$work/windows/System32/tar.exe"
for tool in bash cat chmod cp cut dirname env grep head mkdir mktemp mv python3 rm sed sh sha256sum uname wc; do
  ln -s "$(command -v "$tool")" "$work/without-unzip/$tool"
done
rm -f cbom.cdx.json
ok "a zip is unpacked without unzip" "$(is "$(run PATH="$work/without-unzip" SYSTEMROOT="$work/windows" \
  CBOM_ARCHIVE="$work/archive.zip" CBOM_SHA256="$(sha256sum < "$work/archive.zip" | cut -d' ' -f1)")" 0)"
[ -s cbom.cdx.json ]; ok "and its program scans" $?

# A release by its version: the list of sums has to be signed by the key that
# lies beside the script, and the archive has to be on that list.
case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) system=linux-x86_64 ;;
  Linux-aarch64) system=linux-aarch64 ;;
  Darwin-arm64) system=macos-aarch64 ;;
  Darwin-x86_64) system=macos-x86_64 ;;
  *) system= ;;
esac
if [ -n "$system" ] && command -v gpg > /dev/null; then
  copy="$work/action"
  mkdir -p "$copy/scripts" "$work/releases/v7.8.9"
  cp "$root/scripts/pipeline.sh" "$copy/scripts/"
  printf 'version = "7.8.9"\n' > "$copy/Cargo.toml"
  export GNUPGHOME="$work/keys"
  mkdir -m 700 "$GNUPGHOME"
  make_key() { # <name>: a key for this check, without a password
    gpg --batch --quiet --passphrase '' --quick-generate-key "$1" ed25519 sign never 2> /dev/null
    gpg --batch --with-colons --list-keys "$1" | awk -F: '$1 == "fpr" { print $10; exit }'
  }
  right="$(make_key right@example.invalid)"
  wrong="$(make_key wrong@example.invalid)"
  gpg --batch --armor --export "$right" > "$copy/SIGNING-KEY.asc"
  name="qnsqy-cbom-7.8.9-$system.tar.gz"
  cp "$work/archive.tar.gz" "$work/releases/v7.8.9/$name"
  release() { # <key> <sum>: the list of sums, signed
    printf '%s  %s\n' "$2" "$name" > "$work/releases/v7.8.9/SHA256SUMS"
    rm -f "$work/releases/v7.8.9/SHA256SUMS.asc"
    gpg --batch --quiet --local-user "$1" --armor --detach-sign "$work/releases/v7.8.9/SHA256SUMS"
  }
  by_version() { # [more settings]: the exit code
    env -u CBOM_PROGRAM -u CBOM_ARCHIVE -u CBOM_SHA256 -u GNUPGHOME CBOM_KEY="$right" CBOM_RELEASES="$work/releases" \
      "$@" bash "$copy/scripts/pipeline.sh" > "$work/said" 2>&1
    echo $?
  }
  rm -f cbom.cdx.json
  release "$right" "$sum"
  ok "without any setting it takes the version of its own folder" "$(is "$(by_version)" 0)"
  ok "it says that the signature was checked" "$(says 'the signature of the release is right')"
  [ -s cbom.cdx.json ]; ok "and scans" $?
  rm -f cbom.cdx.json
  ok "a version that is not there is an error" "$(is "$(by_version CBOM_VERSION=7.8.8)" 5)"
  ok "a version of another form is refused" "$(is "$(by_version CBOM_VERSION=../7.8.9)" 2)"
  release "$right" "$(printf '0%.0s' {1..64})"
  ok "an archive that is not the one on the signed list is refused" "$(is "$(by_version)" 5)"
  release "$wrong" "$sum"
  ok "a list that another key has signed is refused" "$(is "$(by_version)" 5)"
  # The same key, after we have taken it back.
  release "$right" "$sum"
  cp "$copy/SIGNING-KEY.asc" "$work/kept.asc"
  sed 's/^:-----BEGIN/-----BEGIN/' "$GNUPGHOME/openpgp-revocs.d/$right.rev" > "$work/taken-back.asc"
  gpg --batch --quiet --import "$work/taken-back.asc" 2> /dev/null
  gpg --batch --armor --export "$right" > "$copy/SIGNING-KEY.asc"
  ok "a list signed by a key that was taken back is refused" "$(is "$(by_version)" 5)"
  ok "and it says why" "$(says 'taken back or has expired')"
  cp "$work/kept.asc" "$copy/SIGNING-KEY.asc"
  export GNUPGHOME="$work/keys-2"
  mkdir -m 700 "$GNUPGHOME"
  right="$(make_key again@example.invalid)"
  gpg --batch --armor --export "$right" > "$copy/SIGNING-KEY.asc"
  release "$right" "$sum"
  ok "a new key of ours is taken" "$(is "$(by_version)" 0)"
  rm -f cbom.cdx.json
  printf '\n' >> "$work/releases/v7.8.9/SHA256SUMS"
  ok "a list that was changed after it was signed is refused" "$(is "$(by_version)" 5)"
  release "$right" "$sum"
  rm "$work/releases/v7.8.9/SHA256SUMS.asc"
  ok "a list without a signature is refused" "$(is "$(by_version)" 5)"
  [ ! -e cbom.cdx.json ]; ok "nothing of a refused release has run" $?
  release "$right" "$sum"
  ok "a sum without an archive is an error in the call" "$(is "$(by_version CBOM_SHA256="$sum")" 2)"
  mkdir "$work/bin"
  for tool in bash env dirname readlink uname sed mktemp rm grep; do ln -s "$(command -v "$tool")" "$work/bin/$tool"; done
  ok "without gpg it stops" "$(is "$(by_version PATH="$work/bin")" 2)"
  ok "and says what to do" "$(says 'CBOM_ARCHIVE and CBOM_SHA256')"
  gpgconf --kill all 2> /dev/null
  unset GNUPGHOME
else
  echo "not tried here: a release by its version (it needs gpg)"
fi
# The report for the page of a run on GitHub.
: > "$work/summary.md"
ok "a scan with a summary" "$(is "$(run CBOM_PROGRAM="$program" CBOM_SUMMARY="$work/summary.md")" 0)"
grep -q '^# Cryptography inventory' "$work/summary.md"; ok "the summary holds the report" $?
ok "a summary that is too long is cut" "$(is "$(run CBOM_PROGRAM="$program" CBOM_SUMMARY="$work/short.md" CBOM_SUMMARY_BYTES=700)" 0)"
[ "$(wc -c < "$work/short.md")" -le 900 ] && grep -q 'The report goes on in the CBOM' "$work/short.md"; ok "and says so" $?
# A summary that cannot be written does not hide what the scan has found.
mkdir "$work/a folder"
ok "a summary that cannot be written is an error" "$(is "$(run CBOM_PROGRAM="$program" CBOM_SUMMARY="$work/a folder")" 5)"
ok "and it says which one" "$(says "could not be added to $work/a folder")"
printf '\3757zXZ\0' > left.xz
ok "what the scan says counts more than that" "$(is "$(run CBOM_PROGRAM="$program" CBOM_SUMMARY="$work/a folder" \
  CBOM_STRICT=1)" 3)"
rm left.xz
# A variable that the pipeline has for itself.
mkdir kept
echo precious > kept/work.txt
ok "a variable named folder does no harm" "$(is "$(run folder=kept CBOM_PROGRAM="$program" CBOM_SUMMARY="$work/summary.md")" 0)"
[ -f kept/work.txt ]; ok "the folder that it names is still there" $?
# The scanned code can hold a link with the name of a result. It does not
# choose which file is replaced.
echo mine > "$work/mine"
rm -f cbom.cdx.json
ln -s "$work/mine" cbom.cdx.json
ok "a result is not written through a link" "$(is "$(run CBOM_PROGRAM="$program")" 5)"
ok "and it says which one" "$(says 'cbom.cdx.json is a link')"
rm cbom.cdx.json
ln -s "$work" elsewhere
for place in elsewhere/mine ./elsewhere/mine "$PWD/elsewhere/mine"; do
  ok "nor through a folder that is a link: $place" "$(is "$(run CBOM_PROGRAM="$program" CBOM_SARIF="$place")" 5)"
done
ok "nor a report for people" "$(is "$(run CBOM_PROGRAM="$program" CBOM_HTML=elsewhere/mine)" 5)"
ok "nor the summary" "$(is "$(run CBOM_PROGRAM="$program" CBOM_SUMMARY=elsewhere/mine)" 5)"
[ "$(cat "$work/mine")" = mine ]; ok "the file behind the links is as it was" $?
rm elsewhere
ok "--fail-on ends with 1" "$(is "$(run CBOM_PROGRAM="$program" CBOM_FAIL_ON=medium)" 1)"
cp cbom.cdx.json baseline.json
ok "what an earlier list has does not count" "$(is "$(run CBOM_PROGRAM="$program" CBOM_FAIL_ON=low \
  CBOM_BASELINE=baseline.json)" 0)"
printf 'y = hashlib.new("md4")\n' >> a.py
ok "what is new does" "$(is "$(run CBOM_PROGRAM="$program" CBOM_FAIL_ON=medium CBOM_BASELINE=baseline.json)" 1)"
ok "two paths, one with a space" "$(is "$(run CBOM_PROGRAM="$program" CBOM_OUTPUT=two.json \
  CBOM_PATHS=$'a.py\nmore files')" 0)"
grep -q '"location": "[^"]*sshd_config"' two.json && grep -q '"location": "[^"]*a.py"' two.json
ok "both paths were scanned" $?
ok "CycloneDX 1.6" "$(is "$(run CBOM_PROGRAM="$program" CBOM_OUTPUT=old.json CBOM_FORMAT=cyclonedx-1.6)" 0)"
grep -q '"specVersion": "1.6"' old.json; ok "it is 1.6" $?
ok "a value is no part of the script" "$(is "$(run CBOM_PROGRAM="$program" CBOM_OUTPUT='$(touch hit).json')" 0)"
[ ! -e hit ]; ok "nothing in a value was run" $?

# The completion: what is offered for a line that is begun.
# shellcheck source=/dev/null
. "$root/packaging/completions/qnsqy-cbom.bash"
offers() { # <what is expected, in the order offered> <words of the line ...>
  local want="$1"
  shift
  COMP_WORDS=("$@")
  COMP_CWORD=$(($# - 1))
  COMPREPLY=()
  _qnsqy_cbom 2> /dev/null
  ok "completion of: $*" "$(is "${COMPREPLY[*]}" "$want")"
}
offers "scan" qnsqy-cbom sc
offers "high" qnsqy-cbom scan --fail-on h
offers "sarif" qnsqy-cbom scan --format sa
offers "html=" qnsqy-cbom scan --write h
offers "spdx-2.3 spdx-3.0.1" qnsqy-cbom validate --schema sp
offers "plan" qnsqy-cbom help pl
offers "" qnsqy-cbom scan --max-files ""

echo "pipeline: $passed passed, $failed failed"
[ "$failed" = 0 ]
