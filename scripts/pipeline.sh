#!/usr/bin/env bash
# pipeline.sh: get one fixed version of qnsqy-cbom, check it, and scan with it.
#
# The one script behind action.yml and packaging/gitlab-ci.yml, and usable by
# itself in Jenkins or a plain shell, on Linux, macOS and Windows (Git Bash).
#
# Without a setting it takes the release whose version stands in the folder of
# this script, for the system it runs on. The list of sums of that release has
# to be signed by our key, which lies in the same folder (SIGNING-KEY.asc), and
# the archive has to have the sum on that list. Only then anything of it runs.
# With CBOM_ARCHIVE and CBOM_SHA256 you name the archive and its sum yourself.
#
# Everything is set by variables:
#
#   CBOM_PROGRAM   a program that is there already; nothing is downloaded then
#   CBOM_VERSION   another released version, for example 1.1.0
#   CBOM_ARCHIVE   the address of an archive (https), or its path
#   CBOM_SHA256    the SHA-256 of that archive, from the signed SHA256SUMS
#   CBOM_PATHS     what to scan, one path in each line (default: this folder)
#   CBOM_OUTPUT    the CBOM that is written (default: cbom.cdx.json)
#   CBOM_FORMAT    its format: cyclonedx (the default, version 1.7),
#                  cyclonedx-1.6 or spdx
#   CBOM_SARIF     also write the findings as SARIF to this file
#   CBOM_HTML      also write a report for people to this file
#   CBOM_SUMMARY   also add a report in Markdown to the end of this file
#   CBOM_BASELINE  compare with this earlier CBOM: only new findings count
#   CBOM_FAIL_ON   critical, high, medium, low or info: end with 1 when a
#                  finding is at or above it (default: never)
#   CBOM_POLICY    judge by this policy: cnsa-2.0, cnsa-1.0 (the older list),
#                  or a file
#   CBOM_STRICT    1: end with 3 when the scan left something out
#
# The exit code is that of the scan: 0 done, 1 findings, 2 wrong usage, 3
# something was left out, 5 a file could not be read or written.
set -euo pipefail

fail() { echo "pipeline.sh: $*" >&2; exit 2; }
refuse() { echo "pipeline.sh: $*" >&2; exit 5; }

# The folder of this run, which is removed at its end. It is made here and
# never taken from a variable of the pipeline.
folder=
own_folder() {
  [ -n "$folder" ] || folder="$(mktemp -d)"
  trap 'rm -rf -- "${folder:?}"' EXIT
}

# The scanned code can hold a link with the name of a result. It does not
# choose which file is replaced.
no_link() { # <file that is written>
  local path="${1#"$PWD"/}"
  while [ -n "$path" ]; do
    [ ! -L "$path" ] || refuse "$path is a link: name another file for this result"
    case "$path" in
      /*) return ;;
      */*) path="${path%/*}" ;;
      *) return ;;
    esac
  done
}

fetch() { # <address or path> <file>
  case "$1" in
    https://*)
      if command -v curl > /dev/null; then
        curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
          --retry 3 --max-time 300 --output "$2" -- "$1"
      elif command -v wget > /dev/null; then
        wget -q -T 300 -O "$2" -- "$1"
      else
        fail "neither curl nor wget is here"
      fi || refuse "$1 could not be fetched" ;;
    *://*) fail "nothing is fetched without https: $1" ;;
    *)
      [ -f "$1" ] || refuse "there is no file $1"
      cp -- "$1" "$2" ;;
  esac
}

sum_of() { # <file>
  if command -v sha256sum > /dev/null; then sha256sum < "$1"; else shasum -a 256 < "$1"; fi | cut -d' ' -f1
}

# The end of the name of the archive for this system.
system_of() {
  case "$(uname -s)-$(uname -m)" in
    Linux-x86_64) echo linux-x86_64.tar.gz ;;
    Linux-aarch64 | Linux-arm64) echo linux-aarch64.tar.gz ;;
    Linux-i686 | Linux-i586) echo linux-i686.tar.gz ;;
    Darwin-arm64) echo macos-aarch64.tar.gz ;;
    Darwin-x86_64) echo macos-x86_64.tar.gz ;;
    *_NT-*-x86_64 | *_NT-*-aarch64) echo windows-x86_64.zip ;;
    *) fail "there is no program for $(uname -s) on $(uname -m)" ;;
  esac
}

# Find the archive of a release and its sum, by the signature of the release.
from_release() { # sets archive and sum
  local own version releases key system said list="$folder/SHA256SUMS" keys="$folder/keys"
  own="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
  version="${CBOM_VERSION:-$(sed -n 's/^version = "\(.*\)"$/\1/p' "$own/Cargo.toml" 2> /dev/null || true)}"
  [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "set CBOM_VERSION to a released version, for example 1.1.0"
  releases="${CBOM_RELEASES:-https://github.com/quantumsequrity/qnsqy-cbom/releases/download}/v$version"
  key="${CBOM_KEY:-9518A984D8979C93434978AD596F6BE594A56AF6}"
  system="$(system_of)"
  if ! command -v gpg > /dev/null || [ ! -f "$own/SIGNING-KEY.asc" ]; then
    fail "the signature of the release cannot be checked: gpg or SIGNING-KEY.asc is missing." \
      "Install gpg, or set CBOM_ARCHIVE and CBOM_SHA256"
  fi
  fetch "$releases/SHA256SUMS" "$list"
  fetch "$releases/SHA256SUMS.asc" "$list.asc"
  # Only for this user. Git Bash refuses to change a folder to that later.
  (umask 077 && mkdir "$keys")
  GNUPGHOME="$keys" gpg --batch --quiet --import "$own/SIGNING-KEY.asc" 2> /dev/null || refuse "SIGNING-KEY.asc could not be read"
  said="$(GNUPGHOME="$keys" gpg --batch --status-fd 1 --verify "$list.asc" "$list" 2> /dev/null || true)"
  grep -q "^\[GNUPG:\] VALIDSIG .*$key[[:space:]]*\$" <<< "$said" || refuse "the list of sums of version $version is not signed by our key"
  # GOODSIG: a signature of a key that is neither revoked nor expired.
  grep -q '^\[GNUPG:\] GOODSIG ' <<< "$said" ||
    refuse "the key that signed version $version was taken back or has expired: use a newer version"
  echo "version $version: the signature of the release is right"
  archive="$releases/qnsqy-cbom-$version-$system"
  sum="$(sed -n "s/^\([0-9a-f]\{64\}\)  qnsqy-cbom-$version-$system\$/\1/p" "$list")"
  [ -n "$sum" ] || refuse "version $version has no archive for this system ($system)"
}

program="${CBOM_PROGRAM:-}"
if [ -z "$program" ]; then
  archive="${CBOM_ARCHIVE:-}"
  sum="${CBOM_SHA256:-}"
  own_folder
  if [ -z "$archive" ]; then
    [ -z "$sum" ] || fail "CBOM_SHA256 is set, and CBOM_ARCHIVE is not: set both, or none"
    from_release
  fi
  [[ "$sum" =~ ^[0-9a-f]{64}$ ]] || fail "set CBOM_SHA256 to the sum of the archive, from SHA256SUMS"
  fetch "$archive" "$folder/archive"
  found="$(sum_of "$folder/archive")"
  if [ "$found" != "$sum" ]; then
    echo "pipeline.sh: the archive is not the one that was asked for" >&2
    echo "  asked for: $sum" >&2
    echo "  got:       $found" >&2
    exit 5
  fi
  mkdir "$folder/tool"
  case "$archive" in
    *.zip | *.ZIP)
      mkdir "$folder/unpacked"
      # Git Bash has no unzip. The tar of Windows itself reads a zip.
      if command -v unzip > /dev/null; then
        unzip -q "$folder/archive" -d "$folder/unpacked"
      else
        "${SYSTEMROOT:-C:/Windows}/System32/tar.exe" -xf "$folder/archive" -C "$folder/unpacked"
      fi
      mv "$folder/unpacked"/*/* "$folder/tool/"
      program="$folder/tool/qnsqy-cbom.exe" ;;
    *)
      tar -xzf "$folder/archive" -C "$folder/tool" --strip-components=1 --no-same-owner
      program="$folder/tool/qnsqy-cbom" ;;
  esac
fi
[ -x "$program" ] || fail "$program is no program"

for file in "${CBOM_OUTPUT:-cbom.cdx.json}" "${CBOM_SARIF:-}" "${CBOM_HTML:-}" "${CBOM_SUMMARY:-}"; do
  no_link "$file"
done
arguments=(scan --quiet --force --output "${CBOM_OUTPUT:-cbom.cdx.json}" --format "${CBOM_FORMAT:-cyclonedx}")
[ -z "${CBOM_SARIF:-}" ] || arguments+=(--write "sarif=$CBOM_SARIF")
[ -z "${CBOM_HTML:-}" ] || arguments+=(--write "html=$CBOM_HTML")
report=
if [ -n "${CBOM_SUMMARY:-}" ]; then
  own_folder
  report="$folder/report.md"
  arguments+=(--write "markdown=$report")
fi
[ -z "${CBOM_BASELINE:-}" ] || arguments+=(--baseline "$CBOM_BASELINE")
[ -z "${CBOM_FAIL_ON:-}" ] || arguments+=(--fail-on "$CBOM_FAIL_ON")
[ -z "${CBOM_POLICY:-}" ] || arguments+=(--policy "$CBOM_POLICY")
[ "${CBOM_STRICT:-0}" != 1 ] || arguments+=(--strict)
arguments+=(--)
while IFS= read -r path; do
  [ -z "$path" ] || arguments+=("$path")
done <<< "${CBOM_PATHS:-.}"

# The page of a run on GitHub takes up to 1 MiB. Whole lines are kept.
summary() {
  local most="${CBOM_SUMMARY_BYTES:-900000}"
  if [ "$(wc -c < "$report")" -le "$most" ]; then
    cat "$report"
  else
    head -c "$most" "$report" | sed '$d'
    printf '\nThe report goes on in the CBOM, %s.\n' "${CBOM_OUTPUT:-cbom.cdx.json}"
  fi
}

"$program" --version
code=0
"$program" "${arguments[@]}" || code=$?
if [ -n "$report" ] && [ -s "$report" ] && ! summary >> "$CBOM_SUMMARY"; then
  echo "pipeline.sh: the report could not be added to $CBOM_SUMMARY" >&2
  # What the scan has found counts more.
  [ "$code" != 0 ] || code=5
fi
case "$code" in
  0) echo "done: ${CBOM_OUTPUT:-cbom.cdx.json}" ;;
  1) echo "there are findings at or above ${CBOM_FAIL_ON:-the limit}: see ${CBOM_OUTPUT:-cbom.cdx.json}" ;;
  3) echo "something was left out of the scan: see ${CBOM_OUTPUT:-cbom.cdx.json}" ;;
esac
exit "$code"
