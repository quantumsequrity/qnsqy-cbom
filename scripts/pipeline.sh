#!/usr/bin/env bash
# pipeline.sh: get one fixed version of qnsqy-cbom, check it, and scan with it.
#
# The one script behind action.yml and packaging/gitlab-ci.yml, and usable by
# itself in Jenkins or a plain shell. What it downloads is compared with a sum
# that you state, before anything of it runs. Everything is set by variables:
#
#   CBOM_PROGRAM   a program that is there already; nothing is downloaded then
#   CBOM_ARCHIVE   the address of the archive for Linux (https), or its path
#   CBOM_SHA256    the SHA-256 of that archive, from the signed SHA256SUMS
#   CBOM_PATHS     what to scan, one path in each line (default: this folder)
#   CBOM_OUTPUT    the CBOM that is written (default: cbom.cdx.json)
#   CBOM_FORMAT    its format: cyclonedx (the default, version 1.7),
#                  cyclonedx-1.6 or spdx
#   CBOM_SARIF     also write the findings as SARIF to this file
#   CBOM_HTML      also write a report for people to this file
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

program="${CBOM_PROGRAM:-}"
if [ -z "$program" ]; then
  archive="${CBOM_ARCHIVE:-}"
  sum="${CBOM_SHA256:-}"
  [ -n "$archive" ] || fail "set CBOM_ARCHIVE to the archive for Linux, or CBOM_PROGRAM to a program"
  [[ "$sum" =~ ^[0-9a-f]{64}$ ]] || fail "set CBOM_SHA256 to the sum of the archive, from SHA256SUMS"
  folder="$(mktemp -d)"
  trap 'rm -rf -- "${folder:?}"' EXIT
  case "$archive" in
    https://*)
      if command -v curl > /dev/null; then
        curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
          --max-time 300 --output "$folder/archive.tar.gz" -- "$archive"
      elif command -v wget > /dev/null; then
        wget -q -T 300 -O "$folder/archive.tar.gz" -- "$archive"
      else
        fail "neither curl nor wget is here"
      fi ;;
    *://*) fail "the archive is not fetched without https" ;;
    *)
      [ -f "$archive" ] || fail "there is no file $archive"
      cp -- "$archive" "$folder/archive.tar.gz" ;;
  esac
  found="$(sha256sum < "$folder/archive.tar.gz" | cut -d' ' -f1)"
  if [ "$found" != "$sum" ]; then
    echo "pipeline.sh: the archive is not the one that was asked for" >&2
    echo "  asked for: $sum" >&2
    echo "  got:       $found" >&2
    exit 5
  fi
  mkdir "$folder/tool"
  tar -xzf "$folder/archive.tar.gz" -C "$folder/tool" --strip-components=1 --no-same-owner
  program="$folder/tool/qnsqy-cbom"
fi
[ -x "$program" ] || fail "$program is no program"

arguments=(scan --quiet --force --output "${CBOM_OUTPUT:-cbom.cdx.json}" --format "${CBOM_FORMAT:-cyclonedx}")
[ -z "${CBOM_SARIF:-}" ] || arguments+=(--write "sarif=$CBOM_SARIF")
[ -z "${CBOM_HTML:-}" ] || arguments+=(--write "html=$CBOM_HTML")
[ -z "${CBOM_BASELINE:-}" ] || arguments+=(--baseline "$CBOM_BASELINE")
[ -z "${CBOM_FAIL_ON:-}" ] || arguments+=(--fail-on "$CBOM_FAIL_ON")
[ -z "${CBOM_POLICY:-}" ] || arguments+=(--policy "$CBOM_POLICY")
[ "${CBOM_STRICT:-0}" != 1 ] || arguments+=(--strict)
arguments+=(--)
while IFS= read -r path; do
  [ -z "$path" ] || arguments+=("$path")
done <<< "${CBOM_PATHS:-.}"

"$program" --version
code=0
"$program" "${arguments[@]}" || code=$?
case "$code" in
  0) echo "done: ${CBOM_OUTPUT:-cbom.cdx.json}" ;;
  1) echo "there are findings at or above ${CBOM_FAIL_ON:-the limit}: see ${CBOM_OUTPUT:-cbom.cdx.json}" ;;
  3) echo "something was left out of the scan: see ${CBOM_OUTPUT:-cbom.cdx.json}" ;;
esac
exit "$code"
