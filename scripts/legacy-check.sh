#!/usr/bin/env bash
# legacy-check.sh: old keys, old files and old settings, each scanned alone,
# compared with what is expected of the tool today.
#
# 122 things: 82 old ones (keys, keystores, messages, settings, ways to write
# text, archives, source code) and 40 settings files of programs in wide use
# with old values in them. scripts/legacy-expected.tsv holds one line for each:
#
#   found    the tool reads it and reports every finding listed there
#   part     the tool reports it, and reads it in part or not at all
#   listed   the tool says that it met it and does not read it
#   missed   the tool says nothing about it
#
# The table says what the tool did when it was written.
# The check fails when the tool gets less far with a thing than the table says,
# so that nothing found today is lost. When it gets further, it says so, and
# --update moves the table up. The table is never moved down by this script.
#
# Every key is made at run time in a new temporary folder that is removed at
# the end. No key is printed and nothing is kept.
#
# Usage: scripts/legacy-check.sh <path to the qnsqy-cbom program> [--update]
set -euo pipefail

bin="${1:?usage: legacy-check.sh <qnsqy-cbom program> [--update]}"
[ -x "$bin" ] || { echo "not a program: $bin"; exit 2; }
case "${2:-}" in "" | --update) ;; *) echo "unknown option: $2"; exit 2 ;; esac
here="$(dirname "$(readlink -f "$0")")"

work="$(mktemp -d "${TMPDIR:-/tmp}/qnsqy-cbom-legacy.XXXXXX")"
cleanup() {
  if command -v gpgconf > /dev/null 2>&1; then
    GNUPGHOME="$work/gnupg" gpgconf --kill all > /dev/null 2>&1 || true
  fi
  rm -rf "$work"
}
trap cleanup EXIT

python3 -B "$here/legacy-files.py" make "$work"
python3 -B "$here/legacy-files.py" judge "$(readlink -f "$bin")" "$work" ${2:+"$2"}
