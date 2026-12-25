#!/usr/bin/env bash
# pipeline-check.sh: try scripts/pipeline.sh and the completion for bash.
#
# Makes an archive of the given program in a temporary folder and runs the
# script the way a pipeline does: with the right sum and with a wrong one,
# with an earlier list, with paths that have a space. No network is used.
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
