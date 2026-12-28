#!/usr/bin/env bash
# npm-check.sh: install the packages of scripts/gen-npm.py and try them.
#
# Installs them from their files into an empty folder, then looks that the
# program runs and passes on its exit codes, its standard input and a signal,
# and that a program that was changed, one that is missing and a system that is
# not Linux end with a clear text. Nothing is published.
#
# Usage: scripts/npm-check.sh <folder that gen-npm.py made>
# Needs node and npm, on Linux on 64-bit Intel, AMD or ARM.
set -uo pipefail

packages="$(readlink -f "${1:?usage: npm-check.sh <folder that gen-npm.py made>}")"
case "$(uname -m)" in x86_64) own=linux-x64 ;; aarch64) own=linux-arm64 ;; *) echo "not a processor of the packages"; exit 2 ;; esac
work="$(mktemp -d)"
trap 'rm -rf -- "${work:?}"' EXIT
export HOME="$work/home" npm_config_cache="$work/cache" npm_config_update_notifier=false npm_config_fund=false npm_config_audit=false
mkdir -p "$HOME" "$work/files" "$work/prefix"
passed=0 failed=0
say() { if [ "$2" = 0 ]; then echo "ok   $1"; passed=$((passed + 1)); else echo "FAIL $1"; failed=$((failed + 1)); fi; }

for part in "$own" main; do (cd "$packages/$part" && npm pack --silent --pack-destination "$work/files") > /dev/null || exit 1; done
version="$(node -p "require('$packages/main/package.json').version")"
npm install --silent --global --prefix "$work/prefix" "$work"/files/*.tgz > "$work/log" 2>&1
say "npm installs it" $?
node -e "process.exit(Object.keys(require('$packages/main/package.json').scripts || {}).length)"
say "no script runs while npm installs it" $?
tool="$work/prefix/bin/qnsqy-cbom"
[ "$("$tool" --version)" = "qnsqy-cbom $version" ]
say "the program runs" $?
[ -e "$work/prefix/share/man/man1/qnsqy-cbom.1" ]
say "the manual page is there" $?

mkdir "$work/scan" && printf 'Ciphers 3des-cbc\n' > "$work/scan/sshd_config"
"$tool" scan "$work/scan" --quiet --output "$work/out.json" && "$tool" validate "$work/out.json" > /dev/null
say "a scan writes a CBOM that meets its schema" $?
"$tool" scan "$work/scan" --quiet --fail-on high > /dev/null 2>&1; [ $? = 1 ]
say "exit code 1 comes through" $?
"$tool" no-such-command > /dev/null 2>&1; [ $? = 2 ]
say "exit code 2 comes through" $?
hello='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"check","version":"1"}}}'
printf '%s\n' "$hello" | timeout 20 "$tool" mcp --root "$work/scan" 2> /dev/null | head -1 | grep -q '"serverInfo"'
say "the server for AI agents answers" $?
sleep 30 | "$tool" mcp --root "$work/scan" > /dev/null 2>&1 &
sleep 1; shim="$(pgrep -f "^node .*$work/prefix/bin/qnsqy-cbom mcp" | head -1)"; program="$(pgrep -P "${shim:-0}" | head -1)"
kill -TERM "${shim:-0}" 2> /dev/null; sleep 1
[ -n "$program" ] && ! kill -0 "$program" 2> /dev/null
say "a signal ends the program too" $?

inside="$work/prefix/lib/node_modules"
place="$(find "$inside" -type d -path "*@quantumsequrity/qnsqy-cbom-$own" | head -1)"
cp "$place/qnsqy-cbom" "$work/kept" && printf 'x' >> "$place/qnsqy-cbom"
text="$("$tool" --version 2>&1)"; [ $? = 70 ] && grep -q 'not the program of this release' <<< "$text"
say "a program that was changed is not started" $?
rm -f "$place/qnsqy-cbom" && ln -s /bin/true "$place/qnsqy-cbom"
"$tool" --version > /dev/null 2>&1; [ $? = 70 ]
say "another program in its place is not started" $?
rm -rf -- "${place:?}"
text="$("$tool" --version 2>&1)"; [ $? = 70 ] && grep -q 'is missing' <<< "$text"
say "a missing program is named, with what to do" $?
text="$(node -e "Object.defineProperty(process,'platform',{value:'darwin'}); require('$packages/main/qnsqy-cbom.js')" 2>&1)"; [ $? = 70 ] && grep -q 'docker run' <<< "$text"
say "on another system it names the container image" $?
echo; echo "$passed passed, $failed failed"
[ "$failed" = 0 ]
