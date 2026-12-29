#!/usr/bin/env bash
# npm-check.sh: install the packages of scripts/gen-npm.py and try them.
#
# Installs them from their files into an empty folder, then looks that the
# program runs and passes on its exit codes, its standard input and a signal,
# and that a program that was changed, one that is missing and a system without
# a program end with a clear text. Nothing is published.
#
# Usage: scripts/npm-check.sh <folder that gen-npm.py made>
# Needs node and npm, on Linux, macOS or Windows (in Git Bash).
set -uo pipefail

packages="$(cd "${1:?usage: npm-check.sh <folder that gen-npm.py made>}" && pwd -P)" || exit 2
work="$(cd "$(mktemp -d)" && pwd -P)"
trap 'rm -rf -- "${work:?}"' EXIT
windows=
case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) own=linux-x64 ;;
  Linux-aarch64) own=linux-arm64 ;;
  Darwin-arm64) own=darwin-arm64 ;;
  Darwin-x86_64) own=darwin-x64 ;;
  MINGW* | MSYS*) own=win32-x64 windows=yes ;;
  *) echo "there is no package for this system"; exit 2 ;;
esac
program=qnsqy-cbom
if [ -n "$windows" ]; then
  # Names that node understands as well as this shell.
  packages="$(cygpath -m "$packages")" work="$(cygpath -m "$work")" program=qnsqy-cbom.exe
fi
export HOME="$work/home" npm_config_cache="$work/cache" npm_config_update_notifier=false npm_config_fund=false npm_config_audit=false
mkdir -p "$HOME" "$work/files" "$work/prefix"
passed=0 failed=0
say() { if [ "$2" = 0 ]; then echo "ok   $1"; passed=$((passed + 1)); else echo "FAIL $1"; failed=$((failed + 1)); fi; }

count="$(node -p "const p = require('$packages/main/package.json'); Object.entries(p.optionalDependencies).filter(([n, v]) => v === p.version).length")"
[ "$count" = 5 ]
say "it asks for the packages of five systems, in its own version" $?
for part in "$own" main; do (cd "$packages/$part" && npm pack --silent --pack-destination "$work/files") > /dev/null || exit 1; done
version="$(node -p "require('$packages/main/package.json').version")"
npm install --silent --global --prefix "$work/prefix" "$work"/files/*.tgz > "$work/log" 2>&1
say "npm installs it" $?
node -e "process.exit(Object.keys(require('$packages/main/package.json').scripts || {}).length)"
say "no script runs while npm installs it" $?
if [ -n "$windows" ]; then
  tool="$work/prefix/qnsqy-cbom" inside="$work/prefix/node_modules"
else
  tool="$work/prefix/bin/qnsqy-cbom" inside="$work/prefix/lib/node_modules"
fi
[ "$("$tool" --version)" = "qnsqy-cbom $version" ]
say "the program runs" $?
if [ -z "$windows" ]; then
  [ -e "$work/prefix/share/man/man1/qnsqy-cbom.1" ]
  say "the manual page is there" $?
fi

mkdir "$work/scan" && printf 'Ciphers 3des-cbc\n' > "$work/scan/sshd_config"
"$tool" scan "$work/scan" --quiet --output "$work/out.json" && "$tool" validate "$work/out.json" > /dev/null
say "a scan writes a CBOM that meets its schema" $?
"$tool" scan "$work/scan" --quiet --fail-on high > /dev/null 2>&1; [ $? = 1 ]
say "exit code 1 comes through" $?
"$tool" no-such-command > /dev/null 2>&1; [ $? = 2 ]
say "exit code 2 comes through" $?
hello='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"check","version":"1"}}}'
printf '%s\n' "$hello" | "$tool" mcp --root "$work/scan" 2> /dev/null | head -1 | grep -q '"serverInfo"'
say "the server for AI agents answers" $?
if [ -z "$windows" ]; then
  sleep 30 | "$tool" mcp --root "$work/scan" > /dev/null 2>&1 &
  sleep 1; shim="$(pgrep -f "^[^ ]*node .*$work/prefix/bin/qnsqy-cbom mcp" | head -1)"; child="$(pgrep -P "${shim:-0}" | head -1)"
  if [ -n "$shim" ]; then kill -TERM "$shim"; sleep 1; fi
  [ -n "$child" ] && ! kill -0 "$child" 2> /dev/null
  say "a signal ends the program too" $?
fi

place="$(find "$inside" -type d -path "*@quantumsequrity/qnsqy-cbom-$own" | head -1)"
printf 'x' >> "${place:?}/${program:?}"
text="$("$tool" --version 2>&1)"; [ $? = 70 ] && grep -q 'not the program of this release' <<< "$text"
say "a program that was changed is not started" $?
if [ -z "$windows" ]; then
  rm -f -- "${place:?}/${program:?}" && ln -s /usr/bin/true "${place:?}/${program:?}"
  "$tool" --version > /dev/null 2>&1; [ $? = 70 ]
  say "another program in its place is not started" $?
fi
rm -rf -- "${place:?}"
text="$("$tool" --version 2>&1)"; [ $? = 70 ] && grep -q 'is missing' <<< "$text"
say "a missing program is named, with what to do" $?
text="$(node -e "Object.defineProperty(process,'platform',{value:'aix'}); require('$packages/main/qnsqy-cbom.js')" 2>&1)"; [ $? = 70 ] && grep -q 'docker run' <<< "$text"
say "on another system it names the container image" $?
echo; echo "$passed passed, $failed failed"
[ "$failed" = 0 ]
