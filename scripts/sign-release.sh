#!/usr/bin/env bash
# sign-release.sh: sign the list of sums of a release. For a maintainer.
#
# Run it by hand, at a terminal, after scripts/build-release.sh and after a
# look at what it built. It checks the sums again, shows them, and asks. Then
# GnuPG signs SHA256SUMS with the key that you name. One signature covers
# every archive, since the list holds the sum of each.
#
# It makes no key, reads no key file, and publishes nothing. No other script
# and no automatic test runs it.
#
# Usage: scripts/sign-release.sh <release folder> <key: its full fingerprint>
set -euo pipefail

folder="${1:?usage: sign-release.sh <release folder> <fingerprint of the key>}"
key="${2:?usage: sign-release.sh <release folder> <fingerprint of the key>}"
[[ "$key" =~ ^[0-9A-Fa-f]{40}([0-9A-Fa-f]{24})?$ ]] || { echo "give the full fingerprint of the key"; exit 2; }
if [ ! -t 0 ] || [ ! -t 1 ]; then
  echo "refused: a person at a terminal signs a release, never a script"
  exit 2
fi
cd "$folder"
sha256sum --check SHA256SUMS
grep -q '^built two times, same bytes$' BUILD-INFO.txt || { echo "refused: this is a quick build, not a release"; exit 1; }
[ ! -e SHA256SUMS.asc ] || { echo "refused: SHA256SUMS.asc exists"; exit 1; }
echo
cat BUILD-INFO.txt SHA256SUMS
echo
read -r -p "Sign this list with the key $key? Type yes: " answer
[ "$answer" = yes ] || { echo "not signed"; exit 1; }
gpg --local-user "$key" --armor --detach-sign --output SHA256SUMS.asc SHA256SUMS
gpg --verify SHA256SUMS.asc SHA256SUMS
echo "signed: SHA256SUMS.asc. Publishing it is a step of its own."
