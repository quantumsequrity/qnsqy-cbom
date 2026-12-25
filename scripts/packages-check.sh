#!/usr/bin/env bash
# packages-check.sh: install the packages in real systems, and remove them.
#
# For each image that is on this computer: install the package as a user of
# that system would, without a network; call the program, its manual page and
# its completion; ask the package tool whether every file is as it was packed;
# remove the package and look that nothing is left. Also build the image of the
# Containerfile and scan with it. Nothing is downloaded: an image that is not
# here is left out, and that is said.
#
# Usage: scripts/packages-check.sh <folder with the packages> <unpacked archive for Linux>
# Needs podman. The images: PACKAGE_IMAGES, or the list below.
set -uo pipefail

packages="$(readlink -f "${1:?usage: packages-check.sh <folder with the packages> <unpacked archive>}")"
tree="$(readlink -f "${2:?usage: packages-check.sh <folder with the packages> <unpacked archive>}")"
root="$(dirname "$(dirname "$(readlink -f "$0")")")"
version="$(sed -n 's/^version = "\(.*\)"$/\1/p' "$root/Cargo.toml" | head -1)"
images="${PACKAGE_IMAGES:-
  docker.io/library/debian:11 docker.io/library/debian:12 docker.io/library/debian:13
  docker.io/library/ubuntu:22.04 docker.io/library/ubuntu:24.04
  docker.io/library/almalinux:8 docker.io/library/almalinux:9 docker.io/library/almalinux:10
  quay.io/centos/centos:stream9 docker.io/library/oraclelinux:8 docker.io/library/amazonlinux:2023
  registry.fedoraproject.org/fedora:43 registry.fedoraproject.org/fedora:44}"
passed=0 failed=0
results="$(mktemp -d)"
trap 'rm -rf -- "${results:?}"' EXIT

# What runs inside a container. Each line that it prints is a result.
inside='
set -u
version="$1"
say() { if [ "$2" = 0 ]; then echo "ok   $1"; else echo "FAIL $1"; fi; }
listing() { find / -xdev \( -path /proc -o -path /sys -o -path /packages -o -path /var/lib -o -path /var/cache -o -path /var/log -o -path /tmp -o -path /run \) -prune -o -print 2>/dev/null | sort; }
listing > /tmp/before
if command -v dpkg > /dev/null; then
  case "$(dpkg --print-architecture)" in amd64) file=/packages/qnsqy-cbom_"$version"_amd64.deb ;; *) file=/packages/none ;; esac
  dpkg-deb --info "$file" > /dev/null 2>&1; say "dpkg reads the package" $?
  apt-get install -y --no-install-recommends "$file" > /tmp/log 2>&1; say "apt installs it without a network" $?
  # An image of Ubuntu is set up to leave out documents and manual pages.
  dpkg --verify qnsqy-cbom 2>&1 | if grep -qs "^path-exclude" /etc/dpkg/dpkg.cfg.d/*; then
    grep -v " /usr/share/\(doc\|man\)/"; else cat; fi > /tmp/verify
  [ ! -s /tmp/verify ]; say "every file is as it was packed" $?
  remove="dpkg --purge qnsqy-cbom"
else
  file=/packages/qnsqy-cbom-"$version"-1.x86_64.rpm
  rpm -K --nosignature "$file" > /dev/null 2>&1; say "rpm finds the sums right" $?
  if command -v dnf > /dev/null; then
    dnf install -y --disablerepo="*" --nogpgcheck "$file" > /tmp/log 2>&1; say "dnf installs it without a network" $?
  else
    rpm -i "$file" > /tmp/log 2>&1; say "rpm installs it" $?
  fi
  rpm -V qnsqy-cbom > /tmp/verify 2>&1; [ ! -s /tmp/verify ]; say "every file is as it was packed" $?
  remove="rpm -e qnsqy-cbom"
fi
[ "$(qnsqy-cbom --version)" = "qnsqy-cbom $version" ]; say "the program runs" $?
if command -v gzip > /dev/null && [ -e /usr/share/man/man1/qnsqy-cbom.1.gz ]; then
  gzip -t /usr/share/man/man1/qnsqy-cbom.1.gz; say "the manual page is whole" $?
fi
mkdir -p /tmp/files && printf "Ciphers aes256-ctr\nMACs hmac-md5\n" > /tmp/files/sshd_config
qnsqy-cbom scan /tmp/files --output /tmp/found.json --quiet && qnsqy-cbom validate /tmp/found.json > /dev/null; say "a scan writes a CBOM that meets its schema" $?
bash -c ". /usr/share/bash-completion/completions/qnsqy-cbom; COMP_WORDS=(qnsqy-cbom scan --fail-on h); COMP_CWORD=3; _qnsqy_cbom; [ \"\${COMPREPLY[*]}\" = high ]"; say "the completion for bash works" $?
$remove > /tmp/log 2>&1; say "it is removed" $?
listing > /tmp/after
left="$(comm -13 /tmp/before /tmp/after | grep qnsqy)"; [ -z "$left" ]; say "nothing of it is left" $?
'

run_one() { # <image> <file for the results>
  timeout 170 podman run --rm --network none --security-opt label=disable \
    -v "$packages:/packages:ro" "$1" sh -c "$inside" sh "$version" > "$2" 2>&1
  local code=$?
  [ "$code" = 0 ] || echo "FAIL the container ended with $code" >> "$2"
}

waiting=()
number=0
for image in $images; do
  if ! podman image exists "$image"; then
    echo "left out: $image is not on this computer"
    continue
  fi
  number=$((number + 1))
  file="$results/$number"
  echo "$image" > "$file.name"
  run_one "$image" "$file" &
  waiting+=("$!")
  # Four at the same time.
  if [ "${#waiting[@]}" -ge 4 ]; then
    wait "${waiting[0]}"
    waiting=("${waiting[@]:1}")
  fi
done
wait

# The image of the Containerfile: one program and nothing else.
tag="localhost/qnsqy-cbom-check:$$"
file="$results/container"
echo "the image of the Containerfile" > "$file.name"
{
  if podman build --quiet --network none -t "$tag" "$tree" > "$results/build" 2>&1; then
    echo "ok   the image is built"
  else
    echo "FAIL the image is built"
    cat "$results/build"
  fi
  mkdir "$results/files"
  printf 'Ciphers aes256-ctr\nMACs hmac-md5\n' > "$results/files/sshd_config"
  chmod -R go+rX "$results"
  run=(podman run --rm --network none --read-only --cap-drop all --security-opt no-new-privileges
    --security-opt label=disable -v "$results/files:/scan:ro")
  if "${run[@]}" "$tag" scan /scan --format cyclonedx --quiet > "$results/found.json" 2> "$results/errors" &&
    "$tree/qnsqy-cbom" validate "$results/found.json" > /dev/null; then
    echo "ok   a scan in the container gives a CBOM that meets its schema"
  else
    echo "FAIL a scan in the container gives a CBOM that meets its schema"
    cat "$results/errors"
  fi
  user="$(podman image inspect --format '{{.Config.User}}' "$tag" 2> /dev/null)"
  case "$user" in
    "" | 0 | 0:* | root | root:*) echo "FAIL the program runs as an ordinary user" ;;
    *) echo "ok   the program runs as an ordinary user ($user)" ;;
  esac
  podman image rm "$tag" > /dev/null 2>&1
} > "$file" 2>&1

for name in "$results"/*.name; do
  file="${name%.name}"
  good="$(grep -c '^ok ' "$file")"
  bad="$(grep -vc '^ok ' "$file")"
  passed=$((passed + good))
  echo "$(cat "$name"): $good passed, $bad failed"
  if [ "$bad" != 0 ]; then
    failed=$((failed + bad))
    grep -v '^ok ' "$file" | sed 's/^/    /'
  fi
done
echo "packages: $passed passed, $failed failed"
[ "$failed" = 0 ] && [ "$passed" != 0 ]
