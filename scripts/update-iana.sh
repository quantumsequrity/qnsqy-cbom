#!/usr/bin/env bash
# update-iana.sh: download the IANA registries this tool's tables are
# generated from, into data/iana/, and write data/iana/MANIFEST.sha256.
#
# Run it by hand to refresh the registries, review the diff, then run the
# generators (scripts/gen-*.py). The tool itself never downloads anything.
#
# Usage: scripts/update-iana.sh
set -euo pipefail

root="$(dirname "$(dirname "$(readlink -f "$0")")")"
out="$root/data/iana"
mkdir -p "$out"

fetch() {
  # fetch <file name> <url>
  local name="$1" url="$2" tmp
  tmp="$(mktemp "$out/.dl.XXXXXX")"
  if ! curl --fail --silent --show-error --location --max-time 60 --output "$tmp" "$url"; then
    rm -f "$tmp"
    echo "FAILED  $name  $url" >&2
    return 1
  fi
  mv -f "$tmp" "$out/$name"
  chmod 0644 "$out/$name"
  printf 'ok      %-44s %8s bytes\n' "$name" "$(stat -c %s "$out/$name")"
}

base="https://www.iana.org/assignments"
failed=0
# Leighton-Micali signatures (RFC 8554, RFC 9858)
fetch lms-lms.csv "$base/leighton-micali-signatures/leighton-micali-signatures-1.csv" || failed=1
fetch lms-lmots.csv "$base/leighton-micali-signatures/lm-ots-signatures.csv" || failed=1
# XMSS (RFC 8391)
fetch xmss-wots.csv "$base/xmss-extended-hash-based-signatures/wots-signatures.csv" || failed=1
fetch xmss-xmss.csv "$base/xmss-extended-hash-based-signatures/xmss-signatures.csv" || failed=1
fetch xmss-xmssmt.csv "$base/xmss-extended-hash-based-signatures/xmss-mt-signatures.csv" || failed=1
# TLS
fetch tls-cipher-suites.csv "$base/tls-parameters/tls-parameters-4.csv" || failed=1
fetch tls-supported-groups.csv "$base/tls-parameters/tls-parameters-8.csv" || failed=1
fetch tls-signature-schemes.csv "$base/tls-parameters/tls-signaturescheme.csv" || failed=1
# JOSE
fetch jose-algorithms.csv "$base/jose/web-signature-encryption-algorithms.csv" || failed=1
fetch jose-key-types.csv "$base/jose/web-key-types.csv" || failed=1
fetch jose-curves.csv "$base/jose/web-key-elliptic-curve.csv" || failed=1
# SSH
fetch ssh-kex.csv "$base/ssh-parameters/ssh-parameters-16.csv" || failed=1
fetch ssh-encryption.csv "$base/ssh-parameters/ssh-parameters-17.csv" || failed=1
fetch ssh-mac.csv "$base/ssh-parameters/ssh-parameters-18.csv" || failed=1
fetch ssh-public-key.csv "$base/ssh-parameters/ssh-parameters-19.csv" || failed=1
# IKEv2
fetch ikev2-encr.csv "$base/ikev2-parameters/ikev2-parameters-5.csv" || failed=1
fetch ikev2-prf.csv "$base/ikev2-parameters/ikev2-parameters-6.csv" || failed=1
fetch ikev2-integ.csv "$base/ikev2-parameters/ikev2-parameters-7.csv" || failed=1
fetch ikev2-ke.csv "$base/ikev2-parameters/ikev2-parameters-8.csv" || failed=1
# Kerberos encryption types, DNSSEC algorithms and DS digest types
fetch kerberos-parameters-1.csv "$base/kerberos-parameters/kerberos-parameters-1.csv" || failed=1
fetch dns-sec-alg-numbers-1.csv "$base/dns-sec-alg-numbers/dns-sec-alg-numbers-1.csv" || failed=1
fetch ds-rr-types-1.csv "$base/ds-rr-types/ds-rr-types-1.csv" || failed=1
# OpenPGP
fetch openpgp-public-key.csv "$base/openpgp/openpgp-public-key-algorithms.csv" || failed=1
fetch openpgp-symmetric.csv "$base/openpgp/openpgp-symmetric-key-algorithms.csv" || failed=1
fetch openpgp-hash.csv "$base/openpgp/openpgp-hash-algorithms.csv" || failed=1

(
  cd "$out"
  LC_ALL=C sha256sum -- *.csv > MANIFEST.sha256
)
echo "wrote $out/MANIFEST.sha256"
exit "$failed"
