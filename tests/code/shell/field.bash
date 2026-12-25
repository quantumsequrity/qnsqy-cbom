#!/usr/bin/env bash
set -euo pipefail
ALGO="${ALGO:-des3}"
readonly sums=("md5sum" "sha1sum")

find . -type f -print0 | xargs -0 md5sum >MD5SUMS # expect: MD5
hash="$(printf '%s' "$1" | sha1sum | cut -d' ' -f1)" # expect: SHA-1
[ -f x ] && openssl rc4 -in x -out y || echo "openssl des3" # expect: RC4
openssl enc "-$ALGO" -in x # expect: Unknown (chosen at run time)
openssl passwd -1 made-up # expect: md5crypt
LC_ALL=C openssl dgst -md5 -hmac made-up x # expect: HMAC-MD5
sudo keytool -genkeypair -alias a -keyalg RSA -keysize 1024 -sigalg MD5withRSA # expect: RSA-1024, RSA-PKCS1-1.5-MD5
ssh-keygen -q -t ecdsa -b 256 -N "" -f k # expect: ECDSA-P-256
gpg --batch --cipher-algo CAST5 -c x # expect: CAST5
for f in *.md5; do
  md5sum -c "$f" # expect: MD5
done
: "${description:=openssl dgst -md5}"
openssl version
openssl x509 -in c.pem -noout -text
