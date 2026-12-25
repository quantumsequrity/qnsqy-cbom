#!/bin/sh
# openssl enc -des3 in a comment
description="openssl md5 in a text"
aes_table=1

backup() {
    tar cf - "$1" | openssl enc -des3 -salt -pass file:/etc/made-up > "$1.enc" # expect: 3DES-CBC
    openssl enc -aes-256-cbc -pbkdf2 -in "$1" -out "$1.aes" # expect: AES-256-CBC, PBKDF2-SHA-256
    md5sum "$1.enc" > "$1.md5" # expect: MD5
    sum=$(openssl dgst -sha1 "$1.enc") # expect: SHA-1
    echo "openssl enc -rc4" "$sum"
}

keys() {
    openssl genrsa -out key.pem 1024 # expect: RSA-1024
    openssl req -x509 -newkey rsa:2048 -md5 -nodes -keyout k -out c # expect: RSA-2048, MD5
    ssh-keygen -t dsa -f id -N '' # expect: DSA
    ssh-keygen -t rsa -b 1024 -f id2 # expect: RSA-1024
    if test -f x; then sha1sum x; fi # expect: SHA-1
    /usr/bin/openssl md5 x # expect: MD5
}

cat <<'EOT'
openssl enc -des-ecb
EOT
sha1() { echo "$1"; }
sha1 "$description"
echo md5sum
