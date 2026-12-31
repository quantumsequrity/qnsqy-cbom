# Guide

This page explains what qnsqy-cbom is for and shows how to work with it, step by step.

## What this is about

**Organizations need to migrate from classical to post-quantum cryptography using NIST standardized algorithms.** Classical cryptography, such as RSA and ECC (elliptic curves), rests on hard mathematical problems. A cryptographically relevant quantum computer (CRQC) can solve these problems. Data that is collected today can then be read later: Harvest Now, Decrypt Later (HNDL).

**Everything that uses cryptography has to move:** the connections between systems, certificates, signatures, stored data, archives, backups and program code. So the first question is where cryptography is being used.

**The answer is a Cryptography Bill of Materials (CBOM).** It is a list of the cryptography in your systems: each algorithm, key, certificate and protocol, and the place where it is.

**qnsqy-cbom writes that list for you.** You name a place, and it scans the files there. For each finding it says where it is, why it has to change, and what to use instead.

## The steps of a migration

| Step | Command | You get |
|---|---|---|
| 1. Find out what you have | `qnsqy-cbom scan` | the CBOM and a report |
| 2. Decide what comes first | `qnsqy-cbom plan` | the migration plan, sorted by urgency, with dates |
| 3. Migrate one place | your own change: a new certificate, a setting, a line of code | |
| 4. Check that it worked | scan again, then `qnsqy-cbom diff` | the findings that are gone, and the new ones |
| 5. Show the result | `validate`, `assess`, `merge` | a CBOM for auditors, customers and other tools |
| 6. Keep it that way | `scan --baseline` in your build system | a stop at new findings, from the severity on that you choose |

## What to move to

| You find | Used for | Move to |
|---|---|---|
| RSA, ECDH, X25519, X448, Diffie-Hellman | key exchange and encryption of keys | ML-KEM (FIPS 203), alone or in a hybrid such as X25519MLKEM768 |
| RSA, ECDSA, Ed25519, DSA | signatures and certificates | ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) |
| signatures of firmware and software | updates of devices | LMS or XMSS (SP 800-208), or ML-DSA |
| DES, Triple DES, RC4 | encryption, weak today | AES-256 in an authenticated mode, or ChaCha20-Poly1305 |
| MD5, SHA-1 | checksums and signatures, weak today | SHA-256, SHA-384 or SHA-3 |

A report names the right one for each place. AES-256 and SHA-384 stay: a quantum computer does not break them.

## Recipes

What you want, the command, and what comes out. Every command with its output below it runs on [the sample files](samples), and a script compares this page with what the program prints. `[...]` marks lines that are left out here.

| You want to look at | Recipe |
|---|---|
| a server or a device of your own | [One server](#one-server) |
| a device that has no network | [A device without a network](#a-device-without-a-network) |
| an old system, such as Windows 7 or an old Unix | [An old system](#an-old-system) |
| the code that you write | [A source tree in a pipeline](#a-source-tree-in-a-pipeline) |
| a container | [A container image](#a-container-image) |
| what servers really agree on | [A capture](#a-capture) |
| keys in a cloud, an HSM or a TPM | [Key services](#key-services) |
| anything, with the help of an AI agent | [AI-AGENTS.md](AI-AGENTS.md) |

| You have the list and want to | Recipe |
|---|---|
| hand in one file with software and cryptography | [An SBOM and a CBOM in one](#an-sbom-and-a-cbom-in-one) |
| know what to change first, and until when | [A plan with dates](#a-plan-with-dates) |
| answer an auditor | [An auditor asks for a CBOM](#an-auditor-asks-for-a-cbom) |

A result shows where a system is weak. Treat it as confidential, and look at it before you pass it on. Give each output a name of its own, in a folder that you do not scan.

## One server

Name the folders with settings, keys and programs of your own. Only the administrator can read all of them, so run it with `sudo`:

<!-- not run: it reads the folders of the device it runs on -->
```sh
sudo qnsqy-cbom scan /etc /srv /opt /home --output server.cbom.json --write html=server.html
```

`server.cbom.json` is the list for other programs, `server.html` is a report to read: one file that loads nothing from a network. The same with the server of our samples:

```sh
qnsqy-cbom scan server --output server.cbom.json --write html=server.html
```

<!-- shows: wrote .. 4 files -->
```text
wrote server.cbom.json
wrote server.html
4 files examined; 1 certificate, 0 private and secret keys, 1 public key, 0 encrypted, 4 protocol settings, 14 findings
```

A report begins with the libraries of cryptography that it found in programs, and says of each version whether it has post-quantum algorithms, for example `yes  OpenSSL 3.5.10` or `no   OpenSSL 3.0.13: from OpenSSL 3.5 on`. What to repair first is in the part "Broken or weak today". What the last lines of a report say matters as much: which files could not be read.

On Linux, `sudo qnsqy-cbom scan --running` adds which libraries of cryptography the running programs have loaded.

`--output -` writes to standard output, for a program behind a pipe: `qnsqy-cbom scan server --quiet --format jsonl --output - | jq .name`. `--output /dev/null` is allowed, and changes nothing on the device.

## A device without a network

**1. On a device with a network,** take the archive for the other device, `SHA256SUMS` and `SHA256SUMS.asc` from the release. Check the signature, then the sum:

<!-- not run: needs the files of a release -->
```sh
gpg --verify SHA256SUMS.asc SHA256SUMS
grep linux-x86_64.tar.gz SHA256SUMS | sha256sum -c
```

Go on only when the first says that the signature is good and names our key, and the second says `OK`.

**2. Unpack it, and copy the folder and the archive to a USB stick or a CD.** The program is one file and needs no other. A stick with a switch against writing, or a CD, keeps the other device from changing it.

**3. On the device without a network,** connect it read-only and check the sum of the archive once more:

<!-- not run: it needs a USB stick and the rights of an administrator -->
```sh
sudo mount -o ro,nosuid,nodev /dev/sdb1 /mnt
cd /mnt && grep linux-x86_64.tar.gz SHA256SUMS | sha256sum -c
/mnt/qnsqy-cbom-VERSION-linux-x86_64/qnsqy-cbom doctor
```

`doctor` shows what this system lets the program do, without reading any of your files.

**4. Scan.** With `--sandbox require` the program starts only when the kernel holds it back: it can then write only in the folder of its output, run no other program and open no TCP connection. That needs a Linux kernel from 6.12 on. When it says that the restriction is not in force, or only partly, leave the option out: the program does the same work, and uses what the kernel has.

```sh
mkdir result
qnsqy-cbom scan server --sandbox require --output result/server.cbom.json
cd result && sha256sum server.cbom.json > server.cbom.json.sha256
```

<!-- shows: wrote .. 4 files -->
```text
wrote result/server.cbom.json
4 files examined; 1 certificate, 0 private and secret keys, 1 public key, 0 encrypted, 4 protocol settings, 14 findings
```

**5. Bring `result` back,** and check there that nothing happened to it on the way:

```sh
cd result && sha256sum -c server.cbom.json.sha256
qnsqy-cbom validate server.cbom.json
```

```text
server.cbom.json: OK
server.cbom.json: valid CycloneDX 1.7 (checked offline against the vendored official schema; no identifier is on two components or services)
```

## An old system

`uname -r` prints the version of a Linux kernel, `uname -m` the kind of processor.

| The system | What to do |
|---|---|
| Linux on 64-bit Intel or AMD | Run the file `linux-x86_64`. It needs no library of the system |
| Linux on 32-bit Intel or AMD, from the Pentium 4 on | Run the file `linux-i686` |
| Linux on 64-bit ARM | Run the file `linux-aarch64` |
| macOS 11 or newer | Run the file `macos-aarch64` on Apple's processors, `macos-x86_64` on Intel |
| Windows 10 or newer, Windows Server 2016 or newer | Run the file `windows-x86_64` |
| Windows 7, an old Unix, a mainframe, a router | Take the files, a backup or an image of the disk to a newer device and scan it there, as below |

The programs for Linux are built for kernel 3.2 and newer, and for kernel 4.1 and newer on ARM.

If you still run such a system, please plan to upgrade it. Systems that old usually get no security fixes any more.

**With an image of the disk.** For a virtual machine, take a copy of its disk file (VMDK, VHD or QCOW2) while it is off. For a real device, start it from a CD or a USB stick with a live system, connect an empty disk, and copy the old one. `lsblk` shows which is which:

<!-- not run: it reads the disk of a device -->
```sh
sudo dd if=/dev/sda of=/mnt/old.img bs=64K conv=noerror,sync status=progress
```

Scan the image on the newer device. Nothing is mounted, and the image is not changed:

<!-- before: truncate -s 4M old.img && mke2fs -q -t ext4 -d server old.img -->
```sh
qnsqy-cbom scan old.img
```

<!-- shows: Scanned: .. Files examined | Broken or weak .. Do: | Every file .. A scan finds -->
```text
[...]
Scanned: old.img
Files examined: 5; with cryptographic assets: 4
[...]
Broken or weak today (5)
  [high] 3DES-CBC
      at old.img!/srv/shop/Receipt.java:10
      3DES-CBC is a 64-bit block cipher that NIST has retired (Triple DES). It is called in source code; whether the call ever runs is not known.
      Do: Use AES-256 in an authenticated mode, or ChaCha20-Poly1305.
[...]
  Every file that was found could be read.
  Program code: 1 file was read, by its calls of cryptographic functions and its settings of TLS and SSH only. Whether a call ever runs is not known. Cryptography behind a function of the program's own, a macro, reflection or a name put together at run time is not seen.
  A scan finds what this tool recognises. No findings is not proof that no cryptography is present, and no result of this tool is a certification.
```

An image holds every secret of the old device. Keep it as safe as the device itself, and delete it when you are done.

**With the files alone.** This works for every system that can pack files, such as an old Unix. Pack them there, and scan the archive:

<!-- not run: it runs on the old device -->
```sh
tar cf - /etc /usr/local /home | gzip > old.tar.gz
```

**The settings of an old Windows** are in its registry, which is read from an image of the disk as well. Without an image, export the parts about cryptography on that device, and scan the `.reg` files:

<!-- not run: it runs on the old device -->
```bat
reg export HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL schannel.reg
reg export HKLM\SYSTEM\CurrentControlSet\Control\Lsa lsa.reg
reg export HKLM\SOFTWARE\Policies\Microsoft\Cryptography policies.reg
```

## A source tree in a pipeline

The first scan of a tree finds what has grown over years. So that a pipeline does not stop at all of that, keep the first result, and let the pipeline stop only at what is new:

<!-- before: cp -r server/srv/shop code -->
```sh
qnsqy-cbom scan code --output known.cbom.json
```

<!-- shows: wrote .. 1 file -->
```text
wrote known.cbom.json
1 file examined; 0 certificates, 0 private and secret keys, 0 public keys, 0 encrypted, 0 protocol settings, 2 findings
```

Somebody adds a file with a call of DES. The next run ends with exit code 1, and the comparison says why:

<!-- before: printf 'class Card {\n  static Object cipher() throws Exception {\n    return javax.crypto.Cipher.getInstance("DES/CBC/PKCS5Padding");\n  }\n}\n' > code/Card.java -->
<!-- exit: 1 -->
```sh
qnsqy-cbom scan code --baseline known.cbom.json --fail-on medium --quiet --output now.cbom.json
```

```sh
qnsqy-cbom diff known.cbom.json now.cbom.json
```

```text
Assets: 1 new, 0 gone, 0 changed, 2 unchanged
Findings: 1 new, 0 gone, 2 still there

New findings (1)
  [critical] DES-CBC
      at Card.java:3
      weak/des: DES-CBC has a 56-bit key, which can be searched exhaustively. It is called in source code; whether the call ever runs is not known.

New assets (1)
  DES-CBC  at Card.java:3
```

The build stops at a new finding of medium severity or higher: at an algorithm, a key or a setting that the list does not have. A further place of a known algorithm is shown as changed and does not stop it.

A finding `review/placeholder` means that a key file or a Kubernetes Secret holds dots, `<your key>` or a variable of a template where the key belongs. In a template that is as it should be. In a file that is in use the key is missing.

A pipeline that must not wait for ever gives the scan a time: with `--max-seconds 600` it ends after ten minutes with what it found until then, and says that the result is not whole. Add `--strict`, and the exit code is 3 in that case. Otherwise a part of the tree could stay unread, and the step would still pass.

[docs/PIPELINES.md](PIPELINES.md) has the files for GitHub and GitLab, and lines for Jenkins and a plain shell.

## A container image

Save the image to a file. The program reads it as it is, and starts nothing in it:

<!-- not run: it needs a container of your own -->
```sh
podman save shop:1 --output shop-image.tar
```

```sh
qnsqy-cbom scan shop-image.tar
```

<!-- shows: Scanned: .. Files examined | [medium] MD5 .. at | [high] CN=shop.example .. at -->
```text
[...]
Scanned: shop-image.tar
Files examined: 9; with cryptographic assets: 3
[...]
  [medium] MD5
      at shop-image.tar!/layer2/layer.tar!/app/Hash.java:3
[...]
  [high] CN=shop.example
      at shop-image.tar!/layer1/layer.tar!/etc/ssl/shop.pem:1 (removed by layer 2 of image 1)
[...]
```

`docker save` writes the same. The place of a finding names the layer. The certificate here was removed by a later layer, and still everybody who has the image has the file.

## A capture

Settings say what a server may agree on. A recording shows what it does agree on. Record at the server, for as long as it takes until every kind of client has called:

<!-- not run: it needs a network and the rights of an administrator -->
```sh
sudo tcpdump -i eth0 -w shop.pcap 'tcp port 443 or tcp port 22'
```

```sh
qnsqy-cbom scan shop.pcap --format jsonl | jq -r 'select(.record == "asset" and .kind == "protocol settings") | .name' | sort
```

```text
TLS 1.0, seen in a capture: TLS_RSA_WITH_3DES_EDE_CBC_SHA
TLS 1.3, seen in a capture: TLS_AES_256_GCM_SHA384, X25519MLKEM768
```

So one client still speaks TLS 1.0, and another one already agrees on a key that a quantum computer does not break.

Scan the settings of the server together with the recording, and the report says of each version and each algorithm whether it is only allowed or also in use:

```sh
qnsqy-cbom scan server shop.pcap
```

<!-- shows: Where the same thing was seen .. Allowed by the settings | TLS 1.2, protocol version .. What was not seen -->
```text
[...]
Where the same thing was seen (13)
  CN=shop.example, certificate
      in: key or certificate file, capture or scanner result
      It lies in a file of this scan, and a server sent it when the capture was made.
  TLS 1.0, protocol version
      in: settings, capture or scanner result
      Allowed by the settings for TLS, and seen in the network capture.
[...]
  TLS 1.2, protocol version
      in: settings
      Allowed by the settings for TLS, not seen in the network capture.
  x25519, algorithm
      in: settings
      Allowed by the settings for TLS, not seen in the network capture.
  What was not seen can still be in use: a capture shows the connections of its time, a scan shows the files that it was given, and a list of running programs shows one moment.
[...]
```

The program reads the opening of a connection, and decrypts nothing. A recording can hold data of persons: ask who has to agree before you make one, and delete it after the scan.

## Key services

A key in a cloud service or in a device is not a file. Save the list that the service gives. It describes the keys and does not hold them:

<!-- not run: it needs an account at the service -->
```sh
# AWS KMS
for key in $(aws kms list-keys --query 'Keys[].KeyId' --output text); do
  aws kms describe-key --key-id "$key"
done > key-services/aws.json

# Azure Key Vault
for key in $(az keyvault key list --vault-name MYVAULT --query '[].kid' --output tsv); do
  az keyvault key show --id "$key"
done > key-services/azure.json

# Google Cloud KMS
gcloud kms keys list --location LOCATION --keyring RING --format json > key-services/google.json

# Vault, one key of the transit engine
vault read -format=json transit/keys/MYKEY > key-services/vault.json

# A smart card or an HSM with PKCS #11, and what a TPM offers
pkcs11-tool --module MODULE.so --login --list-objects > key-services/token.txt
tpm2_getcap algorithms > key-services/tpm.txt
```

```sh
qnsqy-cbom scan key-services --quiet --format csv | cut -d, -f1,2,4,5
```

```text
"kind","name","first_location","line"
"algorithm","AES-256-GCM","aws.json","1"
"algorithm","ECDSA-P-256","aws.json","33"
"algorithm","RSA-2048","aws.json","17"
"secret-key","AWS KMS key (AES-256-GCM)","aws.json","1"
"key","AWS KMS key (RSA-2048)","aws.json","17"
"secret-key","Google Cloud KMS key (AES-256-GCM)","google.json","11"
"key","Google Cloud KMS key (ECDSA-P-256)","google.json","2"
"key","AWS KMS key (ECDSA-P-256)","aws.json","33"
```

The names of the keys are left out, since they hold account numbers and names of projects. `--key-names` writes them.

## An SBOM and a CBOM in one

The program makes no SBOM. It adds the cryptography to the one that your build tool writes, in CycloneDX or SPDX:

```sh
qnsqy-cbom scan server --sbom shop.sbom.json --output shop.sbom-with-crypto.json
qnsqy-cbom validate shop.sbom-with-crypto.json
jq -r '.components[].type' shop.sbom-with-crypto.json | sort | uniq -c
```

```text
wrote shop.sbom-with-crypto.json
4 files examined; 1 certificate, 0 private and secret keys, 1 public key, 0 encrypted, 4 protocol settings, 14 findings
shop.sbom-with-crypto.json: valid CycloneDX 1.6 (checked offline against the vendored official schema; no identifier is on two components or services)
     23 cryptographic-asset
      1 library
```

The SBOM was CycloneDX 1.5. The result is 1.6, the first version that can describe cryptography. What stood in the SBOM stays as it was. A library of cryptography that it lists already is not listed a second time: what the scan knows of it is added there, as properties whose names begin with `qnsqy-cbom:`.

When the CBOM exists already, `qnsqy-cbom merge shop.sbom.json server.cbom.json --output both.json` does the same. The result is then in the version of the CBOM, here 1.7. When the SBOM is signed and has to stay as it is, `merge --link` writes a CBOM that points at it.

## A plan with dates

A plan is made from the CBOM. The more the scan has read, the more the plan can say, so this one is made from the server and the recording together. Two numbers of yours say whether there is time: for how many years data has to stay secret, and how many years the change will take.

```sh
qnsqy-cbom scan server shop.pcap --quiet --output shop-all.cbom.json
qnsqy-cbom plan shop-all.cbom.json --data-years 10 --migration-years 5
```

<!-- shows: Stage 1: .. state: | Stage 2: .. state: | How long data .. This is a calculation -->
```text
[...]
Stage 1: Broken, weak or not protected today (4 steps)
No quantum computer is needed to attack these.

  1. [high] 3DES-CBC
     at:    server/srv/shop/Receipt.java:10 (referenced)
     why:   3DES-CBC is a 64-bit block cipher that NIST has retired (Triple DES).
     how:   a call in source code: change the code, then build and deliver the program again.
     to:    Use AES-256 in an authenticated mode, or ChaCha20-Poly1305.
     with:  nothing that this CBOM links with it
            Not counted: programs that were built from this code.
     state: can be done now. It needs no post-quantum algorithms, and nothing in this CBOM stands in the way.
[...]
Stage 2: Secrecy that a quantum computer breaks (2 steps)
What is recorded today can be decrypted later, so these come before everything about signatures.

  5. [high] CN=shop.example
     at:    server/etc/ssl/shop.pem:1, shop.pcap (present)
     seen:  CN=shop.example: key or certificate file, capture or scanner result. It lies in a file of this scan, and a server sent it when the capture was made.
     why:   Confidentiality rests on RSA-2048, which a large quantum computer breaks.
            The certificate is valid until 2031-01-01T00:00:00Z, past the year after which NIST deprecates RSA-2048 (2028).
     how:   a certificate: make a new key and have a new certificate issued for it.
     to:    Move key establishment to ML-KEM (FIPS 203), alone or in a hybrid with a classical algorithm, and re-encrypt stored data that must stay secret. A copy already taken stays exposed.
            Plan its replacement with a post-quantum certificate.
     with:  3 things, together with it in 3 files
            settings: 3 (TLS 1.3 settings: nginx, nginx.conf; TLS 1.0 settings: nginx, nginx.conf; TLS 1.2 settings: nginx, nginx.conf)
            Not counted: who checks it, and copies of it that were not scanned; settings that name a certificate or key file that the scan did not find: 3.
     state: not known whether it can be done now. Missing: whether the issuer gives out certificates with ML-DSA or SLH-DSA; whether everyone who checks this one can read them.
[...]
How long data has to stay secret
  Your numbers: data has to stay secret for 10 years, the migration starts in 2026 and takes 5 years, and a quantum computer is reckoned with from 2032.
  No year was given with --horizon, so 2032 stands there: the year after which NIST plans to disallow RSA and elliptic curves in general. It is a date of policy, not a forecast.
  The last data under the old algorithms is written in 2031 and has to stay secret until 2041: 9 years too long. Data that is recorded today is already exposed: the migration would have had to be finished by 2022.
  This is about 4 steps: 2, 3, 5, 6. No certificate is valid in 2032 or later.
  This is a calculation with your numbers, not a prediction.
[...]
```

Three lines of a step need a word:

* `seen` stands there when the same thing was found in more than one kind of place, and says what follows from that.
* `with` names what has to be changed or tested with it. "Not counted" says what the CBOM cannot show: ask for it yourself.
* `state` says whether the step can be done now with the software that was found: yes, no with the version that is needed, or not known with what is missing. For the settings of nginx, Apache httpd, HAProxy, OpenVPN and PostgreSQL a scan of the whole system can give the answer, because it also reads the program and its library.

`--horizon` puts another year in the place of 2032.

What is weak today goes by its severity. In the stages after it, a library that the other steps need comes first, and a server that offers a hybrid already comes after those that have none. Then the year decides in which NIST ends an algorithm: what it does not allow for new keys any more comes first, and X25519 on its own belongs there. P-256, Ed25519 and the others that end after 2027 follow, and then the rest. Where post-quantum algorithms are not possible yet, P-384 is the step in between.

SHA-1 inside HMAC, HKDF or PBKDF2 is not broken today. It has an end date: NIST deprecates it for new protection and disallows it there after 2030. Where nothing more urgent is to be changed at a place, the plan lists it in a stage of its own. Else the end date stands among the reasons of the step.

`--output plan.csv` writes the steps as a table, for a spreadsheet or a list of tasks. `--output plan.html` or `plan.md` writes the plan as a page to hand on.

## An auditor asks for a CBOM

**1. Say whose list it is.** The names of the system, its version, its maker and the author go into the document:

```sh
qnsqy-cbom scan server --output shop.cbom.json --target-name "Shop server" --target-version 2026.4 \
  --target-producer "Example Shop" --author "A. Admin" --quiet
qnsqy-cbom validate shop.cbom.json --empty-fields
```

```text
shop.cbom.json: valid CycloneDX 1.7 (checked offline against the vendored official schema; no identifier is on two components or services)
Empty fields, by type of asset. This is a list and no grade: a field can be empty because
the file that was read does not say it.
  document
    none is empty
  algorithms (17)
    functions (cryptoFunctions): empty in 2 of 17, for example RSA [CERT-In 2.0, CycloneDX]
    classical strength (classicalSecurityLevel): empty in 9 of 15, for example ECDHE [CERT-In 2.0, CycloneDX]
    quantum category (nistQuantumSecurityLevel): empty in 2 of 15, for example HMAC-SHA-1 [CycloneDX]
  certificates (1)
    none is empty
  keys (1)
    state: empty in 1 of 1, for example RSA-2048 public key [CERT-In 2.0, CycloneDX]
    date of creation (creationDate): empty in 1 of 1, for example RSA-2048 public key [CERT-In 2.0, CycloneDX]
    date of activation (activationDate): empty in 1 of 1, for example RSA-2048 public key [CERT-In 2.0, CycloneDX]
  protocols (4)
    none is empty
Not counted: a mode where there is none, a strength of a key derivation, an identifier (OID)
where no register has one, as for every protocol.
```

The list names every field that is asked for and stays empty, and how often. An empty field is an answer: the file did not say it. Do not fill it with a guess.

**2. Know where the answers are.** Asked for by table 9 of the technical guidelines of CERT-In (version 2.0 of 9 July 2025), and by the fields of CycloneDX:

| Asked for | In the CBOM |
|---|---|
| Algorithm: name, primitive, mode, functions | `name`, and in `cryptoProperties.algorithmProperties`: `primitive`, `mode`, `cryptoFunctions` |
| Algorithm: strength today, and against a quantum computer | `classicalSecurityLevel`, `nistQuantumSecurityLevel` |
| Algorithm: identifier (OID) | `cryptoProperties.oid` |
| Key: identifier, state, size, dates of creation and activation | In `cryptoProperties.relatedCryptoMaterialProperties`: `id`, `state`, `size`, `creationDate`, `activationDate` |
| Certificate: subject, issuer, start and end, signature algorithm, public key, format, file ending | In `cryptoProperties.certificateProperties`, under these names |
| Protocol: version, cipher suites | In `cryptoProperties.protocolProperties`: `version`, `cipherSuites` |
| Where each of them was found | `evidence.occurrences` |
| Who made the document, when, and of what | `metadata.authors`, `metadata.timestamp`, `metadata.component` |

[Memorandum M-23-02](https://bidenwhitehouse.archives.gov/wp-content/uploads/2022/11/M-23-02-M-Memo-on-Migrating-to-Post-Quantum-Cryptography.pdf) of the US Office of Management and Budget (18 November 2022) asked federal agencies for a list of systems instead, with the algorithms that a quantum computer breaks. A CBOM answers a part of it:

| Asked for by M-23-02 | Where the answer is |
|---|---|
| The algorithm, and the length of its keys | Every entry whose property `qnsqy-cbom:quantum` is `vulnerable`. [One command](OUTPUT.md#the-cbom-cyclonedx) lists them |
| What it is used for | `cryptoFunctions` |
| The operating system with its version | The entry of type `operating-system`, when the scanned folders hold its `os-release` file |
| The software it belongs to, and the vendor | From your SBOM, see [above](#an-sbom-and-a-cbom-in-one) |
| Identifier and category of the system, where it is hosted, how long its data needs protection | Only you know these |

**3. Say what the list is not.** It shows what the program recognised in the files that you named. It is no proof that nothing else is there, and no certificate that a rule is met. The last part of the report says what was left out: hand it in with the list.
