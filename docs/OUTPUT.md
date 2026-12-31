# The outputs, for programmers

What a program finds in each output of `qnsqy-cbom`, what every field means, and what stays the same when a new version comes. A test compares this page with the code: a property or a field that is written and does not stand here makes it fail.

| You want | Read |
|---|---|
| every asset, with all that is known of it | [the CBOM](#the-cbom-cyclonedx), `--format cyclonedx` or a file name that ends in `.cbom.json` |
| the same in SPDX 2.3 | [SPDX](#spdx), `--format spdx` |
| the same in SPDX 3.0.1 | [SPDX 3.0.1](#spdx-301), `--format spdx-3.0.1` or a file name that ends in `.spdx-3.0.1.jsonld` |
| one object in each line, for a log system or a script | [JSON Lines](#json-lines), `--format jsonl` |
| the findings beside the code, in a pipeline | [SARIF](#sarif), `--format sarif` |
| a table | [CSV](#csv), `--format csv` |
| what is new since the last scan | [`diff --format json`](#the-json-of-diff) |
| what to change first | [`plan --format json`](#the-json-of-plan) |
| what this version reads and judges | [`rules --format json`](#the-json-of-rules) |
| what holds on this system | [`doctor --format json`](#the-json-of-doctor) |

`--write FORMAT=FILE` writes more than one of them from one scan. The JSON outputs of our own have a JSON Schema in [schemas/own](../schemas/own). CycloneDX, SPDX and SARIF are checked against their official schemas before they are written.

## What stays the same between versions

From the first release on:

* **Exit codes** keep their meaning.
* **Names of properties, fields, columns and rules** keep their meaning. When one is taken away or gets another meaning, [CHANGELOG.md](../CHANGELOG.md) says so, and in our own JSON `formatVersion` goes up.
* **New ones can come with every version**, and new words in a list of words too. A program has to pass over what it does not know. Our own schemas allow new fields. A new word in a list stands only in the schema of the version that brings it, so check a result with the schema of the version that wrote it.
* **The identifier of an asset** (`bom-ref`, `id`) stays the same as long as the thing is the same. An algorithm is identified by its name, a certificate by its hash, a key by its public part, a secret and a setting by the place where it lies.
* **Sentences are for people.** The text of a finding, an advice and every value described here as "in words" can change with every version. Compare rules and identifiers, not sentences.
* **The same files, scanned by the same version with the same options and the same `--timestamp`, give the same bytes.**

A new version can find more than the one before, and judge a thing in another way when a standard changes. `diff` shows both.

## Exit codes

| Exit code | Meaning |
|---|---|
| 0 | Done. Without `--fail-on` also when there are findings |
| 1 | `scan`, `assess`: a finding at or above `--fail-on`. `diff`, and `scan` with `--baseline`: a new finding at or above it |
| 2 | Wrong usage: an option or a value that is not known |
| 3 | `scan --strict`: something was left out, and the report says what. [FEATURES.md](FEATURES.md#when-a-scan-is-not-complete) names what counts. With a finding at or above `--fail-on` the code is 1 |
| 4 | `validate`: the document does not meet its schema |
| 5 | A file could not be read or written, or an action was refused, such as replacing a file without `--force` |
| 70 | A defect in this tool. Please [tell us](../CONTRIBUTING.md#telling-us-what-is-wrong) |

Errors go to standard error, results to standard output or to the file of `--output`.

## The CBOM (CycloneDX)

CycloneDX 1.7 by default, 1.6 with `--format cyclonedx-1.6`. The [official guide to CBOMs](https://cyclonedx.org/guides/) explains the fields of the standard. This is what stands where:

| In the document | What stands there |
|---|---|
| `metadata.component` | What was scanned |
| `metadata.properties` | What was looked at, and what was left out |
| `components` | One entry for each asset (`cryptographic-asset`), each library of cryptography and each operating system |
| `components[].evidence.occurrences` | Where it was found: path, line, and what stands there. At most 1,000 places. At each file with a private key stands whether the key is `not encrypted` there, or how it is encrypted: `encrypted (AES-256-CBC, PBKDF2-SHA-1, 1000 iterations)` |
| `components[].evidence.identity` | How it was found |
| `components[].properties` | What the standard has no field for, by the names below |
| `dependencies` | `dependsOn`: what an asset uses. `provides`: what a library implements |
| `compositions` | `incomplete` when something was left out, else `unknown` |
| `vulnerabilities` | With `--vulnerabilities`, the findings once more in the form that CycloneDX has for a weakness: one entry for each rule and text, with all assets it is about. A finding of the severity `info` is not among them. Every finding stands in the property `finding` of its asset, with this option and without it |

Some fields need a word on how they are filled:

* `nistQuantumSecurityLevel` of a hash function is the category that NIST IR 8547 gives for it in its table 8: 5 for SHA-512 and SHA3-512, 4 for SHA-384 and SHA3-384, 2 for SHA-256, SHA3-256 and SHA-512/256. SHAKE128 and SHAKE256 have no value there and no `classicalSecurityLevel`: their strength goes by the length of the output that a program asks for (FIPS 202, table 4). SHA-1 and the hash functions with 224 bits meet no category, which CycloneDX writes as 0. LMS, HSS and XMSS have no value there.
* `classicalSecurityLevel` is given only where a published source has a number for the algorithm: [STANDARDS.md](STANDARDS.md#strength-and-approval) names these sources. An algorithm that is broken or retired, such as MD5 or RC4, has none on purpose, and its finding says why. For the parameters of DSA and Diffie-Hellman the weaker of the two numbers p and q counts.
* `parameterSetIdentifier` is the part of a name that varies, and never the whole name: `512/256` for SHA-512/256, `512` for BLAKE2b-512, `768` for Kyber768. ChaCha20-Poly1305 and the generators of random numbers have none.
* A curve stands in `ellipticCurve` (CycloneDX 1.7, by its name in the registry: `brainpool/brainpoolP320r1`) or in `curve` (CycloneDX 1.6: `brainpoolP320r1`), and not in `parameterSetIdentifier`. Only a curve that the registry does not hold stands there: `curve OID 1.2.3.4.5`, or `explicit curve parameters` for one that is written out by its numbers and not known.
* `size` of a key on a curve is the size of the field of the curve in bits: 320 for brainpoolP320r1, 163 for sect163k1. Where the curve is not known, the field is left out.

Every algorithm that a large quantum computer breaks, with the first place where it was found:

```sh
qnsqy-cbom scan server --quiet --output server.cbom.json
jq -r '.components[]
  | select(any(.properties[]?; .name == "qnsqy-cbom:quantum" and .value == "vulnerable"))
  | "\(.name)  \(.evidence.occurrences[0].location):\(.evidence.occurrences[0].line)"' server.cbom.json
```

```text
ECDHE  etc/nginx/nginx.conf:11
RSA  etc/nginx/nginx.conf:11
RSA-2048  etc/ssl/shop.pem:1
RSA-PKCS1-1.5  etc/nginx/nginx.conf:11
RSA-PKCS1-1.5-SHA-256-2048  etc/ssl/shop.pem:1
RSA-PKCS1-1.5  etc/nginx/nginx.conf:11
x25519  etc/nginx/nginx.conf:12
```

The component of a library that a package file names has the `type` `library`, a `version` only where the file settles it, the package URL in `purl` (with the version only where it is settled), and `manifest-analysis` as the technique of its identity.

A program that reads a CBOM should look first whether something was left out:

```sh
jq -r '.metadata.properties[] | select(.name == "qnsqy-cbom:scan.complete") | .value' server.cbom.json
```

```text
not known
```

## The properties

Each name begins with `qnsqy-cbom:`, which is left out here. Every value is a text, numbers too. A property stands there only when there is something to say. The names are in English and do not depend on the language of the system.

Words in capitals stand for something else: N and BITS for a number, SETTING for a setting under the name that OpenSSH gives it, LIMIT for one under the name that NSS gives it, PART for the rest of a property that begins with `protection.`, and NAME, KIND, LANGUAGE and ROLE for a word that the table explains.

### On every asset

| Property | What it says | Example |
|---|---|---|
| `managed` | `true` on everything that this tool wrote. By it, a later `merge` knows its own entries | `true` |
| `basis` | How the asset is known: `read` (from the structure of the file), `family-only` (the file names the family, not the size or curve), `assumed` (the usual algorithm for this kind of file), `mentioned` (a name or a setting in a document, in program code or in a script, a call in code, a function in a program), `reported` (another tool says so) | `read` |
| `evidence` | What it is in the system: `present` (a key, a certificate, encrypted data), `configured`, `referenced` (code or a program names it), `linked` (a library), `declared` (a package file names the library), `loaded` (by a running program), `observed` (in a capture or a network scan), `offered` (a device can do it), `mentioned`, `assumed`, `reported`, `unresolved` (not identified) | `present` |
| `seenIn` | In which kinds of places it was seen, joined with `, `: [the words](#the-words-of-seenin). Left out where that is not known, as for the entries of another tool | `program-code, settings` |
| `kind` | What an entry is, where the name alone does not say it: `protocol-settings`, `encrypted-data`, `keystore`, `stored-password` (a file with the password of a key store), `password-hashes`, `signature`, `secret-key`, `parameters`, `placeholder` (something that stands where a key belongs, and is none), `certificate-request`, `revocation-list`, `ssh-certificate`, `uefi-list`, `windows-store`, `observed-connection`, `observed-server`, `named-only` (known by its name or first bytes only) | `protocol-settings` |
| `format` | The kind of file, where only that is known | `GnuPG private key file` |
| `finding` | A finding on this asset: rule, severity in brackets, text. One property for each. The same is in `vulnerabilities` with `--vulnerabilities` | `weak/key-size [high] RSA-1024 has a 1024-bit modulus, below the 2048-bit minimum.` |
| `occurrences.total` | How many places the asset has, when `evidence.occurrences` does not list them all | `40` |
| `read` | `false` when something was recognised and could not be read | `false` |
| `read.reason` | Why not, in words | `the public key could not be read` |
| `placeholder.reason` | What a placeholder is, in words. The text that stands there is never shown | `a placeholder stands between its markers` |
| `integrity` | What protects encrypted data against changes, in words, or `none` | `modification detection code (SHA-1)` |
| `file.encoding` | The encoding of the text file, when it is not plain UTF-8 | `EBCDIC` |
| `file.sizeBytes` | The size of a file that was recognised by its name only | `2602` |
| `embedded.outerLine` | The line in the outer file where an encoded key or certificate begins | `137` |
| `part.of` | The post-quantum hybrids of which this entry is only a part | `X25519MLKEM768` |
| `derived.from` | The cipher suite of a document for `assess` that this algorithm was taken from | `the cipher suite TLS_RSA_WITH_RC4_128_SHA` |
| `reported.by` | The tool that wrote the document for `assess` | `scanner 1.0` |

#### The words of `seenIn`

| Word | In the reports |
|---|---|
| `program-code` | program code |
| `compiled-program` | compiled program |
| `settings` | settings |
| `package-list` | list of packages |
| `key-or-certificate-file` | key or certificate file |
| `protected-data` | encrypted, signed or hashed data |
| `key-service` | list of a key service |
| `running-program` | running program |
| `network` | capture or scanner result |
| `offered` | offered by a kernel, a processor or a device |
| `text` | document or other text |

### Algorithms

| Property | What it says | Example |
|---|---|---|
| `quantum` | What a large quantum computer does to it: `vulnerable`, `reduced`, `resistant`, `post-quantum`, `post-quantum-not-nist-standard`, `stateful-hash-based`, `hybrid`, `not-applicable`, `unknown` | `vulnerable` |
| `fips` | Whether NIST approves the algorithm, by its own lists: `approved`, `conditional`, `legacy-use-only`, `not-approved`, `not-determined`. It says nothing about the program that uses it | `approved` |
| `fips.basis` | The document behind it, in words | `not on the CMVP approved lists` |
| `nist-transition` | The dates that NIST gives a classical public-key algorithm in its Cryptographic Algorithm Transitions of 30 December 2026: `deprecated since 2026-12-30; disallowed after 2027`, `deprecated since 2026-12-30; disallowed after 2032 (planned)` or `deprecated after 2028; disallowed after 2032 (planned)`. Left out where the curve, the size or the group was not read, and for what is disallowed today | `deprecated after 2028; disallowed after 2032 (planned)` |
| `nist-ir-8547` | The same dates as `nist-transition`. Up to version 1.2.0 this was the only name and held older dates; it stays within version 1 for scripts that read it | `deprecated after 2028; disallowed after 2032 (planned)` |
| `parts` | The algorithms that an entry still names which was not identified as a whole | `MD5` |
| `keyBits` | The key size, when the name does not hold it | `4096` |
| `tagBits` | The length of the authentication tag in bits, when it is not the usual one. It is part of the name too: `AES-128-CCM-64` is AES-128-CCM with a tag of 64 bits, and `AES-128-CCM` has the usual tag of 128 bits or states no other | `64` |
| `subgroup.sizeBits` | Parameters of DSA and of X9.42 Diffie-Hellman: the size of q, the order of the subgroup. Such parameters are an entry of their own, apart from the keys of the same size | `224` |
| `hash.chosenAtRunTime` | `true` for HMAC, HKDF or PBKDF2 whose hash the call leaves open | `true` |
| `random.notForKeys` | A generator of random numbers that is not made for keys, and makes one here | `Mersenne Twister` |
| `hashsig.scheme`, `hashsig.levels`, `hashsig.lms`, `hashsig.lmots`, `hashsig.hashFamily`, `hashsig.topTreeHeight`, `hashsig.maxSignatures` | An HSS/LMS key or signature: the scheme, the number of trees, the names of the two parameter sets, the hash, the height of the top tree, and how many signatures one key can make | `HSS/LMS` |

### Keys

| Property | What it says | Example |
|---|---|---|
| `publicKey.sha256` | SHA-256 of the public key (SubjectPublicKeyInfo). A private key, its public key and its certificate share it | `64c31335a477523cc5b5b859e1fa2eff5730f788c33da48acaf0a6af83114f53` |
| `key.size` | A key size that a settings file leaves out | `left to the default` |
| `key.algorithm` | The same for the algorithm of a key | `left to the default` |
| `key.curve.form` | That a curve is written out by its numbers instead of its name | `written out by its numbers instead of its name ...` |
| `key.pss.limits`, `key.oaep.limits` | What the parameters of an RSA-PSS or RSA-OAEP key allow it to be used with. A key without parameters has no such limits and no such property | `hash SHA-256, mask function MGF1 with SHA-384, salt of at least 48 bytes` |
| `key.familyFromLabel` | `true` when the type of a key that was not read is known from its label only: that of a PEM block, or the field or the first bytes that name the algorithm | `true` |
| `key.publicExponent` | The public exponent of an RSA key, only where it is not one for a new key, which is odd and between 2^16 and 2^256: the number, `an even number`, or `a number of N bits` | `3` |
| `key.type.basis` | Why the type of the key is known, when the file does not state it | `defined by the format: a version 3 keystore holds a secp256k1 account key` |
| `key.privatePart` | Where the private part is, when it is not in the file | `on a smart card or another token; this file is a reference to it` |
| `key.usedForConfidentiality` | `true` or `false`, when a key service, a format or a line of a file states what the key is for. A key that SSH trusts to sign certificates has `false` | `true` |
| `key.provider`, `key.hardware`, `key.rotation`, `key.exportable` | From a list of a key service or token, or from a file that has such a service make the key: the service, whether the key is in hardware, whether it is rotated (`configured` when that is only asked for), whether it can leave. `yes`, `no`, `never`, `not stated` or the words of the list | `PKCS #11` |
| `key.id` | The name of the key in the service with `--key-names`, else that it was withheld | `withheld: the list names this key, and --key-names writes ...` |
| `key.source` | That the entry is not a key that is there, but what one is to be: `version template` in a list of Google Cloud KMS, `Terraform` or `CloudFormation` in a file that has a key service make the key | `Terraform` |
| `key.state.reason`, `key.state.remark`, `key.revocationDate`, `key.deletionDate` | More on the state of a key: why, what is planned, and the times. The reason is the one that a key service gives, or what a file says of the key: `marked @revoked`, `past its expiry-time at the time of the scan`, `its REVOKE bit is set`, `revoked as retired, in OpenPGP`, `its primary key is revoked, in OpenPGP`. For an SSH certificate and a token (JWT): `expired at the time of the scan`, `not yet valid at the time of the scan` | `superseded` |
| `key.capability`, `key.offeredAlgorithm` | `offered`, and the algorithm: a mechanism of a token, not a key | `offered` |
| `password.opens`, `password.opensFile`, `content` | A file that keeps the password of a key store: what it opens, the key stores beside it, and that its content was not looked at | `a key database of IBM` |
| `newKey.protection` | How a new private key will be kept, in the settings of OpenSSL | `a new private key is written without a password` |
| `secret.copies` | How many places hold the same secret in this scan | `2` |
| `secret.sameAs` | The identifier of the asset with the same secret | `crypto/secret-key/4442112fe4e89921d19eb00b60a3a67b` |
| `jwk.use`, `jwk.keyOps`, `jwk.alg`, `jwk.kid` | The members `use`, `key_ops`, `alg` and `kid` of a JSON Web Key | `enc` |
| `cose.alg.contradictsKey` | A symmetric key of COSE: why it cannot be in use with the algorithm that stands with it. This algorithm is then not listed | `A256GCM takes a key of 256 bits, and this key has 128` |
| `jwk.alg.contradictsKey`, `jwk.alg.notRecognised` | A JSON Web Key: why it cannot be in use with the algorithm that `alg` names (this algorithm is then not listed), or a name in `alg` that this tool does not know | `A256GCM takes a key of 256 bits, and this key has 128` |
| `jwk.k.belowHashSize` | A symmetric JSON Web Key for HMAC with at least 112 bits, and fewer than RFC 7518, section 3.2, asks for | `HS256 asks for a key of at least 256 bits, and this key has 128` |
| `ssh.keyType`, `ssh.fingerprint`, `ssh.certificate`, `ssh.certificate.validBeforeUnix`, `ssh.securityKey` | An SSH key: its type, its fingerprint as `ssh-keygen -l` prints it, `true` for a certificate, the end of its time in seconds since 1970, and `true` for a key on a security token. The entry of the certificate itself (`SSH certificate: FILE`) has `forever` where it has no end | `ssh-rsa` |
| `ssh.certificate.type`, `ssh.certificate.validAfterUnix` | An SSH certificate: `user` or `host`, and the start of its time in seconds since 1970 | `host` |
| `gnupg.keygrip`, `gnupg.flags`, `gnupg.useForSsh`, `gnupg.shadowed` | A key file of GnuPG: its keygrip, its flags, `true` when SSH may use it, and the protocol of the smartcard that holds the private part | `E5590C71E8D38D306EB5879999F0EEFE8D24F1D5` |
| `openpgp.keyId`, `openpgp.fingerprint`, `openpgp.primaryFingerprint`, `openpgp.keyVersion`, `openpgp.role`, `openpgp.keyFlags`, `openpgp.expires` | An OpenPGP key: identifier, fingerprint, that of its primary key (of each, for a subkey of several), version, `primary key` or `subkey`, what it may be used for, and the end of its time or `never` | `AA287EE252FF5C6B` |
| `openpgp.secretKey` | Why the secret part is not in the file | `secret key on a smartcard` |
| `openpgp.selfSignatureHash`, `openpgp.selfSignatureDate` | The signature that the key made on itself, from which its use and the end of its time are read: its hash, and when the latest one was made (for a subkey the one of its primary key too) | `SHA-512` |
| `dnssec.algorithm`, `dnssec.mnemonic`, `dnssec.role`, `dnssec.registry.useForSigning`, `dnssec.revoked`, `dnssec.privateKey` | A DNSSEC key: number and name of the algorithm, zone-signing or key-signing key or the key of a host, what the registry of IANA says about it, `true` when it is revoked, and where the private key is | `13` |
| `dnssec.digestType`, `dnssec.registry.useForDelegation` | DS and CDS records: the number of the hash that names the key, and what the registry of IANA says about using it for a delegation. `dnssec.algorithm` is there the algorithm of the key that is named | `2` |
| `dnssec.nsec3.hash`, `dnssec.nsec3.iterations`, `dnssec.nsec3.saltLength` | NSEC3 of DNSSEC: the number of the hash (1 is SHA-1), the additional rounds, which RFC 9276 wants to be 0, and the length of the salt in bytes | `0` |
| `ethereum.address`, `ethereum.keystoreId`, `ethereum.keystoreVersion`, `ethereum.derivationPath` | An Ethereum keystore: the public address, the identifier and version of the file, and the path of the key | `3` |
| `putty.formatVersion`, `ssh.protocolVersion` | The version of a PuTTY key file, and of the SSH protocol of an old key | `2` |
| `strongName.hash` | The hash that goes with a key for signing .NET programs | `SHA-1` |
| `sha256` | In CycloneDX 1.6: the fingerprint of a key, which in 1.7 has a field of its own | `64c31335a477523cc5b5b859e1fa2eff5730f788c33da48acaf0a6af83114f53` |

### Certificates, requests and revocation lists

| Property | What it says | Example |
|---|---|---|
| `x509.sha256` | SHA-256 of the whole certificate | `f9a37096609ca8e1cd3e6f61ccb106ded0a05ca6cc8687e691339587ec3b62e9` |
| `x509.tbsSha256` | SHA-256 of its signed part | `cbb9420c018e7803bc3cfebf825375aa5910ce207c8e8a3e017387c8d69d5d8d` |
| `x509.serialNumber`, `x509.state` | The serial number and the state. In 1.7 they have fields of their own | `01` |
| `x509.version` | The version of the certificate | `3` |
| `x509.ca` | `true` when it may sign other certificates | `true` |
| `x509.selfIssued` | Whether subject and issuer have the same name | `true` |
| `x509.selfSigned` | Whether the certificate is signed with its own key. An RSA signature is tried with that key. For others the names and the key identifiers say it. Left out when neither shows it | `true` |
| `x509.selfSignedBy` | How that is known, for a certificate whose subject and issuer have the same name: `signature` or `identifiers` | `signature` |
| `x509.keyUsage` | What the key may be used for, from the certificate | `digitalSignature, keyEncipherment` |
| `x509.notBeforeUnix`, `x509.notAfterUnix` | The two dates in seconds since 1970 | `1797967745` |
| `x509.signatureAlgorithmOid` | The object identifier of the signature | `1.2.840.113549.1.1.11` |
| `x509.subjectNameSha256`, `x509.issuerNameSha256` | SHA-256 of the two names, to compare them | `a0fd4d07b8e8741eb1667a4119f06e90634a6295f389151d05937a8daa113c3d` |
| `x509.issuerLink` | How the certificate of the issuer was found | `by name and key identifier; the signature was not checked` |
| `pkcs10.subject` | The subject of a certificate request | `CN=request.test` |
| `crl.issuer`, `crl.revokedCertificates` | A revocation list: who signed it, and how many certificates are in it | `CN=Example CA` |
| `crl.newerListDue`, `crl.nextUpdate` | The date on which a newer list than this one was due, when it lay before the scan, and `not stated` for a list that names no such date | `2021-01-01T00:00:00Z` |
| `uefi.variable`, `uefi.signatureList`, `uefi.standing`, `uefi.entries` | UEFI Secure Boot: the variable, `true` for what comes from such a list, whether the list allows or forbids, and how many entries it has | `db: signatures that are allowed` |
| `forbidden.certificates`, `forbidden.by` | On the entry for the certificates in one file that Linux is told not to trust: how many different ones there are, and what says so: `folder` (a folder `blocklist`), `trust settings` (those of OpenSSL behind the certificate) or `x-distrusted` (a file of p11-kit) | `2` |

### Keystores and encrypted data

| Property | What it says | Example |
|---|---|---|
| `protection` | What protects the key or the file: `none`, `password`, `certificates`, or in words | `none` |
| `protection.scheme`, `protection.scheme.oid` | The scheme by which a password protects it, by name or object identifier | `openpgp-s2k3-ocb-aes` |
| `protection.cipher.note` | What the file leaves open about the cipher | `RC4 with a key of 128 or of 40 bits: the file does not say which` |
| `protection.kdf`, `protection.kdf.prf`, `protection.kdf.prf.oid`, `protection.kdf.oid`, `protection.kdf.note`, `protection.kdf.basis` | How the password becomes a key: the function, the hash in it, their object identifiers, what is special, and why it is known when the file does not state it | `AES-KDF: the key is transformed by rounds of AES (KeePass)` |
| `protection.kdf.iterations`, `protection.kdf.passes`, `protection.kdf.memoryKiB`, `protection.kdf.memoryBytes`, `protection.kdf.parallelism` | Its cost: rounds, passes, memory and lanes. On an entry with several places the lowest cost is here, and each place has its own rounds | `2048` |
| `protection.kdf.iterationsByFunction` | When one entry has several key derivations: the fewest rounds of each function that states them | `PBKDF2-SHA-256: 200000; PKCS12-KDF-SHA-1: 100` |
| `protection.kdf.n`, `protection.kdf.r`, `protection.kdf.p`, `protection.kdf.dklen`, `protection.kdf.scrypt.n`, `protection.kdf.scrypt.logN`, `protection.kdf.scrypt.r`, `protection.kdf.scrypt.p` | The parameters of scrypt, and the length of the key that comes out | `32768` |
| `protection.kdf.s2k.octetsHashed` | OpenPGP: how many bytes the hash runs over. This is not a number of rounds | `57851904` |
| `protection.integrity` | What protects the encrypted key against changes | `sha256` |
| `protection.note` | What else there is to say about the protection | `JKS key protector: a keystream of SHA-1 hashes of the password` |
| `keystore.formatVersion`, `keystore.integrity`, `keystore.integrity.iterations` | A keystore: version, and how it is protected against changes | `1` |
| `keystore.certificates`, `keystore.keys`, `keystore.encryptedPrivateKeys`, `keystore.unencryptedPrivateKeys`, `keystore.secretEntries`, `keystore.encryptedSafes` | How many entries it has, by kind. `not counted` where the file hides it | `0` |
| `keystore.scheme.N.PART` | The same as `protection.PART` for the scheme with the number N, when a keystore uses several | `JKS key protector: a keystream of SHA-1 hashes of the password` |
| `pkcs12.mac`, `pkcs12.mac.scheme`, `pkcs12.mac.kdf`, `pkcs12.mac.oid`, `pkcs12.mac.PART` | The integrity check of a PKCS #12 file: `none` when there is none, else how its key is made, in the words of `protection.PART` | `PKCS12-KDF-SHA-256` |
| `pkcs12.authSafe.contentType`, `pkcs12.publicKeyPrivacy` | A PKCS #12 file that is signed or encrypted with a public key | `true` |
| `cms.contentType`, `cms.contentEncryptionAlgorithmOid` | A CMS or PKCS #7 message: its type, and the object identifier of its cipher when it is not known | `enveloped data` |
| `cms.recipients`, `cms.recipients.KIND` | How many recipients it has, in all and by kind, such as `cms.recipients.key-transport` | `1` |
| `cms.recipient.N.issuerSha256`, `cms.recipient.N.serial`, `cms.recipient.N.subjectKeyIdentifier`, `cms.recipient.N.PART` | Who recipient N is: the certificate by its issuer and serial number, or the key by its identifier, and how the key for it was made, in the words of `protection.PART` | `a0fd4d07b8e8741eb1667a4119f06e90634a6295f389151d05937a8daa113c3d` |
| `cms.recipient.N.oaep.maskFunction`, `cms.recipient.N.oaep.labelLength` | RSA-OAEP for recipient N: the mask function, and the length in bytes of a label that is not empty | `MGF1 with SHA-1` |
| `cms.signer`, `cms.digestAlgorithmOid` | The number of a signature in the message, and the object identifier of its hash when it is not known | `1` |
| `cms.digestAlgorithm`, `cms.digestAlgorithm.note` | The message digest that the signer names, and what there is to say about it: that it has no part in the signature, or that a standard asks for another one | `SHA-512` |
| `signature.pss.maskFunction`, `signature.pss.saltLength`, `signature.pss.trailerField`, `signature.pss.note` | An RSA-PSS signature of a certificate, a request, a revocation list or a CMS message: the mask function, the length of the salt in bytes, a trailer other than 1, and that the salt is longer than FIPS 186-5 approves | `MGF1 with SHA-256` |
| `apk.scheme`, `apk.signer` | A signature of an Android app: the scheme (`v2`, `v3`, `v3.1`), and the number of the signer | `v2` |
| `smime.type` | The type that the header of a mail names | `enveloped-data` |
| `openpgp.publicKeyRecipients`, `openpgp.passwordRecipients`, `openpgp.recipient.N.keyId` | An OpenPGP message: how many keys and passwords open it, and the identifier of key N | `1` |
| `openpgp.password.N.NAME` | An OpenPGP message that several passwords open: what it costs to derive the key from password N. NAME is the rest of the name that the same fact has with one password: `openpgp.password.2.kdf.passes` for `protection.kdf.passes` | `65011712` |
| `openpgp.policy.rejected`, `openpgp.policy.acceptedUntil`, `openpgp.policy.notForDocuments`, `openpgp.policy.sha1Signatures`, `openpgp.policy.postQuantumAccepted`, `openpgp.policy.modesAccepted`, `openpgp.policy.notNamed` | A policy file of Sequoia: what it rejects at the time of the scan, what it accepts until a day or a time in UTC, hash functions that it accepts only where nobody else can choose what is signed, whether signatures over SHA-1 are accepted, post-quantum algorithms and modes that it accepts, and what holds for all that it does not name | `RSA-1024, MD5, SHA-1, IDEA` |
| `openpgp.hash`, `openpgp.signatureType`, `openpgp.issuerKeyId` | An OpenPGP signature: hash, type and the key that made it | `SHA-512` |
| `age.recipientStanzas`, `age.stanzaTypes` | An age file: how many recipients it has, and their types | `1` |
| `kdf.scrypt.logN` | An age file that a password opens: the work that scrypt has for each try, as a power of two | `18` |
| `jose.alg`, `jose.enc`, `jose.keyWrap`, `jose.typ`, `jose.kid`, `jose.recipients` | A token or an encrypted JSON message: the members of its header | `RSA-OAEP` |
| `jose.unsecured` | `true` for a token without a signature | `true` |
| `luks.cipher`, `luks.hash`, `luks.keySlots.active`, `luks.keySlots.kdf`, `luks.masterKeyDigest.iterations` | A LUKS volume: its ciphers, a hash whose name is not known, places for a password that are in use, and how a password becomes a key. Of several such places `protection.kdf.iterations` has the fewest rounds, and the costs of Argon2 are those of the place where it costs least | `aes-xts-plain64` |
| `luks.integrity`, `luks.keySlots.cipher`, `luks.hardwareEncryption`, `luks.reencryption` | A LUKS2 volume: what protects the data against changes, the cipher that locks the key in a slot when it is another one than that of the data, `OPAL` when the drive encrypts by itself, and a change by `cryptsetup reencrypt` that is not finished: `reencrypt`, `encrypt`, `decrypt` or `offline` | `hmac(sha256)` |
| `bitlocker.keyProtectors`, `bitlocker.diffuser` | A BitLocker volume: what opens it, and `Elephant` when the cipher has the old diffuser | `Elephant` |
| `container.noEncryption` | Why a volume, or a part of it, is not encrypted | `The volume is not encrypted: the cipher cipher_null encrypts nothing` |
| `zip.entries`, `zip.entries.encrypted`, `zip.entries.aesBITS`, `zip.entries.traditional`, `zip.entries.strongEncryption` | A ZIP file: how many entries, how many are encrypted, and how: WinZip AES with that key size, the old ZipCrypto, or PKWARE's own | `1` |
| `container.optionsNotInEffect` | A volume in `crypttab` with a header of LUKS, BitLocker or TrueCrypt: options that name a cipher, a hash or a size, which are ignored then | `cipher, hash: the header of the volume decides` |
| `container.weakEncryption` | How many entries of an archive have a weak encryption, in words | `1 of 1 entries use the traditional ZIP encryption ...` |
| `sevenz.encrypted`, `sevenz.keyDerivation`, `sevenz.saltBytes` | A 7z archive: what is encrypted, and how the password becomes a key | `the header, which lists the entries: what it says of them ...` |
| `pdf.encryption.V`, `pdf.encryption.R`, `pdf.encryption.keyDerivation`, `pdf.encryption.handler` | A PDF file: version and revision of its encryption, how the key is made, and the name of the security handler where it is not the standard one for passwords | `2` |
| `pdf.encryption.parts` | A PDF file: what its streams (pages, pictures), its strings (title, notes, forms), its attachments and its metadata are encrypted with, where that is not the same for all of them | `streams: AES-128-CBC, strings: not encrypted, attachments: AES-128-CBC` |
| `pdf.encryption.recipientLists` | A PDF file that certificates open: how many lists of recipients it has. Each list is an entry of its own, a PKCS #7 message | `1` |
| `office.encryption.keyCipher` | An Office file: what its key is encrypted with under the password, where that is not the cipher of its content | `AES-128-CBC` |
| `office.encryption.certificates` | An Office file: how many certificates open it beside the password. Each one is an entry of its own | `1` |
| `office.encryption.contradiction` | An Office file whose two parts name ciphers or hash functions that the format does not allow together, in words | `the password part names another cipher than the content, ...` |
| `keepass.innerCipher`, `keepass.innerCipher.notRecognised` | The second cipher of a KeePass database of version 3, which hides the passwords within the decrypted content; its key stands in the same header. The second name holds a number that is not known | `Salsa20` |
| `zip.strongEncryption.cipher.notRecognised` | Ciphers of PKWARE's strong ZIP encryption that are not known, by their numbers | `the cipher with the number 0x6999` |
| `keepass.formatVersion`, `vault.formatVersion` | The version of a KeePass or an Ansible Vault file | `3.2` |
| `keylog.secrets` | A file with the secrets of TLS sessions: how many it holds | `2` |

### Password hashes

| Property | What it says | Example |
|---|---|---|
| `passwordHash.scheme`, `passwordHash.count`, `passwordHash.lowestCost`, `passwordHash.cost` | The scheme of stored passwords (it begins with `none` where a setting keeps them as they are), how many of them there are, the lowest cost among them, and the cost that a settings file asks for: one number, or the two between which one is taken | `md5crypt` |
| `passwordHash.costNotValid` | How many hashes state a cost that their scheme does not allow (SHA-512 crypt with 500 rounds): no password matches them | `1` |
| `passwordHash.shortSalt` | How many hashes of GRUB 2 have a salt below the 128 bits that NIST SP 800-132 asks for | `1` |
| `passwordHash.notInEffect` | The hashes that a later line for the same password replaces: the scheme and the line. They are not counted | `MD5 crypt in line 1` |
| `passwordHash.cost.notInEffect`, `passwordHash.cost.notRecognised` | A number of rounds for `pam_unix.so` that the module does not use, and a cost in `login.defs` that was not understood | `100` |
| `passwordHash.costParameters` | Stored passwords of a scheme whose cost is several numbers: each different cost once, as the hashes state it, the lowest first and at most eight. Argon2: memory in KiB (`m`), passes (`t`), lanes (`p`). scrypt and yescrypt: blocks (`N`), size of a block (`r`), and what else is stated | `m=1024,t=1,p=1; m=65536,t=3,p=4` |
| `passwordHash.costNotRead` | How many stored passwords have a cost that is missing or could not be read | `1` |
| `postgresql.method`, `postgresql.entries` | The method in `pg_hba.conf`, and how many lines have it | `password: the client sends it as it is` |

### Settings of TLS

| Property | What it says | Example |
|---|---|---|
| `tls.product` | The program that the settings are for | `nginx` |
| `tls.context` | The block of settings, by its kind and line | `server, line 8` |
| `tls.versions`, `tls.versions.basis`, `tls.versions.note`, `tls.versions.off` | The versions that the settings allow, how that is known, what is uncertain about it, and versions that are turned off | `TLS 1.2, TLS 1.3` |
| `tls.maxVersion`, `tls.excludedVersions` | The highest version, and versions that are left out | `TLS 1.2` |
| `tls.versions.highest` | The highest version, where the settings do not say which ones below it are allowed | `TLS 1.2` |
| `tls.clientCertificates` | Whether a server asks its clients for a certificate: `not asked for`, `accepted`, `required` | `accepted` |
| `tls.cipherList`, `tls.cipherSuites13`, `tls.priority` | The ciphers as the file writes them: the list, the suites of TLS 1.3, and the line for GnuTLS | `HIGH:RC4` |
| `tls.cipherList.selectors`, `tls.cipherList.excluded`, `tls.cipherList.selectNothing`, `tls.cipherList.own`, `tls.cipherGroup`, `tls.cipherList.securityLevel` | Its keywords, what it or the list of banned ciphers of a FortiGate excludes, words that select nothing or whose suites are all taken out again, a list of a program's own, a group of ciphers that is defined elsewhere, and the security level that the list sets for OpenSSL | `HIGH RC4` |
| `tls.cipherSuites.source` | Who chooses the cipher suites: the file, the library, or the firewall | `named in this file` |
| `tls.groups`, `tls.signatureSchemes`, `tls.keyExchange.default` | The groups and signature schemes as the file writes them, and who chooses the key exchange when it does not | `X25519MLKEM768:X25519` |
| `tls.cipherSuites.note`, `tls.groups.note`, `tls.signatureSchemes.note` | What there is to say about such a list in program code | `a part of the list is chosen at run time or has a name that is not known` |
| `tls.permits.weak`, `tls.permits.null`, `tls.permits.export`, `tls.permits.anonymous`, `tls.permits.null.oldSoftware`, `tls.permits.export.oldSoftware`, `tls.permits.anonymous.oldSoftware` | What a list lets through, and which part of it says so: weak ciphers, none at all, export ciphers, no authentication. With `.oldSoftware` it holds for old versions of the program only | `RC4` |
| `tls.forwardSecrecy`, `tls.strength`, `tls.sslv3`, `tls.inherits`, `tls.algorithms.off` | Switches of firewalls and appliances: forward secrecy (`required`, `not required`, `off`), the level of strength, SSL 3.0, whether a parent profile sets the rest, and algorithms that are turned off | `off` |
| `tls.setting.NAME` | A setting as the file writes it | `MD2, MD5, SHA1 jdkCA & usage TLSServer, RSA keySize < 1024` |
| `tls.setting.notInEffect` | Lines that a later or an earlier line overrides, that another setting switches off, or that are not in use because TLS is off | `line 3 (minprotocol): line 9 sets it again, and the last one counts` |
| `tls.switchedOff` | The setting that switches TLS off, with its line, or the one that would switch it on and is not in the file (`enabled is not set`). The entry names no version and no cipher | `SSLEngine off, line 12` |
| `tls.passedOn` | The setting with which a gateway, such as one of Istio, passes TLS on to the server behind it, with its line, or the words that it is not set and which value holds then. The entry names no version and no cipher | `mode: PASSTHROUGH, line 8` |
| `tls.switchedOff.server` | Set where a server, or one listener of it, has no TLS and listens on its own computer only | `this computer: the server listens on no other address` |
| `tls.switch.notSet` | The setting without which a program uses no TLS, where it is not in this file but can stand in another one of the same program, where a variable gives its value, or where only some releases of the program need it. The versions and ciphers of the entry are in use only then | `client_tls_sslmode is not set here, and without it TLS is not used. Another file of the same program can set it` |
| `tls.certificateFile`, `tls.keyFile`, `tls.filesNotLinked` | The files that the settings name, and those that are not linked to an asset, with the reason | `/etc/tls/leaf.crt` |
| `java.tls.disabledAlgorithms`, `java.tls.notDisabled` | `java.security`: the list of what is disabled, and old algorithms that are not in it | `SSLv3, TLSv1, TLSv1.1, RC4, DES, MD5withRSA, DH keySize < 1024, ...` |
| `certificateCheck` | `off` when a client does not check the certificate | `off` |
| `protocol.peerNotChecked` | How a program switches off the check of a certificate or a host key | `goes on with a host that is not known (WarningPolicy)` |
| `ats.exception`, `ats.forwardSecrecy` | App Transport Security of iOS and macOS: an exception, and forward secrecy that is not required | `not required` |
| `aws.securityPolicy`, `aws.securityPolicy.content`, `aws.securityPolicy.reason` | A policy of AWS by its name, the day of the documentation that says what is in it, and why it is not the one that the file names | `ELBSecurityPolicy-TLS-1-0-2015-04` |
| `policy.mode`, `policy.allows`, `policy.keySizes` | A policy file of a TLS library: how it lists what is allowed, when that is nothing, and for what its key sizes hold | `the file lists what is enabled` |
| `gnutls.priorities`, `gnutls.takenAway`, `gnutls.minVerificationProfile` | GnuTLS: the priority lines, what it takes away, and the lowest security profile | `SYSTEM=NONE` |
| `nss.fipsMode`, `pkcs11.module` | The module list of NSS: whether the FIPS mode of its own module is on, and the file of another module | `off: the module does not have the flag FIPS` |
| `nss.LIMIT`, `nss.allowedForOtherUses` | NSS: a limit by its name, such as `nss.rsa-min`, or a demand (`nss.tls-require-ems`), and algorithms that are allowed for other things than TLS | `des-ede3-cbc/pkcs12-legacy,smime ...` |
| `nss.disallow`, `nss.allow`, `nss.disable`, `nss.enable`, `nss.offByDefault` | NSS: the lists of a policy line that changes the defaults of the library, as they are written, and algorithms that a policy line allows and switches off for TLS until a program switches them on | `MD5 RC4 DES-EDE3-CBC` |
| `schannel.section`, `schannel.endpoint`, `schannel.protocol`, `schannel.algorithm`, `schannel.enabled`, `schannel.disabledByDefault`, `schannel.scope` | Windows SCHANNEL: the part of the Registry, `Server` or `Client`, the protocol or algorithm, its switch, the second switch that a version of a protocol has, and `policy` for a list from a policy | `protocols` |
| `schannel.state` | That a version of TLS or SSL is off by default and not off: Windows gives it to a program that asks for it by name | `off by default: only a program that asks for this version by name gets it` |
| `schannel.curves` | The curves of a list for TLS, in its order | `x25519, ECDHE-P-256` |
| `schannel.minimumBits`, `schannel.clientMinimumBits`, `schannel.serverMinimumBits` | The smallest key exchange that Windows accepts, in bits | `2048` |

### Settings of SSH

| Property | What it says | Example |
|---|---|---|
| `ssh.side`, `ssh.context` | `server`, `client` or `not known from the file name`, and the `Host` or `Match` line | `server` |
| `ssh.SETTING` | A list as the file writes it, under the name of the setting: `ssh.Ciphers`, `ssh.KexAlgorithms`, `ssh.MACs` and so on | `aes256-ctr,aes128-cbc` |
| `ssh.setting.NAME` | Another setting, such as `ssh.setting.RequiredRSASize` | `2048` |
| `ssh.SETTING.change`, `ssh.SETTING.notInEffect`, `ssh.SETTING.notAllowed` | What a `+`, `-` or `^` in front of the list does, a second line that has no effect, and a setting in a place where the program does not take it | `added to the OpenSSH default list` |
| `ssh.keyExchange.default` | Who chooses the key exchange when the file does not | `the file does not set KexAlgorithms: the OpenSSH default ...` |
| `ssh.include` | A line that brings in other files, which are read by themselves | `line 1 includes conf.d/*.conf: ...` |
| `ssh.strongCrypto`, `ssh.cbcCiphers` | Switches of firewalls and routers | `on` |

### Settings of VPN, networks and sign-in

| Property | What it says | Example |
|---|---|---|
| `protocol.name`, `protocol.algorithms.basis` | The protocol, and why its algorithms are known when the file does not name them | `WireGuard` |
| `protocol.weakVersion` | An old version that is allowed, in words. One entry can name several | `TLS 1.0 is enabled` |
| `protocol.noIntegrity` | Why nothing protects the data against a change, in words | `the two sides agreed on none as the MAC` |
| `protocol.noEncryption` | Why there is no encryption, in words. Also set where a file as a whole says that a server speaks without TLS (`ssl = off` of PostgreSQL) or that a listener does (`tls_disable = 1` of Vault), unless the same file says that it listens on its own computer only | `SNMP community messages have no encryption` |
| `protocol.integrityOnly` | The standard that defines the setting without encryption for integrity alone, beside `protocol.noEncryption`. The finding `weak/no-encryption` is then `high`, and `critical` everywhere else | `RFC 9150, section 1` |
| `protocol.presharedKeyMix` | `true` when WireGuard mixes a shared key into the connection | `true` |
| `ipsec.connection`, `ipsec.proposals`, `ipsec.proposals.count`, `ipsec.defaultProposals`, `ipsec.strict` | An IPsec connection: its name, its proposals as they are written, how many there are, whether the defaults of the program are among them, and whether only the listed ones are offered | `conn site-to-site` |
| `ipsec.auto` | What the program does with a connection of `ipsec.conf` when it starts | `ignore: the program does not load the connection when it starts` |
| `ipsec.setting.notInEffect`, `ipsec.setting.twice` | A proposal that another line for the same setting replaces, with its line, and a setting that has two values: strongSwan uses the last one, and Libreswan does not load the connection when they differ. In a file for `setkey`: the line that adds an entry again, which the system refuses, and an `update` of an entry, which not every system takes the algorithms of | `ike = 3des-md5-modp1024 (line 3)` |
| `ipsec.keyExchange`, `ipsec.groups`, `ipsec.pfs` | The key exchange, the groups, and forward secrecy | `the proposals name no key exchange of their own: the data ...` |
| `ipsec.integrity`, `ipsec.protocol`, `ipsec.keys` | A proposal without an algorithm for integrity where the file does not show which program reads it, a protocol without encryption or beside it, and keys that were typed in | `typed in, and not from IKE` |
| `ike.version`, `ike.mode`, `ike.encryption`, `ike.hash`, `ike.group`, `ike.authentication` | IKE in the settings of routers and firewalls. `configured` when the algorithms are linked, else `left to the default` | `1 and 2` |
| `l2tp.ipsec`, `pptp.encryption` | L2TP and PPTP: whether IPsec is required, and the encryption | `required` |
| `openssl.sha1Signatures`, `openssl.defaultProperties`, `openssl.legacyProvider`, `openssl.renegotiationWithoutRfc5746` | Switches of `openssl.cnf` that change what every program gets: signatures over SHA-1, the properties that an algorithm has to have, the provider with the retired algorithms, and renegotiation in its old form | `switched on` |
| `sap.tls.options`, `sap.tls.groups`, `sap.tls.tripleDes` | The cipher suites in the profile of a SAP system: the number in front of them, which stands for versions and options of TLS, the groups of suites that it names, and that Triple DES stands at the end of the list | `at the end of the list` |
| `sap.snc.protection`, `sap.snc.leastAccepted`, `sap.snc.acceptedWithoutSnc` | SNC of a SAP system: what it gives, the least that it accepts, and the kinds of connections that may come without it | `authentication only` |
| `sap.password.oldHashes`, `sap.password.hash`, `sap.password.iterations` | How a SAP system stores passwords: whether hashes of the old form are made, and the hash function and rounds of the new form | `only hashes of the old form are made` |
| `encryption`, `encryption.refused` | PPP: that encryption is off or for the sign-in only, and a kind of it that is refused. Kubernetes: what encrypts new data that it stores, and in brackets what older data is read with | `off` |
| `openvpn.dataCiphers`, `openvpn.ciphers`, `openvpn.auth`, `openvpn.digest`, `openvpn.mode` | OpenVPN: the ciphers, the hash of the packets, and one static key for both sides. Where a file sets none and OpenVPN has one default for it, the default is named | `AES-256-GCM:BF-CBC` |
| `wireguard.peers`, `wireguard.presharedKeys`, `wireguard.role`, `wireguard.withoutKey` | WireGuard: how many peers, how many of them with a shared key that is used, what a key is for, and places without a key | `1` |
| `wifi.product`, `wifi.versions`, `wifi.keyManagement`, `wifi.pairwise`, `wifi.wpaPairwise`, `wifi.rsnPairwise`, `wifi.group`, `wifi.saeGroups`, `wifi.wep`, `wifi.macsec` | Wi-Fi: the program, the versions of WPA, the sign-in, the ciphers, the groups, and where the keys for WEP come from. For a network without encryption `protocol.noEncryption` says why. `wifi.macsec` is the cipher of MACsec on a wired network, which the same programs set up | `wpa_supplicant` |
| `kerberos.enctypes.notInEffect` | The weak encryption types that stand in a list for tickets in `krb5.conf` and that do not count, because `allow_weak_crypto` is `false` in the same file. That switch takes nothing out of `supported_enctypes` and `master_key_type` | `des-cbc-crc: allow_weak_crypto is false` |
| `kerberos.enctypes`, `kerberos.enctypes.future`, `kerberos.weakCryptoAllowed`, `kerberos.setting.NAME`, `kerberos.setting.NAME.notInEffect`, `kerberos.setting.NAME.final` | `krb5.conf` and the policy of Windows: the encryption types that are allowed, `allowed` when a policy of Windows also allows every type that is still to come, `true` when weak ones are allowed, a setting as it is written, a line that has no effect, and a line that MIT Kerberos passes over from release 1.22 on, because a part of the file with the same name is marked as final before it | `des-cbc-md5, rc4-hmac` |
| `kerberos.linesRefused` | `krb5.conf` and `kdc.conf`: the lines that the library of Kerberos refuses, each with what is wrong and which library refuses it. MIT Kerberos then reads nothing of the file, and Heimdal nothing behind the line. The settings are reported as they are written, and the file counts as read in part | `line 2: white space inside the name: refused by MIT Kerberos and Heimdal` |
| `kerberos.enctype`, `kerberos.keys`, `kerberos.realms`, `kerberos.registry` | A key table: the number of the encryption type, how many keys and realms, and what the registry of IANA says about the type | `3` |
| `snmp.version`, `snmp.versions`, `snmp.securityLevel`, `snmp.auth`, `snmp.privacy` | SNMP: the versions, and whether messages are signed and encrypted | `3` |
| `cisco.section`, `cisco.encryption`, `cisco.integrity`, `cisco.hash`, `cisco.prf`, `cisco.group`, `cisco.authentication`, `cisco.modulus`, `cisco.passwordType`, `cisco.passwordStorage` | Cisco: the block of commands, and what stands in it; of a stored password the number of its type (`0` for one in the clear, and for an ASA the word `encrypted` or `pbkdf2`) and how it is kept | `Cisco IKEv2 proposal` |
| `policy.name`, `policy.state`, `policy.scope`, `policy.protocols`, `policy.smallestKeys`, `policy.sha1InCertificates`, `policy.notInEffect`, `policy.note` | The cryptographic policy of Fedora and Red Hat: its name, whether it is in force or only a definition, for which programs a part of it is, the versions, the smallest keys (`EC` holds for Java only) and SHA-1 in certificates, the lines of which something does not count because a later line replaces it or takes it out (in the policy files of GnuTLS and NSS too, where also a setting of the other mode or in the wrong section does not count), and a note on `LEGACY`, on modules such as `SHA1` that allow older algorithms, and on a line that crypto-policies or GnuTLS refuses, or on a second policy, a line that is too long or a value that is not understood in a file of NSS | `in force` |
| `ipsec.keys` | Keys for IPsec in a file for `setkey`: they stay until someone changes them | `set by hand, and not changed by a key exchange` |
| `ansible.module`, `ansible.runs`, `newKey.size` | A task of Ansible that makes a key, parameters or something signed: the module, that the task runs only when somebody asks for one of its tags (`tags: never`), and a size that is left out | `openssl_privatekey` |
| `wsSecurity.suite`, `opcua.policy` | The name of a suite of WS-SecurityPolicy or of a security policy of OPC UA. The algorithms behind it are entries | `Basic256Sha256` |
| `dnssec.validation`, `dnssec.keySize`, `dns.cookieAlgorithm` | BIND: whether signatures are checked, a key size that is left out, and the algorithm of cookies | `left to the default` |
| `smb.scope`, `smb.serverMinProtocol`, `smb.serverMaxProtocol`, `smb.clientMinProtocol`, `smb.clientMaxProtocol`, `smb.serverSigning`, `smb.clientSigning`, `smb.serverEncryption`, `smb.clientEncryption`, `smb.encryptionAlgorithms`, `smb.signingAlgorithms`, `smb.clientEncryptionAlgorithms`, `smb.clientSigningAlgorithms`, `smb.ntlmAuth`, `smb.lanmanAuth`, `smb.clientLanmanAuth`, `smb.clientPlaintextAuth` | Samba: `global` or `share`, and the setting with that name in `smb.conf`. A list of algorithms is `configured`, or `none` where all are taken out | `global` |
| `smb.logon` | Samba: the ways to log on that a setting lets in, and what they are made of | `NTLMv2 (HMAC-MD5)` |
| `oracle.endpoint`, `oracle.policy`, `oracle.algorithms`, `oracle.version` | Oracle Net: `server`, `client` or `TLS`, whether encryption is required, the algorithms and the version | `server` |
| `database.tls`, `database.server` | The address of a database: the parameter that turns TLS off, and whether the server is another computer | `off: sslmode=disable` |
| `machineKey.validation`, `machineKey.decryption` | ASP.NET: the algorithms of the machine key | `HMAC-SHA-1` |
| `s2k.mode`, `s2k.count`, `digest.weak` | GnuPG: how a passphrase is hashed, how often, and that signatures with MD5 are accepted | `the passphrase is hashed once` |

### The registry of Windows

SCHANNEL, the TLS versions, Kerberos and the signing of SMB have their names in the tables above. `left to the default` stands where a switch is not set.

| Property | What it says | Example |
|---|---|---|
| `registry.key` | The key that a setting stands in. `CurrentControlSet` is the set of settings that counts | `HKLM\SYSTEM\CurrentControlSet\Control\Lsa` |
| `registry.state` | That the file was not closed cleanly, so that changes that stand only in its logs are missing | `the hive was not closed cleanly; changes in its logs were not applied` |
| `windows.fipsSwitch` | The switch of Windows for FIPS: `on` or `off`. It is no proof that a validated module is in use | `on` |
| `windows.programs` | `those of 32 bits` where a setting holds only for them | `those of 32 bits` |
| `windows.privateKey` | On a certificate in a store of Windows: that Windows keeps a private key for it | `Windows keeps a private key for it` |
| `windows.store`, `windows.standing`, `windows.certificates` | On the entry for a store of Windows with certificates that are not trusted: the store and whose it is, that its certificates are forbidden, and how many different ones could be read in it | `Disallowed of the computer` |
| `dotnet.version`, `dotnet.strongCryptography`, `dotnet.versionsOfTheSystem` | The .NET Framework: for which of its versions the settings hold, whether its programs are held to strong cryptography, and whether they take the TLS versions of Windows | `4.0 and later` |
| `lsa.logon`, `lsa.lmHash` | The old answers that this level still sends when a user signs in to another computer, and that a new password is also stored as an LM hash. Both are made with DES |
| `lsa.LmCompatibilityLevel`, `lsa.NoLMHash` | The sign-in of Windows: the level from 0 to 5 that says which answers of LM and NTLM are sent and accepted, and `1` when no LM hash of a new password is kept | `5` |
| `smb.version1`, `smb.version2`, `smb.serverSigning.version1`, `smb.clientSigning.version1` | File sharing of Windows: whether SMB 1 is `on`, whether SMB 2 and 3 are, and whether signing is `offered` in SMB 1 | `off` |
| `rdp.scope`, `rdp.connections`, `rdp.securityLayer`, `rdp.encryptionLevel`, `rdp.networkLevelAuthentication` | Remote Desktop: `local` or `policy`, whether connections are `allowed`, what protects them (`RDP`, `negotiated`, `TLS`), the level of the encryption of RDP itself, and whether a user has to sign in before a session begins | `TLS` |
| `rdp.withoutNegotiation` | Remote Desktop with `negotiated`, where no sign-in is required before a session: what a client gets that does not ask for TLS | `a client that does not ask for TLS gets the encryption of RDP itself` |
| `rdp.replacedByPolicy` | The settings of Remote Desktop of the computer, where a policy in the same file says some of them too: those of the policy count | `a policy in the same file says some of these settings, and its values count` |

### Program code, programs and libraries

| Property | What it says | Example |
|---|---|---|
| `found.by` | How it was found: `call in source code`, `compiled program`, `deep scan`, `network capture`, `network scan`, `log of Zeek`, `log of Suricata` | `compiled program` |
| `library` | The name of the library, as this tool knows it; for a package file the library behind the package | `OpenSSL` |
| `library.support` | `ended` when the project of the library no longer repairs this version | `ended` |
| `library.fileNumber` | The number in the name of the file of a library, where it is not known to be the version of the library | `30` |
| `library.sha256` | SHA-256 of a library that is a file of its own, or `several files that differ` | `several files that differ` |
| `package.name` | The name of the package in its registry | `org.bouncycastle:bcprov-jdk18on` |
| `package.registry` | The registry | `Maven` |
| `package.purl` | The package URL, the same as in `purl` | `pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78` |
| `package.askedFor` | The versions that the file asks for, where it settles none | `^4.1.1` |
| `package.fromElsewhere` | `true` when the package comes from a repository, an address or an archive | `true` |
| `library.notMaintained` | What the registry says of a package that nobody maintains any more | `npm marks it as deprecated: its development has been discontinued` |

### Networks and running programs

| Property | What it says | Example |
|---|---|---|
| `capture.connections`, `capture.servers` | How many connections agreed on this, and that more servers did than are listed | `1` |
| `capture.notSeen`, `capture.resumed`, `capture.postQuantumNotTaken` | What the capture or the log cannot show, a session that was taken up again, and a server that did not take the post-quantum key exchange of the client | `the certificate and the signature, which TLS 1.3 encrypts` |
| `ssh.kex`, `ssh.hostKey`, `ssh.ciphers`, `ssh.macs`, `ssh.software` | What an SSH server agreed on or offers, and the program it names | `diffie-hellman-group14-sha256` |
| `scan.tool` | The scanner whose result was read | `nmap` |
| `server.hostName`, `server.product`, `server.version`, `server.cpe` | What a scanner says about the program behind a port: the name of the computer, the program, its version and its CPE name | `nginx` |
| `server.system`, `server.system.accuracy`, `server.system.cpe` | The operating system as nmap guesses it, how sure nmap is in percent, and its CPE name | `Linux 5.15` |
| `server.notKnown` | What a scanner tried to find out about the server without a clear answer, and what its result leaves out or says in a form that is not read. The entry says nothing about it, and the file counts as read in part | `SSL 2.0; the groups of the key exchange` |
| `running.state`, `running.library`, `running.program`, `running.processes` | A library that a running program has loaded: `loaded`, its file, the program, and how many processes. `available` for an algorithm of the kernel | `loaded` |
| `running.kernel` | On an algorithm that the kernel offers: the names that the kernel has for it, joined with `, `. A generator of random numbers, which the kernel calls `stdrng`, stands under the name of its driver | `cbc(aes), cts(cbc(aes))` |

### Links between assets

| Property | What it says | Example |
|---|---|---|
| `related.ROLE` | In CycloneDX 1.6: the identifier of an asset with this role, such as `publicKey`, `algorithm`, `issuerCertificate`, `signerKey`, and `protectionOfACopy` for the cipher of another copy of a private key. In 1.7 it is in `relatedCryptographicAssets` | `crypto/public-key/...` |
| `link.toNothing`, `link.disagree` | `assess`: links of a document that point at nothing, and links that contradict each other. In words | `its algorithm is given as "alg-9", which is not in the document` |

### About the scan

These stand in `metadata.properties`.

| Property | What it says | Example |
|---|---|---|
| `scan.started`, `scan.finished` | The times. `--timestamp` and `SOURCE_DATE_EPOCH` (seconds since 1970, in digits alone) set both | `2026-01-01T00:00:00Z` |
| `scan.root` | A path that was scanned, as it was given | `srv` |
| `scan.filesExamined`, `scan.filesWithAssets`, `scan.bytesRead`, `scan.programFiles`, `scan.codeFiles` | How much was looked at | `67` |
| `scan.complete` | `no` when something was left out, else `not known`: no scan can say that nothing is missing | `not known` |
| `scan.unreadable`, `scan.unreadablePath` | How many files could not be read, and which, with the reason | `53` |
| `scan.partlyRead`, `scan.partlyReadPath` | How many were read in part, and which | `0` |
| `scan.notUnderstood`, `scan.notUnderstoodPath` | How many name cryptography in a form that was not read, and which; for program code with the line (`web/a.js:3: imports crypto-js`) | `27` |
| `scan.ignored`, `scan.ignorePattern` | How many files `--ignore` left out, and the pattern | `0` |
| `scan.linksNotFollowed`, `scan.specialFilesSkipped`, `scan.internalErrors` | Links (symbolic ones, and hard links of a tar archive to a file that is not in it) and devices that were passed over, and errors of this tool | `656` |
| `scan.binaryNotSearched` | Binary files of a form that no reader knows. Only their beginning was looked at: `--deep` searches them | `12` |
| `scan.limitReached` | A limit that was reached: `max-files`, `max-entries`, `max-depth`, `archive-entries`, `archive-bytes`, `archive-depth`, `cipher-suites` (more cipher suites in one CBOM than are taken apart, with `assess`), `max-time` (the time of `--max-seconds` was over) and `stopped` (an AI agent ended the scan). The text and the HTML report say in words what each one means. `max-entries` stands for the different entries of the result, and for the finds in one archive or image: those are held until its end, at most ten times as many. `archive-bytes` stands for the bytes that were unpacked, for the blocks of packed data and for a file that is too large to be held in memory, `archive-entries` for the entries of an archive and for the names and folders of a disk image that are held at one time | `archive-bytes` |
| `scan.notOpened.KIND` | How many archives, disk images or file systems of this kind stayed closed | `2` |
| `scan.codeNotRead.LANGUAGE` | How many files of program code are in a language that is not read | `1` |
| `scan.lists`, `scan.listsReadBy` | How many files are a list themselves (an SBOM, a CBOM, a file of findings), and what that means for the result. What such a list names is not counted as used here | `1` |
| `scan.packageFiles` | How many package files were read | `3` |
| `scan.packagesReadBy` | What was read of them, and what not | `3 package files were read ...` |
| `scan.programsNotTakenApart.KIND` | How many programs of this kind were not taken apart, only searched for version texts; of `compiled Python`, which is not searched for them either, how many files | `1` |
| `scan.codeReadBy`, `scan.programsReadBy` | What reading code and programs can show, in words | `Program code: 1 file was read, by its calls of ...` |
| `scan.option.recursive`, `scan.option.oneFileSystem`, `scan.option.archives`, `scan.option.deep` | Whether sub-folders, other file systems and archives were entered, and whether the scan was a deep one | `true` |
| `scan.option.programs`, `scan.option.code` | `false` with `--no-programs` and `--no-code` | `false` |
| `scan.option.functions`, `scan.option.policy` | How many functions `--functions` named, and the policies of `--policy` | `cnsa-2.0,cnsa-1.0` |
| `scan.policy.NAME` | What the policy with this name is, what it says of itself, and the document that it rests on | `CNSA 1.0 (the older list). This is the older list. ...` |
| `scan.option.running` | `true` with `--running` | `true` |
| `scan.option.running.processes`, `scan.option.running.unreadable` | With `--running`: how many programs were running, and how many of them could not be read | `501` |
| `scan.option.running.cpuAES`, `scan.option.running.cpuSHA` | Whether the processor has instructions for AES and SHA: `yes`, `no`, `mixed` | `yes` |
| `scan.option.running.kernelUnclassified` | How many names of `/proc/crypto` this tool does not know, each counted once. Those are listed as entries that were not identified, except for a name with characters that the names of the kernel do not have. Compressors and checksums are not counted | `2` |
| `scan.source.repository`, `scan.source.branch`, `scan.source.commit`, `scan.source.note` | The git repository at the top of the scanned folder | `https://example.org/shop/app.git` |
| `fips.sources` | The documents behind the property `fips` | `FIPS approval of each algorithm: NIST CMVP approved ...` |
| `os.cpeAsWritten` | On the component of an operating system: a CPE name that is not in one of the two known forms | `cpe:2.3:o:amazon:amazon_linux:2023` |

### assess, merge and join

| Property | What it says | Example |
|---|---|---|
| `assessed.at`, `assessed.timeBefore`, `assessed.policy` | `assess`: when the document was judged, the time that stood in it before, and the policy | `cnsa-2.0` |
| `assessed.policy.NAME` | What the policy with this name is, what it says of itself, and the document that it rests on | `CNSA 1.0 (the older list). This is the older list. ...` |
| `assessed.assets`, `assessed.assetsOfOtherTools`, `assessed.findings`, `assessed.nameNotRecognised`, `assessed.cipherSuitesNotTakenApart` | How many assets it has, how many of them another tool wrote, how many findings there are, a name that was not recognised, and how many different cipher suites, groups and signature schemes were left whole | `2` |
| `assessed.nameNotRecognised.more` | `assess`: at most 100 names that were not recognised are listed. This is how many more there are | `5` |
| `assessed.signatureRemoved` | `assess`: the document was signed. A signature holds for the document as it was signed, so it is left out of the one with the findings, also on an entry that got findings | `the document was signed before the findings were added` |
| `merge.added` | `true` on what `merge` added to an SBOM | `true` |
| `merge.extended` | On a library that the SBOM had already: what `merge` added to its component, instead of a second one: `properties`, and `evidence` or `evidence.occurrences` where the SBOM had none | `properties, evidence` |
| `merge.time`, `merge.timeOfSbom`, `merge.phases`, `merge.raised`, `merge.link` | When the two were put together, the time of the SBOM before, the phases that this tool added, a change of the CycloneDX version, and what links the two | `2027-01-15T08:00:00Z` |
| `join.documents`, `join.sha256`, `join.time`, `join.phase`, `join.author`, `join.manufacturer`, `join.manufacture`, `join.supplier` | `merge --join`: how many documents, and for each of them its SHA-256 and what its `metadata` says | `3` |
| `join.from` | The documents that an asset comes from | `host-a, host-b` |
| `join.differs.N` | What another document says differently, with its name | `host-b: expired` |
| `join.notCarried` | What was left out of a document | `signature` |
| `handedOn.secretsLeftOut` | `assess` and `merge`: how many secrets were recognised in a document of another tool and left out: the value of a key, a password or a token, a sign-in or a token in an address, and the value of a property whose name says that it holds one. `merge --join` says it on the entry of each document. In SPDX 2.3 it stands in the comment of the document | `2` |
| `value.leftOut` | On an asset whose value was one of them | `true` |

### Findings

These stand on the entries of `vulnerabilities`, with `--vulnerabilities`.

| Property | What it says | Example |
|---|---|---|
| `category` | `weak-today`, `harvest-now-decrypt-later`, `protection`, `lifecycle`, `quantum-deadline`, `policy`, `quantum-reduced`, `needs-review`, `post-quantum` | `quantum-deadline` |
| `source` | The document that the rule rests on | `NIST, Cryptographic Algorithm Transitions, 30 December 2026` |

### Not recognised

| Property | What it says | Example |
|---|---|---|
| `NAME.notRecognised` | What stands in the place NAME and is not known to this tool, such as `tls.cipherList.notRecognised`, or only that something was not recognised there. Nothing is guessed for it, and the asset gets a finding for review | `the curve x of an EC key` |

## SPDX

`--format spdx` and `--format spdx-2.3` write SPDX 2.3 as JSON. It has no fields for cryptography. Each asset is a package (`primaryPackagePurpose` is `OTHER`), and two kinds of annotations carry the rest. A later `merge` reads them again.

| In an annotation | What stands behind it |
|---|---|
| `qnsqy-cbom:component=` | The whole entry of the CBOM, as JSON in one line |
| `qnsqy-cbom:finding=` | One finding: rule, severity in brackets, text |

The comment of the package for what was scanned says how complete the scan is and, with `--policy`, what each policy is. The package of a library that a package file names has `versionInfo` and an external reference of the type `purl`.

The identifier of a package is `SPDXRef-qnsqy-cbom-` and the identifier of the asset, with a `-` for every sign that SPDX does not allow.

### SPDX 3.0.1

`--format spdx-3.0.1` writes a graph in JSON-LD. SPDX 3.0.1 has no type of its own for cryptography. Each asset is a `software_Package`, or a `software_File` where the CBOM has a file. What SPDX has no field for stands in the extension that it keeps for properties of CycloneDX (`extension_CdxPropertiesExtension`), each entry with a name and a text:

| In the extension | What stands behind it |
|---|---|
| `qnsqy-cbom:bom-ref` | The identifier of the asset in the CBOM. References inside `qnsqy-cbom:cryptoProperties` lead to it |
| `qnsqy-cbom:cryptoProperties` | The cryptographic fields of CycloneDX, as JSON in one line |
| `qnsqy-cbom:finding` | One finding. An asset with three findings has three such entries |
| `qnsqy-cbom:component.evidence` | The places where it was found, as JSON in one line |
| `qnsqy-cbom:license` | A licence that has no identifier of SPDX, or of which the CBOM does not say whether it was declared or concluded |
| `qnsqy-cbom:value.leftOut` | `true` where a given CBOM held the value of a key, a password, a salt or other material. It is not repeated |
| `qnsqy-cbom:externalReferences.leftOut` | How many addresses of a given CBOM were left out, because they are none of another computer |
| `qnsqy-cbom:scan.version`, `qnsqy-cbom:scan.producer` | On the list itself (`software_Sbom`): what `--target-version` and `--target-producer` say |
| all other properties of the CBOM | As [above](#the-properties), under the same names |

A link is a `Relationship`: `contains` from the list to the assets that no other asset leads to, `dependsOn` as in the CBOM, and `other` with the comment `implements` where a library provides an algorithm. The last does not say that the algorithm is used. `hasDeclaredLicense` and `hasConcludedLicense` lead to a licence.

The people and the organisation of `--author` and `--author-organization` stand in `createdBy`, or the tool where none is given. The tool also stands in `createdUsing`. The identifiers (`spdxId`) follow from the content and the time, so that the same files at the same `--timestamp` give the same bytes. The address in `@context` is an identifier. The tool does not fetch it.

## SARIF

SARIF 2.1.0, one result for each finding, with the rule, the file and the line. `partialFingerprints` holds `qnsqyCbomFinding/v1`, by which a system tells whether it knows a finding from an earlier run. These names stand in `properties`:

| Property in SARIF | Where | What it says |
|---|---|---|
| `security-severity` | result, rule | A number from 0 to 10, by which some systems sort |
| `severity`, `category` | result | The words of this tool, as in [JSON Lines](#json-lines) |
| `asset` | result | The identifier of the asset in the CBOM |
| `state` | result | The state of that key or certificate, as in [JSON Lines](#json-lines). Left out where no file states it |
| `source` | result | The document that the rule rests on |
| `deprecatedAfter`, `disallowedAfter` | result | The years of NIST, as in [JSON Lines](#json-lines) |
| `place`, `places` | result | The number of this place, and how many places the finding has. A finding has one result for each place, up to 100, as long as the document has fewer than 25,000 results. A note of the run says how many were left out |
| `inImage` | result | In a container image: that a later layer removes or replaces the file |
| `member`, `memberLine` | result | In an archive or image: the file inside, and its line. SARIF can only point at the outer file |
| `tags` | rule | Words for a filter: `security`, `cryptography`, the category, and the number of the CWE where the rule has one |
| `filesExamined`, `scanIncomplete`, `filesNotUnderstood`, `archivesNotOpened` | run | What was looked at, and what was left out |
| `limitsReached`, `cipherSuitesNotTakenApart` | run | The limits that were reached, and with `assess` how many cipher suites, groups and signature schemes were left whole. Left out when there is none. A note of the run says in words what each limit means |
| `programCode`, `programCodeNotRead`, `notCovered`, `compiledPrograms` | run | What reading code and programs can show, in words, and the languages that are not read |
| `packageFiles` | run | How many package files were read, and for what |
| `note` | run | That no finding is no proof |

## CSV

Every cell stands in quotes, and the first line names the columns. So that a spreadsheet takes no cell for a formula, a text that begins with `=`, `+`, `-` or `@` gets a `'` in front. A semicolon in front of such a sign is written as `\u{3b}`, because some spreadsheets start a new cell behind it, and signs that steer a terminal are written in the same way.

| Column of `scan` and `assess` | What it says |
|---|---|
| `kind`, `name`, `basis`, `id` | As in [JSON Lines](#json-lines). `not read` stands in `kind` for a file or a language that was not read, with the reason in `name`. One such row counts the links that were not followed, and one the files that are lists themselves. One says what an option such as `--no-code` left out. Each limit that was reached has a row too, with the number of cipher suites that were left whole in `places`. Archives that stayed closed, and files that could not be read or only in part, stand in the CBOM, in SARIF, in JSON Lines, in the HTML report and in the text. With `--strict` the exit code says it for every format |
| `first_location`, `line`, `places` | The first place, and how many there are |
| `highest_severity`, `findings` | The highest severity, and the rules of the findings |
| `seen_in` | The kinds of its places: the words of the property `seenIn` |
| `state` | The state of a key or a certificate, as in [JSON Lines](#json-lines). Empty where no file states it |

| Column of `plan` | What it says |
|---|---|
| `step`, `stage`, `severity`, `name`, `evidence`, `change`, `state`, `condition` | As the fields of a step in [the JSON of `plan`](#the-json-of-plan), where `step` is its `number` |
| `first_location`, `places` | The first place, and how many there are |
| `reasons`, `advice`, `after`, `needs`, `missing` | The texts or numbers of the lists, one behind the other |
| `rests_on_it`, `files` | How many assets rest on it, and in how many files |
| `what_rests_on_it` | What that is: how many of each kind, with the first names |
| `not_counted` | What the links of the CBOM do not show |
| `seen` | Where else the same thing was seen, and what follows from that, as sentences |

## JSON Lines

One JSON object in each line. The first line is the scan; behind it stand all assets, then all findings, then what was not read. `record` says which one a line is. [The schema](../schemas/own/lines.schema.json) holds for each line by itself.

```sh
qnsqy-cbom scan server --quiet --format jsonl > server.jsonl
jq -r 'select(.record == "finding" and .severity == "high") | "\(.rule)  \(.path):\(.line)"' server.jsonl
```

```text
weak/triple-des  srv/shop/Receipt.java:10
weak/protocol-version  etc/nginx/nginx.conf:10
weak/triple-des  etc/nginx/nginx.conf:10
weak/triple-des  etc/nginx/nginx.conf:10
quantum/harvest-now-decrypt-later  etc/ssl/shop.pem:1
quantum/harvest-now-decrypt-later  etc/nginx/nginx.conf:10
quantum/harvest-now-decrypt-later  etc/nginx/nginx.conf:10
```

**The first line: the scan** (`scan` in the schema)

| Field | Type | What it says |
|---|---|---|
| `record` | text | `scan` |
| `formatVersion` | number | `1`. Goes up when a field is taken away or changes its meaning |
| `tool` | text | `qnsqy-cbom` |
| `version` | text | Its version |
| `time` | text | The time of the scan |
| `scanned` | list of texts | The paths that were given |
| `filesExamined` | number | Files that were looked at |
| `assets` | number | How many lines of assets follow |
| `findings` | number | How many lines of findings follow |
| `incomplete` | yes or no | `true` when something was left out |
| `filesNotRead` | number | Files that could not be read |
| `filesPartlyRead` | number | Files that were read in part |
| `filesNotUnderstood` | number | Files that name cryptography in a form that is not read |
| `limitsReached` | list of texts | Limits that were reached |
| `cipherSuitesNotTakenApart` | number | With `assess`: how many different cipher suites, groups and signature schemes of the CBOM were not judged by their algorithms, because it names more than are taken apart. Left out when there is none |
| `archivesNotOpened` | object | Archives, disk images and file systems that stayed closed, by kind |
| `programsNotRead` | object | Programs that were not taken apart, by kind |
| `about` | list of texts | What `--target-name`, `--author` and their relatives say. Left out when there is none |
| `operatingSystems` | list of texts | The operating systems that the files say they are. Left out when there is none |
| `repositories` | list of texts | The git repositories at the top of the scanned folders. Left out when there is none |
| `policies` | list | The policies that the result was judged by (`--policy`). Left out when there is none |
| `policies.id` | text | Its word, as in the rule of its findings (`policy/cnsa-2.0`) |
| `policies.title` | text | What it is |
| `policies.source` | text | The document that it rests on |
| `policies.note` | text | What it says of itself: what its list does not say, and how it is read. Left out when it says nothing |

**An asset** (`asset` in the schema)

| Field | Type | What it says |
|---|---|---|
| `record` | text | `asset` |
| `id` | text | Its identifier, the `bom-ref` of the CBOM |
| `kind` | text | `algorithm`, `certificate`, `protocol settings`, `library`, `offered` for what a device only can do, or the type of the material as CycloneDX names it, such as `private-key` |
| `name` | text | Its name |
| `basis` | text | How it is known: the words of the property `basis`. One of `read`, `family-only`, `assumed`, `mentioned`, `reported` |
| `evidence` | text | What it is in the system: the words of the property `evidence`. One of `present`, `configured`, `referenced`, `linked`, `declared`, `loaded`, `observed`, `offered`, `mentioned`, `assumed`, `reported`, `unresolved` |
| `seenIn` | list of texts | The kinds of its places: [the words](#the-words-of-seenin) of the property `seenIn`. Left out where that is not known |
| `severity` | text | The highest severity of its findings, where it has any: `critical`, `high`, `medium`, `low`, `info` |
| `rules` | list of texts | The rules of its findings, where it has any |
| `state` | text | The state of a key or a certificate, in the words of CycloneDX: `pre-activation`, `active`, `suspended` for one that is switched off, `deactivated`, `compromised`, `revoked`, `destroyed`. Left out where no file states it |
| `places` | number | How many places it has |
| `at` | list | The first 20 of them |

**A finding** (`finding` in the schema)

| Field | Type | What it says |
|---|---|---|
| `record` | text | `finding` |
| `severity` | text | How severe it is: `critical`, `high`, `medium`, `low`, `info` |
| `category` | text | The question that it answers: the words of the property `category`. One of `weak-today`, `harvest-now-decrypt-later`, `protection`, `lifecycle`, `quantum-deadline`, `policy`, `quantum-reduced`, `needs-review`, `post-quantum` |
| `rule` | text | The rule |
| `asset` | text | The `id` of the asset that it is about |
| `name` | text | The name of that asset |
| `message` | text | What is wrong |
| `advice` | text | What to do |
| `source` | text | The document that the rule rests on |
| `state` | text | The `state` of that asset. Left out where no file states it |
| `cwe` | number | The number in the Common Weakness Enumeration, where there is one |
| `deprecatedAfter` | number | The year after which NIST deprecates the algorithm. `2026` says that it is deprecated since 30 December 2026. Left out when there is none, and when the finding names several cases |
| `disallowedAfter` | number | The year after which NIST disallows it for new protection; of `2032` NIST says that it is planned. When a finding is about several algorithms, both years belong to the one with the earliest year. Left out when there is none, and for what is disallowed today |
| `path` | text | The path, inside archives with `!/`. Left out when there is none |
| `line` | number | The line, where there is one |
| `places` | number | How many places it is about, when there are more than one. They are all or some of those of the asset: a finding that holds in one of three files names that file |
| `inImage` | text | In a container image: that a later layer removes or replaces the file |

**Something that was not read, or in part** (`not-read` in the schema)

| Field | Type | What it says |
|---|---|---|
| `record` | text | `not-read` |
| `path` | text | The path. A line that counts files has none, and neither has the one for what an option such as `--no-code` left out |
| `line` | number | The line, where there is one |
| `files` | number | How many files, in a line that counts them, such as the links that were not followed |
| `reason` | text | Why |

**A place** (`place` in the schema)

| Field | Type | What it says |
|---|---|---|
| `path` | text | The path, inside archives with `!/` |
| `line` | number | The line, where there is one |
| `inImage` | text | In a container image: that a later layer removes or replaces the file |

## The JSON of `plan`

`qnsqy-cbom plan server.cbom.json --format json`, [schema](../schemas/own/plan.schema.json). [docs/GUIDE.md](GUIDE.md#a-plan-with-dates) shows the same as text.

| Field | Type | What it says |
|---|---|---|
| `format` | text | What this document is: `qnsqy-cbom-plan` |
| `formatVersion` | number | `1`. Goes up when a field is taken away or changes its meaning |
| `tool` | object | The program that wrote it |
| `tool.name` | text | `qnsqy-cbom` |
| `tool.version` | text | Its version |
| `source` | text | The CBOM that the plan was made from |
| `assets` | number | How many cryptographic assets that CBOM lists |
| `coverage` | object or null | What the scan behind the CBOM looked at. `null` when the CBOM does not say it |
| `coverage.filesLookedAt` | number | Files that were looked at |
| `coverage.filesWithAssets` | number | Files in which something was found |
| `coverage.partlyRead` | number | Files that were read in part |
| `coverage.notUnderstood` | number | Files that name cryptography in a form that is not read |
| `coverage.specialFilesSkipped` | number | Pipes, sockets and devices, which are never opened |
| `coverage.unreadable` | number | Paths that could not be read |
| `coverage.ignored` | number | Paths that were left out because it was asked for |
| `coverage.archivesNotOpened` | number | Archives, disk images and file systems of kinds that are not opened |
| `coverage.codeNotRead` | number | Files of program code in languages that are not read |
| `coverage.programsNotTakenApart` | number | Programs that were not taken apart |
| `coverage.limits` | list of texts | Limits that were reached |
| `coverage.leftOutByOptions` | text or null | What an option such as `--no-code` left out of the scan, in words. `null` when there is nothing |
| `coverage.gaps` | yes or no | `true` when any of these fields says that something was left out |
| `stages` | list | The stages, in the order of the plan |
| `steps` | list | The steps, in the order of the plan |
| `impact` | list | The algorithms that a quantum computer breaks, with what rests on them |
| `impactLeftOut` | number | How many more such algorithms there are than `impact` lists |
| `seen` | list | Every thing that was seen in more than one kind of place, or of which something follows from where it was seen |
| `postQuantum` | number | How many assets are post-quantum already |
| `scenario` | object or null | How long data has to stay secret, with the numbers of `--data-years`, `--migration-years` and `--horizon`. `null` without them |
| `scenario.start` | number | The year in which the migration starts |
| `scenario.dataYears` | number | How many years data has to stay secret |
| `scenario.migrationYears` | number | How many years the migration takes |
| `scenario.horizon` | number | The year from which a quantum computer is reckoned with |
| `scenario.horizonChosen` | yes or no | `false` when no year was given and the year of NIST stands there, 2032 |
| `scenario.secretUntil` | number | Until when the last data has to stay secret that is still written under the old algorithms |
| `scenario.yearsExposed` | number | How many years of that lie behind the horizon |
| `scenario.finishedBy` | number | The year in which the migration has to be finished so that nothing is exposed |
| `scenario.certificatesPastHorizon` | number | How many certificates are still valid in the year of the horizon or later |
| `scenario.words` | list of texts | The same as sentences |

**A stage** (`stage` in the schema)

| Field | Type | What it says |
|---|---|---|
| `id` | text | Its word: `today`, `secrecy`, `anchors`, `signatures`, `hash-functions`, `policy`, `reduced`, `look-into` |
| `title` | text | Its heading |
| `why` | text | Why it has this place in the order |

**A step** (`step` in the schema)

| Field | Type | What it says |
|---|---|---|
| `number` | number | Its number, from 1 |
| `stage` | text | The `id` of its stage |
| `severity` | text | The highest severity of its findings: `critical`, `high`, `medium`, `low`, `info` |
| `name` | text | What it is about |
| `assets` | list of texts | The identifiers of its assets in the CBOM |
| `places` | list of texts | The first 50 places, as `path` or `path:line` |
| `placesTotal` | number | How many places there are |
| `evidence` | text | What the assets are in the system: the words of the property `evidence`. One of `present`, `configured`, `referenced`, `linked`, `declared`, `loaded`, `observed`, `offered`, `mentioned`, `assumed`, `reported`, `unresolved` |
| `reasons` | list | What is wrong: one entry for each finding |
| `change` | text | How it can be changed: `setting`, `connection`, `named-in-a-file`, `key`, `service-key`, `certificate`, `certificate-authority`, `password-hashes`, `source-code`, `compiled-program`, `library`, `encrypted-data`, `signed-data`, `setting-in-a-text`, `not-known` |
| `how` | text | The same as a sentence |
| `advice` | list of texts | What to move to |
| `restsOnIt` | object | What has to be changed or tested with it |
| `secrecy` | yes or no | `true` when something secret rests on what a quantum computer breaks |
| `after` | list of numbers | The numbers of the steps that come before it |
| `state` | text | Whether it can be done now: `can-be-done` when nothing in the CBOM stands in the way and the software found has what it needs, `blocked` when that software is too old, `not-verified` when the CBOM does not show it |
| `condition` | text or null | What the state rests on, or `null` |
| `needs` | list of texts | The libraries that a blocked step needs, each with its first version |
| `missing` | list of texts | What has to be known before it can be said whether the step can be done |
| `seen` | list | The things of this step that were seen in more than one kind of place, or of which something follows from where they were seen |

**A reason** (`reason` in the schema)

| Field | Type | What it says |
|---|---|---|
| `rule` | text | The rule, as in `qnsqy-cbom rules` |
| `message` | text | The sentence of the finding |

**An algorithm with what rests on it** (`impact` in the schema)

| Field | Type | What it says |
|---|---|---|
| `algorithm` | text | Its name |
| `quantum` | text | What a quantum computer does to it: the words of the property `quantum` |
| `restsOnIt` | object | What rests on it |

**What rests on something, directly or by way of something else** (`dependents` in the schema)

| Field | Type | What it says |
|---|---|---|
| `total` | number | How many assets |
| `atLeast` | yes or no | `true` when there are more than were counted |
| `kinds` | object | How many of each kind |
| `names` | list of texts | The names of the first 50 |
| `first` | object | The names of the first of them, by kind |
| `files` | number | In how many files they and the thing itself were found |
| `notCounted` | list of texts | What the links of the CBOM do not show, and what is not counted for that reason |

**A thing with every kind of place that it was seen in** (`thing` in the schema)

One thing can have several entries in the CBOM: one for program code, one for compiled programs, one for settings.

| Field | Type | What it says |
|---|---|---|
| `kind` | text | What it is: `algorithm`, `protocol version`, `library`, `certificate`, `private key` |
| `name` | text | Its name |
| `severity` | text or null | The highest severity of the findings on it, or `null` |
| `seenIn` | list of texts | The kinds of its places: [the words](#the-words-of-seenin) of the property `seenIn` |
| `follows` | list of texts | What follows from where it was seen, as sentences |
| `assets` | list of texts | The `bom-ref` of its entries in the CBOM |

## The JSON of `diff`

`qnsqy-cbom diff old.cbom.json new.cbom.json --format json`, [schema](../schemas/own/diff.schema.json).

| Field | Type | What it says |
|---|---|---|
| `format` | text | What this document is: `qnsqy-cbom-diff` |
| `formatVersion` | number | `1`. Goes up when a field is taken away or changes its meaning |
| `tool` | object | The program that wrote it |
| `tool.name` | text | `qnsqy-cbom` |
| `tool.version` | text | Its version |
| `assets` | object | The assets |
| `assets.new` | list | Only in the newer CBOM |
| `assets.gone` | list | Only in the older CBOM |
| `assets.changed` | list | In both, and different |
| `assets.unchanged` | number | How many are the same in both |
| `optionsDiffer` | list of texts | What only one of the two scans looked at because of its options, in words. What is new or gone can come from that |
| `findings` | object | The findings |
| `findings.new` | list | Only in the newer CBOM |
| `findings.gone` | list | Only in the older CBOM |
| `findings.stillThere` | number | How many are in both |

**An asset** (`asset` in the schema)

| Field | Type | What it says |
|---|---|---|
| `ref` | text | Its identifier in the CBOM (`bom-ref`) |
| `name` | text | Its name |
| `kind` | text | The `assetType` of CycloneDX, or the type of the component, such as `library` |
| `places` | list of texts | Where it was found, as `path` or `path:line` |

**A change** (`change` in the schema)

| Field | Type | What it says |
|---|---|---|
| `asset` | object | The asset, as it is in the newer CBOM |
| `what` | list of texts | What is different, one phrase for each |

**A finding** (`finding` in the schema)

| Field | Type | What it says |
|---|---|---|
| `rule` | text | The rule |
| `severity` | text | How severe it is: `critical`, `high`, `medium`, `low`, `info` |
| `message` | text | The sentence of the finding |
| `asset` | object | The asset that it is about |

## The JSON of `rules`

`qnsqy-cbom rules --format json`, [schema](../schemas/own/rules.schema.json).

| Field | Type | What it says |
|---|---|---|
| `format` | text | What this document is: `qnsqy-cbom-rules` |
| `formatVersion` | number | `1`. Goes up when a field is taken away or changes its meaning |
| `tool` | object | The program that wrote it |
| `tool.name` | text | `qnsqy-cbom` |
| `tool.version` | text | Its version |
| `readers` | list | What the tool reads |
| `rules` | list | The rules by which it judges |
| `policies` | list | The policies that are built in |
| `algorithmFamilies` | list of texts | The families of algorithms that it knows |

**A reader** (`reader` in the schema)

| Field | Type | What it says |
|---|---|---|
| `id` | text | Its word |
| `reads` | text | What it reads |

**A rule** (`rule` in the schema)

| Field | Type | What it says |
|---|---|---|
| `id` | text | Its word, as in every finding |
| `title` | text | What it finds |

**A policy** (`policy` in the schema)

| Field | Type | What it says |
|---|---|---|
| `id` | text | Its word, for `--policy` |
| `title` | text | What it is |
| `source` | text | The document that it rests on |
| `note` | text | What it says of itself: what its list does not say, and how it is read |

## The JSON of `doctor`

`qnsqy-cbom doctor --format json`, [schema](../schemas/own/doctor.schema.json).

| Field | Type | What it says |
|---|---|---|
| `format` | text | What this document is: `qnsqy-cbom-doctor` |
| `formatVersion` | number | `1`. Goes up when a field is taken away or changes its meaning |
| `tool` | object | The program that wrote it |
| `tool.name` | text | `qnsqy-cbom` |
| `tool.version` | text | Its version |
| `system` | object | The system |
| `system.os` | text | Its name, such as `linux` |
| `system.architecture` | text | The processor that the program is built for, such as `x86_64` |
| `sandbox` | object | The restriction of the process by the kernel |
| `sandbox.state` | text | What is in force, in words |
| `sandbox.restrictsFiles` | yes or no | `true` when writing outside the folders of the outputs is refused |
| `sandbox.fileOutsideRefused` | yes or no or null | The result of a try, made now: `true` when the system refused to make such a file. `null` when nothing is restricted |
| `schemas` | list of texts | The official schemas inside the program |
| `readers` | number | How many readers there are |
| `rules` | number | How many rules there are |
| `policies` | list of texts | The policies that are built in |
| `limits` | object | The limits of a scan |
| `limits.files` | number | Files that are looked at |
| `limits.entries` | number | Different entries that are kept |
| `limits.fileBytes` | number | Bytes up to which a file is read whole |
| `limits.folderDepth` | number | Folders inside folders |
| `limits.archiveDepth` | number | Archives inside archives |
| `limits.archiveEntries` | number | Entries that are read from one archive |
| `limits.archiveBytes` | number | Bytes that are unpacked from one archive |
| `limits.archiveLargeBytes` | number | Bytes of large files in archives that are held in memory at one time |
