# qnsqy-cbom and other CBOM tools

This page shows files on which other tools and qnsqy-cbom gave different answers. Behind them are two lists: 26 other open-source tools and 23 closed-source products.

**Contents**

* [What a CBOM is](#what-a-cbom-is)
* [The same file, two answers](#the-same-file-two-answers)
* [Try it yourself](#try-it-yourself)
* [What you get besides the list](#what-you-get-besides-the-list)
* [Open-source tools](#open-source-tools)
* [Closed-source products](#closed-source-products)
* [Corrections](#corrections)

## What a CBOM is

A Cryptography Bill of Materials (CBOM) is the list of all cryptography in a system: its algorithms, keys, certificates and protocols, and the place of each one. An organization needs that list before it can move from classical cryptography (RSA, elliptic curves) to post-quantum cryptography.

People act on this list. If it calls a broken server safe, nobody repairs the server. If it names an algorithm that is not there, somebody loses a day looking for it. So the first question about a CBOM tool is whether its answers are right.

## The same file, two answers

On 22 and 25 December 2026 we gave the same files to open-source tools of this kind and to qnsqy-cbom. On many common files the tools agree. On these they did not:

| What was scanned | What another tool answered | What qnsqy-cbom answers |
|---|---|---|
| An SSH server that allows only old algorithms, such as 3DES, HMAC-MD5 and a 1024-bit Diffie-Hellman group | Grade A+, 100 of 100 points. A second tool: ready for post-quantum cryptography | Each of them is broken or weak today, with the replacement, and a recording of a session can be decrypted later |
| A web server that is set to the post-quantum key exchange X25519MLKEM768 | No post-quantum algorithm is set | X25519MLKEM768, in line 3 |
| A web server with the cipher list `DES-CBC3-SHA:!MD5` | MD5 is in use, and no word about Triple DES. A second tool takes `DES-CBC3-SHA` for DES with 56 bits | Triple DES. The `!` switches MD5 off, so MD5 is not in the list |
| A Java program that calls `DES/ECB` | Nothing found | Critical: DES with a 56-bit key, in line 4 |
| A C program with the line `#include <openssl/rsa.h>` and no call | RSA with 1024 bits | No key and no algorithm, because the line only names a file of a library |
| A Python program with `import falcon`, which is a framework for web services | A post-quantum signature | No signature, because this Falcon is not cryptography |
| A folder with RSA keys of 512 bits | No quantum-vulnerable cryptography found | Critical: a 512-bit RSA key can be broken today |
| A recorded connection: the client offered a post-quantum key exchange, the server chose X25519 | The post-quantum key exchange was agreed on | X25519 was agreed on, so the recording can be decrypted later |
| A folder in which one file may not be read | The scan ended, and no list was written | All other files are listed, the closed file is named, and `--strict` ends with exit code 3 |

The wrong answers come from several different tools. We are writing to their makers, so this page does not name them.

**Old systems.** We also gave 163 files from old systems to 26 open-source scanners: Java and Windows key stores, PuTTY and PGP keys, password files, settings of mail servers, VPNs and routers, programs in COBOL and classic Visual Basic. The scanner with the most hits named 90 of the files, the next one 58. qnsqy-cbom names 158. Some of those scanners are made for source code or for container images only, and that is the point: an old system needs one tool that reads all of it.

**The document itself.** Five of the scanners wrote a CycloneDX document that the official schema refuses. qnsqy-cbom checks every CycloneDX, SPDX and SARIF document against the official schema before it writes the file.

## Try it yourself

Each command makes a small file and scans it. Give the same file to any other tool, and compare.

### An SSH server that allows only broken algorithms

```sh
printf 'Ciphers 3des-cbc,arcfour\nKexAlgorithms diffie-hellman-group1-sha1\nMACs hmac-md5\n' > sshd_config
qnsqy-cbom scan sshd_config
```

<!-- shows: Broken or weak .. -->
```text
[...]
Broken or weak today (4)
  [high] SSH settings: sshd_config
      at sshd_config:1
      FFDHE-modp1024 has a 1024-bit modulus, below the 2048-bit minimum.
      Do: Use a group of at least 2048 bits, or a curve such as P-256, and make new keys where there are any; do not wait for the post-quantum move.
  [high] SSH settings: sshd_config
      at sshd_config:1
      RC4-128 is a stream cipher whose keystream has known biases (RC4).
      Do: Use AES-256 in an authenticated mode, or ChaCha20-Poly1305.
  [high] SSH settings: sshd_config
      at sshd_config:1
      3DES-168-CBC is a 64-bit block cipher that NIST has retired (Triple DES).
      Do: Use AES-256 in an authenticated mode, or ChaCha20-Poly1305.
  [medium] SSH settings: sshd_config
      at sshd_config:1
      HMAC-MD5 uses MD5, whose collision resistance is broken.
      Do: Use SHA-256 or stronger.
[...]
```

### A web server that is already post-quantum

```sh
mkdir new
printf 'server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n' > new/nginx.conf
qnsqy-cbom scan new
```

<!-- shows: Post-quantum algorithms found .. -->
```text
[...]
Post-quantum algorithms found (1)
  TLS 1.3 settings: nginx, nginx.conf
      at nginx.conf:3
      Uses X25519MLKEM768, made to withstand a quantum computer.
[...]
```

### Triple DES, and MD5 that is switched off

```sh
mkdir old
printf 'server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.2;\n  ssl_ciphers DES-CBC3-SHA:!MD5;\n}\n' > old/nginx.conf
qnsqy-cbom scan old
```

<!-- shows: Broken or weak .. -->
```text
[...]
Broken or weak today (1)
  [high] TLS 1.2 settings: nginx, nginx.conf
      at nginx.conf:3
      3DES-168-CBC is a 64-bit block cipher that NIST has retired (Triple DES).
      Do: Use AES-256 in an authenticated mode, or ChaCha20-Poly1305.
[...]
```

### A call in a program, and a call in a comment

Line 2 is a comment, so its RC4 is not in use. Line 4 is a real call.

```sh
printf 'class Pay {\n  // Cipher.getInstance("RC4");\n  Object a() throws Exception {\n    return javax.crypto.Cipher.getInstance("DES/ECB/PKCS5Padding");\n  }\n}\n' > Pay.java
qnsqy-cbom scan Pay.java
```

<!-- shows: Broken or weak .. -->
```text
[...]
Broken or weak today (2)
  [critical] DES-ECB
      at Pay.java:4
      DES-ECB has a 56-bit key, which can be searched exhaustively. It is called in source code; whether the call ever runs is not known.
      Do: Use AES-256 in an authenticated mode, or ChaCha20-Poly1305.
  [medium] DES-ECB
      at Pay.java:4
      DES-ECB is in ECB mode, which shows which blocks of the data are equal. It is called in source code; whether the call ever runs is not known.
      Do: Use an authenticated mode such as GCM.
[...]
```

### A file that may not be read

<!-- exit: 3 -->
```sh
mkdir site
printf 'ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519;\n' > site/nginx.conf
printf 'closed' > site/private.key
chmod 000 site/private.key
qnsqy-cbom scan site --strict
```

<!-- shows: How complete .. private.key -->
```text
[...]
How complete this scan is
  Incomplete. Not covered:
    1 path could not be read
      private.key: Permission denied (os error 13)
[...]
```

## What you get besides the list

**The next step for each finding.** The report names the file and the line, says why the finding matters, and says what to use instead. `plan` puts the findings in order: first what is broken today, then secrecy, then signatures. Each step says how the change is made and whether it can be done now. This runs in the folder [`docs/samples`](samples):

```sh
qnsqy-cbom scan server --output server.cbom.json
qnsqy-cbom plan server.cbom.json --data-years 10 --migration-years 5
```

<!-- shows: Stage 1: .. state: -->
```text
[...]
Stage 1: Broken, weak or not protected today (3 steps)
No quantum computer is needed to attack these.

  1. [high] 3DES-CBC
     at:    srv/shop/Receipt.java:10 (referenced)
     why:   3DES-CBC is a 64-bit block cipher that NIST has retired (Triple DES).
     how:   a call in source code: change the code, then build and deliver the program again.
     to:    Use AES-256 in an authenticated mode, or ChaCha20-Poly1305.
     with:  nothing that this CBOM links with it
            Not counted: programs that were built from this code.
     state: can be done now. It needs no post-quantum algorithms, and nothing in this CBOM stands in the way.
[...]
```

**One program, offline.** There is one file to start, on Linux, macOS or Windows. It needs no account, no server and no database, and it has no code that opens a network connection. [In a browser](https://quantumsequrity.github.io/qnsqy-cbom/) it scans without an installation, and no file leaves your device.

**One scan for everything.** Settings, certificates, keys, source code, compiled programs, archives, container images, disk images and recorded connections go into one list: `qnsqy-cbom scan server shop-image.tar shop.pcap`

**Allowed or used.** Scan the settings of a server together with a recording of its connections, and the report says which algorithms are only allowed and which were seen in use: `qnsqy-cbom scan server shop.pcap`

**What is new since last time.** A build stops only at a new finding: `qnsqy-cbom scan server --baseline server.cbom.json --fail-on high`

**It works with the other tools.** `assess` judges the CBOM of another tool by the same rules, `merge` adds the cryptography to an SBOM, and `validate` checks a document of any tool against the official schema.

**AI agents can use it.** With `mcp`, an agent on the same device scans the folders that you name, and no others. [AI-AGENTS.md](AI-AGENTS.md) shows how.

## Open-source tools

The points of 26 scanners in ten aspects are in [RANKING.md](RANKING.md). In this list qnsqy-cbom stands first, so that you can compare. The others follow in alphabetical order, with facts from the public pages of each project, read on 25 December 2026, for qshift on 30 December. "Live servers" means that the tool connects to a server and looks at what it answers.

| Tool | What it reads | What it writes | What it needs | Licence |
|---|---|---|---|---|
| **qnsqy-cbom** (this repository) | Settings, certificates, keys, source code, package files, compiled programs, archives, container images, disk images, recorded traffic, a running Linux system | CycloneDX 1.7 and 1.6, SPDX 2.3 and 3.0.1, SARIF, HTML, Markdown, CSV, JSON lines | One program for Linux, macOS or Windows. For files also [a browser](https://quantumsequrity.github.io/qnsqy-cbom/) | Apache-2.0 |
| [CBOM Generator](https://github.com/CipherIQ/cbom-generator) (CipherIQ) | A Linux system: certificates, keys, services with their settings, applications and their libraries | CycloneDX 1.6 and 1.7, a text report on migration | Linux | GPL-3.0-or-later, or a commercial licence |
| [CBOM Lens](https://github.com/OmniTrustILM/cbom-lens) (OmniTrust) | Folders, container images, ELF programs and firmware bundles, Java security settings, live servers (TLS, IKEv2), recorded TLS traffic, the Windows registry | CycloneDX 1.6 and 1.7 | One program for Linux, macOS or Windows; Docker or Podman for images held by such an engine | Apache-2.0 |
| [cbom-tools](https://github.com/Lennonhaha/fibemate-tools/tree/main/cbom-tools) (FIBEMATE) | Source code in folders, settings that name a hybrid key exchange | CycloneDX 1.7 and 1.6 | Node.js | Apache-2.0 |
| [CBOMkit](https://github.com/cbomkit/cbomkit) | Source code in Java, Python and C# (Go and C/C++ in custom builds); certificates, keys and OpenSSL settings in folders and container images | CycloneDX 1.7 and 1.6 | Linux, macOS, or Git Bash on Windows; Java is included. The web application of the 2.x line runs with a database | Apache-2.0 |
| [CBOMkit-action](https://github.com/cbomkit/cbomkit-action) | Source code in Java, Python and C# | CycloneDX, one file for each module and one for all | GitHub Actions | Apache-2.0 |
| [CBOMkit-theia](https://github.com/cbomkit/cbomkit-theia) | Container images and folders: certificates, keys and other secrets, OpenSSL settings, Java security settings | CycloneDX 1.7 and 1.6 | A Docker daemon for images that it holds | Apache-2.0 |
| [cdxgen](https://github.com/cdxgen/cdxgen) (OWASP) | Source code in JavaScript, TypeScript, Java, Python, C, C++, PHP, Ruby, Go, Kotlin, Rust, .NET, Swift and Scala; package files; container images; certificates and keys; settings of servers, VPNs, Terraform and Kubernetes; signing records; programs while they run | CycloneDX 1.6, 1.7 and 2.0, SPDX 3.0.1 | Node.js 24 or newer, or one of its ready programs or container images | Apache-2.0 |
| [CipherFlag CE](https://github.com/net4n6-dev/cipherflag) | Reports of endpoints (osquery, scripts), certificate and key files, settings, source code in Python, Java and Go, network traffic through a Zeek sensor | CycloneDX 1.6 | A server with PostgreSQL, for example with Docker Compose | Apache-2.0 |
| [CipherScope](https://github.com/script3r/cipherscope) | Source code in eleven languages, among them C, C++, Java, Python, Go and Rust | JSON lines | One program, Rust to install it | MIT |
| [crypto-auditing](https://github.com/latchset/crypto-auditing) | A running Linux system: the calls that programs make to system libraries of cryptography | An event log and JSON | Linux with BPF, a service on the system | GPL-3.0 |
| [CryptoDeps](https://github.com/csnp/cryptodeps) (CSNP) | Package files of Go, npm, Python and Maven, and which of their functions the code calls | CBOM, SARIF, JSON, Markdown | One program, Go to install it | Apache-2.0 |
| [CryptoScan](https://github.com/csnp/cryptoscan) (CSNP) | Source code, settings and package files, also from a git address | CycloneDX 1.6, SARIF, JSON, CSV | One program, Go to install it | Apache-2.0 |
| [keycensus](https://github.com/FlavioImbertDomingos/keycensus) | Hardware security modules, key services in clouds, certificate authorities, Kubernetes, files, source code, package files, recorded traffic, live servers | CycloneDX 1.6 and 1.7, HTML, JSON, CSV, SARIF, metrics | Python 3.11 or newer | Apache-2.0 |
| [KVANT Scanner](https://github.com/ferlosec/kvant-scanner) | Live servers (TLS, SSH, QUIC, IKEv2), certificates, source code, settings, keys, package lists, compiled programs, container images, key services in clouds | CycloneDX 1.6, SARIF, HTML, JSON, CSV | Python 3.10 or newer | MIT |
| [OQS Scanner](https://github.com/jimbo111/open-quantum-secure) | Settings, keys, certificates, source code, compiled programs, live servers, logs of Zeek and Suricata | CycloneDX 1.7, SARIF and others | One program; ast-grep for source code | MIT |
| [pqaudit](https://github.com/techwithshadab/pqaudit) | Source code in twelve languages, package files, settings, certificates, keys, archives, container images, recorded traffic, live servers, key services in clouds | CycloneDX 1.6, SARIF, HTML, Markdown | Python 3.10 or newer | Apache-2.0 |
| [pqblocks-scan](https://github.com/PQBlocks/cbom-scanner) | Source code in Python and other languages, a live TLS server | CycloneDX 1.6, SARIF | Python | Apache-2.0 |
| [Q-Shield](https://github.com/lamin-16/q-shield) | Source code, settings, certificates, SSH keys, tokens (JWT), live TLS servers | CBOM, SARIF, HTML, JSON | One program, Go to build it | Apache-2.0 |
| [qrp-mcp](https://github.com/StanimirTenev/qrp-mcp) | Source code, settings, signing commands of pipelines | CycloneDX 1.6, SARIF | Python; a command, or a server for AI agents | Apache-2.0 |
| [qScan](https://github.com/quantakrypto/pqc-tools) (quantakrypto) | Source code in 14 languages, keys, certificates, settings of TLS and SSH, package files | CycloneDX 1.6, SARIF, JSON, OpenVEX | Node.js 20 or newer | Apache-2.0 |
| [qshift](https://github.com/qshiftlabs/qshift) (QShift Labs) | Source code in 17 languages; settings of servers, VPNs, Kubernetes and Terraform; package files; certificates and keys; saved container images; live servers (TLS, SSH, QUIC), also of mail and databases; access logs of web servers | CycloneDX 1.6 and 1.7, SARIF, HTML, JSON, Markdown | One program for Linux, macOS or Windows | Apache-2.0 |
| [QuantumPatch](https://github.com/Abbas-coding/quantumpatch) | Source code, settings of nginx, Terraform and Kubernetes, keys, certificates, package files, live TLS servers | CycloneDX 1.6, SARIF | Python 3.11 or newer; Docker with Compose for its web application | Apache-2.0 and AGPL-3.0 |
| [QuantumSafe](https://github.com/Danny-397/Quantum-Safe-Scan) | Source code in eleven languages, package files, live TLS and SSH servers | CycloneDX 1.6, SARIF, HTML, JSON | Python 3.9 or newer | MIT |
| [Rot8](https://github.com/ini8labs/rot8) (INI8 Labs) | Repositories: certificates, keys, settings of nginx and SSH, source code in eight languages; container images; live servers | CycloneDX 1.6, HTML, JSON | One program; CBOMkit-theia for images | Apache-2.0 |
| [Sonar Cryptography](https://github.com/cbomkit/sonar-cryptography) (part of CBOMkit) | Source code in Java, Python and C# (Go and C/C++ in custom builds) | CycloneDX 1.7 and 1.6 | A SonarQube server | Apache-2.0 |
| [Torvon/Scan](https://github.com/TorvonHQ/torvon) | Source code in Java, C#, TypeScript and JavaScript, .NET settings, package files, live TLS servers | CycloneDX 1.6, HTML, JSON, SARIF | One program for Linux or Windows | Apache-2.0 |

## Closed-source products

In alphabetical order. Each product is here because its maker says, on a public page, that it makes a CBOM or an inventory of cryptography. We have not tested these products. "Not stated" means that the page does not say it.

| Product, with the vendor's page | What it reads, as stated on the vendor's page, read on 25 December 2026 | How it is delivered, as stated on the vendor's page, read on 25 December 2026 | Public price, as stated on the vendor's page, read on 25 December 2026 |
|---|---|---|---|
| [AppViewX PQC Assessment Tool](https://www.appviewx.com/blogs/appviewx-avx-one-pqc-assessment-tool-kickstart-your-pqc-readiness-journey-with-complete-cryptographic-visibility/) | Code, dependencies, certificates, configurations | A tool of its own or a step in a pipeline | Not stated |
| [Binarly Transparency Platform](https://docs.binarly.io/user-guides/export/cbom.md) | Binary images: firmware, kernels, ELF and PE files, Java archives, Python and Android packages | A platform with a web page and an API | Not stated |
| [CipherMap](https://www.ciphermap.io/) | Source code in 12 languages, Java and Python packages, keystores, certificates, hardware security modules, settings of hosts, Kubernetes and clouds | One program for Linux, macOS and Windows | [Yes](https://www.ciphermap.io/pricing): 4,999 US dollars a year for one repository, larger plans on request |
| [ClaveQ Scan](https://www.claveq.com/) | A copy of the traffic in industrial and office networks: Modbus, DNP3, OPC UA, TLS, SSH, IPsec and more | An appliance on site or a virtual machine, early access on request | Not stated, a yearly subscription |
| [CRYPTAGION](https://www.cryptagion.io/) (KOR IT) | Source code, git repositories, certificates, keystores, TLS servers, key services in clouds | On premises, also without a network, or on a dedicated virtual machine | Yes: 5,000 to 15,000 euros for an assessment, 45,000 euros for a discovery of 60 days |
| [CryptoNext COMPASS](https://www.cryptonext-security.com/en/products-cryptography-discovery-and-inventory/) | Network, applications, data at rest, key management | A [1U appliance](https://info.cryptonext-security.com/hubfs/Datasheet%20CryptoNext%20COMPASS%20Analytics.pdf) with a web application, fed by sensors | Not stated |
| [DigiCert Quantum Central](https://www.digicert.com/quantum-central) | Data from DigiCert ONE, network scans, key vaults, SBOMs and CBOMs | Not stated | Not stated, a trial on request |
| [Encryption Consulting CBOM Secure](https://www.encryptionconsulting.com/cbom/) | Cloud platforms, hardware security modules, TLS endpoints, databases, source code, binaries | Sensors with or without an agent; cloud, on premises, or as a service | Not stated, a trial of 15 days |
| [Fortanix Key Insight](https://support.fortanix.com/docs/fortanix-key-insight-on-premises-user-interface-components-for-containers.md) | Keys and data services in clouds and on premises, file systems, source code repositories, container images | As a service, with a scanner installed on Linux or Windows for on premises | Not stated |
| [IBM Quantum Safe](https://www.ibm.com/products/quantum-safe) | Source code and configurations | Not stated | Not stated |
| [JFrog Advanced Security](https://docs.jfrog.com/security/docs/cbom-export) | Software artifacts: certificates, keys, tokens | Part of the JFrog platform | Not stated |
| [Keyfactor AgileSec](https://www.keyfactor.com/products/cryptographic-discovery-inventory/) (formerly of InfoSec Global), with [CipherInsights](https://www.keyfactor.com/press-releases/keyfactor-acquires-infosec-global-and-cipherinsights/) (formerly of Quantum Xchange) | Systems, endpoints, networks, cloud environments, code repositories, third-party binaries; network traffic with the CipherInsights sensor | Hosted by Keyfactor or in your own environment, with sensors | Not stated |
| [OPSWAT MetaDefender Core](https://www.opswat.com/docs/mdcore/v5.24.1/software-bill-of-materials/cbom) | Key files, package manifests, source code, binaries | A module of MetaDefender Core | Not stated |
| [Palo Alto Networks Quantum-Safe Security](https://docs.paloaltonetworks.com/network-security/quantum-security/administration/quantum-safe-security) | Logs and telemetry of its firewalls and of Prisma Access, data from other products | Without an agent, through the firewalls and Strata Cloud Manager, with a licence | Not stated |
| [PostQ Code Scanner](https://postqsoftwarelabs.com/products.html) | Source code repositories | Extensions for VS Code and Eclipse, a command line program, a container | Yes: no fee, a licence on request after 15 days |
| [QCecuring CBOM](https://www.qcecuring.com/product/cbom) | Source code, certificates, keys, hardware security modules, cloud services, network endpoints | Not stated | Not stated |
| [Qinsight Atlas](https://www.qinsight.com/) | Network observations, infrastructure APIs, code, files, data about keys in key services, CBOMs of others | Not stated | Not stated |
| [QuSecure QuProtect R3](https://www.qusecure.com/recon/) | Live network traffic: protocols, key exchange, signatures, ciphers, certificates | Software sensors that you run in the cloud or on premises | Not stated |
| [RaptorGRC CBOM](https://raptorgrc.com/products/cbom) | Network scans for TLS and SSH, certificate stores of Windows and Linux; as a preview, source code, cloud accounts and Kubernetes | One container on your own infrastructure | [Yes](https://raptorgrc.com/products/cbom/pricing): no charge up to 50 endpoints and 2 code repositories, above that from 600 pounds a year |
| [ReversingLabs Spectra Assure](https://www.reversinglabs.com/cbom-for-pqc-readiness) | Compiled software, also of third parties | Not stated | Not stated |
| [SandboxAQ AQtive Guard](https://www.aqtiveguard.com/) | Code, runtime and the network | Not stated | Not stated |
| [Sonatype Guide](https://www.sonatype.com/resources/articles/cbom), its CBOM tool | The application, project or environment that you name | A package for your operating system, with a Guide account | Not stated |
| [TYCHON Quantum Command](https://tychon.io/products/tychon/pqc-management-module/) | Endpoints, applications, recorded and passive network traffic | Not stated | Not stated |

## Corrections

Tools change quickly, and a mistake of December may be repaired today. If something on this page about a tool is wrong or out of date, write to us or [open an issue](https://github.com/quantumsequrity/qnsqy-cbom/issues), and we will correct it.
