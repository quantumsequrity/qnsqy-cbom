<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/logo-dark.svg">
    <img src="docs/images/logo-light.svg" alt="qnsqy-cbom" width="440">
  </picture>
</h1>

<h3 align="center">Open source for Linux, macOS and Windows</h3>

<div align="center">

**Find out where classical cryptography is being used in your systems, and what to use instead.**

[![tests](https://github.com/quantumsequrity/qnsqy-cbom/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/quantumsequrity/qnsqy-cbom/actions/workflows/tests.yml) [![release](https://img.shields.io/github/v/release/quantumsequrity/qnsqy-cbom?color=ff6b00)](https://github.com/quantumsequrity/qnsqy-cbom/releases/latest) [![npm](https://img.shields.io/npm/v/qnsqy-cbom?color=ff6b00)](https://www.npmjs.com/package/qnsqy-cbom) [![licence](https://img.shields.io/badge/licence-Apache--2.0-blue)](LICENSE)

[Install](#install) · [First scan](#first-scan) · [Features](docs/FEATURES.md) · [Guide](docs/GUIDE.md) · [AI agents](docs/AI-AGENTS.md) · [Ranking](docs/RANKING.md) · [Demo](https://youtu.be/dsNMxrIkYzo)

</div>

Try it on the folder that you are in. With Node.js it takes one line, on Linux, macOS and Windows:

```sh
npx qnsqy-cbom scan .
```

The scan works fully offline and sends nothing. There are [packages for each system](#install) too, and [one line for GitHub](docs/PIPELINES.md#github).

Or [try it in your browser](https://quantumsequrity.github.io/qnsqy-cbom/): drop a file and see which cryptography is in it. Nothing is installed, and no file leaves your device.

![A first scan: one command lists the certificates, keys and algorithms of a small server, a second one writes the report as a web page, with the file, the reason and what to use instead for each finding](docs/images/first-scan.gif)

Organizations need to migrate from classical to post-quantum cryptography using NIST standardized algorithms. To migrate, you first need to know which cryptography you use, and where. qnsqy-cbom scans a server, the folder of a database, an archive, a container image or program code, and writes that list: a **Cryptography Bill of Materials (CBOM)**.

For each algorithm, certificate, key and protocol setting that it finds, the report says:

* **where** it is: the file and the line
* **what** it is: classical or post-quantum, and whether it is weak even today
* **why** it has to change, with the standard behind it
* **what to use instead**, for example ML-KEM, ML-DSA or SLH-DSA

It is one program. It works fully offline and needs no account, no server and no database. It is open source under Apache-2.0.

| You want to | Go to |
|---|---|
| install it and run a first scan | [Install](#install) and [First scan](#first-scan) |
| see all it can do, and every kind of file that it reads | [docs/FEATURES.md](docs/FEATURES.md) |
| find P-256 and Ed25519, which NIST disallows after 2027 | [docs/P-256.md](docs/P-256.md) |
| follow a recipe: a server, a container image, a pipeline, an audit | [docs/GUIDE.md](docs/GUIDE.md) |
| connect an AI agent | [docs/AI-AGENTS.md](docs/AI-AGENTS.md) |
| compare it with other CBOM tools | [docs/COMPARISON.md](docs/COMPARISON.md) |
| see the points of 26 open-source CBOM scanners in ten aspects | [docs/RANKING.md](docs/RANKING.md) |
| see the cryptography inside more than 100 well-known open-source projects | [search by project or algorithm](https://quantumsequrity.github.io/cbom-examples/), or [all lists](https://github.com/quantumsequrity/cbom-examples) |
| see which open-source projects it has already helped, and how | [the list with a link to each](https://quantumsequrity.github.io/qnsqy-cbom/#helped) |

## Why the migration matters

* **Classical cryptography**, such as RSA and ECC (elliptic curves), protects our data today. Its security rests on hard mathematical problems.
* **A CRQC**, a cryptographically relevant quantum computer, can solve these problems.
* **Harvest Now, Decrypt Later (HNDL):** threat actors are already collecting encrypted data. Once a CRQC exists, the collected data can be read.
* **Post-quantum cryptography (PQC)** is built on different mathematics, designed to resist a CRQC.
* **The deadlines are set.** For US federal agencies they are in Executive Order 14412 and OMB M-26-15. NIST set its years on 30 December 2026: P-256, Ed25519 and the other curves from 224 to 383 bits are deprecated now and disallowed after 2027. RSA with 2048 bits or more and P-384 are deprecated after 2028, and NIST plans to disallow them after 2032.

These are the algorithms that NIST has standardized:

| Algorithm | Standard | For |
|---|---|---|
| ML-KEM | FIPS 203 | key exchange |
| ML-DSA | FIPS 204 | signatures |
| SLH-DSA | FIPS 205 | signatures |
| LMS and XMSS | SP 800-208 | signing firmware and software |

qnsqy-cbom knows all of them. It tells you what is classical, what is post-quantum already, and what to move to.

## Why this tool

What a CBOM tool answers decides what gets repaired. These are three of nine cases in which another tool and qnsqy-cbom gave different answers:

| What was scanned | What another tool answered | What qnsqy-cbom answers |
|---|---|---|
| An SSH server that allows only old algorithms, such as 3DES, HMAC-MD5 and a 1024-bit Diffie-Hellman group | Grade A+, 100 of 100 points | Each of them is broken or weak today, with the replacement |
| A web server that is set to the post-quantum key exchange X25519MLKEM768 | No post-quantum algorithm is set | X25519MLKEM768, with the file and the line |
| A folder with RSA keys of 512 bits | No quantum-vulnerable cryptography found | Critical: a 512-bit RSA key can be broken today |

[docs/COMPARISON.md](docs/COMPARISON.md) shows all nine, five of them as small files that you can copy and try, and lists 26 other open-source tools and 23 closed-source products. [docs/RANKING.md](docs/RANKING.md) gives 26 open-source scanners points in ten aspects, with the raw numbers.

## Install

Each of these ways gives you the program of the [latest release](https://github.com/quantumsequrity/qnsqy-cbom/releases). With a package, the command is `qnsqy-cbom` in every folder.

**Debian, Ubuntu** and their relatives:

```sh
sudo mkdir -p /etc/apt/keyrings
sudo curl -fsSLo /etc/apt/keyrings/qnsqy-cbom.asc https://cdn.quantumsequrity.com/cbom/qnsqy-cbom.asc
echo "deb [signed-by=/etc/apt/keyrings/qnsqy-cbom.asc] https://cdn.quantumsequrity.com/cbom/deb stable main" | sudo tee /etc/apt/sources.list.d/qnsqy-cbom.list
sudo apt update
sudo apt install qnsqy-cbom
```

**Fedora, Red Hat Enterprise Linux, Amazon Linux** and their relatives:

```sh
sudo curl -fsSLo /etc/yum.repos.d/qnsqy-cbom.repo https://cdn.quantumsequrity.com/cbom/rpm/qnsqy-cbom.repo
sudo dnf install qnsqy-cbom
```

**SUSE:**

```sh
sudo zypper addrepo https://cdn.quantumsequrity.com/cbom/rpm/qnsqy-cbom.repo
sudo zypper install qnsqy-cbom
```

apt, dnf and zypper check every package with our package key. When dnf or zypper shows the key and asks whether to trust it, compare its fingerprint with this one: `127B9C498A4409CB7E768F2B3E4EC494939D0A89`.

**macOS,** and Linux too, with Homebrew:

```sh
brew install quantumsequrity/tap/qnsqy-cbom
```

**Windows,** with Scoop:

```powershell
scoop bucket add quantumsequrity https://github.com/quantumsequrity/scoop-bucket
scoop install qnsqy-cbom
```

**npm,** with Node.js 18 or newer, on Linux, macOS and Windows:

```sh
npm install --global qnsqy-cbom   # or run it once: npx qnsqy-cbom scan .
```

**Docker or Podman.** Nothing is installed. The image runs on 64-bit and 32-bit Intel and AMD, and on 64-bit ARM:

```sh
docker run --rm --network none --read-only -v /srv/app:/scan:ro ghcr.io/quantumsequrity/qnsqy-cbom scan /scan
```

### With a file from the release

For a device without a network, or to check everything by hand. Each release holds these files, the list of their sums (`SHA256SUMS`) and a signature of that list. Take the one for your system:

| File | For |
|---|---|
| `qnsqy-cbom-VERSION-linux-x86_64.tar.gz` | Linux on 64-bit Intel or AMD, any distribution |
| `qnsqy-cbom-VERSION-linux-i686.tar.gz` | Linux on 32-bit Intel or AMD, Pentium 4 or newer |
| `qnsqy-cbom-VERSION-linux-aarch64.tar.gz` | Linux on 64-bit ARM |
| `qnsqy-cbom-VERSION-macos-aarch64.tar.gz` | macOS 11 or newer on Apple's processors |
| `qnsqy-cbom-VERSION-macos-x86_64.tar.gz` | macOS 11 or newer on Intel |
| `qnsqy-cbom-VERSION-windows-x86_64.zip` | Windows 10 or newer, Windows Server 2016 or newer |
| `qnsqy-cbom_VERSION_amd64.deb`, `_i386.deb`, `_arm64.deb` | Debian, Ubuntu and their relatives |
| `qnsqy-cbom-VERSION-1.x86_64.rpm`, `.i686.rpm`, `.aarch64.rpm` | Fedora, Red Hat Enterprise Linux, SUSE and their relatives |

**With an archive, nothing has to be installed.** In the folder with the archive and `SHA256SUMS`:

```sh
grep linux-x86_64.tar.gz SHA256SUMS | sha256sum -c
tar -xzf qnsqy-cbom-*-linux-x86_64.tar.gz
cd qnsqy-cbom-*-linux-x86_64
./qnsqy-cbom --version
```

Go on only when the first command says `OK`: the download is whole. That it comes from us is shown by the signature: `gpg --verify SHA256SUMS.asc SHA256SUMS`. The key is [`SIGNING-KEY.asc`](SIGNING-KEY.asc). Read it in once with `gpg --import SIGNING-KEY.asc`, and compare the fingerprint that `gpg --verify` shows with this one: `9518A984D8979C93434978AD596F6BE594A56AF6`.

On macOS the command for the sum is `shasum -a 256 -c`. The two programs for macOS are built on GitHub's machines, because they need the tools of Apple. GitHub states from which commit they come: `gh attestation verify qnsqy-cbom --repo quantumsequrity/qnsqy-cbom`.

**With a package,** the command is `qnsqy-cbom` in every folder:

```sh
sudo apt install ./qnsqy-cbom_VERSION_amd64.deb      # Debian, Ubuntu
sudo dnf install ./qnsqy-cbom-VERSION-1.x86_64.rpm   # Fedora, Red Hat Enterprise Linux
```

**An image of your own,** in the folder of the unpacked archive for Linux, which holds a [`Containerfile`](packaging/Containerfile):

```sh
podman build -t qnsqy-cbom .
podman run --rm --network none --read-only --security-opt label=disable -v /srv/app:/scan:ro qnsqy-cbom scan /scan
```

**From the source,** with Rust 1.88 or newer: `cargo install --locked --path .`

## First scan

Name the place to scan: a file, a folder, an archive or an image. This is what it says about [the small server in our samples](docs/samples/server), started in the folder `docs/samples`:

```sh
qnsqy-cbom scan server
```

<!-- shows: qnsqy-cbom .. Files examined | Broken or weak .. Do: | Exposed to harvest .. Do: -->
```text
qnsqy-cbom 1.2.1
Scanned: server
Files examined: 4; with cryptographic assets: 4
[...]
Broken or weak today (5)
  [high] 3DES-CBC
      at srv/shop/Receipt.java:10
      3DES-CBC is a 64-bit block cipher that NIST has retired (Triple DES). It is called in source code; whether the call ever runs is not known.
      Do: Use AES-256 in an authenticated mode, or ChaCha20-Poly1305.
[...]
Exposed to harvest now, decrypt later (5)
  [high] CN=shop.example
      at etc/ssl/shop.pem:1
      Confidentiality rests on RSA-2048, which a large quantum computer breaks. A copy taken today can be decrypted once such a computer exists. It breaks RSA-PKCS1-1.5-SHA-256-2048 as well. NIST: deprecated after 2028, disallowed after 2032 (planned). For high value assets and high impact systems of US federal agencies, Executive Order 14412 sets 31 December 2030 (key establishment).
      Do: Move key establishment to ML-KEM (FIPS 203), alone or in a hybrid with a classical algorithm, and re-encrypt stored data that must stay secret. A copy already taken stays exposed.
[...]
```

Each finding has the same four parts: how serious it is, the file and the line, the reason, and after `Do:` what to use instead.

**The demo:** [seven minutes on YouTube](https://youtu.be/dsNMxrIkYzo), with every command shown.

[![Watch the demo of qnsqy-cbom on YouTube](docs/images/demo.jpg)](https://youtu.be/dsNMxrIkYzo)

Did the scan show you something that you did not know about? Give this page a star and share it, so that other people can find the tool and solve the same problem.

## Step by step

**1. Scan, and get a report to read.** `--format html` makes a web page, `--output` gives it a name:

```sh
qnsqy-cbom scan /srv/app --format html --output report.html
```

**2. Scan an entire server.** Only the administrator can read all of its folders:

```sh
sudo qnsqy-cbom scan /etc /srv /opt /home --output server.cbom.json --write html=server.html
```

**3. Make the migration plan.** For each place: where it is, why it has to change, how to change it, and what to move to. What is weak today comes first, then the data that a CRQC could decrypt later:

```sh
qnsqy-cbom plan server.cbom.json --output plan.html
```

**4. Migrate, scan again, and compare.** `diff` shows which findings are gone and which are new:

```sh
qnsqy-cbom diff before.cbom.json after.cbom.json
```

**5. Share the result.** One scan writes every form that you need. `validate` checks a CBOM against the official schema, `assess` compares it with a policy such as CNSA 2.0, the algorithm list of the NSA, and `merge --join` puts the results of many devices together:

```sh
qnsqy-cbom scan /srv/app --output app.cbom.json --write html=app.html --write csv=app.csv
qnsqy-cbom validate app.cbom.json
qnsqy-cbom assess app.cbom.json --policy cnsa-2.0
qnsqy-cbom merge --join app.cbom.json server.cbom.json --output all.cbom.json
```

**6. Check every new version of your software.** The scan compares with the last result and ends with exit code 1 when there is a new finding of medium severity or higher, so your build system can stop:

```sh
qnsqy-cbom scan /srv/app --baseline app.cbom.json --fail-on medium
```

On GitHub one line in a workflow does it, after the step that checks out your code. The report then stands on the page of the run, and nothing has to be installed. [docs/PIPELINES.md](docs/PIPELINES.md) shows a whole workflow, and GitLab and Jenkins:

```yaml
- uses: quantumsequrity/qnsqy-cbom@v1
```

**7. Connect an AI agent.** The agent starts this command itself and reads only the folder that you allow. [docs/AI-AGENTS.md](docs/AI-AGENTS.md) shows how:

```sh
qnsqy-cbom mcp --root /srv/app
```

`qnsqy-cbom help` lists every command, `qnsqy-cbom help scan` every option of a scan. [docs/GUIDE.md](docs/GUIDE.md) has more recipes, each with what comes out.

## Examples of what it finds

| You scan | Classical, in use now | Post-quantum, use instead |
|---|---|---|
| a web server | certificate: RSA with 2048 bits | ML-DSA or SLH-DSA |
| | connections: X25519 and X448 | ML-KEM |
| a database | certificate: ECC, curve P-256 | ML-DSA or SLH-DSA |
| | connections: X25519 | ML-KEM |
| an archive | certificate: RSA with 4096 bits | ML-DSA or SLH-DSA |
| program code | encryption: RSA | ML-KEM |
| | signatures: ECDSA | ML-DSA or SLH-DSA |

It also names what is weak even today, such as RSA with 1024 bits, Triple DES and MD5, and what takes its place: a new key, AES-256 and SHA-256.

## What it reads

You name a place, and the tool finds out by itself what each file is. Inside archives, packages and images it looks too.

| Kind | Some of what is read |
|---|---|
| Keys and certificates | PEM, DER, PKCS#12, Java keystores, SSH, OpenPGP, DNSSEC, JSON Web Keys, Secure Boot |
| Encrypted data | S/MIME, age, KeePass, LUKS, BitLocker, ZIP, 7z, PDF and Office files, password hashes |
| Settings | nginx, Apache, HAProxy, OpenSSL, SSH, IPsec, WireGuard, OpenVPN, PostgreSQL, MySQL, Redis, Kafka, Java, .NET, the Windows registry, Kubernetes, Terraform, Cisco, FortiGate, Palo Alto Networks |
| Program code | 37 languages, among them C, C++, Java, Python, Go, Rust, JavaScript, C#, PHP, SQL and COBOL |
| Compiled programs | programs and libraries for Linux, Windows, macOS, Android and Java |
| Packages and images | Debian and RPM packages, container images, disk images, firmware |
| Networks | recordings (pcap), and the results of nmap, testssl.sh, sslscan, SSLyze, ssh-audit, Zeek and Suricata |

[docs/FEATURES.md](docs/FEATURES.md#what-it-reads) lists everything, reader by reader.

## The forms of a result

`--format` writes one form, `--write FORM=FILE` adds more in the same scan:

| Form | For |
|---|---|
| `text`, `markdown`, `html` | people |
| `csv` | a spreadsheet |
| `cyclonedx` (1.7), `cyclonedx-1.6` | auditors, and tools that work with CBOMs |
| `spdx` (2.3), `spdx-3.0.1` | tools that work with SPDX |
| `sarif` | systems that show findings beside the code |
| `jsonl` | logs and scripts: one JSON object in each line |

CycloneDX, SPDX and SARIF are checked against their official schemas before they are written. [docs/OUTPUT.md](docs/OUTPUT.md) describes every field.

| Exit code | Meaning |
|---|---|
| 0 | done |
| 1 | there is a finding at or above `--fail-on` |
| 2 | wrong usage |
| 3 | `--strict` was given, and something was left out ([what counts](docs/FEATURES.md#when-a-scan-is-not-complete)) |
| 4 | a document does not meet its schema |
| 5 | a file could not be read or written, or an action was refused |
| 70 | an error inside the tool |

## Good to know

* **It works offline.** The program has no network code and sends nothing. Your other applications stay online while it runs. It changes nothing that it reads, and writes only the result files that you name.
* **It runs on Linux, macOS and Windows:** on Linux with 64-bit and 32-bit Intel or AMD and 64-bit ARM, on macOS 11 and newer with Apple's processors and Intel, and on Windows 10 and newer.
* **Older systems,** such as Windows 7 or an old Unix, are scanned from outside: copy the files, a backup or an image of the disk to a newer device and scan it there. An image is read as it is, nothing has to be mounted: `qnsqy-cbom scan disk.img`. [docs/GUIDE.md](docs/GUIDE.md#an-old-system) shows how to take one.
* **Please upgrade old systems.** Systems that old usually get no security fixes any more.
* **Treat a report as confidential.** It shows where a system is weak. Look at it before you pass it on.
* **What a result means.** It shows what the tool recognised in the files that you named. It is no certification, and "no findings" is no proof that no cryptography is there.

## From the list to the migration

qnsqy-cbom shows where to migrate. To protect your data itself with post-quantum cryptography you can use **[qnsqy](https://quantumsequrity.com)**, the main product of Quantum Sequrity. It uses NIST standardized algorithms such as ML-KEM and ML-DSA. qnsqy is a separate product, and qnsqy-cbom works without it.

## All pages

| Page | What it is about |
|---|---|
| [docs/FEATURES.md](docs/FEATURES.md) | Every feature, and every kind of file that is read |
| [docs/GUIDE.md](docs/GUIDE.md) | Recipes: the command, and what comes out |
| [docs/P-256.md](docs/P-256.md) | Find P-256 and Ed25519: one command, the same by hand, and what can stand there instead |
| [docs/AI-AGENTS.md](docs/AI-AGENTS.md) | How AI agents use the tool |
| [docs/COMPARISON.md](docs/COMPARISON.md) | Files on which other CBOM tools and this one gave different answers, and the lists of these tools |
| [docs/RANKING.md](docs/RANKING.md) | 26 open-source CBOM scanners with their points in ten aspects, and how the points are made |
| [docs/PIPELINES.md](docs/PIPELINES.md) | GitHub, GitLab, Jenkins and a plain shell |
| [docs/OUTPUT.md](docs/OUTPUT.md) | Every property and field, for programmers |
| [docs/STANDARDS.md](docs/STANDARDS.md) | The standard behind each statement |
| [docs/FUNCTIONS.md](docs/FUNCTIONS.md) | How to name the functions of your own library |
| [docs/BENCHMARK.md](docs/BENCHMARK.md) | 118 old things to try any CBOM tool on |
| [docs/ADDING-A-READER.md](docs/ADDING-A-READER.md) | How to teach it a new kind of file |
| [packaging/](packaging) | The manual page, the completions for shells, the `Containerfile`, and templates |
| [CONTRIBUTING.md](CONTRIBUTING.md) | How to tell us something, and [what a change has to bring](.github/PULL_REQUEST_TEMPLATE.md) |
| [SECURITY.md](SECURITY.md) | How to report a security problem |
| [CHANGELOG.md](CHANGELOG.md) | What each version can do |

## Tell us

Did you find an issue, or do you miss something? Please [open an issue](https://github.com/quantumsequrity/qnsqy-cbom/issues): there is a form for [a wrong answer](.github/ISSUE_TEMPLATE/wrong-answer.yml), for [something that was missed](.github/ISSUE_TEMPLATE/missed.yml) and for [a wish](.github/ISSUE_TEMPLATE/wish.yml). We maintain qnsqy-cbom and keep updating it. Please report a security problem privately, as [SECURITY.md](SECURITY.md) describes.

## Build and test

```sh
cargo build --release
cargo test
cargo clippy --all-targets -- -D warnings
scripts/interop-check.sh target/release/qnsqy-cbom
```

`scripts/interop-check.sh` makes real keys, certificates, keystores, archives and encrypted files with OpenSSL, OpenSSH, GnuPG, age, keytool, cryptsetup, zip, tar, 7-Zip and Ghostscript in a temporary folder, scans them and checks the result. It needs `jq`. Tools that are not installed are skipped and listed. [CONTRIBUTING.md](CONTRIBUTING.md) says what a change must keep.

## Licence

Apache License 2.0, for all of it. See [LICENSE](LICENSE). qnsqy-cbom is made by [Quantum Sequrity](https://quantumsequrity.com).
