# Changes

## 1.2.1 (2027-01-02)

* **The dates of NIST.** Version 1.2.0 gave RSA with 2048 bits or more and every elliptic curve from 224 bits on the same dates: "deprecated after 2030, disallowed after 2035". On 30 December 2026 NIST [replaced these dates](https://csrc.nist.gov/projects/crypto-transitions). Curves from 224 to 383 bits, such as P-256 and Ed25519, are deprecated since that day and disallowed after 2027. RSA with 2048 bits or more, P-384 and P-521 are deprecated after 2028, and NIST plans to disallow them after 2032. The program says the date of each algorithm. Scan again, or run `assess` on a CBOM that you have. `merge` does so by itself for what it makes from an older CBOM, and says it.
* **What has to go first.** A signature or a key on a curve that NIST deprecates today is one step more severe. In the stages of a plan that come after what is weak today, the year decides in which NIST ends an algorithm: what NIST does not allow for new keys any more comes first, and X25519 on its own belongs there, then P-256 and Ed25519, then the rest. A server that offers a hybrid already comes after those that have none. DSA, the Diffie-Hellman groups 22, 23 and 24 and curves for pairings are findings of high severity: US agencies ask to mitigate them immediately. A pipeline with `--fail-on high` can stop where it did not before, for example at a call of Ed25519. With a baseline it goes on: `scan --baseline` and `diff` judge an older CBOM by the new dates first, and say it, so what NIST changed does not count as new.
* **A classical key exchange beside a post-quantum one,** or together with a pre-shared key, has the dates of the algorithm that ends first, and the finding says which one that is. So a search for what ends after 2027 also finds a server that prefers a hybrid and still offers P-256.
* **What has no year.** Disallowed today are a new signature over SHA-1, keys that RSA encrypts with the padding of PKCS #1 v1.5, RSA with the padding of ANS X9.31, and parameters for Diffie-Hellman that are no safe-prime group. The program says that instead of a year to come. For X25519, SM2 and the other curves over a prime field that are not P-384 or P-521 it says that US agencies ask to leave them early. For X25519 and X448 it adds that NIST does not approve them on their own. Hybrids with ML-KEM are not affected.
* **Certificates and `plan`.** The end of a certificate is compared with the year of its own algorithm. Without `--horizon` a plan reckons with 2032 and not with 2035.
* **The step in between is P-384.** In place of a Diffie-Hellman group or a curve that is too short, the advice was a curve such as P-256. Now it is P-384.
* **The property `fips`.** AES in ECB is `conditional`, the Diffie-Hellman groups 23 and 24 are `not-approved`, HMAC with a key below 112 bits is `legacy-use-only`, and the binary curves of NIST from 233 bits on are `approved`.
* **Names of curves in a CBOM.** `assess` reads the curves of WTLS (`EC-wap-wsg-idm-ecid-wtls9`), ECIES with a curve that has no short name (`ECIES-sect409k1`), and the curves that CycloneDX 1.7 lists for IKE. `oakley/256-bit Random ECP Group` is P-256, and it is judged as P-256.
* **An empty CBOM is a baseline too.** A scan that finds no cryptography writes a CBOM without entries. `scan --baseline`, `diff` and `merge` ended with exit code 5 there. They take such a file of this program now. Compared with it, whatever is added later counts as new.
* **A folder in place of a CBOM.** `plan`, `assess`, `diff`, `merge`, `validate` and `scan --baseline` read the CBOM that a scan has written. Who gives them the folder itself is now told so, with the command that makes one.
* **Properties.** `nist-transition` is a new property of CycloneDX and SPDX files. The old name `nist-ir-8547` has the same dates and stays within version 1.
* **Try it in a browser.** On [this page](https://quantumsequrity.github.io/qnsqy-cbom/) you drop a program, a folder, a certificate, a configuration or a saved container image, and see its cryptography. The scan runs in the browser with the code of the program, and no file leaves the device. The CBOM, the report and a picture of the result can be saved. The page and how it is made are in the folder [web](web/README.md).
* **The CBOM beside each release.** [PIPELINES.md](docs/PIPELINES.md#with-each-release) has a workflow for GitHub that adds it to every release, and a badge that leads to the newest one.
* **The report of a container image is easier to read.** The place of a file in an image is one long word, and it took the room of the text beside it. Such a word is broken now, in the report and in the plan, and nothing stands outside the page.
* **The report as a page uses the width of the screen.** The column with the names is as wide as the names, and what to do gets the rest. On a phone the parts of a finding stand one below the other.
* **For programs that use the library:** `scan_given` scans files that are handed over, without a disk.

## 1.2.0 (2026-12-30)

* **Large programs in images and packages are read.** A file of more than 32 MiB inside an archive was left out, unless it was an archive itself, and the report said so. A program of 80 MB in a container image, or a large JAR in an RPM package, is now read like one on the disk. Up to 512 MiB of such files are held in memory at one time.
* **A result has a limit for its entries.** Files that repeat one setting without end could take several gigabytes of memory, one after the other. A result now holds at most 100,000 different entries. A scan that finds more ends there and says so, with `--strict` by exit code 3, and `--max-entries` sets another number.
* **More of what programs call.** HKDF and scrypt are found where a program in C, or a compiled one, sets them up in a context of OpenSSL. In Python a class for keys names its algorithm also where it stands as a value, as in `{"x25519": x25519.X25519PrivateKey}`. In Java the keys that a program makes with JSch, a library for SSH, are named with their kind and size.
* **The signature of a certificate on itself is looked at more closely.** What was signed has to be this certificate, and a key with the exponent 1 signs nothing. Where that does not hold, a weak hash in the signature is a finding as before.
* **Smaller things.** A plan has no step for what is only said for the record. A file whose name only looks like a placeholder of iCloud Drive is read. A file of JavaScript or TypeScript does not count as read in part any more because a call of something else in it is very long. In a pipeline a scan keeps its exit code when the report cannot be added to the page of the run, and an archive named `.ZIP` is unpacked. The links in the documents of a release archive all lead somewhere.

## 1.1.0 (2026-12-29)

* **Programs for macOS and Windows.** They come through npm, Homebrew and Scoop, and as archives of the release. On these systems a result never takes the place of a file that you named as input, also when the two names differ only in upper and lower case letters. A file that only a cloud store such as OneDrive or iCloud Drive holds is not fetched: the report names it. On Windows `\` stands between folders in `--ignore`. Elsewhere, and in a `.cbomignore`, `/` stands there as before, and the program now says so when it sees a `\` in its place.
* **On GitHub in one line.** `uses: quantumsequrity/qnsqy-cbom@v1` takes the release of its own version, checks the signature and the sum, scans, and shows the report on the page of the run. It works on the machines for Linux, macOS and Windows. `archive` and `sha256` still work.
* **The report begins with what the migration can use.** For OpenSSL, Go and NSS in the scanned programs it says whether that version has post-quantum algorithms, and from which version on it has them. The other libraries that were found are named beside them.
* **Fewer false alarms in container images.** The classes in the file `ct.sym` of a Java installation are not taken for signatures. A weak hash in the signature of a root certificate on itself is said for the record, since nobody relies on that signature. This holds where the RSA key in the certificate shows that the signature is its own: the new field `x509.selfSignedBy` then says `signature`. A public key for signatures that is out of use, such as an old key of a distributor, is not urgent any more.

## 1.0.0 (2026-12-29)

The commands, their options, the exit codes and the fields of the outputs stay as they are within version 1: a later version adds to them and takes nothing away. A script or a pipeline that calls qnsqy-cbom today goes on working.

The program finds the same as 0.1.0. New is how you get it:

* **Packages** for apt, dnf and zypper, for npm and for Homebrew, and a container image for Docker and Podman. [README.md](README.md#install) has the command for each system.
* **For AI agents,** an entry in the MCP Registry, and [a plugin](https://github.com/quantumsequrity/qnsqy-cbom-plugin) for Claude Code, Codex, Gemini CLI and Antigravity.

## 0.1.0 (2026-12-25)

The first version. qnsqy-cbom finds the cryptography in files, folders, archives and images. It says what is classical, what is post-quantum and what is weak today, and it makes a plan for the migration. It is one program for Linux, on 64-bit and 32-bit Intel or AMD and on 64-bit ARM. [docs/FEATURES.md](docs/FEATURES.md) describes each part, and [docs/GUIDE.md](docs/GUIDE.md) shows how to use it.

### What it reads

* **Keys and certificates,** in the forms of today and in old ones: X.509, PKCS #8 and PKCS #12, Java keystores, OpenSSH and SSH version 1, OpenPGP and GnuPG, JSON Web Keys, COSE, DNSSEC and Secure Boot, and saved lists of key services, tokens and TPMs.
* **Encrypted data and stored passwords,** without their password: CMS and S/MIME, OpenPGP, age, KeePass, LUKS, BitLocker, ZIP, 7z, PDF and Office files, and the schemes of password hashes, counted.
* **Settings** of servers, clients, firewalls, routers, databases, mail and name servers, VPN, Wi-Fi, SNMP, Kerberos, Windows and the clouds, with the place of each algorithm. Where two lines give the same setting, the tool goes by the manual of the product.
* **Program code** in 37 languages, by the calls that name an algorithm, with the mode, the padding, the size of the key and the curve where the call gives them, and settings for TLS that a program makes. `--functions` adds the functions of your own library.
* **Compiled programs** of Linux, Unix, Windows, macOS, iOS and Android, and compiled Java, without running them. `--deep` also searches binary files for certificates, keys and the fixed tables of algorithms.
* **Package files and lock files,** and the lists of installed packages, for the cryptographic libraries that they name.
* **Networks:** recordings (pcap, pcapng), results of nmap, testssl.sh, sslscan, SSLyze and ssh-audit, and logs of Zeek and Suricata.
* **A running Linux system** (`scan --running`): the libraries of cryptography that programs have loaded, and the algorithms that the kernel and the processor offer.
* **Archives, packages, container images and disk images,** three levels deep, without mounting them.

### What it says

* What is broken or weak today, what can be recorded now and decrypted later, and which signatures have a date for their transition: the dates of NIST IR 8547, and beside them those of Executive Order 14412 for US federal agencies.
* For each finding the severity, the place, the reason, the document behind it, and what to do, for example to move to ML-KEM, ML-DSA or SLH-DSA.
* Which post-quantum algorithms and hybrids are there already.
* What belongs together: encrypted data and the key that opens it, a certificate and that of its issuer, a setting and the files that it names.
* Whether each algorithm is on a list of allowed ones (`--policy`). CNSA 2.0 and the older CNSA 1.0 are built in, and a policy of your own is a JSON file.
* What was left out, such as files that could not be read and archives that stayed closed. With `--strict` the scan then ends with exit code 3.

### What it writes

* CycloneDX 1.7 and 1.6, SPDX 2.3 and 3.0.1, SARIF 2.1.0, JSON Lines, CSV, Markdown, HTML and text. CycloneDX, SPDX and SARIF are checked against their official schemas before they are written.
* The same files, scanned with the same options and the same `--timestamp`, give the same bytes.

### The commands

* `scan` makes the list, `plan` the migration plan: what to change first, how, what to move to, and what has to be changed with it.
* `diff` compares two scans. With `--baseline` and `--fail-on` a pipeline stops when something new is weak.
* `assess` judges a CBOM of another tool by the same rules.
* `merge` puts software and cryptography into one file, or several CBOMs into one, and `validate` checks a document against its official schema.
* `mcp` lets an AI agent on the same device use the tool, within the folders that you name.
* `rules` lists what the tool reads and by which rules it judges, `doctor` what it can do on your system.

### How it works

* It works fully offline and opens no network connection. It needs no account, no server, no database and no other file.
* It changes nothing in the files that it reads, runs nothing of them, and reads within fixed limits.
* It is built so that private keys, passwords, tokens and password hashes stay out of its results.
* On Linux the kernel restricts the process before the first file is scanned (Landlock). `doctor` shows what is in force.

### What comes with it

* An archive for each system, packages for Debian and for RPM, a `Containerfile`, a formula for Homebrew on Linux, a manual page, and completions for the shells.
* An action for GitHub, a template for GitLab, and a script for any other pipeline.
* The list of the parts of each program (SBOM), and builds that can be repeated byte for byte.
* The source under the Apache License 2.0. Rust 1.88 or newer builds it.
