# Features

qnsqy-cbom finds the cryptography in your files and tells you what is classical, what is post-quantum, what is weak today, and what to use instead. The result is a **Cryptography Bill of Materials (CBOM)**: the list of the cryptography that a system uses, with the place of each entry. This page shows all it can do. [GUIDE.md](GUIDE.md) shows how, with commands and what comes out.

## At a glance

| You want to | Command |
|---|---|
| find the cryptography in files, folders, archives and images | `qnsqy-cbom scan PATH` |
| see which libraries of cryptography the running programs of a Linux system use | `qnsqy-cbom scan --running` |
| know what to change first, how, and what to move to | `qnsqy-cbom plan FILE` |
| see what changed between two scans | `qnsqy-cbom diff OLD NEW` |
| compare a CBOM with a policy, also a CBOM of another tool | `qnsqy-cbom assess FILE` |
| put the results of many devices into one | `qnsqy-cbom merge --join FILE FILE` |
| add the cryptography to your list of software (SBOM) | `qnsqy-cbom merge SBOM CBOM` |
| check a CBOM or an SBOM against its official schema | `qnsqy-cbom validate FILE` |
| let an AI agent use the tool | `qnsqy-cbom mcp --root FOLDER` |
| see every rule, reader and policy | `qnsqy-cbom rules` |
| see what the tool can do on this system | `qnsqy-cbom doctor` |

## What makes it useful

* **One scan for everything.** Keys, certificates, settings, program code, compiled programs, archives, container images, disk images and network recordings go through one program and come out as one list.
* **Classical and post-quantum side by side.** Each algorithm is marked: broken by a quantum computer, weakened by it, or post-quantum. It knows the post-quantum algorithms that NIST has standardized: ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205), and LMS and XMSS (SP 800-208). It also recognizes them in hybrids such as X25519MLKEM768.
* **What the migration can use already.** The report begins with the libraries that the scanned programs hold or use. Of each version of OpenSSL, Go and NSS it says whether it has post-quantum algorithms, and it names the others. The plan also knows from which version on GnuTLS, Bouncy Castle, Botan, Libgcrypt, libsodium and others have them.
* **An answer, and not only a list.** Each finding says why it matters, which standard says so, and what to use instead.
* **A plan.** `plan` sorts the work into stages, names the things that have to be changed together, and says what a step needs.
* **Two questions about data that has to stay secret.** With `--data-years` and `--migration-years` the plan works out until when the migration has to be finished.
* **Old systems.** It reads formats from SSH version 1 and the Windows registry to COBOL and the encodings of mainframes, from a backup or an image of the disk.
* **Offline.** The program has no network code. It works on a device that has no connection at all, and the other applications of the device stay online.
* **One file, on Linux, macOS and Windows.** The program needs no library of its own, no database, no account and no server.
* **Made to be repeated.** The same files, the same version, the same options and the same `--timestamp` give the same bytes. So two scans can be compared.

## What it reads

You name a folder, and the tool finds out by itself what each file is. There are 50 readers. The tables show what each one knows. The names on the left are those that `qnsqy-cbom rules` prints, and a test compares the two lists.

| Keys and certificates | What is read |
|---|---|
| `pem` | PEM blocks in any text file: X.509 certificates, certificate requests, revocation lists, private and public keys (PKCS#8, encrypted PKCS#8, PKCS#1, SEC1, DSA), and the parameters of Diffie-Hellman (PKCS #3 and X9.42), DSA and elliptic curves. Also where they stand in the strings of source code, in comments and in listings |
| `der` | The same as binary ASN.1 files, in DER and BER, and requests and responses of OCSP |
| `embedded-pem` | Keys and certificates in an encoded form inside a text file: base64 of PEM (Kubernetes Secrets, configuration and variable files), bare base64 of DER (SAML metadata, XML signatures, LDIF, configuration profiles), DER as hexadecimal numbers, and PEM in the encoding of web addresses |
| `keystore` | PKCS#12 (`.p12`, `.pfx`), Java JKS and JCEKS, BKS and UBER of Bouncy Castle, read without their password |
| `ssh` | OpenSSH keys, `authorized_keys`, `known_hosts`, SSH certificates (also those for keys that join ML-DSA with Ed25519 or P-384), RFC 4716 public keys, PuTTY keys, how OpenSSH and PuTTY private keys are protected, and signatures of `ssh-keygen` and Git |
| `old-keys` | Keys of SSH version 1, private keys of ssh.com, key blobs of Microsoft's CryptoAPI (`.pvk`, `.snk`), signed public keys of a browser (SPKAC) |
| `openpgp` | OpenPGP keys and keyrings, encrypted messages and signatures |
| `gnupg` | GnuPG's own key stores: the keybox (`pubring.kbx`) and the private key files of gpg-agent (`private-keys-v1.d`) |
| `jose` | JSON Web Keys and key sets (JWK, JWKS), JSON Web Encryption (JWE), signed JSON Web Tokens (JWS, JWT), and messages and keys of COSE, the same for CBOR |
| `dnssec` | DNSKEY, DS, NSEC3 and RRSIG records and the KEY records of hosts, in key files and zone files, and the private key files of dnssec-keygen |
| `ethereum` | Ethereum keystore files: Web3 Secret Storage version 3 and EIP-2335 version 4 |
| `uefi-signature-lists` | What the firmware of a device trusts: the certificates, keys and hashes of Secure Boot (PK, KEK, db, dbx, MOK) as Linux shows them in `/sys/firmware/efi/efivars`, signed updates of them, and trust stores built in the format of UEFI |
| `key-lists` | Saved lists of AWS KMS, Azure Key Vault, Google Cloud KMS and Vault transit, and what PKCS #11 tokens and a TPM 2 list. What a device only offers is marked so |

| Encrypted data and passwords | What is read |
|---|---|
| `cms` | CMS, PKCS#7 and S/MIME: recipients and cipher of encrypted messages (RSA key transport, ECDH key agreement, key encapsulation, passwords), the algorithms of signers, the certificates inside, and time stamps (RFC 3161) with the requests for them |
| `age` | Files encrypted with age: how the key of the file is wrapped for each recipient, and age identity files. Also the keys and signatures of minisign and signify |
| `password-encrypted` | Data encrypted under a password by Ansible Vault or by `openssl enc` |
| `containers` | KeePass databases, volumes of LUKS and BitLocker, ZIP archives with encrypted entries, encrypted PDF documents, Office files with a password, and 7z archives whose header shows the encryption, all read without the password |
| `password-hashes` | The scheme of stored password hashes in shadow, htpasswd, LDAP userPassword, YAML and JSON files, the settings of GRUB, Kickstart and preseed files, and commands of scripts, counted. Never a hash and never a user name |
| `named-only` | Files whose name or first bytes say that they hold a key, a certificate, a keystore or encrypted data, and that no other reader could read. They are reported as not read |

| Settings | What is read |
|---|---|
| `tls-settings` | TLS in nginx, Apache httpd, HAProxy, Caddy, Envoy, Traefik, OpenSSL, Postfix, Dovecot, PostgreSQL, MySQL and MariaDB, Redis, lighttpd, stunnel, OpenVPN, Go servers and programs, and Java security properties. Where the file switches TLS off, the list says so and names none of its versions and ciphers |
| `tool-settings` | The defaults of tools (`openssl.cnf`, easy-rsa vars, `gpg.conf`, `.curlrc`, `.wgetrc`), TLS in vsftpd, ProFTPD, Squid, FreeRADIUS and Asterisk, crypttab, EncFS volume files, PPP options, `Info.plist` of apps, connection files of Citrix, and IBM HTTP Server |
| `ssh-settings` | `sshd_config` and `ssh_config`: key exchange, ciphers, message authentication, host key and public key algorithms |
| `ipsec-settings` | IPsec and IKE in `ipsec.conf` and `swanctl.conf` (strongSwan, Libreswan) |
| `wireguard` | WireGuard configuration files, also those of NetworkManager, OpenWrt and systemd (`.netdev`), and the algorithms that the protocol fixes |
| `kerberos` | Kerberos key tables, and the encryption types in `krb5.conf` and `kdc.conf` |
| `tls-library-policy` | The policy files of GnuTLS and NSS, as the system-wide crypto policy of Fedora and Red Hat Enterprise Linux writes them |
| `java-settings` | Tomcat `server.xml`, Spring Boot `application.properties` and `application.yml`, JVM options, WildFly, WebLogic, WebSphere and Jetty |
| `dotnet-settings` | Microsoft `web.config` and `machine.config`: `machineKey` algorithms and `sslProtocols` |
| `windows-registry` | The registry of Windows, as exports (`.reg`, including UTF-16) and as the files that Windows keeps it in (hives: `SYSTEM`, `SOFTWARE`, `NTUSER.DAT`): SCHANNEL protocols, ciphers, hashes and key exchange limits, the order of the TLS cipher suites and curves, the FIPS switch, the TLS versions of .NET, WinHTTP and Internet Explorer, the encryption types of Kerberos, LmCompatibilityLevel and NoLMHash, SMB signing, Remote Desktop, and the certificates in its stores. The hives with the secrets of accounts (`SAM`, `SECURITY`) are named and not read |
| `wifi-settings` | `hostapd.conf`, `wpa_supplicant.conf`, `.nmconnection` files and the wireless settings of OpenWrt: WPA versions, WEP, TKIP, CCMP, GCMP, key management and SAE groups |
| `snmp-settings` | Net-SNMP `snmpd.conf` and `snmptrapd.conf`: authentication and privacy of users, community access and notification versions |
| `cisco-settings` | Cisco IOS, IOS XE, NX-OS and ASA running-config, startup-config and configuration exports: IKE, IPsec, SSH, SSL, RSA, SNMP, password types and routing authentication |
| `firewall-settings` | FortiGate, Palo Alto Networks (XML, set commands and braces), F5 BIG-IP (`bigip.conf`), pfSense and OPNsense (`config.xml`), MikroTik (`.rsc`): IPsec, TLS, SSH, SNMPv3 and the scheme of stored passwords |
| `directory-settings` | OpenLDAP `slapd.conf`, `ldap.conf` and `cn=config`, BIND `named.conf`, `rndc.conf`, `rndc.key` and other TSIG keys, `sendmail.cf` and `sendmail.mc`, `exim.conf`, and Cyrus `imapd.conf`: TLS, password hashing, DNSSEC policies and trust anchors |
| `password-settings` | How new passwords are kept: Linux `login.defs` and PAM (`pam.d`, `pam.conf`, system-auth, common-password), PostgreSQL `pg_hba.conf` and `postgresql.conf`, the clients of PgBouncer (`auth_type`), and the LM and NT hashes in Samba's smbpasswd, counted |
| `stores-settings` | TLS in Kafka, Elasticsearch, MongoDB, RabbitMQ, Cassandra, and IBM MQ: its channels, queue managers and message policies |
| `tls-by-program` | TLS in Mosquitto, coturn, ocserv, Zabbix, PgBouncer, Fluentd, Asterisk, SSSD, Elastic Beats, Kibana, Git, rsyslog and Kestrel |
| `system-settings` | The cryptographic policy of Fedora and Red Hat (`crypto-policies`), IPsec keys set by hand (`setkey`, `ipsec-tools.conf`), and the keys and certificates that Ansible makes (`community.crypto`) |
| `xml-algorithms` | Algorithms named by their address in settings and metadata: XML signatures and XML encryption (SAML), the suites of WS-SecurityPolicy, the security policies of OPC UA |
| `database-addresses` | Addresses of databases that switch TLS off, in the settings of any program: PostgreSQL (`sslmode=disable`), MySQL Connector/J (`useSSL=false`, `sslMode=DISABLED`), MariaDB Connector/J (`sslMode=disable`), MongoDB (`tls=false`) |
| `cloud-settings` | The Ingress and the `EncryptionConfiguration` of Kubernetes, the `privateKey` that a cert-manager Certificate asks for, `ssl_policy` and key sizes in Terraform (`.tf`), the security policies of AWS for load balancers and CloudFront in Terraform, CloudFormation and Kubernetes annotations, and the keys that such a file has a key service make: AWS KMS (Terraform and CloudFormation), Google Cloud KMS and Azure Key Vault (Terraform) |
| `legacy-settings` | Junos IKE proposals (set and braced), `racoon.conf`, `sqlnet.ora`, `listener.ora`, `cman.ora`, `smb.conf`, the keys of time servers (`ntp.keys`, ntpkeys, ntp/keys, `chrony.keys`), the policy files of Sequoia, the module list of NSS (`pkcs11.txt`), the profile of a SAP system, and files that keep the password of a key store (`.sth` of IBM GSKit, `cred_v2` of SAP), by their name alone |
| `not-understood` | Settings files that name cryptography (a version of SSL or TLS, a cipher suite, an algorithm, a TLS or key setting) in a form that no reader knows, and those of about forty known programs that use it. They are listed with their line as not read |

| Program code and programs | What is read |
|---|---|
| `program-code` | The calls that name an algorithm, with the line, in C, C++, Objective-C, Java, Kotlin, Scala, Groovy, Python, Go, Rust, Swift, JavaScript, TypeScript, C#, Visual Basic, PHP, Perl, Ruby, Delphi, COBOL, PL/I, RPG, REXX, mainframe assembler, SQL, shell, PowerShell, Lua, Tcl, Dart, Erlang, Elixir, R, Julia, Haskell, Ada and ABAP. Where the call gives them, also the mode, the padding, the size of the key, the curve and the rounds of a password function. Also the TLS settings that a program makes (versions, cipher suites, groups), the lists of SSH, the algorithms of tokens (JOSE, JWT), and those of post-quantum libraries. No compiler is needed. The commands of a shell are read in a Dockerfile, a makefile, a pipeline (GitHub Actions, GitLab, Jenkins), a systemd unit, a crontab and a Vagrantfile too, and JavaScript in a page in HTML. In the pages that a server makes (JSP, ASP, ASP.NET, Razor, ERB, EJS, EEx) the code of the server and the scripts of the browser are read, and not what the page shows. Files in other languages are counted by language. `--no-code` leaves it out, `--functions` adds [the functions of your own library](FUNCTIONS.md) |
| `programs` | Compiled programs and libraries: ELF for every processor, Windows (.NET too), macOS and iOS, Android, static libraries and compiled Java, also inside JAR, WAR, EAR, APK, AAB and IPA. The libraries of cryptography they are linked with, the functions they can call, the libraries built into them, and the names under which a program asks the Linux kernel for an algorithm, such as `cbc(aes)`. Programs in Go also say their version of Go and their modules for cryptography. A program that names nothing is searched for the fixed tables of algorithms. Nothing is run. `--no-programs` leaves them out |
| `apk-signatures` | The signatures of Android apps of scheme v2, v3 and v3.1, which stand between the entries of an APK and its directory: the certificates and the algorithms |
| `deep` | With `--deep`: certificates and keys that lie in one piece inside binary files (programs, firmware, databases), as PEM text or as DER. Also, in every program, the fixed tables and numbers of algorithms, which show code that has no names: AES, SHA-2, RSA, the NIST curves, ML-KEM, ML-DSA and others. Every binary file is then read whole, which is much slower |
| `packages` | Package files and lock files of npm, Yarn, pnpm, pip, Pipenv, Poetry, PDM, uv, Cargo, Go, Maven, Gradle, NuGet, Composer, Bundler, Mix, Swift, Conan and vcpkg, and the lists of installed packages of dpkg and apk, of Python and in Java archives: the cryptographic libraries among the packages that they name, with the version or the range, and the package URL. |

| Networks | What is read |
|---|---|
| `network-captures` | Recordings (pcap, pcapng): what the two sides of a TLS, DTLS, SSH or IKE connection agreed on, the certificates that a server sent in clear text, WireGuard, QUIC and IPsec by its form, also inside VXLAN, Geneve, GRE and IP inside IP, and the secrets of sessions that a recording holds. Nothing is decrypted |
| `network-scans` | Results of network scanners: nmap (`-oX`) with the scripts ssl-enum-ciphers, sslv2, ssh2-enum-algos and ssh-hostkey, testssl.sh (JSON and CSV), sslscan (`--xml`), SSLyze and ssh-audit (JSON), the logs `ssl`, `ssh`, `x509` and `kerberos` of Zeek, and the events `tls`, `ssh`, `ike`, `quic` and `krb5` in the log of Suricata (`eve.json`) |

`scan --running` also reads which libraries of cryptography the running programs of a Linux system have loaded, and which algorithms its kernel and processor offer.

**Archives, packages and images** are opened, three levels deep, and everything above is looked for inside:

* ZIP, JAR, WAR, EAR, APK, AAB, IPA, tar, gzip, Zstandard, `compress` (`.Z`), cpio, cabinet files, RPM and Debian packages.
* Container images as `docker save` or `podman save` write them, or as a folder in the OCI layout. A file that a later layer removes or replaces is marked.
* Disk images: with partition tables (MBR and GPT), LVM2 volumes, NTFS, ext2 to ext4, FAT, ISO 9660 and SquashFS, also as QCOW2, VHD and VMDK. A disk of this device is read when it is named itself, for example `/dev/sdb`.
* Archives that begin behind a script (`install.run`) or behind a program, the file system in an AppImage or an Apptainer image, and the archive of an Electron application (`app.asar`).
* Firmware written as text (Intel HEX, Motorola S-records), which is turned back into bytes. Remarks and a table of symbols may stand in front.

Large files in them are read too, such as a program of 80 MB in a container image. A tar, cpio, gzip or Zstandard file is read while it passes by, whatever its size. Of other large files up to 512 MiB are held in memory at one time.

**Text** is read in UTF-8, UTF-16 and UTF-32, in the old encodings that contain ASCII (Latin-1, the code pages of Windows), and in EBCDIC, the encoding of mainframes (code pages 037 and 1047).

## Options for a scan

| Option | What it does |
|---|---|
| `--output FILE`, `--format FORM`, `--write FORM=FILE` | The result as a file, its form, and more forms from the same scan |
| `--deep` | Also searches binary files, such as firmware and databases, for certificates, keys and the tables of algorithms |
| `--baseline FILE` | Compares with an earlier CBOM and shows what is new |
| `--fail-on SEVERITY` | Ends with exit code 1 when there is a finding at or above this severity, so that a pipeline can stop |
| `--strict` | Ends with exit code 3 when something was left out, see [below](#when-a-scan-is-not-complete) |
| `--policy NAME` | Compares every algorithm with a policy, see [below](#policies) |
| `--sbom FILE` | Adds the result to your SBOM: one file with software and cryptography |
| `--ignore PATTERN` | Leaves paths out. A file `.cbomignore` in the scanned folder does the same |
| `--functions FILE` | Adds the functions of your own library, see [FUNCTIONS.md](FUNCTIONS.md) |
| `--max-seconds N`, `--max-files N`, `--max-entries N`, `--max-file-size N` | Limits for the scan |
| `--target-name`, `--target-version`, `--target-producer`, `--author` | What the document says about the system and about who made the list |
| `--running` | Also looks at the running programs of a Linux system |
| `--no-code`, `--no-programs`, `--no-archives` | Leave a kind of file out, for a faster scan |

`qnsqy-cbom help scan` lists them all.

## What a result says

**For each thing that was found:** its name, its kind (algorithm, certificate, key, protocol setting, encrypted data), the file and the line, and how it is known. `read` means that the file says it. `family-only` means that the file names only the family of an algorithm. Other words are `assumed`, `mentioned` and `reported`. [OUTPUT.md](OUTPUT.md) explains each.

**What a file does not say stays open.** A key size, a curve or a strength is never filled in from what is usual.

**Each finding answers three questions:**

1. Is it broken or weak today, whatever quantum computers do?
2. Does it keep something secret with an algorithm that a large quantum computer breaks? Then a copy made today can be decrypted later (Harvest Now, Decrypt Later).
3. Is it a signature under such an algorithm? Then a date governs it. The dates are those that NIST set on 30 December 2026 in its [Cryptographic Algorithm Transitions](https://csrc.nist.gov/projects/crypto-transitions), by curve and size, and beside them those that Executive Order 14412 sets for US federal agencies.

**Things are linked.** Encrypted data is linked to the key that opens it, a certificate to that of its issuer, and a setting to the certificate and the key that it names, when both are in the same scan. So you see what has to be changed together.

**Settings, files and recordings side by side.** When you scan the settings of a server together with a recording of its connections, the report says for each version and algorithm whether it is only allowed or also in use.

## The migration plan

`qnsqy-cbom plan FILE` turns a CBOM into steps, in this order: what is weak today, then secrecy that a quantum computer breaks, then signatures. A plan goes by the dates of NIST, and its table (`--format csv`) names them. For each step the plan says where it is, why, how it can be changed, what to move to, what has to be changed with it, and what it needs, for example a newer version of OpenSSL. The plan can be written as text, HTML, Markdown, a table (CSV) or JSON.

## The forms of a result

| Form | For |
|---|---|
| `text`, `markdown`, `html` | people. The HTML report is one file that loads nothing from a network |
| `csv` | a spreadsheet |
| `cyclonedx` (1.7), `cyclonedx-1.6` | auditors, and tools that work with CBOMs |
| `spdx` (2.3), `spdx-3.0.1` | tools that work with SPDX, the other widespread form for lists of software |
| `sarif` | systems that show findings beside the code, such as GitHub |
| `jsonl` | logs and scripts: one JSON object in each line |

CycloneDX, SPDX and SARIF are checked against their official schemas before they are written. [OUTPUT.md](OUTPUT.md) describes every field.

## Policies

A policy is a list of algorithms that are allowed. Two are built in:

| Policy | What it is |
|---|---|
| `cnsa-2.0` | CNSA 2.0, the algorithm list of the NSA for US national security systems |
| `cnsa-1.0` | The older list |

`--policy cnsa-2.0` works with `scan`, `assess` and `plan`. A policy of your own is a JSON file: `--policy my-policy.json`.

## With other tools

* **SBOM tools.** `merge` and `scan --sbom` add the cryptography to an SBOM in CycloneDX or SPDX that your build tool wrote.
* **Other CBOM tools.** `assess` reads a CycloneDX CBOM of another tool and judges it by the same rules. `merge --join` puts CBOMs of different tools into one.
* **Network scanners.** Results of nmap, testssl.sh, sslscan, SSLyze and ssh-audit, and the logs of Zeek and Suricata, are read like any other file.
* **Key services.** Saved key lists of AWS KMS, Azure Key Vault, Google Cloud KMS and Vault are read too.
* **Pipelines.** [PIPELINES.md](PIPELINES.md) has files for GitHub and GitLab, and lines for Jenkins and a plain shell.
* **AI agents.** [AI-AGENTS.md](AI-AGENTS.md) shows how an agent uses the tool.

## When a scan is not complete

A report ends with what was left out: files that you may not read, archives that need a password, limits that were reached. With `--strict` the scan then ends with exit code 3, so that a script notices it. These count:

* a file that could not be read, or only in part
* a file whose content only a cloud store such as OneDrive or iCloud Drive holds: it is not fetched
* a file that is known only by its name or its first bytes, and a damaged key or certificate
* a limit that was reached, such as `--max-seconds`
* a path that you left out with `--ignore`
* an archive that stayed closed
* a settings file that names cryptography in a form that no reader knows. The report shows the file and the line

What an option such as `--no-code` leaves out stands in the report and does not change the exit code.

"No findings" means that the tool recognised nothing in the files that you named. It is no proof that no cryptography is there, and no result of this tool is a certification.

## How it treats your files

* It changes nothing that it reads, and it writes only the result files that you name.
* A scan does not follow the symbolic links that it meets in a folder, and it reads within fixed limits.
* It is built so that private keys, passwords and tokens stay out of its results: a result names the kind, the place and the algorithm. Look at a report before you pass it on, as with every document about your security.
* On Linux and macOS result files are created for the owner only. On Windows they get the rights of the folder that they are in. A file that exists is replaced only with `--force`.
* On Linux the kernel restricts the process before the first file is scanned (Landlock): it can then write only in the folders of its results, run no other program and open no TCP connection. `qnsqy-cbom doctor` shows what your system offers, and `--sandbox require` makes it a condition.
* The program is written in Rust without `unsafe` code.
