# The ranking of 26 open-source CBOM scanners

A CBOM scanner lists the cryptography in a system. Here are 26 open-source scanners with points in ten aspects. The other tools ran on 22 December 2026, qnsqy-cbom on 25 December and qshift on 30 December, all on the same files.

**We make one of the 26: qnsqy-cbom.** Two of the ten aspects use our own files. The column "Without our own files" gives the total without these two. The raw numbers are in [ranking.csv](ranking.csv).

![The 26 scanners in the order of their total, each with a bar. The table below has the same numbers and the points of each aspect.](images/ranking.png)

**Contents**

* [The points](#the-points)
* [Without our own files](#without-our-own-files)
* [How the points are made](#how-the-points-are-made)
* [Good to know](#good-to-know)
* [Not in the ranking](#not-in-the-ranking)
* [Corrections](#corrections)

## The points

Every aspect gives 0 to 10 points. The total is the average, on a scale of 100. An empty cell stands for a value that was not measured. It is left out of the average.

| Place | Tool | Version | Total | Without our own files | Old files | Right old name | Java code | Program languages | Kinds of input | Valid document | Exact place | What to use instead | Systems and set-up | Age and users |
|---:|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | **[qnsqy-cbom](https://github.com/quantumsequrity/qnsqy-cbom)** | 0.1.0 | **80.4** | 76.2 | 9.7 | 9.7 | 6.3 | 10 | 8.0 | 10 | 10 | 10 | 6.7 | 0 |
| 2 | [cdxgen](https://github.com/cdxgen/cdxgen) | 13.11.0 | **73.1** | 85.7 | 2.0 | 2.6 | 4.1 | 10 | 7.5 | 10 | 7.0 | 10 | 10 | 10 |
| 3 | [CryptoScan (CSNP)](https://github.com/csnp/cryptoscan) | 1.5.0 | **69.6** | 76.2 | 5.5 | 3.1 | 3.6 | 10 | 4.0 | 10 | 10 | 10 | 10 | 3.4 |
| 4 | [qshift](https://github.com/qshiftlabs/qshift) | 0.2.69 | **68.0** | 78.1 | 2.9 | 2.6 | 5.4 | 10 | 7.0 | 10 | 10 | 10 | 10 | 0.1 |
| 5 | [keycensus](https://github.com/FlavioImbertDomingos/keycensus) | 22 December | **64.9** | 77.7 | 1.2 | 1.5 | 4.9 | 7.5 | 8.5 | 10 | 10 | 10 | 10 | 1.3 |
| 6 | [OQS Scanner](https://github.com/jimbo111/open-quantum-secure) | 2.2.1 | **64.7** | 75.0 | 2.6 | 2.0 | 5.2 | 5.8 | 7.0 | 10 | 10 | 10 | 10 | 2.0 |
| 7 | [Q-Shield](https://github.com/lamin-16/q-shield) | 0.18.0 | **62.7** | 71.1 | 3.2 | 2.6 | 1.6 | 10 | 4.5 | 10 | 10 | 10 | 10 | 0.8 |
| 8 | [pqaudit](https://github.com/techwithshadab/pqaudit) | 22 December | **62.5** | 73.2 | 1.9 | 2.0 | 0.6 | 10 | 8.5 | 10 | 10 | 10 | 8.0 | 1.4 |
| 9 | [KVANT Scanner](https://github.com/ferlosec/kvant-scanner) | 0.1.0 | **61.3** | 71.7 | 2.1 | 1.8 | 6.5 | 8.3 | 8.0 | 10 | 10 | 5.0 | 8.0 | 1.6 |
| 10 | [CBOMkit](https://github.com/cbomkit/cbomkit) | 3.0.0-beta.3 | **61.1** | 69.1 | 2.0 | 3.9 | 7.9 | 2.5 | 3.5 | 10 | 10 | 5.0 | 10 | 6.3 |
| 11 | [QuantumPatch](https://github.com/Abbas-coding/quantumpatch) | 22 December | **56.3** | 60.5 | 2.3 |  | 1.0 | 7.5 | 5.5 | 5.0 | 10 | 10 | 8.0 | 1.4 |
| 12 | [Torvon](https://github.com/TorvonHQ/torvon) | 0.1.3 | **54.2** | 67.6 | 0.2 | 0 | 7.8 | 2.5 | 3.5 | 10 | 10 | 10 | 8.3 | 2.0 |
| 13 | [QuantumSafe](https://github.com/Danny-397/Quantum-Safe-Scan) | 0.4.9 | **54.1** | 67.3 | 0.3 | 0 | 2.2 | 9.2 | 3.0 | 10 | 10 | 10 | 8.0 | 1.5 |
| 14 | [bangaaman/cbom](https://github.com/bangaaman/cbom) | 22 December | **52.1** | 62.4 | 2.2 | 0 | 4.0 | 10 | 2.0 | 10 | 10 | 5.0 | 8.0 | 0.9 |
| 15 | [ECDAT](https://github.com/jayakumar-hacker/ECDAT) | 22 December | **50.0** | 57.5 | 2.7 | 1.3 | 6.4 | 5.8 | 5.5 | 0 | 10 | 10 | 8.0 | 0.3 |
| 16 | [pqblocks-scan](https://github.com/PQBlocks/cbom-scanner) | 0.1.0 | **47.5** | 59.2 | 0.2 | 0 | 1.7 | 5.0 | 2.0 | 10 | 10 | 10 | 8.0 | 0.7 |
| 17 | [Rot8](https://github.com/ini8labs/rot8) | 0.1.0 | **45.7** | 52.7 | 2.0 | 1.5 | 0.5 | 6.7 | 5.0 | 0 | 10 | 10 | 9.2 | 0.8 |
| 18 | [crypscan (Link2Trust)](https://github.com/Link2Trust/crypscan) | 22 December | **44.1** | 53.9 | 0.7 | 0.3 | 1.8 | 10 | 2.0 | 10 | 10 | 0 | 8.0 | 1.4 |
| 19 | [CBOM Lens](https://github.com/OmniTrustILM/cbom-lens) | 1.1.1 | **40.9** | 48.7 | 0.9 | 1.0 | 0 | 0 | 6.0 | 10 | 10 | 0 | 10 | 2.9 |
| 20 | [DanielQue06/cryptoscan](https://github.com/DanielQue06/cryptoscan) | 22 December | **40.8** | 51.0 | 0 | 0 | 0 | 0.8 | 1.5 | 10 | 10 | 10 | 8.0 | 0.5 |
| 21 | [munnamihir/cryptoscan](https://github.com/munnamihir/cryptoscan) | 22 December | **40.0** | 47.6 | 1.2 | 0.8 | 2.6 | 5.0 | 2.0 | 0 | 10 | 10 | 8.0 | 0.5 |
| 22 | [CBOMkit-theia](https://github.com/cbomkit/cbomkit-theia) | 1.3.0 | **39.4** | 45.2 | 1.5 | 1.8 | 0 | 0 | 3.0 | 10 | 10 | 0 | 8.0 | 5.2 |
| 22 | [CipherFlag](https://github.com/net4n6-dev/cipherflag) | 2.3.1 | **39.4** | 41.9 | 2.1 |  |  | 2.5 | 6.0 | 10 | 0 | 5.0 | 4.3 | 1.5 |
| 24 | [CBOMkit-action](https://github.com/cbomkit/cbomkit-action) | 2.4.0 | **38.4** | 47.8 | 0.1 | 0 | 7.9 | 2.5 | 1.0 | 10 | 10 | 0 | 2.7 | 4.2 |
| 25 | [CBOM Generator](https://github.com/CipherIQ/cbom-generator) | 1.9.4 | **37.3** | 43.1 | 0.7 | 2.0 | 0 | 0 | 5.0 | 0 | 10 | 10 | 6.7 | 2.8 |
| 26 | [pq-readiness-scanner](https://github.com/ranajahanzaib/post-quantum-readiness-scanner) | 22 December | **36.9** | 46.1 | 0 | 0 | 0 | 0.8 | 2.0 | 5.0 | 10 | 10 | 8.0 | 1.0 |

## Without our own files

"Old files" and "Right old name" use our own collection of files, and we built qnsqy-cbom with it. With the other eight aspects alone, the order begins like this: 1. cdxgen with 85.7; 2. qshift with 78.1; 3. keycensus with 77.7; 4. qnsqy-cbom and CryptoScan (CSNP) with 76.2 each; 6. OQS Scanner with 75.0. The column "Without our own files" has this number for every tool.

## How the points are made

| Aspect | What was counted | Points |
|---|---|---|
| **Old files** | In how many of 163 files from old systems the tool names something: keys, keystores, certificates, settings, archives and programs. 134 of the files belong to the [open test set](BENCHMARK.md), which everybody can make and run. | In proportion, 10 for all 163. |
| **Right old name** | In how many of 39 of these files, whose title says which old algorithm is inside, such as MD5 or DES, the tool names it. | In proportion, 10 for all 39. |
| **Java code** | How many of the 125 names of algorithms in the Java files of [CryptoAPI-Bench](https://github.com/CryptoAPI-Bench/CryptoAPI-Bench), a public test set, the tool gives. Wrong names are taken off. We used these files to test qnsqy-cbom while we built it. | In proportion, 10 for all 125. |
| **Program languages** | The number of programming languages in which the tool looks for cryptography, as its project names them, or from its code when it names none. C and C++ count as one, JavaScript and TypeScript too. | In proportion, 10 for 12 or more. |
| **Kinds of input** | Which of ten kinds the tool reads: program code, keys and certificates, settings, package files, compiled programs, container images, recorded traffic, live servers, the running system, clouds or key hardware. | 1 for a kind that the tool reads, half a point for a small part of it, such as one format or only the version of a library. |
| **Valid document** | Every CycloneDX document of our runs, checked against the official schema. | 10 when all pass, 5 when only some pass, 0 when none passes or the tool writes a form of its own. |
| **Exact place** | Whether a finding names its file and, in source code, the line. | 10 for both, 7 when lines are missing, 0 without a file. |
| **What to use instead** | Whether a result names the post-quantum algorithm to move to, such as ML-KEM or ML-DSA. | 10 when it does, 5 when it only marks the old algorithm or names a classical one, 0 when it only lists. |
| **Systems and set-up** | Linux, macOS and Windows, and what the tool needs to run. | Up to 5 for the three systems, with half for a system that needs a container. For the set-up 5 for one ready program, 3 when Python or a build is needed, 1 for a server or a platform. |
| **Age and users** | The years since the first public code, and the stars on GitHub on 25 December 2026. | 1 for each year, at most 5, and up to 5 for the stars, on a logarithmic scale. |

## Good to know

* **Look at the column that you need.** A total is only an average. A tool that is made for container images gets few points here for source code, and is still the right tool for images.
* **The versions.** The table names the version that we ran, or the day of the code when a project has no version. Several projects have released a newer one since 22 December, for example cdxgen 13.12.0 and CBOM Lens 1.2.0. The facts on languages, kinds of input, systems and set-up are from the pages and the code of each project on 25 December 2026, for qshift on 30 December.
* **qnsqy-cbom** 0.1.0 was a program for Linux only. Since version 1.1.0 of 29 December 2026 there are programs for Linux, macOS and Windows. The points in the table are still those of 0.1.0.
* **No network.** Every tool ran with its normal settings in a closed container. What it can do with live servers or clouds counts only under "Kinds of input", from the pages of its project.
* **OQS Scanner:** its ready program needs ast-grep beside it for source code. Its container image has ast-grep inside.
* **CipherFlag** gives a list without file names. We counted its 35 entries as 35 files. "Right old name" and "Java code" are left out of its average.
* **QuantumPatch:** "Right old name" was not measured, and is left out of its average.

## Not in the ranking

* **Not run on all files yet:** [CipherScope](https://github.com/script3r/cipherscope), [qScan](https://github.com/quantakrypto/pqc-tools), [qrp-mcp](https://github.com/StanimirTenev/qrp-mcp) and [cbom-tools](https://github.com/Lennonhaha/fibemate-tools/tree/main/cbom-tools) of FIBEMATE. The npm package pqaudit of PQCWorld, which is not the pqaudit of the table, named 58 of the 163 old files. Its other aspects were not measured.
* **Another kind of tool:** [crypto-auditing](https://github.com/latchset/crypto-auditing) watches running programs, and [CryptoDeps](https://github.com/csnp/cryptodeps) reads package files.
* **Part of CBOMkit:** [Sonar Cryptography](https://github.com/cbomkit/sonar-cryptography) reads the source code for CBOMkit and CBOMkit-action.
* **Closed-source products:** we have not run them. [COMPARISON.md](COMPARISON.md#closed-source-products) lists 23 of them with what their makers state.

## Corrections

Is a point wrong or out of date? [Open an issue](https://github.com/quantumsequrity/qnsqy-cbom/issues). We measure again and correct the page.
