# Security

## Reporting a problem

Report a security problem in private, not in a public issue: by mail to security@quantumsequrity.com, or through GitHub (the Security tab of the repository, "Report a vulnerability"). We aim to acknowledge a valid report within 72 hours, and ask for 90 days before it is made public. The policy is at https://quantumsequrity.com/vulnerability-disclosure.

Please include the version (`qnsqy-cbom --version`), the command, and a file that shows the problem if you can share one. Do not send real private keys.

## Which versions get repairs

Repairs go into the newest version. Please use that one, and compare your download with the signed list of sums, as the [README](README.md#install) shows.

## How the tool protects what it scans, and itself

The files that it scans are not trusted. A scanned file may be malformed on purpose, very large, deeply nested, a link to somewhere else, or a device. The tool is built for that:

* **It changes nothing in the files that it scans.** It opens them for reading, and writes only the results that you ask for.
* **No execution, no network.** Nothing in a scanned file is run, included or fetched. The program has no code that opens a network connection. Its JSON schema checker is built without network support.
* **Links and special files.** The walk through a folder does not follow symbolic links, and counts those that it passes. Pipes, sockets and devices inside a folder are passed over and counted. A folder or a file to scan that is itself a link is refused, with its target named. The server for AI agents (`qnsqy-cbom mcp`) follows a link only to a place below the folders of `--root`.
* **Limits.** The size and the number of files, the number of entries in a result, the depth of folders, the length of lines, the nesting of structures and the contents of archives have limits, and so has what is held in memory of the large files in an archive. When a limit of the scan is reached, the result says so and is marked incomplete. `qnsqy-cbom doctor` shows the limits of a scan.
* **Sizes that a file states about itself.** A length read from a file is no reason to reserve memory: for a part of a file, the tool reserves no more than the file holds.
* **Damaged files.** Each file is read inside a guard. When a reader fails on a file, the scan counts it and goes on with the next one. The tests hand more than 150,000 damaged copies of small files of many formats to the readers.
* **A restricted process.** On Linux, before the first file is scanned, the process gives up through Landlock what a scan does not need: writing outside the folders of its outputs, running programs, TCP connections, and signals to other processes. How much of it is in force depends on the kernel: `qnsqy-cbom doctor` shows it, and `--sandbox require` makes all of it a condition for the scan.
* **Our own code has no `unsafe` blocks.** It is written in Rust, and the build refuses them.

## How it writes results

* On Linux and macOS a result file is created for its owner only. On Windows it gets the rights that its folder hands on. It is written under a temporary name and moved into place when it is whole.
* An existing file is replaced only with `--force`, and only when it is a normal file. A pipe or a device such as `/dev/null` is written into and stays what it is. A link that you name as an output is followed, so its target is written and the link stays.
* An output does not take the place of a file that the command names as its input (an SBOM, a CBOM, a baseline, a policy, a single scanned file). `--force` does not change that.
* When a command writes several results and one of them cannot be written in full, no file is put in place.
* An output inside a scanned folder is left out of the scan.
* Names that come from scanned files are escaped in Markdown and in HTML, and every field in CSV is quoted. A text that a spreadsheet could take for a formula gets an apostrophe in front. The HTML report has no script and carries a content security policy that forbids loading anything.

## Keys, passwords and other secrets

The tool is built so that private keys, passwords, tokens and password hashes stay out of its outputs: it names the kind, the place and the algorithm. From a file with stored passwords it counts the schemes, without hashes and user names. The tests put filler in the place of a secret and look for it in the results. Look at a report before you pass it on.

An asset that is itself secret gets its identifier from the place where it was found, and not from the secret, so a guess of the secret cannot be tested against a CBOM. The copies of one secret in one scan are marked as copies (`secret.copies`, `secret.sameAs`). A private key whose public key is known takes its identifier from the public key.

`assess` and `merge` write a document of another tool again, with what this tool adds. A secret that stands in it is left out where its place says what it is: the value of a key, a password or a token (`relatedCryptoMaterialProperties.value`), a sign-in in an address, a token in an address whose name or look says that it is one, and the value of a property, a parameter or an environment variable whose name says that it holds one. The result says how many there were (`handedOn.secretsLeftOut`), and so does the command. Everything else is handed on as it was written. When a secret stood in such a document, change the secret and not only the document.

Buffers that hold the content of files are overwritten when they are dropped, and so are the parsed copies of key files that the tool itself holds.

## Treat a result as confidential

A CBOM holds facts that may be sensitive: paths, certificate subjects, key identifiers, and which systems use weak cryptography. Store and share it accordingly.

On Linux, `scan --running` also reports the names of programs and library files, and how many processes use them. It reads the memory maps and short names of the processes, the algorithms that the kernel has registered, and the flags of the processor. It does not attach to a process and does not read its command line. These lists are read first. Then the process restricts itself as described above, and only then it scans the first file.

## For the safest use

* Scan a folder that others cannot write to while the scan runs, or a snapshot.
* Run the tool as a user with read access only, where that is enough for what you want to see.
* Write the results to a folder beside the scanned one, and give each output a name of its own.
* Use `--sandbox require` where the restriction of the process has to be in force.

## What a result means

A result is no certification and no audit. A result without findings says that no rule of the tool spoke about what it found, and not that a system is secure. The tool encrypts and signs nothing. It computes hashes, for example for identifiers.
