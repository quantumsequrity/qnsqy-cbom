# Benchmark: 118 old things

Old keys, old files and old settings, to try any tool on that writes a CBOM in CycloneDX. The set is open: everybody can run it, and see for each thing whether the list of the tool names the cryptography in it.

* **A01 to A78** are old things: keys, keystores, certificates, messages, settings, archives, ways to write text, and source code. Among them are a key of SSH version 1, a certificate signed with MD2, a DNSSEC zone with RSA/MD5, settings in EBCDIC and a program in COBOL.
* **B01 to B40** are settings files of programs that are in wide use, with old values in them.

[scripts/legacy-expected.tsv](../scripts/legacy-expected.tsv) has the title of each. Nothing in the set comes from anybody's system. The files are made when you run it, by the real program (such as OpenSSL, GnuPG or the `keytool` of Java) or from filler bytes.

## Run it

You need Python 3, and for each thing the program that makes it. The script names the things for which a program is lacking, and leaves them out.

<!-- not run: it makes keys with a dozen programs and takes minutes -->
```sh
python3 scripts/benchmark.py make things
python3 scripts/benchmark.py run things results -- qnsqy-cbom scan {} --quiet --format cyclonedx
python3 scripts/benchmark.py judge results
```

Behind `--` stands the command of the tool. `{}` is the folder with one thing. What the command prints is kept as its result. When a tool writes a file by itself, put `{out}` in the place of the name of that file. The folders are called `A01`, `A02` and so on, so that no name of a path says what is inside.

The keys in `things` are weak and made for the test. Delete the folder afterwards.

## What counts as found

[scripts/benchmark-names.tsv](../scripts/benchmark-names.tsv) lists for each thing the names that a list of its cryptography has to have. They follow from the file itself: a word, an identifier or a number in it, or what the definition of its format says about that word. `A02` for example is a DSA key with 1024 bits, and has to be named as that.

| Result | It means |
|---|---|
| found | Every name of the table is there |
| part | There is an entry for the thing, and a name is lacking |
| missed | There is no entry |

An entry is a component of the type `cryptographic-asset`. A name can stand in its name, in a field of the standard, in its description or in a property, and in many spellings: 3DES is also `DES-EDE3`, `DESede` or `Triple DES`. The size of a key has to stand in the name or in a field of the standard. What stands under `evidence` does not count, since it can quote the file.

## Our result

`qnsqy-cbom` 0.1.0 on 22 December 2026:

```text
found 118, in part 0, missed 0 of 118 things; 291 of 291 names
```

The set belongs to the tests of qnsqy-cbom: the tool was built with these things at hand, and its automatic tests use them. `scripts/legacy-check.sh` compares more than the names there: which rule speaks, and how severe the finding is.

## What the number says

It says for how many of these 118 old things a list names the cryptography. It is made to compare the lists of tools on the same files. When you compare, look at the lists themselves too: an entry for something that is not in the file does not change the number.

## Add to it

Do you know an old thing that belongs in the set, or a name in the table that should be another? Please open [an issue](../CONTRIBUTING.md#telling-us-what-is-wrong). A new thing needs three lines: how to make it (`scripts/legacy-files.py`), the names that it holds (`scripts/benchmark-names.tsv`), and what our tool is to say about it (`scripts/legacy-expected.tsv`). Never send a real key, a real password or a settings file of a real system.
