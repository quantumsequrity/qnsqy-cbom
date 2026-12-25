#!/usr/bin/env python3
"""118 old things to try any tool on that writes a CBOM in CycloneDX.

    benchmark.py make <folder>              make the things: <folder>/A01 to <folder>/B40
    benchmark.py run <folder> <results> -- <command>
                                            run a tool on each of them. In the command, {}
                                            stands for the thing. {out} stands for the file
                                            to write; without it, what the command prints
                                            is kept
    benchmark.py judge <results> [--all]    compare <results>/A01.json and so on with
                                            scripts/benchmark-names.tsv

docs/BENCHMARK.md says what counts as found. The folder with the things must be
new. It holds keys that are made for it, weak ones, and is yours to delete.
"""

import importlib.util
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
NAMES = os.path.join(HERE, "benchmark-names.tsv")
ANYTHING = "anything"

# How a name may be written. The size of a key is looked for beside the name.
SPELLINGS = {
    "3DES": r"3-?DES|DES-?3|DES[-_ ]?EDE|DES-CBC3|triple[-_ ]?DES|TDEA",
    "AES": r"AES|Rijndael",
    "Blowfish": r"Blowfish|BF[-_](CBC|CFB|ECB|OFB)",
    "CAST5": r"CAST[-_ ]?(5|128)",
    "DES": r"(?<!triple[-_ ])DES(-?crypt)?(?![-_ ]?(EDE|CBC3|3))",
    "DH": r"F?F?DHE?|Diffie[-_ ]?Hellman|MODP|ffdhe\w*",
    "DSA": r"DSA|DSS",
    "ElGamal": r"El[-_ ]?Gamal",
    "LM": r"LM([-_ ]?hash)?|LAN ?MAN",
    "MD2": r"MD-?2",
    "MD4": r"(HMAC)?MD-?4",
    "MD5": r"(HMAC)?MD-?5(crypt)?",
    "NT": r"NT(LM)?([-_ ]?hash)?|MD-?4",
    "P-192": r"P-?192|secp192r1|prime192v1",
    "RC2": r"(ARC|RC)-?2",
    "RC4": r"(ARC|RC)-?4|ARCFOUR",
    "RC5": r"RC-?5",
    "RIPEMD-160": r"RIPEMD-?160|RMD-?160",
    "RSA": r"RSA(ES|SSA|EP)?",
    "SHA-1": r"(HMAC)?SHA-?1|(?<=[-_])SHA$",
    "SMB 1": r"SMB ?v?1(\.0)?|CIFS|NT1",
    "SSH 1": r"SSH( protocol| version)?[- ]?v?1(\.\d+)?",
    "SSL 2.0": r"SSL ?v?2(\.0)?",
    "SSL 3.0": r"SSL ?v?3(\.0)?",
    "TKIP": r"TKIP",
    "TLS 1.0": r"TLS ?v?1(\.0)?(?!\.\d)",
    "TLS 1.1": r"TLS ?v?1\.1",
    "WEP": r"WEP(-?\d+)?",
    "ZipCrypto": r"Zip ?Crypto|(traditional )?PKWARE( encryption)?",
    "secp160r1": r"secp160r1",
    "sect163k1": r"sect163k1|K-?163",
}


def pattern(name):
    return re.compile(rf"(?<![A-Za-z0-9])(?:{SPELLINGS[name]})(?![A-Za-z0-9])", re.I)


def read_names():
    rows = {}
    with open(NAMES, encoding="utf-8") as handle:
        for line in handle.read().splitlines():
            if line and not line.startswith("#"):
                number, names = line.split("\t")
                rows[number] = names.split(", ")
    return rows


def legacy():
    """scripts/legacy-files.py, which makes the things."""
    spec = importlib.util.spec_from_file_location("legacy_files", os.path.join(HERE, "legacy-files.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def make(folder):
    os.makedirs(folder)
    with tempfile.TemporaryDirectory(prefix="qnsqy-cbom-benchmark.") as work:
        if legacy().main(["make", work]) != 0:
            return 1
        things = os.path.join(work, "things")
        for title in sorted(os.listdir(things)):
            # Only the number: the title would say what is inside.
            shutil.copytree(os.path.join(things, title), os.path.join(folder, title.split(" ", 1)[0]))
    made = set(os.listdir(folder))
    lost = [number for number in read_names() if number not in made]
    print(f"{len(made)} things made" + (f"; the tools of this computer do not make {', '.join(lost)}" if lost else ""))
    return 0


def run(folder, results, command):
    os.makedirs(results)
    failed = []
    for number in sorted(os.listdir(folder)):
        out = os.path.join(results, f"{number}.json")
        here = [part.replace("{out}", out).replace("{}", os.path.join(folder, number)) for part in command]
        done = subprocess.run(here, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=600, check=False)
        if not any("{out}" in part for part in command):
            with open(out, "wb") as handle:
                handle.write(done.stdout)
        if done.returncode != 0:
            failed.append(number)
    print(f"{len(os.listdir(results))} results of: {shlex.join(command)}")
    if failed:
        print(f"ended with an error on {', '.join(failed)}")
    return 0


def components(entry):
    for component in entry.get("components") or []:
        yield component
        yield from components(component)


def words_in(value, names):
    """The texts in a part of an entry. A link stands for the name of its goal."""
    if isinstance(value, dict):
        for member in value.values():
            yield from words_in(member, names)
    elif isinstance(value, list):
        for member in value:
            yield from words_in(member, names)
    elif isinstance(value, (str, int)):
        yield names.get(value, str(value))


def texts_of(document):
    """For each cryptographic asset: the texts of its name and of the fields of the
    standard, and its other texts. What stands under evidence is not among them: it
    may quote the file."""
    assets = [c for c in components(document) if c.get("type") == "cryptographic-asset"]
    names = {c["bom-ref"]: c.get("name", "") for c in assets if "bom-ref" in c}
    out = []
    for asset in assets:
        about = asset.get("cryptoProperties") or {}
        protocol = about.get("protocolProperties") or {}
        fields = [asset.get("name", ""), f"{protocol.get('type', '')} {protocol.get('version', '')}"]
        fields += words_in(about, names)
        others = [asset.get("description") or ""]
        others += [str(entry.get("value", "")) for entry in asset.get("properties") or []]
        out.append((fields, others))
    return out


def is_named(wanted, assets):
    if wanted == ANYTHING:
        return bool(assets)
    if wanted in SPELLINGS:
        return any(pattern(wanted).search(text) for fields, others in assets for text in fields + others)
    # A name and the size of the key, in one entry, both in the name or a field.
    family, size = wanted.rsplit("-", 1)
    size = re.compile(rf"(?<!\d){size}(?!\d)")
    return any(any(pattern(family).search(text) for text in fields) and any(size.search(text) for text in fields)
               for fields, _ in assets)


def judge(results, show_all):
    count = {"found": 0, "part": 0, "missed": 0}
    named = wanted_in_all = 0
    for number, wanted in read_names().items():
        path = os.path.join(results, f"{number}.json")
        try:
            with open(path, encoding="utf-8") as handle:
                assets = texts_of(json.load(handle))
        except (OSError, ValueError):
            assets = []
        lost = [name for name in wanted if not is_named(name, assets)]
        state = "found" if not lost else "part" if assets else "missed"
        count[state] += 1
        named += len(wanted) - len(lost)
        wanted_in_all += len(wanted)
        if show_all or lost:
            print(f"{number}  {state:6}  " + (f"without {', '.join(lost)}" if lost else ", ".join(wanted)))
    print(f"found {count['found']}, in part {count['part']}, missed {count['missed']} of {sum(count.values())} things; "
          f"{named} of {wanted_in_all} names")
    return 0


def main(arguments):
    if len(arguments) == 2 and arguments[0] == "make":
        return make(arguments[1])
    if len(arguments) > 4 and arguments[0] == "run" and arguments[3] == "--":
        return run(arguments[1], arguments[2], arguments[4:])
    if len(arguments) in (2, 3) and arguments[0] == "judge" and arguments[2:] in ([], ["--all"]):
        return judge(arguments[1], bool(arguments[2:]))
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
