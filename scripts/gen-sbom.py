#!/usr/bin/env python3
"""Print the list of parts (SBOM) of one built program, in CycloneDX 1.6.

    scripts/gen-sbom.py <target> <program> <commit>

It lists every library that is linked into the program, with its version, its
licence, its package URL, the SHA-256 that Cargo.lock states for it and what
it needs itself. The standard library of Rust and what the linker adds stand
there too. The program is named by the SHA-256 of its file.

It reads Cargo.lock and the packages in Cargo's own folder through `cargo
metadata`, like scripts/gen-licenses.py, and opens no network connection. The
same input gives the same bytes: the time is SOURCE_DATE_EPOCH, and the serial
number is calculated from the content.
"""

import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def licences():
    """The script that knows which packages are linked in."""
    spec = importlib.util.spec_from_file_location("gen_licenses", os.path.join(HERE, "gen-licenses.py"))
    module = importlib.util.module_from_spec(spec)
    sys.dont_write_bytecode = True
    spec.loader.exec_module(module)
    return module


def checksums():
    """The sums of Cargo.lock, by name and version."""
    with open(os.path.join(ROOT, "Cargo.lock"), encoding="utf-8") as lock:
        blocks = lock.read().split("[[package]]")[1:]
    found = {}
    for block in blocks:
        field = dict(re.findall(r'^(name|version|checksum) = "([^"]*)"$', block, re.M))
        found[(field["name"], field["version"])] = field.get("checksum")
    return found


def purl(package):
    return f"pkg:cargo/{package['name']}@{package['version']}"


def library(package, sums):
    """One library as a component."""
    component = {"type": "library", "bom-ref": purl(package), "name": package["name"],
                 "version": package["version"]}
    if package.get("description"):
        component["description"] = " ".join(package["description"].split())
    checksum = sums.get((package["name"], package["version"]))
    if checksum:
        component["hashes"] = [{"alg": "SHA-256", "content": checksum}]
    if package.get("license"):
        # The older way of writing a choice of licences.
        component["licenses"] = [{"expression": package["license"].replace("/", " OR ")}]
    component["purl"] = purl(package)
    if package.get("repository"):
        component["externalReferences"] = [{"type": "vcs", "url": package["repository"]}]
    return component


def runtime(target, rust):
    """What a finished program holds besides the libraries of Cargo."""
    parts = [{"type": "library", "bom-ref": "rust-std", "name": "rust-std", "version": rust,
              "description": "The standard library of Rust",
              "licenses": [{"expression": "MIT OR Apache-2.0"}],
              "purl": f"pkg:github/rust-lang/rust@{rust}"}]
    if "musl" in target:
        parts.append({"type": "library", "bom-ref": "musl", "name": "musl",
                      "description": "The C library that comes with Rust for this system",
                      "licenses": [{"license": {"id": "MIT"}}]})
    elif target.endswith("windows-gnu"):
        parts.append({"type": "library", "bom-ref": "mingw-w64", "name": "mingw-w64",
                      "description": "The runtime that the linker adds to a program for Windows"})
    return parts


def main():
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    target, program, commit = sys.argv[1:]
    root, packages, needs = licences().resolve(target)
    sums = checksums()
    rustc = subprocess.run(["rustc", "--version"], cwd=ROOT, check=True, stdout=subprocess.PIPE, text=True).stdout.strip()
    with open(program, "rb") as file:
        digest = hashlib.sha256(file.read()).hexdigest()
    own = root["name"] + "@" + root["version"]
    linked = sorted((p for i, p in packages.items() if i != root["id"]), key=purl)
    extra = runtime(target, rustc.split()[1])
    epoch = int(os.environ.get("SOURCE_DATE_EPOCH", time.time()))
    document = {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "",
        "version": 1,
        "metadata": {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch)),
            "tools": {"components": [{
                "type": "application", "name": "gen-sbom.py",
                "description": "A script of this project. It reads Cargo.lock and cargo metadata"}]},
            "component": {
                "type": "application", "bom-ref": own, "name": root["name"], "version": root["version"],
                "description": root["description"],
                "hashes": [{"alg": "SHA-256", "content": digest}],
                "licenses": [{"license": {"id": root["license"]}}]},
            "properties": [
                {"name": "qnsqy-cbom:release.target", "value": target},
                {"name": "qnsqy-cbom:release.commit", "value": commit},
                {"name": "qnsqy-cbom:release.rustc", "value": rustc}]},
        "components": [library(package, sums) for package in linked] + extra,
        "dependencies": [
            {"ref": own if identifier == root["id"] else purl(packages[identifier]),
             "dependsOn": sorted({purl(packages[d]) for d in needs[identifier]})
             + ([part["bom-ref"] for part in extra] if identifier == root["id"] else [])}
            for identifier in sorted(packages, key=lambda i: (i != root["id"], purl(packages[i])))]
        + [{"ref": part["bom-ref"]} for part in extra],
    }
    raw = bytearray(hashlib.sha256(json.dumps(document).encode()).digest()[:16])
    raw[6] = raw[6] & 0x0F | 0x80
    raw[8] = raw[8] & 0x3F | 0x80
    text = raw.hex()
    document["serialNumber"] = "urn:uuid:" + "-".join(
        [text[:8], text[8:12], text[12:16], text[16:20], text[20:]])
    print(json.dumps(document, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
