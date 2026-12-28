#!/usr/bin/env python3
"""Make the packages for npm from the archives of a release.

  scripts/gen-npm.py <folder of the release> <new folder>

The folder of the release holds the archives for Linux and SHA256SUMS. Check
the signature of SHA256SUMS before: this script checks the archives against
that list, and nothing else.

Three packages are made: `main`, which a user installs, and one with the
program for each kind of processor, of which npm takes the one that fits. The
program is the one of the release, byte for byte. `main` names its SHA-256 and
compares it before each start. No package has a script that runs while npm
installs it.

Nothing is published here. When it is done, the packages with the programs go
first and `main` last, since it asks for them:

  npm publish <new folder>/linux-x64
  npm publish <new folder>/linux-arm64
  npm publish <new folder>/main

Needs Python 3 and nothing else.
"""

import hashlib
import json
import pathlib
import re
import sys
import tarfile

NAME = "qnsqy-cbom"
SCOPE = "@quantumsequrity"
ADDRESS = "https://github.com/quantumsequrity/qnsqy-cbom"
ROOT = pathlib.Path(__file__).resolve().parent.parent
SUMMARY = (
    "Offline cryptography inventory for Linux: finds keys, certificates, encrypted data and "
    "protocol settings in files and writes a CycloneDX Cryptography Bill of Materials (CBOM), "
    "with an MCP server for AI agents"
)
WORDS = [
    "cbom", "cryptography", "post-quantum", "pqc", "cyclonedx", "sbom", "inventory", "scanner",
    "security", "ml-kem", "ml-dsa", "mcp", "mcp-server", "model-context-protocol", "cli",
]
# The name of the archive for a processor, and the names of npm for it.
SYSTEMS = {"linux-x86_64": ("linux-x64", "x64"), "linux-aarch64": ("linux-arm64", "arm64")}
LICENCES = ["LICENSE", "NOTICE", "THIRD-PARTY-LICENSES.txt", "COPYRIGHT-library.html"]


def stop(text):
    sys.exit(f"gen-npm.py: {text}")


def common(folder):
    return {
        "homepage": f"{ADDRESS}#readme",
        "repository": {"type": "git", "url": f"git+{ADDRESS}.git", "directory": folder},
        "bugs": {"url": f"{ADDRESS}/issues"},
        "license": "Apache-2.0",
        "author": "Quantum Sequrity, Inc. (https://quantumsequrity.com)",
        "publishConfig": {"access": "public"},
    }


def write(path, data, mode=0o644):
    path.write_bytes(data if isinstance(data, bytes) else data.encode())
    path.chmod(mode)


def as_json(value):
    return json.dumps(value, indent=2, ensure_ascii=False) + "\n"


def files_of(archive, top):
    """The files at the top of an archive, by name."""
    found = {}
    with tarfile.open(archive, "r:gz") as tar:
        for member in tar:
            parts = member.name.split("/")
            if member.isfile() and len(parts) == 2 and parts[0] == top:
                found[parts[1]] = tar.extractfile(member).read()
    return found


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    release, out = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
    if out.exists():
        stop(f"{out} exists already")
    version = re.search(r'^version = "([0-9]+\.[0-9]+\.[0-9]+)"$', (ROOT / "Cargo.toml").read_text(), re.M)
    if not version:
        stop("Cargo.toml has no version of the form 1.2.3")
    version = version.group(1)
    sums = {}
    for line in (release / "SHA256SUMS").read_text().splitlines():
        value, _, file = line.partition("  ")
        sums[file] = value

    checksums, parts, manual = {}, {}, None
    for system, (short, processor) in SYSTEMS.items():
        top = f"{NAME}-{version}-{system}"
        archive = release / f"{top}.tar.gz"
        if hashlib.sha256(archive.read_bytes()).hexdigest() != sums.get(archive.name):
            stop(f"{archive.name} does not have the sum in SHA256SUMS")
        files = files_of(archive, top)
        missing = {NAME, f"{NAME}.1", "sbom.cdx.json", *LICENCES} - files.keys()
        if missing:
            stop(f"{archive.name} has no {', '.join(sorted(missing))}")
        manual = files[f"{NAME}.1"]
        checksums[short] = hashlib.sha256(files[NAME]).hexdigest()
        full = f"{SCOPE}/{NAME}-{short}"
        parts[full] = version

        folder = out / short
        folder.mkdir(parents=True)
        write(folder / NAME, files[NAME], 0o755)
        for name in [*LICENCES, "sbom.cdx.json"]:
            write(folder / name, files[name])
        write(folder / "README.md", (
            f"# {full}\n\n"
            f"The program of [{NAME}](https://www.npmjs.com/package/{NAME}) for Linux on "
            f"{'64-bit ARM' if processor == 'arm64' else '64-bit Intel and AMD'}. npm installs this "
            f"package by itself where it fits. Install `{NAME}`, not this one.\n\n"
            f"The program is the same, byte for byte, as in the [signed release]({ADDRESS}/releases/tag/v{version}). "
            "The list of its parts is in `sbom.cdx.json`, their licences are in the files beside it.\n"
        ))
        write(folder / "package.json", as_json({
            "name": full,
            "version": version,
            "description": f"The program of {NAME} for {system}. Install {NAME}, not this package",
            "keywords": [NAME, "cbom", "cryptography", "linux", processor],
            **common("packaging/npm"),
            "os": ["linux"],
            "cpu": [processor],
            "engines": {"node": ">=18"},
            "preferUnplugged": True,
            "files": [NAME, *LICENCES, "sbom.cdx.json"],
        }))

    folder = out / "main"
    folder.mkdir()
    source = ROOT / "packaging" / "npm"
    write(folder / f"{NAME}.js", (source / f"{NAME}.js").read_bytes(), 0o755)
    write(folder / "README.md", (source / "README.md").read_bytes())
    write(folder / f"{NAME}.1", manual)
    write(folder / "checksums.json", as_json(checksums))
    for name in ["LICENSE", "NOTICE"]:
        write(folder / name, (ROOT / name).read_bytes())
    write(folder / "package.json", as_json({
        "name": NAME,
        "version": version,
        "description": SUMMARY,
        "mcpName": f"io.github.quantumsequrity/{NAME}",
        "keywords": WORDS,
        **common("packaging/npm"),
        "bin": {NAME: f"{NAME}.js"},
        "man": [f"{NAME}.1"],
        "engines": {"node": ">=18"},
        "optionalDependencies": parts,
        "files": [f"{NAME}.js", f"{NAME}.1", "checksums.json", "NOTICE"],
    }))
    print(f"{NAME} {version} for npm, in {out}:")
    for short, value in checksums.items():
        print(f"  {short}  {value}")


main()
