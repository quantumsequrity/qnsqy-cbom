#!/usr/bin/env python3
"""Collect the licence texts of the libraries that are in the program.

Writes THIRD-PARTY-LICENSES.txt: every library that is linked into a program
that this project hands out, with its version, the licence it states, and the
licence texts that its authors put into the package. A text that several
libraries share word for word stands once. At the end stand the texts of what
a finished program holds besides those libraries (folder licenses/).

    scripts/gen-licenses.py           write the file
    scripts/gen-licenses.py --check   exit with 1 when the file is not up to date
    scripts/gen-licenses.py --page    the same for the page that scans in a
                                      browser: web/site/licenses.txt

It reads Cargo.lock through `cargo metadata` and the packages in Cargo's own
folder on this computer. It opens no network connection: when a package is not
there, run `cargo fetch --locked` first.
"""

import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = "--page" in sys.argv[1:]
PACKAGE = os.path.join(ROOT, "web") if PAGE else ROOT
OUT = os.path.join(PACKAGE, "site", "licenses.txt") if PAGE else os.path.join(ROOT, "THIRD-PARTY-LICENSES.txt")
# Not in the list, because these are built on a Mac: scripts/build-macos.sh.
EXTRA_TARGETS = ["x86_64-apple-darwin", "aarch64-apple-darwin"]
# What the linker adds to a finished program: (what, where, the file in licenses/).
RUNTIMES = [] if PAGE else [
    ("musl, the C library,", "in the Linux programs", "musl.txt"),
    ("The runtime of mingw-w64", "in the Windows program", "mingw-w64.txt"),
]
NAMES = re.compile(r"^(licen[cs]es?|copying|notice|unlicense|copyright)([-_.].*)?$", re.I)


def targets():
    if PAGE:
        return ["wasm32-unknown-unknown"]
    with open(os.path.join(ROOT, "scripts", "release-targets.txt")) as lines:
        return [line.strip() for line in lines if line.strip()] + EXTRA_TARGETS


def resolve(target):
    """What is linked in for one target: our own package, all packages with it
    by their identifier, and which of them each one needs."""
    text = subprocess.run(
        ["cargo", "metadata", "--locked", "--offline", "--format-version", "1",
         "--filter-platform", target],
        cwd=PACKAGE, check=True, stdout=subprocess.PIPE, text=True).stdout
    data = json.loads(text)
    packages = {package["id"]: package for package in data["packages"]}
    nodes = {node["id"]: node for node in data["resolve"]["nodes"]}
    root = data["resolve"]["root"]
    needs, todo = {}, [root]
    while todo:
        node = todo.pop()
        if node in needs:
            continue
        # What only a build script or a test uses is not in the program.
        needs[node] = [dependency["pkg"] for dependency in nodes[node]["deps"]
                       if any(kind["kind"] is None for kind in dependency["dep_kinds"])]
        todo.extend(needs[node])
    return packages[root], {identifier: packages[identifier] for identifier in needs}, needs


def linked(target):
    """The packages that are linked in for one target, by their identifier."""
    own, packages, _ = resolve(target)
    # What has no source is ours: for the page also the library of the program.
    return {identifier: package for identifier, package in packages.items()
            if identifier != own["id"] and package["source"]}


def texts_of(package):
    """The licence files of a package: (name, text), by name."""
    folder = os.path.dirname(package["manifest_path"])
    found = []
    for name in sorted(os.listdir(folder)):
        path = os.path.join(folder, name)
        if NAMES.match(name) and os.path.isdir(path):
            inner = [(f"{name}/{x}", os.path.join(path, x)) for x in sorted(os.listdir(path))]
        elif NAMES.match(name):
            inner = [(name, path)]
        else:
            continue
        for shown, file in inner:
            if os.path.isfile(file):
                with open(file, encoding="utf-8", errors="replace") as handle:
                    lines = [line.rstrip() for line in handle.read().splitlines()]
                found.append((shown, "\n".join(lines).strip("\n")))
    return found


def heading(number, of):
    return ["", "=" * 78, f"Text {number}, of: {of}", "=" * 78, ""]


def source_of(package):
    """The place of the source, without what differs between packages from one place."""
    address = (package.get("repository") or "").removesuffix("/").removesuffix(".git")
    return "/".join(address.split("/")[:5])


def label(package):
    return f"{package['name']} {package['version']}"


def key_of(text):
    """Two texts that differ in line breaks only are one text."""
    return " ".join(text.split())


def document():
    # What only a program for Windows holds is named when the list has one.
    windows = any("windows" in target for target in targets())
    runtimes = [row for row in RUNTIMES if windows or "Windows" not in row[1]]
    packages = {}
    for target in targets():
        packages.update(linked(target))
    rows = sorted(packages.values(), key=lambda p: (p["name"], p["version"]))
    carried = {label(p): [text for _, text in texts_of(p)] for p in rows}
    texts, users = [], {}
    for package in rows:
        for text in carried[label(package)]:
            key = key_of(text)
            if key not in users:
                users[key] = []
                texts.append((key, text))
            if label(package) not in users[key]:
                users[key].append(label(package))
    number = {key: index + 1 for index, (key, _) in enumerate(texts)}
    plain_mit = [key for key, _ in texts if key.startswith("Permission is hereby granted, free of charge")]
    out = ["Licences of the libraries in qnsqy-cbom",
           "",
           "qnsqy-cbom itself is under the Apache License, Version 2.0 (see LICENSE).",
           f"The {'page' if PAGE else 'program'} also holds the libraries below, each under its own licence.",
           "Where a library offers a choice of licences, all the texts it carries are here.",
           "Made by scripts/gen-licenses.py. Do not change it by hand.",
           "",
           f"{len(rows)} libraries",
           ""]
    without = []
    for package in rows:
        found, remark = carried[label(package)], ""
        if not found:
            # Several packages of one project: often only one of them carries the text.
            for other in rows:
                if source_of(package) and source_of(other) == source_of(package) and carried[label(other)]:
                    found = carried[label(other)]
                    remark = f" (carried by {label(other)}, of the same source)"
                    break
        numbers = sorted({number[key_of(text)] for text in found})
        if not numbers and "MIT" in (package["license"] or "") and plain_mit:
            numbers = [number[plain_mit[0]]]
            remark = " (the usual text of the MIT licence: the package carries none and names no author)"
        if not numbers:
            without.append(label(package))
        out.append(f"* {label(package)}")
        out.append(f"  licence: {package['license'] or 'see the text'}")
        if package.get("repository"):
            out.append(f"  source: {package['repository']}")
        out.append(f"  texts: {', '.join(str(n) for n in numbers) or 'none'}{remark}")
    out += ["", "What a finished program holds besides these libraries", ""]
    out += ["* The standard library of Rust, under the MIT licence or the Apache License 2.0.",
            "  Its notices, and those of its parts, are in the file COPYRIGHT-library.html of",
            "  the Rust version that built the program." + ("" if PAGE else " The archives of a release hold it.")]
    if windows:
        out += ["* In the Windows program: parts of the runtime library of GCC, under the GNU",
                "  General Public License 3 with the GCC Runtime Library Exception 3.1, which",
                "  allows a program that holds them to be under its own licence."]
    for index, (what, where, name) in enumerate(runtimes):
        out.append(f"* {what} {where}: text {len(texts) + index + 1}")
    for key, text in texts:
        out += heading(number[key], ", ".join(users[key])) + [text]
    for index, (what, _, name) in enumerate(runtimes):
        with open(os.path.join(ROOT, "licenses", name), encoding="utf-8") as handle:
            text = "\n".join(line.rstrip() for line in handle.read().splitlines()).strip("\n")
        out += heading(len(texts) + index + 1, what.rstrip(",")) + [text]
    return "\n".join(out) + "\n", len(rows), without


def main():
    text, count, without = document()
    if without:
        print(f"no licence text known for: {', '.join(without)}")
        return 1
    if "--check" in sys.argv[1:]:
        try:
            with open(OUT, encoding="utf-8") as handle:
                same = handle.read() == text
        except FileNotFoundError:
            same = False
        name = os.path.basename(OUT)
        print(f"{name} is up to date" if same else f"{name} is not up to date: run scripts/gen-licenses.py{' --page' * PAGE}")
        return 0 if same else 1
    with open(OUT, "w", encoding="utf-8") as handle:
        handle.write(text)
    print(f"wrote {os.path.basename(OUT)}: {count} libraries, {len(text)} characters")
    return 0


if __name__ == "__main__":
    sys.exit(main())
