#!/usr/bin/env python3
"""Write the packages for Debian and for Red Hat from an unpacked archive.

  scripts/gen-packages.py <folder of the archive> <target> <time> <output folder> [address]

The folder is what scripts/build-release.sh puts into the archive for one of
the Linux targets, so that archive and packages hold the same files. The time
is in seconds since 1970 and stands for every file, and the same input gives
the same bytes. The address is that of the project; without one the packages
name none.

A package holds one program, its manual page, the completions of the shells
and the documents. It has no script, needs no other package, and makes no
service and no user.

Both formats are written here from their descriptions, deb(5) and the page
"RPM v4 package format" of rpm.org, so that no tool of a distribution is
needed. Needs Python 3 and nothing else.
"""

import gzip
import hashlib
import io
import pathlib
import re
import struct
import sys
import tarfile

NAME = "qnsqy-cbom"
MAKER = "Quantum Sequrity, Inc."
CONTACT = f"{MAKER} <security@quantumsequrity.com>"
SUMMARY = "Finds the cryptography in files and lists it (CBOM)"
ABOUT = [
    "Finds keys, certificates, keystores, encrypted data, protocol settings and "
    "the calls of cryptographic functions in files, folders, disk and container "
    "images, and writes a Cryptography Bill of Materials (CBOM) in CycloneDX.",
    "It works offline, opens no network connection and changes nothing in the files "
    "it reads. It is built so that key material stays out of its outputs.",
]
# Target: the name of the processor for Debian and for Red Hat, and its number
# in the first part of an RPM.
PROCESSORS = {
    "x86_64-unknown-linux-musl": ("amd64", "x86_64", 1),
    "i686-unknown-linux-musl": ("i386", "i686", 1),
    "aarch64-unknown-linux-musl": ("arm64", "aarch64", 19),
}
LICENCES = ["LICENSE", "NOTICE", "THIRD-PARTY-LICENSES.txt", "COPYRIGHT-library.html"]
# Files of the archive that a package does not need: the program and the
# manual page have a place of their own, and an image is built from an archive.
ELSEWHERE = {NAME, f"{NAME}.1", "Containerfile"}


def stop(text):
    sys.exit(f"gen-packages.py: {text}")


def pressed(data):
    out = io.BytesIO()
    with gzip.GzipFile(fileobj=out, mode="wb", compresslevel=9, mtime=0) as file:
        file.write(data)
    return out.getvalue()


def installed(tree, red_hat):
    """Where each file goes: a path from the root, its content and whether it can be run."""
    documents = f"/usr/share/doc/{NAME}"
    licences = f"/usr/share/licenses/{NAME}" if red_hat else documents
    zsh = "site-functions" if red_hat else "vendor-completions"
    places = {
        f"/usr/bin/{NAME}": (tree / NAME).read_bytes(),
        f"/usr/share/man/man1/{NAME}.1.gz": pressed((tree / f"{NAME}.1").read_bytes()),
        f"/usr/share/bash-completion/completions/{NAME}": (
            tree / f"completions/{NAME}.bash"
        ).read_bytes(),
        f"/usr/share/zsh/{zsh}/_{NAME}": (tree / f"completions/_{NAME}").read_bytes(),
        f"/usr/share/fish/vendor_completions.d/{NAME}.fish": (
            tree / f"completions/{NAME}.fish"
        ).read_bytes(),
    }
    for path in sorted(tree.rglob("*")):
        name = path.relative_to(tree).as_posix()
        if path.is_symlink() or not (path.is_dir() or path.is_file()):
            stop(f"{name} is neither a file nor a folder")
        if path.is_dir() or name in ELSEWHERE or name.startswith("completions/"):
            continue
        folder = licences if name in LICENCES else documents
        places[f"{folder}/{name}"] = path.read_bytes()
    for name in LICENCES:
        if not (tree / name).is_file():
            stop(f"{name} is missing in {tree}")
    if not red_hat:
        places[f"{documents}/copyright"] = "\n".join(
            [
                "Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/",
                f"Upstream-Name: {NAME}",
                "",
                "Files: *",
                f"Copyright: 2026 {MAKER}",
                "License: Apache-2.0",
                " The text of the licence is in LICENSE in this folder, and on Debian systems in",
                " /usr/share/common-licenses/Apache-2.0. The program holds libraries of others:",
                " their names, authors and licences are in THIRD-PARTY-LICENSES.txt, NOTICE and",
                " COPYRIGHT-library.html in this folder.",
                "",
            ]
        ).encode()
    return places


def own_folders(places):
    """The folders that belong to the package alone."""
    found = set()
    for path in places:
        for folder in pathlib.PurePosixPath(path).parents:
            if NAME in folder.parts:
                found.add(str(folder))
    return found


# ---- Debian


def tar(entries, time):
    """A tar archive of (name, content or None for a folder, mode)."""
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.GNU_FORMAT) as archive:
        for name, content, mode in entries:
            info = tarfile.TarInfo(name)
            info.mtime, info.mode = time, mode
            info.uname = info.gname = "root"
            if content is None:
                info.type = tarfile.DIRTYPE
                archive.addfile(info)
            else:
                info.size = len(content)
                archive.addfile(info, io.BytesIO(content))
    return pressed(out.getvalue())


def debian(places, version, processor, time, address):
    folders = {"/"}
    for path in places:
        folders.update(str(folder) for folder in pathlib.PurePosixPath(path).parents)
    data = [(f".{path}".rstrip("/") + "/", None, 0o755) for path in folders]
    data += [
        (f".{path}", content, 0o755 if path.startswith("/usr/bin/") else 0o644)
        for path, content in places.items()
    ]
    data.sort(key=lambda entry: entry[0])
    # The size on disk in units of 1024 bytes, each file rounded up.
    size = sum((len(content) + 1023) // 1024 for content in places.values()) + len(folders)
    control = [
        f"Package: {NAME}",
        f"Version: {version}",
        "Section: utils",
        "Priority: optional",
        f"Architecture: {processor}",
        f"Installed-Size: {size}",
        f"Maintainer: {CONTACT}",
    ]
    if address:
        control.append(f"Homepage: {address}")
    control.append(f"Description: {SUMMARY}")
    for index, part in enumerate(ABOUT):
        if index:
            control.append(" .")
        control += [f" {line}" for line in wrapped(part)]
    sums = "".join(
        f"{hashlib.md5(content, usedforsecurity=False).hexdigest()}  {path[1:]}\n"
        for path, content in sorted(places.items())
    )
    head = [
        ("./", None, 0o755),
        ("./control", ("\n".join(control) + "\n").encode(), 0o644),
        ("./md5sums", sums.encode(), 0o644),
    ]
    out = io.BytesIO()
    out.write(b"!<arch>\n")
    for name, content in [
        ("debian-binary", b"2.0\n"),
        ("control.tar.gz", tar(head, time)),
        ("data.tar.gz", tar(data, time)),
    ]:
        out.write(f"{name:<16}{time:<12}{0:<6}{0:<6}{'100644':<8}{len(content):<10}`\n".encode())
        out.write(content + (b"\n" if len(content) % 2 else b""))
    return out.getvalue()


def wrapped(text, width=78):
    lines = [""]
    for word in text.split():
        if len(lines[-1]) + len(word) + 1 > width:
            lines.append("")
        lines[-1] = f"{lines[-1]} {word}".strip()
    return lines


# ---- Red Hat

INT16, INT32, STRING, BINARY, STRINGS, TRANSLATED = 3, 4, 6, 7, 8, 9


def header(tags, region):
    """The part of an RPM that holds facts: an index and the values, closed by its region."""
    index, store = [], b""
    for tag, (kind, value) in sorted(tags.items()):
        if kind in (INT16, INT32):
            size = 2 if kind == INT16 else 4
            store += b"\0" * (-len(store) % size)
            value = value if isinstance(value, list) else [value]
            data = b"".join(number.to_bytes(size, "big") for number in value)
            count = len(value)
        elif kind == STRING:
            data, count = value.encode() + b"\0", 1
        elif kind in (STRINGS, TRANSLATED):
            data, count = b"".join(text.encode() + b"\0" for text in value), len(value)
        else:
            data, count = value, len(value)
        index.append(struct.pack(">IIiI", tag, kind, len(store), count))
        store += data
    index.insert(0, struct.pack(">IIiI", region, BINARY, len(store), 16))
    store += struct.pack(">IIiI", region, BINARY, -16 * len(index), 16)
    return (
        b"\x8e\xad\xe8\x01\0\0\0\0"
        + struct.pack(">II", len(index), len(store))
        + b"".join(index)
        + store
    )


def cpio(entries, time):
    out = b""
    for number, (path, content, mode) in enumerate(entries, 1):
        name = f".{path}".encode() + b"\0"
        size = len(content or b"")
        links = 2 if content is None else 1
        fields = [number, mode, 0, 0, links, time, size, 0, 0, 0, 0, len(name), 0]
        out += b"070701" + b"".join(b"%08x" % field for field in fields) + name
        out += b"\0" * (-len(out) % 4)
        out += content or b""
        out += b"\0" * (-len(out) % 4)
    last = b"TRAILER!!!\0"
    fields = [0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, len(last), 0]
    out += b"070701" + b"".join(b"%08x" % field for field in fields) + last
    return out + b"\0" * (-len(out) % 4)


def red_hat(places, version, processor, number, time, address):
    entries = [(path, None, 0o040755) for path in own_folders(places)]
    entries += [
        (path, content, 0o100755 if path.startswith("/usr/bin/") else 0o100644)
        for path, content in places.items()
    ]
    entries.sort(key=lambda entry: entry[0])
    folders = []
    for path, _, _ in entries:
        folder = str(pathlib.PurePosixPath(path).parent) + "/"
        if folder not in folders:
            folders.append(folder)
    of = [folders.index(str(pathlib.PurePosixPath(path).parent) + "/") for path, _, _ in entries]
    count = len(entries)

    def kind(path, content):
        if content is None:
            return 0
        if path.startswith("/usr/share/licenses/"):
            return 128
        return 2 if path.startswith(("/usr/share/doc/", "/usr/share/man/")) else 0

    plain = cpio(entries, time)
    payload = pressed(plain)
    release = f"{version}-1"
    # Features that a program has to know to open this package.
    needs = [
        ("rpmlib(CompressedFileNames)", "3.0.4-1"),
        ("rpmlib(FileDigests)", "4.6.0-1"),
        ("rpmlib(PayloadFilesHavePrefix)", "4.0-1"),
    ]
    tags = {
        100: (STRINGS, ["C"]),
        1000: (STRING, NAME),
        1001: (STRING, version),
        1002: (STRING, "1"),
        1004: (TRANSLATED, [SUMMARY]),
        1005: (TRANSLATED, ["\n\n".join("\n".join(wrapped(part)) for part in ABOUT)]),
        1006: (INT32, time),
        1007: (STRING, "localhost"),
        1009: (INT32, sum(len(content or b"") for _, content, _ in entries)),
        1011: (STRING, MAKER),
        1014: (STRING, "Apache-2.0"),
        1016: (TRANSLATED, ["Applications/System"]),
        1021: (STRING, "linux"),
        1022: (STRING, processor),
        1028: (INT32, [len(content or b"") for _, content, _ in entries]),
        1030: (INT16, [mode for _, _, mode in entries]),
        1033: (INT16, [0] * count),
        1034: (INT32, [time] * count),
        1035: (
            STRINGS,
            ["" if c is None else hashlib.sha256(c).hexdigest() for _, c, _ in entries],
        ),
        1036: (STRINGS, [""] * count),
        1037: (INT32, [kind(path, content) for path, content, _ in entries]),
        1039: (STRINGS, ["root"] * count),
        1040: (STRINGS, ["root"] * count),
        1044: (STRING, f"{NAME}-{release}.src.rpm"),
        1045: (INT32, [0xFFFFFFFF] * count),
        1047: (STRINGS, [NAME]),
        1048: (INT32, [0x0100000A] * len(needs)),
        1049: (STRINGS, [name for name, _ in needs]),
        1050: (STRINGS, [since for _, since in needs]),
        1095: (INT32, [1] * count),
        1096: (INT32, list(range(1, count + 1))),
        1097: (STRINGS, [""] * count),
        1112: (INT32, [8]),
        1113: (STRINGS, [release]),
        1116: (INT32, of),
        1117: (STRINGS, [pathlib.PurePosixPath(path).name for path, _, _ in entries]),
        1118: (STRINGS, folders),
        1124: (STRING, "cpio"),
        1125: (STRING, "gzip"),
        1126: (STRING, "9"),
        5011: (INT32, 8),
        5062: (STRING, "utf-8"),
        5092: (STRINGS, [hashlib.sha256(payload).hexdigest()]),
        5093: (INT32, 8),
        5097: (STRINGS, [hashlib.sha256(plain).hexdigest()]),
    }
    if address:
        tags[1020] = (STRING, address)
    main_part = header(tags, 63)
    sums = {
        269: (STRING, hashlib.sha1(main_part, usedforsecurity=False).hexdigest()),
        273: (STRING, hashlib.sha256(main_part).hexdigest()),
        1000: (INT32, len(main_part) + len(payload)),
        1004: (BINARY, hashlib.md5(main_part + payload, usedforsecurity=False).digest()),
        1007: (INT32, len(plain)),
    }
    sums = header(sums, 62)
    sums += b"\0" * (-len(sums) % 8)
    name = f"{NAME}-{release}".encode()[:65]
    lead = b"\xed\xab\xee\xdb\x03\0" + struct.pack(">HH66sHH16x", 0, number, name, 1, 5)
    return lead + sums + main_part + payload


def main():
    if len(sys.argv) not in (5, 6):
        stop("usage: gen-packages.py <folder of the archive> <target> <time> <output folder> [address]")
    tree, target, time, out = pathlib.Path(sys.argv[1]), sys.argv[2], sys.argv[3], pathlib.Path(sys.argv[4])
    address = sys.argv[5] if len(sys.argv) == 6 else ""
    if target not in PROCESSORS:
        stop(f"no package for {target}")
    if not re.fullmatch(r"\d{9,10}", time):
        stop("the time is a number of seconds since 1970")
    if address and not re.fullmatch(r"https://[a-z0-9.-]+/[A-Za-z0-9._/-]*", address):
        stop("the address is one with https")
    time = int(time)
    version = re.search(r'^version = "([0-9][0-9.]*)"$', cargo(), re.M)
    if not version:
        stop("the version in Cargo.toml has a form that this script does not write")
    version = version.group(1)
    debian_name, red_hat_name, number = PROCESSORS[target]
    out.mkdir(parents=True, exist_ok=True)
    made = {
        f"{NAME}_{version}_{debian_name}.deb": debian(
            installed(tree, False), version, debian_name, time, address
        ),
        f"{NAME}-{version}-1.{red_hat_name}.rpm": red_hat(
            installed(tree, True), version, red_hat_name, number, time, address
        ),
    }
    for name, data in made.items():
        (out / name).write_bytes(data)
        print(f"{name}: {len(data)} bytes")


def cargo():
    return (pathlib.Path(__file__).resolve().parent.parent / "Cargo.toml").read_text(encoding="utf-8")


if __name__ == "__main__":
    main()
