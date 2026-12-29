#!/usr/bin/env python3
"""Let every link of the packed documents lead somewhere.

The archive of a release holds the documents that a user needs, not the whole
project. A link to a file that is not in the archive becomes the address of
that file in the project on GitHub, at the version of this release.

  scripts/archive-links.py <unpacked archive> <sources> <project> <version>

for example: scripts/archive-links.py tree . https://github.com/owner/name v1.0.0
A link to something that the sources do not have either stops this script.

Needs Python 3 and nothing else.
"""

import pathlib
import re
import sys

LINK = re.compile(r'(\]\(|\b(?:src|srcset|href)=")([^)"\s]+)')
FENCE = re.compile(r"^\s*(```|~~~)")
PICTURES = {".svg", ".png", ".jpg", ".gif"}


def main() -> None:
    if len(sys.argv) != 5:
        sys.exit(__doc__)
    tree, sources = (pathlib.Path(name).resolve() for name in sys.argv[1:3])
    project, version = sys.argv[3:]
    changed = 0
    for document in sorted(tree.rglob("*.md")):
        folder = document.parent.relative_to(tree)

        def address(link: re.Match) -> str:
            nonlocal changed
            before, target = link.groups()
            if target.startswith("#") or re.match(r"[a-z]+:", target):
                return link[0]
            path, mark, part = target.partition("#")
            place = (sources / folder / path).resolve()
            name = place.relative_to(sources).as_posix()
            if (tree / name).exists():
                return link[0]
            if not place.exists():
                sys.exit(f"{document.name}: {target} is not there")
            kind = "tree" if place.is_dir() else "raw" if place.suffix in PICTURES else "blob"
            changed += 1
            return f"{before}{project}/{kind}/{version}/{name}{mark}{part}"

        lines, in_code = [], False
        for line in document.read_text(encoding="utf-8").splitlines(keepends=True):
            if FENCE.match(line):
                in_code = not in_code
            lines.append(line if in_code else LINK.sub(address, line))
        document.write_text("".join(lines), encoding="utf-8")
    print(f"{changed} links to files that are not packed lead to {project}")


main()
