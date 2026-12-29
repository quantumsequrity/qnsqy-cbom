#!/usr/bin/env python3
"""Write the index.html of the page: every file that the page runs or reads gets an
address that ends with a part of its hash, and the hash itself beside it.

A browser keeps files for a while. With an address that changes with the
content it does not take an old file for a new page, and with the hash it
refuses a file of another version, wherever that came from.

Usage: web/mark.py [folder of the page]   (web/build.sh does it)
"""

import base64
import hashlib
import json
import os
import re
import sys
from pathlib import Path

WEB = Path(__file__).resolve().parent


def marked(site: Path, name: str) -> tuple[str, str]:
    """The address of a file of the page, and what the browser compares it with."""
    digest = hashlib.sha256((site / name).read_bytes()).digest()
    return f"{name}?{digest.hex()[:12]}", f"sha256-{base64.b64encode(digest).decode()}"


def page(site: Path) -> str:
    """The page, with the marks of the files that are in the folder now."""
    text = (WEB / "index.html").read_text(encoding="utf-8")
    for attribute, name in (("href", "style.css"), ("src", "page.js")):
        address, integrity = marked(site, name)
        there = f'{attribute}="{name}"'
        if text.count(there) != 1:
            raise SystemExit(f"index.html has to name {name} once")
        text = text.replace(there, f'{attribute}="{address}" integrity="{integrity}"')
    # The files that page.js asks for: a list of names becomes a table.
    form = re.compile(r'(<script type="application/json" id="parts">)(.*?)(</script>)', re.S)
    found = form.search(text)
    if not found:
        raise SystemExit("index.html has no list of files")
    table = {name: marked(site, name) for name in json.loads(found[2])}
    return form.sub(lambda part: part[1] + json.dumps(table) + part[3], text)


def main() -> None:
    site = Path(sys.argv[1]) if len(sys.argv) > 1 else WEB / "site"
    made = site / ".index.html.new"
    made.write_text(page(site), encoding="utf-8")
    os.replace(made, site / "index.html")


if __name__ == "__main__":
    main()
