#!/usr/bin/env python3
"""Run the commands of the pages and compare what the pages say comes out,
and follow the links between the pages.

    check-pages.py <program>               compare, and stop with 1 on a difference
    check-pages.py <program> --update      write what comes out into the pages
    check-pages.py <program> docs/GUIDE.md only this page

A page is README.md or a page in docs/. Its commands run in one new copy of
docs/samples, from top to bottom, with the time set to TIME. The program is
called by its name, as a reader would call it.

How a page is written:

    ```sh                                  a command that is run here
    ```text                                what it prints, standard error too

    <!-- not run: why -->                  before a command that is not run here
    <!-- only with: words -->              before a command that is run only when the
                                           program says these words in `rules`
    <!-- before: command -->               before a command: run first, to make a file
                                           that the page takes for given
    <!-- exit: 3 -->                       before a command that ends with 3, not 0
    <!-- shows: A .. B | C .. D -->        before the text: only from the line that
                                           begins with A to the one that begins with
                                           B, and so on. [...] stands between them

In README.md, FEATURES.md, AI-AGENTS.md and COMPARISON.md only the commands
with a text below them are run: the others name folders of the reader's own
device.
"""

import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# The pages of which only the commands with a text below them are run.
SHOWN = ["README.md", "docs/FEATURES.md", "docs/AI-AGENTS.md", "docs/COMPARISON.md"]
PAGES = [*SHOWN, "docs/GUIDE.md", "docs/PIPELINES.md", "docs/OUTPUT.md", "docs/BENCHMARK.md", "docs/P-256.md"]
TIME = "1797940800"  # 2026-12-22 12:00:00 UTC
LEFT_OUT = "[...]"


def blocks(lines):
    """Every fenced block of a page: its language, its lines and the notes before it."""
    found, notes, at = [], {}, 0
    while at < len(lines):
        line = lines[at]
        note = re.fullmatch(r"<!-- (not run|only with|before|exit|shows): (.*) -->", line.strip())
        fence = re.fullmatch(r"```([a-z]*)", line)
        if note:
            notes[note[1]] = note[2]
        elif fence:
            end = next(i for i in range(at + 1, len(lines)) if lines[i] == "```")
            found.append({"kind": fence[1], "from": at + 1, "to": end, "notes": notes})
            notes, at = {}, end
        elif line.strip():
            # A note counts only for the block right behind it, but the words
            # between a command and its text do not divide them.
            if "shows" not in notes:
                notes = {}
        at += 1
    return found


def pick(lines, wanted):
    """The parts of an output that a page shows."""
    if not wanted:
        return lines
    out, at = [], 0
    for number, part in enumerate(wanted.split(" | ")):
        first, _, last = (piece.strip() for piece in part.partition(".."))
        starts = [i for i in range(at, len(lines)) if lines[i].strip().startswith(first)]
        if not starts:
            raise LookupError(f"no line begins with {first!r}")
        begin = starts[0]
        end = begin
        if ".." in part:
            ends = [i for i in range(begin + 1, len(lines))
                    if (lines[i].strip().startswith(last) if last else not lines[i].strip())]
            if ends:
                end = ends[0] if last else ends[0] - 1
            elif last:
                raise LookupError(f"no line behind {first!r} begins with {last!r}")
            else:
                end = len(lines) - 1
        if begin > at and (number or first):
            out.append(LEFT_OUT)
        out.extend(lines[begin:end + 1])
        at = end + 1
    if any(line.strip() for line in lines[at:]):
        out.append(LEFT_OUT)
    return out


def anchors(path):
    """The places in a page that a link can point at, as GitHub names them."""
    found, fenced = set(), False
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            fenced ^= line.startswith("```")
            title = None if fenced else re.match(r"#{1,6} (.*)", line)
            if title:
                words = re.sub(r"[^\w\- ]", "", re.sub(r"\[([^]]*)\]\([^)]*\)", r"\1", title[1].strip()).lower())
                name, number = words.replace(" ", "-"), 0
                while (name if number == 0 else f"{name}-{number}") in found:
                    number += 1
                found.add(name if number == 0 else f"{name}-{number}")
    return found


def broken_links():
    """Links in the pages to a file or a heading that is not there."""
    pages = [name for name in os.listdir(ROOT) if name.endswith(".md")]
    pages += [f"docs/{name}" for name in os.listdir(os.path.join(ROOT, "docs")) if name.endswith(".md")]
    wrong = []
    for page in sorted(pages):
        path = os.path.join(ROOT, page)
        with open(path, encoding="utf-8") as handle:
            text = re.sub(r"```.*?\n```|`[^`\n]*`", "", handle.read(), flags=re.S)
        for target in re.findall(r"\]\(([^)\s]+)\)", text):
            if re.match(r"[a-z]+:", target):
                continue
            name, _, heading = target.partition("#")
            goal = os.path.normpath(os.path.join(os.path.dirname(path), name)) if name else path
            if not os.path.exists(goal):
                wrong.append(f"{page}: {target} is not there")
            elif heading and heading not in anchors(goal):
                wrong.append(f"{page}: {target} has no such heading")
    return wrong


def main():
    arguments = sys.argv[1:]
    update = "--update" in arguments
    arguments = [a for a in arguments if a != "--update"]
    if not arguments:
        sys.exit(__doc__)
    program = os.path.abspath(arguments[0])
    if not os.access(program, os.X_OK):
        sys.exit(f"not a program: {program}")
    pages = arguments[1:] or [p for p in PAGES if os.path.exists(os.path.join(ROOT, p))]
    reads = subprocess.run([program, "rules"], stdout=subprocess.PIPE, text=True, check=True).stdout
    reads = re.sub(r"\s+", " ", reads)
    links = broken_links()
    for line in links:
        print(line)
    wrong, ran = len(links), 0
    left = []
    for page in pages:
        path = os.path.join(ROOT, page)
        with open(path, encoding="utf-8") as handle:
            lines = handle.read().split("\n")
        with tempfile.TemporaryDirectory(prefix="qnsqy-cbom-pages.") as work:
            place = os.path.join(work, "samples")
            shutil.copytree(os.path.join(ROOT, "docs", "samples"), place)
            os.mkdir(os.path.join(work, "bin"))
            os.symlink(program, os.path.join(work, "bin", "qnsqy-cbom"))
            for script in ("ci-install.sh", "ci-scan.sh"):
                if os.path.exists(os.path.join(ROOT, "scripts", script)):
                    os.symlink(os.path.join(ROOT, "scripts", script), os.path.join(work, "bin", script))
            env = {"PATH": f"{work}/bin:/usr/bin:/bin:/usr/sbin", "HOME": work, "LC_ALL": "C", "TZ": "UTC",
                   "SOURCE_DATE_EPOCH": TIME, "TMPDIR": work}
            all_blocks = blocks(lines)
            change = []
            for index, block in enumerate(all_blocks):
                if block["kind"] != "sh":
                    continue
                text = all_blocks[index + 1] if index + 1 < len(all_blocks) else None
                if text is not None and text["kind"] != "text":
                    text = None
                if page in SHOWN and text is None:
                    continue
                command = "\n".join(lines[block["from"]:block["to"]])
                if "not run" in block["notes"]:
                    left.append(f"{page}:{block['from'] + 1}: {block['notes']['not run']}")
                    continue
                if block["notes"].get("only with", "") not in reads:
                    left.append(f"{page}:{block['from'] + 1}: this program does not read {block['notes']['only with']}")
                    continue
                if "before" in block["notes"]:
                    subprocess.run(["bash", "-c", block["notes"]["before"]], cwd=place, env=env, check=True)
                done = subprocess.run(["bash", "-c", command], cwd=place, env=env, text=True, encoding="utf-8",
                                      stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120, check=False)
                ran += 1
                due = int(block["notes"].get("exit", "0"))
                if done.returncode != due:
                    wrong += 1
                    print(f"{page}:{block['from'] + 1}: ended with {done.returncode}, not with {due}\n{done.stdout}")
                    continue
                if text is None:
                    continue
                try:
                    comes = pick(done.stdout.rstrip("\n").split("\n"), text["notes"].get("shows"))
                except LookupError as error:
                    wrong += 1
                    print(f"{page}:{text['from']}: {error}, in what the command prints:\n{done.stdout}")
                    continue
                says = lines[text["from"]:text["to"]]
                if says == comes:
                    continue
                if update:
                    change.append((text["from"], text["to"], comes))
                    continue
                wrong += 1
                print(f"{page}:{text['from'] + 1}: the page and the program differ")
                for line in says:
                    if line not in comes:
                        print(f"  page:    {line}")
                for line in comes:
                    if line not in says:
                        print(f"  program: {line}")
            if change:
                for begin, end, comes in reversed(change):
                    lines[begin:end] = comes
                with open(path, "w", encoding="utf-8") as handle:
                    handle.write("\n".join(lines))
                print(f"{page}: {len(change)} texts written again")
    for line in left:
        print(f"not run  {line}")
    print(f"{ran} commands run, {len(left)} not run here, {wrong} wrong")
    sys.exit(1 if wrong else 0)


if __name__ == "__main__":
    main()
