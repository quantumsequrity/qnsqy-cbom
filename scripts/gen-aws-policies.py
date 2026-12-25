#!/usr/bin/env python3
"""gen-aws-policies.py: write src/readers/services/aws_table.rs.

It reads four pages of the documentation of AWS that were saved to a folder,
and writes for each security policy the versions, the cipher suites and the
key exchange groups that the page gives. It never goes to the network.

Save the pages first, each under the name before it:

  alb.html  https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html
  nlb.html  https://docs.aws.amazon.com/elasticloadbalancing/latest/network/describe-ssl-policies.html
  clb.html  https://docs.aws.amazon.com/elasticloadbalancing/latest/classic/elb-security-policy-table.html
  cf.html   https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/secure-connections-supported-viewer-protocols-ciphers.html

Usage: python3 -I scripts/gen-aws-policies.py <folder> <day the pages were saved> > src/readers/services/aws_table.rs

Where the pages of two load balancers give a policy a different content, the
script stops: such a policy needs a table of its own.
"""

import collections
import re
import sys
from html.parser import HTMLParser
from pathlib import Path

VERSIONS = ("TLSv1.3", "TLSv1.2", "TLSv1.1", "TLSv1", "SSLv3")


class Tables(HTMLParser):
    """The tables of a page, as rows of plain texts. The text of a picture
    (the mark for Yes or No) counts as text."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tables, self.open, self.row, self.cell = [], [], None, None

    def handle_starttag(self, tag, attrs):
        if tag == "table":
            self.open.append([])
        elif tag == "tr" and self.open:
            self.row = []
        elif tag in ("td", "th") and self.row is not None:
            self.cell = []
        elif self.cell is not None:
            self.cell.append(" ")
            if tag == "img":
                self.cell.append(dict(attrs).get("alt") or "")

    def handle_endtag(self, tag):
        if tag == "table" and self.open:
            self.tables.append(self.open.pop())
        elif tag == "tr" and self.open and self.row is not None:
            self.open[-1].append(self.row)
            self.row = None
        elif tag in ("td", "th") and self.cell is not None:
            self.row.append(re.sub(r"\s+", " ", "".join(self.cell)).strip())
            self.cell = None
        elif self.cell is not None:
            self.cell.append(" ")

    def handle_data(self, data):
        if self.cell is not None:
            self.cell.append(data)


def tables(path):
    parser = Tables()
    parser.feed(path.read_text(encoding="utf-8"))
    return [table for table in parser.tables if len(table) > 1]


def balancer(path):
    """name -> {"versions", "suites", "groups"} of one kind of load balancer."""
    out = collections.defaultdict(dict)
    for table in tables(path):
        head = table[0]
        for row in table[1:]:
            for name in row[0].split():
                if head[0] == "Security policies" and head[1].startswith("TLS 1"):
                    given = [h for h, cell in zip(head[1:], row[1:]) if cell.startswith("Yes")]
                    out[name]["versions"] = tuple(v.replace("TLS ", "TLSv") for v in given)
                elif head == ["Security policy", "Ciphers"]:
                    out[name]["suites"] = tuple(row[1].split())
                elif head == ["Security policy", "Key exchange groups"]:
                    out[name]["groups"] = tuple(row[1].split())
    return out


def one(name, pages):
    """The content on which the pages agree."""
    found = [page[name] for page in pages if name in page]
    out = []
    for part in ("versions", "suites", "groups"):
        given = {content[part] for content in found if part in content}
        if len(given) > 1 or (part != "groups" and not given):
            sys.exit(f"{name}: the pages do not agree on its {part}, or do not give them")
        out.append(given.pop() if given else ())
    return name, *out


def exchanges(path):
    """The key exchange groups of CloudFront: those of TLS 1.3 alone, and
    those of every version. The page gives them below its tables, for all
    policies at once."""
    text = re.sub(r"<[^>]+>", " ", path.read_text(encoding="utf-8"))
    said = re.search(
        r"For classical key exchanges using elliptic curves, CloudFront supports the\s+following:"
        r"\s*((?:\w+\s+)+?)For quantum-safe key exchanges, CloudFront supports the\s+following:"
        r"\s*((?:\w+\s+)+?)Note\s+Quantum-safe key exchanges are only supported with TLS 1\.3\.",
        text)
    if not said:
        sys.exit("the page of CloudFront gives its key exchange groups in another form")
    return tuple(said[2].split()), tuple(said[1].split())


def cloudfront(path):
    only_13, every = exchanges(path)
    table = next(t for t in tables(path) if t[1][1:2] == ["SSLv3"])
    for column, name in enumerate(table[1][1:], start=1):
        have = [row[0] for row in table[2:] if len(row) > column and row[column] == "♦"]
        versions = tuple(v for v in have if v in VERSIONS)
        groups = (only_13 if "TLSv1.3" in versions else ()) + every
        yield name, versions, tuple(s for s in have if s not in VERSIONS), groups


def main():
    folder, day = Path(sys.argv[1]), sys.argv[2]
    alb, nlb, clb = (balancer(folder / f"{kind}.html") for kind in ("alb", "nlb", "clb"))
    lists = [
        ("LISTENER", "Listeners of Application and Network Load Balancers.",
         [one(name, (alb, nlb)) for name in sorted({*alb, *nlb})]),
        ("CLASSIC", "Classic Load Balancers.", [one(name, (clb,)) for name in sorted(clb)]),
        ("CLOUDFRONT", "Distributions of CloudFront.", list(cloudfront(folder / "cf.html"))),
    ]
    print("//! The security policies of AWS, as its documentation gave them on")
    print(f"//! {day}. Written by `scripts/gen-aws-policies.py`, which names the pages.")
    print("\nuse super::aws::Policy;\n")
    names = {}
    for _, _, rows in lists:
        for _, _, suites, groups in rows:
            for kind, value in (("SUITES", suites), ("GROUPS", groups)):
                if value and (kind, value) not in names:
                    number = sum(1 for known, _ in names if known == kind) + 1
                    names[kind, value] = f"{kind}_{number}"
    for (_, value), name in names.items():
        print("#[rustfmt::skip]")
        print(f'const {name}: &str = "{":".join(value)}";')
    for tag, about, rows in lists:
        print(f"\n/// {about}\n#[rustfmt::skip]\npub(super) static {tag}: &[Policy] = &[")
        for name, versions, suites, groups in rows:
            held = names[("GROUPS", groups)] if groups else '""'
            print(f'    Policy {{ name: "{name}", versions: "{", ".join(versions)}", '
                  f'suites: {names["SUITES", suites]}, groups: {held} }},')
        print("];")


if __name__ == "__main__":
    main()
