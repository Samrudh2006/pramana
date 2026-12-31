#!/usr/bin/env python3
"""Every file the page reaches for is covered by the list the build stamp is chosen from.

`PUBLISHED` in scripts/published.py decides which commits the site's build may be named after. It is a hand-kept list,
and a hand-kept list drifts from the page it describes: on 2026-12-31 `index.html` itself was missing from it, so a
copy-only commit left the page naming the build before it, and the stamp check called that current.

This gate does not try to derive the list. It keeps the list honest against the artefact: every local file `index.html`
references - and every file its scripts fetch - has to be covered by a `PUBLISHED` entry, either the file itself or a
directory that holds it. A new asset that nobody added to the list fails here instead of going stale in the stamp.

It also reports a reference to a file that does not exist, because a page linking to a missing file is a broken page
whatever the stamp says.

    python3 scripts/check_published_covers_page.py     # exit 0 when every reference is covered
                                                       # 1 when one is not, or points at nothing
                                                       # 3 when no reference could be found
"""

from __future__ import annotations

import os
import re
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(HERE, "scripts"))
from published import PUBLISHED  # noqa: E402  the one list of published paths

ATTR = re.compile(r'(?:src|href)="([^"]+)"')
SCRIPT_PATH = re.compile(r'"((?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+\.(?:py|js|css|json|md|png|svg|txt))"')


def local_references() -> list:
    """Local files the page and its scripts name, as (where, path)."""
    found = []
    with open(os.path.join(HERE, "index.html"), encoding="utf-8") as handle:
        page = handle.read()
    for value in ATTR.findall(page):
        if value.startswith(("http://", "https://", "#", "mailto:", "data:")):
            continue
        path = value.split("?")[0].lstrip("/")
        # a link to a directory (`/pramana/`) is the site root, not a file to cover
        if path and not path.endswith("/"):
            found.append(("index.html", path))
    for name in ("app.js", "hero.js"):
        full = os.path.join(HERE, name)
        if not os.path.exists(full):
            continue
        with open(full, encoding="utf-8") as handle:
            script = handle.read()
        for value in SCRIPT_PATH.findall(script):
            if value.startswith("/") or value.startswith("http"):
                continue
            # a script names things that are not files of this repository: the CDN's pyodide.js, and
            # fragments of template strings like "-report.json". Only a path that exists here, or
            # that sits under a published directory, is a file the page fetches from this branch.
            under_published = any(value.startswith(entry.rstrip("/") + "/")
                                  for entry in PUBLISHED if "." not in entry)
            if under_published or os.path.exists(os.path.join(HERE, value)):
                found.append((name, value))
    return found


def covered(path: str) -> bool:
    """Whether a PUBLISHED entry names this file, directly or as the directory that holds it."""
    for entry in PUBLISHED:
        entry = entry.rstrip("/")
        if path == entry or path.startswith(entry + "/"):
            return True
    return False


def main() -> int:
    references = local_references()
    if not references:
        print("no local reference was found in index.html or its scripts, so nothing here was checked",
              file=sys.stderr)
        return 3
    # the page itself is the first thing a reader fetches, and it is the file whose absence from
    # PUBLISHED caused this gate to exist: it references nothing, so nothing above would name it
    references.append(("the served page", "index.html"))
    missing, uncovered = [], []
    seen = set()
    for where, path in references:
        if path in seen:
            continue
        seen.add(path)
        if not os.path.exists(os.path.join(HERE, path)):
            missing.append((where, path))
        if not covered(path):
            uncovered.append((where, path))
    if missing or uncovered:
        for where, path in missing:
            print("%s references %s, which does not exist" % (where, path), file=sys.stderr)
        for where, path in uncovered:
            print("%s references %s, which no PUBLISHED entry covers: add it to scripts/published.py "
                  "or the build stamp cannot name a commit that changed it" % (where, path), file=sys.stderr)
        return 1
    print("%d local reference(s) from the page: each one exists and is covered by PUBLISHED" % len(seen))
    return 0


if __name__ == "__main__":
    sys.exit(main())
