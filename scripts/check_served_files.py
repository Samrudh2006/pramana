#!/usr/bin/env python3
"""Every file the page fetches at runtime is served, fetched over HTTP rather than trusted.

Found on a sibling page, 2027-01-01: GitHub Pages runs Jekyll, and Jekyll excludes every path with a
segment starting with an underscore. That page fetched `data/index/_techniques.json` - committed,
present, hashed in the build record, and 404 on the served site. Every check on the tree passed. The
build record proves the file exists in the repository; the reader check proves the page renders;
neither can prove the server hands the file over.

So this asks the server. The paths come from app.js, which is where the page's own fetches are
written, so a new data file is covered the moment it is fetched.

It reads five sources, and it prints every one of them with its count on the first line. Found in
ioctrace on 2027-01-01: the page named two case files in `data-case` attributes and fetched them
from a click handler, and neither was read here - both answered 200, so nothing was broken, but a
404 on either would have been a green run. A source this guard does not read is not a pass; it is
silence. Printing the counts makes a source that goes to zero visible, so a sixth source added
later shows up as a missing line rather than as quiet agreement.

`EXTRA_PATHS` is the escape hatch, and it is empty on purpose. A path whose name is computed at
runtime - built from a variable, a query or a config - cannot be read out of the source, and this
is where it goes, with the reason. Everything a reader can click to is reachable by the guard, so
none of it belongs here.

    0  every runtime file answered 200
    1  one did not, and the check names it with the status
    3  the network could not be reached, so nothing was decided
"""

from __future__ import annotations

import os
import re
import sys
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASE = "https://samrudh2006.github.io/pramana/"
# The page's own fetch targets, plus what the document loads directly.
FETCH = re.compile(r'fetch\("([^"?]+)')
HELPER = re.compile(r'loadJson\("([^"]+)"\)')
PATH_LITERAL = re.compile(r'path:\s*"([^"]+)"')
# A path named in a data- attribute and fetched from a handler. ioctrace's console did exactly this
# and this guard could not see it.
DATA_ATTR = re.compile(r'data-[a-z0-9-]+="([^"]+\.(?:json|csv|txt|log|png|jpe?g|svg|js|css))"')
STATIC = ("index.html", "app.js", "style.css", "hero.js")
# A path whose name is computed at runtime. Empty, and it says why.
EXTRA_PATHS = ()


def _usable(path: str) -> bool:
    return bool(path) and not path.startswith(("http", "data:", "#", "mailto:"))


def runtime_paths() -> tuple:
    """(paths, counts) - every runtime file this page fetches, and where each one was read from."""
    app = open(os.path.join(HERE, "app.js"), encoding="utf-8").read()
    pages = []
    for name in sorted(os.listdir(HERE)):
        if name.endswith(".html"):
            pages.append(open(os.path.join(HERE, name), encoding="utf-8").read())
    document = "\n".join(pages)
    sources = [
        ("fetch calls", [m.group(1) for m in FETCH.finditer(app)]),
        ("helper calls", [m.group(1) for m in HELPER.finditer(app)]),
        ("`path:` literals", [m.group(1) for m in PATH_LITERAL.finditer(app)]),
        ("data- attributes", [m.group(1) for m in DATA_ATTR.finditer(document)]),
        ("EXTRA_PATHS", list(EXTRA_PATHS)),
    ]
    found, counts = [], []
    for label, paths in sources:
        usable = [path for path in paths if _usable(path)]
        counts.append((label, len(usable)))
        for path in usable:
            if path not in found:
                found.append(path)
    for name in STATIC:
        if name not in found:
            found.append(name)
    counts.append(("document loads", len(STATIC)))
    return found, counts


def main(argv=None) -> int:
    paths, counts = runtime_paths()
    print("served files: %d runtime path(s) - %s"
          % (len(paths), ", ".join("%d from %s" % (count, label) for label, count in counts)))
    if not paths:
        print("NOTHING TO CHECK: app.js names no runtime file")
        return 3
    missing, undecided = [], []
    for path in paths:
        url = BASE + path
        try:
            with urllib.request.urlopen(url, timeout=20) as response:
                status = response.status
        except urllib.error.HTTPError as exc:
            status = exc.code
        except (urllib.error.URLError, OSError) as exc:
            undecided.append("%s: %s" % (path, exc))
            continue
        print("%-30s %s" % (path, status))
        if status != 200:
            missing.append("%s answered %s" % (path, status))
    if undecided and not missing:
        print("cannot decide: %s" % "; ".join(undecided), file=sys.stderr)
        return 3
    if missing:
        print("REFUSED: " + "; ".join(missing), file=sys.stderr)
        return 1
    print("every runtime file is served")
    return 0


if __name__ == "__main__":
    sys.exit(main())
