#!/usr/bin/env python3
"""Every file the page fetches at runtime is served, fetched over HTTP rather than trusted.

Found on a sibling page, 2027-01-01: GitHub Pages runs Jekyll, and Jekyll excludes every path with a
segment starting with an underscore. That page fetched `data/index/_techniques.json` - committed,
present, hashed in the build record, and 404 on the served site. Every check on the tree passed. The
build record proves the file exists in the repository; the reader check proves the page renders;
neither can prove the server hands the file over.

So this asks the server. The paths come from app.js, which is where the page's own fetches are
written, so a new data file is covered the moment it is fetched.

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
# the page's own fetch targets, plus what the document loads directly
FETCH = re.compile(r'loadJson\("([^"]+)"\)|fetch\("([^"?]+)')
STATIC = ("index.html", "app.js", "style.css", "hero.js")


def runtime_paths() -> list:
    app = open(os.path.join(HERE, "app.js"), encoding="utf-8").read()
    found = []
    for match in FETCH.finditer(app):
        path = match.group(1) or match.group(2)
        if path and not path.startswith(("http", "data:")) and path not in found:
            found.append(path)
    for name in STATIC:
        if name not in found:
            found.append(name)
    return found


def main(argv=None) -> int:
    paths = runtime_paths()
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
