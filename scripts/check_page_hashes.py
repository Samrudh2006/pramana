#!/usr/bin/env python3
"""Every hash in the page's markup comes from the record, or it is a number nothing holds.

Three numbers on this page were found stale in one night: the stylesheet key, the footer version and
the hero's sha256. Each was a value the script overwrites at load, so it was invisible to anyone with
JavaScript and it was the first thing a reader saw without it. Each was found by grepping the page
after a release, which is a habit and not a gate.

This is the gate for the hash class. A hex string of twelve characters or more in `index.html` has to
appear somewhere in `results/*.json` or `build.json` - the files that hold what was measured and what
was built. A hash that appears nowhere in the record is a hash that describes nothing.

    python3 scripts/check_page_hashes.py
"""

from __future__ import annotations

import glob
import io
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# twelve is short enough to catch a truncated hash and long enough to leave CSS colours (#8a1c4b)
# and the seven-character build in an asset key alone
TOKEN = re.compile(r"\b[0-9a-f]{12,64}\b")
# a page may carry a hash that is deliberately not the record's: a worked example of what a hash
# looks like, or a figure quoted from a document outside this repository. Each one is listed here
# with its reason, so the list is the argument rather than a place to paste whatever fails.
ALLOWED = "docs/page-hashes.json"


def main() -> int:
    page = io.open(os.path.join(HERE, "index.html"), encoding="utf-8").read()
    tokens = sorted(set(TOKEN.findall(page)))
    held = set()
    for path in sorted(glob.glob(os.path.join(HERE, "results", "*.json"))) + [os.path.join(HERE, "build.json")]:
        held |= set(TOKEN.findall(io.open(path, encoding="utf-8").read()))
    allowed = {}
    allow_path = os.path.join(HERE, ALLOWED)
    if os.path.exists(allow_path):
        allowed = json.load(io.open(allow_path, encoding="utf-8")) or {}
    unknown = [t for t in tokens if t not in held and t not in allowed]
    if unknown:
        for token in unknown:
            print("  - %s is in the page and in no measured or built file" % token)
        print("a hash in the markup that the record does not hold is a hash that describes nothing: "
              "regenerate the page from the record, or list it in %s with the reason it is there" % ALLOWED)
        return 1
    if not tokens:
        # a page with no hash in its markup at all is a different world from a page whose hashes
        # agree, and printing success over it would be the strongest sentence over a gap
        print("the page carries no hash at all, so there is nothing to check - this is not a pass",
              file=sys.stderr)
        return 3
    print("%d hash(es) in the page, all of them in the record%s"
          % (len(tokens), (" or listed in %s" % ALLOWED) if allowed else ""))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
