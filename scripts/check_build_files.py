#!/usr/bin/env python3
"""The files map in build.json describes the tree it is committed in.

`stamp_build.py --check` asks a different question: does the page name the newest published commit.
That check has to run before the record commit exists, so it cannot live in CI - the record commit is
itself a published commit, and the check reads it as stale the moment it lands. What CI can ask is the
question the map exists for: does every file the record names still hash to what the record says, and
does the record name every file that is published.

    0  the map and the tree agree
    1  a file changed, went missing, or was never recorded
    3  there is no record to read, which is not a pass
"""

from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import stamp_build  # noqa: E402  the one place the map is built
from published import PUBLISHED  # noqa: E402  the one list of published paths

ROOT = stamp_build.HERE
BUILD = stamp_build.BUILD


def main() -> int:
    try:
        with open(BUILD, encoding="utf-8") as handle:
            recorded = json.load(handle).get("files")
    except (OSError, ValueError) as exc:
        print("CANNOT DECIDE: build.json cannot be read: %s" % exc, file=sys.stderr)
        return 3
    if not isinstance(recorded, dict) or not recorded:
        print("FAIL build.json carries no files map, so it proves nothing about the site",
              file=sys.stderr)
        return 1
    now = stamp_build.files_map(ROOT)
    problems = []
    for path in sorted(set(now) - set(recorded)):
        problems.append("%s is published but the record does not name it" % path)
    for path in sorted(set(recorded) - set(now)):
        problems.append("the record names %s, which is not published here" % path)
    for path in sorted(set(now) & set(recorded)):
        if now[path] != recorded[path]:
            problems.append("%s is not the byte the record names" % path)
    for line in problems:
        print("FAIL " + line, file=sys.stderr)
    if problems:
        return 1
    print("ok   %d published file(s) match the record, over %d published path(s)"
          % (len(recorded), len(PUBLISHED)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
