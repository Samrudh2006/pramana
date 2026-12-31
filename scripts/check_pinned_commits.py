#!/usr/bin/env python3
"""Every commit sha a tracked file pins still exists in this repository.

A history rewrite erases commits, and anything that pinned one starts lying: a figure file naming
the commit it was measured at, a page naming the build it came from, a test naming an object it
expects. Downstream, every clone reports those figures unverifiable and the red looks like a defect
in the pages when it is a defect in the rewrite.

So the shas are enumerated and asked for:

    python3 scripts/check_pinned_commits.py

A forty-character hex string is a commit or object id; a sha256 of evidence is sixty-four and is not
looked at. A pin that is deliberately not an object of this repository is listed in
`docs/pinned-commits.json` with the reason, so the list is the argument rather than a place to paste
whatever fails.
"""

from __future__ import annotations

import io
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOKEN = re.compile(r"\b[0-9a-f]{40}\b")
SKIP_DIRS = {".git", "__pycache__", "node_modules"}
TEXT = (".md", ".json", ".py", ".html", ".yml", ".yaml", ".txt", ".js", ".css")
ALLOWED = os.path.join("docs", "pinned-commits.json")


def tracked_files() -> list:
    out = subprocess.run(["git", "-C", HERE, "ls-files"], capture_output=True, text=True)
    if out.returncode != 0:
        return []
    return [p for p in out.stdout.splitlines() if p.endswith(TEXT)]


def main() -> int:
    allowed = {}
    path = os.path.join(HERE, ALLOWED)
    if os.path.exists(path):
        with io.open(path, encoding="utf-8") as fh:
            allowed = json.load(fh) or {}
    problems = []
    seen = 0
    for name in tracked_files():
        if any(part in SKIP_DIRS for part in name.split(os.sep)):
            continue
        with io.open(os.path.join(HERE, name), encoding="utf-8", errors="replace") as fh:
            for sha in sorted(set(TOKEN.findall(fh.read()))):
                seen += 1
                if sha in allowed:
                    continue
                exists = subprocess.run(["git", "-C", HERE, "cat-file", "-e", sha],
                                        capture_output=True, text=True)
                if exists.returncode != 0:
                    problems.append("%s pins %s, which is not an object in this repository"
                                    % (name, sha))
    if problems:
        for problem in problems:
            print("  - %s" % problem)
        print("a pinned commit that does not exist is a claim nothing can check: restore the commit, "
              "move the pin to the rewritten one, or list it in %s with the reason" % ALLOWED)
        return 1
    if not seen:
        # A sweep that examined nothing is not coverage: a guard whose pattern matches nothing looks
        # exactly like a guard whose pattern is wrong. Zero is "cannot decide", not a pass.
        print("examined no pinned commits at all - this is not a pass", file=sys.stderr)
        return 3
    print("%d pinned commit sha(s), every one an object in this repository" % seen)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
