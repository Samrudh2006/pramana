#!/usr/bin/env python3
"""The checks to run before a commit.

Three things go wrong in this repository in the same way: a generated number goes
stale, a picture keeps a count the tool no longer has, and a file git will not
stage slips out of a commit because a same-size edit is invisible to its stat
cache. Each has its own guard; this runs them in the order that costs least to
fix.

    python3 scripts/precommit.py            # before `git commit`

The staging guard always runs. A pre-commit hook is not guaranteed to fire in
this environment - the sandbox passes core.hooksPath=/dev/null on the git command
line, which beats the repository's own setting - so the guard is run by hand and
the hook in .githooks/ is a convenience, not the evidence.

`check_staged` needs the list of files the commit intends to change, and in a
working tree that is "every file that differs from HEAD", so that is what it is
given here.
"""

from __future__ import annotations

import os
import subprocess
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def run(label: str, args: list[str]) -> int:
    print("== %s" % label)
    result = subprocess.run([sys.executable] + args, cwd=HERE)
    if result.returncode != 0:
        print("-- %s failed (exit %d)" % (label, result.returncode), file=sys.stderr)
    return result.returncode


def staged_snapshot() -> str:
    """A commit object for the index as it stands, so a guard can read the README
    that is about to be committed rather than the one in HEAD."""
    tree = subprocess.run(["git", "-C", HERE, "write-tree"], capture_output=True, text=True, check=True).stdout.strip()
    parent = subprocess.run(["git", "-C", HERE, "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    made = subprocess.run(["git", "-C", HERE, "commit-tree", tree, "-p", parent, "-m", "precommit snapshot"],
                          capture_output=True, text=True, check=True).stdout.strip()
    return made


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    failures = 0
    failures += run("staging", ["scripts/check_staged.py", "--intends-all"]) != 0
    failures += run("generated numbers", ["scripts/render_figures.py", "--check"]) != 0
    # the index, not HEAD: a README row that changes in this commit has to be the
    # one checked, or the guard passes by reading yesterday's file
    failures += run("README figures against their sources",
                    ["scripts/check_readme_row_numbers.py", "--repo", ".", "--ref", staged_snapshot()]) != 0
    failures += run("drawn numbers against the claims file",
                    ["scripts/check_svg_claims.py", "--repo", "."]) != 0
    if failures:
        print("%d check(s) failed" % failures, file=sys.stderr)
        return 1
    print("every check ran and passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
