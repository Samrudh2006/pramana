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
import shutil
import subprocess
import sys
import tempfile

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


def svg_claims_on_the_index() -> int:
    """Run the drawn-number guard against the index, not HEAD.

    check_svg_claims.py reads HEAD by design, so before a commit it would compare
    the picture in the last commit. A throwaway worktree at a commit object built
    from the index gives it the tree that is about to be committed.
    """
    snapshot = staged_snapshot()
    worktree = tempfile.mkdtemp(prefix="pramana-precommit-")
    add = subprocess.run(["git", "-C", HERE, "worktree", "add", "--detach", worktree, snapshot],
                         capture_output=True, text=True)
    if add.returncode != 0:
        shutil.rmtree(worktree, ignore_errors=True)
        print("-- could not build a worktree at the staged snapshot: %s" % add.stderr.strip(),
              file=sys.stderr)
        return 1
    try:
        print("== drawn numbers against the claims file")
        return subprocess.run([sys.executable, os.path.join(worktree, "scripts", "check_svg_claims.py"),
                               "--repo", worktree], cwd=worktree).returncode
    finally:
        subprocess.run(["git", "-C", HERE, "worktree", "remove", "--force", worktree],
                       capture_output=True)


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    failures = 0
    failures += run("staging", ["scripts/check_staged.py", "--intends-all"]) != 0
    # a clone with no identity does not fail, it takes the environment's - and the
    # environment's is the agent's name, which must never reach a commit here
    failures += run("commit identity", ["scripts/check_commit_identity.py"]) != 0
    failures += run("generated numbers", ["scripts/render_figures.py", "--check"]) != 0
    # the page and the verifier it downloads travel as one pair, keyed by the build:
    # a key that lags the code runs last deploy's verifier inside this deploy's page
    failures += run("asset key names this build", ["scripts/check_asset_version.py"]) != 0
    # the corpus is published evidence: if the generator no longer writes it, the next
    # person to run the generator silently changes the thing the numbers were measured on
    failures += run("corpus matches its generator", ["scripts/check_scenarios_reproduce.py"]) != 0
    # the index, not HEAD: a README row that changes in this commit has to be the
    # one checked, or the guard passes by reading yesterday's file
    failures += run("README figures against their sources",
                    ["scripts/check_readme_row_numbers.py", "--repo", ".", "--ref", staged_snapshot()]) != 0
    failures += svg_claims_on_the_index() != 0
    if failures:
        print("%d check(s) failed" % failures, file=sys.stderr)
        return 1
    print("every check ran and passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
