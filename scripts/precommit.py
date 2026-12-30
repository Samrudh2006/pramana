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
import re
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


# A git object that cannot be read is not a verdict on the commit. The sandbox pauses
# between runs and a git process writing an object can be stopped partway, which leaves a
# loose object that will not inflate; the same check passes on the next run, on the same
# staged tree. So a check that fails this way is retried once, out loud, and the retry is
# what gates the commit. A real fault fails both times and keeps its red.
#
# If it fails twice, the recovery is non-destructive and nothing is wrong with the history:
# one object on disk is short. Confirm HEAD's tree reads (git cat-file -e HEAD^{tree}),
# re-run `git fetch origin` to rewrite the object, rebase if that left the branch behind,
# push, then require `git fsck --connectivity-only` to exit 0 with no missing or corrupt
# object named. Do not reset
# --hard, do not re-clone over the working tree, and do not force-push past it.
FAULT = re.compile(r"inflate: data stream error|unable to unpack ([0-9a-f]{40}) header|"
                   r"loose object ([0-9a-f]{40})")


def fault_object(text: str) -> str:
    found = FAULT.search(text or "")
    if not found:
        return ""
    return found.group(1) or found.group(2) or "an unnamed object"


def attempt(args: list[str], cwd: str = HERE) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable] + args, cwd=cwd, capture_output=True, text=True)


def run(label: str, args: list[str]) -> int:
    print("== %s" % label)
    result = attempt(args)
    if result.returncode != 0:
        oid = fault_object(result.stdout + result.stderr)
        if oid:
            print("-- %s could not read a git object (%s): that is the environment, not the commit."
                  % (label, oid), file=sys.stderr)
            print("-- retrying the same check once; the retry is what gates this commit", file=sys.stderr)
            time.sleep(5)
            result = attempt(args)
            if result.returncode == 0:
                print("-- %s passed on the retry" % label)
    sys.stdout.write(result.stdout)
    sys.stderr.write(result.stderr)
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
        oid = fault_object(add.stderr)
        if oid:
            print("-- could not read a git object (%s) building the worktree; that is the environment, "
                  "not the commit. Retrying once." % oid, file=sys.stderr)
            time.sleep(5)
            shutil.rmtree(worktree, ignore_errors=True)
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
