#!/usr/bin/env python3
"""A green mark for one state of the tree, written by the gates and read by the commit.

`commit.py` refused nothing about the gates: running `check_all.py` and the commit in one
shell call meant the commit did not depend on the gate's result, it merely shared a command
line with it, and two commits in one session landed with `check_all` red for exactly that
reason. An intention not to do that again is not a mechanism.

The mechanism is a marker: `check_all.py` writes the fingerprint of the tree it just passed,
and `commit.py` refuses unless the marker is for the tree it is about to commit. A commit in
the same call as its gate cannot pass, because the marker is written after the gate returns
and the commit reads it before it runs - and a tree edited after the gate is a different
fingerprint.

The fingerprint is HEAD, the porcelain status, and the diff against HEAD: any tracked change,
staged or not, moves it. It is written under .git/ so it cannot be committed by accident.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _git(repo: str, *args: str) -> str:
    return subprocess.run(["git", "-C", repo] + list(args), capture_output=True, text=True,
                          check=True).stdout


def fingerprint(repo: str = HERE) -> str:
    """What the tree is now, in one string.

    HEAD and the diff against HEAD, which covers staged and unstaged changes alike. Staging is
    deliberately not part of it: the gate runs before `git add` in some flows and after it in
    others, and whether a change is staged says nothing about whether the gates passed on it.
    Untracked files are not part of it either, because staging one would move the mark for a
    reason that has nothing to do with the gates - and once a new file is added, it is in the
    diff and moves the fingerprint at that moment, which is the moment it became committable.
    """
    head = _git(repo, "rev-parse", "HEAD").strip()
    diff = _git(repo, "diff", "HEAD", "--binary")
    body = "\n".join([head, diff])
    return hashlib.sha256(body.encode()).hexdigest()


def marker_path(repo: str = HERE) -> str:
    return os.path.join(_git(repo, "rev-parse", "--git-dir").strip()
                        if os.path.isabs(_git(repo, "rev-parse", "--git-dir").strip())
                        else os.path.join(repo, _git(repo, "rev-parse", "--git-dir").strip()),
                        "pramana-gates.json")


def write(repo: str = HERE, gates: int = 0) -> str:
    path = marker_path(repo)
    body = {"tree": fingerprint(repo), "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "gates": gates}
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(body, fh)
    return path


def read(repo: str = HERE) -> dict:
    try:
        with open(marker_path(repo), encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def problem(repo: str = HERE) -> str:
    """"" when the gates passed on this exact tree, or a sentence saying why not."""
    mark = read(repo)
    if not mark:
        return ("no gate marker: run python3 scripts/check_all.py and commit only what it passed "
                "(a commit in the same shell call as its gate is not a commit after a green gate)")
    try:
        counted = int(mark.get("gates") or 0)
    except (TypeError, ValueError):
        counted = 0
    if counted < 1:
        # a mark that names no gate is the shape of a declaration that verifies nothing: it was
        # written by a runner that reported success for a sweep it could not describe
        return ("the gate marker records no gates, so it marks a run that examined nothing: "
                "run python3 scripts/check_all.py again")
    if mark.get("tree") != fingerprint(repo):
        return ("the gate marker is for a different tree: something changed since check_all passed. "
                "Run python3 scripts/check_all.py again and commit what it passed")
    return ""
