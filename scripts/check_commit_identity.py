#!/usr/bin/env python3
"""Every commit carries the repository owner's identity, on author and committer.

The rule is the owner's: commits in this repository are authored and committed by
Venkata Satya Samrudh Dwivedula <samrudhdwivedula12@gmail.com>, with no agent name
anywhere. A clone that has no local identity does not fail loudly - it silently takes
whatever the environment offers, which in an agent workspace is the agent's own name.
That happened here, twice, and the only reason it was caught is that the identity was
read back afterwards.

    python3 scripts/check_commit_identity.py

Checks three things: the configured identity, any GIT_AUTHOR_*/GIT_COMMITTER_* the
environment would override it with, and the identity on HEAD.
"""

from __future__ import annotations

import os
import subprocess
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NAME = "Venkata Satya Samrudh Dwivedula"
EMAIL = "samrudhdwivedula12@gmail.com"


def git(*args: str) -> str:
    return subprocess.run(["git", "-C", HERE, *args], capture_output=True, text=True).stdout.strip()


def main() -> int:
    problems = []

    for key, want in (("user.name", NAME), ("user.email", EMAIL)):
        got = git("config", "--get", key)
        if got != want:
            problems.append("%s is %r, and every commit here must say %r" % (key, got or "(unset)", want))

    for key in ("GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL", "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL"):
        value = os.environ.get(key)
        if value and value not in (NAME, EMAIL):
            problems.append("%s=%r in the environment overrides the identity for this commit" % (key, value))

    if git("rev-parse", "--verify", "HEAD"):
        author = git("log", "-1", "--format=%an <%ae>")
        committer = git("log", "-1", "--format=%cn <%ce>")
        want = "%s <%s>" % (NAME, EMAIL)
        if author != want:
            problems.append("HEAD's author is %r, not %r" % (author, want))
        if committer != want:
            problems.append("HEAD's committer is %r, not %r" % (committer, want))

    if problems:
        for problem in problems:
            print("  - %s" % problem)
        print("commit identity is not the owner's: "
              'git config user.name "%s"; git config user.email %s' % (NAME, EMAIL))
        return 1
    print("commit identity: %s <%s> on author and committer" % (NAME, EMAIL))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
