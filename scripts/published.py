"""What the site serves, and which commit last changed it.

GitHub Pages publishes the whole branch, not only `index.html`: `docs/CHECKS.md` is served at
`/docs/CHECKS.md`, the page links screenshots out of `docs/`, and `results/` is served too. So a
commit that changes any of them changes what a reader gets.

The two files the stamp itself writes are deliberately not in this list. If they were, the stamp
commit would always be the newest published commit and the stamp could never name anything but
itself - a rule that can never be satisfied is not a rule.
"""

from __future__ import annotations

import hashlib
import subprocess

def content_sha256(raw: bytes) -> str:
    """The sha256 of a file's content, with line endings normalised for text.

    A checkout on Windows holds CRLF where the blob in the commit holds LF, so hashing the raw bytes
    of a working-tree file made a file that had not changed read as a changed one. A sibling lane hit
    exactly this twice in one session - once in a build check, and again four hours later in a guard
    written after the fix - because it is green on the machine you develop on.

    The comparison is about content. A file carrying a NUL in its first 8 KB is not text, and it is
    hashed as it is, so a binary is never normalised into something a reader does not download.
    """
    if b"\x00" not in raw[:8192]:
        raw = raw.replace(b"\r\n", b"\n")
    return hashlib.sha256(raw).hexdigest()


# index.html is the page itself. Leaving it out meant a commit that changed only the page's copy was
# not a published commit, so the build stamp stayed on the commit before it and the page named a
# build whose index.html a reader would not find there - found 2026-12-31, on a copy-only commit.
PUBLISHED = ("index.html", "app.js", "hero.js", "style.css", "pramana.py", "README.md", "FACTS.md",
             "CHANGELOG.md", "results", "docs", "examples", "scenarios")
# A stamp commit writes the sha into index.html, so it is published by the rule above and would name
# itself: the stamp names the newest published commit that is not a stamp, and the gate that checks
# the stamp reads the same rule, because two guards disagreeing about which commit the page names is
# the defect this list was fixed for.
STAMP_SUBJECT = "build stamp"


def newest_published_commit(repo: str) -> str:
    """The full sha of the newest commit that changed a published file, or "" when git cannot answer.

    "" for a tree that is not a clone (a temporary directory in the tests), so a guard built on this
    never fails for a reason that has nothing to do with the stamp.
    """
    try:
        out = subprocess.run(["git", "-C", repo, "log", "-n", "8", "--format=%H%x09%s", "--"]
                             + list(PUBLISHED), capture_output=True, text=True)
    except OSError:
        return ""
    if out.returncode != 0:
        return ""
    for line in out.stdout.splitlines():
        sha, _, subject = line.partition("\t")
        if subject.strip() != STAMP_SUBJECT:
            return sha.strip()
    return ""


def published_commits(repo: str, count: int = 2) -> list:
    """The newest commits that changed a published file, newest first."""
    try:
        out = subprocess.run(["git", "-C", repo, "log", "--format=%H", "-n", str(count), "--"]
                             + list(PUBLISHED), capture_output=True, text=True)
    except OSError:
        return []
    return out.stdout.split() if out.returncode == 0 else []


def is_head(repo: str, sha: str) -> bool:
    """Whether this commit is the tip - the state every push passes through on its way to a stamp."""
    try:
        out = subprocess.run(["git", "-C", repo, "rev-parse", "HEAD"], capture_output=True, text=True)
    except OSError:
        return False
    return out.returncode == 0 and out.stdout.strip() == sha


def is_shallow(repo: str) -> bool:
    """Whether this clone has truncated history, in which case the answer above is unreliable.

    A shallow clone can only see the commits it was fetched with, so `newest_published_commit` may
    return the tip because it is all there is. A guard that cannot see has to say so rather than
    answer: silence there reads as "the stamp is current" when the question was never asked.
    """
    try:
        out = subprocess.run(["git", "-C", repo, "rev-parse", "--is-shallow-repository"],
                             capture_output=True, text=True)
    except OSError:
        return False
    return out.returncode == 0 and out.stdout.strip() == "true"
