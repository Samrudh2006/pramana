#!/usr/bin/env python3
"""The checkout is byte-exact on every platform, and this keeps it that way.

Every byte comparison here - the verifier record, a staged file against its index blob, a served file
against a commit - is a content comparison. That holds only while the working tree's bytes are the
commit's bytes. A Windows checkout with end-of-line conversion rewrites LF to CRLF on checkout, and
then a file that has not changed reads as a changed one: green on the machine you develop on, red on
the leg you do not run.

`.gitattributes` carries `* -text`, which pins it. This checks both halves:

  - `.gitattributes` still carries `* -text`;
  - no tracked text file carries a CRLF.

A file with a NUL in its first 8 KB is not text and is not judged: normalising a binary is a false
pass, which is worse than the false red this prevents.

    python3 scripts/check_checkout_bytes.py
    python3 scripts/check_checkout_bytes.py --repo DIR
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKIP_DIRS = {".git", "__pycache__", "node_modules", ".mypy_cache", ".pytest_cache"}


def tracked_files(repo: str) -> list:
    """Every file in the tree, from git when git can answer and from the tree when it cannot.

    A mutation harness copies a repository without its `.git`, and a guard that reads `git ls-files`
    examines nothing there - which is the "examined nothing is not a pass" fault in a new place.
    """
    try:
        out = subprocess.run(["git", "-C", repo, "ls-files", "-z"], capture_output=True, text=True)
        if out.returncode == 0 and out.stdout:
            return [name for name in out.stdout.split("\0") if name]
    except OSError:
        pass
    found = []
    for root, dirs, files in os.walk(repo):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(files):
            found.append(os.path.relpath(os.path.join(root, name), repo))
    return found


def crlf_files(repo: str, names) -> tuple:
    """(files carrying a CRLF, how many were examined as text)."""
    with_crlf = []
    examined = 0
    for name in names:
        path = os.path.join(repo, name)
        try:
            with open(path, "rb") as fh:
                raw = fh.read()
        except OSError:
            continue
        if b"\x00" in raw[:8192]:
            continue  # not text: compared as it will be downloaded
        examined += 1
        if b"\r\n" in raw:
            with_crlf.append(name)
    return with_crlf, examined


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repo", default=HERE, help="the tree to judge (default: this one)")
    args = parser.parse_args(argv)

    problems = []
    attributes = os.path.join(args.repo, ".gitattributes")
    try:
        with open(attributes, encoding="utf-8") as fh:
            rules = [line.strip() for line in fh if line.strip() and not line.strip().startswith("#")]
    except OSError:
        rules = []
    if "* -text" not in rules:
        problems.append(".gitattributes does not carry `* -text`: a checkout with end-of-line "
                        "conversion rewrites the bytes every comparison here reads")

    names = tracked_files(args.repo)
    if not names:
        print("cannot decide: no files to examine in %s" % args.repo)
        return 3
    with_crlf, examined = crlf_files(args.repo, names)
    if examined == 0:
        print("cannot decide: %d file(s) examined and none of them text" % len(names))
        return 3
    if with_crlf:
        problems.append("%d of %d text file(s) carry a CRLF: %s"
                        % (len(with_crlf), examined, ", ".join(sorted(with_crlf)[:6])))

    if problems:
        for problem in problems:
            print("  - %s" % problem)
        print("the checkout is not byte-exact: %d text file(s) examined, %d problem(s)"
              % (examined, len(problems)))
        return 1
    print("%d text file(s) examined, none carrying a CRLF, and .gitattributes pins `* -text`"
          % examined)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
