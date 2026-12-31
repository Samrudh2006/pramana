#!/usr/bin/env python3
"""The suite's count against the last commit's, with a written reason for any drop.

A count that can only be compared with a number somebody remembers is not a check. A sibling lane
overwrote a test file with `cat >` to a path that already existed: thirteen tests disappeared, the
suite ran, the count guard ran, and both agreed with the tree - because the tree was self-consistent.
The only thing that noticed was an arithmetic mismatch in a report, twenty minutes later, by accident.

So the comparison is against HEAD, not against an expectation:

    0  the count did not fall, or it fell and docs/test-count.json names exactly this change
    1  the count fell and nothing explains it, or the explanation does not match the numbers
    3  there is nothing to compare against (no HEAD, or no recorded count on either side)

    python3 scripts/check_test_count.py
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RECORD = os.path.join("results", "measurement.json")
REASON = os.path.join("docs", "test-count.json")


def count_in(text: str):
    try:
        return int(json.loads(text)["tests"]["count"])
    except (ValueError, KeyError, TypeError):
        return None


def at_head(repo: str, path: str):
    result = subprocess.run(["git", "-C", repo, "show", "HEAD:%s" % path],
                            capture_output=True, text=True)
    return result.stdout if result.returncode == 0 else None


def judge(now, before, reason) -> tuple:
    """(exit code, sentence) for the tree's count, HEAD's count, and the written reason."""
    if now is None or before is None:
        return 3, ("cannot compare the suite's count: the tree records %r and HEAD records %r"
                   % (now, before))
    if now >= before:
        return 0, "the suite records %d test(s), and HEAD recorded %d: nothing disappeared" % (now, before)
    if not reason:
        return 1, ("the suite records %d test(s) and HEAD recorded %d: %d test(s) fewer, and no "
                   "reason is written in %s" % (now, before, before - now, REASON))
    try:
        said = json.loads(reason)
    except ValueError:
        return 1, "%s is not valid JSON, so the drop from %d to %d is unexplained" % (REASON, before, now)
    if int(said.get("from", -1)) != before or int(said.get("to", -1)) != now:
        return 1, ("%s says %s -> %s, and the counts are %d -> %d: the reason does not match this "
                   "change" % (REASON, said.get("from"), said.get("to"), before, now))
    if not str(said.get("reason", "")).strip():
        return 1, "%s names the counts but gives no reason" % REASON
    return 0, ("the suite records %d test(s), down from %d, with a reason in %s: %s"
               % (now, before, REASON, said["reason"].strip()))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repo", default=HERE)
    args = parser.parse_args(argv)

    try:
        with open(os.path.join(args.repo, RECORD), encoding="utf-8") as fh:
            now = count_in(fh.read())
    except OSError:
        now = None
    before_text = at_head(args.repo, RECORD)
    before = count_in(before_text) if before_text else None
    reason_path = os.path.join(args.repo, REASON)
    reason = None
    if os.path.exists(reason_path):
        with open(reason_path, encoding="utf-8") as fh:
            reason = fh.read()

    code, sentence = judge(now, before, reason)
    print(sentence)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
