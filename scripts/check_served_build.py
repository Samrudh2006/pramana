#!/usr/bin/env python3
"""Is the live page this checkout's page?

Comparing the live build stamp with HEAD answers the wrong question: the stamp names the commit the
page was built from, and a commit that did not touch the page does not need to move it. Five commits
after the stamp can all leave the page identical, and calling that a problem is a false alarm every
time.

So this compares content. It fetches the served `index.html`, hashes it, and compares it with this
checkout's page:

    0  identical: the live page is this checkout's page
    1  the served stamp names a commit this repository does not have - a wrong page, not a stale one
    3  the deploy is behind: the served page differs, so a screenshot now is a picture of the last
       build, and a report that attaches one is describing something else

Run it before attaching a rendered result, and put its answer beside the image.

    python3 scripts/check_served_build.py
    python3 scripts/check_served_build.py --url https://example.org/index.html --repo .
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_URL = "https://samrudh2006.github.io/pramana/"
META = re.compile(rb'<meta name="pramana-build" content="([^"]*)">')


def judge(served: bytes, local: bytes, repo: str) -> tuple:
    """(exit code, sentence) for a served page and this checkout's page."""
    if served == local:
        return 0, "the live page is this checkout's page, byte for byte (%s)" % (
            hashlib.sha256(served).hexdigest()[:12])
    stamp = META.search(served)
    named = stamp.group(1).decode("utf-8", "replace") if stamp else ""
    if named:
        known = subprocess.run(["git", "-C", repo, "cat-file", "-e", named + "^{commit}"],
                               capture_output=True)
        if known.returncode != 0:
            return 1, ("the served page names %s, which this repository does not have: the live page "
                       "is not a build of this history" % named[:12])
    behind = ("the deploy is behind: the served page is %s and this checkout's is %s, so a screenshot "
              "now is a picture of the last build"
              % (hashlib.sha256(served).hexdigest()[:12], hashlib.sha256(local).hexdigest()[:12]))
    if named:
        behind += " (the served page names %s)" % named[:12]
    return 3, behind


def fetch(url: str, timeout: float = 20.0) -> bytes:
    request = urllib.request.Request(url + ("&" if "?" in url else "?") + "cb=%d" % time.time(),
                                     headers={"Cache-Control": "no-cache", "User-Agent": "pramana-check"})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--url", default=DEFAULT_URL)
    parser.add_argument("--repo", default=HERE)
    parser.add_argument("--page", default="index.html", help="the file to compare (default index.html)")
    args = parser.parse_args(argv)

    with open(os.path.join(args.repo, args.page), "rb") as fh:
        local = fh.read()
    try:
        served = fetch(args.url.rstrip("/") + "/" + args.page if not args.url.endswith("/")
                       else args.url + args.page)
    except (urllib.error.URLError, OSError, ValueError) as exc:
        print("cannot decide: the live page could not be fetched: %s" % exc)
        return 3
    code, sentence = judge(served, local, args.repo)
    print(sentence)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
