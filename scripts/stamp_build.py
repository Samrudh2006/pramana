#!/usr/bin/env python3
"""Name the deployed build on the page itself.

The site is served straight from this branch, so the page a visitor reads is
whatever `index.html` says at that commit. That makes one question impossible to
answer from outside the repository: which commit am I looking at? Every
measurement of the site needs it, and a stale crawl and a real fault look
identical without it.

A commit cannot contain its own sha, so the answer is one commit behind: this
script reads HEAD's sha, writes it into the page's `pramana-build` meta tag, into
`build.json` and into the `?v=` key the page fetches its scripts with, and commits
only those files. The `?v=` key matters as much as the meta tag: the browser panel
fetches `pramana.py` with that key, so a key that only changes when `app.js` changes
lets a visitor run last deploy's verifier against this deploy's page. The stamp commit changes
nothing a reader sees except the sha it names, so the page's content is the
commit it points at.

    python3 scripts/stamp_build.py            # stamp HEAD and commit
    python3 scripts/stamp_build.py --check     # is the stamp current?

A checker that cannot see this repository can read the same fact:

    curl -s https://samrudh2006.github.io/pramana/ | grep pramana-build
    curl -s https://samrudh2006.github.io/pramana/build.json
"""

from __future__ import annotations

import datetime
import hashlib
import io
import json
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import quiet_git  # noqa: E402  the one place the quiet settings live
from published import (PUBLISHED, content_sha256, newest_published_commit)  # noqa: E402  the one list

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(HERE, "index.html")
BUILD = os.path.join(HERE, "build.json")
META = re.compile(r'<meta name="pramana-build" content="([^"]*)">')
ASSET = re.compile(r'app\.js\?v=([^"]*)')
# the stylesheet is fetched with the same kind of key and was never stamped: it read
# `style.css?v=1.7.7-b5df9a5c` on a page whose build was 1.8.0, so a returning visitor could be
# served a cached stylesheet under a key that named a build two releases old, and nothing about
# the page would look wrong. One asset key that lags is the same fault as another.
STYLE = re.compile(r'style\.css\?v=([^"]*)')
VERSION = re.compile(r'^VERSION = "([^"]+)"', re.M)


def git(*args: str) -> str:
    return subprocess.check_output(["git", "-C", HERE, *args], text=True).strip()


def head() -> str:
    return git("rev-parse", "HEAD")


def stamped() -> str:
    match = META.search(io.open(PAGE, encoding="utf-8").read())
    if not match:
        raise SystemExit("index.html has no pramana-build meta tag to stamp")
    return match.group(1)


STAMP_FILES = ("build.json", "index.html")


def write_atomically(path: str, text: str) -> None:
    """Write beside the file, then rename over it.

    `io.open(path, "w")` truncates first, so a kill between the truncate and the write leaves the
    page empty - and the page is the product: it is served straight from this branch, so an empty
    index.html is a live site with nothing on it until the next deploy. The rename is atomic, so a
    reader sees the old page or the new one and never half of either.
    """
    temporary = "%s.tmp-%d" % (path, os.getpid())
    with io.open(temporary, "w", encoding="utf-8") as fh:
        fh.write(text)
    os.replace(temporary, path)


def verify_written(target: str) -> str:
    """A sentence when the two stamped files do not carry `target`, or "".

    This was `assert stamped() == target`: an `assert` disappears under `python3 -O`, and it said
    nothing about build.json, so a page that took the stamp while the record did not was a silent
    disagreement between the two files a reader compares.
    """
    problems = []
    page = META.search(io.open(PAGE, encoding="utf-8").read())
    if not page or page.group(1) != target:
        problems.append("index.html names %r, not %s"
                        % (page.group(1) if page else None, target[:7]))
    try:
        record = json.load(io.open(BUILD, encoding="utf-8"))
    except (OSError, ValueError) as exc:
        problems.append("build.json cannot be read back: %s" % exc)
    else:
        if record.get("generated_from_commit") != target:
            problems.append("build.json names %r, not %s"
                            % (record.get("generated_from_commit"), target[:7]))
    return "; ".join(problems)


def foreign_changes() -> str:
    """A sentence when the working tree holds anything but the stamp files, or "".

    The stamp commit is supposed to change nothing a reader sees except the sha it names. It once
    carried a whole feature: the commit before it was refused by the gate marker, the working tree
    still held the change, and this script committed everything under a message that said
    "Stamp build <previous head>". A message that misdescribes its commit is the same fault as a
    page that misdescribes its number, so the script refuses to run over a tree it does not own.
    """
    try:
        status = git("status", "--porcelain")
    except subprocess.CalledProcessError as exc:
        return "could not read the working tree: %s" % (exc,)
    foreign = []
    for line in status.splitlines():
        if not line.strip():
            continue
        # porcelain is two status characters, a space, then the path - and a rename writes
        # "old -> new", of which only the new name is a file this commit would carry
        path = line[2:].strip().strip('"')
        if " -> " in path:
            path = path.split(" -> ", 1)[1].strip().strip('"')
        if path not in STAMP_FILES:
            foreign.append(path)
    if not foreign:
        return ""
    return ("the working tree holds %d change(s) that are not the stamp (%s): commit or discard them "
            "first, so the stamp commit carries only the sha it names"
            % (len(foreign), ", ".join(sorted(foreign)[:5])))


def files_map(root: str) -> dict:
    """{repository-relative path: sha256 of its bytes as served} for everything published.

    Generated from the tree, never typed: a hand-kept list drifts from what is published, which is
    the defect this fleet removed from its citation lists twice in one day. The bytes hashed are the
    raw bytes, not content_sha256's line-ending-normalised form, because a served-files check
    compares the bytes the server hands over.

    The map is what makes a record checkable: without it a record proves one page hash and says
    nothing about the rest, which is how six repositories in this fleet ended up unable to prove what
    they serve.
    """
    found = {}
    for entry in PUBLISHED:
        path = os.path.join(root, entry)
        if os.path.isdir(path):
            for name in sorted(os.listdir(path)):
                full = os.path.join(path, name)
                if os.path.isfile(full):
                    with io.open(full, "rb") as handle:
                        found[os.path.relpath(full, root).replace(os.sep, "/")] = \
                            hashlib.sha256(handle.read()).hexdigest()
        elif os.path.isfile(path):
            with io.open(path, "rb") as handle:
                found[entry] = hashlib.sha256(handle.read()).hexdigest()
    return found

def main(argv: list[str]) -> int:
    # Every git this and its children start runs quiet: no gc, no auto-maintenance, no hooks.
    # A landing that spends its time packing a clone is a landing that looks like a hang, and the
    # guards underneath inherit the same setting because it goes in the environment.
    quiet_git.install(HERE)
    # The build is the newest commit that changed something the site serves, not HEAD: a commit that
    # only touched the tests or the workflow changes nothing a reader can fetch, and naming it would
    # claim the page came from a build that did not produce it.
    target = newest_published_commit(HERE) or head()
    if "--check" in argv:
        current = stamped()
        if current == target:
            print("stamp is current: %s" % target[:7])
            return 0
        print("stamp is stale: page names %s, the newest published commit is %s"
              % (current[:7], target[:7]))
        return 1

    foreign = foreign_changes()
    if foreign:
        # the tree is wrong, and the message names what: 1, not 2. 2 is argparse's and nothing else's
        print("error: %s" % foreign, file=sys.stderr)
        return 1

    html = io.open(PAGE, encoding="utf-8").read()
    if not META.search(html):
        raise SystemExit("index.html has no pramana-build meta tag to stamp")
    html = META.sub('<meta name="pramana-build" content="%s">' % target, html, count=1)
    # the fetch key moves with every deploy, so a cached pramana.py can never be
    # paired with a page it does not belong to
    version = VERSION.search(io.open(os.path.join(HERE, "pramana.py"), encoding="utf-8").read())
    if not version:
        raise SystemExit("pramana.py has no VERSION line to name the asset key")
    if not ASSET.search(html):
        raise SystemExit("index.html has no app.js?v= key to stamp")
    html = ASSET.sub('app.js?v=%s-%s' % (version.group(1), target[:7]), html, count=1)
    if STYLE.search(html):
        html = STYLE.sub('style.css?v=%s-%s' % (version.group(1), target[:7]), html, count=1)
    write_atomically(PAGE, html)

    payload = {
        # The field's meaning, stated rather than tolerated: these are the pages generated from
        # `target`, and the commit that carries this record is the one after it. A reader comparing
        # the two is comparing a record with the tree it names, not finding a lag.
        "generated_from_commit": target,
        "generated_from_commit_short": target[:7],
        # the older names, kept so a record written before the rename still verifies
        "commit": target,
        "short": target[:7],
        # the verifier the page fetches, by its bytes: the key names a build, and a reader can check
        # that the pramana.py the page loads is the one this build recorded - a key that resolves to
        # a 200 can still serve a different bundle
        "pramana_sha256": content_sha256(io.open(os.path.join(HERE, "pramana.py"), "rb").read()),
        # when this record was written, so the page can say not just which build but how old it
        # is: a commit alone cannot distinguish a page built this morning from one built a week
        # ago and left alone, and those are different answers to "is this current".
        "generated_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        # every published file, by the bytes a reader is served: what a served-files check compares
        "files": files_map(HERE),
        "note": ("the pages were generated from generated_from_commit; the commit that carries this "
                 "record is the one after it, which is what a stamp is"),
    }
    write_atomically(BUILD, json.dumps(payload, indent=2) + "\n")

    # read back what was written, both files, before saying it is stamped: a sentence that has been
    # checked is the difference between a stamp and a claim about one
    wrong = verify_written(target)
    if wrong:
        print("error: the stamp did not take: %s" % wrong, file=sys.stderr)
        return 1
    print("stamped %s into index.html and build.json" % target[:7])
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
