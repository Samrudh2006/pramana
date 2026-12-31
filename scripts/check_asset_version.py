#!/usr/bin/env python3
"""The page fetches its verifier with a key that must name this build.

The browser panel downloads `pramana.py` with `?v=<version>-<sha>` taken from its
own script tag, so the pair the page runs is the pair this commit contains. That
guarantee only holds while the key is current: a key that lags behind the code lets
a visitor run last deploy's verifier inside this deploy's page, and nothing about
the page would look wrong.

`scripts/stamp_build.py` writes the key, and this checks the result:

    python3 scripts/check_asset_version.py            # is the key this build's?
    python3 scripts/check_asset_version.py --repo DIR   # the same, in another tree
"""

from __future__ import annotations

import argparse
import io
import json
import os
import re
import subprocess
import sys

ASSET = re.compile(r'app\.js\?v=([^"]*)')
STYLE = re.compile(r'style\.css\?v=([^"]*)')
META = re.compile(r'<meta name="pramana-build" content="([^"]*)">')
# The footer prints the version before any script runs, so it is a number in prose with
# nothing holding it: it read 1.2.0 on a page whose code was 1.7.7, and only a slow load
# ever showed it. app.js overwrites it from the measured file once that loads, which is why
# nobody noticed.
FOOTER = re.compile(r'<span id="version">([^<]*)</span>')
VERSION = re.compile(r'^VERSION = "([^"]+)"', re.M)

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from published import is_head, is_shallow, newest_published_commit, published_commits  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    args = parser.parse_args(argv)

    page = io.open(os.path.join(args.repo, "index.html"), encoding="utf-8").read()
    asset = ASSET.search(page)
    if not asset:
        print("index.html has no app.js?v= key: the page would fetch its verifier with no key at all")
        return 1
    key = asset.group(1)
    prefix, _, suffix = key.rpartition("-")
    problems = []

    version = VERSION.search(io.open(os.path.join(args.repo, "pramana.py"), encoding="utf-8").read())
    if not version:
        problems.append("pramana.py has no VERSION line")
    elif prefix != version.group(1):
        problems.append("the key names version %s, pramana.py says %s" % (prefix, version.group(1)))

    build = json.load(io.open(os.path.join(args.repo, "build.json"), encoding="utf-8"))
    # a record written before the rename still verifies: `short` and `commit` are the same fact
    # under the older names
    build.setdefault("generated_from_commit_short", build.get("short"))
    # the name the record gives the tree its pages came from, before anything reads it
    named = build.get("generated_from_commit_short") or build.get("short")
    build.setdefault("generated_from_commit", build.get("commit"))
    if suffix != build.get("short"):
        problems.append("the key names build %s, build.json names %s" % (suffix or "(nothing)", build.get("short")))

    style = STYLE.search(page)
    if style:
        style_prefix, _, style_suffix = style.group(1).rpartition("-")
        if version and style_prefix != version.group(1):
            problems.append("the stylesheet key names version %s, pramana.py says %s"
                            % (style_prefix, version.group(1)))
        if style_suffix != build.get("short"):
            problems.append("the stylesheet key names build %s, build.json names %s"
                            % (style_suffix or "(nothing)", build.get("short")))

    meta = META.search(page)
    if not meta:
        problems.append("index.html has no pramana-build meta tag")
    elif meta.group(1)[:7] != build.get("short"):
        problems.append("the meta tag names build %s, build.json names %s"
                        % (meta.group(1)[:7], build.get("short")))

    # the page renders the footer from the measured file, so that file's version is the third
    # place the number lives: it must be the same number or the page prints one build and its
    # own figures were measured by another
    measured = os.path.join(args.repo, "results", "measurement.json")
    if os.path.exists(measured):
        try:
            tool = (json.load(io.open(measured, encoding="utf-8")) or {}).get("tool") or {}
        except ValueError:
            tool = {}
        if version and tool.get("version") and tool["version"] != version.group(1):
            problems.append("results/measurement.json was measured by version %s, pramana.py says %s"
                            % (tool["version"], version.group(1)))

    # The site publishes the whole repository, not only index.html: `docs/CHECKS.md`, the
    # screenshots under docs/ and the figures under results/ are all served from the same branch,
    # and the page links to several of them. So a commit that changes any of them changes what a
    # reader gets, while the stamp still named the build before it - found 2026-12-31 when two
    # docs-only commits left the live meta tag two commits behind the file it links to.
    # A shallow clone answers with the tip whatever the pathspec says - measured on a depth-1 clone
    # of this repository, which reported the stamp commit itself as the newest commit that changed a
    # published file. So the comparison is skipped there and the reason printed, rather than failing
    # on an answer the clone cannot support: the CI job that runs every gate fetches full history,
    # and this job's matrix does not need to.
    if is_shallow(args.repo):
        print("note: this clone is shallow, so the stamp cannot be checked against the newest "
              "published commit; the check runs where full history is fetched")
        newest = ""
    else:
        newest = newest_published_commit(args.repo)
    # Every push passes through one commit whose stamp has not landed yet: the commit that changed a
    # published file is the tip, and its stamp is the next commit. Failing there made every
    # code-commit push red on a repository that was about to be correct - CI runs on the tip, and the
    # tip is exactly that state. So a lag of one is allowed when the newest published commit is HEAD
    # itself and the stamp names the one before it. Any other lag still fails.
    in_flight = False
    if newest and newest[:7] != build.get("short"):
        history = published_commits(args.repo, 2)
        in_flight = (len(history) == 2 and is_head(args.repo, history[0])
                     and history[1][:7] == named)
        if in_flight:
            print("note: build.json says the pages were generated from %s, and the tip %s is the "
                  "commit that changed a published file: the record for %s lands in the next commit, "
                  "which is what the field means" % (history[1][:7], history[0][:7], history[0][:7]))
    if newest and newest[:7] != named and not in_flight:
        problems.append("the stamp names build %s, but the newest commit that changed a published "
                        "file is %s: run python3 scripts/stamp_build.py" % (named, newest[:7]))

    # The page fetches pramana.py with that key, so the key names the verifier the browser runs -
    # but a key that resolves to a 200 can still be serving a different bundle. build.json records
    # the sha256 of the verifier this build shipped, and this compares the file the page would fetch.
    recorded = build.get("pramana_sha256")
    if recorded:
        import hashlib
        source = io.open(os.path.join(args.repo, "pramana.py"), "rb").read()
        actual = hashlib.sha256(source).hexdigest()
        # The record is compared with the verifier at the commit it names, not with the working
        # tree. The deployed page is the committed tree, and the guarantee is that the bytes the
        # key resolves to are the bytes the named build shipped. Comparing the working tree made
        # every change to pramana.py impossible to land: the record names the previous commit's
        # bytes by construction, so the gate demanded the stamp that can only follow the commit it
        # was gating. Measured 2026-12-31 on the first pramana.py change since the record was added.
        named_commit = build.get("generated_from_commit") or ""
        shipped = subprocess.run(["git", "-C", args.repo, "show", "%s:pramana.py" % named_commit],
                                 capture_output=True).stdout if named_commit else b""
        if not shipped:
            if is_shallow(args.repo):
                # the commit the record names is not in this clone, so the question cannot be
                # asked: that is cannot-decide, not a wrong record. CI fetches full history for
                # this job, which is where the question is answerable.
                print("note: this clone is shallow, so the verifier build.json names (%s) cannot be "
                      "read; fetch full history to check the record against it"
                      % (named_commit[:7] or "(no commit)"))
                return 3
            problems.append("build.json names %s, whose pramana.py cannot be read here: the record "
                            "cannot be checked against the build it claims"
                            % (named_commit[:7] or "(no commit)"))
        elif hashlib.sha256(shipped).hexdigest() != recorded:
            problems.append("build.json records pramana.py as %s but %s ships %s: the page would "
                            "fetch a verifier that is not the one this build shipped"
                            % (recorded[:12], named_commit[:7], hashlib.sha256(shipped).hexdigest()[:12]))
        elif actual != recorded:
            # the tree holds a verifier the stamp has not named yet: the next stamp names it, and
            # until then the deployed page still serves the recorded one
            print("note: this tree's pramana.py is %s, build.json records %s for %s - the stamp "
                  "after this commit names the new bytes" % (actual[:12], recorded[:12],
                                                             named_commit[:7]))

    footer = FOOTER.search(page)
    if not footer:
        problems.append("index.html has no <span id=\"version\"> in the footer")
    elif version and footer.group(1).strip() != version.group(1):
        problems.append("the footer prints version %s, pramana.py says %s"
                        % (footer.group(1).strip(), version.group(1)))

    if problems:
        for problem in problems:
            print("  - %s" % problem)
        if any("footer" in problem for problem in problems):
            print("the page does not name this build: the key and the meta tag are the stamp's "
                  "(python3 scripts/stamp_build.py), and the footer prints VERSION from pramana.py")
        else:
            print("asset key %s is not this build's: run python3 scripts/stamp_build.py" % key)
        return 1
    print("asset key %s matches pramana.py %s and build.json" % (key, prefix))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
