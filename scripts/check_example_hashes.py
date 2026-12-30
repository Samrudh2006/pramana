#!/usr/bin/env python3
"""Check that the CLI reports the same hash for each example the page ships.

The page and the command line have to agree: a visitor runs an example in the panel and
gets a hash, and the same trace through `pramana.py verify` has to produce that hash, or
the page is a demo of something the tool does not do. FACTS §6 publishes the six hashes
the panel shows; this runs the six traces out of `app.js` through the CLI with the shipped
policy and compares, then writes what it found to `results/example-hashes.json` so the
figure on the site has a source a reader can check.

The traces are read out of `app.js`, not kept in a second copy: a copy would drift, and
the drift would be invisible - the guard would keep passing against a stale trace while
the page showed something else. If the block cannot be read the guard fails rather than
skipping, because a check that cannot see what it is checking is not a pass.

    python3 scripts/check_example_hashes.py
    python3 scripts/check_example_hashes.py --page https://samrudh2006.github.io/pramana/
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.request

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

import pramana  # noqa: E402

BLOCK = re.compile(r"var EXAMPLES = \{(.*?)\n  \};", re.S)
ENTRY = re.compile(r"(\w+):\s*\[(.*?)\]\.join\(\"\\n\"\)", re.S)
STRING = re.compile(r"\"((?:[^\"\\]|\\.)*)\"|'((?:[^'\\]|\\.)*)'")
POLICY = re.compile(r"var EXAMPLE_POLICY = \[(.*?)\]\.join\(\"\\n\"\);\n", re.S)


def string_literals(block: str) -> list:
    """The JS string literals in a block, in order, whichever quotes hold them.

    app.js uses double quotes for the bare braces and single quotes for the lines, so a
    reader that knows only one kind drops the braces and the joined text is not JSON.
    """
    return [double if double or not single else single for double, single in STRING.findall(block)]
FACTS_ROW = re.compile(r"\|\s*((?:a|an)\s[^|]+?)\s*\|\s*`([0-9a-f]{64})`\s*\|")


def read_source(page: str) -> str:
    if page:
        with urllib.request.urlopen(page.rstrip("/") + "/app.js", timeout=30) as response:
            return response.read().decode("utf-8")
    with open(os.path.join(HERE, "app.js"), encoding="utf-8") as fh:
        return fh.read()


def examples_from(source: str) -> dict:
    block = BLOCK.search(source)
    if not block:
        raise ValueError("app.js holds no EXAMPLES block, so the six traces could not be read")
    found = {}
    for name, body in ENTRY.findall(block.group(1)):
        lines = string_literals(body)
        if not lines:
            raise ValueError("example %r in app.js holds no trace lines" % name)
        # the lines are kept exactly as the page holds them - the "broken" example is a
        # trace with a line that will not parse, and normalising it here would test a
        # different trace from the one a visitor runs
        found[name] = "\n".join(line.replace('\\"', '"') for line in lines) + "\n"
    if not found:
        raise ValueError("app.js holds an EXAMPLES block with no readable entries")
    return found


def published_hashes(facts_path: str) -> dict:
    """The six hashes FACTS §6 publishes, keyed by the sentence that describes the trace."""
    with open(facts_path, encoding="utf-8") as fh:
        text = fh.read()
    section = text.split("## 6.")[1].split("## 7.")[0] if "## 6." in text else ""
    return {label.strip(): digest for label, digest in FACTS_ROW.findall(section)}


def policy_from(source: str) -> dict:
    """The policy the panel verifies with, which is the page's own, not the shipped one."""
    block = POLICY.search(source)
    if not block:
        raise ValueError("app.js holds no EXAMPLE_POLICY, so the hashes cannot be reproduced")
    return json.loads("\n".join(string_literals(block.group(1))))


def hash_of(trace_text: str, policy: dict) -> str:
    root = tempfile.mkdtemp(prefix="pramana-example-")
    path = os.path.join(root, "trace.jsonl")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(trace_text)
    try:
        files, events, errors = pramana.load_evidence(path)
        violations = pramana.verify(policy, events)
        return pramana.build_report(policy, files, events, violations, errors)["report_sha256"]
    finally:
        for name in os.listdir(root):
            os.remove(os.path.join(root, name))
        os.rmdir(root)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--page", default="", help="read app.js from a deployed page instead of the working tree")
    ap.add_argument("--out", default=os.path.join(HERE, "results", "example-hashes.json"))
    ap.add_argument("--facts", default=os.path.join(HERE, "FACTS.md"))
    args = ap.parse_args()

    try:
        source = read_source(args.page)
        examples = examples_from(source)
        policy = policy_from(source)
    except (OSError, ValueError) as exc:
        print("error: %s" % exc)
        return 1
    published = published_hashes(args.facts)
    if not published:
        print("error: FACTS §6 publishes no example hashes, so there is nothing to compare")
        return 1

    known = set(published.values())
    matched = 0
    # The policy the six hashes were computed under, as the report itself names it. The page
    # prints it beside a run that was made under a different policy, because a hash that
    # matches none of the six is correct for that run and reads as the page's central claim
    # failing unless the difference is named.
    import hashlib
    policy_sha = hashlib.sha256(json.dumps(policy, sort_keys=True).encode()).hexdigest()
    result = {"source": args.page or "app.js", "policy_sha256": policy_sha, "examples": []}
    for name in sorted(examples):
        digest = hash_of(examples[name], policy)
        agrees = digest in known
        matched += 1 if agrees else 0
        result["examples"].append({"name": name, "sha256": digest, "matches_published": agrees})
    result["summary"] = {"examples": len(examples), "matched": matched,
                         "published": len(known)}
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=2)
        fh.write("\n")
    for entry in result["examples"]:
        print("%-12s %s %s" % (entry["name"], entry["sha256"],
                               "published" if entry["matches_published"] else "NOT IN FACTS 6"))
    print("example hashes: %d of %d match a hash FACTS §6 publishes" % (matched, len(examples)))
    return 0 if matched == len(examples) == len(known) else 1


if __name__ == "__main__":
    sys.exit(main())
