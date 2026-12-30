#!/usr/bin/env python3
"""The hero sheet's static text is the sample report's, or the page opens on a number nothing holds.

The hero paints itself from `results/sample-report.json` as soon as the script loads, so a stale
static value is invisible to anyone with JavaScript - and it is what a reader sees first, and all a
reader sees if the script fails. It read a hash that belonged to no report at all: the sample report
had moved on and the markup had not, which is the same fault as a version in prose with nothing
checking it.

    python3 scripts/check_hero_sheet.py
"""

from __future__ import annotations

import io
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def main() -> int:
    page = io.open(os.path.join(HERE, "index.html"), encoding="utf-8").read()
    report = json.load(io.open(os.path.join(HERE, "results", "sample-report.json"), encoding="utf-8"))
    first = (report.get("violations") or [{}])[0]
    checks = []

    def field(name, pattern, expected):
        match = re.search(pattern, page)
        if not match:
            checks.append("%s is not in the page at all" % name)
            return
        if match.group(1).strip() != str(expected):
            checks.append("%s reads %r, the sample report says %r" % (name, match.group(1).strip(), expected))

    field("the policy name", r'id="sheet-policy">([^<]*)<', report.get("policy", {}).get("id", ""))
    field("the verdict word", r'id="sheet-stamp">([^<]*)<', report.get("verdict", ""))
    field("the violation count", r'id="sheet-count">([^<]*)<', report.get("counts", {}).get("violations", ""))
    field("the hash", r'id="sheet-hash">([^<]*)<', report.get("report_sha256", ""))
    evidence = report.get("evidence") or {}
    field("the evidence row", r'<dd>(\d+ events &middot; \d+ file)</dd>',
          "%s events &middot; %s file" % (evidence.get("events"), evidence.get("files")))
    field("the agent row", r'<dt>agent</dt><dd>([^<]*)</dd>', first.get("agent", ""))
    field("the event row", r'<dt>event</dt><dd>([^<]*)</dd>',
          "%s &middot; tool %s" % (first.get("event"), first.get("tool") or "-"))

    if checks:
        for problem in checks:
            print("  - %s" % problem)
        print("the hero sheet does not describe results/sample-report.json")
        return 1
    print("hero sheet matches the sample report, hash %s" % report.get("report_sha256", "")[:12])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
