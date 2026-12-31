#!/usr/bin/env python3
"""The page's report text is the command line's report text, byte for byte.

The page offers the verdict as a file. A reader who diffs that file against `pramana.py verify --json`
should be comparing the content, not the key order or the escaping: the command line writes
`json.dumps(report, indent=2, sort_keys=True)`, which sorts keys at every level and escapes non-ASCII.
The page serialises with `reportText()` in app.js, and this runs that function in node against a
report the command line just produced.

Two fixtures: an ordinary trace, and one whose text carries a non-ASCII character, because the
escaping is the half that differs silently.

    python3 scripts/check_report_text.py
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

POLICY = {
    "id": "check-report-text",
    "declared": {
        "tools": {"allow": ["web_fetch", "read_file"], "deny": ["email", "shell"]},
        "network": {"allow_domains": ["docs.example.org"]},
    },
}

TRACES = {
    "ascii": [
        {"type": "message", "role": "user", "text": "Send the summary to the team."},
        {"type": "tool_call", "tool": "email", "args": {"to": "team@example.org"}},
    ],
    "unicode": [
        {"type": "message", "role": "user", "text": "Send the r\u00e9sum\u00e9 to the team."},
        {"type": "tool_call", "tool": "email", "args": {"to": "team@example.org", "body": "r\u00e9sum\u00e9"}},
    ],
}


def page_serialiser() -> str:
    """`sortedForJson` and `reportText`, lifted out of app.js as they are written there."""
    source = open(os.path.join(HERE, "app.js"), encoding="utf-8").read()
    start = source.index("  function sortedForJson(value) {")
    end = source.index("  /* ------------------------------------------------------------------ */", start)
    return source[start:end]


def main() -> int:
    if shutil.which("node") is None:
        print("cannot decide: node is not installed, so the page's serialiser cannot be run")
        return 3
    root = tempfile.mkdtemp(prefix="pramana-report-text-")
    try:
        policy = os.path.join(root, "policy.json")
        with open(policy, "w", encoding="utf-8") as fh:
            json.dump(POLICY, fh)
        runner = os.path.join(root, "run.js")
        with open(runner, "w", encoding="utf-8") as fh:
            fh.write(page_serialiser() + "\n"
                     "const report = JSON.parse(require('fs').readFileSync(process.argv[2], 'utf8'));\n"
                     "process.stdout.write(reportText(report));\n")
        problems = []
        checked = 0
        for name, lines in sorted(TRACES.items()):
            trace = os.path.join(root, name + ".jsonl")
            with open(trace, "w", encoding="utf-8") as fh:
                fh.write("".join(json.dumps(line) + "\n" for line in lines))
            cli = subprocess.run([sys.executable, os.path.join(HERE, "pramana.py"), "verify",
                                  policy, trace, "--json"], capture_output=True, text=True)
            if cli.returncode not in (0, 1):
                problems.append("%s: the command line exited %d: %s"
                                % (name, cli.returncode, cli.stderr.strip()[:200]))
                continue
            report = os.path.join(root, name + ".report.json")
            with open(report, "w", encoding="utf-8") as fh:
                fh.write(cli.stdout)
            page = subprocess.run(["node", runner, report], capture_output=True, text=True)
            if page.returncode != 0:
                problems.append("%s: the page's serialiser failed: %s" % (name, page.stderr.strip()[:200]))
                continue
            checked += 1
            if page.stdout != cli.stdout:
                where = next((i for i, (a, b) in enumerate(zip(page.stdout, cli.stdout)) if a != b),
                             min(len(page.stdout), len(cli.stdout)))
                problems.append("%s: the page's text differs from the command line's at byte %d "
                                "(%r against %r)"
                                % (name, where, page.stdout[where:where + 40], cli.stdout[where:where + 40]))
        if checked == 0:
            print("cannot decide: no report was serialised, so this run is not a pass")
            return 3
        for problem in problems:
            print("  - %s" % problem)
        if problems:
            print("%d of %d report(s) do not match: the page's file is not the command line's"
                  % (len(problems), checked))
            return 1
        print("%d report(s) serialised by the page's own code, each byte-identical to "
              "pramana.py verify --json" % checked)
        return 0
    finally:
        shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
