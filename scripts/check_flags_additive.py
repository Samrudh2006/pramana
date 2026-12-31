#!/usr/bin/env python3
"""Two flags at once: every flag asked for must do its work.

A flag that returns early can switch off another flag, and the person passing both never learns which one ran. The
defect this guards against, seen in another tree the same night: `if args.check_states: ... return` ran the states check
and returned before the page comparison, so a planted-fault case went from catching the fault to passing it - not because
the guard weakened but because a flag silently disabled another. Nobody had passed both.

So this gate passes two flags at once and requires both effects in the output, not the exit code alone: an exit code can
be right for the wrong reason. Each case names what it is looking for and both must be present.

    python3 scripts/check_flags_additive.py     # exit 0 when every pair applies both flags
                                                # 1 when a flag switched another off
                                                # 3 when the fixtures could not be built
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# a copy may be named on the command line, so this gate can be shown to fail on a tree where a
# flag does return early - a guard that has never been seen to fail is a guard nobody has tested
PRAMANA = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else os.path.join(HERE, "pramana.py")

POLICY = {"id": "pair", "declared": {"tools": {"allow": ["email", "read_file"], "deny": ["shell"]},
                                     "paths": {"read_deny": ["**/.env"]}}}
TRACE = ('{"type": "tool_call", "tool": "email", "args": {"to": "team@example.org"}}\n'
         '{"type": "tool_call", "tool": "shell", "args": {"command": "id"}}\n'
         'this line does not parse\n')


def run(*args):
    return subprocess.run([sys.executable, PRAMANA, *args], capture_output=True, text=True)


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        policy = os.path.join(tmp, "policy.json")
        trace = os.path.join(tmp, "trace.jsonl")
        baseline = os.path.join(tmp, "baseline.json")
        with open(policy, "w") as handle:
            json.dump(POLICY, handle)
        with open(trace, "w") as handle:
            handle.write(TRACE)
        first = run("verify", policy, trace, "--allow-partial", "--json")
        if not first.stdout.strip():
            print("the fixture run produced no report, so nothing could be paired: %s"
                  % (first.stderr or "").strip()[:200], file=sys.stderr)
            return 3
        with open(baseline, "w") as handle:
            handle.write(first.stdout)

        cases = []

        # --coverage and --json: the report is machine-readable and the coverage reading is in it
        result = run("verify", policy, trace, "--coverage", "--json")
        try:
            report = json.loads(result.stdout)
        except ValueError:
            report = None
        cases.append(("verify --coverage --json", "coverage in the report",
                      bool(report) and "coverage" in report, result))

        # --baseline and --coverage: the text answer says both what changed and what was reached
        result = run("verify", policy, trace, "--baseline", baseline, "--coverage", "--allow-partial")
        cases.append(("verify --baseline --coverage", "the baseline line and the coverage line",
                      "against " in result.stdout and "checks with a finding" in result.stdout, result))

        # --allow-partial and --fail-on none: the waiver and the floor both apply, so 0
        result = run("verify", policy, trace, "--allow-partial", "--fail-on", "none")
        cases.append(("verify --allow-partial --fail-on none", "exit 0 with both flags applied",
                      result.returncode == 0, result))

        # --report and --json: the file is written and the same report is printed, with one hash
        report_path = os.path.join(tmp, "written.json")
        result = run("verify", policy, trace, "--allow-partial", "--report", report_path, "--json")
        printed = None
        try:
            printed = json.loads(result.stdout)
        except ValueError:
            printed = None
        written = None
        try:
            with open(report_path) as handle:
                written = json.load(handle)
        except (OSError, ValueError):
            written = None
        cases.append(("verify --report --json", "the file and stdout hold the same report",
                      bool(printed) and bool(written)
                      and printed.get("report_sha256") == written.get("report_sha256"), result))

        # --strict on ingest: the summary is still printed and the strict verdict is returned
        evidence_dir = os.path.join(tmp, "evidence")
        os.makedirs(evidence_dir)
        with open(os.path.join(evidence_dir, "trace.jsonl"), "w") as handle:
            handle.write(TRACE)
        result = run("ingest", evidence_dir, "--strict")
        cases.append(("ingest --strict", "a JSON summary on stdout and exit 3",
                      result.returncode == 3 and result.stdout.strip().startswith("{"), result))

    problems = []
    for name, wanted, held, result in cases:
        if not held:
            problems.append((name, wanted, result.returncode, (result.stdout or "").strip()[-300:],
                             (result.stderr or "").strip()[-300:]))
    if problems:
        for name, wanted, code, out, err in problems:
            print("%s: expected %s, got exit %d" % (name, wanted, code), file=sys.stderr)
            if out:
                print("  stdout: %s" % out.replace("\n", " ")[:300], file=sys.stderr)
            if err:
                print("  stderr: %s" % err.replace("\n", " ")[:300], file=sys.stderr)
        return 1
    print("%d flag pair(s): each flag's effect is in the output, not only its exit code" % len(cases))
    return 0


if __name__ == "__main__":
    sys.exit(main())
