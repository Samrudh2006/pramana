#!/usr/bin/env python3
"""Run every gate, and report each one's own exit status.

The reason this exists as a script rather than a shell one-liner: in a pipeline the
status you see is the last command's, so `python3 -m unittest ... | tail -2` reports
success from `tail` even when the suite failed. A gate whose result is read through a
pipe is not a gate. Here each command is run as a subprocess and its return code is the
thing that decides the outcome, with its output kept and printed only when it fails.

    python3 scripts/check_all.py                # the gates a commit must pass
    python3 scripts/check_all.py --with-measure # and the measurement pass, which rewrites results/

Exit status is 0 only when every gate returned 0. `precommit.py` remains the subset that
runs before a commit; this is the same set plus the test suite, for a push or a CI job.
"""

from __future__ import annotations

import os
import subprocess
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def gates(with_measure: bool) -> list[tuple[str, list[str]]]:
    py = sys.executable
    found = [
        ("tests", [py, "-m", "unittest", "discover", "-s", "tests"]),
        ("labelled corpus", [py, "pramana.py", "scenarios"]),
        ("shipped policy lints", [py, "pramana.py", "lint", "scenarios/policy.json"]),
        ("corpus matches its generator", [py, "scripts/check_scenarios_reproduce.py"]),
        ("asset key names this build", [py, "scripts/check_asset_version.py"]),
        ("load spread within its recorded range", [py, "scripts/check_load_spread.py"]),
        ("page examples the CLI reproduces", [py, "scripts/check_example_hashes.py"]),
        ("published figures are current", [py, "scripts/render_figures.py", "--check"]),
    ]
    if with_measure:
        # this one writes results/measurement.json, so it is opt-in: running it before
        # the figures check would make that check fail on a clean tree
        found.append(("measure", [py, "measure.py"]))
    return found


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    with_measure = "--with-measure" in argv
    failed = []
    for name, command in gates(with_measure):
        result = subprocess.run(command, cwd=HERE, capture_output=True, text=True)
        output = (result.stdout or "") + (result.stderr or "")
        status = "pass" if result.returncode == 0 else "FAIL"
        print("%-32s %s (exit %d)" % (name, status, result.returncode))
        if result.returncode != 0:
            failed.append(name)
            tail = [line for line in output.strip().splitlines() if line.strip()][-6:]
            for line in tail:
                print("    " + line)
    if failed:
        print("\n%d gate(s) failed: %s" % (len(failed), ", ".join(failed)))
        return 1
    print("\nevery gate returned 0")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
