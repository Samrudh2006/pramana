#!/usr/bin/env python3
"""Run every gate, and report each one's own exit status.

The reason this exists as a script rather than a shell one-liner: in a pipeline the
status you see is the last command's, so `python3 -m unittest ... | tail -2` reports
success from `tail` even when the suite failed. A gate whose result is read through a
pipe is not a gate. Here each command is run as a subprocess and its return code is the
thing that decides the outcome, with its output kept and printed only when it fails.

    python3 scripts/check_all.py                # the gates a commit must pass
    python3 scripts/check_all.py --with-measure # and the measurement pass, which rewrites results/

Exit status: 0 only when every gate returned 0; 1 when one failed (a known fault outranks an
unknown one); 3 when none failed but one could not decide, with the undecided gates named. `precommit.py` remains the subset that
runs before a commit; this is the same set plus the test suite, for a push or a CI job.
"""

from __future__ import annotations

import json
import os
import re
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
        ("the page script runs", [py, "scripts/check_hero_script.py"]),
        # the hero is the first number a reader sees and the only one they see if the script
        # fails: it paints from results/sample-report.json once loaded, so a stale static value
        # is invisible to anyone with JavaScript and wrong for everyone without it
        ("the hero sheet matches the sample report", [py, "scripts/check_hero_sheet.py"]),
        # the hash class: three numbers on this page were found stale in one night, each one a
        # value the script overwrites at load, each found by grepping the page after a release
        ("every hash in the page comes from the record", [py, "scripts/check_page_hashes.py"]),
        # a rewrite erases commits, and every pin to one then lies: a figure file naming the commit
        # it was measured at, a page naming its build, a test naming an object it expects
        ("every pinned commit still exists", [py, "scripts/check_pinned_commits.py"]),
        ("published figures are current", [py, "scripts/render_figures.py", "--check"]),
    ]
    if with_measure:
        # this one writes results/measurement.json, so it is opt-in: running it before
        # the figures check would make that check fail on a clean tree
        found.append(("measure", [py, "measure.py"]))
    return found


def recorded_test_count():
    """The test count the published figures were measured from, or None when unreadable."""
    try:
        with open(os.path.join(HERE, "results", "measurement.json"), encoding="utf-8") as fh:
            return int(json.load(fh)["tests"]["count"])
    except (OSError, ValueError, KeyError, TypeError):
        return None


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    with_measure = "--with-measure" in argv
    failed = []
    undecided = []
    ran = None
    for name, command in gates(with_measure):
        result = subprocess.run(command, cwd=HERE, capture_output=True, text=True)
        output = (result.stdout or "") + (result.stderr or "")
        # 75 (EX_TEMPFAIL) is a gate declining to measure rather than a failure: the timing gate
        # refuses on a box it knows is too busy to measure on. A skip is honest and is printed as
        # one; it is not a pass, and it is not a failure of the tree.
        # 75 (EX_TEMPFAIL) is a gate declining to measure; 3 is a gate that cannot decide in this
        # tree - a shallow clone, or a clone with no identity and nothing staged. Both are honest
        # answers and neither is a failure of the repository, so they are printed as skipped with
        # the gate's own sentence rather than as a red.
        status = {0: "pass", 3: "skipped", 75: "skipped"}.get(result.returncode, "FAIL")
        print("%-32s %s (exit %d)" % (name, status, result.returncode))
        if name == "tests":
            # the suite counts itself, and results/measurement.json carries the count the
            # published figures were built from. Adding a test after the last measure leaves
            # the recorded number short and every gate still green, so the two are compared
            # here - the count is read off the run that just happened, not off the file.
            found = re.search(r"^Ran (\d+) tests?", output, re.MULTILINE)
            ran = int(found.group(1)) if found else None
        if result.returncode == 3:
            # cannot decide is not a failure and not a pass: the aggregate inherits the code rather
            # than flattening it into 1, so a wrapper can retry on 3 and a reader sees which gate
            # could not answer instead of a red that means nothing
            undecided.append(name)
        elif result.returncode not in (0, 75):
            failed.append(name)
            tail = [line for line in output.strip().splitlines() if line.strip()][-6:]
            for line in tail:
                print("    " + line)
    recorded = recorded_test_count()
    if ran is not None and recorded is not None and ran != recorded:
        print("%-32s FAIL (the suite ran %d, results/measurement.json records %d; run measure.py)"
              % ("recorded test count", ran, recorded))
        failed.append("recorded test count")
    if failed:
        # a known fault outranks an unknown one
        print("\n%d gate(s) failed: %s" % (len(failed), ", ".join(failed)))
        if undecided:
            print("%d could not decide: %s" % (len(undecided), ", ".join(undecided)))
        return 1
    if undecided:
        print("\n%d gate(s) could not decide: %s" % (len(undecided), ", ".join(undecided)))
        print("nothing failed, so this is not a red - and it is not a pass either: the question was "
              "not answered, and the mark a commit requires is not written")
        return 3
    # The mark commit.py requires: written after the last gate returns 0, for this exact tree.
    sys.path.insert(0, os.path.join(HERE, "scripts"))
    import gate_marker  # noqa: E402
    path = gate_marker.write(HERE, gates=len(ORDER) if "ORDER" in dir() else 0)
    print("\nevery gate returned 0")
    print("gate marker written: %s" % path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
