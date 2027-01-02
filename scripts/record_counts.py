#!/usr/bin/env python3
"""Re-record the test count, and nothing else.

`results/measurement.json` holds two kinds of fact with different production requirements: counts,
which any run can produce, and timings, which need a quiet box (the load gate refuses a recording
taken above the recorded spread, and a timing taken under load is about the machine, not the code).

Because they lived in one file, adding a single test forced a full re-measure - and a full
re-measure cannot always run: on 2027-01-02 the box refused it on load, and when the load dropped the
run was killed by the caller's time limit after it had already written a load-inflated 46.9 ms
against a recorded 33.2 ms. The count was blocked by a measurement that only a quiet machine can
make.

So this rewrites `tests` and nothing else: the timings keep the date they were taken, and the count
carries its own `taken`, so a reader can tell which run produced which number. No load gate: a count
does not depend on the machine.

    python3 scripts/record_counts.py            # re-record, then say what changed
    python3 scripts/record_counts.py --check    # exit 1 when the record disagrees with the suite
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RECORD = os.path.join(HERE, "results", "measurement.json")


def suite() -> dict:
    """The suite, counted the same way measure.py counts it."""
    import re
    try:
        run = subprocess.run([sys.executable, "-m", "unittest", "discover",
                              "-s", os.path.join(HERE, "tests")],
                             cwd=HERE, capture_output=True, text=True, timeout=600)
    except (OSError, subprocess.SubprocessError) as exc:
        return {"count": 0, "passed": False, "error": str(exc)}
    match = re.search(r"Ran (\d+) tests?", run.stderr)
    return {"count": int(match.group(1)) if match else 0, "passed": run.returncode == 0}


def write(document: dict, path: str) -> None:
    """Write beside the record and rename over it: a killed run must not leave half a file."""
    directory = os.path.dirname(path)
    handle, temporary = tempfile.mkstemp(dir=directory, prefix=".counts-", suffix=".json")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(document, indent=2) + "\n")
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true",
                        help="report whether the record agrees with the suite, writing nothing")
    args = parser.parse_args(argv)

    with open(RECORD, encoding="utf-8") as fh:
        document = json.load(fh)
    found = suite()
    recorded = document.get("tests") or {}
    if args.check:
        if recorded.get("count") == found["count"] and recorded.get("passed") == found["passed"]:
            print("ok    the record's test count is the suite's (%d)" % found["count"])
            return 0
        print("FAIL the record says %s tests (passed=%s), the suite ran %d (passed=%s)"
              % (recorded.get("count"), recorded.get("passed"), found["count"], found["passed"]))
        return 1
    if found["count"] == 0:
        print("REFUSED the suite reported no count, so the record was not written", file=sys.stderr)
        return 1
    was = recorded.get("count")
    document["tests"] = dict(found,
                             taken=datetime.datetime.now(datetime.timezone.utc)
                             .strftime("%Y-%m-%dT%H:%M:%SZ"))
    write(document, RECORD)
    print("recorded %d test(s) (was %s); the timings keep the date they were taken (%s)"
          % (found["count"], was, document.get("generated", "unknown")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
