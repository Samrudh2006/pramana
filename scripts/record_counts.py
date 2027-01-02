#!/usr/bin/env python3
"""Record the suite's test count, and nothing else, so a test-only change is recordable anywhere.

measure.py writes every figure in results/measurement.json, timings included, and a timing needs a quiet
box: its load gate refuses on a busy one, and a run that gets through writes a number about the load
rather than about the code. So a change that only moves the test count - adding a test, fixing a test
file's name - had no writer that could run anywhere a lane works, and its landing was blocked behind a
measurement it does not affect.

This writes the one figure that does not depend on the box: the count, the pass, and when it was taken.
Everything else in the record is left exactly as measure.py wrote it, and its date is not touched.

    python3 scripts/record_counts.py           # rewrite the count from a real run
    python3 scripts/record_counts.py --check   # exit 1 when the record disagrees with the suite
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RECORD = os.path.join(ROOT, "results", "measurement.json")


def run_suite() -> tuple:
    done = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-q"],
                          cwd=ROOT, capture_output=True, text=True)
    match = re.search(r"Ran (\d+) test", done.stderr or "")
    if not match:
        raise SystemExit("record_counts: the suite did not report a count: %s"
                         % (done.stderr or done.stdout)[-500:])
    return int(match.group(1)), done.returncode == 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true",
                        help="do not write; exit 1 when the record disagrees with the suite")
    args = parser.parse_args(argv)
    count, passed = run_suite()
    with open(RECORD, encoding="utf-8") as handle:
        record = json.load(handle)
    tests = record.get("tests") or {}
    recorded = tests.get("count")
    if args.check:
        if recorded != count:
            print("record_counts: the suite ran %d and results/measurement.json records %s"
                  % (count, recorded), file=sys.stderr)
            return 1
        print("record_counts: %d test(s), the count the record carries" % count)
        return 0
    if recorded == count and tests.get("passed") == passed:
        print("record_counts: %d test(s), unchanged" % count)
        return 0
    tests["count"] = count
    tests["passed"] = passed
    tests["taken"] = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    record["tests"] = tests
    with open(RECORD, "w", encoding="utf-8") as handle:
        json.dump(record, handle, indent=2, sort_keys=False)
        handle.write("\n")
    print("record_counts: %s -> %d test(s), passed=%s; every other figure and its date untouched"
          % (recorded, count, passed))
    return 0


if __name__ == "__main__":
    sys.exit(main())
