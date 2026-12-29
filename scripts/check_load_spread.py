#!/usr/bin/env python3
"""Fail when a timed run of the load traces lands outside the spread already recorded.

The published load figure is a median of timed runs with its range beside it, and
`results/measurement.json` keeps every sample. That fixes the number's shape, not its
drift: a later run could come back far slower - a busier machine, a slower interpreter,
a regression in the verifier - and the honest-looking way to publish it would be to
re-run `measure.py` and commit whatever came out, which is a quiet rewrite of a number a
reader was told is measured.

So this gate re-times both traces and compares the median it gets with the fastest and
slowest samples already recorded. Inside that spread is a normal machine; outside it the
number on the page is no longer the number the code produces, and someone has to look at
why. Re-recording is deliberate: run `python3 measure.py`, read the new spread, commit it
with the change that caused it.

    python3 scripts/check_load_spread.py
    python3 scripts/check_load_spread.py --runs 9 --measurement results/measurement.json
"""

from __future__ import annotations

import argparse
import json
import os
import statistics
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

import measure  # noqa: E402
import pramana  # noqa: E402


def median_milliseconds(policy, events, runs: int) -> float:
    samples = []
    for _ in range(max(1, runs)):
        timing, _violations = measure.timed_runs(policy, events, 1)
        samples.append(timing["milliseconds"])
    return statistics.median(samples)


def check(measurement: dict, runs: int) -> tuple[list[str], list[str]]:
    problems = []
    lines = []
    load = measurement.get("load") or {}
    for key, label in (("", "20,000"), ("larger", "100,000")):
        block = load.get(key) if key else load
        if not block or "fastest_milliseconds" not in block:
            problems.append("%s events: %s carries no recorded spread, so there is nothing to hold a run to"
                            % (label, "results/measurement.json"))
            continue
        scale = block.get("events") or 0
        seed = block.get("seed", 1234) if not key else 99
        events = measure.generate_trace(scale, seed=seed)
        policy = measure.derived_policy(events)
        median = median_milliseconds(policy, events, runs)
        fastest = block["fastest_milliseconds"]
        slowest = block["slowest_milliseconds"]
        lines.append("%s events: median %.1f ms over %d runs, recorded spread %s-%s ms"
                     % (label, median, runs, fastest, slowest))
        if median < fastest or median > slowest:
            problems.append("%s events: median %.1f ms is outside the recorded spread %s-%s ms "
                            "(recorded on %s); re-time and commit the new spread deliberately if this is real"
                            % (label, median, fastest, slowest,
                               block.get("machine") or load.get("machine", "an unrecorded machine")))
    return problems, lines


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--measurement", default=os.path.join(HERE, "results", "measurement.json"))
    ap.add_argument("--runs", type=int, default=5, help="timed runs per trace in this check")
    args = ap.parse_args()
    try:
        with open(args.measurement, encoding="utf-8") as fh:
            measurement = json.load(fh)
    except OSError:
        print("cannot read %s" % args.measurement)
        return 1
    except ValueError as exc:
        print("%s is not JSON: %s" % (args.measurement, exc))
        return 1
    problems, lines = check(measurement, args.runs)
    for line in lines:
        print(line)
    for problem in problems:
        print("  - " + problem)
    print("load spread: %d trace(s) timed, %d problem(s)" % (len(lines), len(problems)))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
