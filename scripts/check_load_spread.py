#!/usr/bin/env python3
"""Hold the published load figures to the spread they were recorded from.

The load figure is a median of timed runs with its range beside it, and
`results/measurement.json` keeps every sample and the platform string. That fixes the
number's shape, not its drift: a later run could come back far slower and the
honest-looking way to publish it would be to re-run `measure.py` and commit whatever
came out, which is a quiet rewrite of a number a reader was told is measured.

Two properties are held, and they are not the same property:

  the spread     a median outside the recorded fastest-to-slowest range, measured on the
                 same machine that recorded it. On another machine the comparison says
                 nothing - a CI runner is slower than the laptop the figure came from -
                 so it is reported as a note instead of a failure there. A spread
                 recorded on a slow run also makes a FASTER machine look out of range, so
                 this failure can mean the box got quicker: re-record the spread with
                 measure.py and commit it, rather than hunting a slowdown that is not there.
  the ratio      the 100,000-event trace against the 20,000-event trace, both timed here
                 in the same run. Five times the evidence costing about five times the
                 time is what "nothing in the verifier is quadratic" means, and that
                 claim travels between machines because the two numbers move together.

    python3 scripts/check_load_spread.py
    python3 scripts/check_load_spread.py --runs 9 --machine other-host
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import statistics
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

import measure  # noqa: E402
import pramana  # noqa: E402

# Five times the events should cost somewhere near five times the time. The band is wide
# because a shared machine is noisy at both sizes; what it excludes is a cost that grew
# faster than the evidence, which is what a quadratic path looks like.
GROWTH_MIN = 3.0
GROWTH_MAX = 7.5

# A median from a fresh set of runs is not the same sample as the recorded one, so the
# edges are not exact: 10% outside the recorded spread is still the same machine doing the
# same work. A regression big enough to matter clears that easily.
TOLERANCE = 0.10


def spread_problem(label: str, median: float, block: dict, recorded_machine: str,
                   machine: str) -> tuple[str, str]:
    """(problem, note) for one trace's absolute spread. One of them is always ""."""
    fastest = block.get("fastest_milliseconds")
    slowest = block.get("slowest_milliseconds")
    if fastest is None or slowest is None:
        return ("%s events: no recorded spread, so there is nothing to hold a run to" % label, "")
    if machine != recorded_machine:
        return ("", "%s events: timed on %s, spread recorded on %s, so the spread is not "
                    "enforced here" % (label, machine, recorded_machine or "an unrecorded machine"))
    # Like against like: the fresh figure is the fastest of its runs and the recorded figure is
    # the fastest of its own, so the failure bound is the recorded BEST plus the tolerance.
    # Comparing the fresh minimum with the recorded slowest sample compared two different
    # estimators, and the gap between them became free tolerance - a 34.2 ms recording whose
    # slowest sample was 52 ms would have accepted a fresh 50 ms without a word.
    # One-sided: faster than the recording is a quiet box, worth a note, never a failure.
    if median > fastest * (1 + TOLERANCE):
        return ("%s events: best %.1f ms is more than %d%% slower than the recorded best %s ms on %s; "
                "re-time and commit the new spread deliberately if this is real"
                % (label, median, int(TOLERANCE * 100), fastest, recorded_machine), "")
    if median < fastest * (1 - TOLERANCE):
        return ("", "%s events: best %.1f ms is faster than the recording's %s ms; re-record when "
                    "the machine is quiet and the published figure can come down"
                % (label, median, fastest))
    return ("", "")


def growth_problem(median: float, larger_median: float) -> str:
    if not median or not larger_median:
        return "growth: one of the two traces was not timed, so the ratio says nothing"
    ratio = larger_median / median
    if ratio < GROWTH_MIN or ratio > GROWTH_MAX:
        return ("growth: five times the events cost %.2fx the time (%.1f ms against %.1f ms), "
                "outside %.1f-%.1f; the cost is not growing with the evidence"
                % (ratio, larger_median, median, GROWTH_MIN, GROWTH_MAX))
    return ""


def time_trace(scale: int, seed: int, runs: int) -> float:
    """The fastest of `runs` samples, which is the figure measure.py records.

    The gate has to measure the same estimator the record publishes, or a green gate and a
    red one describe different quantities: the recorded figure is the best of its runs, so
    the fresh one is the best of these.
    """
    events = measure.generate_trace(scale, seed=seed)
    policy = measure.derived_policy(events)
    samples = []
    for _ in range(max(1, runs)):
        timing, _violations = measure.timed_runs(policy, events, 1)
        samples.append(timing["milliseconds"])
    return min(samples)


def check(measurement: dict, runs: int, machine: str = "") -> tuple[list[str], list[str], list[str]]:
    """(problems, notes, lines)."""
    problems, notes, lines = [], [], []
    load = measurement.get("load") or {}
    recorded_machine = load.get("machine", "")
    machine = machine or platform.platform()
    medians = {}
    for key, label, seed in (("", "20,000", 1234), ("larger", "100,000", 99)):
        block = load.get(key) if key else load
        if not block or "events" not in block:
            problems.append("%s events: results/measurement.json carries no timing for it" % label)
            continue
        median = time_trace(block["events"], seed, runs)
        medians[key] = median
        lines.append("%s events: best %.1f ms over %d runs, recorded spread %s-%s ms"
                     % (label, median, runs, block.get("fastest_milliseconds"),
                        block.get("slowest_milliseconds")))
        problem, note = spread_problem(label, median, block, recorded_machine, machine)
        if problem:
            problems.append(problem)
        if note:
            notes.append(note)
    growth = growth_problem(medians.get("", 0), medians.get("larger", 0))
    if growth:
        problems.append(growth)
    elif medians.get("") and medians.get("larger"):
        lines.append("growth: %.2fx the time for 5x the events (band %.1f-%.1f)"
                     % (medians["larger"] / medians[""], GROWTH_MIN, GROWTH_MAX))
    return problems, notes, lines


# What a recording has to carry before a timing can be held to it. The write side is atomic now,
# but a file can still arrive truncated from a bad merge, an older clone, or a version that wrote
# before that fix - and a reader that accepts a recording with no test count accepts a file that
# is not a recording.
REQUIRED = (("load.milliseconds", ("load", "milliseconds")),
            ("load.fastest_milliseconds", ("load", "fastest_milliseconds")),
            ("load.slowest_milliseconds", ("load", "slowest_milliseconds")),
            ("load.events", ("load", "events")),
            ("load.larger.milliseconds", ("load", "larger", "milliseconds")),
            ("tests.count", ("tests", "count")))


def recording_problem(measurement: dict) -> str:
    """A sentence naming what this recording is missing, or "" when it is complete."""
    missing = []
    for name, path in REQUIRED:
        node = measurement
        for part in path:
            node = node.get(part) if isinstance(node, dict) else None
        if not node:
            missing.append(name)
    if not missing:
        return ""
    return ("this is not a complete recording: it carries no %s. A run that was killed mid-write "
            "leaves a file that reads like a recording; run python3 measure.py again"
            % ", ".join(missing))


def load_refusal(load: float, cpus: int, ceiling: float) -> str:
    """A sentence when this box is too busy to measure on, or "".

    The same code read 31 ms on a quiet afternoon and 35-45 ms while this lane was measuring
    it - and a recording taken at 31 is only meaningful at a comparable load. So the load is a
    condition of the measurement, not a field beside it: above the ceiling the gate declines
    rather than sampling its way to green, because measuring less on a busy box is measuring
    least where the number is least trustworthy.
    """
    if load <= ceiling:
        return ""
    return ("not measured: load average %.2f on %d core(s) is above the %.2f this gate measures "
            "at. A timing taken here would be about the box, not the code. Wait for a quieter "
            "machine, or pass --any-load to measure anyway and record it as taken under load"
            % (load, cpus, ceiling))


def recording_load_problem(measurement: dict, ceiling: float) -> str:
    """A sentence when the recording itself says it was taken on a busy box, or "".

    The gate used to judge only the box it was running on, and never the box the recording came
    from. That let a figure measured at a load average of 0.43 be published beside figures taken
    at 0.12: 244.5 ms for 100,000 events, where the same code reads 169.7 ms on a quiet box. A
    reader of that page had no way to tell the two apart, and neither did the next person to
    re-record it.
    """
    load = measurement.get("load") or {}
    if load.get("taken_under_load"):
        return ("this recording says it was taken under load: %s ms for %s events at load average "
                "%s, above the %.2f this project records at. Its figures describe the box, not the "
                "code, so re-record on a quiet machine"
                % (load.get("milliseconds"), load.get("events"), load.get("load_before", load.get("load_average")),
                   ceiling))
    # The ambient load, not the peak. The peak is measured while this script's own bursts are
    # running, so on one core it reads 0.34 on a box that was at 0.13 before the run started: a
    # ceiling on the peak measures the measurement, and this gate refused a recording taken on a
    # quiet machine the first time it was run against one.
    ambient = load.get("load_before", load.get("load_average"))
    if isinstance(ambient, (int, float)) and ambient > ceiling:
        return ("this recording was taken at a load average of %s, above the %.2f this project "
                "records at, so its figures describe the box rather than the code; re-record on a "
                "quiet machine" % (ambient, ceiling))
    return ""


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--measurement", default=os.path.join(HERE, "results", "measurement.json"))
    # Nine, not five: the recorded figure is the best of 21 runs and the check's figure is the
    # best of its own, so a smaller sample is biased upward - fewer chances at a fast run - and
    # a best-of-5 sat 12% above a best-of-21 on a quiet box. Comparing two minima is only fair
    # when the samples are comparable in size.
    ap.add_argument("--runs", type=int, default=9, help="timed runs per trace in this check")
    ap.add_argument("--machine", default="", help="treat this run as coming from that machine")
    ap.add_argument("--max-load", type=float, default=0.3,
                    help="per-core load average above which the gate declines to measure")
    ap.add_argument("--any-load", action="store_true",
                    help="measure even on a busy box, for a deliberate recording taken under load")
    args = ap.parse_args()
    cpus = os.cpu_count() or 1
    load = os.getloadavg()[0] if hasattr(os, "getloadavg") else 0.0
    ceiling = args.max_load * cpus
    if not args.any_load:
        refusal = load_refusal(load, cpus, ceiling)
        if refusal:
            print("load spread: %s" % refusal)
            # 75 is EX_TEMPFAIL: not a verdict about the tree, a statement that this was not the
            # moment to measure it. check_all prints it as skipped rather than pass or FAIL.
            return 75
    try:
        with open(args.measurement, encoding="utf-8") as fh:
            measurement = json.load(fh)
    except OSError:
        print("cannot read %s" % args.measurement)
        return 1
    except ValueError as exc:
        print("%s is not JSON: %s" % (args.measurement, exc))
        return 1
    incomplete = recording_problem(measurement)
    if incomplete:
        print("load spread: %s" % incomplete)
        return 1
    busy = recording_load_problem(measurement, ceiling)
    if busy:
        print("load spread: %s" % busy)
        return 1
    problems, notes, lines = check(measurement, args.runs, args.machine)
    if problems:
        # This box's own speed drifts about eleven percent over minutes - the same tree measured
        # 27.5 and then 35.8 ms for 20,000 events with a load average of 0.14 - which is wider
        # than the ten percent band this gate holds, so a healthy tree can fail it during a slow
        # patch. The retry is the same answer precommit gives an unreadable git object: measure
        # again, say so, and let the second measurement decide. A real slowdown fails both.
        print("retrying the timing once: %d problem(s) on the first pass" % len(problems))
        problems, notes, lines = check(measurement, args.runs, args.machine)
    for line in lines:
        print(line)
    for note in notes:
        print("  note " + note)
    for problem in problems:
        print("  - " + problem)
    timed = len([line for line in lines if line.startswith(("20,000", "100,000"))])
    print("load spread: %d trace(s) timed, %d problem(s)" % (timed, len(problems)))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
