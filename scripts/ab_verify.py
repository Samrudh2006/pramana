#!/usr/bin/env python3
"""Time the verifier before and after a change, interleaved on the same trace.

The load figures move between bursts on a shared machine - 30.0 to 35.9 ms on the same
20,000-event trace within a minute - so a before-run and an after-run are not a
comparison. This runs both versions alternately, old, new, new, old, and compares the
medians, which cancels the drift instead of measuring it.

    python3 scripts/ab_verify.py --old HEAD
    python3 scripts/ab_verify.py --old v1.7.6 --scale 100000 --runs 11

`--old` is any git ref; its pramana.py is read out of git, so the comparison does not
need a second checkout. Both versions run on the same generated trace and the same
derived policy.
"""

from __future__ import annotations

import argparse
import importlib.util
import os
import statistics
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

import measure  # noqa: E402


def load(path: str, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def time_once(module, policy, events) -> float:
    started = time.perf_counter()
    module.verify(policy, events)
    return (time.perf_counter() - started) * 1000


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--old", default="HEAD", help="git ref whose pramana.py is the 'before'")
    ap.add_argument("--scale", type=int, default=20000, help="events in the generated trace")
    ap.add_argument("--seed", type=int, default=1234)
    ap.add_argument("--runs", type=int, default=9, help="timed runs of each version")
    args = ap.parse_args()

    result = subprocess.run(["git", "-C", HERE, "show", "%s:pramana.py" % args.old],
                            capture_output=True, text=True)
    if result.returncode != 0:
        # the object is absent, not the invocation wrong: cannot decide
        print("cannot read pramana.py at %s: %s" % (args.old, result.stderr.strip()))
        return 3
    root = tempfile.mkdtemp(prefix="pramana-ab-")
    old_path = os.path.join(root, "pramana_old.py")
    with open(old_path, "w", encoding="utf-8") as fh:
        fh.write(result.stdout)
    old = load(old_path, "pramana_old")
    new = load(os.path.join(HERE, "pramana.py"), "pramana_new")

    events = measure.generate_trace(args.scale, seed=args.seed)
    policy = measure.derived_policy(events)
    before, after = [], []
    for round_number in range(max(1, args.runs)):
        order = ((old, before), (new, after)) if round_number % 2 == 0 else ((new, after), (old, before))
        for module, samples in order:
            samples.append(time_once(module, policy, events))
    before_median = statistics.median(before)
    after_median = statistics.median(after)
    change = 100 * (after_median - before_median) / before_median if before_median else 0.0
    print("%d events, %d runs each, interleaved" % (args.scale, args.runs))
    print("  %s   %.1f ms median, range %.1f-%.1f" % (args.old, before_median, min(before), max(before)))
    print("  working tree  %.1f ms median, range %.1f-%.1f" % (after_median, min(after), max(after)))
    print("  %+.1f%% (%s)" % (change, "faster" if change < 0 else "slower"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
