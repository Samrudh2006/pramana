#!/usr/bin/env python3
"""The corpus must be what the generator writes, byte for byte.

The labelled corpus is published evidence: "10 of 10 planted caught, 8 of 8 normal
clean" is a claim about these files. A generator that no longer reproduces them is
worse than no generator, because the next person to run it silently changes the
corpus the claim was measured on - which is exactly what happened here: the shipped
policy carried a `max_repeats` the generator did not write, and regenerating dropped
the retry-storm trace from caught to missed.

    python3 scripts/check_scenarios_reproduce.py

Exit 1 names every file that differs, and the fix is to change the generator rather
than the generated files.
"""

from __future__ import annotations

import filecmp
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
COMMITTED = os.path.join(HERE, "scenarios")


def files(root: str) -> set[str]:
    found = set()
    for base, _dirs, names in os.walk(root):
        for name in names:
            found.add(os.path.relpath(os.path.join(base, name), root))
    return found


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="pramana-scenarios-") as temp:
        env = dict(os.environ, PRAMANA_SCENARIO_ROOT=temp)
        made = subprocess.run([sys.executable, os.path.join(HERE, "gen_scenarios.py")],
                              cwd=HERE, env=env, capture_output=True, text=True)
        if made.returncode != 0:
            print("gen_scenarios.py failed: %s" % (made.stderr.strip() or made.stdout.strip()))
            return 1
        generated = files(temp)
        committed = files(COMMITTED)
        problems = []
        for name in sorted(committed - generated):
            problems.append("%s is committed and the generator does not write it" % name)
        for name in sorted(generated - committed):
            problems.append("%s is generated and not committed" % name)
        for name in sorted(generated & committed):
            if not filecmp.cmp(os.path.join(temp, name), os.path.join(COMMITTED, name), shallow=False):
                problems.append("%s differs from what the generator writes" % name)
        if problems:
            for problem in problems:
                print("  - %s" % problem)
            print("the corpus is not what gen_scenarios.py writes: change the generator, not the files")
            return 1
        print("corpus matches the generator: %d file(s)" % len(generated))
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
