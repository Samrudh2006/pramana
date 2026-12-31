#!/usr/bin/env python3
"""Run hero.js against a stub DOM, so a change to it cannot reach the page unexecuted.

Every other guard here reads a file. This one runs the page's script: a change that throws on
the first frame passes all of them, and passes `node --check` as well, because a ReferenceError
is a runtime error and not a syntax one. A patch that removed a helper its own draw() called
did exactly that - the static SVG underneath covers for the canvas, so the page looked correct
and the animation was simply gone.

    python3 scripts/check_hero_script.py            # exit 0 when the script draws a frame
    python3 scripts/check_hero_script.py FILE       # the same, for another copy

node is needed to run it. A gate that cannot run is not a pass, so a missing node is exit 3
(cannot decide), never 2: 2 belongs to argparse and to nothing else
with a sentence saying so rather than a quiet skip.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    node = shutil.which("node")
    if not node:
        # 3, not 2: the question could not be asked, and 2 belongs to argparse alone - a wrapper that
        # tests rc == 2 would read this as its own bad invocation
        print("node is not installed, so hero.js could not be run: install node to run this gate",
              file=sys.stderr)
        return 3
    smoke = os.path.join(HERE, "scripts", "hero-runtime-test.js")
    target = argv[0] if argv else os.path.join(HERE, "hero.js")
    if not os.path.exists(target):
        print("no such file: %s" % target, file=sys.stderr)
        return 2
    result = subprocess.run([node, smoke, target], capture_output=True, text=True)
    # the harness prints one JSON document, indented, so the whole of stdout is parsed rather
    # than its last line - a line-based read of an indented document is "}" and nothing else
    report = {}
    try:
        report = json.loads((result.stdout or "").strip())
    except ValueError:
        report = {}
    if result.returncode != 0 or report.get("verdict") != "DRAWS A FRAME":
        print("hero.js did not draw a frame: %s" % (report.get("threw") or (result.stderr or "").strip()[:300]))
        return 1
    # the invariants, printed rather than assumed: two buffers built once, one LINES draw of the
    # eighteen vertices the elbows need, and a pulse parameter that runs 0 to 1 in order
    print("hero.js runs and draws: %d buffer(s), %d draw(s), mode %s, %d vertices, aT %s..%s monotonic %s"
          % (report.get("buffers_created", 0), report.get("draw_calls", 0), report.get("modes"),
             report.get("last_count", 0), report.get("segT_first"), report.get("segT_last"),
             report.get("segT_monotonic")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
