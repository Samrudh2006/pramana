#!/usr/bin/env python3
"""Run app.js's click path against a stub DOM, so the page cannot freeze on a big trace.

The check runs synchronously in the tab: a 100,000-event trace is 8.9 MB and pyodide takes about
2.5 s over it in one turn of the event loop. Measured in the live page, run() set the button
disabled and the status to "running" in the same task that then blocked, so the browser painted
neither and the click looked like a freeze for the whole run - the page's own busy state, invisible.

Every other guard here reads a file; this one drives a click through app.js's own handler and
records the order a person sees: a frame granted, then the check. It runs the hidden-tab case too,
because a fix that only waits for an animation frame hangs in a background tab, where no frame is
ever granted.

    python3 scripts/check_verify_paint.py           # exit 0 when both modes hold
    python3 scripts/check_verify_paint.py FILE      # the same, for another copy of app.js

node is needed to run it. A gate that cannot run is not a pass, so a missing node is exit 3
(cannot decide), never 2: 2 belongs to argparse and to nothing else.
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
        print("node is not installed, so app.js's click path could not be run: install node to run this gate",
              file=sys.stderr)
        return 3
    smoke = os.path.join(HERE, "scripts", "verify-runtime-test.js")
    target = argv[0] if argv else os.path.join(HERE, "app.js")
    if not os.path.exists(target):
        print("no such file: %s" % target, file=sys.stderr)
        return 2
    seen = {}
    for mode in ("visible", "hidden", "policy-warning", "gap-closed", "clear-resets"):
        result = subprocess.run([node, smoke, target, mode], capture_output=True, text=True)
        # the harness prints one JSON document and nothing else, so stdout is parsed whole
        try:
            report = json.loads((result.stdout or "").strip())
        except ValueError:
            report = {}
        seen[mode] = report
        if result.returncode == 3:
            print("the click path could not be driven: %s"
                  % (report.get("error") or (result.stderr or "").strip()[:300]), file=sys.stderr)
            return 3
        if result.returncode != 0 or not report.get("ok"):
            print("app.js does not paint its own run (%s): frames before the check %s, run called %s, "
                  "finished %s, status %r"
                  % (mode, report.get("framesAtRun"), report.get("runCalls"),
                     report.get("completed"), report.get("status")))
            if mode == "policy-warning":
                print("the pane said: %s" % (report.get("pane") or "")[:600], file=sys.stderr)
            return 1
    visible = seen["visible"]
    hidden = seen["hidden"]
    print("app.js paints before it checks: %s frame(s) granted before the run, and with no frame at all "
          "(a background tab) the run still finished, status %r"
          % (visible.get("framesAtRun"), hidden.get("status")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
