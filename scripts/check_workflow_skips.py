#!/usr/bin/env python3
"""Run each workflow step that treats an exit code as a skip, and require the skip to happen.

The timing job's step said, in a comment, that exit 75 from the load gate is a skip and not a
failure. It then wrote `python3 scripts/check_load_spread.py` and `code=$?` on the next line, in a
step whose shell is `bash -e`: the first non-zero exit ends the step, so the two lines that read
the code never ran and a busy runner turned the job red for exactly the reason the comment said it
would not. It stayed hidden for as long as no runner was busy enough to return 75, which is the
worst kind of guard: correct on a quiet day.

So this gate does not read the workflow for a pattern. It takes the body of every step that names
75 or 3 as a skip, puts a `python3` on PATH that exits with that code, runs the body under
`bash -ec` the way the runner does, and requires the step to exit 0. A step that swallows the
skip fails here instead of on a busy runner.

    python3 scripts/check_workflow_skips.py            # exit 0 when every skip step skips
                                                       # 1 when one turns a skip into a failure
                                                       # 3 when no such step could be found
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORKFLOW = os.path.join(HERE, ".github", "workflows", "pramana.yml")


def step_bodies(text: str) -> list:
    """Every `run: |` block in the file, as (line number, body)."""
    lines = text.splitlines()
    bodies = []
    index = 0
    while index < len(lines):
        match = re.match(r"^(\s*)-?\s*run:\s*\|\s*$", lines[index])
        if not match:
            index += 1
            continue
        indent = len(match.group(1)) + 2
        body = []
        start = index + 1
        index += 1
        while index < len(lines):
            line = lines[index]
            if line.strip() and (len(line) - len(line.lstrip())) < indent:
                break
            body.append(line[indent:] if len(line) > indent else "")
            index += 1
        bodies.append((start, "\n".join(body)))
    return bodies


def skip_steps(text: str) -> list:
    """The steps that name 75 or 3 as a skip, as (line number, body)."""
    found = []
    for start, body in step_bodies(text):
        if re.search(r"\b75\b", body) or re.search(r"\b3\b", body):
            if "skip" in body.lower():
                found.append((start, body))
    return found


def run_body(body: str, code: int) -> subprocess.CompletedProcess:
    """Run a step body with a python3 that exits with `code`."""
    with tempfile.TemporaryDirectory() as tmp:
        stub = os.path.join(tmp, "python3")
        with open(stub, "w") as handle:
            handle.write("#!/bin/sh\nexit %d\n" % code)
        os.chmod(stub, 0o755)
        env = dict(os.environ)
        env["PATH"] = tmp + os.pathsep + env.get("PATH", "")
        return subprocess.run(["bash", "-ec", body], capture_output=True, text=True, env=env)


def main() -> int:
    if not shutil.which("bash"):
        print("bash is not installed, so the workflow steps could not be run", file=sys.stderr)
        return 3
    if not os.path.exists(WORKFLOW):
        print("no workflow at %s" % WORKFLOW, file=sys.stderr)
        return 3
    with open(WORKFLOW) as handle:
        text = handle.read()
    steps = skip_steps(text)
    if not steps:
        print("no workflow step names an exit code as a skip, so nothing here was checked",
              file=sys.stderr)
        return 3
    problems = []
    for start, body in steps:
        for code in (75, 3, 0):
            result = run_body(body, code)
            if result.returncode != 0:
                problems.append((start, code, result.returncode, (result.stderr or "").strip()[:200]))
    if problems:
        for start, code, got, err in problems:
            print("workflow step at line %d turns exit %d into a failure (exit %d): %s"
                  % (start, code, got, err), file=sys.stderr)
        return 1
    print("%d workflow step(s) that name a skip: each one exits 0 when the gate returns 75, 3 or 0"
          % len(steps))
    return 0


if __name__ == "__main__":
    sys.exit(main())
