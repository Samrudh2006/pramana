#!/usr/bin/env python3
"""One short block for the job summary, from a pramana report.

A gate that fails should say what it found where the person who pushed will see
it, not only in a log they have to open.

    python3 scripts/action_summary.py report.json
"""

from __future__ import annotations

import json
import sys


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 1:
        print("usage: action_summary.py REPORT", file=sys.stderr)
        return 2
    try:
        with open(argv[0], encoding="utf-8") as fh:
            report = json.load(fh)
    except (OSError, ValueError) as exc:
        print(f"error: cannot read {argv[0]}: {exc}", file=sys.stderr)
        return 2
    evidence = report.get("evidence") or {}
    counts = report.get("counts") or {}
    print(f"**{report.get('verdict', 'unknown')}** - {counts.get('violations', 0)} violation(s) "
          f"over {evidence.get('events', 0)} events in {evidence.get('files', 0)} file(s)")
    print()
    print(f"report sha256 `{report.get('report_sha256', '')}`")
    violations = report.get("violations") or []
    if violations:
        print()
        print("| check | severity | agent | event | finding |")
        print("| --- | --- | --- | --- | --- |")
        for violation in violations[:20]:
            print(f"| {violation.get('check')} | {violation.get('severity')} | {violation.get('agent')} "
                  f"| {violation.get('event')} | {violation.get('detail')} |")
        if len(violations) > 20:
            print()
            print(f"{len(violations) - 20} more in the report.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
