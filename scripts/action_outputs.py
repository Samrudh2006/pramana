#!/usr/bin/env python3
"""Write the action's outputs from a pramana report.

Kept as a file rather than an inline heredoc so the composite action stays
readable and the parsing is testable on its own.

    python3 scripts/action_outputs.py report.json "$GITHUB_OUTPUT"
"""

from __future__ import annotations

import json
import sys


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 2:
        print("usage: action_outputs.py REPORT GITHUB_OUTPUT", file=sys.stderr)
        return 2
    report_path, out_path = argv
    try:
        with open(report_path, encoding="utf-8") as fh:
            report = json.load(fh)
    except (OSError, ValueError) as exc:
        print(f"error: cannot read {report_path}: {exc}", file=sys.stderr)
        return 2
    counts = report.get("counts") or {}
    lines = [
        f"verdict={report.get('verdict', '')}",
        f"sha256={report.get('report_sha256', '')}",
        f"violations={counts.get('violations', 0)}",
    ]
    with open(out_path, "a", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
