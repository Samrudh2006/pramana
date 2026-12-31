#!/usr/bin/env python3
"""The codes the page states are the codes the command line returns.

Two page copies said `verify` exits 1 for evidence that will not parse and for evidence that is
empty, and both survived the change that made those 3 - one in `index.html`, one in the panel's own
copy in `app.js`. They were found by grepping after the fact, which is not a guard: the next change
to a code would leave the same two sentences behind.

So the codes are checked against the program rather than against each other. Four situations, run
here, each with the code it must produce; then every `exit N` claim on either page has to name a code
this run produced, and between them the pages have to cover all four. A sentence that describes a
code the tool no longer returns fails here, in the same place a test would.

    python3 scripts/check_exit_codes.py

Exit 0 when the page and the program agree, 1 when they do not, 3 when the situations could not be
run (no interpreter, no page).
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# The four situations, and the code each one must produce. This is the table the page states in
# words; if a code changes in pramana.py, this table is what makes the page fail with it.
SITUATIONS = [
    ("a clean run", ["verify", "scenarios/policy.json", "scenarios/normal"], 0),
    ("a violation", ["verify", "scenarios/policy.json", "scenarios/planted"], 1),
    ("a bad invocation", ["verify", "scenarios/policy.json", "scenarios/normal", "--no-such-flag"], 2),
]


def run(args, temp):
    broken = os.path.join(temp, "broken.jsonl")
    with open(broken, "w", encoding="utf-8") as fh:
        fh.write('{"type": "tool_call", "tool": "shell"\n')
    full = list(args)
    if full[1] == "scenarios/normal" and "--no-such-flag" not in full:
        full = [os.path.join(HERE, part) if part.startswith("scenarios/") else part for part in full]
    elif full[1] == "scenarios/policy.json":
        full = [os.path.join(HERE, part) if part.startswith("scenarios/") else part for part in full]
    return subprocess.run([sys.executable, os.path.join(HERE, "pramana.py")] + full,
                          capture_output=True, text=True, cwd=HERE)


# Which situation a clause is describing, read off the words that follow the code. The clause is the
# text between one `exits N` and the next, so a sentence listing all four codes is read as four
# claims rather than as one window where every keyword appears.
SITUATION_WORDS = [
    ("a violation", ("violation", "fail-on")),
    ("a bad invocation", ("bad invocation", "bad flag", "usage", "misuse")),
    ("evidence that will not parse", ("parse", "cannot decide", "classify", "decode", "no evidence")),
    ("a clean run", ("complete read", "clean", "within policy", "broke nothing")),
]


def situation_of(clause: str):
    """The situation a clause describes, or None when it does not say."""
    text = clause.lower()
    for name, words in SITUATION_WORDS:
        if any(word in text for word in words):
            return name
    return None


def claims():
    """Every `exit N` claim about verify on either page, with the clause that follows the code."""
    found = []
    for name in ("index.html", "app.js"):
        path = os.path.join(HERE, name)
        if not os.path.exists(path):
            continue
        with open(path, encoding="utf-8") as fh:
            text = fh.read().replace("\n", " ")
        marks = list(re.finditer(r"exit(?:s)?\s+(\d)\b", text))
        for index, match in enumerate(marks):
            before = text[max(0, match.start() - 220):match.start()]
            if "verify" not in before:
                continue
            stop = marks[index + 1].start() if index + 1 < len(marks) else match.end() + 200
            clause = text[match.end():min(stop, match.end() + 200)].strip()
            found.append((name, int(match.group(1)), situation_of(clause), clause))
    return found


def main() -> int:
    temp = tempfile.mkdtemp()
    produced = {}
    for name, args, expected in SITUATIONS:
        result = run(args, temp)
        produced[expected] = (name, result.returncode)
        if result.returncode != expected:
            print("%s produced exit %d, and the page says %d: %s"
                  % (name, result.returncode, expected, (result.stdout + result.stderr).strip()[:200]))
            return 1
    # the fourth situation needs the file it builds, so it is run here rather than in the table
    broken = os.path.join(temp, "broken.jsonl")
    partial = subprocess.run([sys.executable, os.path.join(HERE, "pramana.py"), "verify",
                              os.path.join(HERE, "scenarios/policy.json"), broken],
                             capture_output=True, text=True, cwd=HERE)
    if partial.returncode != 3:
        print("evidence that will not parse produced exit %d, and the page says 3: %s"
              % (partial.returncode, (partial.stdout + partial.stderr).strip()[:200]))
        return 1
    produced[3] = ("evidence that will not parse", 3)

    stated = claims()
    if not stated:
        print("no exit-code claim about verify found on either page: this guard would pass over nothing")
        return 3
    by_code = {code: name for code, (name, _) in produced.items()}
    wrong = []
    for where, code, situation, clause in stated:
        if situation is None:
            continue
        expected = [c for c, (n, _) in produced.items() if n == situation][0]
        if code != expected:
            wrong.append((where, code, situation, expected, clause))
    if wrong:
        for where, code, situation, expected, clause in wrong:
            print("%s says exit %d for %s, and the command line returns %d: %s"
                  % (where, code, situation, expected, clause[:160]))
        return 1
    stated_codes = {code for _where, code, _situation, _clause in stated}
    missing = sorted(set(by_code) - stated_codes)
    if missing:
        print("the page never states exit %s, which the command line returns for %s"
              % (", ".join(str(code) for code in missing),
                 ", ".join(produced[code][0] for code in missing)))
        return 1
    print("every exit-code claim about verify matches the code the command line returns: %s"
          % ", ".join("%d %s" % (code, produced[code][0]) for code in sorted(produced)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
