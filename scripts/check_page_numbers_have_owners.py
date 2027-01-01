#!/usr/bin/env python3
"""Every figure a reader sees on the page came from a file that produces it.

The sibling guard asks whether every README figure reaches a reader. This one asks the other half:
whether every figure a reader meets came from somewhere. A page can carry a number no record holds -
a stale value someone typed, a percentage from an older measurement - with every other guard green,
because they read README and docs and never the page. A served page carrying "2.62%" while its own
table said 1.05% is the defect this exists for.

What counts as a figure: a number with a unit a reader reads as a measurement - `31.1 ms`,
`297.5 ms`, `12.19 s`, `5.39x`, `0 of 100,000`, `493 tests`, `10 checks`, `2 critical`. Not every
number in the text: the first version of a guard like this read CSS (`padding:0 28px`) and a
font-size list as figures, and a guard that cries wolf is switched off. So the unit is required.

Where it must come from: the text of `results/*.json`, which is where every published figure is
recorded. A figure that legitimately belongs to the page itself - a viewport width, a version
string, a count of the page's own sections - is declared in `scripts/page_numbers.json` with its
reason, and a declaration for a figure that is no longer on the page is refused, so the list cannot
outlive its reason.

    python3 scripts/check_page_numbers_have_owners.py            check this repository
    python3 scripts/check_page_numbers_have_owners.py --verbose  print every figure and its owner

Exit 0 every figure owned or declared, 1 a figure with no owner (or a stale declaration), 3 nothing
to check - no page, or no rendered table.
"""

from __future__ import annotations

import glob
import html
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(HERE, "index.html")
READER = os.path.join(HERE, "scripts", "build_reader_check.js")
DECLARATIONS = os.path.join(HERE, "scripts", "page_numbers.json")

# the units a reader reads as a measurement; a number without one is text, a CSS value, or an index
UNITS = ("ms", "s", "%", "x", "events", "commands", "tests", "attributes", "results", "rules",
         "checks", "critical", "high", "medium", "low", "files", "agents", "violations", "examples",
         "runs", "bursts", "samples", "bytes", "KB", "MB", "GB", "paths", "tools", "domains")
# a word boundary only belongs after an alphabetic unit: `2.62%` is followed by a space, so a
# trailing \b made every percentage on the page invisible to this scan - the planted fault in the
# first proof was a percentage, and it passed
FIGURE = re.compile(r"(?<![\w.])(\d[\d,]*(?:\.\d+)?)\s*(?:(?:" + "|".join(
    unit for unit in UNITS if unit != "%") + r")\b|%)")


def visible_text(raw: str) -> str:
    """The page's body text, without scripts, styles, tags or the svg path data."""
    body = raw.split("<body", 1)[-1]
    body = re.sub(r"<script.*?</script>", " ", body, flags=re.S)
    body = re.sub(r"<style.*?</style>", " ", body, flags=re.S)
    body = re.sub(r"<svg.*?</svg>", " ", body, flags=re.S)
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", body)))


def rendered_table() -> str:
    """What the page's own script paints, which is the part of the page a static read cannot see."""
    try:
        done = subprocess.run(["node", READER, "--verbose", "--full"], cwd=HERE,
                              capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.SubprocessError):
        return ""
    output = (done.stdout or "") + (done.stderr or "")
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", output.split("rendered:", 1)[-1])))


def figures(text: str) -> dict:
    found = {}
    for match in FIGURE.finditer(text):
        figure = match.group(0).strip()
        found[figure] = found.get(figure, 0) + 1
    return found


def value_of(figure: str) -> str:
    return re.match(r"[\d.,]+", figure).group(0).replace(",", "")


def records() -> str:
    text = []
    for path in sorted(glob.glob(os.path.join(HERE, "results", "*.json"))):
        try:
            with open(path, encoding="utf-8") as handle:
                text.append(handle.read())
        except OSError:
            continue
    return " ".join(text)


def declared() -> dict:
    try:
        with open(DECLARATIONS, encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return {}
    return {str(name): str(why) for name, why in data.items() if not name.startswith("_")}


def main(argv=None) -> int:
    verbose = "--verbose" in (sys.argv[1:] if argv is None else argv)
    try:
        with open(PAGE, encoding="utf-8") as handle:
            page = handle.read()
    except OSError:
        print("NOTHING TO CHECK: there is no index.html to read")
        return 3
    painted = rendered_table()
    if not painted:
        print("NOTHING TO CHECK: the page's script painted nothing, so the rendered part of the page "
              "could not be read")
        return 3
    found = figures(visible_text(page) + " " + painted)
    if not found:
        print("NOTHING TO CHECK: no figure with a unit was found on the page, which is not a pass")
        return 3
    record = records()
    reasons = declared()
    owned, declared_in_use, unowned = 0, 0, []
    for figure in sorted(found):
        if value_of(figure) in record:
            owned += 1
            if verbose:
                print("  %-18s from results/*.json" % figure)
        elif figure in reasons:
            declared_in_use += 1
            if verbose:
                print("  %-18s declared: %s" % (figure, reasons[figure]))
        else:
            unowned.append(figure)
    stale = [figure for figure in reasons if figure not in found]
    print("page figures found: %d (%d from results/*.json, %d declared, %d unowned)"
          % (len(found), owned, declared_in_use, len(unowned)))
    if unowned:
        print("REFUSED: %d figure(s) on the page come from no record: %s"
              % (len(unowned), ", ".join(repr(figure) for figure in unowned)), file=sys.stderr)
        print("Record the number in results/*.json, or declare it in scripts/page_numbers.json with "
              "the reason it belongs to the page rather than to a measurement", file=sys.stderr)
        return 1
    if stale:
        print("REFUSED: %s declared and no longer on the page. A declaration that outlives its "
              "figure hides the next one." % ", ".join(repr(figure) for figure in stale), file=sys.stderr)
        return 1
    print("every figure on the page has an owner")
    return 0


if __name__ == "__main__":
    sys.exit(main())
