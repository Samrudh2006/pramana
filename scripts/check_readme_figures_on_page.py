#!/usr/bin/env python3
"""Every figure README publishes is on the page, or is declared README-only with a reason.

The page and the README are two artefacts, and neither proves the other. `render_figures.py` writes
README's measured table; the page's table is built in `app.js` from `measurement.json` with a row
list written by hand. So a figure can be published in the files and absent from the page - which is
what happened to the shell-command timing: it was added to README and reported as "on the page",
and it was not.

The naive form of this guard - every README figure must appear on the page - fails the first time a
number legitimately belongs only in the README, and a guard that fails on correct work is switched
off within a week. So each figure is either on the page or declared in `scripts/readme_only.json`
with the reason, and a declaration for a figure that *is* on the page is refused: a waiver that
outlives its reason hides the next one.

    python3 scripts/check_readme_figures_on_page.py            check this repository
    python3 scripts/check_readme_figures_on_page.py --verbose  print every figure and where it went

Exit 0 every figure accounted for, 1 a figure neither on the page nor declared (or a stale
declaration), 3 nothing to check - no README table or no rendered page table.
"""

from __future__ import annotations

import html
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
README = os.path.join(HERE, "README.md")
READER = os.path.join(HERE, "scripts", "build_reader_check.js")
DECLARATIONS = os.path.join(HERE, "scripts", "readme_only.json")


def normalise(text: str) -> str:
    # A trailing zero decimal is the same number: the page paints the check pass as "31 ms" and the
    # README carries "31.0 ms" from the same field, and comparing the strings made a correct figure
    # read as missing - found 2027-01-01 on the first re-measurement after this guard landed. Stripping
    # it on both sides keeps the comparison on the number rather than on the formatting.
    cleaned = re.sub(r"\.0(?=\s)", "", html.unescape(text or "").replace("**", ""))
    return re.sub(r"\s+", " ", cleaned).strip()


def readme_figures() -> list:
    """The figure cell of every row in README's measured table, in order.

    The table is found by its header rather than by line number, so moving it does not move what
    this reads; the row ends where the table does.
    """
    try:
        with open(README, encoding="utf-8") as handle:
            lines = handle.read().splitlines()
    except OSError:
        return []
    figures = []
    inside = False
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("|") and "figure" in stripped.lower() and "what it is" in stripped.lower():
            inside = True
            continue
        if not inside:
            continue
        if not stripped.startswith("|"):
            break
        cells = [cell.strip() for cell in stripped.strip("|").split("|")]
        if not cells or set(cells[0]) <= set("-: "):
            continue
        # README's cell is the figure and its description together ("**31.1 ms** best of 21 runs");
        # the page paints the figure alone, so the comparison is on the bolded part. The description
        # after it is the row's label, and the label is what a declaration names: a declaration
        # keyed by the figure went stale on every re-measurement, so a correct tree failed the guard
        # each time the numbers moved - found 2027-01-01, twice in one afternoon.
        bold = re.match(r"^\*\*(.+?)\*\*(.*)$", cells[0])
        if bold:
            figures.append((bold.group(1), normalise(bold.group(2))))
        else:
            figures.append((cells[0], ""))
    return figures


def page_figures() -> list:
    """The figure cells the page's own script paints into its measured table."""
    try:
        done = subprocess.run(["node", READER, "--verbose", "--full"], cwd=HERE,
                              capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.SubprocessError):
        return []
    output = (done.stdout or "") + (done.stderr or "")
    return [normalise(match) for match in re.findall(r"<td class='num'>(.*?)</td>", output)]


def declared() -> dict:
    try:
        with open(DECLARATIONS, encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return {}
    return {normalise(name): str(why) for name, why in data.items() if not name.startswith("_")}


def main(argv=None) -> int:
    verbose = "--verbose" in (sys.argv[1:] if argv is None else argv)
    rows = [(normalise(figure), label) for figure, label in readme_figures()]
    if not rows:
        print("NOTHING TO CHECK: README carries no measured table, so there is no figure to compare")
        return 3
    on_page = page_figures()
    if not on_page:
        print("NOTHING TO CHECK: the page's script painted no measured table, so there is nothing to "
              "compare a README figure against")
        return 3
    reasons = declared()
    page_set = set(on_page)
    missing, stale, shown = [], [], []
    for figure, label in rows:
        if figure in page_set:
            shown.append((figure, "page"))
            if label in reasons:
                stale.append(label)
        elif label in reasons:
            shown.append((figure, "declared README-only: " + reasons[label]))
        else:
            missing.append((figure, label))
    if verbose:
        for figure, where in shown:
            print("  %-40s %s" % (figure, where))
    # the split is printed as three counts that add up, because a run that checked nothing must not
    # look like a run that checked everything
    on_page_count = sum(1 for figure, _label in rows if figure in page_set)
    declared_in_use = sum(1 for figure, label in rows if figure not in page_set and label in reasons)
    print("README figures checked: %d (%d on the page, %d declared README-only)"
          % (len(rows), on_page_count, declared_in_use))
    if missing:
        print("REFUSED: %d README figure(s) are on no page and declared nowhere: %s"
              % (len(missing), ", ".join(repr(figure) if not label else "%r (%s)" % (figure, label)
                                            for figure, label in missing)), file=sys.stderr)
        print("Add the row to app.js's measured table, or declare it in scripts/readme_only.json "
              "with the reason it belongs only in the README", file=sys.stderr)
        return 1
    if stale:
        print("REFUSED: %s declared README-only and also on the page. A waiver that outlives its "
              "reason hides the next figure." % ", ".join(repr(label) for label in stale), file=sys.stderr)
        return 1
    print("every README figure is on the page or declared")
    return 0


if __name__ == "__main__":
    sys.exit(main())
