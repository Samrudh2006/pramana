#!/usr/bin/env python3
"""The page's layout containers are a twelve-track grid that collapses to one, read from the CSS.

Three traps this check exists for, all found on a sibling page on 2027-01-01:

- A child saying `grid-column: span 12` inside `grid-template-columns: minmax(0, 1fr)` resolves twelve
  tracks with one column of content. Any measurement that counts tracks calls that a twelve-column
  grid; a reader sees one column beside eleven empty ones. So no span of twelve exists anywhere here.
- A wildcard child rule in a media block loses to a class rule above it, and the collapse silently
  does not happen: every collapse rule names its children by class.
- A container whose children all span every track is a one-column layout wearing a grid, so at least
  one child names a narrower span.

    0  both containers declare twelve tracks, collapse to one, and carry a narrower child span
    1  one does not, and the check names it
    3  no grid container was found, so nothing was decided

Two limits, stated here rather than left for whoever adopts this on another page:

- It reads the stylesheet, not the computed page. A wildcard that loses or wins on specificity for a
  reason this file does not model would pass; the computed track count is the check a browser can make
  and this one cannot.
- The container names are CONTAINERS at the top. Another page whose layout containers are named
  differently gets "found neither" and exit 3 until they are added, which is the honest answer rather
  than a pass over an empty set.
"""

from __future__ import annotations

import os
import re
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# --repo so the check can be pointed at another page's stylesheet: the wildcard-in-media shape it
# refuses is not particular to this one
CONTAINERS = ("hero", "band")
TWELVE = r"grid-template-columns:\s*repeat\(12,\s*minmax\(0,\s*1fr\)\)"
ONE = r"grid-template-columns:\s*minmax\(0,\s*1fr\)"


def media_blocks(css: str) -> list:
    """The text of every @media block, by matching braces from each @media header."""
    out = []
    for match in re.finditer(r"@media[^{]*\{", css):
        depth, index = 0, match.end() - 1
        while index < len(css):
            if css[index] == "{":
                depth += 1
            elif css[index] == "}":
                depth -= 1
                if depth == 0:
                    out.append(css[match.end():index])
                    break
            index += 1
    return out


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    # comments out first: a comment explaining the wildcard trap contains the wildcard, and the first
    # version of this check failed on its own explanation
    repo = HERE
    if "--repo" in (argv or []):
        repo = (argv or [])[(argv or []).index("--repo") + 1]
    css = re.sub(r"/\*.*?\*/", "", open(os.path.join(repo, "style.css"), encoding="utf-8").read(), flags=re.S)
    problems, found = [], 0
    media = media_blocks(css)
    for name in CONTAINERS:
        wide = re.search(r"^\.%s\s*\{[^}]*%s" % (name, TWELVE), css, re.M | re.S)
        if not wide:
            continue
        found += 1
        if not any(re.search(r"\.%s\s*\{[^}]*%s" % (name, ONE), block) for block in media):
            problems.append(".%s has no media rule collapsing it to one track" % name)
        if not re.search(r"^\.%s\s*>\s*\.[a-z-]+[^{]*\{[^}]*grid-column" % name, css, re.M):
            problems.append(".%s names no child span by class" % name)
        narrow = [body for sel, body in re.findall(r"(\.%s\s*>\s*[.\w-]+)[^{]*\{([^}]*)\}" % name, css)
                  if "grid-column" in body]
        if not any("1 / -1" not in body and "span 12" not in body for body in narrow):
            problems.append(".%s has no child narrower than full width, so it is a one-column layout "
                            "wearing a grid" % name)
    looked = ", ".join(".%s" % name for name in CONTAINERS)
    if not found:
        print("NOTHING TO CHECK: looked for %s and found neither a twelve-track grid nor a collapse; "
              "a page whose containers are named something else needs them added to CONTAINERS, and a "
              "pass over an empty set is not a pass" % looked)
        return 3
    for name in CONTAINERS:
        present = re.search(r"^\.%s\s*\{" % name, css, re.M) is not None
        print("%-8s %s" % (".%s" % name, "found" if present else "looked for and not found"))
    print("examined %d of %d container(s): %s" % (found, len(CONTAINERS), looked))
    # the phantom-track trap: a span of twelve would resolve twelve tracks inside a single one
    if re.search(r"grid-column:\s*span\s+12", css):
        problems.append("a child spans twelve, which resolves twelve tracks inside a collapsed container")
    for block in media:
        if re.search(r">\s*\*[^{]*\{[^}]*grid-column", block):
            problems.append("a media block collapses with a wildcard child rule, which loses to a "
                            "class rule on the same child")
            break
    if problems:
        for problem in problems:
            print("REFUSED: %s" % problem, file=sys.stderr)
        return 1
    print("both layout containers are twelve tracks wide, collapse to one by class, and carry a "
          "child narrower than full width")
    return 0


if __name__ == "__main__":
    sys.exit(main())
