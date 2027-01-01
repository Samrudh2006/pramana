#!/usr/bin/env python3
"""The hero strip's labels are readable at each width, computed rather than looked at.

The first phone capture of this strip was 320x51: twelve-pixel labels in a 1200-unit drawing scaled
by 320/1200 render at 3.2px. The geometry check called it fine, because it measured the canvas box and
not the reader - a canvas that is present, sized and drawn can still carry no legible text.

So the check is arithmetic: the declared font size of the strip's labels, times the scale the drawing
is shown at (container width / viewBox width), must be at least MIN_PIXELS at every width the page is
read at. The phone gets its own 360-unit drawing for exactly this reason.

    0  every layout's labels clear the floor
    1  one does not, and the check names the layout, the width and the pixels
    3  the page carries no hero strip, so there is nothing to check
"""

from __future__ import annotations

import os
import re
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MIN_PIXELS = 9.0
# the widths the fleet's design pass measures at, and the page's own breakpoints
WIDTHS = ((1440, "desktop"), (390, "phone"))
# the page's container: the body's max width and its padding at each breakpoint, read from the CSS
BODY = re.compile(r"\.wrap\s*\{[^}]*max-width:\s*(\d+)px", re.S)
PAD = re.compile(r"--pad:\s*(\d+)px")


def strip_svg(html: str, css_class: str):
    match = re.search(r'<svg class="%s"[^>]*viewBox="0 0 (\d+) (\d+)"' % re.escape(css_class), html)
    return (int(match.group(1)), int(match.group(2))) if match else None


def label_size(css: str) -> float:
    match = re.search(r"\.strip-rule text\s*\{[^}]*font-size:\s*([\d.]+)px", css)
    return float(match.group(1)) if match else 0.0


def main(argv=None) -> int:
    html = open(os.path.join(HERE, "index.html"), encoding="utf-8").read()
    css = open(os.path.join(HERE, "style.css"), encoding="utf-8").read()
    drawings = {"desktop": strip_svg(html, "hero-strip-static"),
                "phone": strip_svg(html, "hero-strip-phone")}
    if not any(drawings.values()):
        print("NOTHING TO CHECK: the page carries no hero strip drawing")
        return 3
    size = label_size(css)
    if not size:
        print("REFUSED: style.css declares no font size for the strip's rule labels")
        return 1
    body = BODY.search(css)
    pad = PAD.search(css)
    max_width = int(body.group(1)) if body else 1200
    padding = int(pad.group(1)) if pad else 24
    failures = []
    for width, which in WIDTHS:
        drawing = drawings[which]
        if not drawing:
            failures.append("%s: no drawing at %d" % (which, width))
            continue
        view_w = drawing[0]
        shown = min(max_width, width) - 2 * padding - 32   # the strip's own padding
        effective = size * (shown / view_w)
        print("%-7s at %dpx: labels render at %.1fpx (%.0f-unit drawing shown at %dpx)"
              % (which, width, effective, view_w, shown))
        if effective < MIN_PIXELS:
            failures.append("%s at %dpx: %.1fpx labels, under the %gpx floor"
                            % (which, width, effective, MIN_PIXELS))
    if failures:
        print("REFUSED: " + "; ".join(failures), file=sys.stderr)
        return 1
    print("every hero strip layout is legible at the widths the page is read at")
    return 0


if __name__ == "__main__":
    sys.exit(main())
