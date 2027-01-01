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
# 10px, not the 9 the phone first cleared: a floor lowered to whatever the drawing happens to measure
# is a threshold fitted to the measurement, and the reader who needs the label most is not the one with
# good eyesight on a bright screen. At 10 the 320 device needs 15px labels, which is what it has.
MIN_PIXELS = 10.0
# the widths the fleet's design pass measures at, and the narrowest devices the page is offered to.
# 320 is the floor: a phone drawing whose labels fall under the floor there would be a drawing that
# reads on a 390 phone and is a smudge on an SE, and the difference is invisible unless it is computed.
# 1440 is the width the design pass aims at; 1280 is the width this lane could actually measure at,
# because the browser's viewport override reported success and left innerWidth at 1280. Both are here
# so the number beside a width is the number at that width.
WIDTHS = ((1440, "desktop"), (1280, "desktop"), (390, "phone"), (360, "phone"), (320, "phone"))
# the page's container: the body's max width and its padding at each breakpoint, read from the CSS
BODY = re.compile(r"^main\s*\{[^}]*max-width:\s*(\d+)px", re.S | re.M)
MAIN_PAD = re.compile(r"^main\s*\{[^}]*padding:\s*0\s+(\d+)px", re.S | re.M)
PHONE_MAIN_PAD = re.compile(r"main\s*\{\s*padding:\s*0\s+(\d+)px;\s*\}", re.S)


def strip_svg(html: str, css_class: str):
    match = re.search(r'<svg class="%s"[^>]*viewBox="0 0 (\d+) (\d+)"' % re.escape(css_class), html)
    return (int(match.group(1)), int(match.group(2))) if match else None


def label_size(css: str, which: str) -> float:
    """The declared size of a layout's rule labels, phone override first."""
    if which == "phone":
        match = re.search(r"\.hero-strip-phone \.strip-rule text,\s*\n?\.hero-strip-phone \.strip-call text\s*\{[^}]*font-size:\s*([\d.]+)px", css)
        if match:
            return float(match.group(1))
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
    body = BODY.search(css)
    max_width = int(body.group(1)) if body else 1200
    # main's padding: 0 40px at desktop, 0 18px under 700. Derived from the stylesheet rather than
    # estimated: the first version subtracted a guessed 24px and disagreed with the measured page by
    # 0.4px, and a guard that drifts from the page is a guard people stop believing.
    pad_desktop = MAIN_PAD.search(css)
    pad_phone = PHONE_MAIN_PAD.search(css)
    pads = {"desktop": int(pad_desktop.group(1)) if pad_desktop else 0,
            "phone": int(pad_phone.group(1)) if pad_phone else (int(pad_desktop.group(1)) if pad_desktop else 0)}
    failures = []
    for width, which in WIDTHS:
        drawing = drawings[which]
        if not drawing:
            failures.append("%s: no drawing at %d" % (which, width))
            continue
        size = label_size(css, which)
        if not size:
            failures.append("%s: no font size declared for its labels" % which)
            continue
        view_w = drawing[0]
        shown = min(max_width, width - 2 * pads[which]) - 32   # the strip's own 16px each side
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
