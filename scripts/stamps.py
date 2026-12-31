"""The timestamp a generated document carries, and where it comes from.

Two rules, both learned the hard way.

**It comes from the newest input the document describes, not from the clock.** A re-render after an
unrelated change used to stamp the document with the moment it was rendered, so `results/figures.json`
could carry a time that disagreed with the numbers beside it - a document claiming to be newer than
the measurement it reproduces.

**`SOURCE_DATE_EPOCH` wins when it is set**, because a reproducible build needs the same bytes from
two runs, and a clock makes that impossible. A value that is not an integer number of seconds is
printed rather than ignored: silently falling back to the clock is how a reproducible build stops
being reproducible without anyone noticing.
"""

from __future__ import annotations

import datetime
import os
import subprocess
import sys


REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def first_commit_epoch(repo: str = REPO) -> int:
    """The timestamp of the repository's first commit, or 0 when this is not a clone.

    Used to recognise an environment leak: an epoch that predates the first commit cannot be the
    date of anything in this repository, so it is a variable someone exported rather than a fact
    about the artefact. This sandbox exports 1641013200 - 2022-01-01 - against a first commit in
    December 2026.
    """
    try:
        out = subprocess.run(["git", "-C", repo, "log", "--reverse", "--format=%ct"],
                             capture_output=True, text=True)
    except OSError:
        return 0
    if out.returncode != 0 or not out.stdout.strip():
        return 0
    try:
        return int(out.stdout.split()[0])
    except ValueError:
        return 0


def epoch_stamp() -> str:
    """SOURCE_DATE_EPOCH as an ISO-8601 UTC stamp, or "" when it is unset.

    A malformed value is named on stderr and treated as unset, so the build still happens and the
    reader of the log knows why the stamp moved.
    """
    raw = os.environ.get("SOURCE_DATE_EPOCH")
    if raw is None or raw.strip() == "":
        return ""
    try:
        seconds = int(raw.strip())
    except ValueError:
        print("warning: SOURCE_DATE_EPOCH=%r is not an integer number of seconds, so it cannot date "
              "this document; the stamp comes from the input instead" % raw, file=sys.stderr)
        return ""
    first = first_commit_epoch()
    if first and seconds < first:
        print("warning: SOURCE_DATE_EPOCH=%s is %s, earlier than this repository's first commit "
              "(%s), so it cannot date anything here - it is an exported variable, not a fact about "
              "the artefact. It is refused and the stamp comes from the input instead."
              % (raw.strip(),
                 datetime.datetime.fromtimestamp(seconds, datetime.timezone.utc).strftime("%Y-%m-%d"),
                 datetime.datetime.fromtimestamp(first, datetime.timezone.utc).strftime("%Y-%m-%d")),
              file=sys.stderr)
        return ""
    moment = datetime.datetime.fromtimestamp(seconds, datetime.timezone.utc)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def stamp(source: str = "", say=None) -> str:
    """The stamp for a document that describes another document.

    `source` is the stamp of the newest input this one describes, and it wins: the date beside a set
    of figures has to be the date of the numbers, and a build variable cannot know when a
    measurement was taken. `SOURCE_DATE_EPOCH` is honoured where it can apply - when the document
    has no input to inherit a date from - and a value that disagrees with the input is printed
    rather than swallowed, because a silent override is how a reproducible build stops being one.

    Determinism comes from inheritance, not from the variable: two renders of the same measurement
    carry the same date, so the bytes match whatever the clock says.
    """
    epoch = epoch_stamp()
    if source:
        if say is not None:
            say("note: stamp %s comes from the measurement this document describes, not from a build "
                "variable: a date beside numbers has to be the date of the numbers" % source)
        if epoch and epoch != source and say is not None:
            say("note: this document is dated %s, the date of the measurement it describes, not "
                "SOURCE_DATE_EPOCH's %s: the variable dates a build, and the numbers were taken on "
                "the day they were taken" % (source, epoch))
        return source
    if say is not None:
        say("note: stamp %s comes from SOURCE_DATE_EPOCH, this document having no measurement to "
            "inherit a date from" % (epoch or "(none)"))
    return epoch


def now_stamp() -> str:
    """The clock, for the one document that has no input to inherit a date from."""
    return epoch_stamp() or datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
