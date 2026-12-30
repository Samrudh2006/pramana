# Rules the gates taught us

Each line here is a gate that failed on real work in this repository. They are written where the
lane reads them, not where the author hoped someone would find them.

## Run a checker against what will actually be committed

A checker that reads the working tree and a checker that reads the commit are different
instruments, and only one of them answers "will this commit pass".

Measured twice, in two repositories, on the same day (2026-12-30):

- **pramana.** `scripts/check_readme_row_numbers.py` reads `README.md` out of a git ref, not the
  working tree. A hand-written row was reported clean when the checker was run directly and came
  back STALE the moment precommit passed it the index. Two cycles were spent on a README that was
  never going to be accepted.
- **loghawk.** The same shape: a guard that resolved the file it was given at `origin/main` while
  precommit handed it the index, so a regenerated number was checked against the previous push.

The rule: when a check has a `--ref` (or reads a file a build regenerates), run it against the
commit or index that is about to land. `git add -A` first, then the checker, then the commit. A
green run against the working tree says nothing about the commit.

## A number in a sentence belongs to the generator that makes it

A figure the generator writes stays true; a figure a person types beside it does not, and the
guard covers the copy that cannot go stale while missing the one that can.

Measured twice in this repository on 2026-12-30:

- **The digest's share of a run.** The measured table said "about a third of a run at this
  size". That was true at `2c5b662` and false one commit later, when `9f15429` made the digest
  twice as cheap: `render_figures.py` regenerated the number beside the sentence and left the
  sentence alone, because the sentence was prose it did not own. It was published for about half
  an hour. `measure.py` now records `report_build.share_percent` and the row states that.
- **The freshness window.** The same number typed in two places - the page and the guard - so a
  change to one left the other claiming a window that no longer applied.

The rule: if a sentence carries a number, either the generator writes the sentence or the
sentence carries no number. A ratio typed by hand is a claim; a ratio computed where the numbers
are is a figure.
