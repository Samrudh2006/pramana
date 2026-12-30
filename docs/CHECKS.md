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
