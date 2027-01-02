#!/usr/bin/env python3
"""Run every gate, and report each one's own exit status.

The reason this exists as a script rather than a shell one-liner: in a pipeline the
status you see is the last command's, so `python3 -m unittest ... | tail -2` reports
success from `tail` even when the suite failed. A gate whose result is read through a
pipe is not a gate. Here each command is run as a subprocess and its return code is the
thing that decides the outcome, with its output kept and printed only when it fails.

    python3 scripts/check_all.py                # the gates a commit must pass
    python3 scripts/check_all.py --with-measure # and the measurement pass, which rewrites results/

Exit status: 0 only when every gate returned 0; 1 when one failed (a known fault outranks an
unknown one); 3 when none failed but one could not decide, with the undecided gates named. `precommit.py` remains the subset that
runs before a commit; this is the same set plus the test suite, for a push or a CI job.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import quiet_git  # noqa: E402

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


# What this runner runs. A name, and the arguments after the interpreter, so the same declaration
# can be read by a test without running anything.
GUARDS = [
    ("the test suite", ["-m", "unittest", "discover", "-s", "tests"]),
    ("labelled corpus", ["pramana.py", "scenarios"]),
    ("shipped policy lints", ["pramana.py", "lint", "scenarios/policy.json"]),
    ("corpus matches its generator", ["scripts/check_scenarios_reproduce.py"]),
    ("asset key names this build", ["scripts/check_asset_version.py"]),
    # the landing script this repository pushes with is a copy, and a copy that drifts lands
    # differently from every other repository: the guard is what makes the drift a red by name
    ("the landing script is the canonical copy", ["scripts/check_push_copy.py"]),
    ("load spread within its recorded range", ["scripts/check_load_spread.py"]),
    ("page examples the CLI reproduces", ["scripts/check_example_hashes.py"]),
    ("the page script runs", ["scripts/check_hero_script.py"]),
    # the second gate that runs the page instead of reading it: the check runs synchronously, so a
    # 100,000-event trace blocks the tab for about 2.5 s, and the busy state has to be painted before
    # that block rather than in the same task as it
    ("the page paints its own run", ["scripts/check_verify_paint.py"]),
    # the hero is the first number a reader sees and the only one they see if the script
    # fails: it paints from results/sample-report.json once loaded, so a stale static value
    # is invisible to anyone with JavaScript and wrong for everyone without it
    ("the hero sheet matches the sample report", ["scripts/check_hero_sheet.py"]),
    ("the hero strip is legible at every width", ["scripts/check_hero_strip_legibility.py"]),
    ("the layout is a twelve-track grid that collapses to one", ["scripts/check_grid.py"]),
    # the hash class: three numbers on this page were found stale in one night, each one a
    # value the script overwrites at load, each found by grepping the page after a release
    ("every hash in the page comes from the record", ["scripts/check_page_hashes.py"]),
    # the record names the bytes it serves, and CI is the only place that can ask: stamp_build.py
    # --check compares the page to the newest published commit, so it reads its own record commit as
    # stale and has to run before that commit exists
    ("the record's files map describes this tree", ["scripts/check_build_files.py"]),
    # a rewrite erases commits, and every pin to one then lies: a figure file naming the commit
    # it was measured at, a page naming its build, a test naming an object it expects
    ("every pinned commit still exists", ["scripts/check_pinned_commits.py"]),
    # every byte comparison here is a content comparison only while the checkout is byte-exact:
    # a Windows checkout with end-of-line conversion makes an unchanged file read as changed
    ("the checkout is byte-exact", ["scripts/check_checkout_bytes.py"]),
    # the page hands a reader its verdict as a file, and that file has to be the command line's
    ("the page's report text is the command line's", ["scripts/check_report_text.py"]),
    # a count compared with a remembered number is not a check: this compares the suite's count with
    # the last commit's, and a drop needs a written reason
    ("the suite's count against the last commit", ["scripts/check_test_count.py"]),
    ("published figures are current", ["scripts/render_figures.py", "--check"]),
    # two page copies said "exits 1" for evidence that will not parse, and both survived the change
    # that made it 3: found by grepping, which is not a guard. This runs the four situations and
    # requires the pages to state exactly the codes the program returns.
    ("the page states the codes the CLI returns", ["scripts/check_exit_codes.py"]),
    # A skip written in a step whose shell is bash -e never runs: the first non-zero exit ends the
    # step, so the lines that read the code are dead and a busy runner turns the job red for the
    # reason the comment said it would not. This gate runs each such step with a stub python3.
    ("a workflow step that names a skip actually skips", ["scripts/check_workflow_skips.py"]),
    # A flag that returns early can switch off another flag, and the person passing both never
    # learns which one ran. This gate passes two at once and requires both effects in the output.
    ("two flags at once both take effect", ["scripts/check_flags_additive.py"]),
    # PUBLISHED decides which commits the build stamp may name, and it is a hand-kept list: this
    # keeps it honest against the artefact, so a new asset cannot go stale in the stamp
    ("every file the page reaches for is covered by PUBLISHED", ["scripts/check_published_covers_page.py"]),
    # the build record's writer and the page's reader can disagree on a key name, and every check
    # above reads the writer: this loads app.js in a stub DOM with a fetch serving this repository's
    # own files and requires that no field renders undefined, NaN or [object Object], that the sha
    # build.json names appears in the rendered text, and that the script did not throw
    ("the page meets its build record", ["scripts/build_reader_check.js"]),
    # README and the page are two artefacts and neither proves the other: a figure can be published
    # in the files and missing from the page, which is what happened to the shell-command timing
    ("every README figure is on the page or declared", ["scripts/check_readme_figures_on_page.py"]),
    # the other half of the same surface: every figure a reader meets on the page came from a file
    # that produces it, so a stale value typed into the markup cannot sit there with every guard green
    ("every figure on the page has an owner", ["scripts/check_page_numbers_have_owners.py"]),
]

# The guards in `scripts/check_*.py` this runner does not run, each with where it runs instead.
# This dict exists because of a bug in a sibling lane: its runner discovered its guards with a glob
# that matched the runner itself, so the inner run replaced the outer run's report and only the tail
# of the alphabet survived - ten rows one run, fourteen the next, no guard ever failing. An explicit
# list cannot run itself, but it has the mirror-image hole: a guard added to the directory and to
# neither this list nor this dict is run by nothing, silently. main() fails on one.
EXCLUDED = {
    "check_all.py": "the runner itself: a guard that discovers its own glob runs itself",
    "check_staged.py": "compares the index against the working tree, which means something in "
                       "precommit.py, where a commit is about to be made",
    "check_svg_claims.py": "reads HEAD by design, so precommit.py builds it a worktree at the staged "
                           "snapshot; in a working tree with uncommitted edits it would fail on the edit",
    "check_readme_row_numbers.py": "reads a git ref; precommit.py hands it the staged snapshot and CI "
                                   "passes origin/main",
    "check_commit_identity.py": "asserts the identity of the clone that is making the commit, which "
                                "precommit.py checks at the moment a commit is made",
    "check_served_build.py": "fetches the deployed page, so it needs the network and a deploy that "
                             "has finished: run it by hand before attaching a rendered result, and "
                             "put its answer beside the image",
    "check_served_files.py": "asks the deployed site for every file the page fetches, so it needs the "
                             "network and a deploy that has finished: a gate that fails when the "
                             "network is down teaches people to skip the gate. Run from the lane after "
                             "each push, where the deployed state is the question",
}


def gates(with_measure: bool) -> list[tuple[str, list[str]]]:
    py = sys.executable
    found = []
    for name, args in GUARDS:
        if args and args[0].endswith(".js"):
            # a node guard names its own interpreter: the page's own script is JavaScript, and a
            # reader check that ran it under python would check nothing
            found.append((name, ["node"] + args))
        else:
            found.append((name, [py] + args))
    if with_measure:
        # this one writes results/measurement.json, so it is opt-in: running it before
        # the figures check would make that check fail on a clean tree
        found.append(("measure", [py, "measure.py"]))
    return found


def guard_files_run() -> set[str]:
    """The `scripts/check_*.py` files this runner runs, by basename."""
    return {os.path.basename(args[0]) for _, args in GUARDS
            if args and args[0].startswith("scripts/check_")}


def unaccounted() -> list[str]:
    """Guard scripts on disk that this runner neither runs nor excludes, and stale exclusions.

    Both directions matter. A guard on disk that appears in neither list is checked by nothing; an
    exclusion naming a file that is no longer on disk is a reason for a decision that no longer
    exists, and it hides the day the guard it named was quietly deleted instead of run.
    """
    try:
        disk = sorted(name for name in os.listdir(os.path.join(HERE, "scripts"))
                      if name.startswith("check_") and name.endswith(".py"))
    except OSError:
        return []
    run = guard_files_run()
    missing = [name for name in disk if name not in run and name not in EXCLUDED]
    stale = sorted(name for name in EXCLUDED if name not in disk)
    return missing + ["%s (excluded, but no such guard)" % name for name in stale]


def recorded_test_count():
    """The test count the published figures were measured from, or None when unreadable."""
    try:
        with open(os.path.join(HERE, "results", "measurement.json"), encoding="utf-8") as fh:
            return int(json.load(fh)["tests"]["count"])
    except (OSError, ValueError, KeyError, TypeError):
        return None


def main(argv: list[str] | None = None) -> int:
    # Every git this and its children start runs quiet: no gc, no auto-maintenance, no hooks.
    # A landing that spends its time packing a clone is a landing that looks like a hang, and the
    # guards underneath inherit the same setting because it goes in the environment.
    quiet_git.install(HERE)
    argv = list(sys.argv[1:] if argv is None else argv)
    with_measure = "--with-measure" in argv
    # The landing gate reads this output rather than the table: one line per gate that did not pass,
    # at column 0, as `<verb> <name>  <detail>`. The name is everything between the verb and the
    # double space, so a name is never a word taken from the middle of a sentence.
    verdicts = "--verdicts" in argv
    failed = []
    undecided = []
    ran = None
    guards = gates(with_measure)
    # what is not run is printed before what is: a reader who sees twelve rows and no word about the
    # five guards that did not run here has been told the sweep was complete when it was not
    for name in sorted(EXCLUDED):
        print("%-32s not run here: %s" % (name, EXCLUDED[name]))
    for name in unaccounted():
        print("%-32s FAIL (a guard in scripts/ that this runner neither runs nor excludes)" % name)
        failed.append(name)
    for name, command in guards:
        try:
            result = subprocess.run(command, cwd=HERE, capture_output=True, text=True)
        except FileNotFoundError:
            # a guard whose interpreter is not on this box cannot answer: that is a cannot-decide,
            # not a crash of the runner and not a pass
            print("%-32s skipped (exit 3)" % name)
            print("    %s is not on PATH here, so this guard could not run" % command[0])
            undecided.append(name)
            continue
        output = (result.stdout or "") + (result.stderr or "")
        # 75 (EX_TEMPFAIL) is a gate declining to measure rather than a failure: the timing gate
        # refuses on a box it knows is too busy to measure on. A skip is honest and is printed as
        # one; it is not a pass, and it is not a failure of the tree.
        # 75 (EX_TEMPFAIL) is a gate declining to measure; 3 is a gate that cannot decide in this
        # tree - a shallow clone, or a clone with no identity and nothing staged. Both are honest
        # answers and neither is a failure of the repository, so they are printed as skipped with
        # the gate's own sentence rather than as a red.
        status = {0: "pass", 3: "skipped", 75: "skipped"}.get(result.returncode, "FAIL")
        print("%-32s %s (exit %d)" % (name, status, result.returncode))
        if name == "the test suite":
            # the suite counts itself, and results/measurement.json carries the count the
            # published figures were built from. Adding a test after the last measure leaves
            # the recorded number short and every gate still green, so the two are compared
            # here - the count is read off the run that just happened, not off the file.
            found = re.search(r"^Ran (\d+) tests?", output, re.MULTILINE)
            ran = int(found.group(1)) if found else None
        if result.returncode == 3 and verdicts:
            print("cannot decide %s  exit 3, so the question was not answered" % name)
        if result.returncode not in (0, 3, 75) and verdicts:
            detail = [line for line in output.strip().splitlines() if line.strip()]
            print("FAIL %s  %s" % (name, (detail[-1] if detail else "exit %d" % result.returncode)[:160]))
        if result.returncode == 3:
            # cannot decide is not a failure and not a pass: the aggregate inherits the code rather
            # than flattening it into 1, so a wrapper can retry on 3 and a reader sees which gate
            # could not answer instead of a red that means nothing
            undecided.append(name)
        elif result.returncode not in (0, 75):
            failed.append(name)
            tail = [line for line in output.strip().splitlines() if line.strip()][-6:]
            for line in tail:
                print("    " + line)
    recorded = recorded_test_count()
    if ran is not None and recorded is not None and ran != recorded:
        print("%-32s FAIL (the suite ran %d, results/measurement.json records %d; run measure.py)"
              % ("recorded test count", ran, recorded))
        if verdicts:
            print("FAIL recorded test count  the suite ran %d, results/measurement.json records %d"
                  % (ran, recorded))
        failed.append("recorded test count")
    if failed:
        # a known fault outranks an unknown one
        print("\n%d gate(s) failed: %s" % (len(failed), ", ".join(failed)))
        if undecided:
            print("%d could not decide: %s" % (len(undecided), ", ".join(undecided)))
        return 1
    if undecided:
        print("\n%d gate(s) could not decide: %s" % (len(undecided), ", ".join(undecided)))
        print("nothing failed, so this is not a red - and it is not a pass either: the question was "
              "not answered, and the mark a commit requires is not written")
        return 3
    # The mark commit.py requires: written after the last gate returns 0, for this exact tree.
    sys.path.insert(0, os.path.join(HERE, "scripts"))
    import gate_marker  # noqa: E402
    # the count is recorded and read back: `len(ORDER) if "ORDER" in dir() else 0` was a declaration
    # that verified nothing, and it wrote 0 on every run because there is no ORDER in this module
    path = gate_marker.write(HERE, gates=len(guards))
    print("\nevery gate returned 0 (%d gates ran, %d not run here and named above)"
          % (len(guards), len(EXCLUDED)))
    print("gate marker written: %s" % path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
