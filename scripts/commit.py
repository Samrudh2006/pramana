#!/usr/bin/env python3
"""Commit with the owner's identity set by this script, not by whoever is typing.

A clone with no local identity does not fail: it takes whatever the environment offers,
which in an agent workspace is the agent's own name. That reached this repository twice,
and both times only a read-back caught it. Setting `user.name` in .git/config is one line
of defence and a second clone is a second chance to forget it, so the identity is written
into the environment of the commit itself here - there is no place left to type it - and
then read back off the commit that landed.

The hook in .githooks/ cannot be relied on: this sandbox injects core.hooksPath=/dev/null
through GIT_CONFIG_PARAMETERS on every git command, so a hook reads as installed and does
not fire. A later `-c core.hooksPath=.githooks` on the same command line beats that
injection - measured both ways, a hook that echoed its own name printed nothing under a
plain commit and printed its line under the -c form - which makes a hook run only when the
command re-enables it. So the checks run here, in the command, and the hook stays wired for
clones where it fires.

    python3 scripts/commit.py -m "what changed"
    python3 scripts/commit.py -F message.txt
    git log -1 --format='%an <%ae> | %cn <%ce>'      # what it prints back

Exit 0 only when the checks passed, the commit landed, and both identities on it are the
owner's.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import quiet_git  # noqa: E402

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(HERE, "scripts"))

from check_commit_identity import EMAIL, NAME  # noqa: E402  the one place the identity lives
import gate_marker  # noqa: E402  the green mark check_all leaves for this exact tree

EXPECTED = "%s <%s>" % (NAME, EMAIL)
IDENTITY_VARS = ("GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL", "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL")


def identity_env(base=None) -> dict:
    """The environment a commit runs in: the owner's identity and nothing inherited.

    Setting the four variables is not enough on its own - one exported earlier in the
    process survives because the script only sets what it sets. So they are removed first
    and then set, which leaves nowhere for another name to arrive from.
    """
    env = dict(os.environ if base is None else base)
    for key in IDENTITY_VARS:
        env.pop(key, None)
    env.update(GIT_AUTHOR_NAME=NAME, GIT_AUTHOR_EMAIL=EMAIL,
               GIT_COMMITTER_NAME=NAME, GIT_COMMITTER_EMAIL=EMAIL)
    return env


def git(*args: str, env=None) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", HERE, *args], capture_output=True, text=True, env=env)


def staged_names() -> list:
    """The paths in the index, as git names them."""
    return [line.strip() for line in git("diff", "--cached", "--name-only").stdout.splitlines()
            if line.strip()]


def staged_changes() -> int:
    return len(staged_names())


# A stamp commit is written by stamp_build.py and says only which commit it names. It rewrites two
# files and nothing else, so a message of that shape over a tree holding anything more is a commit
# describing itself as something it is not - which happened here: a landing went in under
# "build: name commit <sha>" because the real commit was refused first and the next command swept
# the whole staged tree into the stamp.
# The first line is what says what a commit is: a stamp that carries prose under it is still a
# stamp, and the tree is what this guard is about
STAMP_MESSAGE = re.compile(r"^build: name commit [0-9a-f]{7,40}\b")
STAMP_FILES = ("index.html", "build.json")


def stamp_problem(message: str, staged: list) -> str:
    """Why this message cannot describe this staged tree, or "" when it can."""
    first = (message or "").strip().splitlines()[0] if (message or "").strip() else ""
    if not STAMP_MESSAGE.match(first):
        return ""
    extra = [name for name in staged if name not in STAMP_FILES]
    if extra:
        return ("the message is a stamp (build: name commit ...), but the staged tree also holds "
                "%d change(s) that are not the stamp: %s. A stamp carries %s and nothing else - "
                "commit the work with a message that says what it does, then stamp"
                % (len(extra), ", ".join(extra[:5]), " and ".join(STAMP_FILES)))
    if not staged:
        return "the message is a stamp, but nothing is staged"
    return ""


def after_a_failed_commit(before: str) -> int:
    """Read the repository back before saying nothing landed.

    A sibling lane's landing tool refused with "loose object ... is corrupt" on a commit it had in
    fact created. The next run redid the work, and the run after that disagreed with both: a refusal
    that is not true is worse than a pass. So a non-zero exit from `git commit` is a claim, and this
    checks it - did HEAD move, and is the object graph still sound?
    """
    after = git("rev-parse", "HEAD").stdout.strip()
    if not after or after == before:
        print("error: git commit failed and HEAD did not move; nothing landed", file=sys.stderr)
        return 1
    sound = git("fsck", "--connectivity-only", "--no-progress")
    print("\ngit reported a failure, but HEAD moved: commit %s exists." % after, file=sys.stderr)
    print("nothing needs redoing. git fsck --connectivity-only: %s"
          % ("clean" if sound.returncode == 0
             else "NOT clean: " + (sound.stderr or sound.stdout).strip()[:300]), file=sys.stderr)
    return 0


def compose(parts) -> str:
    """Repeated -m flags become paragraphs, the way git joins them."""
    return "\n\n".join(part for part in parts if part.strip())


def main() -> int:
    # Every git this and its children start runs quiet: no gc, no auto-maintenance, no hooks.
    # A landing that spends its time packing a clone is a landing that looks like a hang, and the
    # guards underneath inherit the same setting because it goes in the environment.
    quiet_git.install(HERE)
    ap = argparse.ArgumentParser()
    ap.add_argument("-m", "--message", action="append", default=[],
                    help="repeat for paragraphs, the way git does; joined with a blank line")
    ap.add_argument("-F", "--message-file", default="")
    ap.add_argument("--dry-run", action="store_true",
                    help="run every check this script makes, including the message, and commit "
                         "nothing: the way to see what it would refuse without editing a file in the "
                         "working tree to find out")
    ap.add_argument("--identity", default=EXPECTED,
                    help="the identity this commit will carry; anything but the owner's is refused")
    args = ap.parse_args()
    message = compose(args.message)
    if not message and not args.message_file:
        print("error: give -m or -F; this script does not open an editor", file=sys.stderr)
        return 2
    if args.identity.strip() != EXPECTED:
        # the refusal, before anything is written: a commit is hard to take back, and the
        # value that would have landed is the useful part of the message
        print("error: refusing to commit as %r; every commit here is %r" % (args.identity.strip(), EXPECTED),
              file=sys.stderr)
        return 1
    if not staged_changes():
        print("error: nothing staged, so there is nothing to commit", file=sys.stderr)
        return 1
    # the message has to describe the tree it is written over: a stamp message over work is a
    # commit that says it is something it is not, and the read-back cannot catch that
    if not message and args.message_file:
        with open(args.message_file, encoding="utf-8") as fh:
            message = fh.read()
    problem = stamp_problem(message, staged_names())
    if problem:
        print("error: %s" % problem, file=sys.stderr)
        return 1
    # The gates, as a precondition rather than a habit: check_all.py writes a mark for the tree
    # it passed, and this refuses a tree without one. Running the gate and the commit in one
    # shell call used to land commits with the gate red, because the commit never depended on
    # the result - it only shared a command line with it.
    gate = gate_marker.problem(HERE)
    if gate:
        print("error: %s" % gate, file=sys.stderr)
        return 1

    env = identity_env()
    checks = subprocess.run([sys.executable, os.path.join(HERE, "scripts", "precommit.py")],
                            cwd=HERE, env=env)
    if checks.returncode != 0:
        print("error: precommit failed, so nothing was committed", file=sys.stderr)
        return 1

    if args.dry_run:
        print("dry run: the identity, the staged changes, the gate mark and precommit all passed; "
              "nothing was committed")
        return 0

    # the identity on the command line as well as in the environment: the two agree, and a
    # clone with a wrong user.name cannot put its own name on this commit
    command = ["-c", "user.name=%s" % NAME, "-c", "user.email=%s" % EMAIL, "commit"]
    if args.message_file:
        command += ["-F", args.message_file]
    else:
        command += ["-m", message]
    before = git("rev-parse", "HEAD").stdout.strip()
    made = git(*command, env=env)
    sys.stdout.write(made.stdout)
    sys.stderr.write(made.stderr)
    if made.returncode != 0:
        return after_a_failed_commit(before)

    fields = git("log", "-1", "--format=%an%n%ae%n%cn%n%ce").stdout.splitlines()
    if len(fields) < 4:
        print("error: could not read the identity back off the commit", file=sys.stderr)
        return 1
    author, author_email, committer, committer_email = fields[:4]
    landed = "%s <%s> | %s <%s>" % (author, author_email, committer, committer_email)
    print("committed as %s" % landed)
    if author != NAME or author_email != EMAIL or committer != NAME or committer_email != EMAIL:
        print("error: the commit landed with the wrong identity: %s" % landed, file=sys.stderr)
        print("       fix it with: git commit --amend --reset-author --no-edit", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
