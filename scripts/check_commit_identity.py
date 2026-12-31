#!/usr/bin/env python3
"""Every commit carries the repository owner's identity, on author and committer.

The rule is the owner's: commits in this repository are authored and committed by
Venkata Satya Samrudh Dwivedula <samrudhdwivedula12@gmail.com>, with no agent name
anywhere. A clone that has no local identity does not fail loudly - it silently takes
whatever the environment offers, which in an agent workspace is the agent's own name.
That happened here, twice, and the only reason it was caught is that the identity was
read back afterwards.

    python3 scripts/check_commit_identity.py

Checks three things: the configured identity, any GIT_AUTHOR_*/GIT_COMMITTER_* the
environment would override it with, and the identity on HEAD.

Exit 0 when every answer is the owner's, **1** when a commit would carry someone else's identity,
and **3** when this clone cannot answer at all - no identity configured with nothing staged, or a
shallow clone whose history cannot be read. A fresh clone is the second case, and it is not a
failure of the repository.
"""

from __future__ import annotations

import os
import subprocess
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NAME = "Venkata Satya Samrudh Dwivedula"
EMAIL = "samrudhdwivedula12@gmail.com"


REPO = HERE


def git(*args: str) -> str:
    return subprocess.run(["git", "-C", REPO, *args], capture_output=True, text=True).stdout.strip()


def main(argv=None) -> int:
    global REPO
    import argparse
    parser = argparse.ArgumentParser(description="the owner's identity, on author and committer")
    parser.add_argument("--repo", default=HERE, help="the clone to judge (default: this one)")
    args = parser.parse_args(argv)
    REPO = args.repo
    """Three answers, and they must not be confused.

    **1 - a commit is wrong.** The identity this clone would use, or the identity on HEAD, is not the
    owner's. That is a failure about the repository.

    **3 - this clone cannot answer.** No identity is configured and nothing is staged, so there is no
    commit to judge; or the clone is shallow, so the history behind HEAD cannot be read. A fresh
    clone is exactly this: reporting exit 1 there tells a reader "the code is wrong" about a tree
    where nobody was going to commit. Exit 3 says which question could not be answered, and the
    caller decides.

    No count is printed in either case: a formatted number that can be zero or missing is a number
    nobody can act on.
    """
    problems = []
    undecided = []

    name = git("config", "--get", "user.name")
    email = git("config", "--get", "user.email")
    local_name = git("config", "--local", "--get", "user.name")
    local_email = git("config", "--local", "--get", "user.email")
    staged = bool(git("diff", "--cached", "--name-only"))

    if not staged and not local_name and not local_email and (name, email) == (NAME, EMAIL):
        # Two different situations used to share one answer. "Nothing staged, so there is nothing to
        # check" is not a cannot-decide: on a machine whose global identity is the owner's, a clone
        # with no repository-local identity would commit correctly, and exit 3 there told a reader
        # the clone could not be judged when the question had a plain answer.
        print("nothing staged, nothing to check: this clone has no repository-local identity and would "
              "inherit the owner's, %s <%s>" % (name, email))
    elif not staged and not local_name and not local_email:
        # A fresh clone inherits whatever identity the machine has, which in this environment is the
        # agent's own - the hazard this guard exists for. But with nothing staged there is no commit
        # to judge, and reporting a failure about the repository would be wrong: the tree is fine,
        # the clone has not been set up yet. Name the inherited identity, so the risk is visible.
        # Not "no identity is configured": in this environment a fresh clone inherits the agent's own
        # identity from the global config, so the true statement is what it inherits and what a commit
        # here would say. A refusal that misdescribes the state is the same fault one layer up.
        inherited = ("%s <%s>" % (name, email)) if (name or email) else "no identity at all"
        undecided.append("this clone has no repository-local identity and nothing is staged, so there "
                         "is no commit to judge; a commit made here would be authored by %r, "
                         "inherited from the global config" % inherited)
    else:
        for key, got, want in (("user.name", name, NAME), ("user.email", email, EMAIL)):
            if got != want:
                problems.append("%s is %r, and every commit here must say %r"
                                % (key, got or "(unset)", want))

    for key in ("GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL", "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL"):
        value = os.environ.get(key)
        if value and value not in (NAME, EMAIL):
            problems.append("%s=%r in the environment overrides the identity for this commit" % (key, value))

    if git("rev-parse", "--is-shallow-repository") == "true":
        undecided.append("this clone is shallow, so the commits behind HEAD cannot be read; fetch with "
                         "full history to check them")
    elif git("rev-parse", "--verify", "HEAD"):
        author = git("log", "-1", "--format=%an <%ae>")
        committer = git("log", "-1", "--format=%cn <%ce>")
        want = "%s <%s>" % (NAME, EMAIL)
        if author != want:
            problems.append("HEAD's author is %r, not %r" % (author, want))
        if committer != want:
            problems.append("HEAD's committer is %r, not %r" % (committer, want))

    if problems:
        for problem in problems:
            print("  - %s" % problem)
        print("commit identity is not the owner's: "
              'git config user.name "%s"; git config user.email %s' % (NAME, EMAIL))
        return 1
    if undecided:
        for line in undecided:
            print("  - %s" % line)
        print("cannot decide about commit identity in this clone")
        return 3
    print("commit identity: %s <%s> on author and committer" % (NAME, EMAIL))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
