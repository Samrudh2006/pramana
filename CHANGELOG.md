# Changelog

Every entry that changes a published hash says so at the top of the entry, in the plainest words
available: a hash an earlier release gave you will not verify against this one, and that has to be
known before anyone concludes their evidence changed.

## Unreleased

Fixes and controls landed after 1.8.0. One published hash changes: the `broken` example, whose evidence holds a
line that does not parse, now reports "partial evidence" as its verdict instead of "within-policy", so its
`report_sha256` is new (FACTS §6 carries it). Every other published hash is unchanged.

**The stamp**
- `index.html` and `build.json` are written to a temporary name and renamed into place. They were
  written with a truncating open, so a kill mid-write left the served page empty until the next
  deploy.
- The check that the stamp took was `assert stamped() == target`: an `assert` vanishes under
  `python3 -O`, and it never looked at `build.json`. Both files are read back now, and a stamp that
  did not take exits 1 instead of printing that it did.

**`ingest` says what it dropped**
- The conversion was the one place a partial read disappeared from the record: `ingest` wrote the records it could
  read, so a line that did not parse was simply absent from the file it wrote, and the next command's report said the
  evidence was complete - measured, a trace with one good line and one that did not parse produced a one-event file
  whose `verify` reported `complete: true, parse_errors: []`, with `ingest` exiting 0 and saying nothing. Each dropped
  line is named on stderr now, counted per file as `dropped` in the summary, and the command exits 3 unless
  `--allow-partial` is passed.

**The same rule for the other commands that read evidence**
- `policy-diff --evidence` over a trace with an unparsed line printed "evidence incomplete ... a clause that opens a
  gap could be hiding in what was not read" and exited 0, and `derive` over the same trace wrote a starting policy and
  exited 0 without mentioning the line at all. Both exit 3 now, and `--allow-partial` accepts the partial read on both,
  the way it does on `verify`. `derive` still writes the policy - it is the answer the evidence supports - and the code
  says the read was not whole.

**A clean verdict means the whole document was read**
- `verify` read LangSmith and LangChain exports as unrecognised evidence: a LangSmith file gave "partial evidence,
  0 events" and exit 1. Both are read now, through the same readers `ingest` uses, and what the reader classified as
  something other than a tool call (`chain`, `llm`, ...) is declared in the report as `evidence.not_modelled`.
- A record the reader could not classify - a run type outside the documented enum, a record that is not an event -
  makes the verdict "partial evidence", and the exit code 3. Before, such a run was either unreadable or counted as
  clean.
- **The exit codes changed for a partial read and for an empty one: 1 became 3.** 0 is the code that lets a build go
  green, and "within-policy" is a claim about what this tool saw; a document it could not read in full does not get 0.
  1 keeps its meaning, a finding about the agent. `--allow-partial` accepts a partial read, `--allow-empty` an empty
  one, `--allow-parse-errors` lines that did not parse. `ingest` returns 3 rather than 2 when it finds nothing it can
  read, and `ingest --strict` returns 3 rather than 2 when a session file could not be read: 2 is argparse in this
  tool, and "I could not read what you gave me" is cannot-decide. The CI workflow's own exit-code assertions were
  updated with them - they are the tests a local suite cannot run, which is how this reached CI before it reached me.
- The report's own `verdict` field says "partial evidence" now instead of "within-policy" beside an evidence section
  that said it was not complete: two answers to one question, and the page and the text verdict already gave the other
  one. Reports whose evidence is partial therefore change their hash.

**One call is one call**
- A LangChain stream emits up to four events about one tool call (`on_tool_start`, `on_tool_end`,
  `on_tool_error`, `on_tool_stream`). Counting starts alone made a call depend on an event a
  truncated stream or a filter can leave out: an `on_tool_end` with no start read as no call at all,
  and a denied tool passed unseen. The reader now groups a stream by `run_id`, so a call with only
  its end or error event is still a call, and the events of one call are one call rather than four -
  four is a wrong denominator for every budget. The folded events are named in the summary.
- A LangSmith run carries an `id`, and an export can hold the same run twice: two pages, two files,
  or one document carrying both the `runs` and the `items` envelope. The id is now what says one
  call, counted across the whole ingest, with `duplicate_runs` naming what was not counted twice.
- A tool call that carries no arguments cannot be checked for a path or a domain, and a guard that
  examined nothing must not read as a pass. `ingest` now says so per file - `no_arguments` in the
  summary and a line on stderr - so a policy's path clause does not look enforced over a call the
  check could not see.

**LangSmith and LangChain exports are read**
- A LangSmith export and a LangChain `astream_events` stream were refused with "no tool calls found in
  the input", which is honest and useless to the person most likely to try this tool. Both are read
  now, from the fields each framework documents: a run of `run_type` `tool` names its tool in `name`
  and its input in `inputs` (with `trace_id` as the scope, so one agent run's budget is not
  another's), and an `on_tool_start` event names it in `name` and its input in `data.input`. The
  `runs` and `items` envelopes of the query API are read, and `TOOL` in either case.
- Runs and events of the other types are counted and named in the ingest summary
  (`"not_modelled": {"chain": 1, "llm": 1}`) rather than dropped: a file of 400 runs holding three
  tool calls must not read as a file of three records.

**A wrapped export is read**
- `{"events": [...]}`, `{"records": [...]}` and the other single-key wrappers an export arrives in
  were refused with "no tool calls found in the input" and exit 2 - the sentence for an export with
  nothing in it, when the records were one key down. `ingest` unwraps one key holding a non-empty
  list of objects, and only for a document no reader already identifies, so an export that reads is
  never guessed at; a wrapper with two keys, or one holding strings, is still refused.

**The text verdict is bounded, and the report is not**
- A trace of 5,000 denied calls printed 15,003 lines and 644 KB of findings, and the verdict - the
  line a reader came for - is printed last, so a CI log that truncates loses it first. The text
  verdict now prints 200 findings and one sentence naming how many more the report holds and its
  `report_sha256`; `--json` and `--report` carry all of them. The `--baseline` list is bounded the
  same way. Measured: the same trace prints 605 lines and 25.8 KB.

**An export says what it left out**
- A MISP export's `info` line reported the capped count, not the report's: a report with 250
  findings produced an event saying "200 violations". Both exports stop at 200 findings, and
  neither said so. The MISP event now counts the report and carries one extra attribute naming
  what it does not hold; the SARIF run carries the same sentence as a tool-execution notification,
  the way its parse-error cap already did.
- A finding's `evidence` field cut at 200 characters without saying so. It carries the length now,
  the same way the sentence in `detail` does.

**A tool name keeps the spelling the evidence gave it**
- `normalise()` lowercased the tool name, and that value is what the report carried and what the
  evidence digest covers. A trace saying `"Shell"` was reported as `shell`, and a trace saying
  `"Shell"` and one saying `"shell"` produced the same `evidence.sha256` - two different files, one
  digest, which is the converse of what the hash is for. The name is now kept as it arrived; the
  checks casefold it, so a deny list naming `shell` still catches `SHELL`. Reports whose evidence
  spelled a tool in a case other than lowercase change their hash; every published example spells
  its tools in lowercase and none of their hashes moved.

**Evidence cannot drive the terminal**
- A tool name reached the text report as raw bytes, so a trace could carry an erase-line sequence
  and a carriage return followed by the sentence a clean verdict uses: a terminal erases the
  finding's line and shows that sentence instead, and a newline does the same to a CI log. Control
  characters, C1 controls and the bidi overrides are now printed as their escapes (`\x1b`, `\u202e`)
  in the text report and in a finding's `detail`, so a reader sees that the value holds them. The
  JSON keeps the value as it arrived: the report is the record, the text is the reading surface.

**A value out of the evidence, in the line a person reads**
- A tool name, path or domain reached the text report unbounded: a 10,000-character tool name
  produced a 10,036-character line where every other line is under 80, and that line is what a CI
  log shows. The text report now cuts such a value at 120 characters and says how long it was, and
  the same bound applies to the agent and tool named in a finding's header line. The JSON keeps
  every value whole: the report is the record, the text is the reading surface.

**The run button's busy state**
- `Run verify` set the button disabled and the status to "running", then blocked the tab in the same
  task, so neither was painted: at 100,000 events (8.9 MB, about 2.5 s in the tab) a click read as a
  freeze. The run now waits a frame before the check, with a timer for a background tab, where no
  frame is granted. `scripts/check_verify_paint.py` drives the click in both cases and runs in
  `check_all`.

**Line endings**
- `.gitattributes` carries `* -text`, so the checkout is byte-exact on every platform and every byte
  comparison here is a content comparison. `scripts/check_checkout_bytes.py` keeps the rule and the
  bytes true, and runs in `check_all`.
- `pramana_sha256` is a content hash: text line endings are normalised and a binary is hashed as it
  is. A Windows checkout holds CRLF where the commit holds LF, so the guard reported an unchanged
  verifier as a new one on that platform only.

**`diff` over different evidence**
- `diff` now warns when the two reports are about different evidence, naming both digests: a violation
  that cleared may simply not be in the new trace. It already warned about a changed build or policy.

**The suite's count**
- `scripts/check_test_count.py` compares the suite's recorded count with the count at HEAD and
  requires `docs/test-count.json` to explain any drop. A count compared with a remembered number is
  not a check.

**A record no check reads**
- `verify --coverage` names the events no check can reach, beside the checks that found nothing and
  the clauses the policy cannot reach.
- A trace of records whose type no check reads verified as within-policy and said nothing about it.
  It now prints "evidence note: N event(s) carry a type no check reads (mystery x2): they count in the
  evidence, and no check reaches them". The verdict and the report hash are unchanged.

**Order of evidence**
- The README's claim that a report is ordered by time is now tested in both directions: the same
  timestamped events in either order hash the same, and without timestamps the order moves the hash.

**Is the live page this checkout's page?**
- `scripts/check_served_build.py` compares the served `index.html` with this checkout's page by
  content: 0 identical, 1 a served page naming a commit this history does not have, 3 a deploy that
  is behind. The stamp names the commit the page was built from, so comparing it with HEAD reports a
  false alarm on every commit that does not touch the page.

**The page**
- "download report JSON" writes `<policy-id>-report.json`, and the page's report text is now
  byte-identical to `pramana.py verify --json`: keys sorted at every level, non-ASCII escaped the way
  Python's json escapes it. A guard runs the page's own serialiser in node and compares the bytes.
- The partial-evidence note read "1 line(s) of evidence could not be read". It says "1 line" or "3 lines".

**The verifier record**
- `check_asset_version.py` compared `build.json`'s `pramana_sha256` with the working tree, so the
  first change to `pramana.py` after the record was added could not pass the gate: the record names
  the previous commit's bytes by construction. It compares with the verifier at the commit the
  record names now, and a newer verifier in the tree is a note.
- In a shallow clone that commit cannot be read, which is cannot-decide (exit 3) rather than a wrong
  record; the CI job fetches full history so the question is answerable there.

**An export names its tool in the convention it uses**
- `ingest` read a span's tool only from `gen_ai.tool.name` and `execute_tool.*` names. OpenInference
  (`tool.name`, `openinference.span.kind=TOOL`) and Traceloop (`traceloop.entity.name`,
  `traceloop.span.kind=tool`, tool's name as the span name) both arrived as messages, so a tool the
  policy denies was reported within-policy. All three are tool calls now.

**A tool call is a call whatever word the trace uses**
- A record naming a tool under an unfamiliar type word (`call`, `invoke`, `tool_use`,
  `function_call`) used to be invisible to every check: `{"type": "call", "tool": "email"}` against a
  policy that denies email reported "within-policy, 0 violations" and exit 0. A record that names a
  tool is a tool call now, whatever its type says. Verdicts on traces that spell it `tool_call` are
  unchanged, so no published hash moves.

**README figures**
- `check_readme_row_numbers.py` dropped every single-digit number before comparing it, so a row
  stating 9 was never checked against a source saying 9. It also dropped the row's first cell, which
  is where every row states the figure it is about. Both are fixed: the old guard checked 38 numbers
  on this README, the new one 69, and a one-digit drift in a row's first cell is now refused.
- Four README rows state an event count while citing a pointer that carries the timing and not the
  count. They cite both now.
- `§5b`, `v1.7.7` and `utf-8` are identifiers, not figures, and are no longer read as claims.

**Refusals that are true**
- `check_commit_identity.py` returned 3 for two different situations: a clone whose next commit would
  carry someone else's name, and a clone with nothing staged whose inherited identity is the owner's.
  The second is a clean tree with a plain answer, so it returns 0 and says it inherits the owner's
  identity.
- `commit.py` said "git commit failed; nothing landed" on any non-zero exit, without reading the
  repository. It now reads HEAD back first: a commit that exists is reported with its sha and
  `git fsck --connectivity-only`, because a refusal that is not true makes the next run do the work
  twice.
- `check_staged.py --intends-all` on a tree identical to HEAD returns 0 with "nothing staged, nothing
  to check". It returned 1, and a guard that is red on a clean tree is one people learn to ignore.

**The gate runner**
- A guard in `scripts/check_*.py` that `check_all` neither ran nor excluded now fails the run. Five
  guards were in that state: each ran in `precommit.py` or CI, and nothing compared the directory to
  the list, so a sixth would have been run by nothing at all.
- The gate marker recorded `0` gates on every run - the count came from a name that does not exist in
  that module - and nothing read it back. It now records the number of gates the run executed, and a
  marker recording none is refused at commit time.
- `check_readme_row_numbers.py` returned 0 when it could not read its ref, so a missing README read
  like a clean sweep. It returns 3.

**Evidence reading**
- `ingest` warns when the file it writes lands in the folder it just read: that folder then holds
  every event twice, and verifying the folder reports findings the agent never made twice over.
- A file listed twice - a symlink or a hard link to a trace - is read once and named on stderr.
  Identity is the device and inode, so both kinds of link are caught; two separate files that
  happen to hold the same text are still two pieces of evidence.
- Only regular files are read. A named pipe called `trace.jsonl` used to hang the run with no
  output at all, waiting for a writer that was never going to come.
- `ingest -` reads stdin, so an export is converted without leaving a file behind:
  `cat otel-export.json | pramana.py ingest - | pramana.py verify policy.json -`.

**The `-` convention**
- `verify --report -` writes the report to stdout and the verdict text to stderr.
- `export --out -` writes the SARIF or MISP document to stdout and the summary to stderr.
- `policy-diff --evidence -` reads the evidence from stdin instead of raising a traceback about a
  file called `-`.
- Every command that reads evidence decides what `-` means in one function, and a test runs three
  commands with `-` to assert none of them writes a file by that name.

**Speed**
- Glob matching is compiled once per pattern instead of cached per pattern-and-path: 35.6% faster
  on a 100,000-event trace with 49,956 violations, 9.4% on the generated corpus, same verdict.

**Keeping the guards honest**
- Every measured number in a comment now carries the date it was measured: a comment that states a
  number rots like a fixture, and a count the set changes is a fixture nobody told it was one.
- `docs/CHECKS.md` records how a probe lies - a declaration with no check behind it, a crash read as
  a verdict, an exit code taken after a pipe, a mutation that lands outside the guard, a comment
  that states a number - each with the instance in this repository that made it real.

**Build and figure stamps**
- The page's stamp names the newest commit that changed a published file, not `HEAD`, and the gate
  refuses when it is behind - the site serves `docs/`, `results/` and the images, so a docs-only
  commit changes what a reader gets. A shallow clone is named rather than answered.
- `build.json` records the sha256 of the verifier this build shipped, so a reader can check that the
  `pramana.py` the page fetches is the one the build recorded, not merely that the key resolves.
- `results/figures.json` inherits its date from the measurement it describes instead of the moment it
  was rendered, which also makes the render byte-identical across runs. `SOURCE_DATE_EPOCH` dates a
  document only where there is no measurement to inherit from, and an epoch older than the
  repository's first commit is refused as an exported variable rather than honoured.

**The page**
- The hero sheet's heading says "shipped example", because the hero and the verdict pane are two
  report-shaped blocks on one screen and the hero does not move when you run something.
- A run that could not happen says so under the button instead of "ran locally, kept in the rail".
- `scripts/check_hero_sheet.py` holds every static field of the hero against the sample report, and
  `scripts/check_page_hashes.py` holds every hash in the page's markup against the record.

## 1.8.0 - 2026-12-30

**Report hashes change in this release.** A `report_sha256` or `evidence.sha256` produced by 1.7.x
will not match the same evidence under 1.8.0. The evidence did not change; the hash stopped covering
one fact about how it was stored.

- The evidence digest no longer covers `file`, the position of the file an event came from. It was
  there alongside `source`, the file's label, which had already been left out for the same reason:
  both describe how the evidence was filed, not what it said. With `file` in the digest, a directory
  of three sessions and its ingested single file - the same events, in the same order, saying the
  same things - produced two different `evidence.sha256` values. They produce one now.
  `DIGEST_FIELDS` lists every field that stays, with a line saying what it is.
- `ingest` normalises each event before writing it. The OpenTelemetry and chat-completions
  converters hand back raw records, and those records were written raw: read back, an ingested file
  produced different arguments from the directory it came from (`args` was an object in the file and
  a flattened string when the directory was read), so the same evidence had two digests depending on
  the route. The artifact a command writes is the evidence the next command reads.
- The report hash still differs between a directory and its ingested file, and deliberately: the
  report records how many files were read, which is a fact about the run. Two routes to one set of
  events give one `evidence.sha256` and two reports.
- The six example hashes on the page and in FACTS section 6 are regenerated, not typed.

## 1.7.7 and earlier

Not recorded here. The history before 1.8.0 lives in the commit log, and the entries below were
written as the work happened rather than reconstructed afterwards.
