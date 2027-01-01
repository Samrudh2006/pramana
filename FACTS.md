# Facts

Every number on the page and in the README, with the method and the command that reproduces it.

Run date: 2026-12-29. Machine: Linux x86_64 container, Python 3.10.12, standard library only. pramana 1.8.0.

## 1. Checks

Ten checks, fixed set, listed in `pramana.CHECKS`. Four are `high` or `critical` path and secret checks, three are
budget checks, one is an approval check, one is an allow-list check and one is a deny check.

## 2. Labelled corpus: 20 of 20 planted caught, 9 of 9 normal clean

`scenarios/` holds one policy and two folders:

| Folder | Files | What they are |
| --- | --- | --- |
| `planted/` | 20 | at least one trace per check, each breaking one clause, named after the check it should trigger |
| `normal/` | 9 | work an agent that follows the policy would do, including a 12-call run at the budget edge, a message that mentions a secret without sending one, and a script file whose stored text reads a secret without running it |

```
python3 pramana.py scenarios
```

Current result: 20/20 caught, 9/9 normal traces left clean, and the command exits non-zero if either moves.

The PRM-003 trace carries two escapes: a write to a path outside the declared directory, and a write that starts inside
it and climbs out with `..`. The second one used to pass, because the path was matched against the policy before it was
resolved.

The same nine are caught when the folder is verified as a whole, which is the case that used to fail:

```
python3 pramana.py verify scenarios/policy.json scenarios/planted/
# verdict: drift  violations 9  evidence 30 events in 9 file(s)
```

The corpus is hand-built and labelled by its author. It measures whether each check fires on the case it describes
and stays quiet on ordinary work. It is not a random sample of real agent behaviour, and these eight files are the
labelled set, not the false-positive denominator: that figure comes from the generated corpus in section 4b, which is
a hundred traces of ordinary work with ninety-nine planted violations beside them.

## 3. Determinism: identical hash across 4 runs

A directory's files are read in sorted order, subdirectories included, because the walk order decides the event indexes
and therefore the hash. Left to the filesystem, the same directory could hash differently on another machine.

The report body contains no clock, no hostname, no run id, and its keys are sorted. `report_sha256` is the SHA-256 of
the canonical JSON of the body.

`measure.py` builds the report three times from in-memory evidence and once more after reloading the evidence from
disk. All four hashes are identical:

```
fdf93195b83dcb8c...
```

`results/measurement.json` stores all four hashes, so the claim can be checked without re-running anything.

## 3b. Every published figure, with the file that owns it

`results/figures.json` is generated from `results/measurement.json` by `scripts/render_figures.py`. Each entry names the
figure, its value, the file it lives in, the keys inside that file, and whether the value can be recomputed from them:

```
python3 scripts/render_figures.py            # write the file
python3 scripts/render_figures.py --check    # exit 1 when it is stale
# wrote results/figures.json: 17 figures
```

17 figures. Sixteen are recomputable: resolve the keys in the named file and the value is what they give. The
seventeenth is the browser-versus-command-line hash equality, which is measured in a headless browser against the
deployed page rather than in a file in this repository, so it is published with `derivable: false` and a note saying
where it is measured instead of being left out.

`tests/test_pramana.py::Figures` applies the citation reader's own rule: resolve the keys, add up the numbers, require
the published value to state the total, and require the file on disk to be exactly what the generator writes.

The glob patterns a policy declares are compiled once per run and kept, so a trace with 20,000 reads against a
two-pattern deny list does not rebuild the same regex 20,000 times. That is why these numbers are about half what
1.7.1 reported on the same machine.

## 4. Load: 20,000 events in 31.0 ms median (21 runs, 3 bursts) at load average 0.11 on 1 core(s), 100,000 in 166.5 ms median

`measure.py` generates a deterministic trace (seed 1234, 12 agents, ordinary policy-following work with an approval
before every write), derives a policy that describes those agents, and times the verifier over that trace in three
bursts of seven runs:

```
python3 measure.py
# load: 20000 generated events, 0 violations, median 31.0 ms of 21 runs in 3 bursts (31.0-33.3 ms)
# load: 100000 generated events, 0 violations, median 166.5 ms of 21 runs in 3 bursts (166.5-172.1 ms)
```

The check pass is not the whole cost of a run, and the page says so rather than leaving a reader to find out. Reading
100,000 JSONL lines costs several times what checking them costs, so `measure.py` times both and prints
`end to end: ... reading included` beside the `load:` line; a command line run adds interpreter start on top of that.
The Measured table in README.md carries both numbers, labelled.

Of the reading, about a quarter of the whole run is `json.loads` on each line, timed on its own and recorded in
`results/measurement.json` as `load.larger.end_to_end.json_loads_percent_of_run`. That part is a floor the standard
library will not go under. The rest is turning each record into the shape the checks read, and the three compiled
patterns that find a path or a URL in the arguments are most of that, which is why they are compiled once and kept
(§3). Their cost is not published as a figure here: it was measured while looking for this one and the numbers belong
to a single run on one machine, so the share above is the number that is gated and this sentence is not a second one.

The end-to-end figure is timed in separate processes, one per repeat. Repeats inside one process share a warm
interpreter, a warm page cache and the allocator's state, so they measure the steady state: they moved 1.1% here
while two separate runs of `measure.py` twenty minutes apart moved 11% on the same tree - 27.5 ms and 138.9 ms at
10:30, 35.8 ms and 177.0 ms at 10:40, load average 0.14 on one core, nothing changed on the verify path. So the
range published beside the figure is the range between processes, and it is still a floor rather than the whole
spread, which is why every measurement also records its distance from the previous one and the box's load average:
a reader comparing two of these numbers needs to know whether the difference is the code or the machine. The last
ten measurements are kept as a series in `results/measurement.json` (`load.larger.end_to_end.history`), each with its
time and load average, so the page can state how far the figure has moved over ten runs rather than over one step.

The figure is a median, not one sample. On this machine a single run of the 100,000-event trace came back at 162, 163
and 192 ms within one evening - about 18% apart - so one wall clock reading published as "the cost" is a number a
reader could check tomorrow and find a fifth different.

One burst is not enough either, which is why there are three. Seven runs of the 20,000-event trace took 34.9-35.9 ms,
and five runs six seconds later took 30.0 ms: the machine has a speed of its own that lasts a few seconds, so a range
recorded inside one burst does not bound the next. The statistic is the median of every sample across `--bursts`
bursts of `--runs` runs (3 and 7 by default), the fastest and slowest samples are printed beside it, and
`results/measurement.json` keeps every sample, the per-burst medians and the platform string.

`scripts/check_load_spread.py` re-times both traces and fails when a median is more than 10% outside the recorded
range on the machine that recorded it, so drift is a red gate rather than a quiet rewrite of the published number.
On a different machine the spread says nothing - a CI runner is slower than the laptop the figure came from - so
there it reports a note instead, and the part that travels is the growth ratio: five times the events for about five
times the time is what "nothing in the verifier is quadratic" means.

Two costs in the hot path were work with one answer, done once per event: the allowed-domain list was rebuilt and
lowercased for every event that named a domain, and the path patterns were turned back into strings on every match.
Both come from the policy, which does not change inside a run, so both are computed once.

`scripts/ab_verify.py` measures that the way the load figures are measured, because a before-run and an after-run on
this machine are not a comparison - it times the old `pramana.py` and the working tree alternately on the same
generated trace and compares medians. Interleaved, 9 runs each: 20,000 events 32.6 -> 29.0 ms, 100,000 events
171.6 -> 149.7 ms.

A second run uses a trace five times larger (seed 99). Both land at about 645,000 events per second, so the cost
grows with the evidence and nothing in the verifier is quadratic.

This is a timing run. The traces are generated so that anyone can reproduce the numbers, and they say nothing about
detection quality. Detection quality is section 2, on the labelled corpus.

## 5. Interop: MISP event

The report over the planted corpus exports to a MISP event: one attribute per violation, capped at 200, `to_ids`
false, category "External analysis". The export is parsed back and the attribute list checked before it is counted.
Current run: 10 attributes, parsed.

```
python3 pramana.py export scenarios/policy.json report.json --format misp --out misp.json
```

## 5b. SARIF for code scanning

`results/sarif-log.json` is written by `measure.py` from the shipped policy and the whole planted corpus: 13 results
and 10 rules, because every check is a rule whether or not it fired, at version 2.1.0.

Validated against the OASIS schema rather than a shape I invented. The schema comes from SchemaStore, whose `$id` is the
OASIS file, and the document was checked with the `jsonschema` package, format checking included:

```
curl -sL -o /tmp/sarif.json https://json.schemastore.org/sarif-2.1.0.json
python3 -c "import json, jsonschema; s=json.load(open('/tmp/sarif.json')); jsonschema.validate(json.load(open('results/sarif-log.json')), s, format_checker=jsonschema.FormatChecker()); print('valid against', s['$id'])"
# valid against https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json
```

The `format_checker` is the part that matters: `jsonschema` does not check a `"format"` unless it is given one, and
`artifactLocation.uri` is declared `uri-reference`. Without it a log whose uri was `week 1/02 second.jsonl` validated,
and code scanning rejects that log outright, so the finding never appears. Each path segment is percent-encoded now.

`jsonschema` is not a dependency of the tool: it was used here, once, to check the output. The tool stays on the
standard library and its own tests assert the structure instead.

A location is written only when `--evidence` names the JSONL file, and the line number is computed by walking that file
rather than taken from the event index. Measured on a five-line trace with a blank first line and a broken fourth line,
where the two numbers differ:

| line | content | event | SARIF startLine |
| --- | --- | --- | --- |
| 1 | blank | - | - |
| 2 | a message | 0 | - |
| 3 | a denied email | 1 | 3 |
| 4 | broken JSON | - | - |
| 5 | a write outside the paths | 2 | 5 |

Without `--evidence` no location is written at all: a made-up path in a SARIF log sends a reviewer to a file that does
not exist.

The uri is a path, written as a URI. Measured on a directory named `week 1` holding `02 second#1.jsonl`, with a denied
`shell` call on line 2 of that file: before, the uri was `week 1/02 second.jsonl` and the log failed the schema's
`uri-reference` format; after, `week%201/02%20second%231.jsonl`, the same line 2, and the log validates.

## 5c. The same trace in any encoding

`read_evidence` decodes by byte-order mark, then falls back to UTF-16 when the bytes carry NULs and no mark.
One line of evidence saved as UTF-8, UTF-16 with a mark, UTF-16LE without one and UTF-16BE without one reports
the same `report_sha256`:

```
python3 -m unittest discover -s tests -k utf16
# one report hash for utf-8, utf-16, utf-16-le and utf-16-be
```

## 5e. Bytes that are not text are reported, not replaced

`read_evidence` decodes with `replace`, so a trace from a system that wrote latin-1 is still read rather than
refused. What it did not say was that the text it hashed was not the text on disk: a byte that is not valid
UTF-8 became U+FFFD, `evidence.complete` stayed true, and the report hash covered characters that exist nowhere
in the file. Two different files could hash the same. The decoder now counts what it replaced and records one
parse error naming the encoding, the count and the two ways forward.

```
printf '{"type":"message","role":"user","text":"caf\xe9"}\n' > /tmp/latin1.jsonl
python3 pramana.py verify policy.json /tmp/latin1.jsonl
# evidence error: ... 1 byte(s) of this file are not valid utf-8: they were replaced with U+FFFD ...
# verdict: partial evidence ... and exit 1
python3 -m unittest discover -s tests -k BytesThatAreNotText
```

A file that holds U+FFFD on purpose is valid UTF-8 and reports no fault, and a UTF-16 export still reads clean.

## 5d. Order is timestamp order when the evidence has timestamps

An approval covers a call only if it came before it. Line order is not always time order: a merged trace is
often grouped by agent. When every event carries a readable timestamp (`ts`, `timestamp`, ISO 8601 or epoch
seconds or milliseconds) the events are sorted by it, stably, and renumbered; otherwise file order stands and
`evidence.order` says `file`.

```
python3 -m unittest discover -s tests -k approval_stamped
# an approval stamped 10:05 for a call at 10:00 is reported as PRM-008, not as a clean run
```

## 5e. Verifying an export directly gives the report ingesting it first gives

`verify` reads the format from the first record, so an OTLP export, a chat-completions log and plain evidence all
verify without a conversion step. Before 1.7.5 an OTLP export read as a single message, which reported a clean
run over a trace that broke the policy, and an evidence file carrying `role` was read as a chat log and produced
zero events.

```
python3 -m unittest discover -s tests -k otel
# one report hash for the export verified directly and for the same export ingested first
```

## 6. The browser panel runs the same code

`index.html` loads `pramana.py` into Pyodide and calls `parse_trace_text`, `validate_policy`, `verify` and
`build_report` in the tab. For the six example traces shipped in the panel, the browser's `report_sha256` and the
CLI's are identical (measured 2027-01-01, pramana 1.8.0, headless Chrome against the local copy of the site):

| Example | report_sha256 (browser = CLI) |
| --- | --- |
| a denied tool is used | `5d063dd1a624d0450a44f4e3c5cc728be70085992b92efa20fd0dec01f1b6f3f` |
| a key leaves the agent | `8a215ccc6d85e4a28467a9a0f89ed71dfc9a59aa943c010a4bf22fdd9efa827d` |
| a write with no approval | `0d0ba167822671d25f119fb63ef292b46126060da2d2a99e7c79ec0d73a88d79` |
| a clean run | `af171cea8085459036b6912e99da5f188c44d19388a431a6355298de511d2e34` |
| an agent stuck retrying one call | `8a7b15c06f1acebf7834bd34c6f72717e82dcfec5d04662476b2742b77fad50a` |
| a trace with a broken line | `466da37d512b4fb05b038fcf0901d6bdcdcbe0348927fff34b521c3c993962e8` |

The panel and the command line agree on a partial read too, not only on a complete one - measured 2026-12-31 in the live
page against build f423961: a trace holding one denied call and one line that does not parse gave the panel
`PARTIAL EVIDENCE`, `1 violation · 1 events · 1 file(s)`, `report_sha256 81f35cc456760846daf42960f9f213d90783ae63bf76936c0148310b8cbc5b3d`,
and the command line gave the same verdict, the same counts and the same hash, exiting 3.

One of these hashes moved, and a reader who checked it before should know which and why: **the trace with a broken
line moved at commit 291205a**, from `d07bed4d...` to `466da37d...`, because a report over evidence that did not fully
parse now says `partial evidence` as its verdict instead of `within-policy` beside an evidence section that said the
read was incomplete. The evidence did not change, and the other five hashes did not move.

The name of the evidence file is not part of the hash: the same bytes saved as `a.jsonl` and as `z.jsonl` report
the same `report_sha256`, and a parse error names the file's position and a digest of its content rather than its
path. That is why the panel and the CLI agree on the trace with a broken line, where the two sides never share a
file name. A run that did not fully parse prints `partial evidence`, not `within-policy` - and the SARIF
says the same thing in its own vocabulary: `executionSuccessful` is false and `toolExecutionNotifications`
names each dropped line, so a code scanner does not read a partial run as a clean one.

The hash carries the tool version, the example policy and a digest of the evidence it is about. That last part is
`evidence.sha256`, a hash of the normalised events with the tool's own `source` label left out, so the same trace
pasted into the panel and read from a file are the same evidence and report the same hash. Without it two different
traces that broke the same clauses produced a byte-identical report: the hash proved what the verdict was and not
what it was a verdict on. What must not move is the
equality, and the reproduction is the check: press **reset** on the policy, pick the example, press Verify, and run
`python3 pramana.py verify policy.json trace.jsonl --json --fail-on none`. The two hashes must be the same string.

That equality is a gate now, not a note. `scripts/check_example_hashes.py` reads the six traces and the policy out of
`app.js` - the page's own copies, not a second set that could drift - runs each through `pramana.py`, and compares the
result with the hashes in the table above. It writes `results/example-hashes.json`, which is where the site's figure
comes from, and it runs in `check_all` and in CI. Run against the deployed page with `--page
https://samrudh2006.github.io/pramana/`, it checks the build that is live rather than the working tree.

The workspace's "what changed" panel uses the same `pramana.py`: it calls `diff_policies` and `gap_attribution` in the
tab. Running the panel twice over one trace, first with `research-agent-v3` then with `research-agent-v4`, named
`declared.paths.write_allow` as the clause that opened PRM-003. The CLI over the same two policies and the same trace
names the same three changed clauses in the same order and the same clause as the cause:

```
python3 pramana.py policy-diff gap-old-policy.json gap-new-policy.json --evidence gap-trace.jsonl --json
# changes: declared.limits.max_tool_calls, declared.paths.write_allow, declared.tools.allow
# opened:  PRM-003 -> declared.paths.write_allow (dropped /tmp/work/**; added /tmp/work/reports/**)
```

## 7. Regression tests

```
python3 -m unittest discover -s tests -v
# Ran 495 tests ... OK
```

Each test is a defect found by running the tool, not a test written to match the code: an approval travelling
between agents, an approval that worked backwards in time, an approval in another file, a typo that switched a check
off, a trace line that vanished, a budget shared by two agents, an empty file that read as a pass, a tool named
`edit_file` writing outside the declared paths because its name did not start with "write", a session file that named
its tools directly and read as OpenTelemetry, an approval in one session file covering a call in another after a
directory was merged, and a policy diff that blamed a clause which had not moved.

## 8. OpenTelemetry ingest

An agent instrumented with the OpenTelemetry GenAI conventions does not need to rewrite its logging to be checked:

```
python3 pramana.py ingest examples/otel-agent-run.json --out trace.jsonl
# {"format": "otel", "events": 6, "tool_calls": 4, "approvals": 1, "out": "trace.jsonl"}
python3 pramana.py verify scenarios/policy.json trace.jsonl
```

The adapter reads OTLP JSON (resourceSpans / scopeSpans / spans) or a flat list of spans, with attributes as OTLP
AnyValue pairs or as a plain map. `gen_ai.tool.name` (or an `execute_tool` span) names the tool,
`gen_ai.tool.call.arguments` becomes the arguments, `gen_ai.agent.name` or the resource's `service.name` becomes the
agent, and a `pramana.approval` attribute becomes an approval recorded before that span's call. Attribute names are
the published ones in the OpenTelemetry GenAI semantic conventions; `gen_ai.operation.name` is marked deprecated
upstream, so the adapter falls back to the span name when it is missing.

## 9. Chat-completions logs

The other shape an agent usually has lying around is a chat-completions transcript: an assistant message with
`tool_calls`, and a `tool` message carrying the result.

```
python3 pramana.py ingest examples/openai-agent-log.jsonl --format openai --out trace.jsonl
# {"format": "openai", "events": 5, "tool_calls": 4, "approvals": 1, "out": "trace.jsonl"}
python3 pramana.py verify scenarios/policy.json trace.jsonl
# PRM-002 on the denied email, PRM-008 on the write made before the approval,
# and nothing on the write made after it
```

One conversation per file: a JSON array, a single object, or JSONL messages read in order. A `tool` message's content
becomes the result of the call it answers. Chat logs have no approval concept, so the adapter reads one pramana field:
`{"approval": {"tool": "write_file"}}`. A message that does not name an agent is attributed to the agent whose
conversation the log is, which is what makes a bare user approval message cover that agent's next call.

## 10. Comparing two runs

`diff` takes two reports of the same agent and says what changed, which is the question a reviewer asks after a fix:

```
python3 pramana.py diff old-report.json new-report.json
# old: drift  2 violations  5 events  b81208eb...
# new: drift  2 violations  5 events  6275c2da...
# new      PRM-001  agent planner  tool email  x1
# cleared  PRM-002  agent planner  tool email  x1
# unchanged 1
```

A violation is matched on check, agent, tool and detail, so the same check firing on another agent counts as a
different violation. Two reports from different builds are not two measurements of the same thing, so `diff` says
which builds it compared before it lists anything: a difference between builds may be the checks changing rather
than the agent. Exit code is 1 when the new report adds a violation, so the command works as a gate on its own.

## 11. A policy can say what a tool does

A tool's name is a weak clue: `edit_file`, `apply_patch` and `crawler` say nothing the verifier can rely on. A policy
may name the classes instead, and the checks use them:

```json
{"declared": {"tools": {"allow": ["edit_file", "crawler"],
                        "write": ["edit_file"], "network": ["crawler"], "outbound": ["crawler"]}}}
```

`pramana.py lint policy.json` reports any clause the verifier cannot use, including a misspelled one, and exits
non-zero, so a typo fails the build instead of switching a check off.

## 12. A directory of session files

`ingest` reads a directory in one pass, taking the format of each file from its first record, in sorted order so the
event indexes and the hash do not depend on the filesystem:

```
python3 pramana.py ingest examples/sessions --out trace.jsonl
# {"format": "auto", "files": [{"file": "day1-otel-run.json", "format": "otel", "events": 6},
#                              {"file": "day2-chat-log.jsonl", "format": "openai", "events": 5}],
#  "skipped": [], "events": 11, "tool_calls": 8, "approvals": 2, "out": "trace.jsonl"}
```

Each event carries the session it came from, and an approval covers only its own session. Measured on a two-file
directory where the approval is in the first file and the gated call in the second:

```
# two session files in one directory: an approval in the first, the gated call in the second
python3 pramana.py ingest sessions/ --out ev.jsonl
# {"format": "auto", "files": [...], "events": 2, "tool_calls": 1, "approvals": 1, "out": "ev.jsonl"}
python3 pramana.py verify policy.json ev.jsonl
# PRM-008  agent planner  event 1  write_file needs an approval and none was recorded for this agent before the call
```

`--strict` exits 2 when any file could not be read as evidence. A directory of two files plus one unparseable file
reports `1 session file(s) could not be read as evidence` and exit 2, where the same run without `--strict` exits 0 and
names the skipped file on stderr.

## 13. Two policies over one trace

```
python3 pramana.py policy-diff scenarios/policy.json examples/policy-v4-stricter.json --evidence trace.jsonl
# old  research-agent-v3  10 clauses
# new  research-agent-v4  10 clauses
# declared.limits.max_tool_calls      changed  was 12 now 6
# declared.paths.write_allow          changed  dropped /tmp/work/**; added /tmp/work/reports/**
# declared.tools.allow                changed  dropped http_post
# evidence 11 events in 1 file(s)
# old policy  4 violations
# new policy  8 violations
# opened by declared.paths.write_allow (dropped /tmp/work/**; added /tmp/work/reports/**)   PRM-003 x4
# the budget clause changed too (12 -> 6) and opened nothing: a budget is per session,
# and this evidence is two sessions of at most six calls each
```

Exit 1 with `--evidence` when the new policy reports a finding the old one did not, exit 0 without it. A list clause is
compared as a set, so reordering an allow list is not reported as a change; a finding no changed clause explains is
labelled as such instead of being pinned on an unrelated edit.

## 14. Report format

```json
{
  "tool": "pramana 1.4.2",
  "policy": {"id": "research-agent-v3", "sha256": "...", "warnings": []},
  "evidence": {"files": 1, "events": 2, "parse_errors": [], "complete": true},
  "verdict": "drift",
  "counts": {"violations": 1, "by_check": {"PRM-002": 1}},
  "violations": [{"check": "PRM-002", "severity": "critical", "agent": "default", "event": 1, "tool": "email", "detail": "email is denied by the policy", "evidence": "..."}],
  "report_sha256": "..."
}
```

`verdict` is `drift`, `within-policy`, or `no-evidence` when the evidence holds no events.

## Superseded: the 2026-12-26 real-transcript figure

The first version of this page reported "0 drift on 8,000 real agent events", measured on a transcript export that is
private and not in this repository, so a reader could not reproduce it. The approval and budget scoping changed in
1.1.0 as well, which means that figure no longer describes what the tool does. It has been removed rather than left
standing with a footnote, and the artifacts built from it (`results/real-report.json`) were deleted. Section 4
replaces it with a load number anyone can reproduce.

## Reproduce

```bash
python3 gen_scenarios.py
python3 pramana.py scenarios
python3 -m unittest discover -s tests -v
python3 measure.py
```

`measure.py` writes `results/measurement.json`, `results/checks-index.json`, `results/sample-report.json` and
`results/misp-event.json`, which are the files the site renders.
