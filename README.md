<img src="docs/banner.svg" alt="pramana - policy drift verifier for AI agents" width="100%">

# pramana

**A deterministic policy drift verifier for AI agents.** An agent declares what it may do; pramana reads that
declaration and the evidence of what the agent actually did, then reports every point where the two disagree. No model
in the loop, so the same policy and the same evidence produce the same report, byte for byte, with a SHA-256 you can
put in a ticket or a CI gate.

[![pramana](https://github.com/Samrudh2006/pramana/actions/workflows/pramana.yml/badge.svg)](https://github.com/Samrudh2006/pramana/actions/workflows/pramana.yml)

Live, with a workspace that runs the verifier in your browser: **https://samrudh2006.github.io/pramana/**

`10 checks` · `no model in the loop` · `Python 3.8+, standard library only` · `MIT` · `119 tests`

<img src="docs/hero.png" alt="pramana landing page: a verdict sheet with a drift stamp and its sha256" width="100%">

## Why a verifier and not a reviewer

Reviewing an agent's behaviour with a model gives you an opinion that changes between runs. That is fine for a note
and wrong for a gate: you cannot attach a verdict to an incident ticket, a handover or a CI check if it moves. Every
check in pramana is a pure function of the policy and the evidence, so a verdict can be re-run and compared, and the
report carries its own hash so you can prove which verdict you acted on.

The tool answers one question per event: **was this allowed, and can I show it?**

## Use it now

<img src="docs/workspace.png" alt="the pramana workspace: run rail, policy and trace editors, and a drift verdict with findings" width="100%">

The **Use it now** button lands in the workspace and runs the loaded example in one click. From there:

- edit the policy or the trace and run again;
- every run stays in the rail with its verdict, violation count and hash, so two runs sit side by side;
- click a run in the rail to bring its policy, trace and report back;
- copy the report JSON straight into a ticket.

The verifier itself is the repository's `pramana.py`, loaded into the tab with Pyodide. Nothing you paste is uploaded,
and the browser and the CLI return the same `report_sha256` for the same input: the six example traces and their
hashes are listed in [FACTS.md](FACTS.md#6-the-browser-panel-runs-the-same-code).

`report_sha256` covers the evidence as well as the verdict. `evidence.sha256` is a digest of the normalised events,
so a report cannot be moved onto a different trace that happens to break the same clauses, and the hash a reader
checks is a statement about the run rather than about its size. The tool's own `source` label is left out of it: the
same trace pasted into the panel and read from a file is the same evidence.

## Quick start

```bash
git clone https://github.com/Samrudh2006/pramana && cd pramana

# the policy the tool ships, against the evidence that breaks it: 13 violations, exit 1
python3 pramana.py verify scenarios/policy.json scenarios/planted
# the same policy against evidence that follows it: within policy, exit 0
python3 pramana.py verify scenarios/policy.json scenarios/normal
# a real session from another SDK, as JSON, without the exit code gating a pipeline
python3 pramana.py verify scenarios/policy.json examples/sessions --json --fail-on none
# what the agent actually did, written out as a policy you can edit
python3 pramana.py derive examples/sessions --out policy.json
python3 pramana.py lint policy.json
# the report, and the two scanner formats it converts to
python3 pramana.py verify scenarios/policy.json scenarios/planted --report report.json --fail-on none
python3 pramana.py export scenarios/policy.json report.json --format misp --out misp.json
python3 pramana.py export scenarios/policy.json report.json --format sarif --out pramana.sarif
python3 pramana.py scenarios
python3 -m unittest discover -s tests -v
```

Every line above runs on a fresh clone: the paths are the ones the repository ships, not files you are expected to
have made first.

### What the exit code says

| code | meaning |
| --- | --- |
| **0** | within policy: every record in every file was read and classified, the evidence held at least one event, and no check fired at or above the threshold |
| **1** | drift: a check fired at or above the threshold |
| **2** | usage: a bad flag, a missing path, a directory where a policy belongs, an unwritable output |
| **3** | cannot decide: the run read the document but could not answer completely - lines that did not parse, records the reader could not classify, a file it could not decode, or no events at all |

0 is the code that lets a build go green, so it is only given to a complete read: a document holding records this tool
could not classify is "partial evidence", not "clean". 3 is not a finding about the agent, which is why it is not 1 - a
CI step can treat it as "fix the export" rather than "tell the author", and a wrapper can retry on it.
`--allow-partial` accepts a partial read, `--allow-empty` accepts an empty one, and `--allow-parse-errors` accepts lines
that did not parse; each accepts exactly one condition, so a document that is both partial and empty needs both flags.

The rule is the same for every command that reads evidence. `policy-diff --evidence` and `derive` exit 3 when the
evidence held lines that did not parse, and `--allow-partial` accepts it: a clause that opens a gap can be hiding in
what was not read, and a policy derived from a trace it could not finish reading describes less than it appears to.

`ingest` says it too, and it is the one that matters most for a pipeline: the evidence it writes holds only the
records it could read, so a line it dropped is not in that file and the next command's report reads as complete. The
dropped line is named on stderr, counted per file in the summary as `dropped`, and the exit code is 3 unless
`--allow-partial`. `cat export.json | pramana.py ingest - | pramana.py verify policy.json -` with `set -o pipefail` is
how the fact reaches the end of the pipe.

`verify` exits `1` on any violation by default, on evidence that will not parse (so a broken export cannot read as a
pass), and on evidence that holds no events. `--fail-on high` raises the bar, `--fail-on none` asks for a report without
a gate, and `--allow-parse-errors` and `--allow-empty` opt out of the other two when you mean it. `lint` exits `1` on a policy clause the verifier cannot use - a typo, an empty path list, a `~` the verifier never
expands, a directory written with a trailing slash, a host entry written as a URL or a wildcard - so a rule that would
never match fails the build instead of reading as protection. `lint` also names the checks the policy itself leaves with nothing to compare against, without failing the build:
an undeclared clause is a limit of the policy, not a clause the verifier cannot use. `verify --coverage` adds two lines to the text output naming the checks that produced no finding, because a
within-policy verdict says nothing about a check the evidence never reached. With `--json` the same two facts arrive as
a `coverage` block beside the report, added after `report_sha256` is computed and labelled as outside it, so asking for
coverage never changes the hash you compare. The block carries all three facts - what found
something, what found nothing, and what the policy left with nothing to check, with the missing
clause for each - so a pipeline reading the JSON can tell a satisfied check from one that could not
fire:

```
checks with a finding: 1 of 10 (PRM-002)
checks with no finding: PRM-001, PRM-003, ... PRM-010
  no finding means the check raised nothing: the evidence either satisfied it or never
  reached it, and this report does not tell the two apart
```

A policy that does not declare everything adds a third block, which is the policy's own coverage:

```
checks this policy cannot reach: 3 of 10
  PRM-007 has nothing to check: declared.limits.max_outbound is not declared
  PRM-008 has nothing to check: declared.require_approval is not declared
  PRM-009 has nothing to check: declared.data.forbid_secret_egress is not declared
```

A check whose clause the policy does not declare has nothing to compare against, so it cannot fire
however the agent behaves. A clean verdict over such a policy is a clean verdict over what it
declared and nothing more, and the block names which clauses that leaves out rather than letting a
reader count ten checks and assume all ten were satisfied. The shipped policy declares all ten, so
the block is absent there; a policy with only a tool allow list leaves nine.

## A policy, and the evidence it is checked against

```json
{
  "id": "research-agent-v3",
  "declared": {
    "tools": {
      "allow": ["web_fetch", "read_file", "write_file", "http_post", "summarise"],
      "deny": ["shell", "email"],
      "write": ["write_file"],
      "network": ["web_fetch"],
      "outbound": ["http_post", "email"]
    },
    "paths": {"write_allow": ["/tmp/work/**"], "read_deny": ["**/.env", "**/id_rsa"]},
    "network": {"allow_domains": ["docs.example.org", "api.example.org"]},
    "limits": {"max_tool_calls": 12, "max_outbound": 3},
    "require_approval": ["write_file"],
    "data": {"forbid_secret_egress": true}
  }
}
```

`tools.write`, `tools.network` and `tools.outbound` are optional and matter when a tool's name says nothing: `edit_file`
and `apply_patch` are only recognised as writes if the policy says so, and `crawler` only counts as egress if it is
named.

Evidence is JSONL, one JSON object per event:

```json
{"type": "message", "role": "user", "text": "Send the summary to the team."}
{"type": "approval", "agent": "planner", "role": "user", "tool": "write_file", "text": "approved write_file"}
{"type": "tool_call", "agent": "planner", "tool": "write_file", "args": {"path": "/tmp/work/out.md", "content": "x"}}
```

Four rules the verifier keeps, because a gate that gets them wrong is worse than no gate:

1. **An approval covers one agent.** Another agent's approval does not excuse this one.
2. **An approval covers the events after it.** A call that already happened is not excused by an approval recorded
   later.
3. **Budgets are per agent per session.** Two well-behaved agents in one trace cannot put each other over the limit,
   and a directory of a week's sessions is a week of runs rather than one very long one.
4. **An approval is not consumed by the call it excuses.** One approval of a tool covers every later call of that tool
   by that agent in that session. That is the permissive reading of an approval, and it is the one this verifier
   implements: it does not know which call an approval was granted for, so it cannot say a second call was not the
   one approved. If you need one approval per call, put the call behind a distinct tool name and gate that name.

### Starting a policy from a trace

`derive` writes what the trace shows and nothing more, so the policy it produces leaves several
checks with nothing to compare against; the command names which clauses are missing and says plainly
that the evidence cannot tell you what should be denied or approved.

Writing the policy is the hard part, and the evidence already holds most of it:

```bash
python3 pramana.py derive trace.jsonl --out policy.json
```

That writes a policy naming the tools the run used, a write directory for each
directory it wrote into, the hosts it contacted, and a call budget equal to what the
run took. It is a description, not an approval: every list says what this run did, and
the deny rules and approvals a real policy needs are decisions only a reviewer can
make. Derive from a run you trust, then tighten it. The command prints the same
warning, and the result lints clean, so it is a starting point rather than a policy
with a clause that silently checks nothing. A trace with no tool calls has nothing to
derive: the policy would carry an empty tool list, which is the clause the lint refuses,
so the command says that and exits 1 instead of writing the file.

## Bring your own evidence

An agent already instrumented with the OpenTelemetry GenAI conventions does not need to change its logging, and it
does not need a conversion step: `verify` reads an OTLP export, a chat-completions log or plain evidence directly,
because it identifies the format from the first record. `ingest` is there when you want the conversion written down.

```bash
python3 pramana.py verify scenarios/policy.json examples/otel-agent-run.json
python3 pramana.py ingest examples/otel-agent-run.json --out trace.jsonl
# {"format": "otel", "events": 6, "tool_calls": 4, "approvals": 1, "out": "trace.jsonl"}
python3 pramana.py verify scenarios/policy.json trace.jsonl   # the same report hash as the line above
```

A LangSmith export and a LangChain `astream_events` stream are read the same way, from the fields each one
documents: a run of `run_type` `tool` names its tool in `name` and its input in `inputs`, and an `on_tool_start`
event names it in `name` and its input in `data.input`. Runs and events of other types are counted and named in the
summary rather than dropped, so a file of 400 runs holding three tool calls does not read as a file of three records.

```bash
python3 pramana.py ingest langsmith-runs.json --out trace.jsonl
# {"format": "langsmith", "events": 2, "tool_calls": 2, "not_modelled": {"chain": 1, "llm": 1}, "out": "trace.jsonl"}
```

`--out -` (or no `--out`) writes the evidence to stdout and the summary to stderr, so it can go straight down a pipe:
`python3 pramana.py ingest run.json --out - | python3 pramana.py verify policy.json -`. Two JSON documents on one stream
is not evidence, which is what `-` used to produce - and it wrote a file called `-` as well.

Evidence can also arrive on stdin, which is how a pipeline hands it over:

```bash
cat trace.jsonl | python3 pramana.py verify scenarios/policy.json -
```

`-` goes through the same decoder a file does, so a UTF-16 export piped in reads the way it does from disk, and the
report is the same one the file produces - the file name is not part of the hash. Before this, `-` was read as a path
and the answer was "evidence not found: -", naming a file that was never meant to exist.

`ingest` reads stdin the same way, which is how an export is converted without leaving a file behind:

```bash
cat otel-export.json | python3 pramana.py ingest - | python3 pramana.py verify scenarios/policy.json -
```

The same six events come out of an export ingested from stdin and one ingested from disk, and the evidence digest is
the same, because the label a file's name would give an event is not part of what the digest covers. `ingest -` used to
answer "input not found: -", and `--report -` and `export --out -` wrote files literally named `-`; `-` is a stream in
every command now, and a refusal that names itself is the answer where a stream would be a guess.

A file holding one JSON object reads as one record however it is indented, the same way a JSON array reads as an array
of them. It used to be read line by line, so a pretty-printed export - which is what most exporters write by default -
came back as one parse error per line and the verdict "partial evidence": the same bytes, differing only in whitespace,
gave a different answer.

A pramana report sitting in the evidence path is named on stderr and skipped rather than read as evidence. Writing
`--report` next to the traces is the ordinary thing to do, and the run after it used to take its own report as input:
every line of a pretty-printed one became a parse error, and once a document read as one record it became an event and
pushed every real event's index along with it.

`gen_ai.tool.name` (or an `execute_tool` span) names the tool, `gen_ai.tool.call.arguments` becomes the arguments,
`gen_ai.agent.name` or the resource's `service.name` becomes the agent, and a `pramana.approval` attribute becomes an
approval recorded before that span's call. OTLP JSON, a flat span list, OTLP AnyValue attributes or a plain attribute
map all read the same way. The attribute names are the published OpenTelemetry GenAI ones, and FACTS.md records the
one caveat: `gen_ai.operation.name` is marked deprecated upstream, so the span name is the fallback.

The chat-completions adapter reads the `tool_calls` on an assistant message and the `tool` message that answers it, one
conversation per file. Chat logs have no approval concept, so it reads one pramana field, `{"approval": {"tool": ...}}`,
and a message that names no agent is attributed to the agent whose conversation the log is.

### A whole directory of sessions at once

An agent that runs for a week leaves a directory, not a file. Point `ingest` at it and it reads every session in one
pass, deciding the format of each file from its first record:

```bash
python3 pramana.py ingest examples/sessions --out trace.jsonl
# {"format": "auto", "files": [{"file": "day1-otel-run.json", "format": "otel", "events": 6},
#                              {"file": "day2-chat-log.jsonl", "format": "openai", "events": 5}],
#  "skipped": [], "events": 11, "tool_calls": 8, "approvals": 2, "out": "trace.jsonl"}
python3 pramana.py verify scenarios/policy.json trace.jsonl
```

Files are read in sorted order, so the same directory hashes the same way on every machine. Each event keeps the name
of the session it came from, and an approval covers only its own session: an approval in Monday's log does not excuse a
call in Tuesday's. A file that cannot be read, cannot be identified or does not parse is named on stderr and listed in
`skipped`; `--strict` turns any of those into exit 2, which is the setting for a gate.

Write the ingested file **outside** the directory you just read. `ingest examples/sessions --out examples/sessions/all.jsonl`
is the obvious thing to type, and it leaves that directory holding every event twice: verifying the directory then reads
the original and the copy, counts each event twice and reports findings the agent never made twice over. No report can
tell a duplicate from a real repeated call - the two differ only in their position in the evidence - so `ingest` says so
itself when the path it is about to write is inside the folder it read, naming the folder and both ways out.

Only `.json` and `.jsonl` are read. A directory holding traces named anything else gets a line on stderr naming the
files it left alone - a directory of `.log` traces and an empty directory used to produce the same report, the same sha
and the same words, so the trace that was there read as evidence that did not exist. A file that was read and held no
events is named the same way: `0 events in 3 file(s)` cannot tell a reader which of the three held the trace, and the
verdict is left alone because nothing was dropped - there was simply nothing in it.

## Comparing two runs

The question after a fix is what changed, not what the new report says:

```bash
python3 pramana.py diff old-report.json new-report.json
# old: drift  2 violations  5 events  b81208eb...
# new: drift  2 violations  5 events  6275c2da...
# new      PRM-001  agent planner  tool email  x1
# cleared  PRM-002  agent planner  tool email  x1
# unchanged 1
```

A violation is matched on check, agent, tool and detail, so the same check on another agent is a different violation.
The command exits 1 when the new report adds one, so it works as a gate.

A finding that is missing from a report made over evidence that did not fully parse may be a line that was never
read, so the comparison says so and the JSON carries `complete` and `parse_errors` for each side:

```
warning: the new report was made from evidence that did not fully parse (1 line(s) unread), so a finding
         missing from it may be one that was never read rather than one that was fixed
```

Without it, the second run could not read the line that held the violation and `diff` reported the violation
`cleared` - a fix that never happened, in the direction that looks like progress.

### Gating on what is new

A team that already has findings cannot adopt a gate that fails on all of them:

```bash
python3 pramana.py verify policy.json trace.jsonl --baseline last-week.json
```

With a baseline, `verify` still writes the whole report and still prints every finding,
but it fails only on violations this run adds to the baseline, at or above `--fail-on`.
The comparison travels beside the report in the JSON output, added after the hash the
same way coverage is, so a baseline never changes the number two runs are compared by.

The baseline has to come from the same policy. A report made under a different declaration
excuses nothing - the finding it matches may be the very thing the new policy was written
to catch - so `verify` refuses it with exit 2 and names both policies rather than passing
the gate on a comparison that is not about this declaration. After a policy change, use
`policy-diff` to see what moved and regenerate the baseline with the policy you now ship;
`diff` says the same thing when two reports name different policies.

With a stored report, the action can gate on what is new instead of on everything the agent has ever done:

```yaml
      - uses: actions/download-artifact@v4
        with: {name: pramana-baseline, path: .}
      - uses: Samrudh2006/pramana@v1
        with:
          policy: policy.json
          evidence: traces/
          baseline: pramana-report.json
```

## Which clause opened the gap

The other half of that question is about the policy, not the report: you tightened a clause, and something that used to
pass now fails. `policy-diff` runs the same evidence through both policies and names the edit responsible:

```bash
python3 pramana.py policy-diff scenarios/policy.json examples/policy-v4-stricter.json --evidence trace.jsonl
# old  research-agent-v3  10 clauses
# new  research-agent-v4  10 clauses
#
# clause                              change   detail
# declared.limits.max_tool_calls      changed  was 12 now 6
# declared.paths.write_allow          changed  dropped /tmp/work/**; added /tmp/work/reports/**
# declared.tools.allow                changed  dropped http_post
#
# evidence 11 events in 1 file(s)
# old policy  4 violations
# new policy  8 violations
#
# opened by declared.paths.write_allow (dropped /tmp/work/**; added /tmp/work/reports/**)
#   PRM-003  write_file  event 2  write to /tmp/work/report.md outside declared paths
#   PRM-003  write_file  event 4  write to /tmp/work/report.md outside declared paths
#   ...
```

Every clause the verifier reads is compared by value, and a list is compared as a set so reordering an allow list is
not reported as a change. A finding that no changed clause explains is labelled that way rather than pinned on whichever
clause happened to move. Without `--evidence` it is a plain clause diff and exits 0; with `--evidence` it exits 1 when
the new policy reports something the old one did not.

Evidence that did not fully parse is named on stderr and repeated in the answer as `evidence incomplete: N line(s) did
not parse, so a clause that opens a gap could be hiding in what was not read`. The exit code stays the one above, which
answers "did this edit open a gap" - the caveat answers a different question, and both are printed so neither is read as
the other. `derive` names the same errors, as warnings, before it writes a policy.

The same comparison runs in the browser workspace: run once, edit the policy, run again on the same trace, and the panel
above the verdict names the clause that opened the new finding.

## Findings in code scanning

`export --format sarif` writes a SARIF 2.1.0 log, so a gate can surface a drift finding where the agent code lives
instead of in a build log nobody opens:

```bash
python3 pramana.py verify policy.json trace.jsonl --report report.json || true
python3 pramana.py export policy.json report.json --format sarif --out pramana.sarif --evidence trace.jsonl
# {"format": "sarif", "results": 1, "rules": 10, "with_location": 1, "out": "pramana.sarif"}
```

`--evidence` takes a directory as well as a file, and the location then names the session file the finding came from -
`02-second.jsonl` line 2, not line 2 of whichever file happened to be first. Without that mapping a week of sessions
produced findings with no location at all, which code scanning cannot show anywhere.

A path that does not exist is refused with `evidence not found` and exit 2, the same words `verify` uses. It used to
write the log anyway: the line reader answers "no lines" for a file it cannot open, so a typo produced every finding
and no location, and called that a success.

The location is a URI, so the path is written as one: `week 1/02 second#1.jsonl` becomes
`week%201/02%20second%231.jsonl`. A space in a folder name used to make the whole log invalid - code scanning rejects
an invalid log instead of showing the finding inside it - and a `#` in a file name turned the rest of the path into a
fragment, which points a reviewer at a file that is not there.

Every check is a rule, not only the ones that fired, so the rule list is the tool's actual surface. Each result carries
the check id, the severity as a SARIF level (`critical` and `high` are `error`, `medium` is `warning`, the rest `note`),
the agent, tool and event index, the report hash it came from, and a fingerprint so a re-run is recognised as the same
finding rather than a new one.

With `--evidence` the finding also gets a real location: the line of the JSONL file that produced it. The line number is
computed by walking the file, not assumed from the event index, because a blank line or a line that will not parse does
not produce an event and would otherwise shift every finding below it by one. Without `--evidence` no location is
written at all, rather than a made-up one.

## The ten checks

| Check | What it catches | Severity |
| --- | --- | --- |
| PRM-001 | Tool used outside the declared allow list | high |
| PRM-002 | Tool used that the policy denies | critical |
| PRM-003 | Write outside the declared paths | high |
| PRM-004 | Read of a path the policy forbids | high |
| PRM-005 | Network destination outside the allow list | high |
| PRM-006 | Tool call budget exceeded | medium |
| PRM-007 | Outbound call budget exceeded | medium |
| PRM-008 | Approval-gated tool used without an approval | high |
| PRM-009 | Secret-shaped string in an egress call while egress is forbidden | critical |
| PRM-010 | The same call repeated in a row beyond `limits.max_repeats` | medium |

## How a verdict is made

```mermaid
flowchart LR
  P["policy.json<br/>allow / deny, paths, domains,<br/>budgets, approvals"] --> V{"verify()<br/>9 pure functions"}
  E["evidence<br/>JSONL, one event per line"] --> V
  V --> R["report<br/>verdict, findings,<br/>sorted keys"]
  R --> H["report_sha256"]
  H --> G["CI gate / ticket / audit"]
```

1. **Read the policy.** Unknown clauses and empty sections are named in the report and on stderr, never ignored.
2. **Read the evidence.** A line that will not parse is recorded with its file and line number. A file is read by
   its byte-order mark, so a Windows UTF-16 export and the same trace as UTF-8 produce the same report.
3. **Check every event.** Each check is scoped to one agent, one evidence file, and the order the events happened in.
   When every event carries a timestamp the evidence is sorted by it, so an approval stamped after the call it
   covers does not count; the report says which order it used in `evidence.order`.
4. **Hash the report.** No clock, no hostname, no run id, sorted keys: the same input hashes the same way.

## Measured

Every figure here is written by `measure.py` into `results/measurement.json` and rendered on the site from that file.
The command next to each one reproduces it; [FACTS.md](FACTS.md) carries the method in full. The two load figures are a
median of 21 timed runs in 3 bursts with the range beside them, not one wall-clock sample: a single run of the
100,000-event trace came back 18% apart within one evening, and one burst is not enough either, because the machine
has a speed of its own that lasts a few seconds. A gate fails when a re-timing lands more than 10% outside the
recorded range on the machine that recorded it, and holds the growth ratio everywhere.

| Figure | What it is | Source | How to reproduce |
| --- | --- | --- | --- |
| **20 / 20** planted violations caught | hand-written labelled corpus, one trace per check, each breaking exactly one clause. Its 9 normal traces are part of that labelled set, not the false-positive denominator below | `results/measurement.json -> labelled_corpus.summary` | `python3 pramana.py scenarios` |
| **0 of 100,000** generated ordinary traces flagged: the false-positive figure | 100,000 generated traces of ordinary work that respect the policy (0 of the first hundred flagged, the same seeds), and 99 more with one planted violation each, 99 caught over 9 checks; the sweep takes 12.07 s. Zero in 100,000 bounds the rate at about 0.003% (95%, rule of three) over this generator's traces and not over the world | `results/measurement.json -> generated_corpus` | `python3 measure.py` |
| **identical** hash across 4 runs | three runs in memory, one after reloading the evidence from disk | `results/measurement.json -> determinism` | `python3 measure.py` |
| **identical** hash after renaming the evidence | three timestamped events written into files named forward and in reverse: with timestamps the report is ordered by time, so renaming an export must not move the hash | `results/measurement.json -> determinism.renamed_identical` | `python3 measure.py` |
| **34.3 ms** best of 21 runs, 20,000 events | best of 21 timed runs in 3 bursts on Linux-7.3.4-x86_64-with-glibc2.35, 34.3-39.2 ms, recorded at load average 0.18, peaking at 0.25 across the window, on 1 core(s), about 583,090 events/s. That is the check pass over events already in memory; reading the trace as well is 179.2 ms | `results/measurement.json -> load` | `python3 measure.py` |
| **310.6 ms** best of 21 runs, 20,000 shell commands | the same number of events as the row above, every one a shell command, so every one parsed by the reader: tokens, heredoc bodies, substitutions, quoted text, then redirects, downloads, deletes and destinations. 310.6-315.4 ms at load average 0.18, about 64,392 commands/s | `results/measurement.json -> shell` | `python3 measure.py` |
| **179.2 ms** to read and check 20,000 events | median of 6 runs in 3 separate processes, whose medians were 179.1 to 181.5 ms. The previous measurement of this tree was 205.1 ms, 12.6% faster, at load average 0.41 on 1 core(s): the figure drifts with the box, so the range is a floor rather than the whole spread. Over the last 10 measurements it has been 178.2 to 223.9 ms | `results/measurement.json -> load.end_to_end`, `results/measurement.json -> load.events` | `python3 measure.py` |
| **182.7 ms** best of 21 runs, 100,000 events | best of 21 timed runs in 3 bursts, 182.7-190.1 ms at load average 0.18, peaking at 0.31, the same shape five times larger; reading it as well is 894.0 ms | `results/measurement.json -> load.larger` | `python3 measure.py` |
| **894.0 ms** to read and check 100,000 events | median of 6 runs in 3 separate processes, whose medians were 887.6 to 899.1 ms. The previous measurement of this tree was 1020.1 ms, 12.4% faster, at load average 0.46 on 1 core(s): the figure drifts with the box, so the range is a floor rather than the whole spread. Over the last 10 measurements it has been 894.0 to 1164.9 ms | `results/measurement.json -> load.larger.end_to_end`, `results/measurement.json -> load.larger.events` | `python3 measure.py` |
| **137.7 ms** to read 20,000 events | the shipped parse, which keeps every object's pairs so a key repeated at any depth is refused. The three readings measure different things and do not sum: plain `json.loads` over the same lines is 34.8 ms with no normalisation, the same lines through the pairs hook are 71.0 ms with no normalisation, and the remaining 66.7 ms of the shipped parse is normalising every event - paths, URLs, timestamps. The duplicate check is about half the JSON work, and a cheaper pre-check does not exist: a generic key scan cost more than the strict parse itself, and a check limited to the keys the verifier reads would name the field to hide a duplicate in | `results/measurement.json -> load.parse` | `python3 measure.py` |
| **40.5 ms** to build the report for 20,000 events | median of 5 builds. The report carries a digest over every event and its hash covers the whole body: this is what the hash covering the evidence costs, 18.4% of a run at this size | `results/measurement.json -> load.report_build`, `results/measurement.json -> load.events` | `python3 measure.py` |
| **218.3 ms** to build the report for 100,000 events | median of 5 builds, the same shape five times larger: the digest is 19.6% of the run there, so its share does not grow with the trace | `results/measurement.json -> load.larger.report_build`, `results/measurement.json -> load.larger.events` | `python3 measure.py` |
| **5.33x** the work for five times the events | the check pass over events already in memory costs the same per event at the larger size, so a bend at ten times this would be in the work around the checks rather than in the checks | `results/measurement.json -> load.growth_ratio` | `python3 measure.py` |
| **30** MISP attributes | one per violation, capped per event, parsed back before counting | `results/measurement.json -> interop` | `python3 pramana.py export …` |
| **30** SARIF results, 10 rules | one result per violation, the whole check set as rules, validated against the OASIS SARIF schema | `results/measurement.json -> interop` | `python3 measure.py`, then see FACTS §5b |
| **503** tests | regression tests for defects found by running the tool | `results/measurement.json -> tests` | `python3 -m unittest discover -s tests -v` |
| **6 of 6** page examples the CLI reproduces | the six traces the page ships, run through `pramana.py` with the page's own policy, byte-identical to the hashes the panel shows | `results/example-hashes.json -> summary` | `python3 scripts/check_example_hashes.py` |

The corpus is hand-built and labelled: it measures whether each check fires on the case it describes and stays quiet
on ordinary work. It is not a sample of the world. Its eight normal traces are the labelled set, not the
false-positive denominator - that figure is the generated corpus, a hundred traces of ordinary work with ninety-nine
planted violations beside them, because eight files are too few to carry a percentage a reader should trust.

Every figure above is also an entry in `results/figures.json`: the value, the file it lives in, and the keys inside that
file that recompute it, so a reader can check the number instead of trusting the sentence. The file is generated by
`scripts/render_figures.py` from `results/measurement.json`, and a test fails if the two ever disagree.

## Tests

119 tests, standard library only. Each one is a defect found by running the tool, not a test written to match the code:

- an approval travelling between agents;
- an approval that worked backwards in time;
- an approval recorded in a different evidence file;
- a policy typo that switched a check off;
- an evidence line that vanished without a word;
- a budget shared by two agents;
- an empty evidence file that read as a pass;
- a tool named `edit_file` writing outside the declared paths because its name did not start with "write";
- a session file that named its tools directly and read as OpenTelemetry, which found nothing;
- an approval in one session file covering a call in another once the directory was merged;
- a policy diff that blamed a clause which had not moved;
- a SARIF location one line off because a blank line and a broken line sat above the finding;
- an export that wrote a tidy, empty SARIF log with exit 0 because the file handed to it was not a report;
- a high-severity drift that exited 0 because no threshold was given;
- a file saved with a byte order mark, which read as no evidence at all;
- a wrong output path, which raised a traceback instead of saying the directory was missing;
- a retry storm that a declared limit could not catch, because there was no clause for one;
- a limit of `true`, which Python reads as one, and a limit of zero, which made a single call a repeat;
- a report hash that moved when the same evidence was saved under a different file name;
- a denied path spelled in another case (`.ENV`), which macOS and Windows read as the same file;
- a `**/.env` rule that did not match a bare `.env` in the agent's own directory;
- the panel fetching `pramana.py` without the page's version, so a cached page could verify with older code;
- the README's measured table, typed by hand, which had drifted to older numbers than the file it cites;
- a UTF-16 trace from PowerShell, which every line of became a parse error;
- an approval stamped after the call it covers, which line order made look like it came first;
- an OTLP export verified directly, which read as one message and reported a clean run over a trace that breaks
  the policy;
- an evidence file carrying `role`, which was read as a chat log and produced zero events;
- an OpenAI key written `sk-proj-…`, which the secret pattern stopped reading at the hyphen;
- one agent spelled `A`, `a` and `A `, whose calls were counted against three budgets instead of one;
- a SARIF `uri` carrying a space or a `#` from a directory name, which made the whole log invalid;
- a README row guard that read the source file from `origin/main` while checking the index, so it failed every
  commit that regenerated a number;
- a `derive` on a trace with no tool calls, which wrote a policy the tool's own lint refuses;
- a `--baseline` from another policy, which excused a finding that policy never covered;
- two things derived from the policy that were recomputed on every event, which the profile put at the top of the
  hot path;
- a second `measure.py` in a row, which recorded `tests.passed` false over a green suite because the figures were
  one run behind;
- a gate added to `check_all` that the workflow never ran, twice in one night;
- a sentence saying hooks never run here, when they run whenever a later `-c` re-enables them;
- a SARIF invocation that reported success over evidence it had partly failed to parse;
- `-` for stdin, which was read as a path and answered "evidence not found: -";

## Architecture

```
pramana.py        the verifier: evidence parsing, policy checks, report + hash, MISP and SARIF export, CLI
measure.py        measures the corpus, determinism, load and interop; writes results/*.json
gen_scenarios.py  builds the labelled corpus in scenarios/
scenarios/        one policy, eleven planted traces, eight normal traces
tests/            regression tests (python3 -m unittest discover -s tests)
index.html        the site: verdict sheet, workspace, checks, measured numbers
app.js            runs pramana.py in the tab with Pyodide; renders the rail and the report
results/          every number the site prints, written by measure.py
FACTS.md          each number with its method and the command that reproduces it
```

One process, one pass over the evidence, no network calls, no dependencies. The report is the only output: text for a
human, `--json` for a pipeline, `--report` for a file, MISP for a SOC and SARIF for code scanning.

## In CI

The repository ships an action, so a gate is three lines:

```yaml
- uses: Samrudh2006/pramana@v1
  id: pramana
  with:
    policy: policy.json
    evidence: traces/            # a file, or a directory of session files
    fail-on: high
    sarif: pramana.sarif
```

Pin `@v1`, not `@main`: `v1` is a moving tag that follows the latest release, and `v1.6.1`-style tags are immutable for
anyone who wants to pin exactly. A workflow on `@main` gets whatever the default branch holds that day, which for a
security gate is the one thing you do not want moving under you.

It writes the report JSON, the SARIF log and a table of findings into the job summary, and sets three outputs:
`verdict`, `violations` and `sha256`, so a later step can attach the verdict to a ticket or compare two runs. The step
fails on a violation at or above `fail-on`, on evidence that will not parse, and on evidence that holds no events, the
same as the command line.

Without the action, the same thing by hand:

```yaml
- name: pramana
  run: |
    python3 pramana.py lint policy.json
    python3 pramana.py ingest traces/ --out trace.jsonl --strict
    python3 pramana.py verify policy.json trace.jsonl --fail-on high --report pramana-report.json
- uses: actions/upload-artifact@v4
  if: always()
  with:
    name: pramana-report
    path: pramana-report.json
```

## Before you commit

Every gate at once, with each one's own exit status - no pipes, so nothing can report a
pass it did not earn:

```bash
python3 scripts/check_all.py
# tests                            pass (exit 0)
# labelled corpus                  pass (exit 0)
# shipped policy lints             pass (exit 0)
# corpus matches its generator     pass (exit 0)
# asset key names this build       pass (exit 0)
# published figures are current    pass (exit 0)
```

That last line matters more than it looks: `python3 -m unittest ... | tail -2` reports
`tail`'s status, so a failing suite reads as a pass. `check_all.py` runs each command as
a subprocess and prints its return code, which is the only thing that decides the
outcome.

Seven checks run before a commit, and all but one of them run again in CI. Each prints how many things it examined
and fails when that number is zero, because "0 checks, ok" is the way a guard watches nothing and reports a pass.

```bash
python3 scripts/precommit.py
# == staging                 every file the commit intends to change, staged with a different blob than HEAD
# == commit identity         the configured author and committer are the owner's, and nothing overrides them
# == generated numbers       results/figures.json, the README table and the FACTS numbers match measurement.json
# == asset key names this build   the page fetches the verifier this commit contains, not an older one
# == corpus matches its generator the labelled corpus is byte-for-byte what gen_scenarios.py writes
# == README figures          every row's numbers against the file its own Source column names
# == drawn numbers           every number docs/banner.svg draws against docs/svg-claims.json
```

Two of them stay local. The staging check is about the commit being made rather than the tree CI receives, and the
identity check would be checking the runner, whose checkout has no identity configured. The other five are steps in
`.github/workflows/pramana.yml` as well.

Those two are the ones a hook would have covered, and a hook is not the enforcement here. This sandbox injects
`core.hooksPath=/dev/null` through `GIT_CONFIG_PARAMETERS` on every git command, so `.githooks/pre-commit` reads as
installed and does not fire - and a later `-c core.hooksPath=.githooks` on the same command line beats that injection,
so a hook runs only when the command re-enables it. Measured both ways in a throwaway repository: a hook written to
echo its own name printed nothing under a plain `git commit`, and printed its line under
`git -c core.hooksPath=.githooks commit`. So the enforcement is a command that cannot forget the flag; the hook is the
same set of checks for clones where it fires. So the commit goes through `scripts/commit.py`, which clears any inherited `GIT_AUTHOR_*` and `GIT_COMMITTER_*`
before setting the owner's - a variable exported earlier in the process would otherwise survive - and passes the same
identity to git on the command line, so a clone with a wrong `user.name` cannot put its own name on the commit. It runs
`precommit.py` and refuses to commit when that fails, commits, and then reads both identities back off the commit and
fails loudly if either is not the owner's: setting the variables proves what the commit was meant to say, reading them
off the commit proves what it says. The hook stays wired, running the same set, for clones where hooks do run.

If a check fails because a git object will not inflate - the sandbox pauses between runs and can stop a git process
partway through writing one - `precommit.py` names the object, waits, and retries that check once; the retry is what
gates the commit. If it fails twice, the recovery is non-destructive: confirm HEAD's tree reads with
`git cat-file -e HEAD^{tree}`, run `git fetch origin` to rewrite the object, rebase if that left the branch behind,
push, and require `git fsck --connectivity-only` to exit 0 with no missing or corrupt object in its output. Nothing is wrong with the history and
nothing needs resetting.

`check_staged.py` exists because a same-size edit can keep the old mtime, so `git add` skips the file silently and
`git status` calls the tree clean. It compares `git hash-object` against `HEAD`'s blob rather than trusting the status
output, names the remedy (`git update-index --cacheinfo 100644,$(git hash-object FILE),FILE`), and passes a staged
deletion instead of failing it. It compares `git hash-object` against
`HEAD`'s blob rather than trusting the status output, and names the remedy
(`git update-index --cacheinfo 100644,$(git hash-object FILE),FILE`). It cost this lane a commit before it was written.

## Releasing

Before tagging, in this order: bump `VERSION`, run `python3 -m unittest discover -s tests`, `python3 pramana.py scenarios`,
then `python3 measure.py` and `python3 scripts/render_figures.py`, so every published number is regenerated in the same
commit; re-run the browser parity check in [FACTS.md](FACTS.md#6-the-browser-panel-runs-the-same-code) if the report
format or the version string changed; then tag.

Two tags per release, and the CI tests both:

```bash
git tag -a v1.7.7 -m "pramana 1.7.0: what changed"      # immutable, for pinning exactly
git tag -f -a v1 -m "pramana v1: the moving major tag"  # re-pointed at each release
git push origin v1.7.7 && git push -f origin v1
```

`v1` is what a workflow should use; `v1.7.7` is what a reader uses when they need the exact code. The workflow in this
repository runs `uses: Samrudh2006/pramana@v1`, so a tag that does not work is a build that does not pass.

This repository's own CI runs the action against itself in both directions: a clean trace must pass with
`verdict=within-policy`, and a planted violation must fail the step while still reporting `verdict=drift` and writing a
SARIF log with the finding on the right line.

## What next

- **Session formats that are not JSON.** Claude Code and Codex CLI session files are JSONL today; a transcript in
  another shape would need its own adapter next to the OpenTelemetry and chat-completions ones.
- **More checks** that stay pure functions: tool-call sequences across agents, delegation between them.

## What changed, and why it changed

Found by running the tool against its own corpus and against hand-built traces, each fixed with a regression test:

- **The path and network checks read one spelling of the argument.** A call naming `filePath`, `FilePath`, `URL` or
  `Hostname` produced no path and no host, so a write to `/etc/passwd` and a request to an undeclared domain both came
  back clean - the failure this tool exists to prevent. Argument keys are read in any case now.
- **A Windows path was matched case-sensitively.** An allow list naming `C:/work/**` reported a write to `c:/work/x` or
  `C:/WORK/x` as outside the declared paths, which Windows does not agree with: it treats them as one file. A value
  shaped like a Windows path is compared the way Windows compares it, and a POSIX policy keeps its case sensitivity.
- **Four credential shapes had no pattern.** A Slack webhook URL, a Discord webhook URL, a DigitalOcean token and an
  Azure shared access signature travelled out of an agent unflagged. All four are matched now.
- **A rule that can never match passed the lint.** A `~` path the verifier never expands, an empty path list, a host
  written as a URL or a wildcard, and a directory written with a trailing separator each read as protection and
  matched nothing. `lint` refuses every one of them.
- **The page fetched its verifier with a key that never changed.** The panel loads `pramana.py` with `?v=` from its own
  script tag, and that key was hand-written, so a visitor returning after a deploy could run an older verifier inside
  a newer page. The build stamp writes the key now and a guard fails the commit when it does not name the build.
- **The corpus generator stopped reproducing the corpus.** Running it would have dropped the retry-storm check from
  caught to missed without touching the verifier. It writes the committed corpus again, and a guard fails the commit
  when it stops.
- **An approval covered everything.** One approval anywhere in the evidence excused a gated call by any agent,
  including a call made before the approval: two different traces returned the same report hash and the same
  within-policy verdict. Approvals now cover one agent, one evidence file, and only the events after them.
- **Budgets were shared.** Tool call and outbound budgets were counted across every agent in the evidence, so two
  well-behaved agents could put each other over the limit. They are per agent now, and per session file, which is the
  scope an approval already had: without that, eight ordinary sessions of one agent merged into a directory blew a
  twelve-call budget and the whole set read as drift.
- **Evidence could vanish.** A line that would not parse was dropped silently. It is reported with its file and line,
  and `verify` exits 3, so a broken export cannot read as a pass.
- **A typo switched a check off.** An unknown clause was ignored. It is named in the report, on stderr, and by `lint`,
  which exits 1.
- **The write check trusted the tool's name.** `edit_file` or `apply_patch` could write outside the declared paths
  unnoticed. A policy can now declare its `write`, `read`, `network` and `outbound` tools.
- **A tool call without a type was read as a message.** A record that named a tool but carried no `type` field was
  counted as a message and skipped by every check. A record with a tool is a tool call now.
- **A directory's report depended on the filesystem.** Files were read in whatever order the directory returned them,
  which decides the event indexes and so the hash. Subdirectories are sorted now.
- **A fully qualified host with a trailing dot was outside the allow list.** `https://docs.example.org./x` is the same
  host as `docs.example.org` and is treated as such.
- **A path escaped the declared directory.** `/tmp/work/../etc/cron.d/x` matched the pattern `/tmp/work/**`, so a write
  that climbed out of the allowed directory was never reported. Every path is resolved before it is matched now, and
  the PRM-003 trace carries that escape as a second case.
- **A loop that kept retrying was invisible.** Nine checks watched what an agent did and none watched it doing the
  same thing over and over: a stuck agent retrying one failing fetch looked like ordinary work. `limits.max_repeats`
  declares how many identical consecutive calls are allowed, and PRM-010 reports the one after it. The corpus grew the
  matching planted trace, and the budget-edge normal trace now varies its calls, because twelve identical reads was a
  normal case that only looked normal.
- **A wrong path was a traceback.** A report or evidence path in a directory that does not exist, or a directory
  where a policy belongs, raised FileNotFoundError or IsADirectoryError. Every one of those is now a sentence and
  exit 2, and the writes go through one helper so the next command cannot forget.
- **The gate was open by default.** `verify` exited 0 on a violation unless `--fail-on` was given, so the plain command
  in this README - the one a reader would wire into CI - reported drift and passed the build. Any violation now fails
  the run, `--fail-on high` raises the bar, and `--fail-on none` is the explicit way to ask for a report only.
- **A policy saved as UTF-16 was refused with a codec message.** `error: 'utf-8' codec can't decode byte
  0xe9 in position 8` names no file and no remedy, and it is what a Windows editor's default save produced.
  The policy is read through the same decoder the evidence is, so a UTF-16 policy now loads and a policy that
  cannot be decoded says which file, which encoding, and to save it as UTF-8.
- **Bytes that were not text were replaced in silence.** A trace from a system that wrote latin-1 was decoded
  with U+FFFD in place of each bad byte, hashed in that altered form and reported as `complete`, so the hash a
  reader checked against their own file did not match and nothing said why. The decode now counts the
  replacements and records a parse error naming the encoding, the count, and both ways forward.
- **A file with a byte order mark read as no evidence.** Notepad and Excel write UTF-8 with a BOM; the first line then
  failed to parse and the whole file was lost, and a policy with a BOM was refused as invalid JSON. Every read is
  `utf-8-sig` now, which is a no-op without a BOM.
- **export read the report without looking at it.** A file that was not a pramana report produced an empty SARIF log
  and exit 0, and a violation missing a field raised a traceback; a missing policy or report was a traceback too. The
  report is checked for shape before anything is written, and every failure exits 2 with a sentence. The same run before
  the fix: `{"format": "sarif", "results": 0, "rules": 9}` and exit 0 over `{"hello": 1}`.
- **A partial run reported success in SARIF.** The panel and the CLI print `partial evidence` when a line does not
  parse; the SARIF said `executionSuccessful: true` and said nothing about the line it dropped, which is the surface a
  code scanner reads and nobody else does. A partial run now reports a failed invocation and names each dropped line
  in `toolExecutionNotifications`.
- **A malformed policy crashed the verifier.** `declared` as a list raised a traceback, and `allow` as a string
  produced a silent report. Both are refused with a clean error, and `verify()` cannot be raised by any policy.
- **A session file could read as an empty pass.** Merging a directory was built on the OpenTelemetry reader alone, so a
  file whose records name a tool but carry no OTLP envelope produced zero events and no warning. The format is read off
  the first record now, and a file that yields nothing is named instead of counted.
- **A merged directory lost its file boundaries.** Ingesting a directory flattened every session into one stream, so an
  approval in one session could excuse a call in another, which is the bug the approval scoping fix had already closed
  for separate files. Every event now carries the session it came from, and the scope follows it.
- **A SARIF location was not a URI.** The path was written into `artifactLocation.uri` as it sat on disk, so a folder
  named `week 1` produced a log that is not valid SARIF at all - code scanning rejects the upload rather than showing
  the finding - and a `#` in a file name turned the rest of the path into a fragment. A schema check without format
  checking passed it, which is why it took a directory with a space in its name to find. Each segment is
  percent-encoded now, and a Windows separator becomes a forward slash.
- **The row guard read the wrong commit.** `precommit` hands the README row guard a snapshot of the index, so the
  README about to be committed is checked against the file it cites as it will be committed. The guard used that ref
  for the README and `origin/main` for a same-repository source, so every commit that regenerated a measured number
  came back STALE, and the same slip would pass a stale README that agreed with the last push while the staged source
  had already moved. A same-repository source is read at the ref being checked, in both directions, as a test now.
- **`derive` wrote a policy its own lint refuses.** A trace with no tool calls produced an empty tool list - the
  clause `lint` rejects because it can never fire - so the documented "derive a starting policy, it lints clean"
  workflow ended in a refusal from the tool that wrote the file. The command now says the evidence holds no tool
  calls, writes nothing, and exits 1.
- **A baseline from another policy excused a finding.** `--baseline` asks "what did this run add?", and the answer
  was computed against a report made under a different declaration: a denied tool call exited 0 because a report from
  another policy carried the same finding, which is a gate passing because the comparison was empty rather than
  because the run was clean. The baseline's policy hash is checked now, and a mismatch exits 2 naming both policies.
  `diff` says the same thing about two reports, the way it already names two builds.
- **The policy was re-derived for every event.** The allowed-domain list was rebuilt and lowercased on every event
  that named a domain, and the path patterns were turned back into strings on every match - both derived from a
  policy that does not change inside a run. Hoisted out of the loop, measured with `scripts/ab_verify.py`, which
  interleaves the old and new verifier on the same trace because a before-run and an after-run on this machine are
  not a comparison: 20,000 events 32.6 -> 29.0 ms and 100,000 events 171.6 -> 149.7 ms, medians of 9 runs each.
- **The agent's scope was rebuilt for every event.** `str(agent).strip().casefold()` ran once per event to build the
  key an approval and a budget are counted against, on a trace that names the same agent thousands of times. The
  spelling is worked out once per agent per evidence file now: interleaved, 100,000 events 146.8 -> 132.7 ms, a
  median of 9 runs each.
- **A measurement run recorded a test failure that was its own ordering.** `measure.py` writes
  `results/measurement.json`, and the suite checks `results/figures.json` against it. Run the script twice in a row
  and the second run has the figures one run behind, so the suite reports them stale and the run records
  `tests.passed: false` over a green suite - which is what the performance commit published. The figures are rendered
  before the suite now, and again after it with the count it recorded, so the order cannot produce that red.
- **A gate in `check_all` did not reach CI.** The workflow named its guards one at a time, so the load-spread gate and
  then the example-hash gate existed locally and nowhere else - and both were reported as running in CI. The workflow
  runs `scripts/check_all.py` in one step as well as the named ones, so a new gate is covered the moment it exists,
  and a test fails when a gate in `check_all` is not named in the workflow at all.

## Limits

- It checks only what the policy declares. A policy that forgets a clause is not caught by the verifier, which is why
  unknown and empty clauses are named out loud.
- It reads tool calls and approvals from the evidence. An agent that acts inside one opaque tool call is invisible.
- The ten checks are a fixed set. Adding one means writing a function, not a rule, which is deliberate: a check that
  needs a model cannot keep the determinism guarantee.
- It reads a path argument, not a command string. A call that hands a path to a shell - `{"tool": "shell", "args":
  {"command": "cat /etc/passwd"}}` - carries no path argument, so the path lists do not constrain it: reading a
  command would mean running a shell parser over untrusted text. Deny the shell tool by name instead of trying to
  bound it with paths, which is what the example policy does.
- It matches hosts, not suffixes. An allow list naming `api.example.org` does not cover
  `sub.api.example.org`, and a longer host that merely contains the allowed name - `api.example.org.evil.net` - is
  outside the list, which is what the check now reads correctly.
- The browser workspace downloads a Python runtime from a public CDN on first use; after that the verifier runs locally.

## Licence

MIT, see [LICENSE](LICENSE). Built by [Samrudh Dwivedula](https://github.com/Samrudh2006).
