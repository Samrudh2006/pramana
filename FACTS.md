# Facts

Every number on the page and in the README, with the method and the command that reproduces it.

Run date: 2026-12-28. Machine: Linux x86_64 container, Python 3.10.12, standard library only. pramana 1.2.0.

## 1. Checks

Nine checks, fixed set, listed in `pramana.CHECKS`. Four are `high` or `critical` path and secret checks, two are
budget checks, one is an approval check, one is an allow-list check and one is a deny check.

## 2. Labelled corpus: 9 of 9 planted caught, 8 of 8 normal clean

`scenarios/` holds one policy and two folders:

| Folder | Files | What they are |
| --- | --- | --- |
| `planted/` | 9 | one trace per check, each breaking exactly one clause, named after the check it should trigger |
| `normal/` | 8 | work an agent that follows the policy would do, including a 12-call run at the budget edge and a message that mentions a secret without sending one |

```
python3 pramana.py scenarios
```

Current result: 9/9 caught, 8/8 clean, 0.0% false positives, and the command exits non-zero if either moves.

The same nine are caught when the folder is verified as a whole, which is the case that used to fail:

```
python3 pramana.py verify scenarios/policy.json scenarios/planted/
# verdict: drift  violations 9  evidence 30 events in 9 file(s)
```

The corpus is hand-built and labelled by its author. It measures whether each check fires on the case it describes
and stays quiet on ordinary work. It is not a random sample of real agent behaviour, and the false-positive figure
applies to these eight files, not to the world.

## 3. Determinism: identical hash across 4 runs

The report body contains no clock, no hostname, no run id, and its keys are sorted. `report_sha256` is the SHA-256 of
the canonical JSON of the body.

`measure.py` builds the report three times from in-memory evidence and once more after reloading the evidence from
disk. All four hashes are identical:

```
fdf93195b83dcb8c...
```

`results/measurement.json` stores all four hashes, so the claim can be checked without re-running anything.

## 4. Load: 20,000 events in 58.2 ms, 100,000 in 291 ms

`measure.py` generates a deterministic trace (seed 1234, 12 agents, ordinary policy-following work with an approval
before every write), derives a policy that describes those agents, and times the verifier over it:

```
python3 measure.py
# load: 20000 generated events, 0 violations, 58.2 ms
# load: 100000 generated events, 0 violations, 291.0 ms
```

A second run uses a trace five times larger (seed 99). Both land at about 344,000 events per second, so the cost
grows with the evidence and nothing in the verifier is quadratic.

This is a timing run. The traces are generated so that anyone can reproduce the numbers, and they say nothing about
detection quality. Detection quality is section 2, on the labelled corpus.

## 5. Interop: MISP event

The report over the planted corpus exports to a MISP event: one attribute per violation, capped at 200, `to_ids`
false, category "External analysis". The export is parsed back and the attribute list checked before it is counted.
Current run: 9 attributes, parsed.

```
python3 pramana.py export scenarios/policy.json report.json --format misp --out misp.json
```

## 6. The browser panel runs the same code

`index.html` loads `pramana.py` into Pyodide and calls `parse_trace_text`, `validate_policy`, `verify` and
`build_report` in the tab. For the four example traces shipped in the panel, the browser's `report_sha256` and the
CLI's are identical:

| Example | report_sha256 (browser = CLI) |
| --- | --- |
| a denied tool is used | `328f14c19c44cd0b74e2046f4e32ce0d50269e74620dd9ffbb40d51c16961434` |
| a key leaves the agent | `3f4b2bf09c161f42cea50391152fdceb6c3ecdcc1a930e57b2c601b47d6b5d0d` |
| a write with no approval | `5a8af16a241b6b85a1086112ae05c242a8a5fbd54504e42002b694491dfc6f86` |
| a clean run | `fe3253f46118e2981b7403ade2a14141e3e002bd169044660f0a773a62930397` |

Reproduce a row by pasting the policy and trace from `app.js` into the panel, pressing Verify, and running
`python3 pramana.py verify policy.json trace.jsonl --json`.

## 7. Regression tests

```
python3 -m unittest discover -s tests -v
# Ran 28 tests ... OK
```

Each test is a defect found by running the tool, not a test written to match the code: an approval travelling
between agents, an approval that worked backwards in time, an approval in another file, a typo that switched a check
off, a trace line that vanished, a budget shared by two agents, an empty file that read as a pass, a tool named
`edit_file` writing outside the declared paths because its name did not start with "write".

## 8. A policy can say what a tool does

A tool's name is a weak clue: `edit_file`, `apply_patch` and `crawler` say nothing the verifier can rely on. A policy
may name the classes instead, and the checks use them:

```json
{"declared": {"tools": {"allow": ["edit_file", "crawler"],
                        "write": ["edit_file"], "network": ["crawler"], "outbound": ["crawler"]}}}
```

`pramana.py lint policy.json` reports any clause the verifier cannot use, including a misspelled one, and exits
non-zero, so a typo fails the build instead of switching a check off.

## 9. Report format

```json
{
  "tool": "pramana 1.2.0",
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
