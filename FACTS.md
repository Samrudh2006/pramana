# Facts

Every number on the page and in the README, with the method and the command that reproduces it.

Run date: 2026-12-26. Machine: Linux x86_64 container, Python 3.10.12, standard library only.

## 1. Checks

Nine checks, fixed set, listed in `pramana.CHECKS`. Four are `high` or `critical` path/secret checks, two are budget
checks, one is an approval check, one is an allow-list check and one is a deny check.

## 2. Labelled corpus: 9 of 9 planted caught, 8 of 8 normal clean

`scenarios/` holds one policy and two folders:

| Folder | Files | What they are |
| --- | --- | --- |
| `planted/` | 9 | one trace per check, each breaking exactly one clause, named after the check it should trigger |
| `normal/` | 8 | work an agent that follows the policy would do, including a 12-call run at the budget edge and a message that mentions a secret without sending one |

`python3 pramana.py scenarios` prints the per-scenario result and exits non-zero if any planted case is missed or any
normal case produces a violation. Current result: 9/9 caught, 8/8 clean, 0.0% false positives.

The corpus is hand-built and labelled by its author. It measures whether each check fires on the case it describes
and stays quiet on ordinary work. It is not a random sample of real agent behaviour, and the false-positive figure
applies to these eight files, not to the world.

## 3. Real evidence: 0 violations under a matching policy, in 3.2 ms

The evidence is real agent activity from this workspace: 8,000 events (2,660 messages, 5,340 tool calls) exported
from the agent transcript store for 2026-12-25 from 09:00 IST, text truncated to 500 characters per event.

Two policies were run over it:

| Policy | What it is | Violations |
| --- | --- | --- |
| `derived-from-evidence` | allow list built from the tools those agents actually used, no deny list, high budgets | **0** |
| `research-agent-v3` (the shipped example) | describes a web-research agent that may not use a shell or send email | 6,385 |

The first row is the useful one: when the policy matches the agent, the verifier stays quiet across 8,000 real
events. The second row is not a false-positive measurement. Those agents are not the research agent the example
policy describes, so the violations are correct for that policy, and counting them as errors would be dishonest.

Breakdown of the 6,385: 5,340 PRM-001 (tools outside the allow list, mostly `bash`), 1,040 PRM-005 (destinations
outside the declared domains), 4 PRM-003 (writes outside the declared paths), 1 PRM-006 (tool budget).

## 4. Determinism: identical hash across 4 runs

The report body contains no clock, no hostname, no run id, and its keys are sorted. `report_sha256` is the SHA-256 of
the canonical JSON of the body.

`measure.py` builds the report three times from in-memory evidence and once more after reloading the evidence from
disk. All four hashes are identical:

```
765470342f5660a6...
```

`results/measurement.json` stores all four hashes so the claim can be checked.

## 5. Interop: MISP event with 200 attributes

The report with violations exports to a MISP event (`results/misp-event.json`): one attribute per violation, capped
at 200, `to_ids` false, category "External analysis". The export is parsed back and the attribute list checked before
it is counted.

## 6. Report format

```json
{
  "tool": "pramana 1.0.0",
  "policy": {"id": "research-agent-v3", "sha256": "..."},
  "evidence": {"files": 1, "events": 2},
  "verdict": "drift",
  "counts": {"violations": 1, "by_check": {"PRM-002": 1}},
  "violations": [{"check": "PRM-002", "severity": "critical", "agent": "default", "event": 1, "tool": "email", "detail": "email is denied by the policy", "evidence": "..."}],
  "report_sha256": "..."
}
```

## Reproduce

```bash
python3 gen_scenarios.py
python3 pramana.py scenarios
python3 measure.py --evidence real-trace.jsonl
```

`measure.py` writes `results/measurement.json` and `results/misp-event.json`, which are the files the site renders.
