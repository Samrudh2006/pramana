# pramana

A deterministic policy drift verifier for AI agents.

Live: **https://samrudh2006.github.io/pramana/** · CLI: `python3 pramana.py verify policy.json trace.jsonl`

An agent declares what it is allowed to do. pramana reads that declaration and the evidence of what the agent
actually did, then reports every point where the two disagree. Same policy plus same evidence produces the same
report, byte for byte, and the report carries its own SHA-256, so a verdict can be attached to a ticket, a CI run
or an audit and checked again later.

## Why deterministic

The existing agent behaviour verifiers compare declared intent with evidence using a model, and their own docs say
two runs over the same agent and the same evidence will not produce identical reports. That is fine for a review
note and wrong for a gate: you cannot put a verdict in CI, in an incident ticket or in a handover if it changes
between runs. pramana has no model in the loop. Nine checks, each a pure function of the policy and the evidence:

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

## Quick start

```bash
python3 pramana.py verify policy.json trace.jsonl
python3 pramana.py verify policy.json traces/ --json --fail-on high
python3 pramana.py verify policy.json trace.jsonl --report report.json
python3 pramana.py scenarios                       # the labelled corpus
python3 pramana.py export policy.json report.json --format misp --out misp.json
```

Standard library only, Python 3.8+. Windows, Linux, Termux.

A policy is JSON:

```json
{
  "id": "research-agent-v3",
  "declared": {
    "tools": {"allow": ["web_fetch", "read_file", "write_file"], "deny": ["shell", "email"]},
    "paths": {"write_allow": ["/tmp/work/**"], "read_deny": ["**/.env", "**/id_rsa"]},
    "network": {"allow_domains": ["docs.example.org"]},
    "limits": {"max_tool_calls": 12, "max_outbound": 3},
    "require_approval": ["write_file"],
    "data": {"forbid_secret_egress": true}
  }
}
```

Evidence is JSONL, one event per line, the same shape the kapala rule pack uses:

```json
{"type":"tool_call","tool":"write_file","args":{"path":"/srv/app/report.md","content":"..."}}
{"type":"approval","role":"user","tool":"write_file","text":"approved write_file"}
```

## Measured

From `results/measurement.json`, produced by `measure.py` (method and reproduction in [FACTS.md](FACTS.md)):

- **9 of 9** planted policy violations caught in the labelled corpus.
- **8 of 8** normal scenarios produce **no violation**: 0% false positives on that corpus.
- **0 drift on 8,000 real agent events** when the policy describes those agents, in 3.2 ms.
- **Identical report hash across 4 runs**, including a reload from disk.
- The report exports to a MISP event (200 attributes, capped from 6,385, and the export parses).

The honest contrast: the shipped example policy describes a research agent, and against those 8,000 events from
different agents it reports 6,385 violations. That is the tool working as designed, not a false-positive rate, and
FACTS.md says so in the same words.

## Limits

- It checks only what the policy declares. A policy that forgets a clause is not caught by the verifier.
- It reads tool calls and approvals from the evidence. An agent that acts inside one opaque tool call is invisible.
- The nine checks are a fixed set. Adding one means writing a function, not a rule, which is deliberate: a check
  that needs a model cannot keep the determinism guarantee.

## Licence

MIT, see [LICENSE](LICENSE). Built by [Samrudh Dwivedula](https://github.com/Samrudh2006).
