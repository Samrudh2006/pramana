# pramana

A deterministic policy drift verifier for AI agents.

Live, with a verifier that runs in the browser: **https://samrudh2006.github.io/pramana/** ·
CLI: `python3 pramana.py verify policy.json trace.jsonl`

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

## Use it now

The site has a verifier panel: paste a policy and a trace, press verify, and the repository's own `pramana.py` runs
in the tab (Pyodide, standard library only) on what you typed. The report and its SHA-256 are computed on your
machine, nothing is uploaded, and there is no account or key. The same policy and trace give the same
`report_sha256` in the browser and on the command line.

## Quick start

```bash
python3 pramana.py verify policy.json trace.jsonl
python3 pramana.py verify policy.json traces/ --json --fail-on high
python3 pramana.py verify policy.json trace.jsonl --report report.json
python3 pramana.py lint policy.json                # does the policy say anything the verifier cannot use?
python3 pramana.py scenarios                       # the labelled corpus
python3 pramana.py export policy.json report.json --format misp --out misp.json
python3 -m unittest discover -s tests -v          # regression tests
```

Standard library only, Python 3.8+. Windows, Linux, Termux.

`verify` exits 1 when a violation is at or above `--fail-on`, when part of the evidence did not parse (so a broken
export cannot read as a pass), and when the evidence holds no events at all. `--allow-parse-errors` and
`--allow-empty` opt out of the last two when you mean it.

A policy may also name which tools write, read, reach the network or send data out, so a tool whose name says
nothing is still checked:

```json
{"declared": {"tools": {"allow": ["edit_file", "crawler"],
                        "write": ["edit_file"], "network": ["crawler"], "outbound": ["crawler"]}}}
```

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

Evidence is JSONL, one event per line:

```json
{"type":"tool_call","tool":"write_file","args":{"path":"/srv/app/report.md","content":"..."}}
{"type":"approval","agent":"planner","role":"user","tool":"write_file","text":"approved write_file"}
```

An approval covers one agent, in one evidence file, from the moment it is recorded onward. It does not cover
another agent, and it does not travel backwards in time to a call that already happened.

## Measured

From `results/measurement.json`, produced by `measure.py` (method and reproduction in [FACTS.md](FACTS.md)):

- **9 of 9** planted policy violations caught in the labelled corpus.
- **8 of 8** normal scenarios produce **no violation**: 0% false positives on that corpus.
- **20,000 generated events verified in 60.8 ms**, one process, 0 violations under a policy derived from the trace.
  That number times the verifier; it is not a detection claim.
- **Identical report hash across 4 runs**, including a reload of the evidence from disk.
- The report exports to a MISP event (9 attributes from the planted corpus, and the export parses).

The corpus is hand-built and labelled: it measures whether each check fires on the case it describes and stays
quiet on ordinary work. It is not a sample of the world, and FACTS.md says so in the same words.

## Fixed in 1.2.0

- The write check decided by tool name, so a tool called `edit_file` or `apply_patch` could write outside the
  declared paths unnoticed. A policy can now name its `write`, `read`, `network` and `outbound` tools, and the checks
  use that instead of guessing.
- `pramana.py lint policy.json` reports clauses the verifier cannot use and exits non-zero, so a misspelled key fails
  a build instead of quietly disabling a check.

## Fixed in 1.1.0

Found by running the tool against its own corpus and against hand-built traces, then fixed with a regression test
each:

- An approval recorded anywhere in the evidence excused a gated tool call by any agent, including a call that
  happened before the approval. Two different traces - one where agent A approves and agent B writes, one where the
  approval arrives after the write - both returned `within-policy` with the same report hash. Approvals are now
  scoped to the agent, the evidence file and the events after them.
- Verifying the whole `scenarios/planted/` directory caught 8 of 9 and missed PRM-008, because an approval in
  another scenario file leaked into the trace under test.
- Tool call and outbound budgets were counted across every agent in the evidence, so two well-behaved agents could
  put each other over budget. They are counted per agent now.
- A line of evidence that would not parse was dropped silently. It is now reported in the report and on stderr, and
  makes `verify` exit 1.
- A typo in the policy (`alllow` instead of `allow`) switched a check off and produced a clean verdict. Unknown
  clauses are now named in the report and on stderr.
- An empty evidence file returned `within-policy`. It returns `no-evidence` and exits 1.
- Tool names are compared case-insensitively, so `Write_File` cannot slip past a policy that names `write_file`.

## Limits

- It checks only what the policy declares. A policy that forgets a clause is not caught by the verifier, which is
  why unknown and empty clauses are now named out loud instead of ignored.
- It reads tool calls and approvals from the evidence. An agent that acts inside one opaque tool call is invisible.
- The nine checks are a fixed set. Adding one means writing a function, not a rule, which is deliberate: a check
  that needs a model cannot keep the determinism guarantee.
- The browser panel downloads a Python runtime from a public CDN the first time it runs; after that the verifier
  itself is local.

## Licence

MIT, see [LICENSE](LICENSE). Built by [Samrudh Dwivedula](https://github.com/Samrudh2006).
