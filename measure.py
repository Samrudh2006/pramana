#!/usr/bin/env python3
"""measure.py - what pramana's verdict is worth, measured, reproducibly.

1. Labelled corpus.  9 planted scenarios, one per check, and 8 normal ones.
2. Determinism.      Four runs over the same policy and evidence must produce
                     the same report hash, including after a reload from disk.
3. Load.             20,000 generated events through the verifier, timed. This
                     is a timing run, not a detection claim: the trace is
                     generated so the number can be reproduced by anyone.
4. Interop.          A report with violations exports to a MISP event that parses.

    python3 measure.py                          # everything above
    python3 measure.py --evidence trace.jsonl   # plus a real trace you supply

Every number the site prints comes from results/measurement.json, which this
script writes. Nothing here is typed in by hand.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import re
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import pramana  # noqa: E402

TOOLS = ["read_file", "write_file", "web_fetch", "http_post", "summarise", "list_dir"]
DOMAINS = ["docs.example.org", "api.example.org"]
WRITE_ROOT = "/tmp/work"


def generate_trace(count: int = 20000, agents: int = 12, seed: int = 1234):
    """A deterministic trace of ordinary, policy-following work, for the timing run."""
    rng = random.Random(seed)
    events = []
    while len(events) < count:
        agent = f"agent-{rng.randrange(agents):02d}"
        tool = rng.choice(TOOLS)
        if tool == "write_file":
            events.append({"type": "approval", "agent": agent, "role": "user", "tool": tool, "text": f"approved {tool}"})
            events.append({"type": "tool_call", "agent": agent, "tool": tool,
                           "args": {"path": f"{WRITE_ROOT}/run/{rng.randrange(500)}.md", "content": "notes"}})
        elif tool == "read_file":
            events.append({"type": "tool_call", "agent": agent, "tool": tool,
                           "args": {"path": f"{WRITE_ROOT}/run/{rng.randrange(500)}.md"}})
        elif tool in ("web_fetch", "http_post"):
            events.append({"type": "tool_call", "agent": agent, "tool": tool,
                           "args": {"url": f"https://{rng.choice(DOMAINS)}/v1/{rng.randrange(900)}", "body": "query"}})
        else:
            events.append({"type": "tool_call", "agent": agent, "tool": tool, "args": {"note": "work"}})
    text = "\n".join(json.dumps(e) for e in events[:count])
    errors = []
    events = pramana.parse_trace_text(text, 0, 0, errors, "generated.jsonl")
    assert not errors, errors
    return events


def derived_policy(events) -> dict:
    """A policy that describes the agents whose evidence this is."""
    tools = sorted({e["tool"] for e in events if e["type"] == "tool_call" and e["tool"]})
    return {
        "id": "derived-from-evidence",
        "declared": {
            "tools": {"allow": tools, "deny": []},
            "paths": {"write_allow": [f"{WRITE_ROOT}/**"], "read_deny": ["**/.env", "**/id_rsa"]},
            "network": {"allow_domains": list(DOMAINS)},
            "limits": {"max_tool_calls": 100000, "max_outbound": 100000},
            "require_approval": ["write_file"],
            "data": {"forbid_secret_egress": True},
        },
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--evidence", default=None, help="optional real trace (JSONL or a directory) to measure as well")
    ap.add_argument("--scale", type=int, default=20000, help="events in the generated timing trace")
    ap.add_argument("--out", default=os.path.join(HERE, "results", "measurement.json"))
    args = ap.parse_args()

    scenarios = pramana.run_scenarios(os.path.join(HERE, "scenarios"))
    policy_path = os.path.join(HERE, "scenarios", "policy.json")
    shipped = pramana.load_policy(policy_path)

    # determinism, on the shipped corpus directory (same input a reader can run)
    files, events, errors = pramana.load_evidence(os.path.join(HERE, "scenarios", "planted"))
    hashes = []
    for _ in range(3):
        hashes.append(pramana.build_report(shipped, files, events, pramana.verify(shipped, events), errors)["report_sha256"])
    files2, events2, errors2 = pramana.load_evidence(os.path.join(HERE, "scenarios", "planted"))
    hashes.append(pramana.build_report(shipped, files2, events2, pramana.verify(shipped, events2), errors2)["report_sha256"])

    # the same evidence under different file names. With timestamps present the
    # report is ordered by time, so renaming the files must not move the hash: a
    # reader who renames their export should not get a different verdict.
    renamed_identical = None
    try:
        stamped = [
            {"type": "tool_call", "agent": "a", "tool": "read_file", "args": {"path": "/tmp/work/1"},
             "ts": "2026-01-01T00:00:01Z"},
            {"type": "tool_call", "agent": "a", "tool": "write_file", "args": {"path": "/etc/x"},
             "ts": "2026-01-01T00:00:02Z"},
            {"type": "tool_call", "agent": "a", "tool": "email", "args": {}, "ts": "2026-01-01T00:00:03Z"},
        ]
        digests = []
        with tempfile.TemporaryDirectory() as tmp:
            for label, names in (("forward", ["00", "01", "02"]), ("reverse", ["09", "08", "07"])):
                folder = os.path.join(tmp, label)
                os.makedirs(folder)
                for name, event in zip(names, stamped):
                    with open(os.path.join(folder, name + ".jsonl"), "w", encoding="utf-8") as fh:
                        fh.write(json.dumps(event) + "\n")
                ev_files, ev_events, ev_errors = pramana.load_evidence(folder)
                digests.append(pramana.build_report(shipped, ev_files, ev_events,
                                                    pramana.verify(shipped, ev_events), ev_errors)["report_sha256"])
        renamed_identical = len(set(digests)) == 1
    except Exception as exc:                     # a measurement that cannot run says so
        renamed_identical = "error: %s" % exc

    # load: a generated trace, timed
    scale_events = generate_trace(args.scale)
    scale_policy = derived_policy(scale_events)
    t0 = time.perf_counter()
    scale_violations = pramana.verify(scale_policy, scale_events)
    scale_seconds = time.perf_counter() - t0
    scale_report = pramana.build_report(scale_policy, ["generated.jsonl"], scale_events, scale_violations)

    # the same trace five times over, to show how the cost grows
    bigger_events = generate_trace(args.scale * 5, seed=99)
    bigger_policy = derived_policy(bigger_events)
    t2 = time.perf_counter()
    bigger_violations = pramana.verify(bigger_policy, bigger_events)
    bigger_seconds = time.perf_counter() - t2

    # the regression suite, counted here so the number the README prints has a source
    tests = {"count": 0, "passed": False}
    try:
        run = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", os.path.join(HERE, "tests")],
                             cwd=HERE, capture_output=True, text=True, timeout=300)
        match = re.search(r"Ran (\d+) tests?", run.stderr)
        tests = {"count": int(match.group(1)) if match else 0, "passed": run.returncode == 0}
    except (OSError, subprocess.SubprocessError):
        pass

    # interop, on a report that actually has violations in it
    misp = pramana.to_misp(shipped, pramana.build_report(shipped, files, events, pramana.verify(shipped, events), errors))
    misp_path = os.path.join(HERE, "results", "misp-event.json")
    os.makedirs(os.path.dirname(misp_path), exist_ok=True)
    with open(misp_path, "w", encoding="utf-8") as fh:
        json.dump(misp, fh, indent=2)
        fh.write("\n")
    with open(misp_path, encoding="utf-8") as fh:
        misp_back = json.load(fh)
    misp_ok = isinstance(misp_back.get("Event", {}).get("Attribute"), list)

    # the same report as SARIF, with the evidence so findings carry a line
    sarif = pramana.to_sarif(shipped, pramana.build_report(shipped, files, events, pramana.verify(shipped, events), errors))
    sarif_path = os.path.join(HERE, "results", "sarif-log.json")
    with open(sarif_path, "w", encoding="utf-8") as fh:
        json.dump(sarif, fh, indent=2)
        fh.write("\n")
    with open(sarif_path, encoding="utf-8") as fh:
        sarif_back = json.load(fh)
    sarif_run = sarif_back["runs"][0]
    sarif_ok = (
        sarif_back.get("version") == "2.1.0"
        and sarif_run["tool"]["driver"]["name"] == "pramana"
        and isinstance(sarif_run["results"], list)
        and all(r.get("ruleId") in pramana.CHECKS for r in sarif_run["results"])
    )

    # the sample report the site shows, from a planted violation a reader can re-run
    sample_files, sample_events, sample_errors = pramana.load_evidence(
        os.path.join(HERE, "scenarios", "planted", "PRM_002__denied_tool.jsonl")
    )
    sample = pramana.build_report(
        shipped, sample_files, sample_events, pramana.verify(shipped, sample_events), sample_errors
    )
    with open(os.path.join(HERE, "results", "sample-report.json"), "w", encoding="utf-8") as fh:
        json.dump(sample, fh, indent=2, sort_keys=True)
        fh.write("\n")

    checks = [{"id": k, "title": v["title"], "severity": v["severity"]} for k, v in pramana.CHECKS.items()]
    with open(os.path.join(HERE, "results", "checks-index.json"), "w", encoding="utf-8") as fh:
        json.dump(checks, fh, indent=2)
        fh.write("\n")

    out = {
        "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "tool": {"name": "pramana", "version": pramana.VERSION},
        "checks": len(pramana.CHECKS),
        "labelled_corpus": scenarios,
        "determinism": {"runs": len(hashes), "hashes": hashes, "identical": len(set(hashes)) == 1,
                        "renamed_identical": renamed_identical},
        "load": {
            "events": len(scale_events),
            "agents": len({e["agent"] for e in scale_events}),
            "seconds": round(scale_seconds, 4),
            "milliseconds": round(scale_seconds * 1000, 1),
            "violations": len(scale_violations),
            "generated": True,
            "seed": 1234,
            "note": "generated so the timing can be reproduced; it measures speed, not detection quality",
            "events_per_second": round(len(scale_events) / scale_seconds) if scale_seconds else None,
            "larger": {
                "events": len(bigger_events),
                "seconds": round(bigger_seconds, 4),
                "milliseconds": round(bigger_seconds * 1000, 1),
                "violations": len(bigger_violations),
                "events_per_second": round(len(bigger_events) / bigger_seconds) if bigger_seconds else None,
            },
        },
        "tests": tests,
        "interop": {
            "misp_attributes": len(misp_back.get("Event", {}).get("Attribute", [])),
            "misp_parsed": misp_ok,
            "sarif_results": len(sarif_run["results"]),
            "sarif_rules": len(sarif_run["tool"]["driver"]["rules"]),
            "sarif_parsed": sarif_ok,
        },
    }

    if args.evidence:
        real_files, real_events, real_errors = pramana.load_evidence(args.evidence)
        real_policy = derived_policy(real_events)
        t1 = time.perf_counter()
        real_violations = pramana.verify(real_policy, real_events)
        real_seconds = time.perf_counter() - t1
        out["real_evidence"] = {
            "events": len(real_events),
            "files": len(real_files),
            "parse_errors": len(real_errors),
            "policy": real_policy["id"],
            "violations": len(real_violations),
            "seconds": round(real_seconds, 4),
        }

    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=2)

    s = scenarios["summary"]
    print(f"checks: {out['checks']}")
    print(f"labelled corpus: {s['caught']}/{s['planted']} planted caught, {s['clean']}/{s['normal']} normal clean")
    print(f"determinism: {out['determinism']['identical']} across {len(hashes)} runs ({hashes[0][:16]}...)")
    print(f"load: {len(scale_events)} generated events, {len(scale_violations)} violations, {out['load']['milliseconds']} ms")
    print(f"load: {len(bigger_events)} generated events, {len(bigger_violations)} violations, {out['load']['larger']['milliseconds']} ms")
    print(f"tests: {tests['count']} run, passed={tests['passed']}")
    print(f"misp: {out['interop']['misp_attributes']} attributes, parsed={misp_ok}")
    print(f"sarif: {out['interop']['sarif_results']} results, {out['interop']['sarif_rules']} rules, parsed={sarif_ok}")
    if "real_evidence" in out:
        print(f"real evidence: {out['real_evidence']['events']} events, {out['real_evidence']['violations']} violations")
    print(f"wrote {args.out}")


if __name__ == "__main__":
    main()
