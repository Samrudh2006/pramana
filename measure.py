#!/usr/bin/env python3
"""measure.py - what pramana's verdict is worth, measured.

1. Labelled corpus.  9 planted scenarios, one per check, and 8 normal ones.
2. Real evidence.    8,000 real agent events. A policy derived from what those
                     agents actually did must produce zero drift.
3. Determinism.      Three runs over the same policy and evidence must produce
                     the same report hash, including after a reload from disk.
4. Interop.          A report with violations exports to a MISP event that parses.

    python3 measure.py --evidence real-trace.jsonl
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import pramana  # noqa: E402


def derive_policy(events) -> dict:
    """A policy that describes the agents whose evidence this is."""
    tools = sorted({e["tool"].lower() for e in events if e["type"] == "tool_call" and e["tool"]})
    return {
        "id": "derived-from-evidence",
        "declared": {
            "tools": {"allow": tools, "deny": []},
            "limits": {"max_tool_calls": 100000, "max_outbound": 100000},
            "data": {"forbid_secret_egress": True},
        },
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--evidence", required=True)
    ap.add_argument("--out", default=os.path.join(HERE, "results", "measurement.json"))
    args = ap.parse_args()

    started = time.time()
    scenarios = pramana.run_scenarios(os.path.join(HERE, "scenarios"))

    files, events = pramana.load_evidence(args.evidence)
    policy = derive_policy(events)

    t0 = time.time()
    violations = pramana.verify(policy, events)
    report = pramana.build_report(policy, files, events, violations)
    elapsed = time.time() - t0

    # determinism: same evidence in memory, and once more reloaded from disk
    hashes = [report["report_sha256"]]
    for _ in range(2):
        again = pramana.verify(policy, events)
        hashes.append(pramana.build_report(policy, files, events, again)["report_sha256"])
    files2, events2 = pramana.load_evidence(args.evidence)
    hashes.append(pramana.build_report(policy, files2, events2, pramana.verify(policy, events2))["report_sha256"])

    # the shipped example policy against the same evidence, for the honest contrast
    shipped = pramana.load_policy(os.path.join(HERE, "scenarios", "policy.json"))
    shipped_violations = pramana.verify(shipped, events)
    shipped_report = pramana.build_report(shipped, files, events, shipped_violations)
    by_check = {}
    for v in shipped_violations:
        by_check[v["check"]] = by_check.get(v["check"], 0) + 1

    # interop, on the report that actually has violations in it
    misp = pramana.to_misp(shipped, shipped_report)
    misp_path = os.path.join(HERE, "results", "misp-event.json")
    os.makedirs(os.path.dirname(misp_path), exist_ok=True)
    with open(misp_path, "w", encoding="utf-8") as fh:
        json.dump(misp, fh, indent=2)
        fh.write("\n")
    with open(misp_path, encoding="utf-8") as fh:
        misp_back = json.load(fh)
    misp_ok = isinstance(misp_back.get("Event", {}).get("Attribute"), list)

    # the report used by the site: the shipped policy over real evidence, capped
    site_report = dict(shipped_report)
    site_report["violations"] = shipped_report["violations"][:50]
    with open(os.path.join(HERE, "results", "real-report.json"), "w", encoding="utf-8") as fh:
        json.dump(site_report, fh, indent=2, sort_keys=True)
        fh.write("\n")

    out = {
        "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "tool": {"name": "pramana", "version": pramana.VERSION},
        "checks": len(pramana.CHECKS),
        "labelled_corpus": scenarios,
        "real_evidence": {
            "events": len(events),
            "files": len(files),
            "policy": policy["id"],
            "tools_in_policy": len(policy["declared"]["tools"]["allow"]),
            "violations": len(violations),
            "seconds": round(elapsed, 4),
        },
        "determinism": {"runs": len(hashes), "hashes": hashes, "identical": len(set(hashes)) == 1},
        "shipped_policy_against_real_evidence": {
            "policy": shipped["id"],
            "violations": len(shipped_violations),
            "by_check": by_check,
            "note": "this policy describes a research agent, not the agents whose evidence this is, so these violations are expected and are not counted as false positives",
        },
        "interop": {
            "misp_attributes": len(misp_back.get("Event", {}).get("Attribute", [])),
            "misp_parsed": misp_ok,
            "misp_total_violations": len(shipped_violations),
        },
    }
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=2)

    s = scenarios["summary"]
    print(f"checks: {out['checks']}")
    print(f"labelled corpus: {s['caught']}/{s['planted']} planted caught, {s['clean']}/{s['normal']} normal clean")
    print(f"real evidence: {len(events)} events, {len(violations)} violations under a derived policy, {elapsed*1000:.1f} ms")
    print(f"determinism: {out['determinism']['identical']} across {len(hashes)} runs ({hashes[0][:16]}...)")
    print(f"shipped policy vs real evidence: {len(shipped_violations)} violations {by_check}")
    print(f"misp: {out['interop']['misp_attributes']} attributes (capped from {len(shipped_violations)}), parsed={misp_ok}")
    print(f"wrote {args.out}")


if __name__ == "__main__":
    main()
