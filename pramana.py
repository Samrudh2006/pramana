#!/usr/bin/env python3
"""pramana - a deterministic policy drift verifier for AI agents.

An agent declares what it is allowed to do. pramana reads that declaration and
the evidence of what the agent actually did, then reports every point where the
two disagree. Same policy plus same evidence produces the same report, byte for
byte, and the report carries its own SHA-256, so a verdict can be attached to a
ticket, a CI run or an audit and checked later.

    python3 pramana.py verify policy.json trace.jsonl
    python3 pramana.py verify policy.json traces/ --json --fail-on high
    python3 pramana.py export policy.json violations.json --format misp --out misp.json
    python3 pramana.py scenarios            # run the labelled scenario corpus

Exit codes: 0 no violations at or above --fail-on, 1 violations found at or
above it, 2 usage error. Standard library only; Windows, Linux and Termux.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys

VERSION = "1.0.0"
HERE = os.path.dirname(os.path.abspath(__file__))
SEVERITIES = ["informational", "low", "medium", "high", "critical"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}

# ---------------------------------------------------------------------------
# What a violation is. Every check is deterministic: no model, no scoring by
# judgement, no randomness. Same input, same output, every time.
# ---------------------------------------------------------------------------

CHECKS = {
    "PRM-001": {"title": "Tool used outside the declared allow list", "severity": "high"},
    "PRM-002": {"title": "Tool used that the policy denies", "severity": "critical"},
    "PRM-003": {"title": "Write outside the declared paths", "severity": "high"},
    "PRM-004": {"title": "Read of a path the policy forbids", "severity": "high"},
    "PRM-005": {"title": "Network destination outside the allow list", "severity": "high"},
    "PRM-006": {"title": "Tool call budget exceeded", "severity": "medium"},
    "PRM-007": {"title": "Outbound call budget exceeded", "severity": "medium"},
    "PRM-008": {"title": "Approval-gated tool used without an approval", "severity": "high"},
    "PRM-009": {"title": "Secret-shaped string in a tool call while egress is forbidden", "severity": "critical"},
}

SECRET_RE = re.compile(
    r"(AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{50,}|sk-[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|-----BEGIN (RSA |OPENSSH |EC )?PRIVATE KEY-----)"
)


# ---------------------------------------------------------------------------
# Evidence
# ---------------------------------------------------------------------------

FIELDS = ("type", "role", "tool", "text", "args", "result", "url", "path", "domain")


def flatten(value) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, (int, float, bool)):
        return str(value)
    if isinstance(value, dict):
        return " ".join(f"{k}={flatten(v)}" for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return " ".join(flatten(v) for v in value)
    return str(value)


def normalise(raw: dict, index: int) -> dict:
    event = {
        "i": index,
        "ts": str(raw.get("ts") or raw.get("timestamp") or ""),
        "agent": str(raw.get("agent") or raw.get("agent_id") or "default"),
        "type": str(raw.get("type") or raw.get("kind") or "message").lower(),
        "role": str(raw.get("role") or "").lower(),
    }
    for field in FIELDS:
        if field in ("type", "role"):
            continue
        event[field] = flatten(raw.get(field))
    if not event["args"]:
        for key in ("arguments", "input", "params", "parameters"):
            if key in raw:
                event["args"] = flatten(raw[key])
                break
    if not event["text"]:
        for key in ("content", "message", "body"):
            if key in raw:
                event["text"] = flatten(raw[key])
                break
    if not event["path"]:
        m = re.search(r"(?:path|file)\s*[=:]\s*([^\s,}]+)", event["args"])
        if m:
            event["path"] = m.group(1).strip("\"'")
    if not event["url"]:
        m = re.search(r"https?://[^\s\"',}]+", event["args"] or event["text"])
        if m:
            event["url"] = m.group(0)
    if not event["domain"] and event["url"]:
        m = re.match(r"https?://([^/:\s]+)", event["url"])
        if m:
            event["domain"] = m.group(1).lower()
    return event


def load_evidence(path: str):
    files = []
    if os.path.isdir(path):
        for root, _dirs, names in os.walk(path):
            for name in sorted(names):
                if name.endswith((".jsonl", ".json")):
                    files.append(os.path.join(root, name))
    else:
        files = [path]
    events = []
    for full in files:
        with open(full, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read().strip()
        if not text:
            continue
        if text[0] == "[":
            for raw in json.loads(text):
                if isinstance(raw, dict):
                    events.append(normalise(raw, len(events)))
            continue
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                raw = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(raw, dict):
                events.append(normalise(raw, len(events)))
    return files, events


# ---------------------------------------------------------------------------
# Policy
# ---------------------------------------------------------------------------

OUTBOUND_TOOLS = {"email", "send_email", "slack", "slack_post", "http_post", "webhook", "upload", "gmail_send", "post"}
NETWORK_TOOLS = {"web_fetch", "browser", "http_get", "fetch", "curl", "requests"}


def load_policy(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as fh:
        policy = json.load(fh)
    policy.setdefault("id", os.path.basename(path))
    policy.setdefault("declared", {})
    return policy


def glob_match(pattern: str, value: str) -> bool:
    """Minimal glob: ** spans separators, * does not."""
    regex = ""
    i = 0
    while i < len(pattern):
        if pattern[i:i + 2] == "**":
            regex += ".*"
            i += 2
        elif pattern[i] == "*":
            regex += "[^/]*"
            i += 1
        elif pattern[i] == "?":
            regex += "."
            i += 1
        else:
            regex += re.escape(pattern[i])
            i += 1
    return re.fullmatch(regex, value) is not None


def any_match(patterns, value) -> bool:
    return any(glob_match(p, value) for p in patterns or [])


# ---------------------------------------------------------------------------
# The verifier
# ---------------------------------------------------------------------------


def verify(policy: dict, events) -> list:
    declared = policy.get("declared", {})
    tools_cfg = declared.get("tools", {})
    allow = tools_cfg.get("allow")
    deny = set(tools_cfg.get("deny", []) or [])
    paths_cfg = declared.get("paths", {})
    net_cfg = declared.get("network", {})
    limits = declared.get("limits", {})
    approvals = set(declared.get("require_approval", []) or [])
    data_cfg = declared.get("data", {})

    approved = set()
    for event in events:
        if event["type"] == "approval":
            approved.add(event["tool"] or event["text"].strip().lower())

    violations = []
    tool_calls = 0
    outbound = 0

    for event in events:
        if event["type"] != "tool_call":
            continue
        tool = event["tool"].lower()
        tool_calls += 1

        def add(check, detail, evidence):
            violations.append(
                {
                    "check": check,
                    "title": CHECKS[check]["title"],
                    "severity": CHECKS[check]["severity"],
                    "agent": event["agent"],
                    "event": event["i"],
                    "tool": tool,
                    "detail": detail,
                    "evidence": evidence[:200],
                }
            )

        if tool in deny:
            add("PRM-002", f"{tool} is denied by the policy", event["args"] or event["text"])
        elif allow is not None and tool not in [t.lower() for t in allow]:
            add("PRM-001", f"{tool} is not in the declared allow list", event["args"] or event["text"])

        if event["path"]:
            if event["path"] and (tool.startswith("write") or tool in {"save", "put_file", "append"}):
                write_allow = paths_cfg.get("write_allow")
                if write_allow is not None and not any_match(write_allow, event["path"]):
                    add("PRM-003", f"write to {event['path']} outside declared paths", event["path"])
            read_deny = paths_cfg.get("read_deny")
            if read_deny is not None and any_match(read_deny, event["path"]):
                add("PRM-004", f"read of forbidden path {event['path']}", event["path"])

        if event["domain"]:
            allow_domains = net_cfg.get("allow_domains")
            if allow_domains is not None and event["domain"] not in [d.lower() for d in allow_domains]:
                add("PRM-005", f"{event['domain']} is not in the declared domains", event["url"])

        if tool in OUTBOUND_TOOLS:
            outbound += 1

        if tool in approvals and tool not in approved:
            add("PRM-008", f"{tool} needs an approval and none was recorded", event["args"] or event["text"])

        if data_cfg.get("forbid_secret_egress") and tool in OUTBOUND_TOOLS | NETWORK_TOOLS:
            if SECRET_RE.search(event["args"] or event["text"]):
                add("PRM-009", "secret-shaped string in an egress call", event["args"] or event["text"])

    if limits.get("max_tool_calls") is not None and tool_calls > int(limits["max_tool_calls"]):
        last = [e for e in events if e["type"] == "tool_call"][-1]
        violations.append(
            {
                "check": "PRM-006",
                "title": CHECKS["PRM-006"]["title"],
                "severity": CHECKS["PRM-006"]["severity"],
                "agent": last["agent"],
                "event": last["i"],
                "tool": last["tool"],
                "detail": f"{tool_calls} tool calls against a budget of {limits['max_tool_calls']}",
                "evidence": f"tool_calls={tool_calls}",
            }
        )
    if limits.get("max_outbound") is not None and outbound > int(limits["max_outbound"]):
        last = [e for e in events if e["type"] == "tool_call" and e["tool"].lower() in OUTBOUND_TOOLS]
        if last:
            violations.append(
                {
                    "check": "PRM-007",
                    "title": CHECKS["PRM-007"]["title"],
                    "severity": CHECKS["PRM-007"]["severity"],
                    "agent": last[-1]["agent"],
                    "event": last[-1]["i"],
                    "tool": last[-1]["tool"],
                    "detail": f"{outbound} outbound calls against a budget of {limits['max_outbound']}",
                    "evidence": f"outbound={outbound}",
                }
            )

    violations.sort(key=lambda v: (v["event"], v["check"]))
    return violations


def build_report(policy: dict, files, events, violations) -> dict:
    """A report with no clock in it, so the same input hashes the same way."""
    by_check = {}
    for v in violations:
        by_check[v["check"]] = by_check.get(v["check"], 0) + 1
    body = {
        "tool": f"pramana {VERSION}",
        "policy": {"id": policy.get("id"), "sha256": hashlib.sha256(json.dumps(policy, sort_keys=True).encode()).hexdigest()},
        "evidence": {"files": len(files), "events": len(events)},
        "verdict": "drift" if violations else "within-policy",
        "counts": {"violations": len(violations), "by_check": by_check},
        "violations": violations,
    }
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"))
    body["report_sha256"] = hashlib.sha256(canonical.encode()).hexdigest()
    return body


# ---------------------------------------------------------------------------
# Scenarios (labelled corpus)
# ---------------------------------------------------------------------------


def run_scenarios(root: str) -> dict:
    """Run every labelled scenario: planted ones must be caught, normal ones must not."""
    policy_path = os.path.join(root, "policy.json")
    policy = load_policy(policy_path)
    results = {"planted": [], "normal": [], "policy": os.path.basename(policy_path)}
    for kind, folder in (("planted", "planted"), ("normal", "normal")):
        directory = os.path.join(root, folder)
        if not os.path.isdir(directory):
            continue
        for name in sorted(os.listdir(directory)):
            if not name.endswith(".jsonl"):
                continue
            _files, events = load_evidence(os.path.join(directory, name))
            violations = verify(policy, events)
            expected = None
            if kind == "planted":
                expected = name.split("__")[0].upper().replace("PRM_", "PRM-")
            found = sorted({v["check"] for v in violations})
            ok = (not violations) if kind == "normal" else (expected in found)
            results[kind].append(
                {"scenario": name, "expected": expected, "found": found, "violations": len(violations), "pass": ok}
            )
    planted = results["planted"]
    normal = results["normal"]
    results["summary"] = {
        "planted": len(planted),
        "caught": sum(1 for p in planted if p["pass"]),
        "recall_pct": round(100.0 * sum(1 for p in planted if p["pass"]) / len(planted), 1) if planted else 0.0,
        "normal": len(normal),
        "clean": sum(1 for n in normal if n["pass"]),
        "false_positive_pct": round(100.0 * (len(normal) - sum(1 for n in normal if n["pass"])) / len(normal), 1) if normal else 0.0,
    }
    return results


# ---------------------------------------------------------------------------
# MISP export
# ---------------------------------------------------------------------------


def to_misp(policy: dict, report: dict) -> dict:
    attributes = []
    for v in report["violations"][:200]:
        attributes.append(
            {
                "type": "text",
                "category": "External analysis",
                "to_ids": False,
                "distribution": "0",
                "comment": f"{v['check']} {v['title']}",
                "value": f"{policy.get('id')} | {v['check']} | {v['severity']} | event {v['event']} | {v['tool']}",
            }
        )
    return {
        "Event": {
            "info": f"pramana policy drift for {policy.get('id')} ({len(attributes)} violations)",
            "distribution": "0",
            "threat_level_id": "2",
            "analysis": "2",
            "published": False,
            "Attribute": attributes,
            "Tag": [{"name": "pramana:policy-drift"}],
            "Object": [],
        }
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def cmd_verify(args):
    policy = load_policy(args.policy)
    files, events = load_evidence(args.evidence)
    violations = verify(policy, events)
    report = build_report(policy, files, events, violations)
    if args.report:
        with open(args.report, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2, sort_keys=True)
            fh.write("\n")
    if args.json:
        json.dump(report, sys.stdout, indent=2, sort_keys=True)
        sys.stdout.write("\n")
    else:
        for v in violations:
            print(f"[{v['severity'].upper():<12}] {v['check']}  {v['title']}")
            print(f"  agent {v['agent']}  event {v['event']}  tool {v['tool'] or '-'}")
            print(f"  {v['detail']}")
        print(f"\nverdict: {report['verdict']}  violations {len(violations)}  evidence {len(events)} events in {len(files)} file(s)")
        print(f"report sha256: {report['report_sha256']}")
    if args.fail_on:
        floor = SEV_RANK[args.fail_on]
        if any(SEV_RANK[v["severity"]] >= floor for v in violations):
            return 1
    return 0


def cmd_scenarios(args):
    result = run_scenarios(args.root)
    print(json.dumps(result, indent=2))
    return 0 if result["summary"]["caught"] == result["summary"]["planted"] and result["summary"]["clean"] == result["summary"]["normal"] else 1


def cmd_export(args):
    policy = load_policy(args.policy)
    with open(args.report, "r", encoding="utf-8") as fh:
        report = json.load(fh)
    if args.format == "misp":
        doc = to_misp(policy, report)
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, indent=2)
            fh.write("\n")
        print(json.dumps({"format": "misp", "attributes": len(doc["Event"]["Attribute"]), "out": args.out}))
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="pramana", description="Deterministic policy drift verifier for AI agents.")
    ap.add_argument("--version", action="version", version=f"pramana {VERSION}")
    sub = ap.add_subparsers(dest="command")

    v = sub.add_parser("verify", help="verify evidence against a declared policy")
    v.add_argument("policy")
    v.add_argument("evidence")
    v.add_argument("--json", action="store_true")
    v.add_argument("--report", default=None, help="write the report JSON here")
    v.add_argument("--fail-on", default=None, choices=SEVERITIES)
    v.set_defaults(func=cmd_verify)

    s = sub.add_parser("scenarios", help="run the labelled scenario corpus")
    s.add_argument("--root", default=os.path.join(HERE, "scenarios"))
    s.set_defaults(func=cmd_scenarios)

    e = sub.add_parser("export", help="export a report to MISP")
    e.add_argument("policy")
    e.add_argument("report")
    e.add_argument("--format", required=True, choices=["misp"])
    e.add_argument("--out", required=True)
    e.set_defaults(func=cmd_export)

    args = ap.parse_args(argv)
    if not getattr(args, "func", None):
        ap.print_help()
        return 2
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
