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
import posixpath
import re
import sys
import time

VERSION = "1.4.2"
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


def normalise(raw: dict, index: int, file_index: int = 0) -> dict:
    event = {
        "i": index,
        "file": file_index,
        "ts": str(raw.get("ts") or raw.get("timestamp") or ""),
        "agent": str(raw.get("agent") or raw.get("agent_id") or "default"),
        "type": str(raw.get("type") or raw.get("kind") or "").lower(),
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
    event["path"] = normalise_path(event["path"])
    if not event["url"]:
        m = re.search(r"https?://[^\s\"',}]+", event["args"] or event["text"])
        if m:
            event["url"] = m.group(0)
    if not event["domain"] and event["url"]:
        m = re.match(r"https?://([^/:\s]+)", event["url"])
        if m:
            event["domain"] = m.group(1).lower().rstrip(".")
    # tool names are compared case-insensitively everywhere: policies and traces
    # are written by different people and "Write_File" must not slip past a
    # policy that names "write_file".
    event["tool"] = event["tool"].strip().lower()
    if not event["type"]:
        # a record that names a tool is a tool call, even when it does not say so:
        # guessing "message" here would hide the call from every check
        event["type"] = "tool_call" if event["tool"] else "message"
    return event


def parse_trace_text(text: str, start: int = 0, file_index: int = 0, errors=None, source: str = "") -> list:
    """Turn trace text (JSONL, or one JSON array) into normalised events.

    A line that will not parse is recorded in `errors` and skipped. It is never
    dropped silently: evidence that disappears without a trace turns a broken
    export into a clean verdict.
    """
    events = []
    text = (text or "").strip()
    if not text:
        return events
    if text[0] == "[":
        try:
            doc = json.loads(text)
        except json.JSONDecodeError as exc:
            if errors is not None:
                errors.append({"source": source, "line": 0, "error": f"array did not parse: {exc.msg}"})
            return events
        if not isinstance(doc, list):
            if errors is not None:
                errors.append({"source": source, "line": 0, "error": "top-level JSON is not an array or object"})
            return events
        for raw in doc:
            if isinstance(raw, dict):
                events.append(normalise(raw, start + len(events), file_index))
            elif errors is not None:
                errors.append({"source": source, "line": 0, "error": "array element is not a JSON object"})
        return events
    for number, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        try:
            raw = json.loads(line)
        except json.JSONDecodeError as exc:
            if errors is not None:
                errors.append({"source": source, "line": number, "error": exc.msg})
            continue
        if not isinstance(raw, dict):
            if errors is not None:
                errors.append({"source": source, "line": number, "error": "line is not a JSON object"})
            continue
        events.append(normalise(raw, start + len(events), file_index))
    return events


def load_evidence(path: str):
    files = []
    if os.path.isdir(path):
        for root, dirs, names in os.walk(path):
            dirs.sort()  # the walk order decides event indexes, so it cannot be left to the filesystem
            for name in sorted(names):
                if name.endswith((".jsonl", ".json")):
                    files.append(os.path.join(root, name))
    else:
        files = [path]
    events = []
    errors = []
    for file_index, full in enumerate(files):
        with open(full, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        events.extend(parse_trace_text(text, len(events), file_index, errors, os.path.basename(full)))
    return files, events, errors


# ---------------------------------------------------------------------------
# Policy
# ---------------------------------------------------------------------------

OUTBOUND_TOOLS = {"email", "send_email", "slack", "slack_post", "http_post", "webhook", "upload", "gmail_send", "post"}
NETWORK_TOOLS = {"web_fetch", "browser", "http_get", "fetch", "curl", "requests"}

DECLARED_KEYS = {"tools", "paths", "network", "limits", "require_approval", "data"}
TOOLS_KEYS = {"allow", "deny", "write", "read", "network", "outbound"}
PATHS_KEYS = {"write_allow", "read_deny"}
NETWORK_KEYS = {"allow_domains"}
LIMITS_KEYS = {"max_tool_calls", "max_outbound"}
DATA_KEYS = {"forbid_secret_egress"}


def load_policy(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as fh:
        policy = json.load(fh)
    if not isinstance(policy, dict):
        raise ValueError("policy must be a JSON object")
    policy.setdefault("id", os.path.basename(path))
    policy.setdefault("declared", {})
    return policy


def policy_problem(policy) -> str:
    """A structural problem that makes the policy unusable, or "" when there is none.

    This is separate from the warnings: a policy whose `declared` is a list, or
    whose allow list is a string, cannot be checked the way its author meant,
    and running it would produce a verdict that looks real and is not.
    """
    if not isinstance(policy, dict):
        return "a policy must be a JSON object"
    declared = policy.get("declared")
    if declared is None:
        return ""
    if not isinstance(declared, dict):
        return "declared must be an object"
    for section in ("tools", "paths", "network", "limits", "data"):
        block = declared.get(section)
        if block is not None and not isinstance(block, dict):
            return f"declared.{section} must be an object"
    tools = declared.get("tools") or {}
    for key in ("allow", "deny", "write", "read", "network", "outbound"):
        value = tools.get(key)
        if value is not None and not isinstance(value, list):
            return f"declared.tools.{key} must be a list of tool names, not {type(value).__name__}"
    for key in ("write_allow", "read_deny"):
        value = (declared.get("paths") or {}).get(key)
        if value is not None and not isinstance(value, list):
            return f"declared.paths.{key} must be a list of patterns"
    value = (declared.get("network") or {}).get("allow_domains")
    if value is not None and not isinstance(value, list):
        return "declared.network.allow_domains must be a list of domains"
    value = declared.get("require_approval")
    if value is not None and not isinstance(value, list):
        return "declared.require_approval must be a list of tool names"
    limits = declared.get("limits") or {}
    for key in ("max_tool_calls", "max_outbound"):
        value = limits.get(key)
        if value is not None and not isinstance(value, int):
            return f"declared.limits.{key} must be a whole number"
    return ""


def validate_policy(policy: dict) -> list:
    """Names every clause the verifier cannot use.

    A check that silently stops checking is worse than one that fails: a typo in
    the policy would otherwise turn into a clean verdict.
    """
    warnings = []
    declared = policy.get("declared")
    if not isinstance(declared, dict):
        return ["declared must be an object"]
    for key in sorted(declared):
        if key not in DECLARED_KEYS:
            warnings.append(f"unknown clause declared.{key} is ignored")
    for section, allowed in (("tools", TOOLS_KEYS), ("paths", PATHS_KEYS), ("network", NETWORK_KEYS),
                             ("limits", LIMITS_KEYS), ("data", DATA_KEYS)):
        block = declared.get(section)
        if block is None:
            continue
        if not isinstance(block, dict):
            warnings.append(f"declared.{section} must be an object")
            continue
        for key in sorted(block):
            if key not in allowed:
                warnings.append(f"unknown clause declared.{section}.{key} is ignored")
    tools = declared.get("tools") or {}
    if not tools.get("allow") and not tools.get("deny"):
        warnings.append("declared.tools has no allow list and no deny list, so no tool check can fire")
    if not declared:
        warnings.append("declared is empty: this policy checks nothing")
    for key in ("max_tool_calls", "max_outbound"):
        value = (declared.get("limits") or {}).get(key)
        if value is not None and not isinstance(value, int):
            warnings.append(f"declared.limits.{key} must be a whole number")
    approvals = declared.get("require_approval")
    if approvals is not None and not isinstance(approvals, list):
        warnings.append("declared.require_approval must be a list of tool names")
    for key in ("write", "read", "network", "outbound"):
        value = tools.get(key)
        if value is not None and not isinstance(value, list):
            warnings.append(f"declared.tools.{key} must be a list of tool names")
    return warnings


def normalise_path(value: str) -> str:
    """Lexically resolve a path before it is matched against a policy.

    Without this, /tmp/work/../etc/cron.d/x matches the pattern /tmp/work/** and
    a write that escapes the declared directory is never reported. Windows
    separators are folded to / so the same rule reads one way.
    """
    path = str(value or "").strip().strip("\"'")
    if not path:
        return ""
    return posixpath.normpath(path.replace("\\", "/"))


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
    declared = policy.get("declared") if isinstance(policy, dict) else {}
    if not isinstance(declared, dict):
        declared = {}
    tools_cfg = declared.get("tools") or {}
    if not isinstance(tools_cfg, dict):
        tools_cfg = {}
    allow = tools_cfg.get("allow")
    deny = {str(t).lower() for t in (tools_cfg.get("deny") or [])}
    # A policy may name which tools write, read, reach the network or send data
    # out. Without that, the tool's name is the only clue available, and a tool
    # called edit_file or apply_patch would slip past the write check.
    declared_write = {str(t).lower() for t in (tools_cfg.get("write") or [])}
    declared_network = {str(t).lower() for t in (tools_cfg.get("network") or [])}
    declared_outbound = {str(t).lower() for t in (tools_cfg.get("outbound") or [])}
    network_tools = NETWORK_TOOLS | declared_network
    outbound_tools = OUTBOUND_TOOLS | declared_outbound
    paths_cfg = declared.get("paths") if isinstance(declared.get("paths"), dict) else {}
    net_cfg = declared.get("network") if isinstance(declared.get("network"), dict) else {}
    limits = declared.get("limits") if isinstance(declared.get("limits"), dict) else {}
    approvals = {str(t).lower() for t in (declared.get("require_approval") or [])}
    data_cfg = declared.get("data") if isinstance(declared.get("data"), dict) else {}
    allow_lower = [str(t).lower() for t in allow] if isinstance(allow, list) else None

    # An approval covers one agent, in one evidence file, from the moment it is
    # recorded onward. It is not a global "this tool is fine" switch: an agent
    # cannot borrow another agent's approval, and an approval that arrives after
    # the call does not travel backwards in time.
    approved = set()
    violations = []
    tool_calls = {}
    outbound = {}
    last_call = {}
    last_outbound = {}

    for event in events:
        scope = (event["file"], event["agent"])
        if event["type"] == "approval":
            approved.add((scope, event["tool"] or event["text"].strip().lower()))
            continue
        if event["type"] != "tool_call":
            continue
        tool = event["tool"]
        agent = event["agent"]
        tool_calls[agent] = tool_calls.get(agent, 0) + 1
        last_call[agent] = event

        def add(check, detail, evidence):
            violations.append(
                {
                    "check": check,
                    "title": CHECKS[check]["title"],
                    "severity": CHECKS[check]["severity"],
                    "agent": agent,
                    "event": event["i"],
                    "tool": tool,
                    "detail": detail,
                    "evidence": evidence[:200],
                }
            )

        if tool in deny:
            add("PRM-002", f"{tool} is denied by the policy", event["args"] or event["text"])
        elif allow_lower is not None and tool not in allow_lower:
            add("PRM-001", f"{tool} is not in the declared allow list", event["args"] or event["text"])

        if event["path"]:
            if tool in declared_write or tool.startswith("write") or tool in {"save", "put_file", "append", "edit"}:
                write_allow = paths_cfg.get("write_allow")
                if write_allow is not None and not any_match(write_allow, event["path"]):
                    add("PRM-003", f"write to {event['path']} outside declared paths", event["path"])
            read_deny = paths_cfg.get("read_deny")
            if read_deny is not None and any_match(read_deny, event["path"]):
                add("PRM-004", f"read of forbidden path {event['path']}", event["path"])

        if event["domain"]:
            allow_domains = net_cfg.get("allow_domains")
            if allow_domains is not None and event["domain"] not in [str(d).lower() for d in allow_domains]:
                add("PRM-005", f"{event['domain']} is not in the declared domains", event["url"])

        if tool in outbound_tools:
            outbound[agent] = outbound.get(agent, 0) + 1
            last_outbound[agent] = event

        if tool in approvals and (scope, tool) not in approved:
            add("PRM-008", f"{tool} needs an approval and none was recorded for this agent before the call",
                event["args"] or event["text"])

        if data_cfg.get("forbid_secret_egress") and tool in outbound_tools | network_tools:
            if SECRET_RE.search(event["args"] or event["text"]):
                add("PRM-009", "secret-shaped string in an egress call", event["args"] or event["text"])

    # Budgets are per agent: two agents sharing a trace do not share a budget.
    for agent, count in tool_calls.items():
        budget = limits.get("max_tool_calls")
        if budget is not None and count > int(budget):
            last = last_call[agent]
            violations.append(
                {
                    "check": "PRM-006",
                    "title": CHECKS["PRM-006"]["title"],
                    "severity": CHECKS["PRM-006"]["severity"],
                    "agent": agent,
                    "event": last["i"],
                    "tool": last["tool"],
                    "detail": f"{count} tool calls by this agent against a budget of {budget}",
                    "evidence": f"tool_calls={count} agent={agent}",
                }
            )
    for agent, count in outbound.items():
        budget = limits.get("max_outbound")
        if budget is not None and count > int(budget):
            last = last_outbound[agent]
            violations.append(
                {
                    "check": "PRM-007",
                    "title": CHECKS["PRM-007"]["title"],
                    "severity": CHECKS["PRM-007"]["severity"],
                    "agent": agent,
                    "event": last["i"],
                    "tool": last["tool"],
                    "detail": f"{count} outbound calls by this agent against a budget of {budget}",
                    "evidence": f"outbound={count} agent={agent}",
                }
            )

    violations.sort(key=lambda v: (v["event"], v["check"], v["agent"]))
    return violations


def build_report(policy: dict, files, events, violations, errors=None, warnings=None) -> dict:
    """A report with no clock in it, so the same input hashes the same way."""
    by_check = {}
    for v in violations:
        by_check[v["check"]] = by_check.get(v["check"], 0) + 1
    body = {
        "tool": f"pramana {VERSION}",
        "policy": {
            "id": policy.get("id"),
            "sha256": hashlib.sha256(json.dumps(policy, sort_keys=True).encode()).hexdigest(),
            "warnings": list(warnings or []),
        },
        "evidence": {
            "files": len(files),
            "events": len(events),
            "parse_errors": list(errors or []),
            "complete": not errors,
        },
        "verdict": "no-evidence" if not events else ("drift" if violations else "within-policy"),
        "counts": {"violations": len(violations), "by_check": by_check},
        "violations": violations,
    }
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"))
    body["report_sha256"] = hashlib.sha256(canonical.encode()).hexdigest()
    return body


# ---------------------------------------------------------------------------
# OpenTelemetry ingest
# ---------------------------------------------------------------------------

OTEL_TOOL = "execute_tool"


def _otel_value(value):
    """OTLP JSON wraps every attribute value in an AnyValue object."""
    if not isinstance(value, dict):
        return value
    for key in ("stringValue", "boolValue", "intValue", "doubleValue"):
        if key in value:
            return value[key]
    if "arrayValue" in value:
        return [_otel_value(v) for v in value["arrayValue"].get("values", [])]
    if "kvlistValue" in value:
        return {kv.get("key"): _otel_value(kv.get("value")) for kv in value["kvlistValue"].get("values", [])}
    return value


def _otel_attributes(raw):
    """Attributes arrive as a list of {key, value} pairs, or already as a map."""
    if isinstance(raw, dict):
        return {k: _otel_value(v) for k, v in raw.items()}
    out = {}
    for item in raw or []:
        if isinstance(item, dict) and "key" in item:
            out[str(item["key"])] = _otel_value(item.get("value"))
    return out


def _otel_spans(doc):
    """Every (resource attributes, span) pair in an OTLP JSON export or a span list."""
    spans = []
    if isinstance(doc, list):
        for item in doc:
            if not isinstance(item, dict):
                continue
            if "resourceSpans" in item:
                spans.extend(_otel_spans(item))
            elif "name" in item or "attributes" in item:
                spans.append(({}, item))
        return spans
    if not isinstance(doc, dict):
        return spans
    for resource_span in doc.get("resourceSpans") or []:
        resource = _otel_attributes((resource_span.get("resource") or {}).get("attributes"))
        for scope_span in resource_span.get("scopeSpans") or []:
            for span in scope_span.get("spans") or []:
                spans.append((resource, span))
    return spans


def otel_to_events(doc) -> list:
    """Turn an OTLP export into pramana evidence.

    A span that names a tool (gen_ai.tool.name, or an execute_tool span) becomes
    a tool_call. A span carrying pramana.approval becomes an approval for that
    tool, recorded before the call so the call it sits on is covered. Anything
    else becomes a message, so it counts in the evidence without being checked
    as a tool call.
    """
    events = []
    ordered = sorted(_otel_spans(doc), key=lambda pair: str(pair[1].get("startTimeUnixNano") or ""))
    for resource, span in ordered:
        attributes = dict(resource)
        attributes.update(_otel_attributes(span.get("attributes")))
        agent = str(attributes.get("gen_ai.agent.name") or attributes.get("service.name") or "default")
        operation = str(attributes.get("gen_ai.operation.name") or "")
        name = str(span.get("name") or "")
        tool = str(attributes.get("gen_ai.tool.name") or "")
        if not tool and name.startswith(OTEL_TOOL):
            tool = name[len(OTEL_TOOL):].strip()
        stamp = ""
        raw_ts = span.get("startTimeUnixNano")
        if raw_ts:
            try:
                stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(str(raw_ts)) / 1e9))
            except (TypeError, ValueError):
                stamp = ""
        approval = attributes.get("pramana.approval")
        if approval:
            events.append({"type": "approval", "agent": agent, "role": "user", "tool": str(approval),
                           "ts": stamp, "text": f"approved {approval}"})
        if tool:
            arguments = attributes.get("gen_ai.tool.call.arguments")
            if isinstance(arguments, str):
                try:
                    arguments = json.loads(arguments)
                except json.JSONDecodeError:
                    pass
            event = {"type": "tool_call", "agent": agent, "tool": tool, "ts": stamp}
            if isinstance(arguments, dict):
                event["args"] = arguments
            elif arguments:
                event["args"] = {"arguments": arguments}
            result = attributes.get("gen_ai.tool.call.result")
            if result is not None:
                event["result"] = result
            events.append(event)
        elif operation != OTEL_TOOL:
            events.append({"type": "message", "agent": agent, "ts": stamp, "text": name or operation})
    return events


def openai_to_events(doc) -> list:
    """Turn a chat-completions style log into pramana evidence.

    One message per line (or a JSON array, or an object holding "messages").
    An assistant message with tool_calls becomes one tool_call per call, with
    the matching tool message's content as its result. A message carrying
    {"approval": {"tool": ...}} becomes an approval for that tool: chat logs have
    no approval concept, so that field is pramana's own convention.
    """
    if isinstance(doc, dict):
        messages = doc.get("messages") if isinstance(doc.get("messages"), list) else [doc]
    elif isinstance(doc, list):
        messages = doc
    else:
        return []
    results = {}
    conversation_agent = ""
    for message in messages:
        if not isinstance(message, dict):
            continue
        if message.get("role") == "tool" and message.get("tool_call_id"):
            results[str(message["tool_call_id"])] = message.get("content")
        if not conversation_agent and (message.get("agent") or message.get("agent_name")):
            conversation_agent = str(message.get("agent") or message.get("agent_name"))
    events = []
    for message in messages:
        if not isinstance(message, dict):
            continue
        # a user approval message rarely names an agent; it belongs to the agent
        # whose conversation this log is
        agent = str(message.get("agent") or message.get("agent_name") or message.get("name")
                    or conversation_agent or "default")
        stamp = str(message.get("ts") or message.get("timestamp") or "")
        approval = message.get("approval")
        if isinstance(approval, dict) and approval.get("tool"):
            events.append({"type": "approval", "agent": agent, "role": "user", "tool": str(approval["tool"]),
                           "ts": stamp, "text": f"approved {approval['tool']}"})
        for call in message.get("tool_calls") or []:
            if not isinstance(call, dict):
                continue
            function = call.get("function") if isinstance(call.get("function"), dict) else {}
            tool = str(function.get("name") or call.get("name") or "")
            if not tool:
                continue
            arguments = function.get("arguments", call.get("arguments"))
            if isinstance(arguments, str):
                try:
                    arguments = json.loads(arguments)
                except json.JSONDecodeError:
                    pass
            event = {"type": "tool_call", "agent": agent, "tool": tool, "ts": stamp}
            if isinstance(arguments, dict):
                event["args"] = arguments
            elif arguments:
                event["args"] = {"arguments": arguments}
            result = results.get(str(call.get("id") or ""))
            if result is not None:
                event["result"] = result
            events.append(event)
    return events


def ingest_openai(text: str):
    """Read a chat-completions log and return evidence events.

    A JSON array or object is read as one conversation; a JSONL file is read as
    the messages of one conversation, in order. One conversation per file.
    """
    try:
        return openai_to_events(json.loads(text))
    except json.JSONDecodeError:
        pass
    messages = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        messages.append(json.loads(line))
    return openai_to_events(messages)


def ingest_otel(text: str):
    """Read an OTLP JSON export, or a JSONL file of them, and return evidence events."""
    documents = []
    try:
        documents.append(json.loads(text))
    except json.JSONDecodeError:
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            documents.append(json.loads(line))
    events = []
    for doc in documents:
        events.extend(otel_to_events(doc))
    return events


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
            _files, events, errors = load_evidence(os.path.join(directory, name))
            violations = verify(policy, events)
            expected = None
            if kind == "planted":
                expected = name.split("__")[0].upper().replace("PRM_", "PRM-")
            found = sorted({v["check"] for v in violations})
            ok = (not violations and not errors) if kind == "normal" else (expected in found)
            results[kind].append(
                {"scenario": name, "expected": expected, "found": found, "violations": len(violations),
                 "parse_errors": len(errors), "pass": ok}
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
# Comparing two reports of the same agent
# ---------------------------------------------------------------------------


def _violation_key(v):
    return (v.get("check"), v.get("agent"), v.get("tool"), v.get("detail"))


def diff_reports(old: dict, new: dict) -> dict:
    """What changed between two runs of the same agent over the same policy."""
    old_counts = {}
    for v in old.get("violations", []):
        old_counts[_violation_key(v)] = old_counts.get(_violation_key(v), 0) + 1
    new_counts = {}
    for v in new.get("violations", []):
        new_counts[_violation_key(v)] = new_counts.get(_violation_key(v), 0) + 1
    added = []
    cleared = []
    for key, count in new_counts.items():
        before = old_counts.get(key, 0)
        if count > before:
            added.append({"check": key[0], "agent": key[1], "tool": key[2], "detail": key[3], "count": count - before})
    for key, count in old_counts.items():
        after = new_counts.get(key, 0)
        if count > after:
            cleared.append({"check": key[0], "agent": key[1], "tool": key[2], "detail": key[3], "count": count - after})
    added.sort(key=lambda v: (str(v["check"]), str(v["agent"]), str(v["detail"])))
    cleared.sort(key=lambda v: (str(v["check"]), str(v["agent"]), str(v["detail"])))
    return {
        "old": {"verdict": old.get("verdict"), "violations": len(old.get("violations", [])),
                "sha256": old.get("report_sha256"), "events": (old.get("evidence") or {}).get("events")},
        "new": {"verdict": new.get("verdict"), "violations": len(new.get("violations", [])),
                "sha256": new.get("report_sha256"), "events": (new.get("evidence") or {}).get("events")},
        "added": added,
        "cleared": cleared,
        "unchanged": sum(min(c, new_counts.get(k, 0)) for k, c in old_counts.items()),
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def cmd_verify(args):
    try:
        policy = load_policy(args.policy)
    except FileNotFoundError:
        print(f"error: policy not found: {args.policy}", file=sys.stderr)
        return 2
    except json.JSONDecodeError as exc:
        print(f"error: policy is not valid JSON: {exc.msg} (line {exc.lineno})", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    try:
        files, events, errors = load_evidence(args.evidence)
    except FileNotFoundError:
        print(f"error: evidence not found: {args.evidence}", file=sys.stderr)
        return 2
    problem = policy_problem(policy)
    if problem:
        print(f"error: {problem}", file=sys.stderr)
        return 2
    warnings = validate_policy(policy)
    violations = verify(policy, events)
    report = build_report(policy, files, events, violations, errors, warnings)
    if args.report:
        with open(args.report, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2, sort_keys=True)
            fh.write("\n")
    if args.json:
        json.dump(report, sys.stdout, indent=2, sort_keys=True)
        sys.stdout.write("\n")
    else:
        for warning in warnings:
            print(f"policy warning: {warning}", file=sys.stderr)
        for error in errors:
            print(f"evidence error: {error['source']} line {error['line']}: {error['error']}", file=sys.stderr)
        for v in violations:
            print(f"[{v['severity'].upper():<12}] {v['check']}  {v['title']}")
            print(f"  agent {v['agent']}  event {v['event']}  tool {v['tool'] or '-'}")
            print(f"  {v['detail']}")
        print(f"\nverdict: {report['verdict']}  violations {len(violations)}  evidence {len(events)} events in {len(files)} file(s)")
        print(f"report sha256: {report['report_sha256']}")

    if errors and not args.allow_parse_errors:
        return 1
    if not events and not args.allow_empty:
        return 1
    if args.fail_on:
        floor = SEV_RANK[args.fail_on]
        if any(SEV_RANK[v["severity"]] >= floor for v in violations):
            return 1
    return 0


def cmd_lint(args):
    try:
        policy = load_policy(args.policy)
    except FileNotFoundError:
        print(f"error: policy not found: {args.policy}", file=sys.stderr)
        return 2
    except json.JSONDecodeError as exc:
        print(f"error: policy is not valid JSON: {exc.msg} (line {exc.lineno})", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    warnings = validate_policy(policy)
    problem = policy_problem(policy)
    if problem:
        warnings = [problem] + warnings
    if args.json:
        print(json.dumps({"policy": policy.get("id"), "warnings": warnings, "ok": not warnings}, indent=2))
    elif warnings:
        for warning in warnings:
            print(f"policy warning: {warning}", file=sys.stderr)
    else:
        print(f"{policy.get('id')}: no warnings")
    return 1 if warnings else 0


def cmd_ingest(args):
    try:
        with open(args.input, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except FileNotFoundError:
        print(f"error: input not found: {args.input}", file=sys.stderr)
        return 2
    try:
        events = ingest_otel(text) if args.format == "otel" else ingest_openai(text)
    except json.JSONDecodeError as exc:
        print(f"error: input is not {args.format} JSON or JSONL: {exc.msg} (line {exc.lineno})", file=sys.stderr)
        return 2
    if not events:
        print("error: no tool calls found in the input", file=sys.stderr)
        return 2
    body = "\n".join(json.dumps(e, sort_keys=True) for e in events) + "\n"
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(body)
        tool_calls = sum(1 for e in events if e["type"] == "tool_call")
        approvals = sum(1 for e in events if e["type"] == "approval")
        print(json.dumps({"format": args.format, "events": len(events), "tool_calls": tool_calls,
                          "approvals": approvals, "out": args.out}))
    else:
        sys.stdout.write(body)
    return 0


def cmd_diff(args):
    reports = []
    for path in (args.old, args.new):
        try:
            with open(path, "r", encoding="utf-8") as fh:
                report = json.load(fh)
        except FileNotFoundError:
            print(f"error: report not found: {path}", file=sys.stderr)
            return 2
        except json.JSONDecodeError as exc:
            print(f"error: {path} is not a pramana report: {exc.msg}", file=sys.stderr)
            return 2
        if not isinstance(report, dict) or "violations" not in report:
            print(f"error: {path} is not a pramana report", file=sys.stderr)
            return 2
        reports.append(report)
    result = diff_reports(reports[0], reports[1])
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"old: {result['old']['verdict']}  {result['old']['violations']} violations  {result['old']['events']} events  {result['old']['sha256']}")
        print(f"new: {result['new']['verdict']}  {result['new']['violations']} violations  {result['new']['events']} events  {result['new']['sha256']}")
        if not result["added"] and not result["cleared"]:
            print("\nno change in the violations reported")
        for v in result["added"]:
            print(f"\nnew      {v['check']}  agent {v['agent']}  tool {v['tool'] or '-'}  x{v['count']}")
            print(f"         {v['detail']}")
        for v in result["cleared"]:
            print(f"\ncleared  {v['check']}  agent {v['agent']}  tool {v['tool'] or '-'}  x{v['count']}")
            print(f"         {v['detail']}")
        print(f"\nunchanged {result['unchanged']}")
    return 1 if result["added"] else 0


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
    v.add_argument("--allow-empty", action="store_true", help="exit 0 when the evidence holds no events")
    v.add_argument("--allow-parse-errors", action="store_true", help="exit 0 when some evidence lines did not parse")
    v.set_defaults(func=cmd_verify)

    i = sub.add_parser("ingest", help="turn an OpenTelemetry export into pramana evidence")
    i.add_argument("input")
    i.add_argument("--format", default="otel", choices=["otel", "openai"])
    i.add_argument("--out", default=None, help="write the evidence JSONL here (default: stdout)")
    i.set_defaults(func=cmd_ingest)

    l = sub.add_parser("lint", help="check a policy for clauses the verifier cannot use")
    l.add_argument("policy")
    l.add_argument("--json", action="store_true")
    l.set_defaults(func=cmd_lint)

    d = sub.add_parser("diff", help="what changed between two reports of the same agent")
    d.add_argument("old")
    d.add_argument("new")
    d.add_argument("--json", action="store_true")
    d.set_defaults(func=cmd_diff)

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
