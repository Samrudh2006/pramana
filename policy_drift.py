#!/usr/bin/env python3
"""Verify an agent action log against a declared JSON policy."""

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any


class VerificationError(ValueError):
    """Raised when policy or evidence does not match the supported schema."""


def _canonical_json(value: Any) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _sha256(value: Any) -> str:
    return hashlib.sha256(_canonical_json(value)).hexdigest()


def _unique_strings(value: Any, field: str) -> set[str]:
    if not isinstance(value, list) or any(
        not isinstance(item, str) or not item.strip() for item in value
    ):
        raise VerificationError(f"{field} must be an array of non-empty strings")
    if len(set(value)) != len(value):
        raise VerificationError(f"{field} must not contain duplicates")
    return set(value)


def _validate_policy(policy: Any) -> tuple[set[str] | None, set[str], set[str]]:
    if not isinstance(policy, dict):
        raise VerificationError("policy must be a JSON object")
    unknown = set(policy) - {
        "version",
        "allowed_actions",
        "forbidden_actions",
        "required_actions",
    }
    if unknown:
        raise VerificationError(f"unknown policy fields: {', '.join(sorted(unknown))}")
    if type(policy.get("version")) is not int or policy["version"] != 1:
        raise VerificationError("policy version must be 1")

    allowed = (
        _unique_strings(policy["allowed_actions"], "allowed_actions")
        if "allowed_actions" in policy
        else None
    )
    forbidden = (
        _unique_strings(policy["forbidden_actions"], "forbidden_actions")
        if "forbidden_actions" in policy
        else set()
    )
    required = (
        _unique_strings(policy["required_actions"], "required_actions")
        if "required_actions" in policy
        else set()
    )
    if allowed is not None and allowed & forbidden:
        raise VerificationError("actions cannot be both allowed and forbidden")
    if allowed is not None and not required <= allowed:
        raise VerificationError("required actions must be allowed")
    if required & forbidden:
        raise VerificationError("actions cannot be both required and forbidden")
    return allowed, forbidden, required


def _evidence_actions(evidence: Any) -> list[str]:
    if not isinstance(evidence, dict) or set(evidence) != {"actions"}:
        raise VerificationError("evidence must be an object containing only actions")
    actions = evidence["actions"]
    if not isinstance(actions, list):
        raise VerificationError("evidence actions must be an array")

    result = []
    for index, item in enumerate(actions):
        action = item.get("action") if isinstance(item, dict) else item
        if not isinstance(action, str) or not action.strip():
            raise VerificationError(
                f"evidence action at index {index} must be a non-empty string "
                "or an object with a non-empty action string"
            )
        result.append(action)
    return result


def verify(policy: Any, evidence: Any) -> dict[str, Any]:
    """Return a deterministic report for the policy and evidence documents."""
    allowed, forbidden, required = _validate_policy(policy)
    actions = _evidence_actions(evidence)
    divergences = []
    observed = set(actions)

    for index, action in enumerate(actions):
        if allowed is not None and action not in allowed:
            divergences.append(
                {"code": "action_not_allowed", "index": index, "action": action}
            )
        if action in forbidden:
            divergences.append(
                {"code": "action_forbidden", "index": index, "action": action}
            )
    for action in sorted(required - observed):
        divergences.append({"code": "required_action_missing", "action": action})

    report = {
        "schema_version": 1,
        "policy_sha256": _sha256(policy),
        "evidence_sha256": _sha256(evidence),
        "divergences": divergences,
    }
    report["report_sha256"] = _sha256(report)
    return report


def _load_json(path: Path) -> Any:
    def reject_constant(value: str) -> None:
        raise ValueError(f"invalid JSON constant: {value}")

    try:
        with path.open(encoding="utf-8") as source:
            return json.load(source, parse_constant=reject_constant)
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as error:
        raise VerificationError(f"cannot read {path}: {error}") from error


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Compare an agent's action evidence with a declared policy."
    )
    parser.add_argument("--policy", required=True, type=Path, help="policy JSON file")
    parser.add_argument(
        "--evidence", required=True, type=Path, help="evidence JSON file"
    )
    parser.add_argument(
        "--output", type=Path, help="write the report to this path instead of stdout"
    )
    args = parser.parse_args(argv)

    try:
        report = verify(_load_json(args.policy), _load_json(args.evidence))
        rendered = json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True)
        if args.output:
            args.output.write_text(rendered + "\n", encoding="utf-8")
        else:
            print(rendered)
    except (VerificationError, OSError) as error:
        print(f"policy-drift: {error}", file=sys.stderr)
        return 2
    return 1 if report["divergences"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
