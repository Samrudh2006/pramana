# pramana

`policy_drift.py` checks an agent's recorded actions against a declared policy
and emits a deterministic JSON report. It uses only the Python standard
library.

## Input format

Policy files are JSON objects with `"version": 1`. `allowed_actions` is an
optional allowlist; if present, every recorded action must be in it.
`forbidden_actions` marks actions that must never appear, and
`required_actions` lists actions that must appear at least once. All three are
arrays of unique, non-empty action names. Unknown policy fields, conflicting
allowed/forbidden or required/forbidden actions, and required actions outside
the allowlist are rejected.

Evidence files are JSON objects of the form:

```json
{
  "actions": [
    "read_file",
    {"action": "write_file", "target": "result.txt"}
  ]
}
```

An action can be a string or an object with a non-empty `action` string.
Evidence order is retained in findings; other evidence object fields are
preserved in its content hash but do not affect policy matching.

## Run

```sh
python3 policy_drift.py --policy policy.json --evidence evidence.json
```

Use `--output report.json` to write the report to a file. Exit status is `0`
when there is no drift, `1` when the report contains divergences, and `2` for
invalid inputs or I/O errors.

The report includes canonical SHA-256 hashes of the parsed policy and evidence,
all findings, and a `report_sha256` computed from the report without that hash
field. Canonical serialization sorts object keys and removes insignificant
whitespace, so equivalent JSON formatting produces the same hashes. No
timestamp or other run-specific data is included.
