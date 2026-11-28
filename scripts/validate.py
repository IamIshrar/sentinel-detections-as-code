"""Quality gate for detection content. Runs on every pull request.

Checks, per rule:
  * matches the JSON schema (required metadata, ATT&CK format, severity, durations)
  * rule id is unique across the repository
  * queryPeriod >= queryFrequency, and both are within Sentinel's limits (5m-14d)
  * every entity-mapped column appears in the query
  * the query avoids expensive or unsafe patterns
  * a KQL test file exists with at least one positive and one negative case
Exit code is non-zero when any rule fails, so CI blocks the merge.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

from jsonschema import Draft202012Validator

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import (SCHEMA_PATH, detection_files, duration_minutes, load_yaml,  # noqa: E402
                    referenced_columns, test_file_for)

MIN_MINUTES, MAX_MINUTES = 5, 14 * 1440

BANNED_PATTERNS = {
    r"^\s*search\s+\*": "unscoped 'search *' scans every table",
    r"\bunion\s+\*": "'union *' scans every table",
    r"\bcontains\b(?!_cs)": "use 'has' (indexed term match) instead of 'contains' where possible",
}


def validate_rule(path: Path, rule: dict, validator: Draft202012Validator) -> list[str]:
    errors = [f"schema: {'/'.join(map(str, e.path)) or '<root>'}: {e.message}"
              for e in validator.iter_errors(rule)]
    if errors:
        return errors

    freq, period = duration_minutes(rule["queryFrequency"]), duration_minutes(rule["queryPeriod"])
    for label, value in (("queryFrequency", freq), ("queryPeriod", period)):
        if not MIN_MINUTES <= value <= MAX_MINUTES:
            errors.append(f"{label} must be between 5m and 14d")
    if period < freq:
        errors.append("queryPeriod must be >= queryFrequency, otherwise events are missed between runs")

    query = rule["query"]
    for column in referenced_columns(rule):
        if not re.search(rf"\b{re.escape(column)}\b", query):
            errors.append(f"entity mapping column '{column}' is not produced by the query")
    for pattern, reason in BANNED_PATTERNS.items():
        if re.search(pattern, query, flags=re.IGNORECASE | re.MULTILINE):
            errors.append(f"query style: {reason}")

    tests_path = test_file_for(path)
    if not tests_path.exists():
        errors.append(f"missing KQL test file {tests_path.name}")
    else:
        cases = load_yaml(tests_path).get("cases", [])
        kinds = {case.get("expect") for case in cases}
        if not {"positive", "negative"} <= kinds:
            errors.append("tests need at least one positive and one negative case")
        for case in cases:
            if "expect_rows" not in case or not case.get("tables"):
                errors.append(f"test case '{case.get('name')}' needs expect_rows and tables")
    return errors


def main(paths: list[Path] | None = None) -> int:
    validator = Draft202012Validator(json.loads(SCHEMA_PATH.read_text(encoding="utf-8")))
    paths = paths or detection_files()
    seen_ids: dict[str, Path] = {}
    failed = 0
    for path in paths:
        rule = load_yaml(path)
        errors = validate_rule(path, rule, validator)
        rule_id = rule.get("id")
        if rule_id in seen_ids:
            errors.append(f"duplicate id, also used by {seen_ids[rule_id].name}")
        seen_ids[rule_id] = path
        status = "FAIL" if errors else "PASS"
        print(f"[{status}] {path.relative_to(path.parents[2])}")
        for error in errors:
            print(f"        - {error}")
        failed += bool(errors)
    print(f"\n{len(paths) - failed}/{len(paths)} detections passed validation")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main([Path(p) for p in sys.argv[1:]] or None))
