"""Shared helpers for loading detections and their tests."""
from __future__ import annotations

import re
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
DETECTIONS_DIR = REPO_ROOT / "detections"
KQL_TESTS_DIR = REPO_ROOT / "tests" / "kql"
SCHEMA_PATH = REPO_ROOT / "schemas" / "detection.schema.json"

_DURATION = re.compile(r"^(\d+)([mhd])$")


def load_yaml(path: Path) -> dict:
    with path.open(encoding="utf-8") as handle:
        return yaml.safe_load(handle)


def detection_files(root: Path = DETECTIONS_DIR) -> list[Path]:
    return sorted(root.rglob("*.yaml"))


def test_file_for(detection_path: Path, tests_dir: Path = KQL_TESTS_DIR) -> Path:
    return tests_dir / f"{detection_path.stem}.tests.yaml"


def duration_minutes(value: str) -> int:
    """'5m' -> 5, '1h' -> 60, '14d' -> 20160."""
    match = _DURATION.match(value)
    if not match:
        raise ValueError(f"Invalid duration: {value!r}")
    amount, unit = int(match.group(1)), match.group(2)
    return amount * {"m": 1, "h": 60, "d": 1440}[unit]


def to_iso8601(value: str) -> str:
    """'5m' -> 'PT5M', '1h' -> 'PT1H', '14d' -> 'P14D' (format the Sentinel API expects)."""
    match = _DURATION.match(value)
    if not match:
        raise ValueError(f"Invalid duration: {value!r}")
    amount, unit = match.group(1), match.group(2)
    return f"P{amount}D" if unit == "d" else f"PT{amount}{unit.upper()}"


def referenced_columns(rule: dict) -> set[str]:
    return {fm["columnName"] for em in rule.get("entityMappings", []) for fm in em["fieldMappings"]}
