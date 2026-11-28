"""Unit tests for the detection pipeline itself (validator, converters, coverage)."""
from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
import build_arm  # noqa: E402
import validate  # noqa: E402
from common import SCHEMA_PATH, detection_files, duration_minutes, load_yaml, to_iso8601  # noqa: E402
from run_kql_tests import build_test_query  # noqa: E402

VALIDATOR = Draft202012Validator(json.loads(SCHEMA_PATH.read_text(encoding="utf-8")))
RULE_PATHS = detection_files()


@pytest.mark.parametrize("path", RULE_PATHS, ids=lambda p: p.stem)
def test_every_repository_rule_passes_validation(path):
    assert validate.validate_rule(path, load_yaml(path), VALIDATOR) == []


def test_repository_has_rules_in_several_domains():
    assert len({p.parent.name for p in RULE_PATHS}) >= 4


@pytest.fixture
def good_rule():
    path = RULE_PATHS[0]
    return path, copy.deepcopy(load_yaml(path))


def test_missing_attack_mapping_is_rejected(good_rule):
    path, rule = good_rule
    rule["relevantTechniques"] = ["Brute force"]
    assert any("relevantTechniques" in e for e in validate.validate_rule(path, rule, VALIDATOR))


def test_query_period_shorter_than_frequency_is_rejected(good_rule):
    path, rule = good_rule
    rule["queryFrequency"], rule["queryPeriod"] = "2h", "1h"
    assert any("queryPeriod must be >=" in e for e in validate.validate_rule(path, rule, VALIDATOR))


def test_entity_column_missing_from_query_is_rejected(good_rule):
    path, rule = good_rule
    rule["entityMappings"][0]["fieldMappings"][0]["columnName"] = "ColumnThatDoesNotExist"
    assert any("not produced by the query" in e for e in validate.validate_rule(path, rule, VALIDATOR))


def test_unscoped_search_is_rejected(good_rule):
    path, rule = good_rule
    rule["query"] = "search * | where Foo == 1 | project IPAddress"
    assert any("search *" in e for e in validate.validate_rule(path, rule, VALIDATOR))


def test_rule_without_tests_is_rejected(good_rule, tmp_path):
    _, rule = good_rule
    orphan = tmp_path / "detections" / "x" / "NoTests.yaml"
    assert any("missing KQL test file" in e for e in validate.validate_rule(orphan, rule, VALIDATOR))


@pytest.mark.parametrize("value,iso,minutes", [("5m", "PT5M", 5), ("1h", "PT1H", 60), ("14d", "P14D", 20160)])
def test_duration_conversions(value, iso, minutes):
    assert to_iso8601(value) == iso
    assert duration_minutes(value) == minutes


def test_arm_template_contains_every_active_rule():
    template = build_arm.build_template(RULE_PATHS)
    assert len(template["resources"]) == len(RULE_PATHS)
    props = template["resources"][0]["properties"]
    assert props["queryFrequency"].startswith("P")
    assert all("." not in t for t in props["techniques"])  # API takes parent techniques only


def test_deprecated_rules_are_not_deployed(tmp_path):
    rule = copy.deepcopy(load_yaml(RULE_PATHS[0]))
    rule["status"] = "deprecated"
    path = tmp_path / "Deprecated.yaml"
    path.write_text(json.dumps(rule), encoding="utf-8")
    assert build_arm.build_template([path])["resources"] == []


def test_test_query_shadows_source_tables():
    query = build_test_query("SigninLogs | count", {"SigninLogs": "datatable(a:int)[1]"})
    assert query.splitlines()[0] == "let SigninLogs = (datatable(a:int)[1]);"
    assert query.endswith("SigninLogs | count")
