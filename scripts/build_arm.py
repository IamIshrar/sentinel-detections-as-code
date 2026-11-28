"""Convert detection YAML into one ARM template that deploys every rule to a Sentinel workspace.

Usage: python scripts/build_arm.py [--out build/sentinel-analytics-rules.json]
Deploy: az deployment group create -g <rg> --template-file build/sentinel-analytics-rules.json \
            --parameters workspace=<workspace-name>
Rules with status 'deprecated' are skipped; 'experimental' rules deploy disabled.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import REPO_ROOT, detection_files, load_yaml, to_iso8601  # noqa: E402

API_VERSION = "2023-02-01"
OPERATORS = {"gt": "GreaterThan", "lt": "LessThan", "eq": "Equal"}


def rule_resource(rule: dict) -> dict:
    techniques = sorted({t.split(".")[0] for t in rule["relevantTechniques"]})
    return {
        "type": "Microsoft.OperationalInsights/workspaces/providers/alertRules",
        "apiVersion": API_VERSION,
        "name": f"[concat(parameters('workspace'), '/Microsoft.SecurityInsights/', '{rule['id']}')]",
        "kind": "Scheduled",
        "properties": {
            "displayName": rule["name"],
            "description": rule["description"].strip(),
            "severity": rule["severity"],
            "enabled": rule["status"] != "experimental",
            "query": rule["query"],
            "queryFrequency": to_iso8601(rule["queryFrequency"]),
            "queryPeriod": to_iso8601(rule["queryPeriod"]),
            "triggerOperator": OPERATORS[rule["triggerOperator"]],
            "triggerThreshold": rule["triggerThreshold"],
            "suppressionDuration": "PT5H",
            "suppressionEnabled": False,
            "tactics": rule["tactics"],
            "techniques": techniques,
            "entityMappings": rule["entityMappings"],
            "eventGroupingSettings": {"aggregationKind": "SingleAlert"},
            "incidentConfiguration": {
                "createIncident": True,
                "groupingConfiguration": {
                    "enabled": False,
                    "reopenClosedIncident": False,
                    "lookbackDuration": "PT5H",
                    "matchingMethod": "AllEntities",
                    "groupByEntities": [],
                    "groupByAlertDetails": [],
                    "groupByCustomDetails": [],
                },
            },
        },
    }


def build_template(paths: list[Path]) -> dict:
    rules = [load_yaml(p) for p in paths]
    return {
        "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
        "contentVersion": "1.0.0.0",
        "parameters": {"workspace": {"type": "string", "metadata": {"description": "Sentinel workspace name"}}},
        "resources": [rule_resource(r) for r in rules if r["status"] != "deprecated"],
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default=str(REPO_ROOT / "build" / "sentinel-analytics-rules.json"))
    args = parser.parse_args()
    template = build_template(detection_files())
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(template, indent=2), encoding="utf-8")
    print(f"Wrote {len(template['resources'])} analytics rules to {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
