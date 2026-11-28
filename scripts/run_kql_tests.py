"""Run every detection against its test data in Azure Data Explorer (ADX).

For each test case, the source tables are replaced with the case's test data using `let`
statements, the rule query is appended, and the returned row count is compared with
`expect_rows`. Nothing touches production data.

Authentication (pick one):
  * CI: service principal via ADX_CLIENT_ID, ADX_CLIENT_SECRET, ADX_TENANT_ID
  * Local: `az login` first; the script falls back to Azure CLI credentials
Always required: ADX_CLUSTER (e.g. https://kvcXXXX.southindia.kusto.windows.net), ADX_DATABASE.
Requires: pip install azure-kusto-data

Manual mode: `python scripts/run_kql_tests.py --export build/kql-tests` writes each test as a .kql
file you can paste into the ADX web UI (dataexplorer.azure.com) with no SDK or credentials.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import KQL_TESTS_DIR, REPO_ROOT, load_yaml  # noqa: E402


def build_test_query(rule_query: str, tables: dict[str, str]) -> str:
    lets = "\n".join(f"let {name} = ({expr.strip()});" for name, expr in tables.items())
    return f"{lets}\n{rule_query.strip()}"


def client():
    from azure.kusto.data import KustoClient, KustoConnectionStringBuilder

    cluster = os.environ["ADX_CLUSTER"]
    if os.environ.get("ADX_CLIENT_ID"):
        kcsb = KustoConnectionStringBuilder.with_aad_application_key_authentication(
            cluster, os.environ["ADX_CLIENT_ID"], os.environ["ADX_CLIENT_SECRET"], os.environ["ADX_TENANT_ID"])
    else:
        kcsb = KustoConnectionStringBuilder.with_az_cli_authentication(cluster)
    return KustoClient(kcsb)


def export(out_dir: Path) -> int:
    out_dir.mkdir(parents=True, exist_ok=True)
    count = 0
    for test_path in sorted(KQL_TESTS_DIR.glob("*.tests.yaml")):
        spec = load_yaml(test_path)
        rule = load_yaml(REPO_ROOT / spec["rule"])
        for index, case in enumerate(spec["cases"], start=1):
            header = f"// {rule['name']}\n// Case {index} ({case['expect']}): {case['name']}\n// Expected rows: {case['expect_rows']}\n"
            target = out_dir / f"{test_path.name.split('.')[0]}_case{index}_{case['expect']}.kql"
            target.write_text(header + build_test_query(rule["query"], case["tables"]) + "\n", encoding="utf-8")
            count += 1
    print(f"Exported {count} test queries to {out_dir}")
    return 0


def main() -> int:
    if len(sys.argv) == 3 and sys.argv[1] == "--export":
        return export(Path(sys.argv[2]))
    if not os.environ.get("ADX_CLUSTER") or not os.environ.get("ADX_DATABASE"):
        print("ADX_CLUSTER / ADX_DATABASE not set - skipping KQL execution tests.")
        return 0
    kusto, database = client(), os.environ["ADX_DATABASE"]
    total = failed = 0
    for test_path in sorted(KQL_TESTS_DIR.glob("*.tests.yaml")):
        spec = load_yaml(test_path)
        rule = load_yaml(REPO_ROOT / spec["rule"])
        print(f"\n{rule['name']}")
        for case in spec["cases"]:
            total += 1
            query = build_test_query(rule["query"], case["tables"])
            try:
                rows = len(kusto.execute(database, query).primary_results[0].rows)
                ok = rows == case["expect_rows"]
                detail = f"got {rows} rows, expected {case['expect_rows']}"
            except Exception as exc:  # KQL syntax or semantic error
                ok, detail = False, f"query error: {exc}"
            failed += not ok
            print(f"  [{'PASS' if ok else 'FAIL'}] ({case['expect']}) {case['name']} - {detail}")
    print(f"\n{total - failed}/{total} KQL test cases passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
