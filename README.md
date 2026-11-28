# sentinel-detections-as-code

Microsoft Sentinel detections managed like software: written as YAML, checked by CI on every pull
request, tested against attack and benign data in Azure Data Explorer, peer reviewed, and deployed to
Sentinel as an ARM template after merge.

Personal lab project by [Syed Ishrar Ali](https://github.com/IamIshrar). It contains no employer or client data.

## Detection lifecycle

```
threat intel / incident finding / hunt
        │
        ▼
 detection requirement ──► YAML rule + KQL tests ──► pull request
                                                        │
                       CI: schema + style lint, unit tests, ARM build,
                       ATT&CK coverage check, KQL tests in ADX
                                                        │
                                   peer review (CODEOWNERS + checklist)
                                                        │
                                  merge ──► what-if ──► deploy to Sentinel
                                                        │
                                 tune (version bump) or deprecate
```

## Repository layout

| Path | What it holds |
|---|---|
| `detections/<domain>/` | Analytics rules (identity, cloud, endpoint, data leakage) |
| `tests/kql/` | Positive and negative test data for each rule |
| `tests/unit/` | pytest tests for the pipeline itself |
| `schemas/detection.schema.json` | Required metadata for every rule |
| `scripts/validate.py` | Quality gate: schema, ATT&CK format, timing, entity columns, query style, tests present |
| `scripts/run_kql_tests.py` | Runs every test case in Azure Data Explorer, or exports them as .kql files |
| `scripts/build_arm.py` | Builds one ARM template with all active rules |
| `scripts/coverage.py` | ATT&CK coverage table and ATT&CK Navigator layer |
| `.github/workflows/` | CI on pull requests, deployment on merge |

## Detections

See [docs/coverage.md](docs/coverage.md). Open `docs/attack-navigator-layer.json` in the
[ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) for a heat map.

## Run locally

```bash
pip install -r requirements.txt
python scripts/validate.py
pytest -q
python scripts/build_arm.py
python scripts/coverage.py
python scripts/run_kql_tests.py --export build/kql-tests   # paste into dataexplorer.azure.com
```

## Roadmap

- [x] Phase 1: detection-as-code pipeline, CI/CD, ARM deployment, KQL test automation, ATT&CK coverage
- [ ] Phase 2: hunting notebooks (Jupyter, MSTICPy, ADX) with time-series anomaly detection
- [ ] Phase 3: Bicep for the Sentinel lab, watchlists, SOAR playbook (Logic Apps), detection quality workbook
- [ ] Phase 4: attack emulation with Atomic Red Team and MITRE Caldera, results mapped to rules
- [ ] Phase 5: Sigma versions of every rule (pySigma) and YARA rules from malware analysis
- [ ] Phase 6: more use cases: network (firewall), SaaS, fraud-style anomalies
