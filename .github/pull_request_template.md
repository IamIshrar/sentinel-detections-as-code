## Detection change

**Type:** new rule / tuning / bug fix / deprecation
**Rule(s):**
**Why:** (threat intel report, incident finding, hunt result, coverage gap)

## Peer review checklist
- [ ] ATT&CK tactic and technique are correct
- [ ] Positive test case reproduces the attack; negative cases cover the known false positives
- [ ] False positives and tuning options are written in the description
- [ ] Entity mappings point at columns the query outputs
- [ ] queryPeriod and lookback are no longer than needed (cost and performance)
- [ ] Version bumped (patch = tuning, minor = logic change, major = new data source)
- [ ] `python scripts/coverage.py` run and docs committed
