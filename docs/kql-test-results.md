# KQL test results

Every detection was run against its positive and negative test data in Azure Data Explorer
(free cluster), using the queries exported by `python scripts/run_kql_tests.py --export build/kql-tests`.
Each test replaces the source table with its own sample data, so no production data is involved.

**Run date:** 29 Nov 2026
**Result:** 9/9 test cases passed

| Rule | Case | Expected rows | Actual rows | Result |
|---|---|---|---|---|
| Azure diagnostic settings or Sentinel analytics rules deleted | Positive: diagnostic setting and analytics rule deleted by the same account | 1 | 1 | Pass |
| Azure diagnostic settings or Sentinel analytics rules deleted | Negative: failed delete and unrelated write are ignored | 0 | 0 | Pass |
| ClickFix: suspicious command pasted into the Windows Run dialog | Positive: fake CAPTCHA PowerShell download cradle pasted into Run | 1 | 1 | Pass |
| ClickFix: suspicious command pasted into the Windows Run dialog | Negative: admin opening notepad and plain cmd from Run | 0 | 0 | Pass |
| SharePoint or OneDrive mass download above the user's own baseline | Positive: user who downloads about 5 files an hour suddenly downloads 300 | 1 | 1 | Pass |
| SharePoint or OneDrive mass download above the user's own baseline | Negative: heavy user downloading their usual volume | 0 | 0 | Pass |
| Password spray from a single IP against many Entra ID accounts | Positive: spray of 12 accounts from one IP, one later succeeds | 1 | 1 | Pass |
| Password spray from a single IP against many Entra ID accounts | Negative: one user mistyping a password five times | 0 | 0 | Pass |
| Password spray from a single IP against many Entra ID accounts | Negative: many users signing in successfully from the office proxy | 0 | 0 | Pass |

## What the positive cases returned

- **Monitoring disabled:** one row for `mallory@contoso.com` deleting a diagnostic setting and a Sentinel analytics rule within two minutes from the same IP.
- **ClickFix:** one row for `jdoe` on `laptop-042` with a hidden PowerShell download cradle written to RunMRU.
- **Mass download:** one row for `bob@contoso.com`: 300 downloads in an hour against a baseline mean of 5.
- **Password spray:** one row for `203.0.113.7`: 12 accounts failed, and `user3@contoso.com` later signed in successfully, so the result is flagged `PossiblyCompromised`.

To repeat the tests automatically from CI, set `ADX_CLUSTER` and `ADX_DATABASE` (plus a service principal) and run `python scripts/run_kql_tests.py`.
