# R2 test record (v0.2)

| Field | Value |
|-------|-------|
| Change ref | CHG-2026-001 ([secops-governance#1](https://github.com/Vince-SecOperations/secops-governance/issues/1)) |
| ATT&CK | T1098.003 Additional Cloud Roles |
| Action taken | Assigned **Owner** on the lab subscription to the disabled test user, with the recommended constraint ("all roles except Owner, UAA, RBAC Administrator") |
| Event times (UTC) | Start 22:27:01 · Success 22:27:03 (same CorrelationId) |
| Table and key fields | `AzureActivity`: `OperationNameValue` = `MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE`, `ActivityStatusValue`, `Properties.requestbody` (`RoleDefinitionId`, `PrincipalId`, `Condition`), `CorrelationId` |
| Positive test | **Passed** with v0.2: one row showing Owner, the test user's object ID, and the constraint present |
| Negative test | **Passed.** Reader assigned 22:44:23 UTC; the raw Start event exists, and R2 returned only the Owner row |
| Surprises | 1) **The role and target exist only in the *Start* event.** The *Success* event carries only `statusCode: Created`. v0.1 filtered on the role ID before grouping, dropped the Success row and would never have fired. 2) The target is an **object ID**, not a UPN, so the watchlist needs a `TargetObjectId` column. 3) `Authorization.evidence` on every event holds the **caller's** role, so matching the Owner ID anywhere in the record would fire on every action any Owner takes. 4) The constraint is visible in `Condition` as `GuidNotEquals` over Owner, UAA and RBAC Administrator, which is the guardrail Storm-0501 never met |
| Grant-then-remove hunt | Owner assignment granted 22:27:03, removed 22:41:54 UTC (about 15 min); Reader granted 22:44:26, removed 22:51:01 UTC (about 7 min). Hunt v0.4 fixed two bugs: `has "Succe"` never matches "Success" (has = whole terms only), and the assignment path is lowercase so the match must be case-insensitive |
| Severity logic | Constrained grant = Medium; unconstrained grant = High |
| Likely false positives | Approved subscription onboarding, break-glass use, IaC pipelines assigning Owner to new subscriptions |
| Triage steps | 1 Approved change? 2 Who is the caller, and from where? 3 Is the grant constrained? 4 What did the new Owner do next (role writes, Key Vault, storage keys, VM Run Command)? |
| Response | Remove the assignment, revoke the principal's sessions, review the caller, check for follow-on assignments with the grant-then-remove hunt |
| Status | Tested. ApprovedChange tagging confirmed 25 Dec 2026 after CHG-2026-008 (evidence R2-positive-approved.png). Next: deploy through Repositories (CHG-2026-004) |
