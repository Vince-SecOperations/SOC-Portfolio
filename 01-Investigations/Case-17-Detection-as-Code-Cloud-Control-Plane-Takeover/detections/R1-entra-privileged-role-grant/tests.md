# R1 test record (v0.2)

| Field | Value |
|-------|-------|
| Change ref | CHG-2026-001 ([secops-governance#1](https://github.com/Vince-SecOperations/secops-governance/issues/1)) |
| ATT&CK | T1098.003 Additional Cloud Roles |
| Action taken | Assigned, then removed, Entra **User Administrator** (Tier 1) on the disabled test user `redmond@`, via Users > redmond > Assigned roles |
| Event times (UTC) | Add member to role 21:42:09 · Remove member from role 22:07:21 |
| Ingestion delay | Under 10 minutes for both (exact action times not captured; capture next time) |
| Table and key fields | `AuditLogs`: `OperationName`, `TargetResources[0].modifiedProperties` where `displayName == "Role.DisplayName"` (`newValue` on add, `oldValue` on remove), `InitiatedBy.user` |
| Positive test | **Passed.** Both the add and the remove returned, each tagged `ApprovedChange = CHG-2026-001` from the watchlist |
| Negative test | **Passed.** Message Center Reader assigned 22:08:14 UTC; the raw event exists in AuditLogs, and R1 returned nothing for it |
| Surprises | 1) Defender shows times in the browser's local zone (UTC+1); evidence must state UTC. 2) The actor's IP changed between the two actions (same /24 range, carrier NAT), so an IP change alone is not a triage signal |
| Likely false positives | Approved admin changes, PIM activations, onboarding scripts; handled by the ApprovedChanges watchlist, not by suppressing the rule |
| Triage steps | 1 Is there an approved change or PIM request (ApprovedChange)? 2 Who is the actor, and how did they sign in? 3 What did the target do next? |
| Response | Remove the assignment, revoke the target's sessions, review the actor account |
| Status | Tested. Next: export as ARM and deploy through Repositories (CHG-2026-004) |
