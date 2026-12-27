# Test record

| Field | Value |
| --- | --- |
| Change ref | Test data: CHG-2026-003 (secops-governance#10). Deployment: CHG-2026-004 (secops-governance#17) |
| ATT&CK | T1098.004 Account Manipulation: SSH Authorized Keys, T1136.001 Create Account: Local Account |
| Action taken (who, what, scope) | Test account used the VMAccess extension to add local account labtest-adm on vm1-case17, then removed it |
| Action time (UTC) | 26 Dec 2026: add 21:14:03, remove 21:14:26 |
| First seen in Sentinel (UTC) / delay | Events present in AzureActivity the same evening; exact ingestion delay not measured |
| Table and key fields | AzureActivity: OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, _ResourceId |
| Positive test: rule fired | YES. Two rows on vm1-case17 |
| Negative test: rule stayed quiet | YES. The vm2 stop and start at 21:37 produced no match |
| Surprises in the raw event | The add and the remove are indistinguishable at the control plane. Both are extensions/write with status Success, so two alerts for what was one add and one cleanup. The extension is named enablevmaccess, so a `has "vmaccess"` filter matched nothing: KQL has works on whole terms, not substrings of a single token. The rule returned zero rows and looked like a quiet environment rather than a broken filter. Fixed with contains |
| Likely false positives | Genuine lockout recovery by an administrator. Automated VM provisioning that deploys VMAccess as part of a build |
| Triage steps | 1 Check the ApprovedChanges watchlist for a row covering this principal, VM and time. 2 Confirm out of band with the named requester. 3 Check the VM or EDR for which local account was touched, since the log does not carry it |
| Response | Benign Positive if an approved change covers it and the requester confirms. Otherwise disable the local account on the VM, remove the principal's role, and treat the VM as suspect until the account is accounted for |
| Status | Tested |
