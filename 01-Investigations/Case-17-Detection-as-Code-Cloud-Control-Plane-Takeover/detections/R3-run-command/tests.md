# Test record

| Field | Value |
| --- | --- |
| Change ref | Test data: CHG-2026-003 (secops-governance#10). Deployment: CHG-2026-004 (secops-governance#17) |
| ATT&CK | T1651 Cloud Administration Command |
| Action taken (who, what, scope) | Test account granted Virtual Machine Contributor on vm1-case17, then ran classic and managed Run Command against that VM |
| Action time (UTC) | 26 Dec 2026: grant 20:10:57, classic 20:54:28, managed 21:09 and 21:19 |
| First seen in Sentinel (UTC) / delay | Events present in AzureActivity the same evening; exact ingestion delay not measured |
| Table and key fields | AzureActivity: OperationNameValue, ActivityStatusValue, Caller, CallerIpAddress, Authorization.scope, _ResourceId |
| Positive test: rule fired | YES. Three rows on vm1-case17: one runCommand/action, two runCommands/write |
| Negative test: rule stayed quiet | YES. The vm2 stop and start at 21:37 produced no match |
| Surprises in the raw event | Authorization.evidence.principalId is the caller's own Owner assignment at subscription scope, not the grantee. A rule built on it flags the wrong identity. Properties did not carry a usable grantee object ID. A Run Command whose script failed on the VM (az: not found at 19:57) was still logged with status Success, so Success means the request was accepted, not that the script worked |
| Likely false positives | An admin legitimately granted access to a VM and then running maintenance commands. Break-glass access during an incident. Automation service principals granted a role before a deployment task |
| Triage steps | 1 Check the ApprovedChanges watchlist for a row covering this principal, VM and time. 2 Confirm out of band with the named requester. 3 Establish what the script actually did, from the VM or EDR, since the control plane does not record script content for the classic method |
| Response | Benign Positive if an approved change covers it and the requester confirms. Otherwise remove the role, block the account, revoke sessions, reset the password, in that order |
| Status | Tested |
