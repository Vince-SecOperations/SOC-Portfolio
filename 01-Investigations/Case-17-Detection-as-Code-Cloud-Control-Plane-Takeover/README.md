# Case 17: Detection-as-code from threat intelligence (cloud control-plane takeover)

**Threat:** cloud control-plane takeover in Microsoft Entra ID and Azure (Storm-2949, Storm-0501).
**Techniques:** T1098.003 Additional Cloud Roles, T1651 Cloud Administration Command, T1098 Account Manipulation.
**Lab:** tenant cyoperations, workspace `logs-soc-lab` (UK South), Microsoft Sentinel in the Defender portal.

## How this repo works
1. `intel/` says why each rule exists (the requirement).
2. Changes are approved in the central change register: [secops-governance](https://github.com/Vince-SecOperations/secops-governance) Issues. Every test record and pull request cites `secops-governance#<n>`.
3. `detections/<rule>/` holds the rule (`rule.kql`), its Sentinel definition (`rule.yaml`) and its test record (`tests.md`).
4. A rule is only marked **Tested** when it fired on the attack and stayed quiet on the negative test.
5. `evidence/` holds redacted screenshots. Tenant IDs, subscription IDs, IPs and object IDs are blurred before anything is public.

## Rule status
| ID | Rule | Table | Status |
|----|------|-------|--------|
| R1 | Privileged Entra role granted | AuditLogs | Tested (v0.2, 24 Dec 2026) |
| R2 | Owner or User Access Administrator granted on Azure | AzureActivity | Tested (v0.2, 24 Dec 2026) |
| R3 | VM Run Command executed (both methods) | AzureActivity | Tested (v, 26 Dec 2026) |
| R4 | VMAccess extension used to add a local admin | AzureActivity | Tested (v, 26 Dec 2026) |

## Test session 24 Dec 2026 (CHG-2026-001)
- R1 and R2 positive and negative tests passed. Details in each rule's `tests.md`.
- Key findings: role details for Azure grants live only in the *Start* event; AzureActivity names the target by object ID, not UPN; Owner grants can carry a delegation constraint that is visible in the request body.
- Next step, now done: R1 to R4 deployed through Sentinel Repositories on 28 Dec 2026 (CHG-2026-004).

## Test session 26 Dec 2026 (CHG-2026-003)
- R3 and R4 fired on the attack and stayed quiet on the negative test. Details in each rule's `tests.md`.
