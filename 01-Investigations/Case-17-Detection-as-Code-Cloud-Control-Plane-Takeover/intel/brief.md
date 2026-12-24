# Intel brief: cloud control-plane takeover through privileged role assignment

**TLP:CLEAR · Prepared 24 Dec 2026 · Reader: SOC and detection engineering · Decision: which control-plane detections to build first**

## Bottom line
Financially motivated and state-linked actors now take over Azure estates without malware: they gain a privileged identity, grant themselves powerful roles, then use built-in admin features to reach data and destroy backups. It is highly likely that any organisation running Entra ID and Azure will see this pattern, and the earliest reliable signal is the **privileged role assignment** itself. Build R1 and R2 first.

## What the reporting shows
- **Storm-0501 (Microsoft, Aug 2025):** financially motivated. Pivoted from on-premises Active Directory to Entra ID, took over a synced non-human Global Administrator with no MFA, used `Microsoft.Authorization/elevateAccess/action` to get User Access Administrator, then assigned itself **Owner** across subscriptions, exfiltrated storage data and deleted resources and backups. Source: https://www.microsoft.com/security/blog/2025/08/27/storm-0501s-evolving-techniques-lead-to-cloud-based-ransomware/
- **Storm-2949 (Microsoft, 18 May 2026):** self-service password reset social engineering, Entra account takeover, privileged custom Azure RBAC roles, VMAccess to add a local admin, and Run Command to request a managed identity token, try Key Vault, weaken Defender and install ScreenConnect.

## Why it matters to a typical business
- One over-privileged identity is enough: role changes are rare, high-value events, so detections on them are cheap and low-noise.
- The attacker uses legitimate admin features, so endpoint tools see nothing. Only control-plane logs (AuditLogs, AzureActivity) record it.
- Backup deletion turns this into ransomware without encryption.

## Requirements this sprint answers
| Req | Question | Rule |
|-----|----------|------|
| PIR-1 | Was a privileged Entra role granted outside an approved change? | R1 |
| PIR-2 | Was Owner or User Access Administrator granted on a subscription? | R2 |
| PIR-3 | Was code run on a VM through the control plane? | R3 |
| PIR-4 | Was a local admin added through a VM extension? | R4 |

## Confidence and gaps
- Probability that this pattern is relevant to an Entra and Azure customer: **highly likely**. Confidence: **moderate** (two well-documented actors, vendor reporting).
- Gap: elevate access events are recorded outside the subscription activity log; check where they land in this tenant before writing a rule (backlog R5).
