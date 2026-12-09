# Case 16 — Identity-Led Cloud Data Extortion

**Status:** Foundation complete · simulation and validation **pending** (scheduled)
**Environment:** Cloud-only Microsoft 365 / Entra ID lab · simulated attack · synthetic data only
**No production or customer data is used or shared. Decoy files contain synthetic values only.**

---

## One-line summary

A compromised cloud identity is used to bulk-download business documents from OneDrive/SharePoint
and stage them for **extortion without encryption** — the dominant ransomware-actor pattern in 2026.
The case covers detection, investigation and response for the **data-theft** half of a modern
"ransomware" intrusion, where the leverage is the threat to leak stolen data rather than to encrypt it.

## Why this scenario

Modern extortion actors increasingly skip encryption entirely: they steal data and threaten to
publish it. The intrusion is **identity-first** (phished or replayed tokens, not dropped malware)
and **cloud-to-cloud** (download straight from the SaaS tenant to attacker infrastructure), so it
**never crosses the victim's network perimeter** and a firewall or network sensor sees nothing.
That makes identity and SaaS audit telemetry the only place the attack is visible — which is exactly
what this case is built to detect.

## Attack chain (defensive summary)

Full narrative in [`scenario.md`](scenario.md). At a glance:

1. **Initial access** — device-code phishing against the `IT Support` identity; the user authenticates
   and the actor captures the resulting tokens.
2. **Credential access** — tokens stolen; no password crosses to the actor, and the session survives a
   later password reset.
3. **Valid cloud account** — the actor signs in as the cloud account using the stolen session.
4. **Collection / exfiltration** — bulk download of business documents, including files staged to look
   like customer financial records, from OneDrive/SharePoint.
5. **Impact** — extortion. **No encryption** (this is deliberately *not* T1486).

## ATT&CK mapping

| Tactic | Technique | ID | Detection |
|---|---|---|---|
| Initial Access | Phishing (device-code flow) | T1566 | DR-05 (companion) |
| Credential Access | Steal Application Access Token | T1528 | DR-05 (companion) |
| Defense Evasion / Persistence | Valid Accounts: Cloud Accounts | T1078.004 | DR-05 / correlation |
| Collection | Data from Cloud Storage | T1530 | **DR-04 (primary)** |
| Exfiltration | Exfiltration Over Web Service | T1567 | **DR-04 (primary)** |
| Impact | Financial Theft (extortion) | T1657 | Not a telemetry detection — business/IR process |

**Explicitly out of scope:** T1486 *Data Encrypted for Impact*. This scenario models the
encryptionless extortion pattern, so no encryption technique is present. The board label "T1486"
is noted here and corrected — see `scenario.md`.

## Folder contents

```
Case-16-Identity-Led-Cloud-Data-Extortion/
├── README.md                              ← you are here
├── scenario.md                            attack narrative, ATT&CK, lab-setup notes
├── DETECTION-STRATEGY.md                  why these rules, one-vs-two, kill-chain layering
├── telemetry.md                           tables, gates, and the connector/audit lessons
├── runbook-RB-DR04.md                     triage and response for a DR-04 alert
├── detections/
│   ├── DR-04-cloud-bulk-download.kql      primary — bulk download / exfil (T1530/T1567)
│   ├── DR-05-device-code-signin.kql       initial access — rare device-code sign-in (T1566/T1528)
│   ├── DR-06-new-oauth-grant.kql          initial access — new OAuth app consent (BEC)
│   ├── DR-07-suspicious-inbox-rule.kql    mail exfil / persistence — inbox rule (BEC)
│   └── HUNT-01-bulk-download.kql          broad hunt version of DR-04 (no new-source gate)
└── attack/
    └── case-16-coverage-layer.json        ATT&CK Navigator coverage layer
```

## What is done and what is pending

| Item | State |
|---|---|
| Scenario and ATT&CK mapping | Done |
| Simulation run (device-code → token → bulk exfil) | **Done** — 15 files + 1 PDF downloaded from the GCP source |
| DR-04 bulk download | Validated on live data; baselined (production form) |
| DR-05 device-code sign-in | Confirmed — `AuthenticationProtocol == "deviceCode"` present live |
| DR-06 new OAuth grant | Written — confirm ActionType strings on live data |
| DR-07 suspicious inbox rule | Written — confirm ActionType strings on live data |
| Detection strategy (one-vs-two, layering) | Done — see `DETECTION-STRATEGY.md` |
| Runbook RB-DR04 | Done |
| Navigator layer | Scores to be bumped now DR-04/DR-05 are validated |
| Platform built-ins observed | AAD Identity Protection (Anonymous IP), Defender (TOR IP, account compromise) fired — see strategy doc |

## Prerequisites confirmed in lab

- Unified audit log ingestion enabled (`UnifiedAuditLogIngestionEnabled = True`).
- `EntraIdSignInEvents` populated (30-day baseline available).
- `CloudAppEvents` flowing via the Microsoft 365 connector — **note the connector subscription is not
  retroactive**; see `telemetry.md`.
- Decoy files staged in the target identity's OneDrive (synthetic data; one ~30 MB file).
