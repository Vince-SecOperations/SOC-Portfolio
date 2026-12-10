# Case 16 — Identity-Led Cloud Data Extortion

**Environment:** Cloud-only Microsoft 365 / Entra ID lab · simulated attack · synthetic data only
**No production or customer data is used or shared. Decoy files contain synthetic values only.**

---

## One-line summary

A compromised cloud identity is used to bulk-download business documents from OneDrive/SharePoint and
stage them for **extortion without encryption** — the dominant ransomware-actor pattern in 2026. This
case covers the detection, investigation and response for the **data-theft** half of a modern
"ransomware" intrusion, where the leverage is the threat to leak stolen data rather than to encrypt it.

## How this case was built — hunt → rule

This is detection engineering the way it actually happens, not a rule invented in a vacuum:

1. **Threat intel** on current ransomware/extortion TTPs — identity-first access, cloud-to-cloud exfil.
2. **Hunting hypothesis** (`hunting/HUNT-01`): *"a compromised cloud identity will bulk-download from a
   source new to it."*
3. **Hunt run** against the simulated intrusion → the hypothesis **proved out**.
4. The validated behaviour **graduated into a deployed custom detection** — `detections/DR-04`.

That arc is the spine of the case. `DR-04` is the one rule validated against what the attack actually
did, and now runs as a Defender XDR custom detection.

## What the attack actually did (executed chain)

1. **Initial access — device-code phishing (T1566).** Attempted against the `IT Support` identity via a
   registered app. In this tenant the device-code flow was **blocked by Conditional Access / security
   defaults (AADSTS530035)** — see `prospective-queries/DR-05`.
2. **Session / token reuse (T1528, T1078.004).** The attacker operated with a stolen session rather than
   a password — so a password reset alone would not evict them.
3. **Collection + exfiltration (T1530 / T1567).** Using the session token (via scripted Graph/API calls
   from a foreign source — the GCP host), the attacker performed a **bulk download** of OneDrive
   documents, including files staged to resemble customer financial records (synthetic). This is what
   **DR-04 detected.**
4. **Impact — extortion (T1657).** Threat to leak the stolen data. **No encryption** (deliberately *not*
   T1486). Business/IR-process outcome, not a telemetry event.

## ATT&CK mapping and coverage status

| Tactic | Technique | ID | Coverage in this case |
|---|---|---|---|
| Initial Access | Phishing (device-code) | T1566 | **Prevented** (AADSTS530035); not observable in Defender — `DR-05` prospective |
| Credential Access | Steal Application Access Token | T1528 | Via session reuse; see `DR-05` note |
| Defense Evasion / Persistence | Valid Accounts: Cloud | T1078.004 | Correlation during investigation |
| Collection | Data from Cloud Storage | T1530 | **DR-04 — validated + deployed** |
| Exfiltration | Exfiltration Over Web Service | T1567 | **DR-04 — validated + deployed** |
| Impact | Financial Theft (extortion) | T1657 | Business/IR process — not a telemetry detection |

**Explicitly out of scope:** T1486 *Data Encrypted for Impact*. This is encryptionless extortion — the
board's "T1486" label is corrected in `scenario.md`.

## Validated vs prospective — read this before judging the detections

Only **DR-04** is a validated, deployed detection for this case, because it is the only rule that fired
on what the attack actually did. The rest are **prospective queries** — real, ready detections for
adjacent attacker behaviour that this specific run did **not** exercise:

| Query | Why it is prospective, not deployed |
|---|---|
| `DR-05` device-code sign-in | Technique **prevented** (AADSTS530035) and **not observable** in Defender (`EntraIdSignInEvents` has no device-code field — confirmed). Designed for Sentinel `SigninLogs`; acts as a corroboration signal when deployed. |
| `DR-06` new OAuth grant | Query fires, but the consent was performed by the **admin identity** (lab constraint), not the compromised user — it was lab setup, not the IT Support chain. Kept as a ready detection for OAuth consent abuse. |
| `DR-07` suspicious inbox rule | **Not exercised** — no inbox rule was created in the attack. Kept as a ready detection for BEC inbox-rule persistence. |

Keeping this line honest is the point: a detection is "validated" only against behaviour that actually
occurred. Everything else is a candidate, clearly labelled.

## Folder contents

```
Case-16-Identity-Led-Cloud-Data-Extortion/
├── README.md                              ← you are here
├── scenario.md                            attack narrative, ATT&CK, lab-setup + actor caveats
├── DETECTION-STRATEGY.md                  hunt→rule, one-vs-many, validated vs prospective
├── telemetry.md                           tables, ingestion gates, device-code gap, actor caveat
├── runbook-RB-DR04.md                     triage and response for a DR-04 alert
├── detections/
│   └── DR-04-cloud-bulk-download.kql      THE validated + deployed rule (T1530/T1567)
├── hunting/
│   └── HUNT-01-bulk-download.kql          the hypothesis that graduated into DR-04
├── prospective-queries/
│   ├── DR-05-device-code-signin.kql       prevented + Sentinel design (corroboration)
│   ├── DR-06-new-oauth-grant.kql          OAuth consent abuse — ready, not case-bound
│   └── DR-07-suspicious-inbox-rule.kql    BEC inbox rule — ready, not exercised
└── attack/
    └── case-16-coverage-layer.json        ATT&CK Navigator coverage layer
```

## Prerequisites confirmed in lab

- Unified audit log ingestion enabled (`UnifiedAuditLogIngestionEnabled = True`).
- `EntraIdSignInEvents` populated (30-day baseline available) — but **no device-code field** (confirmed).
- `CloudAppEvents` flowing via the Microsoft 365 connector (connector subscription is not retroactive —
  see `telemetry.md`).
- Decoy files staged in the target identity's OneDrive (synthetic data; one ~30 MB file).
