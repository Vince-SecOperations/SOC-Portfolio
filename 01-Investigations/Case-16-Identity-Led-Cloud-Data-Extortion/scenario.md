# Scenario — Identity-Led Cloud Data Extortion

> Defensive case study. This file describes attacker **behaviour** at the level an incident report
> or an ATT&CK technique page does, so the detections and runbook can be understood and tested.
> It is **not** an attack playbook: it contains no offensive steps, tooling, commands or lure text.
> All work is performed in an isolated lab against synthetic data.

## Threat model

A financially motivated extortion actor. Objective: steal business data and monetise it by
threatening to leak it. No ransomware payload is deployed; the actor's leverage is the stolen data
itself. This matches the 2026 pattern in which many "ransomware" actors have dropped encryption
entirely because data theft is faster, harder to recover from, and still pays.

Two properties shape the whole case:

- **Identity-first.** Access is gained through a stolen session, not malware on an endpoint. There is
  no process tree, no dropped binary, no endpoint alert. The first observable is a sign-in.
- **Cloud-to-cloud.** Data moves from the SaaS tenant directly to the actor's own infrastructure. It
  never traverses the victim's network, so firewall, proxy and IDS/IPS logs are blind. Identity and
  SaaS audit logs are the only witnesses.

## How the case was approached — threat-informed hunting

The detection was not invented and then "attacked" to confirm itself. It followed the PEAK order:
intel → hypothesis → hunt → graduate to a rule.

1. Current extortion tradecraft (identity-led access, cloud-to-cloud exfil) framed the threat.
2. A hunting hypothesis was formed: *a compromised cloud identity will bulk-download from a source new
   to it* (`hunting/HUNT-01`).
3. The hunt was run against the simulated intrusion and proved out.
4. The validated behaviour graduated into a deployed custom detection, **DR-04**.

Not every hypothesis graduates — the device-code initial-access idea hit a telemetry wall (below), and
that non-result is itself a documented finding.

## Target

The `IT Support` identity — a plausible high-value target: broad access to shared documents, and a
mailbox that routinely receives automated prompts, which would make a device-code lure less conspicuous.

## Attack narrative (what was actually executed)

1. **Initial access — device-code phishing (T1566).** Attempted against the IT Support identity using a
   registered app. In this tenant the **device-code flow was blocked by Conditional Access / security
   defaults — AADSTS530035**. The technique was prevented at the platform.
2. **Session / token reuse (T1528, T1078.004).** The attacker operated with a **stolen session**, not a
   password. *Defender-relevant consequence:* a password reset alone would not evict the actor — only
   session / refresh-token revocation would. The session was used from a **foreign source** (the GCP
   host), new to the identity's own sign-in baseline.
3. **Collection — data from cloud storage (T1530).** Using the session token, the attacker performed a
   **bulk download** of OneDrive documents — 15 files plus a ~30 MB decoy staged to resemble customer
   financial records (synthetic). *What a defender sees:* a spike of `FileDownloaded` /
   `FileSyncDownloadedFull` on one identity, from a source new to it, by count and volume. **This is
   what DR-04 detected.**
4. **Exfiltration (T1567).** The download *is* the exfiltration in a pure cloud-to-cloud case — the data
   left over the SaaS web service to the attacker host; there is no separate network egress to observe.
5. **Impact — extortion (T1657).** Threat to leak. Business/IR-process outcome, not a telemetry event.
   **No encryption occurs**, so **T1486 is explicitly absent.**

## What was NOT done (so the case does not overstate itself)

- **No consent-phishing step as the compromised user.** A new OAuth app *was* granted `Files.Read.All`
  in the tenant, but the consent was performed by the **admin identity**, not the IT Support user — a
  lab constraint (only the admin could register/consent the app). So that grant was **lab setup, not
  the IT Support attack chain**. The OAuth-consent detection (`DR-06`) is kept as a *prospective* query,
  not a validated detection for this case.
- **No inbox rule.** No mail-forwarding or mail-hiding rule was created. The inbox-rule detection
  (`DR-07`) is *prospective* — ready to deploy, not exercised here.

## Correction to the board label

The sprint board tags this case **T1486 (Data Encrypted for Impact)**. That technique is **not** present:
nothing is encrypted. The accurate impact technique for encryptionless extortion is **T1657 (Financial
Theft)**, reached through **T1530** collection and **T1567** exfiltration. Keeping this precise is part
of the point — it shows that "ransomware" in 2026 frequently means data theft, not encryption.

## Lab-setup notes (honest about what is real)

- **Attack source.** The attacker sign-in originates from the GCP host — outside the identity's normal
  pattern. The lab operator's own baseline sign-ins come from a UK mobile-carrier pool (92.40.x.x,
  multiple /24s), so the attack source is genuinely outside that pool, which is what lets DR-04's
  new-source logic fire.
- **Decoy data.** Every staged file contains synthetic values only — no real personal or customer data.
  The ~30 MB decoy exercises the volume branch of DR-04; the smaller files exercise the count branch.

## Detection strategy (summary — full reasoning in DETECTION-STRATEGY.md)

- **DR-04 (validated + deployed):** catches the **collection/exfiltration** behaviour — bulk download
  from a source new to the identity — because it is the actor's objective and varies least. Anchored to
  the objective, not to a tunable file count or byte total.
- **DR-05 / DR-06 / DR-07 (prospective):** ready detections for adjacent stages — device-code initial
  access (prevented + Sentinel-only), OAuth consent abuse, and BEC inbox rules — none of which this
  specific intrusion exercised on the target identity.
