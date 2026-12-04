# 🛡️ SOC Lab — Lessons Learned & Standard Operating Procedures

> [!NOTE]
> A personal checklist to keep this lab aligned with **enterprise SOC standards**. Each lesson is tied to a real operational reality, and most were learned by getting something wrong first.

---

## 📑 Contents

1. [Lab Architecture & Alert Management](#1-lab-architecture--alert-management)
2. [Snapshot & Evidence Discipline](#2-snapshot--evidence-discipline)
3. [Triage & Investigation](#3-triage--investigation)
4. [Telemetry & Its Limits](#4-telemetry--its-limits)
5. [Detection Engineering](#5-detection-engineering)
6. [Containment & Response](#6-containment--response)
7. [Control Design & Exception Governance](#7-control-design--exception-governance)
8. [Documentation & Reporting Standards](#8-documentation--reporting-standards)

---

## 1. Lab Architecture & Alert Management

- [ ] **Isolate the attacker.** Never onboard the attack VM to Defender XDR or the SIEM.
  > 💼 **Real SOC context:** prevents alert fatigue. Benign offensive tooling pollutes the queue and trains analysts to ignore notifications.

- [ ] **Monitor only the victim.** Onboard the target host alone, so the telemetry reflects what a real SOC would actually hold.

- [ ] **Restrict victim exposure.** Lock inbound traffic to the victim so only the attack VM can reach it — a cloud firewall rule allowlisting the attacker's public IP, or a Tailscale tailnet with the public firewall closed. Document which method each case used.
  > 💼 **Real SOC context:** the victim still needs outbound internet for EDR telemetry, so isolation means controlling inbound, not disconnecting. A public attacker IP mirrors an external threat and is enrichable via threat intel; a Tailscale `100.x.x.x` address mirrors an internal or VPN-sourced threat, where the analyst has to identify the source from asset inventory and VPN logs instead.

---

## 2. Snapshot & Evidence Discipline

- [ ] **Pre-attack baseline.** Snapshot immediately after a clean install and label it clearly (`win-victim-clean-baseline`).
  > 💼 **Real SOC context:** guarantees reproducibility. Without a clean revert between tests, configuration drift contaminates behavioural analysis.

- [ ] **Forensic preservation.** Snapshot or image a compromised host **before** remediating.
  > 💼 **Real SOC context:** deleting the malware destroys the evidence that root-cause analysis depends on.

- [ ] **Export logs before containment, and know the retention cliff.** Entra sign-in and audit logs retain 30 days on P1/P2, 7 days on Free. Containment actions also generate new events and change state.
  > 💼 **Real SOC context:** an investigation reopened three weeks later finds the evidence gone. Record the cliff date in the case file so a reopened case knows what it has lost.

- [ ] **Cost management.** Billing alerts on snapshots and short-lived workspaces; no orphaned resources.
  > 💼 **Real SOC context:** cloud forensics is a budget line. Someone pays for every retained image.

---

## 3. Triage & Investigation

- [ ] **Never trust an aggregate — decompose before you act.**
  > 💼 **Real SOC context:** a rule reporting `MfaFailures = 22` aggregates per identity across every source. In Case 15 that single number was two separate sources running two different techniques — a cloud host hitting Microsoft Graph via PowerShell, and a browser session. Acting on the aggregate would have scoped the incident to one attacker where there were two vectors. Break the count down by error code, source and application before it informs any decision.

- [ ] **Read the error codes — they tell you which control failed.**
  > 💼 **Real SOC context:** `50126` (bad password) means the first wall held and the attacker is guessing. `500121` / `50074` / `50076` / `50158` all mean MFA was not satisfied — which means **the password was correct**. Those are different incidents with different urgency, and the distinction decides whether this is a nuisance or an active identity attack.

- [ ] **Severity and priority are different things, and disagreement is itself a finding.**
  > 💼 **Real SOC context:** severity is the rule's static label; the platform's priority assessment is a computed queue-ranker weighing blast radius and asset criticality. When they disagree, record why. The SOP matrix sets the SLA; the tool only orders the queue.

- [ ] **Benign True Positive is not False Positive.**
  > 💼 **Real SOC context:** a correct detection of authorised activity — an anonymous-IP alert firing on a real corporate VPN — is the rule working. Closing it as a false positive tells the detection engineer their rule is broken when it isn't, and that is how good rules get tuned to death.

- [ ] **A failed attempt still escalates if the credential held.**
  > 💼 **Real SOC context:** "it didn't work" is not a verdict. If the error codes show the password succeeded and only MFA stopped them, the credential is burned and one control stands between the attacker and the account.

- [ ] **Record every time in UTC and say so.**
  > 💼 **Real SOC context:** advanced hunting renders UTC; the Entra admin centre renders local time. Mixing them produces a timeline that contradicts itself, and you will not notice until someone else reads it.

---

## 4. Telemetry & Its Limits

- [ ] **Verify coverage before trusting a null result.** Licensed ≠ deployed ≠ populated.
  > 💼 **Real SOC context:** a table appears in the schema whether or not anything feeds it. Microsoft states it plainly for every product-populated table — if the service was never deployed, queries return nothing. Run a coverage check first. **"No telemetry was collected" and "no evidence was found" are different sentences, and only one of them is defensible in a report.**

- [ ] **Know which product populates which table.**
  > 💼 **Real SOC context:** Device* tables need Defender for Endpoint · Email* and UrlClickEvents need Defender for Office 365 · Identity* need Defender for Identity and on-prem AD sensors · EntraIdSignInEvents needs Entra ID P1/P2 · CloudAppEvents needs Defender for Cloud Apps · CloudAuditEvents needs Defender for Cloud. In a cloud-only tenant the identity tables are empty by design, not by fault.

- [ ] **Record the gap as a finding and escalate, rather than overstating the verdict.**
  > 💼 **Real SOC context:** in Case 15, Identity Protection did not score the takeover sign-in and the risk tables are Sentinel-only. The honest output is a suspected true positive with a documented telemetry gap — not a clean close, and not a confident verdict the evidence doesn't support.

- [ ] **User sign-ins and app-only sign-ins live in different tables.**
  > 💼 **Real SOC context:** `EntraIdSignInEvents` carries interactive and non-interactive user sign-ins; service principal and managed identity sign-ins are in `EntraIdSpnSignInEvents`. An attacker using a compromised app registration with a client secret never appears in the user table at all, and triggers no MFA prompt, so identity-pressure detection is structurally blind to that path.

---

## 5. Detection Engineering

- [ ] **Build on behaviour, not indicators.**
  > 💼 **Real SOC context:** no attacker IP, hostname or location in rule logic. Define "suspicious" relative to each user's own baseline and the sequence of outcomes, so the rule catches the next attacker on different infrastructure.

- [ ] **Review every rule against its own evasion surface.** Six places detections break: the source **table**, the **time window**, the **filter list**, the **aggregation function**, the **group-by key**, and the **threshold**.
  > 💼 **Real SOC context:** for each one, ask what the attacker does once they know it. A threshold rule is beaten by staying under it. An aggregation rule is beaten by splitting across the key it groups on — 22 prompts against one account trips the rule; the same 22 across three accounts does not.

- [ ] **Scope companion rules to the gap, never overlapping the parent.**
  > 💼 **Real SOC context:** if the companion fires on everything the parent already caught, every real incident double-alerts, and within a month analysts close one of the pair without reading it. You added noise and called it coverage.

- [ ] **Anchor detections to the attacker's objective, not their method.**
  > 💼 **Real SOC context:** method is free to vary — volume, timing, source address, user agent. The objective is not. A rule keyed on *pressure followed by a success on the same identity* survives splitting, slowing and infrastructure rotation, because evading it means not succeeding.

- [ ] **Deny-list the known-benign rather than allow-listing the known-bad.**
  > 💼 **Real SOC context:** `where ErrorCode in (known_bad)` means an unrecognised code is missed — the rule fails open. Classify outcomes and exclude the benign instead, so anything unfamiliar still counts.

- [ ] **Tune for specificity, not sensitivity — and never on something the attacker controls.**
  > 💼 **Real SOC context:** raising a threshold cuts false positives and detection coverage at the same rate. Reach for it last. Ahead of it: narrowing exclusion scope, adding a corroborating condition, enriching so the analyst can close it in seconds, downgrading severity rather than suppressing, and deduplicating into one incident. And tuning on volume, timing or source address hands the attacker the bypass.

- [ ] **Backtest before deploying.**
  > 💼 **Real SOC context:** run the proposed logic against 90 days of history. A tuning proposal reads "this removes 340 alerts and zero known true positives." "It felt noisy" is not a proposal.

- [ ] **Match the lookback to the run frequency.**
  > 💼 **Real SOC context:** validating against historical lab data needs a wide window; a deployed rule needs a window matched to how often it runs, or it re-alerts on the same events every cycle.

- [ ] **Validate a rule by decomposing its own output into raw events.**
  > 💼 **Real SOC context:** a rule that returns rows is not a rule that works. Break the aggregate back down and confirm each contributing event is what you think it is.

---

## 6. Containment & Response

- [ ] **Scope before you contain.** The scope window opens **before** the first malicious activity and runs to the present — never from the last observed event — and covers every observed entity, tenant-wide, iterating as pivots surface more.
  > 💼 **Real SOC context:** scoping from the last activity assumes you already know when it started. You don't; that is what scoping is for.

- [ ] **Execute containment in one coordinated window.**
  > 💼 **Real SOC context:** actions taken one at a time leave a route open and tell the attacker they have been seen. A partially contained attacker moves faster and quieter than an uncontained one.

- [ ] **Know what each action actually kills.**
  > 💼 **Real SOC context:** an admin password reset revokes refresh tokens *derived from the password* but leaves a non-password browser cookie alive. Session revocation revokes all refresh tokens. Access tokens already issued remain valid until expiry (~90 min) unless Continuous Access Evaluation is enforced. A password reset alone does not evict a session-theft attacker, which is why an AiTM phish and a credential-harvest phish need different containment.

- [ ] **Check for attacker-added persistence before you remove anything.**
  > 💼 **Real SOC context:** a newly registered MFA method, an OAuth consent grant, an enrolled device or new Windows Hello credentials survive a password reset. Audit the account's authentication methods and app grants *before* resetting, or you contain the symptom and leave the way back in.

- [ ] **Containment is complete at verification, not at action.**
  > 💼 **Real SOC context:** re-run the identity verification query at +90 minutes and +24 hours. Closing a ticket when the buttons were pressed is not the same as confirming it held.

- [ ] **Weigh containment against business continuity, and route the decision.**
  > 💼 **Real SOC context:** disabling a privileged identity mid-trading stalls real work. Confirm a fallback (second administrator, SSPR) before blocking. Session revocation is low-risk and reversible — a candidate for automation. Disabling a critical identity is not: that stays human-in-the-loop.

- [ ] **An MSSP has no remediation authority by default.**
  > 💼 **Real SOC context:** authority is contract-defined. The duty is to recommend precisely, hand over with evidence, and verify the client acted. The SOC drives; system owners execute.

---

## 7. Control Design & Exception Governance

- [ ] **Allow-list where the good set is enumerable; deny-list where it isn't.**
  > 💼 **Real SOC context:** execution and privileged access can be enumerated, so they get default-deny. The internet cannot, so it gets default-permit with a blocklist. Deny-lists fail open, allow-lists fail closed — the choice is about which failure you can live with.

- [ ] **Mature controls carry both.**
  > 💼 **Real SOC context:** App Control for Business is an allow-list, and Microsoft still ships a recommended block list for signed binaries that are themselves execution engines — the allow-list is obeyed perfectly and bypassed completely without it. Essential Eight requires that blocklist at maturity level 2.

- [ ] **Every exclusion, suppression and allow-list entry is an accepted risk and needs an owner.**
  > 💼 **Real SOC context:** six fields — who requested, who approved, why (never "it was noisy"), the narrowest workable scope, an expiry date, and the compensating control watching the hole. Review question: *if an attacker knew this entry existed, what would they do with it?* An exclusion with no owner is a vulnerability someone created by accident.

- [ ] **Scope exceptions per tenant by default.**
  > 💼 **Real SOC context:** in multi-tenant work a suppression applied to shared detection content silently removes that detection for every other customer. The analyst clearing their queue never finds out.

- [ ] **Roll Conditional Access out without locking anyone out.**
  > 💼 **Real SOC context:** break-glass accounts first — at least two, cloud-only, excluded from every policy, alerted on whenever used. Then report-only mode across a full business cycle, the What-If tool for targeted checks, ringed deployment, a per-policy exclusion group so one user can be pulled without disabling the control, and Conditional Access failures watched as the post-enforcement canary. **Report-only is to Conditional Access what backtesting is to detection tuning** — prove it against real traffic before it can hurt anyone.

- [ ] **"Require MFA" is not the control that stops MFA fatigue.**
  > 💼 **Real SOC context:** number matching defeated blind push-bombing, so the attack evolved into bombing plus a vishing relay — the attacker reads the number to the user over the phone. What actually closes it is an authentication strength requirement (FIDO2, passkeys, Windows Hello, certificate-based), because there is no human-relayable number.

---

## 8. Documentation & Reporting Standards

- [ ] **Hub vs spoke.** The `.io` repo is the polished dashboard; `SOC-Portfolio` holds the raw technical evidence.
  > 💼 **Real SOC context:** separates the executive summary for management from the technical deep-dive for Tier 3.

- [ ] **Separate the SOP from the runbook, by change rate.**
  > 💼 **Real SOC context:** authority, SLAs and evidence standards belong in a document that changes under review. Queries, pivots and thresholds belong in one that changes whenever telemetry does. Put the queries in the SOP and a vendor table rename forces you to re-version a governance document — so nobody does, and the SOP rots on the parts that mattered. **The runbook references the SOP; it never duplicates it.** Two copies means one goes stale and someone follows the wrong one.

- [ ] **Standardise every case file.**

  | Section | Purpose |
  |---|---|
  | **Scenario** | What happened and the attack setup |
  | **Telemetry** | Evidence captured from EDR/SIEM, and what was *not* available |
  | **NIST mapping** | Incident lifecycle alignment |
  | **Detections** | Rule logic, validation, and known evasions |
  | **Response** | Actions, authority, verification |

  > 💼 **Real SOC context:** standardised case files are what make shift handoff possible without re-investigating.

- [ ] **Map to frameworks.** NIST SP 800-61 Rev. 3 and NIST CSF 2.0 for the response lifecycle; MITRE ATT&CK for technique coverage.

- [ ] **Write the verdict separately from the outcome.**
  > 💼 **Real SOC context:** verdict is benign / false positive / true positive. Outcome is blocked / unsuccessful / successful. A true positive that was blocked is not a false positive, and conflating them corrupts your own metrics.

- [ ] **Time-bound every indicator you publish.**
  > 💼 **Real SOC context:** cloud IPs are rented and recycled. An address that was attacker infrastructure last month may belong to a legitimate customer today. Publish indicators with the window in which they were observed, and never as standing blocklist entries.

---

<sub>📌 *Living document — updated as new lessons are learned in the lab.*</sub>
