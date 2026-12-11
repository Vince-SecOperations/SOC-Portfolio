# SOP-001: Alert and Incident Triage

| Field | Value |
|---|---|
| **SOP ID** | SOP-001 |
| **Title** | Alert and Incident Triage: Verdict, Corroboration, Stage and Prioritisation |
| **Version** | 1.1 |
| **Status** | Active |
| **Owner** | Vince-SecOperations |
| **Effective date** | 2026-12-11 |
| **Next review** | 2027-06-11 |
| **Primary platform** | Microsoft Defender XDR (unified portal, with Microsoft Sentinel) |
| **Applies to** | Any SIEM/XDR platform (see the platform mapping tables) |

---

## 1. Purpose

This SOP defines one repeatable method for triaging every alert and incident in this lab and in every case file in this repository. It answers three questions in a fixed, defensible way, and uses a fourth input — the attack stage — to drive the speed and direction of the work:

| Framework | Question it answers | Output |
|---|---|---|
| **F1: The Verdict Test** | *What is it?* | Classification + determination |
| **F2: Pivot & Corroborate** | *Is it real?* | Independent evidence for or against the alert |
| **F3: The Triage Clock** | *How fast, and who decides?* | Priority, SLA timebox, escalate-or-close decision |
| **Attack-stage lens** | *How deep is the attacker already?* | Priority floor, timebox compression, pivot direction, parallel-contain trigger |

The attack-stage lens is **not a fourth step**. It is a dimension read once at intake and applied inside F3 and F2. Its governing rule is the sibling of the outcome rule: **stage changes the clock and the direction you pivot, never the verdict.**

## 2. Scope

- **In scope:** vendor alerts, custom detection rules, correlated incidents (multi-alert), and alerts from any connected source (endpoint, identity, email, cloud apps, network).
- **Out of scope:** full forensic investigation, containment playbooks and post-incident review. Those start *after* this SOP produces a true positive or an escalation. The one exception is **parallel containment** (Section 8.6), which this SOP explicitly authorises before the verdict is finalised for late-stage, ongoing activity.

## 3. Definitions

| Term | Definition |
|---|---|
| **Alert** | A signal that a detection rule's logic matched data. It is a hypothesis, not a fact. |
| **Incident** | A container of correlated alerts and entities describing one suspected attack story. Triage the story, not just the top alert. |
| **True positive (TP)** | The activity the alert describes happened, and it was not authorised. |
| **Benign positive (BP)** | The activity the alert describes happened, but it was expected or authorised. In Defender XDR this is *Informational, expected activity*. |
| **False positive (FP)** | The activity the alert describes did not happen as claimed: the detection misread normal activity. |
| **Outcome** | Whether malicious activity succeeded, was blocked or is ongoing. **Outcome affects severity and response, never the verdict.** |
| **Attack stage (S1–S4)** | The band of the alert's MITRE ATT&CK tactic along the attack lifecycle (Section 5). **Drives the clock and the pivot direction, never the verdict.** |
| **Realized impact** | Harm that has already occurred (data exfiltrated, files encrypted). Distinct from **potential impact**, the harm the asset *could* suffer. Stage tracks realized impact as it climbs. |
| **Parallel containment** | A containment action taken *before* the verdict is finalised, justified by reversibility asymmetry (Section 8.6). |
| **Independent source** | A data source other than the one that generated the alert. |
| **Asset tier** | The business criticality of the affected asset (Section 8.1). |

---

## 4. Run order

The three frameworks are numbered by the question they answer. They are **run** in this order, with the stage lens read at the very start:

```
1. F3 – Start the clock     → read ATTACK STAGE (§5) + severity × asset tier;
                               set initial priority, apply stage floor and timebox
2. F2 – Pivot & Corroborate → gather independent evidence inside the timebox;
                               PIVOT DIRECTION is set by stage (forward vs backward)
3. F1 – Verdict Test        → classify using the evidence
4. F3 – Decide              → re-prioritise, then close, contain or escalate
                               (parallel-contain now if S4 / ongoing — §8.6)
```

---

## 5. The attack-stage lens

### 5.1 Why stage is separate from verdict

F1 answers *what the activity is*. That does not change with how far the attacker has got: a bulk download is a bulk download whether it is the attacker's first act or their last. What **does** change with depth is (a) how much time you have before harm is realized, and (b) which direction you should spend that time looking. Those two things drive escalate-or-contain. Keeping stage out of F1 is what stops the method fracturing into a different flowchart for every alert type — the verdict logic stays universal, and the stage lens makes it scenario-aware.

**Governing rule:** *Stage affects the clock and the pivot direction, never the verdict.*

### 5.2 The stage model (read off the alert's own MITRE mapping)

You already record a MITRE ATT&CK tactic per alert, so banding it costs nothing:

| Band | ATT&CK tactics | Meaning | Dwell posture |
|---|---|---|---|
| **S1 Approach** | Reconnaissance, Resource Development, Initial Access, phishing *delivery* | At the door; a foothold is not yet proven | Most time. Hunt **forward** for success |
| **S2 Foothold** | Execution, Persistence, Privilege Escalation, Defense Evasion, **Credential Access** | Inside; establishing control | Compress. Scope the access gained |
| **S3 Expansion** | Discovery, Lateral Movement, Collection | Converting one foothold into many; staging data | Compress hard. Contain to stop spread |
| **S4 Objective** | **Command & Control, Exfiltration, Impact** | Acting on objectives; damage occurring or done | Minimal. **Contain in parallel** with the investigation |

### 5.3 Incident stage rule

When the alerts in an incident span several bands, the incident's stage is the **latest band present** — the attacker is *at least* that far along. This is a direct extension of F1 Rule 4 ("triage the incident, not only the alert"): one S4 alert makes the whole incident an S4 clock, even if it is surrounded by S1 noise.

### 5.4 The lens applied across diverse alert types

The same model produces a defensible band and pivot direction for every source in the estate:

| Example alert | Band | Pivot direction |
|---|---|---|
| Failed MFA flood / password spray (blocked) | S1 | **Forward** — did any attempt succeed? |
| Phishing email delivered to inbox | S1 | **Forward** — was the URL clicked? did a sign-in follow? |
| Risky sign-in succeeded / new device-code authentication | S2 | **Forward + back** — what did the session reach; how was it obtained |
| New OAuth consent grant / new inbox-forwarding rule | S2 | **Back** — who granted it, when; **forward** — what it can exfiltrate |
| Mass resource enumeration / impossible-travel across many apps | S3 | **Back & out** — full scope of what the identity has touched |
| Cloud bulk download / data exfiltration (e.g. DR-04) | S4 | **Back** — root cause + **parallel-contain** |
| Mass delete, encryption, or high-volume external auto-forwarding | S4 | **Back** + **parallel-contain** |

---

## 6. F1: The Verdict Test

### 6.1 Decision questions (always in this order)

| # | Question | Answer | Verdict |
|---|---|---|---|
| Q1 | Did the activity the alert describes actually happen, confirmed in an **independent source** (F2)? | **No**: the detection misread normal activity | **False positive: Not malicious** |
| | | **Cannot tell**: telemetry is missing or insufficient | **False positive: Not enough data to validate**, *only if Section 8.4 allows it*; otherwise **escalate** |
| Q2 | It happened. Was it **expected or authorised**? (Change ticket, pentest or red-team schedule, known business application, user confirmation.) | **Yes** | **Informational, expected activity** |
| Q3 | It happened, and it was not authorised. | — | **True positive** |

### 6.2 Decision flow

```mermaid
flowchart TD
    A["Alert / incident received"] --> B{"Q1: Did the described activity happen?<br/>(confirmed in an independent source)"}
    B -- "No: detection misread normal activity" --> FP["False positive<br/>Not malicious<br/>→ tune the detection"]
    B -- "Cannot tell" --> C{"Does Section 8.4 allow closing?"}
    C -- "Yes" --> FPD["False positive<br/>Not enough data to validate<br/>→ log the telemetry gap"]
    C -- "No" --> ESC["Escalate as suspected TP"]
    B -- "Yes" --> D{"Q2: Expected or authorised?"}
    D -- "Yes" --> BP["Informational, expected activity<br/>→ narrow tuning or exclusion"]
    D -- "No" --> TP["True positive<br/>→ contain / escalate per F3"]
```

### 6.3 Rules

1. **Classification measures the detection; outcome measures the impact.** A blocked command-and-control connection is still a **true positive**. Record "blocked" as the outcome, not as a reason to close.
2. **"No evidence found" is not "false positive."** You must either show the benign root cause (FP: Not malicious) or state the telemetry gap (FP: Not enough data to validate).
3. **Benign positives require proof of authorisation** (ticket, schedule, owner confirmation), not an assumption.
4. **Triage the incident, not only the alert.** Order alerts chronologically by first activity. One true positive alert inside an incident makes the incident a true positive.
5. **Stage affects the clock and the pivot direction, never the verdict.** Band the alert's MITRE tactic (S1–S4, Section 5); the incident's stage is the latest band present. Do not let stage pull you into or out of a verdict — a confirmed S4 exfil can still be a benign positive if authorisation is proven.

### 6.4 Defender XDR field mapping

| Verdict | Classification | Determination options |
|---|---|---|
| TP | True positive | Multistage attack · Malicious user activity · Compromised account · Malware · Phishing · Unwanted software · Other |
| BP | Informational, expected activity | Security test · Line-of-business application · Confirmed activity · Other |
| FP | False positive | Not malicious · Not enough data to validate · Other |

### 6.5 Required follow-up by verdict

| Verdict | Required action |
|---|---|
| TP | Contain or escalate per F3; open the investigation case file. |
| BP | Add the narrowest possible exclusion (specific account + host + process + time window), never a broad suppression. Record the authorisation reference. |
| FP: Not malicious | Record the root cause in detection terms (which condition matched and why it was wrong); raise a tuning change for the rule. |
| FP: Not enough data | Record which log source was missing; raise a telemetry gap item. |

### 6.6 Equivalents on other platforms

| Platform | Where the verdict is recorded |
|---|---|
| Microsoft Defender XDR | Classification + Determination |
| Microsoft Sentinel | Closing classification (True positive, Benign positive, False positive, Undetermined) + comment |
| Splunk Enterprise Security | Notable event status + disposition + comment |
| Any ticketing/SOAR | Resolution code + resolution notes |

---

## 7. F2: Pivot & Corroborate

### 7.1 Procedure

| Step | Action | Detail |
|---|---|---|
| **0. Read the detection** | **Custom rule:** re-run the rule's own query over the alert window and read exactly which rows matched. **Vendor alert:** read the evidence, the "what happened" description and the MITRE mapping. | Many false positives are decided here: you see which condition matched. The MITRE mapping also gives you the **stage band** (Section 5). |
| **1. Extract entities** | List every entity: device, IP, account, process/file (with hash), URL, domain, mailbox. | Incident Assets and Evidence tabs. |
| **2. Set the time window** | From the incident's **first activity minus 1 hour** to **last activity plus 1 hour**. Start tight; widen only to look for earlier activity or persistence. | Advanced hunting uses **UTC**. Convert the portal display time before querying. Defender tables use `Timestamp`; Sentinel tables use `TimeGenerated`. |
| **3. Query an independent source** | Corroborate the alert's claim in a table or source that did not generate it. | See 7.2. |
| **4. Answer three questions** | (a) Did it happen? (b) Did it succeed, fail or get blocked? (c) What started it (process, account, parent)? | These feed F1 and F3. |

### 7.2 Pivot map: alert type → where to corroborate

| Alert type | Defender XDR tables | Sentinel tables | Other platforms |
|---|---|---|---|
| Endpoint: process / execution | `DeviceProcessEvents`, `DeviceImageLoadEvents` | `SecurityEvent` (4688), Sysmon (`Event`) | Sysmon Event ID 1, EDR process telemetry |
| Endpoint: network / C2 | `DeviceNetworkEvents` | `CommonSecurityLog` (firewall), `AzureNetworkAnalytics_CL` | Sysmon Event ID 3, firewall/proxy logs |
| Endpoint: file | `DeviceFileEvents` | Sysmon (`Event`) | Sysmon Event ID 11 |
| Identity: on-premises | `IdentityLogonEvents`, `IdentityDirectoryEvents`, `IdentityQueryEvents` | `SecurityEvent` (4624, 4625, 4768, 4769) | Windows Security log |
| Identity: cloud sign-in | `EntraIdSignInEvents`, `IdentityInfo` | `SigninLogs`, `AADNonInteractiveUserSignInLogs` | IdP sign-in logs |
| Email | `EmailEvents`, `EmailUrlInfo`, `UrlClickEvents`, `EmailAttachmentInfo` | `OfficeActivity` | Mail gateway logs |
| Cloud apps / SaaS | `CloudAppEvents` | `OfficeActivity`, `AuditLogs` | CASB / SaaS audit logs |
| Enrichment (any type) | `DeviceInfo`, `IdentityInfo`, `AlertInfo`, `AlertEvidence` | `SecurityAlert`, `ThreatIntelligenceIndicator` | CMDB, threat intelligence platform |

> Use the **Schema** tab in Advanced hunting to confirm table and column names available in your tenant before writing a pivot.

### 7.3 Pivot direction by stage

Stage tells you **which way to spend the F2 timebox**. This is the single biggest lever on time-to-verdict, because it stops you investigating the wrong end of the attack.

| Stage | Direction | What you are proving |
|---|---|---|
| **S1 Approach** | **Forward** | Did the attempt *succeed*? Find the first success after the attempts — the sign-in after the failures, the click after the delivery. If none, the outcome is *blocked/failed* and the clock relaxes. If a success exists, **re-band immediately** and the clock changes under you. |
| **S2 Foothold** | **Forward, then back** | Forward: what will this access reach (data, other identities, admin scope)? Back (secondary): how was the foothold obtained? |
| **S3 Expansion** | **Back & out** | Enumerate everything the identity/host has touched since first activity. By S3 the earlier stages are fact — the question is *scope*, not *whether*. |
| **S4 Objective** | **Back** | Reconstruct the entry and root cause. The impact is already visible; do not spend the timebox re-proving it — spend it on how they got here and what else they reached, **in parallel with containment (§8.6)**. |

### 7.4 Rules

1. **Never classify from the alert title alone.** At least one independent source must support the verdict.
2. **Always bound queries by time and by entity.**
3. **Record the exact queries used** in the case file, so the verdict can be reproduced.
4. **Read patterns, not just hits:** perfectly regular timestamps (for example, starting exactly on the hour) suggest scheduled jobs; regular intervals with small payloads suggest beaconing. Check both before deciding.
5. **Pivot in the direction the stage demands (7.3).** Investigating forward on an S4 alert, or backward on an S1 alert, wastes the timebox on a question the stage has already answered.

---

## 8. F3: The Triage Clock

### 8.1 Asset tiers

| Tier | Description | Lab examples |
|---|---|---|
| **Tier 0** | Identity and control plane | Domain controllers, Entra ID admin accounts, privileged access systems |
| **Tier 1** | Production business systems and sensitive data | Customer-facing servers, databases, file servers holding PII |
| **Tier 2** | Standard user endpoints | Employee workstations and laptops |
| **Tier 3** | Non-production | Dev/test servers, lab machines with no production data |

In Defender XDR, record criticality using critical asset classification (Exposure Management) or device value; otherwise use the CMDB.

### 8.2 Priority matrix

Start from **alert/incident severity × asset tier**:

| Severity ↓ / Tier → | Tier 0 | Tier 1 | Tier 2 | Tier 3 |
|---|---|---|---|---|
| **High** | P1 | P1 | P2 | P3 |
| **Medium** | P1 | P2 | P3 | P4 |
| **Low** | P2 | P3 | P4 | P4 |
| **Informational** | P3 | P4 | P4 | P4 |

**Modifiers** (apply once each, maximum one level up or down in total):

- **Raise one level** if: multi-stage incident, a privileged account is involved, or the activity is still ongoing.
- **Lower one level** if: the activity is confirmed blocked **and** there is no follow-on activity in the window.

> The "late kill-chain stage" modifier from v1.0 has been removed here and is now handled, with more precision, by the stage floor in Section 8.3 — this avoids counting stage twice.

### 8.3 Stage drivers (priority floor + timebox compression)

The attack stage applies **before** the modifiers in 8.2, in two ways: it sets a **priority floor** and it **compresses the verdict timebox**.

| Stage | Priority floor | Verdict timebox | Why |
|---|---|---|---|
| **S1** | matrix as-is | matrix as-is | Dwell time exists; damage not yet done |
| **S2** | ≥ P3 | ×0.75 | Foothold means they'll progress |
| **S3** | ≥ P2 | ×0.5 | Spread is the clock |
| **S4** | ≥ P1 | ×0.5 **+ parallel-contain trigger (§8.6)** | Reversibility asymmetry — waiting costs more than acting |

**How the two levers work:**

- **Priority floor** — take the **more urgent** of the matrix priority and the stage floor. A floor only ever *raises* urgency; it never lowers it. (If the matrix already says P1 and the floor is P3, you stay P1.)
- **Timebox multiplier** — applies to the *"Verdict or escalate within"* column of 8.4 only. Acknowledge times are already tight and are **not** compressed. Round down to a practical value.

**Reading each stage in full:**

**S1 — Approach (matrix as-is; dwell time exists).**
An S1 alert describes an *attempt* or a *delivery*, not a confirmed foothold — a blocked sign-in flood, a phishing email that landed, a port scan, a failed credential-stuffing run. The attacker has not demonstrably achieved anything inside the estate, so **realized impact is still zero**; the alert's value is as early warning. You therefore run the standard matrix clock: you are racing *progression*, not damage. The failure mode to avoid cuts both ways — do not P1 every failed login, but do not close it as "blocked = benign" either (Rule 6.3.1: blocked is still a TP, outcome = blocked). The one thing that collapses S1 into a higher band instantly is a **success found in the forward pivot** (the sign-in after the failures, the click after the delivery); at that point you re-band and the clock changes under you.

**S2 — Foothold (floor ≥ P3; timebox ×0.75; they'll progress).**
S2 means the attacker now holds *something* — a token, a session, a persistence mechanism, a set of credentials, or code execution. Even when it looks low-impact in isolation (one OAuth grant, a single persistence key), the base rate of an attacker voluntarily stopping after gaining a foothold is close to zero: a foothold is held in order to be used. So you set a **floor** — never let a confirmed foothold sit at P4 on a slow clock just because the asset tier is low, because credential access on a Tier 2 laptop is the beachhead for Tier 0 — and you shave the timebox modestly (×0.75) to reflect that the window to catch them *before* expansion is finite but not yet critical. The dominant risk at S2 is being **under-prioritised**, not being investigated too slowly, which is why the floor matters more than the multiplier here.

**S3 — Expansion (floor ≥ P2; timebox ×0.5; spread is the clock).**
S3 is discovery, lateral movement and collection — the attacker is converting one foothold into many, or staging data to take. The dominant risk is now **blast radius**: every hour of dwell adds hosts, identities and data to the scope, and the cost of containment and recovery scales with it. The clock is no longer "will they progress" (S2) but "how far have they already spread while this sat in the queue" — so you halve the timebox and floor at P2. The pivot flips decisively to **back-and-out** (7.3): by S3 the earlier stages are already fact, so you enumerate everything touched since first activity rather than re-proving the compromise. This is the last band where containment is still mostly about **prevention** (stop the spread) rather than damage control.

**S4 — Objective (floor ≥ P1; timebox ×0.5 + parallel-contain; reversibility asymmetry).**
S4 is command-and-control, exfiltration and impact — the attacker is acting on objectives, so **realized impact is non-zero and climbing** (data leaving, files encrypting, mailboxes draining). Two things change. First, priority floors at **P1 regardless of asset tier**, because at S4 the harm *is* the event, not the asset's static criticality. Second — the structural change — you stop treating containment as something that *follows* the verdict. The justification is **reversibility asymmetry**: containing a session that turns out benign costs minutes (a user re-authenticates, a device comes back online), while *not* containing a live malicious session while you finish confirming risks irreversible loss. When one side of a decision is cheap-and-reversible and the other is expensive-and-irreversible, you act on the cheap side under uncertainty. So F2 and containment run **in parallel** (§8.6): you revoke/isolate now and keep investigating scope and root cause. The timebox halves not to rush the verdict but because the verdict is no longer the gate on the *first* containment action. The verdict discipline still applies afterward — you still prove TP vs BP and record it; parallel-contain changes the **sequencing of the action**, not the requirement to reach a verdict.

**Worked examples of the multiplier** (base times from 8.4):

| Case | Base verdict box | Stage | Compressed box |
|---|---|---|---|
| Suspicious sign-in on privileged acct (P2) + lateral movement (S3) | 2 h | ×0.5 | **1 h** |
| New inbox rule on a Tier 2 mailbox (P3) + foothold (S2) | 8 h | ×0.75 | **6 h** |
| Cloud bulk exfil, DR-04 (matrix P2) + objective (S4) | 2 h → floor P1 = 30 min | ×0.5 | **15 min**, parallel-contain fires |

### 8.4 SLA timebox (lab defaults)

| Priority | Acknowledge within | Verdict or escalate within | Example |
|---|---|---|---|
| **P1** | 15 min | 30 min | Active C2 on a production server |
| **P2** | 30 min | 2 h | Suspicious sign-in on a privileged account |
| **P3** | 4 h | 8 h | Unwanted software on a workstation |
| **P4** | 1 business day | 3 business days | Informational alert on a test box |

> These values are lab defaults. Real SLA targets are set by each organisation's policy or each MSSP client contract; adjust this table rather than the method. The **"Verdict or escalate within"** column is the one the stage multiplier (8.3) compresses.

### 8.5 Escalate-or-close rules

1. **Escalate on uncertainty, close only on evidence.**
2. **"FP: Not enough data to validate" may only be used for P3/P4 on Tier 2/3 assets.** For P1/P2 or Tier 0/1, missing data means **escalate as a suspected true positive**.
3. **If the timebox expires without a verdict, escalate.** Do not extend the timebox silently.
4. **Re-run the priority matrix after F1.** A confirmed TP on a Tier 0/1 asset is P1 regardless of the initial priority.
5. **A stage floor never relaxes after the fact.** If the stage was re-banded upward during F2 (a success found on an S1 alert), the higher floor and compressed timebox apply from the moment of re-banding, not retrospectively.

### 8.6 Parallel containment (S4 / ongoing)

This is the only point at which this SOP authorises action before a finalised verdict. It fires when **either** of these holds, and the activity is not yet shown to be authorised:

- the incident stage is **S4 (Objective)**, or
- the outcome is **Ongoing** at any stage (an actively-used foothold behaves like S4 for this trigger).

When it fires:

1. **Contain in parallel with F2.** Take the reversible containment actions immediately — revoke sessions, disable the account, isolate the device, block the IP/URL — and continue the investigation to confirm scope and root cause.
2. **Do not gate the first action on proving the session is live.** You cannot prove an idle-but-valid token exists from logs; recent **non-interactive sign-ins** (token refreshes) and fresh `CloudAppEvents` activity indicate ongoing use, but their *absence* does not prove the session is dead. On a confirmed-malicious session, **revoke regardless** — the liveness check informs urgency, not whether you act.
3. **Attribute, then revoke all sessions for the identity.** Track activity by `AccountObjectId` (the identity) and, where present, `SessionId` (the specific session) for attribution — but revocation in Entra/Defender is all-sessions-per-user, so the SessionId is not required to contain.
4. **Record what was contained, when, and on what evidence,** so the parallel action is auditable even if the final verdict lands as benign positive.

> Parallel containment is a *sequencing* decision, not a skip. F1 still runs to a recorded verdict; this section only moves the first reversible action ahead of it.

---

## 9. Closing note standard

Every resolved alert or incident carries a comment in this format:

```
VERDICT: <True positive | Informational, expected activity | False positive> / <Determination>
OUTCOME: <Succeeded | Blocked | Failed | Ongoing | N/A>
STAGE: <S1–S4, latest band present> → pivot <forward|backward>; parallel-contain <Y/N>
PRIORITY: <P1–P4> (Severity <x> × Tier <n>, stage floor <Sx→Pn>, modifiers: <list or none>)
EVIDENCE: <independent source(s) and key finding, one line each>
ROOT CAUSE / AUTHORISATION: <for FP: what the rule matched and why; for BP: ticket/schedule reference>
FOLLOW-UP: <tuning change | exclusion | telemetry gap | escalated to Tier 2/IR | none>
METHOD: SOP-001 v1.1 (F1, F2, F3 + attack-stage lens)
```

---

## 10. References

- Microsoft Learn: Incident resource type (classification and determination values)
- Microsoft Learn: Manage incidents in Microsoft Defender
- Microsoft Learn: Advanced hunting schema reference
- Microsoft Learn: Advanced hunting with Microsoft Sentinel data in the Defender portal
- MITRE ATT&CK (tactics used for stage banding): https://attack.mitre.org

---

## Revision history

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-11-22 | Vince-SecOperations | Initial release: F1 Verdict Test, F2 Pivot & Corroborate, F3 Triage Clock |
| 1.1 | 2026-12-11 | Vince-SecOperations | Added the attack-stage lens (S1–S4): stage model (§5), pivot direction by stage (§7.3), stage drivers — priority floor + timebox compression (§8.3), parallel containment (§8.6), and a STAGE line in the closing note. Removed the "late kill-chain stage" modifier from §8.2 (now handled by the §8.3 floor). Renumbered F1/F2/F3 to §6/§7/§8; updated internal cross-references. |
