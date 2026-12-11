# SOP-001: Alert and Incident Triage

| Field | Value |
|---|---|
| **SOP ID** | SOP-001 |
| **Title** | Alert and Incident Triage: Verdict, Corroboration, Stage and Prioritisation |
| **Version** | 1.3 |
| **Status** | Active |
| **Owner** | Vince-SecOperations |
| **Effective date** | 2026-12-11 |
| **Next review** | 2027-06-11 |
| **Primary platform** | Microsoft Defender XDR (unified portal, with Microsoft Sentinel) |
| **Applies to** | Any SIEM/XDR platform (see the platform mapping tables) |
| **Followed by** | [SOP-002: Containment](SOP-002-Containment.md) |

---

## 1. Purpose

This SOP defines one repeatable method for triaging every alert and incident in this lab and in every case file in this repository. It answers three questions in a fixed, defensible way:

| Framework | Question it answers | Output |
|---|---|---|
| **F1: The Verdict Test** | *What is it?* | Classification + determination |
| **F2: Pivot & Corroborate** | *Is it real, and is it still happening?* | Independent evidence; confirmed stage; liveness and access-path status |
| **F3: The Triage Clock** | *How fast, and who decides?* | Priority, SLA timebox, escalate / close / contain decision |

### 1.1 The four judgements — never merge them

Most bad triage decisions come from blending separate questions into one. This SOP keeps four judgements apart. Each one drives a different decision, and none of them can stand in for another.

| Judgement | Question | Answered by | It decides | It never decides |
|---|---|---|---|---|
| **Stage** | How far did the attacker get? | Alert's MITRE tactic, *claimed* at intake and *confirmed* in F2 (§5) | Priority floor, timebox, pivot direction | The verdict |
| **Authorisation** | Was it approved? | F1 Q2: records, evidence or the accountable owner (§6.4) | The verdict (TP vs BP) | How fast you move |
| **Liveness** | Is it happening now? | F2 liveness check (§7.4) | **Whether** you may contain before the verdict | The verdict |
| **Access path** | Can they still get in? | F2 access-path check (§7.4) | **Whether** containment is needed at all | The verdict |

> **In one line:** stage sets the speed, authorisation sets the verdict, liveness sets the order, and the access path decides whether you contain.

## 2. Scope

- **In scope:** vendor alerts, custom detection rules, correlated incidents (multi-alert), and alerts from any connected source (endpoint, identity, email, cloud apps, network).
- **Out of scope:** full forensic investigation, containment execution and post-incident review. Containment is executed under SOP-002. This SOP decides **when** containment may start, including the two cases where it starts before or without a finalised verdict (§8.6): live activity, and historic S3/S4 activity with an open access path at timebox expiry.

## 3. Definitions

| Term | Definition |
|---|---|
| **Alert** | A signal that a detection rule's logic matched data. It is a hypothesis, not a fact. Its MITRE tactic tag is part of that hypothesis. |
| **Incident** | A container of correlated alerts and entities describing one suspected attack story. Triage the story, not just the top alert. |
| **True positive (TP)** | The activity the alert describes happened, and it was not authorised. |
| **Benign positive (BP)** | The activity the alert describes happened, but it was expected or authorised. In Defender XDR this is *Informational, expected activity*. |
| **False positive (FP)** | The activity the alert describes did not happen as claimed: the detection misread normal activity. |
| **Suspected TP (authorisation pending)** | A working **status**, not a classification: Q1 is confirmed (it happened) but Q2 (was it authorised?) is not yet resolved (§6.5). |
| **Outcome** | Whether malicious activity succeeded, was blocked or failed. **Outcome affects severity and response, never the verdict.** |
| **Attack stage (S1–S4)** | The band of the alert's MITRE ATT&CK tactic along the attack lifecycle (§5). **Drives the clock and the pivot direction, never the verdict.** |
| **Claimed stage** | The stage implied by the alert's own MITRE mapping at intake. Used to start the clock. |
| **Confirmed stage** | The stage the corroborated evidence supports after F2. Used for every later decision. |
| **Live (Ongoing)** | Attacker-attributed activity is observed **after the last activity captured by the alert**, up to the time of the check: sign-ins, token refreshes, app or API actions, process or network activity. Re-checked at every decision point. |
| **Historic** | No attacker-attributed activity since the last activity captured by the alert. **Historic is not harmless**: the access path may still be open. |
| **Access path** | Any means by which the attacker can still act: a known password or credential, a valid session or refresh token, an attacker-created mechanism (authentication method, OAuth grant, app credential, mailbox rule or forwarding), or a device foothold. It is **open** unless the specific mechanism is shown reset, revoked or removed *after* the attacker's last activity. |
| **Authorisation check (Track A)** | Resolving F1 Q2 against authorisation records and, where required, the accountable owner (§6.4). Started at intake, in parallel with F2. |
| **Parallel containment** | Containment started before F1 is finalised because the activity is **live** (§8.6). Executed under SOP-002. |
| **Realized impact** | Harm that has already occurred (data exfiltrated, files encrypted). Distinct from **potential impact**, the harm the asset *could* suffer. |
| **Scope of compromise** | The identities, hosts, applications and data the attacker has reached. (SOP-002 uses *blast radius* only for the impact of a containment action.) |
| **Data-exposure awareness time** | The UTC time the SOC first had reasonable grounds to believe data left organisational control. Recorded because regulatory notification clocks may run from it. |
| **Independent source** | A data source other than the one that generated the alert. |
| **Asset tier** | The business criticality of the affected asset (§8.1). |

---

## 4. Run order

The three frameworks are numbered by the question they answer. They are **run** in this order. The steps overlap in time: Track A runs during F2, and F2 continues after containment starts.

```
1. F3 – Start the clock     → read the CLAIMED stage (§5) + severity × asset tier;
                               set priority, stage floor and timebox (§8.2–8.4).
                               Launch TRACK A, the authorisation check (§6.4), NOW:
                               a human reply is the slowest dependency, so it starts first.
2. F2 – Pivot & Corroborate → confirm the activity (Q1) in an independent source;
                               CONFIRM or re-band the stage; pivot in the stage's direction;
                               check LIVENESS and ACCESS PATH (§7.4).
3. F1 – Verdict Test        → Q1 from F2, Q2 from Track A; classify, or hold as
                               "Suspected TP (authorisation pending)" (§6.5).
4. F3 – Decide              → re-prioritise; then close, escalate, or hand to SOP-002:
                               live → contain now; historic + open access path → scope first,
                               contain at the earliest trigger or at timebox expiry (§8.6).
```

### 4.1 Analyst quick card

```
READ     What does the alert claim? Read the evidence rows, not the title.
         Tactic → CLAIMED stage.
CLOCK    Severity × tier → priority. Apply the stage floor. Write the deadline in UTC.
ASK      Start Track A now: check records first, then contact the owner out of band.
PROVE    F2: Did it happen? What stage is it really? Is it LIVE? Is the ACCESS PATH open?
DECIDE   Live and not shown authorised      → contain now (SOP-002).
         Historic and access path open      → scope first; contain at the first trigger
                                              or at the deadline, whichever comes first.
         Access path proven closed          → no containment; verify and move to scoping.
VERDICT  Classify when Q2 resolves. Until then: Suspected TP (authorisation pending).
RECORD   Closing note (§9).
```

---

## 5. The attack-stage lens

### 5.1 Why stage is separate from verdict

F1 answers *what the activity is*. That does not change with how far the attacker has got: a bulk download is a bulk download whether it is the attacker's first act or their last. What **does** change with depth is (a) how much time you have before harm is realized, and (b) which direction you should spend that time looking. Keeping stage out of F1 is what stops the method fracturing into a different flowchart for every alert type — the verdict logic stays universal, and the stage lens makes it scenario-aware.

**Governing rule:** *Stage affects the clock and the pivot direction, never the verdict.*

Stage also does **not** decide whether to contain before the verdict. That is liveness (§8.6). A completed exfiltration from two days ago and an exfiltration running right now are both S4; they are handled in a different order.

### 5.2 The stage model

| Band | ATT&CK tactics | Meaning | Dwell posture |
|---|---|---|---|
| **S1 Approach** | Reconnaissance, Resource Development, Initial Access, phishing *delivery* | At the door; a foothold is not yet proven | Most time. Hunt **forward** for success |
| **S2 Foothold** | Execution, Persistence, Privilege Escalation, Defense Evasion, **Credential Access** | Inside; establishing control | Compress. Scope the access gained |
| **S3 Expansion** | Discovery, Lateral Movement, Collection | Converting one foothold into many; staging data | Compress hard. Contain live spread |
| **S4 Objective** | **Command & Control, Exfiltration, Impact** | Acting on objectives; harm occurring or done | Minimal. **Contain now if live; scope first if historic** (§8.6) |

### 5.3 Claimed stage versus confirmed stage

The stage is read **twice**, in the same way severity is:

1. **At intake (F3 start), read the claimed stage** from the alert's MITRE mapping. You need it to set the clock; you cannot wait for F2 to tell you how fast to run F2.
2. **In F2, confirm or re-band it** from the evidence. The tactic tag is part of the alert's hypothesis and can be wrong in either direction.

| Re-band | Example |
|---|---|
| **Up** | An S1 phishing delivery becomes S2 when F2 finds a successful sign-in after the click. |
| **Down** | A vendor "exfiltration" alert becomes S3 when F2 shows the data was staged but never left organisational control. |
| **Confirm** | A rule mapped to T1530 (Data from Cloud Storage, Collection = S3) and T1567 (Exfiltration = S4). It is S4 **because F2 shows the files were downloaded to an external host the organisation does not own**, not because of the tag. The same downloads to a corporate device would be collection (S3). |

From the moment of re-banding, the new floor and timebox apply (§8.5 rule 5).

### 5.4 Incident stage rule

When the alerts in an incident span several bands, the incident's stage is the **latest corroborated band** — the attacker is *at least* that far along. One confirmed S4 alert makes the whole incident an S4 clock, even if it is surrounded by S1 noise. A claimed band that F2 cannot corroborate does not set the incident stage.

### 5.5 The lens applied across diverse alert types

| Example alert | Band | Pivot direction |
|---|---|---|
| Failed MFA flood / password spray (blocked) | S1 | **Forward** — did any attempt succeed? |
| Phishing email delivered to inbox | S1 | **Forward** — was the URL clicked? did a sign-in follow? |
| Risky sign-in succeeded / new device-code authentication | S2 | **Forward + back** — what did the session reach; how was it obtained |
| New OAuth consent grant / new inbox-forwarding rule | S2 | **Back** — who granted it, when; **forward** — what it can exfiltrate |
| Mass resource enumeration / impossible travel across many apps | S3 | **Back & out** — full scope of what the identity has touched |
| Cloud bulk download to an external host (e.g. DR-04) | S4 | **Back** — root cause; contain now if live, scope first if historic |
| Mass delete, encryption, or high-volume external auto-forwarding | S4 | **Back** — contain now if live, scope first if historic |

---

## 6. F1: The Verdict Test

### 6.1 Decision questions (always in this order)

| # | Question | Answer | Verdict |
|---|---|---|---|
| Q1 | Did the activity the alert describes actually happen, confirmed in an **independent source** (F2)? | **No**: the detection misread normal activity | **False positive: Not malicious** |
| | | **Cannot tell**: telemetry is missing or insufficient | **False positive: Not enough data to validate**, *only if §8.5 allows it*; otherwise **escalate** |
| Q2 | It happened. Was it **expected or authorised**? Resolved through the authorisation check (§6.4). | **Yes**, with proof that matches the activity | **Informational, expected activity** |
| | | **Pending**: not yet resolved | **Suspected TP (authorisation pending)** — a status, not a classification (§6.5). Resolve by the timebox; containment per §8.6. |
| Q3 | It happened, and it was **not authorised**. | — | **True positive** |

### 6.2 Decision flow

```mermaid
flowchart TD
    A["Alert / incident received"] --> B{"Q1: Did the described activity happen?<br/>(confirmed in an independent source)"}
    B -- "No: detection misread normal activity" --> FP["False positive<br/>Not malicious<br/>→ tune the detection"]
    B -- "Cannot tell" --> C{"Does §8.5 allow closing?"}
    C -- "Yes" --> FPD["False positive<br/>Not enough data to validate<br/>→ log the telemetry gap"]
    C -- "No" --> ESC["Escalate as suspected TP"]
    B -- "Yes" --> D{"Q2: Expected or authorised?<br/>(authorisation check, §6.4)"}
    D -- "Yes, proof matches" --> BP["Informational, expected activity<br/>→ narrow tuning or exclusion"]
    D -- "Pending" --> PEND["Suspected TP (authorisation pending)<br/>→ containment per §8.6<br/>→ resolve Q2 by the deadline (§6.4)"]
    PEND --> D
    D -- "No" --> TP["True positive<br/>→ contain / escalate per F3"]
```

### 6.3 Rules

1. **Classification measures the detection; outcome measures the impact.** A blocked command-and-control connection is still a **true positive**. Record "blocked" as the outcome, not as a reason to close.
2. **"No evidence found" is not "false positive."** You must either show the benign root cause (FP: Not malicious) or state the telemetry gap (FP: Not enough data to validate).
3. **Benign positives require proof of authorisation** (ticket, schedule, owner confirmation) that matches the observed activity — not an assumption. The burden of proof sits on authorisation, not on malice.
4. **Triage the incident, not only the alert.** Order alerts chronologically by first activity. One true positive alert inside an incident makes the incident a true positive.
5. **Stage affects the clock and the pivot direction, never the verdict.** Band the alert's MITRE tactic (S1–S4, §5); the incident's stage is the latest corroborated band. A confirmed S4 exfiltration can still be a benign positive if authorisation is proven.
6. **The authorisation check is how Q2 is answered.** There is no true positive without Q2 resolved — but Q2 is not always resolved by a person replying (§6.4).
7. **Silence is not evidence; a missing required record is.** An owner who has not replied tells you nothing. An approval record that governance requires, and that does not exist, tells you the activity was not approved (§6.4).

### 6.4 Resolving Q2 — the authorisation check (Track A)

Start Track A at intake (§4), not after F2. Q2 can be resolved by three routes:

| Route | Examples | Who / speed |
|---|---|---|
| **Records** | Change ticket, maintenance window, pentest or red-team schedule, approved automation or app registration, known line-of-business application | Analyst — minutes |
| **Evidence rules out any legitimate reason** | Credential dumping on a domain controller outside a test window; mass encryption; an authentication method registered from attacker infrastructure | Analyst — minutes |
| **The accountable person** | Account owner, application/data owner, or the user's manager confirms or denies | Slowest — start first |

**When the person is required.** Ask the person whenever the activity has a **legitimate twin** — something an authorised process could also produce: scripts or automation from cloud hosts, administrative actions, bulk data movement, sign-ins from a new country while travelling. In those cases the evidence shows *unusual*; only authorisation shows *malicious*.

**Who to ask, and how.**

- Contact the account owner, application owner or data owner through a **verified out-of-band channel** (phone, in person) — never the potentially compromised mailbox, Teams session or shared document.
- If the user themselves could be the actor (insider data theft is a credible hypothesis), ask the **manager or data owner**, not the user. Asking a suspect "was this you?" warns them.
- Ask about the **exact activity**: *"Did you, or an approved process, run <action> from <source> at <time UTC> against <target>?"* — not "have you signed in recently?"
- An answer counts only if it **matches** the actor, source, target, time and volume. "Yes, I sometimes run scripts" does not authorise this script from this IP at this time.

**When the deadline arrives and Q2 is still pending:**

| Situation | Q2 result | Action |
|---|---|---|
| Governance **requires** a record for this kind of activity (scripted access from a cloud host, app consent, admin change, bulk export) and **none exists**; Q1 confirmed | **Not authorised** | Classify **True positive**. Comment: *"No authorisation record exists; owner unreachable as of <UTC>."* Reclassify and reconcile if proof appears later. |
| No record would normally exist (a user opening their own files, a routine sign-in), and the owner has not replied | **Unresolved** | Do **not** classify on silence. Escalate as **suspected TP** (§8.5). Containment follows §8.6. |

### 6.5 Recording a pending verdict in Defender XDR

| While Q2 is pending | When Q2 resolves | If later evidence changes the answer |
|---|---|---|
| Status **In progress**, assigned to you. Leave **Classification** unset. Add tags `SuspectedTP` and `AuthPending` (and `PrecautionaryContainment` if you have acted). Comment the Track A contact, channel and time asked (UTC). | Set **Classification** and **Determination** (§6.6). Remove `AuthPending`. Add the closing note (§9). | Update Classification and Determination, add a comment explaining the new evidence, and reconcile any containment (SOP-002 §8.4). Changing a classification on new evidence is expected and auditable; classifying TP from the alert title is not. |

### 6.6 Defender XDR field mapping

| Verdict | Classification | Determination options |
|---|---|---|
| TP | True positive | Multistage attack · Malicious user activity · Compromised account · Malware · Phishing · Unwanted software · Other |
| BP | Informational, expected activity | Security test · Line-of-business application · Confirmed activity · Other |
| FP | False positive | Not malicious · Not enough data to validate · Other |

### 6.7 Required follow-up by verdict

| Verdict | Required action |
|---|---|
| TP | Contain or escalate per F3 and SOP-002; open the investigation case file. |
| Suspected TP (authorisation pending) | Hold **In progress** with the deadline recorded; containment per §8.6 and SOP-002; resolve Q2 per §6.4. |
| BP | Add the narrowest possible exclusion (specific account + host + process + time window), never a broad suppression. Record the authorisation reference. |
| FP: Not malicious | Record the root cause in detection terms (which condition matched and why it was wrong); raise a tuning change for the rule. |
| FP: Not enough data | Record which log source was missing; raise a telemetry gap item. |

### 6.8 Equivalents on other platforms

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
| **0. Read the detection** | **Custom rule:** re-run the rule's own query over the alert window and read exactly which rows matched. **Vendor alert:** read the evidence, the "what happened" description and the MITRE mapping. | Many false positives are decided here: you see which condition matched. The MITRE mapping gives the **claimed stage** (§5.3). |
| **1. Extract entities** | List every entity: device, IP, account (`AccountObjectId`), process/file (with hash), URL, domain, mailbox. | Incident Assets and Evidence tabs. |
| **2. Set the time window** | From the incident's **first activity minus 1 hour** to **last activity plus 1 hour**. Start tight; widen only to look for earlier activity or persistence. Liveness checks (step 5) run from the alert's last activity **to now**. | Advanced hunting uses **UTC**. Convert the portal display time before querying. Defender tables use `Timestamp`; Sentinel tables use `TimeGenerated`. |
| **3. Query an independent source** | Corroborate the alert's claim in a table or source that did not generate it. | See 7.2. |
| **4. Answer three questions** | (a) Did it happen? (b) Did it succeed, fail or get blocked? (c) What started it (process, account, parent)? | These feed F1 and F3. |
| **5. Confirm stage, liveness and access path** | Confirm or re-band the stage (§5.3). Check whether the activity is live and whether the access path is open (§7.4). | These feed the §8.6 containment decision. |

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
| **S4 Objective** | **Back** | Reconstruct the entry, root cause and any persistence. The impact is already visible; do not spend the timebox re-proving it. If live, this runs in parallel with containment; if historic, the persistence findings feed one coordinated containment window (§8.6). |

### 7.4 Liveness and access-path checks

Run both checks before the containment decision, and re-run the liveness check at each later decision point. The two checks answer different questions: **liveness** says whether to act *before* the verdict; the **access path** says whether containment is needed *at all*.

**Liveness — is attacker activity continuing after the alert?**

```kql
// LIVENESS (identity): attacker-attributed sign-ins after the alert's last activity.
// Non-interactive rows are token refreshes: a session still being used.
let alert_last   = datetime(YYYY-MM-DD HH:MM:SS);   // last activity captured by the alert (UTC)
let account_id   = "<AccountObjectId>";
let attacker_ips = dynamic(["x.x.x.x"]);
EntraIdSignInEvents
| where Timestamp > alert_last
| where AccountObjectId == account_id
| where set_has_element(attacker_ips, IPAddress)
| summarize Events = count(), Successes = countif(ErrorCode == 0),
            First = min(Timestamp), Last = max(Timestamp)
    by IPAddress, LogonType, Application, UserAgent
| order by Last desc
```

```kql
// LIVENESS (cloud activity): actions by the identity or from attacker sources after the alert.
let alert_last   = datetime(YYYY-MM-DD HH:MM:SS);
let account_id   = "<AccountObjectId>";
let attacker_ips = dynamic(["x.x.x.x"]);
CloudAppEvents
| where Timestamp > alert_last
| where AccountObjectId == account_id or set_has_element(attacker_ips, IPAddress)
| summarize Events = count(), Actions = make_set(ActionType, 20),
            First = min(Timestamp), Last = max(Timestamp)
    by AccountObjectId, IPAddress
| order by Last desc
```

Also **re-run the triggering rule** from the alert's last activity to now. For endpoints, use `DeviceProcessEvents` and `DeviceNetworkEvents` for the device and IOCs over the same window. If the attacker may have changed source, drop the IP filter and compare every event against the user's known sources, devices and user agents.

- **Any attacker-attributed row** → **Live**.
- **No rows** → **Historic**. This proves *"not active now"* — it never proves *"locked out"*. An idle refresh token or a known password produces no events until it is used.

**Access path — can the attacker still act?** Check each mechanism the attacker held or could have created:

| Mechanism | Open if | Where to check |
|---|---|---|
| Known password / credential | Not reset after the attacker's last activity | Entra user properties; Entra audit logs |
| Session / refresh token | Sessions not revoked after the attacker's last activity | Entra audit logs; non-interactive sign-ins |
| Attacker-added authentication method | A method registered during the attack window is still present | Entra user → Authentication methods; Entra audit logs |
| OAuth grant / app credential | A consent or credential added during the window is still present | Enterprise applications → Permissions; `CloudAppEvents` / `AuditLogs` (`Consent to application.`) |
| Mailbox rule / forwarding / delegate | Still present | `CloudAppEvents` (`New-InboxRule`, `Set-InboxRule`, `Set-Mailbox`); Exchange admin center |
| Device foothold | Device not isolated or remediated | Defender device page; Action Center |

The access path is **proven closed** only when every relevant mechanism was reset, revoked or removed **after** the attacker's last activity, and that change is verified (for example, automatic attack disruption has already revoked the sessions and disabled the account, or the password was changed and sessions revoked since). Otherwise treat it as **open**. Confirm audit operation names in your tenant before relying on them.

### 7.5 Rules

1. **Never classify from the alert title alone.** At least one independent source must support the verdict.
2. **Always bound queries by time and by entity.**
3. **Record the exact queries used** in the case file, so the verdict can be reproduced.
4. **Read patterns, not just hits:** perfectly regular timestamps (for example, starting exactly on the hour) suggest scheduled jobs; regular intervals with small payloads suggest beaconing. Check both before deciding.
5. **Pivot in the direction the stage demands (7.3).** Investigating forward on an S4 alert, or backward on an S1 alert, wastes the timebox on a question the stage has already answered.
6. **Absence of activity proves "not live", never "path closed".** Do not record an access path as closed because nothing happened.

---

## 8. F3: The Triage Clock

### 8.1 Asset tiers

| Tier | Description | Lab examples |
|---|---|---|
| **Tier 0** | Identity and control plane | Domain controllers, Entra ID admin accounts, privileged access systems |
| **Tier 1** | Production business systems and sensitive data | Customer-facing servers, databases, file servers holding PII |
| **Tier 2** | Standard user endpoints and accounts | Employee workstations, laptops and standard user identities |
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

- **Raise one level** if: multi-stage incident, a privileged account is involved, or the activity is live.
- **Lower one level** if: the activity is confirmed blocked **and** there is no follow-on activity in the window.

> Stage is handled by the floor in §8.3, not by a modifier, so it is never counted twice.

### 8.3 Stage drivers (priority floor + timebox compression)

The confirmed stage applies **before** the modifiers in 8.2. At intake, use the claimed stage; if F2 re-bands it, recalculate (§8.5 rule 5).

| Stage | Priority floor | Verdict timebox | Why |
|---|---|---|---|
| **S1** | matrix as-is | matrix as-is | Dwell time exists; damage not yet done |
| **S2** | ≥ P3 | ×0.75 | A foothold means they will progress |
| **S3** | ≥ P2 | ×0.5 | Spread is the clock |
| **S4** | ≥ P1 | ×0.5 | Harm is realized. **Live:** contain now. **Historic:** scope first; contain by the deadline if the access path is open (§8.6) |

**How the two levers work:**

- **Priority floor** — take the **more urgent** of the matrix priority and the stage floor. A floor only ever *raises* urgency; it never lowers it. (If the matrix already says P1 and the floor is P3, you stay P1.)
- **Timebox multiplier** — applies to the *"Verdict or escalate within"* column of 8.4 only. Acknowledge times are already tight and are **not** compressed. Round down to a practical value.

**Reading each stage in full:**

**S1 — Approach (matrix as-is; dwell time exists).**
An S1 alert describes an *attempt* or a *delivery*, not a confirmed foothold — a blocked sign-in flood, a phishing email that landed, a port scan, a failed credential-stuffing run. The attacker has not demonstrably achieved anything inside the estate, so **realized impact is still zero**; the alert's value is as early warning. You therefore run the standard matrix clock: you are racing *progression*, not damage. The failure mode to avoid cuts both ways — do not P1 every failed login, but do not close it as "blocked = benign" either (Rule 6.3.1: blocked is still a TP, outcome = blocked). The one thing that collapses S1 into a higher band instantly is a **success found in the forward pivot** (the sign-in after the failures, the click after the delivery); at that point you re-band and the clock changes under you.

**S2 — Foothold (floor ≥ P3; timebox ×0.75; they will progress).**
S2 means the attacker now holds *something* — a token, a session, a persistence mechanism, a set of credentials, or code execution. Even when it looks low-impact in isolation (one OAuth grant, a single persistence key), the base rate of an attacker voluntarily stopping after gaining a foothold is close to zero: a foothold is held in order to be used. So you set a **floor** — never let a confirmed foothold sit at P4 on a slow clock just because the asset tier is low, because credential access on a Tier 2 laptop is the beachhead for Tier 0 — and you shave the timebox modestly (×0.75). The dominant risk at S2 is being **under-prioritised**, not being investigated too slowly, which is why the floor matters more than the multiplier here.

**S3 — Expansion (floor ≥ P2; timebox ×0.5; spread is the clock).**
S3 is discovery, lateral movement and collection — the attacker is converting one foothold into many, or staging data to take. The dominant risk is the growing **scope of compromise**: every hour of dwell adds hosts, identities and data, and the cost of containment and recovery scales with it. The clock is no longer "will they progress" (S2) but "how far have they already spread while this sat in the queue" — so you halve the timebox and floor at P2. The pivot flips to **back-and-out** (7.3). If spread is live, contain the spreading path now (§8.6); if it is historic, scope first so containment closes every path at once.

**S4 — Objective (floor ≥ P1; timebox ×0.5).**
S4 is command-and-control, exfiltration and impact: the attacker has acted on objectives, so **realized impact is non-zero**. Priority floors at **P1 regardless of asset tier**, because the harm is the event, not the asset's static criticality. What happens next depends on **liveness**, not on the stage:

- **Live S4** — exfiltration still running, encryption in progress, C2 beaconing now. **Reversibility asymmetry** applies with full force: containing activity that turns out authorised costs minutes (a user signs in again, a device is released), while every minute of waiting adds irreversible harm. When one side of a decision is cheap and reversible and the other is permanent, act on the cheap side under uncertainty. **Contain now**, in parallel with F2 and Track A (§8.6).
- **Historic S4** — the objective completed and nothing has happened since. Containing now does not un-send a file. It is still **P1**, for two reasons: the access path is usually still open (idle is not locked out), and where personal or regulated data has left organisational control, regulatory notification clocks may already be running from the moment of awareness — for example, under UK GDPR a reportable personal data breach must be reported to the ICO without undue delay and, where feasible, within 72 hours of becoming aware of it. So **scope first** — find any attacker persistence so one coordinated window closes every path — with Track A running, and contain at the earliest trigger or when the timebox expires. Never later.

In both cases the verdict discipline is unchanged: you still resolve Q2 and record the classification. Containment before the verdict changes the **sequence of the action**, not the requirement to reach a verdict.

**Worked examples of the multiplier** (base times from 8.4):

| Case | Base verdict box | Stage | Compressed box |
|---|---|---|---|
| Suspicious sign-in on privileged account (P2) + live lateral movement (S3) | 2 h | ×0.5 | **1 h**; contain the spreading path now |
| New inbox rule on a Tier 2 mailbox (P3) + foothold (S2) | 8 h | ×0.75 | **6 h** |
| Cloud bulk download to external host, DR-04 (Medium × Tier 2 = P3) + objective (S4) | P3 → floor P1 = 30 min | ×0.5 | **15 min**. Historic: scope first; contain at the first trigger or at 15 min |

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
6. **Q2 still pending at the deadline:** resolve it per §6.4 (a missing required record means not authorised) or escalate as suspected TP. **Never close as benign positive without proof.**
7. **Record the data-exposure awareness time** (UTC) as soon as F2 shows data left organisational control, and notify the DPO / legal / privacy function per SOP-002 §12. The SOC records the time; the notification decision belongs to them.
8. **Escalation runs in parallel; it never pauses the work.** Escalate for any of three reasons: (a) **priority** — every P1 is notified to the IR lead / incident commander at acknowledgement (SOP-002 §12); (b) **authority** — a containment action you need is above your level in the SOP-002 §7 authority matrix; (c) **time** — the timebox expires without a verdict (rule 3). Keep scoping while you wait. Hold back only the specific action that needs approval, never the actions you are already authorised to take.

### 8.6 Containment before or without a finalised verdict (the parallel-containment trigger)

Two F2 facts decide this (§7.4): **liveness** decides *when*, and the **access path** decides *whether*. Stage does not decide it.

| | **Access path open / cannot be ruled out** | **Access path proven closed** |
|---|---|---|
| **Live** | **Contain now — the parallel-containment trigger.** Do not wait for Track A, the timebox or full scoping. | Not applicable: live activity means a path is open. |
| **Historic** | **Scope first** within the timebox, with Track A running. Contain in one coordinated window at the **earliest** of: (a) the owner confirms it was not authorised; (b) evidence shows malicious activity with high confidence; (c) **the timebox expires** — for S3/S4 with Q1 confirmed. For S1/S2 at expiry, escalate as suspected TP with the containment actions prepared. | **No containment needed.** Record who closed it, when and the evidence, then hand to scoping and SOP-003. |

**The parallel-containment trigger fires only when all three hold:**

1. The activity is **live** at any stage;
2. the activity is **visible in the alert's own evidence** (F2 step 0) — never on a title alone;
3. the activity **has not been shown to be authorised**.

**Why liveness and not stage.** Reversibility asymmetry justifies acting before the verdict only while harm is still accruing. Once the activity is historic there is no race, so completeness wins: revoking a session while an attacker-registered MFA method or OAuth grant is still in place warns the attacker and leaves that path open. But a historic, open access path is still a door, so the wait is bounded by the deadline.

**Rules:**

1. **Re-check liveness at every decision point.** If historic activity becomes live, switch to contain-now immediately.
2. **Absence of activity is not closure.** With a historic, open access path, contain by the deadline whether or not the owner has replied.
3. **Attribute by `SessionId`, contain by `AccountObjectId`.** Track the identity by `AccountObjectId` and, where present, the specific session by `SessionId` — but Entra revocation is all sessions for the user, so the `SessionId` is not required to contain.
4. **Record** which trigger fired, the time (UTC), the evidence, and what was contained, so the action is auditable even if the final verdict is benign positive.

> Containment before the verdict is a *sequencing* decision, not a skip. F1 still runs to a recorded verdict. Execution, authority and verification are governed by SOP-002.

### 8.7 Scoping and the clock

Scoping happens in two phases with different clocks:

| Phase | Question | Clock |
|---|---|---|
| **Must-cut scoping** | *What must be cut so containment is complete?* Attacker sessions and sources, other identities using the same infrastructure, access-enabling persistence (§7.4; SOP-002 §5.6). | **Inside the timebox.** For live activity it runs alongside containment. For historic S3/S4 activity it runs before the coordinated window, which opens no later than the deadline. Keep the queries pre-written so it fits. |
| **Magnitude scoping** | *How big is this?* Data touched, duration, other victims, how they got in. | **After containment**, with no triage deadline. The IR lead sets the update cadence; the results feed SOP-003 and the DPO / legal decision. |

Scoping never silently extends the timebox. If must-cut scoping is not finished at the deadline, contain the paths identified so far and keep scoping (SOP-002 §5.1).

### 8.8 Clock metrics recorded per case

Every metric is measured from **alert creation** (except TTD and TTV), so the numbers stay meaningful when containment happens before the verdict.

| Metric | Measured from → to | What it tells you |
|---|---|---|
| **Time to detect (TTD)** | First malicious activity → alert created | Detection coverage and rule frequency |
| **Time to acknowledge (TTA)** | Alert created → analyst assigned | Queue health; the mean across cases is MTTA |
| **Time to verdict (TTV)** | Analyst assigned → classification set | Triage efficiency; includes the wait for Q2 |
| **Time to contain (TTC)** | Alert created → containment **verified** (SOP-002 §11) | How long the attacker kept a usable path after detection; the mean is MTTC |
| **Time to resolve (TTR)** | Alert created → incident resolved (after SOP-003 handover, or closure) | End-to-end response; the mean is usually what organisations report as MTTR |
| **Deadline met** | Verdict-or-escalate and containment versus the SOP-001 deadline | Yes / No, with the reason if No |

> v1.0 measured TTR from "classification set → containment or closure". Since v1.2, containment can happen before classification, so TTR and the new TTC are measured from alert creation.

---

## 9. Closing note standard

Every resolved alert or incident carries a comment in this format:

```
VERDICT: <True positive | Informational, expected activity | False positive> / <Determination>
OUTCOME: <Succeeded | Blocked | Failed | N/A>
STAGE: claimed <S1–S4> → confirmed <S1–S4> (latest corroborated band); pivot <forward|backward>
LIVENESS / ACCESS PATH: <live | historic> (checked <UTC>) / <open | proven closed> — <evidence>
AUTHORISATION (Q2): <authorised | not authorised | unresolved> — route <record | evidence | owner>;
                    asked <UTC>, answered <UTC | unreachable>
PRIORITY: <P1–P4> (Severity <x> × Tier <n>, stage floor <Sx → Pn>, modifiers: <list or none>)
CONTAINMENT: <none | contain now (live) | coordinated window, trigger <a|b|c>> — see SOP-002 record
DATA EXPOSURE: <none | suspected | confirmed> — awareness time <UTC>; DPO/legal notified <UTC | N/A>
EVIDENCE: <independent source(s) and key finding, one line each>
ROOT CAUSE / AUTHORISATION REF: <for FP: what the rule matched and why; for BP: ticket/schedule reference>
FOLLOW-UP: <tuning change | exclusion | telemetry gap | escalated to Tier 2/IR | SOP-002 | none>
CLOCK: TTD <..> · TTA <..> · TTV <..> · TTC <..> · TTR <..> · deadline met <Y/N + reason>
METHOD: SOP-001 v1.3 (F1, F2, F3 + attack-stage lens)
```

---

## 10. References

- Microsoft Learn: Incident resource type (classification and determination values)
- Microsoft Learn: Manage incidents in Microsoft Defender
- Microsoft Learn: Advanced hunting schema reference
- Microsoft Learn: Advanced hunting with Microsoft Sentinel data in the Defender portal
- Microsoft Learn: Revoke user access in an emergency in Microsoft Entra ID
- MITRE ATT&CK (tactics used for stage banding): https://attack.mitre.org
- UK GDPR Article 33 and ICO guidance on personal data breaches (72-hour reporting)
- [SOP-002: Containment](SOP-002-Containment.md)

---

## Revision history

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-11-22 | Vince-SecOperations | Initial release: F1 Verdict Test, F2 Pivot & Corroborate, F3 Triage Clock |
| 1.1 | 2026-12-11 | Vince-SecOperations | Added the attack-stage lens (S1–S4): stage model (§5), pivot direction by stage (§7.3), stage drivers — priority floor + timebox compression (§8.3), parallel containment (§8.6), and a STAGE line in the closing note. Removed the "late kill-chain stage" modifier from §8.2. Renumbered F1/F2/F3 to §6/§7/§8. |
| 1.2 | 2026-12-11 | Vince-SecOperations | Separated four judgements: stage, authorisation, liveness, access path (§1.1). Added analyst quick card (§4.1). Claimed vs confirmed stage; incident stage = latest corroborated band (§5.3–5.4). Q2 "Pending" branch, three routes to resolve Q2, silence vs missing required record, insider caveat (§6.1–6.4). Recording a pending verdict in Defender XDR (§6.5). Liveness and access-path checks with KQL templates (§7.4). Containment before the verdict keyed on liveness, not stage; historic S3/S4 with open access path contained at the earliest trigger or timebox expiry (§8.6). S4 split into live and historic; data-exposure awareness time and regulatory clock (§8.3, §8.5). "Blast radius" in S3 replaced by "scope of compromise". Track A launched at intake (§4). Closing note expanded. |
| 1.3 | 2026-12-11 | Vince-SecOperations | Restored the per-case clock metrics dropped in v1.1, now §8.8, and added Time to contain (TTC). TTR and TTC are measured from alert creation so they stay valid when containment precedes the verdict. Added §8.7 (must-cut scoping inside the timebox, magnitude scoping after containment) and §8.5 rule 8 (escalation runs in parallel, for priority, authority or time). Added a CLOCK line to the closing note. |
