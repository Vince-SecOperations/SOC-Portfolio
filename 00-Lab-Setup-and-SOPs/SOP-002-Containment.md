# SOP-002: Containment

| Field | Value |
|---|---|
| **SOP ID** | SOP-002 |
| **Title** | Containment: Decision, Authority, Execution, Verification and Reconciliation |
| **Version** | 1.5 |
| **Status** | Active |
| **Owner** | Vince-SecOperations |
| **Effective date** | 2026-12-30 |
| **Next review** | 2027-06-30 |
| **Primary platform** | Microsoft Defender XDR (unified portal, with Microsoft Sentinel and Microsoft Entra ID) |
| **Environments** | On-premises, hybrid (AD + Entra ID), cloud SaaS and cloud workloads |
| **Preceded by** | [SOP-001: Alert and Incident Triage](SOP-001-Alert-and-Incident-Triage.md) |
| **Followed by** | [SOP-003: Eradication, Remediation and Recovery](SOP-003-Eradication-Remediation-and-Recovery.md) |
| **Governing policy** | [POL-IR-001 Incident Response Policy](https://github.com/Vince-SecOperations/secops-governance/blob/main/06-incident-response-policy.md) (secops-governance): the source of containment and eradication authority (§7.4) |
| **Platform applicability** | Any SIEM/XDR platform; Microsoft-specific controls are mapped in Sections 8–11 |

---

## 1. Purpose

This SOP defines **when** containment is justified, **what** must be contained, **who** may authorise and execute each action, and **how** the SOC proves that the action worked. It governs containment as an operational decision, not as a verdict.

The procedure combines two controls that must operate together:

1. **Decision discipline:** obtain authorisation context and independently corroborate the activity, while applying the stage and timebox handed over by SOP-001.
2. **Execution discipline:** choose the narrowest set of actions that closes every identified attacker path, within the operator's authority, preserve evidence, verify the controls, and reconcile precautionary actions when the facts become clear.

The central rule is: **containment is a sequencing decision, not a substitute for the verdict.** SOP-001 §1.1 hands over four separate judgements, and this SOP keeps them separate:

| Judgement (from SOP-001) | What it controls here |
|---|---|
| **Stage** | Urgency: priority floor and timebox. It does **not** decide whether to contain before the verdict. |
| **Authorisation (Q2)** | The verdict, and reconciliation afterwards (§8.4). |
| **Liveness** | The **order**: live activity → contain now; historic activity → scope first. |
| **Access path** | **Whether** containment is needed at all: open → contain; proven closed → verify and hand to SOP-003. |

A reversible action may be taken before SOP-001 has finalised F1 when the activity is **live** (the SOP-001 §8.6 parallel-containment trigger). Historic S3/S4 activity with an open access path is scoped first and contained **no later than the SOP-001 timebox**. In every case the analyst must still complete the SOP-001 verdict and record it in the incident.

**Where the authority comes from.** Containment and eradication are authorised by the Incident Response Policy, not by change management. A declared incident, or an entry trigger in §5, is the authority to act within the matrix in §7: no change record is raised beforehand and none is waited for. Remediation, hardening and recovery change how the environment is configured, so they are change work and follow the change management procedure. §7.4 defines the boundary and how it maps to ITIL change types.

Scenario-specific procedures (for example, phishing, business email compromise, ransomware, OAuth compromise, stolen cloud credentials and web-shell activity) belong in runbooks. Those runbooks must operate within this SOP's decision, authority, evidence and verification controls.

## 2. Scope

- **In scope:** deciding whether and when to contain; authorisation and technical corroboration tracks; rapid scoping; short- and long-term containment; identity, cloud application, endpoint, email, network and workload actions; approval and execution authority; evidence preservation; validation of automated actions; verification; and reconciliation.
- **Entry:** every confirmed true positive, every suspected true positive escalated under SOP-001, every live activity meeting the parallel-containment trigger in SOP-001 §8.6, and every historic S3/S4 case with an open access path. An automated containment action also enters this SOP for analyst validation.
- **Out of scope:** full forensic reconstruction, removal of persistence that does not provide an active access path, definitive root-cause remediation, rebuilding systems and restoring normal service. These are handed to SOP-003 after containment is stable.
- **Boundary:** remove, disable or revoke an access-enabling mechanism when it is necessary to stop an active route. Preserve evidence first where time permits. Broader persistence eradication remains with SOP-003. Permanent configuration changes (remediation, hardening and recovery) are change work under §7.4, not incident work.

## 3. Framework alignment

| Activity | NIST CSF 2.0 | Covered by |
|---|---|---|
| Triage and validate | RS.MA-02 | SOP-001 |
| Categorise and prioritise | RS.MA-03 | SOP-001 |
| Escalate or elevate | RS.MA-04 | SOP-001 §8.5 |
| Establish what happened and root cause | RS.AN-03 | SOP-001 F2; continued investigation alongside SOP-002 |
| Record investigative actions and preserve provenance | RS.AN-06, RS.AN-07 | SOP-002 §§10 and 14; case evidence store |
| Estimate and validate incident magnitude | RS.AN-08 | SOP-002 §5.6; SOP-001 F2 |
| Notify stakeholders | RS.CO-02, RS.CO-03 | SOP-002 §12 and, where applicable, §13 |
| **Contain the incident** | **RS.MI-01** | **SOP-002** |
| Eradicate | RS.MI-02 | SOP-003 |
| Apply recovery criteria and recover | RS.MA-05, RC.RP | SOP-003 |

Reference model: NIST SP 800-61 Rev. 3 (April 2025), which aligns incident response with the NIST Cybersecurity Framework 2.0. This SOP is an operational implementation, not a claim of formal NIST certification.

## 4. Definitions

| Term | Definition |
|---|---|
| **Containment** | Action that stops or limits an incident's spread or further impact without necessarily removing its root cause. |
| **Short-term containment** | Immediate control intended to interrupt current attacker activity (for example, session revocation, device isolation or a narrowly scoped block). |
| **Long-term containment** | A temporary control maintained while eradication is prepared (for example, a firewall restriction, a disabled application sign-in or an enforced access policy). |
| **Parallel containment** | Reversible containment started before SOP-001 F1 is finalised because the activity is **live** (SOP-001 §8.6) and the cost of waiting is materially greater than the cost of a controlled precaution. |
| **Live (Ongoing)** | Attacker-attributed activity is observed after the last activity captured by the alert, up to the time of the check (SOP-001 §7.4). Re-checked at every decision point. |
| **Historic** | No attacker-attributed activity since the last activity captured by the alert. Historic is not harmless: the access path may still be open. |
| **Access path** | Any means by which the attacker can still act: a known credential, a valid session or refresh token, attacker-created persistence, or a device foothold. **Open** unless each relevant mechanism is shown reset, revoked or removed after the attacker's last activity and verified. Absence of activity never proves an access path is closed. |
| **Reconciliation** | The controlled decision to retain containment for a confirmed incident or restore approved business access after a precautionary action is shown to have affected authorised activity. |
| **Authorisation check** | Track A: verification with the accountable application/data owner and, where relevant, the affected user or change owner that the activity was expected and approved. |
| **Technical corroboration** | Track B: independent evidence that the activity occurred, its result, its origin and whether it is consistent with malicious control. |
| **Reversible action** | An action whose operational effect can generally be rolled back (for example, release device isolation or re-enable an account). Some consequences, such as revoked sessions, forced reauthentication or deleted state, cannot be reversed exactly. |
| **Pre-approved action** | An action marked ✅, 🔔 or 🟡 in the authority matrix (§7), authorised in advance by the Incident Response Policy or the client rules of engagement. Functionally an ITIL standard change: lower risk than inaction, repeatable, documented here and approved in advance, so it needs no change record at the time it is executed (§7.4). |
| **Emergency change** | A change approved through the compressed emergency route because waiting for normal approval carries more risk than the change itself. A 🔴 containment action is executed as an emergency change: the incident commander and asset owner approvals in §7 are the emergency approval, and the change record is completed afterwards (§7.4). |
| **Incident work / change work** | The boundary test in §7.4: cutting the attacker's access or removing what the attacker added is incident work; changing how the organisation's own environment is configured is change work, even when an incident prompted it. |
| **Blast radius** | The operational and business impact created by the containment action itself, including the systems, users, services and dependencies it affects. It is not the attacker's spread; that is the *scope of compromise* (SOP-001 §3). |
| **Asset tier** | The business criticality classification defined by SOP-001 §8.1 (Tier 0 identity/control plane through Tier 3 non-production). |
| **Scope** | The known identities, devices, applications, resources, indicators, access paths and time period involved in the incident. Scope is updated as pivots discover new entities. |
| **Scope window** | The period searched, beginning before the earliest known malicious activity and extending to the present. The lower boundary is constrained by available log retention, not by an arbitrary one-hour lookback. |
| **Access-enabling persistence** | An attacker-created or attacker-modified mechanism that can preserve or restore access after the immediate session or credential is revoked (for example, an unauthorised authentication method, OAuth grant, application credential, mailbox forwarding rule, cloud access key or privileged assignment). |
| **Coordinated containment window** | A short, pre-planned execution interval in which actions across the identified paths are performed back-to-back or near-concurrently to minimise the period in which an attacker can switch to an uncontained path. |
| **Containment evidence** | The source records, state snapshots, action IDs, timestamps, approvals and verification results needed to demonstrate why an action was taken and whether it succeeded. |

---

## 5. Entry criteria, decision tracks and scoping

Containment starts when **any** of the following applies:

1. SOP-001 F1 records a **true positive**.
2. SOP-001 escalates a **suspected true positive** because the evidence is insufficient to close safely (in particular, the P1/P2 or Tier 0/1 uncertainty rule in SOP-001 §8.5).
3. The **parallel-containment trigger in SOP-001 §8.6** fires: the activity is **live** at any stage, it is visible in the alert's own evidence, and it has not been shown to be authorised.
4. The activity is **historic S3 or S4** and the **access path is open or cannot be ruled out** (SOP-001 §8.6). It enters in scope-first mode and must be contained no later than the SOP-001 timebox.
5. A vendor response, custom detection or automatic attack disruption has already taken an action that must be validated and either maintained or safely released.

A suspected true positive is sufficient for a **reversible action that is within the operator's authority** when the relevant trigger is met. It is not authority to perform an irreversible action, to exceed the authority matrix, or to declare a true positive without completing SOP-001 F1.

**SOP-001 handover contract:** carry forward the F1 verdict status (including *Suspected TP — authorisation pending*), severity/priority, asset tier, claimed and confirmed stage, outcome, **liveness** (with the UTC time it was checked), **access-path status**, Q2 status with the Track A start time, and the exact timebox deadline. SOP-002 consumes these values; it does not recalculate the verdict or the priority matrix. The priority floor and timebox come from SOP-001 §§8.2–8.4, stage and pivot direction from §§5 and 7.3, liveness and access path from §7.4, escalation from §8.5, and the containment-before-verdict rules from §8.6. Stage changes urgency and scoping direction; liveness changes the order of containment; neither changes the verdict.

### 5.1 Select the containment mode

Select the mode at handover and record the reason in the case file (§14). The mode controls the **sequence**, not whether investigation continues.

| Mode | Use when | Required behaviour |
|---|---|---|
| **Contain now** | The activity is **live** and not shown to be authorised — the SOP-001 §8.6 parallel-containment trigger: an attacker-controlled session is being used; data is leaving; encryption or destructive activity is occurring; lateral movement or movement towards Tier 0 is active; or attacker-controlled changes are continuing. | Take the narrowest authorised reversible action immediately. Do not wait for the authorisation response or completion of full scoping. Continue Track A, Track B and rapid scoping in parallel, then close remaining paths in a coordinated window. |
| **Scope first** | The activity is **historic** (no attacker activity since the alert's last activity) and the access path is **open or cannot be ruled out** — at any stage, including a completed S4 exfiltration. | Run both tracks and rapid scoping (§5.6) **within the SOP-001 timebox**. Prepare the complete action bundle and approvals. Contain all identified paths in one coordinated window at the earliest trigger (§5.3); for S3/S4, **no later than the timebox** (Trigger E). Switch to contain-now the moment the activity becomes live. |
| **No containment required** | The access path is **proven closed** (SOP-001 §7.4): every relevant mechanism was reset, revoked or removed after the attacker's last activity, and the change is verified (for example, automatic attack disruption has already revoked sessions and disabled the account). | Verify and record the closure (§11). Continue scoping and hand over to SOP-003. |

**Why scope first when the activity is historic:** there is no race to win, so completeness wins. Closing only one path can alert the attacker while leaving another route available. A stolen account may still be usable through an attacker-registered authentication method, an OAuth grant, another compromised identity, a second device or a cloud credential. Where activity is live, the risk of waiting outweighs the benefit of a complete initial scope: contain the known active path and continue scoping.

**Why scope first is still bounded:** "not active now" never proves "locked out". An idle refresh token or a known password produces no events until it is used. A historic S3/S4 case with an open access path is therefore contained by the deadline whether or not the owner has replied.

**Timebox rule:** SOP-002 does not create a new SLA. Use the priority, stage and compressed verdict timebox assigned by SOP-001 §§8.3–8.4. Scoping must not silently extend that timebox. If the timebox expires, act on the known scope where the containment trigger and authority permit; otherwise escalate with the recommended action and unresolved questions.

### 5.2 Open two tracks at handover — in parallel, never serial

Start both tracks as soon as the case is handed from SOP-001. Do not wait for Track A to finish before starting Track B, or vice versa.

| Track | Owner and action | Questions to answer | Record |
|---|---|---|---|
| **A — Authorisation check** | Start at intake (SOP-001 §4); a human reply is the slowest dependency. **First**, check authorisation records yourself: change tickets, maintenance windows, test schedules, approved automation and app registrations. **Then** contact the accountable application, service or data owner and, where relevant, the affected user or change owner. If the user could be the actor (insider), contact the manager or data owner instead. Ask about the exact activity: *Was this activity expected, and what approved change, task or business process explains this exact activity?* Verify the person through an independent channel. | Is there a ticket, maintenance window, approved test, known application or documented business process? Does it explain the same identity, source, device, application, target, volume and time? | Person contacted, role, channel, identity verification, time asked, response, ticket/change reference and any mismatch. |
| **B — Technical corroboration** | Run SOP-001 F2 in an independent data source. Establish whether the activity occurred, whether it succeeded or was blocked, and whether the source and behaviour are consistent with authorised use or attacker control. | Is the activity independently confirmed? What identity, device, application or resource did it reach? Is there evidence of token use, persistence, lateral movement, collection, exfiltration or impact? | Exact query, data source, UTC window, returned entities, key findings and confidence/rationale. |

**Track A is not a substitute for Track B.** An owner saying “yes” is not sufficient if the activity's source, scope or behaviour does not match the claimed approval. A user saying “not me” is important evidence, but the analyst must still corroborate the event and verify the user's identity. A ticket is useful only when its scope and timing actually match the observed activity.

**Silence versus a missing record:** an owner who has not replied is not evidence of anything. An approval record that governance requires for this kind of activity (scripted access from a cloud host, an app consent, an administrative change, a bulk export) — and that does not exist — **is** evidence that the activity was not approved. SOP-001 §6.4 defines how Q2 is resolved at the deadline.

### 5.3 Containment trigger — act at the earliest applicable point

Containment may begin when the **earliest** of the following triggers is met. The action must still be the narrowest effective action within the authority matrix (§7).

| Trigger | Condition | Required response |
|---|---|---|
| **A — Confirmed unauthorised** | The accountable owner or verified affected user confirms the activity was not theirs or was not approved, and Track B supports that the described activity occurred. | Start containment. Do not wait for the end of the timebox merely to obtain a second owner response. Continue evidence collection and F1 classification. |
| **B — High-confidence malicious corroboration** | Track B establishes high-confidence malicious control or activity: for example, a verified attacker-controlled source combined with unauthorised tooling, a clearly malicious action sequence, an attacker-created persistence mechanism, or confirmed data theft/destruction. | Start containment without waiting for the owner to confirm what the technical evidence already demonstrates. Record the evidence supporting the confidence judgement. |
| **C — Live-activity override (SOP-001 §8.6)** | The activity is **live** at any stage, it is **visible in the alert's own evidence** (SOP-001 F2 step 0 — never on a title alone), and it has not been shown to be authorised. | **Contain now.** Start the narrowest authorised reversible action immediately. Do not wait for Track A, the compressed timebox or completion of §5.6 scoping. This implements the SOP-001 §8.6 parallel-containment trigger. |
| **D — Live S3 spread** | S3 scope shows active lateral movement, expanding collection, new compromised entities or another credible sign that the scope of compromise is still growing. | Contain the active spread path on available evidence; continue scoping and owner contact in parallel. Do not use “limited patience” as a reason to let observed spread continue. |
| **E — Deadline with an open access path** | The activity is **historic S3 or S4**, Q1 is confirmed (it happened), the access path is open or cannot be ruled out, and the SOP-001 timebox expires with no earlier trigger. | Contain the identified paths in one coordinated window (§5.7) on the available evidence, within authority. Resolve Q2 per SOP-001 §6.4: a missing required record means not authorised; otherwise escalate as suspected TP. For **historic S1/S2** at the deadline, escalate as suspected TP with the action bundle prepared, and contain when a trigger is met. If Q1 itself is inconclusive, escalate; do not contain on silence. |

**Important boundary:** stage alone does not prove malicious intent, does not overturn confirmed authorisation, and does **not** trigger containment before the verdict — liveness does (Trigger C). Trigger C applies only to live activity that has **not yet been shown to be authorised**. If credible authorisation is already established and the technical evidence matches it, continue SOP-001 classification and resolve any remaining contradictions before taking precautionary action, unless new evidence shows the approval is false or compromised.

### 5.4 Stage determines how long the SOC may wait for authorisation

Use the stage and timebox already calculated by SOP-001. This table does not introduce another multiplier or replace the SOP-001 SLA.

| Stage / outcome | Owner-response posture | At timebox expiry |
|---|---|---|
| **S1 — Approach** | Wait within the SOP-001 timebox while Track B checks whether the attempt succeeded. Do not contain solely because an owner has not replied. | No response and no high-confidence malicious corroboration: escalate or continue the SOP-001 decision path; do not infer unauthorised activity from silence. If a success is found, re-band under SOP-001. |
| **S2 — Foothold** | Wait only within the compressed SOP-001 timebox. Check the access gained and whether it is currently being used. | No response: escalate as suspected TP where SOP-001 requires it. Contain earlier if Track B establishes high-confidence malicious use or the activity becomes live. |
| **S3 — Expansion** | Limited patience. Prioritise active-spread evidence and prepare the containment bundle while owner contact continues. | Live spread: contain the known spread path (Trigger D). Historic, Q1 confirmed, access path open: contain the identified paths (Trigger E). If Q1 itself remains inconclusive, escalate; silence alone is not a verdict. |
| **S4 — Objective, live** | No owner-response wait. Contain now (Trigger C). | Not applicable: containment has already started. Reconcile the action when authorisation is resolved. |
| **S4 — Objective, historic** | Bounded wait within the compressed SOP-001 timebox while rapid scoping (§5.6) finds persistence. Contain earlier on Trigger A or B. | Contain the identified paths in one coordinated window (Trigger E). Resolve Q2 per SOP-001 §6.4. Record the data-exposure awareness time and notify per §12. |
| **Live at any stage** | No owner-response wait where the activity is live and has not been shown to be authorised. | Contain now under SOP-001 §8.6. Continue the authorisation check and investigation in parallel. |

### 5.5 Why reversible-first — reversibility asymmetry

A narrowly scoped reversible action against activity later confirmed as authorised may cause temporary inconvenience: the user reauthenticates, the device is released, or a network rule is removed. Failing to interrupt live malicious activity may cause irreversible loss: data leaves the tenant, files are encrypted, credentials are abused or an attacker reaches Tier 0.

Where the cost of waiting is materially greater than the cost of a controlled reversible action, the SOC may act under the suspected-TP or parallel-containment conditions above.

Reversibility asymmetry justifies **speed** only while harm is accruing — that is, while the activity is live. Once the activity is historic, the asymmetry that remains is the open access path: it justifies containing **by the deadline**, not containing before scoping.

This principle has four limits:

1. It applies only to actions permitted by the authority matrix, the incident response plan and the applicable client rules of engagement.
2. It does not authorise destructive or irreversible actions before a confirmed TP and the required approvals.
3. It does not justify broad tenant-wide blocks when a narrow entity-specific control will stop the path.
4. It does not remove the requirement to complete SOP-001 F1, verify the control and reconcile the result.

### 5.6 Rapid scoping — identify every known path

Scoping answers C2 (§6): **what must be cut so the attacker cannot simply move to another route?** It begins immediately. In contain-now cases, scoping and containment run concurrently; in scope-first cases, scoping informs the coordinated containment bundle. Use SOP-001 §7.3 to direct the first pivots; do not spend the containment timebox investigating the wrong end of the attack.

| SOP-001 stage | Scoping direction | Containment question to prioritise |
|---|---|---|
| **S1 — Approach** | Forward: determine whether the attempt or delivery succeeded (for example, sign-in after failures, click after delivery). | Is there a successful foothold or only a blocked/failed attempt? Do not contain a blocked event without an active path or follow-on evidence. |
| **S2 — Foothold** | Forward, then back: establish what the access reached, then how it was obtained. | Which session, credential, method, token, app grant or persistence mechanism must be cut? |
| **S3 — Expansion** | Back and out: enumerate the identities, hosts, applications and data touched since first activity. | Is the scope of compromise still growing? If live spread is evidenced, contain the spread path without waiting for scope to become exhaustive. If historic, complete the persistence checks and contain in one coordinated window. |
| **S4 — Objective** | Backward: reconstruct entry and persistence while impact is assessed. | **Live:** contain the active objective path in parallel; do not delay the first reversible action for root-cause completeness. **Historic:** complete the access-enabling persistence checks (item 4 below) before the coordinated window, within the timebox. |

1. **Entities:** extract every entity already observed and every linked entity discovered during F2:
   - identities: UPN, `AccountObjectId`, SID, privileged role, service account and cloud IAM principal;
   - sessions and authentication: `SessionId`, token-related activity, source IP, user agent, device, authentication method and sign-in type;
   - devices: device ID/name, logged-on users, IPs, process tree, files and SHA256 hashes;
   - applications: app/client ID, service-principal object ID, publisher, permission grants, credentials and owners;
   - email: sender, recipient, mailbox, message ID, URL, attachment, inbox rule, forwarding target and delegate;
   - cloud/network: resource ID, subscription/project/account, access key, API principal, security group/NSG, destination, domain, URL and IP.
2. **Window:** search from **before the earliest known malicious activity** to now. Include earlier attempts and changes by the same entities. The lower boundary is limited by available retention and archived evidence. Do not stop at the alert's last event; a token, application grant or persistence mechanism may be used later.
3. **Breadth:** pivot each entity across the affected organisation's tenant and connected estate, not only the initially alerted account. For an MSSP, remain inside the affected client's tenant and data boundary (§13). Do not pivot into another client's environment.
4. **Access-enabling persistence:** inspect each compromised identity and application for changes that could preserve access after session revocation:
   - authentication methods, passkeys, FIDO2/passwordless registrations, temporary access credentials and recovery methods added or changed;
   - OAuth delegated permission grants, application permissions, service principals, app registrations, certificates, secrets and owners;
   - mailbox rules, forwarding, delegates, transport rules and external redirection;
   - role assignments, privileged group membership, consent grants and directory changes;
   - password resets, credential changes and user changes performed **by** the compromised identity;
   - cloud IAM users, access keys, service account keys, workload identities, trust policies and role assignments;
   - endpoint persistence such as services, scheduled tasks, run keys, WMI subscriptions, startup items or policy changes where supported by the investigation evidence.
5. **Iterate:** every new account, device, source, application, method or resource becomes a new pivot. Scoping is provisionally complete when a full round of pivots finds no new entities. If the timebox expires first, record the incomplete scope, contain the known paths where justified and continue scoping.
6. **Record:** preserve the query, exact time window, data source, result count, new entities, persistence findings, telemetry gaps and unresolved hypotheses in the case file.

**Microsoft Sentinel / Defender XDR sign-in scoping template** (confirm the tenant's Advanced Hunting schema and column names before running):

```kql
// Scope observed source IPs and accounts from before first activity to now.
// Replace the placeholders and use UTC. Dynamic-array membership uses set_has_element().
let window_start = datetime(2026-12-11 00:00:00);
let ips = dynamic(["203.0.113.10", "203.0.113.20"]);
let account_ids = dynamic(["<AccountObjectId-1>", "<AccountObjectId-2>"]);
EntraIdSignInEvents
| where Timestamp >= window_start
| where set_has_element(ips, IPAddress)
    or set_has_element(account_ids, AccountObjectId)
| summarize Attempts = count(),
            Successes = countif(ErrorCode == 0),
            First = min(Timestamp),
            Last = max(Timestamp)
    by AccountUpn, AccountObjectId, IPAddress, Application, LogonType
| order by First asc
```

For device entities, pivot the device ID/name and process/hash/IP across `DeviceNetworkEvents`, `DeviceProcessEvents`, `DeviceLogonEvents` and `DeviceFileEvents` as appropriate. For email, pivot message IDs, recipients, URLs and attachment hashes across `EmailEvents`, `EmailUrlInfo`, `UrlClickEvents` and `EmailAttachmentInfo`. For cloud application and directory changes, inspect `CloudAppEvents`, `AuditLogs` and the relevant provider audit/activity logs. Table availability and schema depend on the connected data sources and licensing.

### 5.7 Coordinated containment window

For scope-first incidents, prepare the containment actions for every identified path and execute them back-to-back in one short, controlled window. For contain-now incidents, the initial urgent action is taken first; prepare and execute the remaining actions as soon as possible. The objective is to minimise the interval in which an attacker can switch from a blocked path to an unblocked one. Do not claim that distributed cloud controls become effective at exactly the same instant; verify their actual state and propagation.

1. **Prepare the action bundle:** list each action, target entity, executing team, required privilege, approval, expected impact, verification method and fallback. Obtain approvals before the window opens wherever the situation allows; for a 🔴 action in a scope-first case, that means raising the emergency change during scoping so it is approved before execution (§7.4).
2. **Preflight technical authority:** check the operator's actual role, scope, device-group access, provider permissions and API rights for each operation. Do not discover missing privileges halfway through the window.
3. **Compromised identity sequence:**
   - where account disablement is approved and appropriate, disable or block new sign-in first to close the account's new-authentication path;
   - remove or disable access-enabling persistence captured in §5.6 (for example, attacker-added authentication methods or malicious app grants);
   - reset the password or rotate the credential using the organisation's approved process;
   - revoke the user's sessions/tokens using the identity provider's supported action;
   - mark the account compromised/high risk where the capability is available and licensed;
   - block relevant indicators and isolate any associated endpoint in the same window where required.
4. **Cloud application sequence:** preserve the application ID, service-principal ID, grant details, permissions and owner; then revoke the malicious grant or disable the tenant-local application sign-in as appropriate. Do not delete a multi-tenant app registration or shared service principal blindly; understand the blast radius first.
5. **Endpoint and network sequence:** collect volatile or readily expiring evidence where doing so will not delay urgent containment; isolate or restrict the endpoint; stop/quarantine the malicious process/file; apply narrow IOC blocks. If the endpoint is a production server, coordinate the service path under the ladder and authority matrix (§§6.2 and 7).
6. **Communications:** do not use the compromised mailbox, user account, Teams session or shared workspace to coordinate the incident. Use an out-of-band channel, verify the recipient and keep the attacker from learning which path remains open.
7. **Timestamp:** record the UTC start and end of the coordinated window and the exact UTC timestamp, operator, action ID and result for every individual action.

---

## 6. The Containment Decision Test

Answer these questions in order. They turn the scope into a defensible action plan. Record the answer to each question in the case file.

| # | Decision question | Required reasoning |
|---|---|---|
| **C1a** | **Is the activity live?** Attacker-attributed activity after the alert's last activity (SOP-001 §7.4): ongoing C2, a session in use, token refreshes from attacker sources, active collection/exfiltration, encryption, spreading lateral movement, a malicious email still being clicked. | **Yes** → contain now (Trigger C). **No** → the activity is historic; answer C1b. |
| **C1b** | **Is the access path open?** A known credential not reset, sessions not revoked, attacker-created persistence still present (authentication method, OAuth grant, app credential, mailbox rule or forwarding), a device foothold not remediated, malicious email still in mailboxes. | **Open or cannot be ruled out** → scope first; contain at the earliest trigger (§5.3). **Proven closed** → containment is not required; record why and hand to SOP-003. |
| **C2** | **What must be cut?** Use §5.6 to identify every known path: identity, session, device, application, email, network, cloud resource, credential and access-enabling persistence. | Select an action bundle that closes the paths, not merely the alert's first entity. Isolating a laptop does not close a stolen cloud session; revoking a session does not remove an attacker-added authentication method or OAuth grant. |
| **C3** | **What is the blast radius of each action?** Consider business service, dependencies, privileged operations, customer impact, geographic scope and the possibility of blocking legitimate traffic. | Prefer the narrowest effective action. Tier 0/1 actions require the owner/incident command approvals in §7 unless an explicitly pre-approved emergency authority applies. |
| **C4** | **Is the action reversible, and what evidence must be preserved first?** | Reversible actions may be used on a suspected TP when the trigger and authority permit. Irreversible/destructive actions (for example, wipe, hard-delete, account deletion or permanent key destruction) require a confirmed TP and the approvals in §7. Preserve the original state before changing it. |
| **C5** | **Does the operator have authority for this action on this asset tier and tenant?** | Check §7, the organisation's incident response plan, technical RBAC and client rules of engagement. If authority is absent or unclear, escalate with the precise recommended action. Never exceed authority because the incident is urgent. |

### 6.1 Decision flow

```mermaid
flowchart TD
    A["SOP-001 handover / automated action"] --> B["Track A (started at intake) and<br/>Track B (technical corroboration) in parallel"]
    B --> C{"C1a: Is the activity LIVE?<br/>(visible in alert evidence,<br/>not shown authorised)"}
    C -- "Yes" --> D["CONTAIN NOW (Trigger C)<br/>Narrowest authorised reversible action"]
    C -- "No: historic" --> E{"C1b: Is the access path open?"}
    E -- "Proven closed" --> NC["No containment required<br/>Verify the closure → SOP-003"]
    E -- "Open / cannot rule out" --> G["SCOPE FIRST within SOP-001 timebox<br/>Prepare the action bundle"]
    G --> T{"Trigger A, B or D met?"}
    T -- "Yes" --> J["Contain the identified paths"]
    T -- "No" --> H{"Timebox expired?"}
    H -- "No: re-check liveness" --> B
    H -- "Yes: S3/S4 and Q1 confirmed" --> TE["Trigger E: contain the identified paths"]
    H -- "Yes: S1/S2 or Q1 inconclusive" --> I["Escalate as suspected TP with the action bundle<br/>Do not infer malice from silence"]
    D --> J2["Continue scoping and prepare the remaining actions"]
    TE --> K
    J --> K
    J2 --> K["C2–C5: paths, blast radius, reversibility, authority"]
    K --> L{"Within authority and action justified?"}
    L -- "Yes" --> M["Coordinated containment window"]
    L -- "No" --> N["Escalate with action recommendation"]
    M --> O["Verify each control and re-run detections"]
    O --> P["Reconcile: retain for TP / restore approved service for authorised activity"]
```

### 6.2 Containment ladder

Select the **lowest-impact set of actions that closes every path identified in C2**. The rungs are a business-impact guide, not a requirement to perform them one at a time. An incident may require actions on several planes concurrently (for example, identity plus endpoint plus network). Escalate to a higher-impact rung only when a lower-impact action does not cut the path or verification shows activity continuing.

| Rung | Action | Typical tool / control | Executed by | Typical service impact |
|---|---|---|---|---|
| **1. Identity and credentials** | Disable/block new sign-in where approved; remove attacker-added authentication methods; reset password/credential; revoke sessions; rotate exposed keys; mark compromised where available. | Entra ID, on-prem AD, Defender for Identity, cloud IAM/provider controls | SOC within authority; identity/IAM team for privileged or Tier 0 actions | User reauthentication or temporary loss of access; service identities may affect workloads |
| **2. Cloud application and SaaS authorisation** | Revoke malicious OAuth grants, disable the tenant-local enterprise-app sign-in, remove malicious app credentials or cut the application's access path; remove malicious mailbox delegates/rules/forwarding. | Entra Enterprise Applications, Microsoft Graph, Defender for Cloud Apps, Exchange/Purview, SaaS admin APIs | SOC/application owner; application or identity team for high-impact apps | App integrations or mailbox flows may stop |
| **3. Network and email indicators** | Block exact malicious URL/domain/IP/hash at the narrowest effective layer; soft-delete or quarantine malicious email; block the specific exfiltration/C2 destination. | Defender indicators, Tenant Allow/Block List, mail security, proxy, firewall, WAF, cloud security groups | SOC for approved Defender actions; network/mail team for perimeter or tenant-wide controls | Usually low when narrowly scoped; broader IP/domain blocks can affect legitimate services |
| **4. Process and file** | Stop malicious process; quarantine file; restrict execution; collect investigation package. | Defender XDR/MDE, EDR live response, endpoint management | SOC according to role and tier | Usually localised; process termination may interrupt a workload |
| **5. Selective isolation / containment in place** | Cut non-essential communications while retaining explicitly approved management/business flows; apply per-resource network restrictions. | Defender selective isolation; per-asset NSG/security group/firewall allow-list | SOC for Defender; network/cloud team for cloud or perimeter rules | Service may continue with reduced connectivity |
| **6. Drain or fail over, then isolate** | Remove a production node from traffic, move service to a verified healthy target, then isolate the compromised node. | Load balancer, cluster/orchestration, DR platform, followed by Defender or network isolation | IT operations executes drain/failover; SOC coordinates and verifies isolation | Brief failover, reduced capacity or controlled interruption |
| **7. Full isolation in service** | Fully isolate an asset that cannot be safely drained or where continued connectivity presents unacceptable risk. | Defender full isolation or network disconnection for unmanaged assets | SOC only within the Tier 2/3 authority; Tier 1/Tier 0 by approval in §7 | Service unavailable; continuity plan required |

**Ladder rules**

1. **Standard workstations:** move directly to the narrowest effective endpoint isolation option (normally selective isolation where the required exclusions are preconfigured, or full isolation when the threat requires it). Affected users should be moved to a clean loaner under SOP-003. Apply the L1 notification rule in §7.1; do not wait for routine business scheduling when the workstation is actively compromised.
2. **Production servers:** do not assume endpoint isolation is operationally safe. Assess dependencies and use rung 5 or 6 where the service can be drained or failed over. The SOC requests the action; IT operations executes the drain/failover under the emergency change process.
3. **Active-harm override:** an immediate full isolation of a Tier 1 production asset may be authorised by the IR lead only where this authority is explicitly pre-approved in the Incident Response Policy, and it is executed as an emergency change (§7.4). Notify the business owner immediately afterwards. This is not a general waiver of §7.
4. **Tier 0:** domain controllers, identity infrastructure and control-plane systems require the Tier 0 approval route. A generic endpoint isolation action can disrupt authentication or dependent systems; use the dedicated identity-infrastructure incident procedure.
5. **Defender isolation exclusions:** configure and test selective-isolation exclusions before an incident. Full isolation does not apply selective exclusions. If isolation exclusion rules change, those changes affect new isolation requests; to apply updated rules to an already isolated device, release and re-isolate it. Do not improvise global exclusions during an incident.
6. **Global versus per-asset rules:** use global selective-isolation exclusions only for genuinely common management/security flows. Put server-specific business dependencies in the per-asset network control owned by the network/cloud team.
7. **Verification controls the next rung:** climb only when evidence shows that the existing action did not stop the path, an alternate path remains or the risk is otherwise unacceptable. Do not escalate the rung merely because more actions are available.

---

## 7. Authority matrix

The matrix is the lab's operating authority baseline. An organisation must adapt it to its formal incident response plan, delegated authority, technical roles and change-control requirements. For an MSSP, the client rules of engagement take precedence where they are more restrictive (§13).

**Legend:** ✅ pre-approved · 🔔 pre-approved, notify asset owner immediately · 🟡 requires L2/L3 or IR lead approval · 🔴 requires incident commander **and** business/asset owner approval · ❌ not permitted through the standard SOC workflow

### 7.1 Tier 2/3 assets (workstations, non-production and standard users)

| Action | L1 | L2 | L3 / IR lead |
|---|---|---|---|
| Collect investigation package / export available telemetry | ✅ | ✅ | ✅ |
| Stop and quarantine a clearly malicious file | ✅ | ✅ | ✅ |
| Block exact hash, URL or domain in an approved Defender control | ✅ | ✅ | ✅ |
| Soft-delete / quarantine a confirmed malicious email within approved scope | ✅ | ✅ | ✅ |
| Isolate a standard workstation (full or selective) | 🔔 | ✅ | ✅ |
| Revoke sessions / require reauthentication for a standard user | 🔔 | ✅ | ✅ |
| Mark a user compromised / high risk, where available | 🟡 | ✅ | ✅ |
| Remove an attacker-registered authentication method | 🟡 | ✅ | ✅ |
| Revoke a malicious OAuth grant or disable a non-critical tenant-local enterprise app | 🟡 | ✅ | ✅ |
| Reset a standard user's password / authentication | 🟡 | 🔔 | ✅ |
| Disable a standard user account | 🟡 | 🔔 | ✅ |
| Restrict application execution on a standard workstation | 🟡 | ✅ | ✅ |
| Block an IP address or range at a network-wide control | 🟡 | ✅ | ✅ |
| Remove malicious inbox rule / external forwarding / delegate | 🟡 | ✅ | ✅ |
| Hard-delete email or other user content | ❌ | 🟡 | ✅ |
| Live response that runs scripts or removes files | ❌ | 🟡 | ✅ |
| Mass action above the organisation's approved threshold | ❌ | 🟡 | 🔴 |

### 7.2 Tier 0/1 assets (identity infrastructure, production systems and privileged accounts)

| Action | L1 | L2 | L3 / IR lead |
|---|---|---|---|
| Collect investigation package / export available telemetry | ✅ | ✅ | ✅ |
| Block an exact, high-confidence hash, URL or domain in an approved control | ✅ | ✅ | ✅ |
| Block broad IP ranges or shared infrastructure | ❌ | 🟡 | 🔴 |
| Stop/quarantine file or process on a production asset | ❌ | 🟡 | 🔔 |
| Revoke sessions for a privileged user | ❌ | 🔔 | ✅ |
| Mark privileged user compromised / high risk, where available | ❌ | 🔔 | ✅ |
| Remove attacker-registered authentication method for a privileged user | ❌ | 🔔 | ✅ |
| Reset privileged-user password / authentication | ❌ | 🟡 | 🔔 |
| Revoke privileged-user OAuth/app grant or disable a production enterprise app | ❌ | 🟡 | 🔴 |
| Isolate Tier 1 production server | ❌ | 🟡 | 🔴 |
| Disable privileged or service account / block its sign-in | ❌ | 🟡 | 🔴 |
| Change a domain controller, identity system or other Tier 0 control-plane asset | ❌ | ❌ | 🔴 |
| Mass action above the organisation's approved threshold | ❌ | 🟡 | 🔴 |
| Disable an emergency-access (break-glass) account through the standard SOC workflow | ❌ | ❌ | ❌ |

### 7.3 Authority rules

1. **The matrix is a ceiling, not a target.** Take the narrowest action that stops the harm. A permission to isolate a workstation is not a mandate to isolate every related device.
2. **Time pressure does not widen authority.** If the action is outside your authority, escalate with the recommended action, supporting evidence, business impact and the time of escalation.
3. **Notification is immediate.** A 🔔 or 🔴 notification is sent through the approved out-of-band channel as soon as the action is taken or, where practical, immediately before it. Do not wait until shift end.
4. **Break-glass and security-tooling identities:** do not disable these through the standard SOC workflow. If compromise is suspected, invoke the dedicated emergency-identity procedure under the incident commander; establish and test an independent alternate administrative path before changing the account. “Never disable through standard workflow” is not permission to leave a confirmed compromise untreated.
5. **Authority is also technical.** Preflight the exact Microsoft Entra, Defender, AD, cloud-provider or SaaS permission required for the target and operation. A role that can manage ordinary users may not be able to perform the same sensitive action against a privileged user. Use the current role/permission reference and least privilege; do not assume a portal button will be available to the operator.
6. **Mass action threshold:** the table's threshold must be defined in the organisation's response plan. The lab default is more than 10 users or devices; a client may set a lower threshold. Never use a single-device approval to justify a broad action.
7. **No authority by implication:** an IR lead's urgency instruction does not override a client contract, a legal hold, a regulated-service obligation or a required business-owner approval unless the incident response plan explicitly grants that emergency authority.

### 7.4 Containment and change management: incident authority, not change approval

Containment, eradication and reconciliation are authorised by the Incident Response Policy (POL-IR-001). They are not submitted for change advisory approval and do not wait for a change window. There are two reasons. An acknowledgement target measured in minutes cannot survive an approval queue. And the risk being managed is the attacker's activity, not the change: waiting for approval while an attacker holds access transfers that risk to the organisation without reducing it. Change management takes over at the point where the work stops removing the attacker and starts changing the organisation's environment.

**The boundary test:** cutting the attacker's access, or removing what the attacker added, is incident work. Changing how the organisation's own environment is configured is change work, even when an incident prompted it.

| Work | Examples | Authorised by | Record |
|---|---|---|---|
| **Containment within the matrix** (✅ 🔔 🟡) | Revoke sessions; isolate a workstation; block an exact indicator; remove an attacker-added role assignment, authentication method or OAuth grant; disable a compromised standard account | Incident Response Policy and the §7 matrix | Incident record (§14). No change record |
| **Containment marked 🔴, or beyond the matrix** | Isolate a Tier 1 production server; disable a privileged or service account; block broad IP ranges or shared infrastructure; disable an authentication method tenant-wide; take a service offline | Emergency change: the incident commander and asset owner approvals in §7 | Incident record, plus an emergency change record completed within 2 business days |
| **Eradication of attacker-created mechanisms** (SOP-003) | Remove attacker persistence, tooling and attacker-created accounts, including a local administrator provisioned through a VM extension; reset compromised credentials | Incident Response Policy | Incident record. Tier 0 actions with environment-wide effect (for example, a double krbtgt reset) go through the Tier 0 route as an emergency change |
| **Reconciliation** (§8.4) | Release precautionary isolation; re-enable an account once authorisation is confirmed | Incident Response Policy and the §8.4 approvals | Incident record |
| **Long-term containment retained after closure** | A temporary NSG restriction, disabled app sign-in or block policy kept "for now" | Change management | Converted to a normal change within 5 business days of incident closure, or removed |
| **Remediation and hardening** | Enforce phishing-resistant MFA for administrators; new or changed Conditional Access policy; logging and diagnostic settings; detection rule changes; Azure Policy restricting VM extensions | Change management | Normal or standard change, raised from the case or post-incident review follow-ups |
| **Recovery** | Rebuild or restore a system; return a service to production; restore data | Change management, against the SOP-003 recovery criteria | Normal or emergency change, depending on business urgency |

**ITIL mapping.** The pre-authorised rows of the §7 matrix are this SOC's standard-change catalogue: each action is lower risk than not acting, repeatable, documented in this SOP and approved in advance by policy, so no per-instance approval is needed. 🟡 actions stay pre-authorised but need an incident-internal approval (L2/L3 or IR lead), recorded in the incident rather than in the change register. 🔴 actions are not standard changes: they are emergency changes, approved in real time by the incident commander and the asset owner. Adding an action to the catalogue, or lowering the approval it needs, is a revision of this SOP made outside an incident, never during one.

**Liveness sets when approval happens, not whether it exists.**

| SOP-001 handover | Containment mode (§5.1) | Approval for 🔴 actions |
|---|---|---|
| **Live, access path open** | Contain now (Trigger C) | Emergency approval given at execution, verbally or in the out-of-band incident channel, and recorded in the incident at the time. Change record completed afterwards |
| **Historic, access path open** | Scope first; coordinated window by the timebox | Emergency change raised during scoping, so approval is in hand before the window opens (§5.7). Approval precedes execution |
| **Access path proven closed** | No containment required | None for containment. Remediation and hardening follow as normal changes |

**Rules**

1. Every action taken without a change record is recorded in the incident with its UTC time, operator, target, authority basis (matrix entry, incident approval or emergency change reference) and result. The incident record is the audit trail; an action that cannot be shown there is treated as unauthorised.
2. The post-incident review lists every such action and confirms it sat inside the matrix. An action outside the matrix without an emergency change is a deviation and is entered in the exception register.
3. Hardening and remediation identified during an incident are not done under incident authority "while we are in there". They are raised as change follow-ups (§14, CHANGE HANDOFF) and scheduled under the change management procedure.
4. A temporary control does not quietly become permanent: anything retained at closure becomes a change or is removed.
5. A change freeze does not apply to containment within the matrix. Emergency changes raised under the Incident Response Policy may proceed during a freeze with incident commander approval.

---

## 8. Containment actions by environment

| Path | On-premises / hybrid | Cloud identity / SaaS | Cloud workloads (Azure / AWS / GCP and other providers) |
|---|---|---|---|
| **Device / compute** | Defender full/selective isolation; EDR containment; network isolation for unmanaged endpoints; restrict execution | — | Defender isolation if onboarded; otherwise per-resource NSG/security group/firewall restrictions. Preserve a disk snapshot where feasible before destructive changes or stopping the instance. |
| **Identity** | Disable AD account, reset credentials, remove malicious authentication changes and check privileged group membership; coordinate with Entra sync | Remove attacker-added methods; revoke sessions; reset credential; mark compromised where available; disable or block sign-in if approved | Disable/rotate IAM credentials, access keys, workload identity credentials, service-account keys and trust relationships; apply provider-native deny/suspension actions under cloud-team authority |
| **Cloud application** | Review AD-integrated application identities and service accounts | Revoke malicious OAuth grants; disable tenant-local enterprise-app sign-in; remove app credentials/owners where required and approved | Disable compromised service principals, API keys, secrets, workload identities or third-party integrations; verify dependent workloads before broad disablement |
| **Email / collaboration** | — | Soft-delete or quarantine malicious mail; block sender/URL/domain; remove malicious inbox rules, external forwarding and delegates; check shared mailboxes and transport rules | — |
| **Network** | Firewall, proxy, DNS, WAF and egress controls | Defender custom indicators and tenant email/security controls | Cloud firewall, security group, NSG, route or egress restrictions, using the narrowest supported scope |

### 8.1 Identity containment rules (cloud and hybrid)

1. **Hybrid identity has two control planes.** Disabling or resetting an on-premises AD account does not guarantee immediate cloud enforcement; directory synchronisation and application behaviour introduce delay. Apply the corresponding Entra action as authorised (for example, block new cloud sign-in and revoke sessions) and verify both AD and cloud state.
2. **Password reset is not a universal session-kill switch.** Reset the credential and explicitly revoke sessions using the identity provider's supported mechanism. Verify the result in the provider and in the relying applications. Applications that maintain their own sessions or local credentials may need separate deprovisioning or session revocation.
3. **Token revocation is not instantaneous across every resource.** Existing access tokens or application sessions may remain usable until expiry unless the resource/application supports and enforces Continuous Access Evaluation or another revocation mechanism. Do not assume a successful revoke command proves all downstream sessions have ended. Validate the application and resource path.
4. **Entra session scope:** use `AccountObjectId` to identify the user for containment. `SessionId` is useful for attribution and investigation, but the standard Entra revoke-sign-in-sessions operation is not a selective “revoke this one SessionId” control. Treat it as an identity-level action and verify every relevant relying application.
5. **Access-enabling persistence is handled in the coordinated window.** Remove or disable confirmed attacker-added authentication methods, malicious OAuth grants, app credentials, forwarding rules or other mechanisms that can restore access after session revocation. Capture object IDs, grant details, permission scope, rule definitions and owners first where time permits. Do not remove an entire application registration or business integration merely because one grant is malicious.
6. **Separate access persistence from other persistence.** Remove what is necessary to cut the active access path. Record other findings (for example, unrelated group changes, scheduled tasks or configuration drift) for SOP-003 and the forensic workstream.
7. **Mark compromised where available.** Use Entra ID Protection's compromised-user/risk workflow only where the tenant has the capability, licence and required role. The absence of that feature must not block session revocation or other authorised containment.
8. **Out-of-band user contact:** contact the affected user by verified phone or in-person process, not through the potentially compromised mailbox, Teams session or shared document. The analyst must also validate the caller's identity; attackers may impersonate IT or the user.
9. **Service and privileged accounts:** do not apply a standard-user disable/reset sequence blindly. Identify the dependent services, alternate credentials and workload owners, then use the Tier 0/1 approval route. For a service principal, rotate/revoke the actual secret, certificate or permission path; changing a human user's password does not contain an application identity.

### 8.2 Cloud application and OAuth containment rules

1. Record the app/client ID, service-principal object ID, tenant, publisher, grant type, permissions/scopes, consenting principal, timestamps, owners and relevant audit events before removing the grant where practical.
2. Remove the specific malicious delegated permission grant or application permission assignment, or disable the tenant-local enterprise application sign-in where that is the correct containment control. The correct control depends on whether the incident concerns a user grant, application permission, service principal or app registration.
3. Disabling a service principal in one tenant is different from deactivating an app registration used across multiple tenants. Do not take a global or multi-tenant action without explicit authority and impact analysis.
4. Revoking consent or disabling application sign-in may not invalidate every already-issued application token or application-managed session immediately. Verify with the provider and application logs; rotate application credentials where compromised and approved.
5. Treat inbox rules and forwarding as active data-exfiltration paths. Preserve the rule definition and audit record, then remove or disable the malicious rule and verify that forwarding/delegation has stopped.

### 8.3 Endpoint isolation rules

1. Confirm that the device is correctly identified by device ID and hostname; do not isolate on hostname alone where duplicate names or reimaged assets are possible.
2. Choose full or selective isolation based on threat urgency and required business/management connectivity. Selective isolation is only as safe as its preconfigured exclusions; validate that the control plane and security telemetry remain reachable.
3. Full isolation does not honour selective isolation exclusions. When the highest containment strength is required, choose full isolation and accept the documented loss of ordinary connectivity.
4. Check the Action Center/device page for the action status. An isolation request against an offline device may not have taken effect; reissue or use the approved network control when it reconnects, and monitor the device's actual status.
5. Do not power off or reboot solely to “make isolation stick.” Preserve memory and volatile evidence unless the IR lead directs otherwise.
6. For unmanaged endpoints, SOC requests the endpoint/network owner to apply a network-level control. Do not claim a Defender isolation action was performed when the device is not onboarded or the platform reports failure.

### 8.4 Reconciliation of precautionary containment

Reconciliation is mandatory whenever containment is taken before the verdict is final, when an automated action is found to have affected an authorised entity, or when new evidence changes the original assessment. Reconciliation is a controlled release decision; it is not an automatic rollback when an owner eventually replies.

| Reconciled finding | Required disposition |
|---|---|
| **Activity occurred and is confirmed authorised** | Complete SOP-001 F1 as **Informational, expected activity (BP)**. Verify that the approval covers the exact actor, source, target, application, time and behaviour. Release only the containment controls that are no longer required, with the approval required by §7. Restore service from a known-good, approved state. |
| **The activity did not occur as the alert described** | Complete SOP-001 F1 as **False positive**. Determine whether the control itself caused business impact, then release or reverse it only after that impact is assessed and the release is authorised. Record the detection root cause and tuning follow-up under SOP-001. |
| **Activity is confirmed unauthorised** | Complete SOP-001 F1 as **True positive**. Keep containment in place, continue full scoping and hand over to SOP-003 for eradication, remediation and recovery. |
| **Authorisation or scope remains inconclusive** | Keep only the proportionate controls justified by the current evidence and authority; escalate to L2/L3 or the incident commander. Do not release solely because the owner is unreachable or a timebox has expired. |

**Restoration safeguards**

1. Obtain the required approval and verify the current business owner before releasing an account, device, application or network control.
2. Re-enable or release only the control that was precautionary and is no longer justified. Check that no other attacker path remains and that the affected asset is in a known-good state.
3. **Never blindly restore attacker-created state.** Do not re-add an attacker-registered authentication method, malicious OAuth grant, app credential, forwarding rule, delegate or compromised access key merely because the original activity is later declared authorised. Restore only a separately verified, approved configuration.
4. Revoked sessions cannot be restored as the same sessions; the legitimate user must reauthenticate. A password or key that was rotated remains rotated unless a separate approved credential-management process says otherwise.
5. Re-run the relevant verification checks after release. Record the approver, reason, exact release time, restored state, residual risk and any non-reversible consequence in the case file.

---

## 9. Detection source and automation

The containment standard is the **same** for vendor alerts, custom detections, threat hunts and user reports. The difference is that vendor platforms or custom rules may already have taken automated actions.

### 9.1 Vendor alerts and automatic attack disruption

1. **Check the incident and Action Center first.** Review the incident graph, automatic attack disruption summary, Activities tab and Action Center history for actions already performed against devices, users, mailboxes, applications or other entities.
2. **Validate the action state, not merely the alert text.** Identify whether each action is pending, completed, failed, expired, released or otherwise inactive. Use the current action status and asset state where available.
3. **Do not duplicate or undo blindly.** Confirm that the action maps to the current scope and is still effective. Reissuing an action may be appropriate if the first attempt failed or the entity reconnected; releasing an action requires the reconciliation controls in §8.4.
4. **Record platform automation as containment.** Capture the action name, target, actor/provider, action ID, time, status and verification. An automated action does not remove the analyst's responsibility to complete scoping, F1 classification and post-action verification.
5. **Business impact:** if automatic containment affects a critical asset or business process, escalate to L2/L3 and the incident commander. Do not reverse a still-justified security action solely to restore service without an assessed release decision.

### 9.2 Custom detection rules

Microsoft Defender XDR custom detections can generate alerts and, where supported, take automated response actions on entities returned by the query. Available actions, prerequisites and scope depend on the rule, data source, permissions, device group and current platform capability. Confirm the supported action list in the tenant before enabling automation.

An automated containment action may be attached to a custom rule **only if all** of the following conditions are met:

| # | Condition |
|---|---|
| 1 | The rule has completed a documented alert-only observation period. **Lab default: 30 days minimum**, extended where event volume, seasonality or business cycles require it. |
| 2 | Every hit in the observation period has been reviewed and explained. Any false positive must be tuned and re-observed; no unresolved false-positive pattern may remain at approval. |
| 3 | The action is reversible, narrowly scoped and listed as pre-approved for L1 on Tier 2/3 assets in §7.1. Do not automate Tier 0/1 isolation, privileged-account disablement, destructive actions or mass actions under this rule. |
| 4 | The query has validated entity mapping and stable identifiers (for example, `DeviceId`, `AccountObjectId` or message ID). The rule must not infer a target from a loosely correlated IP or hostname alone. |
| 5 | The rule, query version, response action, target scope, owner, tuning evidence, approval and next review date are documented. |
| 6 | Every action produces an alert or auditable event that an analyst reviews under this SOP. |
| 7 | The rule has an owner and a rollback/suspension procedure. If false positives or unexpected service impact emerge, disable the automated action and revert to alert-only while it is investigated. |

**Automation is not a substitute for authority.** A rule's ability to execute an action technically does not establish that the organisation or client has authorised that action on the target asset.

---

## 10. Evidence before and during containment

Containment must be auditable and must not destroy evidence unnecessarily. The order is **preserve what can be captured quickly, contain active harm, then complete the evidence collection**. Never delay a live (contain-now) containment action merely to collect a full forensic package. For historic cases in scope-first mode, capture the evidence before the coordinated window opens.

1. **Capture the minimum pre-action facts:** entity identifiers, source IPs, session/application IDs, alert/evidence screenshots or exports, UTC time, relevant query results and current account/device/application state.
2. **Investigation package:** collect the Defender investigation package before or immediately after endpoint isolation when available and when doing so will not materially delay containment. Confirm that the package request completed; a queued request is not a completed collection.
3. **Memory and volatile evidence:** do not power off, reboot or reimage a compromised device unless directed by the IR lead or required to prevent immediate harm. Such actions may destroy volatile evidence.
4. **Cloud workloads:** capture a disk snapshot or provider-supported evidence image before destructive changes or stopping an instance where feasible and safe. Do not delay blocking active exfiltration or destructive activity while waiting for a snapshot to complete.
5. **Identity and application evidence:** export sign-in/audit results and capture authentication methods, application grants, service-principal details, mailbox rules, forwarding destinations and credential metadata before changing them where time permits.
6. **Exact action log:** record each action's UTC start/end time, operator, role, target identifier, approval, command/portal operation, action ID, result and any error. Record the time of the *actual control change*, not merely the time the analyst clicked Submit.
7. **Evidence integrity:** store exports in the case evidence location with access control and provenance. Hash exported files where the organisation's evidence-handling process supports it; preserve original timestamps and query text.
8. **Retention:** do not assume a universal log-retention period. Microsoft Entra retention varies by report type and licence, and longer retention depends on configured export/diagnostic integration or applicable Microsoft Purview retention. Export relevant logs to the approved evidence store or Log Analytics/SIEM before the source retention window expires.
9. **Data minimisation:** capture the evidence needed to support the investigation and action. Handle personal data, customer data and regulated information under the organisation's privacy, legal-hold and evidence-handling requirements.

---

## 11. Verify containment

**Containment is not complete because an action was submitted. It is complete only when the control state is confirmed and the relevant malicious path has stopped.** A successful API response, a green portal status or zero query rows is one evidence point, not proof that every alternate path is closed.

### 11.1 Verification procedure

1. **Confirm control state:** verify that the account is disabled/blocked as intended, sessions were revoked, malicious grant/rule is absent, endpoint isolation is active, IOC policy is enabled, cloud credential is disabled/rotated, or network rule is applied. Use the platform's action history and the resource's current state.
2. **Re-run the triggering detection** over a fresh window after the effective containment timestamp. New matching activity means the action did not hold, a new path exists or the detection is still seeing pre-action/late-ingested events; inspect event time and ingestion time.
3. **Check the original path:** look for successful connections to the malicious destination, sign-ins from attacker-controlled sources, new app activity, repeated forwarding, process recreation, credential use or cloud API calls after containment.
4. **Check the alternate paths:** search for newly used identities, devices, source IPs, app registrations, service principals, credentials and destinations. A contained endpoint does not prove the identity is contained; a revoked user session does not prove an OAuth app or cloud access key is disabled.
5. **Separate legitimate recovery from attacker activity:** the legitimate user may sign in again after a reset or session revocation. Compare source IP, device, user agent, application, authentication method and the out-of-band user confirmation. Do not treat every successful sign-in as compromise, and do not treat every sign-in from a familiar IP as legitimate.
6. **Re-check after propagation and token/session expiry:** use the provider/application's documented behaviour and actual telemetry. A fixed 90-minute wait is not a universal guarantee. The lab should perform an immediate check, an interim check at approximately +90 minutes, a check after the relevant resource's documented token/session lifetime or revocation propagation window, and a +24-hour check. Continue longer where the incident's dwell time or persistence risk warrants it.
7. **Record the result:** query, time range, data source, returned rows, interpretation, telemetry limitations, control state and analyst. A missing data source or empty result caused by a telemetry gap is not a successful verification.

### 11.2 Device / network verification template

Use the precise IOC and device ID/name. Validate `ActionType` and field names against the tenant schema; the example checks for successful connections to the specified IOC from the named device, not every connection made by the isolated device.

```kql
// Did the device successfully connect to the malicious IP after containment?
let contained_at = datetime(2026-12-11 14:00:00); // actual effective time, UTC
let ioc_ip = "203.0.113.10";
let host = "device-name";
DeviceNetworkEvents
| where Timestamp > contained_at
| where DeviceName =~ host
| where RemoteIP == ioc_ip
| where ActionType == "ConnectionSuccess"
| project Timestamp, DeviceId, DeviceName, RemoteIP, RemotePort,
          ActionType, InitiatingProcessFileName, InitiatingProcessSHA256
| order by Timestamp asc
```

Expected result: no successful connection to the malicious destination after the effective containment time. If rows appear, determine whether the connection occurred before the control became effective, was blocked/allowed by another mechanism, or represents a missed/alternate path. Continue to verify permitted Defender management traffic separately; do not use “zero network events for the device” as the criterion.

### 11.3 Identity verification template

Retain non-interactive sign-ins. They can show token-refresh or other background authentication activity. Filter attacker source IPs and suspicious application context; do not expect all successful sign-ins for the account to be zero if the legitimate user has safely reauthenticated.

```kql
// Did the compromised identity successfully sign in from an attacker source after containment?
let contained_at = datetime(2026-12-11 14:00:00); // end of the coordinated window, UTC
let account_id = "<AccountObjectId>";
let attacker_ips = dynamic(["203.0.113.10", "203.0.113.20"]);
EntraIdSignInEvents
| where Timestamp > contained_at
| where AccountObjectId == account_id
| where ErrorCode == 0
| where set_has_element(attacker_ips, IPAddress)
| project Timestamp, AccountUpn, AccountObjectId, IPAddress, Country,
          Application, LogonType, UserAgent, IsManaged, IsCompliant
| order by Timestamp asc
```

If the attacker uses a different source, pivot on the identity and application without the IP filter and investigate all successful and failed events. Check `CloudAppEvents`, Entra audit logs and the relevant application/provider logs for post-containment activity. Confirm that the specific compromised authentication method, grant, application, secret or account state has changed.

### 11.4 Verification by plane

| Plane | State check | Activity check |
|---|---|---|
| **Identity** | Account state, sign-in block, authentication methods, password/credential reset, revoke-session action status | No successful attacker-originated sign-ins or token-driven application activity; inspect interactive and non-interactive sign-ins and resource logs |
| **Cloud app / OAuth** | Malicious grant removed/disabled; enterprise app sign-in state; app secret/certificate rotated or revoked | No further use of the compromised app identity, grant or permission path; inspect `CloudAppEvents`, audit logs and app/provider logs |
| **Email** | Malicious rule, delegate and forwarding removed; mail quarantined/soft-deleted; block policy active | No new forwarding or delivery/use of the malicious message; search recipient mailboxes, clicks and mailbox audit |
| **Endpoint** | Defender Action Center/device page shows isolation or remediation state completed and active | No malicious process restart, IOC connection or new attacker activity; retain visibility of permitted security-management traffic |
| **Network** | Firewall/proxy/WAF/NSG/security-group policy is deployed at the intended scope | Flow/proxy/firewall telemetry shows malicious destination or path is blocked; confirm legitimate shared services still work |
| **Cloud workload / IAM** | Credential/key disabled or rotated; security policy attached; resource state recorded | No further API calls or access from the compromised principal/key; inspect provider audit and flow logs |

**If activity continues:** assume a path was missed or the control did not take effect. Return to §5.6, expand the entity graph, select the next effective rung and repeat verification. Escalate immediately if the activity is still causing harm.

---

## 12. Communication

| Audience | When | Content |
|---|---|---|
| Asset / application / data owner | On every 🔔 or 🔴 action; sooner for P1 or active-harm cases where practical | What was contained, why, expected business impact, affected scope, approval needed and contact route |
| Affected user | After identity containment, through a verified out-of-band channel (§8.1) | Account action taken, expected reauthentication, how to validate genuine IT contact and what the user must not do |
| Incident commander / IR lead | Every P1, every Tier 0/1 action, any emergency override or authority exception | Current stage/outcome, scope, actions, verification, service impact, decisions required and unresolved risks |
| DPO / legal / privacy function | As soon as F2 shows personal or regulated data may have left organisational control (suspected or confirmed) | What data, whose, how much, when it left, the **data-exposure awareness time (UTC)** and containment status. The SOC records the awareness time; the notification decision (for example, UK GDPR reporting to the ICO within 72 hours of becoming aware, where required) belongs to this function. |
| IT operations / network / cloud / identity team | When their control or service action is required | Exact target, action requested, change/incident reference, execution owner, urgency, rollback and verification criteria |
| Client (MSSP) | Within the contract notification SLA | Incident scope, containment status, approvals, impact and next update; see §13 |

All incident communications must use a channel the attacker cannot read. Do not discuss containment sequencing or remaining open paths in a potentially compromised mailbox, collaboration session or shared workspace. Record who was notified, when, by whom and through which channel.

## 13. MSSP operation

1. **Client-specific rules of engagement:** every client must have a documented list of response actions the provider may take, the relevant asset groups, severity/stage triggers, approvers, notification windows and out-of-hours defaults.
2. **Actions outside the authorised list are recommendations only.** Send the evidence, proposed action, blast radius and urgency to the client approver. Do not execute while waiting unless the contract explicitly grants emergency authority.
3. **Unreachable client on P1:** follow the contract's default-action clause. If none exists, take only reversible actions already authorised by that client and continue escalation. A SOC analyst must not invent emergency authority.
4. **Tenant boundary:** scope and contain only within the affected client's tenant and managed estate. Never apply one client's rules, indicators, allow-lists or approvals to another client.
5. **Evidence and data handling:** store each client's evidence in the correct segregated case location and comply with contract, privacy, residency and retention obligations.
6. **Notification evidence:** record the client contact attempted, timestamp, channel, response, approval and any missed notification deadline. Escalate repeated non-response through the MSSP service governance route.

---

## 14. Record

Add the following block to the case file. Use UTC for all timestamps. Do not leave an unresolved item blank; enter `unknown`, `not available` or `not applicable` and state why.

```text
HANDOVER:
  SOP-001 version: <...>
  Incident ID: <...>
  Verdict status: <TP | suspected TP (authorisation pending) | BP/FP review>
  Priority / severity / asset tier: <P1-P4> / <...> / <Tier 0-3>
  Stage: claimed <S1-S4> -> confirmed <S1-S4>
  Outcome: <Succeeded | Blocked | Failed | N/A>
  Liveness: <live | historic> — checked at <UTC> — evidence: <...>
  Access path: <open | cannot be ruled out | proven closed> — evidence: <...>
  Track A started: <UTC>
  SOP-001 timebox deadline: <UTC>

MODE: <contain now | scope first | no containment required> — reason: <...>

TRACK A — AUTHORISATION:
  Owner/user contacted: <name or role>
  Identity/channel verified: <yes/no + method>
  Asked at / answered at: <UTC> / <UTC or unreachable>
  Response: <authorised | not authorised | inconclusive | no response>
  Ticket/change/test reference and scope match: <...>

TRACK B — TECHNICAL CORROBORATION:
  Independent sources: <...>
  Queries and UTC windows: <...>
  Key evidence / confidence rationale: <...>
  Outcome evidence: <...>

CONTAINMENT TRIGGER:
  <A owner-confirmed-unauthorised | B high-confidence-malicious | C live-activity override |
   D live S3 spread | E deadline with open access path | none>
  Trigger time: <UTC>
  Parallel containment: <yes/no> — reason: <...>

SCOPE:
  Window: <start UTC> -> <end UTC>
  Tenant/client boundary: <...>
  Accounts / AccountObjectIds: <...>
  Devices / DeviceIds: <...>
  IPs / domains / URLs / hashes: <...>
  Apps / service principals / grants / credentials: <...>
  Mailboxes / messages / rules / delegates: <...>
  Cloud resources / IAM principals / keys: <...>
  Persistence found: <...>
  New pivots / unresolved scope / telemetry gaps: <...>
  Queries and result references: <...>

CONTAINMENT DECISION:
  C1a live: <yes/no + evidence>
  C1b access path open: <open / cannot be ruled out / proven closed + evidence>
  C2 paths to cut: <...>
  C3 blast radius / business impact: <...>
  C4 reversible / evidence captured first: <...>
  C5 authority / technical permission: <...>

LADDER:
  Rung(s): <1-7; list every plane>
  Why lower-impact action was insufficient: <...>
  Approver(s): <name/role or pre-approved authority>
  Execution owner(s): <...>

AUTHORITY AND CHANGE (§7.4):
  Authority basis per action: <IR Policy pre-authorised (matrix entry) | incident approval (L2/L3/IR lead) | emergency change <ref>>
  Emergency change: <ref — raised UTC — approved UTC by <roles> — record completed UTC | N/A>
  Actions outside the matrix without an emergency change: <none | list — deviation entered in exception register <ref>>

COORDINATED WINDOW:
  Start UTC: <...>
  End UTC: <...>
  Actions: <action> on <entity ID> at <UTC> by <role> — approval <...> — action ID/result <...>
  Failed/pending actions: <...>

AUTOMATED ACTIONS VALIDATED:
  <action / target / status / evidence, or none>

EVIDENCE:
  <investigation package / memory or disk capture / identity export / audit logs / query results / hashes>
  Not captured and reason: <...>

VERIFICATION:
  Control state: <...>
  Triggering detection rerun: <query / window / result>
  Identity / app / endpoint / email / network / cloud checks: <...>
  Immediate check: <UTC + result>
  Interim check (~+90m lab checkpoint): <UTC + result or N/A>
  Token/session/provider propagation check: <UTC + result / documented limit>
  +24h check: <UTC + result or pending>
  Further monitoring required: <...>

COMMUNICATION:
  <who / role / when UTC / channel / message / response>

DATA EXPOSURE:
  Status: <none | suspected | confirmed>
  Data involved: <type / owner / volume, or unknown>
  Awareness time: <UTC>
  DPO / legal / privacy notified: <who / UTC / channel, or N/A>

RECONCILIATION:
  <pending | confirmed TP — retain containment and hand to SOP-003 |
   authorised — SOP-001 BP and controlled restoration |
   false positive — SOP-001 FP and release only after impact review |
   inconclusive — maintain proportionate controls and escalate>
  Evidence / approval / restored state: <...>
  Non-reversible consequences (for example, forced reauthentication): <...>

CHANGE HANDOFF (remediation, hardening, recovery):
  <follow-up> — change <ref> — <raised | pending> — owner <...>
  Temporary controls retained at closure: <none | control — converted to change <ref> | removal date>

METHOD: SOP-002 v1.5 (with SOP-001 v1.3)
```

## 15. References

### Standards and incident response framework

- [NIST Cybersecurity Framework 2.0](https://doi.org/10.6028/NIST.CSWP.29) — Respond function, including incident analysis, mitigation, communication and recovery.
- [NIST SP 800-61 Rev. 3: Incident Response Recommendations and Considerations for Cybersecurity Risk Management](https://csrc.nist.gov/pubs/sp/800/61/r3/final) — published April 2025; supersedes SP 800-61 Rev. 2.
- [MITRE ATT&CK](https://attack.mitre.org) — adversary tactics and techniques used to understand incident activity and stage.
- ITIL 4 Change Enablement practice — standard, normal and emergency change types used in §7.4.

### Microsoft identity, audit and access controls

- [Revoke user access in an emergency in Microsoft Entra ID](https://learn.microsoft.com/en-us/entra/identity/users/users-revoke-access)
- [Continuous Access Evaluation in Microsoft Entra](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-continuous-access-evaluation)
- [Microsoft Entra data retention](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-reports-data-retention)
- [Microsoft Entra audit logs](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-audit-logs)
- [Microsoft Entra sign-in logs](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-sign-ins)
- [Microsoft Entra built-in roles and permissions](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/permissions-reference)
- [Application consent management](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/manage-consent-requests)
- [Disable user sign-in for an application](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/disable-user-sign-in-portal)

### Microsoft Defender response and automation

- [Take response actions on a device in Microsoft Defender for Endpoint](https://learn.microsoft.com/en-us/microsoft-365/security/defender-endpoint/respond-machine-alerts?view=o365-worldwide)
- [Network isolation exclusions in Microsoft Defender for Endpoint](https://learn.microsoft.com/en-us/defender-endpoint/isolation-exclusions)
- [Create custom detection rules in Microsoft Defender XDR](https://learn.microsoft.com/en-us/defender-xdr/custom-detection-rules)
- [Automatic attack disruption in Microsoft Defender](https://learn.microsoft.com/en-us/defender-xdr/automatic-attack-disruption)
- [Details and results of an automatic attack disruption action](https://learn.microsoft.com/en-us/defender-xdr/autoad-results)

### Internal procedures

- [SOP-001: Alert and Incident Triage](SOP-001-Alert-and-Incident-Triage.md) — verdict, corroboration, stage, prioritisation, timebox and parallel-containment trigger.
- [SOP-003: Eradication, Remediation and Recovery](SOP-003-Eradication-Remediation-and-Recovery.md) — eradication, service restoration and recovery criteria.
- [POL-IR-001 Incident Response Policy](https://github.com/Vince-SecOperations/secops-governance/blob/main/06-incident-response-policy.md) — source of containment and eradication authority; boundary with change management.
- [Change management procedure](https://github.com/Vince-SecOperations/secops-governance/blob/main/03-change-management-procedure.md) — normal, standard and emergency changes; remediation, hardening and recovery.

---

## Revision history

| Version | Date | Author | Change |
|---|---|---|---|
| 1.0 | 2026-11-22 | Vince-SecOperations | Initial release. |
| 1.1 | 2026-11-22 | Vince-SecOperations | Added containment ladder with executing team per rung, active-harm override and Defender isolation-exclusion controls; added ladder rung to the case record. |
| 1.2 | 2026-11-27 | Vince-SecOperations | From CASE-15 lessons: added contain-now vs scope-first, rapid scoping, coordinated containment window, persistence checks, privileged-identity authority, hybrid/cloud identity controls, evidence export, identity verification and expanded case record. |
| 1.3 | 2026-12-11 | Vince-SecOperations | Consolidated the 1.2 operational controls with the 2026-12-11 two-track authorisation/corroboration model, earliest-trigger logic, stage-driven owner-response posture, reversible-first parallel containment, verification and reconciliation. Aligned the S4/Ongoing timing explicitly with SOP-001 §8.6; clarified that owner silence alone does not prove malicious activity; expanded cloud application/OAuth and workload paths; corrected token/session verification to account for application behaviour and Continuous Access Evaluation; made log-retention and RBAC checks configuration-dependent; expanded evidence, automation and case-record requirements. |
| 1.4 | 2026-12-11 | Vince-SecOperations | Aligned with SOP-001 v1.2. Containment before the verdict is now keyed on **liveness**, not stage: Trigger C fires on live activity visible in the alert's own evidence; historic activity at any stage, including completed S4 exfiltration, is scoped first. Added Trigger E (deadline with an open access path for historic S3/S4), the "no containment required" mode for a proven-closed access path, and the split of C1 into C1a (live?) and C1b (access path open?). Split S4 into live and historic in §5.4. Track A starts at intake with a records check, an insider caveat, and the rule that silence is not evidence but a missing required record is. Clarified that blast radius means the impact of the containment action. Added the DPO / legal / privacy row and data-exposure awareness time (§12, §14). Expanded the handover contract and case record. Rewrote the §6.1 flow. |
| 1.5 | 2026-12-30 | Vince-SecOperations | Separated incident authority from change management. Added §7.4: containment, eradication and reconciliation are authorised by the Incident Response Policy (POL-IR-001), not by change approval; remediation, hardening, recovery and temporary controls retained after closure are change work. Mapped the §7 matrix to ITIL change types (pre-authorised rows as the standard-change catalogue, 🔴 actions as emergency changes) and tied approval timing to liveness. Added the governing-policy header row, the Emergency change and Incident work / change work definitions, the AUTHORITY AND CHANGE and CHANGE HANDOFF blocks in §14, and the policy and change procedure references. Method line updated to SOP-001 v1.3. |