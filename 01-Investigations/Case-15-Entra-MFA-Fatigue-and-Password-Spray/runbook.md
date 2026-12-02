# RB-DR02 — MFA Fatigue / Push Bombing

**Runbook for detection DR-02 — "Repeated MFA challenges not satisfied (single identity)"**

| Field | Value |
|---|---|
| Serves detection | `DR-02` (custom detection rule, Defender XDR) |
| ATT&CK | T1621 Multi-Factor Authentication Request Generation · T1078.004 Valid Accounts: Cloud Accounts |
| Default severity | High |
| SLA | Acknowledge ≤ 15 min · Verdict or escalate ≤ 30 min · Contain ≤ 60 min (all from T0) |
| Authority | See **SOP-002 §7.2** — do not reproduce the matrix here |
| Related SOPs | SOP-002 Containment · SOP-004 Evidence Handling |
| Telemetry required | `EntraIdSignInEvents` (Entra ID P1/P2) |
| Version | 1.0 |
| Last validated against live data | ⟨YYYY-MM-DD⟩ |

---

## 1. What fires this

DR-02 counts sign-in events where an MFA challenge was issued and **not satisfied**, aggregated **per identity**, over a rolling window. It fires when one account exceeds the threshold.

Two things about that aggregation you must hold in your head before you touch anything:

- It groups by `AccountObjectId` **only**. The count spans every source IP, every application, every client. A figure of 22 does **not** mean 22 from one place.
- The error codes it counts mean the MFA challenge failed — which means **the password succeeded**. The first wall is already down. This is why DR-02 is High by default rather than Medium.

---

## 2. The clock

**T0 = the incident `createdTime` in Defender XDR.** Not the time you opened it, not the time of the first malicious event.

| Mark | Obligation |
|---|---|
| T0 + 15 | Incident assigned to you. Assignment alone satisfies this — no classification required. |
| T0 + 30 | Verdict recorded, **or** escalated per §8. Escalating stops this clock. |
| T0 + 60 | Containment actions complete, or a documented decision not to contain. |

Deadlines are absolute from T0. If the alert sat unassigned for 12 minutes, you have 3 minutes to acknowledge and 18 to verdict — not 15 and 30.

---

## 3. Known benign causes — check these first

Most DR-02 fires are not attacks. Rule these out before escalating; each takes under a minute.

| Cause | How it looks | Quick confirmation |
|---|---|---|
| Broken Authenticator registration | Steady low-rate failures, one device, one IP, over hours | Check for a recent auth-method registration change in the Entra audit log |
| New phone / device migration | Failures then a success, same country, user's normal IP | Failures stop permanently after the success |
| Legacy client re-auth loop | Same client app repeating, non-interactive, no human pattern | `Application` is constant and non-browser |
| Conditional Access change | Cluster of users all failing at once, same hour | Correlate with CA policy change in audit log |
| User abroad | New country, but plausible travel from last known sign-in | Prior successful sign-ins show the journey |

**If more than one user is failing in the same window, stop and check whether this is a CA change before working it as an attack.** A policy push that breaks MFA for a department looks exactly like a campaign.

---

## 4. Triage — T0 to T0+15

Work these in order. Each question has a query and a meaning.

### Q1 — Is the 22 real, and where did it come from?

The aggregate tells you nothing about distribution. Decompose it first.

```kql
let target = "⟨contact@yourdomain⟩";
EntraIdSignInEvents
| where Timestamp > ago(7d)                     // mirror DR-02's window
| where AccountUpn startswith target
| summarize Attempts = count(),
            First    = min(Timestamp),
            Last     = max(Timestamp)
          by ErrorCode, IPAddress, Country, Application
| order by Attempts desc
```

> **If this returns 0 rows**, you have a filter problem, not a data problem. Strip conditions bottom-up until rows appear — and check you haven't left a placeholder like `"<object ID>"` in the query. Match on `AccountUpn startswith` rather than pasting an object ID.

**Read the output for:**
- **One IP or many?** Many IPs with similar volume = infrastructure rotation, raises confidence it's deliberate.
- **One application or many?** A browser app (`OfficeHome`) alongside a scripted one (PowerShell → Graph) is two different attacker techniques against one account.
- **The time span.** 22 attempts over 4 minutes is a flood. Over 11 hours is low-and-slow, and a different attacker profile.

### Q2 — Which control actually failed?

This is the single most important question in the runbook. Map every `ErrorCode` returned:

| Code | Meaning | Implication |
|---|---|---|
| `50126` | Invalid username or password | **First wall held.** Attacker does not have the password. |
| `500121` | Authentication failed during strong authentication request | **Password was correct.** MFA is the only thing standing. |
| `50074` | Strong authentication required, user did not pass | **Password was correct.** |
| `50076` | MFA required by Conditional Access | **Password was correct.** |
| `50158` | External security challenge not satisfied | **Password was correct.** |
| `53003` | Blocked by Conditional Access | Policy held. Note *which* policy. |
| `50053` | Smart lockout triggered | Volume was high enough to trip lockout. |
| `50140` | Keep-me-signed-in interrupt | Benign; not a failure. |
| `0` | **Success** | Go to §5 immediately. |

**A population of `50126` only is a password attack that failed. A population of `500121`/`50074`/`50076` is an MFA attack against a credential the attacker already holds.** Those are different incidents with different urgency.

### Q3 — Did anything succeed?

```kql
let target = "⟨contact@yourdomain⟩";
EntraIdSignInEvents
| where Timestamp > ago(7d)
| where AccountUpn startswith target
| where ErrorCode == 0
| project Timestamp, IPAddress, Country, City, Application, ClientAppUsed,
          DeviceName, UserAgent, SessionId, RiskLevelAggregated, RiskState
| order by Timestamp asc
```

Compare each success against the pressure window from Q1. **A success that falls inside or just after the failure window, from an IP that appears in the failure set or from a country the user has never used, is a confirmed breakthrough.** Stop triaging and go to §7 — this is a true positive and the clock on containment is running.

### Q4 — What is this identity worth?

Check directory role assignments before you decide severity. A standard user and a User Administrator produce the same alert and completely different incidents.

Record: assigned roles, group memberships that grant access, whether the account is in scope of any Conditional Access policy, and what it can reach.

> **Severity vs priority.** Defender's priority assessment is a computed queue-ranker; the rule's severity is a static label. If they disagree, that disagreement is a finding to record, not an error to resolve. Your SOP matrix sets the SLA; the tool only orders the queue.

---

## 5. Pivots

From what you have, to what you check next.

| You have | Pivot to | Looking for |
|---|---|---|
| Source IP | `EntraIdSignInEvents`, all accounts | Same IP against other identities — is this one user or a campaign? |
| Source IP | Threat intel / ASN lookup | Hosting provider vs residential. Cloud provider = almost never a legitimate user sign-in. |
| `AccountObjectId` | Entra audit log | Auth-method registration changes, role assignments, consent grants **after** the success time |
| `SessionId` | `EntraIdSignInEvents` | Everything that session touched after the breakthrough |
| Successful sign-in time | `CloudAppEvents` | Mailbox rules, file access, sharing links, app consent |
| Account | `EntraIdSpnSignInEvents` | Did they create or use a service principal? App-only auth never appears in the user sign-in table |
| Account | `AlertInfo` / `AlertEvidence` | Identity Protection detections that fired independently of DR-02 |

**On a cloud-only tenant**, `IdentityLogonEvents` and `IdentityInfo` are empty — those need Defender for Identity, which needs on-prem AD. Your corroboration comes from the `RiskLevelAggregated` / `RiskState` columns, from Identity Protection alerts in `AlertInfo`, and from the Entra admin center ID Protection reports (available with P2 — it's the *KQL querying* of that data that is Sentinel-only). Record the gap explicitly in the report; don't let an empty table read as "nothing found."

---

## 6. Evidence capture — do this before you contain

**Entra sign-in and audit logs retain 30 days on P1/P2 (7 days on Free).** Containment actions generate new events and change state. Export first.

- [ ] Sign-in log export (CSV/JSON) covering the full pressure window plus 24h either side
- [ ] Entra audit log export, same window
- [ ] Screenshot of the incident graph and the alert evidence pane
- [ ] The decomposition query output from Q1
- [ ] Role assignments as they stood **before** any change
- [ ] Note the retention cliff date in the case record

Times in Log Analytics are UTC; the Entra admin center renders in local time. **Record everything in UTC and say so**, or you will produce a timeline that disagrees with itself.

---

## 7. Classification — by T0+30

| Verdict | Criteria | Action |
|---|---|---|
| **True Positive** | Pressure present **and** a success inside/after the window from an anomalous source | Contain (§8). Escalate. |
| **True Positive — no breakthrough** | Pressure present, no success, attacker holds a valid password (`500121`/`50074`/`50076` present) | Still escalate. Credential is burned and MFA is the only control left. Password reset required. |
| **Benign True Positive** | The detection is correct and the activity is authorised — e.g. a real VPN triggering anonymous-IP logic | Record as BTP, not FP. Tune with scope and an expiry; see §9. |
| **False Positive** | Detection logic misfired; the described activity didn't occur as characterised | Record the logic fault. Raise a detection-engineering ticket. |

**BTP is not FP.** A correct detection of authorised activity is the rule working. Closing it as a false positive tells the detection engineer their rule is broken when it isn't, and that is how good rules get tuned to death.

A failed attempt still escalates. "It didn't work" is not a verdict — the attacker held a valid password, and the only reason they failed is a control you now know is the last one standing.

---

## 8. Containment — by T0+60

**Authority and approval: SOP-002 §7.2.** Technical permission check: SOP-002 §7.3 — resetting a privileged account's password requires Privileged Authentication Administrator, not User Administrator.

**Scope before you act — SOP-002 §5.2.** The scope window runs from *before* the first malicious activity up to *now*, never from the last observed activity, and covers every observed entity tenant-wide.

Actions, in a single coordinated window (SOP-002 §5.3):

1. Revoke sessions (revokes all refresh tokens)
2. Reset password
3. Re-register / audit MFA methods — **check for attacker-added methods before removing anything**
4. Block sign-in if the account is not needed for business continuity
5. Review and revoke any app consent or service principal created after the breakthrough

> **Token behaviour (SOP-002 §8.1).** A password reset revokes refresh tokens issued *from the password* — a non-password-based browser cookie survives it. "Revoke sessions" revokes all refresh tokens. Access tokens already issued remain valid until expiry (~90 min) unless Continuous Access Evaluation is in force. **This is why the actions go back-to-back rather than one at a time** — partial containment leaves a live route and tells the attacker you've noticed.

**Verify at +90 minutes and +24 hours** using the identity verification query in SOP-002 §11. Containment is not complete when the actions finish; it is complete when the verification comes back clean.

---

## 9. Escalation

**Escalate immediately, without waiting for the 30-minute mark, when any of:**

- A success appears in the pressure window (§4 Q3)
- The identity holds a directory role
- More than one identity shows the same pattern from a shared source
- Containment requires authority above your tier

**Escalate with**, not after: the decomposition output, the error-code breakdown with the first-wall verdict, the success record if any, the role context, and your proposed containment actions. An escalation that forces the receiver to redo your triage has not saved anyone time.

In Defender XDR, raise it as a Case Management task assigned to the receiving tier. Record the handover time — it is the TTV stop.

**MSSP note:** an MSSP has no remediation authority by default. Duty is to recommend precisely, hand over with evidence, and verify the client acted. Contract defines the rest.

---

## 10. Tuning this detection

Do not suppress DR-02 to clear a queue. If tuning is genuinely warranted, every exception entry carries: requester, approver, business justification, narrowest possible scope, expiry date, and the compensating control that watches the gap. Tenant-scoped by default — a global suppression on shared detection content blinds every other customer.

**Known evasions and their companion rules** are documented in `detections/DR-02-evasion-analysis.md`:

| Seam | Evasion | Companion |
|---|---|---|
| Group-by key | Split prompts across several accounts | DR-02a — aggregate by source IP / network |
| Threshold | Send threshold-minus-one | DR-02b — lower volume bar, require a new-country signal |
| Window | Slow below the rate | DR-02c — 24h buckets, scoped to peak < DR-02's bar |
| Filter list | Produce an unlisted error code | Classify outcomes, deny-list the benign |
| Function | Source-side event grouping undercounts | `dcount(SessionId)` rather than `count()` |
| Table | App-only auth | `EntraIdSpnSignInEvents` — separate rule entirely |

**DR-02d (pressure followed by success)** is the one that survives all six, because it is anchored to the attacker's objective rather than their method.

---

## 11. Close-out record

| Field | |
|---|---|
| T0 (incident createdTime, UTC) | |
| Acknowledged (UTC) / MTTA | |
| Verdict recorded or escalated (UTC) / TTV | |
| Containment complete (UTC) / MTTC | |
| Classification | TP / TP-no-breakthrough / BTP / FP |
| Mode | CONTAIN-NOW / SCOPE-FIRST |
| Scope window applied (UTC) | |
| Coordinated window (start–end, UTC) | |
| Entities contained | |
| Verification +90 min / +24 h | |
| Evidence exported before retention cliff | Y / N — cliff date: |
| Detection improvements raised | |

---

## Appendix — query reference

All queries assume `EntraIdSignInEvents` (Defender XDR advanced hunting). Times are UTC.

**A1 — Decomposition** (§4 Q1) — see above.

**A2 — Breakthrough check** (§4 Q3) — see above.

**A3 — Campaign check: is this account the only target?**

```kql
let ips = dynamic(["⟨ip1⟩", "⟨ip2⟩"]);
EntraIdSignInEvents
| where Timestamp > ago(7d)
| where IPAddress in (ips)
| summarize Attempts = count(),
            Codes    = make_set(ErrorCode, 10),
            First    = min(Timestamp),
            Last     = max(Timestamp)
          by AccountUpn, Application
| order by Attempts desc
```

**A4 — Post-compromise activity**

```kql
let target = "⟨contact@yourdomain⟩";
let breach = datetime(⟨YYYY-MM-DD HH:MM:SS⟩);
CloudAppEvents
| where Timestamp > breach
| where AccountDisplayName has "⟨contact⟩" or RawEventData has target
| project Timestamp, Application, ActionType, ActivityType, IPAddress, RawEventData
| order by Timestamp asc
```

**A5 — Scoping query for containment** — see SOP-002 §5.2.

---

*Runbook owner: ⟨name⟩ · Review cadence: quarterly or on telemetry change · Supersedes: none*
