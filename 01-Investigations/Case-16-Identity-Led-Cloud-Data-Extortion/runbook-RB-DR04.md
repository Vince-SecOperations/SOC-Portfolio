# RB-DR04 — Response runbook: bulk cloud data download / exfiltration

| | |
|---|---|
| **Detection** | DR-04 (validated + deployed). Device-code initial access (DR-05) is prospective / Sentinel-only in this tenant — look for it during investigation if Sentinel is present. |
| **Case** | Case 16 — Identity-Led Cloud Data Extortion |
| **ATT&CK** | T1530 Data from Cloud Storage · T1567 Exfiltration Over Web Service |
| **Severity on fire** | Medium–High (see DR-04 scoring); treat any confirmed TP as a **suspected data breach** |
| **References** | SOP-002 (containment), SOP-003 (eradication/recovery + breach posture) |

> Runbook = what changes with the telemetry (queries, pivots, thresholds). Standing authority,
> SLA and evidence standards live in the SOPs; this runbook references them, it does not duplicate them.

---

## What fired

A bulk download (`FileDownloaded` / `FileSyncDownloadedFull`) on one identity, from a **/24 new to
that identity's 30-day sign-in baseline**, over the count **or** volume floor. This is the
collection/exfiltration step of an identity-led extortion intrusion. The actor most likely holds a
**stolen session token**, not the password.

## Clock (T0 = first download in the window)

- **T0 + 15 min** — triage Q1–Q4, reach a verdict.
- **T0 + 30 min** — if TP, containment actions executed in one coordinated window.
- **T0 + 60 min** — containment re-verified; breach-posture decision started (SOP-003).

---

## Triage

**Q1 — Is the source genuinely foreign to the user?**
Confirm the alert /24 is not a baseline gap (e.g. a new legitimate VPN). Check the user's recent
successful sign-ins and whether a DR-05 device-code hit precedes this on the same identity.
```kql
EntraIdSignInEvents
| where Timestamp > ago(7d)
| where AccountObjectId == "<AccountObjectId>"
| where ErrorCode == 0
| project Timestamp, IPAddress, Country, UserAgent, Application, AuthenticationProtocol
| order by Timestamp desc
```

**Q2 — What was taken, and how much?**
Enumerate the downloaded objects and the volume. This feeds the breach assessment.
```kql
CloudAppEvents
| where Timestamp between (datetime(<First>) .. datetime(<Last>))
| where AccountObjectId == "<AccountObjectId>"
| where ActionType in ("FileDownloaded","FileSyncDownloadedFull")
| extend SizeBytes = tolong(RawEventData.FileSizeBytes)
| project Timestamp, ObjectName, SizeBytes, IPAddress, UserAgent
| order by Timestamp asc
```

**Q3 — Is the session still live, and how did it start?**
Look for the device-code initial access (DR-05) and for continued activity after T0. If the session
is active, containment is urgent.

**Q4 — Did the actor establish persistence?**
Check for new MFA methods, app/OAuth consent grants, inbox rules or mail forwarding on the identity
(an actor who has the account often plants a quieter way back).
```kql
CloudAppEvents
| where Timestamp > ago(1d)
| where AccountObjectId == "<AccountObjectId>"
| where ActionType has_any ("Consent","Add","New-InboxRule","Set-Mailbox","UpdateMFA","Register")
| project Timestamp, ActionType, RawEventData
```

## Classification

| Verdict | Meaning |
|---|---|
| **TP — data theft** | Bulk download from a foreign source on a session the user did not initiate. |
| **TP — no breakthrough** | Foreign source but access blocked / session already dead; no data left. |
| **Benign-TP** | Real user on a genuinely new network (new VPN, travel) doing legitimate bulk work. |
| **FP** | Baseline gap (known source mis-scored) or non-exfil action mislabelled. |

## Containment (TP) — one coordinated window (SOP-002)

Order matters, because the actor holds a **token, not the password**:

1. **Revoke sessions / refresh tokens** for the identity — this is the action that actually evicts a
   stolen session. A password reset **alone does not**, because the tokens are not password-derived.
2. **Reset the password** as well (closes the device-code re-auth path).
3. **Remove any persistence found in Q4** — added MFA methods, OAuth grants, inbox rules, forwarding.
   Check for **federation / trust changes** at tenant level if the identity was privileged.
4. **Block the source** /24 or IP where appropriate, as a speed-bump (not the primary control).
5. Scope the window **from before the first malicious activity to now**, and execute every action
   together so no route is left open and partial containment does not tip off the actor.
6. Treat containment as complete **only after scheduled re-verification** (T0 + 60), not when the
   actions finish.

## Breach posture (SOP-003)

A confirmed TP here is a **suspected personal-data breach**. Start the breach assessment immediately:
what data classes were in the downloaded objects, how many records, whose. If personal data of
individuals is involved, the **UK GDPR 72-hour notification clock to the ICO** may apply — escalate to
the breach decision-maker; this is a business/legal call, not an analyst call. Preserve the DR-04/DR-05
evidence and the download manifest from Q2.

## Escalation

Escalate with: the identity, the source /24, the Q2 download manifest (objects + volume), the DR-05
correlation if present, actions taken, and outstanding risk. Flag explicitly whether the session was
**live at containment** and whether **persistence** was found.

## Close-out

Verdict · outcome · priority · evidence (DR-04/DR-05 rows, download manifest) · root cause ·
follow-up (detection tuning, any new runbook step). Feed the post-incident review back into DR-04
thresholds and the SOPs.

---

## Validation (to complete after simulation)

- [ ] Walk the runbook against the live simulated incident end to end.
- [ ] Confirm session revocation evicts the stolen session and password-reset-alone does not.
- [ ] Record actual time-to-contain against the clock above.
