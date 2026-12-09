# Telemetry — coverage and limits

What this case can and cannot see, and the gates that had to be cleared before any of it worked.
This is the defensible-finding half of the case: *"no telemetry collected"* is a different statement
from *"no evidence found,"* and only one of them is a conclusion.

## Tables used

| Table | Product | Role in this case |
|---|---|---|
| `EntraIdSignInEvents` | Entra ID (Defender Advanced Hunting) | 30-day baseline; new-source gate; device-code signal |
| `CloudAppEvents` | Microsoft 365 connector / MDA | the download/exfil events (DR-04, HUNT-01) |
| `SigninLogs` (Sentinel) | Entra ID | fallback for the device-code field if EntraIdSignInEvents lacks it |

## The firewall is blind here — by design of the attack

This intrusion is **cloud-to-cloud**: data goes from the SaaS tenant to the actor's infrastructure and
**never crosses the victim network**. Firewall, proxy and IDS/IPS logs see nothing. That is not a lab
limitation — it is true in production too, and it is the reason identity and SaaS audit telemetry are
the only witnesses. Network telemetry is correctly **out of scope** for this case.

## The ingestion gates (cleared, in order)

A licensed table is not a flowing table. On a fresh tenant this chain had to be walked end to end,
and **each failure hid the next**:

1. **Tenant hydrated.** A new Exchange Online org is "dehydrated"; audit settings cannot be changed
   until `Enable-OrganizationCustomization` has run. Symptom: *"...run Enable-OrganizationCustomization."*
2. **Audit enabled.** `UnifiedAuditLogIngestionEnabled` must be `True`. Until then the connector failed
   with *"Tenant … does not exist"* and Purview search failed with *"Error with the inputs provided."*
3. **Audit store provisioned.** Even after the switch is `True`, the audit store takes time to build
   (up to ~24 h on a new tenant). Symptom while building: `Search-UnifiedAuditLog` returns `BadRequest`.
4. **Connector subscribed.** The Microsoft 365 connector must reach **Connected**.
5. **Table populated.** Only then does `CloudAppEvents` return rows.

**Verify, don't assume:** confirm with data, not with the green status icon.
```kql
CloudAppEvents | where Timestamp > ago(1d)
| summarize count() by Application, ActionType | order by count_ desc
```

## The non-retroactive gotcha (real, cost a day)

**Connector subscriptions are not retroactive and the unified audit log is a separate pipeline from
`CloudAppEvents`.** Files uploaded *before* the connector reached Connected appeared in the unified
audit log (whose ingestion had been on since earlier) but **not** in `CloudAppEvents` (whose
subscription started later). An event can exist in one pipeline and not the other.

Practical rule for the simulation: make sure `CloudAppEvents` is **flowing** (inventory query returns
rows) **before** running the attack, or be ready to investigate the same events through
**Purview → Audit search** / `Search-UnifiedAuditLog` as the fallback.

## Field to confirm before trusting DR-04

DR-04's volume branch reads a size field from `RawEventData`. Confirm the exact field name on live data:
```kql
CloudAppEvents | where Timestamp > ago(1d) | where ActionType has "Download"
| project Timestamp, ActionType, ObjectName, RawEventData | take 5
```
- Field present (expected `FileSizeBytes`) → keep count-or-volume.
- Field absent/empty → drop the volume branch, run **count only**, and record the gap. "Volume not
  available in `CloudAppEvents` for this tenant; would require Purview audit detail" is itself a finding.

## Baseline caveat (documented, accepted)

The lab operator's legitimate sign-ins rotate across a **UK mobile-carrier pool (92.40.x.x, multiple
/24s)**. DR-04 compares on **/24 subnet**, not exact IP, to avoid flooding on carrier rotation.
Residual gap: an attacker signing in from the **same /24** as the user would blend into the baseline.
Accepted for this case; a production version would enrich with ASN / known-good VPN ranges.

## Device-code field (DR-05)

The device-code-flow indicator is reliably exposed in **Sentinel `SigninLogs`**
(`OriginalTransferMethod == "deviceCodeFlow"`). Whether `EntraIdSignInEvents` exposes an equivalent on
this tenant must be **confirmed on live data** before DR-05 is trusted; if not, DR-05 moves to
`SigninLogs`. Noted, not assumed.

---

## Validation (to complete after simulation)

- [ ] `CloudAppEvents` inventory query returns rows (connector confirmed flowing).
- [ ] Size field name confirmed (or volume branch dropped + gap recorded).
- [ ] Device-code field confirmed in `EntraIdSignInEvents` or DR-05 moved to `SigninLogs`.
- [ ] Attack-source /24 confirmed absent from the 30-day baseline before the run.
