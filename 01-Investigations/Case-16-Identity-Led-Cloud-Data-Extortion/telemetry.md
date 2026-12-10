# Telemetry — coverage and limits

What this case can and cannot see, and the gates that had to be cleared before any of it worked.
This is the defensible-finding half of the case: *"no telemetry collected"* is a different statement
from *"no evidence found,"* and only one of them is a conclusion.

## Tables used

| Table | Product | Role in this case |
|---|---|---|
| `EntraIdSignInEvents` | Entra ID (Defender Advanced Hunting) | 30-day baseline; new-source gate. **No device-code field** (confirmed) |
| `CloudAppEvents` | Microsoft 365 connector / MDA | the download/exfil events (DR-04, HUNT-01) |
| `SigninLogs` (Sentinel) | Entra ID | where the device-code signal actually lives (`OriginalTransferMethod`) — not available in this Defender-only tenant |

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

## Fields confirmed on live data (two that bit us)

Run-first discipline caught two field errors in DR-04 before it was deployed — both fixed:

- **Size field:** `RawEventData.FileSizeBytes` **exists and is populated** → DR-04 keeps count-or-volume.
- **Geo field:** `CloudAppEvents` has **`CountryCode`, not `Country`** — a `Country` reference threw a
  semantic error. Fixed to `CountryCode`.

Lesson: a detection is only as good as the telemetry under it. Confirm every field resolves on live data
*before* promoting a query to a custom detection, or it fails silently on a schedule instead of loudly
in the editor.

## Baseline caveat (documented, accepted)

The lab operator's legitimate sign-ins rotate across a **UK mobile-carrier pool (92.40.x.x, multiple
/24s)**. DR-04 compares on **/24 subnet**, not exact IP, to avoid flooding on carrier rotation.
Residual gap: an attacker signing in from the **same /24** as the user would blend into the baseline.
Accepted for this case; a production version would enrich with ASN / known-good VPN ranges.

## Device-code telemetry gap (confirmed)

`EntraIdSignInEvents` was checked against its live schema: it has **no column for the device-code flow**
— no `AuthenticationProtocol`, no transfer-method field. The device-code signal only exists in Sentinel
`SigninLogs` as `OriginalTransferMethod == "deviceCodeFlow"`. So in a **Defender-XDR-only** tenant,
device-code phishing is a **detection blind spot** until Sentinel is onboarded. `DR-05` is therefore a
prospective, Sentinel-targeted query, not a live Defender detection. (The technique was also *prevented*
here by Conditional Access — AADSTS530035 — so it never succeeded regardless.)

## Actor-attribution caveat (DR-06)

The new-OAuth-grant query (`DR-06`) fired on a real event — a new service principal granted
`Files.Read.All` — but the consent was performed by the **admin identity (enterprise@)**, not the
compromised IT Support user, because only the admin could register/consent the app in this lab. That
grant was **lab setup, not the IT Support attack chain**. The detection is actor-agnostic and valid, but
attributing the grant to the intrusion would be inaccurate — so `DR-06` is kept as a *prospective* query.

---

## Validation status

- [x] `CloudAppEvents` inventory query returns rows (connector confirmed flowing).
- [x] Size field (`FileSizeBytes`) confirmed present; geo field corrected to `CountryCode`.
- [x] Device-code field confirmed **absent** from `EntraIdSignInEvents` → DR-05 is Sentinel-only.
- [x] Attack-source confirmed outside the identity's baseline (GCP host vs UK carrier pool).
- [x] DR-04 fired on the live exfil and was deployed as a custom detection.
