# DR-02 — Evasion Analysis & Companion Rules

**Adversarial review of `DR-02-MFA-Fatigue-Successful-SignIn.kql`**

| Field | Detail |
|---|---|
| Parent rule | `DR-02-MFA-Fatigue-Successful-SignIn.kql` |
| Platform | Microsoft Defender XDR — advanced hunting / custom detection |
| Telemetry | `EntraIdSignInEvents` (Entra ID P1/P2) |
| Purpose of this document | Identify how DR-02 fails, and define companions that cover each gap |
| Review date | ⟨2026-12-04⟩ |
| Analyst | Vincent Chinedu |

> [!NOTE]
> A detection that has never been attacked on paper has not been tested. This document assumes an
> adversary who has read DR-02 and asks, for each design decision, what it costs them to step
> around it. Every companion below is scoped to fire **only on what DR-02 would miss**, so a real
> intrusion does not raise two alerts.

---

## 1. What DR-02 does

Three conditions, in sequence:

1. A burst of MFA-challenge-not-satisfied error codes against **one identity**, within a window
2. Followed by a successful interactive sign-in (`ErrorCode == 0`)
3. From a source **not present in that identity's 30-day baseline** (`leftanti`)

This is already better than a threshold rule — it is anchored to the attacker's objective (getting
in) rather than their method (volume). That is why the evasions below are mostly expensive rather
than trivial. But each of its three conditions is also a seam.

### The seams

| # | Design decision | Attacker's lever |
|---|---|---|
| 1 | `summarize ... by AccountObjectId` | Split the pressure across several identities |
| 2 | Burst threshold | Stay under it and still succeed |
| 3 | Time window | Slow below the rate |
| 4 | Error-code filter list | Produce an outcome not on the list |
| 5 | `leftanti` against the user's source baseline | Succeed from a source the user *has* used |
| 6 | Requires pressure **and** success | Obtain the session without generating pressure |

Seams 5 and 6 are specific to this rule's design and matter more than the generic three.

---

## 2. Evasion 1 — split the group-by key

**The move.** Twenty-two prompts against one account trips the burst. The same twenty-two spread
across three accounts is roughly seven each — under threshold, no burst, DR-02 silent. Splitting
costs the attacker nothing, and against a password-spray-plus-fatigue campaign it is the natural
shape of the attack anyway.

**Companion — DR-02a · pressure from one source across multiple identities**

```kql
let lookback     = 1h;
let min_targets  = 3;
let min_failures = 8;
let known_egress = dynamic(["203.0.113.10", "198.51.100.25"]);   // corporate NAT / VPN egress
let mfa_codes    = dynamic([500121, 50074, 50076, 50203, 50158]);
EntraIdSignInEvents
| where Timestamp > ago(lookback)
| where ErrorCode in (mfa_codes)
| where IPAddress !in (known_egress)
| summarize MfaFailures   = count(),
            TargetedUsers = dcount(AccountObjectId),
            Targets       = make_set(AccountUpn, 25),
            Apps          = make_set(Application, 10),
            First         = min(Timestamp),
            Last          = max(Timestamp)
          by IPAddress, Country
| where TargetedUsers >= min_targets and MfaFailures >= min_failures
| extend DurationMin = datetime_diff('minute', Last, First)
| order by MfaFailures desc
```

Against IP rotation, coarsen the key one level — `format_ipv4(IPAddress, 24)`, or group on `Isp` if
your schema exposes it. ISP beats a /24: an attacker rotating inside one cloud provider stays in one
ASN while crossing many /24s.

> **Case 15 note.** This companion would *not* have improved on DR-02 here — the two sources were
> different providers in different countries, which is exactly the case per-identity aggregation is
> built for. The two rules cover opposite shapes, which is why both are needed.

**False positives:** corporate NAT and VPN concentrators, and a misconfigured ActiveSync client
failing against many mailboxes from one address. Requires a maintained egress allowlist — which is
itself an exception register and governed accordingly.

---

## 3. Evasion 2 — stay under the burst threshold

**The move.** Send threshold-minus-one. You cannot fix this by lowering the threshold; the false
positive rate rises faster than the detection rate.

**Companion — DR-02b · low volume, high context**

Lower the volume bar, raise the contextual bar, so the combination stays rare:

```kql
let lookback  = 1h;
let mfa_codes = dynamic([500121, 50074, 50076, 50203, 50158]);
let baseline =
    EntraIdSignInEvents
    | where Timestamp between (ago(30d) .. ago(1h))
    | where ErrorCode == 0
    | summarize KnownCountries = make_set(Country, 50) by AccountObjectId;
EntraIdSignInEvents
| where Timestamp > ago(lookback)
| where ErrorCode in (mfa_codes)
| summarize MfaFailures = count(),
            Countries   = make_set(Country, 10),
            IPs         = make_set(IPAddress, 20),
            First = min(Timestamp), Last = max(Timestamp)
          by AccountObjectId, AccountUpn
| where MfaFailures >= 4
| join kind=leftouter baseline on AccountObjectId
| extend NewCountry = set_difference(Countries, coalesce(KnownCountries, dynamic([])))
| where array_length(NewCountry) > 0
| project AccountUpn, MfaFailures, NewCountry, IPs, First, Last
```

**False positives:** travel. A user abroad generates exactly this pattern. Suppress where a prior
successful sign-in from that country exists, or run it at informational severity.

---

## 4. Evasion 3 — go slower than the window

**The move.** Four prompts an hour for six hours is twenty-four attempts and never enough in any
single window.

**Companion — DR-02c · low and slow, scoped to the gap**

```kql
let lookback  = 24h;
let bucket    = 1h;
let dr02_bar  = 10;                       // keep in sync with DR-02's burst threshold
let mfa_codes = dynamic([500121, 50074, 50076, 50203, 50158]);
EntraIdSignInEvents
| where Timestamp > ago(lookback)
| where ErrorCode in (mfa_codes)
| summarize PerBucket = count() by AccountObjectId, AccountUpn, Bucket = bin(Timestamp, bucket)
| summarize ActiveBuckets = count(),
            TotalFailures = sum(PerBucket),
            PeakBucket    = max(PerBucket)
          by AccountObjectId, AccountUpn
| where ActiveBuckets >= 5
  and TotalFailures  >= 15
  and PeakBucket     <  dr02_bar          // fires only on what DR-02 could not see
```

The `PeakBucket < dr02_bar` line is the point of the whole document. **A companion rule that also
fires on what the parent caught is not coverage, it is noise** — every real intrusion raises two
alerts, and within a month analysts close one of the pair without reading it.

**False positives:** a broken Authenticator registration retrying all day is genuinely
indistinguishable on volume alone. Suppress where an authentication-method registration change
occurred inside the window.

---

## 5. Evasion 4 — produce an outcome not on the filter list

**The move.** DR-02 enumerates the error codes it treats as MFA failure. Anything unlisted — a code
Microsoft adds, or a failure mode not considered — passes silently. The rule **fails open**.

**Fix in place, not a companion.** Classify outcomes and exclude the known-benign instead:

```kql
| extend Outcome = case(
      ErrorCode == 0,                                      "Success",
      ErrorCode in (50126, 50053),                         "CredentialFailure",   // bad password / lockout
      ErrorCode in (500121, 50074, 50076, 50158, 50203),   "MfaFailure",
      ErrorCode == 53003,                                  "BlockedByCA",
                                                           "OtherFailure")
| where Outcome !in ("Success", "CredentialFailure")
```

Unrecognised codes land in `OtherFailure` and still count. **Allow-listing the known-bad fails open;
deny-listing the known-benign fails closed**, and failing closed is what a detection is for.

---

## 6. Evasion 5 — succeed from a source the user has used

**This is DR-02's most specific weakness**, and it follows directly from the `leftanti` baseline.

**The move, in increasing order of sophistication:**

- Succeed from a residential proxy in the user's own city and ASN, so the source resembles the
  baseline closely enough to fall inside it
- Compromise a device the user genuinely uses, so the source *is* in the baseline
- **Poison the baseline.** Sign in successfully once from the attacker's infrastructure, early and
  quietly. Thirty days later that source is "known" for the user, and the final takeover from the
  same source never trips the `leftanti` at all

The last is the real risk with any baseline-relative rule: **the baseline is built from data the
attacker can contribute to.**

**Companion — DR-02d · baseline integrity**

Watch for a source entering a user's baseline in a way that doesn't look like adoption. Genuine new
sources (a new home, a new laptop) appear and then recur. A poisoning sign-in appears once, goes
quiet, and returns much later:

```kql
let lookback = 60d;
EntraIdSignInEvents
| where Timestamp > ago(lookback)
| where ErrorCode == 0
| summarize Sightings = count(),
            First     = min(Timestamp),
            Last      = max(Timestamp),
            Days      = dcount(bin(Timestamp, 1d))
          by AccountObjectId, AccountUpn, IPAddress, Country
| extend GapDays = datetime_diff('day', Last, First)
| where Days <= 2 and GapDays >= 14            // seen on very few days, but spanning weeks
| order by GapDays desc
```

A source used on two days six weeks apart is not how people adopt a new device. It is how a baseline
gets seeded.

**False positives:** occasional travel, a rarely-used secondary device, a conference once a quarter.
Expect real noise here — run it as a hunt rather than an alerting rule until tuned against a
specific environment.

---

## 7. Evasion 6 — never generate pressure at all

**The move.** DR-02 requires MFA failures *before* the success. An attacker who obtains an
authenticated session another way produces none:

- **AiTM proxy phishing** — the user authenticates for real through the proxy; MFA is satisfied
  legitimately and the session cookie is stolen. Zero failures.
- **Token or cookie theft from the endpoint** — infostealer lifts the session; no sign-in sequence
  at all.
- **App-only authentication** — a compromised app registration with a client secret. No user, no
  MFA, and the events land in `EntraIdSpnSignInEvents`, which DR-02 does not read.

**This is a coverage gap, not an evasion of the logic** — DR-02 is working as designed and the attack
simply happens elsewhere. It is closed by different rules, not by a variant of this one:

- `DR-03` covers the post-takeover pivot, which is the shared tail of all these paths regardless of
  how access was obtained — which is why DR-03 earns its place rather than duplicating DR-02
- A separate rule on `EntraIdSpnSignInEvents` for app-only access
- Impossible-travel / session-anomaly logic for cookie replay

> Worth stating plainly in any report: **DR-02 detects MFA fatigue. It does not detect account
> takeover in general.** Claiming otherwise would overstate the coverage.

---

## 8. Deployment order

Nobody runs four companions for free. Ranked by signal-to-noise:

| Rule | Closes | FP cost | Deploy |
|---|---|---|---|
| **Outcome classification** (§5) | Unlisted error codes | None — it's a fix in place | Immediately |
| **DR-02a** per-source | Identity splitting | Moderate — needs egress allowlist | Second |
| **DR-02c** low and slow | Window evasion | Moderate — needs registration-change suppression | Third |
| **DR-02b** low volume + new country | Threshold evasion | High — travel | Informational severity only |
| **DR-02d** baseline integrity | Baseline poisoning | High | Scheduled hunt, not an alert |

---

## 9. The reusable checklist

Six questions for any detection, written or inherited:

1. **Table** — what authentication path does not land here?
2. **Window** — what rate stays under it?
3. **Filter list** — what is not on it, and does the rule fail open or closed?
4. **Function** — can the source collapse events before you count them?
5. **Group-by key** — what happens when the attacker splits across it?
6. **Threshold** — what does threshold-minus-one look like?

And for any rule that compares against a baseline, a seventh:

7. **Baseline** — can the attacker contribute to the data the baseline is built from?

---

## 10. Validation status

| Rule | Logic written | Validated on live lab data | Tuned |
|---|---|---|---|
| DR-02 (parent) | ✅ | ✅ | ✅ |
| Outcome classification (§5) | ✅ | ⬜ | ⬜ |
| DR-02a | ✅ | ⬜ | ⬜ |
| DR-02b | ✅ | ⬜ | ⬜ |
| DR-02c | ✅ | ⬜ | ⬜ |
| DR-02d | ✅ | ⬜ | ⬜ |

Companion rules are designed and documented; validation against live lab telemetry is outstanding
and tracked here rather than assumed. Thresholds shown are starting points and require tuning
against a specific environment's baseline before deployment.
