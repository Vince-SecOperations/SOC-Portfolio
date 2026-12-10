# Detection strategy — deciding what to ship

How the final detection set was chosen, written for a reader who wants the *reasoning*,
not just the queries. The guiding constraint: **we are a real organisation. We do not know
what the attacker will do. We must catch the behaviour anyway.**

## The lab trap, and the rule that beats it

In the lab we know everything: the source IP (`136.111.158.86`), the app (`Finance-Sync-Tool`),
the 15 files. A production SOC knows **none of that** when it writes the rule. So the test for
every detection is: *would this still fire if I didn't already know this attack?*

- The IP and app name are **evidence read during triage** — columns in the output.
- They are **never predicates** in the `where`. The next attacker uses a different IP and names
  their app `HR-Portal-Connector`. A rule keyed to the lab's IOCs catches one attack, once.

Every rule here is anchored to a **behaviour that generalises**, not to this intrusion's fingerprints.

## One rule or two? Two base detections, plus a correlation.

The behaviours were kept in **separate** rules, for four reasons:

1. **Different stages need different responses.** Initial access → *revoke the session now*.
   Exfil → *you have a breach, start the 72-hour clock*. A merged rule can't tell the responder which.
2. **Dwell time breaks a combined rule.** Access today, exfil next week is normal. A rule that only
   fires on *access AND exfil together* misses the access until the theft happens — too late.
3. **Different false-positive profiles.** New-source sign-in is noisy (travel, VPN); bulk download is
   noisy (someone leaving, backups). ANDing them cuts false positives but also cuts recall — you only
   catch the attacker who does both inside one window.
4. **You don't know which stage you'll catch.** Bet on one rule and you miss the attacker who skips it.

The instinct that "they feel like one thing" is right — but that belongs in a **correlation**, not a
merged base rule: fire **high severity** when the *same identity* trips an initial-access rule **and**
the exfil rule within a window. Detect each behaviour separately; correlate them into one incident.

## Layered across the kill chain

| Stage | Rule | Anchored on |
|---|---|---|
| Initial access | DR-06 new OAuth grant · DR-05 rare device-code sign-in | a new third-party app / a rare auth flow |
| Token use | (new-source sign-in — baseline logic shared with DR-04) | source new to the identity |
| Collection / exfil | **DR-04 bulk download** | the attacker's objective — the durable one |
| Mail exfil / persistence | DR-07 suspicious inbox rule | external forwarding / mail hiding |

If one misses, the next catches. **DR-04 is the crown jewel** because data theft is the one thing the
attacker cannot avoid doing, whatever their entry method — so it is the most durable detection and the
hardest to evade.

## Value above the platform

Microsoft's built-ins fired on this intrusion: *AAD Identity Protection — Anonymous IP*,
*Defender — Activity from a TOR IP address*, *Potential user account compromise*. Two conclusions:

- **Those are reputation-based and brittle.** The lab IP happened to be flagged as TOR/anonymous. A real
  extortion actor on a clean residential proxy or cheap VPS trips none of them. The custom rules fire on
  *behaviour relative to the identity's own baseline*, independent of IP reputation — that is their reason
  to exist.
- **Custom detections should correlate with the built-ins, not duplicate them.** The platform alerts
  corroborate a DR-04/DR-06 hit; they are not a substitute for it.

## Hunt → rule: where DR-04 actually came from

This rule was not invented and then "attacked" to confirm itself. It followed the PEAK order:
intel → hypothesis → hunt → graduate to a rule.

1. Current extortion tradecraft framed the threat (identity-led, cloud-to-cloud exfil).
2. A hunting hypothesis was formed (`hunting/HUNT-01`): *a compromised identity will bulk-download from a
   source new to it.*
3. The hunt ran against the simulated intrusion and proved out.
4. The validated behaviour **graduated into the deployed custom detection, DR-04.**

That is the honest provenance of a good detection: a hypothesis that survived contact with real data.
Not every hypothesis graduates — the device-code idea hit a telemetry wall, and that non-result is a
finding, not a failure (below).

## Validated vs prospective — the line that keeps the case honest

A detection is "validated" only against behaviour that **actually occurred** in the intrusion. Only
**DR-04** meets that bar here — it fired on the real exfil (IT Helpdesk identity, foreign GCP source) and
is deployed as a Defender XDR custom rule. Everything else is a **prospective query**: a ready, correct
detection for a stage this specific run did not exercise.

| Query | Stage | State | Why |
|---|---|---|---|
| **DR-04** bulk download | collection / exfil | **validated + deployed** | fired on the real attack; the crown jewel — data theft is the one thing the actor can't avoid |
| **DR-05** device-code sign-in | initial access | prospective (prevented + gap) | blocked by CA (AADSTS530035); not observable in Defender — Sentinel-only; corroboration signal when deployed |
| **DR-06** new OAuth grant | initial access | prospective | fired, but consent was by the **admin**, not the compromised user — lab setup, not the attack chain |
| **DR-07** suspicious inbox rule | persistence / mail exfil | prospective | not exercised — no inbox rule was created in the attack |

Resisting the urge to call all four "detections" is the discipline. Overclaiming a validated detection
you didn't actually trigger is how a portfolio — and a SOC's confidence in its own coverage — rots.

## Coverage vs confidence (why DR-05 still matters)

Layering across the kill chain gives you **coverage** (catch the attack at some stage). Correlating
multiple hits on the same identity gives you **confidence** (precision). DR-05 is a *corroboration*
signal: on its own a device-code sign-in is weak, but correlated with a new-source sign-in and a bulk
download it turns three medium signals into one high-confidence account takeover. That is why it's worth
keeping designed-and-ready even though it can't run in this tenant today.

A bare-threshold version of DR-04 (`>5 files or >10 MB`, no baseline) is kept only as the **lab
demonstrator** — it floods in production. The baselined form is what ships.

## Principle: evidence in the output — a detection carries its own proof

In Case 15 the MFA rule fired on "22 prompts," but to triage it the analyst had to go **back to the
raw logs** and dissect the rule to find *which IPs* sent those 22 challenges. That is a detection-design
failure, not a triage failure: `summarize count()` collapses the rows and discards the evidence.

**Rule:** anything you would have to re-query during triage must be in the alert output. When a rule
aggregates, carry the pivots forward with `make_set()` / `make_list()` / `min()` / `max()` / `arg_max()`:

- the **source** — IP, /24, country
- the **client** — the actual user-agent strings, not just a family label
- the **magnitude** — count *and* volume
- the **objects** — which files, which app, which permissions, which rule parameters
- the **identity key** — `AccountObjectId`, so the alert maps to the Account entity

DR-04 now outputs the file manifest, the IP, the countries, the full user-agent strings and the counts
in one row. When it fires you read the row and you are done — no dissection, no re-query. Every rule in
this folder follows the same rule: the group-by keys are the entities, everything else is `make_set`'d
into the output.

### Wiring into a Defender custom detection
When you promote a query to a **custom detection rule**, Defender needs columns it can map to **impacted
entities**. Map `AccountObjectId` → Account and `IPAddress` → IP. Keep those as real columns (not buried
inside a `make_set`), or the alert won't attach to an entity and the SOC loses the pivot in the portal.
