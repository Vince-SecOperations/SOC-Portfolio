# Scenario — Identity-Led Cloud Data Extortion

> Defensive case study. This file describes attacker **behaviour** at the level an incident report
> or an ATT&CK technique page does, so the detections and runbook can be understood and tested.
> It is **not** an attack playbook: it contains no offensive steps, tooling, commands or lure text.
> All work is performed in an isolated lab against synthetic data.

## Threat model

A financially motivated extortion actor. Objective: steal business data and monetise it by
threatening to leak it. No ransomware payload is deployed; the actor's leverage is the stolen data
itself. This matches the 2026 pattern in which many "ransomware" actors have dropped encryption
entirely because data theft is faster, harder to recover from, and still pays.

Two properties shape the whole case:

- **Identity-first.** Access is gained through a stolen session, not malware on an endpoint. There is
  no process tree, no dropped binary, no endpoint alert. The first observable is a sign-in.
- **Cloud-to-cloud.** Data moves from the SaaS tenant directly to the actor's own infrastructure. It
  never traverses the victim's network, so firewall, proxy and IDS/IPS logs are blind. Identity and
  SaaS audit logs are the only witnesses.

## Target

The `IT Support` identity (`support@…onmicrosoft.com`) — a plausible high-value target: broad access
to shared documents, and a mailbox that routinely receives automated and support-style prompts, which
makes a device-code lure less conspicuous.

## Attack narrative (behavioural)

1. **Initial access — device-code phishing (T1566).** The actor initiates a device-code
   authentication flow and relays the code to the target in a lure that imitates a routine sign-in
   prompt. The target authenticates, believing the prompt is legitimate. *What a defender sees:* an
   interactive sign-in using the **device-code flow**, which is rare for ordinary users in most
   tenants.
2. **Credential access — token theft (T1528).** The flow yields access and refresh tokens, which the
   actor captures. **No password reaches the actor.** Because the tokens are not derived from the
   password, a later password reset alone does **not** evict the actor — only session/refresh-token
   revocation does. *What a defender sees:* nothing new yet; the tokens are valid.
3. **Valid cloud account (T1078.004).** The actor presents the stolen token and is signed in as the
   cloud account. *What a defender sees:* a successful sign-in — potentially from new infrastructure
   (new IP / ASN / subnet) and a new user-agent family — on an account that was just subject to a
   device-code flow.
4. **Collection — data from cloud storage (T1530).** The actor browses OneDrive/SharePoint and
   performs a **bulk download** of business documents, including files staged to resemble customer
   financial records (synthetic data). *What a defender sees:* a spike of `FileDownloaded` /
   `FileSyncDownloadedFull` events on one identity in a short window — by **count** and/or by
   **volume** — from a source new to that identity.
5. **Exfiltration (T1567).** The downloaded data leaves over the SaaS web service to the actor's
   infrastructure. In a pure cloud-to-cloud case this is the same event as the download; there is no
   separate network egress to observe.
6. **Impact — extortion (T1657).** The actor contacts the business and threatens to leak the data.
   This is a business and IR-process outcome, not a telemetry event. **No encryption occurs**, so
   **T1486 is explicitly absent.**

## Correction to the board label

The sprint board tags this case **T1486 (Data Encrypted for Impact)**. That technique is **not**
present in this scenario: nothing is encrypted. The accurate impact technique for encryptionless
extortion is **T1657 (Financial Theft)**, reached through **T1530** collection and **T1567**
exfiltration. Keeping this precise is part of the point of the case — it demonstrates understanding
that "ransomware" in 2026 frequently means data theft, not encryption.

## Lab-setup notes (honest about what is real)

- **Mail delivery.** So the simulated device-code lure reliably lands for the exercise, the attack
  sender domain/IP is allow-listed in the lab's mail flow. This is a **lab artifact, not an attacker
  technique** — in production, delivery would depend on the lure evading mail filtering (part of
  T1566). It is recorded here so the case does not overstate what was demonstrated.
- **Attack source.** The "attacker" sign-in originates from infrastructure outside the target
  identity's normal pattern. Note that the lab operator's own baseline sign-ins come from a UK mobile
  carrier pool (92.40.x.x, multiple /24s), so the attack source must be genuinely outside that pool
  (e.g. a VPN exit or remote host) for the new-source logic to fire. See
  `detections/DR-04-cloud-bulk-download.kql`.
- **Decoy data.** Every staged file contains synthetic values only — no real personal or customer
  data. The ~30 MB decoy exercises the volume branch of DR-04; the smaller files exercise the count
  branch.

## Detection strategy

- **Primary (DR-04):** catch the **collection/exfiltration** behaviour — bulk download from a source
  new to the identity — because it is the actor's objective and varies least. Anchored to objective
  (sustained bulk access from an unfamiliar source), not to method (a fixed file count or byte total),
  which an actor can trivially tune under.
- **Companion (DR-05):** catch the **initial access** — anomalous device-code-flow sign-ins — so the
  intrusion can also be caught one step earlier. Scoped to the gap DR-04 does not cover.

Validation of both is pending the simulation run.
