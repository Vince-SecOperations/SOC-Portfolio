# Recall bank

Spaced-repetition source for daily recall. Built from the lessons-learned notes
kept since 21 Nov 2026. The notes are the record of what was done; this file is
the record of what must stay in my head.

How it is used: a set is drawn from here each day, weighted toward the repeat
offenders below and anything in the missed log. Missed questions repeat the
next day and again a week later.

---

## Repeat offenders

Mistakes made more than once. These lead every set until they stop recurring.

| Mistake | Occurrences | The rule |
| --- | --- | --- |
| Reaching for KQL `has` where the match is a substring | 24 Dec (`has "Succe"`), 26 Dec (`has` vs `in~`), 27 Dec (`has "vmaccess"` against `enablevmaccess`) | `has` matches whole terms only. KQL tokenises on non-alphanumeric characters, so a substring inside one token never matches. Use `contains`, or `in~` for a known set |
| Reading `Authorization.evidence` as the grant | 24 Dec, 27 Dec | It describes the **caller's** own authorization, explaining why they were allowed to act. It is not the principal who received the role |
| Trusting the displayed time zone | 24 Dec, 25 Dec, 27 Dec | Defender and Sentinel render in browser local time (UTC+1 here). Every evidence record states UTC |
| Believing an empty result | 24 Dec, 27 Dec | Zero rows is indistinguishable from a quiet environment. No rule is trusted without a known-true positive to test against |

---

## Corrections to earlier notes

| Note | What it says | What is actually true |
| --- | --- | --- |
| 24 Dec governance | "AzureActivity only gives the object ID, which is why R2 could not match my UPN-based watchlist" | Too broad. `Caller` on an AzureActivity event **is a UPN**. What is an object ID is the *grantee* inside a role assignment, and in this tenant it is not reliably exposed at all. Actor and recipient are different fields on different events |

---

## Themes

| # | Theme | Source note |
| --- | --- | --- |
| 1 | NIST CSF 2.0 and the IR lifecycle | 21 Nov |
| 2 | Alert triage: true, false and benign positives | 22 Nov |
| 3 | Phish containment by phish type | 4 Dec |
| 4 | Measuring detection coverage against ATT&CK | 5 Dec |
| 5 | Corroboration and the authorisation check | 11 Dec |
| 6 | SOC automation and read-only playbooks | 12 Dec |
| 7 | Entity timeline analysis | 15 Dec |
| 8 | Ransomware intel, memory forensics, CAB | 16 Dec |
| 9 | Linux web server compromise triage | 17 Dec |
| 10 | CTI tradecraft: seeds, Admiralty, pivoting | 19 Dec |
| 11 | Evidence handling and chain of custody | 23 Dec |
| 12 | Governance, audit and ISO 27001 mapping | 24 Dec |
| 13 | PIM and privileged access | 25 Dec |
| 14 | Detection-as-code | 25 Dec |
| 15 | DLP and Insider Risk Management | 26 Dec |
| 16 | Case 17 detections R1 to R4 and change management | 24 to 27 Dec |
| 17 | AI in the SOC | 27 Dec |

---

## Core facts

Only the facts that are testable and that I have got wrong, hesitated on, or
would need cold in an interview.

### 1. NIST CSF 2.0
- In SP 800-61 Rev 3, Govern, Identify and Protect are **preparation**. Actual incident response is Detect, Respond, Recover.
- Detect covers alerting, triage and analysis. Respond covers containment, eradication and mitigation. Recover covers restoration and monitoring.

### 2. The three triage frameworks
- **Verdict test** asks *what is it*. **Pivot and corroborate** asks *is it real*. **Triage clock** asks *how fast*.
- Verdict outcomes are recorded in the Defender XDR classification and determination fields, not in a comment.
- The verdict test is always a single question about the entity behaving out of character, not a question about the alert's reliability.
- The triage clock starts at the **first malicious action in the data**, not when the alert fired. The gap between the two is the attacker's head start.

### 3. Phish containment
- Credential harvest: attacker holds username and password. A password reset works; they still have to beat MFA.
- AiTM proxy: attacker holds the session cookie and is already authenticated. A password reset does **not** evict them; session revocation is required.
- Consent phish: attacker holds a refresh token bound to an app registration. Neither a reset nor a session revoke works; revoke the consent grant and remove the service principal.
- `IsClickedThrough` means the warning page was bypassed. It does not mean anything was typed.
- The decisive query is in Entra, not email: was there a successful sign-in after the click.
- AiTM signature: a success with MFA satisfied, from a new source, minutes after the click.
- Audit the account's authentication methods **before** resetting. An attacker-registered method plus self-service password reset hands the account straight back.
- The line: the click is not the incident; the sign-in after the click is.

### 4. Coverage measurement
- Three layers: data source coverage (the ceiling), detection coverage at sub-technique level, validation.
- Score rather than mark binary, and score visibility separately from detection. Being able to hunt something is not alerting on it.
- A licensed table can still be empty. Check before claiming coverage.
- ATT&CK is a de facto standard; measuring coverage against it is mature practice, not a compliance requirement.

### 5. Corroboration and the authorisation check
- Two tables in a rule can hold different roles: one supplies evidence, the other supplies the baseline.
- Real corroboration is independent planes agreeing: activity, identity, and platform heuristics.
- `LogonType == nonInteractiveUser` means token refresh, which means a live session.
- Defender custom detections carry a static alert severity. Sentinel analytics rules can map a column via `alertDetailsOverride`.
- The authorisation question can be answered three ways: records (change ticket, pentest schedule), evidence that rules out any legitimate reason, or a person. A person is needed when the activity has a legitimate twin.

### 6. Automation
- The first playbook every SOC builds is incident enrichment with a case comment, and it is read-only.
- Review before trusting: every HTTP call must be GET, with no POST, PATCH or DELETE beyond the comment action.
- Never paste a client secret into an assistant's chat.

### 7. Timeline analysis
- Device timeline answers what the machine did. User timeline answers what the account did and from where.
- It shows one entity at a time, so it cannot line a user's sign-ins up against a device's processes. That is what a hunting query is for.
- Timeline finds the lead; the query proves and documents it.

### 8. SafePay, Volatility 3, CAB
- SafePay advisory AA26-293A, 20 Oct 2026, FBI, CISA and US Secret Service with German and UK agencies.
- Entry via exposed credentials, brute force and VPN access, notably Mullvad IPs, plus phished account profiles.
- UAC bypass and token impersonation, then RDP, remote management tools and stolen admin credentials.
- AnyDesk abused as a backdoor. ShareFinder.ps1 maps AD shares. Mimikatz and dcsync.exe collect credentials.
- Often initial access to encryption in 24 hours or less.
- Encryptor derived from LockBit 3.0, ChaCha20 and RSA hybrid, `.safepay` extension.
- Volatility 3: `windows.info.Info` for OS and architecture; `PsList` and `PsTree` for processes; `DllList` for loaded libraries; `Handles` filtered to Mutant for mutexes; `--dump` to extract; `windows.registry.printkey.PrintKey` for persistence; `windows.cmdline`, `windows.netscan`, and `windows.malfind` for memory that is both executable and writable, which often means injected code.
- CAB is the Change Advisory Board, from ITIL. Standard changes are pre-approved, normal changes go to the CAB, emergency changes go to an ECAB and are documented afterwards.
- Security brings risk, visibility impact, testing and rollback, timing, and written exceptions. Security's own changes go through the CAB too.

### 9. Linux web server triage
- F1 verdict test: did the web server's account do something a web server never does, such as `www-data` starting a shell, `curl`, `wget` or `python`.
- F2 sweeps in order: initial access, execution, privilege, persistence.
- `nginx`, `apache` or `php-fpm` as the parent of a shell is a webshell.
- F3 clock starts at the first malicious request in the access log, not when the alert fired. The gap is the attacker's head start.
- Bash history is not reliable evidence. EDR process events are the record to trust.
- Classic syslog lines carry no year and no time zone. Convert to UTC before building a timeline.
- Before rebuilding, copy the web root and logs and capture memory.
- With no EDR on the box, server logs become primary and corroboration comes from firewall, proxy or WAF.

### 10. CTI tradecraft
- Accept a ThreatFox seed only if: first seen within 14 days, confidence 75% or higher, a checkable reference exists, and "Is compromised?" is False.
- Compromised True means a hacked legitimate server. Its certificate and pages belong to the victim, so pivoting finds victim infrastructure, not the attacker's.
- Opening the reference, a researcher's page, is fine. Opening the IOC itself is not.
- Admiralty: the letter rates source reliability, the number rates the information. An anonymous reporter is F, because reliability cannot be judged. A named reporter with a long history and references is B; a few submissions is C.
- A claim starts at 6. Move to 3 when the reference shows a sensible method, 2 when an independent tool agrees, 1 only when independent sources confirm. A reference on the reporter's own site is not independent.
- Volume shows activity, not accuracy. Spot-check three older IOCs before raising a reporter to B.
- Shodan fingerprints worth copying: `ssl.jarm`, `ssl.cert.fingerprint`, `http.title`, `http.html_hash`, `http.favicon.hash`.
- "No results found" in Shodan is not proof the host is offline. Record it as not indexed as of the date.
- Feature strength is measured by how many other hosts share that feature.

### 11. Evidence and chain of custody
- Two layers: evidence hygiene on every incident, and formal custody only when triggered.
- Triggers: police referral, HR or insider case, lawsuit or legal hold, a regulator, an insurance claim, or an MSSP handing evidence to a client.
- The MDE investigation package needs Defender for Endpoint Plan 2.
- Log evidence means saving the exact KQL, the time range, the run time in UTC, the CSV export and its hash.
- Minute 0: contain nothing. Containment before validation destroys evidence. Capture volatile memory before making changes.
- Minute 15: targeted containment only, with the asset owner and network team notified.
- Minute 60: broad containment, each action executed with the owning team under change control.
- Three things a real SOC does that a lab does not: escalate to real people on a schedule, preserve evidence under custody rules before touching anything, and treat containment as a coordinated business decision.

---

## Weak themes

Themes where more than one question in a single set was missed. These get extra
weight until a full set is cleared.

| Theme | Evidence | Status |
| --- | --- | --- |
| 2. The three triage frameworks | 3 of 10 misses on 27 Dec came from this one framework, across both sets | Core facts added 27 Dec; retest |
| 4. Measuring detection coverage | 2 of 3 questions missed on 27 Dec | Facts already documented; this is a repetition gap, not a documentation gap |

## Exam habits

- 27 Dec: missed a question whose stem asked which option was **not** a trigger, by picking one that was. Read negated stems twice.

## Missed log

Questions answered wrongly. Each repeats the next day and again a week later.
Clear a row only after two consecutive correct answers.

| Date missed | Theme | The question, in short | Repeat 1 | Repeat 2 | Cleared |
| --- | --- | --- | --- | --- | --- |
| 27 Dec | 2 Frameworks | Which question does the verdict test answer (what is it, not is it real) | 28 Dec | 4 Jan |  |
| 27 Dec | 2 Frameworks | The F1 verdict test for a Linux web server (did the account do something it never does) | 28 Dec | 4 Jan |  |
| 27 Dec | 2 Frameworks | When the triage clock starts (first malicious request, not the alert) | 28 Dec | 4 Jan |  |
| 27 Dec | 4 Coverage | Which layer is the ceiling (data source coverage) | 28 Dec | 4 Jan |  |
| 27 Dec | 4 Coverage | Why visibility is scored separately (hunting is not alerting) | 28 Dec | 4 Jan |  |
| 27 Dec | 3 Phishing | Why the sign-in matters more than the click (it decides which containment works) | 28 Dec | 4 Jan |  |
| 27 Dec | 5 Authorisation | When a person is genuinely needed (the activity has a legitimate twin) | 28 Dec | 4 Jan |  |
| 27 Dec | 8 Ransomware | SafePay speed: access to encryption often under 24 hours | 28 Dec | 4 Jan |  |
| 27 Dec | 9 Linux triage | Webshell signature direction: web server process is the PARENT of the shell | 28 Dec | 4 Jan |  |
| 27 Dec | 11 Custody | Misread a negated stem; knowledge was sound. Logged under exam habits | n/a | n/a | Yes |

## 28 Dec 2026: CHG-2026-004 and AD credential attacks

Scored 9/10.

### Missed
| Date | Question | The answer | Repeat on |
|---|---|---|---|
| 28 Dec | Why does re-running a failed GitHub Actions job still fail after the fix is merged? | A re-run replays the original commit SHA. It cannot see anything merged afterwards. Only a new push that the workflow's path filter matches starts a fresh run. | 29 Dec, 4 Jan |

### Retiring
`has` vs `contains` answered correctly on first repeat (28 Dec). One more check on 4 Jan, then retire from repeat offenders.

### Banked this session
- A query period equal to the run frequency gives zero overlap. Events ingested after their window closed are dropped silently, and the rule looks like a quiet environment rather than a broken one. AzureActivity lags 3 to 20 minutes.
- Sentinel Repositories sync runs one way, repo to Sentinel. A portal edit to a managed rule survives only until the next merge.
- The rule GUID is the detection's primary key. It makes a deploy an idempotent upsert; mismatched ids create duplicates instead of updating.
- Windows cannot check out paths containing `< > : " | ? *`, trailing spaces or dots, or reserved device names. Linux and macOS can, so the defect hides until a Windows runner touches the repo.
- Kerberoasting: 4769 with encryption type 0x17. Count distinct SPNs per account, not ticket volume. MDI 2410.
- AS-REP roasting: 4768 with 0x17, pre-auth disabled, no domain account needed. MDI 2412.
- DCSync: 4662 with 1131f6aa or 1131f6ad from a non-DC. MDI 2006.
- krbtgt reset twice, with a gap of at least the maximum ticket lifetime. AD keeps the previous password, and back-to-back resets cause a domain-wide outage.
- Credential Access bands as S2 Foothold in SOP-001, so the stage floor is only P3. Tier 0 and the privileged-account modifier are what drive these to P1.

## 29 Dec 2026: detection scope and the two Run Command APIs

Demonstrated against the 26 Dec telemetry, not published.

- Azure exposes two APIs for the same capability: classic `runCommand/action` and managed `runCommands/write`. A rule filtering only the classic one returned 3 rows over the window; `has_any` on both returned 5. Same data, same attacker, two results.
- The missed rows produce no error and no warning. A detection that is quietly wrong looks exactly like an environment that is quiet. Same failure shape as `has` vs `contains` and as a zero-overlap query window: three different mistakes, one pattern.
- Platforms add API paths and detections get no changelog. Rules rot without anyone touching them.
- Rule: anchor on the attacker's objective, not the method. Methods multiply, objectives do not. "Run code on a VM with no inbound network path" survives Microsoft shipping a third API; "runCommand/action" does not.
- R3 as deployed already covers both. The naive version was never shipped; it was written to show the gap.
