# Runbook: VMAccess extension write on an Azure VM

| Field | Value |
|---|---|
| Rule | R4, `VMAccess extension write on an Azure VM` |
| Rule ID | `cd692f9e-b0b4-4467-8bc2-aa8340d72b12` |
| Severity | Medium |
| Schedule | Runs every 1 hour, query window 2 hours, rule period 2 hours |
| Data source | `AzureActivity` |
| ATT&CK | T1098.004 Account Manipulation: SSH Authorized Keys; T1136.001 Create Account: Local Account |
| Source | Storm-0501 and Storm-2949 reporting on cloud control-plane takeover |
| Change ref | CHG-2026-004, `secops-governance#17` |
| Version | 0.2.0 |

## What it fires on

A successful write of the VMAccess extension to a virtual machine. VMAccess is Microsoft's own extension for recovering access to a machine: it can create or reset a local administrator account, reset a password, or add an SSH key.

Attackers use it for exactly what it is built for. It gives them a local account on the machine that survives the cloud identity they entered with being disabled, and it needs no network path to the machine at all, only control-plane rights.

## What it cannot see

1. **Adding and removing a local account are the same event.** Both are `virtualmachines/extensions/write`. The control plane cannot tell you which happened. Only the guest can.
2. **The extension is named `enablevmaccess`, so the filter must use `contains`, not `has`.** KQL tokenises on non-alphanumeric characters, and `enablevmaccess` is a single term, so `has "vmaccess"` matches nothing. A `has` filter here returns zero rows and looks exactly like a quiet environment. This cost us a cycle during testing on 26 December.
3. **The account name and password are not in the activity log.** You will not learn which account was created from `AzureActivity`.
4. **Refused attempts are invisible.** An extension write blocked by RBAC never reaches `AzureActivity`.

## Triage

### F3, start the clock

Claimed stage is Persistence, which bands as **S2 Foothold**, floor P3. Asset tier decides the real priority. Apply the S2 timebox multiplier of 0.75.

Raise the priority one level if the caller is privileged, if more than one machine is affected, or if the activity is live.

Launch the authorisation check immediately. VMAccess has a legitimate twin: it is the tool an administrator reaches for when somebody is locked out, so the evidence alone will show unusual and only authorisation will show malicious.

### Track A, the authorisation question

Ask whether a genuine lockout or recovery was in progress. The question to put to the owner is specific: *did you, or an approved process, write the VMAccess extension to `<machine>` at `<time UTC>`?* Not "have you been working on that server".

An answer counts only if it matches the actor, the machine, the time and what was done. "I sometimes use VMAccess" authorises nothing.

If governance requires a record for administrative access recovery and none exists, and the owner is unreachable at the deadline, Q2 resolves to not authorised.

### F2, corroborate and scope

**Was an account added or a password reset, and which account?** The control plane will not tell you. Go to the guest.

```kusto
// Windows: local account created, enabled, or added to a group
let vm = "<vm name>";
DeviceEvents
| where TimeGenerated > ago(24h)
| where DeviceName startswith vm
| where ActionType in ("UserAccountCreated", "UserAccountModified", "UserAccountAddedToLocalGroup")
| project TimeGenerated, DeviceName, ActionType, AccountName, InitiatingProcessAccountName
| order by TimeGenerated asc
```

If the machine is not onboarded to Defender for Endpoint, the equivalents are Security event 4720 for account creation, 4732 for addition to a local group, and 4724 for a password reset. On Linux, check `/etc/passwd`, `/etc/shadow` timestamps and `~/.ssh/authorized_keys`.

If there is no guest telemetry at all, say so. Record "no telemetry was collected" rather than "no evidence was found". Only one of those is a defensible finding, and the difference matters when this becomes a report.

**Is the extension still on the machine?**

```kusto
let vm = "<vm name>";
AzureActivity
| where TimeGenerated > ago(30d)
| where OperationNameValue has_any ("VIRTUALMACHINES/EXTENSIONS/WRITE", "VIRTUALMACHINES/EXTENSIONS/DELETE")
| extend TargetVM       = extract(@"/virtualmachines/([^/]+)", 1, tolower(_ResourceId)),
         ExtensionName  = extract(@"/extensions/([^/]+)", 1, tolower(_ResourceId))
| where TargetVM == tolower(vm) and ExtensionName contains "vmaccess"
| project TimeGenerated, Caller, CallerIpAddress, OperationNameValue, ActivityStatusValue
| order by TimeGenerated asc
```

A write followed shortly by another write is the add-then-remove pattern: the attacker cleaning up after themselves. Treat that as more suspicious, not less.

**How did the caller get the rights?** Extension write needs Virtual Machine Contributor or similar. Look for a role grant in the preceding day and check whether R3 also fired.

**What else has this caller done?** Same seven-day caller sweep as R3.

**Liveness.** Re-run the rule's query from the alert's last activity to now, and widen to all operations by that caller, not just extension writes.

**Access path.** Open unless every one of these is verified after the attacker's last activity: the local account removed or disabled on the machine, the cloud identity contained, the role assignment removed, and the extension removed. A local administrator account is a path that does not depend on the cloud identity at all, which is the whole reason the technique exists. Containing the Entra account and leaving the local account in place closes nothing.

## Likely benign positives

| Pattern | How to confirm |
|---|---|
| Genuine lockout recovery by an administrator | Helpdesk ticket, a failed logon history on that machine beforehand, the owner confirms |
| Automation that resets credentials on build or rebuild | Service principal, happens close to VM creation, same shape every time |
| Configuration tooling that manages SSH keys at scale | Many machines in one window, identical caller, standing change |
| Authorised testing | The testing calendar, checked first |

## Containment order

As with R3, privilege before machine. The local account is only useful while the attacker can still reach the machine, but the role is what lets them recreate it.

1. Remove the role assignment that permitted the extension write.
2. Disable the cloud identity, reset its credential, revoke sessions.
3. On the machine: identify and remove the local account or the SSH key, and reset any password that was changed. Do this with the machine isolated if the activity was live.
4. Remove the VMAccess extension.
5. Sweep for other persistence created in the same window: scheduled tasks, services, additional extensions, other local accounts.
6. Re-verify each step with a query.

If you cannot establish from guest telemetry what the extension actually did, rebuild the machine. An unknown local account on a machine you are guessing about is not a contained incident.

## Escalation

Escalate when: more than one machine is affected; the caller is an unaccounted service principal; the machine holds production or regulated data; guest telemetry is absent so the action cannot be established; or the timebox expires without a verdict.

## Tuning notes

Do not tune by narrowing the extension filter. `contains "vmaccess"` is deliberately broad because the extension publisher prefixes the name, and a tighter match is how this rule silently stops working.

If a build pipeline generates steady volume, exclude that specific service principal at that specific scope, with an owner and an expiry date, and keep a companion rule that alerts if the same principal writes the extension outside its normal window.

## In production

The reason this rule exists at Medium rather than Low is that it survives the usual containment. A SOC that disables the compromised Entra account, revokes the sessions and closes the case has not removed the attacker if VMAccess ran, because the local account does not care about the cloud identity. That is a containment-completeness problem, and the only reliable fix is a written containment order that puts guest-level persistence in scope rather than treating identity containment as the end of the job.

The preventive control is not detection. It is not having standing contributor rights on virtual machines in the first place, and having guest telemetry on every machine so that "what did it do" is answerable within the triage timebox rather than after a rebuild.
