# Runbook: VM Run Command soon after a role grant on that VM

| Field | Value |
|---|---|
| Rule | R3, `VM Run Command soon after a role grant on that VM` |
| Rule ID | `30921f10-1957-44e7-bbd0-203b5815864e` |
| Severity | Medium |
| Schedule | Runs every 1 hour, query window 2 hours, grant lookback 25 hours |
| Data source | `AzureActivity` |
| ATT&CK | T1651 Cloud Administration Command (Execution); T1098.003 for the grant step (Privilege Escalation) |
| Source | Storm-0501 and Storm-2949 reporting on cloud control-plane takeover |
| Change ref | CHG-2026-004, `secops-governance#17` |
| Version | 0.2.0 |

## What it fires on

A successful Run Command against a virtual machine, by either the classic (`runCommand/action`) or managed (`runCommands/write`) API, where a role was granted on that same virtual machine within the previous 24 hours and the caller running the command is not the account that made the grant.

The pairing is the point. A Run Command on its own is routine administration. A Run Command on a machine somebody was given rights to yesterday, executed by a different identity, is the shape of an attacker who escalated and then used what they took.

## What it cannot see

Read these before triaging, because each one changes what an empty result means.

1. **It correlates on resource and time, not identity.** The grant is matched to the command by the virtual machine they share. A role granted at resource group or subscription scope, followed by commands on a machine inside that scope, is missed entirely. Carried as a follow-up on the CHG-2026-004 PIR.
2. **Refused attempts are invisible.** A Run Command blocked by RBAC returns AuthorizationFailed and is never written to `AzureActivity`. An attacker probing what they can reach leaves no trace here.
3. **`Authorization.evidence.principalId` is the caller's own authorization, not the grantee's.** It will mislead you into naming the wrong account. Never use it to establish who received the role.
4. **The control plane records that a command ran, not what it ran.** The script content is not in `AzureActivity`. Establishing what was executed needs guest-level telemetry.

## Triage

Run order follows SOP-001: F3 to start the clock, F2 to corroborate, F1 for the verdict, F3 to decide.

### F3, start the clock

Claimed stage is Execution, which bands as **S2 Foothold**, so the floor is P3. The asset tier does the real work here: a virtual machine in the control plane of a lab or production subscription is usually Tier 0 or Tier 1, which puts this at P1 or P2 on the matrix. Apply the S2 timebox multiplier of 0.75.

Launch the authorisation check now, not after corroborating. It is the slowest dependency.

### Track A, the authorisation question

Was there a change record, maintenance window or approved automation covering both the grant and the command?

Check the `ApprovedChanges` watchlist first. If the alert carries a change number in its custom details, read that change and confirm it covers this actor, this machine and this time. A change that authorised the grant does not automatically authorise the command.

Governance requires a record for privileged role grants. If none exists and the owner cannot be reached by the deadline, Q2 resolves to **not authorised** and the verdict is true positive. Silence is not evidence; a missing required record is.

### F2, corroborate and scope

**Who actually received the role?** The grantee is in the Start event, not the Success event. Confirm the field path against your own data before relying on it.

```kusto
AzureActivity
| where TimeGenerated > ago(25h)
| where OperationNameValue has "ROLEASSIGNMENTS/WRITE"
| where ActivityStatusValue == "Start"
| extend body = parse_json(tostring(parse_json(Properties).requestbody))
| extend Grantee  = tostring(body.Properties.PrincipalId),
         RoleDef  = tostring(body.Properties.RoleDefinitionId),
         Scope    = tostring(body.Properties.Scope)
| project TimeGenerated, Caller, Grantee, RoleDef, Scope, CorrelationId
| order by TimeGenerated asc
```

**What else has the caller touched?** Scope is the question at S2, not whether it happened.

```kusto
let caller = "<caller UPN or object ID>";
AzureActivity
| where TimeGenerated > ago(7d)
| where Caller == caller
| summarize Operations = count(),
            First = min(TimeGenerated), Last = max(TimeGenerated)
          by OperationNameValue, ActivityStatusValue
| order by Last desc
```

**Did the same caller reach other machines?**

```kusto
let caller = "<caller UPN or object ID>";
AzureActivity
| where TimeGenerated > ago(7d)
| where Caller == caller
| extend VM = extract(@"/virtualmachines/([^/]+)", 1, tolower(_ResourceId))
| where isnotempty(VM)
| summarize Operations = make_set(OperationNameValue, 20), Count = count() by VM
```

**What did the command actually run?** Not available in `AzureActivity`. Go to the guest: `DeviceProcessEvents` in Defender for Endpoint if the machine is onboarded, otherwise the VM's own process and script-block logs. If the machine has no endpoint telemetry, record that as a coverage gap rather than concluding nothing harmful ran.

**Liveness.** Re-run the rule's own query from the alert's last activity to now. Any further Run Command from that caller means live.

**Access path.** Open unless all of these are true, each verified after the attacker's last activity: the role assignment removed, the identity disabled or its password reset with sessions revoked, and any local account or persistence created on the machine removed. Absence of further commands proves not live. It never proves the path is closed.

### F1, the verdict

Q1 from F2, Q2 from Track A. Outcome never moves the verdict. A Run Command that ran and achieved nothing is still a true positive if it was not authorised.

## Likely benign positives

| Pattern | How to confirm |
|---|---|
| Automation or configuration tooling granted rights then executing against new machines | Service principal, regular cadence, identical command shape across machines, covered by a standing change |
| Onboarding or build pipeline that grants an identity rights to a freshly created machine | Grant and command within minutes of VM creation, same pipeline identity |
| An administrator granting rights to a colleague who then does the work | Two human accounts, a ticket covering both, normal hours |
| Authorised testing or red team activity | The testing calendar, checked before the telemetry |

A benign positive gets the narrowest workable exclusion: that principal, that scope, that operation, with an expiry date. Never a blanket suppression of the operation.

## Containment order

**Order matters more than speed here.** Remove the privilege before cleaning the machine. If you rebuild or clean the VM while the attacker still holds the role, they simply run the command again on the replacement.

1. Remove the role assignment that enabled the command.
2. Disable the identity, reset its credential and revoke its sessions. For a service principal, remove the credential rather than disabling the application, unless you can accept what disabling it breaks.
3. Confirm no new role assignment, credential or authentication method was created during the window. This is the step people skip, and it is how the attacker comes back.
4. Only now deal with the machine: isolate, inspect for local accounts, scheduled tasks, services and extensions created during the window, and rebuild if the guest telemetry does not let you prove what ran.
5. Re-verify each step with a query rather than assuming the action took effect.

Containment is complete only after scheduled re-verification.

## Escalation

Escalate with the evidence, the actions already taken and the outstanding risk, when any of these hold: the granted role reaches beyond a single machine; the caller is a service principal you cannot account for; the machine carries production data; the guest telemetry is missing so you cannot establish what ran; or the timebox expires without a verdict.

## Tuning notes

The 24-hour correlation window is a judgement, not a standard. Shorten it and you miss a patient attacker; lengthen it and routine administration starts pairing with unrelated grants. Review it against your own grant volume rather than copying it.

Do not tune this rule by excluding the Run Command operation. The operation is the detection. Exclude principals, narrowly, with an owner and an expiry date.

## In production

The grant and the execution usually sit with different teams, so this alert lands between them. The SOC triages and decides; the platform or identity team owns the role assignment and the machine. That boundary is agreed in the RACI before the incident, otherwise the first twenty minutes go on working out who removes the role.

The structural control is tiering. A virtual machine in a subscription that holds Tier 0 workloads is Tier 0 itself, and standing contributor rights on it should not exist. Where privileged identity management is available, the grant is time-bound and expires on its own, which removes most of this rule's volume. Where it is not, the grant is a change with a window, and this rule is the thing that notices when one happens without a change behind it.
