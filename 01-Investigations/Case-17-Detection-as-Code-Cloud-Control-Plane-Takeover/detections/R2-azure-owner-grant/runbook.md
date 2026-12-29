# Runbook: Owner or User Access Administrator granted in Azure

| Field | Value |
|---|---|
| Rule | R2, `Owner or User Access Administrator granted in Azure` |
| Rule ID | `ebb95292-bed4-4ebd-b558-01a91ab6f573` |
| Severity | Medium |
| Schedule | Runs every 15 minutes, query window 2 hours |
| Data source | `AzureActivity` |
| ATT&CK | T1098.003 Account Manipulation: Additional Cloud Roles (Persistence, Privilege Escalation) |
| Source | Storm-0501 and Storm-2949 reporting on cloud control-plane takeover |
| Change ref | CHG-2026-004, `secops-governance#17` |
| Version | 0.2.0 |

## What it fires on

An Azure RBAC role assignment creating Owner or User Access Administrator at any scope: subscription, resource group or individual resource.

These two roles are the ones that matter because they can grant further access. Contributor can do damage; Owner and User Access Administrator can hand the keys to somebody else, which is how a single compromised account becomes a persistent foothold.

## The trap this rule was built around

**Azure records the role and the target only in the operation's Start event.** The first version of this rule read the Success event and could never have fired, because the Success event does not carry the role definition or the principal that received it.

The rule joins the Start and Success events on correlation ID: Start for the detail, Success to confirm it actually happened. Keep that in mind when you write the next Azure control-plane rule, because the same shape applies to most of them.

**`Authorization.evidence.principalId` is the caller's own authorization, not the grantee's.** It is sitting right there in the event and it will name the wrong account. Never use it to establish who received the role.

## What it cannot see

1. **Refused attempts are invisible.** An assignment blocked by RBAC returns AuthorizationFailed and is never written to `AzureActivity`. Someone probing what they can grant leaves no trace here.
2. **Entra directory roles are a different plane.** Global Administrator and the rest are R1's job.
3. **Scope is in the event but not in the severity.** Owner on one storage account and Owner on the subscription produce the same alert. The scope is the first thing to read during triage.
4. **Assignment through a group is not this event.**

## Triage

### F3, start the clock

Claimed stage is Privilege Escalation, **S2 Foothold**, floor P3. Scope decides the rest: Owner at subscription scope is Tier 0 and goes to P1. Owner on a single non-production resource may legitimately sit at P3.

Raise one level if the grantee is a service principal, if the grant was made outside working hours, or if the activity is live.

### Track A, the authorisation question

Check the change register for a change covering this scope, this role and this principal. Azure role assignments at Owner or User Access Administrator level are exactly the activity governance requires a record for, so an absent record resolves Q2 to not authorised at the deadline rather than leaving it unresolved.

### F2, corroborate and scope

**Who received it, and at what scope?** Read these from the Start event, not the Success event.

```kusto
AzureActivity
| where TimeGenerated > ago(24h)
| where OperationNameValue has "ROLEASSIGNMENTS/WRITE"
| where ActivityStatusValue == "Start"
| extend body = parse_json(tostring(parse_json(Properties).requestbody))
| extend Grantee = tostring(body.Properties.PrincipalId),
         RoleDef = tostring(body.Properties.RoleDefinitionId),
         Scope   = tostring(body.Properties.Scope)
| project TimeGenerated, Caller, CallerIpAddress, Grantee, RoleDef, Scope, CorrelationId
| order by TimeGenerated asc
```

Confirm the field path against your own data before relying on it.

**Is the grantee a person or a workload?** Resolve the principal ID in Entra. A service principal receiving Owner is a different and usually worse incident than a named administrator receiving it, because nobody is going to notice it logging in.

**What did the grantee do afterwards?** This is where R3 should also have fired if they went on to run commands on virtual machines.

```kusto
let grantee = "<grantee UPN or object ID>";
AzureActivity
| where TimeGenerated > ago(24h)
| where Caller == grantee
| summarize Count = count(), First = min(TimeGenerated), Last = max(TimeGenerated)
          by OperationNameValue, ActivityStatusValue
| order by Last desc
```

**How did the caller get the right to grant?** Only Owner and User Access Administrator can create role assignments. Whoever made this grant already held one of them, so there is an earlier step. Look for it. If you cannot find it, the caller's standing access is the finding.

**Is the assignment still in place?** Check for a matching `roleAssignments/delete`. A grant followed quickly by a delete is the attacker cleaning up, and it raises confidence rather than lowering it.

**Liveness and access path.** As for R1: the path is open unless the assignment is removed, the caller and the grantee are both contained, and nothing created during the window survives.

## Likely benign positives

| Pattern | How to confirm |
|---|---|
| Infrastructure as code assigning roles during a deployment | Pipeline service principal, assignment scoped to resources created in the same run, standing change |
| A platform team granting Owner on a new resource group | Change record, named human grantee, working hours |
| Vendor or managed service onboarding | Documented engagement, scope matches the contract |
| Authorised testing | The testing calendar, checked before the telemetry |

Exclude the specific principal at the specific scope, with an owner and an expiry. Do not exclude the operation.

## Containment order

1. Remove the role assignment.
2. Contain the grantee.
3. Contain the caller, who is the actual compromise if the grant was not authorised.
4. Check whether the grantee used the access, particularly to create further assignments, write VM extensions or run commands. Anything they created needs removing too.
5. Re-verify by query.

## Escalation

Escalate for any grant at subscription scope, any grant to a service principal that is not accounted for, and any case where you cannot establish how the caller obtained the right to grant.

## Tuning notes

Resist adding Contributor to this rule. It would multiply the volume and Contributor cannot grant further access, which is the property that makes these two roles worth alerting on.

If a deployment pipeline is the main source of volume, the right answer is usually to scope that pipeline's own permissions down rather than to exclude it from the detection.

## In production

A weekly review of standing Owner and User Access Administrator assignments across the estate, using Resource Graph, is the control that pairs with this rule. The rule catches the grant as it happens; the review catches the ones that predate the rule, the ones granted during an outage and never removed, and the service principals nobody can account for.

Run that review expecting to find something you do not recognise, and identify it before you act on it. Removing an unknown privileged identity is as likely to break a vendor integration as it is to evict an attacker, and the difference is five minutes of checking.
