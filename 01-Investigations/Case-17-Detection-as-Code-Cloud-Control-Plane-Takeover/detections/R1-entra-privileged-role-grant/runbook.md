# Runbook: Privileged Entra role granted or removed

| Field | Value |
|---|---|
| Rule | R1, `Privileged Entra role granted or removed` |
| Rule ID | `492d8585-d524-4c7e-a043-51594107e47c` |
| Severity | High |
| Schedule | Runs every 15 minutes, query window 2 hours |
| Data source | `AuditLogs` (Entra ID), joined to the `ApprovedChanges` watchlist |
| ATT&CK | T1098.003 Account Manipulation: Additional Cloud Roles (Persistence, Privilege Escalation) |
| Source | Storm-0501 and Storm-2949 reporting on cloud control-plane takeover |
| Change ref | CHG-2026-004, `secops-governance#17` |
| Version | 0.2.0 |

## What it fires on

A privileged Entra directory role added to, or removed from, an account. The watched set is Global Administrator, Privileged Role Administrator, User Administrator, Authentication Administrator, Privileged Authentication Administrator, Application Administrator, Cloud Application Administrator and Helpdesk Administrator.

**Removal fires as well as addition, and that is deliberate.** An attacker who grants themselves a role, uses it and removes it leaves a shorter trail than one who leaves it in place. A rule that only watches additions tells you somebody escalated but never that they tidied up.

The alert is enriched from the `ApprovedChanges` watchlist with a change number where one matches. **It tags, it does not suppress.** An approved change still raises an alert, so the audit trail exists either way, and an unrecorded grant still stands out because its change field is empty.

## What it cannot see

1. **Azure RBAC is a different plane.** This rule covers Entra directory roles only. Owner and User Access Administrator grants on Azure resources are R2's job. An attacker who takes the subscription rather than the directory does not appear here.
2. **Administrative units scope a role; the rule does not read the scope.** A User Administrator scoped to one department and one scoped to the whole tenant look the same in this alert. Check the scope during triage, not from the alert.
3. **The watchlist only knows what you put in it.** A change raised but never added to the watchlist produces an alert with no change number, which looks identical to an unauthorised grant.
4. **Role assignment through a group is not the same event.** Adding a user to a group that holds a role is a group membership change, not a role assignment.

## Triage

### F3, start the clock

Claimed stage is Privilege Escalation, which bands as **S2 Foothold**, floor P3. Directory roles are the identity control plane, so the asset is Tier 0 and the matrix puts High severity against Tier 0 at **P1**. Apply the S2 timebox multiplier of 0.75.

Global Administrator granted to anything is P1 with no argument.

### Track A, the authorisation question

Read the alert's change field first. If it carries a change number, open that change and confirm it covers **this target account, this role and this time**. A change that authorised a User Administrator grant to one person does not authorise the same role going to someone else an hour later.

If the field is empty, governance requires a record for privileged role grants, so an absent record resolves Q2 to not authorised at the deadline. Ask the accountable owner out of band, never through a mailbox or Teams session that may itself be compromised.

### F2, corroborate and scope

**Who did it, to whom, and from where?** The alert carries Actor, Target and ActorIp. Confirm the actor's sign-in that performed the action looks like them.

```kusto
let actor = "<actor UPN>";
SigninLogs
| where TimeGenerated > ago(7d)
| where UserPrincipalName =~ actor
| summarize Signins = count(), Countries = make_set(Location, 10),
            IPs = make_set(IPAddress, 20), Apps = make_set(AppDisplayName, 20),
            Risk = make_set(RiskLevelDuringSignIn, 5)
          by bin(TimeGenerated, 1d)
| order by TimeGenerated desc
```

**What else did the actor change in the window?** Role grants rarely travel alone.

```kusto
let actor = "<actor UPN>";
AuditLogs
| where TimeGenerated > ago(24h)
| where tostring(InitiatedBy.user.userPrincipalName) =~ actor
     or tostring(InitiatedBy.app.displayName) =~ actor
| project TimeGenerated, OperationName, Category, Result,
          Target = tostring(TargetResources[0].userPrincipalName),
          Detail = tostring(TargetResources[0].modifiedProperties)
| order by TimeGenerated asc
```

Look in particular for authentication methods registered, application credentials added, consent grants, and other role assignments. Those are the persistence that outlives the role you are about to remove.

**What has the target account done since receiving the role?** This is the question that sets severity. A role granted and unused is a different incident from a role granted and immediately exercised.

**Liveness.** Re-run the rule's query and the target's sign-in activity from the alert's last activity to now.

**Access path.** Open unless, verified after the last attacker activity: the role is removed, the actor and the target are both contained, and nothing created during the window survives. Removing the role while an attacker-registered authentication method is still on the account closes nothing.

### F1, the verdict

Q1 from F2, Q2 from Track A. A role grant that was reversed by the attacker themselves is still a true positive.

## Likely benign positives

| Pattern | How to confirm |
|---|---|
| Normal administration under an approved change | Change number present, scope and timing match |
| Just-in-time activation where PIM is in use | Activation events pair with an expiry; check whether this was an assignment or an activation |
| Joiner-mover-leaver automation | Service principal actor, steady cadence, HR-driven timing |
| Helpdesk granting Helpdesk Administrator as part of onboarding | Ticket, and the target is a new starter in that team |

Exclusions are per principal and per role, with an owner and an expiry date. Never exclude a role from the watched set to quieten the rule.

## Containment order

1. Remove the role assignment.
2. Contain the account that received it: disable, reset credential, revoke sessions.
3. Contain the actor that granted it, if the grant was not authorised. The actor is the compromise; the target is the symptom.
4. Sweep for persistence created in the window: authentication methods, application credentials, OAuth consents, mailbox rules, additional role assignments.
5. Re-verify each step by query.

## Escalation

Escalate immediately for Global Administrator or Privileged Role Administrator, for any grant to an account that is not a person, or where the actor is a service principal you cannot account for.

## Tuning notes

Keep the watched role list under review. Roles get added to Entra and some of them are more powerful than they sound.

If the rule is noisy, the fix is usually the watchlist being incomplete rather than the rule being wrong. Check that changes are reaching it before you exclude anything.

## In production

The thing that makes this rule quiet in a mature tenant is not tuning, it is privileged identity management. When standing assignments do not exist and every elevation is time-bound and approved, a permanent grant becomes rare enough that each one deserves a look. Where PIM is not licensed, standing access is a documented exception with an owner, a compensating control and an expiry date, and this rule is the compensating control.

The watchlist pattern is worth taking to any SOC. Suppressing alerts for approved activity feels efficient and destroys the audit trail. Tagging them costs a few extra alerts and means you can prove, afterwards, that the approved change was the approved change.
