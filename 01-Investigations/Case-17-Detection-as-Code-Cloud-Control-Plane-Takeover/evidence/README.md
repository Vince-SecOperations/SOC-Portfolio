# Evidence (redacted)

Blur before committing: tenant ID (URL `tid=`, `hierarchy`), subscription ID (`entity`, `subscriptionId`, `Scope`), object IDs, IP addresses.

| File | Shows |
|------|-------|
| R1-positive-add.png | R1 result: Add member to role, User Administrator, ApprovedChange = CHG-2026-001 |
| R1-positive-remove.png | R1 result: add and remove rows |
| R1-negative-raw.png | Raw AuditLogs row for Message Center Reader (R1 quiet) |
| R2-raw-start-requestbody.png | Start event requestbody with RoleDefinitionId and Condition |
| R2-raw-success.png | Success event: statusCode only |
| R2-positive.png | R2 v0.2 result: Owner, constrained |
| R2-negative-raw.png | Raw Start row for Reader (R2 quiet) |
| hunt-grant-then-remove.png | Hunt result after removals |
| R2-positive-approved.png | R2 retest after CHG-2026-008: ApprovedChange = CHG-2026-001 |
