# v0.15: permission-aware investigation enhancements, plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Use the permissions the owner's service principal already holds, as listed in their tenant export on 2026-12-15. The release adds the following investigation features:
- Defender advanced hunting
- dynamic privilege
- PIM active and eligible roles
- deny assignments and resource inventory
- reverse ownership
- device vulnerabilities and software
- an adaptive baseline with ASN
- a read capability registry with diagnostics

It also corrects the write-permission table against Microsoft Learn and lists the permissions the administrator still has to grant.

**Owner direction (2026-12-15):** "build the application based on the new investigation enhancements". Remediation adapters are the next release.

## Verified facts (Microsoft Learn, 2026-12-15)
- **Hunting:** `POST https://graph.microsoft.com/v1.0/security/runHuntingQuery` with body `{Query, Timespan}`.
  - Permission: ThreatHunting.Read.All.
  - Response: `{schema, results}`. Key casing may vary.
  - No row or time limits are documented, so every template ends in `take 50`.
- **Hunting columns used:**
  - IdentityLogonEvents: `AccountUpn`, `ActionType`, `Application`, `LogonType`, `Protocol`, `FailureReason`, `DeviceName`, `IPAddress`, `Location`, `Isp`
  - CloudAppEvents: `AccountObjectId`, `ActionType`, `Application`, `IPAddress`, `CountryCode`, `Isp`, `IsAdminOperation`, `ObjectName`, `UncommonForUser`
  - EmailEvents: `RecipientEmailAddress`, `SenderFromAddress`, `SenderIPv4`, `Subject`, `ThreatTypes`, `DetectionMethods`, `DeliveryAction`, `DeliveryLocation`
  - AlertEvidence: `AccountUpn`, `AlertId`, `Title`, `Severity`, `Categories`, `ServiceSource`, `EntityType`, `EvidenceRole`, `RemoteIP`
  - DeviceNetworkEvents: `RemoteIP`, `DeviceName`, `ActionType`, `RemotePort`, `RemoteUrl`, `InitiatingProcessFileName`, `InitiatingProcessAccountUpn`
- **Directory role definitions:** `isPrivileged` (null means unavailable, not non-privileged), `isBuiltIn`.
- **Active PIM roles:** `roleAssignmentScheduleInstances`. RoleManagement.Read.All works as a higher-privileged option. `$filter` on principalId is not named in the docs, so the code filters on the client.
- **Deny assignments:** `GET /subscriptions/{sub}/providers/Microsoft.Authorization/denyAssignments?api-version=2022-04-01&$filter=principalId eq '{id}'`.
- **Owned objects:** `/users/{id}/ownedObjects` does not support application permissions.
  - Service principals support `$expand`. The page size is at most 100. The read needs Directory.Read.All (a higher-privileged option).
  - So reverse ownership pages `servicePrincipals?$select=id,appId,displayName,servicePrincipalType&$expand=owners($select=id)` up to 10 pages.
- **Federated identity credentials:** Application.Read.All is required. Directory.Read.All is not listed, and the owner does not hold Application.Read.All.
- **SigninLogs:** has an `AutonomousSystemNumber` column (string).
- **Defender:** `GET /api/machines/{id}/vulnerabilities` (Vulnerability.Read.All) and `GET /api/machines/{id}/software` (Software.Read.All).
- **Write permissions:**
  - **revokeSignInSessions:** User.RevokeSessions.All only, with no higher option. The table used since v8.4 wrongly listed User.ReadWrite.All and Directory.ReadWrite.All.
  - **addPassword:** OwnedBy, then Application.ReadWrite.All or Directory.ReadWrite.All.
  - **oauth2PermissionGrant delete:** DelegatedPermissionGrant.ReadWrite.All, or Directory.ReadWrite.All.

## Not in this release
- Security baseline assessments, network access reports and analyzed-email APIs. Email and cloud-app context comes from hunting instead.
- PIM for Groups.
- Remediation adapters.

## Tasks
1. **Permission table and capability registry.**
   - Fix `REQUIREMENTS`.
   - Add `services/capabilities.py`, a read capability registry with diagnostics. It classifies each capability as granted, missing permission, licence or feature unavailable, API error, or successful empty.
   - `POST /integrations/check` returns `read_capabilities`. The Integrations page lists them.
   - Write `docs/PERMISSIONS_REQUEST.md`.
2. **Advanced hunting.** Add `integrations/hunting.py` with five code-owned templates and validated parameters. Collector evidence is `hunting_*`. The timeline and duplicates include hunting alerts, and AlertEvidence adds the signal `xdr_alert_on_identity`.
3. **Dynamic privilege.**
   - Directory roles carry `is_privileged` and `is_built_in` from the tenant.
   - Azure roles carry the definition's actions. `config/risk_rules.json` holds Azure action patterns and high-impact app permissions.
   - `identity_analysis` and the graph use these flags. Null means "privilege unknown".
   - Add active PIM schedule instances, deny assignments, and resources under assigned resource groups (5 scopes, 50 each).
4. **Reverse ownership and device exposure.** Add the `owned_service_principals` evidence and graph `owns` edges, plus device vulnerabilities and software (top 20 each).
5. **Adaptive baseline.**
   - Windows run 30 days, then 90 days if the sample is too small.
   - Sufficient means at least 10 sign-ins on at least 3 distinct days.
   - The result reports coverage (days with data out of window days) and truncation.
   - ASN is compared using SigninLogs `AutonomousSystemNumber`.
6. **Docs and checks.** Update the docs, set version 0.15.0, run all checks and package.
