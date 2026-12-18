# Permission request for the AIIR service principal (v0.15.0)

Prepared from the tenant permission export of 2026-12-15 (Setindra Lab). Permission names and endpoints were checked
against Microsoft Learn on 2026-12-15. After the administrator acts, open **Integrations → Check connections**: the
"Investigation data access" and "Write access" panels read the app's real token and show what now works.

## 1. Please grant (missing today)

| # | Where the administrator grants it | Permission or role | What it enables in AIIR |
|---|---|---|---|
| 1 | Entra ID → App registrations → API permissions → Microsoft Graph → **Application** → grant admin consent | `User.RevokeSessions.All` | Response action *Revoke sign-in sessions*. Microsoft lists no broader application permission for `revokeSignInSessions`, so `User.ReadWrite.All` and `Directory.ReadWrite.All` do **not** cover it. |
| 2 | Same place, Microsoft Graph → **Application** | `Application.Read.All` | Federated identity credentials of app registrations (`GET /applications/{id}/federatedIdentityCredentials`). `Directory.Read.All` is not accepted for that endpoint. |
| 3 | Azure portal → Subscription → Access control (IAM) → Add role assignment (Azure role, not an API permission) | **Reader** on the subscription in `SUBSCRIPTION_ID` | Azure role assignments, role definitions (used to decide privilege), deny assignments, and resources in assigned resource groups. Skip if already assigned; the panel row "Azure role assignments…" shows it. |
| 4 | Azure portal → Log Analytics workspace → Access control (IAM) | **Microsoft Sentinel Responder** on the workspace | Comment on and close Sentinel incidents when the analyst ticks "close in Sentinel". Skip if already assigned (Microsoft Sentinel Contributor also covers it). |
| 5 | Same workspace IAM | **Log Analytics Reader** (or Microsoft Sentinel Reader) | KQL queries and incident sync. Already working if incidents sync today. |

Items 3–5 are Azure roles: they do not appear in the API permission export, so they could not be checked from it.

## 2. Already granted and now used for investigation

| Permission (held) | Used for |
|---|---|
| Graph `ThreatHunting.Read.All` | Defender advanced hunting: identity logons, email threats, cloud app activity, alert evidence, device network events; malware context (v0.19): alert files and processes, device logons, malicious email attachments, processes by file hash |
| Workspace **Log Analytics Reader** (item 5) | Native UEBA (v0.19): `BehaviorAnalytics`, `IdentityInfo`, `UserPeerAnalytics`; workload baselines from `AADServicePrincipalSignInLogs` and `AADManagedIdentitySignInLogs`. No new permission. |
| GTI API key (Secret Manager) | File reputation by SHA-256/SHA-1 hash only (v0.19); files are never uploaded |
| Graph `RoleManagement.Read.All` | Directory roles with the tenant's own `isPrivileged` flag, eligible roles and active PIM schedules |
| Graph `Directory.Read.All` | Users, nested groups, service principals with their owners (reverse ownership), consent grants |
| Graph `UserAuthenticationMethod.Read.All` | Registered authentication methods (metadata only) |
| WindowsDefenderATP `Machine.Read.All`, `Alert.Read.All` | Device profile and device alerts |
| WindowsDefenderATP `Vulnerability.Read.All`, `Software.Read.All` | Top 20 vulnerabilities and software weaknesses per incident device |

Licence notes: eligible and active PIM roles need Microsoft Entra ID P2; each hunting table needs its Defender product
(Defender for Identity, for Office 365, for Cloud Apps, for Endpoint); vulnerabilities need Defender Vulnerability
Management. A missing licence shows as "Licence or feature" in the panel, not as a missing permission.
Native UEBA needs UEBA enabled in Microsoft Sentinel (and the Entra ID data connector); the service-principal and
managed-identity sign-in tables need those diagnostic categories exported to the workspace. When a table is missing the
investigation shows "unavailable" and reduced coverage instead of treating the identity as normal.

## 3. Response actions with the current grants

| Action | Status today | Permission that allows it |
|---|---|---|
| Revoke sign-in sessions | **Blocked** until item 1 | `User.RevokeSessions.All` |
| Disable user | Allowed | `User.ReadWrite.All` (least privileged would be `User.EnableDisableAccount.All` + `User.Read.All`) |
| Revoke OAuth grants | Allowed | `Directory.ReadWrite.All` (least privileged: `DelegatedPermissionGrant.ReadWrite.All`) |
| Rotate app secret | Allowed in Microsoft; also needs `EXECUTOR_GCP_SERVICE_ACCOUNT` set in the app config | `Directory.ReadWrite.All` (least privileged: `Application.ReadWrite.OwnedBy`) |
| Disable service principal | Allowed | `Directory.ReadWrite.All` |
| Isolate device | Allowed | `Machine.Isolate` |
| Block IP indicator | Allowed | `Ti.ReadWrite.All` |

Response is always live (v0.17): session revocation can run on its own; every other action needs an approval.

## 4. Recommended removals (advice only; AIIR never changes permissions)

The app holds high-impact grants that AIIR does not use. Fewer grants means a smaller impact if the client secret leaks:
`Mail.Send`, `Files.ReadWrite.All`, `User-Mail.ReadWrite.All`, `MailboxItem.Read.All`, `Machine.Offboard`,
`Machine.LiveResponse`, `SecurityConfiguration.ReadWrite.All`, `CustomDetections.ReadWrite.All`, `Event.Write`.
If the least-privileged alternatives in §3 are granted, `Directory.ReadWrite.All` and `User.ReadWrite.All` can go too.
