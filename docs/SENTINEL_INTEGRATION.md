# SENTINEL_INTEGRATION.md — Microsoft Sentinel ingestion and evidence (v6)

## 1. Paths by which a real Sentinel incident enters

| Path | Endpoint / trigger | Notes |
|---|---|---|
| Pull (default) | Automatic: shortly after startup, then every `SENTINEL_POLL_INTERVAL_SECONDS` (60 in `deploy.sh`) when Sentinel is configured. Admins can also use **Incidents → Sync with Sentinel** or **Integrations → Sync now** (`POST /api/v1/sentinel/sync`). | ARM incidents API, incremental cursor; first sync covers 30 days |
| Push | `POST /api/v1/incidents/sentinel-webhook` from a Logic App, header `X-Webhook-Secret` | Body = the Sentinel incident trigger output (`object`) |

These are the only ways an incident enters AIIR (v0.17 removed demo, manual and JSON intake). When Sentinel is
unavailable, the failure is shown — nothing is substituted.

## 1b. Investigation is on demand

Synced incidents are stored as *Not investigated* (`TRIAGE_PENDING`). The investigation lifecycle runs when an analyst
opens the incident or presses **Investigate** (`POST /api/v1/cases/{id}/investigate`). Set `AUTO_INVESTIGATE=true` to
investigate every new incident automatically instead.

## 2. APIs used (verified against Microsoft Learn on 2026-12-03)

Base `{ws}` = `https://management.azure.com/subscriptions/{SUBSCRIPTION_ID}/resourceGroups/{RESOURCE_GROUP}/providers/Microsoft.OperationalInsights/workspaces/{WORKSPACE_NAME}/providers/Microsoft.SecurityInsights`

| Operation | Request | Used for |
|---|---|---|
| Incidents - List | `GET {ws}/incidents?api-version=2025-09-01&$filter=properties/lastModifiedTimeUtc ge <cursor>&$orderby=properties/lastModifiedTimeUtc desc&$top=…` + `nextLink` paging | incremental retrieval |
| Incidents - List Entities | `POST {ws}/incidents/{name}/entities?api-version=…` → `{entities:[{kind, properties}], metaData}` | Account (`accountName`+`upnSuffix`, `aadUserId`), Host (`hostName`+`dnsDomain`), Ip (`address`, `location`) |
| Incidents - List Alerts | `POST {ws}/incidents/{name}/alerts?api-version=…` | alert names, products, tactics, times |
| Log Analytics query | `POST https://api.loganalytics.io/v1/workspaces/{WORKSPACE_ID}/query` body `{query, timespan}` | entity-scoped evidence |

Token scopes: `https://management.azure.com/.default` and `https://api.loganalytics.io/.default` (client credentials).
`SENTINEL_API_VERSION` is configurable; `2025-09-01` is the version used in the current Learn samples for these operations.

**Filter fallback:** if the API rejects `$filter` (400), the adapter lists without it and applies the cursor
client-side (`filter_fallback_used: true` in the sync response). Whether your tenant accepts the filter is **NOT VERIFIED**.

## 3. Normalization and deduplication

- Provider ID = ARM incident **resource name** (GUID). Dedupe key `sentinel:<name>` — identical for pull and webhook.
  Logic App payloads without a resource name fall back to `number-<incidentNumber>`.
- Severity `Informational` → `Low`. Original provider status, severity, classification, owner, URL, timestamps,
  alerts, tactics, entity kinds, AAD user IDs and IP geolocation are kept in `provider_metadata`.
- A duplicate refreshes provider metadata, increments `duplicate_count`, writes a timeline entry, and does **not**
  re-run the pipeline.
- The cursor advances to the newest `lastModifiedTimeUtc` seen. First sync looks back `SENTINEL_INITIAL_LOOKBACK_HOURS`.
- Most recently changed first (v9.1). At most `SENTINEL_MAX_INCIDENTS_PER_SYNC` **new** incidents per sync (200 in
  `deploy.sh`); the older remainder is kept as a backfill window (`ge from and le to`) and read by the next syncs.
- Only new incidents get the entities and alerts calls, eight at a time. Known incidents are refreshed from the list
  alone (status, severity, classification, owner, last modified). Measured with 100 ms simulated latency: 50 new
  incidents in 1.5 s instead of 10.2 s one at a time.
- Status follows Sentinel. Closed there → `RESOLVED` here with Sentinel's classification and comment, and pending approvals
  invalidated (actor `microsoft_sentinel`, role `provider`). An incident already closed when first seen arrives resolved and is
  not investigated. Reopened there after a mirrored close → back to analyst review. Cases with a run in progress change on the
  next sync after it ends. The platform itself still never resolves a real incident.
- The incident list is ordered by when the incident was created in Sentinel, newest first; the 24h/7d/15d/30d filter uses the
  same time.
  At most `SENTINEL_MAX_INCIDENTS_PER_SYNC` per run (`more_available: true` when more exist).

## 4. Evidence collected per incident (read-only, code-owned)

| Source | Query | Scoped by |
|---|---|---|
| Sentinel alerts | from List Alerts at ingestion | incident |
| Entra ID (Graph) | `GET /v1.0/users/{upn}` | each UPN (≤3) |
| SigninLogs | `signin_by_user`, `signin_by_ip` (≤25 rows each, one evidence record per row) | UPN / IP + window |
| AuditLogs | `audit_by_user` | UPN + window |
| Defender for Endpoint | `GET /api/machines?$filter=computerDnsName eq '<fqdn>'` | each device (≤3) |
| GCP | Cloud Logging `entries:list`, IAM `serviceAccounts.keys.list` | each service account |

Window = first activity − 24 h … last activity + 1 h, capped at 7 days. Every interpolated KQL value is validated
(UPN pattern, `ipaddress`, ISO-8601 UTC) before use; the LLM cannot supply KQL. Unconfigured sources become
`INTEGRATION NOT CONFIGURED` gap records; failures become `COLLECTION FAILED` gaps with the error category;
an empty query result is recorded as `NO MATCHING RECORDS`.

## 5. Failure categories (sync response `detail.category`, Integrations page)

| Category | HTTP from `/sentinel/sync` | Meaning |
|---|---|---|
| `not_configured` | 503 | Settings missing |
| `auth_failure` | 502 | Token rejected (tenant/client/secret) or 401 |
| `insufficient_permissions` | 502 | 403 — RBAC missing |
| `workspace_not_found` | 502 | 404 — subscription/resource group/workspace name wrong |
| `rate_limited` | 502 | 429 after retries (Retry-After honoured, ≤5 s) |
| `provider_unavailable` / `transport_error` | 502 | 5xx / timeout / network |
| `bad_request` | 502 | 400 not recoverable by the filter fallback |
| `sync_in_progress` | 409 | Another sync is running |
| result `no_incidents` | 200 | Call succeeded; nothing new |
| result `partial` | 200 | Some incidents lacked entities/alerts (listed in `warnings`) |

## 6. Required access (read-only identity)

Create one Entra ID app registration for reading (client secret in Secret Manager):

| Grant | Purpose |
|---|---|
| Azure RBAC **Microsoft Sentinel Reader** on the workspace (or its resource group) | incidents, entities, alerts |
| Azure RBAC **Log Analytics Reader** on the workspace | KQL queries |
| Microsoft Graph application permission **User.Read.All** (admin consent) | user profile evidence |
| Graph **SecurityIncident.Read.All** (optional) | connectivity probe only |
| WindowsDefenderATP application permission **Machine.Read.All** (separate `DEFENDER_*` app or the same app) | device evidence |

Never grant write roles to this identity. Write actions use the separate `EXECUTOR_*` identity, only in live mode.
(Owner decision: one service principal may read and write with `ALLOW_SHARED_EXECUTOR_IDENTITY=true`; see TESTING_AND_DEPLOYMENT §4b.)

### Identity depth and threat intelligence (v0.10)

Each read that is refused shows as a collection gap naming the error; the rest of the investigation still runs.

| Grant | Evidence type | Licence |
|---|---|---|
| Graph **Directory.Read.All** | `group_memberships` (nested), directory roles, consent grants | — |
| Graph **RoleManagement.Read.Directory** | `directory_role_assignments`, `eligible_roles` (PIM), role names | eligible roles: Microsoft Entra ID P2 |
| Graph **UserAuthenticationMethod.Read.All** | `authentication_methods` (type, name, created; no secrets) | — |
| Graph **Application.Read.All** | `service_principal_profile`, `service_principal_owners`, `service_principal_app_roles`, `application_credentials` (key ID and dates only) | — |
| Azure RBAC **Reader** on the subscription | `azure_rbac_assignments` (user and up to 20 of its security groups) | — |
| Secret `GTI_API_KEY` | `gti_ip_report` | Google Threat Intelligence |
| Secret `ABUSEIPDB_API_KEY` | `abuseipdb_ip_check` (90 days of reports) | AbuseIPDB plan quota |
| Secret `IPINFO_TOKEN` | `ipinfo_ip` (country and ASN only) | IPinfo Lite |

- Only public IP addresses are sent to threat-intelligence providers. Google Threat Intelligence adds looked-up indicators
  to its dataset. Private and reserved addresses get an `ip_classification` record instead.
- Answers are cached in memory for 6 hours. A provider that fails, is rate-limited or has no key is a gap, never "clean".
- `GET /users/{id}/ownedObjects` does not support application permissions; v0.15 reads ownership from service principals instead.
- v0.11: `Application.Read.All` also covers app-permission names (`GET /servicePrincipals/{resourceId}` → `appRoles`)
  and federated identity credentials (`GET /applications/{id}/federatedIdentityCredentials`).

### Identity analysis (v0.11, code, no AI)

`services/identity_analysis.py` turns that evidence into three parts of the investigation package (`identity_analysis`):
- **Permissions:** verified (active roles, Azure roles including group-inherited, app permissions, delegated grants),
  potential (eligible roles) and unknown (failed reads, unchecked groups). v0.15 adds deny assignments as restrictions.
- **Persistence changes:** successful AuditLogs entries with the Microsoft Entra activity names in `AUDIT_CATEGORIES`,
  plus methods and credentials created in the evidence window, plus current federated credentials. Each is `unreviewed`.
- **Non-human identities:** kind (application or managed identity), multi-tenant, owners, high-impact permissions,
  credential counts (expired, longer than 2 years, added in the window).

### Graph, behaviour, timeline and blast radius (v0.12)

- `identity_graph.py` (NetworkX): nodes for users, groups, directory roles, Azure scopes, service principals, APIs and IPs;
  every edge cites one evidence record. Attack paths: at most 4 edges and 20 paths, ending only on an edge that grants
  privileged access. Each says "Potential path: shows reachable access, not an executed attack."
- Behaviour: one extra read-only query per user (`signin_baseline_by_user`): successful sign-ins over the 29 days before
  the evidence window, summarised by country, app and hour (at most 200 rows). Needs SigninLogs retention of 30 days or
  more. Fewer than 10 baseline sign-ins → "insufficient baseline". ASN is not compared (not in this query).
- Timeline: sign-ins, directory changes, Azure and GCP activity, risk detections, Defender and Sentinel alerts in time
  order. A Defender alert with the same title as a Sentinel alert is marked as a duplicate and corroborates once.
- Blast radius `levels`: confirmed (named in a strong threat signal's evidence), observed (used or changed by incident
  identities), potentially_exposed (attack-path targets), unknown (sources not read), remediation_dependencies (apps owned
  by incident users; APIs an incident service principal can reach).

### Hypotheses and follow-up checks (v0.13)

The investigation agent states competing hypotheses (at least one malicious and one benign) and marks each supported,
refuted or unresolved with cited evidence; the validator enforces this. For an unresolved hypothesis it may ask for
checks from a fixed list. Code runs them on the case's own entities (at most 3 per kind), never model-written queries:

| Check | Query | Window |
|---|---|---|
| `risk_history_90d` | `risk_by_user` | 90 days |
| `user_changes_30d` | `audit_by_user` | 30 days |
| `signin_failures_30d` | `signin_failures_by_user` (summarised, 100 rows) | 30 days |
| `azure_activity_from_ip` | `activity_by_ip` | evidence window |

One follow-up round per pipeline run, at most 12 queries and 90 seconds; checks that do not fit are recorded as skipped.
The agent then investigates again with the new evidence. A pipeline run investigates at most three times (first,
after follow-up, after widening). Results are on the case as `follow_up`. Defender advanced hunting was not added: it
needs ThreatHunting.Read.All and the checks above answer the hypotheses with access already granted.

### Investigation workspace and report (v0.14)

Each investigation keeps the code-computed analysis. The case page shows it under the report in an "Investigation
workspace" with tabs (hypotheses, identity and access, attack paths with a graph, changes, threat intel, behaviour,
timeline, impact) and one colour language: confirmed (red), suspicious (amber), potential (blue, dashed), unknown
(grey). The PDF adds the same sections. Investigations made before v0.14 show "Not available"; run them again.

Privilege is judged against fixed lists in code (`PRIVILEGED_DIRECTORY_ROLES`, `PRIVILEGED_AZURE_ROLES`,
`HIGH_IMPACT_APP_PERMISSIONS`), not the tenant's own classification.

### Permission-aware investigation (v0.15)

Permissions to request: `docs/PERMISSIONS_REQUEST.md`. Live status: Integrations → Check connections → "Investigation
data access" (`services/capabilities.py`: token roles plus one probe for licensed features).

| Grant | Evidence type | Licence |
|---|---|---|
| Graph **ThreatHunting.Read.All** | `IdentityLogonEvents`, `EmailEvents` (threats only), `AlertEvidence`, `CloudAppEvents`, `DeviceNetworkEvents` via `POST /security/runHuntingQuery`, 50 rows each, time-filtered to the evidence window | Defender XDR products per table |
| Graph **RoleManagement.Read.All** | `active_role_schedules` (`roleAssignmentScheduleInstances`, filtered here: no documented principal filter); role `isPrivileged`/`isBuiltIn` | Entra ID P2 for PIM |
| Graph **Directory.Read.All** | `owned_service_principals` (service principals paged with owners, 10 pages of 100; partial results say so) | — |
| WindowsDefenderATP **Vulnerability.Read.All**, **Software.Read.All** | `device_vulnerabilities`, `device_software` (top 20 each) | Defender Vulnerability Management |
| Azure **Reader** on the subscription | `azure_deny_assignments`, `azure_scope_resources` (5 resource groups, 50 resources each), role-definition actions | — |

- The sign-in baseline covers 30 days, or 90 when 30 days hold fewer than 10 sign-ins or fewer than 3 days. It records
  the window, days with sign-ins, coverage, ASN (`AutonomousSystemNumber`) and whether the top 200 patterns were cut.
- Resources in a resource group where an incident identity holds a privileged Azure role are *potentially exposed*.
- Session revocation needs `User.RevokeSessions.All`; Microsoft lists no broader application permission for it.

## 7. Verification status

- Mocked tests (request construction, paging, filter fallback, entities, alerts, every error category, dedupe,
  sync status, webhook path): **passing** — `tests/test_v6_sentinel_adapter.py`, `tests/test_v6_collector.py`,
  `tests/test_v6_pipeline_e2e.py`.
- Live tenant: **NOT VERIFIED** — no credentials in the build environment. To verify: create the secrets
  (TESTING_AND_DEPLOYMENT.md §4), deploy, run **Integrations → Run connectivity check** (Sentinel incidents and
  Log Analytics should show `CONNECTED`), then **Incidents → Sync from Sentinel** and open a synced incident: it should
  show entities, Sentinel alerts and SigninLogs evidence rows.
- Defender `computerDnsName` matching is case-normalised to lower case; whether your tenant stores FQDNs or short names
  is **NOT VERIFIED** (a miss is recorded as `NOT AVAILABLE`, not as an error).

## 8. Logic App webhook (optional)

Trigger: *Microsoft Sentinel incident*. Action: HTTP POST to `https://<service>/api/v1/incidents/sentinel-webhook`,
header `X-Webhook-Secret: <value of WEBHOOK_SHARED_SECRET>`, body = trigger body. Store the secret in the Logic App
as a secure parameter. Webhook incidents carry `relatedEntities`; alerts are not fetched on this path.

## v8 evidence sources

Extra application permissions for the **read-only** app: `Directory.Read.All` (Graph) and `Alert.Read.All` (WindowsDefenderATP).

Connect these tables to the workspace: `AADUserRiskEvents`, `AzureActivity`, `AADServicePrincipalSignInLogs`,
`AADManagedIdentitySignInLogs`. A missing table or permission shows as an evidence gap and lowers confidence.

Executor permissions are listed per action at the top of `backend/app/integrations/write_adapters.py`.

## Log queries without WORKSPACE_ID (v8.3)

`WORKSPACE_ID` is optional. When it is empty, the app reads the workspace GUID (`properties.customerId`) once from Azure
Resource Manager using `SUBSCRIPTION_ID`, `RESOURCE_GROUP` and `WORKSPACE_NAME`. The read-only app registration needs
**Log Analytics Reader** (or Microsoft Sentinel Reader) on the workspace for both the lookup and the queries.

Without log queries, an investigation sees only the incident and its alerts, so it usually ends *Inconclusive*.
