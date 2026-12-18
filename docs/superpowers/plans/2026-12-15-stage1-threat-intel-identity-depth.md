# Stage 1: threat intel and identity depth, implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add GTI, AbuseIPDB and IPinfo Lite lookups for incident IPs, and deeper Entra/Azure identity collection, as new evidence that the existing agents, gate and PDF already consume.

**Architecture:**
- A new `integrations/threat_intel.py` client returns normalized dicts from an in-process TTL cache.
- `MicrosoftGraphReadAdapter` gains read methods. A new `integrations/azure_rbac.py` reads ARM role assignments.
- `services/collector.py` turns the results into `EvidenceRecord`s and gaps.
- `services/correlation.py` adds threat-intel signals. All threat-intel providers count as one source for corroboration.

**Tech Stack:** Python 3.12, httpx, FastAPI, unittest with `httpx.MockTransport`.

**Spec:** `docs/superpowers/specs/2026-12-15-advanced-itdr-investigation-design.md`

## Global Constraints
- One service principal (`TENANT_ID`/`CLIENT_ID`/`CLIENT_SECRET`) for every Microsoft read.
- Secrets: `GTI_API_KEY`, `ABUSEIPDB_API_KEY`, `IPINFO_TOKEN`. Never log them, never put them in evidence, never return them from the API.
- An unavailable provider is a gap (`collection_status` not `collected`), never a clean result.
- Look up only public IPs (`ipaddress.ip_address(x).is_global`). Querying GTI submits the IoC to the GTI dataset.
- Credential evidence holds metadata only (`keyId`, `displayName`, `startDateTime`, `endDateTime`). Never `secretText`, never `hint`.
- No new dependencies in this stage.

## Verified endpoints (Microsoft Learn and vendor docs, checked 2026-12-15)

| Call | Endpoint | Permission or licence |
|---|---|---|
| GTI IP report | `GET https://www.virustotal.com/api/v3/ip_addresses/{ip}`, headers `x-apikey`, `x-tool: aiir-platform`. `x-tool` is needed for `gti_assessment`. Verdicts: `VERDICT_BENIGN`, `VERDICT_UNDETECTED`, `VERDICT_SUSPICIOUS`, `VERDICT_MALICIOUS`, `VERDICT_UNKNOWN` | GTI key |
| AbuseIPDB | `GET https://api.abuseipdb.com/api/v2/check?ipAddress=&maxAgeInDays=90`, headers `Key`, `Accept: application/json`. 429 comes with `Retry-After` | key; daily quota |
| IPinfo Lite | `GET https://api.ipinfo.io/lite/{ip}?token=`. Fields: `asn`, `as_name`, `as_domain`, `country_code`, `country`, `continent_code`, `continent` | token; no limit |
| Groups | `GET /users/{id}/transitiveMemberOf`, items of type `#microsoft.graph.group` | Directory.Read.All (existing) |
| Active roles | `GET /roleManagement/directory/roleAssignments?$filter=principalId eq '{id}'` | RoleManagement.Read.Directory |
| Eligible roles | `GET /roleManagement/directory/roleEligibilityScheduleInstances?$filter=principalId eq '{id}'` | RoleManagement.Read.Directory; Entra ID P2 |
| Role names | `GET /roleManagement/directory/roleDefinitions?$select=id,displayName,isBuiltIn` | RoleManagement.Read.Directory |
| Auth methods | `GET /users/{id}/authentication/methods`. Timestamp is `createdDateTime` or `creationDateTime` | UserAuthenticationMethod.Read.All |
| Service principal | `GET /servicePrincipals(appId='{appId}')` or `/servicePrincipals/{id}` | Application.Read.All |
| SP owners | `GET /servicePrincipals/{id}/owners` | Application.Read.All |
| SP app roles | `GET /servicePrincipals/{id}/appRoleAssignments` | Application.Read.All |
| App registration | `GET /applications(appId='{appId}')` | Application.Read.All |
| Azure RBAC | `GET https://management.azure.com/subscriptions/{sub}/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01&$filter=principalId eq '{id}'`, then `GET https://management.azure.com{roleDefinitionId}?api-version=2022-04-01` for the name | Reader on the subscription |

`GET /users/{id}/ownedObjects` does not support application permissions. User-owned apps are therefore reported as a limitation, not collected.

## Review Focus
1. Private or reserved IPs, such as `10.0.0.5`, are never sent to GTI, AbuseIPDB or IPinfo. They produce a "not applicable" gap. Test in Task 3.
2. A 429 from AbuseIPDB after retries is recorded as `rate_limited`, not "clean". Test in Task 2.
3. The same IP in two cases within the cache TTL triggers only one provider call. Test in Task 2.
4. Eligible-role lookup refused (403, no P2 licence) still keeps the active roles and the user profile, with a gap for eligible roles. Test in Task 4.
5. Three threat-intel providers that all agree count once toward corroboration. Test in Task 6.

---

### Task 1: Settings, secrets and allowed hosts

**Files:**
- Modify: `backend/app/config.py`
- Modify: `backend/app/integrations/http_base.py` (`ALLOWED_PROVIDER_HOSTS`)
- Modify: `backend/app/services/integration_health.py` (`PROVIDERS`, `_CONFIG_KEY`)
- Modify: `deploy/deploy.sh`
- Modify: `.env.example`
- Test: `backend/tests/test_v10_threat_intel.py`

**Interfaces:**
- Produces:
  - `AppConfig.gti_api_key: str`, `AppConfig.abuseipdb_api_key: str`, `AppConfig.ipinfo_token: str`, read from `GTI_API_KEY`, `ABUSEIPDB_API_KEY`, `IPINFO_TOKEN`.
  - `integration_config_status()` keys `gti`, `abuseipdb`, `ipinfo`, each `CONFIGURED` or `NOT CONFIGURED`.
  - Hosts `www.virustotal.com`, `api.abuseipdb.com`, `api.ipinfo.io` allowed.

- [x] **Step 1: Write the failing test.** `test_threat_intel_keys_are_read_and_reported`:
  - `make_config(GTI_API_KEY="g", ABUSEIPDB_API_KEY="a", IPINFO_TOKEN="i")` sets the fields.
  - `integration_config_status()` shows the three keys as `CONFIGURED`.
  - The config without them shows `NOT CONFIGURED`.
  - `assert_allowed_provider_url("https://api.ipinfo.io/lite/8.8.8.8")` does not raise.
- [x] **Step 2:** Run `pytest tests/test_v10_threat_intel.py -q`. Expect FAIL.
- [x] **Step 3: Implement.**
  - Add the fields and the status keys.
  - Add the three hosts.
  - Add three `PROVIDERS` rows: "Google Threat Intelligence", "AbuseIPDB", "IPinfo Lite".
  - Add `GTI_API_KEY ABUSEIPDB_API_KEY IPINFO_TOKEN` to `OPTIONAL_SECRETS` in both branches of `deploy.sh`.
  - Add commented lines to `.env.example`.
- [x] **Step 4:** Run the test. Expect PASS. Run the full suite. Expect it green.
- [x] **Step 5:** Commit.

### Task 2: Threat-intel client

**Files:**
- Create: `backend/app/integrations/threat_intel.py`
- Test: `backend/tests/test_v10_threat_intel.py`

**Interfaces:**
- Produces: `ThreatIntelClient(config, client: httpx.Client | None = None, ttl_seconds: int = 21600)` with these methods:
  - `gti_ip(ip) -> dict` with keys `verdict`, `severity`, `threat_score`, `malicious`, `suspicious`, `harmless`, `undetected`, `as_owner`, `asn`, `country`, `last_analysis_date`.
  - `abuseipdb_ip(ip) -> dict` with keys `abuse_confidence_score`, `total_reports`, `num_distinct_users`, `last_reported_at`, `country_code`, `isp`, `domain`, `usage_type`, `is_tor`, `is_whitelisted`.
  - `ipinfo_ip(ip) -> dict` with keys `asn`, `as_name`, `as_domain`, `country_code`, `country`, `continent`.
  - Each method raises `ProviderIntegrationError`:
    - `not_configured` when the key is empty;
    - `rate_limited` on 429 after retries;
    - the existing categories otherwise.
  - The module-level `TI_CACHE` holds entries keyed `(provider, ip)` with expiry.
  - The added key `retrieved_at` (ISO UTC) records when the data was fetched.

- [x] **Step 1: Write the failing tests.**
  - `test_each_provider_is_normalized`: mock responses using the documented field names. Assert the normalized values, e.g. GTI `verdict == "VERDICT_MALICIOUS"` and AbuseIPDB `abuse_confidence_score == 87`.
  - `test_keys_are_sent_as_documented`: GTI headers `x-apikey` and `x-tool`; AbuseIPDB header `Key` and params `ipAddress`, `maxAgeInDays=90`; IPinfo param `token`.
  - `test_a_cached_answer_is_reused`: two calls, one HTTP request.
  - `test_rate_limit_is_reported_not_clean`: AbuseIPDB always returns 429. The call raises with category `rate_limited`.
  - `test_missing_key_is_not_configured`.
- [x] **Step 2:** Run. Expect FAIL (module missing).
- [x] **Step 3: Implement.**
  - Use `request_with_bounded_retry(..., backoff_seconds=0.5)`.
  - Map `status_code == 429` to category `rate_limited`.
  - Cache only successful answers.
- [x] **Step 4:** Run. Expect PASS.
- [x] **Step 5:** Commit.

### Task 3: Threat-intel evidence in the investigation

**Files:**
- Modify: `backend/app/services/collector.py` (in `_collect_live_evidence`, after the IP queries)
- Test: `backend/tests/test_v10_threat_intel.py`

**Interfaces:**
- Consumes: `ThreatIntelClient` (Task 2).
- Produces:
  - Evidence source types `gti_ip_report`, `abuseipdb_ip_check`, `ipinfo_ip`, with providers `google_threat_intelligence`, `abuseipdb` and `ipinfo`.
  - Category `threat_intel`.
  - `entity_references=[ip]`.
  - Provenance `"<provider>:ip:<ip>"`.

- [x] **Step 1: Write the failing tests.** Use the existing live collector test harness in `tests/test_v8_evidence.py`.
  - `test_public_ips_get_threat_intel_evidence`: three collected records for `203.0.113.10`.
  - `test_private_ips_are_never_sent`: `10.0.0.5` makes no request to the three hosts and produces one gap per provider, with detail "Private or reserved address; not looked up."
  - `test_unconfigured_provider_is_a_gap`.
- [x] **Step 2:** Run. Expect FAIL.
- [x] **Step 3: Implement.**
  - Loop over `ips`; skip non-global addresses with a gap.
  - Call the three providers.
  - On `ProviderIntegrationError`, call `col.failure`.
- [x] **Step 4:** Run. Expect PASS. Run the full suite.
- [x] **Step 5:** Commit.

### Task 4: Entra identity depth

**Files:**
- Modify: `backend/app/integrations/ms_read.py` (`MicrosoftGraphReadAdapter`)
- Modify: `backend/app/services/collector.py`
- Test: `backend/tests/test_v10_identity_depth.py`

**Interfaces:**
- Produces these methods on `MicrosoftGraphReadAdapter`:
  - `list_groups(user_id) -> list[dict]` with keys `id`, `displayName`, `securityEnabled`, `isAssignableToRole`.
  - `list_role_assignments(principal_id) -> list[dict]` with keys `role`, `directory_scope_id`, `role_definition_id`.
  - `list_eligible_roles(principal_id) -> list[dict]` with keys `role`, `directory_scope_id`, `start`, `end`, `member_type`.
  - `list_auth_methods(user_id) -> list[dict]` with keys `id`, `type` (the `@odata.type` suffix), `display_name`, `created` (`createdDateTime` or `creationDateTime`).
  - `get_service_principal(id_or_app_id) -> dict` with keys `id`, `appId`, `displayName`, `servicePrincipalType`, `accountEnabled`, `appOwnerOrganizationId`, and `credentials` (a list of `{type, key_id, display_name, start, end}`).
  - `list_sp_owners(sp_id) -> list[dict]` with keys `id`, `type`, `displayName`, `userPrincipalName`.
  - `list_sp_app_roles(sp_id) -> list[dict]` with keys `appRoleId`, `resourceDisplayName`, `resourceId`, `createdDateTime`.
  - `get_application(app_id) -> dict` with keys `id`, `appId`, `displayName`, `credentials`.
  - Role names come from one `roleDefinitions` read, cached per adapter instance.
- Evidence types:
  - for users: `group_memberships`, `directory_role_assignments`, `eligible_roles`, `authentication_methods`;
  - for service principals: `service_principal_profile`, `service_principal_owners`, `service_principal_app_roles`, `application_credentials`.

- [x] **Step 1: Write the failing tests.**
  - `test_user_identity_depth`: Graph mock returns groups, one active role ("Global Administrator"), one eligible role, and two methods. The evidence types are collected with those values.
  - `test_eligible_roles_refused_keeps_the_rest`: `roleEligibilityScheduleInstances` returns 403. The user profile and active roles are still collected, and `eligible_roles` has a failure gap with category `insufficient_permissions`.
  - `test_service_principal_credentials_hold_no_secret`: the mock includes `secretText` and `hint` in `passwordCredentials`. Neither string appears in any evidence `normalized_fields`.
  - `test_application_from_another_tenant`: `/applications(appId=…)` returns 404. The gap detail is "App registration is not in this tenant."
- [x] **Step 2:** Run. Expect FAIL.
- [x] **Step 3: Implement.**
  - Follow the `nextLink` limit pattern of `list_directory_roles`.
  - For service principals: `case.entities.service_principals` holds appIds or object IDs. Use `(appId='…')` for GUID-shaped values and fall back to `/{id}` on 404.
- [x] **Step 4:** Run. Expect PASS. Run the full suite.
- [x] **Step 5:** Commit.

### Task 5: Azure RBAC assignments

**Files:**
- Create: `backend/app/integrations/azure_rbac.py`
- Modify: `backend/app/services/collector.py`
- Test: `backend/tests/test_v10_identity_depth.py`

**Interfaces:**
- Produces:
  - `AzureRbacReadAdapter(config, client=None)`.
  - `list_for_principal(principal_id) -> list[dict]` with keys `role`, `scope`, `principal_type`, `condition`, `created_on`, `inherited_from` (None for direct). Role names are cached.
  - Evidence type `azure_rbac_assignments`, one record per user. It covers the user's direct assignments and the assignments of up to 20 security groups from `list_groups`.
  - When more groups exist, add `groups_not_checked: <n>`.

- [x] **Step 1: Write the failing tests.**
  - `test_direct_and_group_rbac`: the user has Owner on a resource group, and the user's group has Reader on the subscription. The record lists both, and the group one has `inherited_from` set to the group name.
  - `test_rbac_refused_is_a_gap`: 403 produces category `insufficient_permissions`.
- [x] **Step 2:** Run. Expect FAIL.
- [x] **Step 3: Implement.**
  - Reuse `acquire_entra_token` with scope `https://management.azure.com/.default` and `request_with_bounded_retry`.
  - Follow `nextLink`, up to 5 pages.
- [x] **Step 4:** Run. Expect PASS. Run the full suite.
- [x] **Step 5:** Commit.

### Task 6: Threat-intel signals and corroboration

**Files:**
- Modify: `backend/app/services/correlation.py`
- Test: `backend/tests/test_v10_threat_intel.py`

**Interfaces:**
- Produces two signals:
  - `malicious_ip_reputation` (threat, strong) when GTI verdict is `VERDICT_MALICIOUS`.
  - `suspicious_ip_reputation` (threat, moderate) when GTI verdict is `VERDICT_SUSPICIOUS` or AbuseIPDB `abuse_confidence_score >= 50`.
- Rules:
  - At most one signal per IP, and the strong one wins.
  - In `assess_confidence`, the source types `gti_ip_report`, `abuseipdb_ip_check` and `ipinfo_ip` count as the single source `threat_intel`.

- [x] **Step 1: Write the failing tests.**
  - `test_malicious_verdict_is_a_strong_signal`.
  - `test_abuse_score_threshold`: 49 gives no signal; 50 gives a moderate one.
  - `test_threat_intel_counts_once_for_corroboration`: three cited threat-intel records give `independent_sources == ["threat_intel"]`.
  - `test_ipinfo_alone_is_no_signal`.
- [x] **Step 2:** Run. Expect FAIL.
- [x] **Step 3: Implement** with `TI_SOURCES = frozenset({...})`.
- [x] **Step 4:** Run. Expect PASS. Run the full suite.
- [x] **Step 5:** Commit.

### Task 7: Documentation, checks and package

**Files:**
- Modify: `docs/SENTINEL_INTEGRATION.md` §6 (permission and licence table above)
- Modify: `docs/TESTING_AND_DEPLOYMENT.md` §4b (three secrets)
- Modify: `CLAUDE.md` (new evidence types, TI cache, the public-IP rule)
- Modify: quality gates, tracker, version 0.10.0

- [x] **Step 1:** Run `pytest -q` on Python 3.12 and 3.13, `ruff check .` and `npm run build`. Expect all green.
- [x] **Step 2:** Run a demo investigation in Chrome. It must show no errors. Demo cases use synthetic evidence, so the live collectors are covered by the tests only.
- [x] **Step 3:** Commit and package `aiir-platform-v10.zip` without `.env`.
