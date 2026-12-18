# Stage 2: permissions, non-human identities and persistence, implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Use deterministic engines to turn stage 1 evidence into three things the investigation agent and the analyst can cite: a permission summary (verified, potential, unknown), non-human identity findings, and persistence and configuration changes.

**Architecture:**
- One new module, `services/identity_analysis.py`, holds three pure functions over `EvidenceRecord`s.
- `build_investigation_package` adds their output as `identity_analysis` beside `correlated_signals`.
- `correlate` gains signals for persistence categories not already covered.
- Two Graph reads are added:
  - app-permission names, from the resource service principal's `appRoles`;
  - federated identity credentials.

**Tech Stack:** Python 3.12, unittest. No new dependencies.

**Spec:** `docs/superpowers/specs/2026-12-15-advanced-itdr-investigation-design.md` (stage 2)

## Global Constraints
- Every finding carries the `evidence_ids` it rests on. No finding without evidence.
- Change status is always `unreviewed`. The code never marks a change authorized or confirmed malicious; the analyst decides.
- Privilege lists are fixed in code and named as such in the report:
  - `PRIVILEGED_DIRECTORY_ROLES`
  - `PRIVILEGED_AZURE_ROLES`
  - `HIGH_IMPACT_APP_PERMISSIONS`
- Reads that failed become `unknown` entries naming the evidence type. They never mean "no permissions".
- Deny assignments and resource-level restrictions are not read. Say so in `unknown`.

## Verified facts (Microsoft Learn, 2026-12-15)
- Audit activity names:
  - `User registered security info`, `Admin registered security info`, `User updated security info`, `Admin updated security info`, `User deleted security info`, `Admin deleted security info`
  - `Add member to role`, `Add eligible member to role`, `Add member to role completed (PIM activation)`
  - `Add member to group`
  - `Update application - Certificates and secrets management`, `Add service principal credentials`
  - `Add owner to application`, `Add owner to service principal`
  - `Consent to application`, `Add app role assignment to service principal`, `Add delegated permission grant`
  - `Add Conditional Access policy`, `Update Conditional Access policy`, `Delete Conditional Access policy`
  - `Set domain authentication`, `Set federation settings on domain`
- No audit activity name for federated identity credentials was found. Current federated credentials are read with `GET /applications/{id}/federatedIdentityCredentials` (Application.Read.All). The response has `name`, `issuer`, `subject` and `audiences`, and no creation time.
- `servicePrincipal.appRoles` holds the roles exposed by the resource. `servicePrincipalType` is one of `Application`, `ManagedIdentity`, `Legacy` or `SocialIdp`.

## Review Focus
1. A user whose RBAC read failed must show `unknown: azure_rbac_assignments`, not an empty permission list. Test in Task 2.
2. The same credential seen in an audit log entry and in current-state metadata is one finding with both evidence IDs, not two. Test in Task 3.
3. An app-role assignment whose resource has no matching appRole keeps the raw `appRoleId`, with `permission: null`. Test in Task 1.
4. A managed identity has no app registration. That is not reported as "registered in another tenant". Test in Task 4.
5. Persistence signals don't duplicate the existing `app_credential_change` and `app_consent` signals. Test in Task 5.

---

### Task 1: Permission names and federated credentials (Graph)

**Files:**
- Modify: `backend/app/integrations/ms_read.py`
- Test: `backend/tests/test_v11_identity_analysis.py`

**Interfaces:**
- Produces:
  - `list_sp_app_roles(sp_id)` items gain `permission` (the resource appRole `value`, or None). The resource service principal is read once per adapter, with `GET /servicePrincipals/{resourceId}`.
  - `get_application(app_id)` gains `federated_credentials: list[{name, issuer, subject, audiences}]`.

- [x] **Step 1: Failing tests.**
  - `test_app_role_names_are_resolved`: resource `res-1` exposes `{"id": "role-1", "value": "Directory.ReadWrite.All"}`, so `permission == "Directory.ReadWrite.All"`.
  - `test_unknown_app_role_keeps_id`: `permission is None` and `appRoleId == "role-x"`.
  - `test_federated_credentials_are_listed`: one credential with issuer `https://token.actions.githubusercontent.com`.
- [x] **Step 2:** Run. Expect FAIL.
- [x] **Step 3: Implement.** Keep a `_resource_roles: dict[str, dict[str, str]]` cache. Read `/applications/{id}/federatedIdentityCredentials` using the object ID from the app body.
- [x] **Step 4:** Run. Expect PASS. Run the suite.
- [x] **Step 5:** Commit.

### Task 2: Permission summary

**Files:**
- Create: `backend/app/services/identity_analysis.py`
- Test: `backend/tests/test_v11_identity_analysis.py`

**Interfaces:**
- Produces: `summarize_permissions(evidence: list[EvidenceRecord]) -> list[dict]`. There is one entry per principal (`principal` field):
  - `verified`: a list of `{kind, name, scope, privileged, via, evidence_id}`.
    - `kind` is one of `directory_role`, `azure_role`, `app_permission` or `delegated_grant`.
    - `via` is None or the group name.
  - `potential`: eligible roles in the same shape, with `kind="eligible_directory_role"`.
  - `unknown`: a list of strings.

- [x] **Step 1: Failing tests.**
  - `test_verified_and_potential_are_separate`: Global Administrator active, Security Reader eligible, and an Owner Azure role through group "Finance admins".
    - Verified holds two entries, both `privileged=True`; the Owner one has `via == "Finance admins"`.
    - Potential holds one entry.
  - `test_failed_reads_are_unknown`: an `azure_rbac_assignments` gap produces `unknown == ["azure_rbac_assignments: insufficient_permissions", "Deny assignments and resource-level restrictions are not read."]`.
  - `test_conditional_azure_role_is_marked`: a condition present gives `name` ending " (conditional)".
  - `test_unchecked_groups_are_unknown`: `groups_not_checked: 3` gives "3 groups not checked for Azure roles."
- [x] **Step 2:** Run. Expect FAIL.
- [x] **Step 3: Implement.** Group by `normalized_fields["principal"]`; gaps use `entity_references[0]`.
- [x] **Step 4:** Run. Expect PASS.
- [x] **Step 5:** Commit.

### Task 3: Persistence and configuration changes

**Files:**
- Modify: `backend/app/services/identity_analysis.py`
- Test: `backend/tests/test_v11_identity_analysis.py`

**Interfaces:**
- Produces: `find_persistence_changes(evidence, since: datetime) -> list[dict]`. Each change has `{category, operation, time, initiated_by, targets, status: "unreviewed", evidence_ids}`.
  - Categories: `auth_method`, `role_assignment`, `group_membership`, `app_credential`, `owner`, `consent`, `conditional_access`, `domain_federation`, `federated_credential`.
  - Sources:
    - successful `AuditLogs` with the verified names;
    - `authentication_methods` entries created after `since`;
    - credential `start` after `since`;
    - every current federated credential, as `time=None, operation="present"`.
  - Audit entries and current-state items for the same credential `key_id` merge into one change.

- [x] **Step 1: Failing tests.**
  - `test_audit_operations_are_classified`: one row per name maps to the expected category. A failed `Result` row is ignored.
  - `test_initiator_is_read`: `InitiatedBy` JSON with `user.userPrincipalName` gives `initiated_by == "admin@contoso.com"`; with `app.displayName` it gives that name.
  - `test_new_method_and_credential_since_window`: a method created before `since` is ignored, and one created after it is listed.
  - `test_same_credential_is_one_change`: `Add service principal credentials` with `TargetResources` containing `k-1`, plus current credential `k-1`, give one change with two evidence IDs.
  - `test_federated_credentials_are_reported_present`.
- [x] **Step 2:** Run. Expect FAIL.
- [x] **Step 3: Implement** with an `AUDIT_CATEGORIES: dict[str, str]` map from operation name to category.
- [x] **Step 4:** Run. Expect PASS.
- [x] **Step 5:** Commit.

### Task 4: Non-human identity findings

**Files:**
- Modify: `backend/app/services/identity_analysis.py`
- Test: `backend/tests/test_v11_identity_analysis.py`

**Interfaces:**
- Produces: `assess_non_human(evidence, tenant_id: str, now: datetime, since: datetime) -> list[dict]`. There is one entry per service principal:
  - `{principal, display_name, identity_kind, multi_tenant, owners, high_impact_permissions, credentials: {total, expired, long_lived, added_since}, findings: list[str], evidence_ids}`.
  - Federated credentials are reported by `find_persistence_changes`.
  - `identity_kind` maps `ManagedIdentity` to "managed identity", `Application` to "application", and anything else to the raw value.
  - `long_lived` means more than 730 days between start and end.

- [x] **Step 1: Failing tests.**
  - `test_application_findings`: no owners and `Directory.ReadWrite.All` give findings "No owners recorded." and "High-impact application permissions: Directory.ReadWrite.All."
  - `test_multi_tenant_flag`: `appOwnerOrganizationId != tenant_id` gives `multi_tenant=True`.
  - `test_managed_identity_has_no_app_registration_finding`: `identity_kind == "managed identity"`. No finding mentions "another tenant", even though the `application_credentials` gap exists.
- [x] **Step 2:** Run. Expect FAIL.
- [x] **Step 3: Implement.**
- [x] **Step 4:** Run. Expect PASS.
- [x] **Step 5:** Commit.

### Task 5: Signals and investigation package

**Files:**
- Modify: `backend/app/services/correlation.py`
- Modify: `backend/app/services/investigation_package.py`
- Test: `backend/tests/test_v11_identity_analysis.py`

**Interfaces:**
- Consumes: Tasks 2–4.
- Produces:
  - Signals `security_info_change`, `role_assignment_change` (strong when the role name is in `PRIVILEGED_DIRECTORY_ROLES`, else moderate), `conditional_access_change`, `owner_added` and `domain_federation_change` (strong), all threat-direction.
  - The package payload key `identity_analysis` holds `{permissions, persistence, non_human}`, computed on the included records with `since = evidence_window(case, now)[0]`.

- [x] **Step 1: Failing tests.**
  - `test_persistence_signals`: one audit row each gives the five signals. A `Consent to application` row still gives only the existing `app_consent`.
  - `test_privileged_role_add_is_strong`: `TargetResources` mentions "Global Administrator".
  - `test_package_carries_identity_analysis`: the payload has `identity_analysis.permissions[0].principal`, and every cited evidence ID is in the package.
- [x] **Step 2:** Run. Expect FAIL.
- [x] **Step 3: Implement.**
- [x] **Step 4:** Run. Expect PASS. Run the full suite on Python 3.12 and 3.13, then ruff.
- [x] **Step 5:** Commit.

### Task 6: Docs, version, package
- [x] **Step 1:** Update the following, and set the version to 0.11.0:
  - `docs/SENTINEL_INTEGRATION.md` §6: federated credentials read and the fixed privilege lists;
  - `CLAUDE.md`: `identity_analysis` and the `unreviewed` rule;
  - tracker and quality gates.
- [x] **Step 2:** Run every check, the build, and the Chrome demo walkthrough.
- [x] **Step 3:** Commit and package `aiir-platform-v11.zip` without `.env`.
