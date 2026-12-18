"""Read-only Context Collector (lifecycle stage COLLECTING_CONTEXT).

Design rules:
- Only code-owned, fixed read operations run here. The LLM never generates KQL, HTTP calls or commands.
- Entity- and time-scoped queries against configured Microsoft and GCP read-only adapters. Every unconfigured or
  failed source is recorded as an explicit gap record (`INTEGRATION NOT CONFIGURED` or the provider failure
  category) — never silently skipped and never replaced with invented data.
- Re-collection supersedes the previous evidence run (kept for audit, excluded from investigation).
"""

from __future__ import annotations

import ipaddress
import json
import time
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx

from app.config import AppConfig
from app.integrations.azure_rbac import RESOURCE_GROUP_SCOPE_RE, AzureRbacReadAdapter
from app.integrations.gcp_read import GCPSecurityReadAdapter
from app.integrations.http_base import ProviderIntegrationError
from app.integrations.hunting import HuntingClient
from app.integrations.ms_read import MicrosoftDefenderReadAdapter, MicrosoftGraphReadAdapter
from app.integrations.sentinel import KqlParameterError, SentinelClient, rows_as_dicts
from app.integrations.threat_intel import ThreatIntelClient
from app.repositories.memory import CaseRecord, EvidenceRecord, InMemoryStore
from app.services import follow_up
from app.services.behavior import baseline_sufficient
from app.services.evidence import build_evidence_record, normalize_utc_timestamp
from app.services.malware import is_credential_access, is_detection

MAX_ENTITIES_PER_KIND = 3
# Security groups whose Azure role assignments are read per user (one ARM call each).
MAX_RBAC_GROUPS = 20
MAX_RESOURCE_SCOPES = 5  # resource groups listed per identity, 50 resources each
BASELINE_ROWS = 200
MAX_DEVICE_ALERTS = 20
MAX_WINDOW = timedelta(days=7)
NOT_CONFIGURED = "INTEGRATION NOT CONFIGURED"
MAX_FILE_HASHES = 5
MALWARE_TACTICS = {"Execution", "CredentialAccess"}
# (KQL template, UEBA table, look-back in days ending at the evidence window end; None = the evidence window)
UEBA_QUERIES = (("ueba_behavior_by_user", "BehaviorAnalytics", None), ("identity_info_by_user", "IdentityInfo", 14),
                ("peers_by_user", "UserPeerAnalytics", 30))


def _iso(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def evidence_window(case: CaseRecord, now: datetime, *, widen: bool = False) -> tuple[str, str]:
    """Query window: first activity − 24h (6 days when widened) … last activity + 1h, at most 7 days, never in the future."""
    meta = case.provider_metadata or {}
    first = normalize_utc_timestamp(meta.get("first_activity_utc") or meta.get("created_utc") or case.created_at)
    last = normalize_utc_timestamp(meta.get("last_activity_utc") or meta.get("created_utc") or case.created_at)
    start = first - (timedelta(days=6) if widen else timedelta(hours=24))
    end = min(max(last, first) + timedelta(hours=1), now)
    if end <= start:
        end = start + timedelta(hours=1)
    if end - start > MAX_WINDOW:
        start = end - MAX_WINDOW
    return _iso(start), _iso(end)


def _is_guid(value: str) -> bool:
    try:
        return str(uuid.UUID(value)) == value.lower()
    except ValueError:
        return False


class _Collector:
    def __init__(self, store: InMemoryStore, case: CaseRecord, run_id: str) -> None:
        self.store = store
        self.case = case
        self.run_id = run_id
        self.records: list[EvidenceRecord] = []
        self.missing: list[str] = []

    def add(self, **kwargs: Any) -> EvidenceRecord:
        rec = build_evidence_record(case_id=self.case.case_id, **kwargs)
        rec.collection_run_id = self.run_id
        self.records.append(rec)
        return rec

    def gap(
        self,
        provider: str,
        source_type: str,
        entities: list[str],
        status: str,
        *,
        category: str | None = None,
        detail: str | None = None,
    ) -> None:
        collection_status = "missing" if status == NOT_CONFIGURED else "failed"
        self.missing.append(f"{provider}:{source_type} ({category or status})")
        fields: dict[str, Any] = {"status": status, "reason": detail or status}
        if category:
            fields["error_category"] = category
        self.add(
            source_provider=provider,
            source_type=source_type,
            source_record_id=f"gap-{source_type}-{uuid.uuid4().hex[:6]}",
            event_timestamp=datetime.now(UTC),
            entity_references=entities,
            evidence_category="collection_gap",
            normalized_fields=fields,
            raw_content={},
            collection_status=collection_status,
            reliability="unknown",
            provenance=f"collector:gap:{provider}:{source_type}",
        )

    def failure(self, provider: str, source_type: str, entities: list[str], exc: ProviderIntegrationError) -> None:
        if exc.category == "not_configured":
            self.gap(provider, source_type, entities, NOT_CONFIGURED, detail=str(exc)[:300])
        else:
            self.gap(provider, source_type, entities, "COLLECTION FAILED", category=exc.category, detail=str(exc)[:300])


def collect_context_for_case(
    store: InMemoryStore,
    case: CaseRecord,
    *,
    actor: str,
    actor_role: str,
    config: AppConfig | None = None,
    http_client: httpx.Client | None = None,
    correlation_id: str | None = None,
    widen: bool = False,
) -> tuple[list[EvidenceRecord], list[str]]:
    """Collect read-only evidence for a case, persist it as a new evidence run, return (records, gaps)."""
    now = datetime.now(UTC)
    col = _Collector(store, case, run_id=f"run_{uuid.uuid4().hex[:8]}")
    primary_entities = (
        list(case.entities.identities)
        + list(case.entities.devices)
        + list(case.entities.service_accounts)
        + list(case.entities.service_principals)
        + list(case.entities.ip_addresses)
    )
    # 1. The incident itself (always available: it is what was ingested).
    col.add(
        source_provider=case.source,
        source_type="incident",
        source_record_id=case.provider_incident_id or case.incident_id,
        event_timestamp=case.provider_metadata.get("created_utc") or case.created_at,
        entity_references=primary_entities,
        evidence_category="alert",
        normalized_fields={
            "title": case.title,
            "severity": case.severity,
            "description": case.description[:2000],
            "source_type": case.source_type,
            "provider_status": case.provider_metadata.get("provider_status"),
            "tactics": case.provider_metadata.get("tactics") or [],
            "techniques": case.provider_metadata.get("techniques") or [],
            "alert_product_names": case.provider_metadata.get("alert_product_names") or [],
            "ip_locations": case.provider_metadata.get("ip_locations") or {},
        },
        raw_content={"provider_metadata": case.provider_metadata},
        data_classification="internal_security_telemetry",
        reliability="high",
        provenance=f"{case.source}:incident:{case.provider_incident_id or case.incident_id}",
    )

    _collect_live_evidence(col, case, now=now, config=config, http_client=http_client, widen=widen)

    with store.lock:
        store.evidence.supersede_case(case.case_id)
        for rec in col.records:
            store.evidence.save(rec)
        store.record_audit(
            actor=actor,
            role=actor_role,
            case_id=case.case_id,
            operation="context_collected",
            target=col.run_id,
            result="partial" if col.missing else "success",
            reason=f"records={len(col.records)}, gaps={len(col.missing)}",
            correlation_id=correlation_id,
        )
    return col.records, col.missing


def _run_kql(
    col: _Collector,
    sentinel: SentinelClient,
    template: str,
    params: dict[str, str],
    table: str,
    category: str,
    *,
    start: str,
    end: str,
    now: datetime,
    seen_rows: set[str],
    provenance: str,
) -> bool:
    """Run one code-owned KQL template and record its rows (or the gap). False when Log Analytics is not configured."""
    return _run_rows(col, "microsoft_sentinel", lambda: rows_as_dicts(sentinel.run_query(template, start=start, end=end,
                                                                                         **params)),
                     template, params, table, category, start=start, end=end, now=now, seen_rows=seen_rows,
                     provenance=provenance, time_key="TimeGenerated") != "stop"


def _run_rows(
    col: _Collector, provider: str, fetch: Callable[[], list[dict[str, Any]]], template: str, params: dict[str, str],
    table: str, category: str, *, start: str, end: str, now: datetime, seen_rows: set[str], provenance: str,
    time_key: str,
) -> str:
    """Record one query's rows, its empty result or its gap. "stop" when the source cannot answer any query."""
    entity = next(iter(params.values()))
    try:
        rows = fetch()
    except KqlParameterError:
        col.gap(provider, table, [entity], "INSUFFICIENT EVIDENCE",
                detail="Entity value failed KQL parameter validation; query not run.")
        return "ok"
    except ProviderIntegrationError as exc:
        col.failure(provider, table, [entity], exc)
        return "stop" if exc.category in {"not_configured", "insufficient_permissions", "auth_failure"} else "ok"
    if not rows:
        col.add(
            source_provider=provider, source_type=table, source_record_id=f"kql-{template}-empty",
            event_timestamp=now, entity_references=[entity], evidence_category=category,
            normalized_fields={"query_template": template, "entity": entity, "window_start": start, "window_end": end,
                               "row_count": 0, "result": "NO MATCHING RECORDS"},
            raw_content={}, reliability="medium", provenance=provenance,
        )
        return "ok"
    for row in rows:
        key = table + json.dumps(row, sort_keys=True, default=str)
        if key in seen_rows:
            continue
        seen_rows.add(key)
        refs = [str(v) for k, v in row.items() if k in {"UserPrincipalName", "IPAddress", "AccountUpn", "DeviceName"} and v]
        col.add(
            source_provider=provider, source_type=table, source_record_id=f"kql-{template}",
            event_timestamp=row.get(time_key) or now, entity_references=refs or [entity], evidence_category=category,
            normalized_fields={k: v for k, v in row.items() if v not in (None, "")}, raw_content={}, reliability="high",
            provenance=f"{provenance}:{entity}",
        )
    return "ok"

def _collect_live_evidence(
    col: _Collector,
    case: CaseRecord,
    *,
    now: datetime,
    config: AppConfig | None,
    http_client: httpx.Client | None,
    widen: bool,
) -> None:
    if config is None:
        col.gap("all_providers", "configuration", [], NOT_CONFIGURED, detail="Application configuration not supplied.")
        return
    start, end = evidence_window(case, now, widen=widen)
    identities = [i for i in case.entities.identities if not i.endswith(".iam.gserviceaccount.com")][
        :MAX_ENTITIES_PER_KIND
    ]
    ips = case.entities.ip_addresses[:MAX_ENTITIES_PER_KIND]
    devices = case.entities.devices[:MAX_ENTITIES_PER_KIND]
    service_principals = case.entities.service_principals[:MAX_ENTITIES_PER_KIND]

    # Sentinel alerts that make up the incident (retrieved at ingestion via Incidents - List Alerts).
    for alert in case.provider_metadata.get("alerts") or []:
        col.add(
            source_provider="microsoft_sentinel",
            source_type="sentinel_alert",
            source_record_id=str(alert.get("system_alert_id") or "alert"),
            event_timestamp=alert.get("start_time_utc")
            or case.provider_metadata.get("created_utc")
            or case.created_at,
            entity_references=identities + ips + devices,
            evidence_category="alert",
            normalized_fields={k: v for k, v in alert.items() if v not in (None, [], "")},
            raw_content={},
            reliability="high",
            provenance=f"microsoft_sentinel:incident_alert:{alert.get('system_alert_id')}",
        )

    # Entra ID user profiles, directory roles and app grants (Graph).
    graph = MicrosoftGraphReadAdapter(config, client=http_client)
    rbac = AzureRbacReadAdapter(config, client=http_client)

    def read_identity(
        source_type: str, entity: str, object_id: str, key: str | None, fetch: Callable[[str], Any],
        not_found: str | None = None,
        provider: str = "microsoft_entra_id",
    ) -> dict | None:
        """One Graph read for `object_id`, recorded as evidence (under `key` when given) or as a gap."""
        try:
            value = fetch(object_id)
            fields = {key: value} if key else value
        except ValueError as exc:
            col.gap(provider, source_type, [entity], "INSUFFICIENT EVIDENCE", detail=str(exc))
            return None
        except ProviderIntegrationError as exc:
            if not_found and exc.category == "not_found":
                col.gap(provider, source_type, [entity], "NOT AVAILABLE", detail=not_found)
            else:
                col.failure(provider, source_type, [entity], exc)
            return None
        col.add(
            source_provider=provider, source_type=source_type, source_record_id=object_id,
            event_timestamp=now, entity_references=[entity], evidence_category="identity",
            normalized_fields={"principal": entity} | fields, raw_content={}, reliability="high",
            provenance=f"{provider}:{source_type}:{entity}",
        )
        return fields
    user_ids: dict[str, str] = {}
    for upn in identities:
        try:
            user = graph.get_user(upn)
        except ValueError:
            col.gap(
                "microsoft_entra_id", "user_profile", [upn], "INSUFFICIENT EVIDENCE",
                detail="Identity value is not a valid UPN.",
            )
            continue
        except ProviderIntegrationError as exc:
            col.failure("microsoft_entra_id", "user_profile", [upn], exc)
            if exc.category == "not_configured":
                break
            continue
        user_id = str(user.get("id") or "")
        user_ids[upn] = user_id
        roles: dict[str, list[str]] = {}
        try:
            roles["privileged_roles"] = graph.list_directory_roles(user_id)
        except ProviderIntegrationError as exc:
            col.failure("microsoft_entra_id", "directory_roles", [upn], exc)
        try:
            for grant in graph.list_app_grants(user_id):
                col.add(
                    source_provider="microsoft_entra_id",
                    source_type="oauth_grant",
                    source_record_id=str(grant.get("id")),
                    event_timestamp=now,
                    entity_references=[upn],
                    evidence_category="privilege",
                    normalized_fields={k: grant.get(k) for k in ("id", "clientId", "consentType", "scope")},
                    raw_content={},
                    provenance=f"microsoft_graph:oauth2PermissionGrants:{upn}",
                )
        except ProviderIntegrationError as exc:
            col.failure("microsoft_entra_id", "oauth_grant", [upn], exc)
        col.add(
            source_provider="microsoft_entra_id",
            source_type="user_profile",
            source_record_id=user_id or upn,
            event_timestamp=now,
            entity_references=[upn],
            evidence_category="identity",
            normalized_fields={
                k: user.get(k)
                for k in (
                    "userPrincipalName", "displayName", "accountEnabled", "jobTitle",
                    "department", "userType", "createdDateTime",
                )
            }
            | roles,
            raw_content={},
            reliability="high",
            provenance=f"microsoft_graph:users:{upn}",
        )
        groups = (read_identity("group_memberships", upn, user_id, "groups", graph.list_groups) or {}).get("groups", [])
        read_identity("directory_role_assignments", upn, user_id, "active_roles", graph.list_role_assignments)
        read_identity("eligible_roles", upn, user_id, "eligible_roles", graph.list_eligible_roles)
        read_identity("active_role_schedules", upn, user_id, "active_schedules", graph.list_active_role_schedules)
        read_identity("authentication_methods", upn, user_id, "methods", graph.list_auth_methods)
        read_identity("owned_service_principals", upn, user_id, None, graph.list_owned_service_principals)
        security_groups = [g for g in groups if g.get("securityEnabled") and g.get("id")]

        def azure_roles(principal_id: str, groups=security_groups) -> dict[str, Any]:
            assignments = rbac.list_for_principal(principal_id)
            for group in groups[:MAX_RBAC_GROUPS]:
                assignments += rbac.list_for_principal(str(group["id"]), inherited_from=group.get("displayName"))
            return {"assignments": assignments, "groups_checked": min(len(groups), MAX_RBAC_GROUPS),
                    "groups_not_checked": max(len(groups) - MAX_RBAC_GROUPS, 0)}

        rbac_fields = read_identity("azure_rbac_assignments", upn, user_id, None, azure_roles,
                                    provider="azure_resource_manager")

        def deny(principal_id: str, groups=security_groups) -> list[dict[str, Any]]:
            rows = rbac.list_deny_assignments(principal_id)
            for group in groups[:MAX_RBAC_GROUPS]:
                rows += rbac.list_deny_assignments(str(group["id"]))
            return rows

        read_identity("azure_deny_assignments", upn, user_id, "deny_assignments", deny, provider="azure_resource_manager")
        scopes = list(dict.fromkeys(str(a.get("scope")) for a in (rbac_fields or {}).get("assignments", [])
                                    if RESOURCE_GROUP_SCOPE_RE.fullmatch(str(a.get("scope") or ""))))
        if scopes:
            read_identity("azure_scope_resources", upn, user_id, None, lambda _id, s=scopes: {
                "scopes": [{"scope": scope, "resources": rbac.list_resources(scope)} for scope in s[:MAX_RESOURCE_SCOPES]],
                "scopes_not_listed": s[MAX_RESOURCE_SCOPES:]}, provider="azure_resource_manager")

    # Service principals: profile, owners, granted application permissions, app registration credentials.
    for sp in service_principals:
        profile = read_identity("service_principal_profile", sp, sp, None, graph.get_service_principal)
        if not profile:
            continue
        sp_id, app_id = str(profile.get("id") or ""), str(profile.get("appId") or "")
        read_identity("service_principal_owners", sp, sp_id, "owners", graph.list_sp_owners)
        read_identity("service_principal_app_roles", sp, sp_id, "app_roles", graph.list_sp_app_roles)
        read_identity("application_credentials", sp, app_id, None, graph.get_application,
                      not_found="App registration is not in this tenant.")

    # Sentinel / Log Analytics: entity-scoped, code-owned KQL.
    sentinel = SentinelClient(config, client=http_client)
    queries: list[tuple[str, dict[str, str], str, str]] = []
    for upn in identities:
        queries.append(("signin_by_user", {"upn": upn}, "SigninLogs", "authentication"))
        queries.append(("audit_by_user", {"upn": upn}, "AuditLogs", "directory_audit"))
        queries.append(("risk_by_user", {"upn": upn}, "AADUserRiskEvents", "identity_risk"))
        queries.append(("activity_by_user", {"upn": upn}, "AzureActivity", "azure_activity"))
    for sp in service_principals:
        queries.append(("sp_signin", {"sp": sp}, "ServicePrincipalSignIn", "authentication"))
        queries.append(("audit_by_sp", {"sp": sp}, "AuditLogs", "directory_audit"))
        queries.append(("activity_by_sp", {"sp": sp}, "AzureActivity", "azure_activity"))
    for ip in ips:
        queries.append(("signin_by_ip", {"ip": ip}, "SigninLogs", "authentication"))
    if not queries:
        col.gap(
            "microsoft_sentinel", "SigninLogs", [], "INSUFFICIENT EVIDENCE",
            detail="Incident has no identity, service principal or IP entities to scope a query.",
        )
    seen_rows: set[str] = set()
    for template, params, table, category in queries:
        if not _run_kql(col, sentinel, template, params, table, category, start=start, end=end, now=now,
                        seen_rows=seen_rows, provenance=f"microsoft_sentinel:kql:{template}"):
            break

    # Defender XDR advanced hunting (Graph runHuntingQuery): identity, email, cloud app, alert and network events.
    hunting = HuntingClient(config, client=http_client)
    hunts: list[tuple[str, dict[str, str], str, str]] = []
    for upn in identities:
        hunts.append(("identity_logons_by_upn", {"upn": upn}, "IdentityLogonEvents", "authentication"))
        hunts.append(("email_threats_to_user", {"upn": upn}, "EmailEvents", "email"))
        hunts.append(("alert_evidence_by_upn", {"upn": upn}, "AlertEvidence", "alert"))
        if _is_guid(user_ids.get(upn, "")):
            hunts.append(("cloud_app_by_object_id", {"object_id": user_ids[upn]}, "CloudAppEvents", "cloud_app"))
    for ip in ips:
        hunts.append(("network_by_remote_ip", {"ip": ip}, "DeviceNetworkEvents", "endpoint"))
    for template, params, table, category in hunts:
        if _run_rows(col, "microsoft_defender_xdr",
                     lambda t=template, p=params: hunting.run(t, start=start, end=end, **p),
                     template, params, table, category, start=start, end=end, now=now, seen_rows=seen_rows,
                     provenance=f"microsoft_defender_xdr:hunting:{template}", time_key="Timestamp") == "stop":
            break

    # Contextual malware: only when the incident points at an endpoint, malware, phishing or credential theft.
    reasons = (["the incident names a device"] if devices else []) + [
        f"incident tactic {t}" for t in case.provider_metadata.get("tactics") or [] if t in MALWARE_TACTICS] + (
        ["an email threat or endpoint detection involves the identity"]
        if any(r.source_type == "EmailEvents" and r.normalized_fields.get("ThreatTypes") or is_detection(r)
               or is_credential_access(r) for r in col.records) else [])
    col.add(source_provider="collector", source_type="malware_scope", source_record_id="malware-scope", event_timestamp=now,
            entity_references=identities + devices, evidence_category="endpoint",
            normalized_fields={"ran": bool(reasons), "reasons": reasons}, raw_content={}, reliability="high",
            provenance="collector:malware_scope")
    if reasons:
        malware_hunts = [h for upn in identities for h in (
            ("alert_files_by_upn", {"upn": upn}, "AlertEvidence"), ("email_attachments_to_user", {"upn": upn}, "EmailAttachmentInfo"))]
        malware_hunts += [h for dev in devices for h in (
            ("alert_evidence_by_device", {"device": dev}, "AlertEvidence"), ("device_logons_by_device", {"device": dev}, "DeviceLogonEvents"))]

        def hunt(template: str, params: dict[str, str], table: str) -> bool:
            return _run_rows(col, "microsoft_defender_xdr", lambda: hunting.run(template, start=start, end=end, **params),
                             template, params, table, "endpoint", start=start, end=end, now=now, seen_rows=seen_rows,
                             provenance=f"microsoft_defender_xdr:hunting:{template}", time_key="Timestamp") != "stop"

        if all(hunt(*h) for h in malware_hunts):
            hashes = [h for h in dict.fromkeys(
                str(r.normalized_fields.get("SHA256") or r.normalized_fields.get("SHA1") or "").lower() for r in col.records
                if r.source_type in {"AlertEvidence", "EmailAttachmentInfo"}) if h][:MAX_FILE_HASHES]
            for digest in hashes:
                if len(digest) == 64:
                    hunt("processes_by_sha256", {"sha256": digest}, "DeviceProcessEvents")
                try:
                    answer = ThreatIntelClient(config, client=http_client).gti_file(digest)  # hash lookup only, no upload
                except ValueError:
                    continue
                except ProviderIntegrationError as exc:
                    col.failure("google_threat_intelligence", "gti_file_report", [digest], exc)
                    continue
                col.add(source_provider="google_threat_intelligence", source_type="gti_file_report",
                        source_record_id=f"gti-file-{digest}", event_timestamp=now, entity_references=[digest],
                        evidence_category="threat_intel",
                        normalized_fields={k: v for k, v in answer.items() if v not in (None, "", [])},
                        raw_content={}, reliability="medium", provenance=f"google_threat_intelligence:file:{digest}")

    # Behaviour baselines ending where the evidence window starts (aggregated, at most 200 rows), widened through
    # UEBA_BASELINE_DAYS while the history is too thin to compare against.
    def baseline(template: str, source_type: str, param: str, entity: str) -> None:
        try:
            for days in config.ueba_baseline_days:
                baseline_start = _iso(normalize_utc_timestamp(start) - timedelta(days=days))
                rows = rows_as_dicts(sentinel.run_query(template, start=baseline_start, end=start, **{param: entity}))
                if baseline_sufficient(rows[:BASELINE_ROWS], config.ueba_min_signins, config.ueba_min_days):
                    break
        except KqlParameterError:
            col.gap("microsoft_sentinel", source_type, [entity], "INSUFFICIENT EVIDENCE",
                    detail="Entity value failed KQL parameter validation; query not run.")
            return
        except ProviderIntegrationError as exc:
            col.failure("microsoft_sentinel", source_type, [entity], exc)
            return
        col.add(
            source_provider="microsoft_sentinel", source_type=source_type, source_record_id=f"baseline-{entity}",
            event_timestamp=now, entity_references=[entity], evidence_category="authentication",
            normalized_fields={"entity": entity, "window_start": baseline_start, "window_end": start, "window_days": days,
                               "rows": rows[:BASELINE_ROWS], "truncated": len(rows) > BASELINE_ROWS,
                               "min_signins": config.ueba_min_signins, "min_days": config.ueba_min_days},
            raw_content={}, reliability="medium", provenance=f"microsoft_sentinel:kql:{template}",
        )

    for upn in identities:
        baseline("signin_baseline_by_user", "signin_baseline", "upn", upn)
    for sp in service_principals:
        baseline("sp_signin_baseline", "sp_signin_baseline", "sp", sp)
    # Daily sign-in and failure counts over the first baseline window and the evidence window (robust deviation).
    daily_start = _iso(normalize_utc_timestamp(start) - timedelta(days=config.ueba_baseline_days[0]))
    for upn in identities:
        try:
            rows = rows_as_dicts(sentinel.run_query("signin_daily_by_user", start=daily_start, end=end, upn=upn))
        except KqlParameterError:
            continue  # reported by the baseline above
        except ProviderIntegrationError as exc:
            col.failure("microsoft_sentinel", "signin_daily", [upn], exc)
            continue
        col.add(
            source_provider="microsoft_sentinel", source_type="signin_daily", source_record_id=f"daily-{upn}",
            event_timestamp=now, entity_references=[upn], evidence_category="authentication",
            normalized_fields={"entity": upn, "baseline_start": daily_start, "window_start": start, "rows": rows},
            raw_content={}, reliability="medium", provenance="microsoft_sentinel:kql:signin_daily_by_user",
        )
    # Native Sentinel UEBA: prioritised behaviour in the evidence window, the latest identity profile and peers.
    for upn in identities:
        if not all(_run_kql(col, sentinel, template, {"upn": upn}, table, "ueba", now=now, seen_rows=seen_rows,
                            start=start if lookback is None else _iso(normalize_utc_timestamp(end) - timedelta(days=lookback)),
                            end=end, provenance=f"microsoft_sentinel:kql:{template}")
                   for template, table, lookback in UEBA_QUERIES):
            break

    # Threat intelligence: public addresses only (GTI adds looked-up indicators to its dataset).
    intel = ThreatIntelClient(config, client=http_client)
    lookups = (
        ("google_threat_intelligence", "gti_ip_report", intel.gti_ip),
        ("abuseipdb", "abuseipdb_ip_check", intel.abuseipdb_ip),
        ("ipinfo", "ipinfo_ip", intel.ipinfo_ip),
    )
    for ip in ips:
        try:
            public = ipaddress.ip_address(ip).is_global
        except ValueError:
            public = False
        if not public:
            col.add(
                source_provider="collector", source_type="ip_classification", source_record_id=f"ip-{ip}",
                event_timestamp=now, entity_references=[ip], evidence_category="network",
                normalized_fields={"ip": ip, "scope": "private or reserved", "threat_intel": "not looked up"},
                raw_content={}, reliability="high", provenance=f"collector:ip_classification:{ip}",
            )
            continue
        for provider_name, source_type, lookup in lookups:
            try:
                answer = lookup(ip)
            except ProviderIntegrationError as exc:
                col.failure(provider_name, source_type, [ip], exc)
                continue
            col.add(
                source_provider=provider_name, source_type=source_type, source_record_id=f"{source_type}-{ip}",
                event_timestamp=now, entity_references=[ip], evidence_category="threat_intel",
                normalized_fields={"ip": ip} | {k: v for k, v in answer.items() if v not in (None, "")},
                raw_content={}, reliability="medium", provenance=f"{provider_name}:ip:{ip}",
            )

    # Defender for Endpoint machine profiles and alerts.
    defender = MicrosoftDefenderReadAdapter(config, client=http_client)
    for dev in devices:
        try:
            machine = defender.find_machine_by_dns_name(dev)
        except ValueError:
            col.gap(
                "microsoft_defender_endpoint", "machine_profile", [dev], "INSUFFICIENT EVIDENCE",
                detail="Device name failed validation.",
            )
            continue
        except ProviderIntegrationError as exc:
            col.failure("microsoft_defender_endpoint", "machine_profile", [dev], exc)
            if exc.category == "not_configured":
                break
            continue
        if machine is None:
            col.gap(
                "microsoft_defender_endpoint", "machine_profile", [dev], "NOT AVAILABLE",
                detail="No Defender machine with this computerDnsName.",
            )
            continue
        col.add(
            source_provider="microsoft_defender_endpoint",
            source_type="machine_profile",
            source_record_id=str(machine.get("id") or dev),
            event_timestamp=machine.get("lastSeen") or now,
            entity_references=[dev],
            evidence_category="endpoint",
            normalized_fields={
                k: machine.get(k)
                for k in (
                    "id", "computerDnsName", "osPlatform", "healthStatus", "riskScore", "exposureLevel",
                    "onboardingStatus", "lastIpAddress", "lastExternalIpAddress", "lastSeen", "machineTags",
                )
                if machine.get(k) is not None
            },
            raw_content={},
            reliability="high",
            provenance=f"microsoft_defender_endpoint:machines:{dev}",
        )
        for source_type, fetch in (("device_vulnerabilities", defender.list_machine_vulnerabilities),
                                   ("device_software", defender.list_machine_software)):
            try:
                exposure = fetch(str(machine.get("id")))
            except ProviderIntegrationError as exc:
                col.failure("microsoft_defender_endpoint", source_type, [dev], exc)
                continue
            col.add(
                source_provider="microsoft_defender_endpoint", source_type=source_type,
                source_record_id=f"{source_type}-{machine.get('id')}", event_timestamp=now, entity_references=[dev],
                evidence_category="endpoint", normalized_fields={"device": dev} | exposure, raw_content={},
                reliability="high", provenance=f"microsoft_defender_endpoint:{source_type}:{dev}",
            )
        try:
            alerts = defender.list_machine_alerts(str(machine.get("id")))
        except ProviderIntegrationError as exc:
            col.failure("microsoft_defender_endpoint", "device_alert", [dev], exc)
            continue
        recent = sorted(
            (a for a in alerts if start <= str(a.get("alertCreationTime") or "") <= end),
            key=lambda a: str(a["alertCreationTime"]), reverse=True,
        )
        for alert in recent[:MAX_DEVICE_ALERTS]:
            col.add(
                source_provider="microsoft_defender_endpoint",
                source_type="device_alert",
                source_record_id=str(alert.get("id")),
                event_timestamp=alert["alertCreationTime"],
                entity_references=[dev],
                evidence_category="endpoint",
                normalized_fields={
                    k: alert[k]
                    for k in ("id", "title", "severity", "status", "category", "threatName", "determination", "mitreTechniques")
                    if alert.get(k)
                },
                raw_content={},
                provenance=f"microsoft_defender_endpoint:alerts:{alert.get('id')}",
            )

    # GCP Cloud Audit Logs / IAM for GCP service accounts.
    for sa in case.entities.service_accounts[:2]:
        gcp = GCPSecurityReadAdapter(config, client=http_client)
        try:
            entries = gcp.list_audit_logs(principal_email=sa, page_size=15)
            keys = gcp.list_service_account_keys(sa)
        except ProviderIntegrationError as exc:
            col.failure("gcp_cloud_audit_logs", "iam_and_audit", [sa], exc)
            continue
        col.add(
            source_provider="gcp_cloud_audit_logs",
            source_type="iam_and_audit",
            source_record_id=f"gcp-{sa}",
            event_timestamp=now,
            entity_references=[sa],
            evidence_category="cloud_iam",
            normalized_fields={
                "service_account": sa,
                "audit_entry_count": len(entries),
                "recent_methods": sorted(
                    {
                        str((e.get("protoPayload") or {}).get("methodName"))
                        for e in entries
                        if isinstance(e, dict)
                    }
                )[:15],
                "key_count": len(keys),
                "user_managed_keys": [
                    k.get("name", "").rsplit("/", 1)[-1] for k in keys if k.get("keyType") == "USER_MANAGED"
                ],
            },
            raw_content={},
            reliability="high",
            provenance=f"gcp:audit_and_iam:{sa}",
        )


def collect_follow_up(
    store: InMemoryStore,
    case: CaseRecord,
    checks: list[str],
    *,
    config: AppConfig,
    http_client: httpx.Client | None = None,
    correlation_id: str | None = None,
) -> dict[str, Any]:
    """Run requested follow-up checks within the query budget and deadline; earlier evidence stays current."""
    now = datetime.now(UTC)
    deadline = time.monotonic() + follow_up.FOLLOW_UP_DEADLINE_SECONDS
    col = _Collector(store, case, run_id=f"followup_{uuid.uuid4().hex[:8]}")
    sentinel = SentinelClient(config, client=http_client)
    window_start, window_end = evidence_window(case, now)
    entities = {
        "upn": [i for i in case.entities.identities if not i.endswith(".iam.gserviceaccount.com")][:MAX_ENTITIES_PER_KIND],
        "ip": case.entities.ip_addresses[:MAX_ENTITIES_PER_KIND],
    }
    result: dict[str, Any] = {"checks_run": [], "skipped": [], "queries": 0, "records": 0}
    seen_rows: set[str] = set()
    pending = list(dict.fromkeys(checks))
    while pending:
        check = pending.pop(0)
        template, kind, lookback, table, category = follow_up.FOLLOW_UP_CHECKS[check]
        targets = entities[kind]
        if not targets:
            result["skipped"].append({"check": check, "reason": f"no {kind} entities"})
            continue
        if result["queries"] + len(targets) > follow_up.MAX_FOLLOW_UP_QUERIES or time.monotonic() > deadline:
            reason = "budget" if time.monotonic() <= deadline else "deadline"
            result["skipped"] += [{"check": c, "reason": reason} for c in [check, *pending]]
            break
        start = _iso(normalize_utc_timestamp(window_end) - lookback) if lookback else window_start
        for target in targets:
            result["queries"] += 1
            _run_kql(col, sentinel, template, {kind: target}, table, category, start=start, end=window_end, now=now,
                     seen_rows=seen_rows, provenance=f"follow_up:{check}:{template}")
        result["checks_run"].append(check)
    result["records"] = len(col.records)
    with store.lock:
        for rec in col.records:
            rec.collection_run_id = col.run_id
            store.evidence.save(rec)
        store.record_audit(actor="system.investigator", role="system", case_id=case.case_id,
                           operation="follow_up_collected", target=col.run_id,
                           result="partial" if col.missing or result["skipped"] else "success",
                           reason=f"checks={result['checks_run']}, queries={result['queries']}, skipped={len(result['skipped'])}",
                           correlation_id=correlation_id)
    return result
