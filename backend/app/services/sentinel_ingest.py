"""Microsoft Sentinel incident normalization and synchronization (real incidents only).

Real Sentinel incidents enter the platform only through:
- `sync_sentinel_incidents` (ARM incidents API polling, manual or scheduled), or
- the authenticated Logic App webhook.
Both paths use `normalize_sentinel_incident`, so the dedupe key (`sentinel:<ARM incident name>`) is the same
regardless of how the incident arrived. Sentinel data is never replaced by invented data when Sentinel is
unavailable: failures are recorded and surfaced as-is.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx

from app.config import AppConfig
from app.integrations.http_base import ProviderIntegrationError
from app.integrations.sentinel import SentinelClient
from app.repositories.memory import CaseRecord, InMemoryStore, TimelineEventRecord
from app.services import lifecycle as lc
from app.services.cases import ingest_incident, normalize_severity

SENTINEL_SOURCE = "microsoft_sentinel"
# Parallel entity and alert reads for new incidents (two ARM calls each).
ENRICH_WORKERS = 8


def _props(obj: dict[str, Any]) -> dict[str, Any]:
    props = obj.get("properties")
    return props if isinstance(props, dict) else {}


def _unwrap(payload: dict[str, Any]) -> dict[str, Any]:
    """Accept an ARM incident or a Logic App 'Microsoft Sentinel incident' trigger body (`object`)."""
    if isinstance(payload.get("object"), dict) and isinstance(payload["object"].get("properties"), dict):
        return payload["object"]
    return payload


def _dedupe_sorted(values: list[str]) -> list[str]:
    seen: dict[str, str] = {}
    for v in values:
        v = (v or "").strip()
        if v and v.lower() not in seen:
            seen[v.lower()] = v
    return sorted(seen.values())


def extract_entities(entities_body: dict[str, Any] | None, incident: dict[str, Any]) -> dict[str, Any]:
    """Map Sentinel entity kinds (Account, Host, Ip, AzureResource, CloudApplication) to case entities."""
    identities: list[str] = []
    devices: list[str] = []
    ips: list[str] = []
    resources: list[str] = []
    aad_user_ids: list[str] = []
    service_principals: list[str] = []
    ip_locations: dict[str, Any] = {}

    raw_entities = list((entities_body or {}).get("entities") or [])
    # Logic App payloads embed entities under properties.relatedEntities.
    raw_entities += list(_props(incident).get("relatedEntities") or [])

    for ent in raw_entities:
        if not isinstance(ent, dict):
            continue
        kind = str(ent.get("kind", "")).lower()
        p = ent.get("properties") if isinstance(ent.get("properties"), dict) else {}
        if kind == "account":
            name = str(p.get("accountName") or "").strip()
            suffix = str(p.get("upnSuffix") or "").strip()
            if name and suffix:
                identities.append(f"{name}@{suffix}")
            elif "@" in str(p.get("friendlyName") or ""):
                identities.append(str(p["friendlyName"]))
            if p.get("aadUserId"):
                aad_user_ids.append(str(p["aadUserId"]))
                if not suffix and "@" not in str(p.get("friendlyName") or ""):
                    # An account with an object ID but no UPN is a service principal or managed identity.
                    service_principals.append(str(p["aadUserId"]))
        elif kind == "host":
            host = str(p.get("hostName") or "").strip()
            domain = str(p.get("dnsDomain") or "").strip()
            if host:
                devices.append(f"{host}.{domain}" if domain else host)
        elif kind == "ip":
            addr = str(p.get("address") or "").strip()
            if addr:
                ips.append(addr)
                if isinstance(p.get("location"), dict):
                    ip_locations[addr] = {
                        k: p["location"].get(k)
                        for k in ("countryCode", "countryName", "city", "state", "asn")
                        if p["location"].get(k) is not None
                    }
        elif kind in {"azureresource", "cloudapplication"}:
            rid = p.get("resourceId") or p.get("appId") or p.get("name") or p.get("friendlyName")
            if rid:
                resources.append(str(rid))

    return {
        "identities": _dedupe_sorted(identities),
        "devices": _dedupe_sorted(devices),
        "ip_addresses": _dedupe_sorted(ips),
        "resources": _dedupe_sorted(resources),
        "aad_user_ids": _dedupe_sorted(aad_user_ids),
        "service_principals": _dedupe_sorted(service_principals),
        "ip_locations": ip_locations,
        "entity_kinds": sorted({str(e.get("kind")) for e in raw_entities if isinstance(e, dict) and e.get("kind")}),
    }


def normalize_sentinel_incident(
    payload: dict[str, Any],
    entities_body: dict[str, Any] | None,
    *,
    alerts: list[dict[str, Any]] | None,
) -> dict[str, Any]:
    """Normalize an ARM / Logic App Sentinel incident into the platform's intake fields."""
    if not isinstance(payload, dict) or not payload:
        raise ValueError("Sentinel incident payload must be a non-empty JSON object.")
    incident = _unwrap(payload)
    props = _props(incident)
    title = props.get("title")
    if not isinstance(title, str) or len(title.strip()) < 3:
        raise ValueError("Sentinel incident has no valid properties.title.")
    name = str(incident.get("name") or "").strip()
    number = props.get("incidentNumber")
    provider_id = name or (f"number-{number}" if number is not None else "")
    if not provider_id:
        raise ValueError("Sentinel incident has neither a resource name nor an incidentNumber.")

    ents = extract_entities(entities_body, incident)
    additional = props.get("additionalData") if isinstance(props.get("additionalData"), dict) else {}
    alert_summaries = []
    for a in alerts or []:
        ap = _props(a)
        alert_summaries.append(
            {
                "system_alert_id": ap.get("systemAlertId") or a.get("name"),
                "alert_display_name": ap.get("alertDisplayName"),
                "product_name": ap.get("productName"),
                "severity": ap.get("severity"),
                "tactics": ap.get("tactics") or [],
                "start_time_utc": ap.get("startTimeUtc"),
                "end_time_utc": ap.get("endTimeUtc"),
                "description": (str(ap.get("description") or ""))[:1000],
            }
        )

    metadata = {
        "provider": "Microsoft Sentinel",
        "arm_id": incident.get("id"),
        "incident_name": name or None,
        "incident_number": number,
        "incident_url": props.get("incidentUrl"),
        "provider_status": props.get("status"),
        "provider_severity": props.get("severity"),
        "classification": props.get("classification"),
        "classification_reason": props.get("classificationReason"),
        "classification_comment": props.get("classificationComment"),
        "owner": (props.get("owner") or {}).get("userPrincipalName") if isinstance(props.get("owner"), dict) else None,
        "created_utc": props.get("createdTimeUtc"),
        "last_modified_utc": props.get("lastModifiedTimeUtc"),
        "first_activity_utc": props.get("firstActivityTimeUtc"),
        "last_activity_utc": props.get("lastActivityTimeUtc"),
        "alerts_count": additional.get("alertsCount"),
        "alert_product_names": additional.get("alertProductNames") or [],
        "tactics": additional.get("tactics") or [],
        "techniques": additional.get("techniques") or [],
        "labels": [lbl.get("labelName") for lbl in props.get("labels") or [] if isinstance(lbl, dict)],
        "related_analytic_rule_ids": props.get("relatedAnalyticRuleIds") or [],
        "aad_user_ids": ents["aad_user_ids"],
        "ip_locations": ents["ip_locations"],
        "entity_kinds": ents["entity_kinds"],
        "alerts": alert_summaries,
        "entities_retrieved": entities_body is not None,
        "normalized_at": datetime.now(UTC).isoformat(),
    }

    return {
        "title": title.strip()[:240],
        "description": str(props.get("description") or "")[:8000],
        "source": SENTINEL_SOURCE,
        "provider_incident_id": provider_id[:128],
        "incident_number": number,
        "severity": normalize_severity(props.get("severity")),
        "identities": ents["identities"],
        "devices": ents["devices"],
        "service_accounts": [i for i in ents["identities"] if i.endswith(".iam.gserviceaccount.com")],
        "ip_addresses": ents["ip_addresses"],
        "resources": ents["resources"],
        "service_principals": ents["service_principals"],
        "provider_metadata": metadata,
        "raw_incident": incident,
    }


class SentinelSyncError(RuntimeError):
    def __init__(self, category: str, message: str) -> None:
        super().__init__(message)
        self.category = category
        self.message = message


def ingest_normalized_sentinel(
    store: InMemoryStore,
    normalized: dict[str, Any],
    *,
    actor: str,
    actor_role: str,
    correlation_id: str | None = None,
):
    """Create the case, or refresh it, then mirror the incident's Sentinel status. Returns (case, deduplicated)."""
    existing = _known_cases(store).get(normalized["provider_incident_id"])
    previous_status = existing.provider_metadata.get("provider_status") if existing else None
    case, deduplicated = ingest_incident(
        store,
        title=normalized["title"],
        description=normalized["description"],
        source=SENTINEL_SOURCE,
        source_type="sentinel",
        provider_incident_id=normalized["provider_incident_id"],
        severity=normalized["severity"],
        actor=actor,
        actor_role=actor_role,
        identities=normalized["identities"],
        devices=normalized["devices"],
        service_accounts=normalized["service_accounts"],
        ip_addresses=normalized["ip_addresses"],
        resources=normalized["resources"],
        service_principals=normalized["service_principals"],
        raw_incident=normalized["raw_incident"],
        provider_metadata=normalized["provider_metadata"],
        correlation_id=correlation_id,
    )
    mirror_sentinel_status(store, case, previous_status, correlation_id=correlation_id)
    return case, deduplicated


def is_closed_in_sentinel(case: CaseRecord) -> bool:
    return case.provider_metadata.get("provider_status") == "Closed"


def mirror_sentinel_status(
    store: InMemoryStore, case: CaseRecord, previous_status: str | None, *, correlation_id: str | None = None
) -> None:
    """Make the case follow its Sentinel incident: closed there means resolved here; reopened there means back to review.

    Cases where an investigation or response is running are left alone; the next sync applies the change.
    """
    if case.source_type != "sentinel" or case.status in lc.BUSY_STATES or case.investigation_status in {"queued", "running"}:
        return
    meta = case.provider_metadata
    if is_closed_in_sentinel(case) and case.status != lc.RESOLVED:
        reason = str(meta.get("classification_comment") or "").strip() or "Closed in Microsoft Sentinel."
        with store.lock:
            case.resolution = {
                "resolved_by": "Microsoft Sentinel",
                "role": lc.PROVIDER_ROLE,
                "automatic": False,
                "source": SENTINEL_SOURCE,
                "reason": reason[:1000],
                "classification": meta.get("classification") or "Undetermined",
                "classification_reason": meta.get("classification_reason"),
                "resolved_at": meta.get("last_modified_utc") or datetime.now(UTC).isoformat(),
                "provider_write_performed": False,
                "note": "Closed in Microsoft Sentinel; the platform shows the same status.",
            }
            for approval in store.approvals.list_for_case(case.case_id):
                if approval.status == "pending":
                    approval.status = "invalidated"
                    approval.decision_reason = "The incident was closed in Microsoft Sentinel."
                    store.approvals.save(approval)
        lc.transition(store, case, lc.RESOLVED, actor="microsoft_sentinel", actor_role=lc.PROVIDER_ROLE,
                      reason=f"Closed in Microsoft Sentinel ({case.resolution['classification']}).",
                      correlation_id=correlation_id)
    elif previous_status == "Closed" and not is_closed_in_sentinel(case) and case.status == lc.RESOLVED:
        lc.transition(store, case, lc.PENDING_ANALYST_REVIEW, actor="microsoft_sentinel", actor_role=lc.PROVIDER_ROLE,
                      reason=f"Reopened in Microsoft Sentinel (status {meta.get('provider_status')}).",
                      correlation_id=correlation_id)


# Fields that change on an incident after creation; refreshed from the incident list without re-reading entities.
_LISTED_FIELDS = (
    "provider_status", "provider_severity", "classification", "classification_reason", "classification_comment",
    "owner", "last_modified_utc", "last_activity_utc", "labels", "incident_url",
)


def _known_cases(store: InMemoryStore) -> dict[str, CaseRecord]:
    return {c.provider_incident_id: c for c in store.cases.list_all() if c.source_type == "sentinel" and c.provider_incident_id}


def _refresh_known(store: InMemoryStore, case: CaseRecord, item: dict[str, Any], *, actor: str, correlation_id: str | None) -> None:
    listed = normalize_sentinel_incident(item, None, alerts=None)
    previous_status = case.provider_metadata.get("provider_status")
    changed = {k: listed["provider_metadata"].get(k) for k in _LISTED_FIELDS
               if listed["provider_metadata"].get(k) != case.provider_metadata.get(k)}
    if changed:
        with store.lock:
            case.provider_metadata.update(changed)
            case.severity = listed["severity"]
            case.updated_at = datetime.now(UTC)
            case.timeline.append(TimelineEventRecord(
                event_id=f"tl_{uuid.uuid4().hex[:10]}", timestamp=case.updated_at, stage="sentinel_sync", actor=actor,
                summary="Updated from Microsoft Sentinel: " + ", ".join(f"{k}={v}" for k, v in changed.items() if k != "labels")))
            store.cases.save(case)
    mirror_sentinel_status(store, case, previous_status, correlation_id=correlation_id)


def _enrich(client: SentinelClient, name: str) -> tuple[dict[str, Any] | None, list[dict[str, Any]], list[str]]:
    """Entities and alerts for one new incident; failures become warnings."""
    entities: dict[str, Any] | None = None
    alerts: list[dict[str, Any]] = []
    warnings: list[str] = []
    try:
        entities = client.list_entities(name)
    except (ProviderIntegrationError, ValueError) as exc:
        warnings.append(f"entities for {name}: {getattr(exc, 'category', 'invalid_incident_name')}")
    try:
        alerts = client.list_alerts(name)
    except (ProviderIntegrationError, ValueError) as exc:
        warnings.append(f"alerts for {name}: {getattr(exc, 'category', 'invalid_incident_name')}")
    return entities, alerts, warnings


ENTITY_KINDS = ("identities", "devices", "service_accounts", "ip_addresses", "resources", "service_principals")


def refresh_from_sentinel(
    store: InMemoryStore,
    config: AppConfig,
    case: CaseRecord,
    *,
    actor: str,
    http_client: httpx.Client | None = None,
) -> list[str]:
    """Re-read the incident's entities and alerts from Sentinel before an analyst re-run; returns the new entities.

    Sentinel can attach entities and alerts after the incident was first read. Entities are only added, never removed.
    A failed read is recorded on the timeline and the re-run continues with what the case already has.
    """
    name = case.provider_metadata.get("incident_name")
    client = SentinelClient(config, client=http_client)
    if case.source_type != "sentinel" or not name or not client.arm_configured():
        return []
    entities, alerts, warnings = _enrich(client, name)
    fresh = normalize_sentinel_incident(case.raw_incident, entities, alerts=alerts)
    added: list[str] = []
    with store.lock:
        for kind in ENTITY_KINDS:
            current = list(getattr(case.entities, kind))
            known = {v.lower() for v in current}
            new = [v for v in fresh[kind] if v.lower() not in known]
            if new:
                setattr(case.entities, kind, _dedupe_sorted(current + new))
                added += new
        meta = fresh["provider_metadata"]
        if entities is not None:
            case.provider_metadata.update({k: meta[k] for k in ("aad_user_ids", "ip_locations", "entity_kinds")},
                                          entities_retrieved=True)
        if not any(w.startswith("alerts for") for w in warnings):
            case.provider_metadata["alerts"] = meta["alerts"]
        if warnings:
            summary = f"Could not re-read from Microsoft Sentinel ({'; '.join(warnings)}); continuing with the case's entities."
        elif added:
            summary = f"Re-read from Microsoft Sentinel: {len(added)} new entit(ies): {', '.join(added)}."
        else:
            summary = "Re-read from Microsoft Sentinel: no new entities."
        case.updated_at = datetime.now(UTC)
        case.timeline.append(TimelineEventRecord(event_id=f"tl_{uuid.uuid4().hex[:10]}", timestamp=case.updated_at,
                                                 stage="sentinel_refresh", actor=actor, summary=summary[:1000]))
        store.cases.save(case)
    return added


def _modified(item: dict[str, Any]) -> str:
    return str((item.get("properties") or {}).get("lastModifiedTimeUtc") or "")


def _merge(a: tuple[str, str] | None, b: tuple[str, str] | None) -> tuple[str, str] | None:
    if a is None or b is None:
        return a or b
    return min(a[0], b[0]), max(a[1], b[1])


def sync_sentinel_incidents(
    store: InMemoryStore,
    config: AppConfig,
    *,
    actor: str,
    actor_role: str,
    submit: Callable[[str], Any],
    http_client: httpx.Client | None = None,
    correlation_id: str | None = None,
) -> dict[str, Any]:
    """Pull incidents changed since the last sync, most recent first, and mirror status changes.

    New incidents are read in full (entities and alerts, in parallel); known ones are refreshed from the list alone.
    When more incidents changed than one sync takes, the older remainder is kept as a backfill window for the next sync.
    """
    client = SentinelClient(config, client=http_client)
    state = store.sentinel_sync
    now = datetime.now(UTC)
    with store.lock:
        if state.in_progress:
            raise SentinelSyncError("sync_in_progress", "A Sentinel synchronization is already running.")
        state.in_progress = True
        state.last_attempt_at = now
    try:
        if not client.arm_configured():
            raise SentinelSyncError(
                "not_configured",
                "Sentinel is NOT CONFIGURED: set TENANT_ID, CLIENT_ID, CLIENT_SECRET, SUBSCRIPTION_ID, RESOURCE_GROUP, WORKSPACE_NAME.",
            )
        cursor = state.cursor_last_modified_utc or (
            now - timedelta(hours=config.sentinel_initial_lookback_hours)
        ).strftime("%Y-%m-%dT%H:%M:%SZ")
        budget = config.sentinel_max_incidents_per_sync
        items: list[dict[str, Any]] = []
        backfill: tuple[str, str] | None = None
        fallback = False
        known_names = set(_known_cases(store))

        def is_new(item: dict[str, Any]) -> bool:
            return str(item.get("name") or "") not in known_names

        try:
            for window in [(cursor, None), state.backfill_window]:
                if window is None:
                    continue
                if budget <= 0:
                    backfill = _merge(backfill, window)  # type: ignore[arg-type]
                    continue
                listing = client.list_incidents(
                    modified_since=window[0], modified_before=window[1], max_items=budget, counts=is_new)
                fallback = fallback or listing.filter_fallback_used
                items.extend(listing.items)
                budget -= sum(map(is_new, listing.items))
                if listing.partial and listing.items:
                    backfill = _merge(backfill, (window[0], min(_modified(i) for i in listing.items)))
        except ProviderIntegrationError as exc:
            store.integration_runtime.record_failure("microsoft_sentinel", exc.category, str(exc))
            raise SentinelSyncError(exc.category, str(exc)) from exc
        store.integration_runtime.record_success("microsoft_sentinel", f"listed {len(items)} incident(s)")

        unique: dict[str, dict[str, Any]] = {}
        for item in items:  # most recent first
            unique.setdefault(str(item.get("name") or ""), item)
        known = _known_cases(store)
        fresh = [(name, item) for name, item in unique.items() if name not in known]
        warnings: list[str] = []
        with ThreadPoolExecutor(max_workers=ENRICH_WORKERS) as pool:
            enriched = list(pool.map(lambda pair: _enrich(client, pair[0]), fresh))

        new_ids: list[str] = []
        refreshed = 0
        newest = cursor
        for name, item in unique.items():
            if name in known:
                _refresh_known(store, known[name], item, actor=actor, correlation_id=correlation_id)
                refreshed += 1
            newest = max(newest, _modified(item))
        for (name, item), (entities, alerts, problems) in zip(fresh, enriched, strict=True):
            warnings.extend(problems)
            try:
                normalized = normalize_sentinel_incident(item, entities, alerts=alerts)
            except ValueError as exc:
                warnings.append(f"skipped {name or 'unnamed incident'}: {exc}")
                continue
            case, _ = ingest_normalized_sentinel(store, normalized, actor=actor, actor_role=actor_role, correlation_id=correlation_id)
            new_ids.append(case.case_id)
            if case.status != lc.RESOLVED:
                submit(case.case_id)
        # Cases that were busy when Sentinel closed them are resolved once their run has ended.
        for case in _known_cases(store).values():
            if is_closed_in_sentinel(case) and case.status != lc.RESOLVED:
                mirror_sentinel_status(store, case, "Closed", correlation_id=correlation_id)

        more = backfill is not None
        result = "no_incidents" if not items else ("partial" if warnings or more else "success")
        counts = {"fetched": len(unique), "new_cases": len(new_ids), "deduplicated": refreshed, "warnings": len(warnings)}
        with store.lock:
            state.last_success_at = datetime.now(UTC)
            state.last_result = result
            state.last_error = None
            state.last_error_category = None
            state.cursor_last_modified_utc = newest
            state.backfill_window = backfill
            state.last_counts = counts
        store.record_audit(
            actor=actor, role=actor_role, operation="sentinel_sync_completed", target="microsoft_sentinel",
            result=result, reason=", ".join(f"{k}={v}" for k, v in counts.items()), correlation_id=correlation_id,
        )
        return {
            "result": result,
            **counts,
            "case_ids": new_ids,
            "warnings": warnings,
            "more_available": more,
            "filter_fallback_used": fallback,
            "cursor_last_modified_utc": newest,
        }
    except SentinelSyncError as exc:
        with store.lock:
            state.last_result = "failed"
            state.last_error = exc.message[:300]
            state.last_error_category = exc.category
        store.record_audit(
            actor=actor, role=actor_role, operation="sentinel_sync_failed", target="microsoft_sentinel",
            result="error", reason=f"{exc.category}: {exc.message}"[:500], correlation_id=correlation_id,
        )
        raise
    finally:
        with store.lock:
            state.in_progress = False
