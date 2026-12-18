"""Incident intake, deterministic deduplication, Sentinel normalization, and case lifecycle service."""

from __future__ import annotations

import hashlib
import uuid
from datetime import UTC, datetime
from typing import Any

from app.repositories.memory import (
    CaseNoteRecord,
    CaseRecord,
    EntitiesRecord,
    InMemoryStore,
    TimelineEventRecord,
)
from app.services.triage import SEVERITY_TO_PRIORITY, extract_entities_from_text_and_fields

VALID_SOURCE_TYPES = frozenset({"sentinel"})
VALID_SEVERITIES = frozenset({"Low", "Medium", "High", "Critical"})
VALID_SOURCES = frozenset(
    {
        "microsoft_sentinel",
        "microsoft_defender_xdr",
        "microsoft_entra_id",
        "gcp_audit_logs",
    }
)


def normalize_severity(raw: Any) -> str:
    if not raw:
        return "Medium"
    val = str(raw).strip().lower()
    if val in {"critical", "sev0", "sev1"}:
        return "Critical"
    if val in {"high", "sev2"}:
        return "High"
    if val in {"medium", "moderate", "sev3"}:
        return "Medium"
    if val in {"low", "informational", "info", "sev4"}:
        return "Low"
    return "Medium"


def compute_dedupe_key(
    *,
    source: str,
    provider_incident_id: str | None,
    title: str,
    primary_entity: str | None,
    timestamp: datetime,
) -> str:
    """Compute stable deduplication key.

    Primary strategy: `source:provider_incident_id` when provider ID is supplied.
    Fallback strategy (when no provider ID exists): SHA-256 of normalized
    `(source, title, primary_entity, YYYY-MM-DDTHH UTC bucket)`.
    Limitation: fallback deduplication treats identical alerts across different
    UTC hours as separate cases.
    """
    if provider_incident_id and provider_incident_id.strip():
        return f"{source.lower()}:{provider_incident_id.strip().lower()}"
    hour_bucket = timestamp.astimezone(UTC).strftime("%Y-%m-%dT%H")
    material = f"{source.lower()}|{title.strip().lower()}|{(primary_entity or '').strip().lower()}|{hour_bucket}"
    digest = hashlib.sha256(material.encode("utf-8")).hexdigest()[:20]
    return f"fallback:{digest}"


def ingest_incident(
    store: InMemoryStore,
    *,
    title: str,
    description: str,
    source: str,
    source_type: str,
    provider_incident_id: str | None,
    severity: str,
    actor: str,
    actor_role: str,
    identities: list[str] | None = None,
    devices: list[str] | None = None,
    service_accounts: list[str] | None = None,
    ip_addresses: list[str] | None = None,
    resources: list[str] | None = None,
    service_principals: list[str] | None = None,
    raw_incident: dict[str, Any] | None = None,
    provider_metadata: dict[str, Any] | None = None,
    correlation_id: str | None = None,
) -> tuple[CaseRecord, bool]:
    """Create a case through the lifecycle (RECEIVED → NORMALIZING → TRIAGE_PENDING) or deduplicate it.

    Incidents come only from Microsoft Sentinel (sync or authenticated webhook), so `source_type` is `sentinel`.
    Returns (case, deduplicated).
    Triage, collection and investigation are run afterwards by the IncidentPipeline.
    """
    from app.services import lifecycle as lc

    if source_type not in VALID_SOURCE_TYPES:
        raise ValueError(f"Unknown source_type '{source_type}'.")
    now = datetime.now(UTC)
    seed_entities = EntitiesRecord(
        identities=list(identities or []),
        devices=list(devices or []),
        service_accounts=list(service_accounts or []),
        ip_addresses=list(ip_addresses or []),
        resources=list(resources or []),
        service_principals=list(service_principals or []),
    )
    extracted = extract_entities_from_text_and_fields(
        title=title,
        description=description,
        seed=seed_entities,
        raw_incident=raw_incident if source_type != "sentinel" else None,
    )
    primary_entity = (
        extracted.identities[0]
        if extracted.identities
        else (extracted.service_accounts[0] if extracted.service_accounts else None)
    )
    dedupe_key = compute_dedupe_key(
        source=source_type if source_type == "sentinel" else source,
        provider_incident_id=provider_incident_id,
        title=title,
        primary_entity=primary_entity,
        timestamp=now,
    )

    with store.lock:
        existing = store.cases.get_by_dedupe_key(dedupe_key)
        if existing is not None:
            existing.duplicate_count += 1
            existing.updated_at = now
            refreshed = ""
            if provider_metadata and existing.source_type == "sentinel":
                changed = {
                    k: provider_metadata.get(k)
                    for k in ("provider_status", "provider_severity", "last_modified_utc", "classification", "owner")
                    if provider_metadata.get(k) != existing.provider_metadata.get(k)
                }
                existing.provider_metadata.update(provider_metadata)
                if changed:
                    refreshed = " Provider metadata refreshed: " + ", ".join(f"{k}={v}" for k, v in changed.items())
            existing.timeline.append(
                TimelineEventRecord(
                    event_id=f"tl_{uuid.uuid4().hex[:10]}",
                    timestamp=now,
                    stage="deduplication",
                    actor=actor,
                    summary=f"Duplicate intake suppressed (count={existing.duplicate_count}).{refreshed}",
                )
            )
            store.cases.save(existing)
            store.record_audit(
                actor=actor,
                role=actor_role,
                case_id=existing.case_id,
                operation="incident_deduplicated",
                target=existing.case_id,
                result="deduplicated",
                reason=f"Matched dedupe_key={dedupe_key}.{refreshed}"[:500],
                correlation_id=correlation_id,
            )
            return existing, True

        norm_sev = normalize_severity(severity)
        case = CaseRecord(
            case_id=f"case_{uuid.uuid4().hex[:10]}",
            incident_id=f"inc_{uuid.uuid4().hex[:10]}",
            provider_incident_id=provider_incident_id,
            dedupe_key=dedupe_key,
            title=title.strip(),
            description=description.strip(),
            source=source,
            status=lc.RECEIVED,
            severity=norm_sev,
            priority=SEVERITY_TO_PRIORITY.get(norm_sev, "P3"),
            assigned_to=None,
            duplicate_count=0,
            entities=seed_entities,
            triage=None,
            notes=[],
            timeline=[],
            raw_incident=raw_incident or {},
            created_at=now,
            updated_at=now,
            source_type=source_type,
            provider_metadata=dict(provider_metadata or {}),
        )
        store.cases.save(case)
        lc.record_initial_state(
            store, case, actor=actor, actor_role=actor_role,
            reason=f"Incident received ({source_type}) from {source}"
            + (f" [{provider_incident_id}]" if provider_incident_id else "") + ".",
        )
        store.record_audit(
            actor=actor,
            role=actor_role,
            case_id=case.case_id,
            operation="case_created",
            target=case.case_id,
            result="success",
            reason=f"source_type={source_type}, source={source}",
            correlation_id=correlation_id,
        )
    lc.transition(store, case, lc.NORMALIZING, actor="system.intake", reason="Normalizing incident fields and entities.",
                  correlation_id=correlation_id)
    with store.lock:
        case.entities = extracted
    lc.transition(
        store, case, lc.TRIAGE_PENDING, actor="system.intake",
        reason=(
            f"Normalized: {len(extracted.identities)} identities, {len(extracted.devices)} devices, "
            f"{len(extracted.ip_addresses)} IPs, {len(extracted.service_accounts)} service accounts."
        ),
        correlation_id=correlation_id,
    )
    return case, False


def update_case(
    store: InMemoryStore,
    case_id: str,
    *,
    severity: str | None,
    priority: str | None,
    assigned_to: str | None,
    actor: str,
    actor_role: str,
    correlation_id: str | None = None,
) -> CaseRecord:
    """Update case metadata. Lifecycle state is NOT editable here (see services/lifecycle.py)."""
    with store.lock:
        case = store.cases.get_by_id(case_id)
        if case is None:
            raise KeyError("Case not found.")

        changes: list[str] = []
        if severity is not None and severity != case.severity:
            case.severity = severity
            changes.append(f"severity={severity}")

        if priority is not None and priority != case.priority:
            case.priority = priority
            changes.append(f"priority={priority}")

        if assigned_to is not None:
            clean_assignee = assigned_to.strip() or None
            if clean_assignee != case.assigned_to:
                case.assigned_to = clean_assignee
                changes.append(f"assigned_to={clean_assignee or 'unassigned'}")

        if changes:
            now = datetime.now(UTC)
            case.updated_at = now
            case.timeline.append(
                TimelineEventRecord(
                    event_id=f"tl_{uuid.uuid4().hex[:10]}",
                    timestamp=now,
                    stage="case_update",
                    actor=actor,
                    summary="Updated case: " + ", ".join(changes),
                )
            )
            store.cases.save(case)
            store.record_audit(
                actor=actor,
                role=actor_role,
                case_id=case.case_id,
                operation="case_updated",
                target=case.case_id,
                result="success",
                reason=", ".join(changes),
                correlation_id=correlation_id,
            )
        return case


def add_case_note(
    store: InMemoryStore,
    case_id: str,
    *,
    content: str,
    actor: str,
    actor_role: str,
    correlation_id: str | None = None,
) -> CaseNoteRecord:
    """Append an analyst/admin note to a case and record timeline + audit events."""
    with store.lock:
        case = store.cases.get_by_id(case_id)
        if case is None:
            raise KeyError("Case not found.")
        now = datetime.now(UTC)
        note = CaseNoteRecord(
            note_id=f"note_{uuid.uuid4().hex[:10]}",
            author=actor,
            role=actor_role,
            content=content.strip(),
            created_at=now,
        )
        case.notes.append(note)
        case.updated_at = now
        case.timeline.append(
            TimelineEventRecord(
                event_id=f"tl_{uuid.uuid4().hex[:10]}",
                timestamp=now,
                stage="note",
                actor=actor,
                summary=f"Added case note ({note.note_id}).",
            )
        )
        store.cases.save(case)
        store.record_audit(
            actor=actor,
            role=actor_role,
            case_id=case.case_id,
            operation="case_note_added",
            target=note.note_id,
            result="success",
            correlation_id=correlation_id,
        )
        return note
