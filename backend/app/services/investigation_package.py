"""Evidence normalization → structured, pseudonymized investigation package for Vertex AI.

The package is the ONLY information the model receives about an incident:
- application-owned incident header (pseudonymized),
- integration status per provider (so the model can state INTEGRATION NOT CONFIGURED),
- signals correlated from that evidence by code,
- the current evidence run (pseudonymized), each record keyed by its `evidence_id`.

Identities, IPs, devices and service accounts are replaced by stable per-case tokens (USER_001, IP_001 …).
The mapping stays in application memory and is used to de-pseudonymize the validated report.
"""

from __future__ import annotations

import copy
import hashlib
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from app.repositories.memory import CaseRecord, EvidenceRecord
from app.services.behavior import compare_behavior, summarize_native_ueba
from app.services.blast_radius import blast_levels
from app.services.collector import evidence_window
from app.services.correlation import correlate
from app.services.evidence import PseudonymizationMap, normalize_utc_timestamp
from app.services.identity_analysis import (
    assess_non_human,
    find_persistence_changes,
    summarize_permissions,
    summarize_threat_intel,
)
from app.services.identity_graph import attack_paths, build_graph, graph_summary
from app.services.malware import analyze_malware
from app.services.timeline import build_timeline

MAX_EVIDENCE_RECORDS = 250
# Bulk log rows: the only records dropped when a package is too large.
LOG_SOURCES = frozenset({"SigninLogs", "AuditLogs", "AzureActivity", "ServicePrincipalSignIn", "AADUserRiskEvents"})
MAX_FIELD_CHARS = 600
DELIMITER = "UNTRUSTED_TELEMETRY_DATA"


@dataclass
class InvestigationPackage:
    case_id: str
    payload: dict[str, Any]
    pmap: PseudonymizationMap
    evidence_ids: set[str]
    evidence_timestamps: set[datetime]
    corpus: str
    sha256: str
    truncated: bool = False
    omitted_evidence_ids: list[str] = field(default_factory=list)
    signals: list[dict[str, Any]] = field(default_factory=list)


def _clip(obj: Any) -> tuple[Any, bool]:
    """Bound string sizes so one verbose record cannot crowd out the rest."""
    if isinstance(obj, str):
        return (obj[:MAX_FIELD_CHARS] + "…[truncated]", True) if len(obj) > MAX_FIELD_CHARS else (obj, False)
    if isinstance(obj, list):
        out, t = [], False
        for v in obj[:50]:
            c, ct = _clip(v)
            out.append(c)
            t = t or ct
        return out, t or len(obj) > 50
    if isinstance(obj, dict):
        out_d, t = {}, False
        for k, v in obj.items():
            c, ct = _clip(v)
            out_d[k] = c
            t = t or ct
        return out_d, t
    return obj, False


def _neutralise(text: str) -> str:
    """Telemetry may not contain our data delimiter (prevents breaking out of the data block)."""
    return text.replace(DELIMITER, "UNTRUSTED-TELEMETRY-DATA[removed]")


def _identity_analysis(case: CaseRecord, evidence: list[EvidenceRecord], tenant_id: str) -> dict[str, Any]:
    now = datetime.now(UTC)
    since = normalize_utc_timestamp(evidence_window(case, now)[0])
    permissions = summarize_permissions(evidence)
    privileged = {p["principal"] for p in permissions if any(v["privileged"] for v in p["verified"])}
    return {
        "permissions": permissions,
        "persistence": find_persistence_changes(evidence, since),
        "non_human": assess_non_human(evidence, tenant_id, now, since),
        "attack_paths": attack_paths(build_graph(evidence, case.entities.identities, case.entities.service_principals),
                                     case.entities.identities + case.entities.service_principals),
        "behavior": compare_behavior(evidence, privileged),
        "ueba_native": summarize_native_ueba(evidence),
        "malware": analyze_malware(evidence, case.entities.identities),
        "blast_levels": blast_levels(case, evidence),
    }


def stored_analysis(case: CaseRecord, package: InvestigationPackage, evidence: list[EvidenceRecord]) -> dict[str, Any]:
    """The analysis kept on the investigation for the portal and PDF: real values, plus graph, timeline, threat intel."""
    included = [e for e in evidence if e.evidence_id in package.evidence_ids]
    graph = build_graph(included, case.entities.identities, case.entities.service_principals)
    return {
        **package.pmap.unmask_obj(package.payload["identity_analysis"]),
        "graph": graph_summary(graph),
        "timeline": build_timeline(included),
        "threat_intel": summarize_threat_intel(included),
        "follow_up": case.follow_up,
    }


def build_investigation_package(
    case: CaseRecord,
    evidence: list[EvidenceRecord],
    *,
    integration_status: dict[str, str],
    tenant_id: str = "",
) -> InvestigationPackage:
    pmap = PseudonymizationMap(case_id=case.case_id)
    for sa in case.entities.service_accounts:
        pmap.seed("SA", sa)
    for sp in case.entities.service_principals:
        pmap.seed("SP", sp)
    for upn in case.entities.identities:
        pmap.seed("SA" if upn.endswith(".iam.gserviceaccount.com") else "USER", upn)
    for ip in case.entities.ip_addresses:
        pmap.seed("IP", ip)
    for dev in case.entities.devices:
        pmap.seed("DEV", dev)

    meta = case.provider_metadata or {}
    header = {
        "case_id": case.case_id,
        "source_type": case.source_type,
        "provider_incident_id": case.provider_incident_id,
        "incident_number": meta.get("incident_number"),
        "title": case.title,
        "description": case.description,
        "initial_severity": case.severity,
        "triage_classification": case.triage.incident_type if case.triage else None,
        "tactics": meta.get("tactics") or [],
        "techniques": meta.get("techniques") or [],
        "alert_product_names": meta.get("alert_product_names") or [],
        "created_utc": meta.get("created_utc") or case.created_at.isoformat(),
        "first_activity_utc": meta.get("first_activity_utc"),
        "last_activity_utc": meta.get("last_activity_utc"),
        "entities": {
            "identities": list(case.entities.identities),
            "devices": list(case.entities.devices),
            "service_accounts": list(case.entities.service_accounts),
            "service_principals": list(case.entities.service_principals),
            "ip_addresses": list(case.entities.ip_addresses),
        },
    }

    ranked = sorted(evidence, key=lambda r: (r.source_type not in LOG_SOURCES, r.event_timestamp), reverse=True)
    included = sorted(ranked[:MAX_EVIDENCE_RECORDS], key=lambda r: r.event_timestamp)
    omitted = [r.evidence_id for r in ranked[MAX_EVIDENCE_RECORDS:]]
    signals = correlate(included)
    truncated = bool(omitted)
    records: list[dict[str, Any]] = []
    for rec in included:
        fields, t = _clip(copy.deepcopy(rec.normalized_fields))
        truncated = truncated or t
        records.append(
            {
                "evidence_id": rec.evidence_id,
                "source_provider": rec.source_provider,
                "source_type": rec.source_type,
                "evidence_category": rec.evidence_category,
                "event_timestamp": rec.event_timestamp.isoformat(),
                "collection_status": rec.collection_status,
                "reliability": rec.reliability,
                "entity_references": list(rec.entity_references),
                "fields": fields,
            }
        )

    payload: dict[str, Any] = {
        "incident": pmap.mask_obj(header),
        "integration_status": dict(integration_status),
        "evidence_count": len(records),
        "evidence_omitted_count": len(omitted),
        "correlated_signals": pmap.mask_obj(signals),
        "identity_analysis": pmap.mask_obj(_identity_analysis(case, included, tenant_id)),
        "evidence": pmap.mask_obj(records),
    }
    # Neutralise delimiter strings inside data before serialising.
    payload = json.loads(_neutralise(json.dumps(payload, default=str)))
    corpus = json.dumps(payload, default=str, sort_keys=True)
    return InvestigationPackage(
        case_id=case.case_id,
        payload=payload,
        pmap=pmap,
        evidence_ids={r.evidence_id for r in included},
        evidence_timestamps={r.event_timestamp for r in included},
        corpus=corpus,
        sha256=hashlib.sha256(corpus.encode("utf-8")).hexdigest(),
        truncated=truncated,
        omitted_evidence_ids=omitted,
        signals=signals,
    )
