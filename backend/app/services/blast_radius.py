"""Evidence-backed Blast Radius Analysis (Stage 9 of the 17-stage lifecycle).

Design rules:
- Uses strictly collected evidence records — never claims compromise merely from adjacency.
- Explicitly distinguishes `confirmed`, `suspected`, and `unknown` relationships.
"""

from __future__ import annotations

import json
from typing import Any

from app.repositories.memory import CaseRecord, EvidenceRecord
from app.rules import azure_assignment_privileged
from app.services.correlation import correlate
from app.services.identity_graph import PATH_STATEMENT, attack_paths, build_graph


def analyze_blast_radius(
    case: CaseRecord,
    evidence: list[EvidenceRecord],
) -> dict[str, Any]:
    """Build a structured, evidence-grounded blast radius report for a case."""
    primary_entity = (
        case.entities.identities[0]
        if case.entities.identities
        else (
            case.entities.service_accounts[0]
            if case.entities.service_accounts
            else (case.entities.devices[0] if case.entities.devices else "unknown_entity")
        )
    )

    related_entities: list[dict[str, Any]] = []
    missing_information: list[str] = []

    collected = [e for e in evidence if e.collection_status == "collected"]
    gaps = [e for e in evidence if e.collection_status in {"missing", "failed"}]
    for gap in gaps:
        missing_information.append(
            f"Missing {gap.source_provider}/{gap.source_type}: {gap.normalized_fields.get('reason', 'unavailable')}"
        )

    def _ev_ids_for(needle: str) -> list[str]:
        low = needle.lower()
        return [
            r.evidence_id
            for r in collected
            if any(low == ref.lower() for ref in r.entity_references)
            or low in str(r.normalized_fields).lower()
        ]

    # Connected devices / endpoints
    for dev in case.entities.devices:
        ev_ids = _ev_ids_for(dev)
        has_endpoint_alert = any(
            r.evidence_category == "endpoint" and r.normalized_fields.get("indicator") == "malicious_endpoint"
            for r in collected
            if r.evidence_id in ev_ids
        )
        related_entities.append(
            {
                "entity": dev,
                "entity_type": "device",
                "relationship_type": "associated_endpoint",
                "certainty": "confirmed" if ev_ids else "unknown",
                "supporting_evidence_ids": ev_ids,
                "exposure_type": "endpoint_token_or_malware" if has_endpoint_alert else "adjacent_device_unconfirmed_compromise",
                "risk": "High" if has_endpoint_alert else "Low",
                "downstream_impact": (
                    "Active endpoint alert observed; lateral movement or token theft possible."
                    if has_endpoint_alert
                    else "Device is linked to identity; no evidence confirms endpoint compromise."
                ),
            }
        )

    # Privileged roles / OAuth grants / sessions from collected evidence
    for rec in collected:
        nf = rec.normalized_fields
        if nf.get("privileged_roles"):
            for role_name in nf["privileged_roles"]:
                related_entities.append(
                    {
                        "entity": str(role_name),
                        "entity_type": "privileged_role",
                        "relationship_type": "holds_privileged_membership",
                        "certainty": "confirmed",
                        "supporting_evidence_ids": [rec.evidence_id],
                        "exposure_type": "tenant_wide_privilege",
                        "risk": "Critical",
                        "downstream_impact": "Tenant-wide administrative control if identity is compromised.",
                    }
                )
        if nf.get("oauth_consent_attempted"):
            related_entities.append(
                {
                    "entity": str(nf["oauth_consent_attempted"]),
                    "entity_type": "oauth_application",
                    "relationship_type": "attempted_oauth_consent",
                    "certainty": "suspected",
                    "supporting_evidence_ids": [rec.evidence_id],
                    "exposure_type": "persistent_api_access",
                    "risk": "High",
                    "downstream_impact": "Malicious OAuth grant could persist beyond password reset.",
                }
            )
        if nf.get("active_sessions"):
            related_entities.append(
                {
                    "entity": f"active_sessions ({nf['active_sessions']})",
                    "entity_type": "user_sessions",
                    "relationship_type": "active_refresh_tokens",
                    "certainty": "confirmed",
                    "supporting_evidence_ids": [rec.evidence_id],
                    "exposure_type": "session_token_hijack",
                    "risk": "Medium",
                    "downstream_impact": "Stolen refresh tokens may continue accessing APIs until revoked.",
                }
            )
        if nf.get("iam_roles"):
            for role_name in nf["iam_roles"]:
                related_entities.append(
                    {
                        "entity": str(role_name),
                        "entity_type": "gcp_iam_binding",
                        "relationship_type": "service_account_iam_role",
                        "certainty": "confirmed",
                        "supporting_evidence_ids": [rec.evidence_id],
                        "exposure_type": "gcp_resource_access",
                        "risk": "High",
                        "downstream_impact": "Service account permissions govern accessible GCP projects/buckets.",
                    }
                )
        if nf.get("key_id"):
            related_entities.append(
                {
                    "entity": str(nf["key_id"]),
                    "entity_type": "gcp_sa_key",
                    "relationship_type": "static_credential",
                    "certainty": "confirmed",
                    "supporting_evidence_ids": [rec.evidence_id],
                    "exposure_type": "exported_key_misuse",
                    "risk": "High",
                    "downstream_impact": "Static key can be replayed externally until disabled and rotated.",
                }
            )

    if not related_entities:
        missing_information.append(
            "No downstream devices, sessions, OAuth grants, or IAM bindings confirmed in collected evidence."
        )

    return {
        "primary_entity": primary_entity,
        "levels": blast_levels(case, evidence),
        "related_entities": related_entities,
        "missing_information": missing_information,
        "summary": (
            f"Evaluated {len(related_entities)} evidence-backed relationship(s) for {primary_entity}; "
            f"{len(missing_information)} information gap(s) noted."
        ),
    }


def blast_levels(case: CaseRecord, evidence: list[EvidenceRecord]) -> dict[str, list[dict[str, Any]]]:
    """Five separate parts of the blast radius. Reachable access is never reported as compromised.

    - confirmed: entities named in the evidence of a strong threat signal;
    - observed: apps, resources and targets that incident identities used or changed;
    - potentially_exposed: targets of potential attack paths (permissions, not activity);
    - unknown: sources that could not be read;
    - remediation_dependencies: what containment of an incident identity would also affect.
    """
    collected = [e for e in evidence if e.collection_status == "collected"]
    by_id = {e.evidence_id: e for e in collected}
    levels: dict[str, dict[str, dict[str, Any]]] = {k: {} for k in (
        "confirmed", "observed", "potentially_exposed", "unknown", "remediation_dependencies")}

    def put(level: str, entity: str, reason: str, evidence_ids: list[str]) -> None:
        item = levels[level].setdefault(entity, {"entity": entity, "reason": reason, "evidence_ids": []})
        item["evidence_ids"] += [i for i in evidence_ids if i not in item["evidence_ids"]]

    for signal in correlate(collected):
        if signal["direction"] == "threat" and signal["strength"] == "strong":
            for eid in signal["evidence_ids"]:
                for entity in by_id[eid].entity_references:
                    put("confirmed", entity, signal["statement"], [eid])

    identities = {i.lower() for i in case.entities.identities}
    for e in collected:
        f = e.normalized_fields
        if e.source_type == "SigninLogs" and str(f.get("ResultType")) == "0" and f.get("AppDisplayName") \
                and str(f.get("UserPrincipalName", "")).lower() in identities:
            put("observed", str(f["AppDisplayName"]), "Signed in to by an incident identity.", [e.evidence_id])
        elif e.source_type == "AzureActivity" and str(f.get("ActivityStatusValue", "")).lower().startswith("succe") \
                and f.get("ResourceId"):
            put("observed", str(f["ResourceId"]), f"Changed: {f.get('OperationNameValue')}.", [e.evidence_id])
        elif e.source_type == "AuditLogs" and str(f.get("Result", "")).lower().startswith("succe"):
            try:
                targets = json.loads(f.get("TargetResources") or "[]")
            except json.JSONDecodeError:
                targets = []
            for t in targets if isinstance(targets, list) else []:
                if name := t.get("userPrincipalName") or t.get("displayName"):
                    put("observed", str(name), f"Target of {f.get('OperationName')}.", [e.evidence_id])

    graph = build_graph(evidence, case.entities.identities, case.entities.service_principals)
    for path in attack_paths(graph, case.entities.identities + case.entities.service_principals):
        target = graph.nodes[path["target"]]["label"]
        if target not in levels["confirmed"]:
            put("potentially_exposed", target, f"Reachable through {len(path['steps'])} verified step(s); {PATH_STATEMENT}",
                [s["evidence_id"] for s in path["steps"]])

    privileged_scopes: dict[str, tuple[str, str]] = {}
    for e in collected:
        if e.source_type == "azure_rbac_assignments":
            for a in e.normalized_fields.get("assignments") or []:
                if azure_assignment_privileged(a):
                    privileged_scopes.setdefault(str(a.get("scope")), (str(a.get("role")), e.evidence_id))
    for e in collected:
        if e.source_type == "azure_scope_resources":
            for block in e.normalized_fields.get("scopes") or []:
                if held := privileged_scopes.get(str(block.get("scope"))):
                    for res in block.get("resources") or []:
                        put("potentially_exposed", str(res.get("id")),
                            f"In {block['scope']}, where an incident identity holds {held[0]}; access, not activity.",
                            [held[1], e.evidence_id])

    for e in evidence:
        if e.collection_status != "collected":
            put("unknown", f"{e.source_provider}:{e.source_type}",
                str(e.normalized_fields.get("reason") or e.normalized_fields.get("error_category") or "not collected"),
                [e.evidence_id])

    for u, v, data in graph.edges(data=True):
        user, sp = graph.nodes[u]["label"], graph.nodes[v]["label"]
        if data["kind"] == "owns" and user.lower() in identities:
            put("remediation_dependencies", sp, f"Owned by {user}; disabling or resetting that user affects who can manage it.",
                [data["evidence_id"]])
        elif data["kind"] == "app_permission" and graph.nodes[u]["label"] in case.entities.service_principals:
            put("remediation_dependencies", sp, f"Disabling {user} stops its access to {sp} ({data['detail']}).",
                [data["evidence_id"]])
    return {level: list(items.values()) for level, items in levels.items()}
